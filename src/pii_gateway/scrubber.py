from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

try:
    from presidio_analyzer import AnalyzerEngine  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover
    AnalyzerEngine = None  # type: ignore[assignment,misc]


class BlockedEntityError(ValueError):
    """Raised when a payload contains an entity configured to never leave the host."""


@dataclass(frozen=True)
class Detection:
    start: int
    end: int
    entity_type: str
    text: str


# Deterministic baseline patterns (work out-of-the-box without external model weights)
_BASELINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET_KEY", re.compile(r"\b(?:sk|whsec|pk)_[A-Za-z0-9_]{12,}\b")),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "PHONE_NUMBER",
        re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b"),
    ),
    ("IBAN_CODE", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("IP_ADDRESS", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
)


@dataclass
class ScrubSession:
    block_entities: set[str] = field(default_factory=lambda: {"US_SSN", "SECRET_KEY"})
    irreversible_entities: set[str] = field(default_factory=lambda: {"CREDIT_CARD"})
    _placeholder_to_raw: dict[str, str] = field(default_factory=dict)
    _raw_to_placeholder: dict[str, str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=dict)
    entity_counts: dict[str, int] = field(default_factory=dict)

    def placeholder_for(self, entity_type: str, raw_value: str) -> str:
        if entity_type in self.block_entities:
            raise BlockedEntityError(
                f"Outbound payload contains blocked entity type: {entity_type}"
            )

        self.entity_counts[entity_type] = self.entity_counts.get(entity_type, 0) + 1

        if entity_type in self.irreversible_entities:
            return f"[REDACTED:{entity_type}]"

        if raw_value in self._raw_to_placeholder:
            return self._raw_to_placeholder[raw_value]

        idx = self._counters.get(entity_type, 0) + 1
        self._counters[entity_type] = idx
        token = f"<{entity_type}_{idx}>"
        self._raw_to_placeholder[raw_value] = token
        self._placeholder_to_raw[token] = raw_value
        return token

    def restore_text(self, text: str) -> str:
        restored = text
        for token, raw in self._placeholder_to_raw.items():
            restored = restored.replace(token, raw)
        return restored


class PiiScrubber:
    def __init__(self, use_presidio: bool = True) -> None:
        self._analyzer = (
            AnalyzerEngine() if (use_presidio and AnalyzerEngine is not None) else None
        )

    def detect(self, text: str) -> list[Detection]:
        if not text:
            return []

        spans: list[Detection] = []
        if self._analyzer is not None:
            for res in self._analyzer.analyze(text=text, language="en"):
                spans.append(
                    Detection(
                        start=res.start,
                        end=res.end,
                        entity_type=res.entity_type,
                        text=text[res.start : res.end],
                    )
                )

        for entity_type, pattern in _BASELINE_PATTERNS:
            for match in pattern.finditer(text):
                spans.append(
                    Detection(
                        start=match.start(),
                        end=match.end(),
                        entity_type=entity_type,
                        text=match.group(0),
                    )
                )

        # Deduplicate overlapping spans, preferring longer matches first
        spans.sort(key=lambda d: (d.start, -(d.end - d.start)))
        merged: list[Detection] = []
        last_end = -1
        for item in spans:
            if item.start >= last_end:
                merged.append(item)
                last_end = item.end
        return merged

    def scrub_text(self, text: str, session: ScrubSession) -> str:
        detections = self.detect(text)
        if not detections:
            return text

        parts: list[str] = []
        cursor = 0
        for det in detections:
            parts.append(text[cursor : det.start])
            parts.append(session.placeholder_for(det.entity_type, det.text))
            cursor = det.end
        parts.append(text[cursor:])
        return "".join(parts)

    def scrub_json_value(self, value: Any, session: ScrubSession) -> Any:
        if isinstance(value, str):
            return self.scrub_text(value, session)
        if isinstance(value, list):
            return [self.scrub_json_value(v, session) for v in value]
        if isinstance(value, dict):
            return {k: self.scrub_json_value(v, session) for k, v in value.items()}
        return value

    def restore_json_value(self, value: Any, session: ScrubSession) -> Any:
        if isinstance(value, str):
            return session.restore_text(value)
        if isinstance(value, list):
            return [self.restore_json_value(v, session) for v in value]
        if isinstance(value, dict):
            return {k: self.restore_json_value(v, session) for k, v in value.items()}
        return value

    def reduce_json_to_structure(
        self, value: Any, blocked_literals: set[str] | None = None
    ) -> Any:
        """Strip all literal values, keeping only keys, structure, and value types."""
        secrets = blocked_literals if blocked_literals is not None else set()

        if isinstance(value, dict):
            reduced: dict[str, Any] = {}
            for k, v in value.items():
                if any(s and s in k for s in secrets):
                    reduced["<REDACTED_KEY>"] = "<str>"
                else:
                    reduced[k] = self.reduce_json_to_structure(v, secrets)
            return reduced
        if isinstance(value, list):
            if not value:
                return []
            return [self.reduce_json_to_structure(value[0], secrets)]
        if value is None:
            return None
        if isinstance(value, bool):
            return "<bool>"
        if isinstance(value, int):
            return "<int>"
        if isinstance(value, float):
            return "<float>"
        if isinstance(value, str):
            for det in self.detect(value):
                if det.entity_type in {"SECRET_KEY", "US_SSN", "CREDIT_CARD"}:
                    secrets.add(det.text)
            return "<str>"
        return f"<{type(value).__name__}>"

    def contains_secrets(self, text: str) -> list[str]:
        """Post-processing secret scan gate before returning or persisting output."""
        found: list[str] = []
        for det in self.detect(text):
            if det.entity_type in {"SECRET_KEY", "US_SSN", "CREDIT_CARD"}:
                found.append(det.entity_type)
        return found

    def scrub_chat_payload(
        self,
        payload: dict[str, Any],
        session: ScrubSession,
        structure_only: bool = False,
    ) -> dict[str, Any]:
        """Scrub all 3 leak surfaces: messages[].content, tool_calls[].arguments, tool outputs."""
        clean = dict(payload)
        raw_messages = payload.get("messages", [])
        clean_messages: list[dict[str, Any]] = []
        seen_secrets: set[str] = set()

        for msg in raw_messages:
            item = dict(msg)
            if "content" in item and item["content"] is not None:
                if structure_only and isinstance(item["content"], (dict, list)):
                    item["content"] = self.reduce_json_to_structure(
                        item["content"], seen_secrets
                    )
                elif structure_only and isinstance(item["content"], str):
                    try:
                        parsed = json.loads(item["content"])
                        item["content"] = json.dumps(
                            self.reduce_json_to_structure(parsed, seen_secrets)
                        )
                    except json.JSONDecodeError:
                        item["content"] = self.scrub_text(item["content"], session)
                else:
                    item["content"] = self.scrub_json_value(item["content"], session)

            if "tool_calls" in item and isinstance(item["tool_calls"], list):
                clean_calls: list[dict[str, Any]] = []
                for tc in item["tool_calls"]:
                    tc_copy = dict(tc)
                    fn = tc_copy.get("function")
                    if isinstance(fn, dict):
                        fn_copy = dict(fn)
                        args = fn_copy.get("arguments")
                        if isinstance(args, str):
                            try:
                                parsed_args = json.loads(args)
                                scrubbed_args = (
                                    self.reduce_json_to_structure(parsed_args, seen_secrets)
                                    if structure_only
                                    else self.scrub_json_value(parsed_args, session)
                                )
                                fn_copy["arguments"] = json.dumps(scrubbed_args)
                            except json.JSONDecodeError:
                                fn_copy["arguments"] = self.scrub_text(args, session)
                        tc_copy["function"] = fn_copy
                    clean_calls.append(tc_copy)
                item["tool_calls"] = clean_calls

            clean_messages.append(item)

        clean["messages"] = clean_messages
        return clean

    def restore_chat_response(
        self, response_body: dict[str, Any], session: ScrubSession
    ) -> dict[str, Any]:
        restored = dict(response_body)
        choices = response_body.get("choices")
        if not isinstance(choices, list):
            return restored

        new_choices: list[dict[str, Any]] = []
        for ch in choices:
            ch_copy = dict(ch)
            msg = ch_copy.get("message")
            if isinstance(msg, dict):
                msg_copy = dict(msg)
                if "content" in msg_copy and msg_copy["content"] is not None:
                    msg_copy["content"] = self.restore_json_value(
                        msg_copy["content"], session
                    )
                if "tool_calls" in msg_copy and isinstance(msg_copy["tool_calls"], list):
                    restored_calls: list[dict[str, Any]] = []
                    for tc in msg_copy["tool_calls"]:
                        tc_copy = dict(tc)
                        fn = tc_copy.get("function")
                        if isinstance(fn, dict):
                            fn_copy = dict(fn)
                            args = fn_copy.get("arguments")
                            if isinstance(args, str):
                                try:
                                    parsed = json.loads(args)
                                    fn_copy["arguments"] = json.dumps(
                                        self.restore_json_value(parsed, session)
                                    )
                                except json.JSONDecodeError:
                                    fn_copy["arguments"] = session.restore_text(args)
                            tc_copy["function"] = fn_copy
                        restored_calls.append(tc_copy)
                    msg_copy["tool_calls"] = restored_calls
                ch_copy["message"] = msg_copy
            new_choices.append(ch_copy)

        restored["choices"] = new_choices
        return restored
