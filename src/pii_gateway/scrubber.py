"""Best-effort local PII pseudonymisation; NOT a guarantee of no disclosure."""

from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field
from typing import Any

try:
    from presidio_analyzer import AnalyzerEngine
except ImportError:  # pragma: no cover - optional dependency
    AnalyzerEngine = None


class BlockedEntityError(ValueError):
    """An identifier forbidden by policy was found in the outgoing payload."""


class UnsupportedPayloadError(ValueError):
    """Payload cannot be safely processed by this proxy."""


@dataclass(frozen=True)
class Detection:
    start: int
    end: int
    entity_type: str
    text: str


# Baseline rules deliberately trade precision for portability; extend per use case.
_BASELINE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("SECRET_KEY", re.compile(r"\b(?:sk|whsec|pk)_[A-Za-z0-9_]{12,}\b")),
    ("US_SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
    ("EMAIL_ADDRESS", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("PHONE_NUMBER", re.compile(r"(?<!\d)(?:\+1[ -]?)?\(?\d{3}\)?[ -]\d{3}[ -]\d{4}(?!\d)")),
    ("IBAN_CODE", re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")),
)


@dataclass
class ScrubSession:
    block_entities: set[str] = field(default_factory=set)
    irreversible_entities: set[str] = field(default_factory=set)
    entity_counts: dict[str, int] = field(default_factory=dict)
    _nonce: str = field(default_factory=lambda: secrets.token_hex(12))
    _counters: dict[str, int] = field(default_factory=dict)
    _raw_to_placeholder: dict[tuple[str, str], str] = field(default_factory=dict)
    _placeholder_to_raw: dict[str, str] = field(default_factory=dict)

    def placeholder_for(self, entity_type: str, raw_value: str) -> str:
        self.entity_counts[entity_type] = self.entity_counts.get(entity_type, 0) + 1
        if entity_type in self.block_entities:
            raise BlockedEntityError(f"Outbound payload contains blocked entity: {entity_type}")
        if entity_type in self.irreversible_entities:
            return f"[REDACTED:{entity_type}]"
        key = (entity_type, raw_value)
        if key not in self._raw_to_placeholder:
            index = self._counters.get(entity_type, 0) + 1
            self._counters[entity_type] = index
            token = f"<PII_{self._nonce}_{entity_type}_{index}>"
            self._raw_to_placeholder[key] = token
            self._placeholder_to_raw[token] = raw_value
        return self._raw_to_placeholder[key]

    def restore_text(self, text: str) -> str:
        for token, raw in self._placeholder_to_raw.items():
            text = text.replace(token, raw)
        return text


class PiiScrubber:
    def __init__(self, use_presidio: bool = True) -> None:
        self._analyzer = AnalyzerEngine() if use_presidio and AnalyzerEngine else None

    def detect(self, text: str) -> list[Detection]:
        spans: list[Detection] = []
        if self._analyzer is not None:
            for res in self._analyzer.analyze(text=text, language="en"):
                spans.append(Detection(res.start, res.end, res.entity_type, text[res.start:res.end]))
        for entity_type, pattern in _BASELINE_PATTERNS:
            for match in pattern.finditer(text):
                spans.append(Detection(match.start(), match.end(), entity_type, match.group()))
        # Blocked categories take precedence over overlapping optional NLP detections.
        spans.sort(key=lambda d: (d.entity_type not in {"SECRET_KEY", "US_SSN"}, -(d.end - d.start)))
        selected: list[Detection] = []
        for item in spans:
            if not any(item.start < kept.end and kept.start < item.end for kept in selected):
                selected.append(item)
        return sorted(selected, key=lambda d: d.start)

    def scrub_text(self, text: str, session: ScrubSession) -> str:
        detections = self.detect(text)
        # Fail before any forwarding even if a blocked value appears after allowed PII.
        for det in detections:
            if det.entity_type in session.block_entities:
                raise BlockedEntityError(f"Outbound payload contains blocked entity: {det.entity_type}")
        parts: list[str] = []
        cursor = 0
        for det in detections:
            parts.extend((text[cursor:det.start], session.placeholder_for(det.entity_type, det.text)))
            cursor = det.end
        return "".join((*parts, text[cursor:]))

    def scrub_json_value(self, value: Any, session: ScrubSession) -> Any:
        if isinstance(value, str):
            return self.scrub_text(value, session)
        if isinstance(value, list):
            return [self.scrub_json_value(item, session) for item in value]
        if isinstance(value, dict):
            clean = {}
            for key, item in value.items():
                if not isinstance(key, str) or self.detect(key):
                    raise UnsupportedPayloadError("PII or non-string key in JSON object")
                clean[key] = self.scrub_json_value(item, session)
            return clean
        if value is None or isinstance(value, (bool, int, float)):
            return value
        raise UnsupportedPayloadError("Unsupported JSON value")

    def restore_json_value(self, value: Any, session: ScrubSession) -> Any:
        if isinstance(value, str):
            return session.restore_text(value)
        if isinstance(value, list):
            return [self.restore_json_value(item, session) for item in value]
        if isinstance(value, dict):
            return {k: self.restore_json_value(v, session) for k, v in value.items()}
        return value

    def scrub_chat_payload(self, payload: dict[str, Any], session: ScrubSession) -> dict[str, Any]:
        """Scrub all string values, including tool arguments, tool results and metadata."""
        if payload.get("stream") is not False and "stream" in payload:
            raise UnsupportedPayloadError("Streaming is not supported")
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages:
            raise UnsupportedPayloadError("Expected a non-empty messages array")
        for msg in messages:
            if not isinstance(msg, dict) or msg.get("role") not in {
                "system", "developer", "user", "assistant", "tool"
            }:
                raise UnsupportedPayloadError("Invalid chat message")
            if not isinstance(msg.get("content"), (str, type(None))):
                raise UnsupportedPayloadError("Multimodal/structured content is not supported")
        # json.dumps-able values are scrubbed recursively: tool_calls.arguments stay JSON strings.
        return self.scrub_json_value(payload, session)

    def restore_chat_response(self, response_body: dict[str, Any], session: ScrubSession) -> dict[str, Any]:
        restored = dict(response_body)
        if not isinstance(restored.get("choices"), list):
            return restored
        choices = []
        for choice in restored["choices"]:
            if not isinstance(choice, dict):
                choices.append(choice)
                continue
            item = dict(choice)
            if isinstance(item.get("message"), dict):
                message = dict(item["message"])
                if "content" in message:
                    message["content"] = self.restore_json_value(message["content"], session)
                if "tool_calls" in message:
                    message["tool_calls"] = self.restore_json_value(message["tool_calls"], session)
                item["message"] = message
            choices.append(item)
        restored["choices"] = choices
        return restored
