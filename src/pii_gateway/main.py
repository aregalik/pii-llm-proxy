"""Local-only, non-streaming OpenAI-compatible chat completions proxy."""

from __future__ import annotations

import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .scrubber import (
    BlockedEntityError,
    PiiScrubber,
    ScrubSession,
    UnsupportedPayloadError,
)


class AuditRecord(BaseModel):
    request_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    redacted_entities: dict[str, int]
    status: str


class GatewayState:
    def __init__(
        self,
        upstream_base_url: str | None = None,
        upstream_api_key: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.upstream_base_url = (
            upstream_base_url if upstream_base_url is not None
            else os.getenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
        ).rstrip("/")
        parts = urlsplit(self.upstream_base_url)
        if parts.scheme != "https" or not parts.netloc or parts.username or parts.password:
            raise ValueError("UPSTREAM_BASE_URL must be an HTTPS URL without embedded credentials")
        self.upstream_api_key = (
            upstream_api_key if upstream_api_key is not None else os.getenv("UPSTREAM_API_KEY", "")
        )
        self.transport = transport
        # Optional Presidio needs installed NLP model weights; baseline requires none.
        self.scrubber = PiiScrubber(use_presidio=False)
        self.audit_log: list[AuditRecord] = []
        self.block_entities = set(filter(None, (
            s.strip() for s in os.getenv("BLOCK_ENTITIES", "US_SSN,SECRET_KEY").split(",")
        )))
        self.irreversible_entities = set(filter(None, (
            s.strip() for s in os.getenv("IRREVERSIBLE_ENTITIES", "CREDIT_CARD").split(",")
        )))


def create_app(state: GatewayState | None = None) -> FastAPI:
    gw = state or GatewayState()
    app = FastAPI(title="PII LLM Proxy", version="0.1.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/audit", response_model=list[AuditRecord])
    def get_audit_log() -> list[AuditRecord]:
        return list(gw.audit_log)

    @app.post("/v1/chat/completions")
    async def proxy_chat_completions(request: Request) -> dict[str, Any]:
        req_id = f"req_{uuid4().hex[:12]}"
        session = ScrubSession(
            block_entities=set(gw.block_entities),
            irreversible_entities=set(gw.irreversible_entities),
        )
        try:
            payload = await request.json()
            if not isinstance(payload, dict):
                raise UnsupportedPayloadError("Expected a JSON object")
            scrubbed = gw.scrubber.scrub_chat_payload(payload, session)
        except (ValueError, TypeError) as exc:
            gw.audit_log.append(AuditRecord(
                request_id=req_id, redacted_entities=dict(session.entity_counts), status="blocked"
            ))
            if isinstance(exc, (BlockedEntityError, UnsupportedPayloadError)):
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            raise HTTPException(status_code=400, detail="Invalid JSON") from exc

        headers = {"Content-Type": "application/json"}
        # Never pass client-supplied Authorization through: it might contain local credentials.
        if gw.upstream_api_key:
            headers["Authorization"] = f"Bearer {gw.upstream_api_key}"
        try:
            async with httpx.AsyncClient(transport=gw.transport, timeout=30.0) as client:
                resp = await client.post(
                    f"{gw.upstream_base_url}/chat/completions", json=scrubbed, headers=headers
                )
        except httpx.HTTPError as exc:
            gw.audit_log.append(AuditRecord(
                request_id=req_id, redacted_entities=dict(session.entity_counts), status="upstream_failed"
            ))
            raise HTTPException(status_code=502, detail="Upstream request failed") from exc

        if resp.status_code >= 400:
            gw.audit_log.append(AuditRecord(
                request_id=req_id, redacted_entities=dict(session.entity_counts),
                status=f"upstream_error_{resp.status_code}",
            ))
            # Never reflect upstream error body: it may echo redacted or raw identifiers.
            raise HTTPException(status_code=502, detail="Upstream returned an error")
        try:
            result = resp.json()
            if not isinstance(result, dict):
                raise TypeError("Unexpected response")
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=502, detail="Invalid upstream response") from exc
        gw.audit_log.append(AuditRecord(
            request_id=req_id, redacted_entities=dict(session.entity_counts), status="forwarded"
        ))
        return gw.scrubber.restore_chat_response(result, session)

    @app.post("/verify")
    def verify_wire_redaction() -> dict[str, Any]:
        """Local scrubber self-check; use MockTransport tests to check the HTTP wire."""
        planted = ("finance-lead@acme-corp.com", "415-555-0199", "DE89370400440532013000")
        sample = {"model": "test", "messages": [
            {"role": "user", "content": f"Send invoice to {planted[0]}"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1",
                "type": "function", "function": {"name": "lookup_vendor",
                    "arguments": f'{{"contact":"{planted[1]}"}}'}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": f"IBAN: {planted[2]}"},
        ]}
        session = ScrubSession()
        import json

        scrubbed = gw.scrubber.scrub_chat_payload(sample, session)
        serialized = json.dumps(scrubbed)
        return {"passed": all(p not in serialized for p in planted),
                "redacted_entities": session.entity_counts}

    return app


app = create_app()
