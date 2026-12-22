"""Local-only, non-streaming OpenAI-compatible chat completions proxy."""

from __future__ import annotations

import hmac
import json
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .policy import PendingApproval, PolicyDeniedError, ToolPolicyEngine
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


def _parse_csv_env(name: str, default: str) -> set[str]:
    return {item.strip() for item in os.getenv(name, default).split(",") if item.strip()}


class GatewayState:
    def __init__(
        self,
        upstream_base_url: str | None = None,
        upstream_api_key: str | None = None,
        sandbox_token: str | None = None,
        allowed_upstream_hosts: set[str] | None = None,
        denied_tools: set[str] | None = None,
        approval_required_tools: set[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.upstream_base_url = (
            upstream_base_url if upstream_base_url is not None
            else os.getenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
        ).rstrip("/")
        self.allowed_upstream_hosts = (
            allowed_upstream_hosts if allowed_upstream_hosts is not None
            else _parse_csv_env("ALLOWED_UPSTREAM_HOSTS", "api.openai.com,api.anthropic.com")
        )
        parts = urlsplit(self.upstream_base_url)
        if (parts.scheme != "https" or parts.hostname not in self.allowed_upstream_hosts
                or parts.username or parts.password or parts.fragment or parts.query
                or parts.port is not None or not parts.hostname):
            raise ValueError("UPSTREAM_BASE_URL must be HTTPS on an allowed host without credentials")
        self.upstream_api_key = (
            upstream_api_key if upstream_api_key is not None else os.getenv("UPSTREAM_API_KEY", "")
        )
        self.sandbox_token = (
            sandbox_token if sandbox_token is not None else os.getenv("PROXY_SANDBOX_TOKEN", "")
        )
        self.transport = transport
        # Optional Presidio needs installed NLP model weights; baseline requires none.
        self.scrubber = PiiScrubber(use_presidio=False)
        self.policy = ToolPolicyEngine(
            denied_tools=(denied_tools if denied_tools is not None
                          else _parse_csv_env("DENIED_TOOLS", "exec_shell,drop_table")),
            approval_required_tools=(
                approval_required_tools if approval_required_tools is not None
                else _parse_csv_env(
                    "APPROVAL_REQUIRED_TOOLS", "send_wire_transfer,issue_refund,write_ledger"
                )
            ),
        )
        self.audit_log: list[AuditRecord] = []
        self.block_entities = _parse_csv_env("BLOCK_ENTITIES", "US_SSN,SECRET_KEY")
        self.irreversible_entities = _parse_csv_env("IRREVERSIBLE_ENTITIES", "CREDIT_CARD")


def create_app(state: GatewayState | None = None) -> FastAPI:
    gw = state if state is not None else GatewayState()
    app = FastAPI(title="PII LLM Proxy", version="0.2.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    def require_token(request: Request) -> None:
        if gw.sandbox_token and not hmac.compare_digest(
            request.headers.get("authorization", ""), f"Bearer {gw.sandbox_token}"
        ):
            raise HTTPException(status_code=401, detail="Invalid sandbox token")

    @app.get("/audit", response_model=list[AuditRecord])
    def get_audit_log(request: Request) -> list[AuditRecord]:
        require_token(request)
        return list(gw.audit_log)

    @app.get("/approvals", response_model=list[PendingApproval])
    def list_approvals(request: Request, pending_only: bool = False) -> list[PendingApproval]:
        require_token(request)
        return gw.policy.list_approvals(pending_only=pending_only)

    @app.post("/approvals/{approval_id}", response_model=PendingApproval)
    def decide_approval(
        request: Request, approval_id: str, approve: bool = True, reviewer: str = "security_ops"
    ) -> PendingApproval:
        require_token(request)
        try:
            decision = gw.policy.decide(approval_id, approve=approve, reviewer=reviewer)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        gw.audit_log.append(AuditRecord(
            request_id=decision.request_id, redacted_entities={},
            status=f"tool_{decision.status.value}:{decision.tool_name}",
        ))
        return decision

    @app.post("/v1/chat/completions")
    async def proxy_chat_completions(request: Request) -> dict[str, Any]:
        # Never pass client Authorization to the provider.
        require_token(request)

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
        if gw.upstream_api_key:
            headers["Authorization"] = f"Bearer {gw.upstream_api_key}"
        try:
            async with httpx.AsyncClient(transport=gw.transport, timeout=30.0) as client:
                resp = await client.post(
                    f"{gw.upstream_base_url}/chat/completions", json=scrubbed, headers=headers
                )
        except httpx.HTTPError as exc:
            gw.audit_log.append(AuditRecord(
                request_id=req_id, redacted_entities=dict(session.entity_counts),
                status="upstream_failed",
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
            gw.audit_log.append(AuditRecord(
                request_id=req_id, redacted_entities=dict(session.entity_counts),
                status="invalid_upstream_response",
            ))
            raise HTTPException(status_code=502, detail="Invalid upstream response") from exc

        restored = gw.scrubber.restore_chat_response(result, session)
        try:
            gated, pending = gw.policy.evaluate_response(req_id, restored)
        except PolicyDeniedError as exc:
            gw.audit_log.append(AuditRecord(
                request_id=req_id, redacted_entities=dict(session.entity_counts),
                status="policy_denied_tool",
            ))
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        gw.audit_log.append(AuditRecord(
            request_id=req_id, redacted_entities=dict(session.entity_counts),
            status="approval_required" if pending else "forwarded",
        ))
        return gated

    @app.post("/verify")
    def verify_wire_redaction(request: Request) -> dict[str, Any]:
        """Local scrubber self-check; use MockTransport tests to check the HTTP wire."""
        require_token(request)
        planted = ("finance-lead@acme-corp.com", "415-555-0199", "DE89370400440532013000")
        sample = {"model": "test", "messages": [
            {"role": "user", "content": f"Send invoice to {planted[0]}"},
            {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1",
                "type": "function", "function": {"name": "lookup_vendor",
                    "arguments": f'{{"contact":"{planted[1]}"}}'}}]},
            {"role": "tool", "tool_call_id": "call_1", "content": f"IBAN: {planted[2]}"},
        ]}
        session = ScrubSession()
        scrubbed = gw.scrubber.scrub_chat_payload(sample, session)
        serialized = json.dumps(scrubbed)
        return {"passed": all(p not in serialized for p in planted),
                "redacted_entities": session.entity_counts}

    return app


app = create_app()
