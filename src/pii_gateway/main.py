from __future__ import annotations

import hmac
import os
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from .policy import PendingApproval, PolicyDeniedError, ToolPolicyEngine
from .scrubber import BlockedEntityError, PiiScrubber, ScrubSession


class AuditRecord(BaseModel):
    request_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    redacted_entities: dict[str, int]
    status: str


def _parse_csv_env(name: str, default: str) -> set[str]:
    raw = os.getenv(name, default)
    return {item.strip() for item in raw.split(",") if item.strip()}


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
            upstream_base_url
            or os.getenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1")
        ).rstrip("/")
        self.allowed_upstream_hosts = (
            allowed_upstream_hosts
            if allowed_upstream_hosts is not None
            else _parse_csv_env("ALLOWED_UPSTREAM_HOSTS", "api.openai.com,api.anthropic.com")
        )
        self._validate_upstream_host(self.upstream_base_url)

        # Credential separation: real upstream key lives only in gateway state
        self.upstream_api_key = (
            upstream_api_key
            if upstream_api_key is not None
            else os.getenv("UPSTREAM_API_KEY", "")
        )
        self.sandbox_token = (
            sandbox_token
            if sandbox_token is not None
            else os.getenv("PROXY_SANDBOX_TOKEN", "")
        )
        self.transport = transport
        self.scrubber = PiiScrubber()
        self.policy = ToolPolicyEngine(
            denied_tools=(
                denied_tools
                if denied_tools is not None
                else _parse_csv_env("DENIED_TOOLS", "exec_shell,drop_table")
            ),
            approval_required_tools=(
                approval_required_tools
                if approval_required_tools is not None
                else _parse_csv_env(
                    "APPROVAL_REQUIRED_TOOLS", "send_wire_transfer,issue_refund,write_ledger"
                )
            ),
        )
        self.audit_log: list[AuditRecord] = []
        self.block_entities = _parse_csv_env("BLOCK_ENTITIES", "US_SSN,SECRET_KEY")
        self.irreversible_entities = _parse_csv_env("IRREVERSIBLE_ENTITIES", "CREDIT_CARD")

    def _validate_upstream_host(self, url: str) -> None:
        parsed = urlparse(url)
        host = parsed.hostname or ""
        if parsed.scheme != "https" or host not in self.allowed_upstream_hosts:
            raise ValueError(
                f"Upstream URL '{url}' violates network egress allowlist: "
                f"{sorted(self.allowed_upstream_hosts)}"
            )


def create_app(state: GatewayState | None = None) -> FastAPI:
    gw = state or GatewayState()
    app = FastAPI(title="PII LLM Proxy", version="0.2.0")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/audit", response_model=list[AuditRecord])
    def get_audit_log() -> list[AuditRecord]:
        return list(gw.audit_log)

    @app.get("/approvals", response_model=list[PendingApproval])
    def list_approvals(pending_only: bool = False) -> list[PendingApproval]:
        return gw.policy.list_approvals(pending_only=pending_only)

    @app.post("/approvals/{approval_id}", response_model=PendingApproval)
    def decide_approval(
        approval_id: str, approve: bool = True, reviewer: str = "security_ops"
    ) -> PendingApproval:
        try:
            decision = gw.policy.decide(approval_id, approve=approve, reviewer=reviewer)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        gw.audit_log.append(
            AuditRecord(
                request_id=decision.request_id,
                redacted_entities={},
                status=f"tool_{decision.status.value}:{decision.tool_name}",
            )
        )
        return decision

    @app.post("/v1/chat/completions")
    async def proxy_chat_completions(request: Request) -> dict[str, Any]:
        # 1. Credential separation: verify sandbox token, never forward client credentials
        if gw.sandbox_token:
            auth_header = request.headers.get("authorization", "")
            expected = f"Bearer {gw.sandbox_token}"
            if not hmac.compare_digest(auth_header, expected):
                raise HTTPException(status_code=401, detail="Invalid sandbox token")

        payload = await request.json()
        req_id = f"req_{uuid4().hex[:8]}"
        session = ScrubSession(
            block_entities=set(gw.block_entities),
            irreversible_entities=set(gw.irreversible_entities),
        )
        scrub_mode = request.headers.get("x-scrub-mode", "pii").lower()
        structure_only = scrub_mode == "structure"

        # 2. Scrub PII (or reduce JSON payloads to schema-only structure) before traffic leaves host
        try:
            scrubbed_payload = gw.scrubber.scrub_chat_payload(
                payload, session, structure_only=structure_only
            )
        except BlockedEntityError as exc:
            gw.audit_log.append(
                AuditRecord(
                    request_id=req_id,
                    redacted_entities=dict(session.entity_counts),
                    status="blocked_pii",
                )
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        # 3. Inject upstream provider key strictly inside the outer proxy boundary
        headers = {"Content-Type": "application/json"}
        if gw.upstream_api_key:
            headers["Authorization"] = f"Bearer {gw.upstream_api_key}"

        async with httpx.AsyncClient(transport=gw.transport, timeout=30.0) as client:
            resp = await client.post(
                f"{gw.upstream_base_url}/chat/completions",
                json=scrubbed_payload,
                headers=headers,
            )

        if resp.status_code >= 400:
            gw.audit_log.append(
                AuditRecord(
                    request_id=req_id,
                    redacted_entities=dict(session.entity_counts),
                    status=f"upstream_error_{resp.status_code}",
                )
            )
            raise HTTPException(status_code=resp.status_code, detail=resp.text)

        # 4. Restore reversible placeholders, then run deterministic tool policy gate
        restored = gw.scrubber.restore_chat_response(resp.json(), session)
        try:
            gated, pending = gw.policy.evaluate_response(req_id, restored)
        except PolicyDeniedError as exc:
            gw.audit_log.append(
                AuditRecord(
                    request_id=req_id,
                    redacted_entities=dict(session.entity_counts),
                    status="policy_denied_tool",
                )
            )
            raise HTTPException(status_code=403, detail=str(exc)) from exc

        status_label = "approval_required" if pending else "forwarded"
        gw.audit_log.append(
            AuditRecord(
                request_id=req_id,
                redacted_entities=dict(session.entity_counts),
                status=status_label,
            )
        )
        return gated

    @app.post("/verify")
    def verify_wire_redaction() -> dict[str, Any]:
        """Self-test checking outbound wire payload across messages, tool_calls, and tool outputs."""
        planted_email = "finance-lead@acme-corp.com"
        planted_phone = "415-555-0199"
        planted_iban = "DE89370400440532013000"

        sample = {
            "model": "gpt-4o-mini",
            "messages": [
                {"role": "user", "content": f"Send invoice summary to {planted_email}"},
                {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": "call_1",
                            "type": "function",
                            "function": {
                                "name": "lookup_vendor",
                                "arguments": f'{{"contact": "{planted_phone}"}}',
                            },
                        }
                    ],
                },
                {"role": "tool", "tool_call_id": "call_1", "content": f"IBAN: {planted_iban}"},
            ],
        }

        session = ScrubSession(block_entities=set(), irreversible_entities=set())
        wire_payload = gw.scrubber.scrub_chat_payload(sample, session)
        wire_str = str(wire_payload)

        leaked = [v for v in (planted_email, planted_phone, planted_iban) if v in wire_str]
        return {
            "passed": len(leaked) == 0,
            "leaked_values": leaked,
            "redacted_entities": session.entity_counts,
            "wire_preview": wire_payload,
        }

    return app


app = create_app()
