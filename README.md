# pii-llm-proxy

Local OpenAI-compatible PII redaction and agent control-plane proxy with reversible placeholders, credential separation, egress allowlisting, and deterministic tool policy gates.

**Domain:** AI Security · Data Privacy · Agent Governance
**Stack:** Python 3.11+ · FastAPI · HTTPX · Pydantic · Microsoft Presidio (optional)

---

## Why This Exists

Most LLM scrubbers only scan `messages[].content`. In agentic workflows, sensitive data and execution risks emerge across three additional surfaces:
1. `tool_calls[].function.arguments` (JSON payloads emitted by the model);
2. `tool` role outputs (file contents, database rows, and logs resent on subsequent turns);
3. Uncontrolled credential exposure and autonomous execution of high-risk tools.

This proxy sits between a sandboxed agent and any OpenAI-compatible `/v1/chat/completions` endpoint, enforcing deterministic security controls at the boundary.

---

## Key Controls

- **3-Surface PII Scrubbing & Structure-Only Mode:** Redacts PII across `messages`, `tool_calls`, and `tool` outputs; supports `X-Scrub-Mode: structure` to strip all JSON literal values and send schema types only.
- **Credential Separation:** Agents authenticate with `PROXY_SANDBOX_TOKEN`; the real `UPSTREAM_API_KEY` is injected only outside the sandbox boundary.
- **Network Egress Allowlist:** Restricts outbound requests to `ALLOWED_UPSTREAM_HOSTS` over HTTPS.
- **Deterministic Tool Policy & HITL Gate:** Blocks `DENIED_TOOLS` and SQL/shell injection patterns in tool arguments (`403`), and holds `APPROVAL_REQUIRED_TOOLS` in `/approvals` until human sign-off.
- **Wire-Level Verification:** Built-in `/verify` endpoint and `httpx.MockTransport` test suite asserting zero raw PII on the outbound wire.

---

## Quickstart

```bash
pip install -e ".[dev]"
pytest -q
ruff check .
uvicorn pii_gateway.main:app --reload
```

Run the built-in wire verification check against `localhost:8000/verify` via `POST`.

---

## Limitations

- Automated PII detection (regex and NLP models like Presidio) is statistical and never guarantees 100% recall. Pair this proxy with Zero Data Retention (ZDR) agreements and `BLOCK_ENTITIES` policies for high-risk identifiers.
- Uses in-memory stores for `/audit` and `/approvals` for local reproducibility; swap to PostgreSQL for multi-worker production deployments.
