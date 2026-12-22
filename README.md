# pii-llm-proxy

Local OpenAI-compatible PII redaction proxy with reversible placeholders, `tool_calls` and tool-output scrubbing, credential separation, upstream host allowlist, and deterministic tool-call gating.

**Domain:** AI Security · Data Privacy · Governance  
**Stack:** Python 3.11+ · FastAPI · HTTPX · Pydantic · Microsoft Presidio (optional)

## Why this exists

In agent workflows sensitive text can appear in messages, function arguments, and tool outputs. This proxy replaces detected values before forwarding a non-streaming `/v1/chat/completions` request and restores reversible placeholders in the response.

```mermaid
flowchart LR
  A[Client / Agent] -->|Prompt and tool data| B[Local PII Proxy]
  B -->|Redacted request| C[Upstream API]
  C -->|Placeholder response| B
  B -->|Locally restored response| A
  B -->|Entity counts only| D[In-memory audit]
```

## Quickstart

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e '.[dev]'
export UPSTREAM_API_KEY='your-provider-key'
export PROXY_SANDBOX_TOKEN='choose-a-local-token'
pytest -q
ruff check .
uvicorn pii_gateway.main:app --host 127.0.0.1 --port 8000
```

In another terminal, with the same sandbox token:

```bash
curl -X POST -H 'Authorization: Bearer choose-a-local-token' http://127.0.0.1:8000/verify
```

Set your OpenAI-compatible client's base URL to `http://127.0.0.1:8000/v1`. Set a nonempty `PROXY_SANDBOX_TOKEN` and send it as `Authorization: Bearer <sandbox-token>` from the agent. This token is not the provider key. Never expose this proxy on a public interface without access controls and TLS. API docs: `http://127.0.0.1:8000/docs`.

Environment variables (set locally, never commit real keys):

```text
UPSTREAM_BASE_URL=https://api.openai.com/v1
UPSTREAM_API_KEY=
PROXY_SANDBOX_TOKEN=
ALLOWED_UPSTREAM_HOSTS=api.openai.com,api.anthropic.com
BLOCK_ENTITIES=US_SSN,SECRET_KEY
IRREVERSIBLE_ENTITIES=CREDIT_CARD
DENIED_TOOLS=exec_shell,drop_table
APPROVAL_REQUIRED_TOOLS=send_wire_transfer,issue_refund,write_ledger
```

## Tool policy

Denied tool calls produce HTTP 403. Approval-required calls are removed from the agent-visible `tool_calls` and reported as `x_policy_gate.pending_approvals`; query `GET /approvals?pending_only=true` and decide through `POST /approvals/{approval_id}?approve=false&reviewer=...` (or `approve=true`). Decisions **do not execute** tools or reinsert withheld calls into the response. `/audit`, `/verify` and `/approvals` use the sandbox token when configured. The approval store and audit log are in-memory only; use a separate trusted reviewer identity and durable store before any production workflow.

## Evidence and limitations

- Tests use `httpx.MockTransport` to intercept the actual outbound request and assert that planted email, phone and IBAN values are absent in messages, tool arguments and tool results. The `/verify` endpoint is only a local scrubber self-test; it does not send an HTTP request.
- Blocking `US_SSN` and `SECRET_KEY` rejects the request before forwarding. `CREDIT_CARD` is irreversibly replaced. Other detected values are restored only in returned choice message content and tool calls.
- **Not production-ready or a guarantee of zero PII leakage.** Regex patterns are incomplete and may produce false positives/negatives; optional Presidio requires separate NLP model installation and integration testing. Sensitive JSON keys and unsupported multimodal content are rejected; binary, images, streaming and arbitrary API routes are unsupported. Unknown identifiers and free-form sensitive data can still escape detection.
- Audit records and approval decisions are in memory, not durable or independently verified. An agent holding the sandbox token can also approve its own calls: **the approval endpoint is not a secure human authorization boundary**. No separate reviewer authentication, rate limiting, secret management, formal compliance certification or ZDR guarantee is provided. Upstream provider retention requires its own agreement and settings.
- The client `Authorization` header is never forwarded; configure `UPSTREAM_API_KEY` locally. Avoid passing credentials and secrets in payload fields that may not match detection rules.
- Do not use for financial or regulated data without a security review, real integration tests and an appropriate data-processing agreement.
