# pii-llm-proxy

Local OpenAI-compatible PII redaction proxy with reversible placeholders, `tool_calls` and tool-output scrubbing, and HTTP-wire-level tests.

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
pytest -q
ruff check .
uvicorn pii_gateway.main:app --host 127.0.0.1 --port 8000
curl -X POST http://127.0.0.1:8000/verify
```

Set your OpenAI-compatible client's base URL to `http://127.0.0.1:8000/v1`. Never expose this proxy on a public interface without authentication and TLS. API docs: `http://127.0.0.1:8000/docs`.

Environment variables (set locally, never commit real keys):

```text
UPSTREAM_BASE_URL=https://api.openai.com/v1
UPSTREAM_API_KEY=
BLOCK_ENTITIES=US_SSN,SECRET_KEY
IRREVERSIBLE_ENTITIES=CREDIT_CARD
```

## Evidence and limitations

- Tests use `httpx.MockTransport` to intercept the actual outbound request and assert that planted email, phone and IBAN values are absent in messages, tool arguments and tool results. The `/verify` endpoint is only a local scrubber self-test; it does not send an HTTP request.
- Blocking `US_SSN` and `SECRET_KEY` rejects the request before forwarding. `CREDIT_CARD` is irreversibly replaced. Other detected values are restored only in returned choice message content and tool calls.
- **Not production-ready or a guarantee of zero PII leakage.** Regex patterns are incomplete and may produce false positives/negatives; optional Presidio requires separate NLP model installation and integration testing. Sensitive JSON keys and unsupported multimodal content are rejected; binary, images, streaming and arbitrary API routes are unsupported. Unknown identifiers and free-form sensitive data can still escape detection.
- Audit records are in-memory counts only, not a durable or independently verified audit trail. No authentication, access control, rate limiting, secret management, formal compliance certification or ZDR guarantee is provided. Upstream provider retention requires its own agreement and settings.
- The client `Authorization` header is never forwarded; configure `UPSTREAM_API_KEY` locally. Avoid passing credentials and secrets in payload fields that may not match detection rules.
- Do not use for financial or regulated data without a security review, real integration tests and an appropriate data-processing agreement.
