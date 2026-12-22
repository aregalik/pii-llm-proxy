# AGENTS.md

## Engineering Rules
- **No raw PII in logs or outbound tests:** Assert outbound wire payloads directly; never log raw PII values.
- **Credential separation:** Never pass real upstream API keys into sandboxed agent contexts.
- **Deterministic gates over LLM trust:** Tool access, argument injection checks, and egress allowlists must run in deterministic Python code.
- **Small, verifiable changes:** Run `ruff check .` and `pytest -q` before committing.

## Review Checklist
1. Are there any P1 (security/data-leak) or P2 (logic/edge-case) issues?
2. Are new attack surfaces covered by tests in `tests/test_security_probes.py`?
