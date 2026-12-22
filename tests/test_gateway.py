import json
from typing import Any

import httpx
from fastapi.testclient import TestClient

from pii_gateway.main import GatewayState, create_app
from pii_gateway.scrubber import PiiScrubber, ScrubSession


def test_wire_redaction_and_restoration() -> None:
    captured_wire_bodies: list[dict[str, Any]] = []

    def mock_upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        captured_wire_bodies.append(body)
        user_msg = body["messages"][0]["content"]
        arguments = body["messages"][1]["tool_calls"][0]["function"]["arguments"]
        return httpx.Response(200, json={"id": "chatcmpl_test", "choices": [{
            "index": 0, "message": {"role": "assistant",
                "content": f"Processed request for: {user_msg}",
                "tool_calls": [{"id": "call_2", "type": "function", "function": {
                    "name": "notify", "arguments": arguments,
                }}]},
        }]})

    state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        transport=httpx.MockTransport(mock_upstream),
    )
    client = TestClient(create_app(state))
    payload = {"model": "gpt-4o-mini", "messages": [
        {"role": "user", "content": "Email marie@example.com about invoice #42"},
        {"role": "assistant", "content": None, "tool_calls": [{
            "id": "call_1", "type": "function", "function": {
                "name": "send_alert",
                "arguments": '{"to": "marie@example.com", "phone": "212-555-0144"}',
            },
        }]},
        {"role": "tool", "tool_call_id": "call_1",
         "content": "Account IBAN DE89370400440532013000 verified."},
    ]}
    response = client.post("/v1/chat/completions", json=payload)
    assert response.status_code == 200
    assert len(captured_wire_bodies) == 1
    wire = json.dumps(captured_wire_bodies)
    for value in ("marie@example.com", "212-555-0144", "DE89370400440532013000"):
        assert value not in wire
    assert "marie@example.com" in response.json()["choices"][0]["message"]["content"]
    restored_args = json.loads(response.json()["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"])
    assert restored_args == {"to": "marie@example.com", "phone": "212-555-0144"}
    audit = client.get("/audit").json()
    assert len(audit) == 1
    assert audit[0]["status"] == "forwarded"
    assert "marie@example.com" not in json.dumps(audit)


def test_blocked_entity_never_leaves_host() -> None:
    called = False

    def mock_upstream(_: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        transport=httpx.MockTransport(mock_upstream),
    )
    client = TestClient(create_app(state))
    response = client.post("/v1/chat/completions", json={"model": "test", "messages": [
        {"role": "user", "content": "My SSN is 123-45-6789"},
    ]})
    assert response.status_code == 400
    assert called is False


def test_verify_endpoint() -> None:
    response = TestClient(create_app()).post("/verify")
    assert response.status_code == 200
    assert response.json()["passed"] is True


def test_phone_regex_handles_parenthesized_number() -> None:
    session = ScrubSession()
    scrubbed = PiiScrubber(use_presidio=False).scrub_text(
        "Call (415) 555-0199", session
    )
    assert "(415) 555-0199" not in scrubbed
    assert session.entity_counts.get("PHONE_NUMBER") == 1


def test_multimodal_and_streaming_rejected_before_forwarding() -> None:
    calls: list[httpx.Request] = []

    def mock_upstream(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, json={})

    client = TestClient(create_app(GatewayState(
        upstream_base_url="https://mock.upstream/v1", transport=httpx.MockTransport(mock_upstream)
    )))
    for payload in (
        {"messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]},
        {"stream": True, "messages": [{"role": "user", "content": "hi"}]},
    ):
        assert client.post("/v1/chat/completions", json=payload).status_code == 400
    assert not calls
