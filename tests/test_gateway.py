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
        allowed_upstream_hosts={"mock.upstream"},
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
        allowed_upstream_hosts={"mock.upstream"},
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
        upstream_base_url="https://mock.upstream/v1",
        allowed_upstream_hosts={"mock.upstream"}, transport=httpx.MockTransport(mock_upstream)
    )))
    for payload in (
        {"messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}]},
        {"stream": True, "messages": [{"role": "user", "content": "hi"}]},
    ):
        assert client.post("/v1/chat/completions", json=payload).status_code == 400
    assert not calls


def test_credential_separation_and_protected_endpoints() -> None:
    seen: list[httpx.Request] = []

    def upstream(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        allowed_upstream_hosts={"mock.upstream"},
        upstream_api_key="real-provider-key-999",
        sandbox_token="sandbox-agent-token-123",
        transport=httpx.MockTransport(upstream),
    )
    client = TestClient(create_app(state))
    payload = {"messages": [{"role": "user", "content": "hello"}]}
    assert client.post("/v1/chat/completions", json=payload).status_code == 401
    assert client.post("/v1/chat/completions", json=payload,
                       headers={"Authorization": "Bearer wrong"}).status_code == 401
    for path in ("/approvals", "/audit"):
        assert client.get(path).status_code == 401
    assert client.post("/verify").status_code == 401
    assert not seen
    auth = {"Authorization": "Bearer sandbox-agent-token-123"}
    assert client.post("/v1/chat/completions", json=payload, headers=auth).status_code == 200
    assert seen[0].headers["authorization"] == "Bearer real-provider-key-999"
    assert "sandbox-agent-token-123" not in seen[0].content.decode()
    assert client.get("/audit", headers=auth).status_code == 200


def test_upstream_allowlist_rejects_bad_urls() -> None:
    import pytest

    for url in ("http://api.openai.com/v1", "https://evil.example/v1",
                "https://api.openai.com@evil.example/v1",
                "https://api.openai.com:443/v1", "https://api.openai.com/v1?x=1"):
        with pytest.raises(ValueError):
            GatewayState(upstream_base_url=url, allowed_upstream_hosts={"api.openai.com"})


def test_policy_denied_tool_never_returned() -> None:
    def upstream(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant",
            "content": None, "tool_calls": [
                {"function": {"name": "issue_refund", "arguments": "{}"}},
                {"function": {"name": "exec_shell", "arguments": "{}"}},
            ]}}]})

    state = GatewayState(upstream_base_url="https://mock.upstream/v1",
                         allowed_upstream_hosts={"mock.upstream"},
                         transport=httpx.MockTransport(upstream))
    client = TestClient(create_app(state))
    response = client.post("/v1/chat/completions",
                           json={"messages": [{"role": "user", "content": "hello"}]})
    assert response.status_code == 403
    assert client.get("/approvals").json() == []
    assert client.get("/audit").json()[0]["status"] == "policy_denied_tool"


def test_approval_is_held_decided_once_and_audited() -> None:
    def upstream(_: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"role": "assistant",
            "content": None, "tool_calls": [
                {"id": "call_a", "function": {"name": "issue_refund",
                    "arguments": '{"amount":"12.00"}'}},
                {"id": "call_b", "function": {"name": "notify", "arguments": "{}"}},
            ]}, "finish_reason": "tool_calls"}]})

    state = GatewayState(upstream_base_url="https://mock.upstream/v1",
                         allowed_upstream_hosts={"mock.upstream"},
                         transport=httpx.MockTransport(upstream))
    client = TestClient(create_app(state))
    response = client.post("/v1/chat/completions",
                           json={"messages": [{"role": "user", "content": "hello"}]})
    assert response.status_code == 200
    body = response.json()
    assert [c["function"]["name"] for c in body["choices"][0]["message"]["tool_calls"]] == ["notify"]
    approval = body["x_policy_gate"]["pending_approvals"][0]
    assert approval["tool_name"] == "issue_refund"
    assert approval["arguments"] == {"amount": "12.00"}
    assert len(client.get("/approvals?pending_only=true").json()) == 1
    decision = client.post(f"/approvals/{approval['approval_id']}",
                           params={"approve": "false", "reviewer": "reviewer1"})
    assert decision.status_code == 200
    assert decision.json()["status"] == "rejected"
    assert client.get("/approvals?pending_only=true").json() == []
    assert client.post(f"/approvals/{approval['approval_id']}").status_code == 400
    assert client.post("/approvals/not_found").status_code == 404
    assert [r["status"] for r in client.get("/audit").json()] == [
        "approval_required", "tool_rejected:issue_refund"]
