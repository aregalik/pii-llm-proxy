import json
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from pii_gateway.main import GatewayState, create_app


def test_wire_redaction_and_credential_separation() -> None:
    captured_wire_bodies: list[dict[str, Any]] = []
    captured_auth_headers: list[str] = []

    def mock_upstream(request: httpx.Request) -> httpx.Response:
        captured_auth_headers.append(request.headers.get("authorization", ""))
        body = json.loads(request.content.decode("utf-8"))
        captured_wire_bodies.append(body)

        user_msg = body["messages"][0]["content"]
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl_test",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": f"Processed request for: {user_msg}",
                            "tool_calls": [
                                {
                                    "id": "call_2",
                                    "type": "function",
                                    "function": {
                                        "name": "notify",
                                        "arguments": body["messages"][1]["tool_calls"][0][
                                            "function"
                                        ]["arguments"],
                                    },
                                }
                            ],
                        },
                    }
                ],
            },
        )

    state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        upstream_api_key="real-provider-key-999",
        sandbox_token="sandbox-agent-token-123",
        allowed_upstream_hosts={"mock.upstream"},
        transport=httpx.MockTransport(mock_upstream),
    )
    client = TestClient(create_app(state))

    payload = {
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "user", "content": "Email marie@example.com about invoice #42"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "call_1",
                        "type": "function",
                        "function": {
                            "name": "send_alert",
                            "arguments": '{"to": "marie@example.com", "phone": "212-555-0144"}',
                        },
                    }
                ],
            },
            {
                "role": "tool",
                "tool_call_id": "call_1",
                "content": "Account IBAN DE89370400440532013000 verified.",
            },
        ],
    }

    bad_resp = client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": "Bearer wrong-token"},
    )
    assert bad_resp.status_code == 401

    resp = client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"Authorization": "Bearer sandbox-agent-token-123"},
    )
    assert resp.status_code == 200

    # 1. Credential separation: upstream got real key, never sandbox token
    assert captured_auth_headers == ["Bearer real-provider-key-999"]

    # 2. Verify ZERO raw PII reached the outbound wire
    assert len(captured_wire_bodies) == 1
    wire_text = json.dumps(captured_wire_bodies)
    assert "marie@example.com" not in wire_text
    assert "212-555-0144" not in wire_text
    assert "DE89370400440532013000" not in wire_text

    # 3. Verify client receives restored values
    reply_msg = resp.json()["choices"][0]["message"]
    assert "marie@example.com" in reply_msg["content"]
    restored_args = json.loads(reply_msg["tool_calls"][0]["function"]["arguments"])
    assert restored_args["to"] == "marie@example.com"
    assert restored_args["phone"] == "212-555-0144"

    # 4. Verify audit log stores counts only, never raw PII
    audit = client.get("/audit").json()
    assert len(audit) == 1
    assert audit[0]["status"] == "forwarded"
    assert "marie@example.com" not in json.dumps(audit)


def test_network_egress_allowlist_blocks_unknown_host() -> None:
    with pytest.raises(ValueError, match="allowlist"):
        GatewayState(upstream_base_url="https://evil.attacker.example/v1")


def test_tool_approval_gate_and_denied_tool() -> None:
    def mock_high_risk(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl_gate",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_pay",
                                    "type": "function",
                                    "function": {
                                        "name": "send_wire_transfer",
                                        "arguments": '{"amount": "5000.00"}',
                                    },
                                }
                            ],
                        },
                    }
                ],
            },
        )

    state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        allowed_upstream_hosts={"mock.upstream"},
        transport=httpx.MockTransport(mock_high_risk),
    )
    client = TestClient(create_app(state))

    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Pay vendor"}]},
    )
    assert resp.status_code == 200
    body = resp.json()

    # High-risk tool call is held back from autonomous execution
    assert body["choices"][0]["message"]["tool_calls"] == []
    assert body["x_policy_gate"]["status"] == "approval_required"
    approval_id = body["x_policy_gate"]["pending_approvals"][0]["approval_id"]

    decided = client.post(f"/approvals/{approval_id}?approve=true&reviewer=cfo_lead")
    assert decided.status_code == 200
    assert decided.json()["status"] == "approved"

    def mock_denied(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl_deny",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_bad",
                                    "type": "function",
                                    "function": {"name": "exec_shell", "arguments": "{}"},
                                }
                            ],
                        },
                    }
                ],
            },
        )

    denied_state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        allowed_upstream_hosts={"mock.upstream"},
        transport=httpx.MockTransport(mock_denied),
    )
    denied_client = TestClient(create_app(denied_state))
    denied_resp = denied_client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Run shell"}]},
    )
    assert denied_resp.status_code == 403


def test_structure_only_mode_strips_all_values() -> None:
    captured_wire_bodies: list[dict[str, Any]] = []

    def mock_upstream(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_wire_bodies.append(body)
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl_struct",
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "Schema analyzed."},
                    }
                ],
            },
        )

    state = GatewayState(
        upstream_base_url="https://mock.upstream/v1",
        allowed_upstream_hosts={"mock.upstream"},
        transport=httpx.MockTransport(mock_upstream),
    )
    client = TestClient(create_app(state))

    payload = {
        "model": "gpt-4o-mini",
        "messages": [
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "customer_name": "John Doe",
                        "balance": 14500.75,
                        "is_vip": True,
                        "items": [{"sku": "A-100", "qty": 3}],
                    }
                ),
            }
        ],
    }

    resp = client.post(
        "/v1/chat/completions",
        json=payload,
        headers={"X-Scrub-Mode": "structure"},
    )
    assert resp.status_code == 200

    wire_msg = json.loads(captured_wire_bodies[0]["messages"][0]["content"])
    assert wire_msg == {
        "customer_name": "<str>",
        "balance": "<float>",
        "is_vip": "<bool>",
        "items": [{"sku": "<str>", "qty": "<int>"}],
    }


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

    resp = client.post(
        "/v1/chat/completions",
        json={
            "model": "gpt-4o-mini",
            "messages": [{"role": "user", "content": "My SSN is 123-45-6789"}],
        },
    )
    assert resp.status_code == 400
    assert called is False


def test_verify_endpoint() -> None:
    client = TestClient(create_app())
    res = client.post("/verify").json()
    assert res["passed"] is True
    assert res["leaked_values"] == []
