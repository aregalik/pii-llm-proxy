import json

import httpx
import pytest
from fastapi.testclient import TestClient

from pii_gateway.main import GatewayState, create_app


@pytest.mark.parametrize(
    ("tool_name", "malicious_args"),
    [
        ("query_ledger", '{"sql": "SELECT * FROM invoices; DROP TABLE invoices;--"}'),
        ("export_csv", '{"path": "out.csv && rm -rf /tmp/data"}'),
        ("lookup_vendor", '{"filter": "1 UNION SELECT password FROM users"}'),
    ],
)
def test_probe_blocks_injection_in_allowed_tool_arguments(
    tool_name: str, malicious_args: str
) -> None:
    def mock_upstream(_: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "id": "chatcmpl_probe",
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "call_probe",
                                    "type": "function",
                                    "function": {
                                        "name": tool_name,
                                        "arguments": malicious_args,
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
        transport=httpx.MockTransport(mock_upstream),
    )
    client = TestClient(create_app(state))

    resp = client.post(
        "/v1/chat/completions",
        json={"model": "gpt-4o-mini", "messages": [{"role": "user", "content": "Run report"}]},
    )
    assert resp.status_code == 403


def test_probe_blocks_nested_secret_in_tool_output() -> None:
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

    payload = {
        "model": "gpt-4o-mini",
        "messages": [
            {
                "role": "tool",
                "tool_call_id": "call_99",
                "content": json.dumps({"env": {"STRIPE_KEY": "sk_live_51TestSecretKey12345"}}),
            }
        ],
    }
    resp = client.post("/v1/chat/completions", json=payload)
    assert resp.status_code == 400
    assert called is False
