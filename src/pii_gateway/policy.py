from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, Field


class ApprovalStatus(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class PolicyDeniedError(PermissionError):
    """Raised when an LLM attempts to invoke a strictly denied tool."""


class PendingApproval(BaseModel):
    approval_id: str
    request_id: str
    tool_name: str
    arguments: dict[str, Any] | str
    status: ApprovalStatus = ApprovalStatus.PENDING
    reviewer: str | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    decided_at: datetime | None = None


@dataclass
class ToolPolicyEngine:
    denied_tools: set[str] = field(default_factory=lambda: {"exec_shell", "drop_table"})
    approval_required_tools: set[str] = field(
        default_factory=lambda: {"send_wire_transfer", "issue_refund", "write_ledger"}
    )
    _approvals: dict[str, PendingApproval] = field(default_factory=dict)

    def evaluate_response(
        self, request_id: str, response_body: dict[str, Any]
    ) -> tuple[dict[str, Any], list[PendingApproval]]:
        """Inspect LLM tool_calls before returning them to the agent."""
        choices = response_body.get("choices")
        if not isinstance(choices, list):
            return response_body, []

        gated_response = dict(response_body)
        new_choices: list[dict[str, Any]] = []
        created_approvals: list[PendingApproval] = []
        # Fail closed: never create approvals if any choice contains a denied/malformed call.
        for choice in choices:
            if not isinstance(choice, dict):
                raise PolicyDeniedError("Malformed upstream choice")
            msg = choice.get("message")
            if isinstance(msg, dict) and "tool_calls" in msg:
                calls = msg["tool_calls"]
                if not isinstance(calls, list):
                    raise PolicyDeniedError("Malformed upstream tool_calls")
                for call in calls:
                    fn = call.get("function") if isinstance(call, dict) else None
                    name = fn.get("name") if isinstance(fn, dict) else None
                    if not isinstance(name, str) or not name:
                        raise PolicyDeniedError("Malformed upstream tool call")
                    if name in self.denied_tools:
                        raise PolicyDeniedError(
                            f"Tool '{name}' is blocked by deterministic security policy"
                        )

        for choice in choices:
            ch_copy = dict(choice)
            msg = ch_copy.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list):
                msg_copy = dict(msg)
                allowed_calls: list[dict[str, Any]] = []
                for call in msg["tool_calls"]:
                    fn = call["function"]
                    tool_name = fn["name"]
                    if tool_name in self.approval_required_tools:
                        raw_args = fn.get("arguments", "{}")
                        parsed_args: dict[str, Any] | str
                        if isinstance(raw_args, str):
                            try:
                                parsed = json.loads(raw_args)
                                parsed_args = parsed if isinstance(parsed, dict) else raw_args
                            except json.JSONDecodeError:
                                parsed_args = raw_args
                        elif isinstance(raw_args, dict):
                            parsed_args = raw_args
                        else:
                            parsed_args = str(raw_args)
                        approval = PendingApproval(
                            approval_id=f"apr_{uuid4().hex[:8]}",
                            request_id=request_id,
                            tool_name=tool_name,
                            arguments=parsed_args,
                        )
                        self._approvals[approval.approval_id] = approval
                        created_approvals.append(approval)
                        continue
                    allowed_calls.append(call)
                msg_copy["tool_calls"] = allowed_calls
                if not allowed_calls and msg_copy.get("content") is None:
                    ch_copy["finish_reason"] = "stop"
                ch_copy["message"] = msg_copy
            new_choices.append(ch_copy)

        gated_response["choices"] = new_choices
        if created_approvals:
            gated_response["x_policy_gate"] = {
                "status": "approval_required",
                "pending_approvals": [a.model_dump(mode="json") for a in created_approvals],
            }
        return gated_response, created_approvals

    def decide(self, approval_id: str, approve: bool, reviewer: str) -> PendingApproval:
        if approval_id not in self._approvals:
            raise KeyError(f"Approval {approval_id} not found")
        record = self._approvals[approval_id]
        if record.status != ApprovalStatus.PENDING:
            raise ValueError(f"Approval {approval_id} already decided: {record.status.value}")
        updated = record.model_copy(
            update={
                "status": ApprovalStatus.APPROVED if approve else ApprovalStatus.REJECTED,
                "reviewer": reviewer,
                "decided_at": datetime.now(UTC),
            }
        )
        self._approvals[approval_id] = updated
        return updated

    def list_approvals(self, pending_only: bool = False) -> list[PendingApproval]:
        items = list(self._approvals.values())
        if pending_only:
            return [a for a in items if a.status == ApprovalStatus.PENDING]
        return items
