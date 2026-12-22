from __future__ import annotations

import json
import re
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
    """Raised when an LLM attempts to invoke a strictly denied tool or dangerous payload."""


_DANGEROUS_ARG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "SQL_INJECTION",
        re.compile(
            r"(?i)\b(?:drop\s+table|truncate\s+table|delete\s+from|union\s+select)\b|;\s*--"
        ),
    ),
    (
        "SHELL_INJECTION",
        re.compile(r"(?:&&|\|\||;)\s*(?:rm\s+-rf|curl\s+|wget\s+|bash\b|sh\b)"),
    ),
)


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
        """Inspect LLM tool_calls deterministically before returning to the sandboxed agent."""
        choices = response_body.get("choices")
        if not isinstance(choices, list):
            return response_body, []

        gated_response = dict(response_body)
        new_choices: list[dict[str, Any]] = []
        created_approvals: list[PendingApproval] = []

        for ch in choices:
            ch_copy = dict(ch)
            msg = ch_copy.get("message")
            if isinstance(msg, dict) and isinstance(msg.get("tool_calls"), list):
                msg_copy = dict(msg)
                allowed_calls: list[dict[str, Any]] = []

                for tc in msg["tool_calls"]:
                    fn = tc.get("function") if isinstance(tc, dict) else None
                    tool_name = fn.get("name", "") if isinstance(fn, dict) else ""

                    if tool_name in self.denied_tools:
                        raise PolicyDeniedError(
                            f"Tool '{tool_name}' is blocked by deterministic security policy"
                        )

                    raw_args = fn.get("arguments", "{}") if isinstance(fn, dict) else "{}"
                    args_str = raw_args if isinstance(raw_args, str) else json.dumps(raw_args)
                    for rule_name, pattern in _DANGEROUS_ARG_PATTERNS:
                        if pattern.search(args_str):
                            raise PolicyDeniedError(
                                f"Tool '{tool_name}' blocked by deterministic rule: {rule_name}"
                            )

                    if tool_name in self.approval_required_tools:
                        parsed_args: dict[str, Any] | str
                        if isinstance(raw_args, str):
                            try:
                                parsed_args = json.loads(raw_args)
                            except json.JSONDecodeError:
                                parsed_args = raw_args
                        else:
                            parsed_args = raw_args

                        approval = PendingApproval(
                            approval_id=f"apr_{uuid4().hex[:8]}",
                            request_id=request_id,
                            tool_name=tool_name,
                            arguments=parsed_args,
                        )
                        self._approvals[approval.approval_id] = approval
                        created_approvals.append(approval)
                        continue

                    allowed_calls.append(tc)

                msg_copy["tool_calls"] = allowed_calls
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
