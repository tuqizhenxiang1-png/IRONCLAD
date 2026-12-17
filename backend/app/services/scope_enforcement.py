"""決定論的なスコープ判定。DB に触らない純粋関数。"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from app.services.capability import GRANT_LEVEL
from app.services.errors import ScopeViolationError
from app.services.registry import ToolSpec


class Verdict(StrEnum):
    ALLOWED = "allowed"
    APPROVAL_REQUIRED = "approval_required"
    REJECTED = "rejected"


class Reason(StrEnum):
    OK = "ok"
    STOPPED = "stopped"
    UNKNOWN_TOOL = "unknown_tool"
    TOOL_DISABLED = "tool_disabled"
    OPERATION_NOT_ALLOWED = "operation_not_allowed"
    METHOD_NOT_ALLOWED = "method_not_allowed"
    SCOPE_VIOLATION = "scope_violation"
    APPROVAL_REQUIRED = "approval_required"


@dataclass(frozen=True, slots=True)
class Decision:
    verdict: Verdict
    reason: Reason
    detail: str | None = None


def evaluate(
    *,
    tool_id: str,
    tool: ToolSpec | None,
    scope: object,
    method: str,
    host: str,
    port: int,
    path: str,
    stopped: bool = False,
    granted_capability: str = "active",
) -> Decision:
    """判定順は固定。未登録 Tool は他の軸より先に落とす。"""
    if stopped:
        return Decision(Verdict.REJECTED, Reason.STOPPED)
    if tool is None:
        return Decision(Verdict.REJECTED, Reason.UNKNOWN_TOOL, tool_id)
    if not tool.enabled:
        return Decision(Verdict.REJECTED, Reason.TOOL_DISABLED, tool_id)
    if tool_id not in scope.allowed_operations:
        return Decision(Verdict.REJECTED, Reason.OPERATION_NOT_ALLOWED, tool_id)
    if method not in scope.allowed_methods:
        return Decision(Verdict.REJECTED, Reason.METHOD_NOT_ALLOWED, method)
    try:
        scope.ensure_allowed(host, port, path)
    except ScopeViolationError as exc:
        return Decision(Verdict.REJECTED, Reason.SCOPE_VIOLATION, str(exc))
    if GRANT_LEVEL.get(tool.required_validation_capability, 0) > GRANT_LEVEL.get(
        granted_capability, 0
    ):
        return Decision(
            Verdict.APPROVAL_REQUIRED,
            Reason.APPROVAL_REQUIRED,
            f"{tool.required_validation_capability}>{granted_capability}",
        )
    return Decision(Verdict.ALLOWED, Reason.OK)
