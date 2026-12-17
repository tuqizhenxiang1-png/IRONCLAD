from __future__ import annotations

from dataclasses import dataclass

import pytest

from app.services.errors import ScopeViolationError
from app.services.registry import ToolSpec
from app.services.scope_enforcement import Reason, Verdict, evaluate


@dataclass
class StubScope:
    allowed_operations: tuple[str, ...] = ("http_fetch",)
    allowed_methods: tuple[str, ...] = ("GET", "HEAD")
    allowed_hosts: tuple[str, ...] = ("example.com",)

    def ensure_allowed(self, host: str, port: int, path: str) -> None:
        if host not in self.allowed_hosts:
            raise ScopeViolationError(f"host not allowed: {host}")


TOOL = ToolSpec(tool_id="http_fetch", operation_tier=1, timeout_ms=5000, enabled=True)


def call(**over):
    args = dict(
        tool_id="http_fetch",
        tool=TOOL,
        scope=StubScope(),
        method="GET",
        host="example.com",
        port=443,
        path="/",
        stopped=False,
    )
    args.update(over)
    return evaluate(**args)


def test_allowed():
    d = call()
    assert (d.verdict, d.reason) == (Verdict.ALLOWED, Reason.OK)


def test_stopped_wins_over_everything():
    d = call(stopped=True, tool=None)
    assert d.reason is Reason.STOPPED


def test_unknown_tool_rejected_first():
    d = call(tool=None, method="POST", host="evil.test")
    assert d.reason is Reason.UNKNOWN_TOOL


def test_disabled_tool_rejected():
    d = call(tool=ToolSpec("http_fetch", 1, 5000, False))
    assert d.reason is Reason.TOOL_DISABLED


def test_operation_not_in_scope():
    d = call(scope=StubScope(allowed_operations=()))
    assert d.reason is Reason.OPERATION_NOT_ALLOWED


def test_method_not_allowed():
    d = call(method="DELETE")
    assert d.reason is Reason.METHOD_NOT_ALLOWED


def test_scope_violation_carries_detail():
    d = call(host="evil.test")
    assert d.reason is Reason.SCOPE_VIOLATION
    assert "evil.test" in (d.detail or "")


def test_decision_is_frozen():
    d = call()
    with pytest.raises(Exception):
        d.verdict = Verdict.REJECTED


@pytest.mark.parametrize(
    ("required", "granted", "expected_verdict", "expected_reason"),
    [
        ("none", "none", Verdict.ALLOWED, Reason.OK),
        ("passive", "none", Verdict.APPROVAL_REQUIRED, Reason.APPROVAL_REQUIRED),
        ("passive", "passive", Verdict.ALLOWED, Reason.OK),
        ("active", "passive", Verdict.APPROVAL_REQUIRED, Reason.APPROVAL_REQUIRED),
        ("active", "active", Verdict.ALLOWED, Reason.OK),
    ],
)
def test_capability_approval_matrix(
    required: str,
    granted: str,
    expected_verdict: Verdict,
    expected_reason: Reason,
):
    tool = ToolSpec(
        tool_id="http_fetch",
        operation_tier=1,
        timeout_ms=5000,
        enabled=True,
        required_validation_capability=required,
    )
    d = call(tool=tool, granted_capability=granted)
    assert (d.verdict, d.reason) == (expected_verdict, expected_reason)


def test_rejection_precedes_approval_required():
    tool = ToolSpec(
        tool_id="http_fetch",
        operation_tier=1,
        timeout_ms=5000,
        enabled=True,
        required_validation_capability="active",
    )
    d = call(tool=tool, host="evil.test", granted_capability="none")
    assert (d.verdict, d.reason) == (Verdict.REJECTED, Reason.SCOPE_VIOLATION)
