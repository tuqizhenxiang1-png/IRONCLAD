"""execution_steps の作成と閉塞。判定は持たない。"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.execution_step import ExecutionStep
from app.services.capability import achieved_capability_for
from app.services.evidence_service import _canonical_bytes


def _now() -> datetime:
    return datetime.now(timezone.utc)


def proposal_hash_for(
    *,
    tool_id: str,
    tool_version: str,
    tool_input: dict[str, Any],
    scope_version: int,
) -> str:
    return hashlib.sha256(
        _canonical_bytes(
            {
                "tool_id": tool_id,
                "tool_version": tool_version,
                "tool_input": tool_input,
                "scope_version": scope_version,
            }
        )
    ).hexdigest()


def tool_input_for(*, method: str, target: Any) -> dict[str, Any]:
    return {
        "method": method,
        "target_url": target.normalized_url,
        "host": target.target_host,
        "port": target.effective_port,
        "path": target.path,
    }


async def insert_step(
    session: AsyncSession,
    *,
    job: Any,
    tool: Any,
    step_index: int,
    method: str,
    target: Any,
    verdict: str,
    reason: str,
    ticket_id: uuid.UUID | None,
    scope_snapshot: dict[str, Any] | None = None,
) -> uuid.UUID:
    now = _now()
    allowed = verdict == "allowed"
    tool_input = tool_input_for(method=method, target=target)
    step = ExecutionStep(
        assessment_id=job.assessment_id,
        scan_job_id=job.id,
        step_index=step_index,
        tool_id=tool.tool_id,
        proposal_hash=proposal_hash_for(
            tool_id=tool.tool_id,
            tool_version=tool.version,
            tool_input=tool_input,
            scope_version=job.scope_version,
        ),
        tool_input=tool_input,
        tier=tool.operation_tier,
        scope_version=job.scope_version,
        scope_snapshot=scope_snapshot,
        state="running" if allowed else "rejected",
        updated_at=now,
        started_at=now if allowed else None,
        finished_at=None if allowed else now,
        ticket_id=ticket_id,
        gate_decision=verdict,
        gate_reason=reason,
        tool_version=tool.version,
        achieved_capability=achieved_capability_for(
            job.granted_capability, tool.required_validation_capability
        ),
    )
    session.add(step)
    await session.flush()
    return step.id


async def insert_awaiting_step(
    session: AsyncSession,
    *,
    job: Any,
    tool: Any,
    step_index: int,
    method: str,
    target: Any,
    reason: str,
    scope_snapshot: dict[str, Any] | None = None,
) -> uuid.UUID:
    """承認待ち（awaiting_approval）ステップを作成する。

    achieved_capability は待機時点の予定値（granted と required の積）を入れ、NULL にしない。
    """
    now = _now()
    tool_input = tool_input_for(method=method, target=target)
    step = ExecutionStep(
        assessment_id=job.assessment_id,
        scan_job_id=job.id,
        step_index=step_index,
        tool_id=tool.tool_id,
        proposal_hash=proposal_hash_for(
            tool_id=tool.tool_id,
            tool_version=tool.version,
            tool_input=tool_input,
            scope_version=job.scope_version,
        ),
        tool_input=tool_input,
        tier=tool.operation_tier,
        scope_version=job.scope_version,
        scope_snapshot=scope_snapshot,
        state="awaiting_approval",
        updated_at=now,
        started_at=None,
        finished_at=None,
        ticket_id=None,
        gate_decision="approval_required",
        gate_reason=reason,
        tool_version=tool.version,
        achieved_capability=achieved_capability_for(
            job.granted_capability, tool.required_validation_capability
        ),
    )
    session.add(step)
    await session.flush()
    return step.id


async def find_approved_step(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
) -> ExecutionStep | None:
    """承認済み・再開待ち（gate_decision='approval_required', state='pending'）の最新ステップを返す。"""
    return await session.scalar(
        select(ExecutionStep)
        .where(
            ExecutionStep.scan_job_id == job_id,
            ExecutionStep.gate_decision == "approval_required",
            ExecutionStep.state == "pending",
        )
        .order_by(ExecutionStep.created_at.desc(), ExecutionStep.id.desc())
        .limit(1)
    )


async def resume_step(
    session: AsyncSession,
    step_id: uuid.UUID,
    *,
    ticket_id: uuid.UUID,
    achieved_capability: str,
) -> None:
    """承認済みステップを running へ合流させる（D39 改: achieved は tool 要求水準）。"""
    await session.execute(
        update(ExecutionStep)
        .where(ExecutionStep.id == step_id)
        .values(
            state="running",
            gate_decision="allowed",
            gate_reason="approval_granted",
            achieved_capability=achieved_capability,
            ticket_id=ticket_id,
            started_at=func.now(),
            updated_at=func.now(),
        )
    )


async def close_step_in_session(
    session: AsyncSession,
    step_id: uuid.UUID,
    *,
    state: str,
    execution_status: str | None = None,
    error_code: str | None = None,
    gate_decision: str | None = None,
    gate_reason: str | None = None,
    analysis_state: str | None = None,
) -> None:
    """呼び出し側のトランザクション内でステップを閉塞する。

    `analysis_state` は解析対象にする場合のみ渡す（NULL のままなら対象外）。
    """
    values: dict[str, Any] = {
        "state": state,
        "execution_status": execution_status,
        "error_code": error_code,
        "finished_at": func.now(),
        "updated_at": func.now(),
    }
    if gate_decision is not None:
        values["gate_decision"] = gate_decision
    if gate_reason is not None:
        values["gate_reason"] = gate_reason
    if analysis_state is not None:
        values["analysis_state"] = analysis_state
    await session.execute(
        update(ExecutionStep).where(ExecutionStep.id == step_id).values(**values)
    )


async def close_step(
    engine: Any,
    step_id: uuid.UUID,
    *,
    state: str,
    execution_status: str | None = None,
    error_code: str | None = None,
) -> None:
    """独立 TX で閉塞する。呼び出し側は失敗を握りつぶしてよい。"""
    async with AsyncSession(engine) as session:
        await close_step_in_session(
            session,
            step_id,
            state=state,
            execution_status=execution_status,
            error_code=error_code,
        )
        await session.commit()


def execution_status_for(outcome: Any, *, cancelled: bool) -> str:
    if cancelled:
        return "cancelled"
    if outcome.status_code is None or outcome.progress < 99:
        return "partial"
    return "success"
