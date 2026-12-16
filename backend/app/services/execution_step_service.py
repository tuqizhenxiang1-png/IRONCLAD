"""execution_steps の作成と閉塞。判定は持たない。"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, update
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


async def close_step_in_session(
    session: AsyncSession,
    step_id: uuid.UUID,
    *,
    state: str,
    execution_status: str | None = None,
    error_code: str | None = None,
) -> None:
    """呼び出し側のトランザクション内でステップを閉塞する。"""
    await session.execute(
        update(ExecutionStep)
        .where(ExecutionStep.id == step_id)
        .values(
            state=state,
            execution_status=execution_status,
            error_code=error_code,
            finished_at=func.now(),
            updated_at=func.now(),
        )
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
