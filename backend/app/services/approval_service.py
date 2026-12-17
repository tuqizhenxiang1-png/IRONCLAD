"""承認待ちステップの承認・却下サービス（HTTP 非依存）。"""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.execution_step import ExecutionStep
from app.models.scan_job import ScanErrorCode, ScanJob
from app.services.scan_job_service import transition_job


class ApprovalServiceError(Exception):
    """承認サービスの基底例外。"""


class ApprovalStepNotFoundError(ApprovalServiceError):
    """対象ステップが存在しない、または現在組織から不可視。"""


class ApprovalStateError(ApprovalServiceError):
    """対象ステップまたはジョブが承認待ち状態ではない。"""


@dataclass(frozen=True, slots=True)
class ApprovalResult:
    step_id: uuid.UUID
    job_id: uuid.UUID | None
    decision: str
    step_state: str
    job_status: str | None


async def _requeue(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    step_id: uuid.UUID,
    actor: str,
    expected_fence: int,
    request_id: str | None = None,
) -> ScanJob:
    """awaiting_approval のジョブを queued へ戻し requeued_at と承認イベントを記録する。"""
    return await transition_job(
        session,
        job_id=job_id,
        expected_status="awaiting_approval",
        new_status="queued",
        actor=actor,
        expected_fence=expected_fence,
        event_type="approval_decided",
        request_id=request_id,
        metadata={
            "execution_step_id": str(step_id),
            "decision": "approved",
        },
        commit=False,
    )


async def approve_step(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    actor: str = "user",
    request_id: str | None = None,
    commit: bool = False,
) -> ApprovalResult:
    """承認待ちステップを pending へ進め、紐づくジョブを queued へ再投入する。"""
    step = await session.scalar(
        select(ExecutionStep)
        .where(
            ExecutionStep.id == step_id,
            ExecutionStep.assessment_id == assessment_id,
        )
        .with_for_update()
    )
    if step is None:
        raise ApprovalStepNotFoundError(str(step_id))
    if step.state != "awaiting_approval" or step.gate_decision != "approval_required":
        raise ApprovalStateError(
            f"step {step_id} is not awaiting approval (state={step.state})"
        )

    job_id = step.scan_job_id
    await session.execute(
        update(ExecutionStep)
        .where(
            ExecutionStep.id == step_id,
            ExecutionStep.state == "awaiting_approval",
        )
        .values(
            state="pending",
            updated_at=func.now(),
        )
    )

    job_status: str | None = None
    if job_id is not None:
        job_row = (
            await session.execute(
                select(ScanJob.status, ScanJob.fence)
                .where(ScanJob.id == job_id)
                .with_for_update()
            )
        ).first()
        if job_row is None or job_row[0] != "awaiting_approval":
            raise ApprovalStateError(
                f"job {job_id} is not awaiting approval "
                f"(status={job_row[0] if job_row else None})"
            )
        job = await _requeue(
            session,
            job_id=job_id,
            step_id=step_id,
            actor=actor,
            expected_fence=job_row[1],
            request_id=request_id,
        )
        job_status = job.status

    result = ApprovalResult(
        step_id=step_id,
        job_id=job_id,
        decision="approved",
        step_state="pending",
        job_status=job_status,
    )
    if commit:
        await session.commit()
    return result


async def deny_step(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    actor: str = "user",
    request_id: str | None = None,
    commit: bool = False,
) -> ApprovalResult:
    """承認待ちステップを却下し、紐づくジョブを failed（APPROVAL_DENIED）へ終端化する。"""
    step = await session.scalar(
        select(ExecutionStep)
        .where(
            ExecutionStep.id == step_id,
            ExecutionStep.assessment_id == assessment_id,
        )
        .with_for_update()
    )
    if step is None:
        raise ApprovalStepNotFoundError(str(step_id))
    if step.state != "awaiting_approval" or step.gate_decision != "approval_required":
        raise ApprovalStateError(
            f"step {step_id} is not awaiting approval (state={step.state})"
        )

    job_id = step.scan_job_id
    await session.execute(
        update(ExecutionStep)
        .where(
            ExecutionStep.id == step_id,
            ExecutionStep.state == "awaiting_approval",
        )
        .values(
            state="rejected",
            gate_decision="rejected",
            gate_reason="approval_denied",
            finished_at=func.now(),
            updated_at=func.now(),
        )
    )

    job_status: str | None = None
    if job_id is not None:
        job_row = (
            await session.execute(
                select(ScanJob.status, ScanJob.fence)
                .where(ScanJob.id == job_id)
                .with_for_update()
            )
        ).first()
        if job_row is None or job_row[0] != "awaiting_approval":
            raise ApprovalStateError(
                f"job {job_id} is not awaiting approval "
                f"(status={job_row[0] if job_row else None})"
            )
        job = await transition_job(
            session,
            job_id=job_id,
            expected_status="awaiting_approval",
            new_status="failed",
            actor=actor,
            expected_fence=job_row[1],
            event_type="approval_decided",
            error_code=ScanErrorCode.APPROVAL_DENIED.value,
            request_id=request_id,
            metadata={
                "execution_step_id": str(step_id),
                "decision": "denied",
                "error_code": ScanErrorCode.APPROVAL_DENIED.value,
            },
            commit=False,
        )
        job_status = job.status

    result = ApprovalResult(
        step_id=step_id,
        job_id=job_id,
        decision="denied",
        step_state="rejected",
        job_status=job_status,
    )
    if commit:
        await session.commit()
    return result
