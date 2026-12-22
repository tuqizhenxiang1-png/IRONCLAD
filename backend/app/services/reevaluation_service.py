"""分析再評価の作成・キャンセル・参照サービス（HTTP 非依存）。

トランザクション境界（commit / rollback）は呼び出し側（ルート層）が所有する。
import 方向は本モジュール -> evidence_service / scope_snapshot / models の一方向とする。
"""

from __future__ import annotations

import hashlib
import uuid

from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.analysis_reevaluation import (
    MAX_REEVALUATION_ATTEMPTS,
    MAX_REEVALUATION_SEQ,
    AnalysisReevaluation,
)
from app.models.execution_step import ExecutionStep
from app.models.scan_job import ScanJob
from app.services.errors import (
    ActiveReevaluationExistsError,
    ReevaluationLimitReachedError,
    ReevaluationNotCancellableError,
    ReevaluationNotFoundError,
    ReevaluationRunningError,
    ReevaluationSeqConflictError,
    StepNotReevaluableError,
)
from app.services.evidence_service import _canonical_bytes
from app.services.scope_snapshot import ScopeSnapshot

REQUESTED_BY = "user"  # 認証未実装。導入時はサーバー決定へ移行する。

_ACTIVE_CONSTRAINT = "uq_analysis_reevaluations_active_step"
_SEQ_CONSTRAINT = "uq_analysis_reevaluations_step_seq"
_SEQ_CHECK = "ck_analysis_reevaluations_seq"
_REEVALUABLE_STATES = ("skipped", "failed")


def _constraint_name(exc: IntegrityError) -> str | None:
    """IntegrityError から制約名を取り出す（finding_service._is_assessment_fk と同順）。"""
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    constraint = (
        getattr(orig, "constraint_name", None)
        or getattr(cause, "constraint_name", None)
        or getattr(getattr(orig, "diag", None), "constraint_name", None)
    )
    if constraint is not None:
        return str(constraint)
    msg = str(orig)
    for name in (_ACTIVE_CONSTRAINT, _SEQ_CONSTRAINT, _SEQ_CHECK):
        if name in msg:
            return name
    return None


async def create_reevaluation(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    reason: str,
    request_id: str | None,
) -> AnalysisReevaluation:
    """分析再評価要求を 1 件作成する。commit は呼び出し側が行う。

    execution_steps を FOR UPDATE でロックして reevaluation_seq の採番を直列化し、
    active UNIQUE 競合は DB 制約（flush 時 IntegrityError）で最終防衛する。
    """
    step = await session.scalar(
        select(ExecutionStep)
        .where(
            ExecutionStep.id == step_id,
            ExecutionStep.assessment_id == assessment_id,
        )
        .with_for_update()
    )
    if step is None:
        raise ReevaluationNotFoundError(str(step_id))

    if (
        step.scan_job_id is None
        or step.analysis_state not in _REEVALUABLE_STATES
        or (
            step.analysis_state == "failed"
            and step.analysis_attempts < MAX_REEVALUATION_ATTEMPTS
        )
    ):
        raise StepNotReevaluableError(
            f"step {step_id} is not reevaluable "
            f"(scan_job_id={step.scan_job_id}, state={step.analysis_state}, "
            f"attempts={step.analysis_attempts})"
        )

    job_row = (
        await session.execute(
            select(ScanJob.scope, ScanJob.scope_version).where(
                ScanJob.id == step.scan_job_id
            )
        )
    ).first()
    if job_row is None:
        raise StepNotReevaluableError(f"scan_job {step.scan_job_id} not found")
    job_scope, job_scope_version = job_row

    # ValidationError はそのまま送出し、ルート層で 422 invalid_job_scope へ変換する。
    frozen = ScopeSnapshot.model_validate(job_scope)

    next_seq = await session.scalar(
        select(
            func.coalesce(func.max(AnalysisReevaluation.reevaluation_seq), 0) + 1
        ).where(AnalysisReevaluation.execution_step_id == step_id)
    )
    assert next_seq is not None
    if next_seq > MAX_REEVALUATION_SEQ:
        raise ReevaluationLimitReachedError(str(step_id))

    frozen_dict = frozen.to_json_dict()
    digest = hashlib.sha256(_canonical_bytes(frozen_dict)).hexdigest()

    reeval = AnalysisReevaluation(
        assessment_id=step.assessment_id,
        execution_step_id=step.id,
        scan_job_id=step.scan_job_id,
        reevaluation_seq=int(next_seq),
        state="pending",
        attempts=0,
        requested_by=REQUESTED_BY,
        reason=reason,
        request_id=request_id,
        source_scope_version=step.scope_version,
        source_scope_snapshot=step.scope_snapshot,
        requested_scope_version=job_scope_version,
        requested_scope_origin="job_scope",
        requested_scope_snapshot=frozen_dict,
        requested_scope_hash=digest,
    )
    session.add(reeval)
    try:
        await session.flush()
    except IntegrityError as exc:
        name = _constraint_name(exc)
        if name == _ACTIVE_CONSTRAINT:
            raise ActiveReevaluationExistsError(str(step_id)) from exc
        if name in (_SEQ_CONSTRAINT, _SEQ_CHECK):
            raise ReevaluationSeqConflictError(str(step_id)) from exc
        raise

    await session.refresh(reeval)
    return reeval


async def cancel_reevaluation(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    reeval_id: uuid.UUID,
    cancel_reason: str | None = None,
) -> AnalysisReevaluation:
    """再評価要求をキャンセルする。commit は呼び出し側が行う。

    app_web の UPDATE RLS（p_analysis_reevaluations_web_update）は
    pending / failed(attempts<3) のみを USING で通すため、FOR UPDATE で取得できない場合は
    SELECT 専用 RLS（p_analysis_reevaluations_web_read）で現在状態を確認し、
    404（不存在・親子不一致・他組織）と 409（running / 終端済み）を正確に判別する。
    finished_at / updated_at は BEFORE UPDATE トリガに任せる。
    """
    row = await session.scalar(
        select(AnalysisReevaluation)
        .where(
            AnalysisReevaluation.id == reeval_id,
            AnalysisReevaluation.assessment_id == assessment_id,
            AnalysisReevaluation.execution_step_id == step_id,
        )
        .with_for_update()
    )
    if row is None:
        current = (
            await session.execute(
                select(
                    AnalysisReevaluation.state, AnalysisReevaluation.attempts
                ).where(
                    AnalysisReevaluation.id == reeval_id,
                    AnalysisReevaluation.assessment_id == assessment_id,
                    AnalysisReevaluation.execution_step_id == step_id,
                )
            )
        ).first()
        if current is None:
            raise ReevaluationNotFoundError(str(reeval_id))
        cur_state, cur_attempts = current
        if cur_state == "running":
            raise ReevaluationRunningError(str(reeval_id))
        if not (
            cur_state == "pending"
            or (cur_state == "failed" and cur_attempts < MAX_REEVALUATION_ATTEMPTS)
        ):
            raise ReevaluationNotCancellableError(str(reeval_id))
        # FOR UPDATE 直前に Worker が failed(attempts<3) へ遷移した稀な競合のみ再ロック。
        row = await session.scalar(
            select(AnalysisReevaluation)
            .where(
                AnalysisReevaluation.id == reeval_id,
                AnalysisReevaluation.assessment_id == assessment_id,
                AnalysisReevaluation.execution_step_id == step_id,
            )
            .with_for_update()
        )
        if row is None:
            raise ReevaluationNotCancellableError(str(reeval_id))

    if row.state == "running":
        raise ReevaluationRunningError(str(reeval_id))
    if not (
        row.state == "pending"
        or (row.state == "failed" and row.attempts < MAX_REEVALUATION_ATTEMPTS)
    ):
        raise ReevaluationNotCancellableError(str(reeval_id))

    result = await session.execute(
        text(
            "UPDATE analysis_reevaluations "
            "SET state = 'cancelled', cancelled_by = :by, cancelled_at = now(), "
            "    cancel_reason = :reason "
            "WHERE id = :rid AND assessment_id = :aid AND execution_step_id = :sid "
            "  AND (state = 'pending' OR (state = 'failed' AND attempts < 3)) "
            "RETURNING id"
        ),
        {
            "by": REQUESTED_BY,
            "reason": cancel_reason,
            "rid": reeval_id,
            "aid": assessment_id,
            "sid": step_id,
        },
    )
    if result.scalar() is None:
        raise ReevaluationNotCancellableError(str(reeval_id))

    await session.refresh(row)
    return row


async def list_reevaluations(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
) -> list[AnalysisReevaluation]:
    """ステップ配下の再評価一覧を seq 降順（最大 10 件）で返す。"""
    step_exists = await session.scalar(
        select(ExecutionStep.id).where(
            ExecutionStep.id == step_id,
            ExecutionStep.assessment_id == assessment_id,
        )
    )
    if step_exists is None:
        raise ReevaluationNotFoundError(str(step_id))

    return list(
        (
            await session.scalars(
                select(AnalysisReevaluation)
                .where(
                    AnalysisReevaluation.assessment_id == assessment_id,
                    AnalysisReevaluation.execution_step_id == step_id,
                )
                # 一覧の上限は seq の最大値と同値（1 step あたり最大 10 世代）。
                .order_by(AnalysisReevaluation.reevaluation_seq.desc())
                .limit(MAX_REEVALUATION_SEQ)
            )
        ).all()
    )


async def get_reevaluation(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    reeval_id: uuid.UUID,
) -> AnalysisReevaluation:
    """ステップ配下の再評価詳細を 1 件返す。"""
    row = await session.scalar(
        select(AnalysisReevaluation).where(
            AnalysisReevaluation.id == reeval_id,
            AnalysisReevaluation.assessment_id == assessment_id,
            AnalysisReevaluation.execution_step_id == step_id,
        )
    )
    if row is None:
        raise ReevaluationNotFoundError(str(reeval_id))
    return row
