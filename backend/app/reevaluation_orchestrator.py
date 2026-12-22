"""分析再評価オーケストレーション。

analysis_reevaluations に対する claim・recovery・fencing・終端化・AI 解析・
Finding 永続化を担う。分析専用であり、Dispatcher の呼び出し・新規 Evidence 取得・
scan_jobs.scope の再取得は行わない。Scope は requested_scope_snapshot のみを使う。

import 方向は本モジュール -> app.orchestrator の一方向とする。
"""

from __future__ import annotations

import asyncio
import logging
import uuid

from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.ai.contract import AnalysisClient, AnalysisResult
from app.models.analysis_reevaluation import AnalysisReevaluation
from app.models.evidence import Evidence
from app.models.execution_step import ExecutionStep
from app.models.scan_job import ScanJob
from app.orchestrator import (
    ANALYSIS_ERROR,
    ANALYSIS_TIMEOUT_SECONDS,
    FAILED_COOLDOWN_SECONDS,
    INVALID_OUTPUT,
    MAX_ATTEMPTS,
    RECOVERY_BATCH_LIMIT,
    RUNNING_STALE_SECONDS,
    SCOPE_SNAPSHOT_INVALID,
    SCOPE_VERSION_MISMATCH,
    STALE_ATTEMPT_EXHAUSTED,
    TIMEOUT,
    ScopeVersionMismatchError,
    SnapshotInvalidError,
    _build_request,
    _candidate_for,
    _is_connection_lost,
    _risk_for,
)
from app.services.event_service import append_event
from app.services.finding_service import FindingCandidate, evaluate_finding
from app.services.scope_snapshot import ScopeSnapshot

logger = logging.getLogger(__name__)

# 定数のみを埋め込むため f-string でよい。CAS は 1 文で原子化する。
_REEVAL_CLAIM_SQL = text(
    f"""
    UPDATE analysis_reevaluations
       SET state = 'running',
           attempts = attempts + 1,
           attempt_id = :attempt_id,
           started_at = now(),
           finished_at = NULL,
           error_reason = NULL,
           updated_at = now()
     WHERE id = :reeval_id
       AND attempts < {MAX_ATTEMPTS}
       AND (
            state = 'pending'
         OR (state = 'running'
             AND started_at < now() - interval '{RUNNING_STALE_SECONDS} seconds')
         OR (state = 'failed'
             AND COALESCE(finished_at, started_at)
                 < now() - interval '{FAILED_COOLDOWN_SECONDS} seconds')
       )
    RETURNING attempts
    """
)

# 分岐ごとに上限を掛けてから外側で並べ替える（ソート対象を最大 3*limit 行に抑える）。
_REEVAL_RECOVERY_SQL = text(
    f"""
    (SELECT id, started_at FROM analysis_reevaluations
      WHERE state = 'pending'
        AND attempts < {MAX_ATTEMPTS}
      LIMIT :limit)
    UNION ALL
    (SELECT id, started_at FROM analysis_reevaluations
      WHERE state = 'running'
        AND started_at < now() - interval '{RUNNING_STALE_SECONDS} seconds'
        AND attempts < {MAX_ATTEMPTS}
      ORDER BY started_at LIMIT :limit)
    UNION ALL
    (SELECT id, started_at FROM analysis_reevaluations
      WHERE state = 'failed'
        AND COALESCE(finished_at, started_at)
            < now() - interval '{FAILED_COOLDOWN_SECONDS} seconds'
        AND attempts < {MAX_ATTEMPTS}
      ORDER BY started_at LIMIT :limit)
    ORDER BY 2 NULLS FIRST
    LIMIT :limit
    """
)

_REEVAL_COMPLETE_SQL = text(
    """
    UPDATE analysis_reevaluations
       SET state = 'completed',
           finished_at = now(),
           updated_at = now()
     WHERE id = :reeval_id
    """
)

_REEVAL_FAIL_SQL = text(
    """
    UPDATE analysis_reevaluations
       SET state = 'failed',
           error_reason = :reason,
           finished_at = now(),
           updated_at = now()
     WHERE id = :reeval_id
    """
)

_REEVAL_SKIP_SQL = text(
    """
    UPDATE analysis_reevaluations
       SET state = 'skipped',
           attempt_id = NULL,
           error_reason = :reason,
           finished_at = now(),
           updated_at = now()
     WHERE id = :reeval_id
    """
)

# orchestrator._TERMINATE_STALE_EXHAUSTED_SQL（Stage A-2）の複製パターン。
# 最終試行（attempts >= MAX_ATTEMPTS）が stale 化した行を 1 行ずつ failed 終端化する。
# UPDATE 側の state / attempts 再検査は競合時の防御的チェック。
_TERMINATE_STALE_REEVAL_SQL = text(
    f"""
    WITH stale AS (
        SELECT id
          FROM analysis_reevaluations
         WHERE state = 'running'
           AND attempts >= {MAX_ATTEMPTS}
           AND started_at < now() - interval '{RUNNING_STALE_SECONDS} seconds'
           AND id <> ALL(CAST(:exclude_ids AS uuid[]))
         ORDER BY started_at
         FOR UPDATE SKIP LOCKED
         LIMIT 1
    )
    UPDATE analysis_reevaluations s
       SET state = 'failed',
           attempt_id = NULL,
           error_reason = '{STALE_ATTEMPT_EXHAUSTED}',
           finished_at = now(),
           updated_at = now()
      FROM stale
     WHERE s.id = stale.id
       AND s.state = 'running'
       AND s.attempts >= {MAX_ATTEMPTS}
    RETURNING s.id, s.scan_job_id, s.attempts, s.request_id
    """
)


async def _claim_reevaluation(
    engine: AsyncEngine, reeval_id: uuid.UUID
) -> tuple[uuid.UUID, int] | None:
    """CAS で再評価行の所有権を取る。取れなければ None。"""
    attempt_id = uuid.uuid4()
    async with AsyncSession(engine) as session:
        attempts = await session.scalar(
            _REEVAL_CLAIM_SQL, {"reeval_id": reeval_id, "attempt_id": attempt_id}
        )
        if attempts is None:
            await session.rollback()
            return None
        await session.commit()
    return attempt_id, int(attempts)


async def _lock_fenced_reeval(
    session: AsyncSession, reeval_id: uuid.UUID, attempt_id: uuid.UUID
) -> AnalysisReevaluation | None:
    """FOR UPDATE でロックし、running かつ attempt_id 一致のときだけ行を返す。"""
    reeval = await session.scalar(
        select(AnalysisReevaluation)
        .where(AnalysisReevaluation.id == reeval_id)
        .with_for_update()
    )
    if (
        reeval is None
        or reeval.state != "running"
        or reeval.attempt_id != attempt_id
    ):
        return None
    return reeval


async def _load_reevaluation_context(
    engine: AsyncEngine, reeval_id: uuid.UUID, attempt_id: uuid.UUID
) -> tuple[AnalysisReevaluation, ExecutionStep, list[Evidence], ScopeSnapshot] | None:
    """fenced で再評価コンテキストを読む。DB トランザクションは AI 呼出前に閉じる。

    step.scan_job_id および scan_jobs.scope は使用せず、
    analysis_reevaluations.requested_scope_snapshot のみから Scope を復元する。
    """
    async with AsyncSession(engine) as session:
        reeval = await _lock_fenced_reeval(session, reeval_id, attempt_id)
        if reeval is None:
            return None
        step = await session.scalar(
            select(ExecutionStep).where(ExecutionStep.id == reeval.execution_step_id)
        )
        if step is None:
            raise RuntimeError(f"execution_step missing for reevaluation {reeval_id}")
        evidences = list(
            (
                await session.scalars(
                    select(Evidence)
                    .where(Evidence.execution_step_id == reeval.execution_step_id)
                    .order_by(Evidence.created_at, Evidence.id)
                )
            ).all()
        )
        try:
            scope = ScopeSnapshot.model_validate(reeval.requested_scope_snapshot)
        except Exception as exc:
            raise SnapshotInvalidError(
                f"invalid requested_scope_snapshot on reevaluation {reeval_id}"
            ) from exc
    return reeval, step, evidences, scope


async def _terminate_stale_exhausted_reevaluations(
    engine: AsyncEngine, limit: int
) -> int:
    """最終試行が stale 化した再評価行を 1 行ずつ failed へ終端化する。

    app.orchestrator._terminate_stale_exhausted_steps（Stage A-2）の複製実装。
    対象は running かつ attempts >= MAX_ATTEMPTS かつ started_at が
    RUNNING_STALE_SECONDS 超。attempts は据え置き、attempt_id を NULL にして
    遅延 Worker を fencing で弾き、error_reason に STALE_ATTEMPT_EXHAUSTED を記録する。

    1 行 1 トランザクション。イベント記録失敗時は rollback して当該行を除外し、
    同一ティック内の再選択を防ぐ。行を特定できない段階の例外は再試行せず中断する。

    metadata の attempts は event_metadata の _int_range(1, 3) で検証されるため、
    attempts の CHECK 上限を 4 以上へ広げる際は event_metadata 側も同時に広げること。
    """
    terminated = 0
    excluded: set[uuid.UUID] = set()

    for _ in range(limit):
        reeval_id: uuid.UUID | None = None
        row_known = False
        async with AsyncSession(engine) as session:
            try:
                row = (
                    await session.execute(
                        _TERMINATE_STALE_REEVAL_SQL,
                        {"exclude_ids": [str(u) for u in excluded]},
                    )
                ).first()

                if row is None:
                    return terminated

                reeval_id, scan_job_id, attempts, request_id = row
                row_known = True

                if reeval_id in excluded:  # 保険
                    await session.rollback()
                    continue

                if scan_job_id is not None:
                    fence = await session.scalar(
                        select(ScanJob.fence).where(ScanJob.id == scan_job_id)
                    )
                    await append_event(
                        session,
                        job_id=scan_job_id,
                        event_type="analysis_failed",
                        actor="worker",
                        fence=int(fence or 0),
                        request_id=request_id,
                        metadata={
                            "stage": "analysis",
                            "reason": STALE_ATTEMPT_EXHAUSTED,
                            "attempts": int(attempts),
                            "analysis_reevaluation_id": str(reeval_id),
                        },
                    )

                await session.commit()
                terminated += 1

            except Exception as exc:
                await session.rollback()
                if _is_connection_lost(exc):
                    logger.warning(
                        "reevaluation_stale_terminate_aborted terminated=%d",
                        terminated,
                    )
                    return terminated
                if row_known and reeval_id is not None:
                    excluded.add(reeval_id)
                    logger.exception(
                        "reevaluation_stale_terminate_failed reeval=%s", reeval_id
                    )
                else:
                    logger.exception(
                        "reevaluation_stale_terminate_aborted_no_row terminated=%d",
                        terminated,
                    )
                    return terminated

    logger.warning(
        "reevaluation_stale_terminate_capped terminated=%d limit=%d", terminated, limit
    )
    return terminated


async def _record_reevaluation_skip(
    engine: AsyncEngine,
    reeval_id: uuid.UUID,
    attempt_id: uuid.UUID,
    *,
    request_id: str | None = None,
) -> None:
    """決定論的失敗（SCOPE_SNAPSHOT_INVALID）を fenced で skipped へ終端化する。

    claim 済みのため attempts は 1 進んだ値で残る。据え置きとは claim 後の値に対してである。
    attempts は据え置き、attempt_id を NULL にして遅延 Worker を遮断する。
    失敗しても例外を外へ出さない。
    """
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            reeval = await _lock_fenced_reeval(session, reeval_id, attempt_id)
            if reeval is None:
                await session.rollback()
                return
            effective_request_id = (
                request_id if request_id is not None else reeval.request_id
            )
            await session.execute(
                _REEVAL_SKIP_SQL,
                {"reeval_id": reeval_id, "reason": SCOPE_SNAPSHOT_INVALID},
            )
            fence = await session.scalar(
                select(ScanJob.fence).where(ScanJob.id == reeval.scan_job_id)
            )
            await append_event(
                session,
                job_id=reeval.scan_job_id,
                event_type="analysis_failed",
                actor="worker",
                fence=int(fence or 0),
                request_id=effective_request_id,
                metadata={
                    "stage": "analysis",
                    "reason": SCOPE_SNAPSHOT_INVALID,
                    "attempts": int(reeval.attempts),
                    "analysis_reevaluation_id": str(reeval_id),
                },
            )
            await session.commit()
    except Exception:
        logger.exception("reevaluation_skip_record_failed reeval=%s", reeval_id)


async def _record_reevaluation_failure(
    engine: AsyncEngine,
    reeval_id: uuid.UUID,
    attempt_id: uuid.UUID,
    attempts: int,
    reason: str,
    request_id: str | None = None,
) -> None:
    """通常失敗を fenced で failed へ記録する。attempt_id は保持する。

    失敗しても例外を外へ出さない。
    """
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            reeval = await _lock_fenced_reeval(session, reeval_id, attempt_id)
            if reeval is None:
                await session.rollback()
                return
            effective_request_id = (
                request_id if request_id is not None else reeval.request_id
            )
            await session.execute(
                _REEVAL_FAIL_SQL,
                {"reeval_id": reeval_id, "reason": reason},
            )
            fence = await session.scalar(
                select(ScanJob.fence).where(ScanJob.id == reeval.scan_job_id)
            )
            await append_event(
                session,
                job_id=reeval.scan_job_id,
                event_type="analysis_failed",
                actor="worker",
                fence=int(fence or 0),
                request_id=effective_request_id,
                metadata={
                    "stage": "analysis",
                    "reason": reason,
                    "attempts": int(attempts),
                    "analysis_reevaluation_id": str(reeval_id),
                },
            )
            await session.commit()
    except Exception:
        logger.exception("reevaluation_failure_record_failed reeval=%s", reeval_id)


async def _finalize_reevaluation_success(
    engine: AsyncEngine,
    reeval_id: uuid.UUID,
    attempt_id: uuid.UUID,
    candidates: list[FindingCandidate],
    request_id: str | None = None,
    *,
    actor: str = "worker",
) -> None:
    """fenced で Finding を登録し completed にする。attempt_id は保持する。"""
    async with AsyncSession(engine, expire_on_commit=False) as session:
        reeval = await _lock_fenced_reeval(session, reeval_id, attempt_id)
        if reeval is None:
            await session.rollback()
            return
        effective_request_id = (
            request_id if request_id is not None else reeval.request_id
        )
        for candidate in candidates:
            await evaluate_finding(
                session,
                candidate=candidate,
                actor=actor,
                request_id=effective_request_id,
                commit=False,
            )
        await session.execute(_REEVAL_COMPLETE_SQL, {"reeval_id": reeval_id})
        await session.commit()


async def process_reevaluation(
    engine: AsyncEngine,
    reeval_id: uuid.UUID,
    client: AnalysisClient | None = None,
    request_id: str | None = None,
    *,
    actor: str = "worker",
) -> bool:
    """再評価 1 件を実行する。Claim できなければ False を返す。

    `client` が None のときは SQL を発行せず False（状態・attempts を変えない）。
    AI 呼び出し中は DB セッションを保持しない。
    """
    if client is None:
        return False

    claim = await _claim_reevaluation(engine, reeval_id)
    if claim is None:
        return False
    attempt_id, attempts = claim

    try:
        context = await _load_reevaluation_context(engine, reeval_id, attempt_id)
    except SnapshotInvalidError:
        logger.warning(
            "reevaluation_scope_snapshot_invalid reeval=%s request_id=%s",
            reeval_id,
            request_id,
        )
        await _record_reevaluation_skip(
            engine,
            reeval_id,
            attempt_id,
            request_id=request_id,
        )
        return True
    except ScopeVersionMismatchError:
        logger.warning(
            "reevaluation_scope_version_mismatch reeval=%s request_id=%s",
            reeval_id,
            request_id,
        )
        await _record_reevaluation_failure(
            engine,
            reeval_id,
            attempt_id,
            attempts,
            SCOPE_VERSION_MISMATCH,
            request_id=request_id,
        )
        return True
    except Exception:
        logger.exception("reevaluation_context_failed reeval=%s", reeval_id)
        await _record_reevaluation_failure(
            engine,
            reeval_id,
            attempt_id,
            attempts,
            ANALYSIS_ERROR,
            request_id=request_id,
        )
        return True
    if context is None:
        return True

    reeval, step, evidences, scope = context
    effective_request_id = request_id if request_id is not None else reeval.request_id
    evidence_ids = [evidence.id for evidence in evidences]

    if not evidences:
        # FindingCandidate は evidence 必須。空なら AI を呼ばず completed にする。
        try:
            await _finalize_reevaluation_success(
                engine,
                reeval_id,
                attempt_id,
                [],
                request_id=effective_request_id,
                actor=actor,
            )
        except Exception:
            logger.exception("reevaluation_persist_failed reeval=%s", reeval_id)
            await _record_reevaluation_failure(
                engine,
                reeval_id,
                attempt_id,
                attempts,
                ANALYSIS_ERROR,
                request_id=effective_request_id,
            )
        return True

    request = _build_request(step, evidences, scope)
    try:
        raw = await asyncio.wait_for(
            client.analyze(request), timeout=ANALYSIS_TIMEOUT_SECONDS
        )
        result = AnalysisResult.model_validate(raw)
    except ValidationError:
        await _record_reevaluation_failure(
            engine,
            reeval_id,
            attempt_id,
            attempts,
            INVALID_OUTPUT,
            request_id=effective_request_id,
        )
        return True
    except (TimeoutError, asyncio.TimeoutError):
        await _record_reevaluation_failure(
            engine,
            reeval_id,
            attempt_id,
            attempts,
            TIMEOUT,
            request_id=effective_request_id,
        )
        return True
    except Exception:
        logger.exception("reevaluation_analysis_error reeval=%s", reeval_id)
        await _record_reevaluation_failure(
            engine,
            reeval_id,
            attempt_id,
            attempts,
            ANALYSIS_ERROR,
            request_id=effective_request_id,
        )
        return True

    candidates = [
        _candidate_for(
            step,
            proposed,
            evidence_ids,
            _risk_for(proposed, step, scope, len(evidence_ids)),
            analysis_reevaluation_id=reeval_id,
        )
        for proposed in result.findings
    ]
    try:
        await _finalize_reevaluation_success(
            engine,
            reeval_id,
            attempt_id,
            candidates,
            request_id=effective_request_id,
            actor=actor,
        )
    except Exception:
        logger.exception("reevaluation_persist_failed reeval=%s", reeval_id)
        await _record_reevaluation_failure(
            engine,
            reeval_id,
            attempt_id,
            attempts,
            ANALYSIS_ERROR,
            request_id=effective_request_id,
        )
    return True


async def process_pending_reevaluations(
    engine: AsyncEngine,
    *,
    client: AnalysisClient | None = None,
    limit: int = RECOVERY_BATCH_LIMIT,
) -> int:
    """stale な最終試行を終端化し、続いて再評価の Recovery 候補を 1 件ずつ処理する。

    戻り値は「終端化件数 + 処理件数」。終端化・処理それぞれに limit を適用するため
    最大 2 * limit。
    """
    if client is None:
        return 0

    terminated = await _terminate_stale_exhausted_reevaluations(engine, limit)

    async with AsyncSession(engine) as session:
        reeval_ids = list(
            (await session.scalars(_REEVAL_RECOVERY_SQL, {"limit": limit})).all()
        )
    processed = 0
    for reeval_id in reeval_ids:
        try:
            if await process_reevaluation(engine, reeval_id, client=client):
                processed += 1
        except Exception:
            logger.exception("reevaluation_recovery_step_failed reeval=%s", reeval_id)
    logger.info(
        "reevaluation_recovery terminated=%d processed=%d", terminated, processed
    )
    return terminated + processed
