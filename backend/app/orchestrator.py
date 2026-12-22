"""解析オーケストレーション。

ExecutionStep 単位で AI 解析を高々 1 回だけ実行し、結果を Finding として永続化する。
所有権は analysis_attempt_id（fencing token）で担保し、旧 Attempt の副作用は全抑止する。
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any

from asyncpg.exceptions import ConnectionDoesNotExistError, InterfaceError
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.ai.contract import (
    AnalysisClient,
    AnalysisRequest,
    AnalysisResult,
    ProposedFinding,
)
from app.models.evidence import Evidence
from app.models.execution_step import ExecutionStep
from app.models.scan_job import ScanJob
from app.services.event_service import append_event
from app.services.finding_service import FindingCandidate, evaluate_finding
from app.services.risk_service import (
    DEFAULT_CVSS_VECTOR,
    InvalidVectorError,
    RiskAssessment,
    assess_risk,
)
from app.services.scope_snapshot import ScopeSnapshot

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
RECOVERY_BATCH_LIMIT = 5
RUNNING_STALE_SECONDS = 120
FAILED_COOLDOWN_SECONDS = 600
ANALYSIS_TIMEOUT_SECONDS = 60.0
BODY_EXCERPT_CHARS = 2_000

INVALID_OUTPUT = "INVALID_OUTPUT"
TIMEOUT = "TIMEOUT"
ANALYSIS_ERROR = "ANALYSIS_ERROR"
SCOPE_VERSION_MISMATCH = "SCOPE_VERSION_MISMATCH"
SCOPE_SNAPSHOT_INVALID = "SCOPE_SNAPSHOT_INVALID"
STALE_ATTEMPT_EXHAUSTED = "STALE_ATTEMPT_EXHAUSTED"


class ScopeVersionMismatchError(RuntimeError):
    """scan_jobs と execution_steps の scope_version が一致しない。

    決定論的な不整合。同一入力で再試行しても解消しない。
    """


class SnapshotInvalidError(RuntimeError):
    """execution_steps.scope_snapshot が復元できない。

    決定論的な不整合。scope モデルの変更などで起こり得る。
    """


# 定数のみを埋め込むため f-string でよい。CAS は 1 文で原子化する。
_CLAIM_SQL = text(
    f"""
    UPDATE execution_steps
       SET analysis_state = 'running',
           analysis_attempts = analysis_attempts + 1,
           analysis_attempt_id = :attempt_id,
           analysis_started_at = now(),
           analysis_finished_at = NULL,
           updated_at = now()
     WHERE id = :step_id
       AND analysis_attempts < {MAX_ATTEMPTS}
       AND (
            analysis_state = 'pending'
         OR (analysis_state = 'running'
             AND analysis_started_at < now() - interval '{RUNNING_STALE_SECONDS} seconds')
         OR (analysis_state = 'failed'
             AND COALESCE(analysis_finished_at, analysis_started_at)
                 < now() - interval '{FAILED_COOLDOWN_SECONDS} seconds')
       )
    RETURNING analysis_attempts
    """
)

# 分岐ごとに上限を掛けてから外側で並べ替える（ソート対象を最大 3*limit 行に抑える）。
_RECOVERY_SQL = text(
    f"""
    (SELECT id, analysis_started_at FROM execution_steps
      WHERE analysis_state = 'pending' LIMIT :limit)
    UNION ALL
    (SELECT id, analysis_started_at FROM execution_steps
      WHERE analysis_state = 'running'
        AND analysis_started_at < now() - interval '{RUNNING_STALE_SECONDS} seconds'
        AND analysis_attempts < {MAX_ATTEMPTS}
      ORDER BY analysis_started_at LIMIT :limit)
    UNION ALL
    (SELECT id, analysis_started_at FROM execution_steps
      WHERE analysis_state = 'failed'
        AND COALESCE(analysis_finished_at, analysis_started_at)
            < now() - interval '{FAILED_COOLDOWN_SECONDS} seconds'
        AND analysis_attempts < {MAX_ATTEMPTS}
      ORDER BY analysis_started_at LIMIT :limit)
    ORDER BY 2 NULLS FIRST
    LIMIT :limit
    """
)

_FAIL_SQL = text(
    """
    UPDATE execution_steps
       SET analysis_state = 'failed',
           analysis_finished_at = now(),
           updated_at = now()
     WHERE id = :step_id
    """
)

_SKIP_SQL = text(
    """
    UPDATE execution_steps
       SET analysis_state = 'skipped',
           analysis_finished_at = now(),
           updated_at = now()
     WHERE id = :step_id
    """
)

_DONE_SQL = text(
    """
    UPDATE execution_steps
       SET analysis_state = 'done',
           analysis_finished_at = now(),
           updated_at = now()
     WHERE id = :step_id
    """
)

# 最終試行（attempts >= MAX_ATTEMPTS）が stale 化した行を 1 行ずつ failed 終端化する。
# UPDATE 側の analysis_state / analysis_attempts 再検査は競合時の防御的チェック。
_TERMINATE_STALE_EXHAUSTED_SQL = text(
    f"""
    WITH stale AS (
        SELECT id
          FROM execution_steps
         WHERE analysis_state = 'running'
           AND analysis_attempts >= {MAX_ATTEMPTS}
           AND analysis_started_at < now() - interval '{RUNNING_STALE_SECONDS} seconds'
           AND id <> ALL(CAST(:exclude_ids AS uuid[]))
         ORDER BY analysis_started_at
         FOR UPDATE SKIP LOCKED
         LIMIT 1
    )
    UPDATE execution_steps s
       SET analysis_state = 'failed',
           analysis_attempt_id = NULL,
           analysis_finished_at = now(),
           updated_at = now()
      FROM stale
     WHERE s.id = stale.id
       AND s.analysis_state = 'running'
       AND s.analysis_attempts >= {MAX_ATTEMPTS}
    RETURNING s.id, s.scan_job_id, s.analysis_attempts
    """
)


def _is_connection_lost(exc: BaseException) -> bool:
    if isinstance(exc, DBAPIError) and exc.connection_invalidated:
        return True
    orig = getattr(exc, "orig", exc)
    return isinstance(orig, (InterfaceError, ConnectionDoesNotExistError))


async def _terminate_stale_exhausted_steps(engine: AsyncEngine, limit: int) -> int:
    """最終試行が stale 化した行を 1 行ずつ failed へ終端化する。

    対象は running かつ attempts >= MAX_ATTEMPTS かつ started_at が
    RUNNING_STALE_SECONDS 超。attempts は据え置き、attempt_id を NULL にして
    遅延 Worker を fencing で弾く。イベントは scan_job_id がある場合のみ記録する。

    1 行 1 トランザクション。イベント記録失敗時は rollback して当該行を除外し、
    同一ティック内の再選択を防ぐ。行を特定できない段階の例外は再試行せず中断する。

    metadata の attempts は event_metadata の _int_range(1, 3) で検証されるため、
    analysis_attempts の CHECK 上限を 4 以上へ広げる際は event_metadata 側も
    同時に広げること。
    """
    terminated = 0
    excluded: set[uuid.UUID] = set()

    for _ in range(limit):
        step_id: uuid.UUID | None = None
        row_known = False
        async with AsyncSession(engine) as session:
            try:
                row = (
                    await session.execute(
                        _TERMINATE_STALE_EXHAUSTED_SQL,
                        {"exclude_ids": [str(u) for u in excluded]},
                    )
                ).first()

                if row is None:
                    return terminated

                step_id, scan_job_id, attempts = row
                row_known = True

                if step_id in excluded:  # 保険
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
                        metadata={
                            "stage": "analysis",
                            "reason": STALE_ATTEMPT_EXHAUSTED,
                            "attempts": int(attempts),
                        },
                    )

                await session.commit()
                terminated += 1

            except Exception as exc:
                await session.rollback()
                if _is_connection_lost(exc):
                    logger.warning("stale_terminate_aborted terminated=%d", terminated)
                    return terminated
                if row_known and step_id is not None:
                    excluded.add(step_id)
                    logger.exception("stale_terminate_failed step=%s", step_id)
                else:
                    logger.exception(
                        "stale_terminate_aborted_no_row terminated=%d", terminated
                    )
                    return terminated

    logger.warning("stale_terminate_capped terminated=%d limit=%d", terminated, limit)
    return terminated


async def _claim(engine: AsyncEngine, step_id: uuid.UUID) -> tuple[uuid.UUID, int] | None:
    """CAS で所有権を取る。取れなければ None。"""
    attempt_id = uuid.uuid4()
    async with AsyncSession(engine) as session:
        attempts = await session.scalar(
            _CLAIM_SQL, {"step_id": step_id, "attempt_id": attempt_id}
        )
        if attempts is None:
            await session.rollback()
            return None
        await session.commit()
    return attempt_id, int(attempts)


async def _lock_fenced(
    session: AsyncSession, step_id: uuid.UUID, attempt_id: uuid.UUID
) -> ExecutionStep | None:
    """FOR UPDATE でロックし、running かつ attempt 一致のときだけ行を返す。"""
    step = await session.scalar(
        select(ExecutionStep).where(ExecutionStep.id == step_id).with_for_update()
    )
    if (
        step is None
        or step.analysis_state != "running"
        or step.analysis_attempt_id != attempt_id
    ):
        return None
    return step


async def _load_context(
    engine: AsyncEngine, step_id: uuid.UUID, scope: ScopeSnapshot | None
) -> tuple[ExecutionStep, list[Evidence], ScopeSnapshot] | None:
    """解析に必要な行を読む。DB トランザクションは AI 呼出前に閉じる。

    snapshot は Recovery の解析専用。実行許可判定には使わない。
    """
    async with AsyncSession(engine) as session:
        step = await session.scalar(
            select(ExecutionStep).where(ExecutionStep.id == step_id)
        )
        if step is None:
            return None
        evidences = list(
            (
                await session.scalars(
                    select(Evidence)
                    .where(Evidence.execution_step_id == step_id)
                    .order_by(Evidence.created_at, Evidence.id)
                )
            ).all()
        )
        resolved = scope
        if resolved is None:
            if step.scope_snapshot is not None:
                try:
                    resolved = ScopeSnapshot.model_validate(step.scope_snapshot)
                except Exception as exc:
                    raise SnapshotInvalidError(
                        f"invalid scope_snapshot on step {step_id}"
                    ) from exc
            else:
                job = await session.scalar(
                    select(ScanJob).where(ScanJob.id == step.scan_job_id)
                )
                if job is None:
                    raise RuntimeError(f"scan_job missing for step {step_id}")
                if job.scope_version != step.scope_version:
                    raise ScopeVersionMismatchError(
                        f"scope_version mismatch step={step.scope_version} "
                        f"job={job.scope_version}"
                    )
                resolved = ScopeSnapshot.model_validate(job.scope)
    return step, evidences, resolved


def _build_request(
    step: ExecutionStep, evidences: list[Evidence], scope: ScopeSnapshot
) -> AnalysisRequest:
    """全 Evidence を 1 つの要求へ集約する。ヘッダは和集合、本文は連結して上限で切る。"""
    headers: dict[str, list[str]] = {}
    bodies: list[str] = []
    url = ""
    status_code: int | None = None
    for evidence in evidences:
        payload: dict[str, Any] = evidence.masked_content or {}
        if not url and payload.get("final_url"):
            url = str(payload["final_url"])
        if status_code is None and payload.get("status_code") is not None:
            status_code = int(payload["status_code"])
        for key, values in (payload.get("response_headers") or {}).items():
            headers.setdefault(key, []).extend(values)
        body = payload.get("response_body")
        if body:
            bodies.append(body)
    tool_input: dict[str, Any] = step.tool_input or {}
    return AnalysisRequest(
        url=url or str(tool_input.get("target_url") or ""),
        method=str(tool_input.get("method") or "GET"),
        status_code=status_code,
        response_headers=headers,
        body_excerpt="\n".join(bodies)[:BODY_EXCERPT_CHARS],
        allowed_ports=tuple(scope.allowed_ports),
    )


async def _record_terminal(
    engine: AsyncEngine,
    step_id: uuid.UUID,
    attempt_id: uuid.UUID,
    attempts: int,
    reason: str,
    *,
    state_sql: Any,
    request_id: str | None = None,
) -> None:
    """fenced で終端状態を記録する。失敗しても例外を外へ出さない。"""
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            step = await _lock_fenced(session, step_id, attempt_id)
            if step is None:
                await session.rollback()
                return
            await session.execute(state_sql, {"step_id": step_id})
            if step.scan_job_id is None:
                await session.commit()
                return
            fence = await session.scalar(
                select(ScanJob.fence).where(ScanJob.id == step.scan_job_id)
            )
            await append_event(
                session,
                job_id=step.scan_job_id,
                event_type="analysis_failed",
                actor="worker",
                fence=int(fence or 0),
                request_id=request_id,
                metadata={
                    "stage": "analysis",
                    "reason": reason,
                    "attempts": attempts,
                },
            )
            await session.commit()
    except Exception:
        logger.exception("analysis_failure_record_failed step=%s", step_id)


async def _record_failure(
    engine: AsyncEngine,
    step_id: uuid.UUID,
    attempt_id: uuid.UUID,
    attempts: int,
    reason: str,
    *,
    request_id: str | None = None,
) -> None:
    """fenced で failed を記録する。"""
    await _record_terminal(
        engine,
        step_id,
        attempt_id,
        attempts,
        reason,
        state_sql=_FAIL_SQL,
        request_id=request_id,
    )


async def _record_skip(
    engine: AsyncEngine,
    step_id: uuid.UUID,
    attempt_id: uuid.UUID,
    attempts: int,
    reason: str,
    *,
    request_id: str | None = None,
) -> None:
    """決定論的な失敗を fenced で skipped に終端化する。再試行しない。"""
    await _record_terminal(
        engine,
        step_id,
        attempt_id,
        attempts,
        reason,
        state_sql=_SKIP_SQL,
        request_id=request_id,
    )


def _risk_for(
    proposed: ProposedFinding,
    step: ExecutionStep,
    scope: ScopeSnapshot,
    evidence_count: int,
) -> RiskAssessment:
    """ベクタ不正時のみ既定ベクタへフォールバックする。"""
    kwargs: dict[str, Any] = {
        "allow_localhost": scope.allow_localhost,
        "allow_private": scope.allow_private,
        "allowed_port_count": len(scope.allowed_ports),
        "evidence_count": evidence_count,
        "execution_status": step.execution_status,
        "achieved_capability": step.achieved_capability,
    }
    vector = proposed.cvss_vector or DEFAULT_CVSS_VECTOR
    try:
        return assess_risk(vector=vector, **kwargs)
    except InvalidVectorError:
        return assess_risk(vector=DEFAULT_CVSS_VECTOR, **kwargs)


def _candidate_for(
    step: ExecutionStep,
    proposed: ProposedFinding,
    evidence_ids: list[uuid.UUID],
    risk: RiskAssessment,
    *,
    analysis_reevaluation_id: uuid.UUID | None = None,
) -> FindingCandidate:
    return FindingCandidate(
        assessment_id=step.assessment_id,
        title=proposed.title,
        description=proposed.description,
        evidence_ids=evidence_ids,
        execution_step_id=step.id,
        analysis_reevaluation_id=analysis_reevaluation_id,
        cwe_id=proposed.cwe_id,
        achieved_capability=step.achieved_capability,
        reference_ids=[proposed.cwe_id],
        cvss=risk.cvss,
        environmental_risk=risk.environmental_risk,
        confidence=risk.confidence,
    )


async def _finalize_success(
    engine: AsyncEngine,
    step_id: uuid.UUID,
    attempt_id: uuid.UUID,
    findings: list[ProposedFinding],
    evidence_ids: list[uuid.UUID],
    *,
    scope: ScopeSnapshot,
    actor: str,
    request_id: str | None,
) -> None:
    """fenced で Finding を登録し done にする。不一致なら何も書かない。"""
    async with AsyncSession(engine, expire_on_commit=False) as session:
        step = await _lock_fenced(session, step_id, attempt_id)
        if step is None:
            await session.rollback()
            return
        for proposed in findings:
            risk = _risk_for(proposed, step, scope, len(evidence_ids))
            await evaluate_finding(
                session,
                candidate=_candidate_for(step, proposed, evidence_ids, risk),
                actor=actor,
                request_id=request_id,
                commit=False,
            )
        await session.execute(_DONE_SQL, {"step_id": step_id})
        await session.commit()


async def analyze_step(
    engine: AsyncEngine,
    step_id: uuid.UUID,
    *,
    scope: ScopeSnapshot | None = None,
    client: AnalysisClient | None = None,
    actor: str = "worker",
    request_id: str | None = None,
) -> bool:
    """1 ステップを解析する。Claim できなければ False を返す。

    `client` が None のときは SQL を発行せず False（状態・attempts を変えない）。
    `scope` が None のときは scan_jobs.scope から復元し、scope_version を照合する。
    """
    if client is None:
        return False

    claim = await _claim(engine, step_id)
    if claim is None:
        return False
    attempt_id, attempts = claim

    try:
        context = await _load_context(engine, step_id, scope)
    except ScopeVersionMismatchError:
        logger.warning(
            "analysis_scope_version_mismatch step=%s request_id=%s",
            step_id,
            request_id,
        )
        await _record_skip(
            engine,
            step_id,
            attempt_id,
            attempts,
            SCOPE_VERSION_MISMATCH,
            request_id=request_id,
        )
        return True
    except SnapshotInvalidError:
        logger.warning(
            "analysis_scope_snapshot_invalid step=%s request_id=%s",
            step_id,
            request_id,
        )
        await _record_skip(
            engine,
            step_id,
            attempt_id,
            attempts,
            SCOPE_SNAPSHOT_INVALID,
            request_id=request_id,
        )
        return True
    except Exception:
        logger.exception("analysis_context_failed step=%s", step_id)
        await _record_failure(
            engine,
            step_id,
            attempt_id,
            attempts,
            ANALYSIS_ERROR,
            request_id=request_id,
        )
        return True
    if context is None:
        return True

    step, evidences, resolved_scope = context
    evidence_ids = [evidence.id for evidence in evidences]

    if not evidences:
        # FindingCandidate は evidence 必須。空なら AI を呼ばず done にする。
        try:
            await _finalize_success(
                engine,
                step_id,
                attempt_id,
                [],
                evidence_ids,
                scope=resolved_scope,
                actor=actor,
                request_id=request_id,
            )
        except Exception:
            logger.exception("analysis_persist_failed step=%s", step_id)
            await _record_failure(
                engine,
                step_id,
                attempt_id,
                attempts,
                ANALYSIS_ERROR,
                request_id=request_id,
            )
        return True

    request = _build_request(step, evidences, resolved_scope)
    try:
        raw = await asyncio.wait_for(
            client.analyze(request), timeout=ANALYSIS_TIMEOUT_SECONDS
        )
        result = AnalysisResult.model_validate(raw)
    except ValidationError:
        await _record_failure(
            engine, step_id, attempt_id, attempts, INVALID_OUTPUT, request_id=request_id
        )
        return True
    except (TimeoutError, asyncio.TimeoutError):
        await _record_failure(
            engine, step_id, attempt_id, attempts, TIMEOUT, request_id=request_id
        )
        return True
    except Exception:
        logger.exception("analysis_error step=%s", step_id)
        await _record_failure(
            engine, step_id, attempt_id, attempts, ANALYSIS_ERROR, request_id=request_id
        )
        return True

    try:
        await _finalize_success(
            engine,
            step_id,
            attempt_id,
            result.findings,
            evidence_ids,
            scope=resolved_scope,
            actor=actor,
            request_id=request_id,
        )
    except Exception:
        # DB 永続化失敗。AI 失敗と区別せず ANALYSIS_ERROR に合流させ、running を残さない。
        logger.exception("analysis_persist_failed step=%s", step_id)
        await _record_failure(
            engine, step_id, attempt_id, attempts, ANALYSIS_ERROR, request_id=request_id
        )
    return True


async def analyze_pending_steps(
    engine: AsyncEngine,
    *,
    client: AnalysisClient | None = None,
    limit: int = RECOVERY_BATCH_LIMIT,
) -> int:
    """stale な最終試行を終端化し、続いて Recovery 候補を 1 件ずつ解析する。

    戻り値は「終端化件数 + 解析件数」。終端化・解析それぞれに limit を適用するため
    最大 2 * limit。limit=1 では終端化 1 件で解析 0 件になり得る。
    """
    if client is None:
        return 0

    terminated = await _terminate_stale_exhausted_steps(engine, limit)

    async with AsyncSession(engine) as session:
        step_ids = list(
            (await session.scalars(_RECOVERY_SQL, {"limit": limit})).all()
        )
    processed = 0
    for step_id in step_ids:
        try:
            if await analyze_step(engine, step_id, scope=None, client=client):
                processed += 1
        except Exception:
            logger.exception("analysis_recovery_step_failed step=%s", step_id)
    logger.info("recovery terminated=%d processed=%d", terminated, processed)
    return terminated + processed
