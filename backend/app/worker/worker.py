"""Worker 本体。

Claim Loop と Reaper Loop を 1 プロセスの独立タスクとして動かす。
各ループは独立セッションを持ち、例外を他方へ波及させない。
起動時は Reaper を先行実行してから両ループを開始する。
FastAPI の lifespan には載せない。

スキャン本体は差し替え可能にし、既定はネットワークなしの段階実行（D7=a）。
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import re
import signal
import socket
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any, Final

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app import orchestrator, reevaluation_orchestrator
from app.ai.contract import AnalysisClient
from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.execution import dispatcher
from app.models.scan_job import ScanErrorCode, ScanJob
from app.services import http_scan, stop_control, stop_gate
from app.services.errors import (
    FenceMismatchError,
    InvalidTransitionError,
    JobNotFoundError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    ScanJobServiceError,
    ScopeViolationError,
)
from app.services.evidence_service import record_evidence
from app.services.execution_step_service import (
    close_step,
    close_step_in_session,
    execution_status_for,
)
from app.services.ip_gate import resolve_addresses, verify_resolved_ips
from app.services.reaper import REAPER_BATCH_LIMIT, fail_stale_queued, reap_expired_job
from app.services.scan_job_service import (
    claim_next_job,
    renew_lease,
    transition_job,
    update_progress,
)
from app.services.scope_snapshot import ScopeSnapshot
from app.services.start_gate import RESOLVE_TIMEOUT_SECONDS

logger = logging.getLogger(__name__)

HEARTBEAT_SECONDS: Final[float] = 40.0
IDLE_SLEEP_SECONDS: Final[float] = 1.0
IDLE_SLEEP_MAX_SECONDS: Final[float] = 10.0
REAP_INTERVAL_SECONDS: Final[float] = 15.0
RECOVERY_INTERVAL_SECONDS: Final[float] = 60.0

Updater = Callable[[int, str], Awaitable[None]]
Scanner = Callable[
    [ScanJob, ScopeSnapshot, Updater, asyncio.Event], Awaitable[http_scan.ScanOutcome]
]
Resolver = Callable[[str, int], Awaitable[list[str]]]

_FAIL_CODES: Final[frozenset[str]] = frozenset(m.value for m in ScanErrorCode)

_LOST_LEASE = (
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    FenceMismatchError,
    JobNotFoundError,
    InvalidTransitionError,
)


def _effective_port(job: ScanJob) -> int:
    if job.target_port is not None:
        return job.target_port
    return 443 if job.target_url.startswith("https://") else 80


def _completed_metadata(outcome: http_scan.ScanOutcome) -> dict[str, object]:
    """`scan_completed` の metadata。送信 0 回なら status_code を省く。"""
    metadata: dict[str, object] = {"progress": 100}
    if outcome.status_code is not None:
        metadata["status_code"] = outcome.status_code
        metadata["bytes_read"] = outcome.bytes_read
        metadata["hops"] = outcome.hops
    return metadata


def _evidence_payload(outcome: http_scan.ScanOutcome) -> dict[str, Any]:
    """証拠として保存する最終レスポンスの要約。"""
    return {
        "status_code": outcome.status_code,
        "final_url": outcome.final_url,
        "hops": outcome.hops,
        "elapsed_ms": outcome.elapsed_ms,
        "bytes_read": outcome.bytes_read,
        "response_headers": outcome.response_headers,
        "response_body": outcome.response_body,
        "response_body_encoding": outcome.response_body_encoding,
        "response_truncated": outcome.response_truncated,
    }


class Worker:
    """1 件ずつ claim して実行する。ループ制御は呼び出し側。"""

    def __init__(
        self,
        engine: AsyncEngine,
        *,
        worker_id: str,
        scanner: Scanner | None = None,
        resolver: Resolver = resolve_addresses,
        heartbeat_seconds: float = HEARTBEAT_SECONDS,
        analysis_client: AnalysisClient | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._engine = engine
        self._worker_id = worker_id
        self._gate = stop_gate.StopGate()
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._scanner = scanner or dispatcher.Dispatcher(
            engine, gate=self._gate
        ).run
        self._resolver = resolver
        self._heartbeat_seconds = heartbeat_seconds
        self._analysis_client = analysis_client
        self._clock = clock
        self._last_recovery_at: float | None = None

    def start_heartbeat(self) -> None:
        if self._heartbeat_task is not None and not self._heartbeat_task.done():
            return
        self._gate.start()
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop())
        self._heartbeat_task.add_done_callback(lambda _t: self._gate.mark_dead())

    async def stop_heartbeat(self) -> None:
        task = self._heartbeat_task
        if task is None:
            return
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        self._heartbeat_task = None

    async def _heartbeat_loop(self) -> None:
        try:
            while True:
                try:
                    async with AsyncSession(self._engine) as session:
                        await stop_control.heartbeat(session)
                        await session.commit()
                        snapshot = await stop_control.read_control(session)
                    self._gate.set_blocked(stop_control.is_blocked(snapshot))
                except Exception:
                    self._gate.set_blocked(True)
                self._gate.mark_cycle()
                await asyncio.sleep(stop_control.HEARTBEAT_INTERVAL_SECONDS)
        finally:
            self._gate.mark_dead()

    async def _transition(
        self,
        job_id: uuid.UUID,
        from_status: str,
        to_status: str,
        fence: int,
        *,
        event_type: str,
        metadata: dict[str, object] | None = None,
        progress: int | None = None,
        error_code: str | None = None,
        planned_url_count: int | None = None,
        processed_url_count: int | None = None,
        unreached_url_count: int | None = None,
        evidence: Callable[[AsyncSession], Awaitable[None]] | None = None,
        commit: bool = True,
    ) -> None:
        """ジョブを状態遷移させる。

        `commit=False` のときは呼び出し側（本メソッド）が `session.commit()` する。
        `evidence` は遷移前に同一トランザクションで実行され、失敗時はロールバック
        されて例外が伝播する（`assessment_id` 付きジョブは証拠が取れなければ
        成功しない契約）。
        """
        async with AsyncSession(self._engine, expire_on_commit=False) as session:
            try:
                if evidence is not None:
                    await evidence(session)
                await transition_job(
                    session,
                    job_id=job_id,
                    expected_status=from_status,
                    new_status=to_status,
                    actor="worker",
                    expected_fence=fence,
                    event_type=event_type,
                    lease_owner=self._worker_id,
                    progress=progress,
                    error_code=error_code,
                    metadata=metadata,
                    planned_url_count=planned_url_count,
                    processed_url_count=processed_url_count,
                    unreached_url_count=unreached_url_count,
                    commit=commit,
                )
                if not commit:
                    await session.commit()
            except BaseException:
                if not commit:
                    await session.rollback()
                raise

    async def _is_cancelling(self, job_id: uuid.UUID, fence: int) -> bool:
        """自 Worker が保持するリース上で cancelling へ遷移済みか確認する。"""
        async with AsyncSession(self._engine) as session:
            row = (
                await session.execute(
                    select(ScanJob.status, ScanJob.fence, ScanJob.lease_owner).where(
                        ScanJob.id == job_id
                    )
                )
            ).first()
        return (
            row is not None
            and row[0] == "cancelling"
            and row[1] == fence
            and row[2] == self._worker_id
        )

    async def _finish_cancelled(
        self,
        job_id: uuid.UUID,
        fence: int,
        *,
        progress: int,
        processed: int,
        step_id: uuid.UUID | None = None,
    ) -> None:
        hook: Callable[[AsyncSession], Awaitable[None]] | None = None
        if step_id is not None:

            async def _close(session: AsyncSession) -> None:
                await close_step_in_session(
                    session,
                    step_id,
                    state="failed",
                    execution_status="cancelled",
                )

            hook = _close

        await self._transition(
            job_id,
            "cancelling",
            "cancelled",
            fence,
            event_type="scan_cancelled",
            error_code="USER_CANCELLED",
            metadata={
                "error_code": "USER_CANCELLED",
                "progress": progress,
            },
            planned_url_count=1,
            processed_url_count=processed,
            unreached_url_count=0,
            evidence=hook,
            commit=hook is None,
        )

    def _updater(
        self, job_id: uuid.UUID, fence: int, cancel: asyncio.Event
    ) -> Updater:
        async def update(progress: int, stage: str) -> None:
            try:
                async with AsyncSession(
                    self._engine, expire_on_commit=False
                ) as session:
                    await update_progress(
                        session,
                        job_id=job_id,
                        expected_fence=fence,
                        lease_owner=self._worker_id,
                        progress=progress,
                        stage=stage,
                    )
            except InvalidTransitionError:
                if await self._is_cancelling(job_id, fence):
                    cancel.set()
                    return
                raise

        return update

    async def _heartbeat(
        self,
        job_id: uuid.UUID,
        fence: int,
        cancel: asyncio.Event,
        lease_lost: asyncio.Event,
    ) -> None:
        """リース延長と停止要求の監視を兼ねる。"""
        while True:
            await asyncio.sleep(self._heartbeat_seconds)
            try:
                async with AsyncSession(self._engine, expire_on_commit=False) as session:
                    job = await renew_lease(
                        session,
                        job_id=job_id,
                        expected_fence=fence,
                        lease_owner=self._worker_id,
                    )
            except _LOST_LEASE:
                logger.warning("lease_lost job=%s", job_id)
                lease_lost.set()
                cancel.set()
                return
            if job.status == "cancelling":
                cancel.set()

    async def _process(self, job: ScanJob) -> None:
        scope = ScopeSnapshot.model_validate(job.scope)
        job_id, fence = job.id, job.fence
        cancel = asyncio.Event()
        lease_lost = asyncio.Event()

        started = time.monotonic()
        try:
            async with asyncio.timeout(RESOLVE_TIMEOUT_SECONDS):
                addresses = await self._resolver(
                    job.target_host, _effective_port(job)
                )
            verify_resolved_ips(scope, addresses)
        except (ScopeViolationError, OSError, TimeoutError) as exc:
            logger.info("validation_failed job=%s reason=%s", job_id, type(exc).__name__)
            try:
                await self._transition(
                    job_id,
                    "validating",
                    "failed",
                    fence,
                    event_type="validation_failed",
                    error_code="VALIDATION_FAILED",
                    metadata={"error_code": "VALIDATION_FAILED"},
                    planned_url_count=1,
                    processed_url_count=1,
                    unreached_url_count=1,
                )
            except InvalidTransitionError:
                if not await self._is_cancelling(job_id, fence):
                    raise
                await self._finish_cancelled(job_id, fence, progress=0, processed=0)
            return

        try:
            await self._transition(
                job_id,
                "validating",
                "running",
                fence,
                event_type="validation_passed",
                metadata={
                    "target_host": job.target_host,
                    "duration_ms": int((time.monotonic() - started) * 1000),
                },
            )
        except InvalidTransitionError:
            if not await self._is_cancelling(job_id, fence):
                raise
            await self._finish_cancelled(job_id, fence, progress=0, processed=0)
            return

        heartbeat = asyncio.create_task(
            self._heartbeat(job_id, fence, cancel, lease_lost)
        )
        try:
            outcome = await self._scanner(
                job, scope, self._updater(job_id, fence, cancel), cancel
            )
        except dispatcher.ApprovalRequired:
            logger.info("job_awaiting_approval job=%s", job_id)
            return
        finally:
            heartbeat.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await heartbeat

        if lease_lost.is_set():
            # 終端化は Reaper が行う。ここで遷移すると二重になる。
            if outcome.execution_step_id is not None:
                try:
                    await close_step(
                        self._engine,
                        outcome.execution_step_id,
                        state="failed",
                        execution_status="error",
                        error_code="LEASE_LOST",
                    )
                except Exception:
                    logger.warning(
                        "step_close_failed step=%s",
                        outcome.execution_step_id,
                        exc_info=True,
                    )
            logger.info("lease_lost_skip_finalize job=%s", job_id)
            return

        if outcome.status_code is None and outcome.hops == 0:
            logger.warning("scan_sent_nothing job=%s", job_id)

        # failed は到達不可確定（1/1/1）、送信前キャンセルは打ち切り未確定（1/0/0）で意図的に非対称。
        processed = 1 if outcome.status_code is not None else 0

        if cancel.is_set():
            await self._finish_cancelled(
                job_id,
                fence,
                progress=outcome.progress,
                processed=processed,
                step_id=outcome.execution_step_id,
            )
            return

        assessment_id = job.assessment_id
        step_id = outcome.execution_step_id
        record_ev = assessment_id is not None and outcome.status_code is not None
        exec_status = execution_status_for(outcome, cancelled=False)
        # 解析対象は success かつ assessment 紐づきのステップのみ（Evidence が必ず 1 件以上ある）。
        analysis_pending = (
            step_id is not None
            and assessment_id is not None
            and exec_status == "success"
        )
        hook: Callable[[AsyncSession], Awaitable[None]] | None = None
        if record_ev or step_id is not None:

            async def _record(session: AsyncSession) -> None:
                if record_ev:
                    assert assessment_id is not None
                    await record_evidence(
                        session,
                        assessment_id=assessment_id,
                        kind="http_response",
                        source="http_adapter",
                        payload=_evidence_payload(outcome),
                        execution_step_id=step_id,
                        scan_job_id=job_id,
                        fence=fence,
                    )
                if step_id is not None:
                    await close_step_in_session(
                        session,
                        step_id,
                        state="succeeded",
                        execution_status=exec_status,
                        analysis_state="pending" if analysis_pending else None,
                    )

            hook = _record

        try:
            await self._transition(
                job_id,
                "running",
                "completed",
                fence,
                event_type="scan_completed",
                progress=100,
                metadata=_completed_metadata(outcome),
                planned_url_count=processed,
                processed_url_count=processed,
                unreached_url_count=0,
                evidence=hook,
                commit=False,
            )
        except InvalidTransitionError:
            if not await self._is_cancelling(job_id, fence):
                raise
            await self._transition(
                job_id,
                "cancelling",
                "completed",
                fence,
                event_type="scan_completed",
                progress=100,
                metadata=_completed_metadata(outcome),
                planned_url_count=processed,
                processed_url_count=processed,
                unreached_url_count=0,
                evidence=hook,
                commit=False,
            )

        if analysis_pending and step_id is not None and self._analysis_client is not None:
            try:
                await orchestrator.analyze_step(
                    self._engine,
                    step_id,
                    scope=scope,
                    client=self._analysis_client,
                )
            except Exception:
                logger.exception("analysis_step_failed step=%s", step_id)

    async def _fail_safely(
        self,
        job_id: uuid.UUID,
        fence: int,
        code: str = "SCANNER_ERROR",
        error_message: str | None = None,
    ) -> None:
        """失敗させる。`unreached` は「到達を確認できなかった数」で、実際の到達数ではない。"""
        async with AsyncSession(self._engine) as session:
            row = (
                await session.execute(
                    select(ScanJob.status).where(ScanJob.id == job_id)
                )
            ).first()
            if row is None or row[0] not in ("validating", "running", "cancelling"):
                return
            try:
                await transition_job(
                    session,
                    job_id=job_id,
                    expected_status=row[0],
                    new_status="failed",
                    actor="worker",
                    expected_fence=fence,
                    event_type="scan_failed",
                    lease_owner=self._worker_id,
                    planned_url_count=1,
                    processed_url_count=1,
                    unreached_url_count=1,
                    error_code=code,
                    error_message=error_message[:500] if error_message else None,
                    metadata={"error_code": code},
                    commit=False,
                )
                await session.commit()
            except ScanJobServiceError:
                await session.rollback()

    async def _recover_analysis(self) -> None:
        """未完了解析を拾う。失敗しても通常処理を止めない。"""
        if self._analysis_client is None:
            return
        now = self._clock()
        last = self._last_recovery_at
        if last is not None and now - last < RECOVERY_INTERVAL_SECONDS:
            return
        self._last_recovery_at = now
        try:
            await orchestrator.analyze_pending_steps(
                self._engine, client=self._analysis_client
            )
        except Exception:
            logger.exception("analysis_recovery_failed")
        try:
            await reevaluation_orchestrator.process_pending_reevaluations(
                self._engine, client=self._analysis_client
            )
        except Exception:
            logger.exception("reevaluation_recovery_failed")

    async def run_once(self) -> bool:
        """1 件処理する。対象が無ければ False。"""
        await self._recover_analysis()
        async with AsyncSession(self._engine, expire_on_commit=False) as session:
            job = await claim_next_job(session, worker_id=self._worker_id)
        if job is None:
            return False

        try:
            await self._process(job)
        except http_scan.ScanFailure as exc:
            code = exc.code if exc.code in _FAIL_CODES else "SCANNER_ERROR"
            logger.warning("scan_failed job=%s code=%s", job.id, code)
            await self._fail_safely(job.id, job.fence, code, str(exc))
            return True
        except Exception:
            logger.exception("job_failed job=%s", job.id)
            await self._fail_safely(job.id, job.fence)
        return True

    async def run_forever(self, stop: asyncio.Event) -> None:
        self.start_heartbeat()
        delay = IDLE_SLEEP_SECONDS
        try:
            while not stop.is_set():
                try:
                    worked = await self.run_once()
                except Exception:
                    logger.exception("claim_loop_error")
                    worked = False
                if worked:
                    delay = IDLE_SLEEP_SECONDS
                    continue
                await _sleep_or_stop(stop, delay)
                delay = min(IDLE_SLEEP_MAX_SECONDS, delay * 2)
        finally:
            await self.stop_heartbeat()


async def _sleep_or_stop(stop: asyncio.Event, seconds: float) -> None:
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), timeout=seconds)


async def _reap_batch(engine: AsyncEngine) -> int:
    processed = 0
    async with AsyncSession(engine) as session:
        for _ in range(REAPER_BATCH_LIMIT):
            if await reap_expired_job(session) is None:
                break
            processed += 1
        await fail_stale_queued(session)
    return processed


async def _reaper_loop(engine: AsyncEngine, stop: asyncio.Event) -> None:
    while not stop.is_set():
        await _sleep_or_stop(stop, REAP_INTERVAL_SECONDS)
        if stop.is_set():
            return
        try:
            await _reap_batch(engine)
        except Exception:
            logger.exception("reaper_loop_error")


def _default_worker_id() -> str:
    host = re.sub(r"[^A-Za-z0-9._-]", "-", socket.gethostname())[:48] or "worker"
    return f"{host}-{os.getpid()}-{uuid.uuid4().hex[:4]}"


async def _amain() -> None:
    settings = get_settings()
    engine = create_migration_engine(settings, url=settings.worker_db_url)
    stop = asyncio.Event()
    worker = Worker(engine, worker_id=_default_worker_id())

    loop = asyncio.get_running_loop()
    for name in ("SIGINT", "SIGTERM"):
        value = getattr(signal, name, None)
        if value is None:
            continue
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(value, stop.set)

    try:
        await _reap_batch(engine)
        await asyncio.gather(worker.run_forever(stop), _reaper_loop(engine, stop))
    finally:
        await engine.dispose()


def main() -> int:
    asyncio.run(_amain())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
