"""ジョブ作成・状態遷移・進捗更新の検証。PostgreSQL 実接続が必要。"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone
from typing import Any

import pytest
from sqlalchemy import select, text

from app.core.config import get_settings
from app.core.org_context import set_org_context
from app.models.assessment import Assessment
from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services import event_service, scan_job_service
from app.services.assessment_service import create_assessment
from app.services.errors import (
    FenceMismatchError,
    HostLockTimeoutError,
    HostQuarantinedError,
    InvalidEventMetadataError,
    InvalidLeaseTtlError,
    InvalidProfileError,
    InvalidTargetUrlError,
    InvalidTransitionError,
    InvalidWorkerIdError,
    JobNotFoundError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    ProgressRegressionError,
    ScopeViolationError,
    TransactionBoundaryError,
)
from app.services.scan_job_service import (
    AssessmentNotFoundError,
    claim_next_job,
    create_job,
    renew_lease,
    request_cancel,
    transition_job,
    update_progress,
)
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from app.services.target_normalizer import normalize_host
from tests.conftest import (
    build_scope,
    create_queued_job,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


WORKER = "worker-1"
OTHER_WORKER = "worker-2"


def _host() -> str:
    return f"t{uuid.uuid4().hex[:12]}.example.com"
async def _set_created_at(
    session: Any, job_id: uuid.UUID, value: datetime
    ) -> None:
    """Claim の順序を実行時刻に依存させないため created_at を固定する。"""
    await session.execute(
        text("UPDATE scan_jobs SET created_at = :value WHERE id = :id"),
        {"value": value, "id": job_id},
    )
    await session.flush()


def _scope(host: str, *, path: str = "/") -> ScopeSnapshot:
    return ScopeSnapshot(
        allowed_hosts=[host],
        allowed_cidrs=["0.0.0.0/0"],
        allowed_ports=[80, 443],
        allowed_paths=[path],
        excluded_hosts=[],
        excluded_cidrs=[],
        excluded_paths=[],
        allow_redirects=True,
        max_redirects=3,
        allowed_methods=["GET", "HEAD"],
        limits=ScopeLimits(
            max_requests=100,
            max_depth=3,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    )


def _job_kwargs(host: str, **overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "target_url": f"https://{host}/",
        "scope": _scope(host),
        "profile": "light",
    }
    base.update(overrides)
    return base


async def _running_job(
    session: Any,
    *,
    progress: int = 0,
    fence: int = 0,
    planned: int = 0,
    processed: int = 0,
    unreached: int = 0,
) -> ScanJob:
    """Claim 未実装のため、running 状態を直接作る。"""
    host = _host()
    job = await create_job(session, **_job_kwargs(host), commit=False)
    await session.execute(
        text(
            "UPDATE scan_jobs SET status = 'running', lease_owner = :w, "
            "lease_expires_at = now() + interval '120 seconds', "
            "fence = :fence, started_at = now(), progress = :progress, "
            "planned_url_count = :planned, processed_url_count = :processed, "
            "unreached_url_count = :unreached "
            "WHERE id = :id"
        ),
        {
            "w": WORKER,
            "id": job.id,
            "fence": fence,
            "progress": progress,
            "planned": planned,
            "processed": processed,
            "unreached": unreached,
        },
    )
    await session.flush()
    await session.refresh(job)
    return job

async def _validating_job(session: Any) -> ScanJob:
    """Claim 未実装のため、validating 状態と有効なリースを直接作る。"""
    host = _host()
    job = await create_job(session, **_job_kwargs(host), commit=False)
    await session.execute(
        text(
            "UPDATE scan_jobs SET status = 'validating', lease_owner = :w, "
            "lease_expires_at = now() + interval '120 seconds', "
            "fence = 0, started_at = now() "
            "WHERE id = :id"
        ),
        {"w": WORKER, "id": job.id},
    )
    await session.flush()
    await session.refresh(job)
    return job


# --- 作成 ---


@pytest.mark.integration
def test_create_job_persists_normalized_host() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_job(session, **_job_kwargs(host, target_url=f"https://{host.upper()}/"))

            assert job.status == "queued"
            assert job.target_host == host
            assert job.fence == 0
            assert job.lease_owner is None
            assert job.lease_expires_at is None
            assert job.started_at is None
            assert job.error_code is None
            await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_records_event() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_job(session, **_job_kwargs(host))
            events = (
                await session.execute(
                    select(ScanJobEvent).where(ScanJobEvent.job_id == job.id)
                )
            ).scalars().all()

            assert len(events) == 1
            event = events[0]
            assert event.event_type == "job_created"
            assert event.actor == "system"
            assert event.fence == 0
            assert event.from_status is None
            assert event.to_status == "queued"
            assert event.event_metadata["target_host"] == host
            await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rejects_quarantined_host() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_job(session, **_job_kwargs(host))
            session.add(
                ScanHostQuarantine(
                    target_host=host, job_id=job.id, reason="LEASE_EXPIRED"
                )
            )
            await session.flush()

            with pytest.raises(HostQuarantinedError):
                await create_job(session, **_job_kwargs(host), commit=False)

            await session.rollback()
            await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rejects_host_outside_scope() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            host = _host()
            with pytest.raises(ScopeViolationError):
                await create_job(
                    session,
                    target_url="https://other.example.com/",
                    scope=_scope(host),
                    profile="light",
                )

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rejects_invalid_profile() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            host = _host()
            with pytest.raises(InvalidProfileError):
                await create_job(session, **_job_kwargs(host, profile="deepest"))

    run_pg(scenario)


# --- 状態遷移 ---


@pytest.mark.integration
def test_claim_transition_rejected() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_job(session, **_job_kwargs(host))
            with pytest.raises(InvalidTransitionError, match="claim"):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="queued",
                    new_status="validating",
                    actor="worker",
                    expected_fence=0,
                )
            await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_validating_to_running() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _validating_job(session)
            assert job.status == "validating"

            returned = await transition_job(
                session,
                job_id=job.id,
                expected_status="validating",
                new_status="running",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
            )

            assert returned.status == "running"
            assert returned.fence == 0

            stored = (
                await session.execute(
                    select(ScanJob.status).where(ScanJob.id == job.id)
                )
            ).scalar_one()
            assert stored == "running"

            event = (
                await session.execute(
                    select(ScanJobEvent).where(
                        ScanJobEvent.job_id == job.id,
                        ScanJobEvent.event_type == "validation_passed",
                    )
                )
            ).scalar_one()
            assert event.from_status == "validating"
            assert event.to_status == "running"
            assert event.fence == 0

            await purge_host(session, job.target_host)

    run_pg(scenario)

@pytest.mark.integration
def test_invalid_transition_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="validating",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_invalid_actor_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(InvalidTransitionError, match="actor"):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="robot",
                    expected_fence=0,
                    lease_owner=WORKER,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_invalid_event_type_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(InvalidTransitionError, match="not allowed"):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                    event_type="job_created",
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_invalid_error_code_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(InvalidTransitionError, match="error_code"):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="failed",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                    error_code="BOOM",
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_requires_error_code() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(InvalidTransitionError, match="error_code"):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="failed",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_terminal_transition_increments_fence_and_keeps_event_fence() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, progress=40)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="completed",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
            )
            assert updated.status == "completed"
            assert updated.fence == 1
            assert updated.progress == 100
            assert updated.lease_owner is None
            assert updated.lease_expires_at is None
            assert updated.finished_at is not None

            event = (
                await session.execute(
                    select(ScanJobEvent).where(
                        ScanJobEvent.job_id == job.id,
                        ScanJobEvent.event_type == "scan_completed",
                    )
                )
            ).scalar_one()
            assert event.fence == 0
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_completed_requires_progress_100() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, progress=40)
            with pytest.raises(InvalidTransitionError, match="progress=100"):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="completed",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=50,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_completed_without_progress_argument_sets_100() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="completed",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
            )
            assert updated.progress == 100
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_non_completed_rejects_progress_100() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(ProgressRegressionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_fence_mismatch_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(FenceMismatchError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    expected_fence=99,
                    lease_owner=WORKER,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_lease_owner_mismatch_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(LeaseOwnerMismatchError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=OTHER_WORKER,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_lease_expired_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            await session.execute(
                text(
                    "UPDATE scan_jobs SET lease_expires_at = now() - interval '1 second' "
                    "WHERE id = :id"
                ),
                {"id": job.id},
            )
            await session.flush()

            with pytest.raises(LeaseExpiredError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_transition_leaves_no_event() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(FenceMismatchError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    expected_fence=99,
                    lease_owner=WORKER,
                )
            events = (
                await session.execute(
                    select(ScanJobEvent.event_type).where(ScanJobEvent.job_id == job.id)
                )
            ).scalars().all()
            assert events == ["job_created"]
            await purge_host(session, job.target_host)

    run_pg(scenario)


# --- 進捗 ---


@pytest.mark.integration
def test_update_progress_records_event() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            updated = await update_progress(
                session,
                job_id=job.id,
                expected_fence=0,
                lease_owner=WORKER,
                progress=40,
                stage="fetch",
            )
            assert updated.progress == 40
            assert updated.current_stage == "fetch"

            event = (
                    await session.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job.id,
                            ScanJobEvent.event_type == "progress_updated",
                        )
                    )
                ).scalar_one()
            assert event.event_metadata == {"progress": 40, "stage": "fetch"}
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_progress_regression_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, progress=50)
            with pytest.raises(ProgressRegressionError):
                await update_progress(
                    session,
                    job_id=job.id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=30,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_progress_100_rejected_by_update_progress() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(ProgressRegressionError):
                await update_progress(
                    session,
                    job_id=job.id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_progress_with_stale_fence_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            with pytest.raises(FenceMismatchError):
                await update_progress(
                    session,
                    job_id=job.id,
                    expected_fence=42,
                    lease_owner=WORKER,
                    progress=10,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_progress_with_expired_lease_rejected() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            await session.execute(
                text(
                    "UPDATE scan_jobs SET lease_expires_at = now() - interval '1 second' "
                    "WHERE id = :id"
                ),
                {"id": job.id},
            )
            await session.flush()

            with pytest.raises(LeaseExpiredError):
                await update_progress(
                    session,
                    job_id=job.id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=10,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


# --- トランザクション境界 ---


@pytest.mark.integration
def test_commit_true_with_existing_transaction_rejected() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            await session.execute(text("SELECT 1"))
            with pytest.raises(TransactionBoundaryError):
                await create_job(session, **_job_kwargs(host), commit=True)
            await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_caller_transaction_is_not_committed() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            await session.execute(text("SELECT 1"))
            await create_job(session, **_job_kwargs(host))
            await session.rollback()

            remaining = (
                await session.execute(
                    select(ScanJob.id).where(ScanJob.target_host == host)
                )
            ).all()
            assert remaining == []
            await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_commit_false_keeps_work_uncommitted() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            await create_job(session, **_job_kwargs(host), commit=False)
            await session.rollback()

            remaining = (
                await session.execute(
                    select(ScanJob.id).where(ScanJob.target_host == host)
                )
            ).all()
            assert remaining == []
            await purge_host(session, host)

    run_pg(scenario)


# --- 同時実行 ---


@pytest.mark.integration
def test_concurrent_progress_does_not_regress() -> None:
    async def scenario() -> None:
        async with pg_session() as setup:
            job = await _running_job(setup)
            host = job.target_host
            await setup.commit()

        barrier = asyncio.Barrier(2)

        async def bump(value: int) -> int:
                async with pg_session() as session:
                    await barrier.wait()
                    try:
                        await update_progress(
                            session,
                            job_id=job.id,
                            expected_fence=0,
                            lease_owner=WORKER,
                            progress=value,
                        )
                        await session.commit()
                        return value
                    except ProgressRegressionError:
                        return -1

        try:
            results = await asyncio.gather(bump(30), bump(70))
            assert 70 in results

            async with pg_session() as check:
                row = await check.get(ScanJob, job.id)
                assert row is not None
                assert row.progress == 70

                values = (
                    await check.execute(
                        select(ScanJobEvent.event_metadata).where(
                            ScanJobEvent.job_id == job.id,
                            ScanJobEvent.event_type == "progress_updated",
                        )
                    )
                ).scalars().all()
                progresses = [item["progress"] for item in values]

                # 成功した更新だけがイベント化される
                assert len(progresses) == sum(1 for r in results if r != -1)
                # 後退して弾かれた更新は行もイベントも残さない
                assert progresses.count(70) == 1
                assert set(progresses) <= {30, 70}
                # 30 が通ったなら 70 も通っている（小さい値が後勝ちしない）
                if 30 in results:
                    assert progresses.count(30) == 1
        finally:
            # 30 が後退で弾かれた回・アサート失敗時も残存させない
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)


@pytest.mark.integration
def test_concurrent_stale_fence_cannot_update() -> None:
    async def scenario() -> None:
        async with pg_session() as setup:
            job = await _running_job(setup)
            host = job.target_host
            await setup.commit()

        barrier = asyncio.Barrier(2)

        async def attempt(fence: int) -> str:
            async with pg_session() as session:
                await barrier.wait()
                try:
                    await update_progress(
                        session,
                        job_id=job.id,
                        expected_fence=fence,
                        lease_owner=WORKER,
                        progress=10,
                    )
                    return "ok"
                except FenceMismatchError:
                    return "stale"

        results = await asyncio.gather(attempt(0), attempt(9))
        assert sorted(results) == ["ok", "stale"]

        async with pg_session() as check:
            await purge_host(check, host)

    run_pg(scenario)


@pytest.mark.integration
def test_transition_returns_fresh_state() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, progress=10)
            stale = job

            returned = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="cancelling",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
                progress=55,
            )

            assert returned.status == "cancelling"
            assert returned.progress == 55
            assert returned.fence == 0
            assert stale.progress == 55
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_update_progress_returns_fresh_state() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)

            returned = await update_progress(
                session,
                job_id=job.id,
                expected_fence=0,
                lease_owner=WORKER,
                progress=25,
                stage="fetch",
            )

            assert returned.progress == 25
            assert returned.current_stage == "fetch"
            assert returned.status == "running"
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_current_stage_is_reflected_in_returned_object() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)

            await update_progress(
                session,
                job_id=job.id,
                expected_fence=0,
                lease_owner=WORKER,
                progress=10,
                stage="resolve",
            )
            returned = await update_progress(
                session,
                job_id=job.id,
                expected_fence=0,
                lease_owner=WORKER,
                progress=20,
                stage="analyze",
            )

            assert returned.current_stage == "analyze"
            await purge_host(session, job.target_host)

    run_pg(scenario)
# --- Claim ---


@pytest.mark.integration
def test_claim_next_job_claims_queued_job() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            claimed = await claim_next_job(
                session, worker_id=WORKER, target_host=job.target_host
            )
            assert claimed is not None
            assert claimed.id == job.id
            assert claimed.status == "validating"
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_sets_lease_expiry_from_db_clock() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            claimed = await claim_next_job(
                session,
                worker_id=WORKER,
                lease_ttl_seconds=60,
                target_host=job.target_host,
            )
            assert claimed is not None
            assert claimed.lease_owner == WORKER
            assert claimed.lease_expires_at is not None
            assert claimed.started_at is not None
            remaining = (
                await session.execute(
                    text(
                        "SELECT EXTRACT(EPOCH FROM lease_expires_at - now()) "
                        "FROM scan_jobs WHERE id = :id"
                    ),
                    {"id": job.id},
                )
            ).scalar_one()
            assert 55 <= float(remaining) <= 65
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_increments_fence() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            assert job.fence == 0
            claimed = await claim_next_job(
                session, worker_id=WORKER, target_host=job.target_host
            )
            assert claimed is not None
            assert claimed.fence == 1
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_increments_row_version() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            assert job.row_version == 0
            claimed = await claim_next_job(
                session, worker_id=WORKER, target_host=job.target_host
            )
            assert claimed is not None
            assert claimed.row_version == 1
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_records_lease_and_validation_events() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            await claim_next_job(session, worker_id=WORKER, target_host=job.target_host)

            types = (
                await session.execute(
                    select(ScanJobEvent.event_type).where(ScanJobEvent.job_id == job.id)
                )
            ).scalars().all()
            assert len(types) == 3
            assert types.count("job_created") == 1
            assert types.count("lease_acquired") == 1
            assert types.count("validation_started") == 1

            acquired = (
                await session.execute(
                    select(ScanJobEvent).where(
                        ScanJobEvent.job_id == job.id,
                        ScanJobEvent.event_type == "lease_acquired",
                    )
                )
            ).scalar_one()
            assert acquired.from_status == "queued"
            assert acquired.to_status == "validating"
            assert acquired.actor == "worker"
            assert acquired.fence == 1
            assert acquired.event_metadata == {"worker": WORKER, "fence": 1}

            started = (
                await session.execute(
                    select(ScanJobEvent).where(
                        ScanJobEvent.job_id == job.id,
                        ScanJobEvent.event_type == "validation_started",
                    )
                )
            ).scalar_one()
            assert started.from_status == "validating"
            assert started.to_status == "validating"
            assert started.actor == "worker"
            assert started.fence == 1
            assert started.event_metadata == {"target_host": job.target_host}

            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_skips_non_queued_job() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            await session.execute(
                text("UPDATE scan_jobs SET status = 'running' WHERE id = :id"),
                {"id": job.id},
            )
            await session.flush()
            assert (
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job.target_host
                )
                is None
            )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_skips_already_leased_job() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            await session.execute(
                text(
                    "UPDATE scan_jobs SET lease_owner = :w, "
                    "lease_expires_at = now() + interval '60 seconds' WHERE id = :id"
                ),
                {"w": OTHER_WORKER, "id": job.id},
            )
            await session.flush()
            assert (
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job.target_host
                )
                is None
            )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_skips_quarantined_host() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            blocked = await create_queued_job(session)
            session.add(
                ScanHostQuarantine(
                    target_host=blocked.target_host,
                    job_id=blocked.id,
                    reason="LEASE_EXPIRED",
                )
            )
            await session.flush()
            assert (
                await claim_next_job(
                    session, worker_id=WORKER, target_host=blocked.target_host
                )
                is None
            )
            await purge_host(session, blocked.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_ignores_quarantined_oldest_job() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            blocked = await create_queued_job(session)
            await _set_created_at(
                session, blocked.id, datetime(1960, 1, 1, tzinfo=timezone.utc)
            )

            session.add(
                ScanHostQuarantine(
                    target_host=blocked.target_host,
                    job_id=blocked.id,
                    reason="LEASE_EXPIRED",
                )
            )
            await session.flush()

            healthy = await create_queued_job(session)
            await _set_created_at(
                session, healthy.id, datetime(1960, 1, 2, tzinfo=timezone.utc)
            )

            older = (
                await session.execute(
                    select(ScanJob.id)
                    .where(
                        ScanJob.status == "queued",
                        ScanJob.lease_owner.is_(None),
                        ScanJob.id != blocked.id,
                        ScanJob.id != healthy.id,
                        ScanJob.created_at < text("TIMESTAMPTZ '1960-01-02'"),
                    )
                )
            ).scalars().all()
            assert older == [], f"より古い queued ジョブが残留している: {older}"

            claimed = await claim_next_job(session, worker_id=WORKER)
            assert claimed is not None
            assert claimed.id == healthy.id

            await purge_host(session, blocked.target_host)
            await purge_host(session, healthy.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_filters_by_target_host() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            first = await create_queued_job(session, oldest=True)
            second = await create_queued_job(session)

            claimed = await claim_next_job(
                session, worker_id=WORKER, target_host=second.target_host
            )
            assert claimed is not None
            assert claimed.id == second.id

            await purge_host(session, first.target_host)
            await purge_host(session, second.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_without_target_host_uses_oldest() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            oldest = await create_queued_job(session, oldest=True)
            later = await create_queued_job(session)

            claimed = await claim_next_job(session, worker_id=WORKER)
            assert claimed is not None
            assert claimed.id == oldest.id
            assert claimed.target_host == oldest.target_host

            await purge_host(session, oldest.target_host)
            await purge_host(session, later.target_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("worker_id", ["", "a" * 65, "bad id", "bad/id", None, 123])
def test_claim_rejects_invalid_worker_id(worker_id: Any) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(InvalidWorkerIdError):
                await claim_next_job(session, worker_id=worker_id)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("ttl", [0, 3601, -1, True, False, "60", 12.0, None])
def test_claim_rejects_invalid_ttl(ttl: Any) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(InvalidLeaseTtlError):
                await claim_next_job(session, worker_id=WORKER, lease_ttl_seconds=ttl)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("ttl", [1, 3600])
def test_claim_accepts_ttl_bounds(ttl: int) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            claimed = await claim_next_job(
                session, worker_id=WORKER, lease_ttl_seconds=ttl, target_host=job.target_host
            )
            assert claimed is not None
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    "host",
    [
        "https://example.com",
        "https://example.com/",
        "user@example.com",
        "example.com:8443",
        "example.com/p",
        "example.com?a=1",
        "example.com#f",
        "exa mple.com",
        "-bad.com",
        "bad-.com",
        "a..b",
        "example.com..",
        "[::1]:80",
        "[::1",
        "::1]",
        "xn--",
        "a_b.example.com",
        "",
        "   ",
        123,
    ],
)
def test_claim_rejects_invalid_target_host(host: Any) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            with pytest.raises(InvalidTargetUrlError):
                await claim_next_job(session, worker_id=WORKER, target_host=host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    "raw",
    [
        "EXAMPLE.COM",
        "例え.jp",
        "192.0.2.10",
        "::1",
        "[::1]",
        "::1:80",
        "2001:DB8::1",
        "example.com.",
    ],
)
def test_claim_accepts_valid_target_host(raw: str) -> None:
    async def scenario() -> None:
        expected = normalize_host(raw)
        async with pg_session() as session:
            job = await create_queued_job(session, host=expected)
            claimed = await claim_next_job(session, worker_id=WORKER, target_host=raw)
            assert claimed is not None
            assert claimed.target_host == expected
            await purge_host(session, expected)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_propagates_host_lock_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    async def boom(session: Any, target_host: str, **kwargs: Any) -> None:
        raise HostLockTimeoutError(target_host)

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            monkeypatch.setattr(scan_job_service, "acquire_host_lock", boom)

            with pytest.raises(HostLockTimeoutError):
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job.target_host
                )

            stored = (
                await session.execute(
                    select(ScanJob.status, ScanJob.lease_owner, ScanJob.fence).where(
                        ScanJob.id == job.id
                    )
                )
            ).one()
            assert stored == ("queued", None, 0)
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_select_guard_excludes_quarantined_job(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """候補 SELECT の NOT EXISTS で弾かれ、早期 return する経路。"""

    async def never_quarantined(session: Any, target_host: str) -> bool:
        return False

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            session.add(
                ScanHostQuarantine(
                    target_host=job.target_host, job_id=job.id, reason="LEASE_EXPIRED"
                )
            )
            await session.flush()
            monkeypatch.setattr(
                scan_job_service, "_is_host_quarantined", never_quarantined
            )

            assert (
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job.target_host
                )
                is None
            )

            stored = (
                await session.execute(
                    select(
                        ScanJob.status,
                        ScanJob.lease_owner,
                        ScanJob.fence,
                        ScanJob.row_version,
                    ).where(ScanJob.id == job.id)
                )
            ).one()
            assert stored == ("queued", None, 0, 0)

            types = (
                await session.execute(
                    select(ScanJobEvent.event_type).where(ScanJobEvent.job_id == job.id)
                )
            ).scalars().all()
            assert types == ["job_created"]
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_update_zero_rows_leaves_job_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SELECT 後・UPDATE 前に隔離行が入り、UPDATE が 0 件になる経路。"""
    job_id_holder: list[uuid.UUID] = []

    async def insert_quarantine(session: Any, target_host: str, **kwargs: Any) -> None:
        session.add(
            ScanHostQuarantine(
                target_host=target_host, job_id=job_id_holder[0], reason="LEASE_EXPIRED"
            )
        )
        await session.flush()

    async def never_quarantined(session: Any, target_host: str) -> bool:
        return False

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            job_id_holder.append(job.id)

            monkeypatch.setattr(scan_job_service, "acquire_host_lock", insert_quarantine)
            monkeypatch.setattr(
                scan_job_service, "_is_host_quarantined", never_quarantined
            )

            assert (
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job.target_host
                )
                is None
            )

            stored = (
                await session.execute(
                    select(
                        ScanJob.status,
                        ScanJob.lease_owner,
                        ScanJob.fence,
                        ScanJob.row_version,
                    ).where(ScanJob.id == job.id)
                )
            ).one()
            assert stored == ("queued", None, 0, 0)

            types = (
                await session.execute(
                    select(ScanJobEvent.event_type).where(ScanJobEvent.job_id == job.id)
                )
            ).scalars().all()
            assert types == ["job_created"]
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_event_failure_rolls_back_lease(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real = event_service.validate_metadata

    def boom(event_type: str, metadata: Any) -> Any:
        if event_type == "lease_acquired":
            raise InvalidEventMetadataError("boom")
        return real(event_type, metadata)

    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            await session.commit()
            job_id = job.id
            job_host = job.target_host
            monkeypatch.setattr(event_service, "validate_metadata", boom)

            with pytest.raises(InvalidEventMetadataError):
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job_host, commit=False
                )
            await session.rollback()

            stored = (
                await session.execute(
                    select(ScanJob.status, ScanJob.lease_owner, ScanJob.fence).where(
                        ScanJob.id == job_id
                    )
                )
            ).one()
            assert stored == ("queued", None, 0)

            types = (
                await session.execute(
                    select(ScanJobEvent.event_type).where(ScanJobEvent.job_id == job_id)
                )
            ).scalars().all()
            assert types == ["job_created"]
            await purge_host(session, job_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_respects_caller_transaction() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            await session.commit()
            job_id = job.id
            job_host = job.target_host
            await session.execute(text("SELECT 1"))

            with pytest.raises(TransactionBoundaryError):
                await claim_next_job(
                    session, worker_id=WORKER, target_host=job_host, commit=True
                )

            claimed = await claim_next_job(
                session, worker_id=WORKER, target_host=job_host
            )
            assert claimed is not None
            assert claimed.status == "validating"
            await session.rollback()

            stored = (
                await session.execute(
                    select(ScanJob.status, ScanJob.fence).where(ScanJob.id == job_id)
                )
            ).one()
            assert stored == ("queued", 0)
            await purge_host(session, job_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_commits_when_service_owns_transaction() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_queued_job(session)
            await session.commit()

        async with pg_session() as session:
            claimed = await claim_next_job(
                session, worker_id=WORKER, target_host=job.target_host
            )
            assert claimed is not None

        async with pg_session() as check:
            row = await check.get(ScanJob, job.id)
            assert row is not None
            assert row.status == "validating"
            assert row.lease_owner == WORKER
            await purge_host(check, job.target_host)

    run_pg(scenario)


# --- purge_host 回帰 ---


@pytest.mark.integration
def test_purge_host_removes_referencing_quarantine() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            host_a = new_host()
            host_b = new_host()
            host_c = new_host()

            job_a = await create_queued_job(session, host=host_a)
            job_c = await create_queued_job(session, host=host_c)

            session.add_all(
                [
                    ScanHostQuarantine(
                        target_host=host_a, job_id=job_a.id, reason="LEASE_EXPIRED"
                    ),
                    ScanHostQuarantine(
                        target_host=host_b, job_id=job_a.id, reason="LEASE_EXPIRED"
                    ),
                    ScanHostQuarantine(
                        target_host=host_c, job_id=job_c.id, reason="LEASE_EXPIRED"
                    ),
                ]
            )
            await session.flush()

            await purge_host(session, host_a)

            remaining_jobs = (
                await session.execute(
                    select(ScanJob.id).where(ScanJob.id.in_([job_a.id, job_c.id]))
                )
            ).scalars().all()
            assert remaining_jobs == [job_c.id]

            remaining_events = (
                await session.execute(
                    select(ScanJobEvent.job_id).where(
                        ScanJobEvent.job_id.in_([job_a.id, job_c.id])
                    )
                )
            ).scalars().all()
            assert remaining_events == [job_c.id]

            quarantine_hosts = (
                await session.execute(
                    select(ScanHostQuarantine.target_host).where(
                        ScanHostQuarantine.target_host.in_([host_a, host_b, host_c])
                    )
                )
            ).scalars().all()
            assert sorted(quarantine_hosts) == sorted([host_c])

            await purge_host(session, host_b)
            await purge_host(session, host_c)

    run_pg(scenario)


# --- S4: 到達件数と partial ---


@pytest.mark.integration
def test_completed_with_all_reached() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=3, processed=3, unreached=0)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="completed",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
            )
            assert updated.status == "completed"
            assert updated.progress == 100
            assert updated.fence == 1
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_completed_rejected_when_unreached_remains() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=3, processed=3, unreached=1)
            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="completed",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_partial_with_unreached() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=3, processed=3, unreached=1)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="partial",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
            )
            assert updated.status == "partial"
            assert updated.progress == 100
            assert updated.fence == 1
            assert updated.lease_owner is None
            assert updated.lease_expires_at is None
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_partial_rejected_when_all_reached() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=3, processed=3, unreached=0)
            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="partial",
                    actor="worker",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_partial_records_event() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=2, processed=2, unreached=1)
            await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="partial",
                actor="worker",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
                metadata={"progress": 100},
            )
            events = (
                await session.execute(
                    select(ScanJobEvent.event_type).where(
                        ScanJobEvent.job_id == job.id
                    )
                )
            ).scalars().all()
            assert "scan_partial" in events
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_update_progress_derives_truncated_percent() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=200)
            updated = await update_progress(
                session,
                job_id=job.id,
                expected_fence=0,
                lease_owner=WORKER,
                progress=99,
                planned_url_count=200,
                processed_url_count=199,
                unreached_url_count=0,
            )
            assert updated.progress == 99
            assert updated.processed_url_count == 199
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_update_progress_rejects_inconsistent_counts() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=10)
            with pytest.raises(ProgressRegressionError):
                await update_progress(
                    session,
                    job_id=job.id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=60,
                    planned_url_count=10,
                    processed_url_count=5,
                    unreached_url_count=0,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_update_progress_rejects_unreached_over_processed() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=10)
            with pytest.raises(ProgressRegressionError):
                await update_progress(
                    session,
                    job_id=job.id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=10,
                    planned_url_count=10,
                    processed_url_count=1,
                    unreached_url_count=2,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_claim_target_host_accepts_zone_id() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            assert await claim_next_job(
                session, worker_id=WORKER, target_host="fe80::1%eth0", commit=False
            ) is None
            await session.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_renew_extends_lease_and_records_event() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=1)
            before = job.lease_expires_at

            renewed = await renew_lease(
                session,
                job_id=job.id,
                expected_fence=1,
                lease_owner=WORKER,
                lease_ttl_seconds=240,
            )

            assert renewed.lease_expires_at > before
            events = (
                await session.execute(
                    select(ScanJobEvent.event_type)
                    .where(ScanJobEvent.job_id == job.id)
                    .order_by(ScanJobEvent.id)
                )
            ).scalars().all()
            assert "lease_renewed" in events
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_renew_allows_cancelling_status() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=1)
            await session.execute(
                text("UPDATE scan_jobs SET status = 'cancelling' WHERE id = :id"),
                {"id": job.id},
            )

            renewed = await renew_lease(
                session, job_id=job.id, expected_fence=1, lease_owner=WORKER
            )

            assert renewed.status == "cancelling"
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_renew_rejects_fence_mismatch() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=2)

            with pytest.raises(FenceMismatchError):
                await renew_lease(
                    session, job_id=job.id, expected_fence=1, lease_owner=WORKER
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_renew_rejects_other_owner() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=1)

            with pytest.raises(LeaseOwnerMismatchError):
                await renew_lease(
                    session, job_id=job.id, expected_fence=1, lease_owner=OTHER_WORKER
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_renew_rejects_expired_lease() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=1)
            await session.execute(
                text(
                    "UPDATE scan_jobs SET lease_expires_at = now() - interval '1 second' "
                    "WHERE id = :id"
                ),
                {"id": job.id},
            )

            with pytest.raises(LeaseExpiredError):
                await renew_lease(
                    session, job_id=job.id, expected_fence=1, lease_owner=WORKER
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_running_job_sets_cancelling() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=1)

            cancelled = await request_cancel(session, job_id=job.id)

            assert cancelled.status == "cancelling"
            events = (
                await session.execute(
                    select(ScanJobEvent.event_type)
                    .where(ScanJobEvent.job_id == job.id)
                    .order_by(ScanJobEvent.id)
                )
            ).scalars().all()
            assert "cancellation_requested" in events
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_queued_job_cancels_directly() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_job(session, **_job_kwargs(_host()))

            cancelled = await request_cancel(session, job_id=job.id)

            assert cancelled.status == "cancelled"
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_is_idempotent_while_cancelling() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, fence=1)
            await request_cancel(session, job_id=job.id)

            again = await request_cancel(session, job_id=job.id)

            assert again.status == "cancelling"
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_terminal_job_raises() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await create_job(session, **_job_kwargs(_host()))
            await session.execute(
                text("UPDATE scan_jobs SET status = 'completed' WHERE id = :id"),
                {"id": job.id},
            )

            with pytest.raises(InvalidTransitionError):
                await request_cancel(session, job_id=job.id)
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_completed_records_counts() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="completed",
                actor="worker",
                event_type="scan_completed",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
                planned_url_count=1,
                processed_url_count=1,
                unreached_url_count=0,
            )

            assert updated.planned_url_count == 1
            assert updated.processed_url_count == 1
            assert updated.unreached_url_count == 0
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_records_counts() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="failed",
                actor="worker",
                event_type="scan_failed",
                expected_fence=0,
                lease_owner=WORKER,
                error_code="SCANNER_ERROR",
                planned_url_count=1,
                processed_url_count=1,
                unreached_url_count=1,
            )

            assert updated.unreached_url_count == 1
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_counts_rejected_on_non_terminal_transition() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)

            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="cancelling",
                    actor="worker",
                    event_type="stage_changed",
                    expected_fence=0,
                    lease_owner=WORKER,
                    planned_url_count=1,
                    processed_url_count=1,
                    unreached_url_count=0,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_counts_must_be_given_together() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)

            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="completed",
                    actor="worker",
                    event_type="scan_completed",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                    planned_url_count=1,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("planned", "processed", "unreached"),
    [(1, 0, 1), (1, 2, 0), (-1, 0, 0), (1, 1, -1)],
)
def test_counts_must_satisfy_ordering(
    planned: int, processed: int, unreached: int
) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session)

            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="completed",
                    actor="worker",
                    event_type="scan_completed",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                    planned_url_count=planned,
                    processed_url_count=processed,
                    unreached_url_count=unreached,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_completed_with_new_counts_succeeds_when_old_counts_incomplete() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=3, processed=2, unreached=0)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="completed",
                actor="worker",
                event_type="scan_completed",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
                planned_url_count=3,
                processed_url_count=3,
                unreached_url_count=0,
            )

            assert updated.status == "completed"
            assert updated.progress == 100
            assert (
                updated.planned_url_count,
                updated.processed_url_count,
                updated.unreached_url_count,
            ) == (3, 3, 0)
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_partial_with_new_counts_succeeds_when_old_counts_zero() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=0, processed=0, unreached=0)
            updated = await transition_job(
                session,
                job_id=job.id,
                expected_status="running",
                new_status="partial",
                actor="worker",
                event_type="scan_partial",
                expected_fence=0,
                lease_owner=WORKER,
                progress=100,
                planned_url_count=2,
                processed_url_count=2,
                unreached_url_count=1,
            )

            assert updated.status == "partial"
            assert updated.progress == 100
            assert (
                updated.planned_url_count,
                updated.processed_url_count,
                updated.unreached_url_count,
            ) == (2, 2, 1)
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("planned", "processed", "unreached"),
    [(1, 0, 0), (1, 1, 1)],
)
def test_completed_rejects_inconsistent_new_counts_when_old_planned_zero(
    planned: int, processed: int, unreached: int
) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=0, processed=0, unreached=0)
            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="completed",
                    actor="worker",
                    event_type="scan_completed",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                    planned_url_count=planned,
                    processed_url_count=processed,
                    unreached_url_count=unreached,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("planned", "processed", "unreached"),
    [(2, 2, 0), (2, 1, 1), (0, 0, 0)],
)
def test_partial_rejects_inconsistent_new_counts(
    planned: int, processed: int, unreached: int
) -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            job = await _running_job(session, planned=2, processed=2, unreached=1)
            with pytest.raises(InvalidTransitionError):
                await transition_job(
                    session,
                    job_id=job.id,
                    expected_status="running",
                    new_status="partial",
                    actor="worker",
                    event_type="scan_partial",
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=100,
                    planned_url_count=planned,
                    processed_url_count=processed,
                    unreached_url_count=unreached,
                )
            await purge_host(session, job.target_host)

    run_pg(scenario)


@pytest.mark.integration
def test_update_progress_rollback_on_owned_transaction() -> None:
    """自前トランザクションでロック後の失敗時に rollback される。"""

    async def scenario() -> None:
        async with pg_session() as session:
            missing_id = uuid.uuid4()
            with pytest.raises(JobNotFoundError):
                await update_progress(
                    session,
                    job_id=missing_id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=50,
                )
            assert session.in_transaction() is False

    run_pg(scenario)


@pytest.mark.integration
def test_update_progress_keeps_caller_transaction() -> None:
    """commit=False ではロック後の失敗でも呼び出し側のトランザクションを維持する。"""

    async def scenario() -> None:
        async with pg_session() as session:
            missing_id = uuid.uuid4()
            with pytest.raises(JobNotFoundError):
                await update_progress(
                    session,
                    job_id=missing_id,
                    expected_fence=0,
                    lease_owner=WORKER,
                    progress=50,
                    commit=False,
                )
            assert session.in_transaction() is True
            await session.rollback()
            assert session.in_transaction() is False

    run_pg(scenario)


# --- A-1b: Assessment.budget.cost の create_job 取り込み ---


async def _assessment(
    session: Any,
    host: str,
    cost: Any,
    *,
    organization_id: uuid.UUID | None = None,
) -> Assessment:
    org_id = get_settings().organization_id if organization_id is None else organization_id
    assert org_id is not None
    return await create_assessment(
        session,
        organization_id=org_id,
        owner_id=uuid.uuid4(),
        target_url=f"https://{host}/",
        mode="validate",
        autonomy_level="Lv1",
        scope=build_scope(host).to_json_dict(),
        budget=cost if isinstance(cost, dict) else {"cost": cost},
        commit=False,
    )


async def _raw_assessment(
    session: Any,
    host: str,
    budget: dict[str, Any],
    *,
    organization_id: uuid.UUID | None = None,
) -> Assessment:
    """create_assessment の検証を通らない旧形式・境界 budget を直接挿入する。"""
    org_id = get_settings().organization_id if organization_id is None else organization_id
    assert org_id is not None
    row = Assessment(
        organization_id=org_id,
        owner_id=uuid.uuid4(),
        target_url=f"https://{host}/",
        mode="validate",
        autonomy_level="Lv1",
        scope=build_scope(host).to_json_dict(),
        budget=budget,
        updated_at=datetime.now(timezone.utc),
    )
    session.add(row)
    await session.flush()
    await session.refresh(row)
    return row


async def _purge_assessment(host: str) -> None:
    async with pg_session() as owner:
        await owner.execute(
            text("DELETE FROM assessments WHERE target_url = :u"),
            {"u": f"https://{host}/"},
        )
        await owner.commit()


@pytest.mark.integration
def test_create_job_copies_cost_budget_from_assessment() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                assessment = await _assessment(session, host, 100)
                job = await create_job(
                    session,
                    **_job_kwargs(host),
                    assessment_id=assessment.id,
                    commit=False,
                )
                await session.commit()
                assert job.cost_budget == 100
                assert job.assessment_id == assessment.id
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_accepts_assessment_cost_zero() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                assessment = await _assessment(session, host, 0)
                job = await create_job(
                    session,
                    **_job_kwargs(host),
                    assessment_id=assessment.id,
                    commit=False,
                )
                await session.commit()
                assert job.cost_budget == 0
                assert job.assessment_id == assessment.id
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_falls_back_to_default_when_assessment_budget_empty() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                assessment = await _raw_assessment(session, host, {})
                job = await create_job(
                    session,
                    **_job_kwargs(host),
                    assessment_id=assessment.id,
                    commit=False,
                )
                await session.commit()
                assert job.cost_budget == 100
                assert job.assessment_id == assessment.id
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rounds_assessment_float_cost() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                assessment = await _raw_assessment(session, host, {"cost": 1.5})
                job = await create_job(
                    session,
                    **_job_kwargs(host),
                    assessment_id=assessment.id,
                    commit=False,
                )
                await session.commit()
                assert job.cost_budget == 2
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_clamps_negative_assessment_cost_to_zero() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                assessment = await _raw_assessment(session, host, {"cost": -1})
                job = await create_job(
                    session,
                    **_job_kwargs(host),
                    assessment_id=assessment.id,
                    commit=False,
                )
                await session.commit()
                assert job.cost_budget == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_raises_when_assessment_not_found() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                with pytest.raises(AssessmentNotFoundError):
                    await create_job(
                        session,
                        **_job_kwargs(host),
                        assessment_id=uuid.uuid4(),
                    )
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_raises_when_assessment_belongs_to_other_org() -> None:
    host = new_host()
    own_org = get_settings().organization_id
    assert own_org is not None
    other_org = uuid.uuid4()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                other = await _assessment(
                    owner, host, 50, organization_id=other_org
                )
                await owner.commit()

            async with role_session("app_web") as web:
                await set_org_context(web, own_org)
                with pytest.raises(AssessmentNotFoundError):
                    await create_job(
                        web,
                        **_job_kwargs(host),
                        organization_id=own_org,
                        assessment_id=other.id,
                        commit=False,
                    )
                await web.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_defaults_cost_budget_when_assessment_omitted() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                job = await create_job(
                    session, **_job_kwargs(host), assessment_id=None
                )
                assert job.cost_budget == 100
                assert job.assessment_id is None
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_does_not_acquire_host_lock_when_assessment_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = new_host()
    lock_calls: list[str] = []
    original_lock = scan_job_service.acquire_host_lock

    async def spy_lock(session: Any, target_host: str, **kw: Any) -> None:
        lock_calls.append(target_host)
        await original_lock(session, target_host, **kw)

    monkeypatch.setattr(scan_job_service, "acquire_host_lock", spy_lock)

    async def scenario() -> None:
        try:
            async with pg_session() as holder:
                await holder.execute(
                    text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
                    {"k": f"ironclad:host:{host}"},
                )
                async with pg_session() as session:
                    with pytest.raises(AssessmentNotFoundError):
                        await create_job(
                            session,
                            **_job_kwargs(host),
                            assessment_id=uuid.uuid4(),
                        )
            assert lock_calls == []
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_existing_call_without_assessment_id_has_no_regression() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as session:
                job = await create_job(session, **_job_kwargs(host))
                assert job.status == "queued"
                assert job.cost_budget == 100
                assert job.assessment_id is None
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)
