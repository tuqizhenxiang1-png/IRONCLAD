"""ジョブ作成・状態遷移・進捗更新の検証。PostgreSQL 実接続が必要。"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select, text

from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.errors import (
    FenceMismatchError,
    HostQuarantinedError,
    InvalidProfileError,
    InvalidTransitionError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    ProgressRegressionError,
    ScopeViolationError,
    TransactionBoundaryError,
)
from app.services.scan_job_service import create_job, transition_job, update_progress
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from tests.conftest import pg_session, purge_host, run_pg

WORKER = "worker-1"
OTHER_WORKER = "worker-2"


def _host() -> str:
    return f"t{uuid.uuid4().hex[:12]}.example.com"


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


async def _running_job(session: Any, *, progress: int = 0, fence: int = 0) -> ScanJob:
    """Claim 未実装のため、running 状態を直接作る。"""
    host = _host()
    job = await create_job(session, **_job_kwargs(host), commit=False)
    await session.execute(
        text(
            "UPDATE scan_jobs SET status = 'running', lease_owner = :w, "
            "lease_expires_at = now() + interval '120 seconds', "
            "fence = :fence, started_at = now(), progress = :progress "
            "WHERE id = :id"
        ),
        {"w": WORKER, "id": job.id, "fence": fence, "progress": progress},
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
                await purge_host(check, host)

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