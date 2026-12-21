"""Worker の実行経路テスト。実 DB 前提、DNS はレゾルバ差し替え。"""

from __future__ import annotations

import asyncio
import uuid

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.mock_ai import DeterministicMockAI
from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.http_scan import ScanFailure, ScanOutcome
from app.services.quarantine import release_host
from app.services.reaper import reap_expired_job
from app.services.scan_job_service import claim_next_job, request_cancel
from app.worker import worker as worker_module
from app.worker.worker import Worker
from tests.conftest import (
    create_expired_job,
    create_queued_job,
    drain_expired_jobs,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)

WORKER = "worker-1"


def _host() -> str:
    return f"w{uuid.uuid4().hex[:10]}.example.com"


def _engine():
    return create_migration_engine(get_settings())


def _outcome(
    job: ScanJob,
    *,
    progress: int,
    status_code: int | None = 200,
    hops: int = 1,
    bytes_read: int = 1234,
) -> ScanOutcome:
    return ScanOutcome(
        status_code=status_code,
        hops=hops,
        bytes_read=bytes_read,
        elapsed_ms=5,
        final_url=job.target_url,
        progress=progress,
    )


async def _fast_scan(job, scope, update, cancel) -> ScanOutcome:
    await update(50, "fetch")
    return _outcome(job, progress=50)


async def _slow_scan(job, scope, update, cancel) -> ScanOutcome:
    await asyncio.sleep(0.12)
    return _outcome(job, progress=10)


async def _public(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


async def _rejected(host: str, port: int) -> list[str]:
    return ["169.254.169.254"]


async def _events(session, job_id) -> list[str]:
    return (
        await session.execute(
            select(ScanJobEvent.event_type)
            .where(ScanJobEvent.job_id == job_id)
            .order_by(ScanJobEvent.id)
        )
    ).scalars().all()


@pytest.mark.integration
def test_worker_completes_job() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=_fast_scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                assert row.progress == 100
                events = await _events(owner, job.id)
                assert "validation_passed" in events
                assert "scan_completed" in events
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_fails_when_resolved_ip_rejected() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=_fast_scan,
                    resolver=_rejected,
                    heartbeat_seconds=0.02,
                )
                await worker.run_once()
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "VALIDATION_FAILED"
                assert "validation_failed" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_stops_on_cancel_request() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(job, scope, update, cancel) -> ScanOutcome:
                async with AsyncSession(engine) as session:
                    await session.execute(
                        text("UPDATE scan_jobs SET status = 'cancelling' WHERE id = :i"),
                        {"i": job.id},
                    )
                    await session.commit()
                await asyncio.wait_for(cancel.wait(), timeout=5.0)
                return _outcome(job, progress=40)

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                await worker.run_once()
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "cancelled"
                assert row.error_code == "USER_CANCELLED"
                assert "scan_cancelled" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_renews_lease_during_scan(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = _host()
    real_renew = worker_module.renew_lease

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            renewed = asyncio.Event()

            async def tracked_renew(*args, **kwargs):
                result = await real_renew(*args, **kwargs)
                renewed.set()
                return result

            monkeypatch.setattr(worker_module, "renew_lease", tracked_renew)

            async def scan(job, scope, update, cancel) -> ScanOutcome:
                await asyncio.wait_for(renewed.wait(), timeout=5.0)
                return _outcome(job, progress=10)

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                await worker.run_once()
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                assert "lease_renewed" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_quarantine_blocks_then_release_allows_claim() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await drain_expired_jobs(owner)
                expired = await create_expired_job(owner, status="running", host=host)
                blocked = await create_queued_job(owner, host=host)
                await owner.commit()

            async with pg_session() as owner:
                assert await reap_expired_job(owner) == expired.id

            async with pg_session() as owner:
                assert (
                    await claim_next_job(owner, worker_id=WORKER, target_host=host)
                    is None
                )

            async with role_session("app_worker") as worker:
                await release_host(
                    worker,
                    target_host=host,
                    release_reason="stop confirmed",
                    operator_id="ops-1",
                )
                await worker.commit()

            async with pg_session() as owner:
                claimed = await claim_next_job(
                    owner, worker_id=WORKER, target_host=host, commit=False
                )
                assert claimed is not None
                assert claimed.id == blocked.id
                assert expired.id != blocked.id
                await owner.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_records_reach_metadata() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(job, scope, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                return _outcome(
                    job, progress=99, status_code=204, hops=2, bytes_read=4321
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                assert row.progress == 100
                assert row.planned_url_count == 1
                assert row.processed_url_count == 1
                assert row.unreached_url_count == 0
                event = (
                    await owner.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job.id,
                            ScanJobEvent.event_type == "scan_completed",
                        )
                    )
                ).scalar_one()
                assert event.event_metadata["status_code"] == 204
                assert event.event_metadata["bytes_read"] == 4321
                assert event.event_metadata["hops"] == 2
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_omits_status_code_when_nothing_sent() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(job, scope, update, cancel) -> ScanOutcome:
                return _outcome(
                    job, progress=0, status_code=None, hops=0, bytes_read=0
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                event = (
                    await owner.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job.id,
                            ScanJobEvent.event_type == "scan_completed",
                        )
                    )
                ).scalar_one()
                assert "status_code" not in event.event_metadata
                assert "bytes_read" not in event.event_metadata
                assert "hops" not in event.event_metadata
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_uses_scan_failure_code() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(job, scope, update, cancel) -> ScanOutcome:
                raise ScanFailure("TARGET_UNREACHABLE")

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "TARGET_UNREACHABLE"
                assert "scan_failed" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_records_zero_processed_when_cancelled_before_send() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(job, scope, update, cancel) -> ScanOutcome:
                async with AsyncSession(engine) as session:
                    await session.execute(
                        text("UPDATE scan_jobs SET status = 'cancelling' WHERE id = :i"),
                        {"i": job.id},
                    )
                    await session.commit()
                await asyncio.wait_for(cancel.wait(), timeout=5.0)
                return _outcome(
                    job, progress=0, status_code=None, hops=0, bytes_read=0
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                await worker.run_once()
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "cancelled"
                assert row.planned_url_count == 1
                assert row.processed_url_count == 0
                assert row.unreached_url_count == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_records_counts_on_validation_failure() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=_fast_scan,
                    resolver=_rejected,
                    heartbeat_seconds=0.02,
                )
                await worker.run_once()
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "failed"
                assert row.planned_url_count == 1
                assert row.processed_url_count == 1
                assert row.unreached_url_count == 1
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_handles_cancel_during_validating_without_scanner_error() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()
            scanner_called = False

            async def resolver(target_host: str, port: int) -> list[str]:
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=job.id)
                return ["93.184.216.34"]

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                nonlocal scanner_called
                scanner_called = True
                return _outcome(j, progress=99)

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=resolver,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            assert scanner_called is False
            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "cancelled"
                assert row.error_code == "USER_CANCELLED"
                assert "scan_cancelled" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_handles_cancel_before_progress_update_without_scanner_error() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=j.id)
                await update(50, "fetch")
                assert cancel.is_set()
                return _outcome(j, progress=0, status_code=None, hops=0, bytes_read=0)

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "cancelled"
                assert row.error_code == "USER_CANCELLED"
                assert "scan_cancelled" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_completes_when_cancel_arrives_after_scan_finished() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=j.id)
                return _outcome(j, progress=99)

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                assert row.progress == 100
                assert row.error_code is None
                assert "scan_completed" in await _events(owner, job.id)
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


# --- evidence wiring (Stage 9b) ---


async def _create_assessment_for_host(owner: AsyncSession, host: str) -> uuid.UUID:
    from app.services.assessment_service import create_assessment
    from tests.conftest import build_scope

    org_id = get_settings().organization_id
    assert org_id is not None
    assessment = await create_assessment(
        owner,
        organization_id=org_id,
        owner_id=uuid.uuid4(),
        target_url=f"https://{host}/",
        mode="validate",
        autonomy_level="Lv1",
        scope=build_scope(host).to_json_dict(),
        budget={"cost": 100},
        commit=False,
    )
    return assessment.id


async def _cleanup_with_assessment(host: str, assessment_id: uuid.UUID | None) -> None:
    async with pg_session() as owner:
        # purge_host が step 紐づき Finding / Evidence を先に落とす（evidences の FK は RESTRICT）。
        await purge_host(owner, host)
        if assessment_id is not None:
            await owner.execute(
                text(
                    "DELETE FROM finding_evidences WHERE finding_id IN "
                    "(SELECT id FROM findings WHERE assessment_id = :aid)"
                ),
                {"aid": assessment_id},
            )
            await owner.execute(
                text("DELETE FROM findings WHERE assessment_id = :aid"),
                {"aid": assessment_id},
            )
            await owner.execute(
                text("DELETE FROM evidences WHERE assessment_id = :aid"),
                {"aid": assessment_id},
            )
            await owner.execute(
                text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
                {"aid": assessment_id},
            )
            await owner.execute(
                text("DELETE FROM assessments WHERE id = :aid"),
                {"aid": assessment_id},
            )
        await owner.commit()


@pytest.mark.integration
def test_worker_records_evidence_when_assessment_linked() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                await owner.commit()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=12,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"content-type": ["text/plain"]},
                    response_body="hello world!",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                )

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                ev_rows = (
                    await owner.execute(
                        text(
                            "SELECT kind, source, masked_content, scan_job_id "
                            "FROM evidences WHERE assessment_id = :aid"
                        ),
                        {"aid": aid},
                    )
                ).all()
                assert len(ev_rows) == 1
                kind, source, masked_content, scan_job_id = ev_rows[0]
                assert kind == "http_response"
                assert source == "http_adapter"
                assert scan_job_id == job.id
                assert masked_content["response_body"] == "hello world!"
                assert masked_content["status_code"] == 200
                assert masked_content["bytes_read"] == 12
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_skips_evidence_when_assessment_id_is_null() -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.commit()

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=_fast_scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                events = await _events(owner, job.id)
                assert "scan_completed" in events
                assert "evidence_recorded" not in events
                ev_count = (
                    await owner.execute(
                        text("SELECT count(*) FROM evidences WHERE scan_job_id = :jid"),
                        {"jid": job.id},
                    )
                ).scalar_one()
                assert ev_count == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_skips_evidence_when_status_code_is_none() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                await owner.commit()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                return _outcome(j, progress=0, status_code=None, hops=0, bytes_read=0)

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                ev_count = (
                    await owner.execute(
                        text("SELECT count(*) FROM evidences WHERE assessment_id = :aid"),
                        {"aid": aid},
                    )
                ).scalar_one()
                assert ev_count == 0
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_fails_job_when_evidence_recording_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host = _host()

    async def _boom(*args, **kwargs):
        raise RuntimeError("evidence write failed")

    monkeypatch.setattr(worker_module, "record_evidence", _boom)

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                await owner.commit()

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=_fast_scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "SCANNER_ERROR"
                ev_count = (
                    await owner.execute(
                        text("SELECT count(*) FROM evidences WHERE assessment_id = :aid"),
                        {"aid": aid},
                    )
                ).scalar_one()
                assert ev_count == 0
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_evidence_recorded_precedes_scan_completed_in_event_seq() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                await owner.commit()

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=_fast_scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                rows = (
                    await owner.execute(
                        text(
                            "SELECT event_type, event_seq FROM scan_job_events "
                            "WHERE job_id = :jid ORDER BY event_seq ASC"
                        ),
                        {"jid": job.id},
                    )
                ).all()
                by_type = {event_type: seq for event_type, seq in rows}
                assert "evidence_recorded" in by_type
                assert "scan_completed" in by_type
                assert by_type["evidence_recorded"] < by_type["scan_completed"]
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_cancelling_race_records_single_evidence() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                await owner.commit()

            engine = _engine()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=j.id)
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=4,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"content-type": ["text/plain"]},
                    response_body="race",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                ev_count = (
                    await owner.execute(
                        text("SELECT count(*) FROM evidences WHERE assessment_id = :aid"),
                        {"aid": aid},
                    )
                ).scalar_one()
                assert ev_count == 1
                ev_event_count = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'evidence_recorded'"
                        ),
                        {"jid": job.id},
                    )
                ).scalar_one()
                assert ev_event_count == 1
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


async def _insert_running_step(
    owner: AsyncSession, aid: uuid.UUID, job_id: uuid.UUID
) -> uuid.UUID:
    return (
        await owner.execute(
            text(
                "INSERT INTO execution_steps ("
                "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                "tool_input, tier, scope_version, state, updated_at, started_at, "
                "gate_decision, gate_reason, tool_version, achieved_capability"
                ") VALUES ("
                ":aid, :jid, 1, 'http_fetch', :ph, '{}'::jsonb, 1, 1, 'running', "
                "now(), now(), 'allowed', 'ok', '1', 'passive'"
                ") RETURNING id"
            ),
            {"aid": aid, "jid": job_id, "ph": uuid.uuid4().hex},
        )
    ).scalar_one()


@pytest.mark.integration
def test_worker_links_evidence_and_closes_step_on_completion() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                step_id = await _insert_running_step(owner, aid, job.id)
                await owner.commit()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=10,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"content-type": ["text/plain"]},
                    response_body="ok",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                    execution_step_id=step_id,
                )

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                ev_step = (
                    await owner.execute(
                        text(
                            "SELECT execution_step_id FROM evidences "
                            "WHERE assessment_id = :aid"
                        ),
                        {"aid": aid},
                    )
                ).scalar_one()
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
            assert ev_step == step_id
            assert step_row[0] == "succeeded"
            assert step_row[1] == "success"
            assert step_row[2] is not None
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_closes_step_as_cancelled_on_cancel() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                step_id = await _insert_running_step(owner, aid, job.id)
                await owner.commit()

            engine = _engine()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=j.id)
                cancel.set()
                return ScanOutcome(
                    status_code=None,
                    hops=0,
                    bytes_read=0,
                    elapsed_ms=1,
                    final_url=j.target_url,
                    progress=20,
                    execution_step_id=step_id,
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                job_row = await owner.get(ScanJob, job.id)
                assert job_row is not None
                assert job_row.status == "cancelled"
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
            assert step_row[0] == "failed"
            assert step_row[1] == "cancelled"
            assert step_row[2] is not None
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_closes_step_as_lease_lost() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                step_id = await _insert_running_step(owner, aid, job.id)
                await owner.commit()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                # 外部でリースを奪取（fence インクリメント）して heartbeat に失効を検知させる
                async with pg_session() as owner:
                    await owner.execute(
                        text(
                            "UPDATE scan_jobs SET fence = fence + 1, "
                            "lease_owner = 'other-worker' WHERE id = :jid"
                        ),
                        {"jid": j.id},
                    )
                    await owner.commit()
                await asyncio.wait_for(cancel.wait(), timeout=2.0)
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=10,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=50,
                    execution_step_id=step_id,
                )

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=0.02,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status, error_code, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
            assert step_row[0] == "failed"
            assert step_row[1] == "error"
            assert step_row[2] == "LEASE_LOST"
            assert step_row[3] is not None
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("status_code", "progress", "expect_ev"),
    [
        (None, 99, 0),
        (200, 50, 1),
    ],
)
def test_worker_closes_step_as_partial(
    status_code: int | None, progress: int, expect_ev: int
) -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                step_id = await _insert_running_step(owner, aid, job.id)
                await owner.commit()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                return ScanOutcome(
                    status_code=status_code,
                    hops=0 if status_code is None else 1,
                    bytes_read=0 if status_code is None else 8,
                    elapsed_ms=2,
                    final_url=j.target_url,
                    progress=progress,
                    execution_step_id=step_id,
                )

            engine = _engine()
            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                ev_count = (
                    await owner.execute(
                        text("SELECT count(*) FROM evidences WHERE assessment_id = :aid"),
                        {"aid": aid},
                    )
                ).scalar_one()
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
            assert ev_count == expect_ev
            assert step_row[0] == "succeeded"
            assert step_row[1] == "partial"
            assert step_row[2] is not None
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_cancelling_race_closes_step_and_records_single_evidence() -> None:
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                step_id = await _insert_running_step(owner, aid, job.id)
                await owner.commit()

            engine = _engine()

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=j.id)
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=4,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"content-type": ["text/plain"]},
                    response_body="race",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                    execution_step_id=step_id,
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                ev_rows = (
                    await owner.execute(
                        text(
                            "SELECT execution_step_id FROM evidences "
                            "WHERE assessment_id = :aid"
                        ),
                        {"aid": aid},
                    )
                ).scalars().all()
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
            assert ev_rows == [step_id]
            assert step_row[0] == "succeeded"
            assert step_row[1] == "success"
            assert step_row[2] is not None
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_completion_keeps_success_when_cancel_event_arrives_late() -> None:
    """完了経路へ入った後に cancel イベントが後着しても execution_status='success' を維持する。"""
    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_queued_job(owner, host=host, oldest=True)
                await owner.execute(
                    text("UPDATE scan_jobs SET assessment_id = :aid WHERE id = :jid"),
                    {"aid": aid, "jid": job.id},
                )
                step_id = await _insert_running_step(owner, aid, job.id)
                await owner.commit()

            engine = _engine()
            captured_cancel: list[asyncio.Event] = []

            async def scan(j, scope, update, cancel) -> ScanOutcome:
                captured_cancel.append(cancel)
                await update(50, "fetch")
                async with AsyncSession(engine) as session:
                    await request_cancel(session, job_id=j.id)
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=6,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"content-type": ["text/plain"]},
                    response_body="late",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                    execution_step_id=step_id,
                )

            try:
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=scan,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                )
                orig_is_cancelling = worker._is_cancelling

                async def _is_cancelling_and_set_late_cancel(
                    jid: uuid.UUID, f: int
                ) -> bool:
                    # 完了経路進入後・再試行前に cancel イベントが後着する状況を再現
                    captured_cancel[0].set()
                    return await orig_is_cancelling(jid, f)

                worker._is_cancelling = _is_cancelling_and_set_late_cancel  # type: ignore[method-assign]
                assert await worker.run_once() is True
            finally:
                await engine.dispose()

            assert captured_cancel[0].is_set() is True
            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
            assert step_row[0] == "succeeded"
            assert step_row[1] == "success"
            assert step_row[2] is not None
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


# --- 10d-1: 承認待ち駐機と承認後再開（Worker + Dispatcher 一貫） ---


@pytest.mark.integration
def test_worker_parks_on_approval_required_and_resumes_to_confirmed() -> None:
    """D25〜D31 / D38 / D39 改: monitor で駐機 → approve_step → 再開完了 → Finding CONFIRMED。"""
    from app.execution.dispatcher import Dispatcher
    from app.services import stop_gate
    from app.services.approval_service import approve_step
    from app.services.assessment_service import create_assessment
    from app.services.scan_job_service import create_job
    from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot

    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_id = get_settings().organization_id
            assert org_id is not None
            scope = ScopeSnapshot(
                allowed_hosts=(host,),
                allowed_cidrs=("0.0.0.0/0", "::/0"),
                allowed_ports=(80, 443),
                allowed_paths=("/",),
                excluded_hosts=(),
                excluded_cidrs=(),
                excluded_paths=(),
                allow_redirects=True,
                max_redirects=3,
                allowed_methods=("GET", "HEAD"),
                allowed_operations=("http_fetch",),
                limits=ScopeLimits(
                    max_requests=100,
                    max_depth=3,
                    request_timeout_ms=10_000,
                    total_timeout_ms=600_000,
                    max_response_bytes=1_000_000,
                ),
            )
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE global_control "
                        "SET stopped = false, stopped_at = NULL, stopped_by = NULL, "
                        "    heartbeat_at = now() WHERE id = 1"
                    )
                )
                assessment = await create_assessment(
                    owner,
                    organization_id=org_id,
                    owner_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    mode="monitor",
                    autonomy_level="Lv1",
                    scope=scope.to_json_dict(),
                    budget={"cost": 100},
                    commit=False,
                )
                aid = assessment.id
                job = await create_job(
                    owner,
                    target_url=f"https://{host}/",
                    scope=scope,
                    profile="light",
                    organization_id=org_id,
                    assessment_id=aid,
                    commit=False,
                )
                await owner.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET created_at = TIMESTAMPTZ '1970-01-01 00:00:00+00' "
                        "WHERE id = :id"
                    ),
                    {"id": job.id},
                )
                await owner.commit()

            calls = 0

            async def fake_adapter(j, s, update, cancel) -> ScanOutcome:
                nonlocal calls
                calls += 1
                await update(50, "fetch")
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=12,
                    elapsed_ms=5,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={
                        "content-type": ["text/plain"],
                        "server": ["nginx/1.25"],
                    },
                    response_body="approved-ok",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                )

            gate = stop_gate.StopGate()
            gate.start()
            gate.set_blocked(False)

            engine = _engine()
            try:
                disp = Dispatcher(engine, gate=gate, adapter=fake_adapter)
                worker = Worker(
                    engine,
                    worker_id=WORKER,
                    scanner=disp.run,
                    resolver=_public,
                    heartbeat_seconds=60.0,
                    analysis_client=DeterministicMockAI(),
                )
                # 1 回目: 承認待ちで駐機（adapter は呼ばれない）
                assert await worker.run_once() is True
                assert calls == 0

                async with pg_session() as owner:
                    parked = await owner.get(ScanJob, job.id)
                    assert parked is not None
                    assert parked.status == "awaiting_approval"
                    assert parked.lease_owner is None
                    assert parked.lease_expires_at is None
                    step_id = (
                        await owner.execute(
                            text(
                                "SELECT id FROM execution_steps "
                                "WHERE scan_job_id = :jid"
                            ),
                            {"jid": job.id},
                        )
                    ).scalar_one()

                # 承認 → queued へ再投入
                async with pg_session() as owner:
                    await approve_step(
                        owner,
                        assessment_id=aid,
                        step_id=step_id,
                        actor="user",
                        commit=True,
                    )

                # 2 回目: 再 claim して承認済みステップを合流実行 → completed
                assert await worker.run_once() is True
                assert calls == 1
            finally:
                await engine.dispose()

            async with pg_session() as owner:
                done_job = await owner.get(ScanJob, job.id)
                assert done_job is not None
                assert done_job.status == "completed"
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, gate_decision, gate_reason, "
                            "       execution_status, achieved_capability, "
                            "       analysis_state, analysis_attempts, "
                            "       analysis_finished_at IS NOT NULL "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
                assert step_row == (
                    "succeeded",
                    "allowed",
                    "approval_granted",
                    "success",
                    "passive",
                    "done",
                    1,
                    True,
                )
                findings = (
                    await owner.execute(
                        text(
                            "SELECT id, verdict, cwe_id FROM findings "
                            "WHERE execution_step_id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).all()
                assert len(findings) == 1
                assert findings[0][1] == "confirmed"
                assert findings[0][2] == "CWE-200"
                linked = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM finding_evidences "
                            "WHERE finding_id = :fid"
                        ),
                        {"fid": findings[0][0]},
                    )
                ).scalar_one()
                assert linked >= 1
                order = (
                    (
                        await owner.execute(
                            text(
                                "SELECT event_type FROM scan_job_events "
                                "WHERE job_id = :jid AND event_type IN "
                                "('scan_completed','finding_evaluated') "
                                "ORDER BY event_seq"
                            ),
                            {"jid": job.id},
                        )
                    )
                    .scalars()
                    .all()
                )
                assert order == ["scan_completed", "finding_evaluated"]
        finally:
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


# --- 10e-2b: 解析連携・Recovery・CAS 競合 ---


def _open_gate():
    from app.services import stop_gate

    gate = stop_gate.StopGate()
    gate.start()
    gate.set_blocked(False)
    return gate


def _http_fetch_scope(host: str):
    from tests.conftest import build_scope

    return build_scope(host).model_copy(update={"allowed_operations": ("http_fetch",)})


async def _reset_global_control(owner: AsyncSession) -> None:
    await owner.execute(
        text(
            "UPDATE global_control "
            "SET stopped = false, stopped_at = NULL, stopped_by = NULL, "
            "    heartbeat_at = now() WHERE id = 1"
        )
    )


async def _seed_analysis_step(
    owner: AsyncSession,
    *,
    host: str,
    analysis_state: str = "pending",
    analysis_attempts: int = 0,
    started_ago: int | None = None,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    from app.services.evidence_service import record_evidence
    from app.services.scan_job_service import create_job

    org_id = get_settings().organization_id
    assert org_id is not None
    aid = await _create_assessment_for_host(owner, host)
    scope = _http_fetch_scope(host)
    job = await create_job(
        owner,
        target_url=f"https://{host}/",
        scope=scope,
        profile="light",
        organization_id=org_id,
        assessment_id=aid,
        commit=False,
    )
    await owner.execute(
        text("UPDATE scan_jobs SET status = 'completed' WHERE id = :jid"),
        {"jid": job.id},
    )
    started_expr = (
        "NULL"
        if started_ago is None
        else (
            "now()"
            if started_ago == 0
            else f"now() - interval '{started_ago} seconds'"
        )
    )
    step_id = (
        await owner.execute(
            text(
                "INSERT INTO execution_steps ("
                "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                "tool_input, tier, scope_version, state, updated_at, "
                "gate_decision, execution_status, achieved_capability, "
                "analysis_state, analysis_attempts, analysis_started_at"
                ") VALUES ("
                ":aid, :jid, 1, 'http_fetch', :ph, :ti, 1, 1, 'succeeded', now(), "
                "'allowed', 'success', 'passive', :st, :att, "
                f"{started_expr}) RETURNING id"
            ),
            {
                "aid": aid,
                "jid": job.id,
                "ph": uuid.uuid4().hex,
                "ti": f'{{"method": "GET", "target_url": "https://{host}/"}}',
                "st": analysis_state,
                "att": analysis_attempts,
            },
        )
    ).scalar_one()
    await record_evidence(
        owner,
        assessment_id=aid,
        execution_step_id=step_id,
        scan_job_id=job.id,
        fence=job.fence,
        kind="http_response",
        source="http_adapter",
        payload={
            "status_code": 200,
            "final_url": f"https://{host}/",
            "response_headers": {"server": ["nginx/1.25"]},
            "response_body": "ok",
        },
    )
    return aid, job.id, step_id


@pytest.mark.integration
def test_worker_completion_leaves_pending_without_client() -> None:
    from app.execution.dispatcher import Dispatcher
    from app.services.scan_job_service import create_job

    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        engine = _engine()
        try:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                aid = await _create_assessment_for_host(owner, host)
                job = await create_job(
                    owner,
                    target_url=f"https://{host}/",
                    scope=_http_fetch_scope(host),
                    profile="light",
                    organization_id=get_settings().organization_id,
                    assessment_id=aid,
                    commit=False,
                )
                await owner.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET created_at = TIMESTAMPTZ '1970-01-01 00:00:00+00' "
                        "WHERE id = :id"
                    ),
                    {"id": job.id},
                )
                await owner.commit()

            async def fake_adapter(j, s, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=2,
                    elapsed_ms=1,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"server": ["nginx"]},
                    response_body="ok",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                )

            worker = Worker(
                engine,
                worker_id=WORKER,
                scanner=Dispatcher(engine, gate=_open_gate(), adapter=fake_adapter).run,
                resolver=_public,
                heartbeat_seconds=60.0,
            )
            assert await worker.run_once() is True

            async with pg_session() as owner:
                state = (
                    await owner.execute(
                        text(
                            "SELECT analysis_state, analysis_attempts "
                            "FROM execution_steps WHERE scan_job_id = :jid"
                        ),
                        {"jid": job.id},
                    )
                ).one()
                findings = await owner.scalar(
                    text("SELECT count(*) FROM findings WHERE assessment_id = :aid"),
                    {"aid": aid},
                )
            assert state == ("pending", 0)
            assert findings == 0
        finally:
            await engine.dispose()
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_analysis_runs_on_completion() -> None:
    from app.execution.dispatcher import Dispatcher
    from app.services.scan_job_service import create_job

    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        engine = _engine()
        try:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                aid = await _create_assessment_for_host(owner, host)
                job = await create_job(
                    owner,
                    target_url=f"https://{host}/",
                    scope=_http_fetch_scope(host),
                    profile="light",
                    organization_id=get_settings().organization_id,
                    assessment_id=aid,
                    commit=False,
                )
                await owner.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET created_at = TIMESTAMPTZ '1970-01-01 00:00:00+00' "
                        "WHERE id = :id"
                    ),
                    {"id": job.id},
                )
                await owner.commit()

            async def fake_adapter(j, s, update, cancel) -> ScanOutcome:
                await update(50, "fetch")
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=2,
                    elapsed_ms=1,
                    final_url=j.target_url,
                    progress=99,
                    response_headers={"server": ["nginx"]},
                    response_body="ok",
                    response_body_encoding="utf-8",
                    response_truncated=False,
                )

            worker = Worker(
                engine,
                worker_id=WORKER,
                scanner=Dispatcher(engine, gate=_open_gate(), adapter=fake_adapter).run,
                resolver=_public,
                heartbeat_seconds=60.0,
                analysis_client=DeterministicMockAI(),
            )
            assert await worker.run_once() is True

            async with pg_session() as owner:
                state = (
                    await owner.execute(
                        text(
                            "SELECT analysis_state, analysis_attempts "
                            "FROM execution_steps WHERE scan_job_id = :jid"
                        ),
                        {"jid": job.id},
                    )
                ).one()
                verdicts = (
                    (
                        await owner.execute(
                            text(
                                "SELECT verdict FROM findings WHERE assessment_id = :aid"
                            ),
                            {"aid": aid},
                        )
                    )
                    .scalars()
                    .all()
                )
            assert state == ("done", 1)
            assert verdicts == ["confirmed"]
        finally:
            await engine.dispose()
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_recovery_is_throttled_by_clock() -> None:
    from app.ai.contract import AnalysisResult

    host1, host2 = _host(), _host()

    async def scenario() -> None:
        aid1: uuid.UUID | None = None
        aid2: uuid.UUID | None = None
        now = [1000.0]
        engine = _engine()
        try:
            async with pg_session() as owner:
                aid1, _, _ = await _seed_analysis_step(owner, host=host1)
                await owner.commit()

            calls = 0

            class _Counting:
                async def analyze(self, request):
                    nonlocal calls
                    calls += 1
                    return AnalysisResult()

            worker = Worker(
                engine,
                worker_id=WORKER,
                scanner=_fast_scan,
                resolver=_public,
                heartbeat_seconds=60.0,
                analysis_client=_Counting(),
                clock=lambda: now[0],
            )
            await worker.run_once()
            assert calls == 1

            async with pg_session() as owner:
                aid2, _, _ = await _seed_analysis_step(owner, host=host2)
                await owner.commit()

            now[0] += 10.0
            await worker.run_once()
            assert calls == 1

            now[0] += 60.0
            await worker.run_once()
            assert calls == 2
        finally:
            await engine.dispose()
            await _cleanup_with_assessment(host1, aid1)
            await _cleanup_with_assessment(host2, aid2)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_recovery_handles_states_limits_and_exhaustion() -> None:
    """pending / stale running / cooldown 後 failed を回収し、上限 5 件と attempts>=3 除外を守る。"""
    hosts = [_host() for _ in range(7)]

    async def scenario() -> None:
        aids: list[tuple[str, uuid.UUID | None]] = []
        engine = _engine()
        try:
            async with pg_session() as owner:
                # 0: pending, 1: stale running (>120s), 2: failed cooldown (>600s)
                # 3..5: pending x3 (計 6 件回収可能 → 1 回の上限は 5 件)
                # 6: failed attempts=3 (除外対象)
                specs = [
                    (hosts[0], "pending", 0, None),
                    (hosts[1], "running", 1, 130),
                    (hosts[2], "failed", 1, 610),
                    (hosts[3], "pending", 0, None),
                    (hosts[4], "pending", 0, None),
                    (hosts[5], "pending", 0, None),
                    (hosts[6], "failed", 3, 9999),
                ]
                step_ids: list[uuid.UUID] = []
                for h, st, att, ago in specs:
                    aid, _, sid = await _seed_analysis_step(
                        owner,
                        host=h,
                        analysis_state=st,
                        analysis_attempts=att,
                        started_ago=ago,
                    )
                    aids.append((h, aid))
                    step_ids.append(sid)
                await owner.commit()

            now = [1000.0]
            worker = Worker(
                engine,
                worker_id=WORKER,
                scanner=_fast_scan,
                resolver=_public,
                heartbeat_seconds=60.0,
                analysis_client=DeterministicMockAI(),
                clock=lambda: now[0],
            )
            # 1 回目: 最大 5 件のみ回収
            await worker.run_once()
            async with pg_session() as owner:
                done_count_1 = await owner.scalar(
                    text(
                        "SELECT count(*) FROM execution_steps "
                        "WHERE id = ANY(:ids) AND analysis_state = 'done'"
                    ),
                    {"ids": step_ids[:6]},
                )
                exhausted_state = await owner.scalar(
                    text("SELECT analysis_state FROM execution_steps WHERE id = :sid"),
                    {"sid": step_ids[6]},
                )
            assert done_count_1 == 5
            assert exhausted_state == "failed"

            # 60 秒後にもう 1 回: 残り 1 件を回収（attempts=3 は引き続き除外）
            now[0] += 60.0
            await worker.run_once()
            async with pg_session() as owner:
                done_count_2 = await owner.scalar(
                    text(
                        "SELECT count(*) FROM execution_steps "
                        "WHERE id = ANY(:ids) AND analysis_state = 'done'"
                    ),
                    {"ids": step_ids[:6]},
                )
                exhausted_state_2 = (
                    await owner.execute(
                        text(
                            "SELECT analysis_state, analysis_attempts "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_ids[6]},
                    )
                ).one()
            assert done_count_2 == 6
            assert exhausted_state_2 == ("failed", 3)
        finally:
            await engine.dispose()
            for h, aid in aids:
                await _cleanup_with_assessment(h, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_recovery_cas_contention_between_two_workers() -> None:
    """2 つの Worker が同時 Recovery しても CAS で 1 回のみ解析される。"""
    from app.ai.contract import AnalysisResult, ProposedFinding

    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        engine = _engine()
        try:
            async with pg_session() as owner:
                aid, _, step_id = await _seed_analysis_step(owner, host=host)
                await owner.commit()

            calls = 0

            class _SlowClient:
                async def analyze(self, request):
                    nonlocal calls
                    calls += 1
                    await asyncio.sleep(0.05)
                    return AnalysisResult(
                        findings=[
                            ProposedFinding(
                                title="Server banner",
                                description="desc",
                                cwe_id="CWE-200",
                            )
                        ]
                    )

            client = _SlowClient()
            w1 = Worker(
                engine,
                worker_id="worker-a",
                scanner=_fast_scan,
                resolver=_public,
                heartbeat_seconds=60.0,
                analysis_client=client,
            )
            w2 = Worker(
                engine,
                worker_id="worker-b",
                scanner=_fast_scan,
                resolver=_public,
                heartbeat_seconds=60.0,
                analysis_client=client,
            )
            await asyncio.gather(w1.run_once(), w2.run_once())
            assert calls == 1
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT analysis_state, analysis_attempts "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
                cnt = await owner.scalar(
                    text("SELECT count(*) FROM findings WHERE execution_step_id = :sid"),
                    {"sid": step_id},
                )
            assert row == ("done", 1)
            assert cnt == 1
        finally:
            await engine.dispose()
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_recovery_failure_does_not_block_claim(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.services.scan_job_service import create_job

    host = _host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        engine = _engine()
        try:
            async with pg_session() as owner:
                aid = await _create_assessment_for_host(owner, host)
                job = await create_job(
                    owner,
                    target_url=f"https://{host}/",
                    scope=_http_fetch_scope(host),
                    profile="light",
                    organization_id=get_settings().organization_id,
                    assessment_id=aid,
                    commit=False,
                )
                await owner.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET created_at = TIMESTAMPTZ '1970-01-01 00:00:00+00' "
                        "WHERE id = :id"
                    ),
                    {"id": job.id},
                )
                await owner.commit()

            async def boom(*args, **kwargs):
                raise RuntimeError("recovery down")

            monkeypatch.setattr("app.orchestrator.analyze_pending_steps", boom)
            worker = Worker(
                engine,
                worker_id=WORKER,
                scanner=_fast_scan,
                resolver=_public,
                heartbeat_seconds=60.0,
                analysis_client=DeterministicMockAI(),
            )
            assert await worker.run_once() is True
            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "completed"
        finally:
            await engine.dispose()
            await _cleanup_with_assessment(host, aid)

    run_pg(scenario)
