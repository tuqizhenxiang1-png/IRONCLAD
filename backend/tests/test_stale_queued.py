"""滞留 queued の回収。PostgreSQL 実接続が必要。"""

from __future__ import annotations

import pytest
from sqlalchemy import select, text

from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.reaper import fail_stale_queued
from tests.conftest import create_queued_job, new_host, pg_session, purge_host, run_pg


async def _backdate(session, job_id, seconds: int) -> None:
    await session.execute(
        text(
            "UPDATE scan_jobs SET created_at = now() - make_interval(secs => :s) "
            "WHERE id = :i"
        ),
        {"s": seconds, "i": job_id},
    )
    await session.flush()


async def _ensure_control_active(session) -> None:
    await session.execute(
        text(
            "UPDATE global_control "
            "SET stopped = false, stopped_at = NULL, stopped_by = NULL, heartbeat_at = now() "
            "WHERE id = 1"
        )
    )


@pytest.mark.integration
def test_stale_queued_is_failed() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _ensure_control_active(owner)
                job = await create_queued_job(owner, host=host)
                await _backdate(owner, job.id, 3600)
                await owner.commit()

            async with pg_session() as session:
                assert await fail_stale_queued(session) == 1

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "STALE_QUEUED"
                assert row.fence == 1
                assert (
                    row.planned_url_count,
                    row.processed_url_count,
                    row.unreached_url_count,
                ) == (1, 1, 1)
                events = (
                    await owner.execute(
                        select(
                            ScanJobEvent.event_type, ScanJobEvent.event_metadata
                        ).where(ScanJobEvent.job_id == job.id)
                    )
                ).all()
                assert ("scan_failed", {"error_code": "STALE_QUEUED"}) in events
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_fresh_queued_is_untouched() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _ensure_control_active(owner)
                job = await create_queued_job(owner, host=host)
                await owner.commit()

            async with pg_session() as session:
                assert await fail_stale_queued(session) == 0
                assert session.in_transaction() is False

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "queued"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_quarantined_host_is_untouched() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _ensure_control_active(owner)
                job = await create_queued_job(owner, host=host)
                await _backdate(owner, job.id, 3600)
                owner.add(
                    ScanHostQuarantine(
                        target_host=host, job_id=job.id, reason="LEASE_EXPIRED"
                    )
                )
                await owner.commit()

            async with pg_session() as session:
                assert await fail_stale_queued(session) == 0
                assert session.in_transaction() is False

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "queued"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_batch_limit_is_respected() -> None:
    hosts = [new_host() for _ in range(3)]

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _ensure_control_active(owner)
                for host in hosts:
                    job = await create_queued_job(owner, host=host)
                    await _backdate(owner, job.id, 3600)
                await owner.commit()

            async with pg_session() as session:
                assert await fail_stale_queued(session, limit=2) == 2

            async with pg_session() as owner:
                remaining = (
                    await owner.execute(
                        text(
                            "select count(*) from scan_jobs "
                            "where status = 'queued' and target_host = any(:h)"
                        ),
                        {"h": hosts},
                    )
                ).scalar_one()
                assert remaining == 1
        finally:
            async with pg_session() as owner:
                for host in hosts:
                    await purge_host(owner, host)

    run_pg(scenario)
