"""隔離表の RLS 実効性。実 DB とロール作成が前提。"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import text

from app.models.scan_host_quarantine import QuarantineReason
from tests.conftest import create_queued_job, pg_session, purge_host, role_session, run_pg

ORG_A = uuid.uuid4()
ORG_B = uuid.uuid4()


async def _quarantine(session: Any, host: str, org: uuid.UUID) -> None:
    """組織 org のジョブを 1 件持ち、そのホストを隔離する。"""
    job = await create_queued_job(session, host=host)
    await session.execute(
        text("UPDATE scan_jobs SET organization_id = :org WHERE id = :id"),
        {"org": org, "id": job.id},
    )
    await session.execute(
        text(
            "INSERT INTO scan_host_quarantines (target_host, job_id, reason) "
            "VALUES (:host, :job, :reason)"
        ),
        {"host": host, "job": job.id, "reason": QuarantineReason.LEASE_EXPIRED.value},
    )
    await session.commit()


async def _count(session: Any, host: str) -> int:
    return (
        await session.execute(
            text("SELECT count(*) FROM v_host_quarantine_public WHERE target_host = :h"),
            {"h": host},
        )
    ).scalar_one()


@pytest.mark.integration
def test_web_sees_only_own_org_hosts() -> None:
    async def scenario() -> None:
        host_a = f"r{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"r{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _quarantine(owner, host_a, ORG_A)
                await _quarantine(owner, host_b, ORG_B)

            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :org, true)"),
                    {"org": str(ORG_A)},
                )
                assert await _count(web, host_a) == 1
                assert await _count(web, host_b) == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_sees_all_orgs() -> None:
    async def scenario() -> None:
        host_a = f"r{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"r{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _quarantine(owner, host_a, ORG_A)
                await _quarantine(owner, host_b, ORG_B)

            async with role_session("app_worker") as worker:
                assert await _count(worker, host_a) == 1
                assert await _count(worker, host_b) == 1
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)


@pytest.mark.integration
def test_web_without_org_context_sees_nothing() -> None:
    async def scenario() -> None:
        host = f"r{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _quarantine(owner, host, ORG_A)

            async with role_session("app_web") as web:
                assert await _count(web, host) == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_web_cannot_read_job_id_column() -> None:
    async def scenario() -> None:
        async with role_session("app_web") as web:
            with pytest.raises(Exception, match="permission denied"):
                await web.execute(text("SELECT job_id FROM scan_host_quarantines LIMIT 1"))

    run_pg(scenario)


@pytest.mark.integration
def test_worker_can_read_job_id_column() -> None:
    async def scenario() -> None:
        async with role_session("app_worker") as worker:
            await worker.execute(text("SELECT job_id FROM scan_host_quarantines LIMIT 1"))

    run_pg(scenario)


@pytest.mark.integration
def test_readonly_can_read_view_but_not_job_id() -> None:
    async def scenario() -> None:
        async with role_session("app_readonly") as readonly:
            await readonly.execute(
                text("SELECT target_host FROM v_host_quarantine_public LIMIT 1")
            )
            with pytest.raises(Exception, match="permission denied"):
                await readonly.execute(
                    text("SELECT job_id FROM scan_host_quarantines LIMIT 1")
                )

    run_pg(scenario)


# --- R6: Worker の書き込み ---


@pytest.mark.integration
def test_worker_can_insert_quarantine() -> None:
    async def scenario() -> None:
        host = f"w{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host)
                job_id = job.id
                await owner.commit()

            async with role_session("app_worker") as worker:
                await worker.execute(
                    text(
                        "INSERT INTO scan_host_quarantines (target_host, job_id, reason) "
                        "VALUES (:host, :job, :reason)"
                    ),
                    {
                        "host": host,
                        "job": job_id,
                        "reason": QuarantineReason.LEASE_EXPIRED.value,
                    },
                )
                assert await _count(worker, host) == 1
                await worker.commit()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_insert_is_idempotent_on_conflict() -> None:
    async def scenario() -> None:
        host = f"w{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                job = await create_queued_job(owner, host=host)
                job_id = job.id
                await owner.commit()

            async with role_session("app_worker") as worker:
                for _ in range(2):
                    await worker.execute(
                        text(
                            "INSERT INTO scan_host_quarantines (target_host, job_id, reason) "
                            "VALUES (:host, :job, :reason) "
                            "ON CONFLICT (target_host) DO NOTHING"
                        ),
                        {
                            "host": host,
                            "job": job_id,
                            "reason": QuarantineReason.LEASE_EXPIRED.value,
                        },
                    )
                assert await _count(worker, host) == 1
                await worker.commit()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_can_delete_quarantine() -> None:
    async def scenario() -> None:
        host = f"w{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _quarantine(owner, host, ORG_A)

            async with role_session("app_worker") as worker:
                await worker.execute(
                    text("DELETE FROM scan_host_quarantines WHERE target_host = :h"),
                    {"h": host},
                )
                assert await _count(worker, host) == 0
                await worker.commit()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_web_cannot_insert_quarantine() -> None:
    async def scenario() -> None:
        async with role_session("app_web") as web:
            with pytest.raises(Exception, match="permission denied"):
                await web.execute(
                    text(
                        "INSERT INTO scan_host_quarantines (target_host, job_id, reason) "
                        "VALUES ('web.example.com', gen_random_uuid(), 'LEASE_EXPIRED')"
                    )
                )

    run_pg(scenario)


@pytest.mark.integration
def test_web_cannot_delete_quarantine() -> None:
    async def scenario() -> None:
        async with role_session("app_web") as web:
            with pytest.raises(Exception, match="permission denied"):
                await web.execute(
                    text("DELETE FROM scan_host_quarantines WHERE target_host = 'x'")
                )

    run_pg(scenario)


@pytest.mark.integration
def test_readonly_sees_all_orgs_through_view() -> None:
    async def scenario() -> None:
        host_a = f"o{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _quarantine(owner, host_a, ORG_A)
                await _quarantine(owner, host_b, ORG_B)

            async with role_session("app_readonly") as readonly:
                for host in (host_a, host_b):
                    assert (
                        await readonly.execute(
                            text(
                                "SELECT count(*) FROM v_host_quarantine_public "
                                "WHERE target_host = :h"
                            ),
                            {"h": host},
                        )
                    ).scalar_one() == 1
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)

