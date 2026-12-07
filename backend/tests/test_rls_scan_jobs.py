"""scan_jobs の RLS 実効性。実 DB 前提。"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text

from app.core.org_context import set_org_context
from tests.conftest import pg_session, purge_host, role_session, run_pg

ORG_A = uuid.UUID("11111111-1111-1111-1111-111111111111")
ORG_B = uuid.UUID("22222222-2222-2222-2222-222222222222")


async def _job(session, host: str, org: uuid.UUID | None) -> uuid.UUID:
    return (
        await session.execute(
            text(
                "INSERT INTO scan_jobs (target_url, target_host, scan_profile, scope, "
                "organization_id) VALUES (:u, :h, 'light', '{}'::jsonb, :o) RETURNING id"
            ),
            {"u": f"https://{host}/", "h": host, "o": org},
        )
    ).scalar_one()


async def _count(session, host: str) -> int:
    return (
        await session.execute(
            text("SELECT count(*) FROM scan_jobs WHERE target_host = :h"), {"h": host}
        )
    ).scalar_one()


@pytest.mark.integration
def test_web_sees_own_org_only() -> None:
    async def scenario() -> None:
        host_a = f"o{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _job(owner, host_a, ORG_A)
                await _job(owner, host_b, ORG_B)
                await owner.commit()

            async with role_session("app_web") as web:
                await set_org_context(web, ORG_A)
                assert await _count(web, host_a) == 1
                assert await _count(web, host_b) == 0
                await web.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)


@pytest.mark.integration
def test_web_without_org_context_sees_nothing() -> None:
    async def scenario() -> None:
        host = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _job(owner, host, ORG_A)
                await owner.commit()

            async with role_session("app_web") as web:
                assert await _count(web, host) == 0
                await web.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_web_insert_own_org_succeeds() -> None:
    async def scenario() -> None:
        host = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with role_session("app_web") as web:
                await set_org_context(web, ORG_A)
                await _job(web, host, ORG_A)
                await web.commit()

            async with pg_session() as owner:
                assert await _count(owner, host) == 1
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_web_insert_foreign_org_is_rejected() -> None:
    async def scenario() -> None:
        host = f"o{uuid.uuid4().hex[:8]}.example.com"
        async with role_session("app_web") as web:
            await set_org_context(web, ORG_A)
            with pytest.raises(Exception, match="row-level security"):
                await _job(web, host, ORG_B)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_sees_all_orgs() -> None:
    async def scenario() -> None:
        host_a = f"o{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                await _job(owner, host_a, ORG_A)
                await _job(owner, host_b, ORG_B)
                await owner.commit()

            async with role_session("app_worker") as worker:
                assert await _count(worker, host_a) == 1
                assert await _count(worker, host_b) == 1
                await worker.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)


@pytest.mark.integration
def test_web_updates_own_org_only() -> None:
    async def scenario() -> None:
        host_a = f"o{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                mine = await _job(owner, host_a, ORG_A)
                other = await _job(owner, host_b, ORG_B)
                await owner.commit()

            async with role_session("app_web") as web:
                await set_org_context(web, ORG_A)
                assert (
                    await web.execute(
                        text("UPDATE scan_jobs SET progress = 10 WHERE id = :i"),
                        {"i": mine},
                    )
                ).rowcount == 1
                assert (
                    await web.execute(
                        text("UPDATE scan_jobs SET progress = 10 WHERE id = :i"),
                        {"i": other},
                    )
                ).rowcount == 0
                await web.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)


@pytest.mark.integration
def test_web_update_cannot_change_org() -> None:
    async def scenario() -> None:
        host = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                job = await _job(owner, host, ORG_A)
                await owner.commit()

            async with role_session("app_web") as web:
                await set_org_context(web, ORG_A)
                with pytest.raises(Exception, match="row-level security"):
                    await web.execute(
                        text("UPDATE scan_jobs SET organization_id = :o WHERE id = :i"),
                        {"o": ORG_B, "i": job},
                    )
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_web_reads_events_of_own_org_only() -> None:
    async def scenario() -> None:
        host_a = f"o{uuid.uuid4().hex[:8]}.example.com"
        host_b = f"o{uuid.uuid4().hex[:8]}.example.com"
        try:
            async with pg_session() as owner:
                mine = await _job(owner, host_a, ORG_A)
                other = await _job(owner, host_b, ORG_B)
                for job_id in (mine, other):
                    await owner.execute(
                        text(
                            "INSERT INTO scan_job_events (job_id, event_type, from_status, "
                            "to_status, actor, fence) VALUES (:i, 'job_created', NULL, "
                            "'queued', 'system', 0)"
                        ),
                        {"i": job_id},
                    )
                await owner.commit()

            async with role_session("app_web") as web:
                await set_org_context(web, ORG_A)
                assert (
                    await web.execute(
                        text("SELECT count(*) FROM scan_job_events WHERE job_id = :i"),
                        {"i": mine},
                    )
                ).scalar_one() == 1
                assert (
                    await web.execute(
                        text("SELECT count(*) FROM scan_job_events WHERE job_id = :i"),
                        {"i": other},
                    )
                ).scalar_one() == 0
                await web.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host_a)
                await purge_host(owner, host_b)

    run_pg(scenario)
