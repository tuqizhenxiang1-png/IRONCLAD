"""app_worker の DELETE 権限。PostgreSQL 実接続が必要。"""

from __future__ import annotations

import pytest
from sqlalchemy import text

from app.models.scan_host_quarantine import ScanHostQuarantine
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


async def _job_with_quarantine(session, host: str):
    """削除対象として、ジョブ 1 件と隔離 1 件を作る。"""
    job = await create_job(
        session,
        target_url=f"https://{host}/",
        scope=build_scope(host),
        profile="light",
        commit=False,
    )
    session.add(
        ScanHostQuarantine(target_host=host, job_id=job.id, reason="LEASE_EXPIRED")
    )
    await session.flush()
    return job


@pytest.mark.integration
def test_worker_can_delete_each_table() -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _job_with_quarantine(owner, host)
                await owner.commit()

            async with role_session("app_worker") as worker:
                await worker.execute(
                    text("delete from scan_job_events where job_id = :i"), {"i": job.id}
                )
                await worker.execute(
                    text("delete from scan_host_quarantines where job_id = :i"),
                    {"i": job.id},
                )
                await worker.execute(
                    text("delete from scan_jobs where id = :i"), {"i": job.id}
                )
                await worker.commit()

            async with pg_session() as owner:
                remaining = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where id = :i"),
                        {"i": job.id},
                    )
                ).scalar_one()
                assert remaining == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_can_purge_with_subquery() -> None:
    """purge の実文と同じ形（job_id を副問い合わせで引く）が通ること。"""
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _job_with_quarantine(owner, host)
                await owner.commit()

            async with role_session("app_worker") as worker:
                for statement in (
                    "delete from scan_job_events where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_host_quarantines where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_jobs where target_host = :h",
                ):
                    await worker.execute(text(statement), {"h": host})
                await worker.commit()

            async with pg_session() as owner:
                remaining = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where target_host = :h"),
                        {"h": host},
                    )
                ).scalar_one()
                assert remaining == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_delete_is_limited_to_its_own_rows() -> None:
    """DELETE 自体は全件可能。条件を絞れば他ホストは残ること。"""
    keep_host = new_host()
    drop_host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                await _job_with_quarantine(owner, keep_host)
                await _job_with_quarantine(owner, drop_host)
                await owner.commit()

            async with role_session("app_worker") as worker:
                for statement in (
                    "delete from scan_job_events where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_host_quarantines where job_id in "
                    "(select id from scan_jobs where target_host = :h)",
                    "delete from scan_jobs where target_host = :h",
                ):
                    await worker.execute(text(statement), {"h": drop_host})
                await worker.commit()

            async with pg_session() as owner:
                kept = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where target_host = :h"),
                        {"h": keep_host},
                    )
                ).scalar_one()
                assert kept == 1
                dropped = (
                    await owner.execute(
                        text("select count(*) from scan_jobs where target_host = :h"),
                        {"h": drop_host},
                    )
                ).scalar_one()
                assert dropped == 0
        finally:
            async with pg_session() as owner:
                await purge_host(owner, keep_host)
                await purge_host(owner, drop_host)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("role", ["app_web", "app_readonly"])
def test_other_roles_cannot_delete(role: str) -> None:
    host = new_host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _job_with_quarantine(owner, host)
                await owner.commit()

            async with role_session(role) as session:
                with pytest.raises(Exception, match="permission denied"):
                    await session.execute(
                        text("delete from scan_jobs where id = :i"), {"i": job.id}
                    )
                await session.rollback()
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)
