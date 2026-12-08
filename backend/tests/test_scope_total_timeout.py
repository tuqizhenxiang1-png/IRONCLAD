"""total_timeout_ms の補填と除去。migration の SQL を直接検証する。"""

from __future__ import annotations

import importlib.util
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select, text

from app.models.scan_job import ScanJob
from app.services.scope_snapshot import ScopeSnapshot
from tests.conftest import create_queued_job, pg_session, purge_host, run_pg

REVISION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "q1a4e7b2d9f3_add_total_timeout_ms.py"
)


def _revision() -> Any:
    spec = importlib.util.spec_from_file_location("q1a4e7b2d9f3", REVISION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _host() -> str:
    return f"c{uuid.uuid4().hex[:12]}.example.com"


async def _strip(session: Any, job_id: Any) -> None:
    await session.execute(
        text(
            "UPDATE scan_jobs SET scope = scope #- '{limits,total_timeout_ms}' "
            "WHERE id = :id"
        ),
        {"id": job_id},
    )
    await session.commit()


async def _scope_of(session: Any, job_id: Any) -> dict[str, Any]:
    return (
        await session.execute(select(ScanJob.scope).where(ScanJob.id == job_id))
    ).scalar_one()


@pytest.mark.integration
def test_upgrade_backfills_missing_key() -> None:
    host = _host()
    revision = _revision()

    async def scenario() -> None:
        async with pg_session() as session:
            try:
                job = await create_queued_job(session, host=host)
                await _strip(session, job.id)
                assert (
                    "total_timeout_ms"
                    not in (await _scope_of(session, job.id))["limits"]
                )

                await session.execute(text(revision.BACKFILL_SQL))
                await session.commit()

                scope = await _scope_of(session, job.id)
                assert scope["limits"]["total_timeout_ms"] == 600_000
                ScopeSnapshot.model_validate(scope)
            finally:
                await session.rollback()
                await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_upgrade_is_idempotent() -> None:
    host = _host()
    revision = _revision()

    async def scenario() -> None:
        async with pg_session() as session:
            try:
                job = await create_queued_job(session, host=host)
                await _strip(session, job.id)

                await session.execute(text(revision.BACKFILL_SQL))
                await session.execute(text(revision.BACKFILL_SQL))
                await session.commit()

                assert (
                    (await _scope_of(session, job.id))["limits"]["total_timeout_ms"]
                    == 600_000
                )
            finally:
                await session.rollback()
                await purge_host(session, host)

    run_pg(scenario)


@pytest.mark.integration
def test_downgrade_removes_only_added_key() -> None:
    host = _host()
    revision = _revision()

    async def scenario() -> None:
        async with pg_session() as session:
            try:
                job = await create_queued_job(session, host=host)
                await session.execute(text(revision.BACKFILL_SQL))
                await session.commit()

                await session.execute(text(revision.REMOVE_SQL))
                await session.commit()

                limits = (await _scope_of(session, job.id))["limits"]
                assert "total_timeout_ms" not in limits
                assert limits["request_timeout_ms"] == 10_000
                assert limits["max_response_bytes"] == 1_000_000
            finally:
                await session.rollback()
                await purge_host(session, host)

    run_pg(scenario)
