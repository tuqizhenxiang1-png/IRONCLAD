"""テスト共通フィクスチャ。実 DB に依存させないためのフェイクを提供する。"""

from __future__ import annotations

import pytest


class FakeDatabase:
    """`Database` の最小互換フェイク。"""

    def __init__(self, *, ok: bool = True) -> None:
        self.ok = ok
        self.connect_calls = 0
        self.ping_calls = 0
        self.close_calls = 0

    async def connect(self) -> bool:
        self.connect_calls += 1
        return self.ok

    async def ping(self) -> bool:
        self.ping_calls += 1
        return self.ok

    async def close(self) -> None:
        self.close_calls += 1


@pytest.fixture()
def fake_db_ok() -> FakeDatabase:
    return FakeDatabase(ok=True)


@pytest.fixture()
def fake_db_down() -> FakeDatabase:
    return FakeDatabase(ok=False)

import asyncio
from collections.abc import AsyncIterator, Callable, Coroutine
from contextlib import asynccontextmanager
from typing import Any, TypeVar

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob, ScanJobEvent

T = TypeVar("T")


def require_database() -> None:
    if not get_settings().database_configured:
        pytest.skip("IRONCLAD_SUPABASE_DB_URL is not configured")


def run_pg(factory: Callable[[], Coroutine[Any, Any, T]]) -> T:
    """PostgreSQL 統合テスト用の同期ラッパー。"""
    require_database()
    return asyncio.run(factory())


@asynccontextmanager
async def pg_session() -> AsyncIterator[AsyncSession]:
    engine = create_migration_engine(get_settings())
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            yield session
    finally:
        await engine.dispose()


async def purge_host(session: AsyncSession, host: str) -> None:
    job_ids = (
        await session.execute(select(ScanJob.id).where(ScanJob.target_host == host))
    ).scalars().all()
    if job_ids:
        await session.execute(
            delete(ScanJobEvent).where(ScanJobEvent.job_id.in_(job_ids))
        )
    await session.execute(
        delete(ScanHostQuarantine).where(ScanHostQuarantine.target_host == host)
    )
    await session.execute(delete(ScanJob).where(ScanJob.target_host == host))
    await session.commit()