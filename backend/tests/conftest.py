"""テスト共通フィクスチャ。実 DB に依存させないためのフェイクを提供する。"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import delete, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.reaper import reap_expired_job
from app.services.scan_job_service import create_job
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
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
    assert get_settings().db_label == "dev", (
        "integration テストは IRONCLAD_DB_LABEL=dev の接続先でのみ実行する"
    )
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
    """対象ホストの Job と、それを参照する Quarantine を削除する。

    ScanHostQuarantine.job_id は ON DELETE RESTRICT のため、参照元を先に消す。
    削除対象は先に確定させ、再評価しない。
    """
    job_ids = (
        await session.execute(select(ScanJob.id).where(ScanJob.target_host == host))
    ).scalars().all()

    quarantine_hosts = (
        await session.execute(
            select(ScanHostQuarantine.target_host).where(
                or_(
                    ScanHostQuarantine.target_host == host,
                    ScanHostQuarantine.job_id.in_(job_ids),
                )
            )
        )
    ).scalars().all()

    if job_ids:
        await session.execute(
            delete(ScanJobEvent).where(ScanJobEvent.job_id.in_(job_ids))
        )
    if quarantine_hosts:
        await session.execute(
            delete(ScanHostQuarantine).where(
                ScanHostQuarantine.target_host.in_(quarantine_hosts)
            )
        )
    if job_ids:
        await session.execute(delete(ScanJob).where(ScanJob.id.in_(job_ids)))
    await session.commit()


def new_host() -> str:
    """テスト専用ホスト。他テストと衝突させない。"""
    return f"c{uuid.uuid4().hex[:12]}.example.com"


def build_scope(host: str) -> ScopeSnapshot:
    return ScopeSnapshot(
        allowed_hosts=[host],
        allowed_cidrs=["0.0.0.0/0", "::/0"],
        allowed_ports=[80, 443],
        allowed_paths=["/"],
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


async def create_queued_job(
    session: AsyncSession, *, host: str | None = None, oldest: bool = False
) -> ScanJob:
    """専用ホスト上に queued ジョブを 1 件作る。oldest=True で最古に固定する。"""
    host = host or new_host()
    url_host = f"[{host}]" if ":" in host else host
    job = await create_job(
        session,
        target_url=f"https://{url_host}/",
        scope=build_scope(host),
        profile="light",
        commit=False,
    )
    if oldest:
        await session.execute(
            text(
                "UPDATE scan_jobs SET created_at = TIMESTAMPTZ '1970-01-01 00:00:00+00' "
                "WHERE id = :id"
            ),
            {"id": job.id},
        )
        await session.flush()
        await session.refresh(job)
    return job


async def create_expired_job(
    session: AsyncSession, *, status: str = "running", host: str | None = None
) -> ScanJob:
    """失効済みリースを持つジョブを作る。status は validating/running/cancelling。"""
    job = await create_queued_job(session, host=host)
    await session.execute(
        text(
            "UPDATE scan_jobs "
            "SET status = :status, "
            "    lease_owner = 'dead-worker', "
            "    lease_expires_at = now() - interval '1 second', "
            "    fence = 1, "
            "    started_at = now() "
            "WHERE id = :id"
        ),
        {"status": status, "id": job.id},
    )
    await session.flush()
    await session.refresh(job)
    return job


async def drain_expired_jobs(session: AsyncSession) -> int:
    """失効済みジョブを全て処理して空にする。Reaper テストの前提を固定する。"""
    count = 0
    while await reap_expired_job(session) is not None:
        count += 1
    return count


_ALLOWED_ROLES = frozenset({"app_web", "app_worker", "app_readonly"})


@asynccontextmanager
async def role_session(role: str) -> AsyncIterator[AsyncSession]:
    """ロールを切り替えたセッション。RLS の実効性検証に使う。"""
    if role not in _ALLOWED_ROLES:
        raise ValueError(f"unknown role: {role}")
    engine = create_migration_engine(get_settings())
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            await session.execute(text(f"SET LOCAL ROLE {role}"))
            yield session
    finally:
        await engine.dispose()
