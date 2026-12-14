"""ホスト単位の排他制御（PostgreSQL アドバイザリロック）。

`SET LOCAL` は 1 文を消費するため、`set_config(..., true)` を FROM 副問い合わせに
置いてロックと同じ 1 文で実行する。PostgreSQL は FROM を target list より先に
評価するため、timeout 設定 → ロック取得の順序が決定的になる。
"""

from __future__ import annotations

import uuid
from typing import Final

from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.services.errors import HostLockTimeoutError
from app.services.target_normalizer import normalize_host

LOCK_NAMESPACE: Final[str] = "ironclad:host:"
DEFAULT_LOCK_TIMEOUT: Final[str] = "5s"
_LOCK_TIMEOUT_SQLSTATE: Final[str] = "55P03"

_LOCK_SQL: Final[str] = (
    "SELECT pg_advisory_xact_lock(hashtextextended(:key, 0)) "
    "FROM (SELECT set_config('lock_timeout', :timeout, true)) AS _cfg"
)
_JOB_LOCK_SQL: Final[str] = (
    "SELECT j.id FROM scan_jobs j, (SELECT set_config('lock_timeout', :timeout, true)) cfg "
    "WHERE j.id = :job_id FOR UPDATE"
)


def lock_key(target_host: str) -> str:
    """アドバイザリロックのキー文字列。

    キー生成側でも正規化する。正規化済みの値でも結果は変わらない（冪等）。
    """
    return f"{LOCK_NAMESPACE}{normalize_host(target_host)}"


async def acquire_host_lock(
    session: AsyncSession,
    target_host: str,
    *,
    timeout: str = DEFAULT_LOCK_TIMEOUT,
) -> None:
    """ホストの排他ロックを取得する。"""
    try:
        await session.execute(
            text(_LOCK_SQL), {"key": lock_key(target_host), "timeout": timeout}
        )
    except DBAPIError as exc:
        sqlstate = getattr(exc.orig, "sqlstate", None) or ""
        if _LOCK_TIMEOUT_SQLSTATE in str(sqlstate) or _LOCK_TIMEOUT_SQLSTATE in str(exc):
            raise HostLockTimeoutError(f"lock timeout: {target_host}") from exc
        raise


async def acquire_job_lock(
    session: AsyncSession, job_id: uuid.UUID, *, timeout: str = DEFAULT_LOCK_TIMEOUT
) -> None:
    """ジョブ行の排他ロックを取得する。"""
    try:
        await session.execute(
            text(_JOB_LOCK_SQL), {"job_id": job_id, "timeout": timeout}
        )
    except DBAPIError as exc:
        sqlstate = getattr(exc.orig, "sqlstate", None) or ""
        if _LOCK_TIMEOUT_SQLSTATE in str(sqlstate) or _LOCK_TIMEOUT_SQLSTATE in str(exc):
            raise HostLockTimeoutError(f"job lock timeout: {job_id}") from exc
        raise