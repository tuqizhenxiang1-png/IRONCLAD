"""Supabase PostgreSQL への接続管理。

- エンジンは生成時に 1 度だけ作り、以降は使い回す（ヘルスチェックごとに作らない）
- 疎通確認は軽量な SELECT 1 のみ
- 接続 URL はパスワードを伏せた形でのみログへ出す
- 例外は握り潰さずログに残し、呼び出し側には bool で返す
- Supavisor / pgbouncer の transaction mode でも動くよう prepared statement を無効化する
- URL 正規化と接続引数はマイグレーション（Alembic）と共有する
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable
from typing import Final
import uuid

from sqlalchemy import text
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.core.config import Settings

logger = logging.getLogger(__name__)

_DRIVER: Final[str] = "postgresql+asyncpg"
# asyncpg は未知のクエリパラメータで接続に失敗するため、必要なものだけ通す。
# prepared_statement_cache_size は方言が消費するので残してよい。
_ALLOWED_QUERY_KEYS: Final[frozenset[str]] = frozenset(
    {"application_name", "prepared_statement_cache_size"}
)
_MASK: Final[str] = "***"
_APP_NAME: Final[str] = "ironclad-api"


def build_engine_url(raw: str, *, statement_cache_size: int) -> URL:
    """接続文字列を asyncpg 用に正規化する。

    - ドライバを postgresql+asyncpg に固定
    - sslmode / pgbouncer など asyncpg が解釈できないパラメータを除去
    - prepared statement キャッシュは設定値で上書きする（方言が URL から読む）
    """
    url = make_url(raw)
    if url.drivername != _DRIVER:
        url = url.set(drivername=_DRIVER)
    filtered = {key: value for key, value in url.query.items() if key in _ALLOWED_QUERY_KEYS}
    url = url.set(query=filtered)
    return url.update_query_dict({"prepared_statement_cache_size": str(statement_cache_size)})


def _new_statement_name() -> str:
    """pgbouncer / Supavisor 配下でも衝突しない一意な prepared statement 名。

    連番名だと新しい接続が 1 から振り直し、同じバックエンド接続上の
    既存名と衝突する。
    """
    return f"__asyncpg_{uuid.uuid4().hex}__"


def build_connect_args(settings: Settings) -> dict[str, object]:
    """asyncpg.connect() が受け付ける形の引数を組み立てる。

    application_name は直接引数ではなく server_settings 経由で渡す。
    """
    return {
        "timeout": settings.db_connect_timeout,
        "statement_cache_size": settings.db_statement_cache_size,
        "ssl": "require" if settings.db_ssl_required else False,
        "server_settings": {"application_name": _APP_NAME},
        "prepared_statement_name_func": _new_statement_name,
    }



def build_migration_url(settings: Settings) -> URL:
    """マイグレーション用の接続 URL。

    アプリ用と同じ正規化を通すため、生成ロジックは二重実装しない。
    """
    return build_engine_url(
        settings.supabase_db_url,
        statement_cache_size=settings.db_statement_cache_size,
    )


def build_offline_url(settings: Settings) -> URL:
    """オフライン SQL 生成用の資格情報なし URL。

    正規化は共通化し、認証情報だけを落とす。
    これにより `alembic upgrade --sql` の出力にパスワードが現れない。
    """
    url = build_migration_url(settings)
    return URL.create(
        drivername=url.drivername,
        host=url.host,
        port=url.port,
        database=url.database,
        query=url.query,
    )


def create_migration_engine(settings: Settings, *, url: str | None = None) -> AsyncEngine:
    """マイグレーション専用エンジン。`url` 省略時は共通 URL。"""
    return create_async_engine(
        build_migration_url(settings)
        if url is None
        else build_engine_url(
            url, statement_cache_size=settings.db_statement_cache_size
        ),
        poolclass=NullPool,
        connect_args=build_connect_args(settings),
    )


async def run_with_migration_engine(
    settings: Settings,
    callback: Callable[[AsyncConnection], None],
) -> None:
    """マイグレーション用エンジンで接続し、成否にかかわらず必ず dispose する。"""
    engine = create_migration_engine(settings)
    try:
        async with engine.connect() as connection:
            await connection.run_sync(callback)
    finally:
        await engine.dispose()


class Database:
    """接続プールの保持と疎通確認を担う。"""

    def __init__(self, settings: Settings, *, url: str | None = None) -> None:
        self._settings = settings
        self._password = ""
        self._safe_url = ""
        self._engine: AsyncEngine | None = None

        raw = (url if url is not None else settings.supabase_db_url).strip()
        if not raw:
            logger.info("database_not_configured")
            return

        try:
            url = build_engine_url(raw, statement_cache_size=settings.db_statement_cache_size)
        except Exception as exc:  # 不正な URL でもアプリは起動させる
            logger.warning("database_url_invalid error=%s", type(exc).__name__)
            return

        self._password = url.password or ""
        self._safe_url = url.render_as_string(hide_password=True)

        self._engine = create_async_engine(
            url,
            pool_size=settings.db_pool_size,
            max_overflow=settings.db_max_overflow,
            pool_timeout=settings.db_pool_timeout,
            pool_recycle=settings.db_pool_recycle,
            pool_pre_ping=True,
            connect_args=build_connect_args(settings),
        )
        logger.info(
            "database_engine_configured url=%s pool_size=%s max_overflow=%s statement_cache=%s",
            self._safe_url,
            settings.db_pool_size,
            settings.db_max_overflow,
            settings.db_statement_cache_size,
        )

    @property
    def enabled(self) -> bool:
        return self._engine is not None

    def session(self) -> AsyncSession:
        """セッションを生成する。エンジン未設定なら例外。"""
        engine = self._engine
        if engine is None:
            raise RuntimeError("database is not configured")
        return AsyncSession(engine, expire_on_commit=False)

    @property
    def safe_url(self) -> str:
        """パスワードを伏せた接続文字列。"""
        return self._safe_url

    async def connect(self) -> bool:
        """起動時の初回疎通。再試行ループは張らず 1 回だけ試す。"""
        return await self.ping()

    async def ping(self) -> bool:
        """SELECT 1 で疎通確認する。失敗しても例外を外へ出さない。"""
        engine = self._engine
        if engine is None:
            return False

        try:
            async with asyncio.timeout(self._settings.db_health_timeout):
                async with engine.connect() as connection:
                    await connection.execute(text("SELECT 1"))
        except Exception as exc:
            logger.warning(
                "database_ping_failed error=%s detail=%s",
                type(exc).__name__,
                self._scrub(str(exc)),
            )
            return False
        return True

    async def close(self) -> None:
        """プールを解放する。二重呼び出しでも安全。"""
        engine = self._engine
        self._engine = None
        if engine is None:
            return
        try:
            await engine.dispose()
        except Exception as exc:
            logger.warning("database_dispose_failed error=%s", type(exc).__name__)

    def _scrub(self, message: str) -> str:
        """例外メッセージに混入したパスワードを伏せる。"""
        if self._password and self._password in message:
            return message.replace(self._password, _MASK)
        return message