"""Alembic 非同期マイグレーション環境。

- 接続 URL の正規化・SSL・prepared statement 無効化は app.core.database を再利用する
- プールは持たせず NullPool を使い、実行後に必ず dispose する
- オフライン SQL 生成では認証情報を含まない URL を使い、DB へ接続しない
"""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy.ext.asyncio import AsyncConnection

from app import models
from app.core.config import Settings, get_settings
from app.core.database import build_offline_url, run_with_migration_engine

config = context.config

if config.config_file_name is not None:
    # アプリ側ロガーを無効化しない（テストや併用時に影響させない）
    fileConfig(config.config_file_name, disable_existing_loggers=False)

target_metadata = models.Base.metadata


def _settings() -> Settings:
    """設定を取得し、URL 未設定なら明示的に失敗させる。"""
    settings = get_settings()
    if not settings.database_configured:
        raise RuntimeError(
            "IRONCLAD_SUPABASE_DB_URL is not configured. Set it in backend/.env"
        )
    return settings


def do_run_migrations(connection: AsyncConnection) -> None:
    """同期コンテキストでマイグレーションを実行する。"""
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
        compare_server_default=False,
        include_schemas=False,
    )
    with context.begin_transaction():
        context.run_migrations()


async def run_async_migrations() -> None:
    await run_with_migration_engine(_settings(), do_run_migrations)


def run_migrations_offline() -> None:
    """SQL 出力のみ行うモード。

    認証情報を含まない URL を渡すため、出力にもパスワードは現れない。
    context.configure(url=...) は接続を張らない。
    """
    url = build_offline_url(_settings())
    context.configure(
        url=str(url),
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    asyncio.run(run_async_migrations())


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()