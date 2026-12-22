"""Alembic マイグレーション基盤のユニットテスト。実 DB には接続しない。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy.pool import NullPool

from app import models
from app.core import config as config_module
from app.core import database as database_module
from app.core.config import Settings
from app.core.database import (
    build_migration_url,
    build_offline_url,
    create_migration_engine,
    run_with_migration_engine,
)
from app.models.base import Base

BACKEND_DIR = Path(__file__).resolve().parents[1]
ALEMBIC_DIR = BACKEND_DIR / "alembic"
INITIAL_REVISION = "4f3c1a9b7d2e"
HEAD_REVISION = "d5e6f7a8b9c0"

_RAW_URL = (
    "postgresql://postgres.ref:s3cretpw@db.example.supabase.co:5432/postgres?sslmode=require"
)


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "environment": "local",
        "log_level": "CRITICAL",
        "supabase_db_url": _RAW_URL,
    }
    base.update(overrides)
    return Settings(**base)


def _config() -> Config:
    return Config(str(BACKEND_DIR / "alembic.ini"))


class _FakeConnection:
    def __init__(self) -> None:
        pass

    async def __aenter__(self) -> "_FakeConnection":
        return self

    async def __aexit__(self, *_: object) -> bool:
        return False

    async def run_sync(self, callback: Any) -> None:
        callback(self)


class _FakeEngine:
    def __init__(self) -> None:
        self.disposed = 0

    def connect(self) -> _FakeConnection:
        return _FakeConnection()

    async def dispose(self) -> None:
        self.disposed += 1


# --- Base / metadata ---


def test_base_is_importable_and_exposes_metadata() -> None:
    assert Base.metadata is not None
    assert models.Base is Base


def test_models_package_shares_single_metadata() -> None:
    assert models.Base.metadata is Base.metadata


def test_metadata_has_naming_convention() -> None:
    assert Base.metadata.naming_convention["pk"] == "pk_%(table_name)s"


# --- alembic.ini ---


def test_alembic_ini_loads_expected_values() -> None:
    config = _config()

    assert config.get_main_option("script_location") == "alembic"
    assert config.get_main_option("sqlalchemy.url") == ""




def test_config_resolves_script_location() -> None:
    script = ScriptDirectory.from_config(_config())

    assert Path(script.dir).resolve() == ALEMBIC_DIR.resolve()



def test_alembic_ini_has_no_credentials() -> None:
    text = (BACKEND_DIR / "alembic.ini").read_text(encoding="utf-8")

    assert "postgresql://" not in text
    assert "supabase.co" not in text


# --- env.py ---


def test_env_py_has_no_hardcoded_url() -> None:
    text = (ALEMBIC_DIR / "env.py").read_text(encoding="utf-8")

    assert "postgresql://" not in text
    assert "supabase.co" not in text


def test_env_py_uses_async_engine() -> None:
    text = (ALEMBIC_DIR / "env.py").read_text(encoding="utf-8")

    assert "run_with_migration_engine" in text
    assert "asyncio.run" in text


def test_env_py_reuses_url_normalization() -> None:
    text = (ALEMBIC_DIR / "env.py").read_text(encoding="utf-8")

    assert "build_offline_url" in text
    assert "build_engine_url" not in text


def test_env_py_does_not_disable_existing_loggers() -> None:
    text = (ALEMBIC_DIR / "env.py").read_text(encoding="utf-8")

    assert "disable_existing_loggers=False" in text


def test_script_template_has_upgrade_and_downgrade() -> None:
    text = (ALEMBIC_DIR / "script.py.mako").read_text(encoding="utf-8")

    assert "${upgrades if upgrades else" in text
    assert "${downgrades if downgrades else" in text


# --- revisions ---


def test_head_is_the_phase1_revision() -> None:
    script = ScriptDirectory.from_config(_config())
    assert script.get_heads() == [HEAD_REVISION]


def test_revision_chain_reaches_initial() -> None:
    script = ScriptDirectory.from_config(_config())

    revision = script.get_revision(HEAD_REVISION)
    assert revision is not None
    assert revision.down_revision == "c4e5f6a7b8c9"

    seen: list[str] = []
    current = revision
    while current is not None:
        seen.append(current.revision)
        if current.down_revision is None:
            break
        current = script.get_revision(current.down_revision)
    assert seen[-1] == INITIAL_REVISION


def test_initial_revision_is_still_the_base() -> None:
    script = ScriptDirectory.from_config(_config())

    revision = script.get_revision(INITIAL_REVISION)
    assert revision is not None
    assert revision.down_revision is None

def test_initial_revision_loads_from_script_directory() -> None:
    script = ScriptDirectory.from_config(_config())

    revision = script.get_revision(INITIAL_REVISION)

    assert revision is not None
    assert revision.revision == INITIAL_REVISION
    assert revision.down_revision is None


def test_initial_revision_is_empty() -> None:
    path = ALEMBIC_DIR / "versions" / f"{INITIAL_REVISION}_initial_schema.py"
    text = path.read_text(encoding="utf-8")

    assert "def upgrade() -> None:\n    pass" in text
    assert "def downgrade() -> None:\n    pass" in text


# --- URL 生成 ---


def test_migration_url_reuses_normalization() -> None:
    url = build_migration_url(_settings())

    assert url.drivername == "postgresql+asyncpg"
    assert url.query["prepared_statement_cache_size"] == "0"
    assert "sslmode" not in url.query


def test_migration_url_masks_password_when_rendered() -> None:
    rendered = str(build_migration_url(_settings()))

    assert "s3cretpw" not in rendered
    assert "***" in rendered


def test_offline_url_has_no_credentials() -> None:
    url = build_offline_url(_settings())

    assert url.username is None
    assert url.password is None
    assert url.host == "db.example.supabase.co"
    assert url.port == 5432
    assert url.database == "postgres"
    assert url.query["prepared_statement_cache_size"] == "0"


def test_offline_url_has_no_masked_password_marker() -> None:
    assert "***" not in str(build_offline_url(_settings()))


# --- オフライン SQL ---


def test_offline_sql_has_no_password(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(config_module, "get_settings", _settings)

    command.upgrade(_config(), "head", sql=True)

    out = capsys.readouterr().out
    assert INITIAL_REVISION in out
    assert "BEGIN" in out
    assert "s3cretpw" not in out


def test_offline_generation_does_not_create_engine(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(config_module, "get_settings", _settings)

    def boom(*_: Any, **__: Any) -> Any:
        raise AssertionError("offline mode must not create an engine")

    monkeypatch.setattr(database_module, "create_migration_engine", boom)

    command.upgrade(_config(), "head", sql=True)

    assert INITIAL_REVISION in capsys.readouterr().out


def test_reevaluation_offline_upgrade_sql_has_no_double_semicolon(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(config_module, "get_settings", _settings)

    command.upgrade(_config(), "b3d4e5f6a7b8:c4e5f6a7b8c9", sql=True)

    out = capsys.readouterr().out
    assert "CREATE TABLE analysis_reevaluations" in out
    assert ";;" not in out
    assert "STALE_ATTEMPT_EXHAUSTED" in out
    assert "cancel_reason IS NULL" in out


def test_reevaluation_offline_downgrade_raises_runtime_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(config_module, "get_settings", _settings)

    with pytest.raises(RuntimeError, match="オフライン downgrade は非対応"):
        command.downgrade(_config(), "c4e5f6a7b8c9:b3d4e5f6a7b8", sql=True)


# --- エンジン ---


def test_migration_engine_uses_null_pool() -> None:
    engine = create_migration_engine(_settings())

    assert isinstance(engine.pool, NullPool)

def test_migration_engine_keeps_ssl_and_cache_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def capture(url: Any, **kwargs: Any) -> object:
        captured["url"] = url
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(database_module, "create_async_engine", capture)

    create_migration_engine(_settings())

    assert callable(captured["connect_args"]["prepared_statement_name_func"])
    assert captured["url"].query["prepared_statement_cache_size"] == "0"
    assert captured["connect_args"]["ssl"] == "require"
    assert captured["connect_args"]["statement_cache_size"] == 0
    assert captured["poolclass"] is NullPool


def test_migration_engine_does_not_reuse_app_pool_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        database_module,
        "create_async_engine",
        lambda url, **kwargs: captured.update(kwargs) or object(),
    )

    create_migration_engine(_settings(db_pool_size=9, db_max_overflow=9))

    assert "pool_size" not in captured
    assert "max_overflow" not in captured


def test_run_with_migration_engine_disposes_on_success(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = _FakeEngine()
    monkeypatch.setattr(database_module, "create_migration_engine", lambda _: engine)

    asyncio.run(run_with_migration_engine(_settings(), lambda connection: None))

    assert engine.disposed == 1


def test_run_with_migration_engine_disposes_on_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    engine = _FakeEngine()
    monkeypatch.setattr(database_module, "create_migration_engine", lambda _: engine)

    def boom(_: Any) -> None:
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError):
        asyncio.run(run_with_migration_engine(_settings(), boom))

    assert engine.disposed == 1


# --- 既存実装への無影響 ---


def test_app_database_still_uses_pool_settings() -> None:
    from app.core.database import Database

    database = Database(_settings(db_pool_size=4))

    assert database.enabled is True
    assert database._engine is not None
    assert database._engine.pool.size() == 4


def test_alembic_ini_is_ascii_only() -> None:
    text = (BACKEND_DIR / "alembic.ini").read_bytes().decode("ascii")

    assert "script_location = alembic" in text