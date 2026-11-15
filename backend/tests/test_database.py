"""DB 接続管理の単体テスト。実 DB には接続しない。"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable
from typing import Any, TypeVar

import pytest
from sqlalchemy.ext.asyncio import AsyncEngine

from app.core import database as database_module
from app.core.config import Settings
from app.core.database import Database, build_engine_url

T = TypeVar("T")

_RAW_URL = (
    "postgresql://postgres.abcdefgh:s3cretpw@db.example.supabase.co:5432/postgres"
    "?sslmode=require&pgbouncer=true"
)


def run(awaitable: Awaitable[T]) -> T:
    return asyncio.run(awaitable)


def _settings(**overrides: Any) -> Settings:
    base: dict[str, Any] = {
        "_env_file": None,
        "environment": "local",
        "log_level": "CRITICAL",
        "supabase_db_url": _RAW_URL,
    }
    base.update(overrides)
    return Settings(**base)


class _FakeConnection:
    def __init__(self, engine: "_FakeEngine") -> None:
        self._engine = engine

    async def execute(self, statement: object) -> None:
        self._engine.statements.append(str(statement))
        if self._engine.error is not None:
            raise self._engine.error

    async def __aenter__(self) -> "_FakeConnection":
        return self

    async def __aexit__(self, *_: object) -> bool:
        return False


class _FakeEngine:
    def __init__(self, error: Exception | None = None, delay: float = 0.0) -> None:
        self.error = error
        self.delay = delay
        self.statements: list[str] = []
        self.dispose_calls = 0

    def connect(self) -> "_FakeConnection":
        return _FakeConnection(self)

    async def dispose(self) -> None:
        self.dispose_calls += 1


class _SlowEngine(_FakeEngine):
    def connect(self) -> Any:
        engine = self

        class _Ctx:
            async def __aenter__(self) -> None:
                await asyncio.sleep(engine.delay)

            async def __aexit__(self, *_: object) -> bool:
                return False

        return _Ctx()


def _db_with(engine: Any, **overrides: Any) -> Database:
    database = Database(_settings(**overrides))
    database._engine = engine
    return database


def test_url_is_normalized_to_asyncpg() -> None:
    url = build_engine_url(_RAW_URL, statement_cache_size=0)

    assert url.drivername == "postgresql+asyncpg"
    assert "sslmode" not in url.query
    assert "pgbouncer" not in url.query
    assert url.query["prepared_statement_cache_size"] == "0"


def test_prepared_statement_cache_is_disabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def capture(url: Any, **kwargs: Any) -> object:
        captured["url"] = url
        captured.update(kwargs)
        return object()

    monkeypatch.setattr(database_module, "create_async_engine", capture)

    Database(_settings())

    assert captured["url"].query["prepared_statement_cache_size"] == "0"
    assert captured["connect_args"]["statement_cache_size"] == 0

def test_safe_url_masks_password() -> None:
    database = Database(_settings())

    assert database.enabled is True
    assert database.safe_url.startswith("postgresql+asyncpg://")
    assert "***" in database.safe_url
    assert "s3cretpw" not in database.safe_url


def test_engine_uses_configured_pool_limits() -> None:
    database = Database(_settings(db_pool_size=4, db_max_overflow=1))
    engine = database._engine

    assert isinstance(engine, AsyncEngine)
    assert engine.pool.size() == 4


def test_unconfigured_database_has_no_engine() -> None:
    database = Database(_settings(supabase_db_url=""))

    assert database.enabled is False
    assert run(database.ping()) is False
    assert run(database.connect()) is False


def test_invalid_url_does_not_raise() -> None:
    database = Database(_settings(supabase_db_url="not-a-url"))

    assert database.enabled is False
    assert run(database.ping()) is False


def test_ping_uses_select_1() -> None:
    engine = _FakeEngine()
    database = _db_with(engine)

    assert run(database.ping()) is True
    assert engine.statements == ["SELECT 1"]


def test_ping_returns_false_on_error() -> None:
    engine = _FakeEngine(error=RuntimeError("boom"))
    database = _db_with(engine)

    assert run(database.ping()) is False


def test_ping_returns_false_on_timeout() -> None:
    engine = _SlowEngine(delay=0.3)
    database = _db_with(engine, db_health_timeout=0.05)

    assert run(database.ping()) is False


def test_engine_is_not_recreated_per_ping(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[int] = []
    original = database_module.create_async_engine

    def counting(*args: Any, **kwargs: Any) -> Any:
        created.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(database_module, "create_async_engine", counting)
    database = Database(_settings())
    database._engine = _FakeEngine()

    run(database.ping())
    run(database.ping())

    assert len(created) == 1


def test_close_disposes_pool_and_is_idempotent() -> None:
    engine = _FakeEngine()
    database = _db_with(engine)

    run(database.close())
    run(database.close())

    assert engine.dispose_calls == 1
    assert database.enabled is False
    assert run(database.ping()) is False


def test_password_never_appears_in_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = _FakeEngine(
        error=RuntimeError(
            "cannot connect to postgresql://postgres.abcdefgh:s3cretpw@"
            "db.example.supabase.co:5432/postgres"
        )
    )
    database = _db_with(engine)

    with caplog.at_level(logging.INFO):
        run(database.ping())

    assert "s3cretpw" not in caplog.text
    assert "***" in caplog.text


def test_startup_log_has_no_password(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.INFO):
        Database(_settings())

    assert "s3cretpw" not in caplog.text
    assert "database_engine_configured" in caplog.text


def test_connect_args_match_asyncpg_signature(monkeypatch: pytest.MonkeyPatch) -> None:
    import inspect

    import asyncpg

    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        database_module,
        "create_async_engine",
        lambda *args, **kwargs: captured.update(kwargs) or object(),
    )

    Database(_settings())

    # SQLAlchemy 側が消費する引数は asyncpg.connect() には渡らない。
    consumed_by_sqlalchemy = {"prepared_statement_name_func"}
    accepted = set(inspect.signature(asyncpg.connect).parameters) | consumed_by_sqlalchemy
    assert set(captured["connect_args"]) - accepted == set()


def test_statement_names_are_unique(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        database_module,
        "create_async_engine",
        lambda *args, **kwargs: captured.update(kwargs) or object(),
    )

    Database(_settings())
    make_name = captured["connect_args"]["prepared_statement_name_func"]

    first, second = make_name(), make_name()
    assert first != second
    assert first.startswith("__asyncpg_")
    assert len(first) <= 63



def test_connect_args_use_server_settings_for_app_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        database_module,
        "create_async_engine",
        lambda *args, **kwargs: captured.update(kwargs) or object(),
    )

    Database(_settings())

    connect_args = captured["connect_args"]
    assert connect_args["server_settings"] == {"application_name": "ironclad-api"}
    assert "application_name" not in connect_args
    assert connect_args["ssl"] == "require"


def test_ssl_can_be_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        database_module,
        "create_async_engine",
        lambda *args, **kwargs: captured.update(kwargs) or object(),
    )

    Database(_settings(db_ssl_required=False))

    assert captured["connect_args"]["ssl"] is False
