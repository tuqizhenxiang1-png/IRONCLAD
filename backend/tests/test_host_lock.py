"""ホスト排他ロックの検証。"""

from __future__ import annotations

import time
import uuid

import pytest
from sqlalchemy import text

from app.services.errors import HostLockTimeoutError
from app.services.host_lock import LOCK_NAMESPACE, acquire_host_lock, lock_key
from tests.conftest import pg_session, run_pg


def _host() -> str:
    return f"t{uuid.uuid4().hex[:12]}.example.com"


def test_lock_key_namespaced() -> None:
    assert lock_key("a.example.com") == f"{LOCK_NAMESPACE}a.example.com"


def test_lock_key_is_deterministic() -> None:
    assert lock_key("a.example.com") == lock_key("a.example.com")


def test_lock_key_differs_by_host() -> None:
    assert lock_key("a.example.com") != lock_key("b.example.com")


@pytest.mark.integration
def test_same_host_is_exclusive() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as first, pg_session() as second:
            await acquire_host_lock(first, host)
            with pytest.raises(HostLockTimeoutError):
                await acquire_host_lock(second, host, timeout="1s")
            await first.rollback()
            await second.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_different_hosts_are_independent() -> None:
    async def scenario() -> None:
        async with pg_session() as first, pg_session() as second:
            await acquire_host_lock(first, _host())
            await acquire_host_lock(second, _host(), timeout="1s")
            await first.rollback()
            await second.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_timeout_applies_before_lock_wait() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as first, pg_session() as second:
            await acquire_host_lock(first, host)
            started = time.monotonic()
            with pytest.raises(HostLockTimeoutError):
                await acquire_host_lock(second, host, timeout="1s")
            assert time.monotonic() - started < 5
            await first.rollback()
            await second.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_lock_released_on_rollback() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            await acquire_host_lock(session, host)
            await session.rollback()

        async with pg_session() as session:
            await acquire_host_lock(session, host, timeout="1s")
            await session.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_lock_released_on_commit() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            await acquire_host_lock(session, host)
            await session.commit()

        async with pg_session() as session:
            await acquire_host_lock(session, host, timeout="1s")
            await session.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_reacquire_within_same_transaction() -> None:
    host = _host()

    async def scenario() -> None:
        async with pg_session() as session:
            await acquire_host_lock(session, host)
            await acquire_host_lock(session, host, timeout="1s")
            await session.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_lock_timeout_setting_is_transaction_local() -> None:
    async def scenario() -> None:
        async with pg_session() as session:
            await acquire_host_lock(session, _host())
            value = (
                await session.execute(text("SHOW lock_timeout"))
            ).scalar_one()
            assert value == "5s"
            await session.rollback()

    run_pg(scenario)


def test_lock_key_normalizes_port_and_brackets() -> None:
    assert lock_key("[2001:DB8::1]:8443") == lock_key("2001:db8::1")


def test_lock_key_normalizes_zone_case() -> None:
    assert lock_key("fe80::1%ETH0") == lock_key("fe80::1%eth0")


def test_lock_key_is_idempotent() -> None:
    once = lock_key("[fe80::1%25ETH0]:8443")
    assert lock_key(once.removeprefix(LOCK_NAMESPACE)) == once


def test_lock_key_same_for_different_ports() -> None:
    assert lock_key("a.example.com:443") == lock_key("a.example.com:8443")
