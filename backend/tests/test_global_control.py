"""全体停止スイッチ（Stage 5: StopGate / stop_control / admin API / RLS / 競合）の検証。"""

from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_database, get_session
from app.core.config import Settings, get_settings
from app.core.database import create_migration_engine
from app.execution.dispatcher import Dispatcher
from app.main import create_app
from app.models.global_control import GlobalControl, GlobalControlEvent
from app.models.scan_job import ScanJob
from app.services import stop_control, stop_gate
from app.services.errors import StopLockTimeoutError
from app.services.http_scan import ScanFailure, ScanOutcome
from app.services.reaper import fail_stale_queued
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from tests.conftest import (
    FakeDatabase,
    create_queued_job,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


# --- 1. StopGate 単体テスト ---


def test_stop_gate_lifecycle_and_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    now = 100.0
    monkeypatch.setattr(stop_gate.time, "monotonic", lambda: now)

    gate = stop_gate.StopGate()
    # start 前は fail-closed
    assert gate.blocked(interval=5.0) is True

    gate.start()
    assert gate.blocked(interval=5.0) is False

    # set_blocked(True) -> blocked / set_blocked(False) -> 解除
    gate.set_blocked(True)
    assert gate.blocked(interval=5.0) is True
    gate.set_blocked(False)
    assert gate.blocked(interval=5.0) is False

    # last_cycle_at 経過（> interval * STALL_FACTOR） -> blocked
    now = 110.1
    assert gate.blocked(interval=5.0) is True

    # mark_cycle で復帰
    gate.mark_cycle()
    assert gate.blocked(interval=5.0) is False

    # mark_dead -> 恒久 blocked（set_blocked(False) でも解除されない）
    gate.mark_dead()
    assert gate.blocked(interval=5.0) is True
    gate.set_blocked(False)
    assert gate.blocked(interval=5.0) is True


def test_is_blocked_ttl() -> None:
    base = datetime(2026, 12, 15, 0, 0, 0, tzinfo=UTC)
    fresh = stop_control.ControlSnapshot(
        stopped=False, heartbeat_at=base - timedelta(seconds=15)
    )
    stale = stop_control.ControlSnapshot(
        stopped=False, heartbeat_at=base - timedelta(seconds=16)
    )
    stopped = stop_control.ControlSnapshot(stopped=True, heartbeat_at=base)

    assert stop_control.is_blocked(fresh, now=base) is False
    assert stop_control.is_blocked(stale, now=base) is True
    assert stop_control.is_blocked(stopped, now=base) is True


# --- 2. Admin API 監査・失敗時ログテスト（DB モック） ---


def _test_app(fake_session: Any) -> Any:
    app = create_app(Settings(_env_file=None, environment="local", log_level="INFO"))
    app.state.db = FakeDatabase(ok=True)
    app.state.engine = None

    async def _override_session():
        yield fake_session

    app.dependency_overrides[get_database] = lambda: app.state.db
    app.dependency_overrides[get_session] = _override_session
    return app


def test_admin_stop_success_and_invalid_operator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[str, uuid.UUID]] = []

    async def fake_stop(session, *, operator_id: str, request_id: uuid.UUID) -> None:
        calls.append((operator_id, request_id))

    monkeypatch.setattr(stop_control, "stop", fake_stop)
    app = _test_app(MagicMock())

    with TestClient(app) as client:
        res = client.post("/admin/stop", json={"operator_id": "ops-1"})
        assert res.status_code == 200
        assert res.json() == {"ok": True, "audit_recorded": True}
        assert len(calls) == 1 and calls[0][0] == "ops-1"

        bad = client.post("/admin/stop", json={"operator_id": "   "})
        assert bad.status_code == 422


def test_admin_stop_failure_audit_recorded_and_unrecorded(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    async def boom_stop(session, *, operator_id: str, request_id: uuid.UUID) -> None:
        raise StopLockTimeoutError("stop")

    monkeypatch.setattr(stop_control, "stop", boom_stop)
    app = _test_app(MagicMock())

    # 失敗監査が記録できた場合 -> 503, audit_recorded=True
    async def ok_record(*args: Any, **kwargs: Any) -> bool:
        return True

    monkeypatch.setattr(stop_control, "record_failure", ok_record)
    with TestClient(app) as client:
        r1 = client.post("/admin/stop", json={"operator_id": "ops-1"})
        assert r1.status_code == 503
        assert r1.json()["ok"] is False
        assert r1.json()["audit_recorded"] is True

    # 失敗監査の記録自体も失敗した場合 -> 503, audit_recorded=False + エラーログ
    async def fail_record(*args: Any, **kwargs: Any) -> bool:
        return False

    monkeypatch.setattr(stop_control, "record_failure", fail_record)
    caplog.clear()
    with caplog.at_level(logging.ERROR):
        with TestClient(app) as client:
            r2 = client.post("/admin/stop", json={"operator_id": "ops-1"})
            assert r2.status_code == 503
            assert r2.json()["ok"] is False
            assert r2.json()["audit_recorded"] is False
    assert any(
        "admin_control_failure_audit_unrecorded" in rec.getMessage()
        for rec in caplog.records
    )


def test_admin_control_status_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    ts = datetime(2026, 12, 15, 0, 0, 0, tzinfo=UTC)

    async def fake_read(session, *, for_update: bool = False):
        return stop_control.ControlSnapshot(stopped=False, heartbeat_at=ts)

    async def fake_stats(session):
        return 3, 12.5

    monkeypatch.setattr(stop_control, "read_control", fake_read)
    monkeypatch.setattr(stop_control, "snapshot_stats", fake_stats)
    app = _test_app(MagicMock())

    with TestClient(app) as client:
        res = client.get("/admin/control")
        assert res.status_code == 200
        body = res.json()
        assert body["stopped"] is False
        assert body["queued_count"] == 3
        assert body["oldest_queued_age_seconds"] == 12.5


# --- 3. 実 DB 統合テスト（0 通信・競合・列 GRANT・RLS・監査） ---


class _CountingAdapter:
    def __init__(self) -> None:
        self.calls = 0

    async def __call__(self, job: Any, scope: Any, update: Any, cancel: Any) -> ScanOutcome:
        self.calls += 1
        return ScanOutcome(
            status_code=200,
            hops=1,
            bytes_read=10,
            elapsed_ms=1,
            final_url=job.target_url,
            progress=99,
        )


def _scope(host: str) -> ScopeSnapshot:
    return ScopeSnapshot(
        allowed_hosts=(host,),
        allowed_cidrs=("0.0.0.0/0", "::/0"),
        allowed_ports=(80, 443),
        allowed_paths=("/",),
        excluded_hosts=(),
        excluded_cidrs=(),
        excluded_paths=(),
        allow_redirects=True,
        max_redirects=3,
        allowed_methods=("GET", "HEAD"),
        allowed_operations=("http_fetch",),
        limits=ScopeLimits(
            max_requests=100,
            max_depth=3,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    )


async def _noop_update(progress: int, stage: str) -> None:
    return None


async def _reset_global_control(session: AsyncSession) -> None:
    await session.execute(
        text(
            "UPDATE global_control "
            "SET stopped = false, stopped_at = NULL, stopped_by = NULL, "
            "    heartbeat_at = now(), updated_at = now() "
            "WHERE id = 1"
        )
    )


@pytest.mark.integration
@pytest.mark.parametrize("mode", ["heartbeat_expired", "task_dead", "cycle_stalled"])
def test_zero_comms_on_fail_closed_signals(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_global_control(session)
                if mode == "heartbeat_expired":
                    await session.execute(
                        text(
                            "UPDATE global_control "
                            "SET heartbeat_at = now() - interval '60 seconds' WHERE id = 1"
                        )
                    )
                job = await create_queued_job(session, host=host)
                await session.commit()

            gate = stop_gate.StopGate()
            gate.start()
            gate.set_blocked(False)

            if mode == "task_dead":
                gate.mark_dead()
            elif mode == "cycle_stalled":
                gate._last_cycle_at = (
                    time.monotonic()
                    - stop_control.HEARTBEAT_INTERVAL_SECONDS
                    * (stop_gate.STALL_FACTOR + 1)
                )

            adapter = _CountingAdapter()
            d = Dispatcher(engine, gate=gate, adapter=adapter)
            with pytest.raises(ScanFailure) as exc_info:
                await d.run(job, _scope(host), _noop_update, asyncio.Event())

            assert exc_info.value.code == "SCANNER_ERROR"
            assert str(exc_info.value) == "gate:stopped"
            assert adapter.calls == 0
        finally:
            async with AsyncSession(engine) as session:
                await _reset_global_control(session)
                await session.commit()
                await purge_host(session, host)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_share_lock_blocks_stop_until_released_and_records_ok_audit() -> None:
    async def run() -> None:
        req_id = uuid.uuid4()
        try:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                await owner.commit()

            acquired = asyncio.Event()
            release = asyncio.Event()
            stop_finished = asyncio.Event()

            async def holder() -> None:
                async with role_session("app_worker") as worker:
                    await stop_control.read_control(worker, for_update=False)
                    acquired.set()
                    await release.wait()
                    await worker.rollback()

            async def stopper() -> None:
                await acquired.wait()
                async with role_session("app_web") as web:
                    await stop_control.stop(
                        web, operator_id="ops-race", request_id=req_id
                    )
                stop_finished.set()

            t_hold = asyncio.create_task(holder())
            t_stop = asyncio.create_task(stopper())

            await acquired.wait()
            await asyncio.sleep(0.35)
            # FOR SHARE 保持中は stop がまだ完了していないこと
            assert stop_finished.is_set() is False

            release.set()
            await asyncio.gather(t_hold, t_stop)
            assert stop_finished.is_set() is True

            async with pg_session() as owner:
                ctrl = await owner.get(GlobalControl, 1)
                assert ctrl is not None
                assert ctrl.stopped is True
                assert ctrl.stopped_by == "ops-race"

                ev = (
                    await owner.execute(
                        select(GlobalControlEvent).where(
                            GlobalControlEvent.request_id == req_id
                        )
                    )
                ).scalar_one()
                assert ev.action == "stop"
                assert ev.result == "ok"
                assert ev.operator_id == "ops-race"
        finally:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                await owner.execute(
                    text("DELETE FROM global_control_events WHERE request_id = :r"),
                    {"r": req_id},
                )
                await owner.commit()

    run_pg(run)


@pytest.mark.integration
def test_stop_lock_timeout_rolls_back_and_records_failed_audit(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(stop_control, "STOP_LOCK_TIMEOUT", "200ms")
    monkeypatch.setattr(stop_control, "STOP_RETRIES", 2)

    async def run() -> None:
        req_id = uuid.uuid4()
        engine = create_migration_engine(get_settings())
        try:
            async with AsyncSession(engine) as owner:
                await _reset_global_control(owner)
                await owner.commit()

            acquired = asyncio.Event()
            release = asyncio.Event()

            async def holder() -> None:
                async with role_session("app_worker") as worker:
                    await stop_control.read_control(worker, for_update=False)
                    acquired.set()
                    await release.wait()
                    await worker.rollback()

            t_hold = asyncio.create_task(holder())
            await acquired.wait()
            try:
                async with role_session("app_web") as web:
                    with pytest.raises(StopLockTimeoutError):
                        await stop_control.stop(
                            web, operator_id="ops-timeout", request_id=req_id
                        )
                    assert web.in_transaction() is False
            finally:
                release.set()
                await t_hold

            # 失敗時は stopped=false のまま
            async with AsyncSession(engine) as owner:
                ctrl = await owner.get(GlobalControl, 1)
                assert ctrl is not None
                assert ctrl.stopped is False

            # record_failure で failed 監査を別セッション記録できること
            recorded = await stop_control.record_failure(
                engine,
                action="stop",
                operator_id="ops-timeout",
                request_id=req_id,
                reason="stop lock timeout",
            )
            assert recorded is True

            async with AsyncSession(engine) as owner:
                ev = (
                    await owner.execute(
                        select(GlobalControlEvent).where(
                            GlobalControlEvent.request_id == req_id
                        )
                    )
                ).scalar_one()
                assert ev.action == "stop"
                assert ev.result == "failed"
                assert ev.reason == "stop lock timeout"
        finally:
            async with AsyncSession(engine) as owner:
                await _reset_global_control(owner)
                await owner.execute(
                    text("DELETE FROM global_control_events WHERE request_id = :r"),
                    {"r": req_id},
                )
                await owner.commit()
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_fail_stale_queued_leaves_queued_when_stopped() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                job = await create_queued_job(owner, host=host)
                await owner.execute(
                    text(
                        "UPDATE scan_jobs SET created_at = now() - interval '3600 seconds' "
                        "WHERE id = :id"
                    ),
                    {"id": job.id},
                )
                await owner.execute(
                    text("UPDATE global_control SET stopped = true WHERE id = 1")
                )
                await owner.commit()

            async with pg_session() as session:
                assert await fail_stale_queued(session) == 0

            async with pg_session() as owner:
                row = await owner.get(ScanJob, job.id)
                assert row is not None
                assert row.status == "queued"
        finally:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                await owner.commit()
                await purge_host(owner, host)

    run_pg(run)


@pytest.mark.integration
def test_column_grants_and_rls_on_global_control() -> None:
    async def run() -> None:
        req_id = uuid.uuid4()
        try:
            # 1. RLS・所有者・権限メタデータ検証
            async with pg_session() as owner:
                await _reset_global_control(owner)
                await owner.commit()

                cls_rows = (
                    await owner.execute(
                        text(
                            "SELECT c.relname, pg_get_userbyid(c.relowner), "
                            "c.relrowsecurity, c.relforcerowsecurity "
                            "FROM pg_class c WHERE c.relname IN ('global_control', 'global_control_events') "
                            "ORDER BY c.relname"
                        )
                    )
                ).all()
                assert cls_rows == [
                    ("global_control", "postgres", True, True),
                    ("global_control_events", "postgres", True, True),
                ]

                bypass_rows = (
                    await owner.execute(
                        text(
                            "SELECT rolname, rolbypassrls FROM pg_roles "
                            "WHERE rolname IN ('app_web', 'app_worker') ORDER BY rolname"
                        )
                    )
                ).all()
                assert bypass_rows == [("app_web", False), ("app_worker", False)]

                col_privs = (
                    await owner.execute(
                        text(
                            "SELECT grantee, column_name FROM information_schema.column_privileges "
                            "WHERE table_schema = 'public' AND table_name = 'global_control' "
                            "AND privilege_type = 'UPDATE' AND grantee IN ('app_web', 'app_worker') "
                            "ORDER BY grantee, column_name"
                        )
                    )
                ).all()
                assert col_privs == [
                    ("app_web", "stopped"),
                    ("app_web", "stopped_at"),
                    ("app_web", "stopped_by"),
                    ("app_web", "updated_at"),
                    ("app_worker", "heartbeat_at"),
                ]

            # 2. app_worker: stopped UPDATE -> 42501, heartbeat_at UPDATE -> OK
            async with role_session("app_worker") as worker:
                with pytest.raises(DBAPIError) as exc_info:
                    async with worker.begin_nested():
                        await worker.execute(
                            text("UPDATE global_control SET stopped = true WHERE id = 1")
                        )
                assert "42501" in str(getattr(exc_info.value.orig, "sqlstate", ""))

                await stop_control.heartbeat(worker)

                with pytest.raises(DBAPIError) as exc_info2:
                    async with worker.begin_nested():
                        await worker.execute(
                            text(
                                "INSERT INTO global_control_events "
                                "(request_id, action, result, operator_id) "
                                "VALUES (:r, 'stop', 'ok', 'w')"
                            ),
                            {"r": req_id},
                        )
                assert "42501" in str(getattr(exc_info2.value.orig, "sqlstate", ""))
                await worker.rollback()

            # 3. app_web: heartbeat_at UPDATE -> 42501, stopped UPDATE & event INSERT -> OK
            async with role_session("app_web") as web:
                with pytest.raises(DBAPIError) as exc_info3:
                    async with web.begin_nested():
                        await web.execute(
                            text(
                                "UPDATE global_control SET heartbeat_at = now() WHERE id = 1"
                            )
                        )
                assert "42501" in str(getattr(exc_info3.value.orig, "sqlstate", ""))

                await web.execute(
                    text(
                        "UPDATE global_control "
                        "SET stopped = true, stopped_at = now(), stopped_by = 'ops-web', updated_at = now() "
                        "WHERE id = 1"
                    )
                )
                await web.execute(
                    text(
                        "INSERT INTO global_control_events "
                        "(request_id, action, result, operator_id) "
                        "VALUES (:r, 'stop', 'ok', 'ops-web')"
                    ),
                    {"r": req_id},
                )
                await web.rollback()
        finally:
            async with pg_session() as owner:
                await _reset_global_control(owner)
                await owner.execute(
                    text("DELETE FROM global_control_events WHERE request_id = :r"),
                    {"r": req_id},
                )
                await owner.commit()

    run_pg(run)
