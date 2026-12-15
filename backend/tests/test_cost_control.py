"""ジョブ単位コスト制御（reserve / settle / reclaim / COST_OVERAGE / CHECK）の検証。"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.execution import dispatcher as dispatcher_mod
from app.execution.dispatcher import Dispatcher
from app.models.scan_job import ScanJob
from app.services import cost_control, stop_gate
from app.services.cost_budget import INTEGER_MAX, resolve_cost_budget
from app.services.cost_control import ReserveStatus, SettleResult, reclaim, reserve, settle
from app.services.http_scan import ScanFailure, ScanOutcome
from app.services.reaper import reap_expired_job
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from app.worker.worker import Worker
from tests.conftest import (
    create_expired_job,
    create_queued_job,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)


def _healthy_gate() -> stop_gate.StopGate:
    g = stop_gate.StopGate()
    g.start()
    g.set_blocked(False)
    return g


def _scope(host: str, tool_id: str) -> ScopeSnapshot:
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
        allowed_operations=(tool_id,),
        limits=ScopeLimits(
            max_requests=100,
            max_depth=3,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    )


async def _ensure_control_active(session: AsyncSession) -> None:
    await session.execute(
        text(
            "UPDATE global_control "
            "SET stopped = false, stopped_at = NULL, stopped_by = NULL, heartbeat_at = now() "
            "WHERE id = 1"
        )
    )


async def _insert_tool(session: AsyncSession, tool_id: str, bound: int) -> None:
    await session.execute(
        text(
            "INSERT INTO tool_registry "
            "(tool_id, name, version, operation_tier, input_schema, output_schema, "
            " timeout_ms, retry_max, idempotent, resource_limits, cost_upper_bound) "
            "VALUES (:t, 'cost test', '1', 1, '{}'::jsonb, '{}'::jsonb, "
            " 5000, 0, true, '{}'::jsonb, :b)"
        ),
        {"t": tool_id, "b": bound},
    )


async def _delete_tool(session: AsyncSession, tool_id: str) -> None:
    await session.execute(
        text("DELETE FROM tool_registry WHERE tool_id = :t"), {"t": tool_id}
    )


async def _noop_update(progress: int, stage: str) -> None:
    return None


async def _assert_invariant(session: AsyncSession, job_id: uuid.UUID) -> ScanJob:
    row = await session.get(ScanJob, job_id, populate_existing=True)
    assert row is not None
    assert row.cost_used_estimated <= row.cost_used
    assert row.cost_used >= 0 and row.cost_used_estimated >= 0 and row.cost_reserved >= 0
    return row


@pytest.mark.integration
def test_bound_zero_not_required_leaves_reservation_untouched() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await create_queued_job(session, host=host)
                await session.commit()

                status, rid = await reserve(
                    session, job_id=job.id, fence=job.fence, amount=0
                )
                assert status is ReserveStatus.NOT_REQUIRED
                assert rid is None

                row = await _assert_invariant(session, job.id)
                assert row.cost_reserved == 0
                assert row.cost_reserved_fence is None
                assert row.cost_reservation_id is None
                assert row.cost_reservation_state == "none"
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_budget_boundary_and_insufficient_zero_comms(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        tool_id = f"cost.bound.{uuid.uuid4().hex[:8]}"
        calls = 0

        async def adapter(job: Any, scope: Any, update: Any, cancel: Any) -> ScanOutcome:
            nonlocal calls
            calls += 1
            return ScanOutcome(
                status_code=200,
                hops=1,
                bytes_read=10,
                elapsed_ms=1,
                final_url=job.target_url,
                progress=99,
                cost_units=5,
            )

        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _ensure_control_active(session)
                await _insert_tool(session, tool_id, bound=5)
                job = await create_queued_job(session, host=host)
                await session.execute(
                    text("UPDATE scan_jobs SET cost_budget = 10 WHERE id = :id"),
                    {"id": job.id},
                )
                await session.commit()

            monkeypatch.setattr(dispatcher_mod, "TOOL_ID", tool_id)
            monkeypatch.setattr(dispatcher_mod, "MAX_STEPS", 5)

            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)
            scope = _scope(host, tool_id)

            # 1 回目: used 0 -> 5 (上限直前)
            await d.run(job, scope, _noop_update, asyncio.Event())
            assert calls == 1

            # 2 回目: used 5 -> 10 (上限到達)
            await d.run(job, scope, _noop_update, asyncio.Event())
            assert calls == 2

            # 3 回目: 10 + 5 > 10 -> INSUFFICIENT、通信 0 回増加
            with pytest.raises(ScanFailure) as exc_info:
                await d.run(job, scope, _noop_update, asyncio.Event())
            assert exc_info.value.code == "SCANNER_ERROR"
            assert str(exc_info.value) == "gate:cost_limit"
            assert calls == 2

            async with AsyncSession(engine) as session:
                row = await _assert_invariant(session, job.id)
                assert row.cost_used == 10
                assert row.cost_used_estimated == 0
                assert row.cost_reserved == 0
                assert row.cost_reservation_state == "settled"
        finally:
            async with AsyncSession(engine) as session:
                await purge_host(session, host)
                await _delete_tool(session, tool_id)
                await session.commit()
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_second_call_rejected_when_first_leaves_less_than_bound(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        tool_id = f"cost.two.{uuid.uuid4().hex[:8]}"
        calls = 0

        async def adapter(job: Any, scope: Any, update: Any, cancel: Any) -> ScanOutcome:
            nonlocal calls
            calls += 1
            return ScanOutcome(
                status_code=200,
                hops=1,
                bytes_read=10,
                elapsed_ms=1,
                final_url=job.target_url,
                progress=99,
                cost_units=6,
            )

        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _ensure_control_active(session)
                await _insert_tool(session, tool_id, bound=5)
                job = await create_queued_job(session, host=host)
                await session.execute(
                    text("UPDATE scan_jobs SET cost_budget = 10 WHERE id = :id"),
                    {"id": job.id},
                )
                await session.commit()

            monkeypatch.setattr(dispatcher_mod, "TOOL_ID", tool_id)
            monkeypatch.setattr(dispatcher_mod, "MAX_STEPS", 5)
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)
            scope = _scope(host, tool_id)

            # 1 回目: actual=6 > bound=5 -> COST_OVERAGE で失敗するが cost_used=6 に確定
            with pytest.raises(ScanFailure) as exc1:
                await d.run(job, scope, _noop_update, asyncio.Event())
            assert exc1.value.code == "COST_OVERAGE"
            assert calls == 1

            # 2 回目: 6 + 5 > 10 -> 拒否（通信 0 回）
            with pytest.raises(ScanFailure) as exc2:
                await d.run(job, scope, _noop_update, asyncio.Event())
            assert exc2.value.code == "SCANNER_ERROR"
            assert str(exc2.value) == "gate:cost_limit"
            assert calls == 1
        finally:
            async with AsyncSession(engine) as session:
                await purge_host(session, host)
                await _delete_tool(session, tool_id)
                await session.commit()
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_cost_overage_fails_job_in_worker_and_settles_actual(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        tool_id = f"cost.over.{uuid.uuid4().hex[:8]}"

        async def overage_adapter(
            job: Any, scope: Any, update: Any, cancel: Any
        ) -> ScanOutcome:
            return ScanOutcome(
                status_code=200,
                hops=1,
                bytes_read=10,
                elapsed_ms=1,
                final_url=job.target_url,
                progress=99,
                cost_units=8,
            )

        async def fake_resolver(h: str, p: int) -> list[str]:
            return ["93.184.216.34"]

        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _ensure_control_active(session)
                await _insert_tool(session, tool_id, bound=5)
                job = await create_queued_job(session, host=host)
                await session.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET scope = jsonb_set(scope, '{allowed_operations}', "
                        "    jsonb_build_array(CAST(:t AS text))) "
                        "WHERE id = :id"
                    ),
                    {"t": tool_id, "id": job.id},
                )
                await session.commit()

            monkeypatch.setattr(dispatcher_mod, "TOOL_ID", tool_id)
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=overage_adapter)
            worker = Worker(
                engine,
                worker_id="w-overage",
                scanner=d.run,
                resolver=fake_resolver,
            )
            assert await worker.run_once() is True

            async with AsyncSession(engine) as session:
                row = await _assert_invariant(session, job.id)
                assert row.status == "failed"
                assert row.error_code == "COST_OVERAGE"
                assert row.cost_used == 8
                assert row.cost_used_estimated == 0
                assert row.cost_reserved == 0
                assert row.cost_reservation_state == "settled"
        finally:
            async with AsyncSession(engine) as session:
                await purge_host(session, host)
                await _delete_tool(session, tool_id)
                await session.commit()
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
@pytest.mark.parametrize("mode", ["none_cost", "exception", "pre_connect_stop"])
def test_dispatcher_settle_paths(
    monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        tool_id = f"cost.path.{uuid.uuid4().hex[:8]}"
        calls = 0

        async def adapter(job: Any, scope: Any, update: Any, cancel: Any) -> ScanOutcome:
            nonlocal calls
            calls += 1
            if mode == "exception":
                raise RuntimeError("adapter exploded")
            return ScanOutcome(
                status_code=200,
                hops=1,
                bytes_read=10,
                elapsed_ms=1,
                final_url=job.target_url,
                progress=99,
                cost_units=None,
            )

        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _ensure_control_active(session)
                await _insert_tool(session, tool_id, bound=7)
                job = await create_queued_job(session, host=host)
                await session.commit()

            monkeypatch.setattr(dispatcher_mod, "TOOL_ID", tool_id)
            gate = _healthy_gate()
            if mode == "pre_connect_stop":
                gate.set_blocked(True)

            d = Dispatcher(engine, gate=gate, adapter=adapter)
            scope = _scope(host, tool_id)

            if mode == "none_cost":
                await d.run(job, scope, _noop_update, asyncio.Event())
                assert calls == 1
                expected_used, expected_est = 7, 7
            elif mode == "exception":
                with pytest.raises(RuntimeError, match="adapter exploded"):
                    await d.run(job, scope, _noop_update, asyncio.Event())
                assert calls == 1
                expected_used, expected_est = 7, 7
            else:
                with pytest.raises(ScanFailure) as exc_info:
                    await d.run(job, scope, _noop_update, asyncio.Event())
                assert str(exc_info.value) == "gate:stopped"
                assert calls == 0
                expected_used, expected_est = 0, 0

            async with AsyncSession(engine) as session:
                row = await _assert_invariant(session, job.id)
                assert row.cost_used == expected_used
                assert row.cost_used_estimated == expected_est
                assert row.cost_reserved == 0
                assert row.cost_reservation_state == "settled"
        finally:
            async with AsyncSession(engine) as session:
                await purge_host(session, host)
                await _delete_tool(session, tool_id)
                await session.commit()
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_settle_diagnosis_and_bidirectional_reclaim_idempotency() -> None:
    async def run() -> None:
        host1 = new_host()
        host2 = new_host()
        try:
            # --- 方向 A: settle 先行 -> reclaim は 0 行、増分 1 回 ---
            async with pg_session() as session:
                job1 = await create_queued_job(session, host=host1)
                await session.commit()

                st, rid1 = await reserve(
                    session, job_id=job1.id, fence=job1.fence, amount=10
                )
                assert st is ReserveStatus.RESERVED and rid1 is not None
                await session.commit()

                # 旧 fence -> STALE_FENCE
                assert (
                    await settle(
                        session,
                        job_id=job1.id,
                        fence=job1.fence + 1,
                        reservation_id=rid1,
                        reserved_amount=10,
                        actual_amount=4,
                    )
                    is SettleResult.STALE_FENCE
                )
                # 別予約 ID -> RESERVATION_MISMATCH
                assert (
                    await settle(
                        session,
                        job_id=job1.id,
                        fence=job1.fence,
                        reservation_id=uuid.uuid4(),
                        reserved_amount=10,
                        actual_amount=4,
                    )
                    is SettleResult.RESERVATION_MISMATCH
                )
                # 正常 settle -> SETTLED
                assert (
                    await settle(
                        session,
                        job_id=job1.id,
                        fence=job1.fence,
                        reservation_id=rid1,
                        reserved_amount=10,
                        actual_amount=4,
                    )
                    is SettleResult.SETTLED
                )
                await session.commit()

                # 再送 -> ALREADY_SETTLED、cost_used 不変
                assert (
                    await settle(
                        session,
                        job_id=job1.id,
                        fence=job1.fence,
                        reservation_id=rid1,
                        reserved_amount=10,
                        actual_amount=4,
                    )
                    is SettleResult.ALREADY_SETTLED
                )
                # 後発 reclaim -> False (0 行)
                assert await reclaim(session, job_id=job1.id) is False
                await session.commit()

                r1 = await _assert_invariant(session, job1.id)
                assert r1.cost_used == 4
                assert r1.cost_used_estimated == 0
                assert r1.cost_reserved == 0
                assert r1.cost_reservation_state == "settled"

            # --- 方向 B: reclaim 先行（reap_expired_job 経由含む） -> settle は RESERVATION_RECLAIMED、増分 1 回 ---
            async with pg_session() as session:
                job2 = await create_expired_job(session, status="running", host=host2)
                st2, rid2 = await reserve(
                    session, job_id=job2.id, fence=job2.fence, amount=12
                )
                assert st2 is ReserveStatus.RESERVED and rid2 is not None
                await session.commit()

                reaped = await reap_expired_job(session, target_host=host2)
                assert reaped == job2.id

                # 後発 settle -> RESERVATION_RECLAIMED、cost_used 増えず
                assert (
                    await settle(
                        session,
                        job_id=job2.id,
                        fence=job2.fence,
                        reservation_id=rid2,
                        reserved_amount=12,
                        actual_amount=12,
                    )
                    is SettleResult.RESERVATION_RECLAIMED
                )
                # 二重 reclaim -> False (0 行)
                assert await reclaim(session, job_id=job2.id) is False
                await session.commit()

                r2 = await _assert_invariant(session, job2.id)
                assert r2.cost_used == 12
                assert r2.cost_used_estimated == 12
                assert r2.cost_reserved == 0
                assert r2.cost_reservation_state == "reclaimed"
        finally:
            async with pg_session() as session:
                await purge_host(session, host1)
                await purge_host(session, host2)

    run_pg(run)


@pytest.mark.integration
def test_large_bigint_actual_and_clamped_budget() -> None:
    async def run() -> None:
        host = new_host()
        try:
            clamped_budget, _, was_clamped = resolve_cost_budget({"cost": 10**30})
            assert clamped_budget == INTEGER_MAX and was_clamped is True

            async with pg_session() as session:
                job = await create_queued_job(session, host=host)
                await session.execute(
                    text("UPDATE scan_jobs SET cost_budget = :b WHERE id = :id"),
                    {"b": clamped_budget, "id": job.id},
                )
                await session.commit()

                st, rid = await reserve(
                    session, job_id=job.id, fence=job.fence, amount=100
                )
                assert st is ReserveStatus.RESERVED and rid is not None
                await session.commit()

                huge_actual = 2**40
                res = await settle(
                    session,
                    job_id=job.id,
                    fence=job.fence,
                    reservation_id=rid,
                    reserved_amount=100,
                    actual_amount=huge_actual,
                )
                assert res is SettleResult.SETTLED
                await session.commit()

                row = await _assert_invariant(session, job.id)
                assert row.cost_budget == INTEGER_MAX
                assert row.cost_used == huge_actual
                assert row.cost_reserved == 0
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_cost_check_constraints_4_violations() -> None:
    async def run() -> None:
        host = new_host()
        bad_tool = f"cost.neg.{uuid.uuid4().hex[:8]}"
        try:
            async with pg_session() as session:
                job = await create_queued_job(session, host=host)
                await session.commit()

                # 1. held で cost_reserved = 0
                with pytest.raises(IntegrityError):
                    async with session.begin_nested():
                        await session.execute(
                            text(
                                "UPDATE scan_jobs SET cost_reservation_state = 'held', "
                                "cost_reserved = 0, cost_reservation_id = :r, cost_reserved_fence = 0 "
                                "WHERE id = :id"
                            ),
                            {"r": uuid.uuid4(), "id": job.id},
                        )

                # 2. held で cost_reservation_id IS NULL
                with pytest.raises(IntegrityError):
                    async with session.begin_nested():
                        await session.execute(
                            text(
                                "UPDATE scan_jobs SET cost_reservation_state = 'held', "
                                "cost_reserved = 5, cost_reservation_id = NULL, cost_reserved_fence = 0 "
                                "WHERE id = :id"
                            ),
                            {"id": job.id},
                        )

                # 3. held で cost_reserved_fence IS NULL
                with pytest.raises(IntegrityError):
                    async with session.begin_nested():
                        await session.execute(
                            text(
                                "UPDATE scan_jobs SET cost_reservation_state = 'held', "
                                "cost_reserved = 5, cost_reservation_id = :r, cost_reserved_fence = NULL "
                                "WHERE id = :id"
                            ),
                            {"r": uuid.uuid4(), "id": job.id},
                        )

                # 4. tool_registry.cost_upper_bound = -1
                with pytest.raises(IntegrityError):
                    async with session.begin_nested():
                        await _insert_tool(session, bad_tool, bound=-1)
        finally:
            async with pg_session() as session:
                await purge_host(session, host)
                await _delete_tool(session, bad_tool)
                await session.commit()

    run_pg(run)
