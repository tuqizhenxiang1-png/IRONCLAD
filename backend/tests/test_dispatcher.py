"""Dispatcher のゲート・チケット消費・step 上限・アダプタ結線の統合テスト。"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.execution import dispatcher as dispatcher_mod
from app.execution.dispatcher import MAX_STEPS, Dispatcher
from app.models.execution_step import ExecutionStep
from app.models.scan_job import ScanJob, ScanJobEvent
from app.models.ticket_consumption import TicketConsumption
from app.services import stop_control, stop_gate
from app.services import ticket as ticket_mod
from app.services.assessment_service import create_assessment
from app.services.http_scan import ScanFailure, ScanOutcome
from app.services.scan_job_service import create_job
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from tests.conftest import (
    create_queued_job,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)


class CountingAdapter:
    def __init__(self) -> None:
        self.calls = 0

    async def __call__(
        self, job: Any, scope: Any, update: Any, cancel: Any
    ) -> ScanOutcome:
        self.calls += 1
        return ScanOutcome(
            status_code=200,
            hops=1,
            bytes_read=42,
            elapsed_ms=5,
            final_url=job.target_url,
            progress=99,
        )


def _healthy_gate() -> stop_gate.StopGate:
    g = stop_gate.StopGate()
    g.start()
    g.set_blocked(False)
    return g


async def _reset_control(session: AsyncSession, *, stopped: bool = False) -> None:
    await session.execute(
        text(
            "UPDATE global_control "
            "SET stopped = :s, stopped_at = NULL, stopped_by = NULL, heartbeat_at = now() "
            "WHERE id = 1"
        ),
        {"s": stopped},
    )


def _scope(
    host: str,
    *,
    allowed_operations: tuple[str, ...] = ("http_fetch",),
) -> ScopeSnapshot:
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
        allowed_operations=allowed_operations,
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


@pytest.mark.integration
def test_dispatcher_allows_and_increments_step() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                job = await create_queued_job(session, host=host)
                await session.commit()

            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)
            outcome = await d.run(job, _scope(host), _noop_update, asyncio.Event())

            assert adapter.calls == 1
            assert outcome.status_code == 200
            assert outcome.hops == 1
            assert outcome.bytes_read == 42

            async with AsyncSession(engine) as session:
                step_count = (
                    await session.execute(
                        select(ScanJob.step_count).where(ScanJob.id == job.id)
                    )
                ).scalar_one()
                consumptions = (
                    await session.execute(
                        select(TicketConsumption).where(
                            TicketConsumption.job_id == job.id
                        )
                    )
                ).scalars().all()
                rejections = (
                    await session.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job.id,
                            ScanJobEvent.event_type == "gate_rejected",
                        )
                    )
                ).scalars().all()
            assert step_count == 1
            assert len(consumptions) == 1
            assert len(rejections) == 0
        finally:
            async with AsyncSession(engine) as session:
                await _reset_control(session, stopped=False)
                await session.commit()
                await purge_host(session, host)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
@pytest.mark.parametrize(
    "case",
    [
        "unknown_tool",
        "scope",
        "stopped_gate",
        "stopped_pre_connect",
        "replay",
        "step",
    ],
)
def test_no_comms_on_rejection(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=(case == "stopped_gate"))
                job = await create_queued_job(session, host=host)
                if case == "step":
                    await session.execute(
                        text("UPDATE scan_jobs SET step_count = :n WHERE id = :id"),
                        {"n": MAX_STEPS, "id": job.id},
                    )
                await session.commit()

            scope = _scope(host)
            gate = _healthy_gate()
            expected_detail = ""
            expected_rejection_reason: str | None = None

            if case == "unknown_tool":
                monkeypatch.setattr(
                    dispatcher_mod, "TOOL_ID", f"missing.{uuid.uuid4().hex[:8]}"
                )
                expected_detail = "gate:unknown_tool"
                expected_rejection_reason = "unknown_tool"
            elif case == "scope":
                scope = _scope(new_host())
                expected_detail = "gate:scope_violation"
                expected_rejection_reason = "scope_violation"
            elif case == "stopped_gate":
                expected_detail = "gate:stopped"
                expected_rejection_reason = "stopped"
            elif case == "stopped_pre_connect":
                gate.set_blocked(True)
                expected_detail = "gate:stopped"
            elif case == "replay":
                token, claims = ticket_mod.issue(
                    job_id=job.id,
                    fence=job.fence,
                    tool_id="http_fetch",
                    method="GET",
                    host=host,
                    port=443,
                    path="/",
                    scope=scope,
                )
                async with AsyncSession(engine) as session:
                    session.add(
                        TicketConsumption(
                            ticket_id=claims.ticket_id, job_id=job.id
                        )
                    )
                    await session.commit()
                monkeypatch.setattr(
                    dispatcher_mod, "issue", lambda **_: (token, claims)
                )
                expected_detail = "gate:replay"
            elif case == "step":
                expected_detail = "gate:step_limit"

            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=gate, adapter=adapter)

            with pytest.raises(ScanFailure) as exc_info:
                await d.run(job, scope, _noop_update, asyncio.Event())

            assert exc_info.value.code == "SCANNER_ERROR"
            assert str(exc_info.value) == expected_detail
            assert adapter.calls == 0

            async with AsyncSession(engine) as session:
                step_count = (
                    await session.execute(
                        select(ScanJob.step_count).where(ScanJob.id == job.id)
                    )
                ).scalar_one()
                consumptions = (
                    await session.execute(
                        select(TicketConsumption).where(
                            TicketConsumption.job_id == job.id
                        )
                    )
                ).scalars().all()
                rejections = (
                    await session.execute(
                        select(ScanJobEvent).where(
                            ScanJobEvent.job_id == job.id,
                            ScanJobEvent.event_type == "gate_rejected",
                        )
                    )
                ).scalars().all()

            if expected_rejection_reason is not None:
                assert len(rejections) == 1
                assert rejections[0].event_metadata["reason"] == expected_rejection_reason
                assert step_count == 0
                assert len(consumptions) == 0
            elif case == "stopped_pre_connect":
                assert step_count == 1
                assert len(consumptions) == 1
            elif case == "replay":
                assert step_count == 0
                assert len(consumptions) == 1
            elif case == "step":
                assert step_count == MAX_STEPS
                assert len(consumptions) == 0
        finally:
            async with AsyncSession(engine) as session:
                await _reset_control(session, stopped=False)
                await session.commit()
                await purge_host(session, host)
            await engine.dispose()

    run_pg(run)


async def _create_linked_job(
    session: AsyncSession,
    *,
    host: str,
    mode: str = "validate",
    autonomy_level: str = "Lv1",
    scope: ScopeSnapshot | None = None,
) -> tuple[ScanJob, uuid.UUID]:
    """assessment 紐づきジョブを 1 件作成する（test_dispatcher 専用ヘルパ）。"""
    org_id = get_settings().organization_id
    assert org_id is not None
    job_scope = scope or _scope(host)
    assessment = await create_assessment(
        session,
        organization_id=org_id,
        owner_id=uuid.uuid4(),
        target_url=f"https://{host}/",
        mode=mode,
        autonomy_level=autonomy_level,
        scope=job_scope.to_json_dict(),
        budget={"cost": 100},
        commit=False,
    )
    job = await create_job(
        session,
        target_url=f"https://{host}/",
        scope=job_scope,
        profile="light",
        organization_id=org_id,
        assessment_id=assessment.id,
        commit=False,
    )
    return job, assessment.id


async def _cleanup_linked(host: str, assessment_id: uuid.UUID | None) -> None:
    async with pg_session() as owner:
        await _reset_control(owner, stopped=False)
        if assessment_id is not None:
            await owner.execute(
                text("DELETE FROM evidences WHERE assessment_id = :aid"),
                {"aid": assessment_id},
            )
            await owner.execute(
                text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
                {"aid": assessment_id},
            )
        await owner.commit()
        await purge_host(owner, host)
        if assessment_id is not None:
            await owner.execute(
                text("DELETE FROM assessments WHERE id = :aid"),
                {"aid": assessment_id},
            )
            await owner.commit()


@pytest.mark.integration
def test_dispatcher_records_allowed_execution_step() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        aid: uuid.UUID | None = None
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                job, aid = await _create_linked_job(
                    session, host=host, mode="validate", autonomy_level="Lv1"
                )
                await session.commit()

            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)
            outcome = await d.run(job, _scope(host), _noop_update, asyncio.Event())

            assert adapter.calls == 1
            assert outcome.execution_step_id is not None

            async with AsyncSession(engine) as session:
                step = await session.get(ExecutionStep, outcome.execution_step_id)
            assert step is not None
            assert step.assessment_id == aid
            assert step.scan_job_id == job.id
            assert step.step_index == 1
            assert step.state == "running"
            assert step.gate_decision == "allowed"
            assert step.gate_reason == "ok"
            assert step.ticket_id is not None
            assert step.achieved_capability == "passive"
            assert step.tool_id == "http_fetch"
            assert step.tool_version == "1"
            assert step.started_at is not None
            assert step.finished_at is None
            assert step.execution_status is None
            assert len(step.proposal_hash) == 64
            assert all(c in "0123456789abcdef" for c in step.proposal_hash)
            assert step.tool_input == {
                "method": "GET",
                "target_url": f"https://{host}/",
                "host": host,
                "port": 443,
                "path": "/",
            }
        finally:
            await _cleanup_linked(host, aid)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
@pytest.mark.parametrize("case", ["scope", "stopped_gate"])
def test_dispatcher_records_rejected_step_without_bumping_step_count(case: str) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        aid: uuid.UUID | None = None
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=(case == "stopped_gate"))
                job, aid = await _create_linked_job(session, host=host)
                await session.commit()

            run_scope = _scope(new_host()) if case == "scope" else _scope(host)
            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)

            with pytest.raises(ScanFailure) as exc_info:
                await d.run(job, run_scope, _noop_update, asyncio.Event())
            assert exc_info.value.code == "SCANNER_ERROR"
            assert adapter.calls == 0

            async with AsyncSession(engine) as session:
                step_count = (
                    await session.execute(
                        select(ScanJob.step_count).where(ScanJob.id == job.id)
                    )
                ).scalar_one()
                steps = (
                    await session.execute(
                        select(ExecutionStep).where(ExecutionStep.scan_job_id == job.id)
                    )
                ).scalars().all()
            assert step_count == 0
            assert len(steps) == 1
            step = steps[0]
            assert step.state == "rejected"
            assert step.gate_decision == "rejected"
            assert step.gate_reason == (
                "scope_violation" if case == "scope" else "stopped"
            )
            assert step.ticket_id is None
            assert step.step_index == 1
            assert step.started_at is None
            assert step.finished_at is not None
        finally:
            await _cleanup_linked(host, aid)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_dispatcher_step_limit_creates_no_step() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        aid: uuid.UUID | None = None
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                job, aid = await _create_linked_job(session, host=host)
                await session.execute(
                    text("UPDATE scan_jobs SET step_count = :n WHERE id = :id"),
                    {"n": MAX_STEPS, "id": job.id},
                )
                await session.commit()

            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)
            with pytest.raises(ScanFailure, match="gate:step_limit"):
                await d.run(job, _scope(host), _noop_update, asyncio.Event())
            assert adapter.calls == 0

            async with AsyncSession(engine) as session:
                steps = (
                    await session.execute(
                        select(ExecutionStep).where(ExecutionStep.scan_job_id == job.id)
                    )
                ).scalars().all()
            assert len(steps) == 0
        finally:
            await _cleanup_linked(host, aid)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_dispatcher_closes_step_on_pre_connect_stop() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        aid: uuid.UUID | None = None
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                job, aid = await _create_linked_job(session, host=host)
                await session.commit()

            gate = _healthy_gate()
            gate.set_blocked(True)
            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=gate, adapter=adapter)
            with pytest.raises(ScanFailure, match="gate:stopped"):
                await d.run(job, _scope(host), _noop_update, asyncio.Event())
            assert adapter.calls == 0

            async with AsyncSession(engine) as session:
                steps = (
                    await session.execute(
                        select(ExecutionStep).where(ExecutionStep.scan_job_id == job.id)
                    )
                ).scalars().all()
            assert len(steps) == 1
            step = steps[0]
            assert step.state == "skipped"
            assert step.execution_status is None
            assert step.error_code == "gate:stopped"
            assert step.finished_at is not None
        finally:
            await _cleanup_linked(host, aid)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("exc", "expected_status", "expected_code"),
    [
        (ScanFailure("TIMEOUT", "timed out"), "timeout", "TIMEOUT"),
        (ScanFailure("TARGET_UNREACHABLE", "conn refused"), "error", "TARGET_UNREACHABLE"),
        (RuntimeError("unexpected"), "error", "SCANNER_ERROR"),
    ],
)
def test_dispatcher_closes_step_on_adapter_exception(
    exc: Exception, expected_status: str, expected_code: str
) -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        aid: uuid.UUID | None = None
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                job, aid = await _create_linked_job(session, host=host)
                await session.commit()

            async def failing_adapter(j: Any, s: Any, u: Any, c: Any) -> ScanOutcome:
                raise exc

            d = Dispatcher(engine, gate=_healthy_gate(), adapter=failing_adapter)
            with pytest.raises(type(exc)):
                await d.run(job, _scope(host), _noop_update, asyncio.Event())

            async with AsyncSession(engine) as session:
                steps = (
                    await session.execute(
                        select(ExecutionStep).where(ExecutionStep.scan_job_id == job.id)
                    )
                ).scalars().all()
            assert len(steps) == 1
            step = steps[0]
            assert step.state == "failed"
            assert step.execution_status == expected_status
            assert step.error_code == expected_code
            assert step.finished_at is not None
        finally:
            await _cleanup_linked(host, aid)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_dispatcher_closes_step_on_cost_overage() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        aid: uuid.UUID | None = None
        orig_bound: int | None = None
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                orig_bound = (
                    await session.execute(
                        text(
                            "SELECT cost_upper_bound FROM tool_registry "
                            "WHERE tool_id = 'http_fetch'"
                        )
                    )
                ).scalar_one()
                await session.execute(
                    text(
                        "UPDATE tool_registry SET cost_upper_bound = 2 "
                        "WHERE tool_id = 'http_fetch'"
                    )
                )
                job, aid = await _create_linked_job(session, host=host)
                await session.commit()

            async def overage_adapter(j: Any, s: Any, u: Any, c: Any) -> ScanOutcome:
                return ScanOutcome(
                    status_code=200,
                    hops=1,
                    bytes_read=10,
                    elapsed_ms=1,
                    final_url=j.target_url,
                    progress=99,
                    cost_units=5,
                )

            d = Dispatcher(engine, gate=_healthy_gate(), adapter=overage_adapter)
            with pytest.raises(ScanFailure) as exc_info:
                await d.run(job, _scope(host), _noop_update, asyncio.Event())
            assert exc_info.value.code == "COST_OVERAGE"

            async with AsyncSession(engine) as session:
                steps = (
                    await session.execute(
                        select(ExecutionStep).where(ExecutionStep.scan_job_id == job.id)
                    )
                ).scalars().all()
            assert len(steps) == 1
            step = steps[0]
            assert step.state == "failed"
            assert step.execution_status == "error"
            assert step.error_code == "COST_OVERAGE"
            assert step.finished_at is not None
        finally:
            if orig_bound is not None:
                async with pg_session() as owner:
                    await owner.execute(
                        text(
                            "UPDATE tool_registry SET cost_upper_bound = :b "
                            "WHERE tool_id = 'http_fetch'"
                        ),
                        {"b": orig_bound},
                    )
                    await owner.commit()
            await _cleanup_linked(host, aid)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_dispatcher_skips_execution_step_when_assessment_id_is_null() -> None:
    async def run() -> None:
        engine = create_migration_engine(get_settings())
        host = new_host()
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                await _reset_control(session, stopped=False)
                job = await create_queued_job(session, host=host)
                await session.commit()

            adapter = CountingAdapter()
            d = Dispatcher(engine, gate=_healthy_gate(), adapter=adapter)
            outcome = await d.run(job, _scope(host), _noop_update, asyncio.Event())

            assert outcome.execution_step_id is None
            async with AsyncSession(engine) as session:
                steps = (
                    await session.execute(
                        select(ExecutionStep).where(ExecutionStep.scan_job_id == job.id)
                    )
                ).scalars().all()
            assert len(steps) == 0
        finally:
            async with AsyncSession(engine) as session:
                await _reset_control(session, stopped=False)
                await session.commit()
                await purge_host(session, host)
            await engine.dispose()

    run_pg(run)
