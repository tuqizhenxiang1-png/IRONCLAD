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
from app.models.scan_job import ScanJob, ScanJobEvent
from app.models.ticket_consumption import TicketConsumption
from app.services import stop_control, stop_gate
from app.services import ticket as ticket_mod
from app.services.http_scan import ScanFailure, ScanOutcome
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from tests.conftest import create_queued_job, new_host, purge_host, run_pg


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
