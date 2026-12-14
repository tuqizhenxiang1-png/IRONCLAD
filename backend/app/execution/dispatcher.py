"""実行ゲートを通過したものだけをアダプタへ渡す。"""

from __future__ import annotations

from typing import Any, Final

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.execution.adapters import http_adapter
from app.models.scan_job import ScanJob
from app.services import stop_control, stop_gate
from app.services.event_service import append_event
from app.services.http_scan import ScanFailure
from app.services.registry import get_tool
from app.services.scope_enforcement import Decision, Reason, Verdict, evaluate
from app.services.target_normalizer import InvalidTargetUrlError, normalize_target
from app.services.ticket import TicketReplayedError, consume, issue, verify

TOOL_ID: Final[str] = "http_fetch"
MAX_STEPS: Final[int] = 1


def _select_method(scope: Any) -> str:
    if "GET" in scope.allowed_methods:
        return "GET"
    return scope.allowed_methods[0]


class Dispatcher:
    def __init__(
        self,
        engine: AsyncEngine,
        *,
        gate: stop_gate.StopGate | None = None,
        adapter: Any = None,
    ) -> None:
        self._engine = engine
        self._gate = gate
        self._adapter = adapter or http_adapter.run

    async def run(self, job: Any, scope: Any, update: Any, cancel: Any) -> Any:
        try:
            target = normalize_target(job.target_url)
        except InvalidTargetUrlError as exc:
            raise ScanFailure("SCANNER_ERROR", "gate:invalid_target") from exc

        method = _select_method(scope)

        async with AsyncSession(self._engine) as session:
            try:
                snapshot = await stop_control.read_control(session)
            except Exception as exc:
                raise ScanFailure("SCANNER_ERROR", "gate:control_unavailable") from exc

            if stop_control.is_blocked(snapshot):
                await self._record(
                    session, job, Decision(Verdict.REJECTED, Reason.STOPPED)
                )
                await session.commit()
                raise ScanFailure("SCANNER_ERROR", "gate:stopped")

            tool = await get_tool(session, TOOL_ID)
            decision = evaluate(
                tool_id=TOOL_ID,
                tool=tool,
                scope=scope,
                method=method,
                host=target.target_host,
                port=target.effective_port,
                path=target.path,
                stopped=False,
            )
            if decision.verdict is not Verdict.ALLOWED:
                await self._record(session, job, decision)
                await session.commit()
                raise ScanFailure("SCANNER_ERROR", f"gate:{decision.reason}")

            token, claims = issue(
                job_id=job.id,
                fence=job.fence,
                tool_id=TOOL_ID,
                method=method,
                host=target.target_host,
                port=target.effective_port,
                path=target.path,
                scope=scope,
            )
            verify(
                token,
                job_id=job.id,
                fence=job.fence,
                tool_id=TOOL_ID,
                method=method,
                host=target.target_host,
                port=target.effective_port,
                path=target.path,
                scope=scope,
            )

            if not await _bump_step(session, job.id):
                raise ScanFailure("SCANNER_ERROR", "gate:step_limit")

            try:
                await consume(session, claims)
            except TicketReplayedError as exc:
                raise ScanFailure("SCANNER_ERROR", "gate:replay") from exc

            await session.commit()

        if self._gate is not None and self._gate.blocked(
            interval=stop_control.HEARTBEAT_INTERVAL_SECONDS
        ):
            raise ScanFailure("SCANNER_ERROR", "gate:stopped")

        return await self._adapter(job, scope, update, cancel)

    async def _record(self, session: AsyncSession, job: Any, decision: Any) -> None:
        await append_event(
            session,
            job_id=job.id,
            event_type="gate_rejected",
            from_status=None,
            to_status=None,
            actor="system",
            fence=job.fence,
            metadata={"tool_id": TOOL_ID, "reason": decision.reason.value},
        )


async def _bump_step(session: AsyncSession, job_id: Any) -> bool:
    result = await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id, ScanJob.step_count < MAX_STEPS)
        .values(step_count=ScanJob.step_count + 1)
        .execution_options(synchronize_session=False)
    )
    return result.rowcount == 1
