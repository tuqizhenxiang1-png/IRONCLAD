"""実行ゲートを通過したものだけをアダプタへ渡す。"""

from __future__ import annotations

import asyncio
from typing import Any, Final

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.execution.adapters import http_adapter
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.event_metadata import validate_metadata
from app.services.http_scan import ScanFailure
from app.services.registry import get_tool
from app.services.scope_enforcement import Verdict, evaluate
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
        stop_flag: asyncio.Event | None = None,
        adapter: Any = None,
    ) -> None:
        self._engine = engine
        self._stop = stop_flag
        self._adapter = adapter or http_adapter.run

    def _stopped(self) -> bool:
        return self._stop is not None and self._stop.is_set()

    async def run(self, job: Any, scope: Any, update: Any, cancel: Any) -> Any:
        try:
            target = normalize_target(job.target_url)
        except InvalidTargetUrlError as exc:
            raise ScanFailure("SCANNER_ERROR", "gate:invalid_target") from exc

        method = _select_method(scope)

        async with AsyncSession(self._engine) as session:
            tool = await get_tool(session, TOOL_ID)
            decision = evaluate(
                tool_id=TOOL_ID,
                tool=tool,
                scope=scope,
                method=method,
                host=target.target_host,
                port=target.effective_port,
                path=target.path,
                stopped=self._stopped(),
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

        if self._stopped():
            raise ScanFailure("SCANNER_ERROR", "gate:stopped")

        return await self._adapter(job, scope, update, cancel)

    async def _record(self, session: AsyncSession, job: Any, decision: Any) -> None:
        session.add(
            ScanJobEvent(
                job_id=job.id,
                event_type="gate_rejected",
                from_status=None,
                to_status=None,
                actor="system",
                fence=job.fence,
                event_metadata=validate_metadata(
                    "gate_rejected",
                    {"tool_id": TOOL_ID, "reason": decision.reason.value},
                ),
            )
        )


async def _bump_step(session: AsyncSession, job_id: Any) -> bool:
    result = await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id, ScanJob.step_count < MAX_STEPS)
        .values(step_count=ScanJob.step_count + 1)
        .execution_options(synchronize_session=False)
    )
    return result.rowcount == 1
