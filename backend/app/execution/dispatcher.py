"""実行ゲートを通過したものだけをアダプタへ渡す。"""

from __future__ import annotations

import logging
import uuid
from dataclasses import replace
from typing import Any, Final

from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.execution.adapters import http_adapter
from app.models.scan_job import ScanJob
from app.services import cost_control, stop_control, stop_gate
from app.services.cost_control import ReserveStatus, SettleResult
from app.services.event_service import append_event
from app.services.execution_step_service import (
    close_step,
    close_step_in_session,
    find_approved_step,
    insert_awaiting_step,
    insert_step,
    proposal_hash_for,
    resume_step,
    tool_input_for,
)
from app.services.http_scan import ScanFailure
from app.services.registry import get_tool
from app.services.scan_job_service import transition_job
from app.services.scope_enforcement import Decision, Reason, Verdict, evaluate
from app.services.target_normalizer import InvalidTargetUrlError, normalize_target
from app.services.ticket import TicketReplayedError, consume, issue, verify

logger = logging.getLogger(__name__)

TOOL_ID: Final[str] = "http_fetch"
MAX_STEPS: Final[int] = 1


class ApprovalRequired(ScanFailure):
    """ステップ実行に人間の承認が必要。ジョブは awaiting_approval で駐機済み。"""

    def __init__(self, step_id: uuid.UUID) -> None:
        super().__init__("SCANNER_ERROR", f"approval_required:{step_id}")
        self.step_id = step_id

_OK_SETTLE: Final[frozenset[SettleResult]] = frozenset(
    {
        SettleResult.SETTLED,
        SettleResult.ALREADY_SETTLED,
        SettleResult.RESERVATION_RECLAIMED,
    }
)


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
        step_id: uuid.UUID | None = None
        resumed_step_id: uuid.UUID | None = None

        async with AsyncSession(self._engine) as session:
            try:
                snapshot = await stop_control.read_control(session)
            except Exception as exc:
                raise ScanFailure("SCANNER_ERROR", "gate:control_unavailable") from exc

            tool = await get_tool(session, TOOL_ID)

            # D38: 全体停止スイッチは承認済みステップよりも常に優先する。
            if stop_control.is_blocked(snapshot):
                approved = (
                    await find_approved_step(session, job_id=job.id)
                    if job.assessment_id is not None
                    else None
                )
                await self._record_reason(session, job, Reason.STOPPED.value)
                if approved is not None:
                    await close_step_in_session(
                        session,
                        approved.id,
                        state="skipped",
                        execution_status=None,
                        error_code="gate:stopped",
                    )
                elif job.assessment_id is not None and tool is not None:
                    await insert_step(
                        session,
                        job=job,
                        tool=tool,
                        step_index=job.step_count + 1,
                        method=method,
                        target=target,
                        scope_snapshot=scope.to_json_dict(),
                        verdict=Verdict.REJECTED.value,
                        reason=Reason.STOPPED.value,
                        ticket_id=None,
                    )
                await session.commit()
                raise ScanFailure("SCANNER_ERROR", "gate:stopped")

            # D29 / D38: 承認済みステップがあり proposal_hash が一致すればゲート再評価をスキップ。
            if job.assessment_id is not None and tool is not None:
                candidate_step = await find_approved_step(session, job_id=job.id)
                if candidate_step is not None:
                    expected_hash = proposal_hash_for(
                        tool_id=tool.tool_id,
                        tool_version=tool.version,
                        tool_input=tool_input_for(method=method, target=target),
                        scope_version=job.scope_version,
                    )
                    if candidate_step.proposal_hash == expected_hash:
                        resumed_step_id = candidate_step.id

            if resumed_step_id is None:
                # D37: 非紐づけジョブ（assessment_id IS NULL）は承認ゲートをバイパスする。
                granted = (
                    job.granted_capability
                    if job.assessment_id is not None
                    else "active"
                )
                decision = evaluate(
                    tool_id=TOOL_ID,
                    tool=tool,
                    scope=scope,
                    method=method,
                    host=target.target_host,
                    port=target.effective_port,
                    path=target.path,
                    stopped=False,
                    granted_capability=granted,
                )
                if decision.verdict is Verdict.APPROVAL_REQUIRED:
                    assert tool is not None
                    awaiting_id = await insert_awaiting_step(
                        session,
                        job=job,
                        tool=tool,
                        step_index=job.step_count + 1,
                        method=method,
                        target=target,
                        scope_snapshot=scope.to_json_dict(),
                        reason=decision.reason.value,
                    )
                    await transition_job(
                        session,
                        job_id=job.id,
                        expected_status="running",
                        new_status="awaiting_approval",
                        actor="worker",
                        expected_fence=job.fence,
                        event_type="approval_requested",
                        lease_owner=job.lease_owner,
                        metadata={
                            "execution_step_id": str(awaiting_id),
                            "tool_id": TOOL_ID,
                            "reason": decision.reason.value,
                        },
                        commit=False,
                    )
                    await session.commit()
                    raise ApprovalRequired(awaiting_id)

                if decision.verdict is not Verdict.ALLOWED:
                    await self._record_reason(session, job, decision.reason.value)
                    if job.assessment_id is not None and tool is not None:
                        await insert_step(
                            session,
                            job=job,
                            tool=tool,
                            step_index=job.step_count + 1,
                            method=method,
                            target=target,
                            scope_snapshot=scope.to_json_dict(),
                            verdict=decision.verdict.value,
                            reason=decision.reason.value,
                            ticket_id=None,
                        )
                    await session.commit()
                    raise ScanFailure("SCANNER_ERROR", f"gate:{decision.reason}")

            assert tool is not None
            bound = tool.cost_upper_bound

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

            status, rid = await cost_control.reserve(
                session, job_id=job.id, fence=job.fence, amount=bound
            )
            if status is ReserveStatus.INSUFFICIENT:
                await session.rollback()
                await self._record_late_rejection(
                    job,
                    tool,
                    method,
                    target,
                    scope,
                    reason="cost_limit",
                    resumed_step_id=resumed_step_id,
                )
                raise ScanFailure("SCANNER_ERROR", "gate:cost_limit")

            ok, step_index = await _bump_step(session, job.id)
            if not ok:
                await session.rollback()
                await self._record_late_rejection(
                    job,
                    tool,
                    method,
                    target,
                    scope,
                    reason="step_limit",
                    resumed_step_id=resumed_step_id,
                )
                raise ScanFailure("SCANNER_ERROR", "gate:step_limit")

            try:
                await consume(session, claims)
            except TicketReplayedError as exc:
                await session.rollback()
                await self._record_late_rejection(
                    job,
                    tool,
                    method,
                    target,
                    scope,
                    reason="replay",
                    resumed_step_id=resumed_step_id,
                )
                raise ScanFailure("SCANNER_ERROR", "gate:replay") from exc

            if resumed_step_id is not None:
                # D39 改: 明示承認後の合流時は tool 要求水準まで achieved_capability を引き上げる。
                await resume_step(
                    session,
                    resumed_step_id,
                    ticket_id=claims.ticket_id,
                    achieved_capability=tool.required_validation_capability,
                )
                step_id = resumed_step_id
            elif job.assessment_id is not None:
                step_id = await insert_step(
                    session,
                    job=job,
                    tool=tool,
                    step_index=step_index,
                    method=method,
                    target=target,
                    scope_snapshot=scope.to_json_dict(),
                    verdict=Verdict.ALLOWED.value,
                    reason=Reason.OK.value,
                    ticket_id=claims.ticket_id,
                )

            await session.commit()

        if self._gate is not None and self._gate.blocked(
            interval=stop_control.HEARTBEAT_INTERVAL_SECONDS
        ):
            await self._settle(job, rid, bound, 0, estimated=False)
            await self._close_step_best_effort(
                step_id,
                state="skipped",
                execution_status=None,
                error_code="gate:stopped",
            )
            raise ScanFailure("SCANNER_ERROR", "gate:stopped")

        try:
            outcome = await self._adapter(job, scope, update, cancel)
        except BaseException as exc:
            await self._settle(job, rid, bound, bound, estimated=True)
            if isinstance(exc, ScanFailure):
                exec_status = "timeout" if exc.code == "TIMEOUT" else "error"
                err_code = exc.code
            else:
                exec_status = "error"
                err_code = "SCANNER_ERROR"
            await self._close_step_best_effort(
                step_id,
                state="failed",
                execution_status=exec_status,
                error_code=err_code,
            )
            raise

        if bound == 0:
            actual = 0
            estimated = False
        elif outcome.cost_units is None:
            actual = bound
            estimated = True
        else:
            actual = outcome.cost_units
            estimated = False

        await self._settle(job, rid, bound, actual, estimated=estimated)

        if bound and actual > bound:
            await self._close_step_best_effort(
                step_id,
                state="failed",
                execution_status="error",
                error_code="COST_OVERAGE",
            )
            raise ScanFailure("COST_OVERAGE", f"{actual}>{bound}")
        if step_id is not None:
            return replace(outcome, execution_step_id=step_id)
        return outcome

    async def _close_step_best_effort(
        self,
        step_id: uuid.UUID | None,
        *,
        state: str,
        execution_status: str | None = None,
        error_code: str | None = None,
    ) -> None:
        if step_id is None:
            return
        try:
            await close_step(
                self._engine,
                step_id,
                state=state,
                execution_status=execution_status,
                error_code=error_code,
            )
        except Exception:
            logger.warning("step_close_failed step=%s", step_id, exc_info=True)

    async def _settle(
        self,
        job: Any,
        rid: uuid.UUID | None,
        reserved_amount: int,
        actual_amount: int,
        *,
        estimated: bool = False,
    ) -> None:
        if rid is None:
            return
        try:
            async with AsyncSession(self._engine) as session:
                res = await cost_control.settle(
                    session,
                    job_id=job.id,
                    fence=job.fence,
                    reservation_id=rid,
                    reserved_amount=reserved_amount,
                    actual_amount=actual_amount,
                    estimated=estimated,
                )
                await session.commit()
            if res not in _OK_SETTLE:
                logger.warning(
                    "cost_settle_unexpected job=%s rid=%s result=%s",
                    job.id,
                    rid,
                    res.value,
                )
        except Exception:
            logger.warning(
                "cost_settle_failed job=%s rid=%s", job.id, rid, exc_info=True
            )

    async def _record_reason(
        self, session: AsyncSession, job: Any, reason: str
    ) -> None:
        await append_event(
            session,
            job_id=job.id,
            event_type="gate_rejected",
            from_status=None,
            to_status=None,
            actor="system",
            fence=job.fence,
            metadata={"tool_id": TOOL_ID, "reason": reason},
        )

    async def _record_late_rejection(
        self,
        job: Any,
        tool: Any,
        method: str,
        target: Any,
        scope: Any,
        *,
        reason: str,
        resumed_step_id: uuid.UUID | None = None,
    ) -> None:
        """D33: 前段 TX ロールバック後に独立 TX で拒否イベントとステップ行を記録する。"""
        async with AsyncSession(self._engine) as session:
            await self._record_reason(session, job, reason)
            if resumed_step_id is not None:
                await close_step_in_session(
                    session,
                    resumed_step_id,
                    state="rejected",
                    execution_status=None,
                    error_code=f"gate:{reason}",
                    gate_decision=Verdict.REJECTED.value,
                    gate_reason=reason,
                )
            elif job.assessment_id is not None and tool is not None:
                await insert_step(
                    session,
                    job=job,
                    tool=tool,
                    step_index=job.step_count + 1,
                    method=method,
                    target=target,
                    scope_snapshot=scope.to_json_dict(),
                    verdict=Verdict.REJECTED.value,
                    reason=reason,
                    ticket_id=None,
                )
            await session.commit()


async def _bump_step(session: AsyncSession, job_id: Any) -> tuple[bool, int]:
    row = (
        await session.execute(
            update(ScanJob)
            .where(ScanJob.id == job_id, ScanJob.step_count < MAX_STEPS)
            .values(step_count=ScanJob.step_count + 1)
            .returning(ScanJob.step_count)
            .execution_options(synchronize_session=False)
        )
    ).first()
    if row is None:
        return False, 0
    return True, int(row[0])
