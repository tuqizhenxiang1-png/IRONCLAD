"""全体停止スイッチの読み書きと監査。"""

from __future__ import annotations

import asyncio
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.models.global_control import GlobalControl, GlobalControlEvent
from app.services.errors import StopLockTimeoutError

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SECONDS: Final[float] = 5.0
HEARTBEAT_TTL_SECONDS: Final[int] = 15
READ_LOCK_TIMEOUT: Final[str] = "1s"
STOP_LOCK_TIMEOUT: Final[str] = "2s"
STOP_RETRIES: Final[int] = 3
_TIMEOUT_SQLSTATE: Final[str] = "55P03"


@dataclass(frozen=True, slots=True)
class ControlSnapshot:
    stopped: bool
    heartbeat_at: datetime


def is_blocked(snapshot: ControlSnapshot, *, now: datetime | None = None) -> bool:
    moment = now or datetime.now(UTC)
    if snapshot.stopped:
        return True
    return moment - snapshot.heartbeat_at > timedelta(seconds=HEARTBEAT_TTL_SECONDS)


def _is_timeout(exc: DBAPIError) -> bool:
    state = getattr(exc.orig, "sqlstate", None) or ""
    return _TIMEOUT_SQLSTATE in str(state) or _TIMEOUT_SQLSTATE in str(exc)


async def read_control(
    session: AsyncSession, *, for_update: bool = False
) -> ControlSnapshot:
    clause = "FOR UPDATE" if for_update else "FOR SHARE"
    row = (
        await session.execute(
            text(
                "SELECT stopped, heartbeat_at FROM global_control, "
                "(SELECT set_config('lock_timeout', :timeout, true)) cfg "
                f"WHERE id = 1 {clause}"
            ),
            {"timeout": STOP_LOCK_TIMEOUT if for_update else READ_LOCK_TIMEOUT},
        )
    ).first()
    if row is None:
        raise RuntimeError("global_control row missing")
    return ControlSnapshot(stopped=row[0], heartbeat_at=row[1])


async def heartbeat(session: AsyncSession) -> None:
    await session.execute(
        update(GlobalControl)
        .where(GlobalControl.id == 1)
        .values(heartbeat_at=datetime.now(UTC))
    )


def _record(
    session: AsyncSession,
    *,
    request_id: uuid.UUID,
    action: str,
    result: str,
    operator_id: str,
    reason: str | None = None,
) -> None:
    session.add(
        GlobalControlEvent(
            request_id=request_id,
            action=action,
            result=result,
            reason=reason,
            operator_id=operator_id,
        )
    )


async def _apply(
    session: AsyncSession,
    *,
    action: str,
    operator_id: str,
    request_id: uuid.UUID,
) -> None:
    for attempt in range(STOP_RETRIES):
        try:
            await read_control(session, for_update=True)
            now = datetime.now(UTC)
            values: dict[str, Any] = {"updated_at": now}
            if action == "stop":
                values.update(stopped=True, stopped_at=now, stopped_by=operator_id)
            else:
                values.update(stopped=False, stopped_at=None, stopped_by=None)
            await session.execute(
                update(GlobalControl)
                .where(GlobalControl.id == 1)
                .values(**values)
                .execution_options(synchronize_session=False)
            )
            _record(
                session,
                request_id=request_id,
                action=action,
                result="ok",
                operator_id=operator_id,
            )
            await session.commit()
            return
        except DBAPIError as exc:
            await session.rollback()
            if _is_timeout(exc):
                if attempt < STOP_RETRIES - 1:
                    await asyncio.sleep(0.2 * (attempt + 1))
                    continue
                raise StopLockTimeoutError(action) from exc
            raise


async def stop(
    session: AsyncSession, *, operator_id: str, request_id: uuid.UUID
) -> None:
    await _apply(
        session, action="stop", operator_id=operator_id, request_id=request_id
    )


async def resume(
    session: AsyncSession, *, operator_id: str, request_id: uuid.UUID
) -> None:
    await _apply(
        session, action="resume", operator_id=operator_id, request_id=request_id
    )


async def record_failure(
    engine: AsyncEngine | None,
    *,
    action: str,
    operator_id: str,
    request_id: uuid.UUID,
    reason: str,
) -> bool:
    if engine is None:
        logger.error(
            "global_control_audit_record_failed action=%s request_id=%s reason=no_engine",
            action,
            request_id,
        )
        return False
    try:
        async with AsyncSession(engine) as session:
            _record(
                session,
                request_id=request_id,
                action=action,
                result="failed",
                operator_id=operator_id,
                reason=reason[:200],
            )
            await session.commit()
        return True
    except Exception:
        logger.exception(
            "global_control_audit_record_failed action=%s request_id=%s",
            action,
            request_id,
        )
        return False


async def snapshot_stats(session: AsyncSession) -> tuple[int, float | None]:
    from app.models.scan_job import ScanJob

    row = (
        await session.execute(
            select(func.count(), func.min(ScanJob.created_at)).where(
                ScanJob.status == "queued"
            )
        )
    ).first()
    if row is None or not row[0]:
        return 0, None
    oldest = row[1]
    if oldest is None:
        return int(row[0]), None
    return int(row[0]), (datetime.now(UTC) - oldest).total_seconds()
