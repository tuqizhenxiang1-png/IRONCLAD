"""全体停止スイッチの管理 API（stop / resume / 状態確認）。"""

from __future__ import annotations

import logging
import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession

from app.api.deps import get_database, get_session
from app.core.database import Database
from app.services import quarantine, stop_control
from app.services.errors import InvalidReleaseInputError, StopLockTimeoutError

logger = logging.getLogger(__name__)

router = APIRouter(tags=["admin-control"])


class OperatorBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    operator_id: str


class ControlResponse(BaseModel):
    ok: bool
    audit_recorded: bool


class ControlStatusResponse(BaseModel):
    stopped: bool
    blocked: bool
    heartbeat_at: datetime
    queued_count: int
    oldest_queued_age_seconds: float | None


def _resolve_request_id(request: Request) -> uuid.UUID:
    raw = getattr(request.state, "request_id", None)
    if isinstance(raw, uuid.UUID):
        return raw
    if isinstance(raw, str):
        try:
            return uuid.UUID(raw)
        except ValueError:
            pass
    return uuid.uuid4()


def _resolve_engine(request: Request, database: Database) -> AsyncEngine | None:
    engine = getattr(request.app.state, "engine", None)
    if engine is not None:
        return engine
    return getattr(database, "_engine", None)


def _validate_operator(raw: str) -> str:
    try:
        return quarantine._validate_operator_id(raw)
    except InvalidReleaseInputError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc


async def _handle_action(
    action: str,
    body: OperatorBody,
    request: Request,
    session: AsyncSession,
    database: Database,
) -> ControlResponse | JSONResponse:
    operator_id = _validate_operator(body.operator_id)
    request_id = _resolve_request_id(request)
    try:
        if action == "stop":
            await stop_control.stop(
                session, operator_id=operator_id, request_id=request_id
            )
        else:
            await stop_control.resume(
                session, operator_id=operator_id, request_id=request_id
            )
        return ControlResponse(ok=True, audit_recorded=True)
    except StopLockTimeoutError as exc:
        recorded = await stop_control.record_failure(
            _resolve_engine(request, database),
            action=action,
            operator_id=operator_id,
            request_id=request_id,
            reason=str(exc),
        )
        if not recorded:
            logger.error(
                "admin_control_failure_audit_unrecorded action=%s request_id=%s",
                action,
                request_id,
            )
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "ok": False,
                "audit_recorded": recorded,
                "detail": f"{action} lock timeout",
            },
        )


@router.post("/admin/stop", response_model=ControlResponse)
async def stop_endpoint(
    body: OperatorBody,
    request: Request,
    session: AsyncSession = Depends(get_session),
    database: Database = Depends(get_database),
) -> ControlResponse | JSONResponse:
    return await _handle_action("stop", body, request, session, database)


@router.post("/admin/resume", response_model=ControlResponse)
async def resume_endpoint(
    body: OperatorBody,
    request: Request,
    session: AsyncSession = Depends(get_session),
    database: Database = Depends(get_database),
) -> ControlResponse | JSONResponse:
    return await _handle_action("resume", body, request, session, database)


@router.get("/admin/control", response_model=ControlStatusResponse)
async def get_control_status(
    session: AsyncSession = Depends(get_session),
) -> ControlStatusResponse:
    snapshot = await stop_control.read_control(session)
    queued_count, oldest_age = await stop_control.snapshot_stats(session)
    return ControlStatusResponse(
        stopped=snapshot.stopped,
        blocked=stop_control.is_blocked(snapshot),
        heartbeat_at=snapshot.heartbeat_at,
        queued_count=queued_count,
        oldest_queued_age_seconds=oldest_age,
    )
