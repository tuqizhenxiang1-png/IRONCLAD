"""分析再評価の作成・キャンセル・参照 API。"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Annotated, Any, Final

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.errors import ApiError
from app.core.request_id import get_request_id
from app.services import reevaluation_service
from app.services.errors import (
    ActiveReevaluationExistsError,
    ReevaluationLimitReachedError,
    ReevaluationNotCancellableError,
    ReevaluationNotFoundError,
    ReevaluationRunningError,
    ReevaluationSeqConflictError,
    StepNotReevaluableError,
)

router = APIRouter(
    prefix="/assessments/{assessment_id}/steps/{step_id}/reevaluations",
    tags=["reevaluations"],
)

_HTTP_CONFLICT: Final[int] = status.HTTP_409_CONFLICT
_HTTP_NOT_FOUND: Final[int] = status.HTTP_404_NOT_FOUND
_HTTP_UNPROCESSABLE: Final[int] = status.HTTP_422_UNPROCESSABLE_CONTENT

_CONFLICTS: Final[dict[type[Exception], str]] = {
    StepNotReevaluableError: "step_not_reevaluable",
    ActiveReevaluationExistsError: "active_reevaluation_exists",
    ReevaluationLimitReachedError: "reevaluation_limit_reached",
    ReevaluationSeqConflictError: "reevaluation_seq_conflict",
    ReevaluationNotCancellableError: "reevaluation_not_cancellable",
    ReevaluationRunningError: "reevaluation_running",
}


class ReevaluationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=1, max_length=1000)

    @field_validator("reason")
    @classmethod
    def _strip(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("reason must not be blank")
        return stripped


class ReevaluationCancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cancel_reason: str | None = Field(default=None, max_length=1000)


class ReevaluationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    reevaluation_seq: int
    state: str
    error_reason: str | None
    attempts: int
    created_at: datetime
    finished_at: datetime | None


class ReevaluationDetail(ReevaluationSummary):
    model_config = ConfigDict(from_attributes=True)

    requested_by: str
    reason: str
    requested_scope_origin: str
    requested_scope_version: int | None
    requested_scope_hash: str
    requested_scope_snapshot: dict[str, Any]
    source_scope_snapshot: dict[str, Any] | None
    cancelled_by: str | None
    cancelled_at: datetime | None
    cancel_reason: str | None
    started_at: datetime | None


class ReevaluationListResponse(BaseModel):
    items: list[ReevaluationSummary]


class ReevaluationCreatedResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    assessment_id: uuid.UUID
    execution_step_id: uuid.UUID
    scan_job_id: uuid.UUID
    reevaluation_seq: int
    state: str
    requested_by: str
    reason: str
    requested_scope_origin: str
    requested_scope_version: int | None
    requested_scope_hash: str
    attempts: int
    error_reason: str | None
    created_at: datetime


class ReevaluationCancelledResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    state: str
    cancelled_by: str | None
    cancelled_at: datetime | None
    cancel_reason: str | None
    finished_at: datetime | None


@router.post(
    "",
    status_code=status.HTTP_201_CREATED,
    response_model=ReevaluationCreatedResponse,
)
async def create_step_reevaluation(
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    payload: ReevaluationCreateRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ReevaluationCreatedResponse:
    """ステップの分析再評価要求を作成する。

    認証未実装のため requested_by はサーバー側で 'user' 固定とする。
    """
    try:
        row = await reevaluation_service.create_reevaluation(
            session,
            assessment_id=assessment_id,
            step_id=step_id,
            reason=payload.reason,
            request_id=get_request_id(),
        )
        await session.commit()
    except ReevaluationNotFoundError as exc:
        await session.rollback()
        raise ApiError(_HTTP_NOT_FOUND, "reevaluation_not_found") from exc
    except ValidationError as exc:
        await session.rollback()
        raise ApiError(_HTTP_UNPROCESSABLE, "invalid_job_scope") from exc
    except tuple(_CONFLICTS) as exc:
        await session.rollback()
        raise ApiError(_HTTP_CONFLICT, _CONFLICTS[type(exc)]) from exc
    except BaseException:
        await session.rollback()
        raise
    return ReevaluationCreatedResponse.model_validate(row)


@router.post(
    "/{reevaluation_id}/cancel",
    status_code=status.HTTP_200_OK,
    response_model=ReevaluationCancelledResponse,
)
async def cancel_step_reevaluation(
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    reevaluation_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
    payload: ReevaluationCancelRequest | None = None,
) -> ReevaluationCancelledResponse:
    """再評価要求をキャンセルする（pending / failed(attempts<3) のみ）。"""
    cancel_reason = payload.cancel_reason if payload is not None else None
    try:
        row = await reevaluation_service.cancel_reevaluation(
            session,
            assessment_id=assessment_id,
            step_id=step_id,
            reeval_id=reevaluation_id,
            cancel_reason=cancel_reason,
        )
        await session.commit()
    except ReevaluationNotFoundError as exc:
        await session.rollback()
        raise ApiError(_HTTP_NOT_FOUND, "reevaluation_not_found") from exc
    except tuple(_CONFLICTS) as exc:
        await session.rollback()
        raise ApiError(_HTTP_CONFLICT, _CONFLICTS[type(exc)]) from exc
    except BaseException:
        await session.rollback()
        raise
    return ReevaluationCancelledResponse.model_validate(row)


@router.get(
    "",
    status_code=status.HTTP_200_OK,
    response_model=ReevaluationListResponse,
)
async def list_step_reevaluations(
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ReevaluationListResponse:
    """ステップ配下の再評価一覧（seq 降順・最大 10 件）を返す。"""
    try:
        rows = await reevaluation_service.list_reevaluations(
            session,
            assessment_id=assessment_id,
            step_id=step_id,
        )
    except ReevaluationNotFoundError as exc:
        await session.rollback()
        raise ApiError(_HTTP_NOT_FOUND, "reevaluation_not_found") from exc
    items = [ReevaluationSummary.model_validate(row) for row in rows]
    await session.rollback()
    return ReevaluationListResponse(items=items)


@router.get(
    "/{reevaluation_id}",
    status_code=status.HTTP_200_OK,
    response_model=ReevaluationDetail,
)
async def get_step_reevaluation(
    assessment_id: uuid.UUID,
    step_id: uuid.UUID,
    reevaluation_id: uuid.UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ReevaluationDetail:
    """ステップ配下の再評価詳細を返す。"""
    try:
        row = await reevaluation_service.get_reevaluation(
            session,
            assessment_id=assessment_id,
            step_id=step_id,
            reeval_id=reevaluation_id,
        )
    except ReevaluationNotFoundError as exc:
        await session.rollback()
        raise ApiError(_HTTP_NOT_FOUND, "reevaluation_not_found") from exc
    detail = ReevaluationDetail.model_validate(row)
    await session.rollback()
    return detail
