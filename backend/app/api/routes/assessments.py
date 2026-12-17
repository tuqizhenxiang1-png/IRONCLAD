"""Assessment 作成およびステップ承認 API。"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Final, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_organization_id, get_session
from app.api.errors import ApiError
from app.services.approval_service import (
    ApprovalStateError,
    ApprovalStepNotFoundError,
    approve_step,
    deny_step,
)
from app.services.assessment_service import InvalidBudget, create_assessment
from app.services.errors import (
    FenceMismatchError,
    InvalidTransitionError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
)
from app.services.scope_snapshot import ScopeSnapshot

router = APIRouter(tags=["assessments"])

_APPROVAL_CONFLICTS: Final[dict[type[Exception], str]] = {
    InvalidTransitionError: "invalid_transition",
    LeaseExpiredError: "lease_expired",
    LeaseOwnerMismatchError: "lease_owner_mismatch",
    FenceMismatchError: "fence_mismatch",
}


class AssessmentCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    owner_id: UUID
    target_url: str = Field(min_length=1, max_length=2048)
    mode: Literal["monitor", "validate", "attack"]
    autonomy_level: Literal["Lv0", "Lv1", "Lv2", "Lv3"]
    scope: ScopeSnapshot
    budget: dict[str, Any]


class AssessmentCreatedResponse(BaseModel):
    id: UUID
    budget: dict[str, Any]
    state: str
    created_at: datetime


@router.post(
    "/assessments",
    status_code=status.HTTP_201_CREATED,
    response_model=AssessmentCreatedResponse,
)
async def post_assessment(
    payload: AssessmentCreateRequest,
    session: Annotated[AsyncSession, Depends(get_session)],
    organization_id: Annotated[UUID | None, Depends(get_organization_id)],
) -> AssessmentCreatedResponse:
    """Assessment を作成する。

    owner_id は認証済みユーザーではなく、呼び出し元が申告した値。
    認証導入時はサーバー側で決定する方式へ移行する。
    """
    try:
        assessment = await create_assessment(
            session,
            organization_id=organization_id,
            owner_id=payload.owner_id,
            target_url=payload.target_url,
            mode=payload.mode,
            autonomy_level=payload.autonomy_level,
            scope=payload.scope.to_json_dict(),
            budget=payload.budget,
            commit=False,
        )
    except InvalidBudget:
        await session.rollback()
        raise ApiError(status.HTTP_422_UNPROCESSABLE_CONTENT, "invalid_budget")

    await session.commit()
    return AssessmentCreatedResponse(
        id=assessment.id,
        budget=assessment.budget,
        state=assessment.state,
        created_at=assessment.created_at,
    )


class ApprovalDecisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "deny"]


class ApprovalDecidedResponse(BaseModel):
    step_id: UUID
    job_id: UUID | None
    decision: str
    step_state: str
    job_status: str | None


@router.post(
    "/assessments/{assessment_id}/steps/{step_id}/approval",
    response_model=ApprovalDecidedResponse,
)
async def decide_step_approval(
    assessment_id: UUID,
    step_id: UUID,
    payload: ApprovalDecisionRequest,
    request: Request,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ApprovalDecidedResponse:
    """承認待ちステップを承認または却下する。

    認証は未実装のため ``actor`` は ``"user"`` 固定。
    不存在・他組織・assessment_id 不一致は 404 ``step_not_found`` に統一する。
    """
    handler = approve_step if payload.decision == "approve" else deny_step
    try:
        result = await handler(
            session,
            assessment_id=assessment_id,
            step_id=step_id,
            actor="user",
            request_id=getattr(request.state, "request_id", None),
            commit=False,
        )
    except ApprovalStepNotFoundError as exc:
        await session.rollback()
        raise ApiError(status.HTTP_404_NOT_FOUND, "step_not_found") from exc
    except ApprovalStateError as exc:
        await session.rollback()
        raise ApiError(
            status.HTTP_409_CONFLICT, "step_not_awaiting_approval"
        ) from exc
    except (
        InvalidTransitionError,
        LeaseExpiredError,
        LeaseOwnerMismatchError,
        FenceMismatchError,
    ) as exc:
        await session.rollback()
        raise ApiError(
            status.HTTP_409_CONFLICT, _APPROVAL_CONFLICTS[type(exc)]
        ) from exc
    except BaseException:
        await session.rollback()
        raise
    await session.commit()
    return ApprovalDecidedResponse(
        step_id=result.step_id,
        job_id=result.job_id,
        decision=result.decision,
        step_state=result.step_state,
        job_status=result.job_status,
    )
