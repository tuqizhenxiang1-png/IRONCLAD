"""Assessment 作成 API。"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_organization_id, get_session
from app.api.errors import ApiError
from app.services.assessment_service import InvalidBudget, create_assessment
from app.services.scope_snapshot import ScopeSnapshot

router = APIRouter(tags=["assessments"])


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
