"""監査ログハッシュ鎖の検証 API（読み取り専用）。"""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, status
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_session
from app.api.errors import ApiError
from app.models.scan_job import ScanJob
from app.services.chain_verify import Kind, verify_chain

router = APIRouter(tags=["admin-audit"])


class ChainMismatchOut(BaseModel):
    kind: Kind
    event_seq: int | None


class ChainReportOut(BaseModel):
    job_id: UUID
    ok: bool
    expected_length: int
    actual_length: int
    mismatches: list[ChainMismatchOut]


@router.get("/admin/jobs/{job_id}/chain", response_model=ChainReportOut)
async def get_job_chain(
    job_id: UUID,
    session: Annotated[AsyncSession, Depends(get_session)],
) -> ChainReportOut:
    exists = (
        await session.execute(select(ScanJob.id).where(ScanJob.id == job_id))
    ).scalar_one_or_none()
    if exists is None:
        await session.rollback()
        raise ApiError(status.HTTP_404_NOT_FOUND, "job_not_found")

    report = await verify_chain(session, job_id)
    await session.rollback()
    return ChainReportOut(
        job_id=job_id,
        ok=report.ok,
        expected_length=report.expected_length,
        actual_length=report.actual_length,
        mismatches=[
            ChainMismatchOut(kind=m.kind, event_seq=m.event_seq)
            for m in report.mismatches
        ],
    )
