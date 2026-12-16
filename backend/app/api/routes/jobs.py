"""ジョブ作成 API。

受付時の検証は start_gate に集約する。隔離判定は create_job が
同一トランザクションで行うため、ここでは順序だけ保証する。
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Final, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_database, get_organization_id, get_session
from app.api.errors import ApiError
from app.core.database import Database
from app.core.org_context import set_org_context
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.errors import (
    FenceMismatchError,
    HostLockTimeoutError,
    HostQuarantinedError,
    InvalidProfileError,
    InvalidTargetUrlError,
    InvalidTransitionError,
    JobNotFoundError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    ScopeViolationError,
    TargetResolutionError,
)
from app.services.ip_gate import resolve_addresses
from app.services.scan_job_service import (
    AssessmentNotFoundError,
    create_job,
    request_cancel,
)
from app.services.scope_snapshot import ScopeSnapshot
from app.services.start_gate import start_gate

router = APIRouter(tags=["jobs"])

_resolver = resolve_addresses

_HTTP_UNPROCESSABLE: Final[int] = status.HTTP_422_UNPROCESSABLE_CONTENT
_HTTP_CONFLICT: Final[int] = status.HTTP_409_CONFLICT
_HTTP_BAD_GATEWAY: Final[int] = status.HTTP_502_BAD_GATEWAY
_HTTP_SERVICE_UNAVAILABLE: Final[int] = status.HTTP_503_SERVICE_UNAVAILABLE

_CANCEL_CONFLICTS: Final[dict[type[Exception], str]] = {
    InvalidTransitionError: "invalid_transition",
    LeaseExpiredError: "lease_expired",
    LeaseOwnerMismatchError: "lease_owner_mismatch",
    FenceMismatchError: "fence_mismatch",
}


class JobCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_url: str = Field(min_length=1, max_length=2048)
    profile: Literal["light", "standard", "deep"] = "light"
    scope: ScopeSnapshot
    assessment_id: uuid.UUID | None = None


class JobCreatedResponse(BaseModel):
    id: uuid.UUID
    status: str
    target_url: str
    target_host: str


@router.post(
    "/jobs",
    status_code=status.HTTP_201_CREATED,
    response_model=JobCreatedResponse,
    description=(
        "診断ジョブを作成する。\n\n"
        "スコープは scope で明示する。localhost またはプライベート IP を診断するには、"
        "scope.allow_localhost / scope.allow_private を true にする必要がある（既定 false）。"
        "ただしフラグを有効にするだけでは許可されず、対象 IP が scope.allowed_cidrs の"
        "いずれかに該当していることも必要。メタデータ IP・link-local・予約帯は"
        "フラグに関係なく拒否される。\n\n"
        "受付時に start_gate が URL 正規化・スコープ検証・解決後 IP の検証を行い、"
        "違反は 422、名前解決失敗は 502 を返す。"
    ),
)
async def create_scan_job(
    payload: JobCreateRequest,
    request: Request,
    database: Database = Depends(get_database),
    organization_id: uuid.UUID | None = Depends(get_organization_id),
) -> JobCreatedResponse:
    # 名前解決の間、接続を保持しないようセッション取得より先に実行する。
    try:
        gate = await start_gate(
            payload.target_url, payload.scope, resolver=_resolver
        )
    except InvalidTargetUrlError as exc:
        raise HTTPException(_HTTP_UNPROCESSABLE, str(exc)) from exc
    except ScopeViolationError as exc:
        raise HTTPException(_HTTP_UNPROCESSABLE, str(exc)) from exc
    except TargetResolutionError as exc:
        raise HTTPException(_HTTP_BAD_GATEWAY, str(exc)) from exc

    session = database.session()
    try:
        await set_org_context(session, organization_id)
        try:
            job = await create_job(
                session,
                target_url=gate.target.normalized_url,
                scope=payload.scope,
                profile=payload.profile,
                organization_id=organization_id,
                assessment_id=payload.assessment_id,
                request_id=getattr(request.state, "request_id", None),
                commit=False,
            )
        except AssessmentNotFoundError as exc:
            await session.rollback()
            raise ApiError(
                status.HTTP_404_NOT_FOUND, "assessment_not_found"
            ) from exc
        except HostQuarantinedError as exc:
            await session.rollback()
            raise ApiError(_HTTP_CONFLICT, "host_quarantined") from exc
        except HostLockTimeoutError as exc:
            await session.rollback()
            raise ApiError(_HTTP_SERVICE_UNAVAILABLE, "host_lock_timeout") from exc
        except (
            InvalidProfileError,
            ScopeViolationError,
            InvalidTargetUrlError,
        ) as exc:
            await session.rollback()
            raise HTTPException(_HTTP_UNPROCESSABLE, str(exc)) from exc
        except BaseException:
            await session.rollback()
            raise
        await session.commit()
    finally:
        await session.close()

    return JobCreatedResponse(
        id=job.id,
        status=job.status,
        target_url=job.target_url,
        target_host=job.target_host,
    )


class CancelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Literal["user_requested", "timeout", "shutdown"] = "user_requested"


class JobCancelledResponse(BaseModel):
    id: uuid.UUID
    status: str


@router.post(
    "/jobs/{job_id}/cancel",
    response_model=JobCancelledResponse,
)
async def cancel_scan_job(
    job_id: uuid.UUID,
    request: Request,
    payload: CancelRequest | None = None,
    session: AsyncSession = Depends(get_session),
) -> JobCancelledResponse:
    reason = payload.reason if payload is not None else "user_requested"
    try:
        job = await request_cancel(
            session,
            job_id=job_id,
            reason=reason,
            request_id=getattr(request.state, "request_id", None),
            commit=False,
        )
        await session.commit()
    except JobNotFoundError as exc:
        await session.rollback()
        raise ApiError(status.HTTP_404_NOT_FOUND, "job_not_found") from exc
    except (
        InvalidTransitionError,
        LeaseExpiredError,
        LeaseOwnerMismatchError,
        FenceMismatchError,
    ) as exc:
        await session.rollback()
        raise ApiError(_HTTP_CONFLICT, _CANCEL_CONFLICTS[type(exc)]) from exc
    except BaseException:
        await session.rollback()
        raise

    return JobCancelledResponse(id=job.id, status=job.status)


class JobSummary(BaseModel):
    id: uuid.UUID
    status: str
    progress: int
    target_host: str
    created_at: datetime


class JobListResponse(BaseModel):
    items: list[JobSummary]
    next_before_created_at: datetime | None
    next_before_id: uuid.UUID | None


class JobDetail(BaseModel):
    id: uuid.UUID
    status: str
    progress: int
    target_url: str
    target_host: str
    profile: str
    error_code: str | None
    planned_url_count: int
    processed_url_count: int
    unreached_url_count: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class JobEventItem(BaseModel):
    event_type: str
    from_status: str | None
    to_status: str | None
    actor: str
    fence: int
    occurred_at: datetime


class JobEventsResponse(BaseModel):
    items: list[JobEventItem]


@router.get("/jobs", response_model=JobListResponse)
async def list_scan_jobs(
    limit: int = Query(20, ge=1, le=100),
    before_created_at: datetime | None = None,
    before_id: uuid.UUID | None = None,
    session: AsyncSession = Depends(get_session),
) -> JobListResponse:
    if (before_created_at is None) != (before_id is None):
        await session.rollback()
        raise ApiError(_HTTP_UNPROCESSABLE, "invalid_cursor")

    conditions = []
    if before_created_at is not None and before_id is not None:
        conditions.append(
            tuple_(ScanJob.created_at, ScanJob.id)
            < tuple_(before_created_at, before_id)
        )

    rows = (
        await session.execute(
            select(
                ScanJob.id,
                ScanJob.status,
                ScanJob.progress,
                ScanJob.target_host,
                ScanJob.created_at,
            )
            .where(*conditions)
            .order_by(ScanJob.created_at.desc(), ScanJob.id.desc())
            .limit(limit)
        )
    ).all()

    items = [
        JobSummary(
            id=row[0],
            status=row[1],
            progress=row[2],
            target_host=row[3],
            created_at=row[4],
        )
        for row in rows
    ]
    await session.rollback()

    last = items[-1] if items else None
    return JobListResponse(
        items=items,
        next_before_created_at=last.created_at if last else None,
        next_before_id=last.id if last else None,
    )


@router.get("/jobs/{job_id}", response_model=JobDetail)
async def get_scan_job(
    job_id: uuid.UUID,
    session: AsyncSession = Depends(get_session),
) -> JobDetail:
    job = await session.get(ScanJob, job_id)
    if job is None:
        await session.rollback()
        raise ApiError(status.HTTP_404_NOT_FOUND, "job_not_found")

    detail = JobDetail(
        id=job.id,
        status=job.status,
        progress=job.progress,
        target_url=job.target_url,
        target_host=job.target_host,
        profile=job.scan_profile,
        error_code=job.error_code,
        planned_url_count=job.planned_url_count,
        processed_url_count=job.processed_url_count,
        unreached_url_count=job.unreached_url_count,
        created_at=job.created_at,
        started_at=job.started_at,
        finished_at=job.finished_at,
    )
    await session.rollback()
    return detail


@router.get("/jobs/{job_id}/events", response_model=JobEventsResponse)
async def list_scan_job_events(
    job_id: uuid.UUID,
    limit: int = Query(100, ge=1, le=500),
    session: AsyncSession = Depends(get_session),
) -> JobEventsResponse:
    if await session.get(ScanJob, job_id) is None:
        await session.rollback()
        raise ApiError(status.HTTP_404_NOT_FOUND, "job_not_found")

    rows = (
        await session.execute(
            select(
                ScanJobEvent.event_type,
                ScanJobEvent.from_status,
                ScanJobEvent.to_status,
                ScanJobEvent.actor,
                ScanJobEvent.fence,
                ScanJobEvent.occurred_at,
            )
            .where(ScanJobEvent.job_id == job_id)
            .order_by(ScanJobEvent.occurred_at.asc(), ScanJobEvent.id.asc())
            .limit(limit)
        )
    ).all()

    items = [
        JobEventItem(
            event_type=row[0],
            from_status=row[1],
            to_status=row[2],
            actor=row[3],
            fence=row[4],
            occurred_at=row[5],
        )
        for row in rows
    ]
    await session.rollback()
    return JobEventsResponse(items=items)
