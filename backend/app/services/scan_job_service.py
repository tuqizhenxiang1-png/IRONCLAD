"""ジョブ作成・状態遷移・進捗更新。

- 状態遷移と進捗更新は条件付き UPDATE のみ（fence・status・lease・progress を同一 WHERE）
- 更新とイベント追加は同一トランザクション
- queued -> validating は Claim 専用のため transition_job では扱わない

トランザクション境界:
  commit=None  セッションにトランザクションが無ければサービスが所有して commit する。
               既にあれば呼び出し側が所有し、サービスは commit しない。
  commit=True  サービス所有を宣言。既存トランザクションがあれば TransactionBoundaryError。
  commit=False 常に呼び出し側が所有する。
"""

from __future__ import annotations

import uuid
from typing import Any, Final

from sqlalchemy import BigInteger, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import (
    ScanErrorCode,
    ScanEventType,
    ScanJob,
    ScanJobActor,
    ScanJobEvent,
)
from app.services.errors import (
    FenceMismatchError,
    HostQuarantinedError,
    InvalidEventMetadataError,
    InvalidProfileError,
    InvalidTransitionError,
    JobNotFoundError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    ProgressRegressionError,
    TransactionBoundaryError,
)
from app.services.event_metadata import ALLOWED_STAGES, validate_metadata
from app.services.host_lock import acquire_host_lock
from app.services.scope_snapshot import ScopeSnapshot
from app.services.target_normalizer import normalize_target

VALID_PROFILES: Final[frozenset[str]] = frozenset({"light", "standard", "deep"})
TERMINAL_STATUSES: Final[frozenset[str]] = frozenset({"cancelled", "completed", "failed"})
ALLOWED_ACTORS: Final[frozenset[str]] = frozenset(m.value for m in ScanJobActor)
ALLOWED_EVENT_TYPES: Final[frozenset[str]] = frozenset(m.value for m in ScanEventType)
ALLOWED_ERROR_CODES: Final[frozenset[str]] = frozenset(m.value for m in ScanErrorCode)

CLAIM_TRANSITION: Final[tuple[str, str]] = ("queued", "validating")

TRANSITIONS: Final[dict[tuple[str, str], tuple[str, frozenset[str]]]] = {
    ("queued", "cancelled"): ("scan_cancelled", frozenset({"scan_cancelled"})),
    ("queued", "failed"): ("scan_failed", frozenset({"scan_failed"})),
    ("validating", "running"): ("validation_passed", frozenset({"validation_passed"})),
    ("validating", "failed"): ("validation_failed", frozenset({"validation_failed"})),
    ("validating", "cancelling"): (
        "stage_changed",
        frozenset({"stage_changed", "cancellation_requested"}),
    ),
    ("running", "cancelling"): (
        "stage_changed",
        frozenset({"stage_changed", "cancellation_requested"}),
    ),
    ("running", "completed"): ("scan_completed", frozenset({"scan_completed"})),
    ("running", "failed"): ("scan_failed", frozenset({"scan_failed"})),
    ("cancelling", "cancelled"): ("scan_cancelled", frozenset({"scan_cancelled"})),
    ("cancelling", "completed"): ("scan_completed", frozenset({"scan_completed"})),
    ("cancelling", "failed"): ("scan_failed", frozenset({"scan_failed"})),
}

LEASE_REQUIRED: Final[frozenset[tuple[str, str]]] = frozenset(
    key for key in TRANSITIONS if key[0] != "queued"
)

_DURATION_MS = func.greatest(
    0, func.coalesce(func.extract("epoch", func.now() - ScanJob.started_at), 0) * 1000
).cast(BigInteger)


def _resolve_commit(session: AsyncSession, commit: bool | None) -> bool:
    in_transaction = session.in_transaction()
    if commit is None:
        return not in_transaction
    if commit and in_transaction:
        raise TransactionBoundaryError(
            "commit=True requires a transaction owned by the service"
        )
    return commit


async def _diagnose(
    session: AsyncSession,
    job_id: uuid.UUID,
    expected_status: str,
    expected_fence: int,
    lease_owner: str | None,
    requires_lease: bool,
    progress: int | None,
) -> None:
    row = (
        await session.execute(
            select(
                ScanJob.status,
                ScanJob.fence,
                ScanJob.lease_owner,
                ScanJob.progress,
                func.now() < ScanJob.lease_expires_at,
            ).where(ScanJob.id == job_id)
        )
    ).first()

    if row is None:
        raise JobNotFoundError(str(job_id))
    status, fence, owner, current_progress, not_expired = row
    if status != expected_status:
        raise InvalidTransitionError(f"expected {expected_status}, current {status}")
    if fence != expected_fence:
        raise FenceMismatchError(f"expected {expected_fence}, actual {fence}")
    if requires_lease:
        if lease_owner is None or owner != lease_owner:
            raise LeaseOwnerMismatchError(f"lease owner: {owner}")
        if not not_expired:
            raise LeaseExpiredError("lease expired")
    if progress is not None and progress < current_progress:
        raise ProgressRegressionError(f"{progress} < {current_progress}")
    raise InvalidTransitionError(f"{expected_status} -> ?")

async def _fresh(session: AsyncSession, job_id: uuid.UUID) -> ScanJob:
    """DB の最新状態を返す。

    synchronize_session=False の UPDATE では Identity Map が古いままなので、
    refresh で必ず DB から読み直す。
    """
    job = await session.get(ScanJob, job_id)
    if job is None:
        raise JobNotFoundError(str(job_id))
    await session.refresh(job)
    return job


async def create_job(
    session: AsyncSession,
    *,
    target_url: str,
    scope: ScopeSnapshot,
    profile: str,
    owner_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    request_id: str | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """queued 状態のジョブを作成し、job_created イベントを記録する。"""
    if profile not in VALID_PROFILES:
        raise InvalidProfileError(profile)

    target = normalize_target(target_url)
    scope.ensure_allowed(target.target_host, target.effective_port, target.path)

    owns = _resolve_commit(session, commit)
    try:
        await acquire_host_lock(session, target.target_host)

        quarantined = (
            await session.execute(
                select(ScanHostQuarantine.target_host).where(
                    ScanHostQuarantine.target_host == target.target_host
                )
            )
        ).first()
        if quarantined is not None:
            raise HostQuarantinedError(target.target_host)

        job = ScanJob(
            owner_id=owner_id,
            organization_id=organization_id,
            target_url=target.normalized_url,
            target_host=target.target_host,
            target_port=target.target_port,
            scan_profile=profile,
            scanner_type="builtin",
            status="queued",
            progress=0,
            request_id=request_id,
            scope=scope.to_json_dict(),
            scope_version=1,
            fence=0,
            row_version=0,
        )
        session.add(job)
        await session.flush()

        session.add(
            ScanJobEvent(
                job_id=job.id,
                event_type="job_created",
                from_status=None,
                to_status="queued",
                actor="system",
                fence=0,
                request_id=request_id,
                event_metadata=validate_metadata(
                    "job_created",
                    {
                        "target_host": target.target_host,
                        "profile": profile,
                        "scheme": target.scheme,
                    },
                ),
            )
        )
        await session.flush()

        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    await session.refresh(job)
    return job


async def transition_job(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    expected_status: str,
    new_status: str,
    actor: str,
    expected_fence: int,
    event_type: str | None = None,
    lease_owner: str | None = None,
    progress: int | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    request_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """状態を遷移させ、対応イベントを同一トランザクションで記録する。"""
    key = (expected_status, new_status)
    if key not in TRANSITIONS:
        if key == CLAIM_TRANSITION:
            raise InvalidTransitionError("queued -> validating is reserved for the claim routine")
        raise InvalidTransitionError(f"{expected_status} -> {new_status}")

    if actor not in ALLOWED_ACTORS:
        raise InvalidTransitionError(f"unknown actor: {actor}")
    if event_type is not None and event_type not in ALLOWED_EVENT_TYPES:
        raise InvalidEventMetadataError(f"unknown event_type: {event_type}")

    default_event, allowed_events = TRANSITIONS[key]
    resolved_event = event_type or default_event
    if resolved_event not in allowed_events:
        raise InvalidTransitionError(
            f"event {resolved_event} not allowed for {expected_status} -> {new_status}"
        )

    if progress is not None:
        if new_status == "completed":
            if progress != 100:
                raise InvalidTransitionError("completed requires progress=100")
        elif not 0 <= progress <= 99:
            raise ProgressRegressionError(f"progress must be 0..99: {progress}")

    if error_code is not None and error_code not in ALLOWED_ERROR_CODES:
        raise InvalidTransitionError(f"unknown error_code: {error_code}")
    if new_status == "failed" and not error_code:
        raise InvalidTransitionError("error_code is required when failing")

    event_metadata = validate_metadata(resolved_event, metadata)
    requires_lease = key in LEASE_REQUIRED

    values: dict[str, Any] = {"status": new_status, "row_version": ScanJob.row_version + 1}
    if request_id is not None:
        values["request_id"] = request_id
    if error_code is not None:
        values["error_code"] = error_code
    if error_message is not None:
        values["error_message"] = error_message
    if progress is not None:
        values["progress"] = progress

    if new_status in TERMINAL_STATUSES:
        values["fence"] = ScanJob.fence + 1
        values["finished_at"] = func.now()
        values["duration_ms"] = _DURATION_MS
        values["lease_owner"] = None
        values["lease_expires_at"] = None
        if new_status == "completed":
            values["progress"] = 100

    conditions = [
        ScanJob.id == job_id,
        ScanJob.status == expected_status,
        ScanJob.fence == expected_fence,
    ]
    if requires_lease:
        conditions.append(ScanJob.lease_owner == lease_owner)
        conditions.append(ScanJob.lease_expires_at > func.now())
    if progress is not None:
        conditions.append(ScanJob.progress <= progress)

    owns = _resolve_commit(session, commit)
    try:
        result = await session.execute(
            update(ScanJob)
            .where(*conditions)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 0:
            await _diagnose(
                session,
                job_id,
                expected_status,
                expected_fence,
                lease_owner,
                requires_lease,
                progress,
            )

        session.add(
            ScanJobEvent(
                job_id=job_id,
                event_type=resolved_event,
                from_status=expected_status,
                to_status=new_status,
                actor=actor,
                fence=expected_fence,
                request_id=request_id,
                event_metadata=event_metadata,
            )
        )
        await session.flush()
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return await _fresh(session, job_id)

async def update_progress(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    expected_fence: int,
    lease_owner: str,
    progress: int,
    stage: str | None = None,
    request_id: str | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """実行中の進捗を更新し、progress_updated イベントを同一トランザクションで記録する。

    100 は completed への遷移でのみ設定する（ここでは 0〜99）。
    """
    if not 0 <= progress <= 99:
        raise ProgressRegressionError(f"progress must be 0..99: {progress}")
    if stage is not None and stage not in ALLOWED_STAGES:
        raise InvalidTransitionError(f"unknown stage: {stage}")

    metadata: dict[str, Any] = {"progress": progress}
    if stage is not None:
        metadata["stage"] = stage
    event_metadata = validate_metadata("progress_updated", metadata)

    values: dict[str, Any] = {
        "progress": progress,
        "row_version": ScanJob.row_version + 1,
    }
    if stage is not None:
        values["current_stage"] = stage

    conditions = [
        ScanJob.id == job_id,
        ScanJob.status == "running",
        ScanJob.fence == expected_fence,
        ScanJob.lease_owner == lease_owner,
        ScanJob.lease_expires_at > func.now(),
        ScanJob.progress <= progress,
    ]

    owns = _resolve_commit(session, commit)

    # 後退判定を直列化する。ロック解放後に WHERE が最新行で再評価される。
    await session.execute(
        select(ScanJob.id).where(ScanJob.id == job_id).with_for_update()
    )

    try:
        result = await session.execute(
            update(ScanJob)
            .where(*conditions)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 0:
            await _diagnose(
                session, job_id, "running", expected_fence, lease_owner, True, progress
            )

        session.add(
            ScanJobEvent(
                job_id=job_id,
                event_type="progress_updated",
                from_status=None,
                to_status=None,
                actor="worker",
                fence=expected_fence,
                request_id=request_id,
                event_metadata=event_metadata,
            )
        )
        await session.flush()
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return await _fresh(session, job_id)
