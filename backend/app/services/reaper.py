"""リース失効ジョブの回収（Reaper）。

- 失効したジョブを 1 件ずつ検出し、failed に確定させ、ホストを隔離する
- 1 回の呼び出しで 1 ジョブ・1 トランザクション
- ロック順序は Job 行ロック -> Host Advisory Lock（Claim と同順でデッドロック防止）
"""

from __future__ import annotations

import logging
import uuid
from typing import Final

from sqlalchemy import exists, func, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_host_quarantine import QuarantineReason, ScanHostQuarantine
from app.models.scan_job import ScanJob
from app.services import cost_control, stop_control
from app.services.errors import ScanJobServiceError
from app.services.event_service import append_event
from app.services.host_lock import acquire_host_lock
from app.services.scan_job_service import _DURATION_MS, _resolve_commit, transition_job
from app.services.target_normalizer import normalize_host

logger = logging.getLogger(__name__)

EXPIRABLE_STATUSES: Final[frozenset[str]] = frozenset(
    {"validating", "running", "cancelling"}
)
REAPER_BATCH_LIMIT: Final[int] = 20
STALE_QUEUED_SECONDS: Final[int] = 600

EXPIRY_REASON_BY_STATUS: Final[dict[str, str]] = {
    "validating": QuarantineReason.LEASE_EXPIRED.value,
    "running": QuarantineReason.LEASE_EXPIRED.value,
    "cancelling": QuarantineReason.CANCEL_UNCONFIRMED.value,
}


async def reap_expired_job(
    session: AsyncSession,
    *,
    target_host: str | None = None,
    commit: bool | None = None,
) -> uuid.UUID | None:
    """リースが失効したジョブを 1 件回収し、failed 確定とホスト隔離を行う。

    順序は 候補 SELECT (FOR UPDATE SKIP LOCKED) -> Host Advisory Lock ->
    Reaper 専用 UPDATE -> 隔離 INSERT (ON CONFLICT DO NOTHING) -> イベント追記。

    対象が無い、または UPDATE が 0 件なら None を返す。
    `acquire_host_lock` のタイムアウト（HostLockTimeoutError）は再試行対象として
    そのまま再送出する（owns=True の場合は rollback 済み）。
    """
    owns = _resolve_commit(session, commit)
    try:
        conditions = [
            ScanJob.status.in_(EXPIRABLE_STATUSES),
            ScanJob.lease_owner.is_not(None),
            ScanJob.lease_expires_at.is_not(None),
            ScanJob.lease_expires_at < func.now(),
        ]
        if target_host is not None:
            conditions.append(ScanJob.target_host == normalize_host(target_host))

        candidate = (
            await session.execute(
                select(
                    ScanJob.id,
                    ScanJob.status,
                    ScanJob.fence,
                    ScanJob.lease_owner,
                    ScanJob.target_host,
                )
                .where(*conditions)
                .order_by(ScanJob.lease_expires_at.asc(), ScanJob.id.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )
        ).first()
        if candidate is None:
            if owns:
                await session.commit()
            return None

        job_id, old_status, old_fence, old_owner, job_host = candidate

        await acquire_host_lock(session, job_host)
        await cost_control.reclaim(session, job_id=job_id)

        reason = EXPIRY_REASON_BY_STATUS[old_status]

        updated = (
            await session.execute(
                update(ScanJob)
                .where(
                    ScanJob.id == job_id,
                    ScanJob.status == old_status,
                    ScanJob.fence == old_fence,
                    ScanJob.lease_owner == old_owner,
                    ScanJob.lease_expires_at < func.now(),
                )
                .values(
                    status="failed",
                    error_code=reason,
                    error_message=None,
                    fence=ScanJob.fence + 1,
                    row_version=ScanJob.row_version + 1,
                    lease_owner=None,
                    lease_expires_at=None,
                    finished_at=func.now(),
                    duration_ms=_DURATION_MS,
                    current_stage=None,
                )
                .returning(ScanJob.fence)
                .execution_options(synchronize_session=False)
            )
        ).first()
        if updated is None:
            if owns:
                await session.rollback()
            return None

        inserted = (
            await session.execute(
                pg_insert(ScanHostQuarantine)
                .values(target_host=job_host, job_id=job_id, reason=reason)
                .on_conflict_do_nothing(index_elements=["target_host"])
                .returning(ScanHostQuarantine.target_host)
            )
        ).first() is not None

        await append_event(
            session,
            job_id=job_id,
            event_type="lease_expired",
            from_status=old_status,
            to_status="failed",
            actor="system",
            fence=old_fence,
            request_id=None,
            metadata={"lease_owner": old_owner},
        )
        await append_event(
            session,
            job_id=job_id,
            event_type="scan_failed",
            from_status=old_status,
            to_status="failed",
            actor="system",
            fence=old_fence,
            request_id=None,
            metadata={"error_code": reason},
        )
        if inserted:
            await append_event(
                session,
                job_id=job_id,
                event_type="host_quarantined",
                from_status=old_status,
                to_status=old_status,
                actor="system",
                fence=old_fence,
                request_id=None,
                metadata={"target_host": job_host, "reason": reason},
            )
        await session.flush()
        if owns:
            await session.commit()
        return job_id
    except BaseException:
        if owns:
            await session.rollback()
        raise


async def fail_stale_queued(
    session: AsyncSession,
    *,
    older_than_seconds: int = STALE_QUEUED_SECONDS,
    limit: int = REAPER_BATCH_LIMIT,
) -> int:
    """リース未取得のまま放置された queued を failed にする。

    隔離中ホストは対象外（解除待ちが正常なため）。1 件ごとに独立トランザクションで
    行ロック -> Host Advisory Lock -> 隔離再確認 -> 遷移の順に処理する。
    """
    failed = 0
    skipped_ids: set[uuid.UUID] = set()
    for _ in range(limit):
        job_id: uuid.UUID | None = None
        try:
            snapshot = await stop_control.read_control(session)
            if stop_control.is_blocked(snapshot):
                await session.rollback()
                logger.info("reaper.stop_blocked processed=%d", failed)
                break

            conditions = [
                ScanJob.status == "queued",
                ScanJob.lease_owner.is_(None),
                func.coalesce(ScanJob.requeued_at, ScanJob.created_at)
                < func.now() - text("make_interval(secs => :s)"),
                ~exists().where(
                    ScanHostQuarantine.target_host == ScanJob.target_host
                ),
            ]
            if skipped_ids:
                conditions.append(ScanJob.id.not_in(skipped_ids))

            candidate = (
                await session.execute(
                    select(ScanJob.id, ScanJob.target_host, ScanJob.fence)
                    .where(*conditions)
                    .order_by(ScanJob.created_at.asc(), ScanJob.id.asc())
                    .limit(1)
                    .with_for_update(skip_locked=True)
                    .params(s=older_than_seconds)
                )
            ).first()
            if candidate is None:
                await session.rollback()
                break

            job_id, job_host, fence = candidate
            await acquire_host_lock(session, job_host)

            quarantined = (
                await session.execute(
                    select(ScanHostQuarantine.target_host).where(
                        ScanHostQuarantine.target_host == job_host
                    )
                )
            ).first()
            if quarantined is not None:
                await session.rollback()
                skipped_ids.add(job_id)
                continue

            await transition_job(
                session,
                job_id=job_id,
                expected_status="queued",
                new_status="failed",
                actor="system",
                event_type="scan_failed",
                expected_fence=fence,
                error_code="STALE_QUEUED",
                metadata={"error_code": "STALE_QUEUED"},
                planned_url_count=1,
                processed_url_count=1,
                unreached_url_count=1,
                commit=False,
            )
            await session.commit()
            failed += 1
        except DBAPIError as exc:
            await session.rollback()
            logger.warning(
                "reaper.db_error processed=%d error=%s", failed, type(exc).__name__
            )
            break
        except ScanJobServiceError:
            await session.rollback()
            if job_id is not None:
                skipped_ids.add(job_id)
            continue
        except BaseException:
            await session.rollback()
            raise
    return failed
