"""隔離の解除。

順序は advisory lock -> 存在確認 -> DELETE -> 監査イベント -> commit。
ロックは最初の DB 操作として取得する。イベント記録に失敗すれば解除も巻き戻る。
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy import delete, func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import ScanJob
from app.services.errors import HostNotQuarantinedError, InvalidReleaseInputError
from app.services.event_service import append_event
from app.services.host_lock import acquire_host_lock, acquire_job_lock
from app.services.scan_job_service import _resolve_commit
from app.services.target_normalizer import normalize_host

MAX_INPUT_LENGTH: Final[int] = 256
MAX_OPERATOR_ID_LENGTH: Final[int] = 64
_CONTROL: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_OPERATOR_ID: Final[re.Pattern[str]] = re.compile(
    rf"^[A-Za-z0-9._@-]{{1,{MAX_OPERATOR_ID_LENGTH}}}$"
)


def _validate_short(value: object, label: str) -> str:
    """`_short_string` と同じ基準（str・長さ・制御文字）で事前検証する。"""
    if not isinstance(value, str) or not value.strip():
        raise InvalidReleaseInputError(f"{label} is required")
    if len(value) > MAX_INPUT_LENGTH:
        raise InvalidReleaseInputError(f"{label} is too long")
    if _CONTROL.search(value):
        raise InvalidReleaseInputError(f"{label} contains control characters")
    return value


def _validate_operator_id(value: object) -> str:
    """操作者 ID を検証し、前後の空白を除いた記録用の値を返す。

    監査列の突合を壊さないよう、`worker_id` と同じ文字集合に限定する。
    """
    if not isinstance(value, str):
        raise InvalidReleaseInputError("operator_id is required")
    candidate = value.strip()
    if not candidate:
        raise InvalidReleaseInputError("operator_id is required")
    if not _OPERATOR_ID.match(candidate):
        raise InvalidReleaseInputError(f"operator_id is invalid: {value!r}")
    return candidate


@dataclass(frozen=True)
class QuarantineInfo:
    """解除前のプレビュー用スナップショット。"""

    target_host: str
    job_id: uuid.UUID
    reason: str
    quarantined_at: datetime
    expires_at: datetime | None
    status: str
    lease_owner: str | None
    lease_expires_at: datetime | None
    lease_active: bool


_LIST_SQL: Final[str] = (
    "SELECT target_host, reason, quarantined_at, expires_at "
    "FROM v_host_quarantine_public ORDER BY quarantined_at DESC LIMIT :limit"
)


async def inspect_host(session: AsyncSession, *, target_host: str) -> QuarantineInfo:
    """隔離行と対象ジョブの状態を読む。書き込みはしない。

    プレビューの一貫性のためロックは取得する。トランザクション終了で解放される。
    """
    host = normalize_host(target_host)
    await acquire_host_lock(session, host)

    row = (
        await session.execute(
            select(
                ScanHostQuarantine.target_host,
                ScanHostQuarantine.job_id,
                ScanHostQuarantine.reason,
                ScanHostQuarantine.quarantined_at,
                ScanHostQuarantine.expires_at,
                ScanJob.status,
                ScanJob.lease_owner,
                ScanJob.lease_expires_at,
                (ScanJob.lease_expires_at.is_not(None))
                & (func.now() < ScanJob.lease_expires_at),
            )
            .join(ScanJob, ScanJob.id == ScanHostQuarantine.job_id)
            .where(ScanHostQuarantine.target_host == host)
        )
    ).first()
    if row is None:
        raise HostNotQuarantinedError(host)

    return QuarantineInfo(
        target_host=row[0],
        job_id=row[1],
        reason=row[2],
        quarantined_at=row[3],
        expires_at=row[4],
        status=row[5],
        lease_owner=row[6],
        lease_expires_at=row[7],
        lease_active=bool(row[8]),
    )


async def list_quarantines(
    session: AsyncSession, *, limit: int = 50
) -> list[Any]:
    """隔離中のホスト一覧。`app_readonly` で公開ビューを参照する。"""
    rows = (await session.execute(text(_LIST_SQL), {"limit": limit})).all()
    return list(rows)


async def release_host(
    session: AsyncSession,
    *,
    target_host: str,
    release_reason: str,
    operator_id: str,
    commit: bool | None = None,
) -> uuid.UUID:
    """隔離を解除し、`host_quarantine_released` を記録する。解除した job_id を返す。"""
    host = normalize_host(target_host)
    reason = _validate_short(release_reason, "release_reason")
    operator = _validate_operator_id(operator_id)

    owns = _resolve_commit(session, commit)
    try:
        # まず隔離対象 job_id を特定し、job ロック -> host ロックの順で取得する（A14）。
        pre = (
            await session.execute(
                select(ScanHostQuarantine.job_id).where(
                    ScanHostQuarantine.target_host == host
                )
            )
        ).first()
        if pre is None:
            raise HostNotQuarantinedError(host)
        job_id = pre[0]

        await acquire_job_lock(session, job_id)
        await acquire_host_lock(session, host)

        row = (
            await session.execute(
                select(ScanHostQuarantine.job_id, ScanJob.fence)
                .join(ScanJob, ScanJob.id == ScanHostQuarantine.job_id)
                .where(
                    ScanHostQuarantine.target_host == host,
                    ScanHostQuarantine.job_id == job_id,
                )
            )
        ).first()
        if row is None:
            raise HostNotQuarantinedError(host)
        job_id, fence = row

        deleted = await session.execute(
            delete(ScanHostQuarantine)
            .where(
                ScanHostQuarantine.target_host == host,
                ScanHostQuarantine.job_id == job_id,
            )
            .execution_options(synchronize_session=False)
        )
        if deleted.rowcount != 1:
            raise HostNotQuarantinedError(host)

        await append_event(
            session,
            job_id=job_id,
            event_type="host_quarantine_released",
            from_status=None,
            to_status=None,
            actor="operator",
            fence=fence,
            request_id=None,
            metadata={
                "target_host": host,
                "release_reason": reason,
                "operator_id": operator,
                "released_at": datetime.now(UTC).isoformat(),
            },
        )
        await session.flush()
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return job_id
