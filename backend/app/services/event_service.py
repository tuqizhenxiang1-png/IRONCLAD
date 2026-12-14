"""監査イベントの追記とハッシュ鎖。"""

from __future__ import annotations

import hashlib
import json
import unicodedata
import uuid
from datetime import UTC, datetime
from typing import Any, Final

from sqlalchemy import event, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session

from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.event_metadata import validate_metadata
from app.services.host_lock import acquire_job_lock

GENESIS_HASH: Final[str] = "0" * 64
CHAIN_VERSION: Final[int] = 1
_TS_FMT: Final[str] = "%Y-%m-%dT%H:%M:%S.%f+00:00"
_CACHE_KEY: Final[str] = "ironclad_event_chain"


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _nfc_tree(value: Any) -> Any:
    if isinstance(value, str):
        return _nfc(value)
    if isinstance(value, dict):
        return {_nfc(str(k)): _nfc_tree(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_nfc_tree(v) for v in value]
    return value


def _dump(value: Any, *, sort_keys: bool) -> str:
    return json.dumps(
        _nfc_tree(value),
        sort_keys=sort_keys,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _uuid_str(value: Any) -> str:
    return str(uuid.UUID(str(value)))


def _int(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("integer field required")
    return int(value)


def _ts(value: datetime) -> str:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("occurred_at must be timezone-aware")
    return value.astimezone(UTC).strftime(_TS_FMT)


def compute_hash(
    *,
    job_id: Any,
    event_seq: int,
    event_type: str,
    actor: str,
    from_status: str | None,
    to_status: str | None,
    fence: int,
    request_id: str | None,
    metadata: dict[str, Any],
    occurred_at: datetime,
    prev_hash: str,
) -> str:
    payload = [
        CHAIN_VERSION,
        _uuid_str(job_id),
        _int(event_seq),
        _nfc(event_type),
        _nfc(actor),
        None if from_status is None else _nfc(from_status),
        None if to_status is None else _nfc(to_status),
        _int(fence),
        None if request_id is None else _nfc(request_id),
        _dump(metadata, sort_keys=True),
        _ts(occurred_at),
        prev_hash,
    ]
    return hashlib.sha256(_dump(payload, sort_keys=False).encode("utf-8")).hexdigest()


def _cache(session: AsyncSession) -> dict[str, dict[str, Any]]:
    return session.info.setdefault(_CACHE_KEY, {})


@event.listens_for(Session, "after_commit")
@event.listens_for(Session, "after_rollback")
def _clear_on_end(session: Session) -> None:
    session.info.pop(_CACHE_KEY, None)


@event.listens_for(Session, "after_soft_rollback")
def _clear_on_soft_rollback(session: Session, previous_transaction: Any) -> None:
    session.info.pop(_CACHE_KEY, None)


async def append_event(
    session: AsyncSession,
    *,
    job_id: Any,
    event_type: str,
    actor: str,
    fence: int,
    from_status: str | None = None,
    to_status: str | None = None,
    request_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ScanJobEvent:
    key = str(job_id)
    cache = _cache(session)
    entry = cache.get(key)
    if entry is None:
        await acquire_job_lock(session, job_id)
        row = (
            await session.execute(
                select(ScanJob.chain_length, ScanJob.chain_head_hash).where(
                    ScanJob.id == job_id
                )
            )
        ).first()
        if row is None:
            raise LookupError(f"job not found: {job_id}")
        entry = {"next": row[0] + 1, "prev": row[1] or GENESIS_HASH}
        cache[key] = entry

    seq = entry["next"]
    prev = entry["prev"]
    occurred_at = datetime.now(UTC)
    body = validate_metadata(event_type, metadata)
    digest = compute_hash(
        job_id=job_id,
        event_seq=seq,
        event_type=event_type,
        actor=actor,
        from_status=from_status,
        to_status=to_status,
        fence=fence,
        request_id=request_id,
        metadata=body,
        occurred_at=occurred_at,
        prev_hash=prev,
    )
    record = ScanJobEvent(
        job_id=job_id,
        event_type=event_type,
        from_status=from_status,
        to_status=to_status,
        actor=actor,
        fence=fence,
        request_id=request_id,
        event_metadata=body,
        occurred_at=occurred_at,
        event_seq=seq,
        prev_hash=prev,
        hash=digest,
    )
    session.add(record)
    await session.execute(
        update(ScanJob)
        .where(ScanJob.id == job_id)
        .values(chain_length=seq, chain_head_hash=digest)
        .execution_options(synchronize_session=False)
    )
    entry["next"] = seq + 1
    entry["prev"] = digest
    return record
