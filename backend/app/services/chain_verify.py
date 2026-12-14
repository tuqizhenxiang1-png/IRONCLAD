"""鎖の検証（読み取り専用）。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.event_service import GENESIS_HASH, compute_hash

Kind = Literal["count", "genesis", "link", "hash", "head"]


@dataclass(frozen=True)
class ChainMismatch:
    kind: Kind
    event_seq: int | None


@dataclass(frozen=True)
class ChainReport:
    ok: bool
    expected_length: int
    actual_length: int
    mismatches: tuple[ChainMismatch, ...]


async def verify_chain(session: AsyncSession, job_id: Any) -> ChainReport:
    head = (
        await session.execute(
            select(ScanJob.chain_length, ScanJob.chain_head_hash).where(
                ScanJob.id == job_id
            )
        )
    ).first()
    expected_len, expected_head = (head[0], head[1]) if head else (0, None)

    rows = (
        await session.execute(
            select(ScanJobEvent)
            .where(ScanJobEvent.job_id == job_id, ScanJobEvent.event_seq.is_not(None))
            .order_by(ScanJobEvent.event_seq.asc())
        )
    ).scalars().all()

    found: list[ChainMismatch] = []
    if len(rows) != expected_len:
        found.append(ChainMismatch("count", None))

    prev = GENESIS_HASH
    for row in rows:
        if row.prev_hash != prev:
            found.append(
                ChainMismatch("genesis" if row.event_seq == 1 else "link", row.event_seq)
            )
        recomputed = compute_hash(
            job_id=row.job_id,
            event_seq=row.event_seq,
            event_type=row.event_type,
            actor=row.actor,
            from_status=row.from_status,
            to_status=row.to_status,
            fence=row.fence,
            request_id=row.request_id,
            metadata=row.event_metadata,
            occurred_at=row.occurred_at,
            prev_hash=row.prev_hash,
        )
        if recomputed != row.hash:
            found.append(ChainMismatch("hash", row.event_seq))
        prev = row.hash

    if rows and expected_head is not None and rows[-1].hash != expected_head:
        found.append(ChainMismatch("head", rows[-1].event_seq))

    return ChainReport(
        ok=not found,
        expected_length=expected_len,
        actual_length=len(rows),
        mismatches=tuple(found),
    )
