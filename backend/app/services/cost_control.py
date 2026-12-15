"""ジョブ単位のコスト予約・精算・回収（ハード上限）。"""

from __future__ import annotations

import uuid
from enum import StrEnum

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.scan_job import ScanJob
from app.services.host_lock import acquire_job_lock


class ReserveStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    RESERVED = "reserved"
    INSUFFICIENT = "insufficient"


class SettleResult(StrEnum):
    SETTLED = "settled"
    ALREADY_SETTLED = "already_settled"
    RESERVATION_RECLAIMED = "reservation_reclaimed"
    NOT_FOUND = "not_found"
    RESERVATION_MISMATCH = "reservation_mismatch"
    STALE_FENCE = "stale_fence"
    AMOUNT_MISMATCH = "amount_mismatch"


async def reserve(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    fence: int,
    amount: int,
) -> tuple[ReserveStatus, uuid.UUID | None]:
    """ツール実行前に上限額を予約する。amount == 0 なら予約列に触れない。"""
    if amount < 0:
        raise ValueError("amount must be >= 0")
    if amount == 0:
        return ReserveStatus.NOT_REQUIRED, None

    await acquire_job_lock(session, job_id)
    rid = uuid.uuid4()
    result = await session.execute(
        update(ScanJob)
        .where(
            ScanJob.id == job_id,
            ScanJob.fence == fence,
            ScanJob.cost_reservation_state.in_(("none", "settled", "reclaimed")),
            ScanJob.cost_reserved == 0,
            ScanJob.cost_used + amount <= ScanJob.cost_budget,
        )
        .values(
            cost_reserved=amount,
            cost_reserved_fence=fence,
            cost_reservation_id=rid,
            cost_reservation_state="held",
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount == 1:
        return ReserveStatus.RESERVED, rid
    return ReserveStatus.INSUFFICIENT, None


async def _diagnose(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    fence: int,
    reservation_id: uuid.UUID,
    reserved_amount: int,
) -> SettleResult:
    """0 行更新の原因を state -> id -> fence -> amount の順で判定する。"""
    row = (
        await session.execute(
            select(
                ScanJob.cost_reservation_state,
                ScanJob.cost_reservation_id,
                ScanJob.cost_reserved_fence,
                ScanJob.cost_reserved,
            ).where(ScanJob.id == job_id)
        )
    ).first()
    if row is None:
        return SettleResult.NOT_FOUND

    state, current_id, current_fence, current_reserved = row
    if state == "none":
        return SettleResult.NOT_FOUND
    if state == "settled":
        if current_id == reservation_id:
            return SettleResult.ALREADY_SETTLED
        return SettleResult.RESERVATION_MISMATCH
    if state == "reclaimed":
        if current_id == reservation_id:
            return SettleResult.RESERVATION_RECLAIMED
        return SettleResult.RESERVATION_MISMATCH

    # state == "held"
    if current_id != reservation_id:
        return SettleResult.RESERVATION_MISMATCH
    if current_fence != fence:
        return SettleResult.STALE_FENCE
    if current_reserved != reserved_amount:
        return SettleResult.AMOUNT_MISMATCH
    return SettleResult.NOT_FOUND


async def settle(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    fence: int,
    reservation_id: uuid.UUID,
    reserved_amount: int,
    actual_amount: int,
    estimated: bool = False,
) -> SettleResult:
    """予約を実測値（または推定上限）で精算する。"""
    if reserved_amount <= 0:
        raise ValueError("reserved_amount must be > 0")
    if actual_amount < 0:
        raise ValueError("actual_amount must be >= 0")

    await acquire_job_lock(session, job_id)
    est_delta = actual_amount if estimated else 0
    result = await session.execute(
        update(ScanJob)
        .where(
            ScanJob.id == job_id,
            ScanJob.cost_reservation_state == "held",
            ScanJob.cost_reservation_id == reservation_id,
            ScanJob.cost_reserved_fence == fence,
            ScanJob.cost_reserved == reserved_amount,
        )
        .values(
            cost_used=ScanJob.cost_used + actual_amount,
            cost_used_estimated=ScanJob.cost_used_estimated + est_delta,
            cost_reserved=0,
            cost_reservation_state="settled",
        )
        .execution_options(synchronize_session=False)
    )
    if result.rowcount == 1:
        return SettleResult.SETTLED
    return await _diagnose(
        session,
        job_id=job_id,
        fence=fence,
        reservation_id=reservation_id,
        reserved_amount=reserved_amount,
    )


async def reclaim(session: AsyncSession, *, job_id: uuid.UUID) -> bool:
    """未精算の予約を上限値（推定扱い）で回収する。1 行更新で True。"""
    await acquire_job_lock(session, job_id)
    result = await session.execute(
        update(ScanJob)
        .where(
            ScanJob.id == job_id,
            ScanJob.cost_reservation_state == "held",
            ScanJob.cost_reserved > 0,
        )
        .values(
            cost_used=ScanJob.cost_used + ScanJob.cost_reserved,
            cost_used_estimated=ScanJob.cost_used_estimated + ScanJob.cost_reserved,
            cost_reserved=0,
            cost_reservation_state="reclaimed",
        )
        .execution_options(synchronize_session=False)
    )
    return result.rowcount == 1
