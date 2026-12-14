"""Reaper (`reap_expired_job`) の単体・統合テスト。"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import pytest
from sqlalchemy import select, text

from app.models.scan_host_quarantine import QuarantineReason, ScanHostQuarantine
from app.models.scan_job import ScanErrorCode, ScanJob, ScanJobEvent
from app.services import event_service, reaper, scan_job_service
from app.services.errors import (
    HostLockTimeoutError,
    InvalidEventMetadataError,
    TransactionBoundaryError,
)
from app.services.host_lock import acquire_host_lock as real_acquire_host_lock
from app.services.reaper import (
    EXPIRABLE_STATUSES,
    EXPIRY_REASON_BY_STATUS,
    REAPER_BATCH_LIMIT,
    reap_expired_job,
)
from app.services.scan_job_service import claim_next_job
from tests.conftest import (
    create_expired_job,
    create_queued_job,
    drain_expired_jobs,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)

WORKER = "reaper-test-worker"


def test_reaper_constants_and_reason_enums() -> None:
    """reason は QuarantineReason と ScanErrorCode の両方に存在する値のみ。"""
    assert REAPER_BATCH_LIMIT == 20
    assert set(EXPIRY_REASON_BY_STATUS.keys()) == set(EXPIRABLE_STATUSES)
    quarantine_reasons = {m.value for m in QuarantineReason}
    error_codes = {m.value for m in ScanErrorCode}
    for reason in EXPIRY_REASON_BY_STATUS.values():
        assert reason in quarantine_reasons
        assert reason in error_codes


@pytest.mark.integration
def test_reap_running_expired_job() -> None:
    """1. running 失効 -> failed / LEASE_EXPIRED / fence 1->2 / row_version +1 / lease NULL。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                initial_row_version = job.row_version
                await setup.commit()

            async with pg_session() as session:
                reaped = await reap_expired_job(session, target_host=host)
                assert reaped == job_id

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "LEASE_EXPIRED"
                assert row.error_message is None
                assert row.fence == 2
                assert row.row_version == initial_row_version + 1
                assert row.lease_owner is None
                assert row.lease_expires_at is None
                assert row.finished_at is not None
                assert row.duration_ms is not None and row.duration_ms >= 0
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_validating_expired_job() -> None:
    """2. validating 失効 -> failed / LEASE_EXPIRED。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="validating", host=host)
                job_id = job.id
                initial_row_version = job.row_version
                await setup.commit()

            async with pg_session() as session:
                reaped = await reap_expired_job(session, target_host=host)
                assert reaped == job_id

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "LEASE_EXPIRED"
                assert row.error_message is None
                assert row.fence == 2
                assert row.row_version == initial_row_version + 1
                assert row.lease_owner is None
                assert row.lease_expires_at is None
                assert row.finished_at is not None
                assert row.duration_ms is not None and row.duration_ms >= 0
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_cancelling_expired_job() -> None:
    """3. cancelling 失効 -> error_code と reason が CANCEL_UNCONFIRMED。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="cancelling", host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                reaped = await reap_expired_job(session, target_host=host)
                assert reaped == job_id

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "failed"
                assert row.error_code == "CANCEL_UNCONFIRMED"
                assert row.error_message is None

                q = await check.get(ScanHostQuarantine, host)
                assert q is not None
                assert q.reason == "CANCEL_UNCONFIRMED"
                assert q.job_id == job_id
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_clears_current_stage() -> None:
    """4. current_stage が NULL 化される。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                await setup.execute(
                    text("UPDATE scan_jobs SET current_stage = 'fetch' WHERE id = :id"),
                    {"id": job_id},
                )
                await setup.commit()

            async with pg_session() as session:
                assert await reap_expired_job(session, target_host=host) == job_id

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.current_stage is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_skips_non_expired_running_job() -> None:
    """5. 失効していない running は対象外で None。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_queued_job(setup, host=host)
                job_id = job.id
                await setup.execute(
                    text(
                        "UPDATE scan_jobs "
                        "SET status = 'running', "
                        "    lease_owner = 'alive-worker', "
                        "    lease_expires_at = now() + interval '5 minutes', "
                        "    fence = 1, "
                        "    started_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": job_id},
                )
                await setup.commit()

            async with pg_session() as session:
                assert await reap_expired_job(session, target_host=host) is None

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "running"
                assert row.fence == 1
                assert row.lease_owner == "alive-worker"
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_skips_queued_job() -> None:
    """6. queued（リースなし）は対象外。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_queued_job(setup, host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                assert await reap_expired_job(session, target_host=host) is None

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "queued"
                assert row.fence == 0
                assert row.lease_owner is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_returns_none_when_no_expired_jobs() -> None:
    """7. 失効ジョブが無ければ None。"""

    async def scenario() -> None:
        async with pg_session() as session:
            await drain_expired_jobs(session)
            assert await reap_expired_job(session, target_host=new_host()) is None

    run_pg(scenario)



@pytest.mark.integration
def test_reap_records_events_in_order_with_old_fence() -> None:
    """8. lease_expired / scan_failed / host_quarantined が各1件、順序どおり、fence が旧値。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                assert await reap_expired_job(session, target_host=host) == job_id

            async with pg_session() as check:
                events = (
                    await check.execute(
                        select(ScanJobEvent)
                        .where(
                            ScanJobEvent.job_id == job_id,
                            ScanJobEvent.event_type != "job_created",
                        )
                        .order_by(ScanJobEvent.occurred_at.asc(), text("ctid ASC"))
                    )
                ).scalars().all()
                assert [e.event_type for e in events] == [
                    "lease_expired",
                    "scan_failed",
                    "host_quarantined",
                ]
                for e in events:
                    assert e.actor == "system"
                    assert e.fence == 1
                    assert e.request_id is None

                assert events[0].from_status == "running"
                assert events[0].to_status == "failed"
                assert events[0].event_metadata == {"lease_owner": "dead-worker"}

                assert events[1].from_status == "running"
                assert events[1].to_status == "failed"
                assert events[1].event_metadata == {"error_code": "LEASE_EXPIRED"}

                assert events[2].from_status == "running"
                assert events[2].to_status == "running"
                assert events[2].event_metadata == {
                    "target_host": host,
                    "reason": "LEASE_EXPIRED",
                }
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_creates_quarantine_row() -> None:
    """9. 隔離行の reason と expires_at IS NULL、job_id が対象ジョブ。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                assert await reap_expired_job(session, target_host=host) == job_id

            async with pg_session() as check:
                q = await check.get(ScanHostQuarantine, host)
                assert q is not None
                assert q.target_host == host
                assert q.job_id == job_id
                assert q.reason == "LEASE_EXPIRED"
                assert q.expires_at is None
                assert q.quarantined_at is not None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_existing_quarantine_skips_host_quarantined_event() -> None:
    """10. 既に隔離済みホスト -> 隔離行増えず host_quarantined 出ない。lease_expired/scan_failed は出る。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                first_job = await create_queued_job(setup, host=host)
                first_job_id = first_job.id
                expired_job = await create_expired_job(
                    setup, status="running", host=host
                )
                expired_job_id = expired_job.id
                setup.add(
                    ScanHostQuarantine(
                        target_host=host,
                        job_id=first_job_id,
                        reason="CANCEL_UNCONFIRMED",
                    )
                )
                await setup.commit()

            async with pg_session() as session:
                assert await reap_expired_job(session, target_host=host) == expired_job_id

            async with pg_session() as check:
                rows = (
                    await check.execute(
                        select(ScanHostQuarantine).where(
                            ScanHostQuarantine.target_host == host
                        )
                    )
                ).scalars().all()
                assert len(rows) == 1
                assert rows[0].job_id == first_job_id
                assert rows[0].reason == "CANCEL_UNCONFIRMED"

                event_types = (
                    await check.execute(
                        select(ScanJobEvent.event_type)
                        .where(ScanJobEvent.job_id == expired_job_id)
                        .order_by(ScanJobEvent.occurred_at.asc(), text("ctid ASC"))
                    )
                ).scalars().all()
                assert event_types == ["job_created", "lease_expired", "scan_failed"]
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_metadata_validation_failure_rolls_back_all(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """11. イベント metadata 検証失敗 -> 状態・イベント・隔離行すべて巻き戻る。"""

    def boom(event_type: str, metadata: Any) -> Any:
        raise InvalidEventMetadataError("forced metadata failure")

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                await setup.commit()

            monkeypatch.setattr(event_service, "validate_metadata", boom)
            async with pg_session() as session:
                with pytest.raises(InvalidEventMetadataError):
                    await reap_expired_job(session, target_host=host)

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "running"
                assert row.fence == 1
                assert row.lease_owner == "dead-worker"
                assert row.error_code is None

                types = (
                    await check.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == job_id
                        )
                    )
                ).scalars().all()
                assert types == ["job_created"]

                assert await check.get(ScanHostQuarantine, host) is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_concurrent_two_sessions_only_one_succeeds() -> None:
    """12. 独立セッション2本で同時実行 -> 片方だけ成功、fence +1 は 1 回、イベント二重化なし。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                await setup.commit()

            async def worker() -> uuid.UUID | None:
                async with pg_session() as session:
                    return await reap_expired_job(session, target_host=host)

            r1, r2 = await asyncio.gather(worker(), worker())
            assert sorted([r1, r2], key=lambda x: "" if x is None else str(x)) == [
                None,
                job_id,
            ]

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "failed"
                assert row.fence == 2

                event_types = (
                    await check.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == job_id
                        )
                    )
                ).scalars().all()
                assert sorted(event_types) == sorted(
                    ["job_created", "lease_expired", "scan_failed", "host_quarantined"]
                )
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_concurrent_with_claim_blocks_claim_via_quarantine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """13. Claim と同時実行（sleep 不使用）-> Reaper 隔離 commit 後、Claim は None を返す。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                expired = await create_expired_job(setup, status="running", host=host)
                expired_id = expired.id
                queued = await create_queued_job(setup, host=host)
                queued_id = queued.id
                await setup.commit()

            calls = 0
            locked = asyncio.Event()
            second_entered = asyncio.Event()
            release = asyncio.Event()

            async def gated_lock(
                session: Any, target_host: str, **kwargs: Any
            ) -> None:
                nonlocal calls
                calls += 1
                if calls == 1:
                    await real_acquire_host_lock(session, target_host, **kwargs)
                    locked.set()
                    await release.wait()
                else:
                    second_entered.set()
                    await real_acquire_host_lock(session, target_host, **kwargs)

            monkeypatch.setattr(reaper, "acquire_host_lock", gated_lock)
            monkeypatch.setattr(scan_job_service, "acquire_host_lock", gated_lock)

            async def run_reaper() -> uuid.UUID | None:
                async with pg_session() as session:
                    return await reap_expired_job(session, target_host=host)

            async def run_claim() -> ScanJob | None:
                async with pg_session() as session:
                    return await claim_next_job(
                        session, worker_id=WORKER, target_host=host
                    )

            reaper_task = asyncio.create_task(run_reaper())
            await asyncio.wait_for(locked.wait(), timeout=10.0)

            claim_task = asyncio.create_task(run_claim())
            await asyncio.wait_for(second_entered.wait(), timeout=10.0)
            release.set()

            reaped_id, claimed = await asyncio.gather(reaper_task, claim_task)
            assert reaped_id == expired_id
            assert claimed is None

            async with pg_session() as check:
                q_row = await check.get(ScanJob, queued_id)
                assert q_row is not None
                assert q_row.status == "queued"
                assert q_row.lease_owner is None
                assert await check.get(ScanHostQuarantine, host) is not None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_host_lock_timeout_leaves_job_untouched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """14. acquire_host_lock が HostLockTimeoutError -> 状態・イベント・隔離すべて不変、例外伝播。"""

    async def boom(session: Any, target_host: str, **kwargs: Any) -> None:
        raise HostLockTimeoutError(target_host)

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, status="running", host=host)
                job_id = job.id
                await setup.commit()

            monkeypatch.setattr(reaper, "acquire_host_lock", boom)
            async with pg_session() as session:
                with pytest.raises(HostLockTimeoutError):
                    await reap_expired_job(session, target_host=host)

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "running"
                assert row.fence == 1
                assert row.lease_owner == "dead-worker"

                types = (
                    await check.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == job_id
                        )
                    )
                ).scalars().all()
                assert types == ["job_created"]
                assert await check.get(ScanHostQuarantine, host) is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_fence_mismatch_returns_none_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """15. fence 不一致 -> None、新規イベントなし。"""
    job_id_holder: list[uuid.UUID] = []

    async def bump_fence(session: Any, target_host: str, **kwargs: Any) -> None:
        result = await session.execute(
            text("UPDATE scan_jobs SET fence = fence + 1 WHERE id = :id"),
            {"id": job_id_holder[0]},
        )
        assert result.rowcount == 1

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                job_id_holder.append(job_id)
                monkeypatch.setattr(reaper, "acquire_host_lock", bump_fence)
                assert await reap_expired_job(session, target_host=host) is None

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                await check.refresh(row)
                assert row.status == "running"
                assert row.fence == 1
                assert row.lease_owner == "dead-worker"

                types = (
                    await check.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == job_id
                        )
                    )
                ).scalars().all()
                assert types == ["job_created"]
                assert await check.get(ScanHostQuarantine, host) is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_lease_owner_mismatch_returns_none_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """16. lease_owner 不一致 -> None、新規イベントなし。"""
    job_id_holder: list[uuid.UUID] = []

    async def swap_owner(session: Any, target_host: str, **kwargs: Any) -> None:
        result = await session.execute(
            text("UPDATE scan_jobs SET lease_owner = 'other-worker' WHERE id = :id"),
            {"id": job_id_holder[0]},
        )
        assert result.rowcount == 1

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                job_id_holder.append(job_id)
                monkeypatch.setattr(reaper, "acquire_host_lock", swap_owner)
                assert await reap_expired_job(session, target_host=host) is None

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                await check.refresh(row)
                assert row.status == "running"
                assert row.fence == 1
                assert row.lease_owner == "dead-worker"

                types = (
                    await check.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == job_id
                        )
                    )
                ).scalars().all()
                assert types == ["job_created"]
                assert await check.get(ScanHostQuarantine, host) is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_deleted_job_returns_none_and_rolls_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """17. 対象ジョブが削除済み -> None。"""
    job_id_holder: list[uuid.UUID] = []

    async def delete_job(session: Any, target_host: str, **kwargs: Any) -> None:
        await session.execute(
            text("DELETE FROM scan_job_events WHERE job_id = :id"),
            {"id": job_id_holder[0]},
        )
        result = await session.execute(
            text("DELETE FROM scan_jobs WHERE id = :id"),
            {"id": job_id_holder[0]},
        )
        assert result.rowcount == 1

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                job_id_holder.append(job_id)
                monkeypatch.setattr(reaper, "acquire_host_lock", delete_job)
                assert await reap_expired_job(session, target_host=host) is None

            async with pg_session() as check:
                assert await check.get(ScanHostQuarantine, host) is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)



@pytest.mark.integration
def test_reap_commit_true_inside_transaction_raises() -> None:
    """commit=True で既存トランザクション内呼び出し -> TransactionBoundaryError。"""

    async def scenario() -> None:
        async with pg_session() as session:
            await session.execute(text("SELECT 1"))
            with pytest.raises(TransactionBoundaryError):
                await reap_expired_job(session, commit=True)

    run_pg(scenario)


@pytest.mark.integration
def test_reap_commit_false_leaves_work_uncommitted() -> None:
    """commit=False ではサービスが commit せず、呼び出し元の rollback で失効状態に戻る。"""

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                assert (
                    await reap_expired_job(session, target_host=host, commit=False)
                    == job_id
                )
                await session.rollback()

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "running"
                assert row.fence == 1
                assert row.lease_owner == "dead-worker"

                types = (
                    await check.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == job_id
                        )
                    )
                ).scalars().all()
                assert types == ["job_created"]
                assert await check.get(ScanHostQuarantine, host) is None
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)


@pytest.mark.integration
def test_reap_commit_false_exception_does_not_rollback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """owns=False の例外時、サービスは rollback せず呼び出し元に委ねる。"""

    async def boom(session: Any, target_host: str, **kwargs: Any) -> None:
        raise HostLockTimeoutError(target_host)

    async def scenario() -> None:
        host = new_host()
        try:
            async with pg_session() as setup:
                await drain_expired_jobs(setup)
                job = await create_expired_job(setup, host=host)
                job_id = job.id
                await setup.commit()

            async with pg_session() as session:
                monkeypatch.setattr(reaper, "acquire_host_lock", boom)
                with pytest.raises(HostLockTimeoutError):
                    await reap_expired_job(session, target_host=host, commit=False)
                assert session.in_transaction()
                await session.rollback()

            async with pg_session() as check:
                row = await check.get(ScanJob, job_id)
                assert row is not None
                assert row.status == "running"
                assert row.fence == 1
        finally:
            async with pg_session() as cleanup:
                await purge_host(cleanup, host)

    run_pg(scenario)

