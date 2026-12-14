"""監査イベントのハッシュ鎖（event_service / chain_verify）の検証テスト。"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import event, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.models.scan_job import ScanJob, ScanJobEvent
from app.services.chain_verify import verify_chain
from app.services.event_service import GENESIS_HASH, append_event, compute_hash
from app.services.reaper import reap_expired_job
from app.services.scan_job_service import (
    claim_next_job,
    transition_job,
    update_progress,
)
from tests.conftest import (
    build_scope,
    create_expired_job,
    create_queued_job,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)


# --- 純粋単体テスト（ハッシュ決定性） ---


def test_compute_hash_nfc_and_key_order_independent() -> None:
    ts = datetime(2026, 12, 14, 12, 0, 0, 123456, tzinfo=UTC)
    jid = uuid.uuid4()
    base = compute_hash(
        job_id=jid,
        event_seq=1,
        event_type="job_created",
        actor="system",
        from_status=None,
        to_status="queued",
        fence=0,
        request_id="\u00e9",
        metadata={"b": 1, "a": "\u00e9"},
        occurred_at=ts,
        prev_hash=GENESIS_HASH,
    )
    decomposed_reordered = compute_hash(
        job_id=jid,
        event_seq=1,
        event_type="job_created",
        actor="system",
        from_status=None,
        to_status="queued",
        fence=0,
        request_id="e\u0301",
        metadata={"a": "e\u0301", "b": 1},
        occurred_at=ts,
        prev_hash=GENESIS_HASH,
    )
    assert base == decomposed_reordered


def test_compute_hash_null_vs_empty_distinguished() -> None:
    ts = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)
    jid = uuid.uuid4()
    with_null_req = compute_hash(
        job_id=jid,
        event_seq=1,
        event_type="job_created",
        actor="system",
        from_status=None,
        to_status="queued",
        fence=0,
        request_id=None,
        metadata={"k": None},
        occurred_at=ts,
        prev_hash=GENESIS_HASH,
    )
    with_empty_req = compute_hash(
        job_id=jid,
        event_seq=1,
        event_type="job_created",
        actor="system",
        from_status=None,
        to_status="queued",
        fence=0,
        request_id="",
        metadata={"k": None},
        occurred_at=ts,
        prev_hash=GENESIS_HASH,
    )
    with_empty_meta = compute_hash(
        job_id=jid,
        event_seq=1,
        event_type="job_created",
        actor="system",
        from_status=None,
        to_status="queued",
        fence=0,
        request_id=None,
        metadata={"k": ""},
        occurred_at=ts,
        prev_hash=GENESIS_HASH,
    )
    assert with_null_req != with_empty_req
    assert with_null_req != with_empty_meta


# --- 実 DB 統合テスト ---


async def _make_chain(session: AsyncSession, host: str) -> ScanJob:
    job = await create_queued_job(session, host=host)
    await session.commit()
    claimed = await claim_next_job(session, worker_id="w-chain", target_host=host)
    assert claimed is not None
    await transition_job(
        session,
        job_id=claimed.id,
        expected_status="validating",
        new_status="running",
        actor="worker",
        expected_fence=claimed.fence,
        event_type="validation_passed",
        lease_owner="w-chain",
        metadata={"target_host": host, "duration_ms": 1},
    )
    await update_progress(
        session,
        job_id=claimed.id,
        expected_fence=claimed.fence,
        lease_owner="w-chain",
        progress=50,
        stage="fetch",
    )
    await session.commit()
    return claimed


@pytest.mark.integration
def test_normal_chain_ok_and_verify_is_read_only() -> None:
    async def run() -> None:
        host = new_host()
        engine = create_migration_engine(get_settings())
        try:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                job = await _make_chain(session, host)

            statements: list[str] = []

            def _capture(conn, cursor, statement, params, context, executemany):
                statements.append(statement.lstrip().upper())

            event.listen(engine.sync_engine, "before_cursor_execute", _capture)
            try:
                async with AsyncSession(engine) as session:
                    report = await verify_chain(session, job.id)
            finally:
                event.remove(engine.sync_engine, "before_cursor_execute", _capture)

            assert report.ok is True
            assert report.expected_length == 5
            assert report.actual_length == 5
            assert report.mismatches == ()
            assert len(statements) == 2
            assert all(stmt.startswith("SELECT") for stmt in statements)
        finally:
            async with AsyncSession(engine) as session:
                await purge_host(session, host)
            await engine.dispose()

    run_pg(run)


@pytest.mark.integration
def test_metadata_tamper_detected() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await _make_chain(session, host)
                await session.execute(
                    text(
                        "UPDATE scan_job_events SET metadata = jsonb_build_object('progress', 99) "
                        "WHERE job_id = :jid AND event_seq = 5"
                    ),
                    {"jid": job.id},
                )
                await session.commit()
                report = await verify_chain(session, job.id)
            assert report.ok is False
            assert any(m.kind == "hash" and m.event_seq == 5 for m in report.mismatches)
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_tail_delete_detected() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await _make_chain(session, host)
                await session.execute(
                    text(
                        "DELETE FROM scan_job_events "
                        "WHERE job_id = :jid AND event_seq = 5"
                    ),
                    {"jid": job.id},
                )
                await session.commit()
                report = await verify_chain(session, job.id)
            assert report.ok is False
            assert report.expected_length == 5
            assert report.actual_length == 4
            assert any(m.kind == "count" for m in report.mismatches)
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_null_event_seq_detected() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await _make_chain(session, host)
                await session.execute(
                    text(
                        "UPDATE scan_job_events "
                        "SET event_seq = NULL, prev_hash = NULL, hash = NULL "
                        "WHERE job_id = :jid AND event_seq = 3"
                    ),
                    {"jid": job.id},
                )
                await session.commit()
                report = await verify_chain(session, job.id)
            assert report.ok is False
            assert any(m.kind == "count" for m in report.mismatches)
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_mid_insert_and_reorder_detected() -> None:
    async def run() -> None:
        host1 = new_host()
        host2 = new_host()
        try:
            async with pg_session() as session:
                # 1) 中間挿入: seq >= 3 を +1 し、seq=3 に偽行を差し込む
                job1 = await _make_chain(session, host1)
                await session.execute(
                    text(
                        "UPDATE scan_job_events SET event_seq = event_seq + 100 "
                        "WHERE job_id = :jid AND event_seq >= 3"
                    ),
                    {"jid": job1.id},
                )
                await session.execute(
                    text(
                        "UPDATE scan_job_events SET event_seq = event_seq - 99 "
                        "WHERE job_id = :jid AND event_seq >= 103"
                    ),
                    {"jid": job1.id},
                )
                await session.execute(
                    text(
                        "INSERT INTO scan_job_events "
                        "(job_id, event_type, actor, fence, metadata, event_seq, prev_hash, hash) "
                        "VALUES (:jid, 'progress_updated', 'worker', 1, jsonb_build_object('progress', 1), "
                        "3, :p, :h)"
                    ),
                    {"jid": job1.id, "p": "a" * 64, "h": "b" * 64},
                )
                await session.commit()
                rep_insert = await verify_chain(session, job1.id)

                # 2) 並べ替え: seq=2 と seq=3 の event_seq を入れ替え
                job2 = await _make_chain(session, host2)
                await session.execute(
                    text(
                        "UPDATE scan_job_events SET event_seq = 999 "
                        "WHERE job_id = :jid AND event_seq = 2"
                    ),
                    {"jid": job2.id},
                )
                await session.execute(
                    text(
                        "UPDATE scan_job_events SET event_seq = 2 "
                        "WHERE job_id = :jid AND event_seq = 3"
                    ),
                    {"jid": job2.id},
                )
                await session.execute(
                    text(
                        "UPDATE scan_job_events SET event_seq = 3 "
                        "WHERE job_id = :jid AND event_seq = 999"
                    ),
                    {"jid": job2.id},
                )
                await session.commit()
                rep_reorder = await verify_chain(session, job2.id)

            assert rep_insert.ok is False
            assert any(m.kind in ("link", "hash") for m in rep_insert.mismatches)
            assert rep_reorder.ok is False
            assert any(m.kind in ("link", "hash") for m in rep_reorder.mismatches)
        finally:
            async with pg_session() as session:
                await purge_host(session, host1)
                await purge_host(session, host2)

    run_pg(run)


@pytest.mark.integration
def test_legacy_only_job_is_ok() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = ScanJob(
                    owner_id=uuid.uuid4(),
                    organization_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    target_host=host,
                    target_port=None,
                    scan_profile="light",
                    scanner_type="builtin",
                    status="queued",
                    progress=0,
                    scope=build_scope(host).to_json_dict(),
                    scope_version=1,
                    fence=0,
                    row_version=0,
                )
                session.add(job)
                await session.flush()
                await session.execute(
                    text(
                        "INSERT INTO scan_job_events "
                        "(job_id, event_type, to_status, actor, fence, metadata) "
                        "VALUES (:jid, 'job_created', 'queued', 'system', 0, '{}'::jsonb)"
                    ),
                    {"jid": job.id},
                )
                await session.commit()
                report = await verify_chain(session, job.id)
            assert report.ok is True
            assert report.expected_length == 0
            assert report.actual_length == 0
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_claim_next_job_two_events_seq_1_and_2() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = ScanJob(
                    owner_id=uuid.uuid4(),
                    organization_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    target_host=host,
                    target_port=None,
                    scan_profile="light",
                    scanner_type="builtin",
                    status="queued",
                    progress=0,
                    scope=build_scope(host).to_json_dict(),
                    scope_version=1,
                    fence=0,
                    row_version=0,
                )
                session.add(job)
                await session.commit()

                claimed = await claim_next_job(
                    session, worker_id="w-seq", target_host=host
                )
                assert claimed is not None

                seqs = (
                    await session.execute(
                        select(ScanJobEvent.event_seq, ScanJobEvent.event_type)
                        .where(ScanJobEvent.job_id == job.id)
                        .order_by(ScanJobEvent.event_seq.asc())
                    )
                ).all()
                report = await verify_chain(session, job.id)

            assert seqs == [(1, "lease_acquired"), (2, "validation_started")]
            assert report.ok is True
            assert report.expected_length == 2
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_reap_expired_job_three_events_without_gap() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await create_expired_job(session, status="running", host=host)
                await session.commit()

                reaped = await reap_expired_job(session, target_host=host)
                assert reaped == job.id

                rows = (
                    await session.execute(
                        select(ScanJobEvent.event_seq, ScanJobEvent.event_type)
                        .where(ScanJobEvent.job_id == job.id)
                        .order_by(ScanJobEvent.event_seq.asc())
                    )
                ).all()
                report = await verify_chain(session, job.id)

            assert [r[0] for r in rows] == [1, 2, 3, 4]
            assert [r[1] for r in rows] == [
                "job_created",
                "lease_expired",
                "scan_failed",
                "host_quarantined",
            ]
            assert report.ok is True
            assert report.expected_length == 4
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_savepoint_rollback_re_seeds_chain() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await create_queued_job(session, host=host)
                await session.commit()

                # SAVEPOINT 内で 2 件 append してロールバック
                try:
                    async with session.begin_nested():
                        await append_event(
                            session,
                            job_id=job.id,
                            event_type="progress_updated",
                            actor="worker",
                            fence=0,
                            metadata={"progress": 10},
                        )
                        await append_event(
                            session,
                            job_id=job.id,
                            event_type="progress_updated",
                            actor="worker",
                            fence=0,
                            metadata={"progress": 20},
                        )
                        raise RuntimeError("abort savepoint")
                except RuntimeError:
                    pass

                # 次の append は chain_length(1) + 1 = 2 から開始されること
                rec = await append_event(
                    session,
                    job_id=job.id,
                    event_type="progress_updated",
                    actor="worker",
                    fence=0,
                    metadata={"progress": 30},
                )
                await session.commit()

                assert rec.event_seq == 2
                report = await verify_chain(session, job.id)

            assert report.ok is True
            assert report.expected_length == 2
            assert report.actual_length == 2
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)


@pytest.mark.integration
def test_chain_check_constraint_violations() -> None:
    async def run() -> None:
        host = new_host()
        try:
            async with pg_session() as session:
                job = await create_queued_job(session, host=host)
                await session.commit()

                # 部分 NULL
                with pytest.raises(IntegrityError):
                    async with session.begin_nested():
                        await session.execute(
                            text(
                                "INSERT INTO scan_job_events "
                                "(job_id, event_type, actor, fence, metadata, event_seq, prev_hash, hash) "
                                "VALUES (:jid, 'progress_updated', 'worker', 0, '{}'::jsonb, 2, NULL, NULL)"
                            ),
                            {"jid": job.id},
                        )

                # event_seq = 0
                with pytest.raises(IntegrityError):
                    async with session.begin_nested():
                        await session.execute(
                            text(
                                "INSERT INTO scan_job_events "
                                "(job_id, event_type, actor, fence, metadata, event_seq, prev_hash, hash) "
                                "VALUES (:jid, 'progress_updated', 'worker', 0, '{}'::jsonb, 0, :p, :h)"
                            ),
                            {"jid": job.id, "p": GENESIS_HASH, "h": "c" * 64},
                        )
        finally:
            async with pg_session() as session:
                await purge_host(session, host)

    run_pg(run)
