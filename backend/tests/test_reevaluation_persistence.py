"""Task 1 Step 1: analysis_reevaluations スキーマ・複合 FK・RLS・トリガ・FOR UPDATE・D-1 ガード実証テスト。"""

from __future__ import annotations

import importlib.util
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.core.config import get_settings
from app.services.assessment_service import create_assessment
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)

_HASH_A = "a" * 64
_HASH_B = "b" * 64

_MIGRATION_PATH = (
    Path(__file__).resolve().parents[1]
    / "alembic"
    / "versions"
    / "c4e5f6a7b8c9_add_analysis_reevaluations.py"
)


def _load_migration_module() -> Any:
    spec = importlib.util.spec_from_file_location("mig_c4e5f6a7b8c9", _MIGRATION_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    return (
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
    )


async def _seed_step(
    host: str, *, org_id: uuid.UUID | None = None
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    """assessment + scan_job + execution_step を作成する。"""
    resolved_org = org_id or get_settings().organization_id or uuid.uuid4()
    scope = build_scope(host)
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=resolved_org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="validate",
            autonomy_level="Lv1",
            scope=scope.to_json_dict(),
            budget={"cost": 100},
            commit=False,
        )
        job = await create_job(
            owner,
            target_url=f"https://{host}/",
            scope=scope,
            profile="light",
            organization_id=resolved_org,
            assessment_id=assessment.id,
            commit=False,
        )
        step_id = (
            await owner.execute(
                text(
                    "INSERT INTO execution_steps ("
                    "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                    "tool_input, tier, scope_version, scope_snapshot, state, updated_at, "
                    "gate_decision, gate_reason, tool_version, achieved_capability, "
                    "execution_status, analysis_state"
                    ") VALUES ("
                    ":aid, :jid, 1, 'http_fetch', :ph, '{}'::jsonb, 1, 1, '{}'::jsonb, "
                    "'succeeded', now(), 'allowed', 'ok', '1', 'passive', "
                    "'success', 'skipped'"
                    ") RETURNING id"
                ),
                {"aid": assessment.id, "jid": job.id, "ph": "c" * 64},
            )
        ).scalar_one()
        await owner.commit()
    return resolved_org, assessment.id, job.id, step_id


async def _insert_reeval(
    session: Any,
    *,
    aid: uuid.UUID,
    sid: uuid.UUID,
    jid: uuid.UUID,
    seq: int = 1,
    state: str = "pending",
    reason: str = "scope_snapshot 破損のため再評価",
    source_scope_version: int = 1,
    source_scope_sql: str = "'{}'::jsonb",
    requested_scope_version: int | None = 1,
    requested_scope_origin: str = "job_scope",
    requested_scope_sql: str = "'{}'::jsonb",
    scope_hash: str = _HASH_A,
    attempts: int = 0,
    attempt_id: uuid.UUID | None = None,
    started_at_sql: str = "NULL",
    finished_at_sql: str = "NULL",
    error_reason: str | None = None,
    cancelled_by: str | None = None,
    cancelled_at_sql: str = "NULL",
    cancel_reason: str | None = None,
) -> uuid.UUID:
    sql = text(
        "INSERT INTO analysis_reevaluations ("
        "assessment_id, execution_step_id, scan_job_id, reevaluation_seq, state, "
        "requested_by, reason, source_scope_version, source_scope_snapshot, "
        "requested_scope_version, requested_scope_origin, requested_scope_snapshot, "
        "requested_scope_hash, attempts, attempt_id, started_at, finished_at, "
        "error_reason, cancelled_by, cancelled_at, cancel_reason"
        ") VALUES ("
        f":aid, :sid, :jid, :seq, :state, "
        f"'user', :reason, :ssv, {source_scope_sql}, "
        f":rsv, :origin, {requested_scope_sql}, "
        f":shash, :attempts, :att_id, {started_at_sql}, {finished_at_sql}, "
        f":err, :cby, {cancelled_at_sql}, :creason"
        ") RETURNING id"
    )
    return (
        await session.execute(
            sql,
            {
                "aid": aid,
                "sid": sid,
                "jid": jid,
                "seq": seq,
                "state": state,
                "reason": reason,
                "ssv": source_scope_version,
                "rsv": requested_scope_version,
                "origin": requested_scope_origin,
                "shash": scope_hash,
                "attempts": attempts,
                "att_id": attempt_id,
                "err": error_reason,
                "cby": cancelled_by,
                "creason": cancel_reason,
            },
        )
    ).scalar_one()


async def _cleanup(host: str, aid: uuid.UUID | None) -> None:
    async with pg_session() as owner:
        await purge_host(owner, host)
        if aid is not None:
            await owner.execute(
                text(
                    "DELETE FROM finding_evidences WHERE finding_id IN "
                    "(SELECT id FROM findings WHERE assessment_id = :aid)"
                ),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM findings WHERE assessment_id = :aid"), {"aid": aid}
            )
            await owner.execute(
                text("DELETE FROM analysis_reevaluations WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM evidences WHERE assessment_id = :aid"), {"aid": aid}
            )
            await owner.execute(
                text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM assessments WHERE id = :aid"), {"aid": aid}
            )
            await owner.commit()


# --- CHECK constraints ---


@pytest.mark.integration
def test_reevaluation_state_and_cancel_pair_checks() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                for idx, st in enumerate(
                    ("pending", "running", "completed", "failed", "skipped"), start=1
                ):
                    rid = await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, seq=idx, state=st
                    )
                    assert rid is not None
                    await owner.rollback()

                rid = await _insert_reeval(
                    owner,
                    aid=aid,
                    sid=sid,
                    jid=jid,
                    seq=1,
                    state="cancelled",
                    cancelled_by="user",
                    cancelled_at_sql="now()",
                )
                assert rid is not None
                await owner.rollback()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, state="bogus"
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, state="cancelled"
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner,
                        aid=aid,
                        sid=sid,
                        jid=jid,
                        state="pending",
                        cancelled_by="user",
                        cancelled_at_sql="now()",
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("bad_seq", [0, 11])
def test_reevaluation_seq_bounds(bad_seq: int) -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                for ok_seq in (1, 10):
                    await _insert_reeval(owner, aid=aid, sid=sid, jid=jid, seq=ok_seq)
                    await owner.rollback()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(owner, aid=aid, sid=sid, jid=jid, seq=bad_seq)
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_reevaluation_error_reason_origin_jsonb_and_misc_checks() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                # error_reason: 許可 6 値 / 7 値目拒否
                for err in (
                    "ANALYSIS_ERROR",
                    "INVALID_OUTPUT",
                    "TIMEOUT",
                    "SCOPE_VERSION_MISMATCH",
                    "SCOPE_SNAPSHOT_INVALID",
                    "STALE_ATTEMPT_EXHAUSTED",
                ):
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, state="failed", error_reason=err
                    )
                    await owner.rollback()

                for bad_err in ("FOO", "BOGUS"):
                    with pytest.raises(IntegrityError) as exc:
                        await _insert_reeval(
                            owner,
                            aid=aid,
                            sid=sid,
                            jid=jid,
                            state="failed",
                            error_reason=bad_err,
                        )
                    assert _sqlstate(exc.value) == "23514"
                    await owner.rollback()

                # requested_scope_origin: 許可 2 値 / 不正値拒否
                for origin in ("job_scope", "api_explicit"):
                    await _insert_reeval(
                        owner,
                        aid=aid,
                        sid=sid,
                        jid=jid,
                        requested_scope_origin=origin,
                    )
                    await owner.rollback()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner,
                        aid=aid,
                        sid=sid,
                        jid=jid,
                        requested_scope_origin="unknown_origin",
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()

                # jsonb_typeof = 'object' CHECK（配列や文字列は拒否、source NULL は許可）
                await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, source_scope_sql="NULL"
                )
                await owner.rollback()
                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner,
                        aid=aid,
                        sid=sid,
                        jid=jid,
                        requested_scope_sql="'[]'::jsonb",
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner,
                        aid=aid,
                        sid=sid,
                        jid=jid,
                        source_scope_sql="'\"str\"'::jsonb",
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()

                # attempts / reason / hash / versions
                for bad_att in (-1, 4):
                    with pytest.raises(IntegrityError) as exc:
                        await _insert_reeval(
                            owner, aid=aid, sid=sid, jid=jid, attempts=bad_att
                        )
                    assert _sqlstate(exc.value) == "23514"
                    await owner.rollback()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(owner, aid=aid, sid=sid, jid=jid, reason="   ")
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()

                for bad_hash in ("A" * 64, "short", "g" * 64):
                    with pytest.raises(IntegrityError) as exc:
                        await _insert_reeval(
                            owner, aid=aid, sid=sid, jid=jid, scope_hash=bad_hash
                        )
                    assert _sqlstate(exc.value) == "23514"
                    await owner.rollback()

                await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, requested_scope_version=None
                )
                await owner.rollback()
                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, source_scope_version=0
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, requested_scope_version=0
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


# --- BLOCKER 2: Composite FK / MATCH SIMPLE checks (Table D #10, #11) ---


@pytest.mark.integration
def test_composite_fk_rejects_mismatched_relations() -> None:
    """Table D #10・#11: MATCH SIMPLE の穴を突き、複合 FK と CHECK が不整合行を拒否すること。"""
    host1 = new_host()
    host2 = new_host()

    async def scenario() -> None:
        aid1 = aid2 = None
        try:
            _, aid1, jid1, sid1 = await _seed_step(host1)
            _, aid2, jid2, sid2 = await _seed_step(host2)

            async with pg_session() as owner:
                # #10: assessment_id のみ別 assessment にした reevaluation → 23503
                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(owner, aid=aid2, sid=sid1, jid=jid1)
                assert _sqlstate(exc.value) == "23503"
                await owner.rollback()

                # scan_job_id のみ別 job にした reevaluation → 23503
                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(owner, aid=aid1, sid=sid1, jid=jid2)
                assert _sqlstate(exc.value) == "23503"
                await owner.rollback()

                # 正常な reevaluation を 1 件作成
                rid1 = await _insert_reeval(
                    owner, aid=aid1, sid=sid1, jid=jid1, seq=1, state="completed"
                )
                await owner.commit()

                # #11: findings の analysis_reevaluation_id (step1) と execution_step_id (step2) 不一致 → 23503
                with pytest.raises(IntegrityError) as exc:
                    await owner.execute(
                        text(
                            "INSERT INTO findings (assessment_id, execution_step_id, "
                            "analysis_reevaluation_id, cwe_id, title, description, verdict, "
                            "confidence, cvss, environmental_risk, updated_at) "
                            "VALUES (:aid, :sid, :rid, 'CWE-79', 't', 'd', 'potential', "
                            "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now())"
                        ),
                        {"aid": aid1, "sid": sid2, "rid": rid1},
                    )
                assert _sqlstate(exc.value) == "23503"
                await owner.rollback()

                # findings の assessment_id のみ不一致 → 23503
                with pytest.raises(IntegrityError) as exc:
                    await owner.execute(
                        text(
                            "INSERT INTO findings (assessment_id, execution_step_id, "
                            "analysis_reevaluation_id, cwe_id, title, description, verdict, "
                            "confidence, cvss, environmental_risk, updated_at) "
                            "VALUES (:aid, :sid, :rid, 'CWE-79', 't', 'd', 'potential', "
                            "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now())"
                        ),
                        {"aid": aid2, "sid": sid1, "rid": rid1},
                    )
                assert _sqlstate(exc.value) == "23503"
                await owner.rollback()

                # findings で analysis_reevaluation_id 非 NULL かつ execution_step_id NULL → 23514 (CHECK)
                with pytest.raises(IntegrityError) as exc:
                    await owner.execute(
                        text(
                            "INSERT INTO findings (assessment_id, execution_step_id, "
                            "analysis_reevaluation_id, cwe_id, title, description, verdict, "
                            "confidence, cvss, environmental_risk, updated_at) "
                            "VALUES (:aid, NULL, :rid, 'CWE-79', 't', 'd', 'potential', "
                            "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now())"
                        ),
                        {"aid": aid1, "rid": rid1},
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(host1, aid1)
            await _cleanup(host2, aid2)

    run_pg(scenario)


# --- Partial UNIQUE indexes ---


@pytest.mark.integration
def test_active_step_partial_unique_blocks_overlap_and_allows_after_terminal() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                rid1 = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="pending"
                )
                await owner.commit()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, seq=2, state="pending"
                    )
                assert _sqlstate(exc.value) == "23505"
                await owner.rollback()

                await owner.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state='failed', attempts=1, error_reason='TIMEOUT' WHERE id=:id"
                    ),
                    {"id": rid1},
                )
                await owner.commit()

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, seq=2, state="pending"
                    )
                assert _sqlstate(exc.value) == "23505"
                await owner.rollback()

                await owner.execute(
                    text("UPDATE analysis_reevaluations SET attempts=3 WHERE id=:id"),
                    {"id": rid1},
                )
                await owner.commit()

                rid2 = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=2, state="completed"
                )
                await owner.commit()
                assert rid2 != rid1

                await _insert_reeval(
                    owner,
                    aid=aid,
                    sid=sid,
                    jid=jid,
                    seq=3,
                    state="cancelled",
                    cancelled_by="user",
                    cancelled_at_sql="now()",
                )
                rid4 = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=4, state="pending"
                )
                await owner.commit()
                assert rid4 is not None

                with pytest.raises(IntegrityError) as exc:
                    await _insert_reeval(
                        owner, aid=aid, sid=sid, jid=jid, seq=2, state="completed"
                    )
                assert _sqlstate(exc.value) == "23505"
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_split_partial_unique_allows_initial_and_reeval_coexistence() -> None:
    host = new_host()
    ins_initial = text(
        "INSERT INTO findings (assessment_id, title, description, verdict, "
        "execution_step_id, analysis_reevaluation_id, cwe_id, "
        "confidence, cvss, environmental_risk, updated_at) "
        "VALUES (:aid, 'init', 'd', 'potential', :sid, NULL, :cwe, "
        "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now()) "
        "ON CONFLICT (execution_step_id, cwe_id) "
        "WHERE execution_step_id IS NOT NULL AND cwe_id IS NOT NULL "
        "AND analysis_reevaluation_id IS NULL DO NOTHING RETURNING id"
    )
    ins_reeval = text(
        "INSERT INTO findings (assessment_id, title, description, verdict, "
        "execution_step_id, analysis_reevaluation_id, cwe_id, "
        "confidence, cvss, environmental_risk, updated_at) "
        "VALUES (:aid, 'reeval', 'd', 'confirmed', :sid, :rid, :cwe, "
        "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now()) "
        "ON CONFLICT (analysis_reevaluation_id, cwe_id) "
        "WHERE analysis_reevaluation_id IS NOT NULL AND cwe_id IS NOT NULL "
        "DO NOTHING RETURNING id"
    )

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                rid1 = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="completed"
                )
                rid2 = await _insert_reeval(
                    owner,
                    aid=aid,
                    sid=sid,
                    jid=jid,
                    seq=2,
                    state="completed",
                    scope_hash=_HASH_B,
                )
                f_init1 = (
                    await owner.execute(
                        ins_initial, {"aid": aid, "sid": sid, "cwe": "CWE-79"}
                    )
                ).scalar_one_or_none()
                f_init_dup = (
                    await owner.execute(
                        ins_initial, {"aid": aid, "sid": sid, "cwe": "CWE-79"}
                    )
                ).scalar_one_or_none()
                f_r1 = (
                    await owner.execute(
                        ins_reeval,
                        {"aid": aid, "sid": sid, "rid": rid1, "cwe": "CWE-79"},
                    )
                ).scalar_one_or_none()
                f_r1_dup = (
                    await owner.execute(
                        ins_reeval,
                        {"aid": aid, "sid": sid, "rid": rid1, "cwe": "CWE-79"},
                    )
                ).scalar_one_or_none()
                f_r2 = (
                    await owner.execute(
                        ins_reeval,
                        {"aid": aid, "sid": sid, "rid": rid2, "cwe": "CWE-79"},
                    )
                ).scalar_one_or_none()
                await owner.commit()

            assert f_init1 is not None
            assert f_init_dup is None
            assert f_r1 is not None
            assert f_r1_dup is None
            assert f_r2 is not None
            assert len({f_init1, f_r1, f_r2}) == 3
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


# --- BLOCKER 1: app_web RLS state transitions & BEFORE UPDATE trigger (Table D #1..#8) ---


@pytest.mark.integration
def test_app_web_insert_rejects_non_initial_states() -> None:
    """Table D #1・#2: app_web の INSERT は初期状態のみ許可し、違反は 42501 で拒否。"""
    host = new_host()
    org = uuid.uuid4()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _, aid, jid, sid = await _seed_step(host, org_id=org)
            bad_cases: list[dict[str, Any]] = [
                {"state": "completed"},
                {"state": "running"},
                {"attempts": 1},
                {"attempt_id": uuid.uuid4()},
                {"started_at_sql": "now()"},
                {"finished_at_sql": "now()"},
                {"error_reason": "TIMEOUT"},
                {"cancel_reason": "injected"},
            ]
            for overrides in bad_cases:
                async with role_session("app_web") as web:
                    await web.execute(
                        text("SELECT set_config('app.current_org', :o, true)"),
                        {"o": str(org)},
                    )
                    with pytest.raises(DBAPIError) as exc:
                        await _insert_reeval(web, aid=aid, sid=sid, jid=jid, **overrides)
                    assert _sqlstate(exc.value) == "42501", overrides
                    await web.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_app_web_update_transitions_and_stamp_trigger() -> None:
    """Table D #3..#8: pending/failed(<3)→cancelled のみ成功し finished_at=now() へ上書き、
    running/cancelled/completed/failed(==3) は 0 行、非 cancelled 遷移は 42501。"""
    host1 = new_host()
    host2 = new_host()
    org1 = uuid.uuid4()
    org2 = uuid.uuid4()

    async def scenario() -> None:
        aid1 = aid2 = None
        try:
            _, aid1, jid1, sid1 = await _seed_step(host1, org_id=org1)
            _, aid2, jid2, sid2 = await _seed_step(host2, org_id=org2)

            # #3 & #8: pending → cancelled かつ finished_at='2000-01-01' 指定 → now() に上書き
            before = datetime.now(UTC) - timedelta(seconds=5)
            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                rid1 = await _insert_reeval(
                    web, aid=aid1, sid=sid1, jid=jid1, seq=1, state="pending"
                )
                await web.commit()

            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                res = await web.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state = 'cancelled', cancelled_by = 'user', "
                        "    cancelled_at = now(), cancel_reason = '不要', "
                        "    finished_at = TIMESTAMPTZ '2000-01-01 00:00:00+00', "
                        "    updated_at = TIMESTAMPTZ '2000-01-01 00:00:00+00' "
                        "WHERE id = :id"
                    ),
                    {"id": rid1},
                )
                assert res.rowcount == 1
                await web.commit()

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT state, finished_at, updated_at "
                            "FROM analysis_reevaluations WHERE id = :id"
                        ),
                        {"id": rid1},
                    )
                ).one()
                assert row[0] == "cancelled"
                assert row[1] >= before
                assert row[2] >= before

            # #6: cancelled → cancelled 再更新は USING 不一致で 0 行
            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                res = await web.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state = 'cancelled', cancelled_by = 'user', "
                        "    cancelled_at = now(), cancel_reason = '再更新' "
                        "WHERE id = :id"
                    ),
                    {"id": rid1},
                )
                assert res.rowcount == 0
                await web.rollback()

            # #4: failed(attempts=1 < 3) → cancelled は成功
            async with pg_session() as owner:
                rid2 = await _insert_reeval(
                    owner,
                    aid=aid1,
                    sid=sid1,
                    jid=jid1,
                    seq=2,
                    state="failed",
                    attempts=1,
                    error_reason="TIMEOUT",
                )
                await owner.commit()

            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                res = await web.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state = 'cancelled', cancelled_by = 'user', "
                        "    cancelled_at = now(), cancel_reason = '再試行中止' "
                        "WHERE id = :id"
                    ),
                    {"id": rid2},
                )
                assert res.rowcount == 1
                await web.commit()

            # #5, #7, failed(attempts=3): running / completed / failed(attempts=3) → 0 行
            for seq_no, st, att in (
                (3, "running", 1),
                (4, "completed", 1),
                (5, "failed", 3),
            ):
                async with pg_session() as owner:
                    rid_x = await _insert_reeval(
                        owner,
                        aid=aid1,
                        sid=sid1,
                        jid=jid1,
                        seq=seq_no,
                        state=st,
                        attempts=att,
                    )
                    await owner.commit()

                async with role_session("app_web") as web:
                    await web.execute(
                        text("SELECT set_config('app.current_org', :o, true)"),
                        {"o": str(org1)},
                    )
                    res = await web.execute(
                        text(
                            "UPDATE analysis_reevaluations "
                            "SET state = 'cancelled', cancelled_by = 'user', "
                            "    cancelled_at = now(), cancel_reason = 'blocked' "
                            "WHERE id = :id"
                        ),
                        {"id": rid_x},
                    )
                    assert res.rowcount == 0, (st, att)
                    await web.rollback()

                # running を終端へ進めて次ケースの active UNIQUE を解放
                if st == "running":
                    async with pg_session() as owner:
                        await owner.execute(
                            text(
                                "UPDATE analysis_reevaluations "
                                "SET state = 'completed', finished_at = now() WHERE id = :id"
                            ),
                            {"id": rid_x},
                        )
                        await owner.commit()

            # pending → completed 偽装は WITH CHECK 違反 (42501)
            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                rid_p = await _insert_reeval(
                    web, aid=aid1, sid=sid1, jid=jid1, seq=6, state="pending"
                )
                await web.commit()

            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                with pytest.raises(DBAPIError) as exc:
                    await web.execute(
                        text(
                            "UPDATE analysis_reevaluations "
                            "SET state = 'completed', finished_at = now() WHERE id = :id"
                        ),
                        {"id": rid_p},
                    )
                assert _sqlstate(exc.value) == "42501"
                await web.rollback()

            # org1 から別 assessment の step_id を混ぜた INSERT は 42501
            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org1)},
                )
                with pytest.raises(DBAPIError) as exc:
                    await _insert_reeval(
                        web, aid=aid1, sid=sid2, jid=jid1, seq=7, state="pending"
                    )
                assert _sqlstate(exc.value) == "42501"
                await web.rollback()

            # org2 からは org1 の行が不可視
            async with role_session("app_web") as web:
                await web.execute(
                    text("SELECT set_config('app.current_org', :o, true)"),
                    {"o": str(org2)},
                )
                cnt = (
                    await web.execute(
                        text(
                            "SELECT count(*) FROM analysis_reevaluations WHERE id = :id"
                        ),
                        {"id": rid1},
                    )
                ).scalar_one()
                assert cnt == 0
                await web.rollback()
        finally:
            await _cleanup(host1, aid1)
            await _cleanup(host2, aid2)

    run_pg(scenario)


# --- Worker FOR UPDATE + claim/complete/fail/stale reclaim at attempts=3 (Table D #9) ---


@pytest.mark.integration
def test_app_worker_for_update_and_full_lifecycle_including_stale_reclaim_at_3() -> None:
    """Table D #9 & 追加条件実証:
    列単位 UPDATE のみで FOR UPDATE / claim / fail / complete / attempts=3 stale reclaim が
    すべて通り、永久 running にならず、禁止列 UPDATE は 42501 で拒否されること。"""
    host = new_host()
    claim_sql = text(
        "UPDATE analysis_reevaluations "
        "   SET state = 'running', "
        "       attempts = LEAST(attempts + 1, 3), "
        "       attempt_id = :att, "
        "       started_at = now(), "
        "       finished_at = NULL, "
        "       error_reason = NULL, "
        "       updated_at = now() "
        " WHERE id = :id "
        "   AND ( "
        "        (state = 'pending' AND attempts < 3) "
        "     OR (state = 'running' AND started_at < now() - interval '120 seconds') "
        "     OR (state = 'failed' AND attempts < 3 "
        "         AND COALESCE(finished_at, started_at) < now() - interval '600 seconds') "
        "   ) "
        "RETURNING attempts"
    )

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                rid = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="pending"
                )
                await owner.commit()

            # 1. pending → claim (attempts=1) → FOR UPDATE → fail
            att1 = uuid.uuid4()
            async with role_session("app_worker") as worker:
                att_num = (
                    await worker.execute(claim_sql, {"id": rid, "att": att1})
                ).scalar_one()
                assert att_num == 1
                await worker.commit()

            async with role_session("app_worker") as worker:
                locked = (
                    await worker.execute(
                        text(
                            "SELECT id, state, attempt_id FROM analysis_reevaluations "
                            "WHERE id = :id FOR UPDATE"
                        ),
                        {"id": rid},
                    )
                ).one()
                assert locked == (rid, "running", att1)
                await worker.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state = 'failed', error_reason = 'TIMEOUT', "
                        "    finished_at = now(), updated_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": rid},
                )
                await worker.commit()

            # 2. attempts=3 で running 放置（started_at を 180 秒前に設定）→ stale reclaim で回収 → completed
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state = 'running', attempts = 3, "
                        "    started_at = now() - interval '180 seconds' "
                        "WHERE id = :id"
                    ),
                    {"id": rid},
                )
                await owner.commit()

            att3 = uuid.uuid4()
            async with role_session("app_worker") as worker:
                reclaimed = (
                    await worker.execute(claim_sql, {"id": rid, "att": att3})
                ).scalar_one()
                assert reclaimed == 3
                await worker.commit()

            async with role_session("app_worker") as worker:
                locked = (
                    await worker.execute(
                        text(
                            "SELECT state, attempts, attempt_id "
                            "FROM analysis_reevaluations WHERE id = :id FOR UPDATE"
                        ),
                        {"id": rid},
                    )
                ).one()
                assert locked == ("running", 3, att3)
                await worker.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET state = 'completed', finished_at = now(), updated_at = now() "
                        "WHERE id = :id"
                    ),
                    {"id": rid},
                )
                await worker.commit()

            async with pg_session() as owner:
                final = (
                    await owner.execute(
                        text(
                            "SELECT state, attempts, finished_at "
                            "FROM analysis_reevaluations WHERE id = :id"
                        ),
                        {"id": rid},
                    )
                ).one()
                assert final[0] == "completed"
                assert final[1] == 3
                assert final[2] is not None

            # 禁止列の更新は permission denied (42501)
            for col, expr in (
                ("requested_scope_snapshot", "jsonb_build_object('tampered', true)"),
                ("requested_scope_origin", "'api_explicit'"),
            ):
                async with role_session("app_worker") as worker:
                    with pytest.raises(DBAPIError) as exc:
                        await worker.execute(
                            text(
                                f"UPDATE analysis_reevaluations SET {col} = {expr} "
                                "WHERE id = :id"
                            ),
                            {"id": rid},
                        )
                    assert _sqlstate(exc.value) == "42501"
                    await worker.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


# --- BLOCKER 3: downgrade guard 4 cases (Table D #12, #13) ---


@pytest.mark.integration
def test_downgrade_guard_four_cases() -> None:
    """Table D #12・#13:
    1. 再評価 Finding 1 件のみ → RuntimeError
    2. Finding 0 件・reevaluation 1 行 → RuntimeError
    3. 初回＋再評価で重複 → RuntimeError
    4. 両方 0 件 → ガード通過（例外なし）
    ※ rollback 内で _assert_no_reevaluation_data を実行し実 DDL は流さない。
    """
    mig = _load_migration_module()
    host = new_host()

    def _run_guard(sync_session: Any) -> None:
        ctx = MigrationContext.configure(sync_session.connection())
        with Operations.context(ctx):
            mig._assert_no_reevaluation_data()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)

            # Case 4: 両方 0 件 → 成功（既存残骸が無い前提）
            async with pg_session() as owner:
                await owner.run_sync(_run_guard)
                await owner.rollback()

            # Case 2: Finding 0 件・reevaluation 1 行 → RuntimeError
            async with pg_session() as owner:
                await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="pending"
                )
                with pytest.raises(RuntimeError, match="downgrade aborted"):
                    await owner.run_sync(_run_guard)
                await owner.rollback()

            # Case 1: 再評価 Finding 1 件のみ（初回 Finding 0 件）→ RuntimeError
            async with pg_session() as owner:
                rid = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="completed"
                )
                await owner.execute(
                    text(
                        "INSERT INTO findings (assessment_id, execution_step_id, "
                        "analysis_reevaluation_id, cwe_id, title, description, verdict, "
                        "confidence, cvss, environmental_risk, updated_at) "
                        "VALUES (:aid, :sid, :rid, 'CWE-79', 'reeval', 'd', 'confirmed', "
                        "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now())"
                    ),
                    {"aid": aid, "sid": sid, "rid": rid},
                )
                with pytest.raises(RuntimeError, match="findings=1, reevaluations=1"):
                    await owner.run_sync(_run_guard)
                await owner.rollback()

            # Case 3: 初回＋再評価で同一 (step, cwe) 重複 → RuntimeError
            async with pg_session() as owner:
                rid = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="completed"
                )
                await owner.execute(
                    text(
                        "INSERT INTO findings (assessment_id, execution_step_id, "
                        "analysis_reevaluation_id, cwe_id, title, description, verdict, "
                        "confidence, cvss, environmental_risk, updated_at) "
                        "VALUES "
                        "(:aid, :sid, NULL, 'CWE-79', 'init', 'd', 'potential', "
                        "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now()), "
                        "(:aid, :sid, :rid, 'CWE-79', 'reeval', 'd', 'confirmed', "
                        "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now())"
                    ),
                    {"aid": aid, "sid": sid, "rid": rid},
                )
                with pytest.raises(RuntimeError, match="findings=1, reevaluations=1"):
                    await owner.run_sync(_run_guard)
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


# --- purge_host ---


@pytest.mark.integration
def test_purge_host_removes_reevaluations_and_findings() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                eid = (
                    await owner.execute(
                        text(
                            "INSERT INTO evidences ("
                            "assessment_id, execution_step_id, scan_job_id, kind, source, "
                            "masked_content, content_sha256, observed_at"
                            ") VALUES ("
                            ":aid, :sid, :jid, 'http_response', 'http_fetch', "
                            "'{}'::jsonb, :h, now()"
                            ") RETURNING id"
                        ),
                        {"aid": aid, "sid": sid, "jid": jid, "h": "0" * 64},
                    )
                ).scalar_one()
                rid = await _insert_reeval(
                    owner, aid=aid, sid=sid, jid=jid, seq=1, state="completed"
                )
                fid_init = (
                    await owner.execute(
                        text(
                            "INSERT INTO findings ("
                            "assessment_id, execution_step_id, cwe_id, title, description, "
                            "verdict, confidence, cvss, environmental_risk, updated_at"
                            ") VALUES ("
                            ":aid, :sid, 'CWE-200', 'init', 'd', 'potential', "
                            "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now()"
                            ") RETURNING id"
                        ),
                        {"aid": aid, "sid": sid},
                    )
                ).scalar_one()
                fid_reeval = (
                    await owner.execute(
                        text(
                            "INSERT INTO findings ("
                            "assessment_id, execution_step_id, analysis_reevaluation_id, "
                            "cwe_id, title, description, verdict, confidence, cvss, "
                            "environmental_risk, updated_at"
                            ") VALUES ("
                            ":aid, :sid, :rid, 'CWE-200', 'reeval', 'd', 'confirmed', "
                            "'{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now()"
                            ") RETURNING id"
                        ),
                        {"aid": aid, "sid": sid, "rid": rid},
                    )
                ).scalar_one()
                for fid in (fid_init, fid_reeval):
                    await owner.execute(
                        text(
                            "INSERT INTO finding_evidences (finding_id, evidence_id, role) "
                            "VALUES (:f, :e, 'primary')"
                        ),
                        {"f": fid, "e": eid},
                    )
                await owner.commit()

                await purge_host(owner, host)

                for table in (
                    "analysis_reevaluations",
                    "findings",
                    "evidences",
                    "execution_steps",
                ):
                    cnt = (
                        await owner.execute(
                            text(f"SELECT count(*) FROM {table} WHERE assessment_id = :aid"),
                            {"aid": aid},
                        )
                    ).scalar_one()
                    assert cnt == 0, (table, cnt)
                job_cnt = (
                    await owner.execute(
                        text("SELECT count(*) FROM scan_jobs WHERE id = :jid"),
                        {"jid": jid},
                    )
                ).scalar_one()
                assert job_cnt == 0
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)
