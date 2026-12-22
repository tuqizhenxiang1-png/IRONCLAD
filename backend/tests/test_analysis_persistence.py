"""Stage 10e-2a: analysis_* 列・findings 重複排除キー・analysis_failed・purge_host の統合テスト。"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from app.core.config import get_settings
from app.core.org_context import set_org_context
from app.services.assessment_service import create_assessment
from app.services.event_service import append_event
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)

_INSERT = text(
    "INSERT INTO findings (assessment_id, title, description, verdict, "
    "execution_step_id, cwe_id, confidence, cvss, environmental_risk, updated_at) "
    "VALUES (:aid, 't', 'd', 'potential', :sid, :cwe, '{}'::jsonb, '{}'::jsonb, "
    "'{}'::jsonb, now()) "
    "ON CONFLICT (execution_step_id, cwe_id) "
    "WHERE execution_step_id IS NOT NULL AND cwe_id IS NOT NULL "
    "AND analysis_reevaluation_id IS NULL DO NOTHING "
    "RETURNING id"
)


def _sqlstate(exc: IntegrityError) -> str | None:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    return (
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
    )


async def _seed_step(host: str) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
    """assessment + scan_job + execution_step を作成し (org_id, aid, job_id, step_id) を返す。"""
    org_id = get_settings().organization_id or uuid.uuid4()
    scope = build_scope(host)
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=org_id,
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
            organization_id=org_id,
            assessment_id=assessment.id,
            commit=False,
        )
        step_id = (
            await owner.execute(
                text(
                    "INSERT INTO execution_steps ("
                    "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                    "tool_input, tier, scope_version, state, updated_at, "
                    "gate_decision, gate_reason, tool_version, achieved_capability"
                    ") VALUES ("
                    ":aid, :jid, 1, 'http_fetch', :ph, '{}'::jsonb, 1, 1, "
                    "'succeeded', now(), 'allowed', 'ok', '1', 'passive'"
                    ") RETURNING id"
                ),
                {"aid": assessment.id, "jid": job.id, "ph": "a" * 64},
            )
        ).scalar_one()
        await owner.commit()
    return org_id, assessment.id, job.id, step_id


async def _cleanup(host: str, aid: uuid.UUID | None) -> None:
    async with pg_session() as owner:
        if aid is not None:
            await owner.execute(
                text(
                    "DELETE FROM finding_evidences WHERE finding_id IN "
                    "(SELECT id FROM findings WHERE assessment_id = :aid)"
                ),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM findings WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM evidences WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.execute(
                text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
                {"aid": aid},
            )
            await owner.commit()
        await purge_host(owner, host)
        if aid is not None:
            await owner.execute(
                text("DELETE FROM assessments WHERE id = :aid"),
                {"aid": aid},
            )
            await owner.commit()


@pytest.mark.integration
def test_execution_steps_analysis_defaults_on_insert() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT analysis_state, analysis_attempts, analysis_attempt_id, "
                            "       analysis_started_at, analysis_finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": sid},
                    )
                ).one()
            assert row == (None, 0, None, None, None)
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_execution_steps_analysis_state_valid_values() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                for state in ("pending", "running", "done", "failed", "skipped"):
                    await owner.execute(
                        text(
                            "UPDATE execution_steps SET analysis_state = :st "
                            "WHERE id = :sid"
                        ),
                        {"st": state, "sid": sid},
                    )
                await owner.commit()
                final = (
                    await owner.execute(
                        text("SELECT analysis_state FROM execution_steps WHERE id = :sid"),
                        {"sid": sid},
                    )
                ).scalar_one()
            assert final == "skipped"
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_execution_steps_analysis_state_invalid_rejected() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                with pytest.raises(IntegrityError):
                    await owner.execute(
                        text(
                            "UPDATE execution_steps SET analysis_state = 'bogus' "
                            "WHERE id = :sid"
                        ),
                        {"sid": sid},
                    )
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_execution_steps_analysis_attempts_bounds() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                for ok_val in (0, 3):
                    await owner.execute(
                        text(
                            "UPDATE execution_steps SET analysis_attempts = :v "
                            "WHERE id = :sid"
                        ),
                        {"v": ok_val, "sid": sid},
                    )
                await owner.commit()
                val = (
                    await owner.execute(
                        text(
                            "SELECT analysis_attempts FROM execution_steps "
                            "WHERE id = :sid"
                        ),
                        {"sid": sid},
                    )
                ).scalar_one()
            assert val == 3
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize("bad_val", [-1, 4])
def test_analysis_attempts_rejects_out_of_bounds(bad_val: int) -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                with pytest.raises(IntegrityError) as exc_info:
                    await owner.execute(
                        text(
                            "UPDATE execution_steps SET analysis_attempts = :v "
                            "WHERE id = :sid"
                        ),
                        {"v": bad_val, "sid": sid},
                    )
                assert _sqlstate(exc_info.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_analysis_attempt_id_is_uuid_nullable() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            async with pg_session() as owner:
                col = (
                    await owner.execute(
                        text(
                            "SELECT data_type, is_nullable "
                            "FROM information_schema.columns "
                            "WHERE table_name = 'execution_steps' "
                            "AND column_name = 'analysis_attempt_id'"
                        )
                    )
                ).one()
            assert col == ("uuid", "YES")

            _org, aid, jid, _sid = await _seed_step(host)
            async with pg_session() as owner:
                inserted = (
                    await owner.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, state, updated_at, "
                            "gate_decision, gate_reason, tool_version, achieved_capability, "
                            "analysis_attempt_id"
                            ") VALUES ("
                            ":aid, :jid, 2, 'http_fetch', :ph, '{}'::jsonb, 1, 1, "
                            "'succeeded', now(), 'allowed', 'ok', '1', 'passive', NULL"
                            ") RETURNING analysis_attempt_id"
                        ),
                        {"aid": aid, "jid": jid, "ph": "b" * 64},
                    )
                ).scalar_one()
                await owner.commit()
            assert inserted is None
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_execution_steps_analysis_pending_partial_index_exists() -> None:
    async def scenario() -> None:
        async with pg_session() as owner:
            indexdef = (
                await owner.execute(
                    text(
                        "SELECT indexdef FROM pg_indexes "
                        "WHERE tablename = 'execution_steps' "
                        "AND indexname = 'ix_execution_steps_analysis_pending'"
                    )
                )
            ).scalar_one()
        assert "WHERE" in indexdef
        assert "pending" in indexdef
        assert "running" in indexdef

    run_pg(scenario)


@pytest.mark.integration
def test_app_worker_can_update_all_five_analysis_columns() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            attempt_id = uuid.uuid4()
            async with role_session("app_worker") as worker:
                await worker.execute(
                    text(
                        "UPDATE execution_steps "
                        "SET analysis_state = 'running', "
                        "    analysis_attempts = 1, "
                        "    analysis_attempt_id = :att, "
                        "    analysis_started_at = now(), "
                        "    analysis_finished_at = now() "
                        "WHERE id = :sid"
                    ),
                    {"att": attempt_id, "sid": sid},
                )
                await worker.commit()
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT analysis_state, analysis_attempts, analysis_attempt_id, "
                            "       analysis_started_at, analysis_finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": sid},
                    )
                ).one()
            assert row[0] == "running"
            assert row[1] == 1
            assert row[2] == attempt_id
            assert row[3] is not None
            assert row[4] is not None
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_app_web_cannot_update_analysis_columns() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            org_id, aid, _jid, sid = await _seed_step(host)
            async with role_session("app_web") as web:
                await set_org_context(web, org_id)
                with pytest.raises(ProgrammingError):
                    await web.execute(
                        text(
                            "UPDATE execution_steps SET analysis_state = 'pending' "
                            "WHERE id = :sid"
                        ),
                        {"sid": sid},
                    )
                await web.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_execution_step_fk_rejects_unknown_step() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, _sid = await _seed_step(host)
            async with pg_session() as owner:
                with pytest.raises(IntegrityError):
                    await owner.execute(
                        _INSERT,
                        {"aid": aid, "sid": uuid.uuid4(), "cwe": "CWE-79"},
                    )
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_execution_step_fk_restricts_step_delete() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-79"})
                await owner.commit()

            async with pg_session() as owner:
                with pytest.raises(IntegrityError):
                    await owner.execute(
                        text("DELETE FROM execution_steps WHERE id = :sid"),
                        {"sid": sid},
                    )
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_null_step_allows_duplicate_cwe() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, _sid = await _seed_step(host)
            async with pg_session() as owner:
                first = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": None, "cwe": "CWE-79"})
                ).first()
                second = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": None, "cwe": "CWE-79"})
                ).first()
                await owner.commit()
            assert first is not None
            assert second is not None
            assert first[0] != second[0]
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_null_cwe_allows_duplicate_step() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                first = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": None})
                ).first()
                second = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": None})
                ).first()
                await owner.commit()
            assert first is not None
            assert second is not None
            assert first[0] != second[0]
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_on_conflict_step_cwe_skips_duplicate() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                first = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-200"})
                ).first()
                second = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-200"})
                ).first()
                await owner.commit()
            assert first is not None
            assert second is None
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_on_conflict_leaves_single_row_for_step_cwe() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                first = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-16"})
                ).first()
                second = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-16"})
                ).first()
                await owner.commit()
                rows = (
                    await owner.execute(
                        text(
                            "SELECT id FROM findings "
                            "WHERE execution_step_id = :sid AND cwe_id = :cwe"
                        ),
                        {"sid": sid, "cwe": "CWE-16"},
                    )
                ).scalars().all()
            assert first is not None
            assert second is None
            assert rows == [first[0]]
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_findings_same_step_different_cwe_allowed() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, _jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                r1 = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-79"})
                ).first()
                r2 = (
                    await owner.execute(_INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-200"})
                ).first()
                await owner.commit()
            assert r1 is not None
            assert r2 is not None
            assert r1[0] != r2[0]
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_analysis_failed_event_accepted_by_db_check() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, _sid = await _seed_step(host)
            async with role_session("app_worker") as worker:
                await append_event(
                    worker,
                    job_id=jid,
                    event_type="analysis_failed",
                    actor="worker",
                    fence=0,
                    metadata={"stage": "analysis", "reason": "TIMEOUT", "attempts": 2},
                )
                await worker.commit()
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT event_type, metadata FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": jid},
                    )
                ).one()
            assert row == (
                "analysis_failed",
                {"stage": "analysis", "reason": "TIMEOUT", "attempts": 2},
            )
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_unknown_event_type_is_rejected() -> None:
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, _sid = await _seed_step(host)
            async with pg_session() as owner:
                with pytest.raises(IntegrityError) as exc_info:
                    await owner.execute(
                        text(
                            "INSERT INTO scan_job_events "
                            "(job_id, event_type, actor, fence, metadata) "
                            "VALUES (:jid, 'bogus', 'worker', 0, '{}'::jsonb)"
                        ),
                        {"jid": jid},
                    )
                assert _sqlstate(exc_info.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)


@pytest.mark.integration
def test_purge_host_keeps_null_step_finding_and_removes_link() -> None:
    """CASCADE は Finding 削除時のみ発火する。NULL-step の Finding が evidence を参照している場合に備え、finding_evidences の明示削除が必要。"""
    host = new_host()

    async def scenario() -> None:
        aid: uuid.UUID | None = None
        try:
            _org, aid, jid, sid = await _seed_step(host)
            async with pg_session() as owner:
                ev_id = (
                    await owner.execute(
                        text(
                            "INSERT INTO evidences ("
                            "assessment_id, execution_step_id, scan_job_id, kind, source, "
                            "masked_content, content_sha256, integrity_meta, observed_at"
                            ") VALUES ("
                            ":aid, :sid, :jid, 'http_response', 'http_adapter', "
                            "'{}'::jsonb, :sha, '{}'::jsonb, now()"
                            ") RETURNING id"
                        ),
                        {"aid": aid, "sid": sid, "jid": jid, "sha": "0" * 64},
                    )
                ).scalar_one()
                step_finding_id = (
                    await owner.execute(
                        _INSERT, {"aid": aid, "sid": sid, "cwe": "CWE-200"}
                    )
                ).scalar_one()
                null_finding_id = (
                    await owner.execute(
                        _INSERT, {"aid": aid, "sid": None, "cwe": "CWE-79"}
                    )
                ).scalar_one()
                for fid in (step_finding_id, null_finding_id):
                    await owner.execute(
                        text(
                            "INSERT INTO finding_evidences (finding_id, evidence_id, role) "
                            "VALUES (:fid, :eid, 'primary')"
                        ),
                        {"fid": fid, "eid": ev_id},
                    )
                await owner.commit()

            async with pg_session() as owner:
                await purge_host(owner, host)

            async with pg_session() as owner:
                step_f_cnt = (
                    await owner.execute(
                        text("SELECT count(*) FROM findings WHERE id = :id"),
                        {"id": step_finding_id},
                    )
                ).scalar_one()
                null_f_cnt = (
                    await owner.execute(
                        text("SELECT count(*) FROM findings WHERE id = :id"),
                        {"id": null_finding_id},
                    )
                ).scalar_one()
                link_cnt = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM finding_evidences "
                            "WHERE finding_id IN (:f1, :f2)"
                        ),
                        {"f1": step_finding_id, "f2": null_finding_id},
                    )
                ).scalar_one()
                ev_cnt = (
                    await owner.execute(
                        text("SELECT count(*) FROM evidences WHERE id = :id"),
                        {"id": ev_id},
                    )
                ).scalar_one()
            assert step_f_cnt == 0
            assert null_f_cnt == 1
            assert link_cnt == 0
            assert ev_cnt == 0
        finally:
            await _cleanup(host, aid)

    run_pg(scenario)
