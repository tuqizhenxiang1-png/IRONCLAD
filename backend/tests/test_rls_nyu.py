"""NYU Phase 1 の RLS・権限の実効性。実 DB が必要。"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.models.assessment import Assessment
from tests.conftest import pg_session, role_session, run_pg

_OWN = uuid.uuid4()
_OTHER = uuid.uuid4()
_TOOL = f"test.rls.{uuid.uuid4().hex[:8]}"

_ORG = "nullif(current_setting('app.current_org', true), '')::uuid"


async def _org(session, org: uuid.UUID) -> None:
    await session.execute(
        text("select set_config('app.current_org', :o, true)"), {"o": str(org)}
    )


async def _count(session, table: str, where: str = "", params: dict | None = None) -> int:
    sql = f"select count(*) from {table}" + (f" where {where}" if where else "")
    return (await session.execute(text(sql), params or {})).scalar_one()


async def _graph(session, org: uuid.UUID) -> dict[str, uuid.UUID]:
    """assessment と各依存テーブルの行を1つずつ作る。"""
    await session.execute(
        text(
            "insert into tool_registry"
            " (tool_id, name, version, operation_tier, input_schema, output_schema,"
            "  timeout_ms, retry_max, idempotent, resource_limits)"
            " values (:t,'t','1',0,'{}'::jsonb,'{}'::jsonb,1000,0,true,'{}'::jsonb)"
            " on conflict (tool_id) do nothing"
        ),
        {"t": _TOOL},
    )
    assessment = Assessment(
        organization_id=org,
        owner_id=uuid.uuid4(),
        target_url=f"https://{uuid.uuid4().hex[:8]}.example.com/",
        mode="monitor",
        autonomy_level="Lv0",
        scope={},
        budget={},
        updated_at=datetime.now(UTC),
    )
    session.add(assessment)
    await session.flush()
    a = assessment.id

    ids: dict[str, uuid.UUID] = {"assessment": a}
    request_id = (
        await session.execute(
            text(
                "insert into scope_expansion_requests"
                " (assessment_id, requested_by, proposed_scope, reason,"
                "  scope_version_from, scope_version_to)"
                " values (:a,'llm','{}'::jsonb,'r',1,2) returning id"
            ),
            {"a": a},
        )
    ).scalar_one()
    ids["request"] = request_id
    ids["approval"] = (
        await session.execute(
            text(
                "insert into approvals (request_id, approver_id, decision, decided_at)"
                " values (:r, :u, 'approved', now()) returning id"
            ),
            {"r": request_id, "u": uuid.uuid4()},
        )
    ).scalar_one()
    step_id = (
        await session.execute(
            text(
                "insert into execution_steps"
                " (assessment_id, step_index, tool_id, proposal_hash, tool_input,"
                "  tier, scope_version, updated_at)"
                " values (:a,1,:t,'h','{}'::jsonb,0,1,now()) returning id"
            ),
            {"a": a, "t": _TOOL},
        )
    ).scalar_one()
    ids["step"] = step_id
    evidence_id = (
        await session.execute(
            text(
                "insert into evidences"
                " (assessment_id, execution_step_id, kind, source, masked_content,"
                "  content_sha256, observed_at)"
                " values (:a,:s,'response','http','{}'::jsonb,:h,now()) returning id"
            ),
            {"a": a, "s": step_id, "h": "0" * 64},
        )
    ).scalar_one()
    ids["evidence"] = evidence_id
    finding_id = (
        await session.execute(
            text(
                "insert into findings"
                " (assessment_id, title, description, verdict, confidence, cvss,"
                "  environmental_risk, updated_at)"
                " values (:a,'t','d','potential','{}'::jsonb,'{}'::jsonb,'{}'::jsonb,now())"
                " returning id"
            ),
            {"a": a},
        )
    ).scalar_one()
    ids["finding"] = finding_id
    await session.execute(
        text(
            "insert into finding_evidences (finding_id, evidence_id, role)"
            " values (:f,:e,'primary')"
        ),
        {"f": finding_id, "e": evidence_id},
    )
    ids["kb"] = (
        await session.execute(
            text(
                "insert into kb_records"
                " (layer, assessment_id, source, target, summary, payload,"
                "  observed_at, collected_at)"
                " values ('current_assessment',:a,'s','t','m','{}'::jsonb,now(),now())"
                " returning id"
            ),
            {"a": a},
        )
    ).scalar_one()
    ids["asset"] = (
        await session.execute(
            text(
                "insert into discovered_assets"
                " (assessment_id, host, scheme, port, discovered_by,"
                "  first_seen_at, last_seen_at)"
                " values (:a,'h.example.com','https',443,'t',now(),now()) returning id"
            ),
            {"a": a},
        )
    ).scalar_one()
    return ids


async def _drop(session, ids: dict[str, uuid.UUID]) -> None:
    a = ids["assessment"]
    for statement in (
        "delete from finding_evidences where finding_id in (select id from findings where assessment_id = :a)",
        "delete from evidences where assessment_id = :a",
        "delete from execution_steps where assessment_id = :a",
        "delete from findings where assessment_id = :a",
        "delete from approvals where request_id in (select id from scope_expansion_requests where assessment_id = :a)",
        "delete from scope_expansion_requests where assessment_id = :a",
        "delete from kb_records where assessment_id = :a",
        "delete from discovered_assets where assessment_id = :a",
        "delete from assessments where id = :a",
    ):
        await session.execute(text(statement), {"a": a})


@pytest.mark.integration
def test_app_web_sees_only_own_org_and_reference_kb() -> None:
    """E-3: 自組織のみ可視。reference 層は他組織からも可視。"""

    async def scenario() -> None:
        own = other = None
        reference_id = None
        try:
            async with pg_session() as owner:
                own = await _graph(owner, _OWN)
                other = await _graph(owner, _OTHER)
                reference_id = (
                    await owner.execute(
                        text(
                            "insert into kb_records"
                            " (layer, source, target, summary, payload, observed_at, collected_at)"
                            " values ('reference','s','t','m','{}'::jsonb,now(),now())"
                            " returning id"
                        )
                    )
                ).scalar_one()
                await owner.commit()

            async with role_session("app_web") as web:
                await _org(web, _OWN)
                a = own["assessment"]
                assert await _count(web, "assessments", "id = :a", {"a": a}) == 1
                assert await _count(web, "assessments") == 1
                for table, column in (
                    ("scope_expansion_requests", "assessment_id"),
                    ("execution_steps", "assessment_id"),
                    ("evidences", "assessment_id"),
                    ("findings", "assessment_id"),
                    ("kb_records", "assessment_id"),
                    ("discovered_assets", "assessment_id"),
                ):
                    assert await _count(web, table, f"{column} = :a", {"a": a}) == 1
                assert await _count(
                    web, "finding_evidences", "finding_id = :f", {"f": own["finding"]}
                ) == 1
                assert await _count(
                    web, "approvals", "request_id = :r", {"r": own["request"]}
                ) == 1
                assert await _count(web, "kb_records", "id = :i", {"i": reference_id}) == 1
                await web.rollback()
        finally:
            async with pg_session() as owner:
                for ids in (own, other):
                    if ids is not None:
                        await _drop(owner, ids)
                if reference_id is not None:
                    await owner.execute(
                        text("delete from kb_records where id = :i"), {"i": reference_id}
                    )
                await owner.execute(
                    text("delete from tool_registry where tool_id = :t"), {"t": _TOOL}
                )
                await owner.commit()

    run_pg(scenario)


@pytest.mark.integration
def test_reference_layer_requires_null_assessment() -> None:
    """E-4: reference に assessment_id を入れると CHECK 違反。"""

    async def scenario() -> None:
        own = None
        try:
            async with pg_session() as owner:
                own = await _graph(owner, _OWN)
                await owner.commit()

            async with pg_session() as owner:
                with pytest.raises(IntegrityError):
                    await owner.execute(
                        text(
                            "insert into kb_records"
                            " (layer, assessment_id, source, target, summary, payload,"
                            "  observed_at, collected_at)"
                            " values ('reference',:a,'s','t','m','{}'::jsonb,now(),now())"
                        ),
                        {"a": own["assessment"]},
                    )
                await owner.rollback()
        finally:
            async with pg_session() as owner:
                if own is not None:
                    await _drop(owner, own)
                await owner.execute(
                    text("delete from tool_registry where tool_id = :t"), {"t": _TOOL}
                )
                await owner.commit()

    run_pg(scenario)


@pytest.mark.integration
def test_app_worker_updates_only_state() -> None:
    """E-5: state は更新でき、他列は permission denied で不変。"""

    async def scenario() -> None:
        own = None
        try:
            async with pg_session() as owner:
                own = await _graph(owner, _OWN)
                await owner.commit()

            step = own["step"]
            async with role_session("app_worker") as worker:
                await worker.execute(
                    text("update execution_steps set state = 'running' where id = :i"),
                    {"i": step},
                )
                await worker.commit()

            async with pg_session() as owner:
                assert (
                    await owner.execute(
                        text("select state from execution_steps where id = :i"),
                        {"i": step},
                    )
                ).scalar_one() == "running"

            for column, value in (
                ("assessment_id", "gen_random_uuid()"),
                ("tool_input", "jsonb_build_object('x', 1)"),
                ("tier", "1"),
            ):
                async with role_session("app_worker") as worker:
                    with pytest.raises(DBAPIError, match="permission denied"):
                        await worker.execute(
                            text(f"update execution_steps set {column} = {value} where id = :i"),
                            {"i": step},
                        )
                    await worker.rollback()

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "select assessment_id, tool_input, tier from execution_steps"
                            " where id = :i"
                        ),
                        {"i": step},
                    )
                ).one()
                assert row[0] == own["assessment"]
                assert row[1] == {}
                assert row[2] == 0
        finally:
            async with pg_session() as owner:
                if own is not None:
                    await _drop(owner, own)
                await owner.execute(
                    text("delete from tool_registry where tool_id = :t"), {"t": _TOOL}
                )
                await owner.commit()

    run_pg(scenario)


@pytest.mark.integration
def test_app_worker_has_no_table_level_update() -> None:
    """E-6: テーブル単位 UPDATE 無し、app_worker 16 列・app_web 5 列以外に UPDATE 権限が無いこと。"""
    allowed_cols = (
        "state",
        "updated_at",
        "started_at",
        "finished_at",
        "ticket_id",
        "result_summary",
        "error_code",
        "gate_decision",
        "execution_status",
        "gate_reason",
        "achieved_capability",
        "analysis_state",
        "analysis_attempts",
        "analysis_attempt_id",
        "analysis_started_at",
        "analysis_finished_at",
    )
    web_allowed_cols = (
        "state",
        "gate_decision",
        "gate_reason",
        "finished_at",
        "updated_at",
    )
    denied_cols = (
        "id",
        "assessment_id",
        "scan_job_id",
        "step_index",
        "tool_id",
        "proposal_hash",
        "tool_input",
        "tier",
        "scope_version",
        "scope_snapshot",
        "created_at",
        "tool_version",
    )

    async def scenario() -> None:
        async with pg_session() as owner:
            assert (
                await owner.execute(
                    text("select has_table_privilege('app_worker','execution_steps','UPDATE')")
                )
            ).scalar_one() is False
            assert (
                await owner.execute(
                    text("select has_table_privilege('app_web','execution_steps','UPDATE')")
                )
            ).scalar_one() is False
            granted_actual = (
                await owner.execute(
                    text(
                        "select c from unnest(CAST(:cols AS text[])) as c"
                        " where has_column_privilege('app_worker','execution_steps',c,'UPDATE')"
                    ),
                    {"cols": list(allowed_cols)},
                )
            ).scalars().all()
            assert set(granted_actual) == set(allowed_cols)
            others = (
                await owner.execute(
                    text(
                        "select c from unnest(CAST(:cols AS text[])) as c"
                        " where has_column_privilege('app_worker','execution_steps',c,'UPDATE')"
                    ),
                    {"cols": list(denied_cols)},
                )
            ).scalars().all()
            assert others == []
            table_grants = (
                await owner.execute(
                    text(
                        "select grantee from information_schema.role_table_grants"
                        " where table_name = 'execution_steps' and privilege_type = 'UPDATE'"
                        " and grantee <> 'postgres'"
                    )
                )
            ).scalars().all()
            assert table_grants == []
            column_grants = (
                await owner.execute(
                    text(
                        "select grantee, column_name from information_schema.role_column_grants"
                        " where table_name = 'execution_steps' and privilege_type = 'UPDATE'"
                        " and grantee <> 'postgres'"
                    )
                )
            ).all()
            expected_grants = {("app_worker", col) for col in allowed_cols} | {
                ("app_web", col) for col in web_allowed_cols
            }
            assert {tuple(row) for row in column_grants} == expected_grants
            await owner.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_analysis_reevaluations_column_update_grants() -> None:
    """analysis_reevaluations は表単位 UPDATE 無し、worker 7 列・web 6 列のみ許可。"""
    worker_allowed_cols = (
        "state",
        "attempts",
        "attempt_id",
        "started_at",
        "finished_at",
        "error_reason",
        "updated_at",
    )
    web_allowed_cols = (
        "state",
        "cancelled_by",
        "cancelled_at",
        "cancel_reason",
        "finished_at",
        "updated_at",
    )
    immutable_cols = (
        "id",
        "assessment_id",
        "execution_step_id",
        "scan_job_id",
        "reevaluation_seq",
        "requested_by",
        "reason",
        "request_id",
        "source_scope_version",
        "source_scope_snapshot",
        "requested_scope_version",
        "requested_scope_origin",
        "requested_scope_snapshot",
        "requested_scope_hash",
        "created_at",
    )

    async def scenario() -> None:
        async with pg_session() as owner:
            for role in ("app_worker", "app_web"):
                assert (
                    await owner.execute(
                        text(
                            "select has_table_privilege(:r, 'analysis_reevaluations', 'UPDATE')"
                        ),
                        {"r": role},
                    )
                ).scalar_one() is False
                assert (
                    await owner.execute(
                        text(
                            "select has_table_privilege(:r, 'analysis_reevaluations', 'DELETE')"
                        ),
                        {"r": role},
                    )
                ).scalar_one() is False
            assert (
                await owner.execute(
                    text(
                        "select has_table_privilege('app_worker', 'analysis_reevaluations', 'INSERT')"
                    )
                )
            ).scalar_one() is False

            for role, denied in (
                ("app_worker", immutable_cols + ("cancelled_by", "cancelled_at", "cancel_reason")),
                ("app_web", immutable_cols + ("attempts", "attempt_id", "started_at", "error_reason")),
            ):
                bad = (
                    await owner.execute(
                        text(
                            "select c from unnest(CAST(:cols AS text[])) as c"
                            " where has_column_privilege(:r, 'analysis_reevaluations', c, 'UPDATE')"
                        ),
                        {"r": role, "cols": list(denied)},
                    )
                ).scalars().all()
                assert bad == [], (role, bad)

            column_grants = (
                await owner.execute(
                    text(
                        "select grantee, column_name from information_schema.role_column_grants"
                        " where table_name = 'analysis_reevaluations' and privilege_type = 'UPDATE'"
                        " and grantee <> 'postgres'"
                    )
                )
            ).all()
            expected = {("app_worker", c) for c in worker_allowed_cols} | {
                ("app_web", c) for c in web_allowed_cols
            }
            assert {tuple(row) for row in column_grants} == expected

            # 複合制約・トリガの存在確認
            constraints = set(
                (
                    await owner.execute(
                        text(
                            "select conname from pg_constraint "
                            "where conname in ("
                            "'uq_execution_steps_id_assessment_job',"
                            "'fk_analysis_reevaluations_step_assessment_job',"
                            "'uq_analysis_reevaluations_id_step_assessment',"
                            "'ck_findings_reevaluation_requires_step',"
                            "'fk_findings_reevaluation_step_assessment'"
                            ")"
                        )
                    )
                ).scalars().all()
            )
            assert constraints == {
                "uq_execution_steps_id_assessment_job",
                "fk_analysis_reevaluations_step_assessment_job",
                "uq_analysis_reevaluations_id_step_assessment",
                "ck_findings_reevaluation_requires_step",
                "fk_findings_reevaluation_step_assessment",
            }
            trig = (
                await owner.execute(
                    text(
                        "select count(*) from pg_trigger "
                        "where tgname = 'trg_analysis_reevaluations_web_stamp' "
                        "and not tgisinternal"
                    )
                )
            ).scalar_one()
            assert trig == 1
            await owner.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_app_readonly_is_denied_on_new_tables() -> None:
    """E-7: 新規テーブルすべてで permission denied。"""

    tables = (
        "tool_registry", "assessments", "scope_expansion_requests", "approvals",
        "execution_steps", "evidences", "findings", "finding_evidences",
        "kb_records", "discovered_assets", "analysis_reevaluations",
    )

    async def scenario() -> None:
        for table in tables:
            async with role_session("app_readonly") as readonly:
                with pytest.raises(DBAPIError, match="permission denied"):
                    await readonly.execute(text(f"select count(*) from {table}"))
                await readonly.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_standard_roles_have_no_ddl_privileges() -> None:
    """Supabase 標準ロールに DDL 系の余剰権限が付いていない。"""

    async def scenario() -> None:
        async with pg_session() as s:
            for table in ("public.assessments", "public.analysis_reevaluations"):
                for role in ("anon", "authenticated", "service_role"):
                    for priv in ("TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"):
                        allowed = await s.scalar(
                            text(
                                "SELECT has_table_privilege(:r, :t, :p)"
                            ),
                            {"r": role, "t": table, "p": priv},
                        )
                        assert allowed is False, (table, role, priv)

    run_pg(scenario)
