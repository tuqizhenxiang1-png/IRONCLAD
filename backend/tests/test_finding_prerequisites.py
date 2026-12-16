"""Stage 10a の前提整備（capability・gate 列・worker RLS・reference seed）。"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError, ProgrammingError

from app.core.config import get_settings
from app.core.org_context import set_org_context
from app.services.assessment_service import create_assessment
from app.services.evidence_service import record_evidence
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)

_SEEDS = [
    "CWE-693",
    "CWE-200",
    "CWE-16",
    "CWE-79",
    "CWE-89",
]


def _sqlstate(exc: BaseException) -> str:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    return str(
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
        or ""
    )


async def _assessment(host: str, organization_id: uuid.UUID | None = None) -> str:
    org_id = organization_id or get_settings().organization_id
    assert org_id is not None
    async with pg_session() as owner:
        created = await create_assessment(
            owner,
            organization_id=org_id,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="validate",
            autonomy_level="Lv1",
            scope=build_scope(host).to_json_dict(),
            budget={"cost": 10},
        )
    return str(created.id)


async def _evidence(assessment_id: str) -> str:
    async with pg_session() as owner:
        evidence = await record_evidence(
            owner,
            assessment_id=uuid.UUID(assessment_id),
            kind="http_response",
            source="http_adapter",
            payload={"status_code": 200},
        )
        await owner.commit()
    return str(evidence.id)


async def _finding(session: Any, assessment_id: str) -> uuid.UUID:
    return (
        await session.execute(
            text(
                "INSERT INTO findings (assessment_id, title, description, verdict, "
                "confidence, cvss, environmental_risk, updated_at) VALUES "
                "(:a, 't', 'd', 'potential', '{}'::jsonb, '{}'::jsonb, '{}'::jsonb, now()) "
                "RETURNING id"
            ),
            {"a": assessment_id},
        )
    ).scalar_one()


async def _cleanup(host: str, assessment_id: str) -> None:
    async with pg_session() as owner:
        await owner.execute(
            text(
                "DELETE FROM finding_evidences WHERE finding_id IN "
                "(SELECT id FROM findings WHERE assessment_id = :a)"
            ),
            {"a": assessment_id},
        )
        await owner.execute(
            text("DELETE FROM findings WHERE assessment_id = :a"), {"a": assessment_id}
        )
        await owner.execute(
            text("DELETE FROM evidences WHERE assessment_id = :a"), {"a": assessment_id}
        )
        await owner.execute(
            text("DELETE FROM execution_steps WHERE assessment_id = :a"),
            {"a": assessment_id},
        )
        await purge_host(owner, host)
        await owner.execute(
            text("DELETE FROM assessments WHERE id = :a"), {"a": assessment_id}
        )
        await owner.commit()


# --- Capability ---


@pytest.mark.integration
def test_capability_default_is_none_and_values_allowed() -> None:
    async def scenario() -> None:
        async with pg_session() as owner:
            tool_id = f"tmp-{uuid.uuid4().hex[:8]}"
            await owner.execute(
                text(
                    "INSERT INTO tool_registry (tool_id, name, version, operation_tier, "
                    "input_schema, output_schema, timeout_ms, retry_max, idempotent, "
                    "resource_limits, risk_notes, llm_visible, enabled, cost_upper_bound) "
                    "VALUES (:t, 'n', '1', 1, '{}'::jsonb, '{}'::jsonb, 1000, 0, true, "
                    "'{}'::jsonb, 'r', false, false, 0)"
                ),
                {"t": tool_id},
            )
            stored = (
                await owner.execute(
                    text(
                        "SELECT required_validation_capability FROM tool_registry "
                        "WHERE tool_id = :t"
                    ),
                    {"t": tool_id},
                )
            ).scalar_one()
            assert stored == "none"

            for value in ("passive", "active", "none"):
                await owner.execute(
                    text(
                        "UPDATE tool_registry SET required_validation_capability = :v "
                        "WHERE tool_id = :t"
                    ),
                    {"v": value, "t": tool_id},
                )
            await owner.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_capability_rejects_unknown_value() -> None:
    async def scenario() -> None:
        async with pg_session() as owner:
            with pytest.raises(IntegrityError):
                await owner.execute(
                    text(
                        "UPDATE tool_registry SET required_validation_capability = 'x' "
                        "WHERE tool_id = 'http_fetch'"
                    )
                )
            await owner.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_http_fetch_is_passive() -> None:
    async def scenario() -> None:
        async with pg_session() as owner:
            value = (
                await owner.execute(
                    text(
                        "SELECT required_validation_capability FROM tool_registry "
                        "WHERE tool_id = 'http_fetch'"
                    )
                )
            ).scalar_one()
            assert value == "passive"

    run_pg(scenario)


# --- execution_steps ---


async def _step(owner: Any, assessment_id: str, **over: Any) -> None:
    await owner.execute(
        text(
            "INSERT INTO execution_steps (assessment_id, step_index, tool_id, "
            "proposal_hash, tool_input, tier, scope_version, updated_at, "
            "gate_decision, execution_status) VALUES "
            "(:a, 1, 'http_fetch', :h, '{}'::jsonb, 1, 1, now(), :g, :s)"
        ),
        {
            "a": assessment_id,
            "h": uuid.uuid4().hex,
            "g": over.get("gate_decision"),
            "s": over.get("execution_status"),
        },
    )


@pytest.mark.integration
def test_execution_step_gate_and_status_checks() -> None:
    host = new_host()

    async def scenario() -> None:
        assessment_id = await _assessment(host)
        try:
            async with pg_session() as owner:
                for gate in ("allowed", "approval_required", "rejected"):
                    await _step(
                        owner,
                        assessment_id,
                        gate_decision=gate,
                        execution_status="success",
                    )
                for status in ("success", "partial", "timeout", "cancelled", "error"):
                    await _step(
                        owner,
                        assessment_id,
                        gate_decision="allowed",
                        execution_status=status,
                    )
                await _step(owner, assessment_id)  # 両方 NULL 可
                await owner.commit()

                with pytest.raises(IntegrityError):
                    await _step(owner, assessment_id, gate_decision="bogus")
                await owner.rollback()

                with pytest.raises(IntegrityError):
                    await _step(owner, assessment_id, execution_status="bogus")
                await owner.rollback()
        finally:
            await _cleanup(host, assessment_id)

    run_pg(scenario)


# --- findings / finding_evidences / kb_records / 権限 ---


@pytest.mark.integration
def test_worker_reads_findings_across_orgs_while_web_is_scoped() -> None:
    host_own = new_host()
    host_other = new_host()
    own_org = get_settings().organization_id
    assert own_org is not None
    other_org = uuid.uuid4()
    assert other_org != own_org

    async def scenario() -> None:
        own_assessment = await _assessment(host_own, own_org)
        other_assessment = await _assessment(host_other, other_org)
        try:
            async with role_session("app_worker") as worker:
                own_finding = await _finding(worker, own_assessment)
                other_finding = await _finding(worker, other_assessment)
                await worker.commit()

            ids = [own_finding, other_finding]

            # app_worker はクロステナントで両方読める
            async with role_session("app_worker") as worker:
                seen = set(
                    (
                        await worker.execute(
                            text("SELECT id FROM findings WHERE id = ANY(:ids)"),
                            {"ids": ids},
                        )
                    ).scalars()
                )
            assert seen == set(ids)

            # app_web は自組織のみ
            async with role_session("app_web") as web:
                await set_org_context(web, own_org)
                visible = set(
                    (
                        await web.execute(
                            text("SELECT id FROM findings WHERE id = ANY(:ids)"),
                            {"ids": ids},
                        )
                    ).scalars()
                )
            assert visible == {own_finding}
        finally:
            await _cleanup(host_own, own_assessment)
            await _cleanup(host_other, other_assessment)

    run_pg(scenario)


@pytest.mark.integration
def test_finding_evidences_rejects_cross_assessment_pair() -> None:
    host_a = new_host()
    host_b = new_host()

    async def scenario() -> None:
        a = await _assessment(host_a)
        b = await _assessment(host_b)
        try:
            evidence_a = await _evidence(a)
            evidence_b = await _evidence(b)

            async with role_session("app_worker") as worker:
                finding_a = await _finding(worker, a)
                await worker.execute(
                    text(
                        "INSERT INTO finding_evidences (finding_id, evidence_id, role) "
                        "VALUES (:f, :e, 'primary')"
                    ),
                    {"f": finding_a, "e": evidence_a},
                )
                await worker.commit()

            # 異 Assessment のペアは RLS WITH CHECK により 42501 で拒否される
            async with role_session("app_worker") as worker:
                with pytest.raises(ProgrammingError) as excinfo:
                    await worker.execute(
                        text(
                            "INSERT INTO finding_evidences (finding_id, evidence_id, role) "
                            "VALUES (:f, :e, 'primary')"
                        ),
                        {"f": finding_a, "e": evidence_b},
                    )
                assert _sqlstate(excinfo.value) == "42501"
                await worker.rollback()
        finally:
            await _cleanup(host_a, a)
            await _cleanup(host_b, b)

    run_pg(scenario)


@pytest.mark.integration
def test_kb_reference_visible_but_other_layers_hidden() -> None:
    host = new_host()

    async def scenario() -> None:
        assessment_id = await _assessment(host)
        try:
            async with pg_session() as owner:
                for layer, aid in (
                    ("historical", assessment_id),
                    ("current_assessment", assessment_id),
                ):
                    await owner.execute(
                        text(
                            "INSERT INTO kb_records (layer, assessment_id, source, target, "
                            "summary, payload, observed_at, collected_at) VALUES "
                            "(:l, :a, 'x', 'y', 'z', '{}'::jsonb, now(), now())"
                        ),
                        {"l": layer, "a": aid},
                    )
                await owner.commit()

            async with role_session("app_worker") as worker:
                refs = (
                    await worker.execute(
                        text("SELECT count(*) FROM kb_records WHERE layer = 'reference'"),
                        {},
                    )
                ).scalar_one()
                others = (
                    await worker.execute(
                        text("SELECT count(*) FROM kb_records WHERE layer <> 'reference'"),
                        {},
                    )
                ).scalar_one()
            assert refs == 5
            assert others == 0
        finally:
            await _cleanup(host, assessment_id)

    run_pg(scenario)


@pytest.mark.integration
def test_worker_update_and_delete_denied() -> None:
    async def scenario() -> None:
        for stmt in (
            "UPDATE findings SET title = 'x'",
            "DELETE FROM findings",
            "UPDATE finding_evidences SET role = 'x'",
            "DELETE FROM finding_evidences",
        ):
            async with role_session("app_worker") as worker:
                with pytest.raises(ProgrammingError) as excinfo:
                    await worker.execute(text(stmt))
                assert _sqlstate(excinfo.value) == "42501"
                await worker.rollback()

    run_pg(scenario)


@pytest.mark.integration
def test_app_web_grants_unchanged() -> None:
    async def scenario() -> None:
        async with pg_session() as owner:
            rows = {
                (r[0], r[1])
                for r in (
                    await owner.execute(
                        text(
                            "SELECT grantee, privilege_type "
                            "FROM information_schema.role_table_grants "
                            "WHERE table_name = 'findings'"
                        )
                    )
                ).all()
            }
            assert ("app_web", "SELECT") in rows
            assert ("app_web", "INSERT") in rows
            assert ("app_web", "UPDATE") not in rows
            assert ("app_web", "DELETE") not in rows
            has = (
                await owner.execute(
                    text(
                        "SELECT has_table_privilege('app_worker','assessments','SELECT')"
                    ),
                    {},
                )
            ).scalar_one()
            assert has is False

    run_pg(scenario)


@pytest.mark.integration
def test_reference_seed_is_idempotent() -> None:
    async def scenario() -> None:
        async with pg_session() as owner:
            before = (
                await owner.execute(
                    text("SELECT count(*) FROM kb_records WHERE layer = 'reference'"),
                    {},
                )
            ).scalar_one()
            await owner.execute(
                text(
                    "INSERT INTO kb_records (layer, assessment_id, source, target, summary, "
                    "payload, observed_at, collected_at) VALUES "
                    "('reference', NULL, 'CWE', 'CWE-693', 'Protection Mechanism Failure', "
                    "'{}'::jsonb, now(), now()) "
                    "ON CONFLICT (source, target) WHERE layer = 'reference' DO NOTHING"
                )
            )
            after = (
                await owner.execute(
                    text("SELECT count(*) FROM kb_records WHERE layer = 'reference'"),
                    {},
                )
            ).scalar_one()
            targets = sorted(
                (
                    await owner.execute(
                        text(
                            "SELECT target FROM kb_records WHERE layer = 'reference' "
                            "AND source = 'CWE'"
                        )
                    )
                ).scalars().all()
            )
            assert before == after == 5
            assert targets == sorted(_SEEDS)
            await owner.rollback()

    run_pg(scenario)
