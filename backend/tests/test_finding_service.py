"""Finding 評価サービス（Stage 10b）の単体・統合テスト。実 DB 必須。"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from pydantic import ValidationError
from sqlalchemy import text

from app.core.config import get_settings
from app.models.finding import FindingVerdict
from app.services import finding_service
from app.services.assessment_service import create_assessment
from app.services.event_metadata import ALLOWED_METADATA
from app.services.evidence_service import record_evidence
from app.services.finding_service import (
    CAPABILITY_LEVEL,
    AssessmentNotFound,
    FindingCandidate,
    ReasonCode,
    evaluate_finding,
)
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    role_session,
    run_pg,
)


async def _setup_env(
    *,
    gate_decision: str | None = "allowed",
    execution_status: str | None = "success",
    achieved_capability: str | None = None,
    tool_id: str = "http_fetch",
    with_job: bool = True,
    evidence_payloads: list[dict[str, Any]] | None = None,
    org_id: uuid.UUID | None = None,
) -> dict[str, Any]:
    """assessment -> (scan_job) -> execution_step -> evidences を構築する。"""
    host = new_host()
    resolved_org = org_id or get_settings().organization_id
    assert resolved_org is not None
    payloads = evidence_payloads or [{"status_code": 200, "body": "ok"}]

    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=resolved_org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="validate",
            autonomy_level="Lv1",
            scope=build_scope(host).to_json_dict(),
            budget={"cost": 100},
            commit=True,
        )
        job_id: uuid.UUID | None = None
        fence = 0
        if with_job:
            job = await create_job(
                owner,
                target_url=f"https://{host}/",
                scope=build_scope(host),
                profile="light",
                organization_id=resolved_org,
                assessment_id=assessment.id,
                commit=True,
            )
            job_id = job.id
            fence = job.fence

        step_id: uuid.UUID = (
            await owner.execute(
                text(
                    "INSERT INTO execution_steps ("
                    "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                    "tool_input, tier, scope_version, state, updated_at, "
                    "gate_decision, execution_status, achieved_capability"
                    ") VALUES ("
                    ":aid, :jid, 1, :tid, :ph, '{}'::jsonb, 1, 1, 'succeeded', now(), "
                    ":gd, :es, :ac"
                    ") RETURNING id"
                ),
                {
                    "aid": assessment.id,
                    "jid": job_id,
                    "tid": tool_id,
                    "ph": uuid.uuid4().hex,
                    "gd": gate_decision,
                    "es": execution_status,
                    "ac": achieved_capability,
                },
            )
        ).scalar_one()

        evidence_ids: list[uuid.UUID] = []
        for payload in payloads:
            ev = await record_evidence(
                owner,
                assessment_id=assessment.id,
                execution_step_id=step_id,
                scan_job_id=job_id,
                fence=fence if job_id is not None else None,
                kind="http_response",
                source="http_adapter",
                payload=payload,
            )
            evidence_ids.append(ev.id)
        await owner.commit()

    return {
        "host": host,
        "assessment_id": assessment.id,
        "job_id": job_id,
        "fence": fence,
        "step_id": step_id,
        "evidence_ids": evidence_ids,
    }


async def _cleanup_env(env: dict[str, Any], *, tool_id: str | None = None) -> None:
    aid = env["assessment_id"]
    host = env["host"]
    async with pg_session() as owner:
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
            text("DELETE FROM evidences WHERE assessment_id = :aid"), {"aid": aid}
        )
        await owner.execute(
            text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
            {"aid": aid},
        )
        await purge_host(owner, host)
        await owner.execute(
            text("DELETE FROM assessments WHERE id = :aid"), {"aid": aid}
        )
        if tool_id is not None:
            await owner.execute(
                text("DELETE FROM tool_registry WHERE tool_id = :tid"),
                {"tid": tool_id},
            )
        await owner.commit()


def _candidate(env: dict[str, Any], **over: Any) -> FindingCandidate:
    base: dict[str, Any] = {
        "assessment_id": env["assessment_id"],
        "title": "Missing security header",
        "description": "Strict-Transport-Security is absent.",
        "evidence_ids": list(env["evidence_ids"]),
        "execution_step_id": env["step_id"],
        "achieved_capability": "passive",
        "reference_ids": ["CWE-693"],
    }
    base.update(over)
    return FindingCandidate(**base)


# --- 1..4: 入力バリデーション（純単体） ---


def test_rejects_extra_field() -> None:
    with pytest.raises(ValidationError):
        FindingCandidate(
            assessment_id=uuid.uuid4(),
            title="t",
            description="d",
            evidence_ids=[uuid.uuid4()],
            execution_step_id=uuid.uuid4(),
            achieved_capability="passive",
            unknown_field="boom",  # type: ignore[call-arg]
        )


def test_rejects_empty_evidence() -> None:
    with pytest.raises(ValidationError):
        FindingCandidate(
            assessment_id=uuid.uuid4(),
            title="t",
            description="d",
            evidence_ids=[],
            execution_step_id=uuid.uuid4(),
            achieved_capability="passive",
        )


def test_rejects_duplicate_evidence() -> None:
    dup = uuid.uuid4()
    with pytest.raises(ValidationError, match="unique"):
        FindingCandidate(
            assessment_id=uuid.uuid4(),
            title="t",
            description="d",
            evidence_ids=[dup, dup],
            execution_step_id=uuid.uuid4(),
            achieved_capability="passive",
        )


def test_rejects_invalid_capability() -> None:
    with pytest.raises(ValidationError):
        FindingCandidate(
            assessment_id=uuid.uuid4(),
            title="t",
            description="d",
            evidence_ids=[uuid.uuid4()],
            execution_step_id=uuid.uuid4(),
            achieved_capability="invalid",  # type: ignore[arg-type]
        )


# --- 5..17: 判定パイプライン各分岐 ---


@pytest.mark.integration
def test_all_conditions_met_confirms() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            assert result.verdict == FindingVerdict.CONFIRMED
            assert result.reason_code == ReasonCode.OK
            assert result.reference_ids == ["CWE-693"]
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_unknown_assessment_raises_via_fk() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            unknown_aid = uuid.uuid4()
            async with role_session("app_worker") as worker:
                with pytest.raises(AssessmentNotFound):
                    await evaluate_finding(
                        worker,
                        candidate=_candidate(env, assessment_id=unknown_aid),
                        actor="worker",
                        commit=False,
                    )
                await worker.rollback()
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_missing_step_is_inconclusive() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, execution_step_id=uuid.uuid4()),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.STEP_UNRESOLVED
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_step_of_other_assessment_is_inconclusive() -> None:
    async def scenario() -> None:
        env_a = await _setup_env()
        env_b = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env_a, execution_step_id=env_b["step_id"]),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.STEP_UNRESOLVED
        finally:
            await _cleanup_env(env_a)
            await _cleanup_env(env_b)

    run_pg(scenario)


@pytest.mark.integration
def test_evidence_of_other_job_is_inconclusive() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with pg_session() as owner:
                other_job = await create_job(
                    owner,
                    target_url=f"https://{env['host']}/other",
                    scope=build_scope(env["host"]),
                    profile="light",
                    organization_id=get_settings().organization_id,
                    assessment_id=env["assessment_id"],
                    commit=True,
                )
                other_ev = await record_evidence(
                    owner,
                    assessment_id=env["assessment_id"],
                    scan_job_id=other_job.id,
                    fence=other_job.fence,
                    kind="http_response",
                    source="http_adapter",
                    payload={"status_code": 200},
                )
                await owner.commit()

            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, evidence_ids=[other_ev.id]),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.EVIDENCE_MISMATCH
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_tampered_masked_content_is_inconclusive() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE evidences SET masked_content = '{\"tampered\": true}'::jsonb "
                        "WHERE id = :eid"
                    ),
                    {"eid": env["evidence_ids"][0]},
                )
                await owner.commit()

            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.EVIDENCE_INTEGRITY
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_null_capability_is_inconclusive() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability=None),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.CAPABILITY_UNKNOWN
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_approval_required_is_inconclusive() -> None:
    async def scenario() -> None:
        env = await _setup_env(gate_decision="approval_required")
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.GATE_PENDING
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_rejected_gate_is_potential() -> None:
    async def scenario() -> None:
        env = await _setup_env(gate_decision="rejected")
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            assert result.verdict == FindingVerdict.POTENTIAL
            assert result.reason_code == ReasonCode.GATE_REJECTED
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_partial_status_is_inconclusive() -> None:
    async def scenario() -> None:
        env = await _setup_env(execution_status="partial")
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.STATUS_INCOMPLETE
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_capability_short_is_potential() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability="none"),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.POTENTIAL
            assert result.reason_code == ReasonCode.CAPABILITY_SHORT
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_unknown_reference_is_potential() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, reference_ids=["CWE-9999"]),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.POTENTIAL
            assert result.reason_code == ReasonCode.REFERENCE_MISSING
            assert result.reference_ids == []
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_non_confirmed_still_persists_finding() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, reference_ids=["CWE-9999"]),
                    actor="worker",
                    commit=True,
                )
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text("SELECT verdict, state FROM findings WHERE id = :fid"),
                        {"fid": result.finding_id},
                    )
                ).one()
            assert row == ("potential", "open")
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


# --- 18..28: 紐付け・イベント・トランザクション・境界・マトリクス ---


@pytest.mark.integration
def test_evidence_role_follows_input_order() -> None:
    async def scenario() -> None:
        env = await _setup_env(
            evidence_payloads=[{"seq": 1}, {"seq": 2}],
        )
        try:
            ordered = [env["evidence_ids"][1], env["evidence_ids"][0]]
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, evidence_ids=ordered),
                    actor="worker",
                    commit=True,
                )
            async with pg_session() as owner:
                rows = (
                    await owner.execute(
                        text(
                            "SELECT evidence_id, role FROM finding_evidences "
                            "WHERE finding_id = :fid"
                        ),
                        {"fid": result.finding_id},
                    )
                ).all()
            role_by_ev = {ev_id: role for ev_id, role in rows}
            assert role_by_ev[ordered[0]] == "primary"
            assert role_by_ev[ordered[1]] == "supporting"

            # リンク対象 0 件（不存在 evidence）でも Finding は保存され finding_evidences は 0 件
            async with role_session("app_worker") as worker:
                res_empty = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, evidence_ids=[uuid.uuid4()]),
                    actor="worker",
                    commit=True,
                )
            assert res_empty.verdict == FindingVerdict.INCONCLUSIVE
            async with pg_session() as owner:
                link_count = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM finding_evidences WHERE finding_id = :fid"
                        ),
                        {"fid": res_empty.finding_id},
                    )
                ).scalar_one()
            assert link_count == 0
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_event_written_with_allowed_keys_only() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    request_id="req-finding-01",
                    commit=True,
                )
            async with pg_session() as owner:
                rows = (
                    await owner.execute(
                        text(
                            "SELECT event_type, actor, request_id, metadata "
                            "FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'finding_evaluated'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).all()
            assert len(rows) == 1
            event_type, actor, req_id, metadata = rows[0]
            assert event_type == "finding_evaluated"
            assert actor == "worker"
            assert req_id == "req-finding-01"
            assert set(metadata.keys()) <= set(
                ALLOWED_METADATA["finding_evaluated"].keys()
            )
            assert metadata["finding_id"] == str(result.finding_id)
            assert metadata["verdict"] == "confirmed"
            assert metadata["reason_code"] == "OK"
            assert metadata["evidence_count"] == 1
            assert metadata["linked_evidence_count"] == 1
            assert metadata["reference_count"] == 1
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_commit_false_leaves_transaction_open() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=False,
                )
                assert worker.in_transaction() is True
                async with pg_session() as reader:
                    cnt = (
                        await reader.execute(
                            text("SELECT count(*) FROM findings WHERE id = :fid"),
                            {"fid": result.finding_id},
                        )
                    ).scalar_one()
                assert cnt == 0
                await worker.rollback()
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_commit_true_persists() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            async with pg_session() as reader:
                cnt = (
                    await reader.execute(
                        text("SELECT count(*) FROM findings WHERE id = :fid"),
                        {"fid": result.finding_id},
                    )
                ).scalar_one()
            assert cnt == 1
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_partial_reference_match_stores_valid_only() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, reference_ids=["CWE-693", "CWE-9999"]),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.POTENTIAL
            assert result.reason_code == ReasonCode.REFERENCE_MISSING
            assert result.reference_ids == ["CWE-693"]
            async with pg_session() as owner:
                stored_refs = (
                    await owner.execute(
                        text("SELECT reference_ids FROM findings WHERE id = :fid"),
                        {"fid": result.finding_id},
                    )
                ).scalar_one()
            assert stored_refs == ["CWE-693"]
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
@pytest.mark.parametrize(
    ("required", "achieved"),
    [
        ("none", "none"),
        ("none", "passive"),
        ("none", "active"),
        ("passive", "none"),
        ("passive", "passive"),
        ("passive", "active"),
        ("active", "none"),
        ("active", "passive"),
        ("active", "active"),
    ],
)
def test_capability_matrix(required: str, achieved: str) -> None:
    async def scenario() -> None:
        temp_tool = f"cap-{uuid.uuid4().hex[:8]}"
        async with pg_session() as owner:
            await owner.execute(
                text(
                    "INSERT INTO tool_registry ("
                    "tool_id, name, version, operation_tier, input_schema, "
                    "output_schema, timeout_ms, retry_max, idempotent, "
                    "resource_limits, risk_notes, llm_visible, enabled, "
                    "cost_upper_bound, required_validation_capability"
                    ") VALUES ("
                    ":tid, 'cap test', '1', 1, '{}'::jsonb, '{}'::jsonb, 1000, 0, "
                    "true, '{}'::jsonb, 'test', false, true, 0, :cap"
                    ")"
                ),
                {"tid": temp_tool, "cap": required},
            )
            await owner.commit()

        env = await _setup_env(tool_id=temp_tool)
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability=achieved),
                    actor="worker",
                    commit=True,
                )
            if CAPABILITY_LEVEL[achieved] < CAPABILITY_LEVEL[required]:
                assert result.verdict == FindingVerdict.POTENTIAL
                assert result.reason_code == ReasonCode.CAPABILITY_SHORT
            else:
                assert result.verdict == FindingVerdict.CONFIRMED
                assert result.reason_code == ReasonCode.OK
        finally:
            await _cleanup_env(env, tool_id=temp_tool)

    run_pg(scenario)


@pytest.mark.integration
def test_float_and_jsonb_roundtrip_keeps_integrity() -> None:
    async def scenario() -> None:
        env = await _setup_env(
            evidence_payloads=[
                {
                    "status_code": 200,
                    "timing": {"dns_ms": 1.5, "tls_ms": 0.25},
                    "nested": {"list": [1, 2.75, {"flag": True, "empty": None}]},
                }
            ]
        )
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env),
                    actor="worker",
                    commit=True,
                )
                assert worker.in_transaction() is False
            assert result.verdict == FindingVerdict.CONFIRMED
            assert result.reason_code == ReasonCode.OK
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_event_failure_leaves_no_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _boom(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("simulated append_event failure")

    monkeypatch.setattr(finding_service, "append_event", _boom)

    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                with pytest.raises(RuntimeError, match="simulated append_event failure"):
                    await evaluate_finding(
                        worker,
                        candidate=_candidate(env),
                        actor="worker",
                        commit=False,
                    )
                await worker.rollback()

            async with pg_session() as owner:
                cnt = (
                    await owner.execute(
                        text("SELECT count(*) FROM findings WHERE assessment_id = :aid"),
                        {"aid": env["assessment_id"]},
                    )
                ).scalar_one()
                ev_cnt = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'finding_evaluated'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert cnt == 0
            assert ev_cnt == 0
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_no_job_resolvable_skips_event() -> None:
    async def scenario() -> None:
        env = await _setup_env(with_job=False)
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, execution_step_id=uuid.uuid4()),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.STEP_UNRESOLVED
            async with pg_session() as owner:
                ev_cnt = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE event_type = 'finding_evaluated' "
                            "AND metadata->>'finding_id' = :fid"
                        ),
                        {"fid": str(result.finding_id)},
                    )
                ).scalar_one()
            assert ev_cnt == 0
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_confirmed_without_job_skips_event() -> None:
    """step と evidence の双方が scan_job_id NULL でも、他条件が揃えば confirmed。

    監査イベントは job_id を解決できないため書かれない。この非対称を固定する。
    """

    async def scenario() -> None:
        env = await _setup_env(with_job=False)
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(
                        env,
                        execution_step_id=env["step_id"],
                        achieved_capability="active",
                        reference_ids=["CWE-693"],
                    ),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.CONFIRMED
            assert result.reason_code == ReasonCode.OK

            async with pg_session() as owner:
                finding_cnt = (
                    await owner.execute(
                        text("SELECT count(*) FROM findings WHERE id = :fid"),
                        {"fid": result.finding_id},
                    )
                ).scalar_one()
                ev_cnt = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE event_type = 'finding_evaluated' "
                            "AND metadata->>'finding_id' = :fid"
                        ),
                        {"fid": str(result.finding_id)},
                    )
                ).scalar_one()
            assert finding_cnt == 1
            assert ev_cnt == 0
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_assessment_not_found_writes_no_event() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                with pytest.raises(AssessmentNotFound):
                    await evaluate_finding(
                        worker,
                        candidate=_candidate(env, assessment_id=uuid.uuid4()),
                        actor="worker",
                        commit=False,
                    )
                await worker.rollback()

            async with pg_session() as owner:
                ev_cnt = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'finding_evaluated'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert ev_cnt == 0
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_unlinkable_evidence_is_not_linked() -> None:
    async def scenario() -> None:
        env_a = await _setup_env()
        env_b = await _setup_env()
        try:
            mixed = [env_b["evidence_ids"][0], env_a["evidence_ids"][0]]
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env_a, evidence_ids=mixed),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.EVIDENCE_MISMATCH

            async with pg_session() as owner:
                link_rows = (
                    await owner.execute(
                        text(
                            "SELECT evidence_id, role FROM finding_evidences "
                            "WHERE finding_id = :fid"
                        ),
                        {"fid": result.finding_id},
                    )
                ).all()
                ev_meta = (
                    await owner.execute(
                        text(
                            "SELECT metadata FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'finding_evaluated'"
                        ),
                        {"jid": env_a["job_id"]},
                    )
                ).scalar_one()
            # env_b 側の evidence は除外され、一致分のみ primary でリンクされる
            assert link_rows == [(env_a["evidence_ids"][0], "primary")]
            assert ev_meta["evidence_count"] == 2
            assert ev_meta["linked_evidence_count"] == 1
        finally:
            await _cleanup_env(env_a)
            await _cleanup_env(env_b)

    run_pg(scenario)


# --- 10c-2: execution_steps.achieved_capability の優先・フォールバック ---


@pytest.mark.integration
def test_step_achieved_capability_overrides_candidate() -> None:
    async def scenario() -> None:
        env_short = await _setup_env(achieved_capability="none")
        env_ok = await _setup_env(achieved_capability="passive")
        try:
            # step='none' が candidate='active' に優先し CAPABILITY_SHORT
            async with role_session("app_worker") as worker:
                res_short = await evaluate_finding(
                    worker,
                    candidate=_candidate(env_short, achieved_capability="active"),
                    actor="worker",
                    commit=True,
                )
            assert res_short.verdict == FindingVerdict.POTENTIAL
            assert res_short.reason_code == ReasonCode.CAPABILITY_SHORT

            # step='passive' が candidate='none' に優先し CONFIRMED
            async with role_session("app_worker") as worker:
                res_ok = await evaluate_finding(
                    worker,
                    candidate=_candidate(env_ok, achieved_capability="none"),
                    actor="worker",
                    commit=True,
                )
            assert res_ok.verdict == FindingVerdict.CONFIRMED
            assert res_ok.reason_code == ReasonCode.OK
        finally:
            await _cleanup_env(env_short)
            await _cleanup_env(env_ok)

    run_pg(scenario)


@pytest.mark.integration
def test_step_null_achieved_capability_falls_back_to_candidate() -> None:
    async def scenario() -> None:
        env = await _setup_env(achieved_capability=None)
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability="passive"),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.CONFIRMED
            assert result.reason_code == ReasonCode.OK
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_both_step_and_candidate_capability_null_is_unknown() -> None:
    async def scenario() -> None:
        env = await _setup_env(achieved_capability=None)
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability=None),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.CAPABILITY_UNKNOWN
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


# --- 10d-1: D32 判定順（gate -> status -> achieved NULL） ---


@pytest.mark.integration
def test_gate_pending_precedes_capability_unknown() -> None:
    """D32: gate_decision='approval_required' は achieved=None より先に GATE_PENDING を返す。"""

    async def scenario() -> None:
        env = await _setup_env(
            gate_decision="approval_required",
            execution_status=None,
            achieved_capability=None,
        )
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability=None),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.GATE_PENDING
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_status_incomplete_precedes_capability_unknown() -> None:
    """D32: execution_status != 'success' は achieved=None より先に STATUS_INCOMPLETE を返す。"""

    async def scenario() -> None:
        env = await _setup_env(
            gate_decision="allowed",
            execution_status="partial",
            achieved_capability=None,
        )
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(env, achieved_capability=None),
                    actor="worker",
                    commit=True,
                )
            assert result.verdict == FindingVerdict.INCONCLUSIVE
            assert result.reason_code == ReasonCode.STATUS_INCOMPLETE
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


# --- risk_service 統合（D55 / D56） ---


@pytest.mark.integration
def test_finding_persists_risk_models_as_jsonb_dicts() -> None:
    """D55/D56: assess_risk の各モデルを FindingCandidate で受け JSONB へ dict 保存する。"""
    from app.services.risk_service import assess_risk

    async def scenario() -> None:
        env = await _setup_env()
        try:
            risk = assess_risk(
                vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                allow_localhost=True,
                allow_private=False,
                allowed_port_count=2,
                evidence_count=1,
                execution_status="success",
                achieved_capability="passive",
            )
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(
                        env,
                        cvss=risk.cvss,
                        environmental_risk=risk.environmental_risk,
                        confidence=risk.confidence,
                    ),
                    actor="worker",
                    commit=True,
                )

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT cvss, environmental_risk, confidence "
                            "FROM findings WHERE id = :fid"
                        ),
                        {"fid": result.finding_id},
                    )
                ).one()
            assert row[0] == risk.cvss.model_dump()
            assert row[1] == risk.environmental_risk.model_dump()
            assert row[2] == risk.confidence.model_dump()
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_finding_accepts_empty_dict_and_defaults_for_risk_fields() -> None:
    """D55: {} や省略でも既定値モデルとして受理・保存される。"""
    from app.services.risk_service import Confidence, CvssScore, EnvironmentalRisk

    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as worker:
                result = await evaluate_finding(
                    worker,
                    candidate=_candidate(
                        env,
                        cvss={},
                        environmental_risk={},
                        confidence={},
                    ),
                    actor="worker",
                    commit=True,
                )

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT cvss, environmental_risk, confidence "
                            "FROM findings WHERE id = :fid"
                        ),
                        {"fid": result.finding_id},
                    )
                ).one()
            assert row[0] == CvssScore().model_dump()
            assert row[1] == EnvironmentalRisk().model_dump()
            assert row[2] == Confidence().model_dump()
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


def test_finding_candidate_rejects_extra_keys_in_risk_fields() -> None:
    """D55/D56: extra='forbid' により risk 各モデルの余剰キーは ValidationError。"""
    from pydantic import ValidationError

    base = {
        "assessment_id": uuid.uuid4(),
        "title": "Extra key test",
        "description": "desc",
        "evidence_ids": [uuid.uuid4()],
        "execution_step_id": uuid.uuid4(),
        "achieved_capability": "passive",
    }
    for field in ("cvss", "environmental_risk", "confidence"):
        with pytest.raises(ValidationError):
            FindingCandidate(**{**base, field: {"unexpected": 1}})


# --- 36..41: 重複防止（ON CONFLICT）と NULL 経路 ---


@pytest.mark.integration
def test_created_defaults_to_true() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as session:
                res = await evaluate_finding(
                    session, candidate=_candidate(env), actor="worker", commit=True
                )
            assert res.created is True
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_duplicate_step_and_cwe_returns_existing_without_event() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as session:
                first = await evaluate_finding(
                    session,
                    candidate=_candidate(env, cwe_id="CWE-693"),
                    actor="worker",
                    commit=True,
                )
                second = await evaluate_finding(
                    session,
                    candidate=_candidate(env, cwe_id="CWE-693"),
                    actor="worker",
                    commit=True,
                )
            assert first.created is True
            assert second.created is False
            assert second.finding_id == first.finding_id
            assert second.verdict == first.verdict
            assert second.reference_ids == first.reference_ids
            assert second.reason_code == ReasonCode.OK
            async with pg_session() as owner:
                findings = await owner.scalar(
                    text("SELECT count(*) FROM findings WHERE assessment_id = :aid"),
                    {"aid": env["assessment_id"]},
                )
                events = await owner.scalar(
                    text(
                        "SELECT count(*) FROM scan_job_events "
                        "WHERE job_id = :jid AND event_type = 'finding_evaluated'"
                    ),
                    {"jid": env["job_id"]},
                )
            assert findings == 1
            assert events == 1
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_duplicate_preserves_existing_verdict_and_references() -> None:
    """既存 Finding の verdict / reference_ids が変更済みでも今回算出値で上書きせず既存値を返す。"""

    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as session:
                first = await evaluate_finding(
                    session,
                    candidate=_candidate(env, cwe_id="CWE-693"),
                    actor="worker",
                    commit=True,
                )
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE findings SET verdict = 'potential', "
                        "reference_ids = ARRAY['CWE-200']::text[] WHERE id = :fid"
                    ),
                    {"fid": first.finding_id},
                )
                await owner.commit()
            async with role_session("app_worker") as session:
                second = await evaluate_finding(
                    session,
                    candidate=_candidate(env, cwe_id="CWE-693"),
                    actor="worker",
                    commit=True,
                )
            assert second.created is False
            assert second.finding_id == first.finding_id
            assert second.verdict == FindingVerdict.POTENTIAL
            assert second.reference_ids == ["CWE-200"]
            assert second.reason_code == ReasonCode.OK
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_duplicate_step_different_cwe_creates_second() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as session:
                first = await evaluate_finding(
                    session,
                    candidate=_candidate(env, cwe_id="CWE-693"),
                    actor="worker",
                    commit=True,
                )
                second = await evaluate_finding(
                    session,
                    candidate=_candidate(env, cwe_id="CWE-200"),
                    actor="worker",
                    commit=True,
                )
            assert second.created is True
            assert second.finding_id != first.finding_id
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_null_cwe_never_conflicts() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as session:
                first = await evaluate_finding(
                    session, candidate=_candidate(env), actor="worker", commit=True
                )
                second = await evaluate_finding(
                    session, candidate=_candidate(env), actor="worker", commit=True
                )
            assert first.created is True
            assert second.created is True
            assert second.finding_id != first.finding_id
        finally:
            await _cleanup_env(env)

    run_pg(scenario)


@pytest.mark.integration
def test_unresolved_step_writes_null_execution_step_id() -> None:
    async def scenario() -> None:
        env = await _setup_env()
        try:
            async with role_session("app_worker") as session:
                res = await evaluate_finding(
                    session,
                    candidate=_candidate(
                        env, execution_step_id=uuid.uuid4(), cwe_id="CWE-693"
                    ),
                    actor="worker",
                    commit=True,
                )
            assert res.reason_code == ReasonCode.STEP_UNRESOLVED
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT execution_step_id, cwe_id FROM findings "
                            "WHERE id = :fid"
                        ),
                        {"fid": res.finding_id},
                    )
                ).one()
            assert row == (None, "CWE-693")
        finally:
            await _cleanup_env(env)

    run_pg(scenario)
