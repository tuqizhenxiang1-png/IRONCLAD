"""解析オーケストレーション（Stage 10e-2b）のテスト。実 DB 必須。"""

from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.ai.contract import AnalysisResult, ProposedFinding
from app.ai.mock_ai import DeterministicMockAI, FailingMockAI, InvalidOutputMockAI
from app.core.config import get_settings
from app.orchestrator import (
    _finalize_success,
    _record_failure,
    analyze_pending_steps,
    analyze_step,
)
from app.services.assessment_service import create_assessment
from app.services.chain_verify import verify_chain
from app.services.event_metadata import validate_metadata
from app.services.evidence_service import record_evidence
from app.services.risk_service import DEFAULT_CVSS_VECTOR, cvss_base_score
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)

HOST_HEADERS = {"server": ["nginx/1.25"]}


class _RecordingClient:
    """呼び出しを記録するクライアント。"""

    def __init__(
        self,
        *,
        result: AnalysisResult | None = None,
        error: BaseException | None = None,
        on_call: Any = None,
    ) -> None:
        self.requests: list[Any] = []
        self._result = result
        self._error = error
        self._on_call = on_call

    async def analyze(self, request: Any) -> AnalysisResult:
        self.requests.append(request)
        if self._on_call is not None:
            await self._on_call()
        if self._error is not None:
            raise self._error
        if self._result is not None:
            return self._result
        return AnalysisResult(
            findings=[
                ProposedFinding(
                    title="Server banner disclosed",
                    description="Server header is exposed.",
                    cwe_id="CWE-200",
                )
            ]
        )


def _ago_expr(seconds: int | None) -> str:
    """now() からの相対時刻を SQL 式にする。None は NULL、0 は now()。"""
    if seconds is None:
        return "NULL"
    if seconds == 0:
        return "now()"
    return f"now() - interval '{seconds} seconds'"


async def _setup(
    *,
    analysis_state: str | None = "pending",
    analysis_attempts: int = 0,
    started_ago: int | None = None,
    finished_ago: int | None = None,
    with_evidence: bool = True,
    evidence_payloads: list[dict[str, Any]] | None = None,
    bump_scope_version: bool = False,
    scope_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    host = new_host()
    org = get_settings().organization_id
    assert org is not None
    started_expr = _ago_expr(started_ago)
    finished_expr = _ago_expr(finished_ago)
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="validate",
            autonomy_level="Lv1",
            scope=build_scope(host).to_json_dict(),
            budget={"cost": 100},
            commit=True,
        )
        job = await create_job(
            owner,
            target_url=f"https://{host}/",
            scope=build_scope(host),
            profile="light",
            organization_id=org,
            assessment_id=assessment.id,
            commit=True,
        )
        step_id = (
            await owner.execute(
                text(
                    "INSERT INTO execution_steps ("
                    "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                    "tool_input, tier, scope_version, scope_snapshot, state, updated_at, "
                    "gate_decision, execution_status, achieved_capability, "
                    "analysis_state, analysis_attempts, analysis_started_at, "
                    "analysis_finished_at"
                    ") VALUES ("
                    ":aid, :jid, 1, 'http_fetch', :ph, "
                    ":ti, 1, 1, CAST(:ss AS jsonb), 'succeeded', now(), 'allowed', "
                    "'success', 'passive', "
                    f":st, :att, {started_expr}, {finished_expr}"
                    ") RETURNING id"
                ),
                {
                    "aid": assessment.id,
                    "jid": job.id,
                    "ph": uuid.uuid4().hex,
                    "ti": f'{{"method": "GET", "target_url": "https://{host}/"}}',
                    "ss": json.dumps(scope_snapshot)
                    if scope_snapshot is not None
                    else None,
                    "st": analysis_state,
                    "att": analysis_attempts,
                },
            )
        ).scalar_one()
        evidence_ids: list[uuid.UUID] = []
        if with_evidence:
            payloads = evidence_payloads or [
                {
                    "status_code": 200,
                    "final_url": f"https://{host}/",
                    "response_headers": HOST_HEADERS,
                    "response_body": "ok",
                }
            ]
            for payload in payloads:
                ev = await record_evidence(
                    owner,
                    assessment_id=assessment.id,
                    execution_step_id=step_id,
                    scan_job_id=job.id,
                    fence=job.fence,
                    kind="http_response",
                    source="http_adapter",
                    payload=payload,
                )
                evidence_ids.append(ev.id)
        if bump_scope_version:
            await owner.execute(
                text(
                    "UPDATE scan_jobs SET scope_version = scope_version + 1 WHERE id = :jid"
                ),
                {"jid": job.id},
            )
        await owner.commit()
    return {
        "host": host,
        "assessment_id": assessment.id,
        "job_id": job.id,
        "step_id": step_id,
        "evidence_ids": evidence_ids,
    }


async def _cleanup(env: dict[str, Any]) -> None:
    aid = env["assessment_id"]
    async with pg_session() as owner:
        await purge_host(owner, env["host"])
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
            text("DELETE FROM execution_steps WHERE assessment_id = :aid"), {"aid": aid}
        )
        await owner.execute(
            text("DELETE FROM assessments WHERE id = :aid"), {"aid": aid}
        )
        await owner.commit()


async def _state(step_id: uuid.UUID) -> tuple[Any, ...]:
    async with pg_session() as owner:
        return (
            await owner.execute(
                text(
                    "SELECT analysis_state, analysis_attempts, analysis_attempt_id, "
                    "       analysis_finished_at IS NOT NULL "
                    "FROM execution_steps WHERE id = :sid"
                ),
                {"sid": step_id},
            )
        ).one()


async def _findings(step_id: uuid.UUID) -> list[tuple[Any, ...]]:
    async with pg_session() as owner:
        return list(
            (
                await owner.execute(
                    text(
                        "SELECT verdict, cwe_id, execution_step_id FROM findings "
                        "WHERE execution_step_id = :sid"
                    ),
                    {"sid": step_id},
                )
            ).all()
        )


async def _events(job_id: uuid.UUID) -> list[str]:
    async with pg_session() as owner:
        return list(
            (
                await owner.execute(
                    text(
                        "SELECT event_type FROM scan_job_events WHERE job_id = :jid "
                        "ORDER BY event_seq"
                    ),
                    {"jid": job_id},
                )
            )
            .scalars()
            .all()
        )


def _engine():
    from tests.test_worker import _engine as worker_engine

    return worker_engine()


# --- Claim / CAS ---


@pytest.mark.integration
def test_claims_pending_and_persists_confirmed() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            client = _RecordingClient()
            assert await analyze_step(engine, env["step_id"], client=client) is True
            assert len(client.requests) == 1
            state = await _state(env["step_id"])
            assert state[0] == "done"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            findings = await _findings(env["step_id"])
            assert len(findings) == 1
            assert findings[0][0] == "confirmed"
            assert findings[0][1] == "CWE-200"
            assert findings[0][2] == env["step_id"]
            events = await _events(env["job_id"])
            assert "finding_evaluated" in events
            assert "analysis_failed" not in events
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_multiple_evidences_aggregated_into_single_request() -> None:
    """複数 Evidence が 1 つの AnalysisRequest に集約され、全件が Finding にリンクされる。"""

    async def scenario() -> None:
        env = await _setup(
            evidence_payloads=[
                {
                    "status_code": 200,
                    "final_url": "https://multi.example.com/",
                    "response_headers": {"server": ["nginx/1.25"]},
                    "response_body": "part-1",
                },
                {
                    "status_code": 200,
                    "final_url": "https://multi.example.com/form",
                    "response_headers": {"x-powered-by": ["PHP/8.2"]},
                    "response_body": "<input name='q'>",
                },
            ]
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            mock = DeterministicMockAI()
            assert await analyze_step(engine, env["step_id"], client=mock) is True
            findings = await _findings(env["step_id"])
            assert sorted(row[1] for row in findings) == [
                "CWE-16",
                "CWE-200",
                "CWE-79",
            ]
            async with pg_session() as owner:
                link_counts = (
                    (
                        await owner.execute(
                            text(
                                "SELECT count(fe.evidence_id) FROM findings f "
                                "JOIN finding_evidences fe ON fe.finding_id = f.id "
                                "WHERE f.execution_step_id = :sid GROUP BY f.id"
                            ),
                            {"sid": env["step_id"]},
                        )
                    )
                    .scalars()
                    .all()
                )
            assert link_counts == [2, 2, 2]
            # 1 ステップで AI 呼び出しは 1 回のみであることを別途確認
            env2 = await _setup(
                evidence_payloads=[
                    {
                        "status_code": 200,
                        "response_headers": {"server": ["nginx"]},
                        "response_body": "first",
                    },
                    {
                        "status_code": 200,
                        "response_headers": {"x-powered-by": ["express"]},
                        "response_body": "second",
                    },
                ]
            )
            try:
                assert await analyze_step(engine, env2["step_id"], client=client) is True
                assert len(client.requests) == 1
                req = client.requests[0]
                assert "server" in req.response_headers
                assert "x-powered-by" in req.response_headers
                assert set(req.body_excerpt.splitlines()) == {"first", "second"}
            finally:
                await _cleanup(env2)
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_multiple_findings_are_all_persisted() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            client = _RecordingClient(
                result=AnalysisResult(
                    findings=[
                        ProposedFinding(title="a", description="a", cwe_id="CWE-200"),
                        ProposedFinding(title="b", description="b", cwe_id="CWE-16"),
                    ]
                )
            )
            await analyze_step(engine, env["step_id"], client=client)
            findings = await _findings(env["step_id"])
            assert sorted(row[1] for row in findings) == ["CWE-16", "CWE-200"]
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_invalid_cvss_vector_falls_back_to_default() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            client = _RecordingClient(
                result=AnalysisResult(
                    findings=[
                        ProposedFinding(
                            title="Bad vector",
                            description="desc",
                            cwe_id="CWE-200",
                            cvss_vector="NOT-A-CVSS-VECTOR",
                        )
                    ]
                )
            )
            await analyze_step(engine, env["step_id"], client=client)
            async with pg_session() as owner:
                cvss = await owner.scalar(
                    text("SELECT cvss FROM findings WHERE execution_step_id = :sid"),
                    {"sid": env["step_id"]},
                )
            assert cvss == cvss_base_score(DEFAULT_CVSS_VECTOR).model_dump()
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_fresh_running_step_is_not_claimed() -> None:
    async def scenario() -> None:
        env = await _setup(analysis_state="running", analysis_attempts=1, started_ago=0)
        engine = _engine()
        try:
            client = _RecordingClient()
            assert await analyze_step(engine, env["step_id"], client=client) is False
            assert client.requests == []
            assert (await _state(env["step_id"]))[1] == 1
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_running_step_is_reclaimed() -> None:
    async def scenario() -> None:
        env = await _setup(analysis_state="running", analysis_attempts=1, started_ago=121)
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is True
            )
            assert (await _state(env["step_id"]))[1] == 2
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_step_waits_for_cooldown() -> None:
    async def scenario() -> None:
        env = await _setup(
            analysis_state="failed",
            analysis_attempts=1,
            started_ago=599,
            finished_ago=599,
        )
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is False
            )
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_step_recent_failure_is_not_reclaimed() -> None:
    """started_at が古くても、失敗直後なら再取得しない。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="failed",
            analysis_attempts=1,
            started_ago=9999,
            finished_ago=10,
        )
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is False
            )
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_step_old_failure_is_reclaimed() -> None:
    """started_at が新しくても、失敗から 600 秒経過していれば再取得する。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="failed",
            analysis_attempts=1,
            started_ago=10,
            finished_ago=601,
        )
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is True
            )
            state = await _state(env["step_id"])
            assert state[0] == "done"
            assert state[1] == 2
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_failed_step_reclaimed_after_cooldown() -> None:
    async def scenario() -> None:
        env = await _setup(
            analysis_state="failed",
            analysis_attempts=1,
            started_ago=601,
            finished_ago=601,
        )
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is True
            )
            state = await _state(env["step_id"])
            assert state[0] == "done"
            assert state[1] == 2
            assert state[2] is not None
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_done_step_is_not_reclaimed() -> None:
    async def scenario() -> None:
        env = await _setup(
            analysis_state="done", analysis_attempts=1, finished_ago=9999
        )
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is False
            )
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_attempts_exhausted_is_not_claimed() -> None:
    async def scenario() -> None:
        env = await _setup(
            analysis_state="failed",
            analysis_attempts=3,
            started_ago=9999,
            finished_ago=9999,
        )
        engine = _engine()
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is False
            )
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_null_client_returns_false_without_touching() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            assert await analyze_step(engine, env["step_id"], client=None) is False
            state = await _state(env["step_id"])
            assert state[0] == "pending"
            assert state[1] == 0
            assert state[2] is None
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_concurrent_claim_allows_only_one_worker() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            client = _RecordingClient()
            results = await asyncio.gather(
                analyze_step(engine, env["step_id"], client=client),
                analyze_step(engine, env["step_id"], client=client),
            )
            assert sorted(results) == [False, True]
            assert len(client.requests) == 1
            assert (await _state(env["step_id"]))[1] == 1
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- Fencing ---


@pytest.mark.integration
def test_stale_attempt_writes_nothing() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        stolen = uuid.uuid4()

        async def steal() -> None:
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE execution_steps SET analysis_attempt_id = :att, "
                        "analysis_state = 'running' WHERE id = :sid"
                    ),
                    {"att": stolen, "sid": env["step_id"]},
                )
                await owner.commit()

        try:
            client = _RecordingClient(on_call=steal)
            assert await analyze_step(engine, env["step_id"], client=client) is True
            state = await _state(env["step_id"])
            assert state[0] == "running"
            assert state[2] == stolen
            assert await _findings(env["step_id"]) == []
            assert "finding_evaluated" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_attempt_does_not_record_failure() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        stolen = uuid.uuid4()

        async def steal() -> None:
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE execution_steps SET analysis_attempt_id = :att, "
                        "analysis_state = 'running' WHERE id = :sid"
                    ),
                    {"att": stolen, "sid": env["step_id"]},
                )
                await owner.commit()

        try:
            client = _RecordingClient(error=RuntimeError("late failure"), on_call=steal)
            assert await analyze_step(engine, env["step_id"], client=client) is True
            state = await _state(env["step_id"])
            assert state[0] == "running"
            assert state[2] == stolen
            assert "analysis_failed" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 失敗分類 ---


@pytest.mark.integration
def test_invalid_output_marks_failed() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            await analyze_step(engine, env["step_id"], client=InvalidOutputMockAI())
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[2] is not None
            assert state[3] is True
            events = await _events(env["job_id"])
            assert "analysis_failed" in events
            async with pg_session() as owner:
                reason = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason' FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert reason == "INVALID_OUTPUT"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_timeout_marks_failed() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            await analyze_step(
                engine,
                env["step_id"],
                client=_RecordingClient(error=asyncio.TimeoutError()),
            )
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[2] is not None
            assert state[3] is True
            async with pg_session() as owner:
                reason = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason' FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert reason == "TIMEOUT"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_unexpected_error_marks_failed() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            await analyze_step(engine, env["step_id"], client=FailingMockAI())
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[2] is not None
            assert state[3] is True
            async with pg_session() as owner:
                reason = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason' FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert reason == "ANALYSIS_ERROR"
            assert await _findings(env["step_id"]) == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_failure_event_carries_attempts() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            await analyze_step(engine, env["step_id"], client=FailingMockAI())
            async with pg_session() as owner:
                attempts = (
                    await owner.execute(
                        text(
                            "SELECT (metadata->>'attempts')::int FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert attempts == 1
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_persist_error_records_analysis_error_without_leaving_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """F-3: Finalize TX の DB 失敗は rollback 後に fenced で failed / ANALYSIS_ERROR に遷移する。"""

    async def scenario() -> None:
        env = await _setup()
        engine = _engine()

        async def broken_evaluate(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("simulated db error")

        monkeypatch.setattr("app.orchestrator.evaluate_finding", broken_evaluate)
        try:
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is True
            )
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            assert await _findings(env["step_id"]) == []
            async with pg_session() as owner:
                reason = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason' FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert reason == "ANALYSIS_ERROR"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- scope 経路 / 空 Evidence ---


@pytest.mark.integration
def test_local_scope_used_without_reloading_job() -> None:
    """通常経路: ローカル scope を渡した場合は job.scope_version が変化していてもローカル値を使う。"""

    async def scenario() -> None:
        env = await _setup(bump_scope_version=True)
        engine = _engine()
        custom_scope = build_scope(env["host"]).model_copy(
            update={"allowed_ports": (8443,)}
        )
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine, env["step_id"], scope=custom_scope, client=client
                )
                is True
            )
            assert client.requests[0].allowed_ports == (8443,)
            assert (await _state(env["step_id"]))[0] == "done"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_recovery_restores_scope_from_job() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            client = _RecordingClient()
            await analyze_step(engine, env["step_id"], scope=None, client=client)
            assert client.requests[0].allowed_ports == (80, 443)
            assert (await _state(env["step_id"]))[0] == "done"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_scope_version_mismatch_marks_skipped() -> None:
    async def scenario() -> None:
        env = await _setup(bump_scope_version=True)
        engine = _engine()
        req_id = "req-scope-version-mismatch-1"
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine,
                    env["step_id"],
                    scope=None,
                    client=client,
                    request_id=req_id,
                )
                is True
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "skipped"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            assert await _findings(env["step_id"]) == []
            async with pg_session() as owner:
                exec_cols = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status FROM execution_steps "
                            "WHERE id = :sid"
                        ),
                        {"sid": env["step_id"]},
                    )
                ).one()
                row = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason', request_id "
                            "FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).one()
            assert exec_cols == ("succeeded", "success")
            assert row[0] == "SCOPE_VERSION_MISMATCH"
            assert row[1] == req_id
            assert "finding_evaluated" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


def test_scope_version_mismatch_reason_passes_validation() -> None:
    result = validate_metadata(
        "analysis_failed",
        {"stage": "analysis", "reason": "SCOPE_VERSION_MISMATCH", "attempts": 1},
    )
    assert result["reason"] == "SCOPE_VERSION_MISMATCH"


@pytest.mark.integration
def test_context_runtime_error_is_analysis_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        req_id = "req-context-runtime-1"

        async def broken_context(*args: Any, **kwargs: Any) -> Any:
            raise RuntimeError("scan_job missing")

        monkeypatch.setattr("app.orchestrator._load_context", broken_context)
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine,
                    env["step_id"],
                    scope=None,
                    client=client,
                    request_id=req_id,
                )
                is True
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason', request_id "
                            "FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).one()
            assert row[0] == "ANALYSIS_ERROR"
            assert row[1] == req_id
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_context_db_error_is_analysis_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()

        async def broken_db(*args: Any, **kwargs: Any) -> Any:
            raise OperationalError("SELECT 1", {}, Exception("db down"))

        monkeypatch.setattr("app.orchestrator._load_context", broken_db)
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine, env["step_id"], scope=None, client=client
                )
                is True
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            async with pg_session() as owner:
                reason = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason' FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert reason == "ANALYSIS_ERROR"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_scope_invalid_json_is_analysis_error() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            async with pg_session() as owner:
                await owner.execute(
                    text("UPDATE scan_jobs SET scope = '{}'::jsonb WHERE id = :jid"),
                    {"jid": env["job_id"]},
                )
                await owner.commit()
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine, env["step_id"], scope=None, client=client
                )
                is True
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            async with pg_session() as owner:
                reason = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason' FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).scalar_one()
            assert reason == "ANALYSIS_ERROR"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_recovery_uses_scope_snapshot_when_present() -> None:
    async def scenario() -> None:
        snap = (
            build_scope(new_host())
            .model_copy(update={"allowed_ports": (8443,)})
            .to_json_dict()
        )
        env = await _setup(bump_scope_version=True, scope_snapshot=snap)
        engine = _engine()
        try:
            other_scope = (
                build_scope(env["host"])
                .model_copy(update={"allowed_ports": (8080,)})
                .to_json_dict()
            )
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE scan_jobs SET scope = CAST(:sc AS jsonb) WHERE id = :jid"
                    ),
                    {"sc": json.dumps(other_scope), "jid": env["job_id"]},
                )
                await owner.commit()
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine, env["step_id"], scope=None, client=client
                )
                is True
            )
            assert len(client.requests) == 1
            assert client.requests[0].allowed_ports == (8443,)
            assert (await _state(env["step_id"]))[0] == "done"
            assert "analysis_failed" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_invalid_scope_snapshot_marks_skipped() -> None:
    async def scenario() -> None:
        env = await _setup(scope_snapshot={})
        engine = _engine()
        req_id = "req-scope-snapshot-invalid-1"
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine,
                    env["step_id"],
                    scope=None,
                    client=client,
                    request_id=req_id,
                )
                is True
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "skipped"
            assert state[1] == 1
            assert state[2] is not None
            assert state[3] is True
            assert await _findings(env["step_id"]) == []
            async with pg_session() as owner:
                exec_cols = (
                    await owner.execute(
                        text(
                            "SELECT state, execution_status FROM execution_steps "
                            "WHERE id = :sid"
                        ),
                        {"sid": env["step_id"]},
                    )
                ).one()
                row = (
                    await owner.execute(
                        text(
                            "SELECT metadata->>'reason', request_id "
                            "FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'analysis_failed'"
                        ),
                        {"jid": env["job_id"]},
                    )
                ).one()
            assert exec_cols == ("succeeded", "success")
            assert row[0] == "SCOPE_SNAPSHOT_INVALID"
            assert row[1] == req_id
            assert "finding_evaluated" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_skipped_step_is_not_claimed() -> None:
    async def scenario() -> None:
        env = await _setup(
            analysis_state="skipped", analysis_attempts=1, finished_ago=9999
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(engine, env["step_id"], client=client) is False
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "skipped"
            assert state[1] == 1
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_skipped_step_is_not_recovered() -> None:
    async def scenario() -> None:
        env = await _setup(
            analysis_state="skipped", analysis_attempts=1, finished_ago=9999
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            processed = await analyze_pending_steps(engine, client=client, limit=5)
            assert processed == 0
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "skipped"
            assert state[1] == 1
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_attempt_does_not_skip(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """claim 後に別ワーカーが所有権を奪った場合、旧 attempt の _record_skip は no-op。"""
    import app.orchestrator as orchestrator_mod

    orig_load_context = orchestrator_mod._load_context

    async def scenario() -> None:
        env = await _setup(bump_scope_version=True)
        engine = _engine()
        stolen = uuid.uuid4()

        async def stealing_load_context(
            eng: Any, step_id: uuid.UUID, scope: Any
        ) -> Any:
            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE execution_steps SET analysis_attempt_id = :att, "
                        "analysis_state = 'running' WHERE id = :sid"
                    ),
                    {"att": stolen, "sid": env["step_id"]},
                )
                await owner.commit()
            return await orig_load_context(eng, step_id, scope)

        monkeypatch.setattr("app.orchestrator._load_context", stealing_load_context)
        try:
            client = _RecordingClient()
            assert (
                await analyze_step(
                    engine, env["step_id"], scope=None, client=client
                )
                is True
            )
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "running"
            assert state[2] == stolen
            assert "analysis_failed" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


def test_scope_snapshot_invalid_reason_passes_validation() -> None:
    result = validate_metadata(
        "analysis_failed",
        {"stage": "analysis", "reason": "SCOPE_SNAPSHOT_INVALID", "attempts": 1},
    )
    assert result["reason"] == "SCOPE_SNAPSHOT_INVALID"


@pytest.mark.integration
def test_empty_evidence_marks_done_without_calling_client() -> None:
    async def scenario() -> None:
        env = await _setup(with_evidence=False)
        engine = _engine()
        try:
            client = _RecordingClient()
            await analyze_step(engine, env["step_id"], client=client)
            assert client.requests == []
            assert (await _state(env["step_id"]))[0] == "done"
            assert await _findings(env["step_id"]) == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- Recovery 列挙 ---


@pytest.mark.integration
def test_pending_is_ordered_before_stale_running() -> None:
    async def scenario() -> None:
        running = await _setup(
            analysis_state="running", analysis_attempts=1, started_ago=300
        )
        pending = await _setup()
        engine = _engine()
        try:
            client = _RecordingClient()
            processed = await analyze_pending_steps(engine, client=client, limit=1)
            assert processed == 1
            assert (await _state(pending["step_id"]))[0] == "done"
            assert (await _state(running["step_id"]))[0] == "running"
        finally:
            await engine.dispose()
            await _cleanup(running)
            await _cleanup(pending)

    run_pg(scenario)


@pytest.mark.integration
def test_recovery_respects_limit() -> None:
    async def scenario() -> None:
        envs = [await _setup() for _ in range(3)]
        engine = _engine()
        try:
            client = _RecordingClient()
            processed = await analyze_pending_steps(engine, client=client, limit=2)
            assert processed == 2
            assert len(client.requests) == 2
        finally:
            await engine.dispose()
            for env in envs:
                await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_recovery_with_null_client_returns_zero() -> None:
    async def scenario() -> None:
        env = await _setup()
        engine = _engine()
        try:
            assert await analyze_pending_steps(engine, client=None) == 0
            assert (await _state(env["step_id"]))[0] == "pending"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- Stale Exhausted Terminalization (Stage A-2) ---


async def _set_attempt_id(step_id: uuid.UUID, attempt_id: uuid.UUID) -> None:
    async with pg_session() as owner:
        await owner.execute(
            text(
                "UPDATE execution_steps SET analysis_attempt_id = :att WHERE id = :sid"
            ),
            {"att": attempt_id, "sid": step_id},
        )
        await owner.commit()


async def _analysis_failed_rows(job_id: uuid.UUID) -> list[tuple[Any, ...]]:
    async with pg_session() as owner:
        return list(
            (
                await owner.execute(
                    text(
                        "SELECT actor, metadata->>'stage', metadata->>'reason', "
                        "       metadata->>'attempts' "
                        "FROM scan_job_events "
                        "WHERE job_id = :jid AND event_type = 'analysis_failed' "
                        "ORDER BY event_seq"
                    ),
                    {"jid": job_id},
                )
            ).all()
        )


@pytest.mark.integration
def test_stale_running_attempts_2_is_reclaimed_to_3() -> None:
    """Test 1: attempts=2 の stale running は reclaim され attempts=3 になる。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=2, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        engine = _engine()
        try:
            client = _RecordingClient()
            processed = await analyze_pending_steps(engine, client=client, limit=5)
            assert processed == 1
            assert len(client.requests) == 1
            state = await _state(env["step_id"])
            assert state[0] == "done"
            assert state[1] == 3
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_is_terminated_to_failed() -> None:
    """Test 2: attempts=3 の stale running が failed に終端化される。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        engine = _engine()
        try:
            client = _RecordingClient()
            processed = await analyze_pending_steps(engine, client=client, limit=5)
            assert processed == 1
            assert client.requests == []
            assert (await _state(env["step_id"]))[0] == "failed"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_preserves_attempts_clears_attempt_id_and_sets_finished_at() -> None:
    """Test 3: attempts=3 据え置き・attempt_id=NULL・finished_at/updated_at 設定。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        async with pg_session() as owner:
            old_updated = (
                await owner.execute(
                    text(
                        "UPDATE execution_steps "
                        "SET updated_at = now() - interval '60 seconds' "
                        "WHERE id = :sid RETURNING updated_at"
                    ),
                    {"sid": env["step_id"]},
                )
            ).scalar_one()
            await owner.commit()
        engine = _engine()
        try:
            await analyze_pending_steps(engine, client=_RecordingClient(), limit=5)
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 3
            assert state[2] is None
            assert state[3] is True
            async with pg_session() as owner:
                new_updated = await owner.scalar(
                    text("SELECT updated_at FROM execution_steps WHERE id = :sid"),
                    {"sid": env["step_id"]},
                )
            assert new_updated > old_updated
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_emits_single_analysis_failed_event() -> None:
    """Test 4: reason='STALE_ATTEMPT_EXHAUSTED' かつ attempts='3' の analysis_failed が 1 件。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        engine = _engine()
        try:
            await analyze_pending_steps(engine, client=_RecordingClient(), limit=5)
            rows = await _analysis_failed_rows(env["job_id"])
            assert rows == [("worker", "analysis", "STALE_ATTEMPT_EXHAUSTED", "3")]
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_keeps_hash_chain_valid() -> None:
    """Test 5: 終端化後のハッシュ鎖が verify_chain で正常と判定される。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        engine = _engine()
        try:
            await analyze_pending_steps(engine, client=_RecordingClient(), limit=5)
            async with pg_session() as owner:
                report = await verify_chain(owner, env["job_id"])
            assert report.ok is True
            assert report.actual_length == report.expected_length
            assert report.actual_length >= 2
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_not_terminated_before_threshold() -> None:
    """Test 6: started_at = now() - 100s（閾値 120s 未満）では終端化されない。"""

    async def scenario() -> None:
        # 閾値 120s に対し 20s の余裕。リモート DB の往復遅延で境界を跨ぐのを防ぐ。
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=100
        )
        old_att = uuid.uuid4()
        await _set_attempt_id(env["step_id"], old_att)
        engine = _engine()
        try:
            client = _RecordingClient()
            processed = await analyze_pending_steps(engine, client=client, limit=5)
            assert processed == 0
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "running"
            assert state[1] == 3
            assert state[2] == old_att
            assert state[3] is False
            assert await _analysis_failed_rows(env["job_id"]) == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_late_worker_after_stale_termination_writes_nothing() -> None:
    """Test 7: 終端化後に旧 attempt_id で success / failure を呼んでも状態・イベント不変。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        old_att = uuid.uuid4()
        await _set_attempt_id(env["step_id"], old_att)
        engine = _engine()
        try:
            await analyze_pending_steps(engine, client=_RecordingClient(), limit=5)
            await _finalize_success(
                engine,
                env["step_id"],
                old_att,
                [
                    ProposedFinding(
                        title="Late finding",
                        description="must be ignored",
                        cwe_id="CWE-200",
                    )
                ],
                env["evidence_ids"],
                scope=build_scope(env["host"]),
                actor="worker",
                request_id=None,
            )
            await _record_failure(engine, env["step_id"], old_att, 3, "TIMEOUT")

            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 3
            assert state[2] is None
            assert state[3] is True
            assert await _findings(env["step_id"]) == []
            assert await _analysis_failed_rows(env["job_id"]) == [
                ("worker", "analysis", "STALE_ATTEMPT_EXHAUSTED", "3")
            ]
            assert "finding_evaluated" not in await _events(env["job_id"])
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_sequential_recovery_emits_single_event() -> None:
    """Test 8(a): 連続 2 回 recovery を実行してもイベントは 1 件のみ。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        engine = _engine()
        try:
            client = _RecordingClient()
            first = await analyze_pending_steps(engine, client=client, limit=5)
            second = await analyze_pending_steps(engine, client=client, limit=5)
            assert first == 1
            assert second == 0
            assert await _analysis_failed_rows(env["job_id"]) == [
                ("worker", "analysis", "STALE_ATTEMPT_EXHAUSTED", "3")
            ]
            async with pg_session() as owner:
                assert (await verify_chain(owner, env["job_id"])).ok is True
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_concurrent_recovery_emits_single_event() -> None:
    """Test 8(b): asyncio.gather で同時 2 回 recovery してもイベントは 1 件のみ。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        await _set_attempt_id(env["step_id"], uuid.uuid4())
        engine = _engine()
        try:
            client = _RecordingClient()
            results = await asyncio.gather(
                analyze_pending_steps(engine, client=client, limit=5),
                analyze_pending_steps(engine, client=client, limit=5),
            )
            assert sorted(results) == [0, 1]
            state = await _state(env["step_id"])
            assert state[0] == "failed"
            assert state[1] == 3
            assert state[2] is None
            assert await _analysis_failed_rows(env["job_id"]) == [
                ("worker", "analysis", "STALE_ATTEMPT_EXHAUSTED", "3")
            ]
            async with pg_session() as owner:
                assert (await verify_chain(owner, env["job_id"])).ok is True
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_capped_by_limit_without_starving_recovery() -> None:
    """Test 9: exhausted 6 件 + pending 1 件 + attempts=1 stale 1 件、limit=3。"""

    async def scenario() -> None:
        exhausted = [
            await _setup(
                analysis_state="running",
                analysis_attempts=3,
                started_ago=300 + i * 10,
            )
            for i in range(6)
        ]
        for item in exhausted:
            await _set_attempt_id(item["step_id"], uuid.uuid4())
        pending = await _setup()
        reclaimable = await _setup(
            analysis_state="running", analysis_attempts=1, started_ago=200
        )
        await _set_attempt_id(reclaimable["step_id"], uuid.uuid4())

        engine = _engine()
        try:
            client = _RecordingClient()
            total = await analyze_pending_steps(engine, client=client, limit=3)

            ex_states = [
                (await _state(item["step_id"]))[0] for item in exhausted
            ]
            assert ex_states.count("failed") == 3
            assert ex_states.count("running") == 3
            assert (await _state(pending["step_id"]))[0] == "done"
            assert (await _state(reclaimable["step_id"]))[0] == "done"
            assert (await _state(reclaimable["step_id"]))[1] == 2
            assert len(client.requests) == 2
            assert total == 5
        finally:
            await engine.dispose()
            for item in exhausted:
                await _cleanup(item)
            await _cleanup(pending)
            await _cleanup(reclaimable)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_event_failure_rolls_back_and_excludes_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test 10: append_event 失敗時は running/attempts=3 に巻き戻り無限ループしない。"""

    async def scenario() -> None:
        env = await _setup(
            analysis_state="running", analysis_attempts=3, started_ago=121
        )
        old_att = uuid.uuid4()
        await _set_attempt_id(env["step_id"], old_att)
        calls = 0

        async def boom(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            raise RuntimeError("append_event boom")

        monkeypatch.setattr("app.orchestrator.append_event", boom)
        engine = _engine()
        try:
            client = _RecordingClient()
            total = await analyze_pending_steps(engine, client=client, limit=5)
            assert total == 0
            assert calls == 1
            assert client.requests == []
            state = await _state(env["step_id"])
            assert state[0] == "running"
            assert state[1] == 3
            assert state[2] == old_att
            assert state[3] is False
            assert await _analysis_failed_rows(env["job_id"]) == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


@pytest.mark.integration
def test_stale_exhausted_with_null_scan_job_terminates_without_event() -> None:
    """Test 11: scan_job_id IS NULL の exhausted はイベントなしで終端化される。"""

    async def scenario() -> None:
        host = new_host()
        org = get_settings().organization_id
        assert org is not None
        aid: uuid.UUID | None = None
        engine = _engine()
        try:
            async with pg_session() as owner:
                assessment = await create_assessment(
                    owner,
                    organization_id=org,
                    owner_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    mode="validate",
                    autonomy_level="Lv1",
                    scope=build_scope(host).to_json_dict(),
                    budget={"cost": 100},
                    commit=True,
                )
                aid = assessment.id
                step_id = (
                    await owner.execute(
                        text(
                            "INSERT INTO execution_steps ("
                            "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                            "tool_input, tier, scope_version, state, updated_at, "
                            "gate_decision, execution_status, achieved_capability, "
                            "analysis_state, analysis_attempts, analysis_attempt_id, "
                            "analysis_started_at, analysis_finished_at"
                            ") VALUES ("
                            ":aid, NULL, 1, 'http_fetch', :ph, '{}'::jsonb, 1, 1, "
                            "'succeeded', now(), 'allowed', 'success', 'passive', "
                            "'running', 3, :att, now() - interval '121 seconds', NULL"
                            ") RETURNING id"
                        ),
                        {"aid": aid, "ph": uuid.uuid4().hex, "att": uuid.uuid4()},
                    )
                ).scalar_one()
                await owner.commit()

            client = _RecordingClient()
            total = await analyze_pending_steps(engine, client=client, limit=5)
            assert total == 1
            assert client.requests == []
            state = await _state(step_id)
            assert state[0] == "failed"
            assert state[1] == 3
            assert state[2] is None
            assert state[3] is True
        finally:
            await engine.dispose()
            if aid is not None:
                async with pg_session() as owner:
                    await owner.execute(
                        text("DELETE FROM execution_steps WHERE assessment_id = :aid"),
                        {"aid": aid},
                    )
                    await owner.execute(
                        text("DELETE FROM assessments WHERE id = :aid"),
                        {"aid": aid},
                    )
                    await owner.commit()

    run_pg(scenario)
