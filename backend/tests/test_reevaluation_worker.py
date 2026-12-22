"""Task 1 Step 2: analysis_reevaluations claim / recovery / fencing / 終端化 / 実行テスト。"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.ai.contract import AnalysisResult, ProposedFinding
from app.ai.mock_ai import DeterministicMockAI, FailingMockAI, InvalidOutputMockAI
from app.core.config import get_settings
from app.orchestrator import analyze_step
from app.reevaluation_orchestrator import (
    _claim_reevaluation,
    _finalize_reevaluation_success,
    _record_reevaluation_failure,
    _record_reevaluation_skip,
    process_pending_reevaluations,
    process_reevaluation,
)
from app.services.assessment_service import create_assessment
from app.services.chain_verify import verify_chain
from app.services.errors import ReevaluationLinkError
from app.services.evidence_service import record_evidence
from app.services.finding_service import FindingCandidate, evaluate_finding
from app.services.scan_job_service import create_job
from app.worker.worker import Worker
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)

HOST_HEADERS = {"server": ["nginx/1.25"]}


class _RecordingClient:
    """呼び出しを記録する解析クライアント。"""

    def __init__(
        self,
        *,
        result: AnalysisResult | None = None,
        error: BaseException | None = None,
    ) -> None:
        self.requests: list[Any] = []
        self._result = result
        self._error = error

    async def analyze(self, request: Any) -> AnalysisResult:
        self.requests.append(request)
        if self._error is not None:
            raise self._error
        if self._result is not None:
            return self._result
        return AnalysisResult(
            findings=[
                ProposedFinding(
                    title="Server banner disclosed (reeval)",
                    description="Server header exposed under reevaluated scope.",
                    cwe_id="CWE-200",
                )
            ]
        )


def _engine():
    from tests.test_worker import _engine as worker_engine

    return worker_engine()


def _ago_expr(seconds: int | None) -> str:
    if seconds is None:
        return "NULL"
    if seconds == 0:
        return "now()"
    return f"now() - interval '{seconds} seconds'"


def _scope_hash(scope_dict: dict[str, Any]) -> str:
    canonical = json.dumps(scope_dict, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(canonical).hexdigest()


def _sqlstate(exc: BaseException) -> str | None:
    orig = getattr(exc, "orig", None)
    cause = getattr(orig, "__cause__", None)
    return (
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
    )


async def _setup_reeval(
    *,
    state: str = "pending",
    attempts: int = 0,
    attempt_id: uuid.UUID | None = None,
    started_ago: int | None = None,
    finished_ago: int | None = None,
    error_reason: str | None = None,
    request_id: str | None = None,
    requested_scope: dict[str, Any] | None = None,
    with_evidence: bool = True,
    step_analysis_state: str = "skipped",
    seq: int = 1,
) -> dict[str, Any]:
    host = new_host()
    org = get_settings().organization_id
    assert org is not None
    scope = build_scope(host)
    scope_dict = scope.to_json_dict() if requested_scope is None else requested_scope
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
            scope=scope.to_json_dict(),
            budget={"cost": 100},
            commit=False,
        )
        job = await create_job(
            owner,
            target_url=f"https://{host}/",
            scope=scope,
            profile="light",
            organization_id=org,
            assessment_id=assessment.id,
            commit=False,
        )
        step_id = (
            await owner.execute(
                text(
                    "INSERT INTO execution_steps ("
                    "assessment_id, scan_job_id, step_index, tool_id, proposal_hash, "
                    "tool_input, tier, scope_version, scope_snapshot, state, updated_at, "
                    "gate_decision, execution_status, achieved_capability, "
                    "analysis_state, analysis_attempts"
                    ") VALUES ("
                    ":aid, :jid, 1, 'http_fetch', :ph, "
                    ":ti, 1, 1, CAST(:ss AS jsonb), 'succeeded', now(), 'allowed', "
                    "'success', 'passive', :st, 1"
                    ") RETURNING id"
                ),
                {
                    "aid": assessment.id,
                    "jid": job.id,
                    "ph": uuid.uuid4().hex,
                    "ti": f'{{"method": "GET", "target_url": "https://{host}/"}}',
                    "ss": json.dumps(scope.to_json_dict()),
                    "st": step_analysis_state,
                },
            )
        ).scalar_one()

        evidence_ids: list[uuid.UUID] = []
        if with_evidence:
            ev = await record_evidence(
                owner,
                assessment_id=assessment.id,
                execution_step_id=step_id,
                scan_job_id=job.id,
                fence=job.fence,
                kind="http_response",
                source="http_adapter",
                payload={
                    "status_code": 200,
                    "final_url": f"https://{host}/",
                    "response_headers": HOST_HEADERS,
                    "response_body": "ok",
                },
            )
            evidence_ids.append(ev.id)

        reeval_id = (
            await owner.execute(
                text(
                    "INSERT INTO analysis_reevaluations ("
                    "assessment_id, execution_step_id, scan_job_id, reevaluation_seq, "
                    "state, requested_by, reason, request_id, "
                    "source_scope_version, source_scope_snapshot, "
                    "requested_scope_version, requested_scope_origin, "
                    "requested_scope_snapshot, requested_scope_hash, "
                    "attempts, attempt_id, started_at, finished_at, error_reason"
                    ") VALUES ("
                    ":aid, :sid, :jid, :seq, "
                    ":st, 'user', 're-evaluate step', :req_id, "
                    "1, CAST(:src_scope AS jsonb), "
                    "1, 'job_scope', "
                    "CAST(:req_scope AS jsonb), :shash, "
                    f":att, :att_id, {started_expr}, {finished_expr}, :err"
                    ") RETURNING id"
                ),
                {
                    "aid": assessment.id,
                    "sid": step_id,
                    "jid": job.id,
                    "seq": seq,
                    "st": state,
                    "req_id": request_id,
                    "src_scope": json.dumps(scope.to_json_dict()),
                    "req_scope": json.dumps(scope_dict),
                    "shash": _scope_hash(scope_dict),
                    "att": attempts,
                    "att_id": attempt_id,
                    "err": error_reason,
                },
            )
        ).scalar_one()
        await owner.commit()

    return {
        "host": host,
        "assessment_id": assessment.id,
        "job_id": job.id,
        "step_id": step_id,
        "reeval_id": reeval_id,
        "evidence_ids": evidence_ids,
        "scope": scope,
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
            text("DELETE FROM analysis_reevaluations WHERE assessment_id = :aid"),
            {"aid": aid},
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


async def _reeval_row(reeval_id: uuid.UUID) -> tuple[Any, ...]:
    async with pg_session() as owner:
        return (
            await owner.execute(
                text(
                    "SELECT state, attempts, attempt_id, "
                    "       started_at IS NOT NULL, finished_at IS NOT NULL, "
                    "       error_reason "
                    "FROM analysis_reevaluations WHERE id = :rid"
                ),
                {"rid": reeval_id},
            )
        ).one()


async def _events_of(job_id: uuid.UUID, event_type: str) -> list[tuple[Any, ...]]:
    async with pg_session() as owner:
        return list(
            (
                await owner.execute(
                    text(
                        "SELECT actor, request_id, metadata "
                        "FROM scan_job_events "
                        "WHERE job_id = :jid AND event_type = :et "
                        "ORDER BY event_seq"
                    ),
                    {"jid": job_id, "et": event_type},
                )
            ).all()
        )


async def _reeval_findings(reeval_id: uuid.UUID) -> list[tuple[Any, ...]]:
    async with pg_session() as owner:
        return list(
            (
                await owner.execute(
                    text(
                        "SELECT verdict, cwe_id, execution_step_id, analysis_reevaluation_id "
                        "FROM findings WHERE analysis_reevaluation_id = :rid"
                    ),
                    {"rid": reeval_id},
                )
            ).all()
        )


# --- 1. Claim 成功 ---


@pytest.mark.integration
def test_claim_sets_running_clears_error_and_finished_at() -> None:
    """Test 1: claim 成功で running / attempts+1 / attempt_id・started_at 設定 / error_reason・finished_at NULL。"""

    async def scenario() -> None:
        env = await _setup_reeval(
            state="failed",
            attempts=1,
            attempt_id=uuid.uuid4(),
            started_ago=700,
            finished_ago=650,
            error_reason="TIMEOUT",
        )
        engine = _engine()
        try:
            claimed = await _claim_reevaluation(engine, env["reeval_id"])
            assert claimed is not None
            attempt_id, attempts = claimed
            assert attempts == 2

            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "running"
            assert row[1] == 2
            assert row[2] == attempt_id
            assert row[3] is True  # started_at set
            assert row[4] is False  # finished_at cleared
            assert row[5] is None  # error_reason cleared
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 2. Claim 上限 ---


@pytest.mark.integration
def test_claim_fails_when_attempts_exhausted() -> None:
    """Test 2: attempts=3 では claim が失敗し状態不変。"""

    async def scenario() -> None:
        old_att = uuid.uuid4()
        env = await _setup_reeval(
            state="failed",
            attempts=3,
            attempt_id=old_att,
            started_ago=900,
            finished_ago=700,
            error_reason="TIMEOUT",
        )
        engine = _engine()
        try:
            assert await _claim_reevaluation(engine, env["reeval_id"]) is None
            client = _RecordingClient()
            assert (
                await process_reevaluation(engine, env["reeval_id"], client=client)
                is False
            )
            assert client.requests == []
            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "failed"
            assert row[1] == 3
            assert row[2] == old_att
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 3. 通常失敗 ---


@pytest.mark.integration
def test_normal_failure_preserves_attempt_id_and_sets_error_reason() -> None:
    """Test 3: 通常失敗で failed / attempt_id 保持 / error_reason 設定。"""

    async def scenario() -> None:
        env = await _setup_reeval()
        engine = _engine()
        try:
            ok = await process_reevaluation(
                engine, env["reeval_id"], client=InvalidOutputMockAI()
            )
            assert ok is True
            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "failed"
            assert row[1] == 1
            assert row[2] is not None  # attempt_id preserved
            assert row[4] is True  # finished_at set
            assert row[5] == "INVALID_OUTPUT"

            events = await _events_of(env["job_id"], "analysis_failed")
            assert len(events) == 1
            assert events[0][0] == "worker"
            assert events[0][2] == {
                "stage": "analysis",
                "reason": "INVALID_OUTPUT",
                "attempts": 1,
                "analysis_reevaluation_id": str(env["reeval_id"]),
            }
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 4. クールダウン前後 ---


@pytest.mark.integration
def test_failed_cooldown_blocks_before_600s_and_recovers_after() -> None:
    """Test 4: 通常失敗後 600 秒未満では recovery に載らず、経過後は載る。"""

    async def scenario() -> None:
        env = await _setup_reeval(
            state="failed",
            attempts=1,
            attempt_id=uuid.uuid4(),
            started_ago=550,
            finished_ago=500,
            error_reason="ANALYSIS_ERROR",
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            assert (
                await process_pending_reevaluations(engine, client=client, limit=5) == 0
            )
            assert client.requests == []
            assert (await _reeval_row(env["reeval_id"]))[0] == "failed"

            async with pg_session() as owner:
                await owner.execute(
                    text(
                        "UPDATE analysis_reevaluations "
                        "SET finished_at = now() - interval '601 seconds' "
                        "WHERE id = :rid"
                    ),
                    {"rid": env["reeval_id"]},
                )
                await owner.commit()

            assert (
                await process_pending_reevaluations(engine, client=client, limit=5) == 1
            )
            assert len(client.requests) == 1
            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "completed"
            assert row[1] == 2
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 5. stale exhausted 終端化 ---


@pytest.mark.integration
def test_stale_exhausted_terminates_to_failed_with_null_attempt_and_reason() -> None:
    """Test 5: attempts=3・121 秒 stale が failed / attempt_id NULL / STALE_ATTEMPT_EXHAUSTED になる。"""

    async def scenario() -> None:
        env = await _setup_reeval(
            state="running",
            attempts=3,
            attempt_id=uuid.uuid4(),
            started_ago=121,
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            total = await process_pending_reevaluations(engine, client=client, limit=5)
            assert total == 1
            assert client.requests == []

            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "failed"
            assert row[1] == 3
            assert row[2] is None  # attempt_id cleared
            assert row[4] is True  # finished_at set
            assert row[5] == "STALE_ATTEMPT_EXHAUSTED"

            events = await _events_of(env["job_id"], "analysis_failed")
            assert len(events) == 1
            assert events[0][2] == {
                "stage": "analysis",
                "reason": "STALE_ATTEMPT_EXHAUSTED",
                "attempts": 3,
                "analysis_reevaluation_id": str(env["reeval_id"]),
            }
            async with pg_session() as owner:
                assert (await verify_chain(owner, env["job_id"])).ok is True
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 6(a). stale 終端化の連続 2 回 ---


@pytest.mark.integration
def test_stale_exhausted_sequential_recovery_emits_single_event() -> None:
    """Test 6(a): stale 終端化の連続 2 回実行でイベントは 1 件のみ。"""

    async def scenario() -> None:
        env = await _setup_reeval(
            state="running", attempts=3, attempt_id=uuid.uuid4(), started_ago=121
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            first = await process_pending_reevaluations(engine, client=client, limit=5)
            second = await process_pending_reevaluations(engine, client=client, limit=5)
            assert (first, second) == (1, 0)
            events = await _events_of(env["job_id"], "analysis_failed")
            assert len(events) == 1
            assert events[0][2]["reason"] == "STALE_ATTEMPT_EXHAUSTED"
            async with pg_session() as owner:
                assert (await verify_chain(owner, env["job_id"])).ok is True
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 6(b). stale 終端化の同時 2 回 ---


@pytest.mark.integration
def test_stale_exhausted_concurrent_recovery_emits_single_event() -> None:
    """Test 6(b): asyncio.gather で stale 終端化を同時 2 回実行してもイベントは 1 件のみ。"""

    async def scenario() -> None:
        env = await _setup_reeval(
            state="running", attempts=3, attempt_id=uuid.uuid4(), started_ago=121
        )
        engine = _engine()
        try:
            client = _RecordingClient()
            results = await asyncio.gather(
                process_pending_reevaluations(engine, client=client, limit=5),
                process_pending_reevaluations(engine, client=client, limit=5),
            )
            assert sorted(results) == [0, 1]
            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "failed"
            assert row[1] == 3
            assert row[2] is None
            events = await _events_of(env["job_id"], "analysis_failed")
            assert len(events) == 1
            assert events[0][2]["reason"] == "STALE_ATTEMPT_EXHAUSTED"
            async with pg_session() as owner:
                assert (await verify_chain(owner, env["job_id"])).ok is True
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 7. SCOPE_SNAPSHOT_INVALID → skipped 遷移 ---


@pytest.mark.integration
def test_invalid_scope_snapshot_marks_skipped_without_requeue() -> None:
    """Test 7: SCOPE_SNAPSHOT_INVALID で skipped / attempt_id NULL / attempts 据え置き・再回収されない。"""

    async def scenario() -> None:
        env = await _setup_reeval(requested_scope={"broken": True}, seq=1)
        engine = _engine()
        try:
            client = _RecordingClient()
            assert (
                await process_reevaluation(engine, env["reeval_id"], client=client)
                is True
            )
            assert client.requests == []

            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "skipped"
            assert row[1] == 1  # claim 後の値で据え置き（3 へ増やさない）
            assert row[2] is None  # attempt_id cleared
            assert row[4] is True  # finished_at set
            assert row[5] == "SCOPE_SNAPSHOT_INVALID"

            events = await _events_of(env["job_id"], "analysis_failed")
            assert len(events) == 1
            assert events[0][2] == {
                "stage": "analysis",
                "reason": "SCOPE_SNAPSHOT_INVALID",
                "attempts": 1,
                "analysis_reevaluation_id": str(env["reeval_id"]),
            }

            # recovery に再選択されない
            assert (
                await process_pending_reevaluations(engine, client=client, limit=5) == 0
            )
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 8. skipped 行による active スロット解放 ---


@pytest.mark.integration
def test_skipped_reevaluation_releases_active_slot_for_next_seq() -> None:
    """Test 8: skipped 終端行は active UNIQUE スロットを占有せず、同一 step に次 seq を INSERT できる。"""

    async def scenario() -> None:
        env = await _setup_reeval(requested_scope={"broken": True}, seq=1)
        engine = _engine()
        try:
            assert (
                await process_reevaluation(
                    engine, env["reeval_id"], client=_RecordingClient()
                )
                is True
            )
            assert (await _reeval_row(env["reeval_id"]))[0] == "skipped"

            scope_dict = env["scope"].to_json_dict()
            async with pg_session() as owner:
                rid2 = (
                    await owner.execute(
                        text(
                            "INSERT INTO analysis_reevaluations ("
                            "assessment_id, execution_step_id, scan_job_id, reevaluation_seq, "
                            "state, requested_by, reason, "
                            "source_scope_version, requested_scope_version, "
                            "requested_scope_origin, requested_scope_snapshot, requested_scope_hash"
                            ") VALUES ("
                            ":aid, :sid, :jid, 2, 'pending', 'user', 'retry with valid scope', "
                            "1, 1, 'job_scope', CAST(:req_scope AS jsonb), :shash"
                            ") RETURNING id"
                        ),
                        {
                            "aid": env["assessment_id"],
                            "sid": env["step_id"],
                            "jid": env["job_id"],
                            "req_scope": json.dumps(scope_dict),
                            "shash": _scope_hash(scope_dict),
                        },
                    )
                ).scalar_one()
                await owner.commit()
            assert rid2 != env["reeval_id"]
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 9. completed ---


@pytest.mark.integration
def test_completed_sets_finished_at_preserves_attempt_id_and_leaves_step_untouched() -> None:
    """Test 9: completed で finished_at 設定 / attempt_id 保持 / Finding 保存 / execution_steps.analysis_state 不変。"""

    async def scenario() -> None:
        env = await _setup_reeval(step_analysis_state="skipped")
        engine = _engine()
        try:
            client = _RecordingClient()
            assert (
                await process_reevaluation(engine, env["reeval_id"], client=client)
                is True
            )
            assert len(client.requests) == 1

            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "completed"
            assert row[1] == 1
            assert row[2] is not None  # attempt_id preserved
            assert row[4] is True  # finished_at set
            assert row[5] is None

            findings = await _reeval_findings(env["reeval_id"])
            assert len(findings) == 1
            assert findings[0] == (
                "confirmed",
                "CWE-200",
                env["step_id"],
                env["reeval_id"],
            )

            async with pg_session() as owner:
                step_state = await owner.scalar(
                    text("SELECT analysis_state FROM execution_steps WHERE id = :sid"),
                    {"sid": env["step_id"]},
                )
            assert step_state == "skipped"
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 10. Evidence 0 件 ---


@pytest.mark.integration
def test_empty_evidence_completes_without_calling_client() -> None:
    """Test 10: Evidence 0 件で client.analyze 非呼出、completed、Finding 0 件。"""

    async def scenario() -> None:
        env = await _setup_reeval(with_evidence=False)
        engine = _engine()
        try:
            client = _RecordingClient()
            assert (
                await process_reevaluation(engine, env["reeval_id"], client=client)
                is True
            )
            assert client.requests == []
            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "completed"
            assert row[4] is True
            assert await _reeval_findings(env["reeval_id"]) == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 11. request_id 伝搬 ---


@pytest.mark.integration
def test_request_id_propagates_to_finding_evaluated_and_analysis_failed() -> None:
    """Test 11: reevaluation.request_id が finding_evaluated と analysis_failed に伝搬する。"""

    async def scenario() -> None:
        env_ok = await _setup_reeval(request_id="req-reeval-ok-01")
        env_fail = await _setup_reeval(request_id="req-reeval-fail-02")
        env_stale = await _setup_reeval(
            state="running",
            attempts=3,
            attempt_id=uuid.uuid4(),
            started_ago=121,
            request_id="req-reeval-stale-03",
        )
        engine = _engine()
        try:
            assert (
                await process_reevaluation(
                    engine, env_ok["reeval_id"], client=_RecordingClient()
                )
                is True
            )
            fe = await _events_of(env_ok["job_id"], "finding_evaluated")
            assert len(fe) == 1
            assert fe[0][1] == "req-reeval-ok-01"
            assert fe[0][2]["analysis_reevaluation_id"] == str(env_ok["reeval_id"])

            assert (
                await process_reevaluation(
                    engine, env_fail["reeval_id"], client=FailingMockAI()
                )
                is True
            )
            af = await _events_of(env_fail["job_id"], "analysis_failed")
            assert len(af) == 1
            assert af[0][1] == "req-reeval-fail-02"
            assert af[0][2]["analysis_reevaluation_id"] == str(env_fail["reeval_id"])

            terminated = await process_pending_reevaluations(
                engine, client=_RecordingClient(), limit=5
            )
            assert terminated == 1
            af_stale = await _events_of(env_stale["job_id"], "analysis_failed")
            assert len(af_stale) == 1
            assert af_stale[0][1] == "req-reeval-stale-03"
            assert af_stale[0][2]["reason"] == "STALE_ATTEMPT_EXHAUSTED"
            assert af_stale[0][2]["analysis_reevaluation_id"] == str(
                env_stale["reeval_id"]
            )
        finally:
            await engine.dispose()
            await _cleanup(env_ok)
            await _cleanup(env_fail)
            await _cleanup(env_stale)

    run_pg(scenario)


# --- 12. finding_evaluated の analysis_reevaluation_id 有無 & dedup 分離 ---


@pytest.mark.integration
def test_finding_evaluated_metadata_distinguishes_initial_and_reevaluation() -> None:
    """Test 12: finding_evaluated に再評価のみ analysis_reevaluation_id が入り、初回解析には入らない。"""

    async def scenario() -> None:
        env = await _setup_reeval(step_analysis_state="pending")
        engine = _engine()
        try:
            # 初回解析（analyze_step）
            assert (
                await analyze_step(engine, env["step_id"], client=_RecordingClient())
                is True
            )
            # 同一ステップ・同一 CWE に対して再評価を実行（uq_findings_step_cwe / uq_findings_reeval_cwe 分離確認）
            assert (
                await process_reevaluation(
                    engine, env["reeval_id"], client=_RecordingClient()
                )
                is True
            )
            fe = await _events_of(env["job_id"], "finding_evaluated")
            assert len(fe) == 2
            assert "analysis_reevaluation_id" not in fe[0][2]
            assert fe[1][2]["analysis_reevaluation_id"] == str(env["reeval_id"])

            # 再評価の同一 (analysis_reevaluation_id, cwe_id) 重複登録は created=False
            async with pg_session() as owner:
                dup = await evaluate_finding(
                    owner,
                    candidate=FindingCandidate(
                        assessment_id=env["assessment_id"],
                        title="Duplicate reeval finding",
                        description="should hit uq_findings_reeval_cwe",
                        evidence_ids=env["evidence_ids"],
                        execution_step_id=env["step_id"],
                        analysis_reevaluation_id=env["reeval_id"],
                        cwe_id="CWE-200",
                        achieved_capability="passive",
                        reference_ids=["CWE-200"],
                    ),
                    actor="worker",
                    commit=True,
                )
            assert dup.created is False
            assert len(await _events_of(env["job_id"], "finding_evaluated")) == 2
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 13. ReevaluationLinkError ---


@pytest.mark.integration
def test_evaluate_finding_raises_reevaluation_link_error_when_step_unresolved() -> None:
    """Test 13: analysis_reevaluation_id 非 None かつ resolved_step_id=None で ReevaluationLinkError。"""

    async def scenario() -> None:
        env = await _setup_reeval()
        try:
            async with pg_session() as owner:
                with pytest.raises(ReevaluationLinkError):
                    await evaluate_finding(
                        owner,
                        candidate=FindingCandidate(
                            assessment_id=env["assessment_id"],
                            title="Unlinked reeval finding",
                            description="step does not exist",
                            evidence_ids=env["evidence_ids"],
                            execution_step_id=uuid.uuid4(),
                            analysis_reevaluation_id=env["reeval_id"],
                            cwe_id="CWE-200",
                            achieved_capability="passive",
                            reference_ids=["CWE-200"],
                        ),
                        actor="worker",
                        commit=False,
                    )
                await owner.rollback()
            assert await _reeval_findings(env["reeval_id"]) == []
        finally:
            await _cleanup(env)

    run_pg(scenario)


# --- 14. stale 終端化の append_event 失敗時ロールバック＆除外 ---


@pytest.mark.integration
def test_stale_exhausted_event_failure_rolls_back_and_does_not_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test 14: append_event 失敗で stale 終端化が rollback され running のまま無限ループしない。"""

    async def scenario() -> None:
        old_att = uuid.uuid4()
        env = await _setup_reeval(
            state="running",
            attempts=3,
            attempt_id=old_att,
            started_ago=121,
        )
        calls = 0

        async def boom(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            raise RuntimeError("append_event boom")

        monkeypatch.setattr("app.reevaluation_orchestrator.append_event", boom)
        engine = _engine()
        try:
            client = _RecordingClient()
            total = await process_pending_reevaluations(engine, client=client, limit=5)
            assert total == 0
            assert calls == 1
            assert client.requests == []

            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "running"
            assert row[1] == 3
            assert row[2] == old_att
            assert row[4] is False
            assert row[5] is None
            assert await _events_of(env["job_id"], "analysis_failed") == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 15. 旧 attempt_id の遅延書き込み空振り ---


@pytest.mark.integration
def test_late_worker_with_old_attempt_id_writes_nothing() -> None:
    """Test 15: 旧 attempt_id による完了・失敗・スキップ書き込みがすべて空振りする。"""

    async def scenario() -> None:
        old_att = uuid.uuid4()
        env = await _setup_reeval(
            state="running",
            attempts=3,
            attempt_id=old_att,
            started_ago=121,
        )
        engine = _engine()
        try:
            # 先に stale 終端化で failed + attempt_id=NULL になる
            assert (
                await process_pending_reevaluations(
                    engine, client=_RecordingClient(), limit=5
                )
                == 1
            )

            candidate = FindingCandidate(
                assessment_id=env["assessment_id"],
                title="Late finding",
                description="must be ignored",
                evidence_ids=env["evidence_ids"],
                execution_step_id=env["step_id"],
                analysis_reevaluation_id=env["reeval_id"],
                cwe_id="CWE-200",
                achieved_capability="passive",
                reference_ids=["CWE-200"],
            )
            await _finalize_reevaluation_success(
                engine, env["reeval_id"], old_att, [candidate]
            )
            await _record_reevaluation_failure(
                engine, env["reeval_id"], old_att, 3, "TIMEOUT"
            )
            await _record_reevaluation_skip(engine, env["reeval_id"], old_att)

            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "failed"
            assert row[1] == 3
            assert row[2] is None
            assert row[5] == "STALE_ATTEMPT_EXHAUSTED"
            assert await _reeval_findings(env["reeval_id"]) == []
            assert len(await _events_of(env["job_id"], "analysis_failed")) == 1
            assert await _events_of(env["job_id"], "finding_evaluated") == []
        finally:
            await engine.dispose()
            await _cleanup(env)

    run_pg(scenario)


# --- 16. Worker._recover_analysis の例外分離 ---


@pytest.mark.integration
def test_worker_recovery_isolates_step_and_reevaluation_failures(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Test 16: analyze_pending_steps 例外でも再評価バッチが走り、逆もまた然り。"""

    async def scenario() -> None:
        engine = _engine()
        try:
            # (a) analyze_pending_steps が失敗しても process_pending_reevaluations が実行される
            reeval_called = 0

            async def step_boom(*args: Any, **kwargs: Any) -> int:
                raise RuntimeError("step recovery boom")

            async def reeval_ok(*args: Any, **kwargs: Any) -> int:
                nonlocal reeval_called
                reeval_called += 1
                return 0

            monkeypatch.setattr("app.orchestrator.analyze_pending_steps", step_boom)
            monkeypatch.setattr(
                "app.reevaluation_orchestrator.process_pending_reevaluations",
                reeval_ok,
            )
            now = [1000.0]
            worker = Worker(
                engine,
                worker_id="reeval-iso-w1",
                analysis_client=DeterministicMockAI(),
                clock=lambda: now[0],
            )
            await worker._recover_analysis()
            assert reeval_called == 1

            # (b) process_pending_reevaluations が失敗しても analyze_pending_steps が実行される
            step_called = 0

            async def step_ok(*args: Any, **kwargs: Any) -> int:
                nonlocal step_called
                step_called += 1
                return 0

            async def reeval_boom(*args: Any, **kwargs: Any) -> int:
                raise RuntimeError("reeval recovery boom")

            monkeypatch.setattr("app.orchestrator.analyze_pending_steps", step_ok)
            monkeypatch.setattr(
                "app.reevaluation_orchestrator.process_pending_reevaluations",
                reeval_boom,
            )
            now[0] += 61.0
            await worker._recover_analysis()
            assert step_called == 1
        finally:
            await engine.dispose()

    run_pg(scenario)


# --- 17. ck_analysis_reevaluations_state が skipped を受理 ---


@pytest.mark.integration
def test_state_check_accepts_skipped_and_rejects_unknown() -> None:
    """Test 17: ck_analysis_reevaluations_state が skipped を受理し不正値を拒否する。"""

    async def scenario() -> None:
        env = await _setup_reeval(
            state="skipped",
            attempts=1,
            error_reason="SCOPE_SNAPSHOT_INVALID",
            finished_ago=0,
        )
        try:
            row = await _reeval_row(env["reeval_id"])
            assert row[0] == "skipped"

            async with pg_session() as owner:
                with pytest.raises(IntegrityError) as exc:
                    await owner.execute(
                        text(
                            "UPDATE analysis_reevaluations SET state = 'bogus' WHERE id = :rid"
                        ),
                        {"rid": env["reeval_id"]},
                    )
                assert _sqlstate(exc.value) == "23514"
                await owner.rollback()
        finally:
            await _cleanup(env)

    run_pg(scenario)
