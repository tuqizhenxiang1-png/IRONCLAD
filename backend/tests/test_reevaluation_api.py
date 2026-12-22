"""Task 1 Step 3: 分析再評価の作成・キャンセル・参照 API 統合テスト。実 DB 必須。"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.ai.contract import AnalysisResult, ProposedFinding
from app.core.config import Settings, get_settings
from app.core.database import create_migration_engine
from app.core.org_context import set_org_context
from app.main import create_app
from app.reevaluation_orchestrator import (
    _finalize_reevaluation_success,
    process_reevaluation,
)
from app.services.assessment_service import create_assessment
from app.services.errors import (
    ReevaluationNotCancellableError,
    ReevaluationRunningError,
)
from app.services.evidence_service import _canonical_bytes, record_evidence
from app.services.finding_service import FindingCandidate
from app.services.reevaluation_service import cancel_reevaluation
from app.services.scan_job_service import create_job
from tests.conftest import (
    build_scope,
    new_host,
    pg_session,
    purge_host,
    run_pg,
)

_SUMMARY_KEYS = {
    "id",
    "reevaluation_seq",
    "state",
    "error_reason",
    "attempts",
    "created_at",
    "finished_at",
}

_DETAIL_KEYS = _SUMMARY_KEYS | {
    "requested_by",
    "reason",
    "requested_scope_origin",
    "requested_scope_version",
    "requested_scope_hash",
    "requested_scope_snapshot",
    "source_scope_snapshot",
    "cancelled_by",
    "cancelled_at",
    "cancel_reason",
    "started_at",
}


class _FixedClient:
    async def analyze(self, request: Any) -> AnalysisResult:
        return AnalysisResult(
            findings=[
                ProposedFinding(
                    title="Reeval banner",
                    description="Banner exposed.",
                    cwe_id="CWE-200",
                )
            ]
        )


@pytest.fixture()
def client() -> Iterator[TestClient]:
    app: FastAPI = create_app(Settings(log_level="CRITICAL"))
    with TestClient(app) as test_client:
        yield test_client


def _base_url(aid: uuid.UUID, sid: uuid.UUID) -> str:
    return f"/assessments/{aid}/steps/{sid}/reevaluations"


def _scope_hash(scope_dict: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_bytes(scope_dict)).hexdigest()


async def _seed_step(
    *,
    org_id: uuid.UUID | None = None,
    analysis_state: str | None = "skipped",
    analysis_attempts: int = 1,
    with_job: bool = True,
    with_evidence: bool = False,
    corrupt_job_scope: bool = False,
    step_scope_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    host = new_host()
    resolved_org = org_id or get_settings().organization_id
    assert resolved_org is not None
    scope = build_scope(host)
    scope_dict = scope.to_json_dict()

    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=resolved_org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="validate",
            autonomy_level="Lv1",
            scope=scope_dict,
            budget={"cost": 100},
            commit=False,
        )
        job_id: uuid.UUID | None = None
        fence = 0
        if with_job:
            job = await create_job(
                owner,
                target_url=f"https://{host}/",
                scope=scope,
                profile="light",
                organization_id=resolved_org,
                assessment_id=assessment.id,
                commit=False,
            )
            job_id = job.id
            fence = job.fence
            if corrupt_job_scope:
                await owner.execute(
                    text("UPDATE scan_jobs SET scope = '{\"broken\": true}'::jsonb WHERE id = :jid"),
                    {"jid": job_id},
                )

        snap_json = (
            json.dumps(step_scope_snapshot)
            if step_scope_snapshot is not None
            else json.dumps(scope_dict)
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
                    "'success', 'passive', :st, :att"
                    ") RETURNING id"
                ),
                {
                    "aid": assessment.id,
                    "jid": job_id,
                    "ph": uuid.uuid4().hex,
                    "ti": json.dumps({"method": "GET", "target_url": f"https://{host}/"}),
                    "ss": snap_json,
                    "st": analysis_state,
                    "att": analysis_attempts,
                },
            )
        ).scalar_one()

        evidence_ids: list[uuid.UUID] = []
        if with_evidence and job_id is not None:
            ev = await record_evidence(
                owner,
                assessment_id=assessment.id,
                execution_step_id=step_id,
                scan_job_id=job_id,
                fence=fence,
                kind="http_response",
                source="http_adapter",
                payload={
                    "status_code": 200,
                    "final_url": f"https://{host}/",
                    "response_headers": {"server": ["nginx/1.25"]},
                    "response_body": "ok",
                },
            )
            evidence_ids.append(ev.id)

        await owner.commit()

    return {
        "host": host,
        "org_id": resolved_org,
        "assessment_id": assessment.id,
        "job_id": job_id,
        "step_id": step_id,
        "scope": scope,
        "scope_dict": scope_dict,
        "evidence_ids": evidence_ids,
    }


async def _insert_reeval_row(
    env: dict[str, Any],
    *,
    seq: int = 1,
    state: str = "pending",
    attempts: int = 0,
    attempt_id: uuid.UUID | None = None,
    error_reason: str | None = None,
    cancelled_by: str | None = None,
    cancelled_at_sql: str = "NULL",
    started_at_sql: str = "NULL",
    finished_at_sql: str = "NULL",
    request_id: str | None = None,
) -> uuid.UUID:
    scope_dict = env["scope_dict"]
    async with pg_session() as owner:
        rid = (
            await owner.execute(
                text(
                    "INSERT INTO analysis_reevaluations ("
                    "assessment_id, execution_step_id, scan_job_id, reevaluation_seq, "
                    "state, requested_by, reason, request_id, "
                    "source_scope_version, source_scope_snapshot, "
                    "requested_scope_version, requested_scope_origin, "
                    "requested_scope_snapshot, requested_scope_hash, "
                    "attempts, attempt_id, started_at, finished_at, "
                    "error_reason, cancelled_by, cancelled_at"
                    ") VALUES ("
                    ":aid, :sid, :jid, :seq, "
                    ":st, 'user', 'seeded', :req_id, "
                    "1, CAST(:sc AS jsonb), 1, 'job_scope', "
                    "CAST(:sc AS jsonb), :shash, "
                    f":att, :att_id, {started_at_sql}, {finished_at_sql}, "
                    f":err, :cby, {cancelled_at_sql}"
                    ") RETURNING id"
                ),
                {
                    "aid": env["assessment_id"],
                    "sid": env["step_id"],
                    "jid": env["job_id"],
                    "seq": seq,
                    "st": state,
                    "req_id": request_id,
                    "sc": json.dumps(scope_dict),
                    "shash": _scope_hash(scope_dict),
                    "att": attempts,
                    "att_id": attempt_id,
                    "err": error_reason,
                    "cby": cancelled_by,
                },
            )
        ).scalar_one()
        await owner.commit()
    return rid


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


# =====================================================================
# 作成 (1..15)
# =====================================================================


@pytest.mark.integration
def test_create_from_skipped_returns_201(client: TestClient) -> None:
    """1. skipped から 201。"""
    env = run_pg(lambda: _seed_step(analysis_state="skipped", analysis_attempts=1))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "  re-analyze skipped step  "},
        )
        assert res.status_code == 201, res.text
        body = res.json()
        assert body["reevaluation_seq"] == 1
        assert body["state"] == "pending"
        assert body["attempts"] == 0
        assert body["requested_by"] == "user"
        assert body["reason"] == "re-analyze skipped step"
        assert body["requested_scope_origin"] == "job_scope"
        assert body["requested_scope_version"] == 1
        assert body["requested_scope_hash"] == _scope_hash(env["scope_dict"])
        assert body["error_reason"] is None
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_from_failed_attempts_3_returns_201(client: TestClient) -> None:
    """2. failed(attempts=3) から 201。"""
    env = run_pg(lambda: _seed_step(analysis_state="failed", analysis_attempts=3))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "retry exhausted failure"},
        )
        assert res.status_code == 201, res.text
        assert res.json()["state"] == "pending"
        assert res.json()["reevaluation_seq"] == 1
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_from_failed_attempts_2_returns_409(client: TestClient) -> None:
    """3. failed(attempts=2) は 409 step_not_reevaluable。"""
    env = run_pg(lambda: _seed_step(analysis_state="failed", analysis_attempts=2))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "too early"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "step_not_reevaluable"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_from_done_returns_409(client: TestClient) -> None:
    """4. done は 409。"""
    env = run_pg(lambda: _seed_step(analysis_state="done", analysis_attempts=1))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "done not allowed"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "step_not_reevaluable"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_from_pending_returns_409(client: TestClient) -> None:
    """5. pending は 409。"""
    env = run_pg(lambda: _seed_step(analysis_state="pending", analysis_attempts=0))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "pending not allowed"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "step_not_reevaluable"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_from_running_returns_409(client: TestClient) -> None:
    """6. running は 409。"""
    env = run_pg(lambda: _seed_step(analysis_state="running", analysis_attempts=1))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "running not allowed"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "step_not_reevaluable"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_with_null_scan_job_returns_409(client: TestClient) -> None:
    """7. scan_job_id IS NULL は 409。"""
    env = run_pg(
        lambda: _seed_step(analysis_state="skipped", analysis_attempts=1, with_job=False)
    )
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "no job"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "step_not_reevaluable"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_missing_step_returns_404(client: TestClient) -> None:
    """8. step 不存在 404。"""
    env = run_pg(lambda: _seed_step())
    try:
        res = client.post(
            _base_url(env["assessment_id"], uuid.uuid4()),
            json={"reason": "missing step"},
        )
        assert res.status_code == 404
        assert res.json()["error"]["code"] == "reevaluation_not_found"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_mismatched_assessment_returns_404(client: TestClient) -> None:
    """9. assessment 不一致 404。"""
    env1 = run_pg(lambda: _seed_step())
    env2 = run_pg(lambda: _seed_step())
    try:
        res = client.post(
            _base_url(env2["assessment_id"], env1["step_id"]),
            json={"reason": "wrong parent"},
        )
        assert res.status_code == 404
        assert res.json()["error"]["code"] == "reevaluation_not_found"
    finally:
        run_pg(lambda: _cleanup(env1))
        run_pg(lambda: _cleanup(env2))


@pytest.mark.integration
def test_create_with_invalid_job_scope_returns_422(client: TestClient) -> None:
    """10. job.scope が不正 JSON で 422 invalid_job_scope。"""
    env = run_pg(lambda: _seed_step(corrupt_job_scope=True))
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "corrupt scope"},
        )
        assert res.status_code == 422
        assert res.json()["error"]["code"] == "invalid_job_scope"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_at_seq_limit_10_returns_409(client: TestClient) -> None:
    """11. seq 上限（10 件投入済み）で 409 reevaluation_limit_reached。"""
    env = run_pg(lambda: _seed_step())
    try:
        async def seed_10() -> None:
            for seq in range(1, 11):
                await _insert_reeval_row(
                    env, seq=seq, state="completed", attempts=1, finished_at_sql="now()"
                )

        run_pg(seed_10)
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "eleventh attempt"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "reevaluation_limit_reached"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_with_active_reevaluation_returns_409(client: TestClient) -> None:
    """12. active 行が存在する状態で 409 active_reevaluation_exists。"""
    env = run_pg(lambda: _seed_step())
    try:
        run_pg(lambda: _insert_reeval_row(env, seq=1, state="pending"))
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "duplicate active"},
        )
        assert res.status_code == 409
        assert res.json()["error"]["code"] == "active_reevaluation_exists"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_sequential_create_increments_seq_1_then_2(client: TestClient) -> None:
    """13. 同一 step への連続作成（1 件目を終端化後）で seq が 1, 2 と増える。"""
    env = run_pg(lambda: _seed_step())
    try:
        url = _base_url(env["assessment_id"], env["step_id"])
        r1 = client.post(url, json={"reason": "first"})
        assert r1.status_code == 201, r1.text
        assert r1.json()["reevaluation_seq"] == 1
        rid1 = r1.json()["id"]

        # 1 件目をキャンセルして active スロット解放
        rc = client.post(f"{url}/{rid1}/cancel", json={"cancel_reason": "replace"})
        assert rc.status_code == 200, rc.text

        r2 = client.post(url, json={"reason": "second"})
        assert r2.status_code == 201, r2.text
        assert r2.json()["reevaluation_seq"] == 2
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_with_blank_reason_returns_422(client: TestClient) -> None:
    """14. reason 空白のみで 422。"""
    env = run_pg(lambda: _seed_step())
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "   \t  "},
        )
        assert res.status_code == 422
        assert res.json()["error"]["code"] == "validation_error"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_rejects_requested_by_in_body_with_422(client: TestClient) -> None:
    """15. body に requested_by を入れると extra='forbid' で 422。"""
    env = run_pg(lambda: _seed_step())
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "valid", "requested_by": "spoofed-admin"},
        )
        assert res.status_code == 422
        assert res.json()["error"]["code"] == "validation_error"
    finally:
        run_pg(lambda: _cleanup(env))


# =====================================================================
# キャンセル (16..22)
# =====================================================================


@pytest.mark.integration
def test_cancel_pending_returns_200(client: TestClient) -> None:
    """16. pending を 200 でキャンセル。"""
    env = run_pg(lambda: _seed_step())
    try:
        rid = run_pg(lambda: _insert_reeval_row(env, seq=1, state="pending"))
        res = client.post(
            f"{_base_url(env['assessment_id'], env['step_id'])}/{rid}/cancel",
            json={"cancel_reason": "no longer needed"},
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["id"] == str(rid)
        assert body["state"] == "cancelled"
        assert body["cancel_reason"] == "no longer needed"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_cancel_failed_attempts_1_returns_200(client: TestClient) -> None:
    """17. failed(attempts=1) を 200 でキャンセル。"""
    env = run_pg(lambda: _seed_step())
    try:
        rid = run_pg(
            lambda: _insert_reeval_row(
                env,
                seq=1,
                state="failed",
                attempts=1,
                error_reason="TIMEOUT",
                finished_at_sql="now()",
            )
        )
        res = client.post(
            f"{_base_url(env['assessment_id'], env['step_id'])}/{rid}/cancel",
        )
        assert res.status_code == 200, res.text
        assert res.json()["state"] == "cancelled"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_cancel_running_returns_409_running(client: TestClient) -> None:
    """18. running は 409 reevaluation_running。"""
    env = run_pg(lambda: _seed_step())
    try:
        rid = run_pg(
            lambda: _insert_reeval_row(
                env,
                seq=1,
                state="running",
                attempts=1,
                attempt_id=uuid.uuid4(),
                started_at_sql="now()",
            )
        )
        res = client.post(
            f"{_base_url(env['assessment_id'], env['step_id'])}/{rid}/cancel",
        )
        assert res.status_code == 409, res.text
        assert res.json()["error"]["code"] == "reevaluation_running"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
@pytest.mark.parametrize(
    ("state", "attempts", "extra"),
    [
        ("cancelled", 0, {"cancelled_by": "user", "cancelled_at_sql": "now()"}),
        ("completed", 1, {"finished_at_sql": "now()"}),
        (
            "skipped",
            1,
            {"error_reason": "SCOPE_SNAPSHOT_INVALID", "finished_at_sql": "now()"},
        ),
        ("failed", 3, {"error_reason": "TIMEOUT", "finished_at_sql": "now()"}),
    ],
    ids=["cancelled", "completed", "skipped", "failed_exhausted"],
)
def test_cancel_terminal_states_return_409_not_cancellable(
    client: TestClient,
    state: str,
    attempts: int,
    extra: dict[str, Any],
) -> None:
    """19. cancelled / completed / skipped / failed(attempts=3) は 409 reevaluation_not_cancellable。"""
    env = run_pg(lambda: _seed_step())
    try:
        rid = run_pg(
            lambda: _insert_reeval_row(
                env, seq=1, state=state, attempts=attempts, **extra
            )
        )
        res = client.post(
            f"{_base_url(env['assessment_id'], env['step_id'])}/{rid}/cancel",
        )
        assert res.status_code == 409, res.text
        assert res.json()["error"]["code"] == "reevaluation_not_cancellable"
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_cancel_other_org_mismatched_parent_or_missing_returns_404(
    client: TestClient,
) -> None:
    """20. 他組織・親子不一致・不存在は 404。"""
    env_own = run_pg(lambda: _seed_step())
    env_other_parent = run_pg(lambda: _seed_step())
    env_other_org = run_pg(lambda: _seed_step(org_id=uuid.uuid4()))
    try:
        rid_own = run_pg(lambda: _insert_reeval_row(env_own, seq=1, state="pending"))
        rid_other_org = run_pg(
            lambda: _insert_reeval_row(env_other_org, seq=1, state="pending")
        )

        # 不存在
        r_missing = client.post(
            f"{_base_url(env_own['assessment_id'], env_own['step_id'])}/{uuid.uuid4()}/cancel"
        )
        assert r_missing.status_code == 404
        assert r_missing.json()["error"]["code"] == "reevaluation_not_found"

        # 親子不一致（別 assessment / 別 step）
        r_parent = client.post(
            f"{_base_url(env_other_parent['assessment_id'], env_other_parent['step_id'])}/{rid_own}/cancel"
        )
        assert r_parent.status_code == 404
        assert r_parent.json()["error"]["code"] == "reevaluation_not_found"

        # 他組織
        r_org = client.post(
            f"{_base_url(env_other_org['assessment_id'], env_other_org['step_id'])}/{rid_other_org}/cancel"
        )
        assert r_org.status_code == 404
        assert r_org.json()["error"]["code"] == "reevaluation_not_found"
    finally:
        run_pg(lambda: _cleanup(env_own))
        run_pg(lambda: _cleanup(env_other_parent))
        run_pg(lambda: _cleanup(env_other_org))


@pytest.mark.integration
def test_cancel_sets_cancelled_at_cancelled_by_and_finished_at(
    client: TestClient,
) -> None:
    """21. cancelled_at / cancelled_by='user' / finished_at（トリガ上書き）が設定される。"""
    env = run_pg(lambda: _seed_step())
    try:
        rid = run_pg(lambda: _insert_reeval_row(env, seq=1, state="pending"))
        before = datetime.now(UTC) - timedelta(seconds=5)
        res = client.post(
            f"{_base_url(env['assessment_id'], env['step_id'])}/{rid}/cancel",
            json={"cancel_reason": "audit check"},
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert body["cancelled_by"] == "user"
        assert body["cancelled_at"] is not None
        assert body["finished_at"] is not None
        assert body["cancel_reason"] == "audit check"

        async def check() -> None:
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT state, cancelled_by, cancelled_at, finished_at, updated_at "
                            "FROM analysis_reevaluations WHERE id = :rid"
                        ),
                        {"rid": rid},
                    )
                ).one()
            assert row[0] == "cancelled"
            assert row[1] == "user"
            assert row[2] is not None and row[2] >= before
            assert row[3] is not None and row[3] >= before
            assert row[4] is not None and row[4] >= before

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_concurrent_worker_and_cancel_stay_consistent() -> None:
    """22. Worker 実行・完了と app_web キャンセルの並行実行（asyncio.gather）で不整合が出ない。"""

    async def scenario() -> None:
        settings = get_settings()
        org = settings.organization_id
        assert org is not None
        worker_eng = create_migration_engine(settings, url=settings.worker_db_url)
        web_eng = create_migration_engine(settings, url=settings.web_db_url)

        # (a) pending に対する process_reevaluation vs cancel_reevaluation
        env1 = await _seed_step(with_evidence=True)
        # (b) running に対する _finalize_reevaluation_success vs cancel_reevaluation
        env2 = await _seed_step(with_evidence=True)
        try:
            rid1 = await _insert_reeval_row(env1, seq=1, state="pending")

            async def run_web_cancel(env: dict[str, Any], rid: uuid.UUID) -> str:
                async with AsyncSession(web_eng, expire_on_commit=False) as web_sess:
                    await set_org_context(web_sess, org)
                    try:
                        await cancel_reevaluation(
                            web_sess,
                            assessment_id=env["assessment_id"],
                            step_id=env["step_id"],
                            reeval_id=rid,
                            cancel_reason="race",
                        )
                        await web_sess.commit()
                        return "cancelled"
                    except ReevaluationRunningError:
                        await web_sess.rollback()
                        return "running"
                    except ReevaluationNotCancellableError:
                        await web_sess.rollback()
                        return "not_cancellable"

            worker_res, cancel_res = await asyncio.gather(
                process_reevaluation(worker_eng, rid1, client=_FixedClient()),
                run_web_cancel(env1, rid1),
            )

            async with pg_session() as owner:
                row1 = (
                    await owner.execute(
                        text(
                            "SELECT state, cancelled_by, cancelled_at, finished_at "
                            "FROM analysis_reevaluations WHERE id = :rid"
                        ),
                        {"rid": rid1},
                    )
                ).one()
                f_cnt1 = await owner.scalar(
                    text(
                        "SELECT count(*) FROM findings WHERE analysis_reevaluation_id = :rid"
                    ),
                    {"rid": rid1},
                )

            if cancel_res == "cancelled":
                assert worker_res is False
                assert row1[0] == "cancelled"
                assert row1[1] == "user"
                assert row1[2] is not None
                assert row1[3] is not None
                assert f_cnt1 == 0
            else:
                assert cancel_res in ("running", "not_cancellable")
                assert worker_res is True
                assert row1[0] == "completed"
                assert row1[1] is None
                assert row1[2] is None
                assert row1[3] is not None
                assert f_cnt1 == 1

            # (b) running 中の Worker 完了確定 vs cancel
            att2 = uuid.uuid4()
            rid2 = await _insert_reeval_row(
                env2,
                seq=1,
                state="running",
                attempts=1,
                attempt_id=att2,
                started_at_sql="now()",
            )
            cand2 = FindingCandidate(
                assessment_id=env2["assessment_id"],
                title="Race complete finding",
                description="desc",
                evidence_ids=env2["evidence_ids"],
                execution_step_id=env2["step_id"],
                analysis_reevaluation_id=rid2,
                cwe_id="CWE-200",
                achieved_capability="passive",
                reference_ids=["CWE-200"],
            )
            _, cancel_res2 = await asyncio.gather(
                _finalize_reevaluation_success(worker_eng, rid2, att2, [cand2]),
                run_web_cancel(env2, rid2),
            )
            assert cancel_res2 in ("running", "not_cancellable")
            async with pg_session() as owner:
                row2 = (
                    await owner.execute(
                        text(
                            "SELECT state, cancelled_by, cancelled_at, finished_at "
                            "FROM analysis_reevaluations WHERE id = :rid"
                        ),
                        {"rid": rid2},
                    )
                ).one()
                f_cnt2 = await owner.scalar(
                    text(
                        "SELECT count(*) FROM findings WHERE analysis_reevaluation_id = :rid"
                    ),
                    {"rid": rid2},
                )
            assert row2[0] == "completed"
            assert row2[1] is None
            assert row2[2] is None
            assert row2[3] is not None
            assert f_cnt2 == 1
        finally:
            await worker_eng.dispose()
            await web_eng.dispose()
            await _cleanup(env1)
            await _cleanup(env2)

    run_pg(scenario)


# =====================================================================
# GET (23..27)
# =====================================================================


@pytest.mark.integration
def test_list_ordered_by_seq_desc(client: TestClient) -> None:
    """23. 一覧が reevaluation_seq 降順。"""
    env = run_pg(lambda: _seed_step())
    try:
        async def seed_3() -> None:
            for seq in (1, 2, 3):
                await _insert_reeval_row(
                    env, seq=seq, state="completed", attempts=1, finished_at_sql="now()"
                )

        run_pg(seed_3)
        res = client.get(_base_url(env["assessment_id"], env["step_id"]))
        assert res.status_code == 200, res.text
        seqs = [item["reevaluation_seq"] for item in res.json()["items"]]
        assert seqs == [3, 2, 1]
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_list_returns_at_most_10_items(client: TestClient) -> None:
    """24. 一覧が最大 10 件。"""
    env = run_pg(lambda: _seed_step())
    try:
        async def seed_10() -> None:
            for seq in range(1, 11):
                await _insert_reeval_row(
                    env, seq=seq, state="completed", attempts=1, finished_at_sql="now()"
                )

        run_pg(seed_10)
        res = client.get(_base_url(env["assessment_id"], env["step_id"]))
        assert res.status_code == 200, res.text
        items = res.json()["items"]
        assert len(items) == 10
        assert [item["reevaluation_seq"] for item in items] == list(range(10, 0, -1))
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_list_item_has_exact_7_keys(client: TestClient) -> None:
    """25. 一覧のレスポンスキーが 7 つちょうど。"""
    env = run_pg(lambda: _seed_step())
    try:
        run_pg(lambda: _insert_reeval_row(env, seq=1, state="pending"))
        res = client.get(_base_url(env["assessment_id"], env["step_id"]))
        assert res.status_code == 200, res.text
        items = res.json()["items"]
        assert len(items) == 1
        assert set(items[0].keys()) == _SUMMARY_KEYS
        assert len(items[0].keys()) == 7
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_detail_has_exact_expected_keys(client: TestClient) -> None:
    """26. 詳細のレスポンスキーが仕様どおり。"""
    env = run_pg(lambda: _seed_step())
    try:
        rid = run_pg(
            lambda: _insert_reeval_row(
                env,
                seq=1,
                state="skipped",
                attempts=1,
                error_reason="SCOPE_SNAPSHOT_INVALID",
                started_at_sql="now()",
                finished_at_sql="now()",
            )
        )
        res = client.get(
            f"{_base_url(env['assessment_id'], env['step_id'])}/{rid}"
        )
        assert res.status_code == 200, res.text
        body = res.json()
        assert set(body.keys()) == _DETAIL_KEYS
        assert body["state"] == "skipped"
        assert body["error_reason"] == "SCOPE_SNAPSHOT_INVALID"
        assert body["requested_scope_snapshot"] == env["scope_dict"]
        assert body["source_scope_snapshot"] == env["scope_dict"]
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_detail_404_missing_mismatched_parent_and_other_org(
    client: TestClient,
) -> None:
    """27. 詳細の 404 3 種（不存在・親子不一致・他組織）。"""
    env_own = run_pg(lambda: _seed_step())
    env_other_parent = run_pg(lambda: _seed_step())
    env_other_org = run_pg(lambda: _seed_step(org_id=uuid.uuid4()))
    try:
        rid_own = run_pg(lambda: _insert_reeval_row(env_own, seq=1, state="pending"))
        rid_other_org = run_pg(
            lambda: _insert_reeval_row(env_other_org, seq=1, state="pending")
        )

        # 不存在
        r1 = client.get(
            f"{_base_url(env_own['assessment_id'], env_own['step_id'])}/{uuid.uuid4()}"
        )
        assert r1.status_code == 404
        assert r1.json()["error"]["code"] == "reevaluation_not_found"

        # 親子不一致
        r2 = client.get(
            f"{_base_url(env_other_parent['assessment_id'], env_other_parent['step_id'])}/{rid_own}"
        )
        assert r2.status_code == 404
        assert r2.json()["error"]["code"] == "reevaluation_not_found"

        # 他組織
        r3 = client.get(
            f"{_base_url(env_other_org['assessment_id'], env_other_org['step_id'])}/{rid_other_org}"
        )
        assert r3.status_code == 404
        assert r3.json()["error"]["code"] == "reevaluation_not_found"

        # 親子不一致（同一 assessment・別 step）
        r4 = client.get(
            f"{_base_url(env_own['assessment_id'], env_other_parent['step_id'])}/{rid_own}"
        )
        assert r4.status_code == 404
        assert r4.json()["error"]["code"] == "reevaluation_not_found"
    finally:
        run_pg(lambda: _cleanup(env_own))
        run_pg(lambda: _cleanup(env_other_parent))
        run_pg(lambda: _cleanup(env_other_org))


# =====================================================================
# 共通 (28..30)
# =====================================================================


@pytest.mark.integration
def test_create_persists_request_id_from_header(client: TestClient) -> None:
    """28. X-Request-ID が INSERT 行の request_id に入る。"""
    env = run_pg(lambda: _seed_step())
    try:
        req_id = "req-step3-trace-0001"
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "trace request id"},
            headers={"X-Request-ID": req_id},
        )
        assert res.status_code == 201, res.text
        rid = res.json()["id"]

        async def check() -> None:
            async with pg_session() as owner:
                stored = await owner.scalar(
                    text("SELECT request_id FROM analysis_reevaluations WHERE id = :id"),
                    {"id": rid},
                )
            assert stored == req_id

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_create_always_sets_requested_by_to_user(client: TestClient) -> None:
    """29. requested_by が常に 'user' として DB に保存される。"""
    env = run_pg(lambda: _seed_step())
    try:
        res = client.post(
            _base_url(env["assessment_id"], env["step_id"]),
            json={"reason": "verify actor"},
        )
        assert res.status_code == 201, res.text
        rid = res.json()["id"]
        assert res.json()["requested_by"] == "user"

        async def check() -> None:
            async with pg_session() as owner:
                stored = await owner.scalar(
                    text("SELECT requested_by FROM analysis_reevaluations WHERE id = :id"),
                    {"id": rid},
                )
            assert stored == "user"

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(env))


@pytest.mark.integration
def test_other_org_cannot_list_or_get_reevaluations(client: TestClient) -> None:
    """30. 他組織から一覧・詳細が見えない（404）。"""
    env_other = run_pg(lambda: _seed_step(org_id=uuid.uuid4()))
    try:
        rid = run_pg(lambda: _insert_reeval_row(env_other, seq=1, state="pending"))
        base = _base_url(env_other["assessment_id"], env_other["step_id"])

        r_list = client.get(base)
        assert r_list.status_code == 404
        assert r_list.json()["error"]["code"] == "reevaluation_not_found"

        r_detail = client.get(f"{base}/{rid}")
        assert r_detail.status_code == 404
        assert r_detail.json()["error"]["code"] == "reevaluation_not_found"
    finally:
        run_pg(lambda: _cleanup(env_other))
