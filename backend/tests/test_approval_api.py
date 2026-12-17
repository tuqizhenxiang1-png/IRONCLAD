"""ステップ承認・却下 API の統合テスト。実 DB 必須。"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.main import create_app
from app.services.assessment_service import create_assessment
from app.services.scan_job_service import create_job
from tests.conftest import build_scope, new_host, pg_session, purge_host, run_pg

_RESPONSE_KEYS = {"step_id", "job_id", "decision", "step_state", "job_status"}


@pytest.fixture()
def client() -> Iterator[TestClient]:
    app: FastAPI = create_app(Settings(log_level="CRITICAL"))
    with TestClient(app) as test_client:
        yield test_client


async def _seed_awaiting(
    host: str,
    *,
    org_id: uuid.UUID | None = None,
) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID]:
    """assessment + awaiting_approval job + awaiting_approval step を構築する。"""
    resolved_org = org_id or get_settings().organization_id
    assert resolved_org is not None
    scope = build_scope(host)
    async with pg_session() as owner:
        assessment = await create_assessment(
            owner,
            organization_id=resolved_org,
            owner_id=uuid.uuid4(),
            target_url=f"https://{host}/",
            mode="monitor",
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
        await owner.execute(
            text(
                "UPDATE scan_jobs "
                "SET status = 'awaiting_approval', lease_owner = NULL, "
                "    lease_expires_at = NULL, fence = 1 "
                "WHERE id = :jid"
            ),
            {"jid": job.id},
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
                    "'awaiting_approval', now(), 'approval_required', "
                    "'approval_required', '1', 'none'"
                    ") RETURNING id"
                ),
                {"aid": assessment.id, "jid": job.id, "ph": "a" * 64},
            )
        ).scalar_one()
        await owner.commit()
    return assessment.id, job.id, step_id


async def _cleanup(host: str, aid: uuid.UUID | None) -> None:
    """finding_evidences → evidences → execution_steps → purge_host → assessments の順で削除する。"""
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


def _url(assessment_id: uuid.UUID | str, step_id: uuid.UUID | str) -> str:
    return f"/assessments/{assessment_id}/steps/{step_id}/approval"


@pytest.mark.integration
def test_approve_returns_200_and_requeues(client: TestClient) -> None:
    host = new_host()
    aid: uuid.UUID | None = None
    try:
        aid, job_id, step_id = run_pg(lambda: _seed_awaiting(host))
        response = client.post(_url(aid, step_id), json={"decision": "approve"})

        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body.keys()) == _RESPONSE_KEYS
        assert body == {
            "step_id": str(step_id),
            "job_id": str(job_id),
            "decision": "approved",
            "step_state": "pending",
            "job_status": "queued",
        }

        async def check() -> None:
            async with pg_session() as owner:
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, gate_decision FROM execution_steps "
                            "WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
                job_row = (
                    await owner.execute(
                        text(
                            "SELECT status, requeued_at, lease_owner, lease_expires_at "
                            "FROM scan_jobs WHERE id = :jid"
                        ),
                        {"jid": job_id},
                    )
                ).one()
            assert step_row == ("pending", "approval_required")
            assert job_row[0] == "queued"
            assert job_row[1] is not None
            assert job_row[2] is None
            assert job_row[3] is None

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(host, aid))


@pytest.mark.integration
def test_deny_returns_200_and_fails_job(client: TestClient) -> None:
    host = new_host()
    aid: uuid.UUID | None = None
    try:
        aid, job_id, step_id = run_pg(lambda: _seed_awaiting(host))
        response = client.post(_url(aid, step_id), json={"decision": "deny"})

        assert response.status_code == 200, response.text
        body = response.json()
        assert set(body.keys()) == _RESPONSE_KEYS
        assert body == {
            "step_id": str(step_id),
            "job_id": str(job_id),
            "decision": "denied",
            "step_state": "rejected",
            "job_status": "failed",
        }

        async def check() -> None:
            async with pg_session() as owner:
                step_row = (
                    await owner.execute(
                        text(
                            "SELECT state, gate_decision, gate_reason, finished_at "
                            "FROM execution_steps WHERE id = :sid"
                        ),
                        {"sid": step_id},
                    )
                ).one()
                job_row = (
                    await owner.execute(
                        text(
                            "SELECT status, error_code, finished_at "
                            "FROM scan_jobs WHERE id = :jid"
                        ),
                        {"jid": job_id},
                    )
                ).one()
            assert step_row[0] == "rejected"
            assert step_row[1] == "rejected"
            assert step_row[2] == "approval_denied"
            assert step_row[3] is not None
            assert job_row[0] == "failed"
            assert job_row[1] == "APPROVAL_DENIED"
            assert job_row[2] is not None

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(host, aid))


@pytest.mark.integration
def test_other_org_step_is_404(client: TestClient) -> None:
    host = new_host()
    aid: uuid.UUID | None = None
    try:
        other_org = uuid.uuid4()
        assert other_org != get_settings().organization_id
        aid, job_id, step_id = run_pg(
            lambda: _seed_awaiting(host, org_id=other_org)
        )
        response = client.post(_url(aid, step_id), json={"decision": "approve"})

        assert response.status_code == 404, response.text
        assert response.json()["error"]["code"] == "step_not_found"

        async def check() -> None:
            async with pg_session() as owner:
                state = (
                    await owner.execute(
                        text("SELECT state FROM execution_steps WHERE id = :sid"),
                        {"sid": step_id},
                    )
                ).scalar_one()
                job_status = (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert state == "awaiting_approval"
            assert job_status == "awaiting_approval"

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(host, aid))


@pytest.mark.integration
def test_missing_step_is_404(client: TestClient) -> None:
    response = client.post(
        _url(uuid.uuid4(), uuid.uuid4()),
        json={"decision": "approve"},
    )

    assert response.status_code == 404, response.text
    assert response.json()["error"]["code"] == "step_not_found"


@pytest.mark.integration
def test_assessment_id_mismatch_is_404(client: TestClient) -> None:
    host = new_host()
    aid: uuid.UUID | None = None
    try:
        aid, job_id, step_id = run_pg(lambda: _seed_awaiting(host))
        wrong_aid = uuid.uuid4()
        assert wrong_aid != aid
        response = client.post(_url(wrong_aid, step_id), json={"decision": "approve"})

        assert response.status_code == 404, response.text
        assert response.json()["error"]["code"] == "step_not_found"

        async def check() -> None:
            async with pg_session() as owner:
                state = (
                    await owner.execute(
                        text("SELECT state FROM execution_steps WHERE id = :sid"),
                        {"sid": step_id},
                    )
                ).scalar_one()
                job_status = (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert state == "awaiting_approval"
            assert job_status == "awaiting_approval"

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(host, aid))


@pytest.mark.integration
def test_double_approve_is_409(client: TestClient) -> None:
    host = new_host()
    aid: uuid.UUID | None = None
    try:
        aid, job_id, step_id = run_pg(lambda: _seed_awaiting(host))
        first = client.post(_url(aid, step_id), json={"decision": "approve"})
        assert first.status_code == 200, first.text

        second = client.post(_url(aid, step_id), json={"decision": "approve"})
        assert second.status_code == 409, second.text
        assert second.json()["error"]["code"] == "step_not_awaiting_approval"

        async def check() -> None:
            async with pg_session() as owner:
                state = (
                    await owner.execute(
                        text("SELECT state FROM execution_steps WHERE id = :sid"),
                        {"sid": step_id},
                    )
                ).scalar_one()
                job_status = (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :jid"),
                        {"jid": job_id},
                    )
                ).scalar_one()
                ev_count = (
                    await owner.execute(
                        text(
                            "SELECT count(*) FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'approval_decided'"
                        ),
                        {"jid": job_id},
                    )
                ).scalar_one()
            assert state == "pending"
            assert job_status == "queued"
            assert ev_count == 1

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(host, aid))


@pytest.mark.integration
def test_invalid_decision_is_422(client: TestClient) -> None:
    response = client.post(
        _url(uuid.uuid4(), uuid.uuid4()),
        json={"decision": "maybe"},
    )

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_missing_body_is_422(client: TestClient) -> None:
    response = client.post(_url(uuid.uuid4(), uuid.uuid4()))

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_extra_key_is_422(client: TestClient) -> None:
    response = client.post(
        _url(uuid.uuid4(), uuid.uuid4()),
        json={"decision": "approve", "x": 1},
    )

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_malformed_step_id_is_422(client: TestClient) -> None:
    response = client.post(
        _url(uuid.uuid4(), "abc"),
        json={"decision": "approve"},
    )

    assert response.status_code == 422, response.text
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_request_id_is_recorded_on_event(client: TestClient) -> None:
    host = new_host()
    aid: uuid.UUID | None = None
    req_id = "req-abc-123"
    try:
        aid, job_id, step_id = run_pg(lambda: _seed_awaiting(host))
        response = client.post(
            _url(aid, step_id),
            json={"decision": "approve"},
            headers={"X-Request-Id": req_id},
        )

        assert response.status_code == 200, response.text
        assert response.headers["X-Request-Id"] == req_id

        async def check() -> None:
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT request_id, metadata FROM scan_job_events "
                            "WHERE job_id = :jid AND event_type = 'approval_decided'"
                        ),
                        {"jid": job_id},
                    )
                ).one()
            assert row[0] == req_id
            assert "request_id" not in row[1]

        run_pg(check)
    finally:
        run_pg(lambda: _cleanup(host, aid))
