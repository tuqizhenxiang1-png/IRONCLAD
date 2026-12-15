"""監査ログハッシュ鎖検証 API（GET /admin/jobs/{job_id}/chain）の統合テスト。実 DB 必須。"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.main import create_app
from app.models.scan_job import ScanJob
from app.services.scan_job_service import (
    claim_next_job,
    create_job,
    transition_job,
    update_progress,
)
from tests.conftest import build_scope, new_host, pg_session, purge_host, run_pg

_EXPECTED_KEYS = frozenset(
    {"job_id", "ok", "expected_length", "actual_length", "mismatches"}
)


@pytest.fixture()
def client() -> Iterator[TestClient]:
    app: FastAPI = create_app(Settings(log_level="CRITICAL"))
    with TestClient(app) as test_client:
        yield test_client


async def _make_chained_job(
    session: AsyncSession, host: str, org_id: uuid.UUID
) -> ScanJob:
    job = await create_job(
        session,
        target_url=f"https://{host}/",
        scope=build_scope(host),
        profile="light",
        organization_id=org_id,
        commit=False,
    )
    await session.commit()
    claimed = await claim_next_job(session, worker_id="w-audit-api", target_host=host)
    assert claimed is not None
    await transition_job(
        session,
        job_id=claimed.id,
        expected_status="validating",
        new_status="running",
        actor="worker",
        expected_fence=claimed.fence,
        event_type="validation_passed",
        lease_owner="w-audit-api",
        metadata={"target_host": host, "duration_ms": 1},
    )
    await update_progress(
        session,
        job_id=claimed.id,
        expected_fence=claimed.fence,
        lease_owner="w-audit-api",
        progress=50,
        stage="fetch",
    )
    await session.commit()
    return claimed


async def _snapshot(
    session: AsyncSession, job_id: uuid.UUID
) -> tuple[int, str | None, int]:
    event_count = (
        await session.execute(
            text("SELECT count(*) FROM scan_job_events WHERE job_id = :id"),
            {"id": job_id},
        )
    ).scalar_one()
    row = (
        await session.execute(
            text(
                "SELECT chain_head_hash, chain_length FROM scan_jobs WHERE id = :id"
            ),
            {"id": job_id},
        )
    ).one()
    return int(event_count), row[0], int(row[1])


@pytest.mark.integration
def test_normal_chain_returns_200_and_preserves_state(client: TestClient) -> None:
    host = new_host()
    own_org = get_settings().organization_id
    assert own_org is not None

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _make_chained_job(owner, host, own_org)
                before = await _snapshot(owner, job.id)

            response = client.get(f"/admin/jobs/{job.id}/chain")

            assert response.status_code == 200, response.text
            body = response.json()
            assert set(body.keys()) == _EXPECTED_KEYS
            assert body["job_id"] == str(job.id)
            assert body["ok"] is True
            assert body["expected_length"] == 5
            assert body["actual_length"] == body["expected_length"]
            assert body["actual_length"] == before[0]
            assert body["mismatches"] == []

            async with pg_session() as owner:
                after = await _snapshot(owner, job.id)
            assert before == after
            assert before[1] is not None
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_tampered_chain_returns_200_with_mismatch_and_preserves_state(
    client: TestClient,
) -> None:
    host = new_host()
    own_org = get_settings().organization_id
    assert own_org is not None

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _make_chained_job(owner, host, own_org)
                await owner.execute(
                    text(
                        "UPDATE scan_job_events "
                        "SET metadata = jsonb_build_object('tampered', true) "
                        "WHERE job_id = :id AND event_seq = 2"
                    ),
                    {"id": job.id},
                )
                await owner.commit()
                before = await _snapshot(owner, job.id)

            response = client.get(f"/admin/jobs/{job.id}/chain")

            assert response.status_code == 200, response.text
            body = response.json()
            assert set(body.keys()) == _EXPECTED_KEYS
            assert body["job_id"] == str(job.id)
            assert body["ok"] is False
            assert any(
                m["kind"] == "hash" and m["event_seq"] == 2
                for m in body["mismatches"]
            )

            async with pg_session() as owner:
                after = await _snapshot(owner, job.id)
            assert before == after
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_legacy_zero_event_job_returns_200_ok_and_preserves_null_head(
    client: TestClient,
) -> None:
    host = new_host()
    own_org = get_settings().organization_id
    assert own_org is not None

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = (
                    await owner.execute(
                        text(
                            "INSERT INTO scan_jobs "
                            "(target_url, target_host, scan_profile, scope, "
                            " organization_id, status, progress, "
                            " chain_head_hash, chain_length) "
                            "VALUES (:u, :h, 'light', '{}'::jsonb, :o, 'queued', 0, NULL, 0) "
                            "RETURNING id"
                        ),
                        {"u": f"https://{host}/", "h": host, "o": own_org},
                    )
                ).scalar_one()
                await owner.commit()
                before = await _snapshot(owner, job_id)
                assert before == (0, None, 0)

            response = client.get(f"/admin/jobs/{job_id}/chain")

            assert response.status_code == 200, response.text
            body = response.json()
            assert set(body.keys()) == _EXPECTED_KEYS
            assert body["job_id"] == str(job_id)
            assert body["ok"] is True
            assert body["expected_length"] == 0
            assert body["actual_length"] == 0
            assert body["mismatches"] == []

            async with pg_session() as owner:
                after = await _snapshot(owner, job_id)
            assert before == after
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_nonexistent_job_returns_404(client: TestClient) -> None:
    missing_id = uuid.uuid4()
    response = client.get(f"/admin/jobs/{missing_id}/chain")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "job_not_found"


@pytest.mark.integration
def test_other_org_job_returns_identical_404_body(client: TestClient) -> None:
    host = new_host()
    other_org = uuid.uuid4()
    missing_id = uuid.uuid4()
    shared_req_id = f"req-{uuid.uuid4().hex}"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = await _make_chained_job(owner, host, other_org)
                before = await _snapshot(owner, job.id)

            res_missing = client.get(
                f"/admin/jobs/{missing_id}/chain",
                headers={"X-Request-Id": shared_req_id},
            )
            res_other = client.get(
                f"/admin/jobs/{job.id}/chain",
                headers={"X-Request-Id": shared_req_id},
            )

            assert res_missing.status_code == 404
            assert res_other.status_code == 404
            assert res_other.json() == res_missing.json()
            assert res_other.json()["error"]["code"] == "job_not_found"

            async with pg_session() as owner:
                after = await _snapshot(owner, job.id)
            assert before == after
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)
