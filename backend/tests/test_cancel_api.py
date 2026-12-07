"""キャンセル API。実 DB 前提。"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import get_settings
from tests.conftest import pg_session, purge_host, run_pg
from tests.test_jobs_api import client  # noqa: F401


async def _job(owner, host: str, status: str = "running") -> uuid.UUID:
    if status == "queued":
        sql = (
            "INSERT INTO scan_jobs (target_url, target_host, scan_profile, scope, "
            "organization_id, status) "
            "VALUES (:u, :h, 'light', '{}'::jsonb, :o, :s) RETURNING id"
        )
    else:
        sql = (
            "INSERT INTO scan_jobs (target_url, target_host, scan_profile, scope, "
            "organization_id, status, lease_owner, lease_expires_at, started_at) "
            "VALUES (:u, :h, 'light', '{}'::jsonb, :o, :s, 'worker-1', "
            "now() + interval '120 seconds', now()) RETURNING id"
        )
    job_id = (
        await owner.execute(
            text(sql),
            {
                "u": f"https://{host}/",
                "h": host,
                "o": get_settings().organization_id,
                "s": status,
            },
        )
    ).scalar_one()
    await owner.commit()
    return job_id


@pytest.mark.integration
def test_cancel_running_job(client: TestClient) -> None:
    host = f"c{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)

            response = client.post(f"/jobs/{job_id}/cancel")

            assert response.status_code == 200, response.text
            assert response.json()["status"] == "cancelling"

            async with pg_session() as owner:
                events = (
                    await owner.execute(
                        text(
                            "SELECT event_type FROM scan_job_events "
                            "WHERE job_id = :i ORDER BY id"
                        ),
                        {"i": job_id},
                    )
                ).scalars().all()
                assert "cancellation_requested" in events
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_queued_job(client: TestClient) -> None:
    host = f"c{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host, status="queued")

            response = client.post(f"/jobs/{job_id}/cancel")

            assert response.status_code == 200
            assert response.json()["status"] == "cancelled"

            async with pg_session() as owner:
                assert (
                    await owner.execute(
                        text("SELECT error_code FROM scan_jobs WHERE id = :i"),
                        {"i": job_id},
                    )
                ).scalar_one() == "USER_CANCELLED"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_is_idempotent(client: TestClient) -> None:
    host = f"c{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)

            assert client.post(f"/jobs/{job_id}/cancel").status_code == 200
            second = client.post(f"/jobs/{job_id}/cancel")
            assert second.status_code == 200
            assert second.json()["status"] == "cancelling"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_terminal_job_returns_409(client: TestClient) -> None:
    host = f"c{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host, status="completed")

            response = client.post(f"/jobs/{job_id}/cancel")

            assert response.status_code == 409
            assert response.json()["error"]["code"] == "invalid_transition"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_unknown_job_returns_404(client: TestClient) -> None:
    response = client.post(f"/jobs/{uuid.uuid4()}/cancel")

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "job_not_found"


@pytest.mark.integration
def test_cancel_other_org_job_returns_404(client: TestClient) -> None:
    host = f"c{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)
                await owner.execute(
                    text("UPDATE scan_jobs SET organization_id = :o WHERE id = :i"),
                    {"o": uuid.uuid4(), "i": job_id},
                )
                await owner.commit()

            response = client.post(f"/jobs/{job_id}/cancel")

            assert response.status_code == 404
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_cancel_with_expired_lease_returns_409(client: TestClient) -> None:
    host = f"c{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)
                await owner.execute(
                    text(
                        "UPDATE scan_jobs SET lease_expires_at = now() - interval '1 second' "
                        "WHERE id = :i"
                    ),
                    {"i": job_id},
                )
                await owner.commit()

            # 前提: running かつ lease_owner を持ち、期限だけが過去
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT status, lease_owner, lease_expires_at < now() "
                            "FROM scan_jobs WHERE id = :i"
                        ),
                        {"i": job_id},
                    )
                ).one()
                assert row[0] == "running"
                assert row[1] is not None
                assert row[2] is True

            response = client.post(f"/jobs/{job_id}/cancel")

            assert response.status_code == 409
            assert response.json()["error"]["code"] == "lease_expired"

            # 部分的な書き込みが残っていないこと
            async with pg_session() as owner:
                assert (
                    await owner.execute(
                        text("SELECT status FROM scan_jobs WHERE id = :i"),
                        {"i": job_id},
                    )
                ).scalar_one() == "running"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)
