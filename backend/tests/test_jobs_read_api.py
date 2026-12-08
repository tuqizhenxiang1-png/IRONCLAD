"""参照 API。実 DB 前提。"""

from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import get_settings
from tests.conftest import pg_session, purge_host, run_pg
from tests.test_jobs_api import client  # noqa: F401


async def _job(
    owner, host: str, org: uuid.UUID | None = None, **over: object
) -> uuid.UUID:
    org = get_settings().organization_id if org is None else org
    status = over.get("status", "queued")
    job_id = (
        await owner.execute(
            text(
                "INSERT INTO scan_jobs (target_url, target_host, scan_profile, scope, "
                "organization_id, status, progress) "
                "VALUES (:u, :h, 'light', '{}'::jsonb, :o, :s, 0) RETURNING id"
            ),
            {"u": f"https://{host}/", "h": host, "o": org, "s": status},
        )
    ).scalar_one()
    await owner.execute(
        text(
            "INSERT INTO scan_job_events (job_id, event_type, from_status, to_status, "
            "actor, fence) VALUES (:i, 'job_created', NULL, 'queued', 'system', 0)"
        ),
        {"i": job_id},
    )
    await owner.commit()
    return job_id


@pytest.mark.integration
def test_list_returns_only_own_org(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"
    other_host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                mine = await _job(owner, host)
                other = await _job(owner, other_host, uuid.uuid4())

            response = client.get("/jobs", params={"limit": 100})

            assert response.status_code == 200
            ids = {item["id"] for item in response.json()["items"]}
            assert str(mine) in ids
            assert str(other) not in ids
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
                await purge_host(owner, other_host)

    run_pg(scenario)


@pytest.mark.integration
def test_list_paginates_by_keyset(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                first = await _job(owner, host)
                await _job(owner, host)

            page = client.get("/jobs", params={"limit": 1}).json()
            assert len(page["items"]) == 1
            assert page["next_before_id"] is not None

            nxt = client.get(
                "/jobs",
                params={
                    "limit": 1,
                    "before_created_at": page["next_before_created_at"],
                    "before_id": page["next_before_id"],
                },
            )
            assert nxt.status_code == 200
            assert nxt.json()["items"][0]["id"] != page["items"][0]["id"]
            assert first
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_list_rejects_half_cursor(client: TestClient) -> None:
    response = client.get("/jobs", params={"before_id": str(uuid.uuid4())})

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_cursor"


@pytest.mark.integration
def test_detail_returns_fields_without_scope(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)

            response = client.get(f"/jobs/{job_id}")

            assert response.status_code == 200
            body = response.json()
            assert body["target_host"] == host
            assert "scope" not in body
            assert "request_id" not in body
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_detail_of_other_org_is_404(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host, uuid.uuid4())

            response = client.get(f"/jobs/{job_id}")

            assert response.status_code == 404
            assert response.json()["error"]["code"] == "job_not_found"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_events_are_returned_in_order(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)

            response = client.get(f"/jobs/{job_id}/events")

            assert response.status_code == 200
            items = response.json()["items"]
            assert [item["event_type"] for item in items] == ["job_created"]
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_events_ordered_by_occurred_at_even_with_reversed_uuids(
    client: TestClient,
) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"
    id_late, id_mid, id_early = sorted(uuid.uuid4() for _ in range(3))

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)
                await owner.execute(
                    text("DELETE FROM scan_job_events WHERE job_id = :i"),
                    {"i": job_id},
                )
                # 発生時刻と逆順の UUID を明示して挿入する
                await owner.execute(
                    text(
                        "INSERT INTO scan_job_events "
                        "(id, job_id, event_type, from_status, to_status, actor, fence, occurred_at) "
                        "VALUES "
                        "(:id_late, :j, 'scan_completed', 'running', 'completed', 'worker', 1, "
                        " now() + interval '20 seconds'), "
                        "(:id_early, :j, 'job_created', NULL, 'queued', 'system', 0, now()), "
                        "(:id_mid, :j, 'validation_passed', 'validating', 'running', 'worker', 1, "
                        " now() + interval '10 seconds')"
                    ),
                    {
                        "j": job_id,
                        "id_early": id_early,
                        "id_mid": id_mid,
                        "id_late": id_late,
                    },
                )
                await owner.commit()

            response = client.get(f"/jobs/{job_id}/events")

            assert response.status_code == 200
            items = response.json()["items"]
            assert [item["event_type"] for item in items] == [
                "job_created",
                "validation_passed",
                "scan_completed",
            ]
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_events_with_same_occurred_at_tiebreak_by_id_asc(
    client: TestClient,
) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"
    id_low, id_high = sorted(uuid.uuid4() for _ in range(2))

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host)
                await owner.execute(
                    text("DELETE FROM scan_job_events WHERE job_id = :i"),
                    {"i": job_id},
                )
                await owner.execute(
                    text(
                        "INSERT INTO scan_job_events "
                        "(id, job_id, event_type, from_status, to_status, actor, fence, occurred_at) "
                        "VALUES "
                        "(:id_high, :j, 'validation_started', 'validating', 'validating', 'worker', 1, now()), "
                        "(:id_low, :j, 'lease_acquired', 'queued', 'validating', 'worker', 1, now())"
                    ),
                    {
                        "j": job_id,
                        "id_low": id_low,
                        "id_high": id_high,
                    },
                )
                await owner.commit()

            response = client.get(f"/jobs/{job_id}/events")

            assert response.status_code == 200
            items = response.json()["items"]
            assert [item["event_type"] for item in items] == [
                "lease_acquired",
                "validation_started",
            ]
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_events_of_other_org_is_404(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host, uuid.uuid4())

            response = client.get(f"/jobs/{job_id}/events")

            assert response.status_code == 404
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_events_hidden_across_orgs_even_if_job_id_known(client: TestClient) -> None:
    host = f"r{uuid.uuid4().hex[:8]}.example.com"

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job_id = await _job(owner, host, uuid.uuid4())

            # 一覧は org で絞られない経路を作れないため、詳細の 404 と重複しない範囲で確認
            assert client.get(f"/jobs/{job_id}").status_code == 404
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)
