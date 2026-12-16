"""ジョブ作成 API のテスト。実 DB 前提、DNS はレゾルバ差し替え。"""

from __future__ import annotations

import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.routes import jobs as jobs_module
from app.core.config import Settings, get_settings
from app.core.database import Database
from app.main import create_app
from app.models.scan_host_quarantine import QuarantineReason
from app.models.scan_job import ScanJobEvent
from app.services import scan_job_service as service_module
from app.services.assessment_service import create_assessment
from tests.conftest import build_scope, pg_session, purge_host, run_pg


def _host() -> str:
    return f"api{uuid.uuid4().hex[:8]}.example.com"


def _payload(host: str, **overrides: object) -> dict[str, object]:
    body: dict[str, object] = {
        "target_url": f"https://{host}/",
        "profile": "light",
        "scope": {
            "allowed_hosts": [host],
            "allowed_cidrs": ["0.0.0.0/0"],
            "allowed_ports": [80, 443],
            "allowed_paths": ["/"],
            "excluded_hosts": [],
            "excluded_cidrs": [],
            "excluded_paths": [],
            "allow_redirects": True,
            "max_redirects": 3,
            "allowed_methods": ["GET", "HEAD"],
            "limits": {
                "max_requests": 10,
                "max_depth": 2,
                "request_timeout_ms": 5000,
                "total_timeout_ms": 600000,
                "max_response_bytes": 100000,
            },
        },
    }
    body.update(overrides)
    return body


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    async def resolve(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr(jobs_module, "_resolver", resolve)
    app: FastAPI = create_app(Settings(log_level="CRITICAL"))
    with TestClient(app) as test_client:
        yield test_client


@pytest.mark.integration
def test_create_job_returns_201_and_persists(client: TestClient) -> None:
    host = _host()

    async def scenario() -> None:
        try:
            response = client.post("/jobs", json=_payload(host))

            assert response.status_code == 201, response.text
            body = response.json()
            assert body["target_host"] == host
            assert body["status"] == "queued"

            async with pg_session() as owner:
                events = (
                    await owner.execute(
                        select(ScanJobEvent.event_type).where(
                            ScanJobEvent.job_id == uuid.UUID(body["id"])
                        )
                    )
                ).scalars().all()
                assert events == ["job_created"]
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rejects_quarantined_host(client: TestClient) -> None:
    host = _host()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                job = (
                    await owner.execute(
                        text(
                            "INSERT INTO scan_jobs (target_url, target_host, scan_profile, scope, organization_id) "
                            "VALUES (:u, :h, 'light', '{}'::jsonb, :o) RETURNING id"
                        ),
                        {"u": f"https://{host}/", "h": host, "o": get_settings().organization_id},
                    )
                ).scalar_one()
                await owner.execute(
                    text(
                        "INSERT INTO scan_host_quarantines (target_host, job_id, reason) "
                        "VALUES (:h, :j, :r)"
                    ),
                    {"h": host, "j": job, "r": QuarantineReason.LEASE_EXPIRED.value},
                )
                await owner.commit()

            response = client.post("/jobs", json=_payload(host))

            assert response.status_code == 409
            assert response.json()["error"]["code"] == "host_quarantined"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rejects_host_outside_scope(client: TestClient) -> None:
    host = _host()

    async def scenario() -> None:
        response = client.post(
            "/jobs",
            json=_payload(
                host,
                scope={
                    **_payload(host)["scope"],  # type: ignore[dict-item]
                    "allowed_hosts": ["other.example.com"],
                },
            ),
        )

        assert response.status_code == 422
        async with pg_session() as owner:
            assert (
                await owner.execute(
                    text("SELECT count(*) FROM scan_jobs WHERE target_host = :h"),
                    {"h": host},
                )
            ).scalar_one() == 0

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_rejects_invalid_url(client: TestClient) -> None:
    response = client.post(
        "/jobs", json=_payload("api.example.com", target_url="ftp://x/")
    )

    assert response.status_code == 422


@pytest.mark.integration
def test_create_job_returns_502_when_resolution_fails(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def boom(host: str, port: int) -> list[str]:
        raise OSError("dns down")

    monkeypatch.setattr(jobs_module, "_resolver", boom)

    response = client.post("/jobs", json=_payload(_host()))

    assert response.status_code == 502
    assert response.json()["error"]["code"] == "bad_gateway"


@pytest.mark.integration
def test_create_job_records_configured_organization(client: TestClient) -> None:
    host = _host()

    async def scenario() -> None:
        try:
            response = client.post("/jobs", json=_payload(host))

            assert response.status_code == 201, response.text
            async with pg_session() as owner:
                org = (
                    await owner.execute(
                        text(
                            "SELECT organization_id FROM scan_jobs WHERE target_host = :h"
                        ),
                        {"h": host},
                    )
                ).scalar_one()
                assert org == get_settings().organization_id
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_session_is_created_after_resolution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = create_app(Settings(log_level="CRITICAL"))
    created: list[int] = []
    seen: dict[str, int] = {}

    original = Database.session

    def spy(self: Database) -> AsyncSession:
        created.append(1)
        return original(self)

    async def resolve(host: str, port: int) -> list[str]:
        seen["at_resolve"] = len(created)
        return ["93.184.216.34"]

    monkeypatch.setattr(Database, "session", spy)
    monkeypatch.setattr(jobs_module, "_resolver", resolve)
    host = _host()

    async def scenario() -> None:
        try:
            with TestClient(app) as client:
                assert client.post("/jobs", json=_payload(host)).status_code == 201

            assert seen["at_resolve"] == 0
            assert len(created) == 1
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_returns_503_on_lock_timeout(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    original = service_module.acquire_host_lock

    async def fast_lock(session: AsyncSession, host: str) -> None:
        await original(session, host, timeout="100ms")

    monkeypatch.setattr(service_module, "acquire_host_lock", fast_lock)
    host = _host()

    async def scenario() -> None:
        async with pg_session() as holder:
            await holder.execute(
                text("SELECT pg_advisory_xact_lock(hashtextextended(:k, 0))"),
                {"k": f"ironclad:host:{host}"},
            )
            response = client.post("/jobs", json=_payload(host))

        assert response.status_code == 503
        assert response.json()["error"]["code"] == "host_lock_timeout"

        async with pg_session() as owner:
            assert (
                await owner.execute(
                    text("SELECT count(*) FROM scan_jobs WHERE target_host = :h"),
                    {"h": host},
                )
            ).scalar_one() == 0

    run_pg(scenario)


# --- A-1b: POST /jobs の assessment_id と cost_budget 取り込み ---


async def _purge_assessment_host(host: str) -> None:
    async with pg_session() as owner:
        await owner.execute(
            text("DELETE FROM assessments WHERE target_url = :u"),
            {"u": f"https://{host}/"},
        )
        await owner.commit()


@pytest.mark.integration
def test_create_job_with_assessment_id_copies_cost_budget(
    client: TestClient,
) -> None:
    host = _host()
    own_org = get_settings().organization_id
    assert own_org is not None

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                assessment = await create_assessment(
                    owner,
                    organization_id=own_org,
                    owner_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    mode="validate",
                    autonomy_level="Lv1",
                    scope=build_scope(host).to_json_dict(),
                    budget={"cost": 42},
                    commit=True,
                )

            response = client.post(
                "/jobs", json=_payload(host, assessment_id=str(assessment.id))
            )
            assert response.status_code == 201, response.text
            job_id = response.json()["id"]

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT assessment_id, cost_budget "
                            "FROM scan_jobs WHERE id = :id"
                        ),
                        {"id": job_id},
                    )
                ).one()
            assert row[0] == assessment.id
            assert row[1] == 42
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment_host(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_with_missing_assessment_returns_404(
    client: TestClient,
) -> None:
    host = _host()
    response = client.post(
        "/jobs", json=_payload(host, assessment_id=str(uuid.uuid4()))
    )

    assert response.status_code == 404
    assert response.json()["error"]["code"] == "assessment_not_found"


@pytest.mark.integration
def test_create_job_with_other_org_assessment_returns_404(
    client: TestClient,
) -> None:
    host = _host()
    other_org = uuid.uuid4()

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                assessment = await create_assessment(
                    owner,
                    organization_id=other_org,
                    owner_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    mode="validate",
                    autonomy_level="Lv1",
                    scope=build_scope(host).to_json_dict(),
                    budget={"cost": 50},
                    commit=True,
                )

            response = client.post(
                "/jobs", json=_payload(host, assessment_id=str(assessment.id))
            )
            assert response.status_code == 404
            assert response.json()["error"]["code"] == "assessment_not_found"
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment_host(host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_without_assessment_id_defaults_cost_budget_to_100(
    client: TestClient,
) -> None:
    host = _host()

    async def scenario() -> None:
        try:
            response = client.post("/jobs", json=_payload(host))
            assert response.status_code == 201, response.text
            job_id = response.json()["id"]

            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT assessment_id, cost_budget "
                            "FROM scan_jobs WHERE id = :id"
                        ),
                        {"id": job_id},
                    )
                ).one()
            assert row[0] is None
            assert row[1] == 100
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)

    run_pg(scenario)


@pytest.mark.integration
def test_create_job_response_keys_unchanged_with_assessment_id(
    client: TestClient,
) -> None:
    host = _host()
    own_org = get_settings().organization_id
    assert own_org is not None

    async def scenario() -> None:
        try:
            async with pg_session() as owner:
                assessment = await create_assessment(
                    owner,
                    organization_id=own_org,
                    owner_id=uuid.uuid4(),
                    target_url=f"https://{host}/",
                    mode="validate",
                    autonomy_level="Lv1",
                    scope=build_scope(host).to_json_dict(),
                    budget={"cost": 25},
                    commit=True,
                )

            response = client.post(
                "/jobs", json=_payload(host, assessment_id=str(assessment.id))
            )
            assert response.status_code == 201, response.text
            assert set(response.json().keys()) == {
                "id",
                "status",
                "target_url",
                "target_host",
            }
        finally:
            async with pg_session() as owner:
                await purge_host(owner, host)
            await _purge_assessment_host(host)

    run_pg(scenario)
