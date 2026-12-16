"""Assessment 作成 API の統合テスト。実 DB 必須。"""

from __future__ import annotations

import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.core.config import Settings, get_settings
from app.main import create_app
from tests.conftest import build_scope, new_host, pg_session, run_pg

_RESPONSE_KEYS = {"id", "budget", "state", "created_at"}


@pytest.fixture()
def client() -> Iterator[TestClient]:
    app: FastAPI = create_app(Settings(log_level="CRITICAL"))
    with TestClient(app) as test_client:
        yield test_client


def _body(host: str, **over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "owner_id": str(uuid.uuid4()),
        "target_url": f"https://{host}/",
        "mode": "validate",
        "autonomy_level": "Lv1",
        "scope": build_scope(host).to_json_dict(),
        "budget": {"cost": 100},
    }
    body.update(over)
    return body


async def _purge_host(host: str) -> None:
    """app_web は DELETE 不可のため特権セッションでホスト単位に消す。"""
    async with pg_session() as owner:
        await owner.execute(
            text("DELETE FROM assessments WHERE target_url = :u"),
            {"u": f"https://{host}/"},
        )
        await owner.commit()


@pytest.mark.integration
def test_create_returns_201_and_persists_defaults(client: TestClient) -> None:
    host = new_host()
    try:
        response = client.post("/assessments", json=_body(host))

        assert response.status_code == 201, response.text
        body = response.json()
        assert set(body.keys()) == _RESPONSE_KEYS
        assert body["state"] == "draft"
        assert body["budget"] == {"cost": 100}

        async def check() -> None:
            async with pg_session() as owner:
                row = (
                    await owner.execute(
                        text(
                            "SELECT budget, state, scope_version, approval_summary, "
                            "unverified_if_denied, organization_id, updated_at "
                            "FROM assessments WHERE id = :i"
                        ),
                        {"i": body["id"]},
                    )
                ).one()
            assert row[0] == {"cost": 100}
            assert row[1] == "draft"
            assert row[2] == 1
            assert row[3] == {}
            assert row[4] == []
            assert str(row[5]) == str(get_settings().organization_id)
            assert row[6] is not None

        run_pg(check)
    finally:
        run_pg(lambda: _purge_host(host))


@pytest.mark.integration
def test_cost_zero_is_accepted(client: TestClient) -> None:
    host = new_host()
    try:
        response = client.post("/assessments", json=_body(host, budget={"cost": 0}))

        assert response.status_code == 201, response.text
        assessment_id = response.json()["id"]

        async def check() -> None:
            async with pg_session() as owner:
                stored = (
                    await owner.execute(
                        text("SELECT budget FROM assessments WHERE id = :i"),
                        {"i": assessment_id},
                    )
                ).scalar_one()
            assert stored == {"cost": 0}

        run_pg(check)
    finally:
        run_pg(lambda: _purge_host(host))


@pytest.mark.integration
def test_cost_integer_max_is_accepted(client: TestClient) -> None:
    host = new_host()
    try:
        response = client.post(
            "/assessments", json=_body(host, budget={"cost": 2_147_483_647})
        )

        assert response.status_code == 201, response.text
        assessment_id = response.json()["id"]

        async def check() -> None:
            async with pg_session() as owner:
                stored = (
                    await owner.execute(
                        text("SELECT budget FROM assessments WHERE id = :i"),
                        {"i": assessment_id},
                    )
                ).scalar_one()
            assert stored == {"cost": 2_147_483_647}

        run_pg(check)
    finally:
        run_pg(lambda: _purge_host(host))


@pytest.mark.integration
def test_unknown_budget_keys_are_preserved(client: TestClient) -> None:
    host = new_host()
    try:
        payload_budget = {"cost": 10, "max_requests": 5}
        response = client.post("/assessments", json=_body(host, budget=payload_budget))

        assert response.status_code == 201, response.text
        assessment_id = response.json()["id"]

        async def check() -> None:
            async with pg_session() as owner:
                stored = (
                    await owner.execute(
                        text("SELECT budget FROM assessments WHERE id = :i"),
                        {"i": assessment_id},
                    )
                ).scalar_one()
            assert stored == {"cost": 10, "max_requests": 5}

        run_pg(check)
    finally:
        run_pg(lambda: _purge_host(host))


@pytest.mark.integration
@pytest.mark.parametrize(
    "budget",
    [
        {"max_requests": 5},
        {"cost": -1},
        {"cost": 1.5},
        {"cost": "100"},
        {"cost": True},
        {"cost": 2_147_483_648},
    ],
    ids=["missing", "negative", "float", "string", "bool", "over_max"],
)
def test_invalid_cost_returns_422_invalid_budget(
    client: TestClient, budget: dict[str, Any]
) -> None:
    response = client.post("/assessments", json=_body(new_host(), budget=budget))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_budget"


@pytest.mark.integration
def test_missing_budget_returns_422_validation_error(client: TestClient) -> None:
    body = _body(new_host())
    del body["budget"]

    response = client.post("/assessments", json=body)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_unknown_top_level_key_returns_422_validation_error(
    client: TestClient,
) -> None:
    body = _body(new_host())
    body["unexpected"] = 1

    response = client.post("/assessments", json=body)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_invalid_mode_returns_422_validation_error(client: TestClient) -> None:
    response = client.post("/assessments", json=_body(new_host(), mode="scan"))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.integration
def test_invalid_scope_returns_422_validation_error(client: TestClient) -> None:
    response = client.post("/assessments", json=_body(new_host(), scope={}))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"
