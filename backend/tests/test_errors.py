"""HTTPException の情報漏えい対策テスト。"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


@pytest.fixture()
def app() -> FastAPI:
    return create_app(Settings(_env_file=None, environment="local", log_level="CRITICAL"))


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def test_detail_is_not_exposed(app: FastAPI, client: TestClient) -> None:
    @app.get("/leak")
    async def leak() -> None:
        raise HTTPException(
            status_code=404,
            detail="table public.users missing; dsn=postgres://u:p@db:5432/x",
        )

    response = client.get("/leak")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["message"] == "Resource not found."
    assert "dsn" not in body["error"]["message"]
    assert body["error"]["code"] == "not_found"


def test_500_detail_is_replaced_with_generic_message(app: FastAPI, client: TestClient) -> None:
    @app.get("/leak500")
    async def leak500() -> None:
        raise HTTPException(status_code=500, detail="psycopg.OperationalError: refused")

    response = client.get("/leak500")

    assert response.status_code == 500
    assert response.json()["error"]["message"] == "Internal server error."


def test_unknown_status_code_does_not_raise(app: FastAPI, client: TestClient) -> None:
    @app.get("/unknown")
    async def unknown() -> None:
        raise HTTPException(status_code=599, detail="internal")

    response = client.get("/unknown")

    assert response.status_code == 599
    body = response.json()
    assert body["error"]["code"] == "http_error"
    assert body["error"]["message"] == "Internal server error."


def test_unknown_client_status_code_gets_client_message(app: FastAPI, client: TestClient) -> None:
    @app.get("/unknown4xx")
    async def unknown4xx() -> None:
        raise HTTPException(status_code=499, detail="internal")

    response = client.get("/unknown4xx")

    assert response.status_code == 499
    assert response.json()["error"]["message"] == "Request failed."


def test_standard_status_code_uses_registered_message(app: FastAPI, client: TestClient) -> None:
    @app.get("/forbidden")
    async def forbidden() -> None:
        raise HTTPException(status_code=403, detail="role=admin required")

    response = client.get("/forbidden")

    assert response.status_code == 403
    assert response.json()["error"]["message"] == "Forbidden."


def test_request_id_present_on_http_exception(client: TestClient) -> None:
    response = client.get("/nope", headers={"X-Request-ID": "trace12345"})

    assert response.status_code == 404
    assert response.headers["X-Request-ID"] == "trace12345"
    assert response.json()["request_id"] == "trace12345"