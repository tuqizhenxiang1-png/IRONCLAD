"""ヘルスチェックとエラーハンドリングのテスト。"""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app
from tests.conftest import FakeDatabase


def _settings() -> Settings:
    # .env を読まず、ログも静かにする。DB はフェイクを注入する。
    return Settings(_env_file=None, environment="local", log_level="CRITICAL")


@pytest.fixture()
def app(fake_db_ok: FakeDatabase) -> FastAPI:
    application = create_app(_settings())
    application.state.db = fake_db_ok
    return application


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def test_health_returns_ok(client: TestClient) -> None:
    response = client.get("/health")

    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["service"] == "IRONCLAD API"
    assert body["environment"] == "local"
    assert body["uptime_seconds"] >= 0


def test_health_returns_request_id_header(client: TestClient) -> None:
    response = client.get("/health")

    assert response.headers["X-Request-ID"]


def test_request_id_is_echoed(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "abc12345"})

    assert response.headers["X-Request-ID"] == "abc12345"


def test_unknown_path_returns_error_envelope(client: TestClient) -> None:
    response = client.get("/does-not-exist")

    assert response.status_code == 404
    body = response.json()
    assert body["error"]["code"] == "not_found"
    assert body["request_id"] == response.headers["X-Request-ID"]


def test_method_not_allowed(client: TestClient) -> None:
    response = client.post("/health")

    assert response.status_code == 405
    assert response.json()["error"]["code"] == "method_not_allowed"


def test_validation_error_is_reported_without_internals(app: FastAPI, client: TestClient) -> None:
    @app.get("/echo")
    async def echo(value: int) -> dict[str, int]:
        return {"value": value}

    response = client.get("/echo", params={"value": "abc"})

    assert response.status_code == 422
    body = response.json()
    assert body["error"]["code"] == "validation_error"
    assert body["error"]["details"]


def test_unhandled_exception_hides_internal_detail(app: FastAPI, client: TestClient) -> None:
    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("secret internal detail")

    response = client.get("/boom")

    assert response.status_code == 500
    body = response.json()
    assert body["error"] == {"code": "internal_server_error", "message": "Internal server error."}
    assert "secret internal detail" not in response.text


# --- DB 連携 ---


def test_health_reports_services_when_all_ok(client: TestClient) -> None:
    response = client.get("/health")

    assert response.json()["services"] == {"api": "ok", "database": "ok"}


def test_health_degrades_when_database_unavailable(
    app: FastAPI,
    fake_db_down: FakeDatabase,
) -> None:
    app.state.db = fake_db_down

    with TestClient(app) as test_client:
        response = test_client.get("/health")

    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "degraded"
    assert body["services"] == {"api": "ok", "database": "unavailable"}


def test_api_status_stays_ok_when_database_is_down(
    app: FastAPI,
    fake_db_down: FakeDatabase,
) -> None:
    app.state.db = fake_db_down

    with TestClient(app) as test_client:
        response = test_client.get("/health")

    assert response.json()["services"]["api"] == "ok"


def test_health_hides_database_internals(app: FastAPI) -> None:
    class _LeakyDatabase(FakeDatabase):
        async def ping(self) -> bool:
            raise RuntimeError(
                "postgresql://postgres.abcdefgh:s3cretpw@db.example.supabase.co:5432/postgres"
            )

    app.state.db = _LeakyDatabase(ok=False)

    with TestClient(app) as test_client:
        response = test_client.get("/health")

    assert response.status_code == 503
    assert "supabase.co" not in response.text
    assert "s3cretpw" not in response.text
    assert "***" not in response.text


def test_lifespan_releases_pool_on_shutdown(app: FastAPI, fake_db_ok: FakeDatabase) -> None:
    with TestClient(app):
        pass

    assert fake_db_ok.close_calls == 1


def test_startup_failure_does_not_prevent_serving(
    app: FastAPI,
    fake_db_down: FakeDatabase,
) -> None:
    app.state.db = fake_db_down

    with TestClient(app) as test_client:
        response = test_client.get("/health")

    assert response.status_code == 503
    assert fake_db_down.connect_calls == 1