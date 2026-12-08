"""CORS ミドルウェア設定のテスト。DB 不要。"""

from __future__ import annotations

import uuid

import pytest
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.request_id import REQUEST_ID_HEADER
from app.main import create_app
from tests.conftest import FakeDatabase

ALLOWED_ORIGIN = "https://app.example.com"
OTHER_ORIGIN = "https://evil.example.com"


def _app(*, allowed_origins: str = ALLOWED_ORIGIN) -> FastAPI:
    settings = Settings(
        _env_file=None,
        environment="local",
        log_level="CRITICAL",
        supabase_db_url="",
        allowed_origins=allowed_origins,
    )
    app = create_app(settings)
    app.state.db = FakeDatabase(ok=True)
    return app


def _header_tokens(value: str | None) -> set[str]:
    if not value:
        return set()
    return {part.strip().lower() for part in value.split(",") if part.strip()}


def test_preflight_post_jobs_allows_json_and_request_id() -> None:
    with TestClient(_app()) as client:
        response = client.options(
            "/jobs",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": f"Content-Type, {REQUEST_ID_HEADER}",
            },
        )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
    assert "access-control-allow-credentials" not in response.headers
    methods = _header_tokens(response.headers.get("access-control-allow-methods"))
    assert methods == {"get", "post"}
    allowed_headers = _header_tokens(
        response.headers.get("access-control-allow-headers")
    )
    assert {"content-type", REQUEST_ID_HEADER.lower()} <= allowed_headers
    assert REQUEST_ID_HEADER in response.headers


def test_preflight_post_cancel_job_succeeds() -> None:
    job_id = uuid.uuid4()
    with TestClient(_app()) as client:
        response = client.options(
            f"/jobs/{job_id}/cancel",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": f"Content-Type, {REQUEST_ID_HEADER}",
            },
        )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
    assert "post" in _header_tokens(
        response.headers.get("access-control-allow-methods")
    )
    assert REQUEST_ID_HEADER in response.headers


def test_get_cors_and_expose_request_id_header() -> None:
    with TestClient(_app()) as client:
        response = client.get(
            "/health",
            headers={
                "Origin": ALLOWED_ORIGIN,
                REQUEST_ID_HEADER: "req-cors-1234",
            },
        )

    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == ALLOWED_ORIGIN
    assert "access-control-allow-credentials" not in response.headers
    assert response.headers.get(REQUEST_ID_HEADER) == "req-cors-1234"
    exposed = _header_tokens(response.headers.get("access-control-expose-headers"))
    assert REQUEST_ID_HEADER.lower() in exposed


def test_disallowed_origin_receives_no_cors_allow_headers() -> None:
    with TestClient(_app()) as client:
        preflight = client.options(
            "/jobs",
            headers={
                "Origin": OTHER_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        get_resp = client.get("/health", headers={"Origin": OTHER_ORIGIN})

    assert preflight.status_code == 400
    assert "access-control-allow-origin" not in preflight.headers
    assert REQUEST_ID_HEADER in preflight.headers
    assert get_resp.status_code == 200
    assert "access-control-allow-origin" not in get_resp.headers


def test_empty_allowed_origins_does_not_register_cors_middleware() -> None:
    app = _app(allowed_origins="")

    assert not any(m.cls is CORSMiddleware for m in app.user_middleware)

    with TestClient(app) as client:
        preflight = client.options(
            "/jobs",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
            },
        )
        get_resp = client.get("/health", headers={"Origin": ALLOWED_ORIGIN})

    assert preflight.status_code == 405
    assert "access-control-allow-origin" not in preflight.headers
    assert get_resp.status_code == 200
    assert "access-control-allow-origin" not in get_resp.headers
    assert "access-control-expose-headers" not in get_resp.headers


@pytest.mark.parametrize("method", ["DELETE", "PUT", "PATCH"])
def test_disallowed_methods_are_rejected_in_preflight(method: str) -> None:
    with TestClient(_app()) as client:
        response = client.options(
            "/jobs",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": method,
            },
        )

    assert response.status_code == 400
    allowed_methods = _header_tokens(
        response.headers.get("access-control-allow-methods")
    )
    assert method.lower() not in allowed_methods


@pytest.mark.parametrize("header", ["Authorization", "X-Custom-Header"])
def test_disallowed_headers_are_rejected_in_preflight(header: str) -> None:
    with TestClient(_app()) as client:
        response = client.options(
            "/jobs",
            headers={
                "Origin": ALLOWED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": header,
            },
        )

    assert response.status_code == 400
    allowed_headers = _header_tokens(
        response.headers.get("access-control-allow-headers")
    )
    assert header.lower() not in allowed_headers
