"""リクエスト中のログと request_id の連携を検証する。"""

from __future__ import annotations

import logging
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.logging import RequestIdFilter
from app.core.request_id import get_request_id
from app.main import create_app


@pytest.fixture()
def app() -> FastAPI:
    return create_app(Settings(_env_file=None, environment="local", log_level="CRITICAL"))


@pytest.fixture()
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


def test_handler_logs_carry_response_request_id(
    app: FastAPI,
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    @app.get("/logged")
    async def logged() -> dict[str, str]:
        logging.getLogger("test.router").info("inside_handler")
        return {"ok": "1"}

    caplog.handler.addFilter(RequestIdFilter())
    with caplog.at_level(logging.INFO):
        response = client.get("/logged", headers={"X-Request-ID": "logtrace01"})

    assert response.headers["X-Request-ID"] == "logtrace01"
    records = [r for r in caplog.records if r.getMessage() == "inside_handler"]
    assert len(records) == 1
    assert records[0].request_id == "logtrace01"


def test_logs_use_generated_id_when_header_invalid(
    app: FastAPI,
    client: TestClient,
    caplog: pytest.LogCaptureFixture,
) -> None:
    @app.get("/logged-bad")
    async def logged_bad() -> dict[str, str]:
        logging.getLogger("test.router").info("inside_handler_bad")
        return {"ok": "1"}

    caplog.handler.addFilter(RequestIdFilter())
    with caplog.at_level(logging.INFO):
        response = client.get("/logged-bad", headers={"X-Request-ID": "bad id!!"})

    returned = response.headers["X-Request-ID"]
    assert returned != "bad id!!"
    records = [r for r in caplog.records if r.getMessage() == "inside_handler_bad"]
    assert len(records) == 1
    assert records[0].request_id == returned


def test_context_is_reset_after_body_is_sent(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "resettest1"})

    assert response.headers["X-Request-ID"] == "resettest1"
    assert get_request_id() == "-"


def test_access_log_style_record_gets_request_id(client: TestClient) -> None:
    record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, "GET /health", None, None)
    record.request_id = ""

    token_response = client.get("/health", headers={"X-Request-ID": "accesslog1"})
    RequestIdFilter().filter(record)

    assert token_response.headers["X-Request-ID"] == "accesslog1"
    assert record.request_id == "-"  # リクエスト外では既定値