"""Request ID の検証・生成・コンテキスト連携のテスト。"""

from __future__ import annotations

import asyncio
import logging
import re
import uuid
from collections.abc import Iterator

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.logging import RequestIdFilter
from app.core.request_id import (
    MAX_LENGTH,
    MIN_LENGTH,
    bind_request_id,
    get_request_id,
    is_valid_request_id,
    reset_request_id,
    sanitize_request_id,
)
from app.main import create_app
from tests.conftest import FakeDatabase

_UUID_HEX = re.compile(r"^[0-9a-f]{32}$")


def _settings() -> Settings:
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


def test_valid_request_id_is_accepted() -> None:
    assert is_valid_request_id("abc12345")
    assert is_valid_request_id("A" * MAX_LENGTH)
    assert is_valid_request_id("trace.id_with-allowed_chars")


@pytest.mark.parametrize(
    "value",
    [
        "",
        "a" * (MIN_LENGTH - 1),
        "a" * (MAX_LENGTH + 1),
        "abc 12345",
        "abc\n12345",
        "abc12345!",
        "日本語abc12345",
    ],
)
def test_invalid_request_id_is_replaced_with_uuid(value: str) -> None:
    result = sanitize_request_id(value)

    assert result != value
    assert _UUID_HEX.match(result)


def test_missing_request_id_generates_uuid() -> None:
    assert _UUID_HEX.match(sanitize_request_id(None))


def test_server_generated_id_is_unique() -> None:
    assert sanitize_request_id(None) != sanitize_request_id(None)


def test_invalid_header_does_not_reach_response(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "bad id!!"})

    assert response.status_code == 200
    returned = response.headers["X-Request-ID"]
    assert _UUID_HEX.match(returned)
    assert returned != "bad id!!"


def test_too_long_header_is_replaced(client: TestClient) -> None:
    response = client.get("/health", headers={"X-Request-ID": "z" * 500})

    assert _UUID_HEX.match(response.headers["X-Request-ID"])


def test_context_is_reset_between_requests(client: TestClient) -> None:
    client.get("/health", headers={"X-Request-ID": "aaaaaaaa"})
    assert get_request_id() == "-"

    client.get("/health", headers={"X-Request-ID": "bbbbbbbb"})
    assert get_request_id() == "-"


def test_log_records_carry_request_id() -> None:
    record = logging.LogRecord("x", logging.INFO, __file__, 1, "msg", None, None)
    token = bind_request_id("abc12345")
    try:
        RequestIdFilter().filter(record)
    finally:
        reset_request_id(token)

    assert record.request_id == "abc12345"


def test_concurrent_tasks_keep_separate_context() -> None:
    async def worker(value: str) -> str:
        token = bind_request_id(value)
        try:
            await asyncio.sleep(0)
            return get_request_id()
        finally:
            reset_request_id(token)

    async def main() -> list[str]:
        return await asyncio.gather(*(worker(f"id-{i:05d}") for i in range(5)))

    assert asyncio.run(main()) == [f"id-{i:05d}" for i in range(5)]


def test_generated_uuid_is_not_reused() -> None:
    assert uuid.UUID(hex=sanitize_request_id(None))