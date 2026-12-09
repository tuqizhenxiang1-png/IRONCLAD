"""POST /jobs のスコープ入力検証ユニットテスト（DB 不要）。

既定値 False・明示的 True 許可・上限検証・危険宛先拒否を API 境界で確認する。
"""

from __future__ import annotations

import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_database, get_organization_id
from app.api.routes import jobs as jobs_module
from app.core.config import Settings
from app.main import create_app
from app.models.scan_job import ScanJob

HOST = "api.example.com"


def _payload(**scope_overrides: Any) -> dict[str, Any]:
    scope: dict[str, Any] = {
        "allowed_hosts": [HOST],
        "allowed_cidrs": ["0.0.0.0/0", "::/0"],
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
            "total_timeout_ms": 600_000,
            "max_response_bytes": 100_000,
        },
    }
    scope.update(scope_overrides)
    return {
        "target_url": f"https://{HOST}/",
        "profile": "light",
        "scope": scope,
    }


class _FakeSession:
    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None

    async def close(self) -> None:
        return None


class _FakeDatabase:
    enabled = True

    def session(self) -> _FakeSession:
        return _FakeSession()


def _client(
    monkeypatch: pytest.MonkeyPatch,
    *resolved_ips: str,
) -> TestClient:
    async def resolve(host: str, port: int) -> list[str]:
        return list(resolved_ips)

    async def fake_set_org(session: Any, org_id: Any) -> None:
        return None

    async def fake_create_job(session: Any, **kwargs: Any) -> ScanJob:
        return ScanJob(
            id=uuid.uuid4(),
            status="queued",
            target_url=kwargs["target_url"],
            target_host=HOST,
        )

    monkeypatch.setattr(jobs_module, "_resolver", resolve)
    monkeypatch.setattr(jobs_module, "set_org_context", fake_set_org)
    monkeypatch.setattr(jobs_module, "create_job", fake_create_job)

    app = create_app(Settings(supabase_db_url=""))
    app.dependency_overrides[get_database] = lambda: _FakeDatabase()
    app.dependency_overrides[get_organization_id] = lambda: None
    return TestClient(app)


def test_post_jobs_rejects_private_and_localhost_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _client(monkeypatch, "10.0.0.5") as client:
        assert client.post("/jobs", json=_payload()).status_code == 422

    with _client(monkeypatch, "127.0.0.1") as client:
        assert client.post("/jobs", json=_payload()).status_code == 422


def test_post_jobs_allows_private_and_localhost_when_explicitly_enabled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with _client(monkeypatch, "10.0.0.5") as client:
        resp = client.post(
            "/jobs",
            json=_payload(allowed_cidrs=["10.0.0.0/8"], allow_private=True),
        )
        assert resp.status_code == 201

    with _client(monkeypatch, "127.0.0.1") as client:
        resp = client.post(
            "/jobs",
            json=_payload(allowed_cidrs=["127.0.0.0/8"], allow_localhost=True),
        )
        assert resp.status_code == 201


def test_post_jobs_rejects_private_when_flag_true_but_cidr_mismatch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """フラグだけでは許可されず、allowed_cidrs 該当が必要であることを API 境界で固定する。"""
    with _client(monkeypatch, "10.0.0.5") as client:
        response = client.post(
            "/jobs",
            json=_payload(allowed_cidrs=["192.168.0.0/16"], allow_private=True),
        )

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


def test_openapi_documents_allow_flags_with_false_default() -> None:
    app = create_app(Settings(supabase_db_url=""))
    schema = app.openapi()
    properties = schema["components"]["schemas"]["ScopeSnapshot"]["properties"]

    for name in ("allow_localhost", "allow_private"):
        prop = properties[name]
        assert prop["default"] is False
        assert "allowed_cidrs" in prop["description"]


@pytest.mark.parametrize(
    "override",
    [
        {"max_redirects": 11},
        {
            "limits": {
                "max_requests": 101,
                "max_depth": 2,
                "request_timeout_ms": 5000,
                "max_response_bytes": 100_000,
            }
        },
        {
            "limits": {
                "max_requests": 10,
                "max_depth": 11,
                "request_timeout_ms": 5000,
                "max_response_bytes": 100_000,
            }
        },
        {
            "limits": {
                "max_requests": 10,
                "max_depth": 2,
                "request_timeout_ms": 30_001,
                "max_response_bytes": 100_000,
            }
        },
        {
            "limits": {
                "max_requests": 10,
                "max_depth": 2,
                "request_timeout_ms": 5000,
                "max_response_bytes": 10_000_001,
            }
        },
    ],
)
def test_post_jobs_rejects_scope_limits_over_upper_bound(
    monkeypatch: pytest.MonkeyPatch,
    override: dict[str, Any],
) -> None:
    with _client(monkeypatch, "93.184.216.34") as client:
        response = client.post("/jobs", json=_payload(**override))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "validation_error"


@pytest.mark.parametrize(
    "resolved_ip",
    [
        "fd00:ec2::254",
        "224.0.0.1",
        "ff02::1",
        "198.51.100.1",
        "203.0.113.1",
    ],
)
def test_post_jobs_rejects_dangerous_resolved_ips_even_when_flags_true(
    monkeypatch: pytest.MonkeyPatch,
    resolved_ip: str,
) -> None:
    with _client(monkeypatch, resolved_ip) as client:
        response = client.post(
            "/jobs",
            json=_payload(allow_localhost=True, allow_private=True),
        )

    assert response.status_code == 422
