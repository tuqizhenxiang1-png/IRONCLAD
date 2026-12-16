from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

import httpx
import pytest

from app.services import http_scan
from app.services.errors import ScopeViolationError
from app.services.http_scan import ScanFailure
from app.services.target_normalizer import path_matches


@dataclass
class StubLimits:
    max_requests: int = 10
    max_depth: int = 1
    max_response_bytes: int = 1_000_000
    request_timeout_ms: int = 5_000
    total_timeout_ms: int = 30_000
    max_redirects: int = 5


@dataclass
class StubScope:
    allowed_hosts: tuple[str, ...] = ("target.test",)
    allowed_cidrs: tuple[str, ...] = ("172.16.0.0/12",)
    excluded_cidrs: tuple[str, ...] = ()
    allowed_ports: tuple[int, ...] = (80, 443)
    allowed_paths: tuple[str, ...] = ("/",)
    allowed_methods: tuple[str, ...] = ("GET",)
    allow_localhost: bool = False
    allow_private: bool = True
    allow_redirects: bool = True
    max_redirects: int = 5
    limits: StubLimits = field(default_factory=StubLimits)

    def ensure_allowed(self, host: str, port: int, path: str) -> None:
        if host not in self.allowed_hosts:
            raise ScopeViolationError(f"host not allowed: {host}")
        if port not in self.allowed_ports:
            raise ScopeViolationError(f"port not allowed: {port}")
        if not any(path_matches(path, prefix) for prefix in self.allowed_paths):
            raise ScopeViolationError(f"path not allowed: {path}")


@dataclass
class StubJob:
    target_url: str
    target_host: str = "target.test"
    target_port: int = 443


class StubResponse:
    def __init__(self, status_code: int, headers: dict[str, str]) -> None:
        self.status_code = status_code
        self.headers = httpx.Headers(headers)

    async def aiter_bytes(self):
        yield b"ok"

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class RecordingClient:
    """scheme を記録し、用意した応答を順に返す。"""

    def __init__(self, responses, schemes):
        self._responses = list(responses)
        self._schemes = schemes

    def stream(self, method, url, **kwargs):
        from urllib.parse import urlsplit

        self._schemes.append(urlsplit(url).scheme)
        return StubResponse(*self._responses.pop(0))

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


async def _update(progress, stage):
    return None


async def _run(job, scope, schemes, responses, addresses):
    calls = {"resolve": 0}

    async def fake_resolve(host, port):
        calls["resolve"] += 1
        return [addresses[min(calls["resolve"] - 1, len(addresses) - 1)]]

    def fake_client(*a, **kw):
        return RecordingClient(responses, schemes)

    mp = pytest.MonkeyPatch()
    mp.setattr(http_scan, "resolve_addresses", fake_resolve)
    mp.setattr(http_scan.httpx, "AsyncClient", fake_client)
    try:
        return await http_scan.scan(job, scope, _update, asyncio.Event())
    finally:
        mp.undo()


def test_rebinding_rejected_before_second_connect():
    scope = StubScope()
    job = StubJob("https://target.test/")
    schemes: list[str] = []
    responses = [(302, {"location": "https://target.test/next"}), (200, {})]
    with pytest.raises(ScanFailure) as exc:
        asyncio.run(
            _run(job, scope, schemes, responses, ["172.16.0.10", "10.255.255.1"])
        )
    assert exc.value.code == "SCOPE_VIOLATION"
    assert exc.value.code != "TARGET_UNREACHABLE"
    assert "resolved address rejected" in str(exc.value)
    assert schemes == ["https"]  # 2 ホップ目は接続しない


def test_downgrade_rejected():
    scope = StubScope()
    job = StubJob("https://target.test/")
    schemes: list[str] = []
    responses = [(302, {"location": "http://target.test/next"}), (200, {})]
    with pytest.raises(ScanFailure) as exc:
        asyncio.run(_run(job, scope, schemes, responses, ["172.16.0.10"]))
    assert exc.value.code == "SCHEME_DOWNGRADE"
    assert schemes == ["https"]  # http リクエスト 0


def test_out_of_scope_port_on_redirect():
    scope = StubScope()
    job = StubJob("https://target.test/")
    schemes: list[str] = []
    responses = [(302, {"location": "https://target.test:8443/next"}), (200, {})]
    with pytest.raises(ScanFailure) as exc:
        asyncio.run(_run(job, scope, schemes, responses, ["172.16.0.10"]))
    assert exc.value.code == "SCOPE_VIOLATION"
    assert schemes == ["https"]
