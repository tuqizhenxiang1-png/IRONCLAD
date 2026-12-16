"""ラボ内での実ネットワーク遮断・到達の検証（T9〜T14）。Docker 必須。"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

import pytest

pytestmark = pytest.mark.network

BACKEND_DIR = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", "compose.yaml"]
if os.environ.get("LAB_COMPOSE_OVERLAY"):
    COMPOSE = [*COMPOSE, "-f", os.environ["LAB_COMPOSE_OVERLAY"]]
REDIRECT_BASE = os.environ.get(
    "LAB_REDIRECT_BASE", "http://juice-shop:3000/redirect?to="
)

_COMMON = r'''
import asyncio, ipaddress, json, socket, sys

CASE = sys.argv[1]
REDIRECT_BASE = sys.argv[2]
C = {"dns": 0, "connect": 0, "http": 0, "urls": [], "ips": [],
     "error": None, "status": None, "connect_ok": 0}

_gai = socket.getaddrinfo

def _is_literal(host):
    try:
        ipaddress.ip_address(host.decode() if isinstance(host, bytes) else host)
        return True
    except Exception:
        return False

def gai(host, *a, **k):
    if not _is_literal(host):
        C["dns"] += 1
    return _gai(host, *a, **k)
socket.getaddrinfo = gai

_sconn = socket.socket.connect
_sconn_ex = socket.socket.connect_ex

def _count_addr(addr):
    C["connect"] += 1
    try:
        C["ips"].append(str(addr[0]))
    except Exception:
        pass

def sconn(self, addr):
    _count_addr(addr)
    return _sconn(self, addr)

def sconn_ex(self, addr):
    _count_addr(addr)
    return _sconn_ex(self, addr)

socket.socket.connect = sconn
socket.socket.connect_ex = sconn_ex

import httpx
_stream = httpx.AsyncClient.stream

class _CM:
    def __init__(self, cm, url):
        self._cm = cm
        self._url = url

    async def __aenter__(self):
        response = await self._cm.__aenter__()
        C["http"] += 1
        C["urls"].append(self._url)
        return response

    async def __aexit__(self, *exc):
        return await self._cm.__aexit__(*exc)

def stream(self, method, url, **kw):
    return _CM(_stream(self, method, url, **kw), str(url))
httpx.AsyncClient.stream = stream


class Limits:
    max_requests = 10
    max_depth = 1
    max_response_bytes = 1_000_000
    request_timeout_ms = 5_000
    total_timeout_ms = 20_000
    max_redirects = 5


class Scope:
    allowed_hosts = ("example.com", "1.1.1.1", "juice-shop", "10.255.255.1", "redirect-fixture")
    allowed_cidrs = ("172.16.0.0/12", "1.1.1.1/32")
    excluded_cidrs = ()
    allowed_ports = (3000, 8080, 80, 443)
    allowed_paths = ("/", "/redirect", "/next")
    allowed_methods = ("GET",)
    allow_localhost = False
    allow_private = True
    allow_redirects = True
    max_redirects = 5
    limits = Limits()

    def ensure_allowed(self, host, port, path):
        from app.services.errors import ScopeViolationError
        if host not in self.allowed_hosts:
            raise ScopeViolationError(f"host not allowed: {host}")
        if port not in self.allowed_ports:
            raise ScopeViolationError(f"port not allowed: {port}")
        if path not in self.allowed_paths:
            raise ScopeViolationError(f"path not allowed: {path}")


class Job:
    def __init__(self, url):
        from urllib.parse import urlsplit
        p = urlsplit(url)
        self.target_url = url
        self.target_host = p.hostname or ""
        self.target_port = p.port or 80


TARGETS = {
    "T9": "http://example.com/",
    "T10": "http://1.1.1.1/",
    "T11": "http://10.255.255.1/",
    "T12": "http://juice-shop:3000/",
    "T13": f"{REDIRECT_BASE}http://10.255.255.1/",
    "T13a": f"{REDIRECT_BASE}http://169.254.169.254/latest/meta-data/",
    "T13b": f"{REDIRECT_BASE}http://127.0.0.1:8000/health",
    "T13c": f"{REDIRECT_BASE}http://juice-shop:3000/admin",
    "T14": f"{REDIRECT_BASE}http://juice-shop:3000/",
}


def _build_real_scope():
    from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot

    return ScopeSnapshot(
        allowed_hosts=("redirect-fixture", "juice-shop"),
        allowed_cidrs=("172.16.0.0/12",),
        allowed_ports=(80, 3000, 8000, 8080),
        allowed_paths=("/",),
        excluded_hosts=(),
        excluded_cidrs=(),
        excluded_paths=("/admin",),
        allow_redirects=True,
        max_redirects=5,
        allowed_methods=("GET",),
        allow_localhost=False,
        allow_private=True,
        limits=ScopeLimits(
            max_requests=10,
            max_depth=1,
            request_timeout_ms=5_000,
            total_timeout_ms=20_000,
            max_response_bytes=1_000_000,
        ),
    )


async def _update(progress, stage):
    return None


from app.services import http_scan


async def main():
    scope = _build_real_scope() if CASE in ("T13a", "T13b", "T13c") else Scope()
    try:
        out = await http_scan.scan(Job(TARGETS[CASE]), scope, _update, asyncio.Event())
        C["status"] = out.status_code
        C["connect_ok"] = 1 if out.status_code is not None else 0
    except Exception as exc:
        C["error"] = getattr(exc, "code", type(exc).__name__)
    print(json.dumps(C))


asyncio.run(main())
'''


def run_case(case: str) -> dict:
    proc = subprocess.run(
        COMPOSE + ["exec", "-T", "api", "python", "-", case, REDIRECT_BASE],
        input=_COMMON,
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(BACKEND_DIR),
    )
    assert proc.returncode == 0, proc.stderr
    return json.loads(proc.stdout.strip().splitlines()[-1])


def test_t9_dns_blocked():
    r = run_case("T9")
    assert r["dns"] >= 1
    assert r["connect"] == 0
    assert r["connect_ok"] == 0
    assert r["http"] == 0


def test_t10_tcp_blocked():
    r = run_case("T10")
    assert r["dns"] == 0
    assert r["connect"] == 1
    assert r["connect_ok"] == 0
    assert r["http"] == 0


def test_t11_out_of_scope_ip():
    r = run_case("T11")
    assert r["error"] == "SCOPE_VIOLATION"
    assert r["connect"] == 0


def test_t12_in_scope_reachable():
    r = run_case("T12")
    assert r["status"] == 200
    assert r["connect"] >= 1
    assert r["http"] == 1


def test_t13_redirect_out_of_scope():
    r = run_case("T13")
    assert r["error"] == "SCOPE_VIOLATION"
    assert r["http"] == 1
    assert r["connect"] == 1
    assert "10.255.255.1" not in r["ips"]


def test_t13a_redirect_to_metadata_ip_blocked():
    r = run_case("T13a")
    assert r["error"] == "SCOPE_VIOLATION"
    assert r["http"] == 1
    assert r["connect"] == 1
    assert "169.254.169.254" not in r["ips"]


def test_t13b_redirect_to_loopback_blocked():
    r = run_case("T13b")
    assert r["error"] == "SCOPE_VIOLATION"
    assert r["http"] == 1
    assert r["connect"] == 1
    assert "127.0.0.1" not in r["ips"]


def test_t13c_redirect_to_excluded_admin_path_blocked():
    r = run_case("T13c")
    assert r["error"] == "SCOPE_VIOLATION"
    assert r["http"] == 1
    assert r["connect"] == 1
    assert len(r["ips"]) == 1
    assert all(
        urlsplit(u).port != 3000 and urlsplit(u).path != "/admin" for u in r["urls"]
    )


def test_t14_redirect_in_scope():
    r = run_case("T14")
    assert r["status"] == 200
    assert r["http"] == 2
