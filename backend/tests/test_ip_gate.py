"""解決済み IP 検証ゲートのテスト。実 DB は不要。"""

from __future__ import annotations

import asyncio
import socket

import pytest

from app.services import ip_gate as gate_module
from app.services.errors import ScopeViolationError
from app.services.ip_gate import resolve_addresses, verify_resolved_ips
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot

HOST = "a.example.com"


def _scope(**overrides: object) -> ScopeSnapshot:
    base: dict[str, object] = {
        "allowed_hosts": [HOST],
        "allowed_cidrs": ["93.184.216.0/24"],
        "allowed_ports": [443],
        "allowed_paths": ["/"],
        "excluded_hosts": [],
        "excluded_cidrs": [],
        "excluded_paths": [],
        "allow_redirects": True,
        "max_redirects": 3,
        "allowed_methods": ["GET", "HEAD"],
        "limits": ScopeLimits(
            max_requests=100,
            max_depth=3,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    }
    base.update(overrides)
    return ScopeSnapshot(**base)  # type: ignore[arg-type]


def test_all_allowed_returns_same_order() -> None:
    addresses = ["93.184.216.34", "93.184.216.35"]

    assert verify_resolved_ips(_scope(), addresses) == addresses


def test_one_rejected_rejects_all() -> None:
    with pytest.raises(ScopeViolationError, match="NOT_ALLOWED"):
        verify_resolved_ips(_scope(), ["93.184.216.34", "8.8.8.8"])


def test_empty_rejected_as_no_address() -> None:
    with pytest.raises(ScopeViolationError, match="NO_ADDRESS"):
        verify_resolved_ips(_scope(), [])


def test_metadata_rejected_even_if_allowed_cidr_covers() -> None:
    scope = _scope(allowed_cidrs=["169.254.0.0/16"])

    with pytest.raises(ScopeViolationError, match="METADATA_IP"):
        verify_resolved_ips(scope, ["169.254.169.254"])


def test_private_rejected_when_flag_false() -> None:
    scope = _scope(allowed_cidrs=["10.0.0.0/8"], allow_private=False)

    with pytest.raises(ScopeViolationError, match="PRIVATE"):
        verify_resolved_ips(scope, ["10.1.2.3"])


def test_private_allowed_when_flag_true() -> None:
    scope = _scope(allowed_cidrs=["10.0.0.0/8"], allow_private=True)

    assert verify_resolved_ips(scope, ["10.1.2.3"]) == ["10.1.2.3"]


class _FakeLoop:
    def __init__(self, infos: list[tuple[object, ...]]) -> None:
        self._infos = infos

    async def getaddrinfo(
        self, host: str, port: int, type: int | None = None
    ) -> list[tuple[object, ...]]:
        return self._infos


def test_resolve_addresses_dedups_and_strips_zone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1%eth0", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fe80::1", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
    ]
    monkeypatch.setattr(
        gate_module.asyncio, "get_running_loop", lambda: _FakeLoop(infos)
    )

    assert asyncio.run(resolve_addresses("a.example.com", 443)) == [
        "fe80::1",
        "93.184.216.34",
    ]
