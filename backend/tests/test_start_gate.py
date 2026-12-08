"""開始ゲートのテスト。レゾルバ差し替えにより DB も DNS も使わない。"""

from __future__ import annotations

import asyncio

import pytest

from app.services import start_gate as gate_module
from app.services.errors import ScopeViolationError, TargetResolutionError
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot
from app.services.start_gate import MAX_RESOLVED_ADDRESSES, StartGateResult, start_gate


def _scope(host: str = "a.example.com", **overrides: object) -> ScopeSnapshot:
    base: dict[str, object] = {
        "allowed_hosts": [host],
        "allowed_cidrs": ["0.0.0.0/0"],
        "allowed_ports": [80, 443],
        "allowed_paths": ["/"],
        "excluded_hosts": [],
        "excluded_cidrs": [],
        "excluded_paths": [],
        "allow_redirects": True,
        "max_redirects": 3,
        "allowed_methods": ["GET", "HEAD"],
        "limits": ScopeLimits(
            max_requests=10,
            max_depth=2,
            request_timeout_ms=1000,
            total_timeout_ms=600_000,
            max_response_bytes=1000,
        ),
    }
    base.update(overrides)
    return ScopeSnapshot(**base)  # type: ignore[arg-type]


def _resolver(*addresses: str):
    async def resolve(host: str, port: int) -> list[str]:
        return list(addresses)

    return resolve


def _run(target_url: str, scope: ScopeSnapshot, resolver) -> StartGateResult:
    return asyncio.run(start_gate(target_url, scope, resolver=resolver))


def test_allows_public_address() -> None:
    result = _run("https://a.example.com/", _scope(), _resolver("93.184.216.34"))

    assert result.target.target_host == "a.example.com"
    assert result.target.normalized_url == "https://a.example.com/"
    assert result.addresses == ["93.184.216.34"]


def test_normalizes_uppercase_and_default_port() -> None:
    result = _run("https://A.EXAMPLE.COM:443/", _scope(), _resolver("93.184.216.34"))

    assert result.target.normalized_url == "https://a.example.com/"


def test_deduplicates_addresses() -> None:
    result = _run("https://a.example.com/", _scope(), _resolver("1.1.1.1", "1.1.1.1"))

    assert result.addresses == ["1.1.1.1"]


def test_caps_address_count() -> None:
    many = tuple(f"1.1.1.{index}" for index in range(1, 13))

    result = _run("https://a.example.com/", _scope(), _resolver(*many))

    assert len(result.addresses) == MAX_RESOLVED_ADDRESSES


def test_rejects_metadata_ip() -> None:
    with pytest.raises(ScopeViolationError, match="METADATA_IP"):
        _run("https://a.example.com/", _scope(), _resolver("169.254.169.254"))


def test_rejects_private_when_disallowed() -> None:
    scope = _scope(allow_private=False)

    with pytest.raises(ScopeViolationError, match="PRIVATE"):
        _run("https://a.example.com/", scope, _resolver("10.0.0.5"))


def test_rejects_when_any_address_is_denied() -> None:
    with pytest.raises(ScopeViolationError, match="METADATA_IP"):
        _run(
            "https://a.example.com/",
            _scope(),
            _resolver("93.184.216.34", "169.254.169.254"),
        )


def test_rejects_empty_resolution() -> None:
    with pytest.raises(ScopeViolationError, match="NO_ADDRESS"):
        _run("https://a.example.com/", _scope(), _resolver())


def test_rejects_host_outside_scope_before_resolving() -> None:
    scope = _scope(host="b.example.com")

    with pytest.raises(ScopeViolationError, match="host not allowed"):
        _run("https://a.example.com/", scope, _resolver("93.184.216.34"))


def test_rejects_port_outside_scope() -> None:
    with pytest.raises(ScopeViolationError, match="port not allowed"):
        _run("https://a.example.com:8443/", _scope(), _resolver("93.184.216.34"))


def test_rejects_path_outside_scope() -> None:
    scope = _scope(allowed_paths=["/app"])

    with pytest.raises(ScopeViolationError, match="path not allowed"):
        _run("https://a.example.com/admin", scope, _resolver("93.184.216.34"))


def test_resolver_error_becomes_resolution_error() -> None:
    async def boom(host: str, port: int) -> list[str]:
        raise OSError("dns down")

    with pytest.raises(TargetResolutionError):
        _run("https://a.example.com/", _scope(), boom)


def test_resolver_timeout_becomes_resolution_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(gate_module, "RESOLVE_TIMEOUT_SECONDS", 0.01)

    async def slow(host: str, port: int) -> list[str]:
        await asyncio.sleep(0.1)
        return ["93.184.216.34"]

    with pytest.raises(TargetResolutionError):
        _run("https://a.example.com/", _scope(), slow)
