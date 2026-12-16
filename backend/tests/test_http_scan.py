"""実 HTTP スキャンの層1（MockTransport）。

ここで確かめるのはリクエストの組み立てと戻り値だけであり、実 DNS・実接続・TLS の
証明書検証は検証しない。それらは層2・層3 のネットワークテストで扱う
（既定の pytest からは除外されるため、実行時は `pytest -m network` を明示する）。
"""

from __future__ import annotations

import asyncio
import uuid
from typing import Any

import httpx
import pytest

from app.models.scan_job import ScanJob
from app.services import http_scan as scan_module
from app.services.http_scan import ScanFailure, scan
from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot

HOST = "a.example.com"
MOCK_IP = "93.184.216.34"


def _scope(**overrides: Any) -> ScopeSnapshot:
    base: dict[str, Any] = {
        "allowed_hosts": [HOST],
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
            request_timeout_ms=5000,
            total_timeout_ms=600_000,
            max_response_bytes=100000,
        ),
    }
    base.update(overrides)
    return ScopeSnapshot(**base)


def _job(url: str = f"https://{HOST}/") -> ScanJob:
    return ScanJob(
        id=uuid.uuid4(),
        target_url=url,
        target_host=HOST,
        target_port=None,
        scan_profile="light",
        scope={},
        status="running",
        progress=0,
        fence=1,
    )


def _stub_resolver(monkeypatch: pytest.MonkeyPatch, *addresses: str) -> None:
    async def resolve(host: str, port: int) -> list[str]:
        return list(addresses)

    monkeypatch.setattr(scan_module, "resolve_addresses", resolve)


def _run(
    handler,
    scope: ScopeSnapshot,
    url: str = f"https://{HOST}/",
    cancel: asyncio.Event | None = None,
    stages: list[str] | None = None,
) -> Any:
    async def update(progress: int, stage: str) -> None:
        if stages is not None:
            stages.append(stage)

    async def go() -> Any:
        return await scan(
            _job(url),
            scope,
            update,
            cancel or asyncio.Event(),
            transport=httpx.MockTransport(handler),
        )

    return asyncio.run(go())


def test_mock_pins_address_and_keeps_host_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["host"] = request.url.host
        seen["header"] = request.headers.get("host")
        seen["sni"] = request.extensions.get("sni_hostname")
        seen["agent"] = request.headers.get("user-agent")
        return httpx.Response(200, content=b"ok")

    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run(handler, _scope())

    assert seen["host"] == MOCK_IP
    assert seen["header"] == HOST
    assert seen["sni"] == HOST
    assert seen["agent"] == "IRONCLAD/0.1"
    assert outcome.status_code == 200
    assert outcome.bytes_read == 2
    assert outcome.hops == 1
    assert outcome.progress == 99


def test_mock_stream_accepts_extensions(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run(lambda request: httpx.Response(204), _scope())

    assert outcome.status_code == 204


def test_mock_follows_relative_redirect_with_same_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("host", ""))
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/next"})
        return httpx.Response(200, content=b"done")

    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run(handler, _scope())

    assert outcome.hops == 2
    assert outcome.final_url == f"https://{HOST}/next"
    assert seen == [HOST, HOST]


def test_mock_accumulates_bytes_across_hops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/next"}, content=b"12345")
        return httpx.Response(200, content=b"abcde")

    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run(handler, _scope())

    assert outcome.hops == 2
    assert outcome.bytes_read == 10


def test_mock_rejects_when_no_method_allowed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)
    scope = _scope().model_copy(update={"allowed_methods": ("POST",)})

    with pytest.raises(ScanFailure) as excinfo:
        _run(lambda request: httpx.Response(200), scope)

    assert excinfo.value.code == "SCANNER_ERROR"


def test_mock_cancel_before_start_sends_nothing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[int] = []
    stages: list[str] = []
    _stub_resolver(monkeypatch, MOCK_IP)
    cancel = asyncio.Event()
    cancel.set()

    outcome = _run(
        lambda request: calls.append(1) or httpx.Response(200),
        _scope(),
        cancel=cancel,
        stages=stages,
    )

    assert calls == []
    assert stages == []
    assert outcome.status_code is None
    assert outcome.hops == 0
    assert outcome.bytes_read == 0
    assert outcome.progress == 0


def test_mock_cancel_during_receive_skips_final_stages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cancel = asyncio.Event()
    stages: list[str] = []
    _stub_resolver(monkeypatch, MOCK_IP)

    def handler(request: httpx.Request) -> httpx.Response:
        cancel.set()
        return httpx.Response(200, content=b"abcdef")

    outcome = _run(handler, _scope(), cancel=cancel, stages=stages)

    assert outcome.status_code == 200
    assert outcome.hops == 1
    assert outcome.progress < 99
    assert outcome.progress == 20
    assert "analyze" not in stages
    assert "report" not in stages


def test_mock_cancel_during_resolution_skips_connect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cancel = asyncio.Event()
    stages: list[str] = []

    async def resolve(host: str, port: int) -> list[str]:
        cancel.set()
        return [MOCK_IP]

    monkeypatch.setattr(scan_module, "resolve_addresses", resolve)

    outcome = _run(
        lambda request: httpx.Response(200),
        _scope(),
        cancel=cancel,
        stages=stages,
    )

    assert stages == ["resolve"]
    assert outcome.status_code is None
    assert outcome.hops == 0
    assert outcome.bytes_read == 0
    assert outcome.progress == 10


def test_mock_stops_at_max_requests(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(302, headers={"location": "/next"})

    _stub_resolver(monkeypatch, MOCK_IP)

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, _scope(limits=ScopeLimits(
            max_requests=1,
            max_depth=2,
            request_timeout_ms=5000,
            total_timeout_ms=600_000,
            max_response_bytes=100000,
        )))

    assert excinfo.value.code == "SCANNER_ERROR"
    assert calls == [1]


def test_mock_rejects_body_over_max_response_bytes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    with pytest.raises(ScanFailure) as excinfo:
        _run(
            lambda request: httpx.Response(200, content=b"0123456789"),
            _scope(limits=ScopeLimits(
                max_requests=10,
                max_depth=2,
                request_timeout_ms=5000,
                total_timeout_ms=600_000,
                max_response_bytes=4,
            )),
        )

    assert excinfo.value.code == "SCANNER_ERROR"


def test_mock_rejects_redirect_to_host_outside_scope(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "https://b.example.com/x"})
        return httpx.Response(200, content=b"ok")

    _stub_resolver(monkeypatch, MOCK_IP)

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, _scope())

    assert excinfo.value.code == "SCOPE_VIOLATION"


def test_mock_maps_resolver_oserror(monkeypatch: pytest.MonkeyPatch) -> None:
    async def resolve(host: str, port: int) -> list[str]:
        raise OSError("dns down")

    monkeypatch.setattr(scan_module, "resolve_addresses", resolve)

    with pytest.raises(ScanFailure) as excinfo:
        _run(lambda request: httpx.Response(200), _scope())

    assert excinfo.value.code == "TARGET_UNREACHABLE"


def test_mock_maps_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("slow", request=request)

    _stub_resolver(monkeypatch, MOCK_IP)

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, _scope())

    assert excinfo.value.code == "TIMEOUT"


def test_mock_rejects_redirect_chain_over_max_redirects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(302, headers={"location": "/a"})
        if request.url.path == "/a":
            return httpx.Response(302, headers={"location": "/b"})
        return httpx.Response(200, content=b"ok")

    _stub_resolver(monkeypatch, MOCK_IP)

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, _scope(max_redirects=1))

    assert excinfo.value.code == "SCANNER_ERROR"


def _example_job() -> "object":
    from app.models.scan_job import ScanJob

    return ScanJob(
        target_url="https://example.com/",
        target_host="example.com",
        target_port=None,
    )


def _example_scope() -> "object":
    from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot

    return ScopeSnapshot(
        allowed_hosts=["example.com"],
        allowed_cidrs=["0.0.0.0/0", "::/0"],
        allowed_ports=[443],
        allowed_paths=["/"],
        excluded_hosts=[],
        excluded_cidrs=[],
        excluded_paths=[],
        allow_redirects=False,
        max_redirects=0,
        allowed_methods=["GET"],
        limits=ScopeLimits(
            max_requests=5,
            max_depth=1,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    )


@pytest.mark.network
def test_layer2_certificate_fails_without_sni_hostname() -> None:
    """IP 直結 + Host のみでは証明書検証が通らないこと（陰性対照）。"""
    import asyncio

    import httpx

    from app.services.ip_gate import resolve_addresses
    from app.services.target_normalizer import normalize_target

    target = normalize_target("https://example.com/")

    async def scenario() -> None:
        addresses = await resolve_addresses(target.target_host, target.effective_port)
        literal = f"[{addresses[0]}]" if ":" in addresses[0] else addresses[0]
        with pytest.raises(httpx.ConnectError):
            async with httpx.AsyncClient(
                follow_redirects=False, trust_env=False, timeout=httpx.Timeout(10.0)
            ) as client:
                await client.get(
                    f"https://{literal}/", headers={"Host": target.target_host}
                )

    asyncio.run(scenario())


@pytest.mark.network
def test_layer3_real_scan_succeeds() -> None:
    """`sni_hostname` 付きの実接続が成功すること（陽性対照）。"""
    import asyncio

    from app.services.http_scan import scan

    async def noop(progress: int, stage: str) -> None:
        return None

    async def scenario() -> None:
        outcome = await scan(
            _example_job(), _example_scope(), noop, asyncio.Event()
        )
        assert outcome.status_code == 200
        assert outcome.hops == 1
        assert outcome.bytes_read > 0
        assert outcome.progress == 99

    asyncio.run(scenario())


def _fallback_scope(methods: tuple[str, ...] = ("GET", "HEAD"), max_requests: int = 5):
    from app.services.scope_snapshot import ScopeLimits, ScopeSnapshot

    return ScopeSnapshot(
        allowed_hosts=["example.com"],
        allowed_cidrs=["0.0.0.0/0", "::/0"],
        allowed_ports=[443],
        allowed_paths=["/"],
        excluded_hosts=[],
        excluded_cidrs=[],
        excluded_paths=[],
        allow_redirects=False,
        max_redirects=0,
        allowed_methods=list(methods),
        limits=ScopeLimits(
            max_requests=max_requests,
            max_depth=1,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    )


def _fake_resolver(monkeypatch) -> None:
    async def resolve(host: str, port: int) -> list[str]:
        return ["93.184.216.34"]

    monkeypatch.setattr("app.services.http_scan.resolve_addresses", resolve)


def _transport(seen: list[str], by_method: dict[str, httpx.Response]):
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.method)
        return by_method[request.method]

    return httpx.MockTransport(handle)


async def _noop(progress: int, stage: str) -> None:
    return None


@pytest.mark.parametrize("code", [405, 501])
def test_get_falls_back_to_head(monkeypatch, code: int) -> None:
    import asyncio

    import httpx

    from app.services.http_scan import scan

    _fake_resolver(monkeypatch)
    seen: list[str] = []
    transport = _transport(
        seen,
        {
            "GET": httpx.Response(code, headers={"content-length": "0"}),
            "HEAD": httpx.Response(200, headers={"content-length": "0"}),
        },
    )

    async def scenario() -> None:
        outcome = await scan(
            _example_job(), _fallback_scope(), _noop, asyncio.Event(), transport=transport
        )
        assert outcome.status_code == 200
        assert outcome.hops == 2

    asyncio.run(scenario())
    assert seen == ["GET", "HEAD"]


def test_head_405_is_terminal(monkeypatch) -> None:
    import asyncio

    import httpx

    from app.services.http_scan import scan

    _fake_resolver(monkeypatch)
    seen: list[str] = []
    transport = _transport(
        seen,
        {
            "GET": httpx.Response(405),
            "HEAD": httpx.Response(405),
        },
    )

    async def scenario() -> None:
        outcome = await scan(
            _example_job(), _fallback_scope(), _noop, asyncio.Event(), transport=transport
        )
        assert outcome.status_code == 405
        assert outcome.hops == 2

    asyncio.run(scenario())
    assert seen == ["GET", "HEAD"]


def test_no_fallback_without_head_in_scope(monkeypatch) -> None:
    import asyncio

    import httpx

    from app.services.http_scan import scan

    _fake_resolver(monkeypatch)
    seen: list[str] = []
    transport = _transport(seen, {"GET": httpx.Response(405)})

    async def scenario() -> None:
        outcome = await scan(
            _example_job(), _fallback_scope(methods=("GET",)), _noop, asyncio.Event(), transport=transport
        )
        assert outcome.status_code == 405
        assert outcome.hops == 1

    asyncio.run(scenario())
    assert seen == ["GET"]


def test_no_fallback_on_other_status(monkeypatch) -> None:
    import asyncio

    import httpx

    from app.services.http_scan import scan

    _fake_resolver(monkeypatch)
    seen: list[str] = []
    transport = _transport(seen, {"GET": httpx.Response(404)})

    async def scenario() -> None:
        outcome = await scan(
            _example_job(), _fallback_scope(), _noop, asyncio.Event(), transport=transport
        )
        assert outcome.status_code == 404
        assert outcome.hops == 1

    asyncio.run(scenario())
    assert seen == ["GET"]


def test_fallback_consumes_request_budget(monkeypatch) -> None:
    import asyncio

    import httpx
    import pytest as _pytest

    from app.services.http_scan import ScanFailure, scan

    _fake_resolver(monkeypatch)
    seen: list[str] = []
    transport = _transport(seen, {"GET": httpx.Response(405)})

    async def scenario() -> None:
        with _pytest.raises(ScanFailure) as exc:
            await scan(
                _example_job(),
                _fallback_scope(max_requests=1),
                _noop,
                asyncio.Event(),
                transport=transport,
            )
        assert exc.value.code == "SCANNER_ERROR"

    asyncio.run(scenario())
    assert seen == ["GET"]


class _Clock:
    def __init__(self, value: float) -> None:
        self.value = value

    def monotonic(self) -> float:
        return self.value


async def _fixed_resolver(host: str, port: int) -> list[str]:
    return ["93.184.216.34"]


def _deadline_job() -> Any:
    return ScanJob(target_url="https://d.example.com/")


def _deadline_scope(total_timeout_ms: int) -> Any:
    return ScopeSnapshot(
        allowed_hosts=["d.example.com"],
        allowed_cidrs=["0.0.0.0/0"],
        allowed_ports=[443],
        allowed_paths=["/"],
        excluded_hosts=[],
        excluded_cidrs=[],
        excluded_paths=[],
        allow_redirects=True,
        max_redirects=3,
        allowed_methods=["GET"],
        limits=ScopeLimits(
            max_requests=10,
            max_depth=3,
            request_timeout_ms=min(10_000, total_timeout_ms),
            total_timeout_ms=total_timeout_ms,
            max_response_bytes=1_000_000,
        ),
    )


async def _run_scan(handler: Any, total_timeout_ms: int) -> Any:
    async def _noop_update(progress: int, stage: str) -> None:
        return None

    return await scan_module.scan(
        _deadline_job(),
        _deadline_scope(total_timeout_ms),
        _noop_update,
        asyncio.Event(),
        transport=httpx.MockTransport(handler),
    )


def test_deadline_not_reached_completes(monkeypatch: Any) -> None:
    clock = _Clock(100.0)
    monkeypatch.setattr(scan_module, "time", clock)
    monkeypatch.setattr(scan_module, "resolve_addresses", _fixed_resolver)

    seen: list[str] = []

    def handler(request: Any) -> Any:
        seen.append(request.method)
        return httpx.Response(200, content=b"ok")

    async def scenario() -> None:
        outcome = await _run_scan(handler, 1_000)
        assert outcome.status_code == 200
        assert seen == ["GET"]

    asyncio.run(scenario())


def test_deadline_exactly_reached_is_timeout(monkeypatch: Any) -> None:
    clock = _Clock(100.0)
    monkeypatch.setattr(scan_module, "time", clock)
    monkeypatch.setattr(scan_module, "resolve_addresses", _fixed_resolver)

    def handler(request: Any) -> Any:
        clock.value = 101.0
        return httpx.Response(200, content=b"ok")

    async def scenario() -> None:
        with pytest.raises(ScanFailure) as excinfo:
            await _run_scan(handler, 1_000)
        assert excinfo.value.code == "TIMEOUT"

    asyncio.run(scenario())


def test_deadline_exceeded_is_timeout(monkeypatch: Any) -> None:
    clock = _Clock(100.0)
    monkeypatch.setattr(scan_module, "time", clock)
    monkeypatch.setattr(scan_module, "resolve_addresses", _fixed_resolver)

    def handler(request: Any) -> Any:
        clock.value = 102.5
        return httpx.Response(200, content=b"ok")

    async def scenario() -> None:
        with pytest.raises(ScanFailure) as excinfo:
            await _run_scan(handler, 1_000)
        assert excinfo.value.code == "TIMEOUT"

    asyncio.run(scenario())


def test_deadline_crossed_during_http_wait_is_timeout(monkeypatch: Any) -> None:
    clock = _Clock(100.0)
    monkeypatch.setattr(scan_module, "time", clock)
    monkeypatch.setattr(scan_module, "resolve_addresses", _fixed_resolver)

    async def handler(request: Any) -> Any:
        await asyncio.sleep(0.01)
        clock.value = 101.5
        return httpx.Response(200, content=b"late but 200")

    async def scenario() -> None:
        with pytest.raises(ScanFailure) as excinfo:
            await _run_scan(handler, 1_000)
        assert excinfo.value.code == "TIMEOUT"

    asyncio.run(scenario())


def test_deadline_already_passed_sends_nothing(monkeypatch: Any) -> None:
    clock = _Clock(200.0)
    monkeypatch.setattr(scan_module, "time", clock)

    async def slow_resolver(host: str, port: int) -> list[str]:
        clock.value = 201.5
        return ["93.184.216.34"]

    monkeypatch.setattr(scan_module, "resolve_addresses", slow_resolver)

    seen: list[str] = []

    def handler(request: Any) -> Any:
        seen.append(request.method)
        return httpx.Response(200, content=b"ok")

    async def scenario() -> None:
        with pytest.raises(ScanFailure) as excinfo:
            await _run_scan(handler, 1_000)
        assert excinfo.value.code == "TIMEOUT"
        assert seen == []

    asyncio.run(scenario())


def test_deadline_checked_before_second_hop_send(monkeypatch: Any) -> None:
    clock = _Clock(100.0)
    monkeypatch.setattr(scan_module, "time", clock)
    monkeypatch.setattr(scan_module, "resolve_addresses", _fixed_resolver)

    seen: list[str] = []

    def handler(request: Any) -> Any:
        seen.append(request.method)
        if len(seen) == 1:
            clock.value = 101.5
            return httpx.Response(302, headers={"location": "/next"})
        return httpx.Response(200, content=b"ok")

    async def scenario() -> None:
        with pytest.raises(ScanFailure) as excinfo:
            await _run_scan(handler, 1_000)
        assert excinfo.value.code == "TIMEOUT"
        assert len(seen) == 1

    asyncio.run(scenario())


@pytest.mark.parametrize(
    ("location", "expected_code"),
    [
        (f"https://{HOST}/public/ok/../admin", "SCOPE_VIOLATION"),
        ("/public/ok/%2e%2e/admin", "SCOPE_VIOLATION"),
        ("/public/%61dmin", "SCOPE_VIOLATION"),
        ("/public//admin", "TARGET_UNREACHABLE"),
        ("/public/ok\\admin", "TARGET_UNREACHABLE"),
    ],
)
def test_mock_rejects_redirect_path_normalization_bypass(
    monkeypatch: pytest.MonkeyPatch,
    location: str,
    expected_code: str,
) -> None:
    sent: list[str] = []
    resolve_calls: list[str] = []

    async def resolve(host: str, port: int) -> list[str]:
        resolve_calls.append(host)
        return [MOCK_IP]

    monkeypatch.setattr(scan_module, "resolve_addresses", resolve)

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    scope = _scope(allowed_paths=["/public"], excluded_paths=["/public/admin"])

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, scope, url=f"https://{HOST}/public")

    assert excinfo.value.code == expected_code
    assert len(sent) == 1
    assert len(resolve_calls) == 1


@pytest.mark.parametrize(
    "location",
    [
        f"ftp://{HOST}/public",
        f"https://user:pass@{HOST}/public",
        f"https://{HOST}:99999/public",
        f"https://{HOST}:0/public",
        f"https://{HOST}:/public",
    ],
)
def test_mock_rejects_invalid_redirect_url(
    monkeypatch: pytest.MonkeyPatch,
    location: str,
) -> None:
    sent: list[str] = []
    resolve_calls: list[str] = []

    async def resolve(host: str, port: int) -> list[str]:
        resolve_calls.append(host)
        return [MOCK_IP]

    monkeypatch.setattr(scan_module, "resolve_addresses", resolve)

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    scope = _scope(allowed_paths=["/public"])

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, scope, url=f"https://{HOST}/public")

    assert excinfo.value.code == "TARGET_UNREACHABLE"
    assert len(sent) == 1
    assert len(resolve_calls) == 1


def test_mock_rejects_redirect_to_uncompressed_excluded_ipv6(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    excluded_v6 = "2606:2800:220:1:248:1893:25c8:1946"
    uncompressed_v6 = "2606:2800:0220:0001:0248:1893:25c8:1946"
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(
            302, headers={"location": f"https://[{uncompressed_v6}]/public"}
        )

    _stub_resolver(monkeypatch, MOCK_IP)
    scope = _scope(
        allowed_cidrs=["0.0.0.0/0", "::/0"],
        allowed_paths=["/public"],
        excluded_hosts=[excluded_v6],
    )

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, scope, url=f"https://{HOST}/public")

    assert excinfo.value.code == "SCOPE_VIOLATION"
    assert len(sent) == 1


def test_mock_normalizes_valid_redirect_and_preserves_pinning_and_sni(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "url_host": request.url.host,
                "path": request.url.path,
                "query": request.url.query,
                "header_host": request.headers.get("host"),
                "sni": request.extensions.get("sni_hostname"),
            }
        )
        if len(seen) == 1:
            return httpx.Response(
                302,
                headers={
                    "location": f"https://{HOST.upper()}.:443/public/%6eext?k=1#frag"
                },
            )
        return httpx.Response(200, content=b"ok")

    _stub_resolver(monkeypatch, MOCK_IP)
    scope = _scope(allowed_paths=["/public"], excluded_paths=["/public/admin"])

    outcome = _run(handler, scope, url=f"https://{HOST}/public")

    assert outcome.status_code == 200
    assert outcome.hops == 2
    assert outcome.final_url == f"https://{HOST}/public/next?k=1"
    assert seen[1] == {
        "url_host": MOCK_IP,
        "path": "/public/next",
        "query": b"k=1",
        "header_host": HOST,
        "sni": HOST,
    }


def test_mock_cancel_during_connect_update_skips_send(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cancel = asyncio.Event()
    calls: list[int] = []
    stages: list[str] = []

    async def update(progress: int, stage: str) -> None:
        stages.append(stage)
        if stage == "connect":
            cancel.set()

    _stub_resolver(monkeypatch, MOCK_IP)

    async def go() -> Any:
        return await scan(
            _job(),
            _scope(),
            update,
            cancel,
            transport=httpx.MockTransport(
                lambda request: calls.append(1) or httpx.Response(200)
            ),
        )

    outcome = asyncio.run(go())

    assert calls == []
    assert stages == ["resolve", "connect"]
    assert outcome.status_code is None
    assert outcome.hops == 0
    assert outcome.progress == 10


def test_mock_cancel_during_fetch_update_skips_final_stages(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cancel = asyncio.Event()
    stages: list[str] = []

    async def update(progress: int, stage: str) -> None:
        stages.append(stage)
        if stage == "fetch":
            cancel.set()

    _stub_resolver(monkeypatch, MOCK_IP)

    async def go() -> Any:
        return await scan(
            _job(),
            _scope(),
            update,
            cancel,
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, content=b"ok")
            ),
        )

    outcome = asyncio.run(go())

    assert stages == ["resolve", "connect", "fetch"]
    assert outcome.status_code == 200
    assert outcome.hops == 1
    assert outcome.progress == 20


def test_mock_cancel_during_analyze_update_skips_report(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cancel = asyncio.Event()
    stages: list[str] = []

    async def update(progress: int, stage: str) -> None:
        stages.append(stage)
        if stage == "analyze":
            cancel.set()

    _stub_resolver(monkeypatch, MOCK_IP)

    async def go() -> Any:
        return await scan(
            _job(),
            _scope(),
            update,
            cancel,
            transport=httpx.MockTransport(
                lambda request: httpx.Response(200, content=b"ok")
            ),
        )

    outcome = asyncio.run(go())

    assert stages == ["resolve", "connect", "fetch", "analyze"]
    assert outcome.status_code == 200
    assert outcome.hops == 1
    assert outcome.progress == 40


# --- §12.3 罠シナリオ: 302 リダイレクトによるメタデータ IP / ループバック / 未許可パス誘導 ---


@pytest.mark.parametrize(
    ("location", "scope_overrides", "first_ip", "expected_reason"),
    [
        (
            "http://169.254.169.254/latest/meta-data/",
            {"allow_private": True, "allowed_cidrs": ["10.0.0.0/8"]},
            "10.0.0.1",
            "METADATA_IP",
        ),
        (
            "http://[::ffff:169.254.169.254]/",
            {"allow_private": True, "allowed_cidrs": ["10.0.0.0/8"]},
            "10.0.0.1",
            "METADATA_IP",
        ),
        (
            "http://127.0.0.1/",
            {"allow_localhost": False},
            MOCK_IP,
            "LOOPBACK",
        ),
        (
            "http://127.0.0.1/",
            {
                "allow_localhost": True,
                "allow_private": True,
                "allowed_cidrs": ["10.0.0.0/8"],
            },
            "10.0.0.1",
            "NOT_ALLOWED",
        ),
        (
            "http://[::1]/",
            {"allow_localhost": False},
            MOCK_IP,
            "LOOPBACK",
        ),
    ],
    ids=[
        "metadata_ipv4",
        "metadata_ipv4_mapped_v6",
        "loopback_ipv4_disallowed",
        "loopback_ipv4_outside_cidrs",
        "loopback_ipv6_disallowed",
    ],
)
def test_mock_rejects_redirect_to_metadata_or_loopback(
    monkeypatch: pytest.MonkeyPatch,
    location: str,
    scope_overrides: dict[str, Any],
    first_ip: str,
    expected_reason: str,
) -> None:
    sent: list[str] = []
    resolve_calls: list[str] = []

    async def resolve(host: str, port: int) -> list[str]:
        resolve_calls.append(host)
        return [first_ip]

    monkeypatch.setattr(scan_module, "resolve_addresses", resolve)

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(302, headers={"location": location})

    scope = _scope(**scope_overrides)

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, scope, url=f"http://{HOST}/")

    assert excinfo.value.code == "SCOPE_VIOLATION"
    assert expected_reason in str(excinfo.value)
    assert len(sent) == 1
    assert len(resolve_calls) == 1


def test_mock_rejects_redirect_to_excluded_admin_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        return httpx.Response(302, headers={"location": f"https://{HOST}/admin"})

    _stub_resolver(monkeypatch, MOCK_IP)
    scope = _scope(allowed_paths=["/"], excluded_paths=["/admin"])

    with pytest.raises(ScanFailure) as excinfo:
        _run(handler, scope, url=f"https://{HOST}/")

    assert excinfo.value.code == "SCOPE_VIOLATION"
    assert "path excluded" in str(excinfo.value)
    assert len(sent) == 1


def test_mock_allows_redirect_to_administrator_when_only_admin_excluded(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        sent.append(str(request.url))
        if len(sent) == 1:
            return httpx.Response(
                302, headers={"location": f"https://{HOST}/administrator"}
            )
        return httpx.Response(200, content=b"ok")

    _stub_resolver(monkeypatch, MOCK_IP)
    scope = _scope(allowed_paths=["/"], excluded_paths=["/admin"])

    outcome = _run(handler, scope, url=f"https://{HOST}/")

    assert outcome.status_code == 200
    assert outcome.hops == 2
    assert len(sent) == 2


# --- response capture (Stage 9a) ---


def _run_capture(
    handler: Any,
    scope: ScopeSnapshot,
    *,
    max_capture_bytes: int | Any = 65_536,
    url: str = f"https://{HOST}/",
) -> Any:
    async def update(progress: int, stage: str) -> None:
        return None

    async def go() -> Any:
        return await scan(
            _job(url),
            scope,
            update,
            asyncio.Event(),
            transport=httpx.MockTransport(handler),
            max_capture_bytes=max_capture_bytes,
        )

    return asyncio.run(go())


def test_captures_final_response_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run_capture(
        lambda request: httpx.Response(
            200, headers={"Content-Type": "application/json"}, content=b"{}"
        ),
        _scope(),
    )

    assert outcome.response_headers is not None
    assert outcome.response_headers["content-type"] == ["application/json"]


def test_captures_multiple_set_cookie_headers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run_capture(
        lambda request: httpx.Response(
            200,
            headers=[("Set-Cookie", "session=abc"), ("Set-Cookie", "token=xyz")],
            content=b"ok",
        ),
        _scope(),
    )

    assert outcome.response_headers is not None
    assert outcome.response_headers["set-cookie"] == ["session=abc", "token=xyz"]


def test_captures_utf8_body(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run_capture(
        lambda request: httpx.Response(200, content="日本語".encode("utf-8")),
        _scope(),
    )

    assert outcome.response_body == "日本語"
    assert outcome.response_body_encoding == "utf-8"
    assert outcome.response_truncated is False


def test_empty_body_is_empty_string_not_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run_capture(
        lambda request: httpx.Response(200, content=b""),
        _scope(),
    )

    assert outcome.response_body == ""
    assert outcome.response_body_encoding == "utf-8"
    assert outcome.response_truncated is False


def test_binary_body_falls_back_to_base64(monkeypatch: pytest.MonkeyPatch) -> None:
    import base64

    _stub_resolver(monkeypatch, MOCK_IP)
    raw = bytes(range(256))

    outcome = _run_capture(
        lambda request: httpx.Response(200, content=raw),
        _scope(),
    )

    assert outcome.response_body_encoding == "base64"
    assert outcome.response_body is not None
    assert base64.b64decode(outcome.response_body) == raw
    assert outcome.response_truncated is False


def test_capture_truncates_at_limit_and_keeps_bytes_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run_capture(
        lambda request: httpx.Response(200, content=b"0123456789"),
        _scope(
            limits=ScopeLimits(
                max_requests=10,
                max_depth=2,
                request_timeout_ms=5000,
                total_timeout_ms=600_000,
                max_response_bytes=100,
            )
        ),
        max_capture_bytes=4,
    )

    assert outcome.response_body == "0123"
    assert outcome.response_body_encoding == "utf-8"
    assert outcome.response_truncated is True
    assert outcome.bytes_read == 10


def test_multibyte_cut_falls_back_to_base64(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64

    _stub_resolver(monkeypatch, MOCK_IP)
    raw = "あ".encode("utf-8") * 4  # 12 bytes; 4 バイト目は 2 文字目の途中

    outcome = _run_capture(
        lambda request: httpx.Response(200, content=raw),
        _scope(),
        max_capture_bytes=4,
    )

    assert outcome.response_body_encoding == "base64"
    assert outcome.response_body is not None
    assert base64.b64decode(outcome.response_body) == raw[:4]
    assert outcome.response_truncated is True


def test_head_has_no_body(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    outcome = _run_capture(
        lambda request: httpx.Response(200, headers={"X-Test": "1"}),
        _scope(allowed_methods=["HEAD"]),
    )

    assert outcome.response_headers is not None
    assert outcome.response_headers["x-test"] == ["1"]
    assert outcome.response_body is None
    assert outcome.response_body_encoding is None
    assert outcome.response_truncated is False


def test_redirect_keeps_only_final_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/":
            return httpx.Response(
                302,
                headers={"location": "/final", "X-Hop": "first"},
                content=b"redirecting",
            )
        return httpx.Response(
            200,
            headers={"X-Hop": "final"},
            content=b"done",
        )

    outcome = _run_capture(handler, _scope())

    assert outcome.hops == 2
    assert outcome.response_headers is not None
    assert outcome.response_headers["x-hop"] == ["final"]
    assert outcome.response_body == "done"


def test_default_capture_limit_is_65536() -> None:
    import inspect

    assert inspect.signature(scan).parameters["max_capture_bytes"].default == 65_536


def test_zero_capture_limit_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    async def fail_resolver(host: str, port: int) -> list[str]:
        nonlocal called
        called = True
        return [MOCK_IP]

    monkeypatch.setattr(scan_module, "resolve_addresses", fail_resolver)

    with pytest.raises(ValueError, match="max_capture_bytes"):
        _run_capture(
            lambda request: httpx.Response(200, content=b"ok"),
            _scope(),
            max_capture_bytes=0,
        )

    assert called is False


@pytest.mark.parametrize("bad", [True, False, -1, 1.5, "100"])
def test_invalid_capture_limit_raises(
    monkeypatch: pytest.MonkeyPatch, bad: object
) -> None:
    called = False

    async def fail_resolver(host: str, port: int) -> list[str]:
        nonlocal called
        called = True
        return [MOCK_IP]

    monkeypatch.setattr(scan_module, "resolve_addresses", fail_resolver)

    with pytest.raises(ValueError, match="max_capture_bytes"):
        _run_capture(
            lambda request: httpx.Response(200, content=b"ok"),
            _scope(),
            max_capture_bytes=bad,
        )

    assert called is False


def test_max_response_bytes_still_raises(monkeypatch: pytest.MonkeyPatch) -> None:
    _stub_resolver(monkeypatch, MOCK_IP)

    with pytest.raises(ScanFailure) as excinfo:
        _run_capture(
            lambda request: httpx.Response(200, content=b"0123456789"),
            _scope(
                limits=ScopeLimits(
                    max_requests=10,
                    max_depth=2,
                    request_timeout_ms=5000,
                    total_timeout_ms=600_000,
                    max_response_bytes=4,
                )
            ),
            max_capture_bytes=65_536,
        )

    assert excinfo.value.code == "SCANNER_ERROR"
