"""実 HTTP スキャン（段階1: 骨格）。

接続先は検証済み IP に固定し、`Host` ヘッダと TLS の `sni_hostname` は元ホストを使う。
上限とエラー写像は実装済み。

`ScanOutcome` は `Worker.scanner` の契約（`Awaitable[ScanOutcome]`）そのもので、
`progress` は呼び出し側が `outcome.progress` として取り出す。

失敗は `ScanFailure` を送出し、`code` には `ScanErrorCode` の値だけを入れる
（列挙外は `Worker` 側で `SCANNER_ERROR` に落とす）。

`GET` が 405 / 501 を返し `scope.allowed_methods` に `HEAD` がある場合、同じ URL へ 1 度だけ
`HEAD` で再送する。再送は 1 ホップとして数え、`max_requests` を消費する。再送後は `HEAD` を維持する。
"""

from __future__ import annotations

import asyncio
import base64
import time
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final
from urllib.parse import urljoin, urlsplit

import httpx

from app.models.scan_job import ScanJob
from app.services.errors import (
    InvalidTargetUrlError,
    ScanJobServiceError,
    ScopeViolationError,
)
from app.services.ip_gate import resolve_addresses, verify_resolved_ips
from app.services.scope_snapshot import ScopeSnapshot
from app.services.target_normalizer import normalize_target

USER_AGENT: Final[str] = "IRONCLAD/0.1"
REDIRECT_CODES: Final[frozenset[int]] = frozenset({301, 302, 303, 307, 308})
FALLBACK_CODES: Final[frozenset[int]] = frozenset({405, 501})

Updater = Callable[[int, str], Awaitable[None]]


class ScanFailure(ScanJobServiceError):
    """スキャンの失敗。`code` は `ScanErrorCode` の値。"""

    def __init__(self, code: str, detail: str = "") -> None:
        super().__init__(detail or code)
        self.code = code


@dataclass(frozen=True, slots=True)
class ScanOutcome:
    """取得結果。

    戻り値は 3 通りある。

    1. 開始前キャンセル: `status_code is None`、`hops == 0`、`bytes_read == 0`、
       `progress == 0`。`update` は一度も呼ばず、DB の進捗も動かしていない。
       **1 度も送信しておらず、成功を意味しない。**
    2. 送信前キャンセル（DNS 解決後など）: `status_code is None`、`hops == 0`、
       `progress` は**最後に永続化した値**。`connect` の更新も呼んでいない。
    3. 送信後キャンセル: `status_code` はその時点で受け取った値、`hops >= 1`、
       `bytes_read` はキャンセルまでに受信した累積、`progress` は
       **最後に永続化した値**で 99 未満。`analyze` / `report` は実行していない。
    4. 通常完了: `progress == 99`。

    `bytes_read` は全ホップの累積で、リダイレクトごとに戻さない。

    `response_headers` は最終レスポンスの生ヘッダ（キーは httpx 正規化の小文字）で、
    同名は list に並ぶ。内側の dict と list は可変なので、呼び出し側は破壊的に変更しないこと。
    `response_body` は先頭 `max_capture_bytes` バイトのみ。UTF-8 で復号できなければ
    base64 化し `response_body_encoding` を `"base64"` にする。`response_truncated` は
    打ち切りが起きたかを示す。
    """

    status_code: int | None
    hops: int
    bytes_read: int
    elapsed_ms: int
    final_url: str
    progress: int
    cost_units: int | None = None
    response_headers: dict[str, list[str]] | None = None
    response_body: str | None = None
    response_body_encoding: str | None = None
    response_truncated: bool = False
    execution_step_id: uuid.UUID | None = None


def _authority(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _host_header(host: str, port: int, scheme: str) -> str:
    default = 443 if scheme == "https" else 80
    return _authority(host) if port == default else f"{_authority(host)}:{port}"


def _pinned_url(address: str, port: int, scheme: str, path: str, query: str) -> str:
    url = f"{scheme}://{_authority(address)}:{port}{path}"
    return f"{url}?{query}" if query else url


def _select_method(scope: ScopeSnapshot) -> str:
    if "GET" in scope.allowed_methods:
        return "GET"
    if "HEAD" in scope.allowed_methods:
        return "HEAD"
    raise ScanFailure("SCANNER_ERROR", "no allowed method")


def _check_deadline(deadline: float) -> None:
    """総所要時間の上限を超えていれば TIMEOUT で打ち切る。"""
    if time.monotonic() >= deadline:
        raise ScanFailure("TIMEOUT", "total timeout exceeded")


def _decode_body(raw: bytes) -> tuple[str, str]:
    """本文を文字列化する。UTF-8 で復号できなければ base64 にする。"""
    try:
        return raw.decode("utf-8"), "utf-8"
    except UnicodeDecodeError:
        return base64.b64encode(raw).decode("ascii"), "base64"


def _outcome(
    *,
    status_code: int | None,
    hops: int,
    bytes_read: int,
    started: float,
    final_url: str,
    progress: int,
    cost_units: int | None = None,
    response_headers: dict[str, list[str]] | None = None,
    response_body: str | None = None,
    response_body_encoding: str | None = None,
    response_truncated: bool = False,
) -> ScanOutcome:
    return ScanOutcome(
        status_code=status_code,
        hops=hops,
        bytes_read=bytes_read,
        elapsed_ms=int((time.monotonic() - started) * 1000),
        final_url=final_url,
        progress=progress,
        cost_units=cost_units,
        response_headers=response_headers,
        response_body=response_body,
        response_body_encoding=response_body_encoding,
        response_truncated=response_truncated,
    )


async def scan(
    job: ScanJob,
    scope: ScopeSnapshot,
    update: Updater,
    cancel: asyncio.Event,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
    max_capture_bytes: int = 65_536,
) -> ScanOutcome:
    """1 対象を取得する。キャンセル時は送信を止め、その時点の結果を返す。"""
    if type(max_capture_bytes) is not int or max_capture_bytes <= 0:
        raise ValueError("max_capture_bytes must be a positive int")

    target = normalize_target(job.target_url)
    method = _select_method(scope)
    started = time.monotonic()
    deadline = started + scope.limits.total_timeout_ms / 1000
    _check_deadline(deadline)

    url = target.normalized_url
    hops = 0
    followed = 0
    progress = 20
    persisted = 0
    status: int | None = None
    size = 0
    cancelled = False
    last_headers: dict[str, list[str]] | None = None
    last_body: str | None = None
    last_encoding: str | None = None
    last_truncated = False

    if cancel.is_set():
        return _outcome(
            status_code=None,
            hops=0,
            bytes_read=0,
            started=started,
            final_url=url,
            progress=persisted,
            cost_units=0,
        )

    await update(10, "resolve")
    if cancel.is_set():
        return _outcome(
            status_code=None,
            hops=0,
            bytes_read=0,
            started=started,
            final_url=url,
            progress=persisted,
            cost_units=0,
        )
    persisted = 10

    limit_seconds = scope.limits.request_timeout_ms / 1000
    timeout = httpx.Timeout(limit_seconds, connect=limit_seconds, read=limit_seconds)
    async with httpx.AsyncClient(
        follow_redirects=False,
        trust_env=False,
        timeout=timeout,
        transport=transport,
    ) as client:
        while True:
            if cancel.is_set():
                cancelled = True
                break
            _check_deadline(deadline)

            if hops >= scope.limits.max_requests:
                raise ScanFailure("SCANNER_ERROR", "max_requests exceeded")

            try:
                current = normalize_target(url)
                url = current.normalized_url
                host = current.target_host
                scheme = current.scheme
                port = current.effective_port
                path = current.path
                query = urlsplit(current.normalized_url).query
                scope.ensure_allowed(host, port, path)
                addresses = await resolve_addresses(host, port)
                verify_resolved_ips(scope, addresses)
            except ScopeViolationError as exc:
                raise ScanFailure("SCOPE_VIOLATION", str(exc)) from exc
            except (InvalidTargetUrlError, OSError) as exc:
                raise ScanFailure("TARGET_UNREACHABLE", str(exc)) from exc
            _check_deadline(deadline)

            pinned = _pinned_url(addresses[0], port, scheme, path, query)

            # DNS 解決中にキャンセルされた場合も update を呼ばない
            if cancel.is_set():
                cancelled = True
                break

            await update(progress, "connect")
            if cancel.is_set():
                cancelled = True
                break
            persisted = progress
            hops += 1
            received = 0
            hop_headers: dict[str, list[str]] = {}
            body_parts: list[bytes] = []
            captured = 0
            truncated = False
            try:
                async with client.stream(
                    method,
                    pinned,
                    headers={
                        "Host": _host_header(host, port, scheme),
                        "User-Agent": USER_AGENT,
                    },
                    extensions={"sni_hostname": host},
                ) as response:
                    status = response.status_code
                    location = response.headers.get("location")
                    for header_name, header_value in response.headers.multi_items():
                        hop_headers.setdefault(header_name, []).append(header_value)
                    if method != "HEAD":
                        async for chunk in response.aiter_bytes():
                            size += len(chunk)
                            received += len(chunk)
                            _check_deadline(deadline)
                            if received > scope.limits.max_response_bytes:
                                raise ScanFailure(
                                    "SCANNER_ERROR", "max_response_bytes exceeded"
                                )
                            remaining = max_capture_bytes - captured
                            if remaining > 0:
                                body_parts.append(chunk[:remaining])
                                captured += min(len(chunk), remaining)
                            if len(chunk) > remaining:
                                truncated = True
                            if cancel.is_set():
                                cancelled = True
                                break
            except httpx.TimeoutException as exc:
                raise ScanFailure("TIMEOUT", str(exc)) from exc
            except httpx.HTTPError as exc:
                raise ScanFailure("TARGET_UNREACHABLE", str(exc)) from exc

            last_headers = hop_headers
            if method == "HEAD":
                last_body = None
                last_encoding = None
                last_truncated = False
            else:
                last_body, last_encoding = _decode_body(b"".join(body_parts))
                last_truncated = truncated

            # キャンセル後は update_progress を呼ばない（status は cancelling）
            if cancelled or cancel.is_set():
                cancelled = True
                break

            _check_deadline(deadline)
            progress = min(90, progress + 20)
            await update(progress, "fetch")
            if cancel.is_set():
                cancelled = True
                break
            persisted = progress

            if (
                method == "GET"
                and status in FALLBACK_CODES
                and "HEAD" in scope.allowed_methods
            ):
                method = "HEAD"
                continue

            if (
                status in REDIRECT_CODES
                and location
                and scope.allow_redirects
                and scope.max_redirects > 0
            ):
                if followed >= scope.max_redirects:
                    raise ScanFailure("SCANNER_ERROR", "too many redirects")
                followed += 1
                next_url = urljoin(url, location)
                if (
                    urlsplit(url).scheme == "https"
                    and urlsplit(next_url).scheme == "http"
                ):
                    raise ScanFailure("SCHEME_DOWNGRADE", "https to http")
                url = next_url
                continue
            break

    if cancelled:
        return _outcome(
            status_code=status,
            hops=hops,
            bytes_read=size,
            started=started,
            final_url=url,
            progress=persisted,
            cost_units=0,
            response_headers=last_headers,
            response_body=last_body,
            response_body_encoding=last_encoding,
            response_truncated=last_truncated,
        )

    await update(95, "analyze")
    if cancel.is_set():
        return _outcome(
            status_code=status,
            hops=hops,
            bytes_read=size,
            started=started,
            final_url=url,
            progress=persisted,
            cost_units=0,
            response_headers=last_headers,
            response_body=last_body,
            response_body_encoding=last_encoding,
            response_truncated=last_truncated,
        )
    persisted = 95

    await update(99, "report")
    if cancel.is_set():
        return _outcome(
            status_code=status,
            hops=hops,
            bytes_read=size,
            started=started,
            final_url=url,
            progress=persisted,
            cost_units=0,
            response_headers=last_headers,
            response_body=last_body,
            response_body_encoding=last_encoding,
            response_truncated=last_truncated,
        )
    return _outcome(
        status_code=status,
        hops=hops,
        bytes_read=size,
        started=started,
        final_url=url,
        progress=99,
        cost_units=0,
        response_headers=last_headers,
        response_body=last_body,
        response_body_encoding=last_encoding,
        response_truncated=last_truncated,
    )
