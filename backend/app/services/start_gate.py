"""開始ゲート。

受付時に URL 正規化・scope 検証・解決後 IP の検証を行う。ジョブは作らない。
隔離判定は create_job が同一トランザクションで行うため、ここでは扱わない。

DNS 解決はレゾルバを差し替え可能にし、テストからネットワークを切り離す。
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

from app.services.errors import TargetResolutionError
from app.services.ip_gate import resolve_addresses, verify_resolved_ips
from app.services.scope_snapshot import ScopeSnapshot
from app.services.target_normalizer import NormalizedTarget, normalize_target

Resolver = Callable[[str, int], Awaitable[list[str]]]

RESOLVE_TIMEOUT_SECONDS: Final[float] = 5.0
MAX_RESOLVED_ADDRESSES: Final[int] = 8


@dataclass(frozen=True, slots=True)
class StartGateResult:
    """ゲート通過結果。`target` は正規化済みで、そのまま create_job に渡せる。"""

    target: NormalizedTarget
    addresses: list[str]


async def start_gate(
    target_url: str,
    scope: ScopeSnapshot,
    *,
    resolver: Resolver = resolve_addresses,
) -> StartGateResult:
    """受付前の検証。通過しなければ例外、通過すれば接続可能なアドレスを返す。"""
    target = normalize_target(target_url)

    path = urlsplit(target.normalized_url).path or "/"
    scope.ensure_allowed(target.target_host, target.effective_port, path)

    try:
        async with asyncio.timeout(RESOLVE_TIMEOUT_SECONDS):
            addresses = await resolver(target.target_host, target.effective_port)
    except (OSError, TimeoutError) as exc:
        raise TargetResolutionError(
            f"resolution failed: {target.target_host}"
        ) from exc

    verified = verify_resolved_ips(scope, addresses)
    deduped = list(dict.fromkeys(verified))
    return StartGateResult(
        target=target, addresses=deduped[:MAX_RESOLVED_ADDRESSES]
    )
