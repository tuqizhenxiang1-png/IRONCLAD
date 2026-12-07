"""解決済み IP の検証。DNS 解決後の全アドレスをここに通す。"""

from __future__ import annotations

import asyncio
import ipaddress
import socket

from app.services.errors import ScopeViolationError
from app.services.ip_policy import judge_all
from app.services.scope_snapshot import ScopeSnapshot


async def resolve_addresses(host: str, port: int) -> list[str]:
    """A/AAAA を解決し、重複を除いて返す。IPv6 のゾーン ID は落とす。"""
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    unique: dict[str, None] = {}
    for info in infos:
        raw = str(info[4][0]).partition("%")[0]
        unique.setdefault(str(ipaddress.ip_address(raw)), None)
    return list(unique)


def verify_resolved_ips(scope: ScopeSnapshot, addresses: list[str]) -> list[str]:
    """全アドレスを検証し、接続に使ってよい順序のまま返す。

    1 件でも拒否なら ScopeViolationError。0 件も拒否。
    """
    ok, reason = judge_all(
        addresses,
        excluded_cidrs=scope.excluded_cidrs,
        allowed_cidrs=scope.allowed_cidrs,
        allow_localhost=scope.allow_localhost,
        allow_private=scope.allow_private,
    )
    if not ok:
        label = reason.value if reason is not None else "NO_ADDRESS"
        raise ScopeViolationError(f"resolved address rejected: {label}")
    return addresses
