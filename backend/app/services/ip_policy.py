"""IP 判定の優先順位を 1 箇所に固定する。

順序は設計書 §11.2.1 の 1〜8。**より狭い規則を先に置く**ため、メタデータ IP は
link-local より前、private より前で確定する。

private / loopback は「フラグが偽のときだけ拒否」であり、許可には
`allowed_cidrs` 該当（規則 7）が別途必要。フラグ単独では許可にならない。
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from typing import Final, Iterable

_METADATA_IPS: Final = frozenset(
    (
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    )
)

_PRIVATE_NETWORKS: Final = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)
_LINK_LOCAL_NETWORKS: Final = tuple(
    ipaddress.ip_network(value) for value in ("169.254.0.0/16", "fe80::/10")
)
_RESERVED_NETWORKS: Final = tuple(
    ipaddress.ip_network(value)
    for value in (
        "0.0.0.0/8",
        "100.64.0.0/10",
        "192.0.2.0/24",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "2001:db8::/32",
        "2002::/16",
        "2001::/32",
        "64:ff9b::/96",
        "::/128",
        "ff00::/8",
    )
)


class IpReason(StrEnum):
    """拒否理由。許可時は付与しない。"""

    EXCLUDED_CIDR = "EXCLUDED_CIDR"
    LOOPBACK = "LOOPBACK"
    METADATA_IP = "METADATA_IP"
    PRIVATE = "PRIVATE"
    LINK_LOCAL = "LINK_LOCAL"
    RESERVED = "RESERVED"
    NOT_ALLOWED = "NOT_ALLOWED"


@dataclass(frozen=True, slots=True)
class IpDecision:
    allowed: bool
    reason: IpReason | None


_ALLOWED: Final[IpDecision] = IpDecision(True, None)


def _in(addr: object, networks: Iterable[ipaddress._BaseNetwork]) -> bool:
    return any(addr in network for network in networks)


def judge_ip(
    address: str,
    *,
    excluded_cidrs: Iterable[str],
    allowed_cidrs: Iterable[str],
    allow_localhost: bool,
    allow_private: bool,
) -> IpDecision:
    """1 アドレスを判定する。上から評価し、最初に該当した規則で確定する。"""
    addr = ipaddress.ip_address(address)

    # 規則 3 の前処理: IPv4-mapped は IPv4 に寄せてやり直す
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    excluded = tuple(ipaddress.ip_network(value) for value in excluded_cidrs)
    allowed = tuple(ipaddress.ip_network(value) for value in allowed_cidrs)

    if _in(addr, excluded):
        return IpDecision(False, IpReason.EXCLUDED_CIDR)
    if addr.is_loopback and not allow_localhost:
        return IpDecision(False, IpReason.LOOPBACK)
    if addr in _METADATA_IPS:
        return IpDecision(False, IpReason.METADATA_IP)
    if _in(addr, _PRIVATE_NETWORKS) and not allow_private:
        return IpDecision(False, IpReason.PRIVATE)
    if _in(addr, _LINK_LOCAL_NETWORKS):
        return IpDecision(False, IpReason.LINK_LOCAL)
    if _in(addr, _RESERVED_NETWORKS):
        return IpDecision(False, IpReason.RESERVED)
    if _in(addr, allowed):
        return _ALLOWED
    return IpDecision(False, IpReason.NOT_ALLOWED)


def judge_all(addresses: Iterable[str], **kwargs: object) -> tuple[bool, IpReason | None]:
    """全件判定。1 件でも拒否なら全体拒否し、最初の拒否理由を返す。

    0 件（解決失敗）は理由コードを確定しない（仕様に定めがないため）。
    呼び出し側が拒否として扱う。
    """
    seen = False
    for address in addresses:
        seen = True
        decision = judge_ip(address, **kwargs)  # type: ignore[arg-type]
        if not decision.allowed:
            return False, decision.reason
    return (True, None) if seen else (False, None)
