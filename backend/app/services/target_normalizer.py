"""URL 正規化。

DNS 解決と HTTP 接続は行わない。許可判定もしない。
パスの正規化は scope 判定と共通利用するため公開する。

パーセントデコードは unreserved（A-Z a-z 0-9 - . _ ~）のみ。
予約文字（%2F %3F %23 %5C 等）は保持し、16 進を大文字化する。
重複スラッシュは統合せず拒否し、末尾スラッシュは保持する。
A-label は IDNA2003 codec で往復一致することを検証する。

ホストはポートを除去してホスト単位に正規化する。IPv6 のゾーン ID は
保持し、URI 内表記の `%25` は先頭 1 段のみデコードする。
"""

from __future__ import annotations

import ipaddress
import re
import string
from dataclasses import dataclass
from typing import Final
from urllib.parse import urlsplit

from app.services.errors import InvalidTargetUrlError

_ALLOWED_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})
_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}
_UNRESERVED: Final[frozenset[str]] = frozenset(string.ascii_letters + string.digits + "-._~")
_PATH_KEEP: Final[frozenset[str]] = frozenset("!$&'()*+,;=:@/")
_HEX: Final[frozenset[str]] = frozenset("0123456789abcdefABCDEF")
_LABEL: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$")
_CONTROL: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_ZONE_CHARS: Final[re.Pattern[str]] = re.compile(r"^[0-9a-z_.-]+$")

_MAX_LABEL = 63
_MAX_HOST = 253


@dataclass(frozen=True, slots=True)
class NormalizedTarget:
    normalized_url: str
    target_host: str
    target_port: int | None
    scheme: str

    @property
    def effective_port(self) -> int:
        return self.target_port or _DEFAULT_PORTS[self.scheme]

    @property
    def path(self) -> str:
        rest = self.normalized_url.split("://", 1)[1]
        slash = rest.find("/")
        return "/" if slash == -1 else rest[slash:].split("?", 1)[0]


def path_matches(path: str, prefix: str) -> bool:
    """パスが前方一致するか。セグメント境界を考慮する。"""
    if prefix == "/":
        return True
    return path == prefix or path.startswith(prefix + "/")


def _canonicalize(path: str) -> str:
    """unreserved のみデコードし、それ以外は正規化したエスケープにする。"""
    out: list[str] = []
    index = 0
    length = len(path)
    while index < length:
        char = path[index]
        if char == "%":
            if index + 2 >= length:
                raise ValueError("truncated percent escape")
            pair = path[index + 1 : index + 3]
            if pair[0] not in _HEX or pair[1] not in _HEX:
                raise ValueError("invalid percent escape")
            decoded = chr(int(pair, 16))
            out.append(decoded if decoded in _UNRESERVED else f"%{pair.upper()}")
            index += 3
            continue
        if char in _UNRESERVED or char in _PATH_KEEP:
            out.append(char)
        elif char == "?":
            out.append("%3F")
        elif char == "#":
            out.append("%23")
        elif char == "\\":
            raise ValueError("raw backslash is not allowed")
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            raise ValueError("control character in path")
        elif ord(char) < 0x80:
            out.append(f"%{ord(char):02X}")
        else:
            out.extend(f"%{byte:02X}" for byte in char.encode("utf-8"))
        index += 1
    return "".join(out)


def normalize_path(path: str) -> str:
    """パスを正規化する。不正なら ValueError。

    - 重複スラッシュは統合せず拒否する
    - 末尾スラッシュは保持する
    - `.` は除去し、`..` は直前セグメントを pop する
    - ルートより上へは移動しない
    - 解決後に `//` が残れば拒否する
    """
    if not path:
        return "/"

    if not path.startswith("/"):
        raise ValueError(f"path must start with '/': {path}")

    canonical = _canonicalize(path)
    if "//" in canonical:
        raise ValueError("duplicate slash in path")

    trailing = canonical.endswith("/") and canonical != "/"
    segments: list[str] = []
    for segment in canonical.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            if segments:
                segments.pop()
            continue
        segments.append(segment)

    if not segments:
        return "/"
    joined = "/" + "/".join(segments)
    return joined + "/" if trailing else joined


def _validate_label(label: str, original: str) -> None:
    """ラベルを検証する。A-label は IDNA2003 で往復一致を要求する。"""
    if not label:
        raise ValueError(f"empty label: {original}")
    if len(label) > _MAX_LABEL:
        raise ValueError(f"label too long: {label}")
    if label.startswith("-") or label.endswith("-"):
        raise ValueError(f"hyphen at label edge: {label}")
    if not _LABEL.match(label):
        raise ValueError(f"invalid label: {label}")
    if not label.startswith("xn--"):
        return

    suffix = label[4:]
    if not suffix:
        raise ValueError(f"empty punycode: {label}")
    try:
        unicode_label = suffix.encode("ascii").decode("punycode")
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"invalid punycode: {label}") from exc
    if not unicode_label:
        raise ValueError(f"invalid punycode: {label}")
    try:
        reencoded = unicode_label.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"A-label does not round-trip: {label}") from exc
    if reencoded != label:
        raise ValueError(f"A-label does not round-trip: {label} -> {reencoded}")


def _parse_port(value: str) -> None:
    """ポート表記を検証する。空・非数字・範囲外を拒否する。"""
    if value == "":
        raise ValueError("empty port")
    if not value.isdigit():
        raise ValueError(f"invalid port: {value}")
    if not 1 <= int(value) <= 65535:
        raise ValueError(f"port out of range: {value}")


def _split_host_port(value: str) -> tuple[str, str | None]:
    """`host` / `host:port` / `[v6]` / `[v6]:port` を分解する。

    `normalize_target` は `_split_netloc` で先に分割するため URL 経路では
    ポートが渡らず、二重検証にならない。ブラケット無しで `:` が 2 個以上なら
    IPv6 アドレスとみなす（`2001:db8::1:8443` はアドレス）。
    """
    if value.startswith("["):
        close = value.find("]")
        if close == -1:
            raise ValueError(f"unbalanced IPv6 brackets: {value}")
        host = value[1:close]
        rest = value[close + 1 :]
        if rest == "":
            return host, None
        if not rest.startswith(":"):
            raise ValueError(f"unexpected characters after bracket: {value}")
        _parse_port(rest[1:])
        return host, rest[1:]

    if value.count(":") == 1:
        host, _, port = value.partition(":")
        _parse_port(port)
        return host, port

    return value, None


def _split_zone(value: str) -> tuple[str, str | None]:
    """IPv6 のゾーン ID を分離する。

    RFC 3986 に従い URI 内の `%` は `%25` と書く。**先頭 1 段のみ**デコードする。
    ゾーン名が `25` で始まるときは `%2525...` と書く（`2525` 始まりは 3 段必要）。
    """
    if "%" not in value:
        return value, None
    address, _, zone = value.partition("%")
    if zone.startswith("25") and len(zone) > 2:
        zone = zone[2:]
    if zone == "":
        raise ValueError(f"empty zone id: {value}")
    zone = zone.lower()
    if not _ZONE_CHARS.match(zone):
        raise ValueError(f"invalid zone id: {value}")
    return address, zone


def normalize_host(host: str) -> str:
    """ホスト名を正規化する。

    ポートは除去する（隔離もロックもホスト単位）。ブラケットは外し、
    IPv6 のゾーン ID は小文字で保持する。
    """
    value = host.strip()
    if not value:
        raise ValueError("empty host")
    if _CONTROL.search(value):
        raise ValueError("control character in host")

    value, _port = _split_host_port(value)
    if not value:
        raise ValueError("empty host")

    address, zone = _split_zone(value)

    try:
        parsed6 = ipaddress.IPv6Address(address)
    except ValueError:
        parsed6 = None
    if parsed6 is not None:
        compressed = parsed6.compressed
        return f"{compressed}%{zone}" if zone is not None else compressed

    if zone is not None:
        raise ValueError(f"zone id is only valid on IPv6: {host}")

    try:
        return str(ipaddress.IPv4Address(address))
    except ValueError:
        pass

    lowered = address.lower().rstrip(".")
    if not lowered:
        raise ValueError("empty host")
    if ":" in lowered:
        raise ValueError(f"invalid host: {host}")
    if "_" in lowered:
        raise ValueError(f"underscore is not allowed in host: {host}")

    labels = lowered.split(".")
    if any(not label for label in labels):
        raise ValueError(f"empty label: {host}")
    if all(label.isdigit() for label in labels):
        raise ValueError(f"numeric host is not a valid IPv4: {host}")

    try:
        ascii_host = lowered.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(f"invalid IDNA: {host}") from exc
    if not ascii_host:
        raise ValueError(f"invalid IDNA: {host}")
    if len(ascii_host) > _MAX_HOST:
        raise ValueError("host too long")

    for label in ascii_host.split("."):
        _validate_label(label, host)
    return ascii_host


def _split_netloc(netloc: str) -> tuple[str, str | None]:
    if netloc.startswith("["):
        closing = netloc.find("]")
        if closing == -1:
            raise InvalidTargetUrlError("unterminated IPv6 literal")
        host = netloc[1:closing]
        rest = netloc[closing + 1 :]
        if rest.startswith(":"):
            return host, rest[1:]
        if rest:
            raise InvalidTargetUrlError("invalid authority")
        return host, None

    if netloc.count(":") > 1:
        raise InvalidTargetUrlError("IPv6 host must be bracketed")
    host, separator, port = netloc.rpartition(":")
    if separator:
        return host, port
    return netloc, None


def normalize_target(url: str) -> NormalizedTarget:
    """URL を正規化する。"""
    raw = url.strip()
    if not raw:
        raise InvalidTargetUrlError("empty url")
    if _CONTROL.search(raw):
        raise InvalidTargetUrlError("control characters are not allowed")
    if "\\" in raw:
        raise InvalidTargetUrlError("backslash is not allowed")

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise InvalidTargetUrlError(f"unsupported scheme: {parts.scheme or '(none)'}")

    netloc = parts.netloc
    if not netloc:
        raise InvalidTargetUrlError("host is required")
    if "@" in netloc:
        raise InvalidTargetUrlError("userinfo is not allowed")
    if " " in netloc:
        raise InvalidTargetUrlError("space in host")

    raw_host, raw_port = _split_netloc(netloc)
    if not raw_host:
        raise InvalidTargetUrlError("empty host")

    try:
        host = normalize_host(raw_host)
    except ValueError as exc:
        raise InvalidTargetUrlError(str(exc)) from exc

    port: int | None = None
    if raw_port is not None:
        if not raw_port.isdigit():
            raise InvalidTargetUrlError(f"invalid port: {raw_port}")
        parsed_port = int(raw_port)
        if not 1 <= parsed_port <= 65535:
            raise InvalidTargetUrlError(f"port out of range: {parsed_port}")
        port = None if parsed_port == _DEFAULT_PORTS[scheme] else parsed_port

    try:
        path = normalize_path(parts.path)
    except ValueError as exc:
        raise InvalidTargetUrlError(str(exc)) from exc

    host_for_url = f"[{host.replace('%', '%25')}]" if ":" in host else host
    authority = f"{host_for_url}:{port}" if port is not None else host_for_url
    normalized_url = f"{scheme}://{authority}{path}"
    if parts.query:
        normalized_url = f"{normalized_url}?{parts.query}"

    return NormalizedTarget(
        normalized_url=normalized_url,
        target_host=host,
        target_port=port,
        scheme=scheme,
    )
