"""ActionTicket の発行・検証・消費。

HMAC-SHA256 で署名し、単回使用は ticket_consumptions の主キーで担保する。
鍵は環境変数 NYU_TICKET_HMAC_KEY（base64、復号後 32 バイト以上）。
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import unicodedata
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any, Final

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ticket_consumption import TicketConsumption

ENV_KEY: Final[str] = "NYU_TICKET_HMAC_KEY"
TICKET_VERSION: Final[int] = 1
TTL_SECONDS: Final[int] = 60
CLOCK_SKEW_SECONDS: Final[int] = 5
MIN_KEY_BYTES: Final[int] = 32
_SEP: Final[str] = "."


class TicketError(Exception):
    """Ticket 関連の基底。"""


class TicketFormatError(TicketError):
    pass


class TicketSignatureError(TicketError):
    pass


class TicketExpiredError(TicketError):
    pass


class TicketNotYetValidError(TicketError):
    pass


class TicketMismatchError(TicketError):
    pass


class TicketReplayedError(TicketError):
    pass


@dataclass(frozen=True, slots=True)
class TicketClaims:
    ticket_id: uuid.UUID
    job_id: uuid.UUID
    fence: int
    tool_id: str
    method: str
    host: str
    port: int
    path: str
    scope_sha256: str
    issued_at: datetime
    expires_at: datetime


@lru_cache(maxsize=1)
def load_key() -> bytes:
    raw = os.environ.get(ENV_KEY, "")
    if not raw:
        raise RuntimeError(f"{ENV_KEY} is not set")
    try:
        key = base64.b64decode(raw, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError(f"{ENV_KEY} is not valid base64") from exc
    if len(key) < MIN_KEY_BYTES:
        raise RuntimeError(f"{ENV_KEY} must decode to at least {MIN_KEY_BYTES} bytes")
    return key


def _nfc(value: str) -> str:
    return unicodedata.normalize("NFC", value)


def _nfc_tree(value: Any) -> Any:
    if isinstance(value, str):
        return _nfc(value)
    if isinstance(value, dict):
        return {_nfc(str(k)): _nfc_tree(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_nfc_tree(v) for v in value]
    return value


def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        _nfc_tree(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def canonical_scope_bytes(scope: Any) -> bytes:
    """発行・検証で共有する Scope の正規化。"""
    raw = scope.to_json_dict() if hasattr(scope, "to_json_dict") else dict(scope)
    return _canonical_bytes(raw)


def scope_sha256(scope: Any) -> str:
    return hashlib.sha256(canonical_scope_bytes(scope)).hexdigest()


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64d(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.b64decode(value + padding, altchars=b"-_", validate=True)


def _payload(claims: TicketClaims) -> list[Any]:
    return [
        TICKET_VERSION,
        str(claims.ticket_id),
        str(claims.job_id),
        claims.fence,
        claims.tool_id,
        claims.method,
        claims.host,
        claims.port,
        claims.path,
        claims.scope_sha256,
        int(claims.issued_at.timestamp()),
        int(claims.expires_at.timestamp()),
    ]


def issue(
    *,
    job_id: uuid.UUID,
    fence: int,
    tool_id: str,
    method: str,
    host: str,
    port: int,
    path: str,
    scope: Any,
    ttl_seconds: int = TTL_SECONDS,
) -> tuple[str, TicketClaims]:
    now = datetime.now(UTC)
    claims = TicketClaims(
        ticket_id=uuid.uuid4(),
        job_id=job_id,
        fence=fence,
        tool_id=_nfc(tool_id),
        method=_nfc(method),
        host=_nfc(host),
        port=port,
        path=_nfc(path),
        scope_sha256=scope_sha256(scope),
        issued_at=now,
        expires_at=now + timedelta(seconds=ttl_seconds),
    )
    body = _canonical_bytes(_payload(claims))
    signature = hmac.new(load_key(), body, hashlib.sha256).digest()
    return f"{_b64e(body)}{_SEP}{_b64e(signature)}", claims


def verify(
    token: str,
    *,
    job_id: uuid.UUID,
    fence: int,
    tool_id: str,
    method: str,
    host: str,
    port: int,
    path: str,
    scope: Any,
) -> TicketClaims:
    if token.count(_SEP) != 1:
        raise TicketFormatError("malformed token")
    body_part, sig_part = token.split(_SEP)
    try:
        body = _b64d(body_part)
        signature = _b64d(sig_part)
    except (binascii.Error, ValueError) as exc:
        raise TicketFormatError("undecodable token") from exc

    expected = hmac.new(load_key(), body, hashlib.sha256).digest()
    if not hmac.compare_digest(signature, expected):
        raise TicketSignatureError("signature mismatch")

    try:
        raw = json.loads(body)
        claims = TicketClaims(
            ticket_id=uuid.UUID(raw[1]),
            job_id=uuid.UUID(raw[2]),
            fence=int(raw[3]),
            tool_id=raw[4],
            method=raw[5],
            host=raw[6],
            port=int(raw[7]),
            path=raw[8],
            scope_sha256=raw[9],
            issued_at=datetime.fromtimestamp(int(raw[10]), UTC),
            expires_at=datetime.fromtimestamp(int(raw[11]), UTC),
        )
    except (ValueError, TypeError, IndexError) as exc:
        raise TicketFormatError("invalid payload") from exc

    if raw[0] != TICKET_VERSION:
        raise TicketFormatError("unsupported version")

    now = datetime.now(UTC)
    if now > claims.expires_at:
        raise TicketExpiredError(str(claims.ticket_id))
    if claims.issued_at > now + timedelta(seconds=CLOCK_SKEW_SECONDS):
        raise TicketNotYetValidError(str(claims.ticket_id))

    if claims.job_id != job_id or claims.fence != fence:
        raise TicketMismatchError("job or fence mismatch")
    if (claims.tool_id, claims.method, claims.host, claims.port, claims.path) != (
        _nfc(tool_id),
        _nfc(method),
        _nfc(host),
        port,
        _nfc(path),
    ):
        raise TicketMismatchError("target mismatch")
    if not hmac.compare_digest(claims.scope_sha256, scope_sha256(scope)):
        raise TicketMismatchError("scope mismatch")

    return claims


async def consume(session: AsyncSession, claims: TicketClaims) -> None:
    try:
        async with session.begin_nested():
            session.add(
                TicketConsumption(
                    ticket_id=claims.ticket_id,
                    job_id=claims.job_id,
                )
            )
    except IntegrityError as exc:
        raise TicketReplayedError(str(claims.ticket_id)) from exc
