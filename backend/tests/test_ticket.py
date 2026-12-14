from __future__ import annotations

import base64
import uuid
from dataclasses import dataclass, field

import pytest

from app.services import ticket
from app.services.ticket import (
    TicketExpiredError,
    TicketFormatError,
    TicketMismatchError,
    TicketNotYetValidError,
    TicketSignatureError,
    canonical_scope_bytes,
    issue,
    scope_sha256,
    verify,
)

KEY = base64.b64encode(bytes(range(32))).decode()
OTHER_KEY = base64.b64encode(bytes(range(1, 33))).decode()


@dataclass
class StubScope:
    allowed_hosts: tuple[str, ...] = ("example.com",)
    allowed_operations: tuple[str, ...] = ("http_fetch",)
    nested: dict = field(default_factory=lambda: {"b": 1, "a": [2, 3]})

    def to_json_dict(self):
        return {
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_operations": list(self.allowed_operations),
            "nested": self.nested,
        }


@pytest.fixture(autouse=True)
def _key(monkeypatch):
    monkeypatch.setenv(ticket.ENV_KEY, KEY)
    ticket.load_key.cache_clear()
    yield
    ticket.load_key.cache_clear()


def make(**over):
    args = dict(
        job_id=uuid.uuid4(),
        fence=1,
        tool_id="http_fetch",
        method="GET",
        host="example.com",
        port=443,
        path="/",
        scope=StubScope(),
    )
    args.update(over)
    return args


def test_issue_and_verify():
    a = make()
    token, claims = issue(**a)
    got = verify(token, **a)
    assert got.ticket_id == claims.ticket_id


def test_signature_tamper():
    a = make()
    token, _ = issue(**a)
    body, sig = token.split(".")
    raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
    raw[0] ^= 0x01
    flipped = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
    with pytest.raises(TicketSignatureError):
        verify(f"{body}.{flipped}", **a)


def test_signature_tamper_when_sig_ends_with_A():
    # 32B HMAC-SHA256 の 43 文字目末尾が 'A' の署名でも、データバイト反転で確実に失敗する。
    for fence in range(1, 500):
        a = make(fence=fence)
        token, _ = issue(**a)
        body, sig = token.split(".")
        if sig.endswith("A"):
            raw = bytearray(base64.urlsafe_b64decode(sig + "=" * (-len(sig) % 4)))
            raw[0] ^= 0x01
            flipped = base64.urlsafe_b64encode(bytes(raw)).rstrip(b"=").decode()
            with pytest.raises(TicketSignatureError):
                verify(f"{body}.{flipped}", **a)
            return
    pytest.fail("did not find a signature ending with 'A' within 500 attempts")


def test_malformed():
    with pytest.raises(TicketFormatError):
        verify("nodot", **make())
    with pytest.raises(TicketFormatError):
        verify("a.b.c", **make())
    with pytest.raises(TicketFormatError):
        verify("!!!.???", **make())


def test_expired(monkeypatch):
    a = make()
    token, _ = issue(**a, ttl_seconds=-1)
    with pytest.raises(TicketExpiredError):
        verify(token, **a)


def test_not_yet_valid(monkeypatch):
    import app.services.ticket as t

    real = t.datetime

    class Shifted(real):
        @classmethod
        def now(cls, tz=None):
            return real.now(tz) + t.timedelta(seconds=30)

    monkeypatch.setattr(t, "datetime", Shifted)
    a = make()
    token, _ = issue(**a)
    monkeypatch.setattr(t, "datetime", real)
    with pytest.raises(TicketNotYetValidError):
        verify(token, **a)


@pytest.mark.parametrize(
    "field_name,value",
    [
        ("job_id", uuid.uuid4()),
        ("fence", 9),
        ("tool_id", "other"),
        ("method", "HEAD"),
        ("host", "other.test"),
        ("port", 80),
        ("path", "/x"),
    ],
)
def test_mismatch(field_name, value):
    a = make()
    token, _ = issue(**a)
    other = dict(a)
    other[field_name] = value
    with pytest.raises(TicketMismatchError):
        verify(token, **other)


def test_scope_mismatch():
    a = make()
    token, _ = issue(**a)
    a["scope"] = StubScope(allowed_hosts=("other.test",))
    with pytest.raises(TicketMismatchError):
        verify(token, **a)


def test_other_key_rejected(monkeypatch):
    a = make()
    token, _ = issue(**a)
    monkeypatch.setenv(ticket.ENV_KEY, OTHER_KEY)
    ticket.load_key.cache_clear()
    with pytest.raises(TicketSignatureError):
        verify(token, **a)


@pytest.mark.parametrize("value", ["", "short", base64.b64encode(b"x" * 31).decode()])
def test_bad_key(monkeypatch, value):
    monkeypatch.setenv(ticket.ENV_KEY, value)
    ticket.load_key.cache_clear()
    with pytest.raises(RuntimeError):
        ticket.load_key()


def test_key_absent(monkeypatch):
    monkeypatch.delenv(ticket.ENV_KEY, raising=False)
    ticket.load_key.cache_clear()
    with pytest.raises(RuntimeError):
        ticket.load_key()


def test_startup_rejected_without_key(monkeypatch):
    from fastapi.testclient import TestClient

    from app.main import create_app

    monkeypatch.delenv("NYU_TICKET_HMAC_KEY", raising=False)
    ticket.load_key.cache_clear()
    with pytest.raises(RuntimeError):
        with TestClient(create_app()):
            pass


def test_scope_hash_key_order_independent():
    a = StubScope(nested={"b": 1, "a": [2, 3]})
    b = StubScope(nested={"a": [2, 3], "b": 1})
    assert scope_sha256(a) == scope_sha256(b)


def test_scope_hash_nfc_insensitive():
    composed = StubScope(allowed_hosts=("\u00e9xample.com",))
    decomposed = StubScope(allowed_hosts=("e\u0301xample.com",))
    assert scope_sha256(composed) == scope_sha256(decomposed)


def test_scope_hash_null_vs_empty():
    assert scope_sha256(StubScope(nested={"k": None})) != scope_sha256(
        StubScope(nested={"k": ""})
    )


def test_scope_hash_stable():
    s = StubScope()
    assert canonical_scope_bytes(s) == canonical_scope_bytes(s)


def test_separator_in_value():
    a = make(host="a,b.c")
    token, _ = issue(**a)
    assert verify(token, **a).host == "a,b.c"
