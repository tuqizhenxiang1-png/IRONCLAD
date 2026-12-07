"""IP 判定規則の検証。実 DB は不要。"""

from __future__ import annotations

import pytest

from app.services.ip_policy import IpDecision, IpReason, judge_all, judge_ip

_ALL = ["0.0.0.0/0", "::/0"]


def _judge(address: str, **overrides: object) -> IpDecision:
    kwargs: dict[str, object] = {
        "excluded_cidrs": [],
        "allowed_cidrs": _ALL,
        "allow_localhost": False,
        "allow_private": False,
    }
    kwargs.update(overrides)
    return judge_ip(address, **kwargs)  # type: ignore[arg-type]


def test_rule1_excluded_wins() -> None:
    assert _judge("1.1.1.1", excluded_cidrs=["1.1.1.0/24"]).reason is IpReason.EXCLUDED_CIDR


def test_rule2_loopback_denied() -> None:
    assert _judge("127.0.0.1").reason is IpReason.LOOPBACK


def test_rule2_loopback_allowed_by_flag() -> None:
    assert _judge("127.0.0.1", allow_localhost=True).allowed


def test_rule3_metadata_beats_private() -> None:
    assert _judge("169.254.169.254", allow_private=True).reason is IpReason.METADATA_IP


def test_rule3_metadata_beats_allow_all() -> None:
    assert not _judge("169.254.169.254").allowed


def test_rule3_metadata_beats_excluded_when_not_excluded() -> None:
    assert _judge("169.254.169.254", excluded_cidrs=["10.0.0.0/8"]).reason is (
        IpReason.METADATA_IP
    )


def test_rule1_beats_rule3_when_excluded() -> None:
    assert _judge("169.254.169.254", excluded_cidrs=["169.254.169.254/32"]).reason is (
        IpReason.EXCLUDED_CIDR
    )


def test_rule3_mapped_metadata() -> None:
    assert _judge("::ffff:169.254.169.254").reason is IpReason.METADATA_IP


def test_rule4_private_denied() -> None:
    assert _judge("10.1.2.3").reason is IpReason.PRIVATE


def test_rule4_private_allowed_by_flag() -> None:
    assert _judge("10.1.2.3", allow_private=True).allowed


def test_rule4_private_flag_without_cidr_is_not_allowed() -> None:
    assert _judge("10.1.2.3", allow_private=True, allowed_cidrs=["192.168.0.0/16"]).reason is (
        IpReason.NOT_ALLOWED
    )


def test_rule5_other_link_local() -> None:
    assert _judge("169.254.1.1", allow_private=True).reason is IpReason.LINK_LOCAL


def test_rule6_reserved() -> None:
    assert _judge("2001:db8::1").reason is IpReason.RESERVED


def test_rule7_allowed() -> None:
    assert _judge("8.8.8.8").allowed


def test_rule7_requires_cidr_match() -> None:
    assert _judge("8.8.8.8", allowed_cidrs=["1.1.1.0/24"]).reason is IpReason.NOT_ALLOWED


def test_judge_all_rejects_on_any() -> None:
    assert judge_all(
        ["1.1.1.1", "10.0.0.1"],
        excluded_cidrs=[],
        allowed_cidrs=_ALL,
        allow_localhost=False,
        allow_private=False,
    ) == (False, IpReason.PRIVATE)


def test_judge_all_empty_has_no_reason() -> None:
    assert judge_all(
        [],
        excluded_cidrs=[],
        allowed_cidrs=_ALL,
        allow_localhost=False,
        allow_private=False,
    ) == (False, None)


@pytest.mark.parametrize("address", ["", "not-an-ip", "1.2.3"])
def test_invalid_address_raises(address: str) -> None:
    with pytest.raises(ValueError):
        _judge(address)
