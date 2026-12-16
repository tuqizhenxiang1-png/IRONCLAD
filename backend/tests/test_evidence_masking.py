"""証拠マスキングの単体テスト。"""

from __future__ import annotations

import copy
import json
import math
import uuid
from typing import Any

import pytest

from app.services.evidence_masking import (
    ABSOLUTE_MAX_DEPTH,
    REDACTED,
    MaskedPayload,
    mask_evidence_payload,
)

_SECRET_KEYS = [
    "Authorization",
    "Cookie",
    "Set-Cookie",
    "X-Api-Key",
    "password",
    "user_password",
    "API_KEY",
    "Private-Key",
    "session",
    "AUTH",
    "db_password",
]

_SECRET_VALUES = [
    "Bearer abc123def456",
    "Basic dXNlcjpwYXNz",
    "Basic YWJjOmRlZg==",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl",
    "-----BEGIN RSA PRIVATE KEY-----MIIEow",
    "https://user:s3cret@example.com/path",
    "AKIAIOSFODNN7EXAMPLE",
    "sk-abcdefghijklmnopqrstuvwx",
]

_PLAIN_VALUES = [
    "application/json",
    "8080",
    "12:34:56",
    "2026-12-16T09:00:00Z",
    "550e8400-e29b-41d4-a716-446655440000",
    "hello world",
    "42",
    "text/html; charset=utf-8",
    "Basic authentication",
]

_PHONE_HITS = ["03-1234-5678", "090-1234-5678", "080-1234-5678"]
_DATE_MISSES = ["03-12-2026", "2026-12-16", "1234567890"]


def _nest(levels: int, leaf: Any = "leaf") -> dict[str, Any]:
    payload: dict[str, Any] = {"v": leaf}
    for _ in range(levels):
        payload = {"child": payload}
    return payload


@pytest.mark.parametrize("key", _SECRET_KEYS)
def test_secret_key_value_is_replaced(key: str) -> None:
    masked, count = mask_evidence_payload({key: "s3cr3t"})

    assert masked == {key: REDACTED}
    assert count == 1


@pytest.mark.parametrize("value", _SECRET_VALUES)
def test_secret_value_is_replaced_entirely(value: str) -> None:
    masked, count = mask_evidence_payload({"note": value})

    assert masked == {"note": REDACTED}
    assert count == 1


@pytest.mark.parametrize("value", _PLAIN_VALUES)
def test_plain_value_is_preserved(value: str) -> None:
    masked, count = mask_evidence_payload({"note": value})

    assert masked == {"note": value}
    assert count == 0


def test_non_string_scalars_are_preserved() -> None:
    masked, count = mask_evidence_payload({"n": 42, "f": 1.5, "b": True, "z": None})

    assert masked == {"n": 42, "f": 1.5, "b": True, "z": None}
    assert count == 0


def test_nested_dict_is_masked() -> None:
    masked, count = mask_evidence_payload(
        {"request": {"headers": {"Authorization": "Bearer x"}}}
    )

    assert masked == {"request": {"headers": {"Authorization": REDACTED}}}
    assert count == 1


def test_dict_inside_list_is_masked() -> None:
    masked, count = mask_evidence_payload(
        {"headers": [{"Cookie": "a=b"}, {"Content-Type": "text/plain"}]}
    )

    assert masked == {
        "headers": [{"Cookie": REDACTED}, {"Content-Type": "text/plain"}]
    }
    assert count == 1


def test_key_normalization_is_case_and_separator_insensitive() -> None:
    masked, _ = mask_evidence_payload(
        {"AUTHORIZATION": "x", "set_cookie": "y", "X_API_KEY": "z"}
    )

    assert masked == {
        "AUTHORIZATION": REDACTED,
        "set_cookie": REDACTED,
        "X_API_KEY": REDACTED,
    }


def test_key_partial_match() -> None:
    masked, _ = mask_evidence_payload({"my_auth_header_value": "x"})

    assert masked == {"my_auth_header_value": REDACTED}


def test_email_is_replaced_in_place() -> None:
    masked, count = mask_evidence_payload({"note": "contact a.b+c@example.co.jp now"})

    assert masked == {"note": f"contact {REDACTED} now"}
    assert count == 1


@pytest.mark.parametrize("phone", _PHONE_HITS)
def test_phone_is_replaced_in_place(phone: str) -> None:
    masked, count = mask_evidence_payload({"note": f"tel {phone} end"})

    assert masked == {"note": f"tel {REDACTED} end"}
    assert count == 1


@pytest.mark.parametrize("value", _DATE_MISSES)
def test_date_and_digits_are_preserved(value: str) -> None:
    masked, count = mask_evidence_payload({"note": value})

    assert masked == {"note": value}
    assert count == 0


def test_international_phone_is_replaced() -> None:
    masked, count = mask_evidence_payload({"note": "tel +81-90-1234-5678"})

    assert masked == {"note": f"tel {REDACTED}"}
    assert count == 1


def test_multiple_pii_in_one_string_counts_each() -> None:
    masked, count = mask_evidence_payload({"note": "a@b.com and 03-1234-5678"})

    assert masked == {"note": f"{REDACTED} and {REDACTED}"}
    assert count == 2


def test_secret_and_pii_in_same_string_redacts_whole_value() -> None:
    masked, count = mask_evidence_payload({"note": "Bearer a@b.com"})

    assert masked == {"note": REDACTED}
    assert count == 1


def test_basic_lowercase_is_detected() -> None:
    masked, count = mask_evidence_payload({"note": "basic dXNlcjpwYXNz"})

    assert masked == {"note": REDACTED}
    assert count == 1


def test_basic_padding_variants_are_detected() -> None:
    for token in ("dXNlcjpwYXNz", "dXNlcjpwYXNzMTI=", "YWJjOmRlZg==", "YWJjOmRlZg"):
        masked, count = mask_evidence_payload({"note": f"Basic {token}"})
        assert masked == {"note": REDACTED}
        assert count == 1


@pytest.mark.parametrize(
    "value",
    ["Basic authentication", "Basic Authentication", "Basic is required"],
)
def test_basic_plain_sentence_is_preserved(value: str) -> None:
    masked, count = mask_evidence_payload({"note": value})

    assert masked == {"note": value}
    assert count == 0


@pytest.mark.parametrize("value", ["Basic ab", "Basic abcd", "Basic !!!"])
def test_basic_with_invalid_base64_is_preserved(value: str) -> None:
    masked, count = mask_evidence_payload({"note": value})

    assert masked == {"note": value}
    assert count == 0


def test_unicode_is_preserved() -> None:
    masked, count = mask_evidence_payload({"note": "日本語のテキスト"})

    assert masked == {"note": "日本語のテキスト"}
    assert count == 0


def test_empty_payload() -> None:
    masked, count = mask_evidence_payload({})

    assert masked == {}
    assert count == 0
    assert masked.truncated_depth is False


def test_empty_list_is_preserved() -> None:
    masked, count = mask_evidence_payload({"items": []})

    assert masked == {"items": []}
    assert count == 0


def test_already_redacted_value_is_stable() -> None:
    masked, count = mask_evidence_payload({"note": REDACTED})

    assert masked == {"note": REDACTED}
    assert count == 0


def test_input_is_not_mutated() -> None:
    payload = {
        "headers": {"Authorization": "Bearer x"},
        "body": {"email": "a@b.com"},
    }
    original = copy.deepcopy(payload)

    mask_evidence_payload(payload)

    assert payload == original


def test_result_is_dict_subclass() -> None:
    masked, _ = mask_evidence_payload({"a": 1})

    assert isinstance(masked, dict)
    assert isinstance(masked, MaskedPayload)
    assert masked.truncated_depth is False


def test_result_is_json_serializable() -> None:
    masked, _ = mask_evidence_payload({"Authorization": "Bearer x", "n": 1})

    serialized = json.dumps(masked)

    assert isinstance(serialized, str)
    assert REDACTED in serialized


def test_dict_conversion_loses_attribute() -> None:
    masked, _ = mask_evidence_payload({"a": 1})
    plain = dict(masked)

    assert plain == {"a": 1}
    assert not hasattr(plain, "truncated_depth")


def test_within_depth_limit_is_not_truncated() -> None:
    masked, count = mask_evidence_payload(_nest(3), max_depth=5)

    assert masked["child"]["child"]["child"] == {"v": "leaf"}
    assert masked.truncated_depth is False
    assert count == 0


def test_node_exactly_at_limit_is_processed() -> None:
    masked, count = mask_evidence_payload({"a": {"b": "x"}}, max_depth=2)

    assert masked == {"a": {"b": "x"}}
    assert masked.truncated_depth is False
    assert count == 0


def test_beyond_depth_limit_is_redacted_and_flagged() -> None:
    masked, count = mask_evidence_payload(_nest(3), max_depth=2)

    assert masked == {"child": {"child": {"child": REDACTED}}}
    assert masked.truncated_depth is True
    assert count == 1


def test_secret_key_at_limit_is_masked_by_key_rule() -> None:
    masked, count = mask_evidence_payload(
        {"a": {"Authorization": "Bearer x"}}, max_depth=2
    )

    assert masked == {"a": {"Authorization": REDACTED}}
    assert masked.truncated_depth is False
    assert count == 1


def test_secret_key_beyond_limit_truncates_subtree_first() -> None:
    payload = {"a": {"b": {"Authorization": "Bearer x", "password": "p"}}}

    masked, count = mask_evidence_payload(payload, max_depth=1)

    assert masked == {"a": {"b": REDACTED}}
    assert masked.truncated_depth is True
    # 部分木全体で 1 件。キー単位の 2 件にはならない。
    assert count == 1


def test_password_beyond_limit_does_not_leak() -> None:
    payload = {"a": {"b": {"password": "topsecret"}}}

    masked, _ = mask_evidence_payload(payload, max_depth=1)

    assert masked == {"a": {"b": REDACTED}}
    assert "topsecret" not in str(masked)


def test_normal_value_beyond_limit_truncates() -> None:
    masked, count = mask_evidence_payload({"a": {"b": {"c": "plain"}}}, max_depth=2)

    assert masked == {"a": {"b": {"c": REDACTED}}}
    assert masked.truncated_depth is True
    assert count == 1


def test_max_depth_zero_redacts_root_children() -> None:
    masked, count = mask_evidence_payload({"a": "x", "b": "y"}, max_depth=0)

    assert masked == {"a": REDACTED, "b": REDACTED}
    assert masked.truncated_depth is True
    assert count == 2


def test_max_depth_one_redacts_at_second_level() -> None:
    masked, count = mask_evidence_payload({"a": {"b": {"c": "x"}}}, max_depth=1)

    assert masked == {"a": {"b": REDACTED}}
    assert masked.truncated_depth is True
    assert count == 1


def test_default_max_depth_is_twenty() -> None:
    masked, count = mask_evidence_payload(_nest(19))

    assert masked.truncated_depth is False
    assert count == 0


def test_count_accumulates_over_multiple_replacements() -> None:
    payload = {
        "Authorization": "Bearer a",
        "Cookie": "b=c",
        "body": {"password": "p", "note": "mail a@b.com"},
    }

    _, count = mask_evidence_payload(payload)

    assert count == 4


def test_masking_is_idempotent() -> None:
    payload = {
        "Authorization": "Bearer abc",
        "body": {"email": "a@b.com", "deep": {"x": {"y": "z"}}},
        "list": ["sk-abcdefghijklmnop", "text/plain"],
    }

    masked1, count1 = mask_evidence_payload(payload)
    masked2, count2 = mask_evidence_payload(masked1)

    assert masked1 == masked2
    assert count1 > 0
    assert count2 == 0


def test_idempotent_when_truncated() -> None:
    masked1, _ = mask_evidence_payload(_nest(4), max_depth=1)
    masked2, _ = mask_evidence_payload(masked1, max_depth=1)

    assert masked1 == masked2
    assert masked1.truncated_depth is True
    assert masked2.truncated_depth is True


def test_truncated_flag_is_inherited_from_masked_payload() -> None:
    masked1, _ = mask_evidence_payload(_nest(4), max_depth=1)
    assert masked1.truncated_depth is True

    masked2, _ = mask_evidence_payload(masked1, max_depth=10)

    assert masked2.truncated_depth is True


def test_remask_after_dict_conversion_loses_flag() -> None:
    masked1, _ = mask_evidence_payload(_nest(4), max_depth=1)
    plain = dict(masked1)

    masked2, _ = mask_evidence_payload(plain, max_depth=10)

    assert masked2.truncated_depth is False


def test_deep_input_does_not_raise_recursion_error() -> None:
    masked, _ = mask_evidence_payload(_nest(400), max_depth=20)

    assert masked.truncated_depth is True


def test_absolute_depth_is_processable() -> None:
    masked, count = mask_evidence_payload(
        _nest(ABSOLUTE_MAX_DEPTH - 1), max_depth=ABSOLUTE_MAX_DEPTH
    )

    assert masked.truncated_depth is False
    assert count == 0


def test_deep_input_beyond_absolute_limit_raises() -> None:
    with pytest.raises(ValueError, match="too deep"):
        mask_evidence_payload(_nest(ABSOLUTE_MAX_DEPTH + 5))


def test_deep_list_beyond_absolute_limit_raises() -> None:
    value: Any = "leaf"
    for _ in range(ABSOLUTE_MAX_DEPTH + 5):
        value = [value]

    with pytest.raises(ValueError, match="too deep"):
        mask_evidence_payload({"v": value})


def test_max_depth_above_absolute_limit_raises() -> None:
    with pytest.raises(ValueError, match="max_depth"):
        mask_evidence_payload({}, max_depth=ABSOLUTE_MAX_DEPTH + 1)


@pytest.mark.parametrize("bad", [None, [], "str", 1, True])
def test_non_dict_payload_raises(bad: Any) -> None:
    with pytest.raises(TypeError):
        mask_evidence_payload(bad)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [True, 1.5, "3"])
def test_non_int_max_depth_raises(bad: Any) -> None:
    with pytest.raises(TypeError):
        mask_evidence_payload({}, max_depth=bad)  # type: ignore[arg-type]


def test_negative_max_depth_raises() -> None:
    with pytest.raises(ValueError):
        mask_evidence_payload({}, max_depth=-1)


@pytest.mark.parametrize("bad", [(1, 2), b"bytes", {1, 2}])
def test_json_incompatible_value_raises(bad: Any) -> None:
    with pytest.raises(TypeError):
        mask_evidence_payload({"v": bad})


def test_non_string_key_raises() -> None:
    with pytest.raises(TypeError):
        mask_evidence_payload({1: "a"})  # type: ignore[dict-item]


def test_nan_raises() -> None:
    with pytest.raises(ValueError):
        mask_evidence_payload({"v": math.nan})


def test_infinity_raises() -> None:
    with pytest.raises(ValueError):
        mask_evidence_payload({"v": math.inf})


def test_no_partial_result_when_invalid() -> None:
    payload = {"Authorization": "Bearer x", "v": (1, 2)}

    with pytest.raises(TypeError):
        mask_evidence_payload(payload)


def test_uuid_value_is_preserved() -> None:
    value = str(uuid.uuid4())

    masked, count = mask_evidence_payload({"id": value})

    assert masked == {"id": value}
    assert count == 0
