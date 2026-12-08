"""ScopeSnapshot の検証。実 DB は不要。"""

from __future__ import annotations

import json
from typing import Any

import pytest
from pydantic import ValidationError

from app.services.errors import ScopeViolationError
from app.services.event_metadata import validate_metadata
from app.services.scope_snapshot import (
    MAX_DEPTH_LIMIT,
    MAX_REDIRECTS_LIMIT,
    MAX_REQUEST_TIMEOUT_MS,
    MAX_REQUESTS_LIMIT,
    MAX_RESPONSE_BYTES_LIMIT,
    MAX_TOTAL_TIMEOUT_MS,
    ScopeLimits,
    ScopeSnapshot,
)
from app.services.target_normalizer import normalize_target

HOST = "a.example.com"


def _kwargs(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "allowed_hosts": [HOST],
        "allowed_cidrs": ["10.0.0.0/8"],
        "allowed_ports": [443],
        "allowed_paths": ["/"],
        "excluded_hosts": [],
        "excluded_cidrs": [],
        "excluded_paths": [],
        "allow_redirects": True,
        "max_redirects": 3,
        "allowed_methods": ["GET", "HEAD"],
        "limits": ScopeLimits(
            max_requests=100,
            max_depth=3,
            request_timeout_ms=10_000,
            total_timeout_ms=600_000,
            max_response_bytes=1_000_000,
        ),
    }
    base.update(overrides)
    return base


def _scope(**overrides: Any) -> ScopeSnapshot:
    return ScopeSnapshot(**_kwargs(**overrides))


def test_valid_scope() -> None:
    scope = _scope()

    assert scope.allowed_hosts == (HOST,)
    assert scope.allowed_ports == (443,)
    assert scope.allowed_methods == ("GET", "HEAD")


def test_hosts_are_normalized() -> None:
    scope = _scope(allowed_hosts=["A.Example.COM"])

    assert scope.allowed_hosts == (HOST,)


@pytest.mark.parametrize("missing", list(_kwargs().keys()))
def test_missing_key_rejected(missing: str) -> None:
    data = _kwargs()
    del data[missing]

    with pytest.raises(ValidationError):
        ScopeSnapshot(**data)


def test_extra_key_rejected() -> None:
    with pytest.raises(ValidationError):
        ScopeSnapshot(**_kwargs(unknown="x"))


def test_limits_extra_key_rejected() -> None:
    with pytest.raises(ValidationError):
        ScopeLimits(
            max_requests=1,
            max_depth=1,
            request_timeout_ms=1,
            total_timeout_ms=1,
            max_response_bytes=1,
            unknown=1,
        )


@pytest.mark.parametrize("value", ["1", 1.5, None])
def test_max_redirects_requires_int(value: Any) -> None:
    with pytest.raises(ValidationError):
        _scope(max_redirects=value)


def test_bool_is_not_accepted_as_int() -> None:
    with pytest.raises(ValidationError):
        _scope(max_redirects=True)


def test_allow_redirects_requires_bool() -> None:
    with pytest.raises(ValidationError):
        _scope(allow_redirects=1)


@pytest.mark.parametrize("port", [0, 65_536, 1.5])
def test_invalid_port(port: Any) -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_ports=[port])


def test_empty_allowed_ports_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_ports=[])


def test_duplicate_ports_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_ports=[443, 443])


def test_duplicate_hosts_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_hosts=[HOST, HOST.upper()])


@pytest.mark.parametrize("cidr", ["10.0.0.0/33", "not-a-cidr", "10.0.0.0/8/8"])
def test_invalid_cidr(cidr: str) -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_cidrs=[cidr])


def test_host_address_cidr_is_normalized_to_32() -> None:
    # ip_network(strict=False) のためホストアドレスは /32 として受理される
    scope = _scope(allowed_cidrs=["10.0.0.1"])

    assert scope.allowed_cidrs == ("10.0.0.1/32",)

def test_duplicate_cidrs_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_cidrs=["10.0.0.0/8", "10.0.0.0/8"])


def test_excluded_cidr_equal_to_allowed_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(excluded_cidrs=["10.0.0.0/8"])


def test_excluded_cidr_containing_allowed_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_cidrs=["10.1.0.0/16"], excluded_cidrs=["10.0.0.0/8"])


def test_excluded_cidr_inside_allowed_is_allowed() -> None:
    scope = _scope(allowed_cidrs=["10.0.0.0/8"], excluded_cidrs=["10.1.0.0/16"])

    assert scope.excluded_cidrs == ("10.1.0.0/16",)


def test_host_in_both_lists_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(excluded_hosts=[HOST])


@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE", "OPTIONS"])
def test_invalid_method(method: str) -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_methods=[method])

def test_methods_are_uppercased() -> None:
    assert _scope(allowed_methods=["get"]).allowed_methods == ("GET",)


def test_empty_paths_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_paths=[])


def test_path_without_leading_slash_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_paths=["admin"])


def test_duplicate_slash_in_path_rejected() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_paths=["/a//b"])


@pytest.mark.parametrize("value", [0, -1])
def test_limits_must_be_positive(value: int) -> None:
    with pytest.raises(ValidationError):
        _scope(
            limits=ScopeLimits(
                max_requests=value,
                max_depth=1,
                request_timeout_ms=1,
                total_timeout_ms=1,
                max_response_bytes=1,
            )
        )


def test_frozen_blocks_assignment() -> None:
    scope = _scope()

    with pytest.raises(ValidationError):
        scope.allowed_ports = (80,)  # type: ignore[misc]


def test_inner_tuple_is_immutable() -> None:
    scope = _scope()

    with pytest.raises(AttributeError):
        scope.allowed_hosts.append("b.example.com")  # type: ignore[attr-defined]


def test_nested_limits_are_frozen() -> None:
    scope = _scope()

    with pytest.raises(ValidationError):
        scope.limits.max_depth = 9  # type: ignore[misc]


def test_json_roundtrip() -> None:
    scope = _scope()

    restored = ScopeSnapshot(**json.loads(scope.model_dump_json()))

    assert restored == scope


def test_limits_require_total_timeout_ms() -> None:
    with pytest.raises(ValidationError):
        ScopeLimits(
            max_requests=1,
            max_depth=1,
            request_timeout_ms=1,
            max_response_bytes=1,
        )


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "600000"])
def test_total_timeout_ms_requires_positive_int(value: Any) -> None:
    with pytest.raises(ValidationError):
        _scope(
            limits=ScopeLimits(
                max_requests=1,
                max_depth=1,
                request_timeout_ms=1,
                total_timeout_ms=value,
                max_response_bytes=1,
            )
        )


def test_to_json_dict_uses_lists() -> None:
    data = _scope().to_json_dict()

    assert isinstance(data["allowed_hosts"], list)
    assert isinstance(data["limits"], dict)


def test_ensure_allowed_accepts_host() -> None:
    _scope().ensure_allowed(HOST, 443, "/")


def test_ensure_allowed_rejects_other_host() -> None:
    with pytest.raises(ScopeViolationError):
        _scope().ensure_allowed("b.example.com", 443, "/")


def test_ensure_allowed_rejects_port() -> None:
    with pytest.raises(ScopeViolationError):
        _scope().ensure_allowed(HOST, 8443, "/")


def test_ensure_allowed_accepts_ip_in_cidr() -> None:
    _scope(allow_private=True).ensure_allowed("10.1.2.3", 443, "/")


def test_ensure_allowed_rejects_ip_outside_cidr() -> None:
    with pytest.raises(ScopeViolationError):
        _scope().ensure_allowed("192.168.0.1", 443, "/")


def test_excluded_host_rejected() -> None:
    # allowed と excluded の重複は構築時に弾かれるため、allowed には入れない
    scope = _scope(excluded_hosts=["b.example.com"])

    with pytest.raises(ScopeViolationError):
        scope.ensure_allowed("b.example.com", 443, "/")


def test_host_in_both_lists_rejected_at_construction() -> None:
    with pytest.raises(ValidationError):
        _scope(allowed_hosts=[HOST, "b.example.com"], excluded_hosts=["b.example.com"])
        
def test_path_boundary_admin() -> None:
    scope = _scope(allowed_paths=["/admin"])

    scope.ensure_allowed(HOST, 443, "/admin")
    scope.ensure_allowed(HOST, 443, "/admin/users")


def test_path_boundary_administrator() -> None:
    scope = _scope(allowed_paths=["/admin"])

    with pytest.raises(ScopeViolationError):
        scope.ensure_allowed(HOST, 443, "/administrator")


def test_root_prefix_matches_all() -> None:
    _scope(allowed_paths=["/"]).ensure_allowed(HOST, 443, "/deep/path")


def test_excluded_path_boundary() -> None:
    scope = _scope(allowed_paths=["/"], excluded_paths=["/admin"])

    scope.ensure_allowed(HOST, 443, "/administrator")
    with pytest.raises(ScopeViolationError):
        scope.ensure_allowed(HOST, 443, "/admin/x")


def test_normalized_target_path_matches_scope() -> None:
    target = normalize_target(f"https://{HOST}/%61dmin/users")
    scope = _scope(allowed_paths=["/admin"])

    scope.ensure_allowed(target.target_host, target.effective_port, target.path)
    assert target.path == "/admin/users"


def test_encoded_slash_is_not_a_separator() -> None:
    scope = _scope(allowed_paths=["/admin"])

    with pytest.raises(ScopeViolationError):
        scope.ensure_allowed(HOST, 443, "/admin%2Fusers")


# --- S3: allow_localhost / allow_private ---


def test_defaults_disallow_localhost_and_private() -> None:
    scope = _scope()

    assert scope.allow_localhost is False
    assert scope.allow_private is False
    with pytest.raises(ScopeViolationError, match="PRIVATE"):
        scope.ensure_allowed("10.1.2.3", 443, "/")

    loopback_scope = _scope(allowed_cidrs=["127.0.0.0/8"])
    with pytest.raises(ScopeViolationError, match="LOOPBACK"):
        loopback_scope.ensure_allowed("127.0.0.1", 443, "/")


def test_explicit_allow_localhost_and_private_permit_matching_cidr() -> None:
    private_scope = _scope(allowed_cidrs=["10.0.0.0/8"], allow_private=True)
    private_scope.ensure_allowed("10.1.2.3", 443, "/")

    loopback_scope = _scope(allowed_cidrs=["127.0.0.0/8"], allow_localhost=True)
    loopback_scope.ensure_allowed("127.0.0.1", 443, "/")


def test_legacy_jsonb_without_allow_flags_defaults_to_false() -> None:
    legacy = _scope().to_json_dict()
    del legacy["allow_localhost"]
    del legacy["allow_private"]

    restored = ScopeSnapshot.model_validate(legacy)

    assert restored.allow_localhost is False
    assert restored.allow_private is False
    with pytest.raises(ScopeViolationError, match="PRIVATE"):
        restored.ensure_allowed("10.1.2.3", 443, "/")


def test_allow_private_false_rejects_private() -> None:
    scope = _scope(allow_private=False)

    with pytest.raises(ScopeViolationError, match="PRIVATE"):
        scope.ensure_allowed("10.1.2.3", 443, "/")


def test_allow_private_true_still_requires_cidr() -> None:
    scope = _scope(allowed_cidrs=["192.168.0.0/16"], allow_private=True)

    with pytest.raises(ScopeViolationError, match="NOT_ALLOWED"):
        scope.ensure_allowed("10.1.2.3", 443, "/")


def test_allow_localhost_false_rejects_loopback() -> None:
    scope = _scope(allowed_cidrs=["127.0.0.0/8"], allow_localhost=False)

    with pytest.raises(ScopeViolationError, match="LOOPBACK"):
        scope.ensure_allowed("127.0.0.1", 443, "/")


def test_metadata_ip_rejected_even_when_in_allowed_cidrs() -> None:
    scope = _scope(allowed_cidrs=["169.254.0.0/16"])

    with pytest.raises(ScopeViolationError, match="METADATA_IP"):
        scope.ensure_allowed("169.254.169.254", 443, "/")


def test_mapped_metadata_rejected() -> None:
    scope = _scope(allowed_cidrs=["169.254.0.0/16"])

    with pytest.raises(ScopeViolationError, match="METADATA_IP"):
        scope.ensure_allowed("::ffff:169.254.169.254", 443, "/")


def test_excluded_cidr_message_is_unchanged() -> None:
    scope = _scope(allowed_cidrs=["10.0.0.0/8"], excluded_cidrs=["10.1.0.0/16"])

    with pytest.raises(ScopeViolationError, match="address excluded"):
        scope.ensure_allowed("10.1.2.3", 443, "/")


def test_allow_flags_are_strict_bool() -> None:
    with pytest.raises(ValidationError):
        _scope(allow_private=1)


def test_allow_flags_roundtrip_in_json() -> None:
    scope = _scope(allow_private=True, allow_localhost=True)

    restored = ScopeSnapshot(**json.loads(scope.model_dump_json()))

    assert restored == scope


def test_limits_require_total_timeout_ms() -> None:
    with pytest.raises(ValidationError):
        ScopeLimits(
            max_requests=1,
            max_depth=1,
            request_timeout_ms=1,
            max_response_bytes=1,
        )


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "600000"])
def test_total_timeout_ms_requires_positive_int(value: Any) -> None:
    with pytest.raises(ValidationError):
        _scope(
            limits=ScopeLimits(
                max_requests=1,
                max_depth=1,
                request_timeout_ms=1,
                total_timeout_ms=value,
                max_response_bytes=1,
            )
        )


def test_limits_accept_exact_upper_bounds() -> None:
    scope = _scope(
        max_redirects=MAX_REDIRECTS_LIMIT,
        limits=ScopeLimits(
            max_requests=MAX_REQUESTS_LIMIT,
            max_depth=MAX_DEPTH_LIMIT,
            request_timeout_ms=MAX_REQUEST_TIMEOUT_MS,
            total_timeout_ms=MAX_TOTAL_TIMEOUT_MS,
            max_response_bytes=MAX_RESPONSE_BYTES_LIMIT,
        ),
    )

    assert scope.max_redirects == 10
    assert scope.limits.max_requests == 100
    assert scope.limits.max_depth == 10
    assert scope.limits.request_timeout_ms == 30_000
    assert scope.limits.total_timeout_ms == 900_000
    assert scope.limits.max_response_bytes == 10_000_000


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("max_requests", MAX_REQUESTS_LIMIT + 1),
        ("max_depth", MAX_DEPTH_LIMIT + 1),
        ("request_timeout_ms", MAX_REQUEST_TIMEOUT_MS + 1),
        ("total_timeout_ms", MAX_TOTAL_TIMEOUT_MS + 1),
        ("max_response_bytes", MAX_RESPONSE_BYTES_LIMIT + 1),
    ],
)
def test_limits_reject_above_upper_bound(field: str, value: int) -> None:
    kwargs = {
        "max_requests": 10,
        "max_depth": 2,
        "request_timeout_ms": 5_000,
        "total_timeout_ms": 600_000,
        "max_response_bytes": 100_000,
        field: value,
    }
    with pytest.raises(ValidationError):
        ScopeLimits(**kwargs)


def test_max_redirects_rejects_above_upper_bound() -> None:
    with pytest.raises(ValidationError):
        _scope(max_redirects=MAX_REDIRECTS_LIMIT + 1)


def test_max_cumulative_bytes_fits_event_metadata_limit() -> None:
    cumulative = MAX_REQUESTS_LIMIT * MAX_RESPONSE_BYTES_LIMIT
    assert cumulative <= 1_000_000_000
    metadata = validate_metadata(
        "scan_completed",
        {
            "progress": 100,
            "status_code": 200,
            "hops": MAX_REQUESTS_LIMIT,
            "bytes_read": cumulative,
        },
    )
    assert metadata["hops"] == 100
    assert metadata["bytes_read"] == 1_000_000_000


@pytest.mark.parametrize(
    ("address", "expected_reason"),
    [
        ("fd00:ec2::254", "METADATA_IP"),
        ("224.0.0.1", "RESERVED"),
        ("ff02::1", "RESERVED"),
        ("198.51.100.1", "RESERVED"),
        ("203.0.113.1", "RESERVED"),
    ],
)
def test_dangerous_destinations_rejected_even_when_flags_true(
    address: str, expected_reason: str
) -> None:
    scope = _scope(
        allowed_cidrs=["0.0.0.0/0", "::/0"],
        allow_localhost=True,
        allow_private=True,
    )

    with pytest.raises(ScopeViolationError, match=expected_reason):
        scope.ensure_allowed(address, 443, "/")


def test_total_timeout_below_request_timeout_is_rejected() -> None:
    with pytest.raises(ValidationError):
        ScopeLimits(
            max_requests=10,
            max_depth=1,
            request_timeout_ms=10_000,
            total_timeout_ms=9_999,
            max_response_bytes=1_000,
        )
