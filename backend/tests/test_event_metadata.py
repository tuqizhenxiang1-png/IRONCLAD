"""イベント metadata の検証。実 DB は不要。"""

from __future__ import annotations

import json
import uuid

import pytest

from app.services.errors import InvalidEventMetadataError
from app.services.event_metadata import (
    ANALYSIS_REASONS,
    MAX_METADATA_BYTES,
    validate_metadata,
)

HOST = "a.example.com"


def test_accepts_normalized_host() -> None:
    assert validate_metadata("job_created", {"target_host": HOST}) == {"target_host": HOST}


def test_accepts_lowercase_a_label() -> None:
    host = "xn--bcher-kva.example"
    assert validate_metadata("scan_started", {"target_host": host})["target_host"] == host


def test_rejects_uppercase_host() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not normalized"):
        validate_metadata("job_created", {"target_host": "A.Example.com"})


def test_rejects_trailing_dot_host() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not normalized"):
        validate_metadata("job_created", {"target_host": "a.example.com."})


def test_rejects_invalid_host() -> None:
    with pytest.raises(InvalidEventMetadataError):
        validate_metadata("job_created", {"target_host": "exa_mple.com"})


def test_accepts_compressed_ipv6() -> None:
    assert validate_metadata("scan_started", {"target_host": "::1"})["target_host"] == "::1"


def test_rejects_uncompressed_ipv6() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not normalized"):
        validate_metadata("scan_started", {"target_host": "0:0:0:0:0:0:0:1"})


def test_rejects_denied_key() -> None:
    with pytest.raises(InvalidEventMetadataError, match="denied key"):
        validate_metadata("job_created", {"target_host": HOST, "api_token": "x"})


def test_rejects_unknown_key() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not allowed"):
        validate_metadata("job_created", {"target_host": HOST, "port": 443})


def test_rejects_bool_as_int() -> None:
    with pytest.raises(InvalidEventMetadataError, match="must be int"):
        validate_metadata("progress_updated", {"progress": True})


def test_rejects_unknown_stage() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata("progress_updated", {"progress": 10, "stage": "crawl"})


def test_rejects_unknown_reason() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata("cancellation_requested", {"reason": "because"})


def test_rejects_unknown_error_code() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata("scan_failed", {"error_code": "BOOM"})


def test_rejects_quarantine_reason_outside_enum() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata("host_quarantined", {"target_host": HOST, "reason": "OTHER"})


def test_accepts_quarantine_reason() -> None:
    data = {"target_host": HOST, "reason": "LEASE_EXPIRED"}
    assert validate_metadata("host_quarantined", data) == data


def test_rejects_control_characters() -> None:
    with pytest.raises(InvalidEventMetadataError, match="control"):
        validate_metadata("host_quarantine_released", {"release_reason": "a\nb"})


def test_rejects_too_long_string() -> None:
    with pytest.raises(InvalidEventMetadataError, match="too long"):
        validate_metadata("host_quarantine_released", {"release_reason": "a" * 300})


def test_rejects_too_large_metadata() -> None:
    payload = {
        "target_host": HOST,
        "release_reason": "a" * 250,
        "operator_id": "b" * 250,
        "released_at": "c" * 250,
    }
    with pytest.raises(InvalidEventMetadataError, match="too large"):
        validate_metadata("host_quarantine_released", payload)


def test_accepts_metadata_at_size_limit() -> None:
    payload = {"release_reason": "a" * 250, "operator_id": "b" * 200}
    validate_metadata("host_quarantine_released", payload)


def test_rejects_worker_id_with_space() -> None:
    with pytest.raises(InvalidEventMetadataError, match="worker id"):
        validate_metadata("lease_acquired", {"worker": "bad worker", "fence": 1})


def test_accepts_worker_id() -> None:
    data = {"worker": "worker-1", "fence": 1}
    assert validate_metadata("lease_acquired", data) == data


def test_none_returns_empty() -> None:
    assert validate_metadata("scan_started", None) == {}


def test_scan_completed_accepts_reach_metadata() -> None:
    data = validate_metadata(
        "scan_completed",
        {"progress": 100, "status_code": 200, "bytes_read": 1234, "hops": 2},
    )

    assert data["status_code"] == 200
    assert data["hops"] == 2


def test_scan_completed_rejects_status_code_out_of_range() -> None:
    with pytest.raises(InvalidEventMetadataError):
        validate_metadata("scan_completed", {"status_code": 99})
    with pytest.raises(InvalidEventMetadataError):
        validate_metadata("scan_completed", {"status_code": 600})


def test_scan_completed_rejects_bool_bytes_and_zero_hops() -> None:
    with pytest.raises(InvalidEventMetadataError):
        validate_metadata("scan_completed", {"bytes_read": True})
    with pytest.raises(InvalidEventMetadataError):
        validate_metadata("scan_completed", {"hops": 0})


def test_scan_completed_allows_progress_only() -> None:
    data = validate_metadata("scan_completed", {"progress": 100})

    assert "status_code" not in data
    assert "hops" not in data
    assert "bytes_read" not in data


@pytest.mark.parametrize("reason", ["cost_limit", "step_limit", "replay", "stopped"])
def test_gate_rejected_accepts_late_rejection_reasons(reason: str) -> None:
    data = validate_metadata("gate_rejected", {"tool_id": "http_fetch", "reason": reason})
    assert data["reason"] == reason


def test_gate_rejected_rejects_approval_required_reason() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata(
            "gate_rejected",
            {"tool_id": "http_fetch", "reason": "approval_required"},
        )


def test_approval_events_metadata() -> None:
    req = validate_metadata(
        "approval_requested",
        {
            "execution_step_id": "00000000-0000-0000-0000-000000000001",
            "tool_id": "http_fetch",
            "reason": "approval_required",
        },
    )
    assert req["tool_id"] == "http_fetch"

    approved = validate_metadata(
        "approval_decided",
        {
            "execution_step_id": "00000000-0000-0000-0000-000000000001",
            "decision": "approved",
        },
    )
    assert approved["decision"] == "approved"

    denied = validate_metadata(
        "approval_decided",
        {
            "execution_step_id": "00000000-0000-0000-0000-000000000001",
            "decision": "denied",
            "error_code": "APPROVAL_DENIED",
        },
    )
    assert denied["error_code"] == "APPROVAL_DENIED"

    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata(
            "approval_decided",
            {
                "execution_step_id": "00000000-0000-0000-0000-000000000001",
                "decision": "maybe",
            },
        )


def test_analysis_failed_metadata_valid() -> None:
    out = validate_metadata(
        "analysis_failed",
        {"stage": "analysis", "reason": "TIMEOUT", "attempts": 2},
    )
    assert out == {"stage": "analysis", "reason": "TIMEOUT", "attempts": 2}


def test_analysis_failed_rejects_invalid_stage() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata(
            "analysis_failed",
            {"stage": "other", "reason": "TIMEOUT", "attempts": 1},
        )


def test_analysis_failed_rejects_attempts_out_of_range() -> None:
    with pytest.raises(InvalidEventMetadataError, match="out of range"):
        validate_metadata(
            "analysis_failed",
            {"stage": "analysis", "reason": "TIMEOUT", "attempts": 4},
        )


def test_analysis_failed_rejects_attempts_zero() -> None:
    with pytest.raises(InvalidEventMetadataError, match="out of range"):
        validate_metadata(
            "analysis_failed",
            {"stage": "analysis", "reason": "TIMEOUT", "attempts": 0},
        )


@pytest.mark.parametrize("attempts", [1, 3])
def test_analysis_failed_accepts_attempt_bounds(attempts: int) -> None:
    out = validate_metadata(
        "analysis_failed",
        {"stage": "analysis", "reason": "TIMEOUT", "attempts": attempts},
    )
    assert out["attempts"] == attempts


def test_analysis_reasons_has_exact_six_values() -> None:
    assert ANALYSIS_REASONS == frozenset(
        {
            "ANALYSIS_ERROR",
            "INVALID_OUTPUT",
            "TIMEOUT",
            "SCOPE_VERSION_MISMATCH",
            "SCOPE_SNAPSHOT_INVALID",
            "STALE_ATTEMPT_EXHAUSTED",
        }
    )
    assert len(ANALYSIS_REASONS) == 6


def test_analysis_failed_accepts_reevaluation_id_and_within_byte_limit() -> None:
    reeval_id = str(uuid.uuid4())
    for reason in ANALYSIS_REASONS:
        payload = {
            "stage": "analysis",
            "reason": reason,
            "attempts": 3,
            "analysis_reevaluation_id": reeval_id,
        }
        out = validate_metadata("analysis_failed", payload)
        assert out == payload
        encoded_bytes = len(json.dumps(out, ensure_ascii=False).encode("utf-8"))
        assert encoded_bytes <= MAX_METADATA_BYTES


def test_analysis_failed_rejects_unknown_reason() -> None:
    with pytest.raises(InvalidEventMetadataError, match="not in allowed"):
        validate_metadata(
            "analysis_failed",
            {"stage": "analysis", "reason": "FOO", "attempts": 1},
        )