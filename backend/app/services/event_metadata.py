"""イベント metadata の許可キー・値域・サイズ。

任意の dict や自由文字列を監査イベントへそのまま保存しない。
列挙・固定書式・固定長に限定し、制御文字と NaN を拒否する。
"""

from __future__ import annotations

import json
import re
from typing import Any, Callable, Final

from app.models.scan_host_quarantine import QuarantineReason
from app.models.scan_job import ScanErrorCode, ScanJobActor
from app.services.errors import InvalidEventMetadataError
from app.services.scope_enforcement import Reason
from app.services.target_normalizer import normalize_host

MAX_METADATA_BYTES: Final[int] = 512
MAX_STRING_LENGTH: Final[int] = 256
MAX_HOST_LENGTH: Final[int] = 253

DENIED_KEY_PARTS: Final[tuple[str, ...]] = (
    "password",
    "passwd",
    "secret",
    "token",
    "cookie",
    "authorization",
    "apikey",
    "api_key",
    "dsn",
    "credential",
    "auth",
)

# current_stage はモデル上 Text のため、値域はサービス層で固定する。
ALLOWED_STAGES: Final[frozenset[str]] = frozenset(
    {"resolve", "connect", "fetch", "analyze", "report"}
)
ALLOWED_REASONS: Final[frozenset[str]] = frozenset(
    {"user_requested", "timeout", "shutdown"}
)
ALLOWED_PROFILES: Final[frozenset[str]] = frozenset({"light", "standard", "deep"})
ALLOWED_SCHEMES: Final[frozenset[str]] = frozenset({"http", "https"})
ERROR_CODES: Final[frozenset[str]] = frozenset(m.value for m in ScanErrorCode)
QUARANTINE_REASONS: Final[frozenset[str]] = frozenset(m.value for m in QuarantineReason)
ACTORS: Final[frozenset[str]] = frozenset(m.value for m in ScanJobActor)
GATE_REJECTION_REASONS: Final[frozenset[str]] = (
    frozenset(
        m.value
        for m in Reason
        if m not in (Reason.OK, Reason.APPROVAL_REQUIRED)
    )
    | {"cost_limit", "step_limit", "replay"}
)
APPROVAL_DECISIONS: Final[frozenset[str]] = frozenset({"approved", "denied"})
FINDING_VERDICTS: Final[frozenset[str]] = frozenset(
    {"confirmed", "potential", "inconclusive"}
)
FINDING_REASON_CODES: Final[frozenset[str]] = frozenset(
    {
        "OK",
        "EVIDENCE_MISMATCH",
        "EVIDENCE_INTEGRITY",
        "STEP_UNRESOLVED",
        "TOOL_UNKNOWN",
        "GATE_PENDING",
        "GATE_REJECTED",
        "STATUS_INCOMPLETE",
        "CAPABILITY_UNKNOWN",
        "CAPABILITY_SHORT",
        "REFERENCE_MISSING",
    }
)
ANALYSIS_STAGES: Final[frozenset[str]] = frozenset({"analysis"})
ANALYSIS_REASONS: Final[frozenset[str]] = frozenset(
    {
        "ANALYSIS_ERROR",
        "INVALID_OUTPUT",
        "TIMEOUT",
        "SCOPE_VERSION_MISMATCH",
        "SCOPE_SNAPSHOT_INVALID",
        "STALE_ATTEMPT_EXHAUSTED",
    }
)

_WORKER_ID: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CONTROL: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f]")
_SHA256_HEX: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")

Checker = Callable[[Any, str], None]


def _no_control(value: str, key: str) -> None:
    if _CONTROL.search(value):
        raise InvalidEventMetadataError(f"{key} contains control characters")


def _enum(allowed: frozenset[str]) -> Checker:
    def check(value: Any, key: str) -> None:
        if not isinstance(value, str):
            raise InvalidEventMetadataError(f"{key} must be str")
        if value not in allowed:
            raise InvalidEventMetadataError(f"{key} not in allowed values: {value}")

    return check


def _short_string(value: Any, key: str) -> None:
    if not isinstance(value, str):
        raise InvalidEventMetadataError(f"{key} must be str")
    if len(value) > MAX_STRING_LENGTH:
        raise InvalidEventMetadataError(f"{key} too long")
    _no_control(value, key)


def _host(value: Any, key: str) -> None:
    """ホストは正規化済みであることまで要求する。"""
    if not isinstance(value, str):
        raise InvalidEventMetadataError(f"{key} must be str")
    if not value or len(value) > MAX_HOST_LENGTH:
        raise InvalidEventMetadataError(f"{key} invalid length")
    try:
        normalized = normalize_host(value)
    except ValueError as exc:
        raise InvalidEventMetadataError(f"{key} is not a valid host: {value}") from exc
    if normalized != value:
        raise InvalidEventMetadataError(
            f"{key} is not normalized: {value} -> {normalized}"
        )

def _worker(value: Any, key: str) -> None:
    if not isinstance(value, str):
        raise InvalidEventMetadataError(f"{key} must be str")
    if not _WORKER_ID.match(value):
        raise InvalidEventMetadataError(f"{key} is not a worker id: {value}")


def _int_range(low: int, high: int) -> Checker:
    def check(value: Any, key: str) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise InvalidEventMetadataError(f"{key} must be int")
        if not low <= value <= high:
            raise InvalidEventMetadataError(f"{key} out of range: {value}")

    return check


def _bool(value: Any, key: str) -> None:
    if not isinstance(value, bool):
        raise InvalidEventMetadataError(f"{key} must be bool")


def _sha256_hex(value: Any, key: str) -> None:
    if not isinstance(value, str) or not _SHA256_HEX.match(value):
        raise InvalidEventMetadataError(f"{key} must be 64-char lowercase hex")


_PROGRESS = _int_range(0, 100)
_STATUS_CODE = _int_range(100, 599)
_BYTES = _int_range(0, 1_000_000_000)
_HOPS = _int_range(1, 100)

# metadata は監査用途。app_worker は scan_job_events.metadata の SELECT 権限を
# 持たないため、Worker の参照経路として使わない。再評価の失敗理由は
# analysis_reevaluations.error_reason を正とする。
ALLOWED_METADATA: Final[dict[str, dict[str, Checker]]] = {
    "job_created": {
        "target_host": _host,
        "profile": _enum(ALLOWED_PROFILES),
        "scheme": _enum(ALLOWED_SCHEMES),
    },
    "validation_started": {"target_host": _host},
    "validation_passed": {"target_host": _host, "duration_ms": _int_range(0, 86_400_000)},
    "validation_failed": {"error_code": _enum(ERROR_CODES)},
    "scan_started": {"target_host": _host},
    "progress_updated": {"progress": _PROGRESS, "stage": _enum(ALLOWED_STAGES)},
    "stage_changed": {"stage": _enum(ALLOWED_STAGES)},
    "cancellation_requested": {"reason": _enum(ALLOWED_REASONS)},
    "scan_cancelled": {"error_code": _enum(ERROR_CODES), "progress": _PROGRESS},
    "scan_completed": {
        "progress": _PROGRESS,
        "status_code": _STATUS_CODE,
        "bytes_read": _BYTES,
        "hops": _HOPS,
    },
    "scan_partial": {"progress": _PROGRESS},
    "scan_failed": {"error_code": _enum(ERROR_CODES)},
    "lease_acquired": {"worker": _worker, "fence": _int_range(0, 2_147_483_647)},
    "lease_renewed": {"worker": _worker},
    "lease_expired": {"lease_owner": _worker},
    "lease_invalidated": {"lease_owner": _worker},
    "host_quarantined": {
        "target_host": _host,
        "reason": _enum(QUARANTINE_REASONS),
    },
    "host_quarantine_released": {
        "target_host": _host,
        "release_reason": _short_string,
        "operator_id": _short_string,
        "released_at": _short_string,
    },
    "gate_rejected": {
        "tool_id": _short_string,
        "reason": _enum(GATE_REJECTION_REASONS),
    },
    "approval_requested": {
        "execution_step_id": _short_string,
        "tool_id": _short_string,
        "reason": _short_string,
    },
    "approval_decided": {
        "execution_step_id": _short_string,
        "decision": _enum(APPROVAL_DECISIONS),
        "error_code": _enum(ERROR_CODES),
    },
    "evidence_recorded": {
        "evidence_id": _short_string,
        "kind": _short_string,
        "content_sha256": _sha256_hex,
        "is_masked": _bool,
    },
    "finding_evaluated": {
        "finding_id": _short_string,
        "assessment_id": _short_string,
        "execution_step_id": _short_string,
        "tool_id": _short_string,
        "verdict": _enum(FINDING_VERDICTS),
        "reason_code": _enum(FINDING_REASON_CODES),
        "evidence_count": _int_range(1, 10_000),
        "linked_evidence_count": _int_range(0, 10_000),
        "reference_count": _int_range(0, 10_000),
        "analysis_reevaluation_id": _short_string,
    },
    "analysis_failed": {
        "stage": _enum(ANALYSIS_STAGES),
        "reason": _enum(ANALYSIS_REASONS),
        "attempts": _int_range(1, 3),
        "analysis_reevaluation_id": _short_string,
    },
}


def validate_metadata(event_type: str, metadata: dict[str, Any] | None) -> dict[str, Any]:
    """イベント種別に応じて metadata を検証し、保存用の dict を返す。"""
    if metadata is None:
        return {}

    allowed = ALLOWED_METADATA.get(event_type)
    if allowed is None:
        raise InvalidEventMetadataError(f"unknown event_type: {event_type}")
    if not isinstance(metadata, dict):
        raise InvalidEventMetadataError(type(metadata).__name__)

    for key, value in metadata.items():
        if not isinstance(key, str):
            raise InvalidEventMetadataError(f"non-string key: {key!r}")
        if any(part in key.lower() for part in DENIED_KEY_PARTS):
            raise InvalidEventMetadataError(f"denied key: {key}")
        checker = allowed.get(key)
        if checker is None:
            raise InvalidEventMetadataError(f"key not allowed for {event_type}: {key}")
        checker(value, key)

    try:
        encoded = json.dumps(metadata, ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise InvalidEventMetadataError("not JSON serializable") from exc
    if len(encoded.encode("utf-8")) > MAX_METADATA_BYTES:
        raise InvalidEventMetadataError("metadata too large")
    return dict(metadata)