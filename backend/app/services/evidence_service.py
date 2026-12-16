"""証拠の記録。マスキング・ハッシュ・切り詰めを担う。

commit は行わない。呼び出し側のトランザクション境界に従う。
"""

from __future__ import annotations

import hashlib
import math
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.evidence import Evidence
from app.services.event_service import append_event
from app.services.evidence_masking import mask_evidence_payload
from app.services.scan_job_service import AssessmentNotFoundError

DEFAULT_MAX_BYTES = 65_536
MIN_MAX_BYTES = 32
MAX_SHRINK_ITERATIONS = 100
MAX_KIND_CHARS = 64
MAX_SOURCE_CHARS = 128
_ASSESSMENT_FK = "fk_evidences_assessment_id_assessments"

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


def _encode_string(value: str) -> str:
    """json.dumps(ensure_ascii=False) と同じ規則で文字列を符号化する。"""
    out = ['"']
    for char in value:
        escaped = _ESCAPES.get(char)
        if escaped is not None:
            out.append(escaped)
        elif char < " ":
            out.append(f"\\u{ord(char):04x}")
        else:
            out.append(char)
    out.append('"')
    return "".join(out)


def _canonical_bytes(value: Any) -> bytes:
    """正規化 JSON の UTF-8 バイト列。

    ``json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    allow_nan=False)`` と同一の出力を、明示スタックで再帰なしに生成する。
    """
    out: list[str] = []
    stack: list[tuple[str, Any]] = [("value", value)]
    while stack:
        kind, payload = stack.pop()
        if kind == "raw":
            out.append(payload)
            continue
        if payload is None:
            out.append("null")
        elif payload is True:
            out.append("true")
        elif payload is False:
            out.append("false")
        elif isinstance(payload, int):
            out.append(str(payload))
        elif isinstance(payload, float):
            if not math.isfinite(payload):
                raise ValueError("Out of range float values are not JSON compliant")
            out.append(repr(payload))
        elif isinstance(payload, str):
            out.append(_encode_string(payload))
        elif isinstance(payload, dict):
            parts: list[tuple[str, Any]] = []
            for index, key in enumerate(sorted(payload)):
                if index:
                    parts.append(("raw", ","))
                parts.append(("raw", _encode_string(key)))
                parts.append(("raw", ":"))
                parts.append(("value", payload[key]))
            out.append("{")
            stack.append(("raw", "}"))
            stack.extend(reversed(parts))
        elif isinstance(payload, list):
            out.append("[")
            stack.append(("raw", "]"))
            for index in range(len(payload) - 1, -1, -1):
                stack.append(("value", payload[index]))
                if index:
                    stack.append(("raw", ","))
        else:
            raise TypeError(f"unsupported type: {type(payload).__name__}")
    return "".join(out).encode("utf-8")


def _find_longest_string(root: Any) -> tuple[Any, Any] | None:
    """最長の文字列葉を (親, キー) で返す。反復走査。"""
    best: tuple[Any, Any] | None = None
    best_len = 0
    stack: list[tuple[Any, Any]] = []
    if isinstance(root, dict):
        stack.extend((root, key) for key in root)
    while stack:
        parent, key = stack.pop()
        value = parent[key]
        if isinstance(value, str):
            if len(value) > best_len:
                best_len = len(value)
                best = (parent, key)
        elif isinstance(value, dict):
            stack.extend((value, child) for child in value)
        elif isinstance(value, list):
            stack.extend((value, index) for index in range(len(value)))
    return best


def _truncate(
    masked: dict[str, Any], max_bytes: int
) -> tuple[dict[str, Any], bytes, int, bool]:
    """max_bytes 以下に収める。

    Returns:
        (保存内容, 正規化バイト列, 切り詰め前バイト数, 実際に変更したか)
    """
    data = _canonical_bytes(masked)
    original_bytes = len(data)
    if original_bytes <= max_bytes:
        return masked, data, original_bytes, False

    current: dict[str, Any] = masked
    for _ in range(MAX_SHRINK_ITERATIONS):
        slot = _find_longest_string(current)
        if slot is None:
            break
        parent, key = slot
        value = parent[key]
        parent[key] = value[: len(value) // 2]
        data = _canonical_bytes(current)
        if len(data) <= max_bytes:
            return current, data, original_bytes, True

    fallback = {"_truncated": True}
    return fallback, _canonical_bytes(fallback), original_bytes, True


def _is_assessment_fk_violation(exc: IntegrityError) -> bool:
    orig = exc.orig
    cause = getattr(orig, "__cause__", None)
    sqlstate = (
        getattr(orig, "sqlstate", None)
        or getattr(orig, "pgcode", None)
        or getattr(cause, "sqlstate", None)
    )
    if sqlstate != "23503":
        return False
    constraint = (
        getattr(orig, "constraint_name", None)
        or getattr(cause, "constraint_name", None)
        or getattr(getattr(orig, "diag", None), "constraint_name", None)
    )
    return constraint == _ASSESSMENT_FK


def _require_text(value: str, name: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    if len(value) > limit:
        raise ValueError(f"{name} must be <= {limit} chars")
    return value


async def record_evidence(
    session: AsyncSession,
    *,
    assessment_id: uuid.UUID,
    kind: str,
    source: str,
    payload: dict[str, Any],
    observed_at: datetime | None = None,
    execution_step_id: uuid.UUID | None = None,
    scan_job_id: uuid.UUID | None = None,
    fence: int | None = None,
    request_id: str | None = None,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Evidence:
    """証拠を 1 行記録する。commit は呼び出し側が行う。

    payload はマスキングしてから保存する。``max_bytes`` を超える場合は
    文字列葉を縮め、収まらなければ ``{"_truncated": true}`` に縮退する。
    ハッシュは最終保存内容に対して計算する。

    ``scan_job_id`` を渡した場合は同一トランザクションで
    ``evidence_recorded`` を追記する。``append_event`` は内部で Job ロックを
    取るため、呼び出し側がホストロックを保持している場合は Job → Host の
    順になるよう呼び出すこと。

    SAVEPOINT は Assessment の FK 違反を例外変換するためだけに使う。
    外側のトランザクションは開始も終了もしない。

    Raises:
        ValueError: kind / source が空・長すぎる、fence 欠落、max_bytes 不足。
        AssessmentNotFoundError: assessment_id の FK 違反。
        TypeError: payload が JSON 互換でない。
    """
    _require_text(kind, "kind", MAX_KIND_CHARS)
    _require_text(source, "source", MAX_SOURCE_CHARS)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int):
        raise TypeError("max_bytes must be an int")
    if max_bytes < MIN_MAX_BYTES:
        raise ValueError(f"max_bytes must be >= {MIN_MAX_BYTES}")
    if scan_job_id is not None and fence is None:
        raise ValueError("fence is required when scan_job_id is given")

    masked, redacted_count = mask_evidence_payload(payload)
    truncated_depth = bool(getattr(masked, "truncated_depth", False))
    stored, data, original_bytes, truncated = _truncate(masked, max_bytes)
    digest = hashlib.sha256(data).hexdigest()
    is_masked = redacted_count > 0

    evidence = Evidence(
        assessment_id=assessment_id,
        execution_step_id=execution_step_id,
        scan_job_id=scan_job_id,
        kind=kind,
        source=source,
        masked_content=dict(stored),
        content_sha256=digest,
        observed_at=(
            observed_at if observed_at is not None else datetime.now(timezone.utc)
        ),
        integrity_meta={
            "is_masked": is_masked,
            "redacted_count": redacted_count,
            "truncated": truncated,
            "original_bytes": original_bytes,
            "stored_bytes": len(data),
            "truncated_depth": truncated_depth,
        },
    )

    try:
        async with session.begin_nested():
            session.add(evidence)
            await session.flush()
    except IntegrityError as exc:
        if _is_assessment_fk_violation(exc):
            raise AssessmentNotFoundError(str(assessment_id)) from exc
        raise

    if scan_job_id is not None:
        await append_event(
            session,
            job_id=scan_job_id,
            event_type="evidence_recorded",
            actor="worker",
            fence=fence,
            request_id=request_id,
            metadata={
                "evidence_id": str(evidence.id),
                "kind": kind,
                "content_sha256": digest,
                "is_masked": is_masked,
            },
        )

    await session.flush()
    await session.refresh(evidence)
    return evidence
