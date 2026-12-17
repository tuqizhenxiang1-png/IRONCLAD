"""ジョブ作成・状態遷移・進捗更新。

- 状態遷移と進捗更新は条件付き UPDATE のみ（fence・status・lease・progress を同一 WHERE）
- 更新とイベント追加は同一トランザクション
- queued -> validating は Claim 専用のため transition_job では扱わない

トランザクション境界:
  commit=None  セッションにトランザクションが無ければサービスが所有して commit する。
               既にあれば呼び出し側が所有し、サービスは commit しない。
  commit=True  サービス所有を宣言。既存トランザクションがあれば TransactionBoundaryError。
  commit=False 常に呼び出し側が所有する。
"""

from __future__ import annotations

import ipaddress
import logging
import re
import uuid
from typing import Any, Final

from sqlalchemy import BigInteger, Float, and_, case, cast, exists, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.assessment import Assessment
from app.models.scan_host_quarantine import ScanHostQuarantine
from app.models.scan_job import (
    ScanErrorCode,
    ScanEventType,
    ScanJob,
    ScanJobActor,
)
from app.services.errors import (
    FenceMismatchError,
    HostQuarantinedError,
    InvalidEventMetadataError,
    InvalidLeaseTtlError,
    InvalidProfileError,
    InvalidTargetUrlError,
    InvalidTransitionError,
    InvalidWorkerIdError,
    JobNotFoundError,
    LeaseExpiredError,
    LeaseOwnerMismatchError,
    ProgressRegressionError,
    TransactionBoundaryError,
)
from app.services import cost_control
from app.services.capability import Capability, granted_capability_for
from app.services.cost_budget import (
    SOURCE_ASSESSMENT,
    resolve_cost_budget,
)
from app.services.event_metadata import ALLOWED_STAGES, validate_metadata
from app.services.event_service import append_event
from app.services.host_lock import acquire_host_lock
from app.services.scope_snapshot import ScopeSnapshot
from app.services.target_normalizer import normalize_host, normalize_target

logger = logging.getLogger(__name__)


class AssessmentNotFoundError(Exception):
    """指定された Assessment が存在しない、または参照不可（他組織を含む）。"""


VALID_PROFILES: Final[frozenset[str]] = frozenset({"light", "standard", "deep"})
TERMINAL_STATUSES: Final[frozenset[str]] = frozenset(
    {"cancelled", "completed", "partial", "failed"}
)
ALLOWED_ACTORS: Final[frozenset[str]] = frozenset(m.value for m in ScanJobActor)
ALLOWED_EVENT_TYPES: Final[frozenset[str]] = frozenset(m.value for m in ScanEventType)
ALLOWED_ERROR_CODES: Final[frozenset[str]] = frozenset(m.value for m in ScanErrorCode)

CLAIM_TRANSITION: Final[tuple[str, str]] = ("queued", "validating")
_WORKER_ID_PATTERN: Final = re.compile(r"[A-Za-z0-9._-]{1,64}")
_LABEL_PATTERN: Final = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?")
_TRAILING_DOTS_PATTERN: Final = re.compile(r"\.+$")
_WHITESPACE_PATTERN: Final = re.compile(r"[\s]")
_HOST_MARKERS: Final = ("://", "@", "/", "?", "#")
MIN_LEASE_TTL_SECONDS: Final[int] = 1
MAX_LEASE_TTL_SECONDS: Final[int] = 3600
RENEWABLE_STATUSES: Final[frozenset[str]] = frozenset(
    {"validating", "running", "cancelling"}
)
ALLOWED_CANCEL_REASONS: Final[frozenset[str]] = frozenset(
    {"user_requested", "timeout", "shutdown"}
)
DEFAULT_LEASE_TTL_SECONDS: Final[int] = 120


TRANSITIONS: Final[dict[tuple[str, str], tuple[str, frozenset[str]]]] = {
    ("queued", "cancelled"): ("scan_cancelled", frozenset({"scan_cancelled"})),
    ("queued", "failed"): ("scan_failed", frozenset({"scan_failed"})),
    ("validating", "running"): ("validation_passed", frozenset({"validation_passed"})),
    ("validating", "failed"): ("validation_failed", frozenset({"validation_failed"})),
    ("validating", "cancelling"): (
        "stage_changed",
        frozenset({"stage_changed", "cancellation_requested"}),
    ),
    ("running", "cancelling"): (
        "stage_changed",
        frozenset({"stage_changed", "cancellation_requested"}),
    ),
    ("running", "completed"): ("scan_completed", frozenset({"scan_completed"})),
    ("running", "partial"): ("scan_partial", frozenset({"scan_partial"})),
    ("running", "failed"): ("scan_failed", frozenset({"scan_failed"})),
    ("running", "awaiting_approval"): (
        "approval_requested",
        frozenset({"approval_requested"}),
    ),
    ("awaiting_approval", "queued"): (
        "approval_decided",
        frozenset({"approval_decided"}),
    ),
    ("awaiting_approval", "failed"): (
        "approval_decided",
        frozenset({"approval_decided", "scan_failed"}),
    ),
    ("cancelling", "cancelled"): ("scan_cancelled", frozenset({"scan_cancelled"})),
    ("cancelling", "completed"): ("scan_completed", frozenset({"scan_completed"})),
    ("cancelling", "failed"): ("scan_failed", frozenset({"scan_failed"})),
}

LEASE_REQUIRED: Final[frozenset[tuple[str, str]]] = frozenset(
    key for key in TRANSITIONS if key[0] not in ("queued", "awaiting_approval")
)

_DURATION_MS = func.greatest(
    0, func.coalesce(func.extract("epoch", func.now() - ScanJob.started_at), 0) * 1000
).cast(BigInteger)

# 件数既知の行での進捗。整数除算（切り捨て）。桁あふれ回避に bigint へ寄せる。
_PROGRESS_FROM_COUNTS = (
    (ScanJob.processed_url_count * 100).cast(BigInteger)
    / func.nullif(ScanJob.planned_url_count, 0)
)

# 完了は未到達 0 件を直接確認する。planned=0 の旧行のみ progress=100 に後退する。
_COMPLETION_CONDITION = or_(
    ScanJob.planned_url_count == 0,
    and_(
        ScanJob.processed_url_count == ScanJob.planned_url_count,
        ScanJob.unreached_url_count == 0,
    ),
)

_PARTIAL_CONDITION = and_(
    ScanJob.planned_url_count > 0,
    ScanJob.processed_url_count == ScanJob.planned_url_count,
    ScanJob.unreached_url_count > 0,
)


def _resolve_commit(session: AsyncSession, commit: bool | None) -> bool:
    in_transaction = session.in_transaction()
    if commit is None:
        return not in_transaction
    if commit and in_transaction:
        raise TransactionBoundaryError(
            "commit=True requires a transaction owned by the service"
        )
    return commit


async def _diagnose(
    session: AsyncSession,
    job_id: uuid.UUID,
    expected_status: str,
    expected_fence: int,
    lease_owner: str | None,
    requires_lease: bool,
    progress: int | None,
) -> None:
    row = (
        await session.execute(
            select(
                ScanJob.status,
                ScanJob.fence,
                ScanJob.lease_owner,
                ScanJob.progress,
                func.now() < ScanJob.lease_expires_at,
            ).where(ScanJob.id == job_id)
        )
    ).first()

    if row is None:
        raise JobNotFoundError(str(job_id))
    status, fence, owner, current_progress, not_expired = row
    if status != expected_status:
        raise InvalidTransitionError(f"expected {expected_status}, current {status}")
    if fence != expected_fence:
        raise FenceMismatchError(f"expected {expected_fence}, actual {fence}")
    if requires_lease:
        if lease_owner is None or owner != lease_owner:
            raise LeaseOwnerMismatchError(f"lease owner: {owner}")
        if not not_expired:
            raise LeaseExpiredError("lease expired")
    if progress is not None and progress < current_progress:
        raise ProgressRegressionError(f"{progress} < {current_progress}")
    raise InvalidTransitionError(f"{expected_status} -> ?")


async def _diagnose_renew(
    session: AsyncSession,
    job_id: uuid.UUID,
    expected_fence: int,
    lease_owner: str,
) -> None:
    """延長が 0 件だった理由を切り分ける。"""
    row = (
        await session.execute(
            select(
                ScanJob.status,
                ScanJob.fence,
                ScanJob.lease_owner,
                func.now() < ScanJob.lease_expires_at,
            ).where(ScanJob.id == job_id)
        )
    ).first()

    if row is None:
        raise JobNotFoundError(str(job_id))
    status, fence, owner, not_expired = row
    if fence != expected_fence:
        raise FenceMismatchError(f"expected {expected_fence}, current {fence}")
    if owner != lease_owner:
        raise LeaseOwnerMismatchError(f"owner is {owner}")
    if status not in RENEWABLE_STATUSES:
        raise InvalidTransitionError(f"status {status} does not hold a lease")
    if not not_expired:
        raise LeaseExpiredError(f"lease expired: {job_id}")
    raise InvalidTransitionError(f"lease renew rejected: {job_id}")

async def _fresh(session: AsyncSession, job_id: uuid.UUID) -> ScanJob:
    """DB の最新状態を返す。

    synchronize_session=False の UPDATE では Identity Map が古いままなので、
    refresh で必ず DB から読み直す。
    """
    job = await session.get(ScanJob, job_id)
    if job is None:
        raise JobNotFoundError(str(job_id))
    await session.refresh(job)
    return job


async def create_job(
    session: AsyncSession,
    *,
    target_url: str,
    scope: ScopeSnapshot,
    profile: str,
    owner_id: uuid.UUID | None = None,
    organization_id: uuid.UUID | None = None,
    assessment_id: uuid.UUID | None = None,
    request_id: str | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """queued 状態のジョブを作成し、job_created イベントを記録する。"""
    if profile not in VALID_PROFILES:
        raise InvalidProfileError(profile)

    target = normalize_target(target_url)
    scope.ensure_allowed(target.target_host, target.effective_port, target.path)

    owns = _resolve_commit(session, commit)
    try:
        job_overrides: dict[str, object] = {}
        granted = Capability.NONE.value
        if assessment_id is not None:
            row = (
                await session.execute(
                    select(
                        Assessment.budget,
                        Assessment.mode,
                        Assessment.autonomy_level,
                    ).where(Assessment.id == assessment_id)
                )
            ).first()
            if row is None:
                raise AssessmentNotFoundError(str(assessment_id))
            stored_budget = row[0]
            granted = granted_capability_for(row[1], row[2])
            cost_budget, budget_source, was_clamped = resolve_cost_budget(
                stored_budget
            )
            if budget_source != SOURCE_ASSESSMENT:
                logger.info(
                    "assessment %s budget fell back to default", assessment_id
                )
            if was_clamped:
                logger.warning(
                    "assessment %s budget clamped to %s",
                    assessment_id,
                    cost_budget,
                )
            job_overrides = {
                "assessment_id": assessment_id,
                "cost_budget": cost_budget,
            }

        await acquire_host_lock(session, target.target_host)

        quarantined = (
            await session.execute(
                select(ScanHostQuarantine.target_host).where(
                    ScanHostQuarantine.target_host == target.target_host
                )
            )
        ).first()
        if quarantined is not None:
            raise HostQuarantinedError(target.target_host)

        job = ScanJob(
            owner_id=owner_id,
            organization_id=organization_id,
            target_url=target.normalized_url,
            target_host=target.target_host,
            target_port=target.target_port,
            scan_profile=profile,
            scanner_type="builtin",
            status="queued",
            progress=0,
            request_id=request_id,
            scope=scope.to_json_dict(),
            scope_version=1,
            fence=0,
            row_version=0,
            granted_capability=granted,
            **job_overrides,
        )
        session.add(job)
        await session.flush()

        await append_event(
            session,
            job_id=job.id,
            event_type="job_created",
            from_status=None,
            to_status="queued",
            actor="system",
            fence=0,
            request_id=request_id,
            metadata={
                "target_host": target.target_host,
                "profile": profile,
                "scheme": target.scheme,
            },
        )
        await session.flush()

        await session.refresh(job)
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return job


async def transition_job(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    expected_status: str,
    new_status: str,
    actor: str,
    expected_fence: int,
    event_type: str | None = None,
    lease_owner: str | None = None,
    progress: int | None = None,
    error_code: str | None = None,
    error_message: str | None = None,
    request_id: str | None = None,
    metadata: dict[str, Any] | None = None,
    planned_url_count: int | None = None,
    processed_url_count: int | None = None,
    unreached_url_count: int | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """状態を遷移させ、対応イベントを同一トランザクションで記録する。"""
    key = (expected_status, new_status)
    if key not in TRANSITIONS:
        if key == CLAIM_TRANSITION:
            raise InvalidTransitionError("queued -> validating is reserved for the claim routine")
        raise InvalidTransitionError(f"{expected_status} -> {new_status}")

    if actor not in ALLOWED_ACTORS:
        raise InvalidTransitionError(f"unknown actor: {actor}")
    if event_type is not None and event_type not in ALLOWED_EVENT_TYPES:
        raise InvalidEventMetadataError(f"unknown event_type: {event_type}")

    default_event, allowed_events = TRANSITIONS[key]
    resolved_event = event_type or default_event
    if resolved_event not in allowed_events:
        raise InvalidTransitionError(
            f"event {resolved_event} not allowed for {expected_status} -> {new_status}"
        )

    if progress is not None:
        if new_status in ("completed", "partial"):
            if progress != 100:
                raise InvalidTransitionError(f"{new_status} requires progress=100")
        elif not 0 <= progress <= 99:
            raise ProgressRegressionError(f"progress must be 0..99: {progress}")

    if error_code is not None and error_code not in ALLOWED_ERROR_CODES:
        raise InvalidTransitionError(f"unknown error_code: {error_code}")
    if new_status == "failed" and not error_code:
        raise InvalidTransitionError("error_code is required when failing")

    event_metadata = validate_metadata(resolved_event, metadata)
    requires_lease = key in LEASE_REQUIRED

    values: dict[str, Any] = {"status": new_status, "row_version": ScanJob.row_version + 1}
    counts_given = (
        planned_url_count is not None
        or processed_url_count is not None
        or unreached_url_count is not None
    )
    if counts_given:
        if new_status not in TERMINAL_STATUSES:
            raise InvalidTransitionError(
                "counts are only allowed on terminal transitions"
            )
        if (
            planned_url_count is None
            or processed_url_count is None
            or unreached_url_count is None
        ):
            raise InvalidTransitionError("counts must be given together")
        if any(
            isinstance(value, bool) or not isinstance(value, int)
            for value in (planned_url_count, processed_url_count, unreached_url_count)
        ):
            raise InvalidTransitionError("counts must be integers")
        if not 0 <= unreached_url_count <= processed_url_count <= planned_url_count:
            raise InvalidTransitionError(
                "counts must satisfy 0 <= unreached <= processed <= planned"
            )
        if new_status == "completed" and not (
            planned_url_count == 0
            or (
                processed_url_count == planned_url_count
                and unreached_url_count == 0
            )
        ):
            raise InvalidTransitionError(
                "completed requires planned=0 or (processed=planned and unreached=0)"
            )
        if new_status == "partial" and not (
            planned_url_count > 0
            and processed_url_count == planned_url_count
            and unreached_url_count > 0
        ):
            raise InvalidTransitionError(
                "partial requires planned>0, processed=planned, and unreached>0"
            )
        values["planned_url_count"] = planned_url_count
        values["processed_url_count"] = processed_url_count
        values["unreached_url_count"] = unreached_url_count
    if request_id is not None:
        values["request_id"] = request_id
    if error_code is not None:
        values["error_code"] = error_code
    if error_message is not None:
        values["error_message"] = error_message
    if progress is not None:
        values["progress"] = progress

    if new_status in TERMINAL_STATUSES:
        values["fence"] = ScanJob.fence + 1
        values["finished_at"] = func.now()
        values["duration_ms"] = _DURATION_MS
        values["lease_owner"] = None
        values["lease_expires_at"] = None
        if new_status == "completed":
            if counts_given:
                assert (
                    planned_url_count is not None
                    and processed_url_count is not None
                )
                values["progress"] = (
                    processed_url_count * 100 // planned_url_count
                    if planned_url_count > 0
                    else 100
                )
            else:
                values["progress"] = case(
                    (ScanJob.planned_url_count > 0, _PROGRESS_FROM_COUNTS),
                    else_=100,
                )
        elif new_status == "partial":
            if counts_given:
                assert (
                    planned_url_count is not None
                    and processed_url_count is not None
                )
                values["progress"] = (
                    processed_url_count * 100 // planned_url_count
                )
            else:
                values["progress"] = _PROGRESS_FROM_COUNTS
    elif new_status == "awaiting_approval":
        values["fence"] = ScanJob.fence + 1
        values["lease_owner"] = None
        values["lease_expires_at"] = None
    elif expected_status == "awaiting_approval" and new_status == "queued":
        values["fence"] = ScanJob.fence + 1
        values["requeued_at"] = func.now()

    conditions = [
        ScanJob.id == job_id,
        ScanJob.status == expected_status,
        ScanJob.fence == expected_fence,
    ]
    if requires_lease:
        conditions.append(ScanJob.lease_owner == lease_owner)
        conditions.append(ScanJob.lease_expires_at > func.now())
    if progress is not None:
        conditions.append(ScanJob.progress <= progress)
    if not counts_given:
        if new_status == "completed":
            conditions.append(_COMPLETION_CONDITION)
        elif new_status == "partial":
            conditions.append(_PARTIAL_CONDITION)

    owns = _resolve_commit(session, commit)
    try:
        result = await session.execute(
            update(ScanJob)
            .where(*conditions)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 0:
            await _diagnose(
                session,
                job_id,
                expected_status,
                expected_fence,
                lease_owner,
                requires_lease,
                progress,
            )

        await append_event(
            session,
            job_id=job_id,
            event_type=resolved_event,
            from_status=expected_status,
            to_status=new_status,
            actor=actor,
            fence=expected_fence,
            request_id=request_id,
            metadata=event_metadata,
        )
        await session.flush()
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return await _fresh(session, job_id)
async def update_progress(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    expected_fence: int,
    lease_owner: str,
    progress: int,
    planned_url_count: int | None = None,
    processed_url_count: int | None = None,
    unreached_url_count: int | None = None,
    stage: str | None = None,
    request_id: str | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """実行中の進捗を更新し、progress_updated イベントを同一トランザクションで記録する。

    `progress` は呼び出し側が切り捨て除算で算出して渡す。件数を渡した場合は
    導出値との一致を要求し、列も同時に更新する。100 は終端遷移でのみ設定する。
    """
    counted = planned_url_count is not None
    if counted:
        if processed_url_count is None or unreached_url_count is None:
            raise ProgressRegressionError("counts require processed and unreached")
        if not 0 <= unreached_url_count <= processed_url_count <= planned_url_count:
            raise ProgressRegressionError("counts are inconsistent")
        derived = (
            0
            if planned_url_count == 0
            else processed_url_count * 100 // planned_url_count
        )
        if progress != derived:
            raise ProgressRegressionError(f"progress {progress} != derived {derived}")

    if not 0 <= progress <= 99:
        raise ProgressRegressionError(f"progress must be 0..99: {progress}")
    if stage is not None and stage not in ALLOWED_STAGES:
        raise InvalidTransitionError(f"unknown stage: {stage}")

    metadata: dict[str, Any] = {"progress": progress}
    if stage is not None:
        metadata["stage"] = stage
    event_metadata = validate_metadata("progress_updated", metadata)

    values: dict[str, Any] = {
        "progress": progress,
        "row_version": ScanJob.row_version + 1,
    }
    if stage is not None:
        values["current_stage"] = stage
    if counted:
        values["planned_url_count"] = planned_url_count
        values["processed_url_count"] = processed_url_count
        values["unreached_url_count"] = unreached_url_count

    conditions = [
        ScanJob.id == job_id,
        ScanJob.status == "running",
        ScanJob.fence == expected_fence,
        ScanJob.lease_owner == lease_owner,
        ScanJob.lease_expires_at > func.now(),
        ScanJob.progress <= progress,
    ]

    owns = _resolve_commit(session, commit)

    try:
        # 後退判定を直列化する。ロック解放後に WHERE が最新行で再評価される。
        await session.execute(
            select(ScanJob.id).where(ScanJob.id == job_id).with_for_update()
        )

        result = await session.execute(
            update(ScanJob)
            .where(*conditions)
            .values(**values)
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 0:
            await _diagnose(
                session, job_id, "running", expected_fence, lease_owner, True, progress
            )

        await append_event(
            session,
            job_id=job_id,
            event_type="progress_updated",
            from_status=None,
            to_status=None,
            actor="worker",
            fence=expected_fence,
            request_id=request_id,
            metadata=event_metadata,
        )
        await session.flush()
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return await _fresh(session, job_id)
def _validate_worker_id(worker_id: Any) -> str:
    if not isinstance(worker_id, str) or _WORKER_ID_PATTERN.fullmatch(worker_id) is None:
        raise InvalidWorkerIdError(f"invalid worker_id: {worker_id!r}")
    return worker_id


def _validate_lease_ttl(lease_ttl_seconds: Any) -> int:
    if isinstance(lease_ttl_seconds, bool) or not isinstance(lease_ttl_seconds, int):
        raise InvalidLeaseTtlError(
            f"lease_ttl_seconds must be int: {lease_ttl_seconds!r}"
        )
    if not MIN_LEASE_TTL_SECONDS <= lease_ttl_seconds <= MAX_LEASE_TTL_SECONDS:
        raise InvalidLeaseTtlError(
            f"lease_ttl_seconds must be {MIN_LEASE_TTL_SECONDS}..{MAX_LEASE_TTL_SECONDS}"
        )
    return lease_ttl_seconds


def _validate_normalized_host(host: str) -> str:
    """normalize_host() の戻り値を検証する。前段の文字種制限は行わない。"""
    if not host:
        raise InvalidTargetUrlError("empty target_host")
    if "[" in host or "]" in host:
        raise InvalidTargetUrlError(f"bracketed host remains: {host}")

    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None

    if address is not None:
        if isinstance(address, ipaddress.IPv6Address):
            # バージョン差を吸収するため、アドレス部のみ比較用に組み立てる
            _, _, zone = host.partition("%")
            base = address.compressed.partition("%")[0]
            expected = f"{base}%{zone}" if zone else base
            if expected != host:
                raise InvalidTargetUrlError(f"IPv6 is not compressed: {host}")
        return host

    if ":" in host:
        raise InvalidTargetUrlError(f"unparsable host: {host}")
    if len(host) > 253:
        raise InvalidTargetUrlError("target_host too long")
    for label in host.split("."):
        if not label or len(label) > 63 or _LABEL_PATTERN.fullmatch(label) is None:
            raise InvalidTargetUrlError(f"invalid host label: {label!r}")
    return host


def _normalize_target_host(target_host: Any) -> str | None:
    """ホスト名・IPv4・IPv6 を受け付け、正規化したホストを返す。

    URL は受け付けない。IDNA 変換・小文字化・末尾ドット除去・IPv6 圧縮は
    normalize_host() に委ねる。
    """
    if target_host is None:
        return None
    if not isinstance(target_host, str):
        raise InvalidTargetUrlError(f"invalid target_host: {target_host!r}")

    value = target_host.strip()
    if not value:
        raise InvalidTargetUrlError("empty target_host")
    if _WHITESPACE_PATTERN.search(value):
        raise InvalidTargetUrlError(f"target_host contains whitespace: {value!r}")
    for marker in _HOST_MARKERS:
        if marker in value:
            raise InvalidTargetUrlError(f"target_host is not a bare host: {value!r}")

    trailing = _TRAILING_DOTS_PATTERN.search(value)
    if trailing is not None and len(trailing.group(0)) >= 2:
        raise InvalidTargetUrlError(f"target_host has multiple trailing dots: {value!r}")

    if value.startswith("[") and value.endswith("]"):
        try:
            ipaddress.IPv6Address(value[1:-1])
        except ValueError as exc:
            raise InvalidTargetUrlError(f"invalid bracketed IPv6: {value!r}") from exc
    elif ":" in value:
        try:
            ipaddress.ip_address(value)
        except ValueError as exc:
            raise InvalidTargetUrlError(f"target_host has a port: {value!r}") from exc

    try:
        normalized = normalize_host(value)
    except InvalidTargetUrlError:
        raise
    except ValueError as exc:
        raise InvalidTargetUrlError(f"invalid target_host: {value!r}") from exc

    return _validate_normalized_host(normalized)


async def _is_host_quarantined(session: AsyncSession, target_host: str) -> bool:
    row = (
        await session.execute(
            select(ScanHostQuarantine.target_host).where(
                ScanHostQuarantine.target_host == target_host
            )
        )
    ).first()
    return row is not None


async def claim_next_job(
    session: AsyncSession,
    *,
    worker_id: str,
    lease_ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    target_host: str | None = None,
    commit: bool | None = None,
) -> ScanJob | None:
    """queued のジョブを 1 件だけ取得し、リースを取得して validating へ進める。

    順序は Job 行ロック -> Host Advisory Lock -> Quarantine 再確認 -> Lease UPDATE。
    候補が無い、または隔離中なら None を返す。

    `target_host` はテストで自ホストに限定するための任意フィルタ。正規化済み
    ホストと一致するジョブだけを対象にする。None なら全ホスト。URL は受け付けず、
    ポート付きも受け付けない。`::1:80` は IPv6 アドレスとして解釈され、
    「`::1` のポート 80」ではない。

    走査開始時点の安全性は本関数では保証しない。Worker は最初のネットワーク
    アクセス（DNS 解決を含む）の前に、ホストアドバイザリロックを保持したまま
    隔離・status・fence・lease_owner・lease_expires_at を再確認すること。
    確認後もロックを保持したまま最初のリクエストを完了させ、その後 commit して
    解放する。走査途中の隔離検知は Heartbeat 側の責務。

    `started_at` は本関数で now() を設定する。そのため `duration_ms` は
    リース取得から終端までの時間となり、検証フェーズの所要時間を含む。
    """
    worker = _validate_worker_id(worker_id)
    ttl = _validate_lease_ttl(lease_ttl_seconds)
    host = _normalize_target_host(target_host)

    owns = _resolve_commit(session, commit)
    try:
        conditions = [
            ScanJob.status == "queued",
            ScanJob.lease_owner.is_(None),
            ~exists().where(
                ScanHostQuarantine.target_host == ScanJob.target_host
            ),
        ]
        if host is not None:
            conditions.append(ScanJob.target_host == host)

        candidate = (
            await session.execute(
                select(ScanJob)
                .where(*conditions)
                .order_by(ScanJob.created_at.asc(), ScanJob.id.asc())
                .limit(1)
                .with_for_update(skip_locked=True)
            )
        ).scalars().first()
        if candidate is None:
            if owns:
                await session.commit()
            return None

        job_id = candidate.id
        job_host = candidate.target_host

        await acquire_host_lock(session, job_host)

        if await _is_host_quarantined(session, job_host):
            if owns:
                await session.commit()
            return None

        result = await session.execute(
            update(ScanJob)
            .where(
                ScanJob.id == job_id,
                ScanJob.status == "queued",
                ScanJob.lease_owner.is_(None),
                ~exists().where(
                    ScanHostQuarantine.target_host == ScanJob.target_host
                ),
            )
            .values(
                status="validating",
                lease_owner=worker,
                lease_expires_at=func.now()
                + func.make_interval(0, 0, 0, 0, 0, 0, cast(ttl, Float)),
                fence=ScanJob.fence + 1,
                row_version=ScanJob.row_version + 1,
                started_at=func.now(),
            )
            .returning(ScanJob.fence)
            .execution_options(synchronize_session=False)
        )
        claimed = result.first()
        if claimed is None:
            # 行ロック保持中なので状態は動かない。0 件は Quarantine 追加のみ。
            existing = (
                await session.execute(select(ScanJob.id).where(ScanJob.id == job_id))
            ).first()
            if existing is None:
                raise JobNotFoundError(str(job_id))
            if owns:
                await session.commit()
            return None

        new_fence = claimed[0]
        await cost_control.reclaim(session, job_id=job_id)

        await append_event(
            session,
            job_id=job_id,
            event_type="lease_acquired",
            from_status="queued",
            to_status="validating",
            actor="worker",
            fence=new_fence,
            metadata={"worker": worker, "fence": new_fence},
        )
        await append_event(
            session,
            job_id=job_id,
            event_type="validation_started",
            from_status="validating",
            to_status="validating",
            actor="worker",
            fence=new_fence,
            metadata={"target_host": job_host},
        )
        await session.flush()

        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return await _fresh(session, job_id)


async def renew_lease(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    expected_fence: int,
    lease_owner: str,
    lease_ttl_seconds: int = DEFAULT_LEASE_TTL_SECONDS,
    commit: bool | None = None,
) -> ScanJob:
    """リースを延長し、`lease_renewed` を同一トランザクションで記録する。

    `cancelling` 中も延長できる（停止待ちの間、他 Worker に奪われないため）。
    戻り値の `status` が `cancelling` なら停止要求が出ている。
    """
    worker = _validate_worker_id(lease_owner)
    ttl = _validate_lease_ttl(lease_ttl_seconds)

    event_metadata = validate_metadata("lease_renewed", {"worker": worker})

    owns = _resolve_commit(session, commit)
    try:
        result = await session.execute(
            update(ScanJob)
            .where(
                ScanJob.id == job_id,
                ScanJob.status.in_(RENEWABLE_STATUSES),
                ScanJob.fence == expected_fence,
                ScanJob.lease_owner == worker,
                ScanJob.lease_expires_at > func.now(),
            )
            .values(
                lease_expires_at=func.now()
                + func.make_interval(0, 0, 0, 0, 0, 0, cast(ttl, Float)),
                row_version=ScanJob.row_version + 1,
            )
            .execution_options(synchronize_session=False)
        )
        if result.rowcount == 0:
            await _diagnose_renew(session, job_id, expected_fence, worker)

        await append_event(
            session,
            job_id=job_id,
            event_type="lease_renewed",
            from_status=None,
            to_status=None,
            actor="worker",
            fence=expected_fence,
            request_id=None,
            metadata=event_metadata,
        )
        await session.flush()
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return await _fresh(session, job_id)


async def request_cancel(
    session: AsyncSession,
    *,
    job_id: uuid.UUID,
    reason: str = "user_requested",
    request_id: str | None = None,
    commit: bool | None = None,
) -> ScanJob:
    """利用者からの停止要求。行ロックで現在値を読んでから遷移する。

    - `queued` は実行前なので直接 `cancelled`
    - `validating` / `running` は `cancelling`（実行主体が畳む）
    - 既に `cancelling` なら何もせず返す（冪等）
    - 終端なら `InvalidTransitionError`
    """
    if reason not in ALLOWED_CANCEL_REASONS:
        raise InvalidTransitionError(f"unknown cancel reason: {reason}")

    owns = _resolve_commit(session, commit)
    try:
        row = (
            await session.execute(
                select(ScanJob.status, ScanJob.fence, ScanJob.lease_owner)
                .where(ScanJob.id == job_id)
                .with_for_update()
            )
        ).first()
        if row is None:
            raise JobNotFoundError(str(job_id))
        status, fence, lease_owner = row

        if status == "cancelling":
            job = await _fresh(session, job_id)
            if owns:
                await session.commit()
            return job

        if status == "queued":
            new_status = "cancelled"
            event_type = "scan_cancelled"
            metadata: dict[str, Any] = {
                "error_code": "USER_CANCELLED",
                "progress": 0,
            }
            owner_arg: str | None = None
            error_code_arg: str | None = "USER_CANCELLED"
        elif status in ("validating", "running"):
            new_status = "cancelling"
            event_type = "cancellation_requested"
            metadata = {"reason": reason}
            owner_arg = lease_owner
            error_code_arg = None
        else:
            raise InvalidTransitionError(f"status {status} is terminal")

        job = await transition_job(
            session,
            job_id=job_id,
            expected_status=status,
            new_status=new_status,
            actor="user",
            expected_fence=fence,
            event_type=event_type,
            lease_owner=owner_arg,
            error_code=error_code_arg,
            request_id=request_id,
            metadata=metadata,
            commit=False,
        )
        if owns:
            await session.commit()
    except BaseException:
        if owns:
            await session.rollback()
        raise

    return job