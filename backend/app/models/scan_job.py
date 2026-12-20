"""スキャンジョブとそのイベント履歴。

- `status` / `error_code` / `event_type` / `actor` は Python Enum + 明示 CHECK 制約
- Enum の自動 CHECK は名前が命名規則を通らないため `create_constraint=False` とし、
  マイグレーションと同名の CHECK を明示的に定義する
- `metadata` は `DeclarativeBase.metadata` と衝突するため属性名を `event_metadata` にする
- 到達状況は 3 つの件数で保持する。`progress` はそこから導出する表示値
"""

from __future__ import annotations

import uuid
from enum import StrEnum
from typing import Any, Final

from sqlalchemy import (
    BigInteger,
    CHAR,
    CheckConstraint,
    DateTime,
    Enum,
    ForeignKey,
    Index,
    Integer,
    PrimaryKeyConstraint,
    SmallInteger,
    String,
    Text,
    Uuid,
    desc,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base


def _values(enum_cls: type[StrEnum]) -> list[str]:
    """Enum を値で永続化するための callable。"""
    return [member.value for member in enum_cls]


class ScanJobStatus(StrEnum):
    QUEUED = "queued"
    VALIDATING = "validating"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    CANCELLING = "cancelling"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    PARTIAL = "partial"
    FAILED = "failed"


class ScanProfile(StrEnum):
    LIGHT = "light"
    STANDARD = "standard"
    DEEP = "deep"


class ScannerType(StrEnum):
    BUILTIN = "builtin"


class ScanErrorCode(StrEnum):
    VALIDATION_FAILED = "VALIDATION_FAILED"
    TARGET_UNREACHABLE = "TARGET_UNREACHABLE"
    TIMEOUT = "TIMEOUT"
    SCANNER_ERROR = "SCANNER_ERROR"
    LEASE_EXPIRED = "LEASE_EXPIRED"
    CANCEL_UNCONFIRMED = "CANCEL_UNCONFIRMED"
    USER_CANCELLED = "USER_CANCELLED"
    INTERNAL = "INTERNAL"
    STALE_QUEUED = "STALE_QUEUED"
    COST_OVERAGE = "COST_OVERAGE"
    SCOPE_VIOLATION = "SCOPE_VIOLATION"
    SCHEME_DOWNGRADE = "SCHEME_DOWNGRADE"
    APPROVAL_DENIED = "APPROVAL_DENIED"


class ScanEventType(StrEnum):
    JOB_CREATED = "job_created"
    VALIDATION_STARTED = "validation_started"
    VALIDATION_PASSED = "validation_passed"
    VALIDATION_FAILED = "validation_failed"
    SCAN_STARTED = "scan_started"
    PROGRESS_UPDATED = "progress_updated"
    STAGE_CHANGED = "stage_changed"
    CANCELLATION_REQUESTED = "cancellation_requested"
    SCAN_CANCELLED = "scan_cancelled"
    SCAN_COMPLETED = "scan_completed"
    SCAN_PARTIAL = "scan_partial"
    SCAN_FAILED = "scan_failed"
    LEASE_ACQUIRED = "lease_acquired"
    LEASE_RENEWED = "lease_renewed"
    LEASE_EXPIRED = "lease_expired"
    LEASE_INVALIDATED = "lease_invalidated"
    HOST_QUARANTINED = "host_quarantined"
    HOST_QUARANTINE_RELEASED = "host_quarantine_released"
    GATE_REJECTED = "gate_rejected"
    APPROVAL_REQUESTED = "approval_requested"
    APPROVAL_DECIDED = "approval_decided"
    CIRCUIT_BREAKER_TRIPPED = "circuit_breaker_tripped"
    EVIDENCE_RECORDED = "evidence_recorded"
    FINDING_EVALUATED = "finding_evaluated"
    ANALYSIS_FAILED = "analysis_failed"


class ScanJobActor(StrEnum):
    SYSTEM = "system"
    WORKER = "worker"
    USER = "user"
    ADMIN = "admin"
    OPERATOR = "operator"


STATUS_ENUM: Final[Enum] = Enum(
    ScanJobStatus,
    native_enum=False,
    create_constraint=False,
    length=20,
    name="scan_job_status",
    values_callable=_values,
)

SCANNER_ENUM: Final[Enum] = Enum(
    ScannerType,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="scanner_type",
    values_callable=_values,
)

ERROR_CODE_ENUM: Final[Enum] = Enum(
    ScanErrorCode,
    native_enum=False,
    create_constraint=False,
    length=64,
    name="scan_error_code",
    values_callable=_values,
)

EVENT_TYPE_ENUM: Final[Enum] = Enum(
    ScanEventType,
    native_enum=False,
    create_constraint=False,
    length=32,
    name="scan_event_type",
    values_callable=_values,
)

ACTOR_ENUM: Final[Enum] = Enum(
    ScanJobActor,
    native_enum=False,
    create_constraint=False,
    length=16,
    name="scan_job_actor",
    values_callable=_values,
)


class ScanJob(Base):
    """スキャンジョブ本体。現在状態を 1 行で保持する。"""

    __tablename__ = "scan_jobs"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    owner_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)
    organization_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True)

    target_url: Mapped[str] = mapped_column(Text, nullable=False)
    target_host: Mapped[str] = mapped_column(Text, nullable=False)
    target_port: Mapped[int | None] = mapped_column(Integer, nullable=True)

    scan_profile: Mapped[str] = mapped_column(Text, nullable=False)
    scanner_type: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'builtin'")
    )

    scanner_version: Mapped[str | None] = mapped_column(Text, nullable=True)

    status: Mapped[str] = mapped_column(
        STATUS_ENUM, nullable=False, server_default=text("'queued'")
    )
    progress: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("0")
    )
    planned_url_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    processed_url_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    unreached_url_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    current_stage: Mapped[str | None] = mapped_column(Text, nullable=True)

    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    error_code: Mapped[str | None] = mapped_column(ERROR_CODE_ENUM, nullable=True)
    error_message: Mapped[str | None] = mapped_column(String(500), nullable=True)

    assessment_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "assessments.id",
            ondelete="RESTRICT",
            name="fk_scan_jobs_assessment_id_assessments",
        ),
        nullable=True,
    )
    scope: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    scope_version: Mapped[int] = mapped_column(
        SmallInteger, nullable=False, server_default=text("1")
    )

    fence: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    step_count: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )
    chain_head_hash: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    chain_length: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    cost_budget: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("100")
    )
    cost_used: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    cost_used_estimated: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    cost_reserved: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default=text("0")
    )
    cost_reserved_fence: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cost_reservation_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), nullable=True
    )
    cost_reservation_state: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'none'")
    )
    granted_capability: Mapped[str] = mapped_column(
        Text, nullable=False, server_default=text("'none'")
    )
    lease_owner: Mapped[str | None] = mapped_column(Text, nullable=True)
    lease_expires_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    row_version: Mapped[int] = mapped_column(
        Integer, nullable=False, server_default=text("0")
    )

    created_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    requeued_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    started_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[Any | None] = mapped_column(DateTime(timezone=True), nullable=True)
    cancel_requested_at: Mapped[Any | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    duration_ms: Mapped[int | None] = mapped_column(BigInteger, nullable=True)

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_scan_jobs"),
        CheckConstraint(
            "status IN ('queued','validating','running','awaiting_approval','cancelling',"
            "'cancelled','completed','partial','failed')",
            name="scan_job_status",
        ),
        CheckConstraint("progress BETWEEN 0 AND 100", name="progress_range"),
        CheckConstraint("fence >= 0", name="fence_non_negative"),
        CheckConstraint("step_count >= 0", name="step_count"),
        CheckConstraint("chain_length >= 0", name="chain_length"),
        CheckConstraint(
            "cost_budget >= 0 AND cost_used >= 0 "
            "AND cost_used_estimated >= 0 AND cost_reserved >= 0",
            name="cost_nonneg",
        ),
        CheckConstraint("cost_used_estimated <= cost_used", name="cost_estimated"),
        CheckConstraint(
            "(cost_reservation_state = 'none' AND cost_reserved = 0 "
            "AND cost_reservation_id IS NULL AND cost_reserved_fence IS NULL) "
            "OR (cost_reservation_state = 'held' AND cost_reserved > 0 "
            "AND cost_reservation_id IS NOT NULL AND cost_reserved_fence IS NOT NULL) "
            "OR (cost_reservation_state = 'settled' AND cost_reserved = 0 "
            "AND cost_reservation_id IS NOT NULL) "
            "OR (cost_reservation_state = 'reclaimed' AND cost_reserved = 0 "
            "AND cost_reservation_id IS NOT NULL)",
            name="cost_state",
        ),
        CheckConstraint(
            "processed_url_count <= planned_url_count",
            name="processed_within_planned",
        ),
        CheckConstraint(
            "unreached_url_count <= processed_url_count",
            name="unreached_within_processed",
        ),
        CheckConstraint("scanner_type IN ('builtin')", name="scanner_type"),
        CheckConstraint(
            "scan_profile IN ('light','standard','deep')", name="scan_profile"
        ),
        CheckConstraint("char_length(error_code) <= 64", name="error_code_length"),
        CheckConstraint("char_length(error_message) <= 500", name="error_message_length"),
        CheckConstraint(
            "error_code IN ('VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT',"
            "'SCANNER_ERROR','LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED',"
            "'INTERNAL','STALE_QUEUED','COST_OVERAGE','SCOPE_VIOLATION','SCHEME_DOWNGRADE',"
            "'APPROVAL_DENIED')",
            name="scan_error_code",
        ),
        CheckConstraint("target_port BETWEEN 1 AND 65535", name="target_port_range"),
        CheckConstraint("target_url ~ '^https?://'", name="target_url_scheme"),
        CheckConstraint(
            "target_host <> '' AND target_host = lower(target_host)",
            name="target_host_normalized",
        ),
        CheckConstraint("jsonb_typeof(scope) = 'object'", name="scope_is_object"),
        CheckConstraint("scope_version >= 1", name="scope_version_positive"),
        CheckConstraint(
            "(lease_owner IS NULL) = (lease_expires_at IS NULL)",
            name="lease_nullity",
        ),
        CheckConstraint(
            "duration_ms IS NULL OR duration_ms >= 0", name="duration_non_negative"
        ),
        CheckConstraint(
            "finished_at IS NULL OR started_at IS NULL OR finished_at >= started_at",
            name="finished_after_started",
        ),
        CheckConstraint(
            "granted_capability IN ('none','passive','active')",
            name="granted_capability",
        ),
        Index(
            "ix_scan_jobs_claimable",
            "created_at",
            postgresql_where=text("status = 'queued' AND lease_owner IS NULL"),
        ),
        Index(
            "ix_scan_jobs_lease_expired",
            "lease_expires_at",
            postgresql_where=text(
                "lease_expires_at IS NOT NULL "
                "AND status IN ('validating','running','cancelling')"
            ),
        ),
        Index("ix_scan_jobs_owner_created", "owner_id", desc("created_at")),
        Index("ix_scan_jobs_org_created", "organization_id", "created_at", "id"),
        Index("ix_scan_jobs_target_host", "target_host", desc("created_at")),
    )


class ScanJobEvent(Base):
    """ジョブの状態変化・重要イベント。追記のみ。"""

    __tablename__ = "scan_job_events"

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        nullable=False,
        server_default=text("gen_random_uuid()"),
    )
    job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey(
            "scan_jobs.id",
            ondelete="RESTRICT",
            name="fk_scan_job_events_job_id_scan_jobs",
        ),
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(EVENT_TYPE_ENUM, nullable=False)
    from_status: Mapped[str | None] = mapped_column(STATUS_ENUM, nullable=True)
    to_status: Mapped[str | None] = mapped_column(STATUS_ENUM, nullable=True)
    actor: Mapped[str] = mapped_column(
        ACTOR_ENUM, nullable=False, server_default=text("'system'")
    )
    fence: Mapped[int] = mapped_column(Integer, nullable=False)
    request_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    event_metadata: Mapped[dict[str, Any]] = mapped_column(
        "metadata", JSONB, nullable=False, server_default=text("'{}'::jsonb")
    )
    occurred_at: Mapped[Any] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=text("now()")
    )
    event_seq: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    prev_hash: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)
    hash: Mapped[str | None] = mapped_column(CHAR(64), nullable=True)

    __table_args__ = (
        PrimaryKeyConstraint("id", name="pk_scan_job_events"),
        CheckConstraint(
            "event_type IN ('job_created','validation_started','validation_passed',"
            "'validation_failed','scan_started','progress_updated','stage_changed',"
            "'cancellation_requested','scan_cancelled','scan_completed','scan_partial',"
            "'scan_failed','lease_acquired','lease_renewed','lease_expired',"
            "'lease_invalidated','host_quarantined','host_quarantine_released',"
            "'gate_rejected','approval_requested','approval_decided',"
            "'circuit_breaker_tripped','evidence_recorded','finding_evaluated',"
            "'analysis_failed')",
            name="scan_event_type",
        ),
        CheckConstraint(
            "actor IN ('system','worker','user','admin','operator')",
            name="scan_job_actor",
        ),
        CheckConstraint(
            "from_status IS NULL OR to_status IS NOT NULL", name="status_pair"
        ),
        CheckConstraint("fence >= 0", name="fence_non_negative"),
        CheckConstraint("char_length(request_id) <= 128", name="request_id_length"),
        CheckConstraint("jsonb_typeof(metadata) = 'object'", name="metadata_is_object"),
        CheckConstraint(
            "(event_seq IS NULL AND prev_hash IS NULL AND hash IS NULL) "
            "OR (event_seq IS NOT NULL AND prev_hash IS NOT NULL "
            "AND hash IS NOT NULL AND event_seq > 0)",
            name="chain",
        ),
        Index("ix_scan_job_events_job_time", "job_id", desc("occurred_at")),
        Index("ix_scan_job_events_occurred", "occurred_at"),
        Index("uq_scan_job_events_job_seq", "job_id", "event_seq", unique=True),
    )
