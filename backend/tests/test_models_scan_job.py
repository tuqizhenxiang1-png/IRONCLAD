"""モデル定義のメタデータ検証。実 DB には接続しない。

PostgreSQL 固有の実挙動は test_models_scan_job_pg.py 側で扱う。
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import CheckConstraint, Index

from app.models import Base, ScanHostQuarantine, ScanJob, ScanJobEvent

BACKEND_DIR = Path(__file__).resolve().parents[1]
VERSIONS_DIR = BACKEND_DIR / "alembic" / "versions"
REVISION = "8b7d41c2e9a3"
PARENT_REVISION = "4f3c1a9b7d2e"


def _table(model: type) -> object:
    return model.__table__


def _checks(table: object) -> dict[str, str]:
    return {
        constraint.name: str(constraint.sqltext)
        for constraint in table.constraints
        if isinstance(constraint, CheckConstraint)
    }


def _indexes(table: object) -> dict[str, Index]:
    return {index.name: index for index in table.indexes}


def _normalize(sql: str) -> str:
    return re.sub(r"\s+", " ", sql).strip()


# --- 登録 ---


def test_three_tables_are_registered() -> None:
    names = set(Base.metadata.tables)

    assert {"scan_jobs", "scan_job_events", "scan_host_quarantines"} <= names


def test_table_names() -> None:
    assert ScanJob.__tablename__ == "scan_jobs"
    assert ScanJobEvent.__tablename__ == "scan_job_events"
    assert ScanHostQuarantine.__tablename__ == "scan_host_quarantines"


def test_scan_jobs_columns() -> None:
    expected = {
        "id", "owner_id", "organization_id", "target_url", "target_host", "target_port",
        "scan_profile", "scanner_type", "scanner_version", "status", "progress",
        "planned_url_count", "processed_url_count", "unreached_url_count",
        "current_stage", "request_id", "error_code", "error_message", "scope",
        "scope_version", "fence", "lease_owner", "lease_expires_at", "row_version",
        "created_at", "requeued_at", "started_at", "finished_at", "cancel_requested_at", "duration_ms",
        "assessment_id", "step_count", "chain_head_hash", "chain_length",
        "cost_budget", "cost_used", "cost_used_estimated", "cost_reserved",
        "cost_reserved_fence", "cost_reservation_id", "cost_reservation_state",
        "granted_capability",
    }
    assert set(_table(ScanJob).c.keys()) == expected


def test_event_metadata_maps_to_metadata_column() -> None:
    assert "metadata" in _table(ScanJobEvent).c
    assert "event_metadata" not in _table(ScanJobEvent).c
    assert ScanJobEvent.event_metadata.property.columns[0].name == "metadata"


def test_scan_job_event_columns() -> None:
    expected = {
        "id", "job_id", "event_type", "from_status", "to_status", "actor",
        "fence", "request_id", "metadata", "occurred_at",
        "event_seq", "prev_hash", "hash",
    }
    assert set(_table(ScanJobEvent).c.keys()) == expected


def test_scan_host_quarantine_columns() -> None:
    expected = {"target_host", "job_id", "reason", "quarantined_at", "expires_at"}
    assert set(_table(ScanHostQuarantine).c.keys()) == expected


def test_target_host_is_primary_key() -> None:
    assert [column.name for column in _table(ScanHostQuarantine).primary_key] == ["target_host"]


# --- 外部キー ---


@pytest.mark.parametrize(
    ("table", "column"),
    [
        (_table(ScanJobEvent), "job_id"),
        (_table(ScanHostQuarantine), "job_id"),
    ],
)
def test_foreign_keys_use_restrict(table: object, column: str) -> None:
    foreign_keys = list(table.c[column].foreign_keys)

    assert len(foreign_keys) == 1
    assert foreign_keys[0].ondelete == "RESTRICT"
    assert foreign_keys[0].target_fullname == "scan_jobs.id"


def test_assessment_id_is_restrict_foreign_key() -> None:
    column = _table(ScanJob).c["assessment_id"]
    foreign_keys = list(column.foreign_keys)

    assert column.nullable is True
    assert len(foreign_keys) == 1
    assert foreign_keys[0].ondelete == "RESTRICT"
    assert foreign_keys[0].target_fullname == "assessments.id"


# --- CHECK ---


def test_scan_jobs_checks() -> None:
    checks = _checks(_table(ScanJob))
    expected = {
        "ck_scan_jobs_scan_job_status",
        "ck_scan_jobs_progress_range",
        "ck_scan_jobs_fence_non_negative",
        "ck_scan_jobs_step_count",
        "ck_scan_jobs_chain_length",
        "ck_scan_jobs_cost_nonneg",
        "ck_scan_jobs_cost_estimated",
        "ck_scan_jobs_cost_state",
        "ck_scan_jobs_scanner_type",
        "ck_scan_jobs_scan_profile",
        "ck_scan_jobs_error_code_length",
        "ck_scan_jobs_error_message_length",
        "ck_scan_jobs_scan_error_code",
        "ck_scan_jobs_target_port_range",
        "ck_scan_jobs_target_url_scheme",
        "ck_scan_jobs_target_host_normalized",
        "ck_scan_jobs_scope_is_object",
        "ck_scan_jobs_scope_version_positive",
        "ck_scan_jobs_lease_nullity",
        "ck_scan_jobs_duration_non_negative",
        "ck_scan_jobs_finished_after_started",
        "ck_scan_jobs_granted_capability",
    }
    assert expected <= set(checks)


def test_scan_jobs_status_values() -> None:
    sql = _normalize(_checks(_table(ScanJob))["ck_scan_jobs_scan_job_status"])

    for value in (
        "queued", "validating", "running", "awaiting_approval", "cancelling",
        "cancelled", "completed", "failed",
    ):
        assert f"'{value}'" in sql


def test_scan_jobs_error_code_values() -> None:
    sql = _normalize(_checks(_table(ScanJob))["ck_scan_jobs_scan_error_code"])

    for value in (
        "VALIDATION_FAILED", "TARGET_UNREACHABLE", "TIMEOUT", "SCANNER_ERROR",
        "LEASE_EXPIRED", "CANCEL_UNCONFIRMED", "INTERNAL", "STALE_QUEUED",
        "COST_OVERAGE", "SCOPE_VIOLATION", "SCHEME_DOWNGRADE", "APPROVAL_DENIED",
    ):
        assert f"'{value}'" in sql


def test_lease_nullity_check() -> None:
    sql = _normalize(_checks(_table(ScanJob))["ck_scan_jobs_lease_nullity"])

    assert "(lease_owner IS NULL) = (lease_expires_at IS NULL)" == sql


def test_event_checks() -> None:
    checks = _checks(_table(ScanJobEvent))
    expected = {
        "ck_scan_job_events_scan_event_type",
        "ck_scan_job_events_scan_job_actor",
        "ck_scan_job_events_status_pair",
        "ck_scan_job_events_fence_non_negative",
        "ck_scan_job_events_request_id_length",
        "ck_scan_job_events_metadata_is_object",
    }
    assert expected <= set(checks)


def test_event_type_values() -> None:
    sql = _normalize(_checks(_table(ScanJobEvent))["ck_scan_job_events_scan_event_type"])

    for value in (
        "job_created", "cancellation_requested", "scan_completed",
        "lease_acquired", "lease_invalidated", "host_quarantine_released",
        "gate_rejected", "approval_requested", "approval_decided",
        "circuit_breaker_tripped",
    ):
        assert f"'{value}'" in sql


def test_actor_values_include_operator() -> None:
    sql = _normalize(_checks(_table(ScanJobEvent))["ck_scan_job_events_scan_job_actor"])

    assert "'operator'" in sql
    assert "'admin'" in sql


def test_quarantine_checks() -> None:
    checks = _checks(_table(ScanHostQuarantine))
    expected = {
        "ck_scan_host_quarantines_scan_quarantine_reason",
        "ck_scan_host_quarantines_expires_after",
        "ck_scan_host_quarantines_target_host_normalized",
    }
    assert expected <= set(checks)


# --- インデックス ---


def test_partial_indexes_have_where_clauses() -> None:
    claimable = _indexes(_table(ScanJob))["ix_scan_jobs_claimable"]
    expired = _indexes(_table(ScanJob))["ix_scan_jobs_lease_expired"]
    expires = _indexes(_table(ScanHostQuarantine))["ix_scan_host_quarantines_expires"]

    assert _normalize(str(claimable.dialect_options["postgresql"]["where"])) == (
        "status = 'queued' AND lease_owner IS NULL"
    )
    assert "lease_expires_at IS NOT NULL" in _normalize(
        str(expired.dialect_options["postgresql"]["where"])
    )
    assert _normalize(str(expires.dialect_options["postgresql"]["where"])) == (
        "expires_at IS NOT NULL"
    )


def test_index_names() -> None:
    assert "ix_scan_jobs_owner_created" in _indexes(_table(ScanJob))
    assert "ix_scan_jobs_org_created" in _indexes(_table(ScanJob))
    assert "ix_scan_jobs_target_host" in _indexes(_table(ScanJob))
    assert "ix_scan_job_events_job_time" in _indexes(_table(ScanJobEvent))
    assert "ix_scan_job_events_occurred" in _indexes(_table(ScanJobEvent))


# --- server_default ---


def test_server_defaults() -> None:
    table = _table(ScanJob)

    assert str(table.c.id.server_default.arg) == "gen_random_uuid()"
    assert str(table.c.status.server_default.arg) == "'queued'"
    assert str(table.c.progress.server_default.arg) == "0"
    assert str(table.c.scanner_type.server_default.arg) == "'builtin'"
    assert str(table.c.scope_version.server_default.arg) == "1"
    assert str(table.c.fence.server_default.arg) == "0"
    assert str(table.c.row_version.server_default.arg) == "0"
    assert str(table.c.created_at.server_default.arg) == "now()"


def test_event_server_defaults() -> None:
    table = _table(ScanJobEvent)

    assert str(table.c.id.server_default.arg) == "gen_random_uuid()"
    assert str(table.c.actor.server_default.arg) == "'system'"
    assert str(table.c.occurred_at.server_default.arg) == "now()"


# --- マイグレーション ---


def test_revision_parent_is_initial() -> None:
    script = ScriptDirectory.from_config(Config(str(BACKEND_DIR / "alembic.ini")))

    revision = script.get_revision(REVISION)

    assert revision is not None
    assert revision.down_revision == PARENT_REVISION


def test_migration_creates_in_dependency_order() -> None:
    text_ = (VERSIONS_DIR / f"{REVISION}_create_scan_job_tables.py").read_text(
        encoding="utf-8"
    )
    upgrade = text_.split("def upgrade() -> None:")[1].split("def downgrade()")[0]

    assert upgrade.index('"scan_jobs"') < upgrade.index('"scan_job_events"')
    assert upgrade.index('"scan_job_events"') < upgrade.index('"scan_host_quarantines"')


def test_migration_drops_in_reverse_order() -> None:
    text_ = (VERSIONS_DIR / f"{REVISION}_create_scan_job_tables.py").read_text(
        encoding="utf-8"
    )
    downgrade = text_.split("def downgrade() -> None:")[1]

    assert downgrade.index('"scan_host_quarantines"') < downgrade.index('"scan_job_events"')
    assert downgrade.index('"scan_job_events"') < downgrade.index('"scan_jobs"')


def test_migration_uses_metadata_column_name() -> None:
    text_ = (VERSIONS_DIR / f"{REVISION}_create_scan_job_tables.py").read_text(
        encoding="utf-8"
    )

    assert '"metadata"' in text_
    assert '"event_metadata"' not in text_


def test_migration_keeps_partial_where_clauses() -> None:
    text_ = (VERSIONS_DIR / f"{REVISION}_create_scan_job_tables.py").read_text(
        encoding="utf-8"
    )

    assert "postgresql_where" in text_
    assert "status = 'queued' AND lease_owner IS NULL" in text_


# --- 既存への副作用 ---


def test_existing_metadata_naming_convention_unchanged() -> None:
    assert Base.metadata.naming_convention["pk"] == "pk_%(table_name)s"


def test_database_module_still_imports() -> None:
    from app.core.database import Database, build_engine_url

    assert callable(build_engine_url)
    assert Database is not None