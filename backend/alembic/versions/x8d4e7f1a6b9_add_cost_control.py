"""add per-job cost control"""

from __future__ import annotations

from alembic import op

revision = "x8d4e7f1a6b9"
down_revision = "w7c3d6e0f5a8"
branch_labels = None
depends_on = None

_CODES_WITH = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED','INTERNAL',"
    "'STALE_QUEUED','COST_OVERAGE'"
)
_CODES_WITHOUT = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED','INTERNAL',"
    "'STALE_QUEUED'"
)
_ERROR_CHECK = "ck_scan_jobs_scan_error_code"


def upgrade() -> None:
    op.execute(
        "ALTER TABLE tool_registry ADD COLUMN cost_upper_bound INTEGER NOT NULL DEFAULT 0"
    )
    op.execute(
        "ALTER TABLE tool_registry ADD CONSTRAINT ck_tool_registry_cost_upper_bound "
        "CHECK (cost_upper_bound >= 0)"
    )
    op.execute(
        """
        DO $$
        DECLARE actual record;
        BEGIN
            SELECT operation_tier, timeout_ms, enabled, llm_visible, cost_upper_bound INTO actual
              FROM tool_registry WHERE tool_id = 'http_fetch';
            IF actual IS NULL THEN
                RAISE EXCEPTION 'seed row http_fetch missing';
            END IF;
            IF actual.operation_tier <> 1
               OR actual.timeout_ms <> 30000
               OR actual.enabled IS DISTINCT FROM true
               OR actual.llm_visible IS DISTINCT FROM true
               OR actual.cost_upper_bound <> 0 THEN
                RAISE EXCEPTION 'tool_registry row http_fetch differs from expected';
            END IF;
        END $$;
        """
    )
    op.execute(
        """
        ALTER TABLE scan_jobs
          ADD COLUMN cost_budget INTEGER NOT NULL DEFAULT 100,
          ADD COLUMN cost_used BIGINT NOT NULL DEFAULT 0,
          ADD COLUMN cost_used_estimated BIGINT NOT NULL DEFAULT 0,
          ADD COLUMN cost_reserved BIGINT NOT NULL DEFAULT 0,
          ADD COLUMN cost_reserved_fence INTEGER,
          ADD COLUMN cost_reservation_id UUID,
          ADD COLUMN cost_reservation_state TEXT NOT NULL DEFAULT 'none'
        """
    )
    op.execute(
        "ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_cost_nonneg "
        "CHECK (cost_budget >= 0 AND cost_used >= 0 "
        "AND cost_used_estimated >= 0 AND cost_reserved >= 0)"
    )
    op.execute(
        "ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_cost_estimated "
        "CHECK (cost_used_estimated <= cost_used)"
    )
    op.execute(
        """
        ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_cost_state CHECK (
             (cost_reservation_state = 'none' AND cost_reserved = 0
                AND cost_reservation_id IS NULL AND cost_reserved_fence IS NULL)
          OR (cost_reservation_state = 'held' AND cost_reserved > 0
                AND cost_reservation_id IS NOT NULL AND cost_reserved_fence IS NOT NULL)
          OR (cost_reservation_state = 'settled' AND cost_reserved = 0
                AND cost_reservation_id IS NOT NULL)
          OR (cost_reservation_state = 'reclaimed' AND cost_reserved = 0
                AND cost_reservation_id IS NOT NULL)
        )
        """
    )
    op.execute(f"ALTER TABLE scan_jobs DROP CONSTRAINT {_ERROR_CHECK}")
    op.execute(
        f"ALTER TABLE scan_jobs ADD CONSTRAINT {_ERROR_CHECK} "
        f"CHECK (error_code IN ({_CODES_WITH}))"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE scan_jobs SET error_code = 'INTERNAL' WHERE error_code = 'COST_OVERAGE'"
    )
    op.execute(f"ALTER TABLE scan_jobs DROP CONSTRAINT {_ERROR_CHECK}")
    op.execute(
        f"ALTER TABLE scan_jobs ADD CONSTRAINT {_ERROR_CHECK} "
        f"CHECK (error_code IN ({_CODES_WITHOUT}))"
    )
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_cost_state")
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_cost_estimated")
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_cost_nonneg")
    op.execute(
        "ALTER TABLE scan_jobs DROP COLUMN cost_reservation_state, "
        "DROP COLUMN cost_reservation_id, DROP COLUMN cost_reserved_fence, "
        "DROP COLUMN cost_reserved, DROP COLUMN cost_used_estimated, "
        "DROP COLUMN cost_used, DROP COLUMN cost_budget"
    )
    op.execute(
        "ALTER TABLE tool_registry DROP CONSTRAINT ck_tool_registry_cost_upper_bound"
    )
    op.execute("ALTER TABLE tool_registry DROP COLUMN cost_upper_bound")
