"""add scope error codes"""

from __future__ import annotations

from alembic import op

revision = "y9e5f8a2b7c1"
down_revision = "x8d4e7f1a6b9"
branch_labels = None
depends_on = None

_BASE = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED','INTERNAL',"
    "'STALE_QUEUED','COST_OVERAGE'"
)
_EXT = _BASE + ",'SCOPE_VIOLATION','SCHEME_DOWNGRADE'"


def upgrade() -> None:
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_scan_error_code")
    op.execute(
        "ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_scan_error_code "
        f"CHECK (error_code IN ({_EXT}))"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE scan_jobs SET error_code = 'INTERNAL' "
        "WHERE error_code IN ('SCOPE_VIOLATION','SCHEME_DOWNGRADE')"
    )
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_scan_error_code")
    op.execute(
        "ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_scan_error_code "
        f"CHECK (error_code IN ({_BASE}))"
    )
