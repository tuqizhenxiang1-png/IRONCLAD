"""add event hash chain columns"""

from __future__ import annotations

from alembic import op

revision = "v6b2c5d9e4f7"
down_revision = "u5a1b4c8d3e6"
branch_labels = None
depends_on = None

_CHECK = (
    "(event_seq IS NULL AND prev_hash IS NULL AND hash IS NULL) "
    "OR (event_seq IS NOT NULL AND prev_hash IS NOT NULL "
    "AND hash IS NOT NULL AND event_seq > 0)"
)


def upgrade() -> None:
    op.execute("ALTER TABLE scan_jobs ADD COLUMN chain_head_hash CHAR(64)")
    op.execute("ALTER TABLE scan_jobs ADD COLUMN chain_length BIGINT NOT NULL DEFAULT 0")
    op.execute(
        "ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_chain_length "
        "CHECK (chain_length >= 0)"
    )
    op.execute("ALTER TABLE scan_job_events ADD COLUMN event_seq BIGINT")
    op.execute("ALTER TABLE scan_job_events ADD COLUMN prev_hash CHAR(64)")
    op.execute("ALTER TABLE scan_job_events ADD COLUMN hash CHAR(64)")
    op.execute(
        f"ALTER TABLE scan_job_events ADD CONSTRAINT ck_scan_job_events_chain CHECK ({_CHECK})"
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_scan_job_events_job_seq "
        "ON scan_job_events (job_id, event_seq)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX uq_scan_job_events_job_seq")
    op.execute("ALTER TABLE scan_job_events DROP CONSTRAINT ck_scan_job_events_chain")
    op.execute("ALTER TABLE scan_job_events DROP COLUMN hash")
    op.execute("ALTER TABLE scan_job_events DROP COLUMN prev_hash")
    op.execute("ALTER TABLE scan_job_events DROP COLUMN event_seq")
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_chain_length")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN chain_length")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN chain_head_hash")
