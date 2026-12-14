"""add scan_jobs.step_count"""

from __future__ import annotations

from alembic import op

revision = "u5a1b4c8d3e6"
down_revision = "t4f0a3b7c2d5"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE scan_jobs ADD COLUMN step_count INTEGER NOT NULL DEFAULT 0")
    op.execute(
        "ALTER TABLE scan_jobs ADD CONSTRAINT ck_scan_jobs_step_count "
        "CHECK (step_count >= 0)"
    )


def downgrade() -> None:
    op.execute("ALTER TABLE scan_jobs DROP CONSTRAINT ck_scan_jobs_step_count")
    op.execute("ALTER TABLE scan_jobs DROP COLUMN step_count")
