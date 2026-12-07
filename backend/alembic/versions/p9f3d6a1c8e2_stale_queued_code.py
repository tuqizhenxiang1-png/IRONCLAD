"""add STALE_QUEUED error code

Revision ID: p9f3d6a1c8e2
Revises: o8e2c5f9b4d7

滞留 queued の回収で使う。値の追加のみで、既存行は違反しない。
downgrade では STALE_QUEUED の行を INTERNAL へ寄せてから CHECK を戻す（不可逆）。
"""

from __future__ import annotations

from alembic import op

revision = "p9f3d6a1c8e2"
down_revision = "o8e2c5f9b4d7"
branch_labels = None
depends_on = None

_CODES_WITH = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED','INTERNAL','STALE_QUEUED'"
)
_CODES_WITHOUT = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED','INTERNAL'"
)
_NAME = "ck_scan_jobs_scan_error_code"


def upgrade() -> None:
    op.execute(f"ALTER TABLE scan_jobs DROP CONSTRAINT {_NAME}")
    op.execute(
        f"ALTER TABLE scan_jobs ADD CONSTRAINT {_NAME} CHECK (error_code IN ({_CODES_WITH}))"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE scan_jobs SET error_code = 'INTERNAL' WHERE error_code = 'STALE_QUEUED'"
    )
    op.execute(f"ALTER TABLE scan_jobs DROP CONSTRAINT {_NAME}")
    op.execute(
        f"ALTER TABLE scan_jobs ADD CONSTRAINT {_NAME} CHECK (error_code IN ({_CODES_WITHOUT}))"
    )
