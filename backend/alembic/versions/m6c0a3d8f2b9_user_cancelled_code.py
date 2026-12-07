"""add USER_CANCELLED error code

Revision ID: m6c0a3d8f2b9
Revises: l5b9f2c7e1a8

`CANCEL_UNCONFIRMED` は Reaper 専用（停止未確認）に戻す。
利用者取消と協調停止は確認済みなので別コードにする。
"""

from __future__ import annotations

from alembic import op

revision = "m6c0a3d8f2b9"
down_revision = "l5b9f2c7e1a8"
branch_labels = None
depends_on = None

_OLD = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','INTERNAL'"
)
_NEW = (
    "'VALIDATION_FAILED','TARGET_UNREACHABLE','TIMEOUT','SCANNER_ERROR',"
    "'LEASE_EXPIRED','CANCEL_UNCONFIRMED','USER_CANCELLED','INTERNAL'"
)
_NAME = "ck_scan_jobs_scan_error_code"


def upgrade() -> None:
    op.execute(f"ALTER TABLE scan_jobs DROP CONSTRAINT {_NAME}")
    op.execute(
        f"ALTER TABLE scan_jobs ADD CONSTRAINT {_NAME} CHECK (error_code IN ({_NEW}))"
    )


def downgrade() -> None:
    op.execute(f"ALTER TABLE scan_jobs DROP CONSTRAINT {_NAME}")
    op.execute(
        f"ALTER TABLE scan_jobs ADD CONSTRAINT {_NAME} CHECK (error_code IN ({_OLD}))"
    )
