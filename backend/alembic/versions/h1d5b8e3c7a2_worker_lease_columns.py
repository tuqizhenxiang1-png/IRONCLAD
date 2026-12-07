"""grant worker lease columns for release preview

Revision ID: h1d5b8e3c7a2
Revises: g9c4e7a2d815

解除前のプレビューで、対象ジョブの状態とリースを読むための列権限だけを足す。
`app_web` の権限は増やさない。既存 GRANT と重複しても GRANT は冪等。
"""

from __future__ import annotations

from alembic import op

revision = "h1d5b8e3c7a2"
down_revision = "g9c4e7a2d815"
branch_labels = None
depends_on = None

_COLUMNS = "status, lease_owner, lease_expires_at"


def upgrade() -> None:
    op.execute(f"GRANT SELECT ({_COLUMNS}) ON scan_jobs TO app_worker")


def downgrade() -> None:
    op.execute(f"REVOKE SELECT ({_COLUMNS}) ON scan_jobs FROM app_worker")
