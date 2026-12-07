"""allow readonly operational read of quarantines

Revision ID: i2e6c9f4d8b3
Revises: h1d5b8e3c7a2

隔離はホスト単位の全組織共通の事実で、`--list` は運用参照の全件一覧を要する。
`app_web` の組織スコープ用ポリシーは残し、`app_readonly` 用を並置する
（permissive 同士は OR 合成）。
"""

from __future__ import annotations

from alembic import op

revision = "i2e6c9f4d8b3"
down_revision = "h1d5b8e3c7a2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        "CREATE POLICY p_quarantine_operational_read ON scan_host_quarantines "
        "FOR SELECT TO app_readonly USING (true)"
    )


def downgrade() -> None:
    op.execute(
        "DROP POLICY p_quarantine_operational_read ON scan_host_quarantines"
    )
