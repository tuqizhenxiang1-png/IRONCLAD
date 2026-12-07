"""grant worker write access on quarantines

Revision ID: f7a2c6e8d931
Revises: e5c9a3d1b7f4

Reaper は隔離行を作り、解除 CLI は消す。`FORCE ROW LEVEL SECURITY` のため
コマンド別ポリシーが無いと非所有者は書けない。ここでは Worker の書き込みだけを
開ける（Web は API 経由の読み取り専用を維持する）。
"""

from __future__ import annotations

from alembic import op

revision = "f7a2c6e8d931"
down_revision = "e5c9a3d1b7f4"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("GRANT INSERT, DELETE ON scan_host_quarantines TO app_worker")
    op.execute(
        """
        CREATE POLICY p_quarantine_worker_insert ON scan_host_quarantines
          FOR INSERT
          TO app_worker
          WITH CHECK (true)
        """
    )
    op.execute(
        """
        CREATE POLICY p_quarantine_worker_delete ON scan_host_quarantines
          FOR DELETE
          TO app_worker
          USING (true)
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY p_quarantine_worker_delete ON scan_host_quarantines")
    op.execute("DROP POLICY p_quarantine_worker_insert ON scan_host_quarantines")
    op.execute("REVOKE INSERT, DELETE ON scan_host_quarantines FROM app_worker")
