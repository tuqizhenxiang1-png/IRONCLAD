"""grant worker write access to scan_jobs

Revision ID: j3f7d0a5e9c4
Revises: i2e6c9f4d8b3

Worker は claim / renew / transition / reaper で scan_jobs を更新する。
`SELECT ... FOR UPDATE SKIP LOCKED` は PostgreSQL では UPDATE 権限を要求するため、
SELECT と UPDATE をテーブル単位で付与する。

列単位にしない理由:
- 書込列を列挙すると 1 列の漏れで実行時に permission denied になる
- ORM の RETURNING が全列を返すため、結局ほぼ全列の SELECT が要る

`app_web` の権限（organization_id, target_host の 2 列）は据え置く。
既存の列 GRANT はテーブル権限に包含されるため REVOKE しない。
"""

from __future__ import annotations

from alembic import op

revision = "j3f7d0a5e9c4"
down_revision = "i2e6c9f4d8b3"
branch_labels = None
depends_on = None

_PRIOR_WORKER_SELECT_COLUMNS = (
    "organization_id, target_host, id, fence, status, lease_owner, lease_expires_at"
)


def upgrade() -> None:
    op.execute("GRANT SELECT, UPDATE ON scan_jobs TO app_worker")


def downgrade() -> None:
    op.execute("REVOKE UPDATE ON scan_jobs FROM app_worker")
    op.execute("REVOKE SELECT ON scan_jobs FROM app_worker")
    op.execute(
        f"GRANT SELECT ({_PRIOR_WORKER_SELECT_COLUMNS}) ON scan_jobs TO app_worker"
    )
