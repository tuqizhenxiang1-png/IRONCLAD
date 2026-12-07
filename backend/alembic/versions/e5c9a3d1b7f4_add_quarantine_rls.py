"""add quarantine roles, grants and RLS

Revision ID: e5c9a3d1b7f4
Revises: d3b8f2c4a1e7

ロールは LOGIN のみで作成する。パスワードは migration に含めず、
適用後に `ALTER ROLE ... PASSWORD` で設定する（値は VCS に入れない）。
"""

from __future__ import annotations

from alembic import op

revision = "e5c9a3d1b7f4"
down_revision = "d3b8f2c4a1e7"
branch_labels = None
depends_on = None

_SHARED_COLUMNS = "target_host, reason, quarantined_at, expires_at"

_CREATE_ROLES = """
DO $$
DECLARE
    name text;
BEGIN
    FOREACH name IN ARRAY ARRAY['app_web', 'app_worker', 'app_readonly']
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = name) THEN
            EXECUTE format(
                'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION',
                name
            );
        END IF;
        EXECUTE format('GRANT %I TO %I', name, current_user);
    END LOOP;
END
$$;
"""


def upgrade() -> None:
    op.execute(_CREATE_ROLES)

    # 共有 4 列のみ。job_id は付与しない
    op.execute(
        f"GRANT SELECT ({_SHARED_COLUMNS}) ON scan_host_quarantines "
        "TO app_web, app_readonly"
    )
    op.execute("GRANT SELECT ON scan_host_quarantines TO app_worker")

    # RLS ポリシーの EXISTS 副問い合わせは呼び出し側権限で評価される（計画時に全ロールで検査）
    op.execute(
        "GRANT SELECT (organization_id, target_host) ON scan_jobs "
        "TO app_web, app_worker, app_readonly"
    )

    op.execute(
        "CREATE VIEW v_host_quarantine_public WITH (security_invoker = true) AS "
        f"SELECT {_SHARED_COLUMNS} FROM scan_host_quarantines"
    )
    op.execute(
        "GRANT SELECT ON v_host_quarantine_public TO app_web, app_worker, app_readonly"
    )

    op.execute("ALTER TABLE scan_host_quarantines ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scan_host_quarantines FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY p_quarantine_scoped_read ON scan_host_quarantines
          FOR SELECT
          USING (
            current_user = 'app_worker'
            OR session_user = 'app_worker'
            OR EXISTS (
              SELECT 1 FROM scan_jobs j
              WHERE j.organization_id
                    = nullif(current_setting('app.current_org', true), '')::uuid
                AND j.target_host = scan_host_quarantines.target_host
            )
          )
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY p_quarantine_scoped_read ON scan_host_quarantines")
    op.execute("ALTER TABLE scan_host_quarantines NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE scan_host_quarantines DISABLE ROW LEVEL SECURITY")
    op.execute("DROP VIEW v_host_quarantine_public")
    op.execute(
        "REVOKE SELECT (organization_id, target_host) ON scan_jobs "
        "FROM app_web, app_worker, app_readonly"
    )
    op.execute("REVOKE SELECT ON scan_host_quarantines FROM app_worker")
    op.execute(
        f"REVOKE SELECT ({_SHARED_COLUMNS}) ON scan_host_quarantines "
        "FROM app_web, app_readonly"
    )
    # ロールは他で使われ得るため削除しない
