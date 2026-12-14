"""add global control switch"""

from __future__ import annotations

from alembic import op

revision = "w7c3d6e0f5a8"
down_revision = "v6b2c5d9e4f7"
branch_labels = None
depends_on = None

_TABLES = ("global_control", "global_control_events")

_GRANTS = (
    "GRANT SELECT, UPDATE (stopped, stopped_at, stopped_by, updated_at) "
    "ON global_control TO app_web",
    "GRANT SELECT, UPDATE (heartbeat_at) ON global_control TO app_worker",
    "GRANT SELECT, INSERT ON global_control_events TO app_web",
    "GRANT SELECT ON global_control_events TO app_worker",
)

_POLICIES = (
    "CREATE POLICY p_global_control_web_read ON global_control "
    "FOR SELECT TO app_web USING (true)",
    "CREATE POLICY p_global_control_web_update ON global_control "
    "FOR UPDATE TO app_web USING (true) WITH CHECK (true)",
    "CREATE POLICY p_global_control_worker_read ON global_control "
    "FOR SELECT TO app_worker USING (true)",
    "CREATE POLICY p_global_control_worker_update ON global_control "
    "FOR UPDATE TO app_worker USING (true) WITH CHECK (true)",
    "CREATE POLICY p_global_control_events_web_read ON global_control_events "
    "FOR SELECT TO app_web USING (true)",
    "CREATE POLICY p_global_control_events_web_insert ON global_control_events "
    "FOR INSERT TO app_web WITH CHECK (true)",
    "CREATE POLICY p_global_control_events_worker_read ON global_control_events "
    "FOR SELECT TO app_worker USING (true)",
)


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE global_control (
            id           smallint    NOT NULL DEFAULT 1,
            stopped      boolean     NOT NULL DEFAULT false,
            stopped_at   timestamptz,
            stopped_by   text,
            heartbeat_at timestamptz NOT NULL DEFAULT now(),
            updated_at   timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT pk_global_control PRIMARY KEY (id),
            CONSTRAINT ck_global_control_singleton CHECK (id = 1)
        )
        """
    )
    op.execute("INSERT INTO global_control (id) VALUES (1)")
    op.execute(
        """
        CREATE TABLE global_control_events (
            id          uuid        NOT NULL DEFAULT gen_random_uuid(),
            request_id  uuid        NOT NULL,
            action      text        NOT NULL,
            result      text        NOT NULL,
            reason      text,
            operator_id text        NOT NULL,
            occurred_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT pk_global_control_events PRIMARY KEY (id),
            CONSTRAINT ck_global_control_events_action CHECK (action IN ('stop','resume')),
            CONSTRAINT ck_global_control_events_result CHECK (result IN ('ok','failed'))
        )
        """
    )
    op.execute(
        "CREATE INDEX ix_global_control_events_time "
        "ON global_control_events (occurred_at DESC)"
    )
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    for stmt in _POLICIES:
        op.execute(stmt)
    for stmt in _GRANTS:
        op.execute(stmt)


def downgrade() -> None:
    for stmt in reversed(_GRANTS):
        op.execute(stmt.replace("GRANT", "REVOKE", 1).replace(" TO ", " FROM "))
    for stmt in reversed(_POLICIES):
        policy_name = stmt.split(" ON ")[0].split()[-1]
        table_name = stmt.split(" ON ")[1].split()[0]
        op.execute(f"DROP POLICY {policy_name} ON {table_name}")
    op.execute("DROP TABLE global_control_events")
    op.execute("DROP TABLE global_control")
