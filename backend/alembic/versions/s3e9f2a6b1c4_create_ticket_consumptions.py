"""create ticket_consumptions table with rls and grants

Revision ID: s3e9f2a6b1c4
Revises: r2d8e1f5a9b3
Create Date: 2026-12-14

ActionTicket の単回使用を担保する ticket_consumptions テーブルを作成する。
最小権限として app_worker のみに SELECT / INSERT を付与し、UPDATE / DELETE および
app_web / app_readonly への権限は付与しない。
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "s3e9f2a6b1c4"
down_revision: Union[str, None] = "r2d8e1f5a9b3"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ticket_consumptions",
        sa.Column("ticket_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "consumed_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.PrimaryKeyConstraint("ticket_id", name=op.f("pk_ticket_consumptions")),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["scan_jobs.id"],
            name=op.f("fk_ticket_consumptions_job_id_scan_jobs"),
            ondelete="RESTRICT",
        ),
    )
    op.create_index(
        op.f("ix_ticket_consumptions_job"), "ticket_consumptions", ["job_id"]
    )
    op.execute("ALTER TABLE ticket_consumptions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE ticket_consumptions FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY p_ticket_consumptions_worker_read "
        "ON ticket_consumptions FOR SELECT TO app_worker USING (true)"
    )
    op.execute(
        "CREATE POLICY p_ticket_consumptions_worker_insert "
        "ON ticket_consumptions FOR INSERT TO app_worker "
        "WITH CHECK (EXISTS (SELECT 1 FROM scan_jobs j WHERE j.id = job_id))"
    )
    op.execute("GRANT SELECT, INSERT ON ticket_consumptions TO app_worker")


def downgrade() -> None:
    op.execute("REVOKE SELECT, INSERT ON ticket_consumptions FROM app_worker")
    op.execute("DROP POLICY p_ticket_consumptions_worker_insert ON ticket_consumptions")
    op.execute("DROP POLICY p_ticket_consumptions_worker_read ON ticket_consumptions")
    op.drop_index(
        op.f("ix_ticket_consumptions_job"), table_name="ticket_consumptions"
    )
    op.drop_table("ticket_consumptions")
