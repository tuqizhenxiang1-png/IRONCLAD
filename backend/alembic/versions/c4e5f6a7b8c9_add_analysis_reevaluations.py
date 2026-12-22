"""add analysis_reevaluations table, RLS/trigger, composite FKs, and split findings dedup indexes

Revision ID: c4e5f6a7b8c9
Revises: b3d4e5f6a7b8
Create Date: 2026-12-22

分析再評価機構（Task 1 Step 1）のスキーマを追加する:
- `execution_steps` に複合 UNIQUE `(id, assessment_id, scan_job_id)` を追加
- `analysis_reevaluations` テーブル新設（複合 FK・複合 UNIQUE・ENABLE + FORCE RLS・
  列単位 UPDATE・状態遷移 RLS・`app_web` 時刻固定 BEFORE UPDATE トリガ）
- `findings.analysis_reevaluation_id` 追加（CHECK + 複合 FK `ON DELETE RESTRICT`）
- `uq_findings_step_cwe` を `analysis_reevaluation_id IS NULL` へ張り替え、
  再評価用の `uq_findings_reeval_cwe`（`analysis_reevaluation_id IS NOT NULL`）を新設

downgrade の注意（D-1 型停止）:
- 索引再作成の失敗に依存せず、`downgrade()` の先頭で `findings.analysis_reevaluation_id IS NOT NULL`
  または `analysis_reevaluations` の行を 1 件でも検知した場合は `RuntimeError` で必ず停止し、
  データ保全のためロールバックする（既存行は一切削除しない）。
- `execution_steps.scan_job_id IS NULL` の ExecutionStep は複合 FK の対象外であり、再評価対象外とする。

Step 2 引き継ぎ:
- stale 判定は started_at 基準、閾値は RUNNING_STALE_SECONDS（120 秒）。
- 120 秒は ANALYSIS_TIMEOUT_SECONDS（60.0 秒, orchestrator.py）の 2 倍。
  AI タイムアウトを変更する場合は閾値の見直しが必要。
- attempts >= 3 の stale は attempts を据え置き failed へ終端化し、
  attempt_id = NULL で late worker を拒否する。error_reason は
  STALE_ATTEMPT_EXHAUSTED。cancelled_* は変更しない。
"""

from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "c4e5f6a7b8c9"
down_revision: Union[str, None] = "b3d4e5f6a7b8"
branch_labels: Union[str, tuple[str, ...], None] = None
depends_on: Union[str, tuple[str, ...], None] = None

_ACTIVE_PREDICATE = (
    "state IN ('pending', 'running') OR (state = 'failed' AND attempts < 3)"
)
_OLD_STEP_DEDUP = "execution_step_id IS NOT NULL AND cwe_id IS NOT NULL"
_NEW_STEP_DEDUP = (
    "execution_step_id IS NOT NULL AND cwe_id IS NOT NULL "
    "AND analysis_reevaluation_id IS NULL"
)
_REEVAL_DEDUP = "analysis_reevaluation_id IS NOT NULL AND cwe_id IS NOT NULL"

_WEB_UPDATE_COLS = (
    "state, cancelled_by, cancelled_at, cancel_reason, finished_at, updated_at"
)
_WORKER_UPDATE_COLS = (
    "state, attempts, attempt_id, started_at, finished_at, error_reason, updated_at"
)

_ORG_EXISTS = (
    "EXISTS (SELECT 1 FROM assessments a "
    "WHERE a.id = analysis_reevaluations.assessment_id "
    "AND a.organization_id = nullif(current_setting('app.current_org', true), '')::uuid)"
)
_STEP_EXISTS = (
    "EXISTS (SELECT 1 FROM execution_steps s "
    "WHERE s.id = analysis_reevaluations.execution_step_id "
    "AND s.assessment_id = analysis_reevaluations.assessment_id "
    "AND s.scan_job_id = analysis_reevaluations.scan_job_id)"
)
_INITIAL_STATE = (
    "state = 'pending' AND attempts = 0 AND attempt_id IS NULL "
    "AND started_at IS NULL AND finished_at IS NULL AND error_reason IS NULL "
    "AND cancel_reason IS NULL"
)
_CANCELLABLE = (
    "state IN ('pending','failed') AND (state = 'pending' OR attempts < 3)"
)

_POLICIES: tuple[tuple[str, str], ...] = (
    (
        "p_analysis_reevaluations_web_read",
        f"FOR SELECT TO app_web USING ({_ORG_EXISTS})",
    ),
    (
        "p_analysis_reevaluations_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_ORG_EXISTS} AND {_STEP_EXISTS} AND {_INITIAL_STATE})",
    ),
    (
        "p_analysis_reevaluations_web_update",
        f"FOR UPDATE TO app_web USING ({_ORG_EXISTS} AND {_CANCELLABLE}) "
        f"WITH CHECK ({_ORG_EXISTS} AND state = 'cancelled')",
    ),
    (
        "p_analysis_reevaluations_worker_read",
        "FOR SELECT TO app_worker USING (true)",
    ),
    (
        "p_analysis_reevaluations_worker_update",
        "FOR UPDATE TO app_worker USING (true) WITH CHECK (true)",
    ),
)

_WEB_STAMP_FN_SQL = """
CREATE FUNCTION trg_analysis_reevaluations_web_stamp() RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  IF current_user = 'app_web' THEN
    NEW.finished_at := now();
    NEW.updated_at := now();
  END IF;
  RETURN NEW;
END $$
"""

_WEB_STAMP_TRG_SQL = """
CREATE TRIGGER trg_analysis_reevaluations_web_stamp
  BEFORE UPDATE ON analysis_reevaluations
  FOR EACH ROW EXECUTE FUNCTION trg_analysis_reevaluations_web_stamp()
"""


def _assert_no_reevaluation_data() -> None:
    bind = op.get_bind()
    f = bind.execute(
        sa.text(
            "SELECT count(*) FROM findings WHERE analysis_reevaluation_id IS NOT NULL"
        )
    ).scalar_one()
    r = bind.execute(
        sa.text("SELECT count(*) FROM analysis_reevaluations")
    ).scalar_one()
    if f or r:
        raise RuntimeError(
            "downgrade aborted: reevaluation data exists "
            f"(findings={f}, reevaluations={r})"
        )


def upgrade() -> None:
    op.create_unique_constraint(
        op.f("uq_execution_steps_id_assessment_job"),
        "execution_steps",
        ["id", "assessment_id", "scan_job_id"],
    )

    op.create_table(
        "analysis_reevaluations",
        sa.Column(
            "id",
            sa.Uuid(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("assessment_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("execution_step_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("reevaluation_seq", sa.Integer(), nullable=False),
        sa.Column(
            "state",
            sa.Text(),
            server_default=sa.text("'pending'"),
            nullable=False,
        ),
        sa.Column("requested_by", sa.Text(), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("request_id", sa.String(length=128), nullable=True),
        sa.Column("source_scope_version", sa.Integer(), nullable=False),
        sa.Column(
            "source_scope_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
        ),
        sa.Column("requested_scope_version", sa.Integer(), nullable=True),
        sa.Column("requested_scope_origin", sa.Text(), nullable=False),
        sa.Column(
            "requested_scope_snapshot",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("requested_scope_hash", sa.CHAR(length=64), nullable=False),
        sa.Column(
            "attempts",
            sa.SmallInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("attempt_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error_reason", sa.Text(), nullable=True),
        sa.Column("cancelled_by", sa.Text(), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancel_reason", sa.Text(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_analysis_reevaluations")),
        sa.ForeignKeyConstraint(
            ["execution_step_id", "assessment_id", "scan_job_id"],
            [
                "execution_steps.id",
                "execution_steps.assessment_id",
                "execution_steps.scan_job_id",
            ],
            name=op.f("fk_analysis_reevaluations_step_assessment_job"),
            ondelete="RESTRICT",
        ),
        sa.CheckConstraint(
            "state IN ('pending','running','completed','failed','cancelled')",
            name=op.f("ck_analysis_reevaluations_state"),
        ),
        sa.CheckConstraint(
            "reevaluation_seq >= 1 AND reevaluation_seq <= 10",
            name=op.f("ck_analysis_reevaluations_seq"),
        ),
        sa.CheckConstraint(
            "attempts >= 0 AND attempts <= 3",
            name=op.f("ck_analysis_reevaluations_attempts"),
        ),
        sa.CheckConstraint(
            "length(btrim(reason)) > 0",
            name=op.f("ck_analysis_reevaluations_reason"),
        ),
        sa.CheckConstraint(
            "requested_scope_hash ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_analysis_reevaluations_scope_hash"),
        ),
        sa.CheckConstraint(
            "source_scope_version >= 1",
            name=op.f("ck_analysis_reevaluations_source_scope_version"),
        ),
        sa.CheckConstraint(
            "requested_scope_version IS NULL OR requested_scope_version >= 1",
            name=op.f("ck_analysis_reevaluations_requested_scope_version"),
        ),
        sa.CheckConstraint(
            "requested_scope_origin IN ('job_scope','api_explicit')",
            name=op.f("ck_analysis_reevaluations_requested_scope_origin"),
        ),
        sa.CheckConstraint(
            "jsonb_typeof(requested_scope_snapshot) = 'object'",
            name=op.f("ck_analysis_reevaluations_requested_scope_object"),
        ),
        sa.CheckConstraint(
            "source_scope_snapshot IS NULL "
            "OR jsonb_typeof(source_scope_snapshot) = 'object'",
            name=op.f("ck_analysis_reevaluations_source_scope_object"),
        ),
        sa.CheckConstraint(
            "error_reason IS NULL OR "
            "error_reason IN ('ANALYSIS_ERROR','INVALID_OUTPUT','TIMEOUT',"
            "'SCOPE_VERSION_MISMATCH','SCOPE_SNAPSHOT_INVALID',"
            "'STALE_ATTEMPT_EXHAUSTED')",
            name=op.f("ck_analysis_reevaluations_error_reason"),
        ),
        sa.CheckConstraint(
            "(state = 'cancelled' AND cancelled_at IS NOT NULL "
            "AND cancelled_by IS NOT NULL) "
            "OR (state <> 'cancelled' AND cancelled_at IS NULL "
            "AND cancelled_by IS NULL)",
            name=op.f("ck_analysis_reevaluations_cancel_pair"),
        ),
    )

    op.create_unique_constraint(
        op.f("uq_analysis_reevaluations_id_step_assessment"),
        "analysis_reevaluations",
        ["id", "execution_step_id", "assessment_id"],
    )

    op.create_index(
        "uq_analysis_reevaluations_step_seq",
        "analysis_reevaluations",
        ["execution_step_id", "reevaluation_seq"],
        unique=True,
    )
    op.create_index(
        "uq_analysis_reevaluations_active_step",
        "analysis_reevaluations",
        ["execution_step_id"],
        unique=True,
        postgresql_where=sa.text(_ACTIVE_PREDICATE),
    )
    op.create_index(
        "ix_analysis_reevaluations_claim_queue",
        "analysis_reevaluations",
        ["state", "started_at"],
        unique=False,
        postgresql_where=sa.text(_ACTIVE_PREDICATE),
    )
    op.create_index(
        "ix_analysis_reevaluations_assessment_created",
        "analysis_reevaluations",
        ["assessment_id", sa.text("created_at DESC")],
        unique=False,
    )

    op.execute("ALTER TABLE analysis_reevaluations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analysis_reevaluations FORCE ROW LEVEL SECURITY")

    op.execute("GRANT SELECT, INSERT ON analysis_reevaluations TO app_web")
    op.execute(
        f"GRANT UPDATE ({_WEB_UPDATE_COLS}) ON analysis_reevaluations TO app_web"
    )
    op.execute("GRANT SELECT ON analysis_reevaluations TO app_worker")
    op.execute(
        f"GRANT UPDATE ({_WORKER_UPDATE_COLS}) ON analysis_reevaluations TO app_worker"
    )

    for name, clause in _POLICIES:
        op.execute(f"CREATE POLICY {name} ON analysis_reevaluations {clause}")

    op.execute(_WEB_STAMP_FN_SQL)
    op.execute(_WEB_STAMP_TRG_SQL)

    op.add_column(
        "findings",
        sa.Column("analysis_reevaluation_id", sa.Uuid(as_uuid=True), nullable=True),
    )
    op.create_check_constraint(
        op.f("ck_findings_reevaluation_requires_step"),
        "findings",
        "analysis_reevaluation_id IS NULL "
        "OR (execution_step_id IS NOT NULL AND assessment_id IS NOT NULL)",
    )
    op.create_foreign_key(
        op.f("fk_findings_reevaluation_step_assessment"),
        "findings",
        "analysis_reevaluations",
        ["analysis_reevaluation_id", "execution_step_id", "assessment_id"],
        ["id", "execution_step_id", "assessment_id"],
        ondelete="RESTRICT",
    )
    op.drop_index("uq_findings_step_cwe", table_name="findings")
    op.create_index(
        "uq_findings_step_cwe",
        "findings",
        ["execution_step_id", "cwe_id"],
        unique=True,
        postgresql_where=sa.text(_NEW_STEP_DEDUP),
    )
    op.create_index(
        "uq_findings_reeval_cwe",
        "findings",
        ["analysis_reevaluation_id", "cwe_id"],
        unique=True,
        postgresql_where=sa.text(_REEVAL_DEDUP),
    )


def downgrade() -> None:
    if op.get_context().as_sql:
        raise RuntimeError(
            "c4e5f6a7b8c9 のオフライン downgrade は非対応。"
            "データ存在チェックに実接続が必要。オンラインで実行すること。"
        )
    _assert_no_reevaluation_data()

    op.drop_index("uq_findings_reeval_cwe", table_name="findings")
    op.drop_index("uq_findings_step_cwe", table_name="findings")
    op.create_index(
        "uq_findings_step_cwe",
        "findings",
        ["execution_step_id", "cwe_id"],
        unique=True,
        postgresql_where=sa.text(_OLD_STEP_DEDUP),
    )
    op.drop_constraint(
        op.f("fk_findings_reevaluation_step_assessment"),
        "findings",
        type_="foreignkey",
    )
    op.drop_constraint(
        op.f("ck_findings_reevaluation_requires_step"),
        "findings",
        type_="check",
    )
    op.drop_column("findings", "analysis_reevaluation_id")

    op.execute(
        "DROP TRIGGER trg_analysis_reevaluations_web_stamp ON analysis_reevaluations"
    )
    op.execute("DROP FUNCTION trg_analysis_reevaluations_web_stamp()")

    for name, _ in reversed(_POLICIES):
        op.execute(f"DROP POLICY {name} ON analysis_reevaluations")

    op.execute(
        f"REVOKE UPDATE ({_WORKER_UPDATE_COLS}) ON analysis_reevaluations FROM app_worker"
    )
    op.execute("REVOKE SELECT ON analysis_reevaluations FROM app_worker")
    op.execute(
        f"REVOKE UPDATE ({_WEB_UPDATE_COLS}) ON analysis_reevaluations FROM app_web"
    )
    op.execute("REVOKE SELECT, INSERT ON analysis_reevaluations FROM app_web")

    op.execute("ALTER TABLE analysis_reevaluations NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analysis_reevaluations DISABLE ROW LEVEL SECURITY")

    op.drop_index(
        "ix_analysis_reevaluations_assessment_created",
        table_name="analysis_reevaluations",
    )
    op.drop_index(
        "ix_analysis_reevaluations_claim_queue",
        table_name="analysis_reevaluations",
    )
    op.drop_index(
        "uq_analysis_reevaluations_active_step",
        table_name="analysis_reevaluations",
    )
    op.drop_index(
        "uq_analysis_reevaluations_step_seq",
        table_name="analysis_reevaluations",
    )
    op.drop_constraint(
        op.f("uq_analysis_reevaluations_id_step_assessment"),
        "analysis_reevaluations",
        type_="unique",
    )
    op.drop_table("analysis_reevaluations")
    op.drop_constraint(
        op.f("uq_execution_steps_id_assessment_job"),
        "execution_steps",
        type_="unique",
    )
