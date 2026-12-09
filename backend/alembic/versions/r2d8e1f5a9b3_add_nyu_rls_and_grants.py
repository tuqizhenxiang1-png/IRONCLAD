"""add phase 1 nyu rls and grants

Revision ID: r2d8e1f5a9b3
Revises: r1c7d0e4f8a2
Create Date: 2026-12-09

Phase 1（NYU）の新規 10 テーブルに ENABLE + FORCE ROW LEVEL SECURITY を有効化し、
固定版権限表（G-01〜G-22 の 22 権限）に対応する GRANT と 23 ポリシーを設定する。

- DELETE 権限は全テーブル不付与。
- execution_steps の app_worker 更新は列単位 GRANT UPDATE (state) のみ。
- finding_evidences の INSERT ポリシー（G-20）は finding_id と evidence_id の
  双方が自組織の assessment に属することを検査する（EX-f AND EX-ev）。
- kb_records の reference 閲覧ポリシーは layer = 'reference' に限定する。
"""

from __future__ import annotations

from typing import Sequence, Union

from alembic import op

revision: str = "r2d8e1f5a9b3"
down_revision: Union[str, None] = "r1c7d0e4f8a2"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_ORG = "organization_id = nullif(current_setting('app.current_org', true), '')::uuid"


def _exists(table: str, column: str = "assessment_id") -> str:
    return (
        f"EXISTS (SELECT 1 FROM assessments a WHERE a.id = {table}.{column}"
        " AND a.organization_id = nullif(current_setting('app.current_org', true), '')::uuid)"
    )


_APPROVALS = (
    "EXISTS (SELECT 1 FROM scope_expansion_requests r JOIN assessments a"
    " ON a.id = r.assessment_id WHERE r.id = approvals.request_id"
    " AND a.organization_id = nullif(current_setting('app.current_org', true), '')::uuid)"
)

_FINDING_EVIDENCES = (
    "EXISTS (SELECT 1 FROM findings f JOIN assessments a ON a.id = f.assessment_id"
    " WHERE f.id = finding_evidences.finding_id"
    " AND a.organization_id = nullif(current_setting('app.current_org', true), '')::uuid)"
)

_FINDING_EVIDENCES_INSERT = (
    _FINDING_EVIDENCES
    + " AND "
    "EXISTS (SELECT 1 FROM evidences e JOIN assessments a ON a.id = e.assessment_id"
    " WHERE e.id = finding_evidences.evidence_id"
    " AND a.organization_id = nullif(current_setting('app.current_org', true), '')::uuid)"
)

_TABLES: tuple[str, ...] = (
    "tool_registry",
    "assessments",
    "scope_expansion_requests",
    "approvals",
    "execution_steps",
    "evidences",
    "findings",
    "finding_evidences",
    "kb_records",
    "discovered_assets",
)

_POLICIES: tuple[tuple[str, str, str], ...] = (
    (
        "tool_registry",
        "p_tool_registry_web_read",
        "FOR SELECT TO app_web USING (true)",
    ),
    (
        "tool_registry",
        "p_tool_registry_worker_read",
        "FOR SELECT TO app_worker USING (true)",
    ),
    (
        "assessments",
        "p_assessments_web_read",
        f"FOR SELECT TO app_web USING ({_ORG})",
    ),
    (
        "assessments",
        "p_assessments_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_ORG})",
    ),
    (
        "assessments",
        "p_assessments_web_update",
        f"FOR UPDATE TO app_web USING ({_ORG}) WITH CHECK ({_ORG})",
    ),
    (
        "scope_expansion_requests",
        "p_scope_expansion_requests_web_read",
        f"FOR SELECT TO app_web USING ({_exists('scope_expansion_requests')})",
    ),
    (
        "scope_expansion_requests",
        "p_scope_expansion_requests_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_exists('scope_expansion_requests')})",
    ),
    (
        "approvals",
        "p_approvals_web_read",
        f"FOR SELECT TO app_web USING ({_APPROVALS})",
    ),
    (
        "approvals",
        "p_approvals_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_APPROVALS})",
    ),
    (
        "execution_steps",
        "p_execution_steps_web_read",
        f"FOR SELECT TO app_web USING ({_exists('execution_steps')})",
    ),
    (
        "execution_steps",
        "p_execution_steps_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_exists('execution_steps')})",
    ),
    (
        "execution_steps",
        "p_execution_steps_worker_read",
        "FOR SELECT TO app_worker USING (true)",
    ),
    (
        "execution_steps",
        "p_execution_steps_worker_update",
        "FOR UPDATE TO app_worker USING (true) WITH CHECK (true)",
    ),
    (
        "evidences",
        "p_evidences_web_read",
        f"FOR SELECT TO app_web USING ({_exists('evidences')})",
    ),
    (
        "evidences",
        "p_evidences_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_exists('evidences')})",
    ),
    (
        "evidences",
        "p_evidences_worker_read",
        "FOR SELECT TO app_worker USING (true)",
    ),
    (
        "findings",
        "p_findings_web_read",
        f"FOR SELECT TO app_web USING ({_exists('findings')})",
    ),
    (
        "findings",
        "p_findings_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_exists('findings')})",
    ),
    (
        "finding_evidences",
        "p_finding_evidences_web_read",
        f"FOR SELECT TO app_web USING ({_FINDING_EVIDENCES})",
    ),
    (
        "finding_evidences",
        "p_finding_evidences_web_insert",
        f"FOR INSERT TO app_web WITH CHECK ({_FINDING_EVIDENCES_INSERT})",
    ),
    (
        "kb_records",
        "p_kb_records_web_read_reference",
        "FOR SELECT TO app_web USING (layer = 'reference')",
    ),
    (
        "kb_records",
        "p_kb_records_web_read_own",
        f"FOR SELECT TO app_web USING ({_exists('kb_records')})",
    ),
    (
        "discovered_assets",
        "p_discovered_assets_web_read",
        f"FOR SELECT TO app_web USING ({_exists('discovered_assets')})",
    ),
)

_GRANTS: tuple[tuple[str, str, str], ...] = (
    ("SELECT", "tool_registry", "app_web, app_worker"),
    ("SELECT, INSERT, UPDATE", "assessments", "app_web"),
    ("SELECT, INSERT", "scope_expansion_requests", "app_web"),
    ("SELECT, INSERT", "approvals", "app_web"),
    ("SELECT, INSERT", "execution_steps", "app_web"),
    ("SELECT", "execution_steps", "app_worker"),
    ("UPDATE (state)", "execution_steps", "app_worker"),
    ("SELECT, INSERT", "evidences", "app_web"),
    ("SELECT", "evidences", "app_worker"),
    ("SELECT, INSERT", "findings", "app_web"),
    ("SELECT, INSERT", "finding_evidences", "app_web"),
    ("SELECT", "kb_records", "app_web"),
    ("SELECT", "discovered_assets", "app_web"),
)


def upgrade() -> None:
    for table in _TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")

    # GRANT（G-01〜G-22）
    for privs, table, roles in _GRANTS:
        op.execute(f"GRANT {privs} ON {table} TO {roles}")

    # ポリシー（23 本）
    for table, name, clause in _POLICIES:
        op.execute(f"CREATE POLICY {name} ON {table} {clause}")


def downgrade() -> None:
    for table, name, _ in reversed(_POLICIES):
        op.execute(f"DROP POLICY {name} ON {table}")

    for privs, table, roles in reversed(_GRANTS):
        op.execute(f"REVOKE {privs} ON {table} FROM {roles}")

    for table in reversed(_TABLES):
        op.execute(f"ALTER TABLE {table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
