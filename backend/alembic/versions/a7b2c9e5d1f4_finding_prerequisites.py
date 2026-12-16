"""finding prerequisites: capability・gate 列・worker RLS・reference seed。"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "a7b2c9e5d1f4"
down_revision = "z6a1b8d4c9f2"
branch_labels = None
depends_on = None

_PAYLOAD = (
    '{"source_name":"CWE","published_at":null,"version":null,'
    '"fetched_at":null,"update_history":[]}'
)

_SEEDS = (
    ("CWE-693", "Protection Mechanism Failure"),
    ("CWE-200", "Exposure of Sensitive Information to an Unauthorized Actor"),
    ("CWE-16", "Configuration"),
    ("CWE-79", "Improper Neutralization of Input During Web Page Generation (XSS)"),
    ("CWE-89", "Improper Neutralization of Special Elements used in an SQL Command"),
)


def upgrade() -> None:
    op.add_column(
        "tool_registry",
        sa.Column(
            "required_validation_capability",
            sa.Text(),
            nullable=False,
            server_default=sa.text("'none'"),
        ),
    )
    op.create_check_constraint(
        op.f("ck_tool_registry_required_validation_capability"),
        "tool_registry",
        "required_validation_capability IN ('none','passive','active')",
    )
    op.execute(
        "UPDATE tool_registry SET required_validation_capability='passive' "
        "WHERE tool_id='http_fetch'"
    )

    for name in ("gate_decision", "execution_status", "gate_reason", "tool_version"):
        op.add_column("execution_steps", sa.Column(name, sa.Text(), nullable=True))
    op.create_check_constraint(
        op.f("ck_execution_steps_gate_decision"),
        "execution_steps",
        "gate_decision IN ('allowed','approval_required','rejected')",
    )
    op.create_check_constraint(
        op.f("ck_execution_steps_execution_status"),
        "execution_steps",
        "execution_status IN ('success','partial','timeout','cancelled','error')",
    )

    op.execute("GRANT SELECT, INSERT ON findings TO app_worker")
    op.execute("GRANT SELECT, INSERT ON finding_evidences TO app_worker")
    op.execute("GRANT SELECT ON kb_records TO app_worker")

    op.execute(
        "CREATE POLICY p_findings_worker_read ON findings "
        "FOR SELECT TO app_worker USING (true)"
    )
    op.execute(
        "CREATE POLICY p_findings_worker_insert ON findings "
        "FOR INSERT TO app_worker WITH CHECK (true)"
    )
    op.execute(
        "CREATE POLICY p_finding_evidences_worker_read ON finding_evidences "
        "FOR SELECT TO app_worker USING (true)"
    )
    op.execute(
        "CREATE POLICY p_finding_evidences_worker_insert ON finding_evidences "
        "FOR INSERT TO app_worker WITH CHECK (EXISTS ("
        "SELECT 1 FROM findings f JOIN evidences e "
        "ON e.assessment_id = f.assessment_id "
        "WHERE f.id = finding_evidences.finding_id "
        "AND e.id = finding_evidences.evidence_id))"
    )
    op.execute(
        "CREATE POLICY p_kb_records_worker_read_reference ON kb_records "
        "FOR SELECT TO app_worker USING (layer = 'reference')"
    )

    for target, summary in _SEEDS:
        op.execute(
            sa.text(
                "INSERT INTO kb_records ("
                "layer, assessment_id, source, target, summary, "
                "payload, observed_at, collected_at"
                ") VALUES ("
                "'reference', NULL, 'CWE', :target, :summary, "
                "CAST(:payload AS jsonb), now(), now()"
                ") ON CONFLICT (source, target) WHERE layer = 'reference' DO NOTHING"
            ).bindparams(target=target, summary=summary, payload=_PAYLOAD)
        )

    expected = ",".join(f"('{t}', '{s}')" for t, s in _SEEDS)
    op.execute(
        "DO $$ DECLARE r record; BEGIN "
        f"FOR r IN SELECT * FROM (VALUES {expected}) AS v(target, summary) LOOP "
        "IF NOT EXISTS (SELECT 1 FROM kb_records WHERE layer='reference' "
        "AND source='CWE' AND target=r.target AND summary=r.summary) THEN "
        "RAISE EXCEPTION 'kb_records reference mismatch: %', r.target; "
        "END IF; END LOOP; END $$;"
    )


def downgrade() -> None:
    # kb_records の reference seed 5 件は findings.reference_ids からの参照を考慮し残置する
    op.execute("DROP POLICY p_kb_records_worker_read_reference ON kb_records")
    op.execute("DROP POLICY p_finding_evidences_worker_insert ON finding_evidences")
    op.execute("DROP POLICY p_finding_evidences_worker_read ON finding_evidences")
    op.execute("DROP POLICY p_findings_worker_insert ON findings")
    op.execute("DROP POLICY p_findings_worker_read ON findings")

    op.execute("REVOKE SELECT ON kb_records FROM app_worker")
    op.execute("REVOKE SELECT, INSERT ON finding_evidences FROM app_worker")
    op.execute("REVOKE SELECT, INSERT ON findings FROM app_worker")

    op.drop_constraint(
        op.f("ck_execution_steps_execution_status"),
        "execution_steps",
        type_="check",
    )
    op.drop_constraint(
        op.f("ck_execution_steps_gate_decision"),
        "execution_steps",
        type_="check",
    )
    for name in ("tool_version", "gate_reason", "execution_status", "gate_decision"):
        op.drop_column("execution_steps", name)

    op.execute(
        "UPDATE tool_registry SET required_validation_capability='none' "
        "WHERE tool_id='http_fetch'"
    )
    op.drop_constraint(
        op.f("ck_tool_registry_required_validation_capability"),
        "tool_registry",
        type_="check",
    )
    op.drop_column("tool_registry", "required_validation_capability")
