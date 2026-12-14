"""seed tool_registry: http_fetch

既存行がある場合は期待値と一致することを検証し、相違すれば失敗させる。
downgrade は execution_steps の RESTRICT 参照を考慮して行を残す。
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "t4f0a3b7c2d5"
down_revision = "s3e9f2a6b1c4"
branch_labels = None
depends_on = None

TOOL_ID = "http_fetch"

_INSERT = sa.text(
    """
    INSERT INTO tool_registry (
        tool_id, name, version, operation_tier,
        input_schema, output_schema, timeout_ms, retry_max,
        idempotent, resource_limits, risk_notes, enabled, llm_visible
    ) VALUES (
        :tool_id, :name, :version, :tier,
        CAST(:in_schema AS jsonb), CAST(:out_schema AS jsonb), :timeout, :retry,
        :idempotent, CAST(:limits AS jsonb), :risk, true, true
    )
    ON CONFLICT (tool_id) DO NOTHING
    """
).bindparams(
    tool_id=TOOL_ID,
    name="HTTP fetch",
    version="1",
    tier=1,
    in_schema='{"type":"object","required":["method","host","port","path"]}',
    out_schema='{"type":"object","properties":{"status_code":{"type":"integer"}}}',
    timeout=30000,
    retry=0,
    idempotent=True,
    limits='{"max_requests":100}',
    risk="読み取り専用。リダイレクトはスコープ再判定済み",
)

_VERIFY = sa.text(
    """
    DO $$
    DECLARE actual record;
    BEGIN
        SELECT operation_tier, timeout_ms, enabled, llm_visible INTO actual
          FROM tool_registry WHERE tool_id = 'http_fetch';
        IF actual IS NULL THEN
            RAISE EXCEPTION 'seed row http_fetch missing';
        END IF;
        IF actual.operation_tier <> 1
           OR actual.timeout_ms <> 30000
           OR actual.enabled IS DISTINCT FROM true
           OR actual.llm_visible IS DISTINCT FROM true THEN
            RAISE EXCEPTION 'tool_registry row http_fetch differs from expected';
        END IF;
    END $$;
    """
)


def upgrade() -> None:
    op.execute(_INSERT)
    op.execute(_VERIFY)


def downgrade() -> None:
    # execution_steps.tool_id が ON DELETE RESTRICT で参照し得るため行は残す
    pass
