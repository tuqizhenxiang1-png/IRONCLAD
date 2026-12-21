"""revoke standard role privileges on public schema

Revision ID: a2c3d4e5f6b7
Revises: f1a2b3c4d5e6
Create Date: 2026-12-22
"""

from __future__ import annotations

from typing import Union

from alembic import op

revision: str = "a2c3d4e5f6b7"
down_revision: Union[str, None] = "f1a2b3c4d5e6"
branch_labels: Union[str, tuple[str, ...], None] = None
depends_on: Union[str, tuple[str, ...], None] = None

_ROLES = "anon, authenticated, service_role"
_PRIVS = "TRUNCATE, REFERENCES, TRIGGER, MAINTAIN"


def upgrade() -> None:
    op.execute(f"REVOKE {_PRIVS} ON ALL TABLES IN SCHEMA public FROM {_ROLES}")
    op.execute(
        "ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public "
        f"REVOKE {_PRIVS} ON TABLES FROM {_ROLES}"
    )


def downgrade() -> None:
    op.execute(
        "ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public "
        f"GRANT {_PRIVS} ON TABLES TO {_ROLES}"
    )
    op.execute(f"GRANT {_PRIVS} ON ALL TABLES IN SCHEMA public TO {_ROLES}")
