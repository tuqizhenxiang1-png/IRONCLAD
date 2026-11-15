"""全モデルの共通 Base。

Alembic の target_metadata はこの metadata を参照する。
制約名を決定的にするため命名規則を固定する。
"""

from __future__ import annotations

from typing import Final

from sqlalchemy import MetaData
from sqlalchemy.orm import DeclarativeBase

NAMING_CONVENTION: Final[dict[str, str]] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """全モデルの基底クラス。ここ以外で Base を作らない。"""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)