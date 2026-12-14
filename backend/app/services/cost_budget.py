"""Assessment の budget JSONB からコスト上限を取り出す純粋関数。

`budget["cost"]` が JSON number 相当（bool を除く int / float）のときだけ採用し、
それ以外は既定値へ落とす。例外は外部へ漏らさない。
"""

from __future__ import annotations

from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Final

DEFAULT_COST_BUDGET: Final[int] = 100
INTEGER_MAX: Final[int] = 2_147_483_647
SOURCE_ASSESSMENT: Final[str] = "assessment"
SOURCE_DEFAULT: Final[str] = "default"

_MAX_PLUS_HALF: Final[Decimal] = Decimal(INTEGER_MAX) + Decimal("0.5")


def _fallback() -> tuple[int, str, bool]:
    return DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False


def resolve_cost_budget(budget: Any) -> tuple[int, str, bool]:
    """(値, 由来, クランプ有無) を返す。全入力で例外を投げない。"""
    if not isinstance(budget, dict):
        return _fallback()
    if "cost" not in budget:
        return _fallback()

    raw = budget["cost"]
    # bool は int の派生なので先に弾く。JSON の true/false を 1/0 にしない。
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return _fallback()

    try:
        value = Decimal(str(raw))
    except (InvalidOperation, ValueError, TypeError, OverflowError):
        return _fallback()

    if not value.is_finite():
        return _fallback()

    if value < 0:
        return 0, SOURCE_ASSESSMENT, False

    # 2**31 近傍より十分大きい領域は quantize の精度制約を踏むため先にクランプ。
    if value >= _MAX_PLUS_HALF:
        return INTEGER_MAX, SOURCE_ASSESSMENT, True

    try:
        rounded = int(value.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    except (InvalidOperation, ValueError, OverflowError):
        return _fallback()

    return rounded, SOURCE_ASSESSMENT, False
