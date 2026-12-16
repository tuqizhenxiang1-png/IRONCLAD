"""Validation capability の決定論的導出。

[意味] achieved_capability は「実行時に到達しうる検証水準」であり、脆弱性の
検証成功を意味しない。Finding の confirmed 判定とは独立に扱う。

granted は assessment の mode と autonomy_level の積で決まり、achieved は
granted と tool の required_validation_capability の積で決まる。
"""

from __future__ import annotations

from enum import StrEnum

_ORDER: tuple[str, str, str] = ("none", "passive", "active")

GRANT_LEVEL: dict[str, int] = {"none": 0, "passive": 1, "active": 2}

_MODE_LEVEL: dict[str, int] = {"monitor": 0, "validate": 1, "attack": 2}
_AUTONOMY_LEVEL: dict[str, int] = {"Lv0": 0, "Lv1": 1, "Lv2": 2, "Lv3": 2}


class Capability(StrEnum):
    NONE = "none"
    PASSIVE = "passive"
    ACTIVE = "active"


def granted_capability_for(mode: str | None, autonomy_level: str | None) -> str:
    """assessment の付与能力。未知値は none として扱う。"""
    level = min(
        _MODE_LEVEL.get(mode or "", 0),
        _AUTONOMY_LEVEL.get(autonomy_level or "", 0),
    )
    return _ORDER[level]


def achieved_capability_for(granted: str | None, required: str | None) -> str:
    """ステップの到達能力。付与と要求の積。"""
    level = min(
        GRANT_LEVEL.get(granted or Capability.NONE, 0),
        GRANT_LEVEL.get(required or Capability.NONE, 0),
    )
    return _ORDER[level]
