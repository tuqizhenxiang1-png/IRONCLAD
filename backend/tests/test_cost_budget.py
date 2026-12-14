from __future__ import annotations

from decimal import Decimal

import pytest

from app.services.cost_budget import (
    DEFAULT_COST_BUDGET,
    INTEGER_MAX,
    SOURCE_ASSESSMENT,
    SOURCE_DEFAULT,
    resolve_cost_budget,
)
from app.services.scope_snapshot import ScopeSnapshot


@pytest.mark.parametrize(
    ("budget", "expected"),
    [
        ({"cost": 0.4}, (0, SOURCE_ASSESSMENT, False)),
        ({"cost": 0.5}, (1, SOURCE_ASSESSMENT, False)),
        ({"cost": 0.6}, (1, SOURCE_ASSESSMENT, False)),
        ({"cost": 0}, (0, SOURCE_ASSESSMENT, False)),
        ({"cost": -5}, (0, SOURCE_ASSESSMENT, False)),
        ({"cost": -0.5}, (0, SOURCE_ASSESSMENT, False)),
        ({"cost": 100}, (100, SOURCE_ASSESSMENT, False)),
        ({"cost": True}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": False}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": "100"}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": None}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": [1]}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": {"v": 1}}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": float("nan")}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": float("inf")}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"cost": float("-inf")}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ({"other": 1}, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        (None, (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ([], (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
        ("x", (DEFAULT_COST_BUDGET, SOURCE_DEFAULT, False)),
    ],
)
def test_resolve_cost_budget(budget, expected):
    assert resolve_cost_budget(budget) == expected


@pytest.mark.parametrize(
    ("budget", "expected"),
    [
        ({"cost": INTEGER_MAX}, (INTEGER_MAX, SOURCE_ASSESSMENT, False)),
        ({"cost": INTEGER_MAX - 1}, (INTEGER_MAX - 1, SOURCE_ASSESSMENT, False)),
        ({"cost": INTEGER_MAX + 0.4}, (INTEGER_MAX, SOURCE_ASSESSMENT, False)),
        ({"cost": INTEGER_MAX + 0.5}, (INTEGER_MAX, SOURCE_ASSESSMENT, True)),
        ({"cost": INTEGER_MAX + 1}, (INTEGER_MAX, SOURCE_ASSESSMENT, True)),
        ({"cost": 2**63}, (INTEGER_MAX, SOURCE_ASSESSMENT, True)),
        ({"cost": 10**30}, (INTEGER_MAX, SOURCE_ASSESSMENT, True)),
        ({"cost": 10**100}, (INTEGER_MAX, SOURCE_ASSESSMENT, True)),
    ],
)
def test_integer_boundary_and_overflow(budget, expected):
    assert resolve_cost_budget(budget) == expected


def test_never_raises():
    weird = [object(), b"1", (), {1, 2}, {"cost": object()}, {"cost": Decimal("1")}]
    for value in weird:
        result = resolve_cost_budget(value)
        assert isinstance(result, tuple) and len(result) == 3
        assert isinstance(result[0], int) and isinstance(result[1], str)
        assert isinstance(result[2], bool)


def test_allowed_operations_defaults_to_empty_tuple():
    assert ScopeSnapshot.model_fields["allowed_operations"].default == ()


def test_extra_still_forbidden():
    assert ScopeSnapshot.model_config.get("extra") == "forbid"
