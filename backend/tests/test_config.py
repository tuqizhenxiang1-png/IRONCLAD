"""設定バリデーションのテスト。"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.core.config import Settings


def test_production_with_debug_is_rejected() -> None:
    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None, environment="production", debug=True)

    assert "IRONCLAD_DEBUG" in str(exc_info.value)


def test_production_without_debug_is_accepted() -> None:
    settings = Settings(_env_file=None, environment="production", debug=False)

    assert settings.is_production is True


def test_local_with_debug_is_accepted() -> None:
    settings = Settings(_env_file=None, environment="local", debug=True)

    assert settings.debug is True


def test_app_creation_fails_fast_on_bad_production_config() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="production", debug=True)