"""環境変数から読み込むアプリケーション設定。

秘密情報はここを経由してのみ参照し、ソースコードへ直書きしない。
"""

from __future__ import annotations

import uuid
from functools import lru_cache
from typing import Literal, Self

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

Environment = Literal["local", "staging", "production"]
LogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


class Settings(BaseSettings):
    """IRONCLAD の実行時設定。すべて `IRONCLAD_` プレフィックスの環境変数で上書き可能。"""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="IRONCLAD_",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "IRONCLAD API"
    app_version: str = "0.1.0"
    environment: Environment = "local"
    debug: bool = False
    docs_enabled: bool = True

    log_level: LogLevel = "INFO"

    host: str = "0.0.0.0"
    port: int = Field(default=8000, ge=1, le=65535)

    # カンマ区切りの許可オリジン。複合型を避けるため str で受け、property で分解する。
    allowed_origins: str = ""

    # --- Supabase PostgreSQL ---
    # 例: postgresql://postgres.<ref>:<password>@<host>:5432/postgres
    # 空の場合は DB 未設定として扱い、ヘルスチェックは degraded を返す。
    supabase_db_url: str = ""

    # --- 環境ラベル ---
    # 接続先の取り違えを防ぐための表示用ラベル。prod は別プロジェクトを使う。
    # integration テストは dev 以外では実行しない（tests/conftest.py）。
    db_label: Literal["dev", "prod"] = "dev"
    # --- ロール別 DSN ---
    # 未設定なら supabase_db_url にフォールバックする（後方互換）。
    # app_web / app_worker は別ログインで接続し、RLS は session_user で区別する。
    web_database_url: str = ""
    worker_database_url: str = ""
    readonly_database_url: str = ""
    # Phase 0 は単一組織固定。未設定だと RLS 下で app_web が 1 行も扱えない。
    organization_id: uuid.UUID | None = None
    # Supabase は SSL 必須。ローカルのみ true -> false に落とせる。
    db_ssl_required: bool = True
    # Supavisor / pgbouncer 経由でも安全に動くよう既定で無効化する。
    db_statement_cache_size: int = Field(default=0, ge=0, le=1000)
    db_pool_size: int = Field(default=2, ge=1, le=20)
    db_max_overflow: int = Field(default=3, ge=0, le=20)
    db_pool_timeout: float = Field(default=5.0, gt=0, le=60)
    db_pool_recycle: int = Field(default=300, ge=0, le=3600)
    db_connect_timeout: float = Field(default=10.0, gt=0, le=60)
    db_health_timeout: float = Field(default=3.0, gt=0, le=30)

    @model_validator(mode="after")
    def _reject_debug_in_production(self) -> Self:
        """production では DEBUG を許可しない。不備は起動時に検知させる。"""
        if self.environment == "production" and self.debug:
            raise ValueError(
                "IRONCLAD_DEBUG must be false when IRONCLAD_ENVIRONMENT=production"
            )
        return self

    @property
    def cors_origins(self) -> list[str]:
        """`allowed_origins` を正規化したオリジン一覧。"""
        return [origin.strip() for origin in self.allowed_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @property
    def database_configured(self) -> bool:
        return bool(self.supabase_db_url.strip())

    @property
    def web_db_url(self) -> str:
        """Web 用 DSN。未設定なら共通 URL。"""
        return self.web_database_url.strip() or self.supabase_db_url.strip()

    @property
    def worker_db_url(self) -> str:
        """Worker 用 DSN。未設定なら共通 URL。"""
        return self.worker_database_url.strip() or self.supabase_db_url.strip()

    @property
    def readonly_db_url(self) -> str:
        """参照専用 DSN。未設定なら共通 URL。"""
        return self.readonly_database_url.strip() or self.supabase_db_url.strip()

    @property
    def organization_configured(self) -> bool:
        return self.organization_id is not None


@lru_cache
def get_settings() -> Settings:
    """プロセス内で共有される設定インスタンスを返す。"""
    return Settings()