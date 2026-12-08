"""スコープのスナップショット。

内部データも不変（tuple）にする。`frozen=True` だけでは list の破壊的変更を防げないため。
`to_json_dict()` は JSONB 用に list/dict へ変換した新しい値を返す。

`allow_localhost` / `allow_private` の既定は True（旧実装と同じ「allowed_cidrs に
あれば許可」を維持する）。False にすると loopback / private 規則が有効になる。
"""

from __future__ import annotations

import ipaddress
import json
from typing import Annotated, Any, Final

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator

from app.services.errors import ScopeViolationError
from app.services.ip_policy import IpReason, judge_ip
from app.services.target_normalizer import normalize_host, normalize_path, path_matches

_ALLOWED_METHODS: Final[frozenset[str]] = frozenset({"GET", "HEAD"})

Port = Annotated[StrictInt, Field(ge=1, le=65535)]
PositiveInt = Annotated[StrictInt, Field(gt=0)]
NonNegativeInt = Annotated[StrictInt, Field(ge=0)]


class ScopeLimits(BaseModel):
    """スキャン時の制限。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    max_requests: PositiveInt
    max_depth: PositiveInt
    request_timeout_ms: PositiveInt
    total_timeout_ms: PositiveInt
    max_response_bytes: PositiveInt


def _reject_duplicates(values: tuple[Any, ...], label: str) -> None:
    if len(set(values)) != len(values):
        raise ValueError(f"{label} contains duplicates")


def _normalize_network(value: str) -> str:
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"invalid CIDR: {value}") from exc
    return str(network)


class ScopeSnapshot(BaseModel):
    """スキャン許可範囲の固定スナップショット。"""

    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_hosts: Annotated[tuple[str, ...], Field(min_length=1)]
    allowed_cidrs: Annotated[tuple[str, ...], Field(min_length=1)]
    allowed_ports: Annotated[tuple[Port, ...], Field(min_length=1)]
    allowed_paths: Annotated[tuple[str, ...], Field(min_length=1)]
    excluded_hosts: tuple[str, ...]
    excluded_cidrs: tuple[str, ...]
    excluded_paths: tuple[str, ...]
    allow_redirects: StrictBool
    max_redirects: NonNegativeInt
    allowed_methods: Annotated[tuple[str, ...], Field(min_length=1)]
    limits: ScopeLimits
    allow_localhost: StrictBool = True
    allow_private: StrictBool = True

    @field_validator("allowed_hosts", "excluded_hosts")
    @classmethod
    def _check_hosts(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(normalize_host(value) for value in values)
        _reject_duplicates(normalized, "hosts")
        return normalized

    @field_validator("allowed_cidrs", "excluded_cidrs")
    @classmethod
    def _check_cidrs(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(_normalize_network(value) for value in values)
        _reject_duplicates(normalized, "cidrs")
        return normalized

    @field_validator("allowed_ports")
    @classmethod
    def _check_ports(cls, values: tuple[int, ...]) -> tuple[int, ...]:
        _reject_duplicates(values, "ports")
        return values

    @field_validator("allowed_paths", "excluded_paths")
    @classmethod
    def _check_paths(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        normalized = tuple(normalize_path(value) for value in values)
        _reject_duplicates(normalized, "paths")
        return normalized

    @field_validator("allowed_methods")
    @classmethod
    def _check_methods(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        upper = tuple(value.upper() for value in values)
        _reject_duplicates(upper, "methods")
        unknown = set(upper) - _ALLOWED_METHODS
        if unknown:
            raise ValueError(f"unsupported methods: {sorted(unknown)}")
        return upper

    def model_post_init(self, __context: object) -> None:
        overlap = set(self.allowed_hosts) & set(self.excluded_hosts)
        if overlap:
            raise ValueError(f"hosts both allowed and excluded: {sorted(overlap)}")

        allowed_networks = [ipaddress.ip_network(value) for value in self.allowed_cidrs]
        excluded_networks = [ipaddress.ip_network(value) for value in self.excluded_cidrs]
        for excluded in excluded_networks:
            for allowed in allowed_networks:
                if excluded == allowed:
                    raise ValueError(f"cidr both allowed and excluded: {excluded}")
                if excluded.supernet_of(allowed):
                    raise ValueError(
                        f"excluded cidr {excluded} contains allowed cidr {allowed}"
                    )

    def to_json_dict(self) -> dict[str, Any]:
        """JSONB に格納できる dict を返す。tuple は list になる。"""
        return json.loads(self.model_dump_json())

    def ensure_allowed(self, host: str, port: int, path: str) -> None:
        """対象が許可範囲に収まることを検証する。"""
        if host in self.excluded_hosts:
            raise ScopeViolationError(f"host excluded: {host}")

        if host not in self.allowed_hosts:
            try:
                ipaddress.ip_address(host)
            except ValueError:
                raise ScopeViolationError(f"host not allowed: {host}") from None

            decision = judge_ip(
                host,
                excluded_cidrs=self.excluded_cidrs,
                allowed_cidrs=self.allowed_cidrs,
                allow_localhost=self.allow_localhost,
                allow_private=self.allow_private,
            )
            if not decision.allowed:
                if decision.reason is IpReason.EXCLUDED_CIDR:
                    raise ScopeViolationError(f"address excluded: {host}")
                raise ScopeViolationError(
                    f"address not allowed: {host} ({decision.reason})"
                )

        if port not in self.allowed_ports:
            raise ScopeViolationError(f"port not allowed: {port}")

        if any(path_matches(path, prefix) for prefix in self.excluded_paths):
            raise ScopeViolationError(f"path excluded: {path}")
        if not any(path_matches(path, prefix) for prefix in self.allowed_paths):
            raise ScopeViolationError(f"path not allowed: {path}")
