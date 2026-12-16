"""証拠ペイロードのマスキング（HTTP・DB 非依存の純粋関数）。"""

from __future__ import annotations

import base64
import binascii
import math
import re
from typing import Any

from app.services.event_metadata import DENIED_KEY_PARTS

REDACTED = "[REDACTED]"
DEFAULT_MAX_DEPTH = 20
# マスキングの再帰と入力検証の双方に効く安全上限。
ABSOLUTE_MAX_DEPTH = 500

# DENIED_KEY_PARTS（11 語）に、証拠で頻出する 4 語を追加する。
# 既存定義は event_metadata 側を正とし、ここでは複製しない。
_EXTRA_KEY_PARTS: tuple[str, ...] = (
    "setcookie",
    "xapikey",
    "privatekey",
    "session",
)


def _normalize_key(key: str) -> str:
    """キー比較用の正規化。小文字化し、区切り記号を除去する。"""
    return key.lower().replace("-", "").replace("_", "")


_SECRET_KEY_PARTS: tuple[str, ...] = tuple(
    _normalize_key(part) for part in (*DENIED_KEY_PARTS, *_EXTRA_KEY_PARTS)
)

# 秘密情報。1 つでも一致したら値全体を置換する。Basic は別関数で判定する。
_SECRET_VALUE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@", re.IGNORECASE),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{10,}\b"),
)

_BASIC_PATTERN = re.compile(r"\bBasic\s+([A-Za-z0-9+/]+={0,2})", re.IGNORECASE)

# PII。一致した部分だけを置換する。
# 電話は中間グループを 3〜4 桁に固定し、`03-12-2026` のような日付を避ける。
# 先頭 0 の国内形式と + 始まりの国際形式のみを対象とする。
_PII_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    re.compile(
        r"(?<![\d-])(?:0\d{1,4}[- ]\d{3,4}[- ]\d{3,4}"
        r"|\+\d{1,3}[- ]\d{1,4}[- ]\d{3,4}[- ]\d{3,4})(?![\d-])"
    ),
)


class MaskedPayload(dict):
    """マスキング結果。深さ上限で打ち切ったかを属性で保持する。

    dict として比較・JSON 化できるため、公開シグネチャを変えずに
    Stage 8b の integrity_meta へ truncated_depth を渡せる。
    属性は ``dict(masked)`` で失われるので、8b では属性を読んでから
    必要に応じて通常の辞書へ変換する。
    """

    truncated_depth: bool = False


def _is_secret_key(key: str) -> bool:
    normalized = _normalize_key(key)
    return any(part in normalized for part in _SECRET_KEY_PARTS)


def _is_basic_credential(value: str) -> bool:
    """Basic 認証情報かを判定する。

    Base64 として妥当であるだけでは一般語（authentication 等）と区別できない。
    復号結果に `:` を含むか（= user:password 形式か）まで確認する。
    """
    for match in _BASIC_PATTERN.finditer(value):
        token = match.group(1)
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        if b":" in decoded:
            return True
    return False


def _has_secret(value: str) -> bool:
    if _is_basic_credential(value):
        return True
    return any(pattern.search(value) for pattern in _SECRET_VALUE_PATTERNS)


def _mask_string(value: str, counter: list[int]) -> str:
    if _has_secret(value):
        counter[0] += 1
        return REDACTED
    masked = value
    for pattern in _PII_PATTERNS:
        masked, replaced = pattern.subn(REDACTED, masked)
        counter[0] += replaced
    return masked


def _validate_json(root: Any) -> None:
    """JSON 互換データかを反復走査で検証する。

    再帰を使わないため RecursionError にならない。深さは
    ``ABSOLUTE_MAX_DEPTH`` で打ち切って拒否する。マスキングより先に
    全体を検証するので、失敗時に部分結果は返らない。
    """
    stack: list[tuple[Any, str, int]] = [(root, "$", 0)]
    while stack:
        value, path, depth = stack.pop()
        if depth > ABSOLUTE_MAX_DEPTH:
            raise ValueError(
                f"input too deep at {path} (limit {ABSOLUTE_MAX_DEPTH})"
            )
        if isinstance(value, dict):
            for key, item in value.items():
                if not isinstance(key, str):
                    raise TypeError(
                        f"non-string dict key at {path}: {type(key).__name__}"
                    )
                stack.append((item, f"{path}.{key}", depth + 1))
            continue
        if isinstance(value, list):
            for index, item in enumerate(value):
                stack.append((item, f"{path}[{index}]", depth + 1))
            continue
        if value is None or isinstance(value, (str, bool)):
            continue
        if isinstance(value, int):
            continue
        if isinstance(value, float):
            if not math.isfinite(value):
                raise ValueError(f"non-finite float at {path}")
            continue
        raise TypeError(f"unsupported type at {path}: {type(value).__name__}")


def _assign(parent: dict[str, Any] | list[Any], key: Any, value: Any) -> None:
    parent[key] = value


def _mask_tree(
    root: dict[str, Any],
    max_depth: int,
    counter: list[int],
    truncated: list[bool],
) -> MaskedPayload:
    """反復で木を走査してマスキングする。再帰上限に依存しない。

    深さ判定をキー判定より先に行う。上限超過の部分木は全体置換し、
    子を積まないため、その配下の秘密情報は出力に残らない。
    """
    result = MaskedPayload()
    # (親コンテナ, キーまたは添字, 値, 深さ, キー判定用の名前)
    stack: list[tuple[Any, Any, Any, int, str]] = []
    for key, value in reversed(list(root.items())):
        stack.append((result, key, value, 1, key))

    while stack:
        parent, key, value, depth, key_rule = stack.pop()

        if depth > max_depth:
            if value != REDACTED:
                counter[0] += 1
            truncated[0] = True
            _assign(parent, key, REDACTED)
            continue
        if _is_secret_key(key_rule):
            if value != REDACTED:
                counter[0] += 1
            _assign(parent, key, REDACTED)
            continue
        if isinstance(value, dict):
            child: dict[str, Any] = {}
            _assign(parent, key, child)
            for child_key, child_value in reversed(list(value.items())):
                stack.append(
                    (child, child_key, child_value, depth + 1, child_key)
                )
            continue
        if isinstance(value, list):
            items: list[Any] = [None] * len(value)
            _assign(parent, key, items)
            for index in range(len(value) - 1, -1, -1):
                stack.append((items, index, value[index], depth + 1, ""))
            continue
        if isinstance(value, str):
            _assign(parent, key, _mask_string(value, counter))
            continue
        _assign(parent, key, value)

    return result


def mask_evidence_payload(
    payload: dict[str, Any],
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
) -> tuple[dict[str, Any], int]:
    """証拠ペイロードをマスキングし、(結果, 置換件数) を返す。

    深さ上限を超えた部分木は、キー名に関わらず安全側に倒して全体置換し、
    結果の ``truncated_depth`` を真にする。走査は反復で行うため再帰上限に
    依存しない。``truncated_depth`` は入力が持つ場合に引き継ぐ。上限内で
    のみキー名判定を行い、秘密情報関連キーは値を全体置換する。文字列値は
    秘密情報パターンで全体置換、PII パターンで部分置換する。

    入力は JSON 互換（dict / list / str / int / float / bool / None、
    キーは文字列、有限の float）に限る。全体を先に検証するため、検証失敗
    時に部分的な結果は返らない。入力は変更しない。同じ入力に対して同じ
    結果を返し、結果へ再適用しても変化しない（冪等）。

    Args:
        payload: マスキング対象の辞書。
        max_depth: 走査の深さ上限。0 以上 ``ABSOLUTE_MAX_DEPTH`` 以下。

    Returns:
        (マスキング済み辞書, 置換件数)。辞書は ``MaskedPayload`` で、
        ``truncated_depth`` 属性に打ち切り有無を持つ。入力が
        ``truncated_depth`` を持つ場合は真を継承する。

    Raises:
        TypeError: payload が辞書でない、max_depth が整数でない、
            または JSON 非互換の型（tuple / bytes / set / 非文字列キー）を含む。
        ValueError: max_depth が負か上限超過、NaN / Infinity を含む、
            または入力の深さが ``ABSOLUTE_MAX_DEPTH`` を超える。
    """
    if not isinstance(payload, dict):
        raise TypeError("payload must be a dict")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        raise TypeError("max_depth must be an int")
    if max_depth < 0:
        raise ValueError("max_depth must be >= 0")
    if max_depth > ABSOLUTE_MAX_DEPTH:
        raise ValueError(f"max_depth must be <= {ABSOLUTE_MAX_DEPTH}")

    _validate_json(payload)

    inherited = bool(getattr(payload, "truncated_depth", False))
    counter = [0]
    truncated = [False]
    masked = _mask_tree(payload, max_depth, counter, truncated)
    masked.truncated_depth = truncated[0] or inherited
    return masked, counter[0]
