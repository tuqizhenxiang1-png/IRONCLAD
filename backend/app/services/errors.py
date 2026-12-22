"""サービス層の例外。API 層の例外設計とは独立させる。"""

from __future__ import annotations


class ScanJobServiceError(Exception):
    """サービス層の基底例外。"""


class InvalidTargetUrlError(ScanJobServiceError):
    """URL の形式が不正。"""


class ScopeViolationError(ScanJobServiceError):
    """対象が scope の許可範囲外。"""


class InvalidProfileError(ScanJobServiceError):
    """未定義のプロファイル。"""


class HostQuarantinedError(ScanJobServiceError):
    """対象ホストが隔離中。"""


class HostLockTimeoutError(ScanJobServiceError):
    """ホストロックの取得がタイムアウト。"""


class JobNotFoundError(ScanJobServiceError):
    """ジョブが存在しない。"""


class InvalidTransitionError(ScanJobServiceError):
    """状態遷移が不正、または状態が既に変化している。"""


class FenceMismatchError(ScanJobServiceError):
    """fencing token 不一致。古い世代の書き込み。"""


class LeaseOwnerMismatchError(ScanJobServiceError):
    """リース所有者不一致。"""


class LeaseExpiredError(ScanJobServiceError):
    """リース期限切れ。"""


class ProgressRegressionError(ScanJobServiceError):
    """進捗の後退、または範囲外。"""


class InvalidEventMetadataError(ScanJobServiceError):
    """イベント metadata が仕様に合わない。"""


class TransactionBoundaryError(ScanJobServiceError):
    """トランザクション所有の指定が矛盾している。"""

class InvalidWorkerIdError(ScanJobServiceError):
    """worker_id の形式が不正。"""


class InvalidLeaseTtlError(ScanJobServiceError):
    """リース TTL の型または範囲が不正。"""


class HostNotQuarantinedError(ScanJobServiceError):
    """対象ホストが隔離されていない。"""


class InvalidReleaseInputError(ScanJobServiceError):
    """解除の入力（理由・operator_id）が不正。"""


class TargetResolutionError(ScanJobServiceError):
    """ホスト名の名前解決に失敗した。"""


class StopLockTimeoutError(ScanJobServiceError):
    """全体停止スイッチのロック取得がタイムアウトした。"""


class ReevaluationLinkError(ValueError):
    """再評価 Finding の関連付けが不正。"""


class ReevaluationNotFoundError(Exception):
    """対象の再評価が見つからない（不存在・親子不一致・他組織）。"""


class StepNotReevaluableError(Exception):
    """対象ステップが再評価できない状態。"""


class ActiveReevaluationExistsError(Exception):
    """同一ステップに active な再評価が既に存在する。"""


class ReevaluationLimitReachedError(Exception):
    """reevaluation_seq の上限に達した。"""


class ReevaluationSeqConflictError(Exception):
    """reevaluation_seq の採番が衝突した。"""


class ReevaluationNotCancellableError(Exception):
    """終端状態のためキャンセルできない。"""


class ReevaluationRunningError(Exception):
    """実行中のためキャンセルできない。"""
