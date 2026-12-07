"""隔離解除 CLI。

使い方:
  python -m app.worker.release_quarantine --list
  python -m app.worker.release_quarantine --host a.example.com --dry-run
  python -m app.worker.release_quarantine --host a.example.com \
      --reason "worker 停止を確認" --operator-id ops-1
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.database import create_migration_engine
from app.services.errors import HostNotQuarantinedError, ScanJobServiceError
from app.services.quarantine import (
    QuarantineInfo,
    inspect_host,
    list_quarantines,
    release_host,
)

MAX_LIST_LIMIT = 200
DEFAULT_LIST_LIMIT = 50


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ホストの隔離を解除する")
    parser.add_argument("--host", help="正規化前のホスト（ポート可）")
    parser.add_argument("--reason", help="解除理由")
    parser.add_argument(
        "--operator-id",
        help="操作者 ID。環境変数ではなく明示指定する",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="対象の有無・ジョブ状態・期限を表示して終了する",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="隔離中のホスト一覧を表示する",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIST_LIMIT,
        help=f"--list の最大件数（1〜{MAX_LIST_LIMIT}）",
    )
    return parser


def _validate_args(args: argparse.Namespace) -> None:
    """モードごとの必須引数を検証する。argparse では表現できない条件を担う。"""
    if args.list:
        if not 1 <= args.limit <= MAX_LIST_LIMIT:
            raise ValueError(f"--limit must be 1..{MAX_LIST_LIMIT}")
        return
    if not args.host:
        raise ValueError("--host is required (or use --list)")
    if args.dry_run:
        return
    if not args.reason:
        raise ValueError("--reason is required unless --dry-run or --list")
    if not args.operator_id:
        raise ValueError("--operator-id is required unless --dry-run or --list")


def _stamp(value: object) -> str:
    return "-" if value is None else value.isoformat()  # type: ignore[union-attr]


def _print_info(info: QuarantineInfo) -> None:
    print(f"host: {info.target_host}")
    print(f"quarantined_at: {_stamp(info.quarantined_at)}")
    print(f"expires_at: {_stamp(info.expires_at)}")
    print(f"reason: {info.reason}")
    print(f"job: {info.job_id}")
    print(f"status: {info.status}")
    print(f"lease_owner: {info.lease_owner or '-'}")
    print(f"lease_expires_at: {_stamp(info.lease_expires_at)}")


def _warn_active_lease(info: QuarantineInfo) -> None:
    """有効なリースがあれば警告する。解除はブロックしない。"""
    print("", file=sys.stderr)
    print("WARNING: the source job still holds an active lease.", file=sys.stderr)
    print(f"         lease_owner={info.lease_owner}", file=sys.stderr)
    print(f"         lease_expires_at={_stamp(info.lease_expires_at)}", file=sys.stderr)
    if info.status == "cancelling":
        print("         status is 'cancelling': the stop is not confirmed.", file=sys.stderr)
    print(
        "         Releasing now lets a new job overlap the old worker.",
        file=sys.stderr,
    )


async def _list(args: argparse.Namespace) -> int:
    engine = create_migration_engine(get_settings(), url=get_settings().readonly_db_url)
    try:
        async with AsyncSession(engine) as session:
            rows = await list_quarantines(session, limit=args.limit)
            for row in rows:
                print(
                    "\t".join(
                        [row[0], row[1], _stamp(row[2]), _stamp(row[3])]
                    )
                )
            print(f"total: {len(rows)}")
            await session.rollback()
    finally:
        await engine.dispose()
    return 0


async def _run(args: argparse.Namespace) -> int:
    if args.list:
        return await _list(args)

    settings = get_settings()
    engine = create_migration_engine(settings, url=settings.worker_db_url)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            try:
                info = await inspect_host(session, target_host=args.host)
            except HostNotQuarantinedError:
                print(f"not quarantined: {args.host}", file=sys.stderr)
                return 1

            _print_info(info)
            if info.lease_active:
                _warn_active_lease(info)

            if args.dry_run:
                print("dry-run: no changes made")
                await session.rollback()
                return 0

            try:
                job_id = await release_host(
                    session,
                    target_host=info.target_host,
                    release_reason=args.reason,
                    operator_id=args.operator_id,
                    commit=False,
                )
            except ScanJobServiceError:
                await session.rollback()
                raise
            await session.commit()
    except ScanJobServiceError as exc:
        print(f"failed: {exc}", file=sys.stderr)
        return 2
    finally:
        await engine.dispose()

    print(f"released: {info.target_host} (job {job_id})")
    return 0


def main() -> int:
    args = _parser().parse_args()
    try:
        _validate_args(args)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return asyncio.run(_run(args))


if __name__ == "__main__":
    raise SystemExit(main())
