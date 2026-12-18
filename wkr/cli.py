"""Command line entry for wechat-key-reader."""

from __future__ import annotations

import argparse
import json
import logging
import shutil
import sys
from pathlib import Path
from typing import Any

from . import keys as keymod
from .crypto import (
    account_state_dir,
    collect_db_files,
    default_state_root,
    discover_accounts,
    load_key_file,
    resolve_account,
    verify_cached_keys,
)
from .keys import ensure_keys, load_passphrase
from .store import Store, parse_time_range


def _setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )


def _account_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--account", default="", help="账号目录名或 wxid 片段（多账号时指定）")
    p.add_argument("--account-dir", default="", help="直接指定 xwechat_files/<wxid> 或 db_storage 路径")
    p.add_argument("--state-dir", default="", help="密钥/缓存目录（默认 ~/.chatatlas/accounts/<账号>）")
    p.add_argument("--pid", type=int, default=0, help="指定微信进程 PID（多开时使用）")
    p.add_argument("--verbose", action="store_true", help="输出调试日志")


def _resolve_ctx(args: argparse.Namespace) -> tuple[Path, Path]:
    acct = resolve_account(args.account_dir, args.account)
    if not acct:
        avail = discover_accounts()
        hint = "可用账号：" + ", ".join(a["account_id"] for a in avail) if avail else "未发现本机微信 4.x 账号目录"
        raise RuntimeError(
            f"未找到微信 4.x 账号目录（{hint}）。可用 --account-dir 手动指定 xwechat_files/<wxid>。"
        )
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else account_state_dir(acct)
    return acct, state_dir


def _load_keys_for_query(args: argparse.Namespace) -> tuple[Path, Path, dict[str, Any]]:
    acct, state_dir = _resolve_ctx(args)
    res = ensure_keys(
        acct, state_dir, capture=False,
        target_pid=args.pid if getattr(args, "pid", 0) else None,
    )
    if not res["complete"]:
        print(
            f"[warn] 已解锁 {res['matched']}/{res['total']} 个数据库；缺失: {', '.join(res['missing'][:5])}"
            + (" ..." if len(res["missing"]) > 5 else "")
            + "。需要全部解锁请运行 setup。",
            file=sys.stderr,
        )
    return acct, state_dir, res


# ------------------------------------------------------------
# check
# ------------------------------------------------------------

def cmd_check(args: argparse.Namespace) -> int:
    import platform

    accounts = discover_accounts()
    acct = resolve_account(args.account_dir, args.account)
    state_dir = Path(args.state_dir).expanduser() if args.state_dir else (
        account_state_dir(acct) if acct else default_state_root()
    )
    info: dict[str, Any] = {
        "platform": sys.platform,
        "arch": platform.machine(),
        "state_dir": str(state_dir),
        "accounts": accounts,
        "selected_account": str(acct) if acct else "",
        "passphrase_cached": load_passphrase(state_dir) is not None,
        "keys_cached": (state_dir / "keys.json").is_file(),
    }
    if sys.platform.startswith("linux"):
        info["wechat_pids"] = [pid for pid, _ in keymod._linux_find_wechat_pids()]
        info["ptrace_scope"] = keymod.read_ptrace_scope()
        info["gdb"] = shutil.which("gdb") or ""
        info["lldb"] = shutil.which("lldb") or ""
    elif sys.platform == "darwin":
        info["wechat_pids"] = keymod._macos_find_wechat_pids()
        info["lldb"] = shutil.which("lldb") or ""
        info["codesign"] = shutil.which("codesign") or ""
        app = Path("/Applications/WeChat.app")
        info["wechat_app_exists"] = app.exists()
    elif sys.platform == "win32":
        try:
            info["wechat_pids"] = [pid for pid, _ in keymod._win_get_weixin_pids()]
        except Exception:
            info["wechat_pids"] = []
    if acct:
        try:
            db_files, _ = collect_db_files(str(acct / "db_storage"))
            cached = verify_cached_keys(load_key_file(state_dir / "keys.json"), db_files)
            info["db_total"] = len(db_files)
            info["db_keys_valid"] = len(cached)
        except Exception as exc:
            info["key_error"] = str(exc)
    print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


# ------------------------------------------------------------
# setup
# ------------------------------------------------------------

def cmd_setup(args: argparse.Namespace) -> int:
    acct, state_dir = _resolve_ctx(args)
    print(f"[info] 账号目录: {acct}")
    print(f"[info] 状态目录: {state_dir}")
    res = ensure_keys(
        acct, state_dir, capture=True,
        target_pid=args.pid if args.pid else None,
        timeout=max(10, int(args.timeout)),
    )
    print(
        f"[ok] 已解锁 {res['matched']}/{res['total']} 个数据库 "
        f"(source={res['source']})，密钥已保存（0600）。"
    )
    if not res["complete"]:
        print(
            f"[warn] 缺失未打开/辅助数据库密钥: {', '.join(res['missing'][:10])}"
            + (" ..." if len(res["missing"]) > 10 else ""),
            file=sys.stderr,
        )
    if res["source"] in ("pbkdf2_passphrase", "macos_lldb_pbkdf2", "linux_debugger_pbkdf2"):
        print("[ok] 已缓存 passphrase，后续新增 message 分片可离线解锁；日常查询无需 sudo/调试器。")
    else:
        print("[info] 仅缓存了当前数据库密钥；新增 message 分片后需要重跑 setup。")
    return 0


# ------------------------------------------------------------
# contacts
# ------------------------------------------------------------

def cmd_contacts(args: argparse.Namespace) -> int:
    acct, state_dir, res = _load_keys_for_query(args)
    store = Store(acct, res["keys"], state_dir)
    contacts = store.list_contacts(args.query, limit=args.limit)
    if args.json:
        print(json.dumps(contacts, ensure_ascii=False, indent=2))
        return 0
    print(f"共 {len(contacts)} 个联系人/群聊  (账号: {acct.name})")
    print(f"{'wxid/username':<34} {'显示名':<24} {'备注':<16} {'微信号':<16} 类型")
    for c in contacts:
        print(
            f"{c['username']:<34} {c['display_name'][:24]:<24} {c['remark'][:16]:<16} "
            f"{c['alias'][:16]:<16} {'群聊' if c['is_group'] else '联系人'}"
        )
    return 0


# ------------------------------------------------------------
# messages
# ------------------------------------------------------------

def cmd_messages(args: argparse.Namespace) -> int:
    acct, state_dir, res = _load_keys_for_query(args)
    store = Store(acct, res["keys"], state_dir)
    try:
        chat_id, display = store.resolve_contact(args.contact)
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    try:
        start_ts, end_ts = parse_time_range(args.start, args.end)
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    try:
        messages = store.get_messages(
            chat_id, limit=args.limit, offset=args.offset,
            msg_type=args.type, start_ts=start_ts, end_ts=end_ts,
        )
    except ValueError as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"chat_id": chat_id, "name": display, "messages": messages}, ensure_ascii=False, indent=2))
        return 0
    print(f"会话: {display} ({chat_id})  共返回 {len(messages)} 条")
    print("-" * 80)
    for m in messages:
        sender = m.get("sender") or "(未知)"
        text = m.get("text", "")
        print(f"{m['time']}  {sender}: {text}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="chatatlas",
        description="微信 4.x 只读工具：三平台一次性取密钥，用密钥查联系人和聊天记录（不解密图片/视频内容）",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="查看平台、账号目录、运行中的微信进程和密钥缓存状态")
    _account_args(p_check)
    p_check.set_defaults(func=cmd_check)

    p_setup = sub.add_parser("setup", help="一次性获取并缓存数据库密钥（Windows/macOS/Linux 自动选择方案）")
    _account_args(p_setup)
    p_setup.add_argument("--timeout", type=int, default=180, help="调试器抓 passphrase 等待秒数（默认 180）")
    p_setup.set_defaults(func=cmd_setup)

    p_contacts = sub.add_parser("contacts", help="列出/搜索联系人（默认取最近活跃账号）")
    _account_args(p_contacts)
    p_contacts.add_argument("query", nargs="?", default="", help="按 wxid/昵称/备注/微信号过滤")
    p_contacts.add_argument("--limit", type=int, default=50, help="返回数量（默认 50）")
    p_contacts.add_argument("--json", action="store_true", help="JSON 输出")
    p_contacts.set_defaults(func=cmd_contacts)

    p_msgs = sub.add_parser("messages", help="查询某个联系人或群聊的聊天记录")
    _account_args(p_msgs)
    p_msgs.add_argument("contact", help="联系人昵称/备注/微信号/wxid 或群名")
    p_msgs.add_argument("--limit", type=int, default=50, help="返回条数（默认 50）")
    p_msgs.add_argument("--offset", type=int, default=0, help="跳过条数（分页）")
    p_msgs.add_argument("--type", default="", help="类型过滤: text/image/video/voice/file/link/appmsg 等")
    p_msgs.add_argument("--start", default="", help="开始时间 YYYY-MM-DD[ HH:MM[:SS]]")
    p_msgs.add_argument("--end", default="", help="结束时间 YYYY-MM-DD[ HH:MM[:SS]]")
    p_msgs.add_argument("--json", action="store_true", help="JSON 输出")
    p_msgs.set_defaults(func=cmd_messages)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    _setup_logging(getattr(args, "verbose", False))
    try:
        return int(args.func(args))
    except Exception as exc:
        print(f"[error] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
