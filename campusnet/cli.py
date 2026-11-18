"""命令行入口：python run.py <命令>。"""

from __future__ import annotations

import argparse
import getpass
import logging
import sys
from pathlib import Path
from typing import Optional

from . import __version__
from .config import Config, ConfigError, default_home, load_config
from .logging_setup import close_logging, setup_logging
from .security import Credential, CredentialStore, prepare_home
from .service import (
    EXIT_CONFIG,
    EXIT_FAILURE,
    EXIT_OK,
    login_preview,
    probe_report,
    run_check,
    run_status,
)
from .tasks import TaskError, install_task, query_task, uninstall_task, DEFAULT_TASK_NAME

logger = logging.getLogger("campusnet")


def _add_common(parser: argparse.ArgumentParser, *, suppress_defaults: bool = False) -> None:
    """让 --home/--quiet 等既可放在子命令前，也可放在子命令后。"""
    default = argparse.SUPPRESS if suppress_defaults else None
    parser.add_argument(
        "--home",
        default=default,
        help="数据目录（默认 %%USERPROFILE%%\\.campusnet）",
    )
    parser.add_argument(
        "--portal",
        default=default,
        help="临时覆盖门户地址（默认读取配置）",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=argparse.SUPPRESS if suppress_defaults else False,
        help="输出 DEBUG 日志",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        default=argparse.SUPPRESS if suppress_defaults else False,
        help="控制台只显示 WARNING 及以上（文件日志不变）",
    )
    parser.add_argument(
        "--no-console",
        action="store_true",
        default=argparse.SUPPRESS if suppress_defaults else False,
        help="不向控制台输出（供 pythonw/计划任务使用）",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="校园网 Dr.COM 自动认证（Windows / 纯标准库）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "常用：\n"
            "  python run.py probe          探测在线/劫持/无网与真实门户\n"
            "  python run.py enroll         隐藏输入密码并用 DPAPI 保存\n"
            "  python run.py login --dry-run 预览登录请求（密码 ***）\n"
            "  python run.py login          手动巡检/登录\n"
            "  python run.py check          定时任务调用的巡检\n"
            "  python run.py install-task   安装每 6 分钟的计划任务\n"
            "  python run.py uninstall-task 删除计划任务\n"
            "  python run.py gui            打开图形控制台\n"
        ),
    )
    _add_common(parser)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    sub = parser.add_subparsers(dest="command", metavar="命令")

    def make(name: str, help_text: str) -> argparse.ArgumentParser:
        child = sub.add_parser(name, help=help_text, description=help_text)
        _add_common(child, suppress_defaults=True)
        return child

    make("gui", "打开图形控制台（tkinter）")
    make("probe", "打印在线/被劫持/无网状态与真实门户地址")
    make("enroll", "交互式输入密码，使用 DPAPI 加密保存（不回显）")
    make("forget", "删除本机保存的加密凭据")

    p_login = make("login", "执行一次登录（在线则跳过；支持 --dry-run）")
    p_login.add_argument("--dry-run", action="store_true", help="只打印将要发送的请求，不发送")

    p_check = make("check", "执行一次巡检（在线跳过；被劫持才登录）")
    p_check.add_argument("--dry-run", action="store_true", help="只打印将要发送的登录请求，不发送")

    make("status", "显示配置、凭据、节流状态")

    p_install = make("install-task", "安装 Windows 任务计划程序定时任务")
    p_install.add_argument("--task-name", default=DEFAULT_TASK_NAME, help="任务名")
    p_install.add_argument(
        "--interval-minutes",
        type=int,
        default=None,
        help="触发器周期（默认读取 config.ini 的 interval_minutes）",
    )
    p_install.add_argument("--run-now", action="store_true", help="安装后立即运行一次")
    p_install.add_argument(
        "--simple-fallback",
        action="store_true",
        help="XML 注册失败时才退回 /SC MINUTE（较弱，不含登录触发器）",
    )

    p_uninstall = make("uninstall-task", "删除 Windows 计划任务")
    p_uninstall.add_argument("--task-name", default=DEFAULT_TASK_NAME, help="任务名")

    p_task_status = make("task-status", "查询 Windows 计划任务状态")
    p_task_status.add_argument("--task-name", default=DEFAULT_TASK_NAME, help="任务名")

    return parser


def _bootstrap(args: argparse.Namespace) -> tuple[Optional[Config], logging.Logger]:
    home_value = getattr(args, "home", None)
    home = Path(home_value).expanduser() if home_value else default_home()
    try:
        home = home.resolve()
    except OSError:
        home = home.absolute()

    try:
        acl_ok = prepare_home(home)
    except OSError as exc:
        print(f"无法创建数据目录 {home}：{exc}", file=sys.stderr)
        return None, logger

    try:
        config = load_config(home, portal_override=getattr(args, "portal", None))
    except ConfigError as exc:
        print(f"配置错误：{exc}", file=sys.stderr)
        return None, logger

    try:
        setup_logging(
            config,
            console=not getattr(args, "no_console", False),
            quiet=getattr(args, "quiet", False),
            level_override="DEBUG" if getattr(args, "debug", False) else None,
        )
    except OSError as exc:
        print(f"无法初始化日志文件 {config.log_path}：{exc}", file=sys.stderr)
        return None, logger

    if not acl_ok:
        # 不在每轮巡检都打 WARNING：验收要求在线时只输出一行。
        # enroll 时会再明确提示一次。
        logger.debug(
            "数据目录 ACL 未能验证为已收紧（可能权限不足）；凭据仍由 DPAPI 按当前用户加密。目录：%s",
            home,
        )
    return config, logger


def _cmd_enroll(config: Config) -> int:
    if not sys.stdin.isatty():
        logger.error("enroll 需要交互式终端（stdin 不是 TTY）；请在 PowerShell/CMD 窗口中运行")
        return EXIT_CONFIG
    if not prepare_home(config.home):
        logger.warning(
            "数据目录 ACL 未能验证为已收紧（可能权限不足）；凭据仍由 DPAPI 按当前用户加密，"
            "其他 Windows 用户无法解密。目录：%s",
            config.home,
        )
    account = config.username.strip()
    if not account:
        try:
            account = input("config.ini 未填写账号。请输入校园网账号（如 学号@cmcc）：").strip()
        except (KeyboardInterrupt, EOFError):
            print("", file=sys.stderr)
            logger.warning("输入被取消")
            return EXIT_CONFIG
        if not account:
            logger.warning("未输入账号，已取消")
            return EXIT_CONFIG

    print("密码只在本机隐藏输入，不会出现在聊天、命令行、配置或日志中。", file=sys.stderr)
    try:
        password = getpass.getpass("请输入校园网密码（不回显，直接回车取消）：")
        if not password:
            logger.warning("未输入密码，已取消")
            return EXIT_CONFIG
        confirm = getpass.getpass("请再次输入以确认：")
    except (KeyboardInterrupt, EOFError):
        print("", file=sys.stderr)
        logger.warning("输入被取消")
        return EXIT_CONFIG
    if password != confirm:
        logger.error("两次输入不一致，未保存")
        return EXIT_CONFIG

    store = CredentialStore(config.home)
    try:
        store.save(Credential(username=account, password=password))
        # 立即解密一次，确认 DPAPI 数据和 ACL 可用。
        loaded = store.load()
        if loaded.username != account:
            logger.warning("凭据中的账号与本次输入不同：%s != %s", loaded.username, account)
        loaded.password = ""
        del loaded
    except Exception as exc:
        logger.error("保存/验证凭据失败：%s", exc)
        return EXIT_CONFIG
    finally:
        password = ""
        confirm = ""

    logger.info(
        "凭据已用 Windows DPAPI 加密保存：%s（账号 %s；密码未写入配置/脚本/日志）",
        store.path,
        account,
    )
    return EXIT_OK


def _cmd_forget(config: Config) -> int:
    store = CredentialStore(config.home)
    try:
        removed = store.delete()
    except Exception as exc:
        logger.error("删除凭据失败：%s", exc)
        return EXIT_CONFIG
    if removed:
        logger.info("已删除本机加密凭据：%s", store.path)
    else:
        logger.info("没有找到已保存的凭据，无需删除")
    return EXIT_OK


def _cmd_install(config: Config, args: argparse.Namespace) -> int:
    run_py = Path(__file__).resolve().parent.parent / "run.py"
    if not run_py.exists():
        logger.error("找不到 run.py：%s", run_py)
        return EXIT_CONFIG
    if not CredentialStore(config.home).exists:
        logger.warning("尚未保存凭据；任务会安装成功，但登录前需运行 python run.py enroll")
    try:
        result = install_task(
            config,
            run_py,
            task_name=args.task_name,
            interval_minutes=args.interval_minutes,
            run_now=args.run_now,
            simple_fallback=args.simple_fallback,
        )
    except TaskError as exc:
        logger.error("安装计划任务失败：%s", exc)
        return EXIT_FAILURE
    logger.info("%s", result.message)
    if result.xml_path:
        logger.info("任务 XML 已保存：%s", result.xml_path)
    logger.info("说明：任务使用 InteractiveToken，仅当前用户登录时运行；重启后任务仍然存在。")
    return EXIT_OK


def _cmd_uninstall(config: Config, args: argparse.Namespace) -> int:
    try:
        result = uninstall_task(args.task_name)
    except TaskError as exc:
        logger.error("删除计划任务失败：%s", exc)
        return EXIT_FAILURE
    logger.info("%s", result.message)
    xml_path = config.home / "scheduled-task.xml"
    try:
        if xml_path.exists():
            xml_path.unlink()
            logger.info("已删除任务 XML：%s", xml_path)
    except OSError as exc:
        logger.warning("任务 XML 删除失败（不影响卸载）：%s", exc)
    return EXIT_OK


def _cmd_task_status(args: argparse.Namespace) -> int:
    exists, detail = query_task(args.task_name)
    if not exists:
        logger.error("计划任务不存在或无法查询：%s", args.task_name)
        if detail:
            logger.error("%s", detail)
        return EXIT_FAILURE
    logger.info("%s", detail)
    return EXIT_OK


def _configure_console_encoding() -> None:
    """被重定向到管道时，Windows Python 默认用 GBK，容易让上层按 UTF-8 解码成乱码。

    交互式控制台保留原编码（Python 会走 WriteConsoleW）；只在非 TTY 时改 UTF-8。
    """
    for stream in (sys.stdout, sys.stderr):
        if stream is None:
            continue
        try:
            if not stream.isatty() and (stream.encoding or "").lower() not in ("utf-8", "utf8"):
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError, ValueError):
            pass


def main(argv: Optional[list[str]] = None) -> int:
    _configure_console_encoding()
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        # 直接 python run.py 等价于一次巡检，方便手动运行。
        args.command = "check"
        args.dry_run = False

    config, _active_logger = _bootstrap(args)
    if config is None:
        return EXIT_CONFIG

    try:
        if args.command == "gui":
            from .gui import run_gui

            return run_gui(config)
        if args.command == "probe":
            logger.info("%s", probe_report(config))
            return EXIT_OK
        if args.command == "enroll":
            return _cmd_enroll(config)
        if args.command == "forget":
            return _cmd_forget(config)
        if args.command == "login":
            if getattr(args, "dry_run", False):
                login_preview(config)
                return EXIT_OK
            return run_check(config)
        if args.command == "check":
            return run_check(config, dry_run=getattr(args, "dry_run", False))
        if args.command == "status":
            return run_status(config, getattr(args, "task_name", DEFAULT_TASK_NAME))
        if args.command == "install-task":
            return _cmd_install(config, args)
        if args.command == "uninstall-task":
            return _cmd_uninstall(config, args)
        if args.command == "task-status":
            return _cmd_task_status(args)
        parser.error(f"未知命令：{args.command}")
        return EXIT_CONFIG
    except KeyboardInterrupt:
        logger.warning("用户中断")
        return 130
    except Exception as exc:
        logger.exception("执行失败：%s", exc)
        return EXIT_FAILURE
    finally:
        close_logging()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
