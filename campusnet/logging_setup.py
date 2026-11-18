"""日志初始化与统一脱敏。

原则：
1. 密码只存在于内存中的 Credential 对象里，从不主动写日志；
2. 即使调用方误把密码拼进日志，RedactingFormatter 也会在落盘/终端输出前替换为 ***；
3. 控制台只输出纯消息，方便验收“在线，跳过”是一行。
"""

from __future__ import annotations

import logging
import re
import sys
import threading
from logging.handlers import RotatingFileHandler
from typing import Optional

from .config import Config

_LOGGER_NAME = "campusnet"
_SECRETS: set[str] = set()
_SECRET_LOCK = threading.Lock()

# 覆盖 key=value、key: value、JSON、以及中文“密码：”等常见泄漏形态。
_KEY_VALUE_PATTERNS = [
    re.compile(r"(?i)(\bupass\s*=\s*)[^&\s,;]+"),
    re.compile(r"""(?i)(["']?upass["']?\s*[:=]\s*["']?)[^"'&\s,;]+"""),
    re.compile(r"(?i)((?:password|passwd|pass|pwd|密码|口令)\s*[:=：]\s*)[^\s,;，；]+"),
    re.compile(r"""(?i)(["'](?:password|passwd|pwd)["']\s*:\s*["'])[^"']*"""),
]


def register_secret(secret: Optional[str]) -> None:
    """登记需要脱敏的原始密码及其常见 URL 编码形式。"""
    if not secret:
        return
    from urllib.parse import quote, quote_plus

    variants = {secret, quote(secret, safe=""), quote_plus(secret)}
    with _SECRET_LOCK:
        _SECRETS.update(v for v in variants if v)


def clear_secrets() -> None:
    """仅测试使用。"""
    with _SECRET_LOCK:
        _SECRETS.clear()


def _replace_registered_secrets(text: str) -> str:
    with _SECRET_LOCK:
        secrets = sorted(_SECRETS, key=len, reverse=True)
    for value in secrets:
        if value:
            text = text.replace(value, "***")
    return text


def redact_text(text: str) -> str:
    """对任意文本执行脱敏，供日志 formatter 和 dry-run 共用。"""
    if not text:
        return text
    text = _replace_registered_secrets(text)
    for pattern in _KEY_VALUE_PATTERNS:
        text = pattern.sub(lambda m: m.group(1) + "***", text)
    return text


class RedactingFormatter(logging.Formatter):
    """先正常格式化（含 traceback），再对最终字符串脱敏。"""

    def format(self, record: logging.LogRecord) -> str:  # noqa: A003
        return redact_text(super().format(record))


def get_logger() -> logging.Logger:
    return logging.getLogger(_LOGGER_NAME)


def setup_logging(
    config: Config,
    *,
    console: bool = True,
    quiet: bool = False,
    level_override: Optional[str] = None,
) -> logging.Logger:
    """配置文件日志（按大小滚动）和可选控制台输出。

    可重复调用：先关闭旧 handler，避免测试或同一进程多次执行时重复写日志。
    """
    logger = logging.getLogger(_LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    for handler in list(logger.handlers):
        try:
            handler.close()
        finally:
            logger.removeHandler(handler)

    level_name = (level_override or config.log_level).upper()
    level = getattr(logging, level_name, logging.INFO)

    config.home.mkdir(parents=True, exist_ok=True)
    file_handler = RotatingFileHandler(
        config.log_path,
        maxBytes=config.log_max_bytes,
        backupCount=config.log_backup_count,
        encoding="utf-8",
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(
        RedactingFormatter(
            fmt="%(asctime)s %(levelname)-7s %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )
    )
    logger.addHandler(file_handler)

    # pythonw.exe 下 sys.stdout 可能是 None；此时静默跳过控制台 handler。
    if console and sys.stdout is not None:
        stream = sys.stdout
        stream_handler = logging.StreamHandler(stream)
        stream_handler.setLevel(logging.WARNING if quiet else level)
        stream_handler.setFormatter(RedactingFormatter(fmt="%(message)s"))
        logger.addHandler(stream_handler)

    logger.debug("日志初始化完成：file=%s level=%s", config.log_path, level_name)
    return logger


def close_logging() -> None:
    logger = logging.getLogger(_LOGGER_NAME)
    for handler in list(logger.handlers):
        try:
            handler.flush()
            handler.close()
        finally:
            logger.removeHandler(handler)
