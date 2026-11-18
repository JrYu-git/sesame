"""配置读写。

默认数据目录固定为 %USERPROFILE%\\.campusnet\：
  config.ini   普通配置（不含密码）
  campusnet.log 轮转日志
  state.json   节流状态 / 失败后的候选账号
  cred.bin     DPAPI 加密后的凭据
  run.lock     防止多个巡检实例并发
"""

from __future__ import annotations

import configparser
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

APP_NAME = "campusnet"
# 示例门户地址；不同学校请用 `python run.py probe` 探测后修改。
DEFAULT_PORTAL = "http://10.200.253.5/"
# 不在源码里写死任何真实账号；首次 enroll 时填写，或编辑 config.ini。
DEFAULT_USERNAME = ""
DEFAULT_FALLBACK_USERNAME = ""
CONFIG_FILENAME = "config.ini"

CONFIG_TEMPLATE = """\
# 校园网自动认证配置（密码不在这里，使用 Windows DPAPI 加密保存）
# 修改后无需重装任务；下一轮巡检会读取新值。

[auth]
# 必填：你的校园网账号，通常形如 学号@cmcc。
# 首次运行 enroll 时也可以填写，账号会随密码一起加密保存，不写入本文件。
username =
# 可选：去掉运营商后缀的账号；失败且疑似账号格式问题时，节流后才尝试。
fallback_username =
# 示例门户；不同学校请先 probe，再改成探测到的真实地址。
portal = http://10.200.253.5/

[schedule]
# 定时任务执行周期（分钟）。修改后需重新运行 install-task 才会更新触发器。
interval_minutes = 6
# 任意两次真实登录 POST 之间至少间隔多少分钟
min_login_interval_minutes = 8
# 任意滚动 1 小时内最多真实登录 POST 次数
max_logins_per_hour = 4

[network]
# 单次 HTTP 超时（秒）。巡检要尽快结束，不建议调大。
connect_timeout_seconds = 4
# 登录后等待外网恢复的最长时间（秒）
post_login_wait_seconds = 8

[logging]
max_bytes = 1048576
backup_count = 5
# DEBUG / INFO / WARNING / ERROR
level = INFO

[notify]
# 登录成功/失败时尝试桌面通知；通知本身失败不影响主流程
enabled = true
"""


class ConfigError(RuntimeError):
    """配置文件不合法。"""


@dataclass(frozen=True)
class Config:
    home: Path
    portal: str
    username: str
    fallback_username: str
    interval_minutes: int
    min_login_interval_minutes: int
    max_logins_per_hour: int
    connect_timeout: float
    post_login_wait_seconds: float
    log_max_bytes: int
    log_backup_count: int
    log_level: str
    notify: bool = True

    # 仅供测试注入；正式配置不暴露这两个地址。
    gstatic_url: str = "http://connectivitycheck.gstatic.com/generate_204"
    apple_url: str = "http://captive.apple.com/hotspot-detect.html"

    @property
    def config_path(self) -> Path:
        return self.home / CONFIG_FILENAME

    @property
    def log_path(self) -> Path:
        return self.home / "campusnet.log"

    @property
    def state_path(self) -> Path:
        return self.home / "state.json"

    @property
    def credential_path(self) -> Path:
        return self.home / "cred.bin"

    @property
    def lock_path(self) -> Path:
        return self.home / "run.lock"

    @property
    def usernames(self) -> list[str]:
        """按尝试顺序返回去重后的账号列表。"""
        values = [self.username.strip(), self.fallback_username.strip()]
        result: list[str] = []
        for value in values:
            if value and value not in result:
                result.append(value)
        return result


def default_home() -> Path:
    """返回数据目录；CAMPUSNET_HOME 仅用于测试/便携运行。"""
    override = os.environ.get("CAMPUSNET_HOME")
    if override:
        return Path(override).expanduser()
    profile = os.environ.get("USERPROFILE")
    if profile:
        return Path(profile) / ".campusnet"
    return Path.home() / ".campusnet"


def ensure_config_file(home: Path) -> Path:
    """创建数据目录和默认配置；已存在则原样保留。"""
    home.mkdir(parents=True, exist_ok=True)
    path = home / CONFIG_FILENAME
    if not path.exists():
        # 先写临时文件再替换，避免掉电留下半份配置。
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(CONFIG_TEMPLATE, encoding="utf-8")
        os.replace(tmp, path)
    return path


def _get_int(parser: configparser.ConfigParser, section: str, key: str) -> int:
    try:
        return parser.getint(section, key)
    except (configparser.Error, ValueError) as exc:
        raise ConfigError(f"配置项 [{section}] {key} 必须是整数") from exc


def _get_float(parser: configparser.ConfigParser, section: str, key: str) -> float:
    try:
        return parser.getfloat(section, key)
    except (configparser.Error, ValueError) as exc:
        raise ConfigError(f"配置项 [{section}] {key} 必须是数字") from exc


def load_config(home: Optional[Path] = None, *, portal_override: Optional[str] = None) -> Config:
    """读取并校验配置。

    密码绝不在配置里；这里只处理普通参数字符串。
    """
    home = (home or default_home()).expanduser().resolve()
    path = ensure_config_file(home)

    parser = configparser.ConfigParser(interpolation=None)
    try:
        with path.open("r", encoding="utf-8-sig") as fh:
            parser.read_file(fh)
    except (OSError, configparser.Error) as exc:
        raise ConfigError(f"读取配置失败：{path}（{exc}）") from exc

    required_sections = ("auth", "schedule", "network", "logging", "notify")
    for section in required_sections:
        if not parser.has_section(section):
            raise ConfigError(f"配置文件缺少 [{section}] 段：{path}")

    portal = (portal_override or parser.get("auth", "portal", fallback=DEFAULT_PORTAL)).strip()
    if not portal.lower().startswith(("http://", "https://")):
        raise ConfigError("[auth] portal 必须以 http:// 或 https:// 开头")

    username = parser.get("auth", "username", fallback=DEFAULT_USERNAME).strip()
    fallback = parser.get("auth", "fallback_username", fallback="").strip()
    # 允许为空：首次 enroll 时提示输入账号，并把账号随密码一起 DPAPI 加密保存。

    interval = _get_int(parser, "schedule", "interval_minutes")
    min_interval = _get_int(parser, "schedule", "min_login_interval_minutes")
    max_per_hour = _get_int(parser, "schedule", "max_logins_per_hour")
    if interval < 1 or interval > 1440:
        raise ConfigError("[schedule] interval_minutes 必须在 1..1440 之间")
    if min_interval < 1:
        raise ConfigError("[schedule] min_login_interval_minutes 必须 >= 1")
    if max_per_hour < 1 or max_per_hour > 60:
        raise ConfigError("[schedule] max_logins_per_hour 必须在 1..60 之间")

    timeout = _get_float(parser, "network", "connect_timeout_seconds")
    wait = _get_float(parser, "network", "post_login_wait_seconds")
    if not 0.5 <= timeout <= 30:
        raise ConfigError("[network] connect_timeout_seconds 必须在 0.5..30 之间")
    if not 0 <= wait <= 30:
        raise ConfigError("[network] post_login_wait_seconds 必须在 0..30 之间")

    max_bytes = _get_int(parser, "logging", "max_bytes")
    backups = _get_int(parser, "logging", "backup_count")
    if max_bytes < 4096:
        raise ConfigError("[logging] max_bytes 不能小于 4096")
    if backups < 0 or backups > 100:
        raise ConfigError("[logging] backup_count 必须在 0..100 之间")

    log_level = parser.get("logging", "level", fallback="INFO").strip().upper()
    if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ConfigError("[logging] level 必须是 DEBUG/INFO/WARNING/ERROR/CRITICAL")
    try:
        notify = parser.getboolean("notify", "enabled", fallback=True)
    except ValueError as exc:
        raise ConfigError("[notify] enabled 必须是 true/false") from exc

    return Config(
        home=home,
        portal=portal,
        username=username,
        fallback_username=fallback,
        interval_minutes=interval,
        min_login_interval_minutes=min_interval,
        max_logins_per_hour=max_per_hour,
        connect_timeout=timeout,
        post_login_wait_seconds=wait,
        log_max_bytes=max_bytes,
        log_backup_count=backups,
        log_level=log_level,
        notify=notify,
    )
