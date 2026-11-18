"""节流状态与单实例锁。

节流以“真实发出的登录 POST”为计数单位，而不是巡检轮次：
  * 任意两次 POST 至少间隔 min_login_interval_minutes（默认 8 分钟）；
  * 滚动 1 小时最多 max_logins_per_hour（默认 4 次）；
  * dry-run 不计数。

失败后切换“去掉运营商后缀”的账号也受同一节流约束，不允许在同一轮里
连续猜两个账号，避免把账号试锁。
"""

from __future__ import annotations

import json
import logging
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable, Optional

from .config import Config
from .util import atomic_write_text, now_utc, parse_iso_z, to_iso_z

logger = logging.getLogger("campusnet")

_WINDOW = timedelta(hours=1)


class StateError(RuntimeError):
    """状态文件无法安全读写。"""


class AlreadyRunning(RuntimeError):
    """已有巡检进程持锁。"""


@dataclass
class StateData:
    attempts: list[str] = field(default_factory=list)
    last_result: str = ""
    last_result_at: str = ""
    last_success_at: str = ""
    pending_username: str = ""
    last_portal: str = ""
    last_status: str = ""

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "attempts": self.attempts,
            "last_result": self.last_result,
            "last_result_at": self.last_result_at,
            "last_success_at": self.last_success_at,
            "pending_username": self.pending_username,
            "last_portal": self.last_portal,
            "last_status": self.last_status,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "StateData":
        raw_attempts = data.get("attempts")
        attempts = [str(v) for v in raw_attempts if isinstance(v, str)] if isinstance(raw_attempts, list) else []
        return cls(
            attempts=attempts,
            last_result=str(data.get("last_result") or ""),
            last_result_at=str(data.get("last_result_at") or ""),
            last_success_at=str(data.get("last_success_at") or ""),
            pending_username=str(data.get("pending_username") or ""),
            last_portal=str(data.get("last_portal") or ""),
            last_status=str(data.get("last_status") or ""),
        )


@dataclass(frozen=True)
class ThrottleDecision:
    allowed: bool
    reason: str
    wait_seconds: float = 0.0


class StateStore:
    def __init__(self, config: Config):
        self.config = config
        self.path = config.state_path
        self.data = self._load()

    def _load(self) -> StateData:
        if not self.path.exists():
            return StateData()
        try:
            raw = self.path.read_text(encoding="utf-8")
            decoded = json.loads(raw)
            if not isinstance(decoded, dict):
                raise ValueError("根节点不是对象")
            return StateData.from_dict(decoded)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            # 状态损坏不应让巡检永久停摆：留档后从空状态开始。
            backup = self.path.with_name(
                self.path.name + ".corrupt-" + time.strftime("%Y%m%d-%H%M%S")
            )
            try:
                os.replace(self.path, backup)
                logger.warning("状态文件损坏，已备份到 %s：%s", backup, exc)
            except OSError:
                logger.warning("状态文件损坏且无法备份，将从空状态开始：%s", exc)
            return StateData()

    def save(self) -> None:
        try:
            atomic_write_text(
                self.path,
                json.dumps(self.data.to_dict(), ensure_ascii=False, indent=2) + "\n",
                mode=0o600,
            )
        except OSError as exc:
            raise StateError(f"写入状态文件失败：{self.path}（{exc}）") from exc

    def _valid_attempts(self) -> list[datetime]:
        values: list[datetime] = []
        for item in self.data.attempts:
            try:
                values.append(parse_iso_z(item))
            except (ValueError, TypeError):
                continue
        return values

    def _prune_locked(self, attempts: Iterable[datetime], now: datetime) -> list[datetime]:
        cutoff = now - _WINDOW
        return sorted(value for value in attempts if value > cutoff)

    def can_attempt(self, now: Optional[datetime] = None) -> ThrottleDecision:
        now = now or now_utc()
        attempts = self._prune_locked(self._valid_attempts(), now)
        max_count = self.config.max_logins_per_hour
        if len(attempts) >= max_count:
            oldest = attempts[0]
            wait = (oldest + _WINDOW - now).total_seconds()
            return ThrottleDecision(
                False,
                f"过去 1 小时已登录 {len(attempts)} 次，达到上限 {max_count} 次",
                max(0.0, wait),
            )

        min_gap = timedelta(minutes=self.config.min_login_interval_minutes)
        if attempts:
            last = attempts[-1]
            elapsed = now - last
            if elapsed < min_gap:
                wait = (min_gap - elapsed).total_seconds()
                return ThrottleDecision(
                    False,
                    "距离上次登录仅 "
                    f"{int(elapsed.total_seconds())} 秒，"
                    f"至少需间隔 {self.config.min_login_interval_minutes} 分钟",
                    max(0.0, wait),
                )
        return ThrottleDecision(True, "允许登录", 0.0)

    def record_attempt(self, username: str, portal: str, now: Optional[datetime] = None) -> None:
        """必须在真正发送 POST 之前调用并成功落盘。"""
        now = now or now_utc()
        attempts = self._prune_locked(self._valid_attempts(), now)
        attempts.append(now)
        self.data.attempts = [to_iso_z(value) for value in attempts]
        self.data.last_result = f"attempting:{username}"
        self.data.last_result_at = to_iso_z(now)
        self.data.last_portal = portal
        self.save()

    def next_username(self, candidates: list[str]) -> tuple[str, bool]:
        """返回 (账号, 是否正在使用 fallback)。"""
        if not candidates:
            raise StateError("没有可用账号")
        pending = self.data.pending_username.strip()
        if pending and pending in candidates and pending != candidates[0]:
            return pending, True
        return candidates[0], False

    def set_pending_username(self, username: str) -> None:
        self.data.pending_username = username
        self.save()

    def clear_pending_username(self) -> None:
        if self.data.pending_username:
            self.data.pending_username = ""
            self.save()

    def mark_success(self, portal: str, status: str = "online") -> None:
        now = now_utc()
        self.data.last_result = "success"
        self.data.last_result_at = to_iso_z(now)
        self.data.last_success_at = to_iso_z(now)
        self.data.pending_username = ""
        self.data.last_portal = portal
        self.data.last_status = status
        self.save()

    def mark_failure(self, result: str, portal: str, status: str) -> None:
        self.data.last_result = result
        self.data.last_result_at = to_iso_z(now_utc())
        self.data.last_portal = portal
        self.data.last_status = status
        self.save()

    def mark_observation(self, status: str, portal: str = "") -> None:
        self.data.last_status = status
        if portal:
            self.data.last_portal = portal
        self.save()

    def summary(self, now: Optional[datetime] = None) -> str:
        now = now or now_utc()
        attempts = self._prune_locked(self._valid_attempts(), now)
        parts = [f"过去 1 小时登录尝试 {len(attempts)}/{self.config.max_logins_per_hour} 次"]
        if attempts:
            parts.append("最近一次 " + attempts[-1].astimezone().strftime("%Y-%m-%d %H:%M:%S"))
        if self.data.last_success_at:
            try:
                parts.append(
                    "最近成功 "
                    + parse_iso_z(self.data.last_success_at).astimezone().strftime("%Y-%m-%d %H:%M:%S")
                )
            except ValueError:
                pass
        if self.data.pending_username:
            parts.append(f"待尝试 fallback 账号 {self.data.pending_username}")
        return "；".join(parts)


class ProcessLock:
    """Windows 文件锁（msvcrt），非 Windows 回落 fcntl，供开发环境测试。"""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._fh = None

    def __enter__(self) -> "ProcessLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._fh = self.path.open("r+b")
        # 文件为空时先补一个字节，确保锁定区域存在。
        self._fh.seek(0, os.SEEK_END)
        if self._fh.tell() == 0:
            self._fh.write(b"0")
            self._fh.flush()
        self._fh.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self._fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            self._fh.close()
            self._fh = None
            raise AlreadyRunning("已有巡检实例正在运行") from exc
        try:
            # 不截断，避免干扰其他进程的文件位置；写入 PID 便于排查。
            self._fh.seek(0)
            self._fh.write(f"{os.getpid():<24}".encode("ascii"))
            self._fh.flush()
        except OSError:
            pass
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fh is None:
            return
        try:
            self._fh.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(self._fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(self._fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        finally:
            self._fh.close()
            self._fh = None
