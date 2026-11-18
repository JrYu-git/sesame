"""Windows 桌面通知：原生 Toast 优先，msg 兜底。

通知失败只记录 warning，绝不影响认证主流程；通知内容在传入前还会再脱敏一次。
"""

from __future__ import annotations

import logging
import os
import subprocess

from .config import Config
from .logging_setup import redact_text

logger = logging.getLogger("campusnet")

_CREATE_NO_WINDOW = 0x08000000

_TOAST_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null
$title = [System.Security.SecurityElement]::Escape($env:CAMPUSNET_TOAST_TITLE)
$body  = [System.Security.SecurityElement]::Escape($env:CAMPUSNET_TOAST_BODY)
$template = @"
<toast><visual><binding template="ToastText02"><text id="1">$title</text><text id="2">$body</text></binding></visual></toast>
"@
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($template)
$toast = New-Object Windows.UI.Notifications.ToastNotification $xml
$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
"""


def _notify_toast(title: str, message: str, timeout: float = 8.0) -> bool:
    env = os.environ.copy()
    env["CAMPUSNET_TOAST_TITLE"] = title
    env["CAMPUSNET_TOAST_BODY"] = message
    try:
        proc = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                _TOAST_SCRIPT,
            ],
            capture_output=True,
            timeout=timeout,
            env=env,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("Toast 调用失败：%s", exc)
        return False
    if proc.returncode != 0:
        logger.debug("Toast 返回 %s：%s", proc.returncode, (proc.stderr or b"")[:300])
        return False
    return True


def _notify_msg(title: str, message: str, timeout: float = 5.0) -> bool:
    try:
        proc = subprocess.run(
            ["msg", "*", "/TIME:8", f"{title}：{message}"],
            capture_output=True,
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("msg 调用失败：%s", exc)
        return False
    return proc.returncode == 0


def notify(config: Config, title: str, message: str) -> bool:
    """尽力发送通知；返回是否成功，但调用方不应据此改变认证结果。"""
    if not config.notify:
        return False
    if os.name != "nt":
        logger.debug("非 Windows 环境，跳过桌面通知")
        return False

    title = redact_text(title)[:80]
    message = redact_text(message)[:300]
    if _notify_toast(title, message):
        logger.debug("Toast 通知已发送")
        return True
    if _notify_msg(title, message):
        logger.debug("msg 通知已发送")
        return True
    logger.warning("桌面通知发送失败（不影响认证流程）")
    return False
