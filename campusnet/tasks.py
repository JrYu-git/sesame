"""Windows 任务计划程序集成。

生成并注册一个 XML 任务：
  * CalendarTrigger：从当前时间起每 N 分钟执行一次；
  * LogonTrigger：用户登录后立即执行一次，弥补重启后的首轮空窗；
  * Principal InteractiveToken：只在当前用户登录会话中运行，不需要保存 Windows 密码；
  * MultipleInstancesPolicy=IgnoreNew + 程序内文件锁：双重防止并发；
  * 任务注册在系统任务库中，重启后仍然存在。

优先使用 XML（/XML），因为它能把“登录后运行”“错过触发后补跑”“电池模式”
等语义写清楚；只有显式 --simple-fallback 时才退回 /SC MINUTE。
"""

from __future__ import annotations

import logging
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional
from xml.sax.saxutils import escape

from .config import Config
from .security import current_user_sid
from .util import preferred_console_encoding

logger = logging.getLogger("campusnet")

DEFAULT_TASK_NAME = "CampusNet-AutoAuth"
_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class TaskError(RuntimeError):
    """任务计划程序操作失败。"""


@dataclass
class TaskResult:
    ok: bool
    message: str
    xml_path: Optional[Path] = None
    detail: str = ""


def _validate_task_name(name: str) -> str:
    name = (name or "").strip()
    if not name:
        raise TaskError("任务名不能为空")
    if len(name) > 180:
        raise TaskError("任务名过长")
    if any(ch in name for ch in '\\/:*?"<>|'):
        raise TaskError("任务名不能包含 \\ / : * ? \" < > |")
    return name


def _pythonw_path() -> Path:
    executable = Path(sys.executable)
    if executable.name.lower() == "python.exe":
        candidate = executable.with_name("pythonw.exe")
        if candidate.exists():
            return candidate
    return executable


def task_command(run_py: Path, config: Config) -> tuple[Path, str, Path]:
    """返回 (可执行文件, 参数字符串, 工作目录)。"""
    run_py = run_py.resolve()
    command = _pythonw_path()
    args = subprocess.list2cmdline(
        [
            str(run_py),
            "--home",
            str(config.home),
            "check",
            "--quiet",
            "--no-console",
        ]
    )
    return command, args, run_py.parent


def build_task_xml(
    config: Config,
    run_py: Path,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    interval_minutes: Optional[int] = None,
) -> str:
    if os.name != "nt":
        raise TaskError("任务计划程序仅支持 Windows")
    task_name = _validate_task_name(task_name)
    interval = int(interval_minutes or config.interval_minutes)
    if interval < 1 or interval > 1440:
        raise TaskError("interval_minutes 必须在 1..1440 之间")

    user_id = current_user_sid()
    if not user_id:
        domain = os.environ.get("USERDOMAIN", "").strip()
        user = os.environ.get("USERNAME", "").strip()
        if not user:
            raise TaskError("无法确定当前 Windows 用户")
        user_id = f"{domain}\\{user}" if domain else user

    command, arguments, workdir = task_command(run_py, config)
    start = (datetime.now() + timedelta(minutes=1)).replace(second=0, microsecond=0)
    start_boundary = start.strftime("%Y-%m-%dT%H:%M:%S")

    # 注意：XML 中各节点的顺序由任务计划程序 schema 约束，不要随意调换。
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>{escape(user_id)}</Author>
    <Description>Campus network (Dr.COM) automatic authentication. Data: {escape(str(config.home))}</Description>
    <URI>\\{escape(task_name)}</URI>
  </RegistrationInfo>
  <Triggers>
    <CalendarTrigger>
      <StartBoundary>{start_boundary}</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
      <Repetition>
        <Interval>PT{interval}M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </CalendarTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{escape(user_id)}</UserId>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{escape(user_id)}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{escape(str(command))}</Command>
      <Arguments>{escape(arguments)}</Arguments>
      <WorkingDirectory>{escape(str(workdir))}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


def _run_schtasks(args: list[str], timeout: float = 30.0) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            ["schtasks", *args],
            capture_output=True,
            text=True,
            encoding=preferred_console_encoding(),
            errors="replace",
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TaskError(f"无法执行 schtasks：{exc}") from exc


def task_exists(task_name: str) -> bool:
    task_name = _validate_task_name(task_name)
    proc = _run_schtasks(["/Query", "/TN", task_name], timeout=15)
    return proc.returncode == 0


def install_task(
    config: Config,
    run_py: Path,
    *,
    task_name: str = DEFAULT_TASK_NAME,
    interval_minutes: Optional[int] = None,
    run_now: bool = False,
    simple_fallback: bool = False,
) -> TaskResult:
    if os.name != "nt":
        raise TaskError("任务计划程序仅支持 Windows")
    task_name = _validate_task_name(task_name)
    xml = build_task_xml(
        config,
        run_py,
        task_name=task_name,
        interval_minutes=interval_minutes,
    )
    config.home.mkdir(parents=True, exist_ok=True)
    xml_path = config.home / "scheduled-task.xml"
    # schtasks 对 UTF-16 XML 支持最好；Python 的 "utf-16" 会写入 BOM。
    xml_path.write_text(xml, encoding="utf-16")

    proc = _run_schtasks(["/Create", "/TN", task_name, "/XML", str(xml_path), "/F"])
    output = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
    if proc.returncode != 0 and simple_fallback:
        logger.warning("XML 注册失败，回退到 /SC MINUTE：%s", output[:500])
        command, arguments, workdir = task_command(run_py, config)
        tr = f'"{command}" {arguments}'
        interval = int(interval_minutes or config.interval_minutes)
        proc = _run_schtasks(
            [
                "/Create",
                "/SC",
                "MINUTE",
                "/MO",
                str(interval),
                "/TN",
                task_name,
                "/TR",
                tr,
                "/F",
            ]
        )
        output = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()

    if proc.returncode != 0:
        raise TaskError(f"注册计划任务失败：{output or 'schtasks 返回 ' + str(proc.returncode)}")

    if not task_exists(task_name):
        raise TaskError("schtasks 报告成功，但查询不到任务，请检查任务计划程序")

    if run_now:
        run_proc = _run_schtasks(["/Run", "/TN", task_name], timeout=15)
        if run_proc.returncode != 0:
            logger.warning("任务已安装，但立即运行失败：%s", (run_proc.stderr or "").strip())

    return TaskResult(
        ok=True,
        message=f"计划任务已安装：{task_name}（每 {int(interval_minutes or config.interval_minutes)} 分钟）",
        xml_path=xml_path,
        detail=output,
    )


def uninstall_task(task_name: str = DEFAULT_TASK_NAME) -> TaskResult:
    if os.name != "nt":
        raise TaskError("任务计划程序仅支持 Windows")
    task_name = _validate_task_name(task_name)
    if not task_exists(task_name):
        return TaskResult(ok=True, message=f"计划任务不存在，无需删除：{task_name}")
    proc = _run_schtasks(["/Delete", "/TN", task_name, "/F"], timeout=20)
    output = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
    if proc.returncode != 0:
        raise TaskError(f"删除计划任务失败：{output}")
    return TaskResult(ok=True, message=f"计划任务已删除：{task_name}", detail=output)


def query_task(task_name: str = DEFAULT_TASK_NAME) -> tuple[bool, str]:
    task_name = _validate_task_name(task_name)
    if os.name != "nt":
        return False, "任务计划程序仅支持 Windows"
    proc = _run_schtasks(["/Query", "/TN", task_name, "/FO", "LIST", "/V"], timeout=20)
    output = ((proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")).strip()
    return proc.returncode == 0, output
