"""巡检/登录业务流程。

这里是“策略”所在：
  * 在线 -> 一行日志，直接退出，不发登录请求；
  * 无网 -> 不登录；
  * 被劫持 -> 发现门户 -> 节流检查 -> DPAPI 取密码 -> POST -> 外网复测；
  * 登录响应成功但复测失败 -> 仍判失败；
  * 账号格式错误 -> 排队 fallback，但必须等下一次节流窗口，不能连发。
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Optional

from . import auth
from .config import DEFAULT_PORTAL, Config
from .netcheck import (
    NetState,
    NetworkAssessment,
    assess_network,
    wait_until_online,
)
from .notify import notify
from .security import Credential, CredentialStore
from .state import AlreadyRunning, ProcessLock, StateError, StateStore
from .util import human_seconds

logger = logging.getLogger("campusnet")

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_CONFIG = 2


def _state_observe(state: StateStore, status: str) -> None:
    try:
        state.mark_observation(status)
    except StateError as exc:
        logger.warning("记录巡检状态失败（不影响本次判定）：%s", exc)


def _state_failure(state: StateStore, result: str, portal: str, status: str) -> None:
    try:
        state.mark_failure(result, portal, status)
    except StateError as exc:
        logger.warning("记录失败状态失败：%s", exc)


def _notify_safe(config: Config, title: str, message: str) -> None:
    try:
        notify(config, title, message)
    except Exception as exc:  # 通知绝不能影响主流程
        logger.warning("桌面通知异常（已忽略）：%s", exc)


def _probe_for_probe(config: Config) -> NetworkAssessment:
    return assess_network(config, need_portal=True)


def probe_report(config: Config) -> str:
    """生成人类可读的探测报告，同时调用方会写入日志。"""
    assessment = _probe_for_probe(config)
    lines = [
        f"联网状态：{assessment.state.label}",
        f"判定依据：{assessment.reason}",
        f"探测耗时：{assessment.elapsed:.2f}s",
        "",
        "外网探测：",
    ]
    lines.extend("  " + line for line in assessment.external.detail_lines())
    lines.append("")
    gateways = "、".join(assessment.netinfo.gateways) if assessment.netinfo.gateways else "(未读取到)"
    dns = "、".join(assessment.netinfo.dns_servers) if assessment.netinfo.dns_servers else "(未读取到)"
    lines.append(f"当前默认网关：{gateways}")
    lines.append(f"当前 DNS：{dns}")
    if assessment.netinfo.error:
        lines.append(f"网络信息读取提示：{assessment.netinfo.error}")
    lines.append("")
    if assessment.portal:
        portal = assessment.portal
        lines.extend(
            [
                f"Dr.COM 门户：{portal.url}（已验证）",
                f"门户来源：{portal.source}",
                f"Server：{portal.server}；HTTP {portal.status}；{portal.size} 字节",
                f"登录 POST 地址：{portal.login_url}",
            ]
        )
    else:
        lines.append("Dr.COM 门户：未发现")
        lines.append(
            "已尝试：配置地址、劫持 Location、默认网关、"
            f"已知地址 {DEFAULT_PORTAL}"
        )
    lines.extend(
        [
            "",
            "说明：网关/DNS 与门户不在同一地址是常见部署；本工具不会照抄首选地址，",
            "      而是实际 GET 校验 Server/Dr.COM 标记后才采用。",
        ]
    )
    return "\n".join(lines)


def resolve_usernames(config: Config, credential_username: str = "") -> list[str]:
    """按优先级生成账号候选。

    config.ini 中显式填写的账号优先；没有配置时使用 enroll 时随密码加密保存的
    账号，并自动派生出“去掉运营商后缀”的 fallback。源码里不写死真实账号。
    """
    candidates = list(config.usernames)
    if not candidates and credential_username.strip():
        candidates = [credential_username.strip()]
    if candidates:
        primary = candidates[0]
        if "@" in primary:
            base = primary.split("@", 1)[0].strip()
            if base and base not in candidates:
                candidates.append(base)
    return candidates


def preview_username(config: Config) -> str:
    """dry-run 预览账号；配置为空时尝试从已保存凭据读取用户名。"""
    if config.username.strip():
        return config.username.strip()
    try:
        credential = CredentialStore(config.home).load()
        username = credential.username
        credential.password = ""
        return username
    except Exception:
        return "YOUR_ACCOUNT@cmcc"


def login_preview(config: Config) -> None:
    """--dry-run：只打印请求，不探测、不发送、不写状态。"""
    logger.info("%s", auth.dry_run_text(config.portal, preview_username(config)))


def _login_once(
    config: Config,
    portal_url: str,
    portal_display: str,
    username: str,
    password: str,
    *,
    is_fallback: bool,
) -> int:
    # 先验证密码可编码，避免“还没发请求却消耗一次节流额度”。
    try:
        auth.build_form_body(username, password)
    except auth.AuthError as exc:
        logger.error("无法构造登录请求：%s", exc)
        return EXIT_CONFIG

    state = StateStore(config)
    try:
        # 必须在真正发送之前落盘，崩溃后也不会绕过节流。
        state.record_attempt(username, portal_display)
    except StateError as exc:
        logger.error("登录尝试状态无法保存，出于安全考虑不发送请求：%s", exc)
        return EXIT_CONFIG

    suffix = "（fallback，无运营商后缀）" if is_fallback else ""
    logger.info("开始登录：账号 %s%s", username, suffix)
    response = auth.post_login(portal_url, username, password, config.connect_timeout)

    if response.error:
        logger.error("登录请求未完成：%s", response.error)
        _state_failure(state, f"transport:{response.error[:80]}", portal_display, "captive")
        _notify_safe(config, "校园网认证失败", f"请求失败：{response.error[:160]}")
        return EXIT_FAILURE

    if response.success:
        logger.info("门户返回成功标记，正在复测外网……")
        online, verify = wait_until_online(config, config.post_login_wait_seconds)
        if online:
            try:
                state.mark_success(portal_display, "online")
            except StateError as exc:
                logger.warning("记录成功状态失败：%s", exc)
            logger.info(
                "认证成功：外网复测已通过（登录响应 %.2fs，复测 %.2fs）",
                response.elapsed,
                verify.elapsed,
            )
            _notify_safe(config, "校园网认证成功", "外网复测已通过，网络已恢复。")
            return EXIT_OK

        reason = f"门户返回成功标记，但外网复测未通过：{verify.reason}"
        logger.error("%s", reason)
        _state_failure(state, "success_marker_unverified", portal_display, "captive")
        _notify_safe(config, "校园网认证未确认", "门户提示成功，但外网仍不可达，请查看日志。")
        return EXIT_FAILURE

    # 失败：把 msga 原文写出来，不吞诊断信息。
    detail = response.failure_reason()
    logger.error("登录失败：%s", detail)
    logger.error(
        "诊断：HTTP=%s；标记=%s；标记来源=%s；最终地址=%s；响应 %s 字节；耗时 %.2fs",
        response.http_status,
        response.marker_code if response.marker_code is not None else "无",
        response.marker_source or "无",
        response.response_url or "(无)",
        response.body_size,
        response.elapsed,
    )

    account_error = auth.looks_like_account_error(response.msga)
    candidates = config.usernames
    fallback = candidates[1] if len(candidates) > 1 else ""
    if account_error and fallback and username != fallback:
        try:
            state.set_pending_username(fallback)
            logger.warning(
                "疑似账号格式问题（msga 指向 userid/账号）。为防试锁，已排队 fallback 账号 %s；"
                "必须等下一次满足 %s 分钟间隔后才会尝试。",
                fallback,
                config.min_login_interval_minutes,
            )
        except StateError as exc:
            logger.warning("保存 fallback 队列失败：%s", exc)
    else:
        try:
            state.clear_pending_username()
        except StateError as exc:
            logger.warning("清理 fallback 队列失败：%s", exc)

    _state_failure(
        state,
        f"failure:{response.marker_code if response.marker_code is not None else 'unknown'}",
        portal_display,
        "captive",
    )
    notify_message = f"登录失败：{response.msga}" if response.msga else "登录失败，请查看 campusnet.log。"
    _notify_safe(config, "校园网认证失败", notify_message)
    return EXIT_FAILURE


def run_check(config: Config, *, dry_run: bool = False) -> int:
    """一次完整巡检。定时任务实际调用的就是这里。"""
    try:
        with ProcessLock(config.lock_path):
            return _run_check_locked(config, dry_run=dry_run)
    except AlreadyRunning:
        logger.warning("已有巡检实例正在运行，本次跳过")
        return EXIT_OK
    except Exception as exc:
        logger.exception("巡检出现未预期异常：%s", exc)
        return EXIT_FAILURE


def _run_check_locked(config: Config, *, dry_run: bool) -> int:
    state = StateStore(config)
    assessment = assess_network(config, need_portal=False)
    logger.debug(
        "巡检探测：state=%s reason=%s elapsed=%.2fs",
        assessment.state.value,
        assessment.reason,
        assessment.elapsed,
    )

    if assessment.state is NetState.ONLINE:
        _state_observe(state, "online")
        # 验收要求：在线时只输出这一行，且绝不发登录请求。
        logger.info("在线，跳过")
        return EXIT_OK

    if assessment.state is NetState.OFFLINE:
        _state_observe(state, "offline")
        logger.info("无网络连接，跳过登录（不尝试认证）")
        return EXIT_OK

    # 以下是被门户劫持。
    portal = assessment.portal
    if portal is None:
        logger.error(
            "检测到被门户劫持，但未发现可用的 Dr.COM 门户；"
            "请先运行 python run.py probe 检查网络/门户地址。"
        )
        _state_observe(state, "captive_no_portal")
        _notify_safe(config, "校园网认证失败", "发现劫持但未找到 Dr.COM 门户，请运行 probe。")
        return EXIT_FAILURE

    logger.info("被门户劫持，门户：%s（来源：%s）", portal.url, portal.source)

    if dry_run:
        # 只预览，不检查节流、不写 state；账号可来自配置或已保存凭据。
        logger.info("%s", auth.dry_run_text(portal.login_url, preview_username(config)))
        return EXIT_OK

    decision = state.can_attempt()
    if not decision.allowed:
        logger.info(
            "登录节流：%s；本次不发送登录请求，约 %s 后可再试",
            decision.reason,
            human_seconds(decision.wait_seconds),
        )
        _state_observe(state, "captive")
        # 节流是预期行为，不当作任务失败；否则计划任务会频繁显示非零结果。
        return EXIT_OK

    store = CredentialStore(config.home)
    try:
        credential = store.load()
    except Exception as exc:
        logger.error("无法读取加密凭据：%s；请运行 python run.py enroll", exc)
        _state_observe(state, "captive")
        _notify_safe(config, "校园网认证失败", "未找到可解密的凭据，请运行 enroll。")
        return EXIT_CONFIG

    candidates = resolve_usernames(config, credential.username)
    if not candidates:
        logger.error("尚未配置校园网账号；请运行 python run.py enroll 或在 config.ini 填写 username")
        _state_observe(state, "captive")
        return EXIT_CONFIG
    username, is_fallback = state.next_username(candidates)
    # 配置里的账号优先于 cred.bin 中记录的旧账号（用户可能改过配置）。
    if username not in candidates:
        username = candidates[0]
        is_fallback = False
    logger.debug("凭据中的用户名=%s；本次使用=%s", credential.username, username)

    try:
        return _login_once(
            config,
            portal.login_url,
            portal.url,
            username,
            credential.password,
            is_fallback=is_fallback,
        )
    finally:
        # 尽早释放引用；Python 字符串不可变，无法保证内存擦除，但绝不落盘。
        credential.password = ""
        del credential


def run_status(config: Config, task_name: str = "CampusNet-AutoAuth") -> int:
    from .security import CredentialStore
    from .state import StateStore
    from .tasks import query_task

    store = CredentialStore(config.home)
    state = StateStore(config)
    account = config.username or "(未配置；使用 enroll 保存的账号)"
    fallback = f"（fallback：{config.fallback_username}）" if config.fallback_username else ""
    lines = [
        f"数据目录：{config.home}",
        f"账号：{account}{fallback}",
        f"门户：{config.portal}",
        f"巡检周期：{config.interval_minutes} 分钟",
        f"节流：任意两次间隔 >= {config.min_login_interval_minutes} 分钟，"
        f"每小时 <= {config.max_logins_per_hour} 次",
        f"凭据：{'已保存（DPAPI）' if store.exists else '未保存，请运行 enroll'}",
        f"状态：{state.summary()}",
    ]
    exists, detail = query_task(task_name)
    if exists:
        # 只打印关键行，避免把整份任务 XML 刷屏。
        key_lines = [
            line.strip()
            for line in detail.splitlines()
            if any(key in line for key in ("任务名", "TaskName", "下次运行时间", "Next Run Time", "状态", "Status"))
        ]
        lines.append(f"计划任务：已安装（{task_name}）")
        lines.extend("  " + line for line in key_lines[:6])
    else:
        lines.append(f"计划任务：未安装或无法查询（{task_name}）")
    logger.info("%s", "\n".join(lines))
    return EXIT_OK
