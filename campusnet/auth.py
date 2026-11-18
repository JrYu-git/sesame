"""Dr.COM 登录请求构造、发送和结果解析。

已知事实：
  * POST http://<portal>/，application/x-www-form-urlencoded；
  * 字段 DDDDD / upass / 0MKKey / R1 / R2 / R3 / R6 / para；
  * 成功页含 Dr.COMWebLoginID_3.htm，失败页含 Dr.COMWebLoginID_2.htm；
  * 两种结果都是 HTTP 200，所以只看状态码一定会误判。

额外防御：登录页自身的 JavaScript 同时声明了 authsuccess/authfail 两个字符串，
所以不能简单地“搜到 _3 就算成功”。解析时优先看 HTML 注释
<!--Dr.COMWebLoginID_N.htm-->，其次看最终 URL，最后才看标记数量。
"""

from __future__ import annotations

import html
import http.client
import http.cookiejar
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Optional

from .netcheck import _DEFAULT_HEADERS

logger = logging.getLogger("campusnet")

_FORM_FIELDS = ("DDDDD", "upass", "0MKKey", "R1", "R2", "R3", "R6", "para")
_MAX_BODY = 512 * 1024
_CREATE_NO_WINDOW = 0x08000000
_COMMENT_MARKER = re.compile(r"<!--\s*Dr\.COMWebLoginID_([123])\.htm\s*-->", re.I)
_URL_MARKER = re.compile(r"Dr\.COMWebLoginID_([123])\.htm", re.I)
_MSGA = re.compile(r"\bmsga\s*=\s*(['\"])(.*?)\1", re.I | re.S)


class AuthError(RuntimeError):
    """请求构造或发送失败。"""


@dataclass
class LoginResponse:
    attempted: bool
    used_username: str
    http_status: Optional[int] = None
    outcome: str = "unknown"  # success / failure / unknown
    marker_code: Optional[int] = None
    marker_source: str = ""
    msga: str = ""
    response_url: str = ""
    body_size: int = 0
    elapsed: float = 0.0
    error: str = ""

    @property
    def success(self) -> bool:
        return self.outcome == "success"

    def failure_reason(self) -> str:
        if self.error:
            return f"请求未完成：{self.error}"
        if self.msga:
            return f"门户返回失败，msga 原文：{self.msga}"
        if self.marker_code == 2:
            return "门户返回 Dr.COMWebLoginID_2.htm（失败页），但页面中没有 msga"
        if self.marker_code == 1:
            return "门户返回 Dr.COMWebLoginID_1.htm（登录页），账号/密码未被接受，但页面中没有 msga"
        if self.outcome == "unknown":
            return (
                f"无法识别登录响应（HTTP {self.http_status}，"
                f"{self.body_size} 字节），既没有成功标记也没有失败标记"
            )
        return "登录失败，门户未给出更具体原因"


def build_form_fields(username: str, password: str) -> list[tuple[str, str]]:
    """保持门户要求的字段顺序。"""
    return [
        ("DDDDD", username),
        ("upass", password),
        ("0MKKey", "123456"),
        ("R1", "00D0"),
        ("R2", "0"),
        ("R3", "0"),
        ("R6", "0"),
        ("para", "00"),
    ]


def build_form_body(username: str, password: str) -> bytes:
    """页面声明 GBK；非 GBK 字符会明确报错，而不是静默替换坏密码。"""
    try:
        encoded = urllib.parse.urlencode(
            build_form_fields(username, password),
            encoding="gbk",
            errors="strict",
        )
    except UnicodeEncodeError as exc:
        raise AuthError("密码/账号含有 GBK 无法表示的字符，请确认凭据") from exc
    return encoded.encode("ascii")


def _decode_html(body: bytes, content_type: str) -> str:
    charset = ""
    match = re.search(r"charset\s*=\s*([\w-]+)", content_type or "", re.I)
    if match:
        charset = match.group(1)
    for encoding in (charset, "gb18030", "gbk", "utf-8", "latin-1"):
        if not encoding:
            continue
        try:
            return body.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return body.decode("utf-8", errors="replace")


def _unescape_js(value: str) -> str:
    value = value.replace("\\/", "/")
    value = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), value)
    value = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), value)
    value = value.replace("\\'", "'").replace('\\"', '"').replace("\\\\", "\\")
    return html.unescape(value)


def extract_msga(text: str) -> str:
    match = _MSGA.search(text or "")
    if not match:
        return ""
    value = _unescape_js(match.group(2))
    value = "".join(ch if ch >= " " or ch in "\t" else " " for ch in value).strip()
    return value[:500]


def parse_login_response(
    text: str,
    final_url: str,
    http_status: Optional[int],
    body_size: int,
    used_username: str,
) -> LoginResponse:
    """按注释标记 -> URL 标记 -> 标记计数 -> msga 的顺序判定。"""
    comment = _COMMENT_MARKER.search(text or "")
    url_match = _URL_MARKER.search(final_url or "")
    comment_code = int(comment.group(1)) if comment else None
    url_code = int(url_match.group(1)) if url_match else None
    success_count = len(re.findall(r"Dr\.COMWebLoginID_3\.htm", text or "", re.I))
    failure_count = len(re.findall(r"Dr\.COMWebLoginID_2\.htm", text or "", re.I))
    msga = extract_msga(text)

    response = LoginResponse(
        attempted=True,
        used_username=used_username,
        http_status=http_status,
        msga=msga,
        response_url=final_url,
        body_size=body_size,
    )

    # 失败页若带 msga，优先级最高：即使页面还残留成功标记也不能算成功。
    if msga or comment_code == 2 or url_code == 2:
        response.outcome = "failure"
        response.marker_code = comment_code or url_code or 2
        response.marker_source = "msga" if msga else ("HTML 注释" if comment_code else "URL")
        return response

    if comment_code == 3:
        response.outcome = "success"
        response.marker_code = 3
        response.marker_source = "HTML 注释"
        return response
    if url_code == 3:
        response.outcome = "success"
        response.marker_code = 3
        response.marker_source = "URL"
        return response

    # 登录页注释为 _1，且 JS 里通常同时有 _2/_3 常量，不能据此判成功。
    if comment_code == 1 or url_code == 1:
        response.outcome = "failure"
        response.marker_code = 1
        response.marker_source = "HTML 注释" if comment_code else "URL"
        return response

    if success_count and not failure_count:
        response.outcome = "success"
        response.marker_code = 3
        response.marker_source = "页面正文标记"
        return response
    if failure_count and not success_count:
        response.outcome = "failure"
        response.marker_code = 2
        response.marker_source = "页面正文标记"
        return response
    if success_count and failure_count:
        response.outcome = "unknown"
        response.marker_source = "正文同时含成功/失败标记，无法可靠判定"
        return response

    response.outcome = "unknown"
    return response


def post_login(
    login_url: str,
    username: str,
    password: str,
    timeout: float,
) -> LoginResponse:
    """发送一次真实登录 POST，并解析响应；不负责节流。"""
    started = time.monotonic()
    try:
        body = build_form_body(username, password)
    except AuthError as exc:
        return LoginResponse(
            attempted=False,
            used_username=username,
            error=str(exc),
            elapsed=time.monotonic() - started,
        )

    parts = urllib.parse.urlsplit(login_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    headers = dict(_DEFAULT_HEADERS)
    headers.update(
        {
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": login_url,
            "Origin": origin,
            "Connection": "close",
        }
    )
    request = urllib.request.Request(
        login_url,
        data=body,
        headers=headers,
        method="POST",
    )
    cookie_jar = http.cookiejar.CookieJar()
    # 不用系统代理：校园门户和外网探测都应走真实链路。
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(cookie_jar),
    )

    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(_MAX_BODY)
            status = getattr(response, "status", None)
            final_url = response.geturl() or login_url
            content_type = response.headers.get("Content-Type", "") or ""
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(_MAX_BODY)
        except Exception:
            raw = b""
        status = exc.code
        final_url = exc.geturl() or login_url
        content_type = (exc.headers or {}).get("Content-Type", "") or ""
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        return LoginResponse(
            attempted=True,
            used_username=username,
            error=f"{type(exc).__name__}: {exc}",
            elapsed=time.monotonic() - started,
        )
    except Exception as exc:  # 防御性兜底
        return LoginResponse(
            attempted=True,
            used_username=username,
            error=f"{type(exc).__name__}: {exc}",
            elapsed=time.monotonic() - started,
        )

    text = _decode_html(raw, content_type)
    result = parse_login_response(text, final_url, status, len(raw), username)
    result.elapsed = time.monotonic() - started
    return result


def looks_like_account_error(msga: str) -> bool:
    """判断失败是否可能由运营商后缀引起，而不是密码错误。"""
    value = (msga or "").lower()
    needles = (
        "userid error",
        "user id error",
        "userid",
        "user not exist",
        "no such user",
        "invalid user",
        "username error",
        "account error",
        "account not exist",
        "用户不存在",
        "账号不存在",
        "帐号不存在",
        "用户名错误",
        "帐号错误",
    )
    return any(needle in value for needle in needles)


def dry_run_text(login_url: str, username: str, password_placeholder: str = "***") -> str:
    """生成不含真实密码的请求预览。"""
    fields = build_form_fields(username, password_placeholder)
    shown_body = "&".join(
        f"{urllib.parse.quote_plus(key, encoding='gbk')}="
        f"{urllib.parse.quote_plus(value, encoding='gbk')}"
        for key, value in fields
    )
    # 上面会把 *** 编码成 %2A%2A%2A；为了可读性，预览里还原成 ***。
    shown_body = shown_body.replace("%2A%2A%2A", "***")
    lines = [
        "[dry-run] 将要发送（不会真正发出）：",
        f"POST {login_url}",
        "Content-Type: application/x-www-form-urlencoded",
        f"Referer: {login_url}",
        "表单字段（GBK 百分号编码）：",
    ]
    for key, value in fields:
        lines.append(f"  {key}={value}")
    lines.append("请求体预览：")
    lines.append(f"  {shown_body}")
    lines.append("注意：真实 upass 仅存在于内存，日志/预览/控制台一律显示 ***。")
    return "\n".join(lines)
