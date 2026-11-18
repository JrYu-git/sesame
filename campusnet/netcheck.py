"""联网状态探测与 Dr.COM 门户发现。

判定顺序（与已知认证系统事实一致）：
  1. GET generate_204，204 且无跳转 => 在线；
  2. 备用 GET captive.apple.com，正文含 Success => 在线；
  3. 30x / 返回门户页面 => 被门户劫持；
  4. 两个探测都连接失败，且门户也不可达 => 无网络，禁止尝试登录。

所有请求都禁止自动跟随重定向，否则“302 到登录页”会被误判成 200 在线。
"""

from __future__ import annotations

import http.client
import ipaddress
import logging
import re
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Optional

from .config import Config, DEFAULT_PORTAL
from .util import preferred_console_encoding

logger = logging.getLogger("campusnet")

_MAX_BODY = 256 * 1024
_CREATE_NO_WINDOW = 0x08000000
_DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.6",
    "Accept-Encoding": "identity",
    "Cache-Control": "no-cache",
    "Pragma": "no-cache",
}
_PORTAL_MARKERS = ("dr.comwebloginid_", "ddddd", "upass")
_PRIVATE_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


class NetState(str, Enum):
    ONLINE = "online"
    CAPTIVE = "captive"
    OFFLINE = "offline"

    @property
    def label(self) -> str:
        return {
            NetState.ONLINE: "在线",
            NetState.CAPTIVE: "被门户劫持",
            NetState.OFFLINE: "无网络",
        }[self]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


@dataclass
class HttpProbe:
    url: str
    status: Optional[int] = None
    final_url: str = ""
    location: str = ""
    server: str = ""
    body: bytes = b""
    text: str = ""
    error: str = ""
    elapsed: float = 0.0

    @property
    def ok_response(self) -> bool:
        return self.status is not None

    @property
    def redirected(self) -> bool:
        return bool(self.status and 300 <= self.status < 400)

    @property
    def has_portal_page(self) -> bool:
        lower = self.text.lower()
        return any(marker in lower for marker in _PORTAL_MARKERS)


@dataclass
class ExternalAssessment:
    state: NetState
    reason: str
    gstatic: HttpProbe
    apple: HttpProbe
    hints: list[str] = field(default_factory=list)
    captive_evidence: bool = False

    @property
    def elapsed(self) -> float:
        return max(self.gstatic.elapsed, self.apple.elapsed)

    def detail_lines(self) -> list[str]:
        return [
            f"generate_204: {_describe_probe(self.gstatic)}",
            f"captive.apple: {_describe_probe(self.apple)}",
        ]


@dataclass
class NetworkInfo:
    gateways: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    error: str = ""


@dataclass
class PortalInfo:
    url: str
    login_url: str
    server: str
    status: int
    size: int
    source: str
    verified: bool

    @property
    def host(self) -> str:
        return urllib.parse.urlsplit(self.url).hostname or ""


@dataclass
class NetworkAssessment:
    state: NetState
    reason: str
    external: ExternalAssessment
    netinfo: NetworkInfo
    portal: Optional[PortalInfo] = None
    elapsed: float = 0.0

    @property
    def portal_url(self) -> str:
        return self.portal.url if self.portal else ""


def _decode_body(body: bytes, content_type: str) -> str:
    charset = ""
    match = re.search(r"charset\s*=\s*([\w-]+)", content_type or "", re.I)
    if match:
        charset = match.group(1)
    encodings = [charset, "gb18030", "utf-8", "latin-1"]
    for encoding in encodings:
        if not encoding:
            continue
        try:
            return body.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return body.decode("utf-8", errors="replace")


def http_get(
    url: str,
    timeout: float,
    *,
    allow_redirects: bool = False,
    max_bytes: int = _MAX_BODY,
) -> HttpProbe:
    """单次 GET；返回所有可诊断信息，不抛网络异常。"""
    started = time.monotonic()
    # 显式禁用系统代理：代理会让“302 到门户”变成 200，也会污染连通性判断。
    if allow_redirects:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    else:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _NoRedirect(),
        )
    request = urllib.request.Request(url, headers=_DEFAULT_HEADERS, method="GET")
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(max_bytes)
            headers = response.headers
            return HttpProbe(
                url=url,
                status=getattr(response, "status", None),
                final_url=response.geturl(),
                location=headers.get("Location", "") or "",
                server=headers.get("Server", "") or "",
                body=body,
                text=_decode_body(body, headers.get("Content-Type", "") or ""),
                elapsed=time.monotonic() - started,
            )
    except urllib.error.HTTPError as exc:
        # 3xx 在禁止跳转时也会走到这里，它仍然是一个有效响应。
        try:
            body = exc.read(max_bytes)
        except Exception:
            body = b""
        headers = exc.headers or {}
        return HttpProbe(
            url=url,
            status=exc.code,
            final_url=exc.geturl() or url,
            location=headers.get("Location", "") or "",
            server=headers.get("Server", "") or "",
            body=body,
            text=_decode_body(body, headers.get("Content-Type", "") or ""),
            elapsed=time.monotonic() - started,
        )
    except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
        return HttpProbe(
            url=url,
            error=f"{type(exc).__name__}: {exc}",
            elapsed=time.monotonic() - started,
        )
    except Exception as exc:  # 防御性兜底：探测失败不能拖垮巡检
        return HttpProbe(
            url=url,
            error=f"{type(exc).__name__}: {exc}",
            elapsed=time.monotonic() - started,
        )


def _describe_probe(probe: HttpProbe) -> str:
    if probe.error:
        return f"连接失败（{probe.error}）耗时 {probe.elapsed:.2f}s"
    parts = [f"HTTP {probe.status}"]
    if probe.location:
        parts.append(f"Location={probe.location}")
    parts.append(f"耗时 {probe.elapsed:.2f}s")
    return "，".join(parts)


def is_private_url(url: str) -> bool:
    try:
        host = urllib.parse.urlsplit(url).hostname
    except ValueError:
        return False
    if not host:
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in _PRIVATE_NETS)


def _resolve_location(base_url: str, location: str) -> str:
    if not location:
        return ""
    try:
        return urllib.parse.urljoin(base_url, location)
    except ValueError:
        return location


def _classify_external(gstatic: HttpProbe, apple: HttpProbe) -> ExternalAssessment:
    hints: list[str] = []
    captive_evidence = False

    # 明确在线：204 且无跳转。
    if gstatic.status == 204 and not gstatic.redirected:
        return ExternalAssessment(
            NetState.ONLINE,
            "generate_204 返回 204 且无跳转",
            gstatic,
            apple,
            hints,
            False,
        )

    # 备用在线判定；中国网络里 gstatic 可能被阻断，但 Apple 可达。
    if apple.status == 200 and "success" in apple.text.lower():
        return ExternalAssessment(
            NetState.ONLINE,
            "captive.apple.com 返回 Success",
            gstatic,
            apple,
            hints,
            False,
        )

    for probe in (gstatic, apple):
        if probe.redirected:
            target = _resolve_location(probe.url, probe.location)
            if target:
                hints.append(target)
            captive_evidence = True
        if probe.status == 200 and probe.has_portal_page:
            captive_evidence = True

    # 有 30x、门户页面，或任何非预期 200，均先视为劫持；后续若门户不可达再降级。
    if gstatic.status is not None or apple.status is not None:
        details: list[str] = []
        if gstatic.status is not None:
            details.append(f"generate_204={gstatic.status}")
        if apple.status is not None:
            details.append(f"apple={apple.status}")
        reason = "外网探测未得到 204/Success（" + "，".join(details) + "），疑似被门户劫持"
        if gstatic.status == 200 and not gstatic.has_portal_page and not gstatic.redirected:
            # 有些劫持页返回空 200；保留劫持判断，但记录证据级别较低。
            reason += "（generate_204 返回 200）"
        return ExternalAssessment(
            NetState.CAPTIVE,
            reason,
            gstatic,
            apple,
            _dedupe(hints),
            captive_evidence,
        )

    errors = [p.error for p in (gstatic, apple) if p.error]
    reason = "两个外网探测均连接失败"
    if errors:
        reason += f"（{errors[0]}）"
    return ExternalAssessment(
        NetState.OFFLINE,
        reason,
        gstatic,
        apple,
        hints,
        False,
    )


def _dedupe(values: Iterable[str]) -> list[str]:
    result: list[str] = []
    for value in values:
        value = (value or "").strip()
        if value and value not in result:
            result.append(value)
    return result


def check_external(config: Config, *, timeout: Optional[float] = None) -> ExternalAssessment:
    """并行检查两个外网探测点，整体耗时接近单个超时。"""
    timeout = timeout or config.connect_timeout
    with ThreadPoolExecutor(max_workers=2, thread_name_prefix="netprobe") as pool:
        g_future = pool.submit(http_get, config.gstatic_url, timeout)
        a_future = pool.submit(http_get, config.apple_url, timeout)
        gstatic = g_future.result()
        apple = a_future.result()
    return _classify_external(gstatic, apple)


def _ipv4_values(text: str) -> list[str]:
    result: list[str] = []
    for match in re.finditer(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])", text):
        value = match.group(1)
        try:
            address = ipaddress.IPv4Address(value)
        except ValueError:
            continue
        if str(address) not in result:
            result.append(str(address))
    return result


def read_network_info(timeout: float = 5.0) -> NetworkInfo:
    """解析 ipconfig 的默认网关和 DNS；不依赖 PowerShell 网络 cmdlet。"""
    try:
        proc = subprocess.run(
            # 必须带 /all，否则默认不显示 DNS 服务器。
            ["ipconfig", "/all"],
            capture_output=True,
            text=True,
            encoding=preferred_console_encoding(),
            errors="replace",
            timeout=timeout,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return NetworkInfo(error=f"ipconfig 执行失败：{exc}")
    if proc.returncode != 0:
        return NetworkInfo(error=(proc.stderr or "ipconfig 返回非零").strip()[:300])

    gateways: list[str] = []
    dns: list[str] = []
    section = ""
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            section = ""
            continue
        lower = stripped.lower()
        value = ""
        if "default gateway" in lower or "默认网关" in stripped or "預設閘道" in stripped:
            section = "gateway"
            _, _, value = stripped.partition(":")
            if not value:
                _, _, value = stripped.partition("：")
        elif "dns servers" in lower or "dns 服务器" in lower or "dns服务器" in lower or "dns 伺服器" in lower:
            section = "dns"
            _, _, value = stripped.partition(":")
            if not value:
                _, _, value = stripped.partition("：")
        elif section and line[:1].isspace() and ":" not in stripped and "：" not in stripped:
            value = stripped
        else:
            section = ""
            continue

        values = _ipv4_values(value)
        if section == "gateway":
            gateways.extend(v for v in values if v not in gateways)
        elif section == "dns":
            dns.extend(v for v in values if v not in dns)
    return NetworkInfo(gateways=gateways, dns_servers=dns)


def _origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return url
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, "/", "", ""))


def probe_portal(url: str, timeout: float, *, source: str = "配置") -> Optional[PortalInfo]:
    """访问候选地址并校验 Dr.COM 特征。"""
    probe = http_get(url, timeout, allow_redirects=True)
    if probe.status is None:
        logger.debug("门户候选失败 %s：%s", url, probe.error)
        return None
    markers = probe.has_portal_page
    server_is_drcom = "drcom" in (probe.server or "").lower()
    verified = server_is_drcom or markers
    if not verified:
        logger.debug(
            "地址 %s 可访问但不是 Dr.COM 门户：HTTP %s Server=%s",
            url,
            probe.status,
            probe.server or "(空)",
        )
        return None

    final_url = probe.final_url or url
    # 已知登录 POST 端点是门户根路径；若候选本身带 /eportal/ 或查询参数则保留。
    parts = urllib.parse.urlsplit(url)
    if parts.path in ("", "/") and not parts.query:
        login_url = _origin(url)
    else:
        login_url = url
    return PortalInfo(
        url=final_url,
        login_url=login_url,
        server=probe.server or "(未提供)",
        status=probe.status,
        size=len(probe.body),
        source=source,
        verified=True,
    )


def discover_portal(
    config: Config,
    *,
    hints: Optional[list[str]] = None,
    netinfo: Optional[NetworkInfo] = None,
) -> Optional[PortalInfo]:
    """按“配置 -> 劫持 Location -> 默认网关 -> 已知地址”顺序探测真实门户。

    不会做网段扫描，只访问少量明确候选；每个候选超时 2 秒。
    """
    netinfo = netinfo or read_network_info()
    candidates: list[tuple[str, str]] = []
    candidates.append((config.portal, "配置"))
    for hint in hints or []:
        if hint.lower().startswith(("http://", "https://")):
            candidates.append((hint, "劫持 Location"))
    for gateway in netinfo.gateways:
        candidates.append((f"http://{gateway}/", "默认网关"))
        candidates.append((f"http://{gateway}/eportal/", "默认网关 /eportal"))
    candidates.append((DEFAULT_PORTAL, "已知 portal"))

    seen: set[str] = set()
    timeout = max(1.0, min(2.5, config.connect_timeout))
    for url, source in candidates:
        key = url.strip()
        if not key or key in seen:
            continue
        seen.add(key)
        portal = probe_portal(key, timeout, source=source)
        if portal:
            return portal
    return None


def assess_network(config: Config, *, need_portal: bool = False) -> NetworkAssessment:
    """综合外网探测和门户发现，给出三态结论。"""
    started = time.monotonic()
    external = check_external(config)
    netinfo = read_network_info()

    if external.state is NetState.ONLINE and not need_portal:
        return NetworkAssessment(
            state=NetState.ONLINE,
            reason=external.reason,
            external=external,
            netinfo=netinfo,
            elapsed=time.monotonic() - started,
        )

    portal = discover_portal(config, hints=external.hints, netinfo=netinfo)

    if external.state is NetState.ONLINE:
        return NetworkAssessment(
            state=NetState.ONLINE,
            reason=external.reason,
            external=external,
            netinfo=netinfo,
            portal=portal,
            elapsed=time.monotonic() - started,
        )

    if external.state is NetState.CAPTIVE:
        if portal is not None or external.captive_evidence:
            return NetworkAssessment(
                state=NetState.CAPTIVE,
                reason=external.reason,
                external=external,
                netinfo=netinfo,
                portal=portal,
                elapsed=time.monotonic() - started,
            )
        # 只有异常 HTTP 状态、没有跳转也没有门户：更可能是外部服务故障。
        return NetworkAssessment(
            state=NetState.OFFLINE,
            reason=external.reason + "；且未发现 Dr.COM 门户",
            external=external,
            netinfo=netinfo,
            portal=None,
            elapsed=time.monotonic() - started,
        )

    # 外网连接全失败，但门户可达 => 本地网络在，只是被认证拦截。
    if portal is not None:
        return NetworkAssessment(
            state=NetState.CAPTIVE,
            reason="外网不可达，但 Dr.COM 门户可达，判定为未认证",
            external=external,
            netinfo=netinfo,
            portal=portal,
            elapsed=time.monotonic() - started,
        )
    return NetworkAssessment(
        state=NetState.OFFLINE,
        reason=external.reason + "；Dr.COM 门户也不可达",
        external=external,
        netinfo=netinfo,
        portal=None,
        elapsed=time.monotonic() - started,
    )


def wait_until_online(config: Config, seconds: float) -> tuple[bool, ExternalAssessment]:
    """登录后复测外网；这是“真成功”的唯一标准。"""
    deadline = time.monotonic() + max(0.0, seconds)
    last = check_external(config)
    if last.state is NetState.ONLINE:
        return True, last
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0.2:
            break
        time.sleep(min(1.0, remaining))
        last = check_external(config, timeout=max(0.8, min(2.0, remaining)))
        if last.state is NetState.ONLINE:
            return True, last
    return False, last
