"""Windows 凭据安全存储。

选择 DPAPI（CryptProtectData，CurrentUser 范围），原因：
  * cmdkey 能写入 Windows 凭据管理器，但不提供可脚本化读取明文密码的接口，
    无法满足“无人值守巡检”的需求；
  * DPAPI 密文只允许当前 Windows 用户解密，且不需要额外安装依赖；
  * 密文保存到 %USERPROFILE%\\.campusnet\\cred.bin，配置/脚本/命令行中永远没有明文。

同时尽量用 icacls 移除数据目录的继承权限，只保留当前用户。
"""

from __future__ import annotations

import csv
import ctypes
import io
import json
import logging
import os
import re
import subprocess
from ctypes import wintypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from .logging_setup import register_secret
from .util import atomic_write_bytes, preferred_console_encoding

logger = logging.getLogger("campusnet")

_CRED_MAGIC = b"CN1"
_ENTROPY = b"campusnet.dpapi.current-user.v1"
_CRYPTPROTECT_UI_FORBIDDEN = 0x01
_IS_WINDOWS = os.name == "nt"
_CREATE_NO_WINDOW = 0x08000000 if _IS_WINDOWS else 0


class CredentialError(RuntimeError):
    """凭据不存在、损坏或 DPAPI 调用失败。"""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [
        ("cbData", wintypes.DWORD),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


if _IS_WINDOWS:
    _crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    _crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),  # pDataIn
        wintypes.LPCWSTR,  # szDataDescr
        ctypes.POINTER(_DATA_BLOB),  # pOptionalEntropy
        ctypes.c_void_p,  # pvReserved
        ctypes.c_void_p,  # pPromptStruct
        wintypes.DWORD,  # dwFlags
        ctypes.POINTER(_DATA_BLOB),  # pDataOut
    ]
    _crypt32.CryptProtectData.restype = wintypes.BOOL

    _crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(_DATA_BLOB),  # pDataIn
        ctypes.POINTER(wintypes.LPWSTR),  # ppszDataDescr
        ctypes.POINTER(_DATA_BLOB),  # pOptionalEntropy
        ctypes.c_void_p,  # pvReserved
        ctypes.c_void_p,  # pPromptStruct
        wintypes.DWORD,  # dwFlags
        ctypes.POINTER(_DATA_BLOB),  # pDataOut
    ]
    _crypt32.CryptUnprotectData.restype = wintypes.BOOL

    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p


def _blob_from_bytes(data: bytes) -> tuple[_DATA_BLOB, ctypes.Array]:
    """返回 (BLOB, 缓冲区)；缓冲区必须活到 API 调用结束。"""
    if not data:
        raise CredentialError("DPAPI 不接受空数据")
    buffer = ctypes.create_string_buffer(data, len(data))
    blob = _DATA_BLOB(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_ubyte)))
    return blob, buffer


def _free_output_blob(blob: _DATA_BLOB) -> None:
    if blob.pbData:
        _kernel32.LocalFree(ctypes.cast(blob.pbData, ctypes.c_void_p))


def _protect(data: bytes) -> bytes:
    if not _IS_WINDOWS:
        raise CredentialError("DPAPI 仅支持 Windows")
    in_blob, _in_buffer = _blob_from_bytes(data)
    entropy_blob, _entropy_buffer = _blob_from_bytes(_ENTROPY)
    out_blob = _DATA_BLOB()
    ok = _crypt32.CryptProtectData(
        ctypes.byref(in_blob),
        "campusnet credential",
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise CredentialError(f"DPAPI 加密失败：{ctypes.WinError(ctypes.get_last_error())}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _free_output_blob(out_blob)


def _unprotect(data: bytes) -> bytes:
    if not _IS_WINDOWS:
        raise CredentialError("DPAPI 仅支持 Windows")
    if not data:
        raise CredentialError("DPAPI 密文为空")
    in_blob, _in_buffer = _blob_from_bytes(data)
    entropy_blob, _entropy_buffer = _blob_from_bytes(_ENTROPY)
    out_blob = _DATA_BLOB()
    description = wintypes.LPWSTR()
    ok = _crypt32.CryptUnprotectData(
        ctypes.byref(in_blob),
        ctypes.byref(description),
        ctypes.byref(entropy_blob),
        None,
        None,
        _CRYPTPROTECT_UI_FORBIDDEN,
        ctypes.byref(out_blob),
    )
    if not ok:
        raise CredentialError(f"DPAPI 解密失败：{ctypes.WinError(ctypes.get_last_error())}")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        _free_output_blob(out_blob)
        if description:
            _kernel32.LocalFree(ctypes.cast(description, ctypes.c_void_p))


@dataclass
class Credential:
    username: str
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        # 注册后，即使别处误写日志，formatter 也会打码。
        register_secret(self.password)


def current_user_identity() -> tuple[str, Optional[str]]:
    """用 whoami /user 获取 (DOMAIN\\user, SID)；失败返回 ("", None)。"""
    if not _IS_WINDOWS:
        return "", None
    try:
        result = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            encoding=preferred_console_encoding(),
            errors="replace",
            timeout=8,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return "", None
    if result.returncode != 0:
        return "", None
    for row in csv.reader(io.StringIO(result.stdout)):
        name = ""
        sid = ""
        for cell in row:
            match = re.search(r"S-1-5-\d+(?:-\d+)+", cell)
            if match:
                sid = match.group(0)
            elif cell.strip():
                name = cell.strip()
        if sid:
            return name, sid
    return "", None


def current_user_sid() -> Optional[str]:
    return current_user_identity()[1]


def _run_icacls(path: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["icacls", str(path), *args, "/Q"],
        capture_output=True,
        text=True,
        encoding=preferred_console_encoding(),
        errors="replace",
        timeout=15,
        creationflags=_CREATE_NO_WINDOW,
    )


def _acl_has_allow(path: Path, principals: list[str], *, explicit_only: bool) -> bool:
    """检查 icacls 结果里当前用户是否真的有一条允许 ACE。

    某些受限环境里 icacls 会返回 0，但实际输出 "Failed processing"；
    不能只看返回码。explicit_only=True 时排除继承 ACE。
    """
    try:
        proc = subprocess.run(
            ["icacls", str(path)],
            capture_output=True,
            text=True,
            encoding=preferred_console_encoding(),
            errors="replace",
            timeout=10,
            creationflags=_CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    if proc.returncode != 0:
        return False
    names = [name.lower() for name in principals if name]
    for line in proc.stdout.splitlines():
        lower = line.lower()
        if not any(name in lower for name in names):
            continue
        if "(deny)" in lower or "(f)" not in lower:
            continue
        if explicit_only and "(i)" in lower:
            continue
        return True
    return False


def _acl_has_explicit_allow(path: Path, principals: list[str]) -> bool:
    return _acl_has_allow(path, principals, explicit_only=True)


def _reset_acl(path: Path) -> None:
    """恢复继承 ACL，作为收紧失败后的安全回滚。"""
    try:
        _run_icacls(path, "/reset", "/T", "/C")
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("ACL 回滚失败（%s）：%s", path, exc)


def tighten_acl(path: Path, *, directory: bool) -> bool:
    """给当前用户授予完全控制，再尝试移除继承 ACE。

    关键安全顺序：**先 grant、验证，再 inheritance:r**。
    如果先移除继承而 grant 失败，目录会变成谁都读不了；旧实现曾出现这个问题。
    对非空目录不主动移除继承，避免影响已有文件。
    """
    path = Path(path)
    if not path.exists():
        return False
    if not _IS_WINDOWS:
        try:
            path.chmod(0o700 if directory else 0o600)
            return True
        except OSError:
            return False

    user_name, sid = current_user_identity()
    if not sid:
        logger.debug("无法获取当前用户 SID，跳过 ACL 收紧：%s", path)
        return False
    principals = [sid, user_name]
    domain = os.environ.get("USERDOMAIN", "").strip()
    user = os.environ.get("USERNAME", "").strip()
    if domain and user:
        principals.append(f"{domain}\\{user}")

    if directory:
        try:
            non_empty = any(path.iterdir())
        except OSError:
            return False
        if non_empty:
            # 只补授权，不动继承；宁可不完全收紧，也不能锁死日志/凭据。
            try:
                _run_icacls(path, "/grant:r", f"*{sid}:(OI)(CI)F", "/C")
            except (OSError, subprocess.SubprocessError):
                return False
            return _acl_has_allow(path, principals, explicit_only=False)

    spec = f"*{sid}:(OI)(CI)F" if directory else f"*{sid}:F"
    try:
        # 第一步：先确保当前用户有权限（显式 ACE）。
        _run_icacls(path, "/grant:r", spec, "/C")
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("ACL 授权失败（%s）：%s", path, exc)
        return False

    if not _acl_has_explicit_allow(path, principals):
        logger.debug("ACL 授权未生效，保留原继承权限：%s", path)
        return False

    if not directory:
        # 单文件不常走这里；同样先授权再移除继承。
        pass
    try:
        # 第二步：授权已确认后再移除继承。
        _run_icacls(path, "/inheritance:r", "/C")
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("移除继承 ACL 失败（%s）：%s", path, exc)
        return _acl_has_explicit_allow(path, principals)

    if not _acl_has_explicit_allow(path, principals):
        logger.debug("移除继承后当前用户 ACE 丢失，回滚：%s", path)
        _reset_acl(path)
        return False
    return True


def prepare_home(home: Path) -> bool:
    """创建数据目录。

    * 新建目录：空目录上先授权再移除继承，安全收紧；
    * 已存在目录：只做非破坏性检查，不重写 ACL（避免把已有文件锁死）。
    """
    home = Path(home)
    existed = home.exists()
    home.mkdir(parents=True, exist_ok=True)
    if existed:
        user_name, sid = current_user_identity()
        principals = [sid or "", user_name]
        return _acl_has_allow(home, principals, explicit_only=False)
    return tighten_acl(home, directory=True)


class CredentialStore:
    """cred.bin = b'CN1' + DPAPI(JSON{username,password})。"""

    def __init__(self, home: Path):
        self.home = Path(home)
        self.path = self.home / "cred.bin"

    @property
    def exists(self) -> bool:
        try:
            return self.path.is_file() and self.path.stat().st_size > len(_CRED_MAGIC)
        except OSError:
            return False

    def save(self, credential: Credential) -> None:
        if not credential.username.strip():
            raise CredentialError("账号不能为空")
        if not credential.password:
            raise CredentialError("密码不能为空")
        # 新建目录时在这里也做一次安全收紧；已存在目录只做非破坏性检查。
        prepare_home(self.home)
        payload = json.dumps(
            {
                "version": 1,
                "username": credential.username,
                "password": credential.password,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        encrypted = _protect(payload)
        atomic_write_bytes(self.path, _CRED_MAGIC + encrypted, mode=0o600)
        # 目录 ACL 在 CLI 启动时已尝试收紧；新文件会继承目录上的显式 ACE。
        # 不在这里对单文件再跑 icacls：受限/低完整性环境会误报失败，而 DPAPI
        # 已经保证只有当前用户能解密。

    def load(self) -> Credential:
        if not self.exists:
            raise CredentialError("尚未保存凭据，请先运行 python run.py enroll")
        try:
            raw = self.path.read_bytes()
        except OSError as exc:
            raise CredentialError(f"读取凭据文件失败：{exc}") from exc
        if not raw.startswith(_CRED_MAGIC):
            raise CredentialError("凭据文件格式不正确（缺少 CN1 头）")
        try:
            payload = json.loads(_unprotect(raw[len(_CRED_MAGIC) :]).decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, CredentialError) as exc:
            raise CredentialError(f"凭据解密/解析失败：{exc}") from exc
        username = str(payload.get("username") or "").strip()
        password = str(payload.get("password") or "")
        if not username or not password:
            raise CredentialError("凭据内容不完整")
        return Credential(username=username, password=password)

    def delete(self) -> bool:
        try:
            self.path.unlink()
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise CredentialError(f"删除凭据失败：{exc}") from exc
