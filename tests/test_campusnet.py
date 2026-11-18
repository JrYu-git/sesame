"""纯标准库自测：不访问学校门户，用本地 HTTP 服务模拟 Dr.COM。

运行：
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import logging
import os
import secrets
import shutil
import threading
import unittest
import urllib.parse
import uuid
from contextlib import contextmanager
from dataclasses import replace
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Iterator
from unittest import mock

from campusnet import auth
from campusnet.config import Config
from campusnet.logging_setup import (
    clear_secrets,
    close_logging,
    redact_text,
    register_secret,
    setup_logging,
)
from campusnet.netcheck import (
    NetState,
    NetworkInfo,
    probe_portal,
    read_network_info,
)
from campusnet.security import Credential, CredentialStore
from campusnet.service import resolve_usernames, run_check
from campusnet.state import StateStore
from campusnet.tasks import build_task_xml
from campusnet.util import now_utc

# 测试密码每次随机生成，避免源码里出现任何像真实密码的固定字符串。
TEST_PASSWORD = "P@ss-测试-" + secrets.token_hex(4) + "!"
# 不用 tempfile.mkdtemp：在当前受限环境里它生成的目录 ACL 不可写；
# 改用普通 Path.mkdir 的可见目录，测试结束再清理。
TEST_TMP_ROOT = Path(__file__).resolve().parent / "selftest-tmp"
TEST_TMP_ROOT.mkdir(parents=True, exist_ok=True)


def make_temp_home() -> Path:
    path = TEST_TMP_ROOT / ("case-" + uuid.uuid4().hex[:12])
    path.mkdir(parents=True)
    return path


@contextmanager
def temp_home() -> Iterator[Path]:
    path = make_temp_home()
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def make_config(home: Path, portal: str, gstatic: str, apple: str) -> Config:
    return Config(
        home=home,
        portal=portal,
        username="testuser@cmcc",
        fallback_username="testuser",
        interval_minutes=6,
        min_login_interval_minutes=8,
        max_logins_per_hour=4,
        connect_timeout=2.0,
        post_login_wait_seconds=3.0,
        log_max_bytes=1024 * 1024,
        log_backup_count=2,
        log_level="DEBUG",
        notify=False,
        gstatic_url=gstatic,
        apple_url=apple,
    )


class _DummyServer:
    """一个同时扮演门户和连通性探测点的小型 HTTP 服务。"""

    def __init__(self, password: str, *, always_fail: bool = False):
        self.password = password
        self.always_fail = always_fail
        self.authenticated = False
        self.post_count = 0
        self.post_bodies: list[bytes] = []
        self.last_form: dict[str, list[str]] = {}
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # noqa: A003
                return

            def _send(self, status: int, body: bytes = b"", content_type="text/html; charset=gbk"):
                self.send_response_only(status)
                self.send_header("Server", "DrcomServer1.0")
                if content_type:
                    self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _portal_page(self):
                return (
                    "<html><head><!--Dr.COMWebLoginID_1.htm--></head>"
                    "<body>DDDDD upass 登录</body></html>"
                ).encode("gbk")

            def do_GET(self):  # noqa: N802
                if self.path == "/generate_204":
                    if owner.authenticated:
                        self._send(204, b"", content_type=None)
                    else:
                        self.send_response_only(302)
                        self.send_header("Server", "DrcomServer1.0")
                        self.send_header("Location", "/portal")
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                    return
                if self.path == "/hotspot-detect.html":
                    if owner.authenticated:
                        self._send(200, b"<HTML><TITLE>Success</TITLE></HTML>")
                    else:
                        self._send(200, b"<html><body>login</body></html>")
                    return
                if self.path in ("/", "/portal"):
                    self._send(200, self._portal_page())
                    return
                self._send(404, b"not found")

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                owner.post_count += 1
                owner.post_bodies.append(body)
                form = urllib.parse.parse_qs(body.decode("ascii"), encoding="gbk")
                owner.last_form = form
                ok = (
                    not owner.always_fail
                    and form.get("DDDDD") == ["testuser@cmcc"]
                    and form.get("upass") == [owner.password]
                )
                if ok:
                    owner.authenticated = True
                    page = (
                        "<html><head><title>注销页</title>"
                        "<!--Dr.COMWebLoginID_3.htm--></head><body>logout</body></html>"
                    ).encode("gbk")
                else:
                    page = (
                        "<html><head><!--Dr.COMWebLoginID_2.htm--></head>"
                        "<body><script>msga='userid error1';</script></body></html>"
                    ).encode("gbk")
                self._send(200, page)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        host, port = self.httpd.server_address[:2]
        self.base = f"http://{host}:{port}"

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=3)


class ParseTests(unittest.TestCase):
    def test_success_comment(self):
        result = auth.parse_login_response(
            "<!--Dr.COMWebLoginID_3.htm--><title>注销页</title>",
            "http://portal.example/",
            200,
            30,
            "testuser@cmcc",
        )
        self.assertTrue(result.success)
        self.assertEqual(result.marker_code, 3)

    def test_failure_msga(self):
        result = auth.parse_login_response(
            "<!--Dr.COMWebLoginID_2.htm--><script>msga='userid error1';</script>",
            "http://portal.example/",
            200,
            60,
            "testuser@cmcc",
        )
        self.assertFalse(result.success)
        self.assertEqual(result.msga, "userid error1")
        self.assertIn("msga 原文：userid error1", result.failure_reason())

    def test_login_page_with_both_js_constants_is_not_success(self):
        # 真实登录页会同时声明 authsuccess 与 authfail，不能误判。
        text = (
            "<!--Dr.COMWebLoginID_1.htm-->"
            "<script>authsuccess='Dr.COMWebLoginID_3.htm';"
            "authfail='Dr.COMWebLoginID_2.htm';</script>"
        )
        result = auth.parse_login_response(text, "http://portal.example/", 200, 100, "u")
        self.assertFalse(result.success)
        self.assertEqual(result.marker_code, 1)

    def test_msga_escaping(self):
        result = auth.parse_login_response(
            "<!--Dr.COMWebLoginID_2.htm--><script>msga='\\u7528\\u6237\\u4e0d\\u5b58\\u5728';</script>",
            "http://portal.example/",
            200,
            80,
            "u",
        )
        self.assertEqual(result.msga, "用户不存在")

    def test_body_success_without_comment(self):
        result = auth.parse_login_response(
            "<meta http-equiv='refresh' content='0;url=Dr.COMWebLoginID_3.htm'>",
            "http://portal.example/",
            200,
            80,
            "u",
        )
        self.assertTrue(result.success)

    def test_form_order_and_gbk(self):
        body = auth.build_form_body("testuser@cmcc", TEST_PASSWORD)
        self.assertTrue(body.startswith(b"DDDDD=testuser%40cmcc&upass="))
        form = urllib.parse.parse_qs(body.decode("ascii"), encoding="gbk")
        self.assertEqual(form["DDDDD"], ["testuser@cmcc"])
        self.assertEqual(form["upass"], [TEST_PASSWORD])
        self.assertEqual(form["0MKKey"], ["123456"])
        self.assertEqual(form["R1"], ["00D0"])
        self.assertEqual(form["para"], ["00"])

    def test_dry_run_has_no_password(self):
        preview = auth.dry_run_text("http://portal.example/", "testuser@cmcc")
        self.assertIn("upass=***", preview)
        self.assertNotIn(TEST_PASSWORD, preview)


class RedactionTests(unittest.TestCase):
    def tearDown(self):
        close_logging()
        clear_secrets()

    def test_redact_text(self):
        register_secret(TEST_PASSWORD)
        text = f"password={TEST_PASSWORD} upass={TEST_PASSWORD} raw {TEST_PASSWORD}"
        redacted = redact_text(text)
        self.assertNotIn(TEST_PASSWORD, redacted)
        self.assertIn("***", redacted)
        self.assertIn("upass=***", redacted)

    def test_log_file_never_contains_password(self):
        with temp_home() as td:
            config = make_config(Path(td), "http://127.0.0.1:1/", "http://127.0.0.1:1/a", "http://127.0.0.1:1/b")
            setup_logging(config, console=False)
            register_secret(TEST_PASSWORD)
            logging.getLogger("campusnet").info(
                "测试 password=%s upass=%s raw=%s", TEST_PASSWORD, TEST_PASSWORD, TEST_PASSWORD
            )
            close_logging()
            content = config.log_path.read_text(encoding="utf-8")
            self.assertNotIn(TEST_PASSWORD, content)
            self.assertIn("***", content)


class SecurityTests(unittest.TestCase):
    def test_dpapi_roundtrip_and_no_plaintext(self):
        with temp_home() as td:
            store = CredentialStore(Path(td))
            store.save(Credential("test@cmcc", TEST_PASSWORD))
            self.assertTrue(store.exists)
            raw = store.path.read_bytes()
            self.assertNotIn(TEST_PASSWORD.encode("utf-8"), raw)
            self.assertNotIn(TEST_PASSWORD.encode("gbk"), raw)
            loaded = store.load()
            self.assertEqual(loaded.username, "test@cmcc")
            self.assertEqual(loaded.password, TEST_PASSWORD)


class StateTests(unittest.TestCase):
    def test_min_interval_and_hourly_cap(self):
        with temp_home() as td:
            config = make_config(Path(td), "http://127.0.0.1:1/", "http://127.0.0.1:1/a", "http://127.0.0.1:1/b")
            store = StateStore(config)
            start = now_utc()

            self.assertTrue(store.can_attempt(start).allowed)
            store.record_attempt(config.username, config.portal, start)
            self.assertFalse(store.can_attempt(start + timedelta(minutes=1)).allowed)
            self.assertTrue(store.can_attempt(start + timedelta(minutes=8, seconds=1)).allowed)

            # 再补 3 次，达到每小时 4 次上限。
            for offset in (10, 20, 30):
                store.record_attempt(config.username, config.portal, start + timedelta(minutes=offset))
            decision = store.can_attempt(start + timedelta(minutes=39))
            self.assertFalse(decision.allowed)
            self.assertIn("上限", decision.reason)
            self.assertTrue(store.can_attempt(start + timedelta(hours=1, minutes=1)).allowed)

    def test_empty_config_uses_credential_and_derives_fallback(self):
        with temp_home() as td:
            config = make_config(Path(td), "http://portal.example/", "http://x/a", "http://x/b")
            empty = replace(config, username="", fallback_username="")
            self.assertEqual(
                resolve_usernames(empty, "student@cmcc"),
                ["student@cmcc", "student"],
            )


class SchedulerXmlTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows only")
    def test_xml_has_interval_logon_and_no_secret(self):
        with temp_home() as td:
            config = make_config(Path(td), "http://portal.example/", "http://x/a", "http://x/b")
            xml = build_task_xml(config, Path("run.py").resolve(), interval_minutes=6)
            self.assertIn("<Interval>PT6M</Interval>", xml)
            self.assertIn("<LogonTrigger>", xml)
            self.assertIn("<LogonType>InteractiveToken</LogonType>", xml)
            self.assertIn("<StartWhenAvailable>true</StartWhenAvailable>", xml)
            self.assertIn(" check ", xml)
            self.assertNotIn("upass", xml.lower())
            self.assertNotIn(TEST_PASSWORD, xml)


class MockEndToEndTests(unittest.TestCase):
    def setUp(self):
        clear_secrets()
        self.home = make_temp_home()
        self.server = _DummyServer(TEST_PASSWORD)
        self.config = make_config(
            self.home,
            self.server.base + "/",
            self.server.base + "/generate_204",
            self.server.base + "/hotspot-detect.html",
        )
        setup_logging(self.config, console=False)
        CredentialStore(self.home).save(Credential(self.config.username, TEST_PASSWORD))

    def tearDown(self):
        close_logging()
        clear_secrets()
        self.server.close()
        shutil.rmtree(self.home, ignore_errors=True)

    def test_captive_login_recovers_then_online_skips(self):
        code = run_check(self.config)
        self.assertEqual(code, 0)
        self.assertTrue(self.server.authenticated)
        self.assertEqual(self.server.post_count, 1)
        self.assertEqual(self.server.last_form["DDDDD"], ["testuser@cmcc"])
        self.assertEqual(self.server.last_form["upass"], [TEST_PASSWORD])

        log_before = self.config.log_path.read_text(encoding="utf-8")
        self.assertIn("认证成功", log_before)
        self.assertNotIn(TEST_PASSWORD, log_before)

        # 第二轮已在线，必须只跳过，不再 POST。
        code = run_check(self.config)
        self.assertEqual(code, 0)
        self.assertEqual(self.server.post_count, 1)
        log_after = self.config.log_path.read_text(encoding="utf-8")
        self.assertIn("在线，跳过", log_after)
        self.assertNotIn(TEST_PASSWORD, log_after)

    def test_failure_logs_msga_and_throttles_next_attempt(self):
        self.server.always_fail = True
        code = run_check(self.config)
        self.assertEqual(code, 1)
        self.assertEqual(self.server.post_count, 1)
        content = self.config.log_path.read_text(encoding="utf-8")
        self.assertIn("msga 原文：userid error1", content)
        self.assertNotIn(TEST_PASSWORD, content)

        state = StateStore(self.config)
        self.assertEqual(state.data.pending_username, "testuser")

        # 8 分钟内第二次巡检不能再次 POST。
        code = run_check(self.config)
        self.assertEqual(code, 0)
        self.assertEqual(self.server.post_count, 1)
        content = self.config.log_path.read_text(encoding="utf-8")
        self.assertIn("登录节流", content)


class NetworkHelperTests(unittest.TestCase):
    def test_offline_without_gateway_or_portal(self):
        with temp_home() as td:
            config = make_config(
                Path(td),
                "http://127.0.0.1:1/",
                "http://127.0.0.1:1/generate_204",
                "http://127.0.0.1:1/hotspot-detect.html",
            )
            with mock.patch("campusnet.netcheck.read_network_info", return_value=NetworkInfo()), mock.patch(
                "campusnet.netcheck.discover_portal", return_value=None
            ):
                from campusnet.netcheck import assess_network

                result = assess_network(config, need_portal=True)
            self.assertIs(result.state, NetState.OFFLINE)
            self.assertIsNone(result.portal)

    def test_portal_probe_verifies_drcom(self):
        server = _DummyServer(TEST_PASSWORD)
        try:
            portal = probe_portal(server.base + "/", 2.0)
            self.assertIsNotNone(portal)
            assert portal is not None
            self.assertIn("drcom", portal.server.lower())
            self.assertEqual(portal.login_url, server.base + "/")
        finally:
            server.close()

    def test_read_network_info_does_not_crash(self):
        info = read_network_info()
        self.assertIsInstance(info.gateways, list)
        self.assertIsInstance(info.dns_servers, list)


if __name__ == "__main__":
    unittest.main(verbosity=2)
