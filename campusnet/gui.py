"""Windows 桌面控制台（纯 tkinter，无第三方依赖）。

设计目标：
  * 深色侧栏 + 浅色卡片，接近 Windows 11 的克制风格；
  * 所有耗时操作放到后台线程，窗口不冻结；
  * 密码只通过带掩码的录入弹窗进入 DPAPI，不写日志/不显示明文；
  * 巡检、探测、任务安装都复用 CLI 的同一套核心逻辑，避免两份实现。
"""

from __future__ import annotations

import ctypes
import logging
import os
import threading
import tkinter as tk
import tkinter.font as tkfont
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from typing import Callable, Optional

from . import auth
from .config import Config
from .netcheck import NetState, NetworkAssessment, assess_network
from .security import Credential, CredentialStore, prepare_home
from .service import preview_username, run_check
from .state import StateStore
from .tasks import DEFAULT_TASK_NAME, TaskError, install_task, query_task, uninstall_task

logger = logging.getLogger("campusnet")

# ---------- 视觉常量 ----------
BG = "#F3F5FA"
SIDEBAR = "#0C1424"
SIDEBAR_ACTIVE = "#162238"
SIDEBAR_TEXT = "#D8E1F0"
SIDEBAR_MUTED = "#7D8CA6"
WHITE = "#FFFFFF"
TEXT = "#162033"
MUTED = "#6B7891"
BORDER = "#E4E9F2"
ACCENT = "#2563EB"
ACCENT_DARK = "#1D4ED8"
ACCENT_SOFT = "#EAF1FF"
GREEN = "#0F9F6E"
GREEN_SOFT = "#E9F9F2"
AMBER = "#C47A08"
AMBER_SOFT = "#FFF7E6"
RED = "#D64545"
RED_SOFT = "#FDEDED"
SLATE_SOFT = "#EEF2F8"


def _font_family() -> str:
    try:
        families = set(tkfont.families())
        for name in ("Microsoft YaHei UI", "Microsoft YaHei", "Segoe UI"):
            if name in families:
                return name
    except tk.TclError:
        pass
    return "TkDefaultFont"


def _mono_family() -> str:
    try:
        families = set(tkfont.families())
        for name in ("Cascadia Mono", "Consolas", "Courier New"):
            if name in families:
                return name
    except tk.TclError:
        pass
    return "TkFixedFont"


def _round_rect(canvas: tk.Canvas, x1: int, y1: int, x2: int, y2: int, r: int, **kwargs):
    points = [
        x1 + r, y1,
        x2 - r, y1, x2, y1, x2, y1 + r,
        x2, y2 - r, x2, y2, x2 - r, y2,
        x1 + r, y2, x1, y2, x1, y2 - r,
        x1, y1 + r, x1, y1,
    ]
    return canvas.create_polygon(points, smooth=True, splinesteps=24, **kwargs)


class Card(tk.Frame):
    """白底、细边框的内容卡片。"""

    def __init__(self, master, **kwargs):
        super().__init__(
            master,
            bg=WHITE,
            highlightbackground=BORDER,
            highlightthickness=1,
            bd=0,
            **kwargs,
        )


class RoundedButton(tk.Canvas):
    """Canvas 绘制的圆角按钮，支持 primary / secondary / danger。"""

    def __init__(
        self,
        master,
        text: str,
        command: Callable[[], None],
        *,
        width: int = 132,
        height: int = 38,
        kind: str = "primary",
        bg: Optional[str] = None,
    ):
        self._parent_bg = bg or master.cget("bg")
        super().__init__(
            master,
            width=width,
            height=height,
            bg=self._parent_bg,
            highlightthickness=0,
            bd=0,
            cursor="hand2",
        )
        self.text = text
        self.command = command
        self.kind = kind
        self.enabled = True
        self._hover = False
        self._cw = width
        self._ch = height
        self._font = tkfont.Font(family=_font_family(), size=10, weight="bold")
        self.bind("<Configure>", lambda _e: self._draw())
        self.bind("<Button-1>", self._click)
        self.bind("<Enter>", self._enter)
        self.bind("<Leave>", self._leave)
        self._draw()

    def _colors(self) -> tuple[str, str, str]:
        if self.kind == "primary":
            fill = ACCENT_DARK if self._hover else ACCENT
            return fill, fill, WHITE
        if self.kind == "danger":
            fill = "#B91C1C" if self._hover else RED
            return fill, fill, WHITE
        fill = "#F8FAFD" if self._hover else WHITE
        return fill, "#C9D3E3", TEXT

    def _draw(self) -> None:
        self.delete("all")
        w = max(self.winfo_width(), self._cw)
        h = max(self.winfo_height(), self._ch)
        if not self.enabled:
            _round_rect(self, 1, 1, w - 1, h - 1, 10, fill="#F1F4F9", outline="#E1E7F0", width=1)
            self.create_text(
                w // 2, h // 2, text=self.text, fill="#A2AFC2", font=self._font,
            )
            return
        fill, outline, fg = self._colors()
        _round_rect(self, 1, 1, w - 1, h - 1, 10, fill=fill, outline=outline, width=1)
        self.create_text(
            w // 2,
            h // 2,
            text=self.text,
            fill=fg,
            font=self._font,
        )

    def _click(self, _event) -> None:
        if self.enabled:
            self.command()

    def _enter(self, _event) -> None:
        if self.enabled:
            self._hover = True
            self._draw()

    def _leave(self, _event) -> None:
        self._hover = False
        self._draw()

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = enabled
        self.configure(cursor="hand2" if enabled else "arrow")
        self._draw()

    def set_text(self, text: str) -> None:
        self.text = text
        self._draw()


class StatusPill(tk.Canvas):
    def __init__(self, master, *, bg: str = BG):
        super().__init__(master, width=142, height=36, bg=bg, highlightthickness=0, bd=0)
        self._font = tkfont.Font(family=_font_family(), size=9, weight="bold")
        self.set("检测中", MUTED, SLATE_SOFT)

    def set(self, text: str, color: str, soft: str) -> None:
        self.delete("all")
        _round_rect(self, 1, 3, 141, 33, 15, fill=soft, outline="")
        self.create_oval(15, 13, 23, 21, fill=color, outline="")
        self.create_text(31, 18, text=text, anchor="w", fill=color, font=self._font)


class StatusOrb(tk.Canvas):
    def __init__(self, master):
        super().__init__(master, width=150, height=150, bg=WHITE, highlightthickness=0, bd=0)
        self._font = tkfont.Font(family=_font_family(), size=15, weight="bold")
        self._small = tkfont.Font(family=_font_family(), size=9)
        self.set("检测中", MUTED, SLATE_SOFT)

    def set(self, text: str, color: str, soft: str) -> None:
        self.delete("all")
        self.create_oval(6, 6, 144, 144, fill=soft, outline="")
        self.create_oval(23, 23, 127, 127, fill=WHITE, outline=soft, width=1)
        self.create_oval(94, 17, 108, 31, fill=color, outline="")
        self.create_text(75, 68, text=text, fill=color, font=self._font)
        self.create_text(75, 92, text="CampusNet", fill=MUTED, font=self._small)


class NavItem(tk.Frame):
    def __init__(self, master, icon: str, text: str, command: Callable[[], None]):
        super().__init__(master, bg=SIDEBAR, height=44, cursor="hand2")
        self.pack_propagate(False)
        self.command = command
        self.active = False
        self._hover = False
        self.accent = tk.Frame(self, width=3, bg=SIDEBAR)
        self.accent.pack(side="left", fill="y")
        self.icon = tk.Label(
            self, text=icon, bg=SIDEBAR, fg=SIDEBAR_MUTED,
            font=(_font_family(), 12), width=3,
        )
        self.icon.pack(side="left", padx=(10, 0))
        self.label = tk.Label(
            self, text=text, bg=SIDEBAR, fg=SIDEBAR_MUTED,
            font=(_font_family(), 10), anchor="w",
        )
        self.label.pack(side="left", fill="x", expand=True)
        for widget in (self, self.icon, self.label):
            widget.bind("<Button-1>", lambda _e: self.command())
            widget.bind("<Enter>", lambda _e: self._set_hover(True))
            widget.bind("<Leave>", lambda _e: self._set_hover(False))

    def _set_hover(self, hover: bool) -> None:
        self._hover = hover
        self._paint()

    def _paint(self) -> None:
        if self.active:
            bg, fg = SIDEBAR_ACTIVE, WHITE
            self.accent.configure(bg="#5B8CFF")
        elif self._hover:
            bg, fg = "#111C2F", SIDEBAR_TEXT
            self.accent.configure(bg=SIDEBAR)
        else:
            bg, fg = SIDEBAR, SIDEBAR_MUTED
            self.accent.configure(bg=SIDEBAR)
        self.configure(bg=bg)
        self.icon.configure(bg=bg, fg=fg)
        self.label.configure(bg=bg, fg=fg)

    def set_active(self, active: bool) -> None:
        self.active = active
        self._paint()


class TextDialog(tk.Toplevel):
    def __init__(self, parent, title: str, subtitle: str, content: str, *, width=720, height=540):
        super().__init__(parent)
        self.title(title)
        self.configure(bg=BG)
        self.resizable(True, True)
        self.transient(parent)
        self.grab_set()
        self.geometry(f"{width}x{height}")
        self.minsize(560, 380)
        body = tk.Frame(self, bg=BG, padx=20, pady=18)
        body.pack(fill="both", expand=True)
        tk.Label(body, text=title, bg=BG, fg=TEXT, font=(_font_family(), 16, "bold"), anchor="w").pack(fill="x")
        tk.Label(body, text=subtitle, bg=BG, fg=MUTED, font=(_font_family(), 9), anchor="w").pack(fill="x", pady=(4, 12))
        card = Card(body)
        card.pack(fill="both", expand=True)
        text = ScrolledText(
            card, wrap="word", bg=WHITE, fg=TEXT, bd=0, relief="flat",
            font=(_mono_family(), 9), padx=14, pady=12,
        )
        text.pack(fill="both", expand=True, padx=1, pady=1)
        text.insert("1.0", content)
        text.configure(state="disabled")
        RoundedButton(body, "关闭", self.destroy, width=96, kind="secondary", bg=BG).pack(anchor="e", pady=(12, 0))
        self.after(50, self._center)

    def _center(self) -> None:
        self.update_idletasks()
        parent = self.master
        x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{max(0, x)}+{max(0, y)}")


class EnrollDialog(tk.Toplevel):
    def __init__(self, parent: "CampusNetApp", initial_account: str):
        super().__init__(parent)
        self.parent_app = parent
        self.title("录入校园网凭据")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self._show = tk.BooleanVar(value=False)
        self._build(initial_account)
        self.geometry("480x470")
        self.after(50, self._center)

    def _build(self, initial_account: str) -> None:
        wrap = tk.Frame(self, bg=BG, padx=24, pady=20)
        wrap.pack(fill="both", expand=True)

        tk.Label(wrap, text="◈  账号与密码", bg=BG, fg=TEXT, font=(_font_family(), 18, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            wrap, text="密码使用 Windows DPAPI 加密，仅当前 Windows 用户可解密。",
            bg=BG, fg=MUTED, font=(_font_family(), 9), anchor="w", wraplength=420, justify="left",
        ).pack(fill="x", pady=(6, 16))

        self.account = self._field(wrap, "校园网账号", "通常形如 学号@cmcc", initial_account)
        self.password = self._field(wrap, "密码", "不会回显，也不会写入日志", "", show="●")
        self.confirm = self._field(wrap, "确认密码", "再次输入", "", show="●")

        row = tk.Frame(wrap, bg=BG)
        row.pack(fill="x", pady=(4, 0))
        tk.Checkbutton(
            row, text="显示密码", variable=self._show, command=self._toggle_show,
            bg=BG, fg=MUTED, activebackground=BG, activeforeground=TEXT,
            selectcolor=WHITE, font=(_font_family(), 9), bd=0, highlightthickness=0,
        ).pack(side="left")

        tk.Label(
            wrap, text="提示：不要在这里粘贴来自聊天记录的密码；请输入你本人的校园网密码。",
            bg=BG, fg=MUTED, font=(_font_family(), 8), anchor="w", wraplength=420, justify="left",
        ).pack(fill="x", pady=(10, 0))

        actions = tk.Frame(wrap, bg=BG)
        actions.pack(fill="x", side="bottom", pady=(18, 0))
        RoundedButton(actions, "取消", self.destroy, width=96, kind="secondary", bg=BG).pack(side="right")
        RoundedButton(actions, "保存凭据", self._save, width=126, kind="primary", bg=BG).pack(side="right", padx=(0, 10))

        self.account.focus_set()

    def _field(self, master, label: str, hint: str, value: str = "", *, show: str = "") -> tk.Entry:
        tk.Label(master, text=label, bg=BG, fg=TEXT, font=(_font_family(), 9, "bold"), anchor="w").pack(fill="x", pady=(0, 5))
        shell = tk.Frame(master, bg=WHITE, highlightbackground=BORDER, highlightthickness=1)
        shell.pack(fill="x", pady=(0, 10))
        entry = tk.Entry(
            shell, bd=0, relief="flat", bg=WHITE, fg=TEXT, insertbackground=ACCENT,
            font=(_font_family(), 11), show=show,
        )
        entry.pack(fill="x", padx=12, pady=9)
        entry.insert(0, value)
        tk.Label(master, text=hint, bg=BG, fg=MUTED, font=(_font_family(), 8), anchor="w").pack(fill="x", pady=(0, 9))
        return entry

    def _toggle_show(self) -> None:
        char = "" if self._show.get() else "●"
        self.password.configure(show=char)
        self.confirm.configure(show=char)

    def _save(self) -> None:
        account = self.account.get().strip()
        password = self.password.get()
        confirm = self.confirm.get()
        if not account:
            messagebox.showerror("缺少账号", "请输入校园网账号，例如 学号@cmcc。", parent=self)
            return
        if not password:
            messagebox.showerror("缺少密码", "请输入校园网密码。", parent=self)
            return
        if password != confirm:
            messagebox.showerror("两次不一致", "两次输入的密码不一致。", parent=self)
            return
        try:
            store = CredentialStore(self.parent_app.app_config.home)
            store.save(Credential(username=account, password=password))
            # 立即验证一次，确保 DPAPI 和解密链路正常。
            loaded = store.load()
            loaded.password = ""
        except Exception as exc:
            messagebox.showerror("保存失败", f"无法保存凭据：{exc}", parent=self)
            return
        finally:
            password = ""
            confirm = ""

        logger.info("GUI：凭据已用 Windows DPAPI 加密保存（账号 %s）", account)
        self.password.delete(0, "end")
        self.confirm.delete(0, "end")
        self.parent_app.set_credential_username(account)
        self.parent_app.refresh_credentials()
        self.parent_app.refresh_logs()
        messagebox.showinfo("已保存", "凭据已加密保存。现在可以点击「立即巡检」或安装计划任务。", parent=self.parent_app)
        self.destroy()

    def _center(self) -> None:
        self.update_idletasks()
        parent = self.master
        x = parent.winfo_rootx() + (parent.winfo_width() - self.winfo_width()) // 2
        y = parent.winfo_rooty() + (parent.winfo_height() - self.winfo_height()) // 2
        self.geometry(f"+{max(0, x)}+{max(0, y)}")


class CampusNetApp(tk.Tk):
    PAGE_META = {
        "dashboard": ("总览", "实时掌握校园网连接与自动化状态"),
        "probe": ("网络探测", "确认在线、劫持、无网以及真实 Dr.COM 门户"),
        "account": ("账号与安全", "凭据只保存在本机，使用 Windows DPAPI 加密"),
        "schedule": ("定时任务", "每 6 分钟巡检，登录后自动恢复"),
        "logs": ("运行日志", "所有操作都写入本地轮转日志"),
    }

    def __init__(self, config: Config):
        super().__init__()
        self.app_config = config
        self.assessment: Optional[NetworkAssessment] = None
        self.credential_username = ""
        self._action_busy = False
        self._status_running = False
        self._task_running = False
        self._nav_items: dict[str, NavItem] = {}
        self._pages: dict[str, tk.Frame] = {}
        self._current_page = "dashboard"
        self._last_checked = "尚未检测"
        self._task_installed = False
        self._build_fonts()
        self._build_window()
        self._build_sidebar()
        self._build_header()
        self._build_pages()
        self.show_page("dashboard")
        self._load_credential_username()
        self.after(250, self.refresh_status)
        self.after(500, self.refresh_task_status)
        self.after(700, self.refresh_logs)

    # ---------- 基础样式 ----------
    def _build_fonts(self) -> None:
        self.ui = _font_family()
        self.mono = _mono_family()
        self.option_add("*Font", (self.ui, 10))
        self.option_add("*tearOff", False)

    def _build_window(self) -> None:
        self.title("CampusNet · 校园网认证助手")
        self.configure(bg=BG)
        # 让任务栏使用独立 AppUserModelID 和自定义图标，而不是 pythonw 默认图标。
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CampusNet.DrCOM")
        except Exception:
            pass
        try:
            icon_path = Path(__file__).resolve().parent.parent / "assets" / "campusnet.ico"
            if icon_path.exists():
                self.iconbitmap(default=str(icon_path))
        except tk.TclError:
            pass
        self.minsize(1020, 680)
        w, h = 1180, 780
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        x = max(20, (screen_w - w) // 2)
        y = max(20, (screen_h - h) // 2 - 20)
        self.geometry(f"{w}x{h}+{x}+{y}")
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Accent.Horizontal.TProgressbar",
            troughcolor=BG, background=ACCENT, bordercolor=BG,
            lightcolor=ACCENT, darkcolor=ACCENT, thickness=4,
        )

    def _build_sidebar(self) -> None:
        bar = tk.Frame(self, bg=SIDEBAR, width=232)
        bar.pack(side="left", fill="y")
        bar.pack_propagate(False)
        self.sidebar = bar

        brand = tk.Frame(bar, bg=SIDEBAR, height=112)
        brand.pack(fill="x")
        brand.pack_propagate(False)
        logo = tk.Canvas(brand, width=46, height=46, bg=SIDEBAR, highlightthickness=0)
        logo.pack(side="left", padx=(22, 12), pady=(26, 0))
        _round_rect(logo, 1, 1, 45, 45, 13, fill="#2E6BFF", outline="")
        logo.create_text(23, 23, text="C", fill=WHITE, font=(self.ui, 20, "bold"))
        title_wrap = tk.Frame(brand, bg=SIDEBAR)
        title_wrap.pack(side="left", pady=(27, 0))
        tk.Label(title_wrap, text="CampusNet", bg=SIDEBAR, fg=WHITE, font=(self.ui, 15, "bold"), anchor="w").pack(anchor="w")
        tk.Label(title_wrap, text="Dr.COM 自动认证", bg=SIDEBAR, fg=SIDEBAR_MUTED, font=(self.ui, 8), anchor="w").pack(anchor="w")

        nav = tk.Frame(bar, bg=SIDEBAR)
        nav.pack(fill="x", padx=12, pady=(14, 0))
        nav_items = [
            ("dashboard", "▦", "总览"),
            ("probe", "◎", "网络探测"),
            ("account", "◉", "账号与安全"),
            ("schedule", "◷", "定时任务"),
            ("logs", "▤", "运行日志"),
        ]
        for key, icon, text in nav_items:
            item = NavItem(nav, icon, text, lambda k=key: self.show_page(k))
            item.pack(fill="x", pady=2)
            self._nav_items[key] = item

        footer = tk.Frame(bar, bg=SIDEBAR)
        footer.pack(side="bottom", fill="x", padx=18, pady=18)
        line = tk.Frame(footer, bg="#26364F", height=1)
        line.pack(fill="x", pady=(0, 14))
        status = tk.Frame(footer, bg=SIDEBAR)
        status.pack(fill="x")
        self.sidebar_dot = tk.Canvas(status, width=10, height=10, bg=SIDEBAR, highlightthickness=0)
        self.sidebar_dot.pack(side="left", pady=(3, 0))
        self.sidebar_dot.create_oval(1, 1, 9, 9, fill="#6B7891", outline="")
        self.sidebar_task = tk.Label(
            status, text="自动巡检未安装", bg=SIDEBAR, fg=SIDEBAR_MUTED,
            font=(self.ui, 8), anchor="w",
        )
        self.sidebar_task.pack(side="left", padx=(7, 0))
        tk.Label(footer, text="v1.1.1  ·  Windows / 纯标准库", bg=SIDEBAR, fg="#53627C", font=(self.ui, 8), anchor="w").pack(fill="x", pady=(8, 0))

    def _build_header(self) -> None:
        header = tk.Frame(self, bg=BG, height=92)
        header.pack(side="top", fill="x")
        header.pack_propagate(False)
        left = tk.Frame(header, bg=BG)
        left.pack(side="left", padx=(28, 0), pady=(20, 0))
        self.page_title = tk.Label(left, text="总览", bg=BG, fg=TEXT, font=(self.ui, 19, "bold"), anchor="w")
        self.page_title.pack(anchor="w")
        self.page_subtitle = tk.Label(left, text=self.PAGE_META["dashboard"][1], bg=BG, fg=MUTED, font=(self.ui, 9), anchor="w")
        self.page_subtitle.pack(anchor="w", pady=(3, 0))
        right = tk.Frame(header, bg=BG)
        right.pack(side="right", padx=(0, 28), pady=(22, 0))
        self.progress = ttk.Progressbar(right, mode="indeterminate", length=86, style="Accent.Horizontal.TProgressbar")
        self.status_pill = StatusPill(right, bg=BG)
        self.status_pill.pack(side="left", padx=(0, 10))
        self.refresh_btn = RoundedButton(
            right, "↻  刷新", self.refresh_status, width=88, height=34,
            kind="secondary", bg=BG,
        )
        self.refresh_btn.pack(side="left")

    def _build_pages(self) -> None:
        self.page_host = tk.Frame(self, bg=BG)
        self.page_host.pack(fill="both", expand=True)
        self._pages["dashboard"] = self._build_dashboard()
        self._pages["probe"] = self._build_probe()
        self._pages["account"] = self._build_account()
        self._pages["schedule"] = self._build_schedule()
        self._pages["logs"] = self._build_logs()

    def _new_page(self) -> tk.Frame:
        return tk.Frame(self.page_host, bg=BG, padx=28, pady=20)

    def _build_dashboard(self) -> tk.Frame:
        page = self._new_page()
        page.grid_columnconfigure(0, weight=3, uniform="dash")
        page.grid_columnconfigure(1, weight=2, uniform="dash")
        page.grid_rowconfigure(2, weight=1)

        hero = Card(page)
        hero.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 14))
        hero.grid_columnconfigure(0, weight=1)
        left = tk.Frame(hero, bg=WHITE, padx=24, pady=20)
        left.grid(row=0, column=0, sticky="nsew")
        tk.Label(left, text="当前网络", bg=WHITE, fg=MUTED, font=(self.ui, 9)).pack(anchor="w")
        self.hero_status = tk.Label(left, text="检测中", bg=WHITE, fg=TEXT, font=(self.ui, 28, "bold"), anchor="w")
        self.hero_status.pack(anchor="w", pady=(3, 3))
        self.hero_desc = tk.Label(
            left, text="正在读取网络状态……", bg=WHITE, fg=MUTED,
            font=(self.ui, 9), anchor="w", wraplength=590, justify="left",
        )
        self.hero_desc.pack(anchor="w")
        actions = tk.Frame(left, bg=WHITE)
        actions.pack(anchor="w", pady=(16, 0))
        self.btn_check = RoundedButton(actions, "立即巡检", self.run_login_check, width=116, bg=WHITE)
        self.btn_check.pack(side="left")
        self.btn_probe = RoundedButton(actions, "预览请求", self.show_dry_run, width=106, kind="secondary", bg=WHITE)
        self.btn_probe.pack(side="left", padx=(10, 0))
        meta = tk.Frame(left, bg=WHITE)
        meta.pack(anchor="w", fill="x", pady=(14, 0))
        self.portal_label = tk.Label(meta, text="门户：读取中…", bg=WHITE, fg=MUTED, font=(self.mono, 8), anchor="w")
        self.portal_label.pack(anchor="w")
        self.checked_label = tk.Label(meta, text="上次检测：尚未检测", bg=WHITE, fg=MUTED, font=(self.ui, 8), anchor="w")
        self.checked_label.pack(anchor="w", pady=(3, 0))

        self.orb = StatusOrb(hero)
        self.orb.grid(row=0, column=1, padx=(0, 30), pady=18)

        metrics = tk.Frame(page, bg=BG)
        metrics.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 14))
        for i in range(4):
            metrics.grid_columnconfigure(i, weight=1, uniform="metric")
        self.metric_period = self._metric(metrics, 0, "巡检周期", "6 分钟", "自动任务")
        self.metric_throttle = self._metric(metrics, 1, "登录节流", "8 分钟 / 4 次", "防试锁")
        self.metric_cred = self._metric(metrics, 2, "凭据状态", "未保存", "Windows DPAPI")
        self.metric_task = self._metric(metrics, 3, "计划任务", "未安装", "任务计划程序")

        recent = Card(page)
        recent.grid(row=2, column=0, sticky="nsew", padx=(0, 7))
        head = tk.Frame(recent, bg=WHITE)
        head.pack(fill="x", padx=20, pady=(16, 8))
        tk.Label(head, text="最近活动", bg=WHITE, fg=TEXT, font=(self.ui, 11, "bold")).pack(side="left")
        tk.Button(
            head, text="查看全部  ›", command=lambda: self.show_page("logs"),
            bg=WHITE, fg=ACCENT, activebackground=WHITE, activeforeground=ACCENT_DARK,
            bd=0, relief="flat", cursor="hand2", font=(self.ui, 8),
        ).pack(side="right")
        self.recent_text = tk.Text(
            recent, height=8, wrap="none", bg=WHITE, fg=TEXT, bd=0, relief="flat",
            font=(self.mono, 8), padx=16, pady=2, state="disabled",
        )
        self.recent_text.pack(fill="both", expand=True, padx=4, pady=(0, 10))
        self._configure_log_tags(self.recent_text)

        quick = Card(page)
        quick.grid(row=2, column=1, sticky="nsew", padx=(7, 0))
        tk.Label(quick, text="快捷操作", bg=WHITE, fg=TEXT, font=(self.ui, 11, "bold"), anchor="w").pack(fill="x", padx=20, pady=(16, 8))
        for text, cmd in (
            ("◎  探测网络与门户", lambda: self.show_page("probe")),
            ("◉  录入 / 更新凭据", self.open_enroll),
            ("◷  安装定时任务", lambda: self.show_page("schedule")),
            ("▤  打开日志文件", self.open_log),
        ):
            b = RoundedButton(quick, text, cmd, width=260, height=34, kind="secondary", bg=WHITE)
            b.pack(anchor="w", padx=20, pady=3)
        self.quick_install_btn = b
        tk.Label(quick, text="所有操作只在本机执行；密码不会进入日志。", bg=WHITE, fg=MUTED, font=(self.ui, 8), anchor="w").pack(fill="x", padx=20, pady=(10, 0))

        return page

    def _metric(self, parent, column: int, title: str, value: str, hint: str) -> tk.Label:
        card = Card(parent)
        card.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 7, 0 if column == 3 else 7))
        tk.Label(card, text=title, bg=WHITE, fg=MUTED, font=(self.ui, 8), anchor="w").pack(fill="x", padx=17, pady=(13, 0))
        label = tk.Label(card, text=value, bg=WHITE, fg=TEXT, font=(self.ui, 13, "bold"), anchor="w")
        label.pack(fill="x", padx=17, pady=(2, 0))
        tk.Label(card, text=hint, bg=WHITE, fg="#9AA6B8", font=(self.ui, 7), anchor="w").pack(fill="x", padx=17, pady=(0, 12))
        return label

    def _build_probe(self) -> tk.Frame:
        page = self._new_page()
        page.grid_rowconfigure(1, weight=1)
        page.grid_columnconfigure(0, weight=1)
        card = Card(page)
        card.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        row = tk.Frame(card, bg=WHITE, padx=22, pady=18)
        row.pack(fill="x")
        info = tk.Frame(row, bg=WHITE)
        info.pack(side="left", fill="x", expand=True)
        tk.Label(info, text="网络诊断", bg=WHITE, fg=TEXT, font=(self.ui, 14, "bold"), anchor="w").pack(anchor="w")
        self.probe_hint = tk.Label(
            info, text="检查外网连通性、门户劫持与真实 Dr.COM 地址。探测只发 GET。",
            bg=WHITE, fg=MUTED, font=(self.ui, 9), anchor="w",
        )
        self.probe_hint.pack(anchor="w", pady=(4, 0))
        RoundedButton(row, "开始探测", self.run_probe, width=116, bg=WHITE).pack(side="right")

        log_card = Card(page)
        log_card.grid(row=1, column=0, sticky="nsew")
        head = tk.Frame(log_card, bg=WHITE)
        head.pack(fill="x", padx=20, pady=(14, 6))
        tk.Label(head, text="探测报告", bg=WHITE, fg=TEXT, font=(self.ui, 11, "bold")).pack(side="left")
        self.probe_status = tk.Label(head, text="尚未探测", bg=WHITE, fg=MUTED, font=(self.ui, 8))
        self.probe_status.pack(side="right")
        self.probe_text = ScrolledText(
            log_card, wrap="word", bg="#FBFCFE", fg=TEXT, bd=0, relief="flat",
            font=(self.mono, 9), padx=16, pady=12, state="disabled",
        )
        self.probe_text.pack(fill="both", expand=True, padx=1, pady=(0, 1))
        return page

    def _build_account(self) -> tk.Frame:
        page = self._new_page()
        page.grid_columnconfigure(0, weight=1, uniform="acct")
        page.grid_columnconfigure(1, weight=1, uniform="acct")
        left = Card(page)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 7))
        right = Card(page)
        right.grid(row=0, column=1, sticky="nsew", padx=(7, 0))

        top = tk.Frame(left, bg=WHITE, padx=22, pady=20)
        top.pack(fill="x")
        avatar = tk.Canvas(top, width=54, height=54, bg=WHITE, highlightthickness=0)
        avatar.pack(side="left")
        avatar.create_oval(1, 1, 53, 53, fill=ACCENT_SOFT, outline="")
        avatar.create_text(27, 27, text="人", fill=ACCENT, font=(self.ui, 18, "bold"))
        who = tk.Frame(top, bg=WHITE)
        who.pack(side="left", padx=(13, 0))
        tk.Label(who, text="当前账号", bg=WHITE, fg=MUTED, font=(self.ui, 8), anchor="w").pack(anchor="w")
        self.account_value = tk.Label(who, text="未配置", bg=WHITE, fg=TEXT, font=(self.ui, 14, "bold"), anchor="w")
        self.account_value.pack(anchor="w", pady=(2, 0))

        tk.Label(left, text="凭据状态", bg=WHITE, fg=MUTED, font=(self.ui, 9, "bold"), anchor="w").pack(fill="x", padx=22, pady=(8, 5))
        self.cred_value = tk.Label(left, text="未保存", bg=WHITE, fg=AMBER, font=(self.ui, 11, "bold"), anchor="w")
        self.cred_value.pack(fill="x", padx=22)
        tk.Label(
            left, text="密码使用 Windows DPAPI（CurrentUser）加密，只允许当前 Windows 用户解密。\n配置文件、脚本、日志和命令行中都不会出现明文密码。",
            bg=WHITE, fg=MUTED, font=(self.ui, 9), anchor="w", justify="left", wraplength=430,
        ).pack(fill="x", padx=22, pady=(8, 0))
        btns = tk.Frame(left, bg=WHITE)
        btns.pack(fill="x", padx=22, pady=(18, 20))
        self.btn_enroll = RoundedButton(btns, "录入 / 更新密码", self.open_enroll, width=148, bg=WHITE)
        self.btn_enroll.pack(side="left")
        self.btn_forget = RoundedButton(btns, "删除凭据", self.forget_credential, width=100, kind="secondary", bg=WHITE)
        self.btn_forget.pack(side="left", padx=(10, 0))

        tk.Label(right, text="安全设计", bg=WHITE, fg=TEXT, font=(self.ui, 13, "bold"), anchor="w").pack(fill="x", padx=22, pady=(20, 4))
        for title, desc in (
            ("DPAPI 加密", "CryptProtectData 绑定当前 Windows 用户"),
            ("日志脱敏", "upass / password / 密码字段统一替换为 ***"),
            ("最小权限", "数据目录首次创建时尝试收紧到当前用户"),
            ("防试锁", "两次登录至少 8 分钟，每小时最多 4 次"),
        ):
            item = tk.Frame(right, bg=WHITE)
            item.pack(fill="x", padx=22, pady=7)
            dot = tk.Canvas(item, width=8, height=8, bg=WHITE, highlightthickness=0)
            dot.pack(side="left", pady=(5, 0))
            dot.create_oval(1, 1, 7, 7, fill=GREEN, outline="")
            wrap = tk.Frame(item, bg=WHITE)
            wrap.pack(side="left", padx=(9, 0), fill="x")
            tk.Label(wrap, text=title, bg=WHITE, fg=TEXT, font=(self.ui, 9, "bold"), anchor="w").pack(anchor="w")
            tk.Label(wrap, text=desc, bg=WHITE, fg=MUTED, font=(self.ui, 8), anchor="w").pack(anchor="w")

        RoundedButton(right, "预览登录请求（密码 ***）", self.show_dry_run, width=220, kind="secondary", bg=WHITE).pack(anchor="w", padx=22, pady=(14, 0))
        return page

    def _build_schedule(self) -> tk.Frame:
        page = self._new_page()
        page.grid_columnconfigure(0, weight=1)
        page.grid_rowconfigure(1, weight=1)
        top = Card(page)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 14))
        row = tk.Frame(top, bg=WHITE, padx=22, pady=18)
        row.pack(fill="x")
        info = tk.Frame(row, bg=WHITE)
        info.pack(side="left", fill="x", expand=True)
        tk.Label(info, text="Windows 任务计划程序", bg=WHITE, fg=TEXT, font=(self.ui, 14, "bold"), anchor="w").pack(anchor="w")
        self.task_value = tk.Label(info, text="查询中…", bg=WHITE, fg=MUTED, font=(self.ui, 9), anchor="w")
        self.task_value.pack(anchor="w", pady=(4, 0))
        self.btn_uninstall = RoundedButton(row, "卸载任务", self.uninstall_scheduled_task, width=100, kind="secondary", bg=WHITE)
        self.btn_uninstall.pack(side="right", padx=(10, 0))
        self.btn_install = RoundedButton(row, "安装任务", self.install_scheduled_task, width=110, bg=WHITE)
        self.btn_install.pack(side="right")

        detail = Card(page)
        detail.grid(row=1, column=0, sticky="nsew")
        tk.Label(detail, text="策略说明", bg=WHITE, fg=TEXT, font=(self.ui, 12, "bold"), anchor="w").pack(fill="x", padx=22, pady=(18, 8))
        for text in (
            "每 6 分钟检查一次联网状态；在线只写一行日志，不发登录请求。",
            "被门户劫持才登录；登录后必须重新探测外网，确认真正恢复。",
            "任意两次登录至少间隔 8 分钟；滚动 1 小时最多 4 次。",
            "用户登录后立即触发一次；重启后任务仍然存在。",
            "使用 InteractiveToken，不保存 Windows 密码；仅在当前用户登录时运行。",
        ):
            tk.Label(detail, text="•  " + text, bg=WHITE, fg=MUTED, font=(self.ui, 9), anchor="w", justify="left", wraplength=760).pack(fill="x", padx=24, pady=4)
        self.task_detail = tk.Label(
            detail, text=f"任务名：{DEFAULT_TASK_NAME}", bg=WHITE, fg="#9AA6B8",
            font=(self.mono, 8), anchor="w", justify="left", wraplength=820,
        )
        self.task_detail.pack(fill="x", padx=24, pady=(16, 12))
        return page

    def _build_logs(self) -> tk.Frame:
        page = self._new_page()
        page.grid_rowconfigure(1, weight=1)
        page.grid_columnconfigure(0, weight=1)
        bar = tk.Frame(page, bg=BG)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        tk.Label(bar, text="campusnet.log", bg=BG, fg=MUTED, font=(self.mono, 9)).pack(side="left")
        RoundedButton(bar, "打开日志文件", self.open_log, width=120, height=32, kind="secondary", bg=BG).pack(side="right")
        RoundedButton(bar, "刷新", self.refresh_logs, width=76, height=32, kind="secondary", bg=BG).pack(side="right", padx=(0, 8))
        card = Card(page)
        card.grid(row=1, column=0, sticky="nsew")
        self.log_text = ScrolledText(
            card, wrap="none", bg="#0F172A", fg="#D8E1F0", insertbackground="#D8E1F0",
            bd=0, relief="flat", font=(self.mono, 9), padx=16, pady=12, state="disabled",
        )
        self.log_text.pack(fill="both", expand=True, padx=1, pady=1)
        self._configure_log_tags(self.log_text, dark=True)
        return page

    # ---------- 页面切换 ----------
    def show_page(self, key: str) -> None:
        if key not in self._pages:
            return
        for name, page in self._pages.items():
            if name == key:
                page.pack(fill="both", expand=True)
            else:
                page.pack_forget()
        for name, item in self._nav_items.items():
            item.set_active(name == key)
        self._current_page = key
        title, subtitle = self.PAGE_META[key]
        self.page_title.configure(text=title)
        self.page_subtitle.configure(text=subtitle)
        if key == "logs":
            self.refresh_logs()
        elif key == "schedule":
            self.refresh_task_status()
        elif key == "account":
            self.refresh_credentials()

    # ---------- 异步 ----------
    def _run_action(self, label: str, func: Callable, on_done: Callable, on_error: Optional[Callable] = None) -> None:
        if self._action_busy:
            return
        self._action_busy = True
        self._set_busy(True, label)

        def worker() -> None:
            try:
                result = func()
            except Exception as exc:  # 后台异常送回主线程
                self.after(0, lambda e=exc: self._finish_action(on_error, e))
            else:
                self.after(0, lambda r=result: self._finish_action(on_done, r))

        threading.Thread(target=worker, daemon=True, name="campusnet-gui").start()

    def _finish_action(self, callback, value) -> None:
        self._action_busy = False
        self._set_busy(False, "")
        if isinstance(value, Exception):
            logger.error("GUI 操作失败：%s", value)
            messagebox.showerror("操作失败", str(value), parent=self)
            self.refresh_logs()
            return
        try:
            callback(value)
        except Exception as exc:
            logger.exception("GUI 回调异常：%s", exc)
            messagebox.showerror("界面错误", str(exc), parent=self)

    def _set_busy(self, busy: bool, text: str) -> None:
        if busy:
            self.progress.pack(side="left", padx=(0, 12))
            self.progress.start(12)
            self.status_pill.set(text or "处理中…", ACCENT, ACCENT_SOFT)
        else:
            self.progress.stop()
            self.progress.pack_forget()

    # ---------- 状态/探测 ----------
    def refresh_status(self) -> None:
        if self._status_running:
            return
        self._status_running = True
        self.status_pill.set("检测中", ACCENT, ACCENT_SOFT)
        self.refresh_btn.set_enabled(False)

        def worker() -> None:
            try:
                result = assess_network(self.app_config, need_portal=True)
            except Exception as exc:
                self.after(0, lambda e=exc: self._status_error(e))
            else:
                self.after(0, lambda r=result: self._status_done(r))

        threading.Thread(target=worker, daemon=True, name="campusnet-status").start()

    def _status_error(self, exc: Exception) -> None:
        self._status_running = False
        self.refresh_btn.set_enabled(True)
        logger.error("状态探测失败：%s", exc)
        self.status_pill.set("探测失败", RED, RED_SOFT)
        self.hero_status.configure(text="无法检测", fg=RED)
        self.hero_desc.configure(text=f"探测失败：{exc}")
        self.checked_label.configure(text=f"上次检测：{datetime.now().strftime('%H:%M:%S')}（失败）")

    def _status_done(self, assessment: NetworkAssessment) -> None:
        self._status_running = False
        self.refresh_btn.set_enabled(True)
        self.assessment = assessment
        self._apply_assessment(assessment)

    def _apply_assessment(self, assessment: NetworkAssessment) -> None:
        state = assessment.state
        if state is NetState.ONLINE:
            color, soft, text = GREEN, GREEN_SOFT, "在线"
            desc = "外网连通正常，巡检会直接跳过，不会发送登录请求。"
        elif state is NetState.CAPTIVE:
            color, soft, text = AMBER, AMBER_SOFT, "被门户劫持"
            desc = "已检测到 Dr.COM 门户。点击「立即巡检」会按节流策略尝试认证。"
        else:
            color, soft, text = RED, RED_SOFT, "无网络"
            desc = "外网和门户均不可达，程序不会尝试登录。请检查 Wi-Fi 或网线。"
        self.status_pill.set(text, color, soft)
        self.hero_status.configure(text=text, fg=TEXT)
        self.hero_desc.configure(text=desc)
        self.orb.set(text, color, soft)
        portal = assessment.portal.url if assessment.portal else "未发现 Dr.COM 门户"
        self.portal_label.configure(text=f"门户：{portal}")
        self._last_checked = datetime.now().strftime("%H:%M:%S")
        self.checked_label.configure(text=f"上次检测：{self._last_checked}")
        self.metric_period.configure(text=f"{self.app_config.interval_minutes} 分钟")
        self.metric_throttle.configure(text=f"{self.app_config.min_login_interval_minutes} 分钟 / {self.app_config.max_logins_per_hour} 次")
        self._render_probe(assessment)
        self.refresh_logs()

    def _render_probe(self, assessment: NetworkAssessment) -> None:
        lines = [
            f"联网状态：{assessment.state.label}",
            f"判定依据：{assessment.reason}",
            f"探测耗时：{assessment.elapsed:.2f}s",
            "",
            "外网探测：",
        ]
        lines.extend("  " + line for line in assessment.external.detail_lines())
        lines.append("")
        gateways = "、".join(assessment.netinfo.gateways) or "(未读取到)"
        dns = "、".join(assessment.netinfo.dns_servers) or "(未读取到)"
        lines.append(f"默认网关：{gateways}")
        lines.append(f"DNS：{dns}")
        lines.append("")
        if assessment.portal:
            p = assessment.portal
            lines.extend([
                f"Dr.COM 门户：{p.url}（已验证）",
                f"来源：{p.source}",
                f"Server：{p.server}；HTTP {p.status}；{p.size} 字节",
                f"登录 POST：{p.login_url}",
            ])
        else:
            lines.append("Dr.COM 门户：未发现")
        self._set_text(self.probe_text, "\n".join(lines))
        self.probe_status.configure(text=f"已探测 · {self._last_checked}", fg=GREEN if assessment.state is NetState.ONLINE else MUTED)

    def run_probe(self) -> None:
        self.show_page("probe")
        self._run_action(
            "正在探测…",
            lambda: assess_network(self.app_config, need_portal=True),
            self._after_probe,
        )

    def _after_probe(self, assessment: NetworkAssessment) -> None:
        self._apply_assessment(assessment)
        self.probe_status.configure(text=f"探测完成 · {datetime.now().strftime('%H:%M:%S')}", fg=GREEN)
        self.refresh_logs()

    def run_login_check(self) -> None:
        self._run_action(
            "正在巡检…",
            lambda: run_check(self.app_config),
            self._after_check,
        )

    def _after_check(self, code: int) -> None:
        self.refresh_status()
        self.refresh_logs()
        if code == 0:
            self.status_pill.set("巡检完成", GREEN, GREEN_SOFT)
        else:
            self.status_pill.set("巡检失败", RED, RED_SOFT)

    # ---------- 账号 ----------
    def _load_credential_username(self) -> None:
        def worker() -> None:
            try:
                store = CredentialStore(self.app_config.home)
                if not store.exists:
                    self.after(0, lambda: self.set_credential_username(""))
                    return
                credential = store.load()
                name = credential.username
                credential.password = ""
                self.after(0, lambda n=name: self.set_credential_username(n))
            except Exception as exc:
                logger.debug("读取凭据账号失败：%s", exc)

        threading.Thread(target=worker, daemon=True).start()

    def set_credential_username(self, name: str) -> None:
        self.credential_username = name
        self.refresh_credentials()

    def refresh_credentials(self) -> None:
        store = CredentialStore(self.app_config.home)
        configured = self.app_config.username.strip()
        account = configured or self.credential_username
        self.account_value.configure(text=account or "未配置")
        if store.exists:
            self.cred_value.configure(text="已保存 · Windows DPAPI", fg=GREEN)
            self.metric_cred.configure(text="已保存")
            self.btn_forget.set_enabled(True)
        else:
            self.cred_value.configure(text="未保存 · 点击下方录入", fg=AMBER)
            self.metric_cred.configure(text="未保存")
            self.btn_forget.set_enabled(False)
        self.metric_period.configure(text=f"{self.app_config.interval_minutes} 分钟")
        self.metric_throttle.configure(text=f"{self.app_config.min_login_interval_minutes} 分钟 / {self.app_config.max_logins_per_hour} 次")

    def open_enroll(self) -> None:
        initial = self.app_config.username.strip() or self.credential_username
        EnrollDialog(self, initial)

    def forget_credential(self) -> None:
        if not messagebox.askyesno("删除凭据", "确定删除本机保存的加密凭据吗？\n删除后需要重新录入密码才能自动登录。", parent=self):
            return
        try:
            removed = CredentialStore(self.app_config.home).delete()
        except Exception as exc:
            messagebox.showerror("删除失败", str(exc), parent=self)
            return
        self.credential_username = ""
        self.refresh_credentials()
        logger.info("GUI：%s", "已删除加密凭据" if removed else "没有找到已保存的凭据")
        self.refresh_logs()

    def show_dry_run(self) -> None:
        username = preview_username(self.app_config)
        portal = self.app_config.portal
        if self.assessment and self.assessment.portal:
            portal = self.assessment.portal.login_url
        content = auth.dry_run_text(portal, username)
        TextDialog(self, "登录请求预览", "仅展示字段与编码，不会发出任何 POST。", content)

    # ---------- 任务 ----------
    def refresh_task_status(self) -> None:
        if self._task_running:
            return
        self._task_running = True
        self.task_value.configure(text="查询中…", fg=MUTED)

        def worker() -> None:
            exists, detail = query_task(DEFAULT_TASK_NAME)
            self.after(0, lambda e=exists, d=detail: self._task_done(e, d))

        threading.Thread(target=worker, daemon=True, name="campusnet-task").start()

    def _task_done(self, exists: bool, detail: str) -> None:
        self._task_running = False
        self._task_installed = exists
        if exists:
            self.metric_task.configure(text="已安装")
            self.sidebar_task.configure(text="自动巡检已安装", fg="#8FE3C2")
            self.sidebar_dot.delete("all")
            self.sidebar_dot.create_oval(1, 1, 9, 9, fill=GREEN, outline="")
            self.task_value.configure(text="已安装 · 每轮自动巡检", fg=GREEN)
            self.btn_install.set_enabled(False)
            self.btn_uninstall.set_enabled(True)
            self.task_detail.configure(text=self._task_excerpt(detail))
        else:
            self.metric_task.configure(text="未安装")
            self.sidebar_task.configure(text="自动巡检未安装", fg=SIDEBAR_MUTED)
            self.sidebar_dot.delete("all")
            self.sidebar_dot.create_oval(1, 1, 9, 9, fill="#6B7891", outline="")
            self.task_value.configure(text="未安装 · 点击右侧安装", fg=AMBER)
            self.btn_install.set_enabled(True)
            self.btn_uninstall.set_enabled(False)
            self.task_detail.configure(text=f"任务名：{DEFAULT_TASK_NAME}")

    def _task_excerpt(self, detail: str) -> str:
        keys = ("任务名", "状态", "下次运行时间", "上次运行时间", "上次结果")
        lines: list[str] = []
        seen: set[str] = set()
        for line in detail.splitlines():
            line = line.strip()
            if not line or not any(k in line for k in keys):
                continue
            # schtasks 的中文输出里“任务名/状态”可能出现两次，去重。
            label = line.split(":", 1)[0].split("：", 1)[0].strip()
            if label in seen:
                continue
            seen.add(label)
            lines.append(line)
        return "\n".join(lines[:8]) if lines else detail[:500]

    def install_scheduled_task(self) -> None:
        if not CredentialStore(self.app_config.home).exists:
            if not messagebox.askyesno(
                "尚未保存凭据",
                "还没有保存密码。现在安装任务会在需要登录时失败。\n仍要继续安装吗？",
                parent=self,
            ):
                return
        if not messagebox.askyesno(
            "安装计划任务",
            f"将创建 Windows 计划任务「{DEFAULT_TASK_NAME}」：\n每 {self.app_config.interval_minutes} 分钟巡检，登录后触发。",
            parent=self,
        ):
            return
        run_py = Path(__file__).resolve().parent.parent / "run.py"
        self._run_action(
            "正在安装…",
            lambda: install_task(self.app_config, run_py, task_name=DEFAULT_TASK_NAME),
            self._after_install,
        )

    def _after_install(self, result) -> None:
        logger.info("GUI：%s", result.message)
        self.refresh_task_status()
        self.refresh_logs()
        messagebox.showinfo("安装成功", result.message, parent=self)

    def uninstall_scheduled_task(self) -> None:
        if not messagebox.askyesno("卸载计划任务", f"确定删除「{DEFAULT_TASK_NAME}」吗？\n凭据和日志不会被删除。", parent=self):
            return
        self._run_action(
            "正在卸载…",
            lambda: uninstall_task(DEFAULT_TASK_NAME),
            self._after_uninstall,
        )

    def _after_uninstall(self, result) -> None:
        logger.info("GUI：%s", result.message)
        self.refresh_task_status()
        self.refresh_logs()
        messagebox.showinfo("已卸载", result.message, parent=self)

    # ---------- 日志 ----------
    def _configure_log_tags(self, widget: tk.Text, *, dark: bool = False) -> None:
        base = "#D8E1F0" if dark else TEXT
        widget.configure(fg=base)
        widget.tag_configure("ts", foreground="#6F7D93")
        widget.tag_configure("INFO", foreground="#7FB4FF" if dark else ACCENT)
        widget.tag_configure("WARNING", foreground="#FFC66D" if dark else AMBER)
        widget.tag_configure("ERROR", foreground="#FF8A8A" if dark else RED)
        widget.tag_configure("DEBUG", foreground="#78859A")
        widget.tag_configure("body", foreground=base)

    def refresh_logs(self) -> None:
        try:
            if self.app_config.log_path.exists():
                lines = self.app_config.log_path.read_text(encoding="utf-8", errors="replace").splitlines()
            else:
                lines = ["日志文件尚未生成。"]
        except OSError as exc:
            lines = [f"读取日志失败：{exc}"]
        self._render_log_widget(self.log_text, lines[-400:], dark=True)
        self._render_log_widget(self.recent_text, lines[-40:], dark=False)

    def _render_log_widget(self, widget: tk.Text, lines: list[str], *, dark: bool) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        for line in lines:
            parts = line.split(" ", 2)
            if len(parts) >= 3 and len(parts[0]) == 10 and parts[1][:2].isdigit():
                ts = parts[0] + " " + parts[1]
                rest = parts[2]
                level = rest.split(" ", 1)[0] if rest else ""
                tag = level if level in ("INFO", "WARNING", "ERROR", "DEBUG") else "body"
                widget.insert("end", ts + "  ", ("ts",))
                widget.insert("end", rest + "\n", (tag,))
            else:
                widget.insert("end", line + "\n", ("body",))
        widget.see("end")
        widget.configure(state="disabled")

    def _set_text(self, widget: tk.Text, content: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def open_log(self) -> None:
        path = self.app_config.log_path
        try:
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
            os.startfile(str(path))  # type: ignore[attr-defined]
        except Exception as exc:
            messagebox.showerror("无法打开日志", str(exc), parent=self)


def run_gui(config: Config) -> int:
    """启动桌面控制台；返回进程退出码。"""
    try:
        prepare_home(config.home)
        app = CampusNetApp(config)
        app.mainloop()
        return 0
    except tk.TclError as exc:
        logger.error("无法启动 GUI（可能没有图形桌面）：%s", exc)
        return 1
    except Exception as exc:
        logger.exception("GUI 启动失败：%s", exc)
        try:
            messagebox.showerror("启动失败", str(exc))
        except Exception:
            pass
        return 1
