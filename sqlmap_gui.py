#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""sqlmap GUI - a small tkinter front-end for sqlmap.py.

No third-party dependencies. Works with the sqlmap source tree in the same
folder, or pick sqlmap.py from the menu.

    python sqlmap_gui.py             open the window
    python sqlmap_gui.py --self-test build the UI once and exit
    python sqlmap_gui.py --smoke     run `sqlmap.py --version` through the runner
"""

import os
import queue
import re
import subprocess
import sys
import tempfile
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

APP_TITLE = "sqlmap GUI"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

DBMS_CHOICES = [
    "自动", "MySQL", "MSSQL", "PostgreSQL", "Oracle", "SQLite",
    "Microsoft Access", "Firebird", "SAP MaxDB", "HSQLDB",
]

TECH_CHOICES = {
    "全部 (BEUSTQ)": "",
    "布尔盲注 (B)": "B",
    "报错注入 (E)": "E",
    "联合查询 (U)": "U",
    "时间盲注 (T)": "T",
    "堆叠查询 (S)": "S",
}

ACTION_CHOICES = {
    "只做检测": [],
    "当前用户 (--current-user)": ["--current-user"],
    "当前数据库 (--current-db)": ["--current-db"],
    "列出数据库 (--dbs)": ["--dbs"],
    "列出表 (--tables)": ["--tables"],
    "列出列 (--columns)": ["--columns"],
    "导出数据 (--dump)": ["--dump"],
    "用户密码哈希 (--passwords)": ["--passwords"],
    "是否 DBA (--is-dba)": ["--is-dba"],
}


def bundle_dir() -> Path:
    """Folder of this script, or the PyInstaller extraction folder when frozen."""
    if getattr(sys, "frozen", False):
        return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    return Path(__file__).resolve().parent


def app_dir() -> Path:
    """Folder that contains the running exe (or this script)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def default_output_dir() -> Path:
    return app_dir() / "output" / "sqlmap"


def find_sqlmap() -> str:
    """Locate sqlmap.py: bundled copy first, then next to this script / in Downloads."""
    here = bundle_dir()
    candidates = [os.environ.get("SQLMAP_PY", "")]
    if getattr(sys, "frozen", False):
        candidates.append(str(here / "sqlmap" / "sqlmap.py"))
    candidates += [
        str(here / "sqlmap.py"),
        str(here / "sqlmap-1.10" / "sqlmap.py"),
        str(here.parent / "sqlmap-1.10" / "sqlmap.py"),
        str(Path.home() / "Downloads" / "sqlmap-1.10" / "sqlmap.py"),
        str(Path.cwd() / "sqlmap.py"),
        str(Path.cwd() / "sqlmap-1.10" / "sqlmap.py"),
    ]
    for item in candidates:
        if item and Path(item).is_file():
            return str(Path(item).resolve())
    return ""


def python_exe() -> str:
    """Prefer python.exe over pythonw.exe so sqlmap gets a normal stdio pipe."""
    exe = sys.executable
    if exe.lower().endswith("pythonw.exe"):
        console = exe[: -len("pythonw.exe")] + "python.exe"
        if os.path.exists(console):
            return console
    return exe


def split_args(text: str):
    """Split a Windows-style argument string, honouring single/double quotes."""
    out, cur, quote = [], [], None
    for ch in text:
        if quote:
            if ch == quote:
                quote = None
            else:
                cur.append(ch)
        elif ch in "\"'":
            quote = ch
        elif ch.isspace():
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def sqlmap_launcher(sqlmap_py: str):
    """Command prefix that runs sqlmap.py, using the bundled engine when frozen."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "--run-sqlmap", sqlmap_py]
    return [python_exe(), "-u", sqlmap_py]


def _attach_std_streams():
    """Windowed PyInstaller builds have sys.stdout/sys.stderr = None.

    The engine child is started with pipes, so the inherited OS handles are
    still valid; wrap them again so sqlmap output reaches the GUI.
    """
    if os.name != "nt" or sys.stdout is not None:
        return
    import ctypes
    import io
    import msvcrt

    k32 = ctypes.windll.kernel32
    k32.GetStdHandle.restype = ctypes.c_void_p
    invalid = ctypes.c_void_p(-1).value
    for std_id, attr in ((-11, "stdout"), (-12, "stderr")):
        handle = k32.GetStdHandle(std_id)
        if not handle or handle == invalid:
            continue
        try:
            fd = msvcrt.open_osfhandle(handle, os.O_WRONLY)
        except OSError:
            continue
        setattr(sys, attr, io.TextIOWrapper(
            io.FileIO(fd, "wb", closefd=False),
            encoding="utf-8", errors="replace", line_buffering=True,
        ))


def run_sqlmap(sqlmap_py: str, argv):
    """Engine entry point for the frozen exe: execute sqlmap.py in this process."""
    import runpy

    path = Path(sqlmap_py).resolve()
    sys.argv = [str(path)] + list(argv)
    os.chdir(path.parent)
    sys.path.insert(0, str(path.parent))
    _attach_std_streams()
    if sys.stdin is None:
        sys.stdin = open(os.devnull, "r", encoding="utf-8", errors="replace")
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except Exception:
            pass

    # sqlmap treats any sys.frozen as py2exe and would resolve its root from
    # sys.executable; hide it so sqlmap uses __file__ inside the bundle.
    frozen = sys.__dict__.pop("frozen", None)
    try:
        runpy.run_path(str(path), run_name="__main__")
    finally:
        if frozen is not None:
            sys.frozen = frozen


def build_command(sqlmap_py: str, o: dict):
    """Turn the GUI state into an argv list. Raises ValueError on missing target."""
    cmd = sqlmap_launcher(sqlmap_py)
    url = (o.get("url") or "").strip()
    req = (o.get("request_file") or "").strip()

    if req:
        cmd += ["-r", req]
    elif url:
        if "://" not in url:
            url = "http://" + url
        cmd += ["-u", url]
    else:
        raise ValueError("请填写目标 URL，或选择一个请求文件（-r）")

    cmd.append("--batch")
    if o.get("random_agent"):
        cmd.append("--random-agent")
    if o.get("flush_session"):
        cmd.append("--flush-session")

    cmd += ["--level", str(o.get("level", 1))]
    cmd += ["--risk", str(o.get("risk", 1))]
    cmd += ["--threads", str(o.get("threads", 4))]

    if o.get("technique"):
        cmd += ["--technique", o["technique"]]
    if o.get("dbms") and o["dbms"] != "自动":
        cmd += ["--dbms", o["dbms"]]
    if (o.get("data") or "").strip():
        cmd += ["--data", o["data"].strip()]
    if (o.get("cookie") or "").strip():
        cmd += ["--cookie", o["cookie"].strip()]
    if (o.get("proxy") or "").strip():
        cmd += ["--proxy", o["proxy"].strip()]
    if (o.get("tamper") or "").strip():
        cmd += ["--tamper", o["tamper"].strip()]
    if (o.get("db") or "").strip():
        cmd += ["-D", o["db"].strip()]
    if (o.get("table") or "").strip():
        cmd += ["-T", o["table"].strip()]
    if (o.get("column") or "").strip():
        cmd += ["-C", o["column"].strip()]
    for arg in o.get("action_args", []):
        cmd.append(arg)

    outdir = (o.get("outdir") or "").strip()
    if outdir:
        cmd += ["--output-dir", outdir]

    extra = split_args(o.get("extra") or "")
    cmd += extra
    return cmd


class Runner:
    """Runs one sqlmap process and streams its output to callbacks."""

    def __init__(self, on_line, on_done):
        self.on_line = on_line
        self.on_done = on_done
        self.proc = None
        self.thread = None
        self.stopped = False

    def start(self, cmd, cwd):
        env = os.environ.copy()
        env["PYTHONIOENCODING"] = "utf-8"
        env["PYTHONUTF8"] = "1"
        self.stopped = False
        self.proc = subprocess.Popen(
            cmd,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            creationflags=CREATE_NO_WINDOW,
        )
        self.thread = threading.Thread(target=self._pump, daemon=True)
        self.thread.start()

    def _pump(self):
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                self.on_line(line)
        finally:
            rc = self.proc.wait()
            self.on_done(rc, self.stopped)

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.stopped = True
            if os.name == "nt":
                subprocess.run(
                    ["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                )
            else:
                self.proc.terminate()


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.events = queue.Queue()
        self.runner = None
        self.started_at = None
        self.timer_after = None
        self.poll_after = None
        self._build_vars()
        self._apply_style()
        self._build_ui()
        self.update_preview()
        self._poll()

    # ---------- state ----------
    def _build_vars(self):
        self.v_sqlmap = tk.StringVar(value=find_sqlmap())
        self.v_url = tk.StringVar()
        self.v_request = tk.StringVar()
        self.v_data = tk.StringVar()
        self.v_cookie = tk.StringVar()
        self.v_level = tk.IntVar(value=1)
        self.v_risk = tk.IntVar(value=1)
        self.v_threads = tk.IntVar(value=4)
        self.v_dbms = tk.StringVar(value="自动")
        self.v_tech = tk.StringVar(value="全部 (BEUSTQ)")
        self.v_random_agent = tk.BooleanVar(value=True)
        self.v_flush = tk.BooleanVar(value=False)
        self.v_tamper = tk.StringVar()
        self.v_proxy = tk.StringVar()
        self.v_action = tk.StringVar(value="只做检测")
        self.v_db = tk.StringVar()
        self.v_table = tk.StringVar()
        self.v_column = tk.StringVar()
        self.v_extra = tk.StringVar()
        self.v_outdir = tk.StringVar(value=str(default_output_dir()))
        self.v_preview = tk.StringVar()
        self.v_status = tk.StringVar(value="就绪")
        self.v_elapsed = tk.StringVar(value="00:00")
        self.v_autoscroll = tk.BooleanVar(value=True)

        for var in (
            self.v_sqlmap, self.v_url, self.v_request, self.v_data, self.v_cookie,
            self.v_level, self.v_risk, self.v_threads, self.v_dbms, self.v_tech,
            self.v_random_agent, self.v_flush, self.v_tamper, self.v_proxy,
            self.v_action, self.v_db, self.v_table, self.v_column, self.v_extra,
        ):
            var.trace_add("write", lambda *_: self.update_preview())

    def state(self) -> dict:
        return {
            "url": self.v_url.get(),
            "request_file": self.v_request.get(),
            "data": self.v_data.get(),
            "cookie": self.v_cookie.get(),
            "level": self.v_level.get(),
            "risk": self.v_risk.get(),
            "threads": self.v_threads.get(),
            "dbms": self.v_dbms.get(),
            "technique": TECH_CHOICES.get(self.v_tech.get(), ""),
            "random_agent": self.v_random_agent.get(),
            "flush_session": self.v_flush.get(),
            "tamper": self.v_tamper.get(),
            "proxy": self.v_proxy.get(),
            "action_args": ACTION_CHOICES.get(self.v_action.get(), []),
            "db": self.v_db.get(),
            "table": self.v_table.get(),
            "column": self.v_column.get(),
            "extra": self.v_extra.get(),
            "outdir": self.v_outdir.get(),
        }

    # ---------- ui ----------
    def _apply_style(self):
        style = ttk.Style(self.root)
        for theme in ("vista", "winnative", "clam"):
            if theme in style.theme_names():
                style.theme_use(theme)
                break
        self.root.option_add("*Font", ("Microsoft YaHei UI", 9))
        style.configure("Title.TLabel", font=("Microsoft YaHei UI", 9, "bold"))
        style.configure("Start.TButton", font=("Microsoft YaHei UI", 9, "bold"), padding=(14, 6))
        style.configure("Cmd.TEntry", foreground="#0b5cad")

    def _build_ui(self):
        root = self.root
        root.title(APP_TITLE)
        root.geometry(self._center_geometry(1040, 780))
        root.minsize(900, 640)

        outer = ttk.Frame(root, padding=10)
        outer.pack(fill="both", expand=True)
        outer.columnconfigure(0, weight=1)
        outer.rowconfigure(6, weight=1)

        # 1) sqlmap.py path
        path_row = ttk.Frame(outer)
        path_row.grid(row=0, column=0, sticky="ew")
        path_row.columnconfigure(1, weight=1)
        ttk.Label(path_row, text="sqlmap.py", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        ttk.Entry(path_row, textvariable=self.v_sqlmap).grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(path_row, text="浏览…", command=self.pick_sqlmap).grid(row=0, column=2)

        # 2) target
        target = ttk.LabelFrame(outer, text="目标", padding=(8, 6))
        target.grid(row=1, column=0, sticky="ew", pady=(8, 0))
        target.columnconfigure(1, weight=1)
        ttk.Label(target, text="URL").grid(row=0, column=0, sticky="w")
        ttk.Entry(target, textvariable=self.v_url).grid(row=0, column=1, columnspan=3, sticky="ew", padx=6, pady=2)
        ttk.Label(target, text="请求文件").grid(row=1, column=0, sticky="w")
        ttk.Entry(target, textvariable=self.v_request).grid(row=1, column=1, sticky="ew", padx=6, pady=2)
        ttk.Button(target, text="浏览…", command=self.pick_request).grid(row=1, column=2, padx=(0, 6))
        ttk.Label(target, text="用 Burp 保存的请求包可替代 URL（-r）", foreground="#666").grid(row=1, column=3, sticky="w")
        ttk.Label(target, text="POST 数据").grid(row=2, column=0, sticky="w")
        ttk.Entry(target, textvariable=self.v_data).grid(row=2, column=1, columnspan=3, sticky="ew", padx=6, pady=2)
        ttk.Label(target, text="Cookie").grid(row=3, column=0, sticky="w")
        ttk.Entry(target, textvariable=self.v_cookie).grid(row=3, column=1, columnspan=3, sticky="ew", padx=6, pady=2)

        # 3) options
        opts = ttk.LabelFrame(outer, text="选项", padding=(8, 6))
        opts.grid(row=2, column=0, sticky="ew", pady=(8, 0))
        for col in range(8):
            opts.columnconfigure(col, weight=0)
        opts.columnconfigure(7, weight=1)

        ttk.Label(opts, text="Level").grid(row=0, column=0, sticky="w")
        ttk.Spinbox(opts, from_=1, to=5, width=4, textvariable=self.v_level).grid(row=0, column=1, padx=(4, 12))
        ttk.Label(opts, text="Risk").grid(row=0, column=2, sticky="w")
        ttk.Spinbox(opts, from_=1, to=3, width=4, textvariable=self.v_risk).grid(row=0, column=3, padx=(4, 12))
        ttk.Label(opts, text="线程").grid(row=0, column=4, sticky="w")
        ttk.Spinbox(opts, from_=1, to=10, width=4, textvariable=self.v_threads).grid(row=0, column=5, padx=(4, 12))
        ttk.Label(opts, text="DBMS").grid(row=0, column=6, sticky="w")
        ttk.Combobox(opts, values=DBMS_CHOICES, textvariable=self.v_dbms, state="readonly", width=16).grid(row=0, column=7, sticky="w", padx=(4, 0))

        ttk.Label(opts, text="技术").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Combobox(opts, values=list(TECH_CHOICES), textvariable=self.v_tech, state="readonly", width=15).grid(row=1, column=1, columnspan=2, sticky="w", padx=(4, 12), pady=(6, 0))
        ttk.Checkbutton(opts, text="随机 User-Agent", variable=self.v_random_agent).grid(row=1, column=3, columnspan=2, sticky="w", padx=(4, 0), pady=(6, 0))
        ttk.Checkbutton(opts, text="清空会话缓存 (--flush-session)", variable=self.v_flush).grid(row=1, column=5, columnspan=3, sticky="w", pady=(6, 0))

        ttk.Label(opts, text="Tamper").grid(row=2, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(opts, textvariable=self.v_tamper).grid(row=2, column=1, columnspan=3, sticky="ew", padx=(4, 12), pady=(6, 0))
        ttk.Label(opts, text="代理").grid(row=2, column=4, sticky="w", pady=(6, 0))
        ttk.Entry(opts, textvariable=self.v_proxy).grid(row=2, column=5, columnspan=3, sticky="ew", padx=(4, 0), pady=(6, 0))

        # 4) action
        act = ttk.LabelFrame(outer, text="动作", padding=(8, 6))
        act.grid(row=3, column=0, sticky="ew", pady=(8, 0))
        act.columnconfigure(7, weight=1)
        ttk.Label(act, text="执行").grid(row=0, column=0, sticky="w")
        ttk.Combobox(act, values=list(ACTION_CHOICES), textvariable=self.v_action, state="readonly", width=26).grid(row=0, column=1, sticky="w", padx=(6, 16))
        ttk.Label(act, text="库 -D").grid(row=0, column=2, sticky="w")
        ttk.Entry(act, textvariable=self.v_db, width=18).grid(row=0, column=3, sticky="w", padx=(6, 16))
        ttk.Label(act, text="表 -T").grid(row=0, column=4, sticky="w")
        ttk.Entry(act, textvariable=self.v_table, width=18).grid(row=0, column=5, sticky="w", padx=(6, 16))
        ttk.Label(act, text="列 -C").grid(row=0, column=6, sticky="w")
        ttk.Entry(act, textvariable=self.v_column, width=14).grid(row=0, column=7, sticky="w", padx=(6, 0))

        ttk.Label(act, text="额外参数").grid(row=1, column=0, sticky="w", pady=(6, 0))
        ttk.Entry(act, textvariable=self.v_extra).grid(row=1, column=1, columnspan=7, sticky="ew", pady=(6, 0))

        out_row = ttk.Frame(act)
        out_row.grid(row=2, column=0, columnspan=8, sticky="ew", pady=(6, 0))
        ttk.Label(out_row, text="输出目录").pack(side="left")
        ttk.Entry(out_row, textvariable=self.v_outdir).pack(side="left", fill="x", expand=True, padx=6)
        ttk.Button(out_row, text="浏览…", command=self.pick_outdir).pack(side="left")

        # 5) command preview + buttons
        mid = ttk.Frame(outer)
        mid.grid(row=4, column=0, sticky="ew", pady=(8, 0))
        mid.columnconfigure(1, weight=1)
        ttk.Label(mid, text="命令").grid(row=0, column=0, sticky="w")
        ttk.Entry(mid, textvariable=self.v_preview, state="readonly").grid(row=0, column=1, sticky="ew", padx=6)
        ttk.Button(mid, text="复制", width=6, command=self.copy_command).grid(row=0, column=2)

        btn_row = ttk.Frame(outer)
        btn_row.grid(row=5, column=0, sticky="new", pady=(8, 0))
        self.btn_start = ttk.Button(btn_row, text="开始扫描", style="Start.TButton", command=self.start)
        self.btn_start.pack(side="left")
        self.btn_stop = ttk.Button(btn_row, text="停止", command=self.stop, state="disabled")
        self.btn_stop.pack(side="left", padx=(8, 0))
        ttk.Button(btn_row, text="清空日志", command=self.clear_log).pack(side="left", padx=(8, 0))
        ttk.Button(btn_row, text="打开输出目录", command=self.open_output_dir).pack(side="left", padx=(8, 0))
        ttk.Checkbutton(btn_row, text="自动滚动", variable=self.v_autoscroll).pack(side="right")

        # 6) log
        log_frame = ttk.LabelFrame(outer, text="日志", padding=(4, 4))
        log_frame.grid(row=6, column=0, sticky="nsew", pady=(8, 0))
        log_frame.rowconfigure(0, weight=1)
        log_frame.columnconfigure(0, weight=1)
        self.log = scrolledtext.ScrolledText(
            log_frame, wrap="none", font=("Consolas", 9), undo=False,
            background="#1e1e1e", foreground="#d4d4d4", insertbackground="#d4d4d4",
            selectbackground="#264f78", borderwidth=0, padx=6, pady=4,
        )
        self.log.grid(row=0, column=0, sticky="nsew")
        self.log.tag_configure("info", foreground="#5aa7ff")
        self.log.tag_configure("warn", foreground="#e8b339")
        self.log.tag_configure("err", foreground="#ff6b6b")
        self.log.tag_configure("ok", foreground="#69d16b")
        self.log.tag_configure("cmd", foreground="#9fd3ff")
        self.log.tag_configure("meta", foreground="#8a8a8a")
        self.log.configure(state="normal")
        self.log.insert("end", "sqlmap GUI 就绪。填写目标后点“开始扫描”。\n", "meta")

        # 7) status bar
        status = ttk.Frame(outer)
        status.grid(row=7, column=0, sticky="ew", pady=(6, 0))
        status.columnconfigure(0, weight=1)
        ttk.Label(status, textvariable=self.v_status).grid(row=0, column=0, sticky="w")
        ttk.Label(status, textvariable=self.v_elapsed, foreground="#666").grid(row=0, column=1, sticky="e")

        root.bind("<Control-Return>", lambda _e: self.start())
        root.bind("<Escape>", lambda _e: self.stop())
        root.protocol("WM_DELETE_WINDOW", self._on_close)

        menubar = tk.Menu(root)
        file_menu = tk.Menu(menubar, tearoff=False)
        file_menu.add_command(label="选择 sqlmap.py…", command=self.pick_sqlmap)
        file_menu.add_command(label="清空日志", command=self.clear_log)
        file_menu.add_separator()
        file_menu.add_command(label="退出", command=root.destroy)
        menubar.add_cascade(label="文件", menu=file_menu)
        help_menu = tk.Menu(menubar, tearoff=False)
        help_menu.add_command(label="关于", command=self.about)
        menubar.add_cascade(label="帮助", menu=help_menu)
        root.config(menu=menubar)

    def _center_geometry(self, w, h):
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 3)
        return f"{w}x{h}+{x}+{y}"

    # ---------- actions ----------
    def pick_sqlmap(self):
        path = filedialog.askopenfilename(
            title="选择 sqlmap.py", filetypes=[("sqlmap", "sqlmap.py"), ("Python", "*.py"), ("所有文件", "*.*")]
        )
        if path:
            self.v_sqlmap.set(path)

    def pick_request(self):
        path = filedialog.askopenfilename(title="选择 HTTP 请求文件")
        if path:
            self.v_request.set(path)

    def update_preview(self):
        try:
            cmd = build_command(self.v_sqlmap.get(), self.state())
            self.v_preview.set(subprocess.list2cmdline(cmd))
        except ValueError:
            self.v_preview.set("")

    def copy_command(self):
        text = self.v_preview.get()
        if text:
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.v_status.set("命令已复制到剪贴板")

    def _append(self, line, tag=None):
        if not line:
            return
        self.log.insert("end", line + "\n", tag)
        if int(self.log.index("end-1c").split(".")[0]) > 5000:
            self.log.delete("1.0", "501.0")
        if self.v_autoscroll.get():
            self.log.see("end")

    def clear_log(self):
        self.log.delete("1.0", "end")

    def pick_outdir(self):
        path = filedialog.askdirectory(
            title="选择输出目录",
            initialdir=self.v_outdir.get().strip() or str(default_output_dir()),
        )
        if path:
            self.v_outdir.set(path)

    def open_output_dir(self):
        out = Path(self.v_outdir.get().strip() or default_output_dir())
        if out.is_dir():
            os.startfile(str(out)) if os.name == "nt" else None
        else:
            messagebox.showinfo(APP_TITLE, f"还没有输出目录：{out}\n先跑一次扫描。")

    def about(self):
        messagebox.showinfo(
            APP_TITLE,
            "sqlmap 的 tkinter 图形前端。\n\n"
            "· 所有参数会拼成 sqlmap.py 命令行执行\n"
            "· --batch 始终开启，避免卡在交互提问\n"
            "· 日志实时输出，可停止进程\n\n"
            "仅用于授权测试。",
        )

    def _validate(self) -> bool:
        sm = self.v_sqlmap.get().strip()
        if not sm or not Path(sm).is_file():
            messagebox.showwarning(APP_TITLE, "找不到 sqlmap.py，请先选择正确的路径。")
            return False
        if not self.v_request.get().strip() and not self.v_url.get().strip():
            messagebox.showwarning(APP_TITLE, "请填写目标 URL，或选择请求文件。")
            return False
        action = self.v_action.get()
        if action.startswith("列出表") and not self.v_db.get().strip():
            messagebox.showwarning(APP_TITLE, "“列出表”需要填写数据库名（-D）。")
            return False
        if action.startswith(("列出列", "导出数据")):
            if not self.v_db.get().strip() or not self.v_table.get().strip():
                messagebox.showwarning(APP_TITLE, "该动作需要数据库名（-D）和表名（-T）。")
                return False
        return True

    def start(self):
        if self.runner is not None:
            return
        if not self._validate():
            return
        try:
            cmd = build_command(self.v_sqlmap.get().strip(), self.state())
        except ValueError as exc:
            messagebox.showwarning(APP_TITLE, str(exc))
            return

        self.log.insert("end", "\n" + "=" * 80 + "\n", "meta")
        self.log.insert("end", "$ " + subprocess.list2cmdline(cmd) + "\n", "cmd")
        self.log.insert("end", "=" * 80 + "\n", "meta")

        outdir = self.v_outdir.get().strip()
        if outdir:
            try:
                Path(outdir).mkdir(parents=True, exist_ok=True)
            except OSError as exc:
                messagebox.showwarning(APP_TITLE, f"无法创建输出目录：{exc}")
                return

        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.v_status.set("扫描中…")
        self.started_at = time.monotonic()
        self._tick()

        cwd = str(Path(self.v_sqlmap.get().strip()).resolve().parent)
        self.runner = Runner(
            on_line=lambda line: self.events.put(("line", line)),
            on_done=lambda rc, stopped: self.events.put(("done", rc, stopped)),
        )
        self.runner.start(cmd, cwd)

    def stop(self):
        if self.runner is not None:
            self.runner.stop()
            self.v_status.set("正在停止…")

    def _tick(self):
        if self.started_at is not None:
            elapsed = int(time.monotonic() - self.started_at)
            self.v_elapsed.set(f"{elapsed // 60:02d}:{elapsed % 60:02d}")
            self.timer_after = self.root.after(500, self._tick)

    def _poll(self):
        try:
            while True:
                event = self.events.get_nowait()
                if event[0] == "line":
                    line = event[1]
                    tag = None
                    if "[CRITICAL]" in line or "[ERROR]" in line:
                        tag = "err"
                    elif "[WARNING]" in line:
                        tag = "warn"
                    elif "[INFO]" in line:
                        tag = "info"
                    elif "injectable" in line or "vulnerable" in line:
                        tag = "ok"
                    self._append(line, tag)
                elif event[0] == "done":
                    rc, stopped = event[1], event[2]
                    self.runner = None
                    self._finish(rc, stopped)
        except queue.Empty:
            pass
        self.poll_after = self.root.after(100, self._poll)

    def _on_close(self):
        if self.runner is not None:
            self.runner.stop()
        for after_id in (self.poll_after, self.timer_after):
            if after_id:
                try:
                    self.root.after_cancel(after_id)
                except tk.TclError:
                    pass
        self.root.destroy()

    def _finish(self, rc, stopped):
        self.started_at = None
        if self.timer_after:
            self.root.after_cancel(self.timer_after)
            self.timer_after = None
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        if stopped:
            self.v_status.set("已停止")
            self._append("\n[gui] 进程已停止", "warn")
        elif rc == 0:
            self.v_status.set("完成")
            self._append("\n[gui] 扫描结束", "ok")
        else:
            self.v_status.set(f"结束（退出码 {rc}）")
            self._append(f"\n[gui] 进程退出，退出码 {rc}", "err")


def report(text: str):
    """Print to console when there is one, and always write a report file."""
    out = os.environ.get("SQLMAP_GUI_LOG") or str(Path(tempfile.gettempdir()) / "sqlmap_gui_report.txt")
    try:
        Path(out).write_text(text, encoding="utf-8")
    except OSError:
        pass
    try:
        print(text)
    except Exception:
        pass


def main():
    args = sys.argv[1:]
    if args and args[0] == "--run-sqlmap":
        if len(args) < 2:
            sys.exit(2)
        run_sqlmap(args[1], args[2:])
        return
    if "--self-test" in args:
        root = tk.Tk()
        root.withdraw()
        App(root)
        root.update_idletasks()
        root.update()
        root.destroy()
        report("SELFTEST_OK")
        return
    if "--smoke" in args:
        sm = find_sqlmap()
        if not sm:
            report("SMOKE_FAIL sqlmap.py not found")
            sys.exit(1)
        lines, done = [], []
        runner = Runner(lambda line: lines.append(line), lambda rc, st: done.append((rc, st)))
        runner.start(sqlmap_launcher(sm) + ["--version"], str(Path(sm).parent))
        runner.thread.join(90)
        ok = bool(done) and done[0][0] == 0 and any("1.10" in line for line in lines)
        report("\n".join(lines) + "\nSMOKE_RC " + repr(done) + "\n" + ("SMOKE_OK" if ok else "SMOKE_FAIL"))
        if not ok:
            sys.exit(1)
        return

    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
