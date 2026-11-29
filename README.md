# sqlmap GUI

sqlmap 的轻量图形前端：纯 Python/tkinter 实现，把常用 sqlmap 选项变成表单，实时显示扫描日志，支持一键打包成单文件 exe（内置 sqlmap）。

![screenshot](docs/screenshot.png)

## 功能

- 目标：URL、Burp 请求包（`-r`）、POST 数据、Cookie
- 选项：Level / Risk / 线程 / DBMS / 注入技术 / 随机 UA / `--flush-session` / Tamper / 代理
- 动作：只检测、`--current-user`、`--current-db`、`--dbs`、`--tables`、`--columns`、`--dump`、`--passwords`、`--is-dba`，配合 `-D/-T/-C`
- 实时命令预览，可复制；日志流式输出并按 `[INFO]/[WARNING]/[CRITICAL]` 分色
- 输出目录：默认 `exe 同目录\output\sqlmap`，通过 `--output-dir` 传给 sqlmap；“打开输出目录”跟随该设置
- 开始 / 停止（杀掉子进程树）/ 清空日志 / 打开 `~/.sqlmap/output`
- 快捷键：`Ctrl+Enter` 开始，`Esc` 停止；关窗自动结束扫描
- 始终附加 `--batch`，不会卡在 sqlmap 的交互提问

## 使用

### 方式一：exe（推荐）

到 [Releases](../../releases) 下载 `sqlmap-gui.exe`，双击运行。单文件，内置 sqlmap 1.10，不需要安装 Python。

> 首次启动会解压内置文件，约 1–3 秒；PyInstaller 单文件程序可能被部分杀软误报，可加白名单。

### 方式二：源码

```bat
:: 1. 下载 sqlmap 1.10 并解压到本目录，得到 .\sqlmap-1.10\sqlmap.py
:: 2. 运行
python sqlmap_gui.py
```

脚本会依次查找：`SQLMAP_PY` 环境变量 → 本目录/`sqlmap-1.10`/上级目录 → `~/Downloads/sqlmap-1.10` → 当前目录。也可在界面里手动选择 `sqlmap.py`。

只依赖 Python 3.8+ 标准库（tkinter），无需 pip 安装。

## 打包 exe

```bat
python -m pip install pyinstaller
python build.py .\sqlmap-1.10
```

产物在 `dist\sqlmap-gui.exe`。`build.py` 会自动扫描 sqlmap 源码里的 import，生成 PyInstaller 的 hidden-import / collect-submodules 参数，并把 sqlmap 的 `data/ lib/ plugins/ tamper/ thirdparty/ extra/` 一起打进去。

exe 内部原理：GUI 以 `--run-sqlmap <sqlmap.py> <args...>` 启动自身的子进程，子进程用 `runpy` 在进程内执行 sqlmap。这样可以保留实时输出、可随时停止，同时不需要目标机器装 Python。

## 常见问题

**双击后没有 cmd 黑窗口？**
从 v0.1.1 起 exe 以 Windows 窗口子系统（`--windowed`）打包，不会再附带控制台。内置引擎通过管道把输出回传给 GUI；引擎子进程在启动时会重新接管继承的 stdout/stderr 句柄。

**点击开始没反应 / 日志里报 `No module named ...`**
打包时漏了 hidden import。用仓库里的 `build.py` 重新打包，不要手写 `pyinstaller` 命令。

**扫描很慢**
降低 `--level` / `--risk`，或指定 `--technique`；线程数不要超过目标承受能力。

**中文乱码**
GUI 已设置 `PYTHONIOENCODING=utf-8` 并按 UTF-8 解码日志。

## 免责声明

本工具仅用于**已获授权**的安全测试、CTF 靶场与教学环境。使用者需自行遵守当地法律法规，作者不对滥用行为负责。

## License

- 本仓库代码：**GPL-2.0**
- 打包产物内置 [sqlmap](https://github.com/sqlmapproject/sqlmap) 1.10（GPL-2.0），`LICENSE` 为 GPL-2.0 原文。
