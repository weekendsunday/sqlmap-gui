#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""Build a standalone sqlmap-gui.exe.

    python build.py [path/to/sqlmap-source]

The sqlmap sources are scanned for static imports so PyInstaller bundles the
modules sqlmap would otherwise fail to import at runtime (sqlmap is executed
via runpy, so PyInstaller cannot see its imports on its own).
"""

import ast
import importlib.util
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
NAME = "sqlmap-gui"
DATA_DIRS = ["data", "extra", "lib", "plugins", "tamper", "thirdparty"]
DATA_FILES = ["sqlmap.py", "sqlmap.conf"]


def scan_hidden_imports(sqlmap_dir: pathlib.Path):
    local = {p.name for p in sqlmap_dir.iterdir() if p.is_dir()}
    modules = set()
    for path in sqlmap_dir.rglob("*.py"):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="ignore"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    modules.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                modules.add(node.module.split(".")[0])

    hidden, packages = [], []
    for name in sorted(modules):
        if name in local or name in {"__future__", "sqlmap"}:
            continue
        try:
            spec = importlib.util.find_spec(name)
        except (ImportError, ValueError):
            continue
        if spec is None:
            continue
        hidden.append(name)
        if spec.submodule_search_locations:
            packages.append(name)
    return hidden, packages


def main():
    sqlmap_dir = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "sqlmap-1.10"
    sqlmap_dir = sqlmap_dir.resolve()
    sqlmap_py = sqlmap_dir / "sqlmap.py"
    if not sqlmap_py.is_file():
        sys.exit(f"sqlmap.py not found under {sqlmap_dir}")

    hidden, packages = scan_hidden_imports(sqlmap_dir)
    print(f"sqlmap: {sqlmap_dir}")
    print(f"hidden imports: {len(hidden)}, packages: {len(packages)}")

    args = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile", "--console",
        "--name", NAME,
        "--distpath", str(HERE / "dist"),
        "--workpath", str(HERE / "build" / "work"),
        "--specpath", str(HERE / "build"),
    ]
    for name in hidden:
        args += ["--hidden-import", name]
    for name in packages:
        args += ["--collect-submodules", name]
    args += ["--hidden-import", "pyexpat", "--hidden-import", "xml.parsers.expat", "--hidden-import", "_sqlite3"]

    for name in DATA_FILES:
        item = sqlmap_dir / name
        if item.is_file():
            args += ["--add-data", f"{item};sqlmap"]
    for name in DATA_DIRS:
        item = sqlmap_dir / name
        if item.is_dir():
            args += ["--add-data", f"{item};sqlmap/{name}"]

    args.append(str(HERE / "sqlmap_gui.py"))
    subprocess.check_call(args)
    print(f"\nbuilt: {HERE / 'dist' / (NAME + '.exe')}")


if __name__ == "__main__":
    main()
