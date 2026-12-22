"""Verify Python + Flet compatibility for the LYNX GUI before opening it.

Run by run-gui.bat / run-gui.ps1 (and usable by hand):
    .venv\\Scripts\\python check_env.py
Exit 0 = OK. Exit 1 = prints an actionable setup error.
"""

from __future__ import annotations

import re
import sys


def _ver_tuple(v) -> tuple[int, int]:
    parts: list[int] = []
    for tok in str(v).split("."):
        m = re.match(r"(\d+)", tok)
        if not m:
            break
        parts.append(int(m.group(1)))
    while len(parts) < 2:
        parts.append(0)
    return parts[0], parts[1]


def main() -> int:
    if sys.version_info < (3, 10):
        print(f"ERROR: Python 3.10+ is required (found {sys.version.split()[0]}).")
        print("Install a current Python from python.org (tick 'Add python.exe to PATH'),")
        print("delete the .venv folder in lynx\\ if one was made by the old Python, then re-run the launcher.")
        return 1
    try:
        import flet
    except ImportError:
        print("ERROR: Flet is not installed in this environment.")
        print("Fix: re-run run-gui.bat / run-gui.ps1 (installs the pinned Flet into .venv),")
        print("or run: .venv\\Scripts\\python -m pip install -r requirements-gui.txt")
        return 1
    v = getattr(flet, "__version__", "?")
    if not ((0, 80) <= _ver_tuple(v) < (1, 0)):
        print(f"ERROR: Flet {v} is incompatible with this GUI (needs >=0.80,<1.0; pinned 0.86.5).")
        print("The file-picker API changed between generations. Fix: re-run the launcher")
        print("to reinstall the pinned version into .venv, or run:")
        print("  .venv\\Scripts\\python -m pip install -r requirements-gui.txt")
        return 1
    print(f"OK: Python {sys.version.split()[0]} / Flet {v}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
