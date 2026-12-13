"""LYNX — Flet GUI for LiveIl2CppExtractor.

Thin shell over the existing CLI (LiveIl2CppExtractor.exe). No extraction
logic lives here — every button builds the equivalent CLI args, streams
stdout/stderr live, and surfaces exit code + output dir.

Modes mirror Program.cs exactly:
  - Live scan        --game/--process/--pid/--launch  (+ --wait/--poll)
  - Native capture   --native-capture --game ...     (+ --bp-rva/--capture-timeout)
  - Diagnose         --diagnose / --probe / --selftest
  - Analyze only     --analyze-game --game ...

Run (from lynx/):  python gui.py            (desktop window)
                   flet run gui.py          (same, via flet CLI)
Requires: pip install -r requirements-gui.txt
ROOT below is this file's folder (lynx/), so all sibling paths resolve
from anywhere — the repo root only holds README.md + LICENSE.
"""

from __future__ import annotations

import os
import queue
import re
import subprocess
import threading
import time
from pathlib import Path

import flet as ft

ROOT = Path(__file__).resolve().parent
EXE_GUESSES = [
    ROOT / "LiveIl2CppExtractor" / "bin" / "x64" / "Release" / "net8.0" / "LiveIl2CppExtractor.exe",
    ROOT / "LiveIl2CppExtractor" / "bin" / "Release" / "net8.0" / "LiveIl2CppExtractor.exe",
    ROOT / "LiveIl2CppExtractor.exe",
    ROOT / "LiveIl2CppExtractor" / "LiveIl2CppExtractor.exe",
]
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
OUTDIR_RE = re.compile(r"output dir:\s*(.+)")


def find_exe() -> Path | None:
    env = os.environ.get("LYNX_EXE")
    if env and Path(env).exists():
        return Path(env)
    for p in EXE_GUESSES:
        if p.exists():
            return p
    return None


def q(txt: str) -> str:
    """Quote one CLI arg for display / safety."""
    return '"' + txt.replace('"', '\\"') + '"' if (" " in txt or not txt) else txt


class Runner:
    """One subprocess at a time; stdout+stderr drained on a thread into a queue."""

    def __init__(self, on_line, on_done):
        self.proc: subprocess.Popen | None = None
        self.on_line = on_line
        self.on_done = on_done
        self.lock = threading.Lock()

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, exe: Path, args: list[str]) -> bool:
        with self.lock:
            if self.running:
                return False
            self.on_line(f"$ {exe.name} " + " ".join(q(a) for a in args), "cmd")
            try:
                self.proc = subprocess.Popen(
                    [str(exe), *args],
                    cwd=str(ROOT),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except OSError as e:
                self.on_line(f"[gui] failed to launch extractor: {e}", "err")
                self.on_done(1)
                return False
            t = threading.Thread(target=self._pump, daemon=True)
            t.start()
            return True

    def _pump(self):
        assert self.proc and self.proc.stdout
        try:
            for line in self.proc.stdout:
                line = ANSI_RE.sub("", line.rstrip("\n"))
                if line:
                    kind = "err" if line.startswith("ERROR:") or "!" in line[:6] else "out"
                    self.on_line(line, kind)
        except Exception:
            pass
        finally:
            rc = self.proc.wait()
            self.on_done(rc)

    def stop(self):
        with self.lock:
            if self.running:
                try:
                    self.proc.terminate()
                    self.proc.wait(timeout=5)
                except Exception:
                    try:
                        self.proc.kill()
                    except Exception:
                        pass
                self.on_line("[gui] stopped by user", "err")


def num(txt: str | None, default: int) -> int:
    try:
        return int(str(txt).strip())
    except Exception:
        return default


def main(page: ft.Page):
    page.title = "LYNX — Live Il2Cpp Extractor"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 16
    page.window_width = 1120
    page.window_height = 820
    page.window_min_width = 760
    page.window_min_height = 560
    page.scroll = ft.ScrollMode.AUTO

    exe_path = find_exe()
    state = {"outdir": None, "busy": False}
    log_lines: list[str] = []

    # --- controls ---------------------------------------------------------
    game_path = ft.TextField(
        label="Game — exe, folder, GameAssembly.dll, or global-metadata.dat (--game)",
        hint_text=r"E:\SteamLibrary\steamapps\common\<Game>",
        expand=True,
    )
    process_name = ft.TextField(label="Process name (live scan, optional)", hint_text="e.g. MyGame", width=240)
    pid_field = ft.TextField(label="PID (optional)", hint_text="12345", width=130)
    launch_field = ft.TextField(label="Launch exe (optional, overrides game auto-launch)", hint_text=r"path\to\game.exe", expand=True)
    out_field = ft.TextField(label="Output dir (blank = output/<timestamp>)", hint_text=r"E:\...\output\run1", expand=True)
    module_field = ft.TextField(label="Module", value="GameAssembly.dll", width=200)
    wait_field = ft.TextField(label="Wait sec", value="120", width=110)
    poll_field = ft.TextField(label="Poll sec", value="5", width=110)
    bp_rva_field = ft.TextField(label="BP RVA(s) — blank = auto-discover", hint_text="0x78A70C", expand=True)
    steam_field = ft.TextField(label="Steam app id (blank = auto)", width=200)
    meta_addr_field = ft.TextField(label="Metadata address (blank = scan)", hint_text="0x...", width=220)
    probe_field = ft.TextField(label="Probe address (diagnose mode)", hint_text="0x...", width=220)
    probe_len_field = ft.TextField(label="Probe len", value="512", width=110)
    dumper_field = ft.TextField(label="Il2CppDumper.exe (blank = auto)", expand=True)

    no_dump = ft.Checkbox(label="--no-dump (extract only, skip Il2CppDumper)", value=False)
    module_mem = ft.Checkbox(label="--module-from-memory", value=False)
    diagnose_chk = ft.Checkbox(label="--diagnose", value=False)
    capture_chk = ft.Checkbox(label="--native-capture (scrambled/per-section metadata)", value=False)
    timeout_field = ft.TextField(label="Capture timeout sec", value="240", width=170)

    status = ft.Text(f"Extractor: {exe_path if exe_path else 'NOT FOUND — build it first (see footer)'}",
                      color=ft.Colors.GREEN_300 if exe_path else ft.Colors.RED_300, size=12)

    log = ft.TextField(
        multiline=True, min_lines=18, max_lines=18, read_only=True,
        text_size=11, label="Output (live)", expand=True,
        text_style=ft.TextStyle(font_family="Consolas, monospace"),
    )
    progress = ft.ProgressBar(visible=False, width=420)
    last_out = ft.Text("", size=12, color=ft.Colors.CYAN_300, selectable=True)

    def append_line(txt: str, _kind: str = "out"):
        stamp = time.strftime("%H:%M:%S")
        log_lines.append(f"[{stamp}] {txt}")
        if len(log_lines) > 4000:
            del log_lines[:1000]
        log.value = "\n".join(log_lines[-1200:])
        page.update()

    def open_outdir(_e=None):
        d = state.get("outdir")
        if d and Path(d).exists():
            try:
                os.startfile(str(d))  # noqa: S606 — Windows Explorer
            except Exception as ex:
                append_line(f"[gui] could not open output dir: {ex}", "err")

    def build_args() -> list[str] | None:
        """Return CLI args for current mode, or None (validation msg already logged)."""
        args: list[str] = []
        game = game_path.value.strip() if game_path.value else ""
        procn = process_name.value.strip() if process_name.value else ""
        pidv = pid_field.value.strip() if pid_field.value else ""
        launch = launch_field.value.strip() if launch_field.value else ""

        if diagnose_chk.value:
            if procn:
                args += ["--process", procn]
            elif pidv:
                args += ["--pid", pidv]
            elif game:
                args += ["--game", game]
            else:
                append_line("[gui] Diagnose needs a target: --game, process name, or PID.", "err")
                return None
            args.append("--diagnose")
            if probe_field.value and probe_field.value.strip():
                args += ["--probe", probe_field.value.strip(), str(num(probe_len_field.value, 512))]
            return args

        if capture_chk.value:
            if not game:
                append_line("[gui] Native capture needs --game (exe / folder / GameAssembly.dll / global-metadata.dat).", "err")
                return None
            args += ["--native-capture", "--game", game]
            if bp_rva_field.value and bp_rva_field.value.strip():
                args += ["--bp-rva", bp_rva_field.value.strip()]
            args += ["--capture-timeout", str(num(timeout_field.value, 240))]
        elif game:
            args += ["--game", game]
        elif launch:
            args += ["--launch", launch]
        elif procn:
            args += ["--process", procn]
        elif pidv:
            pass  # pid appended below
        else:
            append_line("[gui] Pick a target: --game path, process name, PID, or launch exe.", "err")
            return None

        if pidv:
            args += ["--pid", pidv]
        elif procn and not game and not launch and not capture_chk.value:
            args += ["--process", procn]
        if launch and not capture_chk.value and not game:
            args += ["--launch", launch]
        if steam_field.value and steam_field.value.strip():
            args += ["--steam-appid", steam_field.value.strip()]
        if meta_addr_field.value and meta_addr_field.value.strip():
            args += ["--metadata-address", meta_addr_field.value.strip()]
        if module_field.value and module_field.value.strip() and module_field.value.strip() != "GameAssembly.dll":
            args += ["--module", module_field.value.strip()]
        if out_field.value and out_field.value.strip():
            args += ["--out", out_field.value.strip()]
        if dumper_field.value and dumper_field.value.strip():
            args += ["--dumper", dumper_field.value.strip()]
        args += ["--wait", str(num(wait_field.value, 120)), "--poll", str(num(poll_field.value, 5))]
        if no_dump.value:
            args.append("--no-dump")
        if module_mem.value:
            args.append("--module-from-memory")
        return args

    def set_busy(b: bool):
        state["busy"] = b
        progress.visible = b
        run_btn.disabled = b
        stop_btn.disabled = not b
        analyze_btn.disabled = b
        selftest_btn.disabled = b
        page.update()

    def on_done(rc: int):
        ok = rc == 0
        append_line(f"[gui] finished — exit {rc}{'' if ok else ' (see output above)'}", "out" if ok else "err")
        if state.get("outdir"):
            last_out.value = f"Output: {state['outdir']}"
        set_busy(False)
        page.update()

    runner = Runner(append_line, on_done)

    def tracked_line(txt: str, kind: str):
        m = OUTDIR_RE.search(txt)
        if m:
            state["outdir"] = m.group(1).strip()
            last_out.value = f"Output: {state['outdir']}"
        append_line(txt, kind)

    runner.on_line = tracked_line

    def run_clicked(_e=None):
        exe = find_exe()
        if exe is None:
            append_line("[gui] LiveIl2CppExtractor.exe not found. Build: dotnet build LiveIl2CppExtractor -c Release -f net8.0 -p:Platform=x64", "err")
            return
        args = build_args()
        if args is None:
            return
        state["outdir"] = out_field.value.strip() if out_field and out_field.value and out_field.value.strip() else None
        if runner.start(exe, args):
            set_busy(True)

    def analyze_clicked(_e=None):
        exe = find_exe()
        game = game_path.value.strip() if game_path.value else ""
        if exe is None:
            append_line("[gui] extractor not found.", "err")
            return
        if not game:
            append_line("[gui] Analyze needs --game path.", "err")
            return
        if runner.start(exe, ["--analyze-game", "--game", game]):
            set_busy(True)

    def selftest_clicked(_e=None):
        exe = find_exe()
        if exe is None:
            append_line("[gui] extractor not found.", "err")
            return
        if runner.start(exe, ["--selftest"]):
            set_busy(True)

    # One shared picker for the whole page, registered as a *service*:
    # FilePicker subclasses ft.Service (not a visual control), so it belongs
    # in page.services — appending it to page.overlay ships it to the client
    # as a control and the renderer rejects it ("Unknown control: FilePicker").
    # Older flet (<0.80) had no page.services; fall back to overlay there.
    _picker = {"instance": None}

    def _get_picker() -> ft.FilePicker:
        if _picker["instance"] is None:
            picker = ft.FilePicker()
            services = getattr(page, "services", None)
            if services is not None:
                services.append(picker)
            else:
                page.overlay.append(picker)
            _picker["instance"] = picker
            page.update()
        return _picker["instance"]

    def _initial_dir(field) -> str | None:
        """Best-guess starting folder for a picker, from the field's current text."""
        txt = (field.value or "").strip()
        if not txt:
            return None
        p = Path(txt)
        try:
            if p.is_dir():
                return str(p)
            if p.parent and str(p.parent) != ".":
                return str(p.parent)
        except Exception:
            pass
        return None

    # NOTE: get_directory_path()/pick_files() are async in flet >= 0.80
    # (coroutines). Handlers must `await` them — calling them bare returns a
    # coroutine object, which Flet then fails to serialize
    # ("can not serialize 'coroutine' object"). Flet runs async on_click
    # handlers on its event loop, so `async def` here is the whole fix.
    async def browse_game(_e=None):
        """Folder icon: pick a whole game folder (--game accepts folders)."""
        try:
            picked = await _get_picker().get_directory_path(
                dialog_title="Select game folder",
                initial_directory=_initial_dir(game_path),
            )
        except Exception as ex:
            append_line(f"[gui] folder picker unavailable here: {ex} — type/paste the path instead.", "err")
            return
        if picked:
            game_path.value = picked
            page.update()

    async def browse_game_file(_e=None):
        """Pick a single game file instead: exe / GameAssembly.dll / global-metadata.dat."""
        try:
            files = await _get_picker().pick_files(
                allow_multiple=False,
                initial_directory=_initial_dir(game_path),
                dialog_title="Pick game exe / GameAssembly.dll / global-metadata.dat",
            )
        except Exception as ex:
            append_line(f"[gui] file picker unavailable here: {ex} — type/paste the path instead.", "err")
            return
        if files:
            game_path.value = files[0].path
            page.update()

    async def browse_outdir(_e=None):
        """Folder icon for output dir: pick (or create) a folder."""
        field = out_field
        start = _initial_dir(field) or str(ROOT / "output")
        try:
            picked = await _get_picker().get_directory_path(
                dialog_title="Select output folder",
                initial_directory=start,
            )
        except Exception as ex:
            append_line(f"[gui] folder picker unavailable here: {ex} — type/paste the path instead.", "err")
            return
        if picked:
            field.value = picked
            page.update()

    def clear_log(_e=None):
        log_lines.clear()
        log.value = ""
        page.update()

    _Btn = getattr(ft, "Button", None) or ft.ElevatedButton  # flet>=0.80: Button; older: ElevatedButton
    run_btn = _Btn("Run extraction", icon=ft.Icons.PLAY_ARROW, on_click=run_clicked)
    stop_btn = _Btn("Stop", icon=ft.Icons.STOP, on_click=lambda _e: runner.stop(), disabled=True)
    analyze_btn = _Btn("Analyze game (no launch)", icon=ft.Icons.SEARCH, on_click=analyze_clicked)
    selftest_btn = _Btn("Self-test", icon=ft.Icons.SCIENCE, on_click=selftest_clicked)
    open_btn = _Btn("Open output folder", icon=ft.Icons.FOLDER_OPEN, on_click=open_outdir)
    browse_btn = ft.IconButton(ft.Icons.FOLDER_OPEN, tooltip="Select game folder", on_click=browse_game)
    browse_file_btn = ft.IconButton(ft.Icons.INSERT_DRIVE_FILE, tooltip="Pick game file (exe / GameAssembly.dll / global-metadata.dat)", on_click=browse_game_file)
    browse_out_btn = ft.IconButton(ft.Icons.FOLDER_OPEN, tooltip="Select output folder", on_click=browse_outdir)
    clear_btn = ft.TextButton("Clear log", on_click=clear_log)

    def on_mode_change(_e=None):
        page.update()

    capture_chk.on_change = on_mode_change
    diagnose_chk.on_change = on_mode_change

    page.add(
        ft.Text("LYNX — live IL2CPP metadata dumping", size=22, weight=ft.FontWeight.BOLD),
        ft.Text(
            "Point it at a game (exe, folder, GameAssembly.dll, or global-metadata.dat). "
            "Live scan = contiguous plaintext in memory. Native capture = scrambled/per-section (CPM2-class): "
            "relaunch + HWBP capture, kills any running instance first.",
            size=12, color=ft.Colors.GREY_400,
        ),
        status,
        ft.Divider(),
        ft.Row([game_path, browse_btn, browse_file_btn], spacing=6),
        ft.Row([process_name, pid_field, wait_field, poll_field], spacing=8, wrap=True),
        ft.Row([launch_field], spacing=6),
        ft.Row([capture_chk, diagnose_chk, no_dump, module_mem], spacing=12, wrap=True),
        ft.Row([bp_rva_field, timeout_field, steam_field], spacing=8, wrap=True),
        ft.Row([out_field, browse_out_btn, module_field, meta_addr_field], spacing=8, wrap=True),
        ft.Row([probe_field, probe_len_field, dumper_field], spacing=8, wrap=True),
        ft.Row([run_btn, stop_btn, analyze_btn, selftest_btn, open_btn, clear_btn, progress], spacing=8, wrap=True),
        last_out,
        log,
        ft.Divider(),
        ft.Text(
            f"Extractor: {exe_path or '(missing)'}  •  Working dir: {ROOT}\n"
            "Build CLI:  dotnet build LiveIl2CppExtractor\\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64\n"
            "Or point LYNX_EXE env var at LiveIl2CppExtractor.exe. Run GUI elevated if OpenProcess fails (Access Denied).",
            size=11, color=ft.Colors.GREY_500,
        ),
        ft.Text("Built by Laced — https://discord.teamlaced.org/", size=11, color=ft.Colors.GREY_600),
    )
    append_line("[gui] ready. Fill --game (or process/PID), pick mode, hit Run extraction.", "out")
    if exe_path is None:
        append_line("[gui] WARNING: CLI exe not found — GUI loads, runs will fail until built. See footer.", "err")


if __name__ == "__main__":
    # flet >= 0.80 renamed app() -> run(); older releases only have app().
    _run = getattr(ft, "run", None) or getattr(ft, "app")
    _run(main)
