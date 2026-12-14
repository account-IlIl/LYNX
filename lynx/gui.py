"""LYNX — Flet GUI for LiveIl2CppExtractor.

Thin shell over the existing CLI (LiveIl2CppExtractor.exe). No extraction
logic lives here — every control builds the equivalent CLI args, streams
stdout/stderr live, and surfaces exit code + output dir.

Modes (radio, mutually exclusive) mirror Program.cs exactly:
  - Live scan        --game/--process/--pid/--launch  (+ --wait/--poll)
  - Native capture   --native-capture --game ...     (+ --bp-rva/--capture-timeout)
  - Diagnose         --diagnose / --probe
  - Analyze / self-test are one-click utilities, not modes.

Target selection:
  - Game folder/exe/file picker sets --game; GameAssembly.dll and
    global-metadata.dat are then auto-filled from that location
    (derive_files) and can be overridden with their own pickers:
    GameAssembly -> --game <dll path> + --module <name>,
    metadata     -> --metadata-hint <dat path> (size hint / resolution).

Run (from lynx/):  python gui.py        (desktop window)
                   flet run gui.py      (same, via flet CLI)
Requires: pip install -r requirements-gui.txt
ROOT below is this file's folder (lynx/), so sibling paths resolve from
anywhere — the repo root only holds README.md + LICENSE.
"""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from pathlib import Path

import flet as ft

ROOT = Path(__file__).resolve().parent
ASSETS = ROOT / "assets"
LOGO = ASSETS / "logo.png"
LOGO_MARK = ASSETS / "logo-mark.png"  # tight-cropped mark for the header
EXE_GUESSES = [
    ROOT / "LiveIl2CppExtractor" / "bin" / "x64" / "Release" / "net8.0" / "LiveIl2CppExtractor.exe",
    ROOT / "LiveIl2CppExtractor" / "bin" / "Release" / "net8.0" / "LiveIl2CppExtractor.exe",
    ROOT / "LiveIl2CppExtractor.exe",
    ROOT / "LiveIl2CppExtractor" / "LiveIl2CppExtractor.exe",
]
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
OUTDIR_RE = re.compile(r"output dir:\s*(.+)")

ACCENT = "#3B82F6"       # logo blue
SURFACE = "#121826"      # section card
FIELD_BG = "#0E1626"     # text field fill
MUTED = ft.Colors.GREY_400
DISCORD_URL = "https://ox0n.cloud/"  # clickable footer watermark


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


def derive_files(game_text: str) -> tuple[str | None, str | None]:
    """Auto-fill (GameAssembly.dll, global-metadata.dat) from a --game value.

    Mirrors the CLI's ResolveGameInfo heuristics so the GUI can show exactly
    what will be used: a GameAssembly.dll / metadata file picks itself, an
    exe resolves against its folder, a folder (or *_Data folder) resolves
    GameAssembly.dll next to the exe and the metadata hint under
    <Game>_Data/il2cpp_data/Metadata/. Returns Nones for anything not found
    on disk (typed-but-not-yet-existing paths still work via the CLI).
    """
    txt = (game_text or "").strip()
    if not txt:
        return None, None
    p = Path(txt)
    name = p.name.lower()
    ga: str | None = None
    meta: str | None = None
    game_dir: Path | None = None

    if p.is_file():
        if name == "gameassembly.dll":
            ga = str(p)
            game_dir = p.parent
        elif name == "global-metadata.dat":
            meta = str(p)
        elif name.endswith(".exe"):
            game_dir = p.parent
        else:
            return None, None
    elif p.is_dir():
        game_dir = p.parent if name.endswith("_data") else p
        if name.endswith("_data"):
            cand = p / "il2cpp_data" / "Metadata" / "global-metadata.dat"
            if cand.exists():
                meta = str(cand)
    else:
        # Typed path that doesn't exist (yet) — only direct file picks count.
        if name == "gameassembly.dll":
            return str(p), None
        if name == "global-metadata.dat":
            return None, str(p)
        return None, None

    if game_dir is not None:
        if ga is None:
            cand = game_dir / "GameAssembly.dll"
            if cand.exists():
                ga = str(cand)
        if meta is None:
            for data_dir in sorted(game_dir.glob("*_Data")):
                cand = data_dir / "il2cpp_data" / "Metadata" / "global-metadata.dat"
                if cand.exists():
                    meta = str(cand)
                    break
    return ga, meta


class Runner:
    """One subprocess at a time; stdout+stderr drained on a thread."""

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
            threading.Thread(target=self._pump, daemon=True).start()
            return True

    def _pump(self):
        assert self.proc and self.proc.stdout
        try:
            for line in self.proc.stdout:
                line = ANSI_RE.sub("", line.rstrip("\n"))
                if line:
                    kind = "err" if line.startswith("ERROR:") else "out"
                    self.on_line(line, kind)
        except Exception:
            pass
        finally:
            self.on_done(self.proc.wait())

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
    page.title = "LYNX — Live IL2CPP Extractor"
    page.theme_mode = ft.ThemeMode.DARK
    page.padding = 20
    page.window_width = 1080
    page.window_height = 860
    page.window_min_width = 760
    page.window_min_height = 600
    page.scroll = ft.ScrollMode.AUTO
    try:
        page.bgcolor = "#0B0F17"
        page.theme = ft.Theme(color_scheme_seed=ACCENT)
        page.window_maximized = True
    except Exception:
        pass

    exe_path = find_exe()
    state = {"outdir": None, "busy": False}
    log_lines: list[str] = []

    # --- shared picker (service, not overlay control — see _get_picker) ----
    _picker: dict = {"instance": None}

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

    # --- fields -------------------------------------------------------------
    def field(label, hint="", width=None, expand=True, value=None):
        kw = dict(label=label, hint_text=hint or None, expand=expand)
        if width:
            kw["width"] = width
        if value is not None:
            kw["value"] = value
        return ft.TextField(**kw)

    game_path = field("Game — exe, folder, GameAssembly.dll or global-metadata.dat",
                      r"E:\SteamLibrary\steamapps\common\<Game>")
    ga_field = field("GameAssembly.dll — picked file, or auto-filled from Game (--game)",
                     r"auto-detected next to the game exe")
    meta_field = field("global-metadata.dat — size hint (--metadata-hint)",
                       r"auto-detected: <Game>_Data\il2cpp_data\Metadata\global-metadata.dat")
    process_name = field("Process name", "e.g. MyGame", width=220, expand=False)
    pid_field = field("PID", "12345", width=120, expand=False)
    launch_field = field("Launch exe — overrides auto-launch, optional", r"path\to\game.exe")

    mode_group = ft.RadioGroup(
        value="live",
        # Column, not Row(wrap=True): wrapping rows expand to fill their
        # parent column in flet 0.86 (the giant grey box). Stacked radios
        # also read cleaner at narrow widths.
        content=ft.Column([
            ft.Radio(value="live", label="Live scan — plaintext buffer in memory (default)"),
            ft.Radio(value="capture", label="Native capture — scrambled / per-section (CPM2-class)"),
            ft.Radio(value="diagnose", label="Diagnose — report hits, no dump"),
        ], spacing=6),
    )
    bp_rva_field = field("Breakpoint RVA(s) — blank = auto-discover", "0x78A70C")
    timeout_field = field("Capture timeout (sec)", "240", width=170, expand=False, value="240")
    steam_field = field("Steam app id (blank = auto)", "", width=240, expand=False)
    probe_field = field("Probe address (diagnose)", "0x...", width=220, expand=False)
    probe_len_field = field("Probe length", "512", width=120, expand=False, value="512")

    wait_field = field("Wait (sec)", "120", width=120, expand=False, value="120")
    poll_field = field("Poll (sec)", "5", width=120, expand=False, value="5")
    module_field = field("Module", "GameAssembly.dll", width=210, expand=False, value="GameAssembly.dll")
    meta_addr_field = field("Metadata address (blank = scan)", "0x...", width=285, expand=False)
    out_field = field("Output dir — blank = output/<timestamp>", r"E:\...\output\run1")
    dumper_field = field("Il2CppDumper.exe — blank = auto-detect / build", r"path\to\Il2CppDumper.exe")

    no_dump = ft.Checkbox(label="Extract only — skip Il2CppDumper (--no-dump)", value=False)
    module_mem = ft.Checkbox(label="Reconstruct GameAssembly from memory (--module-from-memory)", value=False)

    # NOTE (flet 0.86 layout): ft.Row(wrap=True) inside a Column expands to
    # fill the remaining column height — the giant grey box bug, reproduced
    # in isolation. Never use wrap=True here; split wide rows into two Rows
    # or stack them in a Column instead. Expanded fields also get their own
    # Row — mixed expand/fixed rows mis-size.
    capture_opts = ft.Column([
        ft.Row([bp_rva_field], spacing=6),
        ft.Row([timeout_field, steam_field], spacing=10),
    ], spacing=8, visible=False)
    diagnose_opts = ft.Row([probe_field, probe_len_field], spacing=10, visible=False)

    log = ft.TextField(
        multiline=True, min_lines=15, max_lines=15, read_only=True,
        text_size=11, label="Output (live)", expand=False,
        text_style=ft.TextStyle(font_family="Consolas, monospace"),
    )
    progress = ft.ProgressBar(visible=False, width=360)
    last_out = ft.Text("", size=12, color=ft.Colors.CYAN_300, selectable=True)
    status_chip = ft.Container(
        bgcolor="#14532D" if exe_path else "#7F1D1D",
        border_radius=16,
        padding=10,
        content=ft.Row([
            ft.Icon(ft.Icons.CHECK_CIRCLE if exe_path else ft.Icons.ERROR,
                    size=15, color=ft.Colors.GREEN_300 if exe_path else ft.Colors.RED_300),
            ft.Text("Extractor ready" if exe_path else "Extractor NOT FOUND — see footer",
                    size=11, color=ft.Colors.WHITE),
        ], spacing=6, tight=True),
    )

    # --- log / output wiring -------------------------------------------------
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
        else:
            append_line("[gui] No output folder yet — run an extraction first.", "err")

    def on_done(rc: int):
        ok = rc == 0
        append_line(f"[gui] finished — exit {rc}{'' if ok else ' (see output above)'}",
                    "out" if ok else "err")
        if state.get("outdir"):
            last_out.value = f"Output: {state['outdir']}"
        set_busy(False)

    runner = Runner(append_line, on_done)

    def tracked_line(txt: str, kind: str):
        m = OUTDIR_RE.search(txt)
        if m:
            state["outdir"] = m.group(1).strip()
            last_out.value = f"Output: {state['outdir']}"
        append_line(txt, kind)

    runner.on_line = tracked_line

    # --- derived-file sync ---------------------------------------------------
    def sync_derived(from_picker=False):
        ga, meta = derive_files(game_path.value or "")
        if ga:
            ga_field.value = ga
            mod = Path(ga).name
            if mod:
                module_field.value = mod
        if meta:
            meta_field.value = meta
        page.update()

    def on_game_change(_e=None):
        sync_derived()

    game_path.on_change = on_game_change

    # --- mode visibility -------------------------------------------------------
    def on_mode_change(_e=None):
        capture_opts.visible = mode_group.value == "capture"
        diagnose_opts.visible = mode_group.value == "diagnose"
        page.update()

    mode_group.on_change = on_mode_change

    # --- args ------------------------------------------------------------------
    def build_args() -> list[str] | None:
        """CLI args for current mode, or None (validation msg already logged)."""
        args: list[str] = []
        game = (game_path.value or "").strip()
        ga = (ga_field.value or "").strip()
        meta_hint = (meta_field.value or "").strip()
        procn = (process_name.value or "").strip()
        pidv = (pid_field.value or "").strip()
        launch = (launch_field.value or "").strip()
        mode = mode_group.value

        if mode == "diagnose":
            if procn:
                args += ["--process", procn]
            elif pidv:
                args += ["--pid", pidv]
            elif game or ga:
                args += ["--game", game or ga]
            else:
                append_line("[gui] Diagnose needs a target: game path, process name, or PID.", "err")
                return None
            args.append("--diagnose")
            if (probe_field.value or "").strip():
                args += ["--probe", probe_field.value.strip(), str(num(probe_len_field.value, 512))]
            if meta_hint:
                args += ["--metadata-hint", meta_hint]
            return args

        if mode == "capture":
            target = game or ga
            if not target:
                append_line("[gui] Native capture needs a game: folder, exe, GameAssembly.dll, "
                            "or global-metadata.dat (pick metadata below works too).", "err")
                return None
            args += ["--native-capture", "--game", target]
            if (bp_rva_field.value or "").strip():
                args += ["--bp-rva", bp_rva_field.value.strip()]
            args += ["--capture-timeout", str(num(timeout_field.value, 240))]
        elif game or ga:
            args += ["--game", game or ga]
        elif launch:
            args += ["--launch", launch]
        elif procn:
            args += ["--process", procn]
        elif pidv:
            pass  # appended below
        else:
            append_line("[gui] Pick a target: game folder/file, process name, PID, or launch exe.", "err")
            return None

        if pidv:
            args += ["--pid", pidv]
        elif procn and not game and not ga and not launch and mode != "capture":
            args += ["--process", procn]
        if launch and mode != "capture" and not game and not ga:
            args += ["--launch", launch]
        if meta_hint:
            args += ["--metadata-hint", meta_hint]
        if (steam_field.value or "").strip() and mode == "capture":
            args += ["--steam-appid", steam_field.value.strip()]
        elif (steam_field.value or "").strip():
            args += ["--steam-appid", steam_field.value.strip()]
        if (meta_addr_field.value or "").strip():
            args += ["--metadata-address", meta_addr_field.value.strip()]
        mod = (module_field.value or "").strip()
        if mod and mod != "GameAssembly.dll":
            args += ["--module", mod]
        if (out_field.value or "").strip():
            args += ["--out", out_field.value.strip()]
        if (dumper_field.value or "").strip():
            args += ["--dumper", dumper_field.value.strip()]
        args += ["--wait", str(num(wait_field.value, 120)), "--poll", str(num(poll_field.value, 5))]
        if mode == "diagnose":
            pass  # handled above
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

    def require_exe() -> Path | None:
        exe = find_exe()
        if exe is None:
            append_line("[gui] LiveIl2CppExtractor.exe not found. Build: "
                        "dotnet build LiveIl2CppExtractor\\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64", "err")
        return exe

    def run_clicked(_e=None):
        exe = require_exe()
        if exe is None:
            return
        args = build_args()
        if args is None:
            return
        state["outdir"] = (out_field.value or "").strip() or None
        if runner.start(exe, args):
            set_busy(True)

    def analyze_clicked(_e=None):
        exe = require_exe()
        if exe is None:
            return
        target = (game_path.value or "").strip() or (ga_field.value or "").strip() \
            or (meta_field.value or "").strip()
        if not target:
            append_line("[gui] Analyze needs a game: folder, exe, GameAssembly.dll, or metadata file.", "err")
            return
        args = ["--analyze-game", "--game", target]
        meta_hint = (meta_field.value or "").strip()
        if meta_hint and meta_hint != target:
            args += ["--metadata-hint", meta_hint]
        if runner.start(exe, args):
            set_busy(True)

    def selftest_clicked(_e=None):
        exe = require_exe()
        if exe is None:
            return
        if runner.start(exe, ["--selftest"]):
            set_busy(True)

    def clear_log(_e=None):
        log_lines.clear()
        log.value = ""
        page.update()

    # --- pickers (async in flet >= 0.80 — MUST await, handlers async def) -----
    def _initial_dir(f) -> str | None:
        txt = (f.value or "").strip()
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

    async def _pick_file(title: str, initial_field, extensions: list[str] | None = None) -> str | None:
        try:
            files = await _get_picker().pick_files(
                allow_multiple=False,
                initial_directory=_initial_dir(initial_field) if initial_field else None,
                dialog_title=title,
                file_type=ft.FilePickerFileType.CUSTOM if extensions else ft.FilePickerFileType.ANY,
                allowed_extensions=extensions,
            )
        except Exception as ex:
            append_line(f"[gui] file picker unavailable here: {ex} — type/paste the path instead.", "err")
            return None
        return files[0].path if files else None

    async def _pick_dir(title: str, initial_field, fallback: str | None = None) -> str | None:
        try:
            return await _get_picker().get_directory_path(
                dialog_title=title,
                initial_directory=(_initial_dir(initial_field) if initial_field else None) or fallback,
            )
        except Exception as ex:
            append_line(f"[gui] folder picker unavailable here: {ex} — type/paste the path instead.", "err")
            return None

    async def browse_game(_e=None):
        picked = await _pick_dir("Select game folder", game_path)
        if picked:
            game_path.value = picked
            sync_derived(from_picker=True)

    async def browse_game_file(_e=None):
        picked = await _pick_file("Pick game exe / GameAssembly.dll / global-metadata.dat", game_path)
        if picked:
            game_path.value = picked
            sync_derived(from_picker=True)

    async def browse_ga(_e=None):
        picked = await _pick_file("Pick GameAssembly.dll", ga_field or game_path, ["dll"])
        if picked:
            ga_field.value = picked
            module_field.value = Path(picked).name
            game_path.value = picked  # --game <dll> resolves exe/module/metadata in the CLI
            _ga, meta = derive_files(str(Path(picked).parent))
            if meta:
                meta_field.value = meta
            page.update()

    async def browse_meta(_e=None):
        picked = await _pick_file("Pick global-metadata.dat (on-disk, encrypted)", meta_field or game_path, ["dat"])
        if picked:
            meta_field.value = picked
            if not (game_path.value or "").strip() and not (ga_field.value or "").strip():
                game_path.value = picked
                sync_derived(from_picker=True)
            page.update()

    async def browse_launch(_e=None):
        picked = await _pick_file("Pick game exe to launch", launch_field, ["exe"])
        if picked:
            launch_field.value = picked
            page.update()

    async def browse_outdir(_e=None):
        picked = await _pick_dir("Select output folder", out_field, fallback=str(ROOT / "output"))
        if picked:
            out_field.value = picked
            page.update()

    async def browse_dumper(_e=None):
        picked = await _pick_file("Pick Il2CppDumper.exe", dumper_field, ["exe"])
        if picked:
            dumper_field.value = picked
            page.update()

    # --- buttons ----------------------------------------------------------------
    _Btn = getattr(ft, "Button", None) or ft.ElevatedButton
    _Filled = getattr(ft, "FilledButton", None) or _Btn
    run_btn = _Filled("Run extraction", icon=ft.Icons.PLAY_ARROW, on_click=run_clicked)
    stop_btn = _Btn("Stop", icon=ft.Icons.STOP, on_click=lambda _e: runner.stop(), disabled=True)
    analyze_btn = _Btn("Analyze game", icon=ft.Icons.SEARCH, on_click=analyze_clicked)
    selftest_btn = _Btn("Self-test", icon=ft.Icons.SCIENCE, on_click=selftest_clicked)
    open_btn = _Btn("Open output", icon=ft.Icons.FOLDER_OPEN, on_click=open_outdir)
    clear_btn = ft.TextButton("Clear log", on_click=clear_log)

    def icon_btn(icon, tip, handler):
        return ft.IconButton(icon, tooltip=tip, on_click=handler)

    # --- layout -------------------------------------------------------------------
    def section(title: str, subtitle: str, controls: list) -> ft.Container:
        return ft.Container(
            bgcolor=SURFACE,
            border_radius=12,
            padding=16,
            content=ft.Column([
                ft.Text(title, size=14, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
                ft.Text(subtitle, size=11, color=MUTED),
                ft.Divider(height=8, color="transparent"),
                *controls,
            ], spacing=8),
        )

    _fit_enum = getattr(ft, "BoxFit", None) or getattr(ft, "ImageFit", None)  # renamed in flet 0.86
    _logo_src = "logo-mark.png" if LOGO_MARK.exists() else "logo.png"
    _logo_kw = {"src": _logo_src, "width": 92, "height": 76}
    if _fit_enum is not None:
        _logo_kw["fit"] = _fit_enum.CONTAIN
    logo_ctrl = ft.Image(**_logo_kw) \
        if (LOGO_MARK.exists() or LOGO.exists()) else ft.Text("LYNX", size=26, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE)

    header = ft.Row([
        logo_ctrl,
        ft.Column([
            ft.Text("LYNX", size=26, weight=ft.FontWeight.BOLD, color=ft.Colors.WHITE),
            ft.Text("Live IL2CPP metadata extraction for encrypted games",
                    size=12, color=MUTED),
        ], spacing=2, expand=True),
        status_chip,
    ], spacing=14, vertical_alignment=ft.CrossAxisAlignment.CENTER)

    target_section = section(
        "Target game",
        "Folder, exe, GameAssembly.dll or metadata file — everything else auto-resolves. "
        "GameAssembly and metadata auto-fill below and can be overridden.",
        [
            ft.Row([game_path,
                    icon_btn(ft.Icons.FOLDER_OPEN, "Select game folder", browse_game),
                    icon_btn(ft.Icons.INSERT_DRIVE_FILE, "Pick game file (exe / dll / dat)", browse_game_file)],
                   spacing=6),
            ft.Row([ga_field,
                    icon_btn(ft.Icons.INSERT_DRIVE_FILE, "Pick GameAssembly.dll", browse_ga)], spacing=6),
            ft.Row([meta_field,
                    icon_btn(ft.Icons.INSERT_DRIVE_FILE, "Pick global-metadata.dat", browse_meta)], spacing=6),
            ft.Row([process_name, pid_field], spacing=10),
            ft.Row([launch_field,
                    icon_btn(ft.Icons.INSERT_DRIVE_FILE, "Pick exe to launch", browse_launch)],
                   spacing=6),
        ],
    )

    mode_section = section(
        "Mode",
        "Live scan reads decrypted metadata from a running game. Native capture relaunches with a "
        "HWBP hook for scrambled/per-section protection (kills any running instance first).",
        [
            mode_group,
            capture_opts,
            diagnose_opts,
        ],
    )

    options_section = section(
        "Options & output",
        "Blank fields auto-detect. Output defaults to output/<timestamp> next to the GUI.",
        [
            ft.Row([wait_field, poll_field, module_field], spacing=10),
            ft.Row([meta_addr_field, steam_field], spacing=10),
            ft.Row([out_field,
                    icon_btn(ft.Icons.FOLDER_OPEN, "Select output folder", browse_outdir)], spacing=6),
            ft.Row([dumper_field,
                    icon_btn(ft.Icons.INSERT_DRIVE_FILE, "Pick Il2CppDumper.exe", browse_dumper)], spacing=6),
            ft.Column([no_dump, module_mem], spacing=2),
        ],
    )

    actions = ft.Column([
        ft.Row([run_btn, stop_btn, analyze_btn, selftest_btn],
               spacing=10, vertical_alignment=ft.CrossAxisAlignment.CENTER),
        ft.Row([open_btn, clear_btn, progress],
               spacing=10, vertical_alignment=ft.CrossAxisAlignment.CENTER),
    ], spacing=8)

    log_section = ft.Container(
        bgcolor=SURFACE, border_radius=12, padding=16,
        content=ft.Column([actions, last_out, log], spacing=8),
    )

    footer = ft.Column([
        ft.Text(
            f"Extractor: {exe_path or '(missing — build it, see below)'}   •   Working dir: {ROOT}\n"
            "Build CLI:  dotnet build lynx\\LiveIl2CppExtractor\\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64\n"
            "Or point LYNX_EXE at LiveIl2CppExtractor.exe. Run the GUI elevated if OpenProcess fails (Access Denied).",
            size=11, color=ft.Colors.GREY_500,
        ),
        ft.Text("Built by Laced — https://discord.teamlaced.org/", size=11, color=ft.Colors.GREY_600),
        # Watermark: centered clickable pill at the very bottom of the tool.
        # TextButton(url=...) lets flet open the link natively (desktop+web).
        ft.Row([
            ft.Container(
                bgcolor=SURFACE,
                border_radius=16,
                padding=10,
                content=ft.TextButton(
                    content=ft.Row([
                        ft.Icon(ft.Icons.CHAT_BUBBLE, size=14, color=ACCENT),
                        ft.Text("ox0n.cloud", size=12, color=ft.Colors.GREY_400),
                    ], spacing=6, tight=True),
                    url=DISCORD_URL,
                    tooltip="Join the Discord — ox0n.cloud",
                ),
            ),
        ], alignment=ft.MainAxisAlignment.CENTER),
    ], spacing=4)

    page.add(header, target_section, mode_section, options_section, log_section, footer)
    append_line("[gui] ready. Pick a game folder/file (GameAssembly + metadata auto-fill), choose a mode, hit Run extraction.", "out")
    if exe_path is None:
        append_line("[gui] WARNING: CLI exe not found — GUI loads, runs will fail until built. See footer.", "err")


if __name__ == "__main__":
    # flet >= 0.80 renamed app() -> run(); pass assets_dir explicitly so
    # logo.png resolves regardless of the launch cwd.
    _run = getattr(ft, "run", None) or getattr(ft, "app")
    try:
        _run(main, assets_dir=str(ASSETS))
    except TypeError:
        _run(main)
