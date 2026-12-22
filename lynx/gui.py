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
import sys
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
APP_VERSION = "1.0.0"
FLET_MIN = (0, 80)   # picker await API (get_directory_path/pick_files are coroutines)
FLET_MAX = (1, 0)    # pinned/tested: 0.86.5 (see requirements-gui.txt)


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


def flet_compat() -> tuple[bool, str]:
    """True if this interpreter + Flet can run the async picker API we call."""
    if sys.version_info < (3, 10):
        return False, (f"Python 3.10+ is required (found {sys.version.split()[0]}). "
                       "Install Python 3.10+ and re-run lynx\\run-gui.bat.")
    v = getattr(ft, "__version__", "?")
    if not (FLET_MIN <= _ver_tuple(v) < FLET_MAX):
        return False, (f"Flet {v} is incompatible with this GUI (needs >=0.80,<1.0; "
                       "pinned 0.86.5 — the file-picker API changed). Fix: re-run "
                       "lynx\\run-gui.bat (rebuilds the project .venv) or run "
                       "pip install -r requirements-gui.txt in your environment.")
    return True, f"Python {sys.version.split()[0]} / Flet {v}"


def parse_int_value(text, default: int, lo: int, hi: int) -> tuple[int | None, str | None]:
    """Blank = default (no error); malformed/out-of-range = (None, message).

    Replaces the old silent-fallback num(): a mistyped value must never
    quietly become a different setting than the one on screen.
    """
    t = (text or "").strip()
    if t == "":
        return default, None
    try:
        v = int(t)
    except ValueError:
        return None, f"Enter a whole number between {lo} and {hi} (or blank for {default})."
    if not lo <= v <= hi:
        return None, f"Must be between {lo} and {hi} (or blank for {default})."
    return v, None


_WIN_USER_RE = re.compile(r"(?i)\b([a-z]:\\users\\)[^\\/\s]+")
_UNIX_HOME_RE = re.compile(r"(?<![\w.])(/(?:home|Users)/)[^/\s]+")
_ABS_PATH_RE = re.compile(r"(?<![\w.:/-])(?:[a-zA-Z]:)?(?:[\\/][^\\/\s\"']+)+[\\/]?")


def redact_line(line: str) -> str:
    """Hide usernames and absolute paths, keeping file names visible."""
    line = _WIN_USER_RE.sub(r"\1<user>", line)
    line = _UNIX_HOME_RE.sub(r"\1<user>", line)

    def _base(m: re.Match) -> str:
        parts = [p for p in re.split(r"[\\/]+", m.group(0)) if p]
        return "<path>\\" + parts[-1] if parts else m.group(0)

    return _ABS_PATH_RE.sub(_base, line)


def redact_log(text: str, max_lines: int = 200) -> str:
    """Redacted tail of a log, for the copy-preview dialog."""
    lines = text.splitlines()[-max_lines:]
    return "\n".join(redact_line(l) for l in lines)


class JobTracker:
    """UI-owned job lifecycle: idle -> running -> (cancelling) -> idle.

    Exactly one terminal result per job; callbacks carrying a stale job id
    (or a duplicate finish for the current job) are ignored, so late worker
    messages can never overwrite a newer job's status. The output folder
    belongs to the job that produced it: a completed job sets current_out,
    a failed/cancelled one never does, and begin() clears it.
    """

    def __init__(self, history_max: int = 5):
        self.state = "idle"  # idle | running | cancelling
        self.job_id = 0
        self.last_result: tuple[str, int, int] | None = None  # (status, job_id, rc)
        self.current_out: str | None = None
        self.history: list[str] = []
        self._history_max = history_max
        self._terminal_for = 0
        self._cancel_requested = False

    @property
    def busy(self) -> bool:
        return self.state in ("running", "cancelling")

    def begin(self) -> int | None:
        if self.busy:
            return None
        self.job_id += 1
        self.state = "running"
        self._cancel_requested = False
        self.current_out = None
        return self.job_id

    def request_cancel(self, job_id: int) -> bool:
        if self.busy and job_id == self.job_id and self.state == "running":
            self.state = "cancelling"
            self._cancel_requested = True
            return True
        return False

    def finish(self, job_id: int, rc: int, outdir: str | None = None) -> str | None:
        """Return terminal status ('completed'|'cancelled'|'failed') once."""
        if job_id != self.job_id or self._terminal_for == job_id:
            return None
        self._terminal_for = job_id
        if self._cancel_requested:
            status = "cancelled"
        elif rc == 0:
            status = "completed"
            if outdir:
                self.current_out = outdir
                if outdir in self.history:
                    self.history.remove(outdir)
                self.history.insert(0, outdir)
                del self.history[self._history_max:]
        else:
            status = "failed"
        self.last_result = (status, job_id, rc)
        self.state = "idle"
        return status


class LogBuffer:
    """Bounded line history with throttled flush decisions (pure logic).

    append_maybe_flush returns display text only when the flush interval
    has elapsed, so a burst of worker lines costs ~1 page update per
    interval instead of one per line. The UI drives it with a monotonic
    clock; tests drive it with a fake one.
    """

    def __init__(self, max_stored: int = 2000, display_last: int = 400,
                 flush_interval: float = 0.15):
        self.lines: list[str] = []
        self.total = 0
        self.max_stored = max_stored
        self.display_last = display_last
        self.interval = flush_interval
        self.last_flush = 0.0
        self.flushed_total = 0

    def append(self, line: str) -> None:
        self.lines.append(line)
        self.total += 1
        excess = len(self.lines) - self.max_stored
        if excess > 0:
            del self.lines[:excess]

    def text(self) -> str:
        return "\n".join(self.lines[-self.display_last:])

    def all_text(self) -> str:
        return "\n".join(self.lines)

    def append_maybe_flush(self, line: str, now: float) -> str | None:
        self.append(line)
        if now - self.last_flush >= self.interval:
            return self.flush(now)
        return None

    def flush(self, now: float) -> str:
        self.last_flush = now
        self.flushed_total = self.total
        return self.text()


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
    """One subprocess at a time, owned by a caller-supplied job id.

    on_done(job_id, rc, cancelled) fires exactly once per started job:
    the pump thread, a failed launch, and Stop can race, so _finish_once
    guards the single terminal callback. stop() only flags + terminates;
    it never reports a result itself (the old double-report bug).
    """

    def __init__(self, on_line, on_done):
        self.proc: subprocess.Popen | None = None
        self.on_line = on_line
        self.on_done = on_done
        self.lock = threading.Lock()
        self._job_id: int | None = None
        self._cancelled = False
        self._done = False

    @property
    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def start(self, job_id: int, exe: Path, args: list[str]) -> str:
        """Return 'started' | 'failed' (on_done already fired) | 'busy'."""
        with self.lock:
            if self.running:
                return "busy"
            self._job_id = job_id
            self._cancelled = False
            self._done = False
            self.proc = None
        self.on_line(f"$ {exe.name} " + " ".join(q(a) for a in args), "cmd")
        try:
            proc = subprocess.Popen(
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
            self._finish_once(job_id, 1)
            return "failed"
        with self.lock:
            self.proc = proc
        threading.Thread(target=self._pump, args=(job_id, proc), daemon=True).start()
        return "started"

    def _pump(self, job_id: int, proc: subprocess.Popen):
        assert proc.stdout
        try:
            for line in proc.stdout:
                line = ANSI_RE.sub("", line.rstrip("\n"))
                if line:
                    kind = "err" if line.startswith("ERROR:") else "out"
                    self.on_line(line, kind)
        except Exception:
            pass
        finally:
            try:
                proc.stdout.close()
            except Exception:
                pass
            self._finish_once(job_id, proc.wait())

    def stop(self, job_id: int) -> None:
        """Flag cancellation and terminate. The pump reports the result."""
        with self.lock:
            if self._job_id != job_id:
                return
            self._cancelled = True
            proc = self.proc
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        self.on_line("[gui] stopped by user", "err")

    def _finish_once(self, job_id: int, rc: int) -> None:
        with self.lock:
            if self._done or self._job_id != job_id:
                return
            self._done = True
            cancelled = self._cancelled
            cb = self.on_done
        cb(job_id, rc, cancelled)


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
    compat_ok, compat_msg = flet_compat()
    tracker = JobTracker()
    logbuf = LogBuffer()
    jobs_outdir: dict[int, str | None] = {}
    close_after_cancel = {"flag": False}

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
    if not compat_ok:
        _chip_bg, _chip_fg, _chip_icon, _chip_text = "#7F1D1D", ft.Colors.RED_300, ft.Icons.ERROR, "Setup issue — Flet/Python incompatible"
    elif exe_path is None:
        _chip_bg, _chip_fg, _chip_icon, _chip_text = "#7F1D1D", ft.Colors.RED_300, ft.Icons.ERROR, "Extractor NOT FOUND — see footer"
    else:
        _chip_bg, _chip_fg, _chip_icon, _chip_text = "#14532D", ft.Colors.GREEN_300, ft.Icons.CHECK_CIRCLE, "Extractor ready"
    status_chip = ft.Container(
        bgcolor=_chip_bg,
        border_radius=16,
        padding=10,
        content=ft.Row([
            ft.Icon(_chip_icon, size=15, color=_chip_fg),
            ft.Text(_chip_text, size=11, color=ft.Colors.WHITE),
        ], spacing=6, tight=True),
    )

    # --- log / job wiring ------------------------------------------------------
    # The UI owns job state (JobTracker): busy is marked BEFORE the worker
    # starts, exactly one terminal result lands per job, and log redraws are
    # batched (~150ms) instead of one page update per line.
    def _safe_update():
        try:
            page.update()
        except Exception:
            pass

    state_text = ft.Text("Idle", size=13, weight=ft.FontWeight.BOLD, color=ft.Colors.CYAN_300)
    summary_text = ft.Text("", size=12, color=MUTED)
    history_text = ft.Text("", size=11, color=ft.Colors.GREY_500)
    pending_text = ft.Text("", size=11, color=ft.Colors.AMBER_300, visible=False)
    _flush_timer: dict = {"t": None}

    def flush_log(force: bool = False):
        _flush_timer["t"] = None
        if pause_chk.value and not force:
            n_new = logbuf.total - logbuf.flushed_total
            pending_text.value = f"+{n_new} new line(s) — unpause auto-scroll to view"
            pending_text.visible = n_new > 0
            _safe_update()
            return
        log.value = logbuf.flush(time.monotonic())
        pending_text.visible = False
        _safe_update()

    def _schedule_flush():
        if _flush_timer["t"] is None:
            t = threading.Timer(0.15, flush_log, kwargs={"force": False})
            t.daemon = True
            _flush_timer["t"] = t
            t.start()

    def append_line(txt: str, _kind: str = "out"):
        line = f"[{time.strftime('%H:%M:%S')}] {txt}"
        if pause_chk.value:
            logbuf.append(line)
            _schedule_flush()
            return
        text = logbuf.append_maybe_flush(line, time.monotonic())
        if text is not None:
            log.value = text
            _safe_update()
        else:
            _schedule_flush()

    def open_outdir(_e=None):
        d = tracker.current_out
        if d and Path(d).exists():
            try:
                os.startfile(str(d))  # noqa: S606 — Windows Explorer
            except Exception as ex:
                append_line(f"[gui] could not open output dir: {ex}", "err")
        else:
            append_line("[gui] No current output folder — Open enables after a completed job writes one.", "err")

    def on_done(job_id: int, rc: int, _cancelled: bool):
        outdir = jobs_outdir.pop(job_id, None)
        status = tracker.finish(job_id, rc, outdir)
        if status is None:
            return  # stale/duplicate callback — never overwrite a newer job
        flush_log(force=True)
        if status == "completed":
            last_out.value = (f"Output: {tracker.current_out}" if tracker.current_out
                              else "Completed (CLI did not report an output dir)")
        summary_text.value = (f"Job #{job_id}: {status} (exit {rc})" +
                              (f" — {tracker.current_out}" if status == "completed" and tracker.current_out else ""))
        if len(tracker.history) > 1:
            history_text.value = "Previous outputs: " + " · ".join(Path(p).name for p in tracker.history[1:])
        append_line(f"[gui] finished — {status} (exit {rc})",
                    "out" if status == "completed" else "err")
        refresh_controls()
        if close_after_cancel["flag"]:
            close_after_cancel["flag"] = False
            try:
                page.window.prevent_close = False
                page.window.close()
            except Exception:
                pass

    runner = Runner(append_line, on_done)

    def tracked_line(txt: str, kind: str):
        m = OUTDIR_RE.search(txt)
        if m:
            jobs_outdir[tracker.job_id] = m.group(1).strip()
        append_line(txt, kind)

    runner.on_line = tracked_line

    def refresh_controls():
        busy = tracker.busy
        progress.visible = busy
        run_btn.disabled = busy or not compat_ok
        analyze_btn.disabled = busy or not compat_ok
        selftest_btn.disabled = busy or not compat_ok
        stop_btn.disabled = not busy or tracker.state == "cancelling"
        cur = tracker.current_out
        open_btn.disabled = not (cur and Path(cur).exists())
        state_text.value = {
            "idle": "Idle",
            "running": f"Running job #{tracker.job_id}…",
            "cancelling": f"Cancelling job #{tracker.job_id}…",
        }[tracker.state]
        _safe_update()

    def launch_job(args: list[str]) -> bool:
        """Begin a job: UI goes busy BEFORE the worker can call back."""
        if not compat_ok:
            append_line(f"[gui] setup incompatible — {compat_msg}", "err")
            return False
        exe = require_exe()
        if exe is None:
            return False
        if tracker.busy or runner.running:
            append_line("[gui] A job is already running.", "err")
            return False
        job_id = tracker.begin()
        if job_id is None:
            return False
        jobs_outdir[job_id] = (out_field.value or "").strip() or None
        refresh_controls()  # busy first — a fast finish can no longer strand disabled controls
        result = runner.start(job_id, exe, args)
        if result == "busy":
            jobs_outdir.pop(job_id, None)
            tracker.finish(job_id, 1)
            refresh_controls()
            append_line("[gui] extractor busy — job not started; UI reset.", "err")
            return False
        return result == "started"  # 'failed' already settled via on_done

    def int_field(f, label, default, lo, hi) -> int | None:
        """Validated numeric field: blank=default, bad input = error + focus."""
        v, err = parse_int_value(f.value, default, lo, hi)
        if err is not None:
            f.error_text = err
            try:
                f.focus()
            except Exception:
                pass
            append_line(f"[gui] {label}: {err}", "err")
            return None
        f.error_text = None
        return v

    for _f in (wait_field, poll_field, timeout_field, probe_len_field):
        _f.on_change = lambda e, f=_f: setattr(f, "error_text", None)

    # --- clipboard / dialogs (services, like FilePicker) -----------------------
    _clipboard: dict = {"instance": None}

    def _get_clipboard() -> ft.Clipboard:
        if _clipboard["instance"] is None:
            cb = ft.Clipboard()
            services = getattr(page, "services", None)
            if services is not None:
                services.append(cb)
            else:
                page.overlay.append(cb)
            _clipboard["instance"] = cb
            page.update()
        return _clipboard["instance"]

    def _pop_dialog():
        try:
            page.pop_dialog()
        except Exception:
            pass

    async def copy_redacted_clicked(_e=None):
        preview = redact_log(logbuf.all_text())
        if not preview.strip():
            append_line("[gui] Log is empty — nothing to copy yet.", "err")
            return

        async def _do_copy(_e2=None):
            try:
                await _get_clipboard().set(preview)
                append_line(f"[gui] Redacted log copied ({len(preview.splitlines())} lines; usernames/paths hidden).", "out")
            except Exception as ex:
                append_line(f"[gui] Clipboard unavailable ({ex}) — select the preview text to copy manually.", "err")
            _pop_dialog()

        dlg = ft.AlertDialog(
            title=ft.Text("Copy redacted log — preview"),
            content=ft.Column([
                ft.Text("Exact text that will be copied. Usernames and absolute paths are hidden; file names stay visible. Nothing is sent anywhere.",
                        size=11, color=MUTED),
                ft.TextField(multiline=True, min_lines=12, max_lines=12, read_only=True,
                             value=preview, text_size=11,
                             text_style=ft.TextStyle(font_family="Consolas, monospace")),
            ], spacing=8),
            actions=[ft.TextButton("Copy", on_click=_do_copy),
                     ft.TextButton("Close", on_click=lambda e: _pop_dialog())],
        )
        try:
            page.show_dialog(dlg)
        except Exception as ex:
            append_line(f"[gui] Could not open preview dialog ({ex}).", "err")

    def about_clicked(_e=None):
        lines = [
            f"LYNX GUI {APP_VERSION}",
            f"Extractor: {exe_path or '(not found — build the CLI first)'}",
            f"Flet: {getattr(ft, '__version__', '?')}  •  Python: {sys.version.split()[0]}",
            "",
            "LYNX by ox0n",
            "",
            "Credits",
            "• Il2CppDumper — upstream by Perfare (MIT; bundled under lynx/Il2CppDumper/, see its LICENSE).",
            "• Flet — Apache-2.0 (see installed package metadata).",
        ]
        dlg = ft.AlertDialog(
            title=ft.Text("About LYNX"),
            content=ft.Column(
                [ft.Text(l, size=12) for l in lines] +
                [ft.TextButton("Discord support · ox0n.cloud", url=DISCORD_URL)],
                spacing=4),
            actions=[ft.TextButton("Close", on_click=lambda e: _pop_dialog())],
        )
        try:
            page.show_dialog(dlg)
        except Exception as ex:
            append_line(f"[gui] Could not open About dialog ({ex}).", "err")

    def on_close(_e=None):
        if tracker.busy:
            try:
                page.window.prevent_close = True
            except Exception:
                pass

            def _cancel_and_close(_e2=None):
                _pop_dialog()
                close_after_cancel["flag"] = True
                if tracker.request_cancel(tracker.job_id):
                    refresh_controls()
                    runner.stop(tracker.job_id)

            def _keep_running(_e2=None):
                _pop_dialog()
                try:
                    page.window.prevent_close = False
                except Exception:
                    pass

            dlg = ft.AlertDialog(
                title=ft.Text("Job still running"),
                content=ft.Text(f"Job #{tracker.job_id} is running. Cancel it and close LYNX, or keep it running?",
                                size=12),
                actions=[ft.TextButton("Cancel task & close", on_click=_cancel_and_close),
                         ft.TextButton("Keep running", on_click=_keep_running)],
            )
            try:
                page.show_dialog(dlg)
            except Exception:
                _keep_running()
            return
        if runner.running:
            runner.stop(tracker.job_id)
        flush_log(force=True)

    try:
        page.on_close = on_close
    except Exception:
        pass

    def _on_pause_change(_e=None):
        if not pause_chk.value:
            flush_log(force=True)

    pause_chk = ft.Checkbox(label="Pause auto-scroll", value=False, on_change=_on_pause_change)
    show_log_chk = ft.Checkbox(label="Show log", value=True,
                                on_change=lambda e: (setattr(log, "visible", show_log_chk.value), _safe_update()))
    copy_btn = ft.TextButton("Copy redacted log", icon=ft.Icons.CONTENT_COPY, on_click=copy_redacted_clicked)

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
                plen = int_field(probe_len_field, "Probe length", 512, 16, 65536)
                if plen is None:
                    return None
                args += ["--probe", probe_field.value.strip(), str(plen)]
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
            ctimeout = int_field(timeout_field, "Capture timeout", 240, 1, 3600)
            if ctimeout is None:
                return None
            args += ["--capture-timeout", str(ctimeout)]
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
        wait_s = int_field(wait_field, "Wait", 120, 0, 3600)
        if wait_s is None:
            return None
        poll_s = int_field(poll_field, "Poll", 5, 1, 300)
        if poll_s is None:
            return None
        args += ["--wait", str(wait_s), "--poll", str(poll_s)]
        if no_dump.value:
            args.append("--no-dump")
        if module_mem.value:
            args.append("--module-from-memory")
        return args

    def require_exe() -> Path | None:
        exe = find_exe()
        if exe is None:
            append_line("[gui] LiveIl2CppExtractor.exe not found. Build: "
                        "dotnet build LiveIl2CppExtractor\\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64", "err")
        return exe

    def run_clicked(_e=None):
        if not compat_ok:
            append_line(f"[gui] setup incompatible — {compat_msg}", "err")
            return
        args = build_args()
        if args is None:
            return
        launch_job(args)

    def analyze_clicked(_e=None):
        if not compat_ok:
            append_line(f"[gui] setup incompatible — {compat_msg}", "err")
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
        launch_job(args)

    def selftest_clicked(_e=None):
        if not compat_ok:
            append_line(f"[gui] setup incompatible — {compat_msg}", "err")
            return
        launch_job(["--selftest"])

    def stop_clicked(_e=None):
        if tracker.request_cancel(tracker.job_id):
            append_line(f"[gui] cancelling job #{tracker.job_id}…", "err")
            refresh_controls()
            runner.stop(tracker.job_id)

    def clear_log(_e=None):
        logbuf.lines.clear()
        logbuf.total = 0
        logbuf.flushed_total = 0
        log.value = ""
        pending_text.visible = False
        _safe_update()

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
    stop_btn = _Btn("Stop", icon=ft.Icons.STOP, on_click=stop_clicked, disabled=True)
    analyze_btn = _Btn("Analyze game", icon=ft.Icons.SEARCH, on_click=analyze_clicked)
    selftest_btn = _Btn("Self-test", icon=ft.Icons.SCIENCE, on_click=selftest_clicked)
    open_btn = _Btn("Open output", icon=ft.Icons.FOLDER_OPEN, on_click=open_outdir, disabled=True)
    clear_btn = ft.TextButton("Clear log", on_click=clear_log)
    about_btn = _Btn("About", icon=ft.Icons.INFO, on_click=about_clicked)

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

    # Current state at the top; last-job summary + history beneath it.
    state_row = ft.Column([state_text, summary_text, history_text], spacing=2)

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
        ft.Row([open_btn, clear_btn, about_btn, progress],
               spacing=10, vertical_alignment=ft.CrossAxisAlignment.CENTER),
    ], spacing=8)

    log_section = ft.Container(
        bgcolor=SURFACE, border_radius=12, padding=16,
        content=ft.Column([
            actions,
            ft.Row([pause_chk, show_log_chk, copy_btn, pending_text],
                   spacing=10, vertical_alignment=ft.CrossAxisAlignment.CENTER),
            last_out,
            log,
        ], spacing=8),
    )

    footer = ft.Column([
        ft.Text(
            f"Extractor: {exe_path or '(missing — build it, see below)'}   •   Working dir: {ROOT}\n"
            "Build CLI:  dotnet build lynx\\LiveIl2CppExtractor\\LiveIl2CppExtractor.csproj -c Release -f net8.0 -p:Platform=x64\n"
            "Or point LYNX_EXE at LiveIl2CppExtractor.exe. Run the GUI elevated if OpenProcess fails (Access Denied).",
            size=11, color=ft.Colors.GREY_500,
        ),
        # Single footer credit/support destination (displayed domain == URL host):
        # "LYNX by ox0n" + Discord support · ox0n.cloud, one clickable pill.
        ft.Row([
            ft.Container(
                bgcolor=SURFACE,
                border_radius=16,
                padding=10,
                content=ft.TextButton(
                    content=ft.Row([
                        ft.Icon(ft.Icons.CHAT_BUBBLE, size=14, color=ACCENT),
                        ft.Text("LYNX by ox0n · Discord support · ox0n.cloud", size=12, color=ft.Colors.GREY_400),
                    ], spacing=6, tight=True),
                    url=DISCORD_URL,
                    tooltip="Discord support for LYNX",
                ),
            ),
        ], alignment=ft.MainAxisAlignment.CENTER),
    ], spacing=4)

    page.add(header, state_row, target_section, mode_section, options_section, log_section, footer)
    refresh_controls()
    append_line("[gui] ready. Pick a game folder/file (GameAssembly + metadata auto-fill), choose a mode, hit Run extraction.", "out")
    append_line(f"[gui] environment: {compat_msg}", "out" if compat_ok else "err")
    if not compat_ok:
        append_line("[gui] Runs are disabled until the environment above is fixed (re-run lynx\\run-gui.bat). Pickers/Open output stay available for inspection.", "err")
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
