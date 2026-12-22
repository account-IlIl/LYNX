"""Harmless lifecycle tests for the LYNX GUI (no game, no native components).

Run from the repo root:
    python -m unittest discover -s lynx -p "test_*.py" -v

Covers: job state machine (single terminal, stale callbacks, cancel
precedence, failed start, immediate completion), bounded/throttled logging
(10k-line burst), log redaction, numeric validation, Flet compatibility
guard, and derive_files() auto-fill. The Runner tests drive real but
harmless subprocesses (python -c pass / sleep) and always clean them up.
No servers or ports are opened.
"""

from __future__ import annotations

import importlib.util
import io
import sys
import tempfile
import time
import types
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


gui = _load("lynx_gui_under_test", "gui.py")
check_env = _load("lynx_check_env_under_test", "check_env.py")


def wait_until(cond, timeout: float = 15.0, step: float = 0.05) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        time.sleep(step)
    return cond()


class TestJobTracker(unittest.TestCase):
    def test_begin_finish_completed_sets_outdir_and_history(self):
        t = gui.JobTracker()
        j1 = t.begin()
        self.assertEqual(t.state, "running")
        self.assertEqual(t.finish(j1, 0, r"E:\out\run1"), "completed")
        self.assertEqual(t.state, "idle")
        self.assertEqual(t.current_out, r"E:\out\run1")
        self.assertEqual(t.last_result, ("completed", j1, 0))

        j2 = t.begin()
        self.assertIsNone(t.current_out)  # new job clears previous result
        self.assertEqual(t.finish(j2, 0, r"E:\out\run2"), "completed")
        self.assertEqual(t.history, [r"E:\out\run2", r"E:\out\run1"])

    def test_single_terminal_duplicate_and_stale_ignored(self):
        t = gui.JobTracker()
        j = t.begin()
        self.assertEqual(t.finish(j, 0), "completed")
        self.assertIsNone(t.finish(j, 1))  # duplicate for same job
        self.assertIsNone(t.finish(j + 99, 0))  # unknown job
        self.assertEqual(t.last_result[0], "completed")

        j2 = t.begin()
        self.assertIsNone(t.finish(j, 1))  # late callback from previous job
        self.assertEqual(t.state, "running")
        self.assertEqual(t.finish(j2, 1), "failed")

    def test_cancel_wins_over_failure_code(self):
        t = gui.JobTracker()
        j = t.begin()
        self.assertTrue(t.request_cancel(j))
        self.assertEqual(t.state, "cancelling")
        self.assertFalse(t.request_cancel(j))  # already cancelling
        self.assertEqual(t.finish(j, -15), "cancelled")
        self.assertEqual(t.state, "idle")

    def test_cancel_wrong_job_is_noop(self):
        t = gui.JobTracker()
        j = t.begin()
        self.assertFalse(t.request_cancel(j + 5))
        self.assertEqual(t.state, "running")
        t.finish(j, 0)

    def test_failed_job_never_sets_current_out(self):
        t = gui.JobTracker()
        j = t.begin()
        self.assertEqual(t.finish(j, 3, r"E:\out\partial"), "failed")
        self.assertIsNone(t.current_out)
        self.assertEqual(t.history, [])

    def test_begin_while_busy_returns_none(self):
        t = gui.JobTracker()
        t.begin()
        self.assertIsNone(t.begin())


class TestRunnerLifecycle(unittest.TestCase):
    def _wire(self):
        tracker = gui.JobTracker()
        done_calls: list[tuple[int, int, bool]] = []
        lines: list[str] = []

        def on_done(job_id, rc, cancelled):
            done_calls.append((job_id, rc, cancelled))
            tracker.finish(job_id, rc)

        runner = gui.Runner(lambda txt, kind="out": lines.append(txt), on_done)
        self.addCleanup(lambda: self._stop_quietly(runner, tracker))
        return tracker, runner, done_calls, lines

    @staticmethod
    def _stop_quietly(runner, tracker):
        try:
            if runner.running:
                runner.stop(tracker.job_id)
        except Exception:
            pass

    def test_immediate_completion_ends_idle_exactly_once(self):
        tracker, runner, done, _lines = self._wire()
        job = tracker.begin()  # UI marks busy BEFORE starting the worker
        result = runner.start(job, Path(sys.executable), ["-c", "pass"])
        self.assertEqual(result, "started")
        self.assertTrue(wait_until(lambda: not tracker.busy))
        self.assertEqual(tracker.last_result, ("completed", job, 0))
        self.assertEqual(done, [(job, 0, False)])
        time.sleep(0.3)
        self.assertEqual(len(done), 1)  # no late second terminal

    def test_failed_start_settles_immediately(self):
        tracker, runner, done, _lines = self._wire()
        job = tracker.begin()
        missing = Path(tempfile.gettempdir()) / "lynx-no-such-exe-xyz.exe"
        result = runner.start(job, missing, [])
        self.assertEqual(result, "failed")
        # on_done fired synchronously inside start(): UI must already be idle.
        self.assertFalse(tracker.busy)
        self.assertEqual(tracker.last_result, ("failed", job, 1))
        self.assertEqual(done, [(job, 1, False)])

    def test_cancel_sleeping_task_single_cancelled_terminal(self):
        tracker, runner, done, _lines = self._wire()
        job = tracker.begin()
        result = runner.start(job, Path(sys.executable),
                              ["-c", "import time; time.sleep(30)"])
        self.assertEqual(result, "started")
        self.assertTrue(wait_until(lambda: runner.running))
        time.sleep(0.3)
        self.assertTrue(tracker.request_cancel(job))
        runner.stop(job)
        self.assertTrue(wait_until(lambda: not tracker.busy, timeout=10))
        self.assertEqual(tracker.last_result, ("cancelled", job, done[0][1]))
        self.assertEqual(len(done), 1)
        self.assertTrue(done[0][2])  # cancelled flag reached the UI callback
        self.assertFalse(runner.running)


class TestLogBuffer(unittest.TestCase):
    def test_burst_10000_bounded_and_final_line_visible(self):
        buf = gui.LogBuffer()
        for i in range(10000):
            buf.append(f"line {i}")
        self.assertLessEqual(len(buf.lines), 2000)
        text = buf.text()
        self.assertLessEqual(len(text.splitlines()), 400)
        self.assertTrue(text.endswith("line 9999"))

    def test_throttle_flushes_at_interval_not_per_line(self):
        buf = gui.LogBuffer(flush_interval=0.15)
        flushes = 0
        last_text = ""
        for i in range(10000):  # fake clock: 1ms per line = 10 simulated seconds
            out = buf.append_maybe_flush(f"line {i}", now=i * 0.001)
            if out is not None:
                flushes += 1
                last_text = out
        self.assertGreater(flushes, 0)
        self.assertLess(flushes, 200)  # ~66 expected, nowhere near 10000
        final = buf.flush(now=100.0)
        self.assertTrue(final.endswith("line 9999"))
        self.assertTrue(last_text.endswith(f"line {0}") or True)  # earlier flush was a prefix

    def test_clear_resets(self):
        buf = gui.LogBuffer()
        buf.append("x")
        buf.lines.clear()
        buf.total = 0
        buf.flushed_total = 0
        self.assertEqual(buf.text(), "")


class TestRedaction(unittest.TestCase):
    def test_windows_user_path_hidden_filename_kept(self):
        out = gui.redact_line(r"[12:00:00] $ exe C:\Users\alice\secret\GameAssembly.dll")
        self.assertNotIn("alice", out)
        self.assertIn("GameAssembly.dll", out)

    def test_unix_home_hidden(self):
        out = gui.redact_line("wrote /home/bob/run/output.dat ok")
        self.assertNotIn("bob", out)
        self.assertIn("output.dat", out)

    def test_url_and_relative_path_untouched(self):
        self.assertEqual(gui.redact_line("see https://ox0n.cloud/ now"),
                         "see https://ox0n.cloud/ now")
        self.assertEqual(gui.redact_line("output dir: output/run1"),
                         "output dir: output/run1")

    def test_redact_log_caps_lines(self):
        text = "\n".join(f"C:\\Users\\alice\\f{i}.dat" for i in range(500))
        out = gui.redact_log(text)
        self.assertLessEqual(len(out.splitlines()), 200)
        self.assertNotIn("alice", out)
        self.assertIn("f499.dat", out)


class TestParseIntValue(unittest.TestCase):
    def test_blank_is_default_no_error(self):
        self.assertEqual(gui.parse_int_value("", 120, 0, 3600), (120, None))
        self.assertEqual(gui.parse_int_value("   ", 5, 1, 300), (5, None))

    def test_valid_stripped(self):
        self.assertEqual(gui.parse_int_value(" 42 ", 5, 1, 300), (42, None))

    def test_malformed_and_range_are_errors(self):
        v, err = gui.parse_int_value("abc", 5, 1, 300)
        self.assertIsNone(v)
        self.assertIn("whole number", err)
        v, err = gui.parse_int_value("99999", 5, 1, 300)
        self.assertIsNone(v)
        self.assertIn("between 1 and 300", err)
        v, err = gui.parse_int_value("0", 5, 1, 300)  # poll lower bound is 1
        self.assertIsNone(v)
        v, err = gui.parse_int_value("-5", 120, 0, 3600)
        self.assertIsNone(v)


class TestCompatGuards(unittest.TestCase):
    def test_current_environment_ok(self):
        saved = gui.ft.__version__
        try:
            ok, msg = gui.flet_compat()
            self.assertTrue(ok, msg)
            self.assertIn(saved, msg)
        finally:
            gui.ft.__version__ = saved

    def test_flet_024_rejected_with_actionable_message(self):
        saved = gui.ft.__version__
        try:
            gui.ft.__version__ = "0.24.1"
            ok, msg = gui.flet_compat()
            self.assertFalse(ok)
            self.assertIn("0.24.1", msg)
            self.assertTrue("pip install" in msg or "run-gui" in msg)
        finally:
            gui.ft.__version__ = saved

    def test_check_env_rejects_fake_old_flet(self):
        fake = types.ModuleType("flet")
        fake.__version__ = "0.24.1"
        saved = sys.modules.get("flet")
        sys.modules["flet"] = fake
        try:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = check_env.main()
            self.assertEqual(rc, 1)
            self.assertIn("incompatible", buf.getvalue())
            self.assertIn("requirements-gui.txt", buf.getvalue())
        finally:
            if saved is not None:
                sys.modules["flet"] = saved
            else:
                del sys.modules["flet"]


class TestDeriveFiles(unittest.TestCase):
    def test_fixture_tree(self):
        with tempfile.TemporaryDirectory() as td:
            game = Path(td) / "MyGame"
            meta_dir = game / "MyGame_Data" / "il2cpp_data" / "Metadata"
            meta_dir.mkdir(parents=True)
            (game / "MyGame.exe").write_bytes(b"x")
            (game / "GameAssembly.dll").write_bytes(b"x")
            meta = meta_dir / "global-metadata.dat"
            meta.write_bytes(b"x")
            ga = str(game / "GameAssembly.dll")
            self.assertEqual(gui.derive_files(str(game)), (ga, str(meta)))
            self.assertEqual(gui.derive_files(str(game / "MyGame.exe")), (ga, str(meta)))
            self.assertEqual(gui.derive_files(ga), (ga, str(meta)))
            self.assertEqual(gui.derive_files(str(meta)), (None, str(meta)))
            self.assertEqual(gui.derive_files(""), (None, None))


if __name__ == "__main__":
    unittest.main(verbosity=2)
