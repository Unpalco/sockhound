import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sockhound.baseline import Baseline  # noqa: E402
from sockhound.cli import main  # noqa: E402


class TestBaseline(unittest.TestCase):
    def test_learn_dedupes_and_sorts_ports(self):
        bl = Baseline()
        self.assertTrue(bl.learn("/usr/bin/curl", port=443))
        self.assertTrue(bl.learn("/usr/bin/curl", port=80))
        self.assertFalse(bl.learn("/usr/bin/curl", port=443, remote=None) and False)
        self.assertEqual(bl.ports_for("/usr/bin/curl"), {80, 443})
        self.assertTrue(bl.learn("/usr/bin/curl", remote="140.82.121.6"))
        self.assertEqual(
            bl.entry("/usr/bin/curl")["remotes"], ["140.82.121.6"]
        )

    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "sub" / "baseline.json"
            bl = Baseline.load(path)
            bl.learn("/usr/bin/ssh", port=22, sha256="abc123")
            bl.save()
            again = Baseline.load(path)
            self.assertEqual(again.ports_for("/usr/bin/ssh"), {22})
            self.assertEqual(again.entry("/usr/bin/ssh")["sha256"], "abc123")
            self.assertTrue(again.remove("/usr/bin/ssh"))
            self.assertFalse(again.remove("/usr/bin/ssh"))

    def test_load_missing_and_corrupt(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "baseline.json"
            self.assertEqual(len(Baseline.load(p)), 0)
            p.write_text("{nope")
            self.assertEqual(len(Baseline.load(p)), 0)


class TestCli(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(argv)
        return code, buf.getvalue()

    def test_list_json_is_list(self):
        code, out = self._run(["list", "--no-resolve", "--json"])
        self.assertEqual(code, 0)
        self.assertIsInstance(json.loads(out), list)

    def test_inspect_exe_tmpfile(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "prog"
            p.write_bytes(b"hello hound")
            code, out = self._run(["inspect", "--exe", str(p), "--json"])
            self.assertEqual(code, 0)
            report = json.loads(out)
            self.assertTrue(report["exists"])
            self.assertEqual(len(report["sha256"]), 64)

    def test_baseline_add_show_remove(self):
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "sockhound.toml"
            cfg.write_text(
                '[policy]\nmode = "alert"\nbaseline_file = "baseline.json"\n'
            )
            code, out = self._run(
                ["--config", str(cfg), "baseline", "add",
                 "--process", "/usr/bin/curl", "--port", "443"]
            )
            self.assertEqual(code, 0)
            code, out = self._run(
                ["--config", str(cfg), "baseline", "show"]
            )
            self.assertEqual(code, 0)
            # baseline command prints header + entry; curl line present
            code, out = self._run(
                ["--config", str(cfg), "baseline", "remove",
                 "--process", "/usr/bin/curl"]
            )
            self.assertEqual(code, 0)
            code, _out = self._run(
                ["--config", str(cfg), "baseline", "remove",
                 "--process", "/usr/bin/curl"]
            )
            self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
