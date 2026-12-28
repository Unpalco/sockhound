import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sockhound.config import ConfigError, default_config, load_config  # noqa: E402

REPO = Path(__file__).resolve().parents[1]


class TestConfig(unittest.TestCase):
    def test_shipped_config_parses(self):
        cfg = load_config(REPO / "sockhound.toml")
        self.assertEqual(cfg.backend, "auto")
        self.assertEqual(cfg.poll_interval_ms, 250)
        self.assertEqual(cfg.mode, "alert")
        self.assertEqual(cfg.format, "json")
        self.assertEqual(cfg.dedupe_window_sec, 30)
        self.assertTrue(cfg.track_ipv6 and cfg.track_udp)
        self.assertEqual(len(cfg.allow), 3)
        self.assertEqual(cfg.allow[0].process, "/usr/bin/curl")
        self.assertEqual(cfg.allow[0].ports, (80, 443))
        self.assertEqual(cfg.allow[2].cidrs[1], "172.16.0.0/12")
        watch_names = {w.name: w.severity for w in cfg.watch}
        self.assertEqual(watch_names["raw-nonstandard-egress"], "high")
        self.assertEqual(watch_names["tmp-binary-dial"], "critical")
        self.assertEqual(cfg.watch[0].ports, (4444, 5555, 6667, 8443, 9001))

    def test_shipped_baseline_resolves_next_to_config(self):
        cfg = load_config(REPO / "sockhound.toml")
        self.assertEqual(cfg.baseline_path(), REPO / "baseline.json")

    def test_no_config_gives_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            empty = Path(td) / "nothing.toml"
            cfg = load_config(empty) if empty.exists() else default_config()
        self.assertEqual(cfg.backend, "auto")
        self.assertTrue(any(a.process == "/usr/bin/curl" for a in cfg.allow))

    def test_partial_config_gets_default_policy(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sockhound.toml"
            p.write_text('[watchdog]\npoll_interval_ms = 500\n')
            cfg = load_config(p)
            self.assertEqual(cfg.poll_interval_ms, 500)
            self.assertTrue(cfg.watch)  # layered defaults

    def test_invalid_values_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "sockhound.toml"
            p.write_text('[policy]\nmode = "yolo"\n')
            with self.assertRaises(ConfigError):
                load_config(p)
            p.write_text('[output]\nformat = "yaml"\n')
            with self.assertRaises(ConfigError):
                load_config(p)
            p.write_text('[watchdog]\nbackend = "carrier-pigeon"\n')
            with self.assertRaises(ConfigError):
                load_config(p)

    def test_missing_explicit_config_rejected(self):
        with self.assertRaises(ConfigError):
            load_config("/nonexistent/sockhound.toml")


if __name__ == "__main__":
    unittest.main()
