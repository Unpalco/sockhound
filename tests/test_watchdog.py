import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sockhound.baseline import Baseline  # noqa: E402
from sockhound.config import AllowRule, Config, WatchRule  # noqa: E402
from sockhound.policy import Policy  # noqa: E402
from sockhound.procfs import Connection  # noqa: E402
from sockhound.watchdog import Watchdog  # noqa: E402


class FakeResolver:
    def __init__(self, hostname=None):
        self.hostname = hostname

    def resolve_connection(self, conn):
        return {"hostname": self.hostname, "asn": None}


def make_conn(local_port=51000, exe="/usr/bin/python3.11", ip="203.0.113.9", port=443):
    return Connection(
        proto="tcp", family=4, local_ip="192.0.2.10", local_port=local_port,
        remote_ip=ip, remote_port=port, state="ESTABLISHED", state_code="01",
        uid=1000, inode=local_port, pid=4242, exe=exe,
    )


class Harness:
    """Feeds Watchdog a scripted sequence of snapshots + a fake clock."""

    def __init__(self, *, learn=False, baseline=None, mode="alert", window=30):
        self.now = 1000.0
        self.script: list[list[Connection]] = [[]]
        self.events: list[dict] = []
        cfg = Config(mode=mode, dedupe_window_sec=window, poll_interval_ms=10)
        policy = Policy(
            allow=(AllowRule(process="/usr/bin/curl", ports=(443,)),),
            watch=(WatchRule(name="tmp-dial", process_prefix=("/tmp/",), severity="critical"),),
            baseline=baseline,
            mode=mode,
            learn=learn,
        )
        self.watchdog = Watchdog(
            cfg,
            policy=policy,
            resolver=FakeResolver(hostname=None),
            source=lambda: self.script[0] if self.script else [],
            clock=lambda: self.now,
            on_event=lambda event, conn: self.events.append(event),
        )

    def poll(self, conns):
        self.script[0] = conns
        return self.watchdog.poll_once()


class TestWatchdog(unittest.TestCase):
    def test_new_connection_alerts_once(self):
        h = Harness()
        h.poll([])                       # baseline snapshot
        out = h.poll([make_conn()])      # dial appears
        self.assertEqual(len(out), 1)
        self.assertIn("new-binary", out[0]["reasons"])
        out = h.poll([make_conn()])      # still open: no re-alert
        self.assertEqual(out, [])

    def test_existing_connections_silent_by_default(self):
        h = Harness()
        out = h.poll([make_conn()])      # first poll = startup snapshot
        self.assertEqual(out, [])

    def test_dedupe_window(self):
        h = Harness(window=30)
        h.poll([])
        self.assertEqual(len(h.poll([make_conn(51000)])), 1)
        h.poll([])  # closed
        self.assertEqual(h.poll([make_conn(51001)]), [])  # same identity, within window
        h.now += 31
        h.poll([])
        self.assertEqual(len(h.poll([make_conn(51002)])), 1)  # window expired

    def test_observe_mode_emits_allowed_info(self):
        h = Harness(mode="observe")
        h.poll([])
        out = h.poll([make_conn(exe="/usr/bin/curl")])
        self.assertEqual(len(out), 1)
        self.assertTrue(out[0]["allowed"])
        self.assertEqual(out[0]["severity"], "info")

    def test_alert_mode_suppresses_allowed(self):
        h = Harness(mode="alert")
        h.poll([])
        out = h.poll([make_conn(exe="/usr/bin/curl")])
        self.assertEqual(out, [])

    def test_learn_records_into_baseline_file(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "baseline.json"
            bl = Baseline.load(path)
            h = Harness(learn=True, baseline=bl)
            h.poll([])
            h.poll([make_conn()])
            self.assertTrue(path.exists())
            reloaded = Baseline.load(path)
            self.assertEqual(reloaded.ports_for("/usr/bin/python3.11"), {443})

    def test_run_max_polls(self):
        h = Harness()
        h.script[0] = []
        polls = h.watchdog.run(max_polls=3, sleeper=lambda s: None)
        self.assertEqual(polls, 3)


if __name__ == "__main__":
    unittest.main()
