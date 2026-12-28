import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sockhound.baseline import Baseline  # noqa: E402
from sockhound.config import AllowRule, WatchRule  # noqa: E402
from sockhound.policy import Policy  # noqa: E402
from sockhound.procfs import Connection  # noqa: E402


def conn(exe="/usr/bin/curl", ip="140.82.121.6", port=443, pid=10):
    return Connection(
        proto="tcp", family=4, local_ip="192.0.2.10", local_port=51000,
        remote_ip=ip, remote_port=port, state="ESTABLISHED", state_code="01",
        uid=1000, inode=1, pid=pid, exe=exe,
    )


def make_policy(baseline=None, learn=False):
    return Policy(
        allow=(
            AllowRule(process="/usr/bin/curl", ports=(80, 443)),
            AllowRule(process="/usr/bin/ssh", ports=(22,)),
            AllowRule(cidrs=("10.0.0.0/8", "192.168.0.0/16"), ports=(53, 123)),
        ),
        watch=(
            WatchRule(name="raw-nonstandard-egress", ports=(4444, 9001), severity="high"),
            WatchRule(name="tmp-binary-dial", process_prefix=("/tmp/", "/dev/shm/"), severity="critical"),
        ),
        baseline=baseline,
        learn=learn,
    )


class TestAllow(unittest.TestCase):
    def test_allowlisted_curl_443(self):
        v = make_policy().evaluate(conn(), hostname="github.com", seen_exes={"/usr/bin/curl"})
        self.assertTrue(v.allowed)
        self.assertFalse(v.should_alert)
        self.assertEqual(v.severity, "info")

    def test_rfc1918_dns_allowed_for_any_process(self):
        v = make_policy().evaluate(
            conn(exe="/usr/bin/python3.11", ip="192.168.1.1", port=53),
            hostname=None, seen_exes={"/usr/bin/python3.11"},
        )
        self.assertTrue(v.allowed)
        self.assertFalse(v.should_alert)

    def test_baseline_known_port_allowed(self):
        bl = Baseline(data={"version": 1, "binaries": {"/usr/bin/python3.11": {"ports": [443]}}})
        v = make_policy(baseline=bl).evaluate(
            conn(exe="/usr/bin/python3.11"), hostname=None, seen_exes=set()
        )
        self.assertTrue(v.allowed)
        self.assertNotIn("new-binary", v.reasons)


class TestAlerts(unittest.TestCase):
    def test_watchlist_port(self):
        v = make_policy().evaluate(conn(port=4444), hostname="x.example", seen_exes={"/usr/bin/curl"})
        self.assertIn("watch:raw-nonstandard-egress", v.reasons)
        self.assertEqual(v.severity, "high")
        self.assertTrue(v.should_alert)

    def test_tmp_binary_critical_even_if_allowed(self):
        v = make_policy().evaluate(
            conn(exe="/tmp/evil", port=443), hostname="x.example", seen_exes={"/tmp/evil"}
        )
        self.assertIn("watch:tmp-binary-dial", v.reasons)
        self.assertEqual(v.severity, "critical")
        self.assertFalse(v.allowed)

    def test_new_binary_and_raw_ip(self):
        v = make_policy().evaluate(
            conn(exe="/usr/bin/python3.11"), hostname=None, seen_exes=set()
        )
        self.assertIn("new-binary", v.reasons)
        self.assertIn("raw-ip-no-dns", v.reasons)
        self.assertTrue(v.should_alert)

    def test_seen_binary_no_new_binary_reason(self):
        v = make_policy().evaluate(
            conn(exe="/usr/bin/python3.11"), hostname="host.example",
            seen_exes={"/usr/bin/python3.11"},
        )
        self.assertNotIn("new-binary", v.reasons)
        self.assertNotIn("raw-ip-no-dns", v.reasons)
        self.assertFalse(v.should_alert)

    def test_non_baseline_port(self):
        bl = Baseline(data={"version": 1, "binaries": {"/usr/bin/python3.11": {"ports": [443]}}})
        v = make_policy(baseline=bl).evaluate(
            conn(exe="/usr/bin/python3.11", port=8443), hostname="h.example",
            seen_exes={"/usr/bin/python3.11"},
        )
        # 8443 is not a default watch port here, and not in baseline ports
        self.assertIn("non-baseline-port", v.reasons)
        self.assertEqual(v.severity, "high")

    def test_learn_suppresses_generic_reasons_but_not_watch(self):
        p = make_policy(learn=True)
        v = p.evaluate(conn(exe="/usr/bin/python3.11"), hostname=None, seen_exes=set())
        self.assertFalse(v.should_alert)
        v2 = p.evaluate(conn(exe="/tmp/evil"), hostname="h.example", seen_exes=set())
        self.assertTrue(v2.should_alert)
        self.assertEqual(v2.severity, "critical")

    def test_bare_process_name_matches_path(self):
        p = Policy(allow=(AllowRule(process="curl", ports=(443,)),))
        v = p.evaluate(conn(), hostname=None)
        self.assertTrue(v.allowed)


if __name__ == "__main__":
    unittest.main()
