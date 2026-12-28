import hashlib
import json
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sockhound.dns import asn_lookup, build_txt_query, parse_txt_answers  # noqa: E402
from sockhound.inspect import inspect_exe, inspect_pid, sha256_of  # noqa: E402
from sockhound.output import RotatingJsonlWriter, format_text  # noqa: E402


class TestInspect(unittest.TestCase):
    def test_sha256_known_content(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "blob"
            p.write_bytes(b"sockhound" * 1000)
            self.assertEqual(
                sha256_of(p), hashlib.sha256(b"sockhound" * 1000).hexdigest()
            )

    def test_inspect_exe_missing(self):
        report = inspect_exe("/nonexistent/binary-xyz")
        self.assertFalse(report["exists"])
        self.assertIsNone(report["sha256"])

    @unittest.skipUnless(Path("/proc/self/exe").exists(), "no procfs")
    def test_inspect_self_pid(self):
        report = inspect_pid(os.getpid())
        self.assertTrue(report["exe"])
        self.assertEqual(len(report["sha256"]), 64)
        self.assertTrue([f for f in report["fds"] if f["fd"] == 0])


class TestDnsAsn(unittest.TestCase):
    def _response_packet(self) -> bytes:
        txt = b"15169 | US | google.com | 8.8.8.0/24"
        rdata = bytes([len(txt)]) + txt
        header = struct.pack(">HHHHHH", 0x1234, 0x8180, 1, 1, 0, 0)
        question = build_txt_query("8.8.8.8.origin.asn.cymru.com", 0x1234)[12:]
        answer = b"\xc0\x0c" + struct.pack(">HHIH", 16, 1, 300, len(rdata)) + rdata
        return header + question + answer

    def test_parse_txt_answers(self):
        answers = parse_txt_answers(self._response_packet())
        self.assertEqual(answers, ["15169 | US | google.com | 8.8.8.0/24"])

    def test_asn_lookup_parses_cymru(self):
        with mock.patch(
            "sockhound.dns.txt_query",
            return_value=["15169 | US | google.com | 8.8.8.0/24"],
        ):
            out = asn_lookup("8.8.8.8")
        self.assertEqual(out["asn"], 15169)
        self.assertEqual(out["cc"], "US")
        self.assertEqual(out["name"], "google.com")

    def test_asn_lookup_ipv6_and_garbage(self):
        self.assertIsNone(asn_lookup("2606:4700:4700::1111"))
        self.assertIsNone(asn_lookup("not-an-ip"))


def sample_event():
    return {
        "timestamp": "2026-12-28T22:28:02Z",
        "severity": "critical",
        "reasons": ["watch:tmp-binary-dial"],
        "connection": {"proto": "tcp", "remote_ip": "203.0.113.9", "remote_port": 4444},
        "process": {"pid": 31337, "exe": "/tmp/evil", "cmdline": ["/tmp/evil", "--beacon"]},
        "resolution": {"hostname": None, "asn": {"asn": 64500, "name": "EXAMPLE-NET"}},
    }


class TestOutput(unittest.TestCase):
    def test_format_text_plain(self):
        line = format_text(sample_event(), color=False)
        self.assertNotIn("\033[", line)
        self.assertIn("ALERT[critical]", line)
        self.assertIn("/tmp/evil", line)
        self.assertIn("203.0.113.9:4444", line)
        self.assertIn("AS64500", line)

    def test_format_text_color(self):
        line = format_text(sample_event(), color=True)
        self.assertIn("\033[1;31m", line)
        self.assertTrue(line.endswith("\033[0m"))

    def test_jsonl_rotation(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "events.jsonl"
            w = RotatingJsonlWriter(log, max_bytes=200, keep=2)
            for i in range(10):
                w.write({"i": i, "pad": "x" * 50})
            rotated = log.with_suffix(".jsonl.1")
            self.assertTrue(rotated.exists())
            last = json.loads(log.read_text().splitlines()[-1])
            self.assertEqual(last["i"], 9)


if __name__ == "__main__":
    unittest.main()
