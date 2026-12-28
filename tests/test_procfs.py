import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sockhound.procfs import (  # noqa: E402
    collect_connections,
    decode_ipv4,
    decode_ipv6,
    format_ipv6,
    parse_proc_net,
    unwrap_mapped,
)

HDR = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode"
# Captured live: uid is token 7, inode token 9 (regression: indices 9/11
# silently dropped every line via ValueError on the pointer field).
ESTABLISHED = (
    " 116: 1500FEA9:D29C B05BCA30:01BB 01 00000000:00000000 00:00000000 "
    "00000000  1001        0 3007 1 00000000f3ae81ab 20 0 0 10 -1"
)
LISTENING = (
    "   0: 00000000:006F 00000000:0000 0A 00000000:00000000 00:00000000 "
    "00000000     0        0 422 1 000000003ce51cf2 100 0 0 10 0"
)
TIME_WAIT = (
    "  20: 1500FEA9:EB06 D09BC2AC:01BB 06 00000000:00000000 03:000012E1 "
    "00000000     0        0 0 3 000000002cc1299f"
)
LOOPBACK = (
    "  39: 0100007F:8D98 0101007F:8ECF 01 00000000:00000000 00:00000000 "
    "00000000  1001        0 9999 1 00000000deadbeef 20 0 0 10 -1"
)


class TestDecode(unittest.TestCase):
    def test_ipv4_little_endian(self):
        self.assertEqual(str(decode_ipv4("0100007F")), "127.0.0.1")
        self.assertEqual(str(decode_ipv4("B05BCA30")), "48.202.91.176")
        self.assertEqual(str(decode_ipv4("1500FEA9")), "169.254.0.21")

    def test_ipv6_words(self):
        addr = decode_ipv6("0000000000000000FFFF00001500FEA9")
        self.assertEqual(format_ipv6(addr), "::ffff:169.254.0.21")
        self.assertEqual(unwrap_mapped(format_ipv6(addr)), "169.254.0.21")
        # ::1 in /proc hex: last word stored little-endian (01 00 00 00)
        self.assertEqual(str(decode_ipv6("00000000000000000000000001000000")), "::1")


class TestParse(unittest.TestCase):
    def test_established(self):
        conns = parse_proc_net(HDR + "\n" + ESTABLISHED, "tcp", 4)
        self.assertEqual(len(conns), 1)
        c = conns[0]
        self.assertEqual((c.remote_ip, c.remote_port), ("48.202.91.176", 443))
        self.assertEqual((c.local_ip, c.local_port), ("169.254.0.21", 0xD29C))
        self.assertEqual((c.state, c.uid, c.inode), ("ESTABLISHED", 1001, 3007))

    def test_listen_and_timewait_excluded(self):
        text = HDR + "\n" + LISTENING + "\n" + TIME_WAIT
        self.assertEqual(parse_proc_net(text, "tcp", 4), [])

    def test_udp_connected_only(self):
        udp_hdr = HDR
        connected = (
            "  10: 00000000:0035 08080808:0035 07 00000000:00000000 00:00000000 "
            "00000000     0        0 777 2 00000000aaaa 0"
        )
        unconnected = (
            "  11: 00000000:0143 00000000:0000 07 00000000:00000000 00:00000000 "
            "00000000     0        0 778 2 00000000bbbb 0"
        )
        conns = parse_proc_net(udp_hdr + "\n" + connected + "\n" + unconnected, "udp", 4)
        self.assertEqual(
            [(c.remote_ip, c.remote_port, c.state) for c in conns],
            [("8.8.8.8", 53, "CONNECTED")],
        )


class TestCollectFakeProc(unittest.TestCase):
    def _make_tree(self, root: Path):
        (root / "net").mkdir(parents=True)
        (root / "net" / "tcp").write_text(HDR + "\n" + ESTABLISHED + "\n" + LOOPBACK)
        (root / "net" / "udp").write_text(HDR)
        (root / "net" / "tcp6").write_text(HDR)
        (root / "net" / "udp6").write_text(HDR)
        fakebin = root / "fakebin"
        fakebin.write_bytes(b"#!/bin/fake\n")
        pid_dir = root / "1581"
        (pid_dir / "fd").mkdir(parents=True)
        os.symlink("socket:[3007]", pid_dir / "fd" / "3")
        os.symlink(str(fakebin), pid_dir / "exe")
        (pid_dir / "cmdline").write_bytes(b"/usr/bin/curl\x00-O\x00https://example.com\x00")
        (pid_dir / "status").write_text("Name:\tcurl\nPPid:\t42\nUid:\t1001\t1001\t1001\t1001\n")
        (pid_dir / "stat").write_text("1581 (curl) S 42 " + "0 " * 18 + "12345 0")

    def test_inode_maps_to_process(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_tree(root)
            conns = collect_connections(proc_root=root)
            # loopback filtered by default
            self.assertEqual(len(conns), 1)
            c = conns[0]
            self.assertEqual(c.pid, 1581)
            self.assertEqual(c.exe, str(root / "fakebin"))
            self.assertEqual(c.cmdline, ["/usr/bin/curl", "-O", "https://example.com"])
            self.assertEqual((c.ppid, c.uid), (42, 1001))

    def test_loopback_kept_when_not_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            self._make_tree(root)
            conns = collect_connections(proc_root=root, ignore_loopback=False)
            self.assertEqual(len(conns), 2)


if __name__ == "__main__":
    unittest.main()
