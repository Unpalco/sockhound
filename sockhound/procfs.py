"""Read active sockets from /proc/net/{tcp,udp,tcp6,udp6} and map each
socket inode back to its owning process via /proc/<pid>/fd/*.

Format reference (kernel, net/tcp.c / net/udp.c): each data line is

    sl  local_address rem_address st tx_queue:rx_queue tr:tm->when
    retrnsmt   uid timeout inode ref pointer drops ...

so after whitespace splitting: local=[1], remote=[2], state=[3],
uid=[7], inode=[9] (tx_queue:rx_queue and tr:tm->when are single
tokens).  IPv4 addresses are little-endian hex words
(``0100007F`` == 127.0.0.1); IPv6 is four little-endian 32-bit words.

Permission note: mapping *other* users' sockets requires CAP_SYS_PTRACE
(or root).  Without it those connections are still reported, with
``pid``/``exe`` left unknown -- see the systemd unit in contrib/.
"""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path

TCP_STATES = {
    "01": "ESTABLISHED",
    "02": "SYN_SENT",
    "03": "SYN_RECV",
    "04": "FIN_WAIT1",
    "05": "FIN_WAIT2",
    "06": "TIME_WAIT",
    "07": "CLOSE",
    "08": "CLOSE_WAIT",
    "09": "LAST_ACK",
    "0A": "LISTEN",
    "0B": "CLOSING",
}

# TCP states that represent an outbound dial we care about.  LISTEN and
# TIME_WAIT etc. are passive/leftover and would only add noise.
OUTBOUND_TCP_STATES = frozenset({"01", "02"})

PROC_NET_FILES = {
    ("tcp", 4): "tcp",
    ("udp", 4): "udp",
    ("tcp", 6): "tcp6",
    ("udp", 6): "udp6",
}


def decode_ipv4(hex_ip: str) -> ipaddress.IPv4Address:
    raw = bytes.fromhex(hex_ip)
    if len(raw) != 4:
        raise ValueError(f"bad ipv4 hex: {hex_ip!r}")
    return ipaddress.IPv4Address(raw[::-1])


def decode_ipv6(hex_ip: str) -> ipaddress.IPv6Address:
    raw = bytes.fromhex(hex_ip)
    if len(raw) != 16:
        raise ValueError(f"bad ipv6 hex: {hex_ip!r}")
    # four 32-bit words, each stored little-endian
    fixed = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
    return ipaddress.IPv6Address(fixed)


def format_ipv6(addr: ipaddress.IPv6Address) -> str:
    """Dotted form for v4-mapped addresses (::ffff:10.12.0.84)."""
    if addr.ipv4_mapped:
        return f"::ffff:{addr.ipv4_mapped}"
    return str(addr)


def decode_address(field: str, family: int) -> tuple[str, int]:
    hex_ip, _, hex_port = field.partition(":")
    port = int(hex_port, 16)
    ip = decode_ipv4(hex_ip) if family == 4 else decode_ipv6(hex_ip)
    return (str(ip) if family == 4 else format_ipv6(ip)), port


def unwrap_mapped(ip: str) -> str:
    """``::ffff:1.2.3.4`` -> ``1.2.3.4`` (for CIDR policy matching/display)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        return str(addr.ipv4_mapped)
    return ip


@dataclass
class Connection:
    proto: str  # "tcp" | "udp"
    family: int  # 4 | 6
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str  # TCP state name, or "CONNECTED"/"UNCONNECTED" for UDP
    state_code: str
    uid: int | None = None
    inode: int | None = None
    # filled in by process mapping:
    pid: int | None = None
    exe: str | None = None
    cmdline: list[str] = field(default_factory=list)
    ppid: int | None = None
    user: str | None = None

    @property
    def key(self) -> tuple:
        return (
            self.proto,
            self.local_ip,
            self.local_port,
            self.remote_ip,
            self.remote_port,
        )

    @property
    def identity(self) -> tuple:
        """Stable identity for dedupe of 'same binary dialing same place'."""
        who = self.exe or (f"pid:{self.pid}" if self.pid else f"uid:{self.uid}")
        return (who, self.proto, self.remote_ip, self.remote_port)

    def to_dict(self) -> dict:
        return {
            "proto": self.proto,
            "family": self.family,
            "local_ip": self.local_ip,
            "local_port": self.local_port,
            "remote_ip": self.remote_ip,
            "remote_port": self.remote_port,
            "state": self.state,
            "uid": self.uid,
            "inode": self.inode,
            "pid": self.pid,
            "exe": self.exe,
            "cmdline": self.cmdline,
            "ppid": self.ppid,
            "user": self.user,
        }


def parse_proc_net(text: str, proto: str, family: int) -> list[Connection]:
    """Parse the contents of one /proc/net/{tcp,udp,tcp6,udp6} file."""
    out: list[Connection] = []
    lines = text.splitlines()
    for line in lines[1:]:  # skip header
        parts = line.split()
        if len(parts) < 10:
            continue
        try:
            local_ip, local_port = decode_address(parts[1], family)
            remote_ip, remote_port = decode_address(parts[2], family)
            uid = int(parts[7])
            inode = int(parts[9])
        except (ValueError, IndexError):
            continue
        state_code = parts[3].upper()
        if proto == "tcp" and state_code not in OUTBOUND_TCP_STATES:
            continue
        # UDP: state 07 is the norm; a dial is a socket with a remote peer.
        if proto == "udp" and remote_port == 0:
            continue
        if remote_ip in ("0.0.0.0", "::"):
            continue  # listening / unconnected
        out.append(
            Connection(
                proto=proto,
                family=family,
                local_ip=local_ip,
                local_port=local_port,
                remote_ip=remote_ip,
                remote_port=remote_port,
                state=(
                    TCP_STATES.get(state_code, state_code)
                    if proto == "tcp"
                    else "CONNECTED"
                ),
                state_code=state_code,
                uid=uid,
                inode=inode,
            )
        )
    return out


def read_proc_net(proc_root: Path = Path("/proc")) -> list[Connection]:
    conns: list[Connection] = []
    net = proc_root / "net"
    for (proto, family), name in PROC_NET_FILES.items():
        try:
            text = (net / name).read_text(errors="replace")
        except OSError:
            continue
        conns.extend(parse_proc_net(text, proto, family))
    return conns


# --------------------------------------------------------------------------
# process mapping
# --------------------------------------------------------------------------

def build_inode_to_pid(proc_root: Path = Path("/proc")) -> dict[int, int]:
    """Map socket inode -> pid by scanning /proc/<pid>/fd/* symlinks."""
    mapping: dict[int, int] = {}
    try:
        entries = list(proc_root.iterdir())
    except OSError:
        return mapping
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        fd_dir = entry / "fd"
        try:
            fds = list(fd_dir.iterdir())
        except OSError:
            continue  # process exited, or owned by another user
        for fd in fds:
            try:
                target = os.readlink(fd)
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                try:
                    inode = int(target[len("socket:[") : -1])
                except ValueError:
                    continue
                mapping.setdefault(inode, pid)
    return mapping


@dataclass
class PidInfo:
    pid: int
    exe: str | None = None
    cmdline: list[str] = field(default_factory=list)
    ppid: int | None = None
    uid: int | None = None
    cwd: str | None = None
    starttime_ticks: int | None = None


def read_pid_info(pid: int, proc_root: Path = Path("/proc")) -> PidInfo:
    base = proc_root / str(pid)
    info = PidInfo(pid=pid)
    try:
        info.exe = os.readlink(base / "exe")
    except OSError:
        info.exe = None
    try:
        raw = (base / "cmdline").read_bytes()
        info.cmdline = [p.decode(errors="replace") for p in raw.split(b"\0") if p]
    except OSError:
        pass
    try:
        info.cwd = os.readlink(base / "cwd")
    except OSError:
        pass
    try:
        for line in (base / "status").read_text(errors="replace").splitlines():
            if line.startswith("PPid:"):
                info.ppid = int(line.split()[1])
            elif line.startswith("Uid:"):
                info.uid = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        pass
    try:
        stat = (base / "stat").read_text(errors="replace")
        # comm is in parens and may contain spaces: fields after last ')'
        tail = stat[stat.rindex(")") + 2 :].split()
        # tail[0]=state (field3); starttime is field22 -> tail[19]
        info.starttime_ticks = int(tail[19])
    except (OSError, ValueError, IndexError):
        pass
    return info


def list_fds(pid: int, proc_root: Path = Path("/proc")) -> list[dict]:
    """Enumerate open file descriptors for *pid* (best effort)."""
    fd_dir = proc_root / str(pid) / "fd"
    out: list[dict] = []
    try:
        entries = sorted(fd_dir.iterdir(), key=lambda p: int(p.name) if p.name.isdigit() else 0)
    except OSError:
        return out
    for fd in entries:
        try:
            fdno = int(fd.name)
        except ValueError:
            continue
        try:
            target = os.readlink(fd)
        except OSError:
            target = ""
        kind = "file"
        inode = None
        if target.startswith("socket:["):
            kind = "socket"
            try:
                inode = int(target[len("socket:[") : -1])
            except ValueError:
                pass
        elif target.startswith("pipe:["):
            kind = "pipe"
        elif target.startswith("anon_inode:"):
            kind = "anon_inode"
        out.append({"fd": fdno, "kind": kind, "target": target, "inode": inode})
    return out


def collect_connections(
    *,
    track_ipv4: bool = True,
    track_ipv6: bool = True,
    track_udp: bool = True,
    ignore_loopback: bool = True,
    ignore_link_local: bool = True,
    capture_cmdline: bool = True,
    capture_parent_pid: bool = True,
    proc_root: Path = Path("/proc"),
) -> list[Connection]:
    """One snapshot: outbound sockets enriched with owning-process info."""
    conns = read_proc_net(proc_root)
    inode_to_pid = build_inode_to_pid(proc_root)
    pid_cache: dict[int, PidInfo] = {}

    kept: list[Connection] = []
    for c in conns:
        if c.family == 4 and not track_ipv4:
            continue
        if c.family == 6 and not track_ipv6:
            continue
        if c.proto == "udp" and not track_udp:
            continue
        remote = unwrap_mapped(c.remote_ip)
        if ignore_loopback and ipaddress.ip_address(remote).is_loopback:
            continue
        if ignore_link_local and ipaddress.ip_address(remote).is_link_local:
            continue
        if c.inode is not None:
            pid = inode_to_pid.get(c.inode)
            if pid is not None:
                if pid not in pid_cache:
                    pid_cache[pid] = read_pid_info(pid, proc_root)
                info = pid_cache[pid]
                c.pid = pid
                c.exe = info.exe
                if capture_cmdline:
                    c.cmdline = info.cmdline
                if capture_parent_pid:
                    c.ppid = info.ppid
                if info.uid is not None:
                    c.uid = info.uid
        kept.append(c)
    kept.sort(key=lambda c: (c.proto, c.remote_ip, c.remote_port, c.pid or 0))
    return kept
