"""One-key binary inspection: SHA-256 of the executable + open FDs.

Used by ``sockhound inspect`` and by the interactive watcher's ``i``
key.  Hashing is streamed in 1 MiB chunks so large binaries are fine.
"""

from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path

from .procfs import Connection, list_fds, read_pid_info


def sha256_of(path: str | Path) -> str | None:
    """SHA-256 hex digest of *path*, or None if unreadable."""
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                h.update(chunk)
    except OSError:
        return None
    return h.hexdigest()


def _start_time_iso(pid_info, proc_root: Path) -> str | None:
    if pid_info.starttime_ticks is None:
        return None
    try:
        hz = os.sysconf("SC_CLK_TCK")
        btime = None
        for line in (proc_root / "stat").read_text().splitlines():
            if line.startswith("btime "):
                btime = int(line.split()[1])
                break
        if btime is None:
            return None
    except (OSError, ValueError, IndexError):
        return None
    epoch = btime + pid_info.starttime_ticks / hz
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch))


def inspect_pid(pid: int, *, proc_root: Path = Path("/proc"),
                connections: list[Connection] | None = None) -> dict:
    """Full inspection report for *pid* as a JSON-serialisable dict."""
    info = read_pid_info(pid, proc_root)
    by_inode = {c.inode: c for c in (connections or []) if c.inode is not None}
    fds = []
    for entry in list_fds(pid, proc_root):
        row = dict(entry)
        conn = by_inode.get(entry.get("inode")) if entry.get("inode") else None
        if conn is not None:
            row["remote"] = f"{conn.remote_ip}:{conn.remote_port}"
            row["proto"] = conn.proto
            row["state"] = conn.state
        fds.append(row)
    parent = read_pid_info(info.ppid, proc_root) if info.ppid else None
    return {
        "pid": pid,
        "exe": info.exe,
        "exe_exists": bool(info.exe and Path(info.exe).exists()),
        "sha256": sha256_of(info.exe) if info.exe else None,
        "cmdline": info.cmdline,
        "cwd": info.cwd,
        "ppid": info.ppid,
        "parent_exe": parent.exe if parent else None,
        "parent_cmdline": parent.cmdline if parent else [],
        "uid": info.uid,
        "started_at": _start_time_iso(info, proc_root),
        "fds": fds,
    }


def inspect_exe(path: str | Path) -> dict:
    """Inspection report for a binary path (no live process)."""
    p = Path(path)
    st = None
    try:
        st = p.stat()
    except OSError:
        pass
    return {
        "path": str(p),
        "exists": st is not None,
        "size": st.st_size if st else None,
        "sha256": sha256_of(p) if st else None,
    }


def format_inspect(report: dict, *, pid_mode: bool = True) -> str:
    lines: list[str] = []
    if pid_mode:
        lines.append(f"pid={report['pid']}  exe={report.get('exe') or '(unknown)'}")
        if report.get("sha256"):
            lines.append(f"  sha256: {report['sha256']}")
        elif report.get("exe"):
            lines.append("  sha256: <unreadable — permission?")
        cmd = report.get("cmdline") or []
        if cmd:
            lines.append("  cmdline: " + " ".join(cmd))
        if report.get("ppid"):
            lines.append(
                f"  ppid: {report['ppid']} ({report.get('parent_exe') or '?'})"
            )
        if report.get("started_at"):
            lines.append(f"  started: {report['started_at']}")
        if report.get("cwd"):
            lines.append(f"  cwd: {report['cwd']}")
        fds = report.get("fds") or []
        lines.append(f"  open fds: {len(fds)}")
        for row in fds:
            extra = ""
            if row.get("remote"):
                extra = f" -> {row['remote']} [{row.get('proto')}/{row.get('state')}]"
            lines.append(f"    fd {row['fd']:>3}  {row['kind']:<10} {row['target']}{extra}")
    else:
        lines.append(f"path: {report['path']}")
        lines.append(f"  exists: {report['exists']}")
        if report.get("size") is not None:
            lines.append(f"  size: {report['size']} bytes")
        lines.append(f"  sha256: {report.get('sha256') or '<unreadable>'}")
    return "\n".join(lines)
