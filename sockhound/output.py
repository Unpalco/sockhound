"""Event sinks: colour-coded text for humans, JSONL for machines.

Text goes to stdout (unless disabled), JSON lines always go to the
log file.  Log rotation is size-based: ``<log>.1`` .. ``<log>.N``.
Colour is disabled automatically when stdout is not a TTY, when
``NO_COLOR`` is set, or with ``--no-color``.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# severity -> ANSI colour (bold variants for the loud ones)
SEVERITY_COLORS = {
    "critical": "\033[1;31m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[32m",
}
RESET = "\033[0m"
BOLD = "\033[1m"


def use_color(stream=None, *, enabled: bool = True) -> bool:
    if not enabled or os.environ.get("NO_COLOR"):
        return False
    stream = stream if stream is not None else sys.stdout
    try:
        return bool(stream.isatty())
    except Exception:
        return False


def _endpoint(conn: dict) -> str:
    return f"{conn.get('remote_ip')}:{conn.get('remote_port')}"


def format_text(event: dict, *, color: bool = False) -> str:
    sev = event.get("severity", "info")
    label = "ALERT" if sev not in ("info",) else "event"
    when = event.get("timestamp", "")[11:19] if event.get("timestamp") else ""
    conn = event.get("connection", {})
    proc = event.get("process", {})
    res = event.get("resolution", {})
    head = f"{when} {label}[{sev}]".strip()
    exe = proc.get("exe") or "(unknown-owner)"
    pid = proc.get("pid")
    who = f"pid={pid} exe={exe}" if pid else f"exe={exe}"
    dest = _endpoint(conn)
    host = res.get("hostname")
    asn = res.get("asn")
    suffix = ""
    if host:
        suffix += f" ({host}"
        if asn:
            suffix += f" AS{asn.get('asn')}"
        suffix += ")"
    elif asn:
        suffix += f" (AS{asn.get('asn')} {asn.get('name', '')})".replace("  ", " ")
    cmd = proc.get("cmdline") or []
    cmd_s = (" " + " ".join(cmd[:6])) if cmd else ""
    line = (
        f"{head} {conn.get('proto')} {who} -> {dest}{suffix} "
        f"reasons={','.join(event.get('reasons') or ['-'])}{cmd_s}"
    )
    if color:
        c = SEVERITY_COLORS.get(sev, "")
        return f"{c}{BOLD if sev in ('critical', 'high') else ''}{line}{RESET}"
    return line


def format_snapshot_row(conn: dict, *, color: bool = False) -> str:
    exe = conn.get("exe") or "(unknown)"
    pid = conn.get("pid")
    return (
        f"{conn.get('proto')} pid={pid} exe={exe} "
        f"-> {conn.get('remote_ip')}:{conn.get('remote_port')} "
        f"[{conn.get('state')}]"
    )


class RotatingJsonlWriter:
    def __init__(self, path: str | Path, *, max_mb: int = 50, keep: int = 5,
                 max_bytes: int | None = None):
        self.path = Path(path)
        self.max_bytes = (
            max(0, max_bytes) if max_bytes is not None
            else max(0, max_mb) * 1024 * 1024
        )
        self.keep = max(0, keep)

    def _rotate(self) -> None:
        if self.keep == 0:
            self.path.unlink(missing_ok=True)
            return
        for i in range(self.keep - 1, 0, -1):
            src = self.path.with_suffix(self.path.suffix + f".{i}")
            dst = self.path.with_suffix(self.path.suffix + f".{i + 1}")
            if src.exists():
                src.replace(dst)
        self.path.replace(self.path.with_suffix(self.path.suffix + ".1"))

    def write(self, event: dict) -> None:
        line = json.dumps(event, separators=(",", ":"), sort_keys=True)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if (
                self.max_bytes
                and self.path.exists()
                and self.path.stat().st_size + len(line) + 1 > self.max_bytes
            ):
                self._rotate()
            with open(self.path, "a") as fh:
                fh.write(line + "\n")
        except OSError:
            pass  # logging must never crash the watchdog


class Emitter:
    """Fan-out: text/json to stdout per config + JSONL to log file."""

    def __init__(
        self,
        *,
        fmt: str = "text",
        stdout: bool = True,
        log_file: str | None = None,
        rotate_max_mb: int = 50,
        rotate_keep: int = 5,
        color: bool | None = None,
        stream=None,
    ):
        self.fmt = fmt
        self.stdout_enabled = stdout
        self.stream = stream if stream is not None else sys.stdout
        self.color = use_color(self.stream) if color is None else color
        self.writer = (
            RotatingJsonlWriter(log_file, max_mb=rotate_max_mb, keep=rotate_keep)
            if log_file
            else None
        )

    def emit(self, event: dict) -> None:
        if self.stdout_enabled:
            if self.fmt == "json":
                print(json.dumps(event, separators=(",", ":"), sort_keys=True),
                      file=self.stream, flush=True)
            else:
                print(format_text(event, color=self.color),
                      file=self.stream, flush=True)
        if self.writer is not None:
            self.writer.write(event)
