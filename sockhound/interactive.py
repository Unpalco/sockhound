"""One-key interactive inspection for the watcher.

When stdout/stdin is a TTY the watcher collects single keypresses
without blocking the poll loop:

    i  inspect last alerted connection's process (SHA-256 + open fds)
    a  allowlist: add last alerted binary+port to baseline.json
    p  pause / resume polling
    q  quit
    ?  help

On a non-TTY it is a no-op (returns None) -- piping stays clean.
"""

from __future__ import annotations

import select
import sys

from .inspect import format_inspect, inspect_pid
from .procfs import collect_connections

HELP = "keys: i=inspect  a=allowlist-add  p=pause  q=quit  ?=help"


class Interactive:
    def __init__(self, watchdog, *, baseline=None, out=None):
        self.watchdog = watchdog
        self.baseline = baseline
        self.out = out if out is not None else sys.stdout
        self.enabled = False
        self._old_termios = None
        self._fd = None

    # -- terminal setup ---------------------------------------------------
    def start(self) -> bool:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            return False
        try:
            import termios
            import tty

            self._fd = sys.stdin.fileno()
            self._old_termios = termios.tcgetattr(self._fd)
            tty.setcbreak(self._fd)
            self.enabled = True
            print(f"\r[Hound] interactive: {HELP}", file=self.out, flush=True)
            return True
        except Exception:
            self.enabled = False
            self._restore()
            return False

    def _restore(self) -> None:
        if self._old_termios is not None and self._fd is not None:
            try:
                import termios

                termios.tcsetattr(self._fd, termios.TCSADRAIN, self._old_termios)
            except Exception:
                pass
            self._old_termios = None

    def close(self) -> None:
        self._restore()

    # -- per-tick key handling (called from Watchdog.run) ------------------
    def __call__(self) -> bool:
        """Return False when the user asked to quit."""
        if not self.enabled:
            return True
        try:
            ready, _, _ = select.select([self._fd], [], [], 0)
        except (ValueError, OSError):
            return True
        if not ready:
            return True
        try:
            key = sys.stdin.read(1)
        except Exception:
            return True
        if not key:
            return True
        if key in ("q", "Q", "\x03"):  # q or Ctrl-C in cbreak mode
            print("\r[Hound] quitting", file=self.out, flush=True)
            return False
        if key == "p":
            self.watchdog.paused = not self.watchdog.paused
            state = "paused" if self.watchdog.paused else "resumed"
            print(f"\r[Hound] polling {state}", file=self.out, flush=True)
        elif key == "?":
            print(f"\r[Hound] {HELP}", file=self.out, flush=True)
        elif key == "i":
            self._inspect_last()
        elif key == "a":
            self._allowlist_last()
        return True

    # -- actions -------------------------------------------------------------
    def _target(self):
        if self.watchdog.last_event is not None:
            return self.watchdog.last_event[1]
        conns = collect_connections()
        return conns[0] if conns else None

    def _inspect_last(self) -> None:
        conn = self._target()
        if conn is None or conn.pid is None:
            print("\r[Hound] inspect: no known process to inspect", file=self.out, flush=True)
            return
        report = inspect_pid(conn.pid, connections=list(self.watchdog.active.values()))
        print("\r" + format_inspect(report).replace("\n", "\n"), file=self.out, flush=True)

    def _allowlist_last(self) -> None:
        if self.watchdog.last_event is None:
            print("\r[Hound] allowlist: no alert yet to bless", file=self.out, flush=True)
            return
        _event, conn = self.watchdog.last_event
        if not conn.exe or self.baseline is None:
            print("\r[Hound] allowlist: no baseline configured / unknown exe", file=self.out, flush=True)
            return
        self.baseline.learn(conn.exe, port=conn.remote_port, remote=conn.remote_ip)
        try:
            self.baseline.save()
            print(f"\r[Hound] allowlisted {conn.exe} port {conn.remote_port} "
                  f"-> {self.baseline.path}", file=self.out, flush=True)
        except OSError as exc:
            print(f"\r[Hound] allowlist save failed: {exc}", file=self.out, flush=True)
