"""The polling watchdog loop.

Each tick: snapshot outbound sockets from /proc, enrich with process
info, diff against the previous tick.  A key that appears for the
first time is a *new outbound dial* and goes through policy
evaluation.  Repeated dials by the same binary to the same place
inside ``dedupe_window_sec`` are suppressed.

The connection source, resolver, emitter and clock are injectable,
which is what the test-suite (and ``--duration`` smoke runs) use.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .config import Config
from .policy import Policy
from .procfs import Connection, collect_connections


def _ts() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_event(conn: Connection, verdict, resolution: dict, *, learn: bool) -> dict:
    return {
        "timestamp": _ts(),
        "type": "outbound_connection",
        "severity": verdict.severity,
        "allowed": verdict.allowed,
        "learn": learn,
        "reasons": verdict.reasons,
        "watch_rules": verdict.watch_rules,
        "connection": {
            "proto": conn.proto,
            "family": conn.family,
            "local_ip": conn.local_ip,
            "local_port": conn.local_port,
            "remote_ip": conn.remote_ip,
            "remote_port": conn.remote_port,
            "state": conn.state,
        },
        "process": {
            "pid": conn.pid,
            "exe": conn.exe,
            "cmdline": conn.cmdline,
            "ppid": conn.ppid,
            "uid": conn.uid,
            "user": conn.user,
        },
        "resolution": resolution,
    }


class Watchdog:
    def __init__(
        self,
        cfg: Config,
        *,
        policy: Policy,
        resolver=None,
        emitter=None,
        source: Callable[[], list[Connection]] | None = None,
        on_event: Callable[[dict, Connection], None] | None = None,
        clock: Callable[[], float] = time.monotonic,
        alert_existing: bool = False,
        proc_root: Path = Path("/proc"),
    ):
        self.cfg = cfg
        self.policy = policy
        self.resolver = resolver
        self.emitter = emitter
        self.on_event = on_event
        self.clock = clock
        self.alert_existing = alert_existing
        self._source = source or (lambda: collect_connections(
            track_ipv4=cfg.track_ipv4,
            track_ipv6=cfg.track_ipv6,
            track_udp=cfg.track_udp,
            ignore_loopback=cfg.ignore_loopback,
            ignore_link_local=cfg.ignore_link_local,
            capture_cmdline=cfg.capture_cmdline,
            capture_parent_pid=cfg.capture_parent_pid,
            proc_root=proc_root,
        ))
        self.active: dict[tuple, Connection] = {}
        self.seen_exes: set[str] = set()
        self._last_alert: dict[tuple, float] = {}
        self._started = False
        self.last_event: tuple[dict, Connection] | None = None
        self.paused = False

    # -- one tick ---------------------------------------------------------
    def poll_once(self) -> list[dict]:
        events: list[dict] = []
        current_list = self._source()
        # user resolution is cheap + cached; do it for every new conn
        current = {c.key: c for c in current_list}
        is_first = not self._started
        new_keys = [k for k in current if k not in self.active]
        if is_first:
            self._started = True
            if not self.alert_existing:
                # binaries already dialing at startup are "known" for the
                # new-binary check; with --alert-existing they are judged
                # against the baseline like everything else.
                for c in current.values():
                    if c.exe:
                        self.seen_exes.add(c.exe)
                new_keys = []

        for key in new_keys:
            conn = current[key]
            if self.resolver is not None:
                resolution = self.resolver.resolve_connection(conn)
            else:
                resolution = {"hostname": None, "asn": None}
            verdict = self.policy.evaluate(
                conn,
                hostname=resolution.get("hostname"),
                reverse_dns_enabled=self.cfg.reverse_dns,
                seen_exes=self.seen_exes,
            )
            if conn.exe:
                self.seen_exes.add(conn.exe)
            if self.policy.learn and conn.exe:
                changed = False
                if self.policy.baseline is not None:
                    changed = self.policy.baseline.learn(
                        conn.exe, port=conn.remote_port, remote=conn.remote_ip
                    )
                if changed and self.policy.baseline is not None:
                    try:
                        self.policy.baseline.save()
                    except OSError:
                        pass
            emit = verdict.should_alert or self.cfg.mode == "observe"
            if emit:
                now = self.clock()
                last = self._last_alert.get(conn.identity)
                window = self.cfg.dedupe_window_sec
                if last is not None and window and (now - last) < window:
                    continue
                self._last_alert[conn.identity] = now
                event = build_event(conn, verdict, resolution, learn=self.policy.learn)
                events.append(event)
                self.last_event = (event, conn)
                if self.emitter is not None:
                    self.emitter.emit(event)
                if self.on_event is not None:
                    self.on_event(event, conn)
        self.active = current
        return events

    # -- loop ---------------------------------------------------------------
    def run(
        self,
        *,
        max_polls: int | None = None,
        duration_sec: float | None = None,
        key_handler: Callable[[str], bool] | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> int:
        """Poll until stopped. Returns number of polls performed.

        ``key_handler`` (interactive mode) is called with any keypress
        each tick; returning False stops the loop.
        """
        interval = self.cfg.poll_interval_ms / 1000.0
        start = self.clock()
        polls = 0
        try:
            while True:
                if key_handler is not None:
                    action = key_handler()
                    if action is False:
                        break
                if not self.paused:
                    self.poll_once()
                    polls += 1
                if max_polls is not None and polls >= max_polls:
                    break
                if duration_sec is not None and (self.clock() - start) >= duration_sec:
                    break
                sleeper(interval)
                if duration_sec is not None and (self.clock() - start) >= duration_sec:
                    break
        except KeyboardInterrupt:
            pass
        return polls
