"""Command-line interface.

    sockhound                     # = watch
    sockhound watch [options]
    sockhound list [--json]
    sockhound inspect PID | --exe PATH [--json]
    sockhound baseline show|add|remove ...

Global-ish flags (--config, --no-color, --format) are accepted both
before and after the subcommand for convenience.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__
from .backend import BackendUnavailable, ebpf_available, select_backend
from .baseline import Baseline
from .config import ConfigError, load_config
from .inspect import format_inspect, inspect_exe, inspect_pid
from .interactive import Interactive
from .output import Emitter, format_snapshot_row, use_color
from .policy import Policy
from .procfs import collect_connections
from .resolver import Resolver
from .watchdog import Watchdog

COMMANDS = ("watch", "list", "inspect", "baseline")


def _add_common(p: argparse.ArgumentParser, *, suppress: bool = False) -> None:
    # Subparsers must not clobber values already parsed at the top level
    # (e.g. `sockhound --config X baseline add ...`), hence SUPPRESS.
    default = argparse.SUPPRESS if suppress else None
    p.add_argument("--config", default=default, help="path to sockhound.toml")
    p.add_argument("--no-color", action="store_true",
                   default=argparse.SUPPRESS if suppress else False,
                   help="disable ANSI colour")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sockhound",
        description="Live outbound connection watchdog: flags unusual egress in real time.",
    )
    parser.add_argument("--version", action="version", version=f"sockhound {__version__}")
    _add_common(parser)
    sub = parser.add_subparsers(dest="command")

    w = sub.add_parser("watch", help="watch outbound connections live (default)")
    _add_common(w, suppress=True)
    w.add_argument("--interval", type=int, default=None, help="poll interval ms (overrides config)")
    w.add_argument("--duration", type=float, default=None, help="stop after N seconds")
    w.add_argument("--once", action="store_true", help="single poll, print/alert, exit")
    w.add_argument("--max-polls", type=int, default=None, help="stop after N polls")
    w.add_argument("--learn", action="store_true", help="record every dial into baseline.json")
    w.add_argument("--alert-existing", action="store_true",
                   help="also alert on connections already open at startup")
    w.add_argument("--observe", action="store_true", help="log every new dial (overrides mode)")
    w.add_argument("--format", choices=["text", "json"], default=None)
    w.add_argument("--no-interactive", action="store_true",
                   help="disable one-key interactive mode even on a TTY")
    w.add_argument("--log-file", default=None, help="JSONL event log path (overrides config)")

    l = sub.add_parser("list", help="snapshot current outbound connections once")
    _add_common(l, suppress=True)
    l.add_argument("--json", action="store_true", help="emit JSON")
    l.add_argument("--no-resolve", action="store_true", help="skip reverse DNS")

    i = sub.add_parser("inspect", help="inspect a PID's binary SHA-256 + open fds")
    _add_common(i, suppress=True)
    i.add_argument("pid", nargs="?", type=int, help="process id")
    i.add_argument("--exe", default=None, help="inspect a binary path instead of a PID")
    i.add_argument("--json", action="store_true", help="emit JSON")

    b = sub.add_parser("baseline", help="manage the baseline.json allowlist")
    _add_common(b, suppress=True)
    bsub = b.add_subparsers(dest="baseline_action")
    bs = bsub.add_parser("show", help="print the baseline")
    bs.add_argument("--json", action="store_true", help="emit JSON")
    ba = bsub.add_parser("add", help="bless a binary (optionally a port)")
    ba.add_argument("--process", required=True)
    ba.add_argument("--port", type=int, default=None)
    ba.add_argument("--remote", default=None)
    br = bsub.add_parser("remove", help="remove a binary from the baseline")
    br.add_argument("--process", required=True)
    return parser


def _load(args):
    return load_config(getattr(args, "config", None))


def _snapshot(cfg, *, no_resolve: bool = False):
    conns = collect_connections(
        track_ipv4=cfg.track_ipv4,
        track_ipv6=cfg.track_ipv6,
        track_udp=cfg.track_udp,
        ignore_loopback=cfg.ignore_loopback,
        ignore_link_local=cfg.ignore_link_local,
        capture_cmdline=cfg.capture_cmdline,
        capture_parent_pid=cfg.capture_parent_pid,
    )
    resolver = None
    if not no_resolve and cfg.reverse_dns:
        resolver = Resolver(
            reverse_dns=True,
            dns_timeout_ms=cfg.dns_timeout_ms,
            cache_ttl_sec=cfg.cache_ttl_sec,
            resolve_uid_to_user=cfg.resolve_uid_to_user,
            resolve_asn=cfg.resolve_asn,
        )
    rows = []
    for c in conns:
        _res = resolver.resolve_connection(c) if resolver else {"hostname": None, "asn": None}
        row = c.to_dict()
        row["resolution"] = _res
        rows.append(row)
    if resolver:
        resolver.shutdown()
    return rows


def cmd_list(args) -> int:
    cfg = _load(args)
    rows = _snapshot(cfg, no_resolve=args.no_resolve)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        color = use_color(enabled=not args.no_color)
        if not rows:
            print("no outbound connections (after filters)")
        for row in rows:
            print(format_snapshot_row(row, color=color))
    return 0


def cmd_inspect(args) -> int:
    if args.exe:
        report = inspect_exe(args.exe)
        print(json.dumps(report, indent=2) if args.json else format_inspect(report, pid_mode=False))
        return 0 if report["exists"] else 1
    if args.pid is None:
        print("sockhound inspect: PID or --exe required", file=sys.stderr)
        return 2
    conns = collect_connections()
    report = inspect_pid(args.pid, connections=conns)
    print(json.dumps(report, indent=2) if args.json else format_inspect(report))
    return 0


def cmd_baseline(args) -> int:
    cfg = _load(args)
    path = cfg.baseline_path()
    baseline = Baseline.load(path)
    action = args.baseline_action or "show"
    if action == "show":
        if args_json(args):
            print(json.dumps(baseline.data, indent=2))
        else:
            print(f"# {path} ({len(baseline)} binaries)")
            for exe, e in sorted(baseline.binaries.items()):
                print(f"{exe}  ports={e.get('ports', [])} sha256={e.get('sha256') or '-'}")
        return 0
    if action == "add":
        baseline.learn(args.process, port=args.port, remote=args.remote)
        baseline.save()
        print(f"blessed {args.process}" + (f" port {args.port}" if args.port else "") + f" -> {path}")
        return 0
    if action == "remove":
        if baseline.remove(args.process):
            baseline.save()
            print(f"removed {args.process}")
            return 0
        print(f"not in baseline: {args.process}", file=sys.stderr)
        return 1
    return 2


def args_json(args) -> bool:
    return bool(getattr(args, "json", False))


def cmd_watch(args) -> int:
    cfg = _load(args)
    if args.interval is not None:
        cfg.poll_interval_ms = args.interval
    if args.format:
        cfg.format = args.format
    if getattr(args, "observe", False):
        cfg.mode = "observe"
    if args.log_file:
        cfg.log_file = args.log_file

    try:
        backend = select_backend(cfg.backend)
    except BackendUnavailable as exc:
        print(f"sockhound: {exc}", file=sys.stderr)
        print("hint: use backend = \"procfs\" (or \"auto\") in sockhound.toml", file=sys.stderr)
        return 2
    if cfg.backend == "auto":
        ok, reason = ebpf_available()
        print(f"[sockhound] backend={backend} (auto: {reason})", file=sys.stderr, flush=True)
    elif backend == "procfs" and cfg.backend == "procfs":
        print("[sockhound] backend=procfs (polling /proc/net/*)", file=sys.stderr, flush=True)

    baseline = Baseline.load(cfg.baseline_path())
    policy = Policy(
        allow=cfg.allow,
        watch=cfg.watch,
        baseline=baseline,
        mode=cfg.mode,
        learn=bool(getattr(args, "learn", False)),
    )
    resolver = Resolver(
        reverse_dns=cfg.reverse_dns,
        dns_timeout_ms=cfg.dns_timeout_ms,
        cache_ttl_sec=cfg.cache_ttl_sec,
        resolve_uid_to_user=cfg.resolve_uid_to_user,
        resolve_asn=cfg.resolve_asn,
    )
    emitter = Emitter(
        fmt=cfg.format,
        stdout=cfg.stdout,
        log_file=cfg.log_file,
        rotate_max_mb=cfg.rotate_max_mb,
        rotate_keep=cfg.rotate_keep,
        color=use_color(enabled=not args.no_color),
    )
    watchdog = Watchdog(
        cfg,
        policy=policy,
        resolver=resolver,
        emitter=emitter,
        alert_existing=bool(getattr(args, "alert_existing", False)),
    )
    interactive = None
    key_handler = None
    if not args.no_interactive and not getattr(args, "once", False):
        interactive = Interactive(watchdog, baseline=baseline)
        if interactive.start():
            key_handler = interactive
    try:
        if getattr(args, "once", False):
            watchdog.alert_existing = True
            watchdog.poll_once()
        else:
            watchdog.run(
                max_polls=args.max_polls,
                duration_sec=args.duration,
                key_handler=key_handler,
            )
    except KeyboardInterrupt:
        pass
    finally:
        if interactive is not None:
            interactive.close()
        resolver.shutdown()
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # default command is `watch`
    if not argv:
        argv = ["watch"]
    elif argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version"):
        # `sockhound --config X list`: flags may precede the subcommand;
        # only inject `watch` when no known command appears at all.
        if not any(tok in COMMANDS for tok in argv):
            argv = ["watch"] + argv
    args = build_parser().parse_args(argv)
    cmd = getattr(args, "command", None) or "watch"
    try:
        if cmd == "list":
            return cmd_list(args)
        if cmd == "inspect":
            return cmd_inspect(args)
        if cmd == "baseline":
            return cmd_baseline(args)
        return cmd_watch(args)
    except ConfigError as exc:
        print(f"sockhound: config error: {exc}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
