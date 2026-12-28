"""Configuration loading for Sockhound.

Reads ``sockhound.toml`` (see the shipped ``sockhound.toml`` in the repo root
for a fully-commented example).  Only the standard library is used:
``tomllib`` on Python 3.11+, falling back to ``tomli`` when available.

Search order when no explicit ``--config`` is given:

1. ``./sockhound.toml`` (current directory)
2. ``$XDG_CONFIG_HOME/sockhound/sockhound.toml``
   or ``~/.config/sockhound/sockhound.toml``
3. ``/etc/sockhound/sockhound.toml``

Every field defaults to the documented default configuration, so an empty
or partial file is valid.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

try:  # Python 3.11+
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - exercised only on <3.11
    import tomli as tomllib  # type: ignore[no-redef]


class ConfigError(ValueError):
    """Raised when a configuration file is missing, malformed or invalid."""


@dataclass(frozen=True)
class AllowRule:
    process: str | None = None
    process_prefix: tuple[str, ...] = ()
    cidrs: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()


@dataclass(frozen=True)
class WatchRule:
    name: str
    ports: tuple[int, ...] = ()
    process_prefix: tuple[str, ...] = ()
    cidrs: tuple[str, ...] = ()
    severity: str = "high"


@dataclass
class Config:
    # [watchdog]
    backend: str = "auto"  # "auto" | "ebpf" | "procfs"
    poll_interval_ms: int = 250
    track_ipv4: bool = True
    track_ipv6: bool = True
    track_udp: bool = True
    ignore_loopback: bool = True
    ignore_link_local: bool = True
    dedupe_window_sec: int = 30
    # [resolution]
    reverse_dns: bool = True
    dns_timeout_ms: int = 400
    cache_ttl_sec: int = 600
    resolve_uid_to_user: bool = True
    capture_cmdline: bool = True
    capture_parent_pid: bool = True
    resolve_asn: bool = False  # extension: Cymru DNS TXT ASN lookup
    # [policy]
    mode: str = "alert"  # "observe" | "alert"
    baseline_file: str | None = None  # extension: path to baseline.json
    allow: tuple[AllowRule, ...] = ()
    watch: tuple[WatchRule, ...] = ()
    # [output]
    format: str = "text"  # "json" | "text"
    stdout: bool = True
    log_file: str | None = None
    rotate_max_mb: int = 50
    rotate_keep: int = 5
    # where the config was loaded from (for resolving relative paths)
    source_path: Path | None = field(default=None, repr=False)

    # -- derived helpers -------------------------------------------------
    def baseline_path(self) -> Path:
        """Resolve the baseline.json path for this config."""
        if self.baseline_file:
            p = Path(self.baseline_file).expanduser()
            if not p.is_absolute() and self.source_path is not None:
                p = self.source_path.parent / p
            return p
        for candidate in (
            Path.cwd() / "baseline.json",
            Path.home() / ".config" / "sockhound" / "baseline.json",
        ):
            if candidate.exists():
                return candidate
        # default location for a not-yet-created baseline
        if self.source_path is not None:
            return self.source_path.parent / "baseline.json"
        return Path.cwd() / "baseline.json"


DEFAULT_CONFIG_SEARCH = (
    Path("sockhound.toml"),
    Path.home() / ".config" / "sockhound" / "sockhound.toml",
    Path("/etc/sockhound/sockhound.toml"),
)


def find_config(explicit: str | Path | None = None) -> Path | None:
    if explicit:
        p = Path(explicit).expanduser()
        if not p.exists():
            raise ConfigError(f"config file not found: {p}")
        return p
    env = os.environ.get("SOCKHOUND_CONFIG")
    if env:
        return find_config(env)
    xdg = os.environ.get("XDG_CONFIG_HOME")
    candidates = [Path.cwd() / "sockhound.toml"]
    if xdg:
        candidates.append(Path(xdg) / "sockhound" / "sockhound.toml")
    candidates += [
        Path.home() / ".config" / "sockhound" / "sockhound.toml",
        Path("/etc/sockhound/sockhound.toml"),
    ]
    for c in candidates:
        if c.exists():
            return c
    return None


def _str_tuple(value, key: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)) and all(
        isinstance(v, str) for v in value
    ):
        return tuple(value)
    raise ConfigError(f"[{key}] must be a string or list of strings")


def _int_tuple(value, key: str) -> tuple[int, ...]:
    if value is None:
        return ()
    if isinstance(value, int):
        return (value,)
    if isinstance(value, (list, tuple)) and all(
        isinstance(v, int) and not isinstance(v, bool) for v in value
    ):
        return tuple(value)
    raise ConfigError(f"[{key}] must be an int or list of ints")


def _parse_allow(raw) -> tuple[AllowRule, ...]:
    rules = []
    for i, entry in enumerate(raw or []):
        if not isinstance(entry, dict):
            raise ConfigError(f"[[policy.allow]] #{i} must be a table")
        rules.append(
            AllowRule(
                process=entry.get("process"),
                process_prefix=_str_tuple(
                    entry.get("process_prefix"), "policy.allow.process_prefix"
                ),
                cidrs=_str_tuple(
                    entry.get("cidr", entry.get("cidrs")), "policy.allow.cidr"
                ),
                ports=_int_tuple(entry.get("ports"), "policy.allow.ports"),
            )
        )
    return tuple(rules)


def _parse_watch(raw) -> tuple[WatchRule, ...]:
    rules = []
    for i, entry in enumerate(raw or []):
        if not isinstance(entry, dict):
            raise ConfigError(f"[[policy.watch]] #{i} must be a table")
        name = entry.get("name") or f"watch-{i}"
        severity = str(entry.get("severity", "high")).lower()
        if severity not in ("info", "low", "medium", "high", "critical"):
            raise ConfigError(
                f"[[policy.watch]] {name!r}: invalid severity {severity!r}"
            )
        rules.append(
            WatchRule(
                name=str(name),
                ports=_int_tuple(entry.get("ports"), "policy.watch.ports"),
                process_prefix=_str_tuple(
                    entry.get("process_prefix"), "policy.watch.process_prefix"
                ),
                cidrs=_str_tuple(
                    entry.get("cidr", entry.get("cidrs")), "policy.watch.cidr"
                ),
                severity=severity,
            )
        )
    return tuple(rules)


def load_config(path: str | Path | None = None) -> Config:
    """Load config from *path* (or search), applying documented defaults."""
    resolved = find_config(path)
    if resolved is None:
        return default_config()
    try:
        with open(resolved, "rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"failed to read {resolved}: {exc}") from exc

    wd = raw.get("watchdog", {})
    res = raw.get("resolution", {})
    pol = raw.get("policy", {})
    out = raw.get("output", {})
    if not all(isinstance(s, dict) for s in (wd, res, pol, out)):
        raise ConfigError("config sections [watchdog]/[resolution]/[policy]/[output] must be tables")

    cfg = Config(
        backend=str(wd.get("backend", "auto")).lower(),
        poll_interval_ms=int(wd.get("poll_interval_ms", 250)),
        track_ipv4=bool(wd.get("track_ipv4", True)),
        track_ipv6=bool(wd.get("track_ipv6", True)),
        track_udp=bool(wd.get("track_udp", True)),
        ignore_loopback=bool(wd.get("ignore_loopback", True)),
        ignore_link_local=bool(wd.get("ignore_link_local", True)),
        dedupe_window_sec=int(wd.get("dedupe_window_sec", 30)),
        reverse_dns=bool(res.get("reverse_dns", True)),
        dns_timeout_ms=int(res.get("dns_timeout_ms", 400)),
        cache_ttl_sec=int(res.get("cache_ttl_sec", 600)),
        resolve_uid_to_user=bool(res.get("resolve_uid_to_user", True)),
        capture_cmdline=bool(res.get("capture_cmdline", True)),
        capture_parent_pid=bool(res.get("capture_parent_pid", True)),
        resolve_asn=bool(res.get("resolve_asn", False)),
        mode=str(pol.get("mode", "alert")).lower(),
        baseline_file=pol.get("baseline_file"),
        allow=_parse_allow(pol.get("allow")),
        watch=_parse_watch(pol.get("watch")),
        format=str(out.get("format", "text")).lower(),
        stdout=bool(out.get("stdout", True)),
        log_file=out.get("log_file"),
        rotate_max_mb=int(out.get("rotate_max_mb", 50)),
        rotate_keep=int(out.get("rotate_keep", 5)),
        source_path=resolved,
    )
    # A config that defines no policy rings at all gets the shipped
    # default allow/watch rules (curl :80/:443, ssh :22, RFC1918 DNS/NTP,
    # non-standard-egress + tmp-binary watch rules).
    if not cfg.allow and not cfg.watch:
        d = default_config()
        cfg.allow, cfg.watch = d.allow, d.watch
    validate(cfg)
    return cfg


def validate(cfg: Config) -> None:
    if cfg.backend not in ("auto", "ebpf", "procfs"):
        raise ConfigError(f'[watchdog] backend must be "auto"|"ebpf"|"procfs", got {cfg.backend!r}')
    if cfg.mode not in ("observe", "alert"):
        raise ConfigError(f'[policy] mode must be "observe"|"alert", got {cfg.mode!r}')
    if cfg.format not in ("json", "text"):
        raise ConfigError(f'[output] format must be "json"|"text", got {cfg.format!r}')
    if cfg.poll_interval_ms < 10:
        raise ConfigError("[watchdog] poll_interval_ms must be >= 10")
    if cfg.dns_timeout_ms <= 0:
        raise ConfigError("[resolution] dns_timeout_ms must be > 0")
    if cfg.dedupe_window_sec < 0:
        raise ConfigError("[watchdog] dedupe_window_sec must be >= 0")


def default_config() -> Config:
    """The shipped default policy (mirrors the documented sockhound.toml)."""
    return Config(
        allow=(
            AllowRule(process="/usr/bin/curl", ports=(80, 443)),
            AllowRule(process="/usr/bin/ssh", ports=(22,)),
            AllowRule(
                cidrs=("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"),
                ports=(53, 123),
            ),
        ),
        watch=(
            WatchRule(
                name="raw-nonstandard-egress",
                ports=(4444, 5555, 6667, 8443, 9001),
                severity="high",
            ),
            WatchRule(
                name="tmp-binary-dial",
                process_prefix=("/tmp/", "/var/tmp/", "/dev/shm/"),
                severity="critical",
            ),
        ),
        log_file="/var/log/sockhound/events.jsonl",
    )
