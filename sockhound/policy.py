"""Policy evaluation: allow rules, watch rules and baseline checks.

Given a connection (plus its resolved hostname/ASN) and the run-time
context (binaries already seen dialing during this run), produce a
:class:`Verdict`: allowed or not, a severity, and the list of reasons.

Precedence:

1. **Watch rules always fire** -- even for allow-listed traffic, even
   in learn mode.  (A binary in /tmp dialing out is never fine.)
2. **Allow rules / baseline** suppress the generic reasons
   (``new-binary``, ``non-baseline-port``, ``raw-ip-no-dns``).
3. Everything else is scored by the generic reasons.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from dataclasses import dataclass, field

from .baseline import Baseline
from .config import AllowRule, WatchRule
from .procfs import Connection, unwrap_mapped

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# severity attached to each generic reason
REASON_SEVERITY = {
    "new-binary": "medium",
    "non-baseline-port": "high",
    "raw-ip-no-dns": "low",
    "unknown-owner": "low",
}


def _max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER[a] >= SEVERITY_ORDER[b] else b


def _ip_in(ip: str, cidrs: tuple[str, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(unwrap_mapped(ip))
    except ValueError:
        return False
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            continue
        if addr.version == net.version and addr in net:
            return True
    return False


def _process_matches(rule_process: str | None, prefixes: tuple[str, ...], exe: str | None) -> bool:
    if not exe:
        return False
    if rule_process:
        if fnmatch.fnmatch(exe, rule_process):
            return True
        # bare name ("curl") matches any path ending in /curl
        if "/" not in rule_process and exe.rsplit("/", 1)[-1] == rule_process:
            return True
    return any(exe.startswith(p) for p in prefixes)


def allow_rule_matches(rule: AllowRule, conn: Connection) -> bool:
    """A rule matches when every field it specifies matches."""
    specified = False
    if rule.process or rule.process_prefix:
        specified = True
        if not _process_matches(rule.process, rule.process_prefix, conn.exe):
            return False
    if rule.cidrs:
        specified = True
        if not _ip_in(conn.remote_ip, rule.cidrs):
            return False
    if rule.ports:
        specified = True
        if conn.remote_port not in rule.ports:
            return False
    return specified


def watch_rule_matches(rule: WatchRule, conn: Connection) -> bool:
    if rule.ports and conn.remote_port in rule.ports:
        return True
    if rule.process_prefix and conn.exe and any(
        conn.exe.startswith(p) for p in rule.process_prefix
    ):
        return True
    if rule.cidrs and _ip_in(conn.remote_ip, rule.cidrs):
        return True
    return False


@dataclass
class Verdict:
    allowed: bool
    severity: str  # info|low|medium|high|critical
    reasons: list[str] = field(default_factory=list)
    watch_rules: list[str] = field(default_factory=list)

    @property
    def should_alert(self) -> bool:
        return bool(self.reasons) and self.severity != "info"


class Policy:
    def __init__(
        self,
        *,
        allow: tuple[AllowRule, ...] = (),
        watch: tuple[WatchRule, ...] = (),
        baseline: Baseline | None = None,
        mode: str = "alert",
        learn: bool = False,
    ):
        self.allow = allow
        self.watch = watch
        self.baseline = baseline
        self.mode = mode
        self.learn = learn

    def evaluate(
        self,
        conn: Connection,
        *,
        hostname: str | None = None,
        reverse_dns_enabled: bool = True,
        seen_exes: frozenset[str] | set[str] = frozenset(),
    ) -> Verdict:
        reasons: list[str] = []
        severity = "info"
        watch_hits: list[str] = []

        # 1. watch rules -- always alert
        for rule in self.watch:
            if watch_rule_matches(rule, conn):
                watch_hits.append(rule.name)
                reasons.append(f"watch:{rule.name}")
                severity = _max_severity(severity, rule.severity)

        # 2. allow rules
        allowed = any(allow_rule_matches(r, conn) for r in self.allow)

        # 3. baseline knowledge
        exe = conn.exe
        baseline_known = bool(self.baseline and len(self.baseline) and self.baseline.knows(exe))
        baseline_ports = self.baseline.ports_for(exe) if self.baseline else set()
        # ports expected for this exe via explicit process allow-rules
        allow_ports = {
            p
            for r in self.allow
            if (r.process or r.process_prefix)
            and _process_matches(r.process, r.process_prefix, exe)
            for p in r.ports
        }
        expected_ports = baseline_ports | allow_ports
        baseline_ok = baseline_known and (not baseline_ports or conn.remote_port in baseline_ports)

        if not allowed and not baseline_ok and not self.learn:
            if exe and exe not in seen_exes and not baseline_known:
                reasons.append("new-binary")
                severity = _max_severity(severity, REASON_SEVERITY["new-binary"])
            if expected_ports and conn.remote_port not in expected_ports:
                reasons.append("non-baseline-port")
                severity = _max_severity(severity, REASON_SEVERITY["non-baseline-port"])
            if reverse_dns_enabled and hostname is None:
                reasons.append("raw-ip-no-dns")
                severity = _max_severity(severity, REASON_SEVERITY["raw-ip-no-dns"])
            if exe is None and conn.pid is None:
                reasons.append("unknown-owner")
                severity = _max_severity(severity, REASON_SEVERITY["unknown-owner"])

        if allowed or baseline_ok:
            # trusted traffic: generic reasons suppressed (watch above stands)
            reasons = [r for r in reasons if r.startswith("watch:")]
            severity = "info"
            for rule in self.watch:
                if rule.name in watch_hits:
                    severity = _max_severity(severity, rule.severity)
            allowed = True

        return Verdict(
            allowed=allowed and not watch_hits,
            severity=severity,
            reasons=reasons,
            watch_rules=watch_hits,
        )
