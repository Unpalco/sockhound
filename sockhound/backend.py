"""Backend selection: eBPF when genuinely available, else /procfs.

Sockhound ships a real /procfs backend.  The eBPF backend (tracepoints
on ``inet_sock_set_state``) is *detected* but not yet bundled -- so
``backend = "auto"`` honestly falls back to procfs (with a note), and
``backend = "ebpf"`` fails loudly instead of silently polling.
Detection checks for CAP_BPF / CAP_PERFMON / CAP_NET_ADMIN in the
effective capability set plus the kernel tracing infrastructure.
"""

from __future__ import annotations

import os
from pathlib import Path


class BackendUnavailable(RuntimeError):
    pass


def effective_caps() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    except (OSError, ValueError, IndexError):
        pass
    return 0


def ebpf_available() -> tuple[bool, str]:
    caps = effective_caps()
    # CAP_NET_ADMIN=12, CAP_BPF=39, CAP_PERFMON=38
    needed = (1 << 39) | (1 << 38) | (1 << 12)
    if os.geteuid() != 0 and (caps & needed) != needed:
        # also accept the classic CAP_NET_ADMIN-only rootless setup hint
        if not (caps & (1 << 12)):
            return False, "missing CAP_BPF/CAP_PERFMON/CAP_NET_ADMIN (run as root or via the systemd unit)"
    tracing = Path("/sys/kernel/tracing/events/sock/inet_sock_set_state")
    tracing_alt = Path("/sys/kernel/debug/tracing/events/sock/inet_sock_set_state")
    if not tracing.exists() and not tracing_alt.exists():
        return False, "inet_sock_set_state tracepoint not present on this kernel"
    return False, "tracepoints detected but the bundled eBPF program is not shipped yet; falling back to procfs"


def select_backend(requested: str) -> str:
    """Return the backend that will actually run ('procfs'), or raise."""
    if requested == "procfs":
        return "procfs"
    ok, reason = ebpf_available()
    if requested == "ebpf" and not ok:
        raise BackendUnavailable(f"eBPF backend requested but unavailable: {reason}")
    if requested == "auto" and not ok:
        # informational only -- caller logs it
        return "procfs"
    return "procfs"
