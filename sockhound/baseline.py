"""The allowlist / baseline file (``baseline.json``).

Shape::

    {
      "version": 1,
      "binaries": {
        "/usr/bin/curl": {
          "ports": [80, 443],
          "remotes": ["140.82.121.6"],
          "sha256": null,
          "first_seen": "2026-..."
        }
      }
    }

A binary present here is *known*: dialing a port recorded for it is
expected egress; dialing a new port is a ``non-baseline-port`` alert.
Binaries absent here (when a baseline file exists and is non-empty)
are ``new-binary`` alerts.  Use ``sockhound baseline add`` or press
``a`` in the interactive watcher to bless a binary, and ``--learn``
to record everything the watcher sees.
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Baseline:
    def __init__(self, path: Path | None = None, data: dict | None = None):
        self.path = Path(path) if path else None
        self.data: dict = data if data is not None else {"version": 1, "binaries": {}}
        self.data.setdefault("version", 1)
        self.data.setdefault("binaries", {})

    # -- persistence ------------------------------------------------------
    @classmethod
    def load(cls, path: Path | None) -> "Baseline":
        if path is not None and Path(path).exists():
            try:
                data = json.loads(Path(path).read_text())
            except (OSError, json.JSONDecodeError):
                return cls(path, {"version": 1, "binaries": {}})
            if isinstance(data, dict):
                return cls(path, data)
        return cls(path)

    def save(self) -> None:
        if self.path is None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # atomic-ish write: temp file in same dir + rename
        fd, tmp = tempfile.mkstemp(dir=str(self.path.parent), suffix=".tmp")
        try:
            with os.fdopen(fd, "w") as fh:
                json.dump(self.data, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.replace(tmp, self.path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    # -- queries ------------------------------------------------------------
    @property
    def binaries(self) -> dict:
        return self.data.get("binaries", {})

    def __len__(self) -> int:
        return len(self.binaries)

    def entry(self, exe: str | None) -> dict | None:
        if not exe:
            return None
        return self.binaries.get(exe)

    def knows(self, exe: str | None) -> bool:
        return self.entry(exe) is not None

    def ports_for(self, exe: str | None) -> set[int]:
        e = self.entry(exe)
        return set(e.get("ports", [])) if e else set()

    # -- mutation -------------------------------------------------------------
    def learn(self, exe: str | None, *, port: int | None = None,
              remote: str | None = None, sha256: str | None = None) -> bool:
        """Record *exe* (and optionally port/remote/hash). True if changed."""
        if not exe:
            return False
        bins = self.data.setdefault("binaries", {})
        entry = bins.get(exe)
        changed = False
        if entry is None:
            entry = {"ports": [], "remotes": [], "sha256": sha256,
                     "first_seen": _now(), "last_seen": _now()}
            bins[exe] = entry
            changed = True
        if port is not None and port not in entry.setdefault("ports", []):
            entry["ports"].append(port)
            entry["ports"].sort()
            changed = True
        if remote is not None and remote not in entry.setdefault("remotes", []):
            entry["remotes"].append(remote)
            changed = True
        if sha256 and not entry.get("sha256"):
            entry["sha256"] = sha256
            changed = True
        entry["last_seen"] = _now()
        return changed

    def remove(self, exe: str) -> bool:
        return self.binaries.pop(exe, None) is not None
