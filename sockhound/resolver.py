"""Reverse-DNS / UID / ASN resolution with a TTL cache.

Reverse DNS uses ``socket.gethostbyaddr`` in a thread pool so a slow
resolver cannot stall the polling loop for longer than
``dns_timeout_ms`` (the worker thread may linger in the background --
a known stdlib limitation, documented in the README).  Negative
results ("no PTR") are cached too: that is exactly the *raw IP*
signal the policy engine looks for.
"""

from __future__ import annotations

import concurrent.futures
import pwd
import socket
import time

from .dns import asn_lookup
from .procfs import unwrap_mapped


class Resolver:
    def __init__(
        self,
        *,
        reverse_dns: bool = True,
        dns_timeout_ms: int = 400,
        cache_ttl_sec: int = 600,
        resolve_uid_to_user: bool = True,
        resolve_asn: bool = False,
        max_workers: int = 8,
    ):
        self.reverse_dns = reverse_dns
        self.timeout = max(0.05, dns_timeout_ms / 1000.0)
        self.ttl = cache_ttl_sec
        self.resolve_uid_to_user = resolve_uid_to_user
        self.resolve_asn = resolve_asn
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=max_workers, thread_name_prefix="sockhound-dns"
        )
        self._ptr_cache: dict[str, tuple[float, str | None]] = {}
        self._asn_cache: dict[str, tuple[float, dict | None]] = {}
        self._user_cache: dict[int, str | None] = {}

    # -- individual lookups ---------------------------------------------
    def hostname(self, ip: str) -> str | None:
        """PTR name for *ip*, or None when there is none / it timed out."""
        if not self.reverse_dns:
            return None
        ip = unwrap_mapped(ip)
        now = time.monotonic()
        hit = self._ptr_cache.get(ip)
        if hit and hit[0] > now:
            return hit[1]
        result: str | None = None
        try:
            fut = self._pool.submit(socket.gethostbyaddr, ip)
            name = fut.result(timeout=self.timeout)[0]
            result = name or None
        except Exception:
            result = None
        self._ptr_cache[ip] = (now + self.ttl, result)
        return result

    def asn(self, ip: str) -> dict | None:
        if not self.resolve_asn:
            return None
        ip = unwrap_mapped(ip)
        now = time.monotonic()
        hit = self._asn_cache.get(ip)
        if hit and hit[0] > now:
            return hit[1]
        result: dict | None = None
        try:
            fut = self._pool.submit(asn_lookup, ip, self.timeout)
            result = fut.result(timeout=self.timeout + 0.1)
        except Exception:
            result = None
        self._asn_cache[ip] = (now + self.ttl, result)
        return result

    def user(self, uid: int | None) -> str | None:
        if uid is None or not self.resolve_uid_to_user:
            return None
        if uid not in self._user_cache:
            try:
                self._user_cache[uid] = pwd.getpwuid(uid).pw_name
            except (KeyError, OverflowError):
                self._user_cache[uid] = None
        return self._user_cache[uid]

    def resolve_connection(self, conn) -> dict:
        """Return the resolution sub-object for one connection."""
        out: dict = {
            "hostname": self.hostname(conn.remote_ip),
            "asn": self.asn(conn.remote_ip),
        }
        if conn.user is None and conn.uid is not None:
            conn.user = self.user(conn.uid)
        return out

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=True)
