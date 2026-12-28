"""Minimal DNS TXT client, used only for ASN lookups.

Team Cymru publishes origin ASN data as TXT records, e.g.::

    dig +short 8.8.8.8.origin.asn.cymru.com TXT
    "15169 | US | google.com | 8.8.8.0/24"

The stdlib has no TXT query API, so this implements just enough of
RFC 1035: build a one-question query, parse the answer section.
UDP transport, system resolver taken from /etc/resolv.conf.
"""

from __future__ import annotations

import random
import socket
import struct
from pathlib import Path


def system_resolvers(resolv_conf: Path = Path("/etc/resolv.conf")) -> list[str]:
    servers: list[str] = []
    try:
        for line in resolv_conf.read_text(errors="replace").splitlines():
            parts = line.split("#", 1)[0].split()
            if len(parts) == 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    except OSError:
        pass
    return servers or ["8.8.8.8"]


def build_txt_query(name: str, query_id: int | None = None) -> bytes:
    qid = query_id if query_id is not None else random.randint(0, 65535)
    header = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0)  # RD=1
    qname = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        qname += bytes([len(encoded)]) + encoded
    qname += b"\x00"
    return header + qname + struct.pack(">HH", 16, 1)  # QTYPE TXT, QCLASS IN


def _skip_name(data: bytes, offset: int) -> int:
    """Skip a (possibly compressed) DNS name, return offset after it."""
    while True:
        if offset >= len(data):
            raise ValueError("truncated DNS name")
        length = data[offset]
        if length == 0:
            return offset + 1
        if length & 0xC0 == 0xC0:  # compression pointer: 2 bytes total
            return offset + 2
        offset += 1 + length


def parse_txt_answers(data: bytes) -> list[str]:
    """Extract TXT strings from a DNS response packet."""
    if len(data) < 12:
        raise ValueError("short DNS packet")
    _qid, _flags, qdcount, ancount, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(data, offset) + 4  # QTYPE + QCLASS
    answers: list[str] = []
    for _ in range(ancount):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError("truncated DNS answer")
        rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        if len(rdata) < rdlen:
            raise ValueError("truncated DNS rdata")
        if rtype == 16:  # TXT: sequence of <length><bytes> strings
            strings, pos = [], 0
            while pos < len(rdata):
                slen = rdata[pos]
                pos += 1
                strings.append(rdata[pos : pos + slen].decode(errors="replace"))
                pos += slen
            answers.append("".join(strings))
        offset += rdlen
    return answers


def txt_query(name: str, timeout: float = 0.8, server: str | None = None) -> list[str] | None:
    """Query TXT *name* via UDP.  Returns None on any failure/timeout."""
    server = server or system_resolvers()[0]
    query = build_txt_query(name)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query, (server, 53))
            data, _ = sock.recvfrom(4096)
    except OSError:
        return None
    try:
        return parse_txt_answers(data)
    except (ValueError, struct.error):
        return None


def asn_lookup(ip: str, timeout: float = 0.8) -> dict | None:
    """Return {'asn': int, 'cc': str, 'name': str} for *ip* via Cymru, or None.

    Only IPv4 has a Cymru origin TXT endpoint in this form; IPv6 origin
    data lives under origin6.asn.cymru.com with reversed nibbles, which
    we intentionally do not guess at -- IPv6 returns None here.
    """
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if not isinstance(addr, ipaddress.IPv4Address):
        return None
    reversed_ip = ".".join(reversed(str(addr).split(".")))
    answers = txt_query(f"{reversed_ip}.origin.asn.cymru.com", timeout=timeout)
    if not answers:
        return None
    parts = [p.strip() for p in answers[0].split("|")]
    if not parts or not parts[0].isdigit():
        return None
    return {
        "asn": int(parts[0]),
        "cc": parts[1] if len(parts) > 1 else "",
        "name": parts[2] if len(parts) > 2 else "",
        "prefix": parts[3] if len(parts) > 3 else "",
    }
