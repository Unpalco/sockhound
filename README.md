<div align="center">
  <h1>🐕 Sockhound</h1>
  <p>A project that monitors outbound process connections in real time, resolves hosts, and flags unexpected traffic.</p>
</div>

> Note, this project is intended to be as a learning project, if you would like to contribute? I'd really appreciate that!

## Live Outbound Connection Watchdog

A tiny, zero-dependency Linux CLI that watches every program dialing out of
your machine and flags anything unusual **in real time**.

Sockhound polls `/proc/net/{tcp,udp,tcp6,udp6}`, maps every active socket
back to its owning process, binary path, command line and user, resolves the
remote IP (reverse DNS, optional ASN), and fires a colour-coded alert when a
connection looks wrong:

* a **new binary** phones home,
* a binary connects to a **raw IP with no DNS name**,
* a binary reaches a **port outside your baseline**,
* a **watch-listed port** (4444, 9001, …) or a **binary in `/tmp`** dials out.

```text
$ sockhound watch
[sockhound] backend=procfs (auto: missing CAP_BPF/... — falling back to procfs)
22:28:54 ALERT[critical] tcp pid=1692 exe=/tmp/evil-bin -> 20.64.190.225:443 reasons=watch:tmp-binary-dial,new-binary,raw-ip-no-dns /tmp/evil-bin -c ...
```

Requirements: **Linux + Python ≥ 3.11**. No third-party dependencies — the
standard library only (`tomllib`, `ipaddress`, …).

---

## Install

```bash
# from this repo
pip install .

# or just run it in place
python3 -m sockhound list

# config + baseline (copy next to each other)
sudo mkdir -p /etc/sockhound
sudo cp sockhound.toml /etc/sockhound/sockhound.toml
cp baseline.json ~/.config/sockhound/baseline.json   # or ./baseline.json
```

### systemd (recommended for always-on watching)

`contrib/sockhound.service` grants only the capabilities needed to inspect
sockets and process metadata (`CAP_SYS_PTRACE`, `CAP_NET_ADMIN`, `CAP_BPF`,
`CAP_PERFMON`) with `ProtectSystem=strict` and nowhere writable except the
log directory:

```bash
sudo cp contrib/sockhound.service /etc/systemd/system/
sudo systemctl enable --now sockhound
journalctl -u sockhound -f      # or tail /var/log/sockhound/events.jsonl
```

> Without `CAP_SYS_PTRACE` (i.e. running as a regular user) Sockhound still
> reports connections owned by *other* users, but their `pid`/`exe` show as
> unknown — `/proc/<pid>/exe` and `fd/` are not readable across UIDs
> (especially with `hidepid` mounts). Run it via the unit to see everything.

## Usage

```bash
sockhound                    # = `sockhound watch`
sockhound watch [options]
sockhound list [--json]      # one snapshot of current outbound connections
sockhound inspect <pid>      # SHA-256 + open FDs of a process (see below)
sockhound inspect --exe <binary>
sockhound baseline show|add|remove ...
```

### `watch`

| flag | meaning |
|---|---|
| `--interval MS` | poll interval (overrides config) |
| `--duration S` / `--max-polls N` / `--once` | stop after … / single poll |
| `--format text\|json` | stdout format (default from config) |
| `--learn` | record every dial into `baseline.json` (watch rules still fire) |
| `--observe` | log *every* new dial, allow-listed or not |
| `--alert-existing` | also judge connections already open at startup |
| `--no-interactive` | disable the one-key mode below |
| `--log-file PATH` | JSONL event log (overrides config) |

### One-key inspection (interactive watch)

When attached to a terminal, the watcher accepts single keypresses:

| key | action |
|---|---|
| `i` | **inspect** the last alerted process — binary SHA-256, cmdline, parent, start time, and every open FD (sockets annotated with their remote endpoint) |
| `a` | **allowlist**: bless the last alerted binary + port into `baseline.json` |
| `p` | pause / resume polling |
| `?` | show key help |
| `q` | quit |

```bash
$ sockhound inspect 1692
pid=1692  exe=/tmp/evil-bin
  sha256: c6e1f1ef67ab331cbb83bfbd5bbb9b766fbb2228ce848b038141cb7d2cad3158
  cmdline: /tmp/evil-bin -c import socket,time; ...
  ppid: 1690 (/usr/bin/python3.11)
  started: 2026-12-28T22:28:59Z
  open fds: 4
    fd   3  socket     socket:[5660] -> 172.194.155.208:443 [tcp/ESTABLISHED]
```

### `baseline` — the allowlist file

`baseline.json` records which binaries are expected to dial where:

```json
{
  "version": 1,
  "binaries": {
    "/usr/bin/curl": {"ports": [80, 443], "remotes": [], "sha256": null,
                      "first_seen": "…", "last_seen": "…"}
  }
}
```

```bash
sockhound baseline add --process /usr/bin/curl --port 443
sockhound baseline show            # add --json for machine-readable
sockhound baseline remove --process /usr/bin/curl
```

Workflow: run once with `--learn` to seed the baseline from real traffic
(`sockhound watch --learn --duration 300`), then run normally. New binaries
and known binaries on new ports alert; pressing `a` at an alert blesses it
forever.

## Configuration — `sockhound.toml`

Search order: `--config` → `$SOCKHOUND_CONFIG` → `./sockhound.toml` →
`~/.config/sockhound/sockhound.toml` → `/etc/sockhound/sockhound.toml`.
The shipped [`sockhound.toml`](sockhound.toml) is the documented default;
every key is optional. Two extensions over the brief:
`[resolution] resolve_asn` and `[policy] baseline_file`.

```toml
[watchdog]
backend = "auto"            # "auto" | "ebpf" | "procfs"
poll_interval_ms = 250
track_ipv4 = true
track_ipv6 = true
track_udp = true
ignore_loopback = true
ignore_link_local = true
dedupe_window_sec = 30      # suppress repeat alerts for the same binary→place

[resolution]
reverse_dns = true
dns_timeout_ms = 400        # a slow resolver never stalls the poll loop
cache_ttl_sec = 600
resolve_uid_to_user = true
capture_cmdline = true
capture_parent_pid = true
resolve_asn = false         # opt-in: origin ASN via Team Cymru DNS TXT

[policy]
mode = "alert"              # "alert" (only anomalies) | "observe" (everything)
baseline_file = "baseline.json"

[[policy.allow]]
process = "/usr/bin/curl"
ports = [80, 443]

[[policy.allow]]
process = "/usr/bin/ssh"
ports = [22]

[[policy.allow]]
cidr = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
ports = [53, 123]

[[policy.watch]]            # always alert, even when allow-listed / --learn
name = "raw-nonstandard-egress"
ports = [4444, 5555, 6667, 8443, 9001]
severity = "high"

[[policy.watch]]
name = "tmp-binary-dial"
process_prefix = ["/tmp/", "/var/tmp/", "/dev/shm/"]
severity = "critical"

[output]
format = "json"             # "json" | "text"   (stdout; log file is always JSONL)
stdout = true
log_file = "/var/log/sockhound/events.jsonl"
rotate_max_mb = 50
rotate_keep = 5
```

## How alerting works

Every *new* outbound dial (a socket key not present in the previous poll)
is scored. Precedence:

1. **Watch rules always fire** — even for allow-listed traffic and in
   `--learn` mode. A binary in `/tmp` dialing out is never fine.
2. **Allow rules & baseline** suppress the generic reasons below. A rule
   matches when *every* field it sets matches (process / prefix, CIDR, port).
3. Generic reasons otherwise:

| reason | severity | meaning |
|---|---|---|
| `watch:<name>` | rule's | watch-list port / prefix / CIDR hit |
| `non-baseline-port` | high | binary has expected ports, this isn't one of them |
| `new-binary` | medium | binary not in baseline and not seen dialing yet this run |
| `raw-ip-no-dns` | low | no PTR record resolved for the remote IP |
| `unknown-owner` | low | no owning process could be mapped (permissions) |

In `mode = "alert"` (default) only events with reasons are printed/logged;
`mode = "observe"` logs every new dial (allow-listed ones at `info`).
Repeat dials by the same binary to the same IP:port inside
`dedupe_window_sec` are suppressed. Colour is auto-disabled off-TTY and
honours `NO_COLOR`.

Log format is one JSON object per line (`type`, `severity`, `reasons`,
`connection`, `process`, `resolution.hostname`, `resolution.asn`, …) with
size-based rotation (`events.jsonl.1` … `.N`).

## ASN resolution (opt-in)

With `resolve_asn = true`, Sockhound queries Team Cymru's DNS TXT
(`<reversed-ip>.origin.asn.cymru.com`) using a tiny built-in DNS client and
annotates events, e.g. `8.8.8.8 → AS15169 GOOGLE`. IPv4 only (Cymru's IPv6
origin zone uses nibble reversal and is not queried). Off by default: it
adds a DNS lookup per new destination.

## Backends: procfs now, eBPF detected

`backend = "auto"` probes for `CAP_BPF`/`CAP_PERFMON`/`CAP_NET_ADMIN`
and the `inet_sock_set_state` tracepoint, then honestly falls back to
`/proc/net/*` polling and says so on stderr. `backend = "ebpf"` fails
loudly (exit 2) rather than pretending. The eBPF program itself is not
bundled yet — polling at 250 ms is the shipped backend; note that a
connection that opens *and closes* entirely between two polls can be
missed (`SYN_SENT` is tracked, which catches most dials in flight).

## Limitations (by design)

* **Linux only** — everything is `/proc`.
* Outbound = TCP `ESTABLISHED`/`SYN_SENT`, plus connected UDP. Listening
  sockets, `TIME_WAIT`, and unconnected UDP are not dials.
* Reverse DNS uses `gethostbyaddr` in a thread pool: a pathological
  resolver can leave a worker thread lingering past the timeout
  (stdlib limitation), but never stalls polling.
* Process attribution needs read access to `/proc/<pid>/fd` — see the
  `CAP_SYS_PTRACE` note above.

## Development

```bash
make test        # python3 -m unittest discover -s tests -v   (45 tests)
make list        # smoke: snapshot current outbound connections
make watch       # smoke: live watcher
```

Layout: `sockhound/` package — `procfs` (parsing + pid mapping), `config`,
`policy` + `baseline`, `resolver` (+ `dns` TXT client for ASN), `watchdog`
(poll/diff/dedupe), `inspect` (SHA-256/FDs), `output` (colour text/JSONL
rotation), `interactive` (one-key mode), `backend` (eBPF detection), `cli`.
Tests are stdlib `unittest` (also collectable by pytest) and run fully
offline against fake `/proc` trees and scripted connection sources.

## License

Apache-2.0 — see [LICENSE](LICENSE).
