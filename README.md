# statediff

Diff the **live state** of a Linux system, not its files.

`statediff` snapshots what a machine is actually doing — listening sockets,
running executables, systemd units, cron entries, firewall rules, installed
packages, SUID/SGID binaries (content-hashed), and world-writable files — into
a single signable JSON manifest. Diff two snapshots to get a human-readable
report of exactly what changed between them.

```
statediff: host @ 2026-09-24T12:01Z  ->  host @ 2026-09-25T09:14Z

## listeners
  + tcp/0.0.0.0:4444

## suid_sgid
  ~ /usr/bin/passwd (sha256: "a1b2…" -> "c3d4…")

## world_writable
  + /etc/cron.d/backup
```

## Build

```sh
go build -o statediff .
```

## Use

```sh
statediff keygen -o host.key                       # one-time: ed25519 keypair
statediff snapshot -sign host.key -o before.json   # capture baseline
# ... time passes ...
statediff snapshot -sign host.key -o after.json    # capture again
statediff diff --verify before.json after.json     # verify + report changes
```

`diff` exits non-zero when there are differences (like `diff(1)`), so it drops
straight into scripts and CI.

## Commands

| command | purpose |
|---|---|
| `snapshot [-o FILE] [-sign KEY] [-roots a,b,c]` | capture state; sign optionally |
| `diff [--verify] [--json] [--ignore csv] <old> <new>` | compare two snapshots |
| `watch [--interval D] [--exec CMD] [--log FILE] [--state FILE] [--ignore csv]` | daemon: snapshot on a timer, alert on change |
| `keygen [-o KEY]` | generate an ed25519 signing keypair |
| `serve [--addr H:P] [--state F] [--log F]` | live read-only web dashboard |

`--roots` bounds the filesystem walk for SUID/SGID and world-writable files.
Default: `/etc,/bin,/sbin,/usr/bin,/usr/sbin,/usr/local,/opt`. Run as root for
complete coverage of cron spools and restricted directories.

## Sections captured

- **listeners** — real listeners only: TCP in LISTEN, plus UDP service ports (connected client flows and ephemeral high-port binds excluded); each tagged scope=loopback/any/iface
- **processes** — running executables, aggregated by path (PID churn is noise)
- **systemd_units** — service load/active/sub state
- **cron** — system + per-user crontab entries
- **firewall** — `iptables -S` and `nft list ruleset`
- **packages** — dpkg (or rpm) name + version
- **suid_sgid** — setuid/setgid files with sha256 (tampering shows as a change)
- **world_writable** — files writable by anyone

## Dashboard (GUI)

A live read-only web dashboard over the daemon's state and alert log:

```sh
sudo statediff serve --addr 127.0.0.1:8787
# then open http://127.0.0.1:8787
```

- Section-count cards (click one to list its items), an auto-refreshing alert
  timeline with add/remove/change badges, expandable change detail, and a filter.
- A **"forklar" (explain) toggle** adds plain-Norwegian descriptions to every card,
  a legend for + / − / ~, and a per-change explanation, for non-technical readers.
  The choice is remembered per browser.
- Needs root to read `/var/lib/statediff` and `/var/log/statediff`, and binds to
  loopback only. Do not expose it off-box.

## Watch daemon

Run `watch` to snapshot on an interval and alert whenever state changes since the
previous tick:

```sh
statediff watch --interval 60s --ignore comm:kworker \
  --state /var/lib/statediff/state.json \
  --log   /var/log/statediff.jsonl \
  --exec  'notify-send "statediff" "$STATEDIFF_ADDED added, $STATEDIFF_REMOVED removed"'
```

- **Alerts** print to stdout (add `--json` for machine-readable records); status
  lines go to stderr so stdout stays clean.
- **`--exec CMD`** runs `sh -c CMD` on each change, with the human report on stdin
  and `STATEDIFF_HOST/TIME/ADDED/REMOVED/CHANGED` in the environment. Wire it to
  `notify-send`, `mail`, or a `curl` webhook.
- **`--log FILE`** appends one JSON record per alert (JSONL).
- **`--state FILE`** persists the latest snapshot, so a restart resumes from the
  last baseline instead of re-alerting on everything.
- **`--ignore a,b`** drops changes whose section or key contains any substring.
  `comm:kworker` silences kernel-thread churn; the watcher never alerts on itself.
- **`--once`** does a single comparison and exits — drop it in cron instead of
  running a long-lived process.

The daemon shuts down cleanly on SIGINT/SIGTERM.

## Signing

Snapshots are wrapped in an envelope with an ed25519 signature over the exact
snapshot bytes. `diff --verify` rejects any snapshot whose body was altered by
even one byte, so a stored baseline can be trusted as evidence.

## Install as a systemd service

```sh
sudo packaging/install.sh          # builds if needed, installs binary+unit+config
sudo systemctl enable --now statediff
```

- Config: `/etc/statediff/statediff.conf` (interval, roots, ignore). Edit, then
  `sudo systemctl restart statediff`.
- Status output: `journalctl -u statediff -f`
- Change alerts: `tail -f /var/log/statediff/alerts.jsonl`
- Data dirs `/var/lib/statediff` and `/var/log/statediff` are created by systemd.
- Remove with `sudo packaging/uninstall.sh` (leaves data behind).

The unit runs as root (needed to read every process and cron spool) with light
hardening; it intentionally avoids sandboxing that would hide the system it
monitors. GUI `notify-send` hooks do not work from a system service — use the
JSONL log, `logger`, or a webhook `curl` in `--exec` instead.

## Status

Prototype. Linux-only. Best-effort collectors degrade gracefully when a tool or
path is unavailable (e.g. no systemd, no nft).
