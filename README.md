# npu-sentry

Local-only host security monitor for a single Arch Linux machine. Fixed rules and collectors detect;
a small model on the Ryzen AI NPU (FastFlowLM) triages; nothing leaves the machine.

```
collectors (30 s) ──► SQLite (~/.local/state/npu-sentry/sentry.db)
                          │
            triage timer (5 min) ──► FLM qwen3-it:4b on NPU (127.0.0.1:52625)
                          │                 │ severity + reason (JSON only, no tools)
                          ▼                 ▼
               notify-send (medium+)   triage.jsonl
                          │
              high only ──► big model on llama-server :8080 if already running
                            → ~/.local/state/npu-sentry/reports/*.md
```

## Collectors (no root)

| Collector | Source | Detects |
|---|---|---|
| journal | `journalctl -o json --cursor` | ufw blocks, sudo use/failures, auth failures, sshd, polkit, unit failures, coredumps |
| pacman | `/var/log/pacman.log` position tied to file identity | installs/removals; upgrades as one batch |
| listeners | `ss -tulnp` + `docker-proxy` args | new network-exposed listeners (high), new loopback programs (info) |
| outbound | `ss -tunp state established` | first connection per program, executable path, and peer port; exe in /tmp, Downloads, ~/.cache = high |
| files | SHA-256 + per-line fingerprints for persistence paths | ssh keys, PAM, ld.so.preload, systemd units, autostart, shell rc, Hyprland config |
| usb | `/sys/bus/usb/devices` | new devices; keyboard-class = medium |
| wifi | `nmcli` | new network / AP; known SSID changing security type = high |
| osquery | osqueryd results log, or `osqueryi` | rule packs, see below |
| audit | `/var/log/audit/audit.log` | `npus_*` kernel audit rules, see below |

The first snapshot of each kind is learned silently as the baseline (so services that already
exist when it starts do not alert). Stream collectors resume from a saved journal cursor or a
log position tied to the file identity. Detected gaps and failed probes are visible in triage
and status.

File monitoring keeps fingerprints and change counts, not file contents. Added lines are
kept (up to 20, 300 characters each) only for high-severity files such as
`authorized_keys`, and for any added line matching a danger pattern (pipe-to-shell,
`/dev/tcp`, `LD_PRELOAD`, executing or sourcing from /tmp, /var/tmp or /dev/shm). A watched
file that cannot be read raises a medium alert and does not stop monitoring of the others.

## osquery rule packs (v0.2)

Detections can also be written as [osquery](https://osquery.io) SQL, one YAML file per rule,
in `rules/osquery/` (packaged, `/usr/share/npu-sentry/rules/osquery`) or
`~/.config/npu-sentry/rules/osquery/` (yours; same `id` overrides a packaged rule):

```yaml
id: tmp-exec
description: Process running from a scratch or download directory
sql: >
  SELECT pid, name, path, cmdline FROM processes
  WHERE path LIKE '/tmp/%' OR path LIKE '/dev/shm/%' OR path LIKE '%/Downloads/%'
severity: 3          # 0 info .. 3 high; the model can never lower a rule severity
mode: new            # new: learn silently, then alert on unseen rows | always: alert on any row
key: [path]          # columns identifying a finding (default: all)
summary: "{name} running from {path}"
interval: 60         # seconds (default 300)
realert: 21600       # 'always' mode re-alert window (default 6 h)
root: false          # only useful when run by root
```

Rules may not use tables that make network requests or read file contents (`curl`,
`curl_certificate`, `carves`, `yara`, `yara_events`, `augeas`, `file_lines`).

The packaged pack has 16 rules: programs in /tmp or Downloads (running, listening,
connecting), reverse-shell pattern, deleted binaries, LD_PRELOAD, SSH authorized keys,
extra uid-0 accounts, new users, setuid binaries, kernel modules, systemd units outside
package directories, browser extensions, and (root) sudoers, crontab and privileged containers.
`npu-sentry rules` lists them; `npu-sentry rules --run <id>` runs one now.

### Two ways to run them

**Privileged (recommended).** `osqueryd` runs the rules as a root system service; npu-sentry
stays unprivileged and only reads the results log. The root side has no model and no
network access; the model side never gets root. `new` rules become osquery *differential*
queries, `always` rules *snapshot* queries. Only the **packaged, root-owned** rules are
given to osqueryd: your own rule files are writable by anything running as you, so they are
never run as root. `privileged-setup.sh` (below) does the setup.

**Unprivileged fallback.** If there is no osqueryd results log but `osqueryi` is installed,
npu-sentry runs the non-root rules, including your own, as your user (it sees only your own
processes).

Avoid giving yourself `sudo osqueryi` instead: osquery can read any file, so that is
equivalent to passwordless root read access.

## auditd (v0.3)

`audit/60-npu-sentry.rules` adds kernel audit rules, each keyed `npus_*`. npu-sentry reads
`/var/log/audit/audit.log` unprivileged (auditd's `log_group` is set to a group you are in),
groups each event's records and emits one event per kernel event.

| Key | Watches | Severity |
|---|---|---|
| `npus_exec_shm` | execution from /dev/shm | 3 |
| `npus_exec_scratch` | execution from /tmp, /var/tmp | 2 |
| `npus_priv` | /etc/sudoers, /etc/sudoers.d/ written | 3 |
| `npus_pam` | /etc/pam.d/, /etc/security/ written | 3 |
| `npus_preload` | /etc/ld.so.preload written | 3 |
| `npus_ssh` | sshd_config(.d), /root/.ssh written | 3 |
| `npus_audit_cfg` | /etc/audit/ written | 3 |
| `npus_identity` | passwd, shadow, group, gshadow written | 2 |
| `npus_persist` | systemd system units, cron, xdg autostart, profile.d, udev rules written | 2 |
| `npus_ptrace` | ptrace attach / seize (process injection) | 2 |
| `npus_audit_tool` | auditctl / augenrules executed | 2 |
| `npus_module` | kernel module load / unload syscalls | 1 |

Events caused by the expected tool (pacman writing /etc/passwd, systemctl writing units,
udev loading modules, gdb/strace attaching) are lowered automatically. Removing an `npus_`
audit rule raises a high alert; auditd stopping raises a medium one.

## Safety rules

- Log text is untrusted. It is passed to the model as data; the model has no tools and its
  output only sets a severity and a one-line reason (HTML-escaped before notifying).
- Model ratings cannot lower a rule severity, so a fake or hijacked model endpoint cannot
  suppress alerts. Investigation notes use fixed assessment text.
- sudo command lines and file contents are never sent to the model.
- Notifications are queued in SQLite and retried on subsequent triage runs after delivery errors.
- The state directory is private to the service user (0700, files 0600, no symlinks).
- If the NPU service is down, rule severities are used and alerts still fire.

## Install on Arch Linux

### Requirements

- Arch Linux on x86-64, a supported AMD Ryzen AI NPU, and a working `amdxdna`
  driver and firmware. See [FastFlowLM's Linux setup guide](https://fastflowlm.com/docs/install_lin/)
  for hardware, kernel, firmware, and device access requirements.
- The package requires `fastflowlm`, `xrt-plugin-amdxdna`, `python-yaml`, Python, systemd,
  iproute2, procps-ng and libnotify. Optional: NetworkManager (Wi-Fi collector), `osquery`,
  `audit` and `acl` (privileged setup).
- A desktop notification daemon on the same user session is required for pop-ups.
  Collection and database status work independently of pop-up delivery.
- Read access to the system journal (e.g. membership of `wheel`/`systemd-journal`).
- The serving user needs the `qwen3-it:4b` model in their FastFlowLM cache.

### Build, install and start

From the checkout, as your ordinary user:

```sh
sudo pacman -S --needed base-devel
flm pull qwen3-it:4b        # skip if already installed
./install.sh                # moves old checkout units aside, makepkg --syncdeps --install,
                            # then enables and restarts the packaged user units
./privileged-setup.sh       # optional: osqueryd, auditd, memlock (shows and runs each sudo step)
```

The package installs `/usr/bin/npu-sentry`, the code, rules and audit rules under
`/usr/share/npu-sentry`, and user units in `/usr/lib/systemd/user`. To build an archive
without installing, run `makepkg`.

`privileged-setup.sh` uses the installed package's root-owned rules when the package is
present (it warns if it has to fall back to the checkout). It installs osquery and writes its
config, gives you read access to the osquery results log (ACL), installs the audit rules and
sets `log_group`, enables `osqueryd`, `auditd` and `audit-rules`, and sets memlock to
unlimited. It keeps the original `osquery.conf` and `auditd.conf` as `*.npu-sentry-orig`.
Re-run it after updating the package; npu-sentry raises an alert if the installed osquery
config no longer matches the rules.

FastFlowLM listens on `127.0.0.1:52625` with CORS disabled. If you already run an FLM
instance on that port with the same model, leave `flm-sentry.service` disabled.

Verify:

```sh
curl -fsS http://127.0.0.1:52625/v1/models
systemctl --user list-timers npu-sentry-triage.timer
systemctl --user start npu-sentry-triage.service
npu-sentry status --hours 24
npu-sentry rules            # should say: mode: osqueryd results log
```

### Migrate from the checkout-based service install

Earlier versions wrote units to `~/.config/systemd/user` pointing at the checkout. Those
shadow the packaged units. `./install.sh` stops them and moves them to
`~/.local/state/npu-sentry-legacy-units/<date>/` automatically (drop-ins in `*.d/` are kept),
and refuses to start if any unit still loads from outside `/usr/lib/systemd/user`.
To do it by hand instead:

```sh
systemctl --user disable --now npu-sentry-triage.timer npu-sentry-collect.service flm-sentry.service
systemctl --user stop npu-sentry-triage.service
mkdir -p ~/.local/state/npu-sentry-legacy-units
for unit in flm-sentry.service npu-sentry-collect.service npu-sentry-triage.service npu-sentry-triage.timer; do
    if [ -f "$HOME/.config/systemd/user/$unit" ]; then
        mv -i "$HOME/.config/systemd/user/$unit" "$HOME/.local/state/npu-sentry-legacy-units/"
    fi
done
systemctl --user daemon-reload
systemctl --user show -p FragmentPath npu-sentry-collect.service   # should be under /usr/lib/systemd/user/
```

The package keeps using `~/.local/state/npu-sentry`, so the event database and baselines
carry over. A legacy pacman offset is converted in place (no replay of the package log).
Re-run `./privileged-setup.sh` so osqueryd uses the packaged rules.

## Operating the monitor

- `npu-sentry status --hours 24` shows collector health, pending notifications, last-run
  times, and recent alerts. `systemctl --user start npu-sentry-triage.service` runs a pass now.
- State lives in `~/.local/state/npu-sentry` (`sentry.db`, `triage.jsonl`, `reports/`). For a
  backup, stop collection and triage first and copy the whole directory.
- If a local OpenAI-compatible secondary model is already listening at
  `http://127.0.0.1:8080/v1`, high alerts can generate an investigation note.
  The package does not start a secondary server.

### Ignore rules

Known-good activity that keeps raising alerts is ignored with rules in
`~/.config/npu-sentry/ignore.yaml`. It is plain config: edit it, and the next collection uses
it, with no rebuild, reinstall or restart. The workflow:

1. `npu-sentry status` lists alerts with their event IDs (`#3683`).
2. `npu-sentry event 3683` prints every field of that event under the name a rule uses.
3. Write a rule that matches those fields as narrowly as you can.
4. `npu-sentry ignores` validates the file and replays the last week of stored events against
   it, showing what each rule would hide, before you trust it.

Any field of an event can be matched with `match:`. Every listed field must match its glob,
and a list of globs matches if any of them does. Fields are `source`, `kind`, `key`, `summary`,
and `detail.<name>`, with dots for nested values and numbers for list items (`detail.argv.1`).
If a field holds a list, the glob matches when any element matches.

```yaml
- id: mdns-blocks
  reason: ufw blocking mDNS multicast is normal on this network
  sources: [journal]
  match:
    kind: ufw
    summary: "*DST=224.0.0.251*"
```

Rules about programs or files should use `path`, which adds a stronger guarantee. For example,
an AppImage always runs from a fresh `/tmp/.mount_*` directory:

```yaml
- id: haven-appimage
  reason: Haven desktop app, run as an AppImage from a FUSE mount in /tmp
  path: /tmp/.mount_Haven-*/*        # glob on the program or file path
  fuse_source: Haven-*.AppImage      # optional: path must be inside a FUSE mount from this image
  sources: [osquery, sockets]        # optional: only these collectors
```

An auditd exec event also names the interpreter and loader. `with` lists such helper
paths, `user` limits a rule to one user, and `key` to one detector (glob on the event key):

```yaml
- id: timeshift-scheduled
  reason: Timeshift's scheduled check runs a generated script from /tmp as root
  path: /tmp/timeshift-*/*
  with: [/usr/bin/env, /lib64/ld-linux-*.so.*]
  user: root
  key: "npus_exec_scratch *"
  sources: [auditd]
```

An event is ignored only if at least one path matches `path` and every other path it names
matches `path` or a `with` helper, so a rule for one program cannot hide an event that also
involves another. A rule without `path` has no such guarantee, so keep its `match` narrow.
A rule needs an `id`, a `reason`, and at least one of `path`, `key` or `match`. Catch-all
globs (`*`) are rejected, as are unknown fields, so a typo can't silently widen a rule.
`fuse_source` makes the rule
hold only for the real mount: a directory someone creates with the same name does not match.
Ignored events are still stored, as info with the verdict `ignored (<id>)`; they are never sent
to the model and never notify. `npu-sentry status` lists the rules, how many events each
ignored, and any errors in the file. The file is watched: editing it raises a high alert.
Changes apply at the next collection; nothing needs restarting.

### Configuration (environment variables)

Set these with `systemctl --user edit npu-sentry-triage.service` (or `-collect`), e.g.
`[Service]` / `Environment=NPU_SENTRY_NOTIFY_MIN=3`.

| Variable | Default | Purpose |
|---|---|---|
| `NPU_SENTRY_STATE` | `~/.local/state/npu-sentry` | database, triage log, reports |
| `NPU_SENTRY_FLM` | `http://127.0.0.1:52625/v1` | FastFlowLM endpoint |
| `NPU_SENTRY_MODEL` | `qwen3-it:4b` | triage model |
| `NPU_SENTRY_BIG` | `http://127.0.0.1:8080/v1` | optional escalation model |
| `NPU_SENTRY_NOTIFY_MIN` | `2` | lowest severity that notifies |
| `NPU_SENTRY_FLM_WAIT` | `60` | seconds triage waits for FLM to start answering before using rule severities only |
| `NPU_SENTRY_CONTEXT` | generic | one-paragraph description of what is normal on your machine |

Keep the API URLs on loopback to keep event data on this machine.

### Troubleshooting

```sh
journalctl --user -u flm-sentry.service -b
journalctl --user -u npu-sentry-collect.service -u npu-sentry-triage.service -b
notify-send 'NPU Sentry' 'Desktop notification test'
```

- If `flm validate` fails, check NPU device access, the kernel driver, firmware, and the
  XRT plugin against the [Linux setup guide](https://fastflowlm.com/docs/install_lin/).
- If FLM fails with a limit error, check `systemctl --user show flm-sentry.service -p LimitMEMLOCK`.
  The user manager needs an unlimited memlock hard limit (`privileged-setup.sh` sets it);
  this takes effect after a fresh login or reboot.
- If the system journal appears incomplete, run `journalctl -n 20` as the service user.
- If alerts stay queued, check the notification daemon; delivery is retried on later passes.

### Stop or uninstall

```sh
systemctl --user disable --now npu-sentry-triage.timer npu-sentry-collect.service flm-sentry.service
systemctl --user stop npu-sentry-triage.service
sudo pacman -R npu-sentry
systemctl --user daemon-reload
```

Your event database, model cache, and user drop-ins remain after removal. The osquery and
audit configuration from `privileged-setup.sh` remain too; restore the `*.npu-sentry-orig`
files and remove `/etc/audit/rules.d/60-npu-sentry.rules` to undo them.

## Testing from the checkout

```sh
python3 -m unittest discover -s tests -t .
test_state=$(mktemp -d)
NPU_SENTRY_STATE="$test_state" python3 -m tests.inject_synthetic
NPU_SENTRY_STATE="$test_state" NPU_SENTRY_NOTIFY_MIN=9 python3 -m npu_sentry triage
NPU_SENTRY_STATE="$test_state" python3 -m npu_sentry status
```

## Not yet

- systemd-resolved DNS query logging
- Zeek on the Wi-Fi interface (official Docker image, host networking)

## Known limits

- A monitor on the machine it watches can be disabled by an attacker with root.
- Without root, `ss -p` cannot name other users' / root processes (shown as `?`).
- In the first test the model's ratings matched the rule severities exactly; it may be
  anchoring on the `rule_severity` field. Worth testing with that field hidden.

## License

Copyright 2026 Iain King. Licensed under the [Apache License, Version 2.0](LICENSE).
