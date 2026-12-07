# npu-sentry

Local-only host security monitor for a single Linux machine. Fixed rules and collectors detect;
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

## Collectors (phase 1, no root)

| Collector | Source | Detects |
|---|---|---|
| journal | `journalctl -o json --after-cursor` | ufw blocks, sudo use/failures, auth failures, sshd, polkit, unit failures, coredumps |
| pacman | `/var/log/pacman.log` offset | installs/removals; upgrades as one batch |
| listeners | `ss -tulnp` + `docker-proxy` args | new network-exposed listeners (high), new loopback programs (info) |
| outbound | `ss -tunp state established` | first connection per program, executable path, and peer port; exe in /tmp, Downloads, ~/.cache = high |
| files | full-file SHA-256 + line change counts for persistence paths | ssh keys, PAM, ld.so.preload, systemd units, autostart, shell rc, Hyprland config |
| usb | `/sys/bus/usb/devices` | new devices; keyboard-class = medium |
| wifi | `nmcli` | new network / AP; known SSID changing security type = high |

The first snapshot of each kind is learned silently as the baseline (so services that already
exist when it starts do not alert). Stream collectors resume from a saved journal cursor or a
log position tied to the file identity. Detected gaps and failed probes are visible in triage
and status.

## osquery rule packs (v0.2)

Detections can also be written as [osquery](https://osquery.io) SQL, one YAML file per rule,
in `rules/osquery/` (packaged) or `~/.config/npu-sentry/rules/osquery/` (yours; same `id`
overrides a packaged rule):

```yaml
id: tmp-exec
description: Process running from a scratch or download directory
sql: >
  SELECT pid, name, path, cmdline FROM processes
  WHERE path LIKE '/tmp/%' OR path LIKE '/dev/shm/%' OR path LIKE '%/Downloads/%'
severity: 3          # 0 info .. 3 high; a rule-high can never be lowered by the model
mode: new            # new: learn silently, then alert on unseen rows | always: alert on any row
key: [path]          # columns identifying a finding (default: all)
summary: "{name} running from {path}"
interval: 60         # seconds (default 300)
realert: 21600       # 'always' mode re-alert window (default 6 h)
root: false          # only useful when run by root
```

The packaged pack has 16 rules: programs in /tmp or Downloads (running, listening,
connecting), reverse-shell pattern, deleted binaries, LD_PRELOAD, SSH authorized keys,
extra uid-0 accounts, new users, setuid binaries, kernel modules, systemd units outside
package directories, browser extensions, and (root) sudoers, crontab and privileged containers.
`python3 -m npu_sentry rules` lists them; `rules --run <id>` runs one now.

### Two ways to run them

**Privileged (recommended).** `osqueryd` runs the rules as a root system service; npu-sentry
stays unprivileged and only reads the results log. The root side has no model and no
network access; the model side never gets root. `new` rules become osquery *differential*
queries, `always` rules *snapshot* queries.

```
sudo pacman -S osquery
python3 -m npu_sentry osquery-config | sudo tee /etc/osquery/osquery.conf >/dev/null
sudo setfacl -m u:$USER:rx /var/log/osquery
sudo setfacl -d -m u:$USER:r /var/log/osquery     # results log readable by you only
sudo systemctl enable --now osqueryd
python3 -m npu_sentry rules                        # should say: mode: osqueryd results log
```

Re-run the `osquery-config | sudo tee` step after changing rules; npu-sentry raises an alert
if the installed config no longer matches the rules.

**Unprivileged fallback.** If there is no osqueryd results log but `osqueryi` is installed,
npu-sentry runs the non-root rules itself as your user (it sees only your own processes).

Avoid giving yourself `sudo osqueryi` instead: osquery can read any file, so that is
equivalent to passwordless root read access.

## Safety rules

- Log text is untrusted. It is passed to the model as data; the model has no tools and its
  output only sets a severity and a one-line reason (HTML-escaped before notifying).
- Model ratings cannot lower a rule severity. Investigation notes use fixed assessment text.
- Notifications are queued in SQLite and retried on subsequent triage runs after delivery errors.
- The state directory is private to the service user. File monitoring retains fingerprints
  and change counts instead of new raw snapshots and diffs. Historical database data is
  retained and protected by the same directory permissions.
- If the NPU service is down, rule severities are used and alerts still fire.

## Install

```
./install.sh            # writes systemd/* to ~/.config/systemd/user (pointing at this checkout),
                        # enables and restarts them; re-run after updating the code
npu-sentry status:      python3 -m npu_sentry status [--hours 24]
```

`flm-sentry.service` needs memlock unlimited (`/etc/security/limits.d/99-amdxdna.conf`);
the user manager only picks that up after a full logout or reboot.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `NPU_SENTRY_STATE` | `~/.local/state/npu-sentry` | database, triage log, reports |
| `NPU_SENTRY_FLM` | `http://127.0.0.1:52625/v1` | FastFlowLM endpoint |
| `NPU_SENTRY_MODEL` | `qwen3-it:4b` | triage model |
| `NPU_SENTRY_BIG` | `http://127.0.0.1:8080/v1` | optional escalation model |
| `NPU_SENTRY_NOTIFY_MIN` | `2` | lowest severity that notifies |
| `NPU_SENTRY_CONTEXT` | generic | one-paragraph description of what is normal on your machine |

## Requirements

Linux with an AMD Ryzen AI (XDNA 2) NPU, the in-kernel `amdxdna` driver, FastFlowLM and a
matched XRT + `xrt-plugin-amdxdna` pair; Python 3.11+, `ss`, `nmcli`, `notify-send`.
Optional: `osquery` and `python-yaml` for the osquery rule packs.
Read access to the system journal (e.g. membership of `wheel`/`systemd-journal`).

## Testing

```
python3 -m unittest discover -s tests -t .
NPU_SENTRY_STATE=/tmp/sentry-test python3 -m tests.inject_synthetic
NPU_SENTRY_STATE=/tmp/sentry-test NPU_SENTRY_NOTIFY_MIN=9 python3 -m npu_sentry triage
```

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

## Privileged setup (osqueryd + auditd + memlock)

```
./privileged-setup.sh      # shows and runs each sudo step; re-run after changing rules
./install.sh               # user services, running from this checkout
```

`privileged-setup.sh` installs osquery and writes its config from the rules, gives you
read access to the osquery results log (ACL), installs the audit rules and sets
`log_group`, enables `osqueryd`, `auditd` and `audit-rules`, and sets memlock to unlimited.
It keeps the original `osquery.conf` and `auditd.conf` as `*.npu-sentry-orig`.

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
