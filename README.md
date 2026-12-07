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

## Install on Arch Linux

```
./install.sh            # writes systemd/* to ~/.config/systemd/user (pointing at this checkout),
                        # enables and restarts them; re-run after updating the code
npu-sentry status:      python3 -m npu_sentry status [--hours 24]
### Requirements

- Arch Linux on x86-64, a supported AMD Ryzen AI NPU, and a working `amdxdna`
  driver and firmware. See [FastFlowLM's Linux setup guide](https://fastflowlm.com/docs/install_lin/)
  for hardware, kernel, firmware, and device access requirements.
- The package requires `fastflowlm` and `xrt-plugin-amdxdna`, along with
  Python, systemd, iproute2, procps-ng, and libnotify. Arch's [FastFlowLM package](https://archlinux.org/packages/extra/x86_64/fastflowlm/)
  supplies `/usr/bin/flm`. Install NetworkManager if you want the Wi-Fi collector.
- A desktop notification daemon on the same user session is required for pop-ups.
  Collection and database status work independently of pop-up delivery.
- The serving user needs the `qwen3-it:4b` model in their FastFlowLM cache. Model
  weights are downloaded separately and are reused if they are already present.

### Build and install

From the checkout, as your ordinary user, run:

```sh
sudo pacman -S --needed base-devel
makepkg --syncdeps --install
```

`./install.sh` runs the same build and install command. To build an archive
without installing, run `makepkg` once the dependencies are present.
The package installs `/usr/bin/npu-sentry` and user units in
`/usr/lib/systemd/user`. It leaves service activation and model setup to each user.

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
### Migrate from the checkout-based service install

If you used the old installer, stop and disable its units first. Move the old
unit files out of the systemd user unit search path so they cannot shadow the
packaged copies. Keep any custom settings as drop-ins.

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
systemctl --user show -p FragmentPath npu-sentry-collect.service
```
python3 -m unittest discover -s tests -t .
NPU_SENTRY_STATE=/tmp/sentry-test python3 -m tests.inject_synthetic
NPU_SENTRY_STATE=/tmp/sentry-test NPU_SENTRY_NOTIFY_MIN=9 python3 -m npu_sentry triage

The reported fragment should be under `/usr/lib/systemd/user/`. The package
continues using `~/.local/state/npu-sentry`, so the event database and baselines
carry over. On the first run, the legacy pacman offset is replaced with a
file-identity checkpoint and the current package log is replayed.

### Prepare FastFlowLM and start monitoring

Run the following as the desktop user who will run the services:

```sh
flm validate
flm list --filter installed
flm pull qwen3-it:4b
systemctl --user daemon-reload
systemctl --user enable --now flm-sentry.service npu-sentry-collect.service npu-sentry-triage.timer
```

Skip the pull if the model is already installed. FastFlowLM listens on
`127.0.0.1:52625` with CORS disabled. If you already run an FLM instance on
that port with the same model, leave `flm-sentry.service` disabled and use
the existing instance. The collector and timer can start independently.

Verify the listener, timers, and first collection pass:

```sh
curl -fsS http://127.0.0.1:52625/v1/models
systemctl --user list-timers npu-sentry-triage.timer
systemctl --user start npu-sentry-triage.service
npu-sentry status --hours 24
```

## Operating the monitor

- The collector learns its first successful snapshot silently, then polls every
  30 seconds. Journal and package streams start at their current end on a fresh
  installation. Triage runs every five minutes and uses rules if FLM is unavailable.
- Use `npu-sentry status --hours 24` to see collector health, pending
  notifications, last-run times, and recent alerts. Run
  `systemctl --user start npu-sentry-triage.service` for an immediate pass.
- State lives in `~/.local/state/npu-sentry`. It includes `sentry.db`,
  `triage.jsonl`, and optional reports under `reports/`. When taking a backup,
  stop collection and triage first and copy the entire state directory.
- If a local OpenAI-compatible secondary model is already listening at
  `http://127.0.0.1:8080/v1`, high alerts can generate an investigation note.
  The package does not start a secondary server.

### Configure or troubleshoot

Edit the triage service with `systemctl --user edit npu-sentry-triage.service`.
For example, to deliver desktop notifications only for high alerts, add:

```ini
[Service]
Environment=NPU_SENTRY_NOTIFY_MIN=3
```

The default is `2` (medium and high). The service also accepts
`NPU_SENTRY_FLM`, `NPU_SENTRY_MODEL`, and `NPU_SENTRY_BIG` for the
primary API base URL, primary model tag, and secondary API base URL. If you
change the served FLM model or port, update both its service and the triage
settings. Keep the API URLs on loopback to keep event data on this machine.

```sh
journalctl --user -u flm-sentry.service -b
journalctl --user -u npu-sentry-collect.service -u npu-sentry-triage.service -b
notify-send 'NPU Sentry' 'Desktop notification test'
```

- If `flm validate` fails, check NPU device access, the kernel driver,
  firmware, and the XRT plugin against the [Linux setup guide](https://fastflowlm.com/docs/install_lin/).
- If systemd reports a limit error starting FLM, check
  `systemctl --user show flm-sentry.service -p LimitMEMLOCK`. FLM's unit
  requests unlimited locked memory; the user manager needs a sufficiently high
  hard limit. A host PAM limits change requires a fresh login session or reboot.
- If the system journal appears incomplete, run `journalctl -n 20` as the
  service user to check access. The collector can only see entries readable by
  that user.
- If events are recorded but alerts remain queued, check the desktop notification
  daemon and the triage journal. Delivery is retried on later passes.

### Stop or uninstall

```sh
systemctl --user disable --now npu-sentry-triage.timer npu-sentry-collect.service flm-sentry.service
systemctl --user stop npu-sentry-triage.service
sudo pacman -R npu-sentry
systemctl --user daemon-reload
```

Your event database, model cache, and user drop-ins remain available after removal.

## Testing from the checkout

```sh
test_state=$(mktemp -d)
NPU_SENTRY_STATE="$test_state" python3 -m tests.inject_synthetic
NPU_SENTRY_STATE="$test_state" NPU_SENTRY_NOTIFY_MIN=9 python3 -m npu_sentry triage
NPU_SENTRY_STATE="$test_state" python3 -m npu_sentry status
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
