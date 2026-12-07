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
| outbound | `ss -tunp state established` | first connection per program+port; exe in /tmp, Downloads, ~/.cache = high |
| files | sha256 + diff of persistence paths | ssh keys, PAM, ld.so.preload, systemd units, autostart, shell rc, Hyprland config |
| usb | `/sys/bus/usb/devices` | new devices; keyboard-class = medium |
| wifi | `nmcli` | new network / AP; known SSID changing security type = high |

The first snapshot of each kind is learned silently as the baseline (so services that already
exist when it starts do not alert). Stream collectors resume
from a saved cursor/offset, so events during sleep are caught up.

## Safety rules

- Log text is untrusted. It is passed to the model as data; the model has no tools and its
  output only sets a severity and a one-line reason (HTML-escaped before notifying).
- Rule-high (3) items can never be lowered by the model.
- If the NPU service is down, rule severities are used and alerts still fire.

## Install

```
./install.sh            # copies systemd/* to ~/.config/systemd/user and enables them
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
Read access to the system journal (e.g. membership of `wheel`/`systemd-journal`).

## Testing

```
NPU_SENTRY_STATE=/tmp/sentry-test python3 -m tests.inject_synthetic
NPU_SENTRY_STATE=/tmp/sentry-test NPU_SENTRY_NOTIFY_MIN=9 python3 -m npu_sentry triage
```

## Phase 2 (needs root)

- auditd with a focused rule set (exec, persistence paths, sudo)
- systemd-resolved DNS query logging
- Zeek on the Wi-Fi interface (official Docker image, host networking)

## Known limits

- A monitor on the machine it watches can be disabled by an attacker with root.
- Without root, `ss -p` cannot name other users' / root processes (shown as `?`).
- In the first test the model's ratings matched the rule severities exactly; it may be
  anchoring on the `rule_severity` field. Worth testing with that field hidden.

## License

Copyright 2026 Iain King. Licensed under the [Apache License, Version 2.0](LICENSE).
