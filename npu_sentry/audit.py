"""auditd collector: read /var/log/audit/audit.log for npu-sentry's own rules.

Rules live in audit/60-npu-sentry.rules; every rule has a key starting with
`npus_`. The log is made readable without root by setting `log_group` in
/etc/audit/auditd.conf to a group the user is in (see privileged-setup.sh).

Records of one kernel event share a serial (msg=audit(<time>:<serial>)) and are
grouped before an event is emitted. Incomplete trailing events are held back
until the next pass.
"""
import os
import re
from pathlib import Path

from . import store

AUDIT_LOG = Path(os.environ.get("NPU_SENTRY_AUDIT_LOG", "/var/log/audit/audit.log"))
MAX_READ = 8 * 1024 * 1024

# key: (severity, description)
KEYS = {
    "npus_exec_scratch": (2, "program executed from /tmp or /var/tmp"),
    "npus_exec_shm": (3, "program executed from /dev/shm"),
    "npus_identity": (2, "account database written"),
    "npus_priv": (3, "sudoers written"),
    "npus_pam": (3, "PAM / security configuration written"),
    "npus_preload": (3, "/etc/ld.so.preload written"),
    "npus_persist": (2, "system persistence location written"),
    "npus_ssh": (3, "SSH server or root SSH configuration written"),
    "npus_module": (1, "kernel module loaded or removed"),
    "npus_ptrace": (2, "process attached another process with ptrace"),
    "npus_audit_cfg": (3, "audit configuration written"),
    "npus_audit_tool": (2, "audit control tool executed"),
}

# Programs that routinely cause these events. Their events drop to `sev`.
EXPECTED = {
    "npus_identity": ({"pacman", "systemd-sysusers", "useradd", "usermod", "groupadd",
                       "passwd", "chsh", "chfn", "gpasswd"}, 1),
    "npus_persist": ({"pacman", "systemctl", "systemd", "systemd-tmpfiles"}, 1),
    "npus_pam": ({"pacman"}, 1),
    "npus_priv": ({"pacman", "visudo"}, 2),
    "npus_module": ({"modprobe", "kmod", "systemd-udevd", "systemd-modules-load"}, 0),
    "npus_audit_cfg": ({"pacman", "auditd"}, 1),
    "npus_audit_tool": ({"augenrules", "systemd"}, 0),
    "npus_ptrace": ({"gdb", "strace", "ltrace", "lldb", "perf", "systemd-coredump"}, 1),
}

LINE_RE = re.compile(r"^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):\s?(.*)$")
FIELD_RE = re.compile(r'(\w+)=("([^"]*)"|\S+)')
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
UNSET_AUID = {"4294967295", "-1", "unset"}


def parse_fields(text):
    """Parse raw and ENRICHED (after \\x1d) key=value pairs."""
    out = {}
    for part in text.split("\x1d"):
        for k, whole, quoted in FIELD_RE.findall(part):
            out[k] = quoted if whole.startswith('"') else whole
    return out


def unhex(v):
    if v and len(v) % 2 == 0 and HEX_RE.match(v):
        try:
            return bytes.fromhex(v).replace(b"\x00", b" ").decode(errors="replace").strip()
        except ValueError:
            return v
    return v


def summarise(records):
    """records: list of (type, fields). Return (rule_key, detail) or None."""
    d = {"paths": [], "argv": []}
    key = None
    for rtype, f in records:
        if rtype == "SYSCALL":
            k = f.get("key", "")
            key = k if k.startswith("npus_") else (unhex(k) if unhex(k).startswith("npus_") else None)
            d.update(exe=f.get("exe"), comm=f.get("comm"), success=f.get("success"),
                     syscall=f.get("SYSCALL", f.get("syscall")),
                     auid=f.get("AUID", f.get("auid")), uid=f.get("UID", f.get("uid")),
                     pid=f.get("pid"), ppid=f.get("ppid"))
        elif rtype == "EXECVE":
            argc = int(f.get("argc", "0") or 0)
            d["argv"] = [unhex(f.get(f"a{i}", "")) for i in range(min(argc, 12))]
        elif rtype == "PATH":
            if f.get("name") not in (None, "(null)"):
                d["paths"].append(unhex(f["name"]))
        elif rtype == "PROCTITLE":
            d["cmdline"] = unhex(f.get("proctitle", ""))[:300]
        elif rtype == "CWD":
            d["cwd"] = unhex(f.get("cwd", ""))
    return (key, d) if key else None


def emit(c, key, d):
    sev, desc = KEYS.get(key, (1, key))
    comm = (d.get("comm") or "").strip()
    exp = EXPECTED.get(key)
    if exp and comm in exp[0]:
        sev = min(sev, exp[1])
    if key in ("npus_audit_cfg", "npus_audit_tool") and d.get("auid") in UNSET_AUID:
        sev = min(sev, 1)  # boot-time rule loading, not a logged-in user
    who = d.get("auid") if d.get("auid") not in UNSET_AUID else "system"
    target = ", ".join(p for p in d["paths"] if p)[:160] or (d.get("cmdline") or "")[:160]
    prog = d.get("exe") or comm or "?"
    failed = " (failed)" if d.get("success") == "no" else ""
    summary = f"{desc}: {prog} -> {target} by {who}{failed}"
    ident = d["paths"][-1] if key.startswith("npus_exec") and d["paths"] else target
    store.add_event(c, "auditd", "audit", f"{key} {prog} {ident}"[:400], summary, d, sev)


def special(c, rtype, f):
    """Records that matter on their own: rule removal and auditd stopping."""
    if rtype == "CONFIG_CHANGE" and "remove_rule" in f.get("op", "") \
            and "npus_" in (f.get("key", "") + unhex(f.get("key", ""))):
        store.add_event(c, "auditd", "audit", "rule removed",
                        f"npu-sentry audit rule removed by auid {f.get('AUID', f.get('auid', '?'))}",
                        f, 3)
    elif rtype == "DAEMON_END":
        store.add_event(c, "auditd", "audit", "auditd stopped",
                        "auditd stopped (audit events are not being recorded)", f, 2)


HOLD_SECONDS = 2.0


def process(c, lines, now=None):
    """lines: list of decoded log lines (complete). Returns number of lines consumed."""
    now = now or __import__("time").time()
    groups, order, stamp = {}, [], {}
    line_group = []
    for line in lines:
        m = LINE_RE.match(line)
        if not m:
            line_group.append(None)
            continue
        rtype, ts, serial, rest = m.groups()
        if serial not in groups:
            groups[serial] = []
            order.append(serial)
            stamp[serial] = float(ts)
        groups[serial].append((rtype, parse_fields(rest)))
        line_group.append(serial)
    # The last event may still be missing records. auditd does not write EOE to the log,
    # so hold a trailing syscall event only briefly: its records are written together.
    hold = None
    if order:
        last = groups[order[-1]]
        types = {t for t, _ in last}
        if "SYSCALL" in types and "EOE" not in types and now - stamp[order[-1]] < HOLD_SECONDS:
            hold = order[-1]
    for serial in order:
        if serial == hold:
            continue
        recs = groups[serial]
        for rtype, f in recs:
            special(c, rtype, f)
        r = summarise(recs)
        if r:
            emit(c, *r)
    if hold is None:
        return len(lines)
    return line_group.index(hold)


def collect_audit(c):
    if not AUDIT_LOG.parent.exists():
        return
    day = int(__import__("time").time() // 86400)
    try:
        st = AUDIT_LOG.stat()
    except PermissionError:
        _report_once(c, day)
        return
    except FileNotFoundError:
        return
    if not os.access(AUDIT_LOG, os.R_OK):
        _report_once(c, day)
        return
    pos = store.kv_get(c, "audit_pos")
    if pos is None:  # first run: start at the end, do not replay history
        store.kv_set(c, "audit_pos", {"ino": st.st_ino, "off": st.st_size})
        return
    if pos["ino"] != st.st_ino or pos["off"] > st.st_size:  # rotated / truncated
        pos = {"ino": st.st_ino, "off": 0}
    with open(AUDIT_LOG, "rb") as f:
        f.seek(pos["off"])
        data = f.read(MAX_READ)
    end = data.rfind(b"\n") + 1
    raw_lines = data[:end].split(b"\n")[:-1] if end else []
    lines = [l.decode(errors="replace") for l in raw_lines]
    used = process(c, lines)
    pos["off"] += sum(len(l) + 1 for l in raw_lines[:used])
    store.kv_set(c, "audit_pos", pos)


def _report_once(c, day):
    if store.kv_get(c, "audit_unreadable_day") == day:
        return
    store.kv_set(c, "audit_unreadable_day", day)
    store.add_event(c, "auditd", "collector_error", "audit log unreadable",
                    f"{AUDIT_LOG} is not readable: set log_group in /etc/audit/auditd.conf "
                    "to a group you are in (privileged-setup.sh does this)", None, 1)
