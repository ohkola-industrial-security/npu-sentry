"""Collectors: turn local host state into events. No AI here.

Snapshot collectors (sockets, files, USB, Wi-Fi) compare against a baseline;
the first snapshot of each kind is learned silently. Stream collectors
(journal, pacman.log) resume from a saved cursor/offset, so nothing is lost
across sleep or restarts.
"""
import difflib
import glob
import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path

from . import store

HOME = Path.home()

# ---------------------------------------------------------------- helpers


def run(cmd, timeout=30):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def split_hostport(s):
    host, _, port = s.rpartition(":")
    host = host.strip("[]").split("%")[0]
    return host, port


def is_loopback(host):
    return host.startswith("127.") or host in ("::1", "localhost") or host.startswith("::ffff:127.")


def proc_name(line):
    m = re.search(r'users:\(\("([^"]+)",pid=(\d+)', line)
    return (m.group(1), int(m.group(2))) if m else ("?", None)


def exe_of(pid):
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return None


def docker_bindings():
    """host_ip:host_port -> container ip:port, from docker-proxy command lines."""
    out = {}
    for line in run(["ps", "-C", "docker-proxy", "-o", "args="]).splitlines():
        a = dict(re.findall(r"-(host-ip|host-port|container-ip|container-port) (\S+)", line))
        if "host-port" in a:
            out[a["host-port"]] = f"{a.get('container-ip', '?')}:{a.get('container-port', '?')}"
    return out


def diff_snapshot(c, kind, current, make_event):
    """current: {key: detail}. Emit events for keys not in the baseline."""
    first = not store.seeded(c, kind)
    for key, detail in current.items():
        known = store.baseline_seen(c, kind, key)
        if not known and not first:
            make_event(key, detail)
    if first:
        store.mark_seeded(c, kind)


# ---------------------------------------------------------------- sockets

SUSPICIOUS_PORTS = {23, 1337, 4444, 4445, 5555, 6666, 6667, 6697, 9001, 31337}
SCRATCH_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/", str(HOME / "Downloads") + "/",
                str(HOME / ".cache") + "/")


def collect_listeners(c):
    docker = docker_bindings()
    cur = {}
    for line in run(["ss", "-tulnpH"]).splitlines():
        p = line.split()
        if len(p) < 5:
            continue
        proto, local = p[0], p[4]
        host, port = split_hostport(local)
        name, pid = proc_name(line)
        if name == "?" and port in docker:
            name = f"docker:{docker[port]}"
        if is_loopback(host):
            # Loopback ports churn (browsers, dev servers); key by program only.
            key = f"loopback {proto} {name}"
            cur[key] = {"proto": proto, "local": local, "process": name, "exposed": False}
        else:
            key = f"{proto} {host}:{port} {name}"
            cur[key] = {"proto": proto, "local": local, "process": name, "exposed": True,
                        "exe": exe_of(pid) if pid else None}

    def ev(key, d):
        if d["exposed"]:
            sev = 3 if d["proto"] == "tcp" else 2
            store.add_event(c, "sockets", "listener", key,
                            f"new network-exposed listener {d['proto']} {d['local']} ({d['process']})",
                            d, sev)
        else:
            store.add_event(c, "sockets", "listener", key,
                            f"new program listening on loopback: {d['process']}", d, 0)

    diff_snapshot(c, "listener", cur, ev)


def collect_outbound(c):
    cur = {}
    for line in run(["ss", "-tunpH", "state", "established"]).splitlines():
        addrs = [t for t in line.split() if re.match(r"^\S+:[0-9*]+$", t)]
        if len(addrs) < 2:
            continue
        peer_host, peer_port = split_hostport(addrs[1])
        if is_loopback(peer_host):
            continue
        name, pid = proc_name(line)
        exe = exe_of(pid) if pid else None
        key = f"{name} -> :{peer_port}"
        d = cur.setdefault(key, {"process": name, "exe": exe, "port": peer_port, "peers": []})
        if peer_host not in d["peers"] and len(d["peers"]) < 5:
            d["peers"].append(peer_host)

    def ev(key, d):
        sev = 1
        if d["exe"] and d["exe"].startswith(SCRATCH_DIRS):
            sev = 3
        elif d["port"].isdigit() and int(d["port"]) in SUSPICIOUS_PORTS:
            sev = 2
        store.add_event(c, "sockets", "outbound", key,
                        f"first outbound connection: {d['process']} to port {d['port']}", d, sev)

    diff_snapshot(c, "outbound", cur, ev)


# ---------------------------------------------------------------- persistence files

# (glob, rule severity for a change)
WATCH = [
    (str(HOME / ".ssh/authorized_keys"), 3),
    (str(HOME / ".ssh/config"), 2),
    (str(HOME / ".ssh/rc"), 3),
    ("/etc/ld.so.preload", 3),
    ("/etc/pam.d/*", 3),
    ("/etc/passwd", 2),
    ("/etc/group", 2),
    ("/etc/hosts", 2),
    ("/etc/resolv.conf", 1),
    ("/etc/systemd/system/*.service", 2),
    ("/etc/systemd/system/*.timer", 2),
    ("/etc/systemd/system/*/*.service", 2),
    ("/etc/udev/rules.d/*", 2),
    ("/etc/profile.d/*", 2),
    ("/etc/xdg/autostart/*", 2),
    ("/etc/security/limits.d/*", 1),
    ("/etc/pacman.conf", 1),
    (str(HOME / ".config/systemd/user/*.service"), 2),
    (str(HOME / ".config/systemd/user/*.timer"), 2),
    (str(HOME / ".config/autostart/*"), 2),
    (str(HOME / ".config/hypr/*.conf"), 1),
    (str(HOME / ".config/hypr/*.lua"), 1),
    (str(HOME / ".bashrc"), 1),
    (str(HOME / ".bash_profile"), 1),
    (str(HOME / ".profile"), 1),
    (str(HOME / ".zshrc"), 1),
    (str(HOME / ".config/environment.d/*"), 2),
]

DANGER = re.compile(r"(curl|wget)\s.*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/|\bnc\s+-|LD_PRELOAD|/tmp/|/dev/shm/")


def collect_files(c):
    first = not store.seeded(c, "file")
    seen = set()
    for pattern, sev in WATCH:
        for path in glob.glob(pattern):
            if not os.path.isfile(path) or path.endswith((".bak", "~")) or ".bak." in path:
                continue
            seen.add(path)
            try:
                data = open(path, "rb").read(256 * 1024)
            except OSError:
                continue
            sha = hashlib.sha256(data).hexdigest()
            text = data.decode(errors="replace") if len(data) < 64 * 1024 else None
            row = c.execute("select sha, content from filehash where path=?", (path,)).fetchone()
            if row and row[0] == sha:
                continue
            c.execute("insert into filehash(path,sha,content,ts) values(?,?,?,?) "
                      "on conflict(path) do update set sha=excluded.sha, content=excluded.content, ts=excluded.ts",
                      (path, sha, text, time.time()))
            if first:
                continue
            if row is None:
                added = text or ""
                summary = f"new file in watched location: {path}"
                diff = added.splitlines()[:40]
            else:
                old = (row[1] or "").splitlines()
                new = (text or "").splitlines()
                diff = [l for l in difflib.unified_diff(old, new, lineterm="", n=0)][2:60]
                added = "\n".join(l[1:] for l in diff if l.startswith("+"))
                summary = f"watched file changed: {path}"
            s = sev
            if DANGER.search(added):
                s = 3
            store.add_event(c, "files", "file", path, summary, {"path": path, "diff": diff}, s)
    # removed files
    for (path,) in c.execute("select path from filehash").fetchall():
        if path not in seen and not os.path.exists(path):
            c.execute("delete from filehash where path=?", (path,))
            if not first:
                store.add_event(c, "files", "file", path, f"watched file removed: {path}",
                                {"path": path}, 1)
    if first:
        store.mark_seeded(c, "file")


# ---------------------------------------------------------------- USB


def collect_usb(c):
    cur = {}
    for dev in glob.glob("/sys/bus/usb/devices/*"):
        try:
            vid = open(f"{dev}/idVendor").read().strip()
            pid = open(f"{dev}/idProduct").read().strip()
        except OSError:
            continue
        prod = ""
        try:
            prod = open(f"{dev}/product").read().strip()
        except OSError:
            pass
        keyboard = False
        for intf in glob.glob(f"{dev}/*:*"):
            try:
                cls = open(f"{intf}/bInterfaceClass").read().strip()
                proto = open(f"{intf}/bInterfaceProtocol").read().strip()
            except OSError:
                continue
            if cls == "03" and proto == "01":
                keyboard = True
        cur[f"{vid}:{pid} {prod}"] = {"vendor": vid, "product_id": pid, "product": prod,
                                      "keyboard": keyboard}

    def ev(key, d):
        sev = 2 if d["keyboard"] else 1
        what = "keyboard-class device" if d["keyboard"] else "device"
        store.add_event(c, "usb", "usb", key, f"new USB {what}: {key}", d, sev)

    diff_snapshot(c, "usb", cur, ev)


# ---------------------------------------------------------------- Wi-Fi


def collect_wifi(c):
    out = run(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY", "dev", "wifi", "list",
               "--rescan", "no"])
    nets, secs = {}, {}
    for line in out.splitlines():
        f = [x.replace("\\:", ":") for x in re.split(r"(?<!\\):", line)]
        if len(f) < 4 or f[0] != "yes" or not f[1]:
            continue
        ssid, bssid, sec = f[1], f[2], f[3] or "open"
        nets[f"{ssid} {bssid}"] = {"ssid": ssid, "bssid": bssid, "security": sec}
        secs[f"{ssid} {sec}"] = {"ssid": ssid, "bssid": bssid, "security": sec}

    def ev_ap(key, d):
        store.add_event(c, "wifi", "wifi_ap", key,
                        f"connected to new access point {d['bssid']} for '{d['ssid']}'", d, 1)

    def ev_sec(key, d):
        known_ssid = c.execute("select 1 from baseline where kind='wifi_sec' and key like ?",
                               (d["ssid"] + " %",)).fetchone()
        sev = 3 if known_ssid else 1
        msg = (f"'{d['ssid']}' now uses security '{d['security']}' (different from before: possible evil twin)"
               if known_ssid else f"joined new network '{d['ssid']}' ({d['security']})")
        store.add_event(c, "wifi", "wifi_sec", key, msg, d, sev)

    # security check first so 'known_ssid' reflects history, not this snapshot
    for key, d in secs.items():
        if store.seeded(c, "wifi_sec") and not c.execute(
                "select 1 from baseline where kind='wifi_sec' and key=?", (key,)).fetchone():
            ev_sec(key, d)
    diff_snapshot(c, "wifi_sec", secs, lambda k, d: None)
    diff_snapshot(c, "wifi_ap", nets, ev_ap)


# ---------------------------------------------------------------- pacman.log

PAC = "/var/log/pacman.log"
PAC_RE = re.compile(r"\[ALPM\] (installed|removed|upgraded|downgraded) (\S+) \((.*)\)")


def collect_pacman(c):
    try:
        size = os.path.getsize(PAC)
    except OSError:
        return
    off = store.kv_get(c, "pacman_offset")
    if off is None or off > size:
        store.kv_set(c, "pacman_offset", size)
        return
    with open(PAC, errors="replace") as f:
        f.seek(off)
        lines = f.readlines()
        store.kv_set(c, "pacman_offset", f.tell())
    upgrades = []
    for line in lines:
        m = PAC_RE.search(line)
        if not m:
            continue
        action, pkg, ver = m.groups()
        if action == "upgraded":
            upgrades.append(pkg)
        else:
            store.add_event(c, "pacman", "package", f"{action} {pkg}",
                            f"package {action}: {pkg} ({ver})", {"line": line.strip()}, 1)
    if upgrades:
        store.add_event(c, "pacman", "package", "upgrade batch",
                        f"{len(upgrades)} packages upgraded", {"packages": upgrades[:80]}, 0)


# ---------------------------------------------------------------- journal

UFW_RE = re.compile(r"\[UFW (BLOCK|AUDIT|ALLOW)\].*?IN=(\S*).*?SRC=(\S+) DST=(\S+).*?PROTO=(\S+)(?:.*?DPT=(\d+))?")


def classify_journal(e):
    """Return (kind, key, summary, rule_sev) or None."""
    msg = e.get("MESSAGE")
    if not isinstance(msg, str):
        return None
    ident = e.get("SYSLOG_IDENTIFIER", "")
    if ident == "kernel" or e.get("_TRANSPORT") == "kernel":
        m = UFW_RE.search(msg)
        if m:
            action, iface, src, dst, proto, dpt = m.groups()
            return ("firewall", f"{src} -> {dpt or '-'}/{proto}",
                    f"ufw {action.lower()} {src} -> {dst}:{dpt or '-'} {proto} on {iface}", 1)
        if "segfault at" in msg:
            return ("crash", msg.split("[")[0].strip()[:80], msg[:300], 1)
        return None
    if ident == "sudo":
        if "incorrect password" in msg or "NOT in sudoers" in msg or "authentication failure" in msg:
            return ("auth_fail", "sudo", f"sudo failure: {msg[:300]}", 2)
        if "COMMAND=" in msg:
            cmd = msg.split("COMMAND=", 1)[1]
            return ("sudo", cmd.split()[0] if cmd.split() else cmd, f"sudo: {msg[:300]}", 0)
        return None
    if ident in ("sshd", "sshd-session"):
        if "Accepted" in msg:
            return ("ssh", "accepted", f"SSH login accepted: {msg[:300]}", 3)
        if "Failed" in msg or "Invalid user" in msg:
            return ("ssh", "failed", f"SSH login failure: {msg[:300]}", 2)
        return None
    if "authentication failure" in msg or "FAILED LOGIN" in msg or "FAILED SU" in msg:
        return ("auth_fail", ident or "?", f"{ident}: {msg[:300]}", 2)
    if ident == "polkitd" and ("Unregistered" in msg or "not authorized" in msg.lower()):
        return ("auth_fail", "polkit", f"polkit: {msg[:300]}", 1)
    if ident == "systemd-coredump" and "dumped core" in msg:
        m = re.search(r"\(([^)]+)\) of user", msg)
        return ("crash", m.group(1) if m else "?", msg.splitlines()[0][:300], 1)
    if ident == "systemd" and "Failed with result" in msg:
        unit = e.get("UNIT") or e.get("USER_UNIT") or msg.split(":")[0]
        return ("unit_fail", unit, msg[:300], 1)
    return None


def collect_journal(c):
    cursor = store.kv_get(c, "journal_cursor")
    if cursor is None:
        out = run(["journalctl", "-n", "0", "--show-cursor", "--no-pager"])
        m = re.search(r"-- cursor: (\S+)", out)
        if m:
            store.kv_set(c, "journal_cursor", m.group(1))
        return
    out = run(["journalctl", "-o", "json", "--no-pager", "--after-cursor", cursor, "-n", "20000"],
              timeout=60)
    last = cursor
    for line in out.splitlines():
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        last = e.get("__CURSOR", last)
        r = classify_journal(e)
        if r:
            kind, key, summary, sev = r
            store.add_event(c, "journal", kind, key, summary,
                            {"unit": e.get("_SYSTEMD_UNIT"), "comm": e.get("_COMM")}, sev)
    store.kv_set(c, "journal_cursor", last)


# ---------------------------------------------------------------- main loop

def collect_osquery(c):
    try:
        import yaml  # noqa: F401  optional: osquery rules need python-yaml
    except ImportError:
        return
    from . import osq
    osq.collect_osquery(c)


def collect_audit(c):
    from . import audit
    audit.collect_audit(c)


COLLECTORS = [collect_journal, collect_pacman, collect_listeners, collect_outbound,
              collect_files, collect_usb, collect_wifi, collect_osquery, collect_audit]


def once():
    c = store.connect()
    for fn in COLLECTORS:
        try:
            fn(c)
            c.commit()
        except Exception as ex:  # one broken collector must not stop the others
            c.rollback()
            store.add_event(c, "sentry", "collector_error", fn.__name__,
                            f"collector {fn.__name__} failed: {ex!r}"[:300], None, 1)
            c.commit()
    store.kv_set(c, "last_collect", time.time())
    c.commit()
    c.close()


def loop(interval=30):
    while True:
        once()
        time.sleep(interval)
