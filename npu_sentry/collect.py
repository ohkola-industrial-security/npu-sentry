"""Collectors: turn local host state into events. No AI here.

Snapshot collectors (sockets, files, USB, Wi-Fi) compare against a baseline;
the first snapshot of each kind is learned silently. Stream collectors
(journal, pacman.log) resume from a saved cursor/offset, so nothing is lost
across sleep or restarts.
"""
from collections import Counter
import glob
import hashlib
import json
import os
import re
import subprocess
import time
import stat
from pathlib import Path

from . import store

HOME = Path.home()

# ---------------------------------------------------------------- helpers


def run(cmd, timeout=30, empty_codes=()):
    result = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    if result.returncode and not (result.returncode in empty_codes and not result.stderr.strip()):
        raise RuntimeError(f"{cmd[0]} exited {result.returncode}: {result.stderr.strip()[:160]}")
    return result.stdout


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
    for line in run(["ps", "-C", "docker-proxy", "-o", "args="], empty_codes=(1,)).splitlines():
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


def _ephemeral_range():
    try:
        lo, hi = open("/proc/sys/net/ipv4/ip_local_port_range").read().split()
        return int(lo), int(hi)
    except (OSError, ValueError):
        return 32768, 60999


EPHEMERAL = _ephemeral_range()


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
        elif proto == "udp" and port.isdigit() and EPHEMERAL[0] <= int(port) <= EPHEMERAL[1]:
            # Kernel-assigned UDP ports (WebRTC, QUIC, DNS clients) churn on every call;
            # key by program so only a new program doing it is reported.
            exe = exe_of(pid) if pid else None
            key = f"ephemeral udp {name}"
            cur[key] = {"proto": proto, "local": local, "process": name, "exposed": False,
                        "ephemeral": True, "exe": exe}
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
        elif d.get("ephemeral"):
            sev = 3 if d.get("exe") and d["exe"].startswith(SCRATCH_DIRS) else 1
            store.add_event(c, "sockets", "listener", key,
                            f"new program with kernel-assigned UDP ports: {d['process']} ({d['local']})",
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
        key = json.dumps([name, exe, peer_port])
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

    # Preserve the old baseline for ordinary applications on upgrade. Scratch
    # executables need a fresh decision because the old keys omitted provenance.
    if not store.seeded(c, "outbound_executable"):
        for key, d in cur.items():
            if d["exe"] and d["exe"].startswith(SCRATCH_DIRS):
                continue
            legacy_key = f"{d['process']} -> :{d['port']}"
            if c.execute("select 1 from baseline where kind='outbound' and key=?",
                         (legacy_key,)).fetchone():
                store.baseline_seen(c, "outbound", key)
        store.mark_seeded(c, "outbound_executable")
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
    (str(HOME / ".config/npu-sentry/*"), 3),  # ignore rules can hide activity
]

# Content that turns a config change into a likely compromise. Scratch-directory paths only
# count when something is executed, sourced or preloaded from them (a screenshot path in
# /tmp is not suspicious; `ExecStart=/tmp/x` is).
SCRATCH = r"/(?:tmp|var/tmp|dev/shm)/"
DANGER = re.compile(
    r"(curl|wget)\s.*\|\s*(ba)?sh|base64\s+-d|/dev/tcp/|\bnc\s+-|LD_PRELOAD"
    r"|(?:Exec\w*\s*=\s*|\bexec(?:-once)?\s*=\s*|\bsource\s+|^\s*\.\s+|\b(?:ba|z|da)?sh\s+(?:-c\s+)?)"
    r"[\"']?" + SCRATCH,
    re.M)

FILE_CONTEXT_LIMIT = 256 * 1024
ADDED_LINES_KEEP = 20  # added lines kept for high-severity files and suspicious lines


def fingerprint_file(path):
    digest = hashlib.sha256()
    context = bytearray()
    suspicious = False
    tail = b""
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NONBLOCK), "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise OSError(f"not a regular file: {path}")
        for chunk in iter(lambda: f.read(64 * 1024), b""):
            digest.update(chunk)
            if len(context) <= FILE_CONTEXT_LIMIT:
                context.extend(chunk[:FILE_CONTEXT_LIMIT + 1 - len(context)])
            window = tail + chunk
            suspicious |= bool(DANGER.search(window.decode(errors="replace")))
            tail = window[-4096:]
    if len(context) > FILE_CONTEXT_LIMIT:
        return digest.hexdigest(), None, None, suspicious
    lines = context.splitlines()
    fingerprints = [hashlib.sha256(line).hexdigest() for line in lines]
    return digest.hexdigest(), fingerprints, lines, suspicious


def unreadable(c, path, ex):
    """Report a watched file that cannot be read, once per distinct error."""
    k = f"file_unreadable:{path}"
    err = f"{type(ex).__name__}: {ex}"[:200]
    if store.kv_get(c, k) == err:
        return
    store.kv_set(c, k, err)
    store.add_event(c, "files", "file_unreadable", path,
                    f"watched file cannot be read: {path} ({type(ex).__name__})",
                    {"path": path, "error": err}, 2)


def collect_files(c):
    first = not store.seeded(c, "file")
    seen = set()
    for pattern, sev in WATCH:
        for path in glob.glob(pattern):
            if path in seen or not os.path.isfile(path) or path.endswith((".bak", "~")) or ".bak." in path:
                continue
            seen.add(path)
            try:
                sha, fingerprints, lines, suspicious = fingerprint_file(path)
            except FileNotFoundError:
                continue
            except OSError as ex:
                # Never let one file blind the others: an unreadable or swapped file in a
                # user-writable watched directory would otherwise stop all file monitoring.
                unreadable(c, path, ex)
                continue
            if store.kv_get(c, f"file_unreadable:{path}") is not None:
                c.execute("delete from kv where k=?", (f"file_unreadable:{path}",))
            row = c.execute("select sha, content from filehash where path=?", (path,)).fetchone()
            if row and row[1] and row[1].startswith("v2:"):
                old_sha, previous = row[0], json.loads(row[1][3:])
            else:
                old_sha, previous = row or (None, None)
                if previous is not None:
                    previous = [hashlib.sha256(line.encode()).hexdigest()
                                for line in previous.splitlines()]
            encoded = "v2:" + json.dumps(fingerprints)
            if row and old_sha == sha and row[1] == encoded:
                continue
            c.execute("insert into filehash(path,sha,content,ts) values(?,?,?,?) "
                      "on conflict(path) do update set sha=excluded.sha, content=excluded.content, ts=excluded.ts",
                      (path, sha, encoded, time.time()))
            if first or (row and old_sha == sha):
                continue
            detail = {"path": path}
            if fingerprints is not None and (row is None or previous is not None):
                old = Counter(previous or [])
                added = Counter(fingerprints) - old
                detail["lines_added"] = added.total()
                detail["lines_removed"] = (old - Counter(fingerprints)).total()
                added_text, suspicious = [], False
                for key, line in zip(fingerprints, lines):
                    if not added[key]:
                        continue
                    added[key] -= 1
                    text = line.decode(errors="replace")
                    hit = bool(DANGER.search(text))
                    suspicious |= hit
                    if (sev >= 3 or hit) and len(added_text) < ADDED_LINES_KEEP:
                        added_text.append(text[:300])
                if added_text:
                    detail["added_lines"] = added_text
            elif fingerprints is None:
                # Too large to diff: a whole-file pattern match says nothing about this change.
                suspicious = False
                detail["note"] = f"larger than {FILE_CONTEXT_LIMIT} bytes; not diffed"
            summary = (f"watched file changed: {path}" if row
                       else f"new file in watched location: {path}")
            store.add_event(c, "files", "file", path, summary, detail, 3 if suspicious else sev)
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
    try:
        out = run(["nmcli", "-t", "-f", "ACTIVE,SSID,BSSID,SECURITY", "dev", "wifi", "list",
                   "--rescan", "no"])
    except FileNotFoundError:
        return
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


def same_file(saved_identity, st):
    """Inode match only: btrfs subvolumes (e.g. /var/log on @log) get a new st_dev per boot.
    The content checkpoint guards against inode reuse."""
    return bool(saved_identity) and saved_identity[-1] == st.st_ino


def pacman_checkpoint(f, offset):
    f.seek(max(0, offset - 256))
    return hashlib.sha256(f.read(min(256, offset))).hexdigest()


def read_pacman(f, offset):
    upgrades = []
    f.seek(offset)
    while line := f.readline():
        if not line.endswith(b"\n"):
            f.seek(-len(line), os.SEEK_CUR)
            break
        line = line.decode(errors="replace")
        m = PAC_RE.search(line)
        if not m:
            continue
        action, pkg, ver = m.groups()
        if action == "upgraded":
            upgrades.append(pkg)
        else:
            yield ("package", f"{action} {pkg}", f"package {action}: {pkg} ({ver})",
                   {"line": line.strip()}, 1)
    if upgrades:
        yield ("package", "upgrade batch", f"{len(upgrades)} packages upgraded",
               {"packages": upgrades[:80]}, 0)


def collect_pacman(c):
    with open(PAC, "rb") as current:
        info = os.fstat(current.fileno())
        identity = [info.st_dev, info.st_ino]
        saved = store.kv_get(c, "pacman_position")
        legacy = store.kv_get(c, "pacman_offset")
        offset = 0

        def ingest(f, start):
            for event in read_pacman(f, start):
                store.add_event(c, "pacman", *event)
            return f.tell()

        if saved is not None:
            old_offset = saved["offset"]
            if same_file(saved["identity"], info) and old_offset <= info.st_size and (
                    pacman_checkpoint(current, old_offset) == saved["checkpoint"]):
                offset = old_offset
            else:
                recovered = False
                if not same_file(saved["identity"], info):
                    for candidate in sorted(glob.glob(glob.escape(PAC) + ".*")):
                        if not os.path.isfile(candidate):
                            continue
                        with os.fdopen(os.open(candidate, os.O_RDONLY | os.O_NONBLOCK), "rb") as rotated:
                            old = os.fstat(rotated.fileno())
                            if (stat.S_ISREG(old.st_mode)
                                    and same_file(saved["identity"], old)
                                    and old_offset <= old.st_size
                                    and pacman_checkpoint(rotated, old_offset) == saved["checkpoint"]):
                                ingest(rotated, old_offset)
                                recovered = True
                                break
                if not recovered:
                    store.add_event(c, "pacman", "stream_gap", "pacman",
                                    "package log continuity lost; reading the current log from the start",
                                    None, 2)
        elif legacy is not None:
            # Upgrade from the offset-only format. Resume where it left off rather than
            # replaying years of package history into triage; if the log shrank, start at the end.
            if isinstance(legacy, int) and 0 <= legacy <= info.st_size:
                offset = legacy
            else:
                offset = info.st_size
                store.add_event(c, "pacman", "stream_gap", "pacman",
                                "legacy package log offset no longer valid; resuming at the end of the log",
                                None, 1)
        else:
            offset = info.st_size
        end = ingest(current, offset)
        store.kv_set(c, "pacman_position", {"identity": identity, "offset": end,
                                            "checkpoint": pacman_checkpoint(current, end)})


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
            return ("sudo", cmd.split()[0] if cmd.split() else cmd, f"sudo command: {cmd.split()[0] if cmd.split() else '?'}", 0)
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
    # Include the saved cursor so a vacuumed entry can be distinguished from an
    # empty batch. A leading plus asks journalctl for the oldest matching rows.
    out = run(["journalctl", "-o", "json", "--no-pager", "--cursor", cursor, "-n", "+20001"],
              timeout=60)
    last = cursor
    first = True
    for line in out.splitlines():
        if not line.strip():
            continue
        e = json.loads(line)
        last = e["__CURSOR"]
        if first:
            first = False
            if last == cursor:
                continue
            store.add_event(c, "journal", "stream_gap", "journal",
                            "saved journal entry unavailable; resuming from the next accessible entry",
                            None, 2)
        r = classify_journal(e)
        if r:
            kind, key, summary, sev = r
            if isinstance(key, str):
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
        health_key = f"collector_health:{fn.__name__}"
        try:
            fn(c)
            store.kv_set(c, health_key, {"ok": True, "ts": time.time()})
            c.commit()
        except Exception as ex:  # one broken collector must not stop the others
            c.rollback()
            error = f"collector {fn.__name__} failed: {ex!r}"[:300]
            previous = store.kv_get(c, health_key, {})
            if previous.get("error") != error:
                store.add_event(c, "sentry", "collector_error", fn.__name__, error, None, 2)
            store.kv_set(c, health_key, {"ok": False, "ts": time.time(), "error": error})
            c.commit()
    store.kv_set(c, "last_collect", time.time())
    c.commit()
    c.close()


def loop(interval=30):
    while True:
        once()
        time.sleep(interval)
