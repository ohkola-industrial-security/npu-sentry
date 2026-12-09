"""Ignore rules: known-good activity that the detectors would otherwise keep reporting.

File: ~/.config/npu-sentry/ignore.yaml (or $NPU_SENTRY_IGNORE), a list of rules:

    - id: haven-appimage
      reason: Haven desktop app; AppImages run from a random /tmp/.mount_* directory
      path: /tmp/.mount_Haven-*/*        # fnmatch glob on the program / file path
      fuse_source: Haven-*.AppImage      # optional: the path must be inside a FUSE mount
                                         # whose source matches (a plain mkdir can't fake it)
      sources: [osquery, sockets]        # optional: only events from these collectors

    - id: timeshift-scheduled
      reason: Timeshift's scheduled run executes a generated script from /tmp as root
      path: /tmp/timeshift-*/*           # at least one path must match this
      with: [/usr/bin/env, /lib64/ld-linux-*.so.*]   # helpers allowed in the same event
      user: root                         # optional: only events by this user
      key: "npus_exec_scratch *"         # optional: fnmatch glob on the event key
      sources: [auditd]

    - id: some-noise
      reason: anything an event records can be matched, no code change needed
      sources: [journal]
      match:                             # every field must match (a list = any of the globs)
        kind: ufw
        summary: "*DST=224.0.0.251*"
        detail.argv.1: [bash, sh]        # dotted path into the event detail; .N indexes a list

Every condition a rule gives must hold. `npu-sentry event ID` shows an event's fields;
`npu-sentry ignores` checks this file and replays stored alerts against it.

A matching event is still stored, as info with verdict "ignored (<id>)"; it is not sent
to the model (which could raise it) and does not notify. The file itself is watched:
any change raises a high alert, so it cannot silently be used to hide activity.
"""
import fnmatch
import json
import os
import re
from pathlib import Path

PATH = Path(os.environ.get("NPU_SENTRY_IGNORE",
                           Path.home() / ".config/npu-sentry/ignore.yaml"))
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
FIELDS = {"id", "reason", "path", "with", "user", "key", "fuse_source", "sources", "match"}
EVENT_FIELDS = ("source", "kind", "key", "summary", "detail")


def _catch_all(glob):
    return glob.strip("*? /") == ""

_cache = {"key": None, "rules": [], "errors": []}


def validate(rule, i):
    if not isinstance(rule, dict):
        raise ValueError(f"rule {i}: must be a mapping")
    unknown = set(rule) - FIELDS
    if unknown:
        raise ValueError(f"rule {i}: unknown field(s) {sorted(unknown)}")
    if not isinstance(rule.get("id"), str) or not ID_RE.match(rule["id"]):
        raise ValueError(f"rule {i}: bad or missing id")
    if not isinstance(rule.get("reason"), str) or not rule["reason"].strip():
        raise ValueError(f"{rule['id']}: a reason is required")
    rid = rule["id"]
    w = rule.get("with", [])
    if not isinstance(w, list):
        raise ValueError(f"{rid}: with must be a list of path globs")
    if (w or "fuse_source" in rule) and "path" not in rule:
        raise ValueError(f"{rid}: with and fuse_source need a path")
    for p in ([rule["path"]] if "path" in rule else []) + w:
        if not isinstance(p, str) or not p.startswith("/") or _catch_all(p):
            raise ValueError(f"{rid}: paths must be absolute globs, not catch-alls")
    for f in ("user", "key"):
        if f in rule and (not isinstance(rule[f], str) or _catch_all(rule[f])):
            raise ValueError(f"{rid}: {f} must be a non-empty string, not a catch-all")
    if "fuse_source" in rule and not isinstance(rule["fuse_source"], str):
        raise ValueError(f"{rid}: fuse_source must be a string")
    m = rule.get("match")
    if m is not None:
        if not isinstance(m, dict) or not m:
            raise ValueError(f"{rid}: match must be a mapping of field: glob")
        for field, globs in m.items():
            if not isinstance(field, str) or field.split(".")[0] not in EVENT_FIELDS \
                    or field == "detail":
                raise ValueError(f"{rid}: match field {field!r} must be one of "
                                 f"{', '.join(EVENT_FIELDS[:4])} or detail.<name>")
            globs = globs if isinstance(globs, list) else [globs]
            if not globs or not all(isinstance(g, (str, int, float)) for g in globs) \
                    or any(_catch_all(str(g)) for g in globs):
                raise ValueError(f"{rid}: match {field} needs non-catch-all globs")
    if not any(f in rule for f in ("path", "key", "match")):
        raise ValueError(f"{rid}: needs at least one of path, key or match")
    s = rule.get("sources")
    if s is not None and (not isinstance(s, list) or not all(isinstance(x, str) for x in s)):
        raise ValueError(f"{rule['id']}: sources must be a list of collector names")
    return rule


def load():
    """Return (rules, errors); re-read only when the file changes."""
    try:
        st = PATH.stat()
        key = (st.st_ino, st.st_mtime_ns, st.st_size)
    except OSError:
        _cache.update(key=None, rules=[], errors=[])
        return [], []
    if key == _cache["key"]:
        return _cache["rules"], _cache["errors"]
    rules, errors = [], []
    try:
        import yaml
        data = yaml.safe_load(PATH.read_text()) or []
        if not isinstance(data, list):
            raise ValueError("top level must be a list of rules")
        for i, r in enumerate(data):
            try:
                rules.append(validate(r, i))
            except ValueError as ex:
                errors.append(str(ex))
    except Exception as ex:  # a broken file must not stop collection
        errors.append(f"{PATH}: {type(ex).__name__}: {ex}"[:300])
    _cache.update(key=key, rules=rules, errors=errors)
    return rules, errors


def _mounts():
    """{mount point: (fstype, source)} from /proc/self/mountinfo."""
    out = {}
    try:
        with open("/proc/self/mountinfo") as f:
            for line in f:
                left, _, right = line.partition(" - ")
                point = left.split()[4].replace("\\040", " ")
                fstype, source = (right.split() + ["", ""])[:2]
                out[point] = (fstype, source)
    except OSError:
        pass
    return out


def _in_fuse_mount(path, pattern, mounts):
    best = None
    for point in mounts:
        if (path == point or path.startswith(point.rstrip("/") + "/")) and \
                (best is None or len(point) > len(best)):
            best = point
    if best is None:
        return False
    fstype, source = mounts[best]
    return fstype.startswith("fuse") and (
        fnmatch.fnmatchcase(source, pattern) or
        fnmatch.fnmatchcase(fstype.partition(".")[2], pattern))


def paths_of(key, detail):
    """Program/file paths an event is about."""
    found = []
    if isinstance(detail, dict):
        for k in ("exe", "path"):
            if isinstance(detail.get(k), str):
                found.append(detail[k])
        row = detail.get("row")
        if isinstance(row, dict) and isinstance(row.get("path"), str):
            found.append(row["path"])
        for p in detail.get("paths") or []:
            if isinstance(p, str):
                found.append(p)
    if key.startswith("["):  # outbound keys are JSON [name, exe, port]
        try:
            found += [x for x in json.loads(key) if isinstance(x, str) and x.startswith("/")]
        except ValueError:
            pass
    return [p for p in found if p.startswith("/")]


def users_of(detail):
    """User names/ids an event records (auditd uid, osquery username/uid)."""
    if not isinstance(detail, dict):
        return set()
    row = detail.get("row") if isinstance(detail.get("row"), dict) else {}
    return {str(v) for v in (detail.get("uid"), detail.get("user"),
                             row.get("username"), row.get("uid")) if v not in (None, "")}


_MISSING = object()


def field_values(event, field):
    """Values at a dotted field path (detail.argv.1, detail.row.name); [] if absent.
    A list at the end yields each element, so a glob matches if any element does."""
    value = event
    for part in field.split("."):
        if isinstance(value, dict):
            value = value.get(part, _MISSING)
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            value = _MISSING
        if value is _MISSING:
            return []
    items = value if isinstance(value, list) else [value]
    return ["" if v is None else (json.dumps(v) if isinstance(v, (dict, list)) else str(v))
            for v in items]


def _field_matches(event, field, globs):
    globs = [str(g) for g in (globs if isinstance(globs, list) else [globs])]
    return any(fnmatch.fnmatchcase(v, g) for v in field_values(event, field) for g in globs)


def rule_matches(r, event, mounts=None):
    """True if every condition of rule r holds for event (a dict of EVENT_FIELDS)."""
    detail = event.get("detail")
    if r.get("sources") and event["source"] not in r["sources"]:
        return False
    if r.get("key") and not fnmatch.fnmatchcase(event["key"], r["key"]):
        return False
    if r.get("user") and r["user"] not in users_of(detail):
        return False
    if not all(_field_matches(event, f, g) for f, g in (r.get("match") or {}).items()):
        return False
    if "path" in r:
        paths = paths_of(event["key"], detail)
        hits = [p for p in paths if fnmatch.fnmatchcase(p, r["path"])]
        # every path the event names must be covered (by path, or by a `with` helper),
        # so one ignored program can't hide an event that also involves something else
        rest = [p for p in paths if p not in hits]
        if not hits or any(not any(fnmatch.fnmatchcase(p, g) for g in r.get("with", []))
                           for p in rest):
            return False
        if r.get("fuse_source"):
            mounts = mounts if mounts is not None else _mounts()
            if not all(_in_fuse_mount(p, r["fuse_source"], mounts) for p in hits):
                return False
    return True


def match(source, key, detail, kind="", summary=""):
    """Return the id of the first rule that covers this event, or None."""
    rules, _ = load()
    if not rules:
        return None
    event = {"source": source, "kind": kind, "key": key, "summary": summary, "detail": detail}
    mounts = _mounts() if any(r.get("fuse_source") for r in rules) else None
    for r in rules:
        if rule_matches(r, event, mounts):
            return r["id"]
    return None
