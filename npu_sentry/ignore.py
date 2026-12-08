"""Ignore rules: known-good activity that the detectors would otherwise keep reporting.

File: ~/.config/npu-sentry/ignore.yaml (or $NPU_SENTRY_IGNORE), a list of rules:

    - id: haven-appimage
      reason: Haven desktop app; AppImages run from a random /tmp/.mount_* directory
      path: /tmp/.mount_Haven-*/*        # fnmatch glob on the program / file path
      fuse_source: Haven-*.AppImage      # optional: the path must be inside a FUSE mount
                                         # whose source matches (a plain mkdir can't fake it)
      sources: [osquery, sockets]        # optional: only events from these collectors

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
FIELDS = {"id", "reason", "path", "fuse_source", "sources"}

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
    p = rule.get("path")
    if not isinstance(p, str) or not p.startswith("/") or p.strip("/*?") == "":
        raise ValueError(f"{rule['id']}: path must be an absolute glob, not a catch-all")
    if "fuse_source" in rule and not isinstance(rule["fuse_source"], str):
        raise ValueError(f"{rule['id']}: fuse_source must be a string")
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


def match(source, key, detail):
    """Return the id of the first rule that covers this event, or None."""
    rules, _ = load()
    if not rules:
        return None
    paths = paths_of(key, detail)
    if not paths:
        return None
    mounts = None
    for r in rules:
        if r.get("sources") and source not in r["sources"]:
            continue
        hits = [p for p in paths if fnmatch.fnmatchcase(p, r["path"])]
        # every path the event names must be covered, so one ignored program can't
        # hide an event that also involves something else
        if not hits or len(hits) != len(paths):
            continue
        if r.get("fuse_source"):
            mounts = mounts if mounts is not None else _mounts()
            if not all(_in_fuse_mount(p, r["fuse_source"], mounts) for p in hits):
                continue
        return r["id"]
    return None
