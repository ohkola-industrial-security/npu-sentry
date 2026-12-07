"""osquery rule packs: YAML files holding one SQL detection each.

Rule file format (one rule per file, see rules/osquery/):

    id: tmp-exec                     # unique, [a-z0-9-]
    description: Process running from a scratch directory
    sql: SELECT pid, name, path FROM processes WHERE path LIKE '/tmp/%'
    severity: 3                      # 0 info .. 3 high (rule floor, see triage)
    mode: new                        # new | always
    key: [path]                      # columns that identify a finding (default: all)
    summary: "{name} running from {path}"
    interval: 300                    # seconds between runs (default 300)
    realert: 21600                   # 'always' mode: seconds before re-alerting (default 6 h)
    root: false                      # needs root to give useful results

mode 'new':    the first run is learned silently; later rows with an unseen key alert.
mode 'always': every matching row alerts (rate-limited by `realert`), for conditions
               that should never be true, such as a second uid-0 account.

Rules are read from the packaged rules/osquery/ directory and from
~/.config/npu-sentry/rules/osquery/ (a user rule with the same id replaces the packaged one).
"""
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

from . import store

PACKAGED = Path(__file__).resolve().parent.parent / "rules" / "osquery"
USER_DIR = Path(os.environ.get("NPU_SENTRY_RULES",
                               Path.home() / ".config/npu-sentry/rules")) / "osquery"
OSQUERYI = os.environ.get("NPU_SENTRY_OSQUERYI", "osqueryi")

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,63}$")
# Tables that make network requests or read/carve arbitrary file contents. npu-sentry is
# local-only, and the privileged daemon must not become a root file reader for rule authors.
FORBIDDEN_TABLES = re.compile(
    r"\b(curl|curl_certificate|carves|yara|yara_events|augeas|file_lines)\b", re.I)
SQL_RE = re.compile(r"^\s*(select|with)\b", re.I)
DEFAULTS = {"mode": "new", "interval": 300, "realert": 21600, "root": False, "key": None,
            "summary": None}


class RuleError(ValueError):
    pass


def validate(rule, origin="?"):
    if not isinstance(rule, dict):
        raise RuleError(f"{origin}: rule must be a mapping")
    for f in ("id", "description", "sql", "severity"):
        if f not in rule:
            raise RuleError(f"{origin}: missing '{f}'")
    r = {**DEFAULTS, **rule}
    if not isinstance(r["id"], str) or not ID_RE.match(r["id"]):
        raise RuleError(f"{origin}: bad id {r['id']!r}")
    if not isinstance(r["sql"], str) or not SQL_RE.match(r["sql"]):
        raise RuleError(f"{origin}: sql must be a single SELECT/WITH query")
    if ";" in r["sql"].strip().rstrip(";"):
        raise RuleError(f"{origin}: only one statement allowed")
    m = FORBIDDEN_TABLES.search(r["sql"])
    if m:
        raise RuleError(f"{origin}: table '{m.group(1)}' is not allowed (network or file-content access)")
    if r["severity"] not in (0, 1, 2, 3):
        raise RuleError(f"{origin}: severity must be 0-3")
    if r["mode"] not in ("new", "always"):
        raise RuleError(f"{origin}: mode must be 'new' or 'always'")
    for f in ("interval", "realert"):
        if not isinstance(r[f], int) or r[f] < 30:
            raise RuleError(f"{origin}: {f} must be an integer >= 30")
    if r["key"] is not None and (not isinstance(r["key"], list)
                                 or not all(isinstance(k, str) for k in r["key"])):
        raise RuleError(f"{origin}: key must be a list of column names")
    unknown = set(rule) - set(DEFAULTS) - {"id", "description", "sql", "severity"}
    if unknown:
        raise RuleError(f"{origin}: unknown field(s) {sorted(unknown)}")
    r["origin"] = origin
    return r


def load_rules(dirs=None):
    """Return ({id: rule}, [error strings]). Later directories override earlier ones."""
    import yaml  # python-yaml; only needed when osquery rules are used

    rules, errors = {}, []
    for d in dirs or (PACKAGED, USER_DIR):
        if not Path(d).is_dir():
            continue
        for p in sorted(Path(d).glob("*.y*ml")):
            try:
                rule = validate(yaml.safe_load(p.read_text()), str(p))
                rules[rule["id"]] = rule
            except (RuleError, yaml.YAMLError, OSError) as ex:
                errors.append(str(ex)[:300])
    return rules, errors


def available():
    return shutil.which(OSQUERYI) is not None


def query(sql, timeout=60):
    """Run one query with osqueryi; return list of row dicts. Raises on failure."""
    p = subprocess.run([OSQUERYI, "--json", "--disable_extensions", sql],
                       capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError((p.stderr or p.stdout or f"exit {p.returncode}").strip()[:300])
    out = p.stdout.strip()
    return json.loads(out) if out else []


class _Blank(dict):
    def __missing__(self, k):
        return "?"


def render(rule, row):
    if rule["summary"]:
        try:
            return rule["summary"].format_map(_Blank({k: str(v)[:120] for k, v in row.items()}))
        except (ValueError, IndexError):
            pass
    return f"{rule['description']}: " + ", ".join(f"{k}={str(v)[:60]}" for k, v in list(row.items())[:4])


def identity(rule, row):
    cols = rule["key"] or sorted(row)
    return "|".join(f"{k}={row.get(k, '')}" for k in cols)[:400]


def run_rule(c, rule, now=None, rows=None, learn_first=True):
    """Evaluate one rule and record events. `rows` may be injected for tests.

    learn_first: learn a 'new' rule's first batch silently. osqueryd does its own baseline
    (see learn_rows), so its differential rows are passed with learn_first=False.
    """
    now = now or time.time()
    if rows is None:
        rows = query(rule["sql"])
    kind = f"osq:{rule['id']}"
    first = learn_first and rule["mode"] == "new" and not store.seeded(c, kind)
    emitted = 0
    for row in rows:
        ident = identity(rule, row)
        if rule["mode"] == "new":
            if store.baseline_seen(c, kind, ident) or first:
                continue
        else:
            last = store.kv_get(c, f"osq_alerted:{rule['id']}:{ident}")
            if last and now - last < rule["realert"]:
                continue
            store.kv_set(c, f"osq_alerted:{rule['id']}:{ident}", now)
        store.add_event(c, "osquery", "osquery", f"{rule['id']}:{ident}", render(rule, row),
                        {"rule": rule["id"], "description": rule["description"],
                         "row": {k: str(v)[:200] for k, v in row.items()}},
                        rule["severity"])
        emitted += 1
    if first:
        store.mark_seeded(c, kind)
    return emitted


def learn_rows(c, rule, rows):
    """Record rows as known without alerting (osqueryd's initial results)."""
    kind = f"osq:{rule['id']}"
    for row in rows:
        store.baseline_seen(c, kind, identity(rule, row))
    store.mark_seeded(c, kind)


# ---------------------------------------------------------------- privileged mode (osqueryd)
#
# Preferred deployment: osqueryd runs as a root system service and executes the
# rules on its own schedule; npu-sentry (unprivileged) only reads its results log.
# 'new' rules become differential queries (only added rows are logged) and
# 'always' rules become snapshot queries.

RESULTS_LOG = Path(os.environ.get("NPU_SENTRY_OSQUERY_LOG",
                                  "/var/log/osquery/osqueryd.results.log"))
DAEMON_CONF = Path(os.environ.get("NPU_SENTRY_OSQUERY_CONF", "/etc/osquery/osquery.conf"))
PREFIX = "npusentry_"
MAX_READ = 8 * 1024 * 1024


def schedule_name(rule_id):
    return PREFIX + rule_id.replace("-", "_")


def load_privileged_rules():
    """Rules for root osqueryd: packaged (root-owned) rules only.

    User rule files are writable by anything running as the user, so they never reach the
    privileged daemon; they are only used by the unprivileged osqueryi fallback.
    """
    return load_rules([PACKAGED])


def build_config(rules):
    """osqueryd config (JSON-serialisable) for all rules, root-only ones included."""
    return {
        "options": {"schedule_splay_percent": 10},
        "schedule": {
            schedule_name(r["id"]): {"query": " ".join(r["sql"].split()),
                                     "interval": r["interval"],
                                     "snapshot": r["mode"] == "always",
                                     "description": r["description"]}
            for r in sorted(rules.values(), key=lambda r: r["id"])
        },
    }


def daemon_mode():
    return RESULTS_LOG.exists()


def collect_daemon(c, rules, now, day):
    if not os.access(RESULTS_LOG, os.R_OK):
        _report_once(c, "results_unreadable",
                     f"{RESULTS_LOG} exists but is not readable by this user (see README)", day)
        return
    _check_config_current(c, rules, day)
    by_name = {schedule_name(r["id"]): r for r in rules.values()}
    batches, initial = {}, {}
    # osqueryd's filesystem logger writes differential results to *.results.log and
    # snapshot ('always') results to *.snapshots.log; read both.
    for log, k in ((RESULTS_LOG, "osqd_pos"), (snapshots_log(), "osqd_pos_snap")):
        if log.exists() and os.access(log, os.R_OK):
            _read_log(c, log, k, by_name, batches, initial)
    for rule_id, rows in initial.items():
        learn_rows(c, rules[rule_id], rows)
    for rule_id, rows in batches.items():
        run_rule(c, rules[rule_id], now, rows=rows, learn_first=False)


def snapshots_log():
    return Path(os.environ.get("NPU_SENTRY_OSQUERY_SNAPSHOTS",
                               RESULTS_LOG.with_name("osqueryd.snapshots.log")))


def _read_log(c, log, k, by_name, batches, initial):
    st = log.stat()
    pos = store.kv_get(c, k, {"ino": None, "off": 0})
    if pos["ino"] != st.st_ino or pos["off"] > st.st_size:  # rotated or truncated
        pos = {"ino": st.st_ino, "off": 0}
    with open(log, "rb") as f:
        f.seek(pos["off"])
        data = f.read(MAX_READ)
        end = data.rfind(b"\n") + 1  # only complete lines
        pos["off"] += end
        for raw in data[:end].splitlines():
            try:
                e = json.loads(raw)
            except ValueError:
                continue
            rule = by_name.get(e.get("name"))
            if not rule:
                continue
            if e.get("action") == "added" and isinstance(e.get("columns"), dict):
                # counter 0 = osqueryd's first run of this query: its baseline, not news
                target = initial if rule["mode"] == "new" and e.get("counter") == 0 else batches
                target.setdefault(rule["id"], []).append(e["columns"])
            elif e.get("action") == "snapshot" and isinstance(e.get("snapshot"), list):
                batches.setdefault(rule["id"], []).extend(
                    r for r in e["snapshot"] if isinstance(r, dict))
    store.kv_set(c, k, pos)


def _check_config_current(c, rules, day):
    try:
        installed = json.loads(DAEMON_CONF.read_text())
    except (OSError, ValueError):
        return
    want = build_config(rules)["schedule"]
    have = {k: v for k, v in installed.get("schedule", {}).items() if k.startswith(PREFIX)}
    if {k: (v.get("query"), v.get("interval"), v.get("snapshot")) for k, v in have.items()} != \
       {k: (v["query"], v["interval"], v["snapshot"]) for k, v in want.items()}:
        _report_once(c, "config_stale",
                     f"{DAEMON_CONF} does not match the current rules; regenerate it with "
                     "`python3 -m npu_sentry osquery-config`", day)


# ---------------------------------------------------------------- collector entry point


def collect_osquery(c, now=None):
    """Collector entry point: read osqueryd results if present, else run due rules."""
    now = now or time.time()
    day = int(now // 86400)
    if daemon_mode():
        rules, errors = load_privileged_rules()
        for err in errors:
            _report_once(c, "rule_error", err, day)
        collect_daemon(c, rules, now, day)
        return
    if not available():
        return
    rules, errors = load_rules()
    for err in errors:
        _report_once(c, "rule_error", err, day)
    is_root = os.geteuid() == 0
    for rule in rules.values():
        if rule["root"] and not is_root:
            continue
        last = store.kv_get(c, f"osq_last:{rule['id']}", 0)
        if now - last < rule["interval"]:
            continue
        store.kv_set(c, f"osq_last:{rule['id']}", now)
        try:
            run_rule(c, rule, now)
        except Exception as ex:
            _report_once(c, "rule_failed", f"{rule['id']}: {ex}", day)
        c.commit()


def _report_once(c, what, msg, day):
    """Report a rule problem at most once a day, so a broken rule cannot flood alerts."""
    k = f"osq_err:{what}:{msg[:120]}"
    if store.kv_get(c, k) == day:
        return
    store.kv_set(c, k, day)
    store.add_event(c, "osquery", "collector_error", f"{what}:{msg[:120]}",
                    f"osquery {what.replace('_', ' ')}: {msg}"[:300], None, 1)
