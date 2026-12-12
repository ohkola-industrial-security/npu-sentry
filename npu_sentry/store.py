"""SQLite event store, baseline and small key/value state."""
import json
import os
import sqlite3
import time
from pathlib import Path

STATE = Path(os.environ.get("NPU_SENTRY_STATE", Path.home() / ".local/state/npu-sentry"))

SCHEMA = """
create table if not exists events(
  id integer primary key,
  ts real not null,
  source text not null,
  kind text not null,
  key text not null,
  summary text not null,
  detail text,
  rule_sev integer not null default 0,
  triaged integer not null default 0,
  sev integer,
  verdict text
);
create index if not exists ev_triaged on events(triaged);
create index if not exists ev_ts on events(ts);
create table if not exists baseline(
  kind text not null, key text not null,
  first_seen real, last_seen real, count integer default 1,
  primary key(kind, key)
);
create table if not exists kv(k text primary key, v text);
create table if not exists notification_queue(
  id integer primary key,
  payload text not null
);
create table if not exists filehash(path text primary key, sha text, content text, ts real);
create table if not exists llm_usage(
  id integer primary key,
  ts real not null,
  model text not null,
  endpoint text not null,
  prompt_tokens integer not null default 0,
  completion_tokens integer not null default 0
);
create index if not exists llm_usage_ts on llm_usage(ts);
"""

# Severity scale used everywhere: 0 info, 1 low, 2 medium, 3 high.
SEV_NAMES = {0: "info", 1: "low", 2: "medium", 3: "high"}


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if path.is_symlink() or path.stat().st_uid != os.getuid():
        raise PermissionError(f"state directory must be owned by this user: {path}")
    path.chmod(0o700)


def private_file(path):
    if path.is_symlink():
        raise PermissionError(f"state file must not be a symlink: {path}")
    try:
        path.chmod(0o600)
    except FileNotFoundError:
        pass


def connect():
    private_dir(STATE)
    for name in ("sentry.db", "sentry.db-wal", "sentry.db-shm", "triage.jsonl"):
        private_file(STATE / name)
    reports = STATE / "reports"
    if reports.exists() or reports.is_symlink():
        private_dir(reports)
        for report in reports.glob("*.md"):
            private_file(report)
    (STATE / "sentry.db").touch(mode=0o600, exist_ok=True)
    c = sqlite3.connect(STATE / "sentry.db", timeout=30)
    c.execute("pragma journal_mode=wal")
    c.executescript(SCHEMA)
    return c


def kv_get(c, k, default=None):
    r = c.execute("select v from kv where k=?", (k,)).fetchone()
    return json.loads(r[0]) if r else default


def kv_set(c, k, v):
    c.execute("insert into kv(k,v) values(?,?) on conflict(k) do update set v=excluded.v",
              (k, json.dumps(v)))


def record_llm_usage(c, model, endpoint, usage):
    """Record token consumption from an OpenAI-style `usage` block.

    Best effort: a missing or malformed `usage` records zeros, and any error is
    swallowed so accounting never breaks triage. Rows feed the Omarchy agents
    panel (via omarchy-agents-extra-usage) so npu-sentry's local-model spend is
    visible alongside the subscriptions.
    """
    try:
        usage = usage or {}
        c.execute(
            "insert into llm_usage(ts,model,endpoint,prompt_tokens,completion_tokens) "
            "values(?,?,?,?,?)",
            (time.time(), str(model)[:120], str(endpoint)[:200],
             int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)))
        c.commit()
    except Exception:
        pass


def encode_detail(detail):
    if detail is None:
        return None
    encoded = json.dumps(detail)
    if len(encoded) <= 4000:
        return encoded
    # Reserve room for JSON escaping and the truncation marker.
    preview = encoded[:3000]
    while True:
        bounded = json.dumps({"truncated": True, "preview": preview})
        if len(bounded) <= 4000:
            return bounded
        preview = preview[:len(preview) * 3 // 4]


def add_event(c, source, kind, key, summary, detail=None, rule_sev=0):
    from . import ignore
    # Matched here, at collection time, while the program (and any FUSE mount a rule
    # requires) still exists. Ignored events are kept for the record but never triaged.
    rule = ignore.match(source, key, detail, kind, summary)
    triaged, sev, verdict = (1, 0, f"ignored ({rule})") if rule else (0, None, None)
    c.execute(
        "insert into events(ts,source,kind,key,summary,detail,rule_sev,triaged,sev,verdict) "
        "values(?,?,?,?,?,?,?,?,?,?)",
        (time.time(), source, kind, key[:500], summary[:500],
         encode_detail(detail), int(rule_sev), triaged, sev, verdict),
    )


def baseline_seen(c, kind, key):
    """Record kind/key; return True if it was already known."""
    now = time.time()
    r = c.execute("select 1 from baseline where kind=? and key=?", (kind, key)).fetchone()
    if r:
        c.execute("update baseline set last_seen=?, count=count+1 where kind=? and key=?",
                  (now, kind, key))
        return True
    c.execute("insert into baseline(kind,key,first_seen,last_seen) values(?,?,?,?)",
              (kind, key, now, now))
    return False


def seeded(c, kind):
    return bool(kv_get(c, f"seeded:{kind}", False))


def mark_seeded(c, kind):
    kv_set(c, f"seeded:{kind}", True)
