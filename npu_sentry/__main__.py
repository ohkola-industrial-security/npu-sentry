"""npu-sentry CLI: collect | triage | status."""
import argparse
import datetime
import sys
import time

from . import collect, store, triage


def status(hours):
    c = store.connect()
    since = time.time() - hours * 3600
    last_c = store.kv_get(c, "last_collect")
    last_t = store.kv_get(c, "last_triage")
    fmt = lambda t: datetime.datetime.fromtimestamp(t).strftime("%F %T") if t else "never"
    print(f"last collect: {fmt(last_c)}   last triage: {fmt(last_t)}")
    pend = c.execute("select count(*) from events where triaged=0").fetchone()[0]
    print(f"untriaged events: {pend}")
    pending = c.execute("select count(*) from notification_queue").fetchone()[0]
    print(f"pending notifications: {pending}")
    for collector in collect.COLLECTORS:
        health = store.kv_get(c, f"collector_health:{collector.__name__}", {})
        if health and not health["ok"]:
            print(f"  {health['error']}")
    from . import ignore
    rules, errors = ignore.load()
    if rules or errors:
        ignored = dict(c.execute("select verdict, count(*) from events where ts>? and "
                                 "verdict like 'ignored (%' group by 1", (since,)).fetchall())
        print(f"ignore rules ({ignore.PATH}):")
        for r in rules:
            n = ignored.get(f"ignored ({r['id']})", 0)
            print(f"  {r['id']}: {r['path']}  ({n} ignored in {hours}h)")
        for e in errors:
            print(f"  ERROR {e}")
    print(f"\nby severity, last {hours}h:")
    for sev, n in c.execute("select coalesce(sev,-1), count(*) from events where ts>? group by 1 order by 1 desc",
                            (since,)):
        print(f"  {store.SEV_NAMES.get(sev, 'pending'):8} {n}")
    print(f"\nalerts (medium+), last {hours}h:")
    rows = c.execute("select max(ts), sev, summary, verdict, count(*), max(id) from events "
                     "where ts>? and sev>=2 group by kind, key order by sev desc, max(ts) desc limit 30",
                     (since,)).fetchall()
    for ts, sev, summary, verdict, n, eid in rows:
        print(f"  {fmt(ts)} #{eid} [{store.SEV_NAMES[sev]}] {summary}" + (f" (x{n})" if n > 1 else ""))
        print(f"      why: {verdict}")
    if not rows:
        print("  none")


def _flatten(value, prefix):
    if isinstance(value, dict):
        for k, v in value.items():
            yield from _flatten(v, f"{prefix}.{k}")
    elif isinstance(value, list) and value and all(isinstance(v, (dict, list)) for v in value):
        for i, v in enumerate(value):
            yield from _flatten(v, f"{prefix}.{i}")
    else:
        yield prefix, value


def event_cmd(event_id):
    """Print an event's fields as the dotted names an ignore rule's match block uses."""
    import json
    c = store.connect()
    row = c.execute("select id,ts,source,kind,key,summary,detail,rule_sev,sev,verdict "
                    "from events where id=?", (event_id,)).fetchone()
    if not row:
        sys.exit(f"no event {event_id}")
    eid, ts, source, kind, key, summary, detail, rule_sev, sev, verdict = row
    print(f"event {eid}  {datetime.datetime.fromtimestamp(ts):%F %T}  rule severity {rule_sev}"
          f"  -> {store.SEV_NAMES.get(sev, 'pending')}: {verdict or ''}\n")
    print("fields for an ignore rule's `match:` (a list matches if any element does):")
    detail = json.loads(detail) if detail else None
    for name, value in [("source", source), ("kind", kind), ("key", key), ("summary", summary),
                        *_flatten(detail, "detail")]:
        if name == "detail" and value is None:
            continue
        print(f"  {name}: {json.dumps(value) if isinstance(value, (list, dict)) else value}")


def ignores_cmd(hours):
    """Check ignore.yaml and replay stored events against each rule."""
    import json
    from . import ignore
    rules, errors = ignore.load()
    print(f"{ignore.PATH}: {len(rules)} rule(s), {len(errors)} error(s)")
    for e in errors:
        print(f"  ERROR {e}")
    if not rules:
        return
    c = store.connect()
    since = time.time() - hours * 3600
    events = c.execute("select id,source,kind,key,summary,detail,coalesce(sev,rule_sev) "
                       "from events where ts>? order by id", (since,)).fetchall()
    mounts = ignore._mounts()
    print(f"\nreplaying {len(events)} events from the last {hours}h (first matching rule wins):")
    hit = {r["id"]: [] for r in rules}
    for eid, source, kind, key, summary, detail, sev in events:
        ev = {"source": source, "kind": kind, "key": key, "summary": summary,
              "detail": json.loads(detail) if detail else None}
        for r in rules:
            if ignore.rule_matches(r, ev, mounts):
                hit[r["id"]].append((eid, sev, summary))
                break
    for r in rules:
        h = hit[r["id"]]
        alerts = [x for x in h if (x[1] or 0) >= 2]
        print(f"\n  {r['id']}: {len(h)} events, {len(alerts)} of them medium+")
        for eid, sev, summary in (alerts or h)[-3:]:
            print(f"    #{eid} [{store.SEV_NAMES.get(sev, '?')}] {summary[:110]}")
        if r.get("fuse_source"):
            print("    (fuse_source checks mounts that exist now: events from a program that"
                  " has exited won't match here, though they did when collected)")


def rules_cmd(run_id):
    from . import osq
    rules, errors = osq.load_rules()
    for e in errors:
        print(f"ERROR {e}")
    if run_id:
        if run_id not in rules:
            sys.exit(f"no rule {run_id!r}")
        if not osq.available():
            sys.exit("osqueryi not found")
        rows = osq.query(rules[run_id]["sql"])
        print(f"{len(rows)} row(s)")
        for row in rows[:50]:
            print(" ", osq.render(rules[run_id], row))
        return
    mode = (f"osqueryd results log ({osq.RESULTS_LOG})" if osq.daemon_mode()
            else "osqueryi as this user (root rules skipped)" if osq.available()
            else "inactive: osquery not installed")
    print(f"mode: {mode}")
    for r in sorted(rules.values(), key=lambda r: (-r["severity"], r["id"])):
        flags = (" root" if r["root"] else "") + (" user" if not r["origin"].startswith(str(osq.PACKAGED)) else "")
        print(f"  [{store.SEV_NAMES[r['severity']]:6}] {r['id']:30} {r['mode']:6} every {r['interval']}s{flags}")


def main():
    ap = argparse.ArgumentParser(prog="npu-sentry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("collect")
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=int, default=30)
    sub.add_parser("triage")
    p = sub.add_parser("status")
    p.add_argument("--hours", type=int, default=24)
    p = sub.add_parser("rules", help="list osquery rules, or run one now")
    p.add_argument("--run", metavar="ID")
    p = sub.add_parser("event", help="show an event's fields, for writing ignore rules")
    p.add_argument("id", type=int)
    p = sub.add_parser("ignores", help="check ignore.yaml and replay stored events against it")
    p.add_argument("--hours", type=int, default=168)
    sub.add_parser("osquery-config",
                   help="print an osqueryd config built from the packaged rules (user rules excluded)")
    a = ap.parse_args()
    if a.cmd == "collect":
        collect.once() if a.once else collect.loop(a.interval)
    elif a.cmd == "triage":
        triage.run()
    elif a.cmd == "status":
        status(a.hours)
    elif a.cmd == "rules":
        rules_cmd(a.run)
    elif a.cmd == "event":
        event_cmd(a.id)
    elif a.cmd == "ignores":
        ignores_cmd(a.hours)
    elif a.cmd == "osquery-config":
        import json
        from . import osq
        rules, errors = osq.load_privileged_rules()  # packaged rules only: this runs as root
        if errors:
            sys.exit("rule errors:\n  " + "\n  ".join(errors))
        print(json.dumps(osq.build_config(rules), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
