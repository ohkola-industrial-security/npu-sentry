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
    rows = c.execute("select max(ts), sev, summary, verdict, count(*) from events "
                     "where ts>? and sev>=2 group by kind, key order by sev desc, max(ts) desc limit 30",
                     (since,)).fetchall()
    for ts, sev, summary, verdict, n in rows:
        print(f"  {fmt(ts)} [{store.SEV_NAMES[sev]}] {summary}" + (f" (x{n})" if n > 1 else ""))
        print(f"      why: {verdict}")
    if not rows:
        print("  none")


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
