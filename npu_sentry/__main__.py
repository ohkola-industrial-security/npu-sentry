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


def main():
    ap = argparse.ArgumentParser(prog="npu-sentry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("collect")
    p.add_argument("--once", action="store_true")
    p.add_argument("--interval", type=int, default=30)
    sub.add_parser("triage")
    p = sub.add_parser("status")
    p.add_argument("--hours", type=int, default=24)
    a = ap.parse_args()
    if a.cmd == "collect":
        collect.once() if a.once else collect.loop(a.interval)
    elif a.cmd == "triage":
        triage.run()
    elif a.cmd == "status":
        status(a.hours)
    return 0


if __name__ == "__main__":
    sys.exit(main())
