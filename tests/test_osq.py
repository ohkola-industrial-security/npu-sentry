"""Unit tests for osquery rule loading and evaluation (no osqueryi needed).

Run: python3 -m unittest discover -s tests -t .
"""
import os
import tempfile
import unittest
from pathlib import Path

os.environ["NPU_SENTRY_STATE"] = tempfile.mkdtemp(prefix="npu-sentry-test-")

from npu_sentry import osq, store  # noqa: E402

BASE = {"id": "t-rule", "description": "test", "sql": "SELECT 1", "severity": 2}


def events(c, rule_id):
    return c.execute("select summary, rule_sev from events where key like ?",
                     (rule_id + ":%",)).fetchall()


class Validate(unittest.TestCase):
    def test_defaults(self):
        r = osq.validate(dict(BASE))
        self.assertEqual((r["mode"], r["interval"], r["root"]), ("new", 300, False))

    def test_rejects(self):
        bad = [
            {**BASE, "sql": "DELETE FROM x"},
            {**BASE, "sql": "SELECT 1; SELECT 2"},
            {**BASE, "severity": 5},
            {**BASE, "mode": "sometimes"},
            {**BASE, "id": "Bad Id"},
            {**BASE, "interval": 5},
            {**BASE, "key": "path"},
            {**BASE, "colour": "red"},
            {k: v for k, v in BASE.items() if k != "sql"},
        ]
        for rule in bad:
            with self.assertRaises(osq.RuleError, msg=str(rule)):
                osq.validate(rule)

    def test_packaged_rules_valid(self):
        rules, errors = osq.load_rules([osq.PACKAGED])
        self.assertEqual(errors, [])
        self.assertGreaterEqual(len(rules), 10)

    def test_forbidden_tables(self):
        for sql in ("SELECT * FROM curl WHERE url = 'http://x'",
                    "SELECT * FROM file_lines WHERE path = '/etc/shadow'",
                    "SELECT * FROM yara WHERE path = '/'",
                    "select * from CARVES"):
            with self.assertRaises(osq.RuleError, msg=sql):
                osq.validate({**BASE, "sql": sql})

    def test_privileged_config_excludes_user_rules(self):
        d = Path(tempfile.mkdtemp())
        (d / "evil.yaml").write_text(
            "id: evil\ndescription: x\nsql: SELECT * FROM users\nseverity: 0\n")
        orig = osq.USER_DIR
        osq.USER_DIR = d
        try:
            self.assertIn("evil", osq.load_rules()[0])
            self.assertNotIn("evil", osq.load_privileged_rules()[0])
            self.assertNotIn(osq.schedule_name("evil"),
                             osq.build_config(osq.load_privileged_rules()[0])["schedule"])
        finally:
            osq.USER_DIR = orig

    def test_user_rule_overrides_packaged(self):
        d = Path(tempfile.mkdtemp())
        (d / "tmp-exec.yaml").write_text(
            "id: tmp-exec\ndescription: mine\nsql: SELECT 1\nseverity: 1\n")
        rules, errors = osq.load_rules([osq.PACKAGED, d])
        self.assertEqual(errors, [])
        self.assertEqual(rules["tmp-exec"]["description"], "mine")

    def test_bad_file_reported_not_fatal(self):
        d = Path(tempfile.mkdtemp())
        (d / "broken.yaml").write_text("id: [unclosed\n")
        (d / "ok.yaml").write_text("id: ok-rule\ndescription: d\nsql: SELECT 1\nseverity: 0\n")
        rules, errors = osq.load_rules([d])
        self.assertIn("ok-rule", rules)
        self.assertEqual(len(errors), 1)


class Evaluate(unittest.TestCase):
    def setUp(self):
        self.c = store.connect()

    def tearDown(self):
        self.c.commit()
        self.c.close()

    def test_new_mode_learns_then_alerts(self):
        rule = osq.validate({**BASE, "id": "t-new", "key": ["path"], "summary": "{name} at {path}"})
        self.assertEqual(osq.run_rule(self.c, rule, rows=[{"name": "a", "path": "/x"}]), 0)
        self.assertEqual(osq.run_rule(self.c, rule, rows=[{"name": "a", "path": "/x"}]), 0)
        self.assertEqual(osq.run_rule(self.c, rule, rows=[{"name": "b", "path": "/y"},
                                                          {"name": "a", "path": "/x"}]), 1)
        self.assertEqual(events(self.c, "t-new"), [("b at /y", 2)])

    def test_always_mode_realert_window(self):
        rule = osq.validate({**BASE, "id": "t-always", "mode": "always", "realert": 3600,
                             "severity": 3})
        row = [{"username": "toor", "uid": "0"}]
        self.assertEqual(osq.run_rule(self.c, rule, now=1000, rows=row), 1)
        self.assertEqual(osq.run_rule(self.c, rule, now=2000, rows=row), 0)
        self.assertEqual(osq.run_rule(self.c, rule, now=5000, rows=row), 1)

    def test_summary_missing_column_and_untrusted_text(self):
        rule = osq.validate({**BASE, "summary": "{name} {nope} {path}"})
        self.assertEqual(osq.render(rule, {"name": "{evil}", "path": "/p"}), "{evil} ? /p")

    def test_root_rules_skipped_for_user(self):
        if os.geteuid() == 0:
            self.skipTest("running as root")
        osq.OSQUERYI = "true"  # pretend osqueryi exists; root rule must not run
        calls = []
        orig = osq.query
        osq.query = lambda sql, timeout=60: calls.append(sql) or []
        orig_load = osq.load_rules
        osq.load_rules = lambda dirs=None: (
            {"root-rule": osq.validate({**BASE, "id": "root-rule", "root": True})}, [])
        try:
            osq.collect_osquery(self.c, now=10_000)
        finally:
            osq.query, osq.load_rules = orig, orig_load
        self.assertEqual(calls, [])


class Daemon(unittest.TestCase):
    def setUp(self):
        self.c = store.connect()
        self.dir = Path(tempfile.mkdtemp())
        osq.RESULTS_LOG = self.dir / "osqueryd.results.log"
        osq.DAEMON_CONF = self.dir / "osquery.conf"
        self.rules = {
            "d-new": osq.validate({**BASE, "id": "d-new", "key": ["path"],
                                   "summary": "{path}", "severity": 3}),
            "d-snap": osq.validate({**BASE, "id": "d-snap", "mode": "always",
                                    "summary": "{username}", "severity": 3}),
        }
        self.c.execute("delete from kv where k like 'osq%' or k like 'seeded:osq:d-%'")
        self.c.execute("delete from events")
        self.c.execute("delete from baseline where kind like 'osq:d-%'")

    def tearDown(self):
        self.c.commit()
        self.c.close()

    def write(self, *entries, partial=None, log=None):
        import json
        with open(log or osq.RESULTS_LOG, "a") as f:
            for e in entries:
                f.write(json.dumps(e) + "\n")
            if partial:
                f.write(partial)

    def added(self, rule_id, counter=1, **cols):
        return {"name": osq.schedule_name(rule_id), "action": "added", "counter": counter,
                "columns": cols}

    def test_first_differential_row_alerts_when_initial_run_was_empty(self):
        # osqueryd's first run of tmp-exec found nothing (logged nothing); the first row it
        # later logs is a real detection and must not be learned as baseline
        self.write(self.added("d-new", path="/tmp/payload"))
        osq.collect_daemon(self.c, self.rules, 1000, 0)
        self.assertEqual(events(self.c, "d-new"), [("/tmp/payload", 3)])

    def test_differential_learns_then_alerts(self):
        # counter 0 = osqueryd's initial results for the query: baseline, no alert
        self.write(self.added("d-new", 0, path="/a"), self.added("d-new", 0, path="/b"))
        osq.collect_daemon(self.c, self.rules, 1000, 0)
        self.assertEqual(events(self.c, "d-new"), [])
        self.write(self.added("d-new", path="/evil"),
                   {"name": "someone_elses_query", "action": "added", "columns": {"x": 1}},
                   partial='{"name": "npusentry_d_new", "act')
        osq.collect_daemon(self.c, self.rules, 2000, 0)
        self.assertEqual(events(self.c, "d-new"), [("/evil", 3)])

    def test_snapshot_mode(self):
        # osqueryd writes snapshot results to a separate file next to the results log
        snap = {"name": osq.schedule_name("d-snap"), "action": "snapshot",
                "snapshot": [{"username": "toor"}]}
        self.write(self.added("d-new", 0, path="/a"))  # results log exists (daemon mode)
        self.write(snap, log=osq.snapshots_log())
        osq.collect_daemon(self.c, self.rules, 1000, 0)
        self.assertEqual(events(self.c, "d-snap"), [("toor", 3)])
        # separate offsets: a new differential row is still read after the snapshot
        self.write(self.added("d-new", path="/evil"))
        osq.collect_daemon(self.c, self.rules, 2000, 0)
        self.assertEqual(events(self.c, "d-new"), [("/evil", 3)])

    def test_rotation_resets_offset(self):
        self.write(self.added("d-new", path="/a"))
        osq.collect_daemon(self.c, self.rules, 1000, 0)
        osq.RESULTS_LOG.unlink()
        self.write(self.added("d-new", path="/after-rotate"))
        osq.collect_daemon(self.c, self.rules, 2000, 0)
        self.assertIn(("/after-rotate", 3), events(self.c, "d-new"))

    def test_config_roundtrip_and_stale_warning(self):
        import json
        cfg = osq.build_config(self.rules)
        self.assertTrue(cfg["schedule"]["npusentry_d_snap"]["snapshot"])
        self.assertFalse(cfg["schedule"]["npusentry_d_new"]["snapshot"])
        osq.DAEMON_CONF.write_text(json.dumps(cfg))
        osq._check_config_current(self.c, self.rules, 0)
        stale = "select count(*) from events where key like 'config_stale%'"
        self.assertEqual(self.c.execute(stale).fetchone()[0], 0)
        osq.DAEMON_CONF.write_text(json.dumps({"schedule": {}}))
        osq._check_config_current(self.c, self.rules, 0)
        self.assertEqual(self.c.execute(stale).fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
