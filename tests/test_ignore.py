"""Unit tests for ignore rules."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("NPU_SENTRY_STATE", tempfile.mkdtemp(prefix="npu-sentry-test-"))

from npu_sentry import ignore, store  # noqa: E402

RULES = """
- id: haven-appimage
  reason: Haven AppImage
  path: /tmp/.mount_Haven-*/*
  fuse_source: Haven-*.AppImage
  sources: [osquery, sockets]
"""
APP = "/tmp/.mount_Haven-mgCgJl/haven-desktop"
MOUNTS = {"/": ("btrfs", "/dev/nvme0n1p2"),
          "/tmp": ("tmpfs", "tmpfs"),
          "/tmp/.mount_Haven-mgCgJl": ("fuse.Haven-1.9.1.AppImage", "Haven-1.9.1.AppImage")}


class IgnoreRules(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name) / "ignore.yaml"
        self.path.write_text(RULES)
        patches = [mock.patch.object(ignore, "PATH", self.path),
                   mock.patch.object(ignore, "_mounts", lambda: dict(MOUNTS)),
                   mock.patch.dict(ignore._cache, {"key": None, "rules": [], "errors": []})]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self.dir.cleanup)

    def osq(self, path, rule="scratch-dir-socket"):
        return {"rule": rule, "row": {"name": "haven-desktop", "path": path, "pid": "1"}}

    def test_matches_osquery_and_outbound_keys(self):
        self.assertEqual(ignore.match("osquery", "k", self.osq(APP)), "haven-appimage")
        key = f'["haven-desktop", "{APP}", "443"]'
        self.assertEqual(ignore.match("sockets", key, {"exe": APP, "port": "443"}),
                         "haven-appimage")

    def test_fake_directory_outside_fuse_mount_is_not_ignored(self):
        fake = "/tmp/.mount_Haven-evil/haven-desktop"  # plain mkdir: lives on the /tmp tmpfs
        self.assertIsNone(ignore.match("osquery", "k", self.osq(fake)))

    def test_other_source_other_path_and_mixed_paths_not_ignored(self):
        self.assertIsNone(ignore.match("journal", "k", self.osq(APP)))
        self.assertIsNone(ignore.match("osquery", "k", self.osq("/tmp/evil")))
        # an event naming the ignored program AND something else stays visible
        self.assertIsNone(ignore.match("sockets", "k", {"exe": APP, "path": "/tmp/evil"}))
        self.assertIsNone(ignore.match("osquery", "k", {"rule": "x"}))  # no path at all

    def test_invalid_rules_are_reported_not_applied(self):
        self.path.write_text("""
- id: catch-all
  reason: oops
  path: /*
- id: no-reason
  path: /opt/x/*
- {id: typo, reason: r, path: /opt/y/*, sorces: [osquery]}
- id: ok
  reason: fine
  path: /opt/z/*
""")
        rules, errors = ignore.load()
        self.assertEqual([r["id"] for r in rules], ["ok"])
        self.assertEqual(len(errors), 3)

    def test_broken_or_missing_file_ignores_nothing(self):
        self.path.write_text("- id: [unclosed\n")
        rules, errors = ignore.load()
        self.assertEqual(rules, [])
        self.assertEqual(len(errors), 1)
        self.path.unlink()
        self.assertEqual(ignore.load(), ([], []))

    def test_add_event_stores_ignored_event_as_triaged_info(self):
        c = store.connect()
        self.addCleanup(c.close)  # also rolls back: an open write would block later tests
        c.execute("delete from events")
        store.add_event(c, "osquery", "osquery", "k1", "haven", self.osq(APP), rule_sev=3)
        store.add_event(c, "osquery", "osquery", "k2", "evil", self.osq("/tmp/evil"), rule_sev=3)
        rows = c.execute("select key, triaged, sev, verdict from events order by id").fetchall()
        self.assertEqual(rows, [("k1", 1, 0, "ignored (haven-appimage)"), ("k2", 0, None, None)])


class Mountinfo(unittest.TestCase):
    def test_in_fuse_mount_uses_longest_prefix(self):
        self.assertTrue(ignore._in_fuse_mount(APP, "Haven-*.AppImage", MOUNTS))
        self.assertFalse(ignore._in_fuse_mount("/tmp/.mount_Haven-mgCgJlX/a", "Haven-*", MOUNTS))
        self.assertFalse(ignore._in_fuse_mount("/tmp/x", "Haven-*", MOUNTS))

    def test_reads_live_mountinfo(self):
        self.assertIn("/", ignore._mounts())


if __name__ == "__main__":
    unittest.main()
