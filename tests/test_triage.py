"""Unit tests for triage's FLM readiness wait and rules-only fallback (no FLM needed)."""
import json
import os
import tempfile
import unittest
import urllib.error
from unittest import mock

os.environ.setdefault("NPU_SENTRY_STATE", tempfile.mkdtemp(prefix="npu-sentry-test-"))

from npu_sentry import store, triage  # noqa: E402


class _Resp:
    def read(self):
        return b"{}"


class WaitForFlm(unittest.TestCase):
    def test_waits_until_flm_answers(self):
        # FLM refuses twice while loading the model, then answers: no fallback
        calls = []

        def urlopen(url, timeout=None):
            calls.append(url)
            if len(calls) < 3:
                raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))
            return _Resp()

        slept = []
        with mock.patch.object(triage.urllib.request, "urlopen", urlopen):
            self.assertTrue(triage.wait_for_flm(timeout=60, sleep=slept.append))
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(slept), 2)

    def test_gives_up_after_timeout(self):
        def urlopen(url, timeout=None):
            raise urllib.error.URLError(ConnectionRefusedError(111, "Connection refused"))

        with mock.patch.object(triage.urllib.request, "urlopen", urlopen):
            self.assertFalse(triage.wait_for_flm(timeout=0, sleep=lambda s: None))


class Settings(unittest.TestCase):
    def test_bad_wait_value_falls_back(self):
        for raw in ("60s", "-5", "nan", "inf", ""):
            with mock.patch.dict(os.environ, {"NPU_SENTRY_FLM_WAIT": raw}):
                self.assertEqual(triage._seconds("NPU_SENTRY_FLM_WAIT", 60.0), 60.0, raw)
        with mock.patch.dict(os.environ, {"NPU_SENTRY_FLM_WAIT": "15"}):
            self.assertEqual(triage._seconds("NPU_SENTRY_FLM_WAIT", 60.0), 15.0)


class RulesOnlyFallback(unittest.TestCase):
    def setUp(self):
        self.c = store.connect()
        for table in ("events", "notification_queue"):
            self.c.execute(f"delete from {table}")
        store.add_event(self.c, "files", "file", "/etc/pam.d/x", "new file in watched location: /etc/pam.d/x",
                        {"path": "/etc/pam.d/x"}, 3)
        self.c.commit()

    def tearDown(self):
        self.c.close()

    def test_flm_down_uses_rule_severity_and_logs_reason(self):
        with mock.patch.object(triage, "wait_for_flm", return_value=False), \
                mock.patch.object(triage, "notify"), \
                mock.patch.object(triage, "escalate", return_value=None):
            triage.triage_events(self.c)
        sev, verdict = self.c.execute("select sev, verdict from events").fetchone()
        self.assertEqual(sev, 3)
        self.assertIn("rules-only (ConnectionError)", verdict)
        with open(store.STATE / "triage.jsonl") as f:
            last = json.loads(f.readlines()[-1])
        self.assertIn("not answering", last["error"])


if __name__ == "__main__":
    unittest.main()
