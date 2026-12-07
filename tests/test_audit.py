"""Unit tests for the auditd collector using synthetic ENRICHED audit records."""
import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("NPU_SENTRY_STATE", tempfile.mkdtemp(prefix="npu-sentry-test-"))

from npu_sentry import audit, store  # noqa: E402

GS = "\x1d"


def syscall(serial, key, exe, comm, auid="1000", syscall_name="execve", success="yes"):
    return (f'type=SYSCALL msg=audit(1765000000.100:{serial}): arch=c000003e syscall=59 '
            f'success={success} exit=0 a0=1 a1=2 a2=3 a3=4 items=2 ppid=1 pid=4242 '
            f'auid={auid} uid=1000 comm="{comm}" exe="{exe}" key="{key}"'
            f'{GS}ARCH=x86_64 SYSCALL={syscall_name} AUID="user" UID="user"')


def path(serial, name):
    return (f'type=PATH msg=audit(1765000000.100:{serial}): item=0 name="{name}" '
            f'inode=1 dev=00:1f mode=0100755 nametype=NORMAL')


def proctitle(serial, text):
    return f"type=PROCTITLE msg=audit(1765000000.100:{serial}): proctitle={text.encode().hex().upper()}"


def eoe(serial):
    return f"type=EOE msg=audit(1765000000.100:{serial}): "


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.c = store.connect()
        self.c.execute("delete from events")
        self.c.execute("delete from kv where k like 'audit%'")
        self.log = Path(tempfile.mkdtemp()) / "audit.log"
        self.log.write_text("")
        audit.AUDIT_LOG = self.log
        audit.collect_audit(self.c)  # first run: positions at end of file

    def tearDown(self):
        self.c.commit()
        self.c.close()

    def append(self, *lines, partial=""):
        with open(self.log, "a") as f:
            f.write("".join(l + "\n" for l in lines) + partial)

    def events(self):
        return self.c.execute("select rule_sev, summary from events order by id").fetchall()

    def test_shm_exec_is_high(self):
        self.append(syscall(1, "npus_exec_shm", "/dev/shm/x", "x"), path(1, "/dev/shm/x"),
                    proctitle(1, "/dev/shm/x --beacon"), eoe(1))
        audit.collect_audit(self.c)
        ev = self.events()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0][0], 3)
        self.assertIn("/dev/shm/x", ev[0][1])

    def test_expected_writer_is_lowered(self):
        self.append(syscall(2, "npus_identity", "/usr/bin/pacman", "pacman", syscall_name="openat"),
                    path(2, "/etc/passwd"), eoe(2),
                    syscall(3, "npus_identity", "/usr/bin/python3", "python3", syscall_name="openat"),
                    path(3, "/etc/passwd"), eoe(3))
        audit.collect_audit(self.c)
        self.assertEqual([s for s, _ in self.events()], [1, 2])

    def test_incomplete_event_held_back(self):
        orig = audit.HOLD_SECONDS
        audit.HOLD_SECONDS = 10 ** 10  # treat the (2025-stamped) event as just written
        try:
            self.append(syscall(4, "npus_priv", "/usr/bin/vim", "vim", syscall_name="openat"),
                        path(4, "/etc/sudoers"))          # no EOE yet
            audit.collect_audit(self.c)
            self.assertEqual(self.events(), [])
            self.append(eoe(4))
            audit.collect_audit(self.c)
        finally:
            audit.HOLD_SECONDS = orig
        ev = self.events()
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0][0], 3)
        self.assertIn("/etc/sudoers", ev[0][1])

    def test_trailing_event_without_eoe_released(self):
        # auditd writes no EOE records to audit.log: the last event of a quiet log must
        # still be reported once it is older than HOLD_SECONDS, not when the next one comes
        self.append(syscall(6, "npus_exec_scratch", "/tmp/npus-e2e", "npus-e2e"),
                    path(6, "/tmp/npus-e2e"))
        audit.collect_audit(self.c)
        ev = self.events()
        self.assertEqual(len(ev), 1)
        self.assertIn("/tmp/npus-e2e", ev[0][1])

    def test_partial_line_not_consumed(self):
        line = syscall(5, "npus_exec_scratch", "/tmp/a", "a")
        self.append(partial=line[:40])
        audit.collect_audit(self.c)
        with open(self.log, "a") as f:
            f.write(line[40:] + "\n" + path(5, "/tmp/a") + "\n" + eoe(5) + "\n")
        audit.collect_audit(self.c)
        self.assertEqual(len(self.events()), 1)

    def test_unrelated_keys_ignored_and_tamper_detected(self):
        self.append(syscall(6, "some_other_key", "/usr/bin/ls", "ls"), eoe(6),
                    'type=CONFIG_CHANGE msg=audit(1765000000.200:7): auid=1000 ses=2 '
                    'op=remove_rule key="npus_priv" list=4 res=1',
                    'type=DAEMON_END msg=audit(1765000000.300:8): op=terminate auid=0 res=success')
        audit.collect_audit(self.c)
        self.assertEqual([s for s, _ in self.events()], [3, 2])

    def test_rotation(self):
        self.append(syscall(9, "npus_exec_scratch", "/tmp/a", "a"), eoe(9))
        audit.collect_audit(self.c)
        self.log.unlink()
        self.log.write_text(syscall(10, "npus_exec_scratch", "/tmp/b", "b") + "\n" + eoe(10) + "\n")
        audit.collect_audit(self.c)
        self.assertEqual(len(self.events()), 2)


if __name__ == "__main__":
    unittest.main()
