#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""When cron runs its jobs, and how: clock changes, bad tables, the job's
environment and input, and jobs that take long."""
import grp
import os
import pathlib
import pty
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime
from zoneinfo import ZoneInfo

BINARY = os.path.abspath(sys.argv.pop(1) if len(sys.argv) > 1 else "out/bash")
ZONE = "America/New_York"


def at(text):
    return int(datetime.fromisoformat(text).replace(tzinfo=ZoneInfo(ZONE)).timestamp())


def session_umask():
    """What pam_umask gives this user: UMASK, with the owner's bits for the
    group as well when the user's group is theirs alone."""
    try:
        with open("/etc/login.defs") as lines:
            defs = dict(line.split()[:2] for line in lines if line.strip() and line[0] != "#" and len(line.split()) > 1)
    except OSError:
        defs = {}
    mask, user = int(defs.get("UMASK", "022"), 8), pwd.getpwuid(os.getuid())
    if user.pw_uid and defs.get("USERGROUPS_ENAB") == "yes" and grp.getgrgid(user.pw_gid).gr_name == user.pw_name:
        mask = mask & ~0o070 | mask >> 3 & 0o070
    return mask


class CronTests(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp(prefix="cron-schedule-"))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.spool = self.root / "spool"
        self.etc = self.root / "etc"
        (self.etc / "cron.d").mkdir(parents=True)
        (self.etc / "at.deny").touch()
        self.log = self.root / "log"
        self.state = self.root / "state"
        self.env = dict(PATH="/usr/bin:/bin", HOME=str(self.root), TZ=ZONE, LC_ALL="C",
                        BASHCRON_SPOOL_DIR=str(self.spool), BASHCRON_ETC_DIR=str(self.etc),
                        BASHCRON_CROND_DIR=str(self.etc / "cron.d"), BASHCRON_STATE_FILE=str(self.state))

    def shell(self, script, *args, env=None, data=b""):
        return subprocess.run([BINARY, "--norc", "-c", script, "bash", *map(str, args)], input=data,
                              env=dict(self.env, **(env or {})), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=30)

    def table(self, text):
        result = self.shell("crontab", data=text.replace("LOG", str(self.log)).encode())
        self.assertEqual(result.returncode, 0, result.stderr)

    def step(self, before, now):
        """One look at NOW by a cron whose last was at BEFORE."""
        self.log.write_text("")
        self.state.unlink(missing_ok=True)
        if before is not None:
            self.state.write_text("%d\n" % (before // 60))
        result = self.shell("cron run --once", env={"BASHCRON_NOW_EPOCH": str(now)})
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.log.read_text().split()

    def test_daylight_saving_time_skips_no_fixed_job(self):
        self.table("0 2 * * * echo two >>LOG\n30 2 * * * echo half >>LOG\n* * * * * echo tick >>LOG\n"
                   "30 * * * * echo hourly >>LOG\n5 3 * * * echo later >>LOG\n")
        got = self.step(at("2027-03-14T01:59"), at("2027-03-14T03:00"))
        self.assertEqual(sorted(got), ["half", "tick", "two"])

    def test_repeated_hour_runs_fixed_jobs_once(self):
        self.table("30 1 * * * echo fixed >>LOG\n30 * * * * echo hourly >>LOG\n")
        first = at("2027-11-07T01:30")
        self.assertEqual(self.step(first - 60, first), ["fixed", "hourly"])
        self.assertEqual(self.step(first + 3540, first + 3600), ["hourly"])
        # A daemon started in the second pass knows the hour has gone by.
        self.assertEqual(self.step(None, first + 3600), ["hourly"])

    def test_gaps(self):
        self.table("* * * * * echo tick >>LOG\n2 5 * * * echo fixed >>LOG\n")
        start = at("2027-06-01T05:00")
        self.assertEqual(self.step(start, start + 180), ["tick", "tick", "fixed", "tick"])
        self.assertEqual(self.step(start, start + 1200), ["tick"])
        self.assertEqual(self.step(start, start + 4 * 3600), ["tick"])

    def test_day_fields(self):
        # Tuesday 1 June 2027. A day field that starts with * narrows the
        # other; two plain ones widen each other.
        now = at("2027-06-01T05:00")
        for days, runs in (("1 * 3", 1), ("1 * 2", 1), ("2 * 3", 0), ("*/2 * 3", 0), ("*/2 * 2", 1),
                           ("2 * */2", 0), ("1 * */2", 1), ("1 * 7", 1), ("2 6 tue", 1)):
            with self.subTest(days=days):
                self.table("0 5 %s echo x >>LOG\n" % days)
                self.assertEqual(len(self.step(now - 60, now)), runs)

    def test_a_bad_line_sets_only_its_own_table_aside(self):
        user = self.shell("id -un").stdout.decode().strip()
        now = at("2027-06-01T05:00")
        for name, text in (("good", "* * * * * %s echo good >>LOG\n"),
                           ("bad", "* * * * * %s echo bad >>LOG\n61 * * * * %s echo x\n"),
                           ("nouser", "* * * * * %s echo bad >>LOG\n* * * * * no-such-user echo x\n"),
                           ("cut", "* * * * * %s echo bad >>LOG")):
            (self.etc / "cron.d" / name).write_text(text.replace("%s", user).replace("LOG", str(self.log)))
            (self.etc / "cron.d" / name).chmod(0o644)
        self.assertEqual(self.step(now - 60, now), ["good"])

    def test_environment_and_input(self):
        out = self.root / "out"
        out.mkdir()
        self.table(("LOGNAME=other\nA=one\n\"BC\" = ' two '\n* * * * * env >OUT/env\nA=later\n"
                    "* * * * * cat >OUT/lines%a\\%b%c\n* * * * * cat >OUT/blank%%\n* * * * * cat >OUT/none%\n"
                    "* * * * * umask >OUT/umask\nSHELL=/bin/echo\n* * * * * shell\n").replace("OUT", str(out)))
        now = at("2027-06-01T05:00")
        self.step(now - 60, now)
        env = (out / "env").read_text().splitlines()
        self.assertIn("A=one", env)
        self.assertIn("BC= two ", env)
        self.assertIn("SHELL=/bin/sh", env)
        self.assertIn("PATH=/usr/bin:/bin", env)
        self.assertNotIn("LOGNAME=other", env)
        self.assertFalse([line for line in env if line.startswith(("TZ=", "BASHCRON"))], env)
        self.assertEqual((out / "lines").read_bytes(), b"a%b\nc\n")
        self.assertEqual((out / "blank").read_bytes(), b"\n")
        self.assertEqual((out / "none").read_bytes(), b"")
        self.assertEqual((out / "umask").read_text(), "%04o\n" % session_umask())

    def test_a_job_starts_as_the_minute_begins(self):
        """Not at the second the daemon happened to start at."""
        if time.time() % 60 > 50:
            time.sleep(15)
        self.table("* * * * * date +\\%S >>LOG\n")
        daemon = subprocess.Popen([BINARY, "--norc", "-c", "cron run"], env=self.env, start_new_session=True)
        try:
            end = time.monotonic() + 65
            while not (self.log.exists() and self.log.read_text()) and time.monotonic() < end:
                time.sleep(0.2)
        finally:
            daemon.terminate()
            daemon.wait()
        self.assertLessEqual(int(self.log.read_text().split()[0]), 5)

    def test_a_long_job_delays_no_other(self):
        daemon = subprocess.Popen([BINARY, "--norc", "-c", "cron run"], env=self.env, start_new_session=True)
        try:
            for job in ("sleep 6; echo slow >>%s", "echo quick >>%s"):
                result = self.shell("at now", data=(job % self.log).encode())
                self.assertEqual(result.returncode, 0, result.stderr)
            end = time.monotonic() + 5
            while not self.log.exists() and time.monotonic() < end:
                time.sleep(0.1)
            self.assertEqual(self.log.read_text(), "quick\n")
            daemon.send_signal(signal.SIGTERM)
            self.assertEqual(daemon.wait(5), 0)
            end = time.monotonic() + 10        # a job outlives the daemon
            while "slow" not in self.log.read_text() and time.monotonic() < end:
                time.sleep(0.1)
            self.assertEqual(self.log.read_text(), "quick\nslow\n")
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait()

    def test_a_job_queued_within_one_clock_tick_is_seen(self):
        """Two changes of the queue within one tick of the kernel's clock
        leave the same time on it. The daemon must not miss the second."""
        jobs = self.spool / "atjobs"
        jobs.mkdir(parents=True, mode=0o700)
        self.spool.chmod(0o700)
        daemon = subprocess.Popen([BINARY, "--norc", "-c", "cron run"], env=self.env, start_new_session=True)
        try:
            time.sleep(1.5 - time.time() % 1)
            os.utime(jobs)
            before = jobs.stat().st_mtime_ns
            time.sleep(1.2 - time.time() % 1)       # the daemon has looked since
            result = self.shell("at now", data=b"echo seen >>%s" % str(self.log).encode())
            self.assertEqual(result.returncode, 0, result.stderr)
            os.utime(jobs, ns=(before, before))
            end = time.monotonic() + 5
            while not self.log.exists() and time.monotonic() < end:
                time.sleep(0.1)
            self.assertTrue(self.log.exists(), "the job was not started")
        finally:
            daemon.terminate()
            daemon.wait()

    def test_a_later_queue_is_nicer(self):
        for queue in "ace":
            result = self.shell("at -q %s now" % queue, data=b"echo %s $(nice) >>%s\n" % (queue.encode(), str(self.log).encode()))
            self.assertEqual(result.returncode, 0, result.stderr)
        daemon = subprocess.Popen([BINARY, "--norc", "-c", "cron run"], env=self.env, start_new_session=True)
        try:
            end = time.monotonic() + 15
            while (not self.log.exists() or self.log.read_text().count("\n") < 3) and time.monotonic() < end:
                time.sleep(0.1)
        finally:
            daemon.terminate()
            daemon.wait()
        base = os.nice(0)
        self.assertEqual(sorted(self.log.read_text().splitlines()),
                         ["%s %d" % (queue, min(base + 2 * (ord(queue) - ord("a")), 19)) for queue in "ace"])

    def test_at_prompts_on_a_terminal(self):
        pid, fd = pty.fork()
        if pid == 0:
            os.execve(BINARY, [BINARY, "--norc", "-c", "at 0930 2037-01-02"], self.env)
        text = b""
        for wait, keys in ((b"at> ", b"echo one\n"), (b"at> ", b"\x04"), (None, b"")):
            got = b""
            try:
                while wait is None or wait not in got:
                    piece = os.read(fd, 1000)
                    if not piece:
                        break
                    got += piece
            except OSError:
                pass
            text += got
            if keys:
                os.write(fd, keys)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 0)
        lines = [line.rstrip() for line in text.decode().replace("\r", "").replace("\x08", "").split("\n")]
        self.assertIn("warning: commands will be executed using /bin/sh", lines[0])
        self.assertEqual(lines[1:3], ["at Fri Jan  2 09:30:00 2037", "at> echo one"], text)
        self.assertTrue(lines[3].startswith("at> ") and lines[3].endswith("<EOT>"), text)
        self.assertRegex(lines[4], "^job [0-9]+ at Fri Jan  2 09:30:00 2037$")


if __name__ == "__main__":
    unittest.main()
