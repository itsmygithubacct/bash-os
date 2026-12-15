#!/usr/bin/env python3
"""Compare signed unit items and time zones to GNU using a fixed reference date."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
checks = 0
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / "ref").touch()
    for zone, epoch in (("UTC0", 1704068100), ("America/New_York", 1704068100),
                        ("Asia/Kolkata", 1704139200), ("America/New_York", 1710033000),
                        ("America/New_York", 1730584800)):
        os.utime(root / "ref", (epoch, epoch))
        env = dict(os.environ, TZ=zone, LC_ALL="C")
        for expression in ("week -3", "week +3", "weeks +03", "day 3 +0100",
                           "day 3 -03:30", "day 3 UTC", "3 UTC day", "day 3 GMT",
                           "day 003 +0100", "day 1030 +0100", "day 003", "day 3", "day 3 +1 day", "week -3 days", "-3 weeks",
                           "day 03:00 +0100", 'TZ="UTC0" day 3 UTC'):
            for name, command in (("expected", ["/usr/bin/touch"]),
                                  ("actual", [binary, "-c", 'builtin touch "$@"', "touch"])):
                file = root / name
                file.touch()
                rc = subprocess.run([*command, "-r", "ref", "-d", expression, name],
                                    cwd=root, capture_output=True, env=env).returncode
                result = rc, file.stat().st_mtime_ns if rc == 0 else None
                if name == "expected":
                    expected = result
                else:
                    assert result == expected, (zone, epoch, expression, expected, result)
            checks += 1
# Exercise date itself as well as the shared fixed-reference parser.
for zone in ("UTC0", "America/New_York", "Asia/Kolkata"):
    for expression in ("week -3", "week +3", "day 3 UTC", "day 3 +0100", "day 3 -03:30"):
        env = dict(os.environ, TZ=zone, LC_ALL="C")
        args = ["--debug", "-d", expression, "+%s"]
        ref = subprocess.run(["/usr/bin/date", *args], capture_output=True, env=env)
        got = subprocess.run([binary, "-c", 'builtin date "$@"', "date", *args],
                             capture_output=True, env=env)
        assert (got.returncode, got.stdout, got.stderr) == (ref.returncode, ref.stdout, ref.stderr), expression
        checks += 1
print(f"date unit/zone: {checks} comparisons passed")
