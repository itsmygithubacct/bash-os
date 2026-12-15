#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run trusted Bash scripts through a reference and a candidate adapter.

An adapter is an argv that executes the Bash script it receives on stdin.
The reference runs twice to expose instability. Every candidate run is compared
byte for byte with both reference runs. Nothing is normalized or accepted as a
known difference.

Exit status: 0 when everything matches, 1 for any mismatch, instability,
incomplete run or incomplete metadata, 2 for usage or controller errors.
"""

import argparse
import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time


PROBE = Path(__file__).resolve().with_name("probe.sh")
TOOLS = ("cat", "date", "ls", "sort", "grep", "sed", "awk", "find", "xargs", "tar")
FIELDS = ("completion", "returncode", "stdout", "stderr")
GRACE = 2.0  # Seconds allowed after SIGTERM, and again after SIGKILL.
ENV_REMOVED = ("BASH_ENV", "ENV", "BASHOPTS", "SHELLOPTS", "POSIXLY_CORRECT",
               "CDPATH", "GLOBIGNORE", "OLDPWD")
ENV_REMOVED_PREFIX = "BASH_FUNC_"
ENV_SET = {"LC_ALL": "C", "TZ": "UTC"}


@dataclass
class Run:
    argv: list[str]
    started: str
    duration: float
    completion: str  # exited, signaled, timeout or spawn-error
    returncode: int | None  # Python convention: -N means killed by signal N
    stdout: bytes = b""
    stderr: bytes = b""
    error: str | None = None

    @property
    def complete(self):
        return self.completion in ("exited", "signaled")


def now():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def child_environment(cwd):
    env = {key: value for key, value in os.environ.items()
           if key not in ENV_REMOVED and not key.startswith(ENV_REMOVED_PREFIX)}
    return {**env, **ENV_SET, "PWD": str(cwd), "TMPDIR": str(cwd)}


def signal_group(process, number):
    # EPERM is not fatal here: run_adapter reports a process that survives.
    with contextlib.suppress(ProcessLookupError, PermissionError):
        os.killpg(process.pid, number)


def stop(process, expired):
    """Terminate the process group and return all output received so far."""
    for number in (signal.SIGTERM, signal.SIGKILL):
        signal_group(process, number)
        try:
            return process.communicate(timeout=GRACE)
        except subprocess.TimeoutExpired as still_open:
            expired = still_open
    # A descendant that left the process group may still hold the pipes open.
    return expired.output or b"", expired.stderr or b""


def run_adapter(argv, script, cwd, timeout):
    started, clock = now(), time.monotonic()
    try:
        process = subprocess.Popen(
            argv, cwd=cwd, env=child_environment(cwd), umask=0o022,
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)
    except OSError as error:
        return Run(argv, started, time.monotonic() - clock, "spawn-error", None,
                   error=str(error))
    timed_out = False
    try:
        try:
            stdout, stderr = process.communicate(script, timeout=timeout)
        except subprocess.TimeoutExpired as expired:
            timed_out = True
            stdout, stderr = stop(process, expired)
    finally:
        # Also runs on interruption, and removes redirected background jobs.
        signal_group(process, signal.SIGKILL)
        for stream in (process.stdin, process.stdout, process.stderr):
            with contextlib.suppress(OSError):
                stream.close()
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=GRACE)
    returncode = process.returncode
    if timed_out:
        completion = "timeout"
    else:
        completion = "signaled" if returncode < 0 else "exited"
    error = "adapter process survived SIGKILL" if returncode is None else None
    return Run(argv, started, time.monotonic() - clock, completion, returncode,
               stdout, stderr, error)


class Workspace:
    """Give every run an empty directory at the same path.

    A stable path keeps $PWD and $TMPDIR from looking like instability. Used
    directories are moved aside and removed with the temporary root.
    """

    def __init__(self, root):
        self.root = Path(root)
        self.count = 0

    def run(self, argv, script, timeout):
        work = self.root / "work"
        work.mkdir()
        try:
            return run_adapter(argv, script, work, timeout)
        finally:
            self.count += 1
            with contextlib.suppress(FileNotFoundError):  # The script removed it.
                work.rename(self.root / f"used-{self.count}")


def save_run(directory, run):
    directory.mkdir(parents=True)
    (directory / "stdout").write_bytes(run.stdout)
    (directory / "stderr").write_bytes(run.stderr)
    write_json(directory / "status.json", {
        "argv": run.argv,
        "completion": run.completion,
        "duration_seconds": round(run.duration, 3),
        "error": run.error,
        "returncode": run.returncode,
        "started": run.started,
    })


def capture_metadata(workspace, side, argv, probe, timeout, directory):
    """Probe one adapter; return (parsed values, whether the probe finished)."""
    run = workspace.run(argv, probe, timeout)
    save_run(directory / side, run)
    values = {}
    for line in run.stdout.decode("utf-8", "replace").split("\n"):
        key, separator, value = line.rstrip("\r").partition("=")
        if separator:
            values[key] = value
    complete = run.returncode == 0 and run.complete and values.get("probe") == "complete"
    write_json(directory / side / "parsed.json", {"complete": complete, "values": values})
    return values, complete


def difference(left, right):
    return [field for field in FIELDS if getattr(left, field) != getattr(right, field)]


def compare(references, candidates):
    """Report every differing pair; an empty flag list is the only success."""
    def pairs(left_name, left_runs, right_name, right_runs):
        found = []
        for i, left in enumerate(left_runs, 1):
            for j, right in enumerate(right_runs, 1):
                if left_runs is right_runs and j <= i:
                    continue
                if fields := difference(left, right):
                    found.append({"left": f"{left_name}-{i}", "right": f"{right_name}-{j}",
                                  "fields": fields})
        return found

    report = {
        "reference-unstable": pairs("reference", references, "reference", references),
        "candidate-unstable": pairs("candidate", candidates, "candidate", candidates),
        "mismatch": pairs("reference", references, "candidate", candidates),
        # Two equal timeouts or launch failures are not evidence of parity.
        "incomplete": [
            {"run": f"{side}-{i}", "completion": run.completion, "error": run.error}
            for side, runs in (("reference", references), ("candidate", candidates))
            for i, run in enumerate(runs, 1) if not run.complete or run.error],
    }
    return {"flags": [flag for flag, details in report.items() if details],
            "details": report}


def adapter(value):
    try:
        argv = shlex.split(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"invalid adapter: {error}") from None
    if not argv or not argv[0]:
        raise argparse.ArgumentTypeError("adapter must not be empty")
    if "/" in argv[0]:  # Runs use another directory, so anchor a relative program.
        argv[0] = os.path.abspath(argv[0])
    return argv


def positive_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return seconds


def positive_count(value):
    count = int(value)
    if count < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return count


def tool_name(value):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+-]*", value):
        raise argparse.ArgumentTypeError("must be a plain command name")
    return value


def parse_arguments(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for side in ("reference", "candidate"):
        parser.add_argument(f"--{side}", type=adapter, default="/bin/bash", metavar="ARGV",
                            help="adapter command, split into argv without a shell "
                                 "(default: /bin/bash)")
    parser.add_argument("--output", type=Path, required=True, metavar="DIR",
                        help="parent of the unique result directory")
    parser.add_argument("--require-success", action="store_true",
                        help="also require every script to exit zero, including on the reference")
    parser.add_argument("--candidate-repeat", type=positive_count, default=1, metavar="N")
    parser.add_argument("--timeout", type=positive_seconds, default=60.0, metavar="SECONDS",
                        help="limit for each run and metadata probe (default: 60)")
    parser.add_argument("--tool", type=tool_name, action="append", default=[], metavar="NAME",
                        help="also record the kind, path and --version of NAME; repeatable")
    parser.add_argument("scripts", nargs="+", type=Path, metavar="SCRIPT")
    return parser.parse_args(argv)


def execute(options):
    # Read all inputs first so a bad path fails before anything runs, and every
    # run of a script receives the same bytes.
    scripts = [(path, path.read_bytes()) for path in options.scripts]
    tools = list(dict.fromkeys((*TOOLS, *options.tool)))
    probe = f"tools=({' '.join(tools)})\n".encode() + PROBE.read_bytes()
    adapters = {"reference": options.reference, "candidate": options.candidate}

    options.output.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    result = Path(tempfile.mkdtemp(prefix=f"run-{stamp}-", dir=options.output)).resolve()
    print(f"results: {result}", flush=True)
    write_json(result / "provenance.json", {
        "adapters": adapters,
        "candidate_repeat": options.candidate_repeat,
        "require_success": options.require_success,
        "controller": {
            "kernel": f"{platform.system()} {platform.release()} {platform.machine()}",
            "python": platform.python_version(),
            "sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        },
        "environment": {"removed": [*ENV_REMOVED, ENV_REMOVED_PREFIX + "*"], "set": ENV_SET,
                        "set_to_work_directory": ["PWD", "TMPDIR"], "umask": "022"},
        "scripts": [{"path": str(path), "sha256": hashlib.sha256(data).hexdigest()}
                    for path, data in scripts],
        "started": now(),
        "timeout_seconds": options.timeout,
    })

    with tempfile.TemporaryDirectory(prefix="paired-") as temporary:
        workspace = Workspace(Path(temporary).resolve())
        metadata, complete = {}, {}
        (result / "metadata").mkdir()
        (result / "metadata" / "probe.sh").write_bytes(probe)
        for side, argv in adapters.items():
            metadata[side], complete[side] = capture_metadata(
                workspace, side, argv, probe, options.timeout, result / "metadata")
            if not complete[side]:
                print(f"FAIL {side} metadata: probe did not complete", flush=True)
        left, right = metadata["reference"], metadata["candidate"]
        changed = {key: {"reference": left.get(key), "candidate": right.get(key)}
                   for key in sorted(left.keys() | right.keys())
                   if left.get(key) != right.get(key)}
        if changed:
            print(f"note: metadata differs: {', '.join(changed)}", flush=True)

        reports = []
        for index, (path, data) in enumerate(scripts, 1):
            label = re.sub(r"[^A-Za-z0-9._-]", "_", path.name)[:64]
            directory = result / f"{index:03d}-{label}"
            directory.mkdir()
            (directory / "script.sh").write_bytes(data)
            runs = {"reference": [], "candidate": []}
            for side, count in (("reference", 2), ("candidate", options.candidate_repeat)):
                for number in range(1, count + 1):
                    run = workspace.run(adapters[side], data, options.timeout)
                    save_run(directory / f"{side}-{number}", run)
                    runs[side].append(run)
            report = compare(runs["reference"], runs["candidate"])
            if options.require_success:
                failed = {f"{side}-{i}": run.returncode for side, group in runs.items()
                          for i, run in enumerate(group, 1) if run.returncode != 0}
                if failed:
                    report["flags"].append("nonzero-status")
                    report["details"]["nonzero-status"] = failed
            write_json(directory / "comparison.json", report)
            reports.append({"directory": directory.name, "script": str(path), **report})
            if report["flags"]:
                print(f"FAIL {path}: {', '.join(report['flags'])}")
                for flag in ("reference-unstable", "candidate-unstable", "mismatch"):
                    for item in report["details"][flag]:
                        print(f"  {item['left']} != {item['right']}: {', '.join(item['fields'])}")
                for item in report["details"]["incomplete"]:
                    reason = f" ({item['error']})" if item["error"] else ""
                    print(f"  {item['run']}: {item['completion']}{reason}")
                sys.stdout.flush()
            else:
                print(f"MATCH {path}", flush=True)

        success = all(complete.values()) and not any(item["flags"] for item in reports)
        write_json(result / "summary.json", {
            "finished": now(),
            "metadata_complete": complete,
            "metadata_differences": changed,
            "scripts": reports,
            "success": success,
        })
    return 0 if success else 1


def main(argv=None):
    options = parse_arguments(argv)
    try:
        return execute(options)
    except OSError as error:
        print(f"paired.py: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("paired.py: interrupted; results are incomplete", file=sys.stderr)
        return 130


if __name__ == "__main__":
    # Unwind on SIGTERM too, so children and temporary directories are removed.
    signal.signal(signal.SIGTERM, lambda number, frame: sys.exit(128 + number))
    sys.exit(main())
