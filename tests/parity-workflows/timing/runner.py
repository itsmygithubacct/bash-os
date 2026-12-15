#!/usr/bin/env python3
"""Run gated Bash job scenarios and compare their event sequences."""
import argparse
from collections import Counter
from contextlib import contextmanager, suppress
from dataclasses import dataclass
import json
import math
import os
from pathlib import Path
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

SCRIPT = Path(__file__).resolve().with_name("scenarios.sh")
LOG_LIMIT = 64 * 1024
GATES = ("alpha", "beta", "gamma", "next",
         *(f"{job}-{end}" for job in ("plain", "pipefail")
           for end in ("producer", "consumer", "ack")))


def _coproc(*observed):
    return (("start", "coproc", "-"), ("release", "coproc", "-"),
            ("output", "coproc", "-"), *observed, ("wait-all", "-", 0),
            ("start", "next", "-"), ("release", "next", "-"),
            ("wait-n", "next", 4))


def _pipeline(job, status):
    return (("start", job, "-"), ("release", f"{job}-producer", "-"),
            ("pipe-eof", job, "-"), ("running", job, "-"),
            ("release", f"{job}-consumer", "-"), ("wait-n", job, status))


def _starts(*jobs):
    return tuple(("start", job, "-") for job in jobs)


# (event, symbolic job, status), without the framing "shell" and "end" events.
EXPECTED = {
    "wait-n-p": (
        *_starts("alpha", "beta"),
        ("release", "beta", "-"), ("wait-n", "beta", 12),
        ("running", "alpha", "-"),
        ("release", "alpha", "-"), ("wait-n", "alpha", 11),
        ("wait-n", "none", 127)),
    "coproc-finished": _coproc(("reaped", "coproc", "-")),
    "coproc-racing": _coproc(),
    "ordered-exits": (
        *_starts("alpha", "beta", "gamma"),
        ("release", "gamma", "-"), ("wait-n", "gamma", 23),
        ("release", "alpha", "-"), ("wait-n", "alpha", 21),
        ("release", "beta", "-"), ("wait-n", "beta", 22)),
    "retained-status": (
        *_starts("alpha", "beta", "gamma"),
        ("release", "gamma", "-"), ("reaped", "gamma", "-"),
        ("release", "alpha", "-"), ("reaped", "alpha", "-"),
        ("release", "beta", "-"), ("reaped", "beta", "-"),
        ("wait-pid", "alpha", 41), ("wait-pid", "beta", 42),
        ("wait-pid", "gamma", 43)),
    "pipe-completion": (*_pipeline("plain", 32), *_pipeline("pipefail", 33)),
}


@dataclass
class Trial:
    verdict: str            # match, diverge, timeout, error or cleanup
    events: list            # dicts: us, event, job, status
    version: str = "unknown"
    detail: str = ""

    @property
    def sequence(self):
        return tuple((e["event"], e["job"], e["status"]) for e in self.events)


def parse_log(text):
    """Return (version, events, complete); tolerate a log cut short."""
    version, events, origin = "unknown", [], None
    for number, line in enumerate(text.splitlines(), 1):
        fields = line.split("\t")
        if len(fields) != 5 or fields[0] != str(number):
            return version, events, False
        _, clock, event, job, status = fields
        digits = clock.replace(".", "")
        now = int(digits) if digits.isdecimal() else None
        if number == 1:
            if event != "shell":
                return version, events, False
            version, origin = status, now
        elif event == "end":
            # Nothing may follow the end marker.
            return version, events, number == len(text.splitlines())
        else:
            events.append({
                "us": None if now is None or origin is None else now - origin,
                "event": event, "job": job,
                "status": int(status) if status.isdecimal() else status})
    return version, events, False


def live_members(pgid):
    """PIDs in a process group, excluding zombies."""
    found = []
    for entry in os.scandir("/proc"):
        if not entry.name.isdecimal():
            continue
        try:
            stat = Path(entry.path, "stat").read_text(errors="replace")
        except OSError:
            continue
        state, _, group = stat.rpartition(")")[2].split()[:3]
        if int(group) == pgid and state not in "ZX":
            found.append(int(entry.name))
    return found


def leader_exited(pid, timeout):
    """Await exit without reaping, so the PID keeps naming our group."""
    deadline = time.monotonic() + timeout
    flags = os.WEXITED | os.WNOWAIT | os.WNOHANG
    while os.waitid(os.P_PID, pid, flags) is None:
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.002)
    return True


def kill_group(proc, timeout):
    """Kill the trial's whole group, then reap its leader."""
    deadline = time.monotonic() + timeout
    while True:
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        if not live_members(proc.pid):
            proc.wait()     # the leader is already a zombie
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.005)


def run_trial(bash, scenario, timeout=10, cleanup=2, invocation="command"):
    with tempfile.TemporaryDirectory(prefix="bash-timing-") as temporary:
        root = Path(temporary)
        for gate in GATES:
            os.mkfifo(root / gate, 0o600)
        source = (["-c", SCRIPT.read_text(), "timing"]
                  if invocation == "command" else [str(SCRIPT)])
        # In-shell backstops outlast the runner's deadline, and only matter if
        # the runner itself is killed.
        argv = [str(bash), "--noprofile", "--norc", *source,
                scenario, str(root), str(math.ceil(timeout) + 1)]
        env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(root)}
        with (root / "log").open("wb") as out, (root / "err").open("wb") as err:
            proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out,
                                    stderr=err, cwd=root, env=env,
                                    start_new_session=True)
            clean = exited = False
            try:
                exited = leader_exited(proc.pid, timeout)
            finally:
                clean = kill_group(proc, cleanup)
        with (root / "log").open("rb") as stream:
            log = stream.read(LOG_LIMIT).decode(errors="replace")
        with (root / "err").open("rb") as stream:
            errors = stream.read(2000).decode(errors="replace").strip()

    version, events, complete = parse_log(log)
    trial = Trial("match", events, version, errors)
    if not clean:
        trial.verdict = "cleanup"
        trial.detail = f"processes survived the {cleanup:g}s cleanup deadline"
    elif not exited:
        trial.verdict = "timeout"
        trial.detail = errors or f"no exit within {timeout:g}s"
    elif proc.returncode or errors or not complete:
        trial.verdict = "error"
        trial.detail = errors or (f"shell status {proc.returncode}, log "
                                  f"{'complete' if complete else 'incomplete'}")
    elif trial.sequence != EXPECTED[scenario]:
        trial.verdict = "diverge"
    return trial


@contextmanager
def cpu_load(workers):
    """Keep WORKERS busy; each also quits if this process disappears."""
    code = ("import os, sys\n"
            "while os.getppid() == int(sys.argv[1]): sum(range(20000))\n")
    running = []
    try:
        for _ in range(workers):
            running.append(subprocess.Popen(
                [sys.executable, "-I", "-c", code, str(os.getpid())],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL))
        yield running
    finally:
        for proc in running:
            proc.kill()
        for proc in running:
            proc.wait(timeout=5)


def summarize(scenario, trials):
    spans = [t.events[-1]["us"] for t in trials
             if t.verdict in ("match", "diverge") and t.events
             and t.events[-1]["us"] is not None]
    sequences = Counter((t.verdict, t.sequence) for t in trials)
    return {
        "scenario": scenario,
        "verdicts": dict(Counter(t.verdict for t in trials)),
        "stable": len(sequences) == 1,
        "median_us": statistics.median(spans) if spans else None,
        "max_us": max(spans, default=None),
        "expected": EXPECTED[scenario],
        "sequences": [{"verdict": verdict, "count": count, "events": sequence}
                      for (verdict, sequence), count in sequences.most_common()],
        "trials": [{"verdict": t.verdict, "detail": t.detail,
                    "events": t.events} for t in trials],
    }


def exit_status(results, record=False):
    seen = {verdict for result in results for verdict in result["verdicts"]}
    if seen - {"match", "diverge"}:
        return 3
    return int("diverge" in seen and not record)


def render(version, results):
    def show(events):
        return " ".join(f"{event}({job})" if status == "-"
                        else f"{event}({job})={status}"
                        for event, job, status in events)

    lines = [f"bash {version}"]
    for result in results:
        counts = ", ".join(f"{n} {v}" for v, n in result["verdicts"].items())
        timing = ("" if result["median_us"] is None else
                  f"; median {result['median_us'] / 1000:.2f} ms,"
                  f" max {result['max_us'] / 1000:.2f} ms")
        stable = "stable" if result["stable"] else "UNSTABLE"
        lines.append(f"{result['scenario']}: {counts}; {stable}{timing}")
        for item in result["sequences"]:
            lines.append(f"  {item['count']}x {item['verdict']}:"
                         f" {show(item['events'])}")
        if set(result["verdicts"]) != {"match"}:
            lines.append(f"  expected: {show(result['expected'])}")
        for detail in dict.fromkeys(t["detail"] for t in result["trials"]):
            if detail:
                lines.append(f"  detail: {detail}")
    return "\n".join(lines)


def bounded(kind, low, high):
    def parse(text):
        value = kind(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be from {low} to {high}")
        return value
    parse.__name__ = kind.__name__
    return parse


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bash", help="Bash to test: a path, or a name on PATH")
    parser.add_argument("--scenario", action="append", choices=EXPECTED,
                        help="repeat to select several (default: all)")
    parser.add_argument("--trials", type=bounded(int, 1, 1000), default=5)
    parser.add_argument("--load", type=bounded(int, 0, 4), default=0,
                        metavar="N", help="busy worker processes, 0 to 4")
    parser.add_argument("--timeout", type=bounded(float, 0.1, 60), default=10,
                        help="seconds allowed per trial (default: 10)")
    parser.add_argument("--cleanup", type=bounded(float, 0.1, 10), default=2,
                        help="seconds allowed to kill a trial (default: 2)")
    parser.add_argument("--invocation", choices=("command", "file"),
                        default="command", help="use bash -c or a script file")
    parser.add_argument("--record", action="store_true",
                        help="report divergence without failing")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    found = shutil.which(args.bash)
    if not found:
        parser.error(f"not an executable: {args.bash}")
    # Keep symlinks: a multi-call binary may depend on its name.
    args.bash = os.path.abspath(found)
    return args


def main(argv=None):
    args = parse_args(argv)

    def terminate(signum, _frame):
        raise SystemExit(128 + signum)      # unwinds through cleanup

    signal.signal(signal.SIGTERM, terminate)
    results, version = [], "unknown"
    try:
        with cpu_load(args.load):
            for scenario in dict.fromkeys(args.scenario or EXPECTED):
                trials = []
                for _ in range(args.trials):
                    trial = run_trial(args.bash, scenario, args.timeout,
                                      args.cleanup, args.invocation)
                    trials.append(trial)
                    if trial.version != "unknown":
                        version = trial.version
                    if trial.verdict not in ("match", "diverge"):
                        break       # do not repeat an expensive failure
                results.append(summarize(scenario, trials))
    except OSError as error:
        print(f"timing: {error}", file=sys.stderr)
        return 3
    if args.json:
        print(json.dumps({"bash_version": version, "load": args.load,
                          "requested_trials": args.trials,
                          "invocation": args.invocation,
                          "results": results}, indent=2))
    else:
        print(render(version, results))
    return exit_status(results, args.record)


if __name__ == "__main__":
    sys.exit(main())
