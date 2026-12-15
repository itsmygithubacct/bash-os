#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare ordinary text pipelines under two Bash binaries, from a fixed seed.

Every case is one Bash script, fed to both binaries on stdin (bash -s). Stdout
bytes, stderr and exit status must match. A differing case is reduced and saved
as the same kind of script, so a replay runs exactly what the generator ran.

Exit status: 0 all cases agree, 1 a difference was found, 2 bad setup or a case
that timed out on both sides.
"""
import argparse
from dataclasses import dataclass, replace
import os
from pathlib import Path
import random
import re
import resource
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile

SETUP_FAILED = "textdiff: fixture setup failed"
DEFAULT_PATH = "/usr/bin:/bin"
MAX_OUTPUT = 8 * 1024**2
WORDS = ("apple", "pear", "Pear", "fig", "plum", "kiwi", "10", "9", "2", "-3", "3.5", "007")
UTF8_WORDS = ("café", "naïve", "Ångström", "東京")
SEPARATORS = ("\t", ",", ":", " ")


# --- case model: immutable, so that reductions are plain replacements

@dataclass(frozen=True)
class Input:
    name: str
    lines: tuple[str, ...] = ()
    final_newline: bool = True
    missing: bool = False


@dataclass(frozen=True)
class Stage:
    tool: str
    required: tuple[str, ...] = ()              # never removed by the reducer
    options: tuple[tuple[str, ...], ...] = ()   # each group is removable

    def argv(self):
        return [self.tool, *self.required, *(word for group in self.options for word in group)]


@dataclass(frozen=True)
class Case:
    locale: str
    mode: str                                   # file, redirect or pipe
    inputs: tuple[Input, ...]                   # operands of the first stage
    stages: tuple[Stage, ...]


@dataclass(frozen=True)
class Shell:
    binary: str
    path: str = DEFAULT_PATH


@dataclass(frozen=True)
class Result:
    status: int | None                          # None: timed out
    stdout: bytes
    stderr: bytes


# --- generation

def pick(rng, pool):
    return tuple(rng.sample(pool, rng.randint(0, min(3, len(pool)))))


def make_cut(rng, separator):
    selection = rng.choice(("1", "2", "1,3", "2-", "-2", "2-3"))
    if rng.random() < 0.3:
        return Stage("cut", (rng.choice(("-b", "-c")), selection), pick(rng, [("--complement",)]))
    options = pick(rng, [("-s",), ("--complement",), ("--output-delimiter=|",)])
    if separator != "\t":
        options += (("-d", separator),)
    return Stage("cut", ("-f", selection), options)


def make_sort(rng, separator):
    key = rng.choice(("1,1", "2", "2,2n", "1,1r", "2,2nr"))
    return Stage("sort", options=pick(rng, [
        ("-n",), ("-r",), ("--reverse",), ("-u",), ("-f",), ("-b",), ("-s",),
        ("-k", key), ("-t", separator, "-k", key)]))


def make_uniq(rng, _separator):
    count = str(rng.randint(1, 3))
    return Stage("uniq", options=pick(rng, [
        ("-c",), ("--count",), ("-d",), ("-u",), ("-i",),
        ("-f", count), ("-s", count), ("-w", count)]))


def make_paste(rng, _separator):
    return Stage("paste", options=pick(rng, [("-s",), ("-d", rng.choice((",", ":", " ", ",:")))]))


# Add a tool here: a function of (rng, separator) returning a Stage that reads
# its operands, or stdin when it has none.
TOOLS = {"cut": make_cut, "sort": make_sort, "uniq": make_uniq, "paste": make_paste}


def make_lines(rng, separator, words, limit):
    lines = []
    for _ in range(rng.randint(0, limit)):
        roll = rng.random()
        if lines and roll < 0.25:
            lines.append(lines[-1])             # adjacent repeats matter to uniq
        elif roll < 0.3:
            lines.append("")
        else:
            lines.append(separator.join(rng.choice(words) for _ in range(rng.randint(1, 4))))
    return tuple(lines)


def generate(seed, index, tools=tuple(TOOLS), max_lines=12):
    """Return case INDEX; it does not depend on the cases before it."""
    rng = random.Random(f"textdiff-1:{seed}:{index}")
    locale = rng.choice(("C", "C.UTF-8"))
    separator = rng.choice(SEPARATORS)
    stages = [TOOLS[rng.choice(tools)](rng, separator) for _ in range(rng.randint(1, 3))]

    # Byte selection could split a character and hand malformed text onwards.
    splits = any(s.tool == "cut" and s.required[0] in ("-b", "-c") for s in stages)
    words = WORDS if locale == "C" or splits else WORDS + UTF8_WORDS
    count = {"uniq": 1, "paste": rng.randint(1, 3)}.get(stages[0].tool, rng.randint(1, 2))
    inputs = [Input(f"in{n}.txt", make_lines(rng, separator, words, max_lines), rng.random() < 0.85)
              for n in range(1, count + 1)]

    # At most one stage may write a diagnostic: the order of messages from two
    # concurrent stages would not be reproducible.
    if stages[0].tool != "uniq" and rng.random() < 0.08:
        inputs.append(Input("missing.txt", missing=True))
    elif (stages[-1].tool == "sort" and (len(stages) > 1 or len(inputs) == 1)
          and rng.random() < 0.15):
        stages[-1] = replace(stages[-1], options=stages[-1].options + (("-c",),))
    return Case(locale, rng.choice(("file", "redirect", "pipe")), tuple(inputs), tuple(stages))


# --- rendering

def command(case):
    names = [item.name for item in case.inputs]
    first = case.stages[0].argv()
    if case.mode == "file":
        parts = [shlex.join(first + names)]
    else:
        operands = ["-", *names[1:]] if len(names) > 1 else []
        text = shlex.join(first + operands)
        source = shlex.quote(names[0])
        parts = [f"{text} <{source}"] if case.mode == "redirect" else [f"cat {source}", text]
    return " | ".join(parts + [shlex.join(stage.argv()) for stage in case.stages[1:]])


def fixture(item):
    target = shlex.quote(item.name)
    lines = item.lines
    if not lines:
        return f": >{target} || setup_failed"
    if item.final_newline:
        return f"printf '%s\\n' {shlex.join(lines)} >{target} || setup_failed"
    body = f"printf '%s\\n' {shlex.join(lines[:-1])}; " if lines[:-1] else ""
    return f"{{ {body}printf %s {shlex.quote(lines[-1])}; }} >{target} || setup_failed"


def render(case, notes=()):
    """Return a complete script. Stage stdin is never the script itself."""
    return "\n".join([
        "#!/usr/bin/env bash",
        *("# " + note for note in notes),
        f"export LC_ALL={case.locale}",
        "unset LANGUAGE POSIXLY_CORRECT _POSIX2_VERSION",
        f'export PATH="${{TEXTDIFF_PATH-{DEFAULT_PATH}}}"',
        "set -o pipefail",
        f"setup_failed() {{ echo '{SETUP_FAILED}' >&2; exit 125; }}",
        "work=$(/usr/bin/mktemp -d) || setup_failed",
        "trap '/usr/bin/rm -rf -- \"$work\"' EXIT",
        'cd "$work" || setup_failed',
        *(fixture(item) for item in case.inputs if not item.missing),
        "run() {",
        "  " + command(case),
        "}",
        "run </dev/null",
        "exit",
        ""])


# --- execution and comparison

def limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_OUTPUT, MAX_OUTPUT))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run_script(shell, script, timeout):
    with tempfile.TemporaryDirectory(prefix="textdiff-") as directory:
        root = Path(directory)
        work = root / "work"                    # also holds what a killed script leaves
        work.mkdir()
        (root / "script").write_bytes(script.encode())
        environment = {"PATH": DEFAULT_PATH, "TEXTDIFF_PATH": shell.path, "LC_ALL": "C",
                       "TZ": "UTC", "HOME": str(work), "TMPDIR": str(work)}
        with ((root / "script").open("rb") as stdin, (root / "out").open("wb") as out,
              (root / "err").open("wb") as err):
            # argv[0] is fixed so that no binary path reaches a diagnostic.
            process = subprocess.Popen(
                ["bash", "--noprofile", "--norc", "-s"], executable=shell.binary,
                stdin=stdin, stdout=out, stderr=err, cwd=work, env=environment,
                start_new_session=True, preexec_fn=limits)
            try:
                status = process.wait(timeout=timeout)
            except BaseException as error:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
                if not isinstance(error, subprocess.TimeoutExpired):
                    raise
                status = None
        result = Result(status, (root / "out").read_bytes(), (root / "err").read_bytes())
    if SETUP_FAILED.encode() in result.stderr:
        raise RuntimeError(f"{SETUP_FAILED}: {result.stderr!r}")
    return result


# "bash: line 9: cut: ..." from a builtin is "cut: ..." from a program.
SHELL_PREFIX = re.compile(
    rb"^(?:[^\n:]*: (?:line \d+: )?)?(?:[^\s:]*/)?(?=(?:"
    + "|".join(["cat", *TOOLS]).encode() + rb"): )", re.MULTILINE)


def diagnostic(stderr, policy):
    if policy == "presence":
        return bool(stderr)
    return stderr if policy == "exact" else SHELL_PREFIX.sub(b"", stderr)


def differences(a, b, policy="message"):
    if a.status is None or b.status is None:
        return () if a.status == b.status else ("timeout",)   # partial output means nothing
    found = []
    if a.stdout != b.stdout:
        found.append("stdout")
    if diagnostic(a.stderr, policy) != diagnostic(b.stderr, policy):
        found.append("stderr")
    if a.status != b.status:
        found.append("status")
    return tuple(found)


# --- reduction

def shorter(sequence):
    """Yield a tuple or string with ever smaller chunks removed."""
    size = len(sequence)
    while size:
        for start in range(0, len(sequence), size):
            yield sequence[:start] + sequence[start + size:]
        size //= 2


def swap(items, index, value):
    return items[:index] + (value,) + items[index + 1:]


def fewer_stages(case):
    if len(case.stages) > 1:
        for index in range(len(case.stages)):
            stages = case.stages[:index] + case.stages[index + 1:]
            # A second operand of uniq would be its output file, and sort -c
            # accepts only one.
            single = stages[0].tool == "uniq" or (
                stages[0].tool == "sort" and ("-c",) in stages[0].options)
            inputs = case.inputs[:1] if single else case.inputs
            yield replace(case, stages=stages, inputs=inputs)


def fewer_inputs(case):
    if len(case.inputs) > 1:
        for index in range(len(case.inputs)):
            yield replace(case, inputs=case.inputs[:index] + case.inputs[index + 1:])


def fewer_options(case):
    for index, stage in enumerate(case.stages):
        for options in shorter(stage.options):
            yield replace(case, stages=swap(case.stages, index, replace(stage, options=options)))


def plainer(case):
    if case.mode != "file":
        yield replace(case, mode="file")
    if case.locale != "C" and all(line.isascii() for i in case.inputs for line in i.lines):
        yield replace(case, locale="C")
    for index, item in enumerate(case.inputs):
        if not item.final_newline:
            yield replace(case, inputs=swap(case.inputs, index, replace(item, final_newline=True)))


def fewer_lines(case):
    for index, item in enumerate(case.inputs):
        for lines in shorter(item.lines):
            yield replace(case, inputs=swap(case.inputs, index, replace(item, lines=lines)))


def shorter_lines(case):
    for index, item in enumerate(case.inputs):
        for number, line in enumerate(item.lines):
            for text in shorter(line):
                lines = swap(item.lines, number, text)
                yield replace(case, inputs=swap(case.inputs, index, replace(item, lines=lines)))


PASSES = (fewer_stages, fewer_inputs, fewer_lines, fewer_options, plainer, shorter_lines)


def minimize(case, interesting, budget=500):
    """Greedily reduce CASE, calling INTERESTING at most BUDGET times."""
    tried = set()

    def accepted(candidate):
        if candidate in tried or len(tried) >= budget:
            return False
        tried.add(candidate)
        return interesting(candidate)

    changed = True
    while changed:
        changed = False
        for reduction in PASSES:
            while (smaller := next(filter(accepted, reduction(case)), None)) is not None:
                case, changed = smaller, True
    return case


# --- command line

def preflight(shells, tools, timeout, builtin_b):
    """Show how each shell resolves the tools, and refuse a meaningless run."""
    names = ["cat", *tools]
    script = (f'export PATH="${{TEXTDIFF_PATH-{DEFAULT_PATH}}}"\n'
              f'for t in {shlex.join(names)}; do echo "$t=$(type -t "$t")"; done\nexit 0\n')
    for label, shell in zip("AB", shells):
        result = run_script(shell, script, timeout)
        if result.status != 0:
            raise RuntimeError(f"shell {label} cannot run a script from stdin: {result}")
        kinds = dict(line.split("=", 1) for line in result.stdout.decode().splitlines())
        print(f"{label}: " + " ".join(f"{name}={kinds.get(name) or 'absent'}" for name in names))
        absent = [name for name in names if not kinds.get(name)]
        if absent:
            raise RuntimeError(f"shell {label} has no {', '.join(absent)}")
        if label == "B" and builtin_b and set(kinds.values()) != {"builtin"}:
            raise RuntimeError("shell B does not provide every tool as a builtin")


def describe(result, policy):
    def brief(data):
        return repr(data[:200]) + (f" ... {len(data)} bytes" if len(data) > 200 else "")
    if result.status is None:
        return "timed out"
    stderr = result.stderr if policy == "exact" else diagnostic(result.stderr, "message")
    return f"status {result.status}, stdout {brief(result.stdout)}, stderr {brief(stderr)}"


def investigate(index, case, shells, found, args):
    """Confirm, reduce and save one differing case; return the script's path."""
    def pair(candidate):
        script = render(candidate)
        return [run_script(shell, script, args.timeout) for shell in shells]

    def interesting(candidate):
        return differences(*pair(candidate), args.stderr) == found

    stable = interesting(case)
    if stable:
        # Every interesting candidate of a timeout costs a whole timeout.
        budget = min(args.reductions, 20) if found == ("timeout",) else args.reductions
        case = minimize(case, interesting, budget)
    a, b = pair(case)
    notes = [
        f"textdiff seed {args.seed} case {index} tools {','.join(args.tools)} max-lines {args.max_lines}",
        "differs in: " + ", ".join(found) + ("" if stable else " (not reproduced on a second run)"),
        "A: " + describe(a, args.stderr),
        "B: " + describe(b, args.stderr),
        "replay with each shell: [TEXTDIFF_PATH=...] timeout 10 SHELL --noprofile --norc -s <this-file"]
    args.output.mkdir(parents=True, exist_ok=True)
    target = args.output / f"seed-{args.seed}-case-{index}.sh"
    target.write_bytes(render(case, notes).encode())
    print(f"DIFF case {index}: " + notes[1], "  " + command(case), "  " + notes[2],
          "  " + notes[3], f"  saved {target}", sep="\n", flush=True)


def bounded(kind, low, high):
    def parse(text):
        value = kind(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"must be between {low} and {high}")
        return value
    return parse


def tool_list(text):
    names = tuple(text.split(","))
    if not set(names) <= set(TOOLS) or len(set(names)) != len(names):
        raise argparse.ArgumentTypeError("choose distinct tools from " + ",".join(TOOLS))
    return names


def executable(text):
    found = shutil.which(text)
    if not found:
        raise argparse.ArgumentTypeError(f"not an executable: {text}")
    return os.path.abspath(found)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    add = parser.add_argument
    add("--bash-a", type=executable, default="/bin/bash", help="reference (default /bin/bash)")
    add("--bash-b", type=executable, required=True, help="binary under test")
    add("--path-a", default=DEFAULT_PATH, help=f"PATH for A (default {DEFAULT_PATH})")
    add("--path-b", default=DEFAULT_PATH, help="PATH for B; '' allows only its builtins")
    add("--require-builtin-b", action="store_true", help="fail unless B has every tool built in")
    add("--seed", type=bounded(int, 0, 2**63), default=1)
    add("--cases", type=bounded(int, 1, 100000), default=200)
    add("--case", type=bounded(int, 0, 2**63), help="run only this case number")
    add("--tools", type=tool_list, default=tuple(TOOLS), help="comma-separated subset")
    add("--max-lines", type=bounded(int, 0, 200), default=12, help="lines per input file")
    add("--timeout", type=bounded(float, 0.1, 60), default=5.0, help="seconds per execution")
    add("--stderr", choices=("message", "exact", "presence"), default="message",
        help="message ignores only a shell or path prefix (default)")
    add("--reductions", type=bounded(int, 0, 10000), default=500, help="attempts per difference")
    add("--max-findings", type=bounded(int, 1, 1000), default=5, help="stop after this many")
    add("--output", type=Path, default=Path("textdiff-findings"), help="replay directory")
    add("--dry-run", action="store_true", help="print the scripts without running them")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    indexes = range(args.cases) if args.case is None else [args.case]
    if args.dry_run:
        for index in indexes:
            case = generate(args.seed, index, args.tools, args.max_lines)
            sys.stdout.buffer.write(render(case, [f"seed {args.seed} case {index}"]).encode())
        return 0
    shells = Shell(args.bash_a, args.path_a), Shell(args.bash_b, args.path_b)
    ran = findings = inconclusive = 0
    try:
        preflight(shells, args.tools, args.timeout, args.require_builtin_b)
        for index in indexes:
            case = generate(args.seed, index, args.tools, args.max_lines)
            script = render(case)
            a, b = (run_script(shell, script, args.timeout) for shell in shells)
            ran += 1
            found = differences(a, b, args.stderr)
            if found:
                findings += 1
                investigate(index, case, shells, found, args)
                if findings == args.max_findings:
                    print("stopping: --max-findings reached")
                    break
            elif a.status is None:
                inconclusive += 1
                print(f"INCONCLUSIVE case {index}: both shells timed out")
    except (OSError, RuntimeError) as error:
        print(f"textdiff: {error}", file=sys.stderr)
        return 2
    print(f"seed {args.seed}: {ran} cases, {findings} differences, {inconclusive} inconclusive")
    return 1 if findings else 2 if inconclusive else 0


if __name__ == "__main__":
    sys.exit(main())
