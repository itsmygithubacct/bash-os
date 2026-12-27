#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""The quotation marks of messages: plain in the C locale, curly in UTF-8 where
Debian 13's programs print them that way.

    message-quotes.py BINARY              check BINARY against the recorded results
    message-quotes.py --dump SHELL [CASES...]   run the cases with SHELL, print JSON
    message-quotes.py --record DUMP       debian.json from such output

The cases are shell commands, one a line, in tests/message-quotes/cases*. What
Debian 13 printed for them is in tests/message-quotes/debian.json, recorded
as an ordinary user, so the check needs none of Debian's programs (awk is mawk
there). Only the status and the lines with quotation marks are recorded.

Cases whose status or wording differs from Debian's for another reason are in
tests/message-quotes/wording. For those only the marks are compared, where a
line differs in nothing else. Cases of commands that are not builtins of BINARY
are skipped and named. Both counts are printed."""
import concurrent.futures
import json
import os
import pathlib
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent / "message-quotes"
LOCALES = ("C", "C.UTF-8")
MARKS = re.compile("['\"`\u2018\u2019\u201c\u201d]")
PATH = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/usr/games"
# each 'CMD @': CMD for names that need quoting, or look as if they did.
# Bash-OS has some commands as subcommands of one builtin, which scripts name.
PRELUDE = r"""
each(){ local n; for n in 'no such' "it's" 'a"b' 'a\b' '$x' $'n\nl' $'t\ta' $'e\33x' 'é' '‘c’' $'\377x' 'x:y' '{' "a'b c\"d" '*' ''
do ( eval "${1//@/\"\$n\"}" ) 2>&1; echo "=$?"; done; }
if [[ $(type -t coreutils) == builtin ]]; then
    for n in tac shuf factor fmt tsort nproc numfmt shred groups install mknod yes; do
        [[ $(type -t "$n") == builtin ]] ||
            eval "$n(){ BASHOS_SHIM_COMMAND=coreutils=$n coreutils $n \"\$@\"; }"
    done
fi
[[ $(type -t bashtermraw) != builtin ]] || stty(){ bashtermraw stty "$@"; }
unset n
"""


def fixture(directory):
    for name, text in (("f", "a b\nc\n"), ("e", ""), ("a b", "text\n"), ("d/x", "x\n"), ("bin", "#!/bin/sh\n")):
        path = directory / name
        path.parent.mkdir(exist_ok=True)
        path.write_text(text)
        path.chmod(0o644)
    (directory / "bin").chmod(0o755)
    (directory / "d2").mkdir()
    (directory / "l").symlink_to("gone")


def run(shell, case, locale, path=PATH):
    top = pathlib.Path(tempfile.mkdtemp(prefix="mq."))
    work = top / "w"
    work.mkdir()
    fixture(work)
    environment = {"PATH": path, "HOME": str(top), "LC_ALL": locale, "TZ": "UTC0", "TERM": "xterm", "USER": "nobody",
                   "TMPDIR": "/tmp"}
    child = subprocess.Popen([shell, "--norc", "-c", PRELUDE + case], cwd=work, env=environment, stdin=subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    try:
        out, err = child.communicate(timeout=20)
        status = child.returncode
    except subprocess.TimeoutExpired:
        out, err, status = b"", b"", "timeout"
    try:
        os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    child.wait()
    subprocess.run(["chmod", "-R", "u+rwx", str(top)], stderr=subprocess.DEVNULL)
    shutil.rmtree(top, ignore_errors=True)
    return [status, *(text.replace(os.fsencode(top), b"TOP").decode("utf-8", "surrogateescape") for text in (out, err))]


def read_cases(files):
    cases = []
    for file in files:
        # a quoted newline continues a case
        text = ""
        for line in pathlib.Path(file).read_text().splitlines():
            if not text and (not line.strip() or line.startswith("#")):
                continue
            text += line
            if subprocess.run(["bash", "-n", "-c", text], stderr=subprocess.PIPE).stderr and "\n" not in text and "'# a" in text:
                text += "\n"
                continue
            cases.append(text)
            text = ""
    return cases


def run_all(shell, cases, path=PATH):
    with concurrent.futures.ThreadPoolExecutor(int(os.environ.get("JOBS", "6"))) as pool:
        jobs = {(case, locale): pool.submit(run, shell, case, locale, path) for case in cases for locale in LOCALES}
        return {case: {locale: jobs[case, locale].result() for locale in LOCALES} for case in cases}


def normal(text):
    """TEXT without what depends on the machine, user, time or shell."""
    text = re.sub(r"(?m)^(?:\S*/)?(?:bash|environment): line \d+: ", "SHELL: ", text)
    text = re.sub(r"(?m)^SHELL: (?=[a-z]+: )", "", text)
    # from a hook of the package needrestart in the machine's /etc/dpkg/dpkg.cfg.d
    text = re.sub(r"(?m)^.*/run/needrestart.*\n", "", text)
    # the time and process number before each message of socat
    text = re.sub(r"(?m)^\d{4}/\d\d/\d\d \d\d:\d\d:\d\d socat\[\d+\] ", "socat: ", text)
    text = re.sub(r"\b%s\b" % re.escape(pwd.getpwuid(os.getuid()).pw_name), "USER", text)
    text = re.sub(r"\b[A-Z][a-z]{2} [A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d [A-Z]+ \d{4}\b", "WHEN", text)
    return re.sub(r"\d{4}-\d\d-\d\d[ T]\d\d:\d\d(:\d\d)?(\.\d+)?( [+-]\d{4})?", "WHEN", text)


def quoted_lines(result):
    """The status, and the different lines of both streams with quotation marks."""
    lines = [line for stream in result[1:] for line in normal(stream).split("\n") if MARKS.search(line)]
    return [result[0], list(dict.fromkeys(lines))]


def flat(line):
    return MARKS.sub("'", line)


def compare(want, got):
    """The lines whose marks alone are wrong, and whether anything differs."""
    have, plain = set(got[1]), {}
    for line in got[1]:
        plain.setdefault(flat(line), line)
    return [(line, plain[flat(line)]) for line in want[1] if line not in have and flat(line) in plain], want != got


def command(case):
    """The first command a case runs, for which BINARY must have a builtin."""
    text = re.sub(r"^each '(: >@; )?", "", case)
    words = [word for word in text.split() if not re.match(r"\w+=|[:!;>]", word)]
    return words[0].strip("\"'") if words else ""


def check(shell):
    recorded = json.loads((HERE / "debian.json").read_text())
    worded = set((HERE / "wording").read_text().split("\n"))
    names = sorted({command(case) for case in recorded})
    typed = subprocess.run([shell, "--norc", "-c", PRELUDE + 'for n; do echo "$(type -t -- "$n")"; done', "x", *names],
                           stdout=subprocess.PIPE, stdin=subprocess.DEVNULL).stdout.decode().split("\n")
    outside = {name for name, kind in zip(names, typed) if kind not in ("builtin", "keyword", "function")}
    cases = [case for case in recorded if command(case) not in outside]
    results = run_all(shell, cases)
    wrong = other = 0
    for case in cases:
        for locale in LOCALES:
            # a C result like the UTF-8 one is recorded once
            want = recorded[case].get(locale) or recorded[case]["C.UTF-8"]
            got = quoted_lines(results[case][locale])
            marks, differs = compare(want, got)
            if not marks and (not differs or case in worded):
                other += differs
                continue
            wrong += 1
            print(f"FAIL {locale}: {case}")
            for line, shown in marks or [(want, got)]:
                print(f"  Debian {ascii(line)[:600]}\n  here   {ascii(shown)[:600]}")
    print(f"message-quotes: {len(cases)} cases in {len(LOCALES)} locales, {wrong} wrong")
    print(f"  {other} results differ from Debian in status or wording too (listed in message-quotes/wording):"
          " only their quotation marks were checked")
    print(f"  {len(recorded) - len(cases)} cases not run, their commands are not builtins here: {' '.join(sorted(outside))}")
    return wrong != 0


def record(dump):
    """debian.json from the output of --dump: statuses and quoted lines only."""
    result = {}
    for case, both in json.loads(pathlib.Path(dump).read_text()).items():
        both = {locale: quoted_lines(both[locale]) for locale in LOCALES}
        if any(both[locale][1] for locale in LOCALES):
            result[case] = {"C.UTF-8": both["C.UTF-8"]}
            if both["C"] != both["C.UTF-8"]:
                result[case]["C"] = both["C"]
    return result


def main():
    # Debian's recorded chmod -v messages include the starting modes of
    # directories made here and files made by the case scripts.
    os.umask(0o022)
    arguments = sys.argv[1:]
    if arguments[:1] == ["--dump"]:
        files = arguments[2:] or sorted(HERE.glob("cases*"))
        json.dump(run_all(arguments[1], read_cases(files), os.environ.get("CASES_PATH", PATH)), sys.stdout, indent=0)
        return 0
    if arguments[:1] == ["--record"]:
        rows = [f"{json.dumps(case)}: {json.dumps(both)}" for case, both in record(arguments[1]).items()]
        print("{\n" + ",\n".join(rows) + "\n}")
        return 0
    if len(arguments) == 1:
        return check(os.path.abspath(arguments[0]))
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
