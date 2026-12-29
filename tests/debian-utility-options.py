#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Focused utility regressions. Run with python3 tests/debian-utility-options.py [BINARY]."""

from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()
checks = 0


def check(command, *args, data=b"", status=0, output=b"", diagnostic=None,
          display=None, locale="C", env=None):
    global checks
    script = 'PATH=; builtin "$@"'
    if display:
        script = 'BASHOS_SHIM_COMMAND=$1=$2; shift 2; ' + script
    prefix = [command, display] if display else []
    p = subprocess.run([binary, "--noprofile", "--norc", "-c", script, "test",
                        *prefix, command, *args], cwd=directory, input=data,
                       env={"LC_ALL": locale, **(env or {})}, capture_output=True, timeout=10)
    first = p.stderr.partition(b"\n")[0]
    if (p.returncode != status or p.stdout != output or
            (first != diagnostic if diagnostic is not None else p.stderr != b"")):
        raise AssertionError((command, args, p.returncode, p.stdout, p.stderr))
    checks += 1


with tempfile.TemporaryDirectory() as directory:
    for args in (("-w", "-f", "%d", "3"), ("--format=%d", "-w", "bad")):
        check("seq", *args, status=1, diagnostic=b"seq: format '%d' has unknown %d directive")
    check("seq", "-w", "-f", "%d", status=1, diagnostic=b"seq: missing operand")
    check("seq", "-w", "-f", "%g", "2", status=1,
          diagnostic=b"seq: format string may not be specified when printing equal width strings")
    check("seq", "-w", "9", "10", output=b"09\n10\n")
    check("xxd", "-p", "-c0", output=b"\n")
    check("xxd", "-p", "-c0", data=b"\x00\xff", output=b"00ff\n")

    for args in (("-N", "A"), ("-C", "name=A")):
        check("column", "-J", *args, data=b"one\n\n  \nx y\n", status=1,
              diagnostic=b"column: line 3: for JSON the name of the column 2 is required")
    check("column", "-t", data=b"\xff x\n", output=b"\\xff  x\n")
    check("locale", "-k")
    check("locale", "-ck", "--")
    check("locale", "-k", "decimal_point", output=b'decimal_point="."\n')
    check("locale", "decimal_point", "-ck", output=b'LC_NUMERIC\ndecimal_point="."\n')
    check("tr", "-A", "a", locale="C.UTF-8", status=1,
          diagnostic=b"tr: missing operand after 'a'")
    check("tr", "-A", "[:bad:]", "x", locale="C.UTF-8", status=1,
          diagnostic=b"tr: invalid character class 'bad'")
    check("xargs", "--max-l", "-r")
    check("xargs", "--max-l=0", status=1,
          diagnostic=b"xargs: value 0 for -l option should be >= 1")
    check("xargs", "-L0", status=1,
          diagnostic=b"xargs: value 0 for -L option should be >= 1")
    check("gzip", "--bits=no", status=1, diagnostic=b"gzip: -b operand is not an integer")
    check("gzip", "--lzw", status=1, diagnostic=b"gzip: -Z not supported in this version")
    check("gzip", "-S", "z" * 31, status=1,
          diagnostic=b"gzip: invalid suffix '" + b"z" * 31 + b"'")
    check("gzip", "-c", env={"GZIP": "--suffix=zz"}, status=1,
          diagnostic=b"gzip: --suffix: option not valid in GZIP environment variable")
    check("gzip", "-c", env={"GZIP": "file"}, status=1,
          diagnostic=b"gzip: file: non-option in GZIP environment variable")

    for opt, names in [("--one", b"'--one-byte-octal' '--one-byte-hex' '--one-byte-char'"),
                       ("--f=x", b"'--format' '--format-file'")]:
        check("hexdump", opt, status=1,
              diagnostic=b"hexdump: option '" + opt.encode() + b"' is ambiguous; possibilities: " + names)
    check("hexdump", "--length", "1", "--format", '1/1 "%02x"', data=b"abc", output=b"61")

    for opt in ("--diversions=2", "--div=bad", "-N4"):
        spelling = b"-N" if opt.startswith("-N") else b"--diversions"
        check("m4", opt, data=b"divert(4)text\n", output=b"text\n",
              diagnostic=b"m4: warning: `m4 " + spelling + b"' is deprecated")

    for opt in ("--hyperlink", "--hyp=auto", "--hyperlink=never", "--hyperlink=always"):
        check("lsblk", "--sysroot", ".", opt, "-o", "NONEXISTENT", status=1,
              diagnostic=b"lsblk: unknown column: NONEXISTENT")
    check("lsblk", "--sysroot", ".", "--hyperlink=bad", status=1,
          diagnostic=b"lsblk: invalid hyperlink argument: 'bad'")

    (Path(directory) / "tiny").write_bytes(b"abc")
    for tool in ("objcopy", "objdump"):
        options = ["-h"] if tool == "objdump" else []
        for name in (None, "tools/" + tool):
            prefix = (name or tool).encode() + b": "
            check(tool, *options, "missing", status=1, display=name,
                  diagnostic=prefix + b"'missing': No such file")
            check(tool, *options, "tiny", status=1, display=name,
                  diagnostic=prefix + b"tiny: file format not recognized")

print(f"debian-utility-options: {checks} passed")
