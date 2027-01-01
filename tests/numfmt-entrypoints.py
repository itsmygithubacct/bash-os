#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check numfmt through both entry points, including successive calls in one shell."""
from pathlib import Path
import subprocess
import sys

binary = Path(sys.argv[1] if len(sys.argv) > 1 else "out/bash").resolve()


def check(script, expected, errors=b"", status=0, data=b"", locale="C"):
    env = {"PATH": "", "LC_ALL": locale}
    result = subprocess.run([binary, "--noprofile", "--norc", "-c", script],
                            input=data, capture_output=True, env=env, timeout=10)
    actual = result.returncode, result.stdout, result.stderr
    if actual != (status, expected, errors):
        raise AssertionError((script, actual))


commands = ("numfmt", "coreutils numfmt")
for first, second in (commands, commands[::-1]):
    check(f"{first} --header -d, --field=2 --from=auto; "
          f"{second} --format='[%04f]' 7",
          b"name,size\nitem,2048\n[0007]\n", data=b"name,size\nitem,2Ki\n")
    check(f"{first} --invalid=fail 4 bad 6; rc=$?; "
          f"{second} --from=si 3K; exit $rc",
          b"4\nbad\n6\n3000\n", b"numfmt: invalid number: 'bad'\n", 2)
    # A failed write must not leave an error on the next command's stdout.
    check(f"{first} --invalid=ignore >&- 2>/dev/null; rc=$?; {second} 8; exit $rc",
          b"8\n", status=1, data=b"bad\n")
    check(f"{first} 1 >&-", b"", b"numfmt: write error: Bad file descriptor\n", 1)
    check(f"{first} 2 bad >&-", b"",
          b"numfmt: invalid number: 'bad'\nnumfmt: write error: Bad file descriptor\n", 1)
    if Path("/dev/full").is_char_device():
        check(f"{first} 2 >/dev/full", b"", b"numfmt: write error: No space left on device\n", 1)
        check(f"{first} 2 bad >/dev/full", b"",
              b"numfmt: invalid number: 'bad'\nnumfmt: write error\n", 1)
    check(f"{first} >&-", b"")
    check(f"{first} --padding=0 9", b"", b"numfmt: invalid padding value '0'\n", 1)
    check(f"{first} -z --from=auto", b"1024\x002000", data=b"1Ki\x002K")
    check(f"{first} --round=nearest --format='%.1f' -- -1.25 1.25; "
          f"{second} --to-unit=8 --format='%.3f' 3",
          b"-1.3\n1.3\n0.375\n")
    # An omitted width, precision after the dot, or unit count is valid.
    check(f"{first} --format=%f 1 1.25", b"1\n1.25\n")
    check(f"{first} --format=%.3f 1", b"1.000\n")
    check(f"{first} --format=%.f 1.25", b"2\n")
    check(f"{first} --format=\"%'0.2f\" 1", b"1.00\n")
    check(f"{first} --format='[%-5.1f]' 1", b"[1.0  ]\n")
    check(f"{first} --from-unit=Ki 1", b"1024\n")
    check(f"{first} --to-unit=K 1 1001", b"1\n2\n")
    check(f"{first} --from-unit=1Ki --format=%1.3f 1", b"1024.000\n")

    for fmt in ("%+f", "%.xf", "%2147483648f", "%-2147483648f"):
        check(f"{first} --format={fmt}", b"",
              f"numfmt: invalid format '{fmt}', directive must be %[0]['][-][N][.][N]f\n".encode(), 1)
    for fmt in ("%.-1f", "%.+1f", "%.2147483648f", "%.18446744073709551616f"):
        check(f"{first} --format={fmt}", b"",
              f"numfmt: invalid precision in format '{fmt}'\n".encode(), 1)
    for unit in ("", "0Ki", "-1", "+Ki", "i", "KiB", "18446744073709551616", "16Ei"):
        check(f"{first} --from-unit={unit} 1", b"",
              f"numfmt: invalid unit size: '{unit}'\n".encode(), 1)
    check(f"{first} --to-unit=Kx 1", b"", b"numfmt: invalid unit size: 'Kx'\n", 1)
    check(f"{first} --padding= 1", b"", b"numfmt: invalid padding value ''\n", 1)
    check(f"{first} --header= 1", b"", b"numfmt: invalid header value ''\n", 1)

    # A newline inside an operand separates fields within the same record.
    check(f"{first} 'a\nb'", b"", b"numfmt: invalid number: 'a'\n", 2)
    check(f"{first} '1\n2' '3\n' '4\n5\n6'", b"1 2\n3 \n4 5 6\n")
    check(f"{first} --field=2 'a\n\t002\nb'", b"a    2 b\n")
    check(f"{first} --field=2 '1\n'", b"1 ", b"numfmt: invalid number: ''\n", 2)
    # Extra separators belong to the following field. Only spaces and tabs
    # are removed from the value before conversion.
    check(f"{first} '\n 1'", b"", b"numfmt: invalid number: '\\n 1'\n", 2)
    check(f"{first} --field=2 '1\n\n2'", b"1 ", b"numfmt: invalid number: '\\n2'\n", 2)
    check(f"{first} ' \t1\n\t2' '1 \n2'", b"  1 \t2\n1 \n2\n")
    check(f"{first} '1\r\v\f2'", b"", b"numfmt: invalid suffix in input: '1\\r\\v\\f2'\n", 2)
    check(f"{first} --delimiter=: '1\n2'", b"", b"numfmt: invalid suffix in input: '1\\n2'\n", 2)
    check(f"{first} -z -d '\n' --field=2 --from=auto 'id\n2Ki'", b"id\n2048\x00")
    check(f"{first} --field=2 --from=auto", b"id\n2Ki\nx 3000", data=b"id\n2Ki\nx 3K")
    check(f"{first} -z --field=2 --from=auto", b"id 2048\x00x 3000", data=b"id\n2Ki\x00x\n3K")
    check(f"{first} --field=2", b"a\nb 2\n", data=b"a\x00 1\nb 2\n")
    # Even a multibyte blank has just its first byte replaced by a space.
    check(f"{first} '1\u20032'", b"1 \x80\x832\n", locale="C.UTF-8")
    check(f"{first} '1\u20032' '3\u00a04'", b"1 \x80\x832\n",
          "numfmt: invalid suffix in input: ‘3\u00a04’\n".encode(), 2, locale="C.UTF-8")
    check(f"{first} 'a\u2003b'", b"", "numfmt: invalid number: ‘a’\n".encode(), 2, locale="C.UTF-8")
    check(f"{first} '1\u20032'", b"", b"numfmt: invalid suffix in input: '1\\342\\200\\2032'\n", 2)
    check(f"{first} 'a\u2003b'", b"", b"numfmt: invalid number: 'a\\342\\200\\203b'\n", 2)
    for blank in "\u1680\u2000\u2006\u2008\u200a\u205f\u3000":
        check(f"{first} '1{blank}2'", b"1 " + blank.encode()[1:] + b"2\n", locale="C.UTF-8")
    for char in "\u2007\u200b\u202f":
        check(f"{first} '1{char}2'", b"",
              f"numfmt: invalid suffix in input: ‘1{char}2’\n".encode(), 2, locale="C.UTF-8")
    check(f"{first} '1\u20282'", b"",
          "numfmt: invalid suffix in input: ‘1\\342\\200\\2502’\n".encode(), 2, locale="C.UTF-8")

    # With an explicit delimiter a trailing blank is part of the number.
    rejected = b"numfmt: rejecting suffix in input: '1 ' (consider using --from)\n"
    check(f"{first} -d: '1 :2'", b"", rejected, 2)
    check(f"{first} -d '\n' --field=- '1 \n2'", b"", rejected, 2)
    check(f"{first} -d: --field=2", b"x:",
          b"numfmt: rejecting suffix in input: '1\\t' (consider using --from)\n", 2,
          b"x:1\t:2\ny:3:4\n")
    for mode, status in (("fail", 2), ("warn", 0), ("ignore", 0)):
        check(f"{first} -d: --field=- --invalid={mode} --format='[%f]'",
              b"1 :[2]\n[3]:[4]\n", b"" if mode == "ignore" else rejected, status,
              b"1 :2\n3:4\n")
    check(f"{first} -d: --from=auto '1 K:2' '3\tKi:4'", b"1000:2\n3072:4\n")
    check(f"{first} -d: --from=auto '1 :2'", b"", b"numfmt: invalid suffix in input: '1 '\n", 2)
    check(f"{first} -d: --from=iec-i '1 :2'", b"",
          b"numfmt: missing 'i' suffix in input: '1 ' (e.g Ki/Mi/Gi)\n", 2)

    # NUL ends the visible text, but the next record still starts after LF.
    check(f"{first} --header", b"a2\n", data=b"a\x00b\n2\n")
    check(f"{first} --header=2 -d: --field=2 --from=auto", b"h\nax:2048\ny:3000",
          data=b"h\na\x00b\nx:2Ki\x00:bad\ny:3K\x00tail")
    check(f"{first} --field=2", b"1\n", data=b"1\x00 2\n")
    check(f"{first} -d: --field=2", b"1\nx:2:3\n", data=b"1\x00:2\nx:2:3\x00:4\n")
    check(f"{first} -d '' --field=2", b"1\n3\n", data=b"1\x002\n3\x004\n")
    check(f"{first} -d: --field=2", b"x:", b"numfmt: invalid number: ''\n", 2,
          b"x:\x002\ny:3\n")

    check(f"{first} -d: --from=auto --field=4,2-3,2 --invalid=fail",
          b"id:2048:bad:3000\nok:5:6:7",
          b"numfmt: invalid number: 'bad'\n", 2,
          b"id:2Ki:bad:3K\nok:5:6:7")
    check(f"{first} -d, --field=- --to=iec", b"1.0K,",
          b"numfmt: invalid number: 'x'\n", 2, b"1024,x,2048\n")
    check(f"{first} --header -z -d, --field=2 --from=auto",
          b"item,size\x00a,2048\x00b,3000", data=b"item,size\x00a,2Ki\x00b,3K")

    # Both a skipped field and an invalid selected field can span many reads.
    large = b"7" * (1024 * 1024)
    check(f"{first} --invalid=ignore --from=auto -d: --field=2-",
          large + b":" + large + b":1024\nnext:2000:3",
          data=large + b":" + large + b":1Ki\nnext:2K:3")
    check(f"{first} --from=auto", b"4096\n",
          data=b"0" * (1024 * 1024) + b"4Ki\n")

print("numfmt: both entry points passed")
