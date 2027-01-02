#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise builtin option ordering, values, aliases and diagnostics."""
from pathlib import Path
import subprocess
import sys
import tempfile


binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
checks = 0


def check(args, output=b'', error=b'', status=0, posix=False, script='"$@"', locale='C'):
    global checks
    env = dict(PATH='', LC_ALL=locale, SHELL='/bin/sh', TERM='dumb')
    if args and args[0] == 'printenv':
        env.update({'--nu': 'short', '--null': 'long', 'A': 'first'})
    if posix:
        env['POSIXLY_CORRECT'] = '1'
    p = subprocess.run([binary, '--noprofile', '--norc', '-c', script, '_', *args],
                       env=env, cwd=root, input=b'', capture_output=True, timeout=10)
    actual = p.returncode, p.stdout, p.stderr
    expected = status, output, error
    assert actual == expected, (args, posix, actual, expected)
    checks += 1


def usage(args, *messages, status=1):
    name = args[0]
    error = ''.join(f'{name}: {message}\n' for message in messages)
    error += f"Try '{name} --help' for more information.\n"
    check(args, error=error.encode(), status=status)


with tempfile.TemporaryDirectory(prefix='shared-longopts-') as tmp:
    root = Path(tmp)
    # A word resembling a long option can be a value or a positional suffix.
    check(['basename', 'x/file-z', '-z'], b'file\n')
    check(['basename', '-s', '--mu', 'x/file--mu'], b'file\n')
    check(['basename', '-azs.old', '--su=.new', 'x/a.new', 'y/b.old'], b'a\0b.old\0')
    check(['basename', '-a', 'x/a', '--su'], b'a\n--su\n')
    check(['pathchk', '-P', 'valid', '--por'], status=1,
          error=b"pathchk: leading '-' in a component of file name '--por'\n")
    usage(['tty', '--q=x'], "option '--quiet' doesn't allow an argument", status=2)
    usage(['realpath', '--no=x'], "option '--no-symlinks' doesn't allow an argument")
    usage(['mkfifo', '--=x'], "option '--=x' is ambiguous; possibilities:"
          " '--context' '--mode' '--help' '--version'")

    check(['printenv', 'A', '--nu'], b'first\nshort\n')
    check(['printenv', '--', '--nu'], b'short\n')
    check(['printenv', '--nu', 'A', '--nu'], b'first\0short\0')

    (root / '-bad').write_bytes(b'BROKEN\nDIR 01;32\nBAD # comment\n')
    check(['dircolors', '--', '-bad'], status=1,
          error=b'dircolors: -bad:1: invalid line;  missing second token\n'
                b'dircolors: -bad:3: invalid line;  missing second token\n')

    (root / 'tabs').write_bytes(b'\tX\tY\n')
    (root / '-t3').write_bytes(b'\tZ\n')
    check(['expand', 'tabs', '-iit3'], b'   X\tY\n')
    check(['expand', '-2', 'tabs', '--ta=5'], b'  X  Y\n')
    check(['expand', '-2,5', 'tabs'], b'  X  Y\n')
    check(['expand', '--ini', '--tab', '3', 'tabs'], b'   X\tY\n')
    check(['expand', '--', '-t3'], b'        Z\n')
    check(['expand', 'tabs', '-t3'], b'        X       Y\n        Z\n', posix=True)
    usage(['expand', 'tabs', '-it'], "option requires an argument -- 't'")
    usage(['expand', '--ta'], "option '--tabs' requires an argument")
    usage(['expand', '--ini=x'], "option '--initial' doesn't allow an argument")
    check(['expand', '--ta', '--ini'], status=1,
          error=b"expand: tab size contains invalid character(s): '--ini'\n")

    (root / 'lines').write_bytes(b'a\nb\n')
    (root / '-p').write_bytes(b'c\n')
    check(['nl', 'lines', '-ppw2', '--number-f=rz', '--number-s=:', '-v3', '--st=7'],
          b'07:a\n08:b\n')
    check(['nl', '-bpa', '-bpb', '-ba', '-w1', '-s', '', 'lines', '--', '-p'],
          b'1a\n2b\n3c\n')
    check(['nl', '-w1', '-s:', 'lines', '-p'], b'1:a\n2:b\n3:c\n', posix=True)
    usage(['nl', '-QX', '--bad', '-pw'], "invalid option -- 'Q'", "invalid option -- 'X'",
          "unrecognized option '--bad'", "option requires an argument -- 'w'")
    usage(['nl', '--num'], "option '--num' is ambiguous; possibilities:"
          " '--number-separator' '--number-width' '--number-format'")
    usage(['nl', '--num-f=rz'], "unrecognized option '--num-f=rz'")
    usage(['nl', '--no=x', '--head'], "option '--no-renumber' doesn't allow an argument",
          "option '--header-numbering' requires an argument")

    (root / '-b').write_bytes(b'DIR 01;32\n')
    (root / 'colors').write_bytes(b'DIR 01;32\n')
    csh = b"setenv LS_COLORS 'di=01;32:'\n"
    sh = b"LS_COLORS='di=01;32:';\nexport LS_COLORS\n"
    check(['dircolors', 'colors', '-bbc'], csh)
    check(['dircolors', '--c', '--bo', 'colors'], sh)
    check(['dircolors', '--cs', '--', '-b'], csh)
    usage(['dircolors', 'colors', 'extra', '--bad'], "unrecognized option '--bad'")
    usage(['dircolors', '--pr'], "option '--pr' is ambiguous; possibilities:"
          " '--print-database' '--print-ls-colors'")
    usage(['dircolors', '--cs=x'], "option '--csh' doesn't allow an argument")
    usage(['dircolors', '-p', 'colors', 'extra'],
          "extra operand 'colors'\nfile operands cannot be combined with --print-database (-p)")

    (root / 'pairs').write_bytes(b'ax\nbx\ncy\n')
    (root / '+1').write_bytes(b'file\n')
    check(['uniq', '+1', '-s0', 'pairs'], b'ax\nbx\ncy\n')
    check(['uniq', '-s0', '+1', 'pairs'], b'ax\ncy\n')
    check(['uniq', 'pairs', '+1', '--skip-c=2'], b'ax\n')
    check(['uniq', '--', '+1'], b'file\n')
    check(['uniq', '+1', '--', 'pairs'], b'ax\ncy\n', posix=True)
    usage(['uniq', 'pairs', 'output', 'extra', '--bad'], "extra operand 'extra'")
    assert not (root / 'output').exists()

    # An option value and all arguments of the child stay literal.
    check(['stdbuf', '-o', '--h'], status=125, error=b"stdbuf: invalid mode '--h'\n")
    check(['stdbuf', '--out', '--v'], status=125, error=b"stdbuf: invalid mode '--v'\n")
    check(['stdbuf', '--out=K', '/usr/bin/printenv', '_STDBUF_O'], b'1024\n')
    check(['stdbuf', '-i', ' 10', '--err=2KB', '/usr/bin/printenv',
           '_STDBUF_I', '_STDBUF_E'], b'10\n2000\n')
    check(['stdbuf', '-oL', '--', '/bin/echo', '--ou', '-iL'], b'--ou -iL\n')
    check(['stdbuf', '-o0', '-oL', '--error', '--v'], status=125, locale='C.UTF-8',
          error="stdbuf: invalid mode ‘--v’\n".encode())
    usage(['stdbuf', '-iLx'], 'line buffering stdin is meaningless', status=125)
    usage(['stdbuf', '--out'], "option '--output' requires an argument", status=125)
    usage(['stdbuf', '--='], "option '--=' is ambiguous; possibilities:"
          " '--input' '--output' '--error' '--help' '--version'", status=125)

    usage(['nohup', '--='], "option '--=' is ambiguous; possibilities:"
          " '--help' '--version'", status=125)
    check(['nohup', '--', '/bin/echo', '--h', '-v'], b'--h -v\n')
    check(['nohup'], status=127, posix=True,
          error=b"nohup: missing operand\nTry 'nohup --help' for more information.\n")
    check(['nohup', '-x'], status=127, posix=True,
          error=b"nohup: invalid option -- 'x'\nTry 'nohup --help' for more information.\n")

    check(['users', '/dev/null', '--'])
    check(['users', '/dev/null', '--'], status=1, posix=True,
          error=b"users: extra operand '--'\nTry 'users --help' for more information.\n")
    usage(['users', '--=x'], "option '--=x' is ambiguous; possibilities:"
          " '--help' '--version'")

    # Reuse each reader after an error in the same shell.
    check([], b'   X  Y\n1:a\n2:b\n' + sh + b'ax\nbx\ncy\n', script='''
        expand -t3 -t2 2>/dev/null && exit 11
        expand -t3 tabs || exit 12
        nl -bpa -Q 2>/dev/null && exit 13
        nl -w1 -s: lines || exit 14
        dircolors -c colors --bad 2>/dev/null && exit 15
        dircolors -b colors || exit 16
        uniq +1 --bad 2>/dev/null && exit 17
        uniq pairs
    ''')

print(f'shared-longopts: {checks} checks passed')
