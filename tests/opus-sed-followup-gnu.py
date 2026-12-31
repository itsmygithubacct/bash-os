#!/usr/bin/env python3
"""GNU sed 4.9 parity for delimiters, custom-delimiter addresses, -z,
--sandbox, --follow-symlinks, z/v/e COMMAND and documented option limits.

Usage: opus-sed-followup-gnu.py BASH_BINARY
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
GNU = '/usr/bin/sed'
env = dict(os.environ, PATH='', LC_ALL='C', TZ='UTC')
prefix = 'if [[ -n ${HEAD_SED_MODULE:-} ]]; then enable -f "$HEAD_SED_MODULE" sed || exit; fi\n'
checks = failures = 0
LIMIT = 120     # seconds for a script: with the sanitizers on a busy machine 15 were not enough


def check(label, actual, expected):
    global checks, failures
    checks += 1
    if actual != expected:
        failures += 1
        print('FAIL', label, repr(actual)[:500], 'expected', repr(expected)[:500], flush=True)


def run(args, data=b'', script='sed "$@"', extra_env=None, cwd=None):
    try:
        p = subprocess.run([binary, '--noprofile', '--norc', '-c', prefix+script, '_', *map(str, args)],
                           input=data, capture_output=True, env={**env, **(extra_env or {})},
                           timeout=LIMIT, cwd=cwd)
    except subprocess.TimeoutExpired as stopped:
        print(f'STOPPED after {LIMIT} s:', script[:60], args, 'last message:', (stopped.stderr or b'')[-200:], flush=True)
        raise
    assert b'AddressSanitizer' not in p.stderr and b'runtime error:' not in p.stderr, p.stderr
    return p


def gnu(args, data=b'', extra_env=None, cwd=None):
    return subprocess.run([GNU, *map(str, args)], input=data, capture_output=True,
                          env={**env, **(extra_env or {})}, timeout=15, cwd=cwd)


def parity(args, data=b'', extra_env=None):
    """Exact stdout; success/failure agreement (the builtin keeps 1/2/4)."""
    a, g = run(args, data, extra_env=extra_env), gnu(args, data, extra_env)
    check((args, data[:40]), (a.returncode == 0, a.stdout), (g.returncode == 0, g.stdout))
    if a.returncode and g.returncode:
        check(('error status', args), a.returncode, g.returncode if g.returncode in (1, 4) else a.returncode)


# 1. An escaped delimiter is the plain delimiter character in regexes,
#    replacements and y sets, taking precedence over \n, \t, \xHH, \cX,
#    backreferences and case conversion (GNU match_slash).
delimiters = [
    (['st\\ttXt'], b'atb\n'), (['st\\ttXt'], b'a\tb\n'),
    (['sn\\nnXn'], b'anb\n'), (['N;sn\\nnXn'], b'a\nb\n'),
    (['sx\\x41xXx'], b'ax41b\n'), (['sx\\x41xXx'], b'aAb\n'),
    (['s&a\\&b&X&'], b'a&b\n'), (['s&a&[\\&]&'], b'ab\n'), (['s|a|[\\|]|'], b'ab\n'),
    (['s1a1[\\1]1'], b'ab\n'), (['s1\\(a\\)\\11X1'], b'aab\n'), (['s1\\(a\\)1[\\1]1'], b'ab\n'),
    (['sca\\cbcXc'], b'ab\n'), (['sca\\cbcXc'], b'acb\n'),
    (['sxax\\x41x'], b'ab\n'), (['snan[\\n]n'], b'ab\n'), (['stat[\\t]t'], b'ab\n'),
    (['srar[\\r]r'], b'ab\n'), (['sUaU\\UbU'], b'ab\n'), (['sLaL\\LbL'], b'ab\n'),
    (['sEaE\\EbE'], b'ab\n'), (['s.a\\.b.X.'], b'axb\n'), (['s.a\\.b.X.'], b'a.b\n'),
    (['s*a\\*b*X*'], b'aab\n'), (['-E', 's|a\\|b|X|g'], b'a|b ab\n'),
    (['-E', 's+a\\+b+X+g'], b'a+b aab\n'), (['s/a\\/b/X/'], b'a/b\n'), (['s,a\\,b,X,'], b'a,b\n'),
    (['s\\a\\b\\'], b'a\n'), (['y,a\\,,b;,'], b'a,\n'), (['ynanbn'], b'a\n'),
    (['yna\\nnbbn'], b'an\n'), (['yta\\ttbbt'], b'at\n'), (['y/a\\nb/x\\ty/'], b'a\nb\n'),
    ([r's/a\n/X/;N;s/a\nb/Y/'], b'a\nb\n'),
]
for args, data in delimiters:
    parity(args, data)

# 2. \cREGEXc addresses, with flags, ranges, negation, blocks, empty-regex
#    reuse, escaped delimiters and malformed forms.
addresses = [
    ['-n', '\\,a,p'], ['-n', '\\,a,,\\%b%p'], ['-n', '\\,a\\,b,p'], ['-n', '\\.a\\.b.p'],
    ['-n', '\\na\\nnp'], ['-n', '\\,a,Ip'], ['-n', '\\,a,Mp'], ['-n', '\\,a,IMp'], ['\\,a,d'],
    ['-n', '\\|x|,$p'], ['-n', '/a/{\\,,p}'], ['-n', '\\,a,!p'], ['-n', '1,\\,b,p'],
    ['-n', '0,\\,a,p'], ['-n', '\\,a,,+1p'], ['-n', '\\;a;p'], ['-n', '\\ a p'], ['-n', '\\\\a\\p'],
    ['-n', '\\,a,I,\\,c,p'], ['-n', '\\,a,s,,X,p'], ['-E', '-n', '\\|a+|p'], ['-n', '\\|a\\+|p'],
    ['-n', '\\x\\x41xp'], ['\\,a,{s,,[&],}'],
]
for args in addresses:
    parity(args, b'a\nA\nb\naa\nx\na,b\na.b\naxb\nc\nan\n')
for bad in (['-n', '\\'], ['-n', '\\,a'], ['-n', '\\,,p'], ['-n', '\\,a,Xp'], ['-n', '\\\na\np'],
            ['-n', '\\pap'], ['s\na\nb\n'], ['y\na\nb\n']):
    a, g = run(bad, b'a\n'), gnu(bad, b'a\n')
    check(('bad address/delimiter', bad), (a.returncode != 0, a.stdout), (g.returncode != 0, g.stdout))

# 3. -z: NUL-separated records join and split N/G/H/P/D/W on NUL, and =, l,
#    i, c and F end with NUL; a text stays newline-terminated.
zscripts = ['p', 'N;P;D', 'N', 'H;$!d;x', 'G', '=', 'l', 'l 5', 'a X', 'i X', '$c X', 'F',
            's/^/>/gm', 's/$/</g', '$!d', '$p', 'Q', 'q', '$a X', 'W /dev/stdout',
            'y/\\n/X/', 'x;G', 's/\\x00/Z/g', 'n;d', '$!N;s/\\n/+/', '1~2d', '2q', 's/b/&\\n/']
zdata = [b'a\0b', b'a\0b\0', b'a\nb\0c\nd\0', b'a\nb\0c\nd', b'', b'\0', b'\0\0', b'aaaaaaaaaa\0b\0']
for script in zscripts:
    for data in zdata:
        parity(['-z', script], data)
        parity(['-nz', script], data) if script in ('p', '$p', 'l') else None
for spelling in ('--null-data', '--zero-terminated'):
    parity([spelling, 'p'], b'a\0b\0')
with tempfile.TemporaryDirectory(prefix='opus-sed-z-') as tmp:
    d = Path(tmp)
    (d/'one').write_bytes(b'a\0b'); (d/'two').write_bytes(b'c\nd\0e\0')
    (d/'r').write_bytes(b'r1\0r2\0')
    for script in ('F', '$p', 'N;N;s/\\x00/|/g', '1h;$G', 'R ' + str(d/'r'), 'r ' + str(d/'r')):
        for opts in (['-z'], ['-z', '-s']):
            parity([*opts, script, d/'one', d/'two'])
    # -i -z edits records in place; backup bytes are the original operands.
    left, right = d/'left', d/'right'
    for data in (b'a\0b', b'x\ny\0z\0'):
        left.write_bytes(data); right.write_bytes(data)
        a = run(['-z', '-i.orig', 's/^/</;$a end', left])
        g = gnu(['-z', '-i.orig', 's/^/</;$a end', right])
        check(('-z -i', data), (a.returncode, left.read_bytes(), Path(str(left)+'.orig').read_bytes()),
              (g.returncode, right.read_bytes(), Path(str(right)+'.orig').read_bytes()))

# 4. Compare GNU's read-ahead with a pipe whose producer stays open.
def open_pipe_result(command, data):
    readfd, writefd = os.pipe()
    try:
        os.write(writefd, data)
        proc = subprocess.run(command, stdin=readfd, capture_output=True,
                              env=env, timeout=5)
        os.set_blocking(readfd, False)
        try:
            rest = os.read(readfd, 65536)
        except BlockingIOError:
            rest = b''
        return proc.returncode, proc.stdout, proc.stderr, rest
    finally:
        os.close(readfd)
        os.close(writefd)


for option in ('-z', '-uz'):
    for data, script in [(b'a\0b\0c\0', '$p;1q'), (b'a\0\nb\0', '$!q'),
                         (b'a\0b\0c', 'N;$!q'), (b'a\0\0', '1q')]:
        command = [binary, '-c', prefix+'sed "$@"', '_', option, script]
        check(('NUL-delimited pipe consumption', option, script, data),
              open_pipe_result(command, data),
              open_pipe_result([GNU, option, script], data))

# 5. --sandbox rejects e, r, R, w, W and the s///e and s///w flags before any
#    output file is opened; other commands still run.
with tempfile.TemporaryDirectory(prefix='opus-sed-sandbox-') as tmp:
    d = Path(tmp)
    for i, script in enumerate(['w {}', 'W {}', 's/a/b/w {}', 'r {}', 'R {}', 'e echo', 's/a/b/e',
                                'p;w {}', '1{w {}\n}']):
        target = d/f'out{i}'
        a = run(['--sandbox', script.replace('{}', str(target))], b'a\n')
        a_created = target.exists()
        g = gnu(['--sandbox', script.replace('{}', str(target))], b'a\n')
        check(('sandbox', script), (a.returncode, a.stdout, a_created, b'sandbox' in a.stderr),
              (g.returncode, g.stdout, target.exists(), True))
    for script in ('p', 's/a/b/g', 'y/a/b/', 'N;P;D', '$=', 'l'):
        parity(['--sandbox', script], b'a\nb\n')

# 6. --follow-symlinks edits the final target and names it like GNU sed
#    (a relative target is relative to the link's directory). Without it,
#    -i reads through a symlink and replaces the link itself.
def tree(root):
    root.mkdir()
    (root/'t').write_bytes(b'a\n'); (root/'u').write_bytes(b'u\n')
    (root/'sub').mkdir()
    os.symlink('t', root/'l'); os.symlink('../t', root/'sub/rel'); os.symlink('l', root/'chain')
    os.symlink('missing', root/'dangling'); os.symlink('loop1', root/'loop2'); os.symlink('loop2', root/'loop1')


def state(root):
    out = {}
    for path in sorted(root.rglob('*')):
        rel = str(path.relative_to(root))
        out[rel] = ('link', os.readlink(path)) if path.is_symlink() else \
                   ('dir',) if path.is_dir() else ('file', path.read_bytes(), oct(path.stat().st_mode & 0o777))
    return out


cases = [['-n', '--follow-symlinks', 'F', 'l', 'sub/rel', 'chain', 'u'], ['-n', 'F', 'l', 'sub/rel'],
         ['-s', '-n', '--follow-symlinks', '$F', 'chain', 'u'],
         ['-i', 's/a/b/', 'l'], ['-i.bak', 's/a/b/', 'sub/rel'],
         ['-i', '--follow-symlinks', 's/a/c/', 'l'], ['-i.bak', '--follow-symlinks', 's/a/c/;F', 'sub/rel'],
         ['-i', '--follow-symlinks', 's/a/c/', 'chain', 'u'],
         ['-i', '--follow-symlinks', 'p', 'dangling'], ['-i', '--follow-symlinks', 'p', 'loop1'],
         ['-n', '--follow-symlinks', 'p', 'dangling'], ['-i', 'p', 'dangling'], ['-i', 'p', 'sub']]
for args in cases:
    with tempfile.TemporaryDirectory(prefix='opus-sed-links-') as tmp:
        left, right = Path(tmp)/'left', Path(tmp)/'right'
        tree(left); tree(right)
        a, g = run(args, cwd=left), gnu(args, cwd=right)
        check(('symlinks', args), (a.returncode == 0, a.stdout, state(left)),
              (g.returncode == 0, g.stdout, state(right)))
        if g.returncode == 4:
            check(('symlink error status', args), a.returncode, 4)

# 7. z empties the pattern space; v accepts versions up to 4.9; e COMMAND
#    output precedes the cycle (BASHSED_ALLOW_EXEC=0 blocks execution).
for script in ('z;s/^$/E/', 'z', '$!z', 'v', 'v 4.2', 'v 4.9;p', 'v4.2.2', 'v 4.10', 'v 5', 'v x',
               'v 4.9.1', '1{v\n}', 'z5'):
    parity([script], b'a\nb\n')
allow = {'BASHSED_ALLOW_EXEC': '1'}
for script in ('e printf X', 'e echo hi', '1e echo hi; echo there', 'e   ', '1{e\n}', '$!e printf "[%s]" one',
               'e printf X\np', 's/^/echo /e', 'e', 's/^//e', 'x;s/^/echo/e', 'N;s/^//e',
               's/$//e', 's/a$//e', 's/^/ /e', 's/x*//e', 's/x*//2e', 's/^//ge', 's/echo//e'):
    for opts in ([], ['-n'], ['-z']):
        for data in (b'echo a\necho b\n', b'echo a', b'printf a\n', b'echo;echo\n', b'echo a\0',
                     b'printf "a\\0"\0', b'printf "a\\0"'):
            parity([*opts, script], data, allow)
a = run(['e echo hi'], b'a\n', extra_env={'BASHSED_ALLOW_EXEC': '0'})
check('e COMMAND blocked by opt-out', (a.returncode, a.stdout), (1, b''))

# 8. w /dev/stdout keeps its own pending-newline state, as in GNU sed.
for script in ('p;w /dev/stdout', 'W /dev/stdout', 'w /dev/stdout', '$!d;w /dev/stdout'):
    for data in (b'a', b'a\nb', b'a\nb\n'):
        parity([script], data)
        parity(['-z', script], data.replace(b'\n', b'\0'))

# 9. Option handling, dialect selection and byte-level debug traces.
for args in (['-b', 'p'], ['--binary', 'p'], ['-nbz', 'p']):
    parity(args, b'a\nb\0')
a = run(['--version'])
check('--version', (a.returncode, a.stdout.split(b'\n')[0].startswith(b'sed ')), (0, True))
# Option errors: GNU's status, empty stdout and GNU's first diagnostic line
# (glibc getopt wording, program name aside). GNU sed then prints its long
# usage text; the builtin prints its own short usage instead, so only the
# first line is compared.
def first_error(p, name):
    line = p.stderr.split(b'\n')[0]
    return line[len(name) + 2:] if line.startswith(name + b': ') else line


for args in (['--no-such-option', 'p'], ['-@', 'p'], ['-n', '-X', 'p'], ['--posix', '--bogus=1', 'p'],
             ['-e'], ['-f'], ['--expression'], ['-n', '-f']):
    a, g = run(args, b'a\n'), gnu(args, b'a\n')
    check(('unsupported option', args), (a.returncode, a.stdout, first_error(a, b'sed')),
          (g.returncode, g.stdout, first_error(g, GNU.encode())))

for opts in ([], ['-E'], ['-z'], ['--debug']):
    for script in (r's/beta/BETA/', r's/a\+/X/g', r's/a\|b/X/g', r's/\w/X/g',
                   r's/(a)+/X/g', r's/\(a\)\1/<\1>/g', r's/[\x61]/X/g',
                   r's/\x61/\U&\E/g', r's/a/\0\9/', r'a\text;more\t\x00hi',
                   r'1,2c\new', r'\@a@p', 'N'):
        for data in (b'beta\na+ a|b waa\\x61\n', b'a'):
            parity(['--posix', *opts, script], data)
for script in ('z', 'F', 'Q', 'T', 'R data', 'W data', 'e', 'v', '1~2p', '1,+2p',
               '1,~2p', '0,/x/p', '/x/Ip', '1,2l', '1,2q', 'q 7', 'l 6',
               'a text', 'i text', 'c text', 's/x/Y/I', 's/x/Y/M', 's/x/Y/e'):
    result = run(['--posix', script], b'x\n')
    ref = gnu(['--posix', script], b'x\n')
    check(('POSIX script rejection', script),
          (result.returncode, result.stdout, bool(result.stderr)),
          (ref.returncode, ref.stdout, bool(ref.stderr)))

# Commands, addresses, captures and buffer changes must be visible to a user
# who traces an actual script, including quiet, multiline and NUL input.
for args, data in [
    (['s/beta/BETA/'], b'beta\nalpha\n'),
    (['s/no/match/'], b''),
    (['-n', '-E', '2!{s@(a+)@<\\1>@gIp;h;x}'], b'zaa\nx\nA\n'),
    (['-E', 's/(a)(b)(c)(d)(e)(f)(g)(h)(i)(j)(k)/X/'], b'abcdefghijk\n'),
    ([':again;s/a/b/;t again;p'], b'aa\n'),
    (['-z', 'N;P;D'], b'a\0b\0c\0'),
    (['-e', 'H;g;G;z', '-e', 'y/ba/cd/'], b'a\\\t\x01\n'),
    (['2q 7'], b'one\ntwo\nthree\n'),
    (['1c new\np'], b'old\nnext\n'),
]:
    parity(['--debug', *args], data)

parity(['--debug', 'e printf xyz'], b'one\ntwo\n', allow)

with tempfile.TemporaryDirectory(prefix='sed-debug-') as tmp:
    d = Path(tmp)
    (d/'words').write_bytes(b'beta\nalpha\n')
    args = ['--debug', 's/beta/BETA/', 'words']
    a, g = run(args, cwd=d), gnu(args, cwd=d)
    check('named input in debug trace', (a.returncode, a.stdout, a.stderr),
          (g.returncode, g.stdout, g.stderr))

# 10. One persistent shell, empty PATH: -z, --sandbox and --follow-symlinks
#     never leak into later calls; failures in between recover cleanly.
with tempfile.TemporaryDirectory(prefix='opus-sed-state-') as tmp:
    d = Path(tmp)
    (d/'t').write_bytes(b'a\nb\n'); os.symlink('t', d/'l')
    got = run([d], script='''cd "$1" || exit 9
ulimit -n 32
sed --debug p t >/dev/null || exit 25
sed --debug 's/foo' t >/dev/null 2>&1 && exit 26
[[ $(sed -n 1p t) == a ]] || exit 27
for ((i=0;i<64;i++)); do echo "turn $i" >&2
  printf 'a\\0b\\0' | sed -z '$!d' > z || exit 10
  [[ $(sed -n l z) == 'b\\000$' ]] || exit 11
  [[ $(printf 'a\\nb\\n' | sed '$!d') == b ]] || exit 12
  sed --sandbox 'w out' t 2>/dev/null && exit 13
  sed -n 'w out' t || exit 14
  [[ -f out ]] || exit 15; rm out
  sed -n --follow-symlinks F l >/dev/null || exit 16
  [[ $(sed -n 1F l) == l ]] || exit 17
  sed -n '\\,a,p' t >/dev/null || exit 18
  sed --posix z t >/dev/null 2>&1 && exit 19
  [[ $(sed --posix -n 's/a/Z/p' t) == Z ]] || exit 28
  [[ $(sed -n '1{s/a/z/I;p}' t) == z ]] || exit 29
  sed 's1a1[\\1]1' t >/dev/null || exit 20
  printf 'a\\0b' | sed -z p >/dev/full 2>/dev/null; [[ $? == 4 ]] || exit 22
  BASHSED_ALLOW_EXEC=1 sed 'e printf X' t >/dev/full 2>/dev/null; [[ $? == 4 ]] || exit 23
  sed --follow-symlinks -n 'F;p' l >/dev/full 2>/dev/null; [[ $? == 4 ]] || exit 24
done
[[ -L l ]] || exit 21
sed -n '\\,b,p' l''')
    check('persistent state', (got.returncode, got.stdout), (0, b'b\n'))

print(f'opus-sed-followup-gnu: {checks} checks, {failures} failures', flush=True)
raise SystemExit(bool(failures))
