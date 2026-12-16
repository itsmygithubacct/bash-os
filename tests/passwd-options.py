#!/usr/bin/env python3
"""passwd's shadow-utils options on fixture account files.

r95-q-005: account names follow the system rule (dotted names work) and
every refusal prints shadow-utils passwd's message.
r95-q-006: the aging options -n/--mindays, -x/--maxdays, -w/--warndays and
-i/--inactive, with shadow-utils 4.17's argument rules, messages and exit
statuses (checked against Debian's passwd -P on the same fixture).
r95-q-007: -l/-u/-d/-e alone or combined, in shadow-utils' order, with its
last-change day, "password changed." message and unlock refusal (status
3), and LOGIN given before the options.
r134-a6-026/027: a lone LOGIN is an account, not a subcommand: root sets
its password on the terminal and anyone else is refused another user's.
-S -a lists every account for root.

The shell runs as namespace root under `unshare -r` so the root-only
options are reachable; PHCLIB_PASSWD/PHCLIB_SHADOW name fixture files in a
private temporary directory.  No system account file is read or written.

  usage: passwd-options.py BASH   (bash with the passwd builtin)
"""
import os
import pty
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
if not shutil.which('unshare') or subprocess.run(
        ['unshare', '-r', 'true'], capture_output=True).returncode != 0:
    print('passwd-options: SKIP (unshare -r unavailable)')
    raise SystemExit(0)

PASSWD = ('root:x:0:0:root:/root:/bin/bash\n'
          'qx.dot:x:4200:4200::/nonexistent:/bin/bash\n'
          'qxage:x:4201:4201::/nonexistent:/bin/bash\n'
          'Web.Adm:x:4202:4202::/nonexistent:/bin/bash\n'
          'nopw:x:4203:4203::/nonexistent:/bin/bash\n')
SHADOW = ('root:!:19000:0:99999:7:::\n'
          'qx.dot:SENTINELDOT:20000:0:99999:7:::\n'
          'qxage:!SENTINELAGE:20000:0:99999:7:::\n'
          'Web.Adm:SENTINELWEB:20000:0:99999:7:::\n'
          'nopw:!:20000:0:99999:7:::\n')

failures = []
count = 0


def check(cond, name, detail=''):
    global count
    count += 1
    print(('ok' if cond else 'not ok') + f' {count} - {name}')
    if not cond:
        failures.append(name)
        for line in str(detail).splitlines():
            print('#   ' + line)


with tempfile.TemporaryDirectory(prefix='bash-os-passwd-opts-') as directory:
    root = Path(directory)

    def reset():
        (root / 'passwd').write_text(PASSWD)
        (root / 'shadow').write_text(SHADOW)
        os.chmod(root / 'shadow', 0o640)

    env = dict(os.environ, LC_ALL='C', TZ='UTC', PATH='/usr/bin:/bin',
               PHCLIB_PASSWD=str(root / 'passwd'), PHCLIB_SHADOW=str(root / 'shadow'),
               BPW_LOCK_DIR=str(root))
    env.pop('BASHOS_ACCOUNT_STATUS_DIR', None)

    def passwd(*args, user_root=True):
        argv = [binary, '--norc', '--noprofile', '-c', 'passwd "$@"', 'passwd', *args]
        if user_root:
            argv = ['unshare', '-r'] + argv
        r = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=30)
        # Keep the message after the "passwd: " prefix (r99-a1-006).
        r.err = ''.join(line.split('passwd: ', 2)[-1] + '\n' for line in r.stderr.splitlines())
        return r

    def row(name):
        for line in (root / 'shadow').read_text().splitlines():
            if line.split(':')[0] == name:
                return line
        return None

    # ---- r95-q-005: system name rule, refusal messages -----------------
    reset()
    r = passwd('-d', 'qx.dot')
    check(r.returncode == 0 and row('qx.dot').split(':')[1] == '', 'q005: -d on a dotted account clears it',
          (r.returncode, r.stderr, row('qx.dot')))
    check(passwd('-S', 'qx.dot').stdout.split()[1:2] == ['NP'], 'q005: -S shows NP after -d')
    r = passwd('-l', 'Web.Adm')
    check(r.returncode == 0 and row('Web.Adm').split(':')[1] == '!SENTINELWEB', 'q005: -l on a mixed-case dotted account',
          (r.returncode, r.stderr))
    r = passwd('-u', 'Web.Adm')
    check(r.returncode == 0 and row('Web.Adm').split(':')[1] == 'SENTINELWEB', 'q005: -u on a mixed-case dotted account',
          (r.returncode, r.stderr))
    for opt in ('-d', '-l', '-u', '-e', '-S'):
        before = (root / 'shadow').read_text()
        r = passwd(opt, 'qx.nosuch')
        check(r.returncode == 1 and r.err == "user 'qx.nosuch' does not exist\n"
              and (root / 'shadow').read_text() == before,
              f'q005: {opt} unknown user: message, rc 1, no change', (r.returncode, r.stderr))
    for bad in ('a/b', 'a:b', '1234', '..'):
        r = passwd('-d', bad)
        check(r.returncode == 1 and r.err == 'Provided user name is not a valid name\n',
              f'q005: -d {bad!r}: invalid-name message', (r.returncode, r.stderr))
    for args in (('-d',), ('-l',), ('-d', 'qx.dot', 'qxage'), ('-S', 'qx.dot', 'qxage')):
        r = passwd(*args)
        check(r.returncode == 2 and r.stderr.startswith('Usage: passwd [options] [LOGIN]'),
              f'q005: {" ".join(args)}: usage message, rc 2', (r.returncode, r.stderr))
    r = passwd('-u', 'nopw')
    check(r.returncode != 0 and 'unlocking the password would result in a passwordless account.' in r.stderr
          and row('nopw') == 'nopw:!:20000:0:99999:7:::', 'q005: -u on "!" refuses with a message, no change',
          (r.returncode, r.stderr, row('nopw')))
    r = passwd('-d', 'qxage', user_root=False)
    check(r.returncode == 1 and r.err == 'Permission denied.\n', 'q005: non-root -d: "Permission denied."',
          (r.returncode, r.stderr))

    # ---- r95-q-006: aging options ---------------------------------------
    import time

    def today():
        return str(int(time.time()) // 86400)

    def fields(name):
        return row(name).split(':')

    reset()
    other = row('qx.dot')
    r = passwd('-n', '1', '-x', '90', '-w', '5', '-i', '3', 'qxage')
    f = fields('qxage')
    check(r.returncode == 0 and r.stdout == 'passwd: password changed.\n' and f[3:7] == ['1', '90', '5', '3']
          and f[1] == '!SENTINELAGE' and f[2] in (today(), str(int(today()) + 1)) and f[7:] == ['', ''],
          'q006: short options set min/max/warn/inactive and stamp today', (r.returncode, r.stdout, r.stderr, f))
    check(row('qx.dot') == other and row('root') == 'root:!:19000:0:99999:7:::', 'q006: other rows unchanged')
    check(oct(os.stat(root / 'shadow').st_mode & 0o7777) == '0o640', 'q006: shadow mode kept')
    check(passwd('-S', 'qxage').stdout.split()[3:] == ['1', '90', '5', '3'], 'q006: -S shows the new fields')
    r = passwd('--mindays', '2', '--maxdays', '80', '--warndays', '6', '--inactive', '4', 'qxage')
    check(r.returncode == 0 and fields('qxage')[3:7] == ['2', '80', '6', '4'], 'q006: long options', (r.returncode, r.stderr))
    for args, want in ((('--maxd=7', 'qxage'), '7'), (('-x7', 'qxage'), '7'), (('-x', '0x10', 'qxage'), '16'),
                       (('-x', '010', 'qxage'), '8'), (('-x', '+5', 'qxage'), '5'), (('-x', '-1', 'qxage'), ''),
                       (('-x', '9223372036854775807', 'qxage'), '9223372036854775807'),
                       (('-x', '3', '--', 'qxage'), '3'), (('-x', '4', 'qxage', '-x', '6'), '6'),
                       (('-qx', '9', 'qxage'), '9')):
        r = passwd(*args)
        check(r.returncode == 0 and fields('qxage')[4] == want, f'q006: {" ".join(args)} -> max {want!r}',
              (r.returncode, r.stderr, row('qxage')))
    check(passwd('-q', '-w', '1', 'qxage').stdout == '', 'q006: -q is silent')
    reset()
    r = passwd('-i', '-1', '-w', '-1', '-x', '-1', '-n', '-1', 'qxage')
    check(r.returncode == 0 and fields('qxage')[3:7] == ['', '', '', ''] and
          passwd('-S', 'qxage').stdout.split()[3:] == ['-1', '-1', '-1', '-1'], 'q006: -1 clears each field', row('qxage'))
    # combined with one action, as Debian allows
    reset()
    r = passwd('-e', '-x', '7', 'qx.dot')
    check(r.returncode == 0 and row('qx.dot') == 'qx.dot:SENTINELDOT:0:0:7:7:::', 'q006: -e -x keeps lastchg 0', row('qx.dot'))
    r = passwd('-l', '-n', '3', 'Web.Adm')
    f = fields('Web.Adm')
    check(r.returncode == 0 and f[1] == '!SENTINELWEB' and f[3] == '3', 'q006: -l -n locks and sets min', row('Web.Adm'))
    r = passwd('-d', '-w', '2', 'qx.dot')
    check(r.returncode == 0 and fields('qx.dot')[1] == '' and fields('qx.dot')[5] == '2', 'q006: -d -w', row('qx.dot'))
    # refusals: Debian's messages and statuses, nothing written
    reset()
    for args, rc, msg in ((('-x', 'abc', 'qxage'), 6, "invalid numeric argument 'abc'\n"),
                          (('-n', '-2', 'qxage'), 6, "invalid numeric argument '-2'\n"),
                          (('-w', '', 'qxage'), 6, "invalid numeric argument ''\n"),
                          (('-i', '1.5', 'qxage'), 6, "invalid numeric argument '1.5'\n"),
                          (('-x', '5 ', 'qxage'), 6, "invalid numeric argument '5 '\n"),
                          (('-x', '9223372036854775808', 'qxage'), 6, "invalid numeric argument '9223372036854775808'\n"),
                          (('-x',), 6, "option requires an argument -- 'x'\n"),
                          (('--maxdays',), 6, "option '--maxdays' requires an argument\n"),
                          (('-z', 'qxage'), 6, "invalid option -- 'z'\n"),
                          (('--bogus', 'qxage'), 6, "unrecognized option '--bogus'\n"),
                          (('-x', '7', 'qx.nosuch'), 1, "user 'qx.nosuch' does not exist\n"),
                          (('-x', '7'), 2, ''), (('-x', '7', 'qxage', 'qx.dot'), 2, ''),
                          (('-S', '-x', '7', 'qxage'), 2, ''), (('-x', '7', '-S', 'qxage'), 2, ''),
                          (('-Sx', '5', 'qxage'), 2, '')):
        r = passwd(*args)
        check(r.returncode == rc and r.stdout == '' and r.err.startswith(msg) and
              (root / 'shadow').read_text() == SHADOW and 'Usage: passwd [options] [LOGIN]' in r.stderr or
              (rc == 1 and r.returncode == 1 and r.err == msg and (root / 'shadow').read_text() == SHADOW),
              f'q006: {" ".join(args) or "(none)"}: rc {rc}', (r.returncode, r.stdout, r.stderr))
    r = passwd('-x', '7', 'qxage', user_root=False)
    check(r.returncode == 1 and r.err == 'Permission denied.\n' and (root / 'shadow').read_text() == SHADOW,
          'q006: non-root -x: "Permission denied."', (r.returncode, r.stderr))

    # ---- r95-q-007: -l/-u/-d/-e as shadow-utils 4.17 (Debian passwd -P runs) --
    # Rows of each password form; T stands for today's day number.  Debian
    # applies -d, then -u (refused, status 3, nothing written, if exactly "!"
    # would be unlocked), then -l; the last-change day becomes today, or 0
    # with -e, and "password changed." is printed unless -q.
    Q_PASSWD = PASSWD + ''.join(f'q{n}:x:{4300 + i}:{4300 + i}::/nonexistent:/bin/bash\n'
                                for i, n in enumerate(('h', 'l', 'b', 's', 'e', 'll')))
    Q_SHADOW = SHADOW + ''.join(f'q{n}:{pw}:20000:1:99999:7:::\n' for n, pw in
                                (('h', 'HASH'), ('l', '!HASH'), ('b', '!'), ('s', '*'), ('e', ''), ('ll', '!!HASH')))
    REFUSAL = ('unlocking the password would result in a passwordless account.\n'
               'You should set a password with usermod -p to unlock the password of this account.\n')
    for args, want in ((('-l', 'qh'), '!HASH:T'), (('-l', 'ql'), '!HASH:T'), (('-l', 'qb'), '!:T'),
                       (('-l', 'qs'), '!*:T'), (('-l', 'qe'), '!:T'),
                       (('-u', 'qh'), 'HASH:T'), (('-u', 'ql'), 'HASH:T'), (('-u', 'qs'), '*:T'),
                       (('-u', 'qe'), ':T'), (('-u', 'qll'), '!HASH:T'), (('-u', 'qb'), None),
                       (('-d', 'qh'), ':T'), (('-e', 'qh'), 'HASH:0'), (('-e', 'ql'), '!HASH:0'),
                       (('-l', '-u', 'qh'), '!HASH:T'), (('-u', '-l', 'ql'), '!HASH:T'), (('-l', '-u', 'qb'), None),
                       (('-d', '-u', 'qh'), ':T'), (('-d', '-l', 'qh'), '!:T'), (('-ldue', 'qh'), '!:0'),
                       (('-d', '-e', 'qh'), ':0'), (('-l', '-e', 'qh'), '!HASH:0'), (('-u', '-e', 'qb'), None),
                       (('--del', '--exp', 'qh'), ':0'), (('-l', '-l', 'qh'), '!HASH:T'),
                       (('qh', '-l'), '!HASH:T'), (('qh', '-l', '-u'), '!HASH:T'), (('-l', '--', 'qh'), '!HASH:T')):
        (root / 'passwd').write_text(Q_PASSWD)
        (root / 'shadow').write_text(Q_SHADOW)
        os.chmod(root / 'shadow', 0o640)
        name = [x for x in args if not x.startswith('-')][0]
        old = row(name)
        r = passwd(*args)
        new = row(name)
        if want is None:
            ok = (r.returncode == 3 and r.stdout == '' and r.err == REFUSAL and
                  (root / 'shadow').read_text() == Q_SHADOW)
        else:
            pw, last = want.split(':')
            f = new.split(':')
            ok = (r.returncode == 0 and r.stdout == 'passwd: password changed.\n' and r.stderr == '' and
                  f[1] == pw and f[2] in ((today(), str(int(today()) + 1)) if last == 'T' else (last,)) and
                  f[3:] == old.split(':')[3:] and
                  [l for l in (root / 'shadow').read_text().splitlines() if not l.startswith(name + ':')] ==
                  [l for l in Q_SHADOW.splitlines() if not l.startswith(name + ':')])
        check(ok, f'q007: {" ".join(args)} -> {want or "refused, status 3"}', (r.returncode, r.stdout, r.stderr, old, new))
    reset()
    r = passwd('-q', '-l', 'qxage')
    check(r.returncode == 0 and r.stdout == '' and fields('qxage')[2] in (today(), str(int(today()) + 1)),
          'q007: -q -l is silent and stamps today', (r.returncode, r.stdout, row('qxage')))
    reset()
    r = passwd('qxage', '-x', '30')
    check(r.returncode == 0 and r.stdout == 'passwd: password changed.\n' and fields('qxage')[4] == '30',
          'q007: LOGIN before the options', (r.returncode, r.stdout, r.stderr, row('qxage')))
    r = passwd('qx.dot', '-S')
    check(r.returncode == 0 and r.stdout.startswith('qx.dot P '), 'q007: LOGIN -S', (r.returncode, r.stderr))
    r = passwd('-u', '-x', '5', 'nopw')
    check(r.returncode == 3 and row('nopw') == 'nopw:!:20000:0:99999:7:::',
          'q007: refused -u writes no aging field either', (r.returncode, row('nopw')))
    # a first word naming a subcommand stays that subcommand
    reset()
    r = passwd('lock', '-x', '3')
    check(r.returncode == 2 and 'lock needs USER' in r.err and (root / 'shadow').read_text() == SHADOW,
          'q007: "lock -x 3" is still the lock subcommand', (r.returncode, r.stderr))

    # ---- r134-a6-026, 027: LOGIN alone, and -S -a -----------------------
    def on_terminal(*args):
        """Run passwd as namespace root with a terminal that answers each
        password prompt with "new words"."""
        pid, fd = pty.fork()
        if pid == 0:
            os.execvpe('unshare', ['unshare', '-r', binary, '--norc', '--noprofile', '-c',
                                   'passwd "$@"', 'passwd', *args], env)
        text, answered = '', 0
        while True:
            try:
                piece = os.read(fd, 1000).decode(errors='replace')
            except OSError:
                break
            if not piece:
                break
            text += piece
            while text.count('assword: ') > answered:
                answered += 1
                os.write(fd, b'new words\n')
        return os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), text

    for args in (('qxage',), ('--', 'qxage'), ('-q', 'qxage')):
        reset()
        rc, text = on_terminal(*args)
        check(rc == 0 and fields('qxage')[1].startswith('$argon2id$'),
              f'a6-026: root sets the password with {" ".join(args)}', (rc, text, row('qxage')))
    for args in (('nosuch',), ('--', 'nosuch'), ('-S', 'nosuch')):
        r = passwd(*args)
        check(r.returncode == 1 and r.stderr == "passwd: user 'nosuch' does not exist\n",
              f'a6-026: {" ".join(args)}: no such account', (r.returncode, r.stderr))
    reset()
    with open(root / 'passwd', 'a') as f:
        f.write('bare::4204:4204::/nonexistent:/bin/bash\n')
    for args in (('-S', '-a'), ('-Sa',), ('--all', '--status')):
        r = passwd(*args)
        check(r.returncode == 0 and r.stdout == (
                  'root L 2022-01-08 0 99999 7 -1\nqx.dot P 2024-10-04 0 99999 7 -1\n'
                  'qxage L 2024-10-04 0 99999 7 -1\nWeb.Adm P 2024-10-04 0 99999 7 -1\n'
                  'nopw L 2024-10-04 0 99999 7 -1\nbare NP\n'),
              f'a6-027: {" ".join(args)} lists every account', (r.returncode, r.stdout, r.stderr))
    for args in (('-a',), ('-S', '-a', 'qxage'), ('qxage', 'nopw')):
        r = passwd(*args)
        check(r.returncode == 2 and r.stderr.startswith('Usage: passwd [options] [LOGIN]'),
              f'a6-027: {" ".join(args)}: usage message, rc 2', (r.returncode, r.stderr))
    if os.getuid():
        for args in (('qxage',), ('--', 'qxage'), ('-S', 'qxage')):
            r = passwd(*args, user_root=False)
            check(r.returncode == 1 and r.stderr == 'passwd: You may not view or modify password '
                  'information for qxage.\n', f'a6-026: {" ".join(args)} as another user is refused',
                  (r.returncode, r.stderr))
        r = passwd('-S', '-a', user_root=False)
        check(r.returncode == 1 and r.stderr == 'passwd: Permission denied.\n',
              'a6-027: -S -a needs root', (r.returncode, r.stderr))
    r = passwd('nosuch')
    check(r.returncode == 1 and "user 'nosuch' does not exist" in r.err, 'r134-a5-052: a lone word is a LOGIN',
          (r.returncode, r.stderr))

if failures:
    print(f'passwd-options: {len(failures)} of {count} failed')
    raise SystemExit(1)
print(f'passwd-options: {count} checks passed')
