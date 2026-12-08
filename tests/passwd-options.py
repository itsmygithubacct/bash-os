#!/usr/bin/env python3
"""passwd's shadow-utils options on fixture account files.

r95-q-005: account names follow the system rule (dotted names work) and
every refusal prints shadow-utils passwd's message.
r95-q-006: the aging options -n/--mindays, -x/--maxdays, -w/--warndays and
-i/--inactive, with shadow-utils 4.17's argument rules, messages and exit
statuses (checked against Debian's passwd -P on the same fixture).

The shell runs as namespace root under `unshare -r` so the root-only
options are reachable; PHCLIB_PASSWD/PHCLIB_SHADOW name fixture files in a
private temporary directory.  No system account file is read or written.

  usage: passwd-options.py BASH   (bash with the passwd builtin)
"""
import os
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
        # builtin_error prefixes the script name and line; keep the message.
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

if failures:
    print(f'passwd-options: {len(failures)} of {count} failed')
    raise SystemExit(1)
print(f'passwd-options: {count} checks passed')
