#!/usr/bin/env python3
"""passwd's shadow-utils options on fixture account files.

r95-q-005: account names follow the system rule (dotted names work) and
every refusal prints shadow-utils passwd's message.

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

if failures:
    print(f'passwd-options: {len(failures)} of {count} failed')
    raise SystemExit(1)
print(f'passwd-options: {count} checks passed')
