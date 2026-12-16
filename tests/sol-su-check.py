#!/usr/bin/env python3
"""Noncompiling su checks. Build sol-su-fixture.c separately through the gate."""
import argparse
import os
from pathlib import Path
import resource
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('--fixture', type=Path)
p.add_argument('--shell', type=Path)
a = p.parse_args()
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
assert a.fixture or a.shell

if a.fixture:
    fixture = a.fixture.resolve()
    proc = subprocess.run([str(fixture)], capture_output=True, timeout=60)
    print(proc.stdout.decode(), proc.stderr.decode(), flush=True)
    assert proc.returncode == 0, proc.returncode

if a.shell:
    shell = str(a.shell.resolve())
    with tempfile.TemporaryDirectory(prefix='sol-su-native-') as tmp:
        tmp = Path(tmp)
        (tmp/'passwd').write_text('fixture:x:4242:4343:Fixture:'+str(tmp)+':/bin/sh\n')
        env = {**os.environ, 'PHCLIB_PASSWD':str(tmp/'passwd'), 'BSU_SOCKET':str(tmp/'none'), 'LC_ALL':'C', 'SOL_SU_TRAP_FILE':str(tmp/'trap')}
        def run(script, rc=0):
            q = subprocess.run([shell, '--noprofile', '--norc', '-c', 'PATH=; '+script],
                               capture_output=True, env=env, timeout=60)
            assert q.returncode == rc, (script, q.returncode, q.stdout, q.stderr)
            return q
        # Malformed options exit 1 with util-linux's "Try" line (r96-a2-005).
        for args in ['--invalid', '-c']:
            assert b"Try 'su --help' for more information." in run('su '+args, 1).stderr, args
        assert b"unrecognized option '--invalid'" in run('su --invalid', 1).stderr
        assert b"option requires an argument -- 's'" in run('su -s', 1).stderr
        # Names that cannot be an account are unknown ones, as on Debian.
        for name in ['nosuch.dot', '../bad', '.', '..', '1234', 'a:b', "'a b'", 'a/b', "'a$b'", 'x'*33]:
            assert b'does not exist or the user entry' in run('su '+name, 1).stderr, name
        run('su --help >/dev/full', 1)
        assert b'as another user' in run('su --help >/dev/full; su --help').stdout
        if os.getuid() != 0:
            assert b'cannot reach the su service' in run('su fixture', 1).stderr
            # Fast failures, preserving unrelated jobs, fd, trap, cwd.
            script = '''exec 200</dev/null
trap ':' CHLD
trap -p CHLD > "$SOL_SU_TRAP_FILE"
read -r saved < "$SOL_SU_TRAP_FILE"; old=$PWD
for ((i=0;i<200;i++)); do
  (exit 41) & bg=$!
  su fixture 2>/dev/null; [[ $? == 1 ]] || exit 90
  wait "$bg"; [[ $? == 41 ]] || exit 91
  trap -p CHLD > "$SOL_SU_TRAP_FILE"
  read -r current < "$SOL_SU_TRAP_FILE"
  [[ $current == "$saved" && $PWD == "$old" && -r /proc/$$/fd/200 ]] || exit 92
done
'''
            run(script)
            print('200 repeated native failures preserve parent FD, directory, CHLD trap and job status')
        print('native parsing, empty PATH and repeated help/output-failure checks passed')
print('Production v2 device qualification is recorded in docs/authority-routes.md.')
