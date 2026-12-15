#!/bin/bash
# r76-a2-015: on a pty, stty ispeed alone sets the reported speed.
# An unequal ispeed/ospeed pair still fails and leaves the speed unchanged.
set -u
bash=${1:?built bash}
export LC_ALL=C
python3 - "$bash" << 'PY'
import os, pty, sys
bash = sys.argv[1]
script = r'''
bashtermraw stty ispeed 9600
echo "ispeed rc=$? speed=$(bashtermraw stty speed)"
bashtermraw stty ospeed 19200 ispeed 4800
echo "pair rc=$?"
echo "after speed=$(bashtermraw stty speed)"
bashtermraw stty 38400
echo "sym rc=$? speed=$(bashtermraw stty speed)"
bashtermraw stty ospeed 4800
echo "ospeed rc=$? speed=$(bashtermraw stty speed)"
'''
pid, fd = pty.fork()
if pid == 0:
    os.execv(bash, [bash, '--noprofile', '--norc', '-c', script])
out = b''
while True:
    try:
        chunk = os.read(fd, 4096)
    except OSError:
        break
    if not chunk:
        break
    out += chunk
os.waitpid(pid, 0)
text = out.decode('utf-8', 'replace').replace('\r', '')
sys.stdout.write(text)
need = [
    'ispeed rc=0 speed=9600',
    'stty: asymmetric input (4800), output (19200) speeds not supported',
    'pair rc=1',
    'after speed=9600',
    'sym rc=0 speed=38400',
    'ospeed rc=0 speed=4800',
]
missing = [line for line in need if line not in text]
if missing:
    sys.stderr.write('missing:\n' + '\n'.join(missing) + '\n')
    sys.exit(1)
sys.exit(0)
PY
