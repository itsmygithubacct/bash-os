#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""bashkmod modprobe with modules that are loaded or in use already.

strace gives the answers of the kernel; no module is loaded or removed.

usage: bashkmod-loaded.py BASH
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

SHELL = os.path.abspath(sys.argv[1])
TOP, MID, LOW = 'no_such_top', 'no_such_mid', 'no_such_low'
KO = [f'{name}.ko' for name in (LOW, MID, TOP)]
CASES = (
    # command, answers of the kernel, status, calls, part of the message
    (f'modprobe {TOP}', 'finit_module:retval=0', 0, KO, ''),
    (f'modprobe {TOP}', 'finit_module:error=EEXIST', 0, KO, ''),
    (f'modprobe {TOP}', 'finit_module:error=ENOEXEC', 1, KO[:1], KO[0]),
    (f'load {TOP}.ko', 'finit_module:error=EEXIST', 1, KO[2:], KO[2]),
    (f'modprobe -r {TOP}', 'delete_module:retval=0', 0, [TOP, MID, LOW], ''),
    # Only the first call gets an answer; the kernel itself refuses the others, as there are no such modules.
    (f'modprobe -r {TOP}', 'delete_module:retval=0:when=1', 0, [TOP, MID, LOW], ''),
    (f'modprobe -r {TOP}', 'delete_module:error=EAGAIN', 1, [TOP], TOP),
)

if not shutil.which('strace'):
    print('bashkmod-loaded: SKIP: no strace')
    sys.exit(0)
wrong = 0
with tempfile.TemporaryDirectory() as folder:
    for name in (TOP, MID, LOW):
        open(f'{folder}/{name}.ko', 'w').close()
    with open(f'{folder}/modules.dep', 'w') as f:
        f.write(f'{TOP}.ko: {MID}.ko {LOW}.ko\n{MID}.ko: {LOW}.ko\n{LOW}.ko:\n')
    for line, answer, status, calls, message in CASES:
        name = answer.split(':')[0]
        got = subprocess.run(['strace', '-qq', '-f', '-y', '-o', 'log', '-e', f'trace={name}', '-e', f'inject={answer}',
                              SHELL, '--norc', '--noprofile', '-c', f'bashkmod {line}'], cwd=folder,
                             env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'BASHKMOD_MODULES_DIR': folder},
                             capture_output=True, text=True)
        log = open(f'{folder}/log').read()
        seen = re.findall(r'finit_module\(\d+<[^>]*/([^/>]+)>|delete_module\("([^"]+)"', log)
        seen = [a or b for a, b in seen]
        if (got.returncode, seen) != (status, calls) or bool(got.stderr) != bool(message) or message not in got.stderr:
            wrong += 1
            print(f'{line} | {answer}: {got.returncode} {seen} {got.stderr!r}\n{log}')
print(f'bashkmod-loaded: {len(CASES)} cases, {wrong} wrong')
sys.exit(wrong != 0)
