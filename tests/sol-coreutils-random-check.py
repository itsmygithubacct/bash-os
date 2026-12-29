#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exact entropy-read fixtures for the production sanitizer module.

Run via sol-coreutils-sanitize.sh; native, unwrapped entropy is separately
covered by sol-coreutils-check.py's invariants.
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1]).resolve())
env = {**os.environ, 'PATH':'', 'LC_ALL':'C',
       'BASH_ENV':os.environ['COREUTILS_TEST_LOAD'],
       'LD_PRELOAD':os.environ['COREUTILS_TEST_ASAN']}
checks = 0
with tempfile.TemporaryDirectory(prefix='sol-coreutils-entropy-') as tmp:
    d=Path(tmp); target=d/'target'; seed=d/'entropy'
    data=bytes(range(256))*1024
    env['SOL_COREUTILS_RANDOM_FIXTURE']=str(seed)
    def run(args, success=True):
        global checks
        p=subprocess.run([binary,'-c','coreutils "$@"','_',*map(str,args)],env=env,
                         capture_output=True,timeout=20)
        assert (p.returncode==0)==success,(args,p.returncode,p.stderr)
        assert b'AddressSanitizer' not in p.stderr and b'runtime error:' not in p.stderr,p.stderr
        if not success: assert p.stderr
        checks+=1
        return p
    for size in [1,8191,8192,8193,65537]:
        for passes in [1,2]:
            seed.write_bytes(data); target.write_bytes(b'x'*size)
            run(['shred','-n',passes,target])
            # A file smaller than a block gets all passes over its own bytes
            # first. Then whole blocks are written, as GNU shred does.
            block=target.stat().st_blksize; full=(size+block-1)//block*block
            start=(size*passes if size<block else 0)+full*(passes-1)
            assert target.read_bytes()==data[start:start+full]
    # Exhausting or failing the entropy source must retain the target, even
    # with -u: the real overwrite request must not turn into an unlink.
    for payload in [b'',b'short']:
        seed.write_bytes(payload); target.write_bytes(b'x'*8193)
        run(['shred','-n','1','-u',target],success=False)
        assert target.exists()
    # So must a source that ends after some blocks or in the second pass.
    for passes,size,have in [(1,200000,150000),(2,100000,150000),(3,4096,9000)]:
        seed.write_bytes(data[:have]); target.write_bytes(b'x'*size)
        run(['shred','-x','-n',passes,'-u',target],success=False)
        assert target.stat().st_size==size
    # No call at all: an error before the first byte is written, not another source.
    seed.unlink(); target.write_bytes(b'x'*8193)
    p=run(['shred','-n','1','-u',target],success=False)
    assert target.read_bytes()==b'x'*8193 and b'not implemented' in p.stderr,p.stderr
    # shuf makes the system call or opens /dev/urandom itself, so this
    # fixture does not reach it; sol-coreutils-check.py covers its entropy.
print(f'sol-coreutils-random: {checks} production entropy fixture checks passed')
