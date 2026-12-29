#!/usr/bin/env python3
"""Independent proc ABI fixtures for the MIT snapshot implementation."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary=str(Path(sys.argv[1] if len(sys.argv)>1 else 'out/bash').resolve())
checks=0
with tempfile.TemporaryDirectory() as tmp:
    root=Path(tmp); (root/'42').mkdir()
    env={**os.environ,'LC_ALL':'C','BASHOS_PROC_ROOT':tmp}
    if os.environ.get('PROCSTAT_LOAD_ENV'):
        env.update(BASH_ENV=os.environ['PROCSTAT_LOAD_ENV'],LD_PRELOAD=os.environ['PROCSTAT_ASAN_LIB'],
                   ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
    def run(*args,rc=0):
        global checks
        p=subprocess.run([binary,'-c','PATH=; procstat "$@"','_',*args],capture_output=True,env=env,timeout=5)
        assert p.returncode==rc,(args,p.returncode,p.stderr)
        assert b'runtime error:' not in p.stderr and b'AddressSanitizer' not in p.stderr,p.stderr
        checks+=1;return p.stdout.decode()
    (root/'uptime').write_text('100.0 25.0\n')
    (root/'stat').write_text('cpu 40 10 20 20 5 2 2 1 5 2\ncpu0 40 10 20 20 5 2 2 1 5 2\nintr 42\n')
    (root/'diskstats').write_text('8 0 sda 10 0 200 1 20 0 400 2 0 3 4\n')
    cpu=run('mpstat').splitlines()
    assert cpu[1].split()==['all','35.00','8.00','20.00','5.00','2.00','2.00','1.00','5.00','2.00','20.00']
    assert len(run('mpstat','-P','ALL').splitlines())==3
    assert run('sar','-u')=='\n'.join(cpu)+'\n'
    # sysstat 12.7: discard columns, whole-kB totals; the device table follows a blank line.
    io=[l for l in run('iostat','-d').splitlines() if l.startswith('sda')]
    assert io[0].split()==['sda','0.30','1.00','2.00','0.00','100','200','0'],io
    hz=os.sysconf('SC_CLK_TCK');pagesize=os.sysconf('SC_PAGESIZE')
    fields=['0']*21
    for field,value in {4:1,14:2*hz,15:hz,20:3,22:50*hz,23:65536,24:4}.items():fields[field-4]=str(value)
    raw='42 (fixture ) with spaces) S '+' '.join(fields)+'\n';(root/'42/stat').write_text(raw)
    report=run('prtstat','42')
    for fragment in ['fixture ) with spaces','Parent: 1','Threads: 3','User seconds: 2.00',f'Resident KiB: {4*pagesize//1024}']:
        assert fragment in report,report
    assert run('prtstat','-r','42')==raw
    assert run('pidstat','-p','42').splitlines()[1].split()[:5]==['42','4.00','2.00','6.00',str(4*pagesize//1024)]
    assert run('pidstat')==run('pidstat','-p','42')
    # A name can hold new lines, and be longer than one read; the numbers have to be on one line.
    numbers=' '.join(fields); listing=run('pidstat')
    for name in ['a\nb','\n','x) S 1\n(y',') S 1 2\n','n\n'*6000]:
        line=f'42 ({name}) S {numbers}\n'
        for rest in ['','43 rest\n']:
            (root/'42/stat').write_text(line+rest)
            assert run('prtstat','-r','42')==line
            assert run('prtstat','42').startswith(f'Process: 42 ({name})\nState: S\nParent: 1\nThreads: 3\nUser seconds: 2.00\n')
            assert run('pidstat','-p','42')==run('pidstat')==listing.replace('fixture ) with spaces',name)
    for bad in ['42 (a\nb S '+numbers+'\n','42 (a\nb)\nS '+numbers+'\n','42 (a\nb) S\n'+numbers+'\n','42 (a\nb) S '+numbers.replace(' ','\n')+'\n',
                '42 (a\nb) S -'+numbers+'\n','42 (a\nb) S x'+numbers+'\n','42 (a\nb) S 18446744073709551616'+numbers[1:]+'\n','42 (a\nb) S '+' '.join(fields[:20])+'\n','\n']:
        (root/'42/stat').write_text(bad)
        run('prtstat','42',rc=1);run('pidstat','-p','42',rc=1)
        assert run('pidstat')==listing.splitlines(True)[0]
    (root/'42/stat').write_text('');run('prtstat','-r','42',rc=1);(root/'42/stat').write_text(raw)
    (root/'42/maps').write_text('1000-2000 r-xp 00000000 08:01 1 /lib/fixture.so.1\n'
                              '2000-3000 r--p 00001000 08:01 1 /lib/fixture.so.1\n'
                              '4000-6000 rw-p 00000000 00:00 0 [heap]\n')
    # procps 4.0: " total" then the size right-aligned in 16 columns.
    assert run('pmap','42').endswith(' total               16K\n')
    # procps 4.0: -d carries the offset and device; -x the RSS and Dirty
    # columns from smaps.
    assert '0000000000001000       4 r-x-- 0000000000000000 008:00001 fixture.so.1\n' in run('pmap','-d','42')
    (root/'42/smaps').write_text('1000-2000 r-xp 00000000 08:01 1 /lib/fixture.so.1\n'
                                 'Size:                  4 kB\nRss:                   4 kB\n'
                                 'Private_Dirty:         0 kB\nShared_Dirty:          0 kB\n'
                                 '4000-6000 rw-p 00000000 00:00 0 [heap]\n'
                                 'Size:                  8 kB\nRss:                   8 kB\n'
                                 'Private_Dirty:         8 kB\nShared_Dirty:          0 kB\n')
    x=run('pmap','-x','42')
    assert '0000000000001000       4       4       0 r-x-- fixture.so.1\n' in x,x
    assert x.endswith('total kB              12      12       8\n'),x
    assert run('pldd','42')=='42:\n/lib/fixture.so.1\n'
    for args in [('prtstat','../42'),('pidstat','-p','0'),('mpstat','2'),('unknown',)]:run(*args,rc=2)
    # procps 4.0: 'pmap: argument missing', status 1.
    run('pmap','-x',rc=1)
    run('prtstat','43',rc=1)
    (root/'42/stat').write_text('42 (bad) S 1\n');run('prtstat','42',rc=1)
    (root/'42/maps').write_text('broken\n');run('pmap','42',rc=1)
    (root/'diskstats').write_text('broken\n');run('iostat',rc=1)
    (root/'stat').write_text('cpu bad\n');run('mpstat',rc=1)
print(f'procstat-smoke: {checks} checks passed')
