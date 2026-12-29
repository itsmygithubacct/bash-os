#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""A script with a trap on EXIT gets TERM, HUP or INT while a built-in tool
waits: for a FIFO to be opened, for bytes, for room in a full pipe. As with the
programs of those names the trap runs at once, the script ends by the signal,
and the tool says nothing more. A tool that waits for a command starts no
other one, and decides nothing by what that one did not say: no file goes.
Usage: exit-trap-signals.py BASH"""
import os, random, signal, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor

BASH = os.path.abspath(sys.argv[1])
READ = '''cat;tac;nl;head -n 5;tail;tail -n +3;wc;sort;uniq;cut -c1;rev;fold;fmt;expand;unexpand;pr;od;xxd;base32;base64;basenc --base16;md5sum
sha1sum;sha224sum;sha256sum;sha384sum;sha512sum;b2sum;cksum;sum;grep x;grep -c x;grep -z x;egrep x;fgrep x;sed -n p;awk '{print}';jq .;split;shuf
tsort;ptx;paste;column;iconv -f UTF-8 -t UTF-8;gzip -c;gunzip -c;zcat;zstd -qc;unzstd -qc;zgrep x;openssl dgst;strings'''.replace('\n', ';').split(';')
MORE = ['cmp held small', 'cmp small held', 'diff held small', 'diff small held', 'diff3 held small small', 'sdiff held small', 'comm held small', 'join held small',
        'csplit held 3', 'tr a b < held', 'tee < held', 'tee copy < held', 'dd status=none < held', 'xargs echo < held', 'patch -i held', 'ed -s < held', 'sqlite3 < held',
        'tail -f small', 'tail -F missing', 'sleep 20', 'cat held > to', 'cut -c1 held > to', 'sed p held > to', 'awk 1 held > to', 'grep x held 2> to > to', 'cat < held | cat', 'x=$(cat held)', 'if grep -q x held; then echo no; fi', 'cat small held']
OPEN = [n + ' never' for n in ('cat', 'tac', 'nl', 'head', 'tail', 'wc', 'sort', 'cut -c1', 'grep x', 'md5sum', 'base64', 'sed p', 'diff small', 'od')]
FULL = [n + ' 9<>full >&9' for n in ('cat big', 'tac big', 'sort big', 'uniq -D big', 'cut -c1-50 big', 'tr a b < big', 'grep . big', 'sed p big', 'od big', 'nl big', 'fold big',
                             'base64 big', 'paste big', 'seq 1000000', 'yes', 'dd if=big status=none', 'tee < big', 'gzip -1 -c < noise')]
RUNS = ['env ./count', 'nice ./count', 'nohup ./count', 'setsid -w ./count', 'stdbuf -oL ./count', 'timeout 60 ./count', 'flock lock ./count', 'prlimit ./count',
        'xargs -a small -n1 ./count', 'xargs -a small ./count', 'xargs -a small -n1 -P2 ./count', r'find many -type f ! -exec ./count {} \; -delete', r'find many -type f -exec ./count {} \; -o -delete',
        r'find many -type f ! -execdir ../count {} \; -exec rm {} +', "awk 'BEGIN{if (system(\"./count\")) system(\"echo x >> n; rm many/1\")}'",
        "awk '{system(\"./count\")}' big", "awk '{\"./count\" | getline x; print x > \"many/1\"; close(\"./count\")}' big", "awk 'BEGIN{print \"x\" | \"./count\"}'",
        "sed 's/.*/.\\/count/e' small", "sed -i 's/.*/.\\/count/e' small", 'split -l1 --filter=./count small', 'make -f mk', 'tar -cf new.tar -I ./count small',
        "printf '!./count\\nw many/1\\n' > ed; ed -s small < ed", 'run-parts parts']
# the trap runs inside of these redirections
INSIDE = ['f() { cat held; }; f > to', '{ sed p held; } > to', 'eval cut -c1 held > to', 'for i in 1 2; do grep x held; done > to']
random.seed(1)


def run(job):
    command, sig, wait = job
    with tempfile.TemporaryDirectory(prefix='exit-trap.') as d:
        for name in ('never', 'held', 'full'):
            os.mkfifo(f'{d}/{name}')
        with open(f'{d}/small', 'w') as f:
            f.write('a\nb\n')
        with open(f'{d}/big', 'w') as f:
            f.write('some words in a line here\n' * 20000)
        with open(f'{d}/noise', 'wb') as f:
            f.write(random.randbytes(300000))
        held = os.open(f'{d}/held', os.O_RDWR)
        with open(f'{d}/out', 'w+') as out:
            p = subprocess.Popen([BASH, '--norc', '--noprofile', '-c', f"echo on; trap 'echo bye' EXIT; {command}; echo after $?"], cwd=d, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=out, start_new_session=True, env={'PATH': '/nonexistent', 'LC_ALL': 'C'})
            time.sleep(wait)
            limit = time.time() + 30
            while os.path.getsize(f'{d}/out') == 0 and time.time() < limit:
                time.sleep(0.1)
            time.sleep(0.1)     # the trap is set now
            # ^C goes to all of them. The shell alone would wait for a tool that has
            # a process of its own, such as jq, as it does for a program.
            (os.killpg if sig == signal.SIGINT else os.kill)(p.pid, sig)
            try:
                status = p.wait(8)
            except subprocess.TimeoutExpired:
                status = 'still there'
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            os.close(held)
            out.seek(0)
            said = out.read()
        first = 'a\nb\n' if command in ('tail -f small', 'cat small held') else ''
        missing = "tail: cannot open 'missing' for reading: No such file or directory\n" if 'missing' in command else ''
        written = open(f'{d}/to').read() if '> to' in command else ''
        if command in INSIDE:
            return status == -sig and (said, written) == ('on\n', 'bye\n'), command, signal.Signals(sig).name, status, said + written
        good = status == -sig and said in (f'on\n{missing}bye\n', f'on\n{first}bye\n') and not written
        return good, command, signal.Signals(sig).name, status, said


def run_command(command):
    with tempfile.TemporaryDirectory(prefix='exit-trap.') as d:
        os.mkfifo(f'{d}/held')
        os.mkdir(f'{d}/many')
        os.mkdir(f'{d}/parts')
        for i in range(5):
            open(f'{d}/many/{i}', 'w').close()
        texts = {'small': 'a\nb\n', 'big': 'some words in a line here\n' * 2000, 'mk': 'all: a b\na b:\n\t@./count\n'}
        for name, text in texts.items():
            with open(f'{d}/{name}', 'w') as f:
                f.write(text)
        # Written by a program of its own: a process that another thread starts at
        # this moment would have the file open for writing (Text file busy).
        script = f'#!/bin/sh\necho x >> {d}/n\nread x < {d}/held\n'
        subprocess.run(['/bin/sh', '-c', 'umask 022; printf %s "$1" > count; chmod 755 count; cp -p count parts/count',
                        'sh', script], cwd=d, check=True)
        held = os.open(f'{d}/held', os.O_RDWR)
        with open(f'{d}/out', 'w+') as out:
            p = subprocess.Popen([BASH, '--norc', '--noprofile', '-c', f"trap 'echo bye' EXIT; {command}; echo after $?"], cwd=d, stdin=subprocess.DEVNULL,
                                 stdout=out, stderr=out, start_new_session=True, env={'PATH': '/nonexistent', 'LC_ALL': 'C'})
            limit = time.time() + 30
            while not os.path.exists(f'{d}/n') and p.poll() is None and time.time() < limit:
                time.sleep(0.1)
            time.sleep(0.2)
            if p.poll() is None:
                os.kill(p.pid, signal.SIGTERM)
            try:
                status = p.wait(8)
            except subprocess.TimeoutExpired:
                status = 'still there'
            time.sleep(0.2)     # another command would start now
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            os.close(held)
            out.seek(0)
            said = out.read()
        try:
            started = os.path.getsize(f'{d}/n') // 2
        except FileNotFoundError:
            started = 0
        with open(f'{d}/small') as f:
            whole = len(os.listdir(f'{d}/many')) == 5 and f.read() == texts['small']
        good = status == -signal.SIGTERM and started == (2 if '-P2' in command else 1) and whole and said == 'bye\n'
        return good, command, f'SIGTERM, {started} started, files {"whole" if whole else "CHANGED"}', status, said


READ = [n + tail for n in READ for tail in (' held', ' < held')]
every = READ + MORE + OPEN + FULL + INSIDE
jobs = [(c, signal.SIGTERM, 0.3) for c in every]
jobs += [(c, sig, 0.3) for c in ('cat held', 'wc held', 'grep x held', 'tail -f small', 'jq . held', 'base64 < held') for sig in (signal.SIGHUP, signal.SIGINT)]
jobs += [(random.choice(every), signal.SIGTERM, random.random() / 5) for _ in range(40)]
with ThreadPoolExecutor(4) as pool:
    results = list(pool.map(run, jobs)) + list(pool.map(run_command, RUNS))
bad = [r for r in results if not r[0]]
for _, command, name, status, said in bad:
    print(f'exit-trap-signals: FAIL {command}, {name}: status {status}, said {said[-200:]!r}')
print(f'exit-trap-signals: {len(results) - len(bad)} passed, {len(bad)} failed')
sys.exit(bool(bad))
