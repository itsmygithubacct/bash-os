#!/bin/bash
# Run with "both tests/htop-pty.sh" in the Debian reference container.
# Use the same two sleeping processes throughout. Compare terminal cells,
# ignoring live counters, PIDs, and the particular ANSI encoding of colors.
set -eu
if [[ $(type -t htop) == builtin ]]; then
    set -- "$BASH" -c 'htop "$@"' htop
else
    set -- htop
fi
python3 - "$@" <<'PY'
import contextlib
import fcntl
import os
import pty
import re
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time

rows, cols = 22, 110

def screen(data):
    # A small VT reader for the cursor movements and repeats used by curses.
    grid = [[' '] * cols for _ in range(rows)]
    x = y = 0
    top, bottom = 0, rows-1
    prev = ' '
    for token in re.findall(r'\x1b\[[0-?]*[ -/]*[@-~]|\x1b[()][A-Z]|\x1b.|.', data.decode(errors='replace'), re.S):
        if token.startswith('\x1b['):
            op = token[-1]
            params = token[2:-1]
            if params.startswith('?'):
                continue
            nums = [int(i or 0) for i in params.split(';')]
            n = nums[0] or 1
            if op in 'Hf':
                y, x = n-1, (nums[1] or 1)-1 if len(nums)>1 else 0
            elif op == 'r' and len(nums) == 2: top, bottom = n-1, nums[1]-1
            elif op == 'G': x = n-1
            elif op == 'd': y = n-1
            elif op == 'A': y -= n
            elif op == 'B': y += n
            elif op == 'C': x += n
            elif op == 'D': x -= n
            elif op == 'J' and nums[0] == 2: grid = [[' '] * cols for _ in range(rows)]
            elif op == 'J' and nums[0] == 0:
                for i in range(y, rows):
                    for j in range(x if i == y else 0, cols): grid[i][j] = ' '
            elif op in 'KXb':
                start = 0 if op == 'K' and nums[0] == 1 else x
                end = (x+1 if nums[0] == 1 else cols) if op == 'K' else min(cols,x+n)
                for j in range(start, end): grid[y][j] = prev if op == 'b' else ' '
                if op == 'b': x += n
        elif token == '\r': x = 0
        elif token == '\n':
            if y == bottom:
                grid.pop(top)
                grid.insert(bottom, [' '] * cols)
            else: y += 1
        elif token == '\b': x -= 1
        elif token >= ' ':
            if 0 <= y < rows and 0 <= x < cols: grid[y][x] = token
            x += 1
            prev = token
    return [''.join(line).rstrip() for line in grid]

def capture(args, keys):
    master, slave = pty.openpty()
    size = struct.pack('HHHH',rows,cols,0,0)
    fcntl.ioctl(slave,termios.TIOCSWINSZ,size)
    orig = termios.tcgetattr(slave)
    env = dict(os.environ, TERM='xterm', LC_ALL='C.UTF-8', HTOPRC=tmp+'/rc'+str(case))
    env.pop('LINES', None)
    env.pop('COLUMNS', None)
    options = ['-M' if not args else '-CMU', '-d5' if keys in (b'M',b'T') else '-d100']
    with subprocess.Popen(sys.argv[1:]+options+['-p',ids]+args,
                          env=env, stdin=slave, stdout=slave, stderr=slave) as proc:
        try:
            data = bytearray()
            def read_frame():
                deadline = time.monotonic()+8
                wait = 5
                while time.monotonic() < deadline and select.select([master],[],[],wait)[0]:
                    data.extend(os.read(master,65536))
                    # A busy VM may pause between entering the alternate
                    # screen and drawing the process table.
                    if b'PID' in data:
                        wait = .25
            read_frame()
            if keys:
                os.write(master,keys)
                # Debian applies these sorts on the next timed refresh.
                if keys in (b"M",b"T"): time.sleep(1.2)
                read_frame()
            result = screen(data)
            if proc.poll() is None: os.write(master,b'q')
            assert proc.wait(timeout=3) == 0
            assert orig == termios.tcgetattr(slave)
            return result
        finally:
            if proc.poll() is None: proc.terminate()
            os.close(master)
            os.close(slave)

with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    # Give the second sleeper more resident memory and CPU time so the
    # memory and time shortcuts have an unambiguous ordering.
    sleepers = [
        stack.enter_context(subprocess.Popen(['sleep', '311'])),
        stack.enter_context(subprocess.Popen(
            ['sleep 322', '-c', 'import time; data=bytearray(20000000); time.sleep(322)'],
            executable=sys.executable)),
    ]
    for child in sleepers: stack.callback(child.terminate)
    ids = ','.join(str(p.pid) for p in sleepers)
    time.sleep(.2)
    for case,(args,keys) in enumerate([
        (['-sPID'],b''), (['-sPID','--readonly'],b''), (['-sPID','-n1'],b''),
        (['-sPID','-F','SLEEP 322'],b''), (['-sPID','-F','abc|311'],b''),
        (['-sPID','-F','missing'],b''), (['-sPID'],b'I'), (['-sPID'],b'M'),
        (['-sPID'],b'P'), (['-sPID'],b'T'), (['-sPID'],b'\\322\r'),
        (['-sPID','-t'],b''), (['-sPID'],b'\x1b[15~'), (['-sPID'],b'\t'),
        ([],b'N'), (['-sPID','-H2','-u'],b''), (['-sPID','-u','99999999'],b''),
        (['-sPID','-F','311|322'],b''), (['-sPID'],b'/322\r'), (['-sPID','--readonly'],b'\x1bOB'),
    ]):
        lines = capture(args,keys)
        h = next(i for i,line in enumerate(lines) if 'PID' in line)
        print(case, h, lines[h-1], lines[h])
        tasks = [line for line in lines[h+1:-1] if line]
        if keys == b'M':
            rss = [int(line.split()[5]) for line in tasks]
            assert rss == sorted(rss, reverse=True)
        for line in tasks:
            assert 'sleep' in line
            assert int(line.split()[0]) in [p.pid for p in sleepers]
            if keys != b'\t':
                assert re.match(r' +\d+ +\S+ +20 +0 +\d+ +\d+ +\d+ S +(?:N/A|[0-9.]+) +[0-9.]+ +0:00\.\d+', line)
            print(line.find('sleep'), line[line.find('sleep'):])
        print(lines[-1])
        assert all(any(label in line for line in lines[:h]) for label in ('Mem[','Swp[','Tasks:', 'Uptime:', 'Load average:'))
PY
