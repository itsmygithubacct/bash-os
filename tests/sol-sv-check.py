#!/usr/bin/env python3
"""Private sv lifecycle and byte-integrity fixtures; never uses host services."""
import argparse
import ctypes
import fcntl
import hashlib
import os
from pathlib import Path
import re
import signal
import select
import subprocess
import sys
import tempfile
import threading
import time

PREFIX = re.compile(rb'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z ')


def unframe(data):
    rows = data.split(b'\n')
    result = []
    for i, row in enumerate(rows):
        if i == len(rows)-1 and not row:
            break
        assert PREFIX.match(row), ('missing timestamp', row[:80])
        result.append(row[31:] + (b'\n' if i < len(rows)-1 else b''))
    return b''.join(result)


class Fixture:
    def __init__(self, binary, root):
        self.binary = str(Path(binary).resolve())
        self.root = Path(root)
        for name in ('services', 'run', 'logs'):
            (self.root/name).mkdir(exist_ok=True)
        self.env = {**os.environ, 'LC_ALL': 'C', 'TZ': 'UTC',
                    'BASHSV_DIR': str(self.root/'services'),
                    'BASHSV_RUNDIR': str(self.root/'run'),
                    'BASHSV_LOGDIR': str(self.root/'logs'),
                    'BASHSV_LOG_MAX_BYTES': '0', 'SV_TEST_ROOT': str(self.root)}
        self.pids = set()
        # Adopt only descendants created by this harness, and reap supervisors.
        assert ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0

    def run(self, *args, rc=0, script=None, timeout=20):
        p = subprocess.run([self.binary, '-c', script or 'PATH=; sv "$@"', '_', *args],
                           env=self.env, capture_output=True, timeout=timeout)
        assert p.returncode == rc, (args, p.returncode, p.stdout, p.stderr)
        assert b'AddressSanitizer' not in p.stderr and b'runtime error:' not in p.stderr, p.stderr
        return p

    def service(self, name, body, directives='', config=''):
        d = self.root/'services'/name
        d.mkdir(exist_ok=True)
        run = d/'run'
        run.write_text('#!'+self.binary+'\n'+directives+body+'\n')
        run.chmod(0o700)
        if config:
            (d/'log').mkdir(exist_ok=True)
            (d/'log/config').write_text(config)
        return d

    def producer(self, name, payload, timestamp=True):
        (self.root/(name+'.input')).write_bytes(payload)
        d = self.service(name, 'exec '+sys.executable+' "$SV_TEST_ROOT/'+name+'.py"',
                         '# restart: never\n', 't\ns0\n' if timestamp else 's0\n')
        (self.root/(name+'.py')).write_text('''import os, pathlib, hashlib
r = pathlib.Path(os.environ['SV_TEST_ROOT'])
p = r / %r
b = p.read_bytes()
o = 0
while o < len(b):
    o += os.write(1, b[o:o+8192])
(r / %r).write_text(str(o)+' '+hashlib.sha256(b).hexdigest())
''' % (name+'.input', name+'.receipt'))
        return d

    def wait(self, predicate, description, timeout=12):
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(.01)
        raise AssertionError('timeout: '+description)

    def text(self, name, leaf):
        try:
            return (self.root/'run'/name/leaf).read_text()
        except FileNotFoundError:
            return ''

    def up(self, name):
        self.run('up', name)
        self.wait(lambda: self.text(name, 'super-pid') or self.text(name, 'status') not in ('', 'starting\n'), 'supervisor '+name)
        # Read once: a supervisor with nothing left to do ends, and its file goes.
        if pid := self.text(name, 'super-pid'):
            self.pids.add(int(pid))

    def kill(self, pid):
        """End PID, and wait until it has let go of its locks."""
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
        self.pids.discard(pid)

    def reap(self):
        while True:
            try:
                pid, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if not pid:
                break
            self.pids.discard(pid)

    def cleanup(self):
        # Walk actual descendants, not stale PID files (PIDs can be reused).
        def children(pid):
            try:
                return [int(x) for x in Path('/proc',str(pid),'task',str(pid),'children').read_text().split()]
            except FileNotFoundError:
                return []
        owned = children(os.getpid())
        for pid in owned:
            try:
                os.kill(pid, signal.SIGSTOP)
            except ProcessLookupError:
                pass
        pending = list(owned)
        while pending:
            pid = pending.pop()
            for child in children(pid):
                try:
                    os.kill(child, signal.SIGSTOP)
                except ProcessLookupError:
                    continue
                owned.append(child)
                pending.append(child)
        for pid in reversed(owned):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        while True:
            try:
                os.waitpid(-1, 0)
            except ChildProcessError:
                break


def checks(binary):
    with tempfile.TemporaryDirectory(prefix='sol-sv-') as root:
        f = Fixture(binary, root)
        try:
            for args in [('log',), ('foreground',), ('log','../escape')]:
                f.run(*args, rc=2)
            for args in [(), ('up',), ('unknown',), ('unknown','fixture')]:
                f.run(*args, rc=100)
            f.run('foreground', 'missing', rc=1)
            # Tail output oracle uses LF only, including NUL, long and unterminated rows.
            for payload in (b'', b'one', b'one\n', b'\n\n', b'a\0b\xff\n'+b'x'*100000+b'\nlast',
                            b''.join(bytes([i%256])+b' row\n' for i in range(1000))):
                (f.root/'logs/fixture').write_bytes(payload)
                for n in (1, 2, 20, 200, 2000):
                    expected = subprocess.check_output(['/usr/bin/tail','-n',str(n),str(f.root/'logs/fixture')])
                    assert f.run('log','fixture','-n',str(n)).stdout == expected
            print('tail: 30 binary/long/empty/unterminated parity checks', flush=True)
            for name in ('.', '..'):
                f.run('log', name, rc=2)
            for value in ('-1', 'abc', '1x', '2147483648', '9999999999999999999999'):
                f.run('log','fixture','-n',value,rc=2)
            f.run('log','fixture','-n',rc=2)
            f.run('log','fixture','--bad',rc=2)
            assert f.run('log','fixture','-n','0').stdout == b''
            (f.root/'logs/directory').mkdir()
            f.run('log','directory',rc=1)
            # Nonseekable fallback must count whole, byte-preserved LF records.
            fifo = f.root/'logs/stream'
            os.mkfifo(fifo)
            data = b'old\n'+b'x'*100000+b'\0\xff\nlast\0'
            def writer():
                with fifo.open('wb') as stream:
                    stream.write(data)
            thread = threading.Thread(target=writer)
            thread.start()
            assert f.run('log','stream','-n','2').stdout == data[4:]
            thread.join(5)
            assert not thread.is_alive()
            # A large stdout pipe must apply backpressure without losing bytes.
            data = b'backpressure\0\xff record\n'*16384+b'last'
            (f.root/'logs/backpressure').write_bytes(data)
            proc = subprocess.Popen([f.binary,'-c','PATH=; sv log backpressure -n 20000'],
                                    env=f.env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            try:
                capacity = fcntl.fcntl(proc.stdout.fileno(), fcntl.F_GETPIPE_SZ)
                f.wait(lambda: len(select.select([proc.stdout],[],[],0)[0]) > 0,
                       'tail output pipe')
                assert capacity < len(data)
                output, errors = proc.communicate(timeout=10)
                assert proc.returncode == 0 and output == data and not errors
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()
            print('tail: invalid options, zero lines, failed input, binary FIFO and stdout backpressure', flush=True)
            # Repeated same-shell calls, FD balance and a write error followed by recovery.
            f.run(script='''PATH=
a=(/proc/$$/fd/*); before=${#a[@]}
for ((i=0;i<100;i++)); do sv log fixture -n 2 > /dev/null || exit; done
a=(/proc/$$/fd/*); [[ ${#a[@]} == "$before" ]] || exit 90
sv log fixture > /dev/full; [[ $? == 1 ]] || exit 91
sv log fixture 1>&-; [[ $? == 1 ]] || exit 93
sv log fixture > /dev/null''')
            payload = (b'hello\0\xff\n\n'+b'x'*100003+b'\n')*3+b'unterminated\0'
            for timestamp in (False, True):
                name = 'capture'+str(int(timestamp))
                f.producer(name, payload, timestamp)
                f.run('foreground',name)
                actual = (f.root/'logs'/name).read_bytes()
                assert (unframe(actual) if timestamp else actual) == payload
                for n in (2, 200):
                    expected = subprocess.check_output(['/usr/bin/tail','-n',str(n),str(f.root/'logs'/name)])
                    assert f.run('log',name,'-n',str(n)).stdout == expected
                assert (f.root/(name+'.receipt')).read_text() == str(len(payload))+' '+hashlib.sha256(payload).hexdigest()
            f.run(script='PATH=\na=(/proc/$$/fd/*); before=${#a[@]}\nfor ((i=0;i<4;i++)); do\n  : > "$BASHSV_LOGDIR/capture1"\n  sv foreground capture1 > /dev/null || exit\n  sv foreground capture0 > /dev/null || exit\ndone\na=(/proc/$$/fd/*); [[ ${#a[@]} == "$before" ]] || exit 92\n(exit 7) & child=$!; wait "$child"; [[ $? == 7 ]]\n')
            print('capture: binary, long, unterminated, pipe backpressure and FD balance', flush=True)
            # Rotation occurs when opening a service log, not mid-stream.
            f.service('rotate', 'printf 12345678', config='s8\nn3\n')
            f.run(script='PATH=; for ((i=0;i<5;i++)); do sv foreground rotate || exit; done')
            for suffix in ('','.1','.2','.3'):
                assert (f.root/'logs'/('rotate'+suffix)).read_bytes() == b'12345678'
            assert not (f.root/'logs/rotate.4').exists()
            print('rotation: threshold, generations and repeated calls', flush=True)
            f.service('oneshot', 'printf x >> "$SV_TEST_ROOT/oneshot.count"', '# type: oneshot\n')
            f.run('up','oneshot')
            f.wait(lambda: f.text('oneshot','status') == 'oneshot-ok\n', 'oneshot')
            f.run('up','oneshot')
            assert (f.root/'oneshot.count').read_bytes() == b'x'
            f.run('down','oneshot')
            f.run('up','oneshot')
            f.wait(lambda: (f.root/'oneshot.count').read_bytes() == b'xx', 'oneshot reenable')
            f.wait(lambda: not f.text('oneshot','pid') and not f.text('oneshot','super-pid'), 'oneshot cleanup')
            f.service('badpolicy','exit 0','# restart: invalid\n')
            f.run('foreground','badpolicy',rc=1)
            f.up('badpolicy')
            f.wait(lambda: f.text('badpolicy','status') == 'policy-error rc=2\n', 'bad policy')
            print('lifecycle: oneshot idempotence, down/up and invalid policy',flush=True)
            # Exit policy and finish arguments, including a signal.
            for name, mode, body, count, status in (
                ('never','never','exit 7',1,'exited rc=7'),
                ('success','on-failure','exit 0',1,'exited rc=0'),
                ('failure','on-failure','exit 7',3,'restart-limit rc=7'),
                ('always','always','exit 0',3,'restart-limit rc=0'),
                ('signalled','never','kill -TERM $$',1,'signal=15')):
                d = f.service(name, 'printf x >> "$SV_TEST_ROOT/'+name+'.count"\n'+body,
                              '# restart: '+mode+'\n# restart-delay: 0\n# restart-max: 2\n')
                finish = d/'finish'
                finish.write_text('#!'+f.binary+'\nprintf "%s\\n" "$1" >> "$SV_TEST_ROOT/'+name+'.finish"\n')
                finish.chmod(0o700)
                f.up(name)
                f.wait(lambda: status in f.text(name,'status'), 'exit policy '+name)
                f.wait(lambda: (f.root/(name+'.finish')).exists() and len((f.root/(name+'.finish')).read_text().splitlines()) == count, 'finish '+name)
                assert (f.root/(name+'.count')).read_bytes() == b'x'*count
                expected = '143' if name == 'signalled' else ('7' if name in ('never','failure') else '0')
                assert (f.root/(name+'.finish')).read_text().splitlines() == [expected]*count
                f.wait(lambda: not f.text(name,'pid') and not f.text(name,'super-pid'), 'PID cleanup '+name)
                f.reap()
            print('lifecycle: never/on-failure/always, limits, finish exit/signal policy', flush=True)
            # Native held service and explicit restart/down, no PATH needed.
            f.service('held', 'printf "%s" "$$" > "$SV_TEST_ROOT/held.started"\ntrap "exit 0" TERM\nwhile :; do read -t .05 -u 9 || :; done',
                      '# restart: never\n')
            # A private FIFO keeps read blocking without using a sleep loadable.
            os.mkfifo(f.root/'held.fifo')
            run = f.root/'services/held/run'
            run.write_text(run.read_text().replace('trap ', 'exec 9<> "$SV_TEST_ROOT/held.fifo"\ntrap '))
            f.up('held')
            f.wait(lambda: (f.root/'held.started').exists(), 'held start')
            old = (f.root/'held.started').read_text()
            f.run('up','held')
            assert (f.root/'held.started').read_text() == old
            f.run('signal','held','not-a-signal',rc=2)
            f.run('restart','held')
            f.wait(lambda: (f.root/'held.started').read_text() != old, 'held restart')
            f.pids.add(int(f.text('held','super-pid')))
            f.run('shutdown')
            f.wait(lambda: f.text('held','status') == 'down\n', 'shutdown')
            f.reap()
            print('lifecycle: idempotent up, explicit restart, private shutdown', flush=True)
            os.mkfifo(f.root/'ready.fifo')
            d=f.service('ready', 'exec 9<> "$SV_TEST_ROOT/ready.fifo"\ntrap "exit 0" TERM\n'
                        'while :; do read -t .05 -u 9 || :; done',
                        '# restart: never\n# readiness: ./check\n', 't\ns0\n')
            check=d/'check'
            check.write_text('#!'+f.binary+'\nprintf "probe\\n"\n')
            check.chmod(0o700)
            f.up('ready')
            f.wait(lambda: f.text('ready','status').startswith('ready pid='), 'ready probe')
            old=f.text('ready','pid')
            bundle=f.root/'services/ready-bundle'
            bundle.mkdir()
            (bundle/'type').write_text('bundle\n')
            (bundle/'contents').write_text('ready\n')
            f.run('restart','ready-bundle')
            assert f.text('ready','status').startswith('ready pid=')
            assert f.text('ready','pid') != old
            f.run('down','ready')
            f.wait(lambda: not f.text('ready','super-pid'), 'ready stop')
            assert unframe((f.root/'logs/ready').read_bytes()) == b'probe\nprobe\n'
            print('lifecycle: timestamped readiness probe and restart barrier',flush=True)
            # Failed log output must be reported, while the child still drains and exits.
            f.producer('failed', b'row\n'*10000)
            (f.root/'logs/failed').symlink_to('/dev/full')
            f.run('foreground','failed',rc=1)
            assert (f.root/'failed.receipt').exists()
            f.up('failed')
            f.wait(lambda: 'log-failed errno=' in f.text('failed','status'), 'supervised log error')
            f.wait(lambda: not f.text('failed','pid') and not f.text('failed','super-pid'), 'failed PID cleanup')
            f.producer('directfailed', b'row\n'*10000, timestamp=False)
            (f.root/'logs/directfailed').symlink_to('/dev/full')
            f.run('foreground','directfailed',rc=1)
            assert not (f.root/'directfailed.receipt').exists()
            # An open failure must not execute the service or leak its output.
            f.producer('noopen', b'nope')
            (f.root/'logs/noopen').mkdir()
            f.run('foreground','noopen',rc=1)
            assert not (f.root/'noopen.receipt').exists()
            f.producer('noopen-direct',b'nope',timestamp=False)
            (f.root/'logs/noopen-direct').mkdir()
            f.run('foreground','noopen-direct',rc=1)
            assert not (f.root/'noopen-direct.receipt').exists()
            if os.environ.get('SV_TEST_WRITE_SHIM'):
                f.producer('shortwrite', b'short\0record\n'*1000)
                saved_preload = f.env.get('LD_PRELOAD')
                f.env['LD_PRELOAD'] = os.environ['SV_TEST_WRITE_SHIM']
                f.env['SV_TEST_WRITE_TARGET'] = str(f.root/'logs/shortwrite')
                f.run('foreground','shortwrite')
                assert unframe((f.root/'logs/shortwrite').read_bytes()) == b'short\0record\n'*1000
                f.env.pop('SV_TEST_WRITE_TARGET')
                if saved_preload is None:
                    f.env.pop('LD_PRELOAD')
                else:
                    f.env['LD_PRELOAD'] = saved_preload
                print('capture: injected EINTR and seven-byte short writes',flush=True)
            print('capture: failed writes reported after draining child; failed opens prevent launch', flush=True)
            # Shutdown drains a large TERM-handler record and escalates an owned
            # TERM-ignoring child; both paths must remove live PID state.
            for name, handler in [('termflush','emit() or sys.exit(0)'), ('termonce','count()'), ('termdown','count()'), ('stubborn','None')]:
                f.service(name, 'exec '+sys.executable+' "$SV_TEST_ROOT/'+name+'.py"', '# restart: never\n'
                          + ('# stop-timeout: 1\n' if name == 'stubborn' else ''), 't\ns0\n')
                (f.root/(name+'.py')).write_text("import os, signal, sys, time\n"
                    "def count(): os.write(1,b'T\\n'); time.sleep(0.5); sys.exit(0)\n"
                    "def emit():\n"
                    " b=b'Q'*131072+b'\\n'\n"
                    " while b: b=b[os.write(1,b):]\n"
                    "signal.signal(signal.SIGTERM, lambda *a: "+handler+")\n"
                    "ready=os.environ['SV_TEST_ROOT']+'/"+name+".ready'\n"
                    "with open(ready+'.new','w') as file: file.write(str(os.getpid()))\n"
                    "os.rename(ready+'.new',ready)\n"
                    "while True: signal.pause()\n")
                saved_preload = f.env.get('LD_PRELOAD')
                if name == 'termonce' and os.environ.get('SV_TEST_WRITE_SHIM'):
                    f.env['LD_PRELOAD'] = os.environ['SV_TEST_WRITE_SHIM']
                    f.env['SV_TEST_SLOW_TERM'] = '1'
                f.up(name)
                f.env.pop('SV_TEST_SLOW_TERM', None)
                f.env.pop('LD_PRELOAD', None)
                if saved_preload is not None:
                    f.env['LD_PRELOAD'] = saved_preload
                f.wait(lambda: (f.root/(name+'.ready')).exists(), 'shutdown fixture '+name)
                supervisor=int(f.text(name,'super-pid'))
                child=int((f.root/(name+'.ready')).read_text())
                if name == 'termdown':
                    f.run('down',name)
                elif name != 'stubborn':
                    os.kill(supervisor, signal.SIGTERM)
                else:
                    old=(f.root/(name+'.ready')).read_text()
                    f.run('restart',name)
                    f.wait(lambda: (f.root/(name+'.ready')).read_text() != old, 'slow restart')
                    assert not Path('/proc',str(child)).exists(), 'old child survived restart'
                    child=int((f.root/(name+'.ready')).read_text())
                    f.run('down',name)
                f.wait(lambda: not f.text(name,'super-pid') and not f.text(name,'pid'), 'shutdown cleanup '+name)
                assert f.text(name,'status') == 'down\n'
                assert not Path('/proc',str(child)).exists(), 'child survived shutdown'
                if name == 'termflush':
                    assert unframe((f.root/'logs'/name).read_bytes()) == b'Q'*131072+b'\n'
                if name in ('termonce','termdown'):
                    assert unframe((f.root/'logs'/name).read_bytes()) == b'T\n', ('TERM came twice', name, (f.root/'logs'/name).read_bytes())
                f.reap()
            # Without a stop-timeout there is time to end; a start waits for that.
            f.service('slow', 'trap "read -t 4 < <(sleep 5); echo end >> \\"$SV_TEST_ROOT/slow.log\\"; exit 0" TERM\n'
                      'echo start >> "$SV_TEST_ROOT/slow.log"\nwhile :; do read -t .05 < <(:) || :; done')
            f.up('slow')
            f.wait(lambda: (f.root/'slow.log').exists(), 'slow service')
            f.run('down','slow')
            f.up('slow')
            f.wait(lambda: (f.root/'slow.log').read_text() == 'start\nend\nstart\n', 'start after a slow stop')
            f.run('down','slow')
            f.wait(lambda: not f.text('slow','super-pid'), 'slow stop')
            assert f.text('slow','last-exit') == 'success 0\n', f.text('slow','last-exit')
            # One supervisor and one instance, whatever comes at the same time.
            (f.root/'single.py').write_text("import os,signal,sys,time\n"
                "def say(x): os.write(f,x)\n"
                "f=os.open(os.environ['SV_TEST_ROOT']+'/single.log',os.O_WRONLY|os.O_APPEND|os.O_CREAT)\n"
                "signal.signal(signal.SIGTERM,lambda *a: (time.sleep(.3),say(b'-'),sys.exit(0)))\n"
                "say(b'+')\nwhile True: signal.pause()\n")
            f.service('single', 'exec '+sys.executable+' "$SV_TEST_ROOT/single.py"')
            log=f.root/'single.log'
            f.run(script='PATH=; for ((i=0;i<6;i++)); do sv up single & sv restart single & sv up single & done >/dev/null; wait')
            f.wait(lambda: log.exists() and log.read_bytes().endswith(b'+'), 'one instance')
            assert '++' not in log.read_text() and '--' not in log.read_text(), log.read_text()
            # A supervisor that is killed leaves its service; the next one ends that first.
            log.write_text('')
            f.kill(int(f.text('single','super-pid')))
            f.up('single')
            f.wait(lambda: log.read_text().endswith('+'), 'instance after a killed supervisor')
            assert log.read_text() == '-+', log.read_text()
            f.run('down','single')
            f.wait(lambda: not f.text('single','super-pid'), 'single stop')
            # The whole group counts, not just its first process: a script without exec,
            # and a worker that outlives a main process that failed.
            log.write_text('')
            f.service('single', sys.executable+' "$SV_TEST_ROOT/single.py"; :')
            f.up('single')
            f.wait(lambda: log.read_text() == '+', 'script without exec')
            f.run('restart','single')
            f.wait(lambda: log.read_text() == '+-+', 'restart without exec')
            f.run('down','single')
            f.wait(lambda: not f.text('single','super-pid'), 'single stop')
            assert log.read_text() == '+-+-', log.read_text()
            log.write_text('')
            f.service('single', sys.executable+' "$SV_TEST_ROOT/single.py" & '
                      'until [ -s "$SV_TEST_ROOT/single.log" ]; do read -t .05 < <(:); done; exit 1', '# restart-delay: 0\n')
            f.up('single')
            f.wait(lambda: log.read_text().startswith('+-+-'), 'worker of a failed service')
            f.run('down','single')
            f.wait(lambda: not f.text('single','super-pid'), 'single stop')
            assert '++' not in log.read_text() and log.read_text().endswith('-'), log.read_text()
            f.service('single', 'exec '+sys.executable+' "$SV_TEST_ROOT/single.py"')
            log.write_text('-+-')
            # Numbers that belong to a foreign process by now.
            foreign=subprocess.Popen([sys.executable,'-c','import time; time.sleep(60)'])
            try:
                for leaf, text in [('pid',foreign.pid),('super-pid',foreign.pid),('pid-start',1)]:
                    (f.root/'run/single'/leaf).write_text(str(text)+'\n')
                f.run('down','single')
                f.up('single')
                f.wait(lambda: log.read_text() == '-+-+', 'start beside a foreign process')
                f.run('down','single')
                f.wait(lambda: not f.text('single','super-pid'), 'single stop')
                assert foreign.poll() is None, 'a foreign process was ended'
            finally:
                foreign.kill()
                foreign.wait()
            # The lock is also there when the first numbers are free, and is no one else's.
            f.run(script='PATH=; sv up single <&-')
            pid=f.text('single','super-pid')
            f.pids.add(int(pid))
            f.wait(lambda: f.text('single','pid'), 'start with a closed input')
            f.up('single')
            assert f.text('single','super-pid') == pid, 'a second supervisor'
            assert (f.root/'run/single/lock').stat().st_mode & 0o777 == 0o600
            service=int(f.text('single','pid'))
            held={os.path.basename(os.readlink(x)) for x in Path(f'/proc/{service}/fd').iterdir() if os.path.islink(x)}
            assert not held & {'lock','log-lock'}, held
            f.run('down','single')
            f.wait(lambda: not f.text('single','super-pid'), 'single stop')
            # What is left when the supervisor and the first process are gone, and a main
            # process that the service has named itself.
            f.service('single', sys.executable+' "$SV_TEST_ROOT/single.py" & exec '+sys.executable+' -c "import time; time.sleep(60)"')
            log.write_text('')
            f.up('single')
            f.wait(lambda: log.read_text() == '+' and f.text('single','pid'), 'worker')
            for leaf in ('super-pid','pid'):
                f.kill(int(f.text('single',leaf)))
            f.up('single')
            f.wait(lambda: log.read_text() == '+-+', 'the worker left behind is ended first')
            f.run('down','single')
            f.wait(lambda: not f.text('single','super-pid'), 'single stop')
            (f.root/'main.py').write_text("import os,socket,runpy,time\n"
                "s=socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM); p=os.fork()\n"
                "if p:\n s.sendto(b'READY=1\\nMAINPID=%d'%p,'\\0'+os.environ['NOTIFY_SOCKET'][1:]); time.sleep(60)\n"
                "runpy.run_path(os.environ['SV_TEST_ROOT']+'/single.py')\n")
            f.service('mainpid', 'exec '+sys.executable+' "$SV_TEST_ROOT/main.py"', '# readiness: notify\n')
            log.write_text('')
            f.up('mainpid')
            f.wait(lambda: 'ready' in f.text('mainpid','status') and log.read_text() == '+', 'MAINPID')
            pid=int(f.text('mainpid','pid'))
            assert os.getpgid(pid) != pid and f.text('mainpid','pid-start').strip(), pid
            f.kill(int(f.text('mainpid','super-pid')))
            f.up('mainpid')
            f.wait(lambda: log.read_text() == '+-+', 'the main process left behind is ended first')
            f.run('down','mainpid')
            f.wait(lambda: not f.text('mainpid','super-pid'), 'mainpid stop')
            # A service that is stopped goes on, to end.
            f.service('single', 'exec '+sys.executable+' "$SV_TEST_ROOT/single.py"')
            log.write_text('')
            f.up('single')
            f.wait(lambda: log.read_text() == '+', 'single')
            os.kill(int(f.text('single','pid')), signal.SIGSTOP)
            f.run('down','single')
            f.wait(lambda: not f.text('single','super-pid'), 'end of a stopped service', timeout=8)
            assert log.read_text() == '+-', log.read_text()
            print('start: one supervisor and one instance; a service left behind is ended first',flush=True)
            # A log that takes nothing for a while: go on, say so, and restart as always.
            f.service('fulllog', 'echo one; until [ -e "$SV_TEST_ROOT/go" ]; do read -t .05 < <(:); done; echo two; '
                      'until [ -e "$SV_TEST_ROOT/end" ]; do read -t .05 < <(:); done; exit 1', '# restart-delay: 0\n', 't\n')
            limit=f.root/'logs/fulllog'
            limit.write_bytes(b'x'*4095+b'\n')
            f.run(script='PATH=; ulimit -f 4; trap "" XFSZ; sv up fulllog')
            f.pids.add(int(f.text('fulllog','super-pid')))
            f.wait(lambda: 'running' in f.text('fulllog','status'), 'full log')
            time.sleep(.3)
            assert limit.stat().st_size == 4096
            limit.write_bytes(b'')
            (f.root/'go').touch()
            f.wait(lambda: b'two' in limit.read_bytes(), 'log after room again')
            assert b'sv: up to 4 bytes of output are missing here' in limit.read_bytes(), limit.read_bytes()
            pid=f.text('fulllog','pid')
            (f.root/'end').touch()
            f.wait(lambda: f.text('fulllog','pid') not in ('',pid), 'restart after a log error')
            f.run('down','fulllog')
            f.wait(lambda: not f.text('fulllog','super-pid'), 'fulllog stop')
            print('log: goes on after a failed write, with a note, and the service is restarted',flush=True)
            # The log of a running service is turned over, and no line gets lost or comes twice.
            (f.root/'lines.py').write_text("import os,sys,time\nfor k in range(300):\n"
                " os.write(1,b''.join(b'%06d %s\\n'%(k*20+i,b'x'*90) for i in range(20)))\n time.sleep(.005)\n"
                "open(os.environ['SV_TEST_ROOT']+'/'+sys.argv[1]+'.done','w').close()\ntime.sleep(60)\n")
            for name, config in [('turned','s50000\nn16\n'),('turnedt','s50000\nn16\nt\n')]:
                f.service(name, 'exec '+sys.executable+' "$SV_TEST_ROOT/lines.py" '+name, '# restart: never\n', config)
                f.up(name)
            for name in ('turned','turnedt'):
                f.wait(lambda: (f.root/(name+'.done')).exists(), 'lines of '+name)
                time.sleep(.3)
                main=f.root/'logs'/name
                assert main.stat().st_size < 100000, (name, main.stat().st_size)
                f.run('down',name)
                f.wait(lambda: not f.text(name,'super-pid'), 'stop '+name)
                parts=[Path(str(main)+'.'+str(n)) for n in range(16,0,-1)]+[main]
                parts=[x for x in parts if x.exists()]
                data=b''.join(x.read_bytes() for x in parts)
                if name == 'turnedt':
                    data=unframe(data)
                assert len(parts) > 3, (name, parts)
                assert data == b''.join(b'%06d %s\n'%(k,b'x'*90) for k in range(6000)), (name, len(data))
                assert not list((f.root/'logs').glob(name+'.turn-*'))
            # Two instances with one log, and one beside a service that runs.
            f.service('both', 'exec '+sys.executable+' "$SV_TEST_ROOT/both.py"', '# restart: never\n', 's100000\nn16\n')
            (f.root/'both.py').write_text("import os,time\nfor k in range(500):\n"
                " os.write(1,b''.join(b'<%d %06d %s>\\n'%(os.getpid(),k*20+i,b'x'*60) for i in range(20)))\n time.sleep(.003)\n")
            f.run(script='PATH=; sv foreground both & sv foreground both & wait')
            parts=sorted((f.root/'logs').glob('both*'), key=lambda x: -int(x.suffix[1:] or 0))
            data=b''.join(x.read_bytes() for x in parts)
            seen=re.findall(rb'<(\d+) (\d+) x{60}>', data)
            assert len(seen) == len(set(seen)) == 20000 and len({a for a,_ in seen}) == 2, (len(seen), len(set(seen)))
            f.service('beside', '[ -n "$ONCE" ] || { trap "exit 0" TERM; while :; do echo line; read -t .02 < <(:); done; }',
                      '# restart: never\n', 's100000\nn4\n')
            f.up('beside')
            f.wait(lambda: f.text('beside','pid') and (f.root/'logs/beside').exists(), 'beside')
            with (f.root/'logs/beside').open('ab') as extra:
                extra.write((b'x'*99+b'\n')*1200)
            f.run(script='PATH=; ONCE=1 sv foreground beside')
            assert os.path.samefile(f'/proc/{int(f.text("beside","pid"))}/fd/1', f.root/'logs/beside'), 'the log went away from the service'
            f.run('down','beside')
            f.wait(lambda: not f.text('beside','super-pid'), 'beside stop')
            print('rotation: while the service runs, every line once and in order',flush=True)
            for value, good in [('1min 30s',True),('infinity',True),('500ms',True),('soon',False),('5 miles',False),('',False)]:
                f.service('value', 'exit 0', '# restart: never\n# stop-timeout: '+value+'\n')
                f.run('up','value')
                f.wait(lambda: not f.text('value','super-pid') and f.text('value','status') != 'starting\n', 'value '+value)
                assert (f.text('value','status') == 'exited rc=0\n') == good, (value, f.text('value','status'))
            print('shutdown: stop-timeout, and time to end without one',flush=True)
            # A stop holds, also right after the start and in the pause before the next one.
            for n in range(8):
                f.service('brief'+str(n), 'while :; do read -t .05 < <(:) || :; done')
                f.run('up','brief'+str(n))
                if f.text('brief'+str(n),'super-pid'):
                    f.pids.add(int(f.text('brief'+str(n),'super-pid')))
                f.run('down','brief'+str(n))
            for n in range(8):
                f.wait(lambda: f.text('brief'+str(n),'status') == 'down\n' and
                       not f.text('brief'+str(n),'super-pid'), 'stop right after start')
            f.service('failing', 'echo x >> "$SV_TEST_ROOT/failing.starts"; exit 1', '# restart-delay: 3\n')
            f.up('failing')
            f.wait(lambda: f.text('failing','status') == 'exited rc=1\n', 'pause before a restart')
            f.run('down','failing')
            f.wait(lambda: not f.text('failing','super-pid'), 'stop in the pause', timeout=2)
            assert (f.root/'failing.starts').read_text() == 'x\n', 'started again after the stop'
            print('shutdown: holds right after a start and in the pause before a restart',flush=True)
            print('shutdown: sends TERM once, drains its output, escalates ignored TERM and cleans PID state',flush=True)
            f.reap()
            subroot=f.root/'ordered'
            subroot.mkdir()
            ordered=Fixture(f.binary,subroot)
            try:
                for name, directives in [('base',''),('app','# requires: base\n'),('disabled','')]:
                    os.mkfifo(ordered.root/(name+'.fifo'))
                    d=ordered.service(name, 'exec 9<> "$SV_TEST_ROOT/'+name+'.fifo"\n'
                        'trap "exit 0" TERM\nwhile :; do read -t .05 -u 9 || :; done',
                        '# restart: never\n'+directives)
                    finish=d/'finish'
                    finish.write_text('#!'+f.binary+'\nprintf "%s\\n" "$SV_NAME" >> "$SV_TEST_ROOT/order"\n')
                    finish.chmod(0o700)
                (ordered.root/'services/disabled/disabled').touch()
                ordered.run('boot')
                ordered.wait(lambda: 'running' in ordered.text('app','status'), 'ordered boot')
                assert not ordered.text('disabled','super-pid')
                ordered.run('shutdown')
                assert (ordered.root/'order').read_text().splitlines() == ['app','base']
                assert not list((ordered.root/'run').glob('*/pid'))
                assert not list((ordered.root/'run').glob('*/super-pid'))
                ordered.reap()
                print('lifecycle: dependency boot, disabled skip and reverse shutdown/finish order',flush=True)
            finally:
                ordered.cleanup()
        finally:
            f.cleanup()
    print('sol-sv: all checks passed')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('binary')
    checks(p.parse_args().binary)
