#!/bin/bash
# Disposable bash-os test VM only. Run with vm put out/bash tests/login-vm.sh
# then vm sh 'bash login-vm.sh'. Creates an account and changes login.defs.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(< /sys/block/sda/size) == 1048576 && $(< /sys/block/sdb/size) == 1048576 &&
   $EUID == 0 && -x /root/bash ]] || { echo 'test VM required' >&2; exit 1; }
ulimit -v 4000000 -t 60
mkdir -p /srv/fixture
useradd -m -d /srv/fixture/loginfixture -s /usr/bin/env loginfixture
touch /srv/fixture/loginfixture/.hushlogin /var/mail/loginfixture
chown loginfixture /var/mail/loginfixture
cp /etc/login.defs /root/login.defs.saved
trap 'cp /root/login.defs.saved /etc/login.defs; userdel -r loginfixture' EXIT
sed -i 's/^LOGIN_RETRIES.*/LOGIN_RETRIES  2/;s/^LOGIN_TIMEOUT.*/LOGIN_TIMEOUT  60/' /etc/login.defs
timeout 300 python3 - <<'PY'
import os, pty, select, subprocess, time, termios

def command(candidate, args):
    if candidate:
        return ['/root/bash','--noprofile','--norc','-c','login "$@"','test',*args]
    return ['/bin/login',*args]

def session(candidate, args, replies=(), env=None, elapsed=None):
    pid, fd = pty.fork()
    if not pid:
        cmd = command(candidate,args)
        os.execve(cmd[0],cmd,dict(TERM='vt100',HOME='/',EXAMPLE='kept',LANG='C',**(env or {})))
    result = b''
    pending = list(replies)
    deadline = time.monotonic()+35
    while True:
        assert time.monotonic() < deadline, (args,result)
        if not select.select([fd],[],[],1)[0]: continue
        try: data = os.read(fd,4096)
        except OSError:
            # login may hang up and reopen the tty during initialization.
            if os.waitid(os.P_PID,pid,os.WEXITED|os.WNOHANG|os.WNOWAIT): break
            time.sleep(.02)
            continue
        if not data: break
        result += data
        if elapsed is not None and b'Login incorrect' in result and not elapsed:
            elapsed.append((time.monotonic_ns()-started)/1e6)
        if pending and result.endswith(pending[0][0]):
            prompt, answer = pending.pop(0)
            if prompt == b'Password: ':
                assert not termios.tcgetattr(fd)[3] & termios.ECHO
            started = time.monotonic_ns()
            os.write(fd,answer+b'\n')
    os.close(fd)
    status = os.waitstatus_to_exitcode(os.waitpid(pid,0)[1])
    assert not pending and b'wrong-pass' not in result, (args,status,result)
    return status,result.replace(b'\r',b'')

bad = (b'Password: ',b'wrong-pass')
name = (b'login: ',b'absentfixture')
for args, replies in [
    ([],[name,bad,name,bad]),
    (['-H'],[name,bad,name,bad]),
    (['-H'],[(b'login: ',b''),bad,name,bad]),
    ([''],[bad,name,bad]),
    (['lookup','ignored'],[bad,name,bad]),
    (['--','become'],[bad,name,bad]),
    (['loginfixture'],[bad,name,bad]),
    (['-f'],[]), (['-f','absentfixture'],[]),
    (['-f','loginfixture','ignored'],[]),
    (['-h','127.0.0.1','-Hf','loginfixture'],[]),
    (['-pf','loginfixture'],[])]:
    ref, got = [session(c,args,replies) for c in (False,True)]
    if '-pf' in args:
        def fields(pair):
            status, data = pair
            env = dict(x.split(b'=',1) for x in data.splitlines() if b'=' in x)
            return status, [env[k] for k in b'HOME LOGNAME USER SHELL MAIL PATH EXAMPLE TERM LANG'.split()]
        assert fields(ref) == fields(got), (ref,got)
    else:
        assert ref == got, (args,ref,got)
    if args == ['loginfixture']:
        uid = subprocess.check_output(['id','-u','loginfixture']).strip().decode()
        with open('/run/login/fail.'+uid) as record:
            assert 'COUNT=1\n' in record.readlines()
    print('ok',args,flush=True)

for args in [[],['lookup'],['-f','loginfixture'],['--','-V']]:
    for c in (False,True):
        p=subprocess.run(command(c,args),input=b'ignored\n',capture_output=True,timeout=12)
        assert (p.returncode,p.stdout,p.stderr)==(1,b'',b''), (args,p)
    print('ok pipe',args,flush=True)

# A missing identity device permits the direct route. An unusable one
# must never lead to a preauthenticated session.
node = '/dev/bashos-auth-v2'
with open(node, 'xb'):
    try:
        rc, data = session(True,['-f','loginfixture'])
        assert rc == 1 and b'USER=' not in data
    finally:
        os.unlink(node)
print('ok authority refusal',flush=True)

# An actual bash-os password and session, using the guest's Argon2 utility.
secret = os.urandom(16).hex().encode()
phc = subprocess.check_output(['argon2','somesalt','-id','-t','1','-k','1024','-p','1','-e'],input=secret)
subprocess.run(['chpasswd','-e'],input=b'loginfixture:'+phc,check=True)
status, data = session(True,['loginfixture'],[(b'Password: ',secret)])
assert status == 0 and b'USER=loginfixture\n' in data and secret not in data, data
uid = subprocess.check_output(['id','-u','loginfixture']).strip().decode()
assert not os.path.exists('/run/login/fail.'+uid)
print('ok password and failure reset')

# Keep every measured attempt below lockout. Time from submitting the
# password to the final message, excluding process startup and PTY teardown.
from pathlib import Path
from statistics import median
import random
with open('/etc/login.defs','a') as f:
    f.write('\nLOGIN_RETRIES 1\nFAIL_DELAY 0\n')
policy = Path('/root/login-timing.policy')
policy.write_text('version 2\nauth required lockout max=32 window=600 duration=900\n')
config = dict(BASHAUTH_LOGIN_POLICY=str(policy), BASHLOGIN_POLICY_CHAIN='1')
phc = subprocess.check_output(['argon2','0123456789abcdef','-id','-t','2','-k','19456',
                               '-p','1','-l','32','-e'],input=secret)
subprocess.run(['chpasswd','-e'],input=b'loginfixture:'+phc,check=True)
record = Path('/run/login/fail.'+uid)
status, data = session(True,['loginfixture'],[(b'Password: ',secret)],env=config)
assert status == 0 and b'USER=loginfixture\n' in data and secret not in data
assert not record.exists()
expected = (0,b'Password: \n\nLogin incorrect\n')
def denied(user, answer=bad):
    elapsed = []
    result = session(True,[user],[answer],env=config,elapsed=elapsed)
    assert result == expected, (user,result)
    assert len(elapsed) == 1
    return elapsed[0]

real, unknown = [], []
order = [0,1]*15
random.Random(417).shuffle(order)
for first in order:
    for i in (first,1-first):
        (real,unknown)[i].append(denied(('loginfixture','absentfixture')[i]))
assert 'COUNT=30' in record.read_text().splitlines()
# Fraction of pairs where the real account took longer, counting ties
# as half. A one-sided timing gap in either direction moves it away from .5.
rank = sum((a>b)+0.5*(a==b) for a in real for b in unknown)/900
print('30 each, FAIL_DELAY 0: medians real %.2f ms, unknown %.2f ms, rank %.3f' %
      (median(real),median(unknown),rank),flush=True)
assert 0.30 < rank < 0.70 and 0.8 < median(real)/median(unknown) < 1.25

# Empty input, an unsupported hash, a live lockout and a disabled password
# must all look like a miss. The live lock must not change on another try.
extra = [denied('loginfixture',(b'Password: ',b''))]
subprocess.run(['chpasswd','-e'],input=b'loginfixture:malformed\n',check=True)
extra.append(denied('loginfixture'))
saved = record.read_bytes()
assert b'COUNT=32\n' in saved and b'LOCKED_UNTIL=0\n' not in saved
subprocess.run(['chpasswd','-e'],input=b'loginfixture:'+phc,check=True)
extra.append(denied('loginfixture',(b'Password: ',secret)))
assert record.read_bytes() == saved
record.unlink()
subprocess.run(['passwd','-l','loginfixture'],check=True,stdout=subprocess.DEVNULL)
extra.append(denied('loginfixture',(b'Password: ',secret)))
record.unlink()
assert min(extra) > median(real)*.5, extra
print('ok empty, malformed, locked, disabled (ms)', [round(t,2) for t in extra])
policy.unlink()
PY
