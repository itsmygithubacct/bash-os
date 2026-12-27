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
timeout 600 unshare --mount --uts --propagation private python3 - <<'PY'
import os, pty, select, subprocess, time, termios

def command(candidate, args):
    if candidate:
        return ['/root/bash','--noprofile','--norc','-c','login "$@"','test',*args]
    return ['/bin/login',*args]

def session(candidate, args, replies=(), env=None, elapsed=None, prepare=None, retry=None, fault=None):
    pid, fd = pty.fork()
    if not pid:
        cmd = command(candidate,args)
        if fault:
            cmd = ["/usr/bin/strace","-qq","-f","-o","/dev/null","-e","inject=flock:error="+fault,*cmd]
        if prepare: prepare()
        os.execve(cmd[0],cmd if candidate else ["login",*args],dict(TERM='vt100',HOME='/',EXAMPLE='kept',LANG='C',**(env or {})))
    result = b''
    pending = list(replies)
    retries = 0
    deadline = time.monotonic()+(70 if retry else 35)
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
        if retry and not pending and result.endswith(b"login: "):
            retries += 1
            assert retries <= 6
            pending.extend([(b"login: ",retry.encode()),bad])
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

# All mounts, hostname changes and replacement account files are private
# to this test. Each verifier gets its native encoding of the same password.
import errno, resource, shutil, socket, tempfile

def run(*args):
    subprocess.run(args,check=True)

scratch = Path(tempfile.mkdtemp(dir='/srv/fixture'))
shutil.copytree('/etc',scratch/'etc',symlinks=True)
run('mount','--bind',scratch/'etc','/etc')
defs = Path('/etc/login.defs')
normal = ''.join(line for line in defs.read_text().splitlines(True)
                 if not line.startswith(('LOGIN_RETRIES','FAIL_DELAY')))
normal += '\nLOGIN_RETRIES 1\nFAIL_DELAY 0\n'
defs.write_text(normal)
passwd = Path('/etc/passwd')
accounts = passwd.read_text()
def account(user, home='/srv/fixture/loginfixture', shell='/usr/bin/env'):
    lines = accounts.splitlines()
    for i,line in enumerate(lines):
        if line.startswith(user+':'):
            lines[i] = ':'.join(line.split(':')[:5]+[home,shell])
    passwd.write_text('\n'.join(lines)+'\n')

refhash = subprocess.check_output(['openssl','passwd','-6','-stdin'],input=secret+b'\n')
def password(candidate, prefix=''):
    encoded = (phc if candidate else refhash).decode().strip()
    Path('/etc/shadow').write_text(prefix+''.join(
        f'{name}:{encoded}:19000:0:99999:7:::\n' for name in ('root','loginfixture')))

good = (b'Password: ',secret)
warning = b'login: cannot update login failure record: '
files = [Path(p) for p in ('/run/utmp','/var/log/wtmp','/var/log/lastlog')]
def accounting():
    return [p.read_bytes() if p.exists() else None for p in files]

def compare(label, user='loginfixture', store=None, prepare=None, prefix='', message=None,
            no_shell=False, prompt=False):
    before = accounting()
    for c in (False,True):
        password(c,prefix)
        env = dict(BPW_LOCK_DIR=str(store)) if c and store else {}
        args = [] if prompt else [user]
        initial = [(b'login: ',user.encode())] if prompt else []
        for answer in (good,bad):
            rc,out = session(c,args,initial+[answer],env,prepare=prepare,
                             retry=user if answer == bad else None)
            assert secret not in out
            assert accounting() == before, (label,c,'accounting changed')
            assert out.count(warning) == int(bool(c and store and answer == good)), (label,c,rc,out)
            if answer == good:
                assert rc == 0 and ((b'USER='+user.encode()+b'\n' in out) != no_shell), (label,c,rc,out)
                if message: assert message in out, (label,c,out)
            else:
                assert b'USER=' not in out and b'no shell:' not in out, (label,c,rc,out)
                # A mounted failure record or zero file size limit can
                # prevent even the failed-attempt write.
                silent = c and (label == 'reset failure' or label == ('limit',resource.RLIMIT_FSIZE,0))
                assert b'Login incorrect' in out or (silent and (rc,out) == (1,b'Password: \n')), (label,c,rc,out)
    print('ok Debian and builtin',label,flush=True)

run('mount','-t','tmpfs','-o','size=256k,nr_inodes=48','tmpfs','/var')
files[0].unlink(missing_ok=True)
store = Path('/var/state/login')
compare('missing directories',store=store)
account('root')
compare('root, missing directories','root',store)
passwd.write_text(accounts)
# Capture the actual datagram without depending on journal timing.
password(True)
with socket.socket(socket.AF_UNIX,socket.SOCK_DGRAM) as log:
    log.bind(str(scratch/'log'))
    log.settimeout(2)
    run('mount','--bind',scratch/'log','/dev/log')
    rc,out = session(True,['loginfixture'],[good],dict(BPW_LOCK_DIR=str(store)))
    assert rc == 0 and out.count(warning) == 1
    assert b'cannot update login failure record for uid '+uid.encode() in log.recv(4096)
    run('umount',os.path.realpath('/dev/log'))
with open(node,'xb'):
    try:
        rc,out = session(True,['loginfixture'],[good],dict(BPW_LOCK_DIR=str(store)))
        assert rc == 1 and b'USER=' not in out and warning not in out
    finally:
        os.unlink(node)
print('ok syslog and strict authority route',flush=True)
# Exercise the two errors that tmpfs cannot produce on demand.
for fault in ('EDQUOT','EIO'):
    for answer in (good,bad):
        rc,out = session(True,['loginfixture'],[answer],fault=fault)
        if answer == good:
            assert rc == 0 and b'USER=loginfixture\n' in out and out.count(warning) == 1, out
        else:
            assert (rc,out) == expected
print('ok injected quota and I/O failures',flush=True)
Path('/var/run').symlink_to('/run')
Path('/var/log').mkdir()
compare('absent accounting files')
for p in files: p.touch()
compare('empty accounting files')
for p in files: p.write_bytes(b'bad')
compare('short accounting files')
store.parent.touch()
compare('non-directory',store=store)
store.parent.unlink()
store.mkdir(mode=0o700,parents=True)
entry = store/('fail.'+uid)
now = int(time.time())
def failure(until):
    entry.write_text(f'COUNT=5\nLAST={now}\nLOCKED_UNTIL={until}\n')
    entry.chmod(0o600)

failure(now+600)
run('mount','-o','remount,ro','/var')
password(True)
broken = dict(BPW_LOCK_DIR=str(store))
assert session(True,['loginfixture'],[good],broken) == expected
run('mount','-o','remount,rw','/var')
failure(0)
run('mount','-o','remount,ro','/var')
compare('read-only',store=store)
account('root')
compare('root, read-only','root',store)
passwd.write_text(accounts)
run('mount','-o','remount,rw','/var')
# A mounted record can be opened under the guard but unlink returns EBUSY.
run('mount','--bind',entry,entry)
compare('reset failure',store=store)
run('umount',entry)
entry.unlink()
for unsafe in ('mode','owner'):
    if unsafe == 'mode': store.chmod(0o755)
    else: os.chown(store,int(uid),0)
    account('root')
    compare('local root, unsafe '+unsafe,'root',store)
    for args in (['loginfixture'],['-h','127.0.0.1','root']):
        assert session(True,args,[good],broken) == expected
    os.chown(store,0,0)
    store.chmod(0o700)
passwd.write_text(accounts)

try:
    Path('/var/fill').write_bytes(bytes(512*1024))
except OSError as e:
    assert e.errno == errno.ENOSPC
assert os.statvfs('/var').f_bavail == 0
# The guard exists but recording a failed attempt runs out of blocks.
defs.write_text(normal.replace('LOGIN_RETRIES 1','LOGIN_RETRIES 2'))
rc,out = session(True,['loginfixture'],[bad,(b'login: ',b'loginfixture'),good],broken)
assert rc == 0 and b'USER=loginfixture\n' in out and out.count(warning) == 1, out
defs.write_text(normal)
(store/('.guard.'+uid)).unlink()
while os.statvfs('/var').f_favail:
    (store/str(os.statvfs('/var').f_favail)).touch()
compare('full filesystem',store=store)
account('root')
compare('root, full filesystem','root',store)
passwd.write_text(accounts)
run('umount','/var')

defs.unlink()
compare('missing login.defs')
defs.write_text('LOGIN_RETRIES garbage\nFAIL_DELAY invalid\n')
compare('damaged login.defs')
defs.unlink()
defs.symlink_to('login.defs')
compare('unreadable login.defs')
defs.unlink()
defs.write_text(normal)
compare('unusual shadow prefix',prefix='unexpected line\n')
account('loginfixture','/srv/fixture/gone')
compare('missing home',message=b'Logging in with home = "/".')
account('loginfixture',shell='/srv/fixture/gone')
compare('missing shell',message=b'login -- loginfixture: no shell: No such file or directory\n',no_shell=True)
account('root')
Path('/etc/nologin').write_text('maintenance\n')
compare('root maintenance','root')
Path('/etc/nologin').unlink()
passwd.write_text(accounts)
socket.sethostname(b'')
assert not socket.gethostname()
compare('empty hostname',prompt=True)
for limit,n in [(resource.RLIMIT_NOFILE,8),(resource.RLIMIT_MEMLOCK,0),(resource.RLIMIT_FSIZE,0)]:
    compare(('limit',limit,n),prepare=lambda: resource.setrlimit(limit,(n,n)))

def hide_pts():
    os.unshare(os.CLONE_NEWNS)
    run('mount','-t','tmpfs','tmpfs','/dev/pts')
for c in (False,True):
    assert session(c,['loginfixture'],prepare=hide_pts) == (1,b'')
print('ok hidden pts',flush=True)

policy.write_text('version 2\nauth required deny file=/etc/login.defs\n')
times = [denied(user,good) for user in ('loginfixture','absentfixture')]
assert min(times) > median(real)*.5, times
policy.unlink()
print('ok auth policy dummy work (ms)',times,flush=True)
run('umount','/etc')
shutil.rmtree(scratch)
PY
