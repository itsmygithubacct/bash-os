#!/bin/bash
# r77-a3-012: logname reports the login user of a session without a
# terminal from the root-owned per-session record bash-os sshd writes
# (/var/run/bash-os-login/SID), not from LOGNAME or USER.
#
# Runs in a private user, mount and pid namespace (unshare --map-auto -r):
# namespace root owns a private tmpfs over /var/run, so the root-owned
# record can be made without privileges and nothing on the host changes.
# Namespace uid 0 is the invoking user, so /proc/self/loginuid reads as
# root there; a record for another user must win over it, and a record
# that fails a check must fall back to it. Part 2 runs a private sshd on
# 127.0.0.1 in the namespace and logs in as the invoking user's name.
set -u
bash=${1:?built bash}
export LC_ALL=C
for tool in unshare ssh-keygen ssh python3 setsid; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done
if ! unshare --map-auto -r -m -p -f --mount-proc true 2>/dev/null; then
  echo 'SKIP: no unprivileged user namespace with subordinate ids (unshare --map-auto)'
  exit 0
fi
d=$(mktemp -d /tmp/r77-a3-012.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
chmod 755 "$d"; mkdir -m 755 "$d/bin"
cp "$bash" "$d/bin/bash" && chmod 755 "$d/bin/bash"
me=$(id -un)
# Namespace uid 1000 (a subordinate id) carries the invoking user's name only
# when that user is uid 1000; ask passwd inside instead of assuming.
unshare --map-auto -r -m -p -f --kill-child --mount-proc \
  python3 - "$d" "$me" << 'PY'
import os, pwd, select, shutil, signal, socket, subprocess, sys, time

d, host_user = sys.argv[1], sys.argv[2]
B = os.path.join(d, 'bin', 'bash')
subprocess.run(['mount', '-t', 'tmpfs', '-o', 'mode=0755', 'r77', '/var/run'], check=True)
rec = '/var/run/bash-os-login'
os.mkdir(rec, 0o755)
os.chmod(rec, 0o755)
bad = []

def run_session(body, env=None):
    """bash -c BODY as the leader of a new session; $W writes a record."""
    e = dict(os.environ, LC_ALL='C')
    if env:
        e.update(env)
    cp = subprocess.run(['setsid', '-w', B, '--noprofile', '--norc', '-c', body],
                        env=e, capture_output=True, text=True, timeout=20)
    return cp.returncode, cp.stdout.strip(), cp.stderr.strip()

def write_rec(uid, delta=0, mode='644'):
    return ('read -r -a f < /proc/$$/stat; '
            'echo "uid=%d start=$((f[21] + %d))" > %s/$$; chmod %s %s/$$; '
            % (uid, delta, rec, mode, rec))

daemon = pwd.getpwuid(1).pw_name
rc, base, err = run_session('logname')
print('no record: rc=%s out=[%s] err=[%s]' % (rc, base, err))
if base == daemon:
    bad.append('baseline already names uid 1')

cases = [
    ('valid record', write_rec(1) + 'logname', None, daemon),
    ('LOGNAME and USER ignored', write_rec(1) + 'logname', {'LOGNAME': 'claimed', 'USER': 'claimed'}, daemon),
    ('subshell and pipeline in the session', write_rec(1) + '(logname) | cat', None, daemon),
    ('stale start time', write_rec(1, 1) + 'logname', None, base),
    ('oversize uid', write_rec(4294967297) + 'logname', None, base),
    ('trailing text', write_rec(1) + 'echo extra >> %s/$$; logname' % rec, None, base),
    ('embedded NUL', write_rec(1) + r"printf '\0' >> %s/$$; logname" % rec, None, base),
    ('fifo record', 'rm -f %s/$$; mkfifo %s/$$; logname' % (rec, rec), None, base),
    ('record writable by others', write_rec(1, 0, '666') + 'logname', None, base),
    ('record not owned by root', write_rec(1) + 'chown 1000 %s/$$; logname' % rec, None, base),
    ('symlinked record', 'ln -s /etc/hostname %s/$$; logname' % rec, None, base),
    ('record for another session', write_rec(1) + 'setsid -w %s -c logname' % B, None, base),
]
for label, body, env, want in cases:
    rc, out, err = run_session(body, env)
    print('%s: rc=%s out=[%s]' % (label, rc, out))
    if out != want:
        bad.append('%s: got [%s], want [%s]' % (label, out, want))
for f in os.listdir(rec):
    os.unlink(os.path.join(rec, f))

os.chmod(rec, 0o777)
rc, out, err = run_session(write_rec(1) + 'logname')
print('directory writable by others: out=[%s]' % out)
if out != base:
    bad.append('world-writable directory trusted')
for f in os.listdir(rec):
    os.unlink(os.path.join(rec, f))
os.rmdir(rec)

# Part 2: sshd as namespace root writes the record for the session.
keygen, ssh = shutil.which('ssh-keygen'), shutil.which('ssh')
hostkey, client = os.path.join(d, 'host'), os.path.join(d, 'client')
for path in (hostkey, client):
    subprocess.run([keygen, '-q', '-t', 'ed25519', '-N', '', '-f', path], check=True, timeout=30)
os.chmod(client + '.pub', 0o644)
with socket.socket() as reserve:
    reserve.bind(('127.0.0.1', 0))
    port = str(reserve.getsockname()[1])
try:
    target = pwd.getpwnam(host_user)
except KeyError:
    target = None
if target is None or target.pw_uid == 0 or not os.access(target.pw_shell, os.X_OK):
    print('SKIP part 2: no usable passwd entry for %s' % host_user)
else:
    # StrictModes walks from a key file outside the home up to /, and /tmp's
    # host owner is unmapped here, so the key file goes in the home: a
    # private tmpfs over it, seen only inside this namespace.
    subprocess.run(['mount', '-t', 'tmpfs', '-o', 'mode=0755', 'r77', target.pw_dir], check=True)
    ak = os.path.join(target.pw_dir, 'r77-authorized-keys')
    shutil.copyfile(client + '.pub', ak)
    os.chmod(ak, 0o644)
    env = dict(os.environ, LC_ALL='C', BASHSSHD_RUN_DIR=os.path.join(d, 'run'),
               BASHSSHD_AUTHORIZED_KEYS=ak)
    srv = subprocess.Popen([B, '--noprofile', '--norc', '-c',
                            'sshd run --encrypted --max-conn 2 -a 127.0.0.1 -p "$1" -k "$2"',
                            '_', port, hostkey], env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                           start_new_session=True)
    try:
        got = bytearray()
        deadline = time.monotonic() + 10
        while b'listening' not in got:
            if time.monotonic() > deadline or srv.poll() is not None:
                print('server did not listen: ' + got.decode('utf-8', 'replace'))
                sys.exit(1)
            if select.select([srv.stderr], [], [], 0.1)[0]:
                got.extend(os.read(srv.stderr.fileno(), 4096))
        remote = ("%s --noprofile --norc -c 'echo \"LOGNAME_OUT=$(logname 2>&1)\"; "
                  "read -r -a f < /proc/$$/stat; "
                  "echo \"REC=$(cat %s/${f[5]} 2>&1) leader_start=${f[21]} SID=${f[5]}\"'" % (B, rec))
        sids = {}
        for mode, flags in (('command', ['-T']), ('pty', ['-tt'])):
            cp = subprocess.run([ssh, '-F', '/dev/null', '-p', port, '-i', client] + flags +
                                ['-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
                                 '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
                                 '-o', 'StrictHostKeyChecking=accept-new',
                                 '-o', 'UserKnownHostsFile=' + os.path.join(d, 'known'),
                                 '-o', 'GlobalKnownHostsFile=/dev/null',
                                 host_user + '@127.0.0.1', remote],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
            text = cp.stdout.decode('utf-8', 'replace').replace('\r', '')
            print('sshd %s session (as %s, uid %d in the namespace): %s' %
                  (mode, host_user, target.pw_uid, text.strip().replace('\n', ' | ')))
            if cp.stderr:
                print('ssh-stderr: ' + cp.stderr.decode('utf-8', 'replace').strip())
            if 'LOGNAME_OUT=%s\n' % host_user not in text:
                bad.append('sshd %s session: logname is not %s' % (mode, host_user))
            if 'REC=uid=%d start=' % target.pw_uid not in text:
                bad.append('sshd %s session: no record for the session' % mode)
            sids[mode] = text.rpartition('SID=')[2].split()[0] if 'SID=' in text else ''
        # The pty session pruned the command session's record (its leader is gone).
        if not sids['command'] or os.path.exists(os.path.join(rec, sids['command'])):
            bad.append('record of an ended session was not pruned')
        st = os.stat(rec) if os.path.isdir(rec) else None
        if st is None or st.st_uid != 0 or st.st_mode & 0o022:
            bad.append('record directory is not root-owned 0755')
    finally:
        if srv.poll() is None:
            os.killpg(srv.pid, signal.SIGTERM)
            try:
                srv.wait(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(srv.pid, signal.SIGKILL)
                srv.wait(timeout=3)
if bad:
    print('fail: ' + '; '.join(bad))
    sys.exit(1)
print('ok: logname follows the session record and rejects records that fail a check')
PY
