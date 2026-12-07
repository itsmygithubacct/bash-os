#!/bin/bash
# r93-a3-002: a command run over sshd must be able to reopen its own
# standard streams through /dev/stdout, /dev/stderr, /dev/stdin and
# /dev/fd/N. The session's pipes belong to the logged-in user, and an
# allocated pty is given to the user (group tty, mode 0620) for the session.
#
# Runs in a private user, mount and pid namespace (unshare --map-auto -r):
# namespace root runs a private sshd on 127.0.0.1, and the login is the
# invoking user's name, which is a subordinate (non-root) uid there, so the
# privilege drop is real inside the namespace and nothing on the host
# changes. Three paths are covered: a command session without a pty (the
# streamed pipes), the same with agent forwarding (input collected into a
# file first, output pipes), and a pty session.
set -u
bash=${1:?built bash}
export LC_ALL=C
for tool in unshare ssh-keygen ssh ssh-agent python3 stat; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done
if ! unshare --map-auto -r -m -p -f --mount-proc true 2>/dev/null; then
  echo 'SKIP: no unprivileged user namespace with subordinate ids (unshare --map-auto)'
  exit 0
fi
d=$(mktemp -d /tmp/r93-a3-002.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
chmod 755 "$d"; mkdir -m 755 "$d/bin"
cp "$bash" "$d/bin/bash" && chmod 755 "$d/bin/bash"
me=$(id -un)
unshare --map-auto -r -m -p -f --kill-child --mount-proc \
  python3 - "$d" "$me" "$(command -v stat)" << 'PY'
import grp, os, pwd, select, shutil, signal, socket, subprocess, sys, time

d, host_user, stat_bin = sys.argv[1], sys.argv[2], sys.argv[3]
B = os.path.join(d, 'bin', 'bash')
bad = []
keygen, ssh, agent = shutil.which('ssh-keygen'), shutil.which('ssh'), shutil.which('ssh-agent')
try:
    target = pwd.getpwnam(host_user)
except KeyError:
    target = None
if target is None or target.pw_uid == 0 or not os.access(target.pw_shell, os.X_OK):
    print('SKIP: no usable passwd entry for %s' % host_user)
    sys.exit(0)
try:
    tty_gid = grp.getgrnam('tty').gr_gid
    want_tty = '%d:%d:620' % (target.pw_uid, tty_gid)
except KeyError:
    tty_gid = None
    want_tty = '%d:%d:600' % (target.pw_uid, target.pw_gid)

hostkey, client = os.path.join(d, 'host'), os.path.join(d, 'client')
for path in (hostkey, client):
    subprocess.run([keygen, '-q', '-t', 'ed25519', '-N', '', '-f', path], check=True, timeout=30)
os.chmod(client + '.pub', 0o644)
with socket.socket() as reserve:
    reserve.bind(('127.0.0.1', 0))
    port = str(reserve.getsockname()[1])
# StrictModes walks from the key file up to /; /tmp's host owner is unmapped
# here, so the key goes in a private tmpfs over the home, seen only here.
subprocess.run(['mount', '-t', 'tmpfs', '-o', 'mode=0755', 'r93', target.pw_dir], check=True)
# The host's devpts nodes carry the host tty group, which is not mapped here,
# so namespace root could not give one away; a devpts instance of this
# namespace (its own ptmx, group tty) stands in for the guest's.
pts_opts = 'newinstance,ptmxmode=0666,mode=0620'
if tty_gid is not None:
    pts_opts += ',gid=%d' % tty_gid
subprocess.run(['mount', '-t', 'devpts', '-o', pts_opts, 'r93', '/dev/pts'], check=True)
subprocess.run(['mount', '--bind', '/dev/pts/ptmx', '/dev/ptmx'], check=True)
ak = os.path.join(target.pw_dir, 'r93-authorized-keys')
shutil.copyfile(client + '.pub', ak)
os.chmod(ak, 0o644)
env = dict(os.environ, LC_ALL='C', BASHSSHD_RUN_DIR=os.path.join(d, 'run'),
           BASHSSHD_AUTHORIZED_KEYS=ak)
srv = subprocess.Popen([B, '--noprofile', '--norc', '-c',
                        'sshd run --encrypted --allow-agent-forwarding --max-conn 4 '
                        '-a 127.0.0.1 -p "$1" -k "$2"', '_', port, hostkey],
                       env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, start_new_session=True)
ag = None
try:
    got = bytearray()
    deadline = time.monotonic() + 10
    while b'listening' not in got:
        if time.monotonic() > deadline or srv.poll() is not None:
            print('server did not listen: ' + got.decode('utf-8', 'replace'))
            sys.exit(1)
        if select.select([srv.stderr], [], [], 0.1)[0]:
            got.extend(os.read(srv.stderr.fileno(), 4096))

    # The checked lines are built at run time (M=MARK), so an echoed command
    # can never stand in for its result.
    streams = ("%s --noprofile --norc -c 'M=MARK; f=; "
               "echo o1 >> /dev/stdout || f+=\" stdout\"; "
               "echo e1 >> /dev/stderr || f+=\" stderr\"; "
               "echo o2 >> /dev/fd/1 || f+=\" fd1\"; "
               "echo e2 >> /dev/fd/2 || f+=\" fd2\"; "
               "IFS= read -r l < /dev/stdin || f+=\" stdin\"; "
               "echo \"${M}_IN=$l\"; "
               "echo \"${M}_OWN=$(%s -L --printf %%u, /proc/$$/fd/0 /proc/$$/fd/1 /proc/$$/fd/2)\"; "
               "echo \"${M}_FAILED=[${f# }]\"'" % (B, stat_bin))
    want_own = ','.join([str(target.pw_uid)] * 3) + ','
    base = [ssh, '-F', '/dev/null', '-p', port, '-i', client,
            '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
            '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
            '-o', 'StrictHostKeyChecking=accept-new',
            '-o', 'UserKnownHostsFile=' + os.path.join(d, 'known'),
            '-o', 'GlobalKnownHostsFile=/dev/null']

    def session(label, flags, remote, stdin, extra_env=None):
        e = dict(os.environ)
        e.pop('SSH_AUTH_SOCK', None)
        if extra_env:
            e.update(extra_env)
        cp = subprocess.run(base + flags + [host_user + '@127.0.0.1', remote], env=e,
                            input=stdin, capture_output=True, timeout=30)
        out = cp.stdout.decode('utf-8', 'replace').replace('\r', '')
        err = cp.stderr.decode('utf-8', 'replace').replace('\r', '')
        print('%s (as %s, uid %d in the namespace): rc=%d out=[%s] err=[%s]' %
              (label, host_user, target.pw_uid, cp.returncode,
               out.strip().replace('\n', ' | '), err.strip().replace('\n', ' | ')))
        return cp.returncode, out, err

    def check_streams(label, rc, out, err):
        if rc != 0:
            bad.append('%s: rc %d' % (label, rc))
        if 'MARK_FAILED=[]\n' not in out:
            bad.append('%s: reopening failed for %s' % (label,
                       out.rpartition('MARK_FAILED=[')[2].split(']')[0] or '(no result)'))
        if 'MARK_IN=piped-in\n' not in out:
            bad.append('%s: /dev/stdin did not deliver the input' % label)
        if 'MARK_OWN=%s\n' % want_own not in out:
            bad.append('%s: streams not owned by uid %d' % (label, target.pw_uid))
        if out.count('o1\n') != 1 or out.count('o2\n') != 1:
            bad.append('%s: stdout lines missing' % label)
        if err.count('e1\n') != 1 or err.count('e2\n') != 1:
            bad.append('%s: stderr lines missing' % label)

    label = 'command session'
    check_streams(label, *session(label, ['-T'], streams, b'piped-in\n'))

    # Agent forwarding: the server collects the input into a file first.
    ag_sock = os.path.join(d, 'agent.sock')
    ag = subprocess.Popen([agent, '-D', '-a', ag_sock], stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, start_new_session=True)
    deadline = time.monotonic() + 10
    while not os.path.exists(ag_sock) and time.monotonic() < deadline:
        time.sleep(0.05)
    label = 'command session with agent forwarding'
    rc, out, err = session(label, ['-T', '-A'],
                           streams.replace("M=MARK; ", "M=MARK; [ -n \"$SSH_AUTH_SOCK\" ] && echo ${M}_AGENT; ", 1),
                           b'piped-in\n', {'SSH_AUTH_SOCK': ag_sock})
    if 'MARK_AGENT\n' not in out:
        bad.append('%s: no forwarded agent (the collected-input path did not run)' % label)
    check_streams(label, rc, out, err)

    label = 'pty session'
    pty = ("%s --noprofile --norc -c 'M=MARK; f=; "
           "echo p1 >> /dev/stdout || f+=\" stdout\"; "
           "echo p2 >> /dev/stderr || f+=\" stderr\"; "
           "echo p3 >> /dev/fd/1 || f+=\" fd1\"; "
           "echo \"${M}_TTY=$(%s -c %%u:%%g:%%a \"$SSH_TTY\")\"; "
           "echo \"${M}_FAILED=[${f# }]\"'" % (B, stat_bin))
    rc, out, err = session(label, ['-tt'], pty, b'')
    if rc != 0:
        bad.append('%s: rc %d' % (label, rc))
    if 'MARK_FAILED=[]\n' not in out:
        bad.append('%s: reopening failed for %s' % (label,
                   out.rpartition('MARK_FAILED=[')[2].split(']')[0] or '(no result)'))
    if 'MARK_TTY=%s\n' % want_tty not in out:
        bad.append('%s: pty is not %s (uid:gid:mode)' % (label, want_tty))
    for tok in ('p1\n', 'p2\n', 'p3\n'):
        if tok not in out:
            bad.append('%s: %s missing' % (label, tok.strip()))
finally:
    if ag is not None and ag.poll() is None:
        ag.terminate()
        ag.wait(timeout=3)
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
print('ok: the session streams and pty belong to the logged-in user')
PY
