#!/bin/bash
# r76-a3-006: a private bashsshd on 127.0.0.1, started with SIGHUP and
# SIGQUIT ignored and SIGUSR1 blocked, must exec the session command with
# default dispositions and an empty mask. Does not use the running guest.
set -u
bash=${1:?built bash}
export LC_ALL=C
python3 - "$bash" << 'PY'
import os, pwd, select, signal, socket, subprocess, sys, tempfile, time, shutil

bash = sys.argv[1]
keygen = shutil.which('ssh-keygen')
ssh = shutil.which('ssh')
if not keygen or not ssh:
    sys.stderr.write('ssh-keygen and ssh are required\n')
    sys.exit(2)

d = tempfile.mkdtemp(prefix='r76-a3-006-')
proc = None
try:
    hostkey = os.path.join(d, 'host')
    client = os.path.join(d, 'client')
    for path in (hostkey, client):
        subprocess.run([keygen, '-q', '-t', 'ed25519', '-N', '', '-f', path],
                       check=True, timeout=30)
    os.chmod(client + '.pub', 0o600)
    with socket.socket() as reserve:
        reserve.bind(('127.0.0.1', 0))
        port = str(reserve.getsockname()[1])
    user = pwd.getpwuid(os.getuid()).pw_name
    env = os.environ.copy()
    env['BASHSSHD_RUN_DIR'] = os.path.join(d, 'run')
    env['BASHSSHD_AUTHORIZED_KEYS'] = client + '.pub'
    env['LC_ALL'] = 'C'

    def inherit_ignored():
        signal.signal(signal.SIGHUP, signal.SIG_IGN)
        signal.signal(signal.SIGQUIT, signal.SIG_IGN)
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGUSR1})

    proc = subprocess.Popen(
        [bash, '--noprofile', '--norc', '-c',
         'sshd run --encrypted --once -a 127.0.0.1 -p "$1" -k "$2"',
         '_', port, hostkey],
        env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, preexec_fn=inherit_ignored)
    captured = bytearray()
    deadline = time.monotonic() + 10
    while b'listening' not in captured:
        if time.monotonic() > deadline or proc.poll() is not None:
            sys.stderr.write('server did not listen:\n' + captured.decode('utf-8', 'replace'))
            sys.exit(1)
        if select.select([proc.stderr], [], [], 0.1)[0]:
            captured.extend(os.read(proc.stderr.fileno(), 4096))
    known = os.path.join(d, 'known')
    # awk reports the mask and dispositions it inherited. sh does not
    # ignore SIGQUIT unless that ignore was already set when the session
    # shell started, which is when kill -QUIT fails to stop it.
    remote = (
        "awk '/^SigIgn:/{print \"AWK_IGN=\" $2} /^SigBlk:/{print \"AWK_BLK=\" $2}' /proc/self/status; "
        "sh -c 'awk \"/^SigIgn:/{print \\\"SH_IGN=\\\" \\$2} "
        "/^SigBlk:/{print \\\"SH_BLK=\\\" \\$2}\" /proc/$$/status; "
        "kill -QUIT $$; echo survived-QUIT'"
    )
    client_proc = subprocess.run(
        [ssh, '-F', '/dev/null', '-p', port, '-i', client,
         '-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
         '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
         '-o', 'StrictHostKeyChecking=accept-new',
         '-o', 'UserKnownHostsFile=' + known,
         '-o', 'GlobalKnownHostsFile=/dev/null',
         user + '@127.0.0.1', remote],
        capture_output=True, timeout=20)
    text = client_proc.stdout.decode('utf-8', 'replace')
    sys.stdout.write(text)
    if client_proc.stderr:
        sys.stdout.write('ssh-stderr:' + client_proc.stderr.decode('utf-8', 'replace'))
    sys.stdout.write('ssh-rc=%s\n' % client_proc.returncode)
    masks = {}
    for line in text.splitlines():
        name, sep, value = line.partition('=')
        if sep and name in ('AWK_IGN', 'AWK_BLK', 'SH_IGN', 'SH_BLK'):
            masks[name] = int(value, 16)
    # signal 1 HUP is bit 0, signal 3 QUIT is bit 2, signal 10 USR1 is bit 9
    bad = []
    for name in ('AWK_IGN', 'AWK_BLK', 'SH_IGN', 'SH_BLK'):
        if name not in masks:
            bad.append('missing ' + name)
    if masks.get('AWK_IGN', 0) & 0x1:
        bad.append('awk SIGHUP ignored')
    if masks.get('AWK_IGN', 0) & 0x4:
        bad.append('awk SIGQUIT ignored')
    if masks.get('AWK_BLK', 0) & (1 << 9):
        bad.append('awk SIGUSR1 blocked')
    if masks.get('SH_IGN', 0) & 0x1:
        bad.append('sh SIGHUP ignored')
    if masks.get('SH_IGN', 0) & 0x4:
        bad.append('sh SIGQUIT ignored')
    if 'survived-QUIT' in text:
        bad.append('SIGQUIT did not kill sh')
    if client_proc.returncode == 0:
        bad.append('session exited 0')
    if bad:
        sys.stderr.write('fail: ' + ', '.join(bad) + '\n')
        sys.exit(1)
    sys.exit(0)
finally:
    if proc is not None and proc.poll() is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=3)
    shutil.rmtree(d, ignore_errors=True)
PY
