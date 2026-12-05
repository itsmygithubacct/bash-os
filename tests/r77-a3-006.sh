#!/bin/bash
# r77-a3-006: each session of a private bashsshd on 127.0.0.1 runs in a
# session and process group of its own: the session shell leads both, for
# a command session and for a pty session, and neither is the listener's.
# Does not use the running guest; sends no signals to anything but the
# private server it starts.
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

d = tempfile.mkdtemp(prefix='r77-a3-006-')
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
    proc = subprocess.Popen(
        [bash, '--noprofile', '--norc', '-c',
         'sshd run --encrypted --max-conn 2 -a 127.0.0.1 -p "$1" -k "$2"',
         '_', port, hostkey],
        env=env, stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True)
    captured = bytearray()
    deadline = time.monotonic() + 10
    while b'listening' not in captured:
        if time.monotonic() > deadline or proc.poll() is not None:
            sys.stderr.write('server did not listen:\n' + captured.decode('utf-8', 'replace'))
            sys.exit(1)
        if select.select([proc.stderr], [], [], 0.1)[0]:
            captured.extend(os.read(proc.stderr.fileno(), 4096))
    known = os.path.join(d, 'known')
    # Fields 5..8 of /proc/PID/stat: pgrp session tty_nr tpgid.
    remote = ('read -r -a f < /proc/$$/stat; '
              'echo "SELF pid=$$ pgid=${f[4]} sid=${f[5]} tty=${f[6]} tpgid=${f[7]}"')
    bad = []
    for mode in ('command', 'pty'):
        flags = ['-tt'] if mode == 'pty' else ['-T']
        cp = subprocess.run(
            [ssh, '-F', '/dev/null', '-p', port, '-i', client] + flags +
            ['-o', 'IdentitiesOnly=yes', '-o', 'BatchMode=yes',
             '-o', 'ConnectTimeout=5', '-o', 'LogLevel=ERROR',
             '-o', 'StrictHostKeyChecking=accept-new',
             '-o', 'UserKnownHostsFile=' + known,
             '-o', 'GlobalKnownHostsFile=/dev/null',
             user + '@127.0.0.1', remote],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=20)
        text = cp.stdout.decode('utf-8', 'replace').replace('\r', '')
        sys.stdout.write('%s: %s' % (mode, text))
        sys.stdout.write('%s ssh-rc=%s\n' % (mode, cp.returncode))
        vals = {}
        for line in text.splitlines():
            if line.startswith('SELF '):
                vals = dict(kv.split('=', 1) for kv in line.split()[1:])
        if not vals:
            bad.append(mode + ': no report')
            continue
        if vals['sid'] != vals['pid']:
            bad.append(mode + ': session not led by the session shell')
        if vals['pgid'] != vals['pid']:
            bad.append(mode + ': process group not led by the session shell')
        if vals['sid'] == str(proc.pid) or vals['pgid'] == str(proc.pid):
            bad.append(mode + ': shares the listener session or group')
        if mode == 'pty' and (vals['tty'] == '0' or vals['tpgid'] != vals['pgid']):
            bad.append('pty: terminal is not the controlling terminal of the session')
        if mode == 'command' and vals['tty'] != '0':
            bad.append('command: has a controlling terminal')
    if bad:
        sys.stderr.write('fail: ' + ', '.join(bad) + '\n')
        sys.exit(1)
    print('ok: command and pty sessions lead their own session and group')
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
