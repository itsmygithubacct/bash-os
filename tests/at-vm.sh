#!/bin/bash
# Disposable test VM only. Changes the real queue, its permissions and atd.
# Copy this script and out/bash into /root and run with /bin/bash.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/vda ]] || exit 77
for disk in sda sdb; do
    [[ -b /dev/$disk && $(< /sys/block/$disk/size) == 1048576 &&
       $(< /sys/block/$disk/device/model) == "QEMU HARDDISK"* ]] || exit 77
done
[[ $EUID == 0 && -x /root/bash ]] || exit 77
ulimit -v 4000000 -t 60
export LC_ALL=C TZ=UTC0
unset BASHCRON_SPOOL_DIR BASHAT_HELPER
timeout 60 python3 - <<'PY'
import grp, os, pathlib, re, shutil, signal, subprocess, tempfile, time

pid = pathlib.Path('/run/atd.pid')
jobs = pathlib.Path('/var/spool/cron/atjobs')
work = pathlib.Path(tempfile.mkdtemp(dir='/var/tmp'))
work.chmod(0o755)
shell = str(work / 'bash')
shutil.copy('/root/bash', shell)
os.chmod(shell, 0o755)
count = 0
missing = "Can't open /run/atd.pid to signal atd. No atd running?"
stale = "Warning: at daemon not running"
denied = "Can't signal atd (permission denied)"
commands = ['at tomorrow', 'batch']

def compare(cmd, warning='', user=False, hup=False):
    global count
    for sh in ['/bin/bash', shell]:
        opts = dict(user=1000, group=1000, extra_groups=[grp.getgrnam('daemon').gr_gid]) if user else {}
        r = subprocess.run([sh, '-c', cmd], input=':\n', text=True, cwd='/',
                           capture_output=True, timeout=5, **opts)
        lines = r.stderr.splitlines()
        assert r.returncode == 0 and not r.stdout, (cmd, sh, r)
        if cmd.startswith('at -v'):
            assert lines[0] and lines[1] == '', r
            lines = lines[2:]
        assert lines.pop(0) == 'warning: commands will be executed using /bin/sh', r
        assert re.fullmatch(r'job [0-9]+ at .+', lines[0]), r
        assert lines[1:] == ([warning] if warning else []), (cmd, sh, r)
        if hup:
            assert signal.sigtimedwait({signal.SIGHUP}, 1), (cmd, sh)
    count += 1

subprocess.run(['systemctl', 'start', 'atd'], check=True)
for _ in range(100):
    if pid.exists() and pid.read_text().strip(): break
    time.sleep(.02)
compare('at tomorrow')
subprocess.run(['systemctl', 'stop', 'atd'], check=True)
pid.unlink(missing_ok=True)
for cmd in commands + ['at -vMqZ tomorrow',
                       'at -m -f /dev/null tomorrow', 'at -t 203701010101']:
    compare(cmd, missing)
for sh in ['/bin/bash', shell]:
    r = subprocess.run(['script', '-qec', sh + ' -c "at tomorrow"', '/dev/null'],
                       input=':\n\004', capture_output=True, text=True, timeout=5)
    assert r.returncode == 0 and r.stdout.splitlines()[-1] == missing, r
count += 1
for sh in ['/bin/bash', shell]:
    r = subprocess.run([sh, '-c', 'at -b'], input=':\n', capture_output=True,
                       text=True, timeout=5)
    assert r.returncode == 0 and r.stderr.splitlines()[-1] == missing, r
count += 1
for value, warning in [('', ''), ('junk\n', ''), ('99999999\n', stale),
                       ('  +99999999tail\n', stale)]:
    pid.write_text(value)
    for cmd in commands: compare(cmd, warning)

# A non-root caller can publish directly with these temporary group rights.
(jobs / '.SEQ').chmod(0o660)
pid.write_text(str(os.getpid()) + '\n')
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP})
for cmd in commands:
    compare(cmd, denied, user=True)
    compare(cmd, hup=True)
pid.chmod(0o600)
for cmd in commands: compare(cmd, missing, user=True)
pid.unlink()
for cmd in ['at -l', 'at -c 999999', 'at -r 999999', 'at -d 999999',
            'at -f /no-such-input tomorrow', 'at', 'at --help', 'at -V', 'at -Z', 'at -l -o %Y 999999',
            'at -r 999998 999999', 'batch extra']:
    for sh in ['/bin/bash', shell]:
        r = subprocess.run([sh, '-c', cmd], capture_output=True, text=True,
                           stdin=subprocess.DEVNULL, timeout=5)
        assert missing not in r.stderr, (cmd, sh, r)
    count += 1

for error, message in [('EINVAL', 'at: kill returned EINVAL'),
                       ('EIO', 'at: kill returned impossible error number')]:
    pid.write_text('99999999')
    for sh in ['/bin/bash', shell]:
        r = subprocess.run(['strace', '-qq', '-o', '/dev/null', '-e',
                            'inject=kill:error=' + error, sh, '-c', 'at tomorrow'],
                           input=':\n', capture_output=True, text=True, timeout=5)
        assert r.returncode == 1 and r.stderr.splitlines()[-1] == message, r
    count += 1

# Malformed values must never signal a process group or wrap to another PID.
for value in ['0', '-1', '4294967297', '9' * 1000]:
    pid.write_text(value)
    r = subprocess.run(['strace', '-e', 'kill', '-e', 'inject=kill:error=EPERM',
                        shell, '-c', 'at tomorrow'], input=':\n', capture_output=True,
                       text=True, timeout=5)
    assert r.returncode == 0 and 'kill(' not in r.stderr and 'job ' in r.stderr, r
pid.unlink()

# Let bash-os cron discover a job after its first poll, without a pid file.
jobs.rename(jobs.with_name('atjobs.saved'))
jobs.mkdir(mode=0o700)
marker = work / 'ran'
daemon = subprocess.Popen([shell, '-c', 'cron -f'])
try:
    time.sleep(1.2)
    assert daemon.poll() is None
    r = subprocess.run([shell, '-c', 'at now'], input=f'touch {marker}\n',
                       capture_output=True, text=True, timeout=5)
    assert r.returncode == 0 and missing not in r.stderr, r
    for _ in range(100):
        if marker.exists(): break
        time.sleep(.05)
    assert marker.exists()
finally:
    daemon.terminate()
    daemon.wait(timeout=5)
print(count, 'notification comparisons passed and cron ran the job')
PY
