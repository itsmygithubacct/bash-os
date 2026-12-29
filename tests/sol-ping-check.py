#!/usr/bin/env python3
"""Production ping correctness with deterministic loopback-only syscall fixtures.
No compilation or timing. Build fixtures separately using sol-ping-build.sh.
"""
import argparse
import os
from pathlib import Path
import re
import shlex
import signal
import selectors
import subprocess
import time

ROOT = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary')
parser.add_argument('fixtures')
parser.add_argument('--sanitize', action='store_true')
parser.add_argument('--native-only', action='store_true')
args = parser.parse_args()
binary = str(Path(args.binary).resolve())
fixtures = Path(args.fixtures).resolve()
module = fixtures / ('fixture-sanitize.so' if args.sanitize else 'fixture.so')
base_env = dict(os.environ, PATH='', LC_ALL='C')
for startup_var in ['BASH_ENV', 'ENV']:
    base_env.pop(startup_var, None)
if args.sanitize:
    base_env.update(LD_PRELOAD=(fixtures/'asan-runtime.txt').read_text().strip(),
                    ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                    UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
checks = 0

# A shell cannot trap a signal that was ignored when it started, as INT is in what
# another shell runs in the background. Programs started from here get the default.
signal.signal(signal.SIGINT, signal.default_int_handler)

def run(script, mode=None, rc=0, load=True):
    global checks
    env = dict(base_env)
    if mode: env['SOL_PING_MODE'] = mode
    prefix = f'enable -f {shlex.quote(str(module))} ping; ' if load else ''
    p = subprocess.run([binary, '--noprofile', '--norc', '-c', prefix + script],
                       env=env, capture_output=True, text=True, timeout=15)
    assert p.returncode == rc, (script, mode, p.returncode, p.stdout, p.stderr)
    assert 'runtime error:' not in p.stderr and 'AddressSanitizer' not in p.stderr, p.stderr
    checks += 1
    return p


def summary(p, sent, received, loss, duplicates=0):
    extra = rf", \+{duplicates} duplicates" if duplicates else ""
    assert re.search(rf'\b{sent} packets transmitted, {received} received{extra}, {loss}% packet loss', p.stdout), p.stdout
    assert ('rtt min/avg/max/mdev' in p.stdout) == (received > 0), p.stdout
    if received:
        values = re.search(r'rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)', p.stdout)
        assert values, p.stdout
        assert all(float(v) >= 0 for v in values.groups())
    return p

if not args.native_only:
    for family, host in [(4, '127.0.0.1'), (6, '::1')]:
        command = f'ping -{family} -c 3 -W .1 -i .1 {host}'
        for mode in ['clean', 'mixed', 'dgram', 'eintr', 'eagain']:
            p = summary(run(command, mode), 3, 3, 0)
            assert p.stdout.count('icmp_seq=') == 3
            if family == 4 and mode == 'dgram':
                assert p.stdout.count('ttl=47 ') == 3, p.stdout
            expected_rtt = (5.25 if family == 4 else 3.25) if mode == 'mixed' else .25
            assert f'rtt min/avg/max/mdev = {expected_rtt:.3f}/{expected_rtt:.3f}/{expected_rtt:.3f}/0.000' in p.stdout, p.stdout
            expected_reads = 3 * (21 if family == 4 else 13) if mode == 'mixed' else 3
            if mode == 'mixed':
                # Every rejected malformed packet advances the fake arrival clock.
                assert f'reads={expected_reads}' in p.stderr
            assert f'raw={int(mode != "dgram")}' in p.stderr
            print(f'PASS IPv{family} {mode} request/reply identity and payload')
        p = summary(run(command, 'loss-duplicates'), 3, 2, 33.3333, 1)
        assert 'reads=3' in p.stderr
        print(f'PASS IPv{family} duplicate cannot satisfy next probe; a third lost')
        # All three delayed replies still belong to outstanding requests.
        summary(run(command, 'late-reply'), 3, 3, 0)
        for mode in ['timeout', 'wrong-id', 'wrong-seq', 'wrong-payload']:
            summary(run(command, mode, rc=1), 3, 0, 100)
        p = summary(run(f'ping -{family} -w 1 -W 1 -i .4 {host}', 'clean'), 3, 3, 0)
        # poll rounds the remaining wait up to the next millisecond.
        assert 'elapsed=1000.750' in p.stderr, p.stderr
        p = summary(run(f'ping -{family} -c 1 -w 1 -W .1 -i .4 {host}', 'timeout', rc=1), 3, 0, 100)
        assert 'elapsed=1000.000' in p.stderr
        p = summary(run(command, 'timeout', rc=1), 3, 0, 100)
        assert 'elapsed=300.000' in p.stderr, p.stderr
        for mode in ['denied', 'denied-access', 'unsupported', 'send-error', 'short-send', 'poll-error',
                     'poll-revents', 'recv-error', 'clock-error', 'clock-late-error', 'clock-backwards', 'wait-error',
                     'connect-error', 'name-error']:
            p = run(command, mode, rc=2 if mode in ("denied", "denied-access", "unsupported", "connect-error", "name-error") else 1)
            assert p.stderr.strip(), mode
            if mode not in ['denied', 'denied-access', 'unsupported']:
                assert p.stderr.count('FIXTURE sends=') == 1, (mode, p.stderr)
        p = run("trap 'interrupted=yes' INT; before=(/proc/$$/fd/*); "
                + command + '; status=$?; '
                '[[ $status == 0 && $interrupted == yes ]] || exit 8; '
                'after=(/proc/$$/fd/*); [[ ${#before[@]} == ${#after[@]} ]]', 'interrupt')
        assert 'sends=1 reads=1' in p.stderr
        print(f'PASS IPv{family} deadline, timeout, permissions and injected failures')
    summary(run('ping -6 -c 1 -q [::1]', 'clean'), 1, 1, 0)
    summary(run(f'ping -q -c 5 {host}', 'clean'), 5, 5, 0)
    summary(run('ping -q -c 1 -w 86400 127.0.0.1', 'clean'), 1, 1, 0)
    p = summary(run('ping -q -c 2 -i 60 127.0.0.1', 'clean'), 2, 2, 0)
    assert 'elapsed=60000.500' in p.stderr, p.stderr
    p = summary(run('ping -q -c 1 -W 60 127.0.0.1', 'timeout', rc=1), 1, 0, 100)
    assert 'elapsed=60000.000' in p.stderr
    for option, values, status in [('-c', ['', '0', '-1', '1.5', 'x', '1x', '999999999999999999999'], 1),
                                   ('-W', ['', '-1', '-1x', 'nan', 'inf', '1e400', '2147483.648'], 2),
                                   ('-i', ['', '-1', '-1x', 'nan', 'inf', '1e400', '2147483.648'], 2),
                                   ('-w', ['', '-1', '.5', '1.5', '1.', 'nan', 'inf', '1x', '2147483648'], 1)]:
        for value in values:
            p = run(f'ping {option} {shlex.quote(value)} 127.0.0.1', 'clean', rc=status)
            assert 'FIXTURE' not in p.stderr
    # iputils takes any wait and interval up to INT_MAX milliseconds.
    for opts in ['-W 0', '-W .09', '-W 60.1', '-i .09', '-i 60.1']:
        summary(run(f'ping -q -c 1 {opts} 127.0.0.1', 'clean'), 1, 1, 0)
    for command in ['ping', 'ping -c', 'ping -w', 'ping -Z 127.0.0.1',
                    'ping 127.0.0.1 extra', 'ping selftest-checksum extra', 'ping -T -w 1 127.0.0.1']:
        run(command, 'clean', rc=2)
    for opts, n in [('-c 1 -W 60 -i 60', 1), ('-c 1 -w 1 -W .1 -i .1', 1),
                    ('-c 10000 -W .1 -i .1', 10000)]:
        summary(run(f'ping -q {opts} 127.0.0.1', 'clean'), n, n, 0)
    p = run('before=(/proc/$$/fd/*); for ((i=0;i<100;i++)); do ping -q -c 1 127.0.0.1 >/dev/null || exit; done; '
            'after=(/proc/$$/fd/*); [[ ${#before[@]} == ${#after[@]} ]] || exit 9; '
            'IFS= read -r children </proc/$$/task/$$/children || :; [[ -z $children ]]', 'clean')
    assert p.stderr.count('FIXTURE sends=1 reads=1') == 100
    # A failed write must affect status; a subsequent invocation must recover.
    p = run('ping -q -c 1 127.0.0.1 >/dev/full; r=$?; [[ $r == 1 ]] || exit 8; '
            'ping -q -c 1 127.0.0.1', 'clean')
    summary(p, 1, 1, 0)
    print('PASS parsing boundaries, 10000 probes, repeated calls, descriptor cleanup, output failure')

# Existing production selftests are retained with their original assertions.
for verb, count in [('selftest-checksum', 6), ('selftest-truncated', 6),
                    ('selftest-trace-truncated', 9), ('selftest-ipv6-codec', 11)]:
    p = run(f'ping {verb}', 'clean', load=not args.native_only)
    assert p.stdout.startswith(f'1..{count}\n') and p.stdout.count('\nok ') == count and 'not ok' not in p.stdout
print('PASS all 32 original checksum/truncation/IPv6 codec assertions')
if not args.sanitize:
    for family, host in [(4, '127.0.0.1'), (6, '::1')]:
        for _ in range(2):
            p = summary(run(f'ping -{family} -c 3 -i .1 -W 1 {host}', load=False), 3, 3, 0)
            assert p.stdout.count('icmp_seq=') == 3
        # One persistent shell, native calls with an empty PATH.
        run(f'before=(/proc/$$/fd/*); for ((i=0;i<10;i++)); do ping -{family} -q -c 1 {host} >/dev/null || exit; done; '
            'after=(/proc/$$/fd/*); [[ ${#before[@]} == ${#after[@]} ]] || exit 9; '
            'IFS= read -r children </proc/$$/task/$$/children || :; [[ -z $children ]]', load=False)
        print(f'PASS IPv{family} real loopback and native repeated-call FD cleanup')
    p = summary(run('ping -4 -c 1 -W 1 -p 2a 127.0.0.1', load=False), 1, 1, 0)
    lines = p.stdout.splitlines()
    assert lines[0] == 'PATTERN: 0x2a', p.stdout
    assert lines[1].startswith('PING 127.0.0.1 (127.0.0.1) '), p.stdout
    assert 'bytes from' in p.stdout
    p = summary(run('ping -4 -q -c 1 -W 1 -p 2a 127.0.0.1', load=False), 1, 1, 0)
    assert 'PATTERN' not in p.stdout and 'icmp_seq=' not in p.stdout, p.stdout
    print('PASS -p 2a prints PATTERN: 0x2a before the loopback reply; -q omits it')
    p = run('ping -4 -c 1 -W 1 -p zz 127.0.0.1', load=False, rc=2)
    assert p.stdout == '', p.stdout
    assert p.stderr == 'ping: patterns must be specified as hex digits: zz\n', p.stderr
    print('PASS -p zz names the non-hex pattern and exits 2 before any probe')
    # r77-a1-011: -Q is the TOS byte / IPv6 traffic class, decimal or 0x hex.
    for family, host in [(4, '127.0.0.1'), (6, '::1')]:
        for tos in ['16', '0x10', '0', '-1', '0xff']:
            summary(run(f'ping -{family} -q -c 1 -W 1 -Q {tos} {host}', load=False), 1, 1, 0)
    for tos, err in [('256', 'the decimal value of TOS bits must be in range 0-255: 256'),
                     ('0x100', 'the decimal value of TOS bits must be in range 0-255: 256'),
                     ('abc', 'bad TOS value: abc'), ('1x', 'bad TOS value: 1x')]:
        p = run(f'ping -c 1 -W 1 -Q {tos} 127.0.0.1', load=False, rc=2)
        assert p.stdout == '' and p.stderr == f'ping: {err}\n', (tos, p.stdout, p.stderr)
    p = run('ping -T -Q 11 127.0.0.1', load=False, rc=2)
    assert 'PROBES' in p.stderr, p.stderr
    print('PASS -Q sets TOS/traffic class on loopback, refuses 256 and garbage; -T -Q stays probes')
    # r77-a1-012: iputils' "invalid argument" wording and status 1.
    big = '9223372036854775807'
    for opts, err in [('-c abc', "'abc'"), ('-c 0', f"'0': out of range: 1 <= value <= {big}"),
                      ('-c 1.5', "'1.5'"), ('-c 1 -w abc', "'abc'"),
                      # Overflow keeps glibc's ERANGE text (also on musl);
                      # no-digit text gets none (musl sets EINVAL there).
                      ("-c ''", "''"), ('-c 1x', "'1x'"),
                      ('-c 99999999999999999999', "'99999999999999999999': Numerical result out of range"),
                      ('-c 99999999999999999999x', "'99999999999999999999x': Numerical result out of range"),
                      ('-c 1 -s 99999999999999999999', "'99999999999999999999': Numerical result out of range"),
                      ('-c 1 -w -1', "'-1': out of range: 0 <= value <= 2147483647"),
                      ('-c 1 -l abc', "'abc'"), ('-c 1 -l 0', "'0': out of range: 1 <= value <= 65536"),
                      ('-c 1 -t abc', "'abc'"), ('-c 1 -t 256', "'256': out of range: 0 <= value <= 255"),
                      ('-c 1 -S 0', "'0': out of range: 1 <= value <= 2147483647"),
                      ('-c 1 -s -1', "'-1': out of range: 0 <= value <= 2147483647")]:
        p = run(f'ping {opts} 127.0.0.1', load=False, rc=1)
        assert p.stdout == '' and p.stderr == f'ping: invalid argument: {err}\n', (opts, p.stdout, p.stderr)
    p = run('ping -c 1 -t 0 127.0.0.1', load=False, rc=2)
    assert p.stderr == 'ping: cannot set unicast time-to-live: Invalid argument\n', p.stderr
    for opts in ['-w 0', '-w 1', '-m 0', '-l 1', '-t 64', '-S 4096']:
        summary(run(f'ping -q -c 1 -W 1 {opts} 127.0.0.1', load=False), 1, 1, 0)
    # A -W or -i with text behind the number is warned of and used, as in iputils.
    for opts, rest in [('-W 1x', 'x'), ('-i .2x', 'x'), ('-i 1,5', ',5'), ("-W '1 '", ' ')]:
        p = summary(run(f'ping -q -c 1 {opts} 127.0.0.1', load=False), 1, 1, 0)
        assert p.stderr == f'ping: option argument contains garbage: {rest}\nping: this will become fatal error in the future\n', p.stderr
    # No number at all is an interval of 0, which only root may have.
    p = run('ping -q -c 1 -i x 127.0.0.1', load=False, rc=0 if os.geteuid() == 0 else 2)
    assert p.stderr.startswith('ping: option argument contains garbage: x\nping: this will become fatal error in the future\n'), p.stderr
    assert ('minimal interval for user' in p.stderr) == (p.returncode == 2), p.stderr
    for opts, err in [('-W -1', 'bad linger time: -1'), ("-i ''", 'bad timing interval: '), ('-W 2147483.648', 'bad linger time: 2147483.648'),
                      ('-i nan', 'bad timing interval: nan: Numerical result out of range'), ('-M 1', 'invalid -M argument: 1')]:
        p = run(f'ping -c 1 {opts} 127.0.0.1', load=False, rc=2)
        assert p.stdout == '' and p.stderr == f'ping: {err}\n', (opts, p.stdout, p.stderr)
    # The time in the last line ends with the last probe, not with the wait.
    p = run('ping -q -c 1 127.0.0.1', load=False)
    assert re.search(r'0% packet loss, time 0ms\nrtt ', p.stdout), p.stdout
    print('PASS -c/-w/-l/-t/-S/-s refuse bad values with iputils wording and status 1')
if not args.sanitize:
    # Interrupt only this owned shell. Its trap verifies that Bash's unwind
    # cleanup closed the raw/datagram socket before returning to the caller.
    script = r"""before=(/proc/$$/fd/*)
trap 'after=(/proc/$$/fd/*); [[ ${#before[@]} == ${#after[@]} ]] || exit 9; printf "CLEAN\n"; exit 0' INT
printf 'READY\n'
ping -4 -q -c 10000 -i 60 -W 1 127.0.0.1
exit 10
"""
    child = subprocess.Popen([binary, '--noprofile', '--norc', '-c', script],
                             env=base_env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             text=True, start_new_session=True)
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            assert selector.select(5), 'owned shell did not become ready'
        assert child.stdout.readline() == 'READY\n'
        time.sleep(.1)  # synchronization only; this is not a timing measurement
        child.send_signal(signal.SIGINT)
        stdout, stderr = child.communicate(timeout=5)
        assert child.returncode == 0 and 'CLEAN' in stdout, (child.returncode, stdout, stderr)
        checks += 1
        print('PASS owned-shell SIGINT unwinds socket before caller trap')
    finally:
        if child.poll() is None: child.kill()
        child.wait()
print(f'PASS {checks} shell cases')
