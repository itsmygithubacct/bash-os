#!/usr/bin/env python3
"""Check production keyctl code with closed fixtures and owned kernel children.

No compilation or timing occurs here. A blocked kernel probe is reported as
blocked, separately from fixture passes, and never falls through to inherited
session mutations.
"""
import argparse
import errno
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def environment(preload=None):
    env = dict(os.environ, LC_ALL='C')
    env.pop('BASH_ENV', None)
    env.pop('ENV', None)
    if preload:
        env.update(LD_PRELOAD=str(preload),
                   ASAN_OPTIONS='detect_leaks=0:abort_on_error=1',
                   UBSAN_OPTIONS='halt_on_error=1:print_stacktrace=1')
    return env


def invoke(binary, script, preload=None, data=None):
    return subprocess.run([str(binary), '--noprofile', '--norc', '-c', script],
                          env=environment(preload), input=b'' if data is None else data, capture_output=True,
                          timeout=30)


def setup(module):
    return (f'enable -f {shlex.quote(str(module))} keyctl keyctl_fixture || exit 90\n'
            'PATH=\nkeyctl_fixture reset || exit 91\n')


def real_check(binary, directory, preload=None, module=None):
    """All mutations execute after a successful anonymous join in this child."""
    d = shlex.quote(str(directory))
    load = f'enable -f {shlex.quote(str(module))} keyctl || exit 90\n' if module else ''
    script = load + f'''
PATH=
[[ $(type -t keyctl) == builtin ]] || exit 91
keyctl id @s >{d}/initial || exit 106
read -r initial <{d}/initial || exit 106
[[ $initial =~ ^[1-9][0-9]*$ ]] || exit 106
keyctl new_session >{d}/ring 2>{d}/session-error
s=$?
if ((s)); then
    printf 'KERNEL_BLOCKED session status=%s\n' "$s"
    exit 77
fi
read -r ring <{d}/ring
[[ $ring =~ ^[1-9][0-9]*$ && $ring != "$initial" ]] || exit 92
[[ $(keyctl id @s) == "$ring" ]] || exit 105
# Only this newly created anonymous ring is ever cleaned up. No @s cleanup
# runs on a failed join, and no parent shell runs a mutating command.
trap 'keyctl clear "$ring" >/dev/null; keyctl revoke "$ring" >/dev/null' EXIT
for ((i=0;i<20;i++)); do
    keyctl padd user binary "$ring" <{d}/payload >{d}/id || exit 93
    read -r id <{d}/id
    [[ $id =~ ^[1-9][0-9]*$ ]] || exit 94
    keyctl search "$ring" user binary >{d}/found || exit 95
    read -r found <{d}/found
    [[ $found == "$id" ]] || exit 96
    keyctl pipe "$id" >{d}/kernel-output-$i || exit 97
    # A second add updates the existing key; check its identity and bytes.
    keyctl padd user binary @s <{d}/payload >{d}/updated || exit 98
    read -r updated <{d}/updated
    [[ $updated == "$id" ]] || exit 99
    keyctl revoke "$id" || exit 100
    keyctl pipe "$id" >{d}/revoked-output 2>{d}/revoked-error && exit 101
    keyctl search "$ring" user missing >{d}/missing-output 2>{d}/missing-error && exit 102
    keyctl clear "$ring" && keyctl clear "$ring" || exit 103
done
keyctl search "$ring" user binary >{d}/cleared-output 2>{d}/cleared-error && exit 104
printf 'KERNEL_PASS cycles=20\n'
'''
    # A runner may inherit a session owned by a different uid. Linux will
    # not replace that ring in the parent. Start the test shell in its own
    # anonymous session, then require new_session to replace that one.
    launch = load + 'PATH=\n[[ $(type -t keyctl) == builtin ]] || exit 91\n'
    launch += shlex.join(['keyctl', 'session', '-', str(binary),
                          '--noprofile', '--norc', '-c', script])
    r = invoke(binary, launch, preload)
    if r.returncode == 77 or r.stderr.startswith(b'keyctl_join_session_keyring:'):
        diagnostic = ((directory / 'session-error').read_text() if r.returncode == 77
                      else r.stderr.decode())
        if not any(os.strerror(e) in diagnostic for e in
                   (errno.EPERM, errno.EACCES, errno.ENOSYS)):
            raise AssertionError(('unexpected kernel block', diagnostic, r))
        return dict(status='blocked', exit_code=77, stdout=r.stdout.decode(),
                    diagnostic=diagnostic, scope='anonymous session setup denied; no payload operations attempted')
    assert r.returncode == 0 and r.stdout == b'KERNEL_PASS cycles=20\n', r
    assert r.stderr == b'Joined session keyring: ' + (directory / 'initial').read_bytes(), r
    for i in range(20):
        assert (directory / f'kernel-output-{i}').read_bytes() == (directory / 'payload').read_bytes()
    for name in ('revoked-output', 'missing-output', 'cleared-output'):
        assert not (directory / name).read_bytes(), name
    return dict(status='passed', cycles=20, scope='owned anonymous child session only',
                payload_bytes=(directory / 'payload').stat().st_size,
                payload_sha256=hashlib.sha256((directory / 'payload').read_bytes()).hexdigest(),
                diagnostics={name: (directory / name).read_text() for name in
                             ('revoked-error', 'missing-error', 'cleared-error')})


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary', type=Path, required=True)
    p.add_argument('--module', type=Path, required=True)
    p.add_argument('--preload', type=Path)
    p.add_argument('--real-module', type=Path)
    p.add_argument('--report', type=Path, required=True)
    p.add_argument('--regressions-only', action='store_true')
    args = p.parse_args()
    binary, module = args.binary.resolve(), args.module.resolve()
    prefix = setup(module)
    cases = []
    with tempfile.TemporaryDirectory(prefix='sol-keyctl-') as temp:
        d = Path(temp)
        payload = bytes(range(256)) * 16 + b'\0tail\xff\n'
        (d / 'payload').write_bytes(payload)
        (d / 'small').write_bytes(b'tiny\0binary')
        (d / 'empty').write_bytes(b'')
        (d / 'max').write_bytes(b'x' * 1048575)
        (d / 'oversize').write_bytes(b'x' * 1048576)
        (d / 'user-max').write_bytes(b'u' * 32767)
        (d / 'user-oversize').write_bytes(b'u' * 32768)
        q = shlex.quote(str(d))
        add = f'keyctl padd user binary @s <{q}/payload'
        joined = 'keyctl new_session >/dev/null || exit 92\n'

        def check(name, body, expected=b'', status=0, diagnostic=None, join=True):
            # Preserve the command's status while checking every path for leaked
            # production buffers and malformed boundary requests.
            footer = '\nsaved=$?\nkeyctl_fixture check || exit 125\nexit "$saved"\n'
            r = invoke(binary, prefix + (joined if join else '') + body + footer, args.preload)
            good = (r.returncode == status and r.stdout == expected and
                    (diagnostic.encode() in r.stderr if diagnostic else not r.stderr))
            cases.append(dict(name=name, status='passed' if good else 'failed',
                              exit_code=r.returncode, expected_status=status,
                              stdout_hex=r.stdout.hex(), stderr=r.stderr.decode(errors='replace')))
            print('PASS' if good else 'FAIL', name, flush=True)
            if not good:
                print('  actual:', r.returncode, repr(r.stdout), repr(r.stderr),
                      'expected:', status, repr(expected), flush=True)

        # new_session joins the ring and transfers it to its parent. The two
        # syscalls must both succeed before the fixture permits ring operations.
        for words in [('new_session', 'name', 'extra'), ('padd', 'user', 'name', '@s', 'extra'),
                      ('search', '@s', 'user', 'name', '@s', 'extra')]:
            check('extra operands ' + words[0], shlex.join(['keyctl', *words]),
                  status=2, diagnostic=words[0])
        check('serial ABI overflow', 'keyctl pipe 4294977297', status=2,
              diagnostic='Unparsable key')
        check('empty ring is invalid', 'keyctl clear ""', status=2, diagnostic='Unparsable key')
        check('buffered payload output failure', f'keyctl padd user small @s <{q}/small >/dev/null\n'
              'keyctl pipe 10001 >/dev/full', status=1, diagnostic='write stdout')
        check('buffered serial output failure', 'keyctl new_session >/dev/full',
              status=1, diagnostic='write stdout')
        if not args.regressions_only:
            check('native help and empty PATH', '[[ $(type -t keyctl) == builtin ]] && help keyctl >/dev/null')
            check('anonymous private session', 'keyctl new_session\nkeyctl_fixture stats',
                  b'9001\ncalls=2 bad=0 joined=1 linked=0 revoked=0 ring=0\n', join=False)
            check('named session', 'keyctl new_session fixture-owned\nkeyctl_fixture session-name',
                  b'9001\nfixture-owned\n', join=False)
            check('anonymous session passes NULL', 'keyctl new_session\nkeyctl_fixture session-name',
                  b'9001\n<anonymous>\n', join=False)
            check('empty session name remains named', 'keyctl new_session ""\nkeyctl_fixture session-name',
                  b'9001\n\n', join=False)
            check('binary add search pipe', add + '\nkeyctl search @s user binary\nkeyctl pipe 10001',
                  b'10001\n10001\n' + payload)
            check('explicit ring and update', add + '\n' + add.replace('@s', '9001') + '\n'
                  'keyctl search 9001 user binary\nkeyctl_fixture stats',
                  b'10001\n10001\n10001\ncalls=5 bad=0 joined=1 linked=1 revoked=0 ring=9001\n')
            check('empty generic payload', f'keyctl padd fixture empty @s <{q}/empty\nkeyctl pipe 10001', b'10001\n')
            check('maximum generic payload', f'keyctl padd fixture max @s <{q}/max >/dev/null\n'
                  'keyctl pipe 10001', b'x' * 1048575)
            check('oversized payload bounded without syscall',
                  f'keyctl padd fixture huge @s <{q}/oversize\nprintf "status=%s\\n" "$?"\nkeyctl_fixture stats',
                  b'status=1\ncalls=2 bad=0 joined=1 linked=0 revoked=0 ring=0\n', diagnostic='Input too long')
            check('empty user payload rejected by type', f'keyctl padd user empty @s <{q}/empty',
                  status=1, diagnostic='Invalid argument')
            check('user type maximum payload', f'keyctl padd user max @s <{q}/user-max >/dev/null\n'
                  'keyctl pipe 10001', b'u' * 32767)
            check('user type oversized payload rejected', f'keyctl padd user huge @s <{q}/user-oversize',
                  status=1, diagnostic='Invalid argument')
            check('user type empty name rejected', f'keyctl padd user "" @s <{q}/payload',
                  status=1, diagnostic='Invalid argument')
            check('missing key', 'keyctl pipe 12345', status=1, diagnostic='Required key not available')
            check('missing search', 'keyctl search @s user missing', status=1, diagnostic='Required key not available')
            check('revoked key', add + ' >/dev/null\nkeyctl revoke 10001\nkeyctl pipe 10001',
                  status=1, diagnostic='Key has been revoked')
            check('revoked key not searchable', add + ' >/dev/null\nkeyctl revoke 10001\nkeyctl search @s user binary',
                  status=1, diagnostic='Required key not available')
            check('repeated revoke and clear', add + ' >/dev/null\nkeyctl revoke 10001\n'
                  'keyctl revoke 10001\nkeyctl clear @s\nkeyctl clear @s\nkeyctl_fixture stats',
                  b'calls=7 bad=0 joined=1 linked=0 revoked=1 ring=-3\n')
            check('clear removes search link', add + ' >/dev/null\nkeyctl clear @s\nkeyctl search @s user binary',
                  status=1, diagnostic='Required key not available')
            # Exact argument values arriving at the real invocation boundary.
            for alias, value in [('@s', -3), ('@t', -1), ('@p', -2), ('@u', -4),
                                 ('@us', -5), ('@g', -6), ('@a', -7), ('9001', 9001),
                                 ('2147483647', 2147483647), ('-2147483648', -2147483648)]:
                check('ring ABI ' + alias,
                      f'keyctl_fixture ring {value}\n' + add.replace('@s', alias) + '\n'
                      + f'keyctl search {alias} user binary\nkeyctl clear {alias}\nkeyctl_fixture stats',
                      f'10001\n10001\ncalls=5 bad=0 joined=1 linked=0 revoked=0 ring={value}\n'.encode())
            for verb in ('print', 'pipe', 'revoke', 'clear'):
                for value in ('', '+1', ' 1', '1 ', '-', '1x', '2147483648', '-2147483649', '9' * 80):
                    check(verb + ' invalid serial ' + repr(value), shlex.join(['keyctl', verb, value]),
                          status=2, diagnostic='Unparsable key')
            for words in [[], ['bogus'], ['add'], ['add', 'user'], ['search'], ['search', 'user'],
                          ['print'], ['print', '1', '2'], ['revoke'], ['revoke', '1', '2'],
                          ['clear'], ['clear', '@s', 'extra'], ['padd', 'user', 'name']]:
                check('usage ' + repr(words), shlex.join(['keyctl', *words]), status=2,
                      diagnostic='Unknown command' if words == ['bogus'] else 'keyctl')
            for words in [['padd', '', 'name', '@s'], ['padd', 'a' * 32, 'name', '@s'],
                          ['search', '@s', '.reserved', 'name'], ['search', '@s', 'a' * 32, 'name'],
                          ['padd', 'user', 'n' * 4096, '@s'], ['search', '@s', 'user', 'n' * 4096],
                          ['new_session', 'n' * 4096], ['new_session', '.reserved'],
                          ['padd', 'keyring', '.reserved', '@s']]:
                check('type/name validation ' + repr([w[:45] for w in words]),
                      shlex.join(['keyctl', *words]), status=2, diagnostic='keyctl')
            check('maximum type and description lengths',
                  shlex.join(['keyctl', 'padd', 't' * 31, 'n' * 4095, '@s']) + f' <{q}/payload\n'
                  + shlex.join(['keyctl', 'search', '@s', 't' * 31, 'n' * 4095]), b'10001\n10001\n')
            check('maximum session name', shlex.join(['keyctl', 'new_session', 's' * 4095]), b'9001\n')
            check('add argument and print text', 'keyctl add user text sample @s\nkeyctl print 10001',
                  b'10001\nsample\n')
            check('print binary as hex', f'keyctl padd user small @s <{q}/small\nkeyctl print 10001',
                  b'10001\n:hex:' + (d / 'small').read_bytes().hex().encode() + b'\n')
            check('closed stdin', 'keyctl padd user name @s <&-', status=1, diagnostic='Bad file descriptor')
            check('directory stdin', f'keyctl padd user name @s <{q}', status=1, diagnostic='Is a directory')
            check('interrupted stdin resumes', f'keyctl_fixture input-error {errno.EINTR}\n'
                  + add + '\nkeyctl pipe 10001\nkeyctl_fixture memory',
                  b'10001\n' + payload + b'live=0\n')
            check('failed stdin does not add or leak', f'keyctl_fixture input-error {errno.EIO}\n'
                  + add + '\nprintf "status=%s\\n" "$?"\nkeyctl_fixture memory\nkeyctl_fixture stats',
                  b'status=1\nlive=0\ncalls=2 bad=0 joined=1 linked=0 revoked=0 ring=0\n',
                  diagnostic='Input/output error')
            for attempt in (1, 2):
                check(f'add allocation failure {attempt}', f'keyctl_fixture alloc-fail {attempt}\n'
                      + (add if attempt == 1 else 'printf "%40000s" x | keyctl padd fixture max @s')
                      + '\nprintf "status=%s\\n" "$?"\nkeyctl_fixture memory\nkeyctl_fixture stats',
                      b'status=1\nlive=0\ncalls=2 bad=0 joined=1 linked=0 revoked=0 ring=0\n',
                      diagnostic='Cannot allocate memory')
            for attempt in (1, 2):
                check(f'pipe allocation failure {attempt}', add + ' >/dev/null\n'
                      f'keyctl_fixture mode 1\nkeyctl_fixture alloc-fail {attempt}\n'
                      'keyctl pipe 10001\nprintf "status=%s\\n" "$?"\nkeyctl_fixture memory',
                      b'status=1\nlive=0\n', diagnostic='Cannot allocate memory')
            for mode in (1, 2, 4):
                check('read size race ' + str(mode), add + ' >/dev/null\n'
                      f'keyctl_fixture mode {mode}\nkeyctl pipe 10001', payload)
            check('bounded growth retries', add + ' >/dev/null\nkeyctl_fixture mode 3\nkeyctl pipe 10001',
                  status=1, diagnostic=os.strerror(errno.EAGAIN))
            check('revoked between reads', add + ' >/dev/null\nkeyctl_fixture mode 5\nkeyctl pipe 10001',
                  status=1, diagnostic='Key has been revoked')
            for op, command in [('session', 'keyctl new_session'), ('parent', 'keyctl new_session'),
                                ('add', add),
                                ('search', 'keyctl search @s user binary'), ('probe', 'keyctl pipe 10001'),
                                ('read', 'keyctl pipe 10001'), ('revoke', 'keyctl revoke 10001'),
                                ('clear', 'keyctl clear @s')]:
                for error in (errno.EACCES, errno.EPERM, errno.ENOSYS):
                    check(f'denied {op} errno={error}', add + ' >/dev/null\n'
                          f'keyctl_fixture fail {op} {error}\n{command}',
                          status=1, diagnostic=os.strerror(error))
            check('output error recovery', add + ' >/dev/null\nkeyctl pipe 10001 >/dev/full\n'
                  '[[ $? == 1 ]] || exit 93\nkeyctl pipe 10001', payload, diagnostic='write stdout')
            check('serial output error recovery', 'keyctl new_session >/dev/full\n'
                  '[[ $? == 1 ]] || exit 93\nkeyctl new_session', b'9001\n', diagnostic='write stdout')
            # Redirections are all owned by Bash; the loadable must not close or leak them.
            check('500 repeated add/search/pipe/clear cycles and FD ownership', f'''
exec 8<{q}/payload
before=(/proc/$$/fd/*)
for ((i=0;i<500;i++)); do
    keyctl_fixture reset
    keyctl new_session >/dev/null || exit 94
    {add} >/dev/null || exit 95
    keyctl search @s user binary >/dev/null || exit 96
    keyctl pipe 10001 >/dev/null || exit 97
    keyctl clear @s && keyctl clear @s || exit 98
    keyctl_fixture check || exit 99
done
after=(/proc/$$/fd/*)
[[ ${{#before[@]}} == ${{#after[@]}} ]] || exit 100
read -r -N 1 -u 8 first || exit 101
exec 8<&-
keyctl_fixture reset
keyctl_fixture stats
''', b'calls=0 bad=0 joined=0 linked=0 revoked=0 ring=0\n')
        kernel = (dict(status='not-run', reason='regression-only baseline') if args.regressions_only
                  else real_check(binary, d, args.preload, args.real_module))
    report = dict(cases=cases, kernel=kernel,
                  passed=sum(c['status'] == 'passed' for c in cases),
                  failed=sum(c['status'] == 'failed' for c in cases))
    args.report.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('passed', 'failed', 'kernel')}, indent=2))
    return bool(report['failed'])


if __name__ == '__main__':
    raise SystemExit(main())
