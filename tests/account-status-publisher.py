#!/usr/bin/env python3
"""Own-account passwd -S / chage -l through published status records.

Covers a2-006 and a2-007 with synthetic accounts only.  The checker re-runs
itself under unshare(1) as namespace root with the caller's subordinate
uid/gid range mapped, as tests/sol-sudo-userns.py does.  Inside a private
mount namespace it mounts a tmpfs over a scratch directory, writes fixture
passwd/group/shadow files there, bind-mounts that directory over /etc and
mounts a tmpfs over /run, so the shell under test sees the system paths
(/etc/shadow, /run/bash-os/account-status) without touching the host's.
Fixture password fields are sentinel strings, never hashes.  Fixture users
are switched to with setpriv(1) inside the namespace only.  Nothing on the
host changes; the scratch directory is removed afterwards.

  --shell        bash built with the passwd and getfacl builtins
  --baseline     the same shell built from the unmodified passwd.c (root
                 path and refusal regressions), optional
  --box          bashy-box rootfs/bash-os tree (chage.sh and account tools),
                 optional; --box-baseline is the unmodified tree
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument('--shell', type=Path, required=True)
p.add_argument('--baseline', type=Path)
p.add_argument('--box', type=Path)
p.add_argument('--box-baseline', type=Path)
p.add_argument('--inside', help=argparse.SUPPRESS)
a = p.parse_args()

SENTINELS = ['SENTINELROOT', 'SENTINELSELF', 'SENTINELPEER', 'SENTINELLOCK', 'SENTINELBAD', 'SENTINELNEW']


def subordinate(path):
    import pwd
    names = {str(os.getuid()), pwd.getpwuid(os.getuid()).pw_name}
    for line in Path(path).read_text().splitlines():
        f = line.split(':')
        if len(f) == 3 and f[0] in names:
            return int(f[1]), int(f[2])
    raise SystemExit(f'no subordinate range for this user in {path}')


if not a.inside:
    us, uc = subordinate('/etc/subuid')
    gs, gc = subordinate('/etc/subgid')
    count = min(uc, gc, 65535)
    assert count > 4200, 'subordinate range too small for the fixture ids'
    scratch = tempfile.mkdtemp(prefix='acctpub-', dir='/tmp')
    os.chmod(scratch, 0o755)
    cmd = ['unshare', '--user', '--map-root-user', f'--map-users=1:{us}:{count}',
           f'--map-groups=1:{gs}:{count}', '--mount', '--propagation', 'private',
           sys.executable, '-I', str(Path(__file__).resolve()), '--shell', str(a.shell.resolve()),
           '--inside', scratch]
    for opt in ('baseline', 'box', 'box_baseline'):
        v = getattr(a, opt)
        if v:
            cmd += ['--' + opt.replace('_', '-'), str(v.resolve())]
    try:
        rc = subprocess.run(cmd).returncode
    finally:
        os.rmdir(scratch)
    raise SystemExit(rc)

# ---------------------------------------------------------------- inside
assert os.geteuid() == 0, 'expected namespace root'
os.umask(0o022)
T = Path(a.inside)


def sh(*args, **kw):
    return subprocess.run(list(args), check=True, **kw)


sh('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'acctpub', str(T))
for d in ('etc', 'bin', 'home'):
    (T / d).mkdir(mode=0o755)
shutil.copy(a.shell, T / 'bin/bash')
os.chmod(T / 'bin/bash', 0o755)
SHELL = str(T / 'bin/bash')
BASE = None
if a.baseline:
    shutil.copy(a.baseline, T / 'bin/bash-baseline')
    os.chmod(T / 'bin/bash-baseline', 0o755)
    BASE = str(T / 'bin/bash-baseline')
BOX = OLDBOX = None
if a.box:
    shutil.copytree(a.box, T / 'box', symlinks=True)
    BOX = T / 'box'
if a.box_baseline:
    shutil.copytree(a.box_baseline, T / 'box-old', symlinks=True)
    OLDBOX = T / 'box-old'
sh('chmod', '-R', 'a+rX', str(T))

PASSWD = '''root:x:0:0:root:/root:/bin/bash
selfa:x:4101:100:Self A:/var/empty:/bin/bash
peerb:x:4102:100:Peer B:/var/empty:/bin/bash
lockd:x:4103:4103::/var/empty:/bin/bash
nopw:x:4104:4104::/var/empty:/bin/bash
starl:x:4105:4105::/var/empty:/usr/sbin/nologin
badrow:x:4106:4106::/var/empty:/bin/bash
'''
GROUP = '''root:x:0:
users:x:100:
lockd:x:4103:
nopw:x:4104:
starl:x:4105:
badrow:x:4106:
shadow:x:42:
'''
SHADOW = '''root:SENTINELROOTHASH:19000:0:99999:7:::
selfa:SENTINELSELFHASH:20000:0:99999:7:::
peerb:SENTINELPEERHASH:19500:1:90:14:30:20500:
lockd:!SENTINELLOCKHASH:19800:0:99999:7:::
nopw::19900:0:99999:7:::
starl:*:19950::::::
badrow:SENTINELBADHASH:abc:0:99999:7:::
'''
E = T / 'etc'
(E / 'passwd').write_text(PASSWD)
(E / 'group').write_text(GROUP)
(E / 'shadow').write_text(SHADOW)
(E / 'gshadow').write_text(''.join(f'{l.split(":")[0]}:!::\n' for l in GROUP.splitlines()))
(E / 'shells').write_text('/bin/bash\n/bin/sh\n')
(E / 'login.defs').write_text('USERGROUPS_ENAB yes\n')
for n, m in (('passwd', 0o644), ('group', 0o644), ('shadow', 0o600), ('gshadow', 0o600),
             ('shells', 0o644), ('login.defs', 0o644)):
    os.chmod(E / n, m)
for user, uid, gid in (('selfa', 4101, 100), ('peerb', 4102, 100), ('lockd', 4103, 4103),
                       ('nopw', 4104, 4104), ('badrow', 4106, 4106)):
    h = T / 'home' / user
    h.mkdir(mode=0o700)
    os.chown(h, uid, gid)

# host tools such as awk resolve through /etc/alternatives
shutil.copytree('/etc/alternatives', E / 'alternatives', symlinks=True)
sh('mount', '-t', 'tmpfs', '-o', 'mode=0755', 'acctrun', '/run')
os.makedirs('/run/bash-os/account-status', mode=0o755)
os.chmod('/run/bash-os/account-status', 0o711)
SD = Path('/run/bash-os/account-status')
sh('mount', '--bind', str(E), '/etc')

# Fixture (non-system) account files: copies of the current /etc pair under
# /run/fx, with their own record directory.  Only these honour
# BASHOS_ACCOUNT_STATUS_DIR.
FX = Path('/run/fx')
FX.mkdir(mode=0o755)
FXD = Path('/run/fxrec')
FXD.mkdir(mode=0o711)
FXENV = {'PHCLIB_SHADOW': str(FX / 'shadow'), 'PHCLIB_PASSWD': str(FX / 'passwd'),
         'BASHOS_ACCOUNT_STATUS_DIR': str(FXD)}


def fxcopy():
    for n, m in (('passwd', 0o644), ('shadow', 0o600)):
        shutil.copy(E / n, FX / n)
        os.chmod(FX / n, m)


# Ordinary failure injection for the shell writers: /run/failbin/{mv,chmod,chown}
# fail once, when armed, for an argument list containing $FAIL_MATCH, and
# otherwise run the real tool.
FB = Path('/run/failbin')
FB.mkdir(mode=0o755)
for tname in ('mv', 'chmod', 'chown'):
    real = shutil.which(tname)
    (FB / tname).write_text(f"""#!/bin/sh
case " $* " in
  *"$FAIL_MATCH"*) if [ -e /run/failbin/.armed ]; then rm -f /run/failbin/.armed; echo "injected: {tname} $*" >&2; exit 1; fi ;;
esac
exec {real} "$@"
""")
    os.chmod(FB / tname, 0o755)


def failing(match):
    (FB / '.armed').write_text('')
    return {'PATH': f'{FB}:/usr/bin:/bin:/usr/sbin:/sbin', 'FAIL_MATCH': match}

UIDS = {'root': (0, 0), 'selfa': (4101, 100), 'peerb': (4102, 100), 'lockd': (4103, 4103),
        'nopw': (4104, 4104), 'starl': (4105, 4105), 'badrow': (4106, 4106)}
results = []
outputs = []


def run(script, user='root', shell=None, env=None):
    uid, gid = UIDS[user]
    e = {'PATH': '/usr/bin:/bin:/usr/sbin:/sbin', 'LC_ALL': 'C', 'TZ': 'UTC', 'HOME': '/',
         'USER': user, 'LOGNAME': user}
    if env:
        e.update(env)
    argv = [shell or SHELL, '--norc', '--noprofile', '-c', script]
    if uid:
        argv = ['setpriv', f'--reuid={uid}', f'--regid={gid}', '--clear-groups', '--'] + argv
    r = subprocess.run(argv, capture_output=True, text=True, env=e, cwd='/')
    if uid:
        outputs.append((script, r.stdout + r.stderr))
    return r


def ok(cond, name, detail=''):
    results.append(bool(cond))
    print(('ok' if cond else 'not ok') + f' {len(results)} - {name}')
    if not cond and detail:
        for line in str(detail).splitlines():
            print('#   ' + line)


def is_(got, want, name):
    ok(got == want, name, f'got:  {got!r}\nwant: {want!r}')


def publish(**kw):
    return run('passwd publish-status', **kw)


def records():
    return sorted(x.name for x in SD.iterdir())


def acl(name):
    return run(f'getfacl --omit-header -n {SD}/{name}').stdout


def chage(args, user='root', box=None, shell=None):
    return run(f'"$BASH" {box or BOX}/chage.sh {args}', user=user, shell=shell)


def tool(name, args, user='root'):
    return run(f'"$BASH" {BOX}/{name}.sh {args}', user=user)


# ---- publisher ----------------------------------------------------------
r = publish()
is_(r.returncode, 1, 'publish: a malformed shadow row fails the run')
ok('badrow: shadow entry is not in the expected form' in r.stderr, 'publish: names the malformed row', r.stderr)
is_(records(), ['lockd', 'nopw', 'peerb', 'selfa', 'starl'], 'publish: one record per non-root account with a usable row')
st = os.stat(SD / 'selfa')
is_((st.st_uid, st.st_gid, oct(st.st_mode & 0o7777), st.st_nlink), (0, 0, '0o440', 1),
    'publish: record is root:root 0440, one link')
is_(acl('selfa'), 'user::r--\nuser:4101:r--\ngroup::---\nmask::r--\nother::---\n\n',
    'publish: ACL names only the account uid')
is_(acl('peerb').splitlines()[1], 'user:4102:r--', 'publish: shared-gid peer has its own named-uid ACL')
body = (SD / 'selfa').read_text()
lines = body.splitlines()
is_(lines[:10], ['bashos-account-status 1', 'user selfa', 'uid 4101', 'state P', 'last 20000', 'min 0',
                 'max 99999', 'warn 7', 'inactive -1', 'expire -1'], 'publish: record fields')
ok(len(lines) == 11 and lines[10].startswith('shadow '), 'publish: record ends with the shadow identity')
allrec = ''.join((SD / n).read_text() for n in records())
ok(not any(s in allrec for s in SENTINELS) and 'HASH' not in allrec, 'publish: no password field in any record')
is_([(SD / n).read_text().splitlines()[3] for n in ('lockd', 'nopw', 'starl')],
    ['state L', 'state NP', 'state L'], 'publish: L for ! and *, NP for empty')
r = publish(user='selfa')
ok(r.returncode == 1 and 'Permission denied.' in r.stderr, 'publish: refused for an ordinary user', r.stderr)
r = run('PHCLIB_SHADOW=/tmp/x passwd publish-status')
is_(r.returncode, 2, 'publish: other account files need an explicit record directory')
# fix the bad row so later runs succeed
(E / 'shadow').write_text(SHADOW.replace('badrow:SENTINELBADHASH:abc:', 'badrow:SENTINELBADHASH:19990:'))
os.chmod(E / 'shadow', 0o600)
is_(publish().returncode, 0, 'publish: succeeds once every row is well formed')

# ---- reader: passwd -S -------------------------------------------------
r = run('passwd -S', user='selfa')
is_((r.returncode, r.stdout, r.stderr), (0, 'selfa P 2024-10-04 0 99999 7 -1\n', ''), 'passwd -S: implicit self')
r = run('passwd -S selfa', user='selfa')
is_((r.returncode, r.stdout), (0, 'selfa P 2024-10-04 0 99999 7 -1\n'), 'passwd -S: explicit own name')
r = run('passwd -S', user='peerb')
is_(r.stdout, 'peerb P 2023-05-23 1 90 14 30\n', 'passwd -S: all aging fields set')
is_(run('passwd -S', user='lockd').stdout, 'lockd L 2024-03-18 0 99999 7 -1\n', 'passwd -S: L')
is_(run('passwd -S', user='nopw').stdout, 'nopw NP 2024-06-26 0 99999 7 -1\n', 'passwd -S: NP')
is_(run('passwd -S', user='starl').stdout, 'starl L 2024-08-15 -1 -1 -1 -1\n', 'passwd -S: empty aging fields')
r = run('passwd -S peerb', user='selfa')
is_((r.returncode, r.stdout), (1, ''), 'passwd -S other: refused')
ok('You may not view or modify password information for peerb.' in r.stderr, 'passwd -S other: refused in Debian\'s words', r.stderr)
r = run('passwd -S root', user='selfa')
ok(r.returncode == 1 and r.stdout == '' and 'You may not view or modify password information for root.' in r.stderr, 'passwd -S root as user: refused', r.stderr)
r = run(f'IFS= read -r x < {SD}/peerb && echo READ', user='selfa')
ok(r.returncode != 0 and 'READ' not in r.stdout and 'Permission denied' in r.stderr,
   'shared gid 100: selfa cannot open peerb record', r.stderr)
r = run(f'IFS= read -r x < {SD}/selfa && echo "$x"', user='peerb')
ok(r.returncode != 0 and 'bashos' not in r.stdout, 'shared gid 100: peerb cannot open selfa record')
r = run(f'echo x > {SD}/selfa', user='selfa')
ok(r.returncode != 0, 'record: not writable by its subject')
r = run(f'echo x > {SD}/forged', user='selfa')
ok(r.returncode != 0 and not (SD / 'forged').exists(), 'record dir: subject cannot create entries')
r = run('passwd published-status', user='selfa')
is_((r.returncode, r.stdout), (0, 'selfa P 20000 0 99999 7 -1 -1\n'), 'published-status: own fields')
r = run('passwd published-status peerb', user='selfa')
is_((r.returncode, r.stdout), (1, ''), 'published-status: other account refused')

# ---- reader: chage -l --------------------------------------------------
if BOX:
    rr = chage('-l selfa')
    ru = chage('-l selfa', user='selfa')
    is_((ru.returncode, ru.stdout, ru.stderr), (0, rr.stdout, ''), 'chage -l own: same seven lines as root')
    is_(ru.stdout.splitlines()[0], 'Last password change\t\t\t\t\t: Oct 04, 2024', 'chage -l own: C-locale date')
    rr = chage('-l peerb')
    ru = chage('-l peerb', user='peerb')
    is_(ru.stdout, rr.stdout, 'chage -l own, all fields: same as root')
    ok('Password inactive\t\t\t\t\t: Sep 20, 2023' in ru.stdout, 'chage -l: inactive date', ru.stdout)
    is_(chage('-l -i peerb', user='peerb').stdout, chage('-l -i peerb').stdout, 'chage -l -i own: same as root')
    is_(chage('-l starl', user='starl').stdout, chage('-l starl').stdout, 'chage -l own, empty fields: same as root')
    r = chage('-l peerb', user='selfa')
    is_((r.returncode, r.stdout, r.stderr), (1, '', 'chage: cannot read /etc/shadow\n'), 'chage -l other: refusal kept')
    r = chage('-l root', user='selfa')
    is_((r.returncode, r.stderr), (1, 'chage: cannot read /etc/shadow\n'), 'chage -l root as user: refusal kept')
    r = chage(f'-l -P {T} selfa', user='selfa')
    is_((r.returncode, r.stderr), (1, f'chage: cannot read {T}/etc/shadow\n'), 'chage -P DIR: no record fallback under a prefix')
    r = chage('-M 30 selfa', user='selfa')
    ok(r.returncode != 0, 'chage edit as user: still refused')
else:
    for i in range(10):
        ok(True, '# SKIP chage checks need --box')

# ---- fail closed -------------------------------------------------------
def restore():
    r = publish()
    assert r.returncode == 0, r.stderr


os.unlink(SD / 'selfa')
r = run('passwd -S', user='selfa')
is_((r.returncode, r.stdout), (1, ''), 'missing record: passwd -S fails')
ok(r.stderr.rstrip().endswith('Permission denied') and 'denied.' not in r.stderr,
   'missing record: original "Permission denied" text', r.stderr)
if BOX:
    is_(chage('-l selfa', user='selfa').stderr, 'chage: cannot read /etc/shadow\n', 'missing record: chage refusal')
else:
    ok(True, '# SKIP needs --box')
restore()

# a shadow rewrite by a tool that does not republish (rename, new inode)
sh('cp', '-p', str(E / 'shadow'), str(E / '.shadow.new'))
os.rename(E / '.shadow.new', E / 'shadow')
r = run('passwd -S', user='selfa')
is_((r.returncode, r.stdout), (1, ''), 'stale after rename: passwd -S refuses')
ok('out of date or invalid' in r.stderr, 'stale after rename: says so', r.stderr)
if BOX:
    r = chage('-l selfa', user='selfa')
    is_((r.returncode, r.stdout, r.stderr), (1, '', 'chage: account status for selfa is out of date or invalid\n'),
        'stale after rename: chage refuses')
else:
    ok(True, '# SKIP needs --box')
restore()
# an in-place edit (same inode: mtime/ctime/size)
with open(E / 'shadow', 'a') as f:
    f.write('')
os.utime(E / 'shadow')
is_(run('passwd -S', user='selfa').returncode, 1, 'stale after in-place touch: refused')
restore()
os.chmod(E / 'shadow', 0o640)
is_(run('passwd -S', user='selfa').returncode, 1, 'stale after chmod (ctime): refused')
os.chmod(E / 'shadow', 0o600)
restore()
is_(run('passwd -S', user='selfa').returncode, 0, 'republished: readable again')

good = (SD / 'selfa').read_bytes()


def tamper(text, name='selfa'):
    # rewrite content in place as root; inode, owner and ACL stay
    with open(SD / name, 'wb') as f:
        f.write(text)


cases = [
    ('state X', good.replace(b'state P', b'state X')),
    ('hash in state', good.replace(b'state P', b'state SENTINELSELFHASH')),
    ('non-integer day', good.replace(b'min 0', b'min 0x1')),
    ('negative day', good.replace(b'min 0', b'min -5')),
    ('wrong uid', good.replace(b'uid 4101', b'uid 4102')),
    ('wrong user', good.replace(b'user selfa', b'user peerb')),
    ('extra line', good + b'hash SENTINELSELFHASH\n'),
    ('missing line', good.replace(b'warn 7\n', b'')),
    ('no final newline', good.rstrip(b'\n')),
    ('bad magic', good.replace(b'bashos-account-status 1', b'bashos-account-status 2')),
    ('raw shadow row', b'selfa:SENTINELSELFHASH:20000:0:99999:7:::\n'),
]
for label, text in cases:
    tamper(text)
    r = run('passwd -S', user='selfa')
    ok(r.returncode == 1 and r.stdout == '' and 'SENTINEL' not in r.stderr and 'out of date or invalid' in r.stderr,
       f'invalid record ({label}): refused, nothing copied', r.stdout + r.stderr)
tamper(good)
is_(run('passwd -S', user='selfa').returncode, 0, 'restored content: accepted')

# protection checks
os.chmod(SD / 'selfa', 0o460)
is_(run('passwd -S', user='selfa').returncode, 1, 'record group-writable mode: refused')
restore()
os.chown(SD / 'selfa', 4101, -1)
is_(run('passwd -S', user='selfa').returncode, 1, 'record owned by the subject: refused')
restore()
os.removexattr(SD / 'selfa', 'system.posix_acl_access')
os.chmod(SD / 'selfa', 0o444)
is_(run('passwd -S', user='selfa').returncode, 1, 'record without the named-uid ACL (world-readable): refused')
restore()
os.link(SD / 'selfa', SD / '.extra-link')
is_(run('passwd -S', user='selfa').returncode, 1, 'record with a second link: refused')
os.unlink(SD / '.extra-link')
os.rename(SD / 'selfa', SD / 'selfa.real')
os.symlink('selfa.real', SD / 'selfa')
is_(run('passwd -S', user='selfa').returncode, 1, 'record symlink: refused')
r = publish()
ok(r.returncode == 1 and 'selfa is not a status record; left in place' in r.stderr and (SD / 'selfa').is_symlink(),
   'publish leaves a symlink in place, reports it and fails', r.stderr)
is_(run('passwd -S', user='selfa').returncode, 1, 'record symlink left in place: still refused')
os.unlink(SD / 'selfa')
restore()
is_(records(), ['badrow', 'lockd', 'nopw', 'peerb', 'selfa', 'starl'], 'publish prunes a stray record (selfa.real)')
os.chmod(SD, 0o731)
is_(run('passwd -S', user='selfa').returncode, 1, 'group-writable record directory: refused')
r = publish()
ok(r.returncode == 1 and 'not a root-owned directory' in r.stderr, 'publish refuses an unsafe directory', r.stderr)
os.chmod(SD, 0o711)
restore()

# ---- root path regressions ---------------------------------------------
want_root = 'selfa P 2024-10-04 0 99999 7 -1\n'
is_(run('passwd -S selfa').stdout, want_root, 'root: passwd -S user from shadow')
is_(run('passwd -S root').stdout, 'root P 2022-01-08 0 99999 7 -1\n', 'root: passwd -S root')
is_(run('passwd -S').stdout, 'root P 2022-01-08 0 99999 7 -1\n', 'root: implicit self')
if BASE:
    for user, cmd in (('root', 'passwd -S selfa'), ('root', 'passwd -S peerb'), ('root', 'passwd -S'),
                      ('selfa', 'passwd -S peerb'), ('root', 'passwd -S nosuch')):
        n, b = run(cmd, user=user), run(cmd, user=user, shell=BASE)
        is_((n.returncode, n.stdout, n.stderr.replace(SHELL, 'SH')),
            (b.returncode, b.stdout, b.stderr.replace(BASE, 'SH')), f'baseline parity as {user}: {cmd}')
    shutil.move(str(SD), '/run/bash-os/account-status.off')
    n, b = run('passwd -S', user='selfa'), run('passwd -S', user='selfa', shell=BASE)
    is_((n.returncode, n.stdout, n.stderr.replace(SHELL, 'SH')), (b.returncode, b.stdout, b.stderr.replace(BASE, 'SH')),
        'no record directory: user sees the baseline refusal')
    shutil.move('/run/bash-os/account-status.off', str(SD))
else:
    for i in range(6):
        ok(True, '# SKIP baseline parity needs --baseline')
if BOX and OLDBOX:
    for args in ('-l selfa', '-l peerb', '-l -i peerb', '-l starl', '-l nosuch'):
        n, o = chage(args), chage(args, box=OLDBOX)
        is_((n.returncode, n.stdout, n.stderr), (o.returncode, o.stdout, o.stderr), f'root chage {args}: unchanged')
    os.chmod(E / 'shadow', 0o600)
else:
    for i in range(5):
        ok(True, '# SKIP root chage parity needs --box and --box-baseline')


# ---- publication scope: only status data, only the right directory ----
restore()   # the parity checks above chmod'ed the shadow file
fxcopy()
(FXD / 'keep.txt').write_text('unrelated\n')
(FXD / 'owned').write_text('x\n')
os.chown(FXD / 'owned', 4101, 100)
(FXD / 'subdir').mkdir()
(FXD / 'subdir' / 'inner').write_text('inner\n')
os.symlink('/etc/hostname', FXD / 'link')
(FXD / 'peerb').write_text('not a record\n')
(FXD / 'gone').write_bytes(good)
(FXD / '+selfa.AbC123').write_text('bashos-acc')
r = run('passwd publish-status', env=FXENV)
is_(r.returncode, 1, 'explicit dir: foreign entries make the run fail')
ok(all(f'unexpected entry {n} left in {FXD}' in r.stderr for n in ('keep.txt', 'owned', 'subdir', 'link')),
   'explicit dir: each foreign entry is reported', r.stderr)
ok(f'{FXD}/peerb is not a status record; left in place' in r.stderr, 'explicit dir: foreign file under an account name reported', r.stderr)
is_(sorted(os.listdir(FXD)), ['badrow', 'keep.txt', 'link', 'lockd', 'nopw', 'owned', 'peerb', 'selfa', 'starl', 'subdir'],
    'explicit dir: foreign entries kept, stray record and temp removed, records written')
def probe(f):
    try:
        return f()
    except OSError as e:
        return repr(e)


is_((probe(lambda: (FXD / 'peerb').read_text()), probe(lambda: (FXD / 'subdir' / 'inner').read_text()),
     probe(lambda: (FXD / 'keep.txt').read_text()), probe(lambda: os.readlink(FXD / 'link')),
     probe(lambda: os.stat(FXD / 'owned').st_uid)),
    ('not a record\n', 'inner\n', 'unrelated\n', '/etc/hostname', 4101), 'explicit dir: foreign contents untouched')
r = run('passwd -S', user='selfa', env=FXENV)
is_((r.returncode, r.stdout), (0, 'selfa P 2024-10-04 0 99999 7 -1\n'), 'explicit dir: fixture record readable')
r = run('passwd -S', user='peerb', env=FXENV)
ok(r.returncode == 1 and 'out of date or invalid' in r.stderr, 'explicit dir: foreign file is not taken as a record', r.stderr)
for n in ('keep.txt', 'owned', 'link', 'peerb', 'gone'):
    if (FXD / n).is_symlink() or (FXD / n).exists():
        os.unlink(FXD / n)
shutil.rmtree(FXD / 'subdir', ignore_errors=True)
is_(run('passwd publish-status', env=FXENV).returncode, 0, 'explicit dir: clean once the foreign entries are gone')

inodes = {n: os.stat(SD / n).st_ino for n in records()}
for label, d in (('by name', str(SD)), ('by another path', '/run/bash-os/../bash-os/./account-status')):
    r = run('passwd publish-status', env=dict(FXENV, BASHOS_ACCOUNT_STATUS_DIR=d))
    ok(r.returncode == 1 and 'is the system record directory' in r.stderr,
       f'fixture files refused in the system directory ({label})', r.stderr)
r = run('passwd lock selfa', env=dict(FXENV, BASHOS_ACCOUNT_STATUS_DIR=str(SD)))
ok(r.returncode == 0 and 'not republished' in r.stderr, 'fixture mutation: no republish into the system directory', r.stderr)
is_({n: os.stat(SD / n).st_ino for n in records()}, inodes, 'system records untouched by fixture publication')
is_(selfa_s0 := run('passwd -S', user='selfa').stdout, 'selfa P 2024-10-04 0 99999 7 -1\n', 'system record still current')
run('passwd unlock selfa', env=dict(FXENV, BASHOS_ACCOUNT_STATUS_DIR=str(SD)))

SCR = Path('/run/scratchdir')
SCR.mkdir(mode=0o711)
(SCR / 'foreign').write_text('keep\n')
(SCR / 'selfa').write_bytes(good)
os.chmod(SCR / 'selfa', 0o440)
XENV = {'BASHOS_ACCOUNT_STATUS_DIR': str(SCR)}
r = run('passwd lock selfa', env=XENV)
ok(r.returncode == 0 and sorted(os.listdir(SCR)) == ['foreign', 'selfa'] and (SCR / 'selfa').read_bytes() == good,
   'exported dir + system files: a real mutation neither prunes nor writes there', r.stderr + repr(os.listdir(SCR)))
r = run('passwd -S', user='selfa')
ok(r.returncode == 0 and r.stdout.startswith('selfa L '), 'exported dir + system files: system record current', r.stdout + r.stderr)
r = run('passwd unlock selfa', env=XENV)
r = run('passwd publish-status', env=XENV)
ok(r.returncode == 0 and 'BASHOS_ACCOUNT_STATUS_DIR is ignored for /etc/passwd and /etc/shadow' in r.stderr and
   sorted(os.listdir(SCR)) == ['foreign', 'selfa'], 'publish-status + system files: override ignored, said so', r.stderr)
r = run('passwd -S', user='selfa', env=XENV)
is_((r.returncode, r.stdout), (0, 'selfa P 2024-10-04 0 99999 7 -1\n'), 'reader + system files: reads the system directory')
r = run('passwd published-status', user='selfa', env=XENV)
is_((r.returncode, r.stdout), (0, 'selfa P 20000 0 99999 7 -1 -1\n'), 'published-status + system files: system directory')

# ---- account names: the system rule, writer and reader alike -----------
P0, S0 = (E / 'passwd').read_text(), (E / 'shadow').read_text()
(E / 'passwd').write_text(P0 + 'web.adm:x:4107:100::/var/empty:/bin/bash\nhost$:x:4108:100::/var/empty:/bin/bash\n'
                          '9999:x:4109:100::/var/empty:/bin/bash\nMix_Ed-1:x:4112:100::/var/empty:/bin/bash\n'
                          'root:x:4111:100::/var/empty:/bin/bash\n')
(E / 'shadow').write_text(S0 + 'web.adm:SENTINELNEWHASH:20000:-1:-1:-1:-1:-1:\nhost$:!SENTINELNEWHASH:20001:0:99999:7:::\n'
                          '9999:SENTINELNEWHASH:20002:0:99999:7:::\nMix_Ed-1:SENTINELNEWHASH:20003:0:99999:7:::\n')
os.chmod(E / 'shadow', 0o600)
UIDS.update({'web.adm': (4107, 100), 'host$': (4108, 100), '9999': (4109, 100), 'Mix_Ed-1': (4112, 100), 'dupr': (4111, 100)})
r = publish()
is_(r.returncode, 1, 'names: an unsupported name fails the run')
ok('account status: 9999: name not supported; not published' in r.stderr and 'partly published; 1 account not published' in r.stderr,
   'names: the unsupported name is reported', r.stderr)
ok({'web.adm', 'host$', 'Mix_Ed-1'} <= set(records()) and '9999' not in records() and 'root' not in records(),
   'names: dotted, $-suffixed and mixed-case names published; all-digit and duplicate root not', repr(records()))
for u in ('web.adm', 'host$', 'Mix_Ed-1'):
    ru, rr = run('passwd -S', user=u), run(f"passwd -S '{u}'")
    is_((ru.returncode, ru.stdout, ru.stderr), (0, rr.stdout, ''), f'names: {u} passwd -S same as root')
is_(run('passwd -S', user='web.adm').stdout, 'web.adm P 2024-10-04 -1 -1 -1 -1\n', 'names: literal -1 fields shown as root shows them')
r = run('passwd published-status web.adm', user='web.adm')
is_((r.returncode, r.stdout), (0, 'web.adm P 20000 -1 -1 -1 -1 -1\n'), 'names: published-status for a dotted name')
if BOX:
    for u in ('web.adm', 'host$'):
        ru, rr = chage(f"-l '{u}'", user=u), chage(f"-l '{u}'")
        is_((ru.returncode, ru.stdout, ru.stderr), (0, rr.stdout, ''), f'names: {u} chage -l same as root')
else:
    for i in range(2):
        ok(True, '# SKIP chage checks need --box')
r = run('passwd -S', user='9999')
ok(r.returncode == 1 and r.stdout == '' and r.stderr.rstrip().endswith('Permission denied'),
   'names: unsupported name keeps the original refusal', r.stderr)
r = run('passwd -S root', user='dupr')
ok(r.returncode == 1 and r.stdout == '', 'names: a later duplicate root row gets nothing')
(E / 'passwd').write_text(P0)
(E / 'shadow').write_text(S0)
os.chmod(E / 'shadow', 0o600)
restore()
ok(not ({'web.adm', 'host$', '9999', 'Mix_Ed-1'} & set(records())), 'names: records removed with the accounts')

# ---- writers republish -------------------------------------------------
def selfa_s():
    return run('passwd -S selfa', user='selfa')


r = run('passwd lock selfa')
ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa L '), 'passwd lock: republished as L', r.stderr)
r = run('passwd unlock selfa')
ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa P '), 'passwd unlock: republished as P', r.stderr)
r = run('passwd -l selfa')
ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa L '), 'passwd -l: republished', r.stderr)
r = run('passwd -u selfa')
ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa P '), 'passwd -u: republished', r.stderr)
r = run('passwd expire selfa 19000')
is_((r.returncode, selfa_s().stdout), (0, 'selfa P 2022-01-08 0 99999 7 -1\n'), 'passwd expire: republished')
r = run('passwd -d nopw')
ok(r.returncode == 0 and run('passwd -S', user='nopw').stdout.startswith('nopw NP '), 'passwd -d: republished', r.stderr)
# aging options (r95-q-006): the shadow file keeps its mode and owner
before = os.stat(E / 'shadow')
r = run('passwd -n 2 -x 45 -w 6 -i 9 selfa')
after = os.stat(E / 'shadow')
is_((r.returncode, selfa_s().stdout.split()[3:]), (0, ['2', '45', '6', '9']), 'passwd -n/-x/-w/-i: republished')
is_((after.st_mode, after.st_uid, after.st_gid), (before.st_mode, before.st_uid, before.st_gid),
    'passwd -n/-x/-w/-i: shadow mode and owner kept')
r = run('passwd --maxdays -1 --inactive -1 selfa')
is_((r.returncode, selfa_s().stdout.split()[3:]), (0, ['2', '-1', '6', '-1']), 'passwd --maxdays/--inactive -1: republished')
r = run('passwd delete badrow')
ok(r.returncode == 0 and 'badrow' not in records(), 'passwd delete: record removed', r.stderr)
ok(selfa_s().returncode == 0, 'passwd delete: other records current')

# ordinary failures of the C mutators: the change is rolled back, the
# snapshot relinked the shadow file, and the records are republished
r = run('passwd unlock nopw')
ok(r.returncode == 1 and selfa_s().returncode == 0, 'passwd unlock refused (empty password): records still current',
   r.stderr + selfa_s().stderr)
# shadow-utils 4.17 leaves a '*' password as it is under -u and succeeds
# (r95-q-007); the stamped row is republished
r = run('passwd -u starl')
ok(r.returncode == 0 and run('passwd -S', user='starl').stdout.startswith('starl L '),
   'passwd -u on "*": unchanged password, records current', r.stderr)
# r95-q-007: -l stamps today, a refused -u (status 3) writes nothing and
# the records stay current, -d -e and LOGIN-first forms republish
import time
day = time.strftime('%Y-%m-%d', time.gmtime())
r = run('passwd -l nopw')
is_((r.returncode, r.stdout, run('passwd -S', user='nopw').stdout.split()[1:3]),
    (0, 'passwd: password changed.\n', ['L', day]), 'passwd -l: stamps today, republished')
before = (E / 'shadow').read_text()
r = run('passwd -u nopw')
ok(r.returncode == 3 and 'passwordless account' in r.stderr and (E / 'shadow').read_text() == before and
   run('passwd -S', user='nopw').stdout.startswith('nopw L ') and selfa_s().returncode == 0,
   'passwd -u refused ("!"): status 3, records still current', r.stderr)
r = run('passwd -d -e nopw')
is_((r.returncode, run('passwd -S', user='nopw').stdout), (0, 'nopw NP 1970-01-01 0 99999 7 -1\n'),
    'passwd -d -e: republished')
r = run('passwd nopw -q -l -x 40')
is_((r.returncode, r.stdout, run('passwd -S', user='nopw').stdout.split()[1:5]), (0, '', ['L', day, '0', '40']),
    'passwd LOGIN -q -l -x: republished')
(E / 'passwd').write_text((E / 'passwd').read_text() + 'noshad:x:4113:100::/var/empty:/bin/bash\n')
r = run('passwd expire noshad')
ok(r.returncode == 1 and selfa_s().returncode == 0, 'passwd expire without a shadow row fails: records still current',
   r.stderr + selfa_s().stderr)
r = run('passwd -x 30 noshad')
ok(r.returncode == 1 and 'no shadow entry for noshad' in r.stderr and selfa_s().returncode == 0,
   'passwd -x without a shadow row fails: records still current', r.stderr + selfa_s().stderr)
(E / 'passwd').write_text(''.join(l + '\n' for l in (E / 'passwd').read_text().splitlines() if not l.startswith('noshad:')))
restore()
if BOX:
    r = chage('-M 60 -I 5 -E 2030-01-01 selfa')
    ok(r.returncode == 0, 'chage edit as root', r.stderr)
    ru = chage('-l selfa', user='selfa')
    ok(ru.returncode == 0 and 'Maximum number of days between password change\t\t: 60' in ru.stdout and
       'Account expires\t\t\t\t\t\t: Jan 01, 2030' in ru.stdout, 'chage edit: republished for chage -l', ru.stdout + ru.stderr)
    is_(selfa_s().stdout, 'selfa P 2022-01-08 0 60 7 5\n', 'chage edit: republished for passwd -S')
    r = tool('usermod', '-L selfa')
    ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa L '), 'usermod -L: republished', r.stderr)
    r = tool('usermod', '-U selfa')
    ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa P '), 'usermod -U: republished', r.stderr)
    r = tool('useradd', '-u 4110 -g 100 -s /bin/bash newu')
    ok(r.returncode == 0 and 'newu' in records(), 'useradd: record published', r.stderr)
    UIDS['newu'] = (4110, 100)
    r = run('passwd -S', user='newu')
    ok(r.returncode == 0 and r.stdout.startswith('newu L '), 'useradd: new user reads own status', r.stdout + r.stderr)
    is_(acl('newu').splitlines()[1], 'user:4110:r--', 'useradd: new record names the new uid')
    r = tool('usermod', '-l renu newu')
    ok(r.returncode == 0 and 'renu' in records() and 'newu' not in records(), 'usermod -l: record follows rename', r.stderr)
    UIDS['renu'] = (4110, 100)
    ok(run('passwd -S', user='renu').stdout.startswith('renu L '), 'usermod -l: renamed user reads own status')
    r = tool('userdel', 'renu')
    ok(r.returncode == 0 and 'renu' not in records(), 'userdel: record removed', r.stderr)
    ok(selfa_s().returncode == 0, 'userdel: other records current')
    r = run(f'EDITOR="sed -i s/^selfa:\\([^:]*\\):[0-9]*:/selfa:\\1:20100:/" "$BASH" {BOX}/vipw.sh -s -q')
    ok(r.returncode == 0 and selfa_s().stdout.startswith('selfa P 2025-01-12 '), 'vipw -s: republished',
       r.stderr + selfa_s().stdout)
    # a writer run with fixture paths and no record directory override does not publish
else:
    for i in range(13):
        ok(True, '# SKIP account tool checks need --box')


# ---- shell writers: the missed writers and ordinary failure paths ------
if BOX:
    # pwck removing an orphan shadow row
    (E / 'shadow').write_text((E / 'shadow').read_text() + 'ghost:SENTINELBADHASH:19000:0:99999:7:::\n')
    restore()
    r = run(f'printf "y\\n" | "$BASH" {BOX}/pwck.sh -q')
    ok('ghost' not in (E / 'shadow').read_text() and selfa_s().returncode == 0,
       'pwck: orphan row removed, records republished', r.stderr + selfa_s().stderr)
    r = run(f'"$BASH" {BOX}/pwck.sh -q -r')
    ok(r.returncode == 0 and selfa_s().returncode == 0, 'pwck -r: no write, records still current', r.stderr)
    # shadowconfig on: its final chown/chmod of shadow come after pwconv
    # (passwd delete leaves badrow's gshadow line, which grpck -r rejects)
    (E / 'gshadow').write_text(''.join(l + '\n' for l in (E / 'gshadow').read_text().splitlines()
                                       if not l.startswith('badrow:')))
    r = run(f'"$BASH" {BOX}/shadowconfig.sh on')
    st = os.stat(E / 'shadow')
    ok(r.returncode == 0 and (st.st_gid, oct(st.st_mode & 0o777)) == (42, '0o640'),
       'shadowconfig on: shadow root:shadow 0640', r.stdout + r.stderr)
    r1, r2 = selfa_s(), chage('-l selfa', user='selfa')
    ok(r1.returncode == 0 and r1.stdout.startswith('selfa P ') and r2.returncode == 0,
       'shadowconfig on: passwd -S and chage -l current', r1.stdout + r1.stderr + r2.stderr)
    r = run(f'"$BASH" {BOX}/shadowconfig.sh on', env=failing('640 /etc/shadow '))
    ok(r.returncode == 1 and 'injected: chmod' in r.stderr and selfa_s().returncode == 0,
       'shadowconfig on, chmod fails after chown: records still current', r.stdout + r.stderr + selfa_s().stderr)
    os.chown(E / 'shadow', 0, 0)
    os.chmod(E / 'shadow', 0o600)
    restore()
    # useradd: the last rename fails, the installed files are rolled back
    r = run(f'"$BASH" {BOX}/useradd.sh -u 4114 -g 100 -s /bin/bash failu', env=failing('/etc/gshadow '))
    ok(r.returncode != 0 and 'injected: mv' in r.stderr and 'failu' not in (E / 'passwd').read_text() and
       'failu' not in (E / 'shadow').read_text(), 'useradd rollback: account not added', r.stderr)
    ok(selfa_s().returncode == 0 and 'failu' not in records(), 'useradd rollback: records republished', selfa_s().stderr)
    # userdel: the last rename fails, the installed files are rolled back
    r = tool('useradd', '-u 4114 -g 100 -s /bin/bash failu')
    assert r.returncode == 0, r.stderr
    r = run(f'"$BASH" {BOX}/userdel.sh failu', env=failing('/etc/gshadow '))
    ok(r.returncode != 0 and 'injected: mv' in r.stderr and 'failu:' in (E / 'passwd').read_text(),
       'userdel rollback: account kept', r.stderr)
    UIDS['failu'] = (4114, 100)
    ok(selfa_s().returncode == 0 and run('passwd -S', user='failu').returncode == 0,
       'userdel rollback: records republished', selfa_s().stderr)
    r = tool('userdel', 'failu')
    ok(r.returncode == 0 and 'failu' not in records(), 'userdel: then removed', r.stderr)
    # pwconv: shadow renamed in, then its chmod fails
    r = run(f'"$BASH" {BOX}/pwconv.sh', env=failing('0600 /etc/shadow '))
    ok(r.returncode == 1 and 'pwconv: failed to chmod /etc/shadow' in r.stderr and selfa_s().returncode == 0,
       'pwconv: chmod fails after the rename: records republished', r.stderr + selfa_s().stderr)
    os.chmod(E / 'shadow', 0o600)
    restore()
    # an exported fixture directory does not divert a shell tool's real refresh
    (SCR / 'foreign').write_text('keep\n')
    r = run(f'"$BASH" {BOX}/chage.sh -W 9 selfa', env=XENV)
    ok(r.returncode == 0 and sorted(os.listdir(SCR)) == ['foreign', 'selfa'] and (SCR / 'selfa').read_bytes() == good,
       'chage with an exported dir: nothing written or pruned there', r.stderr)
    ok(' 9 ' in selfa_s().stdout, 'chage with an exported dir: system record current', selfa_s().stdout)
    r = run(f'"$BASH" {BOX}/chage.sh -W 7 selfa')
else:
    for i in range(13):
        ok(True, '# SKIP shell writer checks need --box')

# concurrent writers: the cooperative lock serializes; the result is current
procs = [subprocess.Popen([SHELL, '--norc', '-c', f'for i in 1 2 3 4 5; do passwd lock {u}; passwd unlock {u}; done'],
                          env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True)
         for u in ('selfa', 'peerb', 'lockd')]
errs = [p.communicate()[1] for p in procs]
ok(all(p.returncode in (0, 1) for p in procs), 'concurrent writers: complete')
r1, r2 = selfa_s(), run('passwd -S', user='peerb')
ok(r1.returncode == 0 and r2.returncode == 0 and r1.stdout.startswith('selfa P ') and r2.stdout.startswith('peerb P '),
   'concurrent writers: final records current and readable', r1.stdout + r1.stderr + r2.stdout + r2.stderr + ''.join(errs))

# no ACL support: nothing is published, no fallback to wider access
nacl = Path('/run/noacl')
nacl.mkdir(mode=0o711)
mounted = subprocess.run(['mount', '-t', 'ramfs', '-o', 'mode=0711', 'noacl', str(nacl)]).returncode == 0
if mounted:
    # fixture account files: an explicit directory is honoured only for those
    os.chmod(nacl, 0o711)
    fxcopy()
    (nacl / 'stale').write_bytes(good)
    (nacl / 'unrelated').write_text('old\n')
    env = dict(FXENV, BASHOS_ACCOUNT_STATUS_DIR=str(nacl))
    r = run('passwd publish-status', env=env)
    ok(r.returncode == 3 and 'no POSIX ACL support' in r.stderr, 'no ACL support: publish fails with the blocker',
       f'rc={r.returncode} {r.stderr}')
    is_(sorted(os.listdir(nacl)), ['unrelated'], 'no ACL support: no record left, none widened, unrelated file kept')
    r = run('passwd -S', user='selfa', env=env)
    ok(r.returncode == 1 and r.stdout == '', 'no ACL support: user keeps the refusal')
else:
    for i in range(3):
        ok(True, '# SKIP ramfs mount unavailable in this namespace')

# shadow removed (pwunconv): publication removes every record
sh('cp', '-p', str(E / 'shadow'), '/run/shadow.keep')
os.unlink(E / 'shadow')
r = publish()
ok(r.returncode == 0 and records() == [], 'no shadow file: all records removed', r.stderr)
r = run('passwd -S', user='selfa')
ok(r.returncode == 1 and r.stdout == '', 'no shadow file: user status refused')
sh('cp', '-p', '/run/shadow.keep', str(E / 'shadow'))
restore()

# no ordinary-user output anywhere carried a password field
leaks = [(s, o) for s, o in outputs if any(x in o for x in SENTINELS)]
ok(not leaks, 'no sentinel password field in any ordinary-user output', repr(leaks[:3]))
print(f'1..{len(results)}')
print(f'# {sum(results)}/{len(results)} passed')
sys.exit(0 if all(results) else 1)
