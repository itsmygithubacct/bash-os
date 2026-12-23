#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare what git does in a repository of another user with the reference.

Usage: python3 tests/git-owner.py [BINARY]

The other users exist only in a user namespace of the test. It is skipped
where such a namespace cannot have more than one user.
"""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve()
GIT = shutil.which('git', path='/usr/bin:/bin')
NAMESPACE = ['unshare', '-Un', '--map-root-user', '--map-auto']

# $1 is the folder, $2 the shell under test or nothing for the reference.
SCRIPT = r'''
umask 022; cd "$1"; R=$1; shell=$2; ref=$3
export HOME=$R/home GIT_CONFIG_NOSYSTEM=1; mkdir home; unset SUDO_UID
for w in author committer; do "$ref" config --global $w.name a; "$ref" config --global $w.email a@example.com; done
make () {
    "$ref" init -q -b main $1; cd $1; echo a > a.b; mkdir sub; echo s > sub/s; "$ref" add .; "$ref" commit -qm 1
    "$ref" config filter.x.clean "touch $R/ran; cat"; echo '*.b filter=x' > .git/info/attributes
    "$ref" config alias.st "!touch $R/ran"; echo b > a.b; cd ..
}
for r in all dir tree mine; do make $r; done
"$ref" clone -q --bare mine bare; "$ref" clone -q --bare mine other; "$ref" -C mine worktree add -q ../linked
"$ref" -C mine worktree add -q ../moved
chown -R 7 all other; chown -R 7 dir/.git; chown 7 tree moved/.git
if [ "$shell" ]; then
    g () { "$shell" --noprofile --norc -c 'builtin git "$@"' git "$@"; }
else
    g () { "$ref" "$@"; }
fi
t () {
    local where=$1 out status=0; shift
    out=$(cd $where && g "$@" 2>&1 < /dev/null) || status=$?
    echo "[$where] ${*//$R/DIR} = $status"; echo "${out//$R/DIR}"
    if [ -e ran ]; then echo 'a program ran'; rm ran; fi
}
all () {
    local r
    for r in all all/sub all/.git dir tree mine linked moved bare other; do t $r rev-parse --git-dir; done
    for r in all dir tree mine moved; do t $r status -s; t $r st | sed -n 1,2p; done
}
all
# A link of one's own to what is another's counts for itself.
mkdir way far; ln -s "$R/other" way/bare; ln -s "$R/dir/.git" far/.git; ln -s "$R/dir" way/tree; ln -s "$R/mine" way/mine
"$ref" config --global protocol.file.allow always; "$ref" init -q -b main above
for r in way/bare far far/.git way/tree way/tree/.git way/mine way/../other; do
    t . ls-remote $r; t . clone -q $r copy; [ ! -e copy ] || { mv copy $(mktemp -d "$R/got.XXXXXX"); echo copied; }
    t above submodule add -q "$R/$r" "s${r//\//-}"
done
t . ls-remote way/bare/; t . clone -q way/bare/ copy | sed 1q
t above ls-files; t above config -f .gitmodules -l; "$ref" config --global --unset protocol.file.allow
for SUDO_UID in 7 8 x 7x ''; do export SUDO_UID; echo "SUDO_UID=$SUDO_UID"; t all status -s; t mine status -s; done; unset SUDO_UID
for r in all dir tree linked moved bare other; do t . ls-remote $r; t . clone -q $r copy; if [ -e copy ]; then mv copy copy-$r; echo copied; fi; done
for v in '*' "$R/all" "$R/all/" "$R/*" "$R" "$R/all/.git" "$R/other" '~/../all' . ''; do
    "$ref" config --global safe.directory "$v"; echo "safe.directory=${v//$R/DIR}"
    t all status -s; t all/sub status -s; t dir status -s; t other rev-parse --git-dir; t . ls-remote all
done
"$ref" config --global --unset safe.directory; all
# A file changed within the second it was added in, and given away: only its
# owner tells the two apart once the index is newer than both.
for i in 1 2 3; do
    "$ref" init -q again$i; cd again$i; echo a > f; "$ref" add f; echo b > f; chown 7 f; cd ..
done
sleep 1.1
for i in 1 2 3; do cd again$i; echo n > n; "$ref" add n; cd ..; t again$i status -s; done
'''


def run(directory, *shell):
    result = subprocess.run([*NAMESPACE, '/bin/bash', '--noprofile', '--norc', '-c', SCRIPT, 'owner',
                             directory, *(shell or ('',)), GIT],
                            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                 'GIT_AUTHOR_DATE': '1700000000 +0000', 'GIT_COMMITTER_DATE': '1700000000 +0000'},
                            capture_output=True, text=True, timeout=120)
    # What the namespace's other users own can be removed only from in there.
    subprocess.run([*NAMESPACE, 'chown', '-hR', '0', directory], check=True)
    return result


probe = subprocess.run([*NAMESPACE, 'true'], capture_output=True)
if probe.returncode or not GIT:
    print('SKIP: git-owner needs git and a user namespace with several users')
    sys.exit(0)
with tempfile.TemporaryDirectory(prefix='git-owner-') as first, \
        tempfile.TemporaryDirectory(prefix='git-owner-') as second:
    expected, actual = run(first), run(second, str(BINARY))
assert expected.stdout.count('dubious ownership') > 20 and expected.stdout.count('a program ran') > 5, expected
want, got = expected.stdout.splitlines(), actual.stdout.splitlines()
for number, pair in enumerate(zip(want, got)):
    assert pair[0] == pair[1], (number, want[max(number - 6, 0):number], *pair)
assert len(want) == len(got) and expected.stderr == actual.stderr, (expected.stderr, actual.stderr)
print(f'git-owner: {expected.stdout.count(chr(10) + "[")} commands agree')
