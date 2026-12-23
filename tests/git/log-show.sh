#!/usr/bin/env bash
# git show and git log share their options: which commits a filter leaves, what
# of a merge is shown, prefixes, statuses, and git show with ranges and paths.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit checkout merge mv rm tag log show diff whatchanged
set +e
t=1700000000
at() { t=$((t + 100)); GIT_AUTHOR_DATE="$t +0000" GIT_COMMITTER_DATE="$t +0000" git "$@"; }
repo() {
    mkdir repo && cd repo && git init -q -b main . || return
    git config advice.nestedTag false
    printf '%s\n' {1..20} > a; echo needle > b; mkdir d; printf '%s\n' 5 6 7 8 9 > d/c
    git add .; at commit -qm one
    sed 's/^3$/three words here/' a > z; cat z > a; at commit -qam two; at tag -a -m 'the tag' v1
    git checkout -q -b side; sed 's/^17$/seventeen/' a > z; cat z > a; echo side > s; git add a s
    at commit -qm three; git mv b bb; at commit -qm 'four renames'
    git checkout -q main; sed 's/^1$/ONE/' a > z; cat z > a; echo needle >> d/c; at commit -qam five
    at merge -q --no-ff --no-commit side > /dev/null 2>&1; echo evil-needle > e
    sed 's/^10$/ten needle/' a > z; cat z > a; git add a e; at commit -qm 'six merges'
    sed 's/three words here/three other words here/' a > z; cat z > a; cp a a2; git add a a2; at commit -qm seven
    git checkout -q -b s2 HEAD~1; echo x > x; git add x; at commit -qm eight
    git checkout -q main; at merge -q --no-ff -m 'nine merges' s2 > /dev/null 2>&1
    git rm -q e; at commit -qm ten; at tag -a -m inner v2; at tag -a -m outer v3 v2
    echo new >> a; echo add > added; git add added a; echo more >> d/c
}
ask() {
    echo "== $*"
    git "$@" 2>&1 | tr '\0' '@'
    echo "status ${PIPESTATUS[0]}"
}

(repo
while read -r line; do ask $line; done <<'COMMANDS'
show HEAD HEAD
show -1 HEAD HEAD~2
show --skip=1 HEAD HEAD~2
show --reverse HEAD HEAD~2
show -g HEAD
show HEAD -- a
show HEAD~2 -- a
show HEAD~2 a
show a
show -- a
show HEAD~1 -- x
show -m HEAD~1 -- a
show HEAD~3 -- a b
show --stat HEAD~3 -- a
log main:b
show main:nosuch/x
show --grep=nope HEAD
show --grep=ten HEAD HEAD~2
show HEAD --merges
show HEAD~1 --merges -s
show HEAD HEAD~1 --no-merges --oneline
show --all -s --oneline
show --branches -s --oneline
show --tags -s --oneline
show --tags --oneline
show --do-walk -2 -s --oneline HEAD
show --do-walk --graph --oneline -s HEAD
show -S zzz HEAD
show -S needle HEAD HEAD~1 HEAD~2 HEAD~3 --oneline
show -G needle HEAD~4 HEAD~3
show -G needle -m HEAD~3 --oneline
show --boundary -s --oneline HEAD~2
show HEAD~2..HEAD
show --oneline HEAD~2..HEAD --stat
show ^HEAD~2 HEAD --oneline
show HEAD~1^! --oneline
show HEAD~1^@ --oneline -s
show HEAD~1^- --oneline -s
show HEAD~1^1...HEAD~1^2 --oneline
show --left-right HEAD~1^1...HEAD~1^2 --oneline -s
show --left-right HEAD --oneline -s
show --parents HEAD~1 -s
show --children HEAD~1 -s
show --source HEAD~1 v1 -s
show --source --all --oneline -s
show --no-walk=unsorted HEAD~3 HEAD --oneline -s
show --no-walk HEAD~3 HEAD --oneline -s
show v1 v3 main:a main:d HEAD
show v3 -s
show main:a main:b
show main: main:d
show HEAD main:d -- a
show v1 -- a
show --exit-code HEAD~1 HEAD
show --exit-code main:a
show --exit-code v3
show --exit-code -s HEAD
show -L1,3:a HEAD~2
show -L1,3:a main:a
show -L1,3:a v1
show -L1,3:a HEAD~2..HEAD
show -L1,3:a HEAD HEAD~1
show --diff-filter=D HEAD HEAD~2 --oneline
show --diff-filter=AM HEAD~3 HEAD~2 --oneline --name-status
show --diff-filter=d -s HEAD
show -C --diff-filter=AM HEAD~3
show --follow HEAD~3 -- bb
show --follow HEAD~2 -- a
show --full-diff HEAD~2 -- a
log --full-diff -p --oneline -- a
log --full-diff -p --graph --oneline -- a
log --full-diff --stat --parents --oneline -- a b
log --graph -p --oneline -- a
log --graph --stat --oneline -- a d
log --parents -p --oneline -- d
log --children --name-only --oneline -- a
log --pickaxe-all -S needle --name-only --oneline
log --pickaxe-all -G needle --stat --oneline
log -S needle --name-only --oneline
log -S needle --stat --oneline -m
log -G needle -p --oneline -c
log -G needle -p --oneline --cc
log -G needle --raw --oneline
log -G NEEDLE -i --oneline
log -S NEEDLE -i --oneline
log -G needle --diff-filter=M --name-status --oneline
log -G needle --follow --oneline -- a
log --first-parent -p --oneline
log --first-parent -m --stat --oneline
log --first-parent --diff-merges=off -p --oneline
log --first-parent --no-diff-merges -p --oneline
log --first-parent --cc --oneline
log --first-parent -c --name-status --oneline
log --diff-merges=on --oneline --exit-code
log --diff-merges=cc --stat --oneline
log --diff-merges=c -s --oneline
log --diff-merges=off -p --oneline
log -m --exit-code --oneline
log --cc --exit-code --oneline -1 HEAD~1
log --line-prefix=@@ --graph -p --oneline
log --line-prefix=@@ --graph --stat
log --line-prefix=@@ -p -m
log --line-prefix=@@ --cc
log --line-prefix=@@ -c --name-status --oneline
log --line-prefix=@@ --format=%s
log --line-prefix=@@ --format=%s%n
log --line-prefix=@@ --format=format:%s -p
log --line-prefix=@@ --format=format:%s%n%b --graph
log --line-prefix=@@ --format= --name-only
log --line-prefix=@@ -z --name-only
log --line-prefix=@@ -z --raw --oneline
log --line-prefix=@@ -L1,3:a --oneline
log --line-prefix=@@ --patch-with-stat -2
log --line-prefix=@@ --pretty=email -1
diff --cc HEAD
diff -c HEAD
diff --cc HEAD --name-only
diff --cc HEAD --stat
diff --cc HEAD~1
diff --cc --cached HEAD~1
diff --word-diff --stat
diff --quiet --exit-code
diff --quiet HEAD HEAD
diff --quiet --cc
diff -s --exit-code
diff --name-only --exit-code
whatchanged --oneline
whatchanged -m --oneline
whatchanged --cc --oneline
whatchanged -p --oneline -2
whatchanged --exit-code --oneline -- a
whatchanged --first-parent --oneline
log -q --oneline -2
log -q -p --oneline -2
show -q HEAD
show -q -p HEAD
show -s -p HEAD
show -p -s HEAD
show -p -q HEAD
log --word-diff
log --word-diff=porcelain -p
log --word-diff-regex=.
log --diff-merges=first-parent
log --diff-merges=first-parent -p
log --diff-merges=on
log --diff-merges=on --stat
log --diff-merges=separate
log --diff-merges=c
log --diff-merges=cc
log --diff-merges=cc --stat
log --diff-merges=combined --name-only
log --diff-merges=off -p
log --no-diff-merges --cc
log --first-parent -p --diff-merges=off
log --stat --word-diff
log --numstat --word-diff
log --summary --word-diff
log --stat -p --word-diff
log --patch-with-stat -2
log --no-patch --word-diff
log --word-diff -s
show --word-diff
show --name-only --word-diff
show --stat --word-diff
show --stat --diff-merges=first-parent HEAD~1
show --diff-merges=first-parent HEAD~1
show -s --word-diff
show --quiet --stat-width=30
show --quiet --stat
show --stat --quiet
show --quiet
show --quiet -p
show -p --quiet
show --quiet --raw
show --quiet --name-only
show --exit-code
show -R --exit-code
show --exit-code -s
show --quiet --exit-code
show --exit-code HEAD~1
show --exit-code --stat HEAD~4
show --exit-code v1
show --exit-code HEAD HEAD~1
show --check --exit-code
log --exit-code
log --exit-code -p
log --exit-code --stat -1
log --exit-code -s -1
log --exit-code -1 -p HEAD~1
log --exit-code --quiet -1
log --quiet -1
log --quiet -1 -p
log -1 -p --quiet
log --exit-code --max-count=0 -p
log --exit-code -p -- nothing
log --exit-code -p -1 --reverse
diff --quiet
diff --quiet HEAD
diff --quiet --cc HEAD~1
diff --quiet -c HEAD~4
diff --quiet --cc HEAD
diff --quiet HEAD~1 HEAD~1^1 HEAD~1^2
diff --quiet --cc HEAD~1 HEAD~1^1 HEAD~1^2
diff --exit-code --cc HEAD~4 HEAD~4^1 HEAD~4^2
diff --exit-code --cc HEAD
diff --quiet --cc HEAD~1 HEAD
diff --exit-code -s
diff --exit-code --stat
diff --exit-code -R
diff --quiet -R
diff --quiet --stat
diff --stat --quiet
log -Gneedle --oneline
log -m -Gneedle --oneline
log -m -Sneedle --oneline
log -c -Gneedle --oneline
log --cc -Sneedle --oneline
log --diff-merges=first-parent -Gneedle --oneline
log --diff-merges=first-parent -Sneedle --oneline
log --first-parent -Sneedle --oneline
log --first-parent -Gneedle --oneline
log --first-parent -m -Sneedle --oneline
log -m -Sneedle -p
log -m -Sneedle --stat
log -m -Gevil -p
log -Gneedle -p
log -Sneedle --name-status
log -Sneedle --pickaxe-all --name-status
log -m -Sneedle --pickaxe-all --name-status
log --cc -Gevil -p
log --cc -Gevil
log -c -Gevil --name-only
log --diff-merges=first-parent -Sneedle -p
log -m -Sneedle --oneline -- e
log -m --diff-filter=A --oneline
log -m --diff-filter=A --name-status
log -c --diff-filter=A --name-status
log --first-parent --diff-filter=A --oneline
log --diff-merges=first-parent --diff-filter=D --oneline
show -C --diff-filter=AM HEAD~4
show --diff-filter=AM HEAD~4
show --diff-filter=A HEAD~4
show --diff-filter=D HEAD~4
show --diff-filter=A HEAD~1
show -m --diff-filter=A HEAD~1
show --diff-filter=A --stat HEAD~4
show --diff-filter=D HEAD~3
show --diff-filter=M HEAD
show -Sneedle HEAD~4
show -Gneedle HEAD
show -Gnothing HEAD
show -Sneedle -m HEAD~4
log --parents --full-diff --name-only -- d/c
log --full-diff --name-only -- d/c
log --full-diff -p --graph -- d/c
diff --patch-with-stat --raw HEAD
log --no-walk HEAD^@ --oneline
log --no-walk HEAD~1^! --oneline
log --source --oneline HEAD^@
log --source --oneline HEAD~1^@
log --source --oneline HEAD~1^!
log --source --oneline HEAD~1^-
log --source --oneline HEAD~1^-2
log --source --oneline HEAD~1^1^@
log --source --oneline HEAD^@ -- a
show --line-prefix=@@ v1
show --line-prefix=@@ v3
show --line-prefix=@@ --stat v3
show --line-prefix=@@ HEAD
show --line-prefix=@@ HEAD~4
show --line-prefix=@@ main:b
show --line-prefix=@@ main:d
show --line-prefix=@@ main^{tree}
log --line-prefix=@@ -3 -p
log --line-prefix=@@ -3 --stat --graph
log --line-prefix=@@ -3 --oneline
show HEAD~1^! --oneline -s
show -s --oneline --topo-order HEAD -- a
show -s --oneline --children HEAD -- a
show -s --oneline --parents HEAD -- a
show -s --oneline --cherry-mark HEAD -- a
show --topo-order --oneline HEAD -- a
log --diff-filter=d --oneline
log --diff-filter=d --oneline -m
log --diff-filter=d --oneline --cc -s
log --diff-filter=d --oneline --diff-merges=c -s
log --diff-filter=d --oneline --diff-merges=1
log --diff-filter=d --oneline --exit-code
whatchanged --diff-filter=d --oneline -s
show --diff-filter=d --oneline -s HEAD HEAD~1 HEAD~3
log --diff-filter=d --oneline --full-diff
log --dd --oneline -- b
log --diff-merges=first-parent -p --oneline -- bb e
show -2 --oneline -s HEAD~1
show -2 --oneline HEAD~3 -- bb
show --stat -p -z HEAD~2
show -z --cc HEAD~3
show --abbrev=10 HEAD~3
show --full-index HEAD~3
show --abbrev=10 --raw -c HEAD~3
whatchanged --oneline --parents -- x
diff -S needle HEAD~3
diff -Gneedle --stat HEAD~3
diff -Gneedle --pickaxe-all --name-only HEAD~3
diff --quiet -Szzz HEAD~3
diff --exit-code -Gneedle
diff -S needle -G needle
diff --cached -G new
COMMANDS
)

# A working tree beside the index and a commit, all three at once.
(mkdir three && cd three && git init -q -b main . || exit
for f in same idx wt both rm gone mode back typ; do printf '1\n2\n3\n' > $f; done
git add .; at commit -qm one
echo idx >> idx; echo x >> both; echo b >> back; git add idx both back; git rm -q --cached gone
printf '1\n2\n3\n' > back; echo y >> both; echo w >> wt; rm rm; chmod +x mode; rm typ; ln -s q typ
echo new > new; git add new
for o in '' -c --stat --name-status --raw --name-only --quiet '--exit-code -s' --cached --shortstat '--stat -p'; do
    case $o in -c) ask diff -c HEAD;; *) ask diff --cc $o HEAD;; esac
done
ask diff --cc HEAD -- both mode rm
)
