#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# git rebase by patches: --apply, --whitespace, -C and what goes with them.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit rebase status reset checkout log config branch reflog
set -e

git init -q -b main .
seq 1 20 > f
echo a > a
git add .
git commit -q -m base
git branch base
git checkout -q -b tip
sed 's/^5$/five /' f > g
mv g f
echo x > new
git add .
git commit -q -m 'one: a space' -m 'and a body'
git commit -q --allow-empty -m nothing
sed 's/^15$/ 	fifteen/' f > g
mv g f
printf 'end\n\n\n' >> f
git commit -q -a -m 'two: more'
git checkout -q main
sed 's/^3$/other/; s/^10$/x/' f > g
mv g f
git commit -q -a -m ours
git checkout -q -b clash base
sed 's/^5$/clash/' f > g
mv g f
git commit -q -a -m clash

show() {
    git log --format='%s%d %an %ad' --date=raw
    git status -s
    cat -A f
    git reflog --format=%gs -n 4
}
start() {
    git rebase --abort 2> /dev/null || :
    git checkout -q -f --detach tip
    git branch -q -f two
    git checkout -q two
    echo "== git rebase $*"
    git rebase "$@" 2> "$HOME/said" || echo "status $?"
    cat "$HOME/said"
}
again() {
    echo "== git rebase $*"
    git rebase "$@" 2> "$HOME/said" || echo "status $?"
    cat "$HOME/said"
}

start --apply main
again --skip
show
start --whitespace=fix main
again --skip
show
start --whitespace=fix base
again --skip
show
start -C1 main
again --skip
show
start --apply clash
git status
again main
again --edit-todo
again --continue
again --show-current-patch
printf 'solved\n' > f
git add f
git status
again --continue
again --abort
show
start --apply clash
again --quit
git status
git checkout -q -f two
start --whitespace=error main
again --abort
show

echo '=== changes put aside ==='
git checkout -q -f --detach tip
git branch -q -f two
git checkout -q two
echo mine >> a
git rebase --whitespace=nowarn --autostash main 2> "$HOME/said" |
    sed 's/: [0-9a-f]*$/:/' || :
cat "$HOME/said"
git rebase --skip 2> "$HOME/said"
cat "$HOME/said"
cat a
git reset -q --hard

echo '=== what does not go together ==='
start --apply -i main
start -m --apply main
start --whitespace=fix -m main
start --whitespace=fix -X ours main
start --apply --root
start --apply --exec true main
start --apply --keep-empty main
start --apply -r main
start --apply --autosquash main
start --whitespace=bad main
start -Cx main
git config rebase.updateRefs true
start --apply main
git config --unset rebase.updateRefs
git config rebase.backend apply
start clash
again --abort
start main
again --skip
show
