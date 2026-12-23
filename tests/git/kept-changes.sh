#!/usr/bin/env bash
# What was changed and not committed stays as it is when a command moves the
# branch, or stops the command: switching, fast-forwards, merges, rebases,
# resets, mail patches, and giving any of them up.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch checkout switch merge rebase reset am format-patch stash status diff rm log cherry-pick revert
set -e

git init -q -b main .
printf 'x\n' > f.txt
git add f.txt
git commit -q -m first

# A repository with a and b, and a branch other that changes a.
fresh () {
    cd "$HOME"
    n=$((n + 1))
    git init -q -b main "r$n"
    cd "r$n"
    echo a > a; echo b > b; echo c > c
    git add .; git commit -q -m 1
    git checkout -q -b other
    echo A > a; git commit -q -am 2
    git checkout -q main
}
n=0
show () {
    echo "status $?"
    git status -sb
    git diff --cached --name-status
    for f in a b n; do test ! -e $f || cat $f; done
}

set +e
echo '=== switching ==='
fresh; echo n > n; git add n; git checkout -q other; show
fresh; echo bb > b; git add b; git checkout -q other; show
fresh; echo aa > a; git add a; git checkout -q other; show
fresh; git rm -q b; git checkout -q other; show
fresh; echo bb > b; git checkout -q other; show
fresh; echo bb > b; git add b; echo bbb >> b; git checkout -q other; show
fresh; echo A > a; git add a; git checkout -q other; show
fresh; rm b; git checkout -q other; show
fresh; echo n > n; git add n; echo nn >> n; git checkout -q --detach; show

echo '=== everything in the way is named ==='
fresh; git checkout -q other; echo z > z; git add z; echo B > b; git commit -q -am z
git checkout -q main; echo 1 > z; echo 2 > a; echo 3 > b; git checkout other; show
rm a b z; mkdir z; echo 1 > z/1; git checkout other; show
rm -r z; echo '*.o' > .gitignore; git checkout other; show

echo '=== a name that is taken ==='
fresh; git checkout -b other; git log --format=%s -1 other; git checkout -q -B other; git log --format=%s -1 other

echo '=== merging ==='
fresh; echo bb > b; git add b; git merge -q other; show
fresh; echo q > q; git add q; git commit -q -m q; echo bb > b; git add b; git merge -q -m m other; show
git reset -q; git merge -q -m m other; show

echo '=== giving a merge up ==='
fresh; echo aa > a; git commit -q -am aa; echo cc > c; git merge other; git merge --abort; show; cat c
git merge other > /dev/null; git checkout -b in-merge; git switch other; show
git reset -q --hard; echo q > q; git add q; git commit -q -m q; git log --format=%s -3

echo '=== rebasing ==='
fresh; echo q > q; git add q; git commit -q -m q; echo bb > b; git rebase other; show
git add b; git rebase other; show; echo bbb > b; git rebase other; show

echo '=== resetting ==='
fresh; echo aa > a; git reset --keep other; show; git add a; git reset --keep other; show
fresh; echo n > n; git add n; echo B > b; git add b; echo BB > b; git reset --keep other; show
fresh; echo aa > a; git reset --merge other; show; git add a; git reset --merge other; show
git reset --merge -- a; git rev-parse --short ORIG_HEAD

echo '=== patches from mail ==='
fresh; git format-patch -1 --stdout other > ../p; echo bb > b; git add b; git am -q ../p; show
git am --abort; show; git reset -q --hard; echo aa > a; git am -q ../p > /dev/null 2>&1; show; git am --abort; show

echo '=== a stash beside something staged ==='
fresh; echo s > a; git stash -q; echo bb > b; git add b; git stash pop -q; show
exit 0
