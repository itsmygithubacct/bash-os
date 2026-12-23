#!/usr/bin/env bash
# Ranges with paths: a merge is judged by the parents that count, and those that
# a left-out commit has do not. The dates are out of order on purpose.
# Run through tests/git-parity.py, never on its own.
# requires: init add write-tree commit-tree update-ref log
set +e
git init -q -b main .
# The histories follow each other in one repository; each names its commits anew.
history() {
    while read -r number time parents content; do
        above=
        for parent in ${parents//,/ }; do [ "$parent" = - ] || above="$above -p t$parent"; done
        echo "$content" > a; git add a
        commit=$(GIT_AUTHOR_DATE="$time +0000" GIT_COMMITTER_DATE="$time +0000" git commit-tree $above -m "c$number" "$(git write-tree)")
        git update-ref "refs/heads/t$number" "$commit"
    done
}
ask() {
    echo "== $*"
    git log --format='%s < %P' "$@" | while read -r line; do
        for id in $(echo "$line" | grep -oE '[0-9a-f]{40}'); do line=${line/$id/$(git log -1 --format=%s $id)}; done
        echo "$line"
    done
}

(history one <<'H'
1 1700000100 - 1
2 1700000200 1 2
3 1700000300 2 3
4 1700000400 1 4
5 1700000500 4 5
6 1700000600 2,5 2
H
ask t3..t6 -- a; ask --full-history t3..t6 -- a; ask t6 ^t3 -- a; ask --first-parent t3..t6 -- a
ask --parents t3..t6 -- a; ask --boundary t3..t6 -- a; ask --no-merges --sparse t3..t6 -- a; ask --ancestry-path t3..t6; ask t6^- -- a)

(history two <<'H'
1 1700000060 - 5
2 1700000060 1 5
3 1700000120 2 e
5 1700000180 1 5
6 1700009880 5,3 e
7 1700009940 6,2 5
9 1700000060 - e
11 1700009760 6 e
12 1700009820 11 e
13 1700009520 12 d
16 1700009700 13,9 d
17 1700009400 16,9 e
18 1700009100 17 e
14 1700009580 13 d
19 1700009160 18,14 d
H
ask t19...t7 -- a; ask --left-right t19...t7 -- a; ask --boundary t19...t7 -- a; ask --topo-order --full-history t19...t7 -- a
ask t7...t19; ask --cherry-pick t19...t7 -- a; ask --first-parent --boundary t7..t19 -- a)

(history three <<'H'
1 1700000060 - 1
2 1700000060 1 1
3 1700000120 2 2
4 1700009820 3 2
5 1700009820 4 2
10 1700009640 5 2
11 1700009640 4 2
13 1700009700 10 2
14 1700009700 13 3
15 1700009760 14 3
16 1700009460 15 4
17 1700009460 11,14 2
H
ask t17 ^t16 ^t2; ask --ancestry-path t17 ^t16 ^t2; ask --ancestry-path t17 ^t2; ask --ancestry-path t17 ^t16
ask --full-history t17 ^t16 -- a; ask --full-history --parents t17 ^t2 -- a)

(history four <<'H'
16 1700009460 - e
17 1700009520 16 e
18 1700009560 17 e
19 1700009580 18 e
20 1700009580 - 0
24 1700009820 20 0
25 1700009520 24,19 e
26 1700009630 25 7
27 1700009640 26 7
H
ask --first-parent t27 -- a; ask --first-parent --parents t27 -- a; ask --parents t27 -- a; ask --first-parent --boundary t24..t27 -- a
ask --first-parent --topo-order --parents t27 -- a; ask --graph --first-parent t27 -- a; ask --reverse t27 -- a; ask --sparse --no-merges t27 -- a)

for words in 'nosuch -- a' 'nosuch..t1 -- a' '^nosuch -- a' 'nosuch' 't1^- -- a'; do git log $words > /dev/null; echo "$words: $?"; done
