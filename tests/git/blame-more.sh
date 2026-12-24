#!/usr/bin/env bash
# git blame with all it can be asked for: the forms programs read, lines that
# were moved and copied, ranges, reverse, commits to look past, and settings.
# Run through tests/git-parity.py, never on its own.
# requires: init add commit branch checkout merge mv blame annotate config tag
set -e

try() {
    local status=0
    echo "=== git $*"
    git "$@" 2>&1 || status=$?
    [ $status = 0 ] || echo "status $status"
}
when=1750000000
save() {        # author, message
    when=$((when + 100000))
    git add -A
    GIT_AUTHOR_NAME=$1 GIT_AUTHOR_EMAIL="${1%% *}@bash-os.test" GIT_AUTHOR_DATE="$when +0130" \
        GIT_COMMITTER_DATE="$when +0000" git commit -q -m "$2"
}

git init -q -b main .
for i in 1 2 3 4 5 6 7 8 9; do echo "line number $i of the first file"; done > f
printf 'int main (void)\n{\n    return count_the_lines (table);\n}\n' > o.c
save 'Ann One' 'the first'
printf 'static int count_the_lines (struct table *table)\n{\n    int sum = 0;\n    for (int i = 0; i < table->n; i++) sum += table->rows[i].length;\n    return sum;\n}\n\n' > new
cat new o.c > c.c; mv c.c o.c; rm new
save 'Bob Two' 'count them'
git mv f g
{ echo 'a new first line'; sed 's/number 3/number three/' g; } > t; mv t g
save 'Ann One' 'another name'
git tag -a -m 'a tag' v1
git checkout -q -b side HEAD~1
sed 's/number 8/NUMBER 8/' f > t; mv t f
save 'Zoë Three' 'the side'
git checkout -q main
sed 's/^    /\t/' o.c > t; mv t o.c
{ sed -n 6,9p g; sed '6,9d' g; } > t; mv t g
save 'Bob Two' 'only moved, and spaces'
GIT_AUTHOR_DATE='1750700000 +0000' GIT_COMMITTER_DATE='1750700000 +0000' \
    git merge -q --no-edit side > /dev/null 2>&1 || { git checkout -q --ours g; save 'Ann One' 'merged'; }
{ echo '// from o.c'; sed -n 1,6p o.c; } > copy.c
printf 'last' >> g
save 'Zoë Three' $'a copy\n\nand more'
moved=$(git rev-parse HEAD~2) old=$(git rev-list HEAD | tail -n 1)

for how in '' -b --root -l -s -t -f -n -e -c -w '-f -n -e' '-s -w' -M '-M -n' -C '-C -C' '-C -C -C' \
           '-C -C -C1' --abbrev=5 --abbrev=39 --abbrev=40 --no-abbrev --score-debug --minimal \
           --first-parent --color-lines --color-by-age --date=short --date=raw --date=unix \
           --date=rfc --date=iso-strict --date=format:%Y; do
    for file in g o.c copy.c; do try blame $how HEAD -- $file; done
done
for how in -p --line-porcelain --incremental '-p -M' '--incremental -C -C -C' '--incremental -M1'; do
    try blame $how HEAD -- g
    try blame $how HEAD -- copy.c
done
try annotate HEAD~1 g

echo '--- which lines'
for range in 2,4 4,2 3 ,2 2,+2 5,-2 /three/ '/three/,/number 6/' :main 0 99 /none/ 3,+0; do
    try blame -s "-L$range" HEAD -- g
done
try blame -s -L1,2 -L/number/,+1 -L8,9 HEAD -- g
try blame -s -L:count_the_lines HEAD -- o.c
try blame -s -L1,3 -L^/int/,+1 HEAD -- o.c

echo '--- which commits'
for revs in v1 v1..HEAD ^v1 'v1^!' HEAD^@ v1...side '--since=2025-06-19 HEAD' '--not v1 --not HEAD' \
            'HEAD v1' nosuch 'HEAD^{tree}'; do
    case $revs in ^v1) set -- "$revs" HEAD ;; *) set -- $revs ;; esac
    try blame -n "$@" -- g
done
try blame --reverse "$old..HEAD" -- f
try blame --reverse -p v1..HEAD -- g
try blame --reverse HEAD
try blame HEAD
# The usage is told in other words here.
for wrong in '' '-L1,2,3 g' '--no-such-option g'; do
    git blame $wrong 2> /dev/null || echo "blame $wrong: status $?"
done

echo '--- commits to look past'
printf '# only spaces\n%s\n\n' "$moved" > .git/skip
echo nonsense > .git/bad
git config blame.markIgnoredLines true
git config blame.markUnblamableLines true
for file in g o.c; do
    try blame --ignore-rev "$moved" HEAD -- $file
    try blame --ignore-revs-file .git/skip --incremental HEAD -- $file
    try blame --ignore-rev v1 --ignore-rev HEAD~1 HEAD -- $file
done
try blame --ignore-rev nosuch HEAD -- g
try blame --ignore-revs-file .git/bad HEAD -- g
try -c blame.ignoreRevsFile=.git/skip blame -s HEAD -- g
try -c blame.ignoreRevsFile=.git/skip blame -s --ignore-revs-file= HEAD -- g
printf '%s %s\n' "$(git rev-parse HEAD)" "$old" > .git/grafts
try blame -S .git/grafts HEAD -- g

echo '--- names and settings'
printf '# who\nAnn Now <now@bash-os.test> <ANN@bash-os.test>\n<b@bash-os.test> bob two <Bob@bash-os.test>\n' > .mailmap
try blame -e HEAD -- g
try blame -p HEAD -- o.c
rm .mailmap
for set in blame.date=short blame.date=foo blame.showRoot=true blame.blankBoundary=true \
           blame.showEmail=true blame.coloring=repeatedLines blame.coloring=highlightRecent \
           core.abbrev=12 core.abbrev=no; do
    try -c $set blame HEAD -- g
done
try -c color.blame.repeatedLines='bold red' blame --color-lines HEAD -- g
try -c color.blame.highlightRecent='red,2025-06-18,green,2025-06-20,blue' blame --color-by-age HEAD -- g

echo '--- the file as it is'
echo 'not committed' >> g
mkdir -p d
try blame -s g
try blame -s -M g
echo 'line number 4 of the first file' > d/other
try blame -s --contents d/other g
cd d
try blame -s --contents d/other ../g
try blame -s ../o.c
try blame -s nosuch
