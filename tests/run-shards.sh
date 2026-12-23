#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Every check of run.sh is in exactly one part, and what belongs together is not split.
set -euo pipefail
cd "$(dirname "$0")/.."
unset BASHOS_TEST_SHARD     # this test is in one part itself
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# The part of run.sh that chooses, and all its checks, which only tell their number, group
# and name here. A file that a check reads for its arguments is there ($1 = yes) or not.
{ echo 'exec 2> /dev/null; there=$1; name=x; h=x; CC=true; BT=x; INC=(); mktemp(){ echo /T; }'
  echo 'cat(){ [[ $there != yes ]] || echo "$1"; }'
  sed -n '/^scratch=/,/^check(){/p' tests/run.sh | sed '$d;s/; trap .*//'
  echo 'check(){ key=; if in_shard "$@"; then w=; [[ $1 != build* && $2 != ./build.sh ]] || w=every; printf "%s|%s|%s|%s\n" "$numbered" "${key-}" "$w" "$1"; fi; }'
  sed -e ':a' -e '/\\$/{N;s/\\\n */ /;ba}' tests/run.sh | grep -E '^ *check ' | sed 's/^ *//'
} > "$work/list"
sed -i 's/local mine=\(.*\) key$/local mine=\1; key=/' "$work/list"; grep -q 'key=$' "$work/list"
all=$(bash "$work/list" yes); total=$(wc -l <<< "$all"); ((total > 600))
diff <(echo "$all") <(bash "$work/list" no) || { echo 'a check is known only by a file that another part lacks'; exit 1; }
builds=$(grep -c '|every|' <<< "$all")
for n in 2 6 8; do
  : > "$work/parts"
  for ((k = 1; k <= n; k++)); do
    BASHOS_TEST_SHARD=$k/$n bash "$work/list" yes > "$work/$k"; cat "$work/$k" >> "$work/parts"
    cmp "$work/$k" <(BASHOS_TEST_SHARD=$k/$n bash "$work/list" no)
  done
  cmp <(grep -v '|every|' <<< "$all" | sort) <(grep -v '|every|' "$work/parts" | sort) || { echo "$n parts: a check is missing or there twice"; exit 1; }
  for ((k = 1; k <= n; k++)); do cut -d'|' -f2 "$work/$k" | sort -u; done | grep . | sort | uniq -d > "$work/split" || :
  [[ ! -s $work/split ]] || { echo "$n parts: split:"; cat "$work/split"; exit 1; }
done
for bad in 0/3 4/3 x 1/ 1/100; do ! BASHOS_TEST_SHARD=$bad bash "$work/list" yes > /dev/null 2>&1 || { echo "$bad was accepted"; exit 1; }; done
echo "run-shards: $total checks, each in one part of 2, 6 and 8; $builds builds in all"
