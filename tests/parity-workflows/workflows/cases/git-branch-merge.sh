# SPDX-License-Identifier: MIT
# Branching, clean, fast-forward and conflicting merges in a local repository.

# --- prelude (identical in every case; enforced by test_cases.py) ---
set -u
export LC_ALL=C TZ=UTC
unset BASH_ENV ENV CDPATH GLOBIGNORE POSIXLY_CORRECT TAR_OPTIONS XDG_CONFIG_HOME
unset MAKEFLAGS GNUMAKEFLAGS MFLAGS MAKEFILES MAKELEVEL ${!GIT_@}
umask 022
steps=0 failed=0 work=

need() { # TOOL...: declares the case's dependencies; exit 77 if any is absent
  local tool missing=0
  for tool; do
    command -v "$tool" >/dev/null 2>&1 || { echo "missing dependency: $tool" >&2; missing=1; }
  done
  ((missing == 0)) || exit 77
}

cleanup() {
  [[ -n $work ]] || return 0
  cd /
  chmod -R u+rwX -- "$work"
  rm -rf -- "$work"
}

begin() { # enter a private directory that is removed on exit
  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  work=$(mktemp -d "${TMPDIR:-/tmp}/workflow.XXXXXX") || exit 1
  work=$(cd -- "$work" && pwd -P) && cd -- "$work" || exit 1
  chmod g-s . && mkdir home tmp || exit 1
  export HOME=$work/home TMPDIR=$work/tmp
}

check() { # NAME EXPECTED ACTUAL
  steps=$((steps + 1))
  if [[ $2 == "$3" ]]; then
    printf 'ok %s\n' "$1"
  else
    failed=$((failed + 1))
    printf 'not ok %s expected=%q actual=%q\n' "$1" "$2" "$3"
  fi
}

summarize() { # LABEL DIRECTORY: sorted types, modes, links and content hashes
  local path full sum
  find "$2" -mindepth 1 -name .git -prune -o -printf '%P\n' | sort |
    while IFS= read -r path; do
      full=$2/$path
      if [[ -L $full ]]; then
        printf 'fs %s link %s -> %s\n' "$1" "$path" "$(readlink -- "$full")"
      elif [[ -d $full ]]; then
        printf 'fs %s dir %s %s\n' "$1" "$(stat -c %a -- "$full")" "$path"
      else
        sum=$(sha256sum <"$full")
        printf 'fs %s file %s %s %s\n' "$1" \
          "$(stat -c 'mode=%a links=%h size=%s' -- "$full")" "${sum%% *}" "$path"
      fi
    done
}

finish() { # CASE
  printf 'result %s steps=%d failed=%d\n' "$1" "$steps" "$failed"
  exit $((failed > 0))
}
# --- end prelude ---

day() { # fix both commit dates, so object names are reproducible
  export GIT_AUTHOR_DATE="2001-02-0$1T00:00:00+0000"
  export GIT_COMMITTER_DATE=$GIT_AUTHOR_DATE
}

record() { # DAY MESSAGE: commit the whole working tree
  day "$1"
  git add -A && git commit -q -m "$2"
}

main() {
  need cat chmod find git mkdir mktemp readlink rm sed sha256sum sort stat
  begin
  export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_PAGER=cat
  export GIT_AUTHOR_NAME='Fixture Author' GIT_AUTHOR_EMAIL=fixture@example.invalid
  export GIT_COMMITTER_NAME=$GIT_AUTHOR_NAME GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL
  local before parents

  git init -q -b main repo
  check init 0 $?
  cd repo || exit 1
  printf '%s\n' title=Inventory one=1 two=2 three=3 four=4 five=5 six=6 seven=7 eight=8 >stock.txt
  record 1 base
  check base-commit 0 $?
  git tag v1

  # Separate edits to one file on two branches combine without a conflict.
  git switch -q -c topic
  sed -i 's/^two=.*/two=20/' stock.txt
  record 2 'topic: raise two'
  printf 'notes\n' >notes.txt
  record 3 'topic: add notes'
  git switch -q main
  check topic-absent-on-main no "$([[ -e notes.txt ]] && echo yes || echo no)"
  sed -i 's/^eight=.*/eight=80/' stock.txt
  record 4 'main: raise eight'
  check merge-base "$(git rev-parse v1)" "$(git merge-base main topic)"
  day 5
  git merge -q --no-ff -m 'merge topic' topic >/dev/null
  check clean-merge 0 $?
  check clean-merge-content $'title=Inventory\none=1\ntwo=20\nthree=3\nfour=4\nfive=5\nsix=6\nseven=7\neight=80' "$(cat stock.txt)"
  read -ra parents <<<"$(git rev-list --parents -n 1 HEAD)"
  check clean-merge-parents 2 $((${#parents[@]} - 1))

  # A strictly newer branch moves main without another commit.
  git switch -q -c docs
  mkdir docs
  printf 'guide\n' >docs/guide.txt
  record 6 'docs: add guide'
  git switch -q main
  git merge -q --ff-only docs >/dev/null
  check fast-forward 0 $?
  check fast-forward-tip "$(git rev-parse docs)" "$(git rev-parse main)"

  # Competing edits stop the merge; abort restores main, resolution completes it.
  git switch -q -c clash
  sed -i 's/^title=.*/title=Warehouse/' stock.txt
  record 7 'clash: rename'
  git switch -q main
  sed -i 's/^title=.*/title=Catalogue/' stock.txt
  record 8 'main: rename'
  before=$(git rev-parse HEAD)
  git merge --ff-only clash >/dev/null 2>&1
  check diverged-ff-refused 128 $?
  day 9
  git merge --no-edit clash >/dev/null 2>&1
  check conflict-status 1 $?
  check conflict-state 'UU stock.txt' "$(git status --porcelain)"
  check conflict-markers $'<<<<<<< HEAD\ntitle=Catalogue\n=======\ntitle=Warehouse\n>>>>>>> clash' \
    "$(sed -n '1,5p' stock.txt)"
  git merge --abort
  check abort 0 $?
  check abort-tip "$before" "$(git rev-parse HEAD)"
  check abort-clean '' "$(git status --porcelain)"
  git merge --no-edit clash >/dev/null 2>&1
  check conflict-again 1 $?
  sed -i -e '/^<<<<<<< /d' -e '/^=======$/d' -e '/^>>>>>>> /d' \
    -e '/^title=Warehouse$/d' -e 's/^title=Catalogue$/title=Warehouse Catalogue/' stock.txt
  record 9 'merge clash'
  check resolved-commit 0 $?
  read -ra parents <<<"$(git rev-list --parents -n 1 HEAD)"
  check resolved-parents 2 $((${#parents[@]} - 1))
  check resolved-diff $'-title=Inventory\n+title=Warehouse Catalogue\n-two=2\n+two=20\n-eight=8\n+eight=80' \
    "$(git diff -U0 v1 HEAD -- stock.txt | sed -n '/^[-+][a-z]/p')"

  git branch -d topic docs clash >/dev/null
  check delete-merged-branches 0 $?
  check refs $'refs/heads/main\nrefs/tags/v1' "$(git for-each-ref --format='%(refname)')"
  check commit-count 9 "$(git rev-list --count HEAD)"
  check mainline $'merge clash\nmain: rename\ndocs: add guide\nmerge topic\nmain: raise eight\nbase' \
    "$(git log --first-parent --format=%s)"
  check tracked-files $'docs/guide.txt\nnotes.txt\nstock.txt' "$(git ls-files)"
  check final-clean '' "$(git status --porcelain)"
  printf 'data head %s\ndata tree %s\n' "$(git rev-parse HEAD)" "$(git rev-parse 'HEAD^{tree}')"
  summarize repo .
  finish git-branch-merge
}

# The script itself arrives on stdin, so commands must not be able to read it.
main </dev/null
