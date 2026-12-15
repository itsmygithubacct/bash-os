# SPDX-License-Identifier: MIT
# Archive a tree, restore it, detect damage and repair it from the archive.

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

fixture() {
  mkdir -p source/{bin,data,docs,empty,private,sealed} || exit 1
  printf 'first line\nsecond line\n' >source/docs/readme.txt
  printf 'name with spaces\n' >'source/docs/release notes.txt'
  printf '#!/bin/sh\necho running\n' >source/bin/run.sh
  printf 'head\000\001\377tail' >source/data/blob.bin
  : >source/data/zero.bin
  printf 'private\n' >source/private/settings.conf
  printf 'sealed\n' >source/sealed/record.txt
  ln source/data/blob.bin source/data/blob-hard.bin
  ln -s ../docs/readme.txt source/data/readme-link
  ln -s missing-target source/data/dangling
  chmod 750 source/bin/run.sh
  chmod 600 source/private/settings.conf
  chmod 400 source/sealed/record.txt
  chmod 711 source/empty
  chmod 700 source/private
  chmod 500 source/sealed
}

archive() { # DIRECTORY OUTPUT: ordering, ownership and times are normalized
  tar --create --file="$2" --format=gnu --sort=name --mtime=@1000000000 \
    --owner=0 --group=0 --numeric-owner -C "$1" .
}

main() {
  need chmod cmp cp diff find head ln mkdir mktemp readlink rm sha256sum sort stat tar
  begin
  local path
  fixture
  (cd source && find . -type f | sort |
    while IFS= read -r path; do sha256sum "$path"; done) >manifest.sha256
  summarize source source >source.summary

  archive source backup.tar
  check backup 0 $?
  cp -a source copy
  archive copy copy.tar
  check reproducible-archive 0 "$(cmp backup.tar copy.tar >&2; echo $?)"
  tar -tf backup.tar >/dev/null
  check archive-readable 0 $?

  # A restrictive umask must not alter permissions restored with -p.
  mkdir restored
  (umask 077; tar -xpf backup.tar --no-same-owner -C restored)
  check restore 0 $?
  summarize source restored >restored.summary
  check restored-metadata 0 "$(cmp source.summary restored.summary >&2; echo $?)"
  check restored-bytes '' "$(diff -r --no-dereference source restored)"
  check restored-binary 0 "$(cmp source/data/blob.bin restored/data/blob.bin >&2; echo $?)"
  check restored-hardlink yes \
    "$([[ restored/data/blob.bin -ef restored/data/blob-hard.bin ]] && echo yes || echo no)"
  check restored-copy-independent no \
    "$([[ restored/data/blob.bin -ef source/data/blob.bin ]] && echo yes || echo no)"
  check restored-symlink ../docs/readme.txt "$(readlink restored/data/readme-link)"
  check restored-dangling-link missing-target "$(readlink restored/data/dangling)"
  check restored-mtime 1000000000 "$(stat -c %Y restored/docs/readme.txt)"
  check restored-modes $'750\n600\n400\n711\n700\n500' \
    "$(cd restored && stat -c %a bin/run.sh private/settings.conf sealed/record.txt empty private sealed)"
  (cd restored && sha256sum -c --status ../manifest.sha256)
  check manifest-verifies 0 $?

  # Damage one file and lose another, then restore only those two members.
  printf 'tampered\n' >restored/docs/readme.txt
  rm restored/bin/run.sh
  (cd restored && sha256sum -c --status ../manifest.sha256) 2>/dev/null
  check damage-detected 1 $?
  check damage-listed \
    $'Only in source/bin: run.sh\nFiles source/docs/readme.txt and restored/docs/readme.txt differ' \
    "$(diff -rq --no-dereference source restored)"
  tar -xpf backup.tar --no-same-owner -C restored ./bin/run.sh ./docs/readme.txt
  check selective-restore 0 $?
  summarize source restored >repaired.summary
  check repaired-metadata 0 "$(cmp source.summary repaired.summary >&2; echo $?)"
  check repaired-bytes '' "$(diff -r --no-dereference source restored)"

  # Stop before the first regular member payload, after its header.
  head -c 1536 backup.tar >truncated.tar
  check truncated-rejected yes \
    "$(tar -xOf truncated.tar >/dev/null 2>&1 && echo no || echo yes)"

  summarize restored restored
  finish backup-restore
}

# The script itself arrives on stdin, so commands must not be able to read it.
main </dev/null
