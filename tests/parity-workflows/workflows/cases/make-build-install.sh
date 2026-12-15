# SPDX-License-Identifier: MIT
# Build, incremental rebuild, test, install and uninstall in a private prefix.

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
  mkdir -p project/src project/tests && cd project || exit 1
  cat >Makefile <<'EOF'
.RECIPEPREFIX = >
SHELL = /bin/sh
VERSION = 1.2.3
PREFIX = /nonexistent
EXPECTED = tests/expected.txt
MODULES = src/count.awk src/report.awk

.PHONY: all test install uninstall clean
.DELETE_ON_ERROR:

all: build/tally build/tally.awk

build:
> mkdir -p $@

build/tally: src/tally.in | build
> sed 's/@VERSION@/$(VERSION)/' src/tally.in >$@
> chmod 755 $@
> echo $@ >>rebuilt.log

build/tally.awk: $(MODULES) | build
> cat $(MODULES) >$@
> echo $@ >>rebuilt.log

test: all
> build/tally tests/input.txt >build/actual.txt
> cmp -s $(EXPECTED) build/actual.txt

install: all
> install -d -m 755 "$(PREFIX)/bin" "$(PREFIX)/share/tally"
> install -m 755 build/tally "$(PREFIX)/bin/tally"
> install -m 644 build/tally.awk "$(PREFIX)/share/tally/tally.awk"

uninstall:
> rm -f "$(PREFIX)/bin/tally" "$(PREFIX)/share/tally/tally.awk"
> rmdir "$(PREFIX)/share/tally" "$(PREFIX)/share" "$(PREFIX)/bin"

clean:
> rm -rf build
EOF
  cat >src/tally.in <<'EOF'
#!/bin/sh
if [ "${1-}" = --version ]; then
  echo 'tally @VERSION@'
  exit 0
fi
self=$(dirname -- "$0")
library=$self/tally.awk
[ -f "$library" ] || library=$self/../share/tally/tally.awk
exec awk -f "$library" "$@"
EOF
  cat >src/count.awk <<'EOF'
{ for (i = 1; i <= NF; i++) count[$i]++ }
EOF
  cat >src/report.awk <<'EOF'
END { for (word in count) print count[word], word | "sort -k1,1nr -k2,2" }
EOF
  printf 'red blue red\ngreen blue red\n' >tests/input.txt
  printf '3 red\n2 blue\n1 green\n' >tests/expected.txt
  touch -d @900000000 src/* tests/*
}

main() {
  need awk cat chmod cmp dirname find install make mkdir mktemp readlink rm rmdir \
    sed sh sha256sum sort stat touch
  begin
  local prefix="$work/private prefix"
  fixture

  make -q all >/dev/null 2>&1
  check needs-build 1 $?
  make -s all
  check build 0 $?
  check build-targets $'build/tally\nbuild/tally.awk' "$(cat rebuilt.log)"
  # Explicit times make the incremental steps independent of clock resolution.
  touch -d @1000000000 build/tally build/tally.awk
  make -q all
  check up-to-date 0 $?
  make -s test
  check test-target 0 $?

  # A failed recipe is reported as status 2 and blocks nothing already built.
  printf 'wrong\n' >tests/wrong.txt
  make -s test EXPECTED=tests/wrong.txt >/dev/null 2>&1
  check failing-test 2 $?

  : >rebuilt.log
  printf '# revised\n' >>src/report.awk
  touch -d @1100000000 src/report.awk
  make -s all
  check rebuild 0 $?
  check rebuild-only-stale build/tally.awk "$(cat rebuilt.log)"

  make -s install PREFIX="$prefix"
  check install 0 $?
  check installed-program-bytes 0 "$(cmp build/tally "$prefix/bin/tally" >&2; echo $?)"
  check installed-library-bytes 0 "$(cmp build/tally.awk "$prefix/share/tally/tally.awk" >&2; echo $?)"
  summarize prefix "$prefix"

  # The installed copy must work without the build tree.
  make -s clean
  check clean no "$([[ -e build ]] && echo yes || echo no)"
  check installed-version 'tally 1.2.3' "$("$prefix/bin/tally" --version)"
  check installed-output $'3 red\n2 blue\n1 green' "$("$prefix/bin/tally" tests/input.txt)"

  make -s uninstall PREFIX="$prefix"
  check uninstall 0 $?
  check prefix-empty '' "$(find "$prefix" -mindepth 1)"
  summarize project .
  finish make-build-install
}

# The script itself arrives on stdin, so commands must not be able to read it.
main </dev/null
