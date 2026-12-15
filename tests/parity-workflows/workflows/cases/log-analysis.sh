# SPDX-License-Identifier: MIT
# Merge two request logs, reject bad records and derive sorted reports.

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

fixture() { # fields: time host method path status bytes milliseconds
  mkdir logs reports || exit 1
  cat >logs/web1.log <<'EOF'
2001-02-03T00:00:01Z web1 GET /index 200 512 12
2001-02-03T00:00:03Z web1 GET /report 500 64 240
2001-02-03T00:01:05Z web1 GET /missing 404 32 7
malformed line
2001-02-03T00:02:07Z web1 GET /index 304 0 4
2001-02-03T00:02:09Z web1 POST /upload 201 128 105
EOF
  cat >logs/web2.log <<'EOF'
2001-02-03T00:00:02Z web2 GET /index 200 512 18
2001-02-03T00:01:04Z web2 POST /upload 201 128 95
2001-02-03T00:01:06Z web2 GET /report 200 2048 180
2001-02-03T00:02:08Z web2 GET /report 503 64 310
EOF
  printf '%s\n' '/index web-team' '/report data-team' '/upload web-team' >owners.txt
}

main() {
  need awk cat chmod cmp cut find join mkdir mktemp readlink rm sha256sum sort stat tac uniq
  begin
  fixture

  awk 'NF == 7 && $5 ~ /^[0-9]+$/ { print; next }
       { print FILENAME ":" FNR ": " $0 >"reports/rejected.txt" }' \
    logs/web1.log logs/web2.log >accepted.log
  check parse 0 $?
  sort -k1,1 accepted.log >reports/merged.log
  check merge 0 $?
  check merged-count 9 "$(awk 'END { print NR }' reports/merged.log)"
  check merged-hosts 'web1 web2 web1 web2 web1 web2 web1 web2 web1' \
    "$(awk '{ printf "%s%s", separator, $2; separator = " " }' reports/merged.log)"
  check rejected 'logs/web1.log:4: malformed line' "$(cat reports/rejected.txt)"
  check input-order-independent 0 \
    "$(tac accepted.log | sort -k1,1 | cmp - reports/merged.log >&2; echo $?)"

  cut -d ' ' -f 2 reports/merged.log | sort | uniq -c | awk '{ print $2, $1 }' >reports/hosts.txt
  check hosts $'web1 5\nweb2 4' "$(cat reports/hosts.txt)"

  awk '{ class[substr($5, 1, 1) "xx"]++ } END { for (c in class) print c, class[c] }' \
    reports/merged.log | sort >reports/classes.txt
  check status-classes $'2xx 5\n3xx 1\n4xx 1\n5xx 2' "$(cat reports/classes.txt)"

  awk '{ hits[$4]++; bytes[$4] += $6; time[$4] += $7 }
       END { for (p in hits) printf "%s %d %d %.1f\n", p, hits[p], bytes[p], time[p] / hits[p] }' \
    reports/merged.log | sort -k2,2nr -k1,1 >reports/paths.txt
  check path-ranking \
    $'/index 3 1024 11.3\n/report 3 2176 243.3\n/upload 2 256 100.0\n/missing 1 32 7.0' \
    "$(cat reports/paths.txt)"

  awk '{ minute = substr($1, 12, 5); total[minute]++; errors[minute] += ($5 >= 500) }
       END { for (m in total) print m, total[m], errors[m] }' \
    reports/merged.log | sort >reports/minutes.txt
  check minute-errors $'00:00 3 1\n00:01 3 0\n00:02 3 1' "$(cat reports/minutes.txt)"

  # Nearest-rank percentiles need a numeric, not lexical, ordering.
  cut -d ' ' -f 7 reports/merged.log | sort -n |
    awk '{ value[NR] = $1 }
         function rank(p) { return int((NR * p + 99) / 100) }
         END { print "median", value[rank(50)]; print "p90", value[rank(90)] }' >reports/latency.txt
  check latency-percentiles $'median 95\np90 310' "$(cat reports/latency.txt)"

  sort -k1,1 reports/paths.txt | join -a 1 -e none -o 0,1.2,2.2 - owners.txt >reports/owners.txt
  check join-owners \
    $'/index 3 web-team\n/missing 1 none\n/report 3 data-team\n/upload 2 web-team' \
    "$(cat reports/owners.txt)"

  summarize reports reports
  finish log-analysis
}

# The script itself arrives on stdin, so commands must not be able to read it.
main </dev/null
