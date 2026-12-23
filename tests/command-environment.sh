#!/usr/bin/env bash
# A command of ours starts programs with the variables as the shell has them at
# that moment, as a program that the shell starts would: with what was exported
# since, without what was unset or is no longer exported.
set -u
BASH_BIN=$(readlink -f "${1:-out/bash}")
work=$(mktemp -d) || exit 1
trap 'rm -r "$work"' EXIT
cd "$work" || exit 1
pass=0 fail=0

printf '%s\n' '#!/bin/sh' 'echo "new=$MY_NEW value=$MY_VALUE prefix=$MY_PREFIX gone=$MY_GONE hidden=$MY_HIDDEN" >> "$MY_LOG"' > show
chmod 755 show
printf 'b\na\n' > two
seq 200000 > long
printf 'all:\n\t@./show\n' > rules

try ()
{
  local want="new=1 value=now prefix=$1 gone= hidden=" got log
  log=$work/log.$((pass + fail))   # a program that ends late writes into its own
  : > "$log"
  env -i PATH=/usr/bin:/bin HOME="$work" TERM=xterm TMPDIR="$work" MY_LOG="$log" MY_VALUE=before MY_GONE=x MY_HIDDEN=x \
    timeout -k 2 20 setsid -w "$BASH_BIN" --norc --noprofile -c '
      export MY_NEW=1 MY_VALUE=now; unset MY_GONE; export -n MY_HIDDEN
      '"$2" > /dev/null 2>&1 < /dev/null
  read -r got < "$log" || got=
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    printf 'FAIL %s\n  want %s\n  got  %s\n' "$2" "$want" "$got"
  fi
}

for command in \
  'sort -S 40k --compress-program=./show long' \
  'tar -cf out.tar -I ./show two' \
  'tar -cf out.tar --checkpoint=1 --checkpoint-action=exec=./show two' \
  'tar -cf out.tar -L 10 -F ./show long' \
  "sed '1e ./show' two" \
  "awk 'BEGIN { system(\"./show\") }'" \
  "ex -s -c '!./show' -c q two" \
  "LESSOPEN='|./show %s' less two" \
  'make -f rules' \
  'xargs ./show < two' \
  'find two -exec ./show \;' \
  'ssh -F /dev/null -o ProxyCommand=./show nosuch.invalid true' \
  'scp -F /dev/null -o ProxyCommand=./show two nosuch.invalid:' \
  'sftp -F /dev/null -o ProxyCommand=./show nosuch.invalid'
do
  try '' "$command; :"
  try 1 "export MY_PREFIX=1; $command; :"
  try 1 "export MY_PREFIX=1; $command | cat"
  try 1 "f () { local -x MY_PREFIX=1; $command; }; f"
  case $command in
    LESSOPEN*) ;;
    *) try 1 "MY_PREFIX=1 $command; :"
       try '' "MY_PREFIX=1 true; $command; :" ;;
  esac
done

# An exported function gets there too, one that is no longer exported does not,
# and nothing that a command sets for itself stays for the next one.
printf '%s\n' '#!/usr/bin/env -S bash --norc' 'env | sort > "$MY_LOG"; "$1" 2> /dev/null; type -t called >> "$MY_LOG"; exit 0' > all
chmod 755 all
# Never with the real environment: what is in it could end up in a log.
clean () { env -i PATH=/usr/bin:/bin HOME="$work" TERM=xterm TMPDIR="$work" "$@"; }
check ()
{
  if [ "$2" = "$3" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    printf 'FAIL %s\n  want %s\n  got  %s\n' "$1" "$2" "$3"
  fi
}
clean MY_LOG="$work/log.all" "$BASH_BIN" --norc --noprofile -c 'called () { :; }; export -f called
  sort -S 40k --compress-program=./all long' > /dev/null 2>&1
check 'a function that is exported' function "$(tail -n 1 log.all)"
clean MY_LOG="$work/log.none" "$BASH_BIN" --norc --noprofile -c 'called () { :; }; export -f called; export -fn called
  sort -S 40k --compress-program=./all long' > /dev/null 2>&1
check 'a function that is no longer exported' 0 "$(grep -c called log.none)"
clean MY_LOG="$work/log.first" "$BASH_BIN" --norc --noprofile -c 'tar -cf out.tar -I ./all two; export MY_LOG=$MY_LOG.after
  { env A9=1 true; env -i true; git --git-dir=/none status; git -c a.b=c --exec-path=/none version; ssh-agent true
    ssh -G h; TZ=UTC date; make -f rules; su -c true nosuch; nohup true; setpriv --reset-env true; unshare true
    script -qc true /dev/null; man -w nosuch; lesspipe two; } > /dev/null 2>&1 < /dev/null
  tar -cf out.tar -I ./all two; :' > /dev/null 2>&1
check 'nothing stays of what commands set' "$(grep -v '^MY_LOG=\|^_=' log.first)" "$(grep -v '^MY_LOG=\|^_=' log.first.after)"

printf 'command-environment: %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
