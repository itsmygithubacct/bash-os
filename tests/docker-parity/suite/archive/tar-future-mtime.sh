# archive/tar-future-mtime: extract of a future mtime warns and still exits 0
# GNU tar 1.35: "tar: NAME: time stamp YYYY-MM-DD HH:MM:SS is N s in the future"
# The delta changes every run, so the number is normalized to N. Create, list,
# and a past member stay quiet. -m is covered by the wrapper test; this script
# is the extract the r73-g3-001 repro runs.
export LC_ALL=C TZ=UTC0
umask 022
# The archive and the extracted tree differ by implementation and are not
# the subject of the comparison. /tmp is outside the filesystem snapshot.
d=$(mktemp -d /tmp/tar-future.XXXXXX) || exit 1
trap 'rm -rf "$d"' EXIT
cd "$d" || exit 1
printf 'fut\n' > fut
printf 'old\n' > old
touch -d '2030-01-01 00:00:00' fut
touch -d '2020-01-01 00:00:00' old
tar -cf fut.tar fut old 2>create.err
printf 'create_rc=%s\n' $?
if [[ -s create.err ]]; then
    printf 'create_warned\n'
    exit 1
fi
mkdir out
tar -xpf fut.tar -C out >extract.out 2>err
printf 'extract_rc=%s\n' $?
printf 'mtime_fut=%s\n' "$(stat -c %Y out/fut)"
printf 'mtime_old=%s\n' "$(stat -c %Y out/old)"
printf 'body=%s\n' "$(cat out/fut)"
if [[ $(stat -c %Y out/fut) != 1893456000 ]]; then
    printf 'bad_future_mtime\n'
    exit 1
fi
mapfile -t lines < err
if [[ ${#lines[@]} -ne 1 ]]; then
    printf 'warn_lines=%s\n' "${#lines[@]}"
    exit 1
fi
re='^(tar: fut: time stamp 2030-01-01 00:00:00 is )[0-9]+(\.[0-9]+)?( s in the future)$'
if [[ ${lines[0]} =~ $re ]]; then
    printf '%sN%s\n' "${BASH_REMATCH[1]}" "${BASH_REMATCH[3]}"
else
    printf 'bad_warning=%s\n' "${lines[0]}"
    exit 1
fi
tar -tf fut.tar >/dev/null 2>list.err
printf 'list_rc=%s\n' $?
if [[ -s list.err ]]; then
    printf 'list_warned\n'
    exit 1
fi
printf 'list_warned=0\n'
