#!/bin/bash
# Disposable Debian test VM only. Exercises privileged file edits and locks.
# Put out/bash and this script in /root and run with /bin/bash.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && $(hostname) == localhost &&
   -x /root/bash && -b /dev/sda && -b /dev/sdb && -b /dev/vda &&
   $(cat /sys/block/sda/size) == 1048576 &&
   $(cat /sys/block/sdb/size) == 1048576 &&
   $(findmnt -no SOURCE /) == /dev/vda1 ]] || exit 77
export LC_ALL=C
ulimit -v 4000000 -t 60
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cd "$dir"
cat >editor <<'ED'
#!/bin/sh
if [ "$1" = -- ]; then shift; fi
for target do
    case "$edit_action" in
        change) echo 'v ALL=/bin/id' >> "$target" ;;
        bad) echo bad >> "$target" ;;
        empty) : > "$target" ;;
        retry) if grep -q '^bad$' "$target"; then echo 'u ALL=ALL' > "$target"; else echo bad >> "$target"; fi ;;
        replace) rm -f "$target"; ln -s "$PWD/control" "$target" ;;
        private) stat -c '%a' "$target"; echo 'new content' >> "$target" ;;
    esac
done
ED
chmod +x editor
export SUDO_EDITOR=$PWD/editor
count=0 failures=0
compare() {
    local cmd=$1 shell status
    for shell in /bin/bash /root/bash; do
        printf 'u ALL=ALL\n' >policy
        chown 0:0 policy
        printf "@include policy\n" >main
        chmod 0644 policy
        rm -f second policy.tmp link
        ln -s policy link
        if [[ $cmd == *owner* ]]; then chown 1:1 policy; fi
        status=0
        timeout 8 "$shell" -c "$cmd" <input >result 2>&1 || status=$?
        {
            echo "status $status"
            for f in main policy second policy.tmp main.tmp; do
                if [[ -f $f ]]; then stat -c '%n %a %u %g' "$f"; cat "$f"; fi
            done
        } >>result
        if [[ $shell == /bin/bash ]]; then mv result expected
        elif ! diff -u expected result; then echo "failed $cmd"; ((++failures)); fi
    done
    ((++count))
}
: >input
export edit_action=none
compare 'visudo -cOPf policy'
compare 'visudo --check --owner --file=policy'
compare 'visudo -f policy'
compare 'visudo -Pf policy'
compare 'visudo -f second'
compare "visudo -f main"
compare "visudo -If main"
compare "visudo -cf main"
compare "sudoedit -u nobody policy"
compare "sudoedit -u root policy"
compare 'visudo -c -f /etc/sudoers'
compare 'sudoedit -n policy'
compare 'sudoedit link'
compare 'sudoedit .'
compare 'sudoedit missing/target'
compare 'sudoedit -u no_such_fixture policy'
edit_action=change
compare 'visudo -f policy'
compare 'visudo -Pf policy'
compare 'visudo -f second'
compare "visudo -f main"
compare "visudo -If main"
compare "visudo -cf main"
compare "sudoedit -u nobody policy"
compare "sudoedit -u root policy"
edit_action=private
compare 'sudoedit policy second'
edit_action=empty
compare 'visudo -f policy'
edit_action=bad
printf '?\nx\n' >input
compare 'visudo -f policy'
printf 'Q\n' >input
compare 'visudo -f policy'
edit_action=retry
printf 'e\n' >input
compare 'visudo -f policy'
: >input
export edit_action=none
compare 'python3 -c '\''import fcntl,subprocess,sys
f=open("policy","r+")
fcntl.lockf(f,fcntl.LOCK_EX)
sys.exit(subprocess.call([sys.argv[1],"-c","visudo -f policy"]))'\'' "$BASH"'
SUDO_EDITOR='/bin/true --'
compare 'visudo -f policy'
compare 'sudoedit policy'
# A replacement link must never be used as a copy-back source.
SUDO_EDITOR=$PWD/editor
edit_action=replace
echo original >policy
echo untouched >control
status=0
timeout 8 /root/bash -c 'sudoedit policy' >result 2>&1 || status=$?
[[ $status == 1 && $(cat policy) == original && $(cat control) == untouched ]]
echo "$count cases, $failures differences"
exit "$failures"
