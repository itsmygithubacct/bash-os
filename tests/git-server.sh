#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Run with "both tests/git-server.sh ref" in the offline Debian container.
# Both SSH and ext helpers below connect local processes using only pipes.
set -eu
test -x /b/bash && test -x /usr/bin/git || exit 77
ulimit -v 4000000 -t 60
export HOME=$PWD GIT_CONFIG_NOSYSTEM=1 GIT_SSH_VARIANT=ssh
export GIT_AUTHOR_NAME=x GIT_COMMITTER_NAME=x GIT_AUTHOR_EMAIL=x@example.com GIT_COMMITTER_EMAIL=x@example.com
export GIT_AUTHOR_DATE='1700000000 +0000' GIT_COMMITTER_DATE='1700000000 +0000'
export GIT_SSH_COMMAND=$PWD/local-ssh
cat >local-ssh <<'SCRIPT'
#!/bin/bash
if [[ $1 = -o ]]; then shift 2; fi
[[ $# = 2 && $1 = example.com ]] || exit 2
if [[ $client = debian ]]; then
    exec /b/bash -c 'git-shell -c "$1"' service "$2"
fi
exec /usr/bin/git-shell -c "$2"
SCRIPT
cat >local-ext <<'SCRIPT'
#!/bin/bash
if [[ $1 = git-upload-pack ]]; then export GIT_PROTOCOL=version=$v; fi
case $1 in git-upload-pack|git-receive-pack|git-upload-archive) ;; *) exit 2 ;; esac
if [[ $client = debian ]]; then
    exec /b/bash -c 'builtin "$@"' service "$@"
fi
exec "/usr/bin/$1" "$2"
SCRIPT
chmod +x local-ssh local-ext
git init -q -b main seed
mkdir seed/sub
for i in 1 2 3; do
    echo "$i" >seed/f
    echo "$i" >seed/sub/b
    git -C seed add .
    git -C seed commit -qm "$i"
done
call_git () {
    if [[ $client = debian ]]; then
        timeout 10 /usr/bin/git -c protocol.version="$v" -c protocol.ext.allow=always "$@"
    else
        timeout 10 /b/bash -c 'git "$@"' client -c protocol.version="$v" -c protocol.ext.allow=always "$@"
    fi
}
exercise () {
    local dir=$client-$transport-$v url tip
    mkdir "$dir"
    cd "$dir"
    git clone -q --bare ../seed r.git
    git -C r.git config uploadpack.allowFilter true
    git -C r.git config uploadpack.allowAnySHA1InWant true
    case $transport in
        ssh) url="example.com:$PWD/r.git" ;;
        ext) url="ext::$HOME/local-ext %S $PWD/r.git" ;;
    esac
    call_git clone -q "$url" full
    cmp ../seed/sub/b full/sub/b
    call_git clone -q --depth=1 "$url" shallow
    test "$(git -C shallow rev-list --count HEAD)" = 1
    call_git clone -q -n --filter=blob:none "$url" partial
    git -C partial rev-list --objects --missing=print HEAD | grep -q '^?'
    call_git -C partial show HEAD:f >blob
    cmp blob ../seed/f
    call_git archive --remote="$url" --prefix=p/ HEAD >a.tar
    tar -xOf a.tar p/sub/b | cmp - ../seed/sub/b
    call_git archive --remote="$url" -o a.zip HEAD:sub
    python3 -c 'import zipfile; assert zipfile.ZipFile("a.zip").read("b")==b"3\n"'
    if call_git archive --remote="$url" HEAD~1 >bad.tar 2>error; then exit 1; fi
    test ! -s bad.tar
    for hook in pre-receive update post-receive post-update; do
        printf '#!/bin/sh\necho %s >>ran\n' "$hook" >"r.git/hooks/$hook"
        chmod +x "r.git/hooks/$hook"
    done
    cat >>r.git/hooks/pre-receive <<'HOOK'
test -d "$GIT_QUARANTINE_PATH" || exit 1
read old new ref
git cat-file -e "$new" || exit 1
HOOK
    git -C r.git config receive.advertisePushOptions true
    cat >>r.git/hooks/pre-receive <<'HOOK'
test "$GIT_PUSH_OPTION_COUNT" = 1 && test "$GIT_PUSH_OPTION_0" = check || exit 1
HOOK
    echo push >full/f
    git -C full commit -qam push
    call_git -C full push -q -o check origin main
    test "$(wc -l <r.git/ran)" = 4
    call_git -C shallow fetch -q origin
    tip=$(git -C full rev-parse HEAD)
    test "$(git -C shallow rev-parse origin/main)" = "$tip"
    for ((i=0; i<110; i++)); do echo "object $i" >"full/item$i"; done
    git -C full add .
    git -C full commit -qm large
    call_git -C full push -q -o check origin main
    test "$(git -C full rev-parse HEAD)" = "$(git -C r.git rev-parse main)"
    echo rejected >full/f
    git -C full commit -qam rejected
    rejected=$(git -C full rev-parse HEAD)
    echo 'exit 1' >>r.git/hooks/pre-receive
    if call_git -C full push -q -o check origin HEAD:blocked 2>error; then exit 1; fi
    grep -q 'pre-receive hook declined' error
    if git -C r.git show-ref -q --verify refs/heads/blocked; then exit 1; fi
    if git -C r.git cat-file -e "$rejected"; then exit 1; fi
    git -C r.git fsck --no-dangling
    echo "ok $dir"
}
export client v
failed=0
for client in debian builtin; do
    for transport in ssh ext; do
        for v in 0 1 2; do
            set +e
            (set -ex; exercise) >trace 2>&1
            rc=$?
            set -e
            if ((rc)); then
                echo "failed $client $transport $v ($rc)"
                tail -7 trace
                failed=1
            else tail -1 trace; fi
        done
    done
done
git init -q --bare damaged
for server in debian builtin; do
    if [[ $server = debian ]]; then cmd=(/usr/bin/git-receive-pack damaged)
    else cmd=(/b/bash -c 'git-receive-pack damaged'); fi
    # The NUL in the command is part of its pkt-line.
    rc=0
    { printf '0074%040d %040d refs/heads/main\0report-status\n' 0 1; printf '0000PACKbroken'; } |
        timeout 10 "${cmd[@]}" >report 2>error || rc=$?
    test "$rc" -ne 124
    grep -aq 'unpack ' report
    grep -aq 'ng refs/heads/main' report
    if git -C damaged show-ref -q --verify refs/heads/main; then exit 1; fi
done
# Damage the checksum in a real upload response while leaving pkt-line
# lengths and the final flush intact. No external transport is involved.
cat >damage <<'PY'
#!/usr/bin/python3
import os
import subprocess
import sys

if os.environ["client"] == "debian":
    command = ["/b/bash", "-c", 'git-upload-pack "$1"', "service", sys.argv[-1]]
else:
    command = ["/usr/bin/git-upload-pack", sys.argv[-1]]
server = subprocess.Popen(command, stdout=subprocess.PIPE)
stream = server.stdout
pack = False
pending = None
while True:
    header = stream.read(4)
    if not header:
        break
    body = stream.read(max(0, int(header, 16) - 4))
    if body.startswith(b"\x01PACK"):
        pack = True
    if pack and body.startswith(b"\x01"):
        if pending:
            sys.stdout.buffer.write(pending)
        pending = header + body
        continue
    if pending and header == b"0000":
        sys.stdout.buffer.write(pending[:-1] + bytes([pending[-1] ^ 1]))
        pending = None
        open("changed", "w").close()
    sys.stdout.buffer.write(header + body)
    sys.stdout.buffer.flush()
server.wait()
PY
chmod +x damage
v=2
for client in debian builtin; do
    mkdir "damage-$client"
    cd "damage-$client"
    if call_git clone -q "ext::$HOME/damage %S $HOME/seed" broken 2>error; then exit 1; fi
    test -e changed
    grep -Ei 'checksum|mismatch|pack|corrupt' error >/dev/null
    test ! -e broken/.git/refs/heads/main
    cd ..
    echo "damaged download rejected by $client"
done
# Keep binary pkt-lines and diagnostics on separate streams.
for version in 0 1 2; do
    for program in git-upload-pack git-receive-pack; do
        for data in bad zzxx 0009hello0000 '0032want 0000000000000000000000000000000000000000\n0000' ''; do
            for shell in /usr/bin/bash /b/bash; do
                result=${shell%/bash}
                result=${result##*/}
                rc=0
                printf '%b' "$data" |
                    GIT_PROTOCOL=version=$version timeout 5 "$shell" -c '"$1" --stateless-rpc damaged' check "$program" >"$result.out" 2>"$result.err" || rc=$?
                echo "$rc" >"$result.status"
            done
            for kind in out err status; do cmp "bin.$kind" "b.$kind"; done
        done
    done
done
echo 'malformed and empty requests matched'
exit "$failed"
