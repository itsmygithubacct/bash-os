#!/bin/bash
# Copy shell scripts from required, important, and standard packages in the
# local Debian parity image into tree/files/, and write origin.tsv.
set -euo pipefail
image=${1:-bash-os:parity-debian}
root=$(cd "$(dirname "$0")" && pwd)
dest=$root/tree/files
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$dest"
docker run --rm --network none -i --entrypoint bash "$image" -s >"$tmp/bundle.tar" <<'EOF'
set -eu
dpkg-query -W -f '${Package}\t${Priority}\t${Essential}\n' > /tmp/all
awk -F '\t' '$2=="required" || $2=="important" || $2=="standard" || $3=="yes"' /tmp/all > /tmp/pkgs
: > /tmp/scripts
while IFS=$(printf '\t') read -r pkg pri ess; do
    dpkg -L "$pkg" 2>/dev/null || true
done < /tmp/pkgs | sort -u | while read -r f; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    case "$f" in
        /etc/*|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*) ;;
        *) continue ;;
    esac
    if head -c 160 "$f" | grep -q '^#!.*\(sh\|bash\)'; then
        printf '%s\n' "$f"
    fi
done > /tmp/scripts
tar -cf - -T /tmp/scripts
printf 'SCRIPTS %s\n' "$(wc -l < /tmp/scripts)" >&2
EOF
rm -rf "$dest"
mkdir -p "$dest"
tar -xf "$tmp/bundle.tar" -C "$dest"
# origin.tsv is produced by a second read-only pass so the package owner is recorded.
docker run --rm --network none -i --entrypoint bash "$image" -s >"$root/origin.tsv" <<'EOF'
set -eu
dpkg-query -W -f '${Package}\t${Priority}\t${Essential}\n' > /tmp/all
awk -F '\t' '$2=="required" || $2=="important" || $2=="standard" || $3=="yes"' /tmp/all > /tmp/pkgs
while IFS=$(printf '\t') read -r pkg pri ess; do
    dpkg -L "$pkg" 2>/dev/null || true
done < /tmp/pkgs | sort -u | while read -r f; do
    [ -f "$f" ] && [ -x "$f" ] || continue
    case "$f" in
        /etc/*|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/lib/*) ;;
        *) continue ;;
    esac
    head -c 160 "$f" | grep -q '^#!.*\(sh\|bash\)' || continue
    owner=$(dpkg -S "$f" 2>/dev/null | awk -F: 'NR==1 {print $1}')
    printf '%s\t%s\t%s\n' "$f" "${owner:-unknown}" "$(wc -c < "$f" | tr -d ' ')"
done
EOF
echo "collected $(find "$dest" -type f | wc -l) scripts from $image"
