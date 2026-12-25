#!/bin/bash
# SPDX-License-Identifier: MIT
# Log in between two simulated radios in emulated machines, against hostapd.
# usage: logins.sh WIFI-DIR LOG [RFKILL.SO]
# WIFI-DIR holds wpa_supplicant, wpa_cli and iw, as config/build-wifi.py makes them.
# Uses this computer's kernel and its mac80211_hwsim module. HOSTAPD names
# the access point's program; nothing touches the real network.
set -euo pipefail
here=$(cd "${0%/*}" && pwd); wpa=$(realpath "$1"); log=$(realpath -m "$2")
hostapd=${HOSTAPD:-$(PATH=$PATH:/usr/sbin command -v hostapd)}; rfkill=${3:+$(realpath "$3")}
r=$(mktemp -d "${TMPDIR:-/var/tmp}/wifi-test.XXXXXX"); trap 'rm -rf "$r"' EXIT
mkdir -p "$r"/{bin,mod,proc,sys,dev,tmp,run,etc,usr/lib/ssl}; ln -s usr/lib "$r/lib"; mkdir "$r/usr/lib64"; ln -s usr/lib64 "$r/lib64"; mkdir "$r/var"; ln -s /run "$r/var/run"
cp "$(command -v busybox)" "$(command -v bash)" "$(command -v openssl)" /usr/sbin/ip "$wpa/iw" "$hostapd" "$wpa/wpa_supplicant" "$wpa/wpa_cli" "$r/bin/"
for a in sh mount rm sleep ping cat grep ls dmesg poweroff mkdir head tail kill seq wc sed tr cut; do ln -s busybox "$r/bin/$a"; done
{ for b in "$r"/bin/*; do [[ -L $b ]] || ldd "$b" 2>/dev/null || :; done; } | grep -o '/[^ ]*\.so[^ ]*' | sort -u |
  while read -r l; do mkdir -p "$r/${l%/*}"; cp -L "$l" "$r/$l"; done
modules=$(openssl version -m | sed 's/.*"\(.*\)"/\1/'); mkdir -p "$r/$modules"; cp "$modules/legacy.so" "$r/$modules/"
cp -L /etc/ssl/openssl.cnf "$r/usr/lib/ssl/"
n=10; for m in rfkill cfg80211 libarc4 mac80211 mac80211_hwsim crypto_null ccm gcm cmac; do
  f=$(find "/lib/modules/$(uname -r)/kernel" -name "$m.ko*" | head -1); [[ $f ]] || { echo "no module $m"; exit 1; }
  case $f in *.xz) xz -dc "$f" ;; *.zst) zstd -dcq "$f" ;; *) cat "$f" ;; esac > "$r/mod/$n-$m.ko"; n=$((n+1)); done
[[ ! $rfkill ]] || cp "$rfkill" "$r/rfkill.so"
cp "$here/guest-init" "$r/init"; cp "$here/guest-test.sh" "$r/test.sh"; chmod +x "$r/init"
(cd "$r" && find . | cpio -o -H newc --quiet | gzip -1) > "$log.cpio"
for p in home company; do
  timeout 110 qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m 1024 -nodefaults -display none -serial "file:$log.$p" -no-reboot \
    -kernel "/boot/vmlinuz-$(uname -r)" -initrd "$log.cpio" -append "console=ttyS0 quiet panic=-1 part=$p" &
done; wait
status=0; for p in home company; do tr -d '\r' < "$log.$p"; grep -q '^passed [0-9]*, failed 0' "$log.$p" || status=1; done
exit $status
