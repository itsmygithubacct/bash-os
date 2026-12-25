# SPDX-License-Identifier: MIT
# The access point is Debian's hostapd in its own network namespace; the client is ours.
# It gets the second radio: wpa_supplicant ignores rfkill when the first one is
# hidden in another namespace.
ok=0 bad=0; pass() { echo "PASS $*"; ok=$((ok+1)); }; fail() { echo "FAIL $*"; bad=$((bad+1)); }
sleep 1; ls /sys/class/net | tr '\n' ' '; echo; wpa_supplicant -v | head -1
ip netns add ap 2>/dev/null || { mkdir -p /run/netns; ip netns add ap; }
iw phy phy1 set netns name ap; ip netns exec ap ip link set lo up
cd /tmp; openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 3650 -subj /CN=radius.test >/dev/null 2>&1
printf '"tester" PEAP,TTLS,TLS\n"tester" MSCHAPV2,TTLS-MSCHAPV2 "secret" [2]\n"pwd" PWD "secret"\n' > users
AP="interface=wlan1\nhw_mode=g\nchannel=1\nctrl_interface=/run/hostapd\nieee80211n=1\n"
one() { # NAME expect AP-LINES CLIENT-LINES
  local name=$1 want=$2 i st s; printf "$AP$3" > ap.conf; printf 'ctrl_interface=/run/wpa\npmf=1\nsae_pwe=2\nnetwork={\nscan_ssid=1\n%b}\n' "$4" > c.conf
  ip netns exec ap hostapd -B -P /tmp/ap.pid -f ap.log ap.conf >/dev/null || { fail "$name: hostapd did not start"; cat ap.log; return; }
  ip netns exec ap ip addr replace 10.9.0.1/24 dev wlan1
  wpa_supplicant -B -P /tmp/c.pid -dd -f c.log -Dnl80211 -iwlan0 -cc.conf > start.log 2>&1 || { fail "$name: client did not start"; tail -5 start.log c.log; }
  st=; for i in $(seq 1 ${5:-60}); do st=$(wpa_cli -p /run/wpa -i wlan0 status 2>/dev/null | sed -n 's/^wpa_state=//p'); [ "$st" = COMPLETED ] && break; sleep 0.25; done
  s=$(wpa_cli -p /run/wpa -i wlan0 status 2>/dev/null | grep -E '^(key_mgmt|pairwise_cipher|pmf|EAP state|selectedMethod)=' | tr '\n' ' ')
  if [ $want = yes ]; then
    if [ "$st" = COMPLETED ]; then ip addr replace 10.9.0.2/24 dev wlan0
      if ping -c 3 -W 2 -I wlan0 10.9.0.1 >/dev/null; then pass "$name: $s"; else fail "$name: logged in, but no data"; fi
    else fail "$name: $st"; grep -vE 'dump|nl80211: Drv' c.log | tail -15; tail -5 ap.log; fi
  else [ "$st" != COMPLETED ] && pass "$name: refused, $st" || fail "$name: was let in"; fi
  [ -n "$6" ] && eval "$6"
  wpa_cli -p /run/wpa -i wlan0 terminate >/dev/null; kill $(cat ap.pid); sleep 1
  grep -hE "ERROR: AddressSanitizer|LeakSanitizer|runtime error" -A8 start.log c.log /tmp/asan.* 2>/dev/null | head -20
  rm -f c.log ap.log; ip addr flush dev wlan0
}
export ASAN_OPTIONS=log_path=/tmp/asan:detect_leaks=1 UBSAN_OPTIONS=log_path=/tmp/asan
W2='ssid=net\nwpa=2\nrsn_pairwise=CCMP\nwpa_passphrase=correct horse\n'
state() { wpa_cli -p /run/wpa -i wlan0 status | sed -n 's/^wpa_state=//p'; }
switch() { # the rfkill builtin on the client's radio
  local n; [ -f /rfkill.so ] || return; enable -f /rfkill.so rfkill; n=$(rfkill -rno ID,DEVICE | sed -n 's/ phy0$//p')
  rfkill block $n; sleep 1; [ "$(rfkill -rno SOFT list $n)/$(state)" = blocked/INTERFACE_DISABLED ] && pass "radio $n blocked" || fail "block: $(rfkill -rno SOFT list $n) $(state)"
  rfkill unblock wifi; for i in $(seq 1 60); do [ "$(state)" = COMPLETED ] && break; sleep 0.25; done
  [ "$(state)" = COMPLETED ] && pass "radio unblocked, logged in again" || fail "unblock: $(state)"
  iw dev wlan0 link | head -3; }
extra() { local i r; for i in "scan" "signal_poll" "reassociate"; do r=$(wpa_cli -p /run/wpa -i wlan0 $i | head -1); echo "  $i: $r"; done; sleep 2; wpa_cli -p /run/wpa -i wlan0 scan_results | tail -n +2; [ "$(wpa_cli -p /run/wpa -i wlan0 status | sed -n 's/^wpa_state=//p')" = COMPLETED ] && pass "scan and login again" || fail "scan and login again"; switch; }
if [ "$1" != company ]; then
one "open network" yes 'ssid=net\n' 'ssid="net"\nkey_mgmt=NONE\n'
one "WPA2 password" yes "$W2"'wpa_key_mgmt=WPA-PSK\n' 'ssid="net"\npsk="correct horse"\n' 60 extra
one "WPA2 wrong password" no "$W2"'wpa_key_mgmt=WPA-PSK\n' 'ssid="net"\npsk="wrong horse"\n' 24
one "WPA2 hidden network" yes "$W2"'wpa_key_mgmt=WPA-PSK\nignore_broadcast_ssid=1\n' 'ssid="net"\npsk="correct horse"\n'
one "WPA3 password" yes "$W2"'wpa_key_mgmt=SAE\nieee80211w=2\nsae_pwe=2\n' 'ssid="net"\nkey_mgmt=SAE\nieee80211w=2\nsae_password="correct horse"\n'
one "WPA3 wrong password" no "$W2"'wpa_key_mgmt=SAE\nieee80211w=2\n' 'ssid="net"\nkey_mgmt=SAE\nieee80211w=2\nsae_password="wrong horse"\n' 24
one "OWE, encrypted without a password" yes 'ssid=net\nwpa=2\nrsn_pairwise=CCMP\nwpa_key_mgmt=OWE\nieee80211w=2\n' 'ssid="net"\nkey_mgmt=OWE\nieee80211w=2\n'
fi
if [ "$1" != home ]; then
E1='ssid=net\nwpa=2\nrsn_pairwise=CCMP\nwpa_key_mgmt=WPA-EAP\nieee8021x=1\neap_server=1\neap_user_file=/tmp/users\nca_cert=/tmp/cert.pem\nserver_cert=/tmp/cert.pem\nprivate_key=/tmp/key.pem\n'
C1='ssid="net"\nkey_mgmt=WPA-EAP\nidentity="tester"\nca_cert="/tmp/cert.pem"\n'
one "company login, PEAP" yes "$E1" "$C1"'eap=PEAP\npassword="secret"\nphase2="auth=MSCHAPV2"\n'
one "company login, TTLS" yes "$E1" "$C1"'eap=TTLS\npassword="secret"\nphase2="auth=MSCHAPV2"\n'
one "company login, TLS certificate" yes "$E1" "$C1"'eap=TLS\nclient_cert="/tmp/cert.pem"\nprivate_key="/tmp/key.pem"\n'
one "company login, wrong password" no "$E1" "$C1"'eap=PEAP\npassword="wrong"\nphase2="auth=MSCHAPV2"\n' 24
fi
ls /tmp/asan.* 2>/dev/null && head -30 /tmp/asan.*
dmesg | grep -E "BUG|Oops|WARNING" | head -3
echo "passed $ok, failed $bad"
