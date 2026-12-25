# Wi-Fi logins

`config/build-wpa.py` builds static `wpa_supplicant` and `wpa_cli` programs from
the unchanged upstream release pinned in `config/wpa.json`. They go to
`out/wifi/TARGET`, with their licence notices. `CC` selects the target.

```sh
python3 config/build-wpa.py
CC=arm-linux-musleabi-gcc python3 config/build-wpa.py
```

| Part | Licence |
|---|---|
| wpa_supplicant 2.12.2 | BSD-3-Clause |
| OpenSSL 3.5.8 | Apache-2.0 |
| `loadables/_wpa/bos-nl.c`, the netlink library | MIT |

wpa_supplicant normally uses libnl, which is LGPL. bos-nl provides the calls it
makes, under the same names, and was written from the kernel's headers and
those calls. It does not provide the rest of libnl.

Turned on: open networks, WPA2 and WPA3 passwords, OWE, company logins (PEAP,
TTLS, TLS, FAST, PWD and others), WPS, access point, mesh and Wi-Fi Direct.
Left out: D-Bus, MACsec and smart cards. `config/wpa.config` is the list.

## Tests

`tests/wifi/logins.sh WPA-DIR LOG` starts two emulated machines with two
simulated radios each. hostapd is the access point. It checks open, WPA2,
hidden, WPA3 and OWE networks and PEAP, TTLS and TLS logins, sends data over
each, and checks that wrong passwords are refused. The other features have not
been tried.

`tests/wifi/netlink-damage.c` gives the message parsers random and damaged
messages. Build it with `-fsanitize=address,undefined`.

A static ARMv5 build has logged in to a WPA2 network on a Pogoplug E02 with a
Realtek RTL8811CU adapter.
