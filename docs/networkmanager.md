# NetworkManager connections

bash-os is getting its own MIT-licensed NetworkManager: the service, `nmcli`
and `nmtui`, with [wpa_supplicant](wifi.md) for Wi-Fi. This page covers what
works so far. It is based on the behaviour of NetworkManager 1.52.1, whose
source, libraries and manuals are not used.

## Connection files

`nmcli --offline` makes and changes connection files in NetworkManager's
keyfile format. It needs no service:

```sh
nmcli --offline connection add type ethernet ifname eth0 ip4 192.0.2.5/24 gw4 192.0.2.1
nmcli --offline connection modify ipv4.dns 192.0.2.1 <old.nmconnection >new.nmconnection
```

All connection types and settings of 1.52.1 are there, with the short words
(`ifname`, `ssid`, `ip4`), shortened names, `+` and `-` before a property and
`remove SETTING`. The files belong in `/etc/NetworkManager/system-connections`,
owned by root with mode 600.

| Exit status | Meaning |
|---|---|
| 0 | The connection is on standard output |
| 1 | The connection is not valid |
| 2 | The command line is wrong |
| 4 | Standard input does not begin with a `[group]` |
| 8 | The command needs the service, which does not exist yet |

These differ on purpose:

- Messages about errors are worded differently.
- `--ask` is refused.
- A wrong value in `add type bond mode VALUE` is an error. nmcli prints nothing
  and exits with 0.
- Names in `[vpn-secrets]` are read back the way they are written, also when they
  contain characters such as `=`.
- JSON made for team connections has correct escapes for characters outside
  ASCII.

## Building

The command is in no build profile, because it would hide a working `nmcli`:

```sh
./build.sh --include nmcli --name nmcli
```

`loadables/_nm` reads, checks, changes and writes connections. Its `nm-bus.c` and
`nm-link.c` are D-Bus messages and connections. The other files are the start of
the service, which is not a command yet. It shows devices, addresses and routes
on D-Bus, keeps saved connections, and connects Ethernet, veth and dummy devices
with fixed addresses.
`loadables/_nm/nm-table.h` lists the settings and their properties.

## Tests

`tests/nmcli/offline.sh out/bash-nmcli` runs 254 command lines and compares the
output and exit status with a recording from NetworkManager 1.52.1. With the path
of a real nmcli as second argument it compares with that as well. `tests/run.sh`
includes the test when `out/bash-nmcli` exists.
