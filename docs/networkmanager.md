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

## Looking at the service

These commands ask a running NetworkManager over D-Bus, the one of Debian or
the one that is being written here:

```sh
nmcli                                  # everything at a glance
nmcli general status                   # also hostname, permissions, logging
nmcli networking connectivity check
nmcli radio
nmcli connection show --active --order type:name
nmcli -f ipv4,IP4 connection show office
nmcli device status
nmcli -g IP4.ADDRESS device show eth0
nmcli device lldp
nmcli device wifi list --rescan no
nmcli device wifi show-password
```

The options `-t`, `-p`, `-f`, `-g`, `-m`, `-c`, `-e` and `-s` work with all of
them. Fields, their order, the order of the rows, colours, escapes and exit
status are those of nmcli 1.52.1.

The commands that change something in the service, `monitor`, `agent` and
`connection edit` are not there yet.

| Exit status | Meaning |
|---|---|
| 0 | Done |
| 1 | It failed, or the connection file is not valid |
| 2 | The command line is wrong |
| 4 | Standard input does not begin with a `[group]` |
| 8 | NetworkManager is not running |
| 10 | There is no such connection, device or access point |

These differ on purpose:

- Messages about errors are worded differently.
- So are the reasons in `GENERAL.REASON` (the numbers are the same) and the hint
  at the end of plain `nmcli`. Help goes to standard output.
- On a terminal, control characters in names become `?`. The name of a Wi-Fi
  network can come from anybody, and nmcli would let it steer the terminal.
- `device wifi show-password` shows no QR code yet.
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

`loadables/_nm` reads, checks, changes and writes connections. `nm-client.c` keeps
a copy of what the service has, `nm-look.c`, `nm-show.c` and `nm-out.c` show it. Its `nm-bus.c` and
`nm-link.c` are D-Bus messages and connections. The other files are the start of
the service, which is not a command yet. It shows devices, addresses and routes
on D-Bus, keeps saved connections, and connects Ethernet, veth and dummy devices
with fixed addresses.
`loadables/_nm/nm-table.h` lists the settings and their properties.

## Tests

`tests/nmcli/offline.sh out/bash-nmcli` runs 254 command lines and compares the
output and exit status with a recording from NetworkManager 1.52.1. With the path
of a real nmcli as second argument it compares with that as well.

`tests/nmcli/look.sh` does the same with 128 command lines that look at a made-up
service. `tests/nmcli/world.c` is that service, on a bus of its own; its objects
come from `look.world`. `tests/run.sh` includes both tests when `out/bash-nmcli`
exists.
