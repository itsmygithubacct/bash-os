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

## Completing a command line

Put `--complete-args` first. Pass all the words up to the cursor, including an
empty last argument when the cursor follows a space. For example,

    nmcli --complete-args connection add type e
    nmcli --complete-args connection add type ethernet ipv4.method ''
    nmcli --complete-args device wifi list ifname ''

The first prints `ethernet`. The second lists the IPv4 methods. The third
asks the service for wireless interface names. Each candidate has its own
line. A status of 65 asks the caller to complete a file name instead.
Completion does not run the command, prompt, read a connection file or
request secrets. `--offline` keeps it off the bus as well.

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

Use `nmcli monitor` for a running account of service, device and connection
changes. It also reports when the service stops and starts again.
`nmcli device monitor eth0 eth1` ends when both interfaces are gone.
`nmcli connection monitor id office` follows the selected profiles through
renames. It keeps listening after removal. Leave out the names to follow all
devices or profiles. Both commands also report additions and removals.

## Changing something

```sh
nmcli connection add type ethernet ifname eth0 con-name office ip4 192.0.2.5/24
nmcli --ask connection add type ethernet
nmcli connection modify office +ipv4.dns 192.0.2.1
nmcli connection up office               # also down, clone, delete, reload, load
nmcli --ask connection up wlan           # asks for the passwords that are needed
nmcli connection up wlan passwd-file passwords
nmcli device connect eth0                # also disconnect, delete, reapply, modify, set
nmcli device wifi connect Harbour password 'grey heron'
nmcli device wifi hotspot ssid Cave
nmcli device wifi rescan
nmcli radio wifi off
nmcli networking off
nmcli general hostname box               # also logging, reload
```

`-w SECONDS` limits the waiting. Without it, `up` and `connect` wait up to 90
seconds, `down`, `delete` and `disconnect` up to 10. The service gets the same
calls with the same values as from nmcli 1.52.1.

With `--ask`, `connection up`, `down`, `delete`, `migrate` and `clone` ask
for a missing name. A clone also asks for its new name. The device commands
`connect`, `disconnect`, `reapply`, `delete`, `modify` and `set` can ask for the
interface. Give several names on the same line for commands that accept a
list. No part of an answer runs as a shell command.

`nmcli connection migrate [--plugin PLUGIN] [NAME ...]` asks the service to
change where the named profiles are stored. The default is `keyfile`. With
no names it selects all saved profiles. An unknown name stops the entire
request before any change. The built-in service supports only `keyfile`.

`nmcli device checkpoint [--timeout SECONDS] [DEVICE ...] -- COMMAND ...`
asks the service for a checkpoint before starting the program. The default
is all devices and 15 seconds. The command receives its arguments directly.
After it ends, type exactly `Yes` to keep the changes, even if it returned
an error. Leaving the question unanswered lets the service restore the
previous settings when the timer expires. A timeout of zero disables that
timer.

`nmcli --ask connection add` asks for the connection type and the settings
that go with it. You can supply some of them on the command line. Press
Enter to keep a default or end a list of addresses. Invalid answers can
be tried again. EOF at an unanswered question or a NUL byte cancels the
request before a profile is sent. Password answers stay hidden, even with
redirected input, unless you use `--show-secrets`. With `--offline`,
`--ask` is refused.

Work still to come includes `agent`, `connection edit`, `import` and `export`.

| Exit status | Meaning |
|---|---|
| 0 | Done |
| 1 | It failed, or the connection file is not valid |
| 2 | The command line is wrong |
| 3 | It took longer than the time of `-w` |
| 4 | A connection did not come up; with `--offline`, standard input does not begin with a `[group]` |
| 6 | A device was not disconnected, or not set up again |
| 7 | A connection was not deleted |
| 8 | NetworkManager is not running |
| 10 | There is no such connection, device or access point |

When colour is on, `device wifi show-password` also prints a QR code for
joining the network. Treat the code as a copy of the password. Use `-c no`
to leave the code out. The encoder is part of the command. It writes QR
versions 1 through 9 in byte mode with error correction level L.

These differ on purpose:

- Messages about errors are worded differently.
- So are the reasons in `GENERAL.REASON` (the numbers are the same) and the hint
  at the end of plain `nmcli`. Help goes to standard output.
- On a terminal, control characters in names become `?`. The name of a Wi-Fi
  network can come from anybody, and nmcli would let it steer the terminal.
- `device wifi connect` with a password for a network that has a saved
  connection keeps the kind of protection of that connection. nmcli leaves it
  out, and NetworkManager refuses that.
- Every password that a VPN plugin asks for can be typed; nmcli asks for the
  first only. VPN types that nmcli does not know are asked for too. The key of a
  WireGuard peer may stand in a `passwd-file`.
- When a connection fails while its device goes on, `device connect` ends with 4
  at once. nmcli waits until the time is over.
- `device disconnect` names a device once. nmcli can name it twice when several
  are given.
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
a copy of what the service has, `nm-look.c`, `nm-show.c` and `nm-out.c` show it. `nm-do.c` changes
something, `nm-join.c` does so for Wi-Fi and `nm-ask.c` answers questions for
passwords. `nm-bus.c` and `nm-link.c` are D-Bus messages and connections. The other files are the start of
the service, which is not a command yet. It shows devices, addresses and routes
on D-Bus, keeps saved connections, brings up Ethernet, Wi-Fi (through
wpa_supplicant) and virtual links with fixed addresses or DHCP, and asks agents
for passwords.
`loadables/_nm/nm-table.h` lists the settings and their properties.

## Tests

`tests/nmcli/offline.sh out/bash-nmcli` runs 254 command lines and compares the
output and exit status with a recording from NetworkManager 1.52.1. With the path
of a real nmcli as second argument it compares with that as well.

`tests/nmcli/look.sh` does the same with 128 command lines that look at a made-up
service. `tests/nmcli/world.c` is that service, on a bus of its own; its objects
come from `look.world`. A further 16 cases in `qr.py` vary the network name,
protection, password, hidden setting, terminal and locale. They check the
complete output against byte counts and SHA-256 hashes. With a real nmcli
they also compare the bytes directly.

`tests/nmcli/change.sh` gives 171 command lines that change something to a
service that does what it is told (`react.c`). It compares the output, the exit
status and every call that the service got. `change.own` has what differs on
purpose. `watch.py` runs monitors while another client changes the same
network, and checks what happens when the service or a profile disappears.
It also checks 29 completion requests on a service that rejects changes and
requests for secrets. Interactive additions cover required and optional
settings, retries, repeating an address, password masking and cancellation.
`tests/run.sh` builds `out/bash-nmcli` for these tests. The two
that use the private bus need `dbus-daemon` and a C compiler.
