#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Change a private network while another client is watching it or typing a name."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import select
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
CLIENT = [sys.argv[1], '--noprofile', '--norc', '-c', 'builtin nmcli "$@"', 'nmcli']
TIMEOUT = 15


def expect(p, text):
    """Read exactly this much. A blocked monitor must fail the test too."""
    wanted = text.encode()
    seen = b''
    end = time.monotonic() + TIMEOUT
    while len(seen) < len(wanted):
        if not select.select([p.stdout], [], [], max(0, end - time.monotonic()))[0]:
            break
        data = os.read(p.stdout.fileno(), len(wanted) - len(seen))
        if not data:
            break
        seen += data
        if not wanted.startswith(seen):
            break
    if seen != wanted:
        raise AssertionError((p.args[-4:], wanted, seen, p.poll()))


def stop(p):
    if p.poll() is None:
        p.terminate()
        try:
            p.wait(TIMEOUT)
        except sp.TimeoutExpired:
            p.kill()
            p.wait()


@contextmanager
def network():
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        def start(argv):
            proc = stack.enter_context(sp.Popen(argv, env=env, stdout=sp.PIPE, stdin=sp.PIPE, bufsize=0))
            stack.callback(stop, proc)
            return proc

        def service():
            p = start([sys.argv[2], address, HERE / 'change.world', Path(tmp) / 'calls', 'watch'])
            expect(p, 'ready\n')
            return p

        def run(*args, status=0):
            p = sp.run(CLIENT + list(args), env=env, stdin=sp.DEVNULL, capture_output=True, timeout=TIMEOUT)
            if p.returncode != status:
                raise AssertionError((args, p.returncode, p.stderr))
            return p.stdout

        def watch(*args):
            p = start(CLIENT + list(args))
            # The client sets up signal delivery before requesting its snapshot.
            expect(world, 'snapshot\n')
            return p

        address = 'unix:path=' + tmp + '/bus'
        env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=address, DBUS_SESSION_BUS_ADDRESS=address)
        config = Path(tmp) / 'conf'
        config.write_text('<busconfig><listen>' + address + '</listen><policy context="default">'
                          '<allow send_destination="*"/><allow receive_sender="*"/>'
                          '<allow own="*"/></policy></busconfig>')
        bus = start(['dbus-daemon', '--nofork', '--nosyslog', '--print-address=1', '--config-file=' + str(config)])
        expect(bus, address)
        world = service()
        yield watch, run, world, service


with network() as (watch, run, world, service):
    p = watch('monitor')
    expect(p, 'NetworkManager is running\n')
    run('general', 'hostname', 'lab')
    run('general', 'hostname', 'lab')
    run('connection', 'down', 'home')
    expect(p, "Hostname set to 'lab'\neth1: deactivating\neth1: disconnected\nThere's no primary connection\n")
    stop(world)
    devices = 'eth0 eth1 wlan0 br0 du0 stuck eth7 eth2'.split()
    profiles = ('home', 'cable', 'fails cable', 'slow cable', 'refused cable', 'asks cable',
                'bridge', 'twin', 'twin', 'asks wifi', 'Tower', 'tunnel', 'holder', 'spare', 'wg')
    for device in devices:
        expect(p, device + ': device removed\n')
    for name in profiles:
        expect(p, name + ': connection profile removed\n')
    expect(p, 'NetworkManager is stopped\n')
    service()
    expect(p, "Hostname set to 'box'\nConnectivity is now 'full'\n"
              "Networkmanager is now in the 'connected' state\nNetworkManager is running\n")
    for device in reversed(devices):
        expect(p, device + ': device created\n')
    for name in profiles:
        if name == 'home':
            expect(p, "eth1: using connection 'home'\n'home' is now the primary connection\n")
        if name == 'holder':
            expect(p, "stuck: using connection 'holder'\n")
        expect(p, name + ': connection profile created\n')
    run('general', 'hostname', 'office')
    expect(p, "Hostname set to 'office'\n")

with network() as (watch, run, *_):
    p = watch('device', 'monitor', 'eth0')
    run('connection', 'down', 'home')
    run('connection', 'up', 'cable')
    expect(p, "eth0: using connection 'cable'\neth0: connecting (prepare)\n"
              "eth0: connecting (configuring)\neth0: connected\n")
    run('device', 'disconnect', 'eth0')
    run('device', 'delete', 'eth0')
    expect(p, 'eth0: deactivating\neth0: disconnected\neth0: device removed\n')
    assert p.wait(TIMEOUT) == 0 and not p.stdout.read()
    run('device', 'monitor', 'absent', status=10)

with network() as (watch, run, *_):
    p = watch('connection', 'monitor', 'id', 'cable')
    run('connection', 'modify', 'home', 'connection.zone', 'lab')
    run('connection', 'modify', 'cable', 'connection.id', 'office')
    run('connection', 'delete', 'office')
    expect(p, 'office: connection profile changed\noffice: connection profile removed\n')
    run('connection', 'add', 'type', 'dummy', 'ifname', 'du20', 'con-name', 'new')
    run('connection', 'delete', 'new')
    expect(p, 'new: connection profile created\nnew: connection profile removed\n')
    run('connection', 'monitor', 'home', 'absent', status=10)
    run('connection', 'monitor', 'id', status=2)

for remove in (False, True):
    with network() as (watch, run, *_):
        p = watch('--ask', 'connection', 'clone')
        expect(p, 'Connection (name, UUID, or path): ')
        p.stdin.write(b'cable\n')
        expect(p, 'cable\nNew connection name: ')
        if remove:
            run('connection', 'delete', 'cable')
        p.stdin.write(b'new name\n')
        assert p.wait(TIMEOUT) == int(remove)
        names = run('-g', 'NAME', 'connection', 'show').splitlines()
        assert (b'new name' in names) == (not remove)

print('Three monitors and two interactive clones')
