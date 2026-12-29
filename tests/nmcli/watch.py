#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Completion, concurrent changes and monitoring on an isolated bus."""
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
def network(read_only=False):
    with tempfile.TemporaryDirectory() as tmp, ExitStack() as stack:
        def start(argv, stderr=None):
            proc = stack.enter_context(sp.Popen(argv, env=env, stdout=sp.PIPE, stdin=sp.PIPE,
                                                stderr=stderr, bufsize=0))
            stack.callback(stop, proc)
            return proc

        def service():
            p = start([sys.argv[2], address, HERE / 'change.world', Path(tmp) / 'calls', 'readonly' if read_only else 'watch'])
            expect(p, 'ready\n')
            return p

        def run(*args, status=0, client=CLIENT):
            p = sp.run(client + list(args), env=env, stdin=sp.DEVNULL, capture_output=True, timeout=TIMEOUT)
            # The reference prints a library diagnostic when an offline
            # completion would need the list of devices. Still check the
            # response and require the builtin to be quiet.
            offline = args == ('--complete-args', '--offline', 'c', 'add', 'ifname', '')
            diagnostic = client is not CLIENT and offline and b'nm-CRITICAL' in p.stderr
            if p.returncode != status or (read_only and p.stderr and not diagnostic):
                raise AssertionError((args, p.returncode, p.stderr))
            return p.stdout

        def watch(*args, stderr=None):
            p = start(CLIENT + list(args), stderr)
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
        yield watch, run, world, service, Path(tmp) / 'calls'
        if read_only and (world.poll() is not None or (Path(tmp) / 'calls').stat().st_size):
            raise AssertionError('completion did more than read public properties')


# These use the same private service as the monitors. A request for the
# next word must not dispatch the command, prompt, or consume a key file.
def completions(run):
    tests = [
        (['con'], ['connection']),
        (['--m=mult'], ['--m=multiline']),
        (['-f', 'NAME,PAT'], ['NAME,PATH']),
        (['-g', 'NAME'], ['NAME,']),
        (['general', 'logging', ''], ['help', 'level', 'domains']),
        (['networking', 'connectivity', 'ch'], ['check']),
        (['r', 'w', 'o'], ['on', 'off']),
        (['d', 'set', 'eth0', 'managed', ''], ['true', 'yes', 'on', 'false', 'no', 'off']),
        (['d', 'wifi', 'list', 'ifname', ''], ['wlan0']),
        (['d', 'wifi', 'connect', 'O'], ['Open sea']),
        (['d', 'checkpoint', 'eth0', 'e'], ['eth1', 'eth0', 'eth2', 'eth7']),
        (['c', 'show', 'path', '1'], ['1', '10', '11', '12', '13', '14', '15']),
        (['c', 'show', 'apath', '1'], ['1']),
        (['c', 'up', 'id', 'c'], ['cable']),
        (['c', 'up', 'id', 'cable', ''], ['ifname', 'ap', 'passwd-file']),
        (['c', 'up', 'missing', ''], []),
        (['c', 'modify', 'cable', 'remove', ''], ['connection', '802-3-ethernet', 'ethernet', 'ipv4', 'ipv6', 'proxy']),
        (['c', 'modify', 'cable', '+ipv4.method'], ['+ipv4.method']),
        (['c', 'modify', 'cable', 'ipv4.method', 'm'], ['manual']),
        (['c', 'modify', 'cable', 'ipv4.method', 'bad', ''], []),
        (['c', 'add', 'type', 'wifi', 'mode', ''], ['infrastructure', 'adhoc', 'ap', 'mesh']),
        (['c', 'add', 'type', 'ethernet', 'ifname', 'e'], ['eth0', 'eth1', 'eth7', 'eth2']),
        (['c', 'add', 'autoconnect', 'o'], ['on', 'off']),
        (['--offline', 'c', 'add', 'type', 'e'], ['ethernet']),
        (['--offline', 'c', 'add', 'ifname', ''], []),
        (['--offline', 'c', 'modify', 'ipv6.method', 'd'], ['dhcp', 'disabled']),
    ]
    clients = [CLIENT]
    if len(sys.argv) > 3:
        clients.append([sys.argv[3]])
    for client in clients:
        for args, expected in tests:
            actual = run('--complete-args', *args, client=client)
            if actual != ''.join(name + '\n' for name in expected).encode():
                raise AssertionError((args, expected, actual))
        for args in (['c', 'load', '/'], ['c', 'up', 'cable', 'passwd-file', ''], ['c', 'import', 'file', '']):
            if run('--complete-args', *args, status=65, client=client):
                raise AssertionError(args)
    print(f'{len(tests) + 3} completion requests')


with network(read_only=True) as (_, run, *_):
    completions(run)

with network() as (watch, run, world, service, _):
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


def add(words, answers, status=0, retry=False):
    with network() as (watch, _, _, _, calls):
        p = watch('--ask', 'connection', 'add', *words, stderr=sp.PIPE)
        out, err = p.communicate(answers, timeout=TIMEOUT)
        assert p.returncode == status, (words, p.returncode)
        assert bool(err) == retry, (words, err)
        log = calls.read_bytes()
        if status:
            assert not log, 'cancelling a question changed a profile'
        else:
            assert log.count(b' AddConnection ') == 1, log
        return out, log


out, log = add([], b'bad-type\nethernet\t\neth4\ny\n\n\nbad\n1380\ny\n192.0.2.2/24\n'
                   b'192.0.2.3/24\n\n192.0.2.1\nn\nn\n', retry=True)
assert out.count(b'Connection type: ') == 2 and out.count(b'MTU [auto]: ') == 2
assert out.count(b'IPv4 address (IP[/plen]) [none]: ') == 3
assert b'"mtu"=u 1380' in log and b'192.0.2.2' in log and b'192.0.2.3' in log
assert b'"gateway"=s "192.0.2.1"' in log and b'"interface-name"=s "eth4"' in log

out, log = add(['type', 'team', 'ifname', 'team7'], b'\nopaque\nn\nn\nn\n')
assert b'Interface name [team7]: ' in out
assert log.count(b'"config"=s "opaque"') == 1

out, log = add(['type', 'gsm', 'ifname', 'cell0'], b'y\nsubscriber\nsample-answer\n\nn\nn\nn\n')
assert b'Password [none]: ' in out and b'sample-answer' not in out
assert b'"password"=s "sample-answer"' in log

for answers in (b'', b'wifi\n', b'ethernet\neth7\ny\n', b'dummy\nexample\n\0\nn\nn\nn\n'):
    add([], answers, status=1)
print('Three interactive adds and four cancellations')
