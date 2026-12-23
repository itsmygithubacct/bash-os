#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Owned sockets plus independent /proc fixtures.

No compilation occurs here. Build the syscall shim separately through the build
 gate. Every case is retained in JSON, including failures; unmatched host rows
are never counted as a fixture or used as expected output.
"""
import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import shlex
import socket
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
HEADER = 'Proto Recv-Q Send-Q Local Address           Foreign Address         State      '
UNIX_HEADER = 'Proto RefCnt Flags       Type       State         I-Node   '
PROGRAM = ' PID/Program name    '
ALL, LISTENING, CONNECTED = 'servers and established', 'only servers', 'w/o servers'

def heading(which=ALL, more=''):
    return f'Active Internet connections ({which})\n{HEADER}{more}\n'

def unix_heading(which=ALL, more=''):
    return f'Active UNIX domain sockets ({which})\n{UNIX_HEADER}{more}Path\n'

def row(proto, recv, send, local, peer, state, more=''):
    return f'{proto:<5} {recv:>6} {send:>6} {local:<23} {peer:<23} {state:<11}{more}\n'

def unix_row(references, flags, state, inode, path, more='', kind='STREAM'):
    return f'unix  {references:<6} {flags:<11} {kind:<10} {state:<13} {inode:<8} {more}{path}\n'

def msg(payload=b'', kind=20, seq=0, flags=0):
    n = 16 + len(payload)
    return struct.pack('=IHHII', n, kind, flags, seq, 0) + payload + bytes((-n) % 4)

def inet(family, state, port, peerport=0, inode=101, recv=3, send=5, seq=0):
    addr = socket.inet_pton(family, '127.0.0.1' if family == 2 else '::1')
    addr = addr.ljust(16, b'\0')
    peer = addr if peerport else bytes(16)
    body = struct.pack('=BBBB', family, state, 0, 0)
    body += struct.pack('!HH', port, peerport) + addr + peer
    body += struct.pack('=III', 0, 0xffffffff, 0xffffffff)
    body += struct.pack('=IIIII', 0, recv, send, 1000, inode)
    assert len(body) == 72
    return msg(body, seq=seq)

def unix(state, path, inode=301):
    body = struct.pack('=BBBBIII', 1, 1, state, 0, inode, 0xffffffff, 0xffffffff)
    data = path.encode() + b'\0'
    attr = struct.pack('=HH', 4 + len(data), 0) + data
    body += attr + bytes((-len(attr)) % 4)
    return msg(body)

def proc_addr(family, address, port):
    packed = socket.inet_pton(family, address)
    words = struct.unpack('=' + 'I' * (len(packed)//4), packed)
    return ''.join(f'{x:08X}' for x in words) + f':{port:04X}'

def proc_row(index, family, state, port, peerport=0, inode=101, recv=3, send=5):
    local = proc_addr(family, '127.0.0.1' if family == 2 else '::1', port)
    peer = proc_addr(family, ('127.0.0.1' if family == 2 else '::1') if peerport else ('0.0.0.0' if family == 2 else '::'), peerport)
    return f'{index}: {local} {peer} {state:02X} {send:08X}:{recv:08X} 00:00000000 00000000 1000 0 {inode}\n'

def fixtures(base, large=0):
    base = Path(base)
    (base/'proc/net').mkdir(parents=True)
    (base/'diag').mkdir()
    for pid in ('4242', '9999'):
        (base/f'proc/{pid}/fd').mkdir(parents=True)
        (base/f'proc/{pid}/comm').write_text('fixture\n')
        (base/f'proc/{pid}/cmdline').write_bytes(b'/usr/sbin/fixture\0-x\0')
    for fd, ino in ((7,101),(8,201),(9,301)):
        (base/f'proc/4242/fd/{fd}').symlink_to(f'socket:[{ino}]')
    tables = {
        'tcp': proc_row(0,2,10,41001) + proc_row(1,2,1,41002,41003,102),
        'tcp6': proc_row(0,10,10,42001,inode=111),
        'udp': proc_row(0,2,7,43001,inode=201) + proc_row(1,2,1,43002,43003,202),
        'udp6': '',
        'unix': '0000: 00000002 00000000 00010000 0001 01 301 /fixture/listener\n'
                '0000: 00000002 00000000 00000000 0001 03 302 /fixture/connected\n',
    }
    if large:
        tables['tcp'] = ''.join(proc_row(i,2,10 if i%3==0 else 1,10000+i,0 if i%3==0 else 60000,1000+i) for i in range(large))
        tables['tcp6'] = ''
    for name, data in tables.items():
        (base/f'proc/net/{name}').write_text('fixture header\n' + data)
    diag = {
        '2-6': inet(2,10,41001) + inet(2,1,41002,41003,102),
        '10-6': inet(10,10,42001,inode=111),
        '2-17': inet(2,7,43001,inode=201) + inet(2,1,43002,43003,202),
        '10-17': b'',
        '1-0': unix(10,'/fixture/listener') + unix(1,'/fixture/connected',302),
    }
    for name, data in diag.items():
        (base/f'diag/{name}.bin').write_bytes(data + msg(kind=3))
    return base

def expected_inet(proto='tcp', which='all'):
    """The rows of the fixture: listeners, connected sockets, or both."""
    listen, connected = which != 'connected', which != 'listen'
    if proto == 'tcp':
        rows = [(listen, row('tcp',3,5,'127.0.0.1:41001','0.0.0.0:*','LISTEN')),
                (connected, row('tcp',3,5,'127.0.0.1:41002','127.0.0.1:41003','ESTABLISHED')),
                (listen, row('tcp6',3,5,'::1:42001',':::*','LISTEN'))]
    else:
        rows = [(listen, row('udp',3,5,'127.0.0.1:43001','0.0.0.0:*','')),
                (connected, row('udp',3,5,'127.0.0.1:43002','127.0.0.1:43003','ESTABLISHED'))]
    return ''.join(text for wanted, text in rows if wanted)

def expected_unix(which='all'):
    return ((unix_row(2,'[ ACC ]','LISTENING',301,'/fixture/listener') if which != 'connected' else '')
            + (unix_row(2,'[ ]','CONNECTED',302,'/fixture/connected') if which != 'listen' else ''))

def environment(shim=None, fixture=None, transport=None):
    env = dict(os.environ, PATH='', LC_ALL='C')
    if shim:
        env['LD_PRELOAD'] = (env['LD_PRELOAD'] + ':' if env.get('LD_PRELOAD') else '') + str(shim)
    if fixture:
        env.update(SOL_NETSTAT_FIXTURE=str(fixture), SOL_NETSTAT_TRANSPORT=transport or 'proc')
    return env

def run(binary, script, env):
    return subprocess.run([str(binary),'--noprofile','--norc','-c',script], env=env, capture_output=True, text=True, timeout=30)

class Suite:
    def __init__(self, binary, shim):
        self.binary, self.shim, self.results = binary, shim, []
    def case(self, name, fn):
        try:
            fn()
        except Exception as e:
            self.results.append(dict(name=name,status='fail',error=str(e)))
            print('FAIL',name,str(e),flush=True)
        else:
            self.results.append(dict(name=name,status='pass'))
            print('PASS',name,flush=True)
    def check(self, script, env, output=None, code=0):
        r = run(self.binary, script, env)
        assert r.returncode == code, (r.returncode,r.stdout,r.stderr)
        assert 'runtime error:' not in r.stderr and 'AddressSanitizer' not in r.stderr,r.stderr
        if output is not None:
            assert r.stdout == output, f'expected {output[:1500]!r}; got {r.stdout[:1500]!r}; stderr={r.stderr!r}'
        return r

    def fixture_cases(self, base):
        env = environment(self.shim,base)
        for opts, expect in (
            ('-tna',heading()+expected_inet()),
            ('--tcp --numeric --all',heading()+expected_inet()),
            ('-tn',heading(CONNECTED)+expected_inet('tcp','connected')),
            ('-tnl',heading(LISTENING)+expected_inet('tcp','listen')),
            ('--tcp --numeric --listening',heading(LISTENING)+expected_inet('tcp','listen')),
            ('-una',heading()+expected_inet('udp')),
            ('-unl',heading(LISTENING)+expected_inet('udp','listen')),
            ('--udp -n',heading(CONNECTED)+expected_inet('udp','connected')),
            ('-xnl',unix_heading(LISTENING)+expected_unix('listen')),
            ('--unix --all',unix_heading()+expected_unix()),
            ('-x',unix_heading(CONNECTED)+expected_unix('connected')),
            ('-n',heading(CONNECTED)+expected_inet('tcp','connected')+expected_inet('udp','connected')
             +unix_heading(CONNECTED)+expected_unix('connected')),
            ('-tuxan',heading()+expected_inet()+expected_inet('udp')+unix_heading()+expected_unix()),
            ('-uneo',heading(CONNECTED,' User       Inode      Timer')
             +row('udp',3,5,'127.0.0.1:43002','127.0.0.1:43003','ESTABLISHED',' 1000       202        off (0.00/0/0)')),
        ):
            self.case(opts,lambda opts=opts,expect=expect:self.check('netstat '+opts,env,expect))
        self.case('option state resets',lambda:self.check('netstat -tna; netstat -unl',env,
            heading()+expected_inet()+heading(LISTENING)+expected_inet('udp','listen')))
        def ownership():
            r = self.check('netstat -tuxlnp',env,
                heading(LISTENING,PROGRAM)
                +row('tcp',3,5,'127.0.0.1:41001','0.0.0.0:*','LISTEN',f" {'4242/fixture':<20}")
                +row('tcp6',3,5,'::1:42001',':::*','LISTEN',f" {'-':<20}")
                +row('udp',3,5,'127.0.0.1:43001','0.0.0.0:*','',f" {'4242/fixture':<20}")
                +unix_heading(LISTENING,'PID/Program name     ')
                +unix_row(2,'[ ACC ]','LISTENING',301,'/fixture/listener',f"{'4242/fixture':<20} "))
            assert r.stderr == ('(Not all processes could be identified, non-owned process info\n'
                                ' will not be shown, you would have to be root to see it all.)\n'), r.stderr
        self.case('-p ownership and denied fd dir',ownership)
        self.case('repeated calls and output recovery',lambda:self.check(
            'netstat -tnl >/dev/full; a=$?; netstat -tnl >/dev/null; b=$?; netstat --version >/dev/full; c=$?; netstat -tnl >/dev/null; d=$?; printf "%s %s %s %s\\n" "$a" "$b" "$c" "$d"', env, '1 0 1 0\n'))
        self.case('exact output after failed write',lambda:self.check('netstat -tnl >/dev/full; s=$?; netstat -tna; printf "<status>%s\\n" "$s"',env,heading()+expected_inet()+'<status>1\n'))
        self.case('FD cleanup 100 calls',lambda:self.fd_cleanup(env))
        def denied(options, name, output, code):
            r = self.check('netstat '+options,dict(env,SOL_NETSTAT_DENY_TABLE=name),output,code)
            message = f"netstat: no support for `AF {'UNIX' if name == 'unix' else f'INET ({name})'}' on this system.\n"
            assert r.stderr == (message if code else ''), r.stderr
        self.case('a table that is named and missing',lambda:denied('-tuna','tcp',heading(),1))
        self.case('named sockets without their table',lambda:denied('-xa','unix',unix_heading(),1))
        self.case('a table that is only one of all',lambda:denied('-an','tcp',
            heading()+expected_inet().split('\n',2)[2]+expected_inet('udp')+unix_heading()+expected_unix(),0))
        for arg in ('--bogus','-z','--tcp=bad','-tz','--num'):
            self.case('invalid '+arg,lambda arg=arg:self.check('netstat '+shlex.quote(arg),environment(),output='',code=3))
        for arg in ('operand','-','--'):
            self.case('ignored '+arg,lambda arg=arg:self.check(f'netstat -tna {arg}',env,heading()+expected_inet()))
        for arg in ('--help','-h','--version'):
            self.case('informational '+arg,lambda arg=arg:self.check('netstat '+arg,environment()))

    def fd_cleanup(self, env):
        p = subprocess.Popen([str(self.binary),'--noprofile','--norc','-c',
            'printf "ready\\n"; read -r x; for ((i=0;i<100;i++)); do netstat -anp >/dev/null || exit; done; printf "done\\n"; read -r x'],
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
        try:
            assert p.stdout.readline() == 'ready\n'
            before = set(os.listdir(f'/proc/{p.pid}/fd'))
            p.stdin.write('go\n'); p.stdin.flush()
            assert p.stdout.readline() == 'done\n',p.stderr.read()
            after = set(os.listdir(f'/proc/{p.pid}/fd'))
            assert after == before,(before,after)
            p.stdin.write('quit\n');p.stdin.flush()
            assert p.wait(timeout=10) == 0
        finally:
            if p.poll() is None: p.kill(); p.wait()

    def malformed(self, tmp):
        base=fixtures(Path(tmp)/'malformed')
        bad='not a socket row\n0: Z:1 Z:2 01 0:0 0:0 0 1000 0 555\n0: 1:1 1:2 01 0:0 0:0 0 1000 0 556\n'
        (base/'proc/net/tcp').write_text('header\n'+bad+proc_row(1,2,1,41002,41003,102))
        (base/'proc/net/tcp6').write_text('header\n0: x:1 x:2 01 0:0 0:0 0 1000 0 557\n')
        def check():
            r=self.check('netstat -tna',environment(self.shim,base),heading()+row('tcp',0,0,'1.0.0.0:1','1.0.0.0:2','ESTABLISHED')
                +expected_inet('tcp','connected'))
            assert r.stderr=='warning, got bogus tcp line.\n'*3,r.stderr
        self.case('malformed rows skipped',check)

    def live(self, tmp):
        with contextlib.ExitStack() as stack:
            def sock(fam,typ):return stack.enter_context(socket.socket(fam,typ))
            sockets=[]
            for family,addr in ((socket.AF_INET,'127.0.0.1'),(socket.AF_INET6,'::1')):
                listener=sock(family,socket.SOCK_STREAM);listener.bind((addr,0));listener.listen(8)
                client=sock(family,socket.SOCK_STREAM);client.connect(listener.getsockname())
                server=stack.enter_context(listener.accept()[0])
                udp=sock(family,socket.SOCK_DGRAM);udp.bind((addr,0))
                peer=sock(family,socket.SOCK_DGRAM);peer.bind((addr,0));peer.connect(udp.getsockname())
                sockets += [(listener,'LISTEN'),(client,'ESTABLISHED'),(server,'ESTABLISHED'),(udp,''),(peer,'ESTABLISHED')]
            listener=sock(socket.AF_UNIX,socket.SOCK_STREAM)
            listener.bind(str(Path(tmp)/'listener'));listener.listen(8)
            client=sock(socket.AF_UNIX,socket.SOCK_STREAM);client.bind(str(Path(tmp)/'client'));client.connect(listener.getsockname())
            server=stack.enter_context(listener.accept()[0])
            unixs=[(listener,'LISTENING'),(client,'CONNECTED')]
            def inet_check(options,listen=False,udp_only=False):
                r=self.check('netstat '+options,environment())
                assert r.stdout.startswith(heading(LISTENING if listen else ALL,PROGRAM)),r.stdout
                for s,state in sockets:
                    if udp_only and s.type!=socket.SOCK_DGRAM:continue
                    if not udp_only and s.type!=socket.SOCK_STREAM:continue
                    local=s.getsockname();endpoint=f'{local[0]}:{local[1]}'
                    try:
                        peer=s.getpeername();peer=f'{peer[0]}:{peer[1]}'
                    except OSError:peer='0.0.0.0:*' if s.family==2 else ':::*'
                    # Select exact owned endpoint pair and verify one row only.
                    found=[x.split() for x in r.stdout.splitlines()[2:] if len(x.split())>=6 and x.split()[3:5]==[endpoint,peer]]
                    eligible=not listen or state in ('LISTEN','')
                    assert len(found)==int(eligible),(options,endpoint,peer,found)
                    if found:
                        fields=found[0]
                        assert fields[0]==('udp' if udp_only else 'tcp')+('6' if s.family==10 else '')
                        assert fields[1]=='0' and fields[2]=='0',fields
                        assert fields[5:-1]==([state] if state else []) and fields[-1].startswith(f'{os.getpid()}/'),fields
            for opts,l,u in (('-tanp',False,False),('--tcp --listening --programs -n',True,False),('-uanp',False,True),('--udp --listening --programs -n',True,True)):
                self.case('owned loopback '+opts,lambda opts=opts,l=l,u=u:inet_check(opts,l,u))
            for opts,listen in (('-xanp',False),('--unix --listening --programs',True)):
                def check(opts=opts,listen=listen):
                    r=self.check('netstat '+opts,environment())
                    for s,state in unixs:
                        lines=[x.split() for x in r.stdout.splitlines() if s.getsockname() in x.split()]
                        # The accepted endpoint shares the listener's path, so the
                        # state selects this socket among the path matches.
                        own=[x for x in lines if state in x and x[-2].startswith(f'{os.getpid()}/')]
                        assert len(own)==int(not listen or state=='LISTENING'),(opts,own)
                        flags=['[','ACC',']'] if state=='LISTENING' else ['[',']']
                        if own:assert own[0][0]=='unix' and own[0][2:-3]==flags+['STREAM',state],own
                self.case('owned private Unix '+opts,check)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,required=True)
    p.add_argument('--shim',type=Path)
    p.add_argument('--output',type=Path,required=True)
    group=p.add_mutually_exclusive_group()
    group.add_argument('--no-live',action='store_true')
    group.add_argument('--live-only',action='store_true')
    args=p.parse_args()
    if not args.live_only and not args.shim:p.error('--shim is required for deterministic fixture cases')
    suite=Suite(args.binary.resolve(),args.shim.resolve() if args.shim else None)
    with tempfile.TemporaryDirectory(prefix='sol-netstat-',dir='/tmp') as tmp:
        if not args.live_only:
            base=fixtures(Path(tmp)/'fixed')
            suite.fixture_cases(base)
            suite.malformed(tmp)
        if not args.no_live:suite.live(tmp)
    failed=sum(x['status']!='pass' for x in suite.results)
    args.output.write_text(json.dumps(dict(binary_sha256=hashlib.sha256(args.binary.read_bytes()).hexdigest(),cases=suite.results,failed=failed),indent=2)+'\n')
    print(f'{len(suite.results)-failed}/{len(suite.results)} passed; {failed} failed')
    return bool(failed)

if __name__=='__main__':raise SystemExit(main())
