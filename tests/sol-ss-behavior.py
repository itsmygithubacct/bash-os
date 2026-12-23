#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Independent socket records drive the production ss."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('netstat_fixture', ROOT/'tests/sol-netstat-behavior.py')
f = importlib.util.module_from_spec(spec); spec.loader.exec_module(f)
# iproute2 compact columns. The colon stays on the address token.
# Queues are %-6d. Netid is omitted when only one table group is selected.
COLS = [
    (0, 'Netid', ''),
    (0, 'State', ' '),
    (0, 'Recv-Q', ' '),
    (0, 'Send-Q', ' '),
    (1, 'Local Address:', ' '),
    (0, 'Port', ''),
    (1, 'Peer Address:', ' '),
    (0, 'Port', ''),
    (0, 'Process', ''),
]
EMPTY_ONE = 'State Recv-Q Send-Q Local Address:Port Peer Address:Port\n'

def bracket_endpoint(ep):
    addr, port = ep.rsplit(':', 1)
    return f'[{addr}]:{port}'

def split_ep(ep, unix=False):
    if unix:
        name, number = ep if isinstance(ep, tuple) else (ep, 0)
        return name + ' ', str(number)
    if ':' not in ep:
        return ep, ''
    addr, port = ep.rsplit(':', 1)
    return addr + ':', port

def make_cells(proto, recv, send, local, peer, state, owner=''):
    unix = str(proto).startswith('u_')
    la, lp = split_ep(local, unix)
    pa, pp = split_ep(peer, unix)
    return [str(proto), str(state), f'{int(recv):<6d}', f'{int(send):<6d}', la, lp, pa, pp, owner]

def ss_text(rows, hide_netid=False, show_proc=False, header=True):
    disabled = [hide_netid, False, False, False, False, False, False, False, not show_proc]
    blocks = []
    if header:
        blocks.append([spec[1] for spec in COLS])
    blocks.extend(rows)
    max_len = [0] * 9
    for tokens in blocks:
        for i, tok in enumerate(tokens):
            if not disabled[i]:
                max_len[i] = max(max_len[i], len(tok))
    width = [0] * 9
    first = True
    for i in range(9):
        if disabled[i]:
            continue
        width[i] = max_len[i] + len(COLS[i][2]) if not first and max_len[i] else max_len[i]
        if width[i]:
            first = False
    if not blocks:
        return ''
    lines = []
    for tokens in blocks:
        started = False
        parts = []
        for i, tok in enumerate(tokens):
            if disabled[i]:
                continue
            chunk = ''
            printed = 0
            if started:
                chunk += COLS[i][2]
                printed += len(COLS[i][2])
            started = True
            if COLS[i][0]:
                pad = width[i] - len(tok) - printed
                if pad > 0:
                    chunk += ' ' * pad
                    printed += pad
            chunk += tok
            printed += len(tok)
            if not COLS[i][0]:
                pad = width[i] - printed
                if pad > 0:
                    chunk += ' ' * pad
            parts.append(chunk)
        lines.append(''.join(parts))
    return '\n'.join(lines) + '\n'

# Rows as text: protocol, queues, both ends, state, owner.
def row(proto, recv, send, local, peer, state, owner=''):
    return f'{proto:<5} {recv:<6} {send:<6} {local:<26} {peer:<26} {state}{owner}\n'

def expected_inet(proto='tcp', listen=False, large=0, backlog=0):
    if large:
        return ''.join(row('tcp',3,backlog if i%3==0 else 5,f'127.0.0.1:{10000+i}', '0.0.0.0:*' if i%3==0 else '127.0.0.1:60000', 'LISTEN' if i%3==0 else 'ESTABLISHED') for i in range(large) if not listen or i%3==0)
    if proto == 'tcp':
        return row('tcp',3,backlog,'127.0.0.1:41001','0.0.0.0:*','LISTEN') + ('' if listen else row('tcp',3,5,'127.0.0.1:41002','127.0.0.1:41003','ESTABLISHED')) + row('tcp6',3,backlog,'::1:42001',':::*','LISTEN')
    return row('udp',3,5,'127.0.0.1:43001','0.0.0.0:*','UNCONN') + ('' if listen else row('udp',3,5,'127.0.0.1:43002','127.0.0.1:43003','ESTAB'))

def rows_from_text(text):
    rows = []
    for line in text.splitlines():
        p = line.split(maxsplit=6)
        if p[0].endswith('6'):
            p[3:5] = [bracket_endpoint(ep) for ep in p[3:5]]
            p[0] = p[0][:-1]
            # Without the v6only mark the socket takes IPv4 too.
            if p[4] == '[::]:*':
                p[4] = '*:*'
        state = 'ESTAB' if p[5] == 'ESTABLISHED' else p[5]
        owner = (' ' + p[6]) if len(p) > 6 else ''
        rows.append(make_cells(p[0], int(p[1]), int(p[2]), p[3], p[4], state, owner))
    return rows

LISTENER = make_cells('u_str', 0, 0, ('/fixture/listener', 301), '*', 'LISTEN')
CONNECTED = make_cells('u_str', 0, 0, ('/fixture/connected', 302), '*', 'ESTAB')

def expected_ss(proto='tcp', listen=False, large=0, hide_netid=True):
    # ss prints the listen backlog.
    return ss_text(rows_from_text(expected_inet(proto, listen, large, backlog=5)), hide_netid=hide_netid)

def listen_rows(extra=()):
    rows = list(extra)
    rows.append(LISTENER)
    rows.extend(rows_from_text(expected_inet('udp', True)))
    rows.extend(rows_from_text(expected_inet('tcp', True, backlog=5)))
    return rows

def unixmsg(state, path, inode=301, recv=0, send=0):
    original = f.unix(state, path, inode)
    body = original[16:struct.unpack_from('=I',original)[0]]
    return f.msg(body + struct.pack('=HHII',12,4,recv,send))

def quiet_tables(base):
    """Every other table answers, and is empty."""
    for family in (2, 10):
        for proto in (6, 17, 33, 132, 255, 262):
            path = base/f'diag/{family}-{proto}.bin'
            if not path.exists():
                path.write_bytes(f.msg(kind=3))
    for family in (16, 17, 30, 40, 44):
        (base/f'diag/{family}-0.bin').write_bytes(f.msg(kind=3))

class Suite(f.Suite):
    def check(self, script, env, output=None, code=0):
        env = dict(env)
        env.pop('COLUMNS', None)
        return super().check(script, env, output, code)

    def fixed(self, tmp):
        base = f.fixtures(Path(tmp)/'fixed')
        quiet_tables(base)
        for transport in ('diag', 'proc'):
            env = f.environment(self.shim, base, transport)
            if transport == 'diag': env['SOL_SS_NO_PROC']='1'
            # Without -a and -l only connected sockets are told.
            joined = [x for proto in ('udp','tcp') for x in rows_from_text(expected_inet(proto)) if x[1] == 'ESTAB']
            for options, answer in [
                ('',ss_text([CONNECTED]+joined)),('-t',ss_text([x for x in joined if x[0] == 'tcp'], hide_netid=True)),
                ('-tna',expected_ss()),('-tnl',expected_ss(listen=True)),
                ('-una',expected_ss('udp')),('-unl',expected_ss('udp',True)),
                ('-xnl',ss_text([LISTENER], hide_netid=False)),
                ('-xna',ss_text([LISTENER,CONNECTED], hide_netid=False)),
                ('-tuna',ss_text(rows_from_text(expected_inet('udp'))+rows_from_text(expected_inet(backlog=5)), hide_netid=False)),
                ('-tlan',expected_ss()),
            ]:
                self.case(f'{transport} selectors {options}',lambda options=options,answer=answer,env=env:self.check('ss '+options,env,answer))
            self.case(f'{transport} repeated options reset',lambda env=env:self.check('ss -tnl; ss -una',env,expected_ss(listen=True)+expected_ss('udp')))
            self.case(f'{transport} write failure and recovery',lambda env=env:self.check(
                'ss -tnl >/dev/full; a=$?; ss -tnl >/dev/null; b=$?; ss --version >/dev/full; c=$?; ss -tnl >/dev/null; d=$?; printf "%s %s %s %s\\n" "$a" "$b" "$c" "$d"',env,'1 0 1 0\n'))
            self.case(f'{transport} closed output',lambda env=env:self.check('ss -tnl >&-; a=$?; ss -tnl >/dev/null; printf "%s %s\\n" "$a" "$?"',env,'1 0\n'))
            self.case(f'{transport} exact recovery output',lambda env=env:self.check('ss -tnl >/dev/full; a=$?; ss -tna; printf "<status>%s\\n" "$a"',env,expected_ss()+'<status>1\n'))
            self.case(f'{transport} FD cleanup',lambda env=env:self.fd_cleanup_ss(env))
            # Entry visible to readdir, but readlink is intercepted as ENOENT.
            (base/'proc/4242/fd/10').touch(exist_ok=True)
            def owner(env=env):
                r=self.check('ss -tuxanp',env)
                assert r.stdout.count('pid=4242')==3,r.stdout
                for fd,endpoint in [(7,'127.0.0.1:41001'),(8,'127.0.0.1:43001'),(9,'/fixture/listener')]:
                    line=next(x for x in r.stdout.splitlines() if endpoint in x)
                    assert f'users:(("fixture",pid=4242,fd={fd}))' in line,line
                assert '9999' not in r.stdout and 'fd=10' not in r.stdout
            self.case(f'{transport} ownership denied directory and vanished fd',owner)
        for arg, code in (('-',1),('operand',1),('-z',1),('-tZ',1),('--bogus',255),('-Y',255),('--tcp=bad',255),('--net',255)):
            self.case('invalid '+arg,lambda arg=arg,code=code:self.check('ss '+shlex.quote(arg),f.environment(),'',code))
        for arg in ('--help','-h','--version'):
            self.case('information '+arg,lambda arg=arg:self.check('ss '+arg,f.environment()))
        self.case('both transports denied',lambda:self.check('ss -tuxan',f.environment(self.shim,base,'denied'),code=1))
        # Empty files are valid empty snapshots, not inherited rows.
        empty=f.fixtures(Path(tmp)/'empty')
        for p in (empty/'diag').iterdir(): p.write_bytes(f.msg(kind=3))
        for p in (empty/'proc/net').iterdir(): p.write_text('header\n')
        for transport in ('diag','proc'):
            self.case(transport+' empty snapshot',lambda transport=transport:self.check('ss -tuxan',f.environment(self.shim,empty,transport),ss_text([], hide_netid=False)))
        self.case('empty ss -lt header',lambda:self.check('ss -lt',f.environment(self.shim,empty,'proc'),EMPTY_ONE))
        self.case('empty ss -lu header',lambda:self.check('ss -lu',f.environment(self.shim,empty,'proc'),EMPTY_ONE))
        self.case('empty ss -H -lt',lambda:self.check('ss -H -lt',f.environment(self.shim,empty,'proc'),''))
        # COLUMNS spreads like iproute2. These strings matched host ss on the
        # same width pass, including a line that breaks at 40 columns.
        wide = 'State    Recv-Q    Send-Q       Local Address:Port         Peer Address:Port    \n'
        narrow = 'State Recv-Q Send-Q  Local Address:Port             Peer Address:Port           \n'
        for cols, answer in (('80', wide), ('40', narrow)):
            env = dict(f.environment(self.shim, empty, 'proc'), COLUMNS=cols)
            self.case(f'empty ss -lt COLUMNS={cols}', lambda env=env, answer=answer: super(Suite, self).check('ss -lt', env, answer))
        def empty_header():
            got = ss_text([], hide_netid=True)
            assert got == EMPTY_ONE, repr(got)
        self.case('compact empty header matches Debian', empty_header)
        listen = f.fixtures(Path(tmp)/'listen')
        quiet_tables(listen)
        for transport in ('diag', 'proc'):
            env = f.environment(self.shim, listen, transport)
            plain = ss_text(listen_rows(), hide_netid=False)
            self.case(f'{transport} ss -l without a netlink table',lambda env=env,plain=plain:self.check('ss -l',env,plain))
        (listen/'proc/4242/stat').write_text('4242 (fixture) S 0 0 0\n')
        (listen/'proc/5151').mkdir(parents=True)
        (listen/'proc/5151/stat').write_text('5151 (nlkid) S 0 0 0\n')
        (listen/'proc/net/netlink').write_text(
            'sk Eth Pid Groups Rmem Wmem Dump Locks Drops Inode\n'
            '0 0 0 0 0 0 0 0\n'
            '0 4 4242 0 960 0 0 0\n'
            '0 22 5151 0 1 2 0 0\n'
            '0 16 4194999 0 0 0 0 0\n')
        def netlink(*names):
            queues = [(0, 0), (960, 0), (1, 2), (0, 0)]
            return [make_cells('nl', r, w, name, '*', 'UNCONN') for name, (r, w) in zip(names, queues)]
        named = netlink('rtnl:kernel', 'tcpdiag:fixture/4242', '22:nlkid/5151', 'genl:4194999')
        numeric = netlink('0:0', '4:4242', '22:5151', '16:4194999')
        # The kernel's netlink table does not answer: /proc has it.
        (listen/'diag/16-0.bin').write_bytes(f.msg(struct.pack('=i', -2)+bytes(16), kind=2))
        for transport in ('diag', 'proc'):
            env = f.environment(self.shim, listen, transport)
            for options, rows in (('-l', named), ('-ln', numeric)):
                answer = ss_text(listen_rows(rows), hide_netid=False)
                self.case(f'{transport} ss {options} netlink ports',lambda env=env,options=options,answer=answer:self.check('ss '+options,env,answer))

    def fd_cleanup_ss(self, env):
        # Retain the existing persistent-shell FD oracle, selecting ss.
        original=self.binary
        # The inherited checker calls netstat; define it as ss in BASH_ENV.
        with tempfile.NamedTemporaryFile(mode='w',suffix='.sh') as init:
            if env.get('BASH_ENV'): init.write(Path(env['BASH_ENV']).read_text())
            init.write('netstat() { ss -tux "$@"; }\n');init.flush()
            self.fd_cleanup(dict(env,BASH_ENV=init.name))
        self.binary=original

    def errors(self,tmp):
        # The IPv4 dump is refused as a whole and read again from /proc.
        mixed=expected_ss()
        variants={
            'short inet':f.msg(b'\x02'),
            'unaligned unmatched at buffer end':struct.pack('=IHHII',32767,20,0,0xffffffff,0)+bytes(32751),
            'short error':f.msg(kind=2),
            'oversize length':struct.pack('=IHHII',1000,20,0,0,0)+b'x',
            'partial error':f.inet(2,1,55555,55556)+f.msg(struct.pack('=i',-13)+bytes(16),kind=2),
            'done error':f.msg(struct.pack('=i',-13),kind=3),
            'short done':f.msg(b'x',kind=3),
            'missing done':f.inet(2,1,55555,55556),
            'unknown message':f.msg(kind=99),
        }
        for name,data in variants.items():
            base=f.fixtures(Path(tmp)/name)
            (base/'diag/2-6.bin').write_bytes(data)
            self.case(name+' atomic fallback',lambda base=base:self.check('ss -tna',f.environment(self.shim,base,'diag'),mixed))
        # An interrupted dump must be reported, not silently converted into a
        # successful proc snapshot. Exercise both data and DONE flags, including
        # a separate receive after a valid row; no partial IPv4 row may escape.
        for name,first,second in [
            ('done', f.inet(2,1,55555,55556), f.msg(kind=3,flags=16)),
            ('same-buffer', f.inet(2,1,55555,55556)+f.msg(kind=3,flags=16), None),
            ('data', f.msg(f.inet(2,1,55555,55556)[16:], flags=16), None),
        ]:
            base=f.fixtures(Path(tmp)/('interrupted-'+name))
            (base/'diag/2-6.bin').write_bytes(first)
            if second is not None: (base/'diag/2-6.1.bin').write_bytes(second)
            def interrupted(base=base):
                r=self.check('ss -tna',f.environment(self.shim,base,'diag'),code=1)
                assert 'socket diagnostic dump interrupted' in r.stderr, r.stderr
                assert ':55555' not in r.stdout and ':41001' not in r.stdout, r.stdout
            self.case('interrupted '+name+' reported without partial or fallback rows',interrupted)
        base=f.fixtures(Path(tmp)/'interrupted-retry')
        (base/'diag/2-6.bin').write_bytes(f.inet(2,1,55555,55556)+f.msg(kind=3,flags=16))
        (base/'diag/retry.bin').write_bytes(f.inet(2,10,41001)+f.inet(2,1,41002,41003,102)+f.msg(kind=3))
        env=dict(f.environment(self.shim,base,'diag'),SOL_SS_RETRY_FIXTURE='1',SOL_SS_NO_PROC='1')
        self.case('interrupted dump retries without partial rows',lambda:self.check('ss -tna',env,expected_ss()))
        base=f.fixtures(Path(tmp)/'states')
        states=['ESTAB','SYN-SENT','SYN-RECV','FIN-WAIT-1','FIN-WAIT-2','TIME-WAIT','UNCONN','CLOSE-WAIT','LAST-ACK','LISTEN','CLOSING']
        (base/'diag/2-6.bin').write_bytes(b''.join(f.inet(2,i,44000+i) for i in range(1,12))+f.msg(kind=3))
        (base/'diag/10-6.bin').write_bytes(f.msg(kind=3))
        (base/'proc/net/tcp').write_text('header\n'+''.join(f.proc_row(i,2,i,44000+i) for i in range(1,12)))
        (base/'proc/net/tcp6').write_text('header\n')
        answer=ss_text([make_cells('tcp',3,5,f'127.0.0.1:{44000+i}','0.0.0.0:*',state) for i,state in enumerate(states,1)], hide_netid=True)
        for transport in ('diag','proc'):
            self.case(transport+' all TCP states',lambda transport=transport,base=base,answer=answer:self.check('ss -tna',f.environment(self.shim,base,transport),answer))
        base=f.fixtures(Path(tmp)/'multipart')
        (base/'diag/2-6.bin').write_bytes(f.inet(2,1,55555,55556,seq=0xffffffff)+f.msg(bytes(20),kind=2)+f.inet(2,10,41001))
        (base/'diag/2-6.1.bin').write_bytes(f.inet(2,1,41002,41003,102)+f.msg(kind=3))
        env=f.environment(self.shim,base,'diag');env.update(SOL_SS_NO_PROC='1',SOL_SS_EINTR='1')
        self.case('multipart ACK EINTR and unmatched sequence',lambda:self.check('ss -tna',env,expected_ss()))
        for flag in ('SOL_SS_TRUNC','SOL_SS_SHORT_SEND','SOL_SS_BIND_FAIL'):
            e=f.environment(self.shim,base,'diag');e[flag]='1'
            self.case(flag+' fallback',lambda e=e:self.check('ss -tna',e,expected_ss()))
        for name,payload in [
            ('short unix',b'\x01'),
            ('bad unix family',struct.pack('=BBBBIII',2,1,10,0,301,0,0)),
            ('short unix attr',struct.pack('=BBBBIII',1,1,10,0,301,0,0)+struct.pack('=HH',3,0)),
            ('short queue attr',struct.pack('=BBBBIII',1,1,10,0,301,0,0)+struct.pack('=HHI',8,4,2)),
        ]:
            base=f.fixtures(Path(tmp)/name)
            (base/'diag/1-0.bin').write_bytes(f.msg(payload)+f.msg(kind=3))
            self.case(name+' fallback',lambda base=base:self.check('ss -xnl',f.environment(self.shim,base,'diag'),ss_text([LISTENER], hide_netid=False)))
        for table,options in [('tcp','-tna'),('unix','-xna')]:
            base=f.fixtures(Path(tmp)/('read-error-'+table))
            path=base/('proc/net/'+table);path.unlink();path.mkdir()
            self.case(table+' proc read error propagates',lambda base=base,options=options:self.check('ss '+options,f.environment(self.shim,base,'proc'),code=1))
        base=f.fixtures(Path(tmp)/'queues')
        (base/'diag/1-0.bin').write_bytes(unixmsg(1,'\0private',recv=17,send=23)+f.msg(kind=3))
        self.case('Unix abstract name and nonzero queues',lambda:self.check('ss -xan',dict(f.environment(self.shim,base,'diag'),SOL_SS_NO_PROC='1'),ss_text([make_cells('u_str',17,23,('@private@',301),'*','ESTAB')], hide_netid=False)))
        (base/'proc/net/tcp').write_text('header\nmalformed row\n'+f.proc_row(1,2,1,41002,41003,102)+'0: Z:1 Z:2 01 0:0 0:0 0 1000 0 555\n')
        self.case('proc malformed rows preserve valid queues',lambda:self.check('ss -tna',f.environment(self.shim,base,'proc'),ss_text([make_cells('tcp',3,5,'127.0.0.1:41002','127.0.0.1:41003','ESTAB'),make_cells('tcp',3,5,'[::1]:42001','*:*','LISTEN')], hide_netid=True)))
        (base/'proc/net/unix').write_text('header\n00000000: 00000002 00000000 00000000 0001 02 100 /connecting\n00000000: 00000002 00000000 00000000 0001 04 101 /disconnecting\n')
        self.case('proc unix connecting and disconnecting states',lambda:self.check('ss -xna',f.environment(self.shim,base,'proc'),ss_text([make_cells('u_str',0,0,('/connecting',100),'*','SYN-SENT'),make_cells('u_str',0,0,('/disconnecting',101),'*','CLOSING')], hide_netid=False)))

    def live(self,tmp):
        with contextlib.ExitStack() as stack:
            def sock(fam,typ):return stack.enter_context(socket.socket(fam,typ))
            sockets=[]
            for family,addr in ((2,'127.0.0.1'),(10,'::1')):
                listener=sock(family,1);listener.bind((addr,0));listener.listen(8)
                client=sock(family,1);client.connect(listener.getsockname())
                server=stack.enter_context(listener.accept()[0]);client.sendall(b'owned queued bytes')
                udp=sock(family,2);udp.bind((addr,0))
                peer=sock(family,2);peer.bind((addr,0));peer.connect(udp.getsockname())
                sockets += [(listener,'LISTEN',0),(client,'ESTAB',0),(server,'ESTAB',18),(udp,'UNCONN',0),(peer,'ESTAB',0)]
            listener=sock(1,1);listener.bind(str(Path(tmp)/'listener'));listener.listen(8)
            client=sock(1,1);client.bind(str(Path(tmp)/'client'));client.connect(listener.getsockname())
            server=stack.enter_context(listener.accept()[0]);server.sendall(b'unix queue')
            unixs=[(listener,'LISTEN',0),(client,'ESTAB',10)]
            external=shutil.which('ss')
            for route in ('diag','proc'):
                env=f.environment(self.shim)
                if route=='diag':env['SOL_SS_NO_PROC']='1'
                if route=='proc':env['SOL_SS_FORCE_PROC']='1'
                for opts in ('-tnap','-tnlp','-unap','-unlp','-xnap','-xnlp'):
                    def check(opts=opts,env=env,route=route):
                        r=self.check('ss '+opts,env)
                        header=r.stdout.splitlines()[0]
                        # Inet selectors are one table, so Netid is absent. Unix is three.
                        base=1 if header.startswith('Netid') else 0
                        records=[x.split() for x in r.stdout.splitlines()[1:]]
                        candidates=unixs if 'x' in opts else [(s,st,q) for s,st,q in sockets if s.type==(2 if 'u' in opts else 1)]
                        ref=None
                        if external and route=='diag':
                            henv=dict(os.environ);henv.pop('COLUMNS',None)
                            p=subprocess.run([external,opts],capture_output=True,text=True,check=True,env=henv)
                            ref=[x.split() for x in p.stdout.splitlines()[1:]]
                        for s,state,queue in candidates:
                            local=s.getsockname()
                            endpoint=local if s.family==1 else (f'[{local[0]}]:{local[1]}' if s.family==10 else f'{local[0]}:{local[1]}')
                            own=f'pid={os.getpid()},fd={s.fileno()}'
                            found=[x for x in records if len(x)>=base+5 and x[base+3]==endpoint and own in ' '.join(x)]
                            eligible='l' not in opts or state in ('LISTEN','UNCONN')
                            assert len(found)==int(eligible),(opts,route,endpoint,found)
                            if not found:continue
                            x=found[0];assert x[base]==state,(x,state)
                            assert int(x[base+1])==(0 if route=='proc' and s.family==1 else queue),x
                            if state=='LISTEN': assert int(x[base+2])==(8 if route=='diag' else 0),x
                            if s.family!=1:
                                try:p=s.getpeername();peer=(f'[{p[0]}]:{p[1]}' if s.family==10 else f'{p[0]}:{p[1]}')
                                except OSError:peer='0.0.0.0:*' if s.family==2 else '*:*' if route=='proc' else '[::]:*'
                                assert x[base+4]==peer,(x,peer)
                            if ref is not None:
                                matching=[v for v in ref if own in ' '.join(v)]
                                assert len(matching)==1,(own,matching)
                                y=matching[0];yoff=1 if y[0].startswith('u_') else 0
                                assert y[yoff:yoff+3]==x[base:base+3],(x,y)
                                assert y[yoff+3].replace('[','').replace(']','')==endpoint.replace('[','').replace(']',''),(x,y)
                    self.case(f'owned {route} {opts}'+(' external selected records' if external and route=='diag' else ''),check)
            self.reference=external


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--binary',type=Path,required=True);p.add_argument('--shim',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--no-live',action='store_true')
    a=p.parse_args();suite=Suite(a.binary.resolve(),a.shim.resolve())
    with tempfile.TemporaryDirectory(prefix='sol-ss-') as tmp:
        suite.fixed(tmp);suite.errors(tmp)
        if not a.no_live:suite.live(tmp)
    failed=sum(c['status']!='pass' for c in suite.results)
    a.output.write_text(json.dumps(dict(cases=suite.results,failed=failed,external_ss=getattr(suite,'reference',None),binary_sha256=hashlib.sha256(a.binary.read_bytes()).hexdigest()),indent=2)+'\n')
    print(f'{len(suite.results)-failed}/{len(suite.results)} passed; {failed} failed')
    return bool(failed)

if __name__=='__main__':raise SystemExit(main())
