#!/bin/bash
# VM only. Compare Debian's mtr-tiny with the builtin on the loopback route.
# Run with vm put out/bash, then vm sh < tests/mtr-vm.sh.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname || ! -b /dev/sda || ! -b /dev/sdb ]] ||
   [[ $(</sys/block/sda/size) != 1048576 || $(</sys/block/sdb/size) != 1048576 ]]; then
    echo 'Requires the disposable test VM' >&2
    exit 1
fi
ulimit -v 4000000 -t 60
export LC_ALL=C
timeout 90 python3 - <<'PY'
import os, re, subprocess, difflib, shlex, pty, time, termios, select
ref = ['mtr']
os_cmd = ['/root/bash', '--norc', '-c', 'PATH=; builtin mtr "$@"', 'mtr']
def run(cmd, args, data=b'', env=None):
    p = subprocess.run(cmd+args, input=data, capture_output=True, timeout=5, env=env)
    return p.returncode,p.stdout.decode(),p.stderr.decode()
def normalize(out):
    out = re.sub(r'^Start: .*$', 'Start:', out, flags=re.M)
    out = re.sub(r'MTR\.0\.95,\d+,', 'MTR.0.95,', out)
    out = re.sub(r'(?m)^(p \d+) \d+ ',r'\1 RTT ',out)
    # Keep loss, fields, addresses, counts and formatting. Mask only timed fields.
    out = re.sub(r'("(?:Last|Best|Avg|Wrst|StDev|Gmean|Jttr|Javg|Jmax|Jint)": )\d+\.\d+',r'\1RTT',out)
    out = re.sub(r'(?<=>)( +)\d+\.\d+(?=</)',lambda m: 'RTT'.rjust(len(m[0])),out)
    out = re.sub(r'(?<= )\d+\.\d+(?= |\n)', lambda m: 'RTT'.rjust(len(m[0])),out)
    return re.sub(r'(?<=,)\d+\.\d\d(?=,|\n)', 'RTT',out)
cases = [
    '-r', '-rn', '-rw', '-wb', '-rbn', '-r -o LDRS', '-r -o "L S"', '-rz',
    '-j', '-jb', '-jz', '-jn -o LDRSNBAWVGJMXI', '-C', '-Cz', '-x', '-x -o LDRSNBAWVGJMXI',
    '-xn -Q31 -B10 -s96', '-j -B256 -Q256', '-rn -c2', '-rn -f3', '-rn -m2 -f4',
    '-rn -m0', '-rn -c0', '-j -c0', '-rn -u -P33435 -L34100', '-rnT -P33435',
    '-rnS', '-rn -Ilo', '-rn -a127.0.0.1', '-rn -Ibad', '-rn -afoo', '-rn -s99999',
    '-rn -6', '-ln -m1', '-ln -c2', '--report-wide --no-dns --order=LDRS',
    '--json --psize=100 --tos=4 --bitpattern=7 --report-cycles=2',
]
tests = [(shlex.split(s)+['127.0.0.1'], b'') for s in cases]
tests += [(['-rn'], b''), (['-6rn','::1'], b''), (['-4rn','localhost'],b''),
          (['-rn','127.0.0.1','127.0.0.2'],b''), (['-rn','-F-'], b'127.0.0.1\n127.0.0.2\n'),
          (['-rn','invalid..name'],b''), (['-r','-F/dev/null'],b'')]
bad = 0
for args,data in tests:
    outputs=[]
    for cmd in (ref,os_cmd):
        rc,out,err=run(cmd,['-c1','-i.05','-G.05']+args,data)
        outputs.append(f'{rc}\n'+normalize(out)+'stderr\n'+err)
    if outputs[0] != outputs[1]:
        bad += 1
        print(args, ''.join(difflib.unified_diff(*(s.splitlines(True) for s in outputs),n=0))[:450])
print(len(tests),'report comparisons,',bad,'different')
for cmd in (ref,os_cmd):
    master,slave=pty.openpty()
    before=termios.tcgetattr(slave)
    p=subprocess.Popen(cmd+['-n','-i.1','127.0.0.1'],stdin=slave,stdout=slave,stderr=slave,
                       env=dict(os.environ,TERM='xterm'))
    try:
        output=b''
        for keys in (b'd', b'q'):
            until=time.monotonic()+.65
            while time.monotonic()<until:
                if select.select([master],[],[],.05)[0]:
                    output+=os.read(master,8192)
            os.write(master,keys)
        assert p.wait(timeout=2)==0
        assert termios.tcgetattr(slave)==before
        for s in (b'My traceroute',b'Loss%',b'127.0.0.1',b'Last',b'pings'):
            assert s in output, s
    finally:
        if p.poll() is None: p.kill(); p.wait()
        os.close(master); os.close(slave)
print('Both terminal sessions restored the tty after d and q')
assert not bad
PY

# Local virtual links only. Use a private network namespace for the sender.
timeout 30 unshare -n bash -eu <<'ROUTE'
router=mtr-router-$$
target=mtr-target-$$
ip netns add "$router"
trap 'ip netns del "$router"' EXIT
ip netns add "$target"
trap 'ip netns del "$router"; ip netns del "$target"' EXIT
ip link set lo up
ip link add name mtra type veth peer name mtrb netns "$router"
ip address add 198.18.0.1/30 dev mtra
ip link set mtra up
ip -n "$router" address add 198.18.0.2/30 dev mtrb
ip -n "$router" link set mtrb up
ip -n "$router" link add name mtrc type veth peer name mtrd netns "$target"
ip -n "$router" address add 198.18.0.5/30 dev mtrc
ip -n "$router" link set mtrc up
ip -n "$target" address add 198.18.0.6/30 dev mtrd
ip -n "$target" link set mtrd up
ip -n "$target" route add default via 198.18.0.5
ip route add 198.18.0.4/30 via 198.18.0.2
ip netns exec "$router" sysctl -qw net.ipv4.ip_forward=1 net.ipv4.icmp_ratelimit=0
for protocol in -4 -e -u -T -S; do
    set -- -rn -c2 -i.2 -G.2 -oLDRS "$protocol" 198.18.0.6
    ref=$(mtr "$@" | tail -n +2)
    builtin_out=$(/root/bash --norc -c 'PATH=; builtin mtr "$@"' mtr "$@" | tail -n +2)
    [[ $ref == *198.18.0.2* && $ref == *198.18.0.6* ]]
    if [[ $ref != "$builtin_out" ]]; then
        printf '%s\n' "$protocol" "$ref" "$builtin_out" >&2
        exit 1
    fi
done
echo 'ICMP, UDP, TCP and SCTP matched across two hops'
ROUTE
