#!/bin/bash
# VM ONLY. Signed repository and loopback HTTP, HTTPS and proxy tests.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 &&
   $(lsblk -ndo SERIAL /dev/sda) == SCRATCHA && $(lsblk -ndo SERIAL /dev/sdb) == SCRATCHB ]] ||
    { echo "Requires disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
work=$(mktemp -d)
cd "$work"
chmod 755 .
mkdir empty sources lists cache repo keys pkg pkg/DEBIAN
chmod 700 keys
export GNUPGHOME=$work/keys APT_CONFIG=$work/apt.conf
cat >apt.conf <<END
Dir::Etc::sourcelist "$work/absent";
Dir::Etc::sourceparts "$work/sources";
Dir::Etc::parts "$work/empty";
Dir::Etc::main "$work/empty/apt.conf";
Dir::Etc::trustedparts "$work/keyrings";
Dir::State::lists "$work/lists";
Dir::Cache "$work/cache";
Acquire::Languages "none";
Acquire::Retries "1";
END
cat >pkg/DEBIAN/control <<END
Package: fixture-net
Version: 1.0
Architecture: all
Maintainer: Fixture
Description: Transfer test
END
dpkg-deb --build pkg repo/test.deb
mkdir keyrings
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key Fixture ed25519 sign 0
gpg --export >keyrings/test.gpg
gpg --armor --export >pub.asc
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost,IP:127.0.0.1 -keyout tls.key -out tls.crt 2>/dev/null
(cd repo && dpkg-scanpackages . /dev/null >Packages)
cat >test.py <<'PY'
import hashlib, http.server, os, pathlib, shutil, ssl, subprocess, threading, urllib.parse
P=pathlib.Path
root=P.cwd()
repo=root/'repo'
seen=[]
partial=[]
retry=[]
class Handler(http.server.SimpleHTTPRequestHandler):
    def log_message(self,*args): pass
    def do_GET(self):
        path=urllib.parse.urlsplit(self.path).path
        seen.append((self.path,self.headers.get('If-Modified-Since')))
        if path.endswith('/test.deb') and partial:
            payload=(repo/'test.deb').read_bytes()
            if partial.pop(0)=='start':
                self.send_response(200)
                self.send_header('Content-Length',str(len(payload)))
                self.end_headers()
                self.wfile.write(payload[:128])
            else:
                assert self.headers.get('Range')=='bytes=128-',self.headers
                self.send_response(206)
                self.send_header('Content-Range','bytes 128-%d/%d'%(len(payload)-1,len(payload)))
                self.send_header('Content-Length',str(len(payload)-128))
                self.end_headers()
                self.wfile.write(payload[128:])
            return
        if retry:
            retry.pop()
            self.send_error(503)
            return
        if path.startswith('/jump/'):
            self.send_response(302)
            self.send_header('Location',path.replace('/jump/','/repo/'))
            self.end_headers()
            return
        self.path=path
        super().do_GET()
def serve(tls=False):
    server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
    if tls:
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain('tls.crt','tls.key')
        server.socket=ctx.wrap_socket(server.socket,server_side=True)
    threading.Thread(target=server.serve_forever,daemon=True).start()
    return ('https' if tls else 'http')+'://127.0.0.1:'+str(server.server_port)
web=serve()
https=serve(True)
def sign(ext,detached=False,expired=False):
    for f in ['InRelease','Release.gpg']:
        (repo/f).unlink(missing_ok=True)
    packed=repo/('Packages.'+ext)
    with packed.open('wb') as out:
        subprocess.run([{'xz':'xz','gz':'gzip','zst':'zstd'}[ext],'-c',repo/'Packages'],stdout=out,check=True)
    lines=['Acquire-By-Hash: yes','SHA256:']
    targets=[repo/'Packages',packed]
    if (repo/'Sources').exists(): targets.append(repo/'Sources')
    for f in targets:
        digest=hashlib.sha256(f.read_bytes()).hexdigest()
        lines.append(' %s %s %s'%(digest,f.stat().st_size,f.name))
        target=repo/'by-hash'/'SHA256'/digest
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copy(f,target)
    if expired: lines.insert(0,'Valid-Until: Sat, 01 Jan 2000 00:00:00 UTC')
    (repo/'Release').write_text('\n'.join(lines)+'\n')
    subprocess.run(['gpg','--batch','--armor','-o',repo/('Release.gpg' if detached else 'InRelease'),
                    '--detach-sign' if detached else '--clearsign',repo/'Release'],check=True)
def source(base,mode='file'):
    key={'file':'Signed-By: '+str(root/'keyrings/test.gpg'),
         'default':'',
         'many':'Signed-By: '+str(root/'keyrings/test.gpg')+' '+str(root/'pub.asc'),
         'embedded':'Signed-By:\n'+'\n'.join(' '+(line or '.') for line in P('pub.asc').read_text().splitlines())}[mode]
    P('sources/test.sources').write_text('Types: deb\nURIs: '+base+'\nSuites: ./\n'+key+'\n')
def run(*args,ok=True):
    p=subprocess.run(['/root/bash','-c','apt-get -qq "$@"','_']+list(args),
                     capture_output=True,text=True,timeout=25)
    if p.returncode != (0 if ok else 100):
        raise RuntimeError((args,p.returncode,p.stdout[:300],p.stderr[:600],seen[-4:]))
def download(*args):
    run(*args,'download','fixture-net')
    got=P('fixture-net_1.0_all.deb')
    assert got.read_bytes()==(repo/'test.deb').read_bytes()
    got.unlink()
for ext,mode in [('xz','file'),('gz','embedded'),('zst','default')]:
    sign(ext,ext=='gz')
    source(web+'/repo',mode)
    for f in P('lists').glob('*Release*'): f.unlink()
    seen.clear()
    run('update')
    assert any('/by-hash/' in u for u,h in seen),seen
    download()
    run('update')
    assert any(h for u,h in seen),seen
    print(ext,mode,'verified',flush=True)
partial.extend(['start','resume'])
download()
assert not partial
retry.append(1)
run('update')
assert not retry
source(web+'/jump','many')
run('update')
download()
source(https+'/repo')
run('update',ok=False)
ca=['-o','Acquire::https::CaInfo='+str(root/'tls.crt')]
run(*ca,'update')
download(*ca)
source('http://127.0.0.1:1/repo')
run('-o','Acquire::http::Proxy='+web,'update')
assert any(u.startswith('http://127.0.0.1:1/') for u,h in seen),seen[-5:]
seen.clear()
os.environ['http_proxy']=web
run('update')
del os.environ['http_proxy']
assert any(u.startswith('http://127.0.0.1:1/') for u,h in seen),seen[-5:]
source(web+'/repo')
for f in P('lists').glob('*Release*'): f.unlink()
sign('xz',expired=True)
run('update',ok=False)
sign('xz')
run('update')
# Add a source index beside Packages and require both to be acquired.
src=repo/'fixture-net_1.0.dsc'
src.write_text('Format: 3.0 (native)\nSource: fixture-net\nVersion: 1.0\n')
(repo/'Sources').write_text('Package: fixture-net\nVersion: 1.0\nDirectory: .\nChecksums-Sha256:\n %s %s %s\n\n'%
    (hashlib.sha256(src.read_bytes()).hexdigest(),src.stat().st_size,src.name))
source(web+'/repo')
sources=P('sources/test.sources')
sources.write_text(sources.read_text().replace('Types: deb','Types: deb deb-src'))
for f in P('lists').glob('*Release*'): f.unlink()
sign('xz')
run('update')
run('--download-only','source','fixture-net')
assert P(src.name).read_bytes()==src.read_bytes()
source(web+'/repo')
# A changed index must not replace a previously verified one.
previous={f.name:f.read_bytes() for f in P('lists').glob('*Packages')}
assert previous
packed=repo/'Packages.xz'
hashed=repo/'by-hash'/'SHA256'/hashlib.sha256(packed.read_bytes()).hexdigest()
hashed.write_bytes(b'bad')
run('update',ok=False)
assert previous=={f.name:f.read_bytes() for f in P('lists').glob('*Packages')}
sign('xz')
run('-s','install','./repo/test.deb')
run('-d','install','fixture-net')
archive=P('cache/archives/fixture-net_1.0_all.deb')
assert archive.read_bytes()==(repo/'test.deb').read_bytes()
old=P('cache/archives/fixture-net_0.9_all.deb')
shutil.copy(archive,old)
run('autoclean')
assert archive.exists() and not old.exists()
run('clean')
assert not archive.exists()
(repo/'test.deb').write_bytes(b'changed')
run('download','fixture-net',ok=False)
assert not P('fixture-net_1.0_all.deb').exists()
P('broken').write_text('Package: fixture-broken\nVersion: 1\nArchitecture: all\n'
                       'Status: install ok installed\nDepends: fixture-missing\nDescription: Test\n\n')
run('-o','Dir::State::status='+str(root/'broken'),'check',ok=False)
status=P('/var/lib/dpkg/status').read_bytes()
run('-y','install','fixture-net',ok=False)
assert P('/var/lib/dpkg/status').read_bytes()==status
assert not P('/usr/share/fixture-net').exists()
assert not list(P('cache/archives').glob('*.deb'))
# GnuPG makes a revocation certificate with each temporary fixture key.
# Import it only into the disposable fixture keyring.
def gpg(*args,**kwargs):
    return subprocess.run(['gpg','--batch',*args],check=True,**kwargs)
rev=next(P('keys/openpgp-revocs.d').glob('*.rev'))
# Sign the same metadata with two distinct keys and name both rings.
gpg('--pinentry-mode','loopback','--passphrase','','--quick-gen-key','SecondFixture','ed25519','sign','0')
with P('pub.asc').open('wb') as out:
    gpg('--armor','--export','SecondFixture',stdout=out)
source(web+'/repo','many')
gpg('--yes','--local-user',rev.stem,'--local-user','SecondFixture','--clearsign',
    '-o',repo/'InRelease',repo/'Release')
for f in P('lists').glob('*Release*'): f.unlink()
run('update')
print('two signers verified')
# Mask verifiers in a nested private namespace while the signatures are good.
p=subprocess.run(['unshare','-m','--propagation','private','bash','-ec',
    '''touch disabled
       for f in /usr/bin/sqv /usr/bin/gpgv; do
           if test -f "$f"; then mount --bind disabled "$f"; fi
       done
       /root/bash -c "apt-get -qq update"'''],capture_output=True,text=True,timeout=25)
assert p.returncode==100 and 'Repository verification needs' in p.stderr,p.stderr
print('missing verifier refused')
# Shadow /usr/bin only in a child mount namespace. Keep each half of
# the sqv/gpg pair real in turn, and offer a gpgv shim in both cases.
P('originals').mkdir()
shim=root/'exec-builtin'
shim.write_text('#!/root/bash\necho "$0" >> entered\nbuiltin "${0##*/}" "$@"\n')
shim.chmod(0o755)
for real in ['sqv','gpg']:
    shadow=root/('bin-'+real)
    shadow.mkdir()
    for name in ['apt-get','gpg','sqv','gpgv']:
        (shadow/name).symlink_to(root/'originals'/name if name==real else shim)
    p=subprocess.run(['unshare','-m','--propagation','private','bash','-ec',
        '''mount --bind /usr/bin originals
           mount --bind "$1" /usr/bin
           exec /root/bash -c "apt-get -qq update"''','_',shadow],
        capture_output=True,text=True,timeout=10)
    assert p.returncode==100 and 'Repository verification needs' in p.stderr,p.stderr
    assert not P('entered').exists()
print('frontend and verifier script links skipped')
source(web+'/repo')
gpg('--yes','--local-user',rev.stem,'--clearsign','-o',repo/'InRelease',repo/'Release')
for f in P('lists').glob('*Release*'): f.unlink()
block=rev.read_text().split(':-----BEGIN PGP PUBLIC KEY BLOCK-----',1)[1]
gpg('--import',input=('-----BEGIN PGP PUBLIC KEY BLOCK-----'+block).encode())
with P('keyrings/test.gpg').open('wb') as out:
    gpg('--export',stdout=out)
run('update',ok=False)
print('revoked key refused')
# Use a signing time in the past without changing the VM clock.
import time
os.environ['GNUPGHOME']=str(root/'older')
P('older').mkdir(mode=0o700)
then=int(time.time())-7*86400
gpg('--faked-system-time',str(then),'--pinentry-mode','loopback','--passphrase','',
    '--quick-gen-key','ExpiredFixture','ed25519','sign','1d')
with P('keyrings/test.gpg').open('wb') as out:
    gpg('--export',stdout=out)
(repo/'InRelease').unlink()
gpg('--faked-system-time',str(then+30),'--clearsign','-o',repo/'InRelease',repo/'Release')
for f in P('lists').glob('*Release*'): f.unlink()
run('update',ok=False)
print('expired key refused')
print('redirect, HTTPS, proxy, expiry, modified archive and unavailable transaction checks passed')
PY
timeout 120 unshare -m --propagation private bash -ec '
    mount --bind /root/bash /usr/bin/apt-get
    python3 test.py'
