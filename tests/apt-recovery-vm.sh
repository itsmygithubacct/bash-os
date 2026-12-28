#!/bin/bash
# VM ONLY. Creates packages and changes the VM's live dpkg database.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 &&
   $(lsblk -ndo SERIAL /dev/sda /dev/sdb | sort) == $'SCRATCHA\nSCRATCHB' ]] ||
    { echo "Requires disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
# Only children of the test are interrupted, in a fresh process group.
work=$(mktemp -d)
chmod 755 "$work"
cd "$work"
mkdir repo lists cache logs empty pkg pkg/DEBIAN pkg/usr pkg/usr/share
export APT_CONFIG=$work/apt.conf
cat >apt.conf <<END
Dir::Etc::sourcelist "$work/src.list";
Dir::Etc::sourceparts "$work/empty";
Dir::Etc::parts "$work/empty";
Dir::Etc::main "$work/empty/apt.conf";
Dir::State::lists "$work/lists";
Dir::Cache "$work/cache";
Dir::Log "$work/logs";
Dir::State::extended_states "$work/states";
Acquire::Languages "none";
DPkg::Use-Pty "true";
APT::Update::Post-Invoke { "echo updated >>$work/hooks"; };
DPkg::Pre-Install-Pkgs { "cat >>$work/archives"; };
DPkg::Post-Invoke { "echo invoked >>$work/hooks"; };
END
export GNUPGHOME=$work/keys
mkdir -m700 keys
gpg --batch --pinentry-mode loopback --passphrase '' --quick-gen-key Fixture ed25519 sign 0
gpg --export >fixture.gpg
cat >serve.py <<'PY'
import http.server, pathlib
server=http.server.ThreadingHTTPServer(('127.0.0.1',0),http.server.SimpleHTTPRequestHandler)
pathlib.Path('port').write_text(str(server.server_port))
server.serve_forever()
PY
python3 serve.py 2>requests &
server=$!
trap 'kill "$server" 2>/dev/null || true' EXIT
for i in {1..100}; do [[ -s port ]] && break; sleep .05; done
echo "deb [signed-by=$work/fixture.gpg] http://127.0.0.1:$(cat port)/repo ./" >src.list
cat >pkg/DEBIAN/postinst <<END
#!/bin/sh
if [ -f "$work/pause" ]; then
    echo configuring > "$work/marker"
    sleep 1
fi
END
cat >pkg/DEBIAN/preinst <<END
#!/bin/sh
if [ -f "$work/pause-pre" ]; then
    echo unpacking > "$work/marker"
    sleep 2
fi
END
chmod 755 pkg/DEBIAN/preinst pkg/DEBIAN/postinst
build_package() {
    cat >pkg/DEBIAN/control <<END
Package: fixture-recovery
Version: $1
Architecture: all
Maintainer: Fixture
Description: Recovery check
END
    echo "$1" >pkg/usr/share/fixture-recovery
    dpkg-deb --build pkg repo/test.deb
    (cd repo
     dpkg-scanpackages . /dev/null >Packages
     {
         echo "Date: $(date -Ru)"
         echo "SHA256:"
         echo " $(sha256sum Packages | cut -d' ' -f1) $(stat -c%s Packages) Packages"
     } >Release
     gpg --batch --yes --clearsign -o InRelease Release)
}
build_package 1
/root/bash -c 'apt -qq update && apt -qqy install fixture-recovery'
test "$(cat /usr/share/fixture-recovery)" = 1
grep -q updated hooks
grep -q invoked hooks
grep -Fxq "$work/cache/archives/fixture-recovery_1_all.deb" archives
grep -q fixture-recovery logs/history.log
grep -q fixture-recovery logs/term.log
sleep 1  # HTTP modification times have one-second resolution
build_package 2
/root/bash -c 'apt -qq update && apt -qqy upgrade'
test "$(cat /usr/share/fixture-recovery)" = 2
/root/bash -c 'apt-get -qqy purge fixture-recovery && apt -qqy install ./repo/test.deb'
test "$(cat /usr/share/fixture-recovery)" = 2
/root/bash -c 'apt-get -qqy purge fixture-recovery'
echo 'DPkg::Use-Pty "false";' >>apt.conf
cat >interrupt.py <<'PY'
import os, pathlib, random, signal, subprocess, time
rng=random.Random(547)
def run(*args):
    return subprocess.run(args,text=True,capture_output=True,timeout=25)
def must(*args):
    p=run(*args)
    if p.returncode:
        raise RuntimeError((args,p.returncode,p.stdout[-300:],p.stderr[-300:]))
    return p
def needs_reinstall():
    status=run('/usr/bin/dpkg-query','-W','-f=${Status}','fixture-recovery')
    return status.returncode==0 and status.stdout=='install reinstreq half-installed'
marker=pathlib.Path('marker')
configured=interrupted=repaired=reinstalled=0
for i in range(9):
    # Keep the eight timed interruptions and also stop one installation
    # while dpkg has recorded half-installed but has yet to unpack the files.
    preinst=i==8
    pause=pathlib.Path('pause-pre' if preinst else 'pause')
    pause.touch()
    marker.unlink(missing_ok=True)
    proc=subprocess.Popen(['/root/bash','-c','apt-get -qqy install fixture-recovery'],
                          start_new_session=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    if i%2 or preinst:
        end=time.monotonic()+15
        while proc.poll() is None and time.monotonic()<end:
            if marker.exists() and marker.stat().st_size:
                break
            time.sleep(.01)
        assert marker.exists()
        assert marker.read_text().strip()==('unpacking' if preinst else 'configuring')
        if not preinst:
            configured+=1
        time.sleep(rng.uniform(.01,.45))
    else:
        time.sleep(rng.uniform(.005,.25))
    if proc.poll() is None:
        os.killpg(proc.pid,signal.SIGKILL)
        interrupted+=1
    proc.wait(timeout=5)
    pause.unlink()
    time.sleep(.15)
    must('/usr/bin/dpkg','--audit')
    if preinst:
        assert needs_reinstall()
    p=run('/usr/bin/apt','-qqy','-f','install')
    if p.returncode:
        # Debian requires this extra recovery step for an interrupted
        # dpkg updates journal. Preserve the first result in the report.
        if 'dpkg --configure -a' not in p.stderr: raise RuntimeError(p.stderr)
        must('/usr/bin/dpkg','--configure','-a')
        repaired+=1
        must('/usr/bin/apt','-qqy','-f','install')
    # After a preinst interruption Debian's dependency repair can succeed
    # while dpkg still requires the package contents to be reinstalled.
    if needs_reinstall():
        must('/usr/bin/apt-get','-qqy','--reinstall','install','fixture-recovery')
        reinstalled+=1
    assert not must('/usr/bin/dpkg','--audit').stdout.strip()
    must('/usr/bin/apt-get','-qqy','install','fixture-recovery')
    assert pathlib.Path('/usr/share/fixture-recovery').read_text().strip()=='2'
    must('/usr/bin/apt-get','-qqy','purge','fixture-recovery')
print('interruptions',interrupted,'during postinst',configured,'required dpkg --configure -a',repaired,
      'required reinstall',reinstalled)
assert interrupted==9 and configured==4
PY
timeout 240 python3 interrupt.py
/root/bash -c 'apt-get clean && apt-get autoclean'
