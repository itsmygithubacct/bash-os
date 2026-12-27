#!/bin/bash
# VM ONLY. Builds a local package index, compares simulated transactions.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname && -b /dev/sda && -b /dev/sdb &&
   $(cat /sys/block/sda/size) == 1048576 && $(cat /sys/block/sdb/size) == 1048576 &&
   $(lsblk -ndo SERIAL /dev/sda) == SCRATCHA && $(lsblk -ndo SERIAL /dev/sdb) == SCRATCHB ]] ||
    { echo "Requires disposable test VM" >&2; exit 1; }
ulimit -v 4000000 -t 60
export LC_ALL=C DEBIAN_FRONTEND=noninteractive
# The private mount namespace tests the builtin with system APT absent.
# Keep a separate Debian reference executable and a normal handoff pass.
work=$(mktemp -d)
chmod 755 "$work"
cd "$work"
mkdir repo lists empty cache
cp /usr/bin/apt-get apt-get
export APT_CONFIG=$work/apt.conf
cat >apt.conf <<END
Dir::Etc::sourcelist "$work/src.list";
Dir::Etc::sourceparts "$work/empty";
Dir::Etc::parts "$work/empty";
Dir::Etc::main "$work/absent";
Dir::Etc::preferences "$work/preferences";
Dir::Etc::preferencesparts "$work/empty";
Dir::State::lists "$work/lists";
Dir::State::status "$work/status";
Dir::State::extended_states "$work/states";
Dir::Cache "$work/cache";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
Acquire::Languages "none";
END
echo "deb [trusted=yes] file:$work/repo ./" >src.list
cat >plans.py <<'PY'
from pathlib import Path
import json, random, subprocess, sys
rng = random.Random(5397)
names = ['fixture-%02d' % i for i in range(48)]
def stanza(i, version=2, installed=False):
    lines = ['Package: '+names[i], 'Version: '+str(version), 'Architecture: amd64',
             'Maintainer: Fixture', 'Description: Test package', 'Priority: optional',
             'Section: test', 'Installed-Size: 1']
    if installed:
        lines.append('Status: '+('hold' if i == 3 else 'install')+' ok installed')
    else:
        lines.extend(['Filename: ./'+names[i]+'.deb', 'Size: 100', 'SHA256: '+'1'*64])
    if i == 0:
        lines.append('Essential: yes')
    if i == 7:
        lines.append('Provides: fixture-virtual (= 2)')
    if i >= 12:
        lines.extend({
            0:['Depends: '+names[i-8]+' (>= 2)'],
            1:['Depends: '+names[i-9]+' | '+names[1]],
            2:['Recommends: '+names[9]],
            3:['Depends: fixture-virtual (>= 2)'],
            4:['Pre-Depends: '+names[5]],
            5:['Conflicts: '+names[11], 'Replaces: '+names[11]],
            6:['Breaks: '+names[10]+' (<< 2)'],
            7:['Depends: '+names[6]+', '+names[8]]
        }[i%8])
    return '\n'.join(lines)+'\n\n'
if sys.argv[1] == 'setup':
    Path('repo/Packages').write_text(''.join(stanza(i) for i in range(48))+
                                     ''.join(stanza(i,1) for i in range(12,20)))
    Path('status').write_text(''.join(stanza(i,1,True) for i in [0,1,2,3,4,10,11]))
    Path('states').write_text('Package: fixture-04\nArchitecture: amd64\nAuto-Installed: 1\n\n')
    Path('preferences').write_text('Package: fixture-14\nPin: version 1\nPin-Priority: 900\n')
    sys.exit()
def run(argv):
    p=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,timeout=10)
    return [p.returncode,p.stdout]
def plan(result):
    code,out=result
    if code: return [code,[]]
    return [code,sorted(' '.join(line.split()[:2]+[line.split('(',1)[1].split()[0] if '(' in line else ''])
                        for line in out.splitlines() if line.startswith(('Inst ','Remv ','Purg ','Conf ')))]
cases=[]
for i in range(300):
    packages=rng.sample(names,rng.randint(1,6))
    verb=rng.choice(['install']*7+['remove','purge'])
    if i%13==0: packages.append('fixture-absent')
    if i%11==0 and verb=='install': packages.append('fixture-15=1')
    opts=['--no-install-recommends'] if i%3==0 else []
    cases.append(['-qq','-s']+opts+[verb]+packages)
if sys.argv[1]=='normal':
    refs=[run(['./apt-get']+a) for a in cases]
    Path('refs').write_text(json.dumps(refs))
else:
    refs=json.loads(Path('refs').read_text())
exact=plans=0
for a,ref in zip(cases,refs):
    got=run(['/root/bash','-c','apt-get "$@"','_']+a)
    exact+=ref==got
    plans+=plan(ref)==plan(got)
    if plan(ref)!=plan(got) and plans+5>cases.index(a):
        print('difference',a,plan(ref),plan(got))
print(sys.argv[1], '300 sets,', plans,'same action sets and status,',exact,'byte-identical')
if sys.argv[1]=='normal': assert exact==300
assert plans==300
PY
python3 plans.py setup
/usr/bin/apt-get -qq update
timeout 200 python3 plans.py normal
timeout 200 unshare -m --propagation private bash -ec '
    mount --bind /root/bash /usr/bin/apt-get
    python3 plans.py standalone'
