#!/usr/bin/env python3
"""Check selection contracts before any compiler or download is needed."""
from pathlib import Path
import json
import os
import re
import subprocess
import tempfile

ROOT=Path(__file__).resolve().parent.parent
checks=0

def run(*args, ok=True, env=None):
    global checks
    p=subprocess.run(['./build.sh',*args],cwd=ROOT,env=env,capture_output=True,text=True)
    assert (p.returncode==0)==ok,(args,p.returncode,p.stdout,p.stderr)
    checks+=1
    return p

def plan(*args, **kwargs):
    return json.loads(run(*args,'--show-config',**kwargs).stdout)

profiles=['shell','pure','core','device','server','desktop','full']
p={name:plan('--profile',name) for name in profiles}
assert not p['shell']['names']
assert len(p['pure']['names'])==28
for smaller,larger in [('shell','pure'),('pure','core'),('core','device'),('device','server'),('core','desktop'),('server','full'),('desktop','full')]:
    assert set(p[smaller]['names']) < set(p[larger]['names'])
assert {'ls','grep','find','sort','cut','seq'} <= set(p['core']['names'])
assert {'bashclear', 'clear'} <= set(p['core']['names'])
assert {'base64', 'sha256sum', 'gzip', 'tar'} <= set(p['core']['names'])
for name in ('bashclear', 'clear'):
    selected = plan('--include', name)
    assert selected['names'] == [name] and not selected['libraries']
assert {'ip','bashmount','procstat'} <= set(p['device']['names'])
assert {'ssh','sshd','crypto','sqlite'} <= set(p['server']['names'])
assert {'nano','ts','hl','tiv','gpu'} <= set(p['desktop']['names'])
assert not p['shell']['libraries'] and not p['pure']['libraries']
archive_libs = {'-lz', '-lbz2', '-llzma', '-lzstd'}
for profile in ('core', 'device'):
    libraries = archive_libs | {'-lpthread'}
    if profile == 'device':
        libraries.add('-lblkid')
    assert set(p[profile]['libraries']) == libraries | {'-lpcre2-8'}
    # The commands that run grep, and those with Perl expressions, go with it.
    greps = [n for n in p[profile]['names'] if (n.endswith('grep') and n != 'pgrep') or n in ('rename', 'file-rename', 'prename')]
    assert set(plan('--profile', profile, '--exclude', ','.join(greps))['libraries']) == libraries
assert set(plan('--include', 'jq')['libraries']) == {'-ljq', '-lonig', '-lm'}
assert plan('--include', 'blkid')['libraries'] == ['-lblkid']
assert '_mbedtls' in plan('--include', 'localedef')['helpers']
assert plan('--include', 'grep')['libraries'] == ['-lpcre2-8']
assert set(plan('--include', 'pax')['libraries']) == archive_libs
assert set(plan('--include', 'tar,pax')['libraries']) == archive_libs
for level,name in enumerate(['shell','pure','core','device','server','full']):
    assert plan('--level',str(level))['names']==p[name]['names']
assert plan()['names']==p['full']['names']
assert plan('--profile=core')['names']==p['core']['names']
assert plan('--include','cut,seq','--include','cut')['names']==['cut','seq']
assert plan('--include','bashperl')['names']==['bashperl']
assert '_perl' in plan('--include','bashperl')['helpers']
assert 'bashperl' not in p['full']['names']
assert plan('--profile','core','--include','bashperl')['names'][-1]=='bashperl'
assert plan('--include','bashpython')['names']==['bashpython']
assert '_python' in plan('--include','bashpython')['helpers']
assert 'bashpython' not in p['full']['names']
assert plan('--profile','core','--include','nano,ts')['names'][-2:]==['nano','ts']
assert 'ed' not in plan('--profile','core','--exclude','ed')['names']
assert plan('--include','cut','--exclude','cut')['names']==[]
assert plan('--include','cut')['tag'] != plan('--include','seq')['tag']
assert plan('--profile','device','--name','appliance')['tag']=='appliance'
for args in [('--profile','missing'),('--level','6'),('--profile','core','--level','2'),
             ('--profile','core','--list','config/bash-loadables.list'),('--include','typo'),
             ('--include','nano'),('--include','doas'),('--profile','desktop','--exclude','ts'),
             ('--exclude','typo'),('--include','cut;id'),('--name','../../outside'),
             ('--profile',),('--include-list','/nonexistent/inclusion-list')]:
    run(*args,'--show-config',ok=False)
for name, companion in [('killall','pgrep'),('pkill','pgrep'),
                        ('zstdcat','zstd'),('scp','sftp'),('whatis','man'),
                        ('undo','buf'),('ldap','crypto'),('ntp','crypto'),('tar','pax')]:
    run('--include',name,'--show-config',ok=False)
    assert plan('--include',name+','+companion)['names']==[name,companion]
with tempfile.TemporaryDirectory() as d:
    f=Path(d)/'bash-loadables-selected.list'
    f.write_text('# exact list\n\n cut | quoted "help" with \\ and | separators \nseq')
    s=plan('--list',str(f))
    assert s['names']==['cut','seq'] and s['tag']=='selected'
    assert s['entries']['cut']=='quoted "help" with \\ and | separators'
    assert plan('--include-list',str(f))['names']==['cut','seq']
    assert plan('--profile','shell','--include-list',str(f))['names']==['cut','seq']
    resolved=run('--list',str(f),'--print-list').stdout
    f.write_text(resolved)
    assert plan('--list',str(f))['entries']==s['entries']
    for malformed in ['cut\ncut\n','cut\nBAD','cut\nfoo/bar','cut|a\tb','cut|a\vseq']:
        f.write_text(malformed)
        run('--list',str(f),'--print-list',ok=False)
    reusable=Path(d)/'bash-core.loadables.list'
    reusable.write_text('cut\nseq\n')
    assert plan('--list',str(reusable))['names']==['cut','seq']
    f.write_text('')
    assert plan('--list',str(f))['names']==[]
    f.write_text('greet|A greeting\n')
    environment=dict(os.environ,EXTRA_LOADABLES='docs/tutorial')
    assert plan('--list',str(f),env=environment)['names']==['greet']
    run('--list',str(f),'--print-list',ok=False)
run('--list-profiles','--print-list',ok=False)
run('--show-config','--list-loadables',ok=False)
run('--list-profiles')
run('--list-loadables')
run('--help')
# A command that calls a function of another command must say so in
# config/helpers.json, or a build with the one and not the other fails to link.
requires={n:e.get('requires',[]) for n,e in json.loads((ROOT/'config/helpers.json').read_text())['commands'].items()}
sources,defined={},{}
for name in plan('--profile','full')['names']:
    source=ROOT/'loadables'/f'{name}.c'
    assert source.is_file(), f"missing command source: {source}"
    text=sources[name]=re.sub(r'/\*.*?\*/','',source.read_text(errors='replace'),flags=re.S)
    lines=text.split('\n')
    for before,line in zip(lines,lines[1:]):
        found=re.match(r'([A-Za-z_]\w*) \(',line)
        if found and re.fullmatch(r'(?!.*\bstatic\b)[A-Za-z_][\w *]*',before) and not line.rstrip().endswith(');'):
            defined.setdefault(found[1],set()).add(name)
undeclared=[]
for name,text in sources.items():
    have,todo={name},[name]
    while todo:
        for other in requires.get(todo.pop(),[]):
            if other not in have: have.add(other); todo.append(other)
    for call in sorted(set(re.findall(r'\b([A-Za-z_]\w*) \(',text))):
        there=defined.get(call)
        if not there or there&have or re.search(rf'(?m)^{call} \(',text): continue
        if re.search(rf'\b{call} \([^;{{]*\)[^;{{]*\bweak\b',text) or re.search(rf'weak[^;{{]*\b{call} \(',text): continue
        undeclared.append(f'{name} calls {call} of {", ".join(sorted(there))}')
# The same for the helper libraries whose headers a command includes.
manifest=json.loads((ROOT/'config/helpers.json').read_text())
longest=sorted(manifest['helpers'],key=len,reverse=True)
def helpers_included(source,done):
    if source in done or not source.is_file(): return set()
    done.add(source); found=set()
    for header in re.findall(r'(?m)^\s*#\s*include\s+"([^"]+)"',source.read_text(errors='replace')):
        helper=next((n for n in longest if header.startswith((n+'.',n+'_',n+'/'))),None)
        if helper: found.add(helper); continue
        for folder in ('loadables','loadables/common'): found|=helpers_included(ROOT/folder/header,done)
    return found
for name in sources:
    have,todo,seen={'_jsmn'},[name],{name}
    while todo:
        entry=manifest['commands'].get(todo.pop(),{})
        have.update(entry.get('helpers',[]))
        for other in entry.get('requires',[]):
            if other not in seen: seen.add(other); todo.append(other)
    while more:={r for n in have for r in manifest['helpers'][n].get('requires',[])}-have: have|=more
    undeclared+=[f'{name} includes {n}' for n in sorted(helpers_included(ROOT/'loadables'/f'{name}.c',set())-have)]
assert not undeclared,undeclared
checks+=1
print(f'profiles: {checks} selection checks passed')
