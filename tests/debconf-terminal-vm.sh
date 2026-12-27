#!/bin/bash
# Only for the disposable Debian VM, with the candidate at /root/bash.
set -eu
[[ -f /etc/hostname && ! -s /etc/hostname &&
   $(lsblk -bdno SIZE,SERIAL /dev/sda /dev/sdb | sort) == $'536870912 SCRATCHA\n536870912 SCRATCHB'  ]] || exit 77
# Creates a locale and tests tty echo, reader interoperability and an
# interrupted database update. The marker exists only in this scratch tree.
export LC_ALL=C
cd "$(mktemp -d)"
localedef -i de_DE -f UTF-8 de_DE.UTF-8
for shell in /bin/bash /root/bash; do
    timeout 30 python3 - "$shell" <<'PY'
import os,pty,termios,select,time,tempfile,subprocess,pathlib,sys
exe=sys.argv[1]
with tempfile.TemporaryDirectory() as d:
 os.chdir(d)
 os.environ.update(HOME=d,DEBCONF_SYSTEMRC=d+'/rc',DEBIAN_FRONTEND='teletype',LC_ALL='C')
 pathlib.Path('rc').write_text("""Config: configdb
Templates: templates

Name: config
Driver: File
Mode: 644
Reject-Type: password
Filename: config.dat

Name: passwords
Driver: File
Mode: 600
Backup: false
Accept-Type: password
Filename: passwords.dat

Name: configdb
Driver: Stack
Stack: config, passwords

Name: templates
Driver: File
Mode: 644
Filename: templates.dat
""")
 pathlib.Path('tpl').write_text('Template: pkg/hidden\nType: password\nDescription: Input?\n')
 subprocess.run([exe,'-c','debconf-loadtemplate pkg tpl'],check=True)
 pid,fd=pty.fork()
 if not pid:
  os.execv(exe,[exe,'-c','debconf-communicate pkg'])
 def until(text):
  data=b''
  while text not in data:
   if not select.select([fd],[],[],5)[0]:raise RuntimeError('terminal timeout')
   data+=os.read(fd,4096)
  return data
 os.write(fd,b'INPUT high pkg/hidden\nGO\n')
 until(b'Input?')
 assert not termios.tcgetattr(fd)[3]&termios.ECHO
 marker=os.urandom(8).hex().encode()
 os.write(fd,marker+b'\n')
 assert marker not in until(b'0 ok')
 assert termios.tcgetattr(fd)[3]&termios.ECHO
 os.write(fd,b'\x04')
 assert os.waitpid(pid,0)[1]==0
 assert marker in pathlib.Path('passwords.dat').read_bytes()
 assert marker not in pathlib.Path('config.dat').read_bytes()
 assert pathlib.Path('passwords.dat').stat().st_mode & 0o777==0o600
 for shell in [exe,'/bin/bash']:
  assert subprocess.check_output([shell,'-c','debconf-show pkg'])==b'* pkg/hidden: (password omitted)\n'
 if exe!='/bin/bash':
  os.environ.update(DEBCONF_DEBUG='developer',DEBIAN_FRONTEND='noninteractive')
  r=subprocess.run([exe,'-c','debconf-communicate pkg'],input=b'GET pkg/hidden\nSET pkg/hidden '+marker+b'\n',capture_output=True,check=True)
  assert marker in r.stdout and marker not in r.stderr
 print('terminal, mode, private storage and show passed')
 os.environ.update(LC_ALL='de_DE.UTF-8',LANGUAGE='xx:de',DEBIAN_FRONTEND='teletype')
 os.environ.pop('DEBCONF_DEBUG',None)
 pathlib.Path('tpl').write_text('''Template: pkg/menu
Type: select
Choices: One, Two
Choices-de.UTF-8: Eins, Zwei
Description: Pick
Description-de.UTF-8: Auswahl
 Mehr
''')
 subprocess.run([exe,'-c','debconf-loadtemplate pkg tpl'],check=True)
 pid,fd=pty.fork()
 if not pid:
  os.execv(exe,[exe,'-c','debconf-communicate pkg'])
 os.write(fd,b'INPUT high pkg/menu\nGO\n')
 prompt=until(b'Auswahl')
 assert b'Mehr' in prompt and b'Eins' in prompt and b'Zwei' in prompt
 os.write(fd,b'2\nGET pkg/menu\n')
 until(b'0 Two')
 os.write(fd,b'\x04')
 assert os.waitpid(pid,0)[1]==0
 print('translated menu and canonical reply passed')
 os.environ.update(LC_ALL='C',DEBIAN_FRONTEND='noninteractive')
 if exe!='/bin/bash':
  import signal
  # Slow down the file rewrite with existing records. A SIGKILL while
  # writing a temporary inode must never truncate the published file.
  db=pathlib.Path('config.dat')
  with db.open('ab') as f:
   for i in range(512):
    f.write(b'Name: z%04d\nTemplate: pkg/menu\nValue: '%i+b'.'*8192+b'\nOwners: pkg\n\n')
  before=db.read_bytes()
  proc=subprocess.Popen([exe,'-c','debconf-communicate pkg'],start_new_session=True,
                         stdin=subprocess.PIPE,stdout=subprocess.PIPE)
  proc.stdin.write(b'SET pkg/menu One\n')
  proc.stdin.close()
  interrupted=False
  while proc.poll() is None:
   if any(pathlib.Path('.').glob('config.dat.??????')):
    interrupted=True
    os.killpg(proc.pid,signal.SIGKILL)
    break
  proc.wait()
  assert interrupted
  after=db.read_bytes()
  assert after==before or after==before.replace(b'Value: Two\n',b'Value: One\n',1)
  assert subprocess.check_output(['/usr/bin/debconf-communicate','pkg'],input=b'GET pkg/menu\n') in (b'0 One\n',b'0 Two\n')
  print('interrupted write and Debian reader passed')
PY
done

# Trace native frontend selection and drive each interface through a pty.
timeout 40 python3 - /root/bash <<'PY'
import termios,os,pty,select,sys,subprocess,tempfile,pathlib,time
shell=sys.argv[1]
with tempfile.TemporaryDirectory() as d:
 os.chdir(d)
 os.environ.update(TERM='xterm',LC_ALL='C',HOME=d,DEBCONF_SYSTEMRC=d+'/rc',DEBCONF_DEBUG='user',EDITOR=d+'/editor')
 pathlib.Path('rc').write_text('Config: config\nTemplates: template\n\nName: config\nDriver: File\nFilename: c\n\nName: template\nDriver: File\nFilename: t\n')
 pathlib.Path('editor').write_text('#!/bin/sh\nsed -i \'s/^q=.*/q="selected"/\' "$1"\n')
 os.chmod('editor',0o700)
 pathlib.Path('tpl').write_text('Template: q\nType: string\nDescription: Enter value\n')
 subprocess.run([shell,'-c','debconf-loadtemplate test tpl'],check=True)
 for f in ['readline','editor','dialog','teletype']:
  os.environ['DEBIAN_FRONTEND']=f
  pid,fd=pty.fork()
  if pid: termios.tcsetwinsize(fd,(24,80))
  if not pid: os.execv(shell,[shell,'-c','debconf-communicate test'])
  data=b''
  def waitfor(want):
   global data
   until=time.time()+5
   while want not in data and time.time()<until:
    if select.select([fd],[],[],0.2)[0]:
     data+=os.read(fd,8192)
   if want not in data:raise RuntimeError(f+' timeout '+repr(data[-180:]))
   data=data.split(want,1)[1]
  os.write(fd,b'FSET q seen false\nSET q\nINPUT high q\nGO\n')
  waitfor(b'0 question will be asked')
  if f!='editor':
   waitfor(b'Enter value')
   os.write(fd,b'selected\r')
  waitfor(b'0 ok')
  os.write(fd,b'GET q\n')
  waitfor(b'0 selected')
  os.write(fd,b'\x04')
  print(f,os.waitpid(pid,0)[1],flush=True)
PY
