#!/bin/bash
# VM only. Test changing niceness and sending SIGTERM to a private sleeper.
# Run with vm sh < tests/htop-vm.sh after vm up copies the built shell.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb ||
      $(cat /sys/block/sda/size) != 1048576 || $(cat /sys/block/sdb/size) != 1048576 ]]; then
    echo 'Refusing to run outside the test VM' >&2
    exit 1
fi
python3 - <<'PY'
import os,pty,subprocess,select,termios,fcntl,struct,time
for cmd in [['htop'],['./bash','-c','htop "$@"','htop']]:
    for keys,readonly in [(b'[',False),(b'k\r',False),(b'[k\r',True)]:
        with subprocess.Popen(['sleep','90']) as child:
            try:
                master,slave=pty.openpty()
                fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',30,100,0,0))
                old=termios.tcgetattr(slave)
                with subprocess.Popen(cmd+['-CMU','-p',str(child.pid)]+(['--readonly'] if readonly else []),
                        stdin=slave,stdout=slave,stderr=slave,env=dict(os.environ,TERM='xterm')) as monitor:
                    try:
                        data=b''
                        while b'sleep 90' not in data:
                            assert select.select([master],[],[],3)[0]
                            data+=os.read(master,8192)
                        os.write(master,keys)
                        time.sleep(.45)
                        os.write(master,b'q')
                        assert monitor.wait(timeout=3)==0
                        assert old==termios.tcgetattr(slave)
                        if readonly:
                            assert child.poll() is None and os.getpriority(os.PRIO_PROCESS,child.pid)==0
                        elif keys==b'[':
                            assert os.getpriority(os.PRIO_PROCESS,child.pid)==1
                        else:
                            assert child.wait(timeout=2)==-15
                        print(cmd[0],keys,'readonly' if readonly else 'active','ok')
                    finally:
                        if monitor.poll() is None: monitor.terminate()
                        os.close(master)
                        os.close(slave)
            finally:
                if child.poll() is None: child.terminate()
PY
