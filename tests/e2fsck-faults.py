#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""e2fsck when something goes wrong around it: a block that cannot be read, a
path that leads to another image while a question waits, a signal at a question,
another computer that uses the filesystem.
Usage: e2fsck-faults.py BASH"""
import ctypes, os, platform, pty, resource, select, shutil, signal, struct, subprocess, sys, tempfile, termios, threading, time

BASH = os.path.abspath(sys.argv[1])
ENV = {'PATH': '/nonexistent', 'LC_ALL': 'C', 'E2FSPROGS_FAKE_TIME': '1700000000', 'E2FSCK_TIME': '1700000000'}
failed = []


def check(name, good, said=''):
    print(f'e2fsck-faults: {"ok  " if good else "FAIL"} {name}')
    if not good:
        failed.append(name)
        print(said)


def argv(command, image):
    return [BASH, '--norc', '--noprofile', '-c', command + ' "$0"; exit $?', image]


def run(command, image):
    p = subprocess.run(argv(command, image), env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
    return p.returncode, p.stdout.decode(errors='replace')


def word(data, at):
    return struct.unpack_from('<I', data, at)[0]


def read(path):
    with open(path, 'rb') as f:
        return f.read()


def write(path, data):
    with open(path, 'wb') as f:
        f.write(data)


# ---- reads that fail: every process of the command is traced, and a read of
# the image that touches the block gives EIO

class Registers(ctypes.Structure):
    _fields_ = [(n, ctypes.c_ulonglong) for n in ('r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags '
                                                  'rsp ss fs_base gs_base ds es fs gs').split()]


def unreadable(command, image, block, size=1024, writes=None):
    """With WRITES that many writes to the image are done, and all behind them fail; BLOCK is not looked at."""
    libc = ctypes.CDLL(None, use_errno=True)
    libc.ptrace.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
    libc.ptrace.restype = ctypes.c_long
    TRACEME, GETREGS, SETREGS, SYSCALL, SETOPTIONS = 0, 12, 13, 24, 0x4200
    out, inp = os.pipe()
    child = os.fork()
    if child == 0:
        null = os.open('/dev/null', os.O_RDONLY)
        os.dup2(null, 0)
        os.dup2(inp, 1)
        os.dup2(inp, 2)
        libc.ptrace(TRACEME, 0, None, None)
        os.kill(os.getpid(), signal.SIGSTOP)
        os.execve(BASH, argv(command, image), ENV)
    os.close(inp)
    said = []
    reader = threading.Thread(target=lambda: said.append(os.fdopen(out, 'rb').read()))
    reader.start()
    inode = os.stat(image).st_ino
    failing, inside, result, refused = set(), {}, None, 0
    os.waitpid(child, 0)
    # follow new processes, mark the stops at system calls, end them all with us
    if libc.ptrace(SETOPTIONS, child, None, 1 | 2 | 4 | 8 | 0x10 | 0x100000) < 0:
        os.kill(child, signal.SIGKILL)
        os.waitpid(child, 0)
        return None, '', 0
    libc.ptrace(SYSCALL, child, None, None)
    while True:
        try:
            pid, status = os.waitpid(-1, 0x40000000)
        except ChildProcessError:
            break
        if not os.WIFSTOPPED(status):
            if pid == child:
                result = os.waitstatus_to_exitcode(status)
            continue
        number, deliver = os.WSTOPSIG(status), 0
        if number == signal.SIGTRAP | 0x80:
            regs = Registers()
            libc.ptrace(GETREGS, pid, None, ctypes.byref(regs))
            inside[pid] = not inside.get(pid)
            if inside[pid] and (regs.orig_rax == 18 if writes is not None        # pwrite64, pread64
                                else regs.orig_rax == 17 and regs.r10 < (block + 1) * size and regs.r10 + regs.rdx > block * size):
                try:
                    same = os.stat(f'/proc/{pid}/fd/{ctypes.c_int(regs.rdi & 0xffffffff).value}').st_ino == inode
                except OSError:
                    same = False
                if same and writes:
                    writes -= 1
                elif same:
                    regs.orig_rax = 2 ** 64 - 1
                    libc.ptrace(SETREGS, pid, None, ctypes.byref(regs))
                    failing.add(pid)
                    refused += 1
            elif not inside[pid] and pid in failing:
                failing.discard(pid)
                regs.rax = 2 ** 64 - 5
                libc.ptrace(SETREGS, pid, None, ctypes.byref(regs))
        elif number not in (signal.SIGTRAP, signal.SIGSTOP):
            deliver = number
        libc.ptrace(SYSCALL, pid, None, deliver)
    reader.join()
    return result, said[0].decode(errors='replace'), refused


# ---- a question on a terminal

def children(pid):
    try:
        with open(f'/proc/{pid}/task/{pid}/children') as f:
            found = [int(p) for p in f.read().split()]
    except OSError:
        return []
    return [q for p in found for q in [p] + children(p)]


def question(command, image, then, keys=b'y'):
    """Run it; at the first question call THEN with the processes, then answer with KEYS."""
    master, slave = pty.openpty()
    child = os.fork()
    if child == 0:
        os.setsid()
        import fcntl
        fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
        for fd in range(3):
            os.dup2(slave, fd)
        os.execve(BASH, argv(command, image), ENV)
    out, asked, status, end = b'', False, None, time.time() + 60
    while time.time() < end and status is None:
        if select.select([master], [], [], 0.2)[0]:
            try:
                out += os.read(master, 65536)
            except OSError:
                pass
            continue
        pid, code = os.waitpid(child, os.WNOHANG)
        if pid:
            status = os.waitstatus_to_exitcode(code)
        elif out.count(b'<y>? ') and not asked:
            asked = True
            keys = keys if then([child] + children(child)) is None else b''
        elif asked and keys:
            os.write(master, keys)
    if status is None:
        for pid in [child] + children(child):
            os.kill(pid, signal.SIGKILL)
        os.waitpid(child, 0)
    echo = bool(termios.tcgetattr(slave)[3] & termios.ECHO)
    os.close(master)
    os.close(slave)
    return status, out.decode(errors='replace'), echo


def main():
    os.makedirs('t/sub')
    write('t/large', os.urandom(300000))
    write('t/sub/file', b'some text\n')
    write('t/small', os.urandom(2000))
    os.symlink('x' * 90, 't/long')
    os.symlink('y' * 40, 't/short')
    with open('image', 'wb') as f:
        f.truncate(6 << 20)
    code, said = run('mke2fs -q -F -t ext2 -b 1024 -I 256 -d t', 'image')
    check('a filesystem is made', code == 0 and run('e2fsck -fn', 'image')[0] == 0, said)
    whole = read('image')
    table = word(whole, 2056) * 1024

    def inode(number, at):
        return table + (number - 1) * 256 + at
    large = next(n for n in range(12, 20) if word(whole, inode(n, 4)) == 300000)

    # 1. a block that cannot be read
    if platform.machine() == 'x86_64':
        blocks = (('indirect block', word(whole, inode(large, 40 + 48))), ('double indirect block', word(whole, inode(large, 40 + 52))),
                  ('block of /lost+found', word(whole, inode(11, 40))), ('inode table', word(whole, 2056)), ('block bitmap', word(whole, 2048)))
        for name, block in blocks:
            for options, status in (('-p -f', 4), ('-f -n', 12), ('-f -y', 12)):
                shutil.copy('image', 'p')
                code, said, refused = unreadable('e2fsck ' + options, 'p', block)
                if code is None:
                    print('e2fsck-faults: no tracing here; reads that fail are not tried')
                    break
                now = bytearray(read('p'))
                marked = now[1082] == (1 if options == '-f -n' else 3)
                now[1082] = 1
                check(f'{options}: {name} unreadable', refused and code == status and f'Error reading block {block} (Input/output error)' in said
                      and marked and now == whole, f'status {code}, {refused} reads refused\n{said}')

        # 5. -c finds such a block: it goes on the list, and a file gets a copy with zeros in its place
        held = word(whole, inode(large, 40 + 8))
        for name, block in (('free block', 5000), ('block of a file', held), ('block of /lost+found', word(whole, inode(11, 40 + 4)))):
            for options, status in (('-c -y', 0 if name == 'free block' else 1), ('-c -p', 0 if name == 'free block' else 4)):
                shutil.copy('image', 'p')
                code, said, refused = unreadable('e2fsck ' + options, 'p', block)
                if code is None:
                    break
                now = read('p')
                if status == 4:
                    good = now[:1024] == whole[:1024] and now[2048:] == whole[2048:]     # but for the mark
                else:
                    good = run('dumpe2fs -b', 'p')[1].split()[-1:] == [str(block)] and run('e2fsck -fn', 'p')[0] == 0
                if good and block == held and status == 1:
                    moved = word(now, inode(large, 40 + 8))
                    good = moved != held and now[moved * 1024:moved * 1024 + 1024] == bytes(1024) and word(now, inode(large, 40 + 12)) == word(whole, inode(large, 40 + 12))
                check(f'{options}: {name} unreadable', refused and code == status and good, f'status {code}, {refused} reads refused\n{said}')

    # 6. inode 7 is made anew: no file loses a block for it, whatever the bitmap says
    held = word(whole, inode(large, 40))
    for name in ('its map is gone, the bitmap calls a file free', 'its map is a block of a file', 'a file has a block kept for descriptors'):
        now = bytearray(whole)
        struct.pack_into('<I', now, inode(7, 40 + 52), held if 'its map is a' in name else 0)
        if 'bitmap' in name:
            for n in range(held, held + 12):
                now[word(whole, 2048) * 1024 + (n - 1) // 8] &= ~(1 << (n - 1) % 8)
        if 'kept' in name:
            now[5 * 1024:6 * 1024] = now[held * 1024:held * 1024 + 1024]
            struct.pack_into('<I', now, inode(large, 40), 5)
        write('p', now)
        code, said = run('e2fsck -fy', 'p')
        now = read('p')
        parts = [word(now, inode(large, 40 + 4 * i)) for i in range(12)]
        good = b''.join(now[n * 1024:n * 1024 + 1024] for n in parts) == read('t/large')[:12288]
        check(f'the resize inode: {name}', code == 1 and good and run('e2fsck -fn', 'p')[0] == 0, f'status {code}\n{said}')

    # 7. the writing ends in the middle: the next check finds every file as it was
    names = {word(whole, inode(n, 4)): n for n in range(12, 20)}
    small = names[2000]
    broken = bytearray(whole)
    for i in range(2):
        struct.pack_into('<I', broken, inode(small, 40 + 4 * i), held + i)
    wanted = [bytes(broken[held * 1024:held * 1024 + n]) for n in (12288, 2000)]
    lost = []
    for number in range(40 if platform.machine() == 'x86_64' else 0):
        write('p', broken)
        code, said, refused = unreadable('e2fsck -fy', 'p', 0, writes=number)
        if code is None:
            break
        end = run('e2fsck -fy', 'p')
        now = read('p')
        if end[0] > 1 or [b''.join(now[n * 1024:n * 1024 + 1024] for n in (word(now, inode(who, 40 + 4 * i)) for i in range(12)) if n)[:size]
                          for who, size in ((large, 12288), (small, 2000))] != wanted:
            lost.append(number)
        if code == 1:
            break
    else:
        code = platform.machine() != 'x86_64'
    if code is not None:
        check('the writing ends after each of the writes', code == 1 and not lost, f'lost after {lost} writes')

    # 14. the same when the check has to begin again, here for the .. of a folder: the order still goes by what
    # is on the device
    with open('p', 'wb') as f:
        f.truncate(8 << 20)
    code, said = run('mke2fs -q -F -t ext4 -b 1024 -I 256 -O ^metadata_csum,^64bit -d t', 'p')
    broken = bytearray(read('p'))
    start = word(broken, 2056) * 1024
    names = {word(broken, start + (n - 1) * 256 + 4): start + (n - 1) * 256 for n in range(12, 20)}
    first = {size: word(broken, names[size] + 60) for size in (2000, 300000)}
    struct.pack_into('<I', broken, names[2000] + 60, first[300000] + 1)
    struct.pack_into('<I', broken, word(broken, start + 10 * 256 + 60) * 1024 + 12, (names[2000] - start) // 256 + 1)
    wanted = [bytes(broken[at * 1024:at * 1024 + n]) for at, n in ((first[300000], 12288), (first[300000] + 1, 2000))]

    def begins(size):
        now, at, blocks = read('p'), names[size] + 40, {}
        for i in range(min(now[at + 2], 4)):
            logical, n, _, block = struct.unpack_from('<IHHI', now, at + 12 * (i + 1))
            blocks.update((logical + k, block + k) for k in range(min(n, 12)))
        return b''.join(now[blocks[i] * 1024:blocks[i] * 1024 + 1024] for i in range(12) if i in blocks)[:min(size, 12288)]
    lost, again = [], ''
    for number in range(60 if platform.machine() == 'x86_64' and code == 0 else 0):
        write('p', broken)
        code, said, refused = unreadable('e2fsck -fy', 'p', 0, writes=number)
        if code is None:
            break
        again = said if code == 1 else again
        end = run('e2fsck -fy', 'p')
        if end[0] > 1 or [begins(300000), begins(2000)] != wanted:
            lost.append(number)
        if code == 1:
            break
    if code is not None and platform.machine() == 'x86_64':
        check('the writing ends after each of the writes of a second round', code == 1 and not lost and 'Restarting' in again,
              f'status {code}, lost after {lost} writes')

    # 10. too little memory: never the status that says it is repaired
    def with_memory(kilobytes):
        write('p', broken)
        try:
            p = subprocess.run(argv('e2fsck -fy', 'p'), env=ENV, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
                               preexec_fn=lambda: resource.setrlimit(resource.RLIMIT_AS, (kilobytes << 10,) * 2))
        except (OSError, subprocess.SubprocessError):
            return None, True
        now = bytearray(read('p'))
        now[1082] = broken[1082]                # the mark that there are errors
        return p.returncode, now == broken
    low, high = 1000, 1000000
    while high - low > 50:
        middle = (low + high) // 2
        low, high = (low, middle) if with_memory(middle) == (1, False) else (middle, high)
    seen = {n: with_memory(n) for n in range(max(high - 1500, 1000), high, 30)}
    check('too little memory', with_memory(high + 1000) == (1, False) and not [n for n, (code, same) in seen.items() if code in (0, 1) or not same], str(seen))

    # 13. a file has the attribute block of another one, whose count is wrong: both keep what they had
    now = bytearray(whole)
    free = next(n for n in range(3000, 6000) if now[n * 1024:n * 1024 + 1024] == bytes(1024) and not now[word(now, 2048) * 1024 + (n - 1) // 8] >> (n - 1) % 8 & 1)
    entry = struct.pack('<BBHIII', 1, 1, 1020, 0, 4, 0x64026261) + b'a\0\0\0'
    now[free * 1024:free * 1024 + 1024] = (struct.pack('<IIII', 0xEA020000, 5, 1, 0) + bytes(16) + entry).ljust(1020, b'\0') + b'abcd'
    wanted = bytes(now[free * 1024:free * 1024 + 1024])
    struct.pack_into('<I', now, inode(11, 104), free)
    struct.pack_into('<I', now, inode(large, 40), free)
    write('p', now)
    code, said = run('e2fsck -fy', 'p')
    now = read('p')
    data, held_by = word(now, inode(large, 40)), word(now, inode(11, 104))
    good = data != held_by and now[data * 1024:data * 1024 + 1024] == wanted and word(now, held_by * 1024 + 4) == 1 and now[held_by * 1024 + 1020:held_by * 1024 + 1024] == b'abcd'
    check('an attribute block with a wrong count that a file has, too', code == 1 and good and run('e2fsck -fn', 'p')[0] == 0, f'status {code}\n{said}')

    # 9. a long symbolic link whose count of blocks is too small is kept
    short, number = sorted((n for n in range(12, 20) if struct.unpack_from('<H', whole, inode(n, 0))[0] >> 12 == 10), key=lambda n: word(whole, inode(n, 4)))
    now = bytearray(whole)
    struct.pack_into('<I', now, inode(short, 28), 2)
    write('p', now)
    code, said = run('e2fsck -fy', 'p')
    now = read('p')
    check('a short link with a count of blocks', code == 1 and now[inode(short, 40):inode(short, 81)] == b'y' * 40 + b'\0' and word(now, inode(short, 28)) == 0, f'status {code}\n{said}')
    for options, status in (('-fn', 4), ('-p -f', 1), ('-fy', 1)):
        now = bytearray(whole)
        struct.pack_into('<I', now, inode(number, 28), 0)
        write('p', now)
        code, said = run('e2fsck ' + options, 'p')
        now = read('p')
        at = word(now, inode(number, 40)) * 1024
        good = word(now, inode(number, 28)) == (0 if status == 4 else 2) and now[at:at + 91] == b'x' * 90 + b'\0'
        check(f'{options}: a long link without a count of blocks', code == status and good and 'invalid' not in said, f'status {code}\n{said}')

    # 12. it has only one block: a second one, or a block of pointers, is taken out of the map
    for i, name in ((1, 'a second block'), (12, 'a block of pointers')):
        now = bytearray(whole)
        struct.pack_into('<I', now, inode(number, 40 + 4 * i), held)
        write('p', now)
        code, said = run('e2fsck -fy', 'p')
        now = read('p')
        good = now[inode(number, 44):inode(number, 100)] == bytes(56) and now[held * 1024:held * 1024 + 1024] == whole[held * 1024:held * 1024 + 1024]
        check(f'a long link with {name}', code == 1 and good and 'causes symlink to be too big' in said and run('e2fsck -fn', 'p')[0] == 0, f'status {code}\n{said}')

    # 2. and 3. the path leads to another image while a question waits
    broken = bytearray(whole)
    struct.pack_into('<H', broken, inode(large, 26), 7)
    write('p', broken)
    write('other', broken)
    flags = []

    def exchange(processes):
        for pid in processes:
            for fd in os.listdir(f'/proc/{pid}/fd'):
                try:
                    if os.path.samefile(f'/proc/{pid}/fd/{fd}', 'p'):
                        with open(f'/proc/{pid}/fdinfo/{fd}') as f:
                            flags.append(int(f.read().split()[3], 8))
                except OSError:
                    pass
        os.rename('p', 'first')
        os.rename('other', 'p')
    code, said, echo = question('e2fsck -f', 'p', exchange)
    check('the image that was opened is repaired', code == 1 and run('e2fsck -fn', 'first')[0] == 0, f'status {code}\n{said}')
    check('the one that lies there now is left alone', read('p') == bytes(broken))
    check('it is held open for writing', any(f & os.O_ACCMODE == os.O_RDWR for f in flags), str(flags))

    # 8. a signal at a question
    for name in ('TERM', 'INT', 'HUP'):
        for whom in (1, -1):
            write('p', broken)
            code, said, echo = question('e2fsck -f', 'p', lambda processes: os.kill(processes[whom], getattr(signal, 'SIG' + name)) or True)
            check(f'{name} at a question, to process {whom}', code == 32 and echo and 'e2fsck canceled' in said and read('p') == bytes(broken), f'status {code}, echo {echo}\n{said}')

    # 11. bigalloc: the first block of a file one too far in its cluster
    with open('image', 'wb') as f:
        f.truncate(6 << 20)
    code, said = run('mke2fs -q -F -t ext4 -b 1024 -O bigalloc,^metadata_csum,^resize_inode -C 4096 -d t', 'image')
    whole = bytearray(read('image'))
    table = word(whole, 2056) * 1024
    number = next(n for n in range(12, 20) if word(whole, inode(n, 4)) == 2000)
    check('a filesystem with clusters is made', code == 0 and run('e2fsck -fn', 'image')[0] == 0, said)
    struct.pack_into('<I', whole, inode(number, 60), word(whole, inode(number, 60)) + 1)
    for options, status in (('-fn', 4), ('-p -f', 4), ('-fy', 12)):
        write('p', whole)
        code, said = run('e2fsck ' + options, 'p')
        now = bytearray(read('p'))
        now[1082] = whole[1082]
        check(f'{options}: a block that lies wrong in its cluster', code == status and 'violates cluster' in said and now == whole, f'status {code}\n{said}')

    # 4. another computer
    with open('image', 'wb') as f:
        f.truncate(6 << 20)
    code, said = run('mke2fs -q -F -t ext4 -b 1024 -O mmp,^metadata_csum -d t', 'image')
    whole = bytearray(read('image'))
    block = word(whole, 1024 + 0x168) * 1024
    write('p', whole)
    code, said = run('e2fsck -p -f', 'p')
    check('multiple mount protection: taken and given back', code == 0 and word(read('p'), block + 4) == 0xFF4D4D50, f'status {code}\n{said}')
    struct.pack_into('<I', whole, block + 4, 7)
    write('p', whole)
    stop = threading.Event()

    def other():
        number = 7
        with open('p', 'r+b', buffering=0) as f:
            while not stop.wait(0.5):
                number += 1
                f.seek(block + 4)
                f.write(struct.pack('<I', number))
    thread = threading.Thread(target=other)
    thread.start()
    code, said = run('e2fsck -p -f', 'p')
    stop.set()
    thread.join()
    now = bytearray(read('p'))
    now[block + 4:block + 8] = whole[block + 4:block + 8]
    check('multiple mount protection: in use elsewhere', code == 8 and 'MMP: device currently active' in said and now == whole, f'status {code}\n{said}')


folder = tempfile.mkdtemp(prefix='e2fsck-faults.')
os.chdir(folder)
try:
    main()
finally:
    os.chdir('/')
    shutil.rmtree(folder)
print(f'e2fsck-faults: {"FAIL: " + ", ".join(failed) if failed else "PASS"}')
sys.exit(bool(failed))
