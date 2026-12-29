#!/usr/bin/env python3
"""usage: terminal-setup.py BASH [show]

tput init and reset, tset, reset, tabs and clear on a pseudo terminal: what they
send, and the modes, characters and size that they leave. The terminals are made
here. The results are those of ncurses 6.5, except in the tests marked "ours";
with a bash that has none of these commands its programs are tested. show prints
the results in place of the comparison.
"""
import fcntl
import os
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
from concurrent.futures import ThreadPoolExecutor

BASH = os.path.abspath(sys.argv[1])
SHOW = 'show' in sys.argv[2:]
SOURCE = r'''
full|every string,
	am, cols#80, it#4, lines#24,
	clear=\E[H\E[J, cr=\r, cub1=^H, cud1=\n, cup=\E[%i%p1%d;%p2%dH, cuf=\E[%p1%dC,
	home=\E[H, hts=\EH, tbc=\E[3g, kbs=\177, nel=\r\n,
	is1=<i1>, is2=<i2>, is3=<i3>, rs1=<r1>, rs2=<r2$<5*>>, rs3=<r3>,
part|some strings for reset,
	am, it#8, clear=\E[H\E[J, cup=\E[%i%p1%d;%p2%dH, is1=<i1>, is2=<i2>, rs2=<r2>, nel=\n,
margin1|margins at the cursor, smgl=<L>, smgr=<R>, cuf=<%p1%d>, use=full,
margin2|two margins, smglp=<L%p1%d>, smgrp=<R%i%p1%d>, use=full,
margin3|both margins, mgc=<none>, smglr=<%p1%d-%p2%d>, use=full,
file|has a file, if=FOLDER/strings, use=full,
nofile|a file that is not there, if=FOLDER/nosuch, rf=FOLDER/nosuch, use=full,
slow|some delays, npc@, pb#9600, clear=\E[J$<20*>, is2=<i2$<100/>>, tbc=\Ey$<10>, hts=\Ez$<1.5*>, use=full,
nosize|no size, cols@, lines@, use=full,
paper|on paper, hc, use=full,
nothing|no terminal, gn, is1=<i1>,
almost|almost no terminal, gn, use=full,
'''
RAW = dict(i=0, o=0, l=0)
COOKED = dict(i=termios.ICRNL, o=termios.OPOST | termios.ONLCR, l=termios.ICANON | termios.ECHO | termios.ISIG)
NAMED = {0: '-', 3: '^C', 8: '^H', 21: '^U', 127: '^?'}

# name: terminal, command, size, modes, speed
TESTS = {
    'init': ('full', 'tput init', (24, 80), COOKED, 38400),
    'init from raw modes': ('full', 'tput init', (24, 80), RAW, 38400),
    'reset': ('full', 'tput reset', (24, 80), COOKED, 38400),
    'reset from raw modes': ('full', 'tput reset', (30, 12), RAW, 38400),
    'reset with some strings': ('part', 'tput reset', (24, 80), RAW, 38400),
    'no size': ('full', 'tput init', (0, 0), COOKED, 38400),
    'half a size': ('full', 'tput init', (0, 10), COOKED, 38400),
    'no size anywhere': ('nosize', 'tput init; tput cols lines', (0, 0), COOKED, 38400),
    'more after init': ('full', 'tput init bold cols cup 1 2', (24, 9), COOKED, 38400),
    'margins at the cursor': ('margin1', 'tput init', (24, 20), COOKED, 38400),
    'two margins': ('margin2', 'tput init', (24, 20), COOKED, 38400),
    'both margins': ('margin3', 'tput init', (24, 20), COOKED, 38400),
    'a file': ('file', 'tput init', (24, 9), COOKED, 38400),
    'tset': ('full', 'tset', (24, 9), RAW, 38400),
    'tset for a window': ('nosize', 'tset -w', (0, 0), RAW, 38400),
    'tset for characters': ('full', 'tset -c -e ^H -k x', (0, 0), RAW, 38400),
    'tset -S': ('full', 'tset -S', (24, 9), RAW, 38400),
    'reset by name': ('full', 'reset -r', (24, 9), RAW, 38400),
    'reset of an almost generic one': ('almost', 'reset full', (24, 9), RAW, 38400),
    'delays': ('slow', 'tput init', (24, 9), COOKED, 1200),
    'delays of clear': ('slow', 'clear', (3, 80), COOKED, 1200),
    'delays of tabs': ('slow', 'tabs 1,3', (24, 80), COOKED, 1200),
    'clear on paper': ('paper', 'clear', (24, 80), COOKED, 38400),
    'clear for no terminal': ('nothing', 'clear', (24, 80), COOKED, 38400),
    'clear for almost none': ('almost', 'clear', (24, 80), COOKED, 38400),
    'clear without TERM': (None, 'clear', (24, 80), COOKED, 38400),
    'tabs': ('full', 'tabs 1,5,+2', (24, 12), COOKED, 38400),
    'tabs with a ruler': ('full', 'tabs -d -5', (24, 23), COOKED, 38400),
    'tabs of raw modes': ('full', 'tabs -d 3 5', (24, 9), RAW, 38400),
    'tabs with a margin': ('margin1', 'tabs +m4 1,3', (24, 20), COOKED, 38400),
    'tabs with a margin, two': ('margin2', 'tabs +m4 1,3', (24, 20), COOKED, 38400),
    'tabs with a margin, both': ('margin3', 'tabs +m4 1,3', (24, 20), COOKED, 38400),
    'tabs without a margin': ('full', 'tabs +m4 1,3', (24, 20), COOKED, 38400),
    'tabs without columns': ('full', 'tabs -d -n +m30', (24, 20), COOKED, 38400),
    'the end goes back': ('full', 'tabs -d -n 5,3', (24, 12), COOKED, 38400),
    'no file': ('nofile', 'tput init', (24, 9), RAW, 38400),
    'no file for tset': ('nofile', 'tset -Q', (24, 9), RAW, 38400),
}
OURS = {'tabs without columns', 'the end goes back', 'no file', 'no file for tset'}
EXPECTED = {
    'init':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '24x80'),
    'init from raw modes':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>', '400 4 70', '^? ^U', '24x80'),
    'reset':
        (0, b'<r1><r2>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH\r<r3>', '22406 5 5073', '^? ^U', '24x80'),
    'reset from raw modes':
        (0, b'<r1><r2>\r\x1b[3g    \x1bH    \x1bH\r<r3>', '22406 5 5073', '^? ^U', '30x12'),
    'reset with some strings':
        (0, b'<i1><r2>', '22006 1 5073', '^? ^U', '24x80'),
    'no size':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '24x80'),
    'half a size':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '0x10'),
    'no size anywhere':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>80\r\n24\r\n', '400 5 73', '^? ^U', '24x80'),
    'more after init':
        (1, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '24x9'),
    'margins at the cursor':
        (0, b'<i1><i2>\r<L><19><R>\r\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '24x20'),
    'two margins':
        (0, b'<i1><i2><L0><R20>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '24x20'),
    'both margins':
        (0, b'<i1><i2><none>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>', '400 5 73', '^? ^U', '24x20'),
    'a file':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<from the file><i3>', '400 5 73', '^? ^U', '24x9'),
    'tset':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<i3>\rErase set to delete.\nKill set to control-U (^U).\n', '400 4 70', '^? ^U', '24x9'),
    'tset for a window':
        (0, b'Erase is undef.\nKill is undef.\n', '0 0 0', '- -', '24x80'),
    'tset for characters':
        (0, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH    \x1bH\r<i3>\rErase set to control-H (^H).\nKill set to x.\n', '400 4 70', '^H x', '0x0'),
    'tset -S':
        (1, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<i3>\rErase set to delete.\nKill set to control-U (^U).\ntset: The -S option is not supported under terminfo.\n', '0 0 0', '- -', '24x9'),
    'reset by name':
        (0, b'<r1><r2>\r\x1b[3g    \x1bH    \x1bH\r<r3>\rTerminal type is full.\r\nErase set to delete.\r\nKill set to control-U (^U).\r\n', '22406 5 5073', '^? ^U', '24x9'),
    'reset of an almost generic one':
        (0, b'<r1><r2>\r\x1b[3g    \x1bH    \x1bH\r<r3>\rErase set to delete.\r\nKill set to control-U (^U).\r\n', '22406 5 5073', '^? ^U', '24x9'),
    'delays':
        (0, b'<i1><i2\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00>\r\x1by\x00    \x1bz    \x1bz\r<i3>', '400 5 73', '^? ^U', '24x9'),
    'delays of clear':
        (0, b'\x1b[J\x00\x00\x00\x00\x00\x00\x00\x00', '400 5 13', '- -', '3x80'),
    'delays of tabs':
        (0, b'\r\x1by\x00\r\x1bz  \x1bz\r', '400 5 13', '- -', '24x80'),
    'clear on paper':
        (1, b"'paper': I can't handle hardcopy terminals.\r\n", '400 5 13', '- -', '24x80'),
    'clear for no terminal':
        (1, b"'nothing': I need something more specific.\r\n", '400 5 13', '- -', '24x80'),
    'clear for almost none':
        (1, b"'almost': terminal is not really generic.\r\n", '400 5 13', '- -', '24x80'),
    'clear without TERM':
        (1, b'TERM environment variable not set.\r\n', '400 5 13', '- -', '24x80'),
    'tabs':
        (0, b'\x1b[3g\r\x1bH    \x1bH  \x1bH\r', '400 5 13', '- -', '24x12'),
    'tabs with a ruler':
        (0, b'\x1b[3g\r\x1bH     \x1bH     \x1bH     \x1bH     \x1bH  \rtabs 5\r\r\n----+----1----+----2---\r\r\n*----*----*----*----*--\r\r\n*\t*\t*\t*\t*\r\r\n', '400 5 13', '- -', '24x23'),
    'tabs of raw modes':
        (0, b'\x1b[3g\r  \x1bH  \x1bH\rtabs 3,5\r\n----+----\r\n--*-*----\r\n\t*\t*\t+\r\n', '0 0 0', '- -', '24x9'),
    'tabs with a margin':
        (0, b'\x1b[3g\r<3><L>\r\x1bH  \x1bH\r', '400 5 13', '- -', '24x20'),
    'tabs with a margin, two':
        (0, b'\x1b[3g\r<L3>\r\x1bH  \x1bH\r', '400 5 13', '- -', '24x20'),
    'tabs with a margin, both':
        (0, b'\x1b[3g\r<none>\r<3-16>\r\x1bH  \x1bH\r', '400 5 13', '- -', '24x20'),
    'tabs without a margin':
        (0, b'\x1b[3g\r\r    \x1bH  \x1bH\r', '400 5 13', '- -', '24x20'),
    'tabs without columns':
        (0, b'\rtabs 8\r\n\r\n\r\n\r\n', '400 5 13', '- -', '24x20'),
    'the end goes back':
        (0, b'tabs 5,3\r\n----+----1--\r\n----**------\r\n\t*\t*\t+\r\n', '400 5 13', '- -', '24x12'),
    'no file':
        (6, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<i3>tput: FOLDER/nosuch: No such file or directory\n', '400 4 70', '^? ^U', '24x9'),
    'no file for tset':
        (6, b'<i1><i2>\r\x1b[3g    \x1bH    \x1bH\r<i3>tset: FOLDER/nosuch: No such file or directory\n\r', '400 4 70', '^? ^U', '24x9'),
}


def run(folder, term, command, size, modes, speed):
    master, tty = os.openpty()
    fcntl.ioctl(tty, termios.TIOCSWINSZ, struct.pack('4H', *size, 0, 0))
    mode = termios.tcgetattr(tty)
    mode[0], mode[1], mode[3] = modes['i'], modes['o'], modes['l']
    mode[4] = mode[5] = getattr(termios, 'B%d' % speed)
    mode[6][termios.VERASE] = mode[6][termios.VKILL] = b'\0'
    termios.tcsetattr(tty, termios.TCSANOW, mode)
    env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': folder, 'TERMINFO': folder}
    if term:
        env['TERM'] = term
    p = subprocess.Popen([BASH, '--norc', '--noprofile', '-c', command], stdin=tty, stdout=tty, stderr=tty, env=env,
                         start_new_session=True, preexec_fn=lambda: fcntl.ioctl(0, termios.TIOCSCTTY, 0))
    out, end = b'', time.time() + 30
    while p.poll() is None and time.time() < end or select.select([master], [], [], 0)[0]:
        if select.select([master], [], [], 0.05)[0]:
            out += os.read(master, 65536)
    if p.poll() is None:
        p.kill()
        out += b'<<it hangs>>'
    p.wait()
    now, size = termios.tcgetattr(tty), struct.unpack('4H', fcntl.ioctl(tty, termios.TIOCGWINSZ, bytes(8)))[:2]
    os.close(master)
    os.close(tty)
    keys = [NAMED.get(now[6][k][0], chr(now[6][k][0])) for k in (termios.VERASE, termios.VKILL)]
    return (p.returncode, out.replace(folder.encode(), b'FOLDER'),
            '%o %o %o' % (now[0], now[1], now[3]), ' '.join(keys), '%dx%d' % size)


def main():
    with tempfile.TemporaryDirectory(prefix='terminal-setup.') as folder:
        with open(folder + '/strings', 'w') as f:
            f.write('<from the file>')
        with open(folder + '/source', 'w') as f:
            f.write(SOURCE.replace('FOLDER', folder))
        subprocess.run([BASH, '--norc', '--noprofile', '-c', 'tic -x -o "$0" "$0/source"', folder], check=True,
                       env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'})
        with ThreadPoolExecutor(8) as pool:
            results = dict(zip(TESTS, pool.map(lambda t: run(folder, *t), TESTS.values())))
    bad = 0
    for name, result in results.items():
        if SHOW:
            print('    %r:\n        %r,' % (name, result))
        elif result != EXPECTED[name]:
            bad += 1
            print('%s: %s\n  is        %r\n  should be %r' % (name, TESTS[name][1], result, EXPECTED[name]))
    if not SHOW:
        print('%d of %d terminal setups are right' % (len(TESTS) - bad, len(TESTS)))
    return bool(bad)


if __name__ == '__main__':
    sys.exit(main())
