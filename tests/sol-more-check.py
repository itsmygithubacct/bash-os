#!/usr/bin/env python3
"""Byte oracles and private controlling-terminal checks for the more builtin."""
import errno
import fcntl
import os
from pathlib import Path
import pty
import select
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time

ENV = {'PATH': '', 'LC_ALL': 'C', 'TERM': 'dumb', 'PS1': '', 'PS2': '',
       **{k: v for k, v in os.environ.items()
          if k in ('LD_PRELOAD', 'ASAN_OPTIONS', 'UBSAN_OPTIONS', 'BASH_ENV')}}
PROMPT = b'--More--'


def erased(prompt):
    """A dumb terminal has no erase sequence: spaces cover the prompt."""
    return b'\r' + b' ' * len(prompt) + b'\r'


def over(prompt, text):
    """TEXT written over PROMPT, whose end spaces cover."""
    first, _, rest = text.partition(b'\r\n')
    return b'\r' + first.ljust(len(prompt)) + b'\r\n' + rest


def file_header(path):
    return b'::::::::::::::\n' + os.fsencode(path) + b'\n::::::::::::::\n'


class Terminal:
    def __init__(self, binary, rows=8):
        self.master, self.slave = pty.openpty()
        self.size(rows)
        self.saved = termios.tcgetattr(self.slave)
        self.pending = bytearray()
        self.transcript = bytearray()

        def attach():
            os.setsid()
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)

        self.proc = subprocess.Popen([binary, '--noprofile', '--norc', '-i'],
                                     stdin=self.slave, stdout=self.slave, stderr=self.slave,
                                     env=ENV, preexec_fn=attach)
        self.send("PATH=; PS1=; PS2=; printf '__READY__\\n'\n")
        self.until(b'__READY__\r\n')

    def size(self, rows):
        fcntl.ioctl(self.slave, termios.TIOCSWINSZ, struct.pack('HHHH', rows, 80, 0, 0))

    def send(self, data):
        os.write(self.master, data.encode() if isinstance(data, str) else data)

    def until(self, marker, timeout=5):
        deadline = time.monotonic() + timeout
        while marker not in self.pending:
            assert time.monotonic() < deadline, (marker, bytes(self.pending), self.proc.poll())
            if select.select([self.master], [], [], min(.1, max(0, deadline-time.monotonic())))[0]:
                try:
                    data = os.read(self.master, 65536)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        raise AssertionError(('terminal closed', self.proc.poll(), self.pending)) from exc
                    raise
                assert data, ('terminal EOF', self.proc.poll())
                self.pending.extend(data)
                self.transcript.extend(data)
        end = self.pending.index(marker) + len(marker)
        result = bytes(self.pending[:end])
        del self.pending[:end]
        assert b'AddressSanitizer' not in result and b'runtime error:' not in result, result
        return result

    def start(self, command):
        # read leaves the shell waiting in canonical mode so Python can check
        # the terminal before readline establishes its own editing mode.
        self.send(command + "; printf '__DONE__:%s\\n' \"$?\"; IFS= read -r reply\n")

    def job(self):
        """The foreground job, which is the pager's own process group."""
        return os.tcgetpgrp(self.master)

    def done(self, status=0):
        result = self.until(f'__DONE__:{status}\r\n'.encode())
        attrs = termios.tcgetattr(self.slave)
        assert attrs == self.saved, ('termios not restored', attrs, self.saved)
        return result

    def close(self):
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=5)
        os.close(self.master)
        os.close(self.slave)


def main():
    binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
    checks = 0
    failures = []

    def check(name, fn):
        nonlocal checks
        try:
            fn()
            checks += 1
            print('PASS', name, flush=True)
        except Exception as exc:
            failures.append(name)
            print('FAIL', name, repr(exc), flush=True)

    with tempfile.TemporaryDirectory(prefix='sol-more-') as temporary:
        root = Path(temporary)

        def run(script, data=b'', rc=0):
            p = subprocess.run([binary, '--noprofile', '--norc', '-c', 'PATH=; ' + script],
                               input=data, capture_output=True, env=ENV, cwd=root, timeout=10)
            assert p.returncode == rc, (p.returncode, rc, p.stderr)
            assert b'AddressSanitizer' not in p.stderr and b'runtime error:' not in p.stderr, p.stderr
            return p

        payloads = [b'', b'one\ntwo\nthree\n', b'unterminated', bytes(range(256))*1025,
                    b'x'*200000+b'\nlast\x00tail', b'\n'*20000]
        for index, data in enumerate(payloads):
            (root/'a').write_bytes(data)
            check(f'bytes regular/stdin/pipe {index}', lambda data=data: (
                require(run('more -n 100 a').stdout == file_header('a') + data),
                require(run('more < a').stdout == data),
                require(run('more', data=data).stdout == data)))
        (root/'a').write_bytes(b'AAAA\x00first\n')
        (root/'b').write_bytes(b'BBBB\x00second')
        check('repeated input and stdout ordering', lambda: require(
            run("printf before; more < a; more < b; more < a; printf after").stdout ==
            b'beforeAAAA\x00first\nBBBB\x00secondAAAA\x00first\nafter'))
        headers = b'::::::::::::::\na\n::::::::::::::\nAAAA\x00first\n::::::::::::::\nb\n::::::::::::::\nBBBB\x00second'
        check('multiple-file byte parity', lambda: (
            require(run('more a b').stdout == headers),
            require(subprocess.run(['/usr/bin/more', 'a', 'b'], cwd=root,
                                   capture_output=True, check=True).stdout == headers)))
        for args in ('-n', '-n bad', '-n -1', '-n 99999999999999999999999', '-n2147483648', '-z'):
            check('invalid '+args, lambda args=args: require(
                run('more '+args, rc=1).stderr))
        def missing_input():
            p = run('more absent')
            require(p.stdout == b'' and p.stderr)
        check('missing input is diagnosed and skipped', missing_input)

        def directory_notice():
            p = run('more .')
            require(p.stdout == b'\n*** .: directory ***\n\n' and not p.stderr)
        check('directory notice', directory_notice)
        check('closed stdin', lambda: run('more <&-', rc=1))
        for command in ('more a', 'more a b', 'more < a'):
            check('write failure and recovery '+command, lambda command=command: require(
                run(f'{command} > /dev/full; rc=$?; more b; exit "$rc"', rc=1).stdout ==
                file_header('b') + b'BBBB\x00second'))

        def broken_output():
            read_fd, write_fd = os.pipe()
            os.close(read_fd)
            try:
                p = subprocess.run([binary, '--noprofile', '--norc', '-c',
                                    "PATH=; trap '' PIPE; more a"], stdout=write_fd,
                                   stderr=subprocess.PIPE, cwd=root, env=ENV, timeout=5)
                require(p.returncode == 1 and b'write error' in p.stderr)
            finally:
                os.close(write_fd)
        check('broken pipe reports failure with inherited ignored SIGPIPE', broken_output)

        lines = [f'line-{i:04d}\n'.encode() for i in range(1, 81)]
        (root/'pages').write_bytes(b''.join(lines))
        source = shlex.quote(str(root/'pages'))

        def crlf(chunk):
            return b''.join(chunk).replace(b'\n', b'\r\n')

        def terminal_test(body):
            t = Terminal(binary)
            try:
                body(t)
            finally:
                t.close()

        def file_prompt(shown):
            return PROMPT + f'({shown * 100 // len(lines)}%)'.encode()

        def page(t):
            t.start('more -n 3 '+source)
            prompt = file_prompt(3)
            require(t.until(prompt).endswith(b''.join(lines[:3]).replace(b'\n', b'\r\n')+prompt))
            # Down and Page Down show a screen, as in util-linux more.
            for key, start, count in [(b'\n', 3, 1), (b'\x1b[B', 4, 3),
                                      (b' ', 7, 3), (b'\x1b[6~', 10, 3)]:
                t.send(key)
                last, prompt = prompt, file_prompt(start + count)
                require(t.until(prompt) == over(last, crlf(lines[start:start+count]))+prompt)
            # f passes over a screen and shows the next one (r134-a5-022).
            t.send(b'f')
            last, prompt = prompt, file_prompt(19)
            require(t.until(prompt) == erased(last) + b'\r\n...skipping 3 lines\r\n'
                    + crlf(lines[16:19]) + prompt)
            t.send(b'q')
            t.done()
        check('PTY page/enter/down/PgDn/f/quit restoration', lambda: terminal_test(page))

        def hint(t):
            t.start('more -d -n 3 '+source)
            require(b'line-0003\r\n' in t.until(b"[Press space to continue, 'q' to quit.]"))
            t.send(b'x')
            t.send(b'Q')
            require(b'line-0004' not in t.done())
        check('PTY -d hint and Q restoration', lambda: terminal_test(hint))

        # r77-a2-013: the -d prompt is erased whole when more quits: CR and
        # ESC[K as util-linux writes them, or spaces as wide as the prompt
        # on a dumb terminal.
        def hint_erased(t):
            long_prompt = b"--More--(3%)[Press space to continue, 'q' to quit.]"
            t.start('TERM=xterm more -d -n 3 '+source)
            t.until(long_prompt)
            t.send(b'q')
            require(b'\r\x1b[K' in t.done())
            t.send(b'\n')   # the reply start() reads
            t.start('more -d -n 3 '+source)
            t.until(long_prompt)
            t.send(b'q')
            require(t.done().startswith(erased(long_prompt)))
        check('PTY -d prompt erased on quit (r77-a2-013)', lambda: terminal_test(hint_erased))

        def ignored(t):
            t.start('more -n 3 '+source)
            t.until(PROMPT)
            t.send(b'\x1b[A\x1b[5~\x1b[H\x1b[D\x1b[Cq')
            require(b'line-0004' not in t.done())
        check('PTY unsupported backward keys stay on page', lambda: terminal_test(ignored))

        def quit_files(t):
            t.start('more -n 3 '+source+' '+source)
            t.until(PROMPT)
            t.send(b'q')
            require(PROMPT not in t.done())
        check('PTY quit stops the full operand list', lambda: terminal_test(quit_files))

        def quit_next_file(t):
            (root/'short-a').write_text('first\n')
            (root/'short-b').write_text('second\n')
            t.start('more '+shlex.quote(str(root/'short-a'))+' '+shlex.quote(str(root/'short-b')))
            require(b'first\r\n' in t.until(b'Next file: '))
            t.send(b'q')
            require(b'second\r\n' not in t.done())
        check('PTY quit at next-file prompt restores terminal', lambda: terminal_test(quit_next_file))

        def help_search(t):
            t.start('more -n 3 '+source)
            t.until(PROMPT)
            t.send(b'h')
            out = t.until(PROMPT)
            require(b'Show this list' in out and b'line-0004' not in out)
            t.send(b'/')
            t.until(b'/')
            t.send(b'line-002X\x7f0\n')
            out = t.until(PROMPT)
            # util-linux more shows two lines above the match and a page one
            # line shorter than a screen, so with -n 3 the match comes next.
            require(b'...skipping\r\nline-0018\r\nline-0019\r\n--More--' in out
                    and b'line-0017' not in out and b'line-0020' not in out)
            t.send(b'q')
            t.done()
        check('PTY help does not advance; search and backspace', lambda: terminal_test(help_search))

        # r76-a2-006: +/PATTERN and /PATTERN keep two lines of context above
        # the match after a "...skipping" line, as util-linux 2.41 more does.
        def search_context(t):
            t.start('more +/line-0030 '+source)
            out = t.until(PROMPT)
            require(b'\r\n...skipping\r\n' + b''.join(lines[27:34]).replace(b'\n', b'\r\n') + PROMPT
                    in out and b'line-0027' not in out)
            t.send(b'q')
            t.done()

        def search_context_typed(t):
            t.start('more '+source)
            t.until(PROMPT)
            t.send(b'/')
            t.until(b'/')
            t.send(b'line-0030\n')
            out = t.until(PROMPT)
            require(out.endswith(b'\r\n...skipping\r\n' + b''.join(lines[27:33]).replace(b'\n', b'\r\n') + PROMPT))
            t.send(b'q')
            t.done()

        # Within three lines of the screen, it starts at the first new line.
        def search_context_near(t):
            t.start('more '+source)
            t.until(PROMPT)
            t.send(b'/')
            t.until(b'/')
            t.send(b'line-0009\n')
            out = t.until(PROMPT)
            require(b'skipping' not in out and out.endswith(
                over(b'/line-0009', crlf(lines[7:13])) + PROMPT))
            t.send(b'q')
            t.done()
        check('PTY +/ keeps two lines of context (r76-a2-006)', lambda: terminal_test(search_context))
        check('PTY / keeps two lines of context (r76-a2-006)', lambda: terminal_test(search_context_typed))
        check('PTY / near the screen starts at the next line (r76-a2-006)',
              lambda: terminal_test(search_context_near))

        # r82-a2-008: n searches again from the line after the screen, so
        # each n reaches a later match; past the last one a file goes on
        # from where that search started.
        def repeat_search(t):
            t.start('more '+source)
            t.until(PROMPT)
            t.send(b'/')
            t.until(b'/')
            t.send(b'5$\n')
            require(t.until(PROMPT).endswith(b'...skipping\r\n' + crlf(lines[12:18]) + PROMPT))
            t.send(b'n')
            require(t.until(PROMPT).endswith(b'...skipping\r\n' + crlf(lines[22:28]) + PROMPT))
            t.send(b'2n')
            require(t.until(PROMPT).endswith(b'...skipping\r\n' + crlf(lines[42:48]) + PROMPT))
            t.send(b'/')
            t.until(b'/')
            t.send(b'absent\n')
            # The message stands where the prompt was, and the text goes on
            # over it; there is no prompt after that page.
            require(t.until(b'line-0054\r\n').endswith(
                over(b'Pattern not found', crlf(lines[48:54]))))
            t.send(b'q')
            t.done()
        check('PTY n repeats the search to a later match (r82-a2-008)', lambda: terminal_test(repeat_search))

        def no_previous_search(t):
            t.start('more '+source)
            t.until(PROMPT)
            t.send(b'n')
            out = t.until(b'No previous regular expression')
            t.send(b'q')
            out += t.done()
            require(b'line-0008' not in out)
        check('PTY n without a search (r82-a2-008)', lambda: terminal_test(no_previous_search))

        # r82-a2-009: :n and :p announce the file they go to and wait at its
        # prompt, as util-linux more does; :p goes back to the earlier file.
        def previous_file(t):
            (root/'second').write_text('other 1\nother 2\n')
            second = shlex.quote(str(root/'second'))
            t.start('more '+source+' '+second)
            t.until(PROMPT)
            t.send(b':n')
            out = t.until(b'(Next file: ' + os.fsencode(root/'second') + b')')
            require(b'...Skipping to file ' + os.fsencode(root/'second') + b'\r\n' in out
                    and b'other 1' not in out)
            t.send(b':p')
            out = t.until(b'(Next file: ' + os.fsencode(root/'pages') + b')')
            require(b'...Skipping back to file ' + os.fsencode(root/'pages') + b'\r\n' in out
                    and b'other 1' not in out)
            t.send(b' ')
            # The header's three rows count toward the screen (r94-a2-002).
            require(t.until(PROMPT).endswith(file_header(root/'pages').replace(b'\n', b'\r\n')
                                             + crlf(lines[:4]) + PROMPT))
            t.send(b'q')
            t.done()
        check('PTY :p goes back to the previous file (r82-a2-009)', lambda: terminal_test(previous_file))

        # r82-a2-010: ' goes back to the line where the last search started.
        def back_to_search_start(t):
            t.start('more '+source)
            t.until(PROMPT)
            t.send(b' ')
            t.until(PROMPT)
            t.send(b'/')
            t.until(b'/')
            t.send(b'line-0030\n')
            require(t.until(PROMPT).endswith(b'...skipping\r\n' + crlf(lines[27:33]) + PROMPT))
            t.send(b"'")
            require(t.until(PROMPT).endswith(erased(file_prompt(33)) + b'\r\n***Back***\r\n\r\n' + crlf(lines[14:21]) + PROMPT))
            t.send(b'q')
            t.done()
        check("PTY ' returns to where the search started (r82-a2-010)",
              lambda: terminal_test(back_to_search_start))

        # r94-a2-002: a screenful is counted in screen rows, as in util-linux
        # more: a line wider than the terminal takes a row per width, one
        # that does not fit is cut at the bottom row and goes on after the
        # prompt, and a file header takes its three rows. -f counts lines.
        wide = [(f'wide-{i:02d} '.encode() + b'x' * 92 + b'\n') for i in range(1, 13)]
        (root/'wide').write_bytes(b''.join(wide))
        wide_source = shlex.quote(str(root/'wide'))

        def wrapped_rows(t):
            t.start('more '+wide_source)
            # 8 rows: 7 for text (three 2-row lines and one row of the
            # fourth) and the prompt.
            def rows(chunk):
                return b''.join(line[:80] + b'\r\n' + line[80:-1] + b'\r\n' for line in chunk)
            first = rows(wide[:3]) + wide[3][:80] + b'\r\n'
            pct = len(b''.join(wide[:3])) + 80
            require(t.until(PROMPT + b'(').endswith(first + PROMPT + b'('))
            require(t.until(b'%)') == f'{pct * 100 // len(b"".join(wide))}%)'.encode())
            t.send(b' ')
            out = t.until(PROMPT)
            require(out == over(PROMPT + b'(28%)', wide[3][80:-1] + b'\r\n' + rows(wide[4:7])) + PROMPT)
            t.send(b'q')
            t.done()
        check('PTY wrapped lines fill the screen in rows (r94-a2-002)', lambda: terminal_test(wrapped_rows))

        def logical_rows(t):
            t.start('more -f '+wide_source)
            require(t.until(PROMPT).endswith(crlf(wide[:7]) + PROMPT))
            t.send(b'q')
            t.done()
        check('PTY -f counts logical lines (r94-a2-002)', lambda: terminal_test(logical_rows))

        def header_rows(t):
            (root/'second').write_text('other 1\nother 2\n')
            t.start('more '+source+' '+shlex.quote(str(root/'second')))
            require(t.until(PROMPT).endswith(file_header(root/'pages').replace(b'\n', b'\r\n')
                                             + crlf(lines[:4]) + PROMPT))
            t.send(b' ')
            require(t.until(PROMPT) .endswith(over(PROMPT + b'(5%)', crlf(lines[4:11])) + PROMPT))
            t.send(b'q')
            t.done()
        check('PTY a file header takes three rows of the screen (r94-a2-002)', lambda: terminal_test(header_rows))

        # r94-a2-003: [k]z shows the next k lines, a screenful by default,
        # and k becomes the screenful z, space and f show next, as in
        # util-linux more and POSIX more.
        def z_window(t):
            t.start('more '+source)
            t.until(file_prompt(7))
            for key, first, last in [(b'z', 7, 14), (b'4z', 14, 18), (b'z', 18, 22),
                                     (b' ', 22, 26), (b'2 ', 26, 28), (b'z', 28, 32)]:
                t.send(key)
                require(t.until(file_prompt(last))
                        == over(file_prompt(first), crlf(lines[first:last])) + file_prompt(last))
            t.send(b'q')
            t.done()
        check('PTY [k]z sets the screenful (r94-a2-003)', lambda: terminal_test(z_window))

        # r97-a2-003: a screen that ends exactly with the file has no prompt
        # of its own, as in util-linux more: the next file's prompt follows
        # and one key goes on to it; the last file just ends.
        def exact_page(t):
            (root/'exact').write_bytes(b''.join(lines[:4]))
            (root/'second').write_text('other 1\nother 2\n')
            exact, second = root/'exact', root/'second'
            t.start('more '+shlex.quote(str(exact))+' '+shlex.quote(str(second)))
            next_prompt = PROMPT + b'(Next file: ' + os.fsencode(second) + b')'
            out = t.until(next_prompt)
            require(out.endswith(file_header(exact).replace(b'\n', b'\r\n')
                                 + crlf(lines[:4]) + next_prompt))
            require(b'%)' not in out)
            t.send(b' ')
            require(t.done().startswith(erased(next_prompt) + file_header(second).replace(b'\n', b'\r\n')
                                        + b'other 1\r\nother 2\r\n'))
            t.send(b'\n')   # the reply start() reads
            (root/'seven').write_bytes(b''.join(lines[:7]))
            t.start('more '+shlex.quote(str(root/'seven')))
            out = t.done()
            require(crlf(lines[:7]) in out and PROMPT not in out)
        check('PTY a screen ending with the file goes on to the next (r97-a2-003)',
              lambda: terminal_test(exact_page))

        def nul_search(t):
            (root/'nul-search').write_bytes(b'one\ntwo\nthree\nskip\nprefix\x00needle\nlast\n')
            t.start('more -n 3 '+shlex.quote(str(root/'nul-search')))
            t.until(PROMPT)
            t.send(b'/')
            t.until(b'/')
            t.send(b'needle\n')
            # The line before a near match stays on screen as context, and the
            # page after a search is one row shorter.
            out = t.until(PROMPT)
            require(b'skip' in out and b'prefix\x00needle\r\n' in out and b'three' not in out)
            t.send(b' ')
            out = t.done()
            require(b'\rlast ' in out)
        check('PTY literal search after embedded NUL', lambda: terminal_test(nul_search))

        def resize(t):
            t.start('more '+source)
            t.until(file_prompt(7))
            t.size(5)
            os.kill(t.proc.pid, signal.SIGWINCH)
            t.send(b' ')
            require(t.until(file_prompt(11)) == over(file_prompt(7), crlf(lines[7:11]))+file_prompt(11))
            t.send(b'q')
            t.done()
        check('PTY resize changes next page', lambda: terminal_test(resize))

        def resize_input(t):
            fifo = root/'resize-fifo'
            os.mkfifo(fifo)
            producer = None
            try:
                # RDWR allows opening the private fixture without waiting for
                # the pager; closing it below delivers real EOF to the reader.
                producer = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
                t.start('more '+shlex.quote(str(fifo)))
                os.write(producer, b'before-resize\n')
                t.until(b'before-resize\r\n')
                t.size(20)
                os.kill(t.proc.pid, signal.SIGWINCH)
                os.write(producer, b'after-resize\n')
                os.close(producer)
                producer = None
                require(b'after-resize\r\n' in t.done())
            finally:
                if producer is not None:
                    os.close(producer)
        check('PTY resize during blocked pipe read retains all bytes', lambda: terminal_test(resize_input))

        def eof(t):
            (root/'short').write_bytes(b'one\ntwo\ntail')
            t.start('more -n 10 '+shlex.quote(str(root/'short')))
            out = t.done()
            require(b'one\r\ntwo\r\ntail' in out and PROMPT not in out)
        check('PTY EOF and terminal restoration', lambda: terminal_test(eof))

        def redirected(t):
            t.start('more '+source+' > '+shlex.quote(str(root/'redirected')))
            require(PROMPT not in t.done())
            require((root/'redirected').read_bytes() == b''.join(lines))
        check('PTY redirected stdout drains without key input', lambda: terminal_test(redirected))

        def repeated(t):
            for invocation in range(8):
                if invocation:
                    t.send(b'continue\n')
                t.start('more -n 3 < '+source)
                require(t.until(PROMPT).endswith(b''.join(lines[:3]).replace(b'\n', b'\r\n')+PROMPT))
                t.send(b'\x1bq')  # The shared decoder pushes q back after ESC.
                t.done()
            t.send(b'continue\n')
            t.start('more < '+shlex.quote(str(root/'b')))
            require(b'BBBB\x00second' in t.done())
        check('PTY repeated quit, ESC pushback, and distinct redirected stdin', lambda: terminal_test(repeated))

        def interrupt(t, searching=False, borrowed=False, redirected=False):
            fifo = root/'fifo'
            if not fifo.exists():
                os.mkfifo(fifo)
            producer = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            try:
                command = 'more -n 3 '+source
                if borrowed:
                    command = 'more '+('< ' if borrowed is True else '')+shlex.quote(str(fifo))
                if redirected:
                    (root/'raw-copy').unlink(missing_ok=True)
                    command += ' > '+shlex.quote(str(root/'raw-copy'))
                # Spell the prompt with octal escapes so echoed command text
                # cannot satisfy the subsequent shell-readiness oracle.
                t.send("PS1=$'\\123\\117\\114\\055\\111\\104\\114\\105\\076'; "
                       "trap 'printf WINCH-TRAP\\\\n' WINCH\n")
                t.until(b'SOL-IDLE>')
                t.start(command)
                if borrowed:
                    os.write(producer, b'stream-line\n')
                    if redirected:
                        expected = b'stream-line\n'
                        deadline = time.monotonic()+5
                        while (not (root/'raw-copy').exists() or
                               (root/'raw-copy').read_bytes() != expected):
                            require(time.monotonic() < deadline)
                            time.sleep(.01)
                    else:
                        t.until(b'stream-line\r\n')
                else:
                    t.until(PROMPT)
                    if searching:
                        t.send(b'/')
                        t.until(b'/')
                # The pager is a job of its own, so that ^Z can stop it
                # (r134-a5-018). SIGINT must end it without a subsequent
                # command waking its reader (and potentially losing that
                # command's first byte).
                job = t.job()
                require(job != t.proc.pid)
                os.killpg(job, signal.SIGINT)
                deadline = time.monotonic()+5
                while Path(f'/proc/{job}').exists():
                    require(time.monotonic() < deadline)
                    time.sleep(.01)
                t.until(b'SOL-IDLE>')
                # An interactive interrupt aborts the current compound command.
                t.send("printf '__INTERRUPTED__\\n'; IFS= read -r reply\n")
                t.until(b'__INTERRUPTED__\r\n')
                require(termios.tcgetattr(t.slave) == t.saved)
                fds = list(Path(f'/proc/{t.proc.pid}/fd').iterdir())
                targets = []
                for fd in fds:
                    try:
                        targets.append(os.readlink(fd))
                    except FileNotFoundError:
                        pass
                require(str(fifo) not in targets and str(root/'pages') not in targets)
                t.send(b'continue\n')
                t.send("kill -WINCH $$; printf '__RESTORED__\\n'; IFS= read -r reply\n")
                out = t.until(b'__RESTORED__\r\n')
                require(b'WINCH-TRAP\r\n' in out)
            finally:
                os.close(producer)
        for searching, borrowed in ((False, False), (True, False), (False, True), (False, 'owned')):
            check(f'PTY interrupt cleanup search={searching} stdin={borrowed}',
                  lambda searching=searching, borrowed=borrowed: terminal_test(
                      lambda t: interrupt(t, searching, borrowed)))
        for borrowed in (True, 'owned'):
            check(f'PTY interrupt nonterminal copy stdin={borrowed}',
                  lambda borrowed=borrowed: terminal_test(
                      lambda t: interrupt(t, borrowed=borrowed, redirected=True)))

        def blocked_output(t):
            (root/'blocked-input').write_bytes(b'x'*1048576)
            fifo = root/'blocked-output'
            os.mkfifo(fifo)
            held_reader = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
            try:
                t.send("PS1=$'\\123\\117\\114\\055\\111\\104\\114\\105\\076'\n")
                t.until(b'SOL-IDLE>')
                t.start('more '+shlex.quote(str(root/'blocked-input'))+' > '+shlex.quote(str(fifo)))
                deadline = time.monotonic()+5
                while True:
                    channel = Path(f'/proc/{t.job()}/wchan').read_text()
                    full = not select.select([], [held_reader], [], 0)[1]
                    if full and ('pipe_write' in channel or 'poll' in channel):
                        break
                    require(time.monotonic() < deadline)
                    time.sleep(.01)
                os.killpg(t.job(), signal.SIGINT)
                t.until(b'SOL-IDLE>')
                t.start(':')
                t.done()
                targets = [os.readlink(fd) for fd in Path(f'/proc/{t.proc.pid}/fd').iterdir()]
                require(str(fifo) not in targets and str(root/'blocked-input') not in targets)
            finally:
                os.close(held_reader)
        check('PTY interrupt blocked output without draining pipe', lambda: terminal_test(blocked_output))

        # r134-a5-018: ^Z stops the pager and fg goes on with it.
        def stop_and_go(t):
            t.send("PS1=$'\\123\\117\\114\\055\\111\\104\\114\\105\\076'\n")
            t.until(b'SOL-IDLE>')
            t.send('more -n 3 '+source+'\n')
            t.until(file_prompt(3))
            t.send(b'\x1a')
            require(b'Stopped' in t.until(b'SOL-IDLE>'))
            t.send(b'fg\n')
            t.until(b'more -n 3')
            t.send(b' ')
            t.until(b'line-0006\r\n')
            t.send(b'q')
            t.until(b'SOL-IDLE>')
        check('PTY ^Z stops more and fg resumes it (r134-a5-018)', lambda: terminal_test(stop_and_go))

        # r134-a5-017: ^C at the prompt ends more with status 0.
        def interrupt_key(t):
            t.start('more -n 3 '+source)
            t.until(file_prompt(3))
            t.send(b'\x03')
            t.done(0)
        check('PTY ^C at the prompt ends more (r134-a5-017)', lambda: terminal_test(interrupt_key))

        # Who sees the prompt can press ^C: it is a key by then, not a signal,
        # which would end the rest of the command line, too.
        def interrupt_at_once(t):
            for _ in range(60):
                t.start('more -n 3 '+source)
                t.until(file_prompt(3))
                require(not termios.tcgetattr(t.master)[3] & termios.ISIG)
                t.send(b'\x03')
                t.done(0)
                t.send('\n')            # for the read behind it
        check('PTY ^C is a key as soon as the prompt is there', lambda: terminal_test(interrupt_at_once))

        def live_pipe():
            p = subprocess.Popen([binary, '--noprofile', '--norc', '-c', 'PATH=; more'],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, env=ENV, start_new_session=True)
            try:
                p.stdin.write(b'visible before EOF\n')
                p.stdin.flush()
                require(bool(select.select([p.stdout], [], [], 3)[0]))
                require(os.read(p.stdout.fileno(), 1000) == b'visible before EOF\n')
                p.stdin.close()
                require(p.wait(timeout=3) == 0)
            finally:
                if p.poll() is None:
                    p.kill()
                    p.wait()
        check('held-open pipe emits line before EOF', live_pipe)
    print(f'sol-more: {checks} passed, {len(failures)} failed')
    return bool(failures)


def require(condition):
    assert condition


if __name__ == '__main__':
    raise SystemExit(main())
