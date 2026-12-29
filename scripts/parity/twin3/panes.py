"""The processes in the target and agent panes.

Each one starts a program on a terminal of its own and passes keys and output
between that terminal and the pane. It takes requests on a private socket.
"""
import base64
import fcntl
import json
import os
import pty
import re
import secrets
import selectors
import signal
import socket
import struct
import sys
import termios
import time
import tty

from settings import Problem
from textsafe import Stream, cksum, decode, visible
import wire

DIM, RED, YELLOW, OFF = '\033[2m', '\033[31m', '\033[33m', '\033[0m'
# Undo what a full-screen program may have left: alternate screen, hidden
# cursor, application keys, mouse reports, bracketed paste and colours.
PLAIN_SCREEN = '\033[?1049l\033[?1l\033>\033[?25h\033[?1000l\033[?1002l\033[?1003l\033[?1006l\033[?2004l\033[0m'
# What a terminal sends by itself: answers to queries and focus reports.
REPLIES = re.compile(rb'\x1b\[[?>=]?[0-9;]*[cRn]|\x1b\[\?[0-9;]*\$y|\x1b\[[IO]|\x1b[\]P][^\x07\x1b]*(?:\x07|\x1b\\)')
ACCEPT = 15             # seconds for a target to take a typed line
GRACE = 3               # seconds between the attempts to end a command
SHOWN = 300             # lines of captured output shown in a pane


def text_of(raw):
    return visible(decode(raw))


class Child:
    """A program on its own terminal and in its own session."""

    def __init__(self, argv, env, cwd, size):
        self.status = None
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                signal.set_wakeup_fd(-1)
                for name in ('HUP', 'INT', 'QUIT', 'TERM', 'PIPE', 'CHLD', 'WINCH', 'TSTP', 'XFSZ'):
                    signal.signal(getattr(signal, 'SIG' + name), signal.SIG_DFL)
                self.fd = 0
                self.resize(size)
                if cwd:
                    os.chdir(cwd)
                os.execvpe(argv[0], argv, env)
            except BaseException as e:
                os.write(2, f'twin3: cannot start {visible(argv[0])}: {getattr(e, "strerror", None) or e}\r\n'.encode())
            finally:
                os._exit(127)
        os.set_blocking(self.fd, False)

    def resize(self, size):
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', size.lines, size.columns, 0, 0))

    def signal(self, number):
        if self.status is None:
            try:
                os.killpg(self.pid, number)
            except OSError:
                pass

    def poll(self):
        """The exit status once it has ended. A stopped program is continued."""
        while self.status is None:
            try:
                pid, status = os.waitpid(self.pid, os.WNOHANG | os.WUNTRACED)
            except ChildProcessError:
                self.status = 255
                break
            if not pid:
                break
            if os.WIFSTOPPED(status):
                self.signal(signal.SIGCONT)
                break
            self.status = os.waitstatus_to_exitcode(status)
        return self.status

    def read(self):
        """New output, b'' if there is none now, None when the terminal is closed."""
        try:
            return os.read(self.fd, 65536) or None
        except BlockingIOError:
            return b''
        except OSError:
            return None

    def end(self):
        for number in (signal.SIGHUP, signal.SIGTERM, signal.SIGKILL):
            self.signal(number)
            limit = time.monotonic() + GRACE
            while self.poll() is None and time.monotonic() < limit:
                self.read()
                time.sleep(0.02)
            if self.status is not None:
                break
        os.close(self.fd)


class Client:
    def __init__(self, sock):
        self.sock, self.inbox, self.outbox, self.closing = sock, bytearray(), bytearray(), False
        sock.setblocking(False)

    def fileno(self):
        return self.sock.fileno()

    def send(self, answer, last=True):
        if not self.closing:
            self.outbox += json.dumps(answer).encode() + b'\n'
            self.closing = last


class Pane:
    """The event loop that both kinds share."""

    def __init__(self, settings, role):
        self.settings, self.role = settings, role
        self.child, self.typed, self.clients = None, bytearray(), set()
        self.quit, self.resized, self.label = False, False, None
        self.conn, self.exit, self.since = '', None, time.time()

    # What the kinds define
    def begin(self): pass
    def output(self, data): pass
    def keys(self, data): pass
    def ended(self, status): pass
    def request(self, client, message): pass
    def tick(self): return None
    def state_label(self): return ''

    def show(self, text):
        self.write(text.replace('\n', '\r\n').encode('utf-8', 'backslashreplace'))

    def write(self, raw):
        while raw:
            try:
                raw = raw[os.write(1, raw):]
            except OSError:
                self.quit = True
                return

    def start(self, argv, env, cwd=None):
        self.typed.clear()
        termios.tcflush(0, termios.TCIFLUSH)
        self.conn, self.exit, self.since = secrets.token_hex(4), None, time.time()
        self.child = Child(argv, env, cwd, os.get_terminal_size(0))

    def stop(self):
        """End the program and tell the kind about it."""
        if self.child:
            child, self.child = self.child, None
            self.typed.clear()
            child.end()
            self.exit, self.since = child.status, time.time()
            self.ended(child.status)

    def collect(self):
        """Output first, then the end of the program if it has come."""
        for _ in range(16):
            data = self.child.read()
            if not data:
                break
            self.output(data)
        else:
            return
        if data is None or self.child.poll() is not None:
            for _ in range(256):                    # what came before it ended
                data = self.child.read()
                if not data:
                    break
                self.output(data)
            self.stop()

    def run(self):
        lock = open(self.settings.run / (self.role + '.lock'), 'a')
        limit = time.monotonic() + 15
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.monotonic() > limit:
                    raise Problem(f'another {self.role} pane is still running') from None
                time.sleep(0.1)
        path = self.settings.socket(self.role)
        path.unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind(os.fspath(path))
        listener.listen(16)
        listener.setblocking(False)

        waker, wake = socket.socketpair()
        waker.setblocking(False)
        wake.setblocking(False)

        def leave(*_):
            self.quit = True

        def resize(*_):
            self.resized = True

        signal.signal(signal.SIGHUP, leave)
        signal.signal(signal.SIGTERM, leave)
        signal.signal(signal.SIGWINCH, resize)
        signal.signal(signal.SIGCHLD, lambda *_: None)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTSTP, signal.SIG_IGN)
        signal.set_wakeup_fd(wake.fileno(), warn_on_full_buffer=False)
        saved = termios.tcgetattr(0)
        tty.setraw(0)
        try:
            self.begin()
            while not self.quit:
                self.turn(listener, waker)
        finally:
            path.unlink(missing_ok=True)
            self.stop()
            for c in list(self.clients):
                self.drop(c)
            termios.tcsetattr(0, termios.TCSANOW, saved)

    def turn(self, listener, waker):
        self.update_label()
        wait = self.tick()
        with selectors.DefaultSelector() as sel:
            sel.register(0, selectors.EVENT_READ)
            sel.register(waker, selectors.EVENT_READ)
            sel.register(listener, selectors.EVENT_READ)
            child = self.child
            if child:
                sel.register(child.fd, selectors.EVENT_READ | (selectors.EVENT_WRITE if self.typed else 0))
            for c in self.clients:
                sel.register(c, selectors.EVENT_READ | (selectors.EVENT_WRITE if c.outbox else 0))
            events = sel.select(5 if wait is None else max(0.0, min(wait, 5)))
        for key, mask in events:
            if self.quit:
                break
            f = key.fileobj
            if f is waker:
                while True:
                    try:
                        if not waker.recv(4096):
                            break
                    except OSError:
                        break
            elif f is listener:
                try:
                    self.clients.add(Client(listener.accept()[0]))
                except OSError:
                    pass
            elif isinstance(f, Client):
                self.serve(f, mask)
            elif f == 0:
                try:
                    data = os.read(0, 65536)
                except OSError:
                    data = b''
                if not data:
                    self.quit = True
                    return
                self.keys(data)
            elif child is self.child and mask & selectors.EVENT_WRITE and self.typed:
                try:
                    del self.typed[:os.write(child.fd, self.typed)]
                except BlockingIOError:
                    pass
                except OSError:
                    self.typed.clear()
        if self.resized:
            self.resized = False
            if self.child:
                self.child.resize(os.get_terminal_size(0))
        if self.child:
            self.collect()

    def serve(self, client, mask):
        try:
            if mask & selectors.EVENT_WRITE and client.outbox:
                del client.outbox[:client.sock.send(client.outbox)]
            if mask & selectors.EVENT_READ:
                data = client.sock.recv(65536)
                if not data:
                    self.drop(client)
                    return
                client.inbox += data
        except BlockingIOError:
            return
        except OSError:
            self.drop(client)
            return
        if len(client.inbox) > 1 << 20:
            self.drop(client)
        elif b'\n' in client.inbox and not client.closing:
            line, _, rest = bytes(client.inbox).partition(b'\n')
            client.inbox = bytearray(rest)
            try:
                message = json.loads(line)
                self.request(client, message)
            except Problem as e:
                client.send({'error': str(e)})
            except (ValueError, KeyError, TypeError) as e:
                client.send({'error': f'not a valid request ({type(e).__name__})'})
        # A shutdown request ends the event loop before its next write turn.
        if self.quit and client.closing and client.outbox:
            try:
                client.sock.settimeout(1)
                client.sock.sendall(client.outbox)
            except OSError:
                pass
            self.drop(client)
            return
        if client.closing and not client.outbox:
            self.drop(client)

    def drop(self, client):
        self.clients.discard(client)
        client.sock.close()

    def update_label(self):
        label = self.state_label()
        if label != self.label:
            self.label = label
            from screen import Screen
            Screen(self.settings).set_state(label)


class Job:
    """One command on its way through a target."""

    def __init__(self, message, client):
        self.id, self.n, self.command = message['id'], int(message['n']), message['command']
        wire.check_command(self.command)
        if not re.fullmatch('[0-9]{1,12}[.][0-9a-f]{8}', self.id):
            raise Problem('not a valid command id')
        self.capture = message['capture']
        if self.capture is not None and not 1024 <= self.capture <= 4 << 20:
            raise Problem('not a valid capture size')
        self.timeout = float(message['timeout'])
        self.lines = wire.lines(self.id, self.command, self.capture)
        self.next, self.taken, self.running = 0, True, False
        self.limit = time.monotonic() + ACCEPT
        self.started = self.tries = 0
        self.flags, self.result, self.over = set(), {}, False
        self.client = client


class TargetPane(Pane):
    def __init__(self, settings, role):
        super().__init__(settings, role)
        self.state, self.pending, self.job, self.last = 'off', False, None, None
        self.shell, self.tree, self.used, self.stream = None, None, set(), None
        self.replacing = False

    def begin(self):
        self.connect()

    def state_label(self):
        if self.state == 'running' and self.job:
            return f'running {self.job.n}'
        if self.state == 'ready' and self.pending:
            return 'unsent text'
        return {'off': 'not connected'}.get(self.state, self.state)

    def note(self, text, color=DIM):
        self.show(f'\r\n{color}[{text}]{OFF}\n')

    def connect(self):
        self.replacing = True
        self.stop()
        self.replacing = False
        token = secrets.token_hex(16)
        self.stream = Stream(token, self.settings.capture * 4 // 3 + 4096)
        self.state, self.pending, self.shell, self.last = 'connecting', False, None, None
        self.tree = None
        self.note(f'connecting to {self.settings.labels[self.role]}, Ctrl-C gives up')
        init = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'target-init.bash')
        self.start(self.settings.adapter + ['connect', self.role],
                   dict(os.environ, TWIN3_TOKEN=token, TWIN3_INIT=init))

    def ended(self, status):
        self.state, self.pending = 'off', False
        self.tree = None
        self.show(PLAIN_SCREEN)
        self.finish('ended')
        if self.replacing:
            return
        self.note(f'the connection ended with status {status}; '
                  f':reconnect {self.role} in the input bar opens a new one', YELLOW)

    # Keys -----------------------------------------------------------------------
    def keys(self, data):
        if self.state == 'off':
            return
        if self.state == 'connecting':
            # Nothing but the shell of the target may read what is typed.
            if b'\x03' in data:
                self.typed += b'\x03'
            return
        if self.state == 'sending':
            self.write(b'\a')
            return
        self.typed += data
        own = REPLIES.sub(b'', data)
        if not own:
            return
        tail = re.split(rb'[\r\n\x03\x04]', own)
        self.pending = bool(tail[-1])
        if len(tail) > 1 and self.state == 'ready':
            self.state = 'busy'

    # Output ---------------------------------------------------------------------
    def output(self, data):
        for kind, value in self.stream.feed(data):
            if kind == 'record':
                self.record(value)
            elif self.state != 'sending':       # the echo of what we typed is dropped
                self.write(value)

    def record(self, r):
        kind, job = r[0], self.job
        if kind == 'hello':
            if self.state == 'connecting' and self.shell is None:
                if r[1:2] == ['1']:
                    self.shell = (r[2] if len(r) > 2 else '') or 'unknown'
                    if len(r) == 4 and re.fullmatch('[0-9a-f]{40}', r[3]):
                        self.tree = r[3]
                else:
                    self.note('the target has another version of target-init.bash; install the current one', RED)
        elif self.shell is None:
            return
        elif kind == 'prompt':
            self.prompt(r[1] if len(r) > 1 else '')
        elif not job or r[1:2] != [job.id]:
            return
        elif kind == 'got' and self.state == 'sending':
            if r[2:3] == [str(job.next - 1)]:
                job.taken = True
        elif kind == 'begin' and self.state == 'sending' and job.next == len(job.lines):
            self.state, job.running, job.started = 'running', True, time.monotonic()
            job.limit = None if job.capture is None else job.started + job.timeout
            self.show(text_of(job.command.encode('utf-8', 'surrogateescape')) + f'{DIM}   # {job.n}{OFF}\n')
            if job.client:
                job.client.send({'event': 'started'}, last=job.capture is None)
        elif kind == 'refused' and self.state == 'sending':
            self.state = 'busy'
            self.finish('refused')
        elif kind in ('res', 'out', 'err') and job.running:
            job.result[kind] = r[2:]
        elif kind == 'end' and job.running:
            job.over = True

    def prompt(self, status):
        self.last = status
        job = self.job
        if self.state == 'sending':
            if not job.taken:
                self.finish('refused')
            elif job.next == len(job.lines):
                self.finish('refused')      # a prompt, but it never began
            else:
                self.type_next()
                return
        elif job and job.running:
            self.finish('done')
        self.state = 'ready'

    def type_next(self):
        job = self.job
        self.typed += job.lines[job.next]
        job.next += 1
        # Only the pieces are confirmed; the last line answers with "begin".
        job.taken = job.next == len(job.lines)
        job.limit = time.monotonic() + ACCEPT

    # Results --------------------------------------------------------------------
    def finish(self, status):
        job, self.job = self.job, None
        if not job:
            return
        answer = {'event': 'done', 'status': status, 'flags': sorted(job.flags)}
        if status == 'refused' or not job.running:
            answer['status'] = 'refused' if status == 'refused' else 'unconfirmed'
            if job.next < len(job.lines):
                answer['status'] = 'refused'
        elif job.capture is None:
            self.show(f'{DIM}[exit {visible(self.last or "?")}]{OFF}\n')
        else:
            answer['seconds'] = round(time.monotonic() - job.started, 2)
            if status == 'done':
                self.unpack(job, answer)
            if status == 'done' and answer['status'] != 'done':
                self.note('the output did not arrive intact', RED)
        if job.client:
            job.client.send(answer)

    def unpack(self, job, answer):
        """Check the capture and show it."""
        try:
            status, *sums = job.result['res']
            answer['rc'] = int(status)
            for name, key, summary in zip(('stdout', 'stderr'), ('out', 'err'), sums, strict=True):
                crc, size = map(int, summary.split())
                raw = base64.b64decode(job.result[key][0], validate=True)
                if len(raw) != min(size, job.capture) or len(raw) == size and cksum(raw) != crc:
                    raise ValueError(name)
                answer[name] = {'data': base64.b64encode(raw).decode(), 'size': size, 'cksum': crc}
                self.show_capture(raw, size, RED if key == 'err' else '')
            if not job.over:
                raise ValueError('end')
        except (KeyError, IndexError, ValueError):
            answer['status'] = 'damaged'
            return
        how = ', stopped after the timeout' if 'timeout' in job.flags else ''
        how = how or (', interrupted' if 'interrupt' in job.flags else '')
        self.show(f'{DIM}[exit {answer["rc"]}{how}, {answer["seconds"]:g} s]{OFF}\n')

    def show_capture(self, raw, size, color):
        if not raw:
            return
        parts = text_of(raw).split('\n')
        end = parts.pop()
        cut = len(parts) - SHOWN
        self.show(color + ''.join(p[:2000] + '\n' for p in parts[:SHOWN]) + (end[:2000] if cut <= 0 else '') + OFF)
        if cut > 0:
            self.show(f'{DIM}(and {cut} more lines){OFF}\n')
        elif size > len(raw):
            self.show(f'\n{DIM}(the first {len(raw)} of {size} bytes){OFF}\n')
        elif end:
            self.show(f'\n{DIM}(no newline at the end){OFF}\n')

    def tick(self):
        """Deadlines. Returns the seconds until the next one."""
        job = self.job
        if not job or job.limit is None:
            return None
        now = time.monotonic()
        if now < job.limit:
            return job.limit - now
        if not job.running:
            # It may have taken the line, so nothing is sent again.
            self.finish('unconfirmed')
            self.state = 'busy'
            self.note('the target did not answer; see what it is doing before going on', RED)
            return None
        job.flags.add('timeout')
        job.tries += 1
        if job.tries > 2:
            job.limit = None
            if job.client:
                job.client.send({'event': 'done', 'status': 'stuck', 'flags': sorted(job.flags),
                                 'seconds': round(now - job.started, 2)})
                job.client = None
            return None
        self.typed += b'\x03' if job.tries == 1 else b'\x03\x1c'
        job.limit = now + GRACE
        return GRACE

    # Requests -------------------------------------------------------------------
    def drop(self, client):
        super().drop(client)
        if self.job and self.job.client is client:
            self.job.client = None      # it goes on, and its result stays in the pane

    def request(self, client, m):
        op = m['op']
        if op == 'status':
            client.send({'state': self.state, 'pending': self.pending, 'conn': self.conn, 'shell': self.shell,
                         'tree': self.tree,
                         'last': self.last, 'exit': self.exit, 'since': self.since,
                         'job': self.job.n if self.job else None})
        elif op == 'connect':
            self.connect()
            client.send({'conn': self.conn})
        elif op == 'interrupt':
            if m.get('conn') not in (None, self.conn) or self.state in ('off', 'sending'):
                raise Problem('nothing to interrupt')
            if self.job:
                self.job.flags.add('interrupt')
            self.typed += b'\x03'
            self.pending = False
            if self.state == 'ready':
                self.state = 'busy'
            client.send({'ok': True})
        elif op == 'send':
            if self.state != 'ready' or m['conn'] != self.conn:
                raise Problem('it is no longer at the same prompt')
            if self.pending:
                raise Problem('there is unsent text in its pane')
            job = Job(m, client)
            if job.id in self.used:
                raise Problem('this command was already sent')
            self.used.add(job.id)
            self.job, self.state = job, 'sending'
            self.type_next()
        elif op == 'shutdown':
            client.send({'ok': True})
            self.stop()
            self.quit = True
        else:
            raise Problem('unknown request')


class AgentPane(Pane):
    name = None

    def begin(self):
        self.idle()
        if self.settings.agent:
            self.launch(self.settings.agent)

    def state_label(self):
        return self.name if self.child else 'none running'

    def idle(self):
        names = ', '.join(self.settings.agents) or 'none configured'
        self.show(f'\r\nNo coding agent is running.\nType :agent NAME in the input bar to start one: {names}\n')

    def launch(self, name):
        self.name = name
        self.show(f'\r\n{DIM}[starting {name}]{OFF}\n')
        self.start(self.settings.agents[name], dict(os.environ, TWIN3_CONFIG=self.settings.path),
                   self.settings.workdir)

    def output(self, data):
        self.write(data)

    def keys(self, data):
        if self.child:
            self.typed += data

    def ended(self, status):
        self.show(f'{PLAIN_SCREEN}\r\n{YELLOW}[{self.name} ended with status {status}]{OFF}\n')
        self.name = None
        self.idle()

    def request(self, client, m):
        op = m['op']
        if op == 'status':
            client.send({'state': 'running' if self.child else 'idle', 'agent': self.name, 'conn': self.conn,
                         'since': self.since, 'exit': self.exit})
        elif op in ('start', 'stop'):
            # The caller names the agent it means to end, so a newer one is safe.
            if self.child and m.get('ends') != self.conn:
                raise Problem(f'{self.name} is running')
            if op == 'start' and m['name'] not in self.settings.agents:
                raise Problem('the agent pane does not know this agent; it was added after the start')
            self.stop()
            if op == 'start':
                self.launch(m['name'])
            client.send({'ok': True})
        elif op == 'shutdown':
            client.send({'ok': True})
            self.stop()
            self.quit = True
        else:
            raise Problem('unknown request')


def main(settings, role):
    if not os.isatty(0) or not os.isatty(1):
        raise Problem('a pane needs a terminal')
    sys.stdout.flush()
    (AgentPane if role == 'agent' else TargetPane)(settings, role).run()
