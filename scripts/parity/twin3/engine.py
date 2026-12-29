"""Sending one command to several targets, and running the adapter's builds."""
import codecs
import contextlib
import os
import secrets
import select
import signal
import subprocess
import time

from results import Log, compare, now
from settings import BUILDS, TARGETS, Problem
from textsafe import visible
import wire

ANSWER = 20         # seconds for a pane to end one program and start another


@contextlib.contextmanager
def interrupts():
    """Collect Ctrl-C in a list instead of leaving the work half done."""
    hits = []
    old = signal.signal(signal.SIGINT, lambda *_: hits.append(1))
    try:
        yield hits
    finally:
        signal.signal(signal.SIGINT, old)


class Engine:
    def __init__(self, settings, source):
        self.settings, self.source = settings, source
        self.log = Log(settings)

    # State ---------------------------------------------------------------------------
    def status(self, role):
        try:
            return wire.ask(self.settings.socket(role), {'op': 'status'})
        except Problem as e:
            return {'state': 'no pane', 'why': str(e)}

    def why_not(self, role, s):
        """Why a command cannot go to this target now, or None."""
        label = self.settings.labels[role]
        if s['state'] == 'ready':
            if s['pending']:
                return (f'{label} has unsent text in its pane; finish it there, '
                        f'or :interrupt {role} clears it')
            return None
        return {
            'off': f'{label} is not connected; :reconnect {role}, or :use the others',
            'connecting': f'{label} is still connecting',
            'busy': f'{label} is busy in its pane; wait, or :interrupt {role}',
            'running': f'{label} is still running command {s.get("job")}; wait, or :interrupt {role}',
            'sending': f'{label} is taking another command',
        }.get(s['state'], f'{label} has no pane; run twin3.py again to put it back')

    def wait_ready(self, roles, seconds):
        limit = time.monotonic() + seconds
        while True:
            states = {r: self.status(r) for r in roles}
            if all(s['state'] != 'connecting' and s['state'] != 'busy' for s in states.values()) \
                    or time.monotonic() >= limit:
                return states
            time.sleep(0.2)

    # Commands ------------------------------------------------------------------------
    def send(self, command, roles, timeout, live=False, logged=True, wait=2):
        """Run COMMAND once on every target in ROLES. Nothing is ever sent again."""
        wire.check_command(command)
        roles = [r for r in TARGETS if r in roles]
        with self.settings.lock('command', wait, 'another command is still being compared'), interrupts() as hits:
            states = {r: self.status(r) for r in roles}
            reasons = [w for r in roles if (w := self.why_not(r, states[r]))]
            if reasons:
                raise Problem('not sent. ' + '. '.join(reasons))
            n = self.log.number()
            record = {'n': n, 'time': now(), 'source': self.source, 'command': command}
            # These are the connections checked by the send request, even if
            # the adapter has since selected a new build for the next shell.
            record['trees'] = {r: states[r]['tree'] for r in roles if states[r].get('tree')}
            message = {'op': 'send', 'id': wire.new_id(n), 'n': n, 'command': command, 'timeout': timeout,
                       'capture': None if live else self.settings.capture}
            results, links = {}, {}
            for role in roles:
                try:
                    links[role] = wire.Link(self.settings.socket(role), {**message, 'conn': states[role]['conn']})
                except Problem as e:
                    results[role] = {'status': 'refused', 'reason': str(e)}
            count = len(wire.pieces(command)) + 1
            results.update(self.gather(links, timeout + 30 + 15 * count, live, hits))
            record['results'] = {r: results[r] for r in roles}
            if live:
                record['live'] = True
            else:
                record['differs'] = compare(record['results'])
            if logged:
                self.log.save(record)
            return record

    def gather(self, links, seconds, live, hits):
        """Wait for the answers. The first Ctrl-C goes to the targets, the second ends the wait."""
        results, seen, limit = {}, 0, time.monotonic() + seconds
        while len(results) < len(links) and time.monotonic() < limit and len(hits) < 2:
            waiting = {link: role for role, link in links.items() if role not in results}
            for link in select.select(list(waiting), [], [], 0.2)[0]:
                self.take(link, waiting[link], results, live)
            if len(hits) > seen:
                seen = len(hits)
                for role in links:
                    if role not in results:
                        self.interrupt(role)
        for role, link in links.items():
            link.close()
            results.setdefault(role, {'status': 'unwatched' if len(hits) > 1 else 'lost', 'flags': []})
        return results

    @staticmethod
    def take(link, role, results, live):
        got = link.read()
        if got is None:
            results[role] = {'status': 'lost', 'flags': []}
            return
        for m in got:
            if 'error' in m:
                results[role] = {'status': 'refused', 'reason': m['error'], 'flags': []}
            elif m['event'] == 'done':
                m.pop('event')
                results[role] = m
            elif live and m['event'] == 'started':
                results[role] = {'status': 'started', 'flags': []}

    def interrupt(self, role):
        try:
            return wire.ask(self.settings.socket(role), {'op': 'interrupt'}).get('error')
        except Problem as e:
            return str(e)

    def reconnect(self, roles):
        """New shells. A command that is still running there ends without a result."""
        for role in roles:
            answer = wire.ask(self.settings.socket(role), {'op': 'connect'}, ANSWER)
            if 'error' in answer:
                raise Problem(f'{role}: {answer["error"]}')

    # The adapter's rebuild and update --------------------------------------------------
    def build(self, action, which, extra, show):
        """Run ADAPTER ACTION WHICH [EXTRA...]. The targets change only if it succeeds."""
        roles = BUILDS if which == 'all' else (which,)
        if not set(roles) <= set(BUILDS):
            raise Problem(f'{action} takes ' + ', '.join(BUILDS) + ' or all')
        with self.settings.lock('build', 0, 'a rebuild or an update is already running'):
            path = self.log.folder / f'{action}-{time.strftime("%Y%m%d-%H%M%S")}-{secrets.token_hex(2)}.log'
            env = {k: v for k, v in os.environ.items() if not k.startswith('TWIN3_')}
            with open(path, 'x', encoding='utf-8') as log:
                try:
                    p = subprocess.Popen([*self.settings.adapter, action, which, *extra], env=env,
                                         stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.STDOUT, start_new_session=True)
                except OSError as e:
                    raise Problem(f'cannot start the adapter: {e.strerror}') from None
                status = self.follow(p, log, show)
            self.log.append({'time': now(), 'build': action, 'which': which, 'options': list(extra),
                             'status': status, 'log': path.name})
            if status == 0:
                # Keep another build from racing the reconnect. In particular
                # a successful CLI return should mean the panes are usable.
                self.reconnect(roles)
                states = self.wait_ready(roles, 90)
                missing = [r for r in roles if states[r]['state'] != 'ready']
                if missing:
                    raise Problem(f'{action} succeeded but these panes are not ready: '
                                  f'{", ".join(missing)}. See {path}')
        return status, path, roles

    def follow(self, p, log, show):
        decoder = codecs.getincrementaldecoder('utf-8')('surrogateescape')
        fd, stops, ended = p.stdout.fileno(), 0, None

        def out(data, final=False):
            text = decoder.decode(data, final).replace('\r\n', '\n').replace('\r', '\n')
            text = visible(text)
            log.write(text)
            log.flush()
            show(text)

        with interrupts() as hits:
            try:
                while True:
                    if select.select([fd], [], [], 0.2)[0]:
                        data = os.read(fd, 65536)
                        if not data:
                            break
                        out(data)
                    # Something it left behind may hold the pipe open.
                    if p.poll() is not None:
                        ended = ended or time.monotonic()
                        if time.monotonic() - ended > 1:
                            break
                    if len(hits) > stops:
                        stops = self.end(p, stops, show)
                while p.poll() is None:
                    time.sleep(0.05)
                    if len(hits) > stops:
                        stops = self.end(p, stops, show)
                out(b'', True)
                return p.returncode
            finally:
                if p.poll() is None:
                    self.end(p, 1, show)
                p.stdout.close()

    @staticmethod
    def end(p, stops, show):
        show(f'\n(asking the adapter to stop{"" if stops else ", Ctrl-C again insists"})\n')
        with contextlib.suppress(OSError):
            os.killpg(p.pid, signal.SIGTERM if stops else signal.SIGINT)
        return stops + 1

    # The coding agent --------------------------------------------------------------------
    def agent(self, op=None, **more):
        path = self.settings.socket('agent')
        answer = wire.ask(path, {'op': op or 'status', **more}, ANSWER)
        if 'error' in answer:
            raise Problem(answer['error'])
        return answer

    def shutdown(self):
        """End every program that the panes started."""
        for role in ('agent', *TARGETS):
            with contextlib.suppress(Problem):
                wire.ask(self.settings.socket(role), {'op': 'shutdown'}, ANSWER)
