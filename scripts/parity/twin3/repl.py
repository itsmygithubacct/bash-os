"""The input bar."""
import os
import signal
import sys
import threading
import time

from engine import Engine
from results import STREAMS, WORDS, complete, diff, raw, text
from settings import BUILDS, TARGETS, Problem
from textsafe import visible

RED, GREEN, YELLOW, DIM, OFF = '\033[31m', '\033[32m', '\033[33m', '\033[2m', '\033[0m'
HELP = """\
A line goes to the shells of all targets in use. A word after : is for the explorer.
  :status              targets, source trees, coding agent, timeout and log
  :use NAME... | all   which targets get the next commands (debian, bash-os, pogo)
  :timeout [SECONDS]   time limit of a command
  :paste               type several lines as one command, end with a line of one dot
  :live COMMAND        run it on the terminals, without comparing, as for full-screen programs
  :again [N]           run the last command, or command N, again
Results
  :show [N]            complete results of the last command, or command N
  :diff [N]            complete differences
  :review              the commands that differed, and notes
  :note [#N] TEXT      write a note, on command N
  :log [on|off]        where the logs are; off keeps commands out of them and the history
Targets
  :interrupt [NAME...] Ctrl-C to the targets in use, or to these
  :reconnect NAME...|all   new connections and shells (:reset is the same for those in use)
  :rebuild [bash-os|pogo]  build the local snapshot and reconnect, both without a name
  :update [--dev|--twin]  choose stable, development or the recorded twin
Window
  :agent [NAME|stop]   choose, change or stop the coding agent
  :focus NAME          go to a pane: agent, debian, bash-os, pogo
  :zoom [NAME]         one pane alone, or all of them again
  :layout              put the panes back in place
  :detach              leave everything running; :quit ends it
Ctrl-C at the prompt clears the line. During a command it interrupts the targets."""


def paint(line):
    color = {'+': GREEN, '-': RED, '@': DIM}.get(line[:1], '')
    return f'{color}{line}{OFF}' if color else line


def summary(record, labels, limit=None):
    """What to say about a finished command, as a list of lines."""
    n, results = record['n'], record['results']
    out = []
    trees = record.get('trees', {})
    if trees.get('bash-os') and trees.get('pogo') and trees['bash-os'] != trees['pogo']:
        out.append(f'{YELLOW}#{n} Bash OS targets have different source trees, see :status{OFF}')
    for role, r in results.items():
        if r['status'] != 'done':
            why = f' ({visible(r["reason"])})' if r.get('reason') else ''
            color = '' if r['status'] == 'started' else YELLOW
            out.append(f'{color}#{n} {labels[role]} {WORDS.get(r["status"], r["status"])}{why}{OFF}')
        elif 'timeout' in r['flags']:
            out.append(f'{YELLOW}#{n} {labels[role]} was stopped after the timeout{OFF}')
        elif 'interrupt' in r['flags']:
            out.append(f'{YELLOW}#{n} {labels[role]} was interrupted{OFF}')
    if record.get('live'):
        return out
    if any(r['status'] == 'done' and not complete(r) for r in results.values()):
        return out + [f'{YELLOW}#{n} incomplete comparison, see :show {n} for partial output{OFF}']
    done = [r for r in results if results[r]['status'] == 'done']
    if any(results[r][s]['size'] > len(raw(results[r], s)) for r in done for s in STREAMS):
        out.append(f'{DIM}#{n} output above the capture limit compared by size and checksum{OFF}')
    if len(done) < 2:
        if done:
            r = results[done[0]]
            out.append(f'{DIM}#{n} {labels[done[0]]}: exit status {r["rc"]}, nothing to compare with{OFF}')
        return out
    first = next(iter(results))
    if len(done) == len(results) and not any(record['differs'].values()):
        return out + [f'{GREEN}#{n} same on {" and ".join(done) if len(done) == 2 else "all three"}{OFF}, '
                      f'exit status {results[first]["rc"]}']
    seen = []
    for role, what in record['differs'].items():
        if role not in done or first not in done:
            continue
        r = results[role]
        if not what:
            out.append(f'{GREEN}#{n} {labels[role]}: same as {labels[first]}{OFF}, exit status {r["rc"]}')
            continue
        out.append(f'{YELLOW}#{n} {labels[role]}: {", ".join(what)} differs from {labels[first]}{OFF}')
        twin = next((o for o in seen if results[o]['rc'] == r['rc'] and results[o]['flags'] == r['flags']
                     and all(results[o][s] == r[s] for s in STREAMS)), None)
        if twin:
            out.append(f'  {DIM}the same as {labels[twin]}{OFF}')
            continue
        seen.append(role)
        lines = diff(results[first], r, (first, role), limit is not None)
        shown = lines if limit is None else lines[:limit]
        out += ['  ' + paint(l if limit is None or len(l) < 200 else l[:200] + '...') for l in shown]
        if len(lines) > len(shown):
            out.append(f'  {DIM}{len(lines) - len(shown)} more lines, see :diff{OFF}')
    return out


class Bar:
    def __init__(self, settings, screen):
        self.settings, self.screen = settings, screen
        self.engine = Engine(settings, 'bar')
        self.targets, self.timeout, self.logged = list(TARGETS), settings.timeout, True
        self.recent, self.last = {}, None
        self.history = None

    # Line editing ---------------------------------------------------------------------
    def edit(self):
        try:
            import readline
        except ImportError:
            return
        self.history = readline
        words = sorted(':' + n[3:] for n in dir(self) if n.startswith('do_'))
        names = [*TARGETS, 'agent', 'all', *self.settings.agents]

        def complete(text, state):
            # Only our own words: the files of this computer are not those of the targets.
            if not readline.get_line_buffer().startswith(':'):
                return None
            options = words if readline.get_begidx() == 0 else names
            found = [w for w in options if w.startswith(text)]
            return found[state] if state < len(found) else None

        readline.set_completer(complete)
        readline.set_completer_delims(' ')
        readline.parse_and_bind('tab: complete')
        readline.set_history_length(5000)
        readline.set_auto_history(False)
        try:
            readline.read_history_file(self.settings.state / 'history')
        except OSError:
            pass

    def remember(self, line):
        if self.history and self.logged and '\n' not in line:
            n = self.history.get_current_history_length()
            if not n or self.history.get_history_item(n) != line:
                self.history.add_history(line)
                try:
                    self.history.write_history_file(self.settings.state / 'history')
                except OSError:
                    pass

    def watch_size(self):
        """Keep the layout when the window changes, not when the user moves a border."""
        own = window = None
        while True:
            try:
                new = os.get_terminal_size(0)
                if new != own:
                    own = new
                    now = self.screen.tmux('display-message', '-p', '-t', os.environ['TMUX_PANE'],
                                           '#{window_width} #{window_height}')
                    if now != window:
                        self.screen.arrange()
                        window, own = now, os.get_terminal_size(0)
            except (OSError, KeyError, Problem):
                pass
            time.sleep(0.5)

    def run(self):
        self.edit()
        threading.Thread(target=self.watch_size, daemon=True).start()
        print(f'Commands go to the three targets. :help lists the rest. Log: {self.engine.log.folder}')
        ends = 0
        while True:
            using = '' if len(self.targets) == len(TARGETS) else ' ' + '+'.join(self.targets)
            quiet = '' if self.logged else ' not logged'
            try:
                line = input(f'twin3{using}{quiet}> ')
                ends = 0
            except KeyboardInterrupt:
                print()
                continue
            except EOFError:
                ends += 1
                if ends > 20:           # the terminal is gone
                    return
                print('\n:detach leaves everything running, :quit ends it')
                time.sleep(0.1)
                continue
            if not line.strip():
                continue
            self.remember(line)
            try:
                self.handle(line)
            except Problem as e:
                print(f'{YELLOW}{visible(str(e))}{OFF}')
            except (KeyboardInterrupt, EOFError):
                print()
            except OSError as e:
                print(f'{RED}{visible(str(e))}{OFF}')

    def handle(self, line):
        # ": ..." and ":" alone are commands of the shell.
        if line[0] != ':' or not line[1:2].isalpha():
            self.command(line)
            return
        word, _, rest = line[1:].partition(' ')
        action = getattr(self, 'do_' + word, None)
        if not action:
            raise Problem(f'there is no :{word}, see :help')
        action(rest.strip())

    # Commands ---------------------------------------------------------------------------
    def command(self, command, live=False):
        record = self.engine.send(command, self.targets, self.timeout, live, self.logged)
        self.recent[record['n']] = record
        while len(self.recent) > 50:
            del self.recent[next(iter(self.recent))]
        self.last = record['n']
        rows = os.get_terminal_size(1).lines if os.isatty(1) else 24
        for line in summary(record, self.settings.labels, max(4, rows - 4)):
            print(line)

    def find(self, arg):
        n = arg.lstrip('#')
        if n and not n.isdecimal():
            raise Problem('give the number of a command')
        number = int(n) if n else self.last
        return self.recent.get(number) or self.engine.log.find(number)

    def names(self, arg, allowed, everything):
        names = arg.split()
        if names == ['all']:
            return list(everything)
        for name in names:
            if name not in allowed:
                raise Problem(f'{name} is not one of ' + ', '.join(allowed))
        return [n for n in allowed if n in names]

    def sure(self, question):
        print(f'{question} Type yes to go on: ', end='', flush=True)
        try:
            return input().strip() == 'yes'
        except (EOFError, KeyboardInterrupt):
            print()
            return False

    def do_help(self, arg):
        print(HELP)

    def do_status(self, arg):
        for role in TARGETS:
            s = self.engine.status(role)
            more = ''
            if s['state'] == 'off' and s.get('exit') is not None:
                more = f', ended with status {s["exit"]}'
            elif s['state'] == 'running':
                more = f' command {s["job"]}'
            elif s.get('pending'):
                more = ', unsent text in its pane'
            shell = f'  Bash {visible(s["shell"])}' if s.get('shell') else ''
            used = '' if role in self.targets else '  (not in use)'
            state = {'off': 'not connected'}.get(s['state'], s['state'])
            tree = f'  tree {s["tree"]}' if s.get('tree') else ''
            print(f'{role:8} {state}{more}{shell}{tree}{used}')
        try:
            a = self.engine.agent()
            print(f'agent    {a["agent"] or "none running"}')
        except Problem as e:
            print(f'agent    {e}')
        print(f'timeout  {self.timeout:g} s')
        print(f'log      {self.engine.log.folder}{"" if self.logged else " (off)"}')

    def do_use(self, arg):
        if arg:
            self.targets = self.names(arg, TARGETS, TARGETS)
        print('commands go to ' + ', '.join(self.settings.labels[t] for t in self.targets))

    def do_timeout(self, arg):
        if arg:
            try:
                value = float(arg)
            except ValueError:
                value = 0
            if not 1 <= value <= 86400:
                raise Problem('the timeout is a number of seconds from 1 to 86400')
            self.timeout = value
        print(f'timeout {self.timeout:g} s')

    def do_paste(self, arg):
        lines = []
        while (line := input('... ')) != '.':
            lines.append(line)
        text = '\n'.join(lines)
        if text.strip():
            self.command(text)

    def do_live(self, arg):
        if not arg:
            raise Problem(':live needs a command')
        self.command(arg, live=True)
        print(f'{DIM}:focus NAME goes to a pane; the border shows when it is ready again{OFF}')

    def do_again(self, arg):
        record = self.find(arg)
        print(f'{DIM}{visible(record["command"])}{OFF}')
        self.command(record['command'], record.get('live', False))

    # Results ------------------------------------------------------------------------------
    def do_show(self, arg):
        record = self.find(arg)
        print(f'{DIM}#{record["n"]} {record["time"]}{OFF}\n{visible(record["command"])}')
        for role, r in record['results'].items():
            label = self.settings.labels[role]
            if r['status'] != 'done':
                print(f'{YELLOW}{label} {WORDS.get(r["status"], r["status"])}{OFF}')
                continue
            print(f'{YELLOW}{label}, exit status {r["rc"]}{OFF}')
            for s in STREAMS:
                value = text(r, s)
                if value:
                    print((RED if s == 'stderr' else '') + value + OFF, end='' if value.endswith('\n') else '\n')

    def do_diff(self, arg):
        for line in summary(self.find(arg), self.settings.labels):
            print(line)

    def do_review(self, arg):
        total = found = 0
        for e in self.engine.log.entries():
            if 'note' in e:
                print(f'{DIM}note{" on #%s" % e["about"] if e["about"] else ""}: {visible(e["note"])}{OFF}')
            elif 'command' in e and not e.get('live'):
                total += 1
                what = [f'{r} {", ".join(w)}' for r, w in e['differs'].items() if w]
                if what:
                    found += 1
                    line = visible(e['command']).replace('\n', ' ')
                    print(f'#{e["n"]} {line[:120]}  {YELLOW}{"; ".join(what)}{OFF}')
        print(f'{found} of {total} logged commands differed, see {self.engine.log.differences}')

    do_diffs = do_review

    def do_note(self, arg):
        n = None
        if arg.startswith('#'):
            first, _, arg = arg.partition(' ')
            n = self.find(first)['n']
        if not arg:
            raise Problem(':note needs a text')
        self.engine.log.note(arg, n)

    def do_log(self, arg):
        if arg in ('on', 'off'):
            self.logged = arg == 'on'
        elif arg:
            raise Problem(':log takes on or off')
        print(f'{"logging to" if self.logged else "not logging; the log is in"} {self.engine.log.folder}')

    # Targets --------------------------------------------------------------------------------
    def do_interrupt(self, arg):
        for role in self.names(arg, TARGETS, TARGETS) if arg else self.targets:
            problem = self.engine.interrupt(role)
            if problem:
                print(f'{role}: {problem}')

    def do_reconnect(self, arg):
        if not arg:
            raise Problem(':reconnect needs ' + ', '.join(TARGETS) + ' or all')
        self.connect(self.names(arg, TARGETS, TARGETS))

    def do_reset(self, arg):
        self.connect(self.names(arg, TARGETS, TARGETS) if arg else self.targets)

    def connect(self, roles):
        self.engine.reconnect(roles)
        self.settle(roles)

    def settle(self, roles):
        print('connecting ' + ', '.join(roles) + '; nothing is run again')
        for role, s in self.engine.wait_ready(roles, 15).items():
            state = {'off': 'not connected'}.get(s['state'], s['state'])
            print(f'{role}: {state}')

    def do_rebuild(self, arg):
        if len(arg.split()) > 1:
            raise Problem(':rebuild takes one of ' + ', '.join(BUILDS) + ', or nothing for both')
        self.build('rebuild', arg or 'all', [])

    def do_update(self, arg):
        if arg not in ('', '--dev', '--twin'):
            raise Problem('use :update, :update --dev or :update --twin')
        self.build('update', 'all', [arg] if arg else [])

    def build(self, action, which, extra):
        status, path, roles = self.engine.build(
            action, which, extra, lambda t: print(t, end='', flush=True))
        if status:
            print(f'{RED}{action} failed with status {status}{OFF}; the connections were left alone. Log: {path}')
        else:
            print(f'{GREEN}{action} finished{OFF}, log: {path}')
            self.settle(roles)

    # Window and agent ---------------------------------------------------------------------------
    def do_agent(self, arg):
        now = self.engine.agent()
        if not arg:
            print(f'running: {now["agent"] or "none"}. '
                  f'Choices: {", ".join(self.settings.agents) or "none, add some to the configuration"}')
            return
        if arg != 'stop' and arg not in self.settings.agents:
            raise Problem(f'{arg} is not one of the agents: {", ".join(self.settings.agents) or "none configured"}')
        ends = None
        if now['agent']:
            what = 'stop it' if arg == 'stop' else f'stop it and start {arg}'
            if not self.sure(f'{now["agent"]} is running. This will {what}.'):
                print('left alone')
                return
            ends = now['conn']
        elif arg == 'stop':
            print('no agent is running')
            return
        if arg == 'stop':
            self.engine.agent('stop', ends=ends)
            print('stopped')
        else:
            self.engine.agent('start', name=arg, ends=ends)
            print(f'started {arg}, :focus agent goes there')

    def role(self, arg):
        if arg not in ('agent', 'bar', *TARGETS):
            raise Problem('the panes are agent, bar, ' + ', '.join(TARGETS))
        return arg

    def do_focus(self, arg):
        self.screen.focus(self.role(arg))

    def do_zoom(self, arg):
        self.screen.zoom(self.role(arg) if arg else None)

    def do_layout(self, arg):
        if not self.screen.arrange():
            print('the panes stay as they are: the window is too small, zoomed or has other panes')

    def do_detach(self, arg):
        self.screen.detach()

    def do_quit(self, arg):
        try:
            agent = self.engine.agent()['agent']
        except Problem:
            agent = None
        if self.sure('This ends the three connections' + (f' and {agent}.' if agent else '.')):
            print('ending')
            self.engine.shutdown()
            self.screen.close()


def main(settings, screen):
    if not os.isatty(0):
        raise Problem('the input bar needs a terminal')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    signal.signal(signal.SIGHUP, lambda *_: sys.exit(1))
    Bar(settings, screen).run()
