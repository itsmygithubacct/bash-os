"""The tmux session: one window with five panes. No text typed by the user, and
nothing that a target or an agent printed, is ever part of a tmux command."""
import hashlib
import os
import subprocess
import sys

from settings import TARGETS, Problem

ROLES = ('agent', *TARGETS, 'bar')      # also the order of the panes in the window
BORDER = ' #{@twin3_label}#{?#{@twin3_state}, (#{@twin3_state}),} '


def layout(width, height, bar_rows, ids):
    """A tmux layout string, or None when the window is too small for one.

    Agent on the left, three equal rows on the right, the input bar below.
    """
    bar = max(3, min(bar_rows, height // 3))
    top = height - bar - 1
    if top < 8 or width < 20:
        return None
    left = (width - 1) // 2
    right = width - left - 1
    rows, y = [], 0
    for i in range(3):
        rest = 3 - i
        h = (top - y) // rest             # rounded up, less the borders below
        rows.append(f'{right}x{h},{left + 1},{y},{ids[1 + i]}')
        y += h + 1
    body = (f'{width}x{height},0,0[{width}x{top},0,0{{{left}x{top},0,0,{ids[0]},'
            f'{right}x{top},{left + 1},0[{",".join(rows)}]}},{width}x{bar},0,{top + 1},{ids[4]}]')
    c = 0
    for ch in body.encode():
        c = ((c >> 1) + ((c & 1) << 15) + ch) & 0xffff
    return f'{c:04x},{body}'


class Screen:
    def __init__(self, settings):
        self.settings = settings
        self.mark = hashlib.sha256(os.fsencode(settings.state)).hexdigest()[:16]

    # tmux -------------------------------------------------------------------------
    def argv(self, *words):
        socket = ['-L', self.settings.tmux_socket] if self.settings.tmux_socket else []
        # tmux takes a last ; as the end of a command
        return ['tmux', *socket, *(w[:-1] + '\\;' if w.endswith(';') else w for w in words)]

    def tmux(self, *words, check=True):
        try:
            r = subprocess.run(self.argv(*words), stdin=subprocess.DEVNULL, capture_output=True,
                               text=True, errors='replace', timeout=15)
        except FileNotFoundError:
            raise Problem('tmux is not installed') from None
        except subprocess.TimeoutExpired:
            raise Problem('tmux does not answer') from None
        if r.returncode:
            if check:
                raise Problem(f'tmux {words[0]}: {r.stderr.strip() or r.returncode}')
            return None
        return r.stdout.rstrip('\n')

    # What is there ------------------------------------------------------------------
    def session(self):
        """The id of our session, or None. A session of someone else is an error."""
        for line in (self.tmux('list-sessions', '-F', '#{session_id} #{@twin3} #{session_name}',
                               check=False) or '').splitlines():
            ident, mark, name = line.split(' ', 2)
            if name == self.settings.session:
                if mark != self.mark:
                    raise Problem(f'the tmux session {name} belongs to something else, so it is left alone')
                return ident
        return None

    def require(self):
        ident = self.session()
        if not ident:
            raise Problem('the explorer is not open')
        return ident

    def panes(self, ident):
        """{role: (pane id, window id, whether it is dead)}"""
        out = {}
        for line in self.tmux('list-panes', '-s', '-t', ident, '-F',
                              '#{pane_id} #{window_id} #{pane_dead} #{@twin3_role}').splitlines():
            pane, window, dead, role = line.split(' ', 3)
            if role in ROLES:
                out[role] = (pane, window, dead == '1')
        return out

    # Building it --------------------------------------------------------------------
    def program(self, role):
        main = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'twin3.py')
        return [sys.executable, '-I', '-B', main, '--config', self.settings.path, 'pane', role]

    def open(self):
        """Create the session, or put back the panes that are gone."""
        ident = self.session()
        if not ident:
            ident, pane = self.tmux('new-session', '-d', '-s', self.settings.session, '-n', 'parity',
                                    '-x', '200', '-y', '60', '-P', '-F', '#{session_id} #{pane_id}',
                                    *self.program('agent')).split()
            self.tmux('set-option', '-t', ident, '@twin3', self.mark)
            self.tmux('set-option', '-t', ident, 'mouse', 'on')
            self.dress(pane, 'agent')
        have = self.panes(ident)
        if not have:
            raise Problem(f'the session {self.settings.session} has none of the panes of the explorer; close it first')
        for role, (pane, _, dead) in have.items():
            if dead:
                self.tmux('respawn-pane', '-t', pane, *self.program(role))
        for i, role in enumerate(ROLES):
            if role in have:
                continue
            before = [r for r in ROLES[:i] if r in have]
            where = ['-t', have[before[-1]][0]] if before else \
                ['-b', '-t', next(have[r][0] for r in ROLES if r in have)]
            pane = self.tmux('split-window', '-d', *where, '-P', '-F', '#{pane_id}', *self.program(role))
            self.dress(pane, role)
            have[role] = (pane, None, False)
        window = self.panes(ident)['agent'][1]
        for name, value in (('automatic-rename', 'off'), ('pane-border-format', BORDER),
                            ('pane-border-status', 'top')):
            self.tmux('set-option', '-w', '-t', window, name, value)
        self.arrange()
        return ident

    def dress(self, pane, role):
        label = {'agent': 'Coding agent', 'bar': 'Input for the three targets, :help'}.get(role) \
            or self.settings.labels[role]
        for name, value in (('@twin3_role', role), ('@twin3_label', label), ('remain-on-exit', 'on')):
            self.tmux('set-option', '-p', '-t', pane, name, value)
        for name in ('allow-rename', 'allow-set-title', 'allow-passthrough'):       # not in every tmux
            self.tmux('set-option', '-p', '-t', pane, name, 'off', check=False)

    def arrange(self):
        """Apply the layout. False if the window is zoomed, too small or changed by the user."""
        have = self.panes(self.require())
        if set(have) != set(ROLES):
            return False
        width, height, zoomed = self.tmux('display-message', '-p', '-t', have['bar'][0],
                                          '#{window_width} #{window_height} #{window_zoomed_flag}').split()
        shape = layout(int(width), int(height), self.settings.bar_rows, [have[r][0][1:] for r in ROLES])
        if zoomed == '1' or not shape:
            return False
        return self.tmux('select-layout', '-t', have['bar'][1], shape, check=False) is not None

    # Using it -----------------------------------------------------------------------
    def set_state(self, text):
        """The state shown on the border of the pane that calls this."""
        pane = os.environ.get('TMUX_PANE')
        if pane:
            try:
                self.tmux('set-option', '-p', '-t', pane, '@twin3_state', text, check=False)
            except Problem:
                pass

    def pane(self, role):
        have = self.panes(self.require())
        if role not in have:
            raise Problem(f'the {role} pane is gone; run twin3.py again to put it back')
        return have[role][0]

    def focus(self, role):
        self.tmux('select-pane', '-t', self.pane(role))

    def zoom(self, role=None):
        """Show one pane alone, or all of them again."""
        bar = self.pane('bar')
        if self.tmux('display-message', '-p', '-t', bar, '#{window_zoomed_flag}') == '1':
            self.tmux('resize-pane', '-Z', '-t', bar)
            if not role:
                self.arrange()
                return
        if role:
            pane = self.pane(role)
            self.tmux('select-pane', '-t', pane)
            self.tmux('resize-pane', '-Z', '-t', pane)

    def detach(self):
        self.tmux('detach-client', '-s', self.require())

    def close(self):
        self.tmux('kill-session', '-t', self.require())

    def attach(self):
        ident = self.require()
        inside = os.environ.get('TMUX')
        if not inside:
            words = self.argv('attach-session', '-t', ident)
            os.execvp(words[0], words)
        here = os.path.basename(inside.split(',')[0])
        if self.settings.tmux_socket and here != self.settings.tmux_socket:
            raise Problem('it is open, but this terminal is in another tmux server; attach from outside of it')
        self.tmux('switch-client', '-t', ident)
