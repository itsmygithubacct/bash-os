"""The private configuration and the folders of the explorer."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import stat
import time

TARGETS = ('debian', 'bash-os', 'pogo')
BUILDS = ('bash-os', 'pogo')            # what rebuild and update change
LABELS = {'debian': 'Debian VM', 'bash-os': 'Bash OS VM', 'pogo': 'Bash OS Pogoplug hardware'}
HOME = '.local/projects/bash-os/twin3'
DEFAULTS = {
    'session': 'bash-os-parity-live',
    'adapter': None,
    'agents': {},
    'agent': None,
    'workdir': None,
    'labels': {},
    'timeout': 60,
    'capture_bytes': 262144,
    'bar_rows': 8,
    'state_dir': None,
    'tmux_socket': None,
}


class Problem(Exception):
    """Something to tell the user in one line."""


def default_path():
    return os.environ.get('TWIN3_CONFIG') or str(Path.home() / HOME / 'config.json')


def _argv(value, name, absolute):
    if (not isinstance(value, list) or not value
            or not all(isinstance(a, str) and a and '\0' not in a for a in value)):
        raise Problem(f'{name} must be a list of non-empty strings')
    if absolute and not os.path.isabs(value[0]):
        raise Problem(f'{name} must start with an absolute path')
    if not absolute and '/' in value[0] and not os.path.isabs(value[0]):
        raise Problem(f'{name} must start with a program name or an absolute path')
    return value


def _number(value, name, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise Problem(f'{name} must be a number from {low} to {high}')
    return value


class Settings:
    def __init__(self, path=None):
        self.path = os.path.abspath(path or default_path())
        try:
            with open(self.path, encoding='utf-8') as f:
                st = os.fstat(f.fileno())
                # It names programs to run, so nobody else may change it.
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o022:
                    raise Problem(f'{self.path} must be your own file, writable only by you')
                data = json.load(f)
        except FileNotFoundError:
            raise Problem(f'no configuration at {self.path}, see config.example.json') from None
        except (OSError, ValueError) as e:
            raise Problem(f'cannot read {self.path}: {e}') from None
        if not isinstance(data, dict):
            raise Problem('the configuration must be a JSON object')
        unknown = sorted(set(data) - set(DEFAULTS))
        if unknown:
            raise Problem('unknown settings: ' + ', '.join(unknown))
        c = {**DEFAULTS, **data}

        self.session = c['session']
        if not isinstance(self.session, str) or not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_-]{0,63}', self.session):
            raise Problem('session may have letters, digits, - and _')
        self.adapter = _argv(c['adapter'], 'adapter', True)
        if not isinstance(c['agents'], dict):
            raise Problem('agents must be an object of names and argument lists')
        self.agents = {}
        for name, argv in c['agents'].items():
            if not re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,31}', name) or name in ('stop', 'none'):
                raise Problem(f'{name!r} cannot be the name of an agent')
            self.agents[name] = _argv(argv, f'agent {name}', False)
        self.agent = c['agent']
        if self.agent is not None and self.agent not in self.agents:
            raise Problem('agent must be null or one of the names in agents')
        self.workdir = c['workdir'] or str(Path.home())
        if not isinstance(self.workdir, str) or not os.path.isabs(self.workdir):
            raise Problem('workdir must be an absolute path')
        if not isinstance(c['labels'], dict) or set(c['labels']) - set(TARGETS):
            raise Problem('labels may name ' + ', '.join(TARGETS))
        self.labels = {**LABELS, **c['labels']}
        for label in self.labels.values():
            # tmux gives # and , a meaning in formats
            if not isinstance(label, str) or not re.fullmatch('[A-Za-z0-9 ()._+-]{1,40}', label):
                raise Problem('a label may have up to 40 letters, digits, spaces and ()._+-')
        self.timeout = _number(c['timeout'], 'timeout', 1, 86400)
        self.capture = int(_number(c['capture_bytes'], 'capture_bytes', 1024, 4 << 20))
        self.bar_rows = int(_number(c['bar_rows'], 'bar_rows', 3, 40))
        self.tmux_socket = c['tmux_socket']
        if self.tmux_socket is not None and (not isinstance(self.tmux_socket, str)
                                             or not re.fullmatch('[A-Za-z0-9_-]{1,64}', self.tmux_socket)):
            raise Problem('tmux_socket may have letters, digits, - and _')
        state = c['state_dir'] or str(Path.home() / HOME)
        if not isinstance(state, str) or not os.path.isabs(state):
            raise Problem('state_dir must be an absolute path')
        self.state = Path(state)
        self.run = self.state / 'run'
        # The limit for a Unix socket is 108 bytes on Linux and 104 elsewhere.
        if len(os.fsencode(self.run / 'bash-os.sock')) > 100:
            raise Problem('state_dir is too long for a socket, choose a shorter path')

    def prepare(self):
        """Create the private folders. All files are made with umask 077."""
        os.umask(0o077)
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        for d in (self.state, self.run, self.state / 'logs'):
            d.mkdir(mode=0o700, exist_ok=True)
            st = d.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
                raise Problem(f'{d} is not your own folder')
            if st.st_mode & 0o077:
                d.chmod(0o700)
        return self

    @contextlib.contextmanager
    def lock(self, name, wait, busy):
        """Hold a lock among our programs. BUSY says what to tell the user after WAIT seconds."""
        with open(self.run / (name + '.lock'), 'a') as f:
            limit = time.monotonic() + wait
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= limit:
                        raise Problem(busy) from None
                    time.sleep(0.05)
            yield

    def socket(self, role):
        return self.run / (role + '.sock')
