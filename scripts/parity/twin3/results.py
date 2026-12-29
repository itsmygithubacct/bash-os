"""Comparing the results of one command, and the private logs."""
import base64
import datetime
import difflib
import fcntl
import json
import os
import re

from settings import TARGETS, Problem
from textsafe import decode, visible

STREAMS = ('stdout', 'stderr')
DIFF_INPUT = 4000       # lines of each side given to difflib
WORDS = {
    'refused': 'did not take the command, nothing ran',
    'unconfirmed': 'did not confirm the command, so it may or may not have run',
    'ended': 'ended its connection during the command',
    'damaged': 'returned output that did not arrive intact',
    'stuck': 'is still running it after the timeout',
    'unwatched': 'was still running it when you stopped waiting',
    'lost': 'gave no answer',
    'started': 'started it',
}


def now():
    return datetime.datetime.now().astimezone().isoformat(timespec='seconds')


def raw(result, stream):
    return base64.b64decode(result[stream]['data'])


def text(result, stream):
    return visible(decode(raw(result, stream)))


def complete(result):
    """A prompt after Ctrl-C still carries partial output and a status."""
    return result['status'] == 'done' and not {'timeout', 'interrupt'}.intersection(result['flags'])


def compare(results):
    """{target: [what differs from the first target]}. Debian is first if it took part."""
    order = [r for r in TARGETS if r in results]
    first, out = results[order[0]], {}
    for role in order[1:]:
        other = results[role]
        if first['status'] != 'done' or other['status'] != 'done':
            out[role] = ['status']
            continue
        what = [s for s in STREAMS if first[s] != other[s]]
        if first['rc'] != other['rc']:
            what.append('exit status')
        for flag in ('timeout', 'interrupt'):
            if (flag in first['flags']) != (flag in other['flags']):
                what.append(flag)
        out[role] = what
    return out


def lines_of(value):
    lines = value.split('\n')
    if lines[-1]:
        lines.append('(no newline at the end)')
    else:
        lines.pop()
    return lines


def diff(first, other, names, brief=False):
    """The lines of a unified diff of two finished results. BRIEF has only the changed lines."""
    out = []
    for s in STREAMS:
        if first[s] == other[s]:
            continue
        a, b = lines_of(text(first, s)), lines_of(text(other, s))
        found = list(difflib.unified_diff(a[:DIFF_INPUT], b[:DIFF_INPUT], f'{names[0]} {s}', f'{names[1]} {s}',
                                          n=0, lineterm=''))
        if brief:
            found = [line for line in found[2:] if line[0] != '@']
            if s == 'stderr' and found:
                found.insert(0, 'stderr:')
        out += found or [f'{s} differs after the part that was compared here '
                         f'({first[s]["size"]} and {other[s]["size"]} bytes)']
    if first['rc'] != other['rc']:
        out.append(f'exit status: {names[0]} {first["rc"]}, {names[1]} {other["rc"]}')
    return out


def _fence(value):
    longest = max((len(m) for m in re.findall('`+', value)), default=0)
    mark = '`' * max(3, longest + 1)
    return f'{mark}\n{value}{"" if value.endswith(chr(10)) or not value else chr(10)}{mark}\n'


class Log:
    """The folder of one opening of the explorer. The input bar and `run` share it."""

    def __init__(self, settings, fresh=False):
        self.settings = settings
        pointer = settings.run / 'log'
        try:
            name = pointer.read_text().strip()
        except OSError:
            name = ''
        self.folder = settings.state / 'logs' / name
        if fresh or not re.fullmatch('[0-9]{8}-[0-9]{6}', name) or not self.folder.is_dir():
            name = datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
            self.folder = settings.state / 'logs' / name
            self.folder.mkdir(mode=0o700, exist_ok=True)
            pointer.write_text(name + '\n')
        self.commands = self.folder / 'commands.jsonl'
        self.differences = self.folder / 'differences.md'

    def number(self):
        """The next command number."""
        with open(self.folder / 'number', 'a+') as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            f.seek(0)
            n = int(f.read() or 0) + 1
            f.truncate(0)
            f.write(str(n))
        return n

    def append(self, entry):
        # One write, so entries of two programs do not mix.
        data = json.dumps(entry).encode() + b'\n'
        fd = os.open(self.commands, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            while data:
                data = data[os.write(fd, data):]
        finally:
            os.close(fd)

    def save(self, record):
        self.append(record)
        if any(record.get('differs', {}).values()):
            with open(self.differences, 'a', encoding='utf-8') as f:
                f.write(self.section(record))

    def section(self, record):
        labels = self.settings.labels
        out = [f'\n## Command {record["n"]}\n\n{record["time"]}\n\n', _fence(visible(record['command'])), '\n']
        for role, what in record['differs'].items():
            if what:
                out.append(f'{labels[role]} differs in {", ".join(what)}.\n')
        for role, tree in record.get('trees', {}).items():
            out.append(f'\n{labels[role]} source tree `{tree}`.\n')
        for role, r in record['results'].items():
            if r['status'] != 'done':
                out.append(f'\n**{labels[role]}** {WORDS.get(r["status"], r["status"])}.\n')
                continue
            out.append(f'\n**{labels[role]}** exit status {r["rc"]}\n')
            for s in STREAMS:
                if r[s]['size']:
                    shown = len(raw(r, s))
                    size = f', first {shown} of {r[s]["size"]} bytes' if shown < r[s]['size'] else ''
                    out.append(f'\n{s}{size}\n\n{_fence(text(r, s))}')
        return ''.join(out)

    def note(self, words, n=None):
        words = visible(words).replace('\n', ' ')
        self.append({'time': now(), 'note': words, 'about': n})
        with open(self.differences, 'a', encoding='utf-8') as f:
            f.write(f'\n> Note{f" on command {n}" if n else ""}: {words}\n')

    def entries(self):
        try:
            with open(self.commands, encoding='utf-8') as f:
                for line in f:
                    try:
                        yield json.loads(line)
                    except ValueError:
                        pass            # cut short by a full disk or a crash
        except FileNotFoundError:
            return

    def find(self, n=None):
        """Command N, by default the last one."""
        found = None
        for e in self.entries():
            if 'command' in e and n in (None, e['n']):
                found = e
        if not found:
            raise Problem(f'no command {n} in this log' if n else 'no command in this log yet')
        return found
