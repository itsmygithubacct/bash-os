#!/usr/bin/env python3
"""The pattern matcher of nl and csplit (loadables/common/regex-line.h) against GNU's commands.

Usage: tests/regex-line.py [BINARY]   NL_MODULE=FILE loads nl from a module and leaves csplit out.
"""
import os
from pathlib import Path
import random
import shutil
import subprocess
import sys
import tempfile

binary = str(Path(sys.argv[1] if len(sys.argv) > 1 else 'out/bash').resolve())
module = os.environ.get('NL_MODULE', '')
rng = random.Random(20261229)

FIXED = [
    # sets, repetitions, the ends of a line
    'abc', '^a', 'b$', '^$', '^a*$', 'a.*b', '[0-9][0-9]', '[^a]b', '[]a]', '[^]a]', '[a-]', '[z-a]',
    r'a\{2\}', r'a\{2,\}b', r'a\{0,2\}b$', r'a\{2\}*', r'a\+b\?$', r'\(ab\)*c', '*a', r'\(*a\)', 'a**b',
    '[[:alpha:]]$', '[[:upper:]b]é', '[à-ÿ]a', '[é漢]*b', '[^é]$', r'\w\W\w', r'\S\s\S', 'é*漢', '^.$', '^..$',
    # word borders and what the engine keeps
    r'\<a', r'a\>', r'\ba\b', r'\Ba', r'\`a', r"b\'", r'a\|b1', r'^\(a\|b\).*\1', r'\($\|a\)\{2\}a$', r'\($\|a\(\.*\)\)\{2\}\(a\{1,3\}\(=\{0\}\)\)$', r'\(^a\)', r'\(a$\)', 'a^b', 'a$b',
    '[[.a.]]b', '[[=a=]]b',
    # back-references
    r'\(a*\)b\1$', r'^\(.*\)\1$', r'\(.\)\1', r'\(.\)\1\1', r'\([a-z]*\) \1', r'\(a\(b*\)\)\2\1', r'\(a\)*\1', r'\(a\)\1*b',
    r'^\(.*\)[^b]*\1$', r'\(é\).*\1', r'\(\w\w*\)\W\1\>', r'\(a\)\(b\)\(c\).*\3\2\1',
    # errors
    r'\(a', r'a\)', r'\1', '[a', r'a\{2', r'a\{3,2\}', '[[:none:]]', 'a\\', r'\(a\1\)', r'\(a\)\2', '[]', '[^]', 'a[b-a-c]',
    '[a-c-b]', '[--a]', '[+--]b', '[[:alpha:]-b]', '[a-[:alpha:]]', '[a-é]', '[é-a]', '[[:alpha]b', '[[a]b', '[a-c-]b', '[]-a]b',
]
ATOMS = ['a', 'b', 'a', 'b', '.', '[ab]', '[^a]', '[[:alnum:]_]', 'é', '漢', r'\w', r'\s', '1', ' ', '[^é]', r'\.']
REPEAT = [''] * 6 + ['*', '*', r'\+', r'\?', r'\{0,2\}', r'\{2\}', r'\{1,\}']


def pattern():
    atom = lambda: rng.choice(ATOMS) + rng.choice(REPEAT)
    groups = 0
    parts = []
    for _ in range(rng.choice((1, 2, 3, 4, 5))):
        kind = rng.random()
        if kind < .35 and groups < 4:
            groups += 1
            parts.append(r'\(' + ''.join(atom() for _ in range(rng.choice((0, 1, 2)))) + r'\)')
        elif kind < .6 and groups:
            parts.append('\\%d' % rng.randint(1, groups))
        elif kind < .7:
            parts.append(rng.choice((r'\<', r'\>', r'\b', r'\B')))
        else:
            parts.append(atom())
    return rng.choice(('', '', '^')) + ''.join(parts) + rng.choice(('', '', '$'))


def lines(letters, damaged):
    out = []
    for _ in range(220):
        line = bytearray(''.join(rng.choice(letters) for _ in range(rng.choice((0, 1, 2, 3, 5, 8, 13, 21)))).encode())
        if damaged and line and rng.random() < .3:
            line[rng.randrange(len(line))] = rng.choice((0, 0x80, 0xc3, 0xe6, 0xed, 0xff))
        out.append(bytes(line))
    out.append(b'ab' * 150 + b'c')
    return b'\n'.join(out) + b'\n'


INPUTS = [lines('ab', False), lines('ab1 _c.', False), lines('abé漢ß😀 É', False), lines('abé漢 1', True)]
# For each pattern: the numbered lines and the status, then the pieces of csplit.
LOOP = '''for p; do nl -w1 -s: -bp"$p" <"$f" 2>/dev/null; echo "=$?"
%sdone'''
CSPLIT = '''csplit -f "$d/x" "$f" "%$p%" "/$p/" "{3}" 2>/dev/null; echo "=$?"
'''


def run(shell, before, patterns, name, directory, locale, path):
    command = before + LOOP % ('' if module else CSPLIT)
    p = subprocess.run([shell, '--noprofile', '--norc', '-c', command, '_', *patterns], capture_output=True, timeout=120,
                       env=dict(os.environ, PATH=path, LC_ALL=locale, f=name, d=directory))
    assert not p.stderr, p.stderr[:500]
    return p.stdout


ours = ('enable -f "$NL_MODULE" nl || exit; ' if module else '[[ $(type -t nl csplit) == builtin$\'\\n\'builtin ]] || exit; ')
patterns = FIXED + [pattern() for _ in range(260)]
checks = 0
directory = tempfile.mkdtemp()
try:
    for number, data in enumerate(INPUTS):
        name = f'{directory}/in'
        Path(name).write_bytes(data)
        for locale in ('C.UTF-8', 'C'):
            for start in range(0, len(patterns), 40):
                part = patterns[start:start + 40]
                want = run('/bin/bash', '', part, name, directory, locale, '/usr/bin:/bin')
                if run(binary, ours, part, name, directory, locale, '') != want:
                    for one in part:
                        want = run('/bin/bash', '', [one], name, directory, locale, '/usr/bin:/bin')
                        got = run(binary, ours, [one], name, directory, locale, '')
                        assert got == want, (number, locale, one, want[:300], got[:300])
                checks += len(part)
finally:
    shutil.rmtree(directory)
print(f'regex-line: {checks} patterns give the lines of GNU nl' + ('' if module else ' and the pieces of GNU csplit'))
