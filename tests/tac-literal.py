#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Literal tac checks for a combined shell or an exact --only build."""
import argparse
from pathlib import Path
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('binary', nargs='?', default='out/bash')
parser.add_argument('--only', choices=['tac', 'coreutils'])
args = parser.parse_args()
binary = str(Path(args.binary).resolve(strict=True))
checks = 0

with tempfile.TemporaryDirectory(prefix='tac-literal-') as directory:
    root = Path(directory)
    source = root / 'input'
    spool = root / 'spool'
    spool.mkdir()
    env = dict(LC_ALL='C', PATH='', TMPDIR=str(spool))

    def check(expected, options=(), data=b'', script='"$@"', **kwargs):
        global checks
        p = subprocess.run([binary, '--noprofile', '--norc', '-c', script, 'check',
                            *tool, *options], input=data, capture_output=True,
                           cwd=root, env=env, timeout=20, **kwargs)
        assert (p.returncode, p.stdout, p.stderr) == (0, expected, b''), (
            tool, options, script, p.returncode, p.stdout[:80], p.stderr[:200])
        assert not list(spool.iterdir())
        checks += 1

    for tool in (['tac'], ['coreutils', 'tac']):
        if args.only and args.only != tool[0]:
            continue
        check(b'builtin\n', script='type -t "$1"')
        cases = [
            ([], b'', b''), (['-s', 'long'], b'x', b'x'),
            ([], b'a\0\nb\xff\ntail', b'tailb\xff\na\0\n'),
            (['-s', ''], b'A\0B\0\0C', b'C\0B\0A\0'),
            (['--separator=aba'], b'ababax', b'xababa'),
        ]
        for size in (65535, 65536, 65537, 262145):
            line = b'x' * (size - 2) + b'\n'
            cases.append(([], line + b'y', b'y' + line))
        # Every split across the first cache refill, including an overlap
        # whose rightmost match starts exactly at the cache edge.
        for sep in (b'::end::', b'ababa'):
            for split in range(len(sep)):
                left = b'L' * (65539 - split)
                right = b'R' * (65535 + split)
                cases.append((['-s', sep.decode()], left + sep + right,
                              right + left + sep))
        cases.append((['-s', 'aa'], b'Qaaa' + b'r' * 65535,
                      b'r' * 65535 + b'Qaaa'))
        # A long run of partial matches before and after a real boundary.
        # The run spans multiple cache blocks in both scan directions.
        run = b'a' * 131075
        sep = b'Z' + b'a' * 4096
        cases.append((['-s', sep.decode()], run + sep + run + b'!',
                      run + b'!' + run + sep))
        # Only standalone tac restarts matching at aligned window edges.
        prefix = b'L' * 8191
        overlap = prefix + b'aaatail'
        answer = b'taila' + prefix + b'aa' if tool[0] == 'tac' else b'tail' + prefix + b'aaa'
        cases.append((['-s', 'aa'], overlap, answer))
        for opts, data, expected in cases:
            source.write_bytes(data)
            check(expected, opts, data)
            check(expected, [*opts, 'input'])

        source.write_bytes(b'skip\na\nb\n')
        with source.open('rb') as stream:
            stream.seek(5)
            # The dispatcher consumes only the unread suffix. Standalone
            # tac scans the whole seekable input again on each '-'.
            expected = b'b\na\n' if tool[0] == 'coreutils' else b'b\na\nskip\n' * 2
            check(expected, ['-', '-'], None, stdin=stream)
            assert stream.tell() == source.stat().st_size

        check(b'b\na\nskip\n' * 4, script='for i in 1 2 3 4; do "$@" < input || exit; done')
        check(b'b\na\nskip\n', data=b'x' * 131073, script='''
            "$@" >&- 2>error
            [[ $? == 1 && -s error ]] || exit 42
            "$@" input
        ''')
        # Both entry points must finish reading an aliased input before
        # the first output block can overwrite a record still to be read.
        lines = [c * 70000 + b'\n' for c in (b'a', b'b', b'c')]
        source.write_bytes(b''.join(lines))
        check(b'', ['input'], script='"$@" 1<>input')
        assert source.read_bytes() == b''.join(reversed(lines))
        if tool[0] == 'coreutils':
            for option in ('-b', '-r', '--before', '--regex'):
                check(b'', [option], script='"$@" 2>error; [[ $? == 1 && -s error ]]')
        else:
            check(b'::C::BA', ['-b', '-s', '::'], b'A::B::C')

print(f'tac literal: {checks} checks passed')
