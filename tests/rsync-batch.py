#!/usr/bin/env python3
"""Cross-read batch files and exchange filenames with Debian's rsync.

Run with tests/rsync-batch.py out/bash. All transfers use private temporary
trees. The remote shell is a pipe to a second local process.
"""
import argparse
import itertools
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


def run(directory, *args):
    subprocess.run(args, cwd=directory, check=True, timeout=12,
                   stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)


def executable(path, text):
    path.write_text('#!/bin/sh\n' + text + '\n')
    path.chmod(0o700)
    return str(path)


def check_batch(directory, writer, reader, protocol, compress, delete, only):
    source = directory / 'source'
    (source / 'sub').mkdir(parents=True)
    (source / 'first').write_bytes(b'first\n')
    (source / 'sub/data').write_bytes(b'contents\n' * 9000)
    (source / 'link').symlink_to('sub/data')
    for name in ('original', 'replay'):
        (directory / name).mkdir()
        (directory / name / 'extra').touch()
    options = ['-az' if compress else '-a', '--protocol=' + str(protocol)]
    if delete:
        options.append(delete)
    write = '--only-write-batch' if only else '--write-batch'
    run(directory, writer, *options, write + '=saved', 'source/', 'original/')
    assert os.access(directory / 'saved.sh', os.X_OK)
    run(directory, reader, *options, '--read-batch=saved', 'replay/')
    for name in ('original', 'replay'):
        dest = directory / name
        if only and name == 'original':
            assert list(dest.iterdir()) == [dest / 'extra']
            continue
        assert (dest / 'extra').exists() == (not delete)
        assert (dest / 'first').read_bytes() == (source / 'first').read_bytes()
        assert (dest / 'sub/data').read_bytes() == (source / 'sub/data').read_bytes()
        assert (dest / 'link').readlink() == Path('sub/data')


def check_iconv(directory, client, server, push, protocol, reverse, incremental):
    executable(directory / 'pipe', 'shift\nexec "$@"')
    encodings = ['utf8', 'latin1']
    if reverse:
        encodings.reverse()
    names = ['z', 'à', 'café', 'a']
    for name in names:
        folder = directory / 'source' / os.fsdecode(name.encode(encodings[0]))
        folder.mkdir(parents=True)
        for child in names:
            file = folder / os.fsdecode(child.encode(encodings[0]))
            file.write_bytes((name + child).encode())
    target = 'à/café'
    (directory / 'source/link').symlink_to(os.fsdecode(target.encode(encodings[0])))
    options = ['-az', '--protocol=' + str(protocol)]
    if not incremental:
        options.append('--no-inc-recursive')
    if server:
        options.extend(['-e', './pipe', '--rsync-path=' + server])
    charsets = encodings if push or not server else encodings[::-1]
    run(directory, client, *options, '--iconv=' + ','.join(charsets),
        'peer:source/' if server and not push else 'source/',
        'peer:dest/' if server and push else 'dest/')
    for name in names:
        for child in names:
            path = os.fsdecode((name + '/' + child).encode(encodings[1]))
            assert (directory / 'dest' / path).read_bytes() == (name + child).encode()
    assert os.fsencode((directory / 'dest/link').readlink()) == target.encode(encodings[1])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('bash', type=Path)
    parser.add_argument('--stock', default='/usr/bin/rsync')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as work:
        ours = executable(Path(work) / 'ours', 'exec ' + shlex.quote(str(args.bash.resolve()))
                          + ''' --norc --noprofile -c 'rsync "$@"' rsync "$@"''')
        pairs = [(ours, args.stock), (args.stock, ours)]
        protocols = [30, 31, 32]
        switch = [False, True]
        deletes = ['', '--delete', '--delete-before']
        for pair, options in itertools.product(pairs, itertools.product(protocols, switch, deletes, switch)):
            with tempfile.TemporaryDirectory(dir=work) as temp:
                check_batch(Path(temp), *pair, *options)
        print('72 batch transfers passed')
        for pair in pairs + [(ours, ours), (ours, None)]:
            for options in itertools.product(switch, protocols, switch, switch):
                with tempfile.TemporaryDirectory(dir=work) as temp:
                    check_iconv(Path(temp), *pair, *options)
        print('96 charset transfers passed')


if __name__ == '__main__':
    main()
