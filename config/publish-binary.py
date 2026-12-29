#!/usr/bin/env python3
"""Publish a complete executable without overwriting a running inode."""
import argparse
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from notices import Notices, SECTION, SUFFIX, append_notices, linked_notices

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('source', type=Path)
parser.add_argument('destination', type=Path)
parser.add_argument('strip_tool', nargs='?')
parser.add_argument('--notices', metavar='OBJCOPY')
parser.add_argument('--bash-copying', type=Path)
parser.add_argument('--deps-prefix', type=Path)
parser.add_argument('--perl-prefix', type=Path)
parser.add_argument('--python-prefix', type=Path)
args = parser.parse_args()
destination = args.destination
with tempfile.TemporaryDirectory(prefix='.publish-', dir=destination.parent) as scratch:
    staged = Path(scratch)/destination.name
    shutil.copy2(args.source, staged)
    if args.strip_tool:
        if not shutil.which(args.strip_tool):
            parser.error(f'strip tool {args.strip_tool} not found, use --no-strip to retain symbols')
        subprocess.run([args.strip_tool, staged], check=True)
    if args.notices:
        selection = json.loads(os.environ['SELECTION'])
        text = Notices().render(selection['names'], selection['helpers'])
        if args.bash_copying:
            copying = args.bash_copying.read_bytes()
            if not copying.strip():
                parser.error('empty GNU Bash licence')
            text += b'\n=== GNU Bash/COPYING ===\n\n' + copying + b'\n'
        libraries = list(selection.get('libraries', []))
        if args.python_prefix:
            libraries.extend(['-lffi', '-lssl', '-lcrypto', '-lz', '-lbz2', '-llzma'])
        dirs = linked_notices([args.deps_prefix], libraries) if args.deps_prefix else {}
        for name, prefix in [('perl', args.perl_prefix), ('python', args.python_prefix)]:
            if prefix:
                dirs[name] = prefix / 'share/licenses' / name
        text = append_notices(text, dirs)
        notices = staged.with_name(staged.name + SUFFIX)
        notices.write_bytes(text)
        # Keep a copy in the file even when only the executable is installed.
        # An unallocated section adds no bytes to the program's memory image.
        subprocess.run([args.notices, '--add-section', f'{SECTION}={notices}',
                        '--set-section-flags', f'{SECTION}=readonly,contents', staged], check=True)
        if text not in staged.read_bytes():
            parser.error('objcopy did not preserve the complete source notices')
        notices.replace(destination.with_name(destination.name + SUFFIX))
    staged.replace(destination)
