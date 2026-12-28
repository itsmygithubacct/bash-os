#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the configured tree after the default build."""
from pathlib import Path
import sys

root = Path(__file__).resolve().parents[1]
tree = Path(sys.argv[1])
sys.path.insert(0, str(root / 'config'))
from loadables import parse_list

commands = set()
for suffix in ('', '-optional'):
    commands.update(parse_list(root / f'config/bash-loadables{suffix}.list'))
missing = sorted(name for name in commands if not (root / f'loadables/{name}.c').is_file())
assert not missing, f'Missing catalog sources: {missing}'
adapter = (root / 'config/bash-loadables.h').read_bytes()
assert adapter and (tree / 'builtins/loadables.h').read_bytes() == adapter
examples = tree / 'examples/loadables'
unexpected = sorted(p for p in examples.rglob('*') if p.suffix in {'.c', '.h'})
assert not unexpected, f'Unexpected example sources or headers: {unexpected}'
print(f'{len(commands)} commands with project sources, local adapter verified')
