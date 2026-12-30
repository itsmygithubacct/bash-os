#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Collect the original notices for Bash OS commands and their helpers."""
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SECTION = '.bashos.notices'
SUFFIX = '.manifest.notices.txt'


def read(path):
    if path.is_absolute() or '..' in path.parts or not (ROOT / path).resolve().is_relative_to(ROOT):
        raise ValueError(f'notice outside source tree: {path}')
    data = (ROOT / path).read_bytes()
    if not data.strip() or b'\0' in data:
        raise ValueError(f'invalid notice: {path}')
    return data


def vendored(row):
    path, notice = Path(row['path']), Path(row['notice'])
    source = read(path)
    if path == notice:
        if type(row.get('notice_lines')) is not int or row['notice_lines'] < 2:
            raise ValueError(f'missing notice boundary: {path}')
        # Preserve the exact opening blocks, including separate attributions,
        # conditions, disclaimers and any notices from a second upstream.
        text = b''.join(source.splitlines(keepends=True)[:row['notice_lines']])
        first = f"/* SPDX-License-Identifier: {row['licence']} */\n".encode()
        if not text.startswith(first) or not text.rstrip().endswith(b'*/'):
            raise ValueError(f'incomplete notice header: {path}')
    else:
        # The combined regex header retains the individual source notices.
        credits = [block for block in re.findall(rb'/\*.*?\*/', source, re.S)
                   if b'Copyright' in block]
        if not credits:
            raise ValueError(f'missing source credits: {path}')
        text = b'\n\n'.join([*credits, read(notice)])
    if hashlib.sha256(text).hexdigest() != row['notice_sha256']:
        raise ValueError(f'changed notice for {path}, review config/vendored-files.json')
    return text


@lru_cache(maxsize=None)
def includes(path):
    # Staging flattens common headers into builtins/. Include all conditional
    # branches so a cross build keeps notices for target-specific code too.
    result = []
    for name in re.findall(rb'^\s*#\s*include\s*"([^"\n]+)"', path.read_bytes(), re.M):
        for parent in (path.parent, ROOT / 'loadables/common'):
            target = (parent / name.decode()).resolve()
            if target.is_relative_to(ROOT / 'loadables') and target.is_file():
                result.append(target)
                break
    return result


def inputs(names, helpers):
    pending = [ROOT / 'loadables' / (name + '.c') for name in names]
    for helper in helpers:
        pending.extend((ROOT / 'loadables' / helper).glob('*.c'))
    found = set()
    while pending:
        path = pending.pop()
        if path not in found and path.is_file():
            found.add(path)
            pending.extend(includes(path))
    return {str(path.relative_to(ROOT)) for path in found}


def linked_notices(prefixes, libraries):
    """Take notices from the same private prefixes the linker searches."""
    packages = {'-ljq': 'jq', '-lonig': 'jq', '-lblkid': 'blkid', '-lmagic': 'file',
                '-lpcre2-8': 'pcre2', '-lz': 'zlib', '-lzstd': 'zstd', '-llzma': 'xz',
                '-lbz2': 'bzip2', '-lcrypt': 'libxcrypt', '-lffi': 'libffi',
                '-lcrypto': 'openssl', '-lssl': 'openssl'}
    found = {}
    for flag in libraries:
        if flag not in packages:
            continue
        for prefix in prefixes:
            if not (prefix / 'lib' / f'lib{flag[2:]}.a').is_file():
                continue
            name = packages[flag]
            directory = prefix / 'share/licenses' / name
            if (prefix / 'bash-os-dependencies.json').is_file() and not directory.is_dir():
                raise ValueError(f'missing private dependency notices for {name}')
            if directory.is_dir():
                found[name] = directory
            break
    return found


def append_notices(text, directories):
    chunks = [text]
    for name, root in sorted(directories.items()):
        files = sorted(path for path in root.rglob('*') if path.is_file())
        if not files:
            raise ValueError(f'empty notice directory for {name}')
        for path in files:
            if not path.resolve().is_relative_to(root.resolve()):
                raise ValueError(f'notice outside {name} directory')
            data = path.read_bytes()
            if not data.strip() or b'\0' in data:
                raise ValueError(f'invalid notice for {name}')
            chunks.extend([f'\n=== {name}/{path.relative_to(root)} ===\n\n'.encode(), data, b'\n'])
    return b''.join(chunks)


class Notices:
    def __init__(self):
        self.project = read(Path('LICENSE'))
        self.files = {}
        rows = json.loads(read(Path('config/vendored-files.json')))['files']
        if not rows:
            raise ValueError('empty vendored file inventory')
        for row in rows:
            key = row['path']
            if key in self.files:
                raise ValueError(f'duplicate vendored file: {key}')
            text = vendored(row)
            shared = row['notice'] if row['notice'] != key else None
            if shared:
                text = text.removesuffix(read(Path(shared)))
            self.files[key] = (row['source'], row['licence'], text, shared)
        self.helpers = {}
        for name, spec in json.loads(read(Path('config/helpers.json')))['helpers'].items():
            parts = [spec['notice'], *spec.get('additional_notices', [])]
            self.helpers[name] = [(str(path), spec['license'], read(path))
                                  for path in (Path('loadables') / name / item for item in parts)]

    def render(self, names, helpers):
        helpers = sorted(set(helpers))
        texts = {}  # a licence text that several files share is given once
        chunks = [b'Bash OS source notices\n\n', self.project]
        for key in sorted(inputs(names, helpers) & self.files.keys()):
            source, licence, text, shared = self.files[key]
            chunks.extend([f'\n\n=== {key} ({licence}) ===\n{source}\n\n'.encode(), text])
            if shared in texts:
                chunks.append(f'The licence text is given with {texts[shared]} above.\n'.encode())
            elif shared:
                texts[shared] = key
                chunks.append(read(Path(shared)))
        for helper in helpers:
            for path, licence, text in self.helpers[helper]:
                chunks.extend([f'\n\n=== {path} ({licence}) ===\n\n'.encode(), text])
        return b''.join(chunks) + b'\n'
