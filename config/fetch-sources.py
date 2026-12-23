#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Download the pinned sources of Bash and of the libraries into dl/, where build.sh and build-deps.sh look first.

What is there with the right checksum is kept. ftp.gnu.org has a mirror as second source.
"""
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
GNU, MIRROR = 'https://ftp.gnu.org/gnu/', 'https://ftpmirror.gnu.org/'


def pinned():
    """Yields path below dl/, checksum and address."""
    text = (ROOT/'config/versions.sh').read_text()
    version = re.search(r'^BASH_SRC_VERSION=(\S+)', text, re.M)[1]
    base = f'{GNU}bash/bash-{version}'
    yield f'bash-{version}.tar.gz', re.search(r'^BASH_SRC_SHA256=(\w+)', text, re.M)[1], base + '.tar.gz'
    for name, checksum in re.findall(r'"(bash\d+-\d+) (\w{64})"', text):
        yield f'patches/{name}', checksum, f'{base}-patches/{name}'
    for spec in json.loads((ROOT/'config/dependencies.json').read_text()).values():
        yield 'deps/' + spec['url'].rsplit('/', 1)[1], spec['sha256'], spec['url']


def fetch(item, top, tries=3, pause=5):
    name, checksum, url = item
    path = top/name
    if path.is_file() and hashlib.sha256(path.read_bytes()).hexdigest() == checksum:
        return None
    sources = [url.replace(GNU, MIRROR), url] if url.startswith(GNU) else [url]
    problem = ''
    for attempt in range(tries):
        for source in sources:
            try:
                with urllib.request.urlopen(source, timeout=20) as response:
                    data = response.read()
            except OSError as error:
                problem = f'{source}: {error}'
                continue
            if hashlib.sha256(data).hexdigest() != checksum:
                problem = f'{source}: checksum mismatch'
                continue
            path.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
                temporary.write(data)
            os.chmod(temporary.name, 0o644)
            os.replace(temporary.name, path)
            return None
        if attempt + 1 < tries:
            time.sleep(pause * (attempt + 1))
    return problem


def main():
    items = list(pinned())
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        problems = [p for p in pool.map(lambda item: fetch(item, ROOT/'dl'), items) if p]
    print(*problems, f'fetch-sources: {len(items) - len(problems)} of {len(items)} files are in dl/', sep='\n')
    return bool(problems)


if __name__ == '__main__':
    sys.exit(main())
