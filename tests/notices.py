#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the complete notice inventory and the inputs selected by small builds."""
import hashlib
import json
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'config'))
from loadables import parse_list  # noqa: E402
from notices import Notices, append_notices, linked_notices, vendored  # noqa: E402

notices = Notices()
names = parse_list(ROOT / 'config/bash-loadables.list')
names.update(parse_list(ROOT / 'config/bash-loadables-optional.list'))
text = notices.render(names, notices.helpers)
assert text == notices.render(reversed(names), reversed(notices.helpers))
assert (ROOT / 'LICENSE').read_bytes() in text
for row in json.loads((ROOT / 'config/vendored-files.json').read_bytes())['files']:
    path = row['path']
    assert text.count(f'=== {path} ('.encode()) == 1, path
    assert hashlib.sha256(vendored(row)).hexdigest() == row['notice_sha256']
    source = (ROOT / path).read_bytes()
    if row['notice'] != path:
        assert (ROOT / row['notice']).read_bytes() in text
    else:
        # All opening credits, including a second or third licence, must fit.
        source = re.match(rb'(?:\s*/\*.*?\*/)+', source, flags=re.S)[0]
    blocks = re.findall(rb'/\*.*?\*/', source, flags=re.S)
    credits = [block for block in blocks if b'Copyright' in block or b'(0BSD)' in block]
    assert credits and all(block in text for block in credits), path
    try:
        vendored(dict(row, notice_sha256='0' * 64))
    except ValueError:
        pass
    else:
        raise AssertionError(f'changed notice accepted for {path}')
for entries in notices.helpers.values():
    for path, _, data in entries:
        assert f'=== {path} ('.encode() in text and data in text, path
small = notices.render(['tic'], [])
assert b'=== loadables/common/terminfo-check.h ' in small
assert b'=== loadables/common/terminfo-expand.h ' in small
assert b'=== loadables/column.c ' not in small
with tempfile.TemporaryDirectory() as tmp:
    prefix = Path(tmp)
    (prefix / 'lib').mkdir()
    (prefix / 'lib/libjq.a').touch()
    (prefix / 'lib/libonig.a').touch()
    (prefix / 'bash-os-dependencies.json').write_text('{}')
    try:
        linked_notices([prefix], ['-ljq'])
    except ValueError:
        pass
    else:
        raise AssertionError('missing dependency notice accepted')
    directory = prefix / 'share/licenses/jq'
    directory.mkdir(parents=True)
    for name in ('COPYING', 'COPYING-oniguruma'):
        (directory / name).write_text(name + ' credit')
    assert not linked_notices([prefix], ['-lz'])
    data = append_notices(b'', linked_notices([prefix], ['-ljq', '-lonig']))
    assert data.count(b'COPYING credit') == data.count(b'COPYING-oniguruma credit') == 1
    assert str(prefix).encode() not in data
print(f'notices: {len(notices.files)} files, {len(notices.helpers)} helpers and nested headers checked')
