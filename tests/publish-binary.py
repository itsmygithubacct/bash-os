#!/usr/bin/env python3
"""Updating a running shell must preserve both the process and failed builds."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

publisher = Path(__file__).resolve().parents[1]/'config/publish-binary.py'
with tempfile.TemporaryDirectory(prefix='bashos-publish-test-') as tmp:
    destination = Path(tmp)/'program'
    shutil.copy2('/bin/sleep', destination)
    process = subprocess.Popen([str(destination), '30'])
    try:
        before = destination.stat().st_ino
        subprocess.run([sys.executable, str(publisher), '/bin/echo', str(destination)], check=True)
        assert destination.stat().st_ino != before and process.poll() is None
        assert subprocess.check_output([str(destination), 'updated']) == b'updated\n'
        content = destination.read_bytes()
        for strip_tool in ('/bin/false', str(Path(tmp)/'missing-strip')):
            result = subprocess.run([sys.executable, str(publisher), '/bin/sleep', str(destination), strip_tool],
                                    capture_output=True)
            assert result.returncode != 0 and destination.read_bytes() == content
        assert sorted(p.name for p in Path(tmp).iterdir()) == ['program']
        env = dict(os.environ, SELECTION=json.dumps({'names': ['column'], 'helpers': []}))
        companion = Path(tmp) / 'program.manifest.notices.txt'
        for strip in ([], ['strip']):
            subprocess.run([sys.executable, publisher, '--notices', 'objcopy',
                            '/bin/echo', destination, *strip], env=env, check=True)
            assert subprocess.check_output([destination, 'still works']) == b'still works\n'
            expected = companion.read_bytes()
            assert b'=== loadables/column.c ' in expected
            sections = subprocess.check_output(['readelf', '-W', '-S', destination], text=True)
            section, = [line for line in sections.splitlines() if '.bashos.notices' in line]
            assert section.split('.bashos.notices')[1].split()[0] == 'PROGBITS'
            assert int(section.split('.bashos.notices')[1].split()[1], 16) == 0
            extracted = Path(tmp) / 'extracted'
            subprocess.run(['objcopy', '--dump-section', f'.bashos.notices={extracted}',
                            destination, Path(tmp) / 'copy'], check=True)
            assert extracted.read_bytes() == expected
            content = destination.read_bytes()
            result = subprocess.run([sys.executable, publisher, '--notices', '/bin/false',
                                     '/bin/sleep', destination], env=env, capture_output=True)
            assert result.returncode and destination.read_bytes() == content
            assert companion.read_bytes() == expected
    finally:
        process.terminate()
        process.wait(timeout=5)
print('publish-binary: running process, new executable, failed strip, and cleanup verified')
