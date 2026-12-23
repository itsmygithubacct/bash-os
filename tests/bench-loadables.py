#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Exercise benchmark validation with a producer that corrupts later records."""
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]


def fixture_selection_checks():
    """Exercise real --only selection without creating fixtures or timing."""
    spec = importlib.util.spec_from_file_location(
        'bench_fixture_selection', ROOT / 'bench/loadables.py')
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)

    class FixturesReached(Exception):
        pass

    selections = [(None, None), ('xattr', {'empty', 'xattrs'}),
                  ('xattr-list', {'empty', 'xattrs'}),
                  ('xattr-read', {'empty', 'xattrs'}), ('crypto', {'blob'}),
                  ('buf,index,pack,xargs', {'empty', 'left'}),
                  ('xattr-read,buf', {'empty', 'xattrs'})]
    with tempfile.TemporaryDirectory(prefix='bench-fixture-selection-') as directory:
        for selection, expected in selections:
            argv = ['loadables.py', '--binary', '/bin/bash', '--busybox', '',
                    '--output', str(Path(directory) / 'report.json')]
            if selection is not None:
                argv += ['--only', selection]
            with patch.object(sys, 'argv', argv), \
                 patch.object(harness.subprocess, 'check_output', return_value='fixture-commit'), \
                 patch.object(harness.subprocess, 'run') as versions, \
                 patch.object(harness, 'fixtures', side_effect=FixturesReached) as build:
                versions.return_value.stdout = 'fixture version\n'
                versions.return_value.stderr = ''
                try:
                    harness.main()
                except FixturesReached:
                    pass
                else:
                    raise AssertionError('selection did not reach fixture setup')
                build.assert_called_once()
                _, needed = build.call_args.args
            assert needed == expected, (selection, needed, expected)
    assert harness.fixtures.__defaults__ == (None,)
    print(f'PASS fixture selection: {len(selections)} full/selected scenarios')


fixture_selection_checks()
digest = hashlib.sha256(bytes(range(256)) * 4096).hexdigest()
record = f"printf '%s\\n' {digest}"
variants = {
    'valid': record,
    'missing': ':',
    'changed': "printf '%064d\\n' 0",
    'extra': f'{record}; {record}',
    'blank': f"printf '\\n'; {record}",
    'whitespace': "printf ' \\t\\n'",
}

with tempfile.TemporaryDirectory(prefix='loadable-bench-test-') as directory:
    scratch = Path(directory)
    for name, second_record in variants.items():
        # The first call always succeeds. Only the second call in the same
        # shell changes, so single-call validation cannot detect the defect.
        prefix = ('crypto_test_calls=0\ncrypto() { '
                  'crypto_test_calls=$((crypto_test_calls + 1)); '
                  f'if [[ $crypto_test_calls -eq 2 ]]; then {second_record}; '
                  f'else {record}; fi; return 0; }}\n')
        binary = scratch / f'shell-{name}'
        binary.write_text('#!/usr/bin/python3\nimport os, sys\n'
                          'args = sys.argv[1:]\n'
                          'if "-c" in args:\n'
                          '    index = args.index("-c") + 1\n'
                          f'    args[index] = {prefix!r} + args[index]\n'
                          'os.execv("/bin/bash", ["/bin/bash", *args])\n')
        binary.chmod(0o700)
        report = scratch / f'{name}.json'
        result = subprocess.run(
            ['python3', str(ROOT / 'bench/loadables.py'), '--binary', str(binary),
             '--busybox', '', '--only', 'crypto', '--quick', '--output', str(report)],
            capture_output=True, text=True, timeout=240)
        assert result.returncode == 0, (name, result.stdout, result.stderr)
        case, = json.loads(report.read_text())['cases']
        assert case['validation_passes'] >= 3
        assert case['results']['external']['status'] == 'ok', case
        actual = case['results']['bashos']
        if name == 'valid':
            assert actual['status'] == 'ok' and actual['median_ms'] > 0, actual
        else:
            assert actual['status'] == 'batch-mismatch', (name, actual)
            assert 'median_ms' not in actual, (name, actual)
        print(f'PASS {name}: {actual["status"]}')

    # The uname case is a newly added query builtin. Drive the same shipped
    # harness: a later invocation that changes output must not get a timing.
    uname_variants = {
        'uname-valid': "printf 'Linux\\n'",
        'uname-missing': ':',
        'uname-changed': "printf 'Other\\n'",
    }
    for name, second_record in uname_variants.items():
        prefix = ('uname_test_calls=0\nuname() { '
                  'uname_test_calls=$((uname_test_calls + 1)); '
                  f'if [[ $uname_test_calls -eq 2 ]]; then {second_record}; '
                  f'else printf "Linux\\n"; fi; return 0; }}\n')
        binary = scratch / f'shell-{name}'
        binary.write_text('#!/usr/bin/python3\nimport os, sys\n'
                          'args = sys.argv[1:]\n'
                          'if "-c" in args:\n'
                          '    index = args.index("-c") + 1\n'
                          f'    args[index] = {prefix!r} + args[index]\n'
                          'os.execv("/bin/bash", ["/bin/bash", *args])\n')
        binary.chmod(0o700)
        report = scratch / f'{name}.json'
        result = subprocess.run(
            ['python3', str(ROOT / 'bench/loadables.py'), '--binary', str(binary),
             '--busybox', '', '--only', 'uname', '--quick', '--output', str(report)],
            capture_output=True, text=True, timeout=240)
        assert result.returncode == 0, (name, result.stdout, result.stderr)
        cases = json.loads(report.read_text())['cases']
        case = next(c for c in cases if c['id'] == 'uname')
        assert case['validation_passes'] >= 3
        assert case['results']['external']['status'] == 'ok', case
        actual = case['results']['bashos']
        if name == 'uname-valid':
            assert actual['status'] == 'ok' and actual['median_ms'] > 0, actual
        else:
            assert actual['status'] == 'batch-mismatch', (name, actual)
            assert 'median_ms' not in actual, (name, actual)
        print(f'PASS {name}: {actual["status"]}')

    # A self-referenced case has no external or applet to compare with, so its
    # only correctness gate is that identical passes produce identical bytes.
    # Prove the gate bites: a builtin whose second call differs must lose its
    # timing, exactly as a reference mismatch does. Selected by property rather
    # than by name so the test survives the case list changing.
    spec = importlib.util.spec_from_file_location(
        'bench_loadables', ROOT / 'bench/loadables.py')
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    self_timed = [c for c in harness.cases() if c['reference'] == 'self']
    assert self_timed, 'no self-referenced case to test the determinism gate with'
    probe = self_timed[0]
    builtin = probe['loadable']
    self_variants = {'self-deterministic': "printf 'fixed\\n'",
                     'self-drifting': "printf 'drifted\\n'"}
    for name, second_record in self_variants.items():
        prefix = (f'{builtin}_calls=0\n{builtin}() {{ '
                  f'{builtin}_calls=$(({builtin}_calls + 1)); '
                  f'if [[ ${builtin}_calls -eq 2 ]]; then {second_record}; '
                  f'else printf "fixed\\n"; fi; return 0; }}\n')
        binary = scratch / f'shell-{name}'
        binary.write_text('#!/usr/bin/python3\nimport os, sys\n'
                          'args = sys.argv[1:]\n'
                          'if "-c" in args:\n'
                          '    index = args.index("-c") + 1\n'
                          f'    args[index] = {prefix!r} + args[index]\n'
                          'os.execv("/bin/bash", ["/bin/bash", *args])\n')
        binary.chmod(0o700)
        report = scratch / f'{name}.json'
        result = subprocess.run(
            ['python3', str(ROOT / 'bench/loadables.py'), '--binary', str(binary),
             '--busybox', '', '--only', probe['id'], '--quick', '--output', str(report)],
            capture_output=True, text=True, timeout=240)
        assert result.returncode == 0, (name, result.stdout, result.stderr)
        case = next(c for c in json.loads(report.read_text())['cases']
                    if c['id'] == probe['id'])
        # Neither reference column is a missing tool: no counterpart applies.
        for label in ('external', 'busybox'):
            assert case['results'][label]['status'] == 'not-applicable', (name, case)
            assert 'median_ms' not in case['results'][label], (name, case)
        assert case['validation_passes'] >= 3
        actual = case['results']['bashos']
        if name == 'self-deterministic':
            assert actual['status'] == 'ok' and actual['median_ms'] > 0, actual
        else:
            assert actual['status'] == 'batch-mismatch', (name, actual)
            assert 'median_ms' not in actual, (name, actual)
        print(f'PASS {name} ({probe["id"]}): {actual["status"]}')
print(f'bench-loadables: '
      f'{len(variants) + len(uname_variants) + len(self_variants)} producer scenarios passed')
