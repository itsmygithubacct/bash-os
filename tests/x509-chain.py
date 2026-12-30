#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Which certificates `crypto x509-chain-verify-mbedtls' takes for valid.

Usage: python3 tests/x509-chain.py [--openssl] [BINARY ...]

The expected answers are those of `openssl verify' on Debian 13; --openssl asks
it as well. It refuses only the renewed root, which has the key and the name of
the trusted one, but is another certificate. Until 0.1.12.2 the command compared
only the name of a certificate that signs itself with the name of the trusted
one, not the key: anybody could make one that was valid. `x509-parse-mbedtls -v'
took no notice of the length of an RSA signature. Requires Python cryptography.
"""
import datetime
from pathlib import Path
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

NOW = datetime.datetime.now(datetime.timezone.utc)
DAY = datetime.timedelta(days=1)
KEYS = {
    'P-256': lambda: ec.generate_private_key(ec.SECP256R1()),
    'P-384': lambda: ec.generate_private_key(ec.SECP384R1()),
    'RSA': lambda: rsa.generate_private_key(65537, 2048),
}
CASES = [   # certificate, trusted, options, valid
    ('root', 'root', [], True),
    ('leaf', 'root', [], True),
    ('renewed', 'root', [], True),
    ('forged root', 'root', [], False),
    ('leaf of the forged root', 'root', [], False),
    ('other root', 'root', [], False),
    ('damaged leaf', 'root', [], False),
    ('damaged root', 'root', [], False),
    ('device', 'device', [], True),
    ('leaf of the device', 'device', [], False),
    ('old leaf', 'root', [], False),
    ('old leaf', 'root', ['--time', str(int((NOW - 2 * DAY).timestamp()))], True),
    ('old leaf', 'root', ['--time', '0'], True),
    ('leaf', 'root', ['--time', str(int((NOW + 9 * DAY).timestamp()))], False),
    ('leaf', 'root', ['--time', str(int((NOW - 9 * DAY).timestamp()))], False),
    ('forged root', 'root', ['--time', '0'], False),
    ('leaf', 'old root', [], False),
    ('leaf', 'old root', ['--time', '0'], True),
]


def certificates(folder, make):
    root, false, leaf, device = make(), make(), make(), make()

    def write(name, key, subject, signer, issuer, ca, start=-3 * DAY, end=DAY, damage=False):
        def words(text):
            return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])
        cert = (x509.CertificateBuilder().subject_name(words(subject)).issuer_name(words(issuer))
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(NOW + start).not_valid_after(NOW + end)
                .add_extension(x509.BasicConstraints(ca, None), critical=True)
                .sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.DER))
        if damage:
            cert = cert[:-1] + bytes([cert[-1] ^ 1])
        (folder / name).write_bytes(cert)
    write('root', root, 'Root', root, 'Root', True)
    write('renewed', root, 'Root', root, 'Root', True, end=2 * DAY)
    write('old root', root, 'Root', root, 'Root', True, end=-DAY)
    write('leaf', leaf, 'Leaf', root, 'Root', False)
    write('old leaf', leaf, 'Leaf', root, 'Root', False, end=-DAY)
    write('damaged leaf', leaf, 'Leaf', root, 'Root', False, damage=True)
    write('damaged root', root, 'Root', root, 'Root', True, damage=True)
    write('forged root', false, 'Root', false, 'Root', True)
    write('leaf of the forged root', leaf, 'Leaf', false, 'Root', False)
    write('other root', false, 'Other', false, 'Other', True)
    write('device', device, 'Device', device, 'Device', False)
    write('leaf of the device', leaf, 'Leaf', device, 'Device', False)


def signature_lengths(folder, binaries):
    """An RSA signature is as long as the modulus: one byte more or less is wrong."""
    cert = x509.load_der_x509_certificate((folder / 'root').read_bytes())
    whole = cert.public_bytes(serialization.Encoding.DER)
    start = len(whole) - len(cert.signature) - 5    # BIT STRING, two bytes of length, no unused bits
    failed = 0
    for name, more, valid in ('whole', 0, True), ('one byte more', 1, False), ('one byte less', -1, False):
        signature = (cert.signature + b'\0')[:len(cert.signature) + more]
        body = whole[4:start] + b'\3\x82' + (len(signature) + 1).to_bytes(2, 'big') + b'\0' + signature
        der = b'\x30\x82' + len(body).to_bytes(2, 'big') + body
        for binary in binaries:
            run = subprocess.run([binary, '--noprofile', '--norc', '-c', 'PATH=; crypto x509-parse-mbedtls -v'],
                                 input=der, capture_output=True, timeout=60)
            good = run.returncode == (not valid) and (b'self_sig_verify: VALID' in run.stdout) == valid
            failed += not good
            print(f'{"ok  " if good else "FAIL"} RSA signature, {name}: {run.stdout.decode().splitlines()[-1:]}')
    return failed


def damaged_times(folder, binaries):
    """x509-parse-mbedtls prints the times of validity: no control characters of a damaged certificate, and a
    certificate that ends at an empty validity is refused (one byte behind it was read; AddressSanitizer shows that)."""
    whole = (folder / 'root').read_bytes()
    start = whole.index(b'\x17\x0d') + 2
    ends = bytes.fromhex('3018 3016 020105 300d06092a864886f70d01010b0500 3000 3000')
    failed = 0
    for name, der in ('escape in a time', whole[:start] + b'\x1b[31m' + whole[start + 5:]), ('no times', ends):
        for binary in binaries:
            run = subprocess.run([binary, '--noprofile', '--norc', '-c', 'PATH=; crypto x509-parse-mbedtls'],
                                 input=der, capture_output=True, timeout=60)
            good = run.returncode == 1 and not run.stdout and b'parse failed' in run.stderr
            failed += not good
            print(f'{"ok  " if good else "FAIL"} {name}: status {run.returncode}, {len(run.stdout)} bytes')
    return failed


def no_numbers(folder, binaries):
    """--time 0 leaves the times out: a word that is no number must not do the same."""
    failed = 0
    for word in '', ' ', 'abc', 'now', '0x10', '12x', '9' * 30:
        for binary in binaries:
            run = subprocess.run([binary, '--noprofile', '--norc', '-c', 'PATH=; "$@"', 'test', 'crypto',
                                  'x509-chain-verify-mbedtls', '-c', str(folder / 'old leaf'), '-t', str(folder / 'root'),
                                  '--time', word], capture_output=True, text=True, timeout=60)
            good = run.returncode == 2 and not run.stdout and '--time' in run.stderr
            failed += not good
            print(f'{"ok  " if good else "FAIL"} --time {word!r}: {(run.stdout + run.stderr).strip()}')
    return failed


def main():
    arguments = sys.argv[1:]
    ask_openssl = '--openssl' in arguments
    binaries = [a for a in arguments if a != '--openssl'] or ['out/bash']
    failed = 0
    with tempfile.TemporaryDirectory(prefix='x509-chain-') as directory:
        folder = Path(directory)
        for kind, make in KEYS.items():
            certificates(folder, make)
            for name, trusted, options, valid in CASES:
                files = str(folder / name), str(folder / trusted)
                for binary in binaries:
                    run = subprocess.run([binary, '--noprofile', '--norc', '-c', 'PATH=; "$@"', 'test', 'crypto',
                                          'x509-chain-verify-mbedtls', '-c', files[0], '-t', files[1], *options],
                                         capture_output=True, text=True, timeout=60)
                    good = run.returncode == (not valid) and (run.stdout == 'valid\n') == valid and not run.stderr
                    failed += not good
                    print(f'{"ok  " if good else "FAIL"} {kind}: {name} by {trusted} {" ".join(options)}: '
                          f'{(run.stdout + run.stderr).strip()}')
                if ask_openssl and name != 'renewed':
                    when = ['-no_check_time'] if options[1:] == ['0'] else ['-attime', options[1]] if options else []
                    run = subprocess.run(['openssl', 'verify', *when, '-CAfile', files[1], files[0]],
                                         capture_output=True, text=True, timeout=60)
                    if (run.returncode == 0) != valid:
                        failed += 1
                        print(f'FAIL {kind}: {name} by {trusted}: openssl says {run.stdout}{run.stderr}')
        failed += signature_lengths(folder, binaries) + no_numbers(folder, binaries) + damaged_times(folder, binaries)
    if failed:
        print(f'{failed} answers are wrong')
    return bool(failed)


if __name__ == '__main__':
    raise SystemExit(main())
