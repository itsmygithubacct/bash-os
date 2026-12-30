#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Which certificate stands for which host.

Usage: python3 tests/tls-names.py [BINARY ...]

`crypto tls connect' shakes hands over a socket pair with a server whose
certificate has the names of a case, and takes it or not. The answers are those
of curl on Debian 13. Upstream's check of names since 4.1.2 differs from them
for names with an underscore and for an address that is only the common name.
Requires Python cryptography.
"""
import datetime
import ipaddress
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

CASES = [   # host, the certificate's common name, its subjectAltName, taken
    ('www.example.com', 'x', ['www.example.com'], True),
    ('WWW.example.COM', 'x', ['www.example.com'], True),
    ('www.example.com', 'x', ['*.example.com'], True),
    ('a.b.example.com', 'x', ['*.example.com'], False),
    ('example.com', 'x', ['*.example.com'], False),
    ('my_bucket.example.com', 'x', ['*.example.com'], True),
    ('my_bucket.example.com', 'x', ['my_bucket.example.com'], True),
    ('my_bucket.example.com', 'x', ['mybucket.example.com'], False),
    ('_a.b_c.example.com', 'x', ['*.b_c.example.com'], True),
    ('my_bucket.example.com', '*.example.com', None, True),
    ('my_bucket.example.com', 'my_bucket.example.com', ['other.example.com'], False),
    ('127.0.0.1', 'x', ['ip:127.0.0.1'], True),
    ('127.0.0.1', 'x', ['ip:127.0.0.2'], False),
    ('127.0.0.1', 'x', ['127.0.0.1'], False),
    ('127.0.0.1', '127.0.0.1', None, True),
    ('127.0.0.1', '127.0.0.1', ['other.example.com'], False),
    ('127.0.0.1', '*.0.0.1', None, False),
    ('::1', '::1', None, True),
    ('::1', 'x', ['ip:::1'], True),
    ('www.example.com', 'x', ['uri:https://www.example.com'], False),
]


def certificate(folder, common, names):
    """One that signs itself, and its key; the client is given it as the authority."""
    kinds = {'ip': lambda s: x509.IPAddress(ipaddress.ip_address(s)), 'uri': x509.UniformResourceIdentifier}
    now, day = datetime.datetime.now(datetime.timezone.utc), datetime.timedelta(days=1)
    key, name = ec.generate_private_key(ec.SECP256R1()), x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(x509.random_serial_number()).not_valid_before(now - day).not_valid_after(now + 2 * day)
               .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True))
    if names:
        parts = [n.partition(':') for n in names]
        builder = builder.add_extension(x509.SubjectAlternativeName(
            [kinds[a](c) if a in kinds else x509.DNSName(a) for a, _, c in parts]), critical=False)
    file = Path(folder, 'server.pem')
    file.write_bytes(builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)
                     + key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()))
    return file


def answer(sock, context):
    try:
        with context.wrap_socket(sock, server_side=True) as session:
            session.recv(100)
            session.sendall(b'pong\n')
    except OSError:
        pass


def takes(binary, host, file):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(file)
    client, peer = socket.socketpair()
    with client, peer:
        peer.settimeout(10)
        server = threading.Thread(target=answer, args=(peer, context))
        server.start()
        p = subprocess.run([binary, '--noprofile', '--norc', '-c', '"$@" <<< ping', 'fixture', 'crypto', 'tls', 'connect',
                            'unused.test:443', '--fd', str(client.fileno()), '-s', host, '-c', str(file)],
                           pass_fds=(client.fileno(),), capture_output=True, timeout=20, env={'LC_ALL': 'C', 'PATH': ''})
        client.close()
        server.join()
    assert (p.returncode == 0) == (p.stdout == b'pong\n'), p
    return p.returncode == 0


def main():
    failed = 0
    with tempfile.TemporaryDirectory() as folder:
        for binary in sys.argv[1:] or ['out/bash']:
            for host, common, names, expected in CASES:
                got = takes(binary, host, certificate(folder, common, names))
                failed += got != expected
                print(f'{"ok  " if got == expected else "FAIL"} {host} by {names or "CN=" + common}: {"taken" if got else "refused"}')
    if failed:
        sys.exit(f'{failed} names are not treated as they should be')


main()
