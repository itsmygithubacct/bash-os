#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline peer validation for crypto tls connect and mail deliver-fd.

Run python3 tests/tls-client.py [BINARY ...] to check one shell or compare
the output, diagnostics and exit status of several against the same peer.
Requires Python cryptography and TLS 1.3 support. Uses only socket pairs.
"""
from pathlib import Path
import datetime
import socket
import ssl
import subprocess
import sys
import tempfile

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def certificates(root):
    # Use one throwaway peer for all the binaries in this run.
    now = datetime.datetime.now(datetime.timezone.utc)

    def issue(file, name, issuer=None):
        key = ec.generate_private_key(ec.SECP256R1())
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        signer, authority = issuer or (key, subject)
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(authority)
                   .public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(now - datetime.timedelta(days=1))
                   .not_valid_after(now + datetime.timedelta(days=2))
                   .add_extension(x509.BasicConstraints(ca=issuer is None, path_length=None), critical=True))
        if issuer:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False)
        cert = builder.sign(signer, hashes.SHA256())
        (root / file).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        return key, subject

    ca = issue('ca.pem', 'fixture authority')
    issue('other.pem', 'other authority')
    key, _ = issue('server.pem', 'relay.test', ca)
    (root / 'server.key').write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))


def exchange(sock, expected, reply):
    data = b''
    while len(data) < len(expected):
        part = sock.recv(len(expected) - len(data))
        if not part:
            break
        data += part
    assert data == expected, (expected, data)
    sock.sendall(reply)


def serve(peer, server, mail, reject):
    peer.settimeout(5)
    if mail:
        peer.sendall(b'220 ready\r\n')
        exchange(peer, b'EHLO client.test\r\n', b'250 STARTTLS\r\n')
        exchange(peer, b'STARTTLS\r\n', b'220 ready\r\n')
    try:
        session = server.wrap_socket(peer, server_side=True)
    except (ssl.SSLError, ConnectionResetError):
        if not reject:
            raise
        return
    with session:
        assert not reject, 'unexpected successful handshake'
        if mail:
            exchange(session, b'EHLO client.test\r\n', b'250 OK\r\n')
            exchange(session, b'MAIL FROM:<a@example.test>\r\n', b'250 OK\r\n')
            exchange(session, b'RCPT TO:<b@example.test>\r\n', b'250 OK\r\n')
            exchange(session, b'DATA\r\n', b'354 send\r\n')
            exchange(session, b'Subject: fixture\r\n\r\nbody\r\n.\r\n', b'250 OK\r\n')
            exchange(session, b'QUIT\r\n', b'221 bye\r\n')
            assert session.recv(1) == b''
        else:
            exchange(session, b'ping\n', b'pong\n')
            session.unwrap().close()


def check(binary, root, mail, host, ca, version):
    names = []
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(root / 'server.pem', root / 'server.key')
    server.minimum_version = server.maximum_version = version
    server.set_servername_callback(lambda sock, name, ctx: names.append(name))
    reject = host != 'relay.test' or ca != 'ca.pem'
    client, peer = socket.socketpair()
    with client, peer:
        fd = client.fileno()
        if mail:
            args = ['mail', 'deliver-fd', '--fd', str(fd), '--from', 'a@example.test',
                    '--queue', '.', '--qid', 'A1', '--ehlo', 'client.test', '--timeout', '5000',
                    '--tls', 'auto', '--tls-verify', 'peer', '--tls-ca', ca, '--peer-name', host,
                    '--', 'b@example.test']
        else:
            args = ['crypto', 'tls', 'connect', 'unused.test:443', '--fd', str(fd),
                    '--curl-status', '-s', host, '-c', ca]
        cmd = [binary, '--noprofile', '--norc', '-c', '"$@" <<< ping', 'fixture', *args]
        with subprocess.Popen(cmd, cwd=root, pass_fds=(fd,), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env={'LC_ALL': 'C', 'PATH': '', 'HOME': str(root)}) as p:
            client.close()
            try:
                serve(peer, server, mail, reject)
            finally:
                peer.close()
                try:
                    out, err = p.communicate(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()
                    raise
    assert names == [host], (names, err)
    if reject:
        assert p.returncode == (75 if mail else 60) and not out, (p.returncode, out, err)
        assert b'handshake failed' in err, err
    else:
        assert p.returncode == 0 and not err, (p.returncode, err)
        assert out == (b'delivered b@example.test\n' if mail else b'pong\n'), out
    return p.returncode, out, err


with tempfile.TemporaryDirectory(prefix='tls-client-') as tmp:
    root = Path(tmp)
    certificates(root)
    queue = root / 'active' / 'A1'
    queue.mkdir(parents=True)
    (queue / 'headers').write_bytes(b'Subject: fixture\n')
    (queue / 'body').write_bytes(b'body\n')
    binaries = [Path(arg).resolve() for arg in sys.argv[1:] or ['out/bash']]
    for mail in (False, True):
        for version in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            for host, ca in [('relay.test', 'ca.pem'), ('other.test', 'ca.pem'), ('relay.test', 'other.pem')]:
                results = [check(binary, root, mail, host, ca, version) for binary in binaries]
                assert all(result == results[0] for result in results), results
                print('mail' if mail else 'crypto', version.name, host, ca, 'status', results[0][0])
