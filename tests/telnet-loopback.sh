#!/bin/bash
# Run with "both tests/telnet-loopback.sh" in the isolated Debian container.
# Keep stdin open while the peer sends split commands and checks the reply.
[[ $0 == /script && -f /.dockerenv ]] || exit 77
ulimit -v 4000000 -t 60
/usr/bin/timeout 30 /usr/bin/python3 - "$BASH" <<'PY'
import os
import socket
import subprocess
import sys
import time

listener = socket.socket()
listener.bind(("127.0.0.1", 0))
listener.listen()
listener.settimeout(3)
port = listener.getsockname()[1]

def expect(conn, hex_bytes):
    wanted = bytes.fromhex(hex_bytes)
    data = b""
    while len(data) < len(wanted):
        block = conn.recv(len(wanted) - len(data))
        if not block:
            break
        data += block
    assert data == wanted, (data.hex(), wanted.hex())
    print(data.hex())

def exercise(options, active):
    host = "127.0.0.1 " + ("-" if active else "") + str(port)
    env = dict(os.environ, TERM="vt100", HOME="/nonexistent")
    env.pop("DISPLAY", None)
    env.pop("PRINTER", None)
    cmd = "telnet -c " + options + " " + host
    with subprocess.Popen([sys.argv[1], "-c", cmd], env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as client:
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(2)
            if active:
                expect(conn, "fffd26 fffb26 fffd03 fffb18 fffb1f fffb20 fffb21 fffb22 fffb27 fffd05 fffd00 fffb00")
                client.stdin.write(b"a\n\xff")
                client.stdin.flush()
                expect(conn, "610affff")
            else:
                client.stdin.write(b"a\n\xff\r")
                client.stdin.flush()
                expect(conn, "610d0affff0d00")
                for chunk in ("ff", "fb01 fffb01 fffd03 fffd58 fffb58 fffd18 fffa18", "01ff", "f0"):
                    conn.sendall(bytes.fromhex(chunk))
                    time.sleep(.02)
                expect(conn, "fffd01 fffb03 fffc58 fffe58 fffb18 fffa1800 5654313030 fff0")
                conn.sendall(bytes.fromhex("fffd27 fffa27010055534552 fff0"))
                expect(conn, "fffb27 fffa2700005553455201 6775657374 fff0")
                conn.sendall(b"answer\r\n\xff\xff")
                time.sleep(.05)
                client.stdin.write(b"\x1dsend ayt nop\n")
                client.stdin.flush()
                expect(conn, "fff6 fff1")
            if active:
                conn.sendall(b"answer\r\n\xff\xff")
        client.wait(timeout=3)
        out, err = client.communicate()
        print(out, err, client.returncode)
        assert b"answer" in out and client.returncode == 0

exercise("-l guest", False)
exercise("-8 --", True)
PY
