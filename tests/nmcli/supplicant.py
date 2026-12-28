#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stands in for wpa_supplicant in tests: speaks its control protocol, writes down what it is told, and lets in who knows the password."""
import os, signal, socket, sys

args = sys.argv[1:]
link, where = args[args.index('-i') + 1], args[args.index('-C') + 1]
log = open('/run/supplicant.log', 'a', buffering=1)
print('start', ' '.join(args), file=log)
os.makedirs(where, exist_ok=True)
path = os.path.join(where, link)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
s.bind(path)


def end(*_):
    os.unlink(path)
    print('end', file=log)
    sys.exit(0)


signal.signal(signal.SIGTERM, end)
listeners, net, state = [], {}, 'DISCONNECTED'


def tell(text):
    for who in listeners:
        s.sendto(b'<3>' + text.encode(), who)


while True:
    data, who = s.recvfrom(8192)
    line = data.decode()
    word = line.split(' ', 3)
    answer, after = 'OK\n', None
    if word[0] == 'PING':
        answer = 'PONG\n'
    elif word[0] == 'ATTACH':
        listeners.append(who)
    elif word[0] == 'ADD_NETWORK':
        net, answer = {}, '0\n'
    elif word[0] == 'SET_NETWORK':
        net[word[2]] = word[3]
        text = word[3]
        if text[0] != '"' and len(text) % 2 == 0 and all(c in '0123456789abcdef' for c in text) and word[2] not in ('eapol_flags', 'fragment_size'):
            text = bytes.fromhex(text).decode()
        if word[2] == 'ca_cert':
            text = 'holds ' + open(text).read().strip() + ' mode %o' % (os.stat(text).st_mode & 0o777)
        print(word[2], text, file=log)
    elif word[0] == 'SELECT_NETWORK':
        if net.get('password') == b'open sesame'.hex():
            state, after = 'COMPLETED', 'CTRL-EVENT-EAP-SUCCESS EAP authentication completed successfully'
        else:
            after = 'CTRL-EVENT-EAP-FAILURE EAP authentication failed'
    elif word[0] == 'STATUS':
        answer = 'wpa_state=%s\nsuppPortStatus=%s\n' % (state, 'Authorized' if state == 'COMPLETED' else 'Unauthorized')
    s.sendto(answer.encode(), who)
    if after:
        tell(after)
