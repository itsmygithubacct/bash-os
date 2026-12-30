#!/usr/bin/env python3
"""The commands that only fdisk of Bash OS has, and -l, on images of sound and of damaged partition tables. Needs no root and no other program.

usage: fdisk-tables.py [SHELL] [--show]

The images are made here from their fields. After each command the image is read here too, without the code of fdisk: both copies of a GPT have to be
sound and to say the same, the chain of logical partitions has to be whole, no partition may be lost or changed that was not named, and nothing may be
written outside the table. The same again where nothing behind the first 16 KiB can be written: a command that fails then has to leave the old table.
Then 400 of all these runs once more in one shell, which must not change what they do. Status, texts and the exact bytes are held in RESULTS: one
checksum for each command over all images. --show prints them as they are now, for a change that is wanted."""
import argparse
import concurrent.futures
import hashlib
import os
import random
import shlex
import struct
import subprocess
import tempfile
import zlib

ZERO = bytes(512)
LINUX = bytes.fromhex('af3dc60f838472478e793d69d8477de4')
SWAP = bytes.fromhex('6dfd5706aba4c44384e50933c84b4f4f')
DISK = bytes.fromhex('111111112222334484445555555555aa')
UUID = 'deadbeef-0123-4567-89ab-cdef01234567'
EXTENDED = (0x05, 0x0f, 0x85)
END = 32767                                     # the last sector of 16 MiB


class Disk(dict):
    """{sector: its 512 bytes}; a sector that is not there is zero."""

    def __init__(self, end=END, more=0):
        super().__init__()
        self.end, self.size = end, (end + 1) * 512 + more

    def read(self, at, length=512, skip=0):
        out = b''.join(self.get(n, ZERO) for n in range(at, at + (skip + length + 511) // 512))
        return out[skip:skip + length]

    def write(self, at, data, skip=0):
        for n in range(at, at + (skip + len(data) + 511) // 512):
            old, part = self.get(n, ZERO), data[:512 - skip]
            self[n] = old[:skip] + part + old[skip + len(part):]
            data, skip = data[512 - skip:], 0
        return self

    def save(self, path):
        with open(path, 'wb') as f:
            f.truncate(self.size)
            for at in sorted(self):
                f.seek(at * 512)
                f.write(self[at][:max(0, self.size - at * 512)])

    @classmethod
    def load(cls, path):
        with open(path, 'rb') as f:
            size, at = os.fstat(f.fileno()).st_size, 0
            new = cls(size // 512 - 1, size % 512)
            while at < size:
                try:
                    at = os.lseek(f.fileno(), at, os.SEEK_DATA) // 512 * 512
                except OSError:                 # no data up to the end
                    break
                stop = os.lseek(f.fileno(), at, os.SEEK_HOLE)
                while at < stop:
                    block = os.pread(f.fileno(), 512, at).ljust(512, b'\0')
                    if block != ZERO:
                        new[at // 512] = block
                    at += 512
        return new


# ---- images ----

def entry(start, size, kind=0x83, boot=0, base=0, places=b'\1\2\3\4\5\6'):
    return struct.pack('<B3sB3sII', boot, places[:3], kind, places[3:], start - base, size)


def mbr(entries, code=b'\xeb\x3cBOOT', end=END, more=0):
    disk = Disk(end, more).write(0, code.ljust(440, b'\x90') + b'\x78\x56\x34\x12\0\0')
    return disk.write(0, b''.join(e or bytes(16) for e in entries).ljust(64, b'\0') + b'\x55\xaa', 446)


def chain(places, base=4096, size=24576, kind=5, end=END):
    """An extended partition as the second one. PLACES: (sector of the link, start, size); start 0: an empty place."""
    disk = mbr([entry(2048, 1024), entry(base, size, kind)], end=end)
    for i, (at, start, count) in enumerate(places):
        after = places[i + 1][0] if i + 1 < len(places) else 0
        link = entry(after, max(1, base + size - after), 5, base=base) if after else b''
        disk.write(at, (entry(start, count, 0x83, 0x80 * (i == 1), at) if start else bytes(16)) + link.ljust(48, b'\0') + b'\x55\xaa', 446)
    return disk


def gpt(parts=None, count=128, each=128, end=END, first=2048, array=2, one=None, two=None, second=None, sector0=None):
    """PARTS: {number from 0: (first sector, last sector)}. ONE and TWO: fields of a header that differ from the right ones; its checksum is right
    unless BAD is among them."""
    parts = {0: (2048, 4095), 1: (4096, 6143), 5: (8192, 8192)} if parts is None else parts
    second, span = second or end, (count * each + 511) // 512
    disk = sector0 or mbr([entry(1, min(end, 0xffffffff), 0xee, places=b'\0\2\0\xff\xff\xff')], b'', end)
    table = bytearray(count * each)
    for n, (a, b) in parts.items():
        name = f'part {n}'.encode('utf-16-le')
        table[n * each:n * each + 56 + len(name)] = (SWAP if n % 2 else LINUX) + struct.pack('<I12sQQQ', n, b'\x11' * 12, a, b, n % 2 * 4) + name
    for at, other, where, more in ((1, second, array, one), (second, 1, second - span, two)):
        x = {'rev': 0x10000, 'size': 92, 'zero': 0, 'my': at, 'other': other, 'first': first, 'last': second - span - 1, 'id': DISK, 'array': where,
             'count': count, 'each': each, 'crc': zlib.crc32(table), 'bad': 0, 'tail': b'', **(more or {})}
        head = struct.pack('<8sIIIIQQQQ16sQIII', b'EFI PART', x['rev'], x['size'], 0, x['zero'], x['my'], x['other'], x['first'], x['last'], x['id'],
                           x['array'], x['count'], x['each'], x['crc']) + x['tail']
        crc = zlib.crc32(head.ljust(x['size'], b'\0')[:x['size']]) ^ x['bad']
        disk.write(where, bytes(table)).write(at, head[:16] + struct.pack('<I', crc) + head[20:])
    return disk


def cut(disk, end):
    new = Disk(end)
    new.update((at, data) for at, data in disk.items() if at <= end)
    return new


def over(new, old):
    """NEW written over OLD, but not to its end: the second copy there stays."""
    disk = Disk(old.end)
    disk.update((at, data) for at, data in old.items() if at >= 10000)
    disk.update((at, data) for at, data in new.items() if at < 10000)
    return disk


def images():
    three = [(4096, 4100, 1000), (5120, 5200, 1000), (6400, 6401, 2048)]
    gap = [three[0], (5120, 0, 0), three[2]]
    late, elsewhere = (gpt(sector0=mbr([entry(2048, 2048), entry(4096, 2048, 0x82), None, entry(at, 2047, 0xee)])) for at in (1, 10240))
    yield from {
        'empty': Disk(), 'empty 1 MiB': Disk(2047), 'empty 2 TiB': Disk(1 << 32), 'empty 3 TiB, 7 bytes more': Disk((3 << 31) - 1, 7),
        'small': Disk(62), 'mbr': mbr([entry(2048, 2048, 0x83, 0x80), None, entry(8192, 4096, 7)]), 'mbr without partitions': mbr([]),
        'mbr 7 bytes more': mbr([entry(2048, 2048)], more=7), 'mbr odd flag': mbr([entry(2048, 2048, 0x83, 0x7f)]),
        'mbr overlap': mbr([entry(2048, 2048), entry(4095, 10)]), 'mbr outside': mbr([entry(2048, 40000)]), 'mbr no sectors': mbr([entry(2048, 0)]),
        'mbr two extended': mbr([entry(2048, 2048, 5), entry(8192, 2048, 0xf)]),
        'mbr with an old GPT': gpt(sector0=mbr([entry(2048, 2048), entry(4096, 2048, 0x82)])),
        'mbr 0xee without a GPT': mbr([entry(2048, 9), entry(1, 2047, 0xee)]), 'chain': chain(three), 'chain 0f': chain(three, kind=0xf),
        'chain empty': chain([]), 'chain one empty place': chain([(4096, 0, 0)]), 'chain one': chain(three[:1]), 'chain gap': chain(gap),
        'chain gap first': chain([(4096, 0, 0)] + three[1:]), 'chain gap last': chain(three[:2] + [(6400, 0, 0)]),
        'chain to the end': chain([(4096, 4097, 100), (5120, 5121, 23551)]), 'chain gap in data': chain([three[0], (5120, 0, 0), (5000, 5150, 100)]),
        'chain unsorted': chain([(4096, 9000, 100), (5120, 5200, 1000), (4500, 4501, 99)]), 'chain outside': chain([*three, (30000, 30001, 9)]),
        'chain loop': chain(three).write(6400, entry(5120, 100, 5, base=4096), 462),
        'chain data outside': chain([(4096, 4100, 1000), (5120, 28000, 1000)]), 'chain overlap': chain([(4096, 4100, 1100), (5120, 5200, 1000)]),
        'chain no signature': chain(three).write(5120, b'\0\0', 510), 'chain 126': chain([(4096 + 20 * i, 4097 + 20 * i, 19) for i in range(126)]),
        'chain 128': chain([(4096 + 20 * i, 4097 + 20 * i, 19) for i in range(128)]), 'gpt': gpt(), 'gpt without partitions': gpt({}),
        'gpt boot code, hybrid': gpt(sector0=mbr([entry(1, 2047, 0xee), entry(2048, 2048, 0x83, 0x80)])), 'gpt late 0xee': late,
        'mbr late 0xee elsewhere, with a GPT': elsewhere,
        'gpt full': gpt({n: (2048 + 100 * n, 2147 + 100 * n) for n in range(128)}),
        'gpt 5 entries': gpt({0: (2048, 4095), 4: (4096, 4096)}, 5).write(3, b'\xaa' * 256, 256),
        'gpt 256 entries': gpt({0: (2048, 4095), 255: (9000, 9999)}, 256), 'gpt entries of 256': gpt(each=256), 'gpt entries of 132': gpt(each=132),
        'gpt last usable sector in the second list': gpt({0: (2048, 4095), 1: (20000, END - 20)}, one={'last': END - 1}, two={'last': END - 1}),
        'gpt first usable sector in the second list': gpt({}, first=END - 9, one={'last': END - 1}, two={'last': END - 1}),
        'gpt first list elsewhere': gpt(array=40, first=100), 'gpt backwards': gpt({0: (2048, 4095), 1: (6000, 5000)}),
        'gpt endless': gpt({0: (2048, 4095), 1: (6000, (1 << 64) - 1)}),
        'gpt overlap': gpt({0: (2048, 4095), 1: (4095, 5000)}), 'gpt outside': gpt({0: (34, 40)}), 'gpt 2 TiB': gpt(end=1 << 32),
        'gpt grown': gpt(second=20000), 'gpt cut': cut(gpt(), 20000), 'gpt cut a little': cut(gpt(), END - 10),
        'gpt cut in data': cut(gpt({0: (2048, END - 40)}), END - 10), 'gpt first gone': gpt().write(1, ZERO),
        'gpt list damaged': gpt().write(2, b'x', 60), 'gpt second list damaged': gpt().write(END - 32, b'x', 60),
        'gpt headers gone': gpt().write(1, ZERO).write(END, ZERO)}.items()
    wrong = {'my': 5, 'other': 0, 'first': 40000, 'last': 40000, 'array': 3, 'count': 0, 'each': 132, 'size': 60, 'crc': 1, 'bad': 1, 'rev': 0x20000,
             'zero': 7, 'tail': b'tail' * 9}
    for field, value in wrong.items():
        for one, two in ((1, 0), (0, 1), (1, 1)):
            yield f'gpt {field} {one}{two}', gpt(one={field: value} if one else None, two={field: value} if two else None)
    for value in (1, 40, END - 40, END + 1):
        yield f'gpt other {value}', gpt(one={'other': value})
    another = {'id': b'\x22' * 16}
    old = gpt({0: (2048, 3071), 2: (9000, 9999)}, one=another, two=another)
    for end in (9999, 20000, END, 40000):       # only the first of these brings its second copy with it
        yield f'gpt of {end + 1} sectors over another', over(gpt(end=end), old)
    yield 'gpt over another whose list is damaged', over(gpt(), old).write(END - 32, b'x', 60)
    yield 'gpt id damaged', gpt(one={**another, 'bad': 1})


# ---- reading a table, and what a command may do to it ----

def read_gpt(disk, at, fits=True):
    """The header at AT with its list, or None: by the rules of the standard. FITS False: by the checksums alone."""
    head = disk.read(at)
    size, crc, _, my, other, first, last, ident, array, count, each, crc2 = struct.unpack_from('<IIIQQQQ16sQIII', head, 12)
    if head[:8] != b'EFI PART' or not 92 <= size <= 512 or zlib.crc32(head[:16] + bytes(4) + head[20:size]) != crc:
        return None
    if fits and (my != at or first > last or last > disk.end) or not 0 < count <= 65536 or not 128 <= each <= 512 or array > disk.end:
        return None
    table = disk.read(array, count * each)
    if zlib.crc32(table) != crc2:
        return None
    return {'other': other, 'range': (first, last), 'id': ident, 'at': array, 'span': (count * each + 511) // 512,
            'rest': head[8:16] + head[20:24] + head[92:], 'list': [table[i * each:i * each + 128] for i in range(count)]}


def read_mbr(disk):
    """The four entries, the number of the extended partition or None, and its places: (sector of the link, (start, size, type, flag) or None)."""
    four = [struct.unpack('<B3xB3xII', disk.read(0, 16, 446 + 16 * i)) for i in range(4)]
    four = [(start, size, kind, boot) if kind or start or size else None for boot, kind, start, size in four]
    ext, places = next((i for i, p in enumerate(four) if p and p[2] in EXTENDED), None), []
    at = base = four[ext][0] if ext is not None else 0
    while at and len(places) < 200 and disk.read(at, 2, 510) == b'\x55\xaa':
        (boot, kind, start, size), (_, link, more, count) = (struct.unpack('<B3xB3xII', disk.read(at, 16, x)) for x in (446, 462))
        places.append((at, (at + start, size, kind, boot) if kind and size else None))
        at = base + more if link in EXTENDED and more and count else 0
    return four, ext, places


def is_gpt(disk):
    """By the first entry, or by a later one that starts at sector 1 when there is a sound GPT."""
    if disk.read(0, 2, 510) != b'\x55\xaa':
        return False
    starts = [struct.unpack('<4xB3xI4x', disk.read(0, 16, 446 + 16 * i)) for i in range(4)]
    return starts[0][0] == 0xee or (0xee, 1) in starts and bool(read_gpt(disk, 1) or read_gpt(disk, disk.end))


def two_tables(disk):
    """Are both copies whole, but with different disk GUIDs? Which table is meant only a person can say."""
    one = read_gpt(disk, 1, False)
    two = one and (one['other'] > 1 and read_gpt(disk, one['other'], False) or read_gpt(disk, disk.end, False))
    return bool(two) and one['id'] != two['id']


def faults(old, new, words):
    """What is wrong with NEW, which the command WORDS has made of OLD with status 0."""
    option = next(w for w in words if w.startswith('--') and w not in ('--append', '--no-act'))
    append, number = '--append' in words, int(words[words.index(option) + 2]) if option in NUMBERED else 0
    fresh = option.startswith('--create') or option == '--apply' and not append or old.read(0, 2, 510) != b'\x55\xaa'
    if new.size != old.size:
        yield 'the size of the image has changed'
    if option == '--repair' and two_tables(old):
        yield 'one of two different tables is gone'
    if is_gpt(new):
        one = read_gpt(new, 1)
        two = read_gpt(new, one['other']) if one else None
        if not two:
            yield 'a copy of the GPT is not sound'
            return
        if two['other'] != 1 or any(one[k] != two[k] for k in ('range', 'id', 'list')):
            yield 'the copies differ'
        first = None if fresh else read_gpt(old, 1)
        was = first or (None if fresh else read_gpt(old, old.end))
        stays = was and one['other'] == (first['other'] if first else old.end)
        if stays and one['range'] != was['range']:
            yield 'the usable sectors have changed'
        # A header can say that partitions may use sectors of the second list. It is believed as long as that list has its place, as Debian does.
        known = range(two['at'], one['other'] + 1) if stays and was['range'][1] >= two['at'] else ()
        if not (one['range'][1] < two['at'] or known) or not two['at'] + two['span'] <= one['other']:
            yield 'the second copy lies where partitions can be'
        table = {0, 1, one['other'], *range(one['at'], one['at'] + one['span']), *range(two['at'], two['at'] + two['span'])}
        data = [struct.unpack('<QQ', e[32:48]) for e in one['list'] if any(e[:16])]
        if was:
            changed = [i + 1 for i, (a, b) in enumerate(zip(was['list'], one['list'])) if a != b and not (append and not any(a[:16]))]
            if len(was['list']) != len(one['list']) or set(changed) - {number}:
                yield f'entries {changed} have changed'
            if was['rest'] != one['rest'] or was['id'] != one['id'] and option != '--disk-id':
                yield 'the header has changed'
            if number and any(one['list'][number - 1][:16]) == (option == '--delete'):
                yield f'partition {number} is {"still there" if option == "--delete" else "gone"}'
    else:
        known, (four, ext, places) = (), read_mbr(new)
        table, data = {0, *(at for at, _ in places)}, [(p[0], p[0] + p[1] - 1) for i, p in enumerate(four) if p and p[1] and i != ext]
        logical = [p for _, p in places if p]
        data += [(p[0], p[0] + p[1] - 1) for p in logical]
        if not fresh:
            before, was, had = read_mbr(old)
            table |= {at for at, _ in had}
            changed = [i + 1 for i, (a, b) in enumerate(zip(before, four))
                       if a != b and not (option == '--activate' and a and b and a[:3] == b[:3]) and not (append and not a)]
            if set(changed) - {number}:
                yield f'entries {changed} have changed'
            if ext == was is not None:
                more = {'--delete-compact': -1, '--insert-logical': 1, '--apply': sum(w.startswith('l:') for w in words)}.get(option, 0)
                keep = [p for i, (_, p) in enumerate(had) if p and i + 5 != number]
                many = len(keep) + max(more, 0) + (number > 4 and not option.startswith('--delete'))
                if [p for p in keep if p not in logical] or len(logical) != many:
                    yield f'logical partitions {keep} are now {logical}'
                if option in ('--reorder', '--insert-logical') and logical != sorted(logical):
                    yield 'the chain is not in order'
                # An empty place stays, as --delete leaves one, unless a partition or its link needs the sector.
                empty = [at for i, (at, p) in enumerate(had) if not p or option == '--delete' and i + 5 == number]
                needed = [at for at in empty if any(a - 1 <= at <= b for a, b in data)]
                if places != had and len(places) != max(1, len(had) + more - len(needed)):
                    yield f'{len(had)} places in the chain have become {len(places)}'
    data.sort()
    if any(a[1] >= b[0] for a, b in zip(data, data[1:])):
        yield 'partitions overlap'
    touched = {n for n in set(old) | set(new) if old.read(n) != new.read(n)}
    if touched - table:
        yield f'written outside the table: {sorted(touched - table)[:5]}'
    links = {0, 1} if is_gpt(new) else {at for at, p in read_mbr(new)[2]}
    if any(a <= n <= b for a, b in data for n in (links | (touched if not fresh and is_gpt(new) else set())) - set(known)):
        yield 'a sector of the table lies in a partition'


NUMBERED = ('--delete', '--delete-compact', '--part-label', '--part-uuid', '--part-type', '--set-attrs', '--set-part', '--activate')
RESULTS = {
    '-l i': 'e3243b5cc35f',
    '--verify i': '098bdb9263e6',
    '--list-free i': '0e5badaf9c3a',
    '--disk-id i': 'dcf4c7113b3f',
    '--list-types': 'c9ae60a4146c',
    '--no-act --delete i 1': '4a2a8c03d253',
    '--repair i': '5f1f1a7bbdf6',
    '--debug-roundtrip i': '7a86db1bce17',
    '--reorder i': 'b11b6f44ec2d',
    '--delete i 1': '9542ffe64d7b',
    '--delete i 2': '861dd05a5cc1',
    '--delete i 5': 'aac6e50d1166',
    '--delete i 6': 'b21f37846240',
    '--delete i 256': 'd03163e84e57',
    '--delete-compact i 5': 'a0c27639c293',
    '--delete-compact i 6': '85da6e43ab95',
    '--activate i 1 on': '3a756ba263ad',
    '--part-type i 1 swap': 'adcbb82c9d4f',
    '--part-type i 6 7': '831d88d8f584',
    '--part-label i 1 0123456789_bcdefghijklmnopqrstuvwxyz': 'c869f5a38921',
    '--part-uuid i 2 deadbeef-0123-4567-89ab-cdef01234567': 'b2987deb0b13',
    '--set-attrs i 1 RequiredPartition|GUID:60': '47ffc2924090',
    '--set-part i 1 ,1000': '6cf9a3a24716',
    '--set-part i 1 2047,+1M': '28f3c7b03132',
    '--set-part i 2 20000': '32d1dd6a4e1e',
    '--set-part i 2 18446744073709551611,2048': 'fa1607f46ac9',
    '--set-part i 5 ,99,82,boot': 'f3ab57acab3e',
    '--set-part i 256 ,8': 'b4f24b88c600',
    '--disk-id i 0xdeadbeef': '48342e0b0109',
    '--disk-id i deadbeef-0123-4567-89ab-cdef01234567': '3ec6426318a8',
    '--insert-logical i 20000,100,82': 'd34f499c0afd',
    '--insert-logical i 4099,1': 'f9c7c39ce743',
    '--append --apply i mbr p:+,64': '183c8af3427a',
    '--append --apply i mbr l:+,64 l:+,1M,82': 'c18add00d900',
    '--append --apply i gpt g:+,64 g:+,+,swap,last,4': '858d04295514',
    '--apply i mbr p:2048,2048,83,boot e:8192,16384 l:+,1M l:+,+ p:+,+': '8d5d0417a404',
    '--apply i gpt g:+,1M,linux,a g:5:+,2M,swap,b,4 g:+,+': 'ae8c0099b841',
    '--create-mbr i 2048,2048 ,,swap': 'c8bd1de17708',
    '--create-mbr-extended i 4096,20000 4097,100 4200,100,82,boot': 'd228f057be85',
    '--create-gpt i 2048,2048 ,,,rest': '3db17ac6479d',
    '--set-part i 1 ,-5': 'b6d1b7f17cc5',
}


def main():
    options = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    options.add_argument('shell', nargs='?', default='out/bash')
    options.add_argument('--show', action='store_true')
    args = options.parse_args()
    shell, cases, wrong, judged = os.path.abspath(args.shell), list(images()), [], 0

    def start(here, script, *words):
        return subprocess.run([shell, '--noprofile', '--norc', '-c', 'PATH=; ' + script, 'sh', *words], stdin=subprocess.DEVNULL, capture_output=True,
                              cwd=here, env={'LC_ALL': 'C'}, timeout=60)

    def words(command):
        return ['fdisk', *(w.replace('_', ' ') for w in command.split())]

    def run(here, old, command, script='"$@"'):
        old.save(here + '/i')
        return start(here, script, *words(command)), Disk.load(here + '/i')

    def told(name, status, out, err, new):
        return repr((name, status, out, err, new.size, sorted(new.items()))).encode()

    def work(job):
        """All commands on one image: for each what it gave, and what is wrong with that."""
        name, disk = job
        old, out = Disk(disk.end, disk.size % 512), []
        old.update((n, data) for n, data in disk.items() if data != ZERO)
        with tempfile.TemporaryDirectory(dir=directory) as here:
            for command in RESULTS:
                p, new = run(here, old, command)
                if p.returncode or command.startswith(('-l', '--verify', '--list', '--no-act')) or command == '--disk-id i':
                    problems = ['it has written'] if new != old or new.size != old.size else []
                else:
                    problems = ['', *faults(old, new, command.split())]
                    q, half = run(here, old, command, 'trap "" XFSZ; ulimit -f 16; "$@"')
                    if half != (old if q.returncode else new):
                        problems.append(f'status {q.returncode} and a part is written when a write fails')
                out.append((told(name, p.returncode, p.stdout, p.stderr, new), problems))
        return name, out

    def together():
        """400 of the runs again, one after the other in one shell: nothing may stay from the command before."""
        some, commands = random.Random(1).sample(range(len(cases) * len(RESULTS)), 400), list(RESULTS)
        some = [(f'{directory}/{n}/', *divmod(n, len(RESULTS))) for n in some]
        for at, k, _ in some:
            os.mkdir(at)
            cases[k][1].save(at + 'i')
        start(directory, '\n'.join(f'cd {at}; {shlex.join(words(commands[c]))} >out 2>err; echo $? >status' for at, _, c in some))
        for at, k, c in some:
            status, out, err = (open(at + f, 'rb').read() for f in ('status', 'out', 'err'))
            if told(cases[k][0], int(status), out, err, Disk.load(at + 'i')) != results[k][1][c][0]:
                yield f'{commands[c]} on {cases[k][0]}: does something else after other commands in the same shell'

    memory = '/dev/shm' if os.access('/dev/shm', os.W_OK) else None         # the commands flush what they write
    with tempfile.TemporaryDirectory(prefix='bashos-fdisk-', dir=memory) as directory:
        with concurrent.futures.ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
            results = list(pool.map(work, cases))
        wrong += together()
    for k, (command, right) in enumerate(RESULTS.items()):
        total = hashlib.sha256(b''.join(out[k][0] for _, out in results)).hexdigest()[:12]
        wrong += [f'{command} on {name}: {x}' for name, out in results for x in out[k][1] if x]
        judged += sum('' in out[k][1] for _, out in results)
        if args.show:
            print(f'    {command!r}: {total!r},')
        elif total != right:
            wrong.append(f'{command}: status, texts or bytes are not as they were')
    for line in wrong[:40]:
        print(line)
    print(f'fdisk-tables: {len(results) * len(RESULTS)} runs, {judged} tables read, {len(wrong)} wrong')
    return bool(wrong)


if __name__ == '__main__':
    raise SystemExit(main())
