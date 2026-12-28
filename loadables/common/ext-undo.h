/* SPDX-License-Identifier: MIT */
/* E2UNDO02, from transactions made on disposable images. The header
   authenticates the post-edit superblock. Keys point at pre-edit data. */
#ifndef BOS_EXT_UNDO_H
#define BOS_EXT_UNDO_H
#include "ext-fs.h"

/* Called in the command process. With -z '' use the name of the
   device in the undo directory. Never open an existing destination. */
static XF_UNUSED const char *
undo_name (const char *path, const char *program, const char *device)
{
    if (!*path)
    {
        const char *dir = getenv ("E2FSPROGS_UNDO_DIR"), *base = strrchr (device, '/');
        char *name;

        if (!dir || !*dir)
            dir = "/var/lib/e2fsprogs";
        if (asprintf (&name, "%s/%s-%s.e2undo", dir, program, base ? base + 1 : device) < 0)
        {
            fprintf (stderr, "%s: out of memory\n", program);
            _exit (1);
        }
        path = name;
    }
    printf ("Overwriting existing filesystem; this can be undone using the command:\n    e2undo %s %s\n\n", path, device);
    return path;
}

static int
undo_keys (int fd, unsigned char *keys, unsigned bs, uint64_t block)
{
    xf_p32 (keys, 0xcadecade);
    xf_p32 (keys + 4, xf_crc (~0u, keys, bs));
    return xf_pwrite_now (fd, keys, bs, block * bs);
}

/* Save the blocks that will be overwritten. For a shrinking image also
   stream the part removed by ftruncate, in [keep,end), counted in blocks.
   Blocks past KEEP are already covered there, or did not exist before.
   A key can describe many consecutive blocks. */
static int
undo_save_range (int fd, const char *path, uint64_t base, uint64_t keep, uint64_t end)
{
    /* Keep multi-block keys small enough for e2undo 1.47. */
    enum { CHUNK = 65536 };
    unsigned char h[512] = {0}, sb[1024];
    unsigned bs = xh.size, slots = bs / 16 - 1, pos = 0;
    uint64_t key = 2, next = 3, num = 0, tail = keep, hole = 0;
    int out = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out < 0) return errno;
    unsigned char *keys = xf_alloc (bs), *data = xf_alloc (tail < end ? CHUNK : bs);
    int err = EIO;
    if (xf_pread (fd, sb, 1024, base + 1024) || base % bs) goto done;
    memcpy (h, "E2UNDO02", 8);
    xf_p64 (h + 16, 1);
    xf_p64 (h + 24, 2);
    xf_p32 (h + 32, bs);
    xf_p32 (h + 36, bs);
    xf_p32 (h + 40, xf_crc (~0u, sb, sizeof sb));
    xf_p32 (h + 44, 1);
    sb[56] ^= 255;
    sb[57] ^= 255;
    if ((err = xf_pwrite_now (out, sb, 1024, bs))) goto done;
    for (size_t i = 0; i < xh.room || tail < end;)
    {
        uint64_t at;
        unsigned blocks = 1;
        if (i < xh.room)
        {
            uint64_t name = xh.piece[i++].name;
            if (!name || name - 1 >= keep) continue;
            at = name - 1;
        }
        else
        {
            at = tail;
            blocks = end - tail < CHUNK / bs ? (unsigned) (end - tail) : CHUNK / bs;
            tail += blocks;
        }
        unsigned bytes = blocks * bs;
        if (at < base / bs || at > (uint64_t) INT64_MAX / bs || next > (uint64_t) INT64_MAX / bs - blocks || num >= 16000000)
        {
            err = EFBIG;
            goto done;
        }
        int r = xf_pread_now (fd, data, bytes, at * bs);
        if (r) { err = r < 0 ? EIO : r; goto done; }
        unsigned char *p = keys + 16 * ++pos;
        xf_p64 (p, at - base / bs);
        xf_p32 (p + 8, xf_crc (~0u, data, bytes));
        xf_p32 (p + 12, bytes);
        /* A zero-filled part of a discarded image can stay sparse. Its
           size and checksum still cover every byte. */
        hole = blocks > 1 && xf_is_zero (data, bytes) ? (next + blocks) * bs : 0;
        if (!hole && (err = xf_pwrite_now (out, data, bytes, next * bs))) goto done;
        next += blocks;
        num++;
        if (pos == slots)
        {
            if ((err = undo_keys (out, keys, bs, key))) goto done;
            key = next++;
            pos = 0;
            memset (keys, 0, bs);
        }
    }
    if (pos && (err = undo_keys (out, keys, bs, key))) goto done;
    if (hole && ftruncate (out, (off_t) hole)) { err = errno; goto done; }
    xf_p64 (h + 8, num);
    xf_p32 (h + 508, xf_crc (~0u, h, 508));
    err = xf_pwrite_now (out, h, 512, 0);
    if (!err && fsync (out)) err = errno;
done:
    free (keys);
    free (data);
    if (close (out) && !err) err = errno;
    return err;
}

static int XF_UNUSED
undo_save (int fd, const char *path, uint64_t base)
{
    return undo_save_range (fd, path, base, UINT64_MAX, 0);
}
#endif
