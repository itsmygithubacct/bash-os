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
undo_save (int fd, const char *path, uint64_t base)
{
    unsigned char h[512] = {0}, sb[1024];
    unsigned bs = xh.size, slots = bs/16 - 1;
    int out = open (path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if (out < 0) return errno;
    unsigned char *keys = xf_alloc (bs), *data = xf_alloc (bs);
    uint64_t key = 2, num = 0;
    int err = EIO;
    if (xf_pread (fd,sb,1024,base+1024)) goto done;
    memcpy (h,"E2UNDO02",8);
    xf_p64 (h+8,xh.n);
    xf_p64 (h+16,1);
    xf_p64 (h+24,2);
    xf_p32 (h+32,bs);
    xf_p32 (h+36,bs);
    xf_p32 (h+40,xf_crc (~0u,sb,sizeof sb));
    xf_p32 (h+44,1);
    sb[56] ^= 255;
    sb[57] ^= 255;
    if (xf_pwrite_now (out,sb,1024,bs)) goto done;
    for (size_t i = 0; i < xh.room; i++)
        if (xh.piece[i].name)
        {
            uint64_t at = xh.piece[i].name-1;
            if (at*bs < base || base%bs || xf_pread_now (fd,data,bs,at*bs)) goto done;
            unsigned pos = num % slots + 1;
            unsigned char *p = keys+16*pos;
            xf_p64 (p,at-base/bs);
            xf_p32 (p+8,xf_crc (~0u,data,bs));
            xf_p32 (p+12,bs);
            if (xf_pwrite_now (out,data,bs,(key+pos)*bs)) goto done;
            if (++num == xh.n || pos == slots)
            {
                xf_p32 (keys,0xcadecade);
                xf_p32 (keys+4,xf_crc (~0u,keys,bs));
                if (xf_pwrite_now (out,keys,bs,key*bs)) goto done;
                key += pos+1;
                memset (keys,0,bs);
            }
        }
    xf_p32 (h+508,xf_crc (~0u,h,508));
    if (!xf_pwrite_now (out,h,512,0) && !fsync (out)) err = 0;
done:
    free (keys);
    free (data);
    if (close (out) && !err) err = errno;
    return err;
}
#endif
