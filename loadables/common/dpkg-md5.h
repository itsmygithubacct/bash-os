/* SPDX-License-Identifier: MIT */
/* The MD5 sum of a file, as dpkg's database has it. */
#ifndef BOS_DPKG_MD5_H
#define BOS_DPKG_MD5_H
#include "md5-digest.h"

static void
dk_hex (bos_md5 *m, char hash[33])
{
    unsigned char digest[16];

    bos_md5_end (m, digest);
    for (int i = 0; i < 16; i++)
        sprintf (hash + 2 * i, "%02x", digest[i]);
}

/* The MD5 sum of the file PATH; -1 if it cannot be read. */
static int
dk_md5 (const char *path, char hash[33])
{
    static char block[65536];
    bos_md5 m;
    ssize_t n;
    int fd = open (path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return -1;
    bos_md5_init (&m);
    while ((n = read (fd, block, sizeof block)) > 0 || (n < 0 && errno == EINTR))
        if (n > 0)
            bos_md5_add (&m, block, (size_t) n);
    int e = errno;
    close (fd);
    errno = e;
    dk_hex (&m, hash);
    return n < 0 ? -1 : 0;
}

#endif
