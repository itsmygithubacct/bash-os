/* SPDX-License-Identifier: MIT */
/* Rename a file, but never onto one that is there. */
#ifndef BASHOS_RENAME_NOREPLACE_H
#define BASHOS_RENAME_NOREPLACE_H

#include <errno.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

/* 0, or -1 with errno; EEXIST when TO is there. */
static inline int
bos_rename_noreplace (const char *from, const char *to)
{
#ifdef SYS_renameat2
    if (syscall (SYS_renameat2, AT_FDCWD, from, AT_FDCWD, to, 1u /* RENAME_NOREPLACE */) == 0)
        return 0;
    if (errno != ENOSYS && errno != EINVAL)
        return -1;
#endif
    /* A file system without it: a link does not replace anything either. */
    if (link (from, to) < 0)
        return -1;
    if (unlink (from) == 0)
        return 0;
    int saved = errno;
    unlink (to);
    errno = saved;
    return -1;
}

#endif
