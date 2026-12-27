/* SPDX-License-Identifier: MIT */
/* birth-time.h: when a file was made, from statx(2). The structure is declared
   here, with the kernel's layout, so that every version of glibc and musl does.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASH_OS_BIRTH_TIME_H
#define BASH_OS_BIRTH_TIME_H

#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* Both numbers are -1 when it is not known. */
static struct timespec
bos_birth_time (const char *path, int follow)
{
    struct timespec born = { -1, -1 };
#ifdef SYS_statx
    struct when { int64_t sec; uint32_t nsec; int32_t spare; };
    struct {
        uint32_t mask, blksize; uint64_t attributes; uint32_t nlink, uid, gid; uint16_t mode, spare0;
        uint64_t ino, size, blocks, attributes_mask;
        struct when atime, btime, ctime, mtime;
        uint64_t spare[16];
    } x;
    const unsigned int btime = 0x800;
    memset (&x, 0, sizeof x);
    if (!syscall (SYS_statx, AT_FDCWD, path, follow ? 0 : AT_SYMLINK_NOFOLLOW, btime, &x) && x.mask & btime) {
        born.tv_sec = (time_t) x.btime.sec;
        born.tv_nsec = (long) x.btime.nsec;
    }
#else
    (void) path; (void) follow;
#endif
    return born;
}

#endif
