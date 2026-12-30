/* SPDX-License-Identifier: MIT */
/* partition-bytes.h: the start of a disk and the texts in it, for blkid and lsblk. */
#ifndef BASHOS_PARTITION_BYTES_H
#define BASHOS_PARTITION_BYTES_H

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>
#include "utility-signal.h"

/* Take blanks and tabs off the end of S. */
static inline void
bos_trim_end (char *s)
{
    size_t n = strlen (s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = '\0';
}

/* The name of a GPT partition: N bytes of UTF-16LE, with ? for what is not ASCII. */
static inline void
bos_utf16le_ascii (char *out, size_t room, const unsigned char *in, size_t n)
{
    size_t at = 0;
    if (!room) return;
    for (size_t i = 0; i + 1 < n && at + 1 < room && (in[i] || in[i + 1]); i += 2)
        out[at++] = in[i + 1] || in[i] < 0x20 || in[i] > 0x7e ? '?' : (char) in[i];
    out[at] = '\0';
    bos_trim_end (out);
}

/* Up to ROOM bytes from the start of PATH. Returns how many, or -1 with errno. */
static inline ssize_t
bos_read_start (const char *path, unsigned char *buf, size_t room)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    size_t have = 0;
    if (fd < 0) return -1;
    while (have < room) {
        ssize_t r = read (fd, buf + have, room - have);
        if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (r < 0) {
            int error = errno;
            close (fd);
            errno = error;
            return -1;
        }
        if (r == 0) break;
        have += (size_t) r;
    }
    close (fd);
    return (ssize_t) have;
}
#endif
