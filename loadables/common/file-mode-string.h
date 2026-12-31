/* SPDX-License-Identifier: MIT */
#ifndef BOS_FILE_MODE_STRING_H
#define BOS_FILE_MODE_STRING_H
#include "runtime.h"
#include <ctype.h>
#include <sys/stat.h>

/* The type and the permissions of a file as ls -l has them: "drwxr-sr-t". */
BOS_SHARED void bos_file_mode_string (mode_t mode, char out[11]);

#ifdef BOS_BODIES
BOS_SHARED void
bos_file_mode_string (mode_t mode, char out[11])
{
    /* Linux has the type in the four bits above the permissions. "-" is also for what is none. */
    static const char types[] = "-pc-d-b---l-s---";
    out[0] = types[mode >> 12 & 15];
    for (int i = 0; i < 9; i++)
        out[i + 1] = mode & 0400 >> i ? "rwx"[i % 3] : '-';
    /* Set-user-ID, set-group-ID and the sticky bit are at the x of their three, in capitals without it. */
    for (int i = 0; i < 3; i++) {
        char *x = out + 3 * (i + 1);
        if (mode & 04000 >> i)
            *x = *x == 'x' ? "sst"[i] : toupper ("sst"[i]);
    }
    out[10] = '\0';
}
#endif

#endif
