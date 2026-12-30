/* SPDX-License-Identifier: MIT */
/* guess-pty.h: the terminal of a logind session that has none on record. */
#ifndef BASHOS_GUESS_PTY_H
#define BASHOS_GUESS_PTY_H

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

/* "pts/N" for the first one that UID got within five seconds after the session
   began at SEC and NSEC, to be freed, or NULL. */
static inline char *
bos_guess_pty (uid_t uid, time_t sec, long nsec)
{
    DIR *dir = opendir ("/dev/pts");
    struct dirent *entry;
    struct timespec first = { sec + 5, nsec };
    char best[32] = "";

    while (dir && (entry = readdir (dir)) != NULL) {
        char path[64];
        struct stat st;
        if (entry->d_name[0] == '.' || strlen (entry->d_name) > 10) continue;
        snprintf (path, sizeof path, "/dev/pts/%s", entry->d_name);
        if (stat (path, &st) < 0 || st.st_uid != uid) continue;
        struct timespec at = st.st_ctim;
        if (at.tv_sec < sec || (at.tv_sec == sec && at.tv_nsec < nsec)) continue;
        if (at.tv_sec < first.tv_sec || (at.tv_sec == first.tv_sec && (at.tv_nsec < first.tv_nsec || (!*best && at.tv_nsec == first.tv_nsec)))) {
            snprintf (best, sizeof best, "pts/%.10s", entry->d_name);
            first = at;
        }
    }
    if (dir) closedir (dir);
    return *best ? strdup (best) : NULL;
}
#endif
