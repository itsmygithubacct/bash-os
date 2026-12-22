/* SPDX-License-Identifier: MIT */
/* ssh-time.h: spans of time as the commands of OpenSSH take them. */
#ifndef BASHOS_SSH_TIME_H
#define BASHOS_SSH_TIME_H

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* 90, 10m, 1h30m ... in seconds, or -1. */
static long
st_time (const char *text)
{
    static const char letters[] = "smhdw";
    static const long units[] = { 1, 60, 3600, 86400, 604800 };
    long all = 0;
    if (!*text)
        return -1;
    while (*text) {
        char *end;
        if (!isdigit ((unsigned char) *text))
            return -1;
        errno = 0;
        long n = strtol (text, &end, 10), unit = 1;
        if (*end) {
            const char *found = strchr (letters, tolower ((unsigned char) *end));
            if (!found)
                return -1;
            unit = units[found - letters];
            end++;
        }
        if (errno || n > (INT_MAX - all) / unit)
            return -1;
        all += n * unit;
        text = end;
    }
    return all;
}

#endif
