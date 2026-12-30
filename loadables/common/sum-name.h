/* SPDX-License-Identifier: MIT */
/* sum-name.h: a file name in a list of checksums. */
#ifndef BASHOS_SUM_NAME_H
#define BASHOS_SUM_NAME_H

/* Read \n, \r and \\ in S, in place. -1 for another escape. */
static inline int
bos_sum_unescape (char *s)
{
    char *out = s;
    for (; *s; s++) {
        if (*s != '\\') { *out++ = *s; continue; }
        s++;
        if (*s != 'n' && *s != 'r' && *s != '\\') return -1;
        *out++ = *s == 'n' ? '\n' : *s == 'r' ? '\r' : '\\';
    }
    *out = '\0';
    return 0;
}
#endif
