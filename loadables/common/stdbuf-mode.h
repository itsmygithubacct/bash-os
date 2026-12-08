/* SPDX-License-Identifier: MIT */
/* The standard output buffering stdbuf(1) asked for. stdbuf hands the mode
   to its preloaded helper in the exported variable _STDBUF_O: "L" for line
   buffering, "0" for none, or a buffer size in bytes. A builtin that keeps
   an output buffer of its own is out of that helper's reach (and a static
   shell takes no preload at all), so it reads the request itself. */
#ifndef BASHOS_STDBUF_MODE_H
#define BASHOS_STDBUF_MODE_H

#include <stdlib.h>
#include <unistd.h>

enum {
    BOS_STDBUF_DEFAULT,     /* no request: line buffered on a terminal only */
    BOS_STDBUF_LINE,        /* -oL */
    BOS_STDBUF_NONE,        /* -o0 */
    BOS_STDBUF_FULL         /* -oSIZE: block buffered, even on a terminal */
};

static inline int
bos_stdbuf_output (void)
{
    const char *v = getenv ("_STDBUF_O");
    const char *p;

    if (!v || !*v)
        return BOS_STDBUF_DEFAULT;
    if (v[0] == 'L' && !v[1])
        return BOS_STDBUF_LINE;
    for (p = v; *p >= '0' && *p <= '9'; p++)
        ;
    if (*p)
        return BOS_STDBUF_DEFAULT;      /* not a mode stdbuf writes */
    for (p = v; *p == '0'; p++)
        ;
    return *p ? BOS_STDBUF_FULL : BOS_STDBUF_NONE;
}

/* Whether output on FD goes out a line at a time (or sooner): a terminal
   unless stdbuf asked for a block buffer, or stdbuf's -oL or -o0. */
static inline int
bos_stdbuf_line_output (int fd)
{
    switch (bos_stdbuf_output ()) {
    case BOS_STDBUF_LINE:
    case BOS_STDBUF_NONE:
        return 1;
    case BOS_STDBUF_FULL:
        return 0;
    default:
        return isatty (fd);
    }
}
#endif
