/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_TERM_SIZE_H
#define BASHOS_TERM_SIZE_H

#include "runtime.h"
#include <sys/ioctl.h>

/* Read FD once. Supply a default for each missing dimension independently,
   or pass zero to leave it unknown. Pixel counts are zero when unavailable. */
BOS_SHARED struct winsize bos_term_size (int fd, unsigned short rows, unsigned short cols);

#ifdef BOS_BODIES
BOS_SHARED struct winsize
bos_term_size (int fd, unsigned short rows, unsigned short cols)
{
    struct winsize ws;
    if (ioctl (fd, TIOCGWINSZ, &ws) != 0)
        ws = (struct winsize) { 0 };
    if (!ws.ws_row) ws.ws_row = rows;
    if (!ws.ws_col) ws.ws_col = cols;
    return ws;
}
#endif
#endif
