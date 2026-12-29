/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_HTTP_FRAMING_H
#define BASHOS_HTTP_FRAMING_H

#include <stddef.h>

enum bos_http_lines { BOS_HTTP_CRLF, BOS_HTTP_ALLOW_LF };

/* Length through the first empty line, or zero if it hasn't arrived.
   The first CHECKED bytes have already been searched. Look back from
   each new LF so a delimiter can straddle any number of reads. */
static inline size_t
bos_http_head_length (const void *head, size_t checked, size_t n, enum bos_http_lines lines)
{
    const unsigned char *p = head;
    for (size_t i = checked; i < n; i++) {
        if (p[i] != '\n')
            continue;
        if (lines == BOS_HTTP_ALLOW_LF && i && p[i - 1] == '\n')
            return i + 1;
        if (i >= 2 && p[i - 1] == '\r' && p[i - 2] == '\n'
            && (lines == BOS_HTTP_ALLOW_LF || (i >= 3 && p[i - 3] == '\r')))
            return i + 1;
    }
    return 0;
}

#endif
