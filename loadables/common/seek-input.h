/* SPDX-License-Identifier: MIT */
#ifndef BASHOS_SEEK_INPUT_H
#define BASHOS_SEEK_INPUT_H

#include "runtime.h"
#include <stdio.h>
#include <sys/stat.h>

/* Skip COUNT bytes of an operand, or count the rest of a regular file
   when COUNT is negative. Zero means to read the stream. A positive
   result smaller than COUNT means to continue with the next operand. */
BOS_SHARED long long bos_seek_input (FILE *f, long long count);

#ifdef BOS_BODIES
BOS_SHARED long long
bos_seek_input (FILE *f, long long count)
{
    struct stat st;
    if (feof (f) || ferror (f) || fstat (fileno (f), &st) != 0)
        return 0;
    if (S_ISREG (st.st_mode)) {
        /* Some virtual files report zero or a whole block, irrespective
           of the amount that can be read from them. */
        if (st.st_size <= st.st_blksize)
            return 0;
        if (count < 0) {
            off_t pos = ftello (f);
            if (pos < 0 || pos >= st.st_size)
                return 0;
            count = st.st_size - pos;
        } else if (count > st.st_size)
            /* od skips this operand without moving a shared descriptor. */
            return st.st_size;
    } else if (count < 0 || (off_t) count != count)
        return 0;
    if (fseeko (f, (off_t) count, SEEK_CUR) == 0)
        return count;
    clearerr (f);
    return 0;
}
#endif
#endif
