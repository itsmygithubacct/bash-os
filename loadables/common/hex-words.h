/* SPDX-License-Identifier: MIT */
/* hex-words.h: bytes given as arguments: 1b5b41, 0x1b5b41 or 1b 5b 41. */
#ifndef BASHOS_HEX_WORDS_H
#define BASHOS_HEX_WORDS_H

#include "hex.h"

/* The bytes of all words of LIST, at most ROOM, and in *N how many. -1 for
   none, for half a byte and for any other character. */
static inline int
bos_hex_words (WORD_LIST *list, unsigned char *out, size_t room, size_t *n)
{
    size_t have = 0;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (w[0] == '0' && (w[1] == 'x' || w[1] == 'X')) w += 2;
        int got = *w ? bos_hex_strict (w, out + have, room - have) : -1;
        if (got < 0) return -1;
        have += (size_t) got;
    }
    *n = have;
    return have ? 0 : -1;
}
#endif
