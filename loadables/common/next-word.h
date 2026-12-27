/* SPDX-License-Identifier: MIT */
/* Take the next argument of a command, or NULL when none is left. */
#ifndef BASHOS_NEXT_WORD_H
#define BASHOS_NEXT_WORD_H

static inline char *
bos_next_word (WORD_LIST **list)
{
    if (!list || !*list) return NULL;
    char *word = (*list)->word->word;
    *list = (*list)->next;
    return word;
}
#endif
