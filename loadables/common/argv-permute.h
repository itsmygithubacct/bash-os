/* SPDX-License-Identifier: MIT */
/* GNU getopt argument order for builtins with a hand-written option loop.

   bos_permute () copies LIST into a new list the way getopt_long would hand
   it to the program's option loop:

     - options move ahead of operands, unless POSIXLY_CORRECT is exported
       (then the first operand ends the options);
     - a cluster of short options ("-fn2", "-it:") is split into one word
       per option; an option that takes an argument gets the rest of the
       cluster, or the next word, as a separate word ("-n" "2");
     - a long option named in LONG_ARGS without "=VALUE" keeps the next word
       as its argument;
     - "--" is kept and everything after it stays an operand;
     - "-" and words that start with "-" and a digit SHORTSPEC does not
       name are left whole (the obsolete -NUM forms and negative numbers are
       the loop's business).

   SHORTSPEC uses getopt syntax ("n:fqvz", "::" for an optional argument,
   whose value stays joined). A letter not in SHORTSPEC is copied as "-X"
   so the loop reports it as an invalid option. Free the result with
   dispose_words. */
#ifndef BASHOS_ARGV_PERMUTE_H
#define BASHOS_ARGV_PERMUTE_H

#include <string.h>

extern WORD_LIST *make_word_list (WORD_DESC *, WORD_LIST *);
extern WORD_DESC *make_word (const char *);
extern void dispose_words (WORD_LIST *);

static inline void
bos_permute_add (WORD_LIST ***tail, const char *word)
{
    WORD_LIST *node = make_word_list (make_word (word), (WORD_LIST *) NULL);
    **tail = node;
    *tail = &node->next;
}

static inline WORD_LIST *
bos_permute (WORD_LIST *list, const char *shortspec,
             const char *const *long_args)
{
    WORD_LIST *opt_head = NULL, **opt_tail = &opt_head;
    WORD_LIST *arg_head = NULL, **arg_tail = &arg_head;
    SHELL_VAR *pc = find_variable ("POSIXLY_CORRECT");
    int moving = !(pc && exported_p (pc));
    /* A required option with no following word must not be given an earlier
       operand (GNU getopt: "option requires an argument", r135-a1-027). */
    int missing = 0;

    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (w[0] != '-' || w[1] == '\0') {
            if (!moving)
                break;
            bos_permute_add (&arg_tail, w);
            continue;
        }
        if (w[1] == '-' && w[2] == '\0') {
            bos_permute_add (&opt_tail, w);
            list = list->next;
            break;
        }
        if (w[1] == '-') {
            bos_permute_add (&opt_tail, w);
            if (!strchr (w, '=') && long_args)
                for (int i = 0; long_args[i]; i++)
                    if (!strcmp (w + 2, long_args[i])) {
                        if (list->next) {
                            list = list->next;
                            bos_permute_add (&opt_tail, list->word->word);
                        } else
                            missing = 1;
                        break;
                    }
            continue;
        }
        if (w[1] >= '0' && w[1] <= '9' && !strchr (shortspec, w[1])) {
            bos_permute_add (&opt_tail, w);
            continue;
        }
        for (const char *p = w + 1; *p; p++) {
            const char *s = *p != ':' ? strchr (shortspec, *p) : NULL;
            char one[3] = { '-', *p, '\0' };
            if (s && s[1] == ':' && s[2] == ':') {
                size_t n = strlen (p);
                char *joined = (char *) xmalloc (n + 2);
                joined[0] = '-';
                memcpy (joined + 1, p, n + 1);
                bos_permute_add (&opt_tail, joined);
                free (joined);
                break;
            }
            bos_permute_add (&opt_tail, one);
            if (s && s[1] == ':') {
                if (p[1])
                    bos_permute_add (&opt_tail, p + 1);
                else if (list->next) {
                    list = list->next;
                    bos_permute_add (&opt_tail, list->word->word);
                } else
                    missing = 1;
                break;
            }
        }
    }
    for (; list; list = list->next)
        bos_permute_add (&arg_tail, list->word->word);
    if (missing)
        dispose_words (arg_head);
    else
        *opt_tail = arg_head;
    return opt_head ? opt_head : arg_head;
}

#endif
