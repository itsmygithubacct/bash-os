/* SPDX-License-Identifier: MIT */
/* What somebody answers to a question of yes or no, in the words of the locale.
   Include after loadables.h. */
#ifndef BASHOS_YES_ANSWER_H
#define BASHOS_YES_ANSWER_H

#include <errno.h>
#include <langinfo.h>
#include <unistd.h>
#include "utility-signal.h"
#ifndef BASHOS_SED_REGEX_H      /* it has the same functions */
#include <regex.h>
#endif

/* 1 for yes, 0 for no and -1 for anything else, as rpmatch(3), which musl
   does not have. */
__attribute__ ((unused)) static int
yes_answer (const char *answer)
{
    static const nl_item words[2] = { NOEXPR, YESEXPR };
    for (int yes = 1; yes >= 0; yes--) {
        const char *pattern = nl_langinfo (words[yes]);
        regex_t re;
        int fits;
        if (pattern && *pattern && regcomp (&re, pattern, REG_EXTENDED | REG_NOSUB) == 0) {
            fits = regexec (&re, answer, 0, NULL, 0) == 0;
            regfree (&re);
        } else
            fits = *answer == (yes ? 'y' : 'n') || *answer == (yes ? 'Y' : 'N');
        if (fits)
            return yes;
    }
    return -1;
}

/* Read a line of standard input: is it a yes? It is read a byte at a time from
   the kernel, as the next command of the shell must still get what follows.
   The end of the input and a signal mean no. */
__attribute__ ((unused)) static int
yes_is_typed (void)
{
    char line[256], c;
    size_t n = 0;
    while (!interrupt_state && !bos_program_is_dead ()) {
        ssize_t got = read (STDIN_FILENO, &c, 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 || c == '\n')
            break;
        if (n < sizeof line - 1)
            line[n++] = c;
    }
    line[n] = 0;
    return !interrupt_state && !bos_program_is_dead () && yes_answer (line) == 1;
}
#endif
