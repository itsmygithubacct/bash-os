/* SPDX-License-Identifier: MIT */
/* lessecho prints its arguments so that a shell reads them back: characters
   that were named get an escape character, or the argument gets quotes. */
#include <config.h>
#include "loadables.h"
#include <string.h>

int
lessecho_builtin (WORD_LIST *list)
{
    char open = '"', close = '"', byte[2] = { 0 };
    const char *escape = "\\";
    unsigned char special[256] = { 0 };
    int all = 0, ended = 0;

    for (; list && list->word->word[0] == '-'; list = list->next) {
        const char *w = list->word->word + 1;
        long number = 0;
        if (*w && strchr ("pdnf", *w)) {
            char *end;
            number = strtol (w + 1, &end, 0);
            if (end == w + 1) {
                fprintf (stderr, "Missing number after -%c\n", *w);
                return EXECUTION_FAILURE;
            }
        }
        if (!strcmp (w, "-")) {
            list = list->next;
            break;
        }
        switch (*w) {
            case 'a': all = 1; break;
            case 'e': escape = strcmp (w + 1, "-") ? w + 1 : ""; break;
            case 'o': open = w[1]; break;
            case 'c': close = w[1]; break;
            case 'm':
            case 'n': {
                unsigned char c = *w == 'm' ? (unsigned char) w[1] : (unsigned char) number;
                /* The NUL byte ends the list, also for what comes later. */
                if (!c)
                    ended = 1;
                else if (!ended)
                    special[c] = 1;
                break;
            }
            case 'f': byte[0] = (char) number; escape = byte; break;
            case 'p': open = (char) number; break;
            case 'd': close = (char) number; break;
            case '?':
            case '-':
                if (*w == '?' || !strcmp (w, "-help")) {
                    fputs ("usage: lessecho [-ox] [-cx] [-pn] [-dn] [-mx] [-nn] [-ex] [-fn] [-a] file ...\n", stderr);
                    return EXECUTION_SUCCESS;
                }
                if (!strcmp (w, "-version")) {
                    puts ("1.15");
                    return sh_chkwrite (EXECUTION_SUCCESS);
                }
                fputs ("Invalid option after --\n", stderr);
                return EXECUTION_FAILURE;
            default:
                fputs ("Invalid option letter\n", stderr);
                return EXECUTION_FAILURE;
        }
    }
    for (; list; list = list->next) {
        const unsigned char *s = (const unsigned char *) list->word->word;
        int found = 0;
        for (const unsigned char *p = s; *p; p++)
            found |= special[*p];
        int quotes = all || (found && !*escape);
        if (quotes)
            putchar (open);
        for (; *s; s++) {
            if (!quotes && special[*s])
                fputs (escape, stdout);
            putchar (*s);
        }
        if (quotes)
            putchar (close);
        putchar (list->next ? ' ' : '\n');
    }
    return sh_chkwrite (EXECUTION_SUCCESS);
}

char *lessecho_doc[] = {
    "Print arguments with special characters marked for a shell.",
    "",
    "Options, each with its value in the same word:",
    "  -mX, -nN   X, or the character with number N, is special",
    "  -eX, -fN   mark special characters with X or N, not with a backslash;",
    "             with -e- put arguments that have some between quotes",
    "  -oX, -pN   the quote at the start, in place of \"",
    "  -cX, -dN   the quote at the end",
    "  -a         put every argument between quotes",
    "",
    "Exit status: 0, or 1 for a wrong option.",
    (char *) NULL
};

struct builtin lessecho_struct = {
    "lessecho", lessecho_builtin, BUILTIN_ENABLED, lessecho_doc,
    "lessecho [-ox] [-cx] [-pn] [-dn] [-mx] [-nn] [-ex] [-fn] [-a] file ...", 0
};
