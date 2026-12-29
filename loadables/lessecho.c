/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Numeric arguments adapted from lstrtol in lessecho.c, less 668.

   Copyright (C) 1984-2024  Mark Nudelman

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions
   are met:
   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
   2. Redistributions in binary form must reproduce the above copyright
      notice in the documentation and/or other materials provided with
      the distribution.

   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY
   EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
   PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE
   FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
   CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
   OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
   BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
   OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
   IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* lessecho prints its arguments so that a shell reads them back: characters
   that were named get an escape character, or the argument gets quotes. */
#include <config.h>
#include "loadables.h"
#include <string.h>

/* Only the low byte is used. Accumulate it unsigned so arbitrarily
   long option arguments cannot overflow a signed long. As in less, a
   consumed sign or blank counts, and only lowercase x introduces hex. */
static int
lessecho_number (const char *arg)
{
    const char *p = arg;
    while (*p == ' ' || *p == '\t') p++;
    int negative = *p == '-';
    if (negative || *p == '+') p++;
    unsigned base = 10, value = 0;
    if (*p == '0') {
        p++;
        base = 8;
        if (*p == 'x') { p++; base = 16; }
    }
    for (; *p; p++) {
        unsigned digit;
        if (*p >= '0' && *p <= '9') digit = *p - '0';
        else if (*p >= 'a' && *p <= 'f') digit = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') digit = *p - 'A' + 10;
        else break;
        if (digit >= base) break;
        value = value * base + digit;
    }
    return p == arg ? -1 : (unsigned char) (negative ? -value : value);
}

int
lessecho_builtin (WORD_LIST *list)
{
    char open = '"', close = '"', byte[2] = { 0 };
    const char *escape = "\\";
    unsigned char special[256] = { 0 };
    int all = 0, ended = 0;

    for (; list && list->word->word[0] == '-'; list = list->next) {
        const char *w = list->word->word + 1;
        int number = 0;
        if (*w && strchr ("pdnf", *w)) {
            number = lessecho_number (w + 1);
            if (number < 0) {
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
        const unsigned char *p = s;
        if (!all) while (*p && !special[*p]) p++;
        if (all || (*p && !*escape)) {
            putchar (open);
            fputs ((const char *) s, stdout);
            putchar (close);
        } else {
            while (*p) {
                fwrite (s, 1, (size_t) (p - s), stdout);
                fputs (escape, stdout);
                s = p++;
                while (*p && !special[*p]) p++;
            }
            fputs ((const char *) s, stdout);
        }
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
