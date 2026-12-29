/* SPDX-License-Identifier: MIT */
/* tabs: set the tab stops of a terminal. The options and messages were written
   for bash-os from the manual page; the lists, the margins and the output are
   adapted from tabs.c of ncurses 6.5, which has this notice:

   Copyright 2020-2023,2024 Thomas E. Dickey
   Copyright 2008-2016,2017 Free Software Foundation, Inc.

   Permission is hereby granted, free of charge, to any person obtaining a
   copy of this software and associated documentation files (the
   "Software"), to deal in the Software without restriction, including
   without limitation the rights to use, copy, modify, merge, publish,
   distribute, distribute with modifications, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included
   in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
   IN NO EVENT SHALL THE ABOVE COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
   DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR
   THE USE OR OTHER DEALINGS IN THE SOFTWARE.

   Except as contained in this notice, the name(s) of the above copyright
   holders shall not be used in advertising or otherwise to promote the
   sale, use or other dealings in this Software without prior written
   authorization.
*/
#include <config.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "terminfo-expand.h"

extern int bt_compiled_lookup (const char *term, const char *cap, int *flag, int32_t *num,
                               char **str, int *npc);
extern void bt_compiled_hold (int on);
extern int bashos_term_refused (const char *term);
extern int bashos_term_tty (int *owned);
extern void bashos_term_size (int fd, const char *term, int use_env, int set, int *rows, int *columns);
extern int bashos_term_put (const char *term, const char *text, FILE *to);

static int
tb_usage (void)
{
    fflush (stdout);
    fputs ("Usage: tabs [options] [tabstop-list]\n\nOptions:\n"
           "  -0       no tab stops\n"
           "  -8       a stop every 8 columns; any other digit works too\n"
           "  -a       assembler of IBM S/370\n"
           "  -a2      assembler of IBM S/370, the other layout\n"
           "  -c       COBOL\n"
           "  -c2      COBOL, compact\n"
           "  -c3      COBOL, compact with more stops\n"
           "  -d       show a ruler and where the stops are\n"
           "  -f       FORTRAN\n"
           "  -n       change nothing on the terminal\n"
           "  -p       PL/I\n"
           "  -s       SNOBOL\n"
           "  -u       assembler of UNIVAC 1100\n"
           "  -T name  the type of the terminal\n"
           "  -V       print the version\n\n"
           "The list has columns in rising order, such as 1,11,21. With + a number\n"
           "counts from the stop before it: 1,+10,+10 is the same.\n", stderr);
    return 1;
}

/* The string CAP of TERM in new memory, or NULL. */
static char *
tb_string (const char *term, const char *cap)
{
    char *text = NULL;
    return bt_compiled_lookup (term, cap, NULL, NULL, &text, NULL) == 2 ? text : NULL;
}

/* Write CAP of TERM with two parameters. */
static void
tb_put (const char *term, const char *cap, int first, int second)
{
    const struct ti_param given[TI_PARAMS] = { { NULL, first }, { NULL, second } };
    char *text = tb_string (term, cap);
    char *full = text ? ti_expand (text, given) : NULL;

    if (full)
        bashos_term_put (term, full, stdout);
    free (full);
    free (text);
}

static int
tb_has (const char *term, const char *cap)
{
    return bt_compiled_lookup (term, cap, NULL, NULL, NULL, NULL) == 2;
}

/* Set the left margin, or clear the margins with 0. 0: TERM cannot do it. */
static int
tb_margin (const char *term, int margin, int columns, int quiet)
{
    if (!margin) {
        if (!tb_has (term, "mgc"))
            return 0;
        if (!quiet)
            tb_put (term, "mgc", 0, 0);
        return 1;
    }
    margin--;                           /* columns count from 0 there */
    if (tb_has (term, "smgl")) {
        if (quiet)
            return 1;
        if (tb_has (term, "hpa"))
            tb_put (term, "hpa", margin, 0);
        else if (margin && tb_has (term, "cuf"))
            tb_put (term, "cuf", margin, 0);
        else
            printf ("%*s", margin, "");
        tb_put (term, "smgl", 0, 0);
    } else if (tb_has (term, "smglp")) {
        if (!quiet)
            tb_put (term, "smglp", margin, tb_has (term, "smgrp") ? 0 : columns);
    } else if (tb_has (term, "smglr")) {
        if (!quiet)
            tb_put (term, "smglr", margin, columns);
    } else
        return 0;
    return 1;
}

/* Add the words of WORD to a list, with commas between them. */
static char *
tb_add (char *list, const char *word)
{
    size_t used = list ? strlen (list) : 0;
    char *to;
    int last = 0;

    list = xrealloc (list, used + 2 * strlen (word) + 2);
    to = list + used;
    *to = '\0';
    for (; *word; word++) {
        int c = (unsigned char) *word;
        if (isspace (c)) {
            if (isdigit (last))
                c = ',';
            else if (last != ',')
                continue;
        }
        if (isspace (c) || c == ',') {
            last = ',';
            continue;
        }
        if ((last == ',' || (!last && used && list[used - 1] != ',')))
            *to++ = ',';
        *to++ = (char) c;
        last = c;
    }
    *to = '\0';
    return list;
}

/* Is LIST numbers and commas, with a number at its end? */
static int
tb_legal (const char *list)
{
    size_t size = strlen (list), ok = strspn (list, "0123456789,+");

    if (size && list[size - 1] == ',')
        fprintf (stderr, "tabs: trailing comma found '%s'\n", list);
    else if (list[ok])
        fprintf (stderr, "tabs: unexpected character found '%c'\n", list[ok]);
    else
        return 1;
    return 0;
}

/* The columns of LIST, all SHIFT further, ended by 0; NULL after a message. A
   number alone is a distance. */
static int *
tb_stops (const char *list, int columns, int shift)
{
    int *stops = xmalloc ((strlen (list) + (size_t) columns + 2) * sizeof *stops);
    int n = 0, value = 0, before = 0;

    if (!columns) {                     /* the margin takes them all */
        *stops = 0;
        return stops;
    }
    for (; *list; list++) {
        if (isdigit ((unsigned char) *list)) {
            value = value * 10 + (*list - '0');
            if (value > columns)
                value = columns;
        } else if (*list == ',') {
            stops[n] = value + before + shift;
            if (n && stops[n] <= stops[n - 1]) {
                fprintf (stderr, "tabs: tab-stops are not in increasing order: %d %d\n", value, stops[n - 1]);
                free (stops);
                return NULL;
            }
            n++;
            value = before = 0;
        } else if (*list == '+' && n)
            before = stops[n - 1];
    }
    if (!n && value > 0) {
        int step = value;
        for (value = 1; n < columns - 1; value += step)
            stops[n++] = value + shift;
    }
    stops[n++] = value + before + shift;
    stops[n] = 0;
    return stops;
}

static void
tb_set (const char *term, const char *set, const int *stops, int columns)
{
    int last = 1;

    if (*stops > 0)
        putchar ('\r');
    for (; *stops > 0; stops++) {
        for (; last < *stops && last < columns; last++)
            putchar (' ');
        if (*stops > columns)
            break;
        bashos_term_put (term, set, stdout);
        last = *stops;
    }
    putchar ('\r');
}

/* Columns, the stops among them, and a line that uses the stops. */
static void
tb_ruler (const int *stops, int columns, const char *end)
{
    const int *s = stops;

    for (int i = 1; i <= columns; i++) {
        int tens = i / 10;
        putchar (i % 10 == 0 ? tens < 10 ? '0' + tens : 'A' + (tens - 10) % 26 : i % 5 ? '-' : '+');
    }
    fputs (end, stdout);
    for (int i = 1; i <= columns; i++) {
        int here = *s > 0 && *s <= i;
        putchar (here ? '*' : '-');
        s += here;
    }
    fputs (end, stdout);
    for (; *stops > 0 && *stops <= columns; stops++)
        fputs (*stops == 1 ? "*" : "\t*", stdout);
    if (*stops < columns)               /* and one past the stops */
        fputs ("\t+", stdout);
    fputs (end, stdout);
}

static int
tb_run (WORD_LIST *list)
{
    static const struct { const char *name, *stops; } known[] = {
        { "a", "1,10,16,36,72" }, { "a2", "1,10,16,40,72" }, { "c", "1,8,12,16,20,55" },
        { "c2", "1,6,10,14,49" },
        { "c3", "1,6,10,14,18,22,26,30,34,38,42,46,50,54,58,62,67" },
        { "f", "1,7,11,15,19,23" },
        { "p", "1,5,9,13,17,21,25,29,33,37,41,45,49,53,57,61" },
        { "s", "1,10,55" }, { "u", "1,12,20,44" }
    };
    SHELL_VAR *type = find_variable ("TERM");
    const char *term = type && exported_p (type) ? value_cell (type) : NULL;
    const char *end = "\n";
    char *text = NULL, *clear = NULL, *set = NULL;
    int debug = 0, quiet = 0, margin = -1, layout = 0, status = EXECUTION_FAILURE;
    int fd, owned = 0, rows, columns, modes_changed = 0;
    struct termios before, mode;

    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("tabs"))
        return EXECUTION_SUCCESS;
    clearerr (stdout);
    for (; list; list = list->next) {
        const char *word = list->word->word;
        if (*word == '-') {
            while (*++word) {
                char name[3] = { *word, 0, 0 };
                if (isdigit ((unsigned char) *word)) {
                    size_t n = strspn (word, "0123456789+, \t\n");
                    free (text);
                    text = xmalloc (n + 1);
                    memcpy (text, word, n);
                    text[n] = '\0';
                    layout = 1;
                    word += n - 1;
                    continue;
                }
                switch (*word) {
                case 'd': debug = 1; continue;
                case 'n': quiet = 1; continue;
                case 'T':
                    /* Debian's program ignores the word after -Tname. */
                    if (word[1])
                        term = word + 1;
                    if (list->next) {
                        list = list->next;
                        if (!word[1])
                            term = list->word->word;
                    } else if (!word[1]) {
                        free (text);
                        return tb_usage ();
                    }
                    word = "-";
                    continue;
                case 'V':
                    puts ("ncurses 6.5.20250216");
                    free (text);
                    return sh_chkwrite (EXECUTION_SUCCESS);
                case 'a': case 'c': case 'f': case 'p': case 's': case 'u':
                    if ((*word == 'a' && word[1] == '2') || (*word == 'c' && (word[1] == '2' || word[1] == '3')))
                        name[1] = *++word;
                    free (text);
                    text = NULL;
                    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
                        if (!strcmp (known[i].name, name))
                            text = savestring (known[i].stops);
                    layout = 1;
                    continue;
                default:
                    free (text);
                    return tb_usage ();
                }
            }
        } else if (*word == '+' && word[1] == 'm') {
            margin = word[2] ? 0 : 10;
            for (word += 2; *word; word++) {
                if (!isdigit ((unsigned char) *word)) {
                    free (text);
                    return tb_usage ();
                }
                margin = margin > 100000 ? margin : margin * 10 + (*word - '0');
            }
        } else if (strcmp (word, "+")) {
            if (layout) {
                free (text);
                text = NULL;
                layout = 0;
            }
            text = tb_add (text, word);
        }
    }

    if (!term)
        term = "ansi+tabs";
    if (bashos_term_refused (term)) {
        free (text);
        return EXECUTION_FAILURE;
    }
    fd = bashos_term_tty (&owned);
    bashos_term_size (fd, term, 1, 0, &rows, &columns);
    if (margin > 0)
        columns = columns > margin ? columns - margin : 0;
    clear = tb_string (term, "tbc");
    set = tb_string (term, "hts");
    if (!clear || !set)
        fprintf (stderr, "tabs: terminal type '%s' cannot %s tabs\n", term, clear ? "set" : "reset");
    else if (!text || !*text || tb_legal (text)) {
        const char *shown = text && *text ? text : "8";
        int *stops;
        if (!quiet) {
            const char *control = !strncmp (clear, "\033[", 2) ? clear + 2 : *clear == '\233' ? clear + 1 : clear;
            if (isatty (1)) {
                if (tcgetattr (1, &before) == 0) {
                    mode = before;      /* or \r would be \n */
                    mode.c_oflag &= ~(tcflag_t) OCRNL;
                    modes_changed = tcsetattr (1, TCSADRAIN, &mode) == 0;
                }
                end = "\r\n";
            }
            if (strcmp (control, "3g")) /* not ANSI: it may need the first column */
                putchar ('\r');
            bashos_term_put (term, clear, stdout);
        }
        if (margin >= 0) {
            putchar ('\r');
            if (margin && tb_margin (term, 0, columns, quiet))
                putchar ('\r');
            if (tb_margin (term, margin, columns, quiet))
                margin = 0;
        }
        stops = tb_stops (shown, columns, margin > 0 ? margin : 0);
        if (stops && !quiet)
            tb_set (term, set, stops, columns);
        if (debug)
            printf ("tabs %s%s", shown, end);
        if (stops && debug)
            tb_ruler (stops, columns, end);
        free (stops);
        status = EXECUTION_SUCCESS;
    }
    fflush (stdout);
    if (modes_changed)
        tcsetattr (1, TCSADRAIN, &before);
    if (owned)
        close (fd);
    free (text);
    free (clear);
    free (set);
    fflush (stderr);
    return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
}

int
tabs_builtin (WORD_LIST *list)
{
    int status;

    bt_compiled_hold (1);
    status = tb_run (list);
    bt_compiled_hold (0);
    return status;
}

char *tabs_doc[] = {
    "Set the tab stops of the terminal.",
    "",
    "Without a list, set a stop every 8 columns. The LIST has columns in rising",
    "order, separated by commas or blanks; +N counts from the stop before it.",
    "",
    "  -N       a stop every N columns, -0 for none",
    "  -a, -a2, -c, -c2, -c3, -f, -p, -s, -u  layouts for old languages",
    "  -d       show a ruler and where the stops are",
    "  -n       change nothing on the terminal",
    "  +mN      set the left margin to N, or 10",
    "  -T NAME  the type of the terminal",
    (char *) NULL
};

struct builtin tabs_struct = {
    "tabs", tabs_builtin, BUILTIN_ENABLED, tabs_doc,
    "tabs [OPTION]... [LIST]", 0
};
