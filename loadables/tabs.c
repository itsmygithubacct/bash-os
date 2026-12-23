/* SPDX-License-Identifier: MIT */
/* tabs: set the tab stops of a terminal. Written for bash-os from the manual
   page and the observed output of the program of ncurses 6.5. */
#include <config.h>
#include <sys/ioctl.h>
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "bos-gnu-help.h"

extern int bt_compiled_lookup (const char *term, const char *cap, int *flag, int32_t *num,
                               char **str, int *npc);
extern int bashos_term_expand (const char *text, int count, int first, char **out);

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

/* A stop every N columns, as a list. */
static char *
tb_every (int n, int columns)
{
    char *text = xmalloc ((size_t) columns * 12 + 16), *p = text;
    *p = '\0';
    if (n > 0)
        for (int at = 1; at <= columns; at += n)
            p += sprintf (p, "%s%d", p > text ? "," : "", at);
    return text;
}

/* The columns of a list, ended by 0, or NULL after a message. In a list that
   does not rise *WRONG is set, after a message; only its end may go back. */
static int *
tb_stops (const char *list, int *wrong)
{
    size_t n = 0;
    int last = 0;
    int *stops = xmalloc ((strlen (list) + 2) * sizeof *stops);

    for (const char *p = *list == ',' ? "" : list; *p; ) {
        int relative = 0;
        long value = 0, given;
        if (*p == ',' || isspace ((unsigned char) *p)) {
            p++;
            continue;
        }
        if (*p == '+') {
            relative = 1;
            p++;
        }
        if (!isdigit ((unsigned char) *p)) {
            if (!*p || *p == ',' || isspace ((unsigned char) *p))
                continue;
            fprintf (stderr, "tabs: unexpected character found '%c'\n", *p);
            free (stops);
            return NULL;
        }
        for (; isdigit ((unsigned char) *p); p++)
            if (value < 1000000)
                value = value * 10 + (*p - '0');
        given = value;
        if (relative)
            value += last;
        if (n && value <= last && p[strspn (p, ", \t\n")] && !*wrong) {
            fprintf (stderr, "tabs: tab-stops are not in increasing order: %ld %d\n", given, last);
            *wrong = 1;
        }
        if (value > 1000000)
            value = 1000000;
        stops[n++] = last = (int) value;
    }
    stops[n] = 0;
    return stops;
}

static int
tb_flag (const char *term, const char *cap)
{
    int flag = 0;
    return bt_compiled_lookup (term, cap, &flag, NULL, NULL, NULL) == 0 && flag == 1;
}

/* Clear the margins and set the left one. Returns by how many columns the
   stops move on a terminal that cannot do it. */
static int
tb_margin (const char *term, int margin, int quiet)
{
    char *clear = NULL, *left = NULL, *out = NULL;
    int shift = 0;

    if (bt_compiled_lookup (term, "mgc", NULL, NULL, &clear, NULL) == 2) {
        if (!quiet)
            fputs (clear, stdout);
        putchar ('\r');
    }
    if (bt_compiled_lookup (term, "smglp", NULL, NULL, &left, NULL) != 2) {
        putchar ('\r');
        shift = margin;
    } else if (margin > 0) {
        if (!quiet && bashos_term_expand (left, 1, margin - 1, &out) == 0 && out)
            fputs (out, stdout);
        putchar ('\r');
    }
    free (clear);
    free (left);
    free (out);
    return shift;
}

static void
tb_line_end (int plain)
{
    fputs (plain ? "\n" : "\r\n", stdout);
}

/* The first line of -d: the list with commas between the columns. */
static void
tb_title (const char *list, int plain)
{
    fputs ("tabs ", stdout);
    for (const char *p = list; *p; ) {
        size_t n = strcspn (p, ", \t\n"), gap = strspn (p + n, ", \t\n");
        printf ("%.*s%s", (int) n, p, gap && p[n + gap] ? "," : "");
        p += n + gap;
    }
    tb_line_end (plain);
}

static void
tb_ruler (const int *stops, const char *list, int columns, int plain, int more)
{
    char *line = xmalloc ((size_t) columns + 1);

    tb_title (list, plain);
    for (int i = 1; i <= columns; i++) {
        int tens = i / 10;
        putchar (i % 10 == 0 ? (tens < 10 ? '0' + tens : 'A' + (tens - 10) % 26)
                 : i % 5 == 0 ? '+' : '-');
    }
    tb_line_end (plain);
    memset (line, '-', (size_t) columns);
    line[columns] = '\0';
    for (int i = 0, at = 0; stops[i] && columns; i++) {
        at = stops[i] > at ? stops[i] : at + 1;
        if (at > columns)
            at = columns;
        line[at - 1] = '*';
    }
    fputs (line, stdout);
    tb_line_end (plain);
    for (int i = 0; stops[i]; i++) {
        if (stops[i] > 1)
            putchar ('\t');
        putchar ('*');
    }
    if (more)
        fputs ("\t+", stdout);
    tb_line_end (plain);
    free (line);
}

int
tabs_builtin (WORD_LIST *list)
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
    char *text = NULL, *every_name = NULL, *clear = NULL, *set = NULL;
    int debug = 0, quiet = 0, margin = -1, columns = 80, every = 8, status = 0, shift = 0, layout_used = 0, dropped = 0, wrong = 0;
    int *stops = NULL;
    int32_t number = 0;
    struct winsize w;

    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("tabs"))
        return EXECUTION_SUCCESS;
    clearerr (stdout);
    for (; list; list = list->next) {
        const char *word = list->word->word;
        if (*word == '-') {
            while (*++word) {
                const char *layout = NULL;
                if (isdigit ((unsigned char) *word)) {
                    every = 0;
                    for (; isdigit ((unsigned char) *word); word++)
                        if (every < 100000)
                            every = every * 10 + (*word - '0');
                    word--;
                    free (text);
                    text = NULL;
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
                    }
                    word = "-";
                    word += strlen (word) - 1;
                    continue;
                case 'V':
                    puts ("ncurses 6.5.20250216");
                    free (text);
                    return sh_chkwrite (EXECUTION_SUCCESS);
                case 'a': case 'c': case 'f': case 'p': case 's': case 'u': {
                    char name[3] = { *word, 0, 0 };
                    if ((*word == 'a' && word[1] == '2') || (*word == 'c' && (word[1] == '2' || word[1] == '3')))
                        name[1] = *++word;
                    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
                        if (!strcmp (known[i].name, name))
                            layout = known[i].stops;
                    free (text);
                    text = savestring (layout);
                    layout_used = 1;
                    continue;
                }
                default:
                    free (text);
                    return tb_usage ();
                }
            }
        } else if (*word == '+' && word[1] == 'm') {
            if (word[2 + strspn (word + 2, "0123456789")] || strlen (word) > 7) {
                free (text);
                return tb_usage ();
            }
            margin = word[2] ? atoi (word + 2) : 10;
        } else if (*word == '+' && !word[1]) {
            continue;
        } else {
            size_t old;
            if (layout_used) {
                free (text);
                text = NULL;
                layout_used = 0;
            }
            old = text ? strlen (text) : 0;
            text = xrealloc (text, old + strlen (word) + 2);
            sprintf (text + old, "%s%s", old ? "," : "", word);
        }
    }

    if (!term)
        term = "ansi+tabs";
    if (bt_compiled_lookup (term, "tbc", NULL, NULL, &clear, NULL) < 0) {
        fprintf (stderr, "'%s': unknown terminal type.\n", term);
        status = 1;
        goto done;
    }
    if (tb_flag (term, "gn") || tb_flag (term, "hc")) {
        fprintf (stderr, tb_flag (term, "gn") ? "'%s': I need something more specific.\n"
                 : "'%s': I can't handle hardcopy terminals.\n", term);
        status = 1;
        goto done;
    }
    bt_compiled_lookup (term, "hts", NULL, NULL, &set, NULL);
    if (bt_compiled_lookup (term, "cols", NULL, &number, NULL, NULL) == 1 && number > 0)
        columns = number;
    if ((ioctl (1, TIOCGWINSZ, &w) == 0 || ioctl (2, TIOCGWINSZ, &w) == 0 || ioctl (0, TIOCGWINSZ, &w) == 0) && w.ws_col)
        columns = w.ws_col;
    if (columns > 4096)
        columns = 4096;
    if (margin > 0)
        columns = columns > margin ? columns - margin : 0;
    if (!quiet && (!clear || !set)) {
        fprintf (stderr, "tabs: terminal type '%s' cannot %s tabs\n", term, clear ? "set" : "reset");
        status = 1;
        goto done;
    }
    if (text && !text[strspn (text, ", \t\n")]) {
        free (text);
        text = NULL;
    }
    if (text) {
        /* A number alone is a distance, not a place. */
        const char *digits = text + (*text == '+');
        size_t n = strspn (digits, "0123456789");
        if (n && !digits[n + strspn (digits + n, ", ")]) {
            every = n < 6 ? atoi (digits) : 100000;
            every_name = text;
            text = NULL;
        }
    }
    if (!text) {
        text = tb_every (every, columns);
        if (!every_name) {
            every_name = xmalloc (32);
            sprintf (every_name, "%d", every);
        }
    }
    stops = tb_stops (text, &wrong);
    if (!stops) {
        status = 1;
        goto done;
    }
    if (wrong) {                        /* the old stops go nevertheless */
        if (!quiet)
            fputs (clear, stdout);
        if (debug)
            tb_title (text, quiet || !isatty (1));
        goto done;
    }
    if (!quiet) {
        fputs (clear, stdout);
        putchar ('\r');
    }
    if (margin >= 0)
        shift = tb_margin (term, margin, quiet);
    if (shift) {
        size_t n = 0;
        while (stops[n])
            n++;
        stops = xrealloc (stops, (n + 2) * sizeof *stops);
        if (!n)
            n = 1;
        size_t kept = 0;
        for (size_t i = 0; i < n; i++)
            if (stops[i] + shift <= columns)
                stops[kept++] = stops[i] + shift;
        stops[kept] = 0;
        dropped = kept < n;
    }
    if (!quiet) {
        int at = 1;
        for (int i = 0; stops[i]; i++) {
            /* What was dropped still fills the line with blanks. */
            for (; at < stops[i] && at < columns; at++)
                putchar (' ');
            fputs (set, stdout);
        }
        if ((every_name && every > 0) || dropped)
            for (; at < columns; at++)
                putchar (' ');
        if (stops[0] || dropped)
            putchar ('\r');
    }
    if (debug)
        tb_ruler (stops, every_name ? every_name : text, columns, quiet || !isatty (1), (!every_name || every == 1 || !stops[0]) && !dropped && columns);
done:
    free (text);
    free (every_name);
    free (clear);
    free (set);
    free (stops);
    fflush (stderr);
    return status ? status : sh_chkwrite (EXECUTION_SUCCESS);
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
