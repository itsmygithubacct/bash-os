/* SPDX-License-Identifier: MIT */
/* uuidparse: what a UUID says. Written for bash-os from uuidparse(1), RFC 9562
   and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "list-options.h"

enum { UP_UUID, UP_VARIANT, UP_TYPE, UP_TIME, UP_COUNT };

static const struct lo_col up_cols[UP_COUNT] = {
    { "UUID", 37, 0, NULL }, { "VARIANT", 9, 0, NULL }, { "TYPE", 10, 0, NULL }, { "TIME", 31, 0, NULL }
};

static WORD_LIST *up_words;
static const char *up_prog;

static int
up_parse (const char *s, unsigned char id[16])
{
    if (strlen (s) != 36)
        return -1;
    for (int i = 0, n = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-')
                return -1;
            continue;
        }
        if (!isxdigit ((unsigned char) s[i]))
            return -1;
        int c = tolower ((unsigned char) s[i]), d = c <= '9' ? c - '0' : c - 'a' + 10;
        id[n / 2] = (unsigned char) (n % 2 ? id[n / 2] | d : d << 4);
        n++;
    }
    return 0;
}

static uint64_t
up_number (const unsigned char *p, int n)
{
    uint64_t v = 0;
    while (n-- > 0)
        v = v << 8 | *p++;
    return v;
}

/* The time in ID, for the types that have one. */
static char *
up_time (const unsigned char id[16], int type)
{
    uint64_t t;
    int64_t seconds;
    long micro;
    struct tm tm;
    char day[64], zone[16], *text = NULL;
    if (type == 7) {
        t = up_number (id, 6);
        seconds = (int64_t) (t / 1000);
        micro = (long) (t % 1000) * 1000;
    } else {
        /* Tenths of microseconds since the Gregorian calendar began. */
        if (type == 1)
            t = (up_number (id + 6, 2) & 0xfff) << 48 | up_number (id + 4, 2) << 32 | up_number (id, 4);
        else
            t = up_number (id, 6) << 12 | (up_number (id + 6, 2) & 0xfff);
        seconds = (int64_t) (t / 10000000) - INT64_C (12219292800);
        micro = (long) (t % 10000000 / 10);
    }
    time_t when = (time_t) seconds;
    if (!localtime_r (&when, &tm) || !strftime (day, sizeof day, "%Y-%m-%d %H:%M:%S", &tm)
        || !strftime (zone, sizeof zone, "%z", &tm) || strlen (zone) != 5)
        return NULL;
    if (asprintf (&text, "%s,%06ld%.3s:%s", day, micro, zone, zone + 3) < 0)
        return NULL;
    return text;
}

static void
up_add (struct tt *t, const struct bos_columns *cols, const char *word)
{
    static const char *const types[16] = {
        "unknown", "time-based", "DCE", "name-based", "random", "sha1-based", "time-v6", "time-v7", "vendor",
        "unknown", "unknown", "unknown", "unknown", "unknown", "unknown", "unknown"
    };
    unsigned char id[16];
    int bad = up_parse (word, id), row = tt_add (t, -1), dce = !bad && (id[8] & 0xc0) == 0x80, type = bad ? 0 : id[6] >> 4;
    if (row < 0)
        return;
    for (int c = 0; c < cols->count; c++) {
        const char *s = NULL;
        char *made = NULL;
        switch (cols->index[c]) {
        case UP_UUID: s = word; break;
        case UP_VARIANT:
            s = bad ? "invalid" : dce ? "DCE" : !(id[8] & 0x80) ? "NCS" : (id[8] & 0xe0) == 0xc0 ? "Microsoft" : "other";
            break;
        case UP_TYPE: s = bad ? "invalid" : dce ? types[type] : NULL; break;
        case UP_TIME:
            if (dce && (type == 1 || type == 6 || type == 7))
                made = up_time (id, type);
            s = bad ? "invalid" : made;
            break;
        }
        t->row[row].cell[c] = s ? strdup (s) : NULL;
        free (made);
    }
}

static void
up_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "json", BOS_NO_ARG, 'J' }, { "noheadings", BOS_NO_ARG, 'n' }, { "output", BOS_REQ_ARG, 'o' },
        { "raw", BOS_NO_ARG, 'r' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    struct bos_columns cols;
    struct tt t = { .title = "uuids" };
    const char *list = NULL;
    int option, form = 0;
    bos_getopt g;
    (void) argc;
    (void) argv;
    lo_all (&cols, UP_COUNT);
    bos_getopt_init (&g, up_prog, "Jno:rVh", longs, up_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && lo_exclusive (&form, option, "Jr", longs))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'J': t.mode = TT_JSON; break;
        case 'r': t.mode = TT_RAW; break;
        case 'n': t.no_heads = 1; break;
        case 'o': list = g.optarg; break;
        case 'V':
            puts ("uuidparse from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("uuidparse"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (list && lo_select (&cols, list, up_cols, UP_COUNT))
        _exit (EXECUTION_FAILURE);
    lo_table (&t, &cols, up_cols);
    t.ascii = tt_locale_ascii ();
    t.screen = tt_screen ();
    for (int i = 0; i < g.noperands; i++)
        up_add (&t, &cols, g.operands[i]);
    if (!g.noperands) {
        /* Words of at most 8192 bytes from standard input. */
        static char word[8193];
        while (scanf (" %8192[^ \t\n]", word) == 1)
            up_add (&t, &cols, word);
    }
    tt_print (&t);
}

int
uuidparse_builtin (WORD_LIST *list)
{
    up_prog = bos_shim_prog_name ("uuidparse");
    up_words = list;
    return bos_run_apart_output (list, up_main);
}

char *uuidparse_doc[] = {
    "Show the variant, the type and the time of UUIDs.",
    "",
    "Without UUID read them from standard input, separated by blanks or lines.",
    "",
    "Options:",
    "  -J, --json         print JSON",
    "  -n, --noheadings   print no line with the names of the columns",
    "  -o, --output LIST  these columns of UUID, VARIANT, TYPE and TIME; with",
    "                     + in front, besides the usual ones",
    "  -r, --raw          print words without a table",
    "  -h, --help         show this help",
    "  -V, --version      show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin uuidparse_struct = {
    "uuidparse", uuidparse_builtin, BUILTIN_ENABLED, uuidparse_doc, "uuidparse [-Jnr] [-o LIST] [UUID]...", 0
};
