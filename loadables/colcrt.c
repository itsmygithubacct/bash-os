/* SPDX-License-Identifier: MIT */
/* colcrt.c — make nroff output readable on a screen, as util-linux colcrt.

     colcrt [-] [-2] [FILE...]

   Underlines go as dashes to a line of their own below the text. Written
   from the manual and the output of Debian's program.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#include "loadables.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"
#include "closed-stdout.h"
#include "wide-input.h"
#include "utility-signal.h"

#define CC_COLUMNS 132

typedef struct {
    int no_underline, half_lines;
    int printed;                /* a line was written for this input */
    int col, underlined;        /* underlined: a dash was set in this line */
    wchar_t text[CC_COLUMNS];   /* 0: nothing there, and the line ends */
    char under[CC_COLUMNS], dash[CC_COLUMNS];
} cc_state;

static void
cc_clear (cc_state *s)
{
    s->col = s->underlined = 0;
    memset (s->text, 0, sizeof s->text);
    memset (s->under, 0, sizeof s->under);
    memset (s->dash, 0, sizeof s->dash);
}

/* Write the line of text and the one with its dashes; NEWLINE unless the
   input ended inside the line. */
static void
cc_flush (cc_state *s, int newline)
{
    int n = 0, dashes = 0, blank = 1;

    while (n < CC_COLUMNS && s->text[n])
        n++;
    while (n && s->text[n - 1] == L' ')
        n--;
    for (int i = 0; i < CC_COLUMNS; i++) {
        if (s->dash[i])
            dashes = i + 1;
        if (s->text[i] && !s->under[i])
            blank = 0;
    }

    for (int i = 0; i < n; i++)
        bos_write_wide (s->text[i], stdout);
    /* A line of underlines alone has no text line above, but at the start. */
    if (newline && (!blank || !s->printed || s->no_underline || s->half_lines))
        putchar ('\n');
    for (int i = 0; i < dashes; i++)
        putchar (s->dash[i] ? '-' : ' ');
    if (s->underlined || s->half_lines)
        putchar ('\n');
    s->printed = 1;
    cc_clear (s);
}

/* Take the output back N columns, as an escape sequence does. */
static void
cc_back (cc_state *s, int n)
{
    s->col = s->col > n ? s->col - n : 0;
    for (int i = s->col + 1; i < CC_COLUMNS; i++) {
        s->text[i] = 0;
        s->under[i] = s->dash[i] = 0;
    }
}

static int
cc_stream (cc_state *s, FILE *in)
{
    int error = 0;
    wint_t c;

    cc_clear (s);
    s->printed = 0;
    if (s->half_lines)
        putchar ('\n');
    /* A truncated character is an error if it is the entire input. */
    int first = getc (in);
    if (first != EOF)
        ungetc (first, in);
    int seen = 0;
    while (!bos_stopped () && !ferror (stdout) && (c = bos_read_wide (in, &error)) != WEOF) {
        seen = 1;
        if (c == L'\n') {
            if (s->col)
                cc_flush (s, 1);
            else {
                if (!s->printed || s->no_underline || s->half_lines)
                    putchar ('\n');
                s->printed = 1;
            }
            continue;
        }
        if (s->col >= CC_COLUMNS) {
            /* Debian's program reads nothing after too long a line. */
            cc_flush (s, 1);
            return EXECUTION_SUCCESS;
        }
        if (c == L'\033') {
            c = bos_read_wide (in, &error);
            if (c == L'7')
                cc_back (s, 2);
            else if (c == L'8')
                cc_back (s, 1);
            if (c == WEOF)
                break;
            s->col++;
        } else if (c == L'\t') {
            /* On a tab stop it does nothing. */
            while (s->col % 8 && s->col < CC_COLUMNS)
                s->text[s->col++] = L' ';
        } else if (c == L'_') {
            s->text[s->col] = L' ';
            s->under[s->col] = 1;
            s->underlined = !s->no_underline;
            s->dash[s->col++] = !s->no_underline;
        } else if (iswprint (c))
            s->text[s->col++] = (wchar_t) c;
    }
    if (!seen && first != EOF && !error && feof (in))
        error = EILSEQ;
    if (error) {
        fflush (stdout);
        builtin_error ("fgetwc() failed: %s", strerror (error));
        return EXECUTION_FAILURE;
    }
    if (s->col)
        cc_flush (s, 0);
    return EXECUTION_SUCCESS;
}

static int
cc_main (WORD_LIST *list, bos_getopt *g)
{
    static const struct bos_longopt longopts[] = {
        { "no-underlining", BOS_NO_ARG, 'u' },
        { "half-lines", BOS_NO_ARG, '2' },
        { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    cc_state s = { 0 };
    int rc = EXECUTION_SUCCESS, files = 0;

    bos_getopt_init (g, bos_shim_prog_name ("colcrt"), "2Vh", longopts, list);
    for (int c; (c = bos_getopt_next (g)) != -1;)
        switch (c) {
        case 'u': s.no_underline = 1; break;
        case '2': s.half_lines = 1; break;
        case 'h': builtin_help (); return EXECUTION_SUCCESS;
        case 'V': puts ("colcrt 1.0 (bash-loadable)"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }
    /* "-" is an option here, wherever it is. */
    for (int i = 0; i < g->noperands; i++)
        if (!strcmp (g->operands[i], "-"))
            s.no_underline = 1;
        else
            files++;
    for (int i = 0; i < (files ? g->noperands : 1) && rc == EXECUTION_SUCCESS; i++) {
        const char *name = files ? g->operands[i] : NULL;
        if (name && !strcmp (name, "-"))
            continue;
        FILE *in = name ? fopen (name, "r") : bos_own_stdin ();
        if (!in) {
            int error = errno;
            fflush (stdout);
            if (name)
                builtin_error ("cannot open %s: %s", name, strerror (error));
            else
                builtin_error ("fgetwc() failed: %s", strerror (error));
            return EXECUTION_FAILURE;
        }
        rc = cc_stream (&s, in);
        fclose (in);
    }
    return rc;
}

int
colcrt_builtin (WORD_LIST *list)
{
    bos_getopt g;
    int held = bos_hold_stdout ();
    int rc = cc_main (list, &g);

    bos_getopt_free (&g);
    if (!held && (fflush (stdout) == EOF || ferror (stdout))) {
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
        __fpurge (stdout);
        clearerr (stdout);
        rc = EXECUTION_FAILURE;
    }
    bos_release_stdout (held);
    return rc;
}

char *colcrt_doc[] = {
    "Show nroff output on a screen: underlines become dashes below the text.",
    "",
    "    colcrt [-] [-2] [FILE...]",
    "",
    "    -, --no-underlining  leave underlines out",
    "    -2, --half-lines     write the line below every line, even when empty",
    "    -h, --help           show this help",
    "    -V, --version        show the version",
    "",
    "Without -2, empty lines are left out. Text after column 132 is cut.",
    "Reads standard input when no FILE is given.",
    (char *)NULL
};

struct builtin colcrt_struct = {
    "colcrt",
    colcrt_builtin,
    BUILTIN_ENABLED,
    colcrt_doc,
    "colcrt [-] [-2] [FILE...]",
    0
};
