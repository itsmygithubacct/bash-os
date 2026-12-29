/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Restoring the line extent after vertical motion and stepping past
   wide cells adapted from FreeBSD ul.c (supplied revision, SHA-256
   780ba5e0f8a0708629633a53ccc05a82cbea0e3938cd73721e13ed9b6dc24845). */
/*
 * Copyright (c) 1980, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */
/* ul.c — show backspaced underlines and bold text with the terminal's own
   sequences, as util-linux ul.

     ul [-i] [-t TERM] [FILE...]

   Written from the manual and the output of Debian's program.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <errno.h>
#include <stdint.h>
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
#include "ucs-width.h"

/* tinfo.c */
extern int bt_compiled_lookup (const char *term, const char *cap,
                               int *flag, int32_t *num, char **str, int *npc);

/* How a character is shown; several can be set. */
enum { UL_ALT = 1, UL_RAISED = 2, UL_LOWERED = 4, UL_UNDER = 8, UL_BOLD = 16 };

/* The sequences used, by terminfo name. */
enum { UL_SMUL, UL_RMUL, UL_SMSO, UL_RMSO, UL_REV, UL_DIM, UL_BOLD_ON, UL_SGR0,
       UL_CUU1, UL_CUF1, UL_NCAPS };
static const char *const ul_cap_names[UL_NCAPS] = {
    "smul", "rmul", "smso", "rmso", "rev", "dim", "bold", "sgr0", "cuu1", "cuf1"
};

typedef struct {
    wchar_t c;                  /* 0: nothing there */
    char mode;
    signed char width;          /* -1: the rest of a wide character */
} ul_cell;

typedef struct {
    char *cap[UL_NCAPS];
    int overstrikes;            /* the terminal shows the text as it is */
    int failed;                 /* could not grow the line */
    int indicated;              /* -i */
    ul_cell *line;
    size_t cap_cells, col, used;
    int mode;                   /* of the characters to come */
    int half;                   /* half lines up (1) or down (-1) */
    int up;                     /* lines whose blanks must not wipe out others */
} ul_state;

/* The terminal's sequence CAP without its delays, or NULL. */
static char *
ul_capability (const char *term, const char *cap)
{
    char *s = NULL;

    if (bt_compiled_lookup (term, cap, NULL, NULL, &s, NULL) != 2 || !s) {
        free (s);
        return NULL;
    }
    char *to = s;
    for (const char *p = s; *p;) {
        const char *end = p[0] == '$' && p[1] == '<' ? strchr (p, '>') : NULL;
        if (end)
            p = end + 1;
        else
            *to++ = *p++;
    }
    *to = '\0';
    return s;
}

static void
ul_put (const ul_state *u, int cap)
{
    if (u->cap[cap])
        fputs (u->cap[cap], stdout);
}

/* The first of two sequences that the terminal has. */
static void
ul_put_either (const ul_state *u, int cap, int other)
{
    ul_put (u, u->cap[cap] ? cap : other);
}

static void
ul_change_mode (const ul_state *u, int from, int to)
{
    if (from == to)
        return;
    if (from == UL_UNDER)
        ul_put (u, u->cap[UL_SMUL] ? UL_RMUL : UL_RMSO);
    else if (from)
        ul_put_either (u, UL_SGR0, UL_RMSO);
    switch (to) {
    case 0:
        break;
    case UL_ALT:
        ul_put_either (u, UL_REV, UL_SMSO);
        break;
    case UL_RAISED:
        ul_put_either (u, UL_SMUL, UL_SMSO);
        /* fall through */
    case UL_LOWERED:
        if (u->cap[UL_DIM])
            ul_put (u, UL_DIM);
        else
            ul_put_either (u, UL_REV, UL_SMSO);
        break;
    case UL_UNDER:
        ul_put_either (u, UL_SMUL, UL_SMSO);
        break;
    case UL_BOLD:
        if (u->cap[UL_BOLD_ON])
            ul_put (u, UL_BOLD_ON);
        else
            ul_put_either (u, UL_REV, UL_SMSO);
        break;
    default:
        ul_put_either (u, UL_SMSO, UL_REV);
    }
}

/* The mark that -i puts below a character. */
static int
ul_mark (int mode)
{
    switch (mode) {
    case 0: return ' ';
    case UL_ALT: return 'g';
    case UL_RAISED: return '^';
    case UL_LOWERED: return 'v';
    case UL_UNDER: return '_';
    case UL_BOLD: return '!';
    default: return 'X';
    }
}

/* Write the line, then its newline, and start another at column 0. */
static void
ul_flush (ul_state *u)
{
    int mode = 0;
    size_t marks = 0;

    for (size_t i = 0; i < u->used; i++) {
        const ul_cell *cell = &u->line[i];

        if (!u->indicated) {
            ul_change_mode (u, mode, cell->mode);
            mode = cell->mode;
        }
        if (cell->c)
            bos_write_wide (cell->c, stdout);
        else if (u->up)
            ul_put (u, UL_CUF1);
        else
            putchar (' ');
        if (cell->width > 1)
            i += (size_t) cell->width - 1;
    }
    ul_change_mode (u, mode, 0);
    putchar ('\n');
    for (size_t i = 0; i < u->used; i++)
        if (u->line[i].mode)
            marks = i + 1;
    if (u->indicated && marks) {
        for (size_t i = 0; i < marks; i++)
            putchar (ul_mark (u->line[i].mode));
        putchar ('\n');
    }
    if (u->used)
        memset (u->line, 0, u->used * sizeof *u->line);
    u->col = u->used = 0;
    if (u->up)
        u->up--;
    u->mode &= UL_ALT;
}

/* Make room for columns below END. */
static void
ul_room (ul_state *u, size_t end)
{
    if (end <= u->cap_cells)
        return;
    size_t n = end > u->cap_cells * 2 ? end : u->cap_cells * 2;
    if (n < 256)
        n = 256;
    ul_cell *line = reallocarray (u->line, n, sizeof *line);
    if (!line) {
        u->failed = 1;
        return;
    }
    u->line = line;
    memset (u->line + u->cap_cells, 0, (n - u->cap_cells) * sizeof *u->line);
    u->cap_cells = n;
}

static void
ul_move (ul_state *u, size_t col)
{
    ul_room (u, col);
    if (u->failed) return;
    u->col = col;
    if (col > u->used)
        u->used = col;
}

/* Put C at the current column: over an underscore it is underlined, over
   itself bold, and over anything else it is not shown. As in Debian's
   program the line then ends here, unless C is an underscore. */
static void
ul_character (ul_state *u, wchar_t c)
{
    int width = bos_wcwidth (c);

    if (width < 0)
        width = 1;
    ul_room (u, u->col + 3);
    if (u->failed) return;
    while (c == L'_' && u->col && u->line[u->col].width < 0)
        u->col--;
    ul_cell *cell = &u->line[u->col];
    if (c == L'_') {
        if (!cell->c)
            *cell = (ul_cell){ c, 0, 1 };
        else {
            for (int i = 0; i < cell->width; i++)
                cell[i].mode |= UL_UNDER | u->mode;
        }
        ul_move (u, u->col + (size_t) cell->width);
        return;
    }
    if (!cell->c || cell->width < 0 || cell->c == L'_') {
        int mode = u->mode | (cell->c == L'_' ? UL_UNDER : 0);
        cell->c = c;
        cell->width = (signed char) width;
        for (int i = 0; i < width; i++) {
            cell[i].mode = (char) mode;
            if (i)
                cell[i].width = -1;
        }
        u->used = u->col + (size_t) width;
    } else if (cell->c == c) {
        width = cell->width;
        for (int i = 0; i < width; i++)
            cell[i].mode |= UL_BOLD | u->mode;
        u->used = u->col + (size_t) width;
    } else {
        u->used = u->col + (size_t) (width > cell->width ? width : cell->width);
        width = cell->width;
        for (int i = 0; i < width; i++)
            cell[i].mode = (char) u->mode;
    }
    u->col += (size_t) width;
}

/* Go to the same column of the line above. */
static void
ul_reverse (ul_state *u)
{
    size_t col = u->col, used = u->used;

    u->up++;
    ul_flush (u);
    ul_put (u, UL_CUU1);
    ul_put (u, UL_CUU1);
    u->up++;
    u->col = col;
    u->used = used;
}

/* The character after an escape; 0 when it is not known. */
static int
ul_escape (ul_state *u, wint_t c)
{
    if (c == L'7')
        ul_reverse (u);
    else if (c == L'8') {
        if (u->half < 0) {
            u->half = 0;
            u->mode &= ~UL_LOWERED;
        } else if (u->half > 0) {
            u->half = 0;
            u->mode &= ~UL_RAISED;
            ul_reverse (u);
        } else {
            u->half = 1;
            u->mode |= UL_RAISED;
        }
    } else if (c == L'9') {
        if (u->half > 0) {
            u->half = 0;
            u->mode &= ~UL_RAISED;
        } else if (u->half < 0) {
            size_t col = u->col, used = u->used;
            u->half = 0;
            u->mode &= ~UL_LOWERED;
            ul_flush (u);
            u->col = col;
            u->used = used;
        } else {
            u->half = -1;
            u->mode |= UL_LOWERED;
        }
    } else {
        fflush (stdout);
        builtin_error ("unknown escape sequence in input: %o, %o", 033, (unsigned) c);
        return 0;
    }
    return 1;
}

static int
ul_stream (ul_state *u, FILE *in)
{
    int error = 0, c_out;
    wint_t c;

    if (u->overstrikes) {
        while (!bos_stopped () && !ferror (stdout) && (c_out = getc (in)) != EOF)
            putchar (c_out);
        return EXECUTION_SUCCESS;
    }
    /* A truncated character is an error if it is the entire input. */
    int first = getc (in);
    if (first != EOF)
        ungetc (first, in);
    int seen = 0;
    while (!bos_stopped () && !ferror (stdout) && (c = bos_read_wide (in, &error)) != WEOF) {
        seen = 1;
        switch (c) {
        case L'\b':
            if (u->col)
                u->col--;
            break;
        case L'\t':
            ul_move (u, (u->col | 7) + 1);
            break;
        case L'\r':
            u->col = 0;
            break;
        case L' ':
            ul_move (u, u->col + 1);
            break;
        case 016:
            u->mode |= UL_ALT;
            break;
        case 017:
            u->mode &= ~UL_ALT;
            break;
        case 033:
            c = bos_read_wide (in, &error);
            if (!ul_escape (u, c))
                return EXECUTION_FAILURE;
            break;
        case L'\n':
            ul_flush (u);
            break;
        case L'\f':
            ul_flush (u);
            putchar ('\f');
            break;
        default:
            if (iswprint (c))
                ul_character (u, (wchar_t) c);
        }
        if (u->failed) {
            builtin_error ("out of memory");
            return EXECUTION_FAILURE;
        }
    }
    if (!seen && first != EOF && !error && feof (in))
        error = EILSEQ;
    if (error) {
        fflush (stdout);
        builtin_error ("fgetwc() failed: %s", strerror (error));
        return EXECUTION_FAILURE;
    }
    if (u->used)
        ul_flush (u);
    return EXECUTION_SUCCESS;
}

static void
ul_terminal (ul_state *u, const char *given)
{
    const char *term = given ? given : getenv ("TERM");
    int flag = 0;

    if (!term) {
        builtin_error ("trouble reading terminfo");
        return;
    }
    if (bt_compiled_lookup (term, "os", &flag, NULL, NULL, NULL) < 0) {
        if (given)
            builtin_error ("terminal `%s' is not known, defaulting to `dumb'", term);
        return;
    }
    for (int i = 0; i < UL_NCAPS; i++)
        u->cap[i] = ul_capability (term, ul_cap_names[i]);
    u->overstrikes = flag;
    if (!flag && !u->cap[UL_SMUL]
        && bt_compiled_lookup (term, "ul", &flag, NULL, NULL, NULL) == 0)
        u->overstrikes = flag;
}

static int
ul_main (WORD_LIST *list, bos_getopt *g, ul_state *u)
{
    static const struct bos_longopt longopts[] = {
        { "terminal", BOS_REQ_ARG, 't' },
        { "indicated", BOS_NO_ARG, 'i' },
        { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    const char *term = NULL;
    int rc = EXECUTION_SUCCESS;

    bos_getopt_init (g, bos_shim_prog_name ("ul"), "it:T:hV", longopts, list);
    for (int c; (c = bos_getopt_next (g)) != -1;)
        switch (c) {
        case 'i': u->indicated = 1; break;
        case 't':
        case 'T': term = g->optarg; break;
        case 'h': builtin_help (); return EXECUTION_SUCCESS;
        case 'V': puts ("ul 1.0 (bash-loadable)"); return EXECUTION_SUCCESS;
        default: return EXECUTION_FAILURE;
        }
    ul_terminal (u, term);
    for (int i = 0; i < (g->noperands ? g->noperands : 1) && rc == EXECUTION_SUCCESS; i++) {
        const char *name = g->noperands ? g->operands[i] : NULL;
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
        rc = ul_stream (u, in);
        fclose (in);
    }
    return rc;
}

int
ul_builtin (WORD_LIST *list)
{
    ul_state u = { 0 };
    bos_getopt g;
    int held = bos_hold_stdout ();
    int rc = ul_main (list, &g, &u);

    bos_getopt_free (&g);
    for (int i = 0; i < UL_NCAPS; i++)
        free (u.cap[i]);
    free (u.line);
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("write error");
        __fpurge (stdout);
        clearerr (stdout);
        rc = EXECUTION_FAILURE;
    }
    bos_release_stdout (held);
    return rc;
}

char *ul_doc[] = {
    "Show text underlined or bold where the input overstrikes it.",
    "",
    "    ul [-i] [-t TERMINAL] [FILE...]",
    "",
    "    -i, --indicated               mark such text on a line below instead",
    "    -t, -T, --terminal TERMINAL   use this terminal type, not TERM's",
    "    -h, --help                    show this help",
    "    -V, --version                 show the version",
    "",
    "An underscore and a character in one place (as nroff writes them) give an",
    "underlined character, the same character twice a bold one. A terminal",
    "type without sequences for these shows plain text. Reads standard input",
    "when no FILE is given.",
    (char *)NULL
};

struct builtin ul_struct = {
    "ul",
    ul_builtin,
    BUILTIN_ENABLED,
    ul_doc,
    "ul [-i] [-t TERMINAL] [FILE...]",
    0
};
