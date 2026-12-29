/* SPDX-License-Identifier: MIT */
/* expand.c — POSIX expand(1) as a bash builtin.
 *
 * Closes the POSIX gap noted in POSIX-CONFORMANCE-RESEARCH.md §4.1.
 * Replaces tabs with the appropriate number of spaces so that the
 * column reaches the next tab stop.
 *
 *   expand [-i] [-t TABLIST] [FILE...]
 *
 *   -i           initial-only: tabs after the first non-blank are
 *                left alone
 *   -t TABLIST   tab stops; either a single number (every-N-cols) or
 *                a comma/space-separated list of column positions.
 *                Default: 8 (every 8 columns).
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <limits.h>
#include <stdint.h>

#include "loadables.h"
#include "utility-signal.h"
#include "name-error.h"
#include "shim-prog-name.h"
#include "gnu-longopt.h"
#include "tablist.h"
#include "stdbuf-mode.h"
#include "bos-gnu-help.h"
#include "own-stdin.h"

typedef struct {
    bos_tabs tabs;          /* -t stops and extensions (tablist.h) */
    uintmax_t every;
    int initial_only;
} bx_opts;

/* Return the padding, without overflowing when forming the next column. */
static uintmax_t
bx_padding (uintmax_t col, const bx_opts *o)
{
    if (o->every > 0)
        return o->every - col % o->every;
    /* Explicit list: first stop > col. */
    for (size_t i = 0; i < o->tabs.n_stops; i++)
        if ((uintmax_t) o->tabs.stops[i] > col) return o->tabs.stops[i] - col;
    /* Past the last explicit stop: /N gives multiples of N, +N gives a
       repeat every N relative to the last stop (GNU get_next_tab_column). */
    if (o->tabs.extend_size > 0)
        return o->tabs.extend_size - col % o->tabs.extend_size;
    if (o->tabs.increment_size > 0) {
        uintmax_t end_tab = o->tabs.n_stops > 0 ? o->tabs.stops[o->tabs.n_stops - 1] : 0;
        return o->tabs.increment_size - ((col - end_tab) % o->tabs.increment_size);
    }
    return 1;
}

typedef struct {
    uintmax_t col;
    int seen_nonblank;
    const char *name;   /* the input, for diagnostics */
} bx_state;

/* Buffer locally instead of changing the shell's stdout with setvbuf. Bash's
   line-buffered stdout otherwise enters libc even for each padding space.
   LINE: a newline sends the buffer (a terminal, or stdbuf -oL or -o0).
   UNBUFFERED: bx_process sends what each input byte made (stdbuf -o0).
   What is sent early is also flushed out of the shell's stdout, and a
   failed write ends the run at once. */
typedef struct {
    unsigned char data[16384];
    size_t used;
    int line, unbuffered;
    int error;
} bx_output;

static void
bx_flush (bx_output *out)
{
    if (!out->error && out->used) {
        errno = 0;
        if (fwrite (out->data, 1, out->used, stdout) != out->used
            || ((out->line || out->unbuffered)
                && (fflush (stdout) == EOF || ferror (stdout))))
            out->error = errno ? errno : EIO;
    }
    out->used = 0;
}

static void
bx_byte (bx_output *out, unsigned char c)
{
    out->data[out->used++] = c;
    if (out->used == sizeof out->data || (out->line && c == '\n'))
        bx_flush (out);
}

static void
bx_spaces (bx_output *out, uintmax_t count)
{
    while (count && !out->error) {
        size_t n = sizeof out->data - out->used;
        if (count < n) n = count;
        memset (out->data + out->used, ' ', n);
        out->used += n;
        count -= n;
        if (out->used == sizeof out->data) bx_flush (out);
    }
}

/* Expand F to its end. What is not a tab, a newline or a backspace is copied
   in runs. */
static int
bx_process (FILE *f, const bx_opts *o, bx_state *state, bx_output *out)
{
    unsigned char data[32768];
    ssize_t got = 0;

    while (!out->error && !bos_program_is_dead ()) {
        got = read (fileno (f), data, sizeof data);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) break;
        const unsigned char *p = data, *end = data + got;
        while (p < end && !out->error) {
            size_t room = sizeof out->data - out->used, n = end - p, k = 0;
            unsigned char *to = out->data + out->used;
            if (n > room) n = room;
            if (out->unbuffered) n = 1;
            /* With -i a tab after other text stays one. */
            int keep_tabs = o->initial_only && state->seen_nonblank;
            /* '\b', '\t' and '\n' are 8, 9 and 10. */
            while (k < n && ((unsigned char) (p[k] - '\b') > 2
                             || (keep_tabs && p[k] == '\t'))) {
                to[k] = p[k];
                k++;
            }
            if (k) {
                for (size_t i = 0; o->initial_only && !state->seen_nonblank && i < k; i++)
                    state->seen_nonblank = p[i] != ' ';
                out->used += k;
                p += k;
                if (out->used == sizeof out->data) bx_flush (out);
                if (k > UINTMAX_MAX - state->col) goto overflow;
                state->col += k;
            } else if (*p == '\t') {
                uintmax_t padding = bx_padding (state->col, o);
                if (padding > UINTMAX_MAX - state->col) goto overflow;
                state->col += padding;
                bx_spaces (out, padding);
                p++;
            } else {
                bx_byte (out, *p);
                if (*p == '\n') {
                    state->col = 0;
                    state->seen_nonblank = 0;
                } else {
                    if (state->col > 0) state->col--;
                    state->seen_nonblank = 1;
                }
                p++;
            }
            if (out->unbuffered && out->used) bx_flush (out);
        }
    }
    if (got < 0 && !bos_program_is_dead ()) {
        int error = errno;
        bx_flush (out);
        bos_name_error (state->name, error);
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;

overflow:
    builtin_error ("input line is too long");
    return EXECUTION_FAILURE;
}

extern char *expand_doc[];

static int
bx_options (bos_getopt *g, bx_opts *o)
{
    int c;
    while ((c = bos_getopt_next (g)) != -1) {
        switch (c) {
        case 'i':
            o->initial_only = 1;
            break;
        case 't':
            if (bos_tabs_parse (&o->tabs, g->optarg) < 0) return -1;
            break;
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9': {
            /* The first digit and the rest of this word form one tab list. */
            char digit[2] = { (char) c, '\0' };
            if (bos_tabs_parse (&o->tabs, g->optarg ? g->optarg - 1 : digit) < 0)
                return -1;
            break;
        }
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("expand"))
                for (char **line = expand_doc; *line; line++) puts (*line);
            return 1;
        case BOS_OPT_VERSION:
            printf ("expand (bash-os builtin, Bash %s)\n", shell_version_string ());
            return 1;
        default:
            return -1;
        }
    }
    if (bos_tabs_finish (&o->tabs) < 0)
        return -1;
    if (!o->tabs.n_stops)
        o->every = o->tabs.extend_size ? o->tabs.extend_size : o->tabs.increment_size ? o->tabs.increment_size : 8;
    else if (o->tabs.n_stops == 1 && !o->tabs.extend_size && !o->tabs.increment_size)
        o->every = o->tabs.stops[0];
    return 0;
}

int
expand_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "tabs", BOS_REQ_ARG, 't' },
        { "initial", BOS_NO_ARG, 'i' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bx_opts o = { 0 };
    bos_getopt g;
    bos_getopt_init (&g, bos_shim_prog_name ("expand"),
                     "it:0::1::2::3::4::5::6::7::8::9::", longopts, list);
    int parsed = bx_options (&g, &o);
    if (parsed) {
        free (o.tabs.stops);
        bos_getopt_free (&g);
        if (parsed < 0) return EXECUTION_FAILURE;
        return fflush (stdout) == EOF || ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    }

    char **files = g.operands;
    size_t n_files = g.noperands;
    int rc = EXECUTION_SUCCESS;
    bx_state state = { .name = "-" };
    bx_output output;
    output.used = 0;
    output.error = 0;
    output.line = bos_stdbuf_line_output (fileno (stdout));
    output.unbuffered = bos_stdbuf_output () == BOS_STDBUF_NONE;
    FILE *input = NULL;
    if (!n_files) {
        input = bos_own_stdin ();
        if (input)
            rc = bx_process (input, &o, &state, &output);
        else {
            bos_name_error ("-", errno);
            rc = EXECUTION_FAILURE;
        }
    } else {
        for (size_t i = 0; i < n_files; i++) {
            FILE *f;
            if (!strcmp (files[i], "-")) {
                if (!input) input = bos_own_stdin ();
                f = input;
            } else
                f = fopen (files[i], "r");
            if (!f) {
                int error = errno;
                bx_flush (&output);
                bos_name_error (files[i], error);
                rc = EXECUTION_FAILURE;
                continue;
            }
            state.name = files[i];
            if (bx_process (f, &o, &state, &output) != EXECUTION_SUCCESS)
                rc = EXECUTION_FAILURE;
            if (f != input && fclose (f) == EOF) {
                bos_name_error (files[i], errno);
                rc = EXECUTION_FAILURE;
            }
            if (output.error) break;
        }
    }
    if (input && fclose (input) == EOF) {
        builtin_error ("stdin: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    bx_flush (&output);
    int used_stdin = !n_files;
    for (size_t i = 0; i < n_files; i++)
        used_stdin |= !strcmp (files[i], "-");
    if (bos_stdin_lost (used_stdin)) rc = EXECUTION_FAILURE;
    if ((fflush (stdout) == EOF || ferror (stdout)) && !output.error)
        output.error = errno ? errno : EIO;
    if (output.error) {
        builtin_error ("write error: %s", strerror (output.error));
        rc = EXECUTION_FAILURE;
    }
    free (o.tabs.stops);
    bos_getopt_free (&g);
    return rc;
}

char *expand_doc[] = {
    "Convert tabs to spaces (POSIX expand).",
    "",
    "    expand [-i] [-t TABLIST] [FILE...]",
    "",
    "    -i           leave tabs after the first non-blank alone",
    "    --initial    alias for -i",
    "    -t TABLIST   tab stops: a single number (every-N-cols) or a",
    "    --tabs=LIST  alias for -t LIST",
    "                 comma/space-separated list of column positions",
    "                 (must be strictly increasing). Default: 8.",
    "                 A trailing /N repeats stops at multiples of N; a",
    "                 trailing +N repeats every N after the last stop.",
    "    -N           shorthand for -t N; repeated options append stops",
    "    --help       display this help",
    "    --version    display builtin version information",
    "",
    "Reads stdin when no FILE or '-' is given. Output goes to stdout.",
    (char *)NULL
};

struct builtin expand_struct = {
    "expand",
    expand_builtin,
    BUILTIN_ENABLED,
    expand_doc,
    "expand [-i] [-t TABLIST] [FILE...]",
    0
};
