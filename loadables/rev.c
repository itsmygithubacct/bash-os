/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* UTF-8 continuation-byte walk adapted from OpenBSD rev.c 1.16. */
/*
 * Copyright (c) 1987, 1992, 1993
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
/* rev.c — reverse the characters in each record.
 *
 *   rev [OPTION] [FILE...]
 *
 * Reverse the characters within each line (multibyte characters stay whole
 * in a UTF-8 locale). As util-linux rev, stop at a byte that is not part of
 * a character. Reads stdin if no FILE.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <wchar.h>
#include <sys/stat.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "closed-stdout.h"
#include "mb-valid.h"
#include "own-stdin.h"
#include "utility-signal.h"
#include <langinfo.h>

/* Output that does not go to a terminal is held back, across the operands,
   so messages about files come before it, as with rev's own buffer: 4 KiB
   when there are more files, else more at once. */
typedef struct {
    int sep, closed;
    size_t used, held;
    unsigned char output[65536];
} br_state;

/* Send what is held back. Returns the status. */
static int
br_finish (br_state *state)
{
    int failed = state->used && fwrite (state->output, 1, state->used, stdout) != state->used;
    state->used = 0;
    if (failed || ferror (stdout) || fflush (stdout) == EOF) {
        int error = errno ? errno : EIO;
        __fpurge (stdout);
        clearerr (stdout);
        if (!state->closed) {
            builtin_error ("write error: %s", strerror (error));
            return EXECUTION_FAILURE;
        }
    }
    return EXECUTION_SUCCESS;
}

static int
br_process (br_state *state, FILE *f)
{
    char *line = NULL, *rev = NULL;
    size_t cap = 0, rev_cap = 0;
    int utf8 = !strcmp (nl_langinfo (CODESET), "UTF-8");
    ssize_t n;
    int out_failed = 0, invalid = 0, seen = 0;
    struct stat st;
    int batch = !isatty (fileno (stdout)) &&
                fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode);
    /* An input that may wait must not hold back what is done. */
    if (!batch && state->used && br_finish (state) != EXECUTION_SUCCESS)
        return EXECUTION_FAILURE;
    clearerr (f);
    while (!bos_stopped () && (n = getdelim (&line, &cap, state->sep, f)) != -1) {
        size_t l = (size_t) n;
        int trail_nl = (l > 0 && line[l - 1] == state->sep);
        if (trail_nl) l--;
        int partial;
        size_t ascii = 0;
        while (ascii < l && (unsigned char) line[ascii] < 128)
            ascii++;
        size_t valid = ascii + bos_mb_valid (line + ascii, l - ascii, &partial);
        if (valid < l) {
            if (!partial || trail_nl || (!seen && !valid)) {
                invalid = 1;
                break;
            }
            /* The end of the input cut this character off. */
            l = valid;
            n = (ssize_t) l;
        }
        seen = 1;
        if (ascii == l || utf8) {
            /* In reverse byte order each run of continuation bytes precedes
               its lead byte. Restore those short runs in place. */
            for (size_t i = 0; i < l / 2; i++) {
                char c = line[i];
                line[i] = line[l - i - 1];
                line[l - i - 1] = c;
            }
            for (size_t i = 0; i < l - ascii; i++) {
                size_t start = i;
                while (i + 1 < l && (line[i] & 0xc0) == 0x80)
                    i++;
                for (size_t j = i; start < j; start++, j--) {
                    char c = line[start];
                    line[start] = line[j];
                    line[j] = c;
                }
            }
        } else {
            /* Copy each character, whole, to its mirrored place. */
            if (l > rev_cap) {
                char *nr = realloc (rev, l);
                if (!nr) { free (line); free (rev); builtin_error ("out of memory"); return EXECUTION_FAILURE; }
                rev = nr;
                rev_cap = l;
            }
            mbstate_t st;
            memset (&st, 0, sizeof st);
            for (size_t i = 0; i < l; ) {
                size_t k = mbrlen (line + i, l - i, &st);
                if (k == 0 || k == (size_t) -1 || k == (size_t) -2) {
                    k = 1;
                    memset (&st, 0, sizeof st);
                }
                memcpy (rev + (l - i - k), line + i, k);
                i += k;
            }
            memcpy (line, rev, l);
        }
        /* Bash keeps stdout line buffered. Coalesce regular-file records
           without changing that persistent setting; live inputs keep their
           original per-line delivery and output-failure detection. */
        size_t len = (size_t) n;
        if (batch && len <= state->held) {
            if (len > state->held - state->used) {
                if (fwrite (state->output, 1, state->used, stdout) != state->used) {
                    out_failed = 1;
                    break;
                }
                state->used = 0;
            }
            memcpy (state->output + state->used, line, len);
            state->used += len;
        } else {
            if (state->used && fwrite (state->output, 1, state->used, stdout) != state->used) {
                out_failed = 1;
                break;
            }
            state->used = 0;
            if (fwrite (line, 1, len, stdout) != len) out_failed = 1;
        }
        if (out_failed || ferror (stdout)) {
            out_failed = 1;
            break;
        }
    }
    int read_errno = out_failed ? 0 : invalid ? EILSEQ
                     : ferror (f) ? (errno ? errno : EIO) : 0;
    free (line);
    free (rev);
    if (out_failed || ferror (stdout) || (!state->used && fflush (stdout) == EOF)) {
        state->used = 0;
        return br_finish (state);
    }
    /* A read error (a directory operand gives EISDIR) is fatal, in
       util-linux rev's words; later operands are not read (round 79,
       a3-003). */
    if (read_errno) {
        builtin_error ("fgetwc() failed: %s", strerror (read_errno));
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

static void
br_help (void)
{
    puts ("Usage: rev [OPTION] [FILE...]");
    puts ("Reverse the characters within each line (whole multibyte characters in");
    puts ("a UTF-8 locale). Reads stdin if no FILE.");
    puts ("");
    puts ("  -h, --help     show this help");
    puts ("  -0, --zero     records end with NUL, not newline");
    puts ("  -V, --version  show version");
}

static int
br_main (WORD_LIST *list, br_state *state)
{
    static const struct bos_longopt longopts[] = {
        { "zero", BOS_NO_ARG, '0' },
        { "version", BOS_NO_ARG, 'V' },
        { "help", BOS_NO_ARG, 'h' },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, rc = EXECUTION_SUCCESS;

    state->sep = '\n';
    bos_getopt_init (&g, "rev", "0Vh", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case '0':
            state->sep = '\0';
            break;
        case 'V':
            bos_getopt_free (&g);
            puts ("rev 1.0 (bash-loadable)");
            return EXECUTION_SUCCESS;
        case 'h':
            bos_getopt_free (&g);
            br_help ();
            return EXECUTION_SUCCESS;
        default:
            bos_getopt_free (&g);
            return EXECUTION_FAILURE;
        }
    if (g.noperands == 0) {
        FILE *in = bos_own_stdin ();
        if (!in) {
            builtin_error ("fgetwc() failed: %s", strerror (errno));
            rc = EXECUTION_FAILURE;
        } else {
            rc = br_process (state, in);
            fclose (in);
        }
    }
    for (int i = 0; i < g.noperands; i++) {
        FILE *f = fopen (g.operands[i], "r");
        if (!f) {
            builtin_error ("cannot open %s: %s", g.operands[i], strerror (errno));
            rc = EXECUTION_FAILURE;
            continue;
        }
        int prc = br_process (state, f);
        fclose (f);
        if (prc != EXECUTION_SUCCESS) {
            rc = prc;
            break;
        }
    }
    bos_getopt_free (&g);
    return rc;
}

int
rev_builtin (WORD_LIST *list)
{
    br_state *state = malloc (sizeof *state);
    if (!state) {
        builtin_error ("out of memory");
        return EXECUTION_FAILURE;
    }
    state->closed = bos_hold_stdout ();
    size_t words = 0;
    for (WORD_LIST *p = list; p; p = p->next) words++;
    state->held = words > 1 ? 4096 : sizeof state->output;
    state->used = 0;
    int rc = br_main (list, state);
    if (br_finish (state) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
    bos_release_stdout (state->closed);
    free (state);
    return rc;
}

char *rev_doc[] = {
    "Reverse the characters within each line (util-linux rev; multibyte-aware).",
    "",
    "    rev [OPTION] [FILE...]",
    "",
    "Reads stdin when no FILE is given; `-` is a file name. A byte that is not",
    "part of a character is an error and ends the output.",
    "",
    "Options:",
    "    -h, --help     show this help",
    "    -0, --zero     records end with NUL, not newline",
    "    -V, --version  show version",
    (char *)NULL
};

struct builtin rev_struct = {
    "rev",
    rev_builtin,
    BUILTIN_ENABLED,
    rev_doc,
    "rev [OPTION] [FILE...]",
    0
};
