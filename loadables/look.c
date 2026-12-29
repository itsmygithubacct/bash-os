/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* Key normalization and the transition from binary to linear search
   adapted from OpenBSD look.c 1.27. */
/*
 * Copyright (c) 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * David Hitz of Auspex Systems, Inc.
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
/* look: show the lines of a sorted file that begin with a string. Written for
   bash-os from look(1) and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "finish-output.h"
#include "utility-signal.h"

#define LK_WORDS "/usr/share/dict/words"
#define LK_WORDS2 "/usr/share/dict/web2"

static WORD_LIST *lk_words;
static const char *lk_prog;
/* Keep offsets, not pointers, across probes. A record may span any number
   of windows and the entire dictionary need not fit in the address space. */
typedef struct {
    int fd, letters, fold, error;
    off_t size, base;
    size_t length;
    const char *data;
} lk_file;

#define LK_WINDOW (8 * 1024 * 1024)

static const char *
lk_at (lk_file *f, off_t pos)
{
    if (pos < f->base || pos - f->base >= (off_t) f->length) {
        if (f->length)
            munmap ((void *) f->data, f->length);
        f->base = pos - pos % LK_WINDOW;
        off_t left = f->size - f->base;
        f->length = left < LK_WINDOW ? (size_t) left : LK_WINDOW;
        f->data = mmap (NULL, f->length, PROT_READ, MAP_SHARED, f->fd, f->base);
        if (f->data == MAP_FAILED) {
            f->error = errno;
            f->length = 0;
            return NULL;
        }
    }
    return f->data + (pos - f->base);
}

static int
lk_compare (lk_file *f, const char *text, off_t pos)
{
    while (*text && pos < f->size) {
        const char *p = lk_at (f, pos);
        if (!p) return -1;
        const char *end = f->data + f->length;
        while (p < end && *text) {
            int c = (unsigned char) *p++;
            pos++;
            if (c == '\n') return 1;
            if (f->letters && !isalnum (c) && !isblank (c)) continue;
            if (f->fold) c = tolower (c);
            int diff = (unsigned char) *text++ - c;
            if (diff) return diff;
        }
    }
    return *text != 0;
}

/* Advance through the newline, optionally copying each span to stdout. */
static off_t
lk_next (lk_file *f, off_t pos, off_t limit, int show)
{
    while (pos < limit && !bos_stopped ()) {
        const char *p = lk_at (f, pos);
        if (!p) return limit;
        size_t n = (size_t) (f->data + f->length - p);
        if (limit - pos < (off_t) n) n = (size_t) (limit - pos);
        const char *nl = memchr (p, '\n', n);
        if (nl) n = (size_t) (nl + 1 - p);
        if (show && fwrite (p, 1, n, stdout) != n)
            return limit;
        pos += n;
        if (nl) break;
    }
    return pos;
}

static int
lk_show (lk_file *f, const char *text)
{
    off_t low = 0, high = f->size;
    int any = 0;
    while (high > low && !bos_stopped () && !f->error) {
        off_t p = lk_next (f, low + (high - low) / 2, high, 0);
        if (p == high) break;
        if (lk_compare (f, text, p) > 0)
            low = p;
        else
            high = p;
    }
    while (low < f->size && !bos_stopped () && !f->error) {
        int c = lk_compare (f, text, low);
        if (c < 0 || (any && c)) break;
        if (!c) any = 1;
        low = lk_next (f, low, f->size, !c);
    }
    return any;
}

static void
lk_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "alternative", BOS_NO_ARG, 'a' }, { "alphanum", BOS_NO_ARG, 'd' }, { "ignore-case", BOS_NO_ARG, 'f' },
        { "terminate", BOS_REQ_ARG, 't' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    const char *file = bos_exported ("WORDLIST");
    int option, stop = 0, fd, rc = EXECUTION_FAILURE;
    struct stat st;
    char *text = NULL;
    bos_getopt g;
    (void) argc;
    (void) unused;
    lk_file f = {0};
    if (!file || access (file, R_OK))
        file = LK_WORDS;
    bos_getopt_init (&g, lk_prog, "adft:Vh", longs, lk_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'a': file = LK_WORDS2; break;
        case 'd': f.letters = 1; break;
        case 'f': f.fold = 1; break;
        case 't': stop = (unsigned char) *g.optarg; break;
        case 'V':
            puts ("look from util-linux 2.41 (bash-os)");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'h':
            if (!bos_gnu_help ("look"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        default: goto done;
        }
    if (g.noperands < 1 || g.noperands > 2) {
        builtin_error ("bad usage");
        bos_try_help (lk_prog);
        goto done;
    }
    if (g.noperands == 2)
        file = g.operands[1];
    else
        f.letters = f.fold = 1;
    text = savestring (g.operands[0]);
    char *cut = stop ? strchr (text, stop) : NULL;
    if (cut)
        cut[1] = '\0';
    if (f.letters || f.fold) {
        char *to = text;
        for (const char *from = text; *from; from++)
            if (!f.letters || isalnum ((unsigned char) *from) || isblank ((unsigned char) *from))
                *to++ = f.fold ? (char) tolower ((unsigned char) *from) : *from;
        *to = '\0';
    }
    fd = open (file, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat (fd, &st)) {
        builtin_error ("%s: %s", file, strerror (errno));
        if (fd >= 0)
            close (fd);
        goto done;
    }
    f.fd = fd;
    f.size = st.st_size;
    if (!f.size)
        f.error = EINVAL;
    if (lk_show (&f, text) && !f.error)
        rc = EXECUTION_SUCCESS;
    if (f.error)
        builtin_error ("%s: %s", file, strerror (f.error));
    if (f.length)
        munmap ((void *) f.data, f.length);
    close (fd);
done:
    free (text);
    bos_getopt_free (&g);
    _exit (bos_finish_output (rc));
}

/* In a process of its own: when the file is cut while it is mapped, reading
   it ends the process, which must not be the shell. */
int
look_builtin (WORD_LIST *list)
{
    lk_prog = bos_shim_prog_name ("look");
    lk_words = list;
    int rc = bos_run_apart_output (list, lk_main);
    lk_words = NULL;
    lk_prog = NULL;
    return rc;
}

char *look_doc[] = {
    "Show the lines of a sorted FILE that begin with STRING.",
    "",
    "Without FILE, look in the word list $WORDLIST or /usr/share/dict/words,",
    "as with -d and -f.",
    "",
    "Options:",
    "  -a, --alternative     look in /usr/share/dict/web2",
    "  -d, --alphanum        only letters, digits and blanks count",
    "  -f, --ignore-case     upper and lower case are the same",
    "  -t, --terminate CHAR  STRING counts up to the first CHAR in it",
    "  -h, --help            show this help",
    "  -V, --version         show the version",
    "",
    "FILE must be sorted in the way in which the lines are compared.",
    "",
    "Exit Status:",
    "0, or 1 when there is no such line or for an error.",
    (char *) NULL
};

struct builtin look_struct = {
    "look", look_builtin, BUILTIN_ENABLED, look_doc, "look [-adf] [-t CHAR] STRING [FILE]", 0
};
