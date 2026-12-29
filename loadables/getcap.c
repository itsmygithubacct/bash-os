/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* getcap: options, walk reporting and help adapted from libcap 2.75
   progs/getcap.c.

Copyright (c) 1997,2007 Andrew G. Morgan <morgan@kernel.org>

Redistribution and use in source and binary forms of libcap, with
or without modification, are permitted provided that the following
conditions are met:

1. Redistributions of source code must retain any existing copyright
   notice, and this entire permission notice in its entirety,
   including the disclaimer of warranties.

2. Redistributions in binary form must reproduce all prior and current
   copyright notices, this list of conditions, and the following
   disclaimer in the documentation and/or other materials provided
   with the distribution.

3. The name of any author may not be used to endorse or promote
   products derived from this software without their specific prior
   written permission.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
*/
#include <config.h>
#include "loadables.h"
#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>
#include "utility-signal.h"
#include "cap-text.h"

/* nftw has no argument for caller state. Reset these before taking QUIT. */
static int gc_all, gc_owner, gc_count;

static void
gc_usage (void)
{
    fputs ("usage: getcap [-h] [-l] [-n] [-r] [-v] <filename> [<filename> ...]\n"
           "\n"
           "\tdisplays the capabilities on the queried file(s).\n", stderr);
}

static int
gc_show (const char *path, const struct stat *st, int kind, struct FTW *at)
{
    cap_state c;
    (void) at;
    (void) st;
    if (bos_stopped () || ferror (stdout)) return 1;
    if (kind != FTW_F) {
        if (gc_all) printf ("%s (Not a regular file)\n", path);
        return 0;
    }
    if (cap_get_path (path, &c) < 0) {
        int why = errno;
        if (why != ENODATA && why != ENOTSUP) {
            fflush (stdout);
            fprintf (stderr, "Failed to get capabilities of file '%s' (%s)\n", path, strerror (why));
        } else if (gc_all) puts (path);
        return 0;
    }
    cap_text text;
    printf ("%s %s", path, cap_to_words (&c, &text, gc_count));
    if (gc_owner && c.owner) printf (" [rootid=%u]", c.owner);
    putchar ('\n');
    return 0;
}

static int
gc_option (const char *word)
{
    return word[0] == '-' && word[1];
}

int
getcap_builtin (WORD_LIST *list)
{
    int walk = 0, all = 0, owner = 0, files = 0, options = 1;
    int posix = getenv ("POSIXLY_CORRECT") != NULL;
    /* Options may follow file names. Do not permute the shell's words. */
    for (WORD_LIST *w = list; w; w = w->next) {
        const char *word = w->word->word;
        if (!options || !gc_option (word)) {
            files = 1;
            if (posix) break;
            continue;
        }
        if (!strcmp (word, "--")) { options = 0; continue; }
        for (const char *p = word + 1; *p; p++) {
            switch (*p) {
                case 'l':
                    puts ("getcap: part of bash-os, MIT licence, with parts from libcap under BSD-3-Clause");
                    return sh_chkwrite (EXECUTION_SUCCESS);
                case 'n': owner = 1; break;
                case 'r': walk = 1; break;
                case 'v': all = 1; break;
                case 'h': gc_usage (); return EXECUTION_SUCCESS;
                default:
                    fprintf (stderr, "getcap: invalid option -- '%c'\n", *p);
                    gc_usage ();
                    return EXECUTION_FAILURE;
            }
        }
    }
    if (!files) {
        gc_usage ();
        return EXECUTION_FAILURE;
    }
    options = 1;
    gc_count = cap_count ();
    gc_all = all;
    gc_owner = owner;
    for (WORD_LIST *w = list; w && !bos_stopped () && !ferror (stdout); w = w->next) {
        const char *path = w->word->word;
        struct stat st;
        if (options && gc_option (path)) {
            if (!strcmp (path, "--")) options = 0;
            continue;
        }
        if (posix) options = 0;
        if (lstat (path, &st) < 0) fprintf (stderr, "%s (%s)\n", path, strerror (errno));
        else if (walk) nftw (path, gc_show, 20, FTW_PHYS);
        else gc_show (path, &st, S_ISREG (st.st_mode) ? FTW_F : FTW_NS, NULL);
    }
    gc_all = gc_owner = gc_count = 0;
    QUIT;
    return sh_chkwrite (EXECUTION_SUCCESS);
}

char *getcap_doc[] = {
    "Show the capabilities that files have.",
    "",
    "  -n  also the user that is root where they hold, when it is not 0",
    "  -r  everything in and below each FILE",
    "  -v  also files without capabilities",
    "",
    "A file that cannot be read is told of, and is no error.",
    "",
    "Exit status: 0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin getcap_struct = {
    "getcap", getcap_builtin, BUILTIN_ENABLED, getcap_doc, "getcap [-nrv] FILE...", 0
};
