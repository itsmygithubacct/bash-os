/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* getpcaps: PID handling, formats and help adapted from libcap 2.75
   progs/getpcaps.c, libcap/cap_text.c.

Copyright (c) 1997-8,2007-8,19,21-22 Andrew G. Morgan  <morgan@kernel.org>
Copyright (c) 1997-8,2007-8,2019,2021 Andrew G Morgan <morgan@kernel.org>
Copyright (c) 1997 Andrew Main <zefram@dcs.warwick.ac.uk>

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
#include "cap-live.h"

static void
gp_usage (void)
{
    fputs ("usage: getpcaps [opts] <pid> [<pid> ...]\n\n"
           "  This program displays the capabilities on the queried process(es).\n"
           "  The capabilities are displayed in the cap_from_text(3) format.\n"
           "\n"
           "  Optional arguments:\n"
           "     --help, -h or --usage display this message.\n"
           "     --verbose             use a more verbose output format.\n"
           "     --ugly or --legacy    use the archaic legacy output format.\n"
           "     --iab                 show IAB of process too.\n"
           "     --license             display license info\n", stderr);
}

/* The three sets must come from one reading of the process status. */
static int
gp_iab (long pid, int verbose, int count)
{
    char path[64], line[256];
    uint64_t inherit = 0, ambient = 0, bound = 0;
    unsigned found = 0;
    snprintf (path, sizeof path, "/proc/%ld/status", pid);
    FILE *in = fopen (path, "r");
    if (!in) return 0;
    while (found != 7 && fgets (line, sizeof line, in)) {
        if (!strncmp (line, "CapInh:\t", 8)) {
            inherit = strtoull (line + 8, NULL, 16);
            found |= 1;
        } else if (!strncmp (line, "CapAmb:\t", 8)) {
            ambient = strtoull (line + 8, NULL, 16);
            found |= 2;
        } else if (!strncmp (line, "CapBnd:\t", 8)) {
            bound = strtoull (line + 8, NULL, 16);
            found |= 4;
        }
    }
    fclose (in);
    if (found != 7) return 0;
    if (verbose || ambient || (~bound & cap_mask (count))) {
        fputs (" [", stdout);
        cap_show_passed (inherit, ambient, bound, count);
        putchar (']');
    }
    return 1;
}

int
getpcaps_builtin (WORD_LIST *list)
{
    enum { SHORT_FORM, VERBOSE, LEGACY } form = SHORT_FORM;
    int iab = 0, status = EXECUTION_SUCCESS, count = cap_count ();
    if (!list) {
        gp_usage ();
        return EXECUTION_FAILURE;
    }
    for (WORD_LIST *w = list; w; w = w->next) {
        const char *word = w->word->word;
        QUIT;
        if (!strcmp (word, "--help") || !strcmp (word, "--usage") || !strcmp (word, "-h")) {
            gp_usage ();
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "--license")) {
            puts ("getpcaps: part of bash-os, MIT licence, with parts from libcap under BSD-3-Clause");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "--verbose")) { form = VERBOSE; continue; }
        if (!strcmp (word, "--ugly") || !strcmp (word, "--legacy")) { form = LEGACY; continue; }
        if (!strcmp (word, "--iab")) { iab = 1; continue; }
        char *end;
        errno = 0;
        long pid = strtol (word, &end, 10);
        if (errno || *end || pid < 0 || pid > INT32_MAX) {
            int why = errno ? errno : *end ? EINVAL : EOVERFLOW;
            fprintf (stderr, "Cannot parse pid %s: (%s)\n", word, strerror (why));
            status = EXECUTION_FAILURE;
            continue;
        }
        cap_state c;
        if (cap_of_process (pid, &c) < 0) {
            fprintf (stderr, "Failed to get cap's for process %ld: (%s)\n", pid, strerror (errno));
            status = EXECUTION_FAILURE;
            continue;
        }
        cap_text buffer;
        const char *text = cap_to_words (&c, &buffer, count);
        if (iab) {
            printf ("%s:", word);
            if (form || strcmp (text, "=")) printf (" \"%s\"", text);
            if (!gp_iab (pid, form, count)) {
                fprintf (stderr, " no IAB value for %ld\n", pid);
                status = EXECUTION_FAILURE;
                break;
            }
            putchar ('\n');
        } else if (form == LEGACY) {
            fprintf (stderr, "Capabilities for `%s': %s\n", word, text);
        } else printf (form == VERBOSE ? "Capabilities for '%s': %s\n" : "%s: %s\n", word, text);
    }
    return sh_chkwrite (status);
}

char *getpcaps_doc[] = {
    "Show the capabilities of processes.",
    "",
    "  --verbose          Capabilities for 'PID': CAPS",
    "  --legacy, --ugly   the same on standard error, as older versions wrote it",
    "  --iab              also the inheritable (%), ambient (^) and forbidden (!) ones",
    "",
    "An option holds for the PIDs after it.",
    "",
    "Exit status: 0, or 1 for a process that is not there or wrong use.",
    (char *) NULL
};

struct builtin getpcaps_struct = {
    "getpcaps", getpcaps_builtin, BUILTIN_ENABLED, getpcaps_doc, "getpcaps [--verbose|--legacy|--iab] PID...", 0
};
