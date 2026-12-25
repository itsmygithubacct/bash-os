/* SPDX-License-Identifier: MIT */
/* getcap: show the capabilities of files. Written for bash-os from the
   manual page and the observed behaviour of libcap 2.75. */
#include <config.h>
#include "loadables.h"
#include <ftw.h>
#include <sys/stat.h>
#include <unistd.h>
#include "bashgetopt.h"
#include "cap-text.h"

static int gc_all, gc_owner;

static void
gc_usage (void)
{
    fputs ("usage: getcap [-h] [-l] [-n] [-r] [-v] <filename> [<filename> ...]\n\n"
           "\tShows the capabilities that the files have.\n", stderr);
}

static int
gc_show (const char *path, const struct stat *st, int kind, struct FTW *at)
{
    cap_state c;
    (void) at;
    QUIT;
    if (kind == FTW_NS) {
        fflush (stdout);
        fprintf (stderr, "%s (%s)\n", path, strerror (errno));
        return 0;
    }
    if (!S_ISREG (st->st_mode)) {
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
    char *text = cap_to_words (&c);
    printf ("%s %s", path, text ? text : "?");
    if (gc_owner && c.owner) printf (" [rootid=%u]", c.owner);
    putchar ('\n');
    free (text);
    return 0;
}

int
getcap_builtin (WORD_LIST *list)
{
    int c, walk = 0;
    gc_all = gc_owner = 0;
    reset_internal_getopt ();
    while ((c = internal_getopt (list, "hlnrv")) != -1)
        switch (c) {
            case 'l': puts ("getcap: part of bash-os, MIT licence"); return sh_chkwrite (EXECUTION_SUCCESS);
            case 'n': gc_owner = 1; break;
            case 'r': walk = 1; break;
            case 'v': gc_all = 1; break;
            case 'h': gc_usage (); return EXECUTION_SUCCESS;
            default: gc_usage (); return EXECUTION_FAILURE;
        }
    if (!loptend) {
        gc_usage ();
        return EXECUTION_FAILURE;
    }
    for (WORD_LIST *w = loptend; w; w = w->next) {
        struct stat st;
        QUIT;
        if (lstat (w->word->word, &st) < 0) gc_show (w->word->word, &st, FTW_NS, NULL);
        else if (walk) nftw (w->word->word, gc_show, 20, FTW_PHYS);
        else gc_show (w->word->word, &st, FTW_F, NULL);
    }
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
