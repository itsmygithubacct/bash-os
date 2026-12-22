/* SPDX-License-Identifier: MIT */
/* e2label: show or change the label of an ext2, ext3 or ext4 filesystem, as in
   e2fsprogs 1.47. Written from the manual page and observed behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include "bos-gnu-help.h"
#include "ext-fs.h"
#include "ext-change.h"
#include "ext-open.h"
#include "run-apart.h"

static void
el_main (int argc, char **argv)
{
    struct xf x;
    const char *wrong;

    signal (SIGPIPE, SIG_DFL);
    if (argc < 2 || argc > 3)
    {
        fputs ("Usage: e2label device [newlabel]\n", stderr);
        _exit (1);
    }
    wrong = xf_open (&x, argv[1], argc > 2 ? XF_WRITE | XF_JOURNAL_DEV : XF_JOURNAL_DEV, 0, 0, NULL);
    if (wrong)
    {
        fflush (stdout);
        fprintf (stderr, "e2label: %s while trying to open %s\n", wrong, argv[1]);
        if (strncmp (wrong, "Bad magic", 9) == 0)
            xo_contains (argv[1]);
        else
            fputs ("Couldn't find valid filesystem superblock.\n", stderr);
        fflush (stdout);
        _exit (1);
    }
    if (x.journal_dev)
    {
        fputs ("Cannot modify a journal device.\n", stderr);
        _exit (1);
    }
    if (argc > 2)
    {
        size_t n = strlen (argv[2]);
        int bad;

        if (n > 16)
            fputs ("Warning: label too long, truncating.\n", stderr);
        memset (x.sb + SB_LABEL, 0, 16);
        memcpy (x.sb + SB_LABEL, argv[2], n > 16 ? 16 : n);
        bad = xc_write_supers (&x);
        if (bad)
        {
            fprintf (stderr, "e2label: %s while trying to write %s\n", strerror (bad), argv[1]);
            _exit (1);
        }
    }
    else
        printf ("%.16s\n", (const char *) x.sb + SB_LABEL);
    xf_close (&x);
    fflush (stdout);
    _exit (0);
}

int
e2label_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("e2label"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, el_main);
}

char *e2label_doc[] = {
    "Show the label of an ext2, ext3 or ext4 filesystem, or give it another one.",
    "",
    "DEVICE may be an image file. A label has at most 16 bytes; an empty one",
    "removes it.",
    "",
    "Exit Status:",
    "0, or 1 when DEVICE holds no such filesystem or cannot be written.",
    (char *) NULL
};

struct builtin e2label_struct = {
    "e2label", e2label_builtin, BUILTIN_ENABLED, e2label_doc, "e2label DEVICE [LABEL]", 0
};
