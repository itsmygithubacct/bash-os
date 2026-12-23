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

/* Say WHY the filesystem at PATH is not written to; M is its block of MMP. */
static void __attribute__ ((noreturn))
el_in_use (const char *path, const char *why, const unsigned char *m)
{
    time_t when = m ? (time_t) xf_g64 (m + XC_WHEN) : 0;

    fprintf (stderr, "e2label: %s while trying to open %s\n", why, path);
    if (strcmp (why, "MMP: invalid magic number") == 0)
        fprintf (stderr, "MMP block magic is bad. Try to fix it by running:\n'e2fsck -f %s'\n", path);
    else if (strcmp (why, "MMP: block number beyond filesystem range") == 0)
        fputs ("Couldn't find valid filesystem superblock.\n", stderr);
    else if (strstr (why, "being run"))
        puts ("MMP check failed: If you are sure the filesystem is not in use on any node, run:\n"
              "'tune2fs -f -E clear_mmp {device}'\n");
    if (strstr (why, "being run") || strstr (why, "currently active"))
        printf ("MMP error info: node: %.64s, device: %.32s, updated: %s", (const char *) m + XC_NODE,
                (const char *) m + XC_DEVICE, ctime (&when));
    fflush (stdout);
    _exit (1);
}

static void
el_main (int argc, char **argv)
{
    struct xf x;
    struct xc_mmp mmp;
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
    if (argc > 2 && (wrong = xc_mmp_begin (&x, &mmp, argv[1])))
        el_in_use (argv[1], wrong, mmp.data);
    if (argc > 2)
    {
        size_t n = strlen (argv[2]);
        int bad;

        if (n > 16)
            fputs ("Warning: label too long, truncating.\n", stderr);
        memset (x.sb + SB_LABEL, 0, 16);
        memcpy (x.sb + SB_LABEL, argv[2], n > 16 ? 16 : n);
        bad = xc_write_supers (&x);
        int left = xc_mmp_end (&x, &mmp, argv[1]);
        bad = bad ? bad : left;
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
