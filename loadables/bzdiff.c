/* SPDX-License-Identifier: MIT */
/* bzdiff compares bzip2 files with diff, and bzcmp with cmp. Its rules,
   from the behaviour of Debian's bzdiff: options may come anywhere, both
   operands must be regular files, and one file is compared with the file of
   the same name without .bz2. */
#include <config.h>
#include "loadables.h"
#include <sys/stat.h>
#include "unpack-run.h"

int
bashos_bzdiff_run (WORD_LIST *list, const char *tool)
{
    struct bos_args args = { 0 }, unpack[2] = { { 0 }, { 0 } };
    const char *files[2] = { NULL, NULL };
    char *base = NULL, *packed_name = NULL;
    int nfiles = 0, packed = 0, rc = 1;

    bos_args_add (&args, tool);
    for (; list; list = list->next) {
        const char *w = list->word->word;
        struct stat st;
        if (w[0] == '-')
            bos_args_add (&args, w);
        else if (stat (w, &st) < 0 || !S_ISREG (st.st_mode)) {
            /* on standard output, as Debian's */
            printf ("%s: %s not found or not a regular file\n", this_command_name, w);
            goto out;
        } else {
            if (nfiles < 2)
                files[nfiles] = w;
            nfiles++;
        }
    }
    if (nfiles < 1 || nfiles > 2) {
        printf ("Usage: %s [%s_options] file [file]\n", this_command_name, tool);
        goto out;
    }
    if (nfiles == 1) {
        size_t n = strlen (files[0]);
        base = savestring (files[0]);
        if (n >= 4 && !strcmp (base + n - 4, ".bz2"))
            base[n - 4] = 0;
        packed_name = xmalloc (n + 5);
        sprintf (packed_name, "%s.bz2", base);
        files[0] = packed_name;
        files[1] = base;
    }
    /* The first file is standard input of the tool, so the second is
       started first, on /dev/fd/5. */
    for (int i = 1; i >= 0; i--) {
        size_t n = strlen (files[i]);
        if ((nfiles == 1 && i == 1) || n < 4 || strcmp (files[i] + n - 4, ".bz2"))
            continue;
        struct bos_args *a = &unpack[packed++];
        bos_args_add (a, "bzip2");
        bos_args_add (a, nfiles == 1 ? "-cd" : "-cdfq");
        bos_args_add (a, "--");
        bos_args_add (a, files[i]);
        files[i] = packed == 2 || i == 0 ? "-" : "/dev/fd/5";
    }
    if (packed == 1 && !strcmp (files[1], "/dev/fd/5"))
        files[1] = "-";
    bos_args_add (&args, files[0]);
    bos_args_add (&args, files[1]);
    struct bos_unpack u = { .first = packed ? unpack[0].v : NULL, .second = packed == 2 ? unpack[1].v : NULL,
                            .tool = args.v, .out_fd = -1 };
    rc = bos_unpack_run (&u);
out:
    fflush (stdout);
    free (base);
    free (packed_name);
    free (args.v);
    free (unpack[0].v);
    free (unpack[1].v);
    return rc;
}

int
bzdiff_builtin (WORD_LIST *list)
{
    return bashos_bzdiff_run (list, "diff");
}

char *bzdiff_doc[] = {
    "Compare the text of bzip2 files with diff.",
    "",
    "A file whose name ends in .bz2 is decompressed first; another is compared",
    "as it is. With one FILE, compare FILE.bz2 with FILE. The options are those",
    "of diff.",
    "",
    "Exit status: 0 for the same text, 1 for a difference, 2 after an error.",
    (char *) NULL
};

struct builtin bzdiff_struct = {
    "bzdiff", bzdiff_builtin, BUILTIN_ENABLED, bzdiff_doc,
    "bzdiff [OPTION]... FILE1 [FILE2]", 0
};
