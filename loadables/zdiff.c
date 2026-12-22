/* SPDX-License-Identifier: MIT */
/* zdiff compares compressed files with diff, and zcmp with cmp. xzdiff,
   xzcmp and the lz names share this file with other rules for options and
   for choosing the decompressor. */
#include <config.h>
#include "loadables.h"
#include "unpack-run.h"

extern char *dist_version;

static int
zd_readable (const char *file)
{
    int fd;
    if (!strcmp (file, "-"))
        return 1;
    if ((fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK)) < 0) {
        builtin_error ("%s: %s", file, strerror (errno));
        return 0;
    }
    close (fd);
    return 1;
}

static int
zd_is_gzip (const char *file)
{
    /* Anything may follow "gz", as in the numbered names of old backups. */
    for (const char *p = file; *p; p++)
        if ((*p == '-' || *p == '.') && p[1] == 'g' && p[2] == 'z')
            return 1;
    return bos_unpack_suffix (file, "?z ?Z .tgz .taz");
}

/* The name that FILE had before it was compressed. */
static char *
zd_original (const char *file, int xz)
{
    size_t n = strlen (file);
    char *name = xmalloc (n + 4);
    const char *dot;
    strcpy (name, file);
    if (xz && bos_unpack_suffix (file, ".taz .tbz .tgz .tlz .txz .tbz2 .tzo .tzst"))
        strcpy (name + (strrchr (file, '.') - file) + 2, "ar");
    else {
        for (dot = file + n; dot > file && *dot != '.' && *dot != '-'; dot--)
            ;
        name[dot - file] = 0;
    }
    return name;
}

static void
zd_help (const char *self, const char *tool)
{
    printf ("Usage: %s [OPTION]... FILE1 [FILE2]\n"
            "Compare the text of compressed files with %s. With one file, compare it with\n"
            "the file of the same name without the suffix. - is standard input.\n\n"
            "The options are those of %s. The exit status is 0 when the files are the same,\n"
            "1 when they differ and 2 after an error.\n", self, tool, tool);
}

static int
zd_run (WORD_LIST *list, int xz, const char *tool)
{
    const char *self = this_command_name, *files[2] = { NULL, NULL }, *need = NULL;
    struct bos_args args = { 0 }, unpack[2] = { { 0 }, { 0 } };
    char *original = NULL;
    int nfiles = 0, only_files = 0, rc = 2;

    bos_args_add (&args, tool);
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (need) {
            bos_args_add (&args, w);
            need = NULL;
        } else if (!only_files && !strncmp (w, "--h", 3)) {
            zd_help (self, tool);
            rc = 0;
            goto out;
        } else if (!only_files && !strncmp (w, "--v", 3)) {
            printf ("%s (bash-os) %s\n", self, dist_version ? dist_version : "");
            rc = 0;
            goto out;
        } else if (!only_files && !strcmp (w, "--"))
            only_files = 1;
        else if (!only_files && w[0] == '-' && w[1]) {
            bos_args_add (&args, w);
            if (!xz && !w[2] && strchr ("CDFISUWXx", w[1]))
                need = w;
        } else {
            /* xzdiff takes options only before the first file. */
            only_files |= xz;
            if (!xz && !*w) {
                builtin_error ("empty file name");
                goto out;
            }
            if (!xz && nfiles == 2) {
                builtin_error ("extra operand '%s'", w);
                goto out;
            }
            if (xz && !zd_readable (w))
                goto out;
            if (nfiles < 2)
                files[nfiles] = w;
            nfiles++;
        }
    }
    if (need) {
        builtin_error ("option requires an argument -- %s", need);
        goto out;
    }
    if (nfiles < 1 || nfiles > 2) {
        if (xz)
            builtin_error ("Invalid number of operands; try '%s --help' for help", self);
        else
            builtin_error ("missing operand");
        goto out;
    }
    if (!xz && (!zd_readable (files[0]) || (files[1] && !zd_readable (files[1]))))
        goto out;

    bos_args_add (&args, "--");
    struct bos_unpack u = { .out_fd = -1 };
    int packed = 0;
    for (int i = 0; i < nfiles; i++) {
        const char *program = !xz ? zd_is_gzip (files[i]) ? "gzip" : NULL : bos_unpack_program (files[i]);
        if (nfiles == 1 && !program) {
            builtin_error ("%s: %s", files[i],
                           xz ? "Unknown compressed file name suffix" : "unknown compressed file extension");
            goto out;
        }
        if (!program && !strcmp (files[i], "-"))
            program = xz ? "xz" : "gzip";
        if (!program)
            continue;
        struct bos_args *a = &unpack[packed++];
        bos_args_add (a, program);
        if (!strcmp (program, "xz"))
            bos_args_add (a, "-qQ");
        else if (xz && !strcmp (program, "zstd"))
            bos_args_add (a, "-q");
        bos_args_add (a, nfiles == 1 ? "-cd" : xz ? "-cdf" : "-cdfq");
        bos_args_add (a, "--");
        bos_args_add (a, files[i]);
        if (nfiles == 2 && !strcmp (files[0], "-") && !strcmp (files[1], "-"))
            break;
        files[i] = "-";
    }
    if (nfiles == 1)
        files[1] = original = zd_original (unpack[0].v[unpack[0].n - 1], xz);
    if (packed == 2)
        files[0] = "/dev/fd/5";
    bos_args_add (&args, files[0]);
    bos_args_add (&args, files[1]);
    u.first = packed ? unpack[0].v : NULL;
    u.second = packed == 2 ? unpack[1].v : NULL;
    u.tool = args.v;
    rc = bos_unpack_run (&u);
    /* cmp stops at the first difference, which ends a decompressor early. */
    if ((u.first_status && u.first_status != 128 + SIGPIPE) || (u.second_status && u.second_status != 128 + SIGPIPE))
        rc = 2;
out:
    free (original);
    free (args.v);
    free (unpack[0].v);
    free (unpack[1].v);
    return rc;
}

/* zcmp runs zdiff, which is the name in its messages. */
int
bashos_zdiff_run (WORD_LIST *list, int xz, const char *tool)
{
    char *name = this_command_name;
    if (!xz && !(list && (!strncmp (list->word->word, "--h", 3) || !strncmp (list->word->word, "--v", 3))))
        this_command_name = (char *) "zdiff";
    int rc = zd_run (list, xz, tool);
    this_command_name = name;
    return rc;
}

int
zdiff_builtin (WORD_LIST *list)
{
    return bashos_zdiff_run (list, 0, "diff");
}

char *zdiff_doc[] = {
    "Compare the text of gzip files with diff.",
    "",
    "A file whose name ends in .gz, .z or .tgz is decompressed first; others are",
    "compared as they are. With one FILE, compare it with the file of the same",
    "name without the suffix. The options are those of diff.",
    "",
    "Exit status: 0 for the same text, 1 for a difference, 2 after an error.",
    (char *) NULL
};

struct builtin zdiff_struct = {
    "zdiff", zdiff_builtin, BUILTIN_ENABLED, zdiff_doc,
    "zdiff [OPTION]... FILE1 [FILE2]", 0
};
