/* SPDX-License-Identifier: MIT */
/* zforce gives gzip files the name FILE.gz, so that gzip does not compress
   them again. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "rename-noreplace.h"
#include "unpack-run.h"

extern char *dist_version;

/* A file with a whole header and trailer of gzip. */
static int
zf_is_gzip (const char *file)
{
    unsigned char head[3];
    struct stat st;
    int fd = open (file, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return 0;
    int yes = fstat (fd, &st) == 0 && st.st_size >= 18 && read (fd, head, 3) == 3
              && head[0] == 0x1f && head[1] == 0x8b && head[2] == 8;
    close (fd);
    return yes;
}

int
zforce_builtin (WORD_LIST *list)
{
    int rc = EXECUTION_SUCCESS;
    if (!list) {
        builtin_error ("invalid number of operands; try 'zforce --help' for help");
        return EXECUTION_FAILURE;
    }
    if (!strncmp (list->word->word, "--h", 3)) {
        puts ("Usage: zforce [FILE]...\nGive gzip files a name that ends in .gz.");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    if (!strncmp (list->word->word, "--v", 3)) {
        printf ("zforce (bash-os) %s\n", dist_version ? dist_version : "");
        return sh_chkwrite (EXECUTION_SUCCESS);
    }
    for (; list; list = list->next) {
        const char *file = list->word->word;
        struct stat st;
        if (stat (file, &st) < 0 || !S_ISREG (st.st_mode)) {
            builtin_error ("%s not a file", file);
            rc = EXECUTION_FAILURE;
            continue;
        }
        if (bos_unpack_suffix (file, "?gz ?z .tgz .taz") || !zf_is_gzip (file))
            continue;
        char *name = xmalloc (strlen (file) + 4);
        sprintf (name, "%s.gz", file);
        if (bos_rename_noreplace (file, name) < 0) {
            builtin_error ("%s: %s", name, strerror (errno));
            rc = EXECUTION_FAILURE;
        } else
            printf ("%s -- replaced with %s\n", file, name);
        free (name);
    }
    return sh_chkwrite (rc);
}

char *zforce_doc[] = {
    "Give gzip files a name that ends in .gz.",
    "",
    "Files that are not compressed, or that have .gz, -gz, .z, -z, .tgz or .taz",
    "at the end already, keep their names. A file with the new name is never",
    "replaced.",
    "",
    "Exit status: 0, or 1 when a FILE is no file or could not be renamed.",
    (char *) NULL
};

struct builtin zforce_struct = {
    "zforce", zforce_builtin, BUILTIN_ENABLED, zforce_doc, "zforce FILE...", 0
};
