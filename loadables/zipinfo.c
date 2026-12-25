/* SPDX-License-Identifier: MIT */
/* zipinfo: details of a zip archive, see unzip.c. */
#include <config.h>
#include "loadables.h"

extern int bos_unzip_run (WORD_LIST *list, const char *name);

int
zipinfo_builtin (WORD_LIST *list)
{
    return bos_unzip_run (list, "zipinfo");
}

char *zipinfo_doc[] = {
    "Show what a zip archive has.",
    "",
    "Each file has a line with its rights, the version and system that made the",
    "entry, the size, whether it is text, the method, the time and the name. A",
    "FILE can have the patterns *, ? and [...]; those after -x are left out.",
    "",
    "  -1, -2     names only; with -2 also what -h, -t and -z show",
    "  -s, -m, -l a line for each file: short, with the savings, with the size",
    "  -v         everything there is to know",
    "  -h, -t     a head line, and a line of totals",
    "  -z         the comment of the archive",
    "  -T         times as numbers that sort",
    "  -C         small and capital letters are the same",
    "",
    "Exit status: 0, 1 with a warning, 2 or more for errors, 11 when no file",
    "was found.",
    (char *) NULL
};

struct builtin zipinfo_struct = {
    "zipinfo", zipinfo_builtin, BUILTIN_ENABLED, zipinfo_doc,
    "zipinfo [-12smlvhtTzCM] ARCHIVE[.zip] [FILE]... [-x FILE...]", 0
};
