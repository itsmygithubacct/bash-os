/* SPDX-License-Identifier: MIT */
/* pmap: the memory map of processes. The code is procstat's (procstat.c). */
#include <config.h>
#include "loadables.h"

extern int bashos_pmap (WORD_LIST *list);

int
pmap_builtin (WORD_LIST *list)
{
    return bashos_pmap (list);
}

char *pmap_doc[] = {
    "Report the memory map of processes.",
    "",
    "  -x, --extended            add resident and dirty sizes",
    "  -X                        add the main fields of /proc/PID/smaps",
    "  -XX                       add every field of /proc/PID/smaps",
    "  -d, --device              add offsets and devices",
    "  -c, --read-rc             show the fields that ~/.pmaprc names",
    "  -C, --read-rc-from FILE   show the fields that FILE names",
    "  -n, --create-rc           write a default ~/.pmaprc",
    "  -N, --create-rc-to FILE   write a default configuration to FILE",
    "  -q, --quiet               leave out the header and the totals",
    "  -p, --show-path           name mapped files by full path",
    "  -A, --range LOW[,HIGH]    only mappings within these addresses",
    "",
    "Exit status: 0, 1 after an error, 42 when a process is missing.",
    (char *) NULL
};

struct builtin pmap_struct = {
    "pmap", pmap_builtin, BUILTIN_ENABLED, pmap_doc,
    "pmap [OPTION]... PID...", 0
};
