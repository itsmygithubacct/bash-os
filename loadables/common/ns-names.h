/* SPDX-License-Identifier: MIT */
/* The kinds of namespaces by name, for ns and sv. */
#ifndef BASHOS_NS_NAMES_H
#define BASHOS_NS_NAMES_H

#include <sched.h>
#include <string.h>

/* The newest of them is missing from the headers of some C libraries. */
#ifndef CLONE_NEWTIME
#  define CLONE_NEWTIME 0x00000080
#endif

/* The CLONE_NEW* flag for NAME, 0 when there is none. */
static inline int
bos_ns_flag (const char *name)
{
    static const struct { const char *name; int flag; } kinds[] = {
        { "mount", CLONE_NEWNS }, { "uts", CLONE_NEWUTS }, { "ipc", CLONE_NEWIPC }, { "user", CLONE_NEWUSER },
        { "pid", CLONE_NEWPID }, { "net", CLONE_NEWNET }, { "cgroup", CLONE_NEWCGROUP }, { "time", CLONE_NEWTIME }
    };
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++)
        if (!strcmp (name, kinds[i].name))
            return kinds[i].flag;
    return 0;
}
#endif
