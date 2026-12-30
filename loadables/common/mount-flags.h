/* SPDX-License-Identifier: MIT */
/* The options of mount(8) that are flags of mount(2), for bashmount and ramdisk. */
#ifndef BASHOS_MOUNT_FLAGS_H
#define BASHOS_MOUNT_FLAGS_H

#include <string.h>
#include <sys/mount.h>

#ifndef MS_LAZYTIME
#  define MS_LAZYTIME (1 << 25)
#endif

/* The flag of the option NAME, 0 when it is none. CLEARS tells whether the
   option takes it away. */
static inline unsigned long
bos_mount_flag (const char *name, int *clears)
{
    static const struct { const char *set, *clear; unsigned long flag; } options[] = {
        { "ro", "rw", MS_RDONLY }, { "nosuid", "suid", MS_NOSUID }, { "nodev", "dev", MS_NODEV },
        { "noexec", "exec", MS_NOEXEC }, { "noatime", "atime", MS_NOATIME },
        { "nodiratime", "diratime", MS_NODIRATIME }, { "relatime", "norelatime", MS_RELATIME },
        { "strictatime", "", MS_STRICTATIME }, { "lazytime", "", MS_LAZYTIME }, { "sync", "async", MS_SYNCHRONOUS },
        { "dirsync", "", MS_DIRSYNC }
    };
    for (size_t i = 0; *name && i < sizeof options / sizeof *options; i++)
        if ((*clears = !strcmp (name, options[i].clear)) || !strcmp (name, options[i].set))
            return options[i].flag;
    return 0;
}
#endif
