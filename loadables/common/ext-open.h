/* SPDX-License-Identifier: MIT */
/* What the ext commands say when they cannot open a filesystem: the statuses of
   Debian's programs and what else a file seems to hold. See ext-fs.h.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_EXT_OPEN_H
#define BASHOS_EXT_OPEN_H

#include <blkid/blkid.h>

#include "ext-fs.h"

/* Name the filesystem or the partition table that PATH holds; whether there is one. */
static int XF_UNUSED
xo_contains (const char *path)
{
    blkid_probe p = blkid_new_probe_from_filename (path);
    const char *type = NULL, *label = NULL, *table = NULL;
    int found;

    if (p == NULL)
        return 0;
    blkid_probe_enable_superblocks (p, 1);
    blkid_probe_set_superblocks_flags (p, BLKID_SUBLKS_TYPE | BLKID_SUBLKS_LABEL);
    blkid_probe_enable_partitions (p, 1);
    if (blkid_do_fullprobe (p) == 0)
    {
        blkid_probe_lookup_value (p, "TYPE", &type, NULL);
        blkid_probe_lookup_value (p, "LABEL", &label, NULL);
        blkid_probe_lookup_value (p, "PTTYPE", &table, NULL);
    }
    if (type && label)
        printf ("%s contains a %s file system labelled '%s'\n", path, type, label);
    else if (type)
        printf ("%s contains a %s file system\n", path, type);
    else if (table)
    {
        fflush (stdout);
        fprintf (stderr, "Found a %s partition table in %s\n", table, path);
    }
    if (type && strncmp (type, "ext", 3) == 0)
    {
        unsigned char sb[1024];
        int fd = open (path, O_RDONLY | O_CLOEXEC);

        if (fd >= 0 && xf_pread (fd, sb, sizeof sb, 1024) == 0)
        {
            time_t mounted = xf_time (sb, SB_MTIME, SB_MTIME_HI), created = xf_time (sb, SB_CREATED, SB_CREATED_HI);
            time_t written = xf_time (sb, SB_WTIME, SB_WTIME_HI);

            if (mounted && sb[SB_LAST_MOUNTED])
                printf ("\tlast mounted on %.64s on %s", (const char *) sb + SB_LAST_MOUNTED, ctime (&mounted));
            else if (mounted)
                printf ("\tlast mounted on %s", ctime (&mounted));
            else if (created)
                printf ("\tcreated on %s", ctime (&created));
            else if (written)
                printf ("\tlast modified on %s", ctime (&written));
        }
        if (fd >= 0)
            close (fd);
    }
    found = type != NULL || table != NULL;
    blkid_free_probe (p);
    return found;
}

/* The status for what xf_open said: the low byte of the library's number. */
static int XF_UNUSED
xo_status (const char *wrong)
{
    static const struct { const char *text; int status; } known[] = {
        { "Bad magic", 19 }, { "Filesystem revision", 20 }, { "Attempt to read", 36 }, { "The ext2 superblock is corrupt", 60 },
        { "Filesystem has unsupported feature", 67 }, { "Filesystem has unsupported read-only", 68 },
        { "Block group descriptor size", 145 }, { "Superblock checksum", 152 }, { "Unknown checksum", 153 }
    };

    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (strncmp (wrong, known[i].text, strlen (known[i].text)) == 0)
            return known[i].status;
    for (int i = 1; i < 134; i++)
        if (strcmp (wrong, strerror (i)) == 0)
            return i;
    return 1;
}

#endif
