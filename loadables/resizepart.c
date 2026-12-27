/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <sys/sysmacros.h>
#include "partition-ioctl.h"

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {STANDARD};
    parse ("hV", options);
    option ("\nUsage:\n resizepart <disk device> <partition number> <length>\n"
            "Change the kernel's partition length in 512-byte sectors.");
    if (argc != 4) fail (0, "not enough arguments");
    char **v = argv+1;
    unsigned n = number (v[1], 10, UINT_MAX, "invalid partition number argument", 1);
    int fd = device_open (v[0], O_RDONLY);
    struct stat st;
    unsigned long long start;
    errno = 0;
    if (fstat (fd,&st) || !S_ISBLK (st.st_mode) ||
        px_geometry (st.st_rdev,n,"start",&start) || start > LLONG_MAX/512)
        fail (1, "%s: failed to get start of the partition number %u: %s", v[0], n, strerror (errno));
    uint64_t length = number (v[2], 10, LLONG_MAX/512, "invalid length argument", 1);
    if (px_ioctl (fd, BLKPG_RESIZE_PARTITION, n, start*512, length*512))
        fail (1, "failed to resize partition: %s", strerror (errno));
}

DISK_TOOL (resizepart, "resizepart", "Update a partition length in the kernel.",
           "resizepart <disk device> <partition number> <length>");
