/* SPDX-License-Identifier: MIT */
/* lsblk: list the block devices with their partitions and what is built on
   them (RAID, LVM, encryption), as a tree, a list, pairs, words or JSON.
   Written for bash-os from the manual page and the observed behaviour of the
   lsblk of util-linux 2.41.

   A device can have several devices below it, so they are kept as a graph:
   KIDS are its partitions and holders, UPS what it lies on. The properties
   come from udev's database; without an entry there the start of the device
   is read. Tests point it to a tree of their own with --sysroot or with the
   variables BASHLSBLK_SYS_BLOCK_DIR, _DEV_ROOT, _PROC_MOUNTS, _PROC_SWAPS
   and _UDEV_DATA_DIR. */

#include <config.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "file-mode-string.h"
#include "gnu-longopt.h"
#include "human-size.h"
#include "run-apart.h"
#include "shim-prog-name.h"
#include "table-filter.h"
#include "text-table.h"

#define BLB_NAME_MAX    256
#define BLB_LABEL_MAX   256
#define BLB_UUID_MAX    40
#define BLB_PATH_MAX    4096
#define BLB_PROBE_LEN   (128 * 1024)

/* What is read from a device itself. */
typedef struct {
    char name[BLB_NAME_MAX], parent[BLB_NAME_MAX], type[32];
    char fstype[16], fsver[32], label[BLB_LABEL_MAX], uuid[BLB_UUID_MAX];
    char partlabel[BLB_LABEL_MAX], partuuid[BLB_UUID_MAX];
} blb_dev;

static const char *blb_root;            /* of --sysroot */
static char blb_places[5][BLB_PATH_MAX];

/* The place that VARIABLE names, or PLACE below the root. A copy: the value of
   getenv lasts only until the next call in bash. */
static const char *
blb_place (int which, const char *variable, const char *place)
{
    const char *e = getenv (variable);
    int own = e && *e && !blb_root;
    snprintf (blb_places[which], sizeof *blb_places, "%s%s", blb_root ? blb_root : "", own ? e : place);
    return blb_places[which];
}

static const char *
blb_sys_block_dir (void)
{
    return blb_place (0, "BASHLSBLK_SYS_BLOCK_DIR", "/sys/class/block");
}

static const char *
blb_dev_root (void)
{
    return blb_place (1, "BASHLSBLK_DEV_ROOT", "/dev");
}

static int
blb_join2 (char *out, size_t outsz, const char *a, const char *b)
{
    int n = snprintf (out, outsz, "%s/%s", a, b);
    return (n < 0 || (size_t) n >= outsz) ? -1 : 0;
}

/* ---------- read helpers ---------- */

static int
blb_read_str (const char *base, const char *leaf, char *out, size_t outsz)
{
    char path[BLB_PATH_MAX];
    int n = snprintf (path, sizeof path, "%s/%s", base, leaf);
    if (n < 0 || (size_t) n >= sizeof path) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read (fd, out, outsz - 1);
    close (fd);
    if (r < 0) return -1;
    out[r] = '\0';
    /* trim trailing newline + whitespace */
    while (r > 0 && (out[r - 1] == '\n' || out[r - 1] == ' '
                  || out[r - 1] == '\t' || out[r - 1] == '\r')) {
        out[--r] = '\0';
    }
    return 0;
}

static int
blb_read_int (const char *base, const char *leaf, long long *out)
{
    char buf[64];
    if (blb_read_str (base, leaf, buf, sizeof buf) < 0) return -1;
    char *end = NULL;
    errno = 0;
    long long v = strtoll (buf, &end, 10);
    if (errno != 0 || end == buf) return -1;
    *out = v;
    return 0;
}

static int
blb_exists (const char *base, const char *leaf)
{
    char path[BLB_PATH_MAX];
    int n = snprintf (path, sizeof path, "%s/%s", base, leaf);
    if (n < 0 || (size_t) n >= sizeof path) return 0;
    struct stat st;
    return (stat (path, &st) == 0);
}

/* ---------- classification ---------- */

/* Resolve /sys/class/block/<name> and pick the parent disk if any.
 * Returns 1 if a parent was extracted into out_parent, 0 otherwise.
 *
 * Disk readlink target shape:    …/devices/.../block/<DISK>
 * Partition readlink target:     …/devices/.../block/<DISK>/<PART>
 *
 * So the parent name is the second-to-last segment IF and only IF that
 * segment is "block". For a disk the second-to-last segment is the bus
 * directory (e.g. "virtio2"), which is NOT "block". This is robust to
 * the various sysfs topologies (virtio-blk / nvme / scsi / loop / ram).
 */
static int
blb_resolve_parent (const char *name, char *out_parent, size_t outsz)
{
    char link_path[BLB_PATH_MAX];
    char parent_path[BLB_PATH_MAX];
    if (snprintf (link_path, sizeof link_path, "%s/%s",
                  blb_sys_block_dir (), name) >= (int) sizeof link_path)
        return 0;

    if (snprintf (parent_path, sizeof parent_path, "%s/parent",
                  link_path) < (int) sizeof parent_path
        && blb_read_str (link_path, "parent", out_parent, outsz) == 0
        && out_parent[0] != '\0')
        return 1;

    char target[BLB_PATH_MAX];
    ssize_t n = readlink (link_path, target, sizeof target - 1);
    if (n < 0) return 0;
    target[n] = '\0';

    /* Walk backwards to find the last and second-to-last components. */
    char *last_slash = strrchr (target, '/');
    if (!last_slash || last_slash == target) return 0;
    *last_slash = '\0';
    char *prev_slash = strrchr (target, '/');
    if (!prev_slash) return 0;
    char *parent_seg = prev_slash + 1;

    if (strcmp (parent_seg, "block") == 0) {
        /* Top-level disk — its target ends in `…/block/<NAME>`. */
        return 0;
    }
    char parent_base[BLB_PATH_MAX];
    if (snprintf (parent_base, sizeof parent_base, "%s/%s",
                  blb_sys_block_dir (), parent_seg) >= (int) sizeof parent_base)
        return 0;
    struct stat st;
    if (stat (parent_base, &st) < 0)
        return 0;
    /* Partition: parent_seg IS the parent disk. */
    size_t plen = strlen (parent_seg);
    if (plen >= outsz) return 0;
    memcpy (out_parent, parent_seg, plen + 1);
    return 1;
}

/* SCSI peripheral device types, as util-linux names them. */
static const char *
blb_scsi_type_name (long long type)
{
    switch (type) {
    case 0x00: return "disk";
    case 0x01: return "tape";
    case 0x02: return "printer";
    case 0x03: return "processor";
    case 0x04: return "worm";
    case 0x05: return "rom";
    case 0x06: return "scanner";
    case 0x07: return "mo-disk";
    case 0x08: return "changer";
    case 0x09: return "comm";
    case 0x0c: return "raid";
    case 0x0d: return "enclosure";
    case 0x0e: return "rbc";
    case 0x11: return "osd";
    case 0x7f: return "no-lun";
    }
    return NULL;
}

/* TYPE as util-linux lsblk derives it: partitions are "part"; a dm device
 * is named by its dm/uuid subsystem prefix (kpartx "part1-..." is "part"),
 * else "dm"; loop and md by name (md by md/level when known); anything else
 * by its SCSI device/type, defaulting to "disk".  Lower case throughout. */
static void
blb_classify (blb_dev *d)
{
    char base[BLB_PATH_MAX], buf[256];
    long long scsi = 0;
    const char *type = NULL;
    snprintf (base, sizeof base, "%s/%s", blb_sys_block_dir (), d->name);

    d->type[0] = '\0';
    if (blb_exists (base, "partition")) {
        type = "part";
    } else if (strncmp (d->name, "dm-", 3) == 0) {
        if (blb_read_str (base, "dm/uuid", buf, sizeof buf) == 0 && buf[0]) {
            buf[strcspn (buf, "-")] = '\0';
            if (strncasecmp (buf, "part", 4) == 0)
                buf[4] = '\0';
            if (buf[0])
                snprintf (d->type, sizeof d->type, "%.31s", buf);
        }
        if (!d->type[0])
            type = "dm";
    } else if (strncmp (d->name, "loop", 4) == 0) {
        type = "loop";
    } else if (strncmp (d->name, "md", 2) == 0) {
        if (blb_read_str (base, "md/level", buf, sizeof buf) == 0 && buf[0])
            snprintf (d->type, sizeof d->type, "%.31s", buf);
        else
            type = "md";
    } else {
        if (blb_read_int (base, "device/type", &scsi) == 0)
            type = blb_scsi_type_name (scsi);
        if (!type)
            type = "disk";
    }
    if (type)
        snprintf (d->type, sizeof d->type, "%s", type);
    for (char *p = d->type; *p; p++)
        *p = (char) tolower ((unsigned char) *p);
}

static uint16_t
blb_le16 (const unsigned char *p)
{
    return (uint16_t) p[0] | ((uint16_t) p[1] << 8);
}

static uint32_t
blb_le32 (const unsigned char *p)
{
    return (uint32_t) p[0]
         | ((uint32_t) p[1] << 8)
         | ((uint32_t) p[2] << 16)
         | ((uint32_t) p[3] << 24);
}

static uint64_t
blb_le64 (const unsigned char *p)
{
    return (uint64_t) blb_le32 (p)
         | ((uint64_t) blb_le32 (p + 4) << 32);
}

static void
blb_trim (char *s)
{
    size_t n = strlen (s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\0'))
        s[--n] = '\0';
}

static void
blb_copy_fixed (char *dst, size_t dstlen, const unsigned char *src, size_t n)
{
    size_t i = 0;
    if (dstlen == 0) return;
    if (n + 1 > dstlen) n = dstlen - 1;
    for (i = 0; i < n; i++) {
        if (src[i] == 0) break;
        dst[i] = (char) src[i];
    }
    dst[i] = '\0';
    blb_trim (dst);
}

static void
blb_uuid_be (char *out, const unsigned char *u)
{
    snprintf (out, BLB_UUID_MAX,
              "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static void
blb_uuid_gpt (char *out, const unsigned char *u)
{
    snprintf (out, BLB_UUID_MAX,
              "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static void
blb_serial4 (char *out, const unsigned char *u)
{
    snprintf (out, BLB_UUID_MAX, "%02X%02X-%02X%02X",
              u[3], u[2], u[1], u[0]);
}

static void
blb_serial8 (char *out, const unsigned char *u)
{
    snprintf (out, BLB_UUID_MAX, "%02X%02X%02X%02X%02X%02X%02X%02X",
              u[7], u[6], u[5], u[4], u[3], u[2], u[1], u[0]);
}

static int
blb_guid_zero (const unsigned char *u)
{
    for (int i = 0; i < 16; i++)
        if (u[i] != 0)
            return 0;
    return 1;
}

static void
blb_copy_utf16le_ascii (char *dst, size_t dstlen,
                        const unsigned char *src, size_t nbytes)
{
    size_t di = 0;
    if (dstlen == 0) return;
    for (size_t i = 0; i + 1 < nbytes && di + 1 < dstlen; i += 2) {
        unsigned char lo = src[i];
        unsigned char hi = src[i + 1];
        if (lo == 0 && hi == 0) break;
        if (hi != 0 || lo < 0x20 || lo > 0x7e) {
            dst[di++] = '?';
            continue;
        }
        dst[di++] = (char) lo;
    }
    dst[di] = '\0';
    blb_trim (dst);
}

static ssize_t
blb_read_probe (const char *path, unsigned char *buf)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while (total < (ssize_t) BLB_PROBE_LEN) {
        ssize_t r = read (fd, buf + total, BLB_PROBE_LEN - (size_t) total);
        if (r < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close (fd);
            errno = e;
            return -1;
        }
        if (r == 0) break;
        total += r;
    }
    close (fd);
    return total;
}

static void
blb_probe_super (const char *name, blb_dev *d)
{
    static unsigned char buf[BLB_PROBE_LEN];
    char path[BLB_PATH_MAX];

    if (blb_join2 (path, sizeof path, blb_dev_root (), name) < 0)
        return;
    ssize_t n = blb_read_probe (path, buf);
    if (n <= 0)
        return;

    if ((size_t) n >= 1024 + 0x100 && blb_le16 (buf + 1024 + 0x38) == 0xef53) {
        const unsigned char *sb = buf + 1024;
        uint32_t compat = blb_le32 (sb + 0x5c);
        uint32_t incompat = blb_le32 (sb + 0x60);
        uint32_t ro_compat = blb_le32 (sb + 0x64);
        /* Journal-free ext4 still has features unsupported by ext3. */
        const char *t = (incompat & 0x8) ? "jbd" :
            ((incompat & ~0x16u) || (ro_compat & ~0x7u)) ? "ext4" :
            (compat & 0x4) ? "ext3" : "ext2";
        snprintf (d->fstype, sizeof d->fstype, "%s", t);
        snprintf (d->fsver, sizeof d->fsver, "1.0");
        blb_uuid_be (d->uuid, sb + 0x68);
        blb_copy_fixed (d->label, sizeof d->label, sb + 0x78, 16);
        return;
    }
    if ((size_t) n >= 128 && memcmp (buf, "XFSB", 4) == 0) {
        snprintf (d->fstype, sizeof d->fstype, "xfs");
        blb_uuid_be (d->uuid, buf + 32);
        blb_copy_fixed (d->label, sizeof d->label, buf + 108, 12);
        return;
    }
    if ((size_t) n >= 65536 + 72 && memcmp (buf + 65536 + 64, "_BHRfS_M", 8) == 0) {
        snprintf (d->fstype, sizeof d->fstype, "btrfs");
        blb_uuid_be (d->uuid, buf + 65536 + 32);
        if ((size_t) n >= 65536 + 0x300)
            blb_copy_fixed (d->label, sizeof d->label, buf + 65536 + 299, 256);
        return;
    }
    if ((size_t) n >= 1024 + 512 && blb_le32 (buf + 1024) == 0xF2F52010u) {
        const unsigned char *sb = buf + 1024;
        snprintf (d->fstype, sizeof d->fstype, "f2fs");
        blb_uuid_be (d->uuid, sb + 108);
        size_t li = 0;
        for (int i = 0; i < 64 && li + 1 < sizeof d->label; i++) {
            unsigned char lo = sb[124 + i * 2];
            unsigned char hi = sb[124 + i * 2 + 1];
            if (lo == 0 && hi == 0) break;
            if (hi != 0 || lo < 0x20 || lo > 0x7e) break;
            d->label[li++] = (char) lo;
        }
        d->label[li] = '\0';
        blb_trim (d->label);
        return;
    }
    if ((size_t) n >= 512 && memcmp (buf + 3, "NTFS    ", 8) == 0
        && buf[510] == 0x55 && buf[511] == 0xaa) {
        snprintf (d->fstype, sizeof d->fstype, "ntfs");
        blb_serial8 (d->uuid, buf + 72);
        return;
    }
    if ((size_t) n >= 512 && memcmp (buf + 3, "EXFAT   ", 8) == 0
        && buf[510] == 0x55 && buf[511] == 0xaa) {
        snprintf (d->fstype, sizeof d->fstype, "exfat");
        blb_serial4 (d->uuid, buf + 100);
        return;
    }
    if ((size_t) n >= 512 && buf[510] == 0x55 && buf[511] == 0xaa) {
        uint16_t bytes_per_sector = blb_le16 (buf + 11);
        uint16_t reserved = blb_le16 (buf + 14);
        if ((bytes_per_sector == 512 || bytes_per_sector == 1024
             || bytes_per_sector == 2048 || bytes_per_sector == 4096)
            && reserved != 0
            && ((buf[66] == 0x29 && (memcmp (buf + 82, "FAT32   ", 8) == 0
                                     || memcmp (buf + 82, "FAT     ", 8) == 0))
                || buf[38] == 0x29)) {
            snprintf (d->fstype, sizeof d->fstype, "vfat");
            if (buf[66] == 0x29) {
                blb_serial4 (d->uuid, buf + 67);
                blb_copy_fixed (d->label, sizeof d->label, buf + 71, 11);
                snprintf (d->fsver, sizeof d->fsver, "FAT32");
            } else {
                blb_serial4 (d->uuid, buf + 39);
                blb_copy_fixed (d->label, sizeof d->label, buf + 43, 11);
                snprintf (d->fsver, sizeof d->fsver, "FAT16");
            }
            if (strcmp (d->label, "NO NAME") == 0)
                d->label[0] = '\0';
            return;
        }
    }
    static const size_t page_sizes[] = { 1024, 2048, 4096, 8192, 16384, 32768, 65536 };
    for (size_t i = 0; i < sizeof page_sizes / sizeof page_sizes[0]; i++) {
        size_t off = page_sizes[i];
        if (off < 10 || off > (size_t) n) continue;
        if (memcmp (buf + off - 10, "SWAPSPACE2", 10) == 0
            || memcmp (buf + off - 10, "SWAP-SPACE", 10) == 0) {
            snprintf (d->fstype, sizeof d->fstype, "swap");
            if ((size_t) n >= 1052 + 16) {
                blb_uuid_be (d->uuid, buf + 1036);
                blb_copy_fixed (d->label, sizeof d->label, buf + 1052, 16);
            }
            return;
        }
    }
}

static int
blb_read_partition_no (const char *name)
{
    char base[BLB_PATH_MAX];
    long long v = 0;
    if (snprintf (base, sizeof base, "%s/%s", blb_sys_block_dir (), name) >= (int) sizeof base)
        return 0;
    if (blb_read_int (base, "partition", &v) < 0 || v <= 0 || v > 65535)
        return 0;
    return (int) v;
}

static void
blb_probe_part_gpt (blb_dev *d)
{
    if (!d->parent[0])
        return;
    int partno = blb_read_partition_no (d->name);
    if (partno <= 0)
        return;
    char parent_path[BLB_PATH_MAX];
    if (blb_join2 (parent_path, sizeof parent_path, blb_dev_root (), d->parent) < 0)
        return;
    static unsigned char buf[BLB_PROBE_LEN];
    ssize_t n = blb_read_probe (parent_path, buf);
    if (n <= 0 || (size_t) n < 512 + 92)
        return;
    if (memcmp (buf + 512, "EFI PART", 8) != 0)
        return;
    uint64_t ents_lba = blb_le64 (buf + 512 + 72);
    uint32_t nents = blb_le32 (buf + 512 + 80);
    uint32_t entsz = blb_le32 (buf + 512 + 84);
    if (ents_lba == 0 || nents == 0 || entsz < 56 || entsz > 4096)
        return;
    if ((uint32_t) partno > nents)
        return;
    uint64_t off64 = ents_lba * 512ULL + (uint64_t) (partno - 1) * entsz;
    if (off64 + entsz > (uint64_t) n)
        return;
    const unsigned char *e = buf + off64;
    if (blb_guid_zero (e) || blb_guid_zero (e + 16))
        return;
    blb_uuid_gpt (d->partuuid, e + 16);
    if (entsz > 56)
        blb_copy_utf16le_ascii (d->partlabel, sizeof d->partlabel, e + 56, entsz - 56);
}

static void
blb_unescape_mount (const char *in, char *out, size_t outsz)
{
    size_t oi = 0;
    for (size_t i = 0; in[i] && oi + 1 < outsz; i++) {
        if (in[i] == '\\'
            && in[i + 1] >= '0' && in[i + 1] <= '7'
            && in[i + 2] >= '0' && in[i + 2] <= '7'
            && in[i + 3] >= '0' && in[i + 3] <= '7') {
            int v = (in[i + 1] - '0') * 64 + (in[i + 2] - '0') * 8 + (in[i + 3] - '0');
            out[oi++] = (char) v;
            i += 3;
        } else {
            out[oi++] = in[i];
        }
    }
    out[oi] = '\0';
}

/* "lsblk: ..." on stderr. */
static void __attribute__ ((format (printf, 1, 2)))
lb_say (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    fprintf (stderr, "%s: ", bos_shim_prog_name ("lsblk"));
    vfprintf (stderr, format, args);
    putc ('\n', stderr);
    va_end (args);
}

/* ---- the devices ---- */

typedef struct node node;
struct prop { char *key, *value; };
struct where { char *root, *dir; };
struct node {
    blb_dev d;
    char *base;                         /* its folder in sysfs */
    char *dm;                           /* name of the mapping */
    unsigned maj, min;
    int numbered;
    unsigned long long size;
    node *disk;                         /* of a partition */
    node **kids, **ups;
    size_t nkids, nups;
    struct prop *props;
    size_t nprops;
    int told;                           /* udev has an entry */
    struct where *mounts;               /* the latest first */
    size_t nmounts;
    int looked;
    struct statvfs fs;
    int have_fs;
    size_t order;
    int done, dropped;
    size_t turn, met;                   /* when it was read, as a disk or below one */
    char *text[TT_COLUMNS * 2];
};

enum { LB_ALIGN, LB_IDLINK, LB_ID, LB_DALN, LB_DAX, LB_DGRAN, LB_DISKSEQ, LB_DMAX, LB_DZERO,
       LB_FSAVAIL, LB_FSROOTS, LB_FSSIZE, LB_FSTYPE, LB_FSUSED, LB_FSUSE, LB_FSVER, LB_GROUP,
       LB_HCTL, LB_HOTPLUG, LB_KNAME, LB_LABEL, LB_LOGSEC, LB_MAJMIN, LB_MAJ, LB_MIN, LB_MINIO,
       LB_MODE, LB_MODEL, LB_MQ, LB_NAME, LB_OPTIO, LB_OWNER, LB_PARTFLAGS, LB_PARTLABEL,
       LB_PARTN, LB_PARTTYPE, LB_PARTTYPENAME, LB_PARTUUID, LB_PATH, LB_PHYSEC, LB_PKNAME,
       LB_PTTYPE, LB_PTUUID, LB_RA, LB_RAND, LB_REV, LB_RM, LB_RO, LB_ROTA, LB_RQSIZE, LB_SCHED,
       LB_SERIAL, LB_SIZE, LB_START, LB_STATE, LB_SUBSYS, LB_TARGET, LB_TARGETS, LB_TRAN, LB_TYPE,
       LB_UUID, LB_VENDOR, LB_WSAME, LB_WWN, LB_ZONED, LB_ZSZ, LB_ZWGRAN, LB_ZAPP, LB_ZNR,
       LB_ZOMAX, LB_ZAMAX, LB_COUNT };

static const struct {
    const char *name;
    int hint;
    unsigned flags;
    char kind;                          /* s text, n number, b yes or no, z size, a list */
    const char *help;
} lb_columns[] = {
    { "ALIGNMENT", 6, TT_RIGHT, 'n', "bytes by which the start is not aligned" },
    { "ID-LINK", 0, TT_NOEXT, 's', "shortest name in /dev/disk/by-id" },
    { "ID", 0, TT_NOEXT, 's', "that name without the kind of bus" },
    { "DISC-ALN", 6, TT_RIGHT, 'n', "bytes by which the start is not aligned for discard" },
    { "DAX", 1, TT_RIGHT, 'b', "can be mapped into memory" },
    { "DISC-GRAN", 6, TT_RIGHT, 'z', "smallest unit of a discard" },
    { "DISK-SEQ", 1, TT_RIGHT, 'n', "running number of the disk" },
    { "DISC-MAX", 6, TT_RIGHT, 'z', "most bytes of one discard" },
    { "DISC-ZERO", 1, TT_RIGHT, 'b', "discarded bytes read as zero" },
    { "FSAVAIL", 5, TT_RIGHT, 'z', "space that users can still fill" },
    { "FSROOTS", 0, TT_LINES | TT_LIST, 'a', "the parts of the file system that are mounted" },
    { "FSSIZE", 5, TT_RIGHT, 'z', "size of the file system" },
    { "FSTYPE", 0, TT_TRUNC, 's', "type of the file system" },
    { "FSUSED", 5, TT_RIGHT, 'z', "space in use" },
    { "FSUSE%", 3, TT_RIGHT, 's', "space in use, in percent" },
    { "FSVER", 0, TT_TRUNC, 's', "version of the file system" },
    { "GROUP", 0, TT_TRUNC, 's', "group of the device file" },
    { "HCTL", 10, 0, 's', "SCSI address: host, channel, target, unit" },
    { "HOTPLUG", 1, TT_RIGHT, 'b', "can be taken out while the system runs" },
    { "KNAME", 0, 0, 's', "name in the kernel" },
    { "LABEL", 0, 0, 's', "label of the file system" },
    { "LOG-SEC", 7, TT_RIGHT, 'n', "bytes of a logical sector" },
    { "MAJ:MIN", 6, 0, 's', "both device numbers" },
    { "MAJ", 3, 0, 's', "major device number" },
    { "MIN", 3, 0, 's', "minor device number" },
    { "MIN-IO", 6, TT_RIGHT, 'n', "smallest sensible transfer in bytes" },
    { "MODE", 10, 0, 's', "permissions of the device file" },
    { "MODEL", 0, TT_TRUNC, 's', "name of the model" },
    { "MQ", 3, TT_RIGHT, 's', "number of hardware queues" },
    { "NAME", 0, TT_TREE | TT_NOEXT, 's', "name of the device" },
    { "OPT-IO", 6, TT_RIGHT, 'n', "best transfer in bytes" },
    { "OWNER", 0, TT_TRUNC, 's', "owner of the device file" },
    { "PARTFLAGS", 36, 0, 's', "flags of the partition" },
    { "PARTLABEL", 0, 0, 's', "label of the partition" },
    { "PARTN", 2, TT_RIGHT, 'n', "number of the partition" },
    { "PARTTYPE", 36, 0, 's', "type of the partition, a code or a UUID" },
    { "PARTTYPENAME", 0, 0, 's', "type of the partition in words" },
    { "PARTUUID", 36, 0, 's', "UUID of the partition" },
    { "PATH", 0, 0, 's', "path of the device file" },
    { "PHY-SEC", 7, TT_RIGHT, 'n', "bytes of a physical sector" },
    { "PKNAME", 0, 0, 's', "name in the kernel of the device below" },
    { "PTTYPE", 0, 0, 's', "type of the partition table" },
    { "PTUUID", 36, 0, 's', "identifier of the partition table" },
    { "RA", 3, TT_RIGHT, 'n', "KiB that are read ahead" },
    { "RAND", 1, TT_RIGHT, 'b', "feeds the random numbers" },
    { "REV", 4, TT_RIGHT, 's', "revision of the hardware" },
    { "RM", 1, TT_RIGHT, 'b', "the medium can be taken out" },
    { "RO", 1, TT_RIGHT, 'b', "cannot be written" },
    { "ROTA", 1, TT_RIGHT, 'b', "a disk that turns" },
    { "RQ-SIZE", 5, TT_RIGHT, 'n', "length of the request queue" },
    { "SCHED", 0, 0, 's', "scheduler of the requests" },
    { "SERIAL", 0, TT_TRUNC, 's', "serial number" },
    { "SIZE", 5, TT_RIGHT, 'z', "size of the device" },
    { "START", 5, TT_RIGHT, 'n', "first sector of the partition, of 512 bytes" },
    { "STATE", 7, TT_TRUNC, 's', "state of the device" },
    { "SUBSYSTEMS", 0, TT_NOEXT, 's', "subsystems of the kernel on the way to it" },
    { "MOUNTPOINT", 0, TT_TRUNC, 's', "where it is mounted" },
    { "MOUNTPOINTS", 0, TT_LINES | TT_LIST, 'a', "all places where it is mounted" },
    { "TRAN", 6, 0, 's', "how it is connected" },
    { "TYPE", 4, 0, 's', "kind of device" },
    { "UUID", 36, 0, 's', "UUID of the file system" },
    { "VENDOR", 0, TT_TRUNC, 's', "maker of the device" },
    { "WSAME", 6, TT_RIGHT, 'z', "most bytes of one write-same" },
    { "WWN", 18, 0, 's', "unique number of the storage" },
    { "ZONED", 0, 0, 's', "how zones are handled" },
    { "ZONE-SZ", 9, TT_RIGHT, 'z', "size of a zone" },
    { "ZONE-WGRAN", 10, TT_RIGHT, 'z', "unit of writes in a zone" },
    { "ZONE-APP", 11, TT_RIGHT, 'z', "most bytes of one zone append" },
    { "ZONE-NR", 8, TT_RIGHT, 'n', "number of zones" },
    { "ZONE-OMAX", 10, TT_RIGHT, 'n', "most zones that can be open" },
    { "ZONE-AMAX", 10, TT_RIGHT, 'n', "most zones that can be active" },
};

struct counter { char *name; int column, how; struct tf filter; int filtered; double sum, least, most; size_t n; };
enum { CT_COUNT, CT_SUM, CT_MAX, CT_MIN };

static struct {
    node **all;
    size_t n;
    int column[TT_COLUMNS], columns;
    int bytes, paths, inverse, nodeps, everything, noempty, scsi, nvme, virtio, tree, list, merge;
    int sort, dedup, filtered;
    const char *tree_column;
    long exclude[256], include[256];
    size_t nexclude, ninclude;
    int no_udev, no_probe;
    struct tf filter;
    struct counter *counters;
    size_t ncounters, clock;
    int flat;                           /* a tree without its lines */
    node **shown;                       /* the device of each row */
    struct tt out;
} lb;

static const char *
lb_dir_of (const node *v, const char *leaf, char *path)
{
    snprintf (path, BLB_PATH_MAX, "%s/%s", v->base, leaf);
    return path;
}

/* The text of the file LEAF of the device, or NULL. Only the end of line
   is taken off, as some of these are filled up with blanks. */
static char *
lb_file (const node *v, const char *leaf)
{
    char path[BLB_PATH_MAX], text[4096];
    int fd = open (lb_dir_of (v, leaf, path), O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    ssize_t n = read (fd, text, sizeof text - 1);
    close (fd);
    if (n < 0)
        return NULL;
    text[n] = 0;
    text[strcspn (text, "\n")] = 0;
    return savestring (text);
}

/* The same from the disk when a partition does not have it. */
static char *
lb_disk_file (const node *v, const char *leaf)
{
    char *text = lb_file (v, leaf);
    return text || !v->disk ? text : lb_file (v->disk, leaf);
}

static node *
lb_named (const char *name)
{
    for (size_t i = 0; i < lb.n; i++)
        if (!strcmp (lb.all[i]->d.name, name))
            return lb.all[i];
    return NULL;
}

static void
lb_join (node *up, node *kid)
{
    for (size_t i = 0; i < up->nkids; i++)
        if (up->kids[i] == kid)
            return;
    up->kids = xrealloc (up->kids, (up->nkids + 1) * sizeof *up->kids);
    up->kids[up->nkids++] = kid;
    kid->ups = xrealloc (kid->ups, (kid->nups + 1) * sizeof *kid->ups);
    kid->ups[kid->nups++] = up;
}

static int
lb_by_number (const void *a, const void *b)
{
    const node *x = *(node *const *) a, *y = *(node *const *) b;
    if (x->numbered != y->numbered)
        return y->numbered - x->numbered;
    if (x->maj != y->maj)
        return x->maj < y->maj ? -1 : 1;
    if (x->min != y->min)
        return x->min < y->min ? -1 : 1;
    return strcmp (x->d.name, y->d.name);
}

static void lb_meet (node *, node *);

static int
lb_read_devices (void)
{
    const char *place = blb_sys_block_dir ();
    DIR *dir = opendir (place);
    struct dirent *e;
    char path[BLB_PATH_MAX], *text;
    if (!dir) {
        if (blb_root)
            return 0;
        if (!strcmp (place, "/sys/class/block"))
            place = "failed to access sysfs directory: /sys/dev/block";
        lb_say ("%s: %s", place, strerror (errno));
        return -1;
    }
    while ((e = readdir (dir))) {
        if (e->d_name[0] == '.' || strlen (e->d_name) >= BLB_NAME_MAX)
            continue;
        node *v = xmalloc (sizeof *v);
        memset (v, 0, sizeof *v);
        strcpy (v->d.name, e->d_name);
        snprintf (path, sizeof path, "%s/%s", place, e->d_name);
        v->base = savestring (path);
        int hidden = (text = lb_file (v, "hidden")) && atoi (text);
        free (text);
        if (hidden) {
            free (v->base);
            free (v);
            continue;
        }
        if ((text = lb_file (v, "dev")))
            v->numbered = sscanf (text, "%u:%u", &v->maj, &v->min) == 2;
        free (text);
        if ((text = lb_file (v, "size")))
            v->size = strtoull (text, NULL, 10) * 512;
        free (text);
        if (!strncmp (v->d.name, "dm-", 3) && (v->dm = lb_file (v, "dm/name")) && (!*v->dm || strchr (v->dm, '/'))) {
            free (v->dm);
            v->dm = NULL;
        }
        blb_classify (&v->d);
        blb_resolve_parent (v->d.name, v->d.parent, sizeof v->d.parent);
        lb.all = xrealloc (lb.all, (lb.n + 1) * sizeof *lb.all);
        lb.all[lb.n++] = v;
    }
    closedir (dir);
    /* The disks come in the order of /sys/block, which counts for --sort. */
    size_t n = strlen (place), put = 0;
    if (n > 12 && !strcmp (place + n - 12, "/class/block")) {
        snprintf (path, sizeof path, "%.*s/block", (int) (n - 12), place);
        if ((dir = opendir (path))) {
            while ((e = readdir (dir)))
                for (size_t i = put; i < lb.n; i++)
                    if (!strcmp (lb.all[i]->d.name, e->d_name)) {
                        node *v = lb.all[i];
                        lb.all[i] = lb.all[put];
                        lb.all[put++] = v;
                        break;
                    }
            closedir (dir);
        }
    }
    for (size_t i = 0; i < lb.n; i++) {
        node *v = lb.all[i], *w;
        for (int k = 0; k < 2; k++) {
            if (!(dir = opendir (lb_dir_of (v, k ? "holders" : ".", path))))
                continue;
            while ((e = readdir (dir)))
                if ((w = lb_named (e->d_name)) && w != v && (k || !strcmp (w->d.parent, v->d.name)))
                    lb_join (v, w);
            closedir (dir);
        }
    }
    for (size_t i = 0; i < lb.n; i++) {
        node *v = lb.all[i], *w;
        if (v->d.parent[0] && (w = lb_named (v->d.parent)) && w != v) {
            v->disk = w;
            lb_join (w, v);
        }
        if (!(dir = opendir (lb_dir_of (v, "slaves", path))))
            continue;
        while ((e = readdir (dir)))
            if ((w = lb_named (e->d_name)) && w != v)
                lb_join (w, v);
        closedir (dir);
    }
    if (lb.ninclude || lb.nexclude)
        for (size_t i = 0; i < lb.n; i++)
            if (!lb.all[i]->disk) {
                lb.all[i]->turn = ++lb.clock;
                if (!(lb.inverse ? lb.all[i]->nkids : lb.all[i]->nups))
                    lb_meet (lb.all[i], NULL);
            }
    for (size_t i = 0; i < lb.n && !lb.sort; i++) {
        node *v = lb.all[i];
        if (v->nkids)
            qsort (v->kids, v->nkids, sizeof *v->kids, lb_by_number);
        if (v->nups)
            qsort (v->ups, v->nups, sizeof *v->ups, lb_by_number);
    }
    if (lb.n && !lb.sort)
        qsort (lb.all, lb.n, sizeof *lb.all, lb_by_number);
    return 0;
}

/* ---- properties and mounts ---- */

static const char *
lb_prop (const node *v, const char *key)
{
    for (size_t i = 0; i < v->nprops; i++)
        if (!strcmp (v->props[i].key, key))
            return v->props[i].value;
    return NULL;
}

static void
lb_add_prop (node *v, const char *key, const char *value)
{
    v->props = xrealloc (v->props, (v->nprops + 1) * sizeof *v->props);
    v->props[v->nprops].key = savestring (key);
    v->props[v->nprops++].value = savestring (value);
}

/* "\x20" for a blank, and so on. */
static char *
lb_plain (const char *in)
{
    char *out = xmalloc (strlen (in) + 1), *to = out;
    unsigned c;
    for (; *in; in++)
        if (*in == '\\' && in[1] == 'x' && isxdigit ((unsigned char) in[2])
            && isxdigit ((unsigned char) in[3]) && sscanf (in + 2, "%2x", &c) == 1) {
            *to++ = (char) c;
            in += 3;
        } else
            *to++ = *in;
    *to = 0;
    return out;
}

/* Blanks at both ends off, and one for several. */
static char *
lb_tidy (char *text)
{
    char *to = text;
    for (char *from = text; *from; from++)
        if (!isspace ((unsigned char) *from))
            *to++ = *from;
        else if (to > text && to[-1] != ' ')
            *to++ = ' ';
    while (to > text && to[-1] == ' ')
        to--;
    *to = 0;
    return text;
}

static void
lb_look (node *v)
{
    char path[BLB_PATH_MAX], line[8192];
    if (v->looked++)
        return;
    /* the shell's getenv may use the same memory for the next answer */
    const char *sys = getenv ("BASHLSBLK_SYS_BLOCK_DIR");
    int elsewhere = sys && *sys;
    const char *data = getenv ("BASHLSBLK_UDEV_DATA_DIR");
    path[0] = 0;
    if (blb_root)
        snprintf (path, sizeof path, "%s/dev/%s%s", blb_root, v->dm ? "mapper/" : "", v->dm ? v->dm : v->d.name);
    else if (!lb.no_udev && v->numbered && ((data && *data) || !elsewhere))
        snprintf (path, sizeof path, "%s/b%u:%u", data && *data ? data : "/run/udev/data", v->maj, v->min);
    FILE *f = path[0] ? fopen (path, "r") : NULL;
    if (f) {
        size_t shortest = 0;
        while (fgets (line, sizeof line, f)) {
            char *text = line, *value;
            line[strcspn (line, "\n")] = 0;
            if (!blb_root) {
                if (!strncmp (line, "S:disk/by-id/", 13)) {
                    if (!shortest || strlen (line) < shortest) {
                        shortest = strlen (line);
                        for (size_t i = 0; i < v->nprops; i++)
                            if (!strcmp (v->props[i].key, "by-id"))
                                v->props[i].key[0] = '-';
                        lb_add_prop (v, "by-id", line + 13);
                    }
                    continue;
                }
                if (strncmp (line, "E:", 2))
                    continue;
                text += 2;
            }
            if ((value = strchr (text, '='))) {
                *value++ = 0;
                lb_add_prop (v, text, value);
            }
        }
        fclose (f);
        v->told = 1;
    } else if (!blb_root && !lb.no_probe) {
        blb_probe_super (v->d.name, &v->d);
        blb_probe_part_gpt (&v->d);
    }
}

static int
lb_is_source (const node *v, const char *source)
{
    char path[BLB_PATH_MAX];
    struct stat st;
    snprintf (path, sizeof path, "%s/%s", blb_dev_root (), v->d.name);
    if (blb_root && v->dm)
        return !strncmp (source, "/dev/mapper/", 12) && !strcmp (source + 12, v->dm);
    if (!strcmp (source, path) || !strcmp (source, v->d.name)
        || (!strncmp (source, "/dev/", 5) && !strcmp (source + 5, v->d.name))
        || (v->dm && !strncmp (source, "/dev/mapper/", 12) && !strcmp (source + 12, v->dm)))
        return 1;
    return !blb_root && v->numbered && !stat (source, &st) && S_ISBLK (st.st_mode)
           && major (st.st_rdev) == v->maj && minor (st.st_rdev) == v->min;
}

static void
lb_mounted (node *v, const char *root, const char *dir)
{
    v->mounts = xrealloc (v->mounts, (v->nmounts + 1) * sizeof *v->mounts);
    memmove (v->mounts + 1, v->mounts, v->nmounts++ * sizeof *v->mounts);
    v->mounts[0].root = root ? savestring (root) : NULL;
    v->mounts[0].dir = savestring (dir);
}

static void
lb_read_mounts (void)
{
    char *line = NULL, dir[BLB_PATH_MAX], root[BLB_PATH_MAX], source[BLB_PATH_MAX];
    size_t room = 0;
    const char *own = getenv ("BASHLSBLK_PROC_MOUNTS"), *place = own && *own && !blb_root ? own : NULL;
    FILE *f = fopen (blb_place (2, "BASHLSBLK_PROC_MOUNTS", "/proc/self/mountinfo"), "r");
    while (f && getline (&line, &room, f) > 0) {
        char *field[64], *save = NULL;
        size_t n = 0, dash = 0;
        unsigned maj = 0, min = 0;
        for (char *w = strtok_r (line, " \t\n", &save); w && n < 64; w = strtok_r (NULL, " \t\n", &save)) {
            if (!strcmp (w, "-") && !dash)
                dash = n;
            field[n++] = w;
        }
        if (place ? n < 2 : n < 7 || !dash || dash + 2 >= n)
            continue;
        blb_unescape_mount (field[place ? 1 : 4], dir, sizeof dir);
        blb_unescape_mount (field[place ? 0 : dash + 2], source, sizeof source);
        blb_unescape_mount (place ? "/" : field[3], root, sizeof root);
        int known = !place && sscanf (field[2], "%u:%u", &maj, &min) == 2;
        for (size_t i = 0; i < lb.n; i++) {
            node *v = lb.all[i];
            if ((known && v->numbered && v->maj == maj && v->min == min)
                || ((!known || !maj) && lb_is_source (v, source)))
                lb_mounted (v, root, dir);
        }
    }
    if (f)
        fclose (f);
    if ((f = fopen (blb_place (3, "BASHLSBLK_PROC_SWAPS", "/proc/swaps"), "r"))) {
        for (int first = 1; getline (&line, &room, f) > 0; first = 0) {
            line[strcspn (line, " \t\n")] = 0;
            blb_unescape_mount (line, source, sizeof source);
            for (size_t i = 0; i < lb.n && !first; i++)
                if (!lb.all[i]->nmounts && lb_is_source (lb.all[i], source))
                    lb_mounted (lb.all[i], NULL, "[SWAP]");
        }
        fclose (f);
    }
    free (line);
}

/* The mount of the whole file system, else the latest one. */
static const struct where *
lb_main_mount (const node *v)
{
    for (size_t i = 0; i < v->nmounts; i++)
        if (v->mounts[i].root && !strcmp (v->mounts[i].root, "/"))
            return &v->mounts[i];
    return v->nmounts ? v->mounts : NULL;
}

static int
lb_usage (node *v)
{
    const struct where *m = lb_main_mount (v);
    if (!v->have_fs)
        v->have_fs = m && m->root && !statvfs (m->dir, &v->fs) ? 1 : -1;
    return v->have_fs > 0;
}

/* ---- cells ---- */

static char *
lb_copy (const char *text)
{
    return text && *text ? savestring (text) : NULL;
}

static char *
lb_amount (unsigned long long bytes)
{
    char text[40];
    if (lb.bytes)
        snprintf (text, sizeof text, "%llu", bytes);
    else
        bos_human_size (bytes, 0, text, sizeof text);
    return savestring (text);
}

/* The number in FILE times UNIT, as an amount. */
static char *
lb_file_amount (const node *v, const char *file, unsigned long long unit)
{
    char *text = lb_disk_file (v, file), *out = NULL;
    if (text && isdigit ((unsigned char) *text))
        out = lb_amount (strtoull (text, NULL, 10) * unit);
    free (text);
    return out;
}

/* The links "subsystem" from the device up to the root. */
static char *
lb_subsystems (const node *v, char mark)
{
    char path[BLB_PATH_MAX + 16], place[PATH_MAX], to[BLB_PATH_MAX], *chain = savestring ("");
    if (!realpath (v->base, place))
        return NULL;
    for (;;) {
        snprintf (path, sizeof path, "%.*s/subsystem", BLB_PATH_MAX - 1, place);
        ssize_t n = readlink (path, to, sizeof to - 1);
        if (n > 0) {
            to[n] = 0;
            char *name = strrchr (to, '/'), *at = chain;
            name = name ? name + 1 : to;
            size_t length = strlen (name);
            while ((at = strstr (at, name)) && !((at == chain || at[-1] == mark) && (!at[length] || at[length] == mark)))
                at++;
            if (!at) {
                chain = xrealloc (chain, strlen (chain) + length + 2);
                sprintf (chain + strlen (chain), "%s%s", *chain ? (char[]) { mark, 0 } : "", name);
            }
        }
        char *slash = strrchr (place, '/');
        if (!slash || slash == place)
            return chain;
        *slash = 0;
    }
}

static int
lb_has_word (const char *chain, const char *word)
{
    size_t n = strlen (word);
    for (const char *p = chain; p && (p = strstr (p, word)); p++)
        if ((p == chain || p[-1] == ':') && (!p[n] || p[n] == ':'))
            return 1;
    return 0;
}

static char *
lb_transport (const node *v)
{
    char place[PATH_MAX];
    const char *found = NULL;
    if (!realpath (v->base, place))
        return NULL;
    char *chain = lb_subsystems (v, ':');
    if (!strncmp (v->d.name, "nvme", 4) || lb_has_word (chain, "nvme"))
        found = "nvme";
    else if (!strncmp (v->d.name, "mmc", 3))
        found = "mmc";
    else if (lb_has_word (chain, "virtio"))
        found = "virtio";
    else if (lb_has_word (chain, "scsi") && !v->disk) {
        char path[BLB_PATH_MAX], *host = strstr (place, "/host"), name[128] = "";
        if (lb_has_word (chain, "usb"))
            found = "usb";
        else if (strstr (place, "/session"))
            found = "iscsi";
        else if (strstr (place, "/rport-"))
            found = "fc";
        else if (strstr (place, "/end_device-"))
            found = "sas";
        else if (host) {
            snprintf (path, sizeof path, "%.*s/class/scsi_host/%.*s/proc_name",
                      (int) (strlen (blb_sys_block_dir ()) - strlen ("/class/block")), blb_sys_block_dir (),
                      (int) strcspn (host + 1, "/"), host + 1);
            FILE *f = fopen (path, "r");
            if (f && !fgets (name, sizeof name, f))
                name[0] = 0;
            if (f)
                fclose (f);
            found = !strncmp (name, "ahci", 4) || !strncmp (name, "sata", 4) ? "sata"
                    : strstr (place, "/ata") ? "ata" : NULL;
        }
    }
    free (chain);
    return lb_copy (found);
}

static int
lb_hotplug (const node *v)
{
    char place[PATH_MAX], path[PATH_MAX + 16], word[32];
    if (blb_root || !realpath (v->base, place))
        return 0;
    char *chain = lb_subsystems (v, ':');
    int yes = lb_has_word (chain, "usb") || lb_has_word (chain, "ieee1394") || lb_has_word (chain, "pcmcia")
              || lb_has_word (chain, "mmc") || lb_has_word (chain, "ccw");
    free (chain);
    for (char *slash = place; !yes && slash; slash = strrchr (place, '/')) {
        snprintf (path, sizeof path, "%s/removable", place);
        FILE *f = fopen (path, "r");
        if (f) {
            if (fgets (word, sizeof word, f))
                yes = !strncmp (word, "1", 1) || !strncmp (word, "removable", 9);
            fclose (f);
        }
        *strrchr (place, '/') = 0;
        if (!strchr (place, '/'))
            break;
    }
    return yes;
}

/* From udev under one of three names, or from sysfs; only for a disk. */
static char *
lb_identity (const node *v, const char *encoded, const char *key, const char *other, const char *file)
{
    const char *value = encoded && !blb_root ? lb_prop (v, encoded) : NULL;
    if (v->disk)
        return NULL;
    if (value)
        return lb_tidy (lb_plain (value));
    if ((value = lb_prop (v, key)) || (other && (value = lb_prop (v, other))))
        return lb_copy (value);
    char *text = lb_file (v, file);
    if (text && !*text) {
        free (text);
        text = NULL;
    }
    return text;
}

/* A property of the file system or partition: udev's, else what was read. */
static char *
lb_tag (const node *v, const char *encoded, const char *key, const char *read)
{
    const char *value = encoded ? lb_prop (v, encoded) : NULL;
    if (value)
        return lb_plain (value);
    if ((value = lb_prop (v, key)))
        return lb_copy (value);
    return v->told ? NULL : lb_copy (read);
}

static char *
lb_lines (const node *v, int roots)
{
    size_t n = 1;
    for (size_t i = 0; i < v->nmounts; i++)
        n += strlen (v->mounts[i].dir) + (v->mounts[i].root ? strlen (v->mounts[i].root) : 0) + 1;
    char *out = xmalloc (n), *to = out;
    *to = 0;
    for (size_t i = 0; i < v->nmounts; i++) {
        const char *line = roots ? v->mounts[i].root : v->mounts[i].dir;
        if (line)
            to += sprintf (to, "%s%s", to > out ? "\n" : "", line);
    }
    return out;
}

static const char *
lb_part_type (const char *code)
{
    static const struct { const char *code, *name; } names[] = {
        { "0fc63daf-8483-4772-8e79-3d69d8477de4", "Linux filesystem" },
        { "c12a7328-f81f-11d2-ba4b-00a0c93ec93b", "EFI System" },
        { "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f", "Linux swap" },
        { "21686148-6449-6e6f-744e-656564454649", "BIOS boot" },
        { "a19d880f-05fc-4d3b-a006-743f0f84911e", "Linux RAID" },
        { "e6d6d379-f507-44c2-a23c-238f2a3df928", "Linux LVM" },
        { "933ac7e1-2eb4-4f13-b844-0e14e2aef915", "Linux home" },
        { "3b8f8425-20e0-4f3b-907f-1a25a76f98e8", "Linux server data" },
        { "bc13c2ff-59e6-4262-a352-b275fd6f7172", "Linux extended boot" },
        { "4f68bce3-e8cd-4db1-96e7-fbcaf984b709", "Linux root (x86-64)" },
        { "44479540-f297-41b2-9af7-d131d5f0458a", "Linux root (x86)" },
        { "b921b045-1df0-41c3-af44-4c6f280d3fae", "Linux root (ARM-64)" },
        { "e3c9e316-0b5c-4db8-817d-f92df00215ae", "Microsoft reserved" },
        { "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7", "Microsoft basic data" },
        { "de94bba4-06d1-4d40-a16a-bfd50179d6ac", "Windows recovery environment" },
        { "0x5", "Extended" }, { "0x7", "HPFS/NTFS/exFAT" }, { "0xb", "W95 FAT32" },
        { "0xc", "W95 FAT32 (LBA)" }, { "0xe", "W95 FAT16 (LBA)" }, { "0xf", "W95 Ext'd (LBA)" },
        { "0x82", "Linux swap / Solaris" }, { "0x83", "Linux" }, { "0x8e", "Linux LVM" },
        { "0xef", "EFI (FAT-12/16/32)" }, { "0xfd", "Linux raid autodetect" }, { "0xee", "GPT" },
    };
    for (size_t i = 0; code && i < sizeof names / sizeof *names; i++)
        if (!strcasecmp (names[i].code, code))
            return names[i].name;
    return NULL;
}

/* The cell of COLUMN for V, which is shown below UP; NULL when empty. */
static char *
lb_value (node *v, node *up, int column)
{
    char path[BLB_PATH_MAX], text[64], *s;
    const char *p;
    struct stat st;
    lb_look (v);
    switch (column) {
    case LB_NAME:
    case LB_PATH:
        snprintf (path, sizeof path, "%s%s", column == LB_NAME && !lb.paths ? "" : v->dm ? "/dev/mapper/" : "/dev/",
                  v->dm ? v->dm : v->d.name);
        return savestring (path);
    case LB_KNAME:
    case LB_PKNAME:
        if (column == LB_PKNAME && !(v = up))
            return NULL;
        snprintf (path, sizeof path, "%s%s", lb.paths ? "/dev/" : "", v->d.name);
        return savestring (path);
    case LB_MAJMIN:
        if (!v->numbered)
            return savestring ("?");
        snprintf (text, sizeof text, lb.out.mode == TT_TABLE ? "%3u:%-3u" : "%u:%u", v->maj, v->min);
        return savestring (text);
    case LB_MAJ:
    case LB_MIN:
        snprintf (text, sizeof text, "%u", column == LB_MAJ ? v->maj : v->min);
        return savestring (text);
    case LB_SIZE: return lb_amount (v->size);
    case LB_TYPE: return lb_copy (v->disk ? "part" : v->d.type);
    case LB_OWNER:
    case LB_GROUP:
    case LB_MODE:
        if (blb_root)
            return lb_copy (lb_prop (v, column == LB_OWNER ? "OWNER" : column == LB_GROUP ? "GROUP" : "MODE"));
        snprintf (path, sizeof path, "%s/%s", blb_dev_root (), v->d.name);
        if (stat (path, &st))
            return NULL;
        if (column == LB_MODE) {
            bos_file_mode_string (st.st_mode, text);
            return savestring (text);
        }
        if (column == LB_OWNER) {
            struct passwd *pw = getpwuid (st.st_uid);
            return pw ? savestring (pw->pw_name) : NULL;
        }
        struct group *gr = getgrgid (st.st_gid);
        return gr ? savestring (gr->gr_name) : NULL;
    case LB_FSTYPE: return lb_tag (v, NULL, "ID_FS_TYPE", v->d.fstype);
    case LB_FSVER: return lb_tag (v, NULL, "ID_FS_VERSION", v->d.fsver);
    case LB_LABEL: return lb_tag (v, "ID_FS_LABEL_ENC", "ID_FS_LABEL", v->d.label);
    case LB_UUID: return lb_tag (v, "ID_FS_UUID_ENC", blb_root ? "-" : "ID_FS_UUID", v->d.uuid);
    case LB_PARTLABEL: return lb_tag (v, "ID_PART_ENTRY_NAME", "-", v->d.partlabel);
    case LB_PARTUUID: return lb_tag (v, NULL, "ID_PART_ENTRY_UUID", v->d.partuuid);
    case LB_PARTTYPE: return lb_copy (lb_prop (v, "ID_PART_ENTRY_TYPE"));
    case LB_PARTFLAGS: return lb_copy (lb_prop (v, "ID_PART_ENTRY_FLAGS"));
    case LB_PARTTYPENAME: return blb_root ? NULL : lb_copy (lb_part_type (lb_prop (v, "ID_PART_ENTRY_TYPE")));
    case LB_PTTYPE: return lb_copy (lb_prop (v, "ID_PART_TABLE_TYPE"));
    case LB_PTUUID: return lb_copy (lb_prop (v, "ID_PART_TABLE_UUID"));
    case LB_PARTN:
        if (!(s = lb_copy (lb_prop (v, "ID_PART_ENTRY_NUMBER"))) && !blb_root)
            s = lb_file (v, "partition");
        return s;
    case LB_WWN: return (p = lb_prop (v, "ID_WWN_WITH_EXTENSION")) || (p = lb_prop (v, "ID_WWN")) ? lb_copy (p) : NULL;
    case LB_IDLINK: return lb_copy (lb_prop (v, "by-id"));
    case LB_ID:
        p = lb_prop (v, "by-id");
        return p && strchr (p, '-') ? lb_copy (strchr (p, '-') + 1) : lb_copy (p);
    case LB_MODEL: return lb_identity (v, "ID_MODEL_ENC", "ID_MODEL", NULL, "device/model");
    case LB_SERIAL:
        if (!v->disk && (p = lb_prop (v, "ID_SCSI_SERIAL")))
            return lb_copy (p);
        return lb_identity (v, NULL, "ID_SERIAL_SHORT", "ID_SERIAL", "device/serial");
    case LB_VENDOR: return v->disk ? NULL : (s = lb_file (v, "device/vendor")) && strncmp (s, "0x", 2) ? s : NULL;
    case LB_REV:
        if (v->disk)
            return NULL;
        return (s = lb_file (v, "device/rev")) ? s : lb_file (v, "device/firmware_rev");
    case LB_STATE:
        if (v->disk)
            return NULL;
        if (v->dm && (s = lb_file (v, "dm/suspended"))) {
            int off = atoi (s);
            free (s);
            return savestring (off ? "suspended" : "running");
        }
        return lb_file (v, "device/state");
    case LB_HCTL: {
        ssize_t n = v->disk ? -1 : readlink (lb_dir_of (v, "device", path), text, 0);
        char to[BLB_PATH_MAX];
        int a, b, c, d;
        if (v->disk || (n = readlink (path, to, sizeof to - 1)) <= 0)
            return NULL;
        to[n] = 0;
        s = strrchr (to, '/') ? strrchr (to, '/') + 1 : to;
        return sscanf (s, "%d:%d:%d:%d", &a, &b, &c, &d) == 4 ? savestring (s) : NULL;
    }
    case LB_TRAN: return lb_transport (v);
    case LB_SUBSYS: return lb_subsystems (v, ':');
    case LB_HOTPLUG: return savestring (lb_hotplug (v) ? "1" : "0");
    case LB_RM: return (s = lb_disk_file (v, "removable")) ? s : savestring ("0");
    case LB_RO: return (s = lb_file (v, "ro")) ? s : savestring ("0");
    case LB_ROTA: return lb_disk_file (v, "queue/rotational");
    case LB_RAND: return lb_disk_file (v, "queue/add_random");
    case LB_DAX: return lb_disk_file (v, "queue/dax");
    case LB_ALIGN: return lb_file (v, "alignment_offset");
    case LB_DALN: return (s = lb_file (v, "discard_alignment")) ? s : savestring ("0");
    case LB_DZERO: return (s = lb_disk_file (v, "queue/discard_zeroes_data")) ? s : savestring ("0");
    case LB_DGRAN: return lb_file_amount (v, "queue/discard_granularity", 1);
    case LB_DMAX: return lb_file_amount (v, "queue/discard_max_bytes", 1);
    case LB_WSAME: return (s = lb_file_amount (v, "queue/write_same_max_bytes", 1)) ? s : savestring ("0");
    case LB_DISKSEQ: return lb_disk_file (v, "diskseq");
    case LB_LOGSEC: return lb_disk_file (v, "queue/logical_block_size");
    case LB_PHYSEC: return lb_disk_file (v, "queue/physical_block_size");
    case LB_MINIO: return lb_disk_file (v, "queue/minimum_io_size");
    case LB_OPTIO: return lb_disk_file (v, "queue/optimal_io_size");
    case LB_RA: return lb_disk_file (v, "queue/read_ahead_kb");
    case LB_RQSIZE: return lb_disk_file (v, "queue/nr_requests");
    case LB_START: return lb_file (v, "start");
    case LB_SCHED:
        if ((s = lb_disk_file (v, "queue/scheduler")) && (p = strchr (s, '['))) {
            size_t n = strcspn (p + 1, "]");
            memmove (s, p + 1, n);
            s[n] = 0;
        }
        return s;
    case LB_MQ: {
        const node *w = v->disk ? v->disk : v;
        DIR *dir = opendir (lb_dir_of (w, "mq", path));
        struct dirent *e;
        unsigned n = 0;
        while (dir && (e = readdir (dir)))
            n += isdigit ((unsigned char) e->d_name[0]) != 0;
        if (dir)
            closedir (dir);
        snprintf (text, sizeof text, n ? "%3u" : "%u", n ? n : 1);
        return savestring (text);
    }
    case LB_ZONED: return lb_disk_file (v, "queue/zoned");
    case LB_ZSZ: return lb_file_amount (v, "queue/chunk_sectors", 512);
    case LB_ZWGRAN: return lb_file_amount (v, "queue/zone_write_granularity", 1);
    case LB_ZAPP: return lb_file_amount (v, "queue/zone_append_max_bytes", 1);
    case LB_ZNR: return lb_disk_file (v, "queue/nr_zones");
    case LB_ZOMAX: return (s = lb_disk_file (v, "queue/max_open_zones")) ? s : savestring ("0");
    case LB_ZAMAX: return (s = lb_disk_file (v, "queue/max_active_zones")) ? s : savestring ("0");
    case LB_TARGET: return v->nmounts ? savestring (lb_main_mount (v)->dir) : NULL;
    case LB_TARGETS: return lb_lines (v, 0);
    case LB_FSROOTS: return lb_lines (v, 1);
    case LB_FSSIZE: return lb_usage (v) ? lb_amount ((unsigned long long) v->fs.f_frsize * v->fs.f_blocks) : NULL;
    case LB_FSAVAIL: return lb_usage (v) ? lb_amount ((unsigned long long) v->fs.f_frsize * v->fs.f_bavail) : NULL;
    case LB_FSUSED:
        return lb_usage (v) ? lb_amount ((unsigned long long) v->fs.f_frsize * (v->fs.f_blocks - v->fs.f_bfree)) : NULL;
    case LB_FSUSE:
        if (!lb_usage (v) || !v->fs.f_blocks)
            return lb_usage (v) ? savestring ("-") : NULL;
        snprintf (text, sizeof text, "%.0f%%", (double) (v->fs.f_blocks - v->fs.f_bfree) / v->fs.f_blocks * 100);
        return savestring (text);
    }
    return NULL;
}

/* The number behind a cell, for sorting, filters and counters. */
static double
lb_number (node *v, node *up, int column)
{
    int bytes = lb.bytes;
    lb.bytes = 1;
    char *text = lb_value (v, up, column);
    lb.bytes = bytes;
    double number = column == LB_MAJMIN ? (double) makedev (v->maj, v->min) : text ? strtod (text, NULL) : 0;
    free (text);
    return number;
}

static int
lb_column (const char *name, size_t n)
{
    for (int i = 0; i < LB_COUNT; i++)
        if (!strncasecmp (lb_columns[i].name, name, n) && !lb_columns[i].name[n])
            return i;
    return -1;
}

/* ---- which rows, in which order ---- */

struct shown { node *v, *up; };

static int
lb_filter_column (const char *name)
{
    int c = lb_column (name, strlen (name));
    if (c < 0)
        lb_say ("unknown column: %s", name);
    return c;
}

static const char *
lb_filter_value (void *row, int column, int *is_number)
{
    struct shown *r = row;
    int bytes = lb.bytes;
    char kind = lb_columns[column].kind, **slot = &r->v->text[column % (TT_COLUMNS * 2)];
    *is_number = kind == 'n' || kind == 'z' || kind == 'b';
    lb.bytes |= kind == 'z';
    free (*slot);
    *slot = lb_value (r->v, r->up, column);
    lb.bytes = bytes;
    return *slot && **slot ? *slot : NULL;
}

static int
lb_sort_value (node *x, node *y)
{
    int c = lb.sort - 1, order;
    if (strchr ("nzb", lb_columns[c].kind) || c == LB_MAJMIN || c == LB_MAJ || c == LB_MIN) {
        double p = lb_number (x, NULL, c), q = lb_number (y, NULL, c);
        order = (p > q) - (p < q);
    } else {
        char *p = lb_value (x, x->nups ? x->ups[0] : NULL, c), *q = lb_value (y, y->nups ? y->ups[0] : NULL, c);
        order = p && q ? strcoll (p, q) : (p != NULL) - (q != NULL);
        free (p);
        free (q);
    }
    return order;
}

static int
lb_sort_order (const void *a, const void *b)
{
    node *x = *(node *const *) a, *y = *(node *const *) b;
    int order = lb_sort_value (x, y);
    return order ? order : (x->order > y->order) - (x->order < y->order);
}

static int
lb_wanted (const node *v, const node *up)
{
    /* A device with an unwanted number is shown all the same below those
       that come after it in the folder of devices, as Debian does. */
    int asked = 0, many = up && v->turn && v->turn < up->met;
    for (size_t i = 0; i < lb.ninclude; i++)
        asked |= (long) v->maj == lb.include[i];
    if (lb.ninclude && !asked && !many)
        return 0;
    for (size_t i = 0; i < lb.nexclude && !many; i++)
        if ((long) v->maj == lb.exclude[i])
            return 0;
    if (lb.noempty && !lb.everything && !v->size)
        return 0;
    if (!lb.everything && !v->size && v->maj == 7)
        return 0;
    if (lb.scsi || lb.nvme || lb.virtio) {
        char *bus = lb_subsystems (v, ':');
        int yes = (lb.scsi && lb_has_word (bus, "scsi") && !v->disk)
                  || (lb.nvme && lb_has_word (bus, "nvme")) || (lb.virtio && lb_has_word (bus, "virtio"));
        free (bus);
        return yes;
    }
    return 1;
}

/* Meet the devices in the order of the folders. */
static void
lb_meet (node *v, node *up)
{
    node **next = lb.inverse ? v->ups : v->kids;
    size_t n = lb.inverse ? v->nups : v->nkids;
    if (v->met || !lb_wanted (v, up))
        return;
    v->met = ++lb.clock;
    for (size_t i = 0; i < n; i++)
        lb_meet (next[i], v);
}

static void
lb_count_row (struct shown *r)
{
    for (size_t i = 0; i < lb.ncounters; i++) {
        struct counter *c = &lb.counters[i];
        if (c->filtered && tf_test (&c->filter, r) <= 0)
            continue;
        double number = c->column < 0 ? 1 : lb_number (r->v, r->up, c->column);
        if (!c->n || number < c->least)
            c->least = number;
        if (!c->n || number > c->most)
            c->most = number;
        c->sum += number;
        c->n++;
    }
}

static int
lb_row (node *v, node *up, int parent)
{
    struct shown r = { v, up ? up : lb.inverse && v->nups ? v->ups[0] : NULL };
    up = r.up;
    if (lb.filtered && tf_test (&lb.filter, &r) <= 0)
        return -1;
    int row = tt_add (&lb.out, lb.flat && !(lb.sort && lb.inverse) ? -1 : parent);
    for (int i = 0; i < lb.columns && row >= 0; i++) {
        char *cell = lb_value (v, up, lb.column[i]);
        if (lb.out.mode == TT_JSON && lb_columns[lb.column[i]].kind == 'b') {
            int yes = cell && *cell && strcmp (cell, "0");
            free (cell);
            cell = savestring (yes ? "true" : "false");
        }
        lb.out.row[row].cell[i] = cell;
    }
    if (row >= 0) {
        lb.shown = xrealloc (lb.shown, (size_t) (row + 1) * sizeof *lb.shown);
        lb.shown[row] = v;
    }
    return row;
}

static void
lb_walk (node *v, node *up, int parent, int depth)
{
    if (depth > 64 || !lb_wanted (v, up))
        return;
    if (v->dropped)
        return;
    int row = lb_row (v, up, parent);
    node **next = lb.inverse ? v->ups : v->kids;
    size_t n = lb.inverse ? v->nups : v->nkids;
    for (size_t i = 0; i < n && (lb.inverse || !lb.nodeps); i++)
        lb_walk (next[i], v, row, depth + 1);
}

/* For a list the devices come one after another, not below each other. */
static void
lb_gather (node *v, node *up, struct shown *rows, size_t *n, int depth)
{
    if (depth > 64 || v->done || !lb_wanted (v, up))
        return;
    v->done = 1;
    rows[*n].v = v;
    rows[(*n)++].up = up;
    node **next = lb.inverse ? v->ups : v->kids;
    size_t more = lb.inverse ? v->nups : v->nkids;
    for (size_t i = 0; i < more && (lb.inverse || !lb.nodeps); i++)
        lb_gather (next[i], v, rows, n, depth + 1);
}

static int
lb_shown_order (const void *a, const void *b)
{
    const struct shown *x = a, *y = b;
    return lb.sort ? lb_sort_order (&x->v, &y->v) : lb_by_number (&x->v, &y->v);
}

/* Sort the rows that are below no other one, each with those below it. */
static void
lb_sort_tops (struct tt *t)
{
    size_t n = (size_t) t->nrows, tops = 0, put = 0;
    struct tt_row *row = xmalloc ((n + 1) * sizeof *row);
    size_t *top = xmalloc ((n + 1) * sizeof *top);
    int *now = xmalloc ((n + 1) * sizeof *now);
    for (size_t i = 0; i < n; i++) {
        size_t k = tops;
        if (t->row[i].parent >= 0)
            continue;
        for (; k > 0; k--) {
            node *x = lb.shown[top[k - 1]], *y = lb.shown[i];
            if ((lb.sort ? lb_sort_value (x, y) : lb_by_number (&x, &y)) <= 0)
                break;
            top[k] = top[k - 1];
        }
        top[k] = i;
        tops++;
    }
    for (size_t k = 0; k < tops; k++)
        for (size_t i = top[k]; i < n && (i == top[k] || t->row[i].parent >= 0); i++) {
            now[i] = (int) put;
            row[put] = t->row[i];
            if (row[put].parent >= 0)
                row[put].parent = now[row[put].parent];
            put++;
        }
    if (n)
        memcpy (t->row, row, n * sizeof *row);
    free (row);
    free (top);
    free (now);
}

/* ---- the command ---- */

static int
lb_numbers (const char *list, long *to, size_t *n)
{
    for (const char *p = list;;) {
        char *end;
        errno = 0;
        long v = strtol (p, &end, 10);
        if (end == p || (*end && *end != ',') || errno || v < 0 || *n == 256) {
            lb_say ("failed to parse list '%s'", list);
            return -1;
        }
        to[(*n)++] = v;
        if (!*end || !end[1])           /* a comma may end the list */
            return 0;
        p = end + 1;
    }
}

static void
lb_use (int column)
{
    for (int i = 0; i < lb.columns; i++)
        if (lb.column[i] == column)
            return;
    if (lb.columns < TT_COLUMNS)
        lb.column[lb.columns++] = column;
}

static int
lb_set_columns (const char *list)
{
    if (*list == '+')
        list++;
    else
        lb.columns = 0;
    if (!*list)
        return -1;
    for (;;) {
        size_t n = strcspn (list, ",");
        int c = n ? lb_column (list, n) : -1;
        if (c < 0 || lb.columns == TT_COLUMNS) {
            lb_say ("unknown column: %.*s", n ? (int) n : (int) strlen (list), list);
            return -1;
        }
        lb.column[lb.columns++] = c;
        if (!list[n])
            return 0;
        list += n + 1;
    }
}

static int
lb_new_counter (const char *text)
{
    static const char *const kinds[] = { "count", "sum", "max", "min" };
    size_t n = strcspn (text, ":");
    struct counter *c;
    lb.counters = xrealloc (lb.counters, (lb.ncounters + 1) * sizeof *lb.counters);
    c = &lb.counters[lb.ncounters];
    memset (c, 0, sizeof *c);
    c->name = xmalloc (n + 1);
    memcpy (c->name, text, n);
    c->name[n] = 0;
    c->column = -1;
    if (text[n]) {
        text += n + 1;
        n = strcspn (text, ":");
        if ((c->column = lb_column (text, n)) < 0) {
            lb_say ("unknown column: %.*s", (int) n, text);
            lb_say ("failed to initialize filter");
            return -1;
        }
        c->how = CT_COUNT;
        if (text[n]) {
            text += n + 1;
            while (c->how < 4 && strcmp (kinds[c->how], text))
                c->how++;
            if (c->how == 4) {
                lb_say ("unsupported counter type: %s", text);
                return -1;
            }
        }
    }
    lb.ncounters++;
    return 0;
}

static int
lb_new_filter (struct tf *f, const char *text)
{
    memset (f, 0, sizeof *f);
    f->column = lb_filter_column;
    f->value = lb_filter_value;
    if (tf_parse (f, text) < 0) {
        if (f->wrong[0])
            lb_say ("failed to parse \"%s\": %s", text, f->wrong);
        else
            lb_say ("failed to initialize filter");
        return -1;
    }
    return 0;
}

static int
lb_list_columns (int json, int raw)
{
    struct tt t = { .title = "lsblk-columns", .ncols = 3, .no_heads = 1,
                    .mode = json ? TT_JSON : raw ? TT_RAW : TT_TABLE };
    static const char *const heads[] = { "HOLDER", "TYPE", "DESCRIPTION" };
    for (int i = 0; i < 3; i++) {
        t.col[i].name = heads[i];
        t.col[i].flags = i ? 0 : TT_RIGHT;
    }
    for (int i = 0; i < LB_COUNT; i++) {
        int r = tt_add (&t, -1);
        const char *kind = strchr ("n", lb_columns[i].kind) ? "integer" : lb_columns[i].kind == 'b' ? "boolean"
                           : lb_columns[i].kind == 'z' ? "string|number" : "string";
        char type[24];
        if (r < 0)
            break;
        snprintf (type, sizeof type, json ? "%s" : "<%s>", kind);
        t.row[r].cell[0] = savestring (lb_columns[i].name);
        t.row[r].cell[1] = savestring (type);
        t.row[r].cell[2] = savestring (lb_columns[i].help);
    }
    tt_print (&t);
    tt_free (&t);
    return EXECUTION_SUCCESS;
}

static int
lb_try (void)
{
    fprintf (stderr, "Try '%s --help' for more information.\n", bos_shim_prog_name ("lsblk"));
    return EXECUTION_FAILURE;
}

static int
lb_operand (const char *name)
{
    struct stat st;
    const char *own = getenv ("BASHLSBLK_DEV_ROOT"), *last = strrchr (name, '/');
    int block = !stat (name, &st) && S_ISBLK (st.st_mode);
    last = last ? last + 1 : name;
    for (size_t i = 0; i < lb.n; i++) {
        node *v = lb.all[i];
        if (block ? v->numbered && v->maj == major (st.st_rdev) && v->min == minor (st.st_rdev)
                  : own && *own && (!strcmp (v->d.name, last) || (v->dm && !strcmp (v->dm, last))))
            return (int) i;
    }
    return -1;
}

static int
lb_is_below (const node *low, const node *v)
{
    for (size_t i = 0; i < v->nups; i++)
        if (v->ups[i] == low || lb_is_below (low, v->ups[i]))
            return 1;
    return 0;
}

/* Of devices with the same value in the column of --dedup the first stays,
   and those that are built on it. */
static void
lb_drop_doubles (void)
{
    char **value = xmalloc ((lb.n + 1) * sizeof *value);
    for (size_t i = 0; i < lb.n; i++) {
        node *v = lb.all[i];
        value[i] = !v->nups && !lb_wanted (v, NULL) ? NULL
                   : lb_value (v, v->nups ? v->ups[0] : NULL, lb.dedup - 1);
        for (size_t k = 0; value[i] && k < i && !v->dropped; k++)
            if (value[k] && !lb.all[k]->dropped && !strcmp (value[k], value[i]) && !lb_is_below (lb.all[k], v)
                && !(v->disk && v->disk == lb.all[k]->disk))
                v->dropped = v->done = 1;
    }
}

static const struct bos_longopt lb_options[] = {
    { "all", BOS_NO_ARG, 'a' }, { "bytes", BOS_NO_ARG, 'b' }, { "nodeps", BOS_NO_ARG, 'd' },
    { "discard", BOS_NO_ARG, 'D' }, { "dedup", BOS_REQ_ARG, 'E' }, { "zoned", BOS_NO_ARG, 'z' },
    { "help", BOS_NO_ARG, 'h' }, { "json", BOS_NO_ARG, 'J' }, { "output", BOS_REQ_ARG, 'o' },
    { "output-all", BOS_NO_ARG, 'O' }, { "filter", BOS_REQ_ARG, 'Q' }, { "merge", BOS_NO_ARG, 'M' },
    { "perms", BOS_NO_ARG, 'm' }, { "noempty", BOS_NO_ARG, 'A' }, { "noheadings", BOS_NO_ARG, 'n' }, { "list", BOS_NO_ARG, 'l' },
    { "ascii", BOS_NO_ARG, 'i' }, { "raw", BOS_NO_ARG, 'r' }, { "inverse", BOS_NO_ARG, 's' },
    { "fs", BOS_NO_ARG, 'f' }, { "exclude", BOS_REQ_ARG, 'e' }, { "include", BOS_REQ_ARG, 'I' },
    { "topology", BOS_NO_ARG, 't' }, { "paths", BOS_NO_ARG, 'p' }, { "pairs", BOS_NO_ARG, 'P' },
    { "scsi", BOS_NO_ARG, 'S' }, { "nvme", BOS_NO_ARG, 'N' }, { "virtio", BOS_NO_ARG, 'v' },
    { "sort", BOS_REQ_ARG, 'x' }, { "shell", BOS_NO_ARG, 'y' }, { "tree", BOS_OPT_ARG, 'T' },
    { "version", BOS_NO_ARG, 'V' }, { "width", BOS_REQ_ARG, 'w' }, { "list-columns", BOS_NO_ARG, 'H' },
    { "sysroot", BOS_REQ_ARG, BOS_OPT_FIRST },
    { "highlight", BOS_REQ_ARG, BOS_OPT_FIRST + 1 }, { "ct", BOS_REQ_ARG, BOS_OPT_FIRST + 2 },
    { "ct-filter", BOS_REQ_ARG, BOS_OPT_FIRST + 3 }, { "properties-by", BOS_REQ_ARG, BOS_OPT_FIRST + 4 },
    { NULL, 0, 0 }
};

/* Options that cannot be together; 0 when one of them came before C. */
static int
lb_alone (int c)
{
    static const struct { const char *letters, *names; } sets[] = {
        { "DOo", "--discard --output-all --output" }, { "IS", "--include --scsi" }, { "Ie", "--include --exclude" },
        { "JPr", "--json --pairs --raw" }, { "Oftm", "" }, { "PTlr", "--pairs --tree --list --raw" }, { "Oo", "--output-all --output" },
    };
    static char first[sizeof sets / sizeof *sets];
    if (!c)
        memset (first, 0, sizeof first);
    for (size_t i = 0; c && c < 128 && i < sizeof sets / sizeof *sets; i++) {
        if (!*sets[i].names || i == 0 || i == 1 || !strchr (sets[i].letters, c))
            continue;
        if (first[i] && first[i] != c) {
            lb_say ("mutually exclusive arguments: %s", sets[i].names);
            return 0;
        }
        first[i] = (char) c;
    }
    return 1;
}

static int
lb_main (int argc, char **argv)
{
    static const int usual[] = { LB_NAME, LB_MAJMIN, LB_RM, LB_SIZE, LB_RO, LB_TYPE, LB_TARGETS, -1 };
    static const struct { char option; int columns[13]; } sets[] = {
        { 'D', { LB_NAME, LB_DALN, LB_DGRAN, LB_DMAX, LB_DZERO, -1 } },
        { 'z', { LB_NAME, LB_ZONED, LB_ZSZ, LB_ZNR, LB_ZAMAX, LB_ZOMAX, LB_ZAPP, LB_ZWGRAN, -1 } },
        { 'f', { LB_NAME, LB_FSTYPE, LB_FSVER, LB_LABEL, LB_UUID, LB_FSAVAIL, LB_FSUSE, LB_TARGETS, -1 } },
        { 'm', { LB_NAME, LB_SIZE, LB_OWNER, LB_GROUP, LB_MODE, -1 } },
        { 't', { LB_NAME, LB_ALIGN, LB_MINIO, LB_OPTIO, LB_PHYSEC, LB_LOGSEC, LB_ROTA, LB_SCHED, LB_RQSIZE, LB_RA, LB_WSAME, -1 } },
        { 'S', { LB_NAME, LB_HCTL, LB_TYPE, LB_VENDOR, LB_MODEL, LB_REV, LB_SERIAL, LB_TRAN, -1 } },
        { 'N', { LB_NAME, LB_TYPE, LB_MODEL, LB_SERIAL, LB_REV, LB_TRAN, LB_RQSIZE, LB_MQ, -1 } },
        { 'v', { LB_NAME, LB_TYPE, LB_TRAN, LB_SIZE, LB_RQSIZE, LB_MQ, -1 } },
    };
    WORD_LIST *list = NULL;
    const char *output = NULL, *filter = NULL, *sort = NULL, *dedup = NULL, *next_filter = NULL;
    int c, columns = 0, ascii = 0, all_columns = 0, failed = 0;
    long width = -1;
    char *end;
    for (int i = argc; --i > 0; )
        list = make_word_list (make_word (argv[i]), list);
    memset (&lb, 0, sizeof lb);
    lb_alone (0);
    bos_getopt g;
    bos_getopt_init (&g, bos_shim_prog_name ("lsblk"), "AabdDzE:e:fHhI:iJlMmNnOo:PpQ:rSsT::tVvw:x:y", lb_options, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c == BOS_OPT_ERROR || !lb_alone (c))
            return EXECUTION_FAILURE;
        for (size_t i = 0; i < sizeof sets / sizeof *sets; i++)
            for (const int *p = sets[i].columns; c == sets[i].option && *p >= 0; p++)
                lb_use (*p);
        switch (c) {
        case 'A': lb.noempty = 1; break;
        case 'a': lb.everything = 1; break;
        case 'b': lb.bytes = 1; break;
        case 'd': lb.nodeps = 1; break;
        case 'E': dedup = g.optarg; break;
        case 'e':
            if (lb_numbers (g.optarg, lb.exclude, &lb.nexclude) < 0)
                return EXECUTION_FAILURE;
            break;
        case 'I':
            if (lb_numbers (g.optarg, lb.include, &lb.ninclude) < 0)
                return EXECUTION_FAILURE;
            break;
        case 'H': columns = 1; break;
        case 'h': bos_gnu_help ("lsblk"); return EXECUTION_SUCCESS;
        case 'V': puts ("lsblk from util-linux 2.41.5"); return EXECUTION_SUCCESS;
        case 'i': ascii = 1; break;
        case 'J': lb.out.mode = TT_JSON; break;
        case 'P': lb.out.mode = TT_PAIRS; break;
        case 'r': lb.out.mode = TT_RAW; break;
        case 'l': lb.list = 1; break;
        case 'M': lb.merge = 1; break;
        case 'n': lb.out.no_heads = 1; break;
        case 'O': all_columns = 1; break;
        case 'o': output = g.optarg; break;
        case 'p': lb.paths = 1; break;
        case 'Q': filter = g.optarg; break;
        case 'S': lb.scsi = lb.nodeps = lb.list = 1; break;
        case 'N': lb.nvme = lb.nodeps = lb.list = 1; break;
        case 'v': lb.virtio = lb.nodeps = lb.list = 1; break;
        case 's': lb.inverse = 1; break;
        case 'T': lb.tree = 1; lb.tree_column = g.optarg; break;
        case 'x': sort = g.optarg; break;
        case 'y': lb.out.shell_names = 1; break;
        case 'w':
            errno = 0;
            width = strtol (g.optarg, &end, 10);
            if (end == g.optarg || *end || errno || width < 0 || width > 0xffffffffL) {
                if (end != g.optarg && !*end)
                    lb_say ("invalid output width number argument: '%s': %s", g.optarg, strerror (ERANGE));
                else
                    lb_say ("invalid output width number argument: '%s'", g.optarg);
                return EXECUTION_FAILURE;
            }
            break;
        case BOS_OPT_FIRST: blb_root = strcmp (g.optarg, "/") ? g.optarg : NULL; break;
        case BOS_OPT_FIRST + 1: {
            struct tf unused;           /* colours are not used */
            if (lb_new_filter (&unused, g.optarg) < 0)
                return EXECUTION_FAILURE;
            break;
        }
        case BOS_OPT_FIRST + 2:
            if (lb_new_counter (g.optarg) < 0)
                return EXECUTION_FAILURE;
            if (next_filter) {
                struct counter *last = &lb.counters[lb.ncounters - 1];
                if (lb_new_filter (&last->filter, next_filter) < 0)
                    return EXECUTION_FAILURE;
                last->filtered = 1;
            }
            break;
        case BOS_OPT_FIRST + 3: {
            struct tf unused;
            next_filter = *g.optarg ? g.optarg : NULL;
            if (next_filter && lb_new_filter (&unused, next_filter) < 0)
                return EXECUTION_FAILURE;
            break;
        }
        case BOS_OPT_FIRST + 4: {
            char *words = savestring (g.optarg);
            lb.no_udev = lb.no_probe = 1;
            for (char *save = NULL, *w = strtok_r (words, ",", &save); w; w = strtok_r (NULL, ",", &save))
                if (!strcmp (w, "udev"))
                    lb.no_udev = 0;
                else if (!strcmp (w, "blkid"))
                    lb.no_probe = 0;
                else if (strcmp (w, "file") && strcmp (w, "none")) {
                    lb_say ("unknown properties probing method: %s", w);
                    return lb_try ();
                }
            break;
        }
        }
    }
    if (columns)
        return lb_list_columns (lb.out.mode == TT_JSON, lb.out.mode == TT_RAW);
    if (all_columns)
        for (lb.columns = 0; lb.columns < LB_COUNT && lb.columns < TT_COLUMNS; lb.columns++)
            lb.column[lb.columns] = lb.columns;
    if (!lb.columns)
        for (const int *p = usual; *p >= 0; p++)
            lb_use (*p);
    if (output && lb_set_columns (output) < 0)
        return EXECUTION_FAILURE;
    for (int k = 0; k < 3; k++) {
        const char *name = k == 0 ? sort : k == 1 ? dedup : lb.tree_column;
        int column = name ? lb_column (name, strlen (name)) : 0;
        if (column < 0) {
            lb_say ("unknown column: %s", name);
            if (k < 2)
                return lb_try ();
            lb.tree_column = NULL;
            lb.tree = 0;
            lb.list = 1;
        }
        if (name && k < 2 && column >= 0)
            *(k ? &lb.dedup : &lb.sort) = column + 1;
    }
    if (filter && *filter) {
        if (lb_new_filter (&lb.filter, filter) < 0)
            return EXECUTION_FAILURE;
        lb.filtered = 1;
    }
    if (!lb.everything && !g.noperands && !lb.nexclude && !lb.ninclude)
        lb.exclude[lb.nexclude++] = 1;          /* RAM disks */

    int at_name = -1;
    struct tt *t = &lb.out;
    int named = 0;
    for (int i = 0; i < lb.columns; i++)
        named |= lb.column[i] == LB_NAME;
    /* -r, -P and -s print every way to a device, a list prints it once. */
    int lines = t->mode == TT_PAIRS || t->mode == TT_RAW;
    int one_by_one = lb.list || filter || lb.sort;
    lb.list = one_by_one && !lb.tree && !lines && !lb.inverse;
    lb.flat = !lines && !lb.list
              && ((!named && !(t->mode == TT_JSON && lb.tree)) || (one_by_one && lb.inverse && !lb.tree));
    if (t->mode == TT_PAIRS || t->mode == TT_RAW)
        lb.tree = 0;
    t->title = "blockdevices";
    t->ascii = ascii || tt_locale_ascii ();
    t->tree = !lb.list && !lb.flat && t->mode != TT_PAIRS && t->mode != TT_RAW;
    t->ncols = lb.columns;
    t->screen = width >= 0 ? (size_t) width : tt_screen ();
    for (int i = 0; i < lb.columns; i++) {
        int k = lb.column[i];
        t->col[i].name = lb_columns[k].name;
        t->col[i].hint = lb_columns[k].hint;
        t->col[i].flags = lb_columns[k].flags & ~(unsigned) TT_TREE;
        if (strchr (lb.bytes ? "nbz" : "nb", lb_columns[k].kind))
            t->col[i].flags |= TT_NUMBER;
        if (at_name < 0 && (lb.tree_column ? !strcasecmp (lb.tree_column, lb_columns[k].name) : k == LB_NAME))
            at_name = i;
    }
    if (t->tree && (at_name >= 0 || lb.tree))
        t->col[at_name < 0 ? 0 : at_name].flags = (t->col[at_name < 0 ? 0 : at_name].flags & ~(unsigned) TT_RIGHT) | TT_TREE;
    else if (t->mode != TT_JSON)
        t->tree = 0;

    if (lb_read_devices () < 0)
        return EXECUTION_FAILURE;
    lb_read_mounts ();
    size_t nroots = 0;
    node **roots = xmalloc ((lb.n + g.noperands + 1) * sizeof *roots);
    for (int i = 0; i < g.noperands; i++) {
        int k = lb_operand (g.operands[i]);
        if (k < 0) {
            lb_say ("%s: not a block device", g.operands[i]);
            failed++;
        } else
            roots[nroots++] = lb.all[k];
    }
    for (size_t i = 0; i < lb.n && !g.noperands && !(lb.inverse && blb_root); i++)
        if (!(lb.inverse ? lb.all[i]->nkids : lb.all[i]->nups))
            roots[nroots++] = lb.all[i];
    if (lb.merge)
        for (size_t i = 0; i < lb.n; i++)
            if (lb.all[i]->nups > 1) {
                lb_say ("--merge is not supported for a device on several others");
                return EXECUTION_FAILURE;
            }
    if (lb.dedup)
        lb_drop_doubles ();
    /* Each device once, as they are found. */
    struct shown *rows = xmalloc ((lb.n + 1) * sizeof *rows);
    size_t n = 0;
    if (!lb.sort && nroots)
        qsort (roots, nroots, sizeof *roots, lb_by_number);
    for (size_t i = 0; i < nroots; i++)
        lb_gather (roots[i], NULL, rows, &n, 0);
    for (size_t i = 0; i < n; i++) {
        rows[i].v->order = i;
        if (!lb.filtered || tf_test (&lb.filter, &rows[i]) > 0)
            lb_count_row (&rows[i]);
    }
    if (lb.sort) {
        for (size_t i = 0; i < lb.n; i++) {
            node *v = lb.all[i];
            if (v->nkids)
                qsort (v->kids, v->nkids, sizeof *v->kids, lb_sort_order);
            if (v->nups > 1 && lb.inverse)
                qsort (v->ups, v->nups, sizeof *v->ups, lb_sort_order);
        }
        if (nroots)
            qsort (roots, nroots, sizeof *roots, lb_sort_order);
    }
    if (lb.list) {
        if (n)
            qsort (rows, n, sizeof *rows, lb_shown_order);
        for (size_t i = 0; i < n; i++)
            lb_row (rows[i].v, rows[i].up, -1);
    } else
        for (size_t i = 0; i < nroots; i++)
            if (!i || roots[i] != roots[i - 1])
                lb_walk (roots[i], NULL, -1, 0);
    if (!lb.list && !(lb.flat && (named || (one_by_one && lb.inverse)) && !lb.sort))
        lb_sort_tops (t);
    if (t->nrows || t->mode == TT_JSON)
        tt_print (t);
    if (lb.ncounters) {
        puts ("\nSummary:");
        for (size_t i = 0; i < lb.ncounters; i++) {
            struct counter *k = &lb.counters[i];
            double value = k->how == CT_SUM ? k->sum : k->how == CT_MAX ? k->most : k->how == CT_MIN ? k->least : (double) k->n;
            printf ("%16.0f %s\n", value, k->name);
        }
    }
    return !failed ? EXECUTION_SUCCESS : failed == g.noperands ? 32 : 64;
}

/* In a process of its own: what it allocates goes when that ends. */
static void
lb_apart (int argc, char **argv)
{
    int status = lb_main (argc, argv);
    if (fflush (stdout) || ferror (stdout)) {
        lb_say ("write error: %s", strerror (errno));
        status = EXECUTION_FAILURE;
    }
    fflush (stderr);
    _exit (status);
}

int
lsblk_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, lb_apart);
}

char *lsblk_doc[] = {
    "List block devices.",
    "",
    "Walks /sys/class/block. Each device is followed by its partitions and by",
    "what is built on it, as a tree in the order of the device numbers. DEVICE",
    "limits the list to a device and what is on it.",
    "",
    "Options:",
    "  -o, --output LIST       columns, with commas; +LIST adds to the usual ones",
    "  -O, --output-all        all columns",
    "  -H, --list-columns      show the columns there are",
    "  -f, --fs                columns about file systems",
    "  -m, --perms             columns about owner and permissions",
    "  -t, --topology          columns about sectors and queues",
    "  -D, --discard           columns about discard",
    "  -z, --zoned             columns about zones",
    "  -S, --scsi              only SCSI devices, with columns for them",
    "  -N, --nvme              only NVMe devices, with columns for them",
    "  -v, --virtio            only virtio devices, with columns for them",
    "  -a, --all               empty devices and RAM disks too",
    "  -A, --noempty           no device of size 0",
    "  -d, --nodeps            only the devices themselves",
    "  -s, --inverse           from the top down to the disks",
    "  -e, --exclude LIST      not the devices with these major numbers",
    "  -I, --include LIST      only the devices with these major numbers",
    "  -Q, --filter EXPR       only the devices for which EXPR is true",
    "      --ct NAME[:COLUMN[:FUNC]]  count devices, or give the sum, max or min",
    "      --ct-filter EXPR    which devices the --ct after it count",
    "      --highlight EXPR    is checked; colours are not used",
    "  -x, --sort COLUMN       sort by the column",
    "  -E, --dedup COLUMN      one device for each value of the column",
    "  -M, --merge             is refused where devices lie on several others",
    "  -J, --json              print JSON",
    "  -P, --pairs             print NAME=\"value\"",
    "  -r, --raw               print words that are not aligned",
    "  -l, --list              print a list and not a tree",
    "  -T, --tree[=COLUMN]     print a tree, drawn in the column",
    "  -i, --ascii             draw it with ASCII characters",
    "  -n, --noheadings        no line with the names of the columns",
    "  -b, --bytes             sizes in bytes",
    "  -p, --paths             whole paths of the devices",
    "  -y, --shell             column names that are names for the shell",
    "  -w, --width NUMBER      width of the output",
    "      --sysroot DIR       read DIR/sys, DIR/proc and DIR/dev",
    "      --properties-by LIST  where to look: file, udev, blkid, none",
    "  -V, --version           show the version",
    "  -h, --help              show this help",
    "",
    "Exit codes:",
    "    0    success",
    "    1    wrong option, or the devices cannot be read",
    "    32   none of the devices was found",
    "    64   some of the devices were not found",
    (char *) NULL
};

struct builtin bashlsblk_struct = {
    "bashlsblk", lsblk_builtin, BUILTIN_ENABLED, lsblk_doc, "bashlsblk [OPTION]... [DEVICE]...", 0
};
