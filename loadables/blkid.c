/* bashblkid.c — superblock + partition-table probe (blkid(8) subset).
 *
 *   bashblkid [-o FMT] [-s TAG] [DEV...]
 *   bashblkid -L LABEL                  # find device by label
 *   bashblkid -U UUID                   # find device by UUID
 *
 * Reads the first 128 KiB of each DEV (a regular file or a block
 * device), matches the byte ranges against a curated table of
 * filesystem and partition-table signatures, and prints
 *
 *     DEV: LABEL="x" UUID="y" TYPE="ext4" PTTYPE="gpt"
 *
 * Coverage:
 *   filesystems    ext2 / ext3 / ext4 / xfs / btrfs / f2fs / vfat /
 *                  ntfs / exfat / swap
 *   partition tbl  MBR (with ≥1 sane entry) / GPT (EFI PART)
 *
 * With no DEV the builtin walks /sys/class/block and probes each
 * /dev/NAME that has a corresponding block-special node or fixture file.
 *
 * Output formats (-o FMT):
 *   default   tag=val tag=val …            (mirror blkid(8) default)
 *   value     newline-separated values     (combine with -s TAG)
 *   export    TAG_NAME=VALUE per line      (shell-eval ready)
 *
 * -s TAG     restrict default/value output to the given TAG.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "loadables.h"
#include "utility-signal.h"
#include "shim-prog-name.h"
#include "ext-mounted.h"

#define BBLK_PROBE_LEN (128 * 1024)
#define BBLK_LABEL_MAX 128
#define BBLK_UUID_MAX  40
#define BBLK_TYPE_MAX  16
#define BBLK_PT_MAX    8
#define BBLK_PATH_MAX  1024
#define BBLK_PARTLABEL_MAX 128

typedef struct {
    char label[BBLK_LABEL_MAX];
    char uuid[BBLK_UUID_MAX];
    char type[BBLK_TYPE_MAX];
    char pttype[BBLK_PT_MAX];
    char ptuuid[BBLK_UUID_MAX];
    char partlabel[BBLK_PARTLABEL_MAX];
    char partuuid[BBLK_UUID_MAX];
    char sec_type[BBLK_TYPE_MAX];
    char label_fatboot[BBLK_LABEL_MAX];
    char block_size[16];
} bblk_info;

/* The device or file being probed, for signatures whose data lies beyond
   the probe buffer (a FAT root directory). */
static const char *bblk_cur_path;

/* ---------------- helpers ----------------------------------------- */

static uint16_t
bblk_le16 (const unsigned char *p)
{
    return (uint16_t) p[0] | ((uint16_t) p[1] << 8);
}

static uint32_t
bblk_le32 (const unsigned char *p)
{
    return (uint32_t) p[0]
         | ((uint32_t) p[1] << 8)
         | ((uint32_t) p[2] << 16)
         | ((uint32_t) p[3] << 24);
}

static uint64_t
bblk_le64 (const unsigned char *p)
{
    return (uint64_t) bblk_le32 (p)
         | ((uint64_t) bblk_le32 (p + 4) << 32);
}

static const char *
bblk_sys_block_dir (void)
{
    const char *e = getenv ("BASHBLKID_SYS_BLOCK_DIR");
    return (e && *e) ? e : "/sys/class/block";
}

static const char *
bblk_dev_root (void)
{
    const char *e = getenv ("BASHBLKID_DEV_ROOT");
    return (e && *e) ? e : "/dev";
}

/* Trim trailing whitespace + NULs from a fixed-width string copy. */
static void
bblk_trim (char *s)
{
    size_t n = strlen (s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\0'))
        s[--n] = '\0';
}

/* Copy a fixed-length byte run into a NUL-terminated buffer, stopping
   at the first NUL byte and trimming trailing whitespace. */
static void
bblk_copy_fixed (char *dst, size_t dstlen, const unsigned char *src, size_t n)
{
    size_t i = 0;
    if (n + 1 > dstlen) n = dstlen - 1;
    for (i = 0; i < n; i++) {
        if (src[i] == 0) break;
        dst[i] = (char) src[i];
    }
    dst[i] = '\0';
    bblk_trim (dst);
}

/* Format a 16-byte big-endian UUID as canonical 36-char string. */
static void
bblk_uuid_be (char *out, const unsigned char *u)
{
    snprintf (out, BBLK_UUID_MAX,
              "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

/* Format a 16-byte GUID (GPT-style: first three fields little-endian). */
static void
bblk_uuid_gpt (char *out, const unsigned char *u)
{
    snprintf (out, BBLK_UUID_MAX,
              "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static int
bblk_guid_zero (const unsigned char *u)
{
    for (int i = 0; i < 16; i++)
        if (u[i] != 0)
            return 0;
    return 1;
}

static void
bblk_copy_utf16le_ascii (char *dst, size_t dstlen,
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
    bblk_trim (dst);
}

/* Short FAT-style serial like "AB12-CD34" from 4 little-endian bytes. */
static void
bblk_serial4 (char *out, const unsigned char *u)
{
    snprintf (out, BBLK_UUID_MAX, "%02X%02X-%02X%02X",
              u[3], u[2], u[1], u[0]);
}

/* Short NTFS/exFAT serial — 8 hex chars (4 LE bytes). */
static void
bblk_serial8 (char *out, const unsigned char *u)
{
    snprintf (out, BBLK_UUID_MAX, "%02X%02X%02X%02X%02X%02X%02X%02X",
              u[7], u[6], u[5], u[4], u[3], u[2], u[1], u[0]);
}

/* ---------------- filesystem detectors ---------------------------- */

/* ext2/3/4 superblock starts at byte 1024. Distinguishing features:
   feature_compat (1024+0x5c), feature_incompat (1024+0x60),
   feature_ro_compat (1024+0x64). Features unsupported by ext3 select
   ext4 independently of HAS_JOURNAL: ext4 also supports no journal. */
static int
bblk_match_ext (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 1024 + 0x100) return 0;
    const unsigned char *sb = p + 1024;
    /* s_magic at sb+0x38 */
    if (bblk_le16 (sb + 0x38) != 0xef53) return 0;

    uint32_t compat   = bblk_le32 (sb + 0x5c);
    uint32_t incompat = bblk_le32 (sb + 0x60);
    uint32_t ro_compat = bblk_le32 (sb + 0x64);

    /* ext3 accepts FILETYPE, RECOVER, META_BG and the three original
       read-only-compatible flags; newer features require ext4. */
    const char *t = (incompat & 0x8) ? "jbd" :
        ((incompat & ~0x16u) || (ro_compat & ~0x7u)) ? "ext4" :
        (compat & 0x4) ? "ext3" : "ext2";
    strncpy (out->type, t, BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    if ((strcmp (t, "ext3") == 0 || strcmp (t, "ext4") == 0) &&
        !(incompat & ~0x12u)) {
        strncpy (out->sec_type, "ext2", BBLK_TYPE_MAX - 1);
        out->sec_type[BBLK_TYPE_MAX - 1] = '\0';
    }

    /* uuid at sb+0x68 (16 bytes), label at sb+0x78 (16 bytes). */
    bblk_uuid_be (out->uuid, sb + 0x68);
    bblk_copy_fixed (out->label, BBLK_LABEL_MAX, sb + 0x78, 16);
    uint32_t log_block = bblk_le32 (sb + 0x18);
    if (log_block < 32 - 10)
        snprintf (out->block_size, sizeof out->block_size, "%u", 1024u << log_block);
    return 1;
}

/* xfs: "XFSB" at offset 0; uuid at offset 32 (16 B); label at offset
   108 (12 B). */
static int
bblk_match_xfs (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 128) return 0;
    if (memcmp (p, "XFSB", 4) != 0) return 0;
    strncpy (out->type, "xfs", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    bblk_uuid_be (out->uuid, p + 32);
    bblk_copy_fixed (out->label, BBLK_LABEL_MAX, p + 108, 12);
    return 1;
}

/* btrfs superblock begins at byte 65536. Magic "_BHRfS_M" lives at
   offset 64 inside the SB (i.e. file offset 65536+64). fsid at +32,
   label at +299 (256 bytes). */
static int
bblk_match_btrfs (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 65536 + 0x300) return 0;
    const unsigned char *sb = p + 65536;
    if (memcmp (sb + 64, "_BHRfS_M", 8) != 0) return 0;
    strncpy (out->type, "btrfs", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    bblk_uuid_be (out->uuid, sb + 32);
    bblk_copy_fixed (out->label, BBLK_LABEL_MAX, sb + 299, 256);
    return 1;
}

/* f2fs: little-endian magic 0xF2F52010 at file offset 1024 (+0).
   uuid at sb+108 (16 B). volume_name at sb+124 is UTF-16LE (512 chars);
   we transcribe the ASCII subset and stop at the first non-ASCII or
   NUL pair. */
static int
bblk_match_f2fs (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 1024 + 512) return 0;
    const unsigned char *sb = p + 1024;
    if (bblk_le32 (sb) != 0xF2F52010u) return 0;
    strncpy (out->type, "f2fs", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    bblk_uuid_be (out->uuid, sb + 108);
    /* UTF-16LE volume_name — extract ASCII run. */
    size_t li = 0;
    for (int i = 0; i < 64 && li + 1 < BBLK_LABEL_MAX; i++) {
        unsigned char lo = sb[124 + i * 2];
        unsigned char hi = sb[124 + i * 2 + 1];
        if (lo == 0 && hi == 0) break;
        if (hi != 0 || lo < 0x20 || lo > 0x7e) break;
        out->label[li++] = (char) lo;
    }
    out->label[li] = '\0';
    bblk_trim (out->label);
    return 1;
}

/* NTFS: "NTFS    " at offset 3. Magic 0x55 0xAA at offset 510.
   8-byte volume serial at offset 72. Labels live in the MFT (skip). */
static int
bblk_match_ntfs (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 512) return 0;
    if (memcmp (p + 3, "NTFS    ", 8) != 0) return 0;
    if (p[510] != 0x55 || p[511] != 0xAA) return 0;
    strncpy (out->type, "ntfs", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    bblk_serial8 (out->uuid, p + 72);
    return 1;
}

/* exFAT: "EXFAT   " at offset 3. Magic 0x55 0xAA at offset 510.
   Volume serial at offset 100 (4 bytes). */
static int
bblk_match_exfat (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 512) return 0;
    if (memcmp (p + 3, "EXFAT   ", 8) != 0) return 0;
    if (p[510] != 0x55 || p[511] != 0xAA) return 0;
    strncpy (out->type, "exfat", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    bblk_serial4 (out->uuid, p + 100);
    return 1;
}

/* Copy LEN bytes at OFF of the probed device: from the probe buffer when
   it holds them, else read from the device. Returns 1 on success. */
static int
bblk_bytes (const unsigned char *p, size_t n, uint64_t off, unsigned char *dst, size_t len)
{
    if (off <= n && len <= n - off) { memcpy (dst, p + off, len); return 1; }
    if (!bblk_cur_path) return 0;
    int fd = open (bblk_cur_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t r = pread (fd, dst, len, (off_t) off);
    close (fd);
    return r == (ssize_t) len;
}

/* The volume-label entry among ENTRIES directory entries at OFF. */
static int
bblk_fat_label (const unsigned char *p, size_t n, uint64_t off, uint32_t entries, unsigned char out[11])
{
    unsigned char ent[32];
    for (uint32_t i = 0; i < entries && i < 65536; i++) {
        if (!bblk_bytes (p, n, off + (uint64_t) i * 32, ent, 32) || ent[0] == 0x00) break;
        if (ent[0] == 0xe5 || ent[20] || ent[21] || ent[26] || ent[27] || (ent[11] & 0x3f) == 0x0f)
            continue;
        if ((ent[11] & (0x08 | 0x10)) == 0x08) {
            memcpy (out, ent, 11);
            if (out[0] == 0x05) out[0] = 0xe5;
            return 1;
        }
    }
    return 0;
}

/* VFAT (FAT12/16/32):
     boot signature 0x55 0xAA at offset 510
     for FAT12/16: BS_BootSig = 0x29 at offset 38, label at 43 (11 B),
                   serial at 39 (4 B), FS type at 54 (8 B "FAT16   ")
     for FAT32:    BS_BootSig = 0x29 at offset 66, label at 71 (11 B),
                   serial at 67 (4 B), FS type at 82 (8 B "FAT32   ") */
static int
bblk_match_vfat (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 512) return 0;
    if (p[510] != 0x55 || p[511] != 0xAA) return 0;

    int is_fat32 = 0;
    if (p[66] == 0x29 && (memcmp (p + 82, "FAT32   ", 8) == 0
                          || memcmp (p + 82, "FAT     ", 8) == 0))
        is_fat32 = 1;

    /* Plausible BPB sector size + reserved sector count keeps this from
       false-matching MBRs that only have 0x55 0xAA without a BPB. */
    uint16_t bytes_per_sector = bblk_le16 (p + 11);
    uint16_t reserved = bblk_le16 (p + 14);
    if (!(bytes_per_sector == 512 || bytes_per_sector == 1024
          || bytes_per_sector == 2048 || bytes_per_sector == 4096))
        return 0;
    if (reserved == 0) return 0;

    if (!is_fat32 && p[38] != 0x29) return 0;

    /* Tags follow libblkid: a 16-bit FAT length marks FAT12/16, whose
       secondary type is msdos; the boot-sector label is LABEL_FATBOOT and
       LABEL is the volume-label entry of the root directory. */
    unsigned fats = p[16];
    uint32_t fat16_length = bblk_le16 (p + 22);
    uint32_t fat32_length = bblk_le32 (p + 36);
    unsigned cluster_sectors = p[13];
    const unsigned char *boot_label = NULL, *serial = NULL;
    unsigned char vol_label[11];
    int have_vol = 0;

    strncpy (out->type, "vfat", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    if (fat16_length) {
        uint64_t root = ((uint64_t) reserved + (uint64_t) fat16_length * fats) * bytes_per_sector;
        have_vol = bblk_fat_label (p, n, root, bblk_le16 (p + 17), vol_label);
        if (p[38] == 0x29) boot_label = p + 43;
        if (p[38] == 0x28 || p[38] == 0x29) serial = p + 39;
        strncpy (out->sec_type, "msdos", BBLK_TYPE_MAX - 1);
    } else if (fat32_length) {
        uint64_t data = (uint64_t) reserved + (uint64_t) fat32_length * fats;
        uint64_t entries = (uint64_t) fat32_length * bytes_per_sector / 4;
        uint32_t next = bblk_le32 (p + 44);
        uint32_t cluster_bytes = (uint32_t) cluster_sectors * bytes_per_sector;
        for (int loop = 0; next && next < entries && loop < 99; loop++) {
            uint64_t off = (data + (uint64_t) (next - 2) * cluster_sectors) * bytes_per_sector;
            if (bblk_fat_label (p, n, off, cluster_bytes / 32, vol_label)) { have_vol = 1; break; }
            unsigned char entry[4];
            if (!bblk_bytes (p, n, (uint64_t) reserved * bytes_per_sector + (uint64_t) next * 4, entry, 4))
                break;
            next = bblk_le32 (entry) & 0x0fffffff;
        }
        if (p[66] == 0x29) boot_label = p + 71;
        serial = p + 67;
    } else
        return 0;

    if (boot_label && memcmp (boot_label, "NO NAME    ", 11) != 0)
        bblk_copy_fixed (out->label_fatboot, BBLK_LABEL_MAX, boot_label, 11);
    if (have_vol)
        bblk_copy_fixed (out->label, BBLK_LABEL_MAX, vol_label, 11);
    if (serial)
        bblk_serial4 (out->uuid, serial);
    snprintf (out->block_size, sizeof out->block_size, "%u", (unsigned) bytes_per_sector);
    return 1;
}

/* iso9660: volume descriptors start at sector 16 (2048-byte sectors), each
   with "CD001" at byte 1. The primary descriptor gives the block size, the
   label and the modification (else creation) date libblkid uses as UUID. */
static int
bblk_match_iso9660 (const unsigned char *p, size_t n, bblk_info *out)
{
    const unsigned char *pvd = NULL, *joliet = NULL;
    for (size_t off = 32768; off + 2048 <= n && off < 32768 + 16 * 2048; off += 2048) {
        const unsigned char *d = p + off;
        if (memcmp (d + 1, "CD001", 5) != 0 || d[0] == 255) break;
        if (d[0] == 1 && !pvd) pvd = d;
        else if (d[0] == 2 && !joliet
                 && (!memcmp (d + 88, "%/@", 3) || !memcmp (d + 88, "%/C", 3) || !memcmp (d + 88, "%/E", 3)))
            joliet = d;
    }
    if (!pvd) return 0;
    strncpy (out->type, "iso9660", BBLK_TYPE_MAX - 1);
    snprintf (out->block_size, sizeof out->block_size, "%u", (unsigned) bblk_le16 (pvd + 128));
    bblk_copy_fixed (out->label, BBLK_LABEL_MAX, pvd + 40, 32);
    if (joliet && strchr (out->label, '_')) {
        /* The Joliet name keeps characters the primary one replaced. */
        char wide[17]; size_t k = 0;
        for (size_t i = 0; i + 1 < 32 && k < 16; i += 2) {
            if (joliet[40 + i] || joliet[41 + i] < 0x20 || joliet[41 + i] > 0x7e) { k = 0; break; }
            wide[k++] = (char) joliet[41 + i];
        }
        while (k && wide[k - 1] == ' ') k--;
        if (k) { memcpy (out->label, wide, k); out->label[k] = '\0'; }
    }
    for (int which = 0; which < 2; which++) {
        const unsigned char *d = pvd + (which == 0 ? 830 : 813);
        int zeros = 0;
        for (int i = 0; i < 16; i++) zeros += d[i] == '0';
        if (zeros == 16 && d[16] == 0) continue;
        snprintf (out->uuid, BBLK_UUID_MAX, "%.4s-%.2s-%.2s-%.2s-%.2s-%.2s-%.2s",
                  (const char *) d, (const char *) d + 4, (const char *) d + 6, (const char *) d + 8,
                  (const char *) d + 10, (const char *) d + 12, (const char *) d + 14);
        break;
    }
    return 1;
}

/* swap: "SWAPSPACE2" (v2) or "SWAP-SPACE" (v1) at file offset
   (PAGE_SIZE - 10). PAGE_SIZE for the swap header is whatever was in
   effect at swapon(2) time; commonly 4096 but can be 1024, 2048, 8192,
   16384, 32768, 65536. v1 has no UUID/label fields; v2 stores uuid at
   1036 and label at 1052 (regardless of page size — the swap header
   union lives in the first page). */
static int
bblk_match_swap (const unsigned char *p, size_t n, bblk_info *out)
{
    /* libblkid looks at 4 KiB to 64 KiB pages only. A v2 header must hold
       version 1 in either byte order and a nonzero last page, else it is
       not swap; UUID and label count only when the padding words at 1196
       and 1200 are zero. */
    static const size_t page_sizes[] = { 4096, 8192, 16384, 32768, 65536 };
    int v2 = 0, ids = 0;
    int found = 0;
    for (size_t i = 0; i < sizeof page_sizes / sizeof page_sizes[0]; i++) {
        size_t off = page_sizes[i];
        if (off > n) continue;
        const unsigned char *q = p + off - 10;
        if (memcmp (q, "SWAP-SPACE", 10) == 0) { found = 1; v2 = 0; break; }
        if (memcmp (q, "SWAPSPACE2", 10) == 0) {
            if (n < 1204) continue;
            uint32_t ver = bblk_le32 (p + 1024), last = bblk_le32 (p + 1028);
            if (ver != 1) {
                if (ver != 0x01000000u) continue;
                last = ((last & 0xffu) << 24) | ((last & 0xff00u) << 8) | ((last >> 8) & 0xff00u) | (last >> 24);
            }
            if (last == 0) continue;
            ids = bblk_le32 (p + 1196) == 0 && bblk_le32 (p + 1200) == 0;
            found = 1; v2 = 1; break;
        }
    }
    if (!found) return 0;
    strncpy (out->type, "swap", BBLK_TYPE_MAX - 1);
    out->type[BBLK_TYPE_MAX - 1] = '\0';
    if (v2 && ids) {
        bblk_uuid_be (out->uuid, p + 1036);
        bblk_copy_fixed (out->label, BBLK_LABEL_MAX, p + 1052, 16);
    }
    return 1;
}

/* ---------------- partition-table detectors ---------------------- */

/* GPT primary header at LBA 1 (byte offset 512). Signature "EFI PART"
   at +0. Disk GUID at +56 (mixed-endian). */
static int
bblk_match_gpt (const unsigned char *p, size_t n, bblk_info *out)
{
    if (n < 512 + 92) return 0;
    if (memcmp (p + 512, "EFI PART", 8) != 0) return 0;
    strncpy (out->pttype, "gpt", BBLK_PT_MAX - 1);
    out->pttype[BBLK_PT_MAX - 1] = '\0';
    /* The disk GUID is distinct from any filesystem UUID. */
    bblk_uuid_gpt (out->ptuuid, p + 512 + 56);
    return 1;
}

static int
bblk_match_gpt_partition (const unsigned char *p, size_t n, int partno,
                          bblk_info *out)
{
    if (partno <= 0) return 0;
    if (n < 512 + 92) return 0;
    if (memcmp (p + 512, "EFI PART", 8) != 0) return 0;
    uint64_t ents_lba = bblk_le64 (p + 512 + 72);
    uint32_t nents = bblk_le32 (p + 512 + 80);
    uint32_t entsz = bblk_le32 (p + 512 + 84);
    if (ents_lba == 0 || nents == 0 || entsz < 56 || entsz > 4096)
        return 0;
    if ((uint32_t) partno > nents)
        return 0;
    /* Validate each operation against the bytes actually read, before any
       multiplication/addition based on an untrusted on-disk GPT header. */
    if (ents_lba > n / 512U)
        return 0;
    uint64_t table = ents_lba * 512ULL;
    uint64_t entry = (uint64_t) (partno - 1) * entsz;
    if (entry > n - table || entsz > n - table - entry)
        return 0;
    uint64_t off64 = table + entry;
    const unsigned char *e = p + off64;
    if (bblk_guid_zero (e) || bblk_guid_zero (e + 16))
        return 0;
    bblk_uuid_gpt (out->partuuid, e + 16);
    if (entsz > 56)
        bblk_copy_utf16le_ascii (out->partlabel, sizeof out->partlabel,
                                 e + 56, entsz - 56);
    return 1;
}

/* MBR: 0x55 0xAA at offset 510, and every one of the four entries marked as
   active (0x80) or not (0); they may all be empty. The boot sectors of FAT,
   exFAT and NTFS end in the same way. An entry of type 0xEE stands for a GPT,
   which is damaged when bblk_match_gpt has not found it. */
static int
bblk_match_mbr (const unsigned char *p, size_t n, bblk_info *out)
{
    int protective = 0;
    if (n < 512 || p[510] != 0x55 || p[511] != 0xAA || *out->pttype) return 0;
    if (!strcmp (out->type, "vfat") || !strcmp (out->type, "exfat") || !strcmp (out->type, "ntfs")) return 0;
    for (int i = 0; i < 4; i++) {
        const unsigned char *e = p + 446 + 16 * i;
        if (e[0] & 0x7f) return 0;
        protective |= e[4] == 0xEE;
    }
    strcpy (out->pttype, protective ? "PMBR" : "dos");
    uint32_t id = bblk_le32 (p + 440);
    if (id && !protective) snprintf (out->ptuuid, sizeof out->ptuuid, "%08x", id);
    return 1;
}

/* ---------------- top-level probe + I/O --------------------------- */

/* Returns 1 if a filesystem signature was matched. Partition tables
   are recorded separately in info->pttype. */
static int
bblk_probe_buf (const unsigned char *buf, size_t n, bblk_info *info)
{
    /* Most specific first — btrfs uses a non-trivial offset so it's
       safe to probe early; ext/xfs/f2fs share the first 2 KiB but use
       disjoint magic constants. */
    int hit = 0;
    if (bblk_match_btrfs (buf, n, info)) hit = 1;
    else if (bblk_match_ext   (buf, n, info)) hit = 1;
    else if (bblk_match_xfs   (buf, n, info)) hit = 1;
    else if (bblk_match_f2fs  (buf, n, info)) hit = 1;
    else if (bblk_match_ntfs  (buf, n, info)) hit = 1;
    else if (bblk_match_exfat (buf, n, info)) hit = 1;
    else if (bblk_match_vfat  (buf, n, info)) hit = 1;
    else if (bblk_match_swap  (buf, n, info)) hit = 1;
    else if (bblk_match_iso9660 (buf, n, info)) hit = 1;
    /* Partition tables run regardless of FS detection — a disk may
       host both an MBR and (rarely) a filesystem at offset 0; the
       former wins for PTTYPE, the latter for TYPE. */
    bblk_match_gpt (buf, n, info);
    bblk_match_mbr (buf, n, info);
    return hit;
}

/* Read up to BBLK_PROBE_LEN bytes from path. Returns # bytes read, or
   -1 on error (with errno). Block devices may return 0 (empty / no
   media); the caller treats 0 as "no signature". */
static ssize_t
bblk_read_probe (const char *path, unsigned char *buf)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    bblk_cur_path = path;
    ssize_t total = 0;
    while (total < (ssize_t) BBLK_PROBE_LEN) {
        ssize_t r = read (fd, buf + total, BBLK_PROBE_LEN - (size_t) total);
        if (r < 0) {
            if (errno == EINTR && !bos_program_is_dead ()) continue;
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
bblk_probe_gpt_partition_path (const char *parent_path, int partno, bblk_info *info)
{
    static unsigned char buf[BBLK_PROBE_LEN];
    if (!parent_path || !*parent_path || partno <= 0)
        return;
    ssize_t n = bblk_read_probe (parent_path, buf);
    if (n <= 0)
        return;
    if (bblk_match_gpt_partition (buf, (size_t) n, partno, info))
        return;
    bblk_info disk = {0};
    if (partno <= 4 && bblk_match_mbr (buf, (size_t) n, &disk)) {
        const unsigned char *e = buf + 446 + 16 * (partno - 1);
        if (e[4] && bblk_le32 (e + 12))
            snprintf (info->partuuid, sizeof info->partuuid, "%08x-%02x",
                      bblk_le32 (buf + 440), partno);
    }
}

/* ---------------- output -------------------------------------------- */

/* Sanitize a value for export-format VAR=value: keep printable bytes,
   strip quotes and backslashes that would unbalance the assignment. */
static void
bblk_print_safe (const char *s)
{
    for (const char *c = s; *c; c++) {
        if (*c == '"' || *c == '\\') continue;
        if (*c < 0x20 || (unsigned char) *c > 0x7e) continue;
        fputc (*c, stdout);
    }
}

static int
bblk_wanted(const char *const *tags, const char *key)
{
    if (!tags) return 1;
    for (; *tags; tags++)
        if (!strcmp(*tags, key)) return 1;
    return 0;
}

/* Emit one TAG="VALUE" pair (default + value formats). */
static void
bblk_emit_kv (const char *tag, const char *val, const char *const *only_tag,
              const char *fmt, int *count)
{
    if (val[0] == '\0') return;
    if (!bblk_wanted(only_tag, tag)) return;

    if (strcmp (fmt, "count") == 0) {   /* dry run: count what would print */
        (*count)++;
        return;
    }
    if (strcmp (fmt, "value") == 0) {
        if (*count > 0) putchar ('\n');
        bblk_print_safe (val);
        (*count)++;
        return;
    }
    if (strcmp (fmt, "export") == 0) {
        /* util-linux: TAG=value with shell-special bytes backslash-escaped. */
        printf ("%s=", tag);
        for (const unsigned char *c = (const unsigned char *) val; *c; c++) {
            if (strchr (" \\\"'$`<>", *c)) putchar ('\\');
            putchar (*c);
        }
        putchar ('\n');
        (*count)++;
        return;
    }
    if (strcmp (fmt, "udev") == 0) {
        /* util-linux udev names: partition-table tags become ID_PART_TABLE_*,
           the rest ID_FS_*. The plain value has blanks turned into '_';
           LABEL* and UUID* tags also get a _ENC line with every byte outside
           [A-Za-z0-9#+-.:=@_] written as \xNN. */
        const char *name = tag;
        const char *prefix = "ID_FS_";
        if (!strcmp (tag, "PTTYPE")) { prefix = "ID_PART_TABLE_"; name = "TYPE"; }
        else if (!strcmp (tag, "PTUUID")) { prefix = "ID_PART_TABLE_"; name = "UUID"; }
        printf ("%s%s=", prefix, name);
        for (const unsigned char *c = (const unsigned char *) val; *c; c++)
            putchar (isspace (*c) ? '_' : *c);
        putchar ('\n');
        if (prefix[3] == 'F' && (!strncmp (tag, "LABEL", 5) || !strncmp (tag, "UUID", 4))) {
            printf ("ID_FS_%s_ENC=", tag);
            for (const unsigned char *c = (const unsigned char *) val; *c; c++) {
                if (isalnum (*c) || *c >= 0x80 || strchr ("#+-.:=@_", *c)) putchar (*c);
                else printf ("\\x%02x", *c);
            }
            putchar ('\n');
        }
        (*count)++;
        return;
    }
    /* default — every kv is preceded by one space (including the first
       so it lands one column after the "DEV:" header). */
    putchar (' ');
    printf ("%s=\"", tag);
    bblk_print_safe (val);
    putchar ('"');
    (*count)++;
}

/* Tags in the order libblkid records them for the detected type. */
static void
bblk_emit_tags (const bblk_info *info, const char *const *only_tag, const char *fmt, int *count)
{
    if (!strcmp (info->type, "vfat")) {
        bblk_emit_kv ("SEC_TYPE", info->sec_type, only_tag, fmt, count);
        bblk_emit_kv ("LABEL_FATBOOT", info->label_fatboot, only_tag, fmt, count);
        bblk_emit_kv ("LABEL",  info->label,  only_tag, fmt, count);
        bblk_emit_kv ("UUID",   info->uuid,   only_tag, fmt, count);
        bblk_emit_kv ("BLOCK_SIZE", info->block_size, only_tag, fmt, count);
        bblk_emit_kv ("TYPE",   info->type,   only_tag, fmt, count);
    } else if (!strcmp (info->type, "iso9660")) {
        bblk_emit_kv ("BLOCK_SIZE", info->block_size, only_tag, fmt, count);
        bblk_emit_kv ("UUID",   info->uuid,   only_tag, fmt, count);
        bblk_emit_kv ("LABEL",  info->label,  only_tag, fmt, count);
        bblk_emit_kv ("TYPE",   info->type,   only_tag, fmt, count);
    } else {
        bblk_emit_kv ("LABEL",  info->label,  only_tag, fmt, count);
        bblk_emit_kv ("UUID",   info->uuid,   only_tag, fmt, count);
        bblk_emit_kv ("BLOCK_SIZE", info->block_size, only_tag, fmt, count);
        bblk_emit_kv ("TYPE",   info->type,   only_tag, fmt, count);
        bblk_emit_kv ("SEC_TYPE", info->sec_type, only_tag, fmt, count);
    }
    bblk_emit_kv ("PTUUID", info->ptuuid, only_tag, fmt, count);
    bblk_emit_kv ("PTTYPE", info->pttype, only_tag, fmt, count);
    bblk_emit_kv ("PARTLABEL", info->partlabel, only_tag, fmt, count);
    bblk_emit_kv ("PARTUUID", info->partuuid, only_tag, fmt, count);
}

static int bblk_blocks;   /* export/udev blocks printed by this invocation */

static void
bblk_emit (const char *dev, const bblk_info *info, const char *const *only_tag,
           const char *fmt)
{
    int count = 0;
    if (strcmp (fmt, "value") != 0 && strcmp (fmt, "export") != 0 && strcmp (fmt, "udev") != 0) {
        /* No line at all when -s leaves nothing to print, as util-linux. */
        bblk_emit_tags (info, only_tag, "count", &count);
        if (!count) return;
        count = 0;
        printf ("%s:", dev);
        bblk_emit_tags (info, only_tag, fmt, &count);
        putchar ('\n');
        return;
    }
    /* export and udev: one block per device, blocks separated by an empty
       line; export blocks start with DEVNAME. */
    if (strcmp (fmt, "value") != 0) {
        if (bblk_blocks++) putchar ('\n');
        if (strcmp (fmt, "export") == 0) printf ("DEVNAME=%s\n", dev);
    }
    bblk_emit_tags (info, only_tag, fmt, &count);
    if (count > 0 && strcmp (fmt, "value") == 0) putchar ('\n');
}

/* ---------------- /sys/class/block enumeration -------------------- */

/* Walk /sys/class/block and call probe_one for each entry that maps to
   a /dev/<name> block-special node. Returns # devices visited. */
static int
bblk_read_sys_int (const char *base, const char *leaf, int *out)
{
    char path[BBLK_PATH_MAX];
    char buf[64];
    int n = snprintf (path, sizeof path, "%s/%s", base, leaf);
    if (n < 0 || (size_t) n >= sizeof path) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (r <= 0) return -1;
    buf[r] = '\0';
    char *end = NULL;
    long v = strtol (buf, &end, 10);
    if (end == buf || v < 0 || v > 65535) return -1;
    *out = (int) v;
    return 0;
}

static int
bblk_read_sys_parent (const char *base, char *out, size_t outsz)
{
    char path[BBLK_PATH_MAX];
    int n = snprintf (path, sizeof path, "%s/parent", base);
    if (n < 0 || (size_t) n >= sizeof path) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        char *resolved = realpath (base, NULL);
        if (!resolved) return -1;
        char *slash = strrchr (resolved, '/');
        if (!slash) { free (resolved); return -1; }
        *slash = '\0';
        slash = strrchr (resolved, '/');
        const char *name = slash ? slash + 1 : resolved;
        if (!*name || strlen (name) >= outsz) { free (resolved); return -1; }
        strcpy (out, name);
        free (resolved);
        return 0;
    }
    ssize_t r = read (fd, out, outsz - 1);
    close (fd);
    if (r <= 0) return -1;
    out[r] = '\0';
    while (r > 0 && (out[r - 1] == '\n' || out[r - 1] == ' '
                  || out[r - 1] == '\t' || out[r - 1] == '\r'))
        out[--r] = '\0';
    return out[0] ? 0 : -1;
}

/* Walk /sys/class/block and call probe_one for each entry that maps to
   a /dev/<name> node. Fixture files under BASHBLKID_DEV_ROOT are accepted
   in addition to real block-special nodes so host tests can run unprivileged. */
static int
bblk_each_sys_block (int (*probe_one) (const char *dev, const char *parent_dev,
                                      int partno, void *ctx),
                     void *ctx)
{
    const char *sys_block = bblk_sys_block_dir ();
    const char *dev_root = bblk_dev_root ();
    DIR *d = opendir (sys_block);
    if (!d) return 0;
    int visited = 0;
    struct dirent *de;
    while ((de = readdir (d))) {
        if (de->d_name[0] == '.') continue;
        char path[BBLK_PATH_MAX];
        char sysent[BBLK_PATH_MAX];
        int pn = snprintf (path, sizeof path, "%s/%s", dev_root, de->d_name);
        int sn = snprintf (sysent, sizeof sysent, "%s/%s", sys_block, de->d_name);
        if (pn < 0 || (size_t) pn >= sizeof path || sn < 0 || (size_t) sn >= sizeof sysent)
            continue;
        struct stat st;
        if (lstat (path, &st) < 0) continue;
        if (!S_ISBLK (st.st_mode) && !S_ISREG (st.st_mode)) continue;
        int partno = 0;
        char parent[BBLK_PATH_MAX] = "";
        if (bblk_read_sys_int (sysent, "partition", &partno) == 0) {
            char parent_name[128];
            if (bblk_read_sys_parent (sysent, parent_name, sizeof parent_name) == 0)
                snprintf (parent, sizeof parent, "%s/%s", dev_root, parent_name);
        }
        visited++;
        if (probe_one (path, parent[0] ? parent : NULL, partno, ctx) < 0) {
            closedir (d);
            return -1;
        }
    }
    closedir (d);
    return visited;
}

/* Whole-device enumeration the way libblkid's sysfs_probe_all does it: each
   entry of /sys/block in directory order; a device with partitions is
   represented by its partitions (extended-partition placeholders skipped)
   and not listed itself; empty devices and non-partitionable removable
   ones are skipped. */
static int
bblk_sys_u64 (const char *dir, const char *leaf, unsigned long long *out)
{
    char path[BBLK_PATH_MAX], text[64];
    int n = snprintf (path, sizeof path, "%s/%s", dir, leaf);
    if (n < 0 || (size_t) n >= sizeof path) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read (fd, text, sizeof text - 1);
    close (fd);
    if (r <= 0) return -1;
    text[r] = '\0';
    *out = strtoull (text, NULL, 10);
    return 0;
}

static void
bblk_node_path (char *out, size_t outsz, const char *name)
{
    snprintf (out, outsz, "/dev/%s", name);
    for (char *c = out + 5; *c; c++)
        if (*c == '!') *c = '/';
}

static int
bblk_each_disk (int (*probe_one) (const char *dev, const char *parent_dev,
                                 int partno, void *ctx),
                void *ctx)
{
    DIR *d = opendir ("/sys/block");
    if (!d) return 0;
    struct dirent *de;
    int rc = 0;
    while (rc == 0 && (de = readdir (d))) {
        if (de->d_name[0] == '.') continue;
        char disk[BBLK_PATH_MAX], node[BBLK_PATH_MAX];
        unsigned long long size = 0, removable = 0, ext_range = 0;
        int n = snprintf (disk, sizeof disk, "/sys/block/%s", de->d_name);
        if (n < 0 || (size_t) n >= sizeof disk) continue;
        if (bblk_sys_u64 (disk, "size", &size) < 0 || !size) continue;
        (void) bblk_sys_u64 (disk, "removable", &removable);
        (void) bblk_sys_u64 (disk, "ext_range", &ext_range);
        if (!ext_range && removable) continue;
        bblk_node_path (node, sizeof node, de->d_name);
        size_t dl = strlen (de->d_name);
        int parts = 0;
        DIR *pd = opendir (disk);
        struct dirent *pe;
        while (pd && rc == 0 && (pe = readdir (pd))) {
            char part[BBLK_PATH_MAX], pnode[BBLK_PATH_MAX];
            unsigned long long start, psize = 0, partno = 0;
            if (strncmp (pe->d_name, de->d_name, dl) != 0 || pe->d_name[dl] == '\0') continue;
            n = snprintf (part, sizeof part, "%s/%s", disk, pe->d_name);
            if (n < 0 || (size_t) n >= sizeof part) continue;
            if (bblk_sys_u64 (part, "start", &start) < 0) continue;
            if (bblk_sys_u64 (part, "size", &psize) == 0 && (psize >> 1) == 1) continue;
            (void) bblk_sys_u64 (part, "partition", &partno);
            parts++;
            bblk_node_path (pnode, sizeof pnode, pe->d_name);
            struct stat st;
            if (stat (pnode, &st) < 0 || !S_ISBLK (st.st_mode)) continue;
            if (probe_one (pnode, node, (int) partno, ctx) < 0) rc = -1;
        }
        if (pd) closedir (pd);
        if (!parts && rc == 0) {
            struct stat st;
            if (stat (node, &st) == 0 && S_ISBLK (st.st_mode)
                && probe_one (node, NULL, 0, ctx) < 0)
                rc = -1;
        }
    }
    closedir (d);
    return rc;
}

/* ---------------- builtin --------------------------------------- */

typedef struct {
    const char *fmt;        /* "default" / "value" / "export" */
    const char *const *tags; /* repeated -s TAG */
    const char *find_label; /* -L LABEL */
    const char *find_uuid;  /* -U UUID */
    int any_match;          /* set by find_match_one when a hit lands */
    int listing;            /* enumerating every device, none was named */
    const char *match;      /* -t NAME=value: the value, quotes taken off */
    char match_name[24];
    size_t match_len;
    int first;              /* -l: one device is enough */
} bblk_opts;

/* Whether INFO has the pair that -t names. */
static int
bblk_matches (const bblk_info *info, const bblk_opts *opt)
{
    const struct { const char *name, *value; } tags[] = {
        { "LABEL", info->label }, { "UUID", info->uuid }, { "TYPE", info->type },
        { "BLOCK_SIZE", info->block_size }, { "SEC_TYPE", info->sec_type },
        { "LABEL_FATBOOT", info->label_fatboot }, { "PTUUID", info->ptuuid }, { "PTTYPE", info->pttype },
        { "PARTLABEL", info->partlabel }, { "PARTUUID", info->partuuid }
    };
    for (size_t i = 0; i < sizeof tags / sizeof *tags; i++)
        if (!strcmp (tags[i].name, opt->match_name))
            return *tags[i].value && strlen (tags[i].value) == opt->match_len
                   && !strncmp (tags[i].value, opt->match, opt->match_len);
    return 0;
}

/* Split the word of -t. 0 when it is no NAME=value. */
static int
bblk_match_set (const char *word, bblk_opts *opt)
{
    const char *value = strchr (word, '=');
    if (!value || !value[1]) return 0;
    /* A name that no tag has is right, but nothing fits it. */
    snprintf (opt->match_name, sizeof opt->match_name, "%.*s", (int) (value - word), word);
    size_t len = strlen (++value);
    if (*value == '"' || *value == '\'') {
        if (len < 2 || value[len - 1] != *value) return 0;
        value++;
        len -= 2;
    }
    opt->match = value;
    opt->match_len = len;
    return 1;
}

/* -o list. The columns have 80 places, and share what a wider terminal has;
   util-linux shares it out again, 96 places later, for each line. */
static struct { int width, limit, device, type, label, mount; } bblk_table;

static void
bblk_table_line (const char *device, const char *type, const char *label, const char *mount, const char *uuid)
{
    int more = bblk_table.width - bblk_table.limit;
    if (more > 0) {
        int tens = more / 10 < 8 ? more / 10 : 8, rest = (more - 10 * tens) / 2;
        bblk_table.device += 4 * tens + rest;
        bblk_table.type += tens;
        bblk_table.label += tens;
        bblk_table.mount += 4 * tens + rest;
        bblk_table.limit += 96;
    }
    if ((int) strlen (device) > bblk_table.device) {
        puts (device);
        device = "";
    }
    /* A label that is too long takes the places after the mount point. */
    int over = (int) strlen (label) - bblk_table.label;
    int left = bblk_table.mount - (over > 0 ? over : 0);
    printf ("%-*s %-*s %-*s %-*s %s\n", bblk_table.device, device, bblk_table.type, type,
            bblk_table.label, label, left > 0 ? left : 0, mount, uuid);
}

static void
bblk_table_start (void)
{
    const char *columns = getenv ("COLUMNS");
    struct winsize size;
    int width = columns ? atoi (columns) : 0;
    if (width <= 0 && !ioctl (STDOUT_FILENO, TIOCGWINSZ, &size)) width = size.ws_col;
    if (width < 0 || width > 4096) width = width < 0 ? 0 : 4096;
    bblk_table.width = width;
    bblk_table.limit = 80;
    bblk_table.device = 10;
    bblk_table.type = 7;
    bblk_table.label = 8;
    bblk_table.mount = 14;
    bblk_table_line ("device", "fs_type", "label", "mount point", "UUID");
    for (int i = 1; i < width; i++) putchar ('-');
    putchar ('\n');
}

static void
bblk_table_row (const char *path, const bblk_info *info)
{
    char where[BBLK_PATH_MAX];
    int use = xm_use (path, where, sizeof where);
    bblk_table_line (path, info->type, info->label,
                     *where ? where : use & XM_BUSY ? "(in use)" : "(not mounted)", info->uuid);
}

static int
bblk_probe_one_ex (const char *path, const char *parent_path, int partno,
                   bblk_opts *opt)
{
    static unsigned char buf[BBLK_PROBE_LEN];
    bblk_info info;
    memset (&info, 0, sizeof info);
    ssize_t n = bblk_read_probe (path, buf);
    if (n < 0) {
        /* util-linux skips a device it cannot read without a message; the
           exit status says whether anything was found. */
        return 0;
    }
    if (n == 0) {
        /* No media / empty file: gracefully omit. */
        return 0;
    }
    if (!bblk_probe_buf (buf, (size_t) n, &info) && info.pttype[0] == '\0') {
        /* No FS, no PT. A partition may still have GPT entry tags from
           its parent disk; populate those before deciding to omit. */
    }
    if (parent_path && partno > 0)
        bblk_probe_gpt_partition_path (parent_path, partno, &info);
    if (info.label[0] == '\0' && info.uuid[0] == '\0' && info.type[0] == '\0'
        && info.pttype[0] == '\0' && info.partlabel[0] == '\0'
        && info.partuuid[0] == '\0' && info.sec_type[0] == '\0')
        return 0;
    if (opt->match && ((opt->first && opt->any_match) || !bblk_matches (&info, opt)))
        return 0;
    if (opt->find_label) {
        if (strcmp (info.label, opt->find_label) != 0) return 0;
        puts (path);
        opt->any_match = 1;
        return 0;
    }
    if (opt->find_uuid) {
        if (strcmp (info.uuid, opt->find_uuid) != 0) return 0;
        puts (path);
        opt->any_match = 1;
        return 0;
    }
    if (!strcmp (opt->fmt, "list")) bblk_table_row (path, &info);
    else if (!strcmp (opt->fmt, "device")) puts (path);
    else bblk_emit (path, &info, opt->tags, opt->fmt);
    opt->any_match = 1;
    return 0;
}

static int
bblk_probe_one (const char *path, bblk_opts *opt)
{
    const char *name = strrchr (path, '/');
    name = name ? name + 1 : path;
    char sysent[BBLK_PATH_MAX], parent[BBLK_PATH_MAX], parent_name[BBLK_PATH_MAX];
    char node[BBLK_PATH_MAX];
    struct stat actual, configured;
    int partno = 0;
    int nn = snprintf (node, sizeof node, "%s/%s", bblk_dev_root (), name);
    if (nn < 0 || (size_t) nn >= sizeof node || stat (path, &actual) < 0
        || stat (node, &configured) < 0
        || actual.st_dev != configured.st_dev || actual.st_ino != configured.st_ino)
        return bblk_probe_one_ex (path, NULL, 0, opt);
    int n = snprintf (sysent, sizeof sysent, "%s/%s", bblk_sys_block_dir (), name);
    if (n >= 0 && (size_t) n < sizeof sysent
        && bblk_read_sys_int (sysent, "partition", &partno) == 0
        && bblk_read_sys_parent (sysent, parent_name, sizeof parent_name) == 0) {
        n = snprintf (parent, sizeof parent, "%s/%s", bblk_dev_root (), parent_name);
        if (n >= 0 && (size_t) n < sizeof parent)
            return bblk_probe_one_ex (path, parent, partno, opt);
    }
    return bblk_probe_one_ex (path, NULL, 0, opt);
}

static int
bblk_probe_one_ctx (const char *path, const char *parent_path, int partno, void *ctx)
{
    return bblk_probe_one_ex (path, parent_path, partno, (bblk_opts *) ctx);
}

#include "blkid-probe.h"

static int
bblk_command(WORD_LIST *list, const char **paths, const char **tags)
{
    bblk_opts opt = {.fmt = "default"};
    bblk_low_opts low = {0};
    size_t tag_count = 0, count = 0;
    int end = 0, output_given = 0;
    bblk_blocks = 0;
    static const struct { const char *name; char option; } long_opts[] = {
        {"probe", 'p'}, {"info", 'i'}, {"output", 'o'}, {"match-tag", 's'},
        {"offset", 'O'}, {"size", 'S'}, {"match-types", 'n'}, {"usages", 'u'},
        {"no-part-details", 'D'}, {"no-encoding", 'd'}, {"hint", 'H'},
        {"label", 'L'}, {"uuid", 'U'}, {"garbage-collect", 'g'},
        {"list-filesystems", 'k'}, {"version", 'V'}, {"match-token", 't'}, {"list-one", 'l'}, {"cache-file", 'c'}, {"help", 'h'}
    };
    for (WORD_LIST *p = list; p; p = p->next) {
        const char *w = p->word->word;
        if (end || w[0] != '-' || !w[1]) { paths[count++] = w; continue; }
        if (!strcmp(w, "--")) { end = 1; continue; }
        const char *opts = w + 1, *attached = NULL, *long_name = NULL;
        char single[2] = {0};
        if (*opts == '-') {
            const char *name = opts + 1;
            size_t len = strcspn(name, "=");
            /* getopt_long matching: an exact name, else a unique prefix. */
            size_t hits = 0, which = 0;
            for (size_t i = 0; i < sizeof long_opts / sizeof long_opts[0]; i++)
                if (!strncmp(name, long_opts[i].name, len)) {
                    if (len == strlen(long_opts[i].name)) { hits = 1; which = i; break; }
                    if (!hits++) which = i;
                }
            if (hits > 1 && len) {
                fflush(stdout);
                fprintf(stderr, "%s: option '%.*s' is ambiguous; possibilities:",
                        bos_shim_prog_name("blkid"), (int) (len + 2), w);
                for (size_t i = 0; i < sizeof long_opts / sizeof long_opts[0]; i++)
                    if (!strncmp(name, long_opts[i].name, len)) fprintf(stderr, " '--%s'", long_opts[i].name);
                fputc('\n', stderr);
                bos_shim_try_help("blkid");
                return 1;
            }
            if (hits != 1 || !len) { bos_shim_bad_option(w, 0, "blkid"); return 1; }
            single[0] = long_opts[which].option;
            long_name = long_opts[which].name;
            if (name[len]) attached = name + len + 1;
            opts = single;
        }
        while (*opts) {
            char c = *opts++;
            const char *arg = NULL;
            if (strchr("osOSnuHLUctw", c)) {
                if (attached) arg = attached;
                else if (*opts) arg = opts;
                else if (p->next) { p = p->next; arg = p->word->word; }
                else if (long_name) {
                    builtin_error("option '--%s' requires an argument", long_name);
                    bos_shim_try_help("blkid");
                    return 1;
                } else { bos_shim_missing_arg("-", c, "blkid"); return 1; }
                opts = "";
            } else if (attached) {
                builtin_error("option '--%s' doesn't allow an argument", long_name);
                bos_shim_try_help("blkid");
                return 1;
            }
            switch (c) {
            case 'h': builtin_usage(); return EXECUTION_SUCCESS;
            case 'p': low.probe = 1; break;
            case 'i': low.topology = 1; break;
            case 'o': opt.fmt = arg; output_given = 1; break;
            case 'L': opt.find_label = arg; break;
            case 'U': opt.find_uuid = arg; break;
            case 'l': opt.first = 1; break;
            case 't':
                if (opt.match || !bblk_match_set(arg, &opt)) {
                    builtin_error(opt.match ? "Can only search for one NAME=value pair"
                                            : "-t needs NAME=value pair");
                    bos_shim_try_help("blkid");
                    return 4;
                }
                break;
            case 's': tags[tag_count++] = arg; opt.tags = tags; break;
            case 'd': low.raw = 1; break;
            case 'D': low.no_details = 1; break;
            case 'n': low.types = arg; break;
            case 'u': low.usages = arg; break;
            case 'H': low.hint = arg; break;
            case 'c': case 'w': break;    /* there is no cache */
            case 'g': return EXECUTION_SUCCESS;
            case 'V': puts("blkid from util-linux 2.41 (bash-os)"); return EXECUTION_SUCCESS;
            case 'k': return bblk_low_known();
            case 'O': case 'S': {
                uint64_t size;
                int rc = bashos_parse_size(arg, &size);
                if (rc || size > INT64_MAX) {
                    fprintf(stderr, "blkid: invalid %s argument: '%s': %s\n",
                            c == 'O' ? "offset" : "size", arg, strerror(rc ? -rc : ERANGE));
                    return 4;
                }
                if (c == 'O') low.offset = size;
                else low.size = size;

                break;
            }
            /* util-linux blkid: getopt's wording, the Try line, status 1. */
            default: bos_shim_bad_option("-", c, "blkid"); return 1;
            }
        }
    }

    if (low.topology && !output_given) opt.fmt = "export";
    if (!strcmp(opt.fmt, "full")) opt.fmt = "default";
    int probe = low.probe || low.topology;
    if (strcmp(opt.fmt, "default") && strcmp(opt.fmt, "value") &&
        strcmp(opt.fmt, "export") && strcmp(opt.fmt, "udev") && strcmp(opt.fmt, "device") &&
        strcmp(opt.fmt, probe ? "json" : "list")) {
        if (probe) {
            if (!strcmp(opt.fmt, "list"))
                fputs("blkid: The low-level probing mode does not support 'list' output format\n", stderr);
            else fprintf(stderr, "blkid: unsupported output format %s\n", opt.fmt);
            return 4;
        }
        fprintf(stderr, "blkid: unsupported output format %s\n", opt.fmt);
        return 4;
    }
    if (probe) return bblk_low_command(&low, &opt, count, paths);
    if (opt.first && !opt.match) {
        builtin_error("The lookup option requires a search type specified using -t");
        return 4;
    }
    if (opt.find_label || opt.find_uuid) opt.match = NULL;
    else if (!count && !strcmp(opt.fmt, "list")) bblk_table_start();
    if (opt.find_label && opt.find_uuid) { builtin_error("-L and -U are mutually exclusive"); return EX_USAGE; }
    if (count) {
        int rc = EXECUTION_SUCCESS;
        for (size_t i = 0; !strcmp(opt.fmt, "list") && !opt.find_label && !opt.find_uuid && i < count; i++) {
            /* No table for names that are no device. */
            struct stat st;
            if (stat(paths[i], &st) || (!S_ISREG(st.st_mode) && !S_ISBLK(st.st_mode))) continue;
            bblk_table_start();
            break;
        }
        for (size_t i = 0; i < count; i++)
            if (bblk_probe_one(paths[i], &opt) < 0) rc = EXECUTION_FAILURE;
        return opt.any_match ? rc : 2;
    }
    const char *sys = getenv("BASHBLKID_SYS_BLOCK_DIR"), *dev = getenv("BASHBLKID_DEV_ROOT");
    opt.listing = 1;
    int rc = ((sys && *sys) || (dev && *dev)) ? bblk_each_sys_block(bblk_probe_one_ctx, &opt)
                                               : bblk_each_disk(bblk_probe_one_ctx, &opt);
    if (rc < 0) return EXECUTION_FAILURE;
    return opt.any_match ? EXECUTION_SUCCESS : 2;
}

int
blkid_builtin(WORD_LIST *list)
{
    size_t n = 0;
    for (WORD_LIST *p = list; p; p = p->next) n++;
    /* Paths and tag filters point into the shell-owned argument list. */
    const char **args = calloc(n + 1, 2 * sizeof(*args));
    if (!args) return EXECUTION_FAILURE;
    int status = bblk_command(list, args, args + n + 1);
    free(args);
    return sh_chkwrite(status);
}

char *blkid_doc[] = {
    "Probe filesystem and partition-table signatures (blkid).",
    "",
    "    blkid [-o FMT] [-s TAG] [[-l] -t NAME=VALUE] [DEV...]",
    "    blkid -p [-O OFFSET] [-S SIZE] [-n TYPES | -u USAGES] [-s TAG] [-o FMT] DEV...",
    "    blkid -L LABEL",
    "    blkid -U UUID",
    "",
    "Reads the first 128 KiB of each DEV and matches against ext2/3/4,",
    "xfs, btrfs, f2fs, vfat, ntfs, exfat, swap, MBR, and GPT signatures.",
    "Prints LABEL/UUID/TYPE/PTTYPE/PARTLABEL/PARTUUID/SEC_TYPE for matched devices.",
    "",
    "-p/--probe reads each named device directly with libblkid. Ambiguous signatures",
    "return 8, an unidentified device returns 2, and invalid probe options return 4.",
    "Low-level formats include full, value, export, udev, device and json.",
    "",
    "Output formats (-o FMT):",
    "    default   tag=val tag=val …",
    "    value     newline-separated values",
    "    export    DEVNAME=DEV, then TAG=value per line (shell-escaped)",
    "    udev      ID_FS_TAG=value (and _ENC) lines, as udev rules read them",
    "    device    the names of the devices only",
    "    list      a table with the place where each one is mounted",
    "",
    "-t NAME=VALUE leaves out the devices that do not have this tag; -l stops",
    "after the first one that has it.",
    "",
    "With no DEV the builtin walks /sys/class/block. Tests may override",
    "enumeration with BASHBLKID_SYS_BLOCK_DIR and BASHBLKID_DEV_ROOT.",
    "-L LABEL and -U UUID",
    "print the matching DEV path; exit 2 if nothing matched.",
    (char *)NULL
};

struct builtin bashblkid_struct = {
    "bashblkid",
    blkid_builtin,
    BUILTIN_ENABLED,
    blkid_doc,
    "blkid [-p] [-o FMT] [-s TAG] [[-l] -t NAME=VALUE] [-L LABEL | -U UUID] [DEV...]",
    0
};
