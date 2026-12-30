/* SPDX-License-Identifier: MIT */
/* disk-label.h: the partition tables of a disk or an image, DOS (MBR with
   logical partitions) and GPT: read, change, write.

   Sectors are those of the device, 512 bytes in most files. What a table has
   that is not understood here (the boot code, reserved fields) stays as it was
   read. Written for bash-os from the UEFI specification, the well known layout
   of the MBR, and the behaviour of sfdisk from util-linux 2.41. */
#ifndef BASHOS_DISK_LABEL_H
#define BASHOS_DISK_LABEL_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>
#include "disk-types.h"
#include "crc32.h"

enum { DL_NONE, DL_DOS, DL_GPT };
enum { DL_LOGICALS = 56, DL_DOS_SLOTS = 4 + DL_LOGICALS, DL_GPT_MAX = 1024 };

struct dl_part {
    int used;
    uint64_t start, size;
    uint8_t type, boot;                 /* DOS */
    uint64_t ebr;                       /* a logical one: where its sector is */
    unsigned char chs[6];               /* what the entry on the disk says for */
    uint64_t chs_start, chs_size;       /* this place, when chs_size is not 0 */
    unsigned char *sector;              /* and what that had */
    unsigned char wipe;                 /* old signatures in it are to go */
    unsigned char where;                /* its entries there: 128 + 4 * data + link; 0: the usual 0 and 1 */
    unsigned char kind[16], uuid[16];   /* GPT, as on the disk */
    uint64_t attrs;
    uint16_t name[36];
};

struct dl_disk {
    int fd, regular, label;
    const char *path;
    uint32_t sector, physical, io_min, io_opt;
    uint64_t bytes, sectors;            /* of the whole */
    uint64_t grain, first, last;        /* alignment and room, in sectors */
    unsigned char *mbr, *header;        /* sector 0; the GPT header */
    struct dl_part *part;
    int slots;                          /* how many it can have */
    int logicals, ext;                  /* DOS: count, slot of the extended one or -1 */
    uint32_t dos_id;
    unsigned char gpt_id[16];
    uint64_t backup;                    /* GPT: sector of the second header */
    int misplaced;                      /* it is not at the end of the disk */
    int exact;                          /* GPT: larger entries too, their list stays where it is, a flush between the copies;
                                           2: a copy with the right checksums is one, also when it does not fit */
    int step;                           /* how many of its writes and flushes dl_write_gpt has done */
};

static inline uint32_t
dl_le32 (const unsigned char *p)
{
    return p[0] | p[1] << 8 | p[2] << 16 | (uint32_t) p[3] << 24;
}

static inline uint64_t
dl_le64 (const unsigned char *p)
{
    return dl_le32 (p) | (uint64_t) dl_le32 (p + 4) << 32;
}

static inline void
dl_put (unsigned char *p, uint64_t v, int n)
{
    for (int i = 0; i < n; i++)
        p[i] = (unsigned char) (v >> (8 * i));
}

/* A remark on the table, after what was printed so far. */
static void dl_note (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static int dl_quiet;                    /* leave out what is no warning; 2: all remarks */
static void
dl_note (const char *format, ...)
{
    va_list ap;
    if (dl_quiet > 1)
        return;
    fflush (stdout);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
}

/* The bytes of a GUID lie on the disk in another order than they are written. */
static const unsigned char dl_guid_order[16] = { 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };

static char *
dl_guid_text (const unsigned char *g, char text[37])
{
    char *s = text;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10)
            *s++ = '-';
        s += sprintf (s, "%02X", g[dl_guid_order[i]]);
    }
    return text;
}

static int
dl_guid_read (const char *s, unsigned char *g)
{
    unsigned char out[16];
    for (int i = 0; i < 16; i++) {
        unsigned v = 0;
        if ((i == 4 || i == 6 || i == 8 || i == 10) && *s++ != '-')
            return -1;
        for (int k = 0; k < 2; k++, s++) {
            if (!isxdigit ((unsigned char) *s))
                return -1;
            v = v << 4 | (unsigned) (isdigit ((unsigned char) *s) ? *s - '0' : tolower (*s) - 'a' + 10);
        }
        out[dl_guid_order[i]] = (unsigned char) v;
    }
    if (*s)
        return -1;
    memcpy (g, out, 16);
    return 0;
}

static void
dl_guid_new (unsigned char *g)
{
    unsigned char r[16];
    if (getrandom (r, sizeof r, 0) != (ssize_t) sizeof r) {
        int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0 || read (fd, r, sizeof r) != (ssize_t) sizeof r)
            memset (r, 0x55, sizeof r);
        if (fd >= 0)
            close (fd);
    }
    r[7] = (r[7] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    memcpy (g, r, 16);
}

static inline int
dl_is_extended (int type)
{
    return type == 0x05 || type == 0x0f || type == 0x85;
}

static const char *
dl_type_name (const struct dl_disk *d, const struct dl_part *p)
{
    const char *name;
    if (d->label == DL_DOS)
        name = dl_dos_name (p->type);
    else {
        char text[37];
        dl_guid_text (p->kind, text);
        name = dl_gpt_name (text);
    }
    return name ? name : d->label == DL_DOS ? "Unknown" : "unknown";
}

static int
dl_read (const struct dl_disk *d, uint64_t at, void *to, size_t n)
{
    unsigned char *p = to;
    if (at > (uint64_t) INT64_MAX / d->sector)
        return errno = EINVAL, -1;
    off_t where = (off_t) (at * d->sector);
    while (n) {
        ssize_t r = pread (d->fd, p, n, where);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!r)
                errno = 0;
            return -1;
        }
        p += r, where += r, n -= (size_t) r;
    }
    return 0;
}

static int
dl_write (const struct dl_disk *d, uint64_t at, const void *from, size_t n)
{
    const unsigned char *p = from;
    off_t where = (off_t) (at * d->sector);
    while (n) {
        ssize_t r = pwrite (d->fd, p, n, where);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0) {
            if (!r)
                errno = EIO;
            return -1;
        }
        p += r, where += r, n -= (size_t) r;
    }
    return 0;
}

/* Forget the table, not the disk. */
static void
dl_clear (struct dl_disk *d)
{
    for (int i = 0; i < d->slots; i++)
        free (d->part[i].sector);
    free (d->part);
    free (d->header);
    d->part = NULL;
    d->header = NULL;
    d->slots = d->logicals = 0;
    d->ext = -1;
    d->label = DL_NONE;
}

static void
dl_close (struct dl_disk *d)
{
    dl_clear (d);
    free (d->mbr);
    d->mbr = NULL;
    if (d->fd >= 0)
        close (d->fd);
    d->fd = -1;
}

/* Room and alignment: 1 MiB, and none in what is not larger than 4 MiB. */
static void
dl_defaults (struct dl_disk *d, uint64_t grain)
{
    uint64_t usual = (1 << 20) / d->sector;
    int small = d->bytes <= 4 << 20;
    if (!usual)
        usual = 1;
    d->first = small ? 1 : usual;
    d->grain = grain ? grain / d->sector : small ? 1 : usual;
    if (!d->grain)
        d->grain = 1;
    d->last = d->sectors ? d->sectors - 1 : 0;
}

/* ---- reading ---- */

static int
dl_slots (struct dl_disk *d, int n)
{
    d->part = calloc ((size_t) n, sizeof *d->part);
    if (!d->part)
        return -1;
    d->slots = n;
    return 0;
}

static void
dl_dos_entry (struct dl_part *p, const unsigned char *e, uint64_t base)
{
    p->boot = e[0];
    p->type = e[4];
    p->start = base + dl_le32 (e + 8);
    p->size = dl_le32 (e + 12);
    memcpy (p->chs, e + 1, 3);
    memcpy (p->chs + 3, e + 5, 3);
    p->chs_start = p->start;
    p->chs_size = p->size;
    p->used = p->size || p->type || p->start != base || p->boot || memcmp (e, "\0\0\0\0\0\0\0", 8);
}

/* The chain of logical partitions. */
static void
dl_read_logicals (struct dl_disk *d)
{
    uint64_t base = d->part[d->ext].start, at = base, seen[DL_LOGICALS];
    for (int steps = 0; steps < DL_LOGICALS; steps++) {
        seen[steps] = at;
        struct dl_part *p = &d->part[4 + d->logicals];
        unsigned char *s = calloc (1, d->sector);
        int link = -1, data = -1, empty = 0, number = d->logicals + 5;
        if (!s)
            return;
        if (dl_read (d, at, s, d->sector)) {
            if (!steps)
                dl_note ("Failed to read extended partition table (offset=%llu): %s", (unsigned long long) at,
                         errno ? strerror (errno) : "Success");
            free (s);
            return;
        }
        /* A sector without the flag counts when it has entries. */
        if (!dl_quiet && (s[510] != 0x55 || s[511] != 0xaa) && (dl_le32 (s + 458) || dl_le32 (s + 474) || dl_le32 (s + 490) || dl_le32 (s + 506)))
            dl_note ("Invalid flag 0x%02x%02x of EBR (for partition %d) will be corrected by w(rite).", s[510], s[511],
                     number);
        for (int i = 0; i < 4; i++) {
            const unsigned char *e = s + 446 + 16 * i;
            /* A link leads on even when its size is 0. */
            if (!dl_le32 (e + 12) && !(dl_is_extended (e[4]) && dl_le32 (e + 8))) {
                empty |= e[4] != 0;
                continue;
            }
            if (dl_is_extended (e[4])) {
                if (link < 0) {
                    link = i;
                    continue;
                }
                dl_note ("Extra link pointer in partition table %d.", number);
            } else if (data >= 0)
                dl_note ("Ignoring extra data in partition table %d.", number);
            if (data < 0)
                data = i;
        }
        if (!dl_quiet && data < 0 && (empty || link >= 0))
            dl_note ("omitting empty partition (%d)", d->logicals + 5);
        if (data >= 0) {
            dl_dos_entry (p, s + 446 + 16 * data, at);
            p->ebr = at;
            p->sector = s;
            p->where = (unsigned char) (128 | data << 2 | (link >= 0 ? link : data == 1 ? 0 : 1));
            p->used = 1;
            d->logicals++;
        }
        uint64_t next = link < 0 ? 0 : base + dl_le32 (s + 446 + 16 * link + 8);
        if (data < 0)
            free (s);
        /* A chain that comes back would never end. */
        if (next <= base)
            return;
        for (int i = 0; i <= steps; i++)
            if (seen[i] == next)
                return;
        at = next;
    }
    dl_note ("Omitting partitions after #%d. They will be deleted if you save this partition table.", d->logicals + 4);
}

static int
dl_read_dos (struct dl_disk *d)
{
    if (dl_slots (d, DL_DOS_SLOTS))
        return -1;
    d->label = DL_DOS;
    d->dos_id = dl_le32 (d->mbr + 440);
    d->ext = -1;
    for (int i = 0; i < 4; i++) {
        dl_dos_entry (&d->part[i], d->mbr + 446 + 16 * i, 0);
        if (!dl_is_extended (d->part[i].type))
            continue;
        if (d->ext < 0)
            d->ext = i;
        else if (d->ext)                        /* the original is silent after entry 1 */
            dl_note ("Ignoring extra extended partition %d", i + 1);
    }
    if (d->ext >= 0 && !d->part[d->ext].start)
        dl_note ("Bad offset in primary extended partition.");
    else if (d->ext >= 0)
        dl_read_logicals (d);
    if (d->last > UINT32_MAX - 1)
        d->last = UINT32_MAX - 1;
    return 0;
}

/* Sectors the N entries of a GPT take. */
static inline uint64_t
dl_gpt_sectors (const struct dl_disk *d, uint32_t n)
{
    return ((uint64_t) n * 128 + d->sector - 1) / d->sector;
}

/* Sectors the list of D takes; EXACT: its entries can be larger. */
static inline uint64_t
dl_gpt_span (const struct dl_disk *d)
{
    return ((uint64_t) d->slots * dl_le32 (d->header + 84) + d->sector - 1) / d->sector;
}

/* The header at sector AT, if it is one; its entries go to ENTRIES. Without
   ENTRIES they are not looked at. */
static unsigned char *
dl_read_header (struct dl_disk *d, uint64_t at, unsigned char **entries)
{
    unsigned char *h = calloc (1, d->sector), *e = NULL, *copy;
    uint32_t size, count, each;
    if (entries)
        *entries = NULL;
    if (!h || dl_read (d, at, h, d->sector) || memcmp (h, "EFI PART", 8))
        goto bad;
    size = dl_le32 (h + 12);
    if (size < 92 || size > d->sector || !(copy = malloc (size)))
        goto bad;
    memcpy (copy, h, size);
    memset (copy + 16, 0, 4);
    int right = bos_crc32 (0, copy, size) == dl_le32 (h + 16);
    free (copy);
    count = dl_le32 (h + 80);
    each = dl_le32 (h + 84);
    int fits = dl_le64 (h + 24) == at && count <= 1 << 16
               && (d->exact ? each >= 128 && each <= 512 && each % 8 == 0 : each == 128)
               && dl_le64 (h + 40) <= dl_le64 (h + 48) && dl_le64 (h + 48) < d->sectors;
    if (!right || !count || !each || (uint64_t) count * each > 1 << 25 || (!fits && d->exact < 2))
        goto bad;                       /* 1 << 25: no list of a copy that fits is longer */
    if (!entries)
        return h;
    e = malloc ((size_t) count * each);
    if (!e || dl_read (d, dl_le64 (h + 72), e, (size_t) count * each)
        || bos_crc32 (0, e, (size_t) count * each) != dl_le32 (h + 88))
        goto bad;
    *entries = e;
    return h;
bad:
    free (h);
    free (e);
    return NULL;
}

static int
dl_read_gpt (struct dl_disk *d, int writable)
{
    unsigned char *e, *e2 = NULL, *h = dl_read_header (d, 1, &e), *h2 = NULL, **list2 = h && d->exact ? NULL : &e2;
    uint64_t end = d->sectors - 1, where = h && dl_le64 (h + 32) < d->sectors ? dl_le64 (h + 32) : end;
    if (d->sectors > 2) {
        h2 = dl_read_header (d, where, list2);
        if (!h2 && where != end)
            h2 = dl_read_header (d, where = end, list2);
    }
    if (!h && !h2)
        return -1;
    if (!h)
        dl_note ("The primary GPT table is corrupt, but the backup appears OK, so that will be used.");
    else if (!h2)
        dl_note ("The backup GPT table is corrupt, but the primary appears OK, so that will be used.");
    else if (where != end) {
        dl_note ("The backup GPT table is not on the end of the device.%s",
                 writable ? " This problem will be corrected by write." : "");
        d->misplaced = 1;
    }
    unsigned char *use = h ? h : h2, *list = h ? e : e2;
    uint32_t count = dl_le32 (use + 80), each = dl_le32 (use + 84);
    if (dl_slots (d, (int) count)) {
        free (h), free (h2), free (e), free (e2);
        return -1;
    }
    d->label = DL_GPT;
    d->first = dl_le64 (use + 40);
    d->last = dl_le64 (use + 48);
    d->backup = h2 && !writable ? where : end;
    if (d->misplaced && writable)
        d->last = end - dl_gpt_sectors (d, count) - 1;
    memcpy (d->gpt_id, use + 56, 16);
    for (uint32_t i = 0; i < count; i++) {
        static const unsigned char none[16];
        const unsigned char *x = list + (size_t) each * i;
        struct dl_part *p = &d->part[i];
        if (!memcmp (x, none, 16))
            continue;
        p->used = 1;
        memcpy (p->kind, x, 16);
        memcpy (p->uuid, x + 16, 16);
        p->start = dl_le64 (x + 32);
        p->size = dl_le64 (x + 40) + 1 - p->start;
        p->attrs = dl_le64 (x + 48);
        for (int k = 0; k < 36; k++)
            p->name[k] = (uint16_t) (x[56 + 2 * k] | x[57 + 2 * k] << 8);
    }
    d->header = use;
    if (h)
        free (h2);
    free (e), free (e2);
    return 0;
}

/* Is sector 0 the one before a GPT? */
static int
dl_protective (const struct dl_disk *d)
{
    if (d->mbr[510] != 0x55 || d->mbr[511] != 0xaa)
        return 0;
    for (int i = 0; i < 4; i++) {
        unsigned char *e = d->mbr + 446 + 16 * i;
        uint64_t all = d->sectors - 1 > UINT32_MAX ? UINT32_MAX : d->sectors - 1;
        if (e[4] != 0xee || dl_le32 (e + 8) != 1)
            continue;
        if (dl_le32 (e + 12) != all && dl_le32 (e + 12) != UINT32_MAX) {
            dl_note ("GPT PMBR size mismatch (%lu != %llu) will be corrected by write.",
                     (unsigned long) dl_le32 (e + 12), (unsigned long long) all);
            dl_put (e + 12, all, 4);
        }
        return 1;
    }
    return 0;
}

/* The only kind of table to look for: DL_DOS, DL_GPT, another value for none
   of the two; 0 for both. */
static int dl_only;

/* Open PATH and find its size; an errno. SECTOR 0: what the device says. */
static int
dl_start (struct dl_disk *d, const char *path, int writable, uint32_t sector)
{
    struct stat st;
    memset (d, 0, sizeof *d);
    d->path = path;
    d->ext = -1;
    d->fd = open (path, (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (d->fd < 0)
        return errno;
    d->sector = d->physical = d->io_min = d->io_opt = 512;
    if (fstat (d->fd, &st)) {
        int error = errno;
        dl_close (d);
        return error;
    }
    if (S_ISBLK (st.st_mode)) {
        int n = 0;
        unsigned u = 0;
        uint64_t size = 0;
        if (!ioctl (d->fd, BLKSSZGET, &n) && n >= 512)
            d->sector = (uint32_t) n;
        d->physical = !ioctl (d->fd, BLKPBSZGET, &u) && u ? u : d->sector;
        d->io_min = !ioctl (d->fd, BLKIOMIN, &u) && u ? u : d->physical;
        d->io_opt = !ioctl (d->fd, BLKIOOPT, &u) && u ? u : d->io_min;
        if (!ioctl (d->fd, BLKGETSIZE64, &size))
            d->bytes = size;
    } else if (S_ISREG (st.st_mode)) {
        d->regular = 1;
        d->bytes = (uint64_t) st.st_size;
    } else {
        dl_close (d);
        return S_ISDIR (st.st_mode) ? EISDIR : EINVAL;
    }
    if (sector) {
        d->sector = sector;
        d->physical = d->io_min = d->io_opt = sector;
    }
    d->sectors = d->bytes / d->sector;
    d->mbr = calloc (1, d->sector);
    if (!d->mbr) {
        dl_close (d);
        return ENOMEM;
    }
    return 0;
}

/* The same, and read its table. */
static int
dl_open (struct dl_disk *d, const char *path, int writable, uint32_t sector)
{
    int error = dl_start (d, path, writable, sector);
    if (error)
        return error;
    d->bytes = d->sectors * d->sector;
    if (dl_read (d, 0, d->mbr, d->sector)) {
        error = errno ? errno : EINVAL;
        dl_close (d);
        return error;
    }
    dl_defaults (d, 0);
    if ((!dl_only || dl_only == DL_GPT) && dl_protective (d) && !dl_read_gpt (d, writable))
        return 0;
    dl_clear (d);
    if ((!dl_only || dl_only == DL_DOS) && d->mbr[510] == 0x55 && d->mbr[511] == 0xaa && dl_read_dos (d)) {
        dl_close (d);
        return ENOMEM;
    }
    return 0;
}

/* ---- making and writing ---- */

/* Sector N as cylinder, head and sector of the geometry 255, 63. */
static void
dl_chs (uint64_t n, unsigned *c, unsigned *h, unsigned *s)
{
    *c = (unsigned) (n / (255 * 63));
    *h = (unsigned) (n / 63 % 255);
    *s = (unsigned) (n % 63 + 1);
}

static void
dl_put_chs (unsigned char *p, uint64_t n)
{
    unsigned c, h, s;
    dl_chs (n, &c, &h, &s);
    if (n / (255 * 63) > 1023)
        c = 1023, h = 254, s = 63;
    p[0] = (unsigned char) h;
    p[1] = (unsigned char) (s | (c >> 8 & 3) << 6);
    p[2] = (unsigned char) c;
}

static void
dl_put_entry (unsigned char *e, uint64_t base, uint64_t start, uint64_t size, int type, int boot)
{
    e[0] = (unsigned char) boot;
    dl_put_chs (e + 1, start);
    e[4] = (unsigned char) type;
    dl_put_chs (e + 5, start + size - 1);
    dl_put (e + 8, start - base, 4);
    dl_put (e + 12, size, 4);
}

static int
dl_new_dos (struct dl_disk *d, uint32_t id)
{
    dl_clear (d);
    if (dl_slots (d, DL_DOS_SLOTS))
        return -1;
    memset (d->mbr + 440, 0, d->sector - 440);    /* a boot loader stays */
    d->mbr[510] = 0x55;
    d->mbr[511] = 0xaa;
    d->label = DL_DOS;
    d->dos_id = id;
    if (d->last > UINT32_MAX - 1)
        d->last = UINT32_MAX - 1;
    return 0;
}

static int
dl_new_gpt (struct dl_disk *d, const unsigned char *id)
{
    uint64_t each = dl_gpt_sectors (d, 128);
    if (d->sectors < 2 * each + 4)
        return errno = ENOSPC, -1;
    dl_clear (d);
    if (dl_slots (d, 128) || !(d->header = calloc (1, d->sector)))
        return -1;
    memset (d->mbr + 440, 0, d->sector - 440);
    d->mbr[447 + 1] = 2;
    d->mbr[450] = 0xee;
    memset (d->mbr + 451, 0xff, 3);
    dl_put (d->mbr + 454, 1, 4);
    dl_put (d->mbr + 458, d->sectors - 1 > UINT32_MAX ? UINT32_MAX : d->sectors - 1, 4);
    d->mbr[510] = 0x55;
    d->mbr[511] = 0xaa;
    d->label = DL_GPT;
    memcpy (d->gpt_id, id, 16);
    d->backup = d->sectors - 1;
    d->last = d->sectors - each - 2;
    if (d->first < each + 2)
        d->first = each + 2;
    memcpy (d->header, "EFI PART\0\0\1\0\134\0\0", 16);
    dl_put (d->header + 72, 2, 8);
    dl_put (d->header + 84, 128, 4);
    return 0;
}

static int
dl_write_dos (struct dl_disk *d)
{
    dl_put (d->mbr + 440, d->dos_id, 4);
    for (int i = 0; i < 4; i++) {
        const struct dl_part *p = &d->part[i];
        unsigned char *e = d->mbr + 446 + 16 * i, was[16];
        memcpy (was, e, 16);
        if (!p->used)
            memset (e, 0, 16);
        else if (dl_le32 (was + 8) == p->start && dl_le32 (was + 12) == p->size) {
            e[0] = p->boot;             /* cylinders and heads stay */
            e[4] = p->type;
        } else
            dl_put_entry (e, 0, p->start, p->size, p->type, p->boot);
    }
    if (d->ext >= 0) {
        uint64_t base = d->part[d->ext].start;
        if (!d->logicals) {
            unsigned char *s = calloc (1, d->sector);
            if (!s)
                return -1;
            s[510] = 0x55;
            s[511] = 0xaa;
            int bad = dl_write (d, base, s, d->sector);
            free (s);
            if (bad)
                return -1;
        }
        for (int i = 0; i < d->logicals; i++) {
            struct dl_part *p = &d->part[4 + i], *next = i + 1 < d->logicals ? p + 1 : NULL;
            if (!p->sector && !(p->sector = calloc (1, d->sector)))
                return -1;
            int data = p->where ? p->where >> 2 & 3 : 0, link = p->where ? p->where & 3 : 1;
            unsigned char *e = p->sector + 446 + 16 * data, *to = p->sector + 446 + 16 * link;
            dl_put_entry (e, p->ebr, p->start, p->size, p->type, p->boot);
            if (!next)
                memset (to, 0, 16);
            else if (!dl_is_extended (to[4]) || !dl_le32 (to + 12) || base + dl_le32 (to + 8) != next->ebr)
                dl_put_entry (to, base, next->ebr, next->start + next->size - next->ebr, 5, 0);
            p->sector[510] = 0x55;
            p->sector[511] = 0xaa;
            if (dl_write (d, p->ebr, p->sector, d->sector))
                return -1;
        }
    }
    return dl_write (d, 0, d->mbr, d->sector);
}

static int
dl_write_gpt (struct dl_disk *d)
{
    unsigned char *h = d->header, *h2 = malloc (d->sector);
    uint32_t each = dl_le32 (h + 84);
    size_t n = (size_t) d->slots * each;
    uint64_t span = dl_gpt_span (d), at = dl_le64 (h + 72);
    unsigned char *list = calloc (span, d->sector);
    int rc = -1;
    if (!list || !h2)
        goto out;
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        unsigned char *x = list + (size_t) each * i;
        if (!p->used)
            continue;
        memcpy (x, p->kind, 16);
        memcpy (x + 16, p->uuid, 16);
        dl_put (x + 32, p->start, 8);
        dl_put (x + 40, p->start + p->size - 1, 8);
        dl_put (x + 48, p->attrs, 8);
        for (int k = 0; k < 36; k++)
            dl_put (x + 56 + 2 * k, p->name[k], 2);
    }
    uint32_t size = dl_le32 (h + 12), crc = bos_crc32 (0, list, n);
    dl_put (h + 40, d->first, 8);
    dl_put (h + 48, d->last, 8);
    memcpy (h + 56, d->gpt_id, 16);
    dl_put (h + 80, (uint64_t) d->slots, 4);
    dl_put (h + 88, crc, 4);
    memcpy (h2, h, d->sector);
    /* In a header that was the second one, AT is the place of the second list. */
    if (at < 2 || (d->exact ? dl_le64 (h + 24) > 1 : at >= d->first))
        at = 2;
    dl_put (h + 24, 1, 8);
    dl_put (h + 32, d->backup, 8);
    dl_put (h + 72, at, 8);
    dl_put (h2 + 24, d->backup, 8);
    dl_put (h2 + 32, 1, 8);
    dl_put (h2 + 72, d->backup - span, 8);
    dl_put (h + 16, 0, 4);
    dl_put (h2 + 16, 0, 4);
    dl_put (h + 16, bos_crc32 (0, h, size), 4);
    dl_put (h2 + 16, bos_crc32 (0, h2, size), 4);
    if (!d->exact)
        n = span * d->sector;
    /* The second copy first: one of the two is whole at any time. */
    const struct { uint64_t at; const void *from; size_t n; } todo[] = {
        { d->backup - span, list, n }, { d->backup, h2, d->sector }, { 0, NULL, 0 },
        { at, list, n }, { 1, h, d->sector }, { 0, d->mbr, d->sector }
    };
    for (d->step = 0; d->step < 6; d->step++)
        if (todo[d->step].from ? dl_write (d, todo[d->step].at, todo[d->step].from, todo[d->step].n)
                               : d->exact && fsync (d->fd))
            goto out;
    rc = 0;
out:
    free (list);
    free (h2);
    return rc;
}

static int
dl_commit (struct dl_disk *d)
{
    int bad = d->label == DL_DOS ? dl_write_dos (d) : dl_write_gpt (d);
    if (!bad && fsync (d->fd) && errno != EINVAL)
        bad = -1;
    return bad;
}

/* ---- free room ---- */

struct dl_range { uint64_t from, to; };         /* both included */

static int
dl_by_start (const void *a, const void *b)
{
    const struct dl_range *x = a, *y = b;
    return x->from < y->from ? -1 : x->from > y->from;
}

/* The free ranges into OUT (room for slots + 1): of the disk, or with INSIDE
   of the extended partition. The partition SKIP counts as free; without one
   the ranges are for a new partition, and the sectors in front of a logical
   one go with it, for its link. */
static int
dl_free (const struct dl_disk *d, int inside, int skip, struct dl_range *out)
{
    int n = 0, count = 0;
    uint64_t at = d->first, end = d->last;
    int from = 0, to = d->label == DL_DOS ? 4 : d->slots;
    if (inside) {
        at = d->part[d->ext].start;
        end = at + d->part[d->ext].size - 1;
        from = 4, to = 4 + d->logicals;
    }
    struct dl_range *used = malloc (((size_t) (to - from) + 1) * sizeof *used);
    if (!used)
        return 0;
    for (int i = from; i < to; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used || !p->size || i == skip)
            continue;
        uint64_t front = p->start;
        if (inside) {
            if (skip < 0)
                front = p->start > at + d->first ? p->start - d->first : at;
            /* New partitions use the current spacing even if an earlier
               link was written farther back. Resizing uses the actual link. */
            else if (p->ebr > at && p->ebr < front)
                front = p->ebr;
        }
        used[n++] = (struct dl_range) { front, p->start + p->size - 1 };
    }
    qsort (used, (size_t) n, sizeof *used, dl_by_start);
    for (int i = 0; i < n && at <= end; i++) {
        if (used[i].from > at)
            out[count++] = (struct dl_range) { at, used[i].from - 1 < end ? used[i].from - 1 : end };
        if (used[i].to >= at)
            at = used[i].to + 1;
    }
    if (at <= end)
        out[count++] = (struct dl_range) { at, end };
    free (used);
    return count;
}

static inline uint64_t
dl_up (const struct dl_disk *d, uint64_t n)
{
    return (n + d->grain - 1) / d->grain * d->grain;
}

static inline uint64_t
dl_down (const struct dl_disk *d, uint64_t n)
{
    return n / d->grain * d->grain;
}

#endif
