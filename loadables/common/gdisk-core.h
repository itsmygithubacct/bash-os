/* SPDX-License-Identifier: MIT */
/* Shared by the four GPT fdisk front ends. All state lives in the
   bos_run_apart child. Disk addresses here are inclusive logical LBAs. */
#ifndef BOS_GDISK_CORE_H
#define BOS_GDISK_CORE_H
#include <inttypes.h>
#include <limits.h>
#include <sys/sysmacros.h>
#include "disk-label.h"
#include "disk-show.h"
#include "gdisk-types.h"

#define U64 "%" PRIu64
static struct dl_disk disk;
static int converted, hybrid, expanded_mbr, align_end, damaged;
static int alt_screen;
static const char completed[] = "The operation has completed successfully.";

static void __attribute__ ((noreturn))
finish (int status)
{
    if (alt_screen)
        fputs ("\033[0m\033[?1049l", stdout);
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static char *
ask (const char *prompt)
{
    static char line[4096];
    fputs (prompt, stdout);
    fflush (stdout);
    if (!fgets (line, sizeof line, stdin))
        finish (5);
    size_t n = strcspn (line, "\r\n");
    if (n == sizeof line - 1)
        finish (5);
    line[n] = 0;
    return line;
}

static int
confirm (const char *prompt)
{
    for (;;) {
        int c = tolower ((unsigned char) *ask (prompt));
        if (c == 'n' || c == 'y')
            return c == 'y';
        prompt = "Your option? (Y/N): ";
    }
}

static const char *
device_prompt (void)
{
    char *s = ask ("Type device filename, or press <Enter> to exit: ");
    if (!*s)
        finish (0);
    return savestring (s);
}

static void
open_error (const char *path, int error)
{
    fflush (stdout);
    if (error == EISDIR) {
        fprintf (stderr, "The specified path is a directory!\n");
        return;
    }
    fprintf (stderr, "Problem opening %s for reading! Error is %d.\n", path, error);
    if (error == ENOENT)
        fprintf (stderr, "The specified file does not exist!\n");
    if (error == EACCES)
        fprintf (stderr, "You must run this program as root or use sudo!\n");
}

static const struct gd_type *
part_type (const struct dl_part *p)
{
    char guid[37];
    dl_guid_text (p->kind, guid);
    const struct gd_type *t = gd_types;
    while (t->guid && strcmp (guid, t->guid))
        t++;
    return t;
}

static const struct gd_type *
by_code (unsigned code)
{
    const struct gd_type *t = gd_types;
    while (t->guid && code != t->code)
        t++;
    return t;
}

static void
list_types (void)
{
    int i = 0;
    for (; gd_types[i].guid; i++)
        printf ("%04x %-34.34s%s", gd_types[i].code, gd_types[i].name, i % 2 ? "\n" : "  ");
    if (i % 2)
        putchar ('\n');
}

static int
set_type (struct dl_part *p, const char *s)
{
    if (!dl_guid_read (s, p->kind))
        return 1;
    char *end;
    unsigned long code = strtoul (s, &end, 16);
    if (*end || !code || code > 65535)
        return 0;
    const struct gd_type *t = by_code ((unsigned) code);
    if (!t->guid) {
        t = by_code (0x8300);
        printf ("Exact type match not found for type code %04lX; assigning type code for\n'%s'\n", code, t->name);
    }
    return !dl_guid_read (t->guid, p->kind);
}

static void
rename_part (struct dl_part *p, const char *s)
{
    memset (p->name, 0, sizeof p->name);
    for (int i = 0; i < 36 && *s; i++) {
        unsigned v = (unsigned char) *s++;
        int n = v < 128 ? 0 : v < 224 ? 1 : v < 240 ? 2 : 3;
        if (n)
            v &= 63u >> n;
        while (n-- && (*s & 192) == 128)
            v = (v << 6) | (*s++ & 63);
        if (v >= 65536 && v <= 0x10ffff && i < 35) {
            v -= 65536;
            p->name[i++] = (uint16_t) (0xd800 + (v >> 10));
            v = 0xdc00 + (v & 1023);
        }
        p->name[i] = (uint16_t) v;
    }
}

static void
protect (void)
{
    memset (disk.mbr + 446, 0, 64);
    uint64_t last = disk.sectors - 1;
    dl_put_entry (disk.mbr + 446, 0, 1, last > UINT32_MAX ? UINT32_MAX : last, 0xee, 0);
    disk.mbr[510] = 0x55;
    disk.mbr[511] = 0xaa;
    hybrid = expanded_mbr = 0;
}

static void
fresh (void)
{
    unsigned char id[16];
    dl_guid_new (id);
    if (dl_new_gpt (&disk, id))
        finish (2);
    disk.first = 2 + dl_gpt_sectors (&disk, 128);
    protect ();
    damaged = 0;
}

static void
scan (const char *mbr, const char *gpt)
{
    printf ("Partition table scan:\n  MBR: %s\n  BSD: not present\n  APM: not present\n  GPT: %s\n\n", mbr, gpt);
}

static void
conversion_notice (void)
{
    puts ("\n***************************************************************\n"
          "Found invalid GPT and valid MBR; converting MBR to GPT format\nin memory. \n"
          "***************************************************************\n");
}

static void
unpack_entries (unsigned char *buf, unsigned count)
{
    for (unsigned i = 0; i < count; i++) {
        unsigned char *e = buf + 128 * i;
        struct dl_part *p = disk.part + i;
        if (!memcmp (e, (unsigned char[16]) { 0 }, 16))
            continue;
        p->used = 1;
        memcpy (p->kind, e, 16);
        memcpy (p->uuid, e + 16, 16);
        p->start = dl_le64 (e + 32);
        p->size = dl_le64 (e + 40) - p->start + 1;
        p->attrs = dl_le64 (e + 48);
        for (int j = 0; j < 36; j++)
            p->name[j] = (uint16_t) (e[56 + 2 * j] | e[57 + 2 * j] << 8);
    }
}

/* dl_read_header validates both CRCs. Distinguish an invalid header
   from a damaged array for the recovery diagnostics. */
enum { GOOD, MAIN_HEADER, ALT_HEADER, MAIN_ARRAY, ALT_ARRAY };
static int fault, original_gpt;

static int
intact_header (uint64_t where)
{
    unsigned char h[92];
    if (dl_read (&disk, where, h, sizeof h) || memcmp (h, "EFI PART", 8) || dl_le32 (h + 12) != sizeof h)
        return 0;
    uint32_t crc = dl_le32 (h + 16);
    dl_put (h + 16, 0, 4);
    return crc == bos_crc32 (0, h, sizeof h);
}

static int
load_gpt (void)
{
    unsigned char *entries, *alt_entries;
    unsigned char *h = dl_read_header (&disk, 1, &entries);
    uint64_t end = disk.sectors - 1;
    uint64_t at = h && dl_le64 (h + 32) > 1 && dl_le64 (h + 32) <= end ? dl_le64 (h + 32) : end;
    unsigned char *alt = dl_read_header (&disk, at, &alt_entries);
    if (!h && !alt) {
        unsigned char sig[8];
        damaged = (!dl_read (&disk, 1, sig, 8) && !memcmp (sig, "EFI PART", 8))
                  || (!dl_read (&disk, end, sig, 8) && !memcmp (sig, "EFI PART", 8));
        return 0;
    }
    if (!h) {
        fault = intact_header (1) ? MAIN_ARRAY : MAIN_HEADER;
        h = alt;
        entries = alt_entries;
        dl_put (h + 72, 2, 8);
    } else {
        if (!alt)
            fault = intact_header (at) ? ALT_ARRAY : ALT_HEADER;
        free (alt);
        free (alt_entries);
    }
    disk.header = h;
    disk.label = DL_GPT;
    disk.backup = at;
    disk.misplaced = at != end;
    disk.first = dl_le64 (h + 40);
    disk.last = dl_le64 (h + 48);
    memcpy (disk.gpt_id, h + 56, 16);
    if (dl_slots (&disk, (int) dl_le32 (h + 80)))
        finish (2);
    unpack_entries (entries, (unsigned) disk.slots);
    free (entries);
    return 1;
}

static void
report_fault (void)
{
    if (fault == MAIN_HEADER)
        fputs ("\aCaution: invalid main GPT header, but valid backup; regenerating main header\n"
               "from backup!\n\n\aWarning: Invalid CRC on main header data; loaded backup partition table.\n", stderr);
    if (fault == ALT_HEADER)
        fputs ("\aCaution: invalid backup GPT header, but valid main header; regenerating\n"
               "backup header from main header.\n\n", stderr);
    if (fault == MAIN_ARRAY) {
        puts ("Caution! After loading partitions, the CRC doesn't check out!");
        fflush (stdout);
        fputs ("\aWarning! Main partition table CRC mismatch! Loaded backup partition table\n"
               "instead of main partition table!\n\n", stderr);
    }
    if (fault == ALT_ARRAY)
        fputs ("Warning! Main and backup partition tables differ! Use the 'c' and 'e' options\n"
               "on the recovery & transformation menu to examine the two tables.\n\n", stderr);
    fprintf (stderr, "Warning! One or more CRCs don't match. You should repair the disk!\n"
             "Main header: %s\nBackup header: %s\nMain partition table: %s\nBackup partition table: %s\n\n",
             fault == MAIN_HEADER ? "ERROR" : "OK", fault == ALT_HEADER ? "ERROR" : "OK",
             fault == MAIN_ARRAY ? "ERROR" : "OK", fault == ALT_ARRAY ? "ERROR" : "OK");
}

static void
short_sector_warning (int times)
{
    while (times--)
        fputs ("Warning: File size is not a multiple of 512 bytes! Misbehavior is likely!\n\a", stderr);
}

static int
read_disk (const char *path, int verbose)
{
    /* Inspect GPT independently of the protective MBR. A hybrid MBR
       intentionally covers only part of the disk. */
    dl_only = -1;
    int err = dl_open (&disk, path, 0, 0);
    struct stat st = { 0 };
    int regular = !stat (path, &st) && S_ISREG (st.st_mode);
    if (err && (err != EINVAL || !regular)) {
        open_error (path, err);
        return 0;
    }
    fflush (stdout);
    if (regular && st.st_size % 512)
        short_sector_warning (3);
    if (err && !st.st_size)
        fputs ("Problem reading disk in BasicMBRData::ReadMBRData()!\n", stderr);
    for (uint64_t i = disk.sectors; i < 2; i++)
        fputs ("Warning! Read error 25; strange behavior now likely!\n", stderr);
    if (err) {
        if (verbose)
            scan (st.st_size ? "not present" : "MBR only", "not present");
        if (!st.st_size)
            conversion_notice ();
    }
    int mbr = !err && disk.mbr[510] == 85 && disk.mbr[511] == 170, ee = 0, other = 0;
    for (int i = 0; mbr && i < 4; i++) {
        int type = disk.mbr[450 + 16 * i];
        if (type == 238) ee++;
        else if (type) other++;
    }
    hybrid = ee && other;
    int gpt = original_gpt = !err && disk.sectors > 2 && load_gpt ();
    if (fault) {
        fflush (stdout);
        report_fault ();
    }
    if (!err && verbose)
        scan (!mbr ? "not present" : hybrid ? "hybrid" : ee ? "protective" : "MBR only",
              fault ? "damaged" : gpt ? "present" : "not present");
    if (disk.sectors < 2 * dl_gpt_sectors (&disk, 128) + 4) {
        if (!err || st.st_size)
            puts ("Creating new GPT entries in memory.");
        printf ("Disk is too small to hold GPT data (" U64 " sectors)! Aborting!\n", disk.sectors);
        return 0;
    }
    if (gpt) {
        if (fault)
            puts ("\a\a****************************************************************************\n"
                  "Caution: Found protective or hybrid MBR and corrupt GPT. Using GPT, but disk\n"
                  "verification and recovery are STRONGLY recommended.\n"
                  "****************************************************************************");
        else if (!mbr)
            puts ("\aFound valid GPT with corrupt MBR; using GPT and will write new\nprotective MBR on save.");
        else if (verbose)
            printf ("Found valid GPT with %s MBR; using GPT.\n", hybrid ? "hybrid" : "protective");
        if (dl_le64 (disk.header + 24) != 1)
            dl_put (disk.header + 72, 2, 8);
        if (!ee)
            protect ();
    } else if (mbr && !ee) {
        conversion_notice ();
        if (dl_read_dos (&disk))
            return 0;
        struct dl_part saved[DL_DOS_SLOTS];
        memcpy (saved, disk.part, sizeof saved);
        fresh ();
        converted = 1;
        for (int i = 0; i < DL_DOS_SLOTS; i++) {
            if (!saved[i].used || dl_is_extended (saved[i].type))
                continue;
            struct dl_part *p = disk.part + i;
            p->used = 1;
            p->start = saved[i].start;
            p->size = saved[i].size;
            unsigned code = (unsigned) saved[i].type << 8;
            switch (saved[i].type) {
            case 0x01: case 0x04: case 0x06: case 0x07: case 0x0b: case 0x0c: case 0x0e:
            case 0x11: case 0x14: case 0x16: case 0x17: case 0x1b: case 0x1c: case 0x1e:
                code = 0x0700;
                break;
            case 0xa9: code = 0xa500; break;
            }
            char text[8];
            snprintf (text, sizeof text, "%04X", code);
            set_type (p, text);
            dl_guid_new (p->uuid);
            rename_part (p, part_type (p)->name);
        }
    } else {
        puts ("Creating new GPT entries in memory.");
        int corrupt = damaged;
        fresh ();
        damaged = corrupt;
    }
    disk.grain = (1u << 20) / disk.sector;
    if (!disk.grain)
        disk.grain = 1;
    for (int i = 0; i < disk.slots; i++)
        if (disk.part[i].used)
            while (disk.part[i].start % disk.grain)
                disk.grain /= 2;
    return 1;
}

static const char *
size_text (uint64_t sectors)
{
    static char buf[8][40];
    static unsigned index;
    char *s = buf[index++ % 8];
    const char *units[] = { "bytes", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
    double value = (double) sectors * disk.sector;
    int k = 0;
    while (value > 1024 && k < 6)
        value /= 1024, k++;
    snprintf (s, 40, k ? "%.1f %s" : "%.0f %s", value, units[k]);
    return s;
}

struct space {
    uint64_t first, last, aligned, largest, total;
    int count;
};

static struct space
room (uint64_t containing)
{
    struct space s = { 0 };
    struct dl_range *r = xmalloc (((size_t) disk.slots + 1) * sizeof *r);
    s.count = dl_free (&disk, 0, -1, r);
    for (int i = 0; i < s.count; i++) {
        uint64_t len = r[i].to - r[i].from + 1;
        s.total += len;
        if (containing ? (r[i].from <= containing && containing <= r[i].to) : len > s.largest) {
            s.largest = len;
            s.first = r[i].from;
            s.last = r[i].to;
            s.aligned = dl_up (&disk, s.first);
            if (s.aligned > s.last)
                s.aligned = s.first;
        }
    }
    free (r);
    return s;
}

static void
show_table (void)
{
    struct space s = room (0);
    uint64_t table = dl_le64 (disk.header + 72);
    char id[37], name[160];
    printf ("Disk %s: " U64 " sectors, %s\n", disk.path, disk.sectors, size_text (disk.sectors));
    if (!disk.regular) {
        struct stat st;
        if (!fstat (disk.fd, &st)) {
            char path[96], model[128];
            snprintf (path, sizeof path, "/sys/dev/block/%u:%u/device/model",
                      major (st.st_rdev), minor (st.st_rdev));
            FILE *f = fopen (path, "r");
            if (f) {
                if (fgets (model, sizeof model, f))
                    printf ("Model: %.*s\n", (int) strcspn (model, "\n"), model);
                fclose (f);
            }
        }
    }
    if (disk.regular)
        printf ("Sector size (logical): %u bytes\n", disk.sector);
    else
        printf ("Sector size (logical/physical): %u/%u bytes\n", disk.sector, disk.physical);
    printf ("Disk identifier (GUID): %s\nPartition table holds up to %d entries\n",
            dl_guid_text (disk.gpt_id, id), disk.slots);
    printf ("Main partition table begins at sector " U64 " and ends at sector " U64 "\n",
            table, table + dl_gpt_sectors (&disk, (unsigned) disk.slots) - 1);
    printf ("First usable sector is " U64 ", last usable sector is " U64 "\n"
            "Partitions will be aligned on " U64 "-sector boundaries\n"
            "Total free space is " U64 " sectors (%s)\n\n",
            disk.first, disk.last, disk.grain, s.total, size_text (s.total));
    puts ("Number  Start (sector)    End (sector)  Size       Code  Name");
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        if (p->used)
            printf ("%4d%16" PRIu64 "%16" PRIu64 "   %-12s%04X  %s\n", i + 1, p->start,
                    p->start + p->size - 1, size_text (p->size), part_type (p)->code, ds_name (p, name));
    }
}

static struct dl_part *
slot (int number)
{
    return number > 0 && number <= disk.slots ? disk.part + number - 1 : NULL;
}

static void
info (int n)
{
    struct dl_part *p = slot (n);
    if (!p || !p->used) {
        printf ("Partition #%d does not exist.\n", n);
        return;
    }
    char text[160];
    uint64_t end = p->start + p->size - 1;
    printf ("Partition GUID code: %s (%s)\n", dl_guid_text (p->kind, text), part_type (p)->name);
    printf ("Partition unique GUID: %s\n", dl_guid_text (p->uuid, text));
    printf ("First sector: " U64 " (at %s)\nLast sector: " U64 " (at %s)\n",
            p->start, size_text (p->start), end, size_text (end));
    printf ("Partition size: " U64 " sectors (%s)\nAttribute flags: %016" PRIX64 "\nPartition name: '%s'\n",
            p->size, size_text (p->size), p->attrs, ds_name (p, text));
}

static int
sort_part (const void *a, const void *b)
{
    const struct dl_part *x = a, *y = b;
    if (!!x->used != !!y->used)
        return !!y->used - !!x->used;
    return x->start < y->start ? -1 : x->start > y->start;
}

/* Never commit overlapping partitions or metadata, including when a
   backup was made for a larger device. */
static int
valid_layout (void)
{
    uint64_t len = dl_gpt_sectors (&disk, (unsigned) disk.slots);
    uint64_t main_at = dl_le64 (disk.header + 72);
    if (damaged || main_at < 2 || main_at >= disk.first || disk.first - main_at < len
        || disk.first > disk.last || disk.backup >= disk.sectors
        || disk.backup <= disk.last || disk.backup - disk.last <= len)
        return 0;
    struct dl_range *r = xmalloc ((size_t) disk.slots * sizeof *r);
    int n = 0, ok = 1;
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        if (!p->used)
            continue;
        if (!p->size || p->start < disk.first || p->start > disk.last || p->size - 1 > disk.last - p->start)
            ok = 0;
        r[n++] = (struct dl_range) { p->start, p->start + p->size - 1 };
    }
    qsort (r, (size_t) n, sizeof *r, dl_by_start);
    for (int i = 1; i < n; i++)
        if (r[i].from <= r[i - 1].to)
            ok = 0;
    free (r);
    return ok;
}

static void
verify (void)
{
    if (!valid_layout ()) {
        puts ("\nProblem: Invalid partition table or overlapping partitions!\n\nIdentified 1 problems!");
        return;
    }
    if (disk.misplaced)
        puts ("\nProblem: The secondary header's self-pointer indicates that it doesn't reside\n"
              "at the end of the disk. If you've added a disk to a RAID array, use the 'e'\n"
              "option on the experts' menu to adjust the secondary header's and partition\n"
              "table's locations.");
    if (dl_le64 (disk.header + 72) != 2)
        printf ("\nWarning: There is a gap between the main metadata (sector 1) and the main\n"
                "partition table (sector " U64 "). This is helpful in some exotic configurations,\n"
                "but is generally ill-advised. Using 'j' on the experts' menu can adjust this\ngap.\n",
                dl_le64 (disk.header + 72));
    if (disk.misplaced || disk.last + 1 + dl_gpt_sectors (&disk, (unsigned) disk.slots) != disk.backup)
        printf ("\nWarning: There is a gap between the secondary partition table (ending at sector\n"
                U64 ") and the secondary metadata (sector " U64 ").\n"
                "This is helpful in some exotic configurations, but is generally ill-advised.\n"
                "Using 'k' on the experts' menu can adjust this gap.\n",
                disk.last + dl_gpt_sectors (&disk, (unsigned) disk.slots), disk.backup);
    if (disk.slots < 128)
        printf ("\nWarning: The size of the partition table (%d bytes) is less than the minimum\n"
                "required by the GPT specification. Most OSes and tools seem to work fine on\n"
                "such disks, but this is a violation of the GPT specification and so may cause\nproblems.\n",
                disk.slots * 128);
    if (fault == MAIN_ARRAY)
        puts ("\nProblem: The CRC for the main partition table is invalid. This table may be\n"
              "corrupt. Consider loading the backup partition table ('c' on the recovery &\n"
              "transformation menu). This report may be a false alarm if you've already\ncorrected other problems.");
    if (fault == ALT_ARRAY)
        puts ("\nCaution: The CRC for the backup partition table is invalid. This table may\n"
              "be corrupt. This program will automatically create a new backup partition\ntable when you save your partitions.");
    int start = 0;
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        if (!p->used)
            continue;
        if (p->start % disk.grain) {
            start = 1;
            printf ("\nCaution: Partition %d doesn't begin on a " U64 "-sector boundary. This may\n"
                    "result in degraded performance on some modern (2009 and later) hard disks.\n", i + 1, disk.grain);
        }
        if ((p->start + p->size) % disk.grain)
            printf ("\nCaution: Partition %d doesn't end on a " U64 "-sector boundary. This may\n"
                    "result in problems with some disk encryption tools.\n", i + 1, disk.grain);
    }
    if (start)
        puts ("\nConsult http://www.ibm.com/developerworks/linux/library/l-4kb-sector-disks/\n"
              "for information on disk alignment.");
    struct space s = room (0);
    if (disk.misplaced || fault == MAIN_ARRAY || fault == ALT_ARRAY)
        puts ("\nIdentified 1 problems!");
    else
        printf ("\nNo problems found. " U64 " free sectors (%s) available in %d\n"
                "segments, the largest of which is " U64 " (%s) in size.\n",
                s.total, size_text (s.total), s.count, s.largest, size_text (s.largest));
}

static int
first_unused (void)
{
    int n = 1;
    while (slot (n) && slot (n)->used)
        n++;
    return n;
}

static uint64_t
sector_input (const char *s, uint64_t def, uint64_t from, uint64_t to, int last)
{
    int sign = *s == '+' || *s == '-' ? *s++ : 0;
    char *tail;
    uint64_t v = strtoull (s, &tail, 10);
    if (!v)
        return def;
    if (*tail) {
        const char *units = "KMGTP", *u = strchr (units, toupper ((unsigned char) *tail));
        if (!u)
            return UINT64_MAX;
        unsigned shift = (unsigned) (u - units + 1) * 10;
        if (v > (UINT64_MAX >> shift))
            return UINT64_MAX;
        v = (v << shift) / disk.sector;
    }
    if (sign == '-')
        return v > to ? UINT64_MAX : to - v;
    if (sign == '+')
        return v > UINT64_MAX - from ? UINT64_MAX : from + v - (unsigned) last;
    return v;
}

static int
create_part (int n, const char *a, const char *b)
{
    struct space s = room (0);
    uint64_t first = sector_input (a, s.aligned, s.aligned, s.last, 0);
    struct space gap = room (first);
    uint64_t end = gap.largest ? gap.last : disk.first - 1;
    uint64_t last = sector_input (b, s.count ? s.last : disk.first - 1, first, end, 1);
    uint64_t aligned = dl_down (&disk, first);
    if (aligned < gap.first || !gap.largest)
        aligned = gap.aligned;
    if (!aligned || aligned > gap.last)
        aligned = first;
    if (first != aligned)
        printf ("Information: Moved requested sector from " U64 " to " U64 " in\n"
                "order to align on " U64 "-sector boundaries.\n", first, aligned, disk.grain);
    if (align_end && last <= disk.last && dl_down (&disk, last + 1) > aligned)
        last = dl_down (&disk, last + 1) - 1;
    struct dl_part *p = slot (n);
    if (!p || p->used || !gap.largest || !first || last < aligned || last > end) {
        fflush (stdout);
        fprintf (stderr, "Could not create partition %d from " U64 " to " U64 "\n", n, first, last);
        return 0;
    }
    *p = (struct dl_part) { .used = 1, .start = aligned, .size = last - aligned + 1 };
    dl_guid_new (p->uuid);
    set_type (p, "8300");
    return 1;
}

static void
relocate (void)
{
    disk.backup = disk.sectors - 1;
    disk.last = disk.backup - dl_gpt_sectors (&disk, (unsigned) disk.slots) - 1;
    disk.misplaced = 0;
    if (!hybrid)
        protect ();
}

static int
resize_table (int count)
{
    int per = (int) disk.sector / 128;
    if (count <= 0 || count > 65536)
        return 0;
    int rounded = (count + per - 1) / per * per;
    if (count != rounded)
        printf ("Adjusting GPT size from %d to %d to fill the sector\n", count, rounded);
    for (int i = rounded; i < disk.slots; i++)
        if (disk.part[i].used)
            return 0;
    uint64_t sectors = dl_gpt_sectors (&disk, (unsigned) rounded);
    uint64_t base = dl_le64 (disk.header + 72);
    if (base >= disk.sectors || disk.sectors - base <= 2 * sectors + 1)
        return 0;
    for (int i = 0; i < disk.slots; i++) {
        const struct dl_part *part = disk.part + i;
        if (part->used && (part->start < base + sectors || part->start + part->size > disk.sectors - sectors - 1))
            return 0;
    }
    struct dl_part *parts = calloc ((size_t) rounded, sizeof *parts);
    if (!parts)
        return 0;
    memcpy (parts, disk.part, (size_t) (rounded < disk.slots ? rounded : disk.slots) * sizeof *parts);
    free (disk.part);
    disk.part = parts;
    disk.slots = rounded;
    disk.first = dl_le64 (disk.header + 72) + dl_gpt_sectors (&disk, (unsigned) rounded);
    relocate ();
    return valid_layout ();
}

static int
writable (void)
{
    struct stat a, b;
    int fd = open (disk.path, O_RDWR | O_CLOEXEC);
    if (fd < 0 || fstat (disk.fd, &a) || fstat (fd, &b) || a.st_dev != b.st_dev || a.st_ino != b.st_ino
        || (disk.regular && (uint64_t) b.st_size / disk.sector != disk.sectors)) {
        if (fd >= 0)
            close (fd);
        fprintf (stderr, "Unable to open device '%s' for writing!\n", disk.path);
        return 0;
    }
    close (disk.fd);
    disk.fd = fd;
    return 1;
}

static void
reread (void)
{
    /* udev can still have the disk open after the last write. */
    int failed = disk.regular || ioctl (disk.fd, BLKRRPART);
    for (int i = 0; !disk.regular && failed && errno == EBUSY && i < 20; i++) {
        usleep (50000);
        failed = ioctl (disk.fd, BLKRRPART);
    }
    if (failed)
        puts ("Warning: The kernel is still using the old partition table.\n"
              "The new table will be used at the next reboot or after you\nrun partprobe(8) or kpartx(8)");
}

/* The gdisk backup stream has three 512-byte blocks (MBR and both
   headers), followed by a single array of 128-byte entries. */
static unsigned char *
pack (void)
{
    size_t length = (size_t) disk.slots * 128;
    unsigned char *buf = calloc (1, 1536 + length + disk.sector);
    if (!buf)
        finish (4);
    memcpy (buf, disk.mbr, 512);
    for (int i = 0; i < disk.slots; i++) {
        struct dl_part *p = disk.part + i;
        unsigned char *e = buf + 1536 + 128 * i;
        if (!p->used)
            continue;
        memcpy (e, p->kind, 16);
        memcpy (e + 16, p->uuid, 16);
        dl_put (e + 32, p->start, 8);
        dl_put (e + 40, p->start + p->size - 1, 8);
        dl_put (e + 48, p->attrs, 8);
        for (int k = 0; k < 36; k++)
            dl_put (e + 56 + 2 * k, p->name[k], 2);
    }
    uint32_t crc = bos_crc32 (0, buf + 1536, length);
    for (int secondary = 0; secondary <= 1; secondary++) {
        unsigned char *h = buf + (secondary + 1) * 512;
        memcpy (h, "EFI PART\0\0\1\0\134\0\0", 16);
        dl_put (h + 24, secondary ? disk.backup : 1, 8);
        dl_put (h + 32, secondary ? 1 : disk.backup, 8);
        dl_put (h + 40, disk.first, 8);
        dl_put (h + 48, disk.last, 8);
        memcpy (h + 56, disk.gpt_id, 16);
        dl_put (h + 72, secondary ? disk.last + 1 : dl_le64 (disk.header + 72), 8);
        dl_put (h + 80, (unsigned) disk.slots, 4);
        dl_put (h + 84, 128, 4);
        dl_put (h + 88, crc, 4);
        dl_put (h + 16, bos_crc32 (0, h, 92), 4);
    }
    return buf;
}

static int
backup (const char *path)
{
    int fd = open (path, O_WRONLY | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0666);
    struct stat a, b;
    int ok = fd >= 0 && !fstat (fd, &a) && S_ISREG (a.st_mode) && !fstat (disk.fd, &b)
             && (a.st_dev != b.st_dev || a.st_ino != b.st_ino);
    if (ok) {
        unsigned char *buf = pack ();
        size_t len = 1536 + (size_t) disk.slots * 128;
        ok = pwrite (fd, buf, len, 0) == (ssize_t) len && !ftruncate (fd, (off_t) len) && !fsync (fd);
        free (buf);
    }
    if (fd >= 0)
        close (fd);
    if (ok)
        puts (completed);
    else
        fprintf (stderr, "Unable to open file '%s' for writing! Aborting!\n", path);
    return ok;
}

static int
restore (const char *path)
{
    unsigned char head[1536], *h = head + 512;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        open_error (path, errno);
        fprintf (stderr, "Unable to open file '%s' for reading! Aborting!\n", path);
        return 0;
    }
    int ok = pread (fd, head, sizeof head, 0) == sizeof head && !memcmp (h, "EFI PART", 8)
             && dl_le32 (h + 12) == 92 && dl_le32 (h + 84) == 128;
    unsigned count = ok ? dl_le32 (h + 80) : 0;
    if (!count || count > 65536) {
        close (fd);
        return 0;
    }
    uint32_t crc = dl_le32 (h + 16);
    dl_put (h + 16, 0, 4);
    size_t length = (size_t) count * 128;
    unsigned char *buf = xmalloc (length);
    ok = bos_crc32 (0, h, 92) == crc && pread (fd, buf, length, 1536) == (ssize_t) length
         && bos_crc32 (0, buf, length) == dl_le32 (h + 88);
    close (fd);
    if (!ok) {
        free (buf);
        return 0;
    }
    /* Validate in isolation so a failed interactive load leaves the
       current edits, including the protective MBR, intact. */
    struct dl_disk old = disk;
    int old_damage = damaged;
    disk.part = NULL;
    disk.slots = 0;
    disk.mbr = calloc (1, disk.sector);
    disk.header = calloc (1, disk.sector);
    if (!disk.mbr || !disk.header || dl_slots (&disk, (int) count))
        finish (4);
    memcpy (disk.mbr, head, 512);
    memcpy (disk.header, h, 92);
    memcpy (disk.gpt_id, h + 56, 16);
    disk.first = dl_le64 (h + 40);
    disk.backup = disk.sectors - 1;
    disk.last = dl_le64 (h + 32) == disk.backup ? dl_le64 (h + 48)
                : disk.backup - dl_gpt_sectors (&disk, count) - 1;
    disk.misplaced = damaged = 0;
    unpack_entries (buf, count);
    free (buf);
    if (!valid_layout ()) {
        dl_clear (&disk);
        free (disk.mbr);
        disk = old;
        damaged = old_damage;
        return 0;
    }
    dl_clear (&old);
    free (old.mbr);
    converted = fault = hybrid = expanded_mbr = 0;
    for (int i = 0; i < 4; i++)
        if (disk.mbr[450 + 16 * i] && disk.mbr[450 + 16 * i] != 0xee)
            hybrid = 1;
    if (!hybrid && dl_le64 (h + 32) != disk.backup)
        protect ();
    return 1;
}

static int
commit_table (void)
{
    if (!valid_layout () || !writable ())
        return 0;
    size_t len = (size_t) dl_gpt_sectors (&disk, (unsigned) disk.slots) * disk.sector;
    int bad;
    if (disk.last + 1 + len / disk.sector == disk.backup)
        bad = dl_commit (&disk);
    else {
        /* A user-selected secondary array can precede the backup header
           by more than the length of the array. */
        unsigned char *buf = pack ();
        bad = dl_write (&disk, disk.last + 1, buf + 1536, len)
              || dl_write (&disk, disk.backup, buf + 1024, 512)
              || dl_write (&disk, dl_le64 (disk.header + 72), buf + 1536, len)
              || dl_write (&disk, 1, buf + 512, 512) || dl_write (&disk, 0, buf, 512) || fsync (disk.fd);
        free (buf);
    }
    if (bad)
        return 0;
    reread ();
    puts (completed);
    return 1;
}

static int
zap (int mbr, int keep)
{
    if (!valid_layout () || !writable ())
        return 0;
    unsigned char *zero = calloc (1, disk.sector);
    if (!zero)
        return 0;
    uint64_t len = dl_gpt_sectors (&disk, (unsigned) disk.slots);
    uint64_t at = dl_le64 (disk.header + 72);
    int ok = at >= 2 && at < disk.sectors && len <= disk.sectors - at
             && disk.last < disk.sectors && len < disk.sectors - disk.last && disk.backup < disk.sectors;
    for (uint64_t i = 0; ok && i < len; i++)
        ok = !dl_write (&disk, at + i, zero, disk.sector)
             && !dl_write (&disk, disk.last + 1 + i, zero, disk.sector);
    ok = ok && !dl_write (&disk, 1, zero, disk.sector) && !dl_write (&disk, disk.backup, zero, disk.sector)
         && (!mbr || !dl_write (&disk, 0, keep ? disk.mbr : zero, disk.sector)) && !fsync (disk.fd);
    free (zero);
    if (ok) {
        reread ();
        puts ("GPT data structures destroyed! You may now partition the disk using fdisk or\nother utilities.");
    }
    return ok;
}

static void
mbr_heading (int full)
{
    printf ("\nDisk size is " U64 " sectors (%s)\nMBR disk identifier: 0x%08X\nMBR partitions:\n\n",
            disk.sectors, size_text (disk.sectors), dl_le32 (disk.mbr + 440));
    if (full)
        puts ("                                                   Can Be   Can Be\n"
              "Number  Boot  Start Sector   End Sector   Status   Logical  Primary   Code");
    else
        puts ("Number  Boot  Start Sector   End Sector   Status      Code");
}

static void
mbr_line (int n, int active, uint64_t first, uint64_t last, const char *status,
          int logical, int primary, unsigned code)
{
    printf ("%4d      %c%15" PRIu64 "%13" PRIu64 "   %-7s     ", n, active ? '*' : ' ', first, last, status);
    if (logical >= 0)
        printf ("%c        %c      ", logical ? 'Y' : ' ', primary ? 'Y' : ' ');
    printf ("0x%02X\n", code);
}

static void
show_mbr (void)
{
    mbr_heading (expanded_mbr);
    for (int i = 0; i < 4; i++) {
        unsigned char *e = disk.mbr + 446 + 16 * i;
        if (!e[4])
            continue;
        uint64_t first = dl_le32 (e + 8);
        int can = 1;
        for (int j = 0; j < 4; j++) {
            unsigned char *f = disk.mbr + 446 + 16 * j;
            if (f[4] && (uint64_t) dl_le32 (f + 8) + dl_le32 (f + 12) == first)
                can = 0;
        }
        mbr_line (i + 1, e[0], first, first + dl_le32 (e + 12) - 1, "primary", expanded_mbr ? can : -1, 1, e[4]);
    }
}

static int
number (const char *s)
{
    long n = strtol (s, NULL, 10);
    return n > INT_MAX || n < 0 ? -1 : (int) n;
}

static void
read_id (const char *s, unsigned char *id)
{
    if (!strcasecmp (s, "R")) {
        dl_guid_new (id);
        return;
    }
    char text[37];
    if (strlen (s) == 32) {
        snprintf (text, sizeof text, "%.8s-%.4s-%.4s-%.4s-%.12s", s, s + 8, s + 12, s + 16, s + 20);
        s = text;
    }
    if (dl_guid_read (s, id))
        memset (id, 0, 16);
}

static int
replicate (const char *path)
{
    struct dl_disk source = disk, dest;
    int err = dl_open (&dest, path, 0, 0);
    if (err) {
        open_error (path, err);
        return 0;
    }
    if (dest.sector != source.sector || dest.sectors <= 2 * dl_gpt_sectors (&source, (unsigned) source.slots) + 2) {
        dl_close (&dest);
        return 0;
    }
    disk.path = dest.path;
    disk.fd = dest.fd;
    disk.regular = dest.regular;
    disk.sectors = dest.sectors;
    disk.bytes = dest.bytes;
    disk.mbr = dest.mbr;
    memcpy (disk.mbr, source.mbr, disk.sector);
    relocate ();
    int ok = commit_table ();
    dest.fd = disk.fd;
    dl_close (&dest);
    disk = source;
    return ok;
}

static void
delete_part (struct dl_part *p)
{
    if (hybrid) {
        unsigned char *ee = NULL;
        uint64_t first = disk.sectors;
        for (int i = 0; i < 4; i++) {
            unsigned char *e = disk.mbr + 446 + 16 * i;
            if (e[4] == 0xee)
                ee = e;
            else if (e[4] && dl_le32 (e + 8) == p->start && dl_le32 (e + 12) == p->size)
                memset (e, 0, 16);
            else if (e[4] && dl_le32 (e + 8) < first)
                first = dl_le32 (e + 8);
        }
        if (ee && dl_le32 (ee + 8) == 1 && first)
            dl_put_entry (ee, 0, 1, first - 1 > UINT32_MAX ? UINT32_MAX : first - 1, 0xee, 0);
    }
    memset (p, 0, sizeof *p);
}

/* Translate a nested, little-endian BSD label. The raw slice describes
   the container itself. Its offset distinguishes relative and whole-disk
   sector numbering. Validate every entry before removing the container. */
static int
transform_bsd (struct dl_part *parent)
{
    if (!parent || !parent->used) {
        int any = 0;
        for (int i = 0; i < disk.slots; i++)
            any |= disk.part[i].used;
        puts (any ? "Specified partition is invalid!" : "No partitions!");
        return 0;
    }
    unsigned char label[512];
    if (disk.sector != 512 || parent->size < 2 || parent->start >= disk.last
        || dl_read (&disk, parent->start + 1, label, sizeof label)
        || dl_le32 (label) != 0x82564557 || dl_le32 (label + 132) != 0x82564557
        || dl_le32 (label + 40) != disk.sector)
        goto invalid;
    unsigned count = label[138] | (unsigned) label[139] << 8;
    if (count < 3 || count > 16)
        goto invalid;
    unsigned sum = 0;
    for (unsigned i = 0; i < 148 + count * 16; i += 2)
        sum ^= label[i] | (unsigned) label[i + 1] << 8;
    if (sum)
        goto invalid;
    struct dl_part parts[16] = { 0 };
    unsigned raw = dl_le32 (label + 148 + 2 * 16 + 4);
    unsigned used = 0;
    int free_slots = 0;
    for (int i = 0; i < disk.slots; i++)
        free_slots += !disk.part[i].used;
    for (unsigned i = 0; i < count; i++) {
        const unsigned char *entry = label + 148 + 16 * i;
        unsigned type = entry[12];
        if (!dl_le32 (entry) || (i == 2 && !type))
            continue;
        struct dl_part *p = parts + used;
        p->used = 1;
        p->size = dl_le32 (entry);
        p->start = dl_le32 (entry + 4) + (raw ? 0 : parent->start);
        if (p->start < parent->start || p->start + p->size > parent->start + parent->size)
            goto invalid;
        for (unsigned j = 0; j < used; j++)
            if (p->start < parts[j].start + parts[j].size && parts[j].start < p->start + p->size)
                goto invalid;
        const char *code = type == 1 ? "a502" : type == 8 || type == 11 ? "0700" :
            type == 9 || type == 15 ? "a903" : type == 13 ? "a501" :
            type == 14 ? "a505" : type == 27 ? "a504" : "a503";
        set_type (p, code);
        rename_part (p, part_type (p)->name);
        dl_guid_new (p->uuid);
        used++;
    }
    if (!used || used > (unsigned) free_slots)
        goto invalid;
    for (unsigned j = 0; j < used; j++)
        *slot (first_unused ()) = parts[j];
    delete_part (parent);
    printf ("Converted %u BSD partitions.\n", used);
    return 1;
invalid:
    puts ("Unable to convert partitions! Unrecognized BSD disklabel.");
    return 0;
}

static const char *const attr_names[64] = {
    [0] = "system partition", [1] = "hide from EFI", [2] = "legacy BIOS bootable",
    [60] = "read-only", [62] = "hidden", [63] = "do not automount"
};
#endif
