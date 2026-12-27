/* SPDX-License-Identifier: MIT */
/* disk-show.h: how sfdisk and fdisk show a disk and its partitions. Written
   for bash-os from sfdisk(8), fdisk(8) and the behaviour of util-linux 2.41. */
#ifndef BASHOS_DISK_SHOW_H
#define BASHOS_DISK_SHOW_H

#include <ctype.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "disk-label.h"
#include "human-size.h"
#include "text-table.h"

static struct {
    int quiet, bytes, color, heading_newline;
    int cylinders, compat, details;             /* fdisk: -u cylinders, -c dos, -x */
    unsigned heads, per_track, tracks;          /* its geometry; 0: the usual one */
    const char *output;
} ds;

#define DS_HEADS (ds.heads ? ds.heads : 255u)
#define DS_PER_TRACK (ds.per_track ? ds.per_track : 63u)
#define DS_CYLINDER ((uint64_t) DS_HEADS * DS_PER_TRACK)

static void ds_say (const char *, ...) __attribute__ ((format (printf, 1, 2)));

static void
ds_say (const char *format, ...)
{
    va_list ap;
    if (ds.quiet)
        return;
    va_start (ap, format);
    vprintf (format, ap);
    va_end (ap);
}

/* The device of partition N (from 1). */
static char *
ds_node (const struct dl_disk *d, int n, char *text, size_t room)
{
    size_t k = strlen (d->path);
    snprintf (text, room, "%s%s%d", d->path, k && isdigit ((unsigned char) d->path[k - 1]) ? "p" : "", n);
    return text;
}

static char *
ds_long_size (uint64_t bytes, char *text, size_t room)
{
    return bos_human_size (bytes, BOS_SIZE_LONG | BOS_SIZE_SPACE, text, room);
}

/* The same with two decimals. */
static char *
ds_fine_size (uint64_t bytes, char *text, size_t room)
{
    int power = 0;
    while (power < 6 && bytes >> (10 * (power + 1)))
        power++;
    int shift = 10 * power;
    uint64_t whole = bytes >> shift, rest = bytes - (whole << shift), part = 0;
    if (shift) {
        part = ((rest >> 8) * 100 + ((rest & 255) * 100 >> 8) + ((uint64_t) 1 << (shift - 9))) >> (shift - 8);
        whole += part / 100;
        part %= 100;
    }
    char decimal[8] = "";
    if (part)
        snprintf (decimal, sizeof decimal, part % 10 ? ".%02d" : ".%d", (int) (part % 10 ? part : part / 10));
    snprintf (text, room, "%" PRIu64 "%s %c%s", whole, decimal, "BKMGTPE"[power], power ? "iB" : "");
    return text;
}

static const char *const ds_attr_names[] = { "RequiredPartition", "NoBlockIOProtocol", "LegacyBIOSBootable" };

static char *
ds_attrs (uint64_t bits, char *text, size_t room)
{
    size_t n = 0;
    int guid = 0;
    *text = '\0';
    for (int i = 0; i < 3; i++)
        if (bits >> i & 1)
            n += (size_t) snprintf (text + n, room - n, "%s%s", n ? " " : "", ds_attr_names[i]);
    for (int i = 48; i < 64; i++)
        if (bits >> i & 1) {
            n += (size_t) snprintf (text + n, room - n, "%s%d", guid ? "," : n ? " GUID:" : "GUID:", i);
            guid = 1;
        }
    return text;
}

/* The UTF-16 name of a partition as UTF-8. */
static char *
ds_name (const struct dl_part *p, char *text)
{
    char *s = text;
    for (int i = 0; i < 36 && p->name[i]; i++) {
        uint32_t c = p->name[i];
        if (c >= 0xd800 && c < 0xdc00 && i < 35 && p->name[i + 1] >= 0xdc00 && p->name[i + 1] < 0xe000)
            c = 0x10000 + ((c - 0xd800) << 10) + (p->name[++i] - 0xdc00u);
        if (c < 0x80)
            *s++ = (char) c;
        else if (c < 0x800)
            *s++ = (char) (0xc0 | c >> 6), *s++ = (char) (0x80 | (c & 63));
        else if (c < 0x10000)
            *s++ = (char) (0xe0 | c >> 12), *s++ = (char) (0x80 | (c >> 6 & 63)), *s++ = (char) (0x80 | (c & 63));
        else
            *s++ = (char) (0xf0 | c >> 18), *s++ = (char) (0x80 | (c >> 12 & 63)),
            *s++ = (char) (0x80 | (c >> 6 & 63)), *s++ = (char) (0x80 | (c & 63));
    }
    *s = '\0';
    return text;
}

/* ---- showing ---- */

/* Headings are bold on a terminal that has colors. MODE is the word of
   --color, or NULL; -1 when it is none. */
static int
ds_color (const char *mode)
{
    const char *term = getenv ("TERM");
    if (mode && *mode == '=')
        mode++;
    if (!mode || !strcmp (mode, "auto"))
        ds.color = isatty (STDOUT_FILENO) && term && *term && strcmp (term, "dumb") && !getenv ("NO_COLOR");
    else if (!strcmp (mode, "always"))
        ds.color = 1;
    else if (!strcmp (mode, "never"))
        ds.color = 0;
    else
        return -1;
    return 0;
}

/* A line that is a heading. */
static void ds_head (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static void
ds_head (const char *format, ...)
{
    va_list ap;
    if (ds.color)
        fputs ("\033[1m", stdout);
    if (ds.heading_newline)
        putchar ('\n');
    ds.heading_newline = 0;
    va_start (ap, format);
    vprintf (format, ap);
    va_end (ap);
    putchar ('\n');
    if (ds.color)
        fputs ("\033[0m", stdout);
}

static const char *
ds_label_name (const struct dl_disk *d)
{
    return d->label == DL_DOS ? "dos" : "gpt";
}

static char *
ds_id (const struct dl_disk *d, char text[40])
{
    if (d->label == DL_DOS)
        sprintf (text, "0x%08" PRIx32, d->dos_id);
    else
        dl_guid_text (d->gpt_id, text);
    return text;
}

static void
ds_units (const struct dl_disk *d)
{
    if (ds.cylinders)
        printf ("Units: cylinders of %" PRIu64 " * %u = %" PRIu64 " bytes\n", DS_CYLINDER, d->sector,
                DS_CYLINDER * d->sector);
    else
        printf ("Units: sectors of 1 * %u = %u bytes\n", d->sector, d->sector);
    printf ("Sector size (logical/physical): %u bytes / %u bytes\n", d->sector, d->physical);
}

static void
ds_identity (const struct dl_disk *d)
{
    char id[40];
    if (d->label)
        ds_say ("Disklabel type: %s\nDisk identifier: %s\n", ds_label_name (d), ds_id (d, id));
}

static void
ds_disk_model (const struct dl_disk *d, const char *model)
{
    char size[32];
    if (ds.quiet)
        return;
    ds_head ("Disk %s: %s, %" PRIu64 " bytes, %" PRIu64 " sectors", d->path,
             ds_fine_size (d->bytes, size, sizeof size), d->bytes, d->sectors);
    if (model && *model)
        printf ("Disk model: %s\n", model);
    if (d->label && (ds.cylinders || ds.compat))
        printf ("Geometry: %u heads, %u sectors/track, %" PRIu64 " cylinders\n", DS_HEADS, DS_PER_TRACK,
                ds.tracks ? ds.tracks : d->sectors / DS_CYLINDER);
    ds_units (d);
    printf ("I/O size (minimum/optimal): %u bytes / %u bytes\n", d->io_min, d->io_opt);
    ds_identity (d);
}

static void
ds_disk (const struct dl_disk *d)
{
    ds_disk_model (d, NULL);
}

enum { SC_DEVICE, SC_BOOT, SC_START, SC_END, SC_SECTORS, SC_CYLINDERS, SC_SIZE, SC_ID, SC_TYPE, SC_TYPE_UUID,
       SC_ATTRS, SC_NAME, SC_UUID, SC_END_CHS, SC_START_CHS, SC_COLUMNS };
/* For which labels a column is there, and for which it is shown unasked. */
static const struct { struct tt_col column; int has, shown; } ds_columns[SC_COLUMNS] = {
    [SC_DEVICE] = { { .name = "Device", .hint = 10 }, 3, 3 },
    [SC_BOOT] = { { .name = "Boot" }, 1, 1 },
    [SC_START] = { { .name = "Start", .flags = TT_RIGHT }, 3, 3 },
    [SC_END] = { { .name = "End", .hint = 5, .flags = TT_RIGHT }, 3, 3 },
    [SC_SECTORS] = { { .name = "Sectors", .flags = TT_RIGHT }, 3, 3 },
    [SC_CYLINDERS] = { { .name = "Cylinders", .flags = TT_RIGHT }, 1, 0 },
    [SC_SIZE] = { { .name = "Size", .hint = 5, .flags = TT_RIGHT }, 3, 3 },
    [SC_ID] = { { .name = "Id", .flags = TT_RIGHT }, 1, 1 },
    [SC_TYPE] = { { .name = "Type", .flags = TT_TRUNC }, 3, 3 },
    [SC_TYPE_UUID] = { { .name = "Type-UUID" }, 2, 0 },
    [SC_ATTRS] = { { .name = "Attrs" }, 3, 0 },
    [SC_NAME] = { { .name = "Name" }, 2, 0 },
    [SC_UUID] = { { .name = "UUID" }, 2, 0 },
    [SC_END_CHS] = { { .name = "End-C/H/S", .flags = TT_RIGHT }, 1, 0 },
    [SC_START_CHS] = { { .name = "Start-C/H/S", .flags = TT_RIGHT }, 1, 0 },
};

/* The columns for the label of D; how many, or -1 after a message. */
static int
ds_pick (const struct dl_disk *d, int *out)
{
    int n = 0, bit = d->label == DL_DOS ? 1 : 2;
    const char *s = ds.output;
    if (ds.details && (!s || *s == '+')) {
        static const signed char dos[] = { SC_DEVICE, SC_BOOT, SC_START, SC_END, SC_SECTORS, SC_ID, SC_TYPE, SC_START_CHS,
                                           SC_END_CHS, SC_ATTRS, -1 };
        static const signed char gpt[] = { SC_DEVICE, SC_START, SC_END, SC_SECTORS, SC_TYPE_UUID, SC_UUID, SC_NAME, SC_ATTRS, -1 };
        for (const signed char *c = bit == 1 ? dos : gpt; *c >= 0; c++)
            if (*c != SC_SECTORS || !ds.cylinders)
                out[n++] = *c;
            else if (bit == 1)
                out[n++] = SC_CYLINDERS;
    } else if (!s || *s == '+')
        for (int c = 0; c < SC_COLUMNS; c++)
            if (ds_columns[c].shown & bit && !(ds.cylinders && c == SC_SECTORS))
                out[n++] = c;
            else if (ds.cylinders && c == SC_CYLINDERS && bit == 1)
                out[n++] = c;
    if (!s)
        return n;
    s += *s == '+';
    if (!*s)
        return -1;
    while (*s) {
        size_t k = strcspn (s, ",");
        int c;
        for (c = 0; c < SC_COLUMNS; c++)
            if (ds_columns[c].has & bit && strlen (ds_columns[c].column.name) == k
                && !strncasecmp (s, ds_columns[c].column.name, k))
                break;
        if (!k && s[1])
            return -1;
        if (c == SC_COLUMNS) {
            builtin_error ("%s unknown column: %.*s", ds_label_name (d), (int) (k ? k : strlen (s)), s);
            return -1;
        }
        if (s[k] && !s[k + 1]) {
            builtin_error ("%s unknown column: %s", ds_label_name (d), s);
            return -1;
        }
        if (n < TT_COLUMNS)
            out[n++] = c;
        s += k;
        if (*s)
            s++;
    }
    return n;
}

static void
ds_cell (const struct dl_disk *d, int i, int column, char *text, size_t room)
{
    const struct dl_part *p = &d->part[i];
    unsigned c, h, s;
    uint64_t end = p->start + (p->size ? p->size - 1 : 0), cylinder = DS_CYLINDER;
    *text = '\0';
    switch (column) {
    case SC_DEVICE: ds_node (d, i + 1, text, room); break;
    case SC_BOOT: snprintf (text, room, "%s", p->boot == 0x80 ? "*" : ""); break;
    case SC_START: snprintf (text, room, "%" PRIu64, ds.cylinders ? p->start / cylinder + 1 : p->start); break;
    case SC_END: snprintf (text, room, "%" PRIu64, ds.cylinders ? end / cylinder + 1 : end); break;
    case SC_SECTORS: snprintf (text, room, "%" PRIu64, p->size); break;
    case SC_CYLINDERS: snprintf (text, room, "%" PRIu64, p->size / cylinder + 1); break;
    case SC_SIZE:
        if (ds.bytes)
            snprintf (text, room, "%" PRIu64, p->size * d->sector);
        else
            bos_human_size (p->size * d->sector, 0, text, room);
        break;
    case SC_ID: snprintf (text, room, "%x", p->type); break;
    case SC_TYPE:
        snprintf (text, room, "%s", dl_type_name (d, p));
        if (!strcmp (text, "Unknown"))
            *text = 'u';
        break;
    case SC_TYPE_UUID: dl_guid_text (p->kind, text); break;
    case SC_UUID: dl_guid_text (p->uuid, text); break;
    case SC_NAME: ds_name (p, text); break;
    case SC_ATTRS:
        if (d->label == DL_GPT)
            ds_attrs (p->attrs, text, room);
        else if (p->boot)
            snprintf (text, room, "%02x", p->boot);
        break;
    case SC_START_CHS:
    case SC_END_CHS:
        dl_chs (column == SC_START_CHS ? p->start : end, &c, &h, &s);
        if (p->chs_size && p->chs_start == p->start && p->chs_size == p->size) {
            const unsigned char *e = p->chs + (column == SC_START_CHS ? 0 : 3);
            h = e[0], s = e[1] & 63u, c = e[2] | (e[1] & 0xc0u) << 2;
        }
        snprintf (text, room, "%u/%u/%u", c, h, s);
        break;
    }
}

static int
ds_wrong_order (const struct dl_disk *d, int apart)
{
    uint64_t last = 0;
    for (int i = 0; i < d->slots; i++) {
        if (apart && i == 4 && d->label == DL_DOS)
            last = 0;                           /* logical ones on their own */
        if (d->part[i].used && (!apart || d->part[i].start || d->part[i].size)) {
            if (d->part[i].start < last)
                return 1;
            last = d->part[i].start;
        }
    }
    return 0;
}

/* The table of partitions; with BLANK an empty line before it. */
static int
ds_table (const struct dl_disk *d, int blank)
{
    int pick[TT_COLUMNS], n = d->label ? ds_pick (d, pick) : 0;
    struct tt t = { .mode = TT_TABLE, .bold = ds.color, .screen = tt_screen () };
    if (n <= 0)
        return n;
    for (int c = 0; c < n; c++) {
        t.col[t.ncols] = ds_columns[pick[c]].column;
        if (pick[c] == SC_ATTRS && d->label == DL_DOS)
            t.col[t.ncols].flags |= TT_RIGHT;
        t.ncols++;
    }
    for (int i = 0; i < d->slots; i++) {
        if (!d->part[i].used)
            continue;
        int row = tt_add (&t, -1);
        for (int c = 0; row >= 0 && c < n; c++) {
            char text[512];
            ds_cell (d, i, pick[c], text, sizeof text);
            t.row[row].cell[c] = strdup (text);
        }
    }
    if (t.nrows) {
        if (blank && !ds.quiet)
            putchar ('\n');
        tt_print (&t);
        if (ds_wrong_order (d, 0))
            ds_say ("\nPartition table entries are not in disk order.\n");
    }
    tt_free (&t);
    return 0;
}

/* Say it when a DOS table cannot describe all of the disk. */
static void
ds_too_large (const struct dl_disk *d)
{
    char size[64];
    if (d->label == DL_DOS && d->sectors > UINT32_MAX)
        dl_note ("The size of this disk is %s (%" PRIu64 " bytes). DOS partition table format cannot be used on "
                 "drives for volumes larger than %" PRIu64 " bytes for %u-byte sectors. Use GUID partition table "
                 "format (GPT).", ds_long_size (d->bytes, size, sizeof size), d->bytes,
                 (uint64_t) UINT32_MAX * d->sector, d->sector);
}

/* What -x of fdisk adds for a GPT. */
static void
ds_gpt_details (const struct dl_disk *d)
{
    if (d->label != DL_GPT)
        return;
    uint64_t list = dl_le64 (d->header + 72);
    uint32_t count = dl_le32 (d->header + 80);
    ds_say ("First usable LBA: %" PRIu64 "\nLast usable LBA: %" PRIu64 "\nAlternative LBA: %" PRIu64 "\n"
            "Partition entries starting LBA: %" PRIu64 "\nAllocated partition entries: %" PRIu32 "\n"
            "Partition entries ending LBA: %" PRIu64 "\n",
            dl_le64 (d->header + 40), dl_le64 (d->header + 48), dl_le64 (d->header + 32), list, count,
            list + dl_gpt_sectors (d, count) - 1);
}

/* The names of all disks of the system that have some size, for the caller
   to free; how many. */
static int
ds_all (char **all, int room)
{
    FILE *f = fopen ("/proc/partitions", "re");
    char line[512], name[256];
    int count = 0;
    while (f && count < room && fgets (line, sizeof line, f)) {
        unsigned a, b;
        unsigned long long size;
        char path[320];
        if (sscanf (line, " %u %u %llu %255s", &a, &b, &size, name) != 4 || size <= 1 || !strncmp (name, "ram", 3))
            continue;
        snprintf (path, sizeof path, "/sys/block/%s", name);
        if (access (path, F_OK))
            continue;                       /* a partition */
        for (char *s = name; *s; s++)
            if (*s == '!')
                *s = '/';
        snprintf (path, sizeof path, "/dev/%s", name);
        if (!access (path, F_OK))           /* a container has not all */
            all[count++] = strdup (path);
    }
    if (f)
        fclose (f);
    return count;
}

#endif
