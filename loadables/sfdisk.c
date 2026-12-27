/* SPDX-License-Identifier: MIT */
/* sfdisk DEVICE < SCRIPT, sfdisk --COMMAND DEVICE...: show and change
   partition tables from scripts.

   The tables themselves are read and written by common/disk-label.h. Written
   for bash-os from sfdisk(8) and the behaviour of util-linux 2.41. */
#include <config.h>

#include <blkid/blkid.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "disk-label.h"
#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "human-size.h"
#include "shim-prog-name.h"
#include "text-table.h"
#include "yes-answer.h"

static WORD_LIST *sf_words;
static const char *sf_prog;

static struct {
    int act, append, backup, bytes, force, no_reread, no_tell, quiet, part, wipe, wipe_never, wipe_parts, move, move_fsync, verify;
    uint32_t sector;
    const char *output, *file, *label, *lock, *move_log;
} sf;

enum { SF_LIST = 1, SF_DUMP, SF_JSON, SF_FREE, SF_VERIFY, SF_GEOMETRY, SF_SIZE, SF_TYPES, SF_ACTIVATE, SF_DELETE,
       SF_REORDER, SF_BACKUP, SF_PART_LABEL, SF_PART_TYPE, SF_PART_UUID, SF_PART_ATTRS, SF_DISK_ID, SF_DISCARD,
       SF_RELOCATE };

/* ---- messages ---- */

static void sf_die (const char *, ...) __attribute__ ((format (printf, 1, 2), noreturn));
#define sf_warn dl_note
static void sf_say (const char *, ...) __attribute__ ((format (printf, 1, 2)));

/* An error of the command itself. */
static void
sf_die (const char *format, ...)
{
    char text[1024];
    va_list ap;
    va_start (ap, format);
    vsnprintf (text, sizeof text, format, ap);
    va_end (ap);
    builtin_error ("%s", text);
    bos_finish_output (0);
    _exit (EXECUTION_FAILURE);
}

static void
sf_say (const char *format, ...)
{
    va_list ap;
    if (sf.quiet)
        return;
    va_start (ap, format);
    vprintf (format, ap);
    va_end (ap);
}

/* ---- names, sizes, attributes ---- */

/* The device of partition N (from 1). */
static char *
sf_node (const struct dl_disk *d, int n, char *text, size_t room)
{
    size_t k = strlen (d->path);
    snprintf (text, room, "%s%s%d", d->path, k && isdigit ((unsigned char) d->path[k - 1]) ? "p" : "", n);
    return text;
}

static char *
sf_long_size (uint64_t bytes, char *text, size_t room)
{
    return bos_human_size (bytes, BOS_SIZE_LONG | BOS_SIZE_SPACE, text, room);
}

/* The same with two decimals. */
static char *
sf_fine_size (uint64_t bytes, char *text, size_t room)
{
    int power = 0;
    while (power < 6 && bytes >> (10 * (power + 1)))
        power++;
    int shift = 10 * power;
    uint64_t whole = bytes >> shift, rest = bytes - (whole << shift), part = 0;
    if (shift) {
        part = (uint64_t) (((unsigned __int128) rest * 100 + ((uint64_t) 1 << (shift - 1))) >> shift);
        whole += part / 100;
        part %= 100;
    }
    char decimal[8] = "";
    if (part)
        snprintf (decimal, sizeof decimal, part % 10 ? ".%02d" : ".%d", (int) (part % 10 ? part : part / 10));
    snprintf (text, room, "%" PRIu64 "%s %c%s", whole, decimal, "BKMGTPE"[power], power ? "iB" : "");
    return text;
}

static const char *const sf_attr_names[] = { "RequiredPartition", "NoBlockIOProtocol", "LegacyBIOSBootable" };

static char *
sf_attrs (uint64_t bits, char *text, size_t room)
{
    size_t n = 0;
    int guid = 0;
    *text = '\0';
    for (int i = 0; i < 3; i++)
        if (bits >> i & 1)
            n += (size_t) snprintf (text + n, room - n, "%s%s", n ? " " : "", sf_attr_names[i]);
    for (int i = 48; i < 64; i++)
        if (bits >> i & 1) {
            n += (size_t) snprintf (text + n, room - n, "%s%d", guid ? "," : n ? " GUID:" : "GUID:", i);
            guid = 1;
        }
    return text;
}

static int
sf_read_attrs (const char *s, uint64_t *out)
{
    uint64_t bits = 0;
    while (*s) {
        s += strspn (s, ", \t");
        if (!*s)
            break;
        const char *word = s;
        int bit = -1;
        if (!strncmp (s, "GUID:", 5))
            s += 5;
        if (isdigit ((unsigned char) *s)) {
            char *end;
            long v = strtol (s, &end, 10);
            if ((v >= 0 && v <= 2 && word == s) || (v >= 48 && v < 64))
                bit = (int) v;
            s = end;
        } else
            for (int i = 0; i < 3 && bit < 0; i++) {
                size_t n = strlen (sf_attr_names[i]);
                if (!strncmp (s, sf_attr_names[i], n)) {
                    bit = i;
                    s += n;
                }
            }
        if (bit < 0 || (*s && !strchr (", \t", *s))) {
            sf_warn ("unsupported GPT attribute bit '%s'", strncmp (word, "GUID:", 5) ? word : word + 5);
            return -1;
        }
        bits |= (uint64_t) 1 << bit;
    }
    *out = bits;
    return 0;
}

/* The UTF-16 name of a partition as UTF-8. */
static char *
sf_name (const struct dl_part *p, char *text)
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

/* The name S, always UTF-8, as UTF-16; -1 when it is none or has a character
   that needs two units: P stays as it is then. */
static int
sf_set_name (struct dl_part *p, const char *s)
{
    uint16_t name[36] = { 0 };
    for (int n = 0; *s && n < 36; n++) {
        unsigned char c = (unsigned char) *s++;
        int more = c < 0x80 ? 0 : (c & 0xe0) == 0xc0 ? 1 : (c & 0xf0) == 0xe0 ? 2 : -1;
        unsigned v = more < 1 ? c : c & (0x3fu >> more);
        if (more < 0)
            return -1;
        for (; more; more--) {
            c = (unsigned char) *s;
            if (c && (c & 0xc0) != 0x80)
                return -1;
            v = v << 6 | (c & 63);
            s += !!c;
        }
        if (v >= 0xd800 && v < 0xe000)
            return -1;
        name[n] = (uint16_t) v;
    }
    memcpy (p->name, name, sizeof name);
    return 0;
}

/* Letters and digits of S only, small. */
static void
sf_plain (const char *s, char *out, size_t room)
{
    size_t n = 0;
    for (; *s && n + 1 < room; s++)
        if (isalnum ((unsigned char) *s))
            out[n++] = (char) tolower ((unsigned char) *s);
    out[n] = '\0';
}

static const struct { const char *word, *code; int dos; const char *guid; } sf_short[] = {
    { "linux", "L", 0x83, "0FC63DAF-8483-4772-8E79-3D69D8477DE4" },
    { "swap", "S", 0x82, "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F" },
    { "extended", "Ex", 0x05, NULL },
    { "extended", "E", 0x05, NULL },
    { "linuxex", "X", 0x85, "BC13C2FF-59E6-4262-A352-B275FD6F7172" },
    { "home", "H", -1, "933AC7E1-2EB4-4F13-B844-0E14E2AEF915" },
    { "uefi", "U", 0xef, "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" },
    { "raid", "R", 0xfd, "A19D880F-05FC-4D3B-A006-743F0F84911E" },
    { "lvm", "V", 0x8e, "E6D6D379-F507-44C2-A23C-238F2A3DF928" },
};

static int sf_odd_type;                         /* the last one was larger than a type can be */

/* Read a type into P. A script tries the short names first, a command last;
   0, or -1. */
static int
sf_type (const struct dl_disk *d, const char *s, int script, struct dl_part *p)
{
    char want[256], have[256];
    sf_odd_type = 0;
    for (int round = 0; round < 2; round++) {
        if (round != script) {
            for (size_t i = 0; i < sizeof sf_short / sizeof *sf_short; i++)
                if (!strcmp (s, sf_short[i].code) || !strcmp (s, sf_short[i].word)) {
                    if (d->label == DL_DOS && sf_short[i].dos >= 0) {
                        p->type = (uint8_t) sf_short[i].dos;
                        return 0;
                    }
                    if (d->label == DL_GPT && sf_short[i].guid)
                        return dl_guid_read (sf_short[i].guid, p->kind);
                }
        } else if (d->label == DL_DOS) {
            char *end;
            errno = 0;
            unsigned long v = strtoul (s, &end, 16);
            if (end != s && !*end && !errno) {
                p->type = (uint8_t) v;
                sf_odd_type = v > 255;
                return 0;
            }
        } else if (!dl_guid_read (s, p->kind))
            return 0;
    }
    sf_plain (s, want, sizeof want);
    if (*want && d->label == DL_DOS) {
        for (size_t i = 0; i < sizeof dl_dos_types / sizeof *dl_dos_types; i++) {
            sf_plain (dl_dos_types[i].name, have, sizeof have);
            if (!strcmp (want, have)) {
                p->type = dl_dos_types[i].code;
                return 0;
            }
        }
        p->type = 0;                    /* what is not known is type 0 */
        return 0;
    }
    if (*want)
        for (size_t i = 0; i < sizeof dl_gpt_types / sizeof *dl_gpt_types; i++) {
            sf_plain (dl_gpt_types[i].name, have, sizeof have);
            if (!strcmp (want, have))
                return dl_guid_read (dl_gpt_types[i].guid, p->kind);
        }
    if (d->label == DL_DOS) {
        p->type = 0;
        return 0;
    }
    return -1;
}

/* ---- showing ---- */

static const char *
sf_label_name (const struct dl_disk *d)
{
    return d->label == DL_DOS ? "dos" : "gpt";
}

static char *
sf_id (const struct dl_disk *d, char text[40])
{
    if (d->label == DL_DOS)
        sprintf (text, "0x%08" PRIx32, d->dos_id);
    else
        dl_guid_text (d->gpt_id, text);
    return text;
}

static void
sf_units (const struct dl_disk *d)
{
    printf ("Units: sectors of 1 * %u = %u bytes\n", d->sector, d->sector);
    printf ("Sector size (logical/physical): %u bytes / %u bytes\n", d->sector, d->physical);
}

static void
sf_identity (const struct dl_disk *d)
{
    char id[40];
    if (d->label)
        sf_say ("Disklabel type: %s\nDisk identifier: %s\n", sf_label_name (d), sf_id (d, id));
}

static void
sf_disk (const struct dl_disk *d)
{
    char size[32];
    if (sf.quiet)
        return;
    printf ("Disk %s: %s, %" PRIu64 " bytes, %" PRIu64 " sectors\n", d->path,
            sf_fine_size (d->bytes, size, sizeof size), d->bytes, d->sectors);
    sf_units (d);
    printf ("I/O size (minimum/optimal): %u bytes / %u bytes\n", d->io_min, d->io_opt);
    sf_identity (d);
}

enum { SC_DEVICE, SC_BOOT, SC_START, SC_END, SC_SECTORS, SC_CYLINDERS, SC_SIZE, SC_ID, SC_TYPE, SC_TYPE_UUID,
       SC_ATTRS, SC_NAME, SC_UUID, SC_END_CHS, SC_START_CHS, SC_COLUMNS };
/* For which labels a column is there, and for which it is shown unasked. */
static const struct { struct tt_col column; int has, shown; } sf_columns[SC_COLUMNS] = {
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
sf_pick (const struct dl_disk *d, int *out)
{
    int n = 0, bit = d->label == DL_DOS ? 1 : 2;
    const char *s = sf.output;
    if (!s || *s == '+')
        for (int c = 0; c < SC_COLUMNS; c++)
            if (sf_columns[c].shown & bit)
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
            if (sf_columns[c].has & bit && strlen (sf_columns[c].column.name) == k
                && !strncasecmp (s, sf_columns[c].column.name, k))
                break;
        if (!k && s[1])
            return -1;
        if (c == SC_COLUMNS) {
            builtin_error ("%s unknown column: %.*s", sf_label_name (d), (int) (k ? k : strlen (s)), s);
            return -1;
        }
        if (s[k] && !s[k + 1]) {
            builtin_error ("%s unknown column: %s", sf_label_name (d), s);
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
sf_cell (const struct dl_disk *d, int i, int column, char *text, size_t room)
{
    const struct dl_part *p = &d->part[i];
    unsigned c, h, s;
    uint64_t end = p->start + (p->size ? p->size - 1 : 0), cylinder = 255 * 63;
    *text = '\0';
    switch (column) {
    case SC_DEVICE: sf_node (d, i + 1, text, room); break;
    case SC_BOOT: snprintf (text, room, "%s", p->boot == 0x80 ? "*" : ""); break;
    case SC_START: snprintf (text, room, "%" PRIu64, p->start); break;
    case SC_END: snprintf (text, room, "%" PRIu64, end); break;
    case SC_SECTORS: snprintf (text, room, "%" PRIu64, p->size); break;
    case SC_CYLINDERS: snprintf (text, room, "%" PRIu64, (p->size + cylinder - 1) / cylinder); break;
    case SC_SIZE:
        if (sf.bytes)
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
    case SC_NAME: sf_name (p, text); break;
    case SC_ATTRS:
        if (d->label == DL_GPT)
            sf_attrs (p->attrs, text, room);
        else if (p->boot)
            snprintf (text, room, "%02x", p->boot);
        break;
    case SC_START_CHS:
    case SC_END_CHS:
        dl_chs (column == SC_START_CHS ? p->start : end, &c, &h, &s);
        snprintf (text, room, "%u/%u/%u", c, h, s);
        break;
    }
}

static int
sf_wrong_order (const struct dl_disk *d, int apart)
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
sf_table (const struct dl_disk *d, int blank)
{
    int pick[TT_COLUMNS], n = d->label ? sf_pick (d, pick) : 0;
    struct tt t = { .mode = TT_TABLE, .screen = tt_screen () };
    if (n <= 0)
        return n;
    for (int c = 0; c < n; c++)
        t.col[t.ncols++] = sf_columns[pick[c]].column;
    for (int i = 0; i < d->slots; i++) {
        if (!d->part[i].used)
            continue;
        int row = tt_add (&t, -1);
        for (int c = 0; row >= 0 && c < n; c++) {
            char text[512];
            sf_cell (d, i, pick[c], text, sizeof text);
            t.row[row].cell[c] = strdup (text);
        }
    }
    if (t.nrows) {
        if (blank && !sf.quiet)
            putchar ('\n');
        tt_print (&t);
        if (sf_wrong_order (d, 0))
            sf_say ("\nPartition table entries are not in disk order.\n");
    }
    tt_free (&t);
    return 0;
}

/* Say it when a DOS table cannot describe all of the disk. */
static void
sf_too_large (const struct dl_disk *d)
{
    char size[64];
    if (d->label == DL_DOS && d->sectors > UINT32_MAX)
        sf_warn ("The size of this disk is %s (%" PRIu64 " bytes). DOS partition table format cannot be used on "
                 "drives for volumes larger than %" PRIu64 " bytes for %u-byte sectors. Use GUID partition table "
                 "format (GPT).", sf_long_size (d->bytes, size, sizeof size), d->bytes,
                 (uint64_t) UINT32_MAX * d->sector, d->sector);
}

static void
sf_dump (const struct dl_disk *d)
{
    char text[512];
    int some = 0;
    printf ("label: %s\nlabel-id: %s\ndevice: %s\nunit: sectors\n", sf_label_name (d), sf_id (d, text), d->path);
    if (d->label == DL_GPT) {
        printf ("first-lba: %" PRIu64 "\nlast-lba: %" PRIu64 "\n", d->first, d->last);
        if (d->slots != 128)
            printf ("table-length: %d\n", d->slots);
    }
    if (d->grain != (1 << 20) / d->sector)
        printf ("grain: %" PRIu64 "\n", d->grain * d->sector);
    printf ("sector-size: %u\n", d->sector);
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        if (!some++)
            putchar ('\n');
        printf ("%s : start=%12" PRIu64 ", size=%12" PRIu64, sf_node (d, i + 1, text, sizeof text), p->start, p->size);
        if (d->label == DL_DOS)
            printf (", type=%x%s", p->type, p->boot == 0x80 ? ", bootable" : "");
        else {
            printf (", type=%s", dl_guid_text (p->kind, text));
            printf (", uuid=%s", dl_guid_text (p->uuid, text));
            if (*sf_name (p, text)) {
                printf (", name=");
                tt_quoted (text);
            }
            if (*sf_attrs (p->attrs, text, sizeof text))
                printf (", attrs=\"%s\"", text);
        }
        putchar ('\n');
    }
}

static void
sf_json_pair (const char *name, const char *value)
{
    printf (",\n            \"%s\": ", name);
    tt_json_text (value, strlen (value));
}

static void
sf_json (const struct dl_disk *d)
{
    char text[512];
    int some = 0;
    printf ("{\n   \"partitiontable\": {\n      \"label\": \"%s\",\n      \"id\": \"%s\",\n      \"device\": ",
            sf_label_name (d), sf_id (d, text));
    tt_json_text (d->path, strlen (d->path));
    printf (",\n      \"unit\": \"sectors\"");
    if (d->label == DL_GPT) {
        printf (",\n      \"firstlba\": %" PRIu64 ",\n      \"lastlba\": %" PRIu64, d->first, d->last);
        if (d->slots != 128)
            printf (",\n      \"table-length\": \"%d\"", d->slots);
    }
    printf (",\n      \"sectorsize\": %u", d->sector);
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        printf ("%s\n            \"node\": ", some++ ? ",{" : ",\n      \"partitions\": [\n         {");
        sf_node (d, i + 1, text, sizeof text);
        tt_json_text (text, strlen (text));
        printf (",\n            \"start\": %" PRIu64 ",\n            \"size\": %" PRIu64, p->start, p->size);
        if (d->label == DL_DOS) {
            snprintf (text, sizeof text, "%x", p->type);
            sf_json_pair ("type", text);
            if (p->boot == 0x80)
                printf (",\n            \"bootable\": true");
        } else {
            sf_json_pair ("type", dl_guid_text (p->kind, text));
            sf_json_pair ("uuid", dl_guid_text (p->uuid, text));
            if (*sf_name (p, text))
                sf_json_pair ("name", text);
            if (*sf_attrs (p->attrs, text, sizeof text))
                sf_json_pair ("attrs", text);
        }
        printf ("\n         }");
    }
    printf ("%s\n   }\n}\n", some ? "\n      ]" : "");
}

/* What -F shows: the gaps between partitions, for DOS also those between the
   logical ones. */
static int
sf_free_ranges (const struct dl_disk *d, struct dl_range **out)
{
    int most = d->slots + 2, k = 0;
    struct dl_range *used = malloc ((size_t) most * sizeof *used), *r = malloc (2 * (size_t) most * sizeof *r);
    *out = r;
    if (!used || !r) {
        free (used);
        return 0;
    }
    int extended = 0;
    for (int i = 0; d->label == DL_DOS && i < 4; i++)
        extended += d->part[i].used && dl_is_extended (d->part[i].type);
    /* With two extended ones nothing is offered inside of either. */
    for (int inside = 0; inside <= (d->ext >= 0 && extended == 1); inside++) {
        int from = inside ? 4 : 0, to = inside ? 4 + d->logicals : d->label == DL_DOS ? 4 : d->slots, n = 0;
        uint64_t at = inside ? d->part[d->ext].start : d->first;
        uint64_t end = inside ? at + d->part[d->ext].size - 1 : d->label == DL_DOS ? d->sectors - 1 : d->last;
        for (int i = from; i < to; i++)
            if (d->part[i].used)
                used[n++] = (struct dl_range) { d->part[i].start, d->part[i].start + (d->part[i].size ? d->part[i].size - 1 : 0) };
        qsort (used, (size_t) n, sizeof *used, dl_by_start);
        for (int i = 0; i <= n; i++) {
            /* In front of a logical partition is the sector that describes it. */
            uint64_t start = inside ? at + d->first : dl_up (d, i && at <= d->first ? d->first + 1 : at), stop = i < n ? used[i].from - (uint64_t) !inside : end;
            if (i < n && !used[i].from)
                stop = 0;
            if (!inside && i && at <= d->first)
                at = d->first + 1;
            if (!inside && i && at <= stop && stop - at + 1 < d->grain)
                stop = 0;
            if (!inside && i && start != at) {
                /* Not more than a unit is left behind the aligned start. */
                if (at < stop && stop - at + 1 >= d->grain && (start > stop || stop - start + 1 <= d->grain))
                    start = at;
                else if (at >= stop || stop - at + 1 < d->grain)
                    stop = 0;
            }
            if (start < stop && (!inside || stop - start + 1 >= d->grain))
                r[k++] = (struct dl_range) { start, stop };
            if (i < n && used[i].to + 1 > at)
                at = used[i].to + 1;
        }
    }
    free (used);
    qsort (r, (size_t) k, sizeof *r, dl_by_start);
    return k;
}

static void
sf_list_free (const struct dl_disk *d)
{
    static const struct tt_col columns[] = { { .name = "Start", .flags = TT_RIGHT }, { .name = "End", .hint = 5, .flags = TT_RIGHT },
        { .name = "Sectors", .flags = TT_RIGHT }, { .name = "Size", .hint = 5, .flags = TT_RIGHT } };
    struct dl_range *r = NULL;
    struct tt t = { .mode = TT_TABLE, .screen = tt_screen () };
    uint64_t sum = 0;
    char text[64];
    int n;
    if (!d->label)
        return;
    n = sf_free_ranges (d, &r);
    for (int c = 0; c < 4; c++)
        t.col[t.ncols++] = columns[c];
    for (int i = 0; i < n; i++) {
        uint64_t size = r[i].to - r[i].from + 1;
        int row = tt_add (&t, -1);
        sum += size;
        snprintf (text, sizeof text, "%" PRIu64, r[i].from);
        t.row[row].cell[0] = strdup (text);
        snprintf (text, sizeof text, "%" PRIu64, r[i].to);
        t.row[row].cell[1] = strdup (text);
        snprintf (text, sizeof text, "%" PRIu64, size);
        t.row[row].cell[2] = strdup (text);
        if (sf.bytes)
            snprintf (text, sizeof text, "%" PRIu64, size * d->sector);
        else
            bos_human_size (size * d->sector, 0, text, sizeof text);
        t.row[row].cell[3] = strdup (text);
    }
    if (!sf.quiet) {
        printf ("Unpartitioned space %s: %s, %" PRIu64 " bytes, %" PRIu64 " sectors\n", d->path,
                sf_fine_size (sum * d->sector, text, sizeof text), sum * d->sector, sum);
        sf_units (d);
    }
    if (n) {
        if (!sf.quiet)
            putchar ('\n');
        tt_print (&t);
    }
    tt_free (&t);
    free (r);
}

/* Look for what cannot be right; how many errors. */
static int
sf_verify (const struct dl_disk *d)
{
    int errors = 0, used = 0;
    if (d->label == DL_GPT && d->misplaced) {
        dl_note ("MyLBA mismatch with real position at backup header.");
        errors++;
    }
    uint64_t taken = 0;
    char text[32];
    if (!d->label) {
        printf ("unrecognized partition table type\n");
        return 0;
    }
    for (int i = 0; i < d->slots; i++) {
        const struct dl_part *p = &d->part[i];
        if (!p->used)
            continue;
        used++;
        uint64_t end = p->start + (p->size ? p->size - 1 : 0);
        if (d->label == DL_GPT && (end > d->last || p->start < d->first)) {
            sf_warn (p->start < d->first ? "Partition %d is too small." : "Partition %d is too big for the disk.", i + 1);
            errors++;
        }
        for (int j = 0; j < i; j++) {
            const struct dl_part *q = &d->part[j];
            if (!q->used || !q->size || !p->size || (d->label == DL_DOS && (j == d->ext || i == d->ext || (i >= 4 && j < 4))))
                continue;
            if (p->start <= q->start + q->size - 1 && q->start <= end) {
                if (d->label == DL_GPT)
                    sf_warn ("Partition %d overlaps with partition %d.", i + 1, j + 1);
                else
                    sf_warn ("Partition %d: overlaps partition %d.", j + 1, i + 1);
                errors++;
            }
        }
        if (d->label == DL_DOS && (i >= 4 || !dl_is_extended (p->type)))
            taken += p->size + (i >= 4);
    }
    for (int i = 4; d->label == DL_DOS && i < 4 + d->logicals; i++) {
        const struct dl_part *p = &d->part[i], *x = &d->part[d->ext];
        if (p->start < x->start || p->start + p->size > x->start + x->size) {
            sf_warn ("Logical partition %d: not entirely in partition %d.", i + 1, d->ext + 1);
            errors++;
            break;
        }
    }
    if (errors) {
        printf ("%d error%s detected.\n", errors, errors == 1 ? "" : "s");
        return errors;
    }
    printf ("No errors detected.\n");
    if (d->label == DL_DOS) {
        /* Counted from the first partition on. */
        uint64_t base = d->part[0].used && !dl_is_extended (d->part[0].type) ? d->part[0].start : 1;
        uint64_t all = d->sectors > base ? d->sectors - base : 0;
        if (taken > all)
            printf ("Total allocated sectors %" PRIu64 " greater than the maximum %" PRIu64 ".\n", taken + base,
                    d->sectors);
        else if (all > taken)
            printf ("Remaining %" PRIu64 " unallocated %u-byte sectors.\n", all - taken, d->sector);
        return 0;
    }
    struct dl_range *r = NULL;
    int n = 0;
    uint64_t sum = 0, most = 0;
    r = malloc (((size_t) d->slots + 2) * sizeof *r);
    n = r ? dl_free (d, 0, -1, r) : 0;
    for (int i = 0; i < n; i++) {
        uint64_t size = r[i].to - r[i].from + 1;
        sum += size;
        if (size > most)
            most = size;
    }
    free (r);
    uint32_t v = dl_le32 (d->header + 8);
    printf ("Header version: %u.%u\n", v >> 16, v & 0xffff);
    printf ("Using %d out of %d partitions.\n", used, d->slots);
    printf ("A total of %" PRIu64 " free sectors is available in %d segment%s", sum, n, n == 1 ? "" : "s");
    if (n > 1)
        printf (" (the largest is %s)", sf_long_size (most * d->sector, text, sizeof text));
    printf (".\n");
    return 0;
}

/* ---- adding and changing ---- */

/* What a line of a script asks for. */
struct sf_want {
    int part;                                   /* from 0, or -1 */
    int has_start, has_size, boot;              /* boot: 1, 0, or -1 */
    int start_sign, size_sign, start_bytes, size_bytes, size_max;
    uint64_t start, size;
    char *type, *name, *uuid, *attrs;
};

/* A number as it stands in a script: 0, or -1. BYTES is set when it has a
   unit. */
static int
sf_number (const char *s, uint64_t *out, int *bytes)
{
    char *end;
    errno = 0;
    *bytes = 0;
    if (!isdigit ((unsigned char) *s))
        return -1;
    unsigned long long v = strtoull (s, &end, 0);
    if (errno || end == s)
        return -1;
    if (!*end) {
        *out = v;
        return 0;
    }
    uint64_t part = 0, scale = 1, unit = 1;
    if (*end == '.') {
        for (end++; isdigit ((unsigned char) *end); end++)
            if (scale < 1000000) {
                part = part * 10 + (uint64_t) (*end - '0');
                scale *= 10;
            }
    }
    const char *units = "KMGTPEZY", *u = *end ? strchr (units, toupper ((unsigned char) *end)) : NULL;
    if (!u)
        return -1;
    unsigned step = 1024;
    if (!strcasecmp (end + 1, "B"))
        step = 1000;
    else if (end[1] && strcasecmp (end + 1, "iB"))
        return -1;
    for (int i = 0; i <= u - units; i++)
        if (__builtin_mul_overflow (unit, step, &unit))
            return -1;
    if (__builtin_mul_overflow (v, unit, &v))
        return -1;
    *out = v + (uint64_t) ((unsigned __int128) unit * part / scale);
    *bytes = 1;
    return 0;
}

/* The end of a partition from START with SIZE sectors that were given in
   bytes: on a boundary near it when it is larger than the alignment. */
static uint64_t
sf_near_end (const struct dl_disk *d, uint64_t start, uint64_t end, uint64_t limit)
{
    if (end - start < d->grain || end == limit)
        return end;
    if (dl_down (d, limit) < start + (start % d->grain ? d->grain : 1))
        return end - 1;
    uint64_t low = dl_up (d, start), high = dl_down (d, limit), near = (end + d->grain / 2) / d->grain * d->grain;
    if (near < low)
        near = low;
    if (near > high)
        near = high;
    return near > start ? near - 1 : end;
}

static int
sf_new_dos (struct dl_disk *d, const struct sf_want *w)
{
    struct dl_range r[DL_DOS_SLOTS + 2];
    int slot = w->part, logical = 0, n, found = 0, spare = 0;
    uint64_t start = 0, end, limit = 0, size = w->size_bytes ? w->size / d->sector : w->size;
    uint64_t given = w->start_bytes ? w->start / d->sector : w->start;
    uint64_t stop;
    int has_start = w->has_start, has_size = w->has_size && !w->size_max, extended = 0, some = 0;
    struct dl_part *p;

    while (spare < 4 && d->part[spare].used)
        spare++;
    for (int i = 0; i < 4; i++)
        some |= d->part[i].used;
    if (w->type) {
        struct dl_part kind;
        sf_type (d, w->type, 1, &kind);
        extended = dl_is_extended (kind.type);
    }
    if (slot >= 0) {
        logical = slot >= 4;
        if (logical && d->ext < 0) {
            sf_warn ("Extended partition does not exists. Failed to add logical partition.");
            return EINVAL;
        }
        if (slot < 4 && d->part[slot].used)
            return EINVAL;
    } else if (has_start && d->ext >= 0 && given >= d->part[d->ext].start
               && given < d->part[d->ext].start + d->part[d->ext].size)
        logical = 1;
    else if (spare == 4) {
        logical = 1;
        if ((has_start || d->ext < 0) && !extended) {
            sf_warn ("Primary partition not available.");
            return ERANGE;
        }
    } else {
        /* A primary one needs room outside of the extended one. */
        n = dl_free (d, 0, -1, r);
        for (int i = 0; i < n && !found; i++)
            found = r[i].to - r[i].from + 1 >= d->grain;
        logical = !found && (d->ext >= 0 ? !has_start : sf.part < 0 && (spare < 3 || n));
        if (logical && d->ext < 0)
            sf_say ("All space for primary partitions is in use.\n");
    }
    if (logical && d->ext < 0)
        return EINVAL;
    if (extended && d->ext >= 0) {
        sf_warn ("Extended partition already exists.");
        return EINVAL;
    }
    if (logical && d->logicals >= DL_LOGICALS)
        return ENOSPC;
    if (!logical && slot < 0)
        slot = spare;

    n = dl_free (d, logical, -1, r);
    if (logical && d->logicals) {
        /* A gap counts when it has a whole unit, without a wanted start
           behind the first aligned sector. */
        int kept = 0;
        for (int i = 0; i < n; i++) {
            uint64_t at = dl_up (d, r[i].from + d->first);
            int last = r[i].to == d->part[d->ext].start + d->part[d->ext].size - 1;
            if (d->grain == 1 || (has_start ? r[i].to - r[i].from + 1 >= d->grain
                                  : (last && r[i].from + d->first <= r[i].to) || (at <= r[i].to && r[i].to - at + 1 >= d->grain)))
                r[kept++] = r[i];
        }
        n = kept;
    }
    found = 0;
    if (has_start) {
        uint64_t from = logical ? d->part[d->ext].start + 1 : 1;
        uint64_t to = logical ? d->part[d->ext].start + d->part[d->ext].size - 1 : d->last;
        uint64_t need = has_size && size ? size : 1;
        for (int i = 0; i < n; i++)
            if (need - 1 <= r[i].to - r[i].from)
                found = 1;
        if (!found && some)
            return ENOSPC;
        int elsewhere = found;
        found = 0;
        if (given < from || given > to) {
            if (slot < 4)
                sf_warn ("Start sector %" PRIu64 " out of range.", given);
            return ERANGE;
        }
        /* The start that would be taken without a wish. */
        uint64_t usual = d->last + 1;
        for (int i = 0; !logical && i < n && usual > d->last; i++)
            if (dl_up (d, r[i].from) <= r[i].to)
                usual = dl_up (d, r[i].from);
        /* What is in front of the usual first sector is free, too. */
        if (!logical && n && r[0].from == d->first)
            r[0].from = 1;
        else if (!logical && given < d->first) {
            memmove (r + 1, r, (size_t) n++ * sizeof *r);
            r[0] = (struct dl_range) { 1, d->first - 1 };
        }
        for (int i = 0; i < n && !found; i++) {
            uint64_t at = r[i].from + (!logical ? 0 : d->logicals && r[i].from == d->part[d->ext].start ? 1 : d->first);
            if (at < given)
                at = given;
            if (at > r[i].to)
                continue;
            if (need - 1 > r[i].to - at) {
                if (at == given) {
                    elsewhere = 0;
                    break;
                }
                continue;
            }
            start = at;
            limit = r[i].to;
            found = 1;
        }
        if (!found && !elsewhere)
            return ENOSPC;
        if (!logical && given >= usual && (!found || start != given)) {
            /* Within another partition: on to the next free sector. */
            if (!found || has_size)
                return ENOSPC;
        } else if (!found || start != given) {
            sf_warn ("Start sector %" PRIu64 " out of range.", given);
            return ERANGE;
        }
        if (start != given)
            sf_say ("Sector %" PRIu64 " is already allocated.\n", given);
    } else {
        for (int i = 0; i < n && !found; i++) {
            uint64_t at = dl_up (d, logical ? r[i].from + d->first : r[i].from);
            /* The last piece of the disk is used from its beginning. */
            if (!logical && at <= r[i].to && r[i].to == d->last && at != r[i].from && r[i].to - at + 1 <= d->grain)
                at = r[i].from;
            if (logical && at > r[i].to)
                at = r[i].from + d->first;
            if (at > r[i].to || (has_size && size && size - 1 > r[i].to - at))
                continue;
            start = at;
            limit = r[i].to;
            found = 1;
        }
        if (!found && (logical || some))
            return ENOSPC;
        if (!found) {
            start = d->last + 1;
            limit = d->last;
        }
    }
    if (start > limit)
        end = limit;                            /* nothing is left: size 0 */
    else if (!has_size)
        end = limit;
    else if (w->size_bytes)
        end = d->grain == 1 ? start + (size ? size - 1 : 0) : (stop = start + size > limit ? limit : start + size, sf_near_end (d, start, stop, limit));
    else
        end = start + (size ? size - 1 : 0);
    if (end > limit && start <= limit)
        end = limit;
    if (logical) {
        slot = 4 + d->logicals;
        d->logicals++;
    }
    p = &d->part[slot];
    memset (p, 0, sizeof *p);
    p->type = 0x83;
    if (w->type)
        sf_type (d, w->type, 1, p);
    p->used = 1;
    p->start = start;
    p->size = end + 1 - start;
    p->boot = w->boot == 1 ? 0x80 : 0;
    if (logical) {
        /* The first link is at the start of the extended partition; no other
           may be there. */
        uint64_t base = d->part[d->ext].start, back = d->first;
        p->ebr = slot == 4 ? base : start > base + back ? start - back : start == base + back && back > 1 ? base + 1
                 : start - 1;
    } else if (dl_is_extended (p->type) && d->ext < 0)
        d->ext = slot;
    return -(slot + 1);
}

static int
sf_new_gpt (struct dl_disk *d, const struct sf_want *w)
{
    struct dl_range *r = malloc (((size_t) d->slots + 2) * sizeof *r), *best = NULL;
    int slot = w->part, n;
    uint64_t start, end, limit = 0, size = w->size_bytes ? w->size / d->sector : w->size;
    struct dl_part made = { .used = 1 };
    int rc = 0;
    if (!r)
        return ENOMEM;
    if (slot < 0)
        for (slot = 0; slot < d->slots && d->part[slot].used; slot++)
            ;
    if (slot >= d->slots || d->part[slot].used) {
        rc = slot >= d->slots ? ENOSPC : EINVAL;
        goto out;
    }
    dl_guid_read (sf_short[0].guid, made.kind);
    if (w->type && sf_type (d, w->type, 1, &made)) {
        rc = EINVAL;
        goto out;
    }
    n = dl_free (d, 0, -1, r);
    if (w->has_start) {
        start = w->start_bytes ? w->start / d->sector : w->start;
        for (int i = 0; i < n; i++)
            if (start >= r[i].from && start <= r[i].to)
                best = &r[i];
        if (!best) {
            sf_warn ("Sector %" PRIu64 " already used.", start);
            rc = ERANGE;
            goto out;
        }
    } else {
        for (int i = 0; i < n; i++)
            if (!best || r[i].to - r[i].from > best->to - best->from)
                best = &r[i];
        if (!best) {
            rc = ENOSPC;
            goto out;
        }
        start = dl_up (d, best->from);
        if (best->to - best->from + 1 < d->grain) {
            rc = ENOSPC;
            goto out;
        }
        if (start > best->to || best->to - start < d->grain)
            start = best->from;                 /* a small piece from its beginning */
    }
    limit = best->to;
    /* At the end of the disk the last piece stays free. */
    if (limit == d->last && limit > start)
        limit = (dl_down (d, limit) >= start + (start % d->grain ? d->grain : 1) ? dl_down (d, limit) : limit) - 1;
    if (!w->has_size || w->size_max)
        end = limit;
    else if (w->size_bytes)
        end = d->grain == 1 ? start + (size ? size - 1 : 0) : sf_near_end (d, start, start + (size ? size - 1 : 0), limit);
    else
        end = start + size - 1;
    /* A size of 0, or one past the last number there is, ends before START. */
    if (w->has_size ? end < start : end <= start) {
        sf_warn ("Could not create partition %d", slot + 1);
        rc = EINVAL;
        goto out;
    }
    if (end > d->last) {
        sf_warn ("The last usable GPT sector is %" PRIu64 ", but %" PRIu64 " is requested.", d->last, end);
        rc = EINVAL;
        goto out;
    }
    dl_guid_new (made.uuid);
    if (w->uuid && dl_guid_read (w->uuid, made.uuid)) {
        rc = EINVAL;
        goto out;
    }
    if (w->name)
        sf_set_name (&made, w->name);
    if (w->attrs)
        sf_read_attrs (w->attrs, &made.attrs);
    made.start = start;
    made.size = end + 1 - start;
    d->part[slot] = made;
    rc = -(slot + 1);
out:
    free (r);
    return rc;
}

/* Ask until somebody says yes or no; without an answer it is no. */
static int
sf_ask (const char *question)
{
    char answer[64];
    int said = -1;
    clearerr (stdin);
    putchar ('\n');
    while (said < 0) {
        printf ("%s [Y]es/[N]o: ", question);
        fflush (stdout);
        if (!fgets (answer, sizeof answer, stdin)) {
            clearerr (stdin);
            return 0;
        }
        said = yes_answer (answer);
    }
    return said;
}

/* The signature of a file system, of swap space, or of a RAID member at START of
   the disk, or NULL; with WIPE remove all of them. PARTITIONS looks for
   partition tables, too. */
static char *
sf_signature (const struct dl_disk *d, uint64_t start, uint64_t sectors, int partitions, int wipe)
{
    char *found = NULL;
    blkid_probe probe = sectors ? blkid_new_probe () : NULL;
    if (!probe)
        return NULL;
    if (!blkid_probe_set_device (probe, d->fd, (blkid_loff_t) (start * d->sector), (blkid_loff_t) (sectors * d->sector))) {
        blkid_probe_enable_superblocks (probe, 1);
        blkid_probe_set_superblocks_flags (probe, BLKID_SUBLKS_TYPE | (wipe ? BLKID_SUBLKS_MAGIC : 0));
        blkid_probe_enable_partitions (probe, partitions);
        if (partitions && wipe)
            blkid_probe_set_partitions_flags (probe, BLKID_PARTS_MAGIC);
        while (!blkid_do_probe (probe)) {
            const char *type;
            if (!found && (!blkid_probe_lookup_value (probe, "TYPE", &type, NULL)
                           || !blkid_probe_lookup_value (probe, "PTTYPE", &type, NULL)))
                found = strdup (type);
            if (!wipe || blkid_do_wipe (probe, 0))
                break;
        }
    }
    blkid_free_probe (probe);
    return found;
}

/* A new partition: its number, or 0 after a message. */
static int
sf_new (struct dl_disk *d, const struct sf_want *w, int line)
{
    char size[64];
    int rc = d->label == DL_DOS ? sf_new_dos (d, w) : d->label == DL_GPT ? sf_new_gpt (d, w) : EINVAL;
    if (rc < 0) {
        const struct dl_part *p = &d->part[-rc - 1];
        sf_say ("Created a new partition %d of type '%s' and of size %s.\n", -rc, sf_odd_type ? "Unknown" : dl_type_name (d, p),
                sf_long_size (p->size * d->sector, size, sizeof size));
        char *type = sf_signature (d, p->start, p->size, 0, 0);
        if (type) {
            sf_warn ("Partition #%d contains a %s signature.", -rc, type);
            if (sf.wipe_parts == 2 || (sf.wipe_parts && sf_ask ("Do you want to remove the signature?"))) {
                sf_say ("The signature will be removed by a write command.\n");
                d->part[-rc - 1].wipe = 1;
            }
            free (type);
        }
        if (isatty (STDIN_FILENO) && !sf.quiet) {
            char node[4096];
            bos_human_size (p->size * d->sector, 0, size, sizeof size);
            printf ("%12s : %12" PRIu64 " %12" PRIu64 " (%s) %s\n", sf_node (d, -rc, node, sizeof node), p->start,
                    p->start + p->size - 1, size, dl_type_name (d, p));
        }
        return -rc;
    }
    if (rc == ENOSPC)
        sf_warn (d->label == DL_GPT ? "No enough free sectors available." : "No free sectors available.");
    if (sf.part < 0)
        sf_warn ("Failed to add #%d partition: %s", line, strerror (rc));
    return 0;
}

/* An extended partition that has logical ones stays one. */
static int
sf_in_use (const struct dl_disk *d, int i, const char *type, int script)
{
    struct dl_part kind;
    if (d->label != DL_DOS || i != d->ext || !d->logicals)
        return 0;
    sf_type (d, type, script, &kind);
    if (dl_is_extended (kind.type))
        return 0;
    sf_warn ("Cannot change type of the extended partition which is already used by logical partitions. "
             "Delete logical partitions first.");
    return 1;
}

/* Change the partition of -N; 0, or -1 after a message. */
static int
sf_change (struct dl_disk *d, int i, const struct sf_want *w)
{
    struct dl_part *p = &d->part[i], was = *p;
    struct dl_range *r = NULL;
    int inside = d->label == DL_DOS && i >= 4, n, fits = 0;
    uint64_t start = p->start, size = p->size, limit = 0;
    uint64_t by = w->start_bytes ? w->start / d->sector : w->start, much = w->size_bytes ? w->size / d->sector : w->size;
    if (w->type && sf_in_use (d, i, w->type, 1))
        return -1;
    if (w->type && d->label == DL_DOS && d->ext >= 0 && i != d->ext) {
        struct dl_part kind;
        sf_type (d, w->type, 1, &kind);
        if (dl_is_extended (kind.type)) {
            sf_warn ("Extended partition already exists.");
            return -1;
        }
    }
    if (w->type && sf_type (d, w->type, 1, p))
        return errno = EINVAL, sf_warn ("Failed to set partition type: %s", strerror (EINVAL)), -1;
    if (w->boot >= 0 && d->label == DL_DOS)
        p->boot = w->boot ? 0x80 : 0;
    if (d->label == DL_GPT) {
        if (w->uuid)
            dl_guid_read (w->uuid, p->uuid);
        if (w->name)
            sf_set_name (p, w->name);
        if (w->attrs)
            sf_read_attrs (w->attrs, &p->attrs);
    }
    if (w->has_start)
        start = w->start_sign > 0 ? start + by : w->start_sign < 0 ? start - by : by;
    if (w->has_size && !w->size_max)
        size = w->size_sign > 0 ? size + much : w->size_sign < 0 ? size > much ? size - much : 0 : much;
    if (start == was.start && size == was.size && !w->size_max)
        return 0;
    int wraps = (w->has_start && w->start_sign > 0 && start < by) || (w->has_start && w->start_sign < 0 && by > was.start)
                || (w->has_size && w->size_sign > 0 && size < much);
    r = malloc (((size_t) d->slots + 2) * sizeof *r);
    if (!r)
        return -1;
    n = dl_free (d, inside, i, r);
    for (int k = 0; k < n; k++)
        if ((start >= r[k].from + (inside ? d->first : 0) || start == was.start) && start >= r[k].from && start <= r[k].to) {
            limit = r[k].to;
            fits = 1;
            /* Behind a logical one a gap counts when another could start in it. */
            if (inside && was.start + was.size - 1 <= limit && was.start + was.size - 1 + d->first >= limit)
                limit = was.start + was.size - 1;
        }
    free (r);
    if (w->size_max && fits)
        size = limit - start + 1;
    if (!fits || wraps || start > limit || (w->has_size && w->size_sign < 0 && much > was.size) || (size && size - 1 > limit - start)) {
        *p = was;
        sf_warn ("Failed to resize partition #%d.", i + 1);
        return -1;
    }
    p->start = start;
    p->size = size;
    return 0;
}

/* ---- scripts ---- */

struct sf_head { char *label, *id, *first, *last, *length, *grain; uint32_t sector; };

static char *
sf_trim (char *s)
{
    while (isspace ((unsigned char) *s))
        s++;
    size_t n = strlen (s);
    while (n && isspace ((unsigned char) s[n - 1]))
        s[--n] = '\0';
    return s;
}

/* A line NAME: VALUE. 1 when it is one, 0 when not, -1 when it is wrong. */
static int
sf_header (struct dl_disk *d, struct sf_head *h, char *line)
{
    char *colon = strchr (line, ':'), *equal = strchr (line, '=');
    if (!colon || (equal && equal < colon) || (equal && colon < equal))
        return 0;
    *colon = '\0';
    char *name = sf_trim (line), *value = sf_trim (colon + 1);
    if (!*name || !*value)
        return -1;
    char **to = NULL;
    if (!strcmp (name, "label")) {
        if (strcmp (value, "dos") && strcmp (value, "gpt"))
            return -1;
        to = &h->label;
    } else if (!strcmp (name, "unit")) {
        if (strcmp (value, "sectors"))
            return -1;
    } else if (!strcmp (name, "label-id"))
        to = &h->id;
    else if (!strcmp (name, "first-lba"))
        to = &h->first;
    else if (!strcmp (name, "last-lba"))
        to = &h->last;
    else if (!strcmp (name, "table-length"))
        to = &h->length;
    else if (!strcmp (name, "grain"))
        to = &h->grain;
    else if (!strcmp (name, "sector-size")) {
        h->sector = (uint32_t) strtoul (value, NULL, 10);
        if (h->sector && h->sector != d->sector)
            sf_warn ("The script and device sector size differ; the sizes will be recalculated to match the device.");
    } else if (strcmp (name, "device")) {
        sf_warn ("Unknown script header '%s' -- ignore.", name);
        return 1;
    }
    if (to)
        *to = strdup (value);
    sf_say ("Script header accepted.\n");
    return 1;
}

/* Take the next value of a list of NAME=VALUE or of plain fields off *AT; it
   ends at a separator. NULL when a quotation is not closed. */
static char *
sf_value (char **at)
{
    char *s = *at, *from, *end;
    while (*s == ' ' || *s == '\t')
        s++;
    from = s;
    if (*s == '"') {
        from = ++s;
        end = strchr (s, '"');
        if (!end)
            return NULL;
        s = end + 1;
        *end = '\0';
    } else {
        s += strcspn (s, " \t,;");
        end = s;
    }
    char *next = s + strspn (s, " \t");
    if (*next == ',' || *next == ';')
        next++;
    else if (*next && next == s)
        return NULL;
    *end = '\0';
    *at = next;
    return from;
}

static int
sf_want_number (const char *s, int size, struct sf_want *w)
{
    int sign = *s == '+' ? 1 : *s == '-' ? -1 : 0;
    uint64_t v = 0;
    int bytes = 0;
    if (!*s || !strcmp (s, "-"))
        return 0;
    if (!strcmp (s, "+")) {
        if (size)
            w->has_size = w->size_max = 1;
        return 0;
    }
    if (sf_number (s + (sign != 0), &v, &bytes))
        return -1;
    if (size)
        w->has_size = 1, w->size = v, w->size_bytes = bytes, w->size_sign = sign, w->size_max = 0;
    else
        w->has_start = 1, w->start = v, w->start_bytes = bytes, w->start_sign = sign;
    return 0;
}

/* Read a line that describes a partition. 0, or -1. */
static int
sf_partition (char *line, struct sf_want *w)
{
    char *s = line, *equal = strchr (s, '='), *colon = strchr (s, ':');
    memset (w, 0, sizeof *w);
    w->part = w->boot = -1;
    if (equal && colon && colon < equal) {
        char *digits = colon;
        while (digits > s && isspace ((unsigned char) digits[-1]))
            digits--;
        *digits = '\0';
        while (digits > s && isdigit ((unsigned char) digits[-1]))
            digits--;
        if (*digits)
            w->part = atoi (digits) - 1;
        s = colon + 1;
    }
    if (equal) {
        while (*(s += strspn (s, " \t"))) {
            static const char *const names[] = { "start=", "size=", "type=", "Id=", "name=", "uuid=", "attrs=" };
            int which = -1;
            if (!strncasecmp (s, "bootable", 8) && !isalnum ((unsigned char) s[8]) && s[8] != '=') {
                s += 8;
                if (!sf_value (&s))
                    return -1;
                w->boot = 1;
                continue;
            }
            for (int i = 0; i < 7 && which < 0; i++)
                if (!strncasecmp (s, names[i], strlen (names[i])))
                    which = i;
            if (which < 0)
                return -1;
            s += strlen (names[which]);
            char *value = sf_value (&s);
            if (!value)
                return -1;
            switch (which) {
            case 0:
            case 1:
                if (sf_want_number (value, which, w))
                    return -1;
                break;
            case 2:
            case 3: w->type = value; break;
            case 4: w->name = value; break;
            case 5: w->uuid = value; break;
            case 6: w->attrs = value; break;
            }
        }
        return 0;
    }
    for (int field = 0; *(s += strspn (s, " \t")); field++) {
        char *value = sf_value (&s);
        if (!value)
            return -1;
        switch (field) {
        case 0:
        case 1:
            if (sf_want_number (value, field, w))
                return -1;
            break;
        case 2:
            if (*value && strcmp (value, "-"))
                w->type = value;
            break;
        case 3:
            if (!strcmp (value, "*") || !strcmp (value, "+"))
                w->boot = 1;
            else if (!strcmp (value, "-"))
                w->boot = 0;
            else if (*value)
                return -1;
        }
    }
    return 0;
}

/* Say that the disk has the signature TYPE. */
static void
sf_collision (const char *type)
{
    if (sf.quiet)
        return;
    if (sf.wipe)
        sf_warn ("The device contains '%s' signature and it may be removed by a write command. See sfdisk(8) man page "
                 "and --wipe option for more details.", type);
    else
        sf_warn ("The device contains '%s' signature and it may remain on the device. It is recommended to wipe the "
                 "device with wipefs(8) or sfdisk --wipe, in order to avoid possible collisions.", type);
    putchar ('\n');
}

/* Make the label that the script or --label asks for. 0, or an errno. */
static int
sf_label (struct dl_disk *d, const struct sf_head *h, int had)
{
    const char *kind = h->label ? h->label : sf.label ? sf.label : had == DL_GPT ? "gpt" : "dos";
    const struct sf_head other = { .length = h->length };
    char *end, text[40];
    uint64_t grain = 0;
    int rc;
    if (h->grain) {
        int bytes;
        if (sf_number (h->grain, &grain, &bytes))
            return EINVAL;
    }
    if (!strcmp (kind, "dos")) {
        uint32_t id = 0;
        if (h->id) {
            unsigned long v = strtoul (h->id, &end, 0);
            if (end != h->id && !*end && v <= UINT32_MAX)
                id = (uint32_t) v;
        }
        if (!id && getrandom (&id, sizeof id, 0) != (ssize_t) sizeof id)
            id = (uint32_t) getpid ();
        dl_defaults (d, grain);
        rc = dl_new_dos (d, id);
        if (rc)
            return errno;
        sf_too_large (d);
        sf_say ("Created a new DOS (MBR) disklabel with disk identifier 0x%08" PRIx32 ".\n", id);
        return h->length ? EINVAL : 0;
    }
    if (strcmp (kind, "gpt"))
        return EINVAL;
    unsigned char id[16];
    if (!h->id || dl_guid_read (h->id, id))
        dl_guid_new (id);
    dl_defaults (d, grain);
    if (dl_new_gpt (d, id))
        return errno;
    if (h->sector && h->sector != d->sector)
        h = &other;
    for (int i = 0; i < 2; i++) {
        const char *text_of = i ? h->last : h->first;
        if (i && text_of && sf.force) {
            sf_warn ("Ignoring last-lba script header.");
            break;
        }
        uint64_t v = text_of ? strtoull (text_of, &end, 10) : 0;
        if (!text_of)
            continue;
        if (end == text_of || *end)
            return EINVAL;
        if (v > d->last || (!i && v < dl_gpt_sectors (d, 128) + 2)) {
            sf_warn ("%s LBA specified by script is out of range.", i ? "Last" : "First");
            return ERANGE;
        }
        *(i ? &d->last : &d->first) = v;
    }
    if (h->length) {
        unsigned long v = strtoul (h->length, &end, 10);
        if (end == h->length || *end)
            return EINVAL;
        if (!v)
            return ERANGE;
    }
    sf_say ("Created a new GPT disklabel (GUID: %s).\n", dl_guid_text (id, text));
    if (h->length) {
        unsigned long v = strtoul (h->length, &end, 10);
        if (end == h->length || *end || !v)
            return EINVAL;
        if (v > 65536 || dl_gpt_sectors (d, (uint32_t) v) + 2 > d->first)
            return ENOSPC;
        struct dl_part *more = calloc (v, sizeof *more);
        if (!more)
            return ENOMEM;
        int was = d->slots;
        free (d->part);
        d->part = more;
        d->slots = (int) v;
        if (was != d->slots) {
            if (!h->last)
                d->last = d->sectors - dl_gpt_sectors (d, (uint32_t) v) - 2;
            if (d->slots < was)
                sf_say ("The maximal number of partitions is %d (default is %d).\n", d->slots, was);
        }
    }
    return 0;
}

static void
sf_session_help (void)
{
    fputs ("\nHelp:\n Commands:\n"
           "   write    save the table and leave\n"
           "   quit     show the new table, and ask before it is saved\n"
           "   abort    leave without saving\n"
           "   print    show the table as it is now\n"
           "   help     show this text\n"
           "   Ctrl-D   like 'quit'\n\n"
           " A partition:\n"
           "   <start>, <size>, <type>, <bootable>\n\n"
           "   <start>  its first sector, or bytes with a unit:\n"
           "            <number>{K,M,G,T,P,E,Z,Y}; by default the first free place\n\n"
           "   <size>   how many sectors, or bytes with a unit as above;\n"
           "            by default all that is free there\n\n"
           "   <type>   by default Linux data\n"
           "            MBR: a hex number, or L,S,Ex,X,U,R,V\n"
           "            GPT: a UUID, or L,S,H,U,R,V\n\n"
           "   <bootable>  '*' marks an MBR partition as the one to boot\n\n"
           " Example:\n   , 4G     4 GiB at the first free place\n\n", stdout);
}

static char *
sf_directory_name (const char *base)
{
    char *text = NULL;
    const char *home = bos_exported ("HOME"), *name = strrchr (sf.file ? "" : base, '/');
    name = name ? name + 1 : base;
    if (sf.file) {
        name = strrchr (base, '/');
        name = name ? name + 1 : base;
        if (asprintf (&text, "%s-%s", sf.file, name) < 0)
            return NULL;
    } else if (asprintf (&text, "%s/sfdisk-%s", home && *home ? home : ".", name) < 0)
        return NULL;
    return text;
}

/* Save SECTORS sectors from AT in a file of their own. */
static void
sf_save (const struct dl_disk *d, const char *what, const char *base, uint64_t at, uint64_t sectors)
{
    char *name = NULL;
    size_t n = (size_t) (sectors * d->sector);
    unsigned char *data = malloc (n ? n : 1);
    if (!data || asprintf (&name, "%s-0x%08" PRIx64 ".bak", base, at * d->sector) < 0)
        sf_die ("cannot allocate memory");
    if (dl_read (d, at, data, n))
        sf_die ("cannot read %s: %s", d->path, strerror (errno));
    sf_say ("%12s (offset %5" PRIu64 ", size %5zu): %s\n", what, at * d->sector, n, name);
    int fd = open (name, O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        sf_die ("cannot open %s: %s", name, strerror (errno));
    if (write (fd, data, n) != (ssize_t) n || close (fd))
        sf_die ("%s: write failed: %s", name, strerror (errno));
    free (data);
    free (name);
}

static void
sf_backup (const struct dl_disk *d)
{
    char *base = sf_directory_name (d->path);
    if (!base)
        sf_die ("cannot allocate memory");
    char *slash = strrchr (base, '/');
    if (slash) {
        *slash = '\0';
        int fd = open (slash == base ? "/" : base, O_DIRECTORY | O_RDONLY | O_CLOEXEC);
        *slash = '/';
        if (fd < 0 || faccessat (fd, ".", W_OK, 0)) {
            sf_say ("Backup files:\n");
            sf_die ("%s: failed to create a backup", d->path);
        }
        close (fd);
    }
    sf_say ("Backup files:\n");
    if (d->label == DL_GPT) {
        uint64_t each = dl_gpt_sectors (d, (uint32_t) d->slots);
        sf_save (d, "PMBR", base, 0, 1);
        sf_save (d, "GPT Header", base, 1, 1);
        sf_save (d, "GPT Entries", base, dl_le64 (d->header + 72), each);
        sf_save (d, "GPT Backup Entries", base, d->backup - each, each);
        sf_save (d, "GPT Backup Header", base, d->backup, 1);
    } else {
        sf_save (d, "MBR", base, 0, 1);
        for (int i = 0; i < d->logicals; i++)
            sf_save (d, "EBR", base, d->part[4 + i].ebr, 1);
    }
    sf_say ("\n");
    free (base);
}

/* The table is written: tell the user and the kernel. */
static void
sf_altered (struct dl_disk *d)
{
    sf_say ("\nThe partition table has been altered.\n");
    if (d->regular || sf.no_tell)
        return;
    sf_say ("Calling ioctl() to re-read partition table.\n");
    if (ioctl (d->fd, BLKRRPART)) {
        sf_warn ("Re-reading the partition table failed.: %s", strerror (errno));
        sf_warn ("The kernel still uses the old table. The new table will be used at the next reboot or after you run "
                 "partprobe(8) or partx(8).");
    }
}

/* Write the table, and have the kernel read it. */
static void
sf_write (struct dl_disk *d)
{
    if (!sf.act) {
        sf_say ("The partition table is unchanged (--no-act).\n");
        return;
    }
    if (dl_commit (d))
        sf_die ("%s: failed to write disklabel: %s", d->path, strerror (errno));
    sf_altered (d);
}

static void
sf_lock (struct dl_disk *d)
{
    const char *how = sf.lock ? sf.lock : bos_exported ("LOCK_BLOCK_DEVICE");
    int operation = LOCK_EX;
    if (!how || !strcasecmp (how, "no") || !strcmp (how, "0"))
        return;
    if (!strcasecmp (how, "nonblock"))
        operation |= LOCK_NB;
    else if (strcasecmp (how, "yes") && strcmp (how, "1"))
        sf_die ("unsupported lock mode: %s", how);
    if (flock (d->fd, operation))
        sf_die (errno == EWOULDBLOCK ? "%s: device already locked" : "%s: failed to get lock", d->path);
}

static void
sf_open (struct dl_disk *d, const char *path, int writable)
{
    int error = dl_open (d, path, writable, sf.sector);
    if (error)
        sf_die ("cannot open %s: %s", path, strerror (error));
    if (writable)
        sf_lock (d);
    sf_too_large (d);
}

/* Move the SECTORS of the partition of -N from FROM to TO; 0, or -1. */
static int
sf_move (struct dl_disk *d, uint64_t from, uint64_t to, uint64_t sectors)
{
    uint64_t step = (1 << 20) / d->sector, steps = (sectors + step - 1) / step, done = 0;
    unsigned char *data = malloc (step * d->sector);
    char node[4096], *name = NULL;
    FILE *log = NULL;
    int rc = 0;
    if (!data)
        sf_die ("cannot allocate memory");
    sf_node (d, sf.part + 1, node, sizeof node);
    if (sf.move_log) {
        const char *base = strrchr (node, '/'), *home = bos_exported ("HOME");
        int plain = strcmp (sf.move_log, "@default") != 0;
        if (asprintf (&name, "%s%s-%s.move", plain ? sf.move_log : home && *home ? home : ".", plain ? "" : "/sfdisk",
                      base ? base + 1 : node) < 0)
            sf_die ("cannot allocate memory");
    }
    if (!sf.quiet) {
        printf ("\nData move:%s\n", sf.act ? "" : " (--no-act)");
        if (name)
            printf (" typescript file: %s\n", name);
        printf ("  start sector: (from/to) %" PRIu64 " / %" PRIu64 "\n  sectors: %" PRIu64 "\n  step size: %" PRIu64
                " bytes\n\n", from, to, sectors, step * d->sector);
    }
    if (name && !(log = fopen (name, "w"))) {
        rc = errno;
        sf_warn ("cannot open %s: %s", name, strerror (rc));
        goto out;
    }
    if (log) {
        unsigned long long n = d->sector;
        fprintf (log, "# sfdisk: util-linux 2.41 (bash-os)\n# Disk: %s\n# Partition: %d\n# Operation: move data\n"
                 "# Sector size: %u\n", node, sf.part + 1, d->sector);
        fprintf (log, "# Original start offset (sectors/bytes): %llu/%llu\n# New start offset (sectors/bytes): %llu/%llu\n",
                 (unsigned long long) from, from * n, (unsigned long long) to, to * n);
        fprintf (log, "# Area size (sectors/bytes): %llu/%llu\n# Step size (sectors/bytes): %llu/%llu\n# Steps: %llu\n#\n"
                 "# <step>: <from> <to> (step offsets in bytes)\n", (unsigned long long) sectors, sectors * n,
                 (unsigned long long) step, step * n, (unsigned long long) steps);
    }
    for (uint64_t i = 1; done < sectors; i++) {
        uint64_t n = sectors - done < step ? sectors - done : step;
        /* From the side where nothing is overwritten that is still needed. */
        uint64_t at = to > from && to - from < sectors ? sectors - done - n : done;
        if (log)
            fprintf (log, "%05" PRIu64 ": %12" PRIu64 " %12" PRIu64 "\n", i, (from + at) * d->sector, (to + at) * d->sector);
        if (sf.act) {
            int bad = dl_read (d, from + at, data, (size_t) n * d->sector);
            if (bad || dl_write (d, to + at, data, (size_t) n * d->sector)) {
                rc = errno ? errno : EIO;
                sf_warn ("cannot %s at offset: %" PRIu64 "; %s", bad ? "read" : "write",
                         (bad ? from + at : to + at) * d->sector, strerror (rc));
                break;
            }
            if (sf.move_fsync)
                fsync (d->fd);
        }
        done += n;
    }
    if (log && fclose (log) && !rc)
        sf_warn ("%s: write failed", name);
    if (!sf.act)
        sf_say ("Your data has not been moved (--no-act).\n");
out:
    if (rc)
        builtin_error ("%s: failed to move data: %s", node, strerror (rc));
    free (name);
    free (data);
    return rc ? -1 : 0;
}

static int
sf_script (const char *path)
{
    struct dl_disk d;
    struct sf_head head = { 0 };
    struct sf_want w;
    char *line = NULL;
    size_t room = 0;
    int number = 0, next = 0, created = 0, fresh = 0, wiped = 0, made = 0, end = 0, had, tty = isatty (STDIN_FILENO);
    enum { S_EOF, S_WRITE, S_QUIT, S_ABORT, S_WRONG, S_FAILED };
    uint64_t old_start = 0, old_size = 0;
    char node[4096], *signature;

    sf_open (&d, path, 1);
    had = d.label;
    if (sf.part >= 0) {
        if (!d.label)
            sf_die ("%s: cannot modify partition %d: no partition table was found", path, sf.part + 1);
        int slots = d.label == DL_DOS ? 4 + d.logicals : d.slots;
        if (sf.part > slots)
            sf_die ("%s: cannot modify partition %d: partition table contains only %d partitions", path, sf.part + 1, slots);
        if (sf.part >= d.slots || !d.part[sf.part].used)
            sf_warn ("warning: %s: partition %d is not defined yet", path, sf.part + 1);
        created = 1;
        next = sf.part;
        if (next < d.slots) {
            old_start = d.part[next].start;
            old_size = d.part[next].size;
        }
    } else if (sf.append) {
        created = 1;
        next = 1;
        for (int i = 0; i < d.slots; i++)
            if (d.part[i].used)
                next = i + 1;
    }
    if (sf.backup && had)
        sf_backup (&d);
    signature = sf_signature (&d, 0, d.sectors, 0, 0);
    if (!sf.quiet) {
        if (tty)
            printf ("\nWelcome to sfdisk (util-linux 2.41).\nChanges will remain in memory only, until you decide to write "
                    "them.\nBe careful before using the write command.\n\n");
        if (!sf.no_reread && sf.act) {
            printf ("Checking that no-one is using this disk right now ...");
            if (!d.regular && ioctl (d.fd, BLKRRPART) && errno == EBUSY) {
                printf (" FAILED\n\n");
                sf_warn ("This disk is currently in use - repartitioning is probably a bad idea.\nUmount all file "
                         "systems, and swapoff all swap partitions on this disk.\nUse the --no-reread flag to suppress "
                         "this check.\n");
                if (!sf.force)
                    sf_die ("Use the --force flag to overrule all checks.");
            } else
                printf (" OK\n\n");
        }
        if (signature)
            sf_collision (signature);
        sf_disk (&d);
        if (d.label) {
            printf ("\nOld situation:\n");
            sf_table (&d, 1);
        }
    }
    if (tty && !sf.quiet && !d.label)
        printf ("\nsfdisk is going to create a new '%s' disk label.\nUse 'label: <name>' before you define a first "
                "partition\nto override the default.\n", sf.label ? sf.label : "dos");
    if (tty && !sf.quiet)
        printf ("\nType 'help' to get more information.\n");
    sf_say ("\n");
    if (sf.append && d.label == DL_DOS && sf.part < 0 && d.ext < 0 && d.part[0].used && d.part[1].used && d.part[2].used
        && d.part[3].used) {
        sf_say ("All partitions used.\n");
        end = S_QUIT;
        goto done;
    }
    for (;;) {
        char *s;
        ssize_t n;
        if (!sf.quiet || tty) {
            if (created && next >= 0)
                printf ("%s: ", sf_node (&d, next + 1, node, sizeof node));
            else
                printf (">>> ");
            if (tty)
                fflush (stdout);
        }
        do {
            number++;
            n = getline (&line, &room, stdin);
            s = n > 0 ? sf_trim (line) : NULL;
            if (s && *s == '#')
                *s = '\0';
        } while (s && !*s);
        if (!s) {
            end = S_EOF;
            break;
        }
        if (!strcmp (s, "write") || !strcmp (s, "quit") || !strcmp (s, "abort")) {
            end = *s == 'w' ? S_WRITE : *s == 'q' ? S_QUIT : S_ABORT;
            break;
        }
        if (!strcmp (s, "print")) {
            sf_table (&d, 1);
            continue;
        }
        if (!strcmp (s, "help")) {
            sf_session_help ();
            continue;
        }
        int is = made ? 0 : sf_header (&d, &head, s);
        if (is > 0)
            continue;
        if (is < 0 || sf_partition (s, &w)) {
            if (tty) {
                sf_warn ("unsupported command");
                continue;
            }
            sf_warn ("line %d: unsupported command", number);
            end = S_WRONG;
            break;
        }
        if (head.sector && head.sector != d.sector) {
            if (w.has_start && !w.start_bytes)
                w.start = w.start * head.sector / d.sector;
            if (w.has_size && !w.size_bytes)
                w.size = w.size * head.sector / d.sector;
        }
        if (sf.part >= 0) {
            if (sf.part < d.slots && d.part[sf.part].used) {
                if (sf_change (&d, sf.part, &w)) {
                    if (tty)
                        continue;
                    end = S_FAILED;
                    break;
                }
            } else if (d.label == DL_DOS ? w.part = sf.part < 4 ? -1 : sf.part, !sf_new (&d, &w, sf.part + 1)
                                         : !sf_new (&d, &w, sf.part + 1)) {
                if (tty)
                    continue;
                end = S_FAILED;
                break;
            }
            made = 1;
            end = S_QUIT;
            break;
        }
        if (!created) {
            int error = sf_label (&d, &head, had);
            if (error) {
                sf_warn ("Failed to apply script headers, disk label not created: %s", strerror (error));
                if (tty)
                    continue;
                end = S_FAILED;
                break;
            }
            created = fresh = 1;
            if (signature)
                sf_collision (signature);
            else if (sf.wipe_never && had && had != d.label)
                sf_collision (had == DL_GPT ? "gpt" : "dos");
            if (!tty)
                sf_say ("%s: ", sf_node (&d, next + 1, node, sizeof node));
        }
        int slot = sf_new (&d, &w, next + 1);
        if (!slot) {
            if (tty)
                continue;
            end = S_FAILED;
            break;
        }
        made = 1;
        next = slot;
        int left = 0;
        for (int i = 0; i < (d.label == DL_DOS ? 4 : d.slots); i++)
            left += !d.part[i].used;
        if (!left && d.ext < 0) {
            sf_say ("All partitions used.\n");
            end = S_QUIT;
            break;
        }
    }
done:
    free (line);
    if (end == S_EOF)
        sf_say ("Done.\n");
    if ((end == S_EOF || end == S_WRITE) && !created && head.label) {
        /* A script of nothing but a label makes an empty table. */
        int error = sf_label (&d, &head, had);
        if (error) {
            sf_warn ("Failed to apply script headers, disk label not created.");
            end = S_FAILED;
        }
    }
    if (end != S_ABORT && end != S_FAILED && !sf.quiet) {
        printf ("\nNew situation:\n");
        sf_identity (&d);
        sf_table (&d, 1);
    }
    if (end <= S_QUIT)
        for (int i = 0; i < d.slots; i++)
            if (d.part[i].used && d.part[i].wipe)
                sf_say ("%sFilesystem/RAID signature on partition %d will be wiped.\n", wiped++ ? "" : "\n", i + 1);
    if (end >= S_ABORT) {
        sf_say ("Leaving.\n\n");
        dl_close (&d);
        return 1;
    }
    if (tty && (end == S_EOF || end == S_QUIT) && !sf_ask ("Do you want to write this to disk?")) {
        sf_say ("Leaving.\n");
        dl_close (&d);
        return 0;
    }
    if (!d.label && sf.act) {
        dl_close (&d);
        return 1;
    }
    if (d.label == DL_GPT && sf.act)
        for (int i = 0; i < d.slots; i++)
            for (int k = 0; k < i; k++) {
                const struct dl_part *a = &d.part[i], *b = &d.part[k];
                if (a->used && b->used && a->size && b->size && a->start < b->start + b->size && b->start < a->start + a->size) {
                    dl_close (&d);
                    return 1;
                }
            }
    if (sf.act) {
        for (int i = 0; i < d.slots; i++)
            if (d.part[i].used && d.part[i].wipe)
                free (sf_signature (&d, d.part[i].start, d.part[i].size, 0, 1));
        if (fresh && ((sf.wipe && signature) || (!sf.wipe_never && had && had != d.label)))
            free (sf_signature (&d, 0, d.sectors, 1, 1));
    }
    free (signature);
    if (fresh && sf.wipe)
        memset (d.mbr, 0, 440);                 /* a boot loader, too */
    int rc = 0;
    if (sf.move && old_size) {
        const struct dl_part *p = &d.part[sf.part];
        const char *why = p->start == old_start ? "start of the partition has not been moved"
                          : p->size < old_size ? "new partition is smaller than original" : NULL;
        if (!sf.act)
            sf_write (&d);
        else if (dl_commit (&d))
            sf_die ("%s: failed to write disklabel: %s", d.path, strerror (errno));
        if (why) {
            builtin_error ("%s; ignoring --move-data", why);
            rc = 1;
        } else
            rc = sf_move (&d, old_start, p->start, old_size) != 0;
        if (!rc && sf.act)
            sf_altered (&d);
    } else
        sf_write (&d);
    dl_close (&d);
    return rc;
}

/* ---- the other commands ---- */

static void
sf_need_label (const struct dl_disk *d)
{
    if (!d->label)
        sf_die ("%s: does not contain a recognized partition table", d->path);
}

static int
sf_part_number (const char *s)
{
    char *end;
    errno = 0;
    long v = strtol (s, &end, 10);
    if (end != s && !*end && !v)
        sf_die ("partition number must be a positive number");
    if (end == s || *end || errno || v < 1 || v > INT_MAX)
        sf_die ("failed to parse partition number: '%s'", s);
    return (int) v - 1;
}

static void
sf_activate (struct dl_disk *d, char **arg, int n)
{
    int nested = d->label == DL_GPT, changed = 0;
    struct dl_part pmbr[4], *part = d->part;
    if (nested) {
        sf_say ("Activation is unsupported for GPT -- entering nested PMBR.\n");
        for (int i = 0; i < 4; i++)
            dl_dos_entry (&pmbr[i], d->mbr + 446 + 16 * i, 0);
        part = pmbr;
    } else if (d->label != DL_DOS)
        sf_die ("toggle boot flags is supported for MBR or PMBR only");
    if (!n) {
        char node[4096];
        for (int i = 0; i < 4; i++)
            if (part[i].used && part[i].boot == 0x80)
                printf ("%s\n", sf_node (d, i + 1, node, sizeof node));
        return;
    }
    int slots = nested ? 4 : 4 + d->logicals;
    for (int i = 0; i < slots; i++)
        if (part[i].used && part[i].boot == 0x80) {
            part[i].boot = 0;
            sf_say ("The bootable flag on partition %d is disabled now.\n", i + 1);
        }
    for (int i = 0; i < n && strcmp (arg[0], "-"); i++) {
        int k = sf_part_number (arg[i]);
        if (k >= slots)
            sf_die ("%s: partition %d: failed to toggle bootable flag", d->path, i + 2);
        if (dl_is_extended (part[k].type) && part[k].used)
            sf_warn ("Partition %d: is an extended partition.", k + 1);
        part[k].boot = 0x80;
        part[k].used = 1;
        sf_say ("The bootable flag on partition %d is enabled now.\n", k + 1);
        changed = 1;
    }
    (void) changed;
    if (nested)
        for (int i = 0; i < 4; i++)
            d->mbr[446 + 16 * i] = part[i].boot;
    sf_write (d);
}

static void
sf_delete (struct dl_disk *d, char **arg, int n)
{
    if (!n) {
        for (int i = 0; i < d->slots; i++) {
            free (d->part[i].sector);
            memset (&d->part[i], 0, sizeof d->part[i]);
        }
        d->ext = -1;
        d->logicals = 0;
    }
    for (int k = 0; k < n; k++) {
        int i = sf_part_number (arg[k]);
        if (i >= d->slots || !d->part[i].used)
            sf_die ("%s: partition %d: failed to delete", d->path, i + 1);
        if (d->label == DL_DOS && i >= 4) {
            struct dl_part *p = &d->part[i];
            if (i == 4 && d->logicals > 1) {
                /* The chain begins at the start of the extended partition. */
                unsigned char *s = p->sector;
                p->sector = p[1].sector;
                p[1].sector = s;
                unsigned char where = p->where;
                p->where = p[1].where;
                p[1].where = where;
                p[1].ebr = p->ebr;
            }
            free (p->sector);
            memmove (p, p + 1, (size_t) (4 + d->logicals - 1 - i) * sizeof *p);
            d->logicals--;
            memset (&d->part[4 + d->logicals], 0, sizeof *p);
            continue;
        }
        if (d->label == DL_DOS && i == d->ext) {
            for (int j = 4; j < 4 + d->logicals; j++) {
                free (d->part[j].sector);
                memset (&d->part[j], 0, sizeof d->part[j]);
            }
            d->logicals = 0;
            d->ext = -1;
        }
        memset (&d->part[i], 0, sizeof d->part[i]);
    }
    sf_write (d);
}

static int
sf_by_start (const void *a, const void *b)
{
    const struct dl_part *x = a, *y = b;
    if (!x->used || !y->used)
        return y->used - x->used;
    return x->start < y->start ? -1 : x->start > y->start;
}

static void
sf_reorder (struct dl_disk *d)
{
    if (!sf_wrong_order (d, 1)) {
        sf_say ("Nothing to do. Ordering is correct already.\n");
        return;
    }
    if (d->label == DL_DOS) {
        qsort (d->part, 4, sizeof *d->part, sf_by_start);
        d->ext = -1;
        for (int i = 0; i < 4; i++)
            if (d->ext < 0 && d->part[i].used && dl_is_extended (d->part[i].type))
                d->ext = i;
        if (d->logicals)
            qsort (d->part + 4, (size_t) d->logicals, sizeof *d->part, sf_by_start);
        /* The links stay where they are, in their order. */
        for (int i = 1; i < d->logicals; i++)
            for (int k = i; k > 0 && d->part[4 + k].ebr < d->part[3 + k].ebr; k--) {
                uint64_t other = d->part[4 + k].ebr;
                d->part[4 + k].ebr = d->part[3 + k].ebr;
                d->part[3 + k].ebr = other;
            }
    } else
        qsort (d->part, (size_t) d->slots, sizeof *d->part, sf_by_start);
    sf_say ("Partitions order fixed.\n");
    sf_write (d);
}

static void
sf_field (struct dl_disk *d, int command, const char *number, const char *value)
{
    static const char *const what[] = { [SF_PART_LABEL] = "name", [SF_PART_TYPE] = "type", [SF_PART_UUID] = "UUID",
                                        [SF_PART_ATTRS] = "attributes" };
    int i = sf_part_number (number), slots = d->label == DL_DOS ? 4 + d->logicals : d->slots;
    char old[512], new[512];
    struct dl_part *p;
    if (!d->label)
        sf_die ("%s: no partition table found", d->path);
    if (i >= slots)
        sf_die ("%s: partition %d: partition table contains only %d partitions", d->path, i + 1, slots);
    p = &d->part[i];
    if (!p->used)
        sf_die ("%s: partition %d: partition is unused", d->path, i + 1);
    if (!value) {
        if (command == SF_PART_TYPE && d->label == DL_DOS)
            snprintf (old, sizeof old, "%2x", p->type);
        else if (command == SF_PART_TYPE)
            sf_cell (d, i, SC_TYPE_UUID, old, sizeof old);
        else if (command == SF_PART_ATTRS)
            sf_cell (d, i, SC_ATTRS, old, sizeof old);
        else if (d->label == DL_DOS)
            sf_die ("%s: partition %d: failed to get partition %s", d->path, i + 1, what[command]);
        else
            sf_cell (d, i, command == SF_PART_UUID ? SC_UUID : SC_NAME, old, sizeof old);
        if (command != SF_PART_ATTRS || *old)
            printf ("%s\n", old);
        return;
    }
    switch (command) {
    case SF_PART_TYPE:
        if (sf_in_use (d, i, value, 0) || sf_type (d, value, 0, p))
            sf_die ("%s: partition %d: failed to set partition type", d->path, i + 1);
        if (d->label == DL_DOS && !p->type && !sf_odd_type)
            sf_warn ("Type 0 means free space to many systems. Having partitions of type 0 is probably unwise.");
        break;
    case SF_PART_LABEL:
        if (d->label == DL_GPT) {
            sf_name (p, old);
            if (sf_set_name (p, value)) {
                sf_warn ("Failed to translate partition name, name not changed.: %s", strerror (0));
                break;
            }
            sf_say ("Partition name changed from '%s' to '%s'.\n", old, sf_name (p, new));
        }
        break;
    case SF_PART_UUID:
        if (d->label == DL_GPT) {
            dl_guid_text (p->uuid, old);
            if (dl_guid_read (value, p->uuid))
                sf_die ("%s: partition %d: failed to set partition UUID", d->path, i + 1);
            sf_say ("Partition UUID changed from %s to %s.\n", old, dl_guid_text (p->uuid, new));
        }
        break;
    case SF_PART_ATTRS:
        if (d->label == DL_GPT && sf_read_attrs (value, &p->attrs))
            sf_die ("%s: partition %d: failed to set partition attributes", d->path, i + 1);
        break;
    }
    sf_write (d);
}

static void
sf_disk_id (struct dl_disk *d, const char *value)
{
    char old[40], new[40], *end;
    if (!value) {
        if (d->label)
            printf ("%s\n", sf_id (d, old));
        return;
    }
    if (!d->label)
        sf_die ("%s: failed to set disklabel ID", d->path);
    sf_id (d, old);
    if (d->label == DL_DOS) {
        errno = 0;
        unsigned long v = strtoul (value, &end, 0);
        if (end == value || *end || errno || v > UINT32_MAX) {
            sf_warn ("Incorrect value.");
            sf_die ("%s: failed to set disklabel ID", d->path);
        }
        d->dos_id = (uint32_t) v;
    } else if (dl_guid_read (value, d->gpt_id)) {
        sf_warn ("Failed to parse your UUID.");
        sf_die ("%s: failed to set disklabel ID", d->path);
    }
    sf_say ("Disk identifier changed from %s to %s.\n", old, sf_id (d, new));
    sf_write (d);
}

static void
sf_relocate (struct dl_disk *d, const char *how)
{
    int mini = !strcmp (how, "gpt-bak-mini");
    if (d->label == DL_GPT) {
        uint64_t each = dl_gpt_sectors (d, (uint32_t) d->slots), last = d->sectors - each - 2, used = 0;
        for (int i = 0; i < d->slots; i++)
            if (d->part[i].used && d->part[i].start + d->part[i].size > used)
                used = d->part[i].start + d->part[i].size;
        if (mini)
            last = used > d->first ? used : d->first;
        d->last = last;
        d->backup = last + each + 1;
    }
    sf_write (d);
}

static void
sf_discard (struct dl_disk *d)
{
    struct dl_range *r = NULL;
    int n;
    if (!d->label) {
        sf_warn ("failed to gather unpartitioned space: %s", strerror (0));
        _exit (EXECUTION_FAILURE);
    }
    n = sf_free_ranges (d, &r);
    for (int i = 0; i < n; i++) {
        uint64_t range[2] = { r[i].from * d->sector, (r[i].to - r[i].from + 1) * d->sector };
        printf ("Discarding region %" PRIu64 "-%" PRIu64 "\n", r[i].from, r[i].to);
        if (sf.act && ioctl (d->fd, BLKDISCARD, range)) {
            sf_warn ("BLKDISCARD ioctl failed: %s", strerror (d->regular ? ENOTTY : errno));
            bos_finish_output (0);
            _exit (EXECUTION_FAILURE);
        }
    }
    free (r);
}

static void
sf_list_types (void)
{
    const char *kind = sf.label ? sf.label : "dos";
    if (strcmp (kind, "dos") && strcmp (kind, "gpt"))
        sf_die ("unsupported label '%s'", kind);
    printf ("Id  Name\n\n");
    if (!strcmp (kind, "dos"))
        for (size_t i = 0; i < sizeof dl_dos_types / sizeof *dl_dos_types; i++)
            printf ("%2x  %s\n", dl_dos_types[i].code, dl_dos_types[i].name);
    else
        for (size_t i = 0; i < sizeof dl_gpt_types / sizeof *dl_gpt_types; i++)
            printf ("%s  %s\n", dl_gpt_types[i].guid, dl_gpt_types[i].name);
}

/* The commands that take several devices, or all of the system. */
static int
sf_for_each (int command, char **arg, int n)
{
    char **list = arg, *all[256];
    int rc = 0, count = n;
    if (!n) {
        FILE *f = fopen ("/proc/partitions", "r");
        char line[512], name[256];
        list = all;
        while (f && count < 256 && fgets (line, sizeof line, f)) {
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
            all[count++] = strdup (path);
        }
        if (f)
            fclose (f);
    }
    for (int i = 0, shown = 0; i < count; i++) {
        struct dl_disk d;
        struct stat st;
        if (command == SF_VERIFY && i && !sf.quiet)
            printf (" \n");
        int error = dl_open (&d, list[i], 0, sf.sector);
        if (error == EINVAL && command == SF_SIZE && !stat (list[i], &st) && S_ISREG (st.st_mode)) {
            puts ("0");
            continue;
        }
        if (error) {
            if (n || error != ENOMEDIUM) {
                builtin_error ("cannot open %s: %s", list[i], strerror (error));
                rc = n > 0 && command != SF_SIZE;
                if (command == SF_VERIFY || command == SF_GEOMETRY)
                    break;
            }
            continue;
        }
        if (command == SF_SIZE)
            rc = 0;                             /* the last one counts */
        switch (command) {
        case SF_LIST:
            if (n ? i : shown++)
                printf ("\n\n");
            sf_disk (&d);
            if (sf_table (&d, 1) < 0) {
                dl_close (&d);
                return 1;
            }
            if (sf.verify && !sf.quiet)
                sf_verify (&d);
            break;
        case SF_FREE:
            if (n ? i : shown++ && d.label)
                printf ("\n\n");
            sf_list_free (&d);
            break;
        case SF_VERIFY:
            if (sf.quiet)
                break;
            printf ("%s:\n", list[i]);
            sf_verify (&d);
            break;
        case SF_GEOMETRY:
            if (!sf.quiet)
                printf ("%s: %" PRIu64 " cylinders, 255 heads, 63 sectors/track\n", list[i], d.sectors / (255 * 63));
            break;
        case SF_SIZE:
            printf ("%" PRIu64 "\n", d.bytes / 1024);
            break;
        }
        dl_close (&d);
    }
    return rc;
}

static int
sf_wipe_mode (const char *s)
{
    if (strcmp (s, "auto") && strcmp (s, "never") && strcmp (s, "always"))
        sf_die ("unsupported wipe mode");
    return *s == 'n' ? 0 : s[1] == 'l' ? 2 : 1;
}

static void
sf_main (int argc, char **argv)
{
    enum { O_BYTES = BOS_OPT_FIRST, O_COLOR, O_DELETE, O_DISCARD, O_ID, O_LOCK, O_MOVE, O_MOVE_FSYNC, O_NO_REREAD,
           O_NO_TELL, O_ATTRS, O_LABEL, O_TYPE, O_UUID, O_RELOCATE, O_SECTOR };
    static const struct bos_longopt longs[] = {
        { "activate", BOS_NO_ARG, 'A' }, { "append", BOS_NO_ARG, 'a' }, { "backup", BOS_NO_ARG, 'b' },
        { "backup-pt-sectors", BOS_NO_ARG, 'B' }, { "backup-file", BOS_REQ_ARG, 'O' },
        { "bytes", BOS_NO_ARG, O_BYTES }, { "color", BOS_OPT_ARG, O_COLOR }, { "lock", BOS_OPT_ARG, O_LOCK },
        { "delete", BOS_NO_ARG, O_DELETE }, { "dump", BOS_NO_ARG, 'd' }, { "discard-free", BOS_NO_ARG, O_DISCARD },
        { "help", BOS_NO_ARG, 'h' }, { "force", BOS_NO_ARG, 'f' }, { "json", BOS_NO_ARG, 'J' },
        { "label", BOS_REQ_ARG, 'X' }, { "label-nested", BOS_REQ_ARG, 'Y' }, { "list", BOS_NO_ARG, 'l' },
        { "list-free", BOS_NO_ARG, 'F' }, { "list-types", BOS_NO_ARG, 'T' }, { "no-act", BOS_NO_ARG, 'n' },
        { "no-reread", BOS_NO_ARG, O_NO_REREAD }, { "no-tell-kernel", BOS_NO_ARG, O_NO_TELL },
        { "move-data", BOS_OPT_ARG, O_MOVE }, { "move-use-fsync", BOS_NO_ARG, O_MOVE_FSYNC },
        { "output", BOS_REQ_ARG, 'o' }, { "partno", BOS_REQ_ARG, 'N' }, { "reorder", BOS_NO_ARG, 'r' },
        { "show-geometry", BOS_NO_ARG, 'g' }, { "quiet", BOS_NO_ARG, 'q' }, { "relocate", BOS_NO_ARG, O_RELOCATE },
        { "verify", BOS_NO_ARG, 'V' }, { "version", BOS_NO_ARG, 'v' }, { "wipe", BOS_REQ_ARG, 'w' },
        { "wipe-partitions", BOS_REQ_ARG, 'W' }, { "sector-size", BOS_REQ_ARG, O_SECTOR },
        { "part-uuid", BOS_NO_ARG, O_UUID }, { "part-label", BOS_NO_ARG, O_LABEL }, { "part-type", BOS_NO_ARG, O_TYPE },
        { "part-attrs", BOS_NO_ARG, O_ATTRS }, { "disk-id", BOS_NO_ARG, O_ID }, { "show-size", BOS_NO_ARG, 's' },
        { "show-pt-geometry", BOS_NO_ARG, 'G' }, { "unit", BOS_REQ_ARG, 'u' }, { "Linux", BOS_NO_ARG, 'L' },
        { "change-id", BOS_NO_ARG, 'c' }, { "id", BOS_NO_ARG, 'c' }, { "print-id", BOS_NO_ARG, 'c' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    struct dl_disk d;
    int option, command = 0, writable, rc = 0;
    char **arg;
    int n;
    (void) argc;
    (void) argv;
    memset (&sf, 0, sizeof sf);
    dl_quiet = 0;
    sf.act = 1;
    sf.part = -1;
    sf.wipe = sf.wipe_parts = 1;
    bos_getopt_init (&g, sf_prog, "aAbBcdfFgGhJlLo:O:nN:qrsTu:vVX:Y:w:W:", longs, sf_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        char *end;
        switch (option) {
        case 'A': command = SF_ACTIVATE; break;
        case 'a': sf.append = 1; break;
        case 'b': sf.backup = 1; break;
        case 'B': command = SF_BACKUP; break;
        case 'c':
            sf_warn ("sfdisk: --id is deprecated in favour of --part-type");
            command = SF_PART_TYPE;
            break;
        case 'd': if (command != SF_JSON)
                command = SF_DUMP;
            break;
        case 'f': sf.force = 1; break;
        case 'F': command = SF_FREE; break;
        case 'g':
        case 'G': command = SF_GEOMETRY; break;
        case 'J': command = SF_JSON; break;
        case 'l': command = SF_LIST; break;
        case 'L': builtin_error ("--Linux option is unnecessary and deprecated"); break;
        case 'o': sf.output = g.optarg; break;
        case 'O':
            sf.backup = 1;
            sf.file = g.optarg;
            break;
        case 'n': sf.act = 0; break;
        case 'N': sf.part = strcmp (g.optarg, "0") ? sf_part_number (g.optarg) : -1; break;
        case 'q': sf.quiet = dl_quiet = 1; break;
        case 'r': command = SF_REORDER; break;
        case 's': command = SF_SIZE; break;
        case 'T': command = SF_TYPES; break;
        case 'u':
            if (strcmp (g.optarg, "S"))
                sf_die ("unsupported unit '%s'", g.optarg);
            break;
        case 'V':
            sf.verify = 1;
            if (!command)
                command = SF_VERIFY;
            break;
        case 'X': sf.label = g.optarg; break;
        case 'Y': break;
        case 'w': sf.wipe = sf_wipe_mode (g.optarg); break;
        case 'W': sf.wipe_parts = sf_wipe_mode (g.optarg); break;
        case O_BYTES: sf.bytes = 1; break;
        case O_COLOR:
            if (g.optarg && strcmp (g.optarg, "auto") && strcmp (g.optarg, "always") && strcmp (g.optarg, "never"))
                sf_die ("unsupported color mode: '%s'", g.optarg);
            break;
        case O_DELETE: command = SF_DELETE; break;
        case O_DISCARD: command = SF_DISCARD; break;
        case O_ID: command = SF_DISK_ID; break;
        case O_LOCK:
            sf.lock = g.optarg ? g.optarg + (*g.optarg == '=') : "yes";
            break;
        case O_MOVE:
            sf.move = 1;
            sf.move_log = g.optarg;
            break;
        case O_MOVE_FSYNC: sf.move_fsync = 1; break;
        case O_NO_REREAD: sf.no_reread = 1; break;
        case O_NO_TELL: sf.no_tell = 1; break;
        case O_ATTRS: command = SF_PART_ATTRS; break;
        case O_LABEL: command = SF_PART_LABEL; break;
        case O_TYPE: command = SF_PART_TYPE; break;
        case O_UUID: command = SF_PART_UUID; break;
        case O_RELOCATE: command = SF_RELOCATE; break;
        case O_SECTOR:
            sf.sector = (uint32_t) strtoul (g.optarg, &end, 10);
            if (end == g.optarg || *end)
                sf_die ("invalid sector size argument: '%s'", g.optarg);
            if (sf.sector < 512 || sf.sector > 65536 || sf.sector & (sf.sector - 1))
                sf_die ("invalid sector size argument");
            break;
        case 'h':
            if (!bos_gnu_help ("sfdisk"))
                builtin_help ();
            return;
        case 'v':
            puts ("sfdisk from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    /* What is not said is done when somebody sits there. */
    sf.wipe_never = !sf.wipe;
    sf.wipe = sf.wipe == 2 || (sf.wipe && isatty (STDIN_FILENO));
    sf.wipe_parts = sf.wipe_parts == 2 ? 2 : sf.wipe_parts && isatty (STDIN_FILENO);
    arg = g.operands;
    n = g.noperands;
    if (command == SF_TYPES) {
        sf_list_types ();
        return;
    }
    if (command == SF_LIST || command == SF_FREE || command == SF_VERIFY || command == SF_GEOMETRY || command == SF_SIZE) {
        rc = sf_for_each (command, arg, n);
        goto out;
    }
    if (!n)
        sf_die ("no disk device specified");
    if (sf.move && sf.part < 0 && !command)
        sf_die ("--movedata requires -N");
    if (!command) {
        if (n > 1)
            sf.part = sf_part_number (arg[1]) + 1;      /* so counts the original here */
        rc = sf_script (arg[0]);
        goto out;
    }
    if (command == SF_RELOCATE) {
        if (n < 2)
            sf_die ("no disk device specified");
        if (strcmp (arg[0], "gpt-bak-mini") && strcmp (arg[0], "gpt-bak-std"))
            sf_die ("unsupported relocation operation");
        sf_open (&d, arg[1], 1);
        if (!d.label)
            _exit (EXECUTION_FAILURE);
        sf_relocate (&d, arg[0]);
        dl_close (&d);
        return;
    }
    if (command >= SF_PART_LABEL && command <= SF_PART_ATTRS) {
        if (n < 2)
            sf_die ("no partition number specified");
        if (n > 3)
            sf_die ("unexpected arguments");
    } else if (n > (command == SF_DISK_ID ? 2 : command == SF_ACTIVATE || command == SF_DELETE ? INT_MAX : 1))
        sf_die ("unexpected arguments");
    writable = command == SF_DELETE || command == SF_REORDER || command == SF_DISCARD
               || (command == SF_ACTIVATE && n > 1) || (command == SF_DISK_ID && n > 1)
               || (command >= SF_PART_LABEL && command <= SF_PART_ATTRS && n > 2);
    sf_open (&d, arg[0], writable);
    if (writable && sf.backup)
        sf_backup (&d);
    switch (command) {
    case SF_DUMP:
        sf_need_label (&d);
        sf_dump (&d);
        break;
    case SF_JSON:
        sf_need_label (&d);
        sf_json (&d);
        break;
    case SF_BACKUP:
        sf_need_label (&d);
        sf_backup (&d);
        break;
    case SF_REORDER:
    case SF_DELETE:
        if (d.label && command == SF_REORDER)
            sf_reorder (&d);
        else if (command == SF_DELETE && (d.label || n > 1))
            sf_delete (&d, arg + 1, n - 1);
        else
            _exit (EXECUTION_FAILURE);
        break;
    case SF_ACTIVATE: sf_activate (&d, arg + 1, n - 1); break;
    case SF_DISK_ID: sf_disk_id (&d, n > 1 ? arg[1] : NULL); break;
    case SF_DISCARD: sf_discard (&d); break;
    default: sf_field (&d, command, arg[1], n > 2 ? arg[2] : NULL);
    }
    dl_close (&d);
out:
    if (rc) {
        bos_finish_output (0);
        _exit (EXECUTION_FAILURE);
    }
}

int
sfdisk_builtin (WORD_LIST *list)
{
    sf_prog = bos_shim_prog_name ("sfdisk");
    sf_words = list;
    return bos_run_apart_output (list, sf_main);
}

char *sfdisk_doc[] = {
    "Show and change partition tables (DOS and GPT), for scripts.",
    "",
    "Without a command the wanted partitions are read from standard input, one a",
    "line: START, SIZE, TYPE, BOOTABLE, or NAME=VALUE pairs as --dump writes",
    "them. DEVICE can be a disk or an image file.",
    "",
    "Commands:",
    "  -A, --activate DEVICE [N|-]...  the partitions to boot from",
    "  -d, --dump DEVICE               the table as a script",
    "  -J, --json DEVICE               the table as JSON",
    "  -B, --backup-pt-sectors DEVICE  save the sectors of the table (-O)",
    "  -g, --show-geometry [DEVICE]... cylinders, heads and sectors",
    "  -l, --list [DEVICE]...          the partitions",
    "  -F, --list-free [DEVICE]...     what is not in a partition",
    "  -r, --reorder DEVICE            number the partitions by their start",
    "  -s, --show-size [DEVICE]...     size in KiB",
    "  -T, --list-types                the known types (-X)",
    "  -V, --verify [DEVICE]...        look for mistakes",
    "      --delete DEVICE [N]...      delete partitions, or all",
    "      --part-label, --part-type, --part-uuid, --part-attrs DEVICE N [VALUE]",
    "                                  show or set a field of a partition",
    "      --disk-id DEVICE [ID]       show or set the identifier",
    "      --discard-free DEVICE       tell the device what is not used",
    "      --relocate gpt-bak-std|gpt-bak-mini DEVICE",
    "                                  move the second GPT header",
    "",
    "Options:",
    "  -a, --append             add to the table that is there",
    "  -N, --partno N           change only this partition",
    "  -X, --label NAME         dos or gpt",
    "  -n, --no-act             write nothing",
    "  -b, --backup             save the old sectors first",
    "  -O, --backup-file PATH   beginning of the names of those files",
    "  -f, --force              no checks",
    "  -o, --output LIST        the columns of --list",
    "  -q, --quiet              say less",
    "      --bytes              sizes in bytes",
    "      --lock[=MODE]        lock the device: yes, no or nonblock",
    "      --move-data[=LOG]    with -N: move what the partition has, too",
    "      --move-use-fsync     sync after each piece of that",
    "      --no-reread          do not check whether the disk is in use",
    "      --no-tell-kernel     do not have the kernel read the new table",
    "      --sector-size N      size of a sector",
    "  -w, --wipe MODE          remove old signatures of the disk: auto (in a",
    "                           terminal), always or never",
    "  -W, --wipe-partitions MODE",
    "                           the same for new partitions",
    "  -Y, --label-nested NAME, --color[=WHEN]",
    "                           accepted",
    "  -h, --help               show this help",
    "  -v, --version            show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin sfdisk_struct = {
    "sfdisk", sfdisk_builtin, BUILTIN_ENABLED, sfdisk_doc,
    "sfdisk [OPTION]... DEVICE [[-N] N], or sfdisk COMMAND [DEVICE]...", 0
};
