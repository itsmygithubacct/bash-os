/* SPDX-License-Identifier: MIT AND Info-ZIP */
/* Method labels, extra fields and ratio display adapted from UnZip 6.0 (zipinfo.c).
   Changed for Bash OS. This is not an Info-ZIP release.

Copyright (c) 1990-2009 Info-ZIP.  All rights reserved.

For the purposes of this copyright and license, "Info-ZIP" is defined as
the following set of individuals:

   Mark Adler, John Bush, Karl Davis, Harald Denker, Jean-Michel Dubois,
   Jean-loup Gailly, Hunter Goatley, Ed Gordon, Ian Gorman, Chris Herborth,
   Dirk Haase, Greg Hartwig, Robert Heath, Jonathan Hudson, Paul Kienitz,
   David Kirschbaum, Johnny Lee, Onno van der Linden, Igor Mandrichenko,
   Steve P. Miller, Sergio Monesi, Keith Owens, George Petrov, Greg Roelofs,
   Kai Uwe Rommel, Steve Salisbury, Dave Smith, Steven M. Schweda,
   Christian Spieler, Cosmin Truta, Antoine Verheijen, Paul von Behren,
   Rich Wales, Mike White.

This software is provided "as is," without warranty of any kind, express
or implied.  In no event shall Info-ZIP or its contributors be held liable
for any direct, indirect, incidental, special or consequential damages
arising out of the use of or inability to use this software.

Permission is granted to anyone to use this software for any purpose,
including commercial applications, and to alter it and redistribute it
freely, subject to the above disclaimer and the following restrictions:

    1. Redistributions of source code (in whole or in part) must retain
       the above copyright notice, definition, disclaimer, and this list
       of conditions.

    2. Redistributions in binary form (compiled executables and libraries)
       must reproduce the above copyright notice, definition, disclaimer,
       and this list of conditions in documentation and/or other materials
       provided with the distribution.  Additional documentation is not needed
       for executables where a command line license option provides these and
       a note regarding this option is in the executable's startup banner.  The
       sole exception to this condition is redistribution of a standard
       UnZipSFX binary (including SFXWiz) as part of a self-extracting archive;
       that is permitted without inclusion of this license, as long as the
       normal SFX banner has not been removed from the binary or disabled.

    3. Altered versions--including, but not limited to, ports to new operating
       systems, existing ports with new graphical interfaces, versions with
       modified or added functionality, and dynamic, shared, or static library
       versions not from Info-ZIP--must be plainly marked as such and must not
       be misrepresented as being the original source or, if binaries,
       compiled from the original source.  Such altered versions also must not
       be misrepresented as being Info-ZIP releases--including, but not
       limited to, labeling of the altered versions with the names "Info-ZIP"
       (or any variation thereof, including, but not limited to, different
       capitalizations), "Pocket UnZip," "WiZ" or "MacZip" without the
       explicit permission of Info-ZIP.  Such altered versions are further
       prohibited from misrepresentative use of the Zip-Bugs or Info-ZIP
       e-mail addresses or the Info-ZIP URL(s), such as to imply Info-ZIP
       will provide support for the altered versions.

    4. Info-ZIP retains the right to use the names "Info-ZIP," "Zip," "UnZip,"
       "UnZipSFX," "WiZ," "Pocket UnZip," "Pocket Zip," and "MacZip" for its
       own source and binary releases.
*/
/* zipinfo: what a zip archive says of itself and of each file. Part of unzip.c. */
#ifndef BASHOS_ZIP_SHOW_H
#define BASHOS_ZIP_SHOW_H

static void
uz_info_head (void)
{
    if (uz.kind > 9) {
        const struct zip_end *z = &uz_end;
        uint64_t hoped = z->offset + z->size;
        if (z->declared_comment) {
            printf ("The zipfile comment is %zu bytes long and contains the following text:\n"
                    "======================== zipfile comment begins ==========================\n", z->declared_comment);
            uz_put_text ((const char *) z->comment, z->comment_size);
            puts ("========================= zipfile comment ends ===========================");
        } else puts ("There is no zipfile comment.");
        printf ("\nEnd-of-central-directory record:\n-------------------------------\n\n"
                "  Zip archive file size:               %11llu (%016llXh)\n"
                "  Actual end-cent-dir record offset:   %11llu (%016llXh)\n"
                "  Expected end-cent-dir record offset: %11llu (%016llXh)\n"
                "  (based on the length of the central directory and its expected offset)\n\n",
                (unsigned long long) uz_in.size, (unsigned long long) uz_in.size, (unsigned long long) z->at, (unsigned long long) z->at,
                (unsigned long long) hoped, (unsigned long long) hoped);
        if (!z->disk)
            printf ("  This zipfile constitutes the sole disk of a single-part archive; its\n  central directory contains %llu entr%s.\n"
                    "  The central directory is %llu (%016llXh) bytes long,\n"
                    "  and its (expected) offset in bytes from the beginning of the zipfile\n  is %llu (%016llXh).\n\n\n",
                    (unsigned long long) z->entries, z->entries == 1 ? "y" : "ies", (unsigned long long) z->size,
                    (unsigned long long) z->size, (unsigned long long) z->offset, (unsigned long long) z->offset);
        else
            printf ("  This zipfile constitutes disk %u of a multi-part archive.  The central\n"
                    "  directory starts on disk %u at an offset within that archive part\n  of %llu (%016llXh) bytes.\n\n\n",
                    z->disk + 1, z->start_disk + 1, (unsigned long long) z->offset, (unsigned long long) z->offset);
    } else if (uz.head)
        printf ("Zip file size: %llu bytes, number of entries: %llu\n", (unsigned long long) uz_in.size, (unsigned long long) uz_end.entries);
}

static const char *
uz_method_short (const struct zip_entry *e)
{
    static const char *const names[] = { "stor", "shrk", "re:1", "re:2", "re:3", "re:4", "", "tokn", "", "", "dcli", "u011",
                                         "bzp2", "u013", "lzma" };
    static char text[8];
    switch (e->method) {
        case 6: snprintf (text, sizeof text, "i%c:%c", e->flags & 2 ? '8' : '4', e->flags & 4 ? '3' : '2'); return text;
        case 8: snprintf (text, sizeof text, "def%c", "NXFS"[e->flags >> 1 & 3]); return text;
        case 9: snprintf (text, sizeof text, "d64%c", "NXFS"[e->flags >> 1 & 3]); return text;
        case 18: return "ters";
        case 19: return "lz77";
        case 97: return "wavp";
        case 98: return "ppmd";
    }
    if (e->method < 15) return names[e->method];
    snprintf (text, sizeof text, e->method > 999 ? "%04X" : "u%03u", e->method & 0xffff);
    return text;
}

static const char *const uz_months[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };

static const char *
uz_month (unsigned m)
{
    static char other[8];
    if (m >= 1 && m <= 12) return uz_months[m - 1];
    snprintf (other, sizeof other, "%03u", m);
    return other;
}

/* The mode of a Unix file as ls has it, and '?' for a type that is none. */
static void
uz_mode (unsigned mode, char out[16])
{
    static const unsigned kinds[] = { S_IFREG, S_IFDIR, S_IFLNK, S_IFCHR, S_IFBLK, S_IFIFO, S_IFSOCK };
    bos_file_mode_string (mode, out);
    out[0] = '?';
    for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++)
        if ((mode & S_IFMT) == kinds[i]) out[0] = "-dlcbps"[i];
}

static const char uz_dos_hosts[] = { 0, 4, 6, 9, 10, 11, 14, 15 };

/* The first column: how the system that made the entry would show its rights. */
static void
uz_rights (const struct zip_entry *e, char out[16])
{
    unsigned high = e->attributes >> 16, low = e->attributes & 255;
    switch (e->made_host) {
        case 2: {                       /* VMS: system, owner, group, world */
            char *to = out;
            for (int i = 0; i < 3; i++) {
                unsigned bits = high >> (6 - 3 * i) & 7;
                if (bits & 4) *to++ = 'R';
                if (bits & 2) *to++ = 'W', *to++ = 'D';
                if (bits & 1) *to++ = 'E';
                if (i < 2) *to++ = ',';
            }
            *to = 0;
            return;
        }
        case 1:                         /* Amiga */
            out[0] = (high & 0xc00) == 0x800 ? 'd' : (high & 0xc00) == 0x400 ? '-' : '?';
            for (int i = 0; i < 8; i++) out[i + 1] = high >> (7 - i) & 1 ? "hsparwed"[i] : '-';
            out[9] = 0;
            return;
        case 0: case 6: case 9: case 10: case 11: case 14: case 15: case 4: {
            /* A Unix mode in the upper half counts where it says the same as the lower one. */
            if (uz_unix_mode (e)) break;
            snprintf (out, 16, "%c%s%c%s%c%c", low & 16 ? 'd' : '-', low & 1 ? "r-" : "rw", low & 16 ? 'x' : '-',
                      low & 32 ? "a" : "-", low & 2 ? 'h' : '-', low & 4 ? 's' : '-');
            return;
        }
    }
    uz_mode (high, out);
}

/* One line for a file. */
static void
uz_info_line (const struct zip_entry *e, uint64_t packed)
{
    static const char *const hosts[] = { "fat", "ami", "vms", "unx", "cms", "atr", "hpf", "mac", "zzz", "cpm", "t20", "ntf", "qds",
                                         "aco", "vft", "mvs", "be ", "nsk", "ths", "osx" };
    char rights[16];
    unsigned d[6];
    uz_rights (e, rights);
    printf ("%-11s %u.%u %s %8llu %c%c", rights, e->made_version / 10, e->made_version % 10,
            e->made_host < 20 ? hosts[e->made_host] : e->made_host == 30 ? "ath" : "???", (unsigned long long) e->size,
            e->flags & ZIP_FLAG_SECRET ? e->inside & 1 ? 'T' : 'B' : e->inside & 1 ? 't' : 'b',
            e->more_size ? e->flags & ZIP_FLAG_LATER ? 'X' : 'x' : e->flags & ZIP_FLAG_LATER ? 'l' : '-');
    if (uz.kind == 5) printf (" %8llu", (unsigned long long) e->packed);
    else if (uz.kind == 4) {
        printf ("%3d%%", (uz_saved (e->size, packed) + 5) / 10);
    }
    uz_entry_date (e, d);
    if (uz.sortable) printf (" %s %04u%02u%02u.%02u%02u%02u", uz_method_short (e), d[0], d[1], d[2], d[3], d[4], d[5]);
    else printf (" %s %02u-%s-%02u %02u:%02u", uz_method_short (e), d[0] % 100, uz_month (d[1]), d[2], d[3], d[4]);
    printf (" %s\n", uz_show (e->name));
}

static void
uz_info_field (const unsigned char *p, size_t n)
{
    static const struct { unsigned id; const char *name; } names[] = {
        { 0x0001, "PKWARE 64-bit sizes" }, { 0x0007, "PKWARE AV" }, { 0x0009, "OS/2" }, { 0x000a, "PKWARE Win32" },
        { 0x000c, "PKWARE VMS" }, { 0x000d, "PKWARE Unix" }, { 0x4453, "Security Descriptor" },
        { 0x5455, "universal time" }, { 0x5855, "old Info-ZIP Unix/OS2/NT" }, { 0x7075, "UTF8 path name" }, { 0x6375, "UTF8 entry comment" },
        { 0x7855, "Unix UID/GID (16-bit)" }, { 0x7875, "Unix UID/GID (any size)" } };
    puts ("\n  The central-directory extra field contains:");
    while (n >= 4) {
        unsigned id = zip_16 (p), size = zip_16 (p + 2);
        const char *name = "unknown";
        for (size_t i = 0; i < sizeof names / sizeof *names; i++)
            if (names[i].id == id) name = names[i].name;
        printf ("  - A subfield with ID 0x%04x (%s) and %u data byte%s", id, name, size, size == 1 ? "" : "s");
        p += 4;
        n -= 4;
        if (size > n) {
            printf (";\n    only %zu bytes are left.\n", n);
            return;
        }
        if (id == 9 && size >= 4) {
            printf (".\n    The local extra field has %u bytes of OS/2 extended attributes.\n"
                    "    (May not match OS/2 \"dir\" amount due to storage method).\n", zip_32 (p));
        } else if (id == 0x4453 && size >= 4) {
            printf (".\n    The local extra field has %u bytes of NT security descriptor data.\n", zip_32 (p));
        } else if (id == 0x5455 && size) {
            unsigned have = *p & 7;
            printf (".\n    The local extra field has UTC/GMT %s%s%s%s%s time%s.\n", have & 1 ? "modification" : "", have & 1 && have & 6 ? "/" : "",
                    have & 2 ? "access" : "", have & 4 && have & 2 ? "/" : "", have & 4 ? "creation" : "", have & (have - 1) ? "s" : "");
        } else if ((id == 0x7075 || id == 0x6375) && size > 5) {
            printf (".\n    The UTF8 data of the extra field (V%u, ASCII name CRC `%08lx') are:\n   ", p[0],
                    (unsigned long) zip_32 (p + 1));
            for (unsigned i = 5; i < size && i < 29; i++) printf (" %02x", p[i]);
            puts (size > 29 ? " ..." : ".");
        } else if (size) {
            unsigned most = size > 20 ? 20 : size;
            printf (size > most ? ".  The first\n    20 are:   " : ":\n    ");
            for (unsigned i = 0; i < most; i++) printf (" %02x" + !i, p[i]);
            puts (".");
        } else puts (".");
        p += size;
        n -= size;
    }
}

/* Everything about an entry; EXTRA bytes stand unused before it. */
static void
uz_info_all (const struct zip_entry *e, uint64_t number, uint64_t packed, int64_t extra)
{
    static const char *const hosts[] = { "MS-DOS, OS/2 or NT FAT", "Amiga", "VMS", "Unix", "VM/CMS", "Atari ST", "OS/2 or NT HPFS",
                                         "Macintosh HFS", "Z-System", "CP/M", "TOPS-20", "NTFS", "SMS/QDOS", "Acorn RISC OS",
                                         "Win32 VFAT", "MVS", "BeOS", "Tandem NSK", "THEOS", "Mac OS/X (Darwin)", "", "", "", "", "", "", "", "",
                                         "", "", "AtheOS" };
    static const char *const methods[] = { "none (stored)", "shrunk", "reduced (factor 1)", "reduced (factor 2)", "reduced (factor 3)",
                                           "reduced (factor 4)", "imploded", "tokenized", "deflated", "deflated (enhanced-64k)",
                                           "imploded (PK DCL)", "unknown (11)", "bzipped", "unknown (13)", "LZMA-ed" };
    static const char *const levels[] = { "normal", "maximum", "fast", "superfast" };
    char text[32], rights[16];
    unsigned d[6];
    time_t at;
    int exact;
    struct tm *t;
#define UZ_HOST(h) ((h) < sizeof hosts / sizeof *hosts && *hosts[h] ? hosts[h] : (snprintf (text, sizeof text, "unknown (%u)", (unsigned) (h)), text))
    printf ("Central directory entry #%llu:\n---------------------------\n\n", (unsigned long long) number);
    if (extra)
        printf ("  There are an extra %lld byte%s preceding this file.\n\n", (long long) extra, extra == 1 ? "" : "s");
    printf ("  %s\n\n  offset of local header from start of archive:   %llu\n                                                  (%016llXh) bytes\n",
            uz_show (e->name), (unsigned long long) e->offset, (unsigned long long) e->offset);
    printf ("  file system or operating system of origin:      %s\n", UZ_HOST (e->made_host));
    printf ("  version of encoding software:                   %u.%u\n", e->made_version / 10, e->made_version % 10);
    printf ("  minimum file system compatibility required:     %s\n", UZ_HOST (e->need_host));
    printf ("  minimum software version required to extract:   %u.%u\n", e->need_version / 10, e->need_version % 10);
    snprintf (rights, sizeof rights, "unknown (%u)", e->method);
    const char *method = e->method < 15 ? methods[e->method] : e->method == 18 ? "tersed (IBM)" :
                         e->method == 19 ? "LZ77-compressed (IBM)" : e->method == 97 ? "WavPacked" :
                         e->method == 98 ? "PPMd-ed" : rights;
    printf ("  compression method:                             %s\n", method);
    if (e->method == 6)
        printf ("  size of sliding dictionary (implosion):         %cK\n  number of Shannon-Fano trees (implosion):       %c\n",
                e->flags & 2 ? '8' : '4', e->flags & 4 ? '3' : '2');
    else if (e->method == 8 || e->method == 9)
        printf ("  compression sub-type (deflation):               %s\n", levels[e->flags >> 1 & 3]);
    printf ("  file security status:                           %sencrypted\n", e->flags & ZIP_FLAG_SECRET ? "" : "not ");
    printf ("  extended local header:                          %s\n", e->flags & ZIP_FLAG_LATER ? "yes" : "no");
    printf ("  file last modified on (DOS date/time):          %u %s %u %02u:%02u:%02u\n", (e->date >> 9) + 1980, uz_month (e->date >> 5 & 15),
            e->date & 31, e->time >> 11, e->time >> 5 & 63, (e->time & 31) * 2);
    at = uz_entry_time (e, &exact);
    if (exact && (t = localtime (&at))) {
        uz_entry_date (e, d);
        printf ("  file last modified on (UT extra field modtime): %u %s %u %02u:%02u:%02u local\n", d[0], uz_month (d[1]), d[2], d[3], d[4], d[5]);
        t = gmtime (&at);
        printf ("  file last modified on (UT extra field modtime): %d %s %d %02d:%02d:%02d UTC\n", t->tm_year + 1900,
                uz_month ((unsigned) t->tm_mon + 1), t->tm_mday, t->tm_hour, t->tm_min, t->tm_sec);
    }
    printf ("  32-bit CRC value (hex):                         %08lx\n", (unsigned long) e->crc);
    printf ("  compressed size:                                %llu bytes\n", (unsigned long long) packed);
    printf ("  uncompressed size:                              %llu bytes\n", (unsigned long long) e->size);
    printf ("  length of filename:                             %zu characters\n", e->name_size);
    printf ("  length of extra field:                          %zu bytes\n", e->more_size);
    printf ("  length of file comment:                         %zu characters\n", e->comment_size);
    printf ("  disk number on which file begins:               disk %u\n", e->disk + 1);
    printf ("  apparent file type:                             %s\n", e->inside & 1 ? "text" : "binary");
    if (!memchr (uz_dos_hosts, (int) e->made_host, sizeof uz_dos_hosts)) {
        const char *system = e->made_host == 1 ? "Amiga" : e->made_host == 2 ? "VMS" : "Unix";
        uz_rights (e, rights);
        /* That of VMS shows the owner's also for the system. */
        int first = e->made_host == 2 ? (int) strcspn (rights, ",") + 1 : 0;
        printf ("  %s file attributes (%06o octal):%*s%s%.*s%s%s\n", system, e->attributes >> 16, 16 - (int) strlen (system), "", first ? "(" : "",
                first, rights, rights, first ? ")" : "");
    } else printf ("  non-MSDOS external file attributes:             %06lX hex\n", (unsigned long) (e->attributes >> 8));
    unsigned low = e->attributes & 255;
    if (!low) printf ("  MS-DOS file attributes (%02X hex):                none\n", low);
    else if (low == 1) printf ("  MS-DOS file attributes (%02X hex):                read-only\n", low);
    else
        printf ("  MS-DOS file attributes (%02X hex):                %s%s%s%s%s%s%s%s\n", low, low & 1 ? "rdo " : "", low & 2 ? "hid " : "",
                low & 4 ? "sys " : "", low & 8 ? "lab " : "", low & 16 ? "dir " : "", low & 32 ? "arc " : "", low & 64 ? "lnk " : "",
                low & 128 ? "exe" : "");
    if (e->more_size) uz_info_field (e->more, e->more_size);
    /* A program marks here that the times stand only before the data. */
    if (e->attributes & 0x8000 && (e->made_host == 3 || e->made_host == 6 || e->made_host == 11 || (e->made_host == 0 && !(e->attributes & 0x4000))))
        printf ("\n  There %s a local extra field with ID 0x5855 (old Info-ZIP Unix/OS2/NT) and\n  %s.\n", e->made_host ? "is" : "may be",
                e->attributes & 0x4000 ? "12 data bytes (GMT modification/access times and Unix UID/GID)" :
                                         "8 data bytes (GMT modification/access times only)");
    if (e->comment_size) {
        puts ("\n------------------------- file comment begins ----------------------------");
        uz_put_text (e->comment, e->comment_size);
        puts ("-------------------------- file comment ends -----------------------------");
        putchar ('\n');
    } else puts ("\n  There is no file comment.\n");
#undef UZ_HOST
}

/* Where the next entry should be, as far as the central directory tells. */
static uint64_t
uz_info_next (const struct zip_entry *e)
{
    const unsigned char *p;
    size_t n;
    int64_t more = (int64_t) e->more_size;
    if ((p = zip_field (e->more, e->more_size, 0x5455, &n)) && n) more += 1 + 4 * __builtin_popcount (*p & 7) - (int64_t) n;
    if (zip_field (e->more, e->more_size, 0x5855, &n) || zip_field (e->more, e->more_size, 0x7855, &n)) more += 4;
    else if (e->attributes & 0x8000 && (e->made_host == 3 || e->made_host == 6 || e->made_host == 11)) more += e->attributes & 0x4000 ? 12 : 8;
    return e->offset + ZIP_LOCAL_SIZE + e->name_size + (uint64_t) more + e->packed;
}

static int
uz_info (void)
{
    uint64_t at = uz_end.offset + (uint64_t) uz_end.extra, files = 0, size = 0, packed = 0, end = 0;
    int status = UZ_OK, known = 1;
    for (uint64_t i = 0; i < uz_end.entries; i++) {
        struct zip_entry e;
        if (zip_next_entry (&uz_in, &at, &e)) {
            status = uz_bad_entry (i + 1);
            break;
        }
        uz_make_name (&e);
        if (uz_chosen (e.name)) {
            uint64_t net = e.packed - (e.flags & ZIP_FLAG_SECRET && e.packed >= 12 ? 12 : 0);
            files++;
            size += e.size;
            packed += net;
            if (uz.kind == 1 || uz.kind == 2) puts (uz_show (e.name));
            else if (uz.kind > 9) uz_info_all (&e, i + 1, e.packed, known ? (int64_t) (e.offset - end) : 0);
            else if (uz.kind) uz_info_line (&e, net);
            end = uz_info_next (&e);
            known = 1;
        } else known = 0;
        zip_entry_free (&e);
    }
    if (status == UZ_OK || status == UZ_WARN) {
        if (uz.totals) {
            int saved = uz_saved (size, packed), minus = saved < 0;
            if (minus) saved = -saved;
            printf ("%llu file%s, %llu bytes uncompressed, %llu bytes compressed:  %s%d.%d%%\n", (unsigned long long) files, files == 1 ? "" : "s",
                    (unsigned long long) size, (unsigned long long) packed, minus ? "-" : "", saved / 10, saved % 10);
        }
        for (int i = 0; i < uz.nwanted; i++)
            if (!uz.wanted_seen[i]) uz_say ("caution: filename not matched:  %s\n", uz.wanted[i]);
        for (int i = 0; i < uz.nleft_out; i++)
            if (!uz.left_out_seen[i]) uz_say ("caution: excluded filename not matched:  %s\n", uz.left_out[i]);
        if (!uz_end.lost64) status = uz_check_end (at);
        if (!files) status = UZ_NO_FILES;
    }
    return status;
}
#endif
