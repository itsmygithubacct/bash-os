/* SPDX-License-Identifier: MIT AND Info-ZIP */
/* Listing options and end-record diagnostics adapted from UnZip 6.0 (unzip.c, zipinfo.c and process.c).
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
/* unzip: list, test and take files out of zip archives; also zipinfo. Written for bash-os from unzip(1), zipinfo(1),
   PKWARE's APPNOTE.TXT and the observed behaviour of UnZip 6.00 as in Debian 13. */
#include <config.h>
#include <ctype.h>
#include <limits.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "file-mode-string.h"
#include "finish-output.h"
#include "zip-read.h"

/* What can go wrong, by the statuses of unzip. */
enum { UZ_OK, UZ_WARN, UZ_ERROR, UZ_SEVERE, UZ_NO_PASSWORD = 5, UZ_NO_ARCHIVE = 9, UZ_USAGE = 10, UZ_NO_FILES = 11,
       UZ_OVERLAP = 12, UZ_DISK = 50, UZ_FIELDS = 79, UZ_STOPPED = 80, UZ_CANNOT = 81, UZ_WRONG_PASSWORD = 82, UZ_FOLDER = 100, UZ_TOLD };

static struct {
    int info;                   /* zipinfo */
    int text, backup, no_case, to_screen, no_times, freshen, no_paths, keep_bits, lower, never, always, quiet, test, update,
        list, verbose, versions, slash_apart, owners, comment, controls, outside, stamp, plain_names;
    int kind, head, totals, sortable;   /* of zipinfo */
    const char *password, *folder, *program;
    char *archive;
    char **wanted, **left_out;
    int nwanted, nleft_out;
    char *wanted_seen, *left_out_seen;
    unsigned tested, skipped, locked;
    int gave_up;                /* no answer came for a file */
    int short_of_bytes, offset_status;
} uz;

static struct zip_file uz_in = { .fd = -1 };
static struct zip_end uz_end;

/* Problems go with the results when testing, and with totals in zipinfo. */
static FILE *
uz_err (void)
{
    if (uz.info ? uz.totals : uz.test) return stdout;
    fflush (stdout);
    return stderr;
}

static void __attribute__ ((format (printf, 1, 2)))
uz_say (const char *form, ...)
{
    va_list args;
    va_start (args, form);
    vfprintf (uz_err (), form, args);
    va_end (args);
}

/* A name for the terminal, with control characters as ^X. The text stays until the third call after this one. */
static const char *
uz_show (const char *name)
{
    static char *space[3];
    static int turn;
    char *to = space[turn] = xrealloc (space[turn], strlen (name) * 2 + 1), *start = to;
    turn = (turn + 1) % 3;
    for (; *name; name++)
        if ((unsigned char) *name < 32) {
            *to++ = '^';
            *to++ = *name + 64;
        } else *to++ = *name;
    *to = 0;
    return start;
}

/* Does NAME fit PATTERN? With -W a * or ? stops at a slash and ** does not. */
static int
uz_fits (const char *pattern, const char *name, int no_case, int apart)
{
#define UZ_FOLD(c) (no_case ? tolower ((unsigned char) (c)) : (unsigned char) (c))
    for (; *pattern; pattern++) {
        if (*pattern == '?') {
            if (!*name || (apart && *name == '/')) return 0;
            /* One character, not one byte. */
            for (name++; MB_CUR_MAX > 1 && (*name & 0xc0) == 0x80; name++);
        } else if (*pattern == '*') {
            int stop = apart && pattern[1] != '*';
            while (*pattern == '*') pattern++;
            for (;; name++) {
                if (uz_fits (pattern, name, no_case, apart)) return 1;
                if (!*name || (stop && *name == '/')) return 0;
            }
        } else if (*pattern == '[' && strchr (pattern + 1, ']')) {
            const char *p = pattern + 1;
            int not = *p == '!' || *p == '^', hit = 0;
            if (!*name || (apart && *name == '/')) return 0;
            for (p += not; *p && *p != ']'; p++) {
                if (*p == '\\' && p[1]) p++;
                int low = UZ_FOLD (*p), high = low, c = UZ_FOLD (*name);
                if (p[1] == '-' && p[2] && p[2] != ']') {
                    p += 2;
                    if (*p == '\\' && p[1]) p++;
                    high = UZ_FOLD (*p);
                }
                hit |= c >= low && c <= high;
            }
            if (!*p || hit == not) return 0;
            pattern = p;
            name++;
        } else {
            if (*pattern == '\\' && pattern[1]) pattern++;
            if (!*name || UZ_FOLD (*pattern) != UZ_FOLD (*name)) return 0;
            name++;
        }
    }
    return !*name;
#undef UZ_FOLD
}

/* Is the entry NAME one of those that the user asked for? */
static int
uz_chosen (const char *name)
{
    int found = !uz.nwanted;
    for (int i = 0; i < uz.nwanted && !found; i++)
        if (uz_fits (uz.wanted[i], name, uz.no_case, uz.slash_apart)) found = uz.wanted_seen[i] = 1;
    for (int i = 0; i < uz.nleft_out && found; i++)
        if (uz_fits (uz.left_out[i], name, uz.no_case, uz.slash_apart)) {
            uz.left_out_seen[i] = 1;
            found = 0;
        }
    return found;
}

/* The name an entry has: with that in UTF-8 of its extra field, and in small letters where it should be. */
static void
uz_make_name (struct zip_entry *e)
{
    size_t n;
    e->stored = savestring (e->name);
    const unsigned char *p = uz.plain_names > 1 ? NULL : zip_field (e->more, e->more_size, 0x7075, &n);
    if (p && n > 5 && p[0] == 1) {
        if (zip_32 (p + 1) != crc32 (0, (const Bytef *) e->name, (uInt) strlen (e->name))) {
            e->bad_utf8_sum = 1;
            uz_say ("\nwarning:  Unicode Path checksum invalid\n");
        } else {
            char *name = xmalloc (n * 9 + 1), *to = name;
            int plain = uz.plain_names || MB_CUR_MAX < 2;
            memcpy (name, p + 5, n - 5);
            name[n - 5] = 0;
            if (plain) {
                /* Other characters become their numbers. */
                char *all = savestring (name);
                for (const unsigned char *q = (unsigned char *) all; *q;) {
                    unsigned long c = *q;
                    int more = c < 0xc0 ? 0 : c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
                    c &= more ? 0x3f >> more : 0xff;
                    for (q++; more && (*q & 0xc0) == 0x80; more--) c = c << 6 | (*q++ & 0x3f);
                    if (c < 128) *to++ = (char) c;
                    else to += sprintf (to, c > 0xffff ? "#L%06lx" : "#U%04lx", c);
                }
                *to = 0;
                free (all);
            }
            free (e->name);
            e->name = name;
        }
    }
    /* Programs for DOS and OS/2 wrote names in its character set. Debian's unzip makes Latin-1 of it, whatever the user has.
       Names that are marked as UTF-8 are left alone here. */
    static const char latin[129] =
        "\307\374\351\342\344\340\345\347\352\353\350\357\356\354\304\305"
        "\311\346\306\364\366\362\373\371\377\326\334\370\243\330\327\203"
        "\341\355\363\372\361\321\252\272\277\256\254\275\274\241\253\273"
        "\246\246\246\246\246\301\302\300\251\246\246\053\053\242\245\053"
        "\053\055\055\053\055\053\343\303\053\053\055\055\246\055\053\244"
        "\360\320\312\313\310\151\315\316\317\053\053\246\137\246\314\257"
        "\323\337\324\322\365\325\265\376\336\332\333\331\375\335\257\264"
        "\255\261\075\276\266\247\367\270\260\250\267\271\263\262\246\240";
    if ((!p || e->bad_utf8_sum) && !(e->flags & ZIP_FLAG_UTF8) && (e->made_host == 0 || e->made_host == 6 || (e->made_host == 11 && e->made_version == 50)))
        for (char *c = e->name; *c; c++)
            if (*c & 0x80) *c = latin[*c & 0x7f];
    static const char old_hosts[] = { 0, 1, 2, 4, 6, 9, 10, 15 };
    if (uz.lower > 1 || (uz.lower && memchr (old_hosts, (int) e->made_host, sizeof old_hosts)))
        for (char *c = e->name; *c; c++) *c = (char) tolower ((unsigned char) *c);
    /* A program for DOS that did not turn its separators. */
    if (e->made_host == 0 && !strchr (e->name, '/') && strchr (e->name, '\\')) e->backslashes = 1;
}

/* A Unix mode in an entry of a system like DOS counts where it says the same as the rights of DOS. */
static int
uz_unix_mode (const struct zip_entry *e)
{
    unsigned high = e->attributes >> 16, low = e->attributes & 255;
    return e->made_host == 0 && (high & 0700) == (0400u | (low & 1 ? 0 : 0200) | (low & 16) << 2);
}

static time_t
uz_dos_time (unsigned date, unsigned clock)
{
    int month = (int) (date >> 5 & 15) - 1;
    struct tm t = { .tm_year = (int) (date >> 9) + 80, .tm_mon = month < 0 || month > 11 ? 0 : month,
                    .tm_mday = (int) (date & 31), .tm_hour = (int) (clock >> 11), .tm_min = (int) (clock >> 5 & 63),
                    .tm_sec = (int) (clock & 31) * 2, .tm_isdst = -1 };
    return mktime (&t);
}

/* Times and owners from an extra field. The central one has fewer of them. */
struct uz_more { int exact, seen_access, owned; time_t changed, seen; uid_t uid; gid_t gid; };

static uint64_t
uz_number (const unsigned char *p, size_t n)
{
    uint64_t v = 0;
    while (n--) v = v << 8 | p[n];
    return v;
}

static void
uz_read_more (const unsigned char *more, size_t size, struct uz_more *m)
{
    size_t n;
    const unsigned char *p;
    if ((p = zip_field (more, size, 0x5855, &n)) && n >= 8) {
        m->seen = (int32_t) zip_32 (p);
        m->changed = (int32_t) zip_32 (p + 4);
        m->exact = m->seen_access = 1;
        if (n >= 12) {
            m->uid = zip_16 (p + 8);
            m->gid = zip_16 (p + 10);
            m->owned = 1;
        }
    }
    if ((p = zip_field (more, size, 0x5455, &n)) && n) {
        unsigned have = *p++;
        n--;
        if (have & 1 && n >= 4) {
            m->changed = (int32_t) zip_32 (p);
            m->exact = 1;
            m->seen_access = 0;
            p += 4;
            n -= 4;
            if (have & 2 && n >= 4) {
                m->seen = (int32_t) zip_32 (p);
                m->seen_access = 1;
            }
        }
    }
    if ((p = zip_field (more, size, 0x7855, &n)) && n >= 4) {
        m->uid = zip_16 (p);
        m->gid = zip_16 (p + 2);
        m->owned = 1;
    }
    if ((p = zip_field (more, size, 0x7875, &n)) && n >= 3 && p[0] == 1 && p[1] <= 8 && 3u + p[1] <= n && 3u + p[1] + p[2 + p[1]] <= n) {
        size_t a = p[1], b = p[2 + a];
        if (b <= 8) {
            m->uid = (uid_t) uz_number (p + 2, a);
            m->gid = (gid_t) uz_number (p + 3 + a, b);
            m->owned = 1;
        }
    }
    /* A time before 1970 is one that is not known. */
    if (m->exact && m->changed < 0) m->exact = 0;
}

/* When the file was changed, by the central directory. */
static time_t
uz_entry_time (const struct zip_entry *e, int *exact)
{
    struct uz_more m = { 0 };
    uz_read_more (e->more, e->more_size, &m);
    if (exact) *exact = m.exact;
    return m.exact ? m.changed : uz_dos_time (e->date, e->time);
}

/* Year, month, day, hour, minute, second; the numbers of DOS are not checked. */
static void
uz_entry_date (const struct zip_entry *e, unsigned d[6])
{
    int exact;
    time_t at = uz_entry_time (e, &exact);
    struct tm *t = exact ? localtime (&at) : NULL;
    unsigned dos[6] = { (e->date >> 9) + 1980, e->date >> 5 & 15, e->date & 31, e->time >> 11, e->time >> 5 & 63, (e->time & 31) * 2 };
    memcpy (d, dos, sizeof dos);
    if (t) {
        d[0] = (unsigned) t->tm_year + 1900;
        d[1] = (unsigned) t->tm_mon + 1;
        d[2] = (unsigned) t->tm_mday;
        d[3] = (unsigned) t->tm_hour;
        d[4] = (unsigned) t->tm_min;
        d[5] = (unsigned) t->tm_sec;
    }
}

/* What packing saved, in tenths of a percent. */
static int
uz_saved (uint64_t size, uint64_t packed)
{
    if (!size) return 0;
    uint64_t delta = size >= packed ? size - packed : packed - size;
    uint64_t divisor = size > 2000000 ? size / 1000 : size;
    uint64_t factor = size > 2000000 ? 1 : 1000;
    /* An archive can advertise any 64-bit size. Bound the display before
       scaling and leave room for the rounding in the integer columns. */
    if (delta > (UINT64_MAX - divisor / 2) / factor) return -INT_MAX;
    uint64_t value = (delta * factor + divisor / 2) / divisor;
    if (value > INT_MAX) value = INT_MAX;
    return size >= packed ? (int) value : -(int) value;
}

static const char *
uz_percent (uint64_t size, uint64_t packed)
{
    static char text[16];
    int saved = uz_saved (size, packed), minus = saved < 0;
    saved = (int) (((unsigned) (minus ? -saved : saved) + 5) / 10);
    if (saved == 100) return "100%";
    snprintf (text, sizeof text, "%s%d%%", minus ? "-" : " ", saved);
    return text;
}

/* Text from the archive as it is; it ends with a new line. */
static void
uz_put_text (const char *text, size_t n)
{
    char last = 0;
    /* Lines end as they do here, a zero ends the text, and an escape is no command for the terminal. */
    for (size_t i = 0; i < n && text[i]; i++)
        if (text[i] == 27) fputs ("^[", stdout), last = '[';
        else if (text[i] != '\r') putchar (last = text[i]);
    if (last && last != '\n' && (text != (char *) uz_end.comment || n == uz_end.declared_comment)) putchar ('\n');
}

static int
uz_bad_entry (uint64_t number)
{
    uz_say ("error:  expected central file header signature not found (file #%llu).\n"
            "  (please check that you have transferred or created the zipfile in the\n"
            "  appropriate BINARY mode and that you have compiled UnZip properly)\n", (unsigned long long) number);
    return UZ_SEVERE;
}

/* After the last entry, at AT, the end record should follow. */
static int
uz_check_end (uint64_t at)
{
    unsigned char h[4];
    if (zip_read (&uz_in, at, h, 4) == 4 && (zip_32 (h) == ZIP_END || zip_32 (h) == ZIP_END64)) return UZ_OK;
    uz_say ("\nnote:  didn't find end-of-central-dir signature at end of central dir.\n");
    if (!uz.info && !uz.list && !uz.verbose)
        uz_say ("  (please check that you have transferred or created the zipfile in the\n"
                "  appropriate BINARY mode and that you have compiled UnZip properly)\n");
    return UZ_WARN;
}

/* The lists of unzip -l and -v. */
static int
uz_list (void)
{
    uint64_t at = uz_end.offset + (uint64_t) uz_end.extra, files = 0, size = 0, packed = 0;
    int status = UZ_OK;
    if (uz.quiet < 2)
        fputs (uz.verbose ? " Length   Method    Size  Cmpr    Date    Time   CRC-32   Name\n"
                            "--------  ------  ------- ---- ---------- ----- --------  ----\n"
                          : "  Length      Date    Time    Name\n---------  ---------- -----   ----\n", stdout);
    for (uint64_t i = 0; i < uz_end.entries; i++) {
        struct zip_entry e;
        unsigned d[6];
        int rc = zip_next_entry (&uz_in, &at, &e);
        if (rc) {
            status = uz_bad_entry (i + 1);
            break;
        }
        uz_make_name (&e);
        if (uz_chosen (e.name)) {
            uint64_t net = e.packed - (e.flags & ZIP_FLAG_SECRET && e.packed >= 12 ? 12 : 0);
            uz_entry_date (&e, d);
            files++;
            size += e.size;
            packed += net;
            if (uz.verbose) {
                static const char *const names[] = { "Stored", "Shrunk", "Reduce1", "Reduce2", "Reduce3", "Reduce4", "Implode",
                                                     "Token", "Defl:N", "Def64N", "ImplDCL", "Unk:011", "BZip2", "Unk:013", "LZMA" };
                char other[16];
                const char *name = other;
                if (e.method == 8 || e.method == 9)
                    snprintf (other, sizeof other, "%s%c", e.method == 8 ? "Defl:" : "Def64", "NXFS"[e.flags >> 1 & 3]);
                else if (e.method < 15) name = names[e.method];
                else if (e.method == 18) name = "Terse";
                else if (e.method == 19) name = "IBMLZ77";
                else if (e.method == 97) name = "WavPack";
                else if (e.method == 98) name = "PPMd";
                else snprintf (other, sizeof other, e.method > 999 ? "Unk%04X" : "Unk:%03u", e.method);
                printf ("%8llu  %-7s%8llu %4s ", (unsigned long long) e.size, name, (unsigned long long) net, uz_percent (e.size, net));
            } else printf ("%9llu  ", (unsigned long long) e.size);
            printf ("%04u-%02u-%02u %02u:%02u ", d[0], d[1], d[2], d[3], d[4]);
            if (uz.verbose) printf ("%08lx", (unsigned long) e.crc);
            printf ("  %s\n", uz_show (e.name));
            if (!uz.quiet) uz_put_text (e.comment, e.comment_size);
        }
        zip_entry_free (&e);
    }
    if (status == UZ_OK || status == UZ_WARN) {
        status = uz_check_end (at);
        if (uz.quiet < 2) {
            if (uz.verbose)
                printf ("--------          -------  ---                            -------\n%8llu         %8llu %4s                            %llu file%s\n",
                        (unsigned long long) size, (unsigned long long) packed, uz_percent (size, packed), (unsigned long long) files, files == 1 ? "" : "s");
            else
                printf ("---------                     -------\n%9llu                     %llu file%s\n",
                        (unsigned long long) size, (unsigned long long) files, files == 1 ? "" : "s");
        }
        if (!files) status = UZ_NO_FILES;
    }
    return status;
}

#include "unzip/zip-show.h"
#include "unzip/zip-extract.h"

/* unzip -T: the archive gets the time of its newest file. */
static int
uz_stamp (void)
{
    uint64_t at = uz_end.offset + (uint64_t) uz_end.extra;
    time_t newest = 0;
    int found = 0;
    for (uint64_t i = 0; i < uz_end.entries; i++) {
        struct zip_entry e;
        if (zip_next_entry (&uz_in, &at, &e)) return uz_bad_entry (i + 1);
        uz_make_name (&e);
        if (uz_chosen (e.name) && !(*e.name && e.name[strlen (e.name) - 1] == '/')) {
            time_t t = uz_entry_time (&e, NULL);
            if (!found || t > newest) newest = t;
            found = 1;
        }
        zip_entry_free (&e);
    }
    if (!found) return UZ_NO_FILES;
    struct timespec times[2] = { { .tv_sec = newest }, { .tv_sec = newest } };
    if (utimensat (AT_FDCWD, uz.archive, times, 0) < 0) {
        uz_say ("warning:  cannot set time for %s\n", uz.archive);
        return UZ_WARN;
    }
    if (!uz.quiet) printf ("Updated time stamp for %s.\n", uz.archive);
    return UZ_OK;
}

/* Look for the archive under NAME, or with LAST under NAME.zip and NAME.ZIP. */
static int
uz_one (const char *name, int last)
{
    static const char *const ends[] = { "", ".zip", ".ZIP" };
    size_t n = strlen (name);
    struct stat st;
    int status;
    if (uz_in.fd >= 0) close (uz_in.fd);
    free (uz_end.comment);
    uz_end.comment = NULL;
    uz_in.fd = -1;
    uz_in.held = 0;
    for (int i = last; i < (last ? 3 : 1); i++) {
        uz.archive = xrealloc (uz.archive, n + 5);
        sprintf (uz.archive, "%s%s", name, ends[i]);
        if (stat (uz.archive, &st) < 0 || S_ISDIR (st.st_mode)) continue;
        if ((uz_in.fd = open (uz.archive, O_RDONLY | O_CLOEXEC)) >= 0) break;
    }
    if (uz_in.fd < 0) return !last && !stat (name, &st) && S_ISDIR (st.st_mode) ? UZ_FOLDER : UZ_NO_ARCHIVE;
    uz_in.size = S_ISREG (st.st_mode) ? (uint64_t) st.st_size : (uint64_t) lseek (uz_in.fd, 0, SEEK_END);
    uz_in.at = 0;
    if ((uz.info ? uz.head : !uz.quiet) && !(uz.stamp && !uz.info)) printf ("Archive:  %s\n", uz.archive);
    if (zip_find_end (&uz_in, &uz_end) < 0) {
        if (uz.quiet || uz.info) uz_say ("[%s]\n", uz.archive);
        uz_say ("  End-of-central-directory signature not found.  Either this file is not\n"
                "  a zipfile, or it constitutes one disk of a multi-part archive.  In the\n"
                "  latter case the central directory and zipfile comment will be found on\n"
                "  the last disk(s) of this archive.\n");
        return UZ_NO_ARCHIVE;
    }
    status = UZ_OK;
    if (uz.info ? uz.comment && uz.kind != 10 : (uz.comment || !uz.quiet) && !uz.stamp) {
        uz_put_text ((char *) uz_end.comment, uz_end.comment_size);
        if (uz_end.declared_comment != uz_end.comment_size) {
            uz_say ("\ncaution:  zipfile comment truncated\n");
            status = UZ_WARN;
        }
    }
    if (uz.comment && !uz.info) return status;
    uz.short_of_bytes = uz_end.extra < 0;
    if (uz_end.lost64) {
        if (uz.quiet || uz.info) uz_say ("[%s]\n", uz.archive);
        uz_say ("error: End-of-centdir-64 signature not where expected (prepended bytes?)\n  (attempting to process anyway)\n");
        status = UZ_WARN;
    }
    if (uz.info) {
        uz_info_head ();
        if (uz.kind == 10 && uz_end.declared_comment != uz_end.comment_size) {
            uz_say ("\n  The zipfile comment is truncated.\n");
            status = UZ_WARN;
        }
        if (uz_end.disk > uz_end.start_disk) {
            uz_say ("\n   [%s]:\n     Zipfile is disk %u of a multi-disk archive, and this is not the disk on\n"
                    "     which the central zipfile directory begins (disk %u).\n", uz.archive, uz_end.disk, uz_end.start_disk);
            return UZ_NO_FILES;
        }
        if (uz_end.disk < uz_end.start_disk) {
            uz_say ("\nwarning [%s]:  end-of-central-directory record claims this\n"
                    "  is disk %u but that the central directory starts on disk %u; this is a\n"
                    "  contradiction.  Attempting to process anyway.\n", uz.archive, uz_end.disk, uz_end.start_disk);
            status = UZ_WARN;
        }
    } else if (uz_end.disk) {
        uz_say ("warning [%s]:  zipfile claims to be last disk of a multi-part archive;\n"
                "  attempting to process anyway, assuming all parts have been concatenated\n"
                "  together in order.  Expect \"errors\" and warnings...true multi-part support\n"
                "  doesn't exist yet (coming soon).\n", uz.archive);
        status = UZ_WARN;
    }
    if (uz_end.extra) {
        uint64_t much = uz_end.extra < 0 ? -(uint64_t) uz_end.extra : (uint64_t) uz_end.extra;
        if (uz_end.extra < 0)
            uz_say ("error [%s]:  missing %llu bytes in zipfile\n  (attempting to process anyway)\n", uz.archive, (unsigned long long) much);
        else
            uz_say ("warning [%s]:  %llu extra byte%s at beginning or within zipfile\n  (attempting to process anyway)\n",
                    uz.archive, (unsigned long long) much, much == 1 ? "" : "s");
        if (status < UZ_ERROR) status = uz_end.extra < 0 ? UZ_ERROR : UZ_WARN;
    }
    if (!uz_end.offset && !uz_end.size) {
        if (uz.info) printf ("%sEmpty zipfile.\n", uz.kind > 9 ? "\n" : "");
        else uz_say ("warning [%s]:  zipfile is empty\n", uz.archive);
        return status > UZ_WARN ? status : UZ_WARN;
    }
    if ((int64_t) (uz_end.offset + (uint64_t) uz_end.extra) < 0) {
        uz_say ("error [%s]:  attempt to seek before beginning of zipfile\n"
                "  (please check that you have transferred or created the zipfile in the\n"
                "  appropriate BINARY mode and that you have compiled UnZip properly)\n", uz.archive);
        return UZ_SEVERE;
    }
    /* The directory can be where it says also when the sizes tell otherwise. */
    unsigned char head[4];
    uint64_t at = uz_end.offset + (uint64_t) uz_end.extra;
    if (zip_read (&uz_in, at, head, 4) != 4 || zip_32 (head) != ZIP_CENTRAL) {
        if (!uz_end.extra || zip_read (&uz_in, uz_end.offset, head, 4) != 4 || zip_32 (head) != ZIP_CENTRAL) {
            uz_say ("error [%s]:  start of central directory not found;\n  zipfile corrupt.\n"
                    "  (please check that you have transferred or created the zipfile in the\n"
                    "  appropriate BINARY mode and that you have compiled UnZip properly)\n", uz.archive);
            return UZ_SEVERE;
        }
        uz_say ("error [%s]:  reported length of central directory is\n  %lld bytes too long (Atari STZip zipfile?  J.H.Holm ZIPSPLIT 1.1\n"
                "  zipfile?).  Compensating...\n", uz.archive, (long long) -(uint64_t) uz_end.extra);
        uz_end.extra = 0;
        status = UZ_ERROR;
    }
    int rc = uz.info ? uz_info () : uz.stamp ? uz_stamp () :
             (uz.list || uz.verbose) && !uz.test && !uz.to_screen ? uz_list () : uz_extract ();
    return rc > status ? rc : status;
}

static int
uz_wild (const char *text)
{
    for (; *text; text++) {
        if (*text == '\\' && text[1]) text++;
        else if (*text == '?' || *text == '*') return 1;
        else if (*text == '[' && strchr (text, ']')) return 1;
    }
    return 0;
}

/* Every archive that fits NAME, and a summary when it is a pattern. */
static int
uz_all (const char *name)
{
    int good = 0, warned = 0, bad = 0, folders = 0, others = 0, worst = 0, rc = 0, wild = uz_wild (name), n = 0;
    char **names = NULL;
    struct stat st;
    if (wild && stat (name, &st) < 0) {
        const char *base = strrchr (name, '/');
        char *folder = base ? savestring (name) : savestring (".");
        base = base ? base + 1 : name;
        if (base != name) folder[base - name] = 0;
        DIR *d = opendir (folder);
        for (struct dirent *f; d && (f = readdir (d));) {
            if (f->d_name[0] == '.' && *base != '.') continue;
            if (!uz_fits (base, f->d_name, 0, 0)) continue;
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n] = xmalloc (strlen (folder) + strlen (f->d_name) + 1);
            sprintf (names[n++], "%s%s", base == name ? "" : folder, f->d_name);
        }
        if (d) closedir (d);
        free (folder);
    }
    if (!n) {
        names = xmalloc (sizeof *names);
        names[n++] = savestring (name);
    }
    for (int i = 0; i < n; i++) {
        if (!uz.quiet && rc != UZ_NO_ARCHIVE && rc != UZ_FOLDER && (!uz.stamp || uz.info) && good + bad + warned + others) putchar ('\n');
        rc = uz_one (names[i], 0);
        if (rc == UZ_WARN) warned++;
        else if (rc == UZ_FOLDER) folders++;
        else if (rc == UZ_NO_ARCHIVE) others++;
        else if (rc) bad++;
        else good++;
        if (rc != UZ_FOLDER && rc > worst) worst = rc;
    }
    if (!(good + warned + bad) && folders + others == 1) {
        const char *it = names[n - 1];
        int there = !folders && stat (it, &st) == 0;
        folders = others = 0;
        worst = 0;
        rc = uz_one (it, 1);
        if (rc == UZ_WARN) warned++;
        else if (rc == UZ_NO_ARCHIVE) {
            const char *me = uz.info ? "zipinfo" : "unzip";
            if (uz.quiet > 2) {
                /* The most quiet form. */
            } else if (there)
                uz_say ("%s:  cannot find zipfile directory in one of %s or\n%*s%s.zip, and cannot find %s.ZIP, period.\n",
                        me, it, (int) strlen (me) + 3, "", it, it);
            else uz_say ("%s:  cannot find or open %s, %s.zip or %s.ZIP.\n", me, it, it, it);
        } else if (rc) bad++;
        else good++;
        worst = rc;
    }
    if (wild && !(uz.stamp && !uz.info && uz.quiet > 1)) {
        if ((others + bad + warned > 0 || good != 1) && !(uz.stamp && !uz.info && uz.quiet) && !(uz.test && uz.quiet > 1)) uz_say ("\n");
        if (good > 1 || (good == 1 && folders + others + bad + warned > 0))
            uz_say ("%d archive%s successfully processed.\n", good, good == 1 ? " was" : "s were");
        if (warned) uz_say ("%d archive%s had warnings but no fatal errors.\n", warned, warned == 1 ? "" : "s");
        if (bad) uz_say ("%d archive%s had fatal errors.\n", bad, bad == 1 ? "" : "s");
        if (others) uz_say ("%d file%s had no zipfile directory.\n", others, others == 1 ? "" : "s");
        if (folders == 1) uz_say ("1 \"zipfile\" was a directory.\n");
        else if (folders) uz_say ("%d \"zipfiles\" were directories.\n", folders);
        if (!(good + bad + warned)) uz_say ("No zipfiles found.\n");
    }
    return worst;
}

static void
uz_usage (FILE *to)
{
    if (uz.info) {
        fputs ("Usage: zipinfo [-12smlvhtTzCM] ARCHIVE[.zip] [FILE]... [-x FILE...]\n"
               "       unzip -Z [-12smlvhtTzCM] ARCHIVE[.zip] [FILE]... [-x FILE...]\n"
               "Show what a zip archive has. Names may have the patterns *, ? and [...].\n\n"
               "  -1  names only                    -h  a head line\n"
               "  -2  names, also with -h, -t, -z   -t  a line of totals\n"
               "  -s  a short line each (default)   -T  times as numbers that sort\n"
               "  -m  also how much was saved       -z  the comment of the archive\n"
               "  -l  also the packed size          -C  small and capital letters are the same\n"
               "  -v  everything there is to know   -x  leave out the files after it\n", to);
        return;
    }
    fputs ("UnZip 6.00 (bash-os)\n\n"
           "Usage: unzip [-Z] [-OPTIONS] ARCHIVE[.zip] [FILE]... [-x FILE...] [-d FOLDER]\n"
           "Take the files, or only FILE..., out of a zip archive. Names may have the\n"
           "patterns *, ? and [...]. -Z as the first option is zipinfo.\n\n"
           "  -l  list the files                -t  test the data\n"
           "  -v  list them with more columns   -z  show the comment of the archive\n"
           "  -p  data to standard output       -c  the same, with names\n"
           "  -f  only newer files that exist   -u  the same, and those that do not exist\n"
           "  -T  give the archive the time of its newest file\n"
           "  -x  leave out the files after it  -d  put the files into FOLDER\n\n"
           "  -n  never replace a file          -o  replace without a question\n"
           "  -q  say less (-qq: still less)    -j  no folders\n"
           "  -a  line ends of texts, -aa: all  -b  no change of any file\n"
           "  -B  keep replaced files as NAME~  -C  small and capital letters are the same\n"
           "  -D  no times for folders, -DD: none at all\n"
           "  -L  small letters for names of old systems, -LL: for all\n"
           "  -K  keep setuid, setgid and sticky bits\n"
           "  -X  restore owner and group       -P PASSWORD\n"
           "  -U  numbers for characters of names in UTF-8, -UU: ignore those names\n"
           "  -V  keep version numbers (;1)     -W  * and ? stop at /\n"
           "  -^  keep control characters in names\n"
           "  -:  let names with .. lead out of the folder\n", to);
}

/* One more for a letter, or fewer with a minus sign in front of it. */
static void
uz_count (int *what, int *minus)
{
    if (*minus) {
        *what -= *minus;
        *minus = 0;
        if (*what < 0) *what = 0;
    } else ++*what;
}

/* The words of a variable such as UNZIP come before those of the command. */
static void
uz_add_words (const char *text, char ***words, int *n)
{
    while (*text) {
        while (isspace ((unsigned char) *text)) text++;
        if (!*text) break;
        char *word = xmalloc (strlen (text) + 1), *to = word;
        int quoted = 0;
        for (; *text && (quoted || !isspace ((unsigned char) *text)); text++) {
            if (*text == '"') quoted = !quoted;
            else if (*text == '\\' && text[1]) *to++ = *++text;
            else *to++ = *text;
        }
        *to = 0;
        *words = xrealloc (*words, (*n + 2) * sizeof **words);
        (*words)[(*n)++] = word;
    }
}

/* Read the options from WORDS at *AT. 0, or a status to end with. */
static int
uz_options (char **words, int n, int *at)
{
    int wrong = 0, head = -1, totals = -1, head_all = 0, totals_all = 0;
    if (uz.info) uz.kind = -1;
    for (; *at < n && words[*at][0] == '-' && words[*at][1]; ++*at) {
        int minus = 0;
        for (const char *c = words[*at] + 1; *c; c++) {
            if (*c == '-') { minus++; continue; }
            if (uz.info) {
                static const char kinds[] = "12--sml---v";
                const char *kind = strchr (kinds, *c);
                if (kind) uz.kind = minus ? -2 : *c == 's' ? 3 : *c == 'm' ? 4 : *c == 'l' ? 5 : *c == 'v' ? 10 : *c - '0';
                else switch (*c) {
                    case 'h':
                        head = head_all = !minus;
                        if (uz.kind == -1 && !minus) uz.kind = 0;
                        break;
                    case 't':
                        totals = totals_all = !minus;
                        if (uz.kind == -1 && !minus) uz.kind = 0;
                        break;
                    case 'z': uz.comment = !minus; break;
                    case 'C': uz.no_case = !minus; break;
                    case 'T': uz.sortable = !minus; break;
                    case 'M': case 'Z': break;
                    case 'U': uz_count (&uz.plain_names, &minus); break;
                    case 'W': uz.slash_apart = !minus; break;
                    default: wrong = 1;
                }
                minus = 0;
                continue;
            }
            switch (*c) {
                case 'a': uz_count (&uz.text, &minus); break;
                case 'b': uz.text = 0; minus = 0; break;
                case 'B': uz_count (&uz.backup, &minus); break;
                case 'c': uz_count (&uz.to_screen, &minus); break;
                case 'C': uz_count (&uz.no_case, &minus); break;
                case 'd':
                case 'P': {
                    const char *value = c[1] ? c + 1 : *at + 1 < n ? words[++*at] : NULL;
                    if (minus) {
                        /* "-d-": as if it had not been given */
                        if (*c == 'd') uz.folder = NULL;
                        else uz.password = NULL;
                        minus = 0;
                        break;
                    }
                    if (*c == 'd' && uz.folder) {
                        uz_say ("error:  -d option used more than once (only one exdir allowed)\n");
                        return UZ_TOLD;
                    }
                    if (!value) {
                        uz_say (*c == 'd' ? "error:  must specify directory to which to extract with -d option\n"
                                          : "error:  must give decryption password with -P option\n");
                        return UZ_TOLD;
                    }
                    if (*c == 'd') uz.folder = value;
                    else uz.password = value;
                    goto next_word;
                }
                case 'D': uz_count (&uz.no_times, &minus); break;
                case 'f': uz.freshen = uz.update = !minus; minus = 0; break;
                case 'h': uz_usage (stdout); return -1;
                case 'j': uz_count (&uz.no_paths, &minus); break;
                case 'K': uz_count (&uz.keep_bits, &minus); break;
                case 'l': uz_count (&uz.list, &minus); break;
                case 'L': uz_count (&uz.lower, &minus); break;
                case 'M': case 'e': case 'x': minus = 0; break;
                case 'n': uz_count (&uz.never, &minus); break;
                case 'o': uz_count (&uz.always, &minus); break;
                case 'p':
                    uz.to_screen = !minus;
                    if (minus) uz.quiet = uz.quiet > 999 ? uz.quiet - 999 : 0;
                    else if (uz.quiet <= INT_MAX - 999) uz.quiet += 999;
                    minus = 0;
                    break;
                case 'q': uz_count (&uz.quiet, &minus); break;
                case 't': uz_count (&uz.test, &minus); break;
                case 'T': uz_count (&uz.stamp, &minus); break;
                case 'u': uz_count (&uz.update, &minus); break;
                case 'U': uz_count (&uz.plain_names, &minus); break;
                case 'v':
                    if (!minus && !uz.list) uz.list = 1;
                    uz_count (&uz.list, &minus);
                    break;
                case 'V': uz_count (&uz.versions, &minus); break;
                case 'W': uz_count (&uz.slash_apart, &minus); break;
                case 'X': uz_count (&uz.owners, &minus); break;
                case 'z': uz_count (&uz.comment, &minus); break;
                case 'Z':
                    uz_say ("error:  -Z must be first option for ZipInfo mode (check UNZIP variable?)\n");
                    wrong = 1;
                    break;
                case ':': uz_count (&uz.outside, &minus); break;
                case '^': uz_count (&uz.controls, &minus); break;
                default: wrong = 1;
            }
        }
next_word:;
    }
    int files = n - *at - 1;
    if (!uz.info) {
        uz.verbose = uz.list > 1;
        if ((uz.to_screen && (uz.test || uz.update)) || (uz.test && uz.update) || (uz.freshen && uz.never)) {
            uz_say ("error:  -fn or any combination of -c, -l, -p, -t, -u and -v options invalid\n");
            wrong = 1;
        }
        if (uz.never && uz.always) {
            uz_say ("caution:  both -n and -o specified; ignoring -o\n");
            uz.always = 0;
        }
        if (uz.text > 2) uz.text = 2;
    } else {
        if (wrong) return UZ_USAGE;
        if (uz.kind < 0 || (files > 0 && !uz.kind)) uz.kind = 3;
        if (uz.kind == 1) uz.head = uz.totals = uz.comment = 0;
        else if (uz.kind < 3) uz.head = head_all, uz.totals = totals_all;
        else if (uz.kind < 9) uz.head = files > 0 ? head == 1 : head, uz.totals = files > 0 ? totals == 1 : totals;
        else uz.head = head, uz.totals = totals_all;
    }
    return wrong ? UZ_USAGE : 0;
}

/* The words after the archive: names, -x and more names, -d and a folder. */
static int
uz_operands (char **words, int n)
{
    char **to = uz.wanted = xmalloc ((n + 1) * sizeof *to);
    int *count = &uz.nwanted;
    uz.left_out = xmalloc ((n + 1) * sizeof *to);
    for (int i = 0; i < n; i++) {
        if (!strcmp (words[i], "-x") && count == &uz.nwanted) {
            to = uz.left_out;
            count = &uz.nleft_out;
        } else if (!strncmp (words[i], "-d", 2) && !uz.folder) {
            if (words[i][2]) uz.folder = words[i] + 2;
            else if (++i < n) uz.folder = words[i];
            else {
                uz_say ("error:  must specify directory to which to extract with -d option\n");
                return UZ_USAGE;
            }
        } else to[(*count)++] = words[i];
    }
    uz.wanted_seen = xmalloc (n + 1);
    uz.left_out_seen = xmalloc (n + 1);
    memset (uz.wanted_seen, 0, n + 1);
    memset (uz.left_out_seen, 0, n + 1);
    return 0;
}

static const char *uz_name;

static void
uz_main (int argc, char **argv)
{
    char **words = NULL;
    int n = 0, at = 0, rc, given = argc - 1;
    const char *more;
    uz.info = !strcmp (uz_name, "zipinfo");
    if (!uz.info && argc > 1 && !strncmp (argv[1], "-Z", 2)) {
        uz.info = 1;
        /* "-Z1" is "-1" of zipinfo. */
        if (argv[1][2]) {
            char *rest = xmalloc (strlen (argv[1]));
            sprintf (rest, "-%s", argv[1] + 2);
            argv[1] = rest;
        } else {
            argv++;
            argc--;
            given--;
        }
    }
    more = get_string_value (uz.info ? "ZIPINFO" : "UNZIP");
    if (!more || !*more) more = get_string_value (uz.info ? "ZIPINFOOPT" : "UNZIPOPT");
    if (more) uz_add_words (more, &words, &n);
    words = xrealloc (words, (n + argc + 1) * sizeof *words);
    for (int i = 1; i < argc; i++) words[n++] = argv[i];
    rc = uz_options (words, n, &at);
    if (rc < 0) _exit (bos_finish_output (0));
    if (!uz.info && !rc && at >= n && given == 1 && uz.verbose) {
        puts ("UnZip 6.00 (bash-os)\n"
              "Changed for Bash OS; not a release of Info-ZIP. Under the MIT and Info-ZIP licences.\n\n"
              "Methods: stored, shrunk, imploded, deflated, deflate64, bzip2.\n"
              "Also zip64 archives, names in UTF-8 and the old encryption of PKZIP.");
        _exit (bos_finish_output (0));
    }
    if (rc == UZ_TOLD) _exit (UZ_USAGE);
    if (rc || at >= n) {
        int plain = !given && !rc;
        fflush (stdout);
        uz_usage (plain ? stdout : uz_err ());
        fflush (stdout);
        _exit (plain ? 0 : UZ_USAGE);
    }
    const char *name = words[at];
    if ((rc = uz_operands (words + at + 1, n - at - 1))) _exit (rc);
    if (uz.folder && (uz.info || uz.list || uz.verbose || uz.test || uz.to_screen || uz.comment || uz.stamp))
        uz_say ("caution:  not extracting; -d ignored\n");
    rc = uz_all (name);
    _exit (bos_finish_output (rc == UZ_FOLDER ? UZ_NO_ARCHIVE : rc));
}

int
bos_unzip_run (WORD_LIST *list, const char *name)
{
    uz_name = name;
    int rc = bos_run_apart_output (list, uz_main);
    uz_name = NULL;
    return rc;
}

int
unzip_builtin (WORD_LIST *list)
{
    return bos_unzip_run (list, "unzip");
}

char *unzip_doc[] = {
    "Take files out of zip archives.",
    "",
    "Without FILE all files are taken out; a FILE can have the patterns *, ?",
    "and [...], and those after -x are left out. The files go below the current",
    "folder or that of -d. A question is asked before a file is replaced.",
    "",
    "  -l, -v     list the files, briefly or with more columns",
    "  -t         test the data",
    "  -p, -c     data to standard output, without or with names",
    "  -f, -u     take only files that are newer than those there",
    "  -o, -n     replace files without a question, or never",
    "  -j         without folders",
    "  -q         say less",
    "  -z         show the comment of the archive",
    "  -Z         as the first option: be zipinfo",
    "",
    "All options are in the output of `unzip -h'.",
    "",
    "Exit status: 0, 1 with a warning, 2 or more for errors, 11 when no file",
    "was found.",
    (char *) NULL
};

struct builtin unzip_struct = {
    "unzip", unzip_builtin, BUILTIN_ENABLED, unzip_doc,
    "unzip [-Z] [-OPTIONS] ARCHIVE[.zip] [FILE]... [-x FILE...] [-d FOLDER]", 0
};
