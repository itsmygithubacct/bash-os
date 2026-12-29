/* SPDX-License-Identifier: MIT AND Info-ZIP */
/* Split selection, member lists and output names adapted from Zip 3.0 (zipsplit.c).
   Changed for Bash OS. This is not an Info-ZIP release.

   Copyright (c) 1990-2008 Info-ZIP.  All rights reserved.

Copyright (c) 1990-2007 Info-ZIP.  All rights reserved.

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
       provided with the distribution.  The sole exception to this condition
       is redistribution of a standard UnZipSFX binary (including SFXWiz) as
       part of a self-extracting archive; that is permitted without inclusion
       of this license, as long as the normal SFX banner has not been removed
       from the binary or disabled.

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
/* zipsplit: share the entries of a zip archive out over smaller archives. Written for bash-os from zipsplit(1) and the
   observed behaviour of the one of Zip 3.0 as in Debian 13. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include "finish-output.h"
#include "zip-tool.h"

static struct { int only_count, index, in_order, pause; uint64_t size, room; const char *folder; } zs = { .size = 36000 };
static struct zw_archive zs_old;
static struct zw_out zs_new;

static void
zs_help (void)
{
    puts ("Usage: zipsplit [-tipqs] [-n size] [-r room] [-b path] zipfile\n\n"
          "Share the entries of ZIPFILE out over archives of a limited size, each of which can\n"
          "be read alone. They are called after ZIPFILE, with a number.\n\n"
          "  -n  largest size of an archive in bytes, 36000 when not given\n"
          "  -r  leave this many bytes free beside the first archive\n"
          "  -t  only tell how many archives it would be\n"
          "  -i  write the list zipsplit.idx, which takes from the room of the first archive\n"
          "  -s  keep the entries in order, even when that takes more archives\n"
          "  -b  folder for the new archives\n"
          "  -p  wait for a line of input before each archive\n"
          "  -q  fewer messages\n"
          "  -h  this help      -v  the version      -L  the licence");
}

static uint64_t
zs_number (const char *s, uint64_t least)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull (s, &end, 10);
    if (errno || *end || *s < '0' || *s > '9' || n < least) zw_die (ZW_USAGE, 0, "invalid size given. Use option -h for help.");
    return n;
}

static void
zs_take (char letter, const char *value)
{
    switch (letter) {
        case 't': zs.only_count = 1; break;
        case 'i': zs.index = 1; break;
        case 's': zs.in_order = 1; break;
        case 'q': break;
        case 'n': zs.size = zs_number (value, 100); break;
        case 'r': zs.room = strtoull (value, NULL, 10); break;
        case 'b': zs.folder = value; break;
        case 'p': zs.pause = 1; break;
    }
}

struct zs_item { size_t which, bin; uint64_t size; };

static int
zs_larger (const void *a, const void *b)
{
    const struct zs_item *x = a, *y = b;
    if (x->size != y->size) return x->size < y->size ? 1 : -1;
    return (x->which > y->which) - (x->which < y->which);
}

/* Prefer input order on a tie. Add bins on demand instead of restarting
   the packing each time the lower bound proves too small. */
static size_t
zs_pack (struct zs_item *items, size_t n, uint64_t capacity, uint64_t reserved, uint64_t minimum)
{
    uint64_t initial = reserved < capacity ? capacity - reserved : 0, space = initial;
    size_t sequential = 1;
    for (size_t i = 0; i < n; i++) {
        if (items[i].size > space) {
            sequential++;
            space = capacity;
        }
        space -= items[i].size;
        zs_old.members[i].marked = (int) sequential;
    }
    if (zs.in_order || sequential == minimum) return sequential;

    qsort (items, n, sizeof *items, zs_larger);
    uint64_t *left = xmalloc (sequential * sizeof *left);
    size_t bins = 1;
    left[0] = initial;
    for (size_t i = 0; i < n; i++) {
        size_t best = bins;
        for (size_t b = 0; b < bins; b++)
            if (left[b] >= items[i].size && (best == bins || left[b] < left[best])) best = b;
        if (best == bins) {
            if (++bins == sequential) break;
            left[best] = capacity;
        }
        left[best] -= items[i].size;
        items[i].bin = best;
    }
    free (left);
    if (bins < sequential)
        for (size_t i = 0; i < n; i++) zs_old.members[items[i].which].marked = (int) items[i].bin + 1;
    return bins;
}

static void
zs_index (const char *folder, const char *slash)
{
    char *name = zw_text ("%s%szipsplit.idx", folder, slash);
    printf ("creating: %s\n", name);
    FILE *f = fopen (name, "w");
    if (!f) zw_die (ZW_CREATE, errno, "%s", name);
    for (size_t i = 0; i < zs_old.n; i++) fprintf (f, "%5d %s\n", zs_old.members[i].marked, zs_old.members[i].e.name);
    if (ferror (f) || fclose (f)) zw_die (ZW_WRITE, errno, "%s", name);
    free (name);
}

static void
zs_main (int argc, char **argv)
{
    static const struct zt_long names[] = { { NULL, 0 } };
    zw_start ("zipsplit", stdout);
    char *path = zt_words (argc, argv, "tipqsn:r:b:hvL", names, zs_take, zs_help);
    zt_load (&zs_old, path, 0);
    size_t n = zs_old.n, bins = 0;
    struct zs_item *items = xmalloc (n * sizeof *items);
    uint64_t all = 0, index = 0, capacity = zs.size - ZIP_END_SIZE;
    for (size_t i = 0; i < n; i++) {
        struct zip_entry *e = &zs_old.members[i].e, local;
        size_t size;
        uint64_t data = zw_local (&zs_old.file, zs_old.members[i].at, &local);
        if (!data || e->packed > zs_old.file.size - data) zw_die (ZW_FORMAT, 0, "%s", path);
        int big = zip_field (local.more, local.more_size, 1, &size) != NULL;
        items[i].which = i;
        items[i].size = data - zs_old.members[i].at + e->packed + ZIP_CENTRAL_SIZE + e->name_size + e->more_size + e->comment_size;
        if (e->flags & ZIP_FLAG_SECRET && e->flags & ZIP_FLAG_LATER) items[i].size += big ? 24 : 16;
        zip_entry_free (&local);
        all += items[i].size;
        index += 7 + e->name_size;
        if (items[i].size > zs.size - ZIP_END_SIZE) {
            zw_new_line ();
            printf ("zipsplit warning: Entry is larger than max split size of: %llu\nzipsplit warning: use -n to set split size\n",
                    (unsigned long long) (zs.size - ZIP_END_SIZE));
            zw_die (ZW_TOO_BIG, 0, "%s", e->name);
        }
    }
    uint64_t taken = zs.room;
    if (zs.index) taken = index > UINT64_MAX - taken ? UINT64_MAX : taken + index;
    uint64_t fewest = 1 + (all - 1) / capacity;
    bins = zs_pack (items, n, capacity, taken, fewest);
    free (items);
    printf ("%zu zip files %s be made (%llu%% efficiency)\n", bins, zs.only_count ? "would" : "will",
            (unsigned long long) ((fewest * 200 + bins) / (2 * bins)));
    if (zs.only_count) zw_leave (0);
    const char *folder = zs.folder ? zs.folder : "", *slash = *folder && folder[strlen (folder) - 1] != '/' ? "/" : "";
    const char *base = strrchr (path, '/');
    base = base ? base + 1 : path;
    int width = 1;
    for (size_t b = bins; b >= 10; b /= 10) width++;
    if (width > 7) zw_die (ZW_USAGE, 0, "way too many zip files must be made");
    char stem[9] = "_";
    size_t len = strcspn (base, ".");
    if (len) {
        if (len > 8u - width) len = 8u - width;
        memcpy (stem, base, len);
        stem[len] = 0;
        /* A numeric suffix could otherwise overwrite the input. */
        if (base[len] >= '0' && base[len] <= '9') stem[len - 1] = stem[len - 1] == '_' ? '-' : '_';
    }
    size_t *head = xmalloc (bins * sizeof *head), *next = xmalloc (n * sizeof *next);
    for (size_t i = 0; i < bins; i++) head[i] = n;
    for (size_t i = n; i--;) {
        size_t b = (size_t) zs_old.members[i].marked - 1;
        next[i] = head[b];
        head[b] = i;
    }
    for (size_t b = 1; b <= bins; b++) {
        char *name = zw_text ("%s%s%s%0*zu.zip", folder, slash, stem, width, b);
        if (zs.pause) {
            printf ("Insert disk #%zu of %zu and hit return: ", b, bins);
            fflush (stdout);
            int c;
            do c = getchar (); while (c != '\n' && c != EOF);
        }
        if (zs.index && b == 1) zs_index (folder, slash);
        printf ("creating: %s\n", name);
        zw_create (&zs_new, name, NULL);
        for (size_t i = head[b - 1]; i < n; i = next[i])
            if (zw_copy_member (&zs_new, &zs_old, &zs_old.members[i]))
                zw_die (ZW_FORMAT, 0, "%s", path);
        zw_finish (&zs_new, "", 0);
        if (zs_new.at > zs.size) zw_die (ZW_TOO_BIG, 0, "%s", name);
        zw_place (&zs_new, NULL);
        close (zs_new.fd);
        free (zs_new.directory);
        free (name);
    }
    if (zs.pause) puts ("Done.");
    zw_leave (0);
}

int
zipsplit_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, zs_main);
}

char *zipsplit_doc[] = {
    "Share the entries of a zip archive out over smaller ones.",
    "",
    "Writes archives of at most SIZE bytes, called after ZIPFILE with a number. Each",
    "of them can be read alone.",
    "",
    "Options:",
    "  -p\t\twait for a line of input before each archive",
    "  -n SIZE\tlargest size in bytes, 36000 when not given",
    "  -r SIZE\tleave this much free beside the first archive",
    "  -t\t\tonly tell how many archives it would be",
    "  -i\t\talso write a list of where the files are, zipsplit.idx",
    "  -s\t\tkeep the entries in order",
    "  -b FOLDER\tput the archives there",
    "  -q\t\tfewer messages",
    "  -h\t\tshow a help text",
    "",
    "Exit Status:",
    "0, or a number for the kind of failure as zip(1) has them.",
    (char *) NULL
};

struct builtin zipsplit_struct = {
    "zipsplit", zipsplit_builtin, BUILTIN_ENABLED, zipsplit_doc, "zipsplit [-tipqshvL] [-n SIZE] [-r SIZE] [-b FOLDER] ZIPFILE", 0
};
