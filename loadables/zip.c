/* SPDX-License-Identifier: MIT AND Info-ZIP */
/* Option descriptions, debug messages and negation diagnostics adapted from Zip 3.0 (zip.c and fileio.c).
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
/* zip: put files into a zip archive. Written for bash-os from zip(1), PKWARE's APPNOTE.TXT and the observed behaviour of
   Zip 3.0 as in Debian 13. Packing is done by zlib and libbz2. */
#include <config.h>
#include "loadables.h"
#include <dirent.h>
#include <wchar.h>
#include <ctype.h>
#include <stdio.h>
#include <sys/random.h>
#include <sys/wait.h>
#include "finish-output.h"
#include "zip-write.h"
#include "zip-ask.h"

/* The options: one or two letters, the long name, what follows (r a value, l a list), whether "-" behind it takes it back. */
struct zp_option { const char *letters, *name; char value, negatable; const char *text; };
static const struct zp_option zp_options[] = {
    { "0", "store", 0, 0, "store" },
    { "1", "compress-1", 0, 0, "compress 1" },
    { "2", "compress-2", 0, 0, "compress 2" },
    { "3", "compress-3", 0, 0, "compress 3" },
    { "4", "compress-4", 0, 0, "compress 4" },
    { "5", "compress-5", 0, 0, "compress 5" },
    { "6", "compress-6", 0, 0, "compress 6" },
    { "7", "compress-7", 0, 0, "compress 7" },
    { "8", "compress-8", 0, 0, "compress 8" },
    { "9", "compress-9", 0, 0, "compress 9" },
    { "A", "adjust-sfx", 0, 0, "adjust self extractor offsets" },
    { "b", "temp-path", 'r', 0, "dir to use for temp archive" },
    { "c", "entry-comments", 0, 0, "add comments for each entry" },
    { "d", "delete", 0, 0, "delete entries from archive" },
    { "db", "display-bytes", 0, 1, "display running bytes" },
    { "dc", "display-counts", 0, 1, "display running file count" },
    { "dd", "display-dots", 0, 1, "display dots as process each file" },
    { "dg", "display-globaldots", 0, 1, "display dots for archive instead of files" },
    { "ds", "dot-size", 'r', 0, "set progress dot size - default 10M bytes" },
    { "du", "display-usize", 0, 1, "display uncompressed size in bytes" },
    { "dv", "display-volume", 0, 1, "display volume (disk) number" },
    { "D", "no-dir-entries", 0, 0, "no entries for dirs themselves (-x */)" },
    { "DF", "difference-archive", 0, 0, "create diff archive with changed/new files" },
    { "e", "encrypt", 0, 0, "encrypt entries, ask for password" },
    { "F", "fix", 0, 0, "fix mostly intact archive (try first)" },
    { "FF", "fixfix", 0, 0, "try harder to fix archive (not as reliable)" },
    { "FI", "fifo", 0, 1, "read Unix FIFO (zip will wait on open pipe)" },
    { "FS", "filesync", 0, 0, "add/delete entries to make archive match OS" },
    { "f", "freshen", 0, 0, "freshen existing archive entries" },
    { "fd", "force-descriptors", 0, 0, "force data descriptors as if streaming" },
    { "fz", "force-zip64", 0, 1, "force use of Zip64 format, negate prevents" },
    { "g", "grow", 0, 0, "grow existing archive instead of replace" },
    { "h", "help", 0, 0, "help" },
    { "H", "", 0, 0, "help" },
    { "?", "", 0, 0, "help" },
    { "h2", "more-help", 0, 0, "extended help" },
    { "i", "include", 'l', 0, "include only files matching patterns" },
    { "j", "junk-paths", 0, 0, "strip paths and just store file names" },
    { "J", "junk-sfx", 0, 0, "strip self extractor from archive" },
    { "k", "DOS-names", 0, 0, "force use of 8.3 DOS names" },
    { "l", "to-crlf", 0, 0, "convert text file line ends - LF->CRLF" },
    { "ll", "from-crlf", 0, 0, "convert text file line ends - CRLF->LF" },
    { "lf", "logfile-path", 'r', 0, "log to log file at path (default overwrite)" },
    { "la", "log-append", 0, 1, "append to existing log file" },
    { "li", "log-info", 0, 1, "include informational messages in log" },
    { "L", "license", 0, 0, "display license" },
    { "m", "move", 0, 0, "add files to archive then delete files" },
    { "mm", "", 0, 0, "not used" },
    { "MM", "must-match", 0, 0, "error if in file not matched/not readable" },
    { "n", "suffixes", 'r', 0, "suffixes to not compress: .gz:.zip" },
    { "nw", "no-wild", 0, 0, "no wildcards during add or update" },
    { "o", "latest-time", 0, 0, "use latest entry time as archive time" },
    { "O", "output-file", 'r', 0, "set out zipfile different than in zipfile" },
    { "p", "paths", 0, 0, "store paths" },
    { "P", "password", 'r', 0, "encrypt entries, option value is password" },
    { "q", "quiet", 0, 0, "quiet" },
    { "r", "recurse-paths", 0, 0, "recurse down listed paths" },
    { "R", "recurse-patterns", 0, 0, "recurse current dir and match patterns" },
    { "RE", "regex", 0, 0, "allow [list] matching (regex)" },
    { "s", "split-size", 'r', 0, "do splits, set split size (-s=0 no splits)" },
    { "sp", "split-pause", 0, 0, "pause while splitting to select destination" },
    { "sv", "split-verbose", 0, 0, "be verbose about creating splits" },
    { "sb", "split-bell", 0, 0, "when pause for next split ring bell" },
    { "sc", "show-command", 0, 0, "show command line" },
    { "sd", "show-debug", 0, 0, "show debug" },
    { "sf", "show-files", 0, 1, "show files to operate on and exit" },
    { "so", "show-options", 0, 0, "show options" },
    { "su", "show-unicode", 0, 1, "as -sf but also show escaped Unicode" },
    { "sU", "show-just-unicode", 0, 1, "as -sf but only show escaped Unicode" },
    { "t", "from-date", 'r', 0, "exclude before date" },
    { "tt", "before-date", 'r', 0, "include before date" },
    { "T", "test", 0, 0, "test updates before replacing archive" },
    { "TT", "unzip-command", 'r', 0, "unzip command to use, name is added to end" },
    { "u", "update", 0, 0, "update existing entries and add new" },
    { "U", "copy-entries", 0, 0, "select from archive instead of file system" },
    { "UN", "unicode", 'r', 0, "UN=quit, warn, ignore, no, escape" },
    { "v", "verbose", 0, 0, "display additional information" },
    { "", "version", 0, 0, "(if no other args) show version information" },
    { "ws", "wild-stop-dirs", 0, 0, "* stops at /, ** includes any /" },
    { "x", "exclude", 'l', 0, "exclude files matching patterns" },
    { "X", "strip-extra", 0, 1, "-X- keep all ef, -X strip but critical ef" },
    { "y", "symlinks", 0, 0, "store symbolic links" },
    { "z", "archive-comment", 0, 0, "ask for archive comment" },
    { "Z", "compression-method", 'r', 0, "compression method" },
    { "@", "names-stdin", 0, 0, "get file names from stdin, one per line" },
};
enum { ZP_OPTIONS = sizeof zp_options / sizeof *zp_options };

struct zp_list { char **words; size_t n; };

static void
zp_add (struct zp_list *l, const char *word)
{
    if (!(l->n & 63)) l->words = xrealloc (l->words, (l->n + 64) * sizeof *l->words);
    l->words[l->n++] = zw_copy (word);
}

#define ZP_NO_TIME "zip file is empty, can't make it as old as latest entry"

/* What is done with the archive. */
enum { ZP_ADD, ZP_UPDATE, ZP_FRESHEN, ZP_DELETE, ZP_COPY, ZP_SYNC };
/* What is done with an entry. */
enum { ZP_KEEP, ZP_REPLACE, ZP_REMOVE, ZP_TAKE, ZP_LOST };

static struct {
    int mode, level, method, recurse, links, junk, folders, verbose, test, move, encrypt, keep_more, latest, dos, lines, grow, sync,
        fifo, big, later, must, no_wild, stop, adjust, unprefix, fix, difference, comments, comment,
        show, bytes, counts, dots, all_dots, sizes, volumes, parts_told, version, help, show_command, stated_quiet;
    const char *temp, *output, *log, *test_command, *password, *suffixes;
    int log_more, debug, escape;
    uint64_t dot, split;
    int split_none, split_pause, split_bell;
    unsigned from, before;      /* dates as in an archive; 0: none */
    char *archive;
    struct zp_list options, names, stdin_names, include, exclude, patterns;
    char **words;               /* as given, for -r's advice and -sc */
    int n_words;
} zp = { .level = 6, .method = 8, .folders = 1, .keep_more = 1, .big = -1, .suffixes = ".Z:.zip:.zoo:.arc:.lzh:.arj" };

/* A file to put into the archive. */
struct zp_file { char *path, *name; struct stat st; int from_stdin, there, done; size_t order; uint64_t size; };
static struct zp_file *zp_files;
static size_t zp_nfiles;
static struct zw_archive zp_old;
static struct zw_out zp_new;
static int zp_unread;                   /* files that could not be read */
static uint64_t zp_unread_size, zp_read_files, zp_read_size;

/* ---- Patterns ---- */

/* Does the pattern P fit all of S? */
static int
zp_fits (const char *p, const char *s)
{
    const char *star = NULL, *back = NULL;
    int across = 1;
    if (zp.no_wild) return !strcmp (p, s);
    for (;;) {
        if (*p == '*') {
            while (*p == '*' && p[1] == '*') p++;
            across = !zp.stop || (p > star && p[-1] == '*' && *p == '*');
            star = ++p;
            back = s;
            if (!*p && across) return 1;
            continue;
        }
        if (!*s && !*p) return 1;
        int fits = 0;
        const char *next = p + 1;
        if (*s && *p) {
            if (*p == '?')
                fits = !zp.stop || *s != '/';
            else if (*p == '[' && strchr (p + 1, ']')) {
                const char *q = p + 1;
                int not = *q == '!' || *q == '^', in = 0;
                q += not;
                for (int first = 1; *q && (*q != ']' || first); first = 0) {
                    unsigned char low = (unsigned char) (*q == '\\' && q[1] ? *++q : *q), high = low;
                    q++;
                    if (*q == '-' && q[1] && q[1] != ']') {
                        high = (unsigned char) q[1];
                        q += 2;
                    }
                    if ((unsigned char) *s >= low && (unsigned char) *s <= high) in = 1;
                }
                fits = in != not;
                next = *q ? q + 1 : q;
            } else {
                if (*p == '\\' && p[1]) {
                    p++;
                    next = p + 1;
                }
                fits = *p == *s;
            }
        }
        if (fits) {
            p = next;
            s++;
            continue;
        }
        if (!star || !*back || (!across && *back == '/')) return 0;
        s = ++back;
        p = star;
    }
}

/* -R looks at as many of the last parts of a name as the pattern has. */
static int
zp_fits_end (const char *p, const char *name)
{
    size_t slashes = 0;
    const char *s;
    for (s = p; *s; s++) slashes += *s == '/';
    size_t n = strlen (name);
    s = name + n;
    while (s > name) {
        if (s[-1] == '/' && !slashes--) break;
        s--;
    }
    return zp_fits (p, s);
}

/* Do -i, -x and -R let NAME through? */
static int
zp_wanted (const char *name)
{
    int in = !zp.include.n;
    for (size_t i = 0; !in && i < zp.include.n; i++) in = zp_fits (zp.include.words[i], name);
    if (in && zp.patterns.n) {
        in = 0;
        for (size_t i = 0; !in && i < zp.patterns.n; i++) in = zp_fits_end (zp.patterns.words[i], name);
    }
    for (size_t i = 0; in && i < zp.exclude.n; i++) in = !zp_fits (zp.exclude.words[i], name);
    return in;
}

/* ---- Times ---- */

/* A time as an archive has it: full pairs of seconds, never before 1980. */
static unsigned
zp_dos_time (time_t t)
{
    struct tm *tm;
    t = (t + 1) & ~(time_t) 1;
    tm = localtime (&t);
    if (!tm || tm->tm_year < 80) return 1u << 21 | 1u << 16;
    if (tm->tm_year > 207) return 0xff9fbf7d;
    return (unsigned) (tm->tm_year - 80) << 25 | (unsigned) (tm->tm_mon + 1) << 21 | (unsigned) tm->tm_mday << 16 |
           (unsigned) tm->tm_hour << 11 | (unsigned) tm->tm_min << 5 | (unsigned) tm->tm_sec >> 1;
}

static unsigned
zp_entry_dos (const struct zip_entry *e)
{
    return e->date << 16 | e->time;
}

/* Is the file newer than its entry? The exact time counts when the entry has it. */
static int
zp_newer (const struct stat *st, const struct zip_entry *e)
{
    size_t n;
    const unsigned char *p = zip_field (e->more, e->more_size, 0x5455, &n);
    if (p && n >= 5 && p[0] & 1) return st->st_mtime > (time_t) (int32_t) zip_32 (p + 1);
    return zp_dos_time (st->st_mtime) > zp_entry_dos (e);
}

static int
zp_in_dates (unsigned dos)
{
    return (!zp.from || dos >= zp.from) && (!zp.before || dos < zp.before);
}

static unsigned
zp_read_date (const char *s, const char *option)
{
    unsigned y = 0, m = 0, d = 0;
    int end = 0;
    size_t n = strlen (s);
    if (n == 8 && strspn (s, "0123456789") == 8)
        sscanf (s, "%2u%2u%4u%n", &m, &d, &y, &end);
    else if (n == 10)
        sscanf (s, "%4u-%2u-%2u%n", &y, &m, &d, &end);
    if (!end || s[end] || m < 1 || m > 12 || d < 1 || d > 31 || y > 2107)
        zw_die (ZW_USAGE, 0, "invalid date entered for -%s option - use mmddyyyy or yyyy-mm-dd", option);
    if (y < 1980) return 1u << 21 | 1u << 16;
    return (y - 1980) << 25 | m << 21 | d << 16;
}

/* ---- Names ---- */

/* The name that PATH gets in the archive; a folder has its slash already. NULL: none is left. */
static char *
zp_name (const char *path)
{
    const char *p = path;
    if (p[0] == '/' && p[1] == '/') {
        /* As in Zip: //server/share/name */
        const char *q = strchr (p + 2, '/');
        q = q ? strchr (q + 1, '/') : NULL;
        if (q && q[1]) p = q + 1;
    }
    while (*p == '/') p++;
    while (p[0] == '.' && p[1] == '/')
        for (p += 2; *p == '/';) p++;
    if (zp.junk) {
        const char *slash = strrchr (p, '/');
        if (slash) p = slash + 1;
    }
    return *p ? zw_copy (p) : NULL;
}

/* The name for DOS: eight letters, a point and three, in capitals. */
static char *
zp_dos_name (const char *name)
{
    char *to = xmalloc (strlen (name) + 1), *q = to;
    for (const char *p = name; *p; p++) {
        int n = 0, room = 8, point = 0;
        for (; *p && *p != '/'; p++) {
            if (*p == '.') {
                if (!n && !point) continue;
                if (point) {
                    p += strcspn (p, "/");
                    break;
                }
                point = 1;
                room = 3;
                n = 0;
                *q++ = '.';
            } else if (!strchr (" :\"*+,;<=>?[]|", *p) && n < room) {
                *q++ = (char) toupper ((unsigned char) *p);
                n++;
            }
        }
        if (!*p) break;
        *q++ = '/';
    }
    *q = 0;
    return to;
}

static int
zp_no_compress (const char *name)
{
    size_t n = strlen (name);
    for (const char *s = zp.suffixes; *s;) {
        size_t here = strcspn (s, ":;,");
        if (here && here <= n && !memcmp (name + n - here, s, here)) return 1;
        s += here;
        s += *s != 0;
    }
    return 0;
}

/* ---- Finding the files ---- */

static void
zp_found (const char *path, const struct stat *st, int from_stdin)
{
    char *full = from_stdin ? zw_copy ("-") : zp_name (path);
    if (!full || (zp.junk && !from_stdin && S_ISDIR (st->st_mode))) return;
    if (zp.dos) {
        char *dos = zp_dos_name (full);
        free (full);
        full = dos;
    }
    int wanted = zp_wanted (full) && zp_in_dates (zp_dos_time (st->st_mtime));
    if (!wanted && zp.verbose)
        for (size_t i = 0; i < zp_old.n; i++)
            if (!strcmp (zp_old.members[i].e.name, full)) zw_say ("excluding %s\n", full);
    /* The archive itself does not go into it. */
    if (!wanted || (zp_old.there && !from_stdin && st->st_dev == zp_old.st.st_dev && st->st_ino == zp_old.st.st_ino)) {
        free (full);
        return;
    }
    if (!(zp_nfiles & 255)) zp_files = xrealloc (zp_files, (zp_nfiles + 256) * sizeof *zp_files);
    struct zp_file *f = &zp_files[zp_nfiles];
    memset (f, 0, sizeof *f);
    f->path = zw_copy (path);
    f->name = full;
    f->st = *st;
    f->from_stdin = from_stdin;
    f->order = zp_nfiles++;
    f->size = S_ISREG (st->st_mode) || S_ISLNK (st->st_mode) ? (uint64_t) st->st_size : 0;
}

/* Mark the entries that NAME fits, or with EXACT that have it. Were there any? */
static int
zp_mark (const char *word, int exact)
{
    int found = 0;
    char *name = zp_name (word);
    for (size_t i = 0; name && i < zp_old.n; i++) {
        struct zw_member *m = &zp_old.members[i];
        if (strcmp (name, m->e.name) && (exact || !zp_fits (name, m->e.name))) continue;
        found = 1;
        if (zp_wanted (m->e.name) && ((zp.mode != ZP_DELETE && zp.mode != ZP_COPY) || zp_in_dates (zp_entry_dos (&m->e))))
            m->marked = 1;
        if (zp.verbose && !exact) zw_say ("zip diagnostic: %scluding %s\n", m->marked ? "in" : "ex", m->e.name);
    }
    free (name);
    return found;
}

static void
zp_missing (const char *name, int error)
{
    zw_warn ("name not matched: %s", name);
    if (zp.must) zw_die (ZW_OPEN, error, "%s", name);
}

static void
zp_find (const char *path, int given)
{
    struct stat st;
    if (given && !strcmp (path, "-")) {
        if (fstat (STDIN_FILENO, &st) < 0) zw_die (ZW_OPEN, errno, "-");
        zp_found (path, &st, 1);
        return;
    }
    if ((zp.links ? lstat (path, &st) : stat (path, &st)) < 0) {
        int error = errno;
        if (!given || !zp_mark (path, 0)) zp_missing (path, error);
        return;
    }
    if (S_ISREG (st.st_mode) || S_ISLNK (st.st_mode))
        zp_found (path, &st, 0);
    else if (S_ISDIR (st.st_mode)) {
        size_t n = strlen (path);
        int here = !strcmp (path, ".");
        while (n > 1 && path[n - 1] == '/') n--;
        char *folder = here ? zw_copy ("") : zw_text ("%.*s%s", (int) n, path, path[n - 1] == '/' ? "" : "/");
        if (zp.folders && *folder) zp_found (folder, &st, 0);
        if (zp.recurse) {
            DIR *d = opendir (path);
            struct dirent *entry;
            if (!d) zw_warn ("could not open for reading: %s", path);
            while (d && (entry = readdir (d))) {
                if (!strcmp (entry->d_name, ".") || !strcmp (entry->d_name, "..")) continue;
                char *inner = zw_text ("%s%s", folder, entry->d_name);
                zp_find (inner, 0);
                free (inner);
            }
            if (d) closedir (d);
        }
        free (folder);
    } else if (S_ISFIFO (st.st_mode)) {
        if (zp.fifo) {
            zw_warn ("Reading FIFO (Named Pipe): %s", path);
            zp_found (path, &st, 0);
        } else
            zw_warn ("ignoring FIFO (Named Pipe) - use -FI to read: %s", path);
    } else
        zw_warn ("ignoring special file: %s", path);
}

static int
zp_by_name (const void *a, const void *b)
{
    const struct zp_file *x = *(struct zp_file *const *) a, *y = *(struct zp_file *const *) b;
    int by = strcmp (x->name, y->name);
    if (!by) by = strcmp (x->path, y->path);
    return by ? by : (x->order > y->order) - (x->order < y->order);
}

static struct zp_file **zp_sorted;
static size_t zp_nsorted;

/* Take out what was found twice; two files with one name are an error. */
static void
zp_sort (void)
{
    zp_sorted = xmalloc ((zp_nfiles + 1) * sizeof *zp_sorted);
    for (size_t i = 0; i < zp_nfiles; i++) zp_sorted[i] = &zp_files[i];
    if (zp_nfiles) qsort (zp_sorted, zp_nfiles, sizeof *zp_sorted, zp_by_name);
    zp_nsorted = 0;
    for (size_t i = 0; i < zp_nfiles; i++) {
        struct zp_file *f = zp_sorted[i], *last = zp_nsorted ? zp_sorted[zp_nsorted - 1] : NULL;
        if (last && !strcmp (last->name, f->name)) {
            if (strcmp (last->path, f->path)) {
                zw_warn ("  first full name: %s\n                      second full name: %s\n"
                         "                     name in zip file repeated: %s%s", last->path, f->path, f->name,
                         zp.junk ? "\n                     this may be a result of using -j" : "");
                zw_die (ZW_USAGE, 0, "cannot repeat names in zip file");
            }
            free (f->name);
            f->name = NULL;
            continue;
        }
        zp_sorted[zp_nsorted++] = f;
    }
}

static struct zp_file *
zp_look_up (const char *name)
{
    size_t low = 0, high = zp_nsorted;
    while (low < high) {
        size_t mid = (low + high) / 2;
        int by = strcmp (zp_sorted[mid]->name, name);
        if (!by) return zp_sorted[mid];
        if (by < 0) low = mid + 1;
        else high = mid;
    }
    return NULL;
}

/* ---- Messages about an entry ---- */

static char *
zp_short (uint64_t n)
{
    static char text[4][24];
    static int which;
    char *to = text[which++ & 3];
    const char *unit = "KMGTPE";
    double v = (double) n;
    if (n < 1000) {
        snprintf (to, 24, "%llu", (unsigned long long) n);
        return to;
    }
    for (v /= 1024; v >= 1000; v /= 1024) unit++;
    /* What is over is cut off. */
    if (v < 10) snprintf (to, 24, "%d.%d%c", (int) v, (int) (v * 10) % 10, *unit);
    else snprintf (to, 24, "%d%c", (int) v, *unit);
    return to;
}

/* What was saved, in percent of N. */
static int
zp_percent (uint64_t n, uint64_t packed)
{
    int64_t saved = (int64_t) (n - packed);
    if (!n) return 0;
    double all = 200.0 * (double) saved / (double) n;
    return (int) (((int64_t) all + 1) / 2);
}

static uint64_t zp_done_files, zp_done_size, zp_all_files, zp_all_size;
static uint64_t zp_units, zp_global_size;

static void
zp_announce (const char *what, const char *name, uint64_t size)
{
    if (zp.volumes) zw_say ("1>1: ");
    if (zp.counts) zw_say ("%3llu/%3llu ", (unsigned long long) zp_done_files, (unsigned long long) (zp_all_files - zp_done_files));
    if (zp.bytes) zw_say ("[%4s/%4s] ", zp_short (zp_done_size), zp_short (zp_all_size > zp_done_size ? zp_all_size - zp_done_size : 0));
    zw_say ("%8s: %s", what, name);
    if (zp.sizes) zw_say (" (%s)", zp_short (size));
    if (zp.all_dots && !zp_done_files) zw_say (" ");
    zp_done_files++;
    zp_done_size += size;
    zp_units = 0;
    if (!zw.quiet) fflush (zw.messages);
}

/* 32 KiB more are done; the first two count as one. */
static void
zp_dot (void)
{
    uint64_t every = (zp.dot - 1) / 32768, before = zp_global_size;
    if (!every) every = 1;
    if (zp.all_dots) {
        zp_global_size += 32768;
        if (before / zp.dot == zp_global_size / zp.dot) return;
        zw_say (".");
    } else if (zp.dots) {
        if (!zp_units++) zw_say (" ");
        if (!(zp_units % every)) zw_say (".");
    } else
        return;
    if (!zw.quiet) fflush (zw.messages);
}

/* ---- Packing ---- */

struct zp_sink { struct zip_keys *keys; uint64_t packed; };

static void
zp_put_data (struct zp_sink *s, const unsigned char *data, size_t n)
{
    static unsigned char hidden[1 << 16];
    s->packed += n;
    if (!s->keys) {
        zw_put (&zp_new, data, n);
        return;
    }
    while (n) {
        size_t here = n < sizeof hidden ? n : sizeof hidden;
        for (size_t i = 0; i < here; i++) {
            hidden[i] = data[i] ^ zip_keys_byte (s->keys);
            zip_keys_add (s->keys, data[i]);
        }
        zw_put (&zp_new, hidden, here);
        data += here;
        n -= here;
    }
}

/* The file that is read, with its lines changed for -l and -ll. */
struct zp_reader {
    int fd, lines, held, error;
    uint64_t size;
    uint32_t crc;
    const unsigned char *seen;          /* read already to see what it is */
    size_t n_seen;
};

static size_t
zp_read_raw (struct zp_reader *r, unsigned char *to, size_t n)
{
    size_t done = r->n_seen < n ? r->n_seen : n;
    if (done) {
        memcpy (to, r->seen, done);
        r->seen += done;
        r->n_seen -= done;
    }
    while (done < n) {
        ssize_t got = read (r->fd, to + done, n - done);
        if (got < 0 && errno == EINTR && !bos_stopped ()) continue;
        if (got < 0) r->error = errno;
        if (got <= 0) break;
        done += (size_t) got;
    }
    return done;
}

/* Text has no strange control characters, and something that can be read. */
static int
zp_is_text (const unsigned char *p, size_t n)
{
    int good = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = p[i];
        if (c <= 6 || (c >= 14 && c <= 25) || (c >= 28 && c <= 31)) return 0;
        if (c == 9 || c == 10 || c == 13 || c >= 32) good = 1;
    }
    return good;
}

/* Up to N (at least 4) bytes of what goes into the archive. */
static size_t
zp_read (struct zp_reader *r, unsigned char *to, size_t n)
{
    static unsigned char raw[1 << 15];
    size_t done = 0;
    if (!r->lines)
        done = zp_read_raw (r, to, n);
    else
        while (n - done >= 4) {
            size_t want = r->lines == 1 ? (n - done) / 2 : n - done - 1;
            if (want > sizeof raw) want = sizeof raw;
            size_t got = zp_read_raw (r, raw, want);
            for (size_t i = 0; i < got; i++) {
                unsigned char c = raw[i];
                if (r->lines == 1) {
                    if (c == '\n') to[done++] = '\r';
                    to[done++] = c;
                    continue;
                }
                /* A CR waits for what follows it, a ^Z for the end. */
                if (r->held && !(r->held == '\r' && c == '\n')) to[done++] = (unsigned char) r->held;
                r->held = c == '\r' || c == 26 ? c : 0;
                if (!r->held) to[done++] = c;
            }
            if (got < want) {
                if (r->held == '\r') to[done++] = '\r';
                r->held = 0;
                break;
            }
        }
    r->size += done;
    r->crc = (uint32_t) crc32 (r->crc, to, (uInt) done);
    return done;
}

/* The fields for the owner and the exact times of F. */
static size_t
zp_more (unsigned char *to, const struct stat *st, int local)
{
    unsigned char *p = to;
    if (!zp.keep_more) return 0;
    if (st->st_mtime >= INT32_MIN && st->st_mtime <= INT32_MAX) {
        int seen = local && st->st_atime >= INT32_MIN && st->st_atime <= INT32_MAX;
        p = zw_put_16 (zw_put_16 (p, 0x5455), seen ? 9 : 5);
        *p++ = seen || !local ? 3 : 1;
        p = zw_put_32 (p, (uint32_t) st->st_mtime);
        if (seen) p = zw_put_32 (p, (uint32_t) st->st_atime);
    }
    p = zw_put_16 (zw_put_16 (p, 0x7875), 11);
    *p++ = 1;
    *p++ = 4;
    p = zw_put_32 (p, st->st_uid);
    *p++ = 4;
    p = zw_put_32 (p, st->st_gid);
    return (size_t) (p - to);
}

static z_stream zp_deflate;
static int zp_deflate_ready;

static void
zp_deflate_start (void)
{
    if (zp_deflate_ready) {
        deflateReset (&zp_deflate);
        /* zlib keeps what it thought of the last file. */
        zp_deflate.data_type = Z_UNKNOWN;
        return;
    }
    if (deflateInit2 (&zp_deflate, zp.level, Z_DEFLATED, -15, 9, Z_DEFAULT_STRATEGY) != Z_OK) zw_die (ZW_TEMP, ENOMEM, "deflate");
    zp_deflate_ready = 1;
}

/* Pack what R gives, FIRST with its N bytes before that. */
static void
zp_pack (struct zp_reader *r, struct zp_sink *sink, unsigned method, unsigned char *first, size_t n, int ended, int tried, int *text)
{
    static unsigned char out[1 << 16];
    uint64_t dotted = 0;
    bz_stream b = { 0 };
    if (method == 8)
        zp_deflate_start ();
    else if (method == 12 && BZ2_bzCompressInit (&b, zp.level ? zp.level : 9, 0, 0) != BZ_OK)
        zw_die (ZW_TEMP, ENOMEM, "bzip2");
    /* What is only stored was not looked at before. */
    if (method == 0 && r->fd >= 0 && zp.dots && !zp.all_dots && n && !tried) {
        zw_say (" ");
        zp_units++;
    }
    for (;;) {
        for (uint64_t seen = r->size; seen >= dotted + (dotted ? 32768 : 65535); dotted += dotted ? 32768 : 65536) zp_dot ();
        if (method == 0)
            zp_put_data (sink, first, n);
        else if (method == 8) {
            zp_deflate.next_in = first;
            zp_deflate.avail_in = (uInt) n;
            do {
                zp_deflate.next_out = out;
                zp_deflate.avail_out = sizeof out;
                deflate (&zp_deflate, ended ? Z_FINISH : Z_NO_FLUSH);
                zp_put_data (sink, out, sizeof out - zp_deflate.avail_out);
            } while (!zp_deflate.avail_out);
        } else {
            b.next_in = (char *) first;
            b.avail_in = (unsigned) n;
            int rc;
            do {
                b.next_out = (char *) out;
                b.avail_out = sizeof out;
                rc = ended ? BZ2_bzCompress (&b, BZ_FINISH) : b.avail_in ? BZ2_bzCompress (&b, BZ_RUN) : BZ_RUN_OK;
                zp_put_data (sink, out, sizeof out - b.avail_out);
            } while (ended ? rc != BZ_STREAM_END : b.avail_in != 0);
        }
        if (ended) break;
        n = zp_read (r, first, 32768);
        ended = n < 32768 - 3;
    }
    if (method == 8) *text = zp_deflate.data_type == Z_TEXT;
    if (method == 12) BZ2_bzCompressEnd (&b);
}

/* The entries whose comments -c asks for. */
static uint64_t *zp_asked;
static size_t zp_nasked;

static void
zp_ask_later (void)
{
    if (!(zp_nasked & 255)) zp_asked = xrealloc (zp_asked, (zp_nasked + 256) * sizeof *zp_asked);
    zp_asked[zp_nasked++] = zp_new.entries - 1;
}

/* Put F into the new archive; what the messages say about it is WHAT. 0, or -1 when it cannot be read. */
static int
zp_put_file (struct zp_file *f, const char *what, struct zip_entry *e)
{
    static unsigned char first[32768], seen[16384], try[40000];
    unsigned char more[64];
    struct zp_reader r = { .fd = -1, .lines = zp.lines };
    struct zp_sink sink = { 0 };
    struct zip_keys keys;
    int folder = S_ISDIR (f->st.st_mode), link = S_ISLNK (f->st.st_mode) && !f->from_stdin, text = 0, ended = 1;
    size_t n = 0, n_more, ready = 0;
    unsigned dos = zp_dos_time (f->st.st_mtime);
    uint64_t at;

    zp_announce (what, f->name, f->size);
    if (link) {
        ssize_t got = readlink (f->path, (char *) first, sizeof first);
        if (got < 0) r.error = errno;
        else n = (size_t) got;
        r.size = n;
        r.crc = (uint32_t) crc32 (0, first, (uInt) n);
    } else if (!folder) {
        r.fd = f->from_stdin ? STDIN_FILENO : open (f->path, O_RDONLY | O_NOCTTY | O_CLOEXEC);
        if (r.fd < 0) r.error = errno;
        else {
            /* It can have grown since it was found. */
            struct stat now;
            if (S_ISREG (f->st.st_mode) && !fstat (r.fd, &now)) f->st.st_size = now.st_size;
            if (r.lines) {
                /* Only texts have lines. */
                n = zp_read_raw (&r, first, sizeof seen);
                if (!zp_is_text (first, n) && n) {
                    if (zp.method && !zp_no_compress (f->name)) zw_warn ("has binary so -%s ignored", r.lines == 1 ? "l" : "ll");
                    r.lines = 0;
                }
                memcpy (seen, first, n);
                r.seen = seen;
                r.n_seen = n;
            }
            n = zp_read (&r, first, sizeof first);
            ended = n < sizeof first - (r.lines ? 3 : 0);
        }
    }
    if (r.error) {
        zw_warn ("could not open for reading: %s", f->name);
        if (zp.must) zw_die (ZW_OPEN, r.error, "was zipping %s", f->path);
        fflush (zw.messages);
        fprintf (stderr, "zip warning: %s\n", strerror (r.error));
        if (r.fd > 0) close (r.fd);
        zp_unread++;
        zp_unread_size += f->size;
        return -1;
    }

    memset (e, 0, sizeof *e);
    e->name = zw_copy (f->name);
    e->name_size = strlen (f->name);
    e->comment = zw_copy ("");
    e->made_version = zp.dos ? 20 : 30;
    e->made_host = zp.dos ? 0 : 3;
    e->attributes = zp.dos ? 0 : (uint32_t) f->st.st_mode << 16;
    if (folder) e->attributes |= 0x10;
    e->time = dos & 0xffff;
    e->date = dos >> 16;
    e->method = folder || link || !zp.level || zp_no_compress (f->name) ? 0 : (unsigned) zp.method;
    if (ended && !n) e->method = 0;
    int tried = e->method == 8;
    if (zp.method == 8 && !folder && !link && !zp_new.stream && (n || !ended)) e->flags = zp.level == 1 || zp.level == 2 ? 4 : zp.level >= 8 ? 2 : 0;
    if (ended && e->method && !zp_new.stream) {
        /* A small file stays as it is when packing does not make it smaller. */
        if (e->method == 8 && n < 32768) {
            zp_deflate_start ();
            zp_deflate.next_in = first;
            zp_deflate.avail_in = (uInt) n;
            zp_deflate.next_out = try;
            zp_deflate.avail_out = sizeof try;
            deflate (&zp_deflate, Z_FINISH);
            text = zp_deflate.data_type == Z_TEXT;
            ready = sizeof try - zp_deflate.avail_out;
            if (ready >= n) e->method = 0;
        } else if (e->method == 12 && n <= 16384) {
            unsigned size = sizeof try;
            if (BZ2_bzBuffToBuffCompress ((char *) try, &size, (char *) first, (unsigned) n, zp.level, 0, 0) != BZ_OK || size >= n) e->method = 0;
        }
    }
    int secret = zp.password && !folder;
    int known = !f->from_stdin || S_ISREG (f->st.st_mode);
    uint64_t size = ended ? r.size : known ? (uint64_t) f->st.st_size : 0;
    int big = !folder && (zp.big > 0 || (zp.big && (f->from_stdin || size > 0xff000000)));
    if (zp.big == 0 && size > 0xffffffff) zw_die (ZW_TOO_BIG, 0, "%s", f->path);
    e->need_version = e->method == 12 ? 46 : big ? 45 : e->method == 8 ? 20 : 10;
    if (secret) e->flags |= ZIP_FLAG_SECRET | ZIP_FLAG_LATER;
    if (zp_new.stream && !folder) e->flags |= ZIP_FLAG_LATER;

    n_more = f->from_stdin ? 0 : zp_more (more, &f->st, 1);
    /* What is known before the data goes into the header at once. */
    e->size = zp.lines || (f->from_stdin && !known) ? 0 : size;
    if (e->method == 0 && !zp.lines && known) e->packed = e->size + (secret ? 12 : 0);
    if (zp_new.stream && secret) e->crc = (uint32_t) e->time << 16;
    at = zw_put_local (&zp_new, e, more, n_more, big, 0, 0);
    e->crc = r.crc;
    if (secret) {
        unsigned char head[12];
        if (getrandom (head, sizeof head, 0) != sizeof head) zw_die (ZW_TEMP, errno, "random numbers");
        head[11] = (unsigned char) (e->time >> 8);
        zip_keys_start (&keys, zp.password);
        sink.keys = &keys;
        zp_put_data (&sink, head, sizeof head);
    }
    if (ready && e->method == 8)
        zp_put_data (&sink, try, ready);
    else if (!folder) {
        int found = text;
        zp_pack (&r, &sink, e->method, first, n, ended, tried, &found);
        if (e->method == 8) text = found;
    }
    e->crc = r.crc;
    e->size = r.size;
    e->packed = sink.packed;
    if (!big && (e->size > 0xffffffff || e->packed > 0xffffffff)) zw_die (ZW_TOO_BIG, 0, "%s", f->path);
    if (e->flags & ZIP_FLAG_LATER) zw_put_later (&zp_new, e, big);
    if (!zp_new.stream && !folder) zw_put_local (&zp_new, e, more, n_more, big, 1, at);
    e->inside = tried && text;
    if (big && !zp_new.stream) {
        zp_new.big = 1;
        if (zp.big > 0) zp_new.hide_offset = 1;
    }

    if (r.error) {
        zw_warn ("could not read all of: %s", f->path);
        if (zp.must) zw_die (ZW_READ, r.error, "was zipping %s", f->path);
    } else if (r.fd > 0 && !zp.lines && known && S_ISREG (f->st.st_mode) && r.size != (uint64_t) f->st.st_size && !f->from_stdin)
        zw_warn ("file size changed while zipping %s", f->path);
    if (r.fd > 0) close (r.fd);
    uint64_t packed = e->packed - (secret ? 12 : 0);
    if (zp.verbose) zw_say ("\t(in=%llu) (out=%llu)", (unsigned long long) e->size, (unsigned long long) packed);
    zw_say (" (%s %d%%)\n", e->method == 8 ? "deflated" : e->method == 12 ? "bzipped" : "stored",
            e->method ? zp_percent (e->size, packed) : 0);
    if (zw.log && !zw.log_all) fflush (zw.log);
    zp_read_files++;
    zp_read_size += e->size;
    e->more = xmalloc (sizeof more);
    e->more_size = f->from_stdin ? 0 : zp_more (e->more, &f->st, 0);
    zw_list (&zp_new, e, at, big && zp.big > 0);
    if (zp.comments) zp_ask_later ();
    return 0;
}

/* A line from standard input without its end; NULL: there is none. */
static char *
zp_line (void)
{
    char *line = NULL;
    size_t room = 0;
    ssize_t got;
    fflush (zw.messages);
    do {
        clearerr (stdin);
        got = getline (&line, &room, stdin);
    } while (got < 0 && errno == EINTR && !bos_stopped () && !feof (stdin));
    if (got < 0) {
        free (line);
        return NULL;
    }
    if (got && line[got - 1] == '\n') line[got - 1] = 0;
    return line;
}

/* A line of a comment, of which 256 bytes at most are read at a time. ENDED: a line feed came. */
static char *
zp_piece (int *ended)
{
    enum { PIECE = 256 };
    char *line = xmalloc (PIECE + 1);
    size_t n = 0;
    int c = 0;
    fflush (zw.messages);
    clearerr (stdin);
    while (n < PIECE && (c = getc (stdin)) != EOF && c != '\n') line[n++] = (char) c;
    line[n] = 0;
    *ended = c == '\n';
    if (n || *ended) return line;
    free (line);
    return NULL;
}

/* Ask for the comments of the new entries and put them into the directory. */
static void
zp_ask_comments (void)
{
    unsigned char *old = zp_new.directory;
    size_t size = zp_new.size, asked = 0;
    uint64_t which = 0;
    if (!zp_nasked) return;
    zp_new.directory = NULL;
    zp_new.size = zp_new.room = 0;
    for (size_t i = 0; i < size; which++) {
        size_t n = zip_32 (old + i), more = 0;
        unsigned char *h = old + i + 4;
        char *line = NULL;
        if (asked < zp_nasked && zp_asked[asked] == which) {
            size_t name = zip_16 (h + 28);
            asked++;
            zw_say ("Enter comment for %.*s:\n", (int) name, (char *) h + ZIP_CENTRAL_SIZE);
            int ended;
            line = zp_piece (&ended);
            if (line) {
                more = strlen (line);
                n -= zip_16 (h + 32);
                zw_put_16 (h + 32, (unsigned) more);
            }
        }
        if (zp_new.room - zp_new.size < n + more + 4)
            zp_new.directory = xrealloc (zp_new.directory, zp_new.room = 2 * zp_new.room + n + more + 4096);
        unsigned char *p = zw_put_32 (zp_new.directory + zp_new.size, n + more);
        p = mempcpy (p, h, n);
        if (more) memcpy (p, line, more);
        zp_new.size += n + more + 4;
        i += 4 + zip_32 (old + i);
        free (line);
    }
    free (old);
}

/* -z: the lines up to one with a point only. */
static void
zp_ask_comment (void)
{
    char *all = zw_copy (""), *line;
    size_t n = 0;
    int ended;
    if (zp_old.end.comment_size) zw_say ("current zip file comment is:\n%s\n", (char *) zp_old.end.comment);
    zw_say ("enter new zip file comment (end with .):\n");
    while ((line = zp_piece (&ended)) && !(ended && !strcmp (line, "."))) {
        size_t here = strlen (line);
        all = xrealloc (all, n + here + 3);
        if (n || !here) n = (size_t) (stpcpy (all + n, "\r\n") - all);
        memcpy (all + n, line, here + 1);
        n += here;
        free (line);
    }
    free (line);
    if (n > 65535) n = 65535;
    free (zp_old.end.comment);
    zp_old.end.comment = (unsigned char *) all;
    zp_old.end.comment_size = n;
}

/* ---- The test of a finished archive ---- */

struct zp_check { uint32_t crc; uint64_t size; };

static int
zp_check_sink (void *arg, const unsigned char *data, size_t n)
{
    struct zp_check *c = arg;
    c->crc = (uint32_t) crc32 (c->crc, data, (uInt) n);
    c->size += n;
    return 0;
}

/* Are all entries of the file PATH whole? */
static int
zp_whole (const char *path)
{
    static struct zw_archive a;
    static struct zip_source source;
    char asked[256];
    const char *password = zp.password;
    if (zw_open (&a, path) < 0 || zip_find_end (&a.file, &a.end)) return 0;
    zw_read_directory (&a, 0);
    if (!a.n) {
        zw_say ("warning [%s]:  zipfile is empty\n", path);
        return 0;
    }
    int listing = zp.verbose && !zw.quiet;
    if (listing) printf ("Archive:  %s\n", path);
    for (size_t i = 0; i < a.n; i++) {
        struct zip_entry *e = &a.members[i].e, local;
        struct zp_check check = { 0 };
        struct zip_keys keys;
        uint64_t at = zw_local (&a.file, a.members[i].at, &local);
        if (!at) return 0;
        zip_entry_free (&local);
        zip_source_start (&source, &a.file, at, e->packed);
        if (!zip_method_known (e->method)) return 0;
        if (e->flags & ZIP_FLAG_SECRET) {
            unsigned char head[12];
            int tries = 0;
            if (e->packed < 12 || zip_read (&a.file, at, head, 12) != 12) return 0;
            while (!password || !zip_password_fits (e, head, password, &keys)) {
                char *question = zw_text ("[%s] %s password: ", path, e->name);
                if (tries++ == 3 || zip_ask_password (question, asked, sizeof asked) < 0) return 0;
                free (question);
                password = asked;
            }
            source.at += 12;
            source.left -= 12;
            source.keys = &keys;
        }
        if (zip_unpack (&source, e, zp_check_sink, &check) != ZIP_FINE || check.crc != e->crc || check.size != e->size) {
            if (listing) printf ("    testing: %-22s   damaged\n", e->name);
            return 0;
        }
        if (listing) printf ("    testing: %-22s   OK\n", e->name);
    }
    if (listing) printf ("No errors detected in compressed data of %s.\n", path);
    close (a.file.fd);
    return 1;
}

/* Run the words of -TT with a shell. */
static int
zp_run_test (const char *path)
{
    char *mark = strstr (zp.test_command, "{}"), *command;
    int status = 0;
    if (mark)
        command = zw_text ("%.*s%s%s", (int) (mark - zp.test_command), zp.test_command, path, mark + 2);
    else
        command = zw_text ("%s %s", zp.test_command, path);
    fflush (stdout);
    maybe_make_export_env ();
    pid_t pid = fork ();
    if (!pid) {
        char *words[] = { "bash", "--noprofile", "--norc", "-c", command, NULL };
        signal (SIGINT, SIG_DFL);
        signal (SIGTERM, SIG_DFL);
        signal (SIGHUP, SIG_DFL);
        execve ("/proc/self/exe", words, export_env);
        _exit (127);
    }
    free (command);
    while (pid > 0 && waitpid (pid, &status, 0) < 0)
        if (errno != EINTR || bos_stopped ()) return 0;
    return pid > 0 && !status;
}

static void
zp_test (const char *path)
{
    int fine = zp.test_command ? zp_run_test (path) : zp_whole (path);
    zw_say ("test of %s %s\n", zp.archive, fine ? "OK" : "FAILED");
    if (!fine) zw_die (ZW_TEST, 0, "original files unmodified");
}

/* ---- Damaged archives ---- */

/* The end of the data of an entry whose local header does not have its size; 0: not found. */
static uint64_t
zp_find_size (struct zip_file *f, uint64_t at, struct zip_entry *e, int big)
{
    unsigned char h[24];
    if (!(e->flags & ZIP_FLAG_SECRET) && e->method && zip_method_known (e->method)) {
        static struct zip_source source;
        struct zp_check check = { 0 };
        zip_source_start (&source, f, at, f->size - at);
        if (zip_unpack (&source, e, zp_check_sink, &check) != ZIP_FINE) return 0;
        e->crc = check.crc;
        e->size = check.size;
        e->packed = source.at - source.held - at;
        return at + e->packed;
    }
    uint32_t kind;
    for (uint64_t next = at; (next = zw_next_record (f, next, &kind)) != UINT64_MAX; next += 4) {
        size_t n = big ? 24 : 16;
        if (kind != 0x08074b50 || zip_read (f, next, h, n) != n) continue;
        e->packed = big ? zip_64 (h + 8) : zip_32 (h + 8);
        if (e->packed != next - at) continue;
        e->crc = zip_32 (h + 4);
        e->size = big ? zip_64 (h + 16) : zip_32 (h + 12);
        return next;
    }
    return 0;
}

/* -FF: look for the entries themselves. */
static void
zp_salvage (struct zw_archive *a)
{
    uint64_t at = 0;
    uint32_t kind = 0;
    size_t room = 0;
    int central = 0;
    unsigned disk = 0;
    zw_say ("Fix archive (-FF) - salvage what can\n");
    if (zip_find_end (&a->file, &a->end)) {
        char *line;
        int bytes = zw_short_end (&a->file);
        if (bytes >= 0) zw_warn ("End record (EOCDR) only %d bytes - assume truncated", bytes);
        else zw_warn ("Missing end (EOCDR) signature - either this archive\n"
                 "                     is not readable or the end is damaged");
        zw_say ("Is this a single-disk archive?  (y/n): ");
        line = zp_line ();
        if (line && (*line == 'n' || *line == 'N')) zw_die (ZW_FORMAT, 0, "cannot repair a split archive: %s", a->path);
        free (line);
        zw_say ("  Assuming single-disk archive\n");
        a->end.comment = (unsigned char *) zw_copy ("");
        a->end.comment_size = 0;
    } else if (a->end.disk) {
        zw_open_parts (a);
        zw_say (" Found end record (EOCDR) - says expect %u splits\n", a->file.n_parts);
    } else {
        zw_say (" Found end record (EOCDR) - says expect single disk archive\n");
    }
    zw_say ("Scanning for entries...\n");
    while ((at = zw_next_record (&a->file, at, &kind)) != UINT64_MAX) {
        while (disk + 1 < a->file.n_parts && at >= a->file.parts[disk + 1].start) disk++;
        unsigned long long offset = at - zw_from_disk (a, disk, 0);
        if (kind == ZIP_LOCAL) {
            struct zip_entry e;
            const unsigned char *p;
            size_t n;
            uint64_t data = zw_local (&a->file, at, &e), end = 0;
            if (!data) {
                if (a->file.size - at < ZIP_LOCAL_SIZE) zw_warn ("reading local entry: Invalid argument");
                at += 4;
                continue;
            }
            p = zip_field (e.more, e.more_size, 1, &n);
            if (p && n >= 16) {
                if (e.size == 0xffffffff) e.size = zip_64 (p);
                if (e.packed == 0xffffffff) e.packed = zip_64 (p + 8);
            }
            if (e.flags & ZIP_FLAG_LATER && !e.packed)
                end = zp_find_size (&a->file, data, &e, p != NULL);
            else if (e.packed <= a->file.size - data)
                end = data + e.packed;
            if (!end || !e.name_size) {
                zw_warn ("bad - skipping: %s", e.name);
                zip_entry_free (&e);
                at += 4;
                continue;
            }
            if (zp.verbose) zw_say (" Local (%2u %6llu):", disk + 1, offset);
            zw_say (" copying: %s%s  (%llu bytes)\n", e.name, zp.verbose ? " " : "", (unsigned long long) e.packed);
            if (a->n == room) a->members = xrealloc (a->members, (room = room ? 2 * room : 64) * sizeof *a->members);
            struct zw_member *m = &a->members[a->n++];
            memset (m, 0, sizeof *m);
            e.comment = zw_copy ("");
            m->e = e;
            m->at = at;
            at = end;
        } else if (kind == ZIP_CENTRAL) {
            struct zip_entry e;
            size_t i;
            if (!central++) zw_say ("Central Directory found...\n");
            uint64_t start = at;
            if (zip_next_entry (&a->file, &at, &e)) {
                if (a->file.size - start < ZIP_CENTRAL_SIZE) {
                    zw_warn ("reading central directory: Invalid argument");
                    zw_warn ("bad archive - error reading central directory");
                } else zw_warn ("error reading entry:  Invalid argument");
                zw_warn ("skipping this entry...");
                at = start + 4;
                continue;
            }
            for (i = 0; i < a->n && (a->members[i].marked || strcmp (a->members[i].e.name, e.name)); i++) ;
            if (i == a->n) {
                zw_say ("no local entry: %s\n", e.name);
                zip_entry_free (&e);
                continue;
            }
            if (zp.verbose) zw_say (" Cen   (%2u %6llu): updating: %s\n", disk + 1, offset, e.name);
            if (zp.verbose && e.need_version > 30)
                zw_warn ("needs unzip %u.%u on system type %u: %s", e.need_version / 10, e.need_version % 10, e.need_host, e.name);
            /* The directory knows more, but the sizes are those that were found. */
            struct zip_entry *old = &a->members[i].e;
            a->members[i].marked = 1;
            e.size = old->size;
            e.packed = old->packed;
            e.crc = old->crc;
            e.flags = old->flags;
            e.method = old->method;
            zip_entry_free (old);
            *old = e;
        } else {
            if (kind == ZIP_END64) zw_say ("Zip64 EOCDR found (%2u %6llu)...\n", disk + 1, offset);
            if (kind == ZIP_WHERE64) zw_say ("Zip64 EOCDL found (%2u %6llu)...\n", disk + 1, offset);
            if (kind == ZIP_END) zw_say ("EOCDR found (%2u %6llu)...\n", disk + 1, offset);
            if (!at && kind == 0x08074b50 && a->file.n_parts)
                zw_say ("  Found spanning marker - expected as this is split (multi-disk) archive...\n");
            at += 4;
        }
    }
    for (size_t i = 0; i < a->n; i++) a->members[i].marked = 0;
}

/* -F and -A: the directory is there, but its offsets can be wrong. */
static void
zp_repair (struct zw_archive *a)
{
    if (zip_find_end (&a->file, &a->end)) {
        if (zw_short_end (&a->file) >= 0) zw_die (ZW_EOF, 0, "%s", a->path);
        if (!zp.fix) zw_not_an_archive (a->path);
        zw_warn ("bad archive - missing end signature");
        zw_warn ("(If downloaded, was binary mode used?  If not, the");
        zw_warn (" archive may be scrambled and not recoverable)");
        zw_warn ("Can't use -F to fix (try -FF)");
        zw_die (ZW_FORMAT, 0, "%s", a->path);
    }
    if (a->end.disk) {
        zw_open_parts (a);
        a->end.extra = 0;
    } else if (zp.fix && a->end.at >= a->end.size && a->end.at - a->end.size < 76) {
        /* The reference repair scan seeks back an extra Zip64 end
           record and locator before the directory, even on small files. */
        zw_warn ("could not seek back to start of central directory: Invalid argument");
        zw_warn ("(try -FF)");
        zw_die (ZW_FORMAT, 0, "%s", a->path);
    } else if (a->end.extra)
        zw_say ("Zip entry offsets appear off by %lld bytes - correcting...\n", (long long) a->end.extra);
    else
        zw_say ("Zip entry offsets do not need adjusting\n");
    zw_read_directory (a, a->end.extra);
}

/* ---- The words of the command ---- */

static void
zp_help (int more)
{
    puts ("Usage: zip [-options] [-b path] [-t mmddyyyy] [-n suffixes] [zipfile list] [-xi list]\n\n"
          "Put the files of LIST into the archive ZIPFILE, which gets the ending .zip when it\n"
          "has none. \"-\" in LIST is standard input, and as ZIPFILE standard output.\n\n"
          "  -r  also what is in folders        -R  files from here down that patterns fit\n"
          "  -u  new files and newer ones       -f  only newer ones of files that are there\n"
          "  -d  take entries out               -m  delete the files afterwards\n"
          "  -FS make the archive the same as the files\n"
          "  -i  only what the patterns fit     -x  leave out what the patterns fit\n"
          "  -@  names from standard input      -j  names without folders\n"
          "  -D  no entries for folders         -y  keep symbolic links as links\n"
          "  -0  only store                     -1 to -9  compress faster, or better\n"
          "  -n  endings not to compress        -Z  method: store, deflate or bzip2\n"
          "  -e  encrypt, ask for a password    -P  encrypt with this password\n"
          "  -c  comments for the files         -z  a comment for the archive\n"
          "  -l  ends of lines to CR LF, -ll to LF\n"
          "  -o  the archive gets the time of its newest entry\n"
          "  -X  no owners and exact times      -T  test the archive\n"
          "  -F  repair, -FF for more damage    -A  correct offsets, -J  remove what is in front\n"
          "  -s  split into files of this size  -O  write another archive\n"
          "  -q  fewer messages                 -v  more messages\n"
          "  -h2 more help                      -so all options");
    if (more)
        puts ("\nLetters can be joined, and options can come anywhere before \"--\". A value follows\n"
              "its letter at once, after \"=\" or as the next word. The lists of -i and -x end at\n"
              "the next option or at \"@\"; \"@file\" reads the patterns from a file.\n\n"
              "In patterns * is any text, also with slashes (not with -ws, where ** is that), and\n"
              "? any character, and there are [lists]. A pattern has to fit the whole name; for -R only\n"
              "as many of its last parts as the pattern has.\n\n"
              "zip archive --out new        copies the archive, as to join a split one\n"
              "zip -U archive list --out new    copies some of its entries\n"
              "zip -DF archive -r . --out new   what changed since then\n"
              "zip -sf archive              lists what is in the archive, or what would be done\n\n"
              "The variables ZIPOPT and ZIP can hold options that always apply.");
    zw_leave (0);
}

static void
zp_show_options (void)
{
    puts ("available options:\n"
          " sh  long               val  neg description                   \n"
          " --  ----               ---  --- -----------                   ");
    for (size_t i = 0; i < ZP_OPTIONS; i++) {
        const struct zp_option *o = &zp_options[i];
        printf (" %-2s  %-18s %-4s %-3s %-30s\n", o->letters, o->name, o->value == 'r' ? "req" : o->value ? "list" : "",
                o->negatable ? "neg" : "", o->text);
    }
    zw_leave (0);
}

/* A number of bytes with a letter for its unit; MB when there is none. */
static uint64_t
zp_read_size_word (const char *s, const char *what)
{
    char *end;
    unsigned long long n;
    int shift = 20;
    if (!isdigit ((unsigned char) *s)) {
        zw_warn ("Unable to read number (must start with digit): %s", s);
        if (!strcmp (what, "dot")) zw_die (ZW_USAGE, 0, "option -ds (--dot-size) has bad size:  '%s'", s);
        zw_die (ZW_USAGE, 0, "bad %s size:  '%s'", what, s);
    }
    errno = 0;
    n = strtoull (s, &end, 10);
    if (*end) {
        const char *units = "kKmMgGtT", *u = strchr (units, *end);
        if (!u || (end[1] && !(end[1] == 'b' || end[1] == 'B'))) zw_die (ZW_USAGE, 0, "bad %s size:  '%s'", what, s);
        shift = 10 * ((int) (u - units) / 2 + 1);
    }
    if (errno || n > (UINT64_MAX >> 1 >> shift)) zw_die (ZW_USAGE, 0, "bad %s size:  '%s'", what, s);
    return (uint64_t) n << shift;
}

/* A pattern, or the lines of a file of them after "@". */
static void
zp_add_pattern (struct zp_list *l, const char *word, char letter)
{
    if (word[0] != '@' || !word[1]) {
        zp_add (l, word);
        return;
    }
    FILE *f = fopen (word + 1, "r");
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    if (!f) zw_die (ZW_OPEN, errno, "%c pattern file '%s'", letter, word);
    while ((n = getline (&line, &room, f)) > 0) {
        while (n && isspace ((unsigned char) line[n - 1])) line[--n] = 0;
        if (n) zp_add (l, line);
    }
    free (line);
    fclose (f);
}

static void
zp_method (const char *value)
{
    static const struct { const char *name; int method; } known[] = { { "store", 0 }, { "deflate", 8 }, { "bzip2", 12 } };
    for (size_t i = 0; i < 3; i++)
        if (*value && !strncasecmp (value, known[i].name, strlen (value))) {
            zp.method = known[i].method;
            return;
        }
    zw_warn ("valid compression methods are:  store, deflate, bzip2");
    zw_warn ("unknown compression method found:  %s", value);
    zw_die (ZW_USAGE, 0, "Option -Z (--compression-method):  unknown method");
}

static void
zp_action (int mode)
{
    if (zp.mode != ZP_ADD) zw_die (ZW_USAGE, 0, "specify just one action");
    zp.mode = mode;
}

/* One option. OFF: it had a "-" behind it. */
static void
zp_option (const struct zp_option *o, const char *value, int off)
{
    const char *l = o->letters;
    char two = *l ? l[1] : 0;
    if (!*l) {
        zp.version = 1;
        return;
    }
    if (isdigit ((unsigned char) *l)) {
        zp.level = *l - '0';
        if (!zp.level) zp.method = 0;
        return;
    }
    if (two && value == NULL && l[0] == 'd') {
        switch (two) {
            case 'b': zp.bytes = !off; break;
            case 'c': zp.counts = !off; break;
            case 'd': zp.dots = !off; break;
            case 'g': zp.all_dots = !off; break;
            case 'u': zp.sizes = !off; break;
            case 'v': zp.volumes = !off; break;
        }
        return;
    }
    switch (two ? l[0] << 8 | two : l[0]) {
        case 'A': zp.adjust = 1; break;
        case 'b': zp.temp = value; break;
        case 'c': zp.comments = 1; break;
        case 'd': zp_action (ZP_DELETE); break;
        case 'd' << 8 | 's':
            zp.dot = zp_read_size_word (value, "dot");
            if (zp.dot && zp.dot < 32768) zw_die (ZW_USAGE, 0, "dot size must be at least 32 KB:  '%s'", value);
            zp.dots = zp.dot != 0;
            break;
        case 'D': zp.folders = 0; break;
        case 'D' << 8 | 'F': zp.difference = 1; break;
        case 'e': zp.encrypt = 1; break;
        case 'F': zp.fix = 1; break;
        case 'F' << 8 | 'F': zp.fix = 2; break;
        case 'F' << 8 | 'I': zp.fifo = !off; break;
        case 'F' << 8 | 'S': zp.sync = 1; break;
        case 'f': zp_action (ZP_FRESHEN); break;
        case 'f' << 8 | 'd': zp.later = 1; break;
        case 'f' << 8 | 'z': zp.big = !off; break;
        case 'h' << 8 | '2': zp.help = 2; break;
        case 'h': case 'H': case '?': if (!zp.help) zp.help = 1; break;
        case 'j': zp.junk = 1; break;
        case 'p': zp.junk = 0; break;
        case 'J': zp.unprefix = 1; break;
        case 'k': zp.dos = 1; break;
        case 'l': zp.lines = 1; break;
        case 'l' << 8 | 'l': zp.lines = 2; break;
        case 'l' << 8 | 'f': zp.log = value; break;
        case 'l' << 8 | 'a': zp.log_more = !off; break;
        case 'l' << 8 | 'i': zw.log_all = !off; break;
        case 'L': puts ("This is Zip 3.0 (bash-os)\n"
                         "Changed for Bash OS; not a release of Info-ZIP. Under the MIT and Info-ZIP licences."); zw_leave (0); break;
        case 'm': zp.move = 1; break;
        case 'm' << 8 | 'm': zw_die (ZW_USAGE, 0, "-mm not supported, Must_Match is -MM"); break;
        case 'M' << 8 | 'M': zp.must = 1; break;
        case 'g': zp.grow = 1; break;
        case 'n': zp.suffixes = value; break;
        case 'n' << 8 | 'w': zp.no_wild = 1; break;
        case 'o': zp.latest = 1; break;
        case 'O': zp.output = value; break;
        case 'P': zp.password = value; break;
        case 'q': zw.quiet = 1; zp.verbose = 0; break;
        case 'r': case 'R':
            if (zp.recurse && zp.recurse != (*l == 'R') + 1) zw_die (ZW_USAGE, 0, "do not specify both -r and -R");
            zp.recurse = (*l == 'R') + 1;
            break;
        case 'R' << 8 | 'E': break;     /* they always can */
        case 's':
            zp.split = !strcmp (value, "-") ? 0 : zp_read_size_word (value, "split");
            if (zp.split && zp.split < 65536) zw_die (ZW_USAGE, 0, "minimum split size is 64 KB:  '%s'", value);
            break;
        case 's' << 8 | 'v': zp.parts_told = 1; break;
        case 's' << 8 | 'p': zp.split_pause = zp.later = 1; break;
        case 's' << 8 | 'b': zp.split_bell = 1; break;
        case 's' << 8 | 'c': zp.show_command = 1; break;
        case 's' << 8 | 'f': case 's' << 8 | 'u': case 's' << 8 | 'U':
            /* The trailing minus suppresses names, never the preview. */
            zp.show = off ? -1 : 1;
            break;
        case 's' << 8 | 'o': zp_show_options (); break;
        case 's' << 8 | 'd': zp.debug = 1; break;
        case 't': zp.from = zp_read_date (value, "t"); break;
        case 't' << 8 | 't': zp.before = zp_read_date (value, "tt"); break;
        case 'T': zp.test = 1; break;
        case 'T' << 8 | 'T': zp.test_command = value; break;
        case 'u': zp_action (ZP_UPDATE); break;
        case 'U': zp_action (ZP_COPY); break;
        case 'U' << 8 | 'N':
            zp.escape = tolower ((unsigned char) *value) == 'e';
            if (!*value || !strchr ("qwineu", tolower ((unsigned char) *value))) {
                zw_warn ("-UN must be Quit, Warn, Ignore, No, Escape, or UTF8: %s", value);
                zw_die (ZW_USAGE, 0, "-UN (unicode) bad value");
            }
            break;
        case 'v': zp.verbose = 1; zw.quiet = 0; break;
        case 'w' << 8 | 's': zp.stop = 1; break;
        case 'X': zp.keep_more = off; break;
        case 'y': zp.links = 1; break;
        case 'z': zp.comment = 1; break;
        case 'Z': zp_method (value); break;
        case '@': {
            char *line;
            while ((line = zp_line ())) {
                size_t n = strlen (line);
                while (n && (line[n - 1] == '\r' || line[n - 1] == '\n')) line[--n] = 0;
                if (n) zp_add (&zp.stdin_names, line);
                free (line);
            }
            break;
        }
    }
}

static void
zp_operand (const char *word)
{
    if (!zp.archive) zp.archive = zw_copy (word);
    else zp_add (&zp.names, word);
}

static void
zp_parse (char **words, int n)
{
    int ended = 0;
    for (int i = 0; i < n; i++) {
        const char *w = words[i];
        if (ended || w[0] != '-' || !w[1]) {
            zp_operand (w);
            continue;
        }
        if (!strcmp (w, "--")) {
            ended = 1;
            continue;
        }
        int is_long = w[1] == '-', first = i;
        w += 1 + is_long;
        do {
            const struct zp_option *o = NULL;
            const char *value = NULL;
            int off = 0;
            if (is_long) {
                size_t size = strcspn (w, "="), fits = 0;
                int minus = size > 1 && w[size - 1] == '-';
                for (size_t k = 0; k < ZP_OPTIONS; k++) {
                    const struct zp_option *c = &zp_options[k];
                    size_t here = size - (size_t) minus;
                    if (!*c->name || strncmp (w, c->name, here)) continue;
                    o = c;
                    fits++;
                    if (strlen (c->name) == here) {
                        fits = 1;
                        break;
                    }
                }
                if (fits != 1) zw_die (ZW_USAGE, 0, "long option '%.*s' %s", (int) size, w, fits ? "ambiguous" : "not supported");
                if (minus && !o->negatable) zw_die (ZW_USAGE, 0, "option '%s' (%s) not negatable", o->name, o->text);
                off = minus;
                if (w[size] == '=') value = w + size + 1;
                w += size;
                if (value && !o->value) zw_die (ZW_USAGE, 0, "option '%s' (%s) does not allow a value", o->name, o->text);
            } else {
                size_t size = 0;
                for (size_t k = 0; k < ZP_OPTIONS; k++) {
                    const char *l = zp_options[k].letters;
                    size_t here = strlen (l);
                    if (here > size && !strncmp (w, l, here)) {
                        o = &zp_options[k];
                        size = here;
                    }
                }
                if (!o) zw_die (ZW_USAGE, 0, "short option '%c' not supported", *w);
                w += size;
                if (*w == '-' && !o->negatable && !o->value)
                    zw_die (ZW_USAGE, 0, "option '%s' (%s) not negatable", o->letters, o->text);
                if (o->negatable && *w == '-') {
                    off = 1;
                    w++;
                } else if (o->value && *w)
                    value = w + (*w == '=');
            }
            if (o->value && !off) {
                struct zp_list *l = o->letters[0] == 'i' ? &zp.include : &zp.exclude;
                int listed = o->value == 'l', attached = value != NULL;
                if (!value && i + 1 < n && (!listed || words[i + 1][0] != '-' || !words[i + 1][1])) value = words[++i];
                if (!value) zw_die (ZW_USAGE, 0, "option '%s' (%s) requires a value", is_long ? o->name : o->letters, o->text);
                if (!listed)
                    zp_option (o, value, 0);
                else {
                    zp_add_pattern (l, value, o->letters[0]);
                    while (!attached && i + 1 < n && (words[i + 1][0] != '-' || !words[i + 1][1])) {
                        value = words[++i];
                        if (!strcmp (value, "@")) break;
                        zp_add_pattern (l, value, o->letters[0]);
                    }
                }
                break;
            }
            zp_option (o, NULL, off);
        } while (!is_long && *w);
        while (first <= i) zp_add (&zp.options, words[first++]);
    }
}

/* Options from the environment, in front of the others. */
static char **
zp_words (int argc, char **argv, int *n)
{
    char *s = get_string_value ("ZIPOPT");
    if (!s || !*s) s = get_string_value ("ZIP");
    char *text = zw_copy (s ? s : ""), **words = xmalloc ((strlen (text) + (size_t) argc + 2) * sizeof *words), *p = text;
    *n = 0;
    while (*p) {
        while (isspace ((unsigned char) *p)) p++;
        if (!*p) break;
        char *to = p;
        words[(*n)++] = to;
        for (int quoted = 0; *p && (quoted || !isspace ((unsigned char) *p)); p++) {
            if (*p == '"') quoted = !quoted;
            else *to++ = *p;
        }
        if (*p) p++;
        *to = 0;
    }
    for (int i = 1; i < argc; i++) words[(*n)++] = argv[i];
    words[*n] = NULL;
    return words;
}

/* An archive's name gets .zip when its last part has no point. */
static char *
zp_archive_name (const char *name)
{
    const char *slash = strrchr (name, '/');
    if (!strcmp (name, "-") || strchr (slash ? slash : name, '.')) return zw_copy (name);
    return zw_text ("%s.zip", name);
}

/* ---- The work ---- */

static uint64_t zp_total, zp_total_packed;

static void
zp_part_done (unsigned part)
{
    if (zp.parts_told) {
        zw_new_line ();
        zw_say ("\tClosing split %.*sz%02u\n", (int) strlen (zp_new.name) - 3, zp_new.name, part);
    }
    if (zp.split_pause) {
        if (zp.split_bell) fputc ('\a', zw.messages);
        const char *slash = strrchr (zp_new.name, '/');
        fprintf (zw.messages, "\n\nOpening disk %u\nHit ENTER to write to default path of\n  ", part + 1);
        if (slash) fprintf (zw.messages, "%.*s", (int) (slash + 1 - zp_new.name), zp_new.name);
        else fputs ("(current directory)", zw.messages);
        fputs ("\nor enter a new directory path (. for cur dir) and hit ENTER\n\nPath (or hit ENTER to continue): ", zw.messages);
        char *line = zp_line ();
        if (line && *line && strcmp (line, "."))
            zw_die (ZW_USAGE, 0, "cannot change directory between parts");
        free (line);
    }
}

static void
zp_open_new (const char *output)
{
    if (!strcmp (output, "-")) {
        struct stat st;
        memset (&zp_new, 0, sizeof zp_new);
        zp_new.fd = STDOUT_FILENO;
        zp_new.name = "-";
        zp_new.base = lseek (STDOUT_FILENO, 0, SEEK_CUR);
        int flags = fcntl (STDOUT_FILENO, F_GETFL);
        zp_new.stream = zp_new.base < 0 || flags < 0 || flags & O_APPEND || fstat (STDOUT_FILENO, &st) < 0 || !S_ISREG (st.st_mode);
    } else
        zw_create (&zp_new, output, zp.temp);
    if (zp.later) zp_new.stream = 1;
    if (zp.split || zp.split_pause) {
        zp_new.split = zp.split;
        zp_new.closed = zp_part_done;
        zw_new_part (&zp_new);
        zw_put (&zp_new, "PK\7\10", 4);
    }
}

static void
zp_count (const struct zip_entry *e)
{
    zp_total += e->size;
    zp_total_packed += e->packed;
}

/* Copy M; say so when the command is about copies. */
static void
zp_copy_one (struct zw_member *m, int told)
{
    if (told) zw_say (" copying: %s\n", m->e.name);
    if (!zw_copy_member (&zp_new, &zp_old, m)) {
        zp_count (&m->e);
        return;
    }
    zw_warn ("Did not find entry for %s", m->e.name);
    if (!zp.fix) {
        if (told || zp.output) zw_warn ("(try -F to attempt to fix)");
        zw_die (ZW_FORMAT, 0, "was copying %s", m->e.name);
    }
    zw_warn ("bad - skipping: %s", m->e.name);
}

static int
zp_put (struct zp_file *f, const char *what)
{
    struct zip_entry e = { 0 };
    int rc = zp_put_file (f, what, &e);
    if (!rc) {
        f->done = 1;
        zp_count (&e);
        zip_entry_free (&e);
    }
    return rc;
}

/* The newest time of an entry in the new archive, for -o. */
static time_t
zp_newest (void)
{
    time_t newest = 0;
    for (size_t i = 0; i < zp_new.size; i += 4 + zip_32 (zp_new.directory + i)) {
        const unsigned char *h = zp_new.directory + i + 4;
        size_t n;
        const unsigned char *p = zip_field (h + ZIP_CENTRAL_SIZE + zip_16 (h + 28), zip_16 (h + 30), 0x5455, &n);
        time_t t;
        /* Folders do not count. */
        if (zip_16 (h + 28) && h[ZIP_CENTRAL_SIZE + zip_16 (h + 28) - 1] == '/') continue;
        if (p && n >= 5 && p[0] & 1)
            t = (int32_t) zip_32 (p + 1);
        else {
            unsigned time = zip_16 (h + 12), date = zip_16 (h + 14);
            struct tm tm = { .tm_year = (int) (date >> 9) + 80, .tm_mon = (int) (date >> 5 & 15) - 1, .tm_mday = (int) (date & 31),
                             .tm_hour = (int) (time >> 11), .tm_min = (int) (time >> 5 & 63), .tm_sec = (int) (time & 31) * 2, .tm_isdst = -1 };
            t = mktime (&tm);
        }
        if (t > newest) newest = t;
    }
    return newest;
}

/* -m: the files are in the archive now. */
static void
zp_delete_files (void)
{
    for (size_t i = 0; i < zp_nfiles; i++) {
        struct zp_file *f = &zp_files[i];
        if (!f->done || f->from_stdin || S_ISDIR (f->st.st_mode)) continue;
        if (zp.verbose) zw_say ("zip diagnostic: deleting file %s\n", f->path);
        if (unlink (f->path) < 0) zw_warn ("error deleting %s", f->path);
    }
    for (size_t i = zp_nfiles; i--;) {
        struct zp_file *f = &zp_files[i];
        if (!f->done || f->from_stdin || !S_ISDIR (f->st.st_mode)) continue;
        if (zp.verbose) zw_say ("deleting directory %.*s (if empty)                \n", (int) strlen (f->path) - 1, f->path);
        /* One that still has files stays. */
        rmdir (f->path);
    }
}

/* Write the new archive from what is decided, and give it its name. */
static int
zp_write (const char *output)
{
    if (zp.debug) fputs ("sd: Open zip file and create temp file\n", zw.messages);
    zp_open_new (output);
    zp_new.private_mode = zp.fix == 2 || zp.temp != NULL;
    if (zp.debug) fputs ("sd: Creating new zip file\n", zw.messages);
    if (zp_old.front && !zp.unprefix && zp.fix != 2) {
        unsigned char mark[4];
        /* The mark of an archive that could have been split is no program. */
        if (zp_old.front != 4 || zip_read (&zp_old.file, 0, mark, 4) != 4 || zip_32 (mark) != 0x08074b50)
            if (zw_copy_bytes (&zp_new, &zp_old.file, 0, zp_old.front)) zw_die (ZW_READ, EIO, "%s", zp_old.path);
    }
    if (zp.debug && zp_old.n) fputs ("sd: Going through old zip file\n", zw.messages);
    for (size_t i = 0; i < zp_old.n; i++) {
        struct zw_member *m = &zp_old.members[i];
        switch (m->action) {
            case ZP_KEEP:
                if (m->with && zp.mode == ZP_SYNC && zp.verbose) zw_say ("%8s: %s\n", "ok", m->e.name);
                zp_copy_one (m, 0);
                if (m->with && zp.comments) zp_ask_later ();
                break;
            case ZP_TAKE: zp_copy_one (m, 1); break;
            case ZP_REMOVE:
                zw_say ("deleting: %s", m->e.name);
                if (zp.sizes) zw_say (" (%s)", zp_short (m->e.size));
                zw_say ("\n");
                break;
            case ZP_REPLACE: {
                size_t last = zp_new.size;
                if (zp_put (m->with, zp.mode == ZP_FRESHEN ? "freshening" : "updating")) zp_copy_one (m, 0);
                else if (m->e.comment_size && !zp.comments) {
                    /* What was said about the file stays. */
                    size_t n = m->e.comment_size;
                    if (zp_new.room - zp_new.size < n) zp_new.directory = xrealloc (zp_new.directory, zp_new.room = zp_new.size + n + 4096);
                    zw_put_16 (zp_new.directory + last + 4 + 32, (unsigned) n);
                    zw_put_32 (zp_new.directory + last, zip_32 (zp_new.directory + last) + n);
                    memcpy (zp_new.directory + zp_new.size, m->e.comment, n);
                    zp_new.size += n;
                }
                break;
            }
        }
    }
    if (zp.debug) fputs ("sd: Zipping up new entries\n", zw.messages);
    for (size_t i = 0; i < zp_nfiles; i++)
        if (zp_files[i].name && !zp_files[i].there) zp_put (&zp_files[i], "adding");
    if (zp.all_dots) zw_say ("\n");
    if (zp_unread) {
        zw_say ("\nzip warning: Not all files were readable\n  files/entries read:  %llu (%s bytes)  skipped:  %d (%s bytes)\n",
                (unsigned long long) zp_read_files, zp_short (zp_read_size), zp_unread, zp_short (zp_unread_size));
    }
    if (zp.debug) fputs ("sd: Get comment if any\n", zw.messages);
    zp_ask_comments ();
    if (zp.comment) zp_ask_comment ();
    if (zp.debug) fputs ("sd: Writing central directory\n", zw.messages);
    if (!zp_new.entries) zw_warn ("zip file empty");
    zw_finish (&zp_new, zp_old.end.comment, zp_old.end.comment_size);
    if (zp.fix != 2 && (zp.verbose || (zw.log && zw.log_all))) {
        int quiet = zw.quiet;
        if (!zp.verbose) zw.quiet = 1;
        zw_say ("total bytes=%llu, compressed=%llu -> %d%% savings\n", (unsigned long long) zp_total,
                (unsigned long long) zp_total_packed, zp_percent (zp_total, zp_total_packed));
        zw.quiet = quiet;
    }
    if (zp.debug) fputs ("sd: Writing end of central directory\n", zw.messages);
    if (strcmp (output, "-")) {
        if (zp.test) zp_test (zw.temp);
        if (zp.debug) fputs ("sd: Replacing old zip file\n", zw.messages);
        zw_place (&zp_new, !zp.output && zp_old.there ? &zp_old.st : NULL);
        if (zp.debug) fputs ("sd: Setting file type\n", zw.messages);
        time_t newest = zp.latest ? zp_newest () : 0;
        if (zp.latest && !zp_new.entries) zw_warn (ZP_NO_TIME);
        else if (zp.latest && !newest) zw_warn ("zip file has only directories, can't make it as old as latest entry");
        if (newest) {
            struct timespec times[2] = { { .tv_nsec = UTIME_OMIT }, { .tv_sec = newest } };
            utimensat (AT_FDCWD, output, times, 0);
        }
    }
    if (zp.move) zp_delete_files ();
    return zp_unread ? ZW_OPEN : 0;
}

/* What happens to each entry; how many of them change. */
static size_t
zp_decide (void)
{
    size_t changes = 0;
    for (size_t i = 0; i < zp_old.n; i++) {
        struct zw_member *m = &zp_old.members[i];
        if (zp.mode == ZP_DELETE || zp.mode == ZP_COPY) {
            m->action = zp.mode == ZP_DELETE ? (m->marked ? ZP_REMOVE : ZP_KEEP) : m->marked ? ZP_TAKE : ZP_LOST;
            changes += (size_t) m->marked;
            continue;
        }
        struct zp_file *f = zp_look_up (m->e.name);
        if (!f) {
            m->action = zp.difference ? ZP_LOST : zp.mode == ZP_SYNC ? ZP_REMOVE : ZP_KEEP;
            changes += m->action == ZP_REMOVE;
            if (m->marked && zp.verbose && (zp.mode == ZP_UPDATE || zp.mode == ZP_FRESHEN))
                zw_say ("zip diagnostic: %s missing or early\n", m->e.name);
            continue;
        }
        int replace = 1;
        if (zp.mode == ZP_UPDATE || zp.mode == ZP_FRESHEN) {
            replace = zp_newer (&f->st, &m->e);
            if (!replace && zp.verbose) zw_say ("zip diagnostic: %s up to date\n", m->e.name);
        } else if (zp.mode == ZP_SYNC || zp.difference)
            replace = zp_dos_time (f->st.st_mtime) != zp_entry_dos (&m->e) || f->size != m->e.size;
        f->there = 1;
        m->with = f;
        m->action = replace ? ZP_REPLACE : zp.difference ? ZP_LOST : ZP_KEEP;
        if (replace) {
            changes++;
            zp_all_files++;
            zp_all_size += f->size;
        }
    }
    for (size_t i = 0; i < zp_nfiles; i++) {
        struct zp_file *f = &zp_files[i];
        if (!f->name || f->there) continue;
        if (zp.mode == ZP_FRESHEN) {
            f->there = 1;
            continue;
        }
        changes++;
        zp_all_files++;
        zp_all_size += f->size;
    }
    return changes;
}

/* The escape option affects the preview, not the name stored in the archive. */
static void
zp_show_name (const char *name)
{
    mbstate_t state = { 0 };
    fputs ("  ", stdout);
    if (!zp.escape) {
        puts (name);
        return;
    }
    while (*name) {
        wchar_t c;
        size_t n = mbrtowc (&c, name, MB_CUR_MAX, &state);
        if (n == (size_t) -1 || n == (size_t) -2) {
            state = (mbstate_t) { 0 };
            putchar ((unsigned char) *name++);
            continue;
        }
        if (c < 128) putchar ((int) c);
        else printf (c > 65535 ? "#L%06x" : "#U%04x", (unsigned) c);
        name += n;
    }
    putchar ('\n');
}

/* -sf: only names. */
static void
zp_show (int contents)
{
    uint64_t n = 0, size = 0;
    int names = zp.show > 0 && !zw.quiet;
    if (names) puts (contents ? "Archive contains:" : zp.mode == ZP_DELETE ? "Would Delete:" : zp.mode == ZP_FRESHEN ? "Would Freshen:" :
          zp.mode == ZP_COPY ? "Would Copy:" : "Would Add/Update:");
    for (size_t i = 0; i < zp_old.n; i++) {
        struct zw_member *m = &zp_old.members[i];
        if (!contents && m->action == ZP_KEEP) continue;
        if (!contents && m->action == ZP_LOST) continue;
        if (names) zp_show_name (m->e.name);
        n++;
        size += m->action == ZP_REPLACE ? ((struct zp_file *) m->with)->size : m->e.size;
    }
    for (size_t i = 0; i < zp_nfiles && !contents; i++) {
        if (!zp_files[i].name || zp_files[i].there) continue;
        if (names) zp_show_name (zp_files[i].name);
        n++;
        size += zp_files[i].size;
    }
    printf ("Total %llu entries (%llu bytes)\n", (unsigned long long) n, (unsigned long long) size);
    zw_leave (0);
}

static void
zp_open_log (void)
{
    const char *slash = strrchr (zp.log, '/');
    char *name = strchr (slash ? slash : zp.log, '.') ? zw_copy (zp.log) : zw_text ("%s.log", zp.log);
    time_t now = time (NULL);
    zw.log = fopen (name, zp.log_more ? "a" : "w");
    if (!zw.log) zw_die (ZW_USAGE, 0, "could not open logfile '%s'", name);
    fprintf (zw.log, "---------\nZip log opened %scommand line arguments:\n ", ctime (&now));
    for (int i = 0; i < zp.n_words; i++) fprintf (zw.log, "%s ", zp.words[i]);
    fputs ("\n\n", zw.log);
}

static void
zp_close_log (void)
{
    time_t now = time (NULL);
    if (!zw.log) return;
    fprintf (zw.log, "\nTotal %llu entries (%s bytes)\nDone %s", (unsigned long long) zp_read_files, zp_short (zp_read_size), ctime (&now));
}

static void
zp_ask_new_password (void)
{
    static char first[256], again[256];
    if (!isatty (STDERR_FILENO)) zw_die (ZW_USAGE, 0, "stderr is not a tty");
    if (zip_ask_password ("Enter password: ", first, sizeof first) < 0) zw_die (ZW_USAGE, 0, "no terminal to ask for the password");
    if (!*first) zw_die (ZW_USAGE, 0, "zero length password not allowed");
    zip_ask_password ("Verify password: ", again, sizeof again);
    if (strcmp (first, again)) zw_die (ZW_USAGE, 0, "password verification failed");
    zp.password = first;
}

static void
zp_main (int argc, char **argv)
{
    int n;
    char **words = zp_words (argc, argv, &n);
    const char *output;
    char *given;
    zw_start ("zip", stdout);
    zp.words = argv + 1;
    zp.n_words = argc - 1;
    if (argc == 1 && isatty (STDOUT_FILENO)) zp_help (0);
    zp_parse (words, n);
    /* Those come first, wherever -@ is. */
    if (zp.stdin_names.n) {
        for (size_t i = 0; i < zp.names.n; i++) zp_add (&zp.stdin_names, zp.names.words[i]);
        zp.names = zp.stdin_names;
    }
    if (zp.show_command) {
        puts ("command line:");
        for (int i = 0; i < argc; i++) printf ("'%s'  ", argv[i]);
        putchar ('\n');
        zw_die (ZW_STOPPED, 0, "show command line");
    }
    if (zp.help) zp_help (zp.help == 2);
    if (zp.version || (n == 1 && !strcmp (words[0], "-v"))) {
        puts ("This is Zip 3.0 (bash-os)\n"
              "Changed for Bash OS; not a release of Info-ZIP. Under the MIT and Info-ZIP licences.\n\n"
              "Methods: store, deflate, bzip2. Also: the old encryption, 64-bit archives, split\n"
              "archives.");
        zw_leave (0);
    }
    if (!zp.dot) {
        zp.dot = 10 << 20;
        if (zp.verbose) zp.dots = 1;
    }
    if (zp.fix && !zp.output) {
        zw_warn ("fix options -F and -FF require --out:\n"
                 "                     zip -F indamagedarchive --out outfixedarchive");
        zw_die (ZW_USAGE, 0, "fix options require --out");
    }
    if (zp.mode == ZP_COPY && !zp.output) zw_die (ZW_USAGE, 0, "-U (--copy) requires -O (--out)");
    if (!zp.archive) {
        if (zp.include.n || zp.exclude.n || zp.recurse == 2)
            zw_die (ZW_USAGE, 0, "nothing to select from");
        zp.archive = zw_copy ("-");
        if (!zp.names.n) zp_add (&zp.names, "-");
    }
    given = zp.archive;
    /* -A corrects any file, so its name stays as it is. */
    zp.archive = zp.adjust ? zw_copy (given) : zp_archive_name (given);
    if (zp.output) {
        zp.output = zp_archive_name (zp.output);
        if (!strcmp (zp.output, zp.archive))
            zw_die (ZW_USAGE, 0, "--out path must be different than in path: %s", zp.output);
    }
    output = zp.output ? zp.output : zp.archive;
    if (!strcmp (output, "-")) {
        zw.messages = stderr;
        if (!zp.output) zw.errors = stderr;
        if (isatty (STDOUT_FILENO) && !zp.show) zw_die (ZW_USAGE, 0, "cannot write zip file to terminal");
        if (!zp.output && (zp.mode != ZP_ADD || zp.grow))
            zw_die (ZW_USAGE, 0, "can't use -d, -f, -u, -U, or -g on stdout\n");
    }
    if (zp.debug) fprintf (zw.messages, "sd: Zipfile name '%s'\nsd: Command line read\n", zp.archive);
    /* Patterns lose what names lose, with -j the folders. */
    for (size_t i = 0; i < zp.include.n + zp.exclude.n; i++) {
        char **word = i < zp.include.n ? &zp.include.words[i] : &zp.exclude.words[i - zp.include.n], *name = zp_name (*word);
        free (*word);
        *word = name ? name : zw_copy ("");
    }
    if (zp.recurse == 2)
        for (size_t i = 0; i < zp.names.n; i++) {
            char *name = zp_name (zp.names.words[i]);
            if (name) zp.names.words[i] = name;
        }
    if (zp.recurse == 2) {
        if (!zp.names.n) zw_die (ZW_USAGE, 0, "nothing to select from");
        zp.patterns = zp.names;
        memset (&zp.names, 0, sizeof zp.names);
        zp_add (&zp.names, ".");
    }
    if (zp.split && (strlen (output) < 4 || strcmp (output + strlen (output) - 4, ".zip")))
        zw_die (ZW_USAGE, 0, "archive name must end in .zip for splits");
    if (zp.difference && !zp.output) zw_die (ZW_USAGE, 0, "-DF (--diff) requires -O (--out)");
    if (zp.sync) {
        if (zp.mode != ZP_ADD || zp.grow) zw_die (ZW_USAGE, 0, "can't use -d, -f, -u, -U, or -g with filesync -FS\n");
        zp.mode = ZP_SYNC;
    }
    if (zp.encrypt && !zp.password) zp_ask_new_password ();
    if (zp.log) zp_open_log ();

    if (zp.mode == ZP_DELETE && (zp.method != 8 || zp.move || zp.recurse || zp.password || zp.comments || zp.comment)) {
        zw_warn ("invalid option(s) used with -d; ignored.");
        zp.move = zp.recurse = zp.comments = zp.comment = 0;
    }

    if (zp.output && !zp.names.n && (zp.mode == ZP_ADD || zp.mode == ZP_UPDATE || zp.mode == ZP_FRESHEN)) zp.mode = ZP_COPY;
    if (zp.difference && (zp.mode == ZP_COPY || zp.mode == ZP_DELETE))
        zw_die (ZW_USAGE, 0, "can't use --diff (-DF) with -d or -U");
    if (zp.links && zp.dos) {
        zw_warn ("can't use -y with -k, -y ignored");
        zp.links = 0;
    }
    if (zp.mode == ZP_COPY && (zp.method != 8 || zp.move || zp.recurse || zp.comments || zp.comment)) {
        zw_warn ("can't set method, move, recurse, or comments with copy mode.");
        zp.move = zp.recurse = zp.comments = zp.comment = 0;
    }
    if (zp.parts_told && zp.split) zw_say ("splitsize = %llu\n", (unsigned long long) zp.split);
    /* A new archive would take the place of one that must not be written. */
    if (!zp.output && !zp.show && access (output, W_OK) < 0 && errno != ENOENT && errno != ENOTDIR && strcmp (output, "-"))
        zw_die (ZW_CREATE, errno, "%s", output);

    if (zp.debug) fputs ("sd: Reading archive\n", zw.messages);
    /* The archive as it is. */
    if (zp.fix || (zp.adjust && !zp.names.n)) {
        if (zp.fix == 1) zw_say ("Fix archive (-F) - assume mostly intact archive\n");
        if (zw_open (&zp_old, zp.archive) < 0) {
            if (zp.fix == 1) {
                zw_warn ("No .zip file found\n"
                         "        (If all you have are splits (.z01, .z02, ...) and no .zip, try -FF)");
                zw_die (ZW_OPEN, ENOENT, "%s", zp.archive);
            }
            zw_die (ZW_MISSING, 0, "%s", zp.archive);
        }
        if (zp.fix == 2) zp_salvage (&zp_old);
        else zp_repair (&zp_old);
        for (size_t i = 0; zp.fix && i < zp_old.n; i++) zp_old.members[i].action = zp.fix == 2 ? ZP_KEEP : ZP_TAKE;
        zw_leave (zp_write (output));
    }
    if (strcmp (zp.archive, "-")) zw_load (&zp_old, zp.archive);
    if ((zp.mode == ZP_COPY || zp.output) && !zp_old.there && strcmp (zp.archive, "-")) zw_die (ZW_OPEN, ENOENT, "%s", zp.archive);
    if (!zp_old.n && (zp.grow || zp.mode == ZP_DELETE || zp.mode == ZP_UPDATE || zp.mode == ZP_FRESHEN || zp.mode == ZP_COPY))
        zw_warn ("%s not found or empty", zp.archive);
    if (zp.unprefix && !zp.names.n) {
        if (!zp_old.n) zw_die (ZW_MISSING, 0, "%s", zp.archive);
        zw_leave (zp_write (output));
    }
    if ((zp.mode == ZP_ADD || zp.mode == ZP_SYNC || zp.mode == ZP_DELETE) && !zp.names.n && (zp.include.n || zp.exclude.n)) zw_die (ZW_USAGE, 0, "nothing to select from");
    if (zp.show && !zp.names.n && zp.mode != ZP_FRESHEN && zp.mode != ZP_UPDATE) {
        if (!zp_old.there) zw_die (ZW_OPEN, ENOENT, "%s", zp.archive);
        zp_show (1);
    }
    if (zp_old.file.n_parts && (!zp.output || !strcmp (output, zp.archive))) {
        zw_warn ("cannot update a split archive (use --out option)");
        zw_die (ZW_USAGE, 0, "%s", zp.archive);
    }

    if (zp.debug) fputs (zp.mode == ZP_COPY ? "sd: Scanning archive entries\n" : "sd: Scanning files\n", zw.messages);
    /* What to do. */
    if (!zp.names.n && (zp.mode == ZP_COPY || zp.mode == ZP_UPDATE || zp.mode == ZP_FRESHEN))
        for (size_t i = 0; i < zp_old.n; i++) {
            struct zw_member *m = &zp_old.members[i];
            m->marked = zp.mode != ZP_COPY || (zp_wanted (m->e.name) && zp_in_dates (zp_entry_dos (&m->e)));
        }
    for (size_t i = 0; i < zp.names.n; i++) {
        const char *name = zp.names.words[i];
        if (zp.mode != ZP_DELETE && zp.mode != ZP_COPY) zp_find (name, 1);
        else if (zp.mode == ZP_COPY) {
            if (!zp_mark (name, 0)) zw_warn ("not in archive: %s", name);
        } else {
            /* The name of a file that is there is no pattern. */
            struct stat st;
            int live = !(zp.links ? lstat (name, &st) : stat (name, &st));
            size_t size = strlen (name);
            char *folder = live && S_ISDIR (st.st_mode) && size && name[size - 1] != '/' ? zw_text ("%s/", name) : NULL;
            /* With -D there are no folders. */
            if (!(live && !zp.folders && S_ISDIR (st.st_mode)) && !zp_mark (folder ? folder : name, live) && !live)
                zp_missing (name, ENOENT);
            free (folder);
        }
    }
    if (zp.mode != ZP_DELETE && zp.mode != ZP_COPY)
        for (size_t i = 0; i < zp_old.n; i++) {
            struct stat st;
            const char *name = zp_old.members[i].e.name;
            if (!zp_old.members[i].marked) continue;
            /* This is a name in the archive already. */
            int junk = zp.junk, dos = zp.dos;
            zp.junk = zp.dos = 0;
            if (!(zp.links ? lstat (name, &st) : stat (name, &st)) &&
                (S_ISREG (st.st_mode) || S_ISDIR (st.st_mode) || S_ISLNK (st.st_mode)))
                zp_found (name, &st, 0);
            zp.junk = junk;
            zp.dos = dos;
        }
    if (zp.debug) fputs ("sd: Applying filters\nsd: Checking dups\n", zw.messages);
    zp_sort ();
    if (zp.debug) fputs ("sd: Scanning files to update\n", zw.messages);
    size_t changes = zp_decide ();
    if (zp.debug) {
        size_t count = 0;
        for (size_t i = 0; i < zp_nfiles; i++) count += zp_files[i].name && !zp_files[i].there;
        fprintf (zw.messages, "sd: fcount = %zu\n", count);
    }
    if (zp.show) zp_show (0);
    int other = zp.comment || zp.comments || zp.latest || zp.unprefix;
    if (zp.mode == ZP_SYNC && !zp_nfiles && (zp_old.n || !zp.include.n)) changes = 0;
    if (!changes) {
        if (zp.mode == ZP_SYNC && (zp_nfiles || (!zp_old.n && zp.include.n))) {
            zw_say ("Archive is current\n");
            if (zp.latest && !zp_old.n) zw_warn (ZP_NO_TIME);
            zp_close_log ();
            zw_leave (0);
        }
        if (zp_old.n && !other && zp.test) {
            zp_test (zp.archive);
            zw_leave (0);
        }
        if ((zp.mode == ZP_FRESHEN || zp.mode == ZP_UPDATE) && (!zp_old.n || !other) && (zp_old.n || !zp.include.n)) {
            if (zp.latest && !zp_old.n) zw_warn (ZP_NO_TIME);
            zw_leave (ZW_NOTHING);
        }
        if (!zp_old.n && zp.latest && !zp.include.n) zw_die (ZW_MISSING, 0, "%s", zp.archive);
        if (!(zp_old.n && other) && !(zp.include.n && !zp_old.n) && !zp.difference) {
            char *advice = zw_copy (zp.archive);
            if (zp.recurse == 1 && zp.names.n && !zp.include.n && !zp.exclude.n) {
                advice = zw_copy ("try: zip");
                for (size_t i = 0; i < zp.options.n; i++) advice = zw_text ("%s %s", advice, zp.options.words[i]);
                advice = zw_text ("%s %s . -i", advice, given);
                for (size_t i = 0; i < zp.names.n; i++) advice = zw_text ("%s %s", advice, zp.names.words[i]);
            }
            zw_die (ZW_NOTHING, 0, "%s", advice);
        }
    }
    int rc = zp_write (output);
    zp_close_log ();
    zw_leave (rc);
}

int
zip_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, zp_main);
}

char *zip_doc[] = {
    "Put files into a zip archive.",
    "",
    "Adds the files LIST to ZIPFILE, or replaces them there. ZIPFILE gets the ending",
    ".zip when it has none. \"-\" is standard input in LIST and standard output as",
    "ZIPFILE. The files can be compressed with deflate or bzip2, and encrypted.",
    "",
    "Options:",
    "  -r\t\talso what is in folders",
    "  -R\t\tLIST are patterns for the files from here down",
    "  -u, -f\tonly newer files, with or without new ones",
    "  -d\t\ttake the entries LIST out of the archive",
    "  -FS\t\tmake the archive the same as the files",
    "  -m\t\tdelete the files afterwards",
    "  -i, -x LIST\tonly, or without, the names that the patterns fit",
    "  -j\t\tleave folders out of the names",
    "  -y\t\tkeep symbolic links as links",
    "  -0 to -9\tstore, or compress faster to better",
    "  -e, -P WORD\tencrypt, and ask for the password or take WORD",
    "  -@\t\tread the names of files from standard input",
    "  -T\t\ttest the archive",
    "  -s SIZE\tsplit the archive into files of SIZE",
    "  -O FILE\twrite the result to FILE",
    "  -q, -v\tfewer, or more, messages",
    "  -h, -h2, -so\thelp, more help, all options",
    "",
    "Exit Status:",
    "0; 12 when there was nothing to do, 18 when a file could not be read, 16 for",
    "wrong arguments, and others as zip(1) has them.",
    (char *) NULL
};

struct builtin zip_struct = {
    "zip", zip_builtin, BUILTIN_ENABLED, zip_doc, "zip [-options] [zipfile list] [-xi list]", 0
};
