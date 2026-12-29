/* SPDX-License-Identifier: MIT AND Info-ZIP */
/* Local extra-field checks and diagnostics adapted from UnZip 6.0 (extract.c).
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
/* unzip: test the files of an archive, or put them on the disk. Part of unzip.c. */
#ifndef BASHOS_ZIP_EXTRACT_H
#define BASHOS_ZIP_EXTRACT_H

#include "zip-ask.h"

/* Folders get their times and rights when all is in them, and links are made when nothing follows that could go
   through them: until then an empty file holds the place. */
struct uz_later { char *path, *target; mode_t mode; struct uz_more more; int link, told; dev_t dev; ino_t ino; };

static struct uz_later *uz_laters;
static size_t uz_nlaters;

/* Where the data of an entry goes. */
struct uz_out {
    int fd;                     /* -1: only the sum is of interest */
    int text, was_return;
    uint32_t crc;
    char *target;               /* of a link */
    size_t target_size;
    int error;
    char last;
    uint64_t total;
};

static int
uz_write (struct uz_out *o, const unsigned char *data, size_t n)
{
    if (o->target) {
        if (o->target_size + n > 65535) n = 65535 - o->target_size;
        o->target = xrealloc (o->target, o->target_size + n + 1);
        memcpy (o->target + o->target_size, data, n);
        o->target_size += n;
        return 0;
    }
    if (o->fd < 0) return 0;
    if (o->fd == STDOUT_FILENO) return fwrite (data, 1, n, stdout) != n;
    while (n) {
        ssize_t w = write (o->fd, data, n);
        if (w < 0 && errno == EINTR && !bos_stopped ()) continue;
        if (w < 0) {
            o->error = errno;
            return 1;
        }
        data += w;
        n -= (size_t) w;
    }
    return 0;
}

static int
uz_sink (void *arg, const unsigned char *data, size_t n)
{
    struct uz_out *o = arg;
    o->crc = (uint32_t) crc32 (o->crc, data, (uInt) n);
    o->total += n;
    if (bos_stopped ()) return 1;
    if (!o->text) return uz_write (o, data, n);
    /* Line ends of DOS and of old Macs; the end mark of DOS goes away. */
    unsigned char line[8192];
    size_t held = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = data[i];
        if (c == '\n' && o->was_return) { o->was_return = 0; continue; }
        o->was_return = c == '\r';
        if (c == 0x1a) continue;
        line[held++] = c == '\r' ? '\n' : c;
        if (held == sizeof line) {
            if (uz_write (o, line, held)) return 1;
            held = 0;
        }
    }
    return held && uz_write (o, line, held);
}

/* The place on the disk for NAME. NULL when nothing is left of it; *PARENTS says that ".." was left out. */
static char *
uz_place (const char *name, int *parents, int *is_folder)
{
    size_t root = uz.folder ? strlen (uz.folder) : 0;
    char *path = xmalloc (root + strlen (name) * 3 + 4), *start, *to;
    *parents = 0;
    while (root > 1 && uz.folder[root - 1] == '/') root--;
    memcpy (path, uz.folder ? uz.folder : "", root);
    if (root && path[root - 1] != '/') path[root++] = '/';
    start = to = path + root;
    *is_folder = *name && name[strlen (name) - 1] == '/';
    if (uz.no_paths && !*is_folder && strrchr (name, '/')) name = strrchr (name, '/') + 1;
    while (*name) {
        const char *end = strchrnul (name, '/');
        size_t n = (size_t) (end - name);
        int last = !*end;
        if (!n || (n == 1 && *name == '.' && !last)) {
        } else if (n == 2 && !memcmp (name, "..", 2) && !last) {
            if (uz.outside) to = stpcpy (to, "../");
            else *parents = 1;
        } else {
            char *part = to;
            for (const char *c = name; c < end; c++) {
                unsigned char k = (unsigned char) *c;
                if (k < 32 || k == 127) {
                    if (uz.controls) *to++ = (char) k;
                } else *to++ = (char) k;
            }
            *to = 0;
            /* "NAME;12" is a version of NAME on VMS. */
            if (last && !uz.versions) {
                char *v = strrchr (part, ';');
                if (v && v[1] && v[1 + strspn (v + 1, "0123456789")] == 0) {
                    *v = 0;
                    to = v;
                }
            }
            /* Removing control bytes can itself turn a component into "..". */
            if (!last && !strcmp (part, "..") && !uz.outside) {
                *parents = 1;
                to = part;
            }
            if (last && (!strcmp (part, ".") || !strcmp (part, "..")))
                for (char *c = part; *c; c++) *c = '_';
            if (!last && to > part) *to++ = '/';
        }
        name = last ? end : end + 1;
    }
    *to = 0;
    if (to == start) {
        free (path);
        return NULL;
    }
    return path;
}

/* The folder of -d. 0, or -1 when there is none and none can be made. */
static int
uz_root (void)
{
    struct stat st;
    if (!uz.folder || uz.freshen || (!stat (uz.folder, &st) && S_ISDIR (st.st_mode)) || !mkdir (uz.folder, 0777)) return 0;
    int error = errno;
    char *folder = savestring (uz.folder);
    for (size_t n = strlen (folder); n > 1 && folder[n - 1] == '/';) folder[--n] = 0;
    uz_say ("checkdir:  cannot create extraction directory: %s\n           %s\n", uz_show (folder), strerror (error));
    free (folder);
    return -1;
}

/* Make the folders of PATH, up to its last slash. A link to a folder that is there already is followed, as /bin is one in many
   systems; links of the archive itself are made after all files. 0; 1: not to be done; else a status. MADE: the last is new. */
static int
uz_folders (char *path, const char *name, int *made)
{
    size_t root = uz.folder ? strlen (uz.folder) : 0;
    struct stat st;
    while (root > 1 && uz.folder[root - 1] == '/') root--;
    *made = 0;
    for (char *c = path + root + (root > 0); *c; c++) {
        if (*c != '/') continue;
        *c = 0;
        if (*path && stat (path, &st) < 0) {
            if (uz.freshen) {
                *c = '/';
                return UZ_FOLDER;
            }
            if (mkdir (path, 0777) < 0) {
                int error = errno;
                uz_say ("checkdir error:  cannot create %s\n                 %s\n                 unable to process %s.\n", uz_show (path),
                        strerror (error), uz_show (name));
                *c = '/';
                return UZ_ERROR;
            }
            *made = !c[1];
        } else if (*path && !S_ISDIR (st.st_mode)) {
            uz_say ("checkdir error:  %s exists but is not directory\n                 unable to process %s.\n", uz_show (path), uz_show (name));
            *c = '/';
            return UZ_ERROR;
        }
        *c = '/';
    }
    return UZ_OK;
}

/* The keys for an entry with the 12 bytes HEAD. 0, or a status. */
static int
uz_open_lock (const struct zip_entry *e, const unsigned char head[12], struct zip_keys *keys)
{
    static char known[256];
    static int have;
    static const char *no_more;
    if (uz.password) return zip_password_fits (e, head, uz.password, keys) ? UZ_OK : UZ_WRONG_PASSWORD;
    if (no_more == uz.archive) return UZ_WRONG_PASSWORD;
    if (have && zip_password_fits (e, head, known, keys)) return UZ_OK;
    for (int i = 0; i < 3; i++) {
        size_t n = strlen (uz.archive) + strlen (e->name) * 2 + 40;
        char *question = xmalloc (n);
        if (i) snprintf (question, n, "password incorrect--reenter: ");
        else snprintf (question, n, "[%s] %s password: ", uz.archive, uz_show (e->name));
        int rc = zip_ask_password (question, known, sizeof known);
        free (question);
        if (rc < 0) return UZ_NO_PASSWORD;
        if (!*known) {                  /* no more questions for this archive */
            no_more = uz.archive;
            break;
        }
        have = 1;
        if (zip_password_fits (e, head, known, keys)) return UZ_OK;
    }
    have = 0;
    return UZ_WRONG_PASSWORD;
}

/* An answer about a file that is there. 'y', 'n' or 'r' with the new name in *NAME. */
static int
uz_ask (const char *path, char **name)
{
    static char *line;
    static size_t size;
    for (;;) {
        uz_say ("replace %s? [y]es, [n]o, [A]ll, [N]one, [r]ename: ", uz_show (path));
        fflush (NULL);
        if (getline (&line, &size, stdin) < 0) {
            uz_say (" NULL\n(EOF or read error, treating as \"[N]one\" ...)\n");
            uz.never = 1;
            uz.gave_up = 1;
            return 'n';
        }
        line[strcspn (line, "\n")] = 0;
        switch (*line) {
            case 'y': case 'Y': return 'y';
            case 'n': return 'n';
            case 'A': uz.always = 1; return 'y';
            case 'N': uz.never = 1; return 'n';
            case 'r': case 'R':
                do {
                    uz_say ("new name: ");
                    fflush (NULL);
                    if (getline (&line, &size, stdin) < 0) *line = 0;
                    line[strcspn (line, "\n")] = 0;
                } while (!*line && !feof (stdin));
                if (!*line) return 'n';
                *name = savestring (line);
                return 'r';
            default:
                uz_say ("error:  invalid response [%s]\n", *line ? uz_show (line) : "{ENTER}");
        }
    }
}

/* The mode for a file: that of Unix, or what DOS knows. */
static mode_t
uz_entry_mode (const struct zip_entry *e)
{
    static mode_t mask = (mode_t) -1;
    unsigned high = e->attributes >> 16, low = e->attributes & 255;
    if (mask == (mode_t) -1) {
        mask = umask (0);
        umask (mask);
    }
    switch (e->made_host) {
        case 1: {                       /* Amiga */
            unsigned bits = high >> 1 & 7;
            return bits << 6 | bits << 3 | bits;
        }
        case 0:
            if (uz_unix_mode (e)) break;
            /* fall through */
        case 4: case 6: case 9: case 10: case 11: case 14: case 15:
            return ((low & 1 ? 0444 : 0666) | (low & 16 ? 0111 : 0)) & ~mask;
    }
    return uz.keep_bits ? high & 07777 : high & 0777;
}

static struct uz_later *
uz_do_later (const char *path)
{
    if (!(uz_nlaters & (uz_nlaters + 1))) uz_laters = xrealloc (uz_laters, (uz_nlaters * 2 + 2) * sizeof *uz_laters);
    struct uz_later *l = &uz_laters[uz_nlaters++];
    memset (l, 0, sizeof *l);
    l->path = savestring (path);
    return l;
}

static void
uz_set_times (int fd, const char *path, const struct uz_more *m)
{
    struct timespec t[2] = { { .tv_sec = m->seen_access ? m->seen : m->changed }, { .tv_sec = m->changed } };
    int rc = fd >= 0 ? futimens (fd, t) : utimensat (AT_FDCWD, path, t, 0);
    if (rc < 0) uz_say (" (warning) cannot set modif./access times\n          %s", strerror (errno));
}

/* The parts of the archive that were read, to find files that share data: a small archive could fill the disk. */
struct uz_span { uint64_t from, to; };
static struct uz_span *uz_spans;
static size_t uz_nspans;

static int
uz_span_add (uint64_t from, uint64_t to)
{
    size_t low = 0, high = uz_nspans;
    if (from >= to) return from > to ? -1 : 0;
    while (low < high) {
        size_t mid = (low + high) / 2;
        if (uz_spans[mid].from < from) low = mid + 1;
        else high = mid;
    }
    if ((low < uz_nspans && uz_spans[low].from < to) || (low && uz_spans[low - 1].to > from)) return -1;
    if (low && uz_spans[low - 1].to == from) {
        uz_spans[low - 1].to = to;
        return 0;
    }
    if (!(uz_nspans & (uz_nspans + 1))) uz_spans = xrealloc (uz_spans, (uz_nspans * 2 + 2) * sizeof *uz_spans);
    memmove (uz_spans + low + 1, uz_spans + low, (uz_nspans - low) * sizeof *uz_spans);
    uz_spans[low].from = from;
    uz_spans[low].to = to;
    uz_nspans++;
    return 0;
}

/* Was the byte AT read for another file? */
static int
uz_span_has (uint64_t at)
{
    size_t low = 0, high = uz_nspans;
    while (low < high) {
        size_t mid = (low + high) / 2;
        if (uz_spans[mid].from <= at) low = mid + 1;
        else high = mid;
    }
    return low && uz_spans[low - 1].to > at;
}

static int
uz_overlap (void)
{
    uz_say ("error: invalid zip file with overlapped components (possible zip bomb)\n");
    return UZ_OVERLAP;
}

/* Does the header before the data have another name than the directory? */
static int
uz_check_name (const struct zip_entry *e, uint64_t at, size_t n)
{
    char *there = xmalloc (n + 1);
    int other;
    n = zip_read (&uz_in, at, there, n);
    there[n] = 0;
    other = strcmp (there, e->stored) != 0;
    if (other)
        uz_say ("%s:  mismatching \"local\" filename (%s),\n         continuing with \"central\" filename version\n", uz_show (e->name),
                uz_show (there));
    free (there);
    return other ? UZ_WARN : UZ_OK;
}

/* Validate framing before consulting any embedded size. In particular do
   not allocate the uncompressed length claimed by an attribute block. */
static int
uz_test_fields (const unsigned char *p, size_t left, const char *name)
{
    while (left >= 4) {
        unsigned id = zip_16 (p), n = zip_16 (p + 2);
        p += 4;
        left -= 4;
        if (n > left) {
            if (uz.quiet) uz_say ("%-22s ", uz_show (name));
            uz_say ("bad extra-field entry:\n      EF block length (%u bytes) exceeds remaining EF data (%zu bytes)\n", n, left);
            return UZ_ERROR;
        }
        if (id == 9 || id == 0x4c41 || id == 0x4453) {
            int nt = id == 0x4453;
            unsigned header = nt ? 5 : 4;
            if (n < header || (zip_32 (p) && n <= header + 6)) {
                if (uz.quiet) uz_say ("%-22s ", uz_show (name));
                uz_say (" compressed %s data missing (%d bytes)\n", nt ? "WinNT security" : "EA", (int) n - (int) header - 6);
                return UZ_FIELDS;
            }
        } else if (id == 12 && (n < 4 || zip_32 (p) != crc32 (0, p + 4, n - 4)))
            uz_say (" bad CRC for extended attributes\n");
        p += n;
        left -= n;
    }
    return UZ_OK;
}

/* Test one file or take it out. */
static int
uz_file (struct zip_entry *e, uint64_t number)
{
    static struct zip_source source;
    unsigned char h[ZIP_LOCAL_SIZE], *more = NULL, head[12];
    static int64_t other;
    uint64_t at = e->offset + (uint64_t) uz_end.extra, data;
    size_t more_size, got = zip_read (&uz_in, at, h, sizeof h);
    int status = UZ_OK, rc, parents, is_folder, link, made;
    char *path = NULL, *name = e->name;
    if (uz_span_has (at)) return uz_overlap ();
    if (number == 1) other = 0;
    if (got < sizeof h || zip_32 (h) != ZIP_LOCAL) {
        const char *why = !got ? (at < 8192 ? "EOF" : "lseek") : got < 4 || zip_32 (h) != ZIP_LOCAL ? "local header sig" : "EOF";
        uz_say ("file #%llu:  bad zipfile offset (%s):  %lld\n", (unsigned long long) number, why, (long long) at);
        uz.offset_status = got ? UZ_ERROR : UZ_SEVERE;
        if (!got || !(uz_end.extra ? number == 1 : other)) return uz.offset_status;
        /* The offsets may count the bytes in front, or not, for this file and those after it. */
        uz_say ("  (attempting to re-compensate)\n");
        if (uz_end.extra) {
            other = uz_end.extra;
            uz_end.extra = 0;
        } else uz_end.extra = other;
        uint64_t before = at;
        at = e->offset + (uint64_t) uz_end.extra;
        if (uz_span_has (at)) return uz_overlap ();
        got = zip_read (&uz_in, at, h, sizeof h);
        if (got < sizeof h || zip_32 (h) != ZIP_LOCAL) {
            uz_say ("file #%llu:  bad zipfile offset (%s):  %lld\n", (unsigned long long) number, why, (long long) before);
            return uz.offset_status = UZ_SEVERE;
        }
        status = UZ_ERROR;
    }
    if ((zip_16 (h + 6) ^ e->flags) & ZIP_FLAG_UTF8) {
        uz_say ("file #%llu (%s):\n         mismatch between local and central GPF bit 11 (\"UTF-8\"),\n"
                "         continuing with central flag (IsUTF8 = %d)\n", (unsigned long long) number, uz_show (name),
                !!(e->flags & ZIP_FLAG_UTF8));
        if (status < UZ_WARN) status = UZ_WARN;
    }
    more_size = zip_16 (h + 28);
    data = at + sizeof h + zip_16 (h + 26) + more_size;
    more = xmalloc (more_size + 1);
    if (zip_read (&uz_in, data - more_size, more, more_size) != more_size) more_size = 0;
    /* What stands before the data counts, unless it was not known yet when that was written. */
    if (!(zip_16 (h + 6) & ZIP_FLAG_LATER)) {
        size_t n;
        const unsigned char *p = zip_field (more, more_size, 1, &n);
        e->method = zip_16 (h + 8);
        e->crc = zip_32 (h + 14);
        e->packed = zip_32 (h + 18);
        e->size = zip_32 (h + 22);
        if (p && e->size == 0xffffffff && n >= 8) e->size = zip_64 (p), p += 8, n -= 8;
        if (p && e->packed == 0xffffffff && n >= 8) e->packed = zip_64 (p);
    }
    rc = uz_check_name (e, at + sizeof h, zip_16 (h + 26));
    if (rc > status) status = rc;
    if (!zip_method_known (e->method)) {
        if (uz.test && !uz.quiet) printf ("    testing: %-22s  ", uz_show (name));
        uz_say ("%s:  unknown compression method\n", uz_show (name));
        free (more);
        return status > UZ_WARN ? status : UZ_WARN;
    }
    uint64_t net = e->packed - (e->flags & ZIP_FLAG_SECRET && e->packed >= 12 ? 12 : 0);
    if (!e->method && net != e->size) {
        uz_say ("%s:  ucsize %llu <> csize %llu for STORED entry\n         continuing with \"compressed\" size value\n", uz_show (name),
                (unsigned long long) e->size, (unsigned long long) net);
        if (status < UZ_WARN) status = UZ_WARN;
    }
    zip_source_start (&source, &uz_in, data, e->packed);
    struct zip_keys keys;
    if (e->flags & ZIP_FLAG_SECRET) {
        if (zip_read (&uz_in, data, head, 12) != 12 || e->packed < 12) rc = UZ_WRONG_PASSWORD;
        else rc = uz_open_lock (e, head, &keys);
        if (rc) {
            if (rc == UZ_NO_PASSWORD || !uz.quiet)
                uz_say ("   skipping: %-22s  %s\n", uz_show (name), rc == UZ_NO_PASSWORD ? "unable to get password" : "incorrect password");
            uz.locked += rc != UZ_NO_PASSWORD;
            free (more);
            return rc == UZ_NO_PASSWORD ? rc : status;
        }
        source.keys = &keys;
        source.at += 12;
        source.left -= 12;
    }
    struct uz_more m = { 0 };
    size_t n;
    uz_read_more (more, more_size, &m);
    if (e->bad_utf8_sum && zip_field (more, more_size, 0x7075, &n)) uz_say ("\nwarning:  Unicode Path checksum invalid\n");
    if (!uz.test) free (more);
    if (!m.exact) m.changed = uz_dos_time (e->date, e->time), m.seen_access = 0;
    struct uz_out out = { .fd = -1 };
    int to_disk = !uz.test && !uz.to_screen;
    link = 0;
    if (to_disk) {
        if (*name == '/') {
            uz_say ("warning:  stripped absolute path spec from %s\n", uz_show (name));
            while (*name == '/') name++;
            if (status < UZ_WARN) status = UZ_WARN;
        }
        if (e->backslashes) {
            static const char *warned;
            if (warned != uz.archive) uz_say ("warning:  %s appears to use backslashes as path separators\n", uz.archive);
            warned = uz.archive;
            for (char *c = name; *c; c++)
                if (*c == '\\') *c = '/';
            if (status < UZ_WARN) status = UZ_WARN;
        }
        for (int renamed = 0;;) {
            free (path);
            path = uz_place (name, &parents, &is_folder);
            /* With -q the status does not tell of it either, as in Debian. */
            if (parents && !uz.outside && !uz.quiet) {
                printf ("warning:  skipped \"../\" path component(s) in %s\n", uz_show (name));
                if (status < UZ_WARN) status = UZ_WARN;
            }
            if (is_folder && (uz.no_paths || !path)) {
                free (path);
                return status;
            }
            if (!path) {
                uz_say ("mapname:  conversion of %s failed\n", uz_show (name));
                return UZ_ERROR;
            }
            rc = uz_folders (path, name, &made);
            if (rc) {
                free (path);
                return rc == UZ_FOLDER ? status : rc;
            }
            if (is_folder) {
                if (made) {
                    struct uz_later *l = uz_do_later (path);
                    l->mode = uz_entry_mode (e);
                    l->more = m;
                    if (!uz.quiet) printf ("   creating: %s\n", uz_show (path));
                }
                free (path);
                return status;
            }
            struct stat st;
            int there = !lstat (path, &st);
            if (!there) {
                if (uz.freshen && !renamed) {
                    free (path);
                    return status;
                }
                break;
            }
            int newer = 0;
            if (S_ISLNK (st.st_mode)) {
                struct stat real;
                if (!uz.quiet && !uz.always)
                    printf ("%s exists and is a symbolic link%s.\n", uz_show (path), stat (path, &real) ? " with no real file" : "");
            } else {
                /* The clock of DOS counts in steps of two seconds. */
                time_t disk = st.st_mtime + (m.exact ? 0 : st.st_mtime & 1);
                newer = disk >= m.changed;
            }
            if (uz.never || ((uz.freshen || uz.update) && newer && !renamed)) {
                free (path);
                return status;
            }
            if (uz.always || uz.backup) break;
            char *other = NULL;
            int answer = uz_ask (path, &other);
            if (answer == 'n') {
                if (uz.gave_up && status < UZ_WARN) status = UZ_WARN;
                uz.gave_up = 0;
                free (path);
                return status;
            }
            if (answer == 'y') break;
            name = other;
            renamed = 1;
        }
        link = (e->made_host == 3 || e->made_host == 2 || e->made_host == 5 || e->made_host == 16 || e->made_host == 30) &&
               S_ISLNK (e->attributes >> 16) && e->size;
        struct stat st;
        if (!lstat (path, &st)) {
            int bad = 0;
            if (uz.backup && !S_ISDIR (st.st_mode)) {
                size_t n = strlen (path);
                char *old = xmalloc (n + 8);
                sprintf (old, "%s~", path);
                for (int i = 1; !uz.always && i < 100000 && !lstat (old, &st); i++) sprintf (old + n, "~%d", i);
                bad = rename (path, old);
                free (old);
            } else bad = unlink (path);
            if (bad) {
                int error = S_ISDIR (st.st_mode) ? EISDIR : errno;
                uz_say ("error:  cannot delete old %s\n        %s\n", uz_show (path), strerror (error));
                free (path);
                return UZ_DISK;
            }
        }
        out.fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0666);
        if (out.fd < 0) {
            uz_say ("error:  cannot create %s\n        %s\n", uz_show (path), strerror (errno));
            free (path);
            return UZ_DISK;
        }
        if (link) {
            out.target = xmalloc (1);
            *out.target = 0;
        }
    } else if (uz.to_screen) out.fd = STDOUT_FILENO;
    const char *shown = path ? path : name;
    static const char *const verbs[] = { "extracting", "unshrinking", "", "", "", "", "exploding", "", "inflating", "inflating", "", "", "bunzipping" };
    static const char *const tools[] = { "", "unshrink", "", "", "", "", "explode", "", "inflate", "inflate", "", "", "bunzip" };
    int loud = !uz.quiet, tagged = uz.text == 1 && !uz.test && !link;
    out.text = !link && !uz.test && (uz.text > 1 || (uz.text && e->inside & 1));
    if (loud) {
        printf ("%11s: %-22s  ", uz.test ? "testing" : link ? "linking" : verbs[e->method], uz_show (shown));
        if (tagged) fputs (!e->size && !e->method ? "[empty] " : e->inside & 1 ? "[text]  " : "[binary]", stdout);
        if (uz.to_screen) putchar ('\n');
    }
    rc = zip_unpack (&source, e, uz_sink, &out);
    if (bos_stopped ()) {
        if (path) unlink (path);
        fflush (stdout);
        _exit (UZ_STOPPED);
    }
    uz.tested++;
    uint64_t end = source.at - source.held;
    if (zip_16 (h + 6) & ZIP_FLAG_LATER) {
        /* The descriptor, with or without its optional signature, belongs
           to this member too. It must not alias a header or directory. */
        unsigned char mark[4];
        int big = zip_32 (h + 18) == UINT32_MAX || zip_32 (h + 22) == UINT32_MAX ||
                  e->size >= UINT32_MAX || e->packed >= UINT32_MAX;
        if (zip_read (&uz_in, end, mark, 4) == 4 && zip_32 (mark) == 0x08074b50) end += 4;
        end += big ? 20 : 12;
    }
    if (uz_span_add (at, end)) status = UZ_OVERLAP;
    if (rc == ZIP_STOPPED && out.error) {
        uz_say ("\n%s:  write error (disk full?).  Continue? (y/n/^C) ", uz_show (shown));
        uz_say ("\n");
        close (out.fd);
        free (path);
        return UZ_DISK;
    }
    if (rc == ZIP_STOPPED) _exit (bos_finish_output (UZ_DISK));
    int overlap = status == UZ_OVERLAP;
    if (rc == ZIP_WRONG || rc == ZIP_NO_ROOM || (rc == ZIP_ENDED && e->method)) {
        const char *why = rc == ZIP_NO_ROOM ? "not enough memory to " : "invalid compressed data to ";
        if (loud) uz_say ("\n  error:  %s%s\n", why, tools[e->method]);
        else uz_say ("  error:  %s%s %s\n", why, tools[e->method], uz_show (shown));
        if (status < UZ_ERROR) status = UZ_ERROR;
    } else if (out.crc != e->crc) {
        if (!loud) uz_say ("%-22s ", uz_show (shown));
        uz_say (" bad CRC %08lx  (should be %08lx)\n", (unsigned long) out.crc, (unsigned long) e->crc);
        status = UZ_ERROR;
    } else if (uz.test) {
        int fields = uz_test_fields (more, more_size, name);
        if (fields > status) status = fields;
        if (!fields && loud) puts (" OK");
    } else if (loud && !link) putchar ('\n');
    if (uz.test) free (more);
    if (overlap) status = uz_overlap ();
    if (path) {
        if (link && status >= UZ_ERROR) {
            close (out.fd);
            unlink (path);
            free (out.target);
        } else if (link) {
            struct uz_later *l = uz_do_later (path);
            struct stat st;
            out.target[out.target_size] = 0;
            l->target = out.target;
            l->link = 1;
            if (!fstat (out.fd, &st)) {
                l->dev = st.st_dev;
                l->ino = st.st_ino;
            }
            if (loud) printf ("-> %s \n", uz_show (l->target));
            close (out.fd);
        } else {
            if (uz.owners && m.owned && fchown (out.fd, m.uid, m.gid) < 0)
                uz_say (" (warning) cannot set UID %lu and/or GID %lu for %s\n          %s\n", (unsigned long) m.uid, (unsigned long) m.gid,
                        uz_show (path), strerror (errno));
            if (uz.no_times < 2) uz_set_times (out.fd, path, &m);
            if (fchmod (out.fd, uz_entry_mode (e)) < 0)
                uz_say ("fchmod (file attributes) error: %s\n", strerror (errno));
            if (close (out.fd) < 0) {
                uz_say ("%s:  write error (disk full?)\n", uz_show (path));
                status = UZ_DISK;
            }
        }
        free (path);
    }
    return status;
}

static int
uz_later_order (const void *a, const void *b)
{
    return strcmp (((const struct uz_later *) b)->path, ((const struct uz_later *) a)->path);
}

/* Links first, as some may be wanted in folders that nobody may write to; then the folders, from the inside out. */
static void
uz_finish_laters (void)
{
    int links = 0;
    struct stat st;
    for (size_t i = 0; i < uz_nlaters; i++) {
        struct uz_later *l = &uz_laters[i];
        if (!l->link) continue;
        if (!links++ && !uz.quiet) puts ("finishing deferred symbolic links:");
        if (lstat (l->path, &st) < 0 || !S_ISREG (st.st_mode) || st.st_dev != l->dev || st.st_ino != l->ino || st.st_size) {
            uz_say ("warning:  deferred symlink (%s) failed:\n          invalid placeholder file\n", uz_show (l->path));
            continue;
        }
        unlink (l->path);
        if (!uz.quiet) printf ("  %-22s -> %s\n", uz_show (l->path), uz_show (l->target));
        if (symlink (l->target, l->path) < 0) uz_say ("symlink error: %s\n", strerror (errno));
    }
    if (uz_nlaters) qsort (uz_laters, uz_nlaters, sizeof *uz_laters, uz_later_order);
    for (size_t i = 0; i < uz_nlaters; i++) {
        struct uz_later *l = &uz_laters[i];
        if (!l->link) {
            if (uz.owners && l->more.owned && chown (l->path, l->more.uid, l->more.gid) < 0)
                uz_say (" (warning) cannot set UID %lu and/or GID %lu for %s\n          %s\n", (unsigned long) l->more.uid,
                        (unsigned long) l->more.gid, uz_show (l->path), strerror (errno));
            if (!uz.no_times) uz_set_times (-1, l->path, &l->more);
            if (chmod (l->path, l->mode) < 0) uz_say ("warning:  cannot set permissions for %s\n          %s\n", uz_show (l->path), strerror (errno));
        }
        free (l->path);
        free (l->target);
    }
    uz_nlaters = 0;
}

/* Say why an entry cannot be read, before any of its group is. */
static int
uz_can_read (const struct zip_entry *e)
{
    enum { MOST = 46 };
    int known = zip_method_known (e->method), loud = !uz.quiet;
    if (e->need_version > MOST) {
        if (loud)
            uz_say ("   skipping: %-22s  need %s compat. v%u.%u (can do v%u.%u)\n", uz_show (e->name), e->need_host == 2 ? "VMS" : "PK",
                    e->need_version / 10, e->need_version % 10, MOST / 10u, MOST % 10u);
        return 0;
    }
    if (!known) {
        static const char *const names[] = { "", "", "reduce", "reduce", "reduce", "reduce", "", "tokenize", "", "", "DCL implode", "", "",
                                             "", "LZMA" };
        const char *name = e->method < 15 ? names[e->method] : e->method == 18 ? "IBM/Terse" : e->method == 19 ? "IBM LZ77" :
                           e->method == 97 ? "WavPack" : e->method == 98 ? "PPMd" : "";
        if (loud && *name) uz_say ("   skipping: %-22s  `%s' method not supported\n", uz_show (e->name), name);
        else if (loud) uz_say ("   skipping: %-22s  unsupported compression method %u\n", uz_show (e->name), e->method);
        return 0;
    }
    return 1;
}

static int
uz_extract (void)
{
    enum { GROUP = 64 };
    struct zip_entry group[GROUP];
    uint64_t at = uz_end.offset + (uint64_t) uz_end.extra, number = 0;
    int status = UZ_OK, broken = 0;
    uz_nspans = 0;
    uz.tested = uz.skipped = uz.locked = 0;
    if (!uz.test && !uz.to_screen && uz_root ()) return UZ_ERROR;
    if (uz.short_of_bytes) return uz_overlap ();
    uz_span_add (at, uz_end.at + ZIP_END_SIZE);
    for (uint64_t i = 0; i < uz_end.entries && !broken;) {
        int n = 0;
        for (; n < GROUP && i < uz_end.entries; i++) {
            struct zip_entry *e = &group[n];
            if (zip_next_entry (&uz_in, &at, e)) {
                broken = uz_bad_entry (i + 1);
                break;
            }
            uz_make_name (e);
            if (!uz_chosen (e->name)) zip_entry_free (e);
            else if (!uz_can_read (e)) {
                uz.skipped++;
                zip_entry_free (e);
            } else n++;
        }
        for (int k = 0; k < n; k++) {
            int rc = broken == UZ_OVERLAP ? 0 : uz_file (&group[k], ++number);
            zip_entry_free (&group[k]);
            if (rc == UZ_OVERLAP) broken = rc;
            /* Of the offsets that were wrong the last one counts. */
            if (uz.offset_status && status <= UZ_SEVERE) status = uz.offset_status;
            uz.offset_status = 0;
            if (rc > status) status = rc;
        }
    }
    uz_finish_laters ();
    if (broken == UZ_OVERLAP) return UZ_OVERLAP;
    if (broken > status) status = broken;
    if (status <= UZ_WARN) {
        int rc = uz_check_end (at);
        if (rc > status) status = rc;
    }
    for (int i = 0; i < uz.nwanted; i++)
        if (!uz.wanted_seen[i]) {
            uz_say ("caution: filename not matched:  %s\n", uz.wanted[i]);
            if (status <= UZ_WARN) status = UZ_NO_FILES;
        }
    for (int i = 0; i < uz.nleft_out; i++)
        if (!uz.left_out_seen[i]) uz_say ("caution: excluded filename not matched:  %s\n", uz.left_out[i]);
    if (uz.test && uz.quiet < 2) {
        uint64_t good = number - uz.locked;
        if (status) uz_say ("At least one %serror was detected in %s.\n", status == UZ_WARN ? "warning-" : "", uz.archive);
        else if (!good) uz_say ("Caution:  zero files tested in %s.\n", uz.archive);
        else if (!uz.nwanted && !uz.nleft_out && !(uz.skipped + uz.locked)) uz_say ("No errors detected in compressed data of %s.\n", uz.archive);
        else uz_say ("No errors detected in %s for the %llu file%s tested.\n", uz.archive, (unsigned long long) good, good == 1 ? "" : "s");
        if (uz.skipped)
            uz_say ("%u file%s skipped because of unsupported compression or encoding.\n", uz.skipped, uz.skipped == 1 ? "" : "s");
        if (uz.locked) uz_say ("%u file%s skipped because of incorrect password.\n", uz.locked, uz.locked == 1 ? "" : "s");
    }
    if (status <= UZ_WARN) {
        uint64_t all = number + uz.skipped;
        if (!all) status = UZ_NO_FILES;
        else if (uz.skipped) status = UZ_CANNOT;
        else if (uz.locked) status = uz.locked == all ? UZ_WRONG_PASSWORD : UZ_WARN;
    }
    return status;
}
#endif
