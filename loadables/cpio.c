/* SPDX-License-Identifier: MIT */
/* cpio: copy files to and from archives.  Written for bash-os from the
   manual, the descriptions of the formats and the observed behaviour of
   GNU cpio 2.15. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "chown-operand.h"
#include "file-mode-string.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "run-apart.h"

enum { CPIO_NONE, CPIO_BIN, CPIO_ODC, CPIO_NEWC, CPIO_CRC, CPIO_TAR, CPIO_USTAR };
enum { CPIO_BUFFER = 1 << 18, CPIO_NAME_MAX = 1 << 20 };
enum { CPIO_WARN_TRUNCATE = 1 };

struct cpio_entry {
    char *name, *link;          /* LINK: what a symbolic link or a tar link says */
    unsigned mode, uid, gid, nlink, checksum;
    long long mtime;
    unsigned long long ino, size;
    unsigned major, minor, rmajor, rminor;
    int hard;                   /* a link of a tar archive */
};

/* A name that waits: for the data of its inode, or for the end of the run. */
struct cpio_waiting { struct cpio_entry e; char *path; dev_t dev; ino_t held; struct cpio_waiting *next; };

/* Where an inode was written to first. */
struct cpio_inode { unsigned long long ino; unsigned major, minor; char *name; unsigned long number; struct cpio_inode *next; };
enum { CPIO_HASH = 4096 };

static struct {
    /* options */
    int mode, format, format_set, append, null, reset, link, follow, make, times, uncond, list, rename;
    int swap_bytes, swap_halves, sparse, crc_only, to_stdout, not_matching, numeric, quiet, verbose, dot;
    int no_chown, owner_set, ignore_dev, ignore_dirnlink, renumber, absolute, relative, warn, force_local;
    unsigned long long io;
    const char *file, *in_name, *out_name, *directory, *batch, *pattern_file;
    uid_t uid;
    gid_t gid;
    const char **pattern;
    size_t patterns;
    mode_t umask;
    int status, dots;
    /* the archive that is read */
    int in, in_seeks, swapped;
    unsigned char *buf;
    size_t have, at;
    unsigned long long in_start, in_pos, in_mark;       /* bytes taken; the end of the last block that was needed */
    int in_eof;
    /* the archive that is written */
    int out;
    unsigned char *obuf;
    size_t oused;
    unsigned long long written;
    struct cpio_waiting *waiting, *later;
    struct cpio_waiting *links;         /* symbolic links that are made at the end */
    struct cpio_waiting *made;          /* folders of -d, that may still be told of */
    struct cpio_inode *inode[CPIO_HASH];
    unsigned long numbers;
    FILE *tty_in, *tty_out, *names;
    WORD_LIST *words;
} cp = { 0 };

/* ---- Messages ---- */

static void __attribute__ ((format (printf, 1, 2)))
cpio_say (const char *format, ...)
{
    va_list ap;
    fputs ("cpio: ", stderr);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    putc ('\n', stderr);
}

#define cpio_bad(...) (cpio_say (__VA_ARGS__), cp.status = 2)

static void __attribute__ ((noreturn))
cpio_end (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

#define cpio_die(...) do { cpio_say (__VA_ARGS__); cpio_end (2); } while (0)

static void __attribute__ ((noreturn))
cpio_hint (int status)
{
    fputs ("Try 'cpio --help' or 'cpio --usage' for more information.\n", stderr);
    cpio_end (status);
}

#define cpio_usage_error(...) do { cpio_say (__VA_ARGS__); cpio_hint (2); } while (0)

static char *
cpio_join (const char *a, const char *b, const char *c)
{
    char *s = xmalloc (strlen (a) + strlen (b) + strlen (c) + 1);
    strcpy (stpcpy (stpcpy (s, a), b), c);
    return s;
}

/* A file was dealt with: its name, a dot, or nothing. */
static void
cpio_done_with (const char *name)
{
    if (cp.verbose) fprintf (stderr, "%s\n", name);
    if (cp.dot) { putc ('.', stderr); cp.dots = 1; }
}

static void
cpio_blocks (unsigned long long bytes)
{
    if (cp.dot) putc ('\n', stderr);
    if (cp.quiet) return;
    unsigned long long n = (bytes + cp.io - 1) / cp.io;
    fprintf (stderr, "%llu block%s\n", n, n == 1 ? "" : "s");
}

/* ---- Reading an archive ---- */

/* Make N bytes ready, N being no more than the buffer: how many there are.
   From a pipe no more is taken than whole blocks that are needed, so that
   another program finds what follows. */
static size_t
cpio_peek (size_t n)
{
    unsigned long long end = cp.in_pos + n;
    while (cp.have - cp.at < n && !cp.in_eof) {
        if (cp.at) {
            memmove (cp.buf, cp.buf + cp.at, cp.have - cp.at);
            cp.have -= cp.at;
            cp.at = 0;
        }
        unsigned long long got = cp.in_pos + cp.have, whole = (end + cp.io - 1) / cp.io * cp.io;
        size_t want = CPIO_BUFFER - cp.have;
        if (!cp.in_seeks && want > whole - got) want = whole - got;
        ssize_t r = read (cp.in, cp.buf + cp.have, want);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) cpio_die ("read error: %s", strerror (errno));
        if (!r) cp.in_eof = 1;
        cp.have += (size_t) r;
    }
    size_t there = cp.have - cp.at;
    if (there > n) there = n;
    unsigned long long mark = (cp.in_pos + there + cp.io - 1) / cp.io * cp.io, all = cp.in_pos + (cp.have - cp.at);
    if (mark > all && cp.in_eof) mark = all;
    if (mark > cp.in_mark) cp.in_mark = mark;
    return there;
}

static void
cpio_take (size_t n)
{
    cp.at += n;
    cp.in_pos += n;
}

static void
cpio_need (void *to, size_t n)
{
    unsigned char *p = to;
    while (n) {
        size_t part = n < CPIO_BUFFER / 2 ? n : CPIO_BUFFER / 2;
        if (cpio_peek (part) < part) cpio_die ("premature end of file");
        if (p) { memcpy (p, cp.buf + cp.at, part); p += part; }
        cpio_take (part);
        n -= part;
    }
}

static void
cpio_skip (unsigned long long n)
{
    /* Over much of a file one can jump. */
    if (cp.in_seeks && n > 4 * CPIO_BUFFER) {
        struct stat st;
        unsigned long long to = cp.in_pos + n - CPIO_BUFFER;
        if (!fstat (cp.in, &st) && (unsigned long long) st.st_size > cp.in_start + to
            && lseek (cp.in, (off_t) (cp.in_start + to), SEEK_SET) >= 0) {
            cp.have = cp.at = 0;
            cp.in_pos = to;
            n = CPIO_BUFFER;
        }
    }
    while (n) {
        size_t part = n < CPIO_BUFFER / 2 ? (size_t) n : CPIO_BUFFER / 2;
        cpio_need (NULL, part);
        n -= part;
    }
}

static unsigned
cpio_data_pad (unsigned long long size)
{
    switch (cp.format) {
        case CPIO_BIN: return size & 1;
        case CPIO_NEWC: case CPIO_CRC: return -size & 3;
        case CPIO_TAR: case CPIO_USTAR: return -size & 511;
    }
    return 0;
}

static void
cpio_skip_data (const struct cpio_entry *e)
{
    if (!e->link) cpio_skip (e->size + cpio_data_pad (e->size));
}

/* The archive is read to its end: leave the rest to who reads after us. */
static void
cpio_read_end (void)
{
    if (cp.in_seeks) lseek (cp.in, (off_t) (cp.in_start + cp.in_mark), SEEK_SET);
}

static unsigned long long
cpio_number (const unsigned char *s, size_t n, int base)
{
    unsigned long long v = 0;
    size_t i = 0;
    int tar = base == 8 && (cp.format == CPIO_TAR || cp.format == CPIO_USTAR);
    if (tar && (s[0] & 0x80)) {         /* a large number of GNU tar */
        v = s[0] & 0x3f;
        for (i = 1; i < n; i++) v = v << 8 | s[i];
        return v;
    }
    if (tar) while (i < n && s[i] == ' ') i++;
    for (; i < n; i++) {
        int c = s[i], d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : 99;
        if (d >= base) {
            if (!tar || (c && c != ' ')) cpio_say ("Malformed number %.*s", (int) n, (const char *) s);
            break;
        }
        v = v * (unsigned) base + (unsigned) d;
    }
    return v;
}

static unsigned
cpio_tar_sum (const unsigned char *h)
{
    unsigned sum = 0;
    for (int i = 0; i < 512; i++) sum += i >= 148 && i < 156 ? ' ' : h[i];
    return sum;
}

static int
cpio_is_tar (const unsigned char *h)
{
    int i = 148;
    unsigned v = 0;
    while (i < 156 && h[i] == ' ') i++;
    if (i == 156 || h[i] < '0' || h[i] > '7') return 0;
    for (; i < 156 && h[i] >= '0' && h[i] <= '7'; i++) v = v * 8 + (h[i] - '0');
    return v == cpio_tar_sum (h);
}

/* Which format begins at P, where at least six bytes are. */
static int
cpio_magic (const unsigned char *p)
{
    if (!memcmp (p, "070701", 6)) return CPIO_NEWC;
    if (!memcmp (p, "070702", 6)) return CPIO_CRC;
    if (!memcmp (p, "070707", 6)) return CPIO_ODC;
    if ((p[0] == 0xc7 && p[1] == 0x71) || (p[0] == 0x71 && p[1] == 0xc7)) return CPIO_BIN;
    return CPIO_NONE;
}

static void
cpio_read_name (struct cpio_entry *e, unsigned long long size)
{
    if (size > CPIO_NAME_MAX) cpio_die ("malformed header: file name of %llu bytes", size);
    e->name = xmalloc (size + 1);
    e->name[size] = 0;
    cpio_need (e->name, size);
    if (!size) cpio_say ("malformed header: file name of zero length");
    else if (e->name[size - 1]) cpio_say ("malformed header: file name is not nul-terminated");
}

static void
cpio_free (struct cpio_entry *e)
{
    free (e->name);
    free (e->link);
    memset (e, 0, sizeof *e);
}

/* The next header of a tar archive: 0 at its end. */
static int
cpio_read_tar (struct cpio_entry *e)
{
    unsigned char h[512];
    for (;; cpio_say ("invalid header: checksum error")) {
        int i = 0;
        cpio_need (h, 512);
        while (i < 512 && !h[i]) i++;
        if (i == 512) return 0;
        if (cpio_is_tar (h)) break;
    }
    int posix = !memcmp (h + 257, "ustar", 6);
    char name[160 + 100 + 2] = "", link[101] = "", user[33] = "", group[33] = "";
    if (posix && h[345]) snprintf (name, sizeof name, "%.155s/", h + 345);
    snprintf (name + strlen (name), 101, "%.100s", h);
    memcpy (link, h + 157, 100);
    memcpy (user, h + 265, 32);
    memcpy (group, h + 297, 32);
    e->name = savestring (name);
    e->mode = (unsigned) cpio_number (h + 100, 8, 8) & 07777;
    e->uid = (unsigned) cpio_number (h + 108, 8, 8);
    e->gid = (unsigned) cpio_number (h + 116, 8, 8);
    e->size = cpio_number (h + 124, 12, 8);
    e->mtime = (long long) cpio_number (h + 136, 12, 8);
    e->nlink = 1;
    if (!memcmp (h + 257, "ustar", 5)) {
        struct passwd *pw = *user ? getpwnam (user) : NULL;
        struct group *gr = *group ? getgrnam (group) : NULL;
        if (pw) e->uid = pw->pw_uid;
        if (gr) e->gid = gr->gr_gid;
        if (h[156] == '3' || h[156] == '4') {
            e->rmajor = (unsigned) cpio_number (h + 329, 8, 8);
            e->rminor = (unsigned) cpio_number (h + 337, 8, 8);
        }
    }
    size_t len = strlen (name);
    switch (h[156]) {
        case '1': e->hard = 1; e->link = savestring (link); e->mode |= S_IFREG; e->size = 0; break;
        case '2': e->link = savestring (link); e->mode |= S_IFLNK; e->size = 0; break;
        case '3': e->mode |= S_IFCHR; e->size = 0; break;
        case '4': e->mode |= S_IFBLK; e->size = 0; break;
        case '5': e->mode |= S_IFDIR; e->size = 0; break;
        case '6': e->mode |= S_IFIFO; e->size = 0; break;
        default:
            if (!h[156] && len && name[len - 1] == '/') { e->mode |= S_IFDIR; e->size = 0; }
            else e->mode |= S_IFREG;
    }
    return 1;
}

/* The next header: 0 at the end of the archive. */
static int
cpio_read_header (struct cpio_entry *e)
{
    unsigned char h[110];
    unsigned long long junk = 0, name_size;
    memset (e, 0, sizeof *e);

    if (!cp.format) {
        for (;; cpio_take (1), junk++) {
            if (cpio_peek (6) < 6) cpio_die ("premature end of archive");
            if ((cp.format = cpio_magic (cp.buf + cp.at))) break;
            if (cpio_peek (512) == 512 && cpio_is_tar (cp.buf + cp.at)) {
                cp.format = !memcmp (cp.buf + cp.at + 257, "ustar", 6) ? CPIO_USTAR : CPIO_TAR;
                break;
            }
        }
    }
    if (cp.format == CPIO_TAR || cp.format == CPIO_USTAR) {
        if (junk) cpio_say ("warning: skipped %llu byte%s of junk", junk, junk == 1 ? "" : "s");
        return cpio_read_tar (e);
    }
    for (;; cpio_take (1), junk++) {
        if (cpio_peek (6) < 6) cpio_die ("premature end of file");
        if (cpio_magic (cp.buf + cp.at) == cp.format) break;
    }
    if (junk) cpio_say ("warning: skipped %llu byte%s of junk", junk, junk == 1 ? "" : "s");

    if (cp.format == CPIO_BIN) {
        unsigned v[13];
        cpio_need (h, 26);
        cp.swapped = h[0] == 0x71;
        for (int i = 0; i < 13; i++) v[i] = cp.swapped ? h[2 * i] << 8 | h[2 * i + 1] : h[2 * i] | h[2 * i + 1] << 8;
        e->major = major (v[1]); e->minor = minor (v[1]);
        e->ino = v[2]; e->mode = v[3]; e->uid = v[4]; e->gid = v[5]; e->nlink = v[6];
        e->rmajor = major (v[7]); e->rminor = minor (v[7]);
        e->mtime = (long long) ((unsigned long long) v[8] << 16 | v[9]);
        name_size = v[10];
        e->size = (unsigned long long) v[11] << 16 | v[12];
        cpio_read_name (e, name_size);
        cpio_need (NULL, name_size & 1);
    } else if (cp.format == CPIO_ODC) {
        cpio_need (h, 76);
        unsigned dev = (unsigned) cpio_number (h + 6, 6, 8);
        e->major = major (dev); e->minor = minor (dev);
        e->ino = cpio_number (h + 12, 6, 8);
        e->mode = (unsigned) cpio_number (h + 18, 6, 8);
        e->uid = (unsigned) cpio_number (h + 24, 6, 8);
        e->gid = (unsigned) cpio_number (h + 30, 6, 8);
        e->nlink = (unsigned) cpio_number (h + 36, 6, 8);
        dev = (unsigned) cpio_number (h + 42, 6, 8);
        e->rmajor = major (dev); e->rminor = minor (dev);
        e->mtime = (long long) cpio_number (h + 48, 11, 8);
        name_size = cpio_number (h + 59, 6, 8);
        e->size = cpio_number (h + 65, 11, 8);
        cpio_read_name (e, name_size);
    } else {
        unsigned v[13];
        cpio_need (h, 110);
        for (int i = 0; i < 13; i++) v[i] = (unsigned) cpio_number (h + 6 + 8 * i, 8, 16);
        e->ino = v[0]; e->mode = v[1]; e->uid = v[2]; e->gid = v[3]; e->nlink = v[4]; e->mtime = v[5]; e->size = v[6];
        e->major = v[7]; e->minor = v[8]; e->rmajor = v[9]; e->rminor = v[10]; e->checksum = v[12];
        name_size = v[11];
        cpio_read_name (e, name_size);
        cpio_need (NULL, -(110 + name_size) & 3);
    }
    if (!strcmp (e->name, "TRAILER!!!")) {
        cpio_free (e);
        return 0;
    }
    if (S_ISLNK (e->mode)) {
        if (e->size > CPIO_NAME_MAX) cpio_die ("malformed header: link of %llu bytes", e->size);
        e->link = xmalloc (e->size + 1);
        e->link[e->size] = 0;
        cpio_need (e->link, e->size);
        cpio_need (NULL, cpio_data_pad (e->size));
    }
    return 1;
}

/* ---- Writing an archive ---- */

static void
cpio_write_all (int fd, const void *data, size_t n)
{
    const char *p = data;
    while (n) {
        ssize_t w = write (fd, p, n);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) cpio_die ("write error: %s", strerror (w ? errno : ENOSPC));
        p += w;
        n -= (size_t) w;
    }
}

static void
cpio_put (const void *data, size_t n)
{
    const unsigned char *p = data;
    /* Whole blocks go out, as a tape wants them. */
    size_t room = cp.io < CPIO_BUFFER ? CPIO_BUFFER / cp.io * cp.io : CPIO_BUFFER;
    cp.written += n;
    while (n) {
        size_t part = room - cp.oused < n ? room - cp.oused : n;
        if (p) { memcpy (cp.obuf + cp.oused, p, part); p += part; }
        else memset (cp.obuf + cp.oused, 0, part);
        cp.oused += part;
        n -= part;
        if (cp.oused == room) {
            cpio_write_all (cp.out, cp.obuf, room);
            cp.oused = 0;
        }
    }
}

static void
cpio_zeros (unsigned long long n)
{
    while (n) {
        size_t part = n < CPIO_BUFFER ? (size_t) n : CPIO_BUFFER;
        cpio_put (NULL, part);
        n -= part;
    }
}

/* Whether VALUE fits into a field: a warning, or with FIELD an error. */
static int
cpio_fits (const char *name, const char *field, unsigned long long value, unsigned long long most)
{
    if (value <= most) return 1;
    cpio_say ("%s: value %s %llu out of allowed range 0..%llu", name, field, value, most);
    return 0;
}

static unsigned
cpio_cut (const char *name, const char *field, unsigned long long value, unsigned most)
{
    if (value > most && (cp.warn & CPIO_WARN_TRUNCATE)) cpio_say ("%s: truncating %s", name, field);
    return (unsigned) value & most;
}

/* A header of the two tar formats. */
static int
cpio_write_tar (const struct cpio_entry *e)
{
    char h[513] = "";
    size_t len = strlen (e->name), split = 0;
    int posix = cp.format == CPIO_USTAR;

    if (e->link) {
        if (strlen (e->link) > 100) {
            cpio_say ("%s: symbolic link too long", e->name);
            return 0;
        }
        memcpy (h + 157, e->link, strlen (e->link));
    }
    if (len > 100) {
        if (posix && len <= 256)
            for (size_t i = len < 156 ? len - 1 : 155; i; i--)
                if (e->name[i] == '/' && i < len - 1) { split = i; break; }
        if (!split || len - split - 1 > 100) {
            cpio_say ("%s: file name too long", e->name);
            return 0;
        }
        memcpy (h + 345, e->name, split);
        memcpy (h, e->name + split + 1, len - split - 1);
    } else memcpy (h, e->name, len);
    if (!cpio_fits (e->name, "uid", e->uid, 07777777) || !cpio_fits (e->name, "gid", e->gid, 07777777)
        || !cpio_fits (e->name, "size", e->link ? 0 : e->size, 077777777777)
        || !cpio_fits (e->name, "mtime", (unsigned long long) e->mtime, 077777777777)) return 0;
    snprintf (h + 100, 8, "%07o", e->mode & 07777);
    snprintf (h + 108, 8, "%07o", e->uid);
    snprintf (h + 116, 8, "%07o", e->gid);
    snprintf (h + 124, 12, "%011llo", e->link ? 0 : e->size);
    snprintf (h + 136, 12, "%011llo", (unsigned long long) e->mtime);
    h[156] = e->hard ? '1' : S_ISLNK (e->mode) ? '2' : S_ISDIR (e->mode) ? '5' : S_ISCHR (e->mode) ? '3'
             : S_ISBLK (e->mode) ? '4' : S_ISFIFO (e->mode) ? '6' : '0';
    if (posix) {
        struct passwd *pw = getpwuid (e->uid);
        struct group *gr = getgrgid (e->gid);
        memcpy (h + 257, "ustar\0" "00", 8);
        if (pw) snprintf (h + 265, 32, "%s", pw->pw_name);
        else snprintf (h + 265, 32, "%u", e->uid);
        if (gr) snprintf (h + 297, 32, "%s", gr->gr_name);
        else snprintf (h + 297, 32, "%u", e->gid);
        snprintf (h + 329, 8, "%07o", e->rmajor);
        snprintf (h + 337, 8, "%07o", e->rminor);
    }
    snprintf (h + 148, 8, "%07o", cpio_tar_sum ((unsigned char *) h));
    cpio_put (h, 512);
    return 1;
}

/* Write a header, with the data of a symbolic link: 0 when it cannot be. */
static int
cpio_write_header (const struct cpio_entry *e)
{
    size_t name = strlen (e->name) + 1;
    unsigned long long size = e->size;
    char h[111];

    if (cp.format == CPIO_TAR || cp.format == CPIO_USTAR) return cpio_write_tar (e);
    if (cp.format == CPIO_BIN) {
        unsigned char b[26];
        if (!cpio_fits (e->name, "file size", size, 0xffffffff)) return 0;
        unsigned dev = cp.ignore_dev ? 0 : (unsigned) makedev (e->major, e->minor), rdev = (unsigned) makedev (e->rmajor, e->rminor);
        cpio_cut (e->name, "inode number", e->ino, 0xffff);
        unsigned v[13] = { 070707, cpio_cut (e->name, "device number", dev, 0xffff), cpio_cut (e->name, "inode number", e->ino, 0xffff),
            e->mode, cpio_cut (e->name, "uid", e->uid, 0xffff), cpio_cut (e->name, "gid", e->gid, 0xffff),
            cpio_cut (e->name, "number of links", e->nlink, 0xffff), rdev & 0xffff,
            (unsigned) ((unsigned long long) e->mtime >> 16), (unsigned) e->mtime, (unsigned) name, (unsigned) (size >> 16), (unsigned) size };
        for (int i = 0; i < 13; i++) { b[2 * i] = (unsigned char) v[i]; b[2 * i + 1] = (unsigned char) (v[i] >> 8); }
        cpio_put (b, 26);
        cpio_put (e->name, name);
        cpio_zeros (name & 1);
    } else if (cp.format == CPIO_ODC) {
        if (!cpio_fits (e->name, "file size", size, 077777777777)) return 0;
        unsigned dev = cp.ignore_dev ? 0 : (unsigned) makedev (e->major, e->minor), rdev = (unsigned) makedev (e->rmajor, e->rminor);
        /* A list of values, as the order of the warnings counts. */
        unsigned v[7] = { cpio_cut (e->name, "device number", dev, 0777777), cpio_cut (e->name, "inode number", e->ino, 0777777),
            e->mode & 0777777, cpio_cut (e->name, "uid", e->uid, 0777777), cpio_cut (e->name, "gid", e->gid, 0777777),
            cpio_cut (e->name, "number of links", e->nlink, 0777777), rdev & 0777777 };
        snprintf (h, sizeof h, "070707%06o%06o%06o%06o%06o%06o%06o%011llo%06o%011llo", v[0], v[1], v[2], v[3], v[4], v[5], v[6],
                  (unsigned long long) e->mtime & 077777777777, (unsigned) name & 0777777, size);
        cpio_put (h, 76);
        cpio_put (e->name, name);
    } else {
        if (!cpio_fits (e->name, "file size", size, 0xffffffff)) return 0;
        snprintf (h, sizeof h, "07070%c%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X", cp.format == CPIO_CRC ? '2' : '1',
                  (unsigned) e->ino, e->mode, e->uid, e->gid, e->nlink, (unsigned) e->mtime, (unsigned) size,
                  cp.ignore_dev ? 0 : e->major, cp.ignore_dev ? 0 : e->minor, e->rmajor, e->rminor, (unsigned) name, e->checksum);
        cpio_put (h, 110);
        cpio_put (e->name, name);
        cpio_zeros (-(110 + name) & 3);
    }
    if (S_ISLNK (e->mode)) {
        cpio_put (e->link, size);
        cpio_zeros (cpio_data_pad (size));
    }
    return 1;
}

/* ---- Names ---- */

/* The name as it is stored, or created: without "./" in front, and unless
   names may lead anywhere without a leading "/" and all up to "..". */
static char *
cpio_safe_name (const char *name, int any)
{
    static char *told[16];
    static int empty;
    const char *p = name;
    size_t cut = 0;
    if (!any) {
        for (const char *q = name; *q; ) {
            const char *end = strchrnul (q, '/');
            if (end - q == 2 && q[0] == '.' && q[1] == '.') cut = (size_t) (end - name) + (*end != 0);
            q = end + (*end != 0);
        }
        while (name[cut] == '/') cut++;
        if (cut) {
            int i = 0;
            while (i < 15 && told[i] && !(strlen (told[i]) == cut && !strncmp (told[i], name, cut))) i++;
            if (!told[i]) {
                cpio_say ("Removing leading `%.*s' from member names", (int) cut, name);
                told[i] = xmalloc (cut + 1);
                memcpy (told[i], name, cut);
                told[i][cut] = 0;
            }
        }
        p += cut;
    }
    if (strcmp (p, "./")) while (p[0] == '.' && p[1] == '/') for (p++; *p == '/'; p++) ;
    if (!*p) {
        if (!cut && !empty++) cpio_say ("Substituting `.' for empty member name");
        p = ".";
    }
    return savestring (p);
}

/* Remember where an inode was written: the name of before, or NULL. */
static char *
cpio_seen (const struct cpio_entry *e, const char *name)
{
    unsigned at = (unsigned) ((e->ino * 31 + e->minor) % CPIO_HASH);
    for (struct cpio_inode *i = cp.inode[at]; i; i = i->next)
        if (i->ino == e->ino && i->major == e->major && i->minor == e->minor) return i->name;
    if (!name) return NULL;
    struct cpio_inode *n = xmalloc (sizeof *n);
    *n = (struct cpio_inode) { e->ino, e->major, e->minor, savestring (name), cp.numbers++, cp.inode[at] };
    cp.inode[at] = n;
    return NULL;
}

/* A small number for an inode, the same for all links to it. */
static unsigned long
cpio_renumber (const struct cpio_entry *e)
{
    static struct cpio_inode *all[CPIO_HASH];
    static unsigned long next;
    unsigned at = (unsigned) ((e->ino * 31 + e->minor) % CPIO_HASH);
    if (e->nlink > 1) {
        for (struct cpio_inode *i = all[at]; i; i = i->next)
            if (i->ino == e->ino && i->major == e->major && i->minor == e->minor) return i->number;
        struct cpio_inode *n = xmalloc (sizeof *n);
        *n = (struct cpio_inode) { e->ino, e->major, e->minor, NULL, next, all[at] };
        all[at] = n;
    }
    return next++;
}

/* The next name of the list: NULL at its end. */
static char *
cpio_next_name (void)
{
    static char *line;
    static size_t room;
    for (;;) {
        ssize_t n = getdelim (&line, &room, cp.null ? 0 : '\n', stdin);
        if (n <= 0) return NULL;
        if (line[n - 1] == (cp.null ? 0 : '\n')) line[n - 1] = 0;
        if (*line) return line;
        cpio_say ("blank line ignored");
    }
}

static void
cpio_from_stat (struct cpio_entry *e, const struct stat *st)
{
    memset (e, 0, sizeof *e);
    e->mode = st->st_mode;
    e->uid = cp.owner_set && cp.uid != BOS_CHOWN_KEEP_UID ? cp.uid : st->st_uid;
    e->gid = cp.owner_set && cp.gid != BOS_CHOWN_KEEP_GID ? cp.gid : st->st_gid;
    e->nlink = (unsigned) st->st_nlink;
    e->mtime = st->st_mtime;
    e->ino = st->st_ino;
    e->major = major (st->st_dev);
    e->minor = minor (st->st_dev);
    if (S_ISCHR (st->st_mode) || S_ISBLK (st->st_mode)) {
        e->rmajor = major (st->st_rdev);
        e->rminor = minor (st->st_rdev);
    }
    if (S_ISREG (st->st_mode)) e->size = (unsigned long long) st->st_size;
}

static char *
cpio_readlink (const char *path)
{
    size_t room = 256;
    char *to = xmalloc (room);
    for (;;) {
        ssize_t n = readlink (path, to, room);
        if (n < 0) { free (to); return NULL; }
        if ((size_t) n < room) { to[n] = 0; return to; }
        to = xrealloc (to, room *= 2);
    }
}

/* Give a file that was read its access time back. */
static void
cpio_reset (int fd, const char *path, const struct stat *st)
{
    struct timespec t[2] = { st->st_atim, st->st_mtim };
    if (cp.reset && futimens (fd, t) < 0) cpio_say ("%s: Cannot utime: %s", path, strerror (errno));
}

/* ---- Copy-out ---- */

static unsigned
cpio_file_sum (int fd, const char *path)
{
    unsigned char b[65536];
    unsigned sum = 0;
    ssize_t n;
    while ((n = read (fd, b, sizeof b)) > 0) for (ssize_t i = 0; i < n; i++) sum += b[i];
    if (n < 0) cpio_bad ("%s: Cannot read: %s", path, strerror (errno));
    if (lseek (fd, 0, SEEK_SET) < 0) cpio_bad ("cannot read checksum for %s", path);
    return sum;
}

/* Write the header and the data of the regular file PATH. */
static int
cpio_out_file (struct cpio_entry *e, const char *path)
{
    static unsigned char b[1 << 17];
    unsigned long long left = e->size;
    struct stat st;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) { cpio_bad ("%s: Cannot open: %s", path, strerror (errno)); return 0; }
    int timed = cp.reset && !fstat (fd, &st);
    if (cp.format == CPIO_CRC) e->checksum = cpio_file_sum (fd, path);
    int fits = cpio_write_header (e);
    if (fits) {
        while (left) {
            ssize_t n = read (fd, b, left < sizeof b ? (size_t) left : sizeof b);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                if (n) cpio_bad ("%s: Read error at byte %llu, while reading %llu bytes, padding with zeros: %s", path, e->size - left, left, strerror (errno));
                else cpio_bad ("File %s shrunk by %llu byte%s, padding with zeros", path, left, left == 1 ? "" : "s");
                cpio_zeros (left);
                break;
            }
            cpio_put (b, (size_t) n);
            left -= (unsigned long long) n;
        }
        cpio_zeros (cpio_data_pad (e->size));
        if (!left && !fstat (fd, &st) && (unsigned long long) st.st_size > e->size)
            cpio_bad ("File %s grew, %llu new byte%s not copied", path, (unsigned long long) st.st_size - e->size,
                      (unsigned long long) st.st_size - e->size == 1 ? "" : "s");
    }
    if (timed) cpio_reset (fd, path, &st);
    close (fd);
    return fits;
}

static int
cpio_same (const struct cpio_entry *a, const struct cpio_entry *b)
{
    return a->ino == b->ino && a->major == b->major && a->minor == b->minor;
}

/* Take the first name that waits for the inode of E out of the list. */
static struct cpio_waiting *
cpio_waits_for (const struct cpio_entry *e)
{
    for (struct cpio_waiting **p = &cp.waiting; *p; p = &(*p)->next)
        if (cpio_same (&(*p)->e, e)) {
            struct cpio_waiting *w = *p;
            *p = w->next;
            return w;
        }
    return NULL;
}

static void
cpio_wait (struct cpio_entry *e, const char *path)
{
    struct cpio_waiting *w = xmalloc (sizeof *w);
    w->e = *e;
    w->path = savestring (path);
    w->next = cp.waiting;
    cp.waiting = w;
    memset (e, 0, sizeof *e);
}

static void
cpio_drop (struct cpio_waiting *w)
{
    cpio_free (&w->e);
    free (w->path);
    free (w);
}

/* In the new formats the last link has the data; the others say 0 bytes.
   Those that are not in the list of names leave the last one unknown. */
static void
cpio_out_waiting (void)
{
    while (cp.waiting) {
        struct cpio_waiting *w = cp.waiting, *o;
        cp.waiting = w->next;
        for (o = cp.waiting; o && !cpio_same (&o->e, &w->e); o = o->next) ;
        if (o) {
            w->e.size = 0;
            cpio_write_header (&w->e);
        } else cpio_out_file (&w->e, w->path);
        cpio_drop (w);
    }
}

static void
cpio_out_one (const char *path)
{
    struct cpio_entry e;
    struct stat st;
    int tar = cp.format == CPIO_TAR || cp.format == CPIO_USTAR, new = cp.format == CPIO_NEWC || cp.format == CPIO_CRC;

    if ((cp.follow ? stat (path, &st) : lstat (path, &st)) < 0) {
        cpio_bad ("%s: Cannot stat: %s", path, strerror (errno));
        return;
    }
    cpio_from_stat (&e, &st);
    e.name = cpio_safe_name (path, !cp.relative);
    if (S_ISDIR (e.mode)) {
        size_t n = strlen (e.name);
        if (cp.ignore_dirnlink) e.nlink = 2;
        if (tar && e.name[n - 1] != '/') {
            char *s = cpio_join (e.name, "/", "");
            free (e.name);
            e.name = s;
        }
    }
    if (cp.format == CPIO_TAR && !S_ISREG (e.mode) && !S_ISDIR (e.mode) && !S_ISLNK (e.mode)) {
        cpio_say ("%s not dumped: not a regular file", path);
        cpio_free (&e);
        return;
    }
    if (S_ISREG (e.mode) && e.nlink > 1 && tar) {
        /* A name that is too long for a link is stored as a file. */
        char *first = cpio_seen (&e, NULL);
        if (first && strlen (first) <= 100) {
            e.link = savestring (first);
            e.hard = 1;
        }
    }
    struct cpio_entry inode = { .ino = e.ino, .major = e.major, .minor = e.minor };
    if (cp.renumber) e.ino = cpio_renumber (&e);
    if (S_ISREG (e.mode) && e.nlink > 1 && new) {
        unsigned waiting = 1;
        for (struct cpio_waiting *w = cp.waiting; w; w = w->next) waiting += cpio_same (&w->e, &e);
        if (waiting < e.nlink) cpio_wait (&e, path);
        else {
            struct cpio_waiting *w;
            while ((w = cpio_waits_for (&e))) {
                w->e.size = 0;
                cpio_write_header (&w->e);
                cpio_drop (w);
            }
        }
    }
    int done = 1;
    if (e.name) {
        if (S_ISLNK (e.mode)) {
            if ((e.link = cpio_readlink (path))) {
                /* What a link says is treated like a name. */
                char *safe = cpio_safe_name (e.link, !cp.relative);
                free (e.link);
                e.link = safe;
                e.size = strlen (e.link);
                done = cpio_write_header (&e);
            } else cpio_bad ("%s: Cannot readlink: %s", path, strerror (errno));
        } else if (S_ISREG (e.mode) && !e.hard) done = cpio_out_file (&e, path);
        else done = cpio_write_header (&e);
        cpio_free (&e);
    }
    if (!done) return;
    if (tar && S_ISREG (st.st_mode) && st.st_nlink > 1) cpio_seen (&inode, path);
    if (tar && S_ISDIR (st.st_mode) && path[strlen (path) - 1] != '/') {
        char *shown = cpio_join (path, "/", "");
        cpio_done_with (shown);
        free (shown);
    } else cpio_done_with (path);
}

static void
cpio_open_out (const char *name)
{
    cp.out = name ? open (name, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0666) : 1;
    if (cp.out < 0 && errno == EACCES) cp.out = open (name, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
    if (cp.out < 0) cpio_die ("Cannot open %s: %s", name, strerror (errno));
}

static void
cpio_open_in (const char *name, int flags)
{
    cp.in = name ? open (name, flags | O_CLOEXEC) : 0;
    if (cp.in < 0) cpio_die ("Cannot open %s: %s", name, strerror (errno));
    struct stat st;
    off_t at = lseek (cp.in, 0, SEEK_CUR);
    if (at >= 0 && !fstat (cp.in, &st) && S_ISREG (st.st_mode)) {
        cp.in_seeks = 1;
        cp.in_start = (unsigned long long) at;
    }
}

static void
cpio_go_to (const char *directory)
{
    if (directory && chdir (directory) < 0) cpio_die ("cannot change to directory `%s': %s", directory, strerror (errno));
}

static void
cpio_copy_out (void)
{
    const char *name = cp.out_name ? cp.out_name : cp.file;
    char *path;
    if (cp.append) {
        /* The new files begin where the end is marked. */
        struct cpio_entry e;
        unsigned long long end;
        cpio_open_in (name, O_RDWR);
        if (!cp.in_seeks) cpio_die ("%s: only an archive in a file can be appended to", name);
        for (;;) {
            end = cp.in_pos;
            if (!cpio_read_header (&e)) break;
            cpio_skip_data (&e);
            cpio_free (&e);
        }
        unsigned long long block = end / cp.io * cp.io;
        unsigned char *part = xmalloc (cp.io);
        if (pread (cp.in, part, end - block, (off_t) block) != (ssize_t) (end - block)
            || lseek (cp.in, (off_t) block, SEEK_SET) < 0) cpio_die ("%s: Cannot seek: %s", name, strerror (errno));
        cp.out = cp.in;
        cpio_put (part, end - block);
        free (part);
    } else cpio_open_out (name);
    cpio_go_to (cp.directory);
    while ((path = cpio_next_name ())) cpio_out_one (path);
    cpio_out_waiting ();
    if (cp.format == CPIO_TAR || cp.format == CPIO_USTAR) cpio_zeros (1024);
    else {
        struct cpio_entry end = { .name = "TRAILER!!!", .nlink = 1 };
        cpio_write_header (&end);
    }
    if (cp.written % cp.io) cpio_zeros (cp.io - cp.written % cp.io);
    cpio_write_all (cp.out, cp.obuf, cp.oused);
    if (cp.out != 1 && close (cp.out) < 0) cpio_die ("error closing archive: %s", strerror (errno));
    cpio_blocks (cp.written);
}

/* ---- Creating files, for copy-in and copy-pass ---- */

/* Owner, mode and time of what was created, by FD or by name. */
static void
cpio_attributes (int fd, const char *path, const struct cpio_entry *e)
{
    int is_link = S_ISLNK (e->mode);
    if (!cp.no_chown) {
        uid_t uid = cp.owner_set && cp.uid != BOS_CHOWN_KEEP_UID ? cp.uid : e->uid;
        gid_t gid = cp.owner_set && cp.gid != BOS_CHOWN_KEEP_GID ? cp.gid : e->gid;
        if ((fd >= 0 ? fchown (fd, uid, gid) : fchownat (AT_FDCWD, path, uid, gid, AT_SYMLINK_NOFOLLOW)) < 0 && errno != EPERM)
            cpio_say ("%s: Cannot change ownership to uid %u, gid %u: %s", path, (unsigned) uid, (unsigned) gid, strerror (errno));
    }
    if (!is_link && (fd >= 0 ? fchmod (fd, e->mode & 07777) : chmod (path, e->mode & 07777)) < 0) {
        char m[11];
        bos_file_mode_string (e->mode, m);
        cpio_say ("%s: Cannot change mode to %s: %s", path, m + 1, strerror (errno));
    }
    if (cp.times) {
        struct timespec t[2] = { { e->mtime, 0 }, { e->mtime, 0 } };
        if ((fd >= 0 ? futimens (fd, t) : utimensat (AT_FDCWD, path, t, AT_SYMLINK_NOFOLLOW)) < 0)
            cpio_say ("%s: Cannot utime: %s", path, strerror (errno));
    }
}

/* With -d, make the folders above PATH when an attempt found none: whether
   it is worth another one. */
static int
cpio_parents (const char *path)
{
    int made = 0, old = errno;
    struct stat st;
    if (!cp.make || (errno != ENOENT && errno != ENOTDIR)) return 0;
    char *p = savestring (path);
    for (char *s = p; *s; s++)
        if (*s == '/' && s > p && s[-1] != '/') {
            *s = 0;
            if (!mkdir (p, 0777 & ~cp.umask)) {
                struct cpio_waiting *w = xmalloc (sizeof *w);
                if (cp.owner_set && !cp.no_chown && lchown (p, cp.uid, cp.gid) < 0 && errno != EPERM)
                    cpio_say ("%s: Cannot change ownership: %s", p, strerror (errno));
                memset (w, 0, sizeof *w);
                w->path = savestring (p);
                w->next = cp.made;
                cp.made = w;
                made = 1;
            } else {
                int why = errno, there = !stat (p, &st);
                if (!there || !S_ISDIR (st.st_mode)) {
                    if (there) cpio_say ("`%s' exists but is not a directory", p);
                    else cpio_say ("cannot make directory `%s': %s", p, strerror (why));
                    made = 0;
                    break;
                }
            }
            *s = '/';
        }
    free (p);
    errno = old;
    return made;
}

/* What is at PATH makes room for E.  Return -1 when it stays: 1 for a folder
   that is wanted there, 0 when nothing is left. */
static int
cpio_make_room (const char *path, const struct cpio_entry *e)
{
    struct stat st;
    if (lstat (path, &st) < 0) return 0;
    if (S_ISDIR (st.st_mode) && S_ISDIR (e->mode)) return 1;
    if (!cp.uncond && st.st_mtime >= e->mtime) {
        cpio_say ("%s not created: newer or same age version exists", path);
        return -1;
    }
    if ((S_ISDIR (st.st_mode) ? rmdir (path) : unlink (path)) < 0) {
        cpio_say ("cannot remove current %s: %s", path, strerror (errno));
        return -1;
    }
    return 0;
}

/* QUIET leaves it to what is tried next to tell of a missing folder. */
static int
cpio_link (const char *from, const char *to, int quiet)
{
    while (linkat (AT_FDCWD, from, AT_FDCWD, to, 0) < 0)
        if (!cpio_parents (to)) {
            if (errno != ENOENT || !quiet) cpio_say ("cannot link %s to %s: %s", from, to, strerror (errno));
            return 0;
        }
    if (cp.verbose) cpio_say ("%s linked to %s", from, to);
    return 1;
}

/* Put DATA into FD; with --sparse, runs of zeros become holes. */
static void
cpio_place (int fd, const unsigned char *data, size_t n)
{
    if (!cp.sparse || fd == 1) { cpio_write_all (fd, data, n); return; }
    while (n) {
        size_t part = n < 512 ? n : 512, i = 0;
        while (i < part && !data[i]) i++;
        if (i == part) lseek (fd, (off_t) part, SEEK_CUR);
        else cpio_write_all (fd, data, part);
        data += part;
        n -= part;
    }
}

static void
cpio_place_end (int fd)
{
    if (cp.sparse && fd != 1 && ftruncate (fd, lseek (fd, 0, SEEK_CUR)) < 0) cpio_die ("write error: %s", strerror (errno));
}

static int
cpio_create (const char *path)
{
    int fd;
    while ((fd = open (path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)) < 0)
        if (!cpio_parents (path)) {
            cpio_bad ("%s: Cannot open: %s", path, strerror (errno));
            break;
        }
    return fd;
}

/* Everything but a regular file: a folder, link, device or pipe.  THERE is
   set for a folder that is there already. */
static int
cpio_special (const char *path, struct cpio_entry *e, int there)
{
    int r;
    if (S_ISDIR (e->mode)) {
        /* A folder one cannot write to gets its mode when all is in it, and
           so does one that -d made before. */
        int later = (e->mode & 0700) != 0700;
        for (struct cpio_waiting *w = cp.made; there && w; w = w->next) later |= !strcmp (w->path, path);
        while (!there && (r = mkdir (path, 0700)) < 0) {
            /* With "x/.", making x is enough. */
            if (errno == EEXIST && !access (path, X_OK)) {
                r = 0;
                break;
            }
            if (!cpio_parents (path)) {
                cpio_bad ("%s: Cannot mkdir: %s", path, strerror (errno));
                return 0;
            }
        }
        if (!strcmp (path, ".")) return 1;
        if (later) {
            struct cpio_waiting *w = xmalloc (sizeof *w);
            w->e = *e;
            w->e.name = w->e.link = NULL;
            w->path = savestring (path);
            w->next = cp.later;
            cp.later = w;
            if (there) chmod (path, (e->mode & 07777) | 0700);
        } else cpio_attributes (-1, path, e);
        return 1;
    }
    if (S_ISLNK (e->mode) && cp.relative && cp.mode == 'i') {
        /* Names are to stay below here, so nothing may be written through a
           link of the archive: an empty file holds its place until the end. */
        struct stat st;
        int fd = cpio_create (path);
        if (fd < 0) return 0;
        struct cpio_waiting *w = xmalloc (sizeof *w);
        w->held = fstat (fd, &st) < 0 ? 0 : st.st_ino;
        w->dev = st.st_dev;
        fchmod (fd, 0);
        close (fd);
        w->e = *e;
        w->e.name = NULL;
        w->e.link = savestring (e->link);
        w->path = savestring (path);
        w->next = cp.links;
        cp.links = w;
        return 1;
    }
    if (S_ISLNK (e->mode)) {
        while ((r = symlink (e->link, path)) < 0)
            if (!cpio_parents (path)) {
                cpio_bad ("%s: Cannot create symlink to %s: %s", path, bos_quote (e->link), strerror (errno));
                return 0;
            }
    } else if (S_ISCHR (e->mode) || S_ISBLK (e->mode) || S_ISFIFO (e->mode) || S_ISSOCK (e->mode)) {
        while ((r = mknod (path, e->mode & (S_IFMT | 0700), makedev (e->rmajor, e->rminor))) < 0)
            if (!cpio_parents (path)) {
                cpio_bad ("%s: Cannot mknod: %s", path, strerror (errno));
                return 0;
            }
    } else {
        cpio_say ("%s: unknown file type", path);
        return 0;
    }
    cpio_attributes (-1, path, e);
    return 1;
}

static void
cpio_later (void)
{
    while (cp.later) {
        struct cpio_waiting *w = cp.later;
        struct stat st;
        cp.later = w->next;
        if (!lstat (w->path, &st) && S_ISDIR (st.st_mode)) cpio_attributes (-1, w->path, &w->e);
        cpio_drop (w);
    }
}

/* The links whose place is still held. */
static void
cpio_make_links (void)
{
    while (cp.links) {
        struct cpio_waiting *w = cp.links;
        struct stat st;
        cp.links = w->next;
        if (!lstat (w->path, &st) && S_ISREG (st.st_mode) && st.st_ino == w->held && st.st_dev == w->dev && !unlink (w->path)) {
            if (symlink (w->e.link, w->path) < 0)
                cpio_bad ("%s: Cannot create symlink to %s: %s", w->path, bos_quote (w->e.link), strerror (errno));
            else cpio_attributes (-1, w->path, &w->e);
        }
        cpio_drop (w);
    }
}

/* ---- Copy-in ---- */

static void
cpio_swap (unsigned char *b, size_t n, unsigned long long size)
{
    if (cp.swap_halves && !(size & 3))
        for (size_t i = 0; i + 3 < n; i += 4) {
            unsigned char t[2] = { b[i], b[i + 1] };
            memcpy (b + i, b + i + 2, 2);
            memcpy (b + i + 2, t, 2);
        }
    if (cp.swap_bytes && !(size & 1))
        for (size_t i = 0; i + 1 < n; i += 2) {
            unsigned char t = b[i];
            b[i] = b[i + 1];
            b[i + 1] = t;
        }
}

/* The data of E go to FD, or nowhere when it is -1. */
static void
cpio_in_data (const struct cpio_entry *e, const char *name, int fd)
{
    unsigned long long left = e->size;
    unsigned sum = 0;
    if (cp.swap_halves && (left & 3)) cpio_say ("cannot swap halfwords of %s: odd number of halfwords", name);
    if (cp.swap_bytes && (left & 1)) cpio_say ("cannot swap bytes of %s: odd number of bytes", name);
    while (left) {
        size_t part = left < CPIO_BUFFER / 2 ? (size_t) left : CPIO_BUFFER / 2;
        if (cpio_peek (part) < part) {
            /* What there is of a damaged archive is kept. */
            size_t there = cpio_peek (part);
            if (fd >= 0) cpio_place (fd, cp.buf + cp.at, there);
            cpio_die ("premature end of file");
        }
        unsigned char *b = cp.buf + cp.at;
        if (cp.format == CPIO_CRC) for (size_t i = 0; i < part; i++) sum += b[i];
        if (fd >= 0) {
            cpio_swap (b, part, e->size);
            cpio_place (fd, b, part);
        }
        cpio_take (part);
        left -= part;
    }
    if (fd >= 0) cpio_place_end (fd);
    cpio_need (NULL, cpio_data_pad (e->size));
    if (cp.format == CPIO_CRC && sum != e->checksum) cpio_say ("%s: checksum error (0x%x, should be 0x%x)", name, sum, e->checksum);
}

/* The names that wait for the inode of E become links to PATH. */
static void
cpio_in_links (const struct cpio_entry *e, const char *path)
{
    struct cpio_waiting *w;
    while ((w = cpio_waits_for (e))) {
        cpio_link (path, w->path, 0);
        cpio_drop (w);
    }
}

static void
cpio_in_file (struct cpio_entry *e, const char *path)
{
    int new = cp.format == CPIO_NEWC || cp.format == CPIO_CRC;
    if (e->hard) {
        cpio_link (e->link, path, 0);
        return;
    }
    if (e->nlink > 1) {
        char *first = NULL;
        if (new && !e->size) {
            struct cpio_entry copy = *e;
            copy.name = copy.link = NULL;
            cpio_wait (&copy, path);
            return;
        }
        if ((first = cpio_seen (e, NULL)) && strcmp (first, path) && cpio_link (first, path, 1)) {
            cpio_skip_data (e);
            return;
        }
    }
    int fd = cpio_create (path);
    if (fd < 0) { cpio_skip_data (e); return; }
    if (e->nlink > 1) cpio_seen (e, path);
    cpio_in_data (e, path, fd);
    cpio_attributes (fd, path, e);
    if (close (fd) < 0) cpio_bad ("%s: Cannot close: %s", path, strerror (errno));
    if (e->nlink > 1 && new) cpio_in_links (e, path);
}

/* The data of a file that is not wanted: another link to it may be. */
static void
cpio_in_skipped (struct cpio_entry *e)
{
    struct cpio_waiting *w;
    if (e->nlink > 1 && e->size && S_ISREG (e->mode) && (cp.format == CPIO_NEWC || cp.format == CPIO_CRC)
        && (w = cpio_waits_for (e))) {
        cpio_in_file (e, w->path);
        cpio_drop (w);
    } else cpio_skip_data (e);
}

static void
cpio_list_long (const struct cpio_entry *e, const char *name)
{
    char mode[11], when[32], user[32], group[32];
    struct passwd *pw = cp.numeric ? NULL : getpwuid (e->uid);
    struct group *gr = cp.numeric ? NULL : getgrgid (e->gid);
    time_t t = e->mtime, now = time (NULL);
    struct tm *tm = localtime (&t);
    bos_file_mode_string (e->mode, mode);
    if (!tm) strcpy (when, "?");
    else strftime (when, sizeof when, t > now || now - t > 6 * 30 * 24 * 60 * 60L ? "%b %e  %Y" : "%b %e %H:%M", tm);
    snprintf (user, sizeof user, "%u", e->uid);
    snprintf (group, sizeof group, "%u", e->gid);
    printf ("%s %3u %-8s %-8s ", mode, e->nlink, pw ? pw->pw_name : user, gr ? gr->gr_name : group);
    if (S_ISCHR (e->mode) || S_ISBLK (e->mode)) printf ("%3u, %3u ", e->rmajor, e->rminor);
    else printf ("%8llu ", e->size);
    printf ("%s ", when);
    fputs (name, stdout);
    if (S_ISLNK (e->mode) && e->link) printf (" -> %s", e->link);
    putchar ('\n');
}

/* A new name for a file, from the terminal or a file: NULL to leave it out. */
static char *
cpio_new_name (const char *name)
{
    char *line = NULL;
    size_t room = 0;
    FILE *from = cp.batch ? cp.names : cp.tty_in;
    if (cp.rename && !cp.batch) {
        fprintf (cp.tty_out, "rename %s -> ", name);
        fflush (cp.tty_out);
    }
    ssize_t n = getline (&line, &room, from);
    if (n > 0 && line[n - 1] == '\n') line[--n] = 0;
    if (n > 0) return line;
    free (line);
    return NULL;
}

static int
cpio_wanted (const char *name)
{
    if (!cp.patterns) return 1;
    for (size_t i = 0; i < cp.patterns; i++) if (!fnmatch (cp.pattern[i], name, 0)) return !cp.not_matching;
    return cp.not_matching;
}

static void
cpio_read_patterns (void)
{
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    FILE *f = fopen (cp.pattern_file, "re");
    if (!f) cpio_die ("%s: Cannot open: %s", cp.pattern_file, strerror (errno));
    while ((n = getline (&line, &room, f)) > 0) {
        if (line[n - 1] == '\n') line[n - 1] = 0;
        cp.pattern = xrealloc ((void *) cp.pattern, (cp.patterns + 1) * sizeof *cp.pattern);
        cp.pattern[cp.patterns++] = savestring (line);
    }
    free (line);
    fclose (f);
}

static void
cpio_in_one (struct cpio_entry *e)
{
    char *name = cp.relative ? cpio_safe_name (e->name, 0) : savestring (e->name), *path;
    if (!cpio_wanted (name)) {
        if (cp.list || cp.to_stdout || cp.crc_only) cpio_skip_data (e);
        else cpio_in_skipped (e);
        free (name);
        return;
    }
    if (cp.list) {
        if (cp.verbose) cpio_list_long (e, name);
        else puts (name);
        cpio_skip_data (e);
        free (name);
        return;
    }
    if (cp.rename || cp.batch) {
        char *to = cpio_new_name (name);
        free (name);
        if (!to) { cpio_skip_data (e); return; }
        name = to;
    }
    path = name;
    if (cp.crc_only) {
        if (S_ISREG (e->mode) && cp.format == CPIO_CRC && !e->hard) cpio_in_data (e, path, -1);
        else cpio_skip_data (e);
    } else if (cp.to_stdout) {
        if (S_ISREG (e->mode) && !e->hard) {
            fflush (stdout);
            cpio_in_data (e, path, 1);
        } else cpio_skip_data (e);
    } else {
        int slash = 0;
        for (size_t n = strlen (path); n > 1 && path[n - 1] == '/'; slash = 1) path[--n] = 0;
        int there;
        struct stat st;
        if (slash && S_ISDIR (e->mode) && !lstat (path, &st) && !S_ISDIR (st.st_mode)) {
            /* "x/" is also a folder when x is a link to one. */
            path[strlen (path)] = '/';
            there = !stat (path, &st) && S_ISDIR (st.st_mode) ? 1 : -1;
            if (there < 0) {
                path[strlen (path) - 1] = 0;
                cpio_say ("%s is not a directory", path);
            }
        } else there = cpio_make_room (path, e);
        if (there < 0) cpio_skip_data (e);
        else if (S_ISREG (e->mode)) cpio_in_file (e, path);
        else {
            cpio_special (path, e, there);
            cpio_skip_data (e);
            if (slash && path[strlen (path) - 1] == '/' && path[1]) path[strlen (path) - 1] = 0;
        }
    }
    cpio_done_with (path);
    free (name);
}

static void
cpio_copy_in (void)
{
    struct cpio_entry e;
    if (cp.pattern_file) cpio_read_patterns ();
    if (cp.batch) {
        if (!(cp.names = fopen (cp.batch, "re"))) cpio_die ("%s: Cannot open: %s", cp.batch, strerror (errno));
    } else if (cp.rename && (!(cp.tty_in = fopen ("/dev/tty", "re")) || !(cp.tty_out = fopen ("/dev/tty", "we"))))
        cpio_die ("/dev/tty: %s", strerror (errno));
    cpio_open_in (cp.in_name ? cp.in_name : cp.file, O_RDONLY);
    if (cp.directory && cp.make && chdir (cp.directory) < 0) {
        char *inside = cpio_join (cp.directory, "/x", "");
        cpio_parents (inside);
        free (inside);
    }
    cpio_go_to (cp.directory);
    while (cpio_read_header (&e)) {
        cpio_in_one (&e);
        cpio_free (&e);
    }
    if (cp.dot) putc ('\n', stderr);
    cp.dot = 0;
    /* Links whose data did not come are empty files. */
    while (cp.waiting) {
        struct cpio_waiting *w = cp.waiting;
        cp.waiting = w->next;
        char *first = cpio_seen (&w->e, NULL);
        if (!first || !strcmp (first, w->path) || !cpio_link (first, w->path, 1)) {
            int fd = cpio_create (w->path);
            if (fd >= 0) {
                cpio_seen (&w->e, w->path);
                cpio_attributes (fd, w->path, &w->e);
                close (fd);
            }
        }
        cpio_drop (w);
    }
    cpio_make_links ();
    cpio_later ();
    cpio_read_end ();
    cpio_blocks (cp.in_mark);
}

/* ---- Copy-pass ---- */

static int
cpio_pass_file (const char *path, const char *to, struct cpio_entry *e, const struct stat *st)
{
    static unsigned char b[1 << 17];
    char *first;
    unsigned long long left = e->size;
    if (e->nlink > 1 && (first = cpio_seen (e, NULL)) && strcmp (first, to) && cpio_link (first, to, 1)) return 1;
    int in = open (path, O_RDONLY | O_CLOEXEC);
    if (in < 0) { cpio_bad ("%s: Cannot open: %s", path, strerror (errno)); return 0; }
    int out = cpio_create (to);
    if (out < 0) { close (in); return 0; }
    if (e->nlink > 1) cpio_seen (e, to);
    while (left) {
        ssize_t n = read (in, b, left < sizeof b ? (size_t) left : sizeof b);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { cpio_bad ("%s: Read error at byte %llu, while reading %llu bytes, padding with zeros: %s", path, e->size - left, left, strerror (errno)); break; }
        if (!n) { cpio_bad ("File %s shrunk by %llu byte%s, padding with zeros", path, left, left == 1 ? "" : "s"); break; }
        cpio_place (out, b, (size_t) n);
        cp.written += (unsigned long long) n;
        left -= (unsigned long long) n;
    }
    if (left && ftruncate (out, (off_t) e->size) < 0) cpio_bad ("%s: Cannot write: %s", to, strerror (errno));
    else if (!left) cpio_place_end (out);
    cpio_attributes (out, to, e);
    if (cp.reset) {
        /* The copy gets the times too, as there. */
        cpio_reset (in, path, st);
        cpio_reset (out, to, st);
    }
    close (in);
    if (close (out) < 0) cpio_bad ("%s: Cannot close: %s", to, strerror (errno));
    return 1;
}

static void
cpio_copy_pass (const char *directory)
{
    char *path, *base = savestring (directory);
    if (cp.directory && *directory != '/') {
        char *here = getcwd (NULL, 0);
        if (!here) cpio_die ("cannot get the current directory: %s", strerror (errno));
        free (base);
        base = cpio_join (here, "/", directory);
        free (here);
    }
    cpio_go_to (cp.directory);
    while ((path = cpio_next_name ())) {
        struct cpio_entry e;
        struct stat st;
        if ((cp.follow ? stat (path, &st) : lstat (path, &st)) < 0) {
            cpio_bad ("%s: Cannot stat: %s", path, strerror (errno));
            continue;
        }
        cpio_from_stat (&e, &st);
        const char *rest = path;
        while (*rest == '/') rest++;
        if (!strcmp (rest, ".")) continue;
        char *to = cpio_join (base, "/", *rest ? rest : ".");
        int there = cpio_make_room (to, &e);
        if (there >= 0) {
            int made = 0;
            if (S_ISLNK (e.mode) && !(e.link = cpio_readlink (path))) cpio_bad ("%s: Cannot readlink: %s", path, strerror (errno));
            else if (cp.link && !S_ISDIR (e.mode) && !S_ISLNK (e.mode) && cpio_link (path, to, 0)) made = 1;
            else if (S_ISREG (e.mode)) made = cpio_pass_file (path, to, &e, &st);
            else made = cpio_special (to, &e, there);
            if (made || S_ISDIR (e.mode)) cpio_done_with (to);
        }
        free (to);
        cpio_free (&e);
    }
    free (base);
    cpio_later ();
    cpio_blocks (cp.written);
}

/* ---- Options ---- */

enum { CPIO_OPT_BLOCK = 256, CPIO_OPT_LOCAL, CPIO_OPT_QUIET, CPIO_OPT_RSH, CPIO_OPT_STDOUT, CPIO_OPT_CRC, CPIO_OPT_REPRODUCIBLE,
       CPIO_OPT_DEVNO, CPIO_OPT_DIRNLINK, CPIO_OPT_RENUMBER, CPIO_OPT_ABSOLUTE, CPIO_OPT_RELATIVE, CPIO_OPT_NO_OWNER, CPIO_OPT_SPARSE,
       CPIO_OPT_BATCH, CPIO_OPT_HELP, CPIO_OPT_USAGE, CPIO_OPT_VERSION };

static const char cpio_letters[] = "0AaBbC:cD:dE:F:fH:I:iLlM:mnO:oprR:SstuvVW:";
static const struct bos_longopt cpio_longs[] = {
    { "extract", BOS_NO_ARG, 'i' }, { "create", BOS_NO_ARG, 'o' }, { "pass-through", BOS_NO_ARG, 'p' }, { "list", BOS_NO_ARG, 't' },
    { "block-size", BOS_REQ_ARG, CPIO_OPT_BLOCK }, { "io-size", BOS_REQ_ARG, 'C' }, { "directory", BOS_REQ_ARG, 'D' },
    { "force-local", BOS_NO_ARG, CPIO_OPT_LOCAL }, { "format", BOS_REQ_ARG, 'H' }, { "quiet", BOS_NO_ARG, CPIO_OPT_QUIET },
    { "owner", BOS_REQ_ARG, 'R' }, { "verbose", BOS_NO_ARG, 'v' }, { "dot", BOS_NO_ARG, 'V' }, { "warning", BOS_REQ_ARG, 'W' },
    { "file", BOS_REQ_ARG, 'F' }, { "message", BOS_REQ_ARG, 'M' }, { "rsh-command", BOS_REQ_ARG, CPIO_OPT_RSH },
    { "swap", BOS_NO_ARG, 'b' }, { "nonmatching", BOS_NO_ARG, 'f' }, { "numeric-uid-gid", BOS_NO_ARG, 'n' }, { "rename", BOS_NO_ARG, 'r' },
    { "rename-batch-file", BOS_REQ_ARG, CPIO_OPT_BATCH },
    { "swap-bytes", BOS_NO_ARG, 's' }, { "swap-halfwords", BOS_NO_ARG, 'S' }, { "to-stdout", BOS_NO_ARG, CPIO_OPT_STDOUT },
    { "pattern-file", BOS_REQ_ARG, 'E' }, { "only-verify-crc", BOS_NO_ARG, CPIO_OPT_CRC }, { "append", BOS_NO_ARG, 'A' },
    { "device-independent", BOS_NO_ARG, CPIO_OPT_REPRODUCIBLE },
    { "ignore-devno", BOS_NO_ARG, CPIO_OPT_DEVNO }, { "ignore-dirnlink", BOS_NO_ARG, CPIO_OPT_DIRNLINK },
    { "renumber-inodes", BOS_NO_ARG, CPIO_OPT_RENUMBER }, { "reproducible", BOS_NO_ARG, CPIO_OPT_REPRODUCIBLE },
    { "link", BOS_NO_ARG, 'l' },
    { "absolute-filenames", BOS_NO_ARG, CPIO_OPT_ABSOLUTE }, { "no-absolute-filenames", BOS_NO_ARG, CPIO_OPT_RELATIVE },
    { "null", BOS_NO_ARG, '0' }, { "reset-access-time", BOS_NO_ARG, 'a' }, { "dereference", BOS_NO_ARG, 'L' },
    { "make-directories", BOS_NO_ARG, 'd' }, { "preserve-modification-time", BOS_NO_ARG, 'm' },
    { "no-preserve-owner", BOS_NO_ARG, CPIO_OPT_NO_OWNER }, { "sparse", BOS_NO_ARG, CPIO_OPT_SPARSE },
    { "unconditional", BOS_NO_ARG, 'u' }, { "help", BOS_NO_ARG, CPIO_OPT_HELP }, { "usage", BOS_NO_ARG, CPIO_OPT_USAGE },
    { "version", BOS_NO_ARG, CPIO_OPT_VERSION }, { NULL, 0, 0 } };

static const char cpio_help[] =
    "Usage: cpio [OPTION...] [destination-directory]\n"
    "Copy files into an archive (-o), out of one (-i), or to another folder (-p).\n"
    "\n"
    "  cpio -o < NAMES > ARCHIVE    pack the files that standard input names\n"
    "  cpio -i < ARCHIVE            unpack\n"
    "  cpio -p FOLDER < NAMES       copy the files into FOLDER\n"
    "\n"
    "What to do:\n"
    "  -o, --create                 write an archive\n"
    "  -i, --extract                read an archive; PATTERNs select files\n"
    "  -p, --pass-through           copy without an archive\n"
    "  -t, --list                   show the names in an archive\n"
    "\n"
    "Always:\n"
    "  -H, --format=FORMAT          bin, odc, newc, crc, tar or ustar\n"
    "  -c                           the same as -H odc\n"
    "  -B                           blocks of 5120 bytes\n"
    "      --block-size=N           blocks of N * 512 bytes\n"
    "  -C, --io-size=N              blocks of N bytes\n"
    "  -D, --directory=DIR          work in DIR\n"
    "  -F, --file=FILE              the archive, instead of standard input or output\n"
    "      --force-local            a colon in FILE does not mean another host\n"
    "      --rsh-command=COMMAND    accepted; archives on other hosts are not\n"
    "  -M, --message=STRING         accepted; there is no change of tapes\n"
    "  -R, --owner=[USER][:.][GROUP]  give the files to USER and GROUP\n"
    "  -v, --verbose                name each file; with -t, details of it\n"
    "  -V, --dot                    write a dot for each file\n"
    "      --quiet                  do not tell the number of blocks\n"
    "  -W, --warning=FLAG           none, truncate or all\n"
    "\n"
    "With -i:\n"
    "  -b, --swap                   the same as -sS\n"
    "  -s, --swap-bytes             swap each two bytes\n"
    "  -S, --swap-halfwords         swap the halves of each four bytes\n"
    "  -E, --pattern-file=FILE      take patterns from FILE too\n"
    "  -f, --nonmatching            take what no pattern matches\n"
    "  -I FILE                      the archive\n"
    "  -n, --numeric-uid-gid        show owners as numbers\n"
    "      --only-verify-crc        only check the sums of a crc archive\n"
    "  -r, --rename                 ask for a new name for each file\n"
    "      --rename-batch-file=FILE take the new names from FILE\n"
    "      --to-stdout              write the contents to standard output\n"
    "\n"
    "With -o:\n"
    "  -A, --append                 add to the archive of -F or -O\n"
    "  -O FILE                      the archive\n"
    "      --device-independent, --reproducible\n"
    "                               the next three together\n"
    "      --ignore-devno           store no device numbers\n"
    "      --ignore-dirnlink        store 2 as the link count of folders\n"
    "      --renumber-inodes        count inodes from 0\n"
    "\n"
    "With -o and -p:\n"
    "  -0, --null                   a NUL ends each name, not a newline\n"
    "  -a, --reset-access-time      give files their access time back\n"
    "  -L, --dereference            take what symbolic links point to\n"
    "  -l, --link                   with -p: link instead of copying\n"
    "\n"
    "With -i and -o:\n"
    "      --absolute-filenames     keep names as they are\n"
    "      --no-absolute-filenames  take away a leading / and all up to ..\n"
    "\n"
    "With -i and -p:\n"
    "  -d, --make-directories       make the folders that are missing\n"
    "  -m, --preserve-modification-time  keep the times\n"
    "      --no-preserve-owner      do not change owners\n"
    "      --sparse                 leave holes for runs of zeros\n"
    "  -u, --unconditional          replace newer files too\n"
    "\n"
    "  -?, --help                   print this help\n"
    "      --usage                  print a short one\n"
    "      --version                print the version\n";

static const char cpio_short_help[] =
    "Usage: cpio -o [-0aABcLvV] [-C NUMBER] [-D DIR] [-F FILE] [-H FORMAT] [OPTION...]\n"
    "       cpio -i [-bBcdfmnrsStuvV] [-D DIR] [-E FILE] [-F FILE] [OPTION...] [PATTERN...]\n"
    "       cpio -p [-0adlLmuvV] [-D DIR] [-R [USER][:.][GROUP]] [OPTION...]\n"
    "            [destination-directory]\n";

static int
cpio_format_named (const char *name)
{
    static const struct { const char *name; int format; } all[] = {
        { "crc", CPIO_CRC }, { "newc", CPIO_NEWC }, { "odc", CPIO_ODC }, { "bin", CPIO_BIN }, { "ustar", CPIO_USTAR }, { "tar", CPIO_TAR },
        { "hpodc", CPIO_ODC }, { "hpbin", CPIO_BIN } };
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
        const char *a = all[i].name, *b = name;
        int upper = 1;
        for (; *a && *b && toupper ((unsigned char) *a) == *b; a++, b++) ;
        upper = !*a && !*b;
        if (upper || !strcmp (all[i].name, name)) return all[i].format;
    }
    cpio_usage_error ("invalid archive format `%s'; valid formats are:\ncrc newc odc bin ustar tar (all-caps also recognized)", name);
}

static void
cpio_set_format (int format)
{
    if (cp.format_set) cpio_usage_error ("Archive format multiply defined");
    cp.format_set = 1;
    cp.format = format;
}

static void
cpio_set_io (const char *text, unsigned long long unit)
{
    char *end;
    errno = 0;
    unsigned long long n = strtoull (text, &end, 10);
    if (*end || end == text || errno || !n || *text == '-' || n > (1ULL << 30) / unit) cpio_usage_error ("invalid block size");
    cp.io = n * unit;
}

static void
cpio_set_owner (const char *spec)
{
    char *name = savestring (spec), *sep = strchr (name, ':');
    int rc = bos_chown_split (name, sep, &cp.uid, &cp.gid, NULL);
    if (rc != BOS_SPEC_OK && !sep && (sep = strchr (name, '.'))) rc = bos_chown_split (name, sep, &cp.uid, &cp.gid, NULL);
    if (rc != BOS_SPEC_OK)
        cpio_usage_error ("%s: %s", spec, rc == BOS_SPEC_BAD_GROUP ? "invalid group" : rc == BOS_SPEC_BAD_USER ? "invalid user" : "invalid spec");
    cp.owner_set = 1;
    free (name);
}

static void
cpio_warning (const char *flag)
{
    int off = !strncmp (flag, "no-", 3);
    const char *name = off ? flag + 3 : flag;
    if (!strcmp (flag, "none")) cp.warn = 0;
    else if (!strcmp (name, "truncate") || !strcmp (name, "all"))
        cp.warn = off ? cp.warn & ~CPIO_WARN_TRUNCATE : cp.warn | CPIO_WARN_TRUNCATE;
    else cpio_usage_error ("Invalid value for --warning option: %s", flag);
}

static void
cpio_mode (int mode)
{
    if (cp.mode && cp.mode != mode) cpio_usage_error ("Mode already defined");
    cp.mode = mode;
}

/* Options that do not go with the mode, or with --to-stdout. */
static void
cpio_check (void)
{
    static const char append[] = "--append is used but no archive file name is given (use -F or -O options)";
    const struct { int modes, given; const char *name; } all[] = {
        /* MODES: 1 for -o, 2 for -i, 4 for -p, 8 for -i with --to-stdout */
        { 4, cp.format_set, NULL },
        { 1 | 8, cp.make, "--make-directories" },
        { 1 | 8, cp.rename, "--rename" },
        { 1, cp.list, "--list" },
        { 1, cp.uncond, "--unconditional" },
        { 1 | 2, cp.link, "--link" },
        { 1, cp.sparse, "--sparse" },
        { 1 | 8, cp.times, "--preserve-modification-time" },
        { 8, cp.owner_set, "--owner" },
        { 1 | 8, cp.no_chown, "--no-preserve-owner" },
        { 1 | 4, cp.swap_bytes, "--swap-bytes (--swap)" },
        { 1 | 4, cp.swap_halves, "--swap-halfwords (--swap)" },
        { 1, cp.to_stdout, "--to-stdout" },
        { 2, cp.reset, "--reset" },
        { 2, cp.follow, "--dereference" },
        { 4, cp.list, "--list" },
        { 4, cp.rename, "--rename" },
        { 2 | 4, cp.append, "--append" },
        { 1, cp.append && !cp.file && !cp.out_name, append },
        { 1 | 4, cp.batch != NULL, "--rename-batch-file" },
        { 4, cp.relative, "--no-absolute-pathnames" },
        { 4, cp.to_stdout, "--to-stdout" },
        { 2, cp.out_name != NULL, "-O" },
        { 2 | 4, cp.renumber, "--renumber-inodes" },
        { 2 | 4, cp.ignore_dev, "--ignore-devno" },
        { 1, cp.in_name != NULL, "-I" },
    };
    static const char *const names[] = { "--create", "--extract", "--pass-through", "--to-stdout" };
    int mode = cp.mode == 'o' ? 0 : cp.mode == 'i' ? 1 : 2;
    for (int turn = mode; turn < 4; turn = turn == 1 && cp.to_stdout ? 3 : 4)
        for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
            if (!all[i].given || !(all[i].modes & 1 << turn)) continue;
            if (!all[i].name) cpio_usage_error ("Archive format is not specified in copy-pass mode (use --format option)");
            if (all[i].name == append) cpio_usage_error ("%s", append);
            cpio_usage_error ("%s is meaningless with %s", all[i].name, names[turn]);
        }
    if (cp.mode == 'i' && cp.in_name && cp.file) cpio_usage_error ("Both -I and -F are used in copy-in mode");
    if (cp.mode == 'o' && cp.out_name && cp.file) cpio_usage_error ("Both -O and -F are used in copy-out mode");
}

static void
cpio_no_host (const char *name)
{
    const char *colon = name ? strchr (name, ':') : NULL, *slash = name ? strchr (name, '/') : NULL;
    if (colon && colon != name && !cp.force_local && (!slash || slash > colon) && access (name, F_OK) < 0)
        cpio_die ("%s: archives on other hosts are not supported; use --force-local for a file of that name", name);
}

static void
cpio_main (int argc, char **argv)
{
    bos_getopt g;
    int c;
    (void) argc;
    (void) argv;
    cp.io = 512;
    cp.uid = BOS_CHOWN_KEEP_UID;
    cp.gid = BOS_CHOWN_KEEP_GID;
    bos_getopt_init (&g, "cpio", cpio_letters, cpio_longs, cp.words);
    g.no_hint = g.posix = 1;
    while ((c = g.next && !g.cluster && !g.ended && !strcmp (g.next->word->word, "-?") ? CPIO_OPT_HELP : bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'i': case 'o': case 'p': cpio_mode (c); break;
            case 't': cp.list = 1; break;
            case '0': cp.null = 1; break;
            case 'A': cp.append = 1; break;
            case 'a': cp.reset = 1; break;
            case 'B': cp.io = 5120; break;
            case 'b': cp.swap_bytes = cp.swap_halves = 1; break;
            case 'C': cpio_set_io (g.optarg, 1); break;
            case CPIO_OPT_BLOCK: cpio_set_io (g.optarg, 512); break;
            case 'c': cpio_set_format (CPIO_ODC); break;
            case 'D': cp.directory = g.optarg; break;
            case 'd': cp.make = 1; break;
            case 'E': cp.pattern_file = g.optarg; break;
            case 'F': cp.file = g.optarg; break;
            case 'f': cp.not_matching = 1; break;
            case 'H': cpio_set_format (cpio_format_named (g.optarg)); break;
            case 'I': cp.in_name = g.optarg; break;
            case 'L': cp.follow = 1; break;
            case 'l': cp.link = 1; break;
            case 'M': case CPIO_OPT_RSH: break;
            case 'm': cp.times = 1; break;
            case 'n': cp.numeric = 1; break;
            case 'O': cp.out_name = g.optarg; break;
            case 'r': cp.rename = 1; break;
            case 'R':
                if (cp.no_chown) cpio_usage_error ("--owner cannot be used with --no-preserve-owner");
                cpio_set_owner (g.optarg);
                break;
            case 'S': cp.swap_halves = 1; break;
            case 's': cp.swap_bytes = 1; break;
            case 'u': cp.uncond = 1; break;
            case 'V': cp.dot = 1; break;
            case 'v': cp.verbose = 1; break;
            case 'W': cpio_warning (g.optarg); break;
            case CPIO_OPT_LOCAL: cp.force_local = 1; break;
            case CPIO_OPT_QUIET: cp.quiet = 1; break;
            case CPIO_OPT_STDOUT: cp.to_stdout = 1; break;
            case CPIO_OPT_CRC: cp.crc_only = 1; break;
            case CPIO_OPT_REPRODUCIBLE: cp.renumber = cp.ignore_dev = cp.ignore_dirnlink = 1; break;
            case CPIO_OPT_DEVNO: cp.ignore_dev = 1; break;
            case CPIO_OPT_DIRNLINK: cp.ignore_dirnlink = 1; break;
            case CPIO_OPT_RENUMBER: cp.renumber = 1; break;
            case CPIO_OPT_ABSOLUTE: cp.absolute = 1; cp.relative = 0; break;
            case CPIO_OPT_RELATIVE: cp.relative = 1; cp.absolute = 0; break;
            case CPIO_OPT_NO_OWNER:
                if (cp.owner_set) cpio_usage_error ("--no-preserve-owner cannot be used with --owner");
                cp.no_chown = 1;
                break;
            case CPIO_OPT_SPARSE: cp.sparse = 1; break;
            case CPIO_OPT_BATCH: cp.batch = g.optarg; break;
            case CPIO_OPT_USAGE: fputs (cpio_short_help, stdout); cpio_end (0);
            case CPIO_OPT_VERSION: puts ("cpio (GNU cpio) 2.15 (bash-os)"); cpio_end (0);
            case CPIO_OPT_HELP: fputs (cpio_help, stdout); cpio_end (0);
            default: cpio_hint (64);
        }
    if (!cp.mode) {
        if (!cp.list) cpio_usage_error ("You must specify one of -oipt options.");
        cp.mode = 'i';
    }
    cpio_check ();
    if (cp.mode == 'p') {
        if (cp.file) cpio_die ("-F can be used only with --create or --extract");
        if (g.noperands > 1) cpio_usage_error ("Too many arguments");
        if (!g.noperands) cpio_usage_error ("Not enough arguments");
    } else if (cp.mode == 'o' && g.noperands) cpio_usage_error ("Too many arguments");
    else if (cp.mode == 'i')
        for (int i = 0; i < g.noperands; i++) {
            cp.pattern = xrealloc ((void *) cp.pattern, (cp.patterns + 1) * sizeof *cp.pattern);
            cp.pattern[cp.patterns++] = g.operands[i];
        }
    cpio_no_host (cp.file);
    cpio_no_host (cp.in_name);
    cpio_no_host (cp.out_name);
    if (cp.mode == 'o' && !cp.format) cp.format = CPIO_BIN;
    cp.umask = umask (0);
    if (cp.mode == 'o') umask (cp.umask);
    cp.buf = xmalloc (CPIO_BUFFER);
    cp.obuf = xmalloc (CPIO_BUFFER);
    if (cp.mode == 'i') cpio_copy_in ();
    else if (cp.mode == 'o') cpio_copy_out ();
    else cpio_copy_pass (g.operands[0]);
    if (ferror (stdout) || fflush (stdout)) cpio_die ("write error: %s", strerror (errno));
    cpio_end (cp.status);
}

int
cpio_builtin (WORD_LIST *list)
{
    cp.words = list;
    int status = bos_run_apart_output (list, cpio_main);
    QUIT;
    return status;
}

char *cpio_doc[] = {
    "Copy files into and out of archives.",
    "",
    "With -o, pack the files that standard input names, one on a line, into an",
    "archive on standard output. With -i, unpack the archive on standard input,",
    "or only the files that a PATTERN matches. With -t, list it. With -p, copy",
    "the files that standard input names into DIRECTORY.",
    "",
    "  find . | cpio -o -H newc > ../files.cpio",
    "  cpio -idm < files.cpio",
    "",
    "The formats are bin, odc, newc, crc, tar and ustar; -H names one, and -i",
    "finds out itself. `cpio --help' tells all options.",
    "",
    "Exit status: 0, or 2 when something went wrong, or 64 for a wrong option.",
    (char *) NULL
};

struct builtin cpio_struct = {
    "cpio", cpio_builtin, BUILTIN_ENABLED, cpio_doc,
    "cpio {-i|-o|-p|-t} [OPTION]... [PATTERN|DIRECTORY]...", 0
};
