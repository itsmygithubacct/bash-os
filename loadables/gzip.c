/* SPDX-License-Identifier: MIT */
/* gzip file and filter interface backed by zlib. */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <dirent.h>
#include <time.h>
#include <stdarg.h>
#include "loadables.h"
#include "utility-signal.h"

/* Diagnostics of the shared stream code, with a member trailer's CRC or
   length mismatch in gzip's own words instead of zlib's. */
extern char *this_command_name;

static void gzip_stream_error(const char *fmt, ...)
{
    char text[8192];
    va_list ap;
    va_start(ap, fmt);
    if (!strcmp(fmt, "%s%sinvalid gzip data: %s")) {
        const char *name = va_arg(ap, const char *), *sep = va_arg(ap, const char *);
        const char *why = va_arg(ap, const char *);
        int crc = !strcmp(why, "incorrect data check");
        if (crc || !strcmp(why, "incorrect length check")) {
            va_end(ap);
            fputc('\n', stderr);
            builtin_error("%s%sinvalid compressed data--%s error", name, sep, crc ? "crc" : "length");
            return;
        }
        if (!strncmp(why, "invalid ", 8)) {
            va_end(ap);
            fputc('\n', stderr);
            builtin_error("%s%sinvalid compressed data--format violated", name, sep);
            return;
        }
        va_end(ap);
        va_start(ap, fmt);
    }
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    builtin_error("%s", text);
}
#define builtin_error gzip_stream_error
#include "gzip-stream.h"
#undef builtin_error
#include "gnu-longopt.h"
#include "temp-files.h"

/* name: -1 default (save name/time when compressing, use the file's own
   name and time when decompressing), 0 for -n, 1 for -N. */
struct gzip_options { int decode, stdout_mode, keep, force, test, name, level, quiet, verbose, list, recursive, rsyncable, synchronous;
                      const char *suffix; };

/* -l totals across operands. */
struct gzip_list_state {
    int first, failed_total, write_error;
    long long total_in, total_out, header_bytes;
    char last_name[4096];
};

/* Where reading of FD begins: standard input may have been read already. */
/* Whether a member of this run has a file name. */
static int gzip_named;

static long long gzip_start(int fd)
{
    off_t at = lseek(fd, 0, SEEK_CUR);
    return at < 0 ? 0 : (long long)at;
}

/* The gzip member header where reading of FD begins (pread): its length,
   stored modification time and stored file name. -2 without the gzip magic
   number, -3 when the file ends inside the header, -1 for a header this
   reader cannot follow. */
static int gzip_header(int fd, long long *len, unsigned long *mtime, char *name, size_t namesz)
{
    unsigned char b[8192];
    ssize_t n = pread(fd, b, sizeof b, (off_t)gzip_start(fd));
    if (n < 2) return -3;
    if (n >= 4 && !memcmp(b, "PK\003\004", 4)) return -4;
    if (n >= 3 && b[0] == 0x1f && b[1] == 0x9d) return -5;   /* compress(1) data */
    if (b[0] != 0x1f || b[1] != 0x8b) return -2;
    if (n < 10) return -3;
    if (b[2] != 8) return -1;
    int flags = b[3];
    int cut = (size_t)n < sizeof b ? -3 : -1;   /* the file or only B ended */
    size_t pos = 10;
    *mtime = b[4] | (unsigned long)b[5] << 8 | (unsigned long)b[6] << 16 | (unsigned long)b[7] << 24;
    if (name && namesz) name[0] = 0;
    if (flags & 4) {
        if (pos + 2 > (size_t)n) return cut;
        pos += 2 + (b[pos] | b[pos + 1] << 8);
    }
    for (int field = 8; field <= 16; field <<= 1) {
        if (!(flags & field)) continue;
        size_t start = pos;
        while (pos < (size_t)n && b[pos]) pos++;
        if (pos >= (size_t)n) return cut;
        if (field == 8 && name && namesz) snprintf(name, namesz, "%.*s", (int)(pos - start), (const char *)b + start);
        pos++;
    }
    if (flags & 2) pos += 2;
    if (pos > (size_t)n) return cut;
    *len = (long long)pos;
    return 0;
}

static void gzip_ratio(FILE *f, long long num, long long den)
{
    fprintf(f, "%5.1f%%", den == 0 ? 0.0 : 100.0 * (double)num / (double)den);
}

/* Copy FD to a new temporary file, rewound, for byte counting. */
static FILE *gzip_spool(int fd)
{
    FILE *t = tmpfile();
    if (!t) { builtin_error("temporary file: %s", strerror(errno)); return NULL; }
    unsigned char b[32768];
    for (;;) {
        ssize_t n = bos_read(fd, b, sizeof b);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) { builtin_error("read: %s", strerror(errno)); fclose(t); return NULL; }
        if (!n) break;
        if (fwrite(b, 1, (size_t)n, t) != (size_t)n) { builtin_error("temporary file: write error"); fclose(t); return NULL; }
    }
    if (fflush(t) || lseek(fileno(t), 0, SEEK_SET) < 0) { fclose(t); return NULL; }
    return t;
}

static int gzip_copy_out(int from, int to)
{
    unsigned char b[32768];
    if (lseek(from, 0, SEEK_SET) < 0) return 1;
    for (;;) {
        ssize_t n = read(from, b, sizeof b);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) return 1;
        if (!n) return 0;
        if (bgz_write(to, b, (size_t)n)) return 1;
    }
}

static unsigned long zip_u32(const unsigned char *b)
{
    return b[0] | (unsigned long)b[1] << 8 | (unsigned long)b[2] << 16 | (unsigned long)b[3] << 24;
}

/* Read exactly LEN bytes, including any lookahead left by inflate. */
static int zip_take(int fd, z_stream *z, unsigned char *dst, size_t len)
{
    size_t n = z->avail_in < len ? z->avail_in : len;
    if (n) { memcpy(dst, z->next_in, n); z->next_in += n; z->avail_in -= n; }
    while (n < len) {
        ssize_t r = bos_read(fd, dst + n, len - n);
        if (r < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (r <= 0) return -1;
        n += (size_t)r;
    }
    return 0;
}

#define GZIP_ZIP_MORE 4
/* A single deflated ZIP local member. Names are skipped, never opened.
   Its CRC and both sizes may follow the data instead of preceding it. */
static int gzip_unzip(int in, int out, const char *name)
{
    unsigned char h[26], buf[32768], plain[32768];
    z_stream z = {0};
    if (zip_take(in, &z, h, sizeof h)) goto truncated;
    unsigned flags = h[2] | h[3] << 8, method = h[4] | h[5] << 8;
    /* Deflated, or stored (method 0) with its sizes in the header. */
    if ((method != 8 && method != 0) || (flags & ~(2u | 4u | 8u | 2048u)) || (method == 0 && (flags & 8))) {
        builtin_error("%s: unsupported ZIP method or flags", name); return 1;
    }
    unsigned long expected_crc = zip_u32(h + 10), compressed = zip_u32(h + 14), size = zip_u32(h + 18);
    size_t skip = (h[22] | h[23] << 8) + (h[24] | h[25] << 8);
    while (skip) {
        size_t n = skip < sizeof buf ? skip : sizeof buf;
        if (zip_take(in, &z, buf, n)) goto truncated;
        skip -= n;
    }
    if (method == 0) {
        unsigned long crc = crc32(0, NULL, 0), left = compressed;
        if (compressed != size) { builtin_error("%s: invalid stored ZIP data", name); return 1; }
        while (left) {
            size_t n = left < sizeof buf ? left : sizeof buf;
            if (zip_take(in, &z, buf, n)) goto truncated;
            crc = crc32(crc, buf, (uInt)n);
            if (bgz_write(out, buf, n)) return 1;
            left -= n;
        }
        if (crc != expected_crc) { builtin_error("%s: ZIP checksum or length mismatch", name); return 1; }
        return !zip_take(in, &z, h, 4) && zip_u32(h) == 0x04034b50 ? GZIP_ZIP_MORE : 0;
    }
    if (inflateInit2(&z, -MAX_WBITS) != Z_OK) { builtin_error("cannot initialize ZIP decoder"); return 1; }
    unsigned long crc = crc32(0, NULL, 0);
    int ret;
    do {
        if (!z.avail_in) {
            ssize_t n;
            do { n = bos_read(in, buf, sizeof buf); } while (n < 0 && errno == EINTR && !bos_program_is_dead ());
            if (n <= 0) { inflateEnd(&z); goto truncated; }
            z.next_in = buf; z.avail_in = (uInt)n;
        }
        z.next_out = plain; z.avail_out = sizeof plain;
        ret = inflate(&z, Z_NO_FLUSH);
        size_t n = sizeof plain - z.avail_out;
        crc = crc32(crc, plain, (uInt)n);
        if (bgz_write(out, plain, n)) { inflateEnd(&z); return 1; }
    } while (ret == Z_OK);
    unsigned long used = z.total_in, produced = z.total_out;
    inflateEnd(&z);
    if (ret != Z_STREAM_END) { builtin_error("%s: invalid deflated ZIP data", name); return 1; }
    if (flags & 8) {
        if (zip_take(in, &z, h, 4)) goto truncated;
        if (zip_u32(h) == 0x08074b50 && zip_take(in, &z, h, 4)) goto truncated;
        expected_crc = zip_u32(h);
        if (zip_take(in, &z, h, 8)) goto truncated;
        compressed = zip_u32(h); size = zip_u32(h + 4);
    }
    if (expected_crc != crc || compressed != used || size != produced) {
        builtin_error("%s: ZIP checksum or length mismatch", name); return 1;
    }
    return !zip_take(in, &z, h, 4) && zip_u32(h) == 0x04034b50 ? GZIP_ZIP_MORE : 0;
truncated:
    builtin_error("%s: unexpected end of ZIP member", name);
    return 1;
}

static int gzip_decode(int in, int out, unsigned long *mtime, const char *name, int force_copy)
{
    unsigned char head[4], buf[32768];
    size_t used = 0;
    while (used < sizeof head) {
        ssize_t n = bos_read(in, head + used, sizeof head - used);
        if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
        if (n < 0) { builtin_error("read: %s", strerror(errno)); return 1; }
        if (!n) break;
        used += (size_t)n;
    }
    if (used == 4 && zip_u32(head) == 0x04034b50) return gzip_unzip(in, out, name);
    if (used >= 3 && head[0] == 0x1f && head[1] == 0x9d) return bgz_unlzw(in, out, name, head, used);
    if (force_copy && (used < 2 || head[0] != 0x1f || head[1] != 0x8b)) {
        if (bgz_write(out, head, used)) return 1;
        for (;;) {
            ssize_t n = bos_read(in, buf, sizeof buf);
            if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
            if (n < 0) { builtin_error("read: %s", strerror(errno)); return 1; }
            if (!n) return 0;
            if (bgz_write(out, buf, (size_t)n)) return 1;
        }
    }
    if (used < 2 || head[0] != 0x1f || head[1] != 0x8b) {
        fputc('\n', stderr);
        builtin_error("%s: %s", name, used < 2 ? "unexpected end of file" : "not in gzip format");
        bgz_cut |= used < 2;
        return 1;
    }
    return bgz_decode_named(in, out, mtime, name, head, used);
}

/* RESULT is BGZ_TRAILING_GARBAGE or BGZ_TRAILING_ZEROS: GNU gzip ignores
   data after the last member that is not another member, with a warning
   (exit status 2); zero padding is ignored silently unless -v. Returns
   whether this counts as a warning. */
static int gzip_trailing(const struct gzip_options *o, const char *shown, int result)
{
    int garbage = result == BGZ_TRAILING_GARBAGE;
    if (!garbage && !o->verbose) return 0;
    if (!o->quiet) {
        fflush(stdout);
        fputc('\n', stderr);
        builtin_error("%s: decompression OK, trailing %s ignored", shown, garbage ? "garbage" : "zero bytes");
    }
    return 1;
}

static long long gzip_fd_size(int fd)
{
    struct stat st;
    return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? (long long)st.st_size : -1;
}

static int gzip_same_input(const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
        a->st_size == b->st_size && a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
}

/* The suffixes gunzip strips, as GNU gzip: -S's, then .gz .z .taz .tgz -gz
   -z _z, compared without case; .taz and .tgz become .tar (x3-120). */
static int gzip_known_suffix(const char *file, const char *user, size_t *cut, int *tar)
{
    static const char *known[] = { ".gz", ".z", ".taz", ".tgz", "-gz", "-z", "_z", NULL };
    size_t len = strlen(file);
    for (int i = -1; i < 0 || known[i]; i++) {
        const char *sfx = i < 0 ? user : known[i];
        size_t sl = strlen(sfx);
        if (sl && len > sl && !strcasecmp(file + len - sl, sfx)) {
            *cut = sl;
            *tar = i >= 0 && (!strcmp(sfx, ".taz") || !strcmp(sfx, ".tgz"));
            return 1;
        }
    }
    return 0;
}

/* As GNU gzip, a missing NAME to decompress also means NAME with a suffix.
   Returns the first such file there is, or for the message NAME.gz; NULL when
   NAME has a suffix already. */
static char *gzip_other_name(const char *file, const char *user)
{
    const char *const tries[] = { user, ".gz", ".z", "-z", ".Z", user };
    size_t cut;
    int tar;
    if (gzip_known_suffix(file, user, &cut, &tar)) return NULL;
    char *name = xmalloc(strlen(file) + strlen(user) + 4);
    struct stat st;
    for (size_t i = 0; i < sizeof tries / sizeof *tries; i++) {
        sprintf(name, "%s%s", file, tries[i]);
        if (lstat(name, &st) == 0) break;
    }
    return name;
}

/* Set *MTIME to the last nonzero time stored in FD's gzip members, the one
   GNU gzip -N restores. The shared decoder reports only the first member's
   time, and a later header can be found only by inflating up to it. FD's
   offset is not moved; trailing data that is not a member ends the scan. */
static void gzip_last_mtime(int fd, unsigned long *mtime)
{
    z_stream z = {0};
    gz_header header = {0};
    unsigned char in[8192], out[8192];
    off_t pos = 0;
    if (inflateInit2(&z, 15 + 16) != Z_OK) return;
    inflateGetHeader(&z, &header);
    for (;;) {
        if (!z.avail_in) {
            ssize_t n = pread(fd, in, sizeof in, pos);
            if (n < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
            if (n <= 0) break;
            z.next_in = in; z.avail_in = (uInt)n;
            pos += n;
        }
        z.next_out = out; z.avail_out = sizeof out;
        int status = inflate(&z, Z_NO_FLUSH);
        if (status == Z_STREAM_END) {
            if (header.time) *mtime = header.time;
            if (inflateReset(&z) != Z_OK) break;
            /* The reset also drops the header request. */
            memset(&header, 0, sizeof header);
            inflateGetHeader(&z, &header);
        } else if (status != Z_OK && status != Z_BUF_ERROR) break;
    }
    inflateEnd(&z);
}

static int gzip_tree(const char *dir, const struct gzip_options *o, struct gzip_list_state *ls);
static int gzip_list_one(const char *file, const struct gzip_options *o, struct gzip_list_state *ls, int in_tree);

/* Keep extension components when shortening a basename for the suffix. */
static int gzip_shorten(char *dest, size_t suffix_len)
{
    char *base = strrchr(dest, '/');
    base = base ? base + 1 : dest;
    char *dir = base == dest ? strdup(".") : strndup(dest, base - dest);
    if (!dir) return -1;
    long max = pathconf(dir, _PC_NAME_MAX);
    free(dir);
    size_t len = strlen(base);
    if (max <= 0 || len <= (size_t)max) return 0;
    if (suffix_len >= (size_t)max) { errno = ENAMETOOLONG; return -1; }
    if (suffix_len == 3 && len >= 7 && !strcmp(base + len - 7, ".tar.gz")) {
        strcpy(base + len - 7, ".tgz");
        return 1;
    }
    size_t excess = len - max;
    char *end = base + len - suffix_len;
    char *dot = end > base + 1 ? memchr(base + 1, '.', end - base - 1) : NULL;
    if (dot && (size_t)(dot - base) > excess) end = dot;
    memmove(end - excess, end, strlen(end) + 1);
    return 1;
}

/* IN_TREE: reached through -r, where suffix mismatches are skipped silently
   (reported with -v) without changing the exit status, as GNU gzip does. */
static int gzip_one(const char *file, const struct gzip_options *o, struct gzip_list_state *ls, int in_tree)
{
    int from_stdin = !strcmp(file, "-");
    struct stat dirst;
    static int other;           /* FILE is already another name of it */
    if (!from_stdin && !other && (o->decode || o->test || o->list) && lstat(file, &dirst) < 0 && errno == ENOENT) {
        char *alt = gzip_other_name(file, o->suffix);
        if (alt) {
            other = 1;
            int r = gzip_one(alt, o, ls, in_tree);
            other = 0;
            free(alt);
            return r;
        }
    }
    if (!from_stdin && (o->force ? stat(file, &dirst) : lstat(file, &dirst)) == 0 && S_ISDIR(dirst.st_mode)) {
        if (o->recursive) return gzip_tree(file, o, ls);
        if (!o->quiet) builtin_error("%s is a directory -- ignored", file);
        return 2;
    }
    if (o->list) return gzip_list_one(file, o, ls, in_tree);
    int filter = from_stdin || o->stdout_mode || o->test;
    struct stat entry;
    int followed_link = !filter && o->force && lstat(file, &entry) == 0 && S_ISLNK(entry.st_mode);
    /* GNU treats an unforced named-input symlink as an open error, even
       under -q. Filters and explicit -f may follow the input link. */
    int flags = O_RDONLY | O_CLOEXEC | O_NONBLOCK;
    if (!filter && !o->force) flags |= O_NOFOLLOW;
    int in = from_stdin ? 0 : open(file, flags);
    if (in < 0) { builtin_error("%s: %s", file, strerror(errno)); return 1; }
    struct stat st;
    if (fstat(in, &st)) { if (in) close(in); return 1; }
    /* O_NONBLOCK only keeps the open of a FIFO without a writer from
       waiting. The data is read blocking, as GNU gzip does after EAGAIN:
       a pipe given by path (/dev/stdin, <(...)) may not have it yet
       (r80-a3-011). */
    if (!from_stdin) {
        int fl = fcntl(in, F_GETFL);
        if (fl >= 0 && (fl & O_NONBLOCK)) fcntl(in, F_SETFL, fl & ~O_NONBLOCK);
    }
    /* GNU gzip's wording for each refusal, a warning (status 2), also for
       a special file met under -r (a5-073, a5-085). */
    if (!filter && !S_ISREG(st.st_mode)) {
        if (!o->quiet) builtin_error("%s is not a directory or a regular file - ignored", file);
        close(in); return 2;
    }
    if (!filter && !o->force && st.st_nlink > 1) {
        unsigned long others = (unsigned long)st.st_nlink - 1;
        if (!o->quiet) builtin_error("%s has %lu other link%s -- file ignored", file, others, others > 1 ? "s" : "");
        close(in); return 2;
    }
    struct stat lst;
    /* GNU gzip looks only when it reads standard input: gzip -c FILE writes. */
    if (from_stdin && !o->force && isatty(o->decode || o->test ? 0 : 1)) {
        int read = o->decode || o->test;
        builtin_error("compressed data not %s a terminal. Use -f to force %scompression.",
                      read ? "read from" : "written to", read ? "de" : "");
        fputs("For help, type: gzip -h\n", stderr);
        return 1;
    }
    char *dest = NULL, *temp = NULL;
    FILE *spool_in = NULL, *spool_out = NULL;
    int out = o->test ? -1 : 1, rc = 0;
    long long header_len = 0;
    unsigned long stored_mtime = 0;
    char stored_name[1024] = "";
    int bad_header = 0, warned = 0, shortened = 0, replace = o->force;
    if (o->decode && S_ISREG(st.st_mode) &&
        (bad_header = gzip_header(in, &header_len, &stored_mtime, stored_name, sizeof stored_name)) < 0)
        header_len = 0;
    if (!filter) {
        size_t len = strlen(file), slen = strlen(o->suffix);
        size_t cut = slen;
        int tgz = 0;
        if (o->decode) {
            if (!gzip_known_suffix(file, o->suffix, &cut, &tgz)) {
                /* GNU gzip sets status 2 only with the warning: -q, or -r
                   without -v, skips the file silently with status 0. */
                rc = 0;
                if (o->verbose || (!in_tree && !o->quiet)) {
                    builtin_error("%s: unknown suffix -- ignored", file);
                    rc = 2;
                }
                goto done;
            }
            /* -N: the stored name, in the input's directory. */
            const char *stored = strrchr(stored_name, '/');
            stored = stored ? stored + 1 : stored_name;
            const char *slash = strrchr(file, '/');
            size_t dirlen = slash ? (size_t)(slash - file) + 1 : 0;
            if (o->name == 1 && *stored && strcmp(stored, ".") && strcmp(stored, "..")) {
                dest = malloc(dirlen + strlen(stored) + 1);
                if (dest) { memcpy(dest, file, dirlen); strcpy(dest + dirlen, stored); }
            } else {
                dest = malloc(len + 5);
                if (dest) { memcpy(dest, file, len - cut); strcpy(dest + len - cut, tgz ? ".tar" : ""); }
            }
        } else {
            /* GNU gzip 1.13 leaves a name that already ends in a known suffix
               (the -S suffix, then .gz .z .taz .tgz -gz -z _z, any case) and
               warns with status 0. -f appends the configured suffix anyway. */
            size_t known = 0;
            int known_tar = 0;
            if (!o->force && gzip_known_suffix(file, o->suffix, &known, &known_tar)) {
                if (o->verbose || (!in_tree && !o->quiet))
                    builtin_error("%s already has %s suffix -- unchanged", file, file + len - known);
                rc = 0; goto done;
            }
            dest = malloc(len + slen + 1);
            if (dest) { strcpy(dest, file); strcat(dest, o->suffix); }
        }
        if (!dest) { rc = 1; goto done; }
        if (!o->decode && (shortened = gzip_shorten(dest, slen)) < 0) {
            builtin_error("%s: %s", dest, strerror(errno)); rc = 1; goto done;
        }
    }
    /* After the suffix check and before the output check, as GNU gzip. */
    int force_copy = o->decode && o->force && filter && !o->test;
    if (!force_copy && (bad_header == -2 || bad_header == -3)) {
        fputc('\n', stderr);
        builtin_error("%s: %s", from_stdin ? "stdin" : file, bad_header == -2 ? "not in gzip format" : "unexpected end of file");
        bgz_cut |= bad_header != -2;
        rc = 1; goto done;
    }
    if (!filter) {
        if (!replace && lstat(dest, &lst) == 0) {
            if (isatty(STDIN_FILENO)) {
                fprintf(stderr, "%s: %s already exists; do you wish to overwrite (y or n)? ",
                        this_command_name, dest);
                fflush(stderr);
                char c;
                if (read(STDIN_FILENO, &c, 1) == 1 && c != '\n') {
                    replace = c == 'y' || c == 'Y';
                    while (read(STDIN_FILENO, &c, 1) == 1 && c != '\n') {}
                }
                if (!replace) builtin_error("\tnot overwritten");
            } else builtin_error("%s already exists;\tnot overwritten", dest);
            if (!replace) { rc = 2; goto done; }
        }
        const char *slash = strrchr(dest, '/');
        size_t dirlen = slash ? (size_t)(slash - dest) + 1 : 0;
        static const char pattern[] = ".gzip.XXXXXX";
        temp = malloc(dirlen + sizeof pattern);
        if (!temp) { rc = 1; goto done; }
        memcpy(temp, dest, dirlen);
        memcpy(temp + dirlen, pattern, sizeof pattern);
        out = bos_temp_open(temp);
        if (out < 0) { int failed = errno; fputc('\n', stderr); builtin_error("%s: %s", dest, strerror(failed)); free(temp); temp = NULL; rc = 1; goto done; }
    }
    const char *base = strrchr(file, '/'); base = base ? base + 1 : file;
    unsigned long mtime = 0;
    /* Standard input gets a name only when a file with one came before it. */
    int save_name = from_stdin ? o->name != 0 && gzip_named : o->name != 0 || shortened;
    if (from_stdin) base = "stdin";
    else gzip_named |= save_name;
    /* -v needs both byte counts: spool a stream input or output. */
    int src = in, dst = out;
    long long bytes_in = gzip_fd_size(in), bytes_out = -1;
    if (bytes_in > 0 && from_stdin) {
        bytes_in -= gzip_start(in);
        if (bytes_in < 0) bytes_in = 0;
    }
    if (o->verbose && !o->test && bytes_in < 0) {
        if (!(spool_in = gzip_spool(in))) { rc = 1; goto done; }
        src = fileno(spool_in);
        bytes_in = gzip_fd_size(src);
        if (o->decode && gzip_header(src, &header_len, &stored_mtime, NULL, 0) < 0) header_len = 0;
    }
    if (o->verbose && !o->test && filter) {
        if (!(spool_out = tmpfile())) { builtin_error("temporary file: %s", strerror(errno)); rc = 1; goto done; }
        dst = fileno(spool_out);
    }
    /* GNU names the file before working on it, once the header checks out. */
    if (o->verbose && !from_stdin && (!o->decode || header_len)) { fprintf(stderr, "%s:\t", file); fflush(stderr); }
    bgz_out_name = filter ? "stdout" : dest;
    rc = o->decode ? gzip_decode(src, dst, &mtime, from_stdin ? "stdin" : file, force_copy) :
        bgz_encode_flags(src, dst, o->level, save_name ? base : NULL,
                         o->name != 0 && S_ISREG(st.st_mode) ? (unsigned long)st.st_mtime : 0, o->rsyncable);
    if (rc == GZIP_ZIP_MORE) {
        if (!o->quiet) builtin_error("%s has more than one entry%s", file, filter ? "--rest ignored" : " -- unchanged");
        warned = 1;
        rc = filter ? 0 : 1;
    }
    if (rc == BGZ_TRAILING_GARBAGE || rc == BGZ_TRAILING_ZEROS) {
        warned = gzip_trailing(o, from_stdin ? "stdin" : file, rc);
        rc = 0;
    }
    if (o->verbose && !rc && !o->test) bytes_out = gzip_fd_size(dst);
    if (spool_out && !rc && gzip_copy_out(dst, out)) rc = 1;
    if (o->verbose && !rc) {
        if (!from_stdin && o->decode && !header_len) fprintf(stderr, "%s:\t", file);
        if (o->test) fputs(" OK", stderr);
        else if (bytes_out >= 0 && bytes_in >= 0 && !(from_stdin && o->decode)) {
            long long header = o->decode ? header_len + 8 : 10 + (save_name ? (long long)strlen(base) + 1 : 0) + 8;
            if (o->decode) gzip_ratio(stderr, bytes_out - (bytes_in - header), bytes_out);
            else gzip_ratio(stderr, bytes_in - (bytes_out - header), bytes_in);
        }
        if (!o->test && !from_stdin)
            fprintf(stderr, " -- %s %s", o->keep ? "created" : "replaced with", filter ? "stdout" : dest);
        if (!(from_stdin && o->decode && !o->test)) fputc('\n', stderr);
    }
    if (!filter) {
        struct timespec times[2] = { st.st_atim, st.st_mtim };
        if (o->decode && o->name == 1 && !rc) gzip_last_mtime(in, &mtime);
        /* GNU decompression keeps the input's own time unless -N. */
        if (o->decode && o->name == 1 && mtime) { times[1].tv_sec = (time_t)mtime; times[1].tv_nsec = 0; }
        if (fchmod(out, st.st_mode & 0777) || futimens(out, times)) rc = 1;
        if (o->synchronous && fsync(out)) { builtin_error("%s: %s", dest, strerror(errno)); rc = 1; }
        if (close(out)) rc = 1;
        out = -1;
        if (!rc) {
            /* Publish only complete streams. -f replaces the directory entry,
               never follows an existing destination symlink. */
            if (replace ? rename(temp, dest) : link(temp, dest)) {
                builtin_error("%s: %s", dest, strerror(errno)); rc = 1;
            } else {
                if (shortened && !o->quiet && !o->verbose)
                    builtin_error("%s compressed to %s", file, dest);
                if (o->keep) goto done;
                struct stat current;
                int unchanged = lstat(file, &lst) == 0;
                if (followed_link)
                    unchanged = unchanged && gzip_same_input(&lst, &entry) &&
                        fstat(in, &current) == 0 && gzip_same_input(&current, &st);
                else
                    unchanged = unchanged && gzip_same_input(&lst, &st);
                if (!unchanged) {
                    builtin_error("%s changed while processing -- input retained", file); rc = 1;
                } else if (unlink(file)) { builtin_error("%s: %s", file, strerror(errno)); rc = 1; }
            }
        }
    }
done:
    if (spool_in) fclose(spool_in);
    if (spool_out) fclose(spool_out);
    if (!from_stdin && close(in)) rc = 1;
    if (temp) { unlink(temp); bos_temp_done(temp); free(temp); }
    bgz_out_name = NULL;
    free(dest);
    return rc ? rc : warned ? 2 : 0;
}

/* -r: every entry below DIR, in directory order, symlinks not followed. */
static int gzip_tree(const char *dir, const struct gzip_options *o, struct gzip_list_state *ls)
{
    DIR *d = opendir(dir);
    if (!d) { builtin_error("%s: %s", dir, strerror(errno)); return 1; }
    int rc = 0;
    struct dirent *de;
    while (!bgz_cut && (de = readdir(d))) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        size_t len = strlen(dir);
        char *path = malloc(len + strlen(de->d_name) + 2);
        if (!path) { builtin_error("out of memory"); rc = 1; break; }
        sprintf(path, "%s%s%s", dir, len && dir[len - 1] == '/' ? "" : "/", de->d_name);
        struct stat st;
        int result;
        if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) result = gzip_tree(path, o, ls);
        else result = gzip_one(path, o, ls, 1);
        if (result == 1 || !rc) rc = result;
        free(path);
    }
    closedir(d);
    return rc;
}

/* 1 when a second gzip member follows the first. Inflate stops at the
   member boundary, so a 1f 8b inside compressed bytes is not a member.
   On any decode failure, report a single member and keep that ratio. */
static int gzip_second_member(int fd, long long start, long long size)
{
    z_stream z;
    unsigned char in[8192], out[8192];
    long long pos = 0;
    int st = Z_OK, second = 0;
    memset(&z, 0, sizeof z);
    if (inflateInit2(&z, 15 + 16) != Z_OK) return 0;
    while (st != Z_STREAM_END) {
        if (!z.avail_in) {
            size_t want;
            ssize_t n;
            if (pos >= size) break;
            want = sizeof in;
            if ((long long)want > size - pos) want = (size_t)(size - pos);
            n = pread(fd, in, want, start + pos);
            if (n <= 0) break;
            z.next_in = in;
            z.avail_in = (uInt)n;
            pos += n;
        }
        z.next_out = out;
        z.avail_out = sizeof out;
        {
            uInt before = z.avail_in;
            st = inflate(&z, Z_NO_FLUSH);
            if (st == Z_STREAM_END) break;
            if (st != Z_OK && st != Z_BUF_ERROR) break;
            if (st == Z_BUF_ERROR && z.avail_in == before && z.avail_out == sizeof out) break;
        }
    }
    if (st == Z_STREAM_END) {
        long long at = pos - (long long)z.avail_in;
        unsigned char mag[2];
        if (z.avail_in >= 2)
            second = z.next_in[0] == 0x1f && z.next_in[1] == 0x8b;
        else if (at + 2 <= size && pread(fd, mag, 2, start + at) == 2)
            second = mag[0] == 0x1f && mag[1] == 0x8b;
    }
    inflateEnd(&z);
    return second;
}

/* -l: GNU gzip's listing of the stored sizes, from the header and the
   trailer's CRC and length, once the whole file has decoded correctly. */
static int gzip_list_one(const char *file, const struct gzip_options *o, struct gzip_list_state *ls, int in_tree)
{
    size_t len = strlen(file), slen = strlen(o->suffix);
    int has_suffix = len > slen && !strcmp(file + len - slen, o->suffix);
    int tgz = !has_suffix && !strcmp(o->suffix, ".gz") && len > 4 && !strcmp(file + len - 4, ".tgz");
    if (in_tree && !has_suffix && !tgz) return 0;
    int from_stdin = !strcmp(file, "-");
    int fd = from_stdin ? 0 : open(file, O_RDONLY | O_CLOEXEC);
    const char *shown = from_stdin ? "stdin" : file;
    if (fd < 0) { builtin_error("%s: %s", shown, strerror(errno)); return 1; }
    FILE *spool = NULL;
    if (gzip_fd_size(fd) < 0) {
        spool = gzip_spool(fd);
        if (!spool) { if (!from_stdin) close(fd); return 1; }
    }
    int src = spool ? fileno(spool) : fd;
    long long header_len, start = gzip_start(src), size = gzip_fd_size(src) - start;
    unsigned long stamp;
    char stored[1024];
    unsigned char trailer[8];
    int rc = 0;
    int bad = gzip_header(src, &header_len, &stamp, stored, sizeof stored);
    if (bad < 0 || size < 18 || pread(src, trailer, 8, start + size - 8) != 8) {
        fputc('\n', stderr);
        builtin_error("%s: %s", shown, bad == -3 || (bad == 0 && size < 18) ? "unexpected end of file" : "not in gzip format");
        bgz_cut |= bad == -3 || (bad == 0 && size < 18);
        ls->header_bytes = 0;   /* as GNU gzip's totals then count */
        rc = 1;
        goto out;
    }
    /* The last 8 bytes are a trailer only in an intact file: decode it all,
       discarding the data. As GNU gzip, a damaged file (status 1) or one
       with trailing data (2 after the warning) is not listed. */
    if (lseek(src, (off_t)start, SEEK_SET) < 0) { builtin_error("%s: %s", shown, strerror(errno)); rc = 1; goto out; }
    int decoded = bgz_decode_named(src, -1, NULL, shown, NULL, 0);
    if (decoded) {
        if (decoded == BGZ_TRAILING_GARBAGE || decoded == BGZ_TRAILING_ZEROS)
            rc = gzip_trailing(o, shown, decoded) ? 2 : 0;
        else rc = 1;
        goto out;
    }
    unsigned long crc = trailer[0] | (unsigned long)trailer[1] << 8 | (unsigned long)trailer[2] << 16 | (unsigned long)trailer[3] << 24;
    long long out_size = trailer[4] | (long long)trailer[5] << 8 | (long long)trailer[6] << 16 | (long long)trailer[7] << 24;
    char name[4096];
    const char *base = strrchr(stored, '/');
    base = base ? base + 1 : stored;
    const char *slash = strrchr(shown, '/');
    int dirlen = slash ? (int)(slash - shown) + 1 : 0;
    if (o->name == 1 && *base) snprintf(name, sizeof name, "%.*s%s", dirlen, shown, base);
    else if (from_stdin) snprintf(name, sizeof name, "stdout");
    else {
        size_t sl = strlen(shown), cut = 0;
        int tar = 0;
        if (!gzip_known_suffix(shown, o->suffix, &cut, &tar)) cut = 0;
        snprintf(name, sizeof name, "%.*s%s", (int)(sl - cut), shown, tar ? ".tar" : "");
    }
    if (ls->first) {
        ls->first = 0;
        if (o->verbose) fputs("method  crc     date  time  ", stdout);
        if (!o->quiet) printf("%19s %19s  ratio uncompressed_name\n", "compressed", "uncompressed");
    }
    if (o->verbose) {
        static const char months[][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
        struct stat st;
        /* Listing follows the same -N policy as restoring a file. Only a
           regular file has a time of its own; a pipe shows the epoch. */
        time_t when = o->name == 1 && stamp ? (time_t)stamp
                    : (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) ? st.st_mtime : 0);
        struct tm tm;
        printf("%5s %08lx ", "defla", crc);
        if (localtime_r(&when, &tm)) printf("%s%3d %02d:%02d ", months[tm.tm_mon], tm.tm_mday, tm.tm_hour, tm.tm_min);
        else fputs("??? ?? ??:?? ", stdout);
    }
    printf("%19lld %19lld ", size, out_size);
    ls->total_in += size; ls->total_out += out_size;
    /* A later member drops the header allowance: the ratio is
       100 * (last length - whole file) / last length. One member keeps
       the header and the 8-byte trailer in the allowance. */
    ls->header_bytes = gzip_second_member(src, start, size) ? 0 : header_len + 8;
    gzip_ratio(stdout, out_size - (size - ls->header_bytes), out_size);
    printf(" %s\n", name);
    strcpy(ls->last_name, name);
    if (ferror(stdout) && !ls->write_error) ls->write_error = errno ? errno : EIO;
out:
    if (spool) fclose(spool);
    if (!from_stdin) close(fd);

    return rc;
}

static int gzip_run(WORD_LIST *list, int decode)
{
    struct gzip_options o = { .level = 6, .suffix = ".gz", .name = -1 };
    o.decode = decode;
    struct gzip_list_state ls = { .first = 1 };
    size_t count = 0;
    for (WORD_LIST *p = list; p; p = p->next) count++;
    const char **files = calloc(count + 1, sizeof *files);
    if (!files) { builtin_error("out of memory"); return 1; }
    size_t used = 0;
    int rc = 0, c;
    enum { GZ_OPT_RSYNCABLE = BOS_OPT_FIRST, GZ_OPT_SYNCHRONOUS };
    static const struct bos_longopt longopts[] = {
        { "ascii", BOS_NO_ARG, 'a' }, { "to-stdout", BOS_NO_ARG, 'c' },
        { "stdout", BOS_NO_ARG, 'c' }, { "decompress", BOS_NO_ARG, 'd' },
        { "uncompress", BOS_NO_ARG, 'd' }, { "force", BOS_NO_ARG, 'f' },
        { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "keep", BOS_NO_ARG, 'k' }, { "list", BOS_NO_ARG, 'l' },
        { "license", BOS_NO_ARG, 'L' }, { "lzw", BOS_NO_ARG, 'Z' },
        { "no-name", BOS_NO_ARG, 'n' },
        { "name", BOS_NO_ARG, 'N' }, { "quiet", BOS_NO_ARG, 'q' },
        { "silent", BOS_NO_ARG, 'q' }, { "synchronous", BOS_NO_ARG, GZ_OPT_SYNCHRONOUS },
        { "recursive", BOS_NO_ARG, 'r' },
        { "suffix", BOS_REQ_ARG, 'S' }, { "test", BOS_NO_ARG, 't' },
        { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { "fast", BOS_NO_ARG, '1' }, { "best", BOS_NO_ARG, '9' }, { "rsyncable", BOS_NO_ARG, GZ_OPT_RSYNCABLE },
        { "bits", BOS_REQ_ARG, 'b' },
        { NULL, 0, 0 }
    };
    /* GNU gzip's getopt_long: permuted operands, unambiguous prefixes,
       glibc's diagnostics and gzip's own `gzip --help' hint, status 1. */
    WORD_LIST *defaults = NULL, **tail = &defaults;
    SHELL_VAR *env = find_variable("GZIP");
    if (env && exported_p(env) && value_cell(env)) {
        char *words = strdup(value_cell(env)), *save;
        if (!words) { free(files); return 1; }
        for (char *word = strtok_r(words, " \t\n", &save); word; word = strtok_r(NULL, " \t\n", &save)) {
            *tail = make_word_list(make_word(word), NULL);
            tail = &(*tail)->next;
        }
        free(words);
    }
    int in_env = defaults != NULL, ascii = 0;
    bos_getopt g;
    bos_getopt_init(&g, "gzip", "ab:cdfhklLnNqrtvVS:Z123456789", longopts, in_env ? defaults : list);
    g.no_hint = 1;
    for (;;) {
        c = bos_getopt_next(&g);
        if (in_env && c == -1 && !g.noperands && !g.ended) {
            if (!o.quiet) fputs("gzip: warning: GZIP environment variable is deprecated; use an alias or script\n", stderr);
            bos_getopt_free(&g);
            bos_getopt_init(&g, "gzip", "ab:cdfhklLnNqrtvVS:Z123456789", longopts, list);
            g.no_hint = 1;
            in_env = 0;
            continue;
        }
        if (c == BOS_OPT_ERROR) goto option_error;
        if (in_env && c != GZ_OPT_RSYNCABLE && (c <= 0 || c > 127 || !strchr("123456789nNqv", c))) {
            /* Report the option itself, without an attached argument or
               other options from the same cluster. */
            if (c == -1 && g.noperands && (!g.ended || g.nbefore))
                builtin_error("%s: non-option in GZIP environment variable", g.operands[0]);
            else if (c == -1)
                builtin_error("--: option not valid in GZIP environment variable");
            else if (g.longname)
                builtin_error("--%s: option not valid in GZIP environment variable", g.longname);
            else
                builtin_error("-%c: option not valid in GZIP environment variable", c);
            goto option_error;
        }
        if (c == -1) break;
        switch (c) {
            case 'c': o.stdout_mode = 1; break;
            case 'd': o.decode = 1; break;
            case 'k': o.keep = 1; break;
            case 'f': o.force = 1; break;
            case 't': o.test = o.decode = 1; break;
            case 'n': o.name = 0; break;
            case 'N': o.name = 1; break;
            case 'q': o.quiet = 1; o.verbose = 0; break;
            case 'v': o.verbose = 1; o.quiet = 0; break;
            case 'l': o.list = o.decode = 1; break;
            case 'r': o.recursive = 1; break;
            case '1': case '2': case '3': case '4': case '5': case '6': case '7': case '8': case '9': o.level = c - '0'; break;
            case 'S': o.suffix = g.optarg; break;
            case 'b':       /* a limit for compress(1)'s format, without effect here */
                if (*g.optarg && !g.optarg[strspn(g.optarg, "0123456789")]) break;
                builtin_error("-b operand is not an integer");
                goto option_error;
            case 'a': ascii = 1; break;
            case 'Z':
                builtin_error("-Z not supported in this version");
                goto option_error;
            case GZ_OPT_SYNCHRONOUS: o.synchronous = 1; break;
            case GZ_OPT_RSYNCABLE: o.rsyncable = 1; break;
            case 'h': case BOS_OPT_HELP:
                puts("Usage: gzip [-cdfklnNqrtv1-9] [-S SUFFIX] [--rsyncable] [FILE...]\nCompress files to .gz, or filter stdin. -d decompresses, -c writes stdout,\n-k keeps input, -f overwrites, -t checks integrity, -n omits name/time,\n-N restores the stored name/time, -l lists sizes, -r recurses, -v reports ratios.\n-L, --license shows license information. --rsyncable makes rsync-friendly output.");
                bos_getopt_free(&g); goto done;
            case 'L':
                puts("gzip (bash-os)\nCopyright (c) 2026 bash_linux contributors\nLicensed under the MIT License.");
                bos_getopt_free(&g); goto done;
            case 'V':
            case BOS_OPT_VERSION:
                puts("gzip 1.13"); bos_getopt_free(&g); goto done;
            default:
            option_error:
                fflush(stdout);
                fputs("Try `gzip --help' for more information.\n", stderr);
                bos_getopt_free(&g); rc = 1; goto done;
        }
    }
    for (int i = 0; i < g.noperands; i++) files[used++] = g.operands[i];
    bos_getopt_free(&g);
    if (ascii && !o.quiet) builtin_error("option --ascii ignored on this system");
    if (!*o.suffix || strlen(o.suffix) > 30) {
        builtin_error("invalid suffix '%s'", o.suffix);
        rc = 1; goto done;
    }
    if (!used) files[used++] = "-";
    bgz_cut = 0;
    gzip_named = 0;
    /* A file that ends too early ends the whole run, as in GNU gzip. */
    for (size_t i = 0; i < used && !bgz_cut; i++) {
        int result = gzip_one(files[i], &o, &ls, 0);
        if (result == 1 || !rc) rc = result;
    }
    if (!bgz_cut && o.list && used > 1 && !o.quiet && !ls.first && ls.total_in > 0 && ls.total_out > 0) {
        if (o.verbose) fputs("                            ", stdout);
        printf("%19lld %19lld ", ls.total_in, ls.total_out);
        gzip_ratio(stdout, ls.total_out - (ls.total_in - ls.header_bytes), ls.total_out);
        puts(" (totals)");
    }
done:
    dispose_words(defaults);
    free(files);
    errno = 0;
    if (fflush(stdout) || ferror(stdout)) {
        int err = ls.write_error ? ls.write_error : errno ? errno : EIO;
        clearerr(stdout);
        if (ls.last_name[0]) {
            fputc('\n', stderr);
            builtin_error("%s: %s", ls.last_name, strerror(err));
        }
        rc = 1;
    }
    return rc;
}

/* gunzip and uncompress are gzip -d, and messages name gzip for them too. */
int gzip_builtin(WORD_LIST *list)
{
    char *name = this_command_name;
    int decode = name && (!strcmp(name, "gunzip") || !strcmp(name, "uncompress"));
    if (decode) this_command_name = (char *)"gzip";
    int rc = gzip_run(list, decode);
    this_command_name = name;
    return rc;
}

char *gzip_doc[] = {
    "Compress/decompress gzip files or stdin, including concatenated members.",
    "-c stdout, -d decompress, -k keep, -f force, -t test, -n no name/time,",
    "-N restore the stored name and time when decompressing (by default the",
    "suffix is removed and the compressed file's time is kept, as GNU gzip),",
    "-l list compressed/uncompressed sizes and ratio (-lv adds method, CRC, date),",
    "-r recurse into directories, -v report each file's ratio on stderr,",
    "-1..-9 compression level, -S suffix, -q quiet. Checks CRC and truncation.",
    "--rsyncable resets the compressor at content-defined points (rsync-friendly).",
    "Trailing garbage after the last member is ignored with GNU's warning",
    "\"decompression OK, trailing garbage ignored\" and exit status 2.", NULL
};
struct builtin gzip_struct = {
    "gzip", gzip_builtin, BUILTIN_ENABLED, gzip_doc, "gzip [-cdfklnNqrtv1-9] [-S SUFFIX] [--rsyncable] [FILE...]", 0
};
