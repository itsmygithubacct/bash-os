/* SPDX-License-Identifier: MIT */
/* ldconfig for bash-os. Cache layouts inferred from Debian 13 output. */
#include <config.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <dirent.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdarg.h>
#include <unistd.h>
#include "loadables.h"
#include "run-apart.h"
#include "gnu-longopt.h"
#include "elf-read.h"

#define VERSION_TEXT "ldconfig (Debian GLIBC 2.41-12+deb13u6)"
#define GENERATOR VERSION_TEXT " stable release version 2.41"
#define MAGIC "glibc-ld.so.cache1.1"
#define LEGACY "ld.so-1.7.0"
#define EXT_MAGIC 0xeaa42174
#define HWCAP (UINT64_C(1) << 62)

/* All scan state lives in the command child. */
static int verbose, no_links, no_cache, rootfd = AT_FDCWD;
static const char *root, *cache = "/etc/ld.so.cache";
static enum { NEW, OLD, COMPAT } format;

static void
message (int fatal, int err, const char *fmt, ...)
{
    va_list args;
    fflush (stdout);
    fputs ("ldconfig: ", stderr);
    va_start (args, fmt);
    vfprintf (stderr, fmt, args);
    va_end (args);
    if (err) fprintf (stderr, ": %s", strerror (err));
    fputc ('\n', stderr);
    if (fatal) _exit (1);
}

static void *
resize (void *p, size_t n, size_t size)
{
    if (n > SIZE_MAX / size || !(p = realloc (p, n * size)))
        message (1, 0, "memory exhausted");
    return p;
}

static char *
join (const char *a, const char *sep, const char *b)
{
    char *s = resize (NULL, strlen (a) + strlen (sep) + strlen (b) + 1, 1);
    return strcat (strcat (strcpy (s, a), sep), b);
}

static char *
copy (const char *s)
{
    return join (s, "", "");
}

/* When chroot is unavailable, let the kernel resolve absolute symlinks
   and .. inside the root. Mutations use a pinned parent and a basename. */
static int
open_path (const char *path, int flags)
{
    flags |= O_CLOEXEC;
    if (!root) return open (path, flags);
    if (rootfd < 0) { errno = ENOENT; return -1; }
#ifdef SYS_openat2
    struct { uint64_t flags, mode, resolve; } how = { flags, 0, 0x10 /* RESOLVE_IN_ROOT */ };
    return syscall (SYS_openat2, rootfd, path, &how, sizeof how);
#else
    errno = ENOSYS;
    return -1;
#endif
}

static int
path_stat (const char *path, struct stat *st, int follow)
{
    int fd = open_path (path, O_PATH | (follow ? 0 : O_NOFOLLOW));
    if (fd < 0) return -1;
    int rc = fstat (fd, st);
    close (fd);
    return rc;
}

static char *
parent (const char *path, const char **base)
{
    char *dir = copy (path), *slash = strrchr (dir, '/');
    if (!slash) { free (dir); *base = path; return copy ("."); }
    *base = path + (slash - dir) + 1;
    slash[slash == dir] = 0;
    return dir;
}

static DIR *
directory (const char *name)
{
    int fd = open_path (name, O_RDONLY | O_DIRECTORY);
    if (fd < 0) return NULL;
    DIR *d = fdopendir (fd);
    if (!d) close (fd);
    return d;
}

static int
same (const struct stat *a, const struct stat *b)
{
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* Digits sort above letters, and a run of digits is one number. */
static int
name_cmp (const char *a, const char *b)
{
    while (*a || *b) {
        size_t x = strspn (a, "0123456789"), y = strspn (b, "0123456789");
        if (x && y) {
            while (x && *a == '0') a++, x--;
            while (y && *b == '0') b++, y--;
            if (x != y) return x > y ? 1 : -1;
            int diff = memcmp (a, b, x);
            if (diff) return diff;
            a += x;
            b += y;
        } else {
            if (x || y) return x ? 1 : -1;
            if (*a != *b) return (unsigned char)*a - (unsigned char)*b;
            a++, b++;
        }
    }
    return 0;
}

struct entry {
    char *key, *path, *cap;
    uint32_t flags, key_at, path_at, index, order, isa;
};
static struct entry *entries;
static size_t count;

static int
entry_cmp (const void *pa, const void *pb)
{
    const struct entry *a = pa, *b = pb;
    int diff = name_cmp (b->key, a->key);
    if (diff) return diff;
    if (a->flags != b->flags) return (int)b->flags - (int)a->flags;
    if (!a->cap != !b->cap) return a->cap ? -1 : 1;
    if (a->cap && (diff = strcmp (a->cap, b->cap))) return diff;
    return (a->order > b->order) - (a->order < b->order);
}

struct string_ref { const char *s; size_t len; uint32_t *at; };

static int
suffix_cmp (const void *pa, const void *pb)
{
    const struct string_ref *a = pa, *b = pb;
    size_t i = a->len, j = b->len;
    while (i && j) {
        int d = (unsigned char)b->s[--j] - (unsigned char)a->s[--i];
        if (d) return d;
    }
    return (j > i) - (j < i);
}

static int
str_cmp (const void *a, const void *b)
{
    return strcmp (*(char *const *)a, *(char *const *)b);
}

static void
put32 (unsigned char *p, uint32_t v)
{
    memcpy (p, &v, 4);
}

static void
save_cache (void)
{
    if (count > UINT32_MAX / 64) message (1, 0, "Cache too large");
    char **caps = resize (NULL, count + 1, sizeof *caps);
    size_t nc = 0;
    for (size_t i = 0; i < count; i++)
        if (entries[i].cap) caps[nc++] = entries[i].cap;
    qsort (caps, nc, sizeof *caps, str_cmp);
    size_t unique = 0;
    for (size_t i = 0; i < nc; i++)
        if (!i || strcmp (caps[i], caps[i-1])) caps[unique++] = caps[i];
    nc = unique;
    if (count) qsort (entries, count, sizeof *entries, entry_cmp);
    size_t old_count = format == COMPAT ? count + (count & 1) : count;
    size_t prefix = format == NEW ? 0 : 16 + 12 * old_count;
    size_t start = format == OLD ? 0 : 48 + 24 * count;
    struct string_ref *refs = resize (NULL, count * 2 + nc + 1, sizeof *refs);
    uint32_t *cap_at = resize (NULL, nc + 1, sizeof *cap_at);
    size_t nr = 0;
    for (size_t i = 0; i < count; i++) {
        struct entry *e = entries + i;
        refs[nr++] = (struct string_ref){e->path, strlen (e->path), &e->path_at};
        refs[nr++] = (struct string_ref){e->key, strlen (e->key), &e->key_at};
        if (e->cap) e->index = (char **)bsearch (&e->cap, caps, nc, sizeof *caps, str_cmp) - caps;
    }
    for (size_t i = 0; i < nc; i++)
        refs[nr++] = (struct string_ref){caps[i], strlen (caps[i]), cap_at + i};

    /* Longest suffix first. A string ending like the preceding string
       can use its last bytes, even across directory boundaries. */
    qsort (refs, nr, sizeof *refs, suffix_cmp);
    size_t end = start;
    for (size_t i = 0; i < nr; i++) {
        struct string_ref *s = refs + i;
        if (!i || s[-1].len < s->len || memcmp (s[-1].s + s[-1].len - s->len, s->s, s->len))
            end += s->len + 1;
        if (end > UINT32_MAX / 2) message (1, 0, "Cache too large");
        *s->at = end - s->len - 1;
    }
    size_t ext = (prefix + end + 3) & ~(size_t)3;
    size_t gen = ext + 24 + (nc ? 16 + 4 * nc : 0);
    size_t size = format == OLD ? prefix + end : gen + sizeof GENERATOR - 1;
    unsigned char *buf = resize (NULL, size, 1), *h = buf + prefix;
    memset (buf, 0, size);
    for (size_t i = 0; i < nr; i++) memcpy (h + *refs[i].at, refs[i].s, refs[i].len);
    if (prefix) {
        memcpy (buf, LEGACY, 11);
        put32 (buf + 12, old_count);
        for (size_t i = 0; i < old_count; i++) {
            struct entry *e = entries + (i < count ? i : i - 1);
            unsigned char *p = buf + 16 + i * 12;
            put32 (p, e->flags);
            put32 (p + 4, e->key_at);
            put32 (p + 8, e->path_at);
        }
    }
    if (format != OLD) {
        memcpy (h, MAGIC, 20);
        put32 (h + 20, count);
        put32 (h + 24, end - start);
        h[28] = 2;
        put32 (h + 32, ext);
        for (size_t i = 0; i < count; i++) {
            struct entry *e = entries + i;
            unsigned char *p = h + 48 + i * 24;
            put32 (p, e->flags);
            put32 (p + 4, e->key_at);
            put32 (p + 8, e->path_at);
            if (e->cap) {
                put32 (p + 16, e->index);
                put32 (p + 20, (HWCAP >> 32) | e->isa);
            }
        }
        unsigned char *x = buf + ext;
        put32 (x, EXT_MAGIC);
        put32 (x + 4, nc ? 2 : 1);
        put32 (x + 16, gen);
        put32 (x + 20, sizeof GENERATOR - 1);
        if (nc) {
            put32 (x + 24, 1);
            put32 (x + 32, ext + 40);
            put32 (x + 36, nc * 4);
            for (size_t i = 0; i < nc; i++) put32 (x + 40 + i * 4, cap_at[i]);
        }
        memcpy (buf + gen, GENERATOR, sizeof GENERATOR - 1);
    }
    const char *base;
    char *dir = parent (cache, &base), *tmp = join (base, "", "~");
    char *display = root ? join (root, *cache == '/' ? "" : "//", cache) : copy (cache);
    int d = open_path (dir, O_DIRECTORY | O_PATH);
    if (d >= 0) unlinkat (d, tmp, 0);
    int fd = d < 0 ? -1 : openat (d, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) message (1, errno, "Can't create temporary cache file %s~", display);
    size_t done = 0;
    while (done < size) {
        ssize_t n = write (fd, buf + done, size - done);
        if (n <= 0) break;
        done += n;
    }
    if (done != size || fchmod (fd, 0644) || fsync (fd) || close (fd)) {
        int err = errno;
        unlinkat (d, tmp, 0);
        message (1, err, "Writing of cache data failed");
    }
    if (renameat (d, tmp, d, base))
        message (1, errno, "Renaming of %s~ to %s failed", display, display);
    close (d);
}

static void
invalid (void)
{
    message (1, 0, "File is not a cache file.\n");
}

static const char *
cache_string (const unsigned char *buf, size_t size, size_t at)
{
    if (at >= size || !memchr (buf + at, 0, size - at)) invalid ();
    return (const char *)buf + at;
}

static void
print_cache (void)
{
    const char *display = cache;
    if (root) {
        const char *base;
        char *dir = parent (cache, &base);
        struct stat parent_st;
        if (!path_stat (dir, &parent_st, 1))
            display = join (root, *cache == '/' ? "" : "/", cache);
        free (dir);
    }
    int fd = open_path (cache, O_RDONLY | O_NONBLOCK);
    struct stat st;
    if (fd < 0 || fstat (fd, &st))
        message (1, errno, "Can't open cache file %s\n", display);
    if (!st.st_size) return;
    if (st.st_size < 0 || st.st_size > UINT32_MAX) invalid ();
    size_t size = st.st_size;
    const unsigned char *buf = mmap (NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (buf == MAP_FAILED) message (1, errno, "mmap of cache file failed.\n");
    struct er_file f = {.data = buf, .size = size};
    size_t pos = 0, strings = 0, stride = 12, n = 0;
    size_t gen = 0, length = 0, caps = 0, nc = 0;
    if (size >= 16 && !memcmp (buf, LEGACY, 11)) {
        n = er_number (&f, 12, 4);
        if (n > (size - 16) / 12) invalid ();
        pos = 16;
        strings = pos + n * 12;
    }
    size_t h = (strings + 7) & ~(size_t)7;
    if (h <= size && size - h >= 20 && !memcmp (buf + h, MAGIC, 20)) {
        pos = h + 48;
        stride = 24;
        strings = h;
        n = er_number (&f, h + 20, 4);
        unsigned endian = er_number (&f, h + 28, 1);
        if (endian && (endian & 3) != 2)
            message (1, 0, "Cache file has wrong endianness.\n");
        size_t x = er_number (&f, h + 32, 4);
        if (x) {
            if (x > size || size - x < 8 || x % 4 || er_number (&f, x, 4) != EXT_MAGIC)
                goto bad_extension;
            size_t sections = er_number (&f, x + 4, 4);
            if (sections > (size - x - 8) / 16) goto bad_extension;
            for (size_t i = 0; i < sections; i++) {
                size_t p = x + 8 + i * 16, tag = er_number (&f, p, 4);
                size_t off = er_number (&f, p + 8, 4), len = er_number (&f, p + 12, 4);
                if (off > size || len > size - off) goto bad_extension;
                if (!tag) gen = off, length = len;
                if (tag == 1) caps = off, nc = len / 4;
            }
        }
        if (n && (pos > size || n > (size - pos) / stride)) invalid ();
    } else if (!pos) invalid ();
    printf ("%zu libs found in cache `%s'\n", n, display);
    for (size_t i = 0; i < n; i++, pos += stride) {
        unsigned flags = er_number (&f, pos, 4);
        const char *key = cache_string (buf, size, strings + er_number (&f, pos + 4, 4));
        const char *path = cache_string (buf, size, strings + er_number (&f, pos + 8, 4));
        static const char *const arch[] = {
            NULL, "64bit", NULL, "x86-64", "64bit", "64bit", "N32", "64bit", "x32",
            "hard-float", "AArch64", "soft-float", "nan2008", "N32,nan2008",
            "64bit,nan2008", "soft-float", "double-float", "soft-float", "double-float"
        };
        printf ("\t%s (%s", key, (flags & 255) == 3 ? "libc6" : "unknown or unsupported flag");
        unsigned abi = (flags >> 8) & 255;
        if (abi && abi < sizeof arch / sizeof *arch && arch[abi]) printf (",%s", arch[abi]);
        else if (abi) printf (",%u", abi << 8);
        if (stride == 24) {
            uint64_t hw = er_number (&f, pos + 16, 8);
            if ((hw & HWCAP) && (uint32_t)hw < nc)
                printf (", hwcap: \"%s\"", cache_string (buf, size, er_number (&f, caps + (uint32_t)hw * 4, 4)));
            else if (hw) printf (", hwcap: 0x%016llx", (unsigned long long)hw);
        }
        printf (") => %s\n", path);
    }
    if (length && length <= INT_MAX) printf ("Cache generated by: %.*s\n", (int)length, buf + gen);
    return;
bad_extension:
    message (1, 0, "Malformed extension data in cache file %s\n", display);
}

/* The auxiliary index is optional. Only entries encountered on this scan
   survive. A zero string offset means the file had no explicit SONAME. */
#define AUX_MAGIC "glibc-ld.so.auxcache-2.0"
#define AUX_DIR "/var/cache/ldconfig"
struct aux_entry {
    uint64_t id[4];
    uint32_t flags, at, isa, reserved;
};
struct aux_item {
    struct aux_entry data;
    char *soname;
    int used;
    struct aux_item *next;
};
static struct aux_item *aux[1021];

static struct aux_item *
aux_find (struct aux_entry *key, int create)
{
    size_t bucket = (key->id[0] ^ key->id[1] ^ key->id[2] ^ key->id[3]) % 1021;
    for (struct aux_item *a = aux[bucket]; a; a = a->next)
        if (!memcmp (a->data.id, key->id, sizeof key->id)) return a;
    if (!create) return NULL;
    struct aux_item *item = resize (NULL, 1, sizeof *item);
    *item = (struct aux_item){.data = *key, .next = aux[bucket]};
    return aux[bucket] = item;
}

static void
load_aux (void)
{
    int fd = open_path (AUX_DIR "/aux-cache", O_RDONLY | O_NONBLOCK);
    if (fd < 0) return;
    struct stat st;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && st.st_size >= 33 && st.st_size <= 64 * 1024 * 1024) {
        size_t size = st.st_size;
        const unsigned char *buf = mmap (NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (buf != MAP_FAILED) {
            struct er_file f = {.data = buf, .size = size};
            size_t n = er_number (&f, 24, 4), length = er_number (&f, 28, 4);
            if (!memcmp (buf, AUX_MAGIC, 24) && n <= (size - 32) / 48 &&
                length == size - 32 - n * 48 && !buf[size-1]) {
                for (size_t i = 0; i < n; i++) {
                    struct aux_entry e;
                    memcpy (&e, buf + 32 + 48*i, sizeof e);
                    if (e.at >= length) continue;
                    const char *s = (const char *)buf + size - length + e.at;
                    if (e.at && (!*s || strnlen (s, NAME_MAX+1) > NAME_MAX || strchr (s, '/') ||
                                 !strcmp (s, ".") || !strcmp (s, ".."))) continue;
                    struct aux_item *a = aux_find (&e, 1);
                    if (e.at) a->soname = copy (s);
                }
            }
            munmap ((void *)buf, size);
        }
    }
    close (fd);
}

static void
save_aux (void)
{
    int parent_fd = open_path ("/var/cache", O_DIRECTORY | O_PATH);
    if (parent_fd < 0) return;
    if (!root) mkdirat (parent_fd, "ldconfig", 0700);
    close (parent_fd);
    int d = open_path (AUX_DIR, O_DIRECTORY | O_PATH);
    if (d < 0) return;
    int fd = openat (d, "aux-cache~", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) { close (d); return; }
    size_t n = 0, length = 1;
    for (size_t i = 0; i < 1021; i++)
        for (struct aux_item *a = aux[i]; a; a = a->next)
            if (a->used) {
                n++;
                if (a->soname) length += strlen (a->soname) + 1;
            }
    size_t size = 32 + 48*n + length;
    unsigned char *buf = resize (NULL, size, 1);
    memcpy (buf, AUX_MAGIC, 24);
    put32 (buf + 24, n);
    put32 (buf + 28, length);
    unsigned char *strings = buf + 32 + 48*n;
    strings[0] = 0;
    size_t pos = 32, off = 1;
    for (size_t i = 0; i < 1021; i++)
        for (struct aux_item *a = aux[i]; a; a = a->next)
            if (a->used) {
                if (a->soname) {
                    a->data.at = off;
                    size_t len = strlen (a->soname) + 1;
                    memcpy (strings + off, a->soname, len);
                    off += len;
                }
                memcpy (buf + pos, &a->data, sizeof a->data);
                pos += sizeof a->data;
            }
    ssize_t written = write (fd, buf, size);
    if (close (fd) || written != (ssize_t)size || renameat (d, "aux-cache~", d, "aux-cache"))
        unlinkat (d, "aux-cache~", 0);
    close (d);
}

/* Resolve DT_STRTAB through a load segment. The section table can be
   stripped, and the string table address need not be a file offset. */
static char *
elf_name (struct er_file *f, const char *file, unsigned *flags, unsigned *isa)
{
    if (f->data[EI_CLASS] != ELFCLASS64 && f->data[EI_CLASS] != ELFCLASS32) {
        message (0, 0, "Unknown ELFCLASS in file %s.\n", file);
        return NULL;
    }
    int w = f->data[EI_CLASS] == ELFCLASS64 ? 8 : 4;
    unsigned machine = er_number (f, 18, 2);
    if (er_number (f, 16, 2) != ET_DYN) return NULL;
    if (machine == EM_X86_64) *flags = w == 8 ? 0x303 : 0x803;
    else if (machine == EM_386 && w == 4) *flags = 3;
    else {
        message (0, 0, "%s is for unknown machine %u.\n", file, machine);
        return NULL;
    }
    uint64_t ph = er_number (f, w == 8 ? 32 : 28, w);
    unsigned step = er_number (f, w == 8 ? 54 : 42, 2);
    unsigned num = er_number (f, w == 8 ? 56 : 44, 2);
    if (step < (w == 8 ? 56 : 32) || ph > f->size || num > (f->size - ph) / step) return NULL;
    uint64_t table = 0, name = 0, limit = 0;
    for (unsigned i = 0; i < num; i++) {
        size_t p = ph + i * step;
        unsigned type = er_number (f, p, 4);
        uint64_t at = er_number (f, p + w, w), len = er_number (f, p + 4*w, w);
        if (at > f->size || len > f->size - at) return NULL;
        if (type == PT_DYNAMIC) {
            for (size_t j = 0; j + 2*w <= len; j += 2*w) {
                uint64_t tag = er_number (f, at + j, w), val = er_number (f, at + j + w, w);
                if (tag == DT_NULL) break;
                if (tag == DT_STRTAB) table = val;
                if (tag == DT_SONAME) name = val;
                if (tag == DT_STRSZ) limit = val;
            }
        }
        if (type == PT_NOTE && len >= 32 && er_number (f, at + 8, 4) == 5 &&
            er_number (f, at + 16, 4) == 0xc0008002) {
            unsigned bits = er_number (f, at + 24, 4);
            while (bits >>= 1) (*isa)++;
        }
    }
    if (!table) return NULL;
    if (!name) return copy ("");
    for (unsigned i = 0; i < num; i++) {
        size_t p = ph + i * step;
        if (er_number (f, p, 4) != PT_LOAD) continue;
        uint64_t base = er_number (f, p + 2*w, w), len = er_number (f, p + 4*w, w);
        if (table < base || table - base >= len) continue;
        size_t off = er_number (f, p + w, w) + (table - base);
        if (limit > f->size - off || name >= limit) return NULL;
        const char *s = (const char *)f->data + off + name;
        if (!memchr (s, 0, limit - name) || !*s || strchr (s, '/') || !strcmp (s, ".") || !strcmp (s, ".."))
            return NULL;
        return copy (s);
    }
    return NULL;
}

static char *
read_name (const char *file, unsigned *flags, unsigned *isa)
{
    int fd = open_path (file, O_RDONLY | O_NONBLOCK);
    struct stat st;
    if (fd < 0) {
        message (0, errno, "Can't open %s", file);
        return NULL;
    }
    char *s = NULL;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode)) {
        if (!st.st_size) message (0, 0, "File %s is empty, not checked.", file);
        else if (st.st_size >= 64 && (uint64_t)st.st_size <= SIZE_MAX) {
            struct aux_entry key = {.id = {st.st_ino, st.st_ctime, st.st_size, st.st_dev}};
            struct aux_item *a = aux_find (&key, 0);
            const char *base = strrchr (file, '/');
            base = base ? base + 1 : file;
            if (a) {
                a->used = 1;
                *flags = a->data.flags;
                *isa = a->data.isa;
                close (fd);
                return copy (a->soname ? a->soname : base);
            }
            const unsigned char *data = mmap (NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
            if (data != MAP_FAILED) {
                struct er_file f = {.data = data, .size = st.st_size};
                if (!memcmp (data, ELFMAG, SELFMAG)) s = elf_name (&f, file, flags, isa);
                else if (!memmem (data, st.st_size, "GROUP", 5) && !memmem (data, st.st_size, "INPUT", 5))
                    message (0, 0, "%s is not an ELF file - it has the wrong magic bytes at the start.\n", file);
                munmap ((void *)data, st.st_size);
                if (s) {
                    a = aux_find (&key, 1);
                    a->used = 1;
                    a->data.flags = *flags;
                    a->data.isa = *isa;
                    if (*s) a->soname = copy (s);
                    else { free (s); s = copy (base); }
                }
            }
        }
    }
    close (fd);
    return s;
}

struct library {
    char *key, *name;
    int alias;
    unsigned flags, isa;
    struct library *next;
};

static void
update_link (int fd, const char *dir, struct library *lib, int hw)
{
    const char *status = "";
    char *path = join (dir, "/", lib->key);
    struct stat st, target;
    char *chosen = join (dir, "/", lib->name);
    if (verbose && !hw && (!strcmp (lib->key, "ld-linux-x86-64.so.2") ||
                           !strcmp (lib->key, "ld-linux.so.2") ||
                           !strcmp (lib->key, "ld-linux-aarch64.so.1") ||
                           !strcmp (lib->key, "ld.so.1")))
        message (0, 0, "%s is the dynamic linker, ignoring\n", path);
    if (!hw && strcmp (lib->name, lib->key) &&
        (path_stat (path, &st, 1) || path_stat (chosen, &target, 1) ||
         !same (&st, &target))) {
        int exists = !fstatat (fd, lib->key, &st, AT_SYMLINK_NOFOLLOW);
        if (exists && !S_ISLNK (st.st_mode))
            message (0, 0, "%s is not a symbolic link\n", path);
        else if (no_links) status = "";
        else if (exists && unlinkat (fd, lib->key, 0)) {
            message (0, errno, "Can't unlink %s", path);
            status = " (SKIPPED)";
        } else if (symlinkat (lib->name, fd, lib->key)) {
            message (0, 0, "Can't link %s to %s", path, lib->name);
            status = " (SKIPPED)";
        } else status = " (changed)";
    }
    if (verbose) printf ("\t%s -> %s%s\n", lib->key, lib->name, status);
    free (chosen);
    free (path);
}

static void
manual_link (const char *file)
{
    struct stat st;
    if (path_stat (file, &st, 0)) {
        message (0, errno, "Cannot lstat %s", file);
        return;
    }
    if (!S_ISREG (st.st_mode)) {
        message (0, 0, "Ignored file %s since it is not a regular file.", file);
        return;
    }
    struct library lib = {0};
    lib.key = read_name (file, &lib.flags, &lib.isa);
    if (!lib.key) {
        message (0, 0, "No link created since soname could not be found for %s", file);
        return;
    }
    const char *base;
    char *dir = parent (file, &base);
    int fd = open_path (dir, O_DIRECTORY | O_PATH);
    lib.name = copy (base);
    update_link (fd, dir, &lib, 0);
    if (fd >= 0) close (fd);
}

struct folder {
    char *path, *source, *cap;
    int line;
    struct stat st;
    struct folder *next;
};
static struct folder *folders, **tail = &folders;

static void
add_dir (const char *path, const char *source, int line, const char *cap)
{
    char *dir = copy (path);
    size_t len = strlen (dir);
    while (len && dir[len-1] == '/') dir[--len] = 0;
    if (!len) { free (dir); return; }
    struct stat st;
    if (path_stat (dir, &st, 1)) {
        if (verbose) message (0, errno, "Can't stat %s", dir);
        free (dir);
        return;
    }
    for (struct folder *d = folders; d; d = d->next)
        if (same (&d->st, &st)) {
            if (verbose) message (0, 0, "Path `%s' given more than once\n(from %s:%d and %s:%d)",
                                  dir, source, line, d->source, d->line);
            free (dir);
            return;
        }
    struct folder *f = resize (NULL, 1, sizeof *f);
    *f = (struct folder){dir, copy (source), cap ? copy (cap) : NULL, line, st, NULL};
    *tail = f;
    tail = &f->next;
    if (!cap) {
        char *sub = join (dir, "/", "glibc-hwcaps");
        DIR *d = directory (sub);
        if (d) {
            struct dirent *de;
            while ((de = readdir (d))) {
                if (de->d_name[0] == '.') continue;
                char *p = join (sub, "/", de->d_name);
                if (!path_stat (p, &st, 1) && S_ISDIR (st.st_mode)) add_dir (p, source, line, de->d_name);
                free (p);
            }
            closedir (d);
        }
        free (sub);
    }
}

static void
scan (struct folder *dir)
{
    if (verbose) {
        printf ("%s:", dir->path);
        if (dir->cap) printf (" (hwcap: \"%s\")", dir->cap);
        printf (" (from %s:%d)\n", dir->source, dir->line);
    }
    DIR *d = directory (dir->path);
    if (!d) {
        message (0, errno, "Can't open directory %s", dir->path);
        return;
    }
    struct library *libs = NULL;
    struct dirent *de;
    while ((de = readdir (d))) {
        char *name = de->d_name;
        size_t len = strlen (name);
        if ((strncmp (name, "lib", 3) && strncmp (name, "ld-", 3) && strncmp (name, "ld.so.", 6)) ||
            !strstr (name, ".so") || (len >= 9 && (!strcmp (name + len - 9, ".dpkg-new") ||
                                                   !strcmp (name + len - 9, ".dpkg-tmp")))) continue;
        struct stat st;
        if (fstatat (dirfd (d), name, &st, AT_SYMLINK_NOFOLLOW)) continue;
        int link = S_ISLNK (st.st_mode);
        char *path = join (dir->path, "/", name);
        if (link && path_stat (path, &st, 1)) {
            if (verbose) message (0, errno, "Cannot stat %s", path);
            if (!no_links && strstr (name, ".so.")) unlinkat (dirfd (d), name, 0);
            free (path);
            continue;
        }
        unsigned flags = 0, isa = 0;
        char *key = S_ISREG (st.st_mode) ? read_name (path, &flags, &isa) : NULL;
        free (path);
        if (!key) continue;
        int alias = link && (!strcmp (name, key) ||
                            (!strcmp (name + len - 3, ".so") && !strncmp (name, key, len)));
        if (alias) { free (key); key = copy (name); }
        struct library *l = libs;
        while (l && strcmp (key, l->key)) l = l->next;
        if (!l) {
            l = resize (NULL, 1, sizeof *l);
            *l = (struct library){key, copy (name), alias, flags, isa, libs};
            libs = l;
        } else {
            free (key);
            if (alias < l->alias || (alias == l->alias && name_cmp (name, l->name) > 0)) {
                free (l->name);
                l->name = copy (name);
                l->alias = alias;
                l->flags = flags;
                l->isa = isa;
            }
        }
    }
    for (struct library *l = libs; l; l = l->next) {
        if (!l->alias) update_link (dirfd (d), dir->path, l, dir->cap != NULL);
        if (!no_cache) {
            if (!(count % 128)) entries = resize (entries, count + 128, sizeof *entries);
            char *path = join (dir->path, "/", dir->cap ? l->name : l->key);
            entries[count] = (struct entry){.key=l->key, .path=path, .cap=dir->cap,
                                           .flags=l->flags, .order=count, .isa=l->isa};
            count++;
        }
    }
    closedir (d);
}

static void config_file (const char *, int);

/* Expand include patterns one directory at a time, so even wildcards
   before a symlink are resolved within the selected root. */
static void
include_files (const char *pattern, int depth)
{
    if (depth > 64) return;
    const char *wild = strpbrk (pattern, "*?[");
    if (!wild) { config_file (pattern, depth); return; }
    const char *part = wild;
    while (part > pattern && part[-1] != '/') part--;
    const char *end = part + strcspn (part, "/");
    char *dir = copy (pattern), *match = copy (part);
    dir[part - pattern] = 0;
    match[end - part] = 0;
    DIR *d = directory (*dir ? dir : ".");
    if (d) {
        size_t n = 0;
        char **paths = NULL;
        struct dirent *de;
        while ((de = readdir (d))) {
            if (fnmatch (match, de->d_name, FNM_PERIOD)) continue;
            if (!(n % 32)) paths = resize (paths, n + 32, sizeof *paths);
            paths[n++] = join (dir, de->d_name, end);
        }
        closedir (d);
        if (n) qsort (paths, n, sizeof *paths, str_cmp);
        for (size_t i = 0; i < n; i++) {
            include_files (paths[i], depth + 1);
            free (paths[i]);
        }
        free (paths);
    }
    free (dir);
    free (match);
}

static void
config_file (const char *file, int depth)
{
    static struct stat stack[65];
    if (depth > 64) return;
    int fd = open_path (file, O_RDONLY | O_NONBLOCK);
    if (fd < 0) return;
    if (fstat (fd, stack + depth) || !S_ISREG (stack[depth].st_mode)) { close (fd); return; }
    for (int i = 0; i < depth; i++)
        if (same (stack + i, stack + depth)) { close (fd); return; }
    FILE *in = fdopen (fd, "r");
    if (!in) { close (fd); return; }
    char *source = root && depth ? join (root, "", file) : copy (file);
    char *line = NULL;
    size_t size = 0;
    int number = 0;
    while (getline (&line, &size, in) >= 0) {
        number++;
        char *s = line + strspn (line, " \t");
        size_t n = strcspn (s, "#\n");
        while (n && strchr (" \t\r", s[n-1])) n--;
        s[n] = 0;
        if (!n) continue;
        if (!strncmp (s, "include", 7) && (s[7] == ' ' || s[7] == '\t')) {
            char *save, *word = strtok_r (s + 7, " \t", &save);
            while (word) {
                const char *base;
                if (root && *word != '/')
                    message (1, 0, "need absolute file name for configuration file when using -r");
                char *dir = parent (file, &base);
                char *pattern = *word == '/' ? copy (word) : join (dir, "/", word);
                include_files (pattern, depth + 1);
                free (dir);
                free (pattern);
                word = strtok_r (NULL, " \t", &save);
            }
        } else if (!strncmp (s, "hwcap", 5) && (s[5] == ' ' || s[5] == '\t'))
            message (0, 0, "%s:%d: hwcap directive ignored", source, number);
        else add_dir (s, source, number, NULL);
    }
    free (source);
    free (line);
    fclose (in);
}

static WORD_LIST *arguments;
static const struct bos_longopt options[] = {
    {"format", BOS_REQ_ARG, 'c'}, {"ignore-aux-cache", 0, 'i'},
    {"print-cache", 0, 'p'}, {"verbose", 0, 'v'}, {"help", 0, BOS_OPT_HELP},
    {"usage", 0, BOS_OPT_FIRST}, {"version", 0, 'V'}, {NULL, 0, 0}
};

char *ldconfig_doc[] = {
    "Update shared library links and the dynamic loader cache.",
    "  -c, --format=FORMAT     Write new, old or compat format",
    "  -C CACHE                Select a different cache path",
    "  -f CONF                 Read directories from CONF",
    "  -i, --ignore-aux-cache  Scan library files directly",
    "  -l                      Link each named file individually",
    "  -n                      Scan only named directories and skip the cache",
    "  -N                      Leave the cache unchanged",
    "  -p, --print-cache       List cached library names and paths",
    "  -r ROOT                 Resolve file names under ROOT",
    "  -v, --verbose           Show directories and link decisions",
    "  -X                      Leave links unchanged",
    "  -?, --help              Show these options",
    "      --usage             Show the command syntax",
    "  -V, --version           Show the version",
    NULL
};

static void
ldconfig_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    bos_getopt g;
    bos_getopt_init (&g, "ldconfig", "c:C:f:ilnNpr:vX?V", options, arguments);
    g.no_hint = 1;
    int c, ignore_aux = 0, manual = 0, print = 0, only = 0;
    const char *conf = "/etc/ld.so.conf";
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case 'c':
            if (!strcmp (g.optarg, "new")) format = NEW;
            if (!strcmp (g.optarg, "old")) format = OLD;
            if (!strcmp (g.optarg, "compat")) format = COMPAT;
            break;
        case 'C': cache = g.optarg; break;
        case 'f': conf = g.optarg; break;
        case 'i': ignore_aux = 1; break;
        case 'l': manual = 1; break;
        case 'n': only = no_cache = 1; break;
        case 'N': no_cache = 1; break;
        case 'p': print = 1; break;
        case 'r': root = g.optarg; break;
        case 'v': verbose = 1; break;
        case 'X': no_links = 1; break;
        case 'V': puts (VERSION_TEXT " 2.41"); return;
        case BOS_OPT_FIRST:
            puts ("Usage: ldconfig [-ilnNpvX?V] [-c FORMAT] [-C CACHE] [-f CONF] [-r ROOT]\n"
                  "            [--format=FORMAT] [--ignore-aux-cache] [--print-cache] [--verbose]\n"
                  "            [--help] [--usage] [--version]");
            return;
        case BOS_OPT_ERROR:
            if (!g.cluster || g.optopt != '?') {
                fputs ("Try `ldconfig --help' or `ldconfig --usage' for more information.\n", stderr);
                _exit (64);
            }
            /* fall through */
        case BOS_OPT_HELP:
            puts ("Usage: ldconfig [OPTION...]");
            for (int i = 0; ldconfig_doc[i]; i++) puts (ldconfig_doc[i]);
            return;
        }
    }
    if (root) {
        if (!chroot (root)) {
            if (chdir ("/")) message (1, errno, "Cannot change directory to /");
            root = NULL;
        } else rootfd = open (root, O_PATH | O_DIRECTORY | O_CLOEXEC);
    }
    if (!manual)
        for (int i = 0; i < g.noperands; i++) {
            char *dir = g.operands[i];
            if (!no_cache && *dir != '/') message (1, 0, "relative path `%s' used to build cache", dir);
            add_dir (dir, "<cmdline>", 0, NULL);
        }
    if (print) { print_cache (); return; }
    if (manual) {
        for (int i = 0; i < g.noperands; i++) manual_link (g.operands[i]);
        return;
    }
    if (!ignore_aux) load_aux ();
    if (!only) {
        config_file (conf, 0);
        add_dir ("/lib/x86_64-linux-gnu", "<builtin>", 0, NULL);
        add_dir ("/usr/lib/x86_64-linux-gnu", "<builtin>", 0, NULL);
        add_dir ("/lib", "<builtin>", 0, NULL);
        add_dir ("/usr/lib", "<builtin>", 0, NULL);
    }
    for (struct folder *d = folders; d; d = d->next) scan (d);
    if (!no_cache) { save_cache (); save_aux (); }
}

int
ldconfig_builtin (WORD_LIST *list)
{
    arguments = list;
    return bos_run_apart (list, ldconfig_main);
}

struct builtin ldconfig_struct = {
    "ldconfig", ldconfig_builtin, BUILTIN_ENABLED, ldconfig_doc,
    "ldconfig [OPTION...] [DIRECTORY...]", 0
};
