/* SPDX-License-Identifier: MIT */
/* mkswap.c — set up a Linux swap area, as a bash builtin.
 *
 *   mkswap [options] device [size]
 *
 * The options are util-linux's.
 *
 * Writes the version-1 swap header into the first page and the "SWAPSPACE2"
 * signature in the last 10 bytes of that page. Does NOT activate the area
 * (use swapon).
 *
 * --- LICENSE --- MIT, same boilerplate as the other bash-os loadables.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <limits.h>
#include <time.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>
#include <linux/fiemap.h>

#include "loadables.h"
#include "utility-signal.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "util-size.h"

#ifndef BLKGETSIZE64
#  define BLKGETSIZE64 _IOR(0x12, 114, size_t)
#endif

static void
put_32 (uint8_t *p, uint32_t v, int big)
{
    for (int i = 0; i < 4; i++) p[big ? 3 - i : i] = (uint8_t) (v >> 8 * i);
}

static int
parse_uuid (const char *s, uint8_t out[16])
{
    if (strlen(s) != 36) return -1;
    int n = 0;
    for (const char *p = s; *p; ) {
        size_t offset = (size_t)(p - s);
        if (offset == 8 || offset == 13 || offset == 18 || offset == 23) {
            if (*p++ != '-') return -1;
            continue;
        }
        int hi, lo;
        if      (*p >= '0' && *p <= '9') hi = *p - '0';
        else if (*p >= 'a' && *p <= 'f') hi = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') hi = *p - 'A' + 10;
        else return -1;
        p++;
        if      (*p >= '0' && *p <= '9') lo = *p - '0';
        else if (*p >= 'a' && *p <= 'f') lo = *p - 'a' + 10;
        else if (*p >= 'A' && *p <= 'F') lo = *p - 'A' + 10;
        else return -1;
        p++;
        out[n++] = (uint8_t)((hi << 4) | lo);
    }
    return (n == 16) ? 0 : -1;
}

static int
parse_number (const char *s, uint64_t *out)
{
    if (!*s) return -1;
    for (const char *p = s; *p; p++) if (*p < '0' || *p > '9') return -1;
    char *end;
    errno = 0;
    unsigned long long value = strtoull(s, &end, 10);
    if (errno || *end || value > UINT64_MAX) return -1;
    *out = (uint64_t)value;
    return 0;
}

/* IEC units, rounded to one fractional digit, omitting a zero fraction. */
static void
human_size (uint64_t bytes, char *out, size_t size)
{
    static const char *units[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
    uint64_t unit = 1;
    unsigned index = 0;
    while (index < 6 && bytes / unit >= 1024) { unit *= 1024; index++; }
    uint64_t whole = bytes / unit;
    uint64_t tenth = ((bytes % unit) * 10 + unit / 2) / unit;
    if (tenth == 10) { whole++; tenth = 0; }
    if (tenth) snprintf(out, size, "%llu.%llu %s", (unsigned long long)whole,
                        (unsigned long long)tenth, units[index]);
    else snprintf(out, size, "%llu %s", (unsigned long long)whole, units[index]);
}

struct mkswap_request {
    const char *dev, *label;
    uint8_t uuid[16];
    uint64_t pagesize, offset, blocks, file_size;
    int force, quiet, verbose, create, big, lock, check;
};

/* The first hole of a file from *AT on, with *AT then past it, or -1.
   Allocated blocks that nothing was written to are none, so SEEK_HOLE does
   not tell. A file system without FIEMAP has no answer. */
static long long
mkswap_hole (int fd, uint64_t size, uint64_t *at)
{
    union { struct fiemap map; char space[sizeof (struct fiemap) + 64 * sizeof (struct fiemap_extent)]; } u;

    while (*at < size) {
        QUIT;
        memset (&u, 0, sizeof u);
        u.map.fm_start = *at;
        u.map.fm_length = size - *at;
        u.map.fm_flags = FIEMAP_FLAG_SYNC;
        u.map.fm_extent_count = 64;
        if (ioctl (fd, FS_IOC_FIEMAP, &u.map) < 0) { *at = size; return -1; }
        for (unsigned i = 0; i < u.map.fm_mapped_extents; i++) {
            const struct fiemap_extent *e = &u.map.fm_extents[i];
            uint64_t hole = *at;
            if (e->fe_logical + e->fe_length > *at) *at = e->fe_logical + e->fe_length;
            if (e->fe_logical > hole) return (long long) hole;
        }
        if (!u.map.fm_mapped_extents) {
            uint64_t hole = *at;
            *at = size;
            return (long long) hole;
        }
    }
    return -1;
}

/* Say what may keep the kernel from using a swap file. */
static void
mkswap_check_file (int fd, const struct stat *st, const struct mkswap_request *r)
{
    uint64_t at = 0, size = (uint64_t) st->st_size;

    if (st->st_mode & 077)
        builtin_error ("%s: insecure permissions %04o, fix with: chmod 0600 %s",
                       r->dev, (unsigned) (st->st_mode & 07777), r->dev);
    if (geteuid () == 0 && st->st_uid != 0)
        builtin_error ("%s: insecure file owner %u, fix with: chown 0:0 %s", r->dev, (unsigned) st->st_uid, r->dev);
    long long hole = mkswap_hole (fd, size, &at);
    if (hole < 0) return;
    fputc ('\n', stderr);
    builtin_error ("%s contains holes or other unsupported extents.", r->dev);
    fprintf (stderr, "        This swap file can be rejected by kernel on swap activation!\n%s\n",
             r->verbose ? "" : "        Use --verbose for more details.\n");
    if (!r->verbose) return;
    for (; hole >= 0; hole = mkswap_hole (fd, size, &at))
        fprintf (stderr, " - hole detected at offset %lld\n", hole);
    fputc ('\n', stderr);
}

/* Is a file system of the block device DEV mounted? The numbers are compared,
   so another name for the device does not hide it. */
static int
mkswap_is_mounted (dev_t dev)
{
    FILE *fp = fopen ("/proc/self/mountinfo", "re");
    char *line = NULL;
    size_t cap = 0;
    unsigned major_no, minor_no;
    int found = 0;

    while (fp && !found && getline (&line, &cap, fp) >= 0)
        found = sscanf (line, "%*d %*d %u:%u", &major_no, &minor_no) == 2
                && major_no == major (dev) && minor_no == minor (dev);
    free (line);
    if (fp) fclose (fp);
    return found;
}

static int
mkswap_write (const struct mkswap_request *r)
{
    struct stat st;
    uint64_t available = 0, ps = r->pagesize;
    uint8_t *hdr = NULL;
    int fd, rc = EXECUTION_FAILURE, exists = stat (r->dev, &st) == 0;

    if (r->create && exists) {
        builtin_error ("cannot create %s: %s", r->dev, strerror (EEXIST));
        return rc;
    }
    if (exists && !S_ISREG (st.st_mode) && !S_ISBLK (st.st_mode)) {
        builtin_error ("cannot determine size of %s: %s", r->dev, strerror (ENOTBLK));
        return rc;
    }
    if (r->create && r->file_size && r->file_size / ps < 10) {
        builtin_error ("error: swap area needs to be at least %llu KiB", (unsigned long long) (10 * ps / 1024));
        return rc;
    }
    if (exists && S_ISBLK (st.st_mode) && mkswap_is_mounted (st.st_rdev)) {
        builtin_error ("error: %s is mounted; will not make swapspace", r->dev);
        return rc;
    }
    /* With O_EXCL the kernel refuses a device that is in use in another way. */
    fd = open (r->dev, O_RDWR | O_CLOEXEC | (exists && S_ISBLK (st.st_mode) ? O_EXCL : 0) | (r->create && r->file_size ? O_CREAT | O_EXCL : 0), 0600);
    if (fd < 0) { builtin_error ("cannot open %s: %s", r->dev, strerror (errno)); return rc; }
    if (r->create && (errno = posix_fallocate (fd, 0, (off_t) r->file_size)) != 0) {
        builtin_error ("cannot allocate %s: %s", r->dev, strerror (errno));
        unlink (r->dev);
        goto done;
    }
    if (r->lock && flock (fd, LOCK_EX | (r->lock == 'n' ? LOCK_NB : 0)) < 0) {
        builtin_error ("%s: %s", r->dev, errno == EWOULDBLOCK ? "device already locked" : strerror (errno));
        goto done;
    }
    if (fstat (fd, &st) < 0 || (S_ISBLK (st.st_mode) && ioctl (fd, BLKGETSIZE64, &available) < 0)) {
        builtin_error ("cannot determine size of %s: %s", r->dev, strerror (errno));
        goto done;
    }
    if (S_ISREG (st.st_mode)) available = (uint64_t) st.st_size;
    if (r->offset && r->offset >= available) {
        builtin_error ("offset larger than file size");
        goto done;
    }
    available -= r->offset;

    uint64_t npages = r->blocks * 1024 / ps;
    if (!npages) npages = available / ps;
    if (npages < 10) {
        builtin_error ("error: swap area needs to be at least %llu KiB", (unsigned long long) (10 * ps / 1024));
        goto done;
    }
    if (!r->force && npages > available / ps) {
        builtin_error ("error: size %llu KiB is larger than device size %llu KiB",
                       (unsigned long long) (npages * (ps / 1024)),
                       (unsigned long long) (available / ps * (ps / 1024)));
        goto done;
    }
    if (npages - 1 > UINT32_MAX) {
        npages = (uint64_t) UINT32_MAX + 1;
        if (!r->quiet)
            builtin_error ("warning: truncating swap area to %llu KiB", (unsigned long long) (npages * (ps / 1024)));
    }
    if (r->check && S_ISREG (st.st_mode) && !r->quiet)
        builtin_error ("warning: checking bad blocks from swap file is not supported: %s", r->dev);
    if (S_ISREG (st.st_mode) && !r->quiet)
        mkswap_check_file (fd, &st, r);

    if (!(hdr = calloc (1, (size_t) ps))) { builtin_error ("%s", strerror (errno)); goto done; }
    if (r->check && S_ISBLK (st.st_mode)) {
        /* The header lists the pages that cannot be read, from byte 1536. */
        uint32_t bad = 0, most = (uint32_t) ((ps - 1536 - 10) / 4);
        uint8_t *page = malloc ((size_t) ps);
        for (uint64_t i = 0; page && i < npages; i++) {
            QUIT;
            if (bos_program_is_dead ()) break;
            if (pread (fd, page, (size_t) ps, (off_t) (r->offset + i * ps)) == (ssize_t) ps) continue;
            if (i == 0 || bad == most) {
                builtin_error (i ? "too many bad pages" : "fatal: first page unreadable");
                free (page);
                goto done;
            }
            put_32 (hdr + 1536 + 4 * bad++, (uint32_t) i, r->big);
        }
        free (page);
        put_32 (hdr + 1032, bad, r->big);
        if (bad && !r->quiet) printf ("%u bad page%s\n", bad, bad == 1 ? "" : "s");
    }
    char old_signature[10];
    ssize_t nread = pread (fd, old_signature, sizeof old_signature, (off_t) (r->offset + ps - 10));
    if (nread < 0) { builtin_error ("%s: read: %s", r->dev, strerror (errno)); goto done; }
    if (nread == (ssize_t) sizeof old_signature && !r->quiet
        && !memcmp (old_signature, "SWAPSPACE2", sizeof old_signature))
        builtin_error ("%s: warning: wiping old swap signature.", r->dev);

    /* swap_header (union): version@1024, last_page@1028, nr_badpages@1032,
       uuid@1036 (16), label@1052 (16). */
    char label[16] = "";
    if (r->label) snprintf (label, sizeof label, "%s", r->label);
    put_32 (hdr + 1024, 1, r->big);
    put_32 (hdr + 1028, (uint32_t) (npages - 1), r->big);
    memcpy (hdr + 1036, r->uuid, 16);
    memcpy (hdr + 1052, label, sizeof label);
    memcpy (hdr + ps - 10, "SWAPSPACE2", 10);
    if (pwrite (fd, hdr, (size_t) ps, (off_t) r->offset) != (ssize_t) ps || fsync (fd) < 0) {
        builtin_error ("%s: write: %s", r->dev, strerror (errno));
        goto done;
    }
    rc = EXECUTION_SUCCESS;
    if (!r->quiet) {
        char human[64];
        uint64_t usable = (npages - 1) * ps;
        if (r->label && strlen (r->label) > 15) builtin_error ("Label was truncated.");
        human_size (usable, human, sizeof human);
        printf ("Setting up swapspace version 1, size = %s (%llu bytes)\n", human, (unsigned long long) usable);
        if (*label) printf ("LABEL=%s, UUID=", label);
        else printf ("no label, UUID=");
        for (int i = 0; i < 16; i++)
            printf ("%s%02x", i == 4 || i == 6 || i == 8 || i == 10 ? "-" : "", r->uuid[i]);
        putchar ('\n');
        rc = sh_chkwrite (rc);
    }
done:
    free (hdr);
    if (close (fd) < 0 && rc == EXECUTION_SUCCESS) {
        builtin_error ("%s: close: %s", r->dev, strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    return rc;
}

/* -U: a UUID, or clear, random or time. */
static int
mkswap_uuid (const char *arg, uint8_t uuid[16])
{
    if (arg && !strcmp (arg, "clear")) { memset (uuid, 0, 16); return 0; }
    if (arg && strcmp (arg, "random") && strcmp (arg, "time")) return parse_uuid (arg, uuid);
    int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read (fd, uuid, 16);
    if (fd >= 0) close (fd);
    if (n != 16) return -1;
    uuid[6] = (uuid[6] & 0x0f) | 0x40;      /* version 4 */
    uuid[8] = (uuid[8] & 0x3f) | 0x80;      /* variant */
    if (arg && *arg == 't') {
        /* Version 1: 100 ns steps since 1582-10-15, and a random node. */
        struct timespec now;
        clock_gettime (CLOCK_REALTIME, &now);
        uint64_t t = (uint64_t) now.tv_sec * 10000000 + (uint64_t) now.tv_nsec / 100 + 0x01b21dd213814000ULL;
        put_32 (uuid, (uint32_t) t, 1);
        uuid[4] = (uint8_t) (t >> 40);
        uuid[5] = (uint8_t) (t >> 32);
        uuid[6] = (uint8_t) (0x10 | (t >> 56 & 0x0f));
        uuid[7] = (uint8_t) (t >> 48);
        uuid[10] |= 1;
    }
    return 0;
}

int
mkswap_builtin (WORD_LIST *list)
{
    extern char *mkswap_doc[];
    enum { O_VERBOSE = BOS_OPT_FIRST, O_LOCK };
    static const struct bos_longopt longopts[] = {
        { "check", BOS_NO_ARG, 'c' }, { "endianness", BOS_REQ_ARG, 'e' },
        { "file", BOS_NO_ARG, 'F' }, { "force", BOS_NO_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' },
        { "label", BOS_REQ_ARG, 'L' }, { "lock", BOS_OPT_ARG, O_LOCK },
        { "offset", BOS_REQ_ARG, 'o' }, { "pagesize", BOS_REQ_ARG, 'p' },
        { "quiet", BOS_NO_ARG, 'q' }, { "size", BOS_REQ_ARG, 's' },
        { "swapversion", BOS_REQ_ARG, 'v' }, { "uuid", BOS_REQ_ARG, 'U' },
        { "verbose", BOS_NO_ARG, O_VERBOSE }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    const int host_big = *(const uint8_t *) &(const uint16_t) { 1 } == 0;
    struct mkswap_request r = { .big = host_big };
    const char *uuid = NULL;
    uint64_t system_page = (uint64_t) sysconf (_SC_PAGESIZE), n;
    int c, rc = EXECUTION_FAILURE;
    bos_getopt g;

    bos_getopt_init (&g, "mkswap", "ce:FfhL:o:p:qs:U:Vv:", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'c': r.check = 1; break;
        case 'F': r.create = 1; break;
        case 'f': r.force = 1; break;
        case 'q': r.quiet = 1; break;
        case 'L': r.label = g.optarg; break;
        case 'U': uuid = g.optarg; break;
        case O_VERBOSE: r.verbose = 1; break;
        case 'e':
            if (strcmp (g.optarg, "native") && strcmp (g.optarg, "little") && strcmp (g.optarg, "big")) {
                builtin_error ("invalid endianness %s is not supported", g.optarg);
                goto done;
            }
            r.big = *g.optarg == 'n' ? host_big : *g.optarg == 'b';
            break;
        case O_LOCK:
            if (!g.optarg || !strcmp (g.optarg, "yes") || !strcmp (g.optarg, "1")) r.lock = 'y';
            else if (!strcmp (g.optarg, "nonblock")) r.lock = 'n';
            else if (!strcmp (g.optarg, "no") || !strcmp (g.optarg, "0")) r.lock = 0;
            else { builtin_error ("unsupported lock mode: %s", g.optarg); goto done; }
            break;
        case 'o':
            if (parse_number (g.optarg, &r.offset) < 0 || r.offset > INT64_MAX) {
                builtin_error ("Invalid offset: '%s'%s", g.optarg,
                               strspn (g.optarg, "-0123456789") == strlen (g.optarg) && *g.optarg
                               ? ": Numerical result out of range" : "");
                goto done;
            }
            break;
        case 'p':
            if (parse_number (g.optarg, &r.pagesize) < 0) {
                builtin_error ("parsing page size failed: '%s'", g.optarg);
                goto done;
            }
            break;
        case 's':
            if (bashos_parse_size (g.optarg, &r.file_size) < 0) {
                builtin_error ("Invalid size: '%s': %s", g.optarg, strerror (EINVAL));
                goto done;
            }
            break;
        case 'v':
            if (parse_number (g.optarg, &n) < 0) {
                builtin_error ("parsing version number failed: '%s'", g.optarg);
                goto done;
            }
            if (n != 1) { builtin_error ("swapspace version %s is not supported", g.optarg); goto done; }
            break;
        case 'h':
            for (char **line = mkswap_doc; *line; line++) puts (*line);
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'V': puts ("mkswap (bash-os) 0.1.5"); rc = EXECUTION_SUCCESS; goto done;
        default: goto done;
        }
    if (g.noperands > 2) {
        builtin_error ("only one device argument is currently supported");
        bos_try_help ("mkswap");
        goto done;
    }
    if (g.noperands == 2 && (parse_number (g.operands[1], &r.blocks) < 0 || r.blocks > UINT64_MAX / 1024)) {
        builtin_error ("invalid block count argument: '%s'", g.operands[1]);
        goto done;
    }
    if (mkswap_uuid (uuid, r.uuid) < 0) { builtin_error ("error: parsing UUID failed"); goto done; }
    if (r.pagesize && (r.pagesize < 2048 || r.pagesize > (1 << 24) || r.pagesize & (r.pagesize - 1))) {
        builtin_error ("Bad user-specified page size %llu", (unsigned long long) r.pagesize);
        goto done;
    }
    if (r.pagesize && r.pagesize != system_page && !r.quiet)
        builtin_error ("Using user-specified page size %llu, instead of the system value %llu",
                       (unsigned long long) r.pagesize, (unsigned long long) system_page);
    if (!r.pagesize) r.pagesize = system_page;
    if (!g.noperands) {
        builtin_error ("error: Nowhere to set up swap on?");
        bos_try_help ("mkswap");
        goto done;
    }
    r.dev = g.operands[0];
    rc = mkswap_write (&r);
done:
    bos_getopt_free (&g);
    return rc;
}

char *mkswap_doc[] = {
    "Set up a Linux swap area.",
    "",
    "    mkswap [options] device|file [size]",
    "",
    "    -L, --label LABEL  volume label (truncated to 15 bytes, with warning)",
    "    -U, --uuid UUID    use this UUID, or clear, random or time",
    "    -p, --pagesize N   page size in bytes, a power of two from 2048",
    "    -F, --file         create the file, of the size that -s gives",
    "    -s, --size SIZE    its size in bytes, or with a unit: 512M, 2G",
    "    -o, --offset N     start N bytes into the device",
    "    -e, --endianness=E native, little or big",
    "    -c, --check        look for bad blocks of the device first",
    "    -f, --force        allow a size larger than the device",
    "    -q, --quiet        print nothing on success, and no warnings",
    "        --verbose      say where a swap file has holes",
    "        --lock[=MODE]  lock the device: yes, no or nonblock",
    "    size               optional size in 1024-byte blocks",
    "",
    "Writes a version-1 swap header and the SWAPSPACE2 signature. Activate",
    "with swapon. A swap area must be at least 10 pages.",
    (char *) NULL
};

struct builtin mkswap_struct = {
    "mkswap",
    mkswap_builtin,
    BUILTIN_ENABLED,
    mkswap_doc,
    "mkswap [options] device|file [size]",
    0
};
