/* SPDX-License-Identifier: MIT
 * blkid uses the libblkid device cache for normal lookups and a direct
 * probe for -p and -i. Only synthetic sysfs trees need a parent decoder. */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/types.h>

#include "loadables.h"
#include "utility-signal.h"
#include "shim-prog-name.h"
#include "ext-mounted.h"

#include <blkid/blkid.h>
#include "run-apart.h"

#define BBLK_PROBE_LEN (128 * 1024)
#define BBLK_UUID_MAX 40
#define BBLK_PATH_MAX 1024

typedef struct {
    char partuuid[BBLK_UUID_MAX], partlabel[128], ptuuid[BBLK_UUID_MAX];
} bblk_info;

static uint32_t
bblk_le32 (const unsigned char *p)
{
    return (uint32_t) p[0]
         | ((uint32_t) p[1] << 8)
         | ((uint32_t) p[2] << 16)
         | ((uint32_t) p[3] << 24);
}

static uint64_t
bblk_le64 (const unsigned char *p)
{
    return (uint64_t) bblk_le32 (p)
         | ((uint64_t) bblk_le32 (p + 4) << 32);
}

static const char *
bblk_sys_block_dir (void)
{
    const char *e = getenv ("BASHBLKID_SYS_BLOCK_DIR");
    return (e && *e) ? e : "/sys/class/block";
}

static const char *
bblk_dev_root (void)
{
    const char *e = getenv ("BASHBLKID_DEV_ROOT");
    return (e && *e) ? e : "/dev";
}

/* Trim trailing whitespace + NULs from a fixed-width string copy. */
static void
bblk_trim (char *s)
{
    size_t n = strlen (s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\0'))
        s[--n] = '\0';
}

/* Format a 16-byte GUID (GPT-style: first three fields little-endian). */
static void
bblk_uuid_gpt (char *out, const unsigned char *u)
{
    snprintf (out, BBLK_UUID_MAX,
              "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
              u[3], u[2], u[1], u[0], u[5], u[4], u[7], u[6],
              u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static int
bblk_guid_zero (const unsigned char *u)
{
    for (int i = 0; i < 16; i++)
        if (u[i] != 0)
            return 0;
    return 1;
}

static void
bblk_copy_utf16le_ascii (char *dst, size_t dstlen,
                         const unsigned char *src, size_t nbytes)
{
    size_t di = 0;
    if (dstlen == 0) return;
    for (size_t i = 0; i + 1 < nbytes && di + 1 < dstlen; i += 2) {
        unsigned char lo = src[i];
        unsigned char hi = src[i + 1];
        if (lo == 0 && hi == 0) break;
        if (hi != 0 || lo < 0x20 || lo > 0x7e) {
            dst[di++] = '?';
            continue;
        }
        dst[di++] = (char) lo;
    }
    dst[di] = '\0';
    bblk_trim (dst);
}

static int
bblk_match_gpt_partition (const unsigned char *p, size_t n, int partno,
                          bblk_info *out)
{
    if (partno <= 0) return 0;
    if (n < 512 + 92) return 0;
    if (memcmp (p + 512, "EFI PART", 8) != 0) return 0;
    uint64_t ents_lba = bblk_le64 (p + 512 + 72);
    uint32_t nents = bblk_le32 (p + 512 + 80);
    uint32_t entsz = bblk_le32 (p + 512 + 84);
    if (ents_lba == 0 || nents == 0 || entsz < 56 || entsz > 4096)
        return 0;
    if ((uint32_t) partno > nents)
        return 0;
    /* Validate each operation against the bytes actually read, before any
       multiplication/addition based on an untrusted on-disk GPT header. */
    if (ents_lba > n / 512U)
        return 0;
    uint64_t table = ents_lba * 512ULL;
    uint64_t entry = (uint64_t) (partno - 1) * entsz;
    if (entry > n - table || entsz > n - table - entry)
        return 0;
    uint64_t off64 = table + entry;
    const unsigned char *e = p + off64;
    if (bblk_guid_zero (e) || bblk_guid_zero (e + 16))
        return 0;
    bblk_uuid_gpt (out->partuuid, e + 16);
    if (entsz > 56)
        bblk_copy_utf16le_ascii (out->partlabel, sizeof out->partlabel,
                                 e + 56, entsz - 56);
    return 1;
}

/* Read up to BBLK_PROBE_LEN bytes from path. Returns # bytes read, or
   -1 on error (with errno). Block devices may return 0 (empty / no
   media); the caller treats 0 as "no signature". */
static ssize_t
bblk_read_probe (const char *path, unsigned char *buf)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while (total < (ssize_t) BBLK_PROBE_LEN) {
        ssize_t r = read (fd, buf + total, BBLK_PROBE_LEN - (size_t) total);
        if (r < 0) {
            if (errno == EINTR && !bos_program_is_dead ()) continue;
            int e = errno;
            close (fd);
            errno = e;
            return -1;
        }
        if (r == 0) break;
        total += r;
    }
    close (fd);
    return total;
}

static void
bblk_probe_gpt_partition_path (const char *parent_path, int partno, bblk_info *info)
{
    static unsigned char buf[BBLK_PROBE_LEN];
    if (!parent_path || !*parent_path || partno <= 0)
        return;
    ssize_t n = bblk_read_probe (parent_path, buf);
    if (n <= 0)
        return;
    if (bblk_match_gpt_partition (buf, (size_t) n, partno, info))
        return;

    if (partno <= 4 && n >= 512 && buf[510] == 0x55 && buf[511] == 0xaa) {
        for (int i = 0; i < 4; i++)
            if (buf[446 + 16 * i] & 0x7f) return;
        const unsigned char *e = buf + 446 + 16 * (partno - 1);
        if (e[4] && bblk_le32 (e + 12))
            snprintf (info->partuuid, sizeof info->partuuid, "%08x-%02x",
                      bblk_le32 (buf + 440), partno);
    }
}

static int
bblk_wanted(const char *const *tags, const char *key)
{
    if (!tags) return 1;
    for (; *tags; tags++)
        if (!strcmp(*tags, key)) return 1;
    return 0;
}

/* Walk /sys/class/block and call probe_one for each entry that maps to
   a /dev/<name> block-special node. Returns # devices visited. */
static int
bblk_read_sys_int (const char *base, const char *leaf, int *out)
{
    char path[BBLK_PATH_MAX];
    char buf[64];
    int n = snprintf (path, sizeof path, "%s/%s", base, leaf);
    if (n < 0 || (size_t) n >= sizeof path) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t r = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (r <= 0) return -1;
    buf[r] = '\0';
    char *end = NULL;
    long v = strtol (buf, &end, 10);
    if (end == buf || v < 0 || v > 65535) return -1;
    *out = (int) v;
    return 0;
}

static int
bblk_read_sys_parent (const char *base, char *out, size_t outsz)
{
    char path[BBLK_PATH_MAX];
    int n = snprintf (path, sizeof path, "%s/parent", base);
    if (n < 0 || (size_t) n >= sizeof path) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        char *resolved = realpath (base, NULL);
        if (!resolved) return -1;
        char *slash = strrchr (resolved, '/');
        if (!slash) { free (resolved); return -1; }
        *slash = '\0';
        slash = strrchr (resolved, '/');
        const char *name = slash ? slash + 1 : resolved;
        if (!*name || strlen (name) >= outsz) { free (resolved); return -1; }
        strcpy (out, name);
        free (resolved);
        return 0;
    }
    ssize_t r = read (fd, out, outsz - 1);
    close (fd);
    if (r <= 0) return -1;
    out[r] = '\0';
    while (r > 0 && (out[r - 1] == '\n' || out[r - 1] == ' '
                  || out[r - 1] == '\t' || out[r - 1] == '\r'))
        out[--r] = '\0';
    return out[0] ? 0 : -1;
}

/* Walk /sys/class/block and call probe_one for each entry that maps to
   a /dev/<name> node. Fixture files under BASHBLKID_DEV_ROOT are accepted
   in addition to real block-special nodes so host tests can run unprivileged. */
static int
bblk_each_sys_block (int (*probe_one) (const char *dev, const char *parent_dev,
                                      int partno, void *ctx),
                     void *ctx)
{
    const char *sys_block = bblk_sys_block_dir ();
    const char *dev_root = bblk_dev_root ();
    DIR *d = opendir (sys_block);
    if (!d) return 0;
    int visited = 0;
    struct dirent *de;
    while ((de = readdir (d))) {
        if (de->d_name[0] == '.') continue;
        char path[BBLK_PATH_MAX];
        char sysent[BBLK_PATH_MAX];
        int pn = snprintf (path, sizeof path, "%s/%s", dev_root, de->d_name);
        int sn = snprintf (sysent, sizeof sysent, "%s/%s", sys_block, de->d_name);
        if (pn < 0 || (size_t) pn >= sizeof path || sn < 0 || (size_t) sn >= sizeof sysent)
            continue;
        struct stat st;
        if (lstat (path, &st) < 0) continue;
        if (!S_ISBLK (st.st_mode) && !S_ISREG (st.st_mode)) continue;
        int partno = 0;
        char parent[BBLK_PATH_MAX] = "";
        if (bblk_read_sys_int (sysent, "partition", &partno) == 0) {
            char parent_name[128];
            if (bblk_read_sys_parent (sysent, parent_name, sizeof parent_name) == 0)
                snprintf (parent, sizeof parent, "%s/%s", dev_root, parent_name);
        }
        visited++;
        if (probe_one (path, parent[0] ? parent : NULL, partno, ctx) < 0) {
            closedir (d);
            return -1;
        }
    }
    closedir (d);
    return visited;
}

enum { BBLK_LABEL = 1, BBLK_UUID = 2 };

typedef struct {
    const char *fmt, *cache_file;
    const char *const *tags;
    char *match_name, *match;
    int first, any_match, printed, raw, probe, gc, fixture, evaluate;
    blkid_cache cache;
} bblk_opts;

#include "blkid-probe.h"

/* -o list. The columns have 80 places, and share what a wider terminal has;
   util-linux shares it out again, 96 places later, for each line. */
static struct { int width, limit, device, type, label, mount; } bblk_table;

static void
bblk_table_line (const char *device, const char *type, const char *label, const char *mount, const char *uuid)
{
    int more = bblk_table.width - bblk_table.limit;
    if (more > 0) {
        int tens = more / 10 < 8 ? more / 10 : 8, rest = (more - 10 * tens) / 2;
        bblk_table.device += 4 * tens + rest;
        bblk_table.type += tens;
        bblk_table.label += tens;
        bblk_table.mount += 4 * tens + rest;
        bblk_table.limit += 96;
    }
    if ((int) strlen (device) > bblk_table.device) {
        puts (device);
        device = "";
    }
    /* A label that is too long takes the places after the mount point. */
    int over = (int) strlen (label) - bblk_table.label;
    int left = bblk_table.mount - (over > 0 ? over : 0);
    printf ("%-*s %-*s %-*s %-*s %s\n", bblk_table.device, device, bblk_table.type, type,
            bblk_table.label, label, left > 0 ? left : 0, mount, uuid);
}

static void
bblk_table_start (void)
{
    const char *columns = getenv ("COLUMNS");
    struct winsize size;
    int width = columns ? atoi (columns) : 0;
    if (width <= 0 && !ioctl (STDOUT_FILENO, TIOCGWINSZ, &size)) width = size.ws_col;
    if (width < 0 || width > 4096) width = width < 0 ? 0 : 4096;
    bblk_table.width = width;
    bblk_table.limit = 80;
    bblk_table.device = 10;
    bblk_table.type = 7;
    bblk_table.label = 8;
    bblk_table.mount = 14;
    bblk_table_line ("device", "fs_type", "label", "mount point", "UUID");
    for (int i = 1; i < width; i++) putchar ('-');
    putchar ('\n');
}

static int
bblk_show(blkid_dev dev, const char *path, const bblk_info *extra, bblk_opts *opt)
{
    const struct { const char *key, *value; } fields[] = {
        {"PTUUID", extra->ptuuid}, {"PTTYPE", extra->ptuuid[0] ? "gpt" : ""},
        {"PARTLABEL", extra->partlabel}, {"PARTUUID", extra->partuuid}
    };
    const size_t nfields = sizeof fields / sizeof fields[0];
    int found = dev && (!opt->match || blkid_dev_has_tag(dev, opt->match_name, opt->match));
    for (size_t i = 0; !found && i < nfields; i++)
        if (*fields[i].value && (!opt->match || (!strcmp(fields[i].key, opt->match_name) &&
                                                !strcmp(fields[i].value, opt->match))))
            found = 1;
    if (!found) return 0;
    opt->any_match = 1;
    if (!strcmp(opt->fmt, "device")) { puts(path); return 0; }

    const char *key, *value, *type = "", *label = "", *uuid = "";
    int table = !strcmp(opt->fmt, "list"), json = !strcmp(opt->fmt, "json");
    bblk_output out = {path, opt, opt->raw, 0};
    blkid_tag_iterate it = dev ? blkid_tag_iterate_begin(dev) : NULL;
    if (dev && !it) return -1;
    if (json) puts("{");
    while (it && !blkid_tag_next(it, &key, &value)) {
        if (table) {
            if (!strcmp(key, "TYPE")) type = value;
            if (!strcmp(key, "LABEL")) label = value;
            if (!strcmp(key, "UUID")) uuid = value;
        } else if (bblk_field(&out, key, value)) {
            blkid_tag_iterate_end(it);
            return -1;
        }
    }
    if (it) blkid_tag_iterate_end(it);
    if (table) {
        char where[BBLK_PATH_MAX];
        int use = xm_use(path, where, sizeof where);
        bblk_table_line(path, type, label,
                        *where ? where : use & XM_BUSY ? "(in use)" : "(not mounted)", uuid);
        return 0;
    }
    for (size_t i = 0; i < nfields; i++)
        if (*fields[i].value && bblk_field(&out, fields[i].key, fields[i].value)) return -1;
    if (json) puts("\n}");
    else if (out.emitted && !strcmp(opt->fmt, "full")) putchar('\n');
    if (out.emitted) opt->printed = 1;
    return 0;
}

static int
bblk_probe_one_ex(const char *path, const char *parent, int partno, bblk_opts *opt)
{
    bblk_info extra = {0};
    blkid_dev dev = blkid_get_dev(opt->cache, path, BLKID_DEV_NORMAL);
    if (opt->first && !opt->fixture) return 0; /* populate before priority lookup */
    if (opt->first && opt->any_match) return 0;
    if (parent) bblk_probe_gpt_partition_path(parent, partno, &extra);
    else if (!dev && opt->fixture) {
        /* A simulated disk may have only the GPT header and entry array,
           without the protective MBR or checksums needed on real disks. */
        unsigned char header[92];
        int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0) {
            if (pread(fd, header, sizeof header, 512) == sizeof header &&
                !memcmp(header, "EFI PART", 8))
                bblk_uuid_gpt(extra.ptuuid, header + 56);
            close(fd);
        }
    }
    return bblk_show(dev, path, &extra, opt);
}

static int
bblk_probe_one (const char *path, bblk_opts *opt)
{
    const char *name = strrchr (path, '/');
    name = name ? name + 1 : path;
    char sysent[BBLK_PATH_MAX], parent[BBLK_PATH_MAX], parent_name[BBLK_PATH_MAX];
    char node[BBLK_PATH_MAX];
    struct stat actual, configured;
    int partno = 0;
    int nn = snprintf (node, sizeof node, "%s/%s", bblk_dev_root (), name);
    if (nn < 0 || (size_t) nn >= sizeof node || stat (path, &actual) < 0
        || stat (node, &configured) < 0
        || actual.st_dev != configured.st_dev || actual.st_ino != configured.st_ino)
        return bblk_probe_one_ex (path, NULL, 0, opt);
    int n = snprintf (sysent, sizeof sysent, "%s/%s", bblk_sys_block_dir (), name);
    if (n >= 0 && (size_t) n < sizeof sysent
        && bblk_read_sys_int (sysent, "partition", &partno) == 0
        && bblk_read_sys_parent (sysent, parent_name, sizeof parent_name) == 0) {
        n = snprintf (parent, sizeof parent, "%s/%s", bblk_dev_root (), parent_name);
        if (n >= 0 && (size_t) n < sizeof parent)
            return bblk_probe_one_ex (path, parent, partno, opt);
    }
    return bblk_probe_one_ex (path, NULL, 0, opt);
}

static int
bblk_probe_one_ctx (const char *path, const char *parent_path, int partno, void *ctx)
{
    return bblk_probe_one_ex (path, parent_path, partno, (bblk_opts *) ctx);
}

static int
bblk_cached(bblk_opts *opt, size_t count, const char **paths)
{
    const char *sys = getenv("BASHBLKID_SYS_BLOCK_DIR");
    opt->fixture = sys && *sys;
    const char *root = getenv("BASHBLKID_DEV_ROOT");
    if (root && *root) opt->fixture = 1;
    /* The simulated device namespace treats -L and -U as alternatives. */
    if (opt->fixture && opt->evaluate == (BBLK_LABEL | BBLK_UUID)) return 2;
    if (opt->first && !opt->match && !opt->gc) {
        builtin_error("The lookup option requires a search type specified using -t");
        return 4;
    }
    if (!opt->gc && !opt->fixture && opt->first && !strcmp(opt->fmt, "device") &&
        (!strcmp(opt->match_name, "LABEL") || !strcmp(opt->match_name, "UUID"))) {
        char *path = blkid_evaluate_tag(opt->match_name, opt->match, NULL);
        if (!path) return 2;
        puts(path);
        free(path);
        return 0;
    }
    if (blkid_get_cache(&opt->cache, opt->fixture ? "/dev/null" : opt->cache_file)) return 4;
    int rc = 0;
    bblk_info extra = {0};
    if (opt->gc) {
        blkid_gc_cache(opt->cache);
        blkid_put_cache(opt->cache);
        return 0;
    }
    if (!strcmp(opt->fmt, "list")) bblk_table_start();
    for (size_t i = 0; i < count; i++) {
        if ((opt->fixture ? bblk_probe_one(paths[i], opt) :
             bblk_probe_one_ex(paths[i], NULL, 0, opt)) < 0) rc = 4;
    }
    if (opt->fixture) {
        if (!count && bblk_each_sys_block(bblk_probe_one_ctx, opt) < 0) rc = 4;
    } else if (opt->first) {
        blkid_dev dev = blkid_find_dev_with_tag(opt->cache, opt->match_name, opt->match);
        if (dev && bblk_show(dev, blkid_dev_devname(dev), &extra, opt) < 0) rc = 4;
    } else if (!count) {
        blkid_probe_all(opt->cache);
        blkid_dev_iterate it = blkid_dev_iterate_begin(opt->cache);
        blkid_dev dev;
        if (!it) rc = 4;
        while (it && !blkid_dev_next(it, &dev)) {
            dev = blkid_verify(opt->cache, dev);
            if (dev && bblk_show(dev, blkid_dev_devname(dev), &extra, opt) < 0) rc = 4;
        }
        if (it) blkid_dev_iterate_end(it);
    }
    blkid_put_cache(opt->cache);
    return rc ? rc : opt->any_match ? 0 : 2;
}

static int
bblk_command(int argc, char **argv, const char **paths, const char **tags)
{
    bblk_opts opt = {.fmt = "full"};
    bblk_low_opts low = {0};
    size_t tag_count = 0, count = 0;
    int end = 0;
    static const struct { const char *name; char option; } long_opts[] = {
        {"cache-file", 'c'}, {"no-encoding", 'd'}, {"no-part-details", 'D'},
        {"garbage-collect", 'g'}, {"output", 'o'}, {"list-filesystems", 'k'},
        {"match-tag", 's'}, {"match-token", 't'}, {"list-one", 'l'},
        {"label", 'L'}, {"uuid", 'U'}, {"probe", 'p'}, {"hint", 'H'},
        {"info", 'i'}, {"size", 'S'}, {"offset", 'O'}, {"usages", 'u'},
        {"match-types", 'n'}, {"version", 'V'}, {"help", 'h'}
    };
    for (int p = 1; p < argc; p++) {
        const char *w = argv[p];
        if (end || w[0] != '-' || !w[1]) { paths[count++] = w; continue; }
        if (!strcmp(w, "--")) { end = 1; continue; }
        const char *opts = w + 1, *attached = NULL, *long_name = NULL;
        char single[2] = {0};
        if (*opts == '-') {
            const char *name = opts + 1;
            size_t len = strcspn(name, "=");
            /* getopt_long matching: an exact name, else a unique prefix. */
            size_t hits = 0, which = 0;
            for (size_t i = 0; i < sizeof long_opts / sizeof long_opts[0]; i++)
                if (!strncmp(name, long_opts[i].name, len)) {
                    if (len == strlen(long_opts[i].name)) { hits = 1; which = i; break; }
                    if (!hits++) which = i;
                }
            if (hits > 1 && len) {
                fflush(stdout);
                fprintf(stderr, "%s: option '%.*s' is ambiguous; possibilities:",
                        bos_shim_prog_name("blkid"), (int) (len + 2), w);
                for (size_t i = 0; i < sizeof long_opts / sizeof long_opts[0]; i++)
                    if (!strncmp(name, long_opts[i].name, len)) fprintf(stderr, " '--%s'", long_opts[i].name);
                fputc('\n', stderr);
                bos_shim_try_help("blkid");
                return 1;
            }
            if (hits != 1 || !len) { bos_shim_bad_option(w, 0, "blkid"); return 1; }
            single[0] = long_opts[which].option;
            long_name = long_opts[which].name;
            if (name[len]) attached = name + len + 1;
            opts = single;
        }
        while (*opts) {
            char c = *opts++;
            const char *arg = NULL;
            if (strchr("osOSnuHLUctw", c)) {
                if (attached) arg = attached;
                else if (*opts) arg = opts;
                else if (p + 1 < argc) arg = argv[++p];
                else if (long_name) {
                    builtin_error("option '--%s' requires an argument", long_name);
                    bos_shim_try_help("blkid");
                    return 1;
                } else { bos_shim_missing_arg("-", c, "blkid"); return 1; }
                opts = "";
            } else if (attached) {
                builtin_error("option '--%s' doesn't allow an argument", long_name);
                bos_shim_try_help("blkid");
                return 1;
            }
            switch (c) {
            case 'h': builtin_help(); return EXECUTION_SUCCESS;
            case 'p': low.probe = 1; break;
            case 'i': low.topology = 1; break;
            case 'o':
                if (strcmp(arg, "full") && strcmp(arg, "value") && strcmp(arg, "export") &&
                    strcmp(arg, "udev") && strcmp(arg, "device") && strcmp(arg, "json") &&
                    strcmp(arg, "list")) {
                    fprintf(stderr, "blkid: unsupported output format %s\n", arg);
                    return 4;
                }
                opt.fmt = arg;
                break;
            case 'L': case 'U':
                opt.match_name = c == 'L' ? "LABEL" : "UUID";
                opt.match = (char *)arg;
                opt.first = 1;
                opt.evaluate |= c == 'L' ? BBLK_LABEL : BBLK_UUID;
                break;
            case 'l': opt.first = 1; break;
            case 't':
                if (opt.match || blkid_parse_tag_string(arg, &opt.match_name, &opt.match)) {
                    builtin_error(opt.match ? "Can only search for one NAME=value pair"
                                            : "-t needs NAME=value pair");
                    bos_shim_try_help("blkid");
                    return 4;
                }
                break;
            case 's': tags[tag_count++] = arg; opt.tags = tags; break;
            case 'd': low.raw = 1; break;
            case 'D': low.no_details = 1; break;
            case 'n': case 'u':
                if (c == 'n') low.types = arg;
                else low.usages = arg;
                if (bblk_low_filters(NULL, &low)) return 4;
                break;
            case 'H': low.hint = arg; break;
            case 'c': opt.cache_file = arg; break;
            case 'w': break;
            case 'g': opt.gc = 1; break;
            case 'V': {
                const char *version, *date;
                blkid_get_library_version(&version, &date);
                printf("blkid from util-linux %s  (libblkid %s, %s)\n", version, version, date);
                return EXECUTION_SUCCESS;
            }
            case 'k': return bblk_low_known();
            case 'O': case 'S': {
                uint64_t size;
                int rc = bashos_parse_size(arg, &size);
                if (rc || size > INT64_MAX) {
                    fprintf(stderr, "blkid: invalid %s argument: '%s': %s\n",
                            c == 'O' ? "offset" : "size", arg, strerror(rc ? -rc : ERANGE));
                    return 4;
                }
                if (c == 'O') low.offset = size;
                else low.size = size;

                break;
            }
            /* util-linux blkid: getopt's wording, the Try line, status 1. */
            default: bos_shim_bad_option("-", c, "blkid"); return 1;
            }
        }
    }

    opt.raw = low.raw;
    opt.probe = low.probe || low.topology;
    if (count) {
        size_t valid = 0;
        for (size_t i = 0; i < count; i++)
            if (bblk_device(paths[i])) paths[valid++] = paths[i];
        if (!valid) return 2;
        count = valid;
    }
    if (!opt.gc && opt.probe && !strcmp(opt.fmt, "list")) {
        fputs("blkid: The low-level probing mode does not support 'list' output format\n", stderr);
        return 4;
    }
    if (opt.probe && !opt.gc) return bblk_low_command(&low, &opt, count, paths);
    if (opt.evaluate) opt.fmt = "device";
    return bblk_cached(&opt, count, paths);
}

static void
bblk_main(int argc, char **argv)
{
    const char **args = calloc((size_t)argc, 2 * sizeof(*args));
    int status = args ? bblk_command(argc, argv, args, args + argc) : 4;
    if (fflush(stdout)) status = 4;
    fflush(stderr);
    _exit(status);
}

int
blkid_builtin(WORD_LIST *list)
{
    return bos_run_apart(list, bblk_main);
}

char *blkid_doc[] = {
    "Probe filesystem and partition-table signatures (blkid).",
    "",
    "    blkid [-o FMT] [-s TAG] [[-l] -t NAME=VALUE] [DEV...]",
    "    blkid -p [-O OFFSET] [-S SIZE] [-n TYPES | -u USAGES] [-s TAG] [-o FMT] DEV...",
    "    blkid -L LABEL",
    "    blkid -U UUID",
    "",
    "Use -c FILE to select the device cache, -g to discard stale entries,",
    "and -k to list known signatures. -i reports device topology.",
    "-d disables escaping. -D omits partition details in probe mode.",
    "Prints LABEL/UUID/TYPE/PTTYPE/PARTLABEL/PARTUUID/SEC_TYPE for matched devices.",
    "",
    "-p/--probe reads each named device directly with libblkid. Ambiguous signatures",
    "and unidentified devices return 2. Invalid probe options return 4.",
    "Low-level probes support all formats below except list.",
    "",
    "Output formats (-o FMT):",
    "    full      tag=val tag=val …",
    "    value     newline-separated values",
    "    export    DEVNAME=DEV, then TAG=value per line (shell-escaped)",
    "    udev      ID_FS_TAG=value (and _ENC) lines, as udev rules read them",
    "    device    the names of the devices only",
    "    list      a table with the place where each one is mounted",
    "    json      a separate JSON object for each result",
    "",
    "-t NAME=VALUE leaves out the devices that do not have this tag; -l stops",
    "after the first one that has it.",
    "",
    "With no DEV, search the cache and available devices. Tests may override",
    "enumeration with BASHBLKID_SYS_BLOCK_DIR and BASHBLKID_DEV_ROOT.",
    "-L LABEL and -U UUID",
    "print the matching DEV path; exit 2 if nothing matched.",
    (char *)NULL
};

struct builtin bashblkid_struct = {
    "bashblkid",
    blkid_builtin,
    BUILTIN_ENABLED,
    blkid_doc,
    "blkid [-p] [-o FMT] [-s TAG] [[-l] -t NAME=VALUE] [-L LABEL | -U UUID] [DEV...]",
    0
};
