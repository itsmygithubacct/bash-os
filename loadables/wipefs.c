/* SPDX-License-Identifier: MIT */
/* wipefs.c — list or erase filesystem, swap and partition-table signatures.
 *
 *   wipefs device              # table of detected signatures
 *   wipefs -a device           # erase every detected signature
 *   wipefs -a -n device        # report what -a would erase, write nothing
 *   wipefs -o OFFSET device    # erase the signature at OFFSET
 *
 * Output, option handling and the order of signatures follow util-linux
 * wipefs(8): a DEVICE OFFSET TYPE UUID LABEL table when listing, and one
 * "N bytes were erased at offset ..." line per erased magic string.
 * libblkid supplies the signature types and magic ranges.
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
#include <libgen.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <linux/fs.h>

#include "loadables.h"
#include "blkid-tags.h"

struct wsig {
    unsigned long long offset;
    size_t len;
    char type[64];
    int is_pt, nested;
    char uuid[128];
    char label[260];
};

#define WMAX 16

static int
rd (int fd, unsigned long long off, void *buf, size_t len)
{
    return pread (fd, buf, len, (off_t) off) == (ssize_t) len;
}

/* Ask for the actual magic span, not a guessed offset for a type. Hide
   already reported bytes in the probe's buffers to find backup headers
   and alternate magic strings without changing the underlying device. */
static int
probe (int fd, unsigned long long size, struct wsig *list)
{
    int count = 0;
    blkid_probe pr = blkid_new_probe ();
    if (!pr) return 0;
    if (blkid_probe_set_device (pr, fd, 0, 0)) goto done;
    blkid_probe_enable_partitions (pr, 1);
    blkid_probe_set_partitions_flags (pr, BLKID_PARTS_MAGIC | BLKID_PARTS_FORCE_GPT);
    blkid_probe_set_superblocks_flags (pr, BLKID_SUBLKS_DEFAULT | BLKID_SUBLKS_MAGIC);
    while (count < WMAX && !blkid_do_probe (pr)) {
        const char *type = bos_blkid_text (pr, "TYPE");
        int pt = !*type;
        if (pt) type = bos_blkid_text (pr, "PTTYPE");
        const char *pos = bos_blkid_text (pr, pt ? "PTMAGIC_OFFSET" : "SBMAGIC_OFFSET");
        size_t len;
        const char *magic;
        if (!*type || !*pos || blkid_probe_lookup_value (pr, pt ? "PTMAGIC" : "SBMAGIC", &magic, &len))
            continue;
        char *end;
        unsigned long long off = strtoull (pos, &end, 10);
        if (*end || off > size || !len || len > size - off) continue;
        for (int i = 0; i < count; i++)
            if (list[i].offset == off) goto done;
        struct wsig *s = &list[count++];
        s->offset = off;
        s->len = len;
        s->is_pt = pt;
        s->nested = pt && !blkid_probe_is_wholedisk (pr);
        snprintf (s->type, sizeof s->type, "%s", type);
        snprintf (s->label, sizeof s->label, "%s", pt ? "" : bos_blkid_text (pr, "LABEL"));
        snprintf (s->uuid, sizeof s->uuid, "%s", pt ? "" : bos_blkid_text (pr, "UUID"));
        if (!blkid_probe_hide_range (pr, off, len))
            blkid_probe_step_back (pr);
    }
done:
    blkid_free_probe (pr);
    return count;
}

static int
wipefs_try (void)
{
    fprintf (stderr, "Try 'wipefs --help' for more information.\n");
    return EXECUTION_FAILURE;
}

/* One row of the listing; the table covers every device named. */
struct wrow { char name[256]; char off[24]; struct wsig sig; };

static void
print_table (const struct wrow *rows, int count, int headings, int parsable)
{
    if (!count) return;
    if (parsable) {
        if (headings) puts ("# offset,uuid,label,type");
        for (int i = 0; i < count; i++)
            printf ("%s,%s,%s,%s\n", rows[i].off, rows[i].sig.uuid, rows[i].sig.label, rows[i].sig.type);
        return;
    }
    int w[4] = { 6, 6, 4, 4 };                 /* DEVICE OFFSET TYPE UUID */
    if (!headings) w[0] = w[1] = w[2] = w[3] = 0;
    for (int i = 0; i < count; i++) {
        int n;
        if ((n = (int) strlen (rows[i].name)) > w[0]) w[0] = n;
        if ((n = (int) strlen (rows[i].off)) > w[1]) w[1] = n;
        if ((n = (int) strlen (rows[i].sig.type)) > w[2]) w[2] = n;
        if ((n = (int) strlen (rows[i].sig.uuid)) > w[3]) w[3] = n;
    }
    if (headings)
        printf ("%-*s %-*s %-*s %-*s LABEL\n", w[0], "DEVICE", w[1], "OFFSET", w[2], "TYPE", w[3], "UUID");
    for (int i = 0; i < count; i++)
        printf ("%-*s %-*s %-*s %-*s %s\n", w[0], rows[i].name, w[1], rows[i].off, w[2], rows[i].sig.type,
                w[3], rows[i].sig.uuid, rows[i].sig.label);
}

/* Zero one magic string and say so, in util-linux's words. */
static int
erase (int fd, const char *dev, const struct wsig *s, int noact, int quiet)
{
    unsigned char magic[4096], zero[4096] = { 0 };
    size_t len = s->len;
    if (len > sizeof magic) return -1;
    if (!rd (fd, s->offset, magic, len)) {
        builtin_error ("%s: failed to read signature: %s", dev, strerror (errno));
        return -1;
    }
    if (!noact && pwrite (fd, zero, len, (off_t) s->offset) != (ssize_t) len) {
        builtin_error ("%s: failed to erase %s magic string at offset 0x%08llx: %s",
                       dev, s->type, s->offset, strerror (errno));
        return -1;
    }
    if (quiet) return 0;
    printf (len == 1 ? "%s: %zu byte was erased at offset 0x%08llx (%s): "
                     : "%s: %zu bytes were erased at offset 0x%08llx (%s): ",
            dev, len, s->offset, s->type);
    for (size_t i = 0; i < len; i++)
        printf (i + 1 < len ? "%02x " : "%02x\n", magic[i]);
    return 0;
}

int
wipefs_builtin (WORD_LIST *list)
{
    int all = 0, noact = 0, quiet = 0, force = 0, headings = 1, parsable = 0, options = 1;
    int noffsets = 0, ndev = 0;
    unsigned long long offsets[WMAX];
    const char *devices[256];

    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!options || w[0] != '-' || !w[1]) {
            if (ndev >= 256) { builtin_error ("too many devices"); return EXECUTION_FAILURE; }
            devices[ndev++] = w;
            continue;
        }
        const char *value = NULL;
        if (!strcmp (w, "--")) { options = 0; continue; }
        if (!strcmp (w, "--help")) {
            extern char *wipefs_doc[];
            for (char **lp = wipefs_doc; *lp; lp++) puts (*lp);
            return EXECUTION_SUCCESS;
        }
        if (w[1] == '-') {
            if (!strcmp (w, "--all")) all = 1;
            else if (!strcmp (w, "--no-act")) noact = 1;
            else if (!strcmp (w, "--quiet")) quiet = 1;
            else if (!strcmp (w, "--force")) force = 1;
            else if (!strcmp (w, "--noheadings")) headings = 0;
            else if (!strcmp (w, "--parsable")) parsable = 1;
            else if (!strncmp (w, "--offset=", 9)) value = w + 9;
            else if (!strcmp (w, "--offset") && list->next) { list = list->next; value = list->word->word; }
            else { builtin_error ("unrecognized option '%s'", w); return wipefs_try (); }
        } else {
            for (const char *c = w + 1; *c && !value; c++) {
                if (*c == 'a') all = 1;
                else if (*c == 'n') noact = 1;
                else if (*c == 'q') quiet = 1;
                else if (*c == 'f') force = 1;
                else if (*c == 'i') headings = 0;
                else if (*c == 'p') parsable = 1;
                else if (*c == 'o') {
                    if (c[1]) value = c + 1;
                    else if (list->next) { list = list->next; value = list->word->word; }
                    else { builtin_error ("option requires an argument -- 'o'"); return wipefs_try (); }
                }
                else { builtin_error ("invalid option -- '%c'", *c); return wipefs_try (); }
            }
        }
        if (value) {
            char *end = NULL;
            errno = 0;
            unsigned long long v = strtoull (value, &end, 0);
            if (errno || end == value || *end || noffsets >= WMAX) {
                builtin_error ("invalid offset argument: '%s'", value);
                return EXECUTION_FAILURE;
            }
            offsets[noffsets++] = v;
        }
    }
    if (!ndev) { builtin_error ("no device specified"); return wipefs_try (); }
    if (all && noffsets) {
        builtin_error ("mutually exclusive arguments: --all --offset");
        return EXECUTION_FAILURE;
    }

    int wipe = all || noffsets, rc = EXECUTION_SUCCESS, nrows = 0, maxrows = 0;
    struct wrow *rows = NULL;
    for (int d = 0; d < ndev; d++) {
        const char *dev = devices[d];
        struct stat st;
        /* Erasing opens for writing even when -n keeps it from writing, and
           an in-use block device is refused unless forced. The first device
           that cannot be opened ends the command. */
        int flags = wipe ? O_RDWR : O_RDONLY;
        if (wipe && !force && stat (dev, &st) == 0 && S_ISBLK (st.st_mode)) flags |= O_EXCL;
        int fd = open (dev, flags | O_CLOEXEC);
        if (fd < 0 || fstat (fd, &st) < 0) {
            builtin_error ("error: %s: probing initialization failed: %s", dev, strerror (errno));
            if (fd >= 0) close (fd);
            rc = EXECUTION_FAILURE;
            break;
        }
        unsigned long long size = (unsigned long long) st.st_size;
        if (S_ISBLK (st.st_mode)) { uint64_t bytes = 0; if (ioctl (fd, BLKGETSIZE64, &bytes) == 0) size = bytes; }

        struct wsig sigs[WMAX];
        if (!wipe) {
            int found = probe (fd, size, sigs);
            close (fd);
            if (nrows + found > maxrows) {
                struct wrow *grown = realloc (rows, (size_t) (nrows + found + 16) * sizeof *rows);
                if (!grown) { builtin_error ("out of memory"); rc = EXECUTION_FAILURE; break; }
                rows = grown; maxrows = nrows + found + 16;
            }
            char *copy = strdup (dev);
            for (int i = 0; i < found; i++) {
                snprintf (rows[nrows].name, sizeof rows[nrows].name, "%s", copy ? basename (copy) : dev);
                snprintf (rows[nrows].off, sizeof rows[nrows].off, "0x%llx", sigs[i].offset);
                rows[nrows++].sig = sigs[i];
            }
            free (copy);
            continue;
        }
        int count = probe (fd, size, sigs), reread = 0, ignored = 0;
        for (int k = 0; k < noffsets; k++) {
            int known = 0;
            for (int i = 0; i < count; i++) if (sigs[i].offset == offsets[k]) known = 1;
            if (!known) {
                builtin_error ("%s: offset 0x%llx not found", dev, offsets[k]);
                rc = EXECUTION_FAILURE;
            }
        }
        for (int i = 0; i < count; i++) {
            int wanted = all;
            for (int k = 0; k < noffsets; k++) if (sigs[i].offset == offsets[k]) wanted = 1;
            if (!wanted) continue;
            if (sigs[i].nested && !force) {
                builtin_error ("%s: ignoring nested \"%s\" partition table on non-whole disk device",
                               dev, sigs[i].type);
                ignored = 1;
                continue;
            }
            if (erase (fd, dev, &sigs[i], noact, quiet) < 0) { rc = EXECUTION_FAILURE; break; }
            if (sigs[i].is_pt) reread = 1;
        }
        if (ignored) builtin_error ("Use the --force option to force erase.");
        if (!noact) fsync (fd);
        if (reread && !noact && S_ISBLK (st.st_mode)) {
            errno = 0;
            ioctl (fd, BLKRRPART);
            if (!quiet) printf ("%s: calling ioctl to re-read partition table: %s\n", dev, strerror (errno));
        }
        close (fd);
    }
    print_table (rows, nrows, headings, parsable);
    free (rows);
    if (fflush (stdout) == EOF) rc = EXECUTION_FAILURE;
    return rc;
}

char *wipefs_doc[] = {
    "List or erase filesystem, swap and partition-table signatures.",
    "",
    "    wipefs device          table of detected signatures",
    "    wipefs -a device       erase every detected signature",
    "    wipefs -o OFF device   erase the signature at offset OFF",
    "    -n  write nothing      -q  no erase messages    -f  erase a device in use",
    "    -i  no table heading   -p  parsable listing",
    "",
    "Recognises vfat, swap, xfs, ext2/3/4, iso9660, ntfs, btrfs, dos and gpt.",
    (char *) NULL
};

struct builtin wipefs_struct = {
    "wipefs",
    wipefs_builtin,
    BUILTIN_ENABLED,
    wipefs_doc,
    "wipefs [-anqfip] [-o OFFSET] device...",
    0
};
