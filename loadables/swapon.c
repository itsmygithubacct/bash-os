/* SPDX-License-Identifier: MIT */
/* swapon.c: enable swap areas and list the active ones, as a bash builtin.
 *
 * Written for bash-os from swapon(8), swapon(2), the layout of a swap header
 * and the observed behaviour of util-linux 2.41. What it shares with swapoff
 * is in common/swap-areas.h.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/swap.h>
#include <sys/wait.h>
#include <linux/fs.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "child-wait.h"
#include "command-run.h"
#include "gnu-longopt.h"
#include "swap-areas.h"
#include "text-table.h"

#ifndef SWAP_FLAG_DISCARD
#  define SWAP_FLAG_DISCARD 0x10000
#endif
#ifndef SWAP_FLAG_DISCARD_ONCE
#  define SWAP_FLAG_DISCARD_ONCE 0x20000
#endif
#ifndef SWAP_FLAG_DISCARD_PAGES
#  define SWAP_FLAG_DISCARD_PAGES 0x40000
#endif

/* ---- the list ---- */

static void
sw_human (unsigned long long bytes, char *buf, size_t sz)
{
    int unit = 0;

    while (unit < 6 && bytes >> (10 * (unit + 1)))
        unit++;
    unsigned long long whole = bytes >> (10 * unit), tenths = 0;
    if (unit) {
        /* thousandths first, then to the next tenth, as Debian's rounds */
        unsigned long long rest = (bytes >> (10 * (unit - 1))) & 1023;
        unsigned long long low = unit > 1 ? bytes & ((1ULL << (10 * (unit - 1))) - 1) : 0;
        double part = (double) rest + (double) low / (double) (1ULL << (10 * (unit - 1)));
        tenths = ((unsigned long long) (part * 1000 / 1024) + 50) / 100;
        if (tenths == 10) {
            whole++;
            tenths = 0;
        }
    }
    if (tenths)
        snprintf (buf, sz, "%llu.%llu%c", whole, tenths, "BKMGTPE"[unit]);
    else
        snprintf (buf, sz, "%llu%c", whole, "BKMGTPE"[unit]);
}

static int
sw_summary (void)
{
    struct sa_areas t;

    if (sa_read_areas (&t) < 0)
        return -1;
    if (t.n)
        printf ("%s\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n", "Filename");
    for (size_t i = 0; i < t.n; i++) {
        const struct sa_area *a = &t.v[i];
        int n = (int) strlen (a->path);
        printf ("%s%*s%s%s\t%llu%s\t%llu%s\t%d\n", a->path, n < 40 ? 40 - n : 1, " ",
                a->type, strlen (a->type) < 8 ? "\t" : "", a->size, a->size < 10000000 ? "\t" : "",
                a->used, a->used < 10000000 ? "\t" : "", a->prio);
    }
    sa_free_areas (&t);
    return 0;
}

enum { SC_NAME, SC_TYPE, SC_SIZE, SC_USED, SC_PRIO, SC_UUID, SC_LABEL, SC_COUNT };
static const struct { const char *name; int flags; } sw_heads[SC_COUNT] = {
    { "NAME", 0 }, { "TYPE", TT_TRUNC }, { "SIZE", TT_RIGHT }, { "USED", TT_RIGHT },
    { "PRIO", TT_RIGHT }, { "UUID", 0 }, { "LABEL", 0 },
};

struct sw_view { int col[TT_COLUMNS], ncols, raw, no_heads, bytes; };

/* The columns in LIST; "+LIST" adds to the usual ones. */
static int
sw_columns (struct sw_view *view, const char *list)
{
    view->ncols = 0;
    if (!list || *list == '+')
        for (int i = SC_NAME; i <= SC_PRIO; i++)
            view->col[view->ncols++] = i;
    if (!list)
        return 0;
    if (*list == '+')
        list++;
    if (!*list || *list == ',')
        return -1;
    while (*list) {
        /* a comma at the end belongs to the last name, as with Debian's */
        size_t n = strcspn (list, ",");
        int c = 0;
        if (list[n] && !list[n + 1])
            n++;
        if (!n)
            return -1;
        while (c < SC_COUNT && (strlen (sw_heads[c].name) != n || strncasecmp (sw_heads[c].name, list, n)))
            c++;
        if (c == SC_COUNT) {
            builtin_error ("unknown column: %s", list);
            return -1;
        }
        if (view->ncols == TT_COLUMNS)
            return -1;
        view->col[view->ncols++] = c;
        list += n + (list[n] == ',');
    }
    return 0;
}

static int
sw_show (const struct sw_view *view)
{
    struct tt table = { 0 };
    struct sa_areas t;

    if (sa_read_areas (&t) < 0)
        return -1;
    table.mode = view->raw ? TT_RAW : TT_TABLE;
    table.no_heads = view->no_heads;
    table.ncols = view->ncols;
    table.screen = view->raw ? 0 : tt_screen ();
    for (int i = 0; i < view->ncols; i++) {
        table.col[i].name = sw_heads[view->col[i]].name;
        table.col[i].flags = (unsigned) sw_heads[view->col[i]].flags;
    }
    for (size_t r = 0; r < t.n; r++) {
        const struct sa_area *a = &t.v[r];
        struct sa_header h = { "", "" };
        int row = tt_add (&table, -1), probed = 0;
        if (row < 0)
            break;
        for (int i = 0; i < view->ncols; i++) {
            char buf[64];
            const char *cell = buf;
            int c = view->col[i];
            switch (c) {
            case SC_NAME: cell = a->path; break;
            case SC_TYPE: cell = a->type; break;
            case SC_SIZE: case SC_USED: {
                unsigned long long bytes = (c == SC_SIZE ? a->size : a->used) * 1024;
                if (view->bytes)
                    snprintf (buf, sizeof buf, "%llu", bytes);
                else
                    sw_human (bytes, buf, sizeof buf);
                break;
            }
            case SC_PRIO: snprintf (buf, sizeof buf, "%d", a->prio); break;
            default:
                if (!probed++)
                    (void) sa_probe (a->path, &h);
                cell = c == SC_UUID ? h.uuid : h.label;
            }
            table.row[row].cell[i] = *cell ? strdup (cell) : NULL;
        }
    }
    if (t.n)
        tt_print (&table);
    tt_free (&table);
    sa_free_areas (&t);
    return 0;
}

/* ---- enabling ---- */

struct sw_how { int prio, discard, optional; };         /* prio -1: none */
struct sw_run {
    struct sw_how how;
    const char *options;
    int verbose, fix_page, if_exists;
};

/* The value of option NAME in LIST: "" without one, NULL when it is not
   there. The first one counts. */
static const char *
sw_option (const char *list, const char *name, size_t *len)
{
    size_t n = strlen (name);

    while (list && *list) {
        size_t whole = strcspn (list, ",");
        if (whole >= n && !strncmp (list, name, n) && (whole == n || list[n] == '=')) {
            *len = whole == n ? 0 : whole - n - 1;
            return whole == n ? "" : list + n + 1;
        }
        list += whole + (list[whole] == ',');
    }
    return NULL;
}

/* 0 for a policy that is not known. */
static int
sw_policy (const char *name, size_t n)
{
    if (n == 4 && !strncmp (name, "once", 4))
        return SWAP_FLAG_DISCARD_ONCE;
    if (n == 5 && !strncmp (name, "pages", 5))
        return SWAP_FLAG_DISCARD_PAGES;
    return 0;
}

/* What the options of -o or fstab add to HOW. */
static void
sw_add_options (struct sw_how *how, const char *options)
{
    size_t n;
    const char *value = sw_option (options, "nofail", &n);

    if (value)
        how->optional = 1;
    if ((value = sw_option (options, "discard", &n)))
        how->discard |= SWAP_FLAG_DISCARD | sw_policy (value, n);
    if ((value = sw_option (options, "pri", &n)) && n) {
        char *end;
        int prio = (int) strtol (value, &end, 10);
        if (end != value)
            how->prio = prio > SHRT_MAX ? SHRT_MAX : prio;
    }
}

/* The priority of -p: a number of 16 bits. */
static int
sw_priority (const char *s, int *prio)
{
    char *end;

    errno = 0;
    long value = strtol (s, &end, 10);
    if (*s && !*end && !errno && (value < SHRT_MIN || value > SHRT_MAX))
        errno = ERANGE;
    if (!*s || *end || errno) {
        if (errno == ERANGE)
            builtin_error ("failed to parse priority: '%s': %s", s, strerror (errno));
        else
            builtin_error ("failed to parse priority: '%s'", s);
        return -1;
    }
    *prio = (int) value;
    return 0;
}

#define SW_MAGIC "SWAPSPACE2"

/* What the ten bytes at S say: 1 swap space, 2 a saved system, 0 neither. */
static int
sw_signature (const unsigned char *s)
{
    static const struct { const char *magic; int n; } saved[] = {
        { "S1SUSPEND", 9 }, { "S2SUSPEND", 9 }, { "ULSUSPEND", 9 },
        { "\xed\xc3\x02\xe9\x98\x56\xe5\x0c", 8 }, { "LINHIB0001", 10 },
    };

    if (!memcmp (s, SW_MAGIC, 10))
        return 1;
    for (size_t i = 0; i < sizeof saved / sizeof *saved; i++)
        if (!memcmp (s, saved[i].magic, (size_t) saved[i].n))
            return 2;
    return 0;
}

/* Make the header of PATH anew with mkswap, keeping label and UUID. */
static int
sw_mkswap (const char *path, struct sa_header *h)
{
    static const char *const files[] = { "/sbin/mkswap", "/usr/sbin/mkswap", "/usr/bin/mkswap" };
    extern char **environ;
    char *argv[8];
    int argc = 0, status = 0;
    bos_child_wait guard;

    builtin_error ("%s: reinitializing the swap.", path);
    argv[argc++] = "mkswap";
    if (*h->label) {
        argv[argc++] = "-L";
        argv[argc++] = h->label;
    }
    if (*h->uuid) {
        argv[argc++] = "-U";
        argv[argc++] = h->uuid;
    }
    argv[argc++] = (char *) path;
    argv[argc] = NULL;
    fflush (stdout);
    fflush (stderr);
    pid_t pid = -1;
    if (bos_child_wait_begin (&guard) == 0) {
        pid = fork ();
        if (!pid) {
            bos_child_wait_child (&guard);
            bos_prepare_child ();
            bos_run_program ("mkswap", argv, NULL);
            for (size_t i = 0; i < sizeof files / sizeof *files; i++)
                execve (files[i], argv, environ);
            builtin_error ("failed to execute %s: %s", "mkswap", strerror (errno));
            _exit (EXECUTION_FAILURE);
        }
        if (pid > 0)
            while (waitpid (pid, &status, 0) < 0)
                if (errno != EINTR) {
                    pid = -1;
                    break;
                }
        bos_child_wait_end (&guard);
    }
    if (pid < 0)
        builtin_error ("fork failed: %s", strerror (errno));
    return pid > 0 && WIFEXITED (status) && !WEXITSTATUS (status) ? 0 : -1;
}

/* Look at PATH before the kernel does. -1: it has been said what is wrong. */
static int
sw_check (const char *path, const struct sw_run *run)
{
    struct stat st;
    uint64_t room;
    unsigned char *buf;
    unsigned page = 0;
    int kind = 0, fd = open (path, O_RDONLY | O_CLOEXEC);

    if (fd < 0) {
        builtin_error ("cannot open %s: %s", path, strerror (errno));
        return -1;
    }
    if (fstat (fd, &st) < 0) {
        builtin_error ("stat of %s failed: %s", path, strerror (errno));
        close (fd);
        return -1;
    }
    unsigned open_to = S_ISBLK (st.st_mode) ? 07007 : 07077;
    if (st.st_mode & open_to)
        builtin_error ("%s: insecure permissions %04o, %04o suggested.", path,
                       (unsigned) st.st_mode & 07777, ~open_to & 0666);
    if (S_ISREG (st.st_mode) && st.st_uid != 0)
        builtin_error ("%s: insecure file owner %d, 0 (root) suggested.", path, (int) st.st_uid);
    if (S_ISREG (st.st_mode) && st.st_blocks * 512 < st.st_size) {
        builtin_error ("%s: skipping - it appears to have holes.", path);
        close (fd);
        return -1;
    }
    room = (uint64_t) st.st_size;
    if (S_ISBLK (st.st_mode) && ioctl (fd, BLKGETSIZE64, &room) < 0) {
        builtin_error ("%s: get size failed: %s", path, strerror (errno));
        close (fd);
        return -1;
    }

    buf = xmalloc (65536);
    ssize_t got = read (fd, buf, 65536);
    close (fd);
    for (unsigned p = 4096; p <= 65536 && (ssize_t) p <= got && !kind; p *= 2)
        if (p != 32768 && (kind = sw_signature (buf + p - 10)))
            page = p;
    if (!kind) {
        free (buf);
        builtin_error ("%s: read swap header failed", path);
        return -1;
    }
    uint32_t version, last;
    struct sa_header header;
    memcpy (&version, buf + 1024, sizeof version);
    memcpy (&last, buf + 1028, sizeof last);
    if (version == 0x01000000)
        last = __builtin_bswap32 (last);
    else if (version != 1)
        last = 0;
    sa_header (buf, &header);
    free (buf);
    uint64_t size = ((uint64_t) last + 1) * page;
    if (run->verbose)
        builtin_error ("%s: found signature [pagesize=%u, signature=%s]", path, page,
                       kind == 1 ? "swap" : "suspend");
    if (kind == 1) {
        if (run->verbose)
            builtin_error ("%s: pagesize=%u, swapsize=%llu, devsize=%llu", path, page,
                           (unsigned long long) size, (unsigned long long) room);
        if (size > room) {
            if (run->verbose)
                builtin_error ("%s: last_page 0x%08llx is larger than actual size of swapspace",
                               path, (unsigned long long) size);
        } else if ((unsigned) getpagesize () != page) {
            if (!run->fix_page)
                builtin_error ("%s: swap format pagesize does not match. (Use --fixpgsz to reinitialize it.)", path);
            else {
                builtin_error ("%s: swap format pagesize does not match.", path);
                return sw_mkswap (path, &header);
            }
        }
    } else {
        builtin_error ("%s: software suspend data detected. Rewriting the swap signature.", path);
        fd = open (path, O_WRONLY | O_CLOEXEC);
        int good = fd >= 0 && pwrite (fd, SW_MAGIC, 10, (off_t) page - 10) == 10;
        if (!good)
            builtin_error ("%s: write signature failed: %s", path, strerror (errno));
        if (fd >= 0)
            close (fd);
        return good ? 0 : -1;
    }
    return 0;
}

/* Enable the area at PATH, which is without links. */
static int
sw_enable (const char *path, const struct sw_how *how, const struct sw_run *run)
{
    static const int both = SWAP_FLAG_DISCARD_ONCE | SWAP_FLAG_DISCARD_PAGES;
    int flags = how->discard;

    if (sw_check (path, run) < 0)
        return -1;
    if ((flags & both) == both)
        flags &= ~both;
    if (how->prio >= 0)
        flags |= SWAP_FLAG_PREFER | (how->prio & SWAP_FLAG_PRIO_MASK);
    if (run->verbose)
        printf ("swapon %s\n", path);
    if (swapon (path, flags) == 0)
        return 0;
    builtin_error ("%s: swapon failed: %s", path, strerror (errno));
    return -1;
}

/* Enable SPEC, a path or TAG=value; NAME is how a message calls it. */
static int
sw_one (const char *spec, const char *name, const struct sw_run *run)
{
    struct sw_how how = run->how;
    char *path = sa_resolve (spec);

    if (!path) {
        builtin_error ("cannot find the device for %s", name);
        return -1;
    }
    sw_add_options (&how, run->options);
    int rc = sw_enable (path, &how, run);
    free (path);
    return rc;
}

/* -a: what FSTAB lists. */
static int
sw_all (const char *fstab, const struct sw_run *run)
{
    struct sa_entries t;
    struct sa_areas active = { 0 };
    int rc = 0, have_active = 0;

    if (sa_read_entries (&t, fstab) < 0) {
        /* Debian's names this file also with -T */
        builtin_error ("failed to parse %s: %s", "/etc/fstab", strerror (errno));
        return 1;
    }
    for (size_t i = 0; i < t.n; i++) {
        struct sw_how how = run->how;
        size_t n;
        QUIT;
        if (sw_option (t.v[i].options, "noauto", &n)) {
            if (run->verbose)
                builtin_error ("%s: noauto option -- ignored", t.v[i].source);
            continue;
        }
        how.optional = run->if_exists;
        sw_add_options (&how, t.v[i].options);
        char *path = sa_resolve (t.v[i].source);
        if (!path) {
            if (!how.optional) {
                builtin_error ("cannot find the device for %s", t.v[i].source);
                rc = -1;
            }
            continue;
        }
        if (!have_active++)
            (void) sa_read_areas (&active);
        if (sa_active (&active, path)) {
            if (run->verbose)
                builtin_error ("%s: already active -- ignored", path);
        } else if (how.optional && access (path, R_OK) != 0) {
            if (run->verbose)
                builtin_error ("%s: inaccessible -- ignored", path);
        } else if (sw_enable (path, &how, run) < 0)
            rc = -1;
        free (path);
    }
    sa_free_areas (&active);
    sa_free_entries (&t);
    return rc;
}

enum { O_SHOW = BOS_OPT_FIRST, O_NOHEADS, O_RAW, O_BYTES };

/* Whether option C and an earlier one exclude each other. SEEN has a bit for
   each: 1 -a, 2 -o, 4 -s, 8 --show, 16 --bytes, 32 --noheadings, 64 --raw. */
static int
sw_excluded (int c, unsigned *seen)
{
    static const struct { unsigned bits; const char *names; } sets[] = {
        { 1 | 2 | 4 | 8, "--all --options --summary --show" }, { 1 | 2 | 16, "--all --options --bytes" },
        { 1 | 2 | 32, "--all --options --noheadings" }, { 1 | 2 | 64, "--all --options --raw" },
    };
    unsigned bit = c == 'a' ? 1 : c == 'o' ? 2 : c == 's' ? 4 : c == O_SHOW ? 8
        : c == O_BYTES ? 16 : c == O_NOHEADS ? 32 : c == O_RAW ? 64 : 0;

    for (size_t i = 0; i < sizeof sets / sizeof *sets; i++)
        if ((sets[i].bits & bit) && (sets[i].bits & *seen & ~bit)) {
            builtin_error ("mutually exclusive arguments: %s", sets[i].names);
            return 1;
        }
    *seen |= bit;
    return 0;
}

int
swapon_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "all", BOS_NO_ARG, 'a' }, { "bytes", BOS_NO_ARG, O_BYTES }, { "discard", BOS_OPT_ARG, 'd' },
        { "fixpgsz", BOS_NO_ARG, 'f' }, { "fstab", BOS_REQ_ARG, 'T' }, { "help", BOS_NO_ARG, 'h' },
        { "ifexists", BOS_NO_ARG, 'e' }, { "noheadings", BOS_NO_ARG, O_NOHEADS },
        { "options", BOS_REQ_ARG, 'o' }, { "priority", BOS_REQ_ARG, 'p' }, { "raw", BOS_NO_ARG, O_RAW },
        { "summary", BOS_NO_ARG, 's' }, { "show", BOS_OPT_ARG, O_SHOW }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    struct sw_run run = { .how = { .prio = -1 } };
    struct sw_view view = { .ncols = 0 };
    struct { int kind; const char *name; } *tags = NULL;
    const char *fstab = "/etc/fstab", *columns = NULL;
    size_t ntags = 0;
    unsigned seen = 0;
    int c, rc = EXECUTION_FAILURE;
    bos_getopt g;

    bos_getopt_init (&g, "swapon", "ahd::efo:p:svVL:U:T:", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1) {
        if (sw_excluded (c, &seen))
            goto done;
        switch (c) {
        case 'a': case 's': break;
        case 'd':
            run.how.discard |= SWAP_FLAG_DISCARD;
            if (g.optarg) {
                const char *name = g.optarg + (*g.optarg == '=');
                int policy = sw_policy (name, strlen (name));
                if (!policy) {
                    builtin_error ("unsupported discard policy: %s", name);
                    goto done;
                }
                run.how.discard |= policy;
            }
            break;
        case 'e': run.if_exists = 1; break;
        case 'f': run.fix_page = 1; break;
        case 'L': case 'U':
            tags = xrealloc (tags, (ntags + 1) * sizeof *tags);
            tags[ntags].kind = c;
            tags[ntags++].name = g.optarg;
            break;
        case 'o': run.options = g.optarg; break;
        case 'p':
            if (sw_priority (g.optarg, &run.how.prio) < 0)
                goto done;
            break;
        case 'T': fstab = g.optarg; break;
        case 'v': run.verbose = 1; break;
        case O_SHOW: columns = g.optarg; break;
        case O_NOHEADS: view.no_heads = 1; break;
        case O_RAW: view.raw = 1; break;
        case O_BYTES: view.bytes = 1; break;
        case 'h': bos_gnu_help ("swapon"); rc = EXECUTION_SUCCESS; goto done;
        case 'V': puts ("swapon from util-linux 2.41.5"); rc = EXECUTION_SUCCESS; goto done;
        default: goto done;
        }
    }

    /* /proc/swaps that cannot be read gives 255 without a word, as Debian's. */
    if (seen & 4)
        rc = sw_summary () < 0 ? 255 : EXECUTION_SUCCESS;
    else if ((seen & 8) || (!(seen & 1) && !ntags && !g.noperands && !run.if_exists)) {
        if (sw_columns (&view, columns) == 0)
            rc = sw_show (&view) < 0 ? 255 : EXECUTION_SUCCESS;
    } else if (run.if_exists && !(seen & 1)) {
        builtin_error ("bad usage");
        bos_try_help ("swapon");
    } else {
        int bad = 0;
        if (seen & 1)
            bad = sw_all (fstab, &run);
        if (bad == 1)
            goto done;
        for (int pass = 0; pass < 2; pass++)
            for (size_t i = 0; i < ntags; i++)
                if (tags[i].kind == "LU"[pass]) {
                    char *spec = sa_join (pass ? "UUID=" : "LABEL=", tags[i].name);
                    bad |= sw_one (spec, tags[i].name, &run);
                    free (spec);
                }
        for (int i = 0; i < g.noperands; i++) {
            QUIT;
            bad |= sw_one (g.operands[i], g.operands[i], &run);
        }
        rc = bad ? 255 : EXECUTION_SUCCESS;
    }
done:
    free (tags);
    bos_getopt_free (&g);
    return rc ? rc : sh_chkwrite (EXECUTION_SUCCESS);
}

char *swapon_doc[] = {
    "Enable a swap area, or list the active ones.",
    "",
    "    swapon -s|--summary     the list in the form of /proc/swaps",
    "    swapon [--show[=COLS]] [--raw] [--noheadings] [--bytes]",
    "    swapon [-p PRIO] [-d] device",
    "    swapon -a [-e] [-T FILE]",
    "",
    "Options:",
    "  -a, --all                the swap entries of /etc/fstab, but not noauto",
    "  -d, --discard[=POLICY]   tell the device which pages are free: once (when",
    "                           enabling), pages (as they are freed), or both",
    "  -e, --ifexists           with -a: leave out devices that are not there",
    "  -f, --fixpgsz            run mkswap when the page size is another one",
    "  -L LABEL, -U UUID        a device by its label or UUID",
    "  -o, --options LIST       options as in fstab: discard[=POLICY], nofail, pri=N",
    "  -p, --priority PRIO      swap priority (0..32767); below 0 the kernel chooses",
    "  -T, --fstab FILE         read FILE and not /etc/fstab",
    "  -v, --verbose            say more about each area",
    "      --show[=COLS]        a table with the columns COLS (+COLS: also these)",
    "      --bytes              sizes in bytes",
    "      --noheadings         no line with the column names",
    "      --raw                values with one blank between them",
    "  -h, --help               show this help",
    "  -V, --version            show the version",
    "",
    "Columns: NAME, TYPE, SIZE, USED, PRIO; also UUID and LABEL.",
    "A device is a path, or LABEL=, UUID=, PARTLABEL=, PARTUUID= or ID= with a value.",
    "Only root can enable a swap area.",
    (char *) NULL
};

struct builtin swapon_struct = {
    "swapon",
    swapon_builtin,
    BUILTIN_ENABLED,
    swapon_doc,
    "swapon [-s|--show[=COLS]] [-a] [-p PRIO] [-d] [device...]",
    0
};
