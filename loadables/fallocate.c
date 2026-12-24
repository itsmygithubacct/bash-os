/* SPDX-License-Identifier: MIT */
/* fallocate: reserve space for a file, or give space of it back. Written for
   bash-os from the manual page, fallocate(2) and the observed behaviour of
   the fallocate of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/falloc.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "util-size.h"
#include "human-size.h"
#include "utility-signal.h"

static const char *fa_prog;

static void
fa_say (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fprintf (stderr, "%s: ", fa_prog);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
}

static int
fa_stopped (void)
{
    return interrupt_state || bos_program_is_dead ();
}

/* One call of the kernel, again when a signal came between. */
static int
fa_call (int fd, int mode, off_t from, off_t length)
{
    int rc;
    do
        rc = fallocate (fd, mode, from, length);
    while (rc < 0 && errno == EINTR && !fa_stopped ());
    return rc;
}

static int
fa_failed (int mode)
{
    if (errno == EOPNOTSUPP && mode & FALLOC_FL_KEEP_SIZE)
        fa_say ("fallocate failed: keep size mode is unsupported");
    else
        fa_say ("fallocate failed: %s", strerror (errno));
    return -1;
}

/* What posix_fallocate promises, by hand: the C library does not do this
   everywhere. A block that has data keeps it. */
static int
fa_by_hand (int fd, off_t from, off_t length)
{
    struct stat st;
    if (fstat (fd, &st) < 0)
        return -1;
    off_t end = from + length, step = st.st_blksize > 0 && st.st_blksize <= 4096 ? st.st_blksize : 4096;
    for (off_t at = from; at < end; at += step - at % step) {
        char byte = 0;
        if (fa_stopped ()) {
            errno = EINTR;
            return -1;
        }
        if (at < st.st_size && pread (fd, &byte, 1, at) < 0)
            return -1;
        if (!byte && pwrite (fd, &byte, 1, at) != 1)
            return -1;
    }
    char byte = 0;
    return end <= st.st_size || pwrite (fd, &byte, 1, end - 1) == 1 ? 0 : -1;
}

static int
fa_posix (int fd, off_t from, off_t length)
{
    if (!fa_call (fd, 0, from, length))
        return 0;
    return errno == EOPNOTSUPP || errno == ENOSYS ? fa_by_hand (fd, from, length) : -1;
}

/* ---- blocks of zeros ---- */

static int
fa_zeros (const char *p, size_t n)
{
    return !n || (!*p && !memcmp (p, p + 1, n - 1));
}

/* Turn blocks of zeros between FROM and END into holes. Only what was read
   here is given back. DONE counts those bytes. */
static int
fa_dig (int fd, off_t from, off_t end, uint64_t *done)
{
    struct stat st;
    const int mode = FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE;
    if (fstat (fd, &st) < 0) {
        fa_say ("stat failed: %s", strerror (errno));
        return -1;
    }
    size_t block = st.st_blksize > 0 && st.st_blksize <= 1 << 24 ? (size_t) st.st_blksize : 4096;
    char *buf = xmalloc (block);
    int rc = 0;
    for (off_t at = from; !rc && at < end; ) {
        off_t data = lseek (fd, at, SEEK_DATA), hole;
        if (data < 0 && errno == ENXIO)
            break;                      /* nothing but a hole follows */
        if (data < 0) {                 /* this file system does not tell */
            data = at;
            hole = st.st_size;
        } else
            hole = lseek (fd, data, SEEK_HOLE);
        if (data < at)
            data = at;
        if (hole > end)
            hole = end;
        if (hole <= data)
            break;
        off_t run = -1;                 /* where a run of zeros began */
        for (at = data; at < hole; ) {
            size_t want = (off_t) block < hole - at ? block : (size_t) (hole - at);
            ssize_t got = fa_stopped () ? -1 : pread (fd, buf, want, at);
            if (got < 0 && errno == EINTR && !fa_stopped ())
                continue;
            if (got < 0) {
                if (!fa_stopped ())
                    fa_say ("read failed: %s", strerror (errno));
                rc = -1;
                break;
            }
            int zeros = got && fa_zeros (buf, (size_t) got);
            if (zeros && run < 0)
                run = at;
            if (zeros)
                at += got;
            if (run >= 0 && (!zeros || at >= hole)) {
                /* The last block goes too when the file ends within it. */
                off_t more = at >= st.st_size ? (off_t) block : 0;
                if (fa_call (fd, mode, run, at - run + more) < 0) {
                    rc = fa_failed (mode);
                    break;
                }
                *done += (uint64_t) (at - run);
                run = -1;
            }
            if (!got) {                 /* the file became shorter */
                at = end;
                break;
            }
            if (!zeros)
                at += got;
        }
    }
    free (buf);
    return rc;
}

/* ---- the command ---- */

static int
fa_size (const char *text, off_t *size)
{
    uint64_t n;
    if (bashos_parse_size (text, &n) < 0 || n > INT64_MAX)
        return -1;
    *size = (off_t) n;
    return 0;
}

int
fallocate_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' },
        { "keep-size", BOS_NO_ARG, 'n' }, { "punch-hole", BOS_NO_ARG, 'p' },
        { "collapse-range", BOS_NO_ARG, 'c' }, { "dig-holes", BOS_NO_ARG, 'd' },
        { "insert-range", BOS_NO_ARG, 'i' }, { "zero-range", BOS_NO_ARG, 'z' },
        { "offset", BOS_REQ_ARG, 'o' }, { "length", BOS_REQ_ARG, 'l' },
        { "posix", BOS_NO_ARG, 'x' }, { "verbose", BOS_NO_ARG, 'v' }, { NULL, 0, 0 }
    };
    const char *length_text = NULL, *from_text = NULL;
    int c, action = 0, keep = 0, verbose = 0, rc = EXECUTION_FAILURE, fd = -1;
    bos_getopt g;
    fa_prog = bos_shim_prog_name ("fallocate");
    bos_getopt_init (&g, fa_prog, "hvVncpdizxl:o:", longs, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'h':
            if (!bos_gnu_help ("fallocate"))
                builtin_help ();
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'V':
            puts ("fallocate from util-linux 2.41.5");
            rc = EXECUTION_SUCCESS;
            goto done;
        case 'v': verbose = 1; break;
        case 'l': length_text = g.optarg; break;
        case 'o': from_text = g.optarg; break;
        case 'c': case 'd': case 'i': case 'p': case 'x': case 'z': case 'n':
            if (c == 'n')
                keep = 1;
            else if (action && action != c) {
                fa_say ("mutually exclusive arguments: --collapse-range --dig-holes "
                        "--insert-range --punch-hole --posix --zero-range");
                goto done;
            } else
                action = c;
            if (keep && action && strchr ("cix", action)) {
                fa_say ("mutually exclusive arguments: --collapse-range --insert-range "
                        "--keep-size --posix");
                goto done;
            }
            break;
        default:
            goto done;
        }

    off_t length = 0, from = 0;
    if (!g.noperands) {
        fa_say ("no filename specified");
        goto done;
    }
    if (g.noperands > 1) {
        fa_say ("unexpected number of arguments");
        goto done;
    }
    if (length_text && (fa_size (length_text, &length) < 0 || (!length && action != 'd'))) {
        fa_say ("invalid length value specified");
        goto done;
    }
    if (!length_text && action != 'd') {
        fa_say ("no length argument specified");
        goto done;
    }
    if (from_text && fa_size (from_text, &from) < 0) {
        fa_say ("invalid offset value specified");
        goto done;
    }

    const char *name = g.operands[0], *did = "allocated";
    int create = (!action && !keep) || action == 'x';
    fd = open (name, O_RDWR | O_CLOEXEC | (create ? O_CREAT : 0), 0666);
    if (fd < 0) {
        fa_say ("cannot open %s: %s", name, strerror (errno));
        goto done;
    }
    /* A limit of the file size is an error here, and not the end of the shell. */
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before;
    sigaction (SIGXFSZ, &ignore, &before);
    uint64_t bytes = (uint64_t) length;
    int bad, mode = keep ? FALLOC_FL_KEEP_SIZE : 0;
    if (action == 'd') {
        did = "converted to sparse holes";
        bytes = 0;
        bad = fa_dig (fd, from, length && length <= INT64_MAX - from ? from + length : INT64_MAX, &bytes);
    } else {
        switch (action) {
        case 'c': mode |= FALLOC_FL_COLLAPSE_RANGE; did = "removed"; break;
        case 'i': mode |= FALLOC_FL_INSERT_RANGE; did = "inserted"; break;
        case 'p': mode |= FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE; did = "hole created"; break;
        case 'z': mode |= FALLOC_FL_ZERO_RANGE; did = "zeroed"; break;
        }
        bad = action == 'x' ? fa_posix (fd, from, length) : fa_call (fd, mode, from, length);
        if (bad < 0)
            fa_failed (mode);
    }
    sigaction (SIGXFSZ, &before, NULL);
    if (bad)
        goto done;
    if (verbose) {
        char text[64];
        printf ("%s: %s (%llu bytes) %s.\n", name,
                bos_human_size (bytes, BOS_SIZE_LONG | BOS_SIZE_SPACE, text, sizeof text),
                (unsigned long long) bytes, did);
    }
    if (fsync (fd) < 0 && errno != EINVAL && errno != EROFS) {
        fa_say ("write failed: %s: %s", name, strerror (errno));
        goto done;
    }
    rc = EXECUTION_SUCCESS;
done:
    if (fd >= 0 && close (fd) < 0 && rc == EXECUTION_SUCCESS) {
        fa_say ("write failed: %s: %s", g.operands[0], strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    bos_getopt_free (&g);
    if (fflush (stdout) == EOF || ferror (stdout)) {
        fa_say ("write error: %s", strerror (errno));
        clearerr (stdout);
        rc = EXECUTION_FAILURE;
    }
    return rc;
}

char *fallocate_doc[] = {
    "Reserve disk space for a file, or give some of it back.",
    "",
    "Without another action LENGTH bytes from OFFSET on get blocks of their own,",
    "and the file grows when it is shorter. FILE is made when it is missing.",
    "",
    "Options:",
    "  -l, --length SIZE     how many bytes",
    "  -o, --offset SIZE     where they begin; 0 when not given",
    "  -n, --keep-size       leave the length of the file as it is",
    "  -p, --punch-hole      make these bytes a hole that reads as zeros",
    "  -d, --dig-holes       make holes of the blocks that hold only zeros",
    "  -z, --zero-range      let these bytes read as zeros, and keep their blocks",
    "  -c, --collapse-range  cut these bytes out; what follows moves down",
    "  -i, --insert-range    put a hole there; what follows moves up",
    "  -x, --posix           write the blocks when the file system cannot reserve",
    "  -v, --verbose         say what was done",
    "  -V, --version         show the version",
    "  -h, --help            show this help",
    "",
    "SIZE may end in K, M, G, T, P or E, in KiB and so on, or in KB for 1000.",
    "",
    "Exit Status:",
    "0 when it was done, 1 after an error.",
    (char *) NULL
};

struct builtin fallocate_struct = {
    "fallocate", fallocate_builtin, BUILTIN_ENABLED, fallocate_doc,
    "fallocate [OPTION]... [-o OFFSET] -l LENGTH FILE", 0
};
