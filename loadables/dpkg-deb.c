/* SPDX-License-Identifier: MIT */
/* dpkg-deb: make, show and take apart packages of Debian. Written from
   deb(5), deb-old(5), dpkg-deb(1), the manuals of the compression libraries
   and the observed behaviour of the program.

   A package is an ar archive of a version, the control files and the files
   of the package, both as tar archives that are most often compressed. The
   tar archives are read and written by the command tar. */
#include <config.h>
#include <sys/types.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <time.h>
#include <bzlib.h>
#include <lzma.h>
#include <zlib.h>
#include <zstd.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "run-apart.h"
#include "dpkg-db.h"

#define DD_AR "!<arch>\n"
#define DD_CONFFILE_MOST 1000           /* bytes of a line in conffiles */
#define DD_THREADS_MOST 16384           /* as many as liblzma takes */
#define DD_LINE 40                      /* room for a line of the old format */
#define DD_HEAD 60                      /* bytes of the header of a member */

enum dd_type { DD_GZIP, DD_XZ, DD_ZSTD, DD_NONE, DD_BZIP2, DD_LZMA, DD_TYPES };

static const struct dd_kind { const char *name, *suffix; int level, most; } dd_kinds[DD_TYPES] = {
    { "gzip", ".gz", 9, 9 }, { "xz", ".xz", 6, 9 }, { "zstd", ".zst", 3, 22 }, { "none", "", 0, 9 },
    { "bzip2", ".bz2", 9, 9 }, { "lzma", ".lzma", 6, 9 }
};

enum dd_strategy { DD_PLAIN, DD_EXTREME, DD_FILTERED, DD_HUFFMAN, DD_RLE, DD_FIXED };

static const char *const dd_strategies[] = { "none", "extreme", "filtered", "huffman", "rle", "fixed", NULL };

struct dd_packing { enum dd_type type; int level; enum dd_strategy strategy; };

static struct {
    int pipe_ignored, verbose, no_check, root_owner, uniform, old_format;
    long threads;
    const char *format;                 /* of --show */
    struct dd_packing packing;
    const char *temp;                   /* the folder that has to go again */
    pid_t main;
    long long epoch;                    /* the time that members get */
} dd;

/* ---- processes ---- */

/* Remove NAME in the open folder AT with all that is in it. */
static void
dd_remove (int at, const char *name)
{
    if (!unlinkat (at, name, 0) || (errno != EISDIR && errno != EPERM))
        return;
    fchmodat (at, name, 0700, 0);
    int fd = openat (at, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    DIR *folder = fd < 0 ? NULL : fdopendir (fd);
    for (struct dirent *e; folder && (e = readdir (folder));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, ".."))
            dd_remove (fd, e->d_name);
    if (folder)
        closedir (folder);
    unlinkat (at, name, AT_REMOVEDIR);
}

/* Remove the temporary folder, once the process that made it ends. */
static void
dd_clean (void)
{
    if (dd.temp && getpid () == dd.main)
        dd_remove (AT_FDCWD, dd.temp);
    dd.temp = NULL;
}

/* The reader of the output has gone: remove the folder, then end by the
   signal as before. */
static void
dd_broken_pipe (int sig)
{
    dd_clean ();
    signal (sig, SIG_DFL);
    raise (sig);
}

/* An error in a process that has one part of the work. */
#define DD_CHILD_ERROR(...) do { fprintf (stderr, "dpkg-deb (subprocess): "); \
        fprintf (stderr, __VA_ARGS__); putc ('\n', stderr); _exit (2); } while (0)

static pid_t
dd_fork (void)
{
    if (fflush (stdout))
        dp_error ("error writing to '%s': %s", "<standard output>", strerror (errno));
    pid_t pid = fork ();
    if (pid < 0)
        dp_error ("fork failed: %s", strerror (errno));
    return pid;
}

/* Put the descriptor FD at the place TO, where it survives an exec. */
static void
dd_move (int fd, int to)
{
    if (fd == to)
        return;
    if (dup2 (fd, to) < 0)
        DD_CHILD_ERROR ("dup2 failed: %s", strerror (errno));
    close (fd);
}

static void
dd_pipe (int *ends)
{
    if (pipe (ends) < 0)
        dp_error ("failed to create pipe: %s", strerror (errno));
    for (int i = 0; i < 2; i++)
        if (ends[i] < 3) {              /* standard output may be closed */
            int up = fcntl (ends[i], F_DUPFD, 3);
            close (ends[i]);
            ends[i] = up;
        }
}

/* Wait for PID, which did WHAT. A closed pipe is no error with PIPE_OK. */
static void
dd_wait (pid_t pid, const char *what, int pipe_ok)
{
    int status;
    while (waitpid (pid, &status, 0) < 0)
        if (errno != EINTR)
            dp_error ("wait for %s subprocess failed: %s", what, strerror (errno));
    if (WIFEXITED (status) && WEXITSTATUS (status))
        dp_error ("%s subprocess returned error exit status %d", what, WEXITSTATUS (status));
    if (WIFSIGNALED (status) && !(pipe_ok && WTERMSIG (status) == SIGPIPE))
        dp_error ("%s subprocess was killed by signal (%s)%s", what, strsignal (WTERMSIG (status)),
                  WCOREDUMP (status) ? ", core dumped" : "");
}

/* Become tar with the arguments ARGV. */
static void __attribute__ ((noreturn))
dd_tar (char **argv)
{
    bind_variable ("TAR_OPTIONS", "", 0);
    setenv ("TAR_OPTIONS", "", 1);
    maybe_make_export_env ();
    signal (SIGPIPE, dd.pipe_ignored ? SIG_IGN : SIG_DFL);
    fflush (stdout);
    bos_run_program ("tar", argv, NULL);
    execvp ("tar", argv);
    DD_CHILD_ERROR ("unable to execute %s (%s): %s", "tar", "tar", strerror (errno));
}

/* ---- compression ---- */

static ssize_t
dd_read (int fd, void *buffer, size_t size)
{
    size_t n = 0;
    while (n < size) {
        ssize_t k = read (fd, (char *) buffer + n, size - n);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0)
            return -1;
        if (!k)
            break;
        n += (size_t) k;
    }
    return (ssize_t) n;
}

static int
dd_write (int fd, const void *buffer, size_t size)
{
    while (size) {
        ssize_t k = write (fd, buffer, size);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0)
            return -1;
        buffer = (const char *) buffer + k;
        size -= (size_t) k;
    }
    return 0;
}

static const char *
dd_lzma_text (lzma_ret r)
{
    switch (r) {
    case LZMA_MEM_ERROR: return strerror (ENOMEM);
    case LZMA_MEMLIMIT_ERROR: return "memory usage limit reached";
    case LZMA_OPTIONS_ERROR: return "unsupported compression options";
    case LZMA_DATA_ERROR: return "compressed data is corrupt";
    case LZMA_BUF_ERROR: return "internal error (bug)";
    case LZMA_FORMAT_ERROR: return "file format not recognized";
    case LZMA_UNSUPPORTED_CHECK: return "unsupported type of integrity check";
    default: return "internal error (bug)";
    }
}

/* How many threads may be used. */
static uint32_t
dd_threads (void)
{
    long n = dd.threads >= 0 ? dd.threads : sysconf (_SC_NPROCESSORS_ONLN);
    return n < 1 ? 1 : n > DD_THREADS_MOST ? DD_THREADS_MOST : (uint32_t) n;
}

static uint64_t
dd_half_memory (void)
{
    return lzma_physmem () / 2;
}

/* Copy IN to OUT with the lzma coder S. WHAT begins the messages. */
static void
dd_lzma_run (lzma_stream *s, int in, int out, const char *what)
{
    static uint8_t from[65536], to[65536];
    lzma_action action = LZMA_RUN;
    lzma_ret r = LZMA_OK;

    s->next_out = to;
    s->avail_out = sizeof to;
    while (r != LZMA_STREAM_END) {
        if (!s->avail_in && action == LZMA_RUN) {
            ssize_t n = dd_read (in, from, sizeof from);
            if (n < 0)
                DD_CHILD_ERROR ("%s: lzma read error: %s", what, strerror (errno));
            s->next_in = from;
            s->avail_in = (size_t) n;
            if (n < (ssize_t) sizeof from)
                action = LZMA_FINISH;
        }
        r = lzma_code (s, action);
        if (r != LZMA_OK && r != LZMA_STREAM_END)
            DD_CHILD_ERROR ("%s: lzma error: %s", what, dd_lzma_text (r));
        if (s->avail_out && r == LZMA_OK)
            continue;                   /* nothing of a damaged block goes out */
        if (dd_write (out, to, sizeof to - s->avail_out) < 0)
            DD_CHILD_ERROR ("%s: lzma write error: %s", what, strerror (errno));
        s->next_out = to;
        s->avail_out = sizeof to;
    }
    lzma_end (s);
}

/* Unpack all gzip members of IN to OUT. As gzread does it, other bytes pass
   as they are at the start and are left out later, and nothing of the last
   buffer goes out when the data are wrong. The library is not used for that
   because its versions differ in what they do at a sudden end. */
static void
dd_gunzip (int in, int out, const char *what)
{
    static unsigned char from[65536], to[32768];
    z_stream z;
    int first = 1, r = Z_STREAM_END;
    ssize_t n = 0;

    memset (&z, 0, sizeof z);
    z.next_out = to;
    z.avail_out = sizeof to;
    if (inflateInit2 (&z, MAX_WBITS + 16) != Z_OK)
        DD_CHILD_ERROR ("%s: error binding input to gzip stream", what);
    for (;;) {
        if (z.avail_in < (r == Z_STREAM_END ? 2 : 1)) {
            if (z.avail_in)
                *from = *z.next_in;
            n = dd_read (in, from + z.avail_in, sizeof from - z.avail_in);
            if (n < 0)
                DD_CHILD_ERROR ("%s: internal gzip read error: %s", what, strerror (errno));
            z.next_in = from;
            z.avail_in += (unsigned) n;
        }
        if (r == Z_STREAM_END) {        /* the start of a member, or no more */
            int magic = z.avail_in > 1 && z.next_in[0] == 0x1f && z.next_in[1] == 0x8b;
            if (!magic && first) {
                while (z.avail_in) {
                    if (dd_write (out, z.next_in, z.avail_in) < 0)
                        DD_CHILD_ERROR ("%s: internal gzip write error: %s", what, strerror (errno));
                    if ((n = dd_read (in, from, sizeof from)) < 0)
                        DD_CHILD_ERROR ("%s: internal gzip read error: %s", what, strerror (errno));
                    z.next_in = from;
                    z.avail_in = (unsigned) n;
                }
                return;
            }
            if (!magic)
                break;
            first = 0;
            inflateReset (&z);
            r = Z_OK;
        }
        int end = !z.avail_in;
        if (!end)
            r = inflate (&z, Z_NO_FLUSH);
        if (r == Z_DATA_ERROR || r == Z_NEED_DICT)
            DD_CHILD_ERROR ("%s: internal gzip read error: '<fd:4>: %s'", what, z.msg ? z.msg : "compressed data error");
        if (r == Z_MEM_ERROR)
            DD_CHILD_ERROR ("%s: internal gzip read error: '<fd:4>: out of memory'", what);
        if (!z.avail_out || end) {
            if (dd_write (out, to, sizeof to - z.avail_out) < 0)
                DD_CHILD_ERROR ("%s: internal gzip write error: %s", what, strerror (errno));
            z.next_out = to;
            z.avail_out = sizeof to;
        }
        if (end)
            DD_CHILD_ERROR ("%s: internal gzip read error: %s", what, zError (Z_BUF_ERROR));
    }
    if (dd_write (out, to, sizeof to - z.avail_out) < 0)
        DD_CHILD_ERROR ("%s: internal gzip write error: %s", what, strerror (errno));
    inflateEnd (&z);
}

/* The bytes of IN, which are packed as TYPE, to OUT. */
static void
dd_unpack (enum dd_type type, int in, int out, const char *what)
{
    static char buffer[65536];
    lzma_stream s = LZMA_STREAM_INIT;
    lzma_ret r;
    int n, code;

    switch (type) {
    case DD_GZIP:
        dd_gunzip (in, out, what);
        return;
    case DD_BZIP2: {
        BZFILE *b = BZ2_bzdopen (in, "r");
        if (!b)
            DD_CHILD_ERROR ("%s: error binding input to bzip2 stream", what);
        while ((n = BZ2_bzread (b, buffer, sizeof buffer)) > 0)
            if (dd_write (out, buffer, (size_t) n) < 0)
                DD_CHILD_ERROR ("%s: internal bzip2 write error: %s", what, strerror (errno));
        if (n < 0) {
            const char *text = BZ2_bzerror (b, &code);
            DD_CHILD_ERROR ("%s: internal bzip2 read error: '%s'", what, code == BZ_IO_ERROR ? strerror (errno) : text);
        }
        BZ2_bzclose (b);
        return;
    }
    case DD_XZ:
#if LZMA_VERSION >= UINT32_C (50040002)
        {
            lzma_mt mt = { .threads = dd_threads (), .memlimit_stop = UINT64_MAX,
                           .memlimit_threading = dd_half_memory () };
            r = lzma_stream_decoder_mt (&s, &mt);
        }
#else
        r = lzma_stream_decoder (&s, UINT64_MAX, 0);
#endif
        if (r != LZMA_OK)
            DD_CHILD_ERROR ("%s: lzma error: %s", what, dd_lzma_text (r));
        dd_lzma_run (&s, in, out, what);
        return;
    case DD_LZMA:
        if ((r = lzma_alone_decoder (&s, UINT64_MAX)) != LZMA_OK)
            DD_CHILD_ERROR ("%s: lzma error: %s", what, dd_lzma_text (r));
        dd_lzma_run (&s, in, out, what);
        return;
    case DD_ZSTD: {
        size_t from_size = ZSTD_DStreamInSize (), to_size = ZSTD_DStreamOutSize ();
        char *from = xmalloc (from_size), *to = xmalloc (to_size);
        ZSTD_DCtx *z = ZSTD_createDCtx ();
        if (!z)
            DD_CHILD_ERROR ("%s: zstd error: %s", what, strerror (ENOMEM));
        for (ssize_t got; (got = dd_read (in, from, from_size));) {
            if (got < 0)
                DD_CHILD_ERROR ("%s: zstd read error: %s", what, strerror (errno));
            ZSTD_inBuffer input = { from, (size_t) got, 0 };
            size_t left = 1;
            int full = 0;
            while (left && (input.pos < input.size || full)) {
                ZSTD_outBuffer output = { to, to_size, 0 };
                left = ZSTD_decompressStream (z, &output, &input);
                if (ZSTD_isError (left))
                    DD_CHILD_ERROR ("%s: zstd error: %s", what, ZSTD_getErrorName (left));
                if (dd_write (out, to, output.pos) < 0)
                    DD_CHILD_ERROR ("%s: zstd write error: %s", what, strerror (errno));
                full = output.pos == output.size;
            }
            if (!left)
                break;
        }
        return;
    }
    default:
        for (ssize_t got; (got = read (in, buffer, sizeof buffer));) {
            if (got < 0)
                DD_CHILD_ERROR ("%s: pass-through copy error: failed to read (%s)", what, strerror (errno));
            if (dd_write (out, buffer, (size_t) got) < 0)
                DD_CHILD_ERROR ("%s: pass-through copy error: failed to write (%s)", what, strerror (errno));
        }
    }
}

/* The bytes of IN to OUT, packed as P says. */
static void
dd_pack (const struct dd_packing *p, int in, int out, const char *what)
{
    static unsigned char buffer[65536], to[65536];

    switch (p->type) {
    case DD_GZIP: {
        static const int strategies[] = { Z_DEFAULT_STRATEGY, Z_DEFAULT_STRATEGY, Z_FILTERED, Z_HUFFMAN_ONLY,
                                          Z_RLE, Z_FIXED };
        z_stream z;
        int flush = Z_NO_FLUSH;
        memset (&z, 0, sizeof z);
        if (deflateInit2 (&z, p->level, Z_DEFLATED, MAX_WBITS + 16, 8, strategies[p->strategy]) != Z_OK)
            DD_CHILD_ERROR ("%s: error binding output to gzip stream", what);
        while (flush != Z_FINISH) {
            ssize_t n = dd_read (in, buffer, sizeof buffer);
            if (n < 0)
                DD_CHILD_ERROR ("%s: internal gzip read error: %s", what, strerror (errno));
            if (n < (ssize_t) sizeof buffer)
                flush = Z_FINISH;
            z.next_in = buffer;
            z.avail_in = (unsigned) n;
            do {
                z.next_out = to;
                z.avail_out = sizeof to;
                deflate (&z, flush);
                if (dd_write (out, to, sizeof to - z.avail_out) < 0)
                    DD_CHILD_ERROR ("%s: internal gzip write error: %s", what, strerror (errno));
            } while (!z.avail_out);
        }
        deflateEnd (&z);
        return;
    }
    case DD_XZ: {
        lzma_stream s = LZMA_STREAM_INIT;
        lzma_mt mt = { .threads = dd_threads (), .check = LZMA_CHECK_CRC64,
                       .preset = (uint32_t) p->level | (p->strategy == DD_EXTREME ? LZMA_PRESET_EXTREME : 0) };
        lzma_ret r;
        while (mt.threads > 1 && lzma_stream_encoder_mt_memusage (&mt) > dd_half_memory ())
            mt.threads--;
        if ((r = lzma_stream_encoder_mt (&s, &mt)) != LZMA_OK)
            DD_CHILD_ERROR ("%s: lzma error: %s", what, dd_lzma_text (r));
        dd_lzma_run (&s, in, out, what);
        return;
    }
    case DD_ZSTD: {
        size_t from_size = ZSTD_CStreamInSize (), to_size = ZSTD_CStreamOutSize (), left;
        char *from = xmalloc (from_size), *packed = xmalloc (to_size);
        ZSTD_CCtx *z = ZSTD_createCCtx ();
        if (!z)
            DD_CHILD_ERROR ("%s: zstd error: %s", what, strerror (ENOMEM));
        ZSTD_CCtx_setParameter (z, ZSTD_c_compressionLevel, p->level);
        ZSTD_CCtx_setParameter (z, ZSTD_c_checksumFlag, 1);
        if (dd_threads () > 1)
            ZSTD_CCtx_setParameter (z, ZSTD_c_nbWorkers, (int) dd_threads ());
        for (int last = 0; !last;) {
            ssize_t n = dd_read (in, from, from_size);
            if (n < 0)
                DD_CHILD_ERROR ("%s: zstd read error: %s", what, strerror (errno));
            last = n < (ssize_t) from_size;
            ZSTD_inBuffer input = { from, (size_t) n, 0 };
            do {
                ZSTD_outBuffer output = { packed, to_size, 0 };
                left = ZSTD_compressStream2 (z, &output, &input, last ? ZSTD_e_end : ZSTD_e_continue);
                if (ZSTD_isError (left))
                    DD_CHILD_ERROR ("%s: zstd error: %s", what, ZSTD_getErrorName (left));
                if (dd_write (out, packed, output.pos) < 0)
                    DD_CHILD_ERROR ("%s: zstd write error: %s", what, strerror (errno));
            } while (last ? left : input.pos < input.size);
        }
        return;
    }
    default:
        for (ssize_t n; (n = read (in, buffer, sizeof buffer));)
            if (n < 0 || dd_write (out, buffer, (size_t) n) < 0)
                DD_CHILD_ERROR ("%s: pass-through copy error: failed to %s (%s)", what,
                                n < 0 ? "read" : "write", strerror (errno));
    }
}

/* ---- reading a package ---- */

/* What dd_member finds. */
struct dd_deb {
    const char *path;
    int fd;
    int old;                            /* the format before ar was used */
    char version[80];
    long long size;                     /* of the file */
    long long control_size, member_size, main_size;
    enum dd_type type;                  /* how the wanted member is packed */
};

/* Read SIZE bytes, which are WHAT; the file must not end before. */
static void
dd_need (struct dd_deb *d, void *buffer, size_t size, const char *what)
{
    ssize_t n = dd_read (d->fd, buffer, size);
    if (n < 0)
        dp_error ("error reading %s from file %s: %s", what, d->path, strerror (errno));
    if ((size_t) n < size)
        dp_error ("unexpected end of file in %s in %s", what, d->path);
}

/* Go on by N bytes. */
static void
dd_skip (struct dd_deb *d, long long n, const char *what)
{
    static char buffer[65536];
    struct stat st;

    if (n <= 0)
        return;
    if (!fstat (d->fd, &st) && S_ISREG (st.st_mode)) {
        off_t at = lseek (d->fd, 0, SEEK_CUR);
        if (at >= 0 && lseek (d->fd, n, SEEK_CUR) >= 0)
            return;
    }
    while (n) {
        size_t part = n < (long long) sizeof buffer ? (size_t) n : sizeof buffer;
        ssize_t k = read (d->fd, buffer, part);
        if (k < 0 && errno == EINTR)
            continue;
        if (k < 0)
            dp_error ("cannot skip %s from '%s': %s", what, d->path, strerror (errno));
        if (!k)
            dp_error ("cannot skip %s from '%s': unexpected end of file or stream", what, d->path);
        n -= k;
    }
}

/* A version MAJOR.MINOR at S, up to a newline; NULL, or what is wrong. */
static const char *
dd_format_version (const char *s, long *major, long *minor)
{
    char *end;
    if (!isdigit ((unsigned char) *s))
        return "format version with empty major component";
    errno = 0;
    *major = strtol (s, &end, 10);
    if (errno || *major > INT_MAX)
        return "format version with too big major component";
    if (*end != '.')
        return "format version has no dot";
    s = end + 1;
    if (!isdigit ((unsigned char) *s))
        return "format version with empty minor component";
    *minor = strtol (s, &end, 10);
    if (errno || *minor > INT_MAX)
        return "format version with too big minor component";
    if (*end && *end != '\n')
        return "format version followed by junk";
    return NULL;
}

/* Read a line into LINE, DD_LINE bytes, the first FIRST bytes at once; what
   comes after a newline in them is lost, as dpkg-deb does it. The line may
   be cut. 0 if the file ends before the line does, -1 for an error. */
static int
dd_line (struct dd_deb *d, char *line, size_t first)
{
    size_t n = 0;
    memset (line, 0, DD_LINE);
    while (n < DD_LINE - 1) {
        ssize_t k = dd_read (d->fd, line + n, first);
        if (k <= 0)
            return (int) k;
        char *newline = memchr (line + n, '\n', (size_t) k);
        if (newline) {
            newline[1] = '\0';
            return 1;
        }
        n += (size_t) k;
        first = 1;
    }
    return 1;
}

/* How the member NAME is packed if it begins with BASE, or -1. */
static int
dd_member_type (const struct dd_deb *d, const char *name, const char *base)
{
    size_t n = strlen (base);
    if (strncmp (name, base, n))
        return -1;
    for (int i = 0; i < DD_TYPES; i++)
        if (!strcmp (name + n, dd_kinds[i].suffix) && !(i >= DD_BZIP2 && *base == 'c'))
            return i;
    dp_error ("archive '%s' uses unknown compression for member '%.16s', giving up", d->path, name);
}

/* Open the package PATH and go to its control member or, with DATA, to the
   one with the files. */
static void
dd_member (struct dd_deb *d, const char *path, int data)
{
    char head[DD_HEAD + 1] = "", line[DD_LINE];
    struct stat st;

    memset (d, 0, sizeof *d);
    d->path = path;
    d->fd = strcmp (path, "-") ? open (path, O_RDONLY | O_CLOEXEC) : dup (0);
    if (d->fd < 0)
        dp_error ("failed to read archive '%.255s': %s", path, strerror (errno));
    if (d->fd < 3)
        d->fd = fcntl (d->fd, F_DUPFD, 3);
    if (fstat (d->fd, &st))
        dp_error ("failed to fstat archive: %s", strerror (errno));
    d->size = st.st_size;

    char text[DD_LINE];
    int n = dd_line (d, text, 8);
    if (n < 0)
        dp_error ("error reading %s from file %s: %s", "archive magic version number", path, strerror (errno));
    if (!n)
        dp_error ("unexpected end of file in %s in %s", "archive magic version number", path);

    if (!strncmp (text, "0.93", 4)) {
        /* the old format: the version, the size of the control member and
           the two members */
        char *end;
        long major, minor;
        if (!strchr (text, '\n'))
            dp_error ("archive has no newlines in header");
        const char *why = dd_format_version (text, &major, &minor);
        if (why)
            dp_error ("archive has invalid format version: %s", why);
        if (!(n = dd_line (d, line, 1)))
            dp_error ("unexpected end of file in %s in %s", "archive control member size", path);
        if (n < 0)
            dp_error ("error reading %s from file %s: %s", "archive control member size", path, strerror (errno));
        d->control_size = strtoll (line, &end, 10);
        if (end == line || *end != '\n')
            dp_error ("archive has malformed control member size '%s'", line);
        snprintf (d->version, sizeof d->version, "%.*s", (int) strcspn (text, "\n"), text);
        d->old = 1;
        d->type = DD_GZIP;
        d->member_size = d->control_size;
        d->main_size = (long long) ((unsigned long long) d->size - (unsigned long long) d->control_size
                                    - strlen (line) - strlen (text));
        if (data) {
            dd_skip (d, d->control_size, "archive member");
            d->member_size = d->main_size;
        }
        return;
    }
    if (strcmp (text, DD_AR)) {
        if (!strncmp (text, DD_AR, 7))
            dp_notice ("file looks like it might be an archive which has been\n"
                       " corrupted by being downloaded in ASCII mode");
        dp_error ("'%.255s' is not a Debian format archive", path);
    }

    for (int seen = 0, control = 0;;) {
        dd_need (d, head, DD_HEAD, "archive member header");
        if (head[58] != '`' || head[59] != '\n')
            dp_error ("file '%.250s' is corrupt - bad archive header magic", path);
        char name[17];
        memcpy (name, head, 16);
        size_t length = 16;
        while (length && name[length - 1] == ' ')
            length--;
        if (length && name[length - 1] == '/')
            length--;
        name[length] = '\0';
        long long size = 0;
        for (int i = 48, digits = 0; i < 58 && !(digits && head[i] == ' '); i++) {
            if (head[i] == ' ')
                continue;
            digits = 1;
            if (!isdigit ((unsigned char) head[i]))
                dp_error ("invalid character '%c' in archive '%.250s' member '%.16s' size", head[i], path, name);
            size = size * 10 + head[i] - '0';
        }

        if (!seen) {
            if (strcmp (name, "debian-binary"))
                dp_error ("file '%.250s' is not a Debian binary archive (try dpkg-split?)", path);
            /* the size is not to be believed: take what is there */
            struct dp_buffer text = { NULL, 0, 0 };
            char part[4096];
            for (long long left = size + (size & 1); left > 0;) {
                size_t k = left < (long long) sizeof part ? (size_t) left : sizeof part;
                dd_need (d, part, k, "archive information header member");
                left -= (long long) k;
                if (!left && size & 1)
                    k--;                /* the last byte only fills up */
                if (text.size < 65536)
                    dp_add (&text, part, k);
            }
            dp_add (&text, "", 1);
            char *newline = strchr (text.text, '\n');
            if (!newline)
                dp_error ("archive has no newlines in header");
            long major = 0, minor = 0;
            const char *why = dd_format_version (text.text, &major, &minor);
            if (why)
                dp_error ("archive has invalid format version: %s", why);
            if (major != 2)
                dp_error ("archive is format version %ld.%ld; get a newer dpkg-deb", major, minor);
            snprintf (d->version, sizeof d->version, "%ld.%ld", major, minor);
            seen = 1;
            continue;
        }
        if (*name == '_') {
            dd_skip (d, size + (size & 1), "archive member");
            continue;
        }
        if (!control) {
            int type = dd_member_type (d, name, "control.tar");
            if (type < 0)
                dp_error ("archive '%.250s' has premature member '%.16s' before '%s', giving up",
                          path, name, "control.tar");
            d->control_size = d->member_size = size;
            d->type = (enum dd_type) type;
            control = 1;
            if (!data)
                return;
            dd_skip (d, size + (size & 1), "archive member");
            continue;
        }
        if (!strncmp (name, "control.tar", 11))
            dp_error ("archive '%.250s' contains two control members, giving up", path);
        int type = dd_member_type (d, name, "data.tar");
        if (type < 0)
            dp_error ("archive '%.250s' has premature member '%.16s' before '%s', giving up", path, name, "data.tar");
        d->type = (enum dd_type) type;
        d->member_size = size;
        return;
    }
}

/* The processes that hand on a member. */
struct dd_flow { pid_t copy, unpack; int fd; };

/* Start to unpack the member that D is at. With TO of -1, FLOW->fd is where
   it can be read, else it goes to the descriptor TO. */
static struct dd_flow
dd_start (struct dd_deb *d, int data, int to)
{
    struct dd_flow f;
    int raw[2], plain[2] = { -1, to };

    dd_pipe (raw);
    if (!(f.copy = dd_fork ())) {
        static char buffer[65536];
        close (raw[0]);
        signal (SIGPIPE, dd.pipe_ignored ? SIG_IGN : SIG_DFL);
        for (long long left = d->member_size; left;) {
            size_t part = left > 0 && left < (long long) sizeof buffer ? (size_t) left : sizeof buffer;
            ssize_t n = read (d->fd, buffer, part);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0)
                DD_CHILD_ERROR ("cannot copy archive member from '%.255s' to decompressor pipe: failed to read (%s)",
                                d->path, strerror (errno));
            if (!n && left > 0)
                DD_CHILD_ERROR ("cannot copy archive member from '%.255s' to decompressor pipe: "
                                "unexpected end of file or stream", d->path);
            if (!n)
                break;
            if (dd_write (raw[1], buffer, (size_t) n) < 0)
                DD_CHILD_ERROR ("cannot copy archive member from '%.255s' to decompressor pipe: failed to write (%s)",
                                d->path, strerror (errno));
            if (left > 0)
                left -= n;
        }
        _exit (0);
    }
    close (raw[1]);
    if (to < 0)
        dd_pipe (plain);
    if (!(f.unpack = dd_fork ())) {
        if (to < 0)
            close (plain[0]);
        close (d->fd);
        signal (SIGPIPE, dd.pipe_ignored ? SIG_IGN : SIG_DFL);
        dd_unpack (d->type, raw[0], plain[1],
                   dp_text ("decompressing archive '%s' (size=%lld) member '%s'", d->path, d->size,
                            data ? "data.tar" : "control.tar"));
        _exit (0);
    }
    close (raw[0]);
    if (to < 0)
        close (plain[1]);
    close (d->fd);
    f.fd = plain[0];
    return f;
}

static void
dd_finish (struct dd_flow *f)
{
    dd_wait (f->unpack, "<decompress>", 1);
    dd_wait (f->copy, "paste", 0);
}

enum { DD_LIST = 1, DD_EXTRACT = 2, DD_PERMISSIONS = 4, DD_NEW_TIMES = 8, DD_RAW = 16 };

/* Let tar take the member of D: list it, or unpack it in FOLDER. */
static void
dd_untar (struct dd_deb *d, int data, int how, const char *folder)
{
    struct dd_flow f = dd_start (d, data, -1);
    pid_t tar = dd_fork ();

    if (!tar) {
        char *argv[10], options[8] = "-", *o = options + 1;
        int n = 0;
        dd_move (f.fd, 0);
        if (folder) {
            if (mkdir (folder, 0777) && (errno != EEXIST || how & DD_RAW)) {
                if (errno == EEXIST)
                    DD_CHILD_ERROR ("unexpected pre-existing pathname %s: %s", folder, strerror (errno));
                DD_CHILD_ERROR ("failed to create directory: %s", strerror (errno));
            }
            if (chdir (folder))
                DD_CHILD_ERROR ("failed to chdir to directory: %s", strerror (errno));
        }
        *o++ = how & DD_EXTRACT ? 'x' : 't';
        if (how & DD_LIST)
            *o++ = 'v';
        *o = '\0';
        argv[n++] = "tar";
        argv[n++] = options;
        if (how & DD_PERMISSIONS)
            argv[n++] = "-p";
        if (how & DD_NEW_TIMES)
            argv[n++] = "-m";
        argv[n++] = "-f";
        argv[n++] = "-";
        argv[n++] = "--warning=no-timestamp";
        argv[n] = NULL;
        dd_tar (argv);
    }
    close (f.fd);
    dd_wait (tar, "tar", 0);
    dd_finish (&f);
}

/* Unpack the control files of the package PATH in a new folder, dd.temp. */
static struct dd_deb
dd_control_folder (const char *path, int info)
{
    struct dd_deb d;
    const char *base = bos_exported ("TMPDIR");
    char *name = dp_text ("%s/dpkg-deb.XXXXXX", base ? base : "/tmp");

    if (!mkdtemp (name))
        dp_error ("unable to create temporary directory: %s", strerror (errno));
    chmod (name, 0755);
    dd.main = getpid ();
    dd.temp = name;
    dp_at_end = dd_clean;
    if (!dd.pipe_ignored)
        signal (SIGPIPE, dd_broken_pipe);
    dd_member (&d, path, 0);
    if (info && d.old)
        printf (" old Debian package, version %s.\n size %lld bytes: control archive=%lld, main archive=%lld.\n",
                d.version, d.size, d.control_size, d.main_size);
    else if (info)
        printf (" new Debian package, version %s.\n size %lld bytes: control archive=%lld bytes.\n",
                d.version, d.size, d.control_size);
    dd_untar (&d, 0, DD_EXTRACT | DD_NEW_TIMES, dd.temp);
    return d;
}

/* ---- the actions that read ---- */

static int
dd_one_deb (char **args, const char *option)
{
    if (!args[0] || args[1])
        dp_usage ("--%s takes exactly one argument", option);
    struct dd_deb d;
    dd_member (&d, args[0], 1);
    dd_untar (&d, 1, DD_LIST, NULL);
    return 0;
}

static int
dd_extract (char **args, const char *option)
{
    struct dd_deb d;
    int control = *option == 'c', raw = *option == 'r';
    const char *folder = args[0] ? args[1] : NULL;

    if (!args[0])
        dp_usage (control ? "--%s needs a .deb filename argument" : "--%s needs .deb filename and directory arguments",
                  option);
    if (!folder && control)
        folder = "DEBIAN";
    else if (!folder)
        dp_usage ("--%s needs a target directory.\nPerhaps you should be using dpkg --install ?", option);
    else if (args[2])
        dp_usage ("--%s takes at most two arguments (.deb and directory)", option);
    if (raw && !strcmp (args[0], "-"))
        dp_usage ("--%s does not support (yet) reading the .deb from standard input", option);
    if (!control) {
        dd_member (&d, args[0], 1);
        dd_untar (&d, 1, DD_EXTRACT | DD_PERMISSIONS | (dd.verbose || *option == 'v' ? DD_LIST : 0), folder);
    }
    if (control || raw) {
        dd_member (&d, args[0], 0);
        dd_untar (&d, 0, DD_EXTRACT | (raw ? DD_RAW : 0), raw ? dp_text ("%s/DEBIAN", folder) : folder);
    }
    return 0;
}

static int
dd_tarfile (char **args, const char *option)
{
    struct dd_deb d;
    if (!args[0])
        dp_usage ("--%s needs a .deb filename argument", option);
    if (args[1])
        dp_usage ("--%s takes only one argument (.deb filename)", option);
    int data = *option == 'f';
    dd_member (&d, args[0], data);
    struct dd_flow f = dd_start (&d, data, 1);
    dd_finish (&f);
    return 0;
}

/* Copy the control file NAME of the package PATH to standard output. */
static int
dd_show_file (const char *path, const char *name)
{
    char buffer[8192];
    const char *file = dp_text ("%s/%s", dd.temp, name);
    int fd = open (file, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0 && errno == ENOENT)
        return 0;
    if (fd < 0)
        dp_error ("open component '%.255s' (in '%.255s') failed in an unexpected way: %s", name, path,
                  strerror (errno));
    fflush (stdout);
    while ((n = read (fd, buffer, sizeof buffer)) > 0)
        if (dd_write (1, buffer, (size_t) n) < 0)
            dp_error ("cannot extract control file '%s' from '%s': failed to write (%s)", file, path, strerror (errno));
    if (n < 0)
        dp_error ("cannot extract control file '%s' from '%s': failed to read (%s)", file, path, strerror (errno));
    close (fd);
    return 1;
}

static void
dd_show_files (const char *path, char **names)
{
    int missing = 0;
    for (; *names; names++)
        if (!dd_show_file (path, *names)) {
            dp_notice ("'%.255s' contains no control component '%.255s'", path, *names);
            missing++;
        }
    if (missing)
        dp_error (missing == 1 ? "%d requested control component is missing"
                  : "%d requested control components are missing", missing);
}

/* One line about the control file NAME: size, lines, and what runs it. */
static void
dd_describe (const char *path, const char *name)
{
    const char *file = dp_text ("%s/%s", dd.temp, name);
    char run[PATH_MAX] = "";
    struct stat st;
    size_t n = 0;
    long lines = 0;
    int c;

    if (stat (file, &st))
        dp_error ("cannot get file '%.255s' metadata: %s", file, strerror (errno));
    if (!S_ISREG (st.st_mode)) {
        printf ("     not a plain file          %.255s\n", name);
        return;
    }
    FILE *in = fopen (file, "re");
    if (!in)
        dp_error ("cannot open file '%.255s' (in '%.255s'): %s", name, path, strerror (errno));
    if (getc (in) == '#') {
        if (getc (in) == '!') {
            while ((c = getc (in)) == ' ')
                ;
            strcpy (run, "#!");
            for (n = 2; n < sizeof run - 1 && c != EOF && !isspace (c); c = getc (in))
                run[n++] = (char) c;
            run[n] = '\0';
            lines = c == '\n';
        }
    }                                   /* a newline before here is not counted */
    while ((c = getc (in)) != EOF)
        lines += c == '\n';
    if (ferror (in))
        dp_error ("cannot read file '%.255s' (in '%.255s'): %s", name, path, strerror (errno));
    fclose (in);
    printf (*run ? " %7lld bytes, %5ld lines   %c  %-20.127s %.127s\n" : " %7lld bytes, %5ld lines   %c  %.127s\n",
            (long long) st.st_size, lines, st.st_mode & 0111 ? '*' : ' ', name, run);
}

static int
dd_cmp_names (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

static int
dd_info (char **args, const char *option)
{
    if (!args[0])
        dp_usage ("--%s needs a .deb filename argument", option);
    dd_control_folder (args[0], !args[1]);
    if (args[1]) {
        dd_show_files (args[0], args + 1);
        return 0;
    }
    DIR *folder = opendir (dd.temp);
    char **names = NULL;
    size_t n = 0;
    if (!folder)
        dp_error ("cannot scan directory '%.255s': %s", dd.temp, strerror (errno));
    for (struct dirent *e; (e = readdir (folder));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, "..")) {
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n++] = savestring (e->d_name);
        }
    closedir (folder);
    if (n)
        qsort (names, n, sizeof *names, dd_cmp_names);
    for (size_t i = 0; i < n; i++) {
        dd_describe (args[0], names[i]);
        fflush (stdout);
    }

    FILE *in = fopen (dp_text ("%s/control", dd.temp), "re");
    if (!in && errno != ENOENT)
        dp_error ("cannot open file '%.255s' (in '%.255s'): %s", "control", args[0], strerror (errno));
    if (!in) {
        fflush (stdout);
        dp_warning ("no 'control' file in control archive!");
        return 0;
    }
    int last = '\n', c;
    while ((c = getc (in)) != EOF) {
        if (last == '\n')
            putchar (' ');
        putchar (last = c);
    }
    if (ferror (in))
        dp_error ("cannot read file '%.255s' (in '%.255s'): %s", "control", args[0], strerror (errno));
    fclose (in);
    if (last != '\n')
        putchar ('\n');
    return 0;
}

static int
dd_field (char **args, const char *option)
{
    static char *const control[] = { "control", NULL };

    if (!args[0])
        dp_usage ("--%s needs a .deb filename argument", option);
    dd_control_folder (args[0], 0);
    if (!args[1]) {
        dd_show_files (args[0], (char **) control);
        return 0;
    }
    struct dp_pkg *p = dp_read_control (dp_text ("%s/control", dd.temp));
    for (char **a = args + 1; *a; a++) {
        const char *name = *a, *value = NULL;
        for (int i = 0; i < DF_KNOWN; i++)
            if (!strcasecmp (name, dp_known[i].name)) {
                name = dp_known[i].name;
                value = i == DF_PACKAGE ? p->set->name : i == DF_STATUS ? NULL : p->value[i];
                if (!value && !args[2] && (i == DF_ESSENTIAL || i == DF_PROTECTED || i == DF_MULTI))
                    value = "no";
            }
        for (struct dp_extra *e = p->extra; e && !value; e = e->next)
            if (!strcasecmp (name, e->name)) {
                name = e->name;
                value = e->value;
            }
        if ((!value || !*value) && args[2])
            continue;
        if (args[2])
            printf ("%s: ", name);
        printf ("%s\n", value ? value : "");
    }
    return 0;
}

static int
dd_show (char **args, const char *option)
{
    const char *why = "";
    if (!args[0])
        dp_usage ("--%s needs a .deb filename argument", option);
    struct dp_format *f = dp_parse_format (dd.format ? dd.format : "${Package}\\t${Version}\\n", &why);
    if (!f)
        dp_error ("error in show format: %s", why);
    dd_control_folder (args[0], 0);
    dp_show (NULL, dp_read_control (dp_text ("%s/control", dd.temp)), f, stdout);
    fflush (stdout);
    clearerr (stdout);                  /* dpkg-deb does not look */
    return 0;
}

/* ---- making a package ---- */

static int dd_warnings;

#define DD_WARNING(...) do { dp_warning (__VA_ARGS__); dd_warnings++; } while (0)

/* The conffiles of the package in ROOT. */
static void
dd_check_conffiles (const char *root)
{
    const char *path = dp_text ("%s/DEBIAN/conffiles", root);
    FILE *in = fopen (path, "re");
    char *line = NULL, **seen = NULL;
    size_t space = 0, n = 0;
    ssize_t length;

    if (!in && errno == ENOENT)
        return;
    if (!in)
        dp_error ("error opening conffiles file: %s", strerror (errno));
    while ((length = getline (&line, &space, in)) > 0) {
        char *name = line;
        int remove = 0;
        struct stat st;
        if (length > DD_CONFFILE_MOST)
            name[length = DD_CONFFILE_MOST] = '\0';
        if (name[length - 1] != '\n')
            dp_error ("conffile name '%s' is too long, or missing final newline", name);
        name[length - 1] = '\0';
        if (isspace ((unsigned char) *name)) {
            name += strspn (name, " \t\n\r\f\v");
            if (!*name)
                dp_error ("empty and whitespace-only lines are not allowed in conffiles");
            dp_error ("line with conffile filename '%s' has leading white spaces", name);
        }
        const char *flag = NULL;
        if (*name != '/' && strchr (name, ' ')) {
            flag = name;
            name = strchr (name, ' ');
            *name++ = '\0';
            if (!*name)
                dp_error ("conffile name missing after flag '%s'", flag);
        }
        if (*name != '/')
            dp_error ("conffile name '%s' is not an absolute pathname", name);
        if (flag && strcmp (flag, "remove-on-upgrade"))
            dp_error ("unknown flag '%s' for conffile '%s'", flag, name);
        remove = flag != NULL;
        const char *file = dp_text ("%s%s", root, name);
        if (lstat (file, &st)) {
            if (errno != ENOENT)
                dp_error ("conffile '%.250s' is not stattable: %s", name, strerror (errno));
            size_t k = strlen (name);
            if (!remove && isspace ((unsigned char) name[k - 1]))
                DD_WARNING ("conffile filename '%s' contains trailing white spaces", name);
            if (!remove)
                dp_error ("conffile '%.250s' does not appear in package", name);
        } else if (remove)
            dp_error ("conffile '%s' is present but is requested to be removed", name);
        else if (!S_ISREG (st.st_mode))
            DD_WARNING ("conffile '%s' is not a plain file", name);
        for (size_t i = 0; i < n; i++)
            if (!strcmp (seen[i], name)) {
                DD_WARNING ("conffile name '%s' is duplicated", name);
                break;
            }
        seen = xrealloc (seen, (n + 1) * sizeof *seen);
        seen[n++] = savestring (name);
    }
    if (ferror (in))
        dp_error ("error reading conffiles file: %s", strerror (errno));
    fclose (in);
    free (line);
}

/* What the control file in ROOT says, once the control files are right. */
static struct dp_pkg *
dd_check (const char *root)
{
    static const char *const scripts[] = { "preinst", "postinst", "prerm", "postrm", "config", NULL };
    const char *path = dp_text ("%s/DEBIAN/control", root);
    struct dp_pkg *p = dp_read_control (path);
    struct stat st;

    dd_warnings = dp_warnings;
    if (p->set->name[strspn (p->set->name, "abcdefghijklmnopqrstuvwxyz0123456789-+.")])
        dp_error ("package name has characters that aren't lowercase alphanums or '-+.'");
    if (!*dp_arch (p))
        dp_error ("package architecture is missing or empty");
    if (p->value[DF_PRIORITY]) {
        int known = 0;
        for (int i = 0; i < 6; i++)
            known |= !strcmp (p->value[DF_PRIORITY], dp_priorities[i]);
        if (!known)
            DD_WARNING ("'%s' contains user-defined Priority value '%s'", path, p->value[DF_PRIORITY]);
    }

    const char *control = dp_text ("%s/DEBIAN", root);
    if (stat (control, &st))
        dp_error ("unable to stat control directory: %s", strerror (errno));
    if (!S_ISDIR (st.st_mode))
        dp_error ("control directory is not a directory");
    if ((st.st_mode & 07757) != 0755)
        dp_error ("control directory has bad permissions %03lo (must be >=0755 and <=0775)",
                  (unsigned long) (st.st_mode & 07777));
    for (int i = 0; scripts[i]; i++) {
        if (lstat (dp_text ("%s/%s", control, scripts[i]), &st)) {
            if (errno != ENOENT)
                dp_error ("maintainer script '%.50s' is not stattable: %s", scripts[i], strerror (errno));
            continue;
        }
        if (S_ISLNK (st.st_mode))
            continue;
        if (!S_ISREG (st.st_mode))
            dp_error ("maintainer script '%.50s' is not a plain file or symlink", scripts[i]);
        if ((st.st_mode & 07557) != 0555)
            dp_error ("maintainer script '%.50s' has bad permissions %03lo (must be >=0555 and <=0775)", scripts[i],
                      (unsigned long) (st.st_mode & 07777));
    }

    if (lstat (root, &st))
        dp_error ("cannot stat pathname '%s': %s", root, strerror (errno));
    if (!S_ISDIR (st.st_mode))
        dp_error ("root pathname %s is not a directory", root);
    if (!dd.root_owner && (st.st_uid || st.st_gid)) {
        DD_WARNING ("root directory %s has unusual owner or group %u:%u", root, st.st_uid, st.st_gid);
        dp_say ("hint", "you might need to pass --root-owner-group, see "
                   "<https://wiki.debian.org/Teams/Dpkg/RootlessBuilds> for further details");
    }
    dd_check_conffiles (root);
    if (dd_warnings)
        dp_warning (dd_warnings == 1 ? "ignoring %d warning about the control file(s)"
                    : "ignoring %d warnings about the control file(s)", dd_warnings);
    return p;
}

/* Names for tar, each with a zero byte: B the files, LINKS the symbolic
   links, which come last so that nothing is unpacked through them. */
struct dd_names { struct dp_buffer files, links; int links_apart; };

static void
dd_walk (const char *root, const char *name, struct dd_names *to)
{
    const char *path = dp_text ("%s%s%s", root, *name ? "/" : "", name);
    struct stat st;
    char **names = NULL;
    size_t n = 0;

    if (lstat (path, &st))
        dp_error ("cannot stat pathname '%s': %s", path, strerror (errno));
    if (!*name && !S_ISDIR (st.st_mode))
        dp_error ("treewalk root %s is not a directory", path);
    if (*name) {
        const char *member = dp_text ("./%s", name);
        if (strchr (member, '\n'))
            dp_error ("newline not allowed in pathname '%s'", member);
        dp_add (to->links_apart && S_ISLNK (st.st_mode) ? &to->links : &to->files, member, strlen (member) + 1);
    } else
        dp_add (&to->files, to->links_apart ? "./" : ".", to->links_apart ? 3 : 2);
    if (!S_ISDIR (st.st_mode))
        return;
    DIR *folder = opendir (path);
    if (!folder)
        dp_error ("cannot open directory '%s': %s", path, strerror (errno));
    for (struct dirent *e; (e = readdir (folder));)
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, "..")
            && !(to->links_apart && !*name && !strncmp (e->d_name, "DEBIAN", 6))) {   /* so dpkg-deb does it */
            names = xrealloc (names, (n + 1) * sizeof *names);
            names[n++] = savestring (e->d_name);
        }
    closedir (folder);
    if (n)
        qsort (names, n, sizeof *names, dd_cmp_names);
    for (size_t i = 0; i < n; i++) {
        dd_walk (root, *name ? dp_text ("%s/%s", name, names[i]) : names[i], to);
        free (names[i]);
    }
    free (names);
    free ((char *) path);
}

/* A new file without a name for the member WHAT. */
static int
dd_temp_file (const char *what)
{
    const char *base = bos_exported ("TMPDIR");
    char *name = dp_text ("%s/dpkg-deb.XXXXXX", base ? base : "/tmp");
    int fd = mkostemp (name, O_CLOEXEC);
    if (fd < 0)
        dp_error ("failed to make temporary file (%s): %s", what, strerror (errno));
    if (unlink (name))
        dp_error ("failed to unlink temporary file (%s), %s: %s", what, name, strerror (errno));
    free (name);
    return fd;
}

/* The files below FOLDER, packed as P says, to the descriptor OUT. */
static void
dd_archive (const char *folder, int data, const struct dd_packing *p, int out)
{
    struct dd_names names = { .links_apart = data };
    int flow[2], list = memfd_create ("names", MFD_CLOEXEC);

    dd_walk (folder, "", &names);
    if (list < 0 || dd_write (list, names.files.text, names.files.size) < 0
        || dd_write (list, names.links.text, names.links.size) < 0 || lseek (list, 0, SEEK_SET) < 0)
        dp_error ("failed to write filename to tar pipe (%s): %s", data ? "data member" : "control member",
                  strerror (errno));
    dd_pipe (flow);
    pid_t tar = dd_fork ();
    if (!tar) {
        char *argv[24];
        int n = 0;
        close (flow[0]);
        dd_move (list, 0);
        dd_move (flow[1], 1);
        if (chdir (folder))
            DD_CHILD_ERROR ("failed to chdir to '%.255s': %s", folder, strerror (errno));
        argv[n++] = "tar";
        argv[n++] = "-cf";
        argv[n++] = "-";
        argv[n++] = "--format=gnu";
        argv[n++] = "--mtime";
        argv[n++] = dp_text ("@%lld", dd.epoch);
        argv[n++] = "--clamp-mtime";
        if (!data) {
            argv[n++] = "--mode";
            argv[n++] = "u+rw,go=rX";
        }
        if (!data || dd.root_owner) {
            argv[n++] = "--owner";
            argv[n++] = "root:0";
            argv[n++] = "--group";
            argv[n++] = "root:0";
        }
        argv[n++] = "--null";
        argv[n++] = "--no-unquote";
        argv[n++] = "--no-recursion";
        argv[n++] = "-T";
        argv[n++] = "-";
        argv[n] = NULL;
        dd_tar (argv);
    }
    close (list);
    close (flow[1]);
    pid_t pack = dd_fork ();
    if (!pack) {
        dd_pack (p, flow[0], out, data ? "compressing data member" : "compressing control member");
        _exit (0);
    }
    close (flow[0]);
    free (names.files.text);
    free (names.links.text);
    dd_wait (pack, "<compress>", 0);
    dd_wait (tar, "tar -cf", 0);
}

/* The member NAME with SIZE bytes, from the start of IN if there is no
   TEXT, to the archive OUT of the name PATH. */
static void
dd_put_member (int out, const char *path, const char *name, const char *text, int in)
{
    struct stat st = { .st_size = text ? (off_t) strlen (text) : 0 };
    char buffer[65536];

    if (!text && fstat (in, &st))
        dp_error ("failed to fstat ar member file (%s): %s", name, strerror (errno));
    int n = snprintf (buffer, sizeof buffer, "%-16s%-12lld0     0     100644  %-10lld`\n", name, dd.epoch,
                      (long long) st.st_size);
    if (n != DD_HEAD)
        dp_error ("generated corrupt ar header for '%s'", path);
    if (dd_write (out, buffer, DD_HEAD) < 0 || (text && dd_write (out, text, strlen (text)) < 0))
        dp_error ("unable to write file '%s': %s", path, strerror (errno));
    if (!text) {
        if (lseek (in, 0, SEEK_SET))
            dp_error ("failed to rewind temporary file (%s): %s", name, strerror (errno));
        for (ssize_t k; (k = dd_read (in, buffer, sizeof buffer));)
            if (k < 0 || dd_write (out, buffer, (size_t) k) < 0)
                dp_error ("cannot append ar member file (%s) to '%s': failed to %s (%s)", name, path,
                          k < 0 ? "read" : "write", strerror (errno));
    }
    if (st.st_size & 1 && dd_write (out, "\n", 1) < 0)
        dp_error ("unable to write file '%s': %s", path, strerror (errno));
}

/* The path of the package that is made of ROOT: TARGET, or a name of its
   own in it, or next to ROOT. */
static const char *
dd_target (const char *root, const char *target, const struct dp_pkg *p)
{
    struct stat st;

    if (!target) {
        /* one "/" or "/." after the other goes from the end */
        size_t n = strlen (root);
        while (n > 1 && (root[n - 1] == '/' || (root[n - 1] == '.' && root[n - 2] == '/')))
            n--;
        return dp_text ("%.*s.deb", (int) n, root);
    }
    if (!stat (target, &st)) {
        if (!S_ISDIR (st.st_mode))
            return target;
        if (!p)
            dp_error ("target is directory - cannot skip control file check");
        struct dp_version v = p->version;
        v.epoch = 0;
        return dp_text ("%s/%s_%s_%s.deb", target, p->set->name, dp_version_text (&v), dp_arch (p));
    }
    if (errno != ENOENT)
        dp_error ("unable to check for existence of archive '%.250s': %s", target, strerror (errno));
    return target;
}

static int
dd_build (char **args, const char *option)
{
    struct dp_pkg *p = NULL;
    const char *root = args[0], *path, *epoch = bos_exported ("SOURCE_DATE_EPOCH");
    char *end;

    if (!root)
        dp_usage ("--%s needs a <directory> argument", option);
    if (args[1] && args[2])
        dp_usage ("--%s takes at most two arguments", option);
    if (!dd.no_check)
        p = dd_check (root);
    path = dd_target (root, args[1], p);
    if (p)
        dp_tell ("building package '%s' in '%s'.", p->set->name, path);
    else {
        dp_warning ("not checking contents of control area");
        dp_tell ("building an unknown package in '%s'.", path);
    }
    if (fflush (stdout))
        dp_error ("error writing to '%s': %s", "<standard output>", strerror (errno));

    dd.epoch = time (NULL);
    if (epoch && *epoch) {
        errno = 0;
        dd.epoch = strtoll (epoch, &end, 10);
        if (errno)
            dp_error ("unable to parse timestamp '%.255s': %s", epoch, strerror (errno));
        if (*end || end == epoch)
            dp_error ("unable to parse timestamp '%.255s'", epoch);
    }
    int out = open (path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (out < 0)
        dp_error ("unable to create '%.255s': %s", path, strerror (errno));
    const char *control = dp_text ("%s/DEBIAN", root);
    struct stat st;
    if (stat (control, &st))
        dp_error ("cannot stat pathname '%s': %s", control, strerror (errno));

    struct dd_packing first = dd.packing;
    if (!dd.uniform)
        first = (struct dd_packing) { DD_GZIP, dd_kinds[DD_GZIP].level, DD_PLAIN };
    int temp = dd_temp_file ("control member");
    dd_archive (control, 0, &first, temp);
    if (dd.old_format) {
        char line[64];
        off_t size = lseek (temp, 0, SEEK_END);
        ssize_t n = snprintf (line, sizeof line, "0.939000\n%lld\n", (long long) size);
        if (dd_write (out, line, (size_t) n) < 0)
            dp_error ("error writing '%s': %s", path, strerror (errno));
        if (lseek (temp, 0, SEEK_SET))
            dp_error ("failed to rewind temporary file (%s): %s", "control member", strerror (errno));
        for (char buffer[8192]; (n = dd_read (temp, buffer, sizeof buffer));)
            if (n < 0 || dd_write (out, buffer, (size_t) n) < 0)
                dp_error ("cannot copy '%s' into archive '%s': failed to %s (%s)", "control member", path,
                          n < 0 ? "read" : "write", strerror (errno));
        close (temp);
        dd_archive (root, 1, &dd.packing, out);
    } else {
        if (dd_write (out, DD_AR, 8) < 0)
            dp_error ("unable to write file '%s': %s", path, strerror (errno));
        dd_put_member (out, path, "debian-binary", "2.0\n", -1);
        dd_put_member (out, path, dp_text ("control.tar%s", dd_kinds[first.type].suffix), NULL, temp);
        close (temp);
        temp = dd_temp_file ("data member");
        dd_archive (root, 1, &dd.packing, temp);
        dd_put_member (out, path, dp_text ("data.tar%s", dd_kinds[dd.packing.type].suffix), NULL, temp);
        close (temp);
    }
    if (fsync (out))
        dp_error ("unable to sync file '%s': %s", path, strerror (errno));
    if (close (out))
        dp_error ("unable to close file '%s': %s", path, strerror (errno));
    return 0;
}

/* ---- the command line ---- */

enum { DD_VERBOSE = 1, DD_DEBUG, DD_FORMAT, DD_DEB_FORMAT, DD_NO_CHECK, DD_ROOT_OWNER, DD_THREADS, DD_UNIFORM,
    DD_NOT_UNIFORM, DD_TYPE, DD_LEVEL, DD_STRATEGY, DD_HELP, DD_VERSION };

static const struct dd_option {
    const char *name;
    int letter;
    int value;                          /* takes one */
    int id;                             /* or an action: */
    int (*action) (char **, const char *);
} dd_options[] = {
    { "build", 'b', 0, 0, dd_build }, { "contents", 'c', 0, 0, dd_one_deb }, { "control", 'e', 0, 0, dd_extract },
    { "info", 'I', 0, 0, dd_info }, { "field", 'f', 0, 0, dd_field }, { "extract", 'x', 0, 0, dd_extract },
    { "vextract", 'X', 0, 0, dd_extract }, { "raw-extract", 'R', 0, 0, dd_extract },
    { "ctrl-tarfile", 0, 0, 0, dd_tarfile }, { "fsys-tarfile", 0, 0, 0, dd_tarfile }, { "show", 'W', 0, 0, dd_show },
    { "deb-format", 0, 1, DD_DEB_FORMAT, NULL }, { "debug", 'D', 0, DD_DEBUG, NULL },
    { "verbose", 'v', 0, DD_VERBOSE, NULL }, { "nocheck", 0, 0, DD_NO_CHECK, NULL },
    { "no-check", 0, 0, DD_NO_CHECK, NULL }, { "root-owner-group", 0, 0, DD_ROOT_OWNER, NULL },
    { "threads-max", 0, 1, DD_THREADS, NULL }, { "uniform-compression", 0, 0, DD_UNIFORM, NULL },
    { "no-uniform-compression", 0, 0, DD_NOT_UNIFORM, NULL }, { "compression", 'Z', 1, DD_TYPE, NULL },
    { "compression-level", 'z', 1, DD_LEVEL, NULL }, { "compression-strategy", 'S', 1, DD_STRATEGY, NULL },
    { "showformat", 0, 1, DD_FORMAT, NULL }, { "help", '?', 0, DD_HELP, NULL }, { "version", 0, 0, DD_VERSION, NULL },
    { NULL, 0, 0, 0, NULL }
};

static const char *
dd_option_text (const struct dd_option *o)
{
    return o->letter ? dp_text ("-%c (--%s)", o->letter, o->name) : dp_text ("-\b (--%s)", o->name);
}

static long
dd_number (const char *option, const char *text)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 0);
    if (end == text || *end || n < 0 || n > INT_MAX || errno)
        dp_usage ("invalid integer for --%s: '%.250s'", option, text);
    return n;
}

/* The option O with VALUE, which is no action. */
static void
dd_set (const struct dd_option *o, const char *value)
{
    int i;
    switch (o->id) {
    case DD_VERBOSE: dd.verbose = 1; break;
    case DD_FORMAT: dd.format = value; break;
    case DD_NO_CHECK: dd.no_check = 1; break;
    case DD_ROOT_OWNER: dd.root_owner = 1; break;
    case DD_THREADS: dd.threads = dd_number (o->name, value); break;
    case DD_UNIFORM: dd.uniform = 1; break;
    case DD_NOT_UNIFORM: dd.uniform = 0; break;
    case DD_LEVEL: dd.packing.level = (int) dd_number (o->name, value); break;
    case DD_DEB_FORMAT: {
        long major = 0, minor = 0;
        const char *why = dd_format_version (value, &major, &minor);
        if (why)
            dp_usage ("invalid deb format version: %s", why);
        if (!(major == 2 && !minor) && !(!major && minor == 939000))
            dp_usage ("unknown deb format version: %s", value);
        dd.old_format = !major;
        break;
    }
    case DD_TYPE:
        for (i = 0; i < DD_TYPES && strcmp (value, dd_kinds[i].name); i++)
            ;
        if (i == DD_TYPES)
            dp_usage ("unknown compression type '%s'!", value);
        if (i == DD_BZIP2)
            dp_usage ("obsolete compression type '%s'; use xz or gzip instead", value);
        if (i == DD_LZMA)
            dp_usage ("obsolete compression type '%s'; use xz instead", value);
        dd.packing.type = (enum dd_type) i;
        break;
    case DD_STRATEGY:
        for (i = 0; dd_strategies[i] && strcmp (value, dd_strategies[i]); i++)
            ;
        if (!dd_strategies[i])
            dp_usage ("unknown compression strategy '%s'!", value);
        dd.packing.strategy = (enum dd_strategy) i;
        break;
    default:
        break;
    }
}

static void
dd_main (int argc, char **argv)
{
    const struct dd_option *action = NULL, *o;
    int at = 1;

    dp_begin ("dpkg-deb", dd.pipe_ignored);
    dp_hint = "Type dpkg-deb --help for help about manipulating *.deb files;\n"
              "Type dpkg --help for help about installing and deinstalling packages.";
    umask (022);
    for (int fd = 0; fd < 3; fd++)      /* keep the place of a closed descriptor */
        if (fcntl (fd, F_GETFD) < 0) {
            int hole = open ("/dev/null", fd ? O_RDONLY : O_WRONLY);
            if (hole >= 0 && hole != fd) {
                dup2 (hole, fd);
                close (hole);
            }
        }
    dd.uniform = 1;
    dd.threads = -1;
    dd.packing = (struct dd_packing) { DD_XZ, -1, DD_PLAIN };
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        char *word = argv[at] + 1, *value;
        int is_long = *word == '-';
        if (is_long && !word[1]) {
            at++;
            break;
        }
        do {
            value = NULL;
            if (is_long) {
                value = strchr (++word, '=');
                size_t n = value ? (size_t) (value++ - word) : strlen (word);
                for (o = dd_options; o->name && (strlen (o->name) != n || strncmp (o->name, word, n)); o++)
                    ;
                if (!o->name)
                    dp_usage ("unknown option --%.*s", (int) n, word);
                if (value && !o->value)
                    dp_usage ("--%s option does not take a value", o->name);
                if (!value && o->value && !(value = argv[++at]))
                    dp_usage ("--%s option takes a value", o->name);
                word = "";
            } else {
                for (o = dd_options; o->name && o->letter != *word; o++)
                    ;
                if (!o->name)
                    dp_usage ("unknown option -%c", *word);
                word++;
                if (o->value) {
                    if (*word)
                        value = word + (*word == '=');
                    else if (!(value = argv[++at]))
                        dp_usage ("-%c option takes a value", o->letter);
                    word = "";
                }
            }
            if (!o->action && o->id != DD_VERSION && o->id != DD_HELP) {
                dd_set (o, value);
                continue;
            }
            if (action)
                dp_usage ("conflicting actions %s and %s", dd_option_text (o), dd_option_text (action));
            action = o;
        } while (*word);
    }
    if (!action)
        dp_usage ("need an action option");

    struct dd_packing *p = &dd.packing;
    if (dd.old_format) {
        if (!dd.uniform)
            dp_usage ("unsupported deb format '%s' with non-uniform compression", "0.939000");
        p->type = DD_GZIP;
    }
    if (p->level < 0)
        p->level = dd_kinds[p->type].level;
    if (p->type == DD_GZIP && !p->level)
        p->type = DD_NONE;
    const char *why = NULL;
    if (p->level > dd_kinds[p->type].most)
        why = dp_text ("invalid compression level %d", p->level);
    else if (p->strategy != DD_PLAIN && (p->type == DD_XZ ? p->strategy != DD_EXTREME
                                         : p->type != DD_GZIP || p->strategy == DD_EXTREME))
        why = "unknown compression strategy";
    if (why)
        dp_usage ("invalid compressor parameters: %s", why);
    if (action->id == DD_HELP) {
        if (!bos_gnu_help ("dpkg-deb"))
            builtin_help ();
        dp_exit (0);
    }
    if (action->id == DD_VERSION) {
        puts ("Debian 'dpkg-deb' package archive backend version 1.22.22 (" DP_NATIVE ").");
        dp_exit (0);
    }
    dp_exit (action->action (argv + at, action->name));
}

int
dpkg_deb_builtin (WORD_LIST *list)
{
    struct sigaction now;

    memset (&dd, 0, sizeof dd);
    dp_at_end = NULL;
    dd.pipe_ignored = !sigaction (SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
    return bos_run_apart (list, dd_main);
}

char *dpkg_deb_doc[] = {
    "Make, show and take apart the package files (.deb) of a Debian system.",
    "",
    "Actions, one of them:",
    "  -b, --build FOLDER [FILE]    make a package of FOLDER, whose part DEBIAN has",
    "                               the control files; FILE may be a folder",
    "  -c, --contents FILE          list the files of the package",
    "  -I, --info FILE [NAME]...    describe the package, or show the control files NAME",
    "  -W, --show FILE              one line, as --showformat says",
    "  -f, --field FILE [FIELD]...  the control file, or the values of its fields",
    "  -x, --extract FILE FOLDER    unpack the files of the package in FOLDER",
    "  -X, --vextract FILE FOLDER   the same, and list them",
    "  -e, --control FILE [FOLDER]  unpack the control files in FOLDER or DEBIAN",
    "  -R, --raw-extract FILE FOLDER",
    "                               unpack both, so that --build can take them again",
    "      --ctrl-tarfile FILE      write the control files as a tar archive",
    "      --fsys-tarfile FILE      write the files of the package as a tar archive",
    "  -?, --help                   show this help",
    "      --version                show the version",
    "",
    "Options, before the first operand:",
    "  -v, --verbose                list the files that --extract unpacks",
    "  -D, --debug                  accepted, without effect",
    "      --showformat=FORMAT      what --show writes; ${FIELD} is the value of a field",
    "      --root-owner-group       let all files of a new package belong to root",
    "      --nocheck, --no-check    do not look at the control files of a new package",
    "      --deb-format=FORMAT      2.0, or 0.939000 for the format before 1995",
    "  -Z, --compression=TYPE       xz, gzip, zstd or none for a new package",
    "  -z, --compression-level=N    how hard to try: 0 to 9, or up to 22 for zstd",
    "  -S, --compression-strategy=NAME",
    "                               none, extreme for xz; filtered, huffman, rle or",
    "                               fixed for gzip",
    "      --uniform-compression    pack the control files in the same way; usual",
    "      --no-uniform-compression pack the control files with gzip",
    "      --threads-max=N          use at most N threads for that",
    "",
    "FILE may be - for standard input. A new package has the time of",
    "SOURCE_DATE_EPOCH, if that is set.",
    "",
    "Exit Status:",
    "0, or 2 for errors.",
    (char *) NULL
};

struct builtin dpkg_deb_struct = {
    "dpkg-deb", dpkg_deb_builtin, BUILTIN_ENABLED, dpkg_deb_doc,
    "dpkg-deb [OPTION]... ACTION [ARGUMENT]...", 0
};
