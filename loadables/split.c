/* SPDX-License-Identifier: MIT */
/* split.c — POSIX split(1) as a bash builtin.
 *
 *   split [-l N | -b SIZE | -C SIZE | -n CHUNKS] [-a SUFLEN] [-d | -x]
 *         [--additional-suffix=SUFFIX] [--filter=COMMAND] [INPUT [PREFIX]]
 *
 * Splits INPUT (or stdin) into pieces named PREFIX{aa,ab,ac,...}.
 * Default: -l 1000 lines per piece, -a 2 (suffix length, widened as GNU
 * split does when -a, -n and a start value are all absent), PREFIX=x.
 * Only one of -l, -b, -C, -n and -N may be given.
 * -d / --numeric-suffixes[=FROM] and -x / --hex-suffixes[=FROM] use
 * decimal or hexadecimal suffixes; --additional-suffix appends a fixed
 * string (no '/') after the generated suffix, as GNU split does.
 *
 * --filter=COMMAND writes each piece to the standard input of
 * "$SHELL -c COMMAND" (/bin/sh without SHELL) with FILE set to the piece's
 * name, instead of creating the file. As in GNU split, a filter that stops
 * reading is not an error (SIGPIPE is blocked and EPIPE ignored), and one
 * that fails ends split at once with its exit status, or 128+N for signal
 * N other than SIGPIPE: "with FILE=xaa, exit 1 from command: false".
 *
 * SIZE accepts GNU byte units: b (512), K..Q (powers of 1024),
 * KB..QB (powers of 1000), and KiB..QiB (powers of 1024).
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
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
#include <ctype.h>
#include <limits.h>
#include <inttypes.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <signal.h>

#include "loadables.h"
#include "env.h"
#include "name-error.h"
#include "closed-stdout.h"
#include "command-run.h"
#include "gnu-quote.h"
#include "gnu-longopt.h"
#include "utility-signal.h"
#include "own-stdin.h"

/* GNU's "invalid WHAT: 'VALUE'" for a bad option value; no usage line. */
static void
split_bad_value (const char *what, const char *value)
{
    char *q = bos_quote (value);
    builtin_error ("invalid %s: %s", what, q ? q : value);
    free (q);
}

static long long
bs_parse_count (const char *s)
{
    char *end;
    errno = 0;
    long long n = strtoll (s, &end, 10);
    if (errno == ERANGE || end == s || n <= 0) return -1;
    return *end == '\0' ? n : -1;
}

static int
bs_parse_size (const char *s, uintmax_t *size)
{
    const char *number = s;
    char *end;
    while (isspace ((unsigned char) *number)) number++;
    if (*number == '-') return -1;
    errno = 0;
    uintmax_t n = strtoumax (s, &end, 10);
    if (end == s) {
        /* A unit by itself means one; whitespace/signs still need digits. */
        if (!*s || !strchr ("bkmKMGTPEZYRQ", *s)) return -1;
        n = 1;
    } else if (errno && errno != ERANGE) {
        return -1;
    }
    if (!n) return -1;

    unsigned int power = 0;
    uintmax_t base = 1024;
    if (*end == 'b' && end[1] == '\0') {
        base = 512;
        power = 1;
    } else if (*end) {
        const char *units = "KMGTPEZYRQ";
        int unit = *end == 'k' ? 'K' : *end == 'm' ? 'M' : *end;
        const char *position = strchr (units, unit);
        if (!position) return -1;
        power = (unsigned int) (position - units) + 1;
        end++;
        if (!strcmp (end, "B")) base = 1000;
        else if (*end && strcmp (end, "iB")) return -1;
    }
    /* GNU accepts overflowing sizes as an unbounded chunk. Saturation keeps
       the streaming counters unsigned and never wraps a large size to zero. */
    while (power--) n = n > UINTMAX_MAX / base ? UINTMAX_MAX : n * base;
    *size = n;
    return 0;
}

/* --additional-suffix for the current invocation ("" when unset). */
static const char *bs_extra_suffix = "";
/* -t SEP record separator, -e (--elide-empty-files) and --verbose. */
static int bs_sep = '\n';
static int bs_elide;
static int bs_verbose;
/* GNU's suffix auto-widening: with no -a, no -n and no explicit start
   value, the suffix grows instead of running out. */
static int bs_suffix_auto;
/* Room bs_make_name may need beyond PREFIX + SUFLEN + extra suffix when
   auto-widening: one fixed leading digit and one more position per level. */
#define BS_AUTO_ROOM 132

/* Compose PREFIX + a fixed-width suffix from `index` + the additional
   suffix. NUMERIC is 0 for lowercase letters, or the digit base (10 or
   16). Returns -1 if index exceeds capacity.
   With bs_suffix_auto, names whose first suffix character would be the
   last digit of the alphabet are skipped and the suffix widens instead, as
   GNU split does: xaa ... xyz, xzaaa ... xzyzz, xzzaaaa ...; numeric
   x00 ... x89, x9000 ... x9899, x990000 ... */
static int
bs_make_name (char *out, size_t cap, const char *prefix, int suflen, long index,
              int numeric)
{
    static const char digits[] = "0123456789abcdef";
    size_t plen = strlen (prefix), xlen = strlen (bs_extra_suffix);
    int base = numeric ? numeric : 26;
    char last = numeric ? digits[base - 1] : 'z';
    int fixed = 0;   /* leading `last` characters added by widening */
    if (bs_suffix_auto) {
        for (;;) {
            /* Names at this width: (base-1) * base^(suflen-1), saturating. */
            long count = base - 1;
            for (int i = 1; i < suflen && count <= LONG_MAX / base; i++) count *= base;
            if (count > LONG_MAX / base || index < count) break;
            index -= count;
            fixed++;
            suflen++;
        }
    }
    if (plen + (size_t) fixed + (size_t) suflen + xlen + 1 > cap) return -1;
    memcpy (out, prefix, plen);
    memset (out + plen, last, (size_t) fixed);
    plen += (size_t) fixed;
    long max = 1;
    /* base^suflen, saturating: a long suffix never runs out. */
    for (int i = 0; i < suflen && max <= LONG_MAX / base; i++) max *= base;
    if (index >= max) return -1;
    for (int i = suflen - 1; i >= 0; i--) {
        out[plen + i] = numeric ? digits[index % base] : 'a' + (char) (index % base);
        index /= base;
    }
    memcpy (out + plen + suflen, bs_extra_suffix, xlen + 1);
    return 0;
}

static FILE *
bs_open_stdin (void)
{
    FILE *in = bos_own_stdin ();
    if (!in) builtin_error ("-: %s", strerror (errno));
    return in;
}

/* --filter=COMMAND state for the current invocation. Every running filter
   keeps its pipe stream and child here until bs_close_output reaps it. */
static const char *bs_filter;
static int bs_filter_status;            /* first failing filter's status */
static struct bs_child { FILE *fp; pid_t pid; } *bs_children;
static size_t bs_n_children, bs_cap_children;
static int bs_masked, bs_pipe_was_pending;
static sigset_t bs_oldmask;

/* GNU: a filter that exits early must not end split, so EPIPE is ignored. */
static int
bs_ignorable (void)
{
    return bs_filter && errno == EPIPE;
}

static FILE *
bs_filter_open (const char *name)
{
    if (!bs_masked) {
        /* Block SIGCHLD so Bash's reaper cannot take a filter's status, and
           SIGPIPE so a closed filter yields EPIPE instead of a signal. */
        sigset_t block, pending;
        sigemptyset (&block);
        sigaddset (&block, SIGCHLD);
        sigaddset (&block, SIGPIPE);
        sigpending (&pending);
        bs_pipe_was_pending = sigismember (&pending, SIGPIPE);
        if (sigprocmask (SIG_BLOCK, &block, &bs_oldmask) < 0) {
            builtin_error ("sigprocmask: %s", strerror (errno));
            return NULL;
        }
        bs_masked = 1;
    }
    if (bs_n_children == bs_cap_children) {
        size_t cap = bs_cap_children ? bs_cap_children * 2 : 4;
        struct bs_child *grown = realloc (bs_children, cap * sizeof *grown);
        if (!grown) { builtin_error ("out of memory"); return NULL; }
        bs_children = grown;
        bs_cap_children = cap;
    }
    const char *shell = bos_env ("SHELL", "/bin/sh");
    int pfd[2];
    if (pipe2 (pfd, O_CLOEXEC) < 0) {
        builtin_error ("failed to create pipe: %s", strerror (errno));
        return NULL;
    }
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) {
        builtin_error ("fork system call failed: %s", strerror (errno));
        close (pfd[0]); close (pfd[1]);
        return NULL;
    }
    if (pid == 0) {
        /* Bash's own setenv binds a shell variable, so the filter's
           environment is built here: the exports, then FILE=NAME. */
        size_t n_env = 0, k = 0;
        bos_prepare_child ();
        if (dup2 (pfd[0], STDIN_FILENO) < 0) _exit (127);
        while (export_env && export_env[n_env]) n_env++;
        char **env = malloc ((n_env + 2) * sizeof *env);
        char *file_entry = malloc (strlen (name) + 6);
        if (!env || !file_entry) _exit (127);
        for (size_t i = 0; i < n_env; i++)
            if (strncmp (export_env[i], "FILE=", 5))
                env[k++] = export_env[i];
        sprintf (file_entry, "FILE=%s", name);
        env[k++] = file_entry;
        env[k] = NULL;
        sigprocmask (SIG_SETMASK, &bs_oldmask, NULL);
        char *argv[] = { (char *) shell, (char *) "-c", (char *) bs_filter, NULL };
        execve (shell, argv, env);
        fprintf (stderr, "split: failed to run command: \"%s -c %s\": %s\n",
                 shell, bs_filter, strerror (errno));
        _exit (127);
    }
    close (pfd[0]);
    FILE *out = fdopen (pfd[1], "w");
    if (!out) {
        builtin_error ("open pipe: %s", strerror (errno));
        close (pfd[1]);
        int status;
        while (bos_waitpid (pid, &status, 0) < 0 && errno == EINTR) { }
        return NULL;
    }
    bs_children[bs_n_children].fp = out;
    bs_children[bs_n_children].pid = pid;
    bs_n_children++;
    return out;
}

/* Close a filter's pipe and wait for it; report a failure as GNU does. */
static int
bs_filter_close (FILE *out, const char *name)
{
    pid_t pid = -1;
    for (size_t i = 0; i < bs_n_children; i++)
        if (bs_children[i].fp == out) {
            pid = bs_children[i].pid;
            bs_children[i] = bs_children[--bs_n_children];
            break;
        }
    int rc = 0;
    if (fclose (out) == EOF && !bs_ignorable ()) {
        builtin_error ("%s: %s", bos_qf (name), strerror (errno ? errno : EIO));
        rc = -1;
    }
    int status;
    if (pid < 0) return rc;
    while (bos_waitpid (pid, &status, 0) < 0)
        if (errno != EINTR) {
            builtin_error ("waiting for child process: %s", strerror (errno));
            return -1;
        }
    int failed = 0;
    if (WIFSIGNALED (status) && WTERMSIG (status) != SIGPIPE) {
        const char *sig = signal_name (WTERMSIG (status));
        if (sig && !strncmp (sig, "SIG", 3)) sig += 3;
        builtin_error ("with FILE=%s, signal %s from command: %s", name,
                       sig ? sig : "?", bs_filter);
        failed = 128 + WTERMSIG (status);
    } else if (WIFEXITED (status) && WEXITSTATUS (status) != 0) {
        builtin_error ("with FILE=%s, exit %d from command: %s", name,
                       WEXITSTATUS (status), bs_filter);
        failed = WEXITSTATUS (status);
    }
    if (failed) {
        if (!bs_filter_status) bs_filter_status = failed;
        rc = -1;
    }
    return rc;
}

/* End of the invocation, including an interrupt: reap every filter still
   running, drop a SIGPIPE this call caused, and restore the signal mask. */
static void
bs_filter_cleanup (void *unused)
{
    (void) unused;
    while (bs_n_children > 0) {
        struct bs_child c = bs_children[--bs_n_children];
        int status;
        fclose (c.fp);
        while (bos_waitpid (c.pid, &status, 0) < 0 && errno == EINTR) { }
    }
    free (bs_children);
    bs_children = NULL;
    bs_cap_children = 0;
    if (bs_masked) {
        sigset_t pending, pipe_only;
        sigemptyset (&pipe_only);
        sigaddset (&pipe_only, SIGPIPE);
        struct timespec zero = { 0, 0 };
        if (!bs_pipe_was_pending && sigpending (&pending) == 0 &&
            sigismember (&pending, SIGPIPE))
            sigtimedwait (&pipe_only, NULL, &zero);
        sigprocmask (SIG_SETMASK, &bs_oldmask, NULL);
        bs_masked = 0;
    }
    bs_filter = NULL;
}

/* Open without truncation until we know this is not the input, including
   a hard link or a symlink to it. fdopen("w") does not truncate the fd.
   With --filter the piece goes to a new filter process instead. */
static FILE *
bs_open_output (const char *name, const struct stat *input)
{
    if (bs_verbose) {
        /* GNU: quotef for the filter's FILE=, quoteaf for a created file. */
        int plain = name[0] && strspn (name, "abcdefghijklmnopqrstuvwxyz"
                                        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_./+-,:@%^")
                                == strlen (name);
        char *q = bs_filter && plain ? NULL : bos_quoteaf (name);
        if (bs_filter)
            printf ("executing with FILE=%s\n", q ? q : name);
        else
            printf ("creating file %s\n", q ? q : name);
        free (q);
        fflush (stdout);
    }
    if (bs_filter)
        return bs_filter_open (name);
    int fd = open (name, O_WRONLY | O_CREAT, 0666);
    if (fd < 0) {
        bos_name_error (name, errno);
        return NULL;
    }
    struct stat output;
    if (fstat (fd, &output) < 0) {
        builtin_error ("stat %s: %s", name, strerror (errno));
        close (fd);
        return NULL;
    }
    if (output.st_dev == input->st_dev && output.st_ino == input->st_ino) {
        builtin_error ("%s would overwrite input; aborting", bos_qaf (name));
        close (fd);
        return NULL;
    }
    if (S_ISREG (output.st_mode) && ftruncate (fd, 0) < 0) {
        builtin_error ("truncate %s: %s", name, strerror (errno));
        close (fd);
        return NULL;
    }
    FILE *out = fdopen (fd, "w");
    if (!out) {
        builtin_error ("open %s: %s", name, strerror (errno));
        close (fd);
    }
    return out;
}

static int
bs_close_output (FILE *out, const char *name)
{
    if (bs_filter)
        return bs_filter_close (out, name);
    if (fclose (out) == EOF) {
        builtin_error ("%s: %s", bos_qf (name), strerror (errno ? errno : EIO));
        return -1;
    }
    return 0;
}

/* Whole input in memory: -n needs the total size before writing. */
static unsigned char *
bs_slurp (FILE *in, size_t *size)
{
    size_t cap = 65536, len = 0;
    unsigned char *buf = malloc (cap);
    if (!buf) { builtin_error ("out of memory"); return NULL; }
    for (;;) {
        if (len == cap) {
            unsigned char *grown = cap > SIZE_MAX / 2 ? NULL : realloc (buf, cap * 2);
            if (!grown) { free (buf); builtin_error ("out of memory"); return NULL; }
            buf = grown;
            cap *= 2;
        }
        size_t r = fread (buf + len, 1, cap - len, in);
        len += r;
        if (r == 0) break;
    }
    *size = len;
    return buf;
}

/* Write one -n piece. Index IDX names the file; with K set, only piece K
   goes to standard output and nothing is created. */
static int
bs_put_piece (const unsigned char *data, size_t n, int to_stdout,
              char *namebuf, size_t namecap, const char *prefix, int suflen,
              long idx, int numeric, const struct stat *input_stat, FILE **open_out,
              int append)
{
    if (to_stdout) {
        if (n && fwrite (data, 1, n, stdout) != n) {
            builtin_error ("write error: %s", strerror (errno ? errno : EIO));
            return -1;
        }
        return 0;
    }
    if (!append || !*open_out) {
        if (*open_out && bs_close_output (*open_out, namebuf) < 0) { *open_out = NULL; return -1; }
        *open_out = NULL;
        /* -e: an empty piece is not created; a later append opens it. */
        if (bs_elide && n == 0)
            return 0;
        if (bs_make_name (namebuf, namecap, prefix, suflen, idx, numeric) < 0) {
            builtin_error ("output file suffixes exhausted");
            return -1;
        }
        *open_out = bs_open_output (namebuf, input_stat);
        if (!*open_out) return -1;
    }
    if (n && fwrite (data, 1, n, *open_out) != n && !bs_ignorable ()) {
        builtin_error ("%s: %s", bos_qf (namebuf), strerror (errno ? errno : EIO));
        return -1;
    }
    return 0;
}

/* GNU split -n CHUNKS: N, K/N, l/N, l/K/N, r/N, r/K/N. */
static int
bs_split_chunks (FILE *fin, int mode, uintmax_t k, uintmax_t n, char *namebuf,
                 size_t namecap, const char *prefix, int suflen, long start,
                 int numeric, const struct stat *input_stat)
{
    size_t size;
    unsigned char *data = bs_slurp (fin, &size);
    if (!data) return -1;
    if (ferror (fin)) { free (data); return 0; }   /* reported by the caller */
    FILE *out = NULL;
    int rc = 0;
    if (mode == 'b') {
        uintmax_t base = size / n, rem = size % n;
        for (uintmax_t c = 1; c <= n && rc == 0; c++) {
            uintmax_t from = (c - 1) * base + (c - 1 < rem ? c - 1 : rem);
            uintmax_t to = c * base + (c < rem ? c : rem);
            if (k && c != k) continue;
            rc = bs_put_piece (data + from, (size_t) (to - from), k != 0, namebuf, namecap,
                               prefix, suflen, start + (long) (c - 1), numeric,
                               input_stat, &out, 0);
        }
    } else if (mode == 'l') {
        /* GNU's lines_chunk_split: piece C ends at the first newline at or
           after its byte boundary (the boundaries of plain -n N), so a long
           line can leave later pieces empty; the last piece takes the rest. */
        uintmax_t base = size / n, rem = size % n, chunk_no = 1;
        uintmax_t chunk_end = base + (rem ? 1 : 0);   /* one past the boundary byte */
        size_t pos = 0;
        if (!k) rc = bs_put_piece (data, 0, 0, namebuf, namecap, prefix, suflen,
                                   start, numeric, input_stat, &out, 0);
        while (rc == 0 && pos < size) {
            size_t look = chunk_end > pos + 1 ? (size_t) chunk_end - 1 : pos;
            if (chunk_no == n) look = size;
            const unsigned char *nl = look < size ? memchr (data + look, bs_sep, size - look) : NULL;
            size_t stop = nl ? (size_t) (nl - data) + 1 : size;
            if (!k || k == chunk_no)
                rc = bs_put_piece (data + pos, stop - pos, k != 0, namebuf, namecap, prefix,
                                   suflen, start + (long) (chunk_no - 1), numeric,
                                   input_stat, &out, 1);
            pos = stop;
            if (rc || pos >= size) break;
            /* Advance to the piece the next line starts in, creating any
               piece a long line skipped over. */
            do {
                chunk_no++;
                if (k && chunk_no > k) goto done;
                chunk_end = chunk_no == n ? size
                    : chunk_no * base + (chunk_no < rem ? chunk_no : rem);
                if (!k)
                    rc = bs_put_piece (data, 0, 0, namebuf, namecap, prefix, suflen,
                                       start + (long) (chunk_no - 1), numeric,
                                       input_stat, &out, 0);
            } while (rc == 0 && chunk_end <= pos && chunk_no < n);
        }
        while (rc == 0 && !k && chunk_no < n) {
            chunk_no++;
            rc = bs_put_piece (data, 0, 0, namebuf, namecap, prefix, suflen,
                               start + (long) (chunk_no - 1), numeric, input_stat, &out, 0);
        }
    } else {
        /* Round robin: line I goes to piece I mod N. All N files exist. */
        FILE **outs = NULL;
        char **names = NULL;
        if (!k) {
            outs = calloc ((size_t) n, sizeof *outs);
            names = calloc ((size_t) n, sizeof *names);
            if (!outs || !names) { builtin_error ("out of memory"); rc = -1; }
            for (uintmax_t c = 0; rc == 0 && c < n; c++) {
                names[c] = malloc (namecap);
                if (!names[c]) { builtin_error ("out of memory"); rc = -1; break; }
                if (bs_make_name (names[c], namecap, prefix, suflen, start + (long) c, numeric) < 0) {
                    builtin_error ("output file suffixes exhausted");
                    rc = -1;
                    break;
                }
                if (bs_elide) continue;   /* opened on its first line */
                outs[c] = bs_open_output (names[c], input_stat);
                if (!outs[c]) rc = -1;
            }
        }
        size_t pos = 0;
        uintmax_t line = 0;
        while (rc == 0 && pos < size) {
            const unsigned char *nl = memchr (data + pos, bs_sep, size - pos);
            size_t stop = nl ? (size_t) (nl - data) + 1 : size;
            uintmax_t c = line++ % n;
            if (!k && !outs[c]) {
                outs[c] = bs_open_output (names[c], input_stat);
                if (!outs[c]) { rc = -1; break; }
            }
            FILE *dst = k ? (c + 1 == k ? stdout : NULL) : outs[c];
            if (dst && fwrite (data + pos, 1, stop - pos, dst) != stop - pos &&
                !bs_ignorable ()) {
                builtin_error ("write %s: %s", k ? "error" : names[c], strerror (errno ? errno : EIO));
                rc = -1;
            }
            pos = stop;
        }
        for (uintmax_t c = 0; outs && c < n; c++)
            if (outs[c] && bs_close_output (outs[c], names[c]) < 0) rc = -1;
        for (uintmax_t c = 0; names && c < n; c++) free (names[c]);
        free (outs);
        free (names);
    }
done:
    if (out && bs_close_output (out, namebuf) < 0) rc = -1;
    if (k && fflush (stdout) == EOF) {
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
        rc = -1;
    }
    free (data);
    return rc;
}

/* Parse -n CHUNKS. Returns 0 and the mode ('b', 'l' or 'r'), K and N. */
static int
bs_parse_chunks (const char *v, int *mode, uintmax_t *k, uintmax_t *n)
{
    *mode = 'b';
    *k = 0;
    if ((v[0] == 'l' || v[0] == 'r') && v[1] == '/') { *mode = v[0]; v += 2; }
    const char *slash = strchr (v, '/');
    char *end;
    if (slash) {
        if (*v < '0' || *v > '9') return -1;
        errno = 0;
        *k = strtoumax (v, &end, 10);
        if (errno || end != slash) return -1;
        if (*k == 0) return -2;
        v = slash + 1;
    }
    if (*v < '0' || *v > '9') return -1;
    errno = 0;
    *n = strtoumax (v, &end, 10);
    if (errno || *end || *n == 0 || *n > 100000000) return -1;
    if (*k > *n) return -2;
    return 0;
}

static int bs_split (bos_getopt *);
enum { BS_ADDITIONAL = BOS_OPT_FIRST, BS_FILTER, BS_VERBOSE, BS_BLKSIZE };

static int split_main (WORD_LIST *);

int
split_builtin (WORD_LIST *list)
{
    int held = bos_hold_stdout ();
    int rc = split_main (list);
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("write error: %s", strerror (errno ? errno : EIO));
        __fpurge (stdout);
        clearerr (stdout);
        rc = EXECUTION_FAILURE;
    }
    bos_release_stdout (held);
    return rc;
}

static int
split_main (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "bytes", BOS_REQ_ARG, 'b' },
        { "lines", BOS_REQ_ARG, 'l' },
        { "line-bytes", BOS_REQ_ARG, 'C' },
        { "number", BOS_REQ_ARG, 'n' },
        { "elide-empty-files", BOS_NO_ARG, 'e' },
        { "unbuffered", BOS_NO_ARG, 'u' },
        { "suffix-length", BOS_REQ_ARG, 'a' },
        { "additional-suffix", BOS_REQ_ARG, BS_ADDITIONAL },
        { "numeric-suffixes", BOS_OPT_ARG, 'd' },
        { "hex-suffixes", BOS_OPT_ARG, 'x' },
        { "filter", BOS_REQ_ARG, BS_FILTER },
        { "verbose", BOS_NO_ARG, BS_VERBOSE },
        { "separator", BOS_REQ_ARG, 't' },
        { "-io-blksize", BOS_REQ_ARG, BS_BLKSIZE },
        { "help", BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt g;

    bos_getopt_init (&g, "split", "0123456789C:a:b:del:n:t:ux", longopts, list);
    bs_filter = NULL;
    bs_filter_status = 0;
    begin_unwind_frame ("bashsplit-filter");
    add_unwind_protect (bs_filter_cleanup, NULL);
    int rc = bs_split (&g);
    run_unwind_frame ("bashsplit-filter");
    bos_getopt_free (&g);
    /* GNU split exits with a failing filter's own status. */
    if (rc != EXECUTION_SUCCESS && bs_filter_status)
        rc = bs_filter_status;
    return rc;
}

static int
bs_split (bos_getopt *g)
{
    int c;
    const char *digits_word = NULL; /* the word of the obsolete -N */
    long line_chunk = 1000;     /* -l N default */
    uintmax_t byte_chunk = 0;   /* -b SIZE; 0 = use lines */
    int suflen = 2;             /* -a */
    int suffix_given = 0;       /* -a with a nonzero length */
    int start_given = 0;        /* --numeric-suffixes=FROM / --hex-suffixes=FROM */
    int split_type = 0;         /* 'l', 'b', 'C', 'n', or '0' for obsolete -N */
    int numeric = 0;
    long start = 0;
    const char *start_str = NULL; /* FROM as given */
    const char *prefix = "x";
    const char *input = NULL;
    int chunk_mode = 0;         /* -n */
    uintmax_t chunk_k = 0, chunk_n = 0;

    bs_extra_suffix = "";
    bs_sep = '\n';
    bs_elide = 0;
    bs_verbose = 0;
    int have_sep = 0;
    uintmax_t line_bytes = 0;   /* -C SIZE; 0 = off */
    while ((c = bos_getopt_next (g)) != -1) {
        const char *v = g->optarg;
        /* GNU: -l, -b, -C, -n and the obsolete -N each pick the one split
           mode; checked before the value. */
        int mode = c >= '0' && c <= '9' ? '0' : c;
        if (memchr ("0lbCn", mode, 5)) {
            if (split_type && (mode != '0' || split_type != '0')) {
                builtin_error ("cannot split in more than one way");
                bos_try_help ("split");
                return EXECUTION_FAILURE;
            }
            split_type = mode;
        }
        switch (c) {
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
            /* The digits of a word make one number; a later word's replaces it. */
            if (digits_word != g->word) line_chunk = 0;
            digits_word = g->word;
            line_chunk = line_chunk > (LONG_MAX - 9) / 10 ? LONG_MAX : line_chunk * 10 + (c - '0');
            break;
        case 'l': {
            long long value = bs_parse_count (v);
            if (value <= 0 || value > LONG_MAX) {
                split_bad_value ("number of lines", v);
                return EXECUTION_FAILURE;
            }
            line_chunk = (long) value;
            break;
        }
        case 'b':
            if (bs_parse_size (v, &byte_chunk) < 0) { split_bad_value ("number of bytes", v); return EXECUTION_FAILURE; }
            break;
        case 'C':
            /* GNU split 9.7 words a bad -C SIZE this way. */
            if (bs_parse_size (v, &line_bytes) < 0) { split_bad_value ("number of lines", v); return EXECUTION_FAILURE; }
            break;
        case 'n': {
            int bad = bs_parse_chunks (v, &chunk_mode, &chunk_k, &chunk_n);
            if (bad == -2) {
                char number[24];
                snprintf (number, sizeof number, "%ju", chunk_k);
                builtin_error ("invalid chunk number: %s", bos_q (number));
                return EXECUTION_FAILURE;
            } else if (bad < 0) {
                const char *num = v;
                if ((num[0] == 'l' || num[0] == 'r') && num[1] == '/') num += 2;
                /* K of K/N is only split off when it is a number. */
                size_t k = strspn (num, "0123456789");
                builtin_error ("invalid number of chunks: %s", bos_q (k && num[k] == '/' ? num + k + 1 : num));
                return EXECUTION_FAILURE;
            }
            break;
        }
        case 'a': {
            /* GNU: any length; 0 means the default. */
            if (!*v || strspn (v, "0123456789") != strlen (v)) { split_bad_value ("suffix length", v); return EXECUTION_FAILURE; }
            errno = 0;
            long long value = strtoll (v, NULL, 10);
            if (errno == ERANGE || value > INT_MAX - 64) {
                builtin_error ("invalid suffix length: %s: %s", bos_q (v), strerror (EOVERFLOW));
                return EXECUTION_FAILURE;
            }
            suflen = value ? (int) value : 2;
            suffix_given = value != 0;
            break;
        }
        case 't': {
            int sep = strcmp (v, "\\0") ? (unsigned char) v[0] : '\0';
            if (!v[0]) {
                builtin_error ("empty record separator");
                return EXECUTION_FAILURE;
            }
            if (sep && v[1]) {
                builtin_error ("multi-character separator %s", bos_q (v));
                return EXECUTION_FAILURE;
            }
            if (have_sep && sep != bs_sep) {
                builtin_error ("multiple separator characters specified");
                return EXECUTION_FAILURE;
            }
            have_sep = 1;
            bs_sep = sep;
            break;
        }
        case 'd':
        case 'x': {
            int base = c == 'd' ? 10 : 16, too_large = 0;
            long value = 0;
            numeric = base;
            if (!v) break;
            /* GNU treats an explicitly empty starting value as zero.
               Its hex alphabet is lower case only. */
            if (v[strspn (v, base == 10 ? "0123456789" : "0123456789abcdef")]) {
                builtin_error ("%s: invalid start value for %s suffix", bos_q (v),
                               base == 10 ? "numerical" : "hexadecimal");
                bos_try_help ("split");
                return EXECUTION_FAILURE;
            }
            for (const char *p = v; *p && !too_large; p++) {
                int d = isdigit ((unsigned char) *p) ? *p - '0' : *p - 'a' + 10;
                too_large = value > (LONG_MAX - d) / base;
                value = value * (too_large ? 0 : base) + d;
            }
            if (too_large) {
                builtin_error ("numerical suffix start value is too large for the suffix length");
                bos_try_help ("split");
                return EXECUTION_FAILURE;
            }
            start = value;
            start_str = v;
            start_given = 1;
            break;
        }
        case 'e': bs_elide = 1; break;
        case 'u':               /* unbuffered: the output is the same */
        case BS_BLKSIZE: break;
        case BS_ADDITIONAL:
            if (strchr (v, '/')) {
                builtin_error ("invalid suffix %s, contains directory separator", bos_q (v));
                bos_try_help ("split");
                return EXECUTION_FAILURE;
            }
            bs_extra_suffix = v;
            break;
        case BS_FILTER: bs_filter = v; break;
        case BS_VERBOSE: bs_verbose = 1; break;
        case BOS_OPT_HELP: builtin_help (); return EXECUTION_SUCCESS;
        case BOS_OPT_VERSION: puts ("split (bash-os) 1.0"); return sh_chkwrite (EXECUTION_SUCCESS);
        default: return EXECUTION_FAILURE;
        }
    }
    if (chunk_k && bs_filter) {
        builtin_error ("--filter does not process a chunk extracted to stdout");
        bos_try_help ("split");
        return EXECUTION_FAILURE;
    }
    if (line_chunk == 0) {
        builtin_error ("invalid number of lines: %s", bos_q ("0"));
        bos_try_help ("split");
        return EXECUTION_FAILURE;
    }

    /* -n: the number of files is known, so size the suffix for it up
       front (GNU set_suffix_length) and never widen. */
    if (chunk_n) {
        uintmax_t end = chunk_n - 1;
        /* GNU set_suffix_length reads FROM as decimal (xstrtoimax base
           10), even for --hex-suffixes, and skips the adjustment when
           FROM is empty, is not all decimal digits, or overflows. */
        uintmax_t from_dec = 0;
        int from_ok = start_str && *start_str;
        for (const char *p = start_str; from_ok && *p; p++) {
            if (!isdigit ((unsigned char) *p) || from_dec > (uintmax_t) (INTMAX_MAX - (*p - '0')) / 10)
                from_ok = 0;
            else
                from_dec = from_dec * 10 + (uintmax_t) (*p - '0');
        }
        if (from_ok && from_dec < chunk_n)
            end = end > (uintmax_t) INTMAX_MAX - from_dec ? (uintmax_t) INTMAX_MAX : end + from_dec;
        int needed = 0;
        do needed++; while (end /= (uintmax_t) (numeric ? numeric : 26));
        if (suffix_given && suflen < needed) {
            builtin_error ("the suffix length needs to be at least %d", needed);
            return EXECUTION_FAILURE;
        }
        if (!suffix_given && suflen < needed)
            suflen = needed;
    }
    if (g->noperands) input = g->operands[0];
    if (g->noperands > 1) prefix = g->operands[1];
    if (g->noperands > 2) {
        builtin_error ("extra operand %s", bos_q (g->operands[2]));
        bos_try_help ("split");
        return EXECUTION_FAILURE;
    }
    bs_suffix_auto = !suffix_given && !start_given && !chunk_n;

    if (numeric) {
        long capacity = 1;
        for (int i = 0; i < suflen && capacity <= LONG_MAX / numeric; i++) capacity *= numeric;
        if (start >= capacity) {
            builtin_error ("numerical suffix start value is too large for the suffix length");
            bos_try_help ("split");
            return EXECUTION_FAILURE;
        }
    }

    int from_stdin = !input || !strcmp (input, "-");
    FILE *fin = from_stdin ? bs_open_stdin () : fopen (input, "r");
    if (!fin) {
        if (!from_stdin) {
            /* GNU: split: cannot open 'NAME' for reading: REASON */
            int error = errno;
            char *q = bos_quoteaf (input);
            builtin_error ("cannot open %s for reading: %s", q ? q : input, strerror (error));
            free (q);
        }
        return EXECUTION_FAILURE;
    }

    struct stat input_stat;
    if (fstat (fileno (fin), &input_stat) < 0) {
        builtin_error ("stat input: %s", strerror (errno));
        fclose (fin);
        return EXECUTION_FAILURE;
    }
    size_t namecap = strlen (prefix) + (size_t) suflen + strlen (bs_extra_suffix) + 1
                     + (bs_suffix_auto ? BS_AUTO_ROOM : 0);
    char *namebuf = malloc (namecap);
    if (!namebuf) {
        builtin_error ("out of memory");
        fclose (fin);
        return EXECUTION_FAILURE;
    }
    long idx = start;
    int rc = EXECUTION_SUCCESS;

    if (chunk_n) {
        if (bs_split_chunks (fin, chunk_mode, chunk_k, chunk_n, namebuf, namecap, prefix,
                             suflen, start, numeric, &input_stat) < 0)
            rc = EXECUTION_FAILURE;
    } else if (byte_chunk > 0) {
        /* Byte-based splitting. */
        unsigned char buf[8192];
        uintmax_t left_in_chunk = 0;
        FILE *fout = NULL;
        for (;;) {
            /* Read BEFORE opening the next output file. GNU split never
               creates an empty trailing piece: a file is opened only once we
               have a byte to put in it, so an empty input (or an input whose
               size is an exact multiple of the chunk) produces no spurious
               zero-length file. */
            uintmax_t cap_chunk = (left_in_chunk > 0) ? left_in_chunk : byte_chunk;
            size_t want = sizeof buf > cap_chunk ? (size_t) cap_chunk : sizeof buf;
            size_t r = fread (buf, 1, want, fin);
            if (r == 0) break;
            if (fout == NULL) {
                if (bs_make_name (namebuf, namecap, prefix, suflen, idx, numeric) < 0) {
                    builtin_error ("output file suffixes exhausted");
                    rc = EXECUTION_FAILURE;
                    break;
                }
                fout = bs_open_output (namebuf, &input_stat);
                if (!fout) {
                    rc = EXECUTION_FAILURE;
                    break;
                }
                left_in_chunk = byte_chunk;
            }
            if (fwrite (buf, 1, r, fout) != r && !bs_ignorable ()) {
                builtin_error ("%s: %s", bos_qf (namebuf), strerror (errno));
                rc = EXECUTION_FAILURE;
                break;
            }
            left_in_chunk -= r;
            if (left_in_chunk == 0) {
                int failed = bs_close_output (fout, namebuf);
                fout = NULL;
                if (failed) { rc = EXECUTION_FAILURE; break; }
                idx++;
            }
        }
        if (fout && bs_close_output (fout, namebuf) < 0) rc = EXECUTION_FAILURE;
    } else if (line_bytes > 0) {
        /* -C SIZE: whole records while they fit in SIZE bytes; a record
           longer than SIZE fills pieces of SIZE bytes and its remainder
           starts the next piece, as GNU split does. */
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;
        uintmax_t used = 0;
        FILE *fout = NULL;
        while (rc == EXECUTION_SUCCESS && (n = getdelim (&line, &cap, bs_sep, fin)) != -1) {
            const char *rp = line;
            uintmax_t left = (uintmax_t) n;
            /* GNU sizes a final unterminated record as if it had its
               separator: one that would exactly fill the piece moves on. */
            uintmax_t pad = line[n - 1] != bs_sep;
            while (left > 0) {
                if (fout && used + left + (rp == line ? pad : 0) > line_bytes) {
                    int failed = bs_close_output (fout, namebuf);
                    fout = NULL;
                    used = 0;
                    idx++;
                    if (failed) { rc = EXECUTION_FAILURE; break; }
                }
                if (!fout) {
                    if (bs_make_name (namebuf, namecap, prefix, suflen, idx, numeric) < 0) {
                        builtin_error ("output file suffixes exhausted");
                        rc = EXECUTION_FAILURE;
                        break;
                    }
                    fout = bs_open_output (namebuf, &input_stat);
                    if (!fout) { rc = EXECUTION_FAILURE; break; }
                }
                size_t take = left > line_bytes - used ? (size_t) (line_bytes - used) : (size_t) left;
                if (fwrite (rp, 1, take, fout) != take && !bs_ignorable ()) {
                    builtin_error ("%s: %s", bos_qf (namebuf), strerror (errno ? errno : EIO));
                    rc = EXECUTION_FAILURE;
                    break;
                }
                rp += take;
                left -= take;
                used += take;
            }
        }
        if (fout && bs_close_output (fout, namebuf) < 0) rc = EXECUTION_FAILURE;
        free (line);
    } else {
        /* Line-based splitting. */
        char *line = NULL;
        size_t cap = 0;
        ssize_t n;
        long lines_in_chunk = 0;
        FILE *fout = NULL;
        while ((n = getdelim (&line, &cap, bs_sep, fin)) != -1) {
            if (lines_in_chunk == 0) {
                if (bs_make_name (namebuf, namecap, prefix, suflen, idx, numeric) < 0) {
                    builtin_error ("output file suffixes exhausted");
                    rc = EXECUTION_FAILURE;
                    break;
                }
                fout = bs_open_output (namebuf, &input_stat);
                if (!fout) {
                    rc = EXECUTION_FAILURE;
                    break;
                }
            }
            if (fwrite (line, 1, (size_t) n, fout) != (size_t) n && !bs_ignorable ()) {
                builtin_error ("%s: %s", bos_qf (namebuf), strerror (errno ? errno : EIO));
                rc = EXECUTION_FAILURE;
                break;
            }
            lines_in_chunk++;
            if (lines_in_chunk >= line_chunk) {
                int failed = bs_close_output (fout, namebuf);
                fout = NULL;
                if (failed) { rc = EXECUTION_FAILURE; break; }
                lines_in_chunk = 0;
                idx++;
            }
        }
        if (fout && bs_close_output (fout, namebuf) < 0) rc = EXECUTION_FAILURE;
        free (line);
    }

    if (ferror (fin)) {
        /* GNU names the input ("-" for standard input): split: DIR: Is a directory */
        int error = errno ? errno : EIO;
        const char *name = from_stdin ? "-" : input;
        /* Equal pieces need the size of the input. */
        if (chunk_n && chunk_mode != 'r') {
            char *q = bos_quotef (name);
            builtin_error ("%s: cannot determine file size: %s", q ? q : name, strerror (error));
            free (q);
        } else
            bos_name_error (name, error);
        rc = EXECUTION_FAILURE;
    }
    if (fclose (fin) == EOF) {
        builtin_error ("close input: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    free (namebuf);
    return rc;
}

char *split_doc[] = {
    "Split a file into pieces (POSIX split).",
    "",
    "    split [-l N | -b SIZE | -C SIZE | -n CHUNKS] [-a SUFLEN] [-d | -x]",
    "          [-e] [-t SEP] [-u] [--verbose] [--additional-suffix=SUFFIX]",
    "          [--filter=COMMAND] [INPUT [PREFIX]]",
    "",
    "    -l N, --lines=N  N lines per piece (default 1000); -N is the same",
    "    -b SIZE, --bytes=SIZE  SIZE bytes per piece; b=512, K=1024, KB=1000, KiB=1024",
    "                Units K, M, G, T, P, E, Z, Y, R, Q; k/m also accepted",
    "    -C SIZE, --line-bytes=SIZE  at most SIZE bytes of whole records per",
    "                piece; a longer record is cut into SIZE-byte pieces",
    "    -n CHUNKS, --number=CHUNKS  N, K/N, l/N, l/K/N, r/N or r/K/N pieces,",
    "                as GNU split; with K, piece K goes to standard output",
    "    -e, --elide-empty-files  do not create empty pieces with -n",
    "    -t SEP, --separator=SEP  record separator for -l, -C and -n l/ r/",
    "                (one byte; '\\0' is NUL)",
    "    -u, --unbuffered  accepted; output is the same",
    "    --verbose   print \"creating file 'NAME'\" before each piece",
    "    -a SUFLEN, --suffix-length=SUFLEN  suffix length (default 2, widened as needed; 0 = default)",
    "    -d, --numeric-suffixes[=FROM]  decimal suffixes (from FROM, default 0)",
    "    -x, --hex-suffixes[=FROM]      hexadecimal suffixes (FROM in hex)",
    "    --additional-suffix=SUFFIX     append SUFFIX (no '/') to every name",
    "    --filter=COMMAND  write each piece to \"$SHELL -c COMMAND\" (default",
    "                /bin/sh) with FILE set to its name; no file is created",
    "",
    "Long options take any unambiguous prefix, as --opt=VALUE or --opt VALUE.",
    "INPUT defaults to stdin (or `-`). Output files are named",
    "PREFIXaa, PREFIXab, ... where PREFIX defaults to `x`.",
    (char *)NULL
};

struct builtin split_struct = {
    "split",
    split_builtin,
    BUILTIN_ENABLED,
    split_doc,
    "split [-l N | -b SIZE | -C SIZE | -n CHUNKS] [-a SUFLEN] [-d|-x] [-e] [-t SEP] [-u] [--verbose] [--additional-suffix=S] [--filter=COMMAND] [INPUT [PREFIX]]",
    0
};
