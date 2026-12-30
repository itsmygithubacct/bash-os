/* SPDX-License-Identifier: MIT */
/* rsync: options, messages, and leaving. Written from the manual of rsync,
   from its behaviour, and from recordings of what two rsyncs send each other;
   no source of that program was used.

   A transfer has a sender on one side, and on the other a generator (it
   compares files and asks for data) and a receiver (it writes files). Each is
   a process of its own, never the shell that runs the command, so all of this
   may keep its state in statics and leave with _exit. */
#ifndef BASHOS_RSYNC_BASE_H
#define BASHOS_RSYNC_BASE_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

#define RS_VERSION "3.5.0"
#define RS_PROTOCOL 32
#define RS_PROTOCOL_MIN 30

/* Exit statuses, as the manual lists them. */
enum {
    RX_OK = 0, RX_SYNTAX = 1, RX_PROTOCOL = 2, RX_FILESELECT = 3, RX_UNSUPPORTED = 4,
    RX_STARTCLIENT = 5, RX_SOCKETIO = 10, RX_FILEIO = 11, RX_STREAMIO = 12,
    RX_MESSAGEIO = 13, RX_IPC = 14, RX_SIGNAL1 = 19, RX_SIGNAL = 20, RX_WAITCHILD = 21,
    RX_MALLOC = 22, RX_PARTIAL = 23, RX_VANISHED = 24, RX_DEL_LIMIT = 25,
    RX_TIMEOUT = 30, RX_CONTIMEOUT = 35
};

/* Kinds of message: the numbers that travel. */
enum {
    M_DATA = 0, M_ERROR_XFER = 1, M_INFO = 2, M_ERROR = 3, M_WARNING = 4,
    M_ERROR_SOCKET = 5, M_LOG = 6, M_CLIENT = 7, M_ERROR_UTF8 = 8, M_REDO = 9,
    M_STATS = 10, M_IO_ERROR = 22, M_IO_TIMEOUT = 33, M_NOOP = 42, M_ERROR_EXIT = 86,
    M_SUCCESS = 100, M_DELETED = 101, M_NO_SEND = 102,
    /* between the receiver and the generator of this program only */
    M_OWN_FLIST = 110, M_OWN_DONE = 111, M_OWN_EOF = 112, M_OWN_TOTALS = 113, M_OWN_PART = 114,
    M_OWN_LATE = 115
};

/* Bits of the error state that both sides share. */
enum { IOERR_GENERAL = 1, IOERR_VANISHED = 2, IOERR_DEL_LIMIT = 4 };

/* --info words. */
enum {
    I_BACKUP, I_COPY, I_DEL, I_FLIST, I_MISC, I_MOUNT, I_NAME, I_NONREG, I_PROGRESS,
    I_REMOVE, I_SKIP, I_STATS, I_SYMSAFE, I_COUNT
};

/* The --debug words that there is output for. */
enum { D_DEL, D_DELTASUM, D_FILTER, D_FLIST, D_COUNT };
#define RS_DEBUG(w) (o.debug[w] ? o.debug[w] > 1 : o.verbose > 1)

enum { DEL_NONE, DEL_BEFORE, DEL_DURING, DEL_DELAY, DEL_AFTER };
enum { DEST_NONE, DEST_COMPARE, DEST_COPY, DEST_LINK };
enum { ZC_AUTO = -1, ZC_NONE, ZC_ZLIB, ZC_ZLIBX, ZC_LZ4, ZC_ZSTD };
enum { CS_AUTO = -1, CS_NONE, CS_MD4, CS_MD5, CS_SHA1, CS_XXH64, CS_XXH3, CS_XXH128 };

typedef struct { char *d; size_t n, cap; } rs_buf;
typedef struct { char **v; int n, cap; } rs_words;

typedef struct rs_map { struct rs_map *next; int kind; uint32_t lo, hi, to; char *pattern; char *to_name; } rs_map;
typedef struct rs_chmod { struct rs_chmod *next; int dirs, files, copy_x; mode_t and, or; } rs_chmod;

static struct {
    int recurse, dirs, links, copy_links, copy_unsafe, safe_links, munge, copy_dirlinks, keep_dirlinks;
    int hard_links, perms, executability, acls, xattrs, owner, group, devices, specials;
    int copy_devices, write_devices, drop_devices;
    int times, atimes, omit_dir_times, omit_link_times, open_noatime, super, numeric_ids;
    int sparse, preallocate, dry_run, whole_file, checksum, one_fs, existing, ignore_existing;
    int update, ignore_times, size_only, modify_window, inplace, append, partial, delay_updates;
    int remove_source, del, del_excluded, del_missing, ignore_missing, force, ignore_errors;
    int max_delete, relative, implied_dirs, backup, mkpath, fuzzy, prune, inc_recurse;
    int compress, compress_kind, compress_level, cvs, from0, old_args, secluded, trust_sender;
    int timeout, contimeout, blocking_io, human, quiet, verbose, eight_bit, itemize, list_only;
    int stderr_mode, outbuf, stats, protocol, fsync, port, ipv, no_motd, block_size;
    int sum_file, sum_flist, have_seed, server, sender, daemon_args;
    uint32_t seed;
    int64_t max_size, min_size, bwlimit;
    time_t stop_at;
    unsigned char info[I_COUNT], info_said[I_COUNT];
    signed char debug[D_COUNT];         /* what --debug said plus one, 0 nothing */
    int dest_kind;
    const char *partial_dir, *backup_dir, *suffix, *temp_dir, *rsh, *rsync_path, *files_from;
    const char *out_format, *server_format, *log_file, *log_format, *password_file, *skip_compress;
    const char *compress_name, *checksum_name, *bind_address, *client_info, *sockopts, *early_input;
    const char *chown, *iconv, *write_batch, *read_batch;
    int only_batch;
    rs_words batch_args;
    rs_words dests, remote_opts;
    rs_map *usermap, *groupmap;
    rs_chmod *chmod;
} o;

static int rs_proto = RS_PROTOCOL;
static int rs_local;                    /* both sides are this program, on this machine */
static int rs_wide_flags = 1;           /* flags of entries have any length */
static int rs_link_times;               /* the server can set the times of links */
static int rs_inc;                      /* the list of files comes in pieces */
static int rs_io_error;                 /* IOERR_ bits */
static int rs_xfer_error;               /* some file did not make it */
static int rs_del_skipped;              /* deletions that --max-delete stopped */
static uint32_t rs_seed;
static int rs_seed_order;               /* 1: the seed goes before the block */
static int rs_am_root;
static uid_t rs_uid;
static char rs_cwd[PATH_MAX + 1];
static pid_t rs_child = -1;             /* the remote shell or the local server */
static pid_t rs_receiver_pid = -1;      /* the generator's other half */
static int rs_flist_dry;                /* 2: dry run into a folder that is not there */
static time_t rs_start;

/* What this process is; the name shows in messages. */
enum { ROLE_START, ROLE_SENDER, ROLE_BEFORE, ROLE_GENERATOR, ROLE_RECEIVER };
static int rs_role = ROLE_START;

static const char *
rs_whoami (void)
{
    switch (rs_role) {
        case ROLE_SENDER: return "sender";
        case ROLE_BEFORE: return "Receiver";
        case ROLE_GENERATOR: return "generator";
        case ROLE_RECEIVER: return "receiver";
        default: return o.server ? "server" : "client";
    }
}

static void rs_keepalive (void);
static void rs_exit (int code, const char *where) __attribute__ ((noreturn));
static void rs_msg (int kind, const char *fmt, ...) __attribute__ ((format (printf, 2, 3)));

static void *
rs_need (void *p)
{
    if (!p) {
        rs_msg (M_ERROR, "[%s] out of memory\n", rs_whoami ());
        rs_exit (RX_MALLOC, "util2.c(89)");
    }
    return p;
}

static void *rs_alloc (size_t n) { return rs_need (calloc (1, n ? n : 1)); }
static char *rs_dup (const char *s) { return rs_need (strdup (s)); }

static char *
rs_fmt (const char *fmt, ...)
{
    va_list ap;
    char *s = NULL;
    va_start (ap, fmt);
    if (vasprintf (&s, fmt, ap) < 0)
        s = NULL;
    va_end (ap);
    return rs_need (s);
}

static void
rs_room (rs_buf *b, size_t more)
{
    if (b->cap - b->n >= more)
        return;
    size_t cap = b->cap ? b->cap : 256;
    while (cap - b->n < more)
        cap *= 2;
    b->d = rs_need (realloc (b->d, cap));
    b->cap = cap;
}

static void
rs_add (rs_buf *b, const void *p, size_t n)
{
    rs_room (b, n + 1);
    if (n)
        memcpy (b->d + b->n, p, n);
    b->n += n;
    b->d[b->n] = 0;
}

static void rs_adds (rs_buf *b, const char *s) { rs_add (b, s, strlen (s)); }

static void
rs_word (rs_words *w, char *s)
{
    if (w->n + 1 >= w->cap) {
        w->cap = w->cap ? 2 * w->cap : 16;
        w->v = rs_need (realloc (w->v, (size_t) w->cap * sizeof *w->v));
    }
    w->v[w->n++] = s;
    w->v[w->n] = NULL;
}

/* Join two parts of a path; an empty or "." first part adds nothing. */
static char *
rs_join (const char *dir, const char *name)
{
    if (!dir || !*dir || !strcmp (dir, "."))
        return rs_dup (name);
    if (!strcmp (name, "."))
        return rs_dup (dir);
    return rs_fmt ("%s%s%s", dir, dir[strlen (dir) - 1] == '/' ? "" : "/", name);
}

/* Drop "//", "/./" and a trailing "/"; with DOTDOT also fold "x/..".
   Nothing left gives ".". */
static void
rs_clean_path (char *path, int dotdot)
{
    char *in = path, *out = path, *floor = path;
    int abs = *path == '/';
    if (abs) {
        out++;
        floor++;
        while (*in == '/')
            in++;
    }
    while (*in) {
        size_t n = strcspn (in, "/");
        int more = in[n] != 0;          /* what is written may cover it */
        if (n == 1 && *in == '.')
            ;
        else if (dotdot && n == 2 && in[0] == '.' && in[1] == '.' && (abs || out > floor)) {
            if (out > floor) {
                out--;
                while (out > floor && out[-1] != '/')
                    out--;
            }
        } else {
            memmove (out, in, n);
            out += n;
            if (dotdot && n == 2 && in[0] == '.' && in[1] == '.')
                floor = out + 1;
            *out++ = '/';
        }
        if (!more)
            break;
        in += n;
        while (*in == '/')
            in++;
    }
    if (out > path + abs)
        out--;
    if (out == path)
        *out++ = '.';
    *out = 0;
}

/* The name of a file for a message: whole, from the root. */
static char *
rs_full (const char *path)
{
    char *s = *path == '/' ? rs_dup (path) : rs_fmt ("%s/%s", strcmp (rs_cwd, "/") ? rs_cwd : "", path);
    rs_clean_path (s, 1);
    return s;
}

/* A number for people: with commas, or with -h in thousands. */
static const char *
rs_num (int64_t n, int decimals, double d)
{
    static char ring[8][64];
    static int at;
    char *s = ring[at++ & 7], t[64], *q = t;
    int human = o.human;
    if (human > 1) {
        double unit = human == 2 ? 1000 : 1024, v = decimals ? d : (double) n;
        if (v >= unit || v <= -unit) {
            static const char units[] = "KMGTP";
            int i = 0;
            v /= unit;
            while ((v >= unit || v <= -unit) && units[i + 1]) {
                v /= unit;
                i++;
            }
            snprintf (s, sizeof ring[0], "%.2f%c", v, units[i]);
            return s;
        }
    }
    if (decimals)
        snprintf (t, sizeof t, "%.*f", decimals, d);
    else
        snprintf (t, sizeof t, "%" PRId64, n);
    if (!human)
        return strcpy (s, t);
    char *w = s;
    if (*q == '-')
        *w++ = *q++;
    size_t digits = strspn (q, "0123456789");
    while (digits) {
        *w++ = *q++;
        if (--digits && digits % 3 == 0)
            *w++ = ',';
    }
    strcpy (w, q);
    return s;
}

static const char *rs_n (int64_t n) { return rs_num (n, 0, 0); }

static const char *
rs_exit_text (int code)
{
    switch (code) {
        case RX_SYNTAX: return "syntax or usage error";
        case RX_PROTOCOL: return "protocol incompatibility";
        case RX_FILESELECT: return "errors selecting input/output files, dirs";
        case RX_UNSUPPORTED: return "requested action not supported";
        case RX_STARTCLIENT: return "error starting client-server protocol";
        case RX_SOCKETIO: return "error in socket IO";
        case RX_FILEIO: return "error in file IO";
        case RX_STREAMIO: return "error in rsync protocol data stream";
        case RX_MESSAGEIO: return "errors with program diagnostics";
        case RX_IPC: return "error in IPC code";
        case 16: return "sibling process crashed";
        case 17: return "sibling process terminated abnormally";
        case RX_SIGNAL1: return "received SIGUSR1";
        case RX_SIGNAL: return "received SIGINT, SIGTERM, or SIGHUP";
        case RX_WAITCHILD: return "waitpid() failed";
        case RX_MALLOC: return "error allocating core memory buffers";
        case RX_PARTIAL: return "some files/attrs were not transferred (see previous errors)";
        case RX_VANISHED: return "some files vanished before they could be transferred";
        case RX_DEL_LIMIT: return "the --max-delete limit stopped deletions";
        case RX_TIMEOUT: return "timeout in data send/receive";
        case RX_CONTIMEOUT: return "timeout waiting for daemon connection";
        case 124: return "remote shell failed";
        case 125: return "remote shell killed";
        case 126: return "remote command could not be run";
        case 127: return "remote command not found";
        default: return "unexplained error";
    }
}

#endif
