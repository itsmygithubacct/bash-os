/* SPDX-License-Identifier: MIT AND ISC */
/* Transfer option bounds and diagnostics adapted from OpenSSH 10.0p1 sftp.c. */
/*
 * Copyright (c) 2001-2004 Damien Miller <djm@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* The client side of SFTP version 3 (draft-ietf-secsh-filexfer-02) with the
   extensions that OpenSSH describes in its PROTOCOL file, for sftp and scp.
   A child runs ssh, or a server of this host, and the messages go through two
   pipes. All of this runs in a process of its own, so every error may end it. */
#ifndef BASHOS_SFTP_CLIENT_H
#define BASHOS_SFTP_CLIENT_H
#include "copy-end.h"
#include "env.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#include "child-wait.h"
#include "command-run.h"
#include "run-apart.h"
#include "sftp-wire.h"
#include "ssh-options.h"

/* ---- messages for the user ---- */

static struct {
    const char *prefix;                 /* "scp: " or nothing */
    int quiet, verbose, meter, crlf;
    unsigned long long bits;            /* the most in a second, or 0 */
    int buffer, requests;               /* chosen by the user, or 0 */
} sf_how = { "", 0, 0, 0, 1, 0, 0, 0 };

static volatile sig_atomic_t sf_interrupted;
static pid_t sf_children[4];

/* Errors end in CR LF, as those of ssh do. */
static void sf_say (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
static void
sf_say (const char *format, ...)
{
    char *text = NULL, *safe;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) >= 0) {
        safe = sf_safe (text, 1);
        dprintf (2, "%s%s\r\n", sf_how.prefix, safe);
        free (safe);
    }
    va_end (args);
    free (text);
}

/* Print something with names in it. */
static void sf_show (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
static void
sf_show (const char *format, ...)
{
    char *text = NULL, *safe;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) >= 0) {
        safe = sf_safe (text, 0);
        fputs (safe, stdout);
        free (safe);
    }
    va_end (args);
    free (text);
}

static void
sf_quit (int status)
{
    fflush (stdout);
    for (int i = 0; i < 4; i++)
        if (sf_children[i] > 0)
            kill (sf_children[i], SIGTERM);
    _exit (status);
}

/* The file that is written over now, if it had something before. */
static const char *volatile sf_target;

static void
sf_mixed (void)
{
    const char *name = sf_target;
    sf_target = NULL;
    if (name)
        sf_say (CE_MIXED_TEXT, name);
}

static void sf_die (const char *format, ...) __attribute__ ((noreturn, format (printf, 1, 2)));
static void
sf_die (const char *format, ...)
{
    char *text = NULL;
    va_list args;
    va_start (args, format);
    if (vasprintf (&text, format, args) >= 0)
        sf_say ("%s", text);
    va_end (args);
    sf_mixed ();
    sf_quit (255);
    _exit (255);
}

static void
sf_cut (int wrong)
{
    sf_die (wrong ? "Bad string in message" : "Received message that is too short");
}

/* ---- the connection ---- */

enum { SF_X_POSIX_RENAME = 1, SF_X_STATVFS = 2, SF_X_HARDLINK = 4, SF_X_FSYNC = 8, SF_X_LSETSTAT = 16, SF_X_LIMITS = 32, SF_X_EXPAND = 64,
       SF_X_COPY = 128, SF_X_NAMES = 256 };
enum { SF_DEPTH = 64 };

struct sf_conn {
    int in, out;
    pid_t pid;
    unsigned id, version, extensions;
    size_t read_size, write_size;
    int requests;
    int true_sizes;             /* a size it gave was tried and is right */
};

struct sf_entry { char *name; struct sf_attr a; };
struct sf_list { struct sf_entry *e; size_t n; };

static const char *
sf_error (unsigned code)
{
    static const char *const texts[] = { "No error", "End of file", "No such file or directory", "Permission denied", "Failure",
                                         "Bad message", "No connection", "Connection lost", "Operation unsupported" };
    return code < 9 ? texts[code] : "Unknown status";
}

static void
sf_closed (void)
{
    sf_die ("Connection closed");
}

/* Keep to the limit of the user: sleep until N more bytes are in time. */
static void
sf_slow_down (size_t n)
{
    static struct timespec start;
    static uint64_t sent;
    struct timespec now;
    if (!sf_how.bits)
        return;
    clock_gettime (CLOCK_MONOTONIC, &now);
    if (!sent)
        start = now;
    sent += n;
    double due = sent * 8.0 / sf_how.bits, passed = now.tv_sec - start.tv_sec + (now.tv_nsec - start.tv_nsec) / 1e9;
    if (due > passed + 0.01) {
        struct timespec nap = { due - passed, 0 };
        nap.tv_nsec = (due - passed - nap.tv_sec) * 1e9;
        nanosleep (&nap, NULL);
    } else if (passed > due + 1) {              /* a pause is no credit */
        sent = 0;
    }
}

static void
sf_send (struct sf_conn *c, struct sf_buf *b)
{
    unsigned char head[4] = { b->n >> 24, b->n >> 16, b->n >> 8, b->n };
    const unsigned char *parts[2] = { head, b->p };
    size_t sizes[2] = { 4, b->n };
    for (int i = 0; i < 2; i++)
        for (size_t at = 0; at < sizes[i];) {
            ssize_t k = write (c->out, parts[i] + at, sizes[i] - at);
            if (k < 0 && errno == EINTR)
                continue;
            if (k <= 0)
                sf_closed ();
            at += k;
        }
    b->n = 0;
}

static void
sf_read_all (int fd, unsigned char *p, size_t n)
{
    while (n) {
        ssize_t k = read (fd, p, n);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0)
            sf_closed ();
        p += k;
        n -= k;
    }
}

/* The next message, without its length. Returns the type. */
static int
sf_receive (struct sf_conn *c, struct sf_buf *b)
{
    unsigned char head[4];
    sf_read_all (c->in, head, 4);
    size_t n = (size_t) head[0] << 24 | head[1] << 16 | head[2] << 8 | head[3];
    if (n > SF_MOST)
        sf_die ("Received message too long %lu\r\nEnsure the remote shell produces no output for non-interactive sessions.", (unsigned long) n);
    if (n < 1)
        sf_die ("Received message that is too short");
    if (b->cap < n)
        b->p = xrealloc (b->p, b->cap = n);
    sf_read_all (c->in, b->p, n);
    b->n = n;
    b->at = 1;
    return b->p[0];
}

static struct sf_buf
sf_begin (struct sf_conn *c, int type)
{
    struct sf_buf b = { 0 };
    sf_put_number (&b, type, 1);
    sf_put_number (&b, ++c->id, 4);
    return b;
}

/* Send a request and wait for its answer in B. */
static int
sf_ask (struct sf_conn *c, struct sf_buf *b)
{
    unsigned id = c->id;
    sf_send (c, b);
    int type = sf_receive (c, b);
    unsigned got = sf_get_number (b, 4);
    if (got != id)
        sf_die ("ID mismatch (%u != %u)", got, id);
    return type;
}

/* The same for a request that only has a status as its answer. */
static unsigned
sf_ask_status (struct sf_conn *c, struct sf_buf *b)
{
    int type = sf_ask (c, b);
    if (type != SF_STATUS)
        sf_die ("Expected SSH2_FXP_STATUS(%u) packet, got %u", SF_STATUS, type);
    unsigned status = sf_get_number (b, 4);
    free (b->p);
    return status;
}

static int
sf_is_dir (const struct sf_attr *a)
{
    return a->flags & SF_HAS_MODE && S_ISDIR (a->mode);
}

/* Take the child along when this process is told to end. */
static void
sf_killed (int number)
{
    static const char rest[] = " is incomplete: old data can follow the new\r\n";
    const char *name = sf_target;
    (void) number;
    if (name && write (2, name, strlen (name)) >= 0 && write (2, rest, sizeof rest - 1) < 0)
        name = NULL;
    for (int i = 0; i < 4; i++)
        if (sf_children[i] > 0) {
            kill (sf_children[i], SIGTERM);
            waitpid (sf_children[i], NULL, 0);
        }
    _exit (1);
}

/* Run a program with two pipes as its input and output. */
static void
sf_start (struct sf_conn *c, char **argv, const char *before, int keep_going)
{
    int to[2], from[2];
    memset (c, 0, sizeof *c);
    if (pipe2 (to, O_CLOEXEC) < 0 || pipe2 (from, O_CLOEXEC) < 0)
        sf_die ("pipe: %s", strerror (errno));
    fflush (stdout);
    if ((c->pid = fork ()) < 0)
        sf_die ("fork: %s", strerror (errno));
    if (!c->pid) {
        bos_prepare_child ();
        /* ^C is for the command that runs, not for the connection. */
        signal (SIGINT, keep_going ? SIG_IGN : SIG_DFL);
        signal (SIGTERM, SIG_DFL);
        signal (SIGPIPE, SIG_DFL);
        signal (SIGCHLD, SIG_DFL);
        if (dup2 (to[0], 0) < 0 || dup2 (from[1], 1) < 0)
            _exit (1);
        close (to[1]);
        close (from[0]);
        bos_run_program (argv[0], argv, NULL);
        bos_exec_program (argv[0], argv, NULL, 1);
        dprintf (2, "%s%s: %s\n", before, argv[0], strerror (errno));
        _exit (1);
    }
    close (to[0]);
    close (from[1]);
    c->in = from[0];
    c->out = to[1];
    for (int i = 0; i < 4; i++)
        if (sf_children[i] <= 0) {
            sf_children[i] = c->pid;
            break;
        }
}

/* End the connection. Returns the status of the child. */
static int
sf_end (struct sf_conn *c)
{
    int status = 0;
    if (c->pid <= 0)
        return 0;
    close (c->in);
    close (c->out);
    while (waitpid (c->pid, &status, 0) < 0 && errno == EINTR)
        ;
    for (int i = 0; i < 4; i++)
        if (sf_children[i] == c->pid)
            sf_children[i] = 0;
    c->pid = 0;
    return WIFEXITED (status) ? WEXITSTATUS (status) : 128 + WTERMSIG (status);
}

static void
sf_hello (struct sf_conn *c)
{
    static const struct { const char *name, *version; int bit; } known[] = {
        { "posix-rename@openssh.com", "1", SF_X_POSIX_RENAME }, { "statvfs@openssh.com", "2", SF_X_STATVFS },
        { "hardlink@openssh.com", "1", SF_X_HARDLINK }, { "fsync@openssh.com", "1", SF_X_FSYNC },
        { "lsetstat@openssh.com", "1", SF_X_LSETSTAT }, { "limits@openssh.com", "1", SF_X_LIMITS },
        { "expand-path@openssh.com", "1", SF_X_EXPAND }, { "copy-data", "1", SF_X_COPY },
        { "users-groups-by-id@openssh.com", "1", SF_X_NAMES } };
    struct sf_buf b = { 0 };
    sf_put_number (&b, SF_INIT, 1);
    sf_put_number (&b, 3, 4);
    sf_send (c, &b);
    int type = sf_receive (c, &b);
    if (type != SF_VERSION)
        sf_die ("Invalid packet back from SSH2_FXP_INIT (type %u)", type);
    c->version = sf_get_number (&b, 4);
    while (b.at < b.n) {
        char *name = sf_get_text (&b), *version = sf_get_text (&b);
        for (size_t i = 0; i < sizeof known / sizeof *known; i++)
            if (!strcmp (known[i].name, name) && !strcmp (known[i].version, version))
                c->extensions |= known[i].bit;
        free (name);
        free (version);
    }
    c->requests = sf_how.requests ? sf_how.requests : 64;
    c->read_size = c->write_size = sf_how.buffer ? sf_how.buffer : 32768;
    if (c->extensions & SF_X_LIMITS) {
        b.n = 0;
        sf_put_number (&b, SF_EXTENDED, 1);
        sf_put_number (&b, ++c->id, 4);
        sf_put_text (&b, "limits@openssh.com");
        if (sf_ask (c, &b) == SF_EXTENDED_REPLY) {
            sf_get_number (&b, 8);
            uint64_t most_read = sf_get_number (&b, 8), most_write = sf_get_number (&b, 8), handles = sf_get_number (&b, 8);
            if (most_read && (!sf_how.buffer || most_read < c->read_size))
                c->read_size = most_read < SF_MOST - 1024 ? most_read : SF_MOST - 1024;
            if (most_write && (!sf_how.buffer || most_write < c->write_size))
                c->write_size = most_write < SF_MOST - 1024 ? most_write : SF_MOST - 1024;
            (void) handles;
        }
    }
    if (c->read_size > SF_MOST - 1024)
        c->read_size = SF_MOST - 1024;
    free (b.p);
}

/* ---- single requests ---- */

static inline unsigned
sf_path_request (struct sf_conn *c, int type, const char *path)
{
    struct sf_buf b = sf_begin (c, type);
    sf_put_text (&b, path);
    return sf_ask_status (c, &b);
}

/* What a file is. TYPE is SF_STAT or SF_LSTAT. Returns 0 when there. */
/* What is known of a file by its name, or by its handle for SF_FSTAT. */
static unsigned
sf_ask_attr (struct sf_conn *c, int type, const void *name, size_t n, struct sf_attr *a)
{
    struct sf_buf b = sf_begin (c, type);
    sf_put_data (&b, name, n);
    int answer = sf_ask (c, &b);
    unsigned status = 0;
    if (answer == SF_STATUS) {
        status = sf_get_number (&b, 4);
        if (!status)
            status = SF_FAILURE;
    } else if (answer != SF_ATTRS)
        sf_die ("Expected SSH2_FXP_ATTRS(%u) packet, got %u", SF_ATTRS, answer);
    else
        *a = sf_get_attr (&b);
    free (b.p);
    return status;
}

static int
sf_look (struct sf_conn *c, int type, const char *path, struct sf_attr *a, int quiet)
{
    unsigned status = sf_ask_attr (c, type, path, strlen (path), a);
    if (status && (!quiet || (sf_how.verbose && *sf_how.prefix)))
        sf_say ("%sstat remote: %s", quiet ? "debug1: " : "", sf_error (status));
    return status ? -1 : 0;
}

static int
sf_remote_dir (struct sf_conn *c, const char *path)
{
    struct sf_attr a;
    return !sf_look (c, SF_STAT, path, &a, 1) && sf_is_dir (&a);
}

static int
sf_set (struct sf_conn *c, const char *path, const struct sf_attr *a, int link)
{
    if (link && !(c->extensions & SF_X_LSETSTAT)) {
        sf_say ("Server does not support lsetstat@openssh.com extension");
        return -1;
    }
    struct sf_buf b = sf_begin (c, link ? SF_EXTENDED : SF_SETSTAT);
    if (link)
        sf_put_text (&b, "lsetstat@openssh.com");
    sf_put_text (&b, path);
    sf_put_attr (&b, a);
    unsigned status = sf_ask_status (c, &b);
    if (status)
        sf_say ("remote %ssetstat \"%s\": %s", link ? "l" : "", path, sf_error (status));
    return status ? -1 : 0;
}

static int
sf_set_handle (struct sf_conn *c, const struct sf_buf *handle, const struct sf_attr *a)
{
    struct sf_buf b = sf_begin (c, SF_FSETSTAT);
    sf_put_data (&b, handle->p, handle->n);
    sf_put_attr (&b, a);
    unsigned status = sf_ask_status (c, &b);
    if (status)
        sf_say ("remote fsetstat: %s", sf_error (status));
    return status ? -1 : 0;
}

static int
sf_mkdir (struct sf_conn *c, const char *path, unsigned mode, int quiet)
{
    struct sf_buf b = sf_begin (c, SF_MKDIR);
    struct sf_attr a = { .flags = SF_HAS_MODE, .mode = mode };
    sf_put_text (&b, path);
    sf_put_attr (&b, &a);
    unsigned status = sf_ask_status (c, &b);
    if (status && !quiet)
        sf_say ("remote mkdir \"%s\": %s", path, sf_error (status));
    return status ? -1 : 0;
}

/* The full name of PATH on the server, or NULL. EXPAND also takes "~". */
static char *
sf_real (struct sf_conn *c, const char *path, int expand)
{
    struct sf_buf b = sf_begin (c, expand ? SF_EXTENDED : SF_REALPATH);
    if (expand)
        sf_put_text (&b, "expand-path@openssh.com");
    sf_put_text (&b, path);
    int answer = sf_ask (c, &b);
    char *name = NULL;
    if (answer == SF_STATUS) {
        unsigned status = sf_get_number (&b, 4);
        char *why = b.at < b.n ? sf_get_text (&b) : savestring ("");
        sf_say ("%s %s: %s", expand ? "expand" : "realpath", path, *why ? why : sf_error (status));
        free (why);
    } else if (answer != SF_NAME)
        sf_die ("Expected SSH2_FXP_NAME(%u) packet, got %u", SF_NAME, answer);
    else if (sf_get_number (&b, 4) != 1)
        sf_die ("Got multiple names from %s", expand ? "SSH_FXP_EXTENDED" : "SSH_FXP_REALPATH");
    else
        name = sf_get_text (&b);
    free (b.p);
    return name;
}

/* Take the handle from the answer to B. Returns the status when there is none. */
static unsigned
sf_take_handle (struct sf_conn *c, struct sf_buf *b, struct sf_buf *handle)
{
    int answer = sf_ask (c, b);
    unsigned status = 0;
    memset (handle, 0, sizeof *handle);
    if (answer == SF_STATUS) {
        if (!(status = sf_get_number (b, 4)))
            status = SF_FAILURE;
    } else if (answer != SF_HANDLE)
        sf_die ("Expected SSH2_FXP_HANDLE(%u) packet, got %u", SF_HANDLE, answer);
    else {
        size_t n;
        const unsigned char *p = sf_get_data (b, &n);
        sf_put (handle, p, n);
    }
    free (b->p);
    return status;
}

static unsigned
sf_open (struct sf_conn *c, const char *path, unsigned how, const struct sf_attr *a, struct sf_buf *handle)
{
    static const struct sf_attr none;
    struct sf_buf b = sf_begin (c, SF_OPEN);
    sf_put_text (&b, path);
    sf_put_number (&b, how, 4);
    sf_put_attr (&b, a ? a : &none);
    return sf_take_handle (c, &b, handle);
}

static unsigned
sf_close (struct sf_conn *c, struct sf_buf *handle)
{
    struct sf_buf b = sf_begin (c, SF_CLOSE);
    sf_put_data (&b, handle->p, handle->n);
    unsigned status = sf_ask_status (c, &b);
    free (handle->p);
    handle->p = NULL;
    if (status)
        sf_say ("close remote: %s", sf_error (status));
    return status;
}

static void
sf_free_list (struct sf_list *l)
{
    for (size_t i = 0; i < l->n; i++)
        free (l->e[i].name);
    free (l->e);
    memset (l, 0, sizeof *l);
}

static void
sf_add (struct sf_list *l, char *name, const struct sf_attr *a)
{
    if (!(l->n % 64))
        l->e = xrealloc (l->e, (l->n + 64) * sizeof *l->e);
    l->e[l->n++] = (struct sf_entry) { name, *a };
}

/* The files in a folder, in the order of the server. */
static int
sf_read_dir (struct sf_conn *c, const char *path, struct sf_list *l, int quiet)
{
    struct sf_buf b = sf_begin (c, SF_OPENDIR), handle;
    memset (l, 0, sizeof *l);
    sf_put_text (&b, path);
    unsigned status = sf_take_handle (c, &b, &handle);
    if (status) {
        if (!quiet)
            sf_say ("remote readdir(\"%s\"): %s", path, sf_error (status));
        return -1;
    }
    while (!sf_interrupted) {
        b = sf_begin (c, SF_READDIR);
        sf_put_data (&b, handle.p, handle.n);
        int answer = sf_ask (c, &b);
        if (answer == SF_STATUS) {
            status = sf_get_number (&b, 4);
            free (b.p);
            break;
        }
        if (answer != SF_NAME)
            sf_die ("Expected SSH2_FXP_NAME(%u) packet, got %u", SF_NAME, answer);
        unsigned count = sf_get_number (&b, 4);
        /* Two string lengths and the attribute flags require at least 12 bytes. */
        if (count > (b.n - b.at) / 12)
            sf_die ("%s: nonsensical number of entries", path);
        if (!count) {
            free (b.p);
            break;
        }
        while (count--) {
            char *name = sf_get_text (&b);
            free (sf_get_text (&b));
            struct sf_attr a = sf_get_attr (&b);
            /* A name is one name: nothing may lead out of the folder. */
            if (strchr (name, '/')) {
                sf_say ("Server sent suspect path \"%s\" during readdir of \"%s\"", name, path);
                free (name);
            } else
                sf_add (l, name, &a);
        }
        free (b.p);
    }
    sf_close (c, &handle);
    if (status && status != SF_EOF) {
        if (!quiet)
            sf_say ("reading directory \"%s\": %s", path, sf_error (status));
        sf_free_list (l);
        return -1;
    }
    return 0;
}

/* ---- names ---- */

static char *
sf_join (const char *a, const char *b)
{
    size_t n = strlen (a);
    return sf_fmt ("%s%s%s", a, n && a[n - 1] != '/' ? "/" : "", b);
}

static inline char *
sf_absolute (const char *path, const char *cwd)
{
    return *path == '/' || !cwd ? savestring (path) : sf_join (cwd, path);
}

/* The last part of a name, without slashes behind it. */
static char *
sf_base (const char *path)
{
    size_t n = strlen (path);
    while (n > 1 && path[n - 1] == '/')
        n--;
    size_t at = n;
    while (at && path[at - 1] != '/')
        at--;
    if (at == n)                        /* only a slash, or nothing */
        return savestring (n ? "/" : ".");
    return strndup (path + at, n - at);
}

/* Take the backslashes out of a pattern without special characters. */
static char *
sf_plain (const char *text)
{
    char *out = xmalloc (strlen (text) + 1), *to = out;
    for (; *text; text++) {
        if (*text == '\\' && text[1])
            text++;
        *to++ = *text;
    }
    *to = 0;
    return out;
}

static int
sf_magic (const char *text)
{
    for (; *text; text++) {
        if (*text == '\\' && text[1])
            text++;
        else if (strchr ("*?[", *text))
            return 1;
    }
    return 0;
}

enum { SF_MARK = 1, SF_SORT = 2, SF_BRACES = 4 };
struct sf_found { struct sf_list l; int matched, how; };

static int
sf_compare (const void *a, const void *b)
{
    return strcmp (((const struct sf_entry *) a)->name, ((const struct sf_entry *) b)->name);
}

static int
sf_glob_look (struct sf_conn *c, const char *path, struct sf_attr *a, int follow)
{
    struct stat st;
    if (c)
        return sf_look (c, follow ? SF_STAT : SF_LSTAT, path, a, 1);
    if (follow ? stat (path, &st) : lstat (path, &st))
        return -1;
    *a = sf_attr_of (&st);
    return 0;
}

static int
sf_glob_dir (struct sf_conn *c, const char *path, struct sf_list *l)
{
    static const struct sf_attr none;
    if (c)
        return sf_read_dir (c, *path ? path : ".", l, 0);
    memset (l, 0, sizeof *l);
    DIR *d = opendir (*path ? path : ".");
    if (!d)
        return -1;
    for (struct dirent *e; (e = readdir (d));)
        sf_add (l, savestring (e->d_name), &none);
    closedir (d);
    return 0;
}

/* Go on with REST of a pattern below DONE. */
static void
sf_glob_step (struct sf_conn *c, const char *done, const char *rest, struct sf_found *f)
{
    size_t slashes = strspn (rest, "/");
    char *start = sf_fmt ("%s%.*s", done, (int) slashes, rest);
    rest += slashes;
    size_t n = strcspn (rest, "/");
    if (!n) {                           /* the end: is it there? */
        struct sf_attr a, to;
        if (!sf_glob_look (c, start, &a, 0)) {
            int followed = !sf_glob_look (c, start, &to, 1);
            size_t len = strlen (start);
            char *name = f->how & SF_MARK && followed && sf_is_dir (&to) && start[len - 1] != '/' ? sf_fmt ("%s/", start) : savestring (start);
            sf_add (&f->l, name, followed ? &to : &a);
            f->matched++;
        }
        free (start);
        return;
    }
    char *part = xmalloc (2 * n + 1), *to = part;
    for (size_t i = 0; i < n; i++) {
        *to++ = rest[i];
        if (rest[i] == '\\' && i + 1 < n)
            *to++ = rest[++i];
        else if (rest[i] == '[' && i + 1 < n && rest[i + 1] == '^')
            *to++ = '\\';                /* only "!" turns a set around */
    }
    *to = 0;
    if (!sf_magic (part)) {
        char *plain = sf_plain (part), *next = sf_fmt ("%s%s", start, plain);
        sf_glob_step (c, next, rest + n, f);
        free (next);
        free (plain);
    } else {
        struct sf_list l;
        if (!sf_glob_dir (c, start, &l)) {
            for (size_t i = 0; i < l.n && !sf_interrupted; i++)
                if (!fnmatch (part, l.e[i].name, FNM_PERIOD)) {
                    char *next = sf_fmt ("%s%s", start, l.e[i].name);
                    sf_glob_step (c, next, rest + n, f);
                    free (next);
                }
            sf_free_list (&l);
        }
    }
    free (part);
    free (start);
}

/* Take the first {a,b} apart, or look for the names of the pattern. */
static void
sf_glob_braces (struct sf_conn *c, const char *pattern, struct sf_found *f)
{
    for (const char *p = pattern; *p; p++) {
        if (*p == '\\' && p[1]) {
            p++;
            continue;
        }
        if (*p != '{' || p[1] == '}' || !(f->how & SF_BRACES))
            continue;
        const char *end = NULL, *q = p + 1;
        int depth = 1;
        for (; *q && depth; q++) {
            if (*q == '\\' && q[1])
                q++;
            else if (*q == '{')
                depth++;
            else if (*q == '}' && !--depth)
                end = q;
        }
        if (!end)
            break;
        const char *from = p + 1;
        for (q = from, depth = 0; q <= end; q++) {
            if (*q == '\\' && q < end)
                q++;
            else if (*q == '{')
                depth++;
            else if (*q == '}' && q < end)
                depth--;
            else if ((*q == ',' && !depth) || q == end) {
                char *one = sf_fmt ("%.*s%.*s%s", (int) (p - pattern), pattern, (int) (q - from), from, end + 1);
                sf_glob_braces (c, one, f);
                free (one);
                from = q + 1;
            }
        }
        return;
    }
    size_t before = f->l.n;
    sf_glob_step (c, "", pattern, f);
    if (f->how & SF_SORT && f->l.n > before + 1)
        qsort (f->l.e + before, f->l.n - before, sizeof *f->l.e, sf_compare);
}

/* The names that PATTERN stands for, with SF_MARK folders with a slash. C is
   NULL for the files here. Without a match the pattern itself is in the list. */
static struct sf_found
sf_glob (struct sf_conn *c, const char *pattern, int how)
{
    static const struct sf_attr none;
    struct sf_found f = { .how = how };
    sf_glob_braces (c, pattern, &f);
    if (!f.l.n)
        sf_add (&f.l, sf_plain (pattern), &none);
    return f;
}

static int
sf_ends_in_slash (const char *name)
{
    size_t n = strlen (name);
    return n && name[n - 1] == '/';
}

static int
sf_local_dir (const char *path)
{
    struct stat st;
    return !stat (path, &st) && S_ISDIR (st.st_mode);
}

/* ---- the meter ---- */

static struct {
    char *name;
    uint64_t start, now, end, last;     /* bytes */
    struct timespec began, shown;
    double speed;
    int on;
} sf_bar;
static volatile sig_atomic_t sf_bar_due;

static int
sf_width (int fd)
{
    struct winsize w;
    return !ioctl (fd, TIOCGWINSZ, &w) && w.ws_col ? w.ws_col : 80;
}

static double
sf_since (const struct timespec *t)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    return now.tv_sec - t->tv_sec + (now.tv_nsec - t->tv_nsec) / 1e9;
}

/* Is this process the one that the terminal listens to? */
static int
sf_bar_wanted (void)
{
    return sf_how.meter && isatty (1) && getpgrp () == tcgetpgrp (1);
}

static void
sf_bar_draw (int last)
{
    static const char units[] = " KMGTPE";
    double passed = sf_since (&sf_bar.shown), all = sf_since (&sf_bar.began);
    uint64_t size = sf_bar.now, done = sf_bar.now - sf_bar.start;
    int unit = 0, width = sf_width (1);
    if (last)
        sf_bar.speed = all > 0 ? done / all : done;
    else if (passed > 0) {
        double now = (sf_bar.now - sf_bar.last) / passed;
        sf_bar.speed = sf_bar.speed ? sf_bar.speed * 0.9 + now * 0.1 : now;
    }
    sf_bar.last = sf_bar.now;
    clock_gettime (CLOCK_MONOTONIC, &sf_bar.shown);
    int percent = sf_bar.end ? sf_bar.now >= sf_bar.end ? 100 : (int) (100.0 * sf_bar.now / sf_bar.end) : 100;
    char line[600];
    int room = width - 35, n = 0;
    line[0] = 0;
    if (room > 0)
        n = snprintf (line, 400, "\r%-*.*s", room > 380 ? 380 : room, room > 380 ? 380 : room, sf_bar.name);
    for (; size >= 10000 && unit < 6; unit++)
        size = (size + 512) / 1024;
    n += snprintf (line + n, sizeof line - n, " %3d%% %4llu%c%s ", percent, (unsigned long long) size, units[unit], unit ? "B" : " ");
    uint64_t rate = sf_bar.speed * 100;
    for (unit = 0; (rate >= 100 * 1000 || !unit) && unit < 6; unit++)
        rate = (rate + 512) / 1024;
    n += snprintf (line + n, sizeof line - n, "%3llu.%1llu%cB/s ", (unsigned long long) (rate + 5) / 100,
                   (unsigned long long) (rate + 5) / 10 % 10, units[unit]);
    uint64_t left = sf_bar.end > sf_bar.now ? sf_bar.end - sf_bar.now : 0;
    if (!last && !sf_bar.speed)
        n += snprintf (line + n, sizeof line - n, "  --:-- ETA");
    else {
        unsigned long seconds = last ? (unsigned long) all : (unsigned long) (left / sf_bar.speed);
        if (seconds >= 3600)
            n += snprintf (line + n, sizeof line - n, "%lu:%02lu:%02lu", seconds / 3600, seconds / 60 % 60, seconds % 60);
        else
            n += snprintf (line + n, sizeof line - n, "  %02lu:%02lu", seconds / 60, seconds % 60);
        n += snprintf (line + n, sizeof line - n, last ? "    " : " ETA");
    }
    if (write (1, line, n) < 0)
        return;
}

static void
sf_bar_tick (int number)
{
    (void) number;
    sf_bar_due = 1;
}

static void
sf_bar_start (const char *path, uint64_t from, uint64_t size)
{
    sf_bar.on = 0;
    if (!sf_bar_wanted ())
        return;
    fflush (stdout);
    free (sf_bar.name);
    sf_bar.name = sf_base (path);
    for (char *p = sf_bar.name; *p; p++)
        if ((unsigned char) *p < 32 || *p == 127)
            *p = '?';
    sf_bar.start = sf_bar.now = sf_bar.last = from;
    sf_bar.end = size;
    sf_bar.speed = 0;
    clock_gettime (CLOCK_MONOTONIC, &sf_bar.began);
    sf_bar.shown = sf_bar.began;
    sf_bar.on = 1;
    sf_bar_draw (0);
    struct sigaction act = { .sa_handler = sf_bar_tick, .sa_flags = SA_RESTART };
    sigaction (SIGALRM, &act, NULL);
    struct itimerval second = { { 1, 0 }, { 1, 0 } };
    sf_bar_due = 0;
    setitimer (ITIMER_REAL, &second, NULL);
}

static void
sf_bar_move (size_t n)
{
    sf_bar.now += n;
    if (sf_bar.on && sf_bar_due) {
        sf_bar_due = 0;
        sf_bar_draw (0);
    }
}

static void
sf_bar_stop (void)
{
    struct itimerval none = { { 0, 0 }, { 0, 0 } };
    if (!sf_bar.on)
        return;
    setitimer (ITIMER_REAL, &none, NULL);
    signal (SIGALRM, SIG_DFL);
    if (sf_bar.now != sf_bar.end || sf_bar.end)
        sf_bar_draw (1);
    if (write (1, "\n", 1) < 0)
        return;
    sf_bar.on = 0;
}

/* ---- transfers ---- */

enum { SF_PRESERVE = 1, SF_RESUME = 2, SF_SYNC = 4, SF_FOLLOW = 16, SF_TELL = 32,
       SF_ELSEWHERE = 64 };             /* there is no file yet where it goes */

struct sf_request { unsigned id; uint64_t at; size_t n; };

struct sf_sink {
    int fd;                             /* a file here, or -1 */
    struct sf_conn *to;                 /* a file there */
    struct sf_buf handle;
    int waiting;                        /* answers to come from there */
    unsigned status;
    int error;
    const char *path;                   /* there: opened with the first data, */
    const struct sf_attr *new;          /* with these attributes */
};

static struct ce_side
sf_side (const struct sf_attr *a)
{
    return (struct ce_side) { .has_size = !!(a->flags & SF_HAS_SIZE), .has_time = !!(a->flags & SF_HAS_TIMES),
                              .size = a->size, .time = a->mtime };
}

/* A side here, or there by its name or handle; without an answer nothing is
   known of it. */
static struct ce_side
sf_side_here (int fd)
{
    struct stat st;
    struct sf_attr a = { 0 };
    if (!fstat (fd, &st))
        a = sf_attr_of (&st);
    return sf_side (&a);
}

static struct ce_side
sf_side_there (struct sf_conn *c, int type, const void *name, size_t n)
{
    struct sf_attr a = { 0 };
    if (sf_ask_attr (c, type, name, n, &a))
        a.flags = 0;
    return sf_side (&a);
}

/* How much a file there has before it is written over. */
static inline uint64_t
sf_old_size (struct sf_conn *c, const char *path)
{
    struct sf_attr a;
    unsigned status = sf_ask_attr (c, SF_STAT, path, strlen (path), &a);
    return status == SF_NO_FILE ? 0 : status || !(a.flags & SF_HAS_SIZE) ? UINT64_MAX : a.size;
}

/* The same for a file that is written over, where a size that is wrong would
   leave old bytes: until the server has proven itself, any there is counts as
   longer than all we have. */
static uint64_t
sf_had (struct sf_conn *c, const char *path)
{
    struct sf_attr a;
    unsigned status = sf_ask_attr (c, SF_STAT, path, strlen (path), &a);
    return status == SF_NO_FILE ? 0 : status || !(a.flags & SF_HAS_SIZE) || !c->true_sizes ? UINT64_MAX : a.size;
}

static void
sf_ask_read (struct sf_conn *c, const struct sf_buf *handle, struct sf_request *r)
{
    struct sf_buf b = sf_begin (c, SF_READ);
    r->id = c->id;
    sf_put_data (&b, handle->p, handle->n);
    sf_put_number (&b, r->at, 8);
    sf_put_number (&b, r->n, 4);
    sf_send (c, &b);
    free (b.p);
}

static void
sf_ask_write (struct sf_conn *c, const struct sf_buf *handle, uint64_t at, const void *data, size_t n)
{
    struct sf_buf b = sf_begin (c, SF_WRITE);
    sf_put_data (&b, handle->p, handle->n);
    sf_put_number (&b, at, 8);
    sf_put_data (&b, data, n);
    sf_send (c, &b);
    free (b.p);
}

/* Take the answer to a write. */
static void
sf_take_written (struct sf_conn *c, int *waiting, unsigned *status)
{
    static struct sf_buf b;
    int answer = sf_receive (c, &b);
    sf_get_number (&b, 4);
    if (answer != SF_STATUS)
        sf_die ("Expected SSH2_FXP_STATUS(%d) packet, got %d", SF_STATUS, answer);
    unsigned got = sf_get_number (&b, 4);
    if (got && !*status)
        *status = got;
    --*waiting;
}

/* The source can be read: open the target there. */
static void
sf_sink_begin (struct sf_sink *s)
{
    if (!s->path || s->status)
        return;
    if ((s->status = sf_open (s->to, s->path, SF_FOR_WRITE | SF_CREATE, s->new, &s->handle)))
        sf_say ("dest open \"%s\": %s", s->path, sf_error (s->status));
    else
        s->path = NULL;
}

static void
sf_sink_put (struct sf_sink *s, uint64_t at, const unsigned char *p, size_t n)
{
    if (s->to) {
        sf_sink_begin (s);
        while (n && !s->status) {
            size_t part = n < s->to->write_size ? n : s->to->write_size;
            sf_ask_write (s->to, &s->handle, at, p, part);
            if (++s->waiting >= s->to->requests)
                sf_take_written (s->to, &s->waiting, &s->status);
            at += part;
            p += part;
            n -= part;
        }
        return;
    }
    while (n && !s->error) {
        ssize_t k = pwrite (s->fd, p, n, at);
        if (k < 0 && errno == EINTR)
            continue;
        if (k <= 0) {
            s->error = k ? errno : EIO;
            break;
        }
        at += k;
        p += k;
        n -= k;
    }
}

/* Read an open file from START on with many requests at once. Returns the
   status; *END is up to where all bytes are there. */
static unsigned
sf_stream (struct sf_conn *c, const struct sf_buf *handle, uint64_t start, uint64_t size, struct sf_sink *s, uint64_t *end)
{
    struct sf_request *r = xmalloc (c->requests * sizeof *r);
    struct sf_buf b = { 0 };
    int n = 0, most = 1;
    unsigned status = 0;
    uint64_t next = start, stop = UINT64_MAX, reached = start;
    while (n || most) {
        if (sf_interrupted || s->error || s->status)
            most = 0;
        for (; n < most; n++) {
            r[n].at = next;
            r[n].n = c->read_size;
            next += c->read_size;
            sf_ask_read (c, handle, &r[n]);
        }
        if (!n)
            break;
        int answer = sf_receive (c, &b), i = 0;
        unsigned id = sf_get_number (&b, 4);
        while (i < n && r[i].id != id)
            i++;
        if (i == n)
            sf_die ("Unexpected reply %u", id);
        if (answer == SF_STATUS) {
            unsigned got = sf_get_number (&b, 4);
            if (got != SF_EOF && !status)
                status = got ? got : SF_FAILURE;
            if (r[i].at < stop)
                stop = r[i].at;
            most = 0;
            r[i] = r[--n];
        } else if (answer != SF_DATA)
            sf_die ("Expected SSH2_FXP_DATA(%u) packet, got %u", SF_DATA, answer);
        else {
            size_t len;
            const unsigned char *data = sf_get_data (&b, &len);
            if (len > r[i].n)
                sf_die ("Received more data than asked for %zu > %zu", len, r[i].n);
            sf_sink_put (s, r[i].at, data, len);
            if ((s->error || s->status) && r[i].at < stop)
                stop = r[i].at;
            if (r[i].at + len > reached)
                reached = r[i].at + len;
            sf_slow_down (len);
            sf_bar_move (len);
            if (!len) {                 /* no progress would never end */
                if (r[i].at < stop)
                    stop = r[i].at;
                most = 0;
                r[i] = r[--n];
            } else if (len < r[i].n) {
                r[i].at += len;
                r[i].n -= len;
                sf_ask_read (c, handle, &r[i]);
            } else
                r[i] = r[--n];
            if (most) {
                if (size && next > size)
                    most = 1;
                else if (most < c->requests)
                    most++;
            }
        }
    }
    free (r);
    free (b.p);
    while (s->waiting)
        sf_take_written (s->to, &s->waiting, &s->status);
    *end = reached < stop ? reached : stop;
    return status;
}

static void
sf_set_times (const struct sf_attr *a, const char *path)
{
    struct timespec t[2] = { { a->atime, 0 }, { a->mtime, 0 } };
    if (a->flags & SF_HAS_TIMES && utimensat (AT_FDCWD, path, t, 0))
        sf_say ("local set times \"%s\": %s", path, strerror (errno));
}

/* The target there, whose new data ends at AT. A server that tells no size,
   or one that can be too small, is asked for a byte behind that. */
static struct ce_side
sf_target_there (struct sf_conn *c, const struct sf_buf *handle, const char *path, uint64_t at)
{
    struct ce_side side = sf_side_there (c, SF_FSTAT, handle->p, handle->n);
    struct sf_buf reader, b = { 0 };
    int right = side.has_size && side.size == at;
    if ((side.has_size && side.size > at) || (right && c->true_sizes) || sf_open (c, path, SF_FOR_READ, NULL, &reader))
        return side;
    struct sf_request r = { .at = at, .n = 1 };
    sf_ask_read (c, &reader, &r);
    int answer = sf_receive (c, &b);
    unsigned id = sf_get_number (&b, 4);
    if (id != r.id)
        sf_die ("Unexpected reply %u", id);
    if (answer == SF_DATA || (answer == SF_STATUS && sf_get_number (&b, 4) == SF_EOF)) {
        c->true_sizes = right && at && answer != SF_DATA;
        side.has_size = CE_AT_LEAST;
        side.size = at + (answer == SF_DATA);
    }
    free (b.p);
    sf_close (c, &reader);
    return side;
}

/* Copy a file from there to here. GIVEN is what is known of it, or NULL. */
static int
sf_download (struct sf_conn *c, const char *remote, const char *local, const struct sf_attr *given, int how)
{
    struct sf_attr a;
    struct sf_buf handle;
    struct stat st;
    uint64_t from = 0, end;
    if (given)
        a = *given;
    else if (sf_look (c, SF_STAT, remote, &a, 0))
        return -1;
    unsigned mode = a.flags & SF_HAS_MODE ? a.mode & 0777 : 0666;
    if (a.flags & SF_HAS_MODE && a.mode & S_IFMT && !S_ISREG (a.mode)) {
        sf_say ("download %s: not a regular file", remote);
        return -1;
    }
    unsigned status = sf_open (c, remote, SF_FOR_READ, NULL, &handle);
    if (status) {
        sf_say ("remote open \"%s\": %s", remote, sf_error (status));
        return -1;
    }
    struct sf_sink s = { .fd = open (local, O_WRONLY | O_CREAT | O_CLOEXEC, mode | S_IWUSR) };
    if (s.fd < 0) {
        sf_say ("open local \"%s\": %s", local, strerror (errno));
        goto fail;
    }
    if (how & SF_RESUME) {
        if (fstat (s.fd, &st)) {
            sf_say ("stat local \"%s\": %s", local, strerror (errno));
            goto fail;
        }
        if (a.flags & SF_HAS_SIZE && (uint64_t) st.st_size > a.size) {
            sf_say ("Unable to resume download of \"%s\": local file is larger than remote", local);
            goto fail;
        }
        from = st.st_size;
    }
    uint64_t size = a.flags & SF_HAS_SIZE ? a.size : 0;
    if (size)
        sf_bar_start (remote, from, size);
    int regular = !fstat (s.fd, &st) && S_ISREG (st.st_mode), had = regular && st.st_size && !(how & SF_RESUME);
    uint64_t begin = from;
    enum ce_end last;
    sf_target = had ? local : NULL;
    for (struct ce_run run = { 0 };;) {
        status = sf_stream (c, &handle, begin, size, &s, &end);
        begin = end;
        int whole = !(status || s.error || sf_interrupted);
        struct ce_side here = sf_side_here (s.fd), there = { 0 };
        if (!regular || here.size <= end)
            last = CE_KEEP;
        else if (!had)          /* pieces that came before one that did not */
            last = whole ? CE_KEEP : CE_CUT;
        else {
            there = sf_side_there (c, SF_FSTAT, handle.p, handle.n);
            last = ce_decide (whole, end, &run, &here, &there);
        }
        if (last != CE_MORE)
            break;
    }
    if (last == CE_MIXED)
        sf_mixed ();
    sf_target = NULL;
    sf_bar_stop ();
    int bad = last == CE_MIXED;
    if (last == CE_CUT && ftruncate (s.fd, end) < 0) {
        sf_say ("local ftruncate \"%s\": %s", local, strerror (errno));
        bad = 1;
    }
    if (status) {
        sf_say ("read remote \"%s\" : %s", remote, sf_error (status));
        bad = 1;
    } else if (s.error) {
        sf_say ("write local \"%s\": %s", local, strerror (s.error));
        bad = 1;
    } else {
        if (how & SF_RESUME && end == from && !sf_interrupted)
            sf_say ("File \"%s\" was not modified", local);
        if (how & SF_PRESERVE) {
            if (fchmod (s.fd, mode) < 0)
                sf_say ("local chmod \"%s\": %s", local, strerror (errno));
            sf_set_times (&a, local);
        }
        if (how & SF_SYNC && fsync (s.fd) < 0)
            sf_say ("local sync \"%s\": %s", local, strerror (errno));
    }
    if (close (s.fd) < 0 && !bad) {
        sf_say ("close local \"%s\": %s", local, strerror (errno));
        bad = 1;
    }
    if (sf_close (c, &handle) || sf_interrupted)
        bad = 1;
    return bad ? -1 : 0;
fail:
    if (s.fd >= 0)
        close (s.fd);
    sf_close (c, &handle);
    return -1;
}

static void
sf_sync_remote (struct sf_conn *c, const struct sf_buf *handle)
{
    if (!(c->extensions & SF_X_FSYNC))
        return;
    struct sf_buf b = sf_begin (c, SF_EXTENDED);
    sf_put_text (&b, "fsync@openssh.com");
    sf_put_data (&b, handle->p, handle->n);
    unsigned status = sf_ask_status (c, &b);
    if (status)
        sf_say ("remote fsync: %s", sf_error (status));
}

/* What a new file there gets of the one here. */
static struct sf_attr
sf_new_attr (struct sf_attr a, int how)
{
    a.flags &= ~(SF_HAS_SIZE | SF_HAS_OWNER | (how & SF_PRESERVE ? 0 : SF_HAS_TIMES));
    a.mode &= 0777;
    return a;
}

/* Copy a file from here to there. */
/* Whether PATH there is another file than FD for certain: both its size and
   its time are other ones, and stay so while FD is looked at. */
static int
sf_is_another (struct sf_conn *c, const char *path, int fd)
{
    struct ce_side before = sf_side_there (c, SF_STAT, path, strlen (path)), here = sf_side_here (fd),
                   after = sf_side_there (c, SF_STAT, path, strlen (path));
    return before.has_size && before.has_time && after.has_size && after.has_time && before.size == after.size &&
        before.time == after.time && here.size != before.size && here.time != before.time;
}

static int
sf_upload (struct sf_conn *c, const char *local, const char *remote, int how)
{
    struct stat st;
    struct sf_attr a, there;
    struct sf_buf handle;
    uint64_t at = 0;
    int fd = open (local, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        sf_say ("open local \"%s\": %s", local, strerror (errno));
        return -1;
    }
    if (fstat (fd, &st) || !S_ISREG (st.st_mode)) {
        sf_say ("local \"%s\" is not a regular file", local);
        close (fd);
        return -1;
    }
    a = sf_new_attr (sf_attr_of (&st), how);
    if (how & SF_RESUME) {
        if (sf_look (c, SF_STAT, remote, &there, 0)) {
            close (fd);
            return -1;
        }
        if (there.size >= (uint64_t) st.st_size) {
            sf_say ("resume \"%s\": destination file same size or larger", local);
            close (fd);
            return -1;
        }
        at = there.size;
    }
    /* Only a file that can be read replaces the one there. */
    unsigned char *data = xmalloc (c->write_size);
    ssize_t n;
    while ((n = pread (fd, data, c->write_size, at)) < 0 && errno == EINTR && !sf_interrupted) {}
    if (n < 0) {
        sf_say ("read local \"%s\": %s", local, strerror (errno));
        free (data);
        close (fd);
        return -1;
    }
    uint64_t had = how & (SF_RESUME | SF_ELSEWHERE) ? 0 : sf_had (c, remote);
    unsigned status = sf_open (c, remote, SF_FOR_WRITE | SF_CREATE, &a, &handle);
    /* A server can take a file there only when it is emptied. */
    if (status && status != SF_NO_FILE && had && sf_is_another (c, remote, fd) &&
        !sf_open (c, remote, SF_FOR_WRITE | SF_CREATE | SF_TRUNCATE, &a, &handle))
        status = had = 0;
    if (status) {
        sf_say ("dest open \"%s\": %s", remote, sf_error (status));
        free (data);
        close (fd);
        return -1;
    }
    int waiting = 0, error = 0;
    uint64_t sure = at;                 /* up to where the server has it all */
    enum ce_end last;
    sf_target = had ? remote : NULL;
    sf_bar_start (local, at, st.st_size);
    for (struct ce_run run = { 0 };;) {
        for (; !status && !sf_interrupted; n = pread (fd, data, c->write_size, at)) {
            if (n < 0 && errno == EINTR)
                continue;
            if (n <= 0) {
                error = n ? errno : 0;
                break;
            }
            sf_ask_write (c, &handle, at, data, n);
            at += n;
            sf_slow_down (n);
            sf_bar_move (n);
            if (++waiting >= c->requests) {
                sf_take_written (c, &waiting, &status);
                sure += status ? 0 : c->write_size;
            }
        }
        while (waiting) {
            sf_take_written (c, &waiting, &status);
            sure += status ? 0 : c->write_size;
        }
        if (sure > at || !status)
            sure = at;
        last = CE_KEEP;
        if (had > at || (had && (status || error || sf_interrupted))) {
            struct ce_side there = sf_target_there (c, &handle, remote, sure), here = sf_side_here (fd);
            last = ce_decide (!(status || error || sf_interrupted), sure, &run, &there, &here);
        }
        if (last != CE_MORE)
            break;
        n = pread (fd, data, c->write_size, at);
    }
    sf_bar_stop ();
    free (data);
    int bad = sf_interrupted || last == CE_MIXED;
    if (error) {
        sf_say ("read local \"%s\": %s", local, strerror (error));
        bad = 1;
    }
    if (status) {
        sf_say ("write remote \"%s\": %s", remote, sf_error (status));
        bad = 1;
    }
    if (last == CE_MIXED)
        sf_mixed ();
    sf_target = NULL;
    close (fd);
    if (last == CE_CUT) {
        struct sf_attr cut = { .flags = SF_HAS_SIZE, .size = sure };
        if (sf_set_handle (c, &handle, &cut))
            bad = 1;
    }
    if (how & SF_PRESERVE)
        sf_set_handle (c, &handle, &a);
    if (how & SF_SYNC)
        sf_sync_remote (c, &handle);
    if (sf_close (c, &handle))
        bad = 1;
    return bad ? -1 : 0;
}

static int
sf_deep (int depth)
{
    if (depth < SF_DEPTH)
        return 0;
    sf_say ("Maximum directory depth exceeded: %d levels", depth);
    return 1;
}

static int
sf_download_tree (struct sf_conn *c, const char *remote, const char *local, int depth, const struct sf_attr *given, int how)
{
    struct sf_attr a;
    struct sf_list l;
    struct stat st;
    int bad = 0;
    if (sf_deep (depth))
        return -1;
    if (given)
        a = *given;
    else if (sf_look (c, SF_STAT, remote, &a, 1)) {
        sf_say ("stat remote \"%s\" directory failed", remote);
        return -1;
    }
    if (!sf_is_dir (&a)) {
        sf_say ("\"%s\" is not a directory", remote);
        return -1;
    }
    if (how & SF_TELL)
        sf_show ("Retrieving %s\n", remote);
    unsigned mode = a.mode & 01777, now = mode | S_IWUSR | S_IXUSR;
    int made = !mkdir (local, now);
    if (!made && errno != EEXIST) {
        sf_say ("mkdir %s: %s", local, strerror (errno));
        return -1;
    }
    if (sf_read_dir (c, remote, &l, 0)) {
        sf_say ("remote readdir \"%s\" failed", remote);
        return -1;
    }
    for (size_t i = 0; i < l.n && !sf_interrupted; i++) {
        const char *name = l.e[i].name;
        struct sf_attr one = l.e[i].a;
        if (!strcmp (name, ".") || !strcmp (name, "..") || !*name)
            continue;
        char *from = sf_join (remote, name), *to = sf_join (local, name);
        if (S_ISLNK (one.mode) && how & SF_FOLLOW && sf_look (c, SF_STAT, from, &one, 1)) {
            sf_say ("remote stat \"%s\" failed", from);
            bad = 1;
        } else if (sf_is_dir (&one)) {
            if (sf_download_tree (c, from, to, depth + 1, &one, how))
                bad = 1;
        } else if (S_ISREG (one.mode)) {
            if (sf_download (c, from, to, &one, how)) {
                sf_say ("Download of file %s to %s failed", from, to);
                bad = 1;
            }
        } else {
            sf_say ("download \"%s\": not a regular file", from);
            bad = how & SF_FOLLOW ? 1 : bad;
        }
        free (from);
        free (to);
    }
    sf_free_list (&l);
    if (how & SF_PRESERVE)
        sf_set_times (&a, local);
    if (made && mode != now && !stat (local, &st) && chmod (local, mode) < 0)
        sf_say ("local chmod directory \"%s\": %s", local, strerror (errno));
    return bad ? -1 : 0;
}

static int
sf_download_dir (struct sf_conn *c, const char *remote, const char *local, const struct sf_attr *a, int how)
{
    char *full = sf_real (c, remote, 0);
    if (!full) {
        sf_say ("download \"%s\": path canonicalization failed", remote);
        return -1;
    }
    int bad = sf_download_tree (c, full, local, 0, a, how);
    free (full);
    return bad;
}

static int
sf_upload_tree (struct sf_conn *c, const char *local, const char *remote, int depth, int how)
{
    struct stat st;
    struct sf_attr there;
    int bad = 0;
    if (sf_deep (depth))
        return -1;
    if (stat (local, &st)) {
        sf_say ("stat local \"%s\": %s", local, strerror (errno));
        return -1;
    }
    if (!S_ISDIR (st.st_mode)) {
        sf_say ("\"%s\" is not a directory", local);
        return -1;
    }
    if (how & SF_TELL)
        sf_show ("Entering %s\n", local);
    struct sf_attr a = sf_attr_of (&st);
    a = sf_new_attr (a, how);
    a.mode = st.st_mode & 01777;
    int each = how | SF_ELSEWHERE;      /* nothing is in a new folder */
    if (sf_mkdir (c, remote, a.mode | S_IWUSR | S_IXUSR, 1)) {
        if (sf_look (c, SF_STAT, remote, &there, 0))
            return -1;
        if (!sf_is_dir (&there)) {
            sf_say ("\"%s\" exists but is not a directory", remote);
            return -1;
        }
        each = how;                     /* its files may be the ones here */
    }
    DIR *d = opendir (local);
    if (!d) {
        sf_say ("local opendir \"%s\": %s", local, strerror (errno));
        return -1;
    }
    for (struct dirent *e; (e = readdir (d)) && !sf_interrupted;) {
        const char *name = e->d_name;
        if (!strcmp (name, ".") || !strcmp (name, ".."))
            continue;
        char *from = sf_join (local, name), *to = sf_join (remote, name);
        if (lstat (from, &st) || (S_ISLNK (st.st_mode) && how & SF_FOLLOW && stat (from, &st))) {
            sf_say ("local lstat \"%s\": %s", name, strerror (errno));
            bad = 1;
        } else if (S_ISDIR (st.st_mode)) {
            if (sf_upload_tree (c, from, to, depth + 1, how))
                bad = 1;
        } else if (S_ISREG (st.st_mode)) {
            if (sf_upload (c, from, to, each)) {
                sf_say ("upload \"%s\" to \"%s\" failed", from, to);
                bad = 1;
            }
        } else
            sf_say ("%s: not a regular file", name);
        free (from);
        free (to);
    }
    closedir (d);
    sf_set (c, remote, &a, 0);
    return bad ? -1 : 0;
}

static int
sf_upload_dir (struct sf_conn *c, const char *local, const char *remote, int how)
{
    char *full = sf_real (c, remote, 0);
    if (!full) {
        sf_say ("upload \"%s\": path canonicalization failed", remote);
        return -1;
    }
    int bad = sf_upload_tree (c, local, full, 0, how);
    free (full);
    return bad;
}

/* ---- arguments of the programs ---- */

struct sf_args { char **v; int n; };

static void
sf_arg (struct sf_args *a, const char *format, ...)
{
    va_list args;
    char *text = NULL;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        _exit (255);
    va_end (args);
    a->v = xrealloc (a->v, (a->n + 2) * sizeof *a->v);
    a->v[a->n++] = text;
    a->v[a->n] = NULL;
}

/* Options before the operands, letters together or not. *VALUE is the rest of
   the word or the next one. Returns 0 at the end, '?' after a message. */
struct sf_options { char **v; int n, at; const char *in; };

static int
sf_option (struct sf_options *o, const char *known, char **value)
{
    if (!o->in || !*o->in) {
        o->in = NULL;
        if (o->at >= o->n || o->v[o->at][0] != '-' || !o->v[o->at][1])
            return 0;
        if (!strcmp (o->v[o->at], "--")) {
            o->at++;
            return 0;
        }
        o->in = o->v[o->at++] + 1;
    }
    int ch = *o->in++;
    const char *at = ch == ':' ? NULL : strchr (known, ch);
    if (!at) {
        dprintf (2, "%sunknown option -- %c\r\n", sf_how.prefix, ch);
        return '?';
    }
    if (at[1] != ':')
        return ch;
    if (*o->in)
        *value = (char *) o->in;
    else if (o->at < o->n)
        *value = o->v[o->at++];
    else {
        dprintf (2, "%soption requires an argument -- %c\r\n", sf_how.prefix, ch);
        return '?';
    }
    o->in = NULL;
    return ch;
}

static long long
sf_number (const char *text, long long least, long long most)
{
    char *end;
    errno = 0;
    long long v = strtoll (text, &end, 10);
    return !*text || *end || errno || v < least || v > most ? LLONG_MIN : v;
}

/* The value of -X. */
static void
sf_special (const char *text)
{
    const long long limit = 256 * 1024;
    if (!strncmp (text, "nrequests=", 10)) {
        char *end;
        long long v = strtoll (text + 10, &end, 10);
        if (end == text + 10 || *end || v < 1 || v > limit)
            sf_die ("Invalid number of requests \"%s\": %s", text + 10,
                    end == text + 10 || *end ? "invalid" : v < 1 ? "too small" : "too large");
        sf_how.requests = v;
    } else if (!strncmp (text, "buffer=", 7)) {
        long long v;
        int error = ssh_scaled (text + 7, &v);
        if (error || v < 1 || v > limit)
            sf_die ("Invalid buffer size \"%s\": %s", text + 7, strerror (error ? error : EINVAL));
        sf_how.buffer = v;
    } else
        sf_die ("Invalid -X option");
}

/* ---- where to go: [user@]host[:path] or a URI ---- */

struct sf_place { char *user, *host, *path; int port; };

/* Where the path begins: the colon after the host, or NULL for a file here. */
static const char *
sf_colon (const char *text)
{
    int inside = *text == '[';
    if (*text == ':')
        return NULL;
    for (; *text; text++) {
        if (*text == '@' && text[1] == '[')
            inside = 1;
        if (*text == ']' && text[1] == ':' && inside)
            return text + 1;
        if (*text == ':' && !inside)
            return text;
        if (*text == '/')
            return NULL;
    }
    return NULL;
}

static char *
sf_host_name (const char *text, size_t n)
{
    if (n > 1 && *text == '[' && text[n - 1] == ']')
        return strndup (text + 1, n - 2);
    return strndup (text, n);
}

/* Take "user@host" apart, up to N characters. */
static void
sf_take_host (const char *text, size_t n, struct sf_place *p)
{
    const char *at = NULL;
    for (size_t i = 0; i < n; i++)
        if (text[i] == '@')
            at = text + i;
    if (at) {
        if (at > text)
            p->user = strndup (text, at - text);
        n -= at + 1 - text;
        text = at + 1;
    }
    p->host = sf_host_name (text, n);
}

static char *
sf_unescape (const char *text, size_t n)
{
    char *out = xmalloc (n + 1), *to = out;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (text[i] == '%') {
            char digits[3] = { i + 1 < n ? text[i + 1] : 0, i + 2 < n ? text[i + 2] : 0, 0 };
            if (!isxdigit ((unsigned char) digits[0]) || !isxdigit ((unsigned char) digits[1]) || sscanf (digits, "%x", &v) != 1 || !v) {
                free (out);
                return NULL;
            }
            *to++ = v;
            i += 2;
        } else
            *to++ = text[i];
    }
    *to = 0;
    return out;
}

/* 1 for a URI with SCHEME, 0 for something else, -1 for a bad one. */
static int
sf_uri (const char *scheme, const char *text, struct sf_place *p)
{
    size_t n = strlen (scheme);
    if (strncmp (text, scheme, n) || strncmp (text + n, "://", 3))
        return 0;
    text += n + 3;
    n = strcspn (text, "/");
    const char *at = NULL, *host = text, *slash = text[n] ? text + n : NULL;
    for (size_t i = 0; i < n; i++)
        if (text[i] == '@')
            at = text + i;
    if (at) {
        size_t user = 0;
        while (text + user < at && text[user] != ';')
            user++;
        if (!user || !(p->user = sf_unescape (text, user)))
            return -1;
        host = at + 1;
    }
    size_t left = text + n - host, len;
    if (*host == '[') {
        const char *end = memchr (host, ']', left);
        if (!end)
            return -1;
        len = end + 1 - host;
    } else {
        const char *end = memchr (host, ':', left);
        len = end ? (size_t) (end - host) : left;
    }
    if (!len)
        return -1;
    p->host = sf_host_name (host, len);
    if (len < left) {
        char *port = strndup (host + len + 1, left - len - 1);
        long long v = host[len] == ':' ? sf_number (port, 1, 65535) : LLONG_MIN;
        free (port);
        if (v < 0)
            return -1;
        p->port = v;
    }
    if (slash && slash[1] && !(p->path = sf_unescape (slash + 1, strlen (slash + 1))))
        return -1;
    return 1;
}

/* The shell of the user, with a command or to talk to. */
static inline void
sf_become_shell (const char *command)
{
    const char *shell = bos_env ("SHELL", "/bin/sh");
    char *argv[] = { (char *) shell, command ? "-c" : NULL, (char *) command, NULL };
    signal (SIGPIPE, SIG_DFL);
    signal (SIGINT, SIG_DFL);
    extern char **environ;
    execve (shell, argv, environ);
    /* A system that is this shell alone has no other to call. */
    if (errno == ENOENT)
        execve ("/proc/self/exe", argv, environ);
    dprintf (2, "Couldn't execute \"%s\": %s\n", shell, strerror (errno));
    _exit (1);
}

#endif
