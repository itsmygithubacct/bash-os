/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Option scanning and prompt positions adapted from option.c, opttbl.c,
   optfunc.c and prompt.c, preprocessor handling from filename.c, and
   legacy key tables from decode.c. Search conversion follows cvt.c,
   history handling follows cmdbuf.c and bottom line clearing follows
   screen.c. Pipe interruption follows os.c. Block reads and line
   indexing follow ch.c and linenum.c. All are from less 668.

   Copyright (C) 1984-2024  Mark Nudelman

   Redistribution and use in source and binary forms, with or without
   modification, are permitted provided that the following conditions
   are met:
   1. Redistributions of source code must retain the above copyright
      notice, this list of conditions and the following disclaimer.
   2. Redistributions in binary form must reproduce the above copyright
      notice in the documentation and/or other materials provided with
      the distribution.

   THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY
   EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
   IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
   PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE
   FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
   CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
   OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR
   BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
   WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE
   OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN
   IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* less.c - less-shaped pager as a bash builtin.
 *
 * This is not a wholesale import of upstream less. It borrows the
 * behavioral contract from less(1) and keeps a small implementation that
 * fits bash-os' compiled-loadable model:
 *
 *   less [-F] [-N] [-S] [-n LINES] [FILE...]
 *   less [-eEFiIMmNsSRrX] [-p PATTERN] [-x N] [-z N] [+CMD] [FILE...]
 *
 * Options come from LESS first, then the arguments, in clusters (-FRX)
 * or long form, as less(1) reads them; unknown ones are reported and
 * ignored, as less does. When standard output is not a terminal, input
 * is copied unchanged whatever the options (less acts like cat there).
 * On a terminal, control characters are shown as less(1) shows them
 * (ESC, ^X, <XX>) unless -R (colour sequences raw) or -r (all raw). Interactive mode reads files/stdin into a line
 * vector, renders one screen at a time, and supports the less muscle
 * memory most scripts/users expect first: space/f/^F, b/^B, j/down,
 * k/up, g, G, /PATTERN, n, N, q.
 *
 * Upstream less source is kept for study under research/refs/less.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#ifndef _GNU_SOURCE
#  define _GNU_SOURCE 1
#endif
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <stdint.h>
#include <time.h>
#include <limits.h>
#include <setjmp.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <wchar.h>
#include <wctype.h>

/* Debian less uses GNU regex syntax, including the treatment of escapes.
   Use the same private GNU engine as grep and sed on other libcs. */
#if defined (__GLIBC__) && !defined (BASHLESS_PORTABLE_REGEX)
#  include <regex.h>
#else
#  include "sed-regex.h"
#endif

#include "loadables.h"
#include "free-list.h"
#include "unwind_prot.h"

/* Shared CSI/SS3 key decoder (arrows, PgUp/PgDn, Home/End, Delete).
 * The inline ESC-[ parser this file used to ship was replaced
 * 2026-05-18 by a single bl_read_key() call so less/more/vi/nano/top
 * share one decoder. See scripts/loadables/_bl_key/bl_key.h. */
#include "_bl_key_bl_key.h"
#include "lesskey.h"
#include "term-size.h"
#include "utility-signal.h"
#include "command-run.h"

/* An interrupt (Ctrl-C) while less pages aborts the current command, as
   in less 668, or with -K quits less with status 2 (r77-a2-009, 010).
   less runs inside the calling shell, so while it pages it holds SIGINT
   itself: a non-interactive shell would otherwise die of it and leave the
   terminal raw. The handler only sets a flag; bl_less_key() returns
   BL_KEY_INTR once a read is interrupted or the flag is seen. */
#define BL_KEY_INTR 0x1fe
static volatile sig_atomic_t bl_intr;
static int bl_intr_hits;
static sigjmp_buf *bl_intr_jmp;

static void
bl_sigint (int sig)
{
    (void) sig;
    bl_intr = 1;
}

/* poll (2) that a SIGINT ends also when it comes between the look at bl_intr
   and the wait. */
static int
bl_poll (struct pollfd *pfd, nfds_t n, int ms)
{
    sigset_t held, mask;
    struct timespec left = { ms / 1000, ms % 1000 * 1000000L };
    sigemptyset (&held);
    sigaddset (&held, SIGINT);
    sigprocmask (SIG_BLOCK, &held, &mask);
    int ready = -1, error = EINTR;
    if (!bl_intr)
    {
        ready = ppoll (pfd, n, ms < 0 ? NULL : &left, &mask);
        error = errno;
    }
    sigprocmask (SIG_SETMASK, &mask, NULL);
    errno = error;
    return ready;
}

static void
bl_intr_check (void)
{
    if (bl_intr && bl_intr_jmp) siglongjmp (*bl_intr_jmp, 1);
}

/* The variables that #env sections of lesskey files set, a name and its
   value in turn, the last one read last. */
static char **bl_vars;
static size_t bl_nvars;

/* The variable NAME for less: from a lesskey file, else from the
   environment. A file cannot take LESSSECURE from the environment. */
static const char *
bl_env (const char *name)
{
    const char *v = !strncmp (name, "LESSSECURE", 10) ? getenv (name) : NULL;
    if (v) return *v ? v : NULL;
    for (size_t i = bl_nvars; i > 0; i -= 2)
        if (!strcmp (bl_vars[i - 2], name)) return bl_vars[i - 1];
    return getenv (name);
}

/* Keys to read before the terminal's, the last one pushed first, as
   less 668's ungetcc(): a key other than RETURN, space or the interrupt
   that takes away a "(press RETURN)" message is pushed here and runs as
   the next command. They stay for the next file when less goes on to
   one. */
static int bl_unget_keys[1024];
static int bl_unget_n;
/* A key with this bit has less's own meaning whatever a lesskey file
   binds it to; bl_key_native tells it of the key read last. */
#define BL_NATIVE 0x10000
static int bl_key_native;

static void
bl_unget (int key)
{
    if (bl_unget_n < (int) (sizeof bl_unget_keys / sizeof *bl_unget_keys))
        bl_unget_keys[bl_unget_n++] = key;
}

/* Push KEY back to run after the keys already pushed back: keys typed
   while less reads its input run in the order they were typed. */
static void
bl_unget_after (int key)
{
    if (bl_unget_n >= (int) (sizeof bl_unget_keys / sizeof *bl_unget_keys)) return;
    memmove (bl_unget_keys + 1, bl_unget_keys, (size_t) bl_unget_n * sizeof *bl_unget_keys);
    bl_unget_keys[0] = key;
    bl_unget_n++;
}

static int
bl_less_key (int tty)
{
    bl_key_native = 0;
    if (bl_unget_n > 0)
    {
        int k = bl_unget_keys[--bl_unget_n];
        bl_key_native = !!(k & BL_NATIVE);
        return k & ~BL_NATIVE;
    }
    sigjmp_buf here;
    sigjmp_buf *outer = bl_intr_jmp;
    if (sigsetjmp (here, 1))
    {
        bl_intr_jmp = outer;
        bl_intr = 0;
        bl_intr_hits++;
        return BL_KEY_INTR;
    }
    bl_intr_jmp = &here;
    int c = bl_read_key_checked (tty, bl_intr_check);
    bl_intr_jmp = outer;
    return c;
}

/* A key from the terminal itself, past the pushed-back ones: a "(press
   RETURN)" message waits for one, as less 668's error() reads it. */
static int
bl_less_tty_key (int tty)
{
    int n = bl_unget_n;
    bl_unget_n = 0;
    int k = bl_less_key (tty);
    bl_unget_n = n;
    return k;
}

/* After a message, the key K runs as the next command unless it is
   RETURN, space or the interrupt, as with less 668's get_return(). */
static void
bl_after_message (int k)
{
    if (k != BL_KEY_RET && k != '\r' && k != '\n' && k != ' ' && k != BL_KEY_INTR && k != BL_KEY_NONE)
        bl_unget (k);
}

typedef struct {
    int fd, partial, more, failed;
    size_t *offset, bytes;
    char *data, saved;
    size_t room, first, used, nul;
} bl_cache;

typedef struct {
    bl_cache *cache;
    char **v;
    size_t *len;    /* byte length of each line (excludes our NUL terminator);
                       tracked so binary content with embedded NULs round-trips
                       byte-exact instead of being truncated by strlen(). */
    size_t n;
    size_t cap;
    size_t *num;    /* an &pattern view: each line's index in the file, so
                       -N shows file line numbers (r90-a2-003); NULL for
                       the file itself */
} bl_lines;

/* The number -N shows for line I of LS, counted from 0. */
#define BL_FILE_LINE(ls, i) ((ls)->num ? (ls)->num[i] : (i))

static void
bl_lines_free (bl_lines *ls)
{
    if (!ls) return;
    if (ls->cache) {
        free (ls->cache->data);
        free (ls->cache->offset);
        free (ls->cache);
    } else bos_free_list (ls->v, ls->n);
    free (ls->len);
    free (ls->num);
    memset (ls, 0, sizeof *ls);
}

static int
bl_lines_push (bl_lines *ls, const char *s, size_t n)
{
    if (ls->n == ls->cap)
    {
        size_t nc = ls->cap ? ls->cap * 2 : 128;
        char **nv = realloc (ls->v, nc * sizeof *nv);
        if (!nv) return -1;
        ls->v = nv;
        size_t *nl = realloc (ls->len, nc * sizeof *nl);
        if (!nl) return -1;
        ls->len = nl;
        ls->cap = nc;
    }
    char *copy = malloc (n + 1);
    if (!copy) return -1;
    memcpy (copy, s, n);
    copy[n] = '\0';
    ls->v[ls->n] = copy;
    ls->len[ls->n] = n;
    ls->n++;
    return 0;
}

/* Large seekable operands keep byte offsets instead of one allocation
   per line. The stream cursor belongs to indexing and follow mode. Use
   pread for the display cache so scrolling never moves that cursor. */
static int
bl_index_file (FILE *f, bl_lines *ls, size_t want)
{
    bl_cache *c = ls->cache;
    unsigned char block[65536];
    size_t longest = 0;
    c->used = 0;
    clearerr (f);
    do {
        size_t n = fread (block, 1, sizeof block, f);
        const unsigned char *p = block, *end = block + n;
        while (p < end) {
            const unsigned char *nl = memchr (p, '\n', (size_t) (end - p));
            size_t len = nl ? (size_t) (nl + 1 - p) : (size_t) (end - p);
            if (!c->partial) {
                if (ls->n == ls->cap) {
                    size_t cap = ls->cap ? ls->cap * 2 : 4096;
                    if (cap > SIZE_MAX / sizeof (size_t)) { errno = ENOMEM; return -1; }
                    size_t *a = realloc (c->offset, cap * sizeof *a);
                    if (!a) return -1;
                    c->offset = a;
                    a = realloc (ls->len, cap * sizeof *a);
                    if (!a) return -1;
                    ls->len = a;
                    ls->cap = cap;
                }
                c->offset[ls->n] = c->bytes;
                ls->len[ls->n++] = 0;
            }
            c->bytes += len;
            ls->len[ls->n - 1] += len;
            if (ls->len[ls->n - 1] > longest) longest = ls->len[ls->n - 1];
            c->partial = !nl;
            p += len;
        }
        if (ferror (f)) return -1;
        c->more = !feof (f);
    } while (c->more && ls->n <= want);
    if (longest >= c->room) {
        size_t room = longest < sizeof block ? sizeof block + 1 : longest + 1;
        char *data = realloc (c->data, room);
        if (!data) return -1;
        c->data = data;
        c->room = room;
    }
    return 0;
}

/* The result lasts until the next line is requested. Restore the byte
   borrowed for the C terminator before looking up a new line. */
static const char *
bl_text (const bl_lines *ls, size_t i)
{
    bl_cache *c = ls->cache;
    if (!c) return ls->v[i];
    size_t pos = c->offset[BL_FILE_LINE (ls, i)], len = ls->len[i];
    if (c->used) c->data[c->nul] = c->saved;
    if (pos < c->first || pos + len > c->first + c->used) {
        size_t slack = (c->room - 1 - len) / 4;
        c->first = pos > slack ? pos - slack : 0;
        c->used = 0;
        do {
            ssize_t n = pread (c->fd, c->data + c->used, c->room - 1 - c->used, c->first + c->used);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) {
                /* The file may have been truncated since it was indexed. */
                c->failed = 1;
                memset (c->data, 0, len + 1);
                c->used = 0;
                return c->data;
            }
            c->used += (size_t) n;
        } while (pos + len > c->first + c->used);
    }
    c->nul = pos - c->first + len;
    c->saved = c->nul < c->used ? c->data[c->nul] : 0;
    c->data[c->nul] = '\0';
    return c->data + (pos - c->first);
}

static int
bl_read_stream (FILE *f, bl_lines *ls)
{
    /* Clear the EOF flag a previous invocation left on a persistent stream:
       a builtin does not fork, so stdin's FILE is reused across calls. */
    clearerr (f);
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline (&line, &cap, f)) != -1)
    {
        if (bl_lines_push (ls, line, (size_t) n) < 0)
        {
            free (line);
            return -1;
        }
    }
    free (line);
    return ferror (f) ? -1 : 0;
}

static int
bl_copy_stream (FILE *f, int can_unwind)
{
    /* Redirected plain output needs neither a line index nor one allocation
       per line. Bound memory use independently of the length of the input. */
    unsigned char buf[65536];
    clearerr (f);
    for (;;) {
        size_t n = fread (buf, 1, sizeof buf, f);
        int read_errno = errno;
        if (can_unwind) { QUIT; }
        if (n && fwrite (buf, 1, n, stdout) != n) return -1;
        if (ferror (f)) {
            if (read_errno == EINTR) { clearerr (f); continue; }
            errno = read_errno;
            return -1;
        }
        if (feof (f)) return 0;
    }
}

/* Piped standard input is read as less pages through it, as in less
   668 (r99-a2-018): the first screen shows without waiting for the end
   of the input, which may never come (yes | less, tail -f log | less).
   BL_PENDING_FD is the input still to be read, -1 once it has ended;
   bytes read past the last whole line wait in BL_PENDING_BUF. */
static int bl_pending_fd = -1;
static char *bl_pending_buf;
static size_t bl_pending_off, bl_pending_len, bl_pending_cap;
/* Bytes after BL_PENDING_OFF already searched for a newline, so a long
   line without one is not searched again on every read. */
static size_t bl_pending_scan;
/* The terminal a wait for more input watches for keys, -1 for none; a
   wait that a key ended pushes it back (BL_PENDING_KEYED), and one that
   an interrupt or ^X ended treats the input as ended there, as less
   668 does (BL_PENDING_CUT, until the pager takes note of it). */
static int bl_pending_tty = -1, bl_pending_full;
static int bl_pending_intr = 0x18;
static int bl_pending_keyed, bl_pending_cut;

static void bl_write (int fd, const char *s);

/* Messages printed before the first page, which wait there for RETURN as
   less 668's do, since the page would hide them (r134-a5-009). */
static int bl_startup_errors;
/* Where a message goes instead, for an option typed at the prompt. */
static char *bl_error_text;
static size_t bl_error_size;

static void
bl_less_error (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    if (bl_error_text)
    {
        vsnprintf (bl_error_text, bl_error_size, fmt, ap);
        bl_error_text[strcspn (bl_error_text, "\n")] = '\0';
    }
    else
    {
        vfprintf (stderr, fmt, ap);
        bl_startup_errors++;
    }
    va_end (ap);
}

#define BL_WAITING_TEXT "Waiting for data... (^X or interrupt to abort)"

static void
bl_pending_end (void)
{
    free (bl_pending_buf);
    bl_pending_buf = NULL;
    bl_pending_off = bl_pending_len = bl_pending_cap = bl_pending_scan = 0;
    bl_pending_fd = -1;
}

/* Stop reading the input: what was read is all of it, a last line
   without a newline too (r99-a2-018). */
static int
bl_pending_stop (bl_lines *ls)
{
    if (bl_pending_fd < 0) return 0;
    int bad = 0;
    while (!bad && bl_pending_len > bl_pending_off)
    {
        char *at = bl_pending_buf + bl_pending_off;
        size_t avail = bl_pending_len - bl_pending_off;
        char *nl = memchr (at, '\n', avail);
        size_t n = nl ? (size_t) (nl - at) + 1 : avail;
        bad = bl_lines_push (ls, at, n) < 0;
        bl_pending_off += n;
    }
    bl_pending_end ();
    bl_pending_cut = 1;
    return bad ? -1 : 0;
}

/* How long to wait for more input: no time, as long as it takes, or
   BL_FILL_GRACE milliseconds before the page is drawn with what came. */
#define BL_FILL_NOW 0
#define BL_FILL_BLOCK (-1)
#define BL_FILL_GRACE 100
/* On a full page the first wait is silent until a key or this delay. */
#define BL_FILL_SAY_MS 4000
/* When the last input came. */
static struct timespec bl_pending_last;

/* Milliseconds left until less says that it waits for more. */
static int
bl_quiet_left (void)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    long long ms = (now.tv_sec - bl_pending_last.tv_sec) * 1000LL
                   + (now.tv_nsec - bl_pending_last.tv_nsec) / 1000000;
    return ms >= BL_FILL_SAY_MS ? 0 : (int) (BL_FILL_SAY_MS - ms);
}

/* Read the pending input until LS has WANT lines or the input ends,
   waiting for it as WAIT_MS says; without CAN_READ only the lines
   already read ahead are taken. Input that is not there yet is waited
   for with poll(), watching the terminal (BL_PENDING_TTY) as well:
   - an interrupt, or ^X while blocking, ends the input where it is;
   - other keys are queued. A quit key or a command on a partial
     page can stop the read (BL_PENDING_KEYED);
   - keys typed during a timed wait are left to be read after it.
   A non-blocking input is waited for in the same way. -1 on an error. */
static int
bl_fill_wait (bl_lines *ls, size_t want, int can_read, int wait_ms)
{
    int said = 0, waited = 0, tty = wait_ms < 0 ? bl_pending_tty : -1;
    struct timespec t0;
    clock_gettime (CLOCK_MONOTONIC, &t0);
    bl_pending_keyed = 0;
    while (bl_pending_fd >= 0 && ls->n < want)
    {
        if (bl_intr)
        {
            /* Only an interrupted wait ends the pipe. */
            return waited ? bl_pending_stop (ls) : 0;
        }
        size_t avail = bl_pending_len - bl_pending_off;
        char *nl = NULL;
        if (bl_pending_scan < avail)
            nl = memchr (bl_pending_buf + bl_pending_off + bl_pending_scan, '\n',
                         avail - bl_pending_scan);
        if (nl)
        {
            char *at = bl_pending_buf + bl_pending_off;
            size_t n = (size_t) (nl - at) + 1;
            if (bl_lines_push (ls, at, n) < 0) return -1;
            bl_pending_off += n;
            bl_pending_scan = 0;
            continue;
        }
        bl_pending_scan = avail;
        if (!can_read) break;
        if (bl_pending_off)
        {
            memmove (bl_pending_buf, bl_pending_buf + bl_pending_off, avail);
            bl_pending_off = 0;
            bl_pending_len = avail;
        }
        if (bl_pending_cap - bl_pending_len < 65536)
        {
            /* Grows by half again or more, so a long line costs few copies. */
            if (bl_pending_len > SIZE_MAX - 65536) return -1;
            size_t nc = bl_pending_cap + bl_pending_cap / 2;
            if (nc < bl_pending_len + 65536) nc = bl_pending_len + 65536;
            if (nc < bl_pending_len) return -1;
            char *nb = realloc (bl_pending_buf, nc);
            if (!nb) return -1;
            bl_pending_buf = nb;
            bl_pending_cap = nc;
        }
        struct pollfd pfd[2] = { { .fd = bl_pending_fd, .events = POLLIN },
                                 { .fd = tty, .events = POLLIN } };
        int timeout = wait_ms;
        if (wait_ms > 0)
        {
            struct timespec t1;
            clock_gettime (CLOCK_MONOTONIC, &t1);
            long spent = (long) (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
            timeout = spent >= wait_ms ? 0 : (int) (wait_ms - spent);
        }
        else if (wait_ms < 0)
            timeout = said ? -1 : bl_pending_full ? bl_quiet_left () : BL_FILL_GRACE;
        /* Distinguish scanning a flowing pipe from actually waiting for
           more. Checking readiness after SIGINT would race the writer. */
        nfds_t nfds = tty >= 0 ? 2 : 1;
        int ready = poll (pfd, nfds, 0);
        if (!ready && timeout)
        {
            ready = bl_poll (pfd, nfds, timeout);
            waited = bl_intr;
            if (waited) continue;
        }
        if (ready < 0)
        {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        if (ready == 0)
        {
            if (wait_ms >= 0) return 0;
            if (tty < 0 || said) continue;
            bl_write (tty, "\r\033[K\033[7m" BL_WAITING_TEXT "\033[m");
            said = 1;
            continue;
        }
        if (tty >= 0 && pfd[1].revents)
        {
            if (!(pfd[1].revents & POLLIN)) { tty = -1; continue; }   /* the terminal went away */
            int k = bl_less_tty_key (tty);
            if (k == bl_pending_intr && pfd[0].revents) continue;
            if (k == BL_KEY_INTR || k == bl_pending_intr)
            {
                bl_intr = k == BL_KEY_INTR;
                return bl_pending_stop (ls);
            }
            bl_unget_after (k);
            if (bl_pending_full && !pfd[0].revents && k != 'q' && k != 'Q' && k != BL_KEY_NONE)
            {
                if (!said) bl_write (tty, "\r\033[K\033[7m" BL_WAITING_TEXT "\033[m");
                said = 1;
                continue;
            }
            /* While input keeps coming, only q stops the reading. */
            if (!pfd[0].revents || k == 'q' || k == 'Q' || k == BL_KEY_NONE)
            {
                bl_pending_keyed = 1;
                return 0;
            }
            continue;
        }
        ssize_t got = read (bl_pending_fd, bl_pending_buf + bl_pending_len, 65536);
        waited = got < 0 && bl_intr;
        if (got < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (got <= 0)
        {
            /* The end of the input: a last line without a newline too. */
            int bad = got < 0 || (bl_pending_len
                                  && bl_lines_push (ls, bl_pending_buf, bl_pending_len) < 0);
            bl_pending_end ();
            return bad ? -1 : 0;
        }
        bl_pending_len += (size_t) got;
        clock_gettime (CLOCK_MONOTONIC, &bl_pending_last);
    }
    return 0;
}

static int
bl_fill_from (bl_lines *ls, size_t want, int can_read)
{
    return bl_fill_wait (ls, want, can_read, BL_FILL_BLOCK);
}

static int
bl_fill (bl_lines *ls, size_t want)
{
    return bl_fill_wait (ls, want, 1, BL_FILL_BLOCK);
}

/* Read all of the pending input into LS; once it has ended, *OPEN is
   cleared, as the end of the input is then known. */
static int
bl_fill_all (bl_lines *ls, int *open)
{
    int rc = bl_fill (ls, SIZE_MAX);
    if (bl_pending_fd < 0) *open = 0;
    return rc;
}

/* Copy the rest of the pending input to standard output unchanged. */
static int
bl_pending_drain (void)
{
    if (bl_pending_fd < 0) return 0;
    if (bl_pending_len > bl_pending_off
        && fwrite (bl_pending_buf + bl_pending_off, 1, bl_pending_len - bl_pending_off, stdout)
           != bl_pending_len - bl_pending_off)
    { bl_pending_end (); return -1; }
    char buf[65536];
    int rc = 0;
    for (;;)
    {
        /* The interrupt ends the wait for input, not a read that has begun. */
        struct pollfd more = { .fd = bl_pending_fd, .events = POLLIN };
        if (bl_poll (&more, 1, -1) < 0 && errno == EINTR) { if (bl_intr) break; continue; }
        ssize_t got = read (bl_pending_fd, buf, sizeof buf);
        if (got < 0 && errno == EINTR) { if (bl_intr) break; continue; }
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            /* A non-blocking input: wait for more of it. */
            struct pollfd pfd = { .fd = bl_pending_fd, .events = POLLIN };
            if (bl_poll (&pfd, 1, -1) < 0 && errno != EINTR) { rc = -1; break; }
            continue;
        }
        if (got < 0) { rc = -1; break; }
        if (got == 0) break;
        if (fwrite (buf, 1, (size_t) got, stdout) != (size_t) got) { rc = -1; break; }
    }
    bl_pending_end ();
    return rc;
}

static void
bl_close_input (void *arg)
{
    fclose ((FILE *) arg);
}

/* Set in the process that zless and its relatives start: LESSOPEN is theirs
   and names one of our own decompressors, which need not be there as a
   program, so this shell runs the command and not sh. */
int bashos_less_unpack;

static FILE *
bl_shell_open (char *cmd, pid_t *pid)
{
    int fd[2];
    if (pipe2 (fd, O_CLOEXEC) < 0) return NULL;
    fflush (stderr);
    *pid = fork ();
    if (*pid == 0)
    {
        dup2 (fd[1], STDOUT_FILENO);
        close (fd[0]);
        if (fd[1] != STDOUT_FILENO) close (fd[1]);
        bos_prepare_child ();
        int rc = parse_and_execute (savestring (cmd), "less", SEVAL_NOHIST | SEVAL_NOHISTEXP);
        fflush (stdout);
        fflush (stderr);
        _exit (rc);
    }
    close (fd[1]);
    FILE *f = *pid < 0 ? NULL : fdopen (fd[0], "r");
    if (!f) close (fd[0]);
    return f;
}

/* Reject invalid conversions before running either hook. */
static int
bl_substitutions (const char *fmt)
{
    int count = 0;
    for (; *fmt; fmt++)
        if (*fmt == '%') {
            if (*++fmt == 's') count++;
            else if (*fmt != '%') return -1;
        }
    return count;
}

/* For a pipe preprocessor, copy directly to the destination. Otherwise
   keep just the first line of LESSOPEN, or discard LESSCLOSE's output.
   Returns 1 for output, 0 for none, -1 on a read or write error. */
static int
bl_lessopen_run (const char *fmt, const char *name, const char *name2,
                 char *path, bl_lines *ls, int *status)
{
    size_t cap = strlen (fmt) + 4 * (strlen (name) + (name2 ? strlen (name2) : 0)) + 16;
    char *cmd = malloc (cap), *o = cmd;
    if (!cmd) return -1;
    int used = 0;
    for (const char *p = fmt; *p; p++) {
        if (p[0] == '%' && p[1] == 's' && used < 2) {
            const char *v = used++ ? (name2 ? name2 : "") : name;
            *o++ = '\'';
            for (; *v; v++) {
                if (*v == '\'') { memcpy (o, "'\\''", 4); o += 4; }
                else *o++ = *v;
            }
            *o++ = '\'';
            p++;
        } else {
            if (*p == '%' && p[1] == '%') p++;
            *o++ = *p;
        }
    }
    *o = '\0';
    fflush (stdout);
    /* SIGCHLD at its default for now: the shell's handler would reap
       the command before pclose() can learn its status (r93-a2-004). */
    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigaction (SIGCHLD, &chld_dfl, &chld_save);
    pid_t shell = -1;
    FILE *pf = bashos_less_unpack ? bl_shell_open (cmd, &shell) : popen (cmd, "r");
    free (cmd);
    if (!pf) { sigaction (SIGCHLD, &chld_save, NULL); return -1; }
    int result = 0;
    if (path || name2)
    {
        char buf[PATH_MAX];
        if (path && fgets (path, PATH_MAX, pf)) {
            size_t n = strcspn (path, "\r\n");
            if (n == PATH_MAX - 1) result = -1;
            else { path[n] = '\0'; result = n != 0; }
        }
        while (fread (buf, 1, sizeof buf, pf)) {}
    }
    else
    {
        int ch = getc (pf);
        if (ch != EOF)
        {
            ungetc (ch, pf);
            int rc = ls ? bl_read_stream (pf, ls) : bl_copy_stream (pf, 0);
            result = rc < 0 ? -1 : 1;
        }
    }
    if (ferror (pf)) result = -1;
    int st = 0;
    if (shell < 0) st = pclose (pf);
    else
    {
        fclose (pf);
        while (waitpid (shell, &st, 0) < 0 && errno == EINTR)
            ;
    }
    sigaction (SIGCHLD, &chld_save, NULL);
    if (status) *status = st;
    return result;
}

static void
bl_lessclose (const char *name, const char *alt)
{
    const char *lc = bl_env ("LESSCLOSE");
    if (!lc || !*lc) return;
    int n = bl_substitutions (lc);
    if (n < 0 || n > 2)
        bl_less_error ("LESSCLOSE ignored; must contain no more than 2 %%s\n");
    else
        bl_lessopen_run (lc, name, alt, NULL, NULL, NULL);
}

/* The wait status of the last LESSOPEN "|" preprocessor, for
   --show-preproc-errors (r93-a2-004). */
static int bl_preproc_status;

/* The lines of the last file came from a LESSOPEN "|" preprocessor: less
   takes them for piped input, so it asks nothing about a binary file, and s
   can save them. */
static int bl_preproc_lines;

/* -L / --no-lessopen: LESSOPEN is ignored for the files opened while it
   is set (r90-a2-004). Reset by each less invocation. */
static int bl_no_lessopen;

/* less's input preprocessor: LESSOPEN="|cmd %s" (or "||cmd %s") supplies the
   input on the command's output, "cmd %s" names a replacement file, cleaned
   up by LESSCLOSE. A "-" ahead of cmd asks for standard input too, as the
   name "-". Without output, "||" with status 0 is an empty file; else the
   file itself is read. Returns 1 when PATH was handled, 0 to read it directly. */
static int
bl_lessopen (const char *path, bl_lines *ls, int *rc)
{
    if (bl_no_lessopen || bl_env ("LESSSECURE")) return 0;
    const char *lo = bl_env ("LESSOPEN");
    if (!lo || !*lo) return 0;
    int pipe_form = 0;
    while (*lo == '|') { pipe_form++; lo++; }
    if (*lo == '-') lo++;
    else if (!strcmp (path, "-")) return 0;
    if (bl_substitutions (lo) != 1) {
        const char *msg = "LESSOPEN ignored: must contain exactly one %s\n";
        if (isatty (STDOUT_FILENO)) bl_less_error ("%s", msg);
        else fputs (msg, stdout);
        return 0;
    }
    int status = 0;
    char out[PATH_MAX];
    int got = bl_lessopen_run (lo, path, NULL, pipe_form ? NULL : out, ls, &status);
    if (got < 0) { *rc = -1; return 1; }
    if (!got && (pipe_form < 2 || status)) return 0;
    if (pipe_form) {
        bl_preproc_lines = 1;
        bl_preproc_status = status > 0 && strcmp (path, "-") ? status : 0;
        *rc = 0;
        bl_lessclose (path, got ? "-" : "@/\\less/\\empty/\\file/\\@");
        return 1;
    }
    FILE *f = fopen (out, "r");
    if (!f)
    {
        /* less 668 names the replacement; see bl_read_file_operand(). */
        if (!strcmp (path, "-")) *rc = 0;
        else if (ls) { bl_less_error ("%s: %s\n", out, strerror (errno)); *rc = -1; }
        else *rc = fprintf (stdout, "%s: %s\n", out, strerror (errno)) < 0 ? -1 : 0;
        return 1;
    }
    *rc = ls ? bl_read_stream (f, ls) : bl_copy_stream (f, 0);
    fclose (f);
    bl_lessclose (path, out);
    return 1;
}

/* A directory is not an error on stderr. less 668 prints "PATH is a
   directory" on stdout, and copying to a pipe it succeeds; -f prints
   "read error" the same way. So is "-" when standard input is a
   terminal. Returns 1 when the operand was one of these and has been reported. */
static int
bl_less_skip_directory (const char *path, int force)
{
    struct stat st;
    if (path && !strcmp (path, "-") && !force && isatty (STDIN_FILENO))
    {
        fputs ("- is a terminal (use -f to open it)\n", stdout);
        bl_startup_errors++;
        return 1;
    }
    if (!path || !strcmp (path, "-")) return 0;
    if (stat (path, &st) != 0 || S_ISREG (st.st_mode)) return 0;
    if (!S_ISDIR (st.st_mode))
    {
        /* A device or a FIFO, also one of the shell's <(...). */
        if (force) return 0;
        fprintf (stdout, "%s is not a regular file (use -f to see it)\n", path);
    }
    else if (force)
        fputs ("read error\n", stdout);
    else
        fprintf (stdout, "%s is a directory\n", path);
    bl_startup_errors++;
    return 1;
}

static int
bl_read_file_operand (const char *path, bl_lines *ls, FILE **follow, int force, size_t want)
{
    int pre_rc = 0;
    bl_preproc_status = bl_preproc_lines = 0;
    if (bl_lessopen (path, ls, &pre_rc)) return pre_rc;
    if (bl_less_skip_directory (path, force)) return ls ? 1 : 0;
    FILE *f = !strcmp (path, "-") ? stdin : fopen (path, "r");
    if (!f)
    {
        /* less(1)'s nonterminal copy path writes file-open diagnostics
           into the output stream and continues with a successful status.
           An actual failure writing that diagnostic still fails. */
        if (!ls)
            return fprintf (stdout, "%s: %s\n", path, strerror (errno)) < 0 ? -1 : 0;
        bl_less_error ("%s: %s\n", path, strerror (errno));
        return -1;
    }
    /* QUIT in the copy loop can unwind past this caller. Borrowed stdin
       remains the shell's responsibility; only owned operands are closed. */
    if (f != stdin) {
        begin_unwind_frame ("less input");
        add_unwind_protect (bl_close_input, f);
    }
    struct stat st;
    int regular = follow && f != stdin && fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode);
    int rc;
    if (regular && ls && want && st.st_size >= 1024 * 1024) {
        ls->cache = calloc (1, sizeof *ls->cache);
        if (ls->cache) ls->cache->fd = fileno (f);
        rc = ls->cache ? bl_index_file (f, ls, want) : -1;
    } else rc = ls ? bl_read_stream (f, ls) : bl_copy_stream (f, 1);
    int read_errno = errno;
    if (f != stdin) {
        if (regular && rc == 0) {
            *follow = f;
            discard_unwind_frame ("less input");
        } else run_unwind_frame ("less input");
    }
    if (rc < 0)
        builtin_error ("%s: %s", path, strerror (read_errno));
    return rc;
}

/* LESS_LINES and LESS_COLUMNS set the screen's size in place of the
   terminal's ACTUAL one; a negative value is taken off it (r92-a2-015). */
static int
bl_env_size (const char *var, int actual)
{
    const char *s = bl_env (var);
    if (!s || !*s) return actual;
    long v = strtol (s, NULL, 10);
    if (v < 0) v += actual;
    return v > 0 && v < 100000 ? (int) v : actual;
}

static int
bl_physical_rows (void)
{
    return bos_term_size (STDOUT_FILENO, 24, 0).ws_row;
}

static int
bl_term_rows (void)
{
    int total = bl_env_size ("LESS_LINES", bl_physical_rows ());
    return total > 1 ? total - 1 : 1;
}

static int
bl_term_cols (void)
{
    int cols = bos_term_size (STDOUT_FILENO, 0, 80).ws_col;
    return bl_env_size ("LESS_COLUMNS", cols);
}

static volatile sig_atomic_t bl_resize_seen = 0;

static void
bl_sigwinch (int sig)
{
    (void) sig;
    bl_resize_seen = 1;
}

static void
bl_watch_terminal (int signo, struct sigaction *oldsa, int *installed)
{
    struct sigaction sa;

    *installed = 0;
    memset (&sa, 0, sizeof sa);
    sa.sa_handler = bl_sigwinch;
    sigemptyset (&sa.sa_mask);
    if (sigaction (signo, &sa, oldsa) == 0)
        *installed = 1;
}

static void
bl_unwatch_terminal (int signo, const struct sigaction *oldsa, int installed)
{
    if (installed)
        sigaction (signo, oldsa, NULL);
}

/* Set when TERM is unset, "dumb" or "unknown": that terminal has no cursor
   addressing, clearing or standout, so less writes no escape sequences to
   it (a4-133). */
static int bl_dumb;

static void
bl_write (int fd, const char *s)
{
    char plain[1024];
    if (bl_dumb && strchr (s, '\033'))
    {
        /* Drop the control sequences, keep the text. */
        size_t o = 0;
        for (const char *p = s; *p && o + 1 < sizeof plain; p++)
        {
            if (*p != '\033') { plain[o++] = *p; continue; }
            if (p[1] == '[')
            {
                for (p += 2; *p && !(*p >= 0x40 && *p <= 0x7e); p++)
                    ;
                if (!*p) break;
            }
            else if (p[1]) p++;
        }
        plain[o] = '\0';
        s = plain;
    }
    size_t n = strlen (s);
    while (n)
    {
        ssize_t w = write (fd, s, n);
        if (w < 0)
        {
            if (errno == EINTR) continue;
            return;
        }
        s += w;
        n -= (size_t) w;
    }
}

/* bl_interactive's result when a binary file was not to be shown. */
#define BL_REFUSED 2

/* Ask QUESTION on the terminal before less pages, as less 668 asks about
   an existing log file or a binary file, and return the key typed:
   BL_KEY_INTR for an interrupt, -1 when there is no terminal. */
static int
bl_ask (const char *question)
{
    int tty = open ("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (tty < 0) return -1;
    struct termios old, raw;
    int have_termios = tcgetattr (tty, &old) == 0;
    if (have_termios)
    {
        raw = old;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr (tty, TCSANOW, &raw);
    }
    struct sigaction sa, old_int;
    int have_int = 0;
    memset (&sa, 0, sizeof sa);
    sa.sa_handler = bl_sigint;
    sigemptyset (&sa.sa_mask);
    if (sigaction (SIGINT, NULL, &old_int) == 0 && old_int.sa_handler != SIG_IGN)
        have_int = sigaction (SIGINT, &sa, NULL) == 0;
    bl_intr = 0;
    bl_write (tty, question);
    int key = bl_less_key (tty);
    bl_write (tty, "\n");    /* the terminal adds the carriage return */
    if (have_termios) tcsetattr (tty, TCSANOW, &old);
    if (have_int) sigaction (SIGINT, &old_int, NULL);
    bl_intr = 0;
    bl_intr_hits = 0;
    close (tty);
    return key;
}

/* What to do with the log file NAME: 'O' to write it anew, 'A' to add to it,
   'D' for no log, 'Q' to leave. One that is there is asked about; without a
   terminal it stays as it is. */
static int
bl_log_question (const char *name)
{
    struct stat st;
    char q[4200];
    if (stat (name, &st) != 0) return 'O';
    snprintf (q, sizeof q, "Warning: \"%s\" exists; Overwrite, Append, Don't log, or Quit? ", name);
    for (int answer = bl_ask (q);; )
    {
        if (answer < 0) return 'D';
        if (answer == BL_KEY_INTR || answer == 'Q') return 'Q';
        if (answer > 0 && answer < 0x80 && strchr ("OoAaDd", answer)) return answer & ~0x20;
        answer = bl_ask ("Overwrite, Append, Don't log, or Quit? (Type \"O\", \"A\", \"D\" or \"Q\") ");
    }
}

/* Options, from LESS and then the command line, as less(1) reads them. */
typedef struct {
    int rows, chop, numbers, quit_if_one;
    int unnumbered;        /* -n: no line numbers in prompts */
    int eof_quit;          /* 1 for -e (second end of file), 2 for -E (first) */
    int icase;             /* 1 for -i (unless the pattern has capitals), 2 for -I */
    int squeeze;           /* -s */
    int tabs;              /* set by -x; 0 leaves tabs to the terminal */
    int tabstop[32];       /* -x N,M,...: the stops, increasing */
    int ntabstops;
    int window;            /* -z N: lines per SPACE and b; 0 for a screen,
                              below 0 that many fewer than the terminal */
    int prompt;            /* 0, 'm' or 'M' */
    int no_init, no_tilde, follow;
    int start_end;         /* +G */
    long start_line;       /* +N, +Ng: 1-based, 0 for none */
    char start_keys[128];  /* any other +CMD */
    char *pattern;         /* -p PAT, +/PAT */
    int rawctl;            /* 0, 'R' (colour sequences raw) or 'r' (all raw) */
    int charset;           /* 'u' UTF-8, 'l' latin1, 'a' ASCII */
    int shift_step;        /* -# N: columns per horizontal scroll, 0 for half */
    int uspecial;          /* -U: backspace, tab and CR shown as ^H, ^I, ^M */
    int uprint;            /* -u: backspaces go to the terminal, and the
                              CR of CR LF is shown as ^M too */
    int proc_bs, proc_tab, proc_ret;   /* --proc-X 1 handles the character as
                              without -U, --PROC-X 2 shows it as with -U;
                              0 follows -U */
    int force;             /* -f: no binary-file question */
    char *prompt_str;      /* -P: the short prompt, in less's prompt language */
    char *prompt_m;        /* -Pm: the medium prompt (-m) */
    char *prompt_M;        /* -PM: the long prompt (-M) */
    char *prompt_eq;       /* -P=: the = message */
    char *prompt_w;        /* -Pw: the F message */
    char *logfile;         /* -o/-O: copy piped input here */
    int log_over;          /* -O: replace an existing log file */
    int clear_screen;      /* -c/-C: repaint from the top, also the first page */
    int no_squish;         /* a page was drawn, or +CMD, -p or -t was given:
                              a short page is filled with "~" */
    int header;            /* --header=N: lines kept at the top of the screen */
    int no_number_headers; /* --no-number-headers: -N skips the header lines */
    int header_cols;       /* --header=L,C: columns kept when -S scrolls sideways */
    int modelines;         /* --modelines=N: lines searched for a vim modeline */
    size_t header_start;   /* --header=L,C,N: the first header line (0-based) */
    int status_col;        /* -J: a status column */
    int status_col_width;  /* --status-col-width: its columns (2) */
    int mouse;             /* --mouse 1, --MOUSE 2 (the wheel reversed) */
    int attn;              /* -w 1, -W 2: show the first new line in standout */
    int wheel_lines;       /* --wheel-lines: lines per wheel step, 0 for 1 */
    int rscroll;           /* --rscroll: marks a chopped line; 0 is '>', '-' none */
    int hilite;            /* 0 every match, 'g' the found one, 'G' none */
    int jump;              /* -j N: the target line (from the bottom if < 0) */
    double jump_frac;      /* -j .N: the target as a fraction of the screen */
    int preproc_errors;    /* --show-preproc-errors */
    long start_pct;        /* +N% / +Np, -1 for none */
    int quit_on_intr;      /* -K: an interrupt quits */
    int intr_quit;         /* set when -K made less quit */
    int search_how;        /* 0: a new search covers the whole screen;
                              1 (-a): it skips the screen; 2 (-A): every
                              search starts after the target line */
    int wordwrap;          /* --wordwrap: fold long lines at a space */
    int match_shift;       /* --match-shift N: a match shifted into view
                              starts N columns from the left; -1 for half
                              the screen */
    double match_shift_frac;   /* --match-shift .N: a fraction of the screen */
    int numwidth;          /* --line-num-width: -N's columns (7) */
    int incsearch;         /* --incsearch: search while the pattern is typed */
    int save_marks;        /* --save-marks: marks go to the history file */
    int redraw_on_quit;    /* --redraw-on-quit: the last page again after rmcup */
    int follow_name;       /* --follow-name: F opens the file by its name again */
    char quotes[2];        /* --quotes: file names' open and close quote, '"' when 0 */
    char *tagfile;         /* -T: the tags file, "tags" when unset */
    char *tag;             /* -t, :t: a tag to find before the next page */
    char *tag_pat;         /* the tag's line: its text from the start, */
    int tag_eol;           /* to the end of the line when set, */
    long tag_line;         /* or its number */
    int tag_count;         /* the tag's matches in the tags file, */
    int tag_index;         /* and the one shown (t and T move it) */
    size_t carry_line;     /* a ^E search found CARRY_PAT on this line
                              (1-based) of the file opened next */
    int carry_rev;         /* it searched backward */
    char carry_pat[128];
    char search_opts[16];  /* --search-options: modifiers for every search */
    int quiet;             /* -q 1, -Q 2 */
    int no_lessopen;       /* -L */
    int use_color;         /* --use-color */
    int dumb;              /* -d: no warning about the terminal */
    double shift_frac;     /* -# .N: a fraction of the screen */
    /* Only told by the '_' command. */
    int buffers, auto_buffers, back_scroll, forw_scroll, intr, no_keypad;
    int no_histdups, no_vbell, file_size, exit_follow, status_line, use_backslash;
    int no_search_headers, old_bot;
    char every_cmd[128];   /* ++CMD, or +CMD typed in the session: run for
                              every file examined after the first */
} bl_less_opts;

/* Search highlighting while a page is drawn (a4-120): the pattern, and
   with -g the one line it applies to. */
static const char *bl_hl_pat;
static int bl_hl_icase, bl_hl_now;
/* The selected OSC 8 link, shown in standout: its line and number in
   the line, and whether the text being drawn is in it (r93-a2-014). */
static size_t bl_osc8_sel_line = SIZE_MAX;
static int bl_osc8_sel_ord, bl_osc8_now;
static size_t bl_hl_line = SIZE_MAX;
/* The rows of a folded line that are drawn, or measured: from BL_ROW_FROM
   up to BL_ROW_TO. From BL_ROW_ATTN on -w shows the line in standout. */
static size_t bl_row_from, bl_row_to = SIZE_MAX, bl_row_attn = SIZE_MAX;
/* The width of -J's status column, and what it shows from BL_ROW_FROM on. */
static int bl_status_cols;
static const char *bl_status_chars;
/* A row that starts at byte BL_BREAK_BYTE of the line BL_BREAK_LINE though
   the fold falls elsewhere: the page's first row when the screen's width
   or an option changed, as less 668 keeps the page's first byte. */
static size_t bl_break_line = SIZE_MAX;
static size_t bl_break_byte;
/* The line being drawn is a header line to underline. */
static int bl_header_rule;
/* LESS_COLUMNS is set: a full row may end before the terminal's edge. */
static int bl_narrowed;

/* less(1)'s display of a line on a terminal. Without -r or -R, control
   characters are made visible in standout: ESC as "ESC", other C0
   characters and DEL in caret notation (^A, ^?), bytes that are not
   characters of the charset as <XX> (and non-printing Unicode as <U+XXXX>).
   A carriage return before the newline is hidden. Backspace overstrikes
   as in nroff output: "c\bc" is bold, "_\bc" and "c\b_" are underlined,
   another "a\bb" shows b. -R passes ANSI colour (SGR, "ESC[...m") and
   OSC 8 hyperlink sequences, drops other CSI sequences, and ends each line
   with "ESC[m" (and a hyperlink close after OSC 8), as less 668 does. -r passes the other control characters
   raw too; overstrike and <XX> stay, as in less 668. The attribute
   sequences are xterm/ECMA-48 ones (less uses the terminal's so/se,
   md/me and us/ue). */
enum { BL_ATTR_NONE, BL_ATTR_BOLD, BL_ATTR_UNDERLINE, BL_ATTR_STANDOUT,
       /* Shown in standout, or in their --use-color colour. */
       BL_ATTR_CTRL, BL_ATTR_SEARCH, BL_ATTR_RSCROLL, BL_NATTR };

typedef struct {
    int attr;              /* attribute currently switched on */
    int highlight;         /* search emphasis over a styled glyph */
    int col;               /* columns used on this screen line */
    int room;              /* columns available with -S, else 0 */
    int full;              /* -S: the line is cut here */
    int skip;              /* columns still hidden by a horizontal scroll */
    int pos;               /* columns of the line so far, hidden ones too */
    int keep;              /* --header=L,C: the first C columns are not
                              scrolled away */
    int fold;              /* a line wider than ROOM goes on in the next row */
    size_t row;            /* the row of the line, */
    const char *line;      /* the line, and the byte being drawn */
    size_t at;
    size_t sgr;            /* -R: the first colour sequence since a reset */
    int raw, numbers;      /* -R; -N's width or 0, and the number each row */
    size_t number;         /* of the line shows (0 for a header line) */
} bl_out;

/* Set while a line is measured: nothing is written. 1 counts the columns
   of the whole line, 2 the rows it folds onto; then the first bytes of
   the rows from BL_ROW_FROM on go to BL_ROW_BYTES when that is set, and
   measuring stops after the byte BL_SEEK_BYTE. */
static int bl_measuring;
static size_t *bl_row_bytes, bl_seek_byte = SIZE_MAX;

/* The strings that start and end bold, underline and standout: the
   terminal's md/me, us/ue and so/se, which LESS_TERMCAP_xx overrides, and
   a -Dd/-Du/-Ds colour (a4-115). Index by BL_ATTR_*. */
static char bl_attr_on[BL_NATTR][64] = { "", "\033[1m", "\033[4m", "\033[7m" };
static char bl_attr_off[BL_NATTR][64] = { "", "\033[0m", "\033[24m", "\033[27m" };

/* --use-color: the parts of the screen less 668 colours, their -D
   letters and default colours: line numbers, the prompt, errors and
   messages, control characters, search matches and the rscroll mark
   (r80-a2-015). */
enum { BL_COL_N, BL_COL_P, BL_COL_E, BL_COL_C, BL_COL_S, BL_COL_R, BL_NCOL };
static const char bl_col_letters[] = "NPECSR";
static const char *const bl_col_default[BL_NCOL] = { "c", "kC", "kY", "kR", "kG", "kc" };
static int bl_use_color;
static char bl_col_spec[BL_NCOL][32];   /* from -D; empty for the default */
static char bl_col_sgr[BL_NCOL][64];
static char bl_bold_end[64];            /* md's end, before any -Dd */

/* The SGR colour for less's colour letters (k r g y b m c w; capitals are
   the bright ones), or -1. */
static int
bl_color_code (int ch)
{
    const char *l = "krgybmcw", *p = strchr (l, tolower (ch));
    if (!ch || !p) return -1;
    return (int) (p - l) + (isupper (ch) ? 90 : 30);
}

/* The SGR sequences for a less 668 colour SPEC into OUT: 4-bit
   [+]FG[BG] with the colour letters ("-" for none; capitals are the
   bright ones) and then attributes d or * (bold), u or _ (underline),
   s or ~ (standout), l or & (blink); or 8-bit [N][.M]. -1 when SPEC
   is not a colour. */
static int
bl_color_sgr (const char *spec, char *out, size_t sz)
{
    size_t n = 0;
    out[0] = '\0';
    if (isdigit ((unsigned char) *spec) || (*spec == '.' && isdigit ((unsigned char) spec[1])))
    {
        char *end;
        if (*spec != '.')
        {
            long fg = strtol (spec, &end, 10);
            n += (size_t) snprintf (out + n, sz - n, "\033[38;5;%ldm", fg);
            spec = end;
        }
        if (*spec == '.')
        {
            if (!isdigit ((unsigned char) spec[1])) return -1;
            long bg = strtol (spec + 1, &end, 10);
            if (n < sz) n += (size_t) snprintf (out + n, sz - n, "\033[48;5;%ldm", bg);
            spec = end;
        }
        return *spec ? -1 : 0;
    }
    if (*spec == '+') spec++;
    for (int k = 0; k < 2 && *spec; k++, spec++)
    {
        int code = bl_color_code (*spec);
        if (*spec == '-') continue;
        if (code < 0) break;
        if (n < sz) n += (size_t) snprintf (out + n, sz - n, "\033[%dm", code + (k ? 10 : 0));
    }
    for (; *spec; spec++)
    {
        const char *a = strchr ("d*u_s~l&", *spec);
        if (!a) return -1;
        static const int sgr[] = { 1, 1, 4, 4, 7, 7, 5, 5 };
        if (n < sz) n += (size_t) snprintf (out + n, sz - n, "\033[%dm", sgr[a - "d*u_s~l&"]);
    }
    return 0;
}

/* --use-color's sequences, after the options are read. Without it the
   control characters, matches and the rscroll mark stay in standout. */
static void
bl_color_finish (void)
{
    static const int parts[] = { BL_COL_C, BL_COL_S, BL_COL_R };
    if (!bl_use_color || bl_dumb)
    {
        bl_use_color = 0;
        return;
    }
    for (int i = 0; i < BL_NCOL; i++)
        if (!bl_col_spec[i][0] || bl_color_sgr (bl_col_spec[i], bl_col_sgr[i], sizeof bl_col_sgr[i]) < 0)
            bl_color_sgr (bl_col_default[i], bl_col_sgr[i], sizeof bl_col_sgr[i]);
    for (int i = 0; i < 3; i++)
    {
        strcpy (bl_attr_on[BL_ATTR_CTRL + i], bl_col_sgr[parts[i]]);
        snprintf (bl_attr_off[BL_ATTR_CTRL + i], sizeof bl_attr_off[0], "\033[m%.*s",
                  (int) sizeof bl_attr_off[0] - 4,
                  bl_attr_off[BL_ATTR_STANDOUT]);
    }
}

/* -D x COLOR: x is d (bold), u (underline) or s (standout); COLOR is
   [+]FG[.BG]. With + the colour is added to the attribute. The letters
   of --use-color's parts keep their colour for bl_color_finish; less's
   other colour letters are accepted. */
static void
bl_set_color (const char *spec, int use_color)
{
    char sgr[64];
    if (!spec[0]) { bl_less_error ("Invalid color specifier '^@'\n"); return; }
    if (!strchr ("BCEHMNPRSW12345dksu", spec[0]))
    {
        bl_less_error ("Invalid color specifier '%c'\n", spec[0]);
        return;
    }
    if (!use_color && !strchr ("dksu", spec[0]))
    {
        bl_less_error ("Set --use-color before changing colors\n");
        return;
    }
    if (bl_color_sgr (spec + 1, sgr, sizeof sgr) < 0)
    {
        bl_less_error ("Invalid color string \"%s\"\n", spec + 1);
        return;
    }
    const char *part = spec[0] ? strchr (bl_col_letters, spec[0]) : NULL;
    if (part)
    {
        snprintf (bl_col_spec[part - bl_col_letters], sizeof bl_col_spec[0], "%s", spec + 1);
        return;
    }
    int idx = spec[0] == 'd' ? BL_ATTR_BOLD : spec[0] == 'u' ? BL_ATTR_UNDERLINE
            : spec[0] == 's' ? BL_ATTR_STANDOUT : 0;
    if (!idx || !spec[1] || bl_dumb) return;
    const char *c = spec + 1;
    int plus = *c == '+';
    if (plus) c++;
    int fg = bl_color_code (*c), bg = -1;
    if (fg < 0 && *c != '.') return;
    if (*c && *c != '.') c++;
    if (*c == '.') bg = bl_color_code (c[1]);
    char on[64] = "";
    if (plus) snprintf (on, sizeof on, "%s", bl_attr_on[idx]);
    size_t n = strlen (on);
    if (fg >= 0) n += (size_t) snprintf (on + n, sizeof on - n, "\033[%dm", fg);
    if (bg >= 0 && n < sizeof on) snprintf (on + n, sizeof on - n, "\033[%dm", bg + 10);
    char off[64];
    snprintf (off, sizeof off, "\033[m%s", bl_attr_off[idx]);
    memcpy (bl_attr_on[idx], on, sizeof on);
    memcpy (bl_attr_off[idx], off, sizeof off);
}

/* This library may be omitted from a minimal shell build. */
extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

static char *
bl_screen_cap (const char *cap, const char *term)
{
    char *value = NULL;
    if (bt_compiled_lookup)
        bt_compiled_lookup (term, cap, NULL, NULL, &value, NULL);
    return value;
}

static void
bl_attr_setup (void)
{
    static const char *names[4][2] = { { 0, 0 }, { "md", "me" }, { "us", "ue" }, { "so", "se" } };
    static const char *on[4] = { "", "\033[1m", "\033[4m", "\033[7m" };
    static const char *off[4] = { "", "\033[0m", "\033[24m", "\033[27m" };
    for (int i = 1; i < 4; i++)
    {
        strcpy (bl_attr_on[i], on[i]);
        strcpy (bl_attr_off[i], off[i]);
    }
    const char *term = bl_env ("TERM");
    /* The terminal's own standout and underline, as screen's, which are
       not the common ones; without the padding they may ask for. */
    static const char *const caps[4][2] = { { 0, 0 }, { 0, 0 }, { "smul", "rmul" }, { "smso", "rmso" } };
    for (int i = 2; i < 4; i++)
        for (int k = 0; k < 2; k++)
        {
            char *v = bl_screen_cap (caps[i][k], term);
            if (v) v[strcspn (v, "$")] = '\0';
            if (v && *v && strlen (v) < 64) strcpy (k ? bl_attr_off[i] : bl_attr_on[i], v);
            free (v);
        }
    for (int i = 1; i < 4; i++)
        for (int k = 0; k < 2; k++)
        {
            char var[32];
            snprintf (var, sizeof var, "LESS_TERMCAP_%s", names[i][k]);
            const char *v = bl_env (var);
            if (v && strlen (v) < 64) strcpy (k ? bl_attr_off[i] : bl_attr_on[i], v);
        }
    term = bl_env ("TERM");
    char *move = bl_screen_cap ("cup", term);
    bl_dumb = !term || !*term || !strcmp (term, "dumb") || !strcmp (term, "unknown");
    if (!bl_dumb && !move)
    {
        /* A type the terminal database does not have, unless there is no
           database at all (r134-a5-012). */
        char *known = bl_screen_cap ("cup", "xterm");
        bl_dumb = known != NULL;
        free (known);
    }
    free (move);
    if (bl_dumb)
        for (int i = 1; i < 4; i++)
            bl_attr_on[i][0] = bl_attr_off[i][0] = '\0';
    strcpy (bl_bold_end, bl_attr_off[BL_ATTR_BOLD]);
    bl_use_color = 0;
    memset (bl_col_spec, 0, sizeof bl_col_spec);
    memset (bl_col_sgr, 0, sizeof bl_col_sgr);
}

/* A line number for -N, right-aligned in WIDTH columns (7 unless
   --line-num-width set it) and a space, in bold as less 668 draws it, and
   in its colour with --use-color. Returns the columns used; with MEASURE
   nothing is written. */
static int
bl_print_number (size_t number, int width, int measure)
{
    char digits[32];
    int len = snprintf (digits, sizeof digits, "%zu", number);
    if (measure) return (len < width ? width : len) + 1;
    printf ("%*s", len < width ? width - len : 0, "");
    if (bl_use_color)
        printf ("%s%s%s\033[m%s ", bl_attr_on[BL_ATTR_BOLD], bl_col_sgr[BL_COL_N], digits, bl_bold_end);
    else
        printf ("%s%s%s ", bl_attr_on[BL_ATTR_BOLD], digits, bl_attr_off[BL_ATTR_BOLD]);
    return (len < width ? width : len) + 1;
}

/* The columns -N's NUMBER takes before a line, with its space. */
static int
bl_number_cols (const bl_less_opts *o, size_t number)
{
    return o->numbers ? bl_print_number (number, o->numwidth, 1) : 0;
}

static int bl_ansi_seq (const char *, size_t, size_t, size_t *);
static int bl_search_match (const char *, const char *, const bl_less_opts *);
static int bl_unsearched (const bl_less_opts *, size_t);

/* Is the row of the line that W is on one to draw? */
static int
bl_row_shown (const bl_out *w)
{
    return !bl_measuring && (!w->fold || (w->row >= bl_row_from && w->row < bl_row_to));
}

static void
bl_attr (bl_out *w, int attr)
{
    if (!bl_use_color && attr > BL_ATTR_STANDOUT) attr = BL_ATTR_STANDOUT;
    int highlight = (bl_hl_now || (w->row >= bl_row_attn && !bl_status_cols))
                    && (attr == BL_ATTR_BOLD || attr == BL_ATTR_UNDERLINE);
    int search = bl_use_color ? BL_ATTR_SEARCH : BL_ATTR_STANDOUT;
    if ((w->attr == attr && w->highlight == highlight) || !bl_row_shown (w)) return;
    if (w->highlight) fputs (bl_attr_off[search], stdout);
    if (w->attr > 0 && w->attr < BL_NATTR) fputs (bl_attr_off[w->attr], stdout);
    if (attr > 0 && attr < BL_NATTR) fputs (bl_attr_on[attr], stdout);
    if (highlight) fputs (bl_attr_on[search], stdout);
    w->highlight = highlight;
    w->attr = attr;
}

/* What comes before the text on each row: -J's status column, -N's
   number, and with -R the colours in effect there. */
static void
bl_row_begin (bl_out *w)
{
    if (!bl_row_shown (w)) return;
    if (bl_status_cols)
    {
        char ch = bl_status_chars ? bl_status_chars[w->row - (w->fold ? bl_row_from : 0)] : ' ';
        if (ch != ' ' || w->row >= bl_row_attn) bl_attr (w, BL_ATTR_STANDOUT);
        putchar (ch);
        bl_attr (w, BL_ATTR_NONE);
        printf ("%*s", bl_status_cols - 1, "");
    }
    if (w->numbers && w->number) bl_print_number (w->number, w->numbers - 1, 0);
    else if (w->numbers) printf ("%*s", w->numbers, "");
    if (bl_header_rule) fputs (bl_attr_on[BL_ATTR_UNDERLINE], stdout);
    for (size_t i = w->sgr, end; w->row && i < w->at; i = end)
    {
        end = i + 1;
        if (w->line[i] == 0x1b && bl_ansi_seq (w->line, w->at, i, &end) == 'm')
            fwrite (w->line + i, 1, end - i, stdout);
    }
}

/* The line goes on in the next row. After a full row the terminal moves
   there by itself, so text copied from it has no newline (r134-a5-006). */
static void
bl_row_next (bl_out *w)
{
    if (bl_row_shown (w))
    {
        bl_attr (w, BL_ATTR_NONE);
        if (w->raw && !bl_dumb) fputs ("\033[m", stdout);
        if (w->col < w->room || bl_narrowed || w->row + 1 >= bl_row_to) putchar ('\n');
    }
    w->row++;
    w->col = w->pos = 0;
    if (bl_measuring && bl_row_bytes && w->row >= bl_row_from && w->row < bl_row_to)
        bl_row_bytes[w->row - bl_row_from] = w->at;
    bl_row_begin (w);
}

/* Write N bytes taking WIDTH columns in attribute ATTR; with -S nothing
   past the screen's width is written, and without it the rest of the line
   is folded onto the next row. */
static void
bl_emit (bl_out *w, const char *s, size_t n, int width, int attr)
{
    if (w->full) return;
    if (w->skip > 0 && w->pos >= w->keep) { w->skip = w->skip > width ? w->skip - width : 0; w->pos += width; return; }
    if (w->fold)
    {
        if (width < 0 && !w->col) return;
        if (width > 0 && w->col > 0 && w->col + width > w->room) bl_row_next (w);
    }
    else if (w->room > 0 && w->col + width > w->room) { w->full = 1; return; }
    if (bl_hl_now && attr == BL_ATTR_NONE) attr = BL_ATTR_SEARCH;
    if ((bl_osc8_now || (w->row >= bl_row_attn && !bl_status_cols)) && attr == BL_ATTR_NONE)
        attr = BL_ATTR_STANDOUT;
    bl_attr (w, attr);
    if (bl_row_shown (w)) fwrite (s, 1, n, stdout);
    w->col += width;
    w->pos += width;
}

/* The column of the tab stop after COL. -x N,M,... lists the stops; past
   the last one they repeat at the last interval (every N for one value),
   every 8 without -x, as less(1) describes (r78-a2-015). */
static int
bl_next_tab (const bl_less_opts *o, int col)
{
    int n = o->ntabstops;
    int last = n ? o->tabstop[n - 1] : 0;
    int every = n ? last - (n > 1 ? o->tabstop[n - 2] : 0) : 8;
    for (int i = 0; i < n; i++)
        if (o->tabstop[i] > col) return o->tabstop[i];
    return last + ((col - last) / every + 1) * every;
}

/* Length of the valid UTF-8 sequence at S (at most N bytes), or 0. *CP is
   its code point. Overlong forms, surrogates and values past U+10FFFF are
   not valid. */
static size_t
bl_utf8_seq (const unsigned char *s, size_t n, unsigned *cp)
{
    unsigned c = s[0];
    size_t len;
    unsigned min;
    if (c < 0x80) { *cp = c; return 1; }
    if (c >= 0xc2 && c <= 0xdf) { len = 2; c &= 0x1f; min = 0x80; }
    else if (c >= 0xe0 && c <= 0xef) { len = 3; c &= 0x0f; min = 0x800; }
    else if (c >= 0xf0 && c <= 0xf4) { len = 4; c &= 0x07; min = 0x10000; }
    else return 0;
    if (n < len) return 0;
    for (size_t i = 1; i < len; i++)
    {
        if ((s[i] & 0xc0) != 0x80) return 0;
        c = (c << 6) | (s[i] & 0x3f);
    }
    if (c < min || c > 0x10ffff || (c >= 0xd800 && c <= 0xdfff)) return 0;
    *cp = c;
    return len;
}

/* The ANSI sequence at LINE[I] (an ESC), for -R: 'm' for a colour (SGR)
   sequence, 'c' for another CSI sequence, 'o' for an OSC 8 hyperlink, else
   0. *END is the index just past it. */
static int
bl_ansi_seq (const char *line, size_t len, size_t i, size_t *end)
{
    size_t j = i + 1;
    if (j < len && line[j] == '[')
    {
        for (j++; j < len && (unsigned char) line[j] >= 0x30 && (unsigned char) line[j] <= 0x3f; j++)
            ;
        for (; j < len && (unsigned char) line[j] >= 0x20 && (unsigned char) line[j] <= 0x2f; j++)
            ;
        if (j < len && (unsigned char) line[j] >= 0x40 && (unsigned char) line[j] <= 0x7e)
        {
            *end = j + 1;
            return line[j] == 'm' ? 'm' : 'c';
        }
        return 0;
    }
    if (j + 2 < len && line[j] == ']' && line[j + 1] == '8' && line[j + 2] == ';')
    {
        for (j += 3; j < len; j++)
        {
            if (line[j] == '\a') { *end = j + 1; return 'o'; }
            if (line[j] == '\033' && j + 1 < len && line[j + 1] == '\\') { *end = j + 2; return 'o'; }
        }
    }
    return 0;
}

/* OSC 8 hyperlinks (r93-a2-014). Link WANT (from 0) of the links that
   open in LINE, an "ESC ] 8 ; PARAMS ; URI" sequence with a URI, ended
   by BEL or ESC \\: its URI and params go to *URI and *PARAMS with their
   lengths, when those are set. Returns 1 when it is there; with WANT
   negative, returns the number of links in the line. */
static int
bl_osc8_link (const char *line, size_t len, int want, const char **uri, size_t *ulen,
              const char **params, size_t *plen)
{
    int count = 0;
    for (size_t i = 0; i + 4 < len; i++)
    {
        if (memcmp (line + i, "\033]8;", 4)) continue;
        size_t p = i + 4, q = p;
        while (q < len && line[q] != ';' && line[q] != '\a' && line[q] != '\033') q++;
        if (q >= len || line[q] != ';') continue;
        size_t u = q + 1, e = u;
        while (e < len && line[e] != '\a' && line[e] != '\033') e++;
        if (e >= len) break;
        i = e;
        if (e == u) continue;   /* the end of a link */
        if (count++ == want)
        {
            if (uri) { *uri = line + u; *ulen = e - u; }
            if (params) { *params = line + p; *plen = q - p; }
            return 1;
        }
    }
    return want < 0 ? count : 0;
}

/* The COUNT-th OSC 8 link after (or with REVERSE before) link ORD of
   line LINE in LS, ORD -1 meaning before the line's first and INT_MAX
   after its last. Its line and number go to *AT and *AT_ORD. Returns 1
   when there is one. */
static int
bl_osc8_find (const bl_lines *ls, size_t line, int ord, int reverse, size_t count,
              size_t *at, int *at_ord)
{
    if (!ls->n || !count) return 0;
    if (line >= ls->n) { line = ls->n - 1; ord = INT_MAX; }
    for (;;)
    {
        int n = bl_osc8_link (bl_text (ls, line), ls->len[line], -1, NULL, NULL, NULL, NULL);
        if (!reverse)
            for (int k = ord + 1; k < n; k++)
            {
                if (--count == 0) { *at = line; *at_ord = k; return 1; }
            }
        else
            for (int k = (ord >= n ? n : ord) - 1; k >= 0; k--)
            {
                if (--count == 0) { *at = line; *at_ord = k; return 1; }
            }
        if (reverse ? line == 0 : line + 1 >= ls->n) return 0;
        line = reverse ? line - 1 : line + 1;
        ord = reverse ? INT_MAX : -1;
    }
}

/* Is the byte C printable as itself outside UTF-8 mode? */
static int
bl_byte_printable (unsigned char c, int charset)
{
    if (c >= 0x20 && c < 0x7f) return 1;
    return charset == 'l' && c >= 0xa0;
}

static int bl_shift;        /* columns scrolled to the right */

/* Are lines cut at the screen edge? With -S, and also while the view is
   scrolled sideways: as in less 668, ESC-) and RIGHT shift folded lines
   too, and they are chopped until the view is back at the first column
   (r79-a2-009). --header chops them as well. */
static int
bl_chopping (const bl_less_opts *o)
{
    return o->chop || bl_shift > 0 || o->header > 0 || o->header_cols > 0;
}
static const char *bl_search_literal (const char *, const char *, int);

/* The bytes of the printable character at S (N bytes left), with its
   columns in *WIDTH: printable ASCII, or a UTF-8 character that takes
   columns with a UTF-8 charset; 0 for anything else. */
static size_t
bl_glyph (const char *s, size_t n, int charset, int *width)
{
    unsigned char c = (unsigned char) s[0];
    unsigned cp;
    *width = 1;
    if (c >= 0x20 && c < 0x7f) return 1;
    if (charset != 'u' || c < 0x80) return 0;
    size_t len = bl_utf8_seq ((const unsigned char *) s, n, &cp);
    int cw = len ? wcwidth ((wchar_t) cp) : -1;
    if (cw <= 0) return 0;
    *width = cw;
    return len;
}

static int bl_overstrikes (const bl_less_opts *);

/* Search the displayed glyphs of nroff overstrikes. For highlighting,
   map each boundary in the compacted text back to the source bytes. */
static size_t
bl_search_text (char *text, const bl_less_opts *o, size_t *offset)
{
    size_t len = strlen (text), out = 0;
    for (size_t i = 0; i < len; ) {
        size_t end;
        if (o->rawctl == 'R' && text[i] == '\033' && bl_ansi_seq (text, len, i, &end)) {
            i = end;
            continue;
        }
        int width;
        size_t a = bl_overstrikes (o) ? bl_glyph (text + i, len - i, o->charset, &width) : 0;
        size_t b = a && i + a + 1 < len && text[i + a] == '\b'
                 ? bl_glyph (text + i + a + 1, len - i - a - 1, o->charset, &width) : 0;
        size_t src = b && !(b == 1 && text[i + a + 1] == '_') ? i + a + 1 : i;
        size_t n = src == i ? (a ? a : 1) : b;
        for (size_t j = 0; j < n; ++j) {
            if (offset) offset[out] = i + j;
            text[out++] = text[src + j];
        }
        i += b ? a + 1 + b : n;
    }
    if (offset) offset[out] = len;
    text[out] = 0;
    return out;
}

static int
bl_overstrikes (const bl_less_opts *o)
{
    return o->proc_bs ? o->proc_bs == 1 : !o->uspecial && !o->uprint;
}

/* Search and highlighting share a compiled expression for this session. */
static regex_t bl_re;
static char *bl_re_pat;
static int bl_re_fold, bl_re_ok;

static void
bl_regex_free (void)
{
    if (bl_re_ok) regfree (&bl_re);
    bl_re_ok = 0;
    free (bl_re_pat);
    bl_re_pat = NULL;
}

static regex_t *
bl_regex (const char *pat, int fold)
{
    if (!bl_re_pat || bl_re_fold != fold || strcmp (pat, bl_re_pat))
    {
        bl_regex_free ();
        bl_re_pat = strdup (pat);
        bl_re_fold = fold;
        bl_re_ok = regcomp (&bl_re, pat, REG_EXTENDED | (fold ? REG_ICASE : 0)) == 0;
    }
    return bl_re_ok ? &bl_re : NULL;
}

static int
bl_fold_search (const char *pat, int icase)
{
    if (icase != 1) return icase == 2;
    for (; *pat; pat++)
        if (isupper ((unsigned char) *pat)) return 0;
    return 1;
}

/* Is backspace, tab or carriage return (PROC, one of o->proc_*)
   processed rather than shown in caret notation? (r93-a2-002) */
static int
bl_processed (const bl_less_opts *o, int proc)
{
    return proc ? proc == 1 : !o->uspecial;
}

/* Match against what the pager shows at the end of a line. Use the
   same boundary for navigation, highlighting and the status column. */
static size_t
bl_search_length (const char *line, size_t len, const bl_less_opts *o)
{
    if (len && line[len - 1] == '\n') {
        len--;
        if (len && line[len - 1] == '\r' && bl_processed (o, o->proc_ret)
            && (o->proc_ret == 1 || !o->uprint)) len--;
    }
    return len;
}

/* The byte ranges of LINE[0..LEN) that PAT matches, at most MAX of them,
   for highlighting. A pattern that finds non-matching lines (^N, !) has no
   ranges. */
static int
bl_match_ranges (const char *line, size_t len, const char *pat, int icase,
                 size_t *from, size_t *to, int max, const bl_less_opts *o)
{
    int literal = 0, n = 0;
    for (;; pat++)
    {
        if (*pat == 0x0e || *pat == '!') return 0;
        else if (*pat == 0x12) literal = 1;
        else break;
    }
    if (!*pat) return 0;
    int fold = bl_fold_search (pat, icase);
    char *text = strndup (line, bl_search_length (line, len, o));
    if (!text) return 0;
    size_t *offset = NULL;
    len = strlen (text);
    if ((bl_overstrikes (o) && strchr (text, '\b')) || (o->rawctl == 'R' && strchr (text, '\033'))) {
        offset = calloc (len + 1, sizeof *offset);
        if (!offset) { free (text); return 0; }
        len = bl_search_text (text, o, offset);
    }
    regex_t *re = literal ? NULL : bl_regex (pat, fold);
    size_t at = 0;
    while (n < max && at <= len)
    {
        size_t s0, e0;
        if (re)
        {
            regmatch_t m;
            if (regexec (re, text + at, 1, &m, at ? REG_NOTBOL : 0) != 0) break;
            s0 = at + (size_t) m.rm_so; e0 = at + (size_t) m.rm_eo;
        }
        else
        {
            const char *h = bl_search_literal (text + at, pat, fold);
            if (!h) break;
            s0 = (size_t) (h - text); e0 = s0 + strlen (pat);
        }
        if (e0 > s0) {
            from[n] = offset ? offset[s0] : s0;
            to[n] = offset ? offset[e0] : e0;
            n++;
        }
        at = e0 > s0 ? e0 : e0 + 1;
    }
    free (offset);
    free (text);
    return n;
}

static int
bl_render_line (const char *line, size_t linelen, const bl_less_opts *o, size_t lineno,
                size_t fileno, int cols)
{
    /* --no-number-headers: the header lines have no number, and the
       first line after them is line 1, as in less 668 (r92-a2-007). */
    size_t headers = o->no_number_headers && o->header > 0 ? (size_t) o->header : 0;
    size_t number = fileno < headers ? 0 : fileno + 1 - headers;
    int prefix = bl_number_cols (o, number);
    int room = cols > prefix ? cols - prefix : cols;
    size_t len = linelen;
    if (len && line[len - 1] == '\n') len--;
    /* Measuring a line keeps -S's room only when -S is set. */
    int chop = bl_measuring ? o->chop || o->header > 0 || o->header_cols > 0 : bl_chopping (o);
    /* -r leaves long lines to the terminal, as less 668 does. */
    int fold = !chop && bl_measuring != 1 && cols > 0 && o->rawctl != 'r';
    bl_out w = { .room = chop || fold ? room : 0, .skip = chop ? bl_shift : 0,
                 .keep = chop && bl_shift > 0 ? o->header_cols : 0, .fold = fold,
                 .line = line, .sgr = SIZE_MAX, .raw = o->rawctl == 'R',
                 .numbers = prefix, .number = number };
    if (bl_measuring == 2 && bl_row_bytes && !bl_row_from) bl_row_bytes[0] = 0;
    bl_row_begin (&w);
    int link_seen = 0, link_no = 0, marker = 0;
    char buf[16];
    /* A chopped line that goes on past the screen ends with the rscroll
       character in standout (a4-119). */
    if (chop && !bl_measuring && o->rscroll != '-' && room > 1)
    {
        bl_less_opts whole = *o;
        whole.chop = whole.numbers = whole.header = whole.header_cols = 0;
        bl_measuring = 1;
        int width = bl_render_line (line, linelen, &whole, lineno, fileno, cols);
        bl_measuring = 0;
        if (width - bl_shift > room)
        {
            marker = o->rscroll ? o->rscroll : '>';
            w.room = room - 1;
        }
    }
    size_t hl_from[256], hl_to[256];
    int hl_n = 0, hl_k = 0;
    if (bl_hl_pat && !bl_measuring && !bl_unsearched (o, lineno) && (bl_hl_line == SIZE_MAX || bl_hl_line == lineno))
        hl_n = bl_match_ranges (line, linelen, bl_hl_pat, bl_hl_icase, hl_from, hl_to, 256, o);
    /* --wordwrap: a word that would run past the screen's edge starts on
       the next row, and the spaces that do not fit at the end of a row
       are dropped; leading spaces stay, and a word wider than the screen
       is folded where it reaches the edge, as in less 668 (r81-a2-009). */
    int wrap = o->wordwrap && fold, seen_word = 0;
    /* -u: whether the last character was shown as ^X, <XX> or an escape
       sequence, and whether a backspace went to the terminal. */
    int last_ctl = 0;
    for (size_t i = 0; i < len && !w.full && !(fold && w.row >= bl_row_to); )
    {
        if (bl_measuring == 2 && i > bl_seek_byte) break;
        unsigned char c = (unsigned char) line[i];
        int was_ctl = last_ctl;
        last_ctl = 0;
        w.at = i;
        if (fold && i && lineno == bl_break_line && i == bl_break_byte && w.col) bl_row_next (&w);
        if (wrap)
        {
            if (c == ' ' || c == '\t')
            {
                if (seen_word && (w.col >= room || (!w.col && w.row))) { i++; continue; }
            }
            else
            {
                if (seen_word && w.col > 0 && w.col < room && (line[i - 1] == ' ' || line[i - 1] == '\t'))
                {
                    size_t e = i;
                    while (e < len && line[e] != ' ' && line[e] != '\t') e++;
                    if (w.col + 8 * (e - i) > (size_t) room)
                    {
                        bl_less_opts word = *o;
                        word.chop = word.numbers = word.wordwrap = word.header = word.header_cols = 0;
                        int was = bl_measuring, in_link = bl_osc8_now;
                        bl_measuring = 1;
                        int width = bl_render_line (line + i, e - i, &word, lineno, fileno, cols);
                        bl_measuring = was;
                        bl_hl_now = 0;
                        bl_osc8_now = in_link;
                        if (w.col + width > room) bl_row_next (&w);
                    }
                }
                seen_word = 1;
            }
        }
        while (hl_k < hl_n && i >= hl_to[hl_k]) hl_k++;
        bl_hl_now = hl_k < hl_n && i >= hl_from[hl_k];
        /* -u: a backspace goes to the terminal as it is and takes a
           column back, as less 668 sends it; first in the line, or after
           a character shown as ^X, it is shown as ^H. */
        if (c == '\b' && o->uprint && !o->proc_bs)
        {
            if (i > 0 && !was_ctl)
            {
                bl_emit (&w, "\b", 1, -1, BL_ATTR_NONE);
            }
            else
            {
                bl_emit (&w, "^H", 2, 2, BL_ATTR_CTRL);
                last_ctl = 1;
            }
            i++;
            continue;
        }
        /* Backspace overstrike between two printable characters, wide
           ones too, as less 668 does it: the same twice is bold, with _
           underlined, and otherwise the second shows. */
        int wa, wb;
        size_t la = bl_overstrikes (o)
                    ? bl_glyph (line + i, len - i, o->charset, &wa) : 0;
        size_t lb = la && i + la + 1 < len && line[i + la] == '\b'
                    ? bl_glyph (line + i + la + 1, len - i - la - 1, o->charset, &wb) : 0;
        if (lb)
        {
            const char *a = line + i, *b = line + i + la + 1;
            int a_ = la == 1 && *a == '_', b_ = lb == 1 && *b == '_';
            if (la == lb && !memcmp (a, b, la) && !a_) bl_emit (&w, a, la, wa, BL_ATTR_BOLD);
            else if (a_ && !b_) bl_emit (&w, b, lb, wb, BL_ATTR_UNDERLINE);
            else if (b_) bl_emit (&w, a, la, wa, a_ ? BL_ATTR_BOLD : BL_ATTR_UNDERLINE);
            else bl_emit (&w, b, lb, wb, BL_ATTR_NONE);
            i += la + 1 + lb;
            continue;
        }
        if (c == '\t' && bl_processed (o, o->proc_tab))
        {
            /* Spaces, as less 668 writes them: the terminal's own stops
               are not where -x, -N or a sideways scroll puts them. */
            int next = bl_next_tab (o, w.pos);
            do bl_emit (&w, " ", 1, 1, BL_ATTR_NONE);
            while (!w.full && w.pos < next);
            i++;
            continue;
        }
        /* CR LF: the carriage return is hidden, except with -u, which
           treats it as printable, as less 668 does (r98-a2-013). */
        if (c == '\r' && i + 1 == len && linelen > len && bl_processed (o, o->proc_ret)
            && (o->proc_ret == 1 || !o->uprint))
            break;
        if (c == 0x1b && o->rawctl == 'R')
        {
            size_t end;
            int kind = bl_ansi_seq (line, len, i, &end);
            if (kind)
            {
                if (kind != 'c')
                {
                    /* Colour and hyperlink sequences take no columns. */
                    bl_attr (&w, BL_ATTR_NONE);
                    if (kind == 'm' ? bl_row_shown (&w) : !bl_measuring)
                        fwrite (line + i, 1, end - i, stdout);
                    if (kind == 'm')
                    {
                        /* A reset ends the colours the next rows repeat. */
                        int reset = end - i == 3 || (end - i == 4 && line[i + 2] == '0');
                        if (reset) w.sgr = SIZE_MAX;
                        else if (w.sgr == SIZE_MAX) w.sgr = i;
                    }
                    else
                    {
                        /* The selected link's text is in standout. */
                        int opens = bl_osc8_link (line + i, end - i, -1, NULL, NULL, NULL, NULL);
                        bl_osc8_now = opens && lineno == bl_osc8_sel_line
                                      && link_no == bl_osc8_sel_ord;
                        link_no += opens;
                        link_seen = 1;
                    }
                }
                i = end;
                last_ctl = 1;
                continue;
            }
        }
        if ((c < 0x20 || c == 0x7f) && o->rawctl == 'r')
        {
            /* -r: control characters go to the terminal as they are. */
            bl_emit (&w, line + i, 1, 0, BL_ATTR_NONE);
            i++;
            continue;
        }
        if (c == 0x1b)
        {
            bl_emit (&w, "ESC", 3, 3, BL_ATTR_CTRL);
            i++;
            last_ctl = 1;
            continue;
        }
        if (c < 0x20 || c == 0x7f)
        {
            buf[0] = '^';
            buf[1] = (char) (c == 0x7f ? '?' : c + 0x40);
            bl_emit (&w, buf, 2, 2, BL_ATTR_CTRL);
            i++;
            last_ctl = 1;
            continue;
        }
        if (c < 0x80)
        {
            bl_emit (&w, line + i, 1, 1, BL_ATTR_NONE);
            i++;
            continue;
        }
        if (o->charset == 'u')
        {
            unsigned cp;
            size_t n = bl_utf8_seq ((const unsigned char *) line + i, len - i, &cp);
            if (n)
            {
                int cw = wcwidth ((wchar_t) cp);
                if (cw >= 0)
                    bl_emit (&w, line + i, n, cw, BL_ATTR_NONE);
                else
                {
                    int bn = snprintf (buf, sizeof buf, "<U+%04X>", cp);
                    bl_emit (&w, buf, (size_t) bn, bn, BL_ATTR_CTRL);
                    last_ctl = 1;
                }
                i += n;
                continue;
            }
        }
        else if (bl_byte_printable (c, o->charset))
        {
            bl_emit (&w, line + i, 1, 1, BL_ATTR_NONE);
            i++;
            continue;
        }
        snprintf (buf, sizeof buf, "<%02X>", c);
        bl_emit (&w, buf, 4, 4, BL_ATTR_CTRL);
        i++;
        last_ctl = 1;
    }
    bl_hl_now = 0;
    bl_osc8_now = 0;
    if (marker)
    {
        /* A wide character cut in two leaves a space. */
        while (w.col < w.room) { putchar (' '); w.col++; }
        char m = (char) marker;
        bl_attr (&w, BL_ATTR_RSCROLL);
        fwrite (&m, 1, 1, stdout);
        w.col++;
    }
    bl_attr (&w, BL_ATTR_NONE);
    if (bl_measuring) return bl_measuring == 2 ? (int) w.row + 1 : prefix + w.col;
    if (bl_header_rule) fputs (bl_attr_off[BL_ATTR_UNDERLINE], stdout);
    /* less 668 resets the attributes, and closes any hyperlink. */
    if (o->rawctl == 'R' && !bl_dumb)
    {
        if (bl_row_shown (&w)) fputs ("\033[m", stdout);
        if (link_seen) fputs ("\033]8;;\033\\", stdout);
    }
    if (bl_row_shown (&w)) putchar ('\n');
    return prefix + w.col;
}

/* A place on the screen: LEAD rows above the start of the input, then row
   ROW (from 0) of line LINE. */
typedef struct { size_t line, row, lead; } bl_pos;
/* A place in the text: byte BYTE of line LINE. */
typedef struct { size_t line, byte; } bl_spot;

/* Screen rows line I takes, at most LIMIT: long lines fold onto further
   rows unless -S. */
static size_t
bl_line_rows (const bl_lines *ls, size_t i, const bl_less_opts *o, int cols, size_t limit)
{
    if (bl_chopping (o) || cols <= 0 || i >= ls->n) return 1;
    size_t from = bl_row_from, to = bl_row_to;
    bl_row_to = limit;
    bl_measuring = 2;
    size_t n = (size_t) bl_render_line (bl_text (ls, i), ls->len[i], o, i, BL_FILE_LINE (ls, i), cols);
    bl_measuring = 0;
    bl_row_from = from;
    bl_row_to = to;
    return n < limit ? n : limit;
}

/* The first bytes of N rows of line I from row FROM on, to AT: the line's
   length for rows past its last. */
static void
bl_rows_at (const bl_lines *ls, size_t i, const bl_less_opts *o, int cols, size_t from, size_t n, size_t *at)
{
    for (size_t k = 0; k < n; k++) at[k] = from + k || i >= ls->n ? (i < ls->n ? ls->len[i] : 0) : 0;
    size_t keep = bl_row_from;
    bl_row_from = from;
    bl_row_bytes = at;
    bl_line_rows (ls, i, o, cols, from + n);
    bl_row_bytes = NULL;
    bl_row_from = keep;
}

static size_t
bl_row_byte (const bl_lines *ls, const bl_less_opts *o, int cols, bl_pos p)
{
    size_t at = 0;
    if (p.row) bl_rows_at (ls, p.line, o, cols, p.row, 1, &at);
    return at;
}

/* The column of line I at which its byte BYTE is, unfolded. */
static int
bl_byte_column (const bl_lines *ls, size_t i, const bl_less_opts *o, int cols, size_t byte)
{
    bl_less_opts whole = *o;
    whole.chop = whole.numbers = whole.header = whole.header_cols = 0;
    bl_measuring = 1;
    int column = bl_render_line (bl_text (ls, i), byte, &whole, i, BL_FILE_LINE (ls, i), cols);
    bl_measuring = 0;
    return column;
}

/* The row of line I that shows its byte BYTE. */
static size_t
bl_byte_row (const bl_lines *ls, size_t i, const bl_less_opts *o, int cols, size_t byte)
{
    bl_seek_byte = byte;
    size_t n = bl_line_rows (ls, i, o, cols, SIZE_MAX);
    bl_seek_byte = SIZE_MAX;
    return n - 1;
}

/* Move P on N rows, at most to the last row of the input. Returns the
   rows that were left to go. */
static size_t
bl_rows_on (const bl_lines *ls, const bl_less_opts *o, int cols, bl_pos *p, size_t n)
{
    if (n <= p->lead) { p->lead -= n; return 0; }
    n -= p->lead;
    p->lead = 0;
    while (n && p->line < ls->n)
    {
        size_t limit = n < SIZE_MAX - p->row - 1 ? p->row + n + 1 : SIZE_MAX;
        size_t left = bl_line_rows (ls, p->line, o, cols, limit) - 1;
        left = left > p->row ? left - p->row : 0;
        if (n <= left) { p->row += n; return 0; }
        n -= left;
        if (p->line + 1 >= ls->n) { p->row += left; return n; }
        n--;
        p->line++;
        p->row = 0;
    }
    return n;
}

/* Move P back N rows, at most to the start of the input. Returns the rows
   that were left to go. */
static size_t
bl_rows_back (const bl_lines *ls, const bl_less_opts *o, int cols, bl_pos *p, size_t n)
{
    while (n > p->row)
    {
        n -= p->row;
        p->row = 0;
        if (!p->line) return n;
        n--;
        p->line--;
        p->row = bl_line_rows (ls, p->line, o, cols, SIZE_MAX) - 1;
    }
    p->row -= n;
    return 0;
}

/* The place N rows above row ROW of line LINE, with rows above the start
   of the input when the line is too near to it, as in less 668
   (r100-a2-007, r134-a5-008). */
static bl_pos
bl_place (const bl_lines *ls, const bl_less_opts *o, int cols, size_t line, size_t row, size_t n)
{
    bl_pos p = { line, row, 0 };
    p.lead = bl_rows_back (ls, o, cols, &p, n);
    return p;
}

/* The place that shows the end of the input on the last of ROWS rows. */
static bl_pos
bl_end_top (const bl_lines *ls, int rows, const bl_less_opts *o, int cols)
{
    size_t last = ls->n ? ls->n - 1 : 0;
    return bl_place (ls, o, cols, last, bl_line_rows (ls, last, o, cols, SIZE_MAX) - 1,
                     rows > 1 ? (size_t) rows - 1 : 0);
}

static int
bl_pos_after (bl_pos a, bl_pos b)
{
    return a.line != b.line ? a.line > b.line : a.row != b.row ? a.row > b.row : a.lead < b.lead;
}

/* What a page of ROWS rows from TOP on shows. */
typedef struct {
    bl_pos bottom;         /* its last row of text */
    bl_pos next;           /* the first row below it */
    int lead;              /* rows above the start of the input */
    int used;              /* rows up to the bottom one */
    size_t lines;          /* lines, also those shown in part */
} bl_view;

static bl_view
bl_view_from (const bl_lines *ls, const bl_less_opts *o, int cols, bl_pos top, int rows)
{
    bl_view v = { .bottom = top, .next = { top.line, top.row, 0 } };
    v.lead = top.lead < (size_t) rows ? (int) top.lead : rows;
    if (ls->n && v.lead >= rows) v.lead = rows - 1;
    v.used = v.lead;
    while (v.used < rows && v.next.line < ls->n)
    {
        size_t room = (size_t) (rows - v.used);
        size_t have = bl_line_rows (ls, v.next.line, o, cols, v.next.row + room + 1);
        size_t take = have > v.next.row ? have - v.next.row : 1;
        v.lines++;
        if (take > room)
        {
            v.used = rows;
            v.next.row += room;
            v.bottom = (bl_pos) { v.next.line, v.next.row - 1, 0 };
            break;
        }
        v.used += (int) take;
        v.bottom = (bl_pos) { v.next.line, v.next.row + take - 1, 0 };
        v.next = (bl_pos) { v.next.line + 1, 0, 0 };
    }
    return v;
}

/* Is the page at TO so far from the one at FROM that less 668 clears the
   screen to show it, and keeps FROM for ''? Closer ones it scrolls to. */
static int
bl_far (const bl_lines *ls, const bl_less_opts *o, int cols, int rows, bl_pos from, bl_pos to)
{
    int forward = bl_pos_after (to, from);
    bl_pos p = forward ? from : to;
    bl_rows_on (ls, o, cols, &p, (size_t) (rows - forward));
    return bl_pos_after (forward ? to : from, p);
}

/* What the page marks besides its text. */
typedef struct {
    int status;            /* -J's columns, 0 for none */
    const char *pat;       /* the search it shows, or NULL */
    const bl_spot *marks;  /* the 26 marks, or NULL */
    bl_pos attn;           /* -w: its line is in standout from this row on;
                              LINE is SIZE_MAX for none */
} bl_page_marks;

/* The row above or below the input's text. -~ leaves it blank. */
static void
bl_tilde_row (const bl_less_opts *o)
{
    if (o->no_tilde) putchar ('\n');
    else printf ("%s~%s\n", bl_dumb ? "" : bl_attr_on[BL_ATTR_BOLD], bl_dumb ? "" : bl_attr_off[BL_ATTR_BOLD]);
}

/* What -J shows beside line I, cut at the screen's edge, for the N matches
   from S to E: "*" when the screen shows one, or with -S "<" when one is to
   its left, ">" when one is to its right and "=" for both. */
static char
bl_cut_status (const bl_lines *ls, const bl_less_opts *o, int cols, size_t i,
               const size_t *s, const size_t *e, int n)
{
    long long right = (long long) bl_shift + cols - bl_number_cols (o, BL_FILE_LINE (ls, i) + 1);
#define BL_COLUMN(byte) bl_byte_column (ls, i, o, cols, byte)
    if (BL_COLUMN (ls->len[i]) <= bl_shift) return ' ';     /* nothing of the line shows */
    if (o->chop)
        return "*<>="[(BL_COLUMN (s[0]) < bl_shift) + 2 * (BL_COLUMN (e[n - 1]) > right)];
    int low = 0, high = n;      /* the first match that ends on the screen */
    while (low < high)
    {
        int k = (low + high) / 2;
        if (BL_COLUMN (e[k]) > bl_shift) high = k;
        else low = k + 1;
    }
    return low < n && BL_COLUMN (s[low]) < right ? '*' : ' ';
#undef BL_COLUMN
}

/* Draw rows FROM up to TO of line I. */
static void
bl_paint_line (const bl_lines *ls, const bl_less_opts *o, int cols, size_t i, size_t from, size_t to,
               const bl_page_marks *pm)
{
    char *chars = NULL;
    if (pm->status && to > from && (chars = malloc (to - from)))
    {
        /* -J: "*" beside a row the last search matches, else the letter
           of a mark on it. */
        size_t n = to - from, *at = malloc ((n + 1) * sizeof *at), s[256], e[256];
        memset (chars, ' ', n);
        if (at)
        {
            bl_rows_at (ls, i, o, cols, from, n + 1, at);
            int hit = pm->pat && bl_search_match (bl_text (ls, i), pm->pat, o);
            int nr = hit ? bl_match_ranges (bl_text (ls, i), ls->len[i], pm->pat, o->icase, s, e, 256, o) : 0;
            for (size_t r = 0; r < n; r++)
            {
                size_t end = at[r + 1] > at[r] ? at[r + 1] : at[r] + 1;
                for (int m = 25; pm->marks && m >= 0; m--)
                    if (pm->marks[m].line == i && !pm->marks[m].byte)
                        chars[r] = (char) ('a' + m);
                for (int k = 0; k < nr && !bl_chopping (o); k++)
                    if (s[k] < end && e[k] > at[r]) chars[r] = '*';
            }
            free (at);
            char cut = nr && bl_chopping (o) ? bl_cut_status (ls, o, cols, i, s, e, nr) : ' ';
            if (cut != ' ') chars[0] = cut;
        }
    }
    bl_status_cols = pm->status;
    bl_status_chars = chars;
    bl_row_from = from;
    bl_row_to = to;
    /* A shifted or chopped line has one row. */
    bl_row_attn = pm->attn.line != i ? SIZE_MAX : bl_chopping (o) ? 0 : pm->attn.row;
    bl_render_line (bl_text (ls, i), ls->len[i], o, i, BL_FILE_LINE (ls, i), cols);
    bl_row_attn = SIZE_MAX;
    bl_row_from = 0;
    bl_row_to = SIZE_MAX;
    bl_status_chars = NULL;
    bl_status_cols = 0;
    free (chars);
}

/* Draw the page V of LS that starts at TOP, after its first SKIP rows. */
static void
bl_paint (const bl_lines *ls, const bl_less_opts *o, int cols, bl_pos top, const bl_view *v, size_t skip,
          const bl_page_marks *pm)
{
    for (int i = 0; i < v->lead; i++)
        if (skip) skip--;
        else bl_tilde_row (o);
    for (size_t k = 0; k < v->lines; k++)
    {
        size_t i = top.line + k, from = k ? 0 : top.row;
        size_t to = i == v->bottom.line ? v->bottom.row + 1
                  : skip ? bl_line_rows (ls, i, o, cols, SIZE_MAX) : from + (size_t) v->used;
        size_t drop = skip < to - from ? skip : to - from;
        skip -= drop;
        if (from + drop < to) bl_paint_line (ls, o, cols, i, from + drop, to, pm);
    }
}

/* With -S or a header, the sideways shift that shows the first match of
   PAT on LINE (r92-a2-006), as less 668 does: none when the match ends
   within the first screen, the current one when it is already in view, the
   end of the line when the match is on its last screen, except at the end
   of the FIRST line of the input, else a shift that puts the match
   --match-shift columns (half the screen) from the left edge.
   BODY is the columns lines are drawn in, COLS the screen's. */
static int
bl_match_shift (const char *line, size_t linelen, int first, const char *pat,
                const bl_less_opts *o, int body, int cols)
{
    size_t from, to, len = linelen;
    if (len && line[len - 1] == '\n') len--;
    if (bl_match_ranges (line, len, pat, o->icase, &from, &to, 1, o) != 1) return bl_shift;
    bl_less_opts plain = *o;
    plain.chop = plain.numbers = plain.wordwrap = plain.header = plain.header_cols = 0;
    bl_measuring = 1;
    int start = bl_render_line (line, from, &plain, 0, 0, cols);
    int end = bl_render_line (line, to, &plain, 0, 0, cols);
    int whole = bl_render_line (line, len, &plain, 0, 0, cols);
    bl_measuring = 0;
    int swidth = body - bl_number_cols (o, 0) - (o->rscroll != '-' ? 1 : 0);
    if (swidth < 1) swidth = 1;
    if (end < swidth) return 0;
    if (start > bl_shift && end - swidth < bl_shift) return bl_shift;
    if ((to < len || !first) && start >= whole - swidth) return whole - swidth;
    int ms = o->match_shift_frac > 0 ? (int) (cols * o->match_shift_frac)
           : o->match_shift >= 0 ? o->match_shift : cols / 2;
    return start < ms ? 0 : start - ms;
}

/* The charset less(1) would choose: LESSCHARSET, else the locale's. */
static int
bl_less_charset (void)
{
    const char *cs = bl_env ("LESSCHARSET");
    if (cs && *cs)
    {
        if (!strncasecmp (cs, "utf", 3)) return 'u';
        if (!strncasecmp (cs, "latin", 5) || !strncasecmp (cs, "iso8859", 7)) return 'l';
        return 'a';
    }
    return MB_CUR_MAX > 1 ? 'u' : 'a';
}

/* Searches use POSIX extended regular expressions, as less built with
   them does (a4-112). A pattern starting with ^N or ! finds lines that
   do not match; ^R takes the rest literally. The compiled pattern is
   kept for the next line. */
static int
bl_search_match (const char *line, const char *pat, const bl_less_opts *o)
{
    int icase = o->icase;
    int invert = 0, literal = 0;
    for (;; pat++)
    {
        if (*pat == 0x0e || *pat == '!') invert = 1;
        else if (*pat == 0x12) literal = 1;
        else break;
    }
    int fold = bl_fold_search (pat, icase);
    char *plain = NULL;
    if (((bl_overstrikes (o) && strchr (line, '\b')) || (o->rawctl == 'R' && strchr (line, '\033')))
        && (plain = strdup (line))) {
        bl_search_text (plain, o, NULL);
        line = plain;
    }
    int hit;
    /* Plain case-sensitive text is common in large files. It needs
       neither a temporary copy of each line nor a regex engine. */
    if (literal || !*pat || (!fold && !strpbrk (pat, ".^$[](){}|*+?\\\n")))
        hit = bl_search_literal (line, pat, fold) != NULL;
    else
    {
        regex_t *re = bl_regex (pat, fold);
        size_t len = bl_search_length (line, strlen (line), o);
        char *copy = line[len] ? strndup (line, len) : NULL;
        const char *text = copy ? copy : line;
        hit = re ? regexec (re, text, 0, NULL, 0) == 0
                 : bl_search_literal (text, pat, fold) != NULL;
        free (copy);
    }
    free (plain);
    return invert ? !hit : hit;
}

/* Whether PAT, as a search takes it, is not a valid regular expression. */
static int
bl_pattern_invalid (const char *pat)
{
    for (;; pat++)
    {
        if (*pat == 0x12) return 0;
        if (*pat != 0x0e && *pat != '!') break;
    }
    if (!*pat) return 0;
    regex_t re;
    if (regcomp (&re, pat, REG_EXTENDED | REG_NOSUB) != 0) return 1;
    regfree (&re);
    return 0;
}

static const char *
bl_search_literal (const char *line, const char *pat, int fold)
{
    if (!fold) return strstr (line, pat);
    size_t n = strlen (pat);
    if (!n) return line;
    for (const char *s = line; *s; s++)
    {
        size_t i = 0;
        while (i < n && s[i] && tolower ((unsigned char) s[i]) == tolower ((unsigned char) pat[i])) i++;
        if (i == n) return s;
    }
    return NULL;
}

/* --no-search-headers: is line I a header line no search looks at? */
static int
bl_unsearched (const bl_less_opts *o, size_t i)
{
    return (o->no_search_headers & 1) && o->header > 0
           && i >= o->header_start && i < o->header_start + (size_t) o->header;
}

static int
bl_find (const bl_lines *ls, const char *pat, size_t from, int reverse, size_t *hit, const bl_less_opts *o)
{
    if (!pat || !*pat || ls->n == 0) return 0;
    if (reverse)
    {
        size_t i = from >= ls->n ? ls->n - 1 : from;
        for (;;)
        {
            if (!bl_unsearched (o, i) && bl_search_match (bl_text (ls, i), pat, o)) { *hit = i; return 1; }
            if (i == 0) break;
            i--;
        }
        return 0;
    }
    for (size_t i = from; i < ls->n; i++)
        if (!bl_unsearched (o, i) && bl_search_match (bl_text (ls, i), pat, o)) { *hit = i; return 1; }
    return 0;
}

/* Where a search can start: the top of the page, the first row below it,
   and the target row, which a repeated search goes on from. */
typedef struct { bl_spot top, next, at; } bl_search_from;

/* Does PAT match in line I from byte FROM on, up to byte TO? */
static int
bl_match_part (const bl_lines *ls, size_t i, size_t from, size_t to, const char *pat, const bl_less_opts *o)
{
    if (i >= ls->n || from >= ls->len[i] || to <= from) return 0;
    char *part = strndup (bl_text (ls, i) + from, (to < ls->len[i] ? to : ls->len[i]) - from);
    int hit = part && bl_search_match (part, pat, o);
    free (part);
    return hit;
}

/* Find the COUNT-th match of PAT for a search typed (REPEAT 0) or repeated
   with n, N or an empty pattern (REPEAT 1), as less 668 starts them: a new
   one at the top of the screen, or at its bottom line going back; a
   repeated one just after or before the target row F->AT; with -a both
   skip the lines on the screen. When the start is inside a folded line,
   the part of the line on that side of it is searched as a line
   (r134-a5-006). The match's line goes to HIT->line, and the byte its text
   was searched from to HIT->byte. */
static int
bl_search (const bl_lines *ls, const bl_less_opts *o, const char *pat, int reverse,
           int repeat, const bl_search_from *f, size_t count, bl_spot *hit)
{
    bl_spot from = o->search_how == 1 ? (reverse ? f->top : f->next)
                 : o->search_how == 0 && !repeat ? (reverse ? f->next : f->top) : f->at;
    if (!pat || !*pat || !ls->n) return 0;
    count = count ? count : 1;
    size_t line = from.line;
    hit->byte = 0;
    if (reverse)
    {
        if (from.byte && bl_match_part (ls, line, 0, from.byte, pat, o) && --count == 0)
        {
            hit->line = line;
            return 1;
        }
        if (!line) return 0;
        line--;
    }
    else if (o->search_how != 1 && (o->search_how != 0 || repeat))
        line++;
    else if (from.byte)
    {
        if (bl_match_part (ls, line, from.byte, SIZE_MAX, pat, o) && --count == 0)
        {
            *hit = from;
            return 1;
        }
        line++;
    }
    for (;;)
    {
        if (!bl_find (ls, pat, line, reverse, &hit->line, o)) return 0;
        if (--count == 0) return 1;
        if (reverse && hit->line == 0) return 0;
        line = reverse ? hit->line - 1 : hit->line + 1;
    }
}

/* Where the match HIT of PAT is shown: its line, from the byte the search
   began at, on the target row TL; or when the match is further on in the
   line than a page of ROWS rows, its own row at the bottom of the page,
   as in less 668 (r134-a5-006). */
static bl_pos
bl_place_hit (const bl_lines *ls, const bl_less_opts *o, int cols, int rows, bl_spot hit, const char *pat,
              size_t tl)
{
    size_t row = bl_byte_row (ls, hit.line, o, cols, hit.byte), from, to;
    if (!bl_chopping (o) && hit.line < ls->n
        && bl_match_ranges (bl_text (ls, hit.line) + hit.byte, ls->len[hit.line] - hit.byte, pat, o->icase,
                            &from, &to, 1, o) == 1)
    {
        size_t at = bl_byte_row (ls, hit.line, o, cols, hit.byte + from);
        if (at >= row + (size_t) rows) return bl_place (ls, o, cols, hit.line, at, (size_t) rows - 1);
    }
    return bl_place (ls, o, cols, hit.line, row, tl);
}

/* The COUNT-th match of PAT from line FROM on (back from it with
   REVERSE), FROM included. */
static int
bl_find_count (const bl_lines *ls, const bl_less_opts *o, const char *pat, size_t from,
               int reverse, size_t count, size_t *hit)
{
    for (size_t k = count ? count : 1; ; ) {
        if (!bl_find (ls, pat, from, reverse, hit, o)) return 0;
        if (--k == 0) return 1;
        if (reverse ? *hit == 0 : *hit + 1 >= ls->n) return 0;
        from = reverse ? *hit - 1 : *hit + 1;
    }
}

/* bl_search, and with WRAP (the ^W modifier) a search that finds
   nothing goes on from the other end of the file, as in less 668
   (r93-a2-005). *WRAPPED tells that it did. */
static int
bl_search_wrap (const bl_lines *ls, const bl_less_opts *o, const char *pat, int reverse,
                int repeat, const bl_search_from *f, size_t count, bl_spot *hit, int wrap, int *wrapped)
{
    *wrapped = 0;
    if (bl_search (ls, o, pat, reverse, repeat, f, count, hit)) return 1;
    hit->byte = 0;
    if (!wrap || !ls->n || !bl_find_count (ls, o, pat, reverse ? ls->n - 1 : 0, reverse, count, &hit->line))
        return 0;
    *wrapped = 1;
    return 1;
}

/* Highlighting all matches scans beyond the current screen. On a
   pipe this can discover EOF, but even a closed pipe may be much longer
   than the scan. The observed lookahead in less 668 is about 7 KiB. */
static int
bl_fill_highlights (bl_lines *ls, const bl_less_opts *o, size_t from, int *open)
{
    if (o->hilite || !bl_pending_full) return 0;
    size_t left = 7 * 1024;
    while (left && !bl_intr && !bl_pending_keyed)
    {
        if (from >= ls->n)
        {
            if (bl_pending_fd < 0) break;
            if (bl_fill (ls, ls->n + 1) < 0) return -1;
            if (from >= ls->n) break;
        }
        if (ls->len[from] >= left) break;
        left -= ls->len[from++];
    }
    if (bl_pending_fd < 0) *open = 0;
    return 0;
}

/* Read only as far as a search needs. Check newly completed lines before
   waiting for another read, even if a slow producer leaves the pipe open. */
static int
bl_fill_search (bl_lines *ls, const bl_less_opts *o, const char *pat, int reverse, int wrap,
                int first, int repeat, const bl_search_from *f, size_t count, int *open)
{
    if (bl_pending_fd < 0) return 0;
    if (reverse)
    {
        bl_spot hit;
        if (first) return bl_fill_all (ls, open);
        if (bl_search (ls, o, pat, 1, repeat, f, count, &hit))
            return bl_fill_highlights (ls, o, f->next.line, open);
        return wrap ? bl_fill_all (ls, open) : 0;
    }
    size_t from = first ? 0 : o->search_how == 1 ? f->next.line
                            : o->search_how == 0 && !repeat ? f->top.line : f->at.line + 1;
    size_t left = count ? count : 1;
    for (;;)
    {
        while (from < ls->n)
            if (bl_unsearched (o, from)) from++;
            else if (bl_search_match (bl_text (ls, from++), pat, o) && --left == 0) {
                return bl_fill_highlights (ls, o, from > f->next.line ? from : f->next.line, open);
            }
        if (bl_pending_fd < 0) { *open = 0; return 0; }
        if (bl_fill (ls, ls->n + 1) < 0) return -1;
        if (bl_intr || bl_pending_keyed) return 0;
    }
}

/* Search history, as less keeps it in its history file (a4-113). */
#define BL_HIST_MAX 100
static char *bl_hist[BL_HIST_MAX];
static int bl_hist_n, bl_hist_loaded, bl_hist_dirty;

static void
bl_hist_add (const char *pat, int unique)
{
    if (!pat || !*pat) return;
    if (unique) {
        int keep = 0;
        for (int i = 0; i < bl_hist_n; i++) {
            if (strcmp (bl_hist[i], pat)) bl_hist[keep++] = bl_hist[i];
            else free (bl_hist[i]);
        }
        bl_hist_n = keep;
    }
    if (bl_hist_n && !strcmp (bl_hist[bl_hist_n - 1], pat)) return;
    if (bl_hist_n == BL_HIST_MAX)
    {
        free (bl_hist[0]);
        memmove (bl_hist, bl_hist + 1, (BL_HIST_MAX - 1) * sizeof *bl_hist);
        bl_hist_n--;
    }
    char *copy = strdup (pat);
    if (copy) { bl_hist[bl_hist_n++] = copy; bl_hist_dirty = 1; }
}

/* LESSHISTFILE ("-" for none), else an existing ~/.lesshst, else
   $XDG_STATE_HOME/lesshst, else ~/.local/state/lesshst when that
   directory exists, else ~/.lesshst. */
static char *
bl_hist_path (void)
{
    const char *v = bl_env ("LESSHISTFILE"), *home = bl_env ("HOME");
    char *path = NULL;
    struct stat st;
    if (bl_env ("LESSSECURE")) return NULL;
    if (v && *v)
        return strcmp (v, "-") && strcmp (v, "/dev/null") ? strdup (v) : NULL;
    if (home && *home)
    {
        if (asprintf (&path, "%s/.lesshst", home) < 0) return NULL;
        if (access (path, F_OK) == 0) return path;
        free (path);
        path = NULL;
    }
    if ((v = bl_env ("XDG_STATE_HOME")) && *v)
        return asprintf (&path, "%s/lesshst", v) < 0 ? NULL : path;
    if (!home || !*home) return NULL;
    if (asprintf (&path, "%s/.local/state", home) < 0) return NULL;
    int dir = stat (path, &st) == 0 && S_ISDIR (st.st_mode);
    free (path);
    path = NULL;
    if (asprintf (&path, dir ? "%s/.local/state/lesshst" : "%s/.lesshst", home) < 0) return NULL;
    return path;
}

/* Marks as the history file keeps them, one per letter: the file (its
   real path) and the byte offset of the line the mark is on. Marks are
   read back whenever the file has them, and written with --save-marks,
   in less 668's ".mark" section: "m LETTER ROW OFFSET FILE"
   (r81-a2-013). */
static struct { char *file; size_t pos; } bl_pmark[26];
static int bl_marks_dirty;

static void
bl_hist_load (void)
{
    if (bl_hist_loaded) return;
    bl_hist_loaded = 1;
    char *path = bl_hist_path ();
    FILE *fp = path ? fopen (path, "r") : NULL;
    free (path);
    if (!fp) return;
    char line[4200];
    int search = 0, mark = 0;
    while (fgets (line, sizeof line, fp))
    {
        line[strcspn (line, "\n")] = '\0';
        if (line[0] == '.')
        {
            search = !strcmp (line, ".search");
            mark = !strcmp (line, ".mark");
        }
        else if (search && line[0] == '"') bl_hist_add (line + 1, 0);
        else if (mark && line[0] == 'm')
        {
            char *p = line + 1, *end;
            p += strspn (p, " ");
            int letter = *p;
            if (letter < 'a' || letter > 'z') continue;
            p++;
            p += strspn (p, " ");
            if (strtol (p, &end, 10) < 0 || end == p) continue;
            p = end + strspn (end, " ");
            if (!isdigit ((unsigned char) *p)) continue;
            unsigned long long pos = strtoull (p, &end, 10);
            p = end + strspn (end, " ");
            if (!*p) continue;
            char *file = strdup (p);
            if (!file) continue;
            free (bl_pmark[letter - 'a'].file);
            bl_pmark[letter - 'a'].file = file;
            bl_pmark[letter - 'a'].pos = (size_t) pos;
        }
    }
    fclose (fp);
    bl_hist_dirty = 0;
}

/* The search section is rewritten; the file's other sections (shell
   commands, marks) are kept as they were. */
static void
bl_hist_save (void)
{
    if (!bl_hist_dirty && !bl_marks_dirty) return;
    char *path = bl_hist_path ();
    if (!path) return;
    /* A link is followed, so that it stays a link, and what is no
       ordinary file, as a link to /dev/null, is left alone. */
    struct stat was;
    if (!lstat (path, &was)) {
        char *real = realpath (path, NULL);
        if (!real && errno == ENOENT) {
            /* A link to a file that is still to be made. */
            int made = open (path, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
            if (made >= 0) { close (made); real = realpath (path, NULL); }
        }
        if (real) { free (path); path = real; }
        if (!real || stat (path, &was) || !S_ISREG (was.st_mode)) { free (path); return; }
    }
    /* Stream the unchanged sections into a private sibling file. A
       failed write must leave the previous history intact. */
    char *tmp = NULL;
    if (asprintf (&tmp, "%s.XXXXXX", path) < 0) { free (path); return; }
    int fd = mkstemp (tmp);
    FILE *fp = fd < 0 ? NULL : fdopen (fd, "w");
    if (!fp) {
        if (fd >= 0) { close (fd); unlink (tmp); }
        free (tmp);
        free (path);
        return;
    }
    fputs (".less-history-file:\n", fp);
    if (bl_hist_n) {
        fputs (".search\n", fp);
        for (int i = 0; i < bl_hist_n; i++)
            fprintf (fp, "\"%s\n", bl_hist[i]);
    }
    int failed = 0;
    FILE *old = fopen (path, "r");
    if (old) {
        char line[1024];
        int skip = 1;
        while (fgets (line, sizeof line, old)) {
            if (line[0] == '.')
                skip = !strcmp (line, ".search\n") || !strcmp (line, ".less-history-file:\n")
                       || (bl_marks_dirty && !strcmp (line, ".mark\n"));
            if (!skip) fputs (line, fp);
        }
        failed = ferror (old);
        fclose (old);
    } else if (errno != ENOENT) failed = 1;
    if (bl_marks_dirty) {
        fputs (".mark\n", fp);
        for (int m = 0; m < 26; m++)
            if (bl_pmark[m].file)
                fprintf (fp, "m %c 1 %zu %s\n", 'a' + m, bl_pmark[m].pos, bl_pmark[m].file);
    }
    if (ferror (fp)) failed = 1;
    if (fclose (fp) || failed || rename (tmp, path)) unlink (tmp);
    free (tmp);
    free (path);
    bl_hist_dirty = 0;
    bl_marks_dirty = 0;
}

/* Read a line at LABEL with less's line editing: LEFT/RIGHT (ESC-h,
   ESC-l), HOME/END (ESC-0, ESC-$), BACKSPACE, DELETE, ^U erases the
   line, ^W the word before the cursor, and with HIST UP/DOWN walk the
   search history. */
/* lesskey #line-edit bindings (r93-a2-011): the action, by the number
   lesskey(1) of less 668 writes for it, of a key, of ESC and a key, and
   of a special key (BL_KEY_UP .. BL_KEY_TAB less 0x100); 0 for none. */
enum {
    BL_EA_BACKSPACE = 1, BL_EA_KILL_LINE = 2, BL_EA_RIGHT = 3, BL_EA_LEFT = 4,
    BL_EA_WORD_LEFT = 5, BL_EA_WORD_RIGHT = 6, BL_EA_INSERT = 7, BL_EA_DELETE = 8,
    BL_EA_HOME = 9, BL_EA_END = 10, BL_EA_WORD_BACKSPACE = 11, BL_EA_WORD_DELETE = 12,
    BL_EA_UP = 13, BL_EA_DOWN = 14, BL_EA_EXPAND = 15, BL_EA_FORW_COMPLETE = 17,
    BL_EA_BACK_COMPLETE = 18, BL_EA_LITERAL = 19, BL_EA_ABORT = 20, BL_EA_INVALID = 102,
};
static unsigned char bl_editmap[128], bl_editmap_esc[128], bl_editmap_special[16];

/* Called with the text whenever it changes while a line is edited:
   --incsearch searches as the pattern is typed (r81-a2-011). */
static void (*bl_edit_hook) (const char *text, void *arg);
static void *bl_edit_hook_arg;

/* What % and # stand for when a file name is completed. */
static const char *bl_edit_cur, *bl_edit_prev;
static void bl_examine_expand (const char *, const char *, const char *, char *, size_t, char, char);

/* WORD with a leading "~" or "$NAME" replaced, as the shell less 668 asks
   to expand file names does. Returns a copy. */
static char *
bl_home_word (const char *word)
{
    const char *with = NULL, *rest = word;
    char name[128];
    if (word[0] == '~' && (word[1] == '/' || !word[1])) with = bl_env ("HOME"), rest = word + 1;
    else if (word[0] == '$')
    {
        size_t n = strspn (word + 1, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789");
        if (n && n < sizeof name)
        {
            snprintf (name, sizeof name, "%.*s", (int) n, word + 1);
            with = bl_env (name);
            rest = word + 1 + n;
        }
    }
    char *out = NULL;
    if (!with) return strdup (word);
    return asprintf (&out, "%s%s", with, rest) < 0 ? NULL : out;
}

/* Completion of the file name before the cursor, as in less 668
   (r134-a5-011): TAB puts the next match in its place and ESC TAB the one
   before, with the text as it was typed between the last and the first;
   ^L puts in all of them. */
typedef struct {
    char *saved;           /* the line before, NULL when not completing */
    size_t at, saved_cur;  /* the word's start, and the cursor then */
    char **names;
    int n, i;              /* the matches, and the one shown (N for none) */
} bl_complete;

static void
bl_complete_end (bl_complete *c)
{
    bos_free_list (c->names, c->n);
    free (c->saved);
    memset (c, 0, sizeof *c);
}

static void
bl_complete_start (bl_complete *c, const char *buf, size_t cur)
{
    size_t at = 0, k = 0;
    int inq = 0;
    for (size_t i = 0; i < cur; i++)
        if (buf[i] == '\\' && i + 1 < cur) i++;
        else if (buf[i] == '"') inq = !inq;
        else if (buf[i] == ' ' && !inq) at = i + 1;
    char *word = calloc (1, cur - at + 2), *path = malloc (4096);
    c->saved = strdup (buf);
    c->at = at;
    c->saved_cur = cur;
    for (size_t i = at; word && i < cur; i++)
        if (buf[i] == '\\' && i + 1 < cur) word[k++] = buf[++i];
        else if (buf[i] != '"') word[k++] = buf[i];
    if (k && path)
    {
        bl_examine_expand (word, bl_edit_cur, bl_edit_prev, path, 4096, '\001', '\001');
        char *from = bl_home_word (path);
        size_t len = from ? strlen (from) : 0;
        char *pattern = len ? malloc (len + 2) : NULL;
        glob_t g;
        if (pattern)
        {
            memcpy (pattern, from, len);
            strcpy (pattern + len, "*");
            /* "~" is a directory, not the start of a name. */
            if (strcmp (path, "~") && glob (pattern, GLOB_MARK, NULL, &g) == 0)
            {
                c->names = calloc (g.gl_pathc, sizeof *c->names);
                for (size_t i = 0; c->names && i < g.gl_pathc; i++)
                {
                    const char *p = g.gl_pathv[i];
                    char *q = malloc (2 * strlen (p) + 1), *o = q;
                    if (!q) break;
                    for (; *p; p++)
                    {
                        if (strchr (" ;*?\t'\"()<>[]|&^`#\\$%=~{},!", *p)) *o++ = '\\';
                        *o++ = *p;
                    }
                    *o = '\0';
                    c->names[c->n++] = q;
                }
                globfree (&g);
            }
        }
        free (pattern);
        free (from);
    }
    c->i = c->n;
    free (word);
    free (path);
}

/* Put match STEP away in (0 for all of them), in the line BUF of *N bytes. */
static void
bl_complete_step (bl_complete *c, int step, char *buf, size_t bufsz, size_t *n, size_t *cur)
{
    if (!c->saved) bl_complete_start (c, buf, *cur);
    if (!c->saved || !c->n) return;
    c->i = step ? (c->i + step + c->n + 1) % (c->n + 1) : 0;
    size_t tail = strlen (c->saved) - c->saved_cur, at = c->at, len = strlen (c->saved);
    if (c->i == c->n)
    {
        memcpy (buf, c->saved, len + 1);
        *cur = c->saved_cur;
        *n = len;
        return;
    }
    for (int i = c->i; i < (step ? c->i + 1 : c->n); i++)
    {
        len = strlen (c->names[i]);
        if (at + len + tail + 2 >= bufsz) break;
        if (i > c->i) buf[at++] = ' ';
        memcpy (buf + at, c->names[i], len);
        at += len;
    }
    memcpy (buf + at, c->saved + c->saved_cur, tail + 1);
    *cur = at;
    *n = at + tail;
}

/* Read a line at the prompt LABEL. HIST is 1 for a search pattern, which
   has a history, and 2 for text with file names to complete. */
static int
bl_prompt_edit (int tty, const char *label, char *buf, size_t bufsz, int hist)
{
    if (bufsz == 0) return -1;
    size_t n = 0, cur = 0;
    int hi = bl_hist_n;
    buf[0] = '\0';
    char *hooked = bl_edit_hook ? calloc (1, bufsz) : NULL;
    bl_complete completion = { 0 };
    for (;;)
    {
        /* Redraw the prompt line with the cursor in place. */
        char tail[32];
        if (hooked)
        {
            buf[n] = '\0';
            if (strcmp (buf, hooked))
            {
                memcpy (hooked, buf, n + 1);
                bl_edit_hook (buf, bl_edit_hook_arg);
            }
        }
        bl_write (tty, "\r\033[K");
        bl_write (tty, label);
        /* Control keys (search modifiers) show as ^X. */
        size_t back = 0;
        for (size_t i = 0; i < n; i++)
        {
            char ch[2] = { buf[i], 0 };
            int ctl = (unsigned char) buf[i] < 0x20;
            if (ctl) { ch[0] = '^'; ch[1] = buf[i] + '@'; }
            write (tty, ch, ctl ? 2 : 1);
            if (i >= cur) back += ctl ? 2 : 1;
        }
        if (back)
        {
            snprintf (tail, sizeof tail, "\033[%zuD", back);
            bl_write (tty, tail);
        }
        int c = bl_less_key (tty);
        if (c == BL_KEY_NONE) { free (hooked); return -1; }
        if (c == BL_KEY_INTR) { free (hooked); bl_write (tty, "\r\033[K"); return -1; }
        if (c == BL_KEY_RET || c == '\n' || c == '\r') break;
        /* A key the lesskey #line-edit section binds does its action. */
        int ea = c > 0 && c < 128 ? bl_editmap[c]
               : c == BL_KEY_BS ? (bl_editmap[0x7f] ? bl_editmap[0x7f] : bl_editmap[0x08])
               : c == BL_KEY_TAB ? bl_editmap['\t']
               : c > 0x100 && c < 0x110 ? bl_editmap_special[c - 0x100] : 0;
        if (c == BL_KEY_TAB) c = '\t';
        if (!ea && hist == 2)
            ea = c == '\t' ? BL_EA_FORW_COMPLETE : c == 0x0c ? BL_EA_EXPAND : 0;
        if (!ea && c == BL_KEY_ESC && bl_key_pending ())
        {
            int k = bl_less_key (tty);
            ea = k > 0 && k < 128 ? bl_editmap_esc[k] : 0;
            if (!ea && hist == 2 && (k == BL_KEY_TAB || k == '\t')) ea = BL_EA_BACK_COMPLETE;
            if (!ea)
            {
                c = k == 'h' ? BL_KEY_LEFT : k == 'l' ? BL_KEY_RIGHT : k == '0' ? BL_KEY_HOME
                  : k == '$' ? BL_KEY_END : k == 'x' ? BL_KEY_DEL : BL_KEY_NONE;
                if (c == BL_KEY_NONE) continue;
            }
        }
        if (hist == 2 && (ea == BL_EA_FORW_COMPLETE || ea == BL_EA_BACK_COMPLETE || ea == BL_EA_EXPAND))
        {
            buf[n] = '\0';
            bl_complete_step (&completion, ea == BL_EA_EXPAND ? 0 : ea == BL_EA_FORW_COMPLETE ? 1 : -1,
                              buf, bufsz, &n, &cur);
            if (ea == BL_EA_EXPAND) bl_complete_end (&completion);
            continue;
        }
        bl_complete_end (&completion);
        if (ea)
        {
            size_t b = cur;
            switch (ea)
            {
            case BL_EA_BACKSPACE: c = BL_KEY_BS; break;
            case BL_EA_KILL_LINE: c = 0x15; break;
            case BL_EA_RIGHT: c = BL_KEY_RIGHT; break;
            case BL_EA_LEFT: c = BL_KEY_LEFT; break;
            case BL_EA_HOME: c = BL_KEY_HOME; break;
            case BL_EA_END: c = BL_KEY_END; break;
            case BL_EA_DELETE: c = BL_KEY_DEL; break;
            case BL_EA_UP: c = BL_KEY_UP; break;
            case BL_EA_DOWN: c = BL_KEY_DOWN; break;
            case BL_EA_WORD_LEFT:
                while (cur && buf[cur - 1] == ' ') cur--;
                while (cur && buf[cur - 1] != ' ') cur--;
                continue;
            case BL_EA_WORD_RIGHT:
                while (cur < n && buf[cur] != ' ') cur++;
                while (cur < n && buf[cur] == ' ') cur++;
                continue;
            case BL_EA_WORD_BACKSPACE:
                while (b && buf[b - 1] == ' ') b--;
                while (b && buf[b - 1] != ' ') b--;
                memmove (buf + b, buf + cur, n - cur);
                n -= cur - b; cur = b;
                continue;
            case BL_EA_WORD_DELETE:
                while (b < n && buf[b] == ' ') b++;
                while (b < n && buf[b] != ' ') b++;
                memmove (buf + cur, buf + b, n - b);
                n -= b - cur;
                continue;
            case BL_EA_LITERAL:
                /* The next key goes in as it is, a control key too. */
                c = bl_less_key (tty);
                if (c <= 0 || c >= 0x100 || n + 1 >= bufsz) continue;
                memmove (buf + cur + 1, buf + cur, n - cur);
                buf[cur++] = (char) c;
                n++;
                continue;
            case BL_EA_ABORT:
                free (hooked);
                bl_write (tty, "\r\033[K");
                return -1;
            default:
                /* invalid, and the completion actions where there are no
                   file names to complete, do nothing. */
                continue;
            }
        }
        if (c == BL_KEY_ESC) { free (hooked); bl_write (tty, "\r\033[K"); return -1; }
        /* At the start of a search pattern ^W (wrap) and ^F (first file)
           are modifiers, not editing keys (r93-a2-005, r93-a2-006), and so
           is ^S, which picks a sub-pattern (r94-a2-009). */
        int at_mods = hist == 1 && (c == 0x17 || c == 0x06 || c == 0x13);
        for (size_t i = 0; at_mods && i < cur; i++)
            if (!strchr ("\016!\022\005*\013\027\006@\023", buf[i])) at_mods = 0;
        switch (at_mods ? 0 : c)
        {
        case BL_KEY_LEFT: if (cur) cur--; continue;
        case BL_KEY_RIGHT: if (cur < n) cur++; continue;
        case BL_KEY_HOME: cur = 0; continue;
        case BL_KEY_END: cur = n; continue;
        case BL_KEY_BS: case 0x7f: case 0x08:
            if (!cur) { if (!n) { free (hooked); buf[0] = '\0'; bl_write (tty, "\r\033[K"); return 1; } continue; }
            memmove (buf + cur - 1, buf + cur, n - cur);
            n--; cur--;
            continue;
        case BL_KEY_DEL:
            if (cur < n) { memmove (buf + cur, buf + cur + 1, n - cur - 1); n--; }
            continue;
        case 0x15: n = cur = 0; continue;
        case 0x17:
        {
            size_t b = cur;
            while (b && buf[b - 1] == ' ') b--;
            while (b && buf[b - 1] != ' ') b--;
            memmove (buf + b, buf + cur, n - cur);
            n -= cur - b; cur = b;
            continue;
        }
        case BL_KEY_UP: case BL_KEY_DOWN:
            if (hist != 1) continue;
            if (c == BL_KEY_UP && hi > 0) hi--;
            else if (c == BL_KEY_DOWN && hi < bl_hist_n) hi++;
            else continue;
            if (hi < bl_hist_n) { snprintf (buf, bufsz, "%s", bl_hist[hi]); n = strlen (buf); }
            else n = 0;
            cur = n;
            continue;
        default: break;
        }
        /* ^N, ^R, ^E and ^K are search modifiers; other control keys are
           ignored. */
        if (c >= 0x100 || c == 0x7f
            || (c < 0x20 && c != '\t' && c != 0x0e && c != 0x12 && c != 0x05 && c != 0x0b && !at_mods)) continue;
        if (n + 1 >= bufsz) continue;
        memmove (buf + cur + 1, buf + cur, n - cur);
        buf[cur++] = (char) c;
        n++;
    }
    free (hooked);
    buf[n] = '\0';
    /* A shell command's output goes below the command. */
    if (bl_dumb && label[0] != '!')
    {
        bl_write (tty, "\r");
        for (size_t i = 0; i < n + strlen (label); i++) bl_write (tty, " ");
        bl_write (tty, "\r");
    }
    else bl_write (tty, label[0] == '!' ? "\r\n" : "\r\033[K");
    return 0;
}

/* A prompt whose text has file names: see bl_prompt_edit. */
static int
bl_prompt_files (int tty, const char *label, char *buf, size_t bufsz)
{
    int r = bl_prompt_edit (tty, label, buf, bufsz, 2);
    return r > 0 ? -1 : r;
}

static int
bl_prompt_line (int tty, const char *label, char *buf, size_t bufsz)
{
    int r = bl_prompt_edit (tty, label, buf, bufsz, 0);
    return r > 0 ? -1 : r;
}

static size_t bl_bytes (const bl_lines *ls, size_t lines);
static int bl_less_apply (bl_less_opts *o, char letter, const char *value);
static void bl_less_header (bl_less_opts *o, const char *value, size_t current);

/* NUM as a percentage of DEN, rounded to the nearest whole number with
   ties to even, as less 668 computes every percentage it shows. */
static unsigned
bl_percent (size_t num, size_t den)
{
    if (den == 0) return 100;
    size_t q = num / den, r = num % den;
    size_t quot = q * 100 + r * 100 / den, rem = r * 100 % den;
    return (unsigned) (quot + (den / 2 < rem + (quot & ~den & 1)));
}

/* Write the prompt S in at most COLS display columns, so that it never
   wraps onto a second row and scrolls the page: like less 668 (load_line),
   a prompt that is too wide keeps its last COLS columns. */
static void
bl_write_fit (int tty, const char *s, int cols, const bl_less_opts *o)
{
    size_t n = strlen (s), nch = 0;
    if (cols < 1) cols = 1;
    /* The byte offset and width of each character. */
    size_t *at = malloc ((n + 1) * sizeof *at);
    int *wd = malloc ((n + 1) * sizeof *wd);
    if (!at || !wd) { free (at); free (wd); bl_write (tty, s); return; }
    long total = 0;
    for (size_t i = 0; i < n; )
    {
        unsigned cp;
        size_t step;
        int w;
        unsigned char c = (unsigned char) s[i];
        if (c >= 0x80 && o->charset == 'u'
            && (step = bl_utf8_seq ((const unsigned char *) s + i, n - i, &cp)) > 0)
        {
            w = wcwidth ((wchar_t) cp);
            if (w < 0) w = 1;
        }
        else
            step = 1, w = c < 0x20 || c == 0x7f ? 0 : 1;
        at[nch] = i; wd[nch++] = w; total += w; i += step;
    }
    at[nch] = n;
    size_t from = 0, to = nch;
    while (total > cols && from < nch) total -= wd[from++];
    /* A wide character cut in two shows as spaces, as in less. */
    int pad = from > 0 && total < cols ? cols - (int) total : 0;
    char *cut = malloc (n + (size_t) pad + 1);
    if (cut)
    {
        memset (cut, ' ', (size_t) pad);
        memcpy (cut + pad, s + at[from], at[to] - at[from]);
        cut[pad + at[to] - at[from]] = '\0';
        bl_write (tty, cut);
        free (cut);
    }
    else bl_write (tty, s);
    free (at); free (wd);
}

/* What a less prompt string can refer to (less(1) PROMPTS). */
typedef struct {
    const char *name;
    size_t top, bottom, lines;          /* 1-based lines; LINES is the total */
    size_t btop, bbottom, bytes;
    int at_end, index, count, first;
    size_t bnext;                       /* the byte just past the bottom line */
    size_t plines;                      /* less's line count for %P */
    size_t middle;                      /* the middle line, for %lm; 0 unknown */
    const char *editor;                 /* %E */
    const char *osc8;                   /* %o: the selected OSC 8 link's URI */
    const char *next;                   /* %x: the next file's name, or NULL */
    const char *kind;                   /* %T: "file", or "tag" with -t */
    size_t page;                        /* lines per page, for %d/%D; 0 unknown */
    int lines_known;                    /* LINES is known (0 for an empty input) */
    int unnumbered;                     /* -n: lines are not counted */
    size_t bmiddle, jump_line, bjump;
} bl_pctx;

/* The value of the prompt item at P ("lt", "pb", ...), as a number, or -1
   when it is not known. *LEN is the item's length. */
static long long
bl_prompt_value (const char *p, const bl_pctx *c, int *len)
{
    *len = 1;
    char k = p[0], w = p[1];
    int where = (w == 't' || w == 'b' || w == 'B' || w == 'm' || w == 'j') ? w : 0;
    if (where && strchr ("blpdP", k)) *len = 2;
    /* "B" is the line after the bottom one (the last line at the end). */
    size_t line = where == 'b' ? c->bottom : where == 'B'
                ? (c->lines && c->bottom >= c->lines ? c->lines : c->bottom + 1)
                : where == 'm' && c->middle ? c->middle
                : where == 'j' && c->jump_line ? c->jump_line : c->top;
    size_t byte = where == 'b' ? c->bbottom : where == 'B' ? c->bnext
                : where == 'm' ? c->bmiddle : where == 'j' ? c->bjump : c->btop;
    /* An empty input has no lines, so no line or page numbers, and no
       pages: %D is 0 (r99-a2-019). */
    int empty = c->lines_known && !c->lines;
    switch (k)
    {
    case 'l': return empty || c->unnumbered ? -1 : (long long) line;
    case 'L': return c->lines_known && !empty && !c->unnumbered ? (long long) c->lines : -1;
    case 'b': return (long long) byte;
    case 'B': case 's': return c->lines_known ? (long long) c->bytes : -1;
    case 'p': return c->bytes ? (long long) bl_percent (byte, c->bytes) : -1;
    case 'c': return bl_shift;
    case 'P': return c->plines && !c->unnumbered ? (long long) bl_percent (line, c->plines) : -1;
    /* %d/%D: the page a line is on, as less 668 counts pages of
       screen height less one (and the header lines) lines; %D is the
       page of the last line, 0 for an empty input (r99-a2-019). */
    case 'd': return line && c->page && !empty && !c->unnumbered ? (long long) ((line - 1) / c->page + 1) : -1;
    case 'D':
        if (!c->lines_known || !c->page || (c->unnumbered && !empty)) return -1;
        return c->lines ? (long long) ((c->lines - 1) / c->page + 1) : 0;
    case 'i': return c->index + 1;
    case 'm': return c->count;
    }
    return -1;
}

/* Skip from P to the end of the current branch: the ':' (when COLON) or
   '.' at this nesting level. Returns the position after it. */
static const char *
bl_prompt_skip (const char *p, int colon)
{
    int depth = 0;
    for (; *p; p++)
    {
        if (*p == '\\' && p[1]) { p++; continue; }
        if (*p == '%' && p[1]) { p++; if (strchr ("blpdP", *p) && p[1] && strchr ("tbBmj", p[1])) p++; continue; }
        if (*p == '?') { depth++; continue; }
        if (*p == '.') { if (!depth) return p + 1; depth--; continue; }
        if (*p == ':' && !depth && colon) return p + 1;
    }
    return p;
}

/* Expand the less prompt FMT into OUT. */
static void
bl_prompt_eval (const char *fmt, const bl_pctx *c, char *out, size_t sz)
{
    size_t n = 0;
    char num[32];
#define BL_PUT(s) do { for (const char *q_ = (s); *q_ && n + 1 < sz; ) out[n++] = *q_++; } while (0)
    for (const char *p = fmt; *p; )
    {
        if (*p == '\\' && p[1]) { char ch[2] = { p[1], 0 }; BL_PUT (ch); p += 2; continue; }
        if (*p == '?')
        {
            p++;
            if (!*p) break;
            int len = 1, truth;
            switch (*p)
            {
            case 'a': truth = n > 0; break;
            case 'e': truth = c->at_end; break;
            case 'c': truth = bl_shift != 0; break;
            case 'g': case 'f': truth = c->name && *c->name; break;
            case 'n': truth = c->first; break;
            case 'x': truth = c->next != NULL; break;
            case 'm': truth = c->count > 1; break;
            /* ?L and ?D: the input's end is known (also when it is
               empty), as in less 668. */
            case 's': case 'B': truth = c->lines_known; break;
            case 'D': case 'L': truth = c->lines_known && !c->unnumbered; break;
            case 'b': case 'p': case 'P': case 'd': case 'l':
                truth = bl_prompt_value (p, c, &len) >= 0; break;
            default: truth = 0; break;
            }
            p += *p ? len : 0;
            if (!truth) p = bl_prompt_skip (p, 1);
            continue;
        }
        if (*p == ':') { p = bl_prompt_skip (p + 1, 0); continue; }
        if (*p == '.') { p++; continue; }
        if ((*p == '%' || *p == '\\') && !p[1]) break;
        if (*p == '%')
        {
            p++;
            int len = 1;
            switch (*p)
            {
            case 'f': BL_PUT (c->name ? c->name : "-"); break;
            case 'F': { const char *b = c->name ? strrchr (c->name, '/') : NULL;
                        BL_PUT (b ? b + 1 : c->name ? c->name : "-"); break; }
            case 'E': {
                const char *editor = c->editor;
                if (!editor || !*editor) editor = bl_env ("VISUAL");
                if (!editor || !*editor) editor = bl_env ("EDITOR");
                BL_PUT (editor && *editor ? editor : "/usr/bin/editor");
                break;
            }
            case 'g':
            {
                /* The file name quoted for the shell, as less does: a
                   backslash before each metacharacter (quotes around a
                   name with a newline, which a backslash cannot carry). */
                const char *nm = c->name ? c->name : "-";
                if (strchr (nm, '\n'))
                {
                    BL_PUT ("'");
                    for (const char *q = nm; *q; q++)
                        if (*q == '\'') BL_PUT ("'\\''");
                        else { char one[2] = { *q, 0 }; BL_PUT (one); }
                    BL_PUT ("'");
                    break;
                }
                for (const char *q = nm; *q; q++)
                {
                    char one[3] = { '\\', *q, 0 };
                    BL_PUT (strchr (" ;*?\t'\"()<>[]|&^`#\\$%=~{},!", *q) ? one : one + 1);
                }
                break;
            }
            case 'o': BL_PUT (c->osc8 ? c->osc8 : "?"); break;
            case 'x': BL_PUT (c->next ? c->next : "?"); break;
            case 'T': BL_PUT (c->kind ? c->kind : "file"); break;
            case 't': while (n && out[n - 1] == ' ') n--; break;
            default:
            {
                if (!strchr ("bBcdDilLmPps", *p)) break;
                long long v = bl_prompt_value (p, c, &len);
                if (v < 0) BL_PUT ("?");
                else { snprintf (num, sizeof num, "%lld", v); BL_PUT (num); }
            }
            }
            p += len;
            continue;
        }
        char ch[2] = { *p++, 0 };
        BL_PUT (ch);
    }
#undef BL_PUT
    out[n] = '\0';
}

typedef struct {
    char **names;
    int count, index;
    int owned;      /* names from here on were allocated (by :e) */
    char *prev;     /* the file shown before this one, for :e # */
    struct bl_filepos { char *key; size_t line; } *pos;
    int npos;       /* where each file shown before was left */
    /* The lines LESSOPEN's preprocessor gave for READY_NAME when :n, :p,
       :x or :d checked it, for the outer loop to show, with the
       preprocessor's status (bl_files_open_error). */
    char *ready_name;
    bl_lines ready;
    int ready_status, ready_piped;
    int binary_ok;         /* the next file looks binary, and is wanted */
    /* Standard input ("-") read once, kept while another file is shown,
       as less 668 keeps it for :n or :p back to it. */
    bl_lines input;
    int have_input;
} bl_files;

/* The entry for PATH among the saved positions, or -1. Files are known
   by their real path, as bl_files_find() knows them; KEYP gets the key. */
static int
bl_files_slot (const bl_files *f, const char *path, char **keyp)
{
    char *key = realpath (path, NULL);
    if (!key) key = strdup (path);
    int at = -1;
    for (int i = 0; key && i < f->npos && at < 0; i++)
        if (!strcmp (f->pos[i].key, key)) at = i;
    if (keyp) *keyp = key;
    else free (key);
    return at;
}

/* The saved first line of PATH's last page, as less 668 keeps each
   file's position for :n, :p, :x and :e of a file it has (r97-c-004).
   With ADD a missing entry is made; NULL when there is none. */
static size_t *
bl_files_pos (bl_files *f, const char *path, int add)
{
    char *key = NULL;
    int at = bl_files_slot (f, path, add ? &key : NULL);
    if (at >= 0 || !key) { free (key); return at >= 0 ? &f->pos[at].line : NULL; }
    struct bl_filepos *more = realloc (f->pos, (f->npos + 1UL) * sizeof *more);
    if (!more) { free (key); return NULL; }
    f->pos = more;
    more[f->npos].key = key;
    more[f->npos].line = 0;
    return &more[f->npos++].line;
}

/* A file :d takes off the list starts at its top if it comes back. */
static void
bl_files_forget (bl_files *f, const char *path)
{
    int at = bl_files_slot (f, path, NULL);
    if (at < 0) return;
    free (f->pos[at].key);
    f->pos[at] = f->pos[--f->npos];
}

/* The index of PATH in the list (the same name, or the same real path),
   or -1, as less 668 finds a file it already has. */
static int
bl_files_find (const bl_files *f, const char *path)
{
    char *real = realpath (path, NULL);
    int at = -1;
    for (int i = 0; i < f->count && at < 0; i++)
    {
        if (!strcmp (f->names[i], path)) at = i;
        else if (real)
        {
            char *other = realpath (f->names[i], NULL);
            if (other && !strcmp (other, real)) at = i;
            free (other);
        }
    }
    free (real);
    return at;
}

/* Take the file at AT off the list, as :d does; a name from OWNED on was
   allocated and is freed. The current index keeps naming the same file. */
static void
bl_files_drop (bl_files *f, int at)
{
    bl_files_forget (f, f->names[at]);
    if (at >= f->owned) free (f->names[at]);
    else f->owned--;
    memmove (f->names + at, f->names + at + 1, (size_t) (f->count - at - 1) * sizeof *f->names);
    f->count--;
    if (f->index > at) f->index--;
}

/* Put a copy of PATH into the list at AT, as less 668 puts a file :e
   names after the current one. The names before OWNED are copied first,
   so that every name from AT on can be freed. Returns AT, or -1. */
static int
bl_files_insert (bl_files *f, int at, const char *path)
{
    while (f->owned > 0)
    {
        char *own = strdup (f->names[f->owned - 1]);
        if (!own) return -1;
        f->names[--f->owned] = own;
    }
    char *copy = strdup (path);
    char **names = copy ? realloc (f->names, (f->count + 1UL) * sizeof *names) : NULL;
    if (!names) { free (copy); return -1; }
    f->names = names;
    memmove (names + at + 1, names + at, (size_t) (f->count - at) * sizeof *names);
    names[at] = copy;
    f->count++;
    return at;
}

/* A name and what bl_files_unique() knows it by: its real path, or the
   name itself when it has none, each marked so the two never meet. */
struct bl_unique { char *key; int at; };

static int
bl_unique_cmp (const void *x, const void *y)
{
    const struct bl_unique *a = x, *b = y;
    int c = strcmp (a->key, b->key);
    return c ? c : (a->at > b->at) - (a->at < b->at);
}

/* Drop the names among the N in V that name a file named before (the
   same name, or the same real path, as bl_files_find() matches them), as
   less 668 keeps one entry for each file, in the first one's place under
   the shortest of the names. Each real path is found once and the keys
   are sorted, so many operands stay quick. Returns how many are left;
   with no memory, all of them. */
static int
bl_files_unique (char **v, int n)
{
    if (n < 2) return n;
    struct bl_unique *u = calloc ((size_t) n, sizeof *u);
    char *dup = calloc ((size_t) n, 1);
    int ok = u && dup;
    for (int i = 0; ok && i < n; i++)
    {
        char *real = realpath (v[i], NULL);
        const char *what = real ? real : v[i];
        size_t len = strlen (what);
        u[i].at = i;
        u[i].key = malloc (len + 2);
        if (u[i].key)
        {
            u[i].key[0] = real ? 'r' : 'n';
            memcpy (u[i].key + 1, what, len + 1);
        }
        else ok = 0;
        free (real);
    }
    int kept = n;
    if (ok)
    {
        qsort (u, (size_t) n, sizeof *u, bl_unique_cmp);
        /* The entry keeps the first place, and the shortest name given
           for the file, the first of those, as less 668 adopts a
           shorter name for a file it has. */
        for (int i = 1, first = 0; i < n; i++)
        {
            if (strcmp (u[i].key, u[first].key)) { first = i; continue; }
            dup[u[i].at] = 1;
            if (strlen (v[u[i].at]) < strlen (v[u[first].at])) v[u[first].at] = v[u[i].at];
        }
        kept = 0;
        for (int i = 0; i < n; i++)
            if (!dup[i]) v[kept++] = v[i];
    }
    for (int i = 0; u && i < n; i++) free (u[i].key);
    free (u);
    free (dup);
    return kept;
}

/* :e's file name with "%" made the current file and "#" the one shown
   before it ("%%" and "##" are the characters), as less 668 expands it;
   without such a file the character stays. A name with a blank, a quote
   or a backslash is put between the quotes OQ and CQ (--quotes, '"' by
   default) for bl_examine_words(). */
static void
bl_examine_expand (const char *in, const char *cur, const char *prev, char *out, size_t sz,
                   char oq, char cq)
{
    size_t k = 0;
    char meta[] = { ' ', '\t', '\\', oq, cq, '\0' };
    for (; *in && k + 1 < sz; in++)
    {
        const char *with = *in == '%' ? cur : *in == '#' ? prev : NULL;
        if ((*in == '%' || *in == '#') && in[1] == *in) out[k++] = *in++;
        else if (with)
        {
            int quote = with[strcspn (with, meta)] != '\0';
            if (quote && k + 1 < sz) out[k++] = oq;
            for (; *with && k + 2 < sz; with++)
            {
                if (quote && (*with == cq || *with == '\\')) out[k++] = '\\';
                out[k++] = *with;
            }
            if (quote && k + 1 < sz) out[k++] = cq;
        }
        else out[k++] = *in;
    }
    out[k] = '\0';
}

/* A ! command with "%" made the current file and "#" the one shown
   before it, as less 668 expands it ("%%" and "##" are the characters;
   without such a file the character stays). A name with characters the
   shell would act on goes in single quotes (r93-a2-010). */
static void
bl_shell_expand (const char *in, const char *cur, const char *prev, char *out, size_t sz)
{
    size_t k = 0;
    for (; *in && k + 1 < sz; in++)
    {
        const char *with = *in == '%' ? cur : *in == '#' ? prev : NULL;
        if ((*in == '%' || *in == '#') && in[1] == *in) out[k++] = *in++;
        else if (with)
        {
            int quote = !*with || with[strspn (with, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
                                                     "abcdefghijklmnopqrstuvwxyz"
                                                     "0123456789_./,+:@-")] != '\0';
            if (quote && k + 1 < sz) out[k++] = '\'';
            for (; *with && k + 5 < sz; with++)
            {
                if (quote && *with == '\'') { memcpy (out + k, "'\\''", 4); k += 4; }
                else out[k++] = *with;
            }
            if (quote && k + 1 < sz) out[k++] = '\'';
        }
        else out[k++] = *in;
    }
    out[k] = '\0';
}

/* The names :e's TEXT gives, as less 668 has them (r92-a2-004): blanks
   separate them, the quotes OQ and CQ (--quotes, '"' by default, as in
   r94-a2-012) and a backslash quote characters, and a
   word with *, ? or [ and no quoting stands for the files it matches,
   or for itself when it matches none. Returns a NULL-ended list of
   copies with their number in *N, or NULL. */
static char **
bl_examine_words (const char *text, int *n, char oq, char cq)
{
    char **v = NULL, *word = malloc (strlen (text) + 1);
    int cnt = 0;
    *n = 0;
    if (!word) return NULL;
    for (const char *p = text;;)
    {
        p += strspn (p, " \t");
        if (!*p) break;
        size_t k = 0;
        int quoted = 0, inq = 0;
        for (; *p && (inq || (*p != ' ' && *p != '\t')); p++)
        {
            if (inq ? *p == cq : *p == oq) { inq = !inq; quoted = 1; continue; }
            if (*p == '\\' && p[1] && (!inq || p[1] == cq || p[1] == '\\')) { p++; quoted = 1; }
            word[k++] = *p;
        }
        word[k] = '\0';
        if (!quoted && (word[0] == '~' || word[0] == '$'))
        {
            char *home = bl_home_word (word), *room = home ? realloc (word, strlen (home) + strlen (p) + 1) : NULL;
            if (room) strcpy (word = room, home);
            free (home);
        }
        glob_t g;
        int globbed = !quoted && strpbrk (word, "*?[") && glob (word, 0, NULL, &g) == 0;
        size_t add = globbed ? g.gl_pathc : 1;
        char **nv = realloc (v, (cnt + add + 1) * sizeof *v);
        if (nv) v = nv;
        for (size_t i = 0; nv && i < add; i++)
        {
            char *copy = strdup (globbed ? g.gl_pathv[i] : word);
            if (copy) v[cnt++] = copy;
        }
        if (globbed) globfree (&g);
        if (!nv) break;
    }
    free (word);
    if (v) v[cnt] = NULL;
    *n = cnt;
    return v;
}

/* The name typed for a log file, in its place: without the blanks around it,
   "~", a variable and quotes read as the shell reads them. Blanks inside of it
   belong to it. */
static void
bl_log_name (char *name, size_t size)
{
    int n = 0;
    size_t len;
    char *start = name + strspn (name, " \t");
    memmove (name, start, strlen (start) + 1);
    for (len = strlen (name); len && (name[len - 1] == ' ' || name[len - 1] == '\t'); ) name[--len] = '\0';
    char mark = *name == '\'' && len > 1 && name[len - 1] == '\'' ? '\'' : '"';
    char **words = bl_examine_words (name, &n, mark, mark);
    if (n == 1) snprintf (name, size, "%s", words[0]);
    bos_free_list (words, n);
}

/* Why :e cannot show PATH, as less 668 says it (r92-a2-009): written to
   BUF and returned, or NULL when it can be read. */
static const char *
bl_examine_error (const char *path, int force, char *buf, size_t sz)
{
    struct stat st;
    int fd = -1;
    if (stat (path, &st) == 0 && S_ISDIR (st.st_mode))
        snprintf (buf, sz, "%s is a directory  (press RETURN)", path);
    else if (!force && stat (path, &st) == 0 && !S_ISREG (st.st_mode))
        snprintf (buf, sz, "%s is not a regular file (use -f to see it)  (press RETURN)", path);
    else if ((fd = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)) < 0)
        snprintf (buf, sz, "%s: %s  (press RETURN)", path, strerror (errno));
    else
    {
        close (fd);
        return NULL;
    }
    return buf;
}

/* Drop the lines bl_files_open_error() kept. */
static void
bl_files_unready (bl_files *f)
{
    free (f->ready_name);
    f->ready_name = NULL;
    bl_lines_free (&f->ready);
}

static int bl_looks_binary (const bl_lines *ls, const bl_less_opts *o);

/* The file PATH, which a command goes to, looks binary, and the user,
   asked on the prompt's row, does not want to see it (r134-a5-010). */
static int
bl_binary_refused (bl_files *f, const char *path, const bl_less_opts *o, int tty)
{
    struct stat st;
    f->binary_ok = 0;
    FILE *fp = o->force || stat (path, &st) != 0 || !S_ISREG (st.st_mode) ? NULL : fopen (path, "r");
    if (!fp) return 0;
    char first[4096];
    size_t n = fread (first, 1, sizeof first, fp);
    fclose (fp);
    bl_lines some = { 0 };
    int binary = n && bl_lines_push (&some, first, n) == 0 && bl_looks_binary (&some, o);
    bl_lines_free (&some);
    if (!binary) return 0;
    bl_write (tty, "\r\033[K\"");
    bl_write (tty, path);
    bl_write (tty, "\" may be a binary file.  See it anyway? ");
    int answer = bl_less_key (tty);
    f->binary_ok = answer == 'y' || answer == 'Y';
    return !f->binary_ok;
}

/* Why :n, :p, :x or :d cannot show PATH, as less 668 finds it: "-" is
   standard input, and a name LESSOPEN's preprocessor gives lines for is
   shown whatever the file is, as less tries its preprocessor before it
   checks the file. Those lines are kept in F for the outer loop, so the
   preprocessor runs once. Otherwise bl_examine_error()'s answer. */
static const char *
bl_files_open_error (bl_files *f, const char *path, char *buf, size_t sz, const bl_less_opts *o, int tty)
{
    f->binary_ok = 0;
    if (!strcmp (path, "-")) return NULL;
    bl_lines got = { 0 };
    int rc = 0, keep = bl_preproc_status, keep_lines = bl_preproc_lines;
    bl_preproc_status = bl_preproc_lines = 0;
    if (bl_lessopen (path, &got, &rc) && rc >= 0)
    {
        bl_files_unready (f);
        f->ready_name = strdup (path);
        if (f->ready_name)
        {
            f->ready = got;
            f->ready_status = bl_preproc_status;
            f->ready_piped = bl_preproc_lines;
        }
        else bl_lines_free (&got);
        bl_preproc_status = keep;
        bl_preproc_lines = keep_lines;
        return NULL;
    }
    bl_lines_free (&got);
    bl_preproc_status = keep;
    bl_preproc_lines = keep_lines;
    const char *why = bl_examine_error (path, o->force, buf, sz);
    return why ? why : bl_binary_refused (f, path, o, tty) ? (buf[0] = '\0', buf) : NULL;
}

/* A jump to a hidden position already on screen belongs to the row
   spanning it. Outside the screen, repaint from the next visible line. */
static size_t
bl_view_target (const bl_lines *view, size_t line, size_t top, size_t shown)
{
    if (!view->n) return 0;
    if (!view->num) return line;
    size_t lo = 0, hi = view->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (view->num[mid] < line) lo = mid + 1;
        else hi = mid;
    }
    if (lo == view->n) return lo - 1;
    if (lo > top && lo < top + shown && view->num[lo] > line) return lo - 1;
    return lo;
}

/* The = and :f message: the file, its place in the list when there are
   several (less 668's "(file N of M)"), the lines on the screen and the
   bytes read. Written to BUF, which is returned. */
static const char *
bl_file_info (char *buf, size_t sz, const bl_pctx *page, const char *name, const bl_less_opts *o)
{
    bl_pctx c = *page;
    char text[512];
    c.name = name;
    if (o->tag_count > 1)
        c.kind = "tag", c.index = o->tag_index, c.count = o->tag_count, c.next = NULL;
    bl_prompt_eval ("?f%f .?m(%T %i of %m) .?ltlines %lt-%lb?L/%L. .byte %bB?s/%s. "
                    "?e(END) ?x- Next\\: %x.:?pB%pB\\%..%t", &c, text, sizeof text);
    snprintf (buf, sz, "%s  (press RETURN)", text);
    return buf;
}

/* --mouse: xterm's mouse reports, in SGR form, as less 668 asks for
   them; switched off while a command or the shell has the terminal. */
static int bl_mouse_tty = -1;
static const char bl_mouse_start[] = "\033[?1000h\033[?1006h";
static const char bl_mouse_stop[] = "\033[?1006l\033[?1000l";

static void
bl_mouse_report (int on)
{
    if (bl_mouse_tty >= 0)
        bl_write (bl_mouse_tty, on ? bl_mouse_start : bl_mouse_stop);
}

static void
bl_run_command (int tty, const struct termios *saved, const struct termios *raw,
                const char *command, const char *file)
{
    /* The file name stays a positional argument to the editor command. */
    char *script = NULL;
    if (file && asprintf (&script, "%s \"$1\"", command) < 0) return;
    if (saved) tcsetattr (tty, TCSANOW, saved);
    bl_mouse_report (0);
    pid_t pid = fork ();
    if (pid == 0) {
        dup2 (tty, STDIN_FILENO);
        execl ("/bin/sh", "sh", "-c", script ? script : command, "less", file, (char *) NULL);
        _exit (127);
    }
    if (pid > 0) {
        int status;
        while (bos_waitpid (pid, &status, 0) < 0 && errno == EINTR) {}
    }
    /* An interrupt meant for the command is not one for less. */
    bl_intr = 0;
    free (script);
    bl_mouse_report (1);
    if (saved) tcsetattr (tty, TCSANOW, raw);
}

/* The filter borrows matching lines from the unfiltered file. PATTERN
   takes the search modifiers: with ! or ^N only the lines that do not
   match are kept, ^R matches it literally (r80-a2-013). */
static int
bl_filter (bl_lines *view, const bl_lines *file, const char *pattern, const bl_less_opts *o)
{
    char **v = file->cache ? NULL : calloc (file->n + 1, sizeof *v);
    size_t *len = calloc (file->n + 1, sizeof *len);
    size_t *num = calloc (file->n + 1, sizeof *num);
    if ((!v && !file->cache) || !len || !num) { free (v); free (len); free (num); return -1; }
    size_t n = 0;
    for (size_t i = 0; i < file->n; ++i)
        if (bl_search_match (bl_text (file, i), pattern, o)) {
            if (v) v[n] = file->v[i];
            num[n] = BL_FILE_LINE (file, i);
            len[n++] = file->len[i];
        }
    free (view->v); free (view->len); free (view->num);
    view->cache = file->cache;
    view->v = v; view->len = len; view->num = num; view->n = n;
    return 0;
}

static size_t
bl_bytes (const bl_lines *ls, size_t lines)
{
    if (ls->cache && !ls->num)
        return lines < ls->n ? ls->cache->offset[lines] : ls->cache->bytes;
    size_t bytes = 0;
    for (size_t i = 0; i < lines; ++i) bytes += ls->len[i];
    return bytes;
}

/* Read newly appended bytes. A final partial line can grow between polls. */
static int
bl_read_added (FILE *f, bl_lines *ls)
{
    if (ls->cache) {
        size_t before = ls->cache->bytes;
        return bl_index_file (f, ls, SIZE_MAX) < 0 ? -1 : ls->cache->bytes != before;
    }
    size_t n = ls->n;
    if (bl_read_stream (f, ls) < 0) return -1;
    if (n == ls->n) return 0;
    if (n && ls->len[n-1] && ls->v[n-1][ls->len[n-1]-1] != '\n') {
        size_t len = ls->len[n-1] + ls->len[n];
        char *joined = realloc (ls->v[n-1], len + 1);
        if (!joined) return -1;
        memcpy (joined + ls->len[n-1], ls->v[n], ls->len[n] + 1);
        ls->v[n-1] = joined; ls->len[n-1] = len;
        free (ls->v[n]);
        --ls->n;
        memmove (ls->v+n, ls->v+n+1, (ls->n-n) * sizeof *ls->v);
        memmove (ls->len+n, ls->len+n+1, (ls->n-n) * sizeof *ls->len);
    }
    return 1;
}

/* less's test: more than five non-text bytes among the first 256. */
static int
bl_looks_binary (const bl_lines *ls, const bl_less_opts *o)
{
    int bad = 0;
    size_t seen = 0;
    for (size_t i = 0; i < ls->n && seen < 256; i++)
        for (size_t j = 0; j < ls->len[i] && seen < 256; )
        {
            const unsigned char *b = (const unsigned char *) bl_text (ls, i) + j;
            size_t left = ls->len[i] - j;
            size_t step = 1;
            unsigned cp;
            if (*b == 0x1b && o->rawctl == 'R') ;
            else if (*b < 0x20 || *b == 0x7f)
                bad += !strchr ("\t\n\r\b\f", *b) || !*b;
            else if (*b >= 0x80)
            {
                if (o->charset == 'u' && (step = bl_utf8_seq (b, left, &cp)) > 0) ;
                else { step = 1; bad += !bl_byte_printable (*b, o->charset); }
            }
            j += step; seen += step;
        }
    return bad > 5;
}

/* What the '-' (change) and '_' (show) commands say about the options
   that have two or three settings (r134-a5-014). NAME is the option's
   long name; its capital form, where less has one, picks the third
   setting. AT is the field of bl_less_opts, and MAP the values the field
   takes for the settings when they are not 0, 1 and 2. */
enum { BL_SET_FIXED = 1 };
static const struct bl_setting {
    const char *name;
    size_t at;
    int flags;
    const char *map, *say[3];
} bl_settings[] = {
#define AT(field) offsetof (bl_less_opts, field)
    { "search-skip-screen", AT (search_how), 0, "\2\1\0",
      { "Search includes displayed screen", "Search skips displayed screen",
        "Search includes all of displayed screen" } },
    { "auto-buffers", AT (auto_buffers), 0, NULL,
      { "Automatically allocate buffers when needed", "Don't automatically allocate buffers" } },
    { "clear-screen", AT (clear_screen), 0, NULL,
      { "Repaint by scrolling from bottom of screen", "Repaint by painting from top of screen",
        "Repaint by painting from top of screen" } },
    { "dumb", AT (dumb), BL_SET_FIXED, NULL, { "Assume intelligent terminal", "Assume dumb terminal" } },
    { "quit-at-eof", AT (eof_quit), 0, NULL,
      { "Don't quit at end-of-file", "Quit at end-of-file", "Quit immediately at end-of-file" } },
    { "force", AT (force), 0, NULL, { "Open only regular files", "Open even non-regular files" } },
    { "quit-if-one-screen", AT (quit_if_one), 0, NULL,
      { "Don't quit if end-of-file on first screen", "Quit if end-of-file on first screen" } },
    { "hilite-search", AT (hilite), 0, "Gg\0",
      { "Don't highlight search matches", "Highlight matches for previous search only",
        "Highlight all matches for previous search pattern" } },
    { "ignore-case", AT (icase), 0, NULL,
      { "Case is significant in searches", "Ignore case in searches",
        "Ignore case in searches and in patterns" } },
    { "status-column", AT (status_col), 0, NULL,
      { "Don't display a status column", "Display a status column" } },
    { "quit-on-intr", AT (quit_on_intr), 0, NULL,
      { "Interrupt (ctrl-C) returns to prompt", "Interrupt (ctrl-C) exits less" } },
    { "no-lessopen", AT (no_lessopen), 0, NULL,
      { "Use the LESSOPEN filter", "Don't use the LESSOPEN filter" } },
    { "long-prompt", AT (prompt), 0, "\0mM", { "Short prompt", "Medium prompt", "Long prompt" } },
    { "line-numbers", AT (numbers), 0, NULL,
      { "Don't use line numbers", "Use line numbers", "Constantly display line numbers" } },
    { "quiet", AT (quiet), 0, NULL,
      { "Ring the bell for errors AND at eof/bof", "Ring the bell for errors but not at eof/bof",
        "Never ring the bell" } },
    { "raw-control-chars", AT (rawctl), 0, "\0rR",
      { "Display control characters as ^X", "Display control characters directly (not recommended)",
        "Display ANSI sequences directly, other control characters as ^X" } },
    { "squeeze-blank-lines", AT (squeeze), 0, NULL,
      { "Display all blank lines", "Squeeze multiple blank lines" } },
    { "chop-long-lines", AT (chop), 0, NULL, { "Fold long lines", "Chop long lines" } },
    { "underline-special", AT (uspecial), 0, NULL,
      { "Display underlined text in underline mode", "Backspaces cause overstrike",
        "Print backspace as ^H" } },
    { "hilite-unread", AT (attn), 0, NULL,
      { "Don't highlight first unread line", "Highlight first unread line after forward-screen",
        "Highlight first unread line after any forward movement" } },
    { "no-init", AT (no_init), BL_SET_FIXED, NULL,
      { "Send init/deinit strings to terminal", "Don't use init/deinit strings" } },
    { "tilde", AT (no_tilde), 0, NULL,
      { "Show tildes after end of file", "Don't show tildes after end of file" } },
    { "mouse", AT (mouse), 0, NULL,
      { "Ignore mouse input", "Use the mouse for scrolling", "Use the mouse for scrolling (reverse)" } },
    { "use-color", AT (use_color), 0, NULL, { "Don't use color", "Use color" } },
    { "incsearch", AT (incsearch), 0, NULL, { "Incremental search is off", "Incremental search is on" } },
    { "wordwrap", AT (wordwrap), 0, NULL, { "Wrap lines at any character", "Wrap lines at spaces" } },
    { "no-number-headers", AT (no_number_headers), 0, NULL,
      { "Number header lines", "Don't number header lines" } },
    { "proc-tab", AT (proc_tab), 0, NULL,
      { "Tab handling is specified by the -U option", "Expand tabs to spaces", "Print tabs as ^I" } },
    { "proc-backspace", AT (proc_bs), 0, NULL,
      { "Backspace handling is specified by the -U option", "Display underline text in underline mode",
        "Print backspaces as ^H" } },
    { "proc-return", AT (proc_ret), 0, NULL,
      { "Carriage return handling is specified by the -U option", "Delete carriage return before newline",
        "Print carriage return as ^M" } },
    { "save-marks", AT (save_marks), 0, NULL,
      { "Don't save marks in history file", "Save marks in history file" } },
    { "old-bot", AT (old_bot), 0, NULL,
      { "Use new bottom of screen behavior", "Use old bottom of screen behavior" } },
    { "no-keypad", AT (no_keypad), BL_SET_FIXED, NULL, { "Use keypad mode", "Don't use keypad mode" } },
    { "follow-name", AT (follow_name), 0, NULL,
      { "F command follows file descriptor", "F command follows file name" } },
    { "show-preproc-errors", AT (preproc_errors), 0, NULL,
      { "Don't show error message if preprocessor fails", "Show error message if preprocessor fails" } },
    { "redraw-on-quit", AT (redraw_on_quit), 0, NULL,
      { "Don't redraw screen when quitting", "Redraw last screen when quitting" } },
    { "no-histdups", AT (no_histdups), 0, NULL,
      { "Allow duplicates in history list", "Remove duplicates from history list" } },
    { "no-vbell", AT (no_vbell), 0, NULL, { "Display visual bell", "Don't display visual bell" } },
    { "file-size", AT (file_size), 0, NULL,
      { "Don't get size of each file", "Get size of each file" } },
    { "exit-follow-on-close", AT (exit_follow), 0, NULL,
      { "Don't exit F command when input closes", "Exit F command when input closes" } },
    { "no-search-headers", AT (no_search_headers), 0, NULL, { NULL } },
    { "no-search-header-lines", AT (no_search_headers), 0, NULL, { NULL } },
    { "no-search-header-columns", AT (no_search_headers), 0, NULL, { NULL } },
    { "status-line", AT (status_line), 0, NULL,
      { "Don't color each line with its status column color",
        "Color each line with its status column color" } },
    { "use-backslash", AT (use_backslash), 0, NULL,
      { "Use backslash escaping in command line parameters",
        "Don't use backslash escaping in command line parameters" } },
#undef AT
};
#define BL_NSETTINGS (sizeof bl_settings / sizeof bl_settings[0])

/* The setting the option NAME, spelled as given, is about. */
static const struct bl_setting *
bl_find_setting (const char *name)
{
    if (!strcasecmp (name, "silent")) name = isupper ((unsigned char) *name) ? "QUIET" : "quiet";
    for (size_t i = 0; i < BL_NSETTINGS; i++)
        if (!strcasecmp (bl_settings[i].name, name)) return &bl_settings[i];
    return NULL;
}

/* The header parts that the option NAME keeps searches out of, or 0: 1
   for the lines, 2 for the columns. */
static int
bl_header_parts (const char *name)
{
    return !strcmp (name, "no-search-headers") ? 3 : !strcmp (name, "no-search-header-lines") ? 1
         : !strcmp (name, "no-search-header-columns") ? 2 : 0;
}

static int
bl_setting_get (const bl_less_opts *o, const struct bl_setting *s)
{
    int v = *(const int *) ((const char *) o + s->at);
    /* Two options with a field for each letter. */
    if (s->at == offsetof (bl_less_opts, numbers)) return v ? 2 : !o->unnumbered;
    if (s->at == offsetof (bl_less_opts, uspecial)) return v ? 2 : o->uprint;
    for (int i = 0; s->map && i < 3; i++)
        if (s->map[i] == v) return i;
    return v >= 0 && v < 3 ? v : 0;
}

static void
bl_setting_put (bl_less_opts *o, const struct bl_setting *s, int v)
{
    int own = s->map ? s->map[v] : v;
    if (s->at == offsetof (bl_less_opts, numbers)) o->unnumbered = v == 0, own = v == 2;
    if (s->at == offsetof (bl_less_opts, uspecial)) o->uprint = v == 1, own = v == 2;
    *(int *) ((char *) o + s->at) = own;
}

/* Give the option NAME the setting its spelling stands for. */
static void
bl_setting_on (bl_less_opts *o, const char *name)
{
    const struct bl_setting *s = bl_find_setting (name);
    int v = isupper ((unsigned char) *name) ? 2 : 1;
    /* -n is the capital's third setting away: no line numbers at all. */
    if (s && !strcmp (s->name, "line-numbers") && v == 1) v = 0;
    if (s && bl_header_parts (s->name)) o->no_search_headers |= bl_header_parts (s->name);
    else if (s) bl_setting_put (o, s, v);
}

/* The options that take a value: the prompt their '-' command reads it
   with, and whether the new value is then reported. */
static const struct { const char *name, *prompt; int report; } bl_value_options[] = {
    { "buffers", "Max buffer space per file (K): ", 1 },
    { "color", "color desc: ", 0 },
    { "max-back-scroll", "Backwards scroll limit: ", 1 },
    { "jump-target", "Target line: ", 0 },
    { "lesskey-file", NULL, 0 },
    { "log-file", "log file: ", 0 },
    { "LOG-FILE", "Log file: ", 0 },
    { "pattern", NULL, 0 },
    { "prompt", "prompt: ", 0 },
    { "tag", "tag: ", 0 },
    { "tag-file", "tags file: ", 0 },
    { "tabs", "Tab stops: ", 0 },
    { "max-forw-scroll", "Forward scroll limit: ", 1 },
    { "window", "Scroll window size: ", 1 },
    { "quotes", "quotes: ", 0 },
    { "shift", "Horizontal shift: ", 0 },
    { "rscroll", "rscroll character: ", 0 },
    { "header", "Header lines: ", 0 },
    { "line-num-width", "Line number width: ", 1 },
    { "status-col-width", "Status column width: ", 1 },
    { "modelines", "Lines to read looking for modelines: ", 1 },
    { "search-options", "Search options: ", 0 },
    { "match-shift", "Search match shift: ", 0 },
    { "wheel-lines", "Lines to scroll on mouse wheel: ", 1 },
    { "intr", "interrupt character: ", 0 },
    { "lesskey-src", NULL, 0 },
    { "lesskey-content", NULL, 0 },
};
#define BL_NVALUES (sizeof bl_value_options / sizeof bl_value_options[0])

/* FRAC as less 668 writes a part of the screen: ".5". */
static const char *
bl_fraction (double frac, char *buf, size_t sz)
{
    snprintf (buf, sz, "%.6f", frac);
    size_t len = strlen (buf);
    while (len > 3 && buf[len - 1] == '0') buf[--len] = '\0';
    return buf + (buf[0] == '0');
}

/* Describe the value of the option NAME; NULL when less does not tell. */
static const char *
bl_value_text (const bl_less_opts *o, const char *name, char *buf, size_t sz)
{
    char part[32];
    if (!strcmp (name, "buffers"))
        snprintf (buf, sz, "Max buffer space per file: %dK", o->buffers);
    else if (!strcmp (name, "max-back-scroll"))
        snprintf (buf, sz, "Backwards scroll limit is %d lines", o->back_scroll);
    else if (!strcmp (name, "max-forw-scroll"))
        snprintf (buf, sz, "Forward scroll limit is %d lines", o->forw_scroll);
    else if (!strcmp (name, "window"))
        snprintf (buf, sz, "Scroll window size is %d lines", o->window ? o->window : -1);
    else if (!strcmp (name, "jump-target"))
    {
        if (o->jump_frac > 0)
            snprintf (buf, sz, "Position target at screen position %s",
                      bl_fraction (o->jump_frac, part, sizeof part));
        else
            snprintf (buf, sz, "Position target at screen line %d", o->jump ? o->jump : 1);
    }
    else if (!strcasecmp (name, "log-file"))
        snprintf (buf, sz, o->logfile ? "Log file \"%s\"" : "No log file", o->logfile);
    else if (!strcmp (name, "prompt"))
        snprintf (buf, sz, "%s", o->prompt_str ? o->prompt_str
                  : "?n?f%f .?m(%T %i of %m) ..?e(END) ?x- Next\\: %x..%t");
    else if (!strcmp (name, "tag-file"))
        snprintf (buf, sz, "Tags file \"%s\"", o->tagfile ? o->tagfile : "tags");
    else if (!strcmp (name, "tabs"))
    {
        int n = o->tabs ? o->ntabstops : 0;
        int every = n ? o->tabstop[n - 1] - (n > 1 ? o->tabstop[n - 2] : 0) : 8;
        size_t len = (size_t) snprintf (buf, sz, "Tab stops ");
        for (int i = 0; n > 1 && i < n && len + 32 < sz; i++)
            len += (size_t) snprintf (buf + len, sz - len, "%s%d", i ? "," : "", o->tabstop[i]);
        snprintf (buf + len, sz - len, "%severy %d spaces", n > 1 ? " and then " : "", every);
    }
    else if (!strcmp (name, "quotes"))
        snprintf (buf, sz, "quotes %c%c", o->quotes[0] ? o->quotes[0] : '"', o->quotes[1] ? o->quotes[1] : '"');
    else if (!strcmp (name, "shift"))
    {
        if (o->shift_frac > 0)
            snprintf (buf, sz, "Horizontal shift %s of screen width",
                      bl_fraction (o->shift_frac, part, sizeof part));
        else
            snprintf (buf, sz, "Horizontal shift %d columns", o->shift_step);
    }
    else if (!strcmp (name, "rscroll"))
        snprintf (buf, sz, "rscroll character is %c", o->rscroll ? o->rscroll : '>');
    else if (!strcmp (name, "header"))
        snprintf (buf, sz, "Header (lines,columns,line-number) is %d,%d,%zu", o->header, o->header_cols,
                  o->header > 0 || o->header_cols > 0 ? o->header_start + 1 : 0);
    else if (!strcmp (name, "line-num-width"))
        snprintf (buf, sz, "Line number width is %d chars", o->numwidth);
    else if (!strcmp (name, "status-col-width"))
        snprintf (buf, sz, "Status column width is %d chars", o->status_col_width);
    else if (!strcmp (name, "modelines"))
        snprintf (buf, sz, "Read %d lines looking for modelines", o->modelines);
    else if (!strcmp (name, "search-options"))
        snprintf (buf, sz, "search options: %s", o->search_opts[0] ? o->search_opts : "-");
    else if (!strcmp (name, "match-shift"))
    {
        if (o->match_shift >= 0)
            snprintf (buf, sz, "Search match shift is %d", o->match_shift);
        else
            snprintf (buf, sz, "Search match shift is %s of screen width",
                      bl_fraction (o->match_shift_frac > 0 ? o->match_shift_frac : .5, part, sizeof part));
    }
    else if (!strcmp (name, "wheel-lines"))
        snprintf (buf, sz, "Scroll %d line(s) on mouse wheel", o->wheel_lines ? o->wheel_lines : 1);
    else if (!strcmp (name, "intr"))
        snprintf (buf, sz, "interrupt character is %s%c", o->intr < 0x20 ? "^" : "",
                  o->intr < 0x20 ? o->intr + '@' : o->intr);
    else
        return NULL;
    return buf;
}

/* Write lines [FROM, TO) of LS to FP. */
static void
bl_write_text (FILE *fp, const bl_lines *ls, bl_spot from, bl_spot to)
{
    for (size_t i = from.line; i < ls->n && i <= to.line; i++)
    {
        size_t start = i == from.line ? from.byte : 0, end = i == to.line ? to.byte : ls->len[i];
        if (start < end) fwrite (bl_text (ls, i) + start, 1, end - start, fp);
    }
}

/* Ctrl-Z: less puts the terminal back (rmcup, cooked mode) before it
   stops, and takes it again (raw mode, smcup, a repaint) when it is
   continued (a4-096). Only async-signal-safe calls here. */
static int bl_sus_tty = -1, bl_sus_have_termios;
static const char *bl_sus_enter, *bl_sus_leave;
static struct termios bl_sus_old, bl_sus_raw;

static void
bl_sigtstp (int sig)
{
    int saved = errno;
    sigset_t set;
    if (bl_sus_tty >= 0)
    {
        if (bl_sus_leave) write (bl_sus_tty, bl_sus_leave, strlen (bl_sus_leave));
        if (bl_mouse_tty >= 0) write (bl_mouse_tty, bl_mouse_stop, sizeof bl_mouse_stop - 1);
        if (bl_sus_have_termios) tcsetattr (bl_sus_tty, TCSADRAIN, &bl_sus_old);
    }
    signal (sig, SIG_DFL);
    sigemptyset (&set);
    sigaddset (&set, sig);
    sigprocmask (SIG_UNBLOCK, &set, NULL);
    raise (sig);
    /* Continued. */
    signal (sig, bl_sigtstp);
    if (bl_sus_tty >= 0)
    {
        if (bl_sus_have_termios) tcsetattr (bl_sus_tty, TCSADRAIN, &bl_sus_raw);
        if (bl_sus_enter) write (bl_sus_tty, bl_sus_enter, strlen (bl_sus_enter));
        if (bl_mouse_tty >= 0) write (bl_mouse_tty, bl_mouse_start, sizeof bl_mouse_start - 1);
    }
    bl_resize_seen = 1;
    errno = saved;
}

/* Help: a summary of the commands, in our own words, shown as its own
   page with less's help prompt (a4-105). */
static const char bl_help_text[] =
"\n"
"                   SUMMARY OF LESS COMMANDS\n"
"\n"
"      A number N typed before a command changes what it does, as shown.\n"
"      Commands marked with * take such a number.\n"
"\n"
"  h  H                 Show this help.\n"
"  /  ?                 Start a search forward or back (see SEARCHING).\n"
"  q  :q  Q  :Q  ZZ     Leave less.\n"
"\n"
"                           MOVING\n"
"\n"
"  e  ^E  j  ^N  CR  *  One line forward (or N lines).\n"
"  y  ^Y  k  ^K  ^P  *  One line back (or N lines).\n"
"  f  ^F  ^V  SPACE  *  One screen forward (or N lines).\n"
"  b  ^B  ESC-v      *  One screen back (or N lines).\n"
"  z                 *  One screen forward; N also sets the screen size.\n"
"  w                 *  One screen back; N also sets the screen size.\n"
"  d  ^D             *  Half a screen forward; N sets the half-screen size.\n"
"  u  ^U             *  Half a screen back; N sets the half-screen size.\n"
"  ESC-)  RIGHTARROW *  Half a screen width to the right (or N columns).\n"
"  ESC-(  LEFTARROW  *  Half a screen width to the left (or N columns).\n"
"  F                    Keep reading as the file grows, like tail -f.\n"
"\n"
"                          SEARCHING\n"
"\n"
"  /pattern          *  Search forward for line N that matches.\n"
"  ?pattern          *  Search backward for line N that matches.\n"
"  n                 *  Repeat the last search.\n"
"  N                 *  Repeat the last search the other way.\n"
"  &pattern          *  Show only the lines that match.\n"
"      The pattern is an extended regular expression. Starting it with\n"
"      ! or ^N finds lines that do NOT match; ^R takes it literally.\n"
"      An empty pattern repeats the last one.\n"
"\n"
"                           JUMPING\n"
"\n"
"  g  <  ESC-<       *  The first line (or line N).\n"
"  G  >  ESC->       *  The last line (or line N).\n"
"  p  %              *  N percent into the file.\n"
"  m<letter>            Mark this place with the letter.\n"
"  '<letter>            Go to the place marked with the letter.\n"
"\n"
"                        CHANGING FILES\n"
"\n"
"  :e [file]            Open another file.\n"
"  :n                *  The next file on the command line.\n"
"  :p                *  The previous file on the command line.\n"
"  :x                *  The first file on the command line (or file N).\n"
"  :d                   Take the current file off the list.\n"
"\n"
"                        MISCELLANEOUS\n"
"\n"
"  -<flag>              Change one of the options (see OPTIONS).\n"
"  _<flag>              Show the setting of an option.\n"
"  =  ^G  :f            Show the file name, the lines and the position.\n"
"  v                    Edit the file with $VISUAL or $EDITOR ($LESSEDIT).\n"
"  !command             Run a shell command.\n"
"  #command             The same, with % sequences as in a prompt.\n"
"  |Xcommand            Send the text up to mark X to a command.\n"
"  s file               Save piped input to a file.\n"
"  V                    Show the version.\n"
"\n"
"                         LINE EDITING\n"
"\n"
"  At a / ? & ! or :e prompt:\n"
"  LEFTARROW  ESC-h     Cursor one character left.\n"
"  RIGHTARROW ESC-l     Cursor one character right.\n"
"  HOME  ESC-0          Cursor to the start of the line.\n"
"  END   ESC-$          Cursor to the end of the line.\n"
"  BACKSPACE            Delete the character before the cursor.\n"
"  DELETE  ESC-x        Delete the character under the cursor.\n"
"  ^W                   Delete the word before the cursor.\n"
"  ^U                   Delete the whole line.\n"
"  UPARROW  DOWNARROW   Earlier and later search patterns.\n";

static int bl_interactive (bl_lines *file, bl_less_opts *o, bl_files *files, FILE **streamp);
static int bl_less_find_long (const char *name);
static const char *bl_option_command (int tty, bl_less_opts *o, int c, int piped, size_t top, char *msg, size_t sz);
static void bl_less_reset (bl_less_opts *o, char letter);

/* The screen line (0-based) a search or jump puts its target on: -j. */
static size_t
bl_jump_off (const bl_less_opts *o, int rows)
{
    int jl = o->jump_frac > 0 ? (int) (rows * o->jump_frac) + 1
           : o->jump > 0 ? o->jump : o->jump < 0 ? rows + o->jump + 1 : 1;
    if (jl < 1) jl = 1;
    if (jl > rows) jl = rows;
    return (size_t) jl - 1;
}

/* Where searches start on the page V from TOP, with -j's row TL. */
static bl_search_from
bl_search_starts (const bl_lines *ls, const bl_less_opts *o, int cols, bl_pos top, const bl_view *v, size_t tl)
{
    bl_search_from f;
    bl_pos at = { top.line, top.row, top.lead };
    if (bl_rows_on (ls, o, cols, &at, tl)) at = (bl_pos) { ls->n, 0, 0 };
    f.top = (bl_spot) { top.line, bl_row_byte (ls, o, cols, top) };
    f.next = (bl_spot) { v->next.line, bl_row_byte (ls, o, cols, v->next) };
    f.at = (bl_spot) { at.line, bl_row_byte (ls, o, cols, at) };
    return f;
}

/* The keys that lesskey files bind to commands. A binding acts as the
   keys less has for that command by itself (NATIVE), then as if EXTRA was
   typed. The last one read counts. */
typedef struct {
    int keys[32];
    int nkeys;
    const char *native;     /* NULL: does nothing */
    unsigned char code;
    char *extra;
} bl_binding;
static bl_binding *bl_bindings;
static size_t bl_nbindings;
/* #stop: the keys less has by itself do nothing. */
static int bl_keys_stop;
/* The exit status that a "quit" with an extra string gives. */
static int bl_quit_status;

/* The keys that do each command of lesskey files here; "" stands for the
   key that was typed. */
static const struct { unsigned char code; const char *native; } bl_native_keys[] = {
    { 2, "k" }, { 3, "b" }, { 4, "u" }, { 5, "?" }, { 6, "" }, { 7, "_" },
    { 9, "E" }, { 10, "+" }, { 11, "R" }, { 12, "j" }, { 13, " " }, { 14, "d" },
    { 15, "/" }, { 16, "G" }, { 17, "g" }, { 18, "'" }, { 19, "h" }, { 20, ":n" },
    { 21, "p" }, { 23, ":p" }, { 24, "q" }, { 25, "r" }, { 26, "m" }, { 27, "!" },
    { 28, "=" }, { 29, "J" }, { 30, "K" }, { 31, "V" }, { 32, "v" }, { 33, "z" },
    { 34, "w" }, { 35, "\033\006" }, { 36, "\033\002" }, { 37, "|" }, { 38, ":x" },
    { 39, "\033u" }, { 40, "\033 " }, { 41, "\033(" }, { 42, "\033)" }, { 43, "n" },
    { 44, "\033n" }, { 45, "N" }, { 46, "\033N" }, { 47, "-" }, { 50, "F" },
    { 52, ":d" }, { 53, "t" }, { 54, "T" }, { 55, "&" }, { 56, "\033F" },
    { 57, "\033G" }, { 58, "\033{" }, { 59, "\033}" }, { 62, "\033m" }, { 63, "M" },
    { 69, "#" }, { 70, "\033U" }, { 71, "\017\016" }, { 72, "\017\020" }, { 73, "\017\017" },
};

/* The key less reads for the byte or special key at P of a binding, which
   ends before END; *TAKEN is its length. */
static int
bl_binding_key (const unsigned char *p, const unsigned char *end, size_t *taken)
{
    /* In the order of the numbers lesskey(1) gives them; -1 for a key that
       the terminal does not tell apart. */
    static const int special[] = {
        -1, BL_KEY_RIGHT, BL_KEY_LEFT, BL_KEY_UP, BL_KEY_DOWN, BL_KEY_PGUP, BL_KEY_PGDN,
        BL_KEY_HOME, BL_KEY_END, BL_KEY_DEL, BL_KEY_INS, -1, -1, -1, BL_KEY_F1, -1, -1, BL_KEY_BS
    };
    *taken = 1;
    if (*p == LK_SPECIAL && end - p >= 6 && !memcmp (p + 2, "\6\1\1\1", 4))
    {
        *taken = 6;
        if (p[1] == LK_CONTROL_K) return LK_SPECIAL;
        return p[1] < sizeof special / sizeof *special ? special[p[1]] : -1;
    }
    return *p == '\r' || *p == '\n' ? BL_KEY_RET : *p == '\t' ? BL_KEY_TAB
         : *p == '\b' || *p == 0x7f ? BL_KEY_BS : *p;
}

static void
bl_bindings_free (void)
{
    for (size_t i = 0; i < bl_nbindings; i++) free (bl_bindings[i].extra);
    free (bl_bindings);
    bl_bindings = NULL;
    bl_nbindings = 0;
    bl_keys_stop = 0;
    bos_free_list (bl_vars, bl_nvars);
    bl_vars = NULL;
    bl_nvars = 0;
}

static void
bl_bind (const unsigned char *keys, size_t n, int code, const char *extra)
{
    if (!n)
    {
        if (code == LK_STOP) bl_keys_stop = 1;
        return;
    }
    bl_binding b = { .code = (unsigned char) code };
    for (size_t at = 0, taken; at < n; at += taken)
    {
        if (b.nkeys == (int) (sizeof b.keys / sizeof *b.keys)) return;
        b.keys[b.nkeys++] = bl_binding_key (keys + at, keys + n, &taken);
    }
    for (size_t i = 0; i < sizeof bl_native_keys / sizeof *bl_native_keys; i++)
        if (bl_native_keys[i].code == code) b.native = bl_native_keys[i].native;
    if (extra && !(b.extra = strdup (extra))) return;
    bl_binding *more = realloc (bl_bindings, (bl_nbindings + 1) * sizeof *more);
    if (!more) { free (b.extra); return; }
    bl_bindings = more;
    bl_bindings[bl_nbindings++] = b;
}

/* The key C starts a command: when a lesskey file binds it, alone or with
   keys that follow, put the keys of its command before those still to come
   and return the first. 0: the key is to be ignored. */
static int
bl_bound_key (int tty, int c)
{
    int typed[32], n = 0;
    if (bl_key_native || (!bl_nbindings && !bl_keys_stop)) return c;
    for (;;)
    {
        const bl_binding *hit = NULL;
        int longer = 0;
        typed[n++] = c;
        for (size_t i = 0; i < bl_nbindings; i++)
        {
            const bl_binding *b = &bl_bindings[i];
            if (b->nkeys < n || memcmp (b->keys, typed, (size_t) n * sizeof *typed)) continue;
            if (b->nkeys == n) hit = b;
            else longer = 1;
        }
        if (hit)
        {
            if (hit->code == 102 && !bl_keys_stop) break;
            if (!hit->native && hit->code != 101) return 0;
            if (hit->code == 24 && hit->extra) bl_quit_status = (unsigned char) hit->extra[0];
            else if (hit->extra)
                for (size_t i = strlen (hit->extra); i > 0; i--)
                {
                    int k = (unsigned char) hit->extra[i - 1];
                    bl_unget (k == '\n' || k == '\r' ? BL_KEY_RET : k == 0x7f || k == '\b' ? BL_KEY_BS : k);
                }
            if (!hit->native) return 0;            /* noaction: only what its string types */
            if (!*hit->native) return c;
            for (size_t i = strlen (hit->native); i > 1; i--)
                bl_unget ((unsigned char) hit->native[i - 1] | BL_NATIVE);
            return (unsigned char) hit->native[0];
        }
        if (!longer || n == (int) (sizeof typed / sizeof *typed)) break;
        c = bl_less_key (tty);
        if (c == BL_KEY_NONE || c == BL_KEY_INTR) return c;
    }
    if (bl_keys_stop)
    {
        bl_write (tty, "\a");
        return 0;
    }
    /* No binding after all. Several keys are dropped, unless the first one
       begins commands of several keys that less has itself. */
    if (n > 1 && typed[0] != ':' && typed[0] != 'Z' && typed[0] != BL_KEY_ESC && typed[0] != 0x18 &&
        typed[0] != 0x0f) return 0;
    for (; n > 1; n--) bl_unget (typed[n - 1] | BL_NATIVE);
    return typed[0];
}

/* Take the part of a ${NAME/STRING/REPL} at *PP up to a slash or the
   closing bracket; a backslash takes the next character as it is. */
static char *
bl_lesskey_part (const char **pp)
{
    const char *p = *pp;
    char *part = malloc (strlen (p) + 1);
    size_t n = 0;
    if (!part) return NULL;
    while (*p && *p != '/' && *p != '}')
    {
        if (*p == '\\' && p[1]) p++;
        part[n++] = *p++;
    }
    part[n] = '\0';
    *pp = p;
    return part;
}

/* VALUE with each ${NAME} and ${NAME/STRING/REPL...} replaced. */
static char *
bl_lesskey_expand (const char *value)
{
    char *out = NULL;
    size_t len = 0;
    FILE *f = open_memstream (&out, &len);
    if (!f) return NULL;
    for (const char *p = value; *p; )
    {
        if (p[0] != '$' || p[1] != '{' || !strchr (p, '}')) { putc (*p++, f); continue; }
        p += 2;
        size_t n = strcspn (p, "/}");
        char *name = strndup (p, n);
        const char *old = name ? bl_env (name) : NULL;
        char *text = old ? strdup (old) : NULL;
        free (name);
        p += n;
        while (text && *p == '/' && p[1] && p[1] != '}')
        {
            p++;
            char *from = bl_lesskey_part (&p), *to = NULL, *next = NULL;
            size_t from_len = from ? strlen (from) : 0, next_len = 0;
            if (*p == '/') p++, to = bl_lesskey_part (&p);
            FILE *g = from_len ? open_memstream (&next, &next_len) : NULL;
            if (g)
            {
                for (const char *t = text; *t; )
                    if (!strncmp (t, from, from_len)) fputs (to ? to : "", g), t += from_len;
                    else putc (*t++, g);
                if (fclose (g) == 0) { free (text); text = next; }
                else free (next);
            }
            free (from);
            free (to);
        }
        while (*p && *p != '}') p++;
        if (*p) p++;
        if (text) fputs (text, f);
        free (text);
    }
    if (fclose (f)) { free (out); return NULL; }
    return out;
}

/* Use the entries of a section of a lesskey file, BUF[0..N): 'c' commands,
   'e' line editing, 'v' variables. With APPLY 0 only its form is looked at. Returns 0, or -1
   for one that ends too early. */
static int
bl_lesskey_section (int section, const unsigned char *buf, size_t n, int apply)
{
    if (section != 'c' && section != 'e' && section != 'v') return -1;
    for (size_t at = 0; at < n; )
    {
        const unsigned char *key = buf + at;
        size_t klen = strnlen ((const char *) key, n - at);
        if (at + klen + 2 > n) return -1;
        int action = buf[at + klen + 1];
        const char *extra = NULL;
        at += klen + 2;
        if (action & LK_EXTRA)
        {
            extra = (const char *) buf + at;
            size_t elen = strnlen (extra, n - at);
            if (at + elen >= n) return -1;
            at += elen + 1;
        }
        if (!apply) continue;
        action &= ~LK_EXTRA;
        if (section == 'c')
        {
            bl_bind (key, klen, action, extra);
            /* What follows #stop is not looked at. */
            if (!klen && action == LK_STOP) break;
        }
        else if (section == 'e' && klen)
        {
            /* #line-edit: a key, or ESC and a key (r93-a2-011). */
            size_t taken;
            int k = bl_binding_key (key, key + klen, &taken);
            if (taken == klen && k > 0x100 && k < 0x110 && taken > 1) bl_editmap_special[k - 0x100] = (unsigned char) action;
            else if (taken == klen && k == LK_SPECIAL) bl_editmap[k] = (unsigned char) action;
            else if (klen == 1 && key[0] < 128) bl_editmap[key[0]] = (unsigned char) action;
            else if (klen == 2 && key[0] == 0x1b && key[1] < 128) bl_editmap_esc[key[1]] = (unsigned char) action;
        }
        else if (section == 'v' && extra)
        {
            char **more = realloc (bl_vars, (bl_nvars + 2) * sizeof *more);
            if (!more) return 0;
            bl_vars = more;
            char *name = strdup ((const char *) key), *value = bl_lesskey_expand (extra);
            if (!name || !value) { free (name); free (value); return 0; }
            bl_vars[bl_nvars++] = name;
            bl_vars[bl_nvars++] = value;
        }
    }
    return 0;
}

/* Read the binary file lesskey(1) writes (r92-a2-016): the bytes 0 'M' '+'
   'G', then sections, each a letter, a size in two bytes (low first, base
   64) and its entries, and at the end 'x' 'E' 'n' 'd'. common/lesskey.h
   tells the form of the entries. Returns 0, or -1 for a file that cannot
   be read or is not in this form; nothing of such a file is used. */
static int
bl_lesskey_binary (const char *path)
{
    unsigned char buf[65536];
    if (bl_env ("LESSSECURE")) return -1;
    FILE *f = fopen (path, "rb");
    if (!f) return -1;
    size_t n = fread (buf, 1, sizeof buf, f);
    int big = !feof (f);
    fclose (f);
    if (big || n < 3) return -1;
    if (n < 4 || memcmp (buf, "\0M+G", 4)) {
        /* Before version 241 the whole file was a command table.
           Validate every entry before installing any of the keys. */
        if (bl_lesskey_section ('c', buf, n, 0) < 0) return -1;
        return bl_lesskey_section ('c', buf, n, 1);
    }
    if (n < 8 || memcmp (buf + n - 4, "xEnd", 4)) return -1;
    for (int apply = 0; apply < 2; apply++)
        for (size_t p = 4; ; )
        {
            if (p >= n) return -1;
            int section = buf[p++];
            if (section == 'x') {
                if (p != n - 3) return -1;
                break;
            }
            if (p + 2 > n || buf[p] >= 64 || buf[p + 1] >= 64) return -1;
            size_t size = buf[p] + (size_t) buf[p + 1] * 64;
            p += 2;
            if (p + size > n - 3 || bl_lesskey_section (section, buf + p, size, apply) < 0)
                return -1;
            p += size;
        }
    return 0;
}

static void
bl_lesskey_report (void *arg, size_t line, const char *what)
{
    bl_less_error ("%s: line %zu: %s\n", (const char *) arg, line, what);
}

/* Read the lesskey source in F, NAME in messages. As with less 668 nothing
   of it is used when a line of it is wrong. */
static int
bl_lesskey_parse (FILE *f, const char *name)
{
    lk_source s = { .report = bl_lesskey_report, .arg = (void *) name };
    int ok = lk_read (&s, f) == 0 && !s.errors;
    if (ok)
        for (int i = 0; i < LK_SECTIONS; i++)
            bl_lesskey_section ("cev"[i], s.section[i].data, s.section[i].len, 1);
    lk_free (&s);
    return ok;
}

/* --lesskey-content and LESSKEY_CONTENT: TEXT read as a lesskey source
   file, its lines ended by newlines or by ";" (r93-a2-015). Its
   bindings go over those already made. */
static void
bl_lesskey_content (const char *text, int explicit)
{
    size_t len = strlen (text);
    char *copy = malloc (len + 2);
    if (!copy) return;
    size_t k = 0;
    for (const char *t = text; *t; t++)
    {
        if (*t == '\\' && t[1] == ';') { copy[k++] = *++t; continue; }
        copy[k++] = *t == ';' ? '\n' : *t;
    }
    copy[k++] = '\n';
    FILE *f = fmemopen (copy, k, "r");
    if (f)
    {
        if (!bl_lesskey_parse (f, "lesskey-content") && explicit)
            bl_less_error ("Error in lesskey content\n");
        fclose (f);
    }
    free (copy);
}

/* Read a lesskey source file: LESSKEYIN, else the
   first of $XDG_CONFIG_HOME/lesskey, ~/.config/lesskey and ~/.lesskey;
   without one, the binary file lesskey(1) writes. LESSKEY_CONTENT is
   read after either.  */
static void
bl_lesskey_load (void)
{
    char path[4096];
    /* Copies: the shell's getenv may reuse one buffer. */
    const char *v = getenv ("HOME");
    char *home = v ? strdup (v) : NULL;
    char *xdg = (v = getenv ("XDG_CONFIG_HOME")) ? strdup (v) : NULL;
    FILE *f = NULL;
    bl_bindings_free ();
    bl_quit_status = 0;
    memset (bl_editmap, 0, sizeof bl_editmap);
    memset (bl_editmap_esc, 0, sizeof bl_editmap_esc);
    memset (bl_editmap_special, 0, sizeof bl_editmap_special);
    if (bl_env ("LESSSECURE")) { free (home); free (xdg); return; }
    path[0] = '\0';
    const char *src = bl_env ("LESSKEYIN");
    if (src && *src)
    {
        snprintf (path, sizeof path, "%s", src);
        f = fopen (path, "r");
    }
    else
    {
        if (!f && xdg && *xdg) { snprintf (path, sizeof path, "%s/lesskey", xdg); f = fopen (path, "r"); }
        if (!f && home) { snprintf (path, sizeof path, "%s/.config/lesskey", home); f = fopen (path, "r"); }
        if (!f && home) { snprintf (path, sizeof path, "%s/.lesskey", home); f = fopen (path, "r"); }
    }
    if (f)
    {
        bl_lesskey_parse (f, path);
        fclose (f);
    }
    else
    {
        /* No source file: the binary one lesskey(1) writes, LESSKEY or
           the first of $XDG_CONFIG_HOME/less, ~/.config/less and ~/.less
           (r92-a2-016). */
        const char *bin = bl_env ("LESSKEY");
        if (bin && *bin) bl_lesskey_binary (bin);
        else
        {
            int done = -1;
            if (xdg && *xdg)
            {
                snprintf (path, sizeof path, "%s/less", xdg);
                done = bl_lesskey_binary (path);
            }
            if (done < 0 && home)
            {
                snprintf (path, sizeof path, "%s/.config/less", home);
                done = bl_lesskey_binary (path);
            }
            if (done < 0 && home)
            {
                snprintf (path, sizeof path, "%s/.less", home);
                bl_lesskey_binary (path);
            }
        }
    }
    /* A copy: the shell's getenv may reuse one buffer. */
    const char *content = bl_env ("LESSKEY_CONTENT");
    char *text = content && *content ? strdup (content) : NULL;
    if (text)
    {
        bl_lesskey_content (text, 0);
        free (text);
    }
    free (home);
    free (xdg);
}

static void
bl_show_help (const bl_less_opts *from)
{
    bl_lines help = { 0 };
    const char *p = bl_help_text;
    while (*p)
    {
        const char *nl = strchr (p, '\n');
        size_t n = nl ? (size_t) (nl - p + 1) : strlen (p);
        bl_lines_push (&help, p, n);
        p += n;
    }
    bl_less_opts o = { 0 };
    o.rows = from->rows;
    o.no_init = 1;
    o.clear_screen = 1;
    o.charset = from->charset;
    o.prompt_str = (char *) "HELP -- ?eEND -- Press g to see it again:Press RETURN for more., or q when done";
    bl_files none = { 0 };
    int shift = bl_shift;
    bl_shift = 0;
    /* The help buffer has its own end. Keep the input pipe and its tty
       with the outer pager while the user navigates help. */
    int saved_fd = bl_pending_fd, saved_tty = bl_pending_tty;
    bl_pending_fd = -1;
    bl_interactive (&help, &o, &none, NULL);
    bl_pending_fd = saved_fd;
    bl_pending_tty = saved_tty;
    bl_shift = shift;
    bl_lines_free (&help);
}

/* -s: runs of blank lines show as one. */
static void
bl_squeeze (bl_lines *ls)
{
    size_t w = 0;
    for (size_t i = 0; i < ls->n; i++)
    {
        int blank = ls->len[i] == 0 || (ls->len[i] == 1 && ls->v[i][0] == '\n');
        int prev_blank = w && (ls->len[w - 1] == 0 || (ls->len[w - 1] == 1 && ls->v[w - 1][0] == '\n'));
        if (blank && prev_blank) { free (ls->v[i]); continue; }
        ls->v[w] = ls->v[i];
        ls->len[w] = ls->len[i];
        w++;
    }
    ls->n = w;
}

/* Read the file NAME again into FILE after a command run from less may
   have changed it, as less 668 re-opens it; a stream kept for F is
   replaced too. On failure FILE is left as it was. */
static int
bl_reload (const char *name, bl_lines *file, FILE **streamp, int squeeze)
{
    bl_lines fresh = { 0 };
    FILE *f = NULL;
    if (bl_read_file_operand (name, &fresh, streamp ? &f : NULL, 0, squeeze ? 0 : SIZE_MAX) != 0)
    {
        bl_lines_free (&fresh);
        return -1;
    }
    if (squeeze) bl_squeeze (&fresh);
    bl_lines_free (file);
    *file = fresh;
    if (streamp)
    {
        if (*streamp) fclose (*streamp);
        *streamp = f;
    }
    return 0;
}

/* Whether the file NAME names now is not the one F reads from STREAM. */
static int
bl_renamed (const char *name, FILE *stream)
{
    struct stat now, open_one;
    return stream && stat (name, &now) == 0 && fstat (fileno (stream), &open_one) == 0
        && (now.st_dev != open_one.st_dev || now.st_ino != open_one.st_ino);
}

/* Tags (r81-a2-012): -t TAG, :t TAG and -T FILE, as in less 668. The
   first line of the tags file (-T, else "tags") that starts with TAG and
   a blank names the file and either a line number or a pattern between
   two delimiters. The pattern is plain text matched at the start of a
   line, "^" is dropped, a final "$" makes it match the whole line, and a
   backslash quotes the next character. Returns NULL, with the location in
   O and the file in *FILE, or less's message. NTH picks one of several
   lines for TAG (0 the first); their number goes to O->tag_count. */
static const char *
bl_tag_find (bl_less_opts *o, const char *tag, int nth, char **file)
{
    FILE *fp = fopen (o->tagfile && *o->tagfile ? o->tagfile : "tags", "r");
    if (!fp) return "No tags file";
    size_t taglen = strlen (tag);
    char line[4096];
    const char *err = "No such tag in tags file";
    int count = 0;
    while (fgets (line, sizeof line, fp))
    {
        line[strcspn (line, "\n")] = '\0';
        if (line[0] == '!' || !taglen || strncmp (line, tag, taglen)
            || (line[taglen] != ' ' && line[taglen] != '\t'))
            continue;
        char *p = line + taglen;
        p += strspn (p, " \t");
        char *name = p;
        p += strcspn (p, " \t");
        if (!*p || p == name) continue;
        *p++ = '\0';
        p += strspn (p, " \t");
        if (!*p || count++ != nth) continue;
        free (o->tag_pat);
        o->tag_pat = NULL;
        o->tag_eol = 0;
        o->tag_line = 0;
        if (isdigit ((unsigned char) *p))
        {
            o->tag_line = strtol (p, NULL, 10);
            if (o->tag_line < 1) o->tag_line = 1;
        }
        else
        {
            char delim = *p++, *q;
            if (*p == '^') p++;
            q = o->tag_pat = malloc (strlen (p) + 1);
            if (!q) break;
            while (*p && *p != delim)
            {
                if (*p == '\\' && p[1]) p++;
                *q++ = *p++;
            }
            if (q > o->tag_pat && q[-1] == '$') { q--; o->tag_eol = 1; }
            *q = '\0';
        }
        *file = strdup (name);
        err = *file ? NULL : "out of memory";
    }
    fclose (fp);
    o->tag_count = count;
    return err;
}

/* The line of LS the tag found by bl_tag_find() names, or SIZE_MAX. */
static size_t
bl_tag_line (const bl_lines *ls, const bl_less_opts *o)
{
    if (!o->tag_pat)
        return o->tag_line > 0 && (size_t) o->tag_line <= ls->n ? (size_t) o->tag_line - 1 : SIZE_MAX;
    size_t len = strlen (o->tag_pat);
    for (size_t i = 0; i < ls->n; i++)
        if (ls->len[i] >= len && !memcmp (bl_text (ls, i), o->tag_pat, len)
            && (!o->tag_eol || ls->len[i] == len || bl_text (ls, i)[len] == '\n' || bl_text (ls, i)[len] == '\r'))
            return i;
    return SIZE_MAX;
}

/* Find TAG and check that its file has the line, as less 668 does before
   it shows the file. Returns NULL with the file in *FILE, or a message. */
static const char *
bl_tag_locate (bl_less_opts *o, const char *tag, int nth, char **file)
{
    *file = NULL;
    const char *err = bl_tag_find (o, tag, nth, file);
    if (err) return err;
    static char msg[512];
    FILE *probe = fopen (*file, "r");
    if (!probe)
    {
        snprintf (msg, sizeof msg, "%s: %s", *file, strerror (errno));
        free (*file);
        *file = NULL;
        return msg;
    }
    fclose (probe);
    bl_lines check = { 0 };
    int keep_status = bl_preproc_status;
    int bad = bl_read_file_operand (*file, &check, NULL, o->force, 0) != 0 || bl_tag_line (&check, o) == SIZE_MAX;
    bl_preproc_status = keep_status;
    bl_lines_free (&check);
    if (!bad) return NULL;
    free (*file);
    *file = NULL;
    return "Tag not found";
}

/* --incsearch: while / or ? is typed, the page moves to the first match
   of the text so far, with the matches highlighted. As in less 668 each
   step searches from the page the last one showed, and text that matches
   nothing, or no text, leaves the page where it is; RETURN then searches
   from there as usual (r81-a2-011). */
/* The modifiers a search pattern may start with, as less 668 reads
   them: ^K keeps the position and only highlights, ^E or * goes on into
   the next files, ^W wraps around the file (BL_SRCH_WRAP), ^F or @
   begins at the first line of the first file (BL_SRCH_FIRST), as *MORE
   tells (r93-a2-005, r93-a2-006). ^S and a digit (a sub-pattern) are
   taken, and the whole match counts (r94-a2-009). They are taken off;
   ^N, ! and ^R stay for bl_search_match. Returns OUT. */
#define BL_SRCH_WRAP 1
#define BL_SRCH_FIRST 2
static char *
bl_search_mods (const char *in, char *out, size_t outsz, int *keep, int *multi, int *more)
{
    size_t k = 0;
    *keep = *multi = *more = 0;
    for (; *in && strchr ("\016!\022\005*\013\027\006@\023", *in); in++)
        if (*in == 0x13) { if (in[1] >= '1' && in[1] <= '5') in++; }
        else if (*in == 0x0b) *keep = 1;
        else if (*in == 0x05 || *in == '*') *multi = 1;
        else if (*in == 0x17) *more |= BL_SRCH_WRAP;
        else if (*in == 0x06 || *in == '@') *more |= BL_SRCH_FIRST;
        else if (k + 1 < outsz) out[k++] = *in;
    snprintf (out + k, outsz - k, "%s", in);
    return out;
}

/* The tab stop a vim or vi modeline in LINE (LEN bytes) sets with ts=N
   or tabstop=N, else 0. A modeline is "vi:", "vim:", "Vim:" or "ex:" at
   the start of the line or after white space, then options separated by
   white space or colons, perhaps after "set"; as in less 668, the last
   setting on the line counts, even past the colon that ends a "set"
   form (r93-a2-003). */
static int
bl_modeline_tabs (const char *line, size_t len)
{
    static const char *const marks[] = { "vi:", "vim:", "Vim:", "ex:" };
    for (size_t i = 0; i < len; i++)
    {
        if (i > 0 && line[i - 1] != ' ' && line[i - 1] != '\t') continue;
        size_t at = 0;
        for (size_t m = 0; m < sizeof marks / sizeof marks[0] && !at; m++)
        {
            size_t ml = strlen (marks[m]);
            if (len - i >= ml && !memcmp (line + i, marks[m], ml)) at = i + ml;
        }
        if (!at) continue;
        while (at < len && (line[at] == ' ' || line[at] == '\t')) at++;
        int ts = 0;
        while (at < len)
        {
            if (line[at] == ' ' || line[at] == '\t' || line[at] == ':' || line[at] == '\n')
            {
                at++;
                continue;
            }
            size_t e = at;
            while (e < len && line[e] != ' ' && line[e] != '\t' && line[e] != ':' && line[e] != '\n') e++;
            size_t nl = 0;
            if (e - at > 3 && !memcmp (line + at, "ts=", 3)) nl = 3;
            else if (e - at > 8 && !memcmp (line + at, "tabstop=", 8)) nl = 8;
            if (nl)
            {
                int v = 0;
                size_t k = at + nl;
                for (; k < e && isdigit ((unsigned char) line[k]) && v < 100000; k++)
                    v = v * 10 + (line[k] - '0');
                if (k == e && v > 0) ts = v;
            }
            at = e;
        }
        if (ts) return ts;
    }
    return 0;
}

/* Draw a page of ROWS rows: LS's HDR header lines from line HSTART on,
   then the page V from TOP, and "~" below the end of the input. */
static void
bl_paint_page (const bl_lines *ls, const bl_less_opts *o, int cols, size_t hstart, size_t hdr,
               bl_pos top, const bl_view *v, int rows, const bl_page_marks *pm)
{
    for (size_t i = 0; i < hdr; i++)
    {
        /* The last header line is underlined once lines below it are
           scrolled away, as in less 668. */
        bl_header_rule = i + 1 == hdr && (top.line != hstart + hdr || top.row);
        bl_paint_line (ls, o, cols, hstart + i, 0, 1, pm);
        bl_header_rule = 0;
    }
    bl_paint (ls, o, cols, top, v, 0, pm);
    for (int r = (int) hdr + v->used; r < rows; ++r) bl_tilde_row (o);
}

typedef struct {
    const bl_lines *ls;
    const bl_less_opts *o;
    size_t hstart, hdr, count;
    int rows, cols, reverse, prompt_row;
    bl_pos top;
    bl_view view;
    bl_page_marks marks;
} bl_inc_ctx;

static void
bl_incsearch (const char *pat, void *arg)
{
    bl_inc_ctx *c = arg;
    const bl_less_opts *o = c->o;
    bl_spot hit = { SIZE_MAX, 0 };
    int keep, multi, more, body = c->rows > (int) c->hdr ? c->rows - (int) c->hdr : 1;
    char bare[128];
    pat = bl_search_mods (pat, bare, sizeof bare, &keep, &multi, &more);
    if (*pat && !keep)
    {
        size_t tl = bl_jump_off (o, c->rows);
        bl_search_from from = bl_search_starts (c->ls, o, c->cols, c->top, &c->view, tl);
        if (bl_search (c->ls, o, pat, c->reverse, 0, &from, c->count, &hit))
            c->top = bl_place_hit (c->ls, o, c->cols, body, hit, pat, tl);
        else hit.line = SIZE_MAX;
    }
    if (c->hdr && !c->top.lead && c->top.line < c->hstart + c->hdr)
        c->top = (bl_pos) { c->hstart + c->hdr, 0, 0 };
    c->view = bl_view_from (c->ls, o, c->cols, c->top, body);
    bl_write (STDOUT_FILENO, "\033[H\033[J");
    bl_hl_pat = hit.line != SIZE_MAX && o->hilite != 'G' ? pat : NULL;
    bl_hl_icase = o->icase;
    bl_hl_line = o->hilite == 'g' ? hit.line : SIZE_MAX;
    bl_paint_page (c->ls, o, c->cols, c->hstart, c->hdr, c->top, &c->view, c->rows, &c->marks);
    bl_hl_pat = NULL;
    fflush (stdout);
    char position[32];
    snprintf (position, sizeof position, "\033[%d;1H", c->prompt_row);
    bl_write (STDOUT_FILENO, position);
}

/* A ^E or * search that found nothing in the current file goes on in
   the files after it (before it, searching back), each from its first
   (last) line, as less 668 does. Returns the index of the first file with
   a match and its line in *LINE, or -1. Standard input cannot be read
   again and is skipped. At most LIMIT files are looked at. */
static int
bl_search_files (const bl_files *files, const bl_less_opts *o, const char *pat, int reverse,
                 size_t *line, int limit)
{
    int step = reverse ? -1 : 1;
    for (int i = files->index + step; i >= 0 && i < files->count && limit-- > 0; i += step)
    {
        const char *path = files->names[i];
        struct stat st;
        if (!strcmp (path, "-") || stat (path, &st) != 0 || S_ISDIR (st.st_mode)) continue;
        bl_lines other = { 0 };
        int hit = 0, keep_status = bl_preproc_status;
        int got = bl_read_file_operand (path, &other, NULL, o->force, 0);
        bl_preproc_status = keep_status;
        if (got >= 0 && other.n)
        {
            if (o->squeeze) bl_squeeze (&other);
            hit = bl_find (&other, pat, reverse ? other.n - 1 : 0, reverse, line, o);
        }
        bl_lines_free (&other);
        if (hit) return i;
    }
    return -1;
}

/* Bracket matching, as in less 668 (r93-a2-012): going FORWARD, the
   COUNT-th OBRAC in LINE (the top line) and the CBRAC that matches it;
   going back, the COUNT-th OBRAC (a closing bracket) in LINE (the bottom
   line) and the CBRAC before it that matches it. Returns the line of the
   match, or SIZE_MAX with *ERR set to less's message. */
static size_t
bl_match_bracket (const bl_lines *ls, size_t line, int obrac, int cbrac, int forward,
                  size_t count, const char **err)
{
    size_t i = line, j = 0, k = count ? count : 1;
    long nest = 0;
    for (; j < ls->len[i] && bl_text (ls, i)[j] != '\n'; j++)
        if ((unsigned char) bl_text (ls, i)[j] == obrac && --k == 0) break;
    if (j >= ls->len[i] || bl_text (ls, i)[j] == '\n')
    {
        *err = forward ? "No bracket in top line" : "No bracket in bottom line";
        return SIZE_MAX;
    }
    for (;;)
    {
        if (forward)
        {
            for (j++; j >= ls->len[i]; j = 0)
                if (++i >= ls->n) goto none;
        }
        else
        {
            while (j == 0)
            {
                if (i == 0) goto none;
                j = ls->len[--i];
            }
            j--;
        }
        int ch = (unsigned char) bl_text (ls, i)[j];
        if (ch == obrac) nest++;
        else if (ch == cbrac && --nest < 0) return i;
    }
none:
    *err = "No matching bracket";
    return SIZE_MAX;
}

/* Open file INDEX next at the match on LINE (0-based) of PAT. */
static void
bl_carry_search (bl_less_opts *o, bl_files *files, int index, size_t line,
                 const char *pat, int reverse)
{
    snprintf (o->carry_pat, sizeof o->carry_pat, "%s", pat);
    o->carry_rev = reverse;
    o->carry_line = line + 1;
    files->index = index;
}

static int
bl_interactive (bl_lines *file, bl_less_opts *o, bl_files *files, FILE **streamp)
{
    FILE *stream = streamp ? *streamp : NULL;
    int rows = o->rows;
    bl_lines *ls = file, filtered = { 0 };
    char filter_pat[256] = "";
    const char *name = files->count ? files->names[files->index] : NULL;
    char manual[128] = "";
    if (bl_pending_fd >= 0 && ls == file)
    {
        /* Piped input is drawn as it comes (r99-a2-018), but -F must
           know first whether it fits on one screen, a man page names
           itself in its first line, and --modelines looks at the first
           lines: those wait for them, or for an interrupt, which ends
           the input there. */
        size_t page = (size_t) (rows > 0 ? rows : 1) + 1;
        size_t want = o->modelines > 0 ? (size_t) o->modelines : bl_env ("BASHOS_MAN_PAGER") ? 1 : 0;
        if (o->quit_if_one && files->count <= 1 && want < page) want = page;
        if (o->file_size) want = SIZE_MAX;
        int must = want != 0;
        struct sigaction sa, old_int;
        int have_int = 0;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = bl_sigint;
        sigemptyset (&sa.sa_mask);
        bl_pending_full = 0;
        if (must && sigaction (SIGINT, NULL, &old_int) == 0 && old_int.sa_handler != SIG_IGN)
            have_int = sigaction (SIGINT, &sa, NULL) == 0;
        bl_intr = 0;
        int rc = bl_fill_wait (file, must ? want : page - 1, 1, must ? BL_FILL_BLOCK : BL_FILL_NOW);
        if (have_int) sigaction (SIGINT, &old_int, NULL);
        if (bl_intr && o->quit_on_intr) o->intr_quit = 1;
        bl_intr = 0;
        if (rc < 0) return -1;
        if (o->intr_quit) return 0;
    }
    if (bl_env ("BASHOS_MAN_PAGER") && ls->n) {
        /* mandoc begins the rendered page with its title and section. */
        const char *header = bl_text (ls, 0);
        size_t len = strspn (header, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+()");
        if (len > 1 && len < sizeof manual && header[len-1] == ')')
            for (size_t i = 0; i < len; ++i) manual[i] = tolower ((unsigned char)header[i]);
    }
    int follow = o->follow && (stream || !name), change_file = 0;
    int pending_file = -1;   /* a file :e shows after its message */
    /* :n or :p ('n' or 'p') going on past a file it could not open, from
       STEP_NEXT once the message has gone, as less 668 tries each one. */
    int step_dir = 0, step_next = -1;
    /* Keys pushed back for this file before its page was shown: as in
       less 668, a scroll among them moves nothing, as the page is drawn
       where it is; a jump, or a key from the terminal, ends that. */
    int fresh = bl_unget_n > 0;
    int follow_match = 0;   /* ESC-F: stop at a line matching the search */
    if (name && !strcmp (name, "-")) name = NULL;
    bl_edit_cur = name;
    bl_edit_prev = files->prev;
    /* --modelines=N: a vim modeline in the first N lines sets the tab
       stops, as --tabs would (r93-a2-003). */
    for (size_t i = 0; o->modelines > 0 && i < ls->n && i < (size_t) o->modelines; i++)
    {
        int ts = bl_modeline_tabs (bl_text (ls, i), ls->len[i]);
        if (ts)
        {
            o->tabs = 1;
            o->ntabstops = 1;
            o->tabstop[0] = ts;
            break;
        }
    }
    if (o->squeeze)
        bl_squeeze (ls);
    int cols = bl_term_cols ();
    int scol = o->status_col ? o->status_col_width : 0;
    int body_cols = cols > scol + 1 ? cols - scol : cols;
    bl_narrowed = bl_env ("LESS_COLUMNS") != NULL;
    if (o->quit_if_one && files->count <= 1 && !follow && ls->n <= (size_t) rows
        && bl_view_from (ls, o, body_cols, (bl_pos) { 0 }, rows).next.line >= ls->n)
    {
        /* -F only changes when less quits: a binary file is asked about
           first, as in less 668 (r92-a2-013). */
        if (name && !bl_preproc_lines && !o->force && !files->binary_ok && bl_looks_binary (ls, o))
        {
            char q[4200];
            snprintf (q, sizeof q, "\"%s\" may be a binary file.  See it anyway? ", name);
            int answer = bl_ask (q);
            if (answer != 'y' && answer != 'Y' && answer >= 0)
            {
                if (answer == BL_KEY_INTR && o->quit_on_intr) o->intr_quit = 1;
                return answer == BL_KEY_INTR && !o->intr_quit ? -1 : BL_REFUSED;
            }
        }
        for (size_t i = 0; i < ls->n; i++)
            bl_render_line (bl_text (ls, i), ls->len[i], o, i, BL_FILE_LINE (ls, i), body_cols);
        return EXECUTION_SUCCESS;
    }

    int tty = open ("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (tty < 0)
    {
        if (ls->cache && ls->cache->more && bl_index_file (stream, ls, SIZE_MAX) < 0) return -1;
        for (size_t i = 0; i < ls->n; i++)
            fwrite (bl_text (ls, i), 1, ls->len[i], stdout);
        return ls == file ? bl_pending_drain () : 0;
    }

    struct termios old, raw;
    int have_termios = (tcgetattr (tty, &old) == 0);
    if (have_termios)
    {
        raw = old;
        raw.c_lflag &= ~(ICANON | ECHO);
        /* ^S and ^Q reach less, as with less 668's IXON off; the old
           setting comes back with the rest on every exit (r94-a2-009). */
        raw.c_iflag &= ~IXON;
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        tcsetattr (tty, TCSANOW, &raw);
    }
    /* Hold SIGINT while paging, unless the shell ignores it (a
       background job); the old action comes back on every exit. */
    struct sigaction old_int;
    int have_int = 0;
    if (sigaction (SIGINT, NULL, &old_int) == 0 && old_int.sa_handler != SIG_IGN)
    {
        struct sigaction sa;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = bl_sigint;
        sigemptyset (&sa.sa_mask);
        have_int = sigaction (SIGINT, &sa, NULL) == 0;
    }
    bl_intr = 0;
    bl_intr_hits = 0;
    if (name && !bl_preproc_lines && !o->force && !files->binary_ok && bl_looks_binary (ls, o))
    {
        /* less asks before painting a file full of control bytes. */
        char q[4200];
        snprintf (q, sizeof q, "\"%s\" may be a binary file.  See it anyway? ", name);
        bl_write (tty, q);
        int answer = bl_less_key (tty);
        bl_write (tty, "\r\n");
        if (answer != 'y' && answer != 'Y')
        {
            if (have_termios) tcsetattr (tty, TCSANOW, &old);
            if (have_int) sigaction (SIGINT, &old_int, NULL);
            if (answer == BL_KEY_INTR && o->quit_on_intr) o->intr_quit = 1;
            close (tty);
            return answer == BL_KEY_INTR && !o->intr_quit ? -1 : BL_REFUSED;
        }
    }

    bl_pos top = { 0 }, attn = { SIZE_MAX, 0, 0 };
    bl_spot marks[26];
    int filtered_start_known = 0;
    for (int m = 0; m < 26; ++m) marks[m] = (bl_spot) { SIZE_MAX, 0 };
    size_t mark_row[26] = { 0 };   /* the screen row each is shown on */
    /* '' goes back to where the last large movement (g, G, %, a mark,
       a search, a tag) started; the start of the file before any. */
    bl_pos prev = { 0 };
    const char *notice = NULL, *notice_next = NULL;
    int after_intr = 0;         /* NOTICE tells of an interrupt */
    int reopened = 0;
    char info[512];
    /* The OSC 8 link ^O^N or ^O^P selected: its line, and which of the
       line's links (r93-a2-014). */
    size_t osc_line = SIZE_MAX;
    int osc_ord = 0;
    int half = (rows + 1) / 2;
    long window = o->window;    /* -z N, or the last N given to z or w */
    char *enter = o->no_init ? NULL : bl_screen_cap ("smcup", bl_env ("TERM"));
    char *leave = o->no_init ? NULL : bl_screen_cap ("rmcup", bl_env ("TERM"));
    if (enter && leave) bl_write (tty, enter);
    struct sigaction old_tstp;
    int have_tstp = 0, saved_sus_tty = bl_sus_tty;
    if (sigaction (SIGTSTP, NULL, &old_tstp) == 0 && old_tstp.sa_handler != SIG_IGN)
    {
        struct sigaction sa;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = bl_sigtstp;
        sigemptyset (&sa.sa_mask);
        bl_sus_tty = tty;
        bl_sus_have_termios = have_termios;
        if (have_termios) { bl_sus_old = old; bl_sus_raw = raw; }
        bl_sus_enter = enter && leave ? enter : NULL;
        bl_sus_leave = enter && leave ? leave : NULL;
        have_tstp = sigaction (SIGTSTP, &sa, NULL) == 0;
    }
    int first_paint = 1, redraw = 0;
    /* The screen holds one whole page of text of this size, and the last
       key only moved through it: what stays on the screen is scrolled. */
    int whole_page = 0, scrolled = 0, drawn_rows = 0, drawn_cols = 0;
    bl_pos drawn_top = { 0 };
    bl_hist_load ();
    /* Marks the history file has for this file (r81-a2-013). */
    char *real = name ? realpath (name, NULL) : NULL;
    for (int m = 0; real && m < 26; m++)
    {
        if (!bl_pmark[m].file || strcmp (bl_pmark[m].file, real)) continue;
        size_t at = 0;
        for (size_t i = 0; i < ls->n; at += ls->len[i++])
            if (at + ls->len[i] > bl_pmark[m].pos) { marks[m] = (bl_spot) { i, bl_pmark[m].pos - at }; break; }
    }
    char last_pat[128] = "";
    int last_reverse = 0, last_multi = 0, last_wrap = 0;
    /* The starting position: where the file was left when it was shown
       before, then +G, +N, then -p/+/ PATTERN. */
    size_t found = SIZE_MAX;
    int filter_search = 0;   /* last_pat is the filter's: not highlighted while it filters */
    int hl_off = 0, seek_match = 0;   /* a search found FOUND: -S shifts to it */
    size_t *saved = name ? bl_files_pos (files, name, 0) : NULL;
    /* +CMD, as a key that took a message away, runs before any page is
       drawn (r134-a5-009). */
    if (o->start_line > 0)
        snprintf (o->start_keys, sizeof o->start_keys, "%ldg", o->start_line);
    for (size_t k = strlen (o->start_keys); k > 0; k--)
        bl_unget (o->start_keys[k - 1] == '\n' ? BL_KEY_RET : (unsigned char) o->start_keys[k - 1]);
    o->start_keys[0] = '\0';
    fresh = bl_unget_n > 0;
    int blank = fresh;
    if (saved && ls->n)
    {
        size_t at = 0;
        while (top.line + 1 < ls->n && at + ls->len[top.line] <= *saved) at += ls->len[top.line++];
        top.row = bl_byte_row (ls, top.line, o, body_cols, *saved - at);
    }
    if (o->start_end)
        top = bl_end_top (ls, rows, o, body_cols);
    else if (ls->n && o->start_pct > 0)
    {
        /* +N% and +Np: N percent of the way into the input (a4-138). */
        size_t total = bl_bytes (ls, ls->n), pos = 0;
        size_t target = (size_t) ((long double) total * (o->start_pct > 100 ? 100 : o->start_pct) / 100);
        for (top = (bl_pos) { 0 }; top.line + 1 < ls->n && pos + ls->len[top.line] <= target; ++top.line)
            pos += ls->len[top.line];
    }
    if (o->pattern && o->pattern[0])
    {
        strncpy (last_pat, o->pattern, sizeof last_pat - 1);
        last_pat[sizeof last_pat - 1] = '\0';
        bl_spot hit = { 0 };
        if (bl_find (ls, last_pat, top.line, 0, &hit.line, o))
            top = bl_place_hit (ls, o, body_cols, rows, hit, last_pat, bl_jump_off (o, rows)),
            found = hit.line, seek_match = 1;
        else if (!o->carry_line)
            /* Reported as for a search typed at the prompt, also on empty
               input, before the page, which starts where it would have. */
            blank = 1, notice = bl_pattern_invalid (last_pat) ? "Invalid pattern  (press RETURN)"
                                                   : "Pattern not found  (press RETURN)";
    }
    if (o->tag_pat || o->tag_line > 0)
    {
        /* The line a tag names, on the jump target line (-j). */
        size_t hit = bl_tag_line (ls, o), tl = bl_jump_off (o, rows);
        if (hit != SIZE_MAX) top = bl_place (ls, o, body_cols, hit, 0, tl);
        free (o->tag_pat);
        o->tag_pat = NULL;
        o->tag_line = 0;
        o->tag_eol = 0;
    }
    if (o->carry_line)
    {
        /* The match a ^E search found when it opened this file. */
        snprintf (last_pat, sizeof last_pat, "%s", o->carry_pat);
        last_reverse = o->carry_rev;
        last_multi = 1;
        bl_spot hit = { o->carry_line - 1, 0 };
        if (hit.line < ls->n)
            top = bl_place_hit (ls, o, body_cols, rows, hit, last_pat, bl_jump_off (o, rows)),
            found = hit.line, seek_match = 1;
        o->carry_line = 0;
    }
    struct sigaction old_winch, old_cont;
    int have_winch = 0, have_cont = 0;
    int first_prompt = 1;
    int ends_seen = 0, end_known = 0;
    /* Piped input whose end less has not reached: its length is not
       known, even when reading ahead found the end (r99-a2-018). */
    int input_open = bl_pending_fd >= 0;
    size_t shown = 0;
    bl_view view = { 0 };
    /* The first page as drawn, only its text above the prompt, until a
       command draws the page again. */
    int squish = 0, inline_page = 0;
    size_t squished = 0;   /* with this many lines of the input */
    /* The byte the page starts at, for when the rows change. */
    size_t top_byte = 0;
    int relayout = 0;
    int top_column = 0;    /* the column it starts at, in a folded line */
    /* An option's message shows on the page as it was before. */
    int keep_page = 0;
    bl_break_line = SIZE_MAX;

    bl_resize_seen = 0;
    bl_watch_terminal (SIGWINCH, &old_winch, &have_winch);
    bl_watch_terminal (SIGCONT, &old_cont, &have_cont);
    bl_key_reset ();
    int saved_intr = bl_pending_intr;
    bl_pending_intr = o->intr;
    bl_pending_tty = tty;
    bl_pending_full = 0;
    int saved_mouse_tty = bl_mouse_tty;
    if (o->mouse)
    {
        bl_key_mouse (1);
        bl_mouse_tty = tty;
        bl_mouse_report (1);
    }

    for (;;)
    {
        if (file->cache && file->cache->failed) { change_file = -1; break; }
        bl_osc8_sel_line = osc_line;
        bl_osc8_sel_ord = osc_ord;
        if (follow && !name && !stream) {
            /* +F may have read past the first page. Consume buffered
               rows before polling, even if the writer is now idle. */
            if (bl_pending_fd >= 0 && bl_pending_len > bl_pending_off) {
                size_t before = file->n;
                if (bl_fill_from (file, SIZE_MAX, 0) < 0) { change_file = -1; break; }
                if (file->n != before) top = bl_end_top (ls, rows, o, body_cols);
            }
            if (o->exit_follow && bl_pending_fd < 0) follow = input_open = 0;
        }
        if (!follow) follow_match = 0;
        if (bl_intr_hits)
        {
            /* An interrupt ended the last command; -K ends less. */
            bl_intr_hits = 0;
            if (o->quit_on_intr) { o->intr_quit = 1; break; }
        }
        if (bl_resize_seen)
        {
            /* The interactive shell restores cooked mode while the job is stopped. */
            if (have_termios) tcsetattr (tty, TCSANOW, &raw);
            int new_rows = bl_term_rows ();
            rows = new_rows > 0 ? new_rows : rows;
            cols = bl_term_cols ();
            if (ls->n && top.line >= ls->n)
                top = (bl_pos) { ls->n - 1, 0, 0 };
            bl_resize_seen = 0;
            relayout = 1;
            squish = 0;
        }
        scol = o->status_col ? o->status_col_width : 0;
        body_cols = cols > scol + 1 ? cols - scol : cols;
        if (keep_page && !notice) keep_page = 0;
        if (relayout && !keep_page && top_byte && !top.lead && top.line < ls->n)
        {
            bl_break_line = top.line;
            bl_break_byte = top_byte;
            top.row = bl_byte_row (ls, top.line, o, body_cols, top_byte);
        }
        if (!keep_page) relayout = 0;
        /* Lines that were folded and are now chopped (a shift to the
           right, -S) go on from the column at the top of the page. */
        if (!keep_page && top_column && (o->chop || bl_shift > 0))
        {
            bl_shift = top_column > INT_MAX - bl_shift ? INT_MAX : bl_shift + top_column;
            top.row = 0;
            top_column = 0;
        }
        bl_pending_keyed = 0;
        /* Read to the bottom of the page, without probing for EOF beyond it:
           what has come within a moment is drawn, and the rest is waited
           for while keys are read, as less 668 shows what it has with
           "Waiting for data" (r99-a2-018). */
        if (bl_pending_fd >= 0 && ls == file
            && bl_view_from (ls, o, body_cols, top, rows).next.line >= ls->n)
        {
            size_t before = file->n;
            if (bl_fill_wait (file, top.line + (size_t) rows, 1, BL_FILL_GRACE) < 0
                || (follow && bl_fill_from (file, SIZE_MAX, 0) < 0))
                { change_file = -1; break; }
            /* F goes on to the end of what came, and may have seen the last. */
            if (follow && file->n != before) top = bl_end_top (ls, rows, o, body_cols);
            if (follow && o->exit_follow && bl_pending_fd < 0) follow = input_open = 0;
        }
        /* An interrupt while reading ended the input: its length is known. */
        if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
        /* --header=N keeps the first lines at the top; the page below
           them starts at TOP (a4-103). */
        size_t hstart = o->header_start < ls->n ? o->header_start : ls->n;
        size_t hdr = o->header > 0 ? ((size_t) o->header < ls->n - hstart ? (size_t) o->header : ls->n - hstart) : 0;
        if (hdr >= (size_t) rows) hdr = rows > 1 ? (size_t) rows - 1 : 0;
        /* --header=L,C,N: the header is lines N..N+L-1, and the page
           below it starts after them (r93-a2-001). */
        if (hdr && !top.lead && top.line < hstart + hdr) top = (bl_pos) { hstart + hdr, 0, 0 };
        int brow = bl_physical_rows ();
        /* The first page less draws, when the whole input fits on it, is
           only the text, just above the prompt, without "~" rows; the next
           repaint fills the screen, as in less 668 (r118-a4-002). A page
           shortened with -n LINES does not end at the terminal's last row,
           so it cannot scroll up from there. */
        int still = squish;   /* the squished page is on the screen already */
        if (!o->no_squish && (bl_pending_fd < 0 || ls->n < (size_t) rows)
            && !o->clear_screen && o->header <= 0 && !o->header_cols && !top.line && !top.row && !top.lead
            && rows + 1 >= brow
            && bl_view_from (ls, o, body_cols, top, rows).next.line >= ls->n)
            squish = 1;
        o->no_squish = 1;
        /* Without -c the first page scrolls up from the bottom, so with -X
           what was on the terminal stays in its scrollback (a4-091). */
        /* -X leaves the cursor on the caller's screen. A short first
           page and its prompt start right there, wherever that is. */
        inline_page = squish && o->no_init && (first_paint || (still && inline_page));
        int body_room = rows - (int) hdr;
        if (body_room < 1) body_room = 1;
        bl_pos was_top = drawn_top;
        bl_view was = view;
        view = bl_view_from (ls, o, body_cols, top, body_room);
        shown = view.lines;
        drawn_top = top;
        if (bl_break_line != SIZE_MAX && (!shown || top.line != bl_break_line
                              || bl_row_byte (ls, o, body_cols, top) < bl_break_byte))
            bl_break_line = SIZE_MAX;
        if (!keep_page)
        {
            top_byte = bl_row_byte (ls, o, body_cols, top);
            top_column = top_byte && !bl_chopping (o) ? bl_byte_column (ls, top.line, o, body_cols, top_byte) : 0;
        }
        size_t skip = 0;
        int partial = 0;
        if (bl_dumb && !first_paint && !keep_page)
        {
            /* Without cursor movement, the rows that follow the page are
               written below it, or else the whole page again. */
            bl_pos at = was_top;
            size_t moved = 0;
            while (moved < (size_t) was.used && bl_pos_after (top, at) && !bl_rows_on (ls, o, body_cols, &at, 1))
                moved++;
            partial = !redraw && !bl_pos_after (top, at) && !bl_pos_after (at, top);
            if (partial) skip = (size_t) was.used - moved;
            else bl_write (STDOUT_FILENO, "...skipping...\n");
        }
        int scroll_up = 0, scroll_down = 0;
        if (scrolled && whole_page && rows == drawn_rows && cols == drawn_cols && !redraw && !squish
            && !hdr && !keep_page && !blank && !view.lead && view.used == rows && bl_pos_after (top, was_top))
        {
            bl_pos at = was_top;
            while (scroll_up < rows && bl_pos_after (top, at) && !bl_rows_on (ls, o, body_cols, &at, 1))
                scroll_up++;
            if (bl_pos_after (top, at) || bl_pos_after (at, top)) scroll_up = 0;
            else skip = (size_t) (rows - scroll_up);
        }
        else if (scrolled && whole_page && rows == drawn_rows && cols == drawn_cols && !redraw && !squish
                 && !hdr && !keep_page && !blank && !view.lead && view.used == rows && bl_pos_after (was_top, top))
        {
            bl_pos at = top;
            while (scroll_down < rows && bl_pos_after (was_top, at) && !bl_rows_on (ls, o, body_cols, &at, 1))
                scroll_down++;
            if (scroll_down == rows || bl_pos_after (was_top, at) || bl_pos_after (at, was_top)) scroll_down = 0;
        }
        scrolled = whole_page = 0;
        int refill = still && squish && !keep_page && file->n != squished;
        if (refill) bl_write (STDOUT_FILENO, "\033[H\033[J");
        if (squish) squished = file->n;
        if ((still && squish && !refill) || keep_page)
            ;
        else if (inline_page)
            bl_write (STDOUT_FILENO, "\r");
        else if (squish || (first_paint && !o->clear_screen && o->no_init))
        {
            char bottom[32];
            if (rows + 1 < brow) brow = rows + 1;
            snprintf (bottom, sizeof bottom, "\033[%d;1H\n", brow);
            bl_write (STDOUT_FILENO, bottom);
        }
        else if (scroll_up)
            bl_write (STDOUT_FILENO, "\r\033[K");     /* from the prompt's row on */
        else if (scroll_down)
        {
            bl_write (STDOUT_FILENO, "\r\033[K\033[H");
            for (int i = 0; i < scroll_down; i++) bl_write (STDOUT_FILENO, "\033M");
        }
        else
            bl_write (STDOUT_FILENO, bl_dumb ? "\r" : "\033[H\033[J");
        first_paint = redraw = 0;
        if (seek_match && found < ls->n && last_pat[0] && (o->chop || o->header > 0 || o->header_cols > 0))
            bl_shift = bl_match_shift (bl_text (ls, found), ls->len[found], !found, last_pat, o, body_cols, cols);
        seek_match = 0;
        bl_hl_pat = last_pat[0] && !hl_off && o->hilite != 'G' && !(filter_search && ls == &filtered) ? last_pat : NULL;
        bl_hl_icase = o->icase;
        bl_hl_line = o->hilite == 'g' ? found : SIZE_MAX;
        bl_page_marks pm = { scol, !last_pat[0] || (filter_search && ls == &filtered) ? NULL : last_pat, marks, attn };
        if (blank && !notice && !bl_unget_n) blank = 0;
        if (blank || keep_page)
            redraw = 1;
        else if (squish || partial)
        {
            if (!still || refill) bl_paint (ls, o, body_cols, top, &view, skip, &pm);
        }
        else if (scroll_up)
            bl_paint (ls, o, body_cols, top, &view, skip, &pm);
        else if (scroll_down)
        {
            bl_view above = bl_view_from (ls, o, body_cols, top, scroll_down);
            bl_paint (ls, o, body_cols, top, &above, 0, &pm);
        }
        else
            bl_paint_page (ls, o, body_cols, hstart, hdr, top, &view, rows, &pm);
        bl_hl_pat = NULL;
        whole_page = !bl_dumb && !squish && !blank && !keep_page && !hdr && !view.lead && view.used == rows
                     && rows + 1 >= brow && !o->clear_screen && !o->attn && !o->header_cols && o->rawctl != 'r'
                     && !notice && !follow;
        drawn_rows = rows;
        drawn_cols = cols;
        int used = (int) hdr + view.used;
        bl_pending_full = used >= rows && ls == file;
        /* The prompt sits below the page: on the terminal's last row for a
           full-screen page, even when fewer lines remain, and directly under
           a shorter page set with -n. Flush the stdio content before writing
           control sequences through write(2). */
        fflush (stdout);
        int at_end = view.next.line >= ls->n;
        /* A page piped input has not filled yet: less waits for more
           and says so, and q, ^C and ^X are read meanwhile. */
        int waiting = bl_pending_fd >= 0 && ls == file && at_end && used < rows && !follow && !notice;
        if (waiting) at_end = 0;
        /* less 668 learns where piped input ends only once it reads past
           the bottom line: a full page that ends with the last line is
           not yet at the end, until a forward command finds it is. */
        if (at_end && input_open && ls == file && used >= rows) at_end = 0;
        /* -E leaves at the first end of the input, -e at the second. */
        if (at_end && o->eof_quit == 2) break;
        int prompt_row = bl_physical_rows ();
        if (rows + 1 < prompt_row)
            prompt_row = rows + 1;
        char position[32];
        snprintf (position, sizeof position, "\033[%d;1H\033[K", prompt_row);
        bl_write (tty, inline_page || bl_dumb ? "\r\033[K" : position);
        /* The prompt in standout, or with --use-color in the prompt's
           colour, and a message in the error colour, as less 668. */
        const char *emphasis = !bl_use_color ? bl_attr_on[BL_ATTR_STANDOUT]
                       : notice && !follow ? bl_col_sgr[BL_COL_E] : bl_col_sgr[BL_COL_P];
        /* A successful search also exposes the length of a closed manual. */
        if (at_end || (manual[0] && found != SIZE_MAX && bl_pending_fd < 0))
            end_known = 1;
        if (at_end && bl_pending_fd < 0) input_open = 0;
        /* After :n, :p, :x or :d could not open a file less 668 opens
           the shown one again, so its prompt names it again (r98-a2-003),
           once the keys waiting to run have run. */
        if (reopened && !notice && !notice_next && !bl_unget_n)
            first_prompt = 1, reopened = 0;
        /* Piped input not read to its end has no known length yet. */
        int input_whole = !input_open || ls != file;
        /* A filter selects rows for display, but the prompt still
           measures positions and percentages in the original input. */
        size_t prompt_start = top.line < ls->n ? BL_FILE_LINE (ls, top.line) : file->n;
        if (prompt_start >= file->n && file->n) prompt_start = file->n - 1;
        if (ls == &filtered && filtered_start_known && !top.line && !top.row && shown)
            prompt_start = 0;
        size_t prompt_end = shown ? BL_FILE_LINE (ls, view.bottom.line) + 1 : file->n;
        /* A partially filled screen reaches EOF, including hidden lines
           after the last match. A full screen ends on its last match. */
        if (ls == &filtered && at_end && used < rows) {
            if (!shown && file->n) prompt_start = file->n - 1;
            prompt_end = file->n;
        }
        size_t next_row = view.next.line < ls->n ? BL_FILE_LINE (ls, view.next.line) : file->n;
        bl_pctx pc = { .name = name, .top = prompt_start + 1, .bottom = prompt_end,
                       .lines = input_whole && (!manual[0] || end_known) ? file->n : 0,
                       bl_bytes (file, prompt_start) + top_byte,
                       bl_bytes (file, prompt_end - (shown > 0)) + bl_row_byte (ls, o, body_cols, view.bottom),
                       input_whole && (!manual[0] || end_known) ? bl_bytes (file, file->n) : 0, at_end,
                       files->index, files->count, first_prompt,
                       bl_bytes (file, next_row) + bl_row_byte (ls, o, body_cols, view.next), 0 };
        /* less counts the end position after the last logical line for %P,
           including when the last line has no delimiter. */
        if (pc.lines)
            pc.plines = pc.lines + 1;
        pc.unnumbered = o->unnumbered;
        pc.lines_known = input_whole && (!manual[0] || end_known);
        pc.page = rows > (int) hdr ? (size_t) rows - hdr : 0;
        /* %lm: the line in the middle of the screen (r77-a2-012).
           Rows above the file (-j) are not file lines. */
        bl_pos mid = top, jump = top;
        size_t past_mid = bl_rows_on (ls, o, body_cols, &mid, (size_t) rows / 2);
        size_t past_jump = bl_rows_on (ls, o, body_cols, &jump, bl_jump_off (o, rows));
        if (mid.line < ls->n && jump.line < ls->n) {
            size_t m = BL_FILE_LINE (ls, mid.line), j = BL_FILE_LINE (ls, jump.line);
            pc.middle = m + 1;
            pc.jump_line = j + 1;
            pc.bmiddle = past_mid ? pc.bytes : bl_bytes (file, m) + bl_row_byte (ls, o, body_cols, mid);
            pc.bjump = past_jump ? pc.bytes : bl_bytes (file, j) + bl_row_byte (ls, o, body_cols, jump);
        }
        /* With --header, less 668 counts the top and middle lines from
           the screen's first row, the header rows taken off the line
           below them (r99-a2-019: %lt, %dt and %dm). */
        if (hdr && pc.top > hdr) pc.top -= hdr;
        if (hdr && pc.middle > hdr) pc.middle -= hdr;
        pc.next = files->index + 1 < files->count ? files->names[files->index + 1] : NULL;
        /* The prompt -P gave for the current -m/-M setting (r77-a2-003). */
        const char *custom = o->prompt == 'M' ? o->prompt_M : o->prompt == 'm' ? o->prompt_m
                           : o->prompt_str;
        /* A prompt takes one row, never wrapped (r97-a2-004); messages
           wrap, as less 668's do. */
        char row[1024];
        row[0] = '\0';
        if (follow && o->prompt_w) {
            bl_prompt_eval (o->prompt_w, &pc, info, sizeof info);
            bl_write (tty, emphasis);
            bl_write (tty, info);
            bl_write (tty, "... (^X or interrupt to abort)");
        }
        else if (follow) bl_write (tty, emphasis), bl_write (tty, BL_WAITING_TEXT);
        else if (waiting) {}   /* said below, once it lasts */
        else if (notice) bl_write (tty, emphasis), bl_write (tty, notice);
        else if (manual[0] || custom) {
            /* man-db's prompt for less, or the one -P gave. */
            char fmt[256];
            const char *mp = bl_env ("BASHOS_MAN_PROMPT");
            if (!custom && mp && *mp && manual[0])
            {
                /* man -r PROMPT or MANLESS, with $MAN_PN as the page's
                   name and section (a4-125). */
                size_t k = 0;
                for (const char *q = mp; *q && k + 1 < sizeof fmt; )
                    if (!strncmp (q, "$MAN_PN", 7))
                    {
                        for (const char *m = manual; *m && k + 1 < sizeof fmt; m++) fmt[k++] = *m;
                        q += 7;
                    }
                    else fmt[k++] = *q++;
                fmt[k] = '\0';
            }
            else if (!custom)
                snprintf (fmt, sizeof fmt, "Manual page %s ?ltline %%lt?L/%%L.:byte %%bB?s/%%s..?e (END):"
                          "?pB %%pB\\%%.. (press h for help or q to quit)", manual);
            bl_prompt_eval (custom ? custom : fmt, &pc, row, sizeof row);
        }
        else {
            /* less 668's default prompts; with several files or tags they
               add "(file N of M)" on a file's first prompt and "- Next:"
               at its end, and keep the -m/-M fields (r97-c-001). */
            static const char *const protos[] = {
                "?n?f%f .?m(%T %i of %m) ..?e(END) ?x- Next\\: %x..%t",
                "?n?f%f .?m(%T %i of %m) ..?e(END) ?x- Next\\: %x.:?pB%pB\\%:byte %bB?s/%s...%t",
                "?f%f .?n?m(%T %i of %m) ..?ltlines %lt-%lb?L/%L. :byte %bB?s/%s. .?e(END) ?x- Next\\: %x.:?pB%pB\\%..%t",
            };
            bl_pctx mp = pc;
            if (o->tag_count > 1)
                mp.kind = "tag", mp.index = o->tag_index, mp.count = o->tag_count, mp.next = NULL;
            bl_prompt_eval (protos[o->prompt == 'M' ? 2 : o->prompt == 'm'], &mp, row, sizeof row);
        }
        if (!follow && !notice && !waiting) {
            /* Nothing to say leaves a plain ":" (r134-a5-015). */
            int prefix = ls == &filtered && cols > 2 ? 2 : 0;
            if (prefix) bl_write (tty, "& ");
            if (row[0] || bl_use_color) bl_write (tty, emphasis);
            if (!row[0]) snprintf (row, sizeof row, ":");
            bl_write_fit (tty, row, cols - prefix, o);
        }
        bl_write (tty, "\033[m");
        /* The first ordinary prompt names the file, also after +F; less
           668 shows none while pushed-back keys wait. A message is not a
           prompt: the one after it still names the file. */
        if (!follow && !notice && !bl_unget_n) first_prompt = 0;

        /* One keystroke. bl_read_key() blocks on the first byte and
         * (when it sees ESC) assembles the CSI/SS3 follow-up burst
         * with its own grace-window timeouts. Plain ASCII keys come
         * back as their byte value; specials come back as BL_KEY_*
         * constants ≥ 0x100, which we fold into the legacy ASCII
         * dispatch below so the rest of the loop is unchanged. */
        /* The shared decoder retries EINTR internally. Wait here first so a
           WINCH can trigger a redraw without requiring a keypress. A bounded
           timeout closes the race between checking the flag and entering poll. */
        /* A message waits for a key from the terminal (r98-a2-003). */
        int at_message = notice && !follow;
        if (!at_message && !bl_unget_n) fresh = 0;
        int input_error = 0, grew = 0, arrived = 0, said = 0;
        size_t had = file->n;
        if (follow && have_termios) {
            struct termios waiting = raw;
            waiting.c_cc[VINTR] = _POSIX_VDISABLE;
            tcsetattr (tty, TCSANOW, &waiting);
        }
        while (!bl_resize_seen && !bl_intr && !(at_message && !*notice) && (at_message || !bl_unget_n) && !bl_key_pending ())
        {
            struct pollfd pfd[2] = { { .fd = tty, .events = POLLIN },
                                     { .fd = waiting || follow ? bl_pending_fd : -1, .events = POLLIN } };
            int ready = bl_poll (pfd, 2, 100);
            if (waiting && !said && ready == 0)
            {
                if (!bl_quiet_left ())
                {
                    bl_write (tty, emphasis);
                    bl_write (tty, BL_WAITING_TEXT);
                    bl_write (tty, "\033[m");
                    said = 1;
                }
            }
            if (ready > 0 && pfd[0].revents) break;
            /* More piped input: the page is drawn again with it. */
            if (ready > 0 && pfd[1].revents) { arrived = 1; break; }
            if (follow && stream && ready == 0) {
                grew = bl_read_added (stream, file);
                if (grew) break;
                /* --follow-name: a different file now under the name is
                   shown in place of the one that was renamed (r94-a2-011). */
                if (o->follow_name && name && bl_renamed (name, stream)
                    && bl_reload (name, file, streamp, o->squeeze) == 0)
                {
                    stream = streamp ? *streamp : NULL;
                    if (ls == &filtered && bl_filter (&filtered, file, filter_pat, o) != 0)
                        ls = file;
                    found = SIZE_MAX;
                    grew = 1;
                    break;
                }
            }
            if (ready < 0 && errno != EINTR) { input_error = 1; break; }
        }
        if (follow && have_termios) tcsetattr (tty, TCSANOW, &raw);
        if (grew < 0) { change_file = -1; break; }
        if (arrived && follow)
        {
            if (bl_fill_wait (file, SIZE_MAX, 1, BL_FILL_GRACE) < 0) { change_file = -1; break; }
            grew = 1;
        }
        if (arrived && !grew && !bl_intr && !bl_resize_seen) continue;
        if (grew) {
            top = bl_end_top (ls, rows, o, body_cols);
            if (follow_match && last_pat[0])
                /* ESC-F: the first new line that matches the last search
                   ends F with a bell, at the bottom of the screen
                   (r77-a2-011). The line that was completed counts. */
                for (size_t i = had ? had - 1 : 0; i < file->n; i++)
                    if (bl_search_match (bl_text (file, i), last_pat, o))
                    {
                        bl_pos to = bl_place (ls, o, body_cols, i, 0, (size_t) rows - 1);
                        if (bl_pos_after (top, to)) top = to;
                        follow = follow_match = 0;
                        found = i;
                        bl_write (tty, "\a");
                        break;
                    }
            continue;
        }
        if (bl_resize_seen)
        {
            bl_write (tty, "\r\033[K");
            continue;
        }
        int c = input_error ? BL_KEY_NONE : at_message && !*notice ? BL_KEY_RET : at_message ? bl_less_tty_key (tty) : bl_less_key (tty);
        if (c != BL_KEY_ESC) bl_write (tty, o->old_bot && !bl_dumb ? position : "\r\033[K");
        if (c == BL_KEY_NONE) break;
        if (at_message)
        {
            /* As less 668's error(): RETURN, space or the interrupt only
               take the message away; another key runs as the next
               command (r98-a2-003). When something waited for the
               message (a second one, the next file :n or :p tries, or
               the file :e goes on to), that comes first and the key is
               pushed back to run after it. */
            int runs = c != BL_KEY_RET && c != '\r' && c != '\n' && c != ' ' && c != BL_KEY_INTR;
            /* After an interrupted command any key only takes the message away. */
            if (after_intr) runs = after_intr = 0;
            notice = NULL;
            if (runs && (notice_next || step_dir || pending_file >= 0)) bl_unget (c);
            if (notice_next)
            {
                notice = notice_next;
                notice_next = NULL;
                continue;
            }
            if (step_dir)
            {
                int at = step_next;
                if (at >= 0 && at < files->count && at != files->index)
                {
                    if (bl_files_open_error (files, files->names[at], info, sizeof info, o, tty))
                    {
                        /* Each file that cannot be opened is named in turn
                           and taken off the list, as in less 668. */
                        notice = info;
                        bl_files_drop (files, at);
                        step_next = step_dir == 'p' ? at - 1 : at;
                        continue;
                    }
                    step_dir = 0;
                    files->index = at;
                    change_file = 1;
                    break;
                }
                notice = step_dir == 'n' ? "No next file  (press RETURN)"
                                         : "No previous file  (press RETURN)";
                step_dir = 0;
                continue;
            }
            if (pending_file >= 0)
            {
                files->index = pending_file;
                change_file = 1;
                break;
            }
            if (!runs) continue;
        }
        if (!follow && c != BL_KEY_INTR && !(c = bl_bound_key (tty, c))) continue;

        /* An interrupt or ^X ends a wait for more piped input, and so
           the input, as in less 668. */
        if (waiting && (c == BL_KEY_INTR || c == o->intr))
        {
            squish = 0;
            if (bl_pending_stop (file) < 0) { change_file = -1; break; }
            continue;
        }
        if (c == BL_KEY_INTR) { follow = 0; notice = NULL; continue; }
        if (file->cache && file->cache->more && c != 'q' && c != 'Q') {
            if (bl_index_file (stream, file, SIZE_MAX) < 0) { change_file = -1; break; }
            pc.lines = file->n;
            pc.plines = file->n + 1;
            pc.bytes = file->cache->bytes;
        }
        if (follow) {
            /* The interrupt key arrives as a byte while F waits. */
            if (c == (have_termios ? raw.c_cc[VINTR] : 3)) bl_intr_hits++;
            if (c == (have_termios ? raw.c_cc[VINTR] : 3) || c == o->intr || c == 'q')
            {
                follow = 0;
                if (top.lead) top.lead--;
            }
            continue;
        }
        notice = NULL;
        /* The line -w marks is plain again after any command but these. */
        if (!((c >= '0' && c <= '9') || c == '-' || c == '_' || c == 'm' || c == 's')) attn.line = SIZE_MAX;
        size_t count = 0;
        int numbered = 0, force = 0, cross = 0;
        int brac_open = 0, brac_close = 0, brac_fwd = 0;   /* ESC-^F, ESC-^B */
        int typed_esc = c == BL_KEY_ESC;
        int read_end = 0;   /* ESC-G: the end of what was read so far */
        /* The number is shown after ":" as it is typed, and can be
           corrected there, as in less 668. */
        char digits[24] = "";
        size_t ndigits = 0;
        while ((c >= '0' && c <= '9') || (ndigits && c == BL_KEY_BS))
        {
            if (c < '0' || c > '9') digits[--ndigits] = '\0';
            else if (ndigits + 1 < sizeof digits) digits[ndigits++] = (char) c, digits[ndigits] = '\0';
            bl_write (tty, "\r\033[K:");
            bl_write (tty, digits);
            if (!ndigits && (c < '0' || c > '9')) break;
            c = bl_less_key (tty);
            if (c != BL_KEY_NONE && c != BL_KEY_INTR && c != BL_KEY_BS) c = bl_bound_key (tty, c);
        }
        if (digits[0])
        {
            count = strtoull (digits, NULL, 10);
            /* 0 is no number, except for a percentage. */
            numbered = count > 0 || c == '%' || c == 'p';
            if (c != BL_KEY_ESC) bl_write (tty, "\r\033[K");
        }
        else if (c == BL_KEY_BS) continue;

        if (c == BL_KEY_ESC || c == BL_KEY_LEFT || c == BL_KEY_RIGHT || c == 'R') squish = 0;
        switch (c)
        {
        case BL_KEY_RET: c = 'j'; break;
        case BL_KEY_UP:    c = 'k'; break;
        case BL_KEY_DOWN:  c = 'j'; break;
        case BL_KEY_HOME:  c = 'g'; break;
        case BL_KEY_END:   c = 'G'; break;
        case BL_KEY_PGUP:  c = 'b'; break;
        case BL_KEY_PGDN:  c = ' '; break;
        case BL_KEY_MOUSE:
        {
            /* --mouse: the wheel scrolls --wheel-lines lines (one by
               default), down forward and up back, the other way with
               --MOUSE; clicks, and the wheel with shift, meta or control,
               do nothing here, as in less 668 (r93-a2-016). */
            int button, release;
            bl_key_mouse_event (&button, NULL, NULL, &release);
            if (release || (button != 64 && button != 65)) continue;
            c = (button == 65) == (o->mouse == 1) ? 'j' : 'k';
            count = o->wheel_lines > 0 ? (size_t) o->wheel_lines : 1;
            numbered = 1;
            break;
        }
        case BL_KEY_ESC:
            /* ESC-) and ESC-( scroll sideways, ESC-v pages back. ESC is a
               prefix: typed alone it waits for the next key, and a second
               ESC cancels it, as in less 668. */
            c = bl_less_key (tty);
            bl_write (tty, "\r\033[K");
            if (c == BL_KEY_NONE) { c = 'q'; break; }
            if (c == ')') c = BL_KEY_RIGHT;
            else if (c == '(') c = BL_KEY_LEFT;
            else if (c == 'v') { c = 'b'; break; }
            /* ESC-< and ESC-> are g and G; they also arrive in one read
               from an Alt/Meta key (r78-a2-014). */
            else if (c == '<') { c = 'g'; break; }
            else if (c == '>') { c = 'G'; break; }
            /* ESC-G: G at the last line read so far. */
            else if (c == 'G') { read_end = 1; break; }
            /* ESC-{ goes back to the first column; ESC-} scrolls so the end
               of the longest line of a screenful is at the right edge. */
            else if (c == '{')
            {
                bl_shift = 0;
                if (top_column) top.row = 0;
                top_column = 0;
                continue;
            }
            else if (c == '}')
            {
                /* Without -S too: the shifted lines are then chopped. */
                int body = cols > (o->status_col ? o->status_col_width + 1 : 1)
                           ? cols - (o->status_col ? o->status_col_width : 0) : cols;
                int room = body - bl_number_cols (o, 0), widest = 0;
                bl_less_opts whole = *o;
                whole.chop = whole.numbers = whole.header = whole.header_cols = 0;
                bl_measuring = 1;
                for (size_t i = top.line; i < top.line + (size_t) rows && i < ls->n; i++)
                {
                    int width = bl_render_line (bl_text (ls, i), ls->len[i], &whole, i, BL_FILE_LINE (ls, i), body);
                    if (width > widest) widest = width;
                }
                bl_measuring = 0;
                bl_shift = room > 0 && widest > room ? widest - room : 0;
                if (top_column) top.row = 0;
                top_column = 0;
                continue;
            }
            /* ESC-F follows like F until a line matches the last search. */
            else if (c == 'F') { follow_match = 1; c = 'F'; break; }
            /* ESC-SPACE is a forward window that may go past the end. */
            else if (c == ' ') { force = 1; break; }
            else if (c == 'u' || c == 'U')
            {
                /* With nothing highlighted less 668 says this. */
                size_t lit = 0;
                if (!last_pat[0] || (filter_search && ls == &filtered) || o->hilite == 'G' || !bl_find (ls, last_pat, 0, 0, &lit, o))
                    notice = "No previous regular expression  (press RETURN)";
                else
                    hl_off = !hl_off;
                continue;
            }
            /* ESC-n and ESC-N are n and N that go on into the next or
               previous files, as if the search had * (r93-a2-007). */
            else if (c == 'n' || c == 'N') { cross = 1; break; }
            /* ESC-^F A B finds B matching an A in the top line, like {;
               ESC-^B A B finds A matching a B in the bottom line, like }
               (r93-a2-012). */
            else if (c == 6 || c == 2)
            {
                int a = bl_less_key (tty), b = a > 0 && a < 0x100 ? bl_less_key (tty) : -1;
                if (a <= 0 || a >= 0x100 || b <= 0 || b >= 0x100) continue;
                brac_fwd = c == 6;
                brac_open = brac_fwd ? a : b;
                brac_close = brac_fwd ? b : a;
                c = brac_fwd ? '{' : '}';
                break;
            }
            /* ESC-m LETTER clears that mark, also in the history file. */
            else if (c == 'm')
            {
                int mark = bl_less_key (tty) - 'a';
                if (mark >= 0 && mark < 26)
                {
                    marks[mark] = (bl_spot) { SIZE_MAX, 0 };
                    if (real && bl_pmark[mark].file && !strcmp (bl_pmark[mark].file, real))
                    {
                        free (bl_pmark[mark].file);
                        bl_pmark[mark].file = NULL;
                        if (o->save_marks) bl_marks_dirty = 1;
                    }
                }
                continue;
            }
            else continue;
            /* FALLTHROUGH */
        case BL_KEY_LEFT:
        case BL_KEY_RIGHT:
        {
            int step = numbered && count ? (count > INT_MAX ? INT_MAX : (int) count)
                     : o->shift_step > 0 ? o->shift_step
                     : o->shift_frac > 0 && cols * o->shift_frac >= 1 ? (int) (cols * o->shift_frac) : (cols / 2 > 0 ? cols / 2 : 1);
            if (c == BL_KEY_RIGHT) bl_shift = step > INT_MAX - bl_shift ? INT_MAX : bl_shift + step;
            else
            {
                /* Folded lines are chopped at the column they were at. */
                bl_shift = top_column ? top_column : bl_shift > step ? bl_shift - step : 0;
                if (top_column) top.row = 0;
                top_column = 0;
            }
            continue;
        }
        case BL_KEY_INS:
        case BL_KEY_DEL:
            continue;  /* ignore */
        default: break; /* plain ASCII byte — fall through */
        }

        if (c == 'q' || c == 'Q') break;
        /* R reads the file again, so what was added since it was opened
           is shown (r94-a2-010). */
        if (c == 'R')
        {
            if (name && bl_reload (name, file, streamp, o->squeeze) == 0)
            {
                stream = streamp ? *streamp : NULL;
                if (ls == &filtered && bl_filter (&filtered, file, filter_pat, o) != 0)
                    ls = file;
                if (top.line >= ls->n) top = bl_end_top (ls, rows, o, body_cols);
                if (found != SIZE_MAX && found >= ls->n) found = SIZE_MAX;
            }
            continue;
        }
        /* t and T go to the next and previous match of the tag; they
           share :t's way to its file (r92-a2-005). */
        int tag_step = 0;
        if (c == 't' || c == 'T')
        {
            tag_step = numbered && count ? (count < INT_MAX / 2 ? (int) count : INT_MAX / 2) : 1;
            if (c == 'T') tag_step = -tag_step;
            c = ':';
        }
        /* E and ^X^V are :e (r93-a2-018); ^X^X is ' (r94-a2-005). */
        int examine = 0;
        if (c == 0x18)
        {
            int k = bl_less_key (tty);
            if (k == 0x18) c = '\'';
            else if (k != 0x16) continue;
        }
        if (c == 'E' || c == 0x18)
        {
            examine = 1;
            c = ':';
        }
        /* ^G is = (r94-a2-006). */
        if (c == 0x07) c = '=';
        /* Consecutive messages use the screen as left by the last
           message, including any rows it wrapped onto. */
        if (at_message && c == '=') keep_page = 1;
        /* J is j that goes on past the end of the input; K and Y are k
           (r92-a2-001). */
        if (c == 'J') force = 1;
        if (c == 'K' || c == 'Y') c = 'k';
        /* Asked for, a manual's length is told before its end. */
        if (manual[0] && input_whole && (c == '=' || c == ':'))
        {
            pc.lines_known = 1;
            pc.lines = file->n;
            pc.plines = file->n + 1;
            pc.bytes = bl_bytes (file, file->n);
        }
        /* Piped input still being read: what this command moves over,
           and all of it for the commands that need the end (G, %,
           brackets); a line number reads only as far as that line
           (N G); :, /, ?, &, s, n and N read it once they have their
           argument. An interrupt or ^X while reading ends the input
           where it is, and the command goes on with what was read, as
           in less 668; another key typed while less waits for more is
           run instead (r99-a2-018). */
        if (bl_pending_fd >= 0 && ls == file)
        {
            int all = !read_end && ((c > 0 && c < 128 && strchr ("G>%p{}()[]", c)
                                     && !(numbered && (c == 'G' || c == '>'))) || c == 0x0f);
            int rc = 0;
            if (read_end) rc = bl_fill_from (file, SIZE_MAX, 0);
            else if (all)
            {
                if (c == '%' || c == 'p')
                {
                    bl_write (tty, emphasis);
                    bl_write (tty, "Determining length of file... (interrupt to abort)");
                    bl_write (tty, "\033[m");
                }
                rc = bl_fill_all (file, &input_open);
            }
            else if (numbered && (c == 'g' || c == '<' || c == 'G' || c == '>'))
            {
                rc = bl_fill (file, count);
                /* A failed seek can discover the end without moving. */
                if (bl_pending_fd < 0) input_open = 0;
            }
            if (rc < 0) { change_file = -1; break; }
            int given_up = bl_intr != 0;
            if (bl_intr)
            {
                bl_intr = 0;
                bl_intr_hits++;
            }
            if (bl_pending_cut)
            {
                bl_pending_cut = 0, input_open = 0;
                after_intr = given_up && !all && numbered && count > file->n;
                /* The wait for more was all there was to G. */
                if (all && (c == 'G' || c == '>') && view.next.line >= file->n) { squish = 0; continue; }
            }
            else if (given_up)
            {
                after_intr = 1;
                if (c == 'G' || c == '>') notice = "Cannot seek to end of file  (press RETURN)";
                if (c == '%' || c == 'p') notice = "Don't know length of file  (press RETURN)";
                if (!all && numbered)
                {
                    snprintf (info, sizeof info, "Cannot seek to line number %zu  (press RETURN)", count);
                    notice = info;
                }
                continue;
            }
            /* A key typed while G waited: G goes to the last line read. */
            if (bl_pending_keyed && all && c != 'G' && c != '>') continue;
        }
        int forward = (c > 0 && c < 128 && strchr (" fjzedJ", c)) || c == 6 || c == 5 || c == 14 || c == 4 || c == 22;
        int scroll = forward || c == 'b' || c == 'w' || c == 2 || c == 'k' || c == 'u' || c == 21
                     || c == 'y' || c == 25 || c == 16;
        if ((!forward && c != 's' && c != '-' && c != '_') || c == 'J' || !ls->n) squish = 0;

        if ((fresh || blank) && scroll) continue;
        fresh = 0;
        if (forward && at_end && o->eof_quit == 1 && ++ends_seen >= 1) break;
        size_t last = ls->n ? ls->n - 1 : 0, page = (size_t) body_room;
        if (scroll) {
            scrolled = 1;
            size_t step = 1;
            /* The scrolling window (-z N): N lines, or the terminal height
               less N (header lines not counted) when N is negative; a
               screenful when unset. N z and N w set it from then on. */
            long wsize = window > 0 ? window
                       : window < 0 ? (long) rows + 1 + window - (long) hdr : 0;
            if (numbered && count && count <= INT_MAX && (c == 'z' || c == 'w')) window = wsize = (long) count;
            int windowed = c == ' ' || c == 'f' || c == 6 || c == 22 || c == 'z'
                        || c == 'b' || c == 'w' || c == 2;
            if (windowed) step = page;
            /* A negative N larger than the screen moves nothing, as in 668. */
            if (windowed && window) step = wsize > 0 ? (size_t) wsize : 0;
            if (c == 'd' || c == 4 || c == 'u' || c == 21) {
                if (numbered && count && count <= INT_MAX) half = (int)count;
                step = half;
            }
            if (numbered) step = count;
            if (forward && bl_pending_fd >= 0 && ls == file)
            {
                /* Scrolling needs the new bottom row. A move past EOF
                   stops at the last full screen, unlike a numbered g. */
                size_t distance = step > SIZE_MAX - (page - 1) ? SIZE_MAX : step + page - 1;
                bl_pos to = top;
                size_t missing;
                int rc = 0;
                while ((missing = bl_rows_on (ls, o, body_cols, &to, distance)) > 0
                       && bl_pending_fd >= 0 && !bl_pending_keyed && !bl_intr && rc >= 0)
                {
                    size_t want = missing < SIZE_MAX - ls->n ? ls->n + missing : SIZE_MAX;
                    /* Bound the nonblocking pass so a fast endless pipe
                       cannot keep us from polling the keyboard. */
                    size_t batch = want - ls->n > 4096 ? ls->n + 4096 : want;
                    rc = bl_fill_wait (file, batch, 1, BL_FILL_NOW);
                    if (rc < 0 || bl_intr) break;
                    to = top;
                    if (bl_pending_fd >= 0 && ls->n < want
                        && bl_rows_on (ls, o, body_cols, &to, distance))
                    {
                        /* Show the rows already available while waiting
                           for a long scroll to finish. */
                        bl_pos end = bl_end_top (ls, body_room, o, body_cols);
                        if (ls->n < batch && bl_pos_after (end, top) && !bl_dumb)
                        {
                            bl_view part = bl_view_from (ls, o, body_cols, end, body_room);
                            bl_write (tty, "\033[H\033[J");
                            bl_paint_page (ls, o, body_cols, hstart, hdr, end, &part, rows, &pm);
                            fflush (stdout);
                            whole_page = 0;
                        }
                        rc = bl_fill (file, want);
                    }
                    to = top;
                }
                if (rc < 0) { change_file = -1; break; }
                if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
                if (bl_intr) { bl_intr = 0; bl_intr_hits++; }
                if (missing && bl_pending_fd < 0) input_open = 0;
            }
            attn = (bl_pos) { SIZE_MAX, 0, 0 };
            /* -w shows the first row not seen before in standout after a
               screen forward, -W after any move of more than one row
               (r134-a5-013). */
            if (forward && (!at_end || force) && view.next.line < ls->n
                && ((o->attn && windowed && !typed_esc) || (o->attn == 2 && step > 1)))
                attn = view.next;
            if (!forward)
            {
                if (!top.lead) bl_rows_back (ls, o, body_cols, &top, step);
            }
            else if (force)
                bl_rows_on (ls, o, body_cols, &top, step);
            else if (at_end)
            {
                /* Only the rows above the start of the input go, once. */
                if (view.used >= body_room)
                    top.lead = top.lead > step ? top.lead - step : 0;
            }
            else {
                /* As in less 668, moving forward stops at the last full
                   page and does nothing once the end is on the screen;
                   only -c repaints a whole window past it (r76-a2-004).
                   Backing up does not add tilde rows; a forward move
                   spends the ones -j already drew. */
                bl_pos end = bl_end_top (ls, (int) page, o, body_cols), before = top;
                bl_rows_on (ls, o, body_cols, &top, step);
                if ((!o->clear_screen || step < (size_t) rows) && bl_pos_after (top, end))
                    top = bl_pos_after (end, before) ? end : before;
            }
        }
        else if (c == 'g' || c == '<' || c == 'G' || c == '>') {
            bl_pos was = top;
            attn = (bl_pos) { SIZE_MAX, 0, 0 };
            int bottom = c == 'G' || c == '>';
            if ((numbered && count) || !bottom)
            {
                /* Line N goes on the target line (-j), as in less 668 (r93-a2-008). */
                size_t end_line = file->n && bl_text (file, file->n - 1)[file->len[file->n - 1] - 1] == '\n';
                if (numbered && count > file->n + end_line)
                {
                    if (at_message) keep_page = 1;
                    snprintf (info, sizeof info, "Cannot seek to line number %zu  (press RETURN)", count);
                    notice = info;
                    continue;
                }
                size_t line = !numbered || !count ? 0 : count - 1;
                /* Jumping to the position just past EOF normally shows
                   an empty page. From a full page ending there, less
                   scrolls the last line to the top instead. */
                if (line == file->n && line && ls == file && view.used == body_room
                    && view.next.line == line)
                    line--;
                size_t hit = line >= file->n ? ls->n : bl_view_target (ls, line, top.line, shown);
                top = bl_place (ls, o, body_cols, hit, 0, numbered && count ? bl_jump_off (o, rows) : 0);
                if (bl_far (ls, o, body_cols, body_room, was, top)) prev = was;
                if (o->attn) attn = (bl_pos) { hit, 0, 0 };
            }
            else
            {
                prev = was;
                top = bl_end_top (ls, body_room, o, body_cols);
                /* Scanning back past a filtered view's first match reaches
                   byte zero, including any hidden prefix. */
                if (ls == &filtered && top.lead) filtered_start_known = 1;
            }
        }
        else if (c == '%' || c == 'p') {
            size_t total = bl_bytes (file, file->n);
            size_t target = (size_t)((long double)total * (count > 100 ? 100 : count) / 100);
            size_t pos = 0, hit;
            bl_pos was = top;
            for (hit = 0; hit + 1 < file->n && pos + file->len[hit] <= target; ++hit) pos += file->len[hit];
            hit = bl_view_target (ls, hit, top.line, shown);
            /* The line at that position goes on the target line (r93-a2-008). */
            top = bl_place (ls, o, body_cols, hit, 0, bl_jump_off (o, rows));
            if (bl_far (ls, o, body_cols, body_room, was, top)) prev = was;
            attn = (bl_pos) { o->attn ? hit : SIZE_MAX, 0, 0 };
        }
        else if (c == 'm' || c == 'M' || c == '\'') {
            bl_write (tty, c == '\'' ? "goto mark: " : "set mark: ");
            int key = bl_less_key (tty), mark = key - 'a';
            if (c == '\'' && key == '\'') {
                /* '' swaps with the last position, so it toggles. */
                bl_pos back = prev;
                if (back.line >= ls->n) back = (bl_pos) { last, 0, 0 };
                prev = top;
                top = back;
            }
            else if (c == '\'' && (key == '^' || key == '$')) {
                /* '^ and '$ go to the start and the end of the file, as
                   in less 668 (r94-a2-004). */
                prev = top;
                top = (bl_pos) { 0 };
                if (key == '$') top = bl_end_top (ls, body_room, o, body_cols);
            }
            else if (mark >= 0 && mark < 26) {
                /* M marks the bottom line, and going to its mark puts that
                   line at the bottom again, as in less 668 (r93-a2-013). */
                if (c == 'M')
                    marks[mark] = (bl_spot) { view.bottom.line, bl_row_byte (ls, o, body_cols, view.bottom) },
                    mark_row[mark] = view.used ? (size_t) view.used - 1 : 0;
                else if (c == 'm') marks[mark] = (bl_spot) { top.line, top_byte }, mark_row[mark] = top.lead;
                else if (marks[mark].line == SIZE_MAX)
                    notice = "Mark not set  (press RETURN)";
                else if (marks[mark].line <= last)
                {
                    size_t row = bl_byte_row (ls, marks[mark].line, o, body_cols, marks[mark].byte);
                    bl_pos was = top;
                    top = bl_place (ls, o, body_cols, marks[mark].line, row, mark_row[mark]);
                    if (bl_far (ls, o, body_cols, body_room, was, top)) prev = was;
                }
                /* The file and offset, kept for the history file. */
                char *copy = c != '\'' && real && ls == file ? strdup (real) : NULL;
                if (copy)
                {
                    free (bl_pmark[mark].file);
                    bl_pmark[mark].file = copy;
                    bl_pmark[mark].pos = bl_bytes (ls, marks[mark].line) + marks[mark].byte;
                    if (o->save_marks) bl_marks_dirty = 1;
                }
            }
        }
        else if (c > 0 && c < 128 && strchr ("{}()[]", c)) {
            /* { ( [ go to the bracket that matches one in the top line and
               put it on the bottom line; } ) ] the other way (r93-a2-012). */
            static const char pairs[] = "{}()[]";
            if (!brac_open)
            {
                int k = (int) (strchr (pairs, c) - pairs);
                brac_fwd = k % 2 == 0;
                brac_open = pairs[k];
                brac_close = pairs[k ^ 1];
            }
            const char *err = NULL;
            size_t hit = SIZE_MAX;
            if (!shown || top.line >= ls->n)
                err = brac_fwd ? "Nothing in top line" : "Nothing in bottom line";
            else
                hit = bl_match_bracket (ls, brac_fwd ? top.line : view.bottom.line, brac_open, brac_close,
                                        brac_fwd, numbered ? count : 1, &err);
            if (hit == SIZE_MAX)
            {
                snprintf (info, sizeof info, "%s  (press RETURN)", err);
                notice = info;
            }
            else top = bl_place (ls, o, body_cols, hit, 0, brac_fwd ? page - 1 : 0);
        }
        else if (c == '=' && o->prompt_eq) {
            /* -P= gave the message (r77-a2-003). */
            char eq[sizeof info - 20];
            bl_prompt_eval (o->prompt_eq, &pc, eq, sizeof eq);
            snprintf (info, sizeof info, "%s  (press RETURN)", eq);
            notice = info;
        }
        else if (c == '=')
            notice = bl_file_info (info, sizeof info, &pc, manual[0] ? NULL : name, o);
        else if (c == 0x0f) {
            /* OSC 8 hyperlinks, as in less 668 (r93-a2-014): ^O^N (^On)
               and ^O^P (^Op) select the N-th next and previous link, from
               the selected one or else from the screen's first or last
               line, and show its line where -j puts a found line; ^O^L
               (^Ol) shows the selected link's line again; ^O^O opens it. */
            int k = bl_less_key (tty);
            size_t tl = bl_jump_off (o, rows);
            if (k == 0x0e || k == 'n' || k == 0x10 || k == 'p')
            {
                int back = k == 0x10 || k == 'p';
                size_t from = osc_line < ls->n ? osc_line : back ? view.bottom.line : top.line;
                int ord = osc_line < ls->n ? osc_ord : back ? INT_MAX : -1;
                size_t at;
                int at_ord;
                if (!bl_osc8_find (ls, from, ord, back, numbered && count ? count : 1, &at, &at_ord))
                {
                    notice = "OSC 8 link not found  (press RETURN)";
                    continue;
                }
                osc_line = at;
                osc_ord = at_ord;
                prev = top;
                top = bl_place (ls, o, body_cols, at, 0, tl);
                const char *uri;
                size_t ulen;
                bl_osc8_link (bl_text (ls, at), ls->len[at], at_ord, &uri, &ulen, NULL, NULL);
                snprintf (info, sizeof info, "Link: %.*s  (press RETURN)",
                          (int) (ulen < 400 ? ulen : 400), uri);
                notice = info;
                continue;
            }
            if (k != 0x0c && k != 'l' && k != 0x0f) continue;
            if (osc_line >= ls->n)
            {
                notice = "No OSC8 link selected  (press RETURN)";
                continue;
            }
            if (k != 0x0f)
            {
                top = bl_place (ls, o, body_cols, osc_line, 0, tl);
                continue;
            }
            const char *u;
            size_t ulen;
            char uri[1024];
            bl_osc8_link (bl_text (ls, osc_line), ls->len[osc_line], osc_ord, &u, &ulen, NULL, NULL);
            snprintf (uri, sizeof uri, "%.*s", (int) (ulen < sizeof uri ? ulen : sizeof uri - 1), u);
            if (uri[0] == '#')
            {
                /* "#ID" is the link with that id in this file. */
                size_t idlen = strlen (uri + 1);
                int done = 0;
                for (size_t i = 0; i < ls->n && !done; i++)
                {
                    int n = bl_osc8_link (bl_text (ls, i), ls->len[i], -1, NULL, NULL, NULL, NULL);
                    for (int j = 0; j < n && !done; j++)
                    {
                        const char *pa, *x;
                        size_t plen, xlen;
                        bl_osc8_link (bl_text (ls, i), ls->len[i], j, &x, &xlen, &pa, &plen);
                        for (size_t q = 0; q + 3 + idlen <= plen; q++)
                            if ((q == 0 || pa[q - 1] == ':') && !memcmp (pa + q, "id=", 3)
                                && !memcmp (pa + q + 3, uri + 1, idlen)
                                && (q + 3 + idlen == plen || pa[q + 3 + idlen] == ':'))
                            {
                                osc_line = i;
                                osc_ord = j;
                                prev = top;
                                top = bl_place (ls, o, body_cols, i, 0, tl);
                                done = 1;
                                break;
                            }
                    }
                }
                if (!done) notice = "OSC 8 link not found  (press RETURN)";
                continue;
            }
            if (bl_env ("LESSSECURE")) continue;
            if (strpbrk (uri, "'\""))
            {
                notice = "Cannot open link containing dangerous characters  (press RETURN)";
                continue;
            }
            /* The handler: LESS_OSC8_scheme, else LESS_OSC8_ANY, else
               less's own for file: and man: links ("-" for none). */
            char scheme[64], var[80], opener[4096] = "";
            size_t sl = strcspn (uri, ":");
            snprintf (scheme, sizeof scheme, "%.*s", uri[sl] ? (int) (sl < 63 ? sl : 63) : 0, uri);
            snprintf (var, sizeof var, "LESS_OSC8_%s", scheme);
            const char *hv = bl_env (var);
            char *handler = hv && *hv ? strdup (hv) : NULL;
            int own = !hv;
            if (handler && !strcmp (handler, "-")) { free (handler); handler = NULL; own = 0; }
            if (!handler)
            {
                hv = bl_env ("LESS_OSC8_ANY");
                handler = hv && *hv ? strdup (hv) : NULL;
            }
            if (!handler && own && !strcmp (scheme, "file"))
            {
                /* file://HOST/PATH on this host is shown here. */
                const char *path = uri + 5;
                if (!strncmp (path, "//", 2))
                {
                    const char *host = path + 2, *slash = strchr (host, '/');
                    size_t hl = slash ? (size_t) (slash - host) : strlen (host);
                    char here[256] = "";
                    gethostname (here, sizeof here - 1);
                    if (hl && !(hl == 9 && !strncmp (host, "localhost", 9))
                        && !(strlen (here) == hl && !strncmp (host, here, hl)))
                    {
                        snprintf (info, sizeof info, "Cannot open remote file on %.*s  (press RETURN)",
                                  (int) (hl < 200 ? hl : 200), host);
                        notice = info;
                        continue;
                    }
                    path = slash ? slash : "/";
                }
                size_t o2 = 0;
                o2 += (size_t) snprintf (opener, sizeof opener, ":e ");
                for (; *path && o2 + 1 < sizeof opener; path++)
                {
                    unsigned hex;
                    if (path[0] == '%' && isxdigit ((unsigned char) path[1])
                        && isxdigit ((unsigned char) path[2]) && sscanf (path + 1, "%2x", &hex) == 1)
                    {
                        opener[o2++] = (char) hex;
                        path += 2;
                    }
                    else opener[o2++] = *path;
                }
                opener[o2] = '\0';
            }
            else if (!handler && own && !strcmp (scheme, "man"))
            {
                /* man:NAME or man:NAME(SECTION) is shown by man. */
                const char *page = uri + 4, *paren = strchr (page, '(');
                size_t pl = paren ? (size_t) (paren - page) : strlen (page);
                if (paren && paren[1] && paren[strlen (paren) - 1] == ')')
                    snprintf (opener, sizeof opener, "man '%.*s' '%.*s'",
                              (int) (strlen (paren) - 2), paren + 1, (int) pl, page);
                else
                    snprintf (opener, sizeof opener, "man '%s'", page);
            }
            else if (!handler)
            {
                snprintf (info, sizeof info, "No handler for \"%s\" link type  (press RETURN)", scheme);
                notice = info;
                continue;
            }
            else
            {
                /* The handler, expanded as a prompt (%o is the URI),
                   writes the command that opens the link. */
                char cmd[4096];
                pc.osc8 = uri;
                bl_prompt_eval (handler, &pc, cmd, sizeof cmd);
                pc.osc8 = NULL;
                if (have_termios) tcsetattr (tty, TCSANOW, &old);
                fflush (stdout);
                FILE *hp = popen (cmd, "r");
                size_t got = hp ? fread (opener, 1, sizeof opener - 1, hp) : 0;
                if (hp) pclose (hp);
                bl_intr = 0;
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                opener[got] = '\0';
                opener[strcspn (opener, "\n")] = '\0';
            }
            free (handler);
            if (!opener[0]) continue;
            if (opener[0] == ':' && opener[1] == 'e' && (opener[2] == ' ' || opener[2] == '\t'))
            {
                /* ":e FILE" is shown here, as :e shows it. */
                const char *path = opener + 3 + strspn (opener + 3, " \t");
                int at = bl_files_find (files, path);
                if (at < 0)
                {
                    if (bl_examine_error (path, o->force, info, sizeof info)) { notice = info; continue; }
                    at = bl_files_insert (files, files->count ? files->index + 1 : 0, path);
                    if (at < 0) continue;
                }
                o->tag_count = 0;
                files->index = at;
                change_file = 1;
                break;
            }
            /* Run like !: the command line, its output, then a message. */
            bl_write (tty, "!");
            bl_write (tty, opener);
            bl_write (tty, "\r\n");
            if (enter && leave) bl_write (tty, leave);
            bl_run_command (tty, have_termios ? &old : NULL, &raw, opener, NULL);
            fflush (stdout);
            bl_write (tty, emphasis);
            bl_write (tty, "link done  (press RETURN)\033[m");
            bl_after_message (bl_less_tty_key (tty));
            bl_write (tty, "\r\n");
            if (enter && leave) bl_write (tty, enter);
        }
        else if (c == '&') {
            char pattern[sizeof filter_pat];
            if (bl_prompt_line (tty, "&/", pattern, sizeof pattern) == 0) {
                bl_hist_add (pattern, o->no_histdups);
                if (bl_pending_fd >= 0 && *pattern)
                {
                    if (bl_fill_all (file, &input_open) < 0) { change_file = -1; break; }
                    int given_up = bl_intr && bl_pending_fd >= 0;
                    bl_pending_cut = 0;
                    bl_intr = 0;
                    if (given_up) continue;
                }
                /* The view stays where it was, as in less 668: the line at
                   the top, or with a new filter the first line from there
                   that it keeps (r98-a2-004). */
                int past = top.line >= ls->n;   /* nothing but the end is shown */
                size_t at = past ? file->n : BL_FILE_LINE (ls, top.line);
                filtered_start_known = 0;
                if (!*pattern) ls = file;
                else if (bl_filter (&filtered, file, pattern, o) == 0) {
                    ls = &filtered;
                    memcpy (filter_pat, pattern, sizeof filter_pat);
                    /* With no search yet, n looks for the filter's text. */
                    if (!last_pat[0])
                    {
                        snprintf (last_pat, sizeof last_pat, "%s", pattern + (*pattern == '!'));
                        filter_search = hl_off = 1;
                    }
                }
                size_t row = top.row;
                top = (bl_pos) { 0 };
                while (top.line < ls->n && BL_FILE_LINE (ls, top.line) < at) top.line++;
                if (top.line >= ls->n) top = past && !*pattern ? (bl_pos) { ls->n, 0, 0 } : bl_end_top (ls, rows, o, body_cols);
                else if (BL_FILE_LINE (ls, top.line) == at) top.row = row;
                prev = top;
                osc_line = SIZE_MAX;
                for (int m = 0; m < 26; ++m) marks[m] = (bl_spot) { SIZE_MAX, 0 };
            }
        }
        else if (c == 'F' && (stream || !name)) {
            ls = file;
            if (bl_pending_fd >= 0 && bl_fill_wait (file, SIZE_MAX, 1, BL_FILL_GRACE) < 0)
                { change_file = -1; break; }
            top = bl_end_top (ls, rows, o, body_cols);
            follow = 1;
        }
        else if (c == '+') {
            /* +CMD is run each time a file is examined from now on, as in
               less 668 (r93-a2-019). */
            char cmd[sizeof o->every_cmd - 1];
            if (bl_prompt_line (tty, "+", cmd, sizeof cmd) == 0)
                snprintf (o->every_cmd, sizeof o->every_cmd, "+%s", cmd);
            if (have_termios) tcsetattr (tty, TCSANOW, &raw);
        }
        else if (c == 'Z') {
            /* ZZ leaves, as in vi (a4-102). */
            bl_write (tty, " Z");
            if (bl_less_key (tty) == 'Z') break;
        }
        else if (c == ':') {
            if (!tag_step && !examine) bl_write (tty, " :");
            int sub = tag_step ? 't' : examine ? 'e' : bl_less_key (tty);
            int next = files->index;
            if (sub == 'q' || sub == 'Q') break;
            if (sub == 'f') {
                notice = bl_file_info (info, sizeof info, &pc, manual[0] ? NULL : name, o);
                continue;
            }
            if (sub == 't') {
                /* :t TAG: the file and line the tags file gives for TAG. */
                char tag[256];
                char *tfile = NULL;
                const char *t = tag;
                int want = 0;
                if (tag_step)
                {
                    long to = (long) o->tag_index + tag_step;
                    if (!o->tag || to < 0 || to >= o->tag_count)
                    {
                        notice = tag_step > 0 ? "No next tag  (press RETURN)"
                                              : "No previous tag  (press RETURN)";
                        continue;
                    }
                    want = (int) to;
                    snprintf (tag, sizeof tag, "%s", o->tag);
                }
                else
                {
                    if (bl_prompt_line (tty, "tag: ", tag, sizeof tag) != 0) continue;
                    if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                    t = tag + strspn (tag, " ");
                    if (!*t) continue;
                }
                const char *err = bl_tag_locate (o, t, want, &tfile);
                if (err)
                {
                    snprintf (info, sizeof info, "%s  (press RETURN)", err);
                    notice = info;
                    continue;
                }
                o->tag_index = want;
                if (!tag_step)
                {
                    char *keep = strdup (t);
                    if (keep) { free (o->tag); o->tag = keep; }
                }
                struct stat a, b;
                if (name && stat (name, &a) == 0 && stat (tfile, &b) == 0
                    && a.st_dev == b.st_dev && a.st_ino == b.st_ino)
                {
                    size_t hit = bl_tag_line (ls, o), tl = bl_jump_off (o, rows);
                    if (hit != SIZE_MAX)
                        prev = top, top = bl_place (ls, o, body_cols, hit, 0, tl),
                        found = SIZE_MAX, first_prompt = 1;
                    else notice = "Tag not found  (press RETURN)";
                    free (o->tag_pat);
                    o->tag_pat = NULL;
                    o->tag_line = 0;
                    free (tfile);
                    continue;
                }
                /* Another file joins the list at its end, unless it is
                   there already, and the tag's line is found when it shows. */
                int have = bl_files_find (files, tfile);
                if (have >= 0)
                {
                    free (tfile);
                    files->index = have;
                    change_file = 1;
                    break;
                }
                char **names = realloc (files->names, (files->count + 1UL) * sizeof *names);
                if (!names) { free (tfile); continue; }
                files->names = names;
                next = files->count++;
                names[next] = tfile;
                files->index = next;
                change_file = 1;
                break;
            }
            if (sub == 'n' || sub == 'p') {
                /* N:n and N:p go N files on or back, as in less 668
                   (r92-a2-002); past the ends nothing changes. */
                size_t step = numbered && count ? count : 1;
                size_t room = sub == 'n' ? (size_t) (files->count - 1 - next) : (size_t) next;
                if (!files->count || step > room) {
                    snprintf (info, sizeof info, "No %s%s file  (press RETURN)",
                              step > 1 ? "(N-th) " : "", sub == 'n' ? "next" : "previous");
                    notice = info;
                    continue;
                }
                next = sub == 'n' ? next + (int) step : next - (int) step;
                /* A file that cannot be opened is named, as less 668 does
                   it, and taken off the list; once the message has gone
                   the one after it in the same direction is tried, and so
                   on, or "No next file" when there is none. less stays on
                   the file it shows (r98-a2-003). */
                if (bl_files_open_error (files, files->names[next], info, sizeof info, o, tty)) {
                    notice = info;
                    reopened = 1;
                    bl_files_drop (files, next);
                    step_dir = sub;
                    step_next = sub == 'p' ? next - 1 : next;
                    continue;
                }
            }
            if (sub == 'x' && files->count) {
                /* :x examines the first file, or with N the N-th one. */
                size_t want = numbered && count ? count : 1;
                if (want > (size_t) files->count) { notice = "No such file  (press RETURN)"; continue; }
                next = (int) want - 1;
                /* A file that cannot be opened is named and taken off the
                   list, then "No such file", and less stays on the file it
                   shows, as less 668 does. */
                if (next != files->index && bl_files_open_error (files, files->names[next], info, sizeof info, o, tty)) {
                    notice = info;
                    reopened = 1;
                    bl_files_drop (files, next);
                    notice_next = "No such file  (press RETURN)";
                    continue;
                }
            }
            if (sub == 'd') {
                /* :d takes the file off the list and shows the one before
                   it, or the next one for the first file, as in less 668
                   (r80-a2-012); the only file stays. */
                if (files->count < 2) { bl_write (tty, "\a"); continue; }
                int at = files->index, to = at > 0 ? at - 1 : at + 1;
                /* less 668 opens that file first: one that cannot be
                   opened is named and taken off the list in place of the
                   shown file, which stays. */
                if (bl_files_open_error (files, files->names[to], info, sizeof info, o, tty)) {
                    notice = info;
                    reopened = 1;
                    bl_files_drop (files, to);
                    continue;
                }
                bl_files_drop (files, at);
                files->index = at > 0 ? at - 1 : 0;
                name = NULL;
                change_file = 1;
                break;
            }
            if (sub == 'e' && !bl_env ("LESSSECURE")) {
                char typed[4096], path[4096];
                if (bl_prompt_files (tty, "Examine: ", typed, sizeof typed) == 0) {
                    o->tag_count = 0;   /* the prompt names the file again */
                    /* A file the list has is shown where it is; a new one
                       goes in after the current file (r92-a2-003). */
                    bl_examine_expand (typed + strspn (typed, " "),
                                       files->count ? files->names[files->index] : NULL,
                                       files->prev, path, sizeof path,
                                       o->quotes[0] ? o->quotes[0] : '"',
                                       o->quotes[1] ? o->quotes[1] : '"');
                    /* Several names, or a pattern, put each file in after
                       the one before and show the first; one that cannot
                       be read is left out (r92-a2-004). */
                    int nwords = 0, first = -1, pos = files->count ? files->index + 1 : 0;
                    char **words = bl_examine_words (path, &nwords,
                                                     o->quotes[0] ? o->quotes[0] : '"',
                                                     o->quotes[1] ? o->quotes[1] : '"'), why[sizeof info], other[sizeof info];
                    why[0] = '\0';
                    for (int w = 0; w < nwords; w++) {
                        int at = bl_files_find (files, words[w]);
                        if (at < 0) {
                            if (bl_examine_error (words[w], o->force, w ? other : why, sizeof why))
                                continue;
                            if (first < 0 && bl_binary_refused (files, words[w], o, tty))
                            {
                                reopened = 1;
                                continue;
                            }
                            at = bl_files_insert (files, pos, words[w]);
                            if (at < 0) continue;
                            pos++;
                            if (first >= at) first++;
                        }
                        if (first < 0) first = at;
                    }
                    bos_free_list (words, nwords);
                    /* The first name's problem is shown; the next file
                       it gave comes after the next key, as in less 668. */
                    if (why[0]) {
                        snprintf (info, sizeof info, "%s", why);
                        notice = info;
                        reopened = 1;
                        if (first >= 0 && first != files->index) pending_file = first;
                        continue;
                    }
                    if (first >= 0) next = first;
                }
            }
            if (next != files->index || (sub == 'e' && !name && files->count)) {
                files->index = next;
                change_file = 1;
                break;
            }
        }
        else if ((c == '!' || c == '#' || c == 'v') && !bl_env ("LESSSECURE")) {
            char cmd[4096] = "";
            if (c != 'v' && bl_prompt_files (tty, c == '#' ? "#" : "!", cmd, sizeof cmd) == 0)
            {
                /* As in less 668: the command's output is left on the
                   terminal's own screen, under the "!command" line, and
                   "!done (press RETURN)" waits before the page comes
                   back; any other key is the next command (r80-a2-011). */
                char run[sizeof cmd];
                /* # is ! with the command written as a prompt. */
                if (c == '#') bl_prompt_eval (cmd, &pc, run, sizeof run);
                else
                    bl_shell_expand (cmd, files->count ? files->names[files->index] : name,
                                     files->prev, run, sizeof run);
                if (enter && leave) bl_write (tty, leave);
                bl_run_command (tty, have_termios ? &old : NULL, &raw, run, NULL);
                fflush (stdout);
                bl_write (tty, c == '#' ? "#done  (press RETURN)" : "!done  (press RETURN)");
                bl_after_message (bl_less_tty_key (tty));
                bl_write (tty, "\r\n");
                if (enter && leave) bl_write (tty, enter);
            }
            if (c == 'v' && name) {
                /* LESSEDIT, by default "%E ?lm+%lm. %g": the editor, the
                   middle line of the screen and the file (r77-a2-012). */
                /* Copies: the shell's getenv may reuse one buffer for
                   variables assigned before the command. */
                const char *v = bl_env ("VISUAL");
                if (!v || !*v) v = bl_env ("EDITOR");
                char *editor = strdup (v && *v ? v : "vi");
                v = bl_env ("LESSEDIT");
                char *proto = strdup (v && *v ? v : "%E ?lm+%lm. %g");
                if (editor && proto)
                {
                    pc.editor = editor;
                    bl_prompt_eval (proto, &pc, cmd, sizeof cmd);
                    if (enter && leave) bl_write (tty, leave);
                    bl_run_command (tty, have_termios ? &old : NULL, &raw, cmd, NULL);
                    if (enter && leave) bl_write (tty, enter);
                }
                free (editor);
                free (proto);
            }
            /* less 668 opens the file again after the command, so what
               an editor changed is shown at the same place; the prompt
               names the file again (r80-a2-014). */
            if (name && (c == 'v' || cmd[0])
                && bl_reload (name, file, streamp, o->squeeze) == 0)
            {
                stream = streamp ? *streamp : NULL;
                if (ls == &filtered && bl_filter (&filtered, file, filter_pat, o) != 0)
                    ls = file;
                if (top.line >= ls->n) top = bl_end_top (ls, rows, o, body_cols);
                if (found != SIZE_MAX && found >= ls->n) found = SIZE_MAX;
                first_prompt = 1;
            }
        }
        else if (c == '/' || c == '?')
        {
            char pat[128];
            bl_pos before = top;
            bl_inc_ctx inc = { ls, o, hstart, hdr, numbered ? count : 1, rows, body_cols, c == '?',
                               prompt_row, top, view, { scol, NULL, marks, { SIZE_MAX, 0, 0 } } };
            if (o->incsearch)
            {
                bl_edit_hook = bl_incsearch;
                bl_edit_hook_arg = &inc;
            }
            int pr = bl_prompt_edit (tty, c == '/' ? "/" : "?", pat, sizeof pat, 1);
            bl_edit_hook = NULL;
            bl_edit_hook_arg = NULL;
            if (o->incsearch)
                top = inc.top, view = inc.view, shown = view.lines;
            size_t tl = bl_jump_off (o, rows);
            bl_search_from starts = bl_search_starts (ls, o, body_cols, top, &view, tl);
            /* On the first page a new search looks at the header too. */
            if (o->header > 0 && starts.top.line == o->header_start + (size_t) o->header)
                starts.top.line = o->header_start;
            /* An empty pattern repeats the last one (a4-113), starting
               after the target line as n does. */
            int keep = 0, multi = 0, more = 0;
            char bare[sizeof pat];
            if (pr == 0 && pat[0]) bl_hist_add (pat, o->no_histdups);
            bl_search_mods (pr == 0 ? pat : "", bare, sizeof bare, &keep, &multi, &more);
            /* --search-options: as if its letters were typed first. */
            for (const char *so = o->search_opts; *so; so++)
                if (*so == 'K' || *so == 'k') keep = 1;
                else if (*so == 'E' || *so == 'e') multi = 1;
                else if (*so == 'W' || *so == 'w') more |= BL_SRCH_WRAP;
                else if (*so == 'F' || *so == 'f') more |= BL_SRCH_FIRST;
            /* R takes every pattern literally, as a leading ^R does; it
               stays on the pattern for n, N and the highlighting
               (r94-a2-008). */
            if (pr == 0 && bare[0] && bare[0] != 0x12 && strpbrk (o->search_opts, "Rr")
                && strlen (bare) + 1 < sizeof bare)
            {
                memmove (bare + 1, bare, strlen (bare) + 1);
                bare[0] = 0x12;
            }
            if (pr == 0 && bare[0] && strchr (o->search_opts, 'N')
                && bare[0] != 0x0e && bare[0] != '!' && strlen (bare) + 1 < sizeof bare)
            {
                memmove (bare + 1, bare, strlen (bare) + 1);
                bare[0] = 0x0e;
            }
            int repeat = pr == 0 && !bare[0] && last_pat[0];
            if (repeat)
                snprintf (bare, sizeof bare, "%s", last_pat);
            else if (bare[0]) filter_search = 0;
            if (pr == 0 && !bare[0])
            {
                notice = "No previous regular expression  (press RETURN)";
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                continue;
            }
            /* A pattern that is not a regular expression is refused at
               once, as less 668 does, before any search reads on. */
            if (pr == 0 && bare[0] && !repeat && bl_pattern_invalid (bare))
            {
                notice = "Invalid pattern  (press RETURN)";
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                continue;
            }
            if (pr == 0 && bare[0] && !keep && ls == file && bl_pending_fd >= 0)
            {
                /* ^F searching back starts at the last line. */
                int wraps = repeat ? last_wrap : (more & BL_SRCH_WRAP) != 0;
                if (bl_fill_search (file, o, bare, c == '?', wraps, more & BL_SRCH_FIRST, repeat,
                                    &starts, numbered ? count : 1, &input_open) < 0)
                    { change_file = -1; break; }
                if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
                if (bl_intr || bl_pending_keyed)
                {
                    /* An interrupt cancels the search, as in less 668,
                       as does a key typed while it waits for input. */
                    if (bl_intr) bl_intr_hits++;
                    bl_intr = 0;
                    if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                    continue;
                }
            }
            if (pr == 0 && bare[0])
            {
                strncpy (last_pat, bare, sizeof last_pat - 1);
                last_pat[sizeof last_pat - 1] = '\0';
                last_reverse = (c == '?');
                if (!repeat) last_multi = multi, last_wrap = (more & BL_SRCH_WRAP) != 0;
                bl_spot hit = { top.line, 0 };
                int other, wrapped = 0, start_file = last_reverse ? files->count - 1 : 0;
                /* ^K: the matches are highlighted where the page is. */
                if (keep)
                    found = SIZE_MAX, hl_off = 0, top = before;
                else if ((more & BL_SRCH_FIRST) && files->count > 1 && files->index != start_file)
                {
                    /* ^F in a later file: the search begins at the first
                       line of the first file (the last line of the last
                       one, searching back), going on with ^E (r93-a2-006). */
                    bl_files scan = *files;
                    scan.index = last_reverse ? files->count : -1;
                    other = bl_search_files (&scan, o, last_pat, last_reverse, &hit.line, multi ? INT_MAX : 1);
                    if (other < 0) notice = "Pattern not found  (press RETURN)";
                    else
                    {
                        bl_carry_search (o, files, other, hit.line, last_pat, last_reverse);
                        change_file = 1;
                        break;
                    }
                }
                else if ((more & BL_SRCH_FIRST)
                         ? bl_find_count (ls, o, last_pat, last_reverse && ls->n ? ls->n - 1 : 0,
                                          last_reverse, numbered ? count : 1, &hit.line)
                         : bl_search_wrap (ls, o, last_pat, last_reverse, repeat, &starts,
                                           numbered ? count : 1, &hit, last_wrap, &wrapped))
                {
                    top = bl_place_hit (ls, o, body_cols, (int) page, hit, last_pat, tl);
                    found = hit.line, seek_match = 1, hl_off = 0;
                    if (bl_far (ls, o, body_cols, body_room, before, top)) prev = before;
                    if (wrapped)
                        notice = last_reverse ? "Search hit top; continuing at bottom  (press RETURN)"
                                              : "Search hit bottom; continuing at top  (press RETURN)";
                }
                else if ((multi || (repeat && last_multi))
                         && (other = bl_search_files (files, o, last_pat, last_reverse, &hit.line, INT_MAX)) >= 0)
                {
                    bl_carry_search (o, files, other, hit.line, last_pat, last_reverse);
                    change_file = 1;
                    break;
                }
                else notice = "Pattern not found  (press RETURN)";
            }
            if (have_termios) tcsetattr (tty, TCSANOW, &raw);
        }
        else if ((c == 'n' || c == 'N') && last_pat[0]
                 && (blank || (view.lead && c == 'N' && !last_reverse)))
            notice = "Nothing to search  (press RETURN)";
        else if ((c == 'n' || c == 'N') && last_pat[0])
        {
            int rev = (c == 'N') ? !last_reverse : last_reverse;
            bl_spot hit = { top.line, 0 };
            size_t tl = bl_jump_off (o, rows);
            bl_search_from starts = bl_search_starts (ls, o, body_cols, top, &view, tl);
            if (found != SIZE_MAX && found >= top.line && found < starts.at.line)
                starts.at = (bl_spot) { found, 0 };
            if (ls == file && bl_fill_search (file, o, last_pat, rev, last_wrap, 0, 1, &starts,
                                              numbered ? count : 1, &input_open) < 0)
                { change_file = -1; break; }
            if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
            if (bl_intr || bl_pending_keyed)
            {
                if (bl_intr) bl_intr_hits++;
                bl_intr = 0;
                continue;
            }
            int other, wrapped = 0;
            if (bl_search_wrap (ls, o, last_pat, rev, 1, &starts,
                                numbered ? count : 1, &hit, last_wrap, &wrapped))
            {
                bl_pos was = top;
                top = bl_place_hit (ls, o, body_cols, (int) page, hit, last_pat, tl);
                if (bl_far (ls, o, body_cols, body_room, was, top)) prev = was;
                found = hit.line, seek_match = 1, hl_off = 0;
                if (wrapped)
                    notice = rev ? "Search hit top; continuing at bottom  (press RETURN)"
                                 : "Search hit bottom; continuing at top  (press RETURN)";
            }
            else if ((last_multi || cross)
                     && (other = bl_search_files (files, o, last_pat, rev, &hit.line, INT_MAX)) >= 0)
            {
                bl_carry_search (o, files, other, hit.line, last_pat, last_reverse);
                change_file = 1;
                break;
            }
            else notice = hdr && hdr >= ls->n ? "Nothing to search  (press RETURN)" : "Pattern not found  (press RETURN)";
        }
        else if (c == 'V')
            notice = "less 668  (press RETURN)";
        else if (c == 'n' || c == 'N')
            notice = "No previous regular expression  (press RETURN)";
        else if (c == '-' || c == '_')
        {
            static char msg[512];
            int squeezed = o->squeeze, coloured = o->use_color, mouse = o->mouse;
            notice = bl_option_command (tty, o, c, !name || bl_preproc_lines, top.line, msg, sizeof msg);
            bl_pending_intr = o->intr;
            if (have_termios) tcsetattr (tty, TCSANOW, &raw);
            relayout = redraw = 1;
            /* A short first page is drawn whole before the message. */
            keep_page = notice != NULL && !squish;
            squish = 0;
            bl_no_lessopen = o->no_lessopen;
            if (o->use_color || coloured)
            {
                bl_use_color = o->use_color;
                bl_color_finish ();
            }
            if (o->mouse && !mouse) bl_key_mouse (1), bl_mouse_tty = tty, bl_mouse_report (1);
            else if (!o->mouse && mouse) bl_mouse_report (0), bl_key_mouse (0), bl_mouse_tty = saved_mouse_tty;
            if (o->squeeze != squeezed && name && bl_reload (name, file, streamp, o->squeeze) == 0)
            {
                stream = streamp ? *streamp : NULL;
                if (ls == &filtered && bl_filter (&filtered, file, filter_pat, o) != 0)
                    ls = file;
                if (top.line >= ls->n) top = bl_end_top (ls, rows, o, body_cols);
                found = SIZE_MAX;
            }
        }
        else if (c == 's' && (!name || bl_preproc_lines) && !bl_env ("LESSSECURE"))
        {
            /* Save piped input. */
            char path[4096];
            int named = bl_prompt_files (tty, "log file: ", path, sizeof path) == 0, answer = 'D';
            if (named) bl_log_name (path, sizeof path);
            if (named && path[0]) answer = bl_log_question (path);
            if (answer == 'Q') break;
            if (answer != 'D')
            {
                if (bl_pending_fd >= 0 && bl_fill_all (file, &input_open) < 0) { change_file = -1; break; }
                bl_pending_cut = 0;
                bl_intr = 0;
                FILE *fp = fopen (path, answer == 'A' ? "a" : "w");
                int bad = !fp;
                if (fp) bl_write_text (fp, file, (bl_spot) { 0, 0 }, (bl_spot) { file->n, 0 });
                if (fp) bad = ferror (fp) != 0;
                if (fp && fclose (fp) != 0) bad = 1;
                if (bad) notice = "Cannot write to file  (press RETURN)";
            }
        }
        else if (c == 's')
            notice = "Input is not a pipe  (press RETURN)";
        else if (c == '|' && !bl_env ("LESSSECURE"))
        {
            /* | MARK COMMAND: the text from the screen to the mark goes to
               COMMAND's input; "." is the screen, "^" and "$" the ends. */
            bl_write (tty, "|mark: ");
            int m = bl_less_key (tty);
            bl_spot from = { top.line, top_byte }, to = { view.next.line, bl_row_byte (ls, o, body_cols, view.next) };
            if (m == '^') from = (bl_spot) { 0, 0 };
            else if (m == '$') to = (bl_spot) { ls->n, 0 };
            else if (m >= 'a' && m <= 'z' && marks[m - 'a'].line == SIZE_MAX)
            {
                notice = "Mark not set  (press RETURN)";
                continue;
            }
            else if (m >= 'a' && m <= 'z')
            {
                bl_spot at = marks[m - 'a'];
                if (at.line < from.line || (at.line == from.line && at.byte < from.byte)) from = at;
                else to = (bl_spot) { at.line + 1, 0 };
            }
            else if (m != '.' && m != BL_KEY_RET) continue;
            char cmd[4096];
            bl_write (tty, "\r\033[K");
            if (bl_prompt_files (tty, "!", cmd, sizeof cmd) == 0)
            {
                if (have_termios) tcsetattr (tty, TCSANOW, &old);
                fflush (stdout);
                if (enter && leave) bl_write (tty, leave);
                FILE *fp = popen (cmd, "w");
                if (fp)
                {
                    struct sigaction ign = { 0 }, oldpipe;
                    ign.sa_handler = SIG_IGN;
                    sigaction (SIGPIPE, &ign, &oldpipe);
                    bl_write_text (fp, ls, from, to);
                    pclose (fp);
                    sigaction (SIGPIPE, &oldpipe, NULL);
                    bl_intr = 0;
                }
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                /* Leave the command's output on the normal screen. Wait
                   for acknowledgement before repainting the file. */
                if (enter && leave) bl_write (tty, enter);
                if (enter && leave) bl_write (tty, position);
                bl_write (tty, emphasis);
                bl_write (tty, "|done  (press RETURN)\033[m");
                bl_after_message (bl_less_tty_key (tty));
                bl_write (tty, "\r\n");
            }
        }
        else if (c == 'h' || c == 'H')
        {
            if (have_tstp) sigaction (SIGTSTP, &old_tstp, NULL);
            bl_show_help (o);
            if (have_tstp)
            {
                struct sigaction sa;
                memset (&sa, 0, sizeof sa);
                sa.sa_handler = bl_sigtstp;
                sigaction (SIGTSTP, &sa, NULL);
            }
            if (have_termios) tcsetattr (tty, TCSANOW, &raw);
        }
    }

    /* --show-preproc-errors: a "|" preprocessor that gave the file and
       failed is reported as less 668 does, when the file is left, and
       waits for a key (r93-a2-004). */
    if (o->preproc_errors && bl_preproc_status)
    {
        char msg[160] = "";
        int st = bl_preproc_status;
        if (WIFEXITED (st) && WEXITSTATUS (st))
            snprintf (msg, sizeof msg, "Input preprocessor failed (status %d)", WEXITSTATUS (st));
        else if (WIFSIGNALED (st) && WTERMSIG (st) != SIGPIPE)
            snprintf (msg, sizeof msg, "Input preprocessor terminated: %s", strsignal (WTERMSIG (st)));
        bl_preproc_status = 0;
        if (msg[0])
        {
            bl_write (tty, "\r\033[K");
            bl_write (tty, msg);
            bl_write (tty, "  (press RETURN)");
            bl_less_tty_key (tty);
            bl_write (tty, "\r\033[K");
        }
    }
    if (have_termios) tcsetattr (tty, TCSANOW, &old);
    if (have_int) sigaction (SIGINT, &old_int, NULL);
    bl_intr = 0;
    /* Pushed-back keys go on to the next file, and end with less. */
    if (!change_file) bl_unget_n = 0;
    if (have_tstp) sigaction (SIGTSTP, &old_tstp, NULL);
    bl_sus_tty = saved_sus_tty;
    bl_hist_save ();
    free (real);
    bl_unwatch_terminal (SIGCONT, &old_cont, have_cont);
    bl_unwatch_terminal (SIGWINCH, &old_winch, have_winch);
    if (o->mouse)
    {
        bl_mouse_report (0);
        bl_key_mouse (0);
    }
    bl_mouse_tty = saved_mouse_tty;
    if (enter && leave) bl_write (tty, leave);
    /* --redraw-on-quit: after leaving the alternate screen the last page
       is written again where the cursor is, without the tildes or the
       prompt, so it stays visible once less has quit (r94-a2-007). */
    if (o->redraw_on_quit && enter && leave && !change_file && ls->n)
    {
        size_t hstart = o->header_start < ls->n ? o->header_start : ls->n;
        size_t hdr = o->header > 0 ? ((size_t) o->header < ls->n - hstart ? (size_t) o->header : ls->n - hstart) : 0;
        if (hdr >= (size_t) rows) hdr = rows > 1 ? (size_t) rows - 1 : 0;
        bl_hl_pat = last_pat[0] && !hl_off && o->hilite != 'G' && !(filter_search && ls == &filtered) ? last_pat : NULL;
        bl_hl_icase = o->icase;
        bl_hl_line = o->hilite == 'g' ? found : SIZE_MAX;
        bl_page_marks pm = { scol, !last_pat[0] || (filter_search && ls == &filtered) ? NULL : last_pat, marks, { SIZE_MAX, 0, 0 } };
        for (size_t i = 0; i < hdr; i++) bl_paint_line (ls, o, body_cols, hstart + i, 0, 1, &pm);
        view.lead = 0;
        bl_paint (ls, o, body_cols, top, &view, 0, &pm);
        bl_hl_pat = NULL;
        fflush (stdout);
    }
    /* The page this file was left at, for when it is shown again. */
    if (change_file > 0 && name && ls->n)
    {
        size_t *keep = bl_files_pos (files, name, 1);
        size_t line = top.line < ls->n ? BL_FILE_LINE (ls, top.line) : file->n;
        if (keep) *keep = bl_bytes (file, line) + top_byte;
    }
    free (enter); free (leave);
    free (filtered.v); free (filtered.len); free (filtered.num);
    bl_pending_tty = -1;
    bl_pending_intr = saved_intr;
    close (tty);
    return change_file;
}

/* less(1)'s options: the letter, its long name, and whether it takes a
   number ('n') or a string ('s'). Options that only change how a real
   terminal is driven (-X, -c, -q, ...) are accepted and need nothing
   here. -r and -R choose how control characters are shown. */
static const struct { char letter; const char *name; char arg; } bl_less_options[] = {
    { 'a', "search-skip-screen", 0 }, { 'A', "SEARCH-SKIP-SCREEN", 0 },
    { 'b', "buffers", 'n' }, { 'B', "auto-buffers", 0 },
    { 'c', "clear-screen", 0 }, { 'C', "CLEAR-SCREEN", 0 },
    { 'd', "dumb", 0 }, { 'D', "color", 's' },
    { 'e', "quit-at-eof", 0 }, { 'E', "QUIT-AT-EOF", 0 },
    { 'f', "force", 0 }, { 'F', "quit-if-one-screen", 0 },
    { 'g', "hilite-search", 0 }, { 'G', "HILITE-SEARCH", 0 },
    { 'h', "max-back-scroll", 'n' }, { 'i', "ignore-case", 0 },
    { 'I', "IGNORE-CASE", 0 }, { 'j', "jump-target", 'n' },
    { 'J', "status-column", 0 }, { 'k', "lesskey-file", 's' },
    { 'K', "quit-on-intr", 0 }, { 'L', "no-lessopen", 0 },
    { 'm', "long-prompt", 0 }, { 'M', "LONG-PROMPT", 0 },
    { 'n', "line-numbers", 0 }, { 'N', "LINE-NUMBERS", 0 },
    { 'o', "log-file", 's' }, { 'O', "LOG-FILE", 's' },
    { 'p', "pattern", 's' }, { 'P', "prompt", 's' },
    { 'q', "quiet", 0 }, { 'q', "silent", 0 }, { 'Q', "QUIET", 0 }, { 'Q', "SILENT", 0 },
    { 'r', "raw-control-chars", 0 }, { 'R', "RAW-CONTROL-CHARS", 0 },
    { 's', "squeeze-blank-lines", 0 }, { 'S', "chop-long-lines", 0 },
    { 't', "tag", 's' }, { 'T', "tag-file", 's' },
    { 'u', "underline-special", 0 }, { 'U', "UNDERLINE-SPECIAL", 0 },
    { 'V', "version", 0 }, { 'w', "hilite-unread", 0 }, { 'W', "HILITE-UNREAD", 0 },
    { 'x', "tabs", 'n' }, { 'X', "no-init", 0 },
    { 'y', "max-forw-scroll", 'n' }, { 'z', "window", 'n' },
    { '"', "quotes", 's' }, { '~', "tilde", 0 }, { '#', "shift", 'n' },
    { '?', "help", 0 },
    /* Long-only options: 1 for a flag, 2 for a value. */
    { 1, "old-bot", 0 }, { 1, "no-keypad", 0 }, { 1, "mouse", 0 }, { 1, "MOUSE", 0 }, { 1, "use-color", 0 },
    { 1, "incsearch", 0 }, { 1, "redraw-on-quit", 0 }, { 1, "save-marks", 0 },
    { 1, "no-histdups", 0 }, { 1, "no-vbell", 0 }, { 1, "follow-name", 0 },
    { 1, "file-size", 0 }, { 1, "exit-follow-on-close", 0 }, { 1, "wordwrap", 0 },
    { 1, "no-number-headers", 0 }, { 1, "no-search-headers", 0 },
    { 1, "no-search-header-columns", 0 }, { 1, "no-search-header-lines", 0 },
    { 1, "status-line", 0 },
    { 1, "PROC-BACKSPACE", 0 }, { 1, "PROC-RETURN", 0 }, { 1, "PROC-TAB", 0 },
    { 1, "show-preproc-errors", 0 }, { 1, "use-backslash", 0 },
    { 2, "rscroll", 's' }, { 2, "wheel-lines", 'n' }, { 2, "line-num-width", 'n' },
    { 2, "status-col-width", 'n' }, { 2, "header", 's' }, { 2, "intr", 's' },
    { 2, "modelines", 'n' }, { 2, "search-options", 's' },
    { 2, "lesskey-src", 's' }, { 2, "lesskey-content", 's' }, { 2, "match-shift", 'n' },
    { 1, "proc-backspace", 0 }, { 1, "proc-tab", 0 }, { 1, "proc-return", 0 },
};
#define BL_LESS_NOPTS (sizeof bl_less_options / sizeof bl_less_options[0])

static const char *
bl_less_long_name (char letter)
{
    for (size_t i = 0; i < BL_LESS_NOPTS; i++)
        if (bl_less_options[i].letter == letter) return bl_less_options[i].name;
    return "";
}

/* Uppercase initials select the uppercase form of a three-state
   option. Count spellings once, preferring an exact name to a prefix. */
static int
bl_option_index (const char *name, size_t len)
{
    if (!len) return -1;
    int upper = isupper ((unsigned char) *name), found = -1;
    for (size_t i = 0; i < BL_LESS_NOPTS; i++)
    {
        const char *key = bl_less_options[i].name;
        if (isupper ((unsigned char) *key)) continue;
        if (upper ? strncasecmp (name, key, len) : strncmp (name, key, len)) continue;
        if (!key[len]) { found = (int) i; break; }
        found = found == -1 ? (int) i : -2;
    }
    if (upper && found >= 0 && bl_less_options[found].letter != 'o')
        for (size_t i = 0; i < BL_LESS_NOPTS; i++)
            if (isupper ((unsigned char) *bl_less_options[i].name)
                && !strcasecmp (bl_less_options[i].name, bl_less_options[found].name))
                return (int) i;
    return found;
}

static int
bl_less_find_long (const char *name)
{
    return bl_option_index (name, strlen (name));
}

static void
bl_option_desc (int k, char *buf, size_t size)
{
    char c = bl_less_options[k].letter;
    if (c > 2) snprintf (buf, size, "-%c (--%s)", c, bl_less_options[k].name);
    else snprintf (buf, size, "--%s", bl_less_options[k].name);
}

/* Apply option LETTER with VALUE (NULL for a flag). Returns 1 for --help,
   2 for --version, else 0. */
static int
bl_less_apply (bl_less_opts *o, char letter, const char *value)
{
    switch (letter)
    {
    case 'a': o->search_how = 1; break;
    case 'A': o->search_how = 2; break;
    case 'e': o->eof_quit = 1; break;
    case 'E': o->eof_quit = 2; break;
    case 'F': o->quit_if_one = 1; break;
    case 'K': o->quit_on_intr = 1; break;
    case 'L': bl_no_lessopen = o->no_lessopen = 1; break;
    case 'q': o->quiet = 1; break;
    case 'Q': o->quiet = 2; break;
    case 'B': o->auto_buffers = 1; break;
    case 'd': o->dumb = 1; break;
    case 'b': o->buffers = atoi (value); break;
    case 'h': o->back_scroll = atoi (value); break;
    case 'y': o->forw_scroll = atoi (value); break;
    case 'i': o->icase = 1; break;
    case 'I': o->icase = 2; break;
    case 'm': o->prompt = 'm'; break;
    case 'M': o->prompt = 'M'; break;
    case 'n': o->numbers = 0; o->unnumbered = 1; break;
    case 'N': o->numbers = 1; o->unnumbered = 0; break;
    case 's': o->squeeze = 1; break;
    case 'S': o->chop = 1; break;
    case 'x':
    {
        /* N or N,M,...: each stop must be past the one before; the others
           are ignored, and 0 alone changes nothing, as in less 668. */
        const char *p = value;
        int stops = o->ntabstops;
        o->tabs = 1;
        o->ntabstops = 0;
        while (isdigit ((unsigned char) *p))
        {
            int n = 0;
            for (; isdigit ((unsigned char) *p); p++)
                if (n < 100000) n = n * 10 + (*p - '0');
            if (n > (o->ntabstops ? o->tabstop[o->ntabstops - 1] : 0)
                && o->ntabstops < (int) (sizeof o->tabstop / sizeof o->tabstop[0]))
                o->tabstop[o->ntabstops++] = n;
            if (*p != ',') break;
            p++;
        }
        if (!o->ntabstops) o->ntabstops = stops;
        break;
    }
    case 'z':
        /* The scrolling window: how far SPACE, f and b move. The page
           keeps the whole screen, as in less 668 (r78-a2-013). */
        o->window = atoi (value);
        break;
    case 'p':
        free (o->pattern);
        o->pattern = strdup (value);
        o->no_squish = 1;
        break;
    case 'r': o->rawctl = 'r'; break;
    case 'X': o->no_init = 1; break;
    case 'c': case 'C': o->clear_screen = 1; break;
    case 'J': o->status_col = 1; break;
    case 'D': if (value) bl_set_color (value, o->use_color); break;
    case '~': o->no_tilde = 1; break;
    case 'R': o->rawctl = 'R'; break;
    case 'w': o->attn = 1; break;
    case 'W': o->attn = 2; break;
    case 'g': o->hilite = 'g'; break;
    case 'G': o->hilite = 'G'; break;
    case 'j':
        o->jump = 0; o->jump_frac = 0;
        if (value[0] == '.') o->jump_frac = strtod (value, NULL);
        else o->jump = atoi (value);
        break;
    case 'U': o->uspecial = 1; o->uprint = 0; break;
    case 'u': o->uprint = 1; o->uspecial = 0; break;
    case 'f': o->force = 1; break;
    case '#':
        o->shift_frac = value[0] == '.' ? strtod (value, NULL) : 0;
        o->shift_step = value[0] != '.' && atoi (value) > 0 ? atoi (value) : 0;
        break;
    case '"':
        /* One character opens and closes a quoted file name, two are the
           open and the close quote (r94-a2-012). */
        if (strlen (value) > 2)
            bl_less_error ("-\" must be followed by 1 or 2 chars\n");
        else if (value[0])
        {
            o->quotes[0] = value[0];
            o->quotes[1] = value[1] ? value[1] : value[0];
        }
        break;
    case 'P':
    {
        /* -Ps (or text that names no prompt) the short prompt, -Pm the
           medium one, -PM the long one, -P= the = message and -Pw the F
           message (r77-a2-003); -Ph, the help prompt, is not used here. */
        char **slot = value[0] == 'm' ? &o->prompt_m : value[0] == 'M' ? &o->prompt_M
                    : value[0] == '=' ? &o->prompt_eq : value[0] == 'w' ? &o->prompt_w
                    : value[0] == 'h' ? NULL : &o->prompt_str;
        if (!slot) break;
        free (*slot);
        *slot = strdup (value + (value[0] && strchr ("smM=w", value[0])));
        break;
    }
    case 't':
        free (o->tag);
        o->tag = strdup (value);
        o->no_squish = 1;
        break;
    case 'T':
        free (o->tagfile);
        o->tagfile = strdup (value);
        break;
    case 'k':
        /* -k FILE, --lesskey-file: a binary lesskey file (r92-a2-016). */
        if (bl_lesskey_binary (value) < 0)
            bl_less_error ("Cannot use lesskey file \"%s\"\n", value);
        break;
    case 'o': case 'O':
        free (o->logfile);
        o->logfile = strdup (value);
        o->log_over = letter == 'O';
        break;
    case '?': return 1;
    case 'V': return 2;
    default: break;
    }
    return 0;
}

/* -+X: option X back to its default (a4-132). */
static void
bl_less_reset (bl_less_opts *o, char letter)
{
    switch (letter)
    {
    case 'a': case 'A': o->search_how = 0; break;
    case 'e': case 'E': o->eof_quit = 0; break;
    case 'F': o->quit_if_one = 0; break;
    case 'K': o->quit_on_intr = 0; break;
    case 'L': bl_no_lessopen = o->no_lessopen = 0; break;
    case 'q': case 'Q': o->quiet = 0; break;
    case 'B': o->auto_buffers = 0; break;
    case 'b': o->buffers = 64; break;
    case 'h': o->back_scroll = -1; break;
    case 'y': o->forw_scroll = -1; break;
    case 'i': case 'I': o->icase = 0; break;
    case 'm': case 'M': o->prompt = 0; break;
    case 'n': case 'N': o->numbers = o->unnumbered = 0; break;
    case 's': o->squeeze = 0; break;
    case 'S': o->chop = 0; break;
    case 'x': o->tabs = 0; o->ntabstops = 0; break;
    case 'z': o->window = 0; break;
    case 'r': case 'R': o->rawctl = 0; break;
    case 'X': o->no_init = 0; break;
    case 'c': case 'C': o->clear_screen = 0; break;
    case 'J': o->status_col = 0; break;
    case '~': o->no_tilde = 0; break;
    case 'U': case 'u': o->uspecial = 0; o->uprint = 0; break;
    case 'f': o->force = 0; break;
    case '#': o->shift_step = 0; o->shift_frac = 0; break;
    case '"': o->quotes[0] = o->quotes[1] = 0; break;
    case 'w': case 'W': o->attn = 0; break;
    case 'g': case 'G': o->hilite = 0; break;
    case 'j': o->jump = 0; o->jump_frac = 0; break;
    case 'p': free (o->pattern); o->pattern = NULL; break;
    case 'P':
        free (o->prompt_str); free (o->prompt_m); free (o->prompt_M);
        free (o->prompt_eq); free (o->prompt_w);
        o->prompt_str = o->prompt_m = o->prompt_M = o->prompt_eq = o->prompt_w = NULL;
        break;
    default: break;
    }
}

/* --header=L,C,N: L header lines, C header columns, and the first
   header line N; an empty or missing N is line CURRENT + 1 (the first
   line on the screen when typed in less, line 1 on the command line),
   as in less 668 (r93-a2-001). */
static void
bl_less_header (bl_less_opts *o, const char *value, size_t current)
{
    char *end;
    long v = strtol (value, &end, 10);
    o->header = v > 0 && v < INT_MAX ? (int) v : 0;
    o->header_cols = 0;
    o->header_start = current;
    if (*end != ',') return;
    v = strtol (end + 1, &end, 10);
    o->header_cols = v > 0 && v < INT_MAX ? (int) v : 0;
    if (*end != ',') return;
    const char *n = end + 1;
    v = strtol (n, &end, 10);
    if (end != n && v > 0) o->header_start = (size_t) v - 1;
}

static int
bl_valid_integer (const char *value)
{
    char *end;
    long v = strtol (value, &end, 10);
    return end != value && *value != '+' && v >= -INT_MAX && v <= INT_MAX;
}

/* Take the +CMD word W. */
static void
bl_less_command (bl_less_opts *o, const char *w)
{
    /* +CMD: +G the end, +N or +Ng line N, +/PAT the first match,
       in the first file; ++CMD in every file (r93-a2-019). */
    const char *cmd = w + 1 + (w[1] == '+');
    o->no_squish = 1;
    if (w[1] == '+') snprintf (o->every_cmd, sizeof o->every_cmd, "+%s", cmd);
    if (!strcmp (cmd, "F")) o->follow = o->start_end = 1;
    else if (!strcmp (cmd, "G") || !strcmp (cmd, ">")) o->start_end = 1;
    else if (isdigit ((unsigned char) cmd[0]))
    {
        char *end;
        long v = strtol (cmd, &end, 10);
        if (!*end || !strcmp (end, "g")) { o->start_line = v; o->start_end = 0; }
        else if (!strcmp (end, "G")) { o->start_line = v; o->start_end = 0; }
        else if (!strcmp (end, "p") || !strcmp (end, "%"))
            { o->start_pct = v; o->start_line = 0; o->start_end = 0; }
        else snprintf (o->start_keys, sizeof o->start_keys, "%s", cmd);
    }
    else if ((cmd[0] == '-' || cmd[0] == '_') && cmd[1])
    {
        /* +-X runs the -X command: it changes option X (a4-138). */
        const struct bl_setting *set = NULL;
        for (size_t k = 0; k < BL_LESS_NOPTS && !set; k++)
            if (bl_less_options[k].letter == cmd[1]) set = bl_find_setting (bl_less_options[k].name);
        if (cmd[0] == '-' && cmd[1] == '+') bl_less_reset (o, cmd[2]);
        else if (cmd[0] == '-' && set)
        {
            int to = isupper ((unsigned char) *bl_less_long_name (cmd[1])) ? 2 : 1;
            bl_setting_put (o, set, bl_setting_get (o, set) == to ? 0 : to);
        }
        else if (cmd[0] == '-')
            for (size_t k = 0; k < BL_LESS_NOPTS; k++)
                if (bl_less_options[k].letter == cmd[1])
                {
                    if (!bl_less_options[k].arg || cmd[2])
                        bl_less_apply (o, cmd[1], cmd[2] ? cmd + 2 : NULL);
                    break;
                }
    }
    else if (cmd[0] == '/' && cmd[1])
    {
        free (o->pattern);
        o->pattern = strdup (cmd + 1);
    }
    else if (!strcmp (cmd, "g") || !strcmp (cmd, "<")) { o->start_end = 0; o->start_line = 0; }
    else if (cmd[0] != 'F')
        /* Keys, with the RETURN that ends a line of text. */
        snprintf (o->start_keys, sizeof o->start_keys, "%.*s%s", (int) sizeof o->start_keys - 2, cmd,
                  strchr ("/?&!|#", cmd[0]) || (cmd[0] == ':' && cmd[1] && strchr ("et", cmd[1])) ? "\n" : "");
}

/* Give the option bl_less_options[K], named in full, its VALUE. */
static int
bl_less_apply_long (bl_less_opts *o, int k, const char *value)
{
    char letter = bl_less_options[k].letter;
    const char *name = bl_less_options[k].name;
    if (letter == 1)
        bl_setting_on (o, name);
    if (letter == 2 && !strcmp (name, "line-num-width"))
    {
        /* As in less 668: at most 16, else the default. */
        long v = strtol (value, NULL, 10);
        if (v > 16)
            bl_less_error ("Line number width must not be larger than 16\n");
        o->numwidth = v > 16 ? 7 : v < 0 ? 0 : (int) v;
    }
    if (letter == 2 && !strcmp (name, "header"))
        bl_less_header (o, value, 0);
    if (letter == 2 && !strcmp (name, "status-col-width"))
    {
        /* As in less 668: 1 to 4 columns, else the default
           (r93-a2-009). */
        long v = strtol (value, NULL, 10);
        if (v > 4)
            bl_less_error ("Status column width must not be larger than 4\n");
        o->status_col_width = v > 4 ? 2 : v < 1 ? 1 : (int) v;
    }
    if (letter == 2 && !strcmp (name, "wheel-lines"))
        o->wheel_lines = atoi (value) > 0 ? atoi (value) : 0;
    if (letter == 2 && !strcmp (name, "modelines"))
        o->modelines = atoi (value);
    if (letter == 2 && !strcmp (name, "match-shift"))
    {
        int frac = strchr (value, '.') != NULL;
        o->match_shift_frac = frac ? strtod (value, NULL) : 0;
        o->match_shift = frac ? -1 : atoi (value) > 0 ? atoi (value) : 0;
    }
    if (letter == 2 && !strcmp (name, "rscroll"))
        o->rscroll = value[0] == '*' ? 0 : (unsigned char) value[0];
    if (letter == 2 && !strcmp (name, "search-options"))
    {
        const char *options = "EFKNRW12345";
        unsigned mask = 0;
        for (const unsigned char *p = (const unsigned char *) value; *p; p++)
        {
            if (*p == '-') { mask = 0; continue; }
            if (*p == '^') continue;
            int c = *p < 32 ? *p + '@' : toupper (*p);
            const char *at = strchr (options, c);
            if (!at) { bl_less_error ("invalid search option '%c'\n", *p); return 0; }
            mask |= 1u << (at - options);
        }
        char *out = o->search_opts;
        for (unsigned i = 0; options[i]; i++)
            if (mask & (1u << i)) *out++ = options[i];
        *out = '\0';
    }
    if (letter == 2 && !strcmp (name, "intr") && value[0])
        o->intr = value[0] == '^' && value[1] ? value[1] & 0x1f : (unsigned char) value[0];
    if (letter == 2 && !strcmp (name, "lesskey-src"))
    {
        FILE *f = bl_env ("LESSSECURE") ? NULL : fopen (value, "r");
        if (!f || !bl_lesskey_parse (f, value))
            bl_less_error ("Cannot use lesskey source file \"%s\"\n", value);
        if (f) fclose (f);
    }
    /* --lesskey-content=TEXT: bindings over those of the lesskey
       files and LESSKEY_CONTENT (r93-a2-015). */
    if (letter == 2 && !strcmp (name, "lesskey-content")) {
        if (bl_env ("LESSSECURE")) bl_less_error ("Error in lesskey content\n");
        else bl_lesskey_content (value, 1);
    }
    return letter > 2 ? bl_less_apply (o, letter, value) : 0;
}

/* The same scanner reads LESS and each option word. A missing parameter
   consumes the next word verbatim, even when that word begins with '-'. */
static int
bl_less_scan (bl_less_opts *o, const char *p, int *pending)
{
    int reset = 0;
    while (*p || *pending >= 0)
    {
        int k = *pending, separate = k >= 0;
        const char *printed = p;
        char short_name[3] = "-?";
        *pending = -1;
        if (!separate)
        {
            if (*p == ' ' || *p == '\t' || *p == '$') { p++; continue; }
            if (*p == '+')
            {
                size_t n = strcspn (p, "$");
                if (n == 1) { bl_less_error ("Value is required after -+\n"); return 0; }
                char *cmd = strndup (p, n);
                if (!cmd) return -1;
                bl_less_command (o, cmd);
                free (cmd);
                p += n;
                continue;
            }
            if (*p == '-')
            {
                int named = *++p == '-';
                if (named) p++;
                reset = *p == '+';
                if (reset) p++;
                if (!named) continue;
                printed = p;
                size_t len = strcspn (p, " =");
                k = bl_option_index (p, len);
                if (k < 0)
                {
                    bl_less_error (k == -2 ? "%s is an ambiguous abbreviation (\"less --help\" for help)\n"
                                            : "There is no %s option (\"less --help\" for help)\n", p);
                    return 0;
                }
                p += len;
                if (*p == '=')
                {
                    if (!bl_less_options[k].arg)
                    {
                        bl_less_error ("The %s option should not be followed by =\n", printed);
                        return 0;
                    }
                    p++;
                }
            }
            else
            {
                int c = isdigit ((unsigned char) *p) ? 'z' : (unsigned char) *p++;
                for (size_t j = 0; c > 2 && j < BL_LESS_NOPTS; j++)
                    if (bl_less_options[j].letter == c) { k = (int) j; break; }
                if (k < 0)
                {
                    bl_less_error ("There is no -%c option (\"less --help\" for help)\n", c);
                    return 0;
                }
                short_name[1] = c;
                printed = short_name;
            }
        }
        const char *name = bl_less_options[k].name;
        char letter = bl_less_options[k].letter;
        char arg = bl_less_options[k].arg;
        if (!arg)
        {
            if (reset && letter != '?' && letter != 'V')
            {
                if (letter > 2) bl_less_reset (o, letter);
                else if (bl_header_parts (name)) o->no_search_headers &= ~bl_header_parts (name);
                else {
                    const struct bl_setting *s = bl_find_setting (name);
                    if (s) bl_setting_put (o, s, 0);
                }
            }
            else
            {
                int r = bl_less_apply_long (o, k, NULL);
                if (r) return r;
            }
            continue;
        }
        if (!separate && !*p) { *pending = k; break; }
        char shown[80];
        if (separate)
        {
            bl_option_desc (k, shown, sizeof shown);
            printed = shown;
        }
        char kind = !strcmp (name, "match-shift") ? '#' : letter;
        if (!separate) p += strspn (p, " ");
        if (arg == 'n' && kind != 'x' && kind != 'j' && kind != '#')
        {
            const char *start = p + strspn (p, " \t");
            const char *digits = start + (*start == '-');
            if (!isdigit ((unsigned char) *digits))
                bl_less_error ("Number is required after %s\n", printed);
            else
            {
                char *end;
                long v = strtol (start, &end, 10);
                p = end;
                if (v < -INT_MAX || v > INT_MAX)
                    bl_less_error ("Number too large in '%s'\n", printed);
                else
                    bl_less_apply_long (o, k, start);
            }
        }
        else
        {
            /* String options either run to '$' or have a smaller alphabet
               so another option letter can follow without a separator. */
            const char *end = p;
            int fraction = kind == 'j' || kind == '#';
            if (separate) end += strlen (end);
            else if (fraction)
            {
                if (kind == 'j' && *end == '-') end++;
                if (*end == '.') end++;
                end += strspn (end, "0123456789");
            }
            else if (kind == 'x' || !strcmp (name, "header"))
                end += strspn (end, "0123456789,");
            else
            {
                int space = kind == 'D' || kind == '"' || !strcmp (name, "rscroll")
                         || !strcmp (name, "intr") || !strcmp (name, "search-options");
                while (*end && *end != '$' && !(space && *end == ' '))
                {
                    if (o->use_backslash && *end == '\\' && end[1]) end++;
                    end++;
                }
            }
            char *value = strndup (p, (size_t) (end - p));
            if (!value) return -1;
            if (!separate && o->use_backslash)
            {
                char *out = value;
                for (char *q = value; *q; q++) {
                    if (*q == '\\' && q[1]) q++;
                    *out++ = *q;
                }
                *out = '\0';
            }
            if (fraction && value[0] == '.' && !isdigit ((unsigned char) value[1]))
                bl_less_error ("Invalid fraction\n");
            else if (fraction && value[0] != '.' && !bl_valid_integer (value))
                bl_less_error ("Invalid number\n");
            else
                bl_less_apply_long (o, k, value);
            free (value);
            p = end;
        }
        if (separate) break;
    }
    return 0;
}

static int
bl_less_parse (bl_less_opts *o, char **words, int n, const char *env, char **files, int *nfiles)
{
    int pending = -1;
    int r = env ? bl_less_scan (o, env, &pending) : 0;
    if (r) return r;
    int i = 0;
    for (; i < n; i++)
    {
        char *w = words[i];
        if (!strcmp (w, "--")) { i++; break; }
        if (pending < 0 && files && ((!*w || !strchr ("-+", *w)) || !w[1])) break;
        r = bl_less_scan (o, w, &pending);
        if (r) return r;
    }
    if (pending >= 0)
    {
        char shown[80];
        bl_option_desc (pending, shown, sizeof shown);
        bl_less_error ("Value is required after %s\n", shown);
        return 3;
    }
    if (files) for (; i < n; i++) files[(*nfiles)++] = words[i];
    return 0;
}

/* Put the letters of TEXT, then RETURN, before the keys still to come. */
static void
bl_unget_line (const char *keys, const char *text)
{
    bl_unget (BL_KEY_RET);
    for (size_t i = strlen (text); i > 0; i--) bl_unget ((unsigned char) text[i - 1]);
    for (size_t i = strlen (keys); i > 0; i--) bl_unget ((unsigned char) keys[i - 1]);
}

/* The '-' command, which changes an option and says so, and '_', which
   only tells its setting: C is the one typed. PIPED is for input that is
   not a file, and TOP the first line on the screen. The message, if any,
   is returned in MSG (r134-a5-014). */
static const char *
bl_option_command (int tty, bl_less_opts *o, int c, int piped, size_t top, char *msg, size_t sz)
{
    char sign[2] = { (char) c, 0 }, shown[80], typed[256] = "", *value = NULL;
    const char *name = NULL, *text = NULL;
    /* -^PX changes X with no message; -+X puts X back to its default and
       -!X gives it the other setting, as in less 668 (r93-a2-017). */
    int quiet = 0, how = 0, k = -1;
    bl_write (tty, sign);
    int letter = bl_less_key (tty);
    for (; c == '-' && (letter == 0x10 || letter == '+' || letter == '!'); letter = bl_less_key (tty))
    {
        if (letter == 0x10) quiet = !quiet;
        else how = how == letter ? 0 : letter;
        bl_write (tty, "\r\033[K-");
        bl_write (tty, how == '+' ? "+" : how ? "!" : "");
        bl_write (tty, quiet ? "(P)" : "");
    }
    if (letter == BL_KEY_BS || letter == BL_KEY_INTR || letter == BL_KEY_NONE) return NULL;
    if (letter == c)
    {
        /* -- and __ read a long option name, or enough of it to tell it
           from the others, ended by RETURN (r91-a2-007); =VALUE may
           follow. */
        char label[3] = { (char) c, (char) c, 0 };
        bl_write (tty, "\r\033[K");
        if (bl_prompt_line (tty, label, typed, sizeof typed) != 0) return NULL;
        value = strchr (typed, '=');
        if (value) *value++ = '\0';
        k = bl_less_find_long (typed);
        if (k < 0)
        {
            snprintf (msg, sz, "There is no --%s option  (press RETURN)", typed);
            return msg;
        }
    }
    else
    {
        if (letter == BL_KEY_RET) letter = '\n';
        for (size_t i = 0; letter > ' ' && i < BL_LESS_NOPTS && k < 0; i++)
            if (bl_less_options[i].letter == letter) k = (int) i;
        if (k < 0)
        {
            if (letter >= 0x80) return NULL;
            snprintf (msg, sz, letter < ' ' ? "There is no -^%c option  (press RETURN)"
                      : "There is no -%c option  (press RETURN)", letter < ' ' ? letter + '@' : letter);
            return msg;
        }
    }
    name = bl_less_options[k].name;
    bl_option_desc (k, shown, sizeof shown);

    const struct bl_setting *s = bl_find_setting (name);
    int v = 0;
    while (v < (int) BL_NVALUES && strcmp (bl_value_options[v].name, name)) v++;
    const char *prompt = v < (int) BL_NVALUES ? bl_value_options[v].prompt : NULL;
    char buf[480];
    int fixed = !s && !prompt, was;
    if (!strcmp (name, "version")) text = "less 668";
    else if (!strcmp (name, "help")) text = "Use \"h\" for help";
    else if (s && c == '_' && bl_header_parts (name))
    {
        static const char *const what[] = {
            "Search includes header lines and columns", "Search includes header columns but not header lines",
            "Search includes header lines but not header columns",
            "Search does not include header lines or columns" };
        text = what[o->no_search_headers & 3];
    }
    else if (s && c == '_') text = s->say[bl_setting_get (o, s)];
    else if (c == '_')
    {
        if (value) return NULL;
        text = bl_value_text (o, name, buf, sizeof buf);
        if (!text) snprintf (buf, sizeof buf, "Cannot query the %s option", shown), text = buf;
    }
    else if (fixed || (s && (s->flags & BL_SET_FIXED)))
        snprintf (buf, sizeof buf, "Cannot change the %s option", shown), text = buf;
    else if (s && bl_header_parts (name))
    {
        int part = bl_header_parts (name);
        if (how == '+') o->no_search_headers = 0;
        else if ((o->no_search_headers & part) == part) o->no_search_headers &= ~part;
        else o->no_search_headers |= part;
    }
    else if (s)
    {
        int to = isupper ((unsigned char) *name) ? 2 : 1;
        if (how)
        {
            static const bl_less_opts plain;
            was = bl_setting_get (&plain, s);
            to = how == '+' ? was : was == to ? 0 : to;
        }
        else if (bl_setting_get (o, s) == to) to = 0;
        bl_setting_put (o, s, to);
        text = s->say[to];
    }
    else if (how && bl_less_options[k].arg == 'n' && !strchr ("xj#", bl_less_options[k].letter))
    {
        if (how == '!') text = "Can't use \"-!\" for a numeric option";
        else bl_less_reset (o, bl_less_options[k].letter), text = bl_value_text (o, name, buf, sizeof buf);
    }
    else if (how)
        text = "Cannot use \"-+\" or \"--\" for a string option";
    else
    {
        if (!strcmp (name, "log-file") && !piped) return "Input is not a pipe  (press RETURN)";
        if (!value)
        {
            bl_write (tty, "\r\033[K");
            if (bl_prompt_line (tty, prompt, typed, sizeof typed) != 0) return NULL;
            value = typed;
        }
        value += strspn (value, " ");
        const char *digits = value + (*value == '-' || *value == '+');
        int strict = !strcmp (name, "shift") || !strcmp (name, "jump-target") || !strcmp (name, "match-shift");
        if (!strcasecmp (name, "log-file"))
        {
            if (!piped) return "Input is not a pipe  (press RETURN)";
            if (*value) bl_unget_line ("s", value);
            return NULL;
        }
        if (!*value)
        {
            /* Nothing typed: the setting, as '_' tells it. */
            text = bl_value_text (o, name, buf, sizeof buf);
        }
        else if (!strcmp (name, "tag"))
            bl_unget_line (":t", value);
        else if (strict && *digits == '.' && !isdigit ((unsigned char) digits[1]))
            text = "Invalid fraction";
        else if (strict && *digits != '.' && !isdigit ((unsigned char) *digits))
            text = "Invalid number";
        else if (bl_less_options[k].arg == 'n' && !strict && !isdigit ((unsigned char) *digits))
            text = bl_value_options[v].report ? bl_value_text (o, name, buf, sizeof buf) : NULL;
        else
        {
            /* As --NAME=VALUE on the command line, a complaint included. */
            char *word = NULL;
            int none = 0;
            buf[0] = '\0';
            if (!strcmp (name, "header"))
                bl_less_header (o, value, o->header > 0 ? o->header_start : top);
            else if (asprintf (&word, "--%s=%s", name, value) >= 0)
            {
                bl_error_text = buf;
                bl_error_size = sizeof buf;
                bl_less_parse (o, &word, 1, NULL, NULL, &none);
                bl_error_text = NULL;
                free (word);
            }
            if (buf[0]) text = buf;
            else if (bl_value_options[v].report) text = bl_value_text (o, name, buf, sizeof buf);
        }
    }
    if (!text || quiet) return NULL;
    snprintf (msg, sz, "%.*s  (press RETURN)", (int) sz - 20, text);
    return msg;
}

extern char *less_doc[];

static void
bl_less_usage (void)
{
    for (char **line = less_doc; *line; line++) puts (*line);
}

/* The files examined after the first one start where ++CMD, or a +CMD
   typed in the session, says, not where +CMD, -p or +/PAT said for the
   first (r93-a2-019). */
static void
bl_less_every (bl_less_opts *o)
{
    char cmd[sizeof o->every_cmd], *word = cmd;
    int none = 0;
    o->start_end = o->follow = 0;
    o->start_line = o->start_pct = 0;
    o->start_keys[0] = '\0';
    free (o->pattern);
    o->pattern = NULL;
    if (!o->every_cmd[0]) return;
    snprintf (cmd, sizeof cmd, "%s", o->every_cmd);
    bl_less_parse (o, &word, 1, NULL, NULL, &none);
}

int
less_builtin (WORD_LIST *list)
{
    bl_less_opts o;
    memset (&o, 0, sizeof o);
    bl_no_lessopen = 0;
    bl_unget_n = 0;
    bl_startup_errors = 0;
    bl_lesskey_load ();
    o.rows = bl_term_rows ();
    o.numwidth = 7;
    o.status_col_width = 2;
    o.match_shift = -1;
    o.buffers = 64;
    o.back_scroll = o.forw_scroll = -1;
    o.intr = 0x18;
    o.dumb = 0;
    o.charset = bl_less_charset ();
    bl_attr_setup ();
    bl_lines ls = { 0 };
    int rc = EXECUTION_SUCCESS;

    /* LESS first, then options up to the first file name. */
    int nwords = 0;
    for (WORD_LIST *p = list; p; p = p->next) nwords++;
    char **words = malloc ((size_t) (nwords + 1) * sizeof *words);
    char **files = malloc ((size_t) (nwords + 1) * sizeof *files);
    const char *less = bl_env ("LESS");
    char *env = less ? strdup (less) : NULL;
    if (!words || !files || (less && !env))
    {
        free (words); free (files); free (env);
        bl_bindings_free ();
        builtin_error ("out of memory");
        return EXECUTION_FAILURE;
    }
    int nfiles = 0;
    nwords = 0;
    for (WORD_LIST *p = list; p; p = p->next) words[nwords++] = p->word->word;
    int r = bl_less_parse (&o, words, nwords, env, files, &nfiles);
    free (env);
    bl_use_color = o.use_color;
    bl_color_finish ();
    if (r)
    {
        if (r == 1) bl_less_usage ();
        else if (r == 2)
        {
            /* Programs check the release number for the options they use. */
            puts ("less 668 (POSIX regular expressions)");
            puts ("bash-os pager with the options and commands of less 668.");
        }
        free (words); free (files); free (o.pattern); free (o.logfile);
        free (o.tag); free (o.tagfile);
        bl_less_reset (&o, 'P');
        bl_bindings_free ();
        return sh_chkwrite (r < 0 ? EX_USAGE : EXECUTION_SUCCESS);   /* 3: less quits quietly */
    }

    /* -t TAG: the file the tags file names, at the tag's line; no file
       may be named too (r81-a2-012). Output that is not a terminal does
       not use tags, as in less 668. */
    nfiles = bl_files_unique (files, nfiles);
    int owned = nfiles;
    const char *tag_err = NULL;
    if (o.tag && nfiles && isatty (STDOUT_FILENO))
        tag_err = "No filenames allowed with -t option";
    else if (o.tag && isatty (STDOUT_FILENO))
    {
        char *tfile = NULL;
        tag_err = bl_tag_locate (&o, o.tag, 0, &tfile);
        if (!tag_err) { files[0] = tfile; nfiles = 1; owned = 0; }
    }

    /* Output that is not a terminal is copied as cat would, whatever the
       options say, as less does. */
    int drain = !isatty (STDOUT_FILENO);
    if (bl_dumb && !o.dumb && !drain)
        bl_less_error ("WARNING: terminal is not fully functional\n");
    if (tag_err)
    {
        fprintf (stderr, "%s\n", tag_err);
        fflush (stderr);
        rc = EXECUTION_FAILURE;
    }
    else if (!nfiles && isatty (STDIN_FILENO))
    {
        /* less(1) does not page a terminal: it names the problem, on the
           output when that is not a terminal, and succeeds. */
        fputs ("Missing filename (\"less --help\" for help)\n", drain ? stdout : stderr);
        fflush (drain ? stdout : stderr);
    }
    else if (!drain) {
        bl_files pages = { .names = files, .count = nfiles, .owned = owned };
        int examined = 0;
        for (;;) {
            FILE *stream = NULL;
            /* The lines LESSOPEN gave when :n, :p, :x or :d checked the
               file are shown without running the preprocessor again. */
            int ready = pages.count && pages.ready_name
                        && !strcmp (pages.ready_name, pages.names[pages.index]);
            if (ready) {
                bl_lines_free (&ls);
                ls = pages.ready;
                memset (&pages.ready, 0, sizeof pages.ready);
                bl_preproc_status = pages.ready_status;
                bl_preproc_lines = pages.ready_piped;
            }
            bl_files_unready (&pages);
            if (!ready && pages.count && pages.have_input && !strcmp (pages.names[pages.index], "-")) {
                bl_lines_free (&ls);
                ls = pages.input;
                memset (&pages.input, 0, sizeof pages.input);
                pages.have_input = 0;
                bl_preproc_status = bl_preproc_lines = 0;
                ready = 1;
            }
            /* A plain first screen needs no line count or end position.
               Finish indexing on navigation, never on a quick quit. */
            size_t want = SIZE_MAX;
            if (!examined && !o.prompt && !o.no_squish && !o.tag && !o.modelines
                && !o.header && !o.save_marks && !bl_unget_n && !bl_env ("BASHOS_MAN_PAGER")
                && (!o.prompt_str || !strpbrk (o.prompt_str, "%?")))
                want = (size_t) o.rows + 1;
            int opened = !ready && pages.count
                       ? bl_read_file_operand (pages.names[pages.index], &ls, &stream, o.force, o.squeeze ? 0 : want) : 0;
            if (opened) {
                if (pages.index + 1 >= pages.count) {
                    if (opened < 0 || !o.force) rc = EXECUTION_FAILURE;
                    break;
                }
                bl_files_drop (&pages, pages.index);
                bl_lines_free (&ls);
                continue;
            }
            /* A pipe is read as the pages need it (r99-a2-018), unless
               an option needs all of it first: -o logs it, -s squeezes
               it, and +G, +N, +N% and -p start at its end or in it. */
            struct stat in_st;
            int filter_rc = 0;
            int filtered = !pages.count && bl_lessopen ("-", &ls, &filter_rc);
            int lazy = !pages.count && !filtered && !o.logfile && !o.squeeze && (!o.start_end || o.follow)
                       && o.start_line <= 0 && o.start_pct <= 0 && !o.pattern
                       && fstat (STDIN_FILENO, &in_st) == 0 && !S_ISREG (in_st.st_mode);
            if (lazy)
            {
                /* bl_interactive reads it, once it watches the terminal. */
                bl_pending_end ();
                bl_pending_fd = STDIN_FILENO;
                clock_gettime (CLOCK_MONOTONIC, &bl_pending_last);
                bl_pending_cut = bl_pending_keyed = 0;
            }
            else if (filtered ? filter_rc < 0 : !pages.count && bl_read_stream (stdin, &ls) < 0) {
                rc = EXECUTION_FAILURE;
                break;
            }
            if (!pages.count && o.logfile)
            {
                /* -o copies piped input to a file; when it exists less 668
                   asks first, and -O replaces it without asking
                   (r92-a2-008). Without a terminal to ask, nothing is
                   logged. */
                int answer = o.log_over ? 'O' : bl_log_question (o.logfile), lfd = -1;
                if (answer == 'Q') break;
                if (answer == 'O')
                    lfd = open (o.logfile, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                else if (answer == 'A')
                    lfd = open (o.logfile, O_WRONLY | O_APPEND);
                if (lfd >= 0)
                {
                    for (size_t i = 0; i < ls.n; i++)
                        if (write (lfd, ls.v[i], ls.len[i]) < 0) break;
                    close (lfd);
                }
                else if (answer != 'D')
                {
                    char m[4200];
                    snprintf (m, sizeof m, "Cannot write to \"%s\"\nPress RETURN to continue ", o.logfile);
                    bl_ask (m);
                }
            }
            /* The file shown before the next one is :e #'s file. */
            char *viewed = pages.count ? strdup (pages.names[pages.index]) : NULL;
            bl_shift = 0;  /* Each file starts at the left margin. */
            if (examined++) bl_less_every (&o);
            else if (bl_startup_errors)
            {
                fflush (stdout);
                fflush (stderr);
                bl_after_message (bl_ask ("Press RETURN to continue "));
            }
            int again = bl_interactive (&ls, &o, &pages, &stream);
            if (again == BL_REFUSED)
            {
                /* As for a file that cannot be opened (r134-a5-010). */
                free (viewed);
                if (stream) fclose (stream);
                bl_lines_free (&ls);
                if (o.intr_quit) { rc = 2; break; }
                if (!pages.count || pages.index + 1 >= pages.count) { rc = EXECUTION_FAILURE; break; }
                bl_files_drop (&pages, pages.index);
                continue;
            }
            if (again > 0 && viewed && !strcmp (viewed, "-") && !pages.have_input) {
                pages.input = ls;
                memset (&ls, 0, sizeof ls);
                pages.have_input = 1;
            }
            if (again > 0 && viewed && pages.count
                && (pages.index >= pages.count || strcmp (pages.names[pages.index], viewed)))
            {
                free (pages.prev);
                pages.prev = viewed;
            }
            else free (viewed);
            if (stream) fclose (stream);
            bl_pending_end ();
            bl_lines_free (&ls);
            if (o.intr_quit) { rc = 2; break; }   /* -K */
            if (again < 0) rc = EXECUTION_FAILURE;
            if (!again && bl_quit_status) rc = bl_quit_status;
            if (again <= 0) break;
        }
        files = pages.names;
        for (int i = pages.owned; i < pages.count; ++i) free (files[i]);
        for (int i = 0; i < pages.npos; ++i) free (pages.pos[i].key);
        free (pages.pos);
        free (pages.prev);
        bl_files_unready (&pages);
        bl_lines_free (&pages.input);
    } else {
        for (int i = 0; i < (nfiles ? nfiles : 1); ++i) {
            if (bl_read_file_operand (nfiles ? files[i] : "-", NULL, NULL, o.force, 0) < 0) rc = EXECUTION_FAILURE;
            if (o.preproc_errors && WIFEXITED (bl_preproc_status) && WEXITSTATUS (bl_preproc_status))
                printf ("Input preprocessor failed (status %d)\n", WEXITSTATUS (bl_preproc_status));
        }
        if (!owned && nfiles) free (files[0]);
        if (fflush (stdout) == EOF || ferror (stdout)) {
            builtin_error ("write error: %s", strerror (errno));
            rc = EXECUTION_FAILURE;
        }
    }
    bl_lines_free (&ls);
    free (words);
    free (files);
    free (o.pattern);
    bl_less_reset (&o, 'P');
    free (o.logfile);
    free (o.tag);
    free (o.tagfile);
    free (o.tag_pat);
    bl_bindings_free ();
    bl_regex_free ();
    while (bl_hist_n) free (bl_hist[--bl_hist_n]);
    for (int m = 0; m < 26; m++) free (bl_pmark[m].file);
    memset (bl_pmark, 0, sizeof bl_pmark);
    bl_hist_loaded = bl_hist_dirty = bl_marks_dirty = 0;
    bl_edit_prev = bl_edit_cur = bl_hl_pat = NULL;
    return rc;
}

char *less_doc[] = {
    "Show files, or standard input, a screen at a time, backward and forward.",
    "",
    "    less [OPTION]... [+COMMAND] [FILE]...",
    "",
    "Options:",
    "  -?, --help                 show this help; h does so while reading",
    "  -a, --search-skip-screen   start searches after the screen shown",
    "  -A, --SEARCH-SKIP-SCREEN   start searches after the target line",
    "  -b, --buffers=N            accepted; it changes nothing here",
    "  -B, --auto-buffers         accepted; it changes nothing here",
    "  -c, --clear-screen         draw from the top instead of scrolling",
    "  -d, --dumb                 no warning about a terminal that is too simple",
    "  -D, --color=XCOLOR         the color of part X: N numbers, P prompt, E messages,",
    "                             C control characters, S matches, R rscroll mark,",
    "                             d bold, u underline, s standout text",
    "  -e, --quit-at-eof          quit when moving past the end a second time",
    "  -E, --QUIT-AT-EOF          quit at the first end of the input",
    "  -f, --force                open directories and binary files without asking",
    "  -F, --quit-if-one-screen   quit at once if everything fits on one screen",
    "  -g, --hilite-search        highlight only the match the search went to",
    "  -G, --HILITE-SEARCH        highlight no matches",
    "  -h, --max-back-scroll=N    scroll back at most N rows; else draw the screen",
    "  -i, --ignore-case          ignore case unless the pattern has a capital",
    "  -I, --IGNORE-CASE          always ignore case",
    "  -j, --jump-target=N        row on which lines looked for are put; .5 is half way",
    "  -J, --status-column        mark matches, marks and new lines at the left edge",
    "  -k, --lesskey-file=FILE    read key bindings from FILE",
    "  -K, --quit-on-intr         Ctrl-C quits with status 2",
    "  -L, --no-lessopen          do not use LESSOPEN",
    "  -m, --long-prompt          prompt with the percentage",
    "  -M, --LONG-PROMPT          prompt with the line numbers as well",
    "  -n, --line-numbers         no line numbers",
    "  -N, --LINE-NUMBERS         show the number before each line",
    "  -o, --log-file=FILE        copy what is read from a pipe to FILE",
    "  -O, --LOG-FILE=FILE        the same, replacing FILE without asking",
    "  -p, --pattern=PATTERN      start at the first line that matches PATTERN",
    "  -P, --prompt=PROMPT        the prompt; after m, M, =, h or w that of -m, -M, =,",
    "                             the help and F",
    "  -q, --quiet, --silent      ring the bell less; -Q, --QUIET, --SILENT never",
    "  -r, --raw-control-chars    send control characters to the terminal as they are",
    "  -R, --RAW-CONTROL-CHARS    only those for colors and links",
    "  -s, --squeeze-blank-lines  show a run of blank lines as one",
    "  -S, --chop-long-lines      cut long lines at the edge instead of folding them",
    "  -t, --tag=TAG              go to TAG of the tags file",
    "  -T, --tag-file=FILE        the tags file",
    "  -u, --underline-special    send backspaces to the terminal",
    "  -U, --UNDERLINE-SPECIAL    show backspace, tab and return as ^H, ^I and ^M",
    "  -V, --version              show the version and exit",
    "  -w, --hilite-unread        highlight the first new line after a whole screen",
    "  -W, --HILITE-UNREAD        highlight it after any move of more than a line",
    "  -x, --tabs=N[,N]...        tab stops every N columns, or at the columns given",
    "  -X, --no-init              stay on the normal screen",
    "  -y, --max-forw-scroll=N    scroll forward at most N rows; else draw the screen",
    "  -z, --window=N             move by N rows; -N is the same; -z-N is N less than",
    "                             the screen",
    "  -\", --quotes=CC            the quotes for names with blanks",
    "  -~, --tilde                do not mark the rows after the end with ~",
    "  -#, --shift=N              columns the left and right arrows move",
    "      --exit-follow-on-close  end F when the program writing the pipe ends",
    "      --file-size            find the size of the input at the start",
    "      --follow-name          F follows the name when the file is replaced",
    "      --header=L[,C[,N]]     keep L lines and C columns in view, from line N on",
    "      --incsearch            search while the pattern is typed",
    "      --intr=C               another key for Ctrl-X",
    "      --lesskey-src=FILE     read key bindings from a source FILE",
    "      --line-num-width=N     columns for the line numbers",
    "      --match-shift=N        how far to shift to show a match",
    "      --modelines=N          look for an editor's tab setting in N lines",
    "      --mouse                the wheel scrolls; --MOUSE the other way round",
    "      --no-keypad            do not switch the keypad",
    "      --no-histdups          keep each search once in the history",
    "      --no-number-headers    give the header lines no number",
    "      --no-search-header-lines, --no-search-header-columns,",
    "      --no-search-headers    do not search the header",
    "      --no-vbell             no visible bell",
    "      --proc-backspace, --PROC-BACKSPACE,",
    "      --proc-return, --PROC-RETURN,",
    "      --proc-tab, --PROC-TAB  what to do with backspaces, returns and tabs",
    "      --redraw-on-quit       show the last screen again after quitting",
    "      --rscroll=C            the mark of a line that was cut",
    "      --save-marks           keep marks for the next time",
    "      --search-options=OPTS  modifiers for every search: E F K N R W",
    "      --show-preproc-errors  report a failure of LESSOPEN",
    "      --status-col-width=N   columns for -J",
    "      --status-line          color the whole line in the status column's color",
    "      --use-backslash        \\\\ quotes the next character at a prompt",
    "      --use-color            color the parts named at -D",
    "      --wheel-lines=N        lines one step of the wheel moves",
    "      --wordwrap             fold long lines between words",
    "",
    "Options may be joined (-NS) and a value may follow in the same word. Those",
    "in the variable LESS come first. -+X puts option X back to its default.",
    "+COMMAND is run at the start: +N goes to line N, +G to the end, +/PATTERN",
    "to a match, +F waits for more; ++COMMAND does so in every file.",
    "",
    "Keys:",
    "    space f  b        next, previous screen       d  u     half a screen",
    "    return j  k       next, previous row          g  G     start, end; Ng line N",
    "    right  left       sideways                    N%       to a percentage",
    "    /PATTERN ?PATTERN search forward, backward    n  N     again, the other way",
    "    &PATTERN          show only matching lines    mX  'X   set, go to mark X",
    "    :e FILE           open FILE (Tab completes)   :n  :p   next, previous file",
    "    -X  _X            change, show option X       v        edit the file",
    "    |X COMMAND        pipe text to COMMAND        !COMMAND run COMMAND",
    "    s FILE            save what came in a pipe    =  V     position, version",
    "    h                 help                        q        quit",
    "",
    "When standard output is not a terminal, or there is none to read keys",
    "from, the files are copied to standard output.",
    (char *)NULL
};

struct builtin less_struct = {
    "less",
    less_builtin,
    BUILTIN_ENABLED,
    less_doc,
    "less [OPTION]... [+COMMAND] [FILE]...",
    0
};
