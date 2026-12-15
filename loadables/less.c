/* SPDX-License-Identifier: MIT */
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
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <stdint.h>
#include <time.h>
#include <limits.h>
#include <regex.h>
#include <setjmp.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <wchar.h>
#include <sys/ioctl.h>

#include "loadables.h"
#include "unwind_prot.h"

/* Shared CSI/SS3 key decoder (arrows, PgUp/PgDn, Home/End, Delete).
 * The inline ESC-[ parser this file used to ship was replaced
 * 2026-05-18 by a single bl_read_key() call so less/more/vi/nano/top
 * share one decoder. See scripts/loadables/_bl_key/bl_key.h. */
#include "_bl_key_bl_key.h"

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

static void
bl_intr_check (void)
{
    if (bl_intr && bl_intr_jmp) siglongjmp (*bl_intr_jmp, 1);
}

/* Keys to read before the terminal's, the last one pushed first, as
   less 668's ungetcc(): a key other than RETURN, space or the interrupt
   that takes away a "(press RETURN)" message is pushed here and runs as
   the next command. They stay for the next file when less goes on to
   one. */
static int bl_unget_keys[16];
static int bl_unget_n;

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
    if (bl_unget_n > 0)
        return bl_unget_keys[--bl_unget_n];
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
    for (size_t i = 0; i < ls->n; i++)
        free (ls->v[i]);
    free (ls->v);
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
bl_copy_stream (FILE *f)
{
    /* Redirected plain output needs neither a line index nor one allocation
       per line. Bound memory use independently of the length of the input. */
    unsigned char buf[65536];
    clearerr (f);
    for (;;) {
        size_t n = fread (buf, 1, sizeof buf, f);
        int read_errno = errno;
        QUIT;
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
static int bl_pending_tty = -1, bl_pending_cols = 80;
static int bl_pending_keyed, bl_pending_cut;

static void bl_write (int fd, const char *s);

/* less 668's message while it waits for input, cut to one row of COLS. */
static const char *
bl_waiting_text (int cols)
{
    static char text[64];
    static const char say[] = "Waiting for data... (^X or interrupt to abort)";
    int fit = cols > 1 && cols <= (int) sizeof say ? cols - 1 : (int) sizeof say - 1;
    snprintf (text, sizeof text, "%.*s", fit, say);
    return text;
}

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
/* A blocking wait says it is waiting after this long, as less 668. */
#define BL_FILL_SAY_MS 1000

/* Read the pending input until LS has WANT lines or the input ends,
   waiting for it as WAIT_MS says; without CAN_READ only the lines
   already read ahead are taken. Input that is not there yet is waited
   for with poll(), watching the terminal (BL_PENDING_TTY) as well:
   - an interrupt, or ^X while blocking, ends the input where it is;
   - another key while blocking is pushed back to run next, and the
     read stops (BL_PENDING_KEYED);
   - keys typed during a timed wait are left to be read after it.
   A non-blocking input is waited for in the same way. -1 on an error. */
static int
bl_fill_wait (bl_lines *ls, size_t want, int can_read, int wait_ms)
{
    int said = 0, tty = wait_ms < 0 ? bl_pending_tty : -1;
    struct timespec t0;
    clock_gettime (CLOCK_MONOTONIC, &t0);
    bl_pending_keyed = 0;
    while (bl_pending_fd >= 0 && ls->n < want)
    {
        if (bl_intr) return bl_pending_stop (ls);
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
            timeout = BL_FILL_SAY_MS;
        int ready = poll (pfd, tty >= 0 ? 2 : 1, timeout);
        if (ready < 0)
        {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        if (ready == 0)
        {
            if (wait_ms >= 0) return 0;
            if (tty < 0 || said) continue;
            /* Still nothing: say so on the prompt's row. */
            bl_write (tty, "\r\033[K\033[7m");
            bl_write (tty, bl_waiting_text (bl_pending_cols));
            bl_write (tty, "\033[m");
            said = 1;
            continue;
        }
        if (tty >= 0 && pfd[1].revents)
        {
            if (!(pfd[1].revents & POLLIN)) { tty = -1; continue; }   /* the terminal went away */
            int k = bl_less_tty_key (tty);
            if (k == BL_KEY_INTR || k == 0x18)
            {
                bl_intr = k == BL_KEY_INTR;
                return bl_pending_stop (ls);
            }
            bl_unget_after (k);
            /* While input keeps coming, only q stops the reading. */
            if (!pfd[0].revents || k == 'q' || k == 'Q' || k == BL_KEY_NONE)
            {
                bl_pending_keyed = 1;
                return 0;
            }
            continue;
        }
        ssize_t got = read (bl_pending_fd, bl_pending_buf + bl_pending_len, 65536);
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
        ssize_t got = read (bl_pending_fd, buf, sizeof buf);
        if (got < 0 && errno == EINTR) { if (bl_intr) break; continue; }
        if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        {
            /* A non-blocking input: wait for more of it. */
            struct pollfd pfd = { .fd = bl_pending_fd, .events = POLLIN };
            if (poll (&pfd, 1, -1) < 0 && errno != EINTR) { rc = -1; break; }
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

/* Run COMMAND with the first %s replaced by NAME (and the second by NAME2),
   each single-quoted, and collect its standard output. Its wait status
   goes to *STATUS when that is set. */
static char *
bl_lessopen_run (const char *fmt, const char *name, const char *name2, size_t *len, int *status)
{
    size_t cap = strlen (fmt) + 4 * (strlen (name) + (name2 ? strlen (name2) : 0)) + 16;
    char *cmd = malloc (cap), *o = cmd;
    if (!cmd) return NULL;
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
        } else *o++ = *p;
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
    FILE *pf = popen (cmd, "r");
    free (cmd);
    if (!pf) { sigaction (SIGCHLD, &chld_save, NULL); return NULL; }
    size_t n = 0, bcap = 4096;
    char *buf = malloc (bcap);
    for (;;) {
        if (!buf) break;
        if (n == bcap) {
            char *g = realloc (buf, bcap * 2);
            if (!g) { free (buf); buf = NULL; break; }
            buf = g; bcap *= 2;
        }
        size_t got = fread (buf + n, 1, bcap - n, pf);
        if (!got) break;
        n += got;
    }
    int st = pclose (pf);
    sigaction (SIGCHLD, &chld_save, NULL);
    if (status) *status = st;
    *len = n;
    return buf;
}

/* The wait status of the last LESSOPEN "|" preprocessor, for
   --show-preproc-errors (r93-a2-004). */
static int bl_preproc_status;

/* -L / --no-lessopen: LESSOPEN is ignored for the files opened while it
   is set (r90-a2-004). Reset by each less invocation. */
static int bl_no_lessopen;

/* less's input preprocessor: LESSOPEN="|cmd %s" (or "||cmd %s") supplies the
   input on the command's output, "cmd %s" names a replacement file, cleaned
   up by LESSCLOSE. Returns 1 when PATH was handled, 0 to read it directly. */
static int
bl_lessopen (const char *path, bl_lines *ls, int *rc)
{
    const char *lo = getenv ("LESSOPEN");
    if (bl_no_lessopen || !lo || !*lo || getenv ("LESSSECURE") || !strcmp (path, "-")) return 0;
    int pipe_form = 0;
    while (*lo == '|') { pipe_form++; lo++; }
    size_t len = 0;
    int status = 0;
    char *out = bl_lessopen_run (lo, path, NULL, &len, &status);
    if (!out) return 0;
    if (pipe_form) {
        bl_preproc_status = status > 0 ? status : 0;
        if (len == 0 && pipe_form == 1) { free (out); return 0; }
        FILE *f = len ? fmemopen (out, len, "r") : NULL;
        *rc = f ? (ls ? bl_read_stream (f, ls) : bl_copy_stream (f)) : 0;
        if (f) fclose (f);
        free (out);
        return 1;
    }
    while (len && (out[len - 1] == '\n' || out[len - 1] == '\r')) len--;
    out[len] = '\0';
    if (!len) { free (out); return 0; }
    FILE *f = fopen (out, "r");
    if (!f) { free (out); return 0; }
    *rc = ls ? bl_read_stream (f, ls) : bl_copy_stream (f);
    fclose (f);
    const char *lc = getenv ("LESSCLOSE");
    if (lc && *lc) {
        size_t junk;
        free (bl_lessopen_run (lc, path, out, &junk, NULL));
    }
    free (out);
    return 1;
}

/* A directory is not an error on stderr. less 668 prints "PATH is a
   directory" on stdout, and copying to a pipe it succeeds; -f prints
   "read error" the same way.
   Returns 1 when the operand was a directory and has been reported. */
static int
bl_less_skip_directory (const char *path, int force)
{
    struct stat st;
    if (!path || !strcmp (path, "-")) return 0;
    if (stat (path, &st) != 0 || !S_ISDIR (st.st_mode)) return 0;
    if (force)
        fputs ("read error\n", stdout);
    else
        fprintf (stdout, "%s is a directory\n", path);
    return 1;
}

static int
bl_read_file_operand (const char *path, bl_lines *ls, FILE **follow)
{
    int pre_rc = 0;
    bl_preproc_status = 0;
    if (bl_lessopen (path, ls, &pre_rc)) return pre_rc;
    FILE *f = !strcmp (path, "-") ? stdin : fopen (path, "r");
    if (!f)
    {
        /* less(1)'s nonterminal copy path writes file-open diagnostics
           into the output stream and continues with a successful status.
           An actual failure writing that diagnostic still fails. */
        if (!ls)
            return fprintf (stdout, "%s: %s\n", path, strerror (errno)) < 0 ? -1 : 0;
        fprintf (stderr, "%s: %s\n", path, strerror (errno));
        return -1;
    }
    /* QUIT in the copy loop can unwind past this caller. Borrowed stdin
       remains the shell's responsibility; only owned operands are closed. */
    if (f != stdin) {
        begin_unwind_frame ("less input");
        add_unwind_protect (bl_close_input, f);
    }
    int rc = ls ? bl_read_stream (f, ls) : bl_copy_stream (f);
    int read_errno = errno;
    if (f != stdin) {
        struct stat st;
        if (follow && rc == 0 && fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode)) {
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
    const char *s = getenv (var);
    if (!s || !*s) return actual;
    long v = strtol (s, NULL, 10);
    if (v < 0) v += actual;
    return v > 0 && v < 100000 ? (int) v : actual;
}

static int
bl_term_rows (void)
{
    struct winsize ws;
    int total = ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 ? (int) ws.ws_row : 24;
    total = bl_env_size ("LESS_LINES", total);
    return total > 1 ? total - 1 : 1;
}

static int
bl_term_cols (void)
{
    struct winsize ws;
    int cols = ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 ? (int) ws.ws_col : 80;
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

/* Return non-zero when every byte of s is an ASCII digit. Mirrors
   more's bm_str_is_num for G02 option-parity: `-n` rejects
   non-numeric and signed arguments instead of silently falling back
   to the default via atoi() returning 0. */
static int
bl_str_is_num (const char *s)
{
    if (!s || !*s) return 0;
    while (*s) { if (!isdigit ((unsigned char) *s)) return 0; s++; }
    return 1;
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

/* Options, from LESS and then the command line, as less(1) reads them. */
typedef struct {
    int rows, chop, numbers, quit_if_one;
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
    int wheel_lines;       /* --wheel-lines: lines per wheel step, 0 for 1 */
    int rscroll;           /* --rscroll: marks a chopped line; 0 is '>', '-' none */
    int hilite;            /* 0 every match, 'g' the found one, 'G' none */
    int jump;              /* -j N: the target line (from the bottom if < 0) */
    double jump_frac;      /* -j .N: the target as a fraction of the screen */
    char *lesskey;         /* --lesskey-src FILE */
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
/* Columns a folded line may use on the page's last rows (a4-131). */
static int bl_row_room;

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
} bl_out;

/* Set while a line is measured: nothing is written, columns are counted. */
static int bl_measuring;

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
            if (fg > 255) return -1;
            n += (size_t) snprintf (out + n, sz - n, "\033[38;5;%ldm", fg);
            spec = end;
        }
        if (*spec == '.')
        {
            if (!isdigit ((unsigned char) spec[1])) return -1;
            long bg = strtol (spec + 1, &end, 10);
            if (bg > 255) return -1;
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
    if (!bl_use_color || bl_dumb) { bl_use_color = 0; return; }
    for (int i = 0; i < BL_NCOL; i++)
        if (!bl_col_spec[i][0] || bl_color_sgr (bl_col_spec[i], bl_col_sgr[i], sizeof bl_col_sgr[i]) < 0)
            bl_color_sgr (bl_col_default[i], bl_col_sgr[i], sizeof bl_col_sgr[i]);
    static const int parts[] = { BL_COL_C, BL_COL_S, BL_COL_R };
    for (int i = 0; i < 3; i++)
    {
        strcpy (bl_attr_on[BL_ATTR_CTRL + i], bl_col_sgr[parts[i]]);
        snprintf (bl_attr_off[BL_ATTR_CTRL + i], sizeof bl_attr_off[0], "\033[m%s",
                  bl_attr_off[BL_ATTR_STANDOUT]);
    }
}

/* -D x COLOR: x is d (bold), u (underline) or s (standout); COLOR is
   [+]FG[.BG]. With + the colour is added to the attribute. The letters
   of --use-color's parts keep their colour for bl_color_finish; less's
   other colour letters are accepted. */
static void
bl_set_color (const char *spec)
{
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
    for (int i = 1; i < 4; i++)
        for (int k = 0; k < 2; k++)
        {
            char var[32];
            snprintf (var, sizeof var, "LESS_TERMCAP_%s", names[i][k]);
            const char *v = getenv (var);
            if (v && strlen (v) < 64) strcpy (k ? bl_attr_off[i] : bl_attr_on[i], v);
        }
    const char *term = getenv ("TERM");
    bl_dumb = !term || !*term || !strcmp (term, "dumb") || !strcmp (term, "unknown");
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

/* The columns -N's numbers take before a line, with their space. */
static int
bl_number_cols (const bl_less_opts *o)
{
    return o->numbers ? o->numwidth + 1 : 0;
}

static void
bl_attr (bl_out *w, int attr)
{
    if (!bl_use_color && attr > BL_ATTR_STANDOUT) attr = BL_ATTR_STANDOUT;
    int highlight = bl_hl_now && (attr == BL_ATTR_BOLD || attr == BL_ATTR_UNDERLINE);
    int search = bl_use_color ? BL_ATTR_SEARCH : BL_ATTR_STANDOUT;
    if ((w->attr == attr && w->highlight == highlight) || bl_measuring) return;
    if (w->highlight) fputs (bl_attr_off[search], stdout);
    if (w->attr > 0 && w->attr < BL_NATTR) fputs (bl_attr_off[w->attr], stdout);
    if (attr > 0 && attr < BL_NATTR) fputs (bl_attr_on[attr], stdout);
    if (highlight) fputs (bl_attr_on[search], stdout);
    w->highlight = highlight;
    w->attr = attr;
}

/* Write N bytes taking WIDTH columns in attribute ATTR; with -S nothing
   past the screen's width is written. */
static void
bl_emit (bl_out *w, const char *s, size_t n, int width, int attr)
{
    if (w->full) return;
    if (w->skip > 0 && w->pos >= w->keep) { w->skip = w->skip > width ? w->skip - width : 0; w->pos += width; return; }
    if (w->room > 0 && w->col + width > w->room) { w->full = 1; return; }
    if (bl_hl_now && attr == BL_ATTR_NONE) attr = BL_ATTR_SEARCH;
    if (bl_osc8_now && attr == BL_ATTR_NONE) attr = BL_ATTR_STANDOUT;
    bl_attr (w, attr);
    if (!bl_measuring) fwrite (s, 1, n, stdout);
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
        int n = bl_osc8_link (ls->v[line], ls->len[line], -1, NULL, NULL, NULL, NULL);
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
   (r79-a2-009). */
static int
bl_chopping (const bl_less_opts *o)
{
    return o->chop || bl_shift > 0;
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

/* Search the displayed glyphs of nroff overstrikes. For highlighting,
   map each boundary in the compacted text back to the source bytes. */
static size_t
bl_search_text (char *text, const bl_less_opts *o, size_t *offset)
{
    size_t len = strlen (text), out = 0;
    for (size_t i = 0; i < len; ) {
        int width;
        size_t a = bl_glyph (text + i, len - i, o->charset, &width);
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

/* The byte ranges of LINE[0..LEN) that PAT matches, at most MAX of them,
   for highlighting. A pattern that finds non-matching lines (^N, !) has no
   ranges. */
static int
bl_match_ranges (const char *line, size_t len, const char *pat, int icase,
                 size_t *from, size_t *to, int max, const bl_less_opts *o)
{
    static regex_t re;
    static char *re_pat;
    static int re_fold, re_ok;
    int literal = 0, n = 0;
    for (;; pat++)
    {
        if (*pat == 0x0e || *pat == '!') return 0;
        else if (*pat == 0x12) literal = 1;
        else break;
    }
    if (!*pat) return 0;
    int fold = icase == 2;
    if (icase == 1)
    {
        fold = 1;
        for (const char *p = pat; *p; p++)
            if (isupper ((unsigned char) *p)) { fold = 0; break; }
    }
    char *text = strndup (line, len);
    if (!text) return 0;
    size_t *offset = NULL;
    len = strlen (text);
    if (bl_overstrikes (o) && strchr (text, '\b')) {
        offset = calloc (len + 1, sizeof *offset);
        if (!offset) { free (text); return 0; }
        len = bl_search_text (text, o, offset);
    }
    if (!literal && (!re_pat || strcmp (re_pat, pat) || re_fold != fold))
    {
        if (re_pat && re_ok) regfree (&re);
        free (re_pat);
        re_pat = strdup (pat);
        re_fold = fold;
        re_ok = regcomp (&re, pat, REG_EXTENDED | (fold ? REG_ICASE : 0)) == 0;
    }
    size_t at = 0;
    while (n < max && at <= len)
    {
        size_t s0, e0;
        if (!literal && re_ok)
        {
            regmatch_t m;
            if (regexec (&re, text + at, 1, &m, at ? REG_NOTBOL : 0) != 0) break;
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

/* Is backspace, tab or carriage return (PROC, one of o->proc_*)
   processed rather than shown in caret notation? (r93-a2-002) */
static int
bl_processed (const bl_less_opts *o, int proc)
{
    return proc ? proc == 1 : !o->uspecial;
}

static int
bl_render_line (const char *line, size_t linelen, const bl_less_opts *o, size_t lineno,
                size_t fileno, int cols)
{
    int prefix = 0;
    /* --no-number-headers: the header lines have no number, and the
       first line after them is line 1, as in less 668 (r92-a2-007). */
    size_t headers = o->no_number_headers && o->header > 0 ? (size_t) o->header : 0;
    if (o->numbers && fileno < headers)
    {
        prefix = bl_number_cols (o);
        if (!bl_measuring) printf ("%*s", prefix, "");
    }
    else if (o->numbers)
        prefix = bl_print_number (fileno + 1 - headers, o->numwidth, bl_measuring);
    int room = cols > prefix ? cols - prefix : cols;
    size_t len = linelen;
    if (len && line[len - 1] == '\n') len--;
    /* Measuring a line keeps -S's room only when -S is set. */
    int chop = bl_measuring ? o->chop : bl_chopping (o);
    bl_out w = { BL_ATTR_NONE, 0, 0, chop ? room : bl_measuring ? 0 : bl_row_room, 0, chop ? bl_shift : 0,
                 0, chop && bl_shift > 0 ? o->header_cols : 0 };
    int link_seen = 0, link_no = 0, marker = 0;
    char buf[16];
    /* A chopped line that goes on past the screen ends with the rscroll
       character in standout (a4-119). */
    if (chop && !bl_measuring && o->rscroll != '-' && room > 1)
    {
        bl_less_opts whole = *o;
        whole.chop = 0;
        whole.numbers = 0;
        bl_measuring = 1;
        int width = bl_render_line (line, linelen, &whole, lineno, fileno, cols);
        bl_measuring = 0;
        if (width - bl_shift > room)
        {
            marker = o->rscroll ? o->rscroll : '>';
            w.room = room - 1;
        }
    }
    size_t hl_from[64], hl_to[64];
    int hl_n = 0, hl_k = 0;
    if (bl_hl_pat && !bl_measuring && (bl_hl_line == SIZE_MAX || bl_hl_line == lineno))
        hl_n = bl_match_ranges (line, len, bl_hl_pat, bl_hl_icase, hl_from, hl_to, 64, o);
    /* --wordwrap: a word that would run past the screen's edge starts on
       the next row, and the spaces that do not fit at the end of a row
       are dropped; leading spaces stay, and a word wider than the screen
       is folded where it reaches the edge, as in less 668 (r81-a2-009).
       The rest of the row is filled with spaces, so the terminal's own
       wrap still moves to the next row and the columns count the rows. */
    int wrap = o->wordwrap && !chop && cols > 0, seen_word = 0;
    /* -u: whether the last character was shown as ^X, <XX> or an escape
       sequence, and whether a backspace went to the terminal. */
    int last_ctl = 0, raw_bs = 0;
    for (size_t i = 0; i < len && !w.full; )
    {
        unsigned char c = (unsigned char) line[i];
        int was_ctl = last_ctl;
        last_ctl = 0;
        if (wrap)
        {
            int at = (prefix + w.col) % cols;
            if (c == ' ' || c == '\t')
            {
                if (seen_word && at == 0 && w.col > 0) { i++; continue; }
            }
            else
            {
                if (seen_word && at > 0 && (line[i - 1] == ' ' || line[i - 1] == '\t'))
                {
                    size_t e = i;
                    while (e < len && line[e] != ' ' && line[e] != '\t') e++;
                    if (at + 8 * (e - i) > (size_t) cols)
                    {
                        bl_less_opts word = *o;
                        word.chop = word.numbers = word.wordwrap = 0;
                        int was = bl_measuring, in_link = bl_osc8_now;
                        bl_measuring = 1;
                        int width = bl_render_line (line + i, e - i, &word, lineno, fileno, cols);
                        bl_measuring = was;
                        bl_hl_now = 0;
                        bl_osc8_now = in_link;
                        for (int k = at; width > 0 && k < cols && at + width > cols && !w.full; k++)
                            bl_emit (&w, " ", 1, 1, BL_ATTR_NONE);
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
                raw_bs = 1;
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
            /* Stops count from the start of the line, so a line scrolled
               sideways (-S) gets spaces: the terminal's own stops would
               fall elsewhere. */
            int next = bl_next_tab (o, w.pos);
            if (o->tabs > 0 || w.skip > 0 || w.pos != w.col || raw_bs)
                while (!w.full && w.pos < next) bl_emit (&w, " ", 1, 1, BL_ATTR_NONE);
            else
                bl_emit (&w, "\t", 1, next - w.pos, BL_ATTR_NONE);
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
                    if (!bl_measuring) fwrite (line + i, 1, end - i, stdout);
                    if (kind == 'o')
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
        char m = (char) marker;
        bl_attr (&w, BL_ATTR_RSCROLL);
        fwrite (&m, 1, 1, stdout);
        w.col++;
    }
    bl_attr (&w, BL_ATTR_NONE);
    if (bl_measuring) return prefix + w.col;
    if (o->rawctl == 'R' && !bl_dumb)
    {
        /* less 668 resets the attributes, and closes any hyperlink. */
        fputs ("\033[m", stdout);
        if (link_seen) fputs ("\033]8;;\033\\", stdout);
    }
    putchar ('\n');
    return prefix + w.col;
}

/* Screen rows line I takes: long lines fold onto further rows unless -S. */
static int
bl_line_rows (const bl_lines *ls, size_t i, const bl_less_opts *o, int cols)
{
    if (bl_chopping (o) || cols <= 0) return 1;
    bl_measuring = 1;
    int width = bl_render_line (ls->v[i], ls->len[i], o, i, BL_FILE_LINE (ls, i), cols);
    bl_measuring = 0;
    return width <= cols ? 1 : (width + cols - 1) / cols;
}

/* The top line that shows the end of the input on the last page. */
static size_t
bl_end_top (const bl_lines *ls, int rows, const bl_less_opts *o, int cols)
{
    size_t top = ls->n;
    int used = 0;
    while (top > 0)
    {
        int r = bl_line_rows (ls, top - 1, o, cols);
        if (used + r > rows) break;
        used += r;
        top--;
    }
    return top < ls->n ? top : (ls->n ? ls->n - 1 : 0);
}

/* How many lines from TOP fit in ROWS screen rows (at least one). */
static size_t
bl_page_lines (const bl_lines *ls, size_t top, int rows, const bl_less_opts *o, int cols)
{
    size_t n = 0;
    int used = 0;
    while (top + n < ls->n)
    {
        int r = bl_line_rows (ls, top + n, o, cols);
        if (used + r > rows && n) break;
        used += r;
        n++;
        if (used >= rows) break;
    }
    return n;
}

/* With -S, the sideways shift that shows the first match of PAT on LINE
   (r92-a2-006), as less 668 does: none when the match ends within the
   first screen, the current one when it is already in view, the end of
   the line when the match is on its last screen, else a shift that puts
   the match --match-shift columns (half the screen) from the left edge.
   A match that ends the line counts as not on its last screen, as in
   less 668. BODY is the columns lines are drawn in, COLS the screen's. */
static int
bl_match_shift (const char *line, size_t linelen, const char *pat, const bl_less_opts *o,
                int body, int cols)
{
    size_t from, to, len = linelen;
    if (len && line[len - 1] == '\n') len--;
    if (bl_match_ranges (line, len, pat, o->icase, &from, &to, 1, o) != 1) return bl_shift;
    bl_less_opts plain = *o;
    plain.chop = plain.numbers = plain.wordwrap = 0;
    bl_measuring = 1;
    int start = bl_render_line (line, from, &plain, 0, 0, cols);
    int end = bl_render_line (line, to, &plain, 0, 0, cols);
    int whole = bl_render_line (line, len, &plain, 0, 0, cols);
    bl_measuring = 0;
    int swidth = body - bl_number_cols (o) - (o->rscroll != '-' ? 1 : 0);
    if (swidth < 1) swidth = 1;
    if (end < swidth) return 0;
    if (start > bl_shift && end < bl_shift + swidth) return bl_shift;
    if (to < len && start >= whole - swidth) return whole - swidth;
    int ms = o->match_shift_frac > 0 ? (int) (cols * o->match_shift_frac)
           : o->match_shift >= 0 ? o->match_shift : cols / 2;
    return start < ms ? 0 : start - ms;
}

/* The charset less(1) would choose: LESSCHARSET, else the locale's. */
static int
bl_less_charset (void)
{
    const char *cs = getenv ("LESSCHARSET");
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
    static regex_t re;
    static char *re_pat;
    static int re_fold, re_ok;
    int icase = o->icase;
    int invert = 0, literal = 0;
    for (;; pat++)
    {
        if (*pat == 0x0e || *pat == '!') invert = 1;
        else if (*pat == 0x12) literal = 1;
        else break;
    }
    int fold = icase == 2;
    if (icase == 1)
    {
        fold = 1;
        for (const char *p = pat; *p; p++)
            if (isupper ((unsigned char) *p)) { fold = 0; break; }
    }
    char *plain = NULL;
    if (bl_overstrikes (o) && strchr (line, '\b') && (plain = strdup (line))) {
        bl_search_text (plain, o, NULL);
        line = plain;
    }
    int hit;
    if (literal || !*pat)
    {
        hit = bl_search_literal (line, pat, fold) != NULL;
    }
    else
    {
        if (!re_pat || strcmp (re_pat, pat) || re_fold != fold)
        {
            if (re_pat && re_ok) regfree (&re);
            free (re_pat);
            re_pat = strdup (pat);
            re_fold = fold;
            re_ok = regcomp (&re, pat, REG_EXTENDED | REG_NOSUB | (fold ? REG_ICASE : 0)) == 0;
        }
        /* The line's newline is not part of it: "$" matches before it. */
        size_t len = strlen (line);
        char *copy = len && line[len - 1] == '\n' ? strndup (line, len - 1) : NULL;
        const char *text = copy ? copy : line;
        hit = re_ok ? regexec (&re, text, 0, NULL, 0) == 0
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

static int
bl_find (const bl_lines *ls, const char *pat, size_t from, int reverse, size_t *hit, const bl_less_opts *o)
{
    if (!pat || !*pat || ls->n == 0) return 0;
    if (reverse)
    {
        size_t i = from >= ls->n ? ls->n - 1 : from;
        for (;;)
        {
            if (bl_search_match (ls->v[i], pat, o)) { *hit = i; return 1; }
            if (i == 0) break;
            i--;
        }
        return 0;
    }
    for (size_t i = from; i < ls->n; i++)
        if (bl_search_match (ls->v[i], pat, o)) { *hit = i; return 1; }
    return 0;
}

/* Find the COUNT-th match of PAT for a search typed (REPEAT 0) or repeated
   with n, N or an empty pattern (REPEAT 1), as less 668 starts them: a new
   search starts at the screen's top line going forward and its bottom line
   going back; a repeated one just after or before the target line AT; with
   -a both skip the lines on the screen. */
static int
bl_search (const bl_lines *ls, const bl_less_opts *o, const char *pat, int reverse,
           int repeat, size_t top, size_t shown, size_t at, size_t count, size_t *hit)
{
    size_t from;
    if (o->search_how == 1) {
        if (reverse && top == 0) return 0;
        from = reverse ? top - 1 : top + shown;
    } else if (o->search_how == 0 && !repeat)
        from = reverse ? top + (shown ? shown - 1 : 0) : top;
    else {
        if (reverse && at == 0) return 0;
        from = reverse ? at - 1 : at + 1;
    }
    for (size_t k = count ? count : 1; ; ) {
        if (!bl_find (ls, pat, from, reverse, hit, o)) return 0;
        if (--k == 0) return 1;
        if (reverse && *hit == 0) return 0;
        from = reverse ? *hit - 1 : *hit + 1;
    }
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
                int repeat, size_t top, size_t shown, size_t at, size_t count, size_t *hit,
                int wrap, int *wrapped)
{
    *wrapped = 0;
    if (bl_search (ls, o, pat, reverse, repeat, top, shown, at, count, hit)) return 1;
    if (!wrap || !ls->n || !bl_find_count (ls, o, pat, reverse ? ls->n - 1 : 0, reverse, count, hit))
        return 0;
    *wrapped = 1;
    return 1;
}

/* Read only as far as a search needs. Check newly completed lines before
   waiting for another read, even if a slow producer leaves the pipe open. */
static int
bl_fill_search (bl_lines *ls, const bl_less_opts *o, const char *pat, int reverse, int wrap,
                int first, int repeat, size_t top, size_t shown, size_t at, size_t count, int *open)
{
    if (bl_pending_fd < 0) return 0;
    if (reverse)
    {
        size_t hit;
        if (first || (wrap && !bl_search (ls, o, pat, 1, repeat, top, shown, at, count, &hit)))
            return bl_fill_all (ls, open);
        return 0;
    }
    size_t from = first ? 0 : o->search_how == 1 ? top + shown
                            : o->search_how == 0 && !repeat ? top : at + 1;
    size_t left = count ? count : 1;
    for (;;)
    {
        while (from < ls->n)
            if (bl_search_match (ls->v[from++], pat, o) && --left == 0) {
                /* Search highlighting can discover EOF beyond the match.
                   Finish a closed pipe without waiting on a live writer. */
                struct pollfd pfd = { .fd = bl_pending_fd, .events = POLLIN };
                if (bl_pending_fd >= 0 && poll (&pfd, 1, 0) > 0 && (pfd.revents & POLLHUP)
                    && bl_fill_wait (ls, SIZE_MAX, 1, 0) < 0)
                    return -1;
                if (bl_pending_fd < 0) *open = 0;
                return 0;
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
bl_hist_add (const char *pat)
{
    if (!pat || !*pat) return;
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
    const char *v = getenv ("LESSHISTFILE"), *home = getenv ("HOME");
    char *path = NULL;
    struct stat st;
    if (getenv ("LESSSECURE")) return NULL;
    if (v && *v)
        return strcmp (v, "-") && strcmp (v, "/dev/null") ? strdup (v) : NULL;
    if (home && *home)
    {
        if (asprintf (&path, "%s/.lesshst", home) < 0) return NULL;
        if (access (path, F_OK) == 0) return path;
        free (path);
        path = NULL;
    }
    if ((v = getenv ("XDG_STATE_HOME")) && *v)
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
        else if (search && line[0] == '"') bl_hist_add (line + 1);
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
    char *rest = NULL;
    size_t restlen = 0;
    FILE *old = fopen (path, "r");
    FILE *keep = open_memstream (&rest, &restlen);
    if (old && keep)
    {
        char line[1024];
        int skip = 1;
        while (fgets (line, sizeof line, old))
        {
            if (line[0] == '.')
                skip = !strcmp (line, ".search\n") || !strcmp (line, ".less-history-file:\n")
                       || (bl_marks_dirty && !strcmp (line, ".mark\n"));
            if (!skip) fputs (line, keep);
        }
    }
    if (old) fclose (old);
    if (keep) fclose (keep);
    FILE *fp = fopen (path, "w");
    free (path);
    if (fp)
    {
        fchmod (fileno (fp), 0600);
        fputs (".less-history-file:\n.search\n", fp);
        for (int i = 0; i < bl_hist_n; i++)
            fprintf (fp, "\"%s\n", bl_hist[i]);
        if (rest) fwrite (rest, 1, restlen, fp);
        if (bl_marks_dirty)
        {
            fputs (".mark\n", fp);
            for (int m = 0; m < 26; m++)
                if (bl_pmark[m].file)
                    fprintf (fp, "m %c 1 %zu %s\n", 'a' + m, bl_pmark[m].pos, bl_pmark[m].file);
        }
        fclose (fp);
    }
    free (rest);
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

static int
bl_prompt_edit (int tty, const char *label, char *buf, size_t bufsz, int hist)
{
    if (bufsz == 0) return -1;
    size_t n = 0, cur = 0;
    int hi = bl_hist_n;
    buf[0] = '\0';
    char *hooked = bl_edit_hook ? calloc (1, bufsz) : NULL;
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
        if (!ea && c == BL_KEY_ESC && bl_key_pending ())
        {
            int k = bl_less_key (tty);
            ea = k > 0 && k < 128 ? bl_editmap_esc[k] : 0;
            if (!ea)
            {
                c = k == 'h' ? BL_KEY_LEFT : k == 'l' ? BL_KEY_RIGHT : k == '0' ? BL_KEY_HOME
                  : k == '$' ? BL_KEY_END : k == 'x' ? BL_KEY_DEL : BL_KEY_NONE;
                if (c == BL_KEY_NONE) continue;
            }
        }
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
                /* invalid, and the completion actions, which have no
                   file names to complete here, do nothing. */
                continue;
            }
        }
        if (c == BL_KEY_ESC) { n = cur = 0; break; }
        /* At the start of a search pattern ^W (wrap) and ^F (first file)
           are modifiers, not editing keys (r93-a2-005, r93-a2-006), and so
           is ^S, which picks a sub-pattern (r94-a2-009). */
        int at_mods = hist && (c == 0x17 || c == 0x06 || c == 0x13);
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
            if (!hist) continue;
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
            || (c < 0x20 && c != 0x0e && c != 0x12 && c != 0x05 && c != 0x0b && !at_mods)) continue;
        if (n + 1 >= bufsz) continue;
        memmove (buf + cur + 1, buf + cur, n - cur);
        buf[cur++] = (char) c;
        n++;
    }
    free (hooked);
    buf[n] = '\0';
    bl_write (tty, "\r\n");
    return 0;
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

/* The prompt: ":" (the file name first), -m adds the percentage, -M the
   line range and line count too, and "(END)" at the end of the input.
   Written into OUT (SZ bytes). */
static void
bl_show_prompt (char *out, size_t sz, const bl_lines *ls, size_t top, int rows,
                const bl_less_opts *o, const char *name, int first_prompt)
{
    size_t last = top + (size_t) rows < ls->n ? top + (size_t) rows : ls->n;
    int at_end = ls->n - top <= (size_t) rows;
    if (!o->prompt)
    {
        if (first_prompt && name)
            snprintf (out, sz, "%s%s", name, at_end ? " (END)" : "");
        else
            snprintf (out, sz, "%s", at_end ? "(END)" : ":");
        return;
    }
    /* -M always names the file; -m only on a file's first prompt. */
    const char *shown = name && (o->prompt == 'M' || first_prompt) ? name : "";
    /* %pB: the byte just past the bottom line, in the input's size. */
    unsigned pct = bl_percent (bl_bytes (ls, last), bl_bytes (ls, ls->n));
    char tail[32] = "";
    if (!at_end || o->prompt == 'm')
    {
        if (at_end) snprintf (tail, sizeof tail, "(END)");
        else snprintf (tail, sizeof tail, "%u%%", pct);
    }
    if (o->prompt == 'M')
        snprintf (out, sz, "%s%slines %zu-%zu/%zu %s%s", shown, *shown ? " " : "",
                  top + 1, last, ls->n, at_end ? "(END)" : "", tail);
    else
        snprintf (out, sz, "%s%s%s", shown, *shown ? " " : "", tail);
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
                : where == 'm' && c->middle ? c->middle : c->top;
    size_t byte = where == 'b' ? c->bbottom : where == 'B' ? c->bnext : c->btop;
    /* An empty input has no lines, so no line or page numbers, and no
       pages: %D is 0 (r99-a2-019). */
    int empty = c->lines_known && !c->lines;
    switch (k)
    {
    case 'l': return empty ? -1 : (long long) line;
    case 'L': return c->lines_known && !empty ? (long long) c->lines : -1;
    case 'b': return (long long) byte;
    case 'B': case 's': return c->lines_known ? (long long) c->bytes : -1;
    case 'p': return c->bytes ? (long long) bl_percent (byte, c->bytes) : -1;
    case 'P': return c->plines ? (long long) bl_percent (line, c->plines) : -1;
    /* %d/%D: the page a line is on, as less 668 counts pages of
       screen height less one (and the header lines) lines; %D is the
       page of the last line, 0 for an empty input (r99-a2-019). */
    case 'd': return line && c->page && !empty ? (long long) ((line - 1) / c->page + 1) : -1;
    case 'D':
        if (!c->lines_known || !c->page) return -1;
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
            int len = 1, truth;
            switch (*p)
            {
            case 'a': truth = n > 0; break;
            case 'e': truth = c->at_end; break;
            case 'f': truth = c->name && *c->name; break;
            case 'n': truth = c->first; break;
            case 'x': truth = c->next != NULL; break;
            case 'm': truth = c->count > 1; break;
            /* ?L and ?D: the input's end is known (also when it is
               empty), as in less 668. */
            case 'L': case 'D': truth = c->lines_known; break;
            default: truth = bl_prompt_value (p, c, &len) > 0; break;
            }
            p += *p ? len : 0;
            if (!truth) p = bl_prompt_skip (p, 1);
            continue;
        }
        if (*p == ':') { p = bl_prompt_skip (p + 1, 0); continue; }
        if (*p == '.') { p++; continue; }
        if (*p == '%' && p[1])
        {
            p++;
            int len = 1;
            switch (*p)
            {
            case 'f': BL_PUT (c->name ? c->name : "-"); break;
            case 'F': { const char *b = c->name ? strrchr (c->name, '/') : NULL;
                        BL_PUT (b ? b + 1 : c->name ? c->name : "-"); break; }
            case 'E': BL_PUT (c->editor ? c->editor : ""); break;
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
            case 'x': BL_PUT (c->next ? c->next : ""); break;
            case 'T': BL_PUT (c->kind ? c->kind : "file"); break;
            case 't': while (n && out[n - 1] == ' ') n--; break;
            default:
            {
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

/* This library may be omitted from a minimal shell build. */
extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

static char *
bl_screen_cap (const char *cap)
{
    char *value = NULL;
    if (bt_compiled_lookup)
        bt_compiled_lookup (getenv ("TERM"), cap, NULL, NULL, &value, NULL);
    return value;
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
    int ready_status;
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

/* Why :e cannot show PATH, as less 668 says it (r92-a2-009): written to
   BUF and returned, or NULL when it can be read. */
static const char *
bl_examine_error (const char *path, char *buf, size_t sz)
{
    struct stat st;
    int fd = -1;
    if (stat (path, &st) == 0 && S_ISDIR (st.st_mode))
        snprintf (buf, sz, "%s is a directory  (press RETURN)", path);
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

/* Why :n, :p, :x or :d cannot show PATH, as less 668 finds it: "-" is
   standard input, and a name LESSOPEN's preprocessor gives lines for is
   shown whatever the file is, as less tries its preprocessor before it
   checks the file. Those lines are kept in F for the outer loop, so the
   preprocessor runs once. Otherwise bl_examine_error()'s answer. */
static const char *
bl_files_open_error (bl_files *f, const char *path, char *buf, size_t sz)
{
    if (!strcmp (path, "-")) return NULL;
    bl_lines got = { 0 };
    int rc = 0, keep = bl_preproc_status;
    bl_preproc_status = 0;
    if (bl_lessopen (path, &got, &rc) && rc >= 0)
    {
        bl_files_unready (f);
        f->ready_name = strdup (path);
        if (f->ready_name)
        {
            f->ready = got;
            f->ready_status = bl_preproc_status;
        }
        else bl_lines_free (&got);
        bl_preproc_status = keep;
        return NULL;
    }
    bl_lines_free (&got);
    bl_preproc_status = keep;
    return bl_examine_error (path, buf, sz);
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
bl_file_info (char *buf, size_t sz, const bl_lines *file, const bl_lines *ls, size_t top, size_t start, int rows,
              const char *name, const bl_files *files, const bl_less_opts *o, int whole)
{
    size_t end = ls->n - top > (size_t) rows ? top + rows : ls->n;
    int at_end = end == ls->n;
    size_t next = at_end ? file->n : BL_FILE_LINE (ls, end);
    if (ls != file) {
        int partial = end - top < (size_t) rows;
        top = start;
        end = partial || !end ? file->n : BL_FILE_LINE (ls, end - 1) + 1;
    }
    size_t total = bl_bytes (file, file->n);
    size_t bytes = at_end ? total : bl_bytes (file, next);
    char pct[16] = "(END)", which[48] = "";
    if (!at_end) snprintf (pct, sizeof pct, "%u%%", bl_percent (bytes, total));
    /* A tag with several matches: "(tag N of M)" (r92-a2-005). */
    if (o->tag_count > 1)
        snprintf (which, sizeof which, " (tag %d of %d)", o->tag_index + 1, o->tag_count);
    else if (files->count > 1)
        snprintf (which, sizeof which, " (file %d of %d)", files->index + 1, files->count);
    /* Standard input has no name here, as in less 668. Piped input
       whose end less has not reached has no line count or size yet. */
    if (!whole)
        snprintf (buf, sz, "%s%s%slines %zu-%zu byte %zu  (press RETURN)",
                  name ? name : "", name ? which : which + (which[0] == ' '), which[0] || name ? " " : "",
                  top + 1, end, bytes);
    else
    snprintf (buf, sz, "%s%s%slines %zu-%zu/%zu byte %zu/%zu %s  (press RETURN)",
              name ? name : "", name ? which : which + (which[0] == ' '), which[0] || name ? " " : "",
              top + 1, end, file->n, bytes, total, pct);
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
        while (waitpid (pid, &status, 0) < 0 && errno == EINTR) {}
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
    char **v = calloc (file->n + 1, sizeof *v);
    size_t *len = calloc (file->n + 1, sizeof *len);
    size_t *num = calloc (file->n + 1, sizeof *num);
    if (!v || !len || !num) { free (v); free (len); free (num); return -1; }
    size_t n = 0;
    for (size_t i = 0; i < file->n; ++i)
        if (bl_search_match (file->v[i], pattern, o)) {
            v[n] = file->v[i];
            num[n] = BL_FILE_LINE (file, i);
            len[n++] = file->len[i];
        }
    free (view->v); free (view->len); free (view->num);
    view->v = v; view->len = len; view->num = num; view->n = n;
    return 0;
}

static size_t
bl_bytes (const bl_lines *ls, size_t lines)
{
    size_t bytes = 0;
    for (size_t i = 0; i < lines; ++i) bytes += ls->len[i];
    return bytes;
}

/* Read newly appended bytes. A final partial line can grow between polls. */
static int
bl_read_added (FILE *f, bl_lines *ls)
{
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
            const unsigned char *b = (const unsigned char *) ls->v[i] + j;
            size_t left = ls->len[i] - j;
            size_t step = 1;
            unsigned cp;
            if (*b == 0x1b && o->rawctl) ;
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

/* The '-' (change) and '_' (show) commands for option LETTER: the message
   less gives for its new or current setting. */
static const char *
bl_less_toggle (bl_less_opts *o, int letter, int change)
{
    switch (letter)
    {
    case 'N':
        if (change) o->numbers = !o->numbers;
        return o->numbers ? "Constantly display line numbers"
                          : change ? "Don't use line numbers" : "Use line numbers";
    case 'S':
        /* The sideways shift stays, as in less 668: lines stay chopped
           while it is set (r79-a2-009). */
        if (change) o->chop = !o->chop;
        return o->chop ? "Chop long lines" : "Fold long lines";
    case 'i':
        if (change) o->icase = o->icase ? 0 : 1;
        return o->icase ? "Ignore case in searches" : "Case is significant in searches";
    case 'I':
        if (change) o->icase = o->icase == 2 ? 0 : 2;
        return o->icase == 2 ? "Ignore case in searches and in patterns"
                             : "Case is significant in searches";
    case 'u': case 'U':
        /* One option with three settings in less 668: -u and -U each
           turn their own on, or back to the default. */
        if (change && letter == 'u') o->uspecial = 0, o->uprint = !o->uprint;
        else if (change) o->uprint = 0, o->uspecial = !o->uspecial;
        return o->uspecial ? "Print backspace as ^H"
               : o->uprint ? "Backspaces cause overstrike"
                           : "Display underlined text in underline mode";
    case 'm': case 'M':
        if (change) o->prompt = o->prompt == letter ? 0 : letter;
        return o->prompt == 'M' ? "Long prompt" : o->prompt == 'm' ? "Medium prompt" : "Short prompt";
    case 'e': case 'E':
        if (change) o->eof_quit = o->eof_quit == (letter == 'E' ? 2 : 1) ? 0 : letter == 'E' ? 2 : 1;
        return o->eof_quit == 2 ? "Quit immediately at end-of-file"
             : o->eof_quit == 1 ? "Quit at end-of-file" : "Don't quit at end-of-file";
    case 'r': case 'R':
        if (change) o->rawctl = o->rawctl == letter ? 0 : letter;
        return o->rawctl == 'R' ? "Display ANSI sequences directly, other control characters as ^X"
             : o->rawctl == 'r' ? "Display control characters directly"
             : "Display control characters as ^X";
    case '~':
        if (change) o->no_tilde = !o->no_tilde;
        return o->no_tilde ? "Don't display tildes after end of file" : "Display tildes after end of file";
    case 'j':
    {
        /* Only reported here; '-' reads the new value at a prompt. */
        static char where[64];
        if (o->jump_frac > 0) {
            char frac[32];
            snprintf (frac, sizeof frac, "%.6f", o->jump_frac);
            size_t len = strlen (frac);
            while (len > 3 && frac[len - 1] == '0') frac[--len] = '\0';
            snprintf (where, sizeof where, "Position target at screen position %s",
                      frac + (frac[0] == '0'));
        } else
            snprintf (where, sizeof where, "Position target at screen line %d",
                      o->jump ? o->jump : 1);
        return where;
    }
    case 'a': case 'A':
        /* A three-way option, toggled as less 668 does: -a skips the
           screen, or starts after the target when it already skipped it;
           -A starts after the target, or covers the whole screen again
           unless that was already the mode. */
        if (change) {
            if (letter == 'a') o->search_how = o->search_how == 1 ? 2 : 1;
            else o->search_how = o->search_how == 0 ? 2 : 0;
        }
        return o->search_how == 1 ? "Search skips displayed screen"
             : o->search_how == 2 ? "Search includes displayed screen"
             : "Search includes all of displayed screen";
    case 'x':
    {
        /* Only reported here; '-' reads the new stops at a prompt. The
           wording is less 668's (r79-a2-008). */
        static char stops[32 * 12 + 64];
        int n = o->tabs ? o->ntabstops : 0;
        int every = n ? o->tabstop[n - 1] - (n > 1 ? o->tabstop[n - 2] : 0) : 8;
        size_t len = snprintf (stops, sizeof stops, "Tab stops ");
        if (n > 1)
        {
            for (int i = 0; i < n && len < sizeof stops - 24; i++)
                len += snprintf (stops + len, sizeof stops - len, "%s%d", i ? "," : "", o->tabstop[i]);
            len += snprintf (stops + len, sizeof stops - len, " and then ");
        }
        snprintf (stops + len, sizeof stops - len, "every %d spaces", every);
        return stops;
    }
    case 'F':
        if (change) o->quit_if_one = !o->quit_if_one;
        return o->quit_if_one ? "Quit if end of file on first screen" : "Don't quit if end of file on first screen";
    }
    return NULL;
}

/* Write lines [FROM, TO) of LS to FP. */
static void
bl_write_lines (FILE *fp, const bl_lines *ls, size_t from, size_t to)
{
    for (size_t i = from; i < to && i < ls->n; i++)
        fwrite (ls->v[i], 1, ls->len[i], fp);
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
static int bl_less_option_arg (int letter);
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

/* Put file line HIT on the -j screen line (TL is 0-based). When that
   line is closer to the start of the file than the screen line, the
   rows above the file are tildes, as in less 668 (r100-a2-007). */
static void
bl_place_target (size_t *top, size_t *lead, size_t hit, size_t tl)
{
    if (hit >= tl)
    {
        *top = hit - tl;
        *lead = 0;
    }
    else
    {
        *top = 0;
        *lead = tl - hit;
    }
}

/* The file line on the -j screen line. LEAD is the tilde rows above
   TOP. With no tildes this is TOP + TL, as before. */
static size_t
bl_on_target (size_t top, size_t lead, size_t tl)
{
    return lead < top + tl ? top + tl - lead : top;
}

/* Tilde rows drawn before the first file line. One file row stays
   when the target would otherwise fall off the page. */
static int
bl_lead_rows (size_t lead, int room, int have_lines)
{
    int n;
    if (!lead || room < 1) return 0;
    n = lead < (size_t) room ? (int) lead : room;
    if (have_lines && n >= room) n = room - 1;
    return n < 0 ? 0 : n;
}

/* Keys a lesskey source file rebinds: the key less acts as instead, or
   -1 for one that does nothing (a4-136). */
static int bl_keymap[128];

/* The lesskey actions less acts on, the key that does each here (-1 for
   one that does nothing), and the number lesskey(1) of less 668 writes
   for it in a binary file (0 for none). */
static const struct { const char *name; int key; unsigned char code; } bl_lesskey_acts[] = {
    { "back-line", 'k', 2 }, { "back-screen", 'b', 3 }, { "back-screen-force", 'b', 0 },
    { "back-scroll", 'u', 4 }, { "back-search", '?', 5 }, { "back-window", 'w', 34 },
    { "forw-line", 'j', 12 }, { "forw-line-force", 'j', 29 }, { "forw-screen", ' ', 13 },
    { "forw-screen-force", ' ', 40 }, { "forw-scroll", 'd', 14 }, { "forw-search", '/', 15 },
    { "forw-window", 'z', 33 }, { "forw-forever", 'F', 50 }, { "goto-end", 'G', 16 },
    { "goto-end-buffered", 'G', 57 }, { "goto-line", 'g', 17 }, { "goto-mark", '\'', 18 },
    { "set-mark", 'm', 26 }, { "help", 'h', 19 }, { "percent", 'p', 21 }, { "quit", 'q', 24 },
    { "repeat-search", 'n', 43 }, { "repeat-search-all", 'n', 44 },
    { "reverse-search", 'N', 45 }, { "reverse-search-all", 'N', 46 },
    { "toggle-option", '-', 47 }, { "display-option", '_', 7 }, { "status", '=', 28 },
    { "filter", '&', 55 }, { "pipe", '|', 37 }, { "shell", '!', 27 }, { "visual", 'v', 32 },
    { "repaint", 'r', 25 }, { "flush-repaint", 'r', 11 }, { "invalid", -1, 102 },
    { "noaction", -1, 101 },
};

static int
bl_lesskey_action (const char *a)
{
    for (size_t i = 0; i < sizeof bl_lesskey_acts / sizeof bl_lesskey_acts[0]; i++)
        if (!strcmp (a, bl_lesskey_acts[i].name)) return bl_lesskey_acts[i].key;
    return 0;
}

/* Read the binary file lesskey(1) of less 668 writes (r92-a2-016): the
   bytes 0 'M' '+' 'G', then sections, each a letter ('c' commands, 'e'
   line editing, 'v' variables), a size in two bytes (low first, base 64)
   and its entries, and at the end 'x' 'E' 'n' 'd'. A command entry is the
   key's bytes, a 0, the action's number and, when that has bit 0x80, a
   string ended by 0; a variable entry is the name, a 0, a number and the
   value ended by 0. Single-key commands are bound as from a source file;
   LESS from the variables goes to *LESS_ENV when that is set. Returns 0,
   or -1 for a file that cannot be read or is not in this form. */
static int
bl_lesskey_binary (const char *path, char **less_env)
{
    unsigned char buf[65536];
    FILE *f = fopen (path, "rb");
    if (!f) return -1;
    size_t n = fread (buf, 1, sizeof buf, f);
    int big = !feof (f);
    fclose (f);
    if (big || n < 8 || memcmp (buf, "\0M+G", 4) || memcmp (buf + n - 3, "End", 3))
        return -1;
    int keymap[128];
    unsigned char editmap[128], editmap_esc[128];
    char *env = NULL;
    memcpy (keymap, bl_keymap, sizeof keymap);
    memcpy (editmap, bl_editmap, sizeof editmap);
    memcpy (editmap_esc, bl_editmap_esc, sizeof editmap_esc);
    size_t p = 4;
    for (;;)
    {
        if (p >= n) goto bad;
        int section = buf[p++];
        if (section == 'x') break;
        if (p + 2 > n) goto bad;
        size_t size = buf[p] + (size_t) buf[p + 1] * 64, at = p + 2, end = at + size;
        if (end > n - 3) goto bad;
        while ((section == 'c' || section == 'e' || section == 'v') && at < end)
        {
            const unsigned char *key = buf + at;
            size_t klen = strnlen ((const char *) key, end - at);
            if (at + klen + 2 > end) goto bad;
            int action = buf[at + klen + 1];
            at += klen + 2;
            const char *extra = NULL;
            if (action & 0x80)
            {
                extra = (const char *) buf + at;
                size_t elen = strnlen (extra, end - at);
                if (at + elen >= end) goto bad;
                at += elen + 1;
            }
            if (section == 'v')
            {
                if (klen == 4 && !memcmp (key, "LESS", 4) && extra && less_env)
                {
                    free (env);
                    env = strdup (extra);
                }
                continue;
            }
            if (section == 'e')
            {
                /* #line-edit: a key, or ESC and a key (r93-a2-011). */
                if (klen == 1 && key[0] < 128) editmap[key[0]] = action & 0x7f;
                else if (klen == 2 && key[0] == 0x1b && key[1] < 128) editmap_esc[key[1]] = action & 0x7f;
                continue;
            }
            if (klen != 1 || key[0] >= 128) continue;
            for (size_t i = 0; i < sizeof bl_lesskey_acts / sizeof bl_lesskey_acts[0]; i++)
                if (bl_lesskey_acts[i].code && bl_lesskey_acts[i].code == (action & 0x7f))
                {
                    keymap[key[0]] = bl_lesskey_acts[i].key;
                    break;
                }
        }
        p = end;
    }
    memcpy (bl_keymap, keymap, sizeof keymap);
    memcpy (bl_editmap, editmap, sizeof editmap);
    memcpy (bl_editmap_esc, editmap_esc, sizeof editmap_esc);
    if (less_env) *less_env = env;
    return 0;
bad:
    free (env);
    return -1;
}

/* The #line-edit actions of a lesskey source file, with the number
   lesskey(1) of less 668 writes for each (r93-a2-011). */
static const struct { const char *name; unsigned char code; } bl_lesskey_edit_acts[] = {
    { "backspace", BL_EA_BACKSPACE }, { "kill-line", BL_EA_KILL_LINE },
    { "right", BL_EA_RIGHT }, { "left", BL_EA_LEFT }, { "word-left", BL_EA_WORD_LEFT },
    { "word-right", BL_EA_WORD_RIGHT }, { "insert", BL_EA_INSERT },
    { "delete", BL_EA_DELETE }, { "home", BL_EA_HOME }, { "end", BL_EA_END },
    { "word-backspace", BL_EA_WORD_BACKSPACE }, { "word-delete", BL_EA_WORD_DELETE },
    { "up", BL_EA_UP }, { "down", BL_EA_DOWN }, { "expand", BL_EA_EXPAND },
    { "forw-complete", BL_EA_FORW_COMPLETE }, { "back-complete", BL_EA_BACK_COMPLETE },
    { "literal", BL_EA_LITERAL }, { "abort", BL_EA_ABORT }, { "invalid", BL_EA_INVALID },
};

/* The keys a lesskey source file names at *PP, up to a blank: a
   character, ^X, \e \b \n \r \t, \ and one to three octal digits, \kX
   for a special key (BL_KEY_*), or \ and any other character for that
   character. Up to MAX go to KEYS; returns their number and leaves *PP
   after them. */
static int
bl_lesskey_keys (char **pp, int *keys, int max)
{
    char *p = *pp;
    int n = 0;
    while (*p && *p != ' ' && *p != '\t')
    {
        int k;
        if (p[0] == '^' && p[1]) { k = p[1] == '?' ? 0x7f : p[1] & 0x1f; p += 2; }
        else if (p[0] == '\\' && p[1])
        {
            p++;
            if (*p >= '0' && *p <= '7')
            {
                k = 0;
                for (int d = 0; d < 3 && *p >= '0' && *p <= '7'; d++) k = k * 8 + *p++ - '0';
            }
            else if (*p == 'k' && p[1])
            {
                const char *sp = strchr ("udrlUDhexi", p[1]);
                static const int special[] = { BL_KEY_UP, BL_KEY_DOWN, BL_KEY_RIGHT, BL_KEY_LEFT,
                                               BL_KEY_PGUP, BL_KEY_PGDN, BL_KEY_HOME, BL_KEY_END,
                                               BL_KEY_DEL, BL_KEY_INS };
                k = sp ? special[sp - "udrlUDhexi"] : -1;
                p += 2;
            }
            else
            {
                k = *p == 'e' ? 0x1b : *p == 'b' ? '\b' : *p == 'n' ? '\n' : *p == 'r' ? '\r'
                  : *p == 't' ? '\t' : (unsigned char) *p;
                p++;
            }
        }
        else k = (unsigned char) *p++;
        if (n < max) keys[n] = k;
        n++;
    }
    *pp = p;
    return n;
}

/* Read the lines of a lesskey source file from F: #command lines
   rebind single keys, #line-edit lines the keys that edit a command
   line, and the #env section may give LESS, returned (in place of
   LESS_ENV, which is freed) when it does. */
static char *
bl_lesskey_parse (FILE *f, char *less_env)
{
    char line[1024];
    int section = 'c';
    while (fgets (line, sizeof line, f))
    {
        line[strcspn (line, "\r\n")] = '\0';
        char *p = line + strspn (line, " \t");
        if (!strncmp (p, "#command", 8)) { section = 'c'; continue; }
        if (!strncmp (p, "#line-edit", 10)) { section = 'l'; continue; }
        if (!strncmp (p, "#env", 4)) { section = 'e'; continue; }
        if (!strncmp (p, "#stop", 5)) break;
        if (!*p || *p == '#') continue;
        if (section == 'e')
        {
            char *eq = strchr (p, '=');
            if (!eq) continue;
            char *name_end = eq;
            while (name_end > p && (name_end[-1] == ' ' || name_end[-1] == '\t')) name_end--;
            char *val = eq + 1 + strspn (eq + 1, " \t");
            if (name_end - p == 4 && !strncmp (p, "LESS", 4))
            {
                free (less_env);
                less_env = strdup (val);
            }
            continue;
        }
        if (section == 'l')
        {
            int keys[2], nk = bl_lesskey_keys (&p, keys, 2);
            p += strspn (p, " \t");
            p[strcspn (p, " \t")] = '\0';
            unsigned char act = 0;
            for (size_t i = 0; i < sizeof bl_lesskey_edit_acts / sizeof bl_lesskey_edit_acts[0]; i++)
                if (!strcmp (p, bl_lesskey_edit_acts[i].name)) act = bl_lesskey_edit_acts[i].code;
            if (!act) continue;
            if (nk == 1 && keys[0] >= 0 && keys[0] < 128) bl_editmap[keys[0]] = act;
            else if (nk == 1 && keys[0] > 0x100 && keys[0] < 0x110) bl_editmap_special[keys[0] - 0x100] = act;
            else if (nk == 2 && keys[0] == 0x1b && keys[1] >= 0 && keys[1] < 128) bl_editmap_esc[keys[1]] = act;
            continue;
        }
        if (section != 'c') continue;
        /* KEY ACTION: one character, ^X, or a backslash escape. */
        int key;
        if (p[0] == '^' && p[1] && (p[2] == ' ' || p[2] == '\t')) { key = p[1] & 0x1f; p += 2; }
        else if (p[0] == '\\' && p[1] && (p[2] == ' ' || p[2] == '\t'))
        {
            key = p[1] == 'e' ? 0x1b : p[1] == 't' ? '\t' : p[1] == 'n' || p[1] == 'r' ? '\r' : p[1] == 'b' ? '\b' : p[1];
            p += 2;
        }
        else if (p[0] && (p[1] == ' ' || p[1] == '\t')) { key = (unsigned char) p[0]; p += 1; }
        else continue;
        p += strspn (p, " \t");
        char *end = p + strcspn (p, " \t");
        *end = '\0';
        int act = bl_lesskey_action (p);
        if (act && key > 0 && key < 128) bl_keymap[key] = act;
    }
    return less_env;
}

/* --lesskey-content and LESSKEY_CONTENT: TEXT read as a lesskey source
   file, its lines ended by newlines or by ";" (r93-a2-015). Its
   bindings go over those already made; returns LESS_ENV, or the LESS
   its #env section gives in place of it. */
static char *
bl_lesskey_content (const char *text, char *less_env)
{
    size_t len = strlen (text);
    char *copy = malloc (len + 2);
    if (!copy) return less_env;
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
        less_env = bl_lesskey_parse (f, less_env);
        fclose (f);
    }
    free (copy);
    return less_env;
}

/* Read a lesskey source file: --lesskey-src, else LESSKEYIN, else the
   first of $XDG_CONFIG_HOME/lesskey, ~/.config/lesskey and ~/.lesskey;
   without one, the binary file lesskey(1) writes. LESSKEY_CONTENT is
   read after either. Returns the LESS a #env section gives, or NULL. */
static char *
bl_lesskey_load (const char *src)
{
    char path[4096];
    const char *home = getenv ("HOME"), *xdg = getenv ("XDG_CONFIG_HOME");
    FILE *f = NULL;
    char *less_env = NULL;
    memset (bl_keymap, 0, sizeof bl_keymap);
    memset (bl_editmap, 0, sizeof bl_editmap);
    memset (bl_editmap_esc, 0, sizeof bl_editmap_esc);
    memset (bl_editmap_special, 0, sizeof bl_editmap_special);
    if (src && *src) f = fopen (src, "r");
    else if (getenv ("LESSKEYIN") && *getenv ("LESSKEYIN")) f = fopen (getenv ("LESSKEYIN"), "r");
    else
    {
        if (!f && xdg && *xdg) { snprintf (path, sizeof path, "%s/lesskey", xdg); f = fopen (path, "r"); }
        if (!f && home) { snprintf (path, sizeof path, "%s/.config/lesskey", home); f = fopen (path, "r"); }
        if (!f && home) { snprintf (path, sizeof path, "%s/.lesskey", home); f = fopen (path, "r"); }
    }
    if (f)
    {
        less_env = bl_lesskey_parse (f, NULL);
        fclose (f);
    }
    else
    {
        /* No source file: the binary one lesskey(1) writes, LESSKEY or
           the first of $XDG_CONFIG_HOME/less, ~/.config/less and ~/.less
           (r92-a2-016). */
        const char *bin = getenv ("LESSKEY");
        if (bin && *bin) bl_lesskey_binary (bin, &less_env);
        else
        {
            int done = -1;
            if (xdg && *xdg)
            {
                snprintf (path, sizeof path, "%s/less", xdg);
                done = bl_lesskey_binary (path, &less_env);
            }
            if (done < 0 && home)
            {
                snprintf (path, sizeof path, "%s/.config/less", home);
                done = bl_lesskey_binary (path, &less_env);
            }
            if (done < 0 && home)
            {
                snprintf (path, sizeof path, "%s/.less", home);
                bl_lesskey_binary (path, &less_env);
            }
        }
    }
    /* A copy: the shell's getenv may reuse one buffer. */
    const char *content = getenv ("LESSKEY_CONTENT");
    char *text = content && *content ? strdup (content) : NULL;
    if (text)
    {
        less_env = bl_lesskey_content (text, less_env);
        free (text);
    }
    return less_env;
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
    if (bl_read_file_operand (name, &fresh, streamp ? &f : NULL) < 0)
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
        if (ls->len[i] >= len && !memcmp (ls->v[i], o->tag_pat, len)
            && (!o->tag_eol || ls->len[i] == len || ls->v[i][len] == '\n' || ls->v[i][len] == '\r'))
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
    int bad = bl_read_file_operand (*file, &check, NULL) < 0 || bl_tag_line (&check, o) == SIZE_MAX;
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

typedef struct {
    const bl_lines *ls;
    const bl_less_opts *o;
    size_t top, shown, hdr, count;
    int rows, cols, reverse, prompt_row;
    size_t lead;
} bl_inc_ctx;

static void
bl_incsearch (const char *pat, void *arg)
{
    bl_inc_ctx *c = arg;
    const bl_less_opts *o = c->o;
    size_t top = c->top, lead = c->lead, hit = SIZE_MAX;
    int scol = o->status_col ? o->status_col_width : 0;
    int body_cols = c->cols > scol + 1 ? c->cols - scol : c->cols;
    int keep, multi, more;
    char bare[128];
    pat = bl_search_mods (pat, bare, sizeof bare, &keep, &multi, &more);
    if (*pat && !keep)
    {
        size_t h, tl = bl_jump_off (o, c->rows);
        if (bl_search (c->ls, o, pat, c->reverse, 0, c->top, c->shown,
                       bl_on_target (c->top, c->lead, tl), c->count, &h))
            bl_place_target (&top, &lead, h, tl), hit = h;
    }
    if (c->hdr && !lead && top < o->header_start + c->hdr) top = o->header_start + c->hdr;
    c->top = top;
    c->lead = lead;
    int body = c->rows - (int) c->hdr;
    if (body < 1) body = 1;
    int lead_rows = bl_lead_rows (lead, body, c->ls->n > 0);
    int room = body - lead_rows;
    c->shown = room > 0 ? bl_page_lines (c->ls, top, room, o, body_cols) : 0;
    int used = 0;
    bl_write (STDOUT_FILENO, "\033[H\033[J");
    bl_hl_pat = hit != SIZE_MAX && o->hilite != 'G' ? pat : NULL;
    bl_hl_icase = o->icase;
    bl_hl_line = o->hilite == 'g' ? hit : SIZE_MAX;
    for (int pass = 0; pass < 2; pass++)
    {
        size_t from = pass ? top : o->header_start;
        size_t cnt = pass ? c->shown : c->hdr;
        if (pass && lead_rows)
            for (int i = 0; i < lead_rows; i++)
            {
                puts (o->no_tilde ? "" : "~");
                used++;
            }
        for (size_t r = 0; r < cnt && from + r < c->ls->n; r++)
        {
            if (scol) printf ("%*s", scol, "");
            int width = bl_render_line (c->ls->v[from + r], c->ls->len[from + r], o, from + r,
                                         BL_FILE_LINE (c->ls, from + r), body_cols);
            used += bl_chopping (o) || width <= body_cols ? 1 : (width + body_cols - 1) / body_cols;
        }
    }
    bl_hl_pat = NULL;
    if (!o->no_tilde)
        for (int r = used; r < c->rows; ++r) puts ("~");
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
        int got = bl_read_file_operand (path, &other, NULL);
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
    for (; j < ls->len[i] && ls->v[i][j] != '\n'; j++)
        if ((unsigned char) ls->v[i][j] == obrac && --k == 0) break;
    if (j >= ls->len[i] || ls->v[i][j] == '\n')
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
        int ch = (unsigned char) ls->v[i][j];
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
        size_t want = o->modelines > 0 ? (size_t) o->modelines : getenv ("BASHOS_MAN_PAGER") ? 1 : 0;
        if (o->quit_if_one && files->count <= 1 && want < page) want = page;
        int must = want != 0;
        struct sigaction sa, old_int;
        int have_int = 0;
        memset (&sa, 0, sizeof sa);
        sa.sa_handler = bl_sigint;
        sigemptyset (&sa.sa_mask);
        if (must && sigaction (SIGINT, NULL, &old_int) == 0 && old_int.sa_handler != SIG_IGN)
            have_int = sigaction (SIGINT, &sa, NULL) == 0;
        bl_intr = 0;
        int rc = bl_fill_wait (file, must ? want : page, 1, must ? BL_FILL_BLOCK : BL_FILL_NOW);
        if (have_int) sigaction (SIGINT, &old_int, NULL);
        if (bl_intr && o->quit_on_intr) o->intr_quit = 1;
        bl_intr = 0;
        if (rc < 0) return -1;
        if (o->intr_quit) return 0;
    }
    if (getenv ("BASHOS_MAN_PAGER") && ls->n) {
        /* mandoc begins the rendered page with its title and section. */
        const char *header = ls->v[0];
        size_t len = strspn (header, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+()");
        if (len > 1 && len < sizeof manual && header[len-1] == ')')
            for (size_t i = 0; i < len; ++i) manual[i] = tolower ((unsigned char)header[i]);
    }
    int follow = o->follow && stream, change_file = 0;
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
    /* --modelines=N: a vim modeline in the first N lines sets the tab
       stops, as --tabs would (r93-a2-003). */
    for (size_t i = 0; o->modelines > 0 && i < ls->n && i < (size_t) o->modelines; i++)
    {
        int ts = bl_modeline_tabs (ls->v[i], ls->len[i]);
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
    if (o->quit_if_one && files->count <= 1 && !follow && ls->n <= (size_t) rows)
    {
        /* -F only changes when less quits: a binary file is asked about
           first, as in less 668 (r92-a2-013). */
        if (name && !o->force && bl_looks_binary (ls, o))
        {
            char q[4200];
            snprintf (q, sizeof q, "\"%s\" may be a binary file.  See it anyway? ", name);
            int answer = bl_ask (q);
            if (answer != 'y' && answer != 'Y' && answer >= 0)
            {
                if (answer == BL_KEY_INTR && o->quit_on_intr) o->intr_quit = 1;
                return 0;
            }
        }
        for (size_t i = 0; i < ls->n; i++)
            bl_render_line (ls->v[i], ls->len[i], o, i, BL_FILE_LINE (ls, i), 80);
        return EXECUTION_SUCCESS;
    }

    int tty = open ("/dev/tty", O_RDWR | O_NOCTTY | O_CLOEXEC);
    if (tty < 0)
    {
        for (size_t i = 0; i < ls->n; i++)
            fwrite (ls->v[i], 1, ls->len[i], stdout);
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
    if (name && !o->force && bl_looks_binary (ls, o))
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
            return 0;
        }
    }

    size_t top = 0, lead = 0, marks[26];
    int filtered_start_known = 0;
    for (int m = 0; m < 26; ++m) marks[m] = SIZE_MAX;
    unsigned char mark_bottom[26] = { 0 };   /* set with M: shown at the bottom */
    /* '' goes back to where the last large movement (g, G, %, a mark,
       a search, a tag) started; the start of the file before any. */
    size_t prev_top = 0, prev_lead = 0;
    const char *notice = NULL, *notice_next = NULL;
    int reopened = 0;
    char info[512];
    /* The OSC 8 link ^O^N or ^O^P selected: its line, and which of the
       line's links (r93-a2-014). */
    size_t osc_line = SIZE_MAX;
    int osc_ord = 0;
    int half = (rows + 1) / 2;
    long window = o->window;    /* -z N, or the last N given to z or w */
    char *enter = o->no_init ? NULL : bl_screen_cap ("smcup");
    char *leave = o->no_init ? NULL : bl_screen_cap ("rmcup");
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
    int first_paint = 1;
    bl_hist_load ();
    /* Marks the history file has for this file (r81-a2-013). */
    char *real = name ? realpath (name, NULL) : NULL;
    for (int m = 0; real && m < 26; m++)
    {
        if (!bl_pmark[m].file || strcmp (bl_pmark[m].file, real)) continue;
        size_t at = 0;
        for (size_t i = 0; i < ls->n; at += ls->len[i++])
            if (at + ls->len[i] > bl_pmark[m].pos) { marks[m] = i; break; }
    }
    char last_pat[128] = "";
    int last_reverse = 0, last_multi = 0, last_wrap = 0;
    /* The starting position: where the file was left when it was shown
       before, then +G, +N, then -p/+/ PATTERN. */
    size_t found = SIZE_MAX;
    int hl_off = 0, seek_match = 0;   /* a search found FOUND: -S shifts to it */
    size_t *saved = name ? bl_files_pos (files, name, 0) : NULL;
    if (saved && ls->n)
        top = *saved < ls->n ? *saved : ls->n - 1;
    if (o->start_end)
        top = ls->n > (size_t) rows ? ls->n - (size_t) rows : 0;
    else if (ls->n && o->start_line > 0)
        top = (size_t) o->start_line <= ls->n ? (size_t) o->start_line - 1 : ls->n - 1;
    else if (ls->n && o->start_pct > 0)
    {
        /* +N% and +Np: N percent of the way into the input (a4-138). */
        size_t total = bl_bytes (ls, ls->n), pos = 0;
        size_t target = (size_t) ((long double) total * (o->start_pct > 100 ? 100 : o->start_pct) / 100);
        for (top = 0; top + 1 < ls->n && pos + ls->len[top] <= target; ++top) pos += ls->len[top];
    }
    if (o->pattern && o->pattern[0])
    {
        strncpy (last_pat, o->pattern, sizeof last_pat - 1);
        last_pat[sizeof last_pat - 1] = '\0';
        size_t hit, tl = bl_jump_off (o, rows);
        if (bl_find (ls, last_pat, top, 0, &hit, o))
            bl_place_target (&top, &lead, hit, tl), found = hit, seek_match = 1;
        else if (!o->carry_line)
            /* Reported as for a search typed at the prompt, also on empty
               input; the page stays where it would have started. */
            notice = bl_pattern_invalid (last_pat) ? "Invalid pattern  (press RETURN)"
                                                   : "Pattern not found  (press RETURN)";
    }
    if (o->tag_pat || o->tag_line > 0)
    {
        /* The line a tag names, on the jump target line (-j). */
        size_t hit = bl_tag_line (ls, o), tl = bl_jump_off (o, rows);
        if (hit != SIZE_MAX) bl_place_target (&top, &lead, hit, tl);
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
        size_t hit = o->carry_line - 1, tl = bl_jump_off (o, rows);
        if (hit < ls->n) bl_place_target (&top, &lead, hit, tl), found = hit, seek_match = 1;
        o->carry_line = 0;
    }
    if (bl_dumb)
    {
        /* less's warning for a terminal without the capabilities it needs. */
        bl_write (tty, "WARNING: terminal is not fully functional\n- (press RETURN)");
        bl_less_key (tty);
        bl_write (tty, "\n");
    }
    int cols = 80;
    struct winsize ws;
    struct sigaction old_winch, old_cont;
    int have_winch = 0, have_cont = 0;
    int first_prompt = 1;
    int ends_seen = 0, end_known = 0;
    /* Piped input whose end less has not reached: its length is not
       known, even when reading ahead found the end (r99-a2-018). */
    int input_open = bl_pending_fd >= 0, past_end = 0;
    size_t shown = 0;
    cols = bl_term_cols ();

    bl_resize_seen = 0;
    bl_watch_terminal (SIGWINCH, &old_winch, &have_winch);
    bl_watch_terminal (SIGCONT, &old_cont, &have_cont);
    bl_key_reset ();
    bl_pending_tty = tty;
    int saved_mouse_tty = bl_mouse_tty;
    if (o->mouse)
    {
        bl_key_mouse (1);
        bl_mouse_tty = tty;
        bl_mouse_report (1);
    }

    for (;;)
    {
        bl_osc8_sel_line = osc_line;
        bl_osc8_sel_ord = osc_ord;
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
            if (ls->n && top >= ls->n)
                top = ls->n - 1, lead = 0;
            bl_resize_seen = 0;
        }
        bl_pending_cols = cols;
        /* Enough of piped input for this page and the line below it:
           what has come within a moment is drawn, and the rest is waited
           for while keys are read, as less 668 shows what it has with
           "Waiting for data" (r99-a2-018). */
        if (bl_pending_fd >= 0 && ls == file
            && bl_fill_wait (file, top + (size_t) rows + 1, 1, BL_FILL_GRACE) < 0)
            { change_file = -1; break; }
        /* An interrupt while reading ended the input: its length is known. */
        if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
        /* --header=N keeps the first lines at the top; the page below
           them starts at TOP (a4-103). */
        size_t hstart = o->header_start < ls->n ? o->header_start : ls->n;
        size_t hdr = o->header > 0 ? ((size_t) o->header < ls->n - hstart ? (size_t) o->header : ls->n - hstart) : 0;
        if (hdr >= (size_t) rows) hdr = rows > 1 ? (size_t) rows - 1 : 0;
        /* --header=L,C,N: the header is lines N..N+L-1, and the page
           below it starts after them (r93-a2-001). */
        if (hdr && !lead && top < hstart + hdr) top = hstart + hdr;
        int scol = o->status_col ? o->status_col_width : 0;
        int body_cols = cols > scol + 1 ? cols - scol : cols;
        int brow = 24;
        if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0)
            brow = (int) ws.ws_row;
        /* The first page less draws, when the whole input fits on it, is
           only the text, just above the prompt, without "~" rows; the next
           repaint fills the screen, as in less 668 (r118-a4-002). A page
           shortened with -n LINES does not end at the terminal's last row,
           so it cannot scroll up from there. */
        int squish = !o->no_squish && !o->clear_screen && o->header <= 0 && !top && !lead
                     && bl_pending_fd < 0 && rows + 1 >= brow
                     && bl_page_lines (ls, 0, rows, o, body_cols) >= ls->n;
        o->no_squish = 1;
        /* Without -c the first page scrolls up from the bottom, so with -X
           what was on the terminal stays in its scrollback (a4-091). */
        /* -X leaves the cursor on the caller's screen. A short first
           page and its prompt start right there, wherever that is. */
        int inline_page = squish && o->no_init && first_paint;
        if (inline_page)
            bl_write (STDOUT_FILENO, "\r");
        else if (squish || (first_paint && !o->clear_screen && o->no_init))
        {
            char bottom[32];
            if (rows + 1 < brow) brow = rows + 1;
            snprintf (bottom, sizeof bottom, "\033[%d;1H\n", brow);
            bl_write (STDOUT_FILENO, bottom);
        }
        else
            bl_write (STDOUT_FILENO, "\033[H\033[J");
        first_paint = 0;
        int used = 0;
        if (seek_match && found < ls->n && last_pat[0] && bl_chopping (o))
            bl_shift = bl_match_shift (ls->v[found], ls->len[found], last_pat, o, body_cols, cols);
        seek_match = 0;
        bl_hl_pat = last_pat[0] && !hl_off && o->hilite != 'G' ? last_pat : NULL;
        bl_hl_icase = o->icase;
        bl_hl_line = o->hilite == 'g' ? found : SIZE_MAX;
        int body_room = rows - (int) hdr;
        if (body_room < 1) body_room = 1;
        int lead_rows = bl_lead_rows (lead, body_room, ls->n > 0);
        for (int pass = 0; pass < 2; pass++)
        {
            size_t from = pass ? top : hstart;
            int room = pass ? body_room - lead_rows : (int) hdr;
            size_t cnt = !pass ? hdr : room > 0 ? bl_page_lines (ls, top, room, o, body_cols) : 0;
            if (pass && lead_rows)
                for (int i = 0; i < lead_rows; i++)
                {
                    /* Same mark as the rows past the end of the file.
                       -~ leaves the row blank (r100-a2-007). */
                    puts (o->no_tilde ? "" : "~");
                    used++;
                }
            for (size_t r = 0; r < cnt; r++)
            {
                size_t i = from + r;
                if (scol)
                {
                    /* -J: "*" beside a line the last search matches, else
                       the letter of a mark on it. */
                    int ch = ' ';
                    if (last_pat[0] && bl_search_match (ls->v[i], last_pat, o)) ch = '*';
                    else
                        for (int m = 0; m < 26; m++)
                            if (marks[m] == i) { ch = 'a' + m; break; }
                    printf ("%c%*s", ch, scol - 1, "");
                }
                int width = bl_render_line (ls->v[i], ls->len[i], o, i, BL_FILE_LINE (ls, i), body_cols);
                used += bl_chopping (o) || width <= body_cols ? 1 : (width + body_cols - 1) / body_cols;
            }
            if (pass) shown = cnt;
        }
        /* A folded line that does not fit shows its first part on the
           rows left, as less does; "~" is only past the end (a4-131). */
        if (!bl_chopping (o) && used < rows && top + shown < ls->n)
        {
            int room = (rows - used) * body_cols - bl_number_cols (o);
            if (room > 0 && !scol)
            {
                bl_row_room = room;
                bl_render_line (ls->v[top + shown], ls->len[top + shown], o, top + shown,
                               BL_FILE_LINE (ls, top + shown), body_cols);
                bl_row_room = 0;
                used = rows;
            }
        }
        bl_hl_pat = NULL;
        /* The prompt sits below the page: on the terminal's last row for a
           full-screen page, even when fewer lines remain, and directly under
           a shorter page set with -n. Flush the stdio content before writing
           control sequences through write(2). */
        if (!o->no_tilde && !squish)
            for (int r = used; r < rows; ++r) puts ("~");
        fflush (stdout);
        int at_end = top + shown >= ls->n;
        /* A page piped input has not filled yet: less waits for more
           and says so, and q, ^C and ^X are read meanwhile. */
        int waiting = bl_pending_fd >= 0 && ls == file && at_end && used < rows && !follow && !notice;
        if (waiting) at_end = 0;
        /* less 668 learns where piped input ends only once it reads past
           the bottom line: a full page that ends with the last line is
           not yet at the end, until a forward command finds it is. */
        if (at_end && input_open && ls == file && used >= rows && !past_end) at_end = 0;
        /* -E leaves at the first end of the input, -e at the second. */
        if (at_end && o->eof_quit == 2) break;
        int prompt_row = 24;
        if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0)
            prompt_row = (int) ws.ws_row;
        if (rows + 1 < prompt_row)
            prompt_row = rows + 1;
        char position[32];
        snprintf (position, sizeof position, "\033[%d;1H\033[K", prompt_row);
        bl_write (tty, inline_page ? "\r\033[K" : position);
        /* The prompt in standout, or with --use-color in the prompt's
           colour, and a message in the error colour, as less 668. */
        bl_write (tty, !bl_use_color ? "\033[7m"
                       : notice && !follow ? bl_col_sgr[BL_COL_E] : bl_col_sgr[BL_COL_P]);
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
        size_t prompt_start = top < ls->n ? BL_FILE_LINE (ls, top) : file->n;
        if (ls == &filtered && filtered_start_known && top == 0 && shown)
            prompt_start = 0;
        size_t prompt_end = shown ? BL_FILE_LINE (ls, top + shown - 1) + 1 : prompt_start;
        /* A partially filled screen reaches EOF, including hidden lines
           after the last match. A full screen ends on its last match. */
        if (ls == &filtered && at_end && used < rows) {
            if (!shown && file->n) prompt_start = file->n - 1;
            prompt_end = file->n;
        }
        size_t next_row = top + shown < ls->n ? BL_FILE_LINE (ls, top + shown) : file->n;
        bl_pctx pc = { name, prompt_start + 1, prompt_end, input_whole && (!manual[0] || end_known) ? file->n : 0,
                       bl_bytes (file, prompt_start), bl_bytes (file, prompt_end - (shown > 0)),
                       input_whole && (!manual[0] || end_known) ? bl_bytes (file, file->n) : 0, at_end,
                       files->index, files->count, first_prompt,
                       bl_bytes (file, next_row), 0 };
        /* less counts the end position after the last logical line for %P,
           including when the last line has no delimiter. */
        if (pc.lines)
            pc.plines = pc.lines + 1;
        pc.lines_known = input_whole && (!manual[0] || end_known);
        pc.page = rows > (int) hdr ? (size_t) rows - hdr : 0;
        /* %lm: the line in the middle of the screen (r77-a2-012).
           Rows above the file (-j) are not file lines. */
        size_t midrow = (size_t) (rows - 1) / 2;
        size_t mid = midrow >= lead ? top + midrow - lead : top;
        pc.middle = ls->n ? BL_FILE_LINE (ls, mid < ls->n ? mid : ls->n - 1) + 1 : 0;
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
            bl_write (tty, info);
            bl_write (tty, "... (^X or interrupt to abort)");
        }
        else if (follow) bl_write (tty, "Waiting for data... (^X or interrupt to abort)");
        else if (waiting) bl_write (tty, bl_waiting_text (cols));
        else if (notice) bl_write (tty, notice);
        else if (manual[0] || custom) {
            /* man-db's prompt for less, or the one -P gave. */
            char fmt[256];
            const char *mp = getenv ("BASHOS_MAN_PROMPT");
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
        else if (ls == &filtered || o->tag_count > 1 || files->count > 1 || (!input_whole && o->prompt)) {
            /* Several files or tags: less 668's default prompts, which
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
            if (!row[0]) snprintf (row, sizeof row, ":");
        } else bl_show_prompt (row, sizeof row, ls, top, (int) shown, o, name, first_prompt);
        if (!follow && !notice && !waiting) {
            if (ls == &filtered && cols > 2) {
                bl_write (tty, "& ");
                bl_write_fit (tty, row, cols - 2, o);
            } else bl_write_fit (tty, row, cols, o);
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
        int input_error = 0, grew = 0, arrived = 0;
        size_t had = file->n;
        if (follow && have_termios) {
            struct termios waiting = raw;
            waiting.c_cc[VINTR] = _POSIX_VDISABLE;
            tcsetattr (tty, TCSANOW, &waiting);
        }
        while (!bl_resize_seen && !bl_intr && (at_message || !bl_unget_n) && !bl_key_pending ())
        {
            struct pollfd pfd[2] = { { .fd = tty, .events = POLLIN },
                                     { .fd = waiting ? bl_pending_fd : -1, .events = POLLIN } };
            int ready = poll (pfd, 2, 100);
            if (ready > 0 && pfd[0].revents) break;
            /* More piped input: the page is drawn again with it. */
            if (ready > 0 && pfd[1].revents) { arrived = 1; break; }
            if (follow && ready == 0) {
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
        if (follow && !stream) follow = 0;
        if (grew < 0) break;
        if (arrived && !bl_intr && !bl_resize_seen) continue;
        if (grew) {
            top = bl_end_top (ls, rows, o, cols);
            lead = 0;
            if (follow_match && last_pat[0])
                /* ESC-F: the first new line that matches the last search
                   ends F with a bell, at the bottom of the screen
                   (r77-a2-011). The line that was completed counts. */
                for (size_t i = had ? had - 1 : 0; i < file->n; i++)
                    if (bl_search_match (file->v[i], last_pat, o))
                    {
                        top = i + 1 > (size_t) rows ? i + 1 - (size_t) rows : 0;
                        lead = 0;
                        if (top > bl_end_top (ls, rows, o, cols)) top = bl_end_top (ls, rows, o, cols);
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
        int c = input_error ? BL_KEY_NONE : at_message ? bl_less_tty_key (tty) : bl_less_key (tty);
        bl_write (tty, "\r\033[K");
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
                    if (bl_files_open_error (files, files->names[at], info, sizeof info))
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
        if (c > 0 && c < 128 && bl_keymap[c])
        {
            if (bl_keymap[c] < 0) continue;
            c = bl_keymap[c];
        }

        /* An interrupt or ^X ends a wait for more piped input, and so
           the input, as in less 668. */
        if (waiting && (c == BL_KEY_INTR || c == 0x18))
        {
            if (bl_pending_stop (file) < 0) { change_file = -1; break; }
            continue;
        }
        if (c == BL_KEY_INTR) { follow = 0; notice = NULL; continue; }
        if (follow) {
            /* The interrupt key arrives as a byte while F waits. */
            if (c == (have_termios ? raw.c_cc[VINTR] : 3)) bl_intr_hits++;
            if (c == (have_termios ? raw.c_cc[VINTR] : 3) || c == 0x18 || c == 'q') follow = 0;
            continue;
        }
        notice = NULL;
        size_t count = 0;
        int numbered = 0, force = 0, cross = 0;
        int brac_open = 0, brac_close = 0, brac_fwd = 0;   /* ESC-^F, ESC-^B */
        int read_end = 0;   /* ESC-G: the end of what was read so far */
        while (c >= '0' && c <= '9') {
            numbered = 1;
            if (count <= (SIZE_MAX - 9) / 10) count = count * 10 + c - '0';
            c = bl_less_key (tty);
        }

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
            /* ESC-{ goes back to the first column; ESC-} scrolls so the
               end of the longest line on the screen is at the right edge. */
            else if (c == '{') { bl_shift = 0; continue; }
            else if (c == '}')
            {
                /* Without -S too: the shifted lines are then chopped. */
                int body = cols > (o->status_col ? o->status_col_width + 1 : 1)
                           ? cols - (o->status_col ? o->status_col_width : 0) : cols;
                int room = body - bl_number_cols (o), widest = 0;
                bl_less_opts whole = *o;
                whole.chop = 0;
                whole.numbers = 0;
                bl_measuring = 1;
                for (size_t i = 0; i < shown && top + i < ls->n; i++)
                {
                    int width = bl_render_line (ls->v[top + i], ls->len[top + i], &whole, top + i,
                                                     BL_FILE_LINE (ls, top + i), body);
                    if (width > widest) widest = width;
                }
                bl_measuring = 0;
                bl_shift = room > 0 && widest > room ? widest - room : 0;
                continue;
            }
            /* ESC-F follows like F until a line matches the last search. */
            else if (c == 'F') { follow_match = 1; c = 'F'; break; }
            /* ESC-SPACE is a forward window that may go past the end. */
            else if (c == ' ') { force = 1; break; }
            else if (c == 'u' || c == 'U') { hl_off = !hl_off; continue; }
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
                    marks[mark] = SIZE_MAX;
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
            int step = numbered && count ? (int) count
                     : o->shift_step > 0 ? o->shift_step : (cols / 2 > 0 ? cols / 2 : 1);
            if (c == BL_KEY_RIGHT) bl_shift += step;
            else bl_shift = bl_shift > step ? bl_shift - step : 0;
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
                if (top >= ls->n) top = bl_end_top (ls, rows, o, cols), lead = 0;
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
        /* J is j that goes on past the end of the input; K and Y are k
           (r92-a2-001). */
        if (c == 'J') force = 1;
        if (c == 'K' || c == 'Y') c = 'k';
        /* Piped input still being read: what this command moves over,
           and all of it for the commands that need the end (G, %, &,
           s, brackets); a line number reads only as far as that line
           (N G); :, /, ?, n and N read it once they have their
           argument. An interrupt or ^X while reading ends the input
           where it is, and the command goes on with what was read, as
           in less 668; another key typed while less waits for more is
           run instead (r99-a2-018). */
        if (bl_pending_fd >= 0 && ls == file)
        {
            int all = !read_end && ((c > 0 && c < 128 && strchr ("G>%p&s{}()[]", c)
                                     && !(numbered && (c == 'G' || c == '>'))) || c == 0x0f);
            int rc = 0;
            if (read_end) rc = bl_fill_from (file, SIZE_MAX, 0);
            else if (all) rc = bl_fill_all (file, &input_open);
            else if (numbered && (c == 'g' || c == '<' || c == 'G' || c == '>'))
                rc = bl_fill (file, count);
            if (rc < 0) { change_file = -1; break; }
            if (bl_intr)
            {
                bl_intr = 0;
                bl_intr_hits++;
            }
            if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
            /* A key typed while G waited: G goes to the last line read. */
            if (bl_pending_keyed && all && c != 'G' && c != '>') continue;
        }
        int forward = (c > 0 && c < 128 && strchr (" fjzedJ", c)) || c == 6 || c == 5 || c == 14 || c == 4 || c == 22;
        int scroll = forward || c == 'b' || c == 'w' || c == 2 || c == 'k' || c == 'u' || c == 21
                     || c == 'y' || c == 25 || c == 16;
        if (forward && input_open && top + shown >= file->n) past_end = 1;
        if (fresh && scroll) continue;
        fresh = 0;
        if (forward && at_end && o->eof_quit == 1 && ++ends_seen >= 1) break;
        size_t last = ls->n ? ls->n - 1 : 0;
        if (scroll) {
            size_t step = 1;
            /* The scrolling window (-z N): N lines, or the terminal height
               less N (header lines not counted) when N is negative; a
               screenful when unset. N z and N w set it from then on. */
            long wsize = window > 0 ? window
                       : window < 0 ? (long) rows + 1 + window - (long) hdr : 0;
            if (numbered && count && count <= INT_MAX && (c == 'z' || c == 'w')) window = wsize = (long) count;
            int windowed = c == ' ' || c == 'f' || c == 6 || c == 22 || c == 'z'
                        || c == 'b' || c == 'w' || c == 2;
            /* A page still waiting for input moves on a whole page. */
            int page_from_shown = 0;
            if (c == ' ' || c == 'f' || c == 6 || c == 22 || c == 'z')
            {
                if (waiting && rows > (int) hdr)
                    step = (size_t) rows - hdr;
                else if (shown)
                    step = shown, page_from_shown = 1;
                else
                    step = 1;
            }
            if (c == 'b' || c == 'w' || c == 2) step = rows;
            /* A negative N larger than the screen moves nothing, as in 668. */
            if (windowed && window) step = wsize > 0 ? (size_t) wsize : 0, page_from_shown = 0;
            if (c == 'd' || c == 4 || c == 'u' || c == 21) {
                if (numbered && count && count <= INT_MAX) half = (int)count;
                step = half;
            }
            if (numbered) step = count, page_from_shown = 0;
            /* A full page is the file lines on screen plus the tilde
               rows -j drew above the file. A count or -z window is
               already a distance in screen lines (r100-a2-007). */
            size_t move = step;
            if (forward && page_from_shown && lead) move += lead;
            if (forward && bl_pending_fd >= 0 && ls == file)
            {
                /* Wait for the destination, then draw whatever follows it. */
                size_t target = move >= SIZE_MAX - top ? SIZE_MAX : top + move + 1;
                if (bl_fill (file, target) < 0) { change_file = -1; break; }
                if (bl_pending_cut) bl_pending_cut = 0, input_open = 0;
                if (bl_intr) { bl_intr = 0; bl_intr_hits++; }
                last = ls->n ? ls->n - 1 : 0;
                if (bl_pending_fd >= 0 && !bl_pending_keyed) force = 1;
            }
            if (!forward) top = step > top ? 0 : top - step;
            else if (force)
            {
                if (move <= lead) lead -= move;
                else
                {
                    size_t adv = move - lead;
                    lead = 0;
                    if (top < last) top += adv > last - top ? last - top : adv;
                }
            }
            else if (at_end && lead && ls == &filtered)
                lead = move < lead ? lead - move : 0;
            else if (!at_end && (lead || top < last)) {
                /* As in less 668, moving forward stops at the last full
                   page and does nothing once the end is on the screen;
                   only -c repaints a whole window past it (r76-a2-004).
                   Backing up does not add tilde rows; a forward move
                   spends the ones -j already drew. */
                size_t end_top = bl_end_top (ls, rows - (int) hdr, o, cols);
                size_t before = top;
                size_t adv = move;
                if (adv <= lead) { lead -= adv; adv = 0; }
                else { adv -= lead; lead = 0; }
                if (adv && top < last)
                {
                    top += adv > last - top ? last - top : adv;
                    if ((!o->clear_screen || move < (size_t) rows) && top > end_top)
                        top = end_top > before ? end_top : before;
                }
            }
        }
        else if (c == 'g' || c == '<' || c == 'G' || c == '>') {
            prev_top = top;
            prev_lead = lead;
            if (numbered && count)
            {
                /* Line N goes on the target line (-j), as in less 668 (r93-a2-008). */
                size_t line = count <= file->n ? count - 1 : file->n ? file->n - 1 : 0;
                size_t hit = bl_view_target (ls, line, top, shown);
                bl_place_target (&top, &lead, hit, bl_jump_off (o, rows));
            }
            else
            {
                int bottom = c == 'G' || c == '>';
                top = bottom ? bl_end_top (ls, body_room, o, body_cols) : 0;
                lead = 0;
                /* A short filtered view is bottom-aligned after G. Its
                   last match occupies the last row, even with hidden
                   lines between that match and the end of the file. */
                if (bottom && ls == &filtered && !top && ls->n) {
                    int spare = body_room;
                    for (size_t i = 0; i < ls->n && spare > 0; i++)
                        spare -= bl_line_rows (ls, i, o, body_cols);
                    /* Scanning back past the first match reaches byte
                       zero, including any hidden prefix. */
                    if (spare > 0) {
                        lead = (size_t) spare;
                        filtered_start_known = 1;
                    }
                }
            }
        }
        else if (c == '%' || c == 'p') {
            size_t total = bl_bytes (file, file->n);
            size_t target = (size_t)((long double)total * (count > 100 ? 100 : count) / 100);
            size_t pos = 0, hit;
            prev_top = top;
            prev_lead = lead;
            for (hit = 0; hit + 1 < file->n && pos + file->len[hit] <= target; ++hit) pos += file->len[hit];
            hit = bl_view_target (ls, hit, top, shown);
            /* The line at that position goes on the target line (r93-a2-008). */
            bl_place_target (&top, &lead, hit, bl_jump_off (o, rows));
        }
        else if (c == 'm' || c == 'M' || c == '\'') {
            int key = bl_less_key (tty), mark = key - 'a';
            if (c == '\'' && key == '\'') {
                /* '' swaps with the last position, so it toggles. */
                size_t back = prev_top < ls->n ? prev_top : last;
                size_t back_lead = prev_top < ls->n ? prev_lead : 0;
                prev_top = top;
                prev_lead = lead;
                top = back;
                lead = back_lead;
            }
            else if (c == '\'' && (key == '^' || key == '$')) {
                /* '^ and '$ go to the start and the end of the file, as
                   in less 668 (r94-a2-004). */
                prev_top = top;
                prev_lead = lead;
                top = key == '^' ? 0 : bl_end_top (ls, rows - (int) hdr, o, cols);
                lead = 0;
            }
            else if (mark >= 0 && mark < 26) {
                /* M marks the bottom line, and going to its mark puts that
                   line at the bottom again, as in less 668 (r93-a2-013). */
                size_t body = rows > (int) hdr ? (size_t) rows - hdr : 1;
                if (c == 'M') marks[mark] = shown ? top + shown - 1 : top, mark_bottom[mark] = 1;
                else if (c == 'm') marks[mark] = top, mark_bottom[mark] = 0;
                else if (marks[mark] <= last)
                {
                    prev_top = top, prev_lead = lead, top = marks[mark], lead = 0;
                    if (mark_bottom[mark]) top = top + 1 > body ? top + 1 - body : 0;
                }
                /* The file and offset, kept for the history file. */
                char *copy = c != '\'' && real && ls == file ? strdup (real) : NULL;
                if (copy)
                {
                    free (bl_pmark[mark].file);
                    bl_pmark[mark].file = copy;
                    bl_pmark[mark].pos = bl_bytes (ls, marks[mark]);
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
            size_t body = rows > (int) hdr ? (size_t) rows - hdr : 1, hit = SIZE_MAX;
            if (!shown || top >= ls->n)
                err = brac_fwd ? "Nothing in top line" : "Nothing in bottom line";
            else
                hit = bl_match_bracket (ls, brac_fwd ? top : top + shown - 1, brac_open, brac_close,
                                        brac_fwd, numbered ? count : 1, &err);
            if (hit == SIZE_MAX)
            {
                snprintf (info, sizeof info, "%s  (press RETURN)", err);
                notice = info;
            }
            else top = !brac_fwd ? hit : hit + 1 > body ? hit + 1 - body : 0, lead = 0;
        }
        else if (c == '=' && o->prompt_eq) {
            /* -P= gave the message (r77-a2-003). */
            char eq[sizeof info - 20];
            bl_prompt_eval (o->prompt_eq, &pc, eq, sizeof eq);
            snprintf (info, sizeof info, "%s  (press RETURN)", eq);
            notice = info;
        }
        else if (c == '=')
            notice = bl_file_info (info, sizeof info, file, ls, top, prompt_start,
                                   lead && (size_t) rows > lead ? rows - (int) lead : rows,
                                   manual[0] ? NULL : name, files, o, input_whole);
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
                size_t from = osc_line < ls->n ? osc_line : back ? top + (shown ? shown - 1 : 0) : top;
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
                prev_top = top;
                prev_lead = lead;
                bl_place_target (&top, &lead, at, tl);
                const char *uri;
                size_t ulen;
                bl_osc8_link (ls->v[at], ls->len[at], at_ord, &uri, &ulen, NULL, NULL);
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
                bl_place_target (&top, &lead, osc_line, tl);
                continue;
            }
            const char *u;
            size_t ulen;
            char uri[1024];
            bl_osc8_link (ls->v[osc_line], ls->len[osc_line], osc_ord, &u, &ulen, NULL, NULL);
            snprintf (uri, sizeof uri, "%.*s", (int) (ulen < sizeof uri ? ulen : sizeof uri - 1), u);
            if (uri[0] == '#')
            {
                /* "#ID" is the link with that id in this file. */
                size_t idlen = strlen (uri + 1);
                int done = 0;
                for (size_t i = 0; i < ls->n && !done; i++)
                {
                    int n = bl_osc8_link (ls->v[i], ls->len[i], -1, NULL, NULL, NULL, NULL);
                    for (int j = 0; j < n && !done; j++)
                    {
                        const char *pa, *x;
                        size_t plen, xlen;
                        bl_osc8_link (ls->v[i], ls->len[i], j, &x, &xlen, &pa, &plen);
                        for (size_t q = 0; q + 3 + idlen <= plen; q++)
                            if ((q == 0 || pa[q - 1] == ':') && !memcmp (pa + q, "id=", 3)
                                && !memcmp (pa + q + 3, uri + 1, idlen)
                                && (q + 3 + idlen == plen || pa[q + 3 + idlen] == ':'))
                            {
                                osc_line = i;
                                osc_ord = j;
                                prev_top = top;
                                prev_lead = lead;
                                bl_place_target (&top, &lead, i, tl);
                                done = 1;
                                break;
                            }
                    }
                }
                if (!done) notice = "OSC 8 link not found  (press RETURN)";
                continue;
            }
            if (getenv ("LESSSECURE")) continue;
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
            const char *hv = getenv (var);
            char *handler = hv && *hv ? strdup (hv) : NULL;
            int own = !hv;
            if (handler && !strcmp (handler, "-")) { free (handler); handler = NULL; own = 0; }
            if (!handler)
            {
                hv = getenv ("LESS_OSC8_ANY");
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
                    if (bl_examine_error (path, info, sizeof info)) { notice = info; continue; }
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
            bl_write (tty, "link done  (press RETURN)");
            bl_after_message (bl_less_tty_key (tty));
            bl_write (tty, "\r\n");
            if (enter && leave) bl_write (tty, enter);
        }
        else if (c == '&') {
            char pattern[sizeof filter_pat];
            if (bl_prompt_line (tty, "&", pattern, sizeof pattern) == 0) {
                /* The view stays where it was, as in less 668: the line at
                   the top, or with a new filter the first line from there
                   that it keeps (r98-a2-004). */
                size_t at = ls->n ? BL_FILE_LINE (ls, top < ls->n ? top : ls->n - 1) : file->n;
                filtered_start_known = 0;
                if (!*pattern) ls = file;
                else if (bl_filter (&filtered, file, pattern, o) == 0) {
                    ls = &filtered;
                    memcpy (filter_pat, pattern, sizeof filter_pat);
                }
                top = 0;
                while (top < ls->n && BL_FILE_LINE (ls, top) < at) top++;
                if (top >= ls->n) top = bl_end_top (ls, rows, o, cols);
                lead = 0;
                prev_top = top;
                prev_lead = 0;
                osc_line = SIZE_MAX;
                for (int m = 0; m < 26; ++m) marks[m] = SIZE_MAX;
            }
        }
        else if (c == 'F' && stream) {
            ls = file;
            top = bl_end_top (ls, rows, o, cols);
            lead = 0;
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
            if (bl_less_key (tty) == 'Z') break;
        }
        else if (c == ':') {
            int sub = tag_step ? 't' : examine ? 'e' : bl_less_key (tty);
            int next = files->index;
            if (sub == 'q' || sub == 'Q') break;
            if (sub == 'f') {
                notice = bl_file_info (info, sizeof info, file, ls, top, prompt_start,
                                   lead && (size_t) rows > lead ? rows - (int) lead : rows,
                                   manual[0] ? NULL : name, files, o, input_whole);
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
                        prev_top = top, prev_lead = lead, bl_place_target (&top, &lead, hit, tl),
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
                if (bl_files_open_error (files, files->names[next], info, sizeof info)) {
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
                if (next != files->index && bl_files_open_error (files, files->names[next], info, sizeof info)) {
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
                if (bl_files_open_error (files, files->names[to], info, sizeof info)) {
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
            if (sub == 'e' && !getenv ("LESSSECURE")) {
                char typed[4096], path[4096];
                if (bl_prompt_line (tty, "Examine: ", typed, sizeof typed) == 0) {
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
                            if (bl_examine_error (words[w], w ? other : why, sizeof why))
                                continue;
                            at = bl_files_insert (files, pos, words[w]);
                            if (at < 0) continue;
                            pos++;
                            if (first >= at) first++;
                        }
                        if (first < 0) first = at;
                    }
                    for (int w = 0; w < nwords; w++) free (words[w]);
                    free (words);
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
        else if ((c == '!' || c == 'v') && !getenv ("LESSSECURE")) {
            char cmd[4096] = "";
            if (c == '!' && bl_prompt_line (tty, "!", cmd, sizeof cmd) == 0)
            {
                /* As in less 668: the command's output is left on the
                   terminal's own screen, under the "!command" line, and
                   "!done (press RETURN)" waits before the page comes
                   back; any other key is the next command (r80-a2-011). */
                char run[sizeof cmd];
                bl_shell_expand (cmd, files->count ? files->names[files->index] : name,
                                 files->prev, run, sizeof run);
                if (enter && leave) bl_write (tty, leave);
                bl_run_command (tty, have_termios ? &old : NULL, &raw, run, NULL);
                fflush (stdout);
                bl_write (tty, "!done  (press RETURN)");
                bl_after_message (bl_less_tty_key (tty));
                bl_write (tty, "\r\n");
                if (enter && leave) bl_write (tty, enter);
            }
            if (c == 'v' && name) {
                /* LESSEDIT, by default "%E ?lm+%lm. %g": the editor, the
                   middle line of the screen and the file (r77-a2-012). */
                /* Copies: the shell's getenv may reuse one buffer for
                   variables assigned before the command. */
                const char *v = getenv ("VISUAL");
                if (!v || !*v) v = getenv ("EDITOR");
                char *editor = strdup (v && *v ? v : "vi");
                v = getenv ("LESSEDIT");
                char *proto = strdup (v && *v ? v : "%E ?lm+%lm. %g");
                if (editor && proto)
                {
                    pc.editor = editor;
                    bl_prompt_eval (proto, &pc, cmd, sizeof cmd);
                    bl_run_command (tty, have_termios ? &old : NULL, &raw, cmd, NULL);
                }
                free (editor);
                free (proto);
            }
            /* less 668 opens the file again after the command, so what
               an editor changed is shown at the same place; the prompt
               names the file again (r80-a2-014). */
            if (name && ((c == '!' && cmd[0]) || c == 'v')
                && bl_reload (name, file, streamp, o->squeeze) == 0)
            {
                stream = streamp ? *streamp : NULL;
                if (ls == &filtered && bl_filter (&filtered, file, filter_pat, o) != 0)
                    ls = file;
                if (top >= ls->n) top = bl_end_top (ls, rows, o, cols), lead = 0;
                if (found != SIZE_MAX && found >= ls->n) found = SIZE_MAX;
                first_prompt = 1;
            }
        }
        else if (c == '/' || c == '?')
        {
            char pat[128];
            size_t before = top, before_lead = lead;
            bl_inc_ctx inc = { ls, o, top, shown, hdr, numbered ? count : 1,
                               rows, cols, c == '?', prompt_row, lead };
            if (o->incsearch)
            {
                bl_edit_hook = bl_incsearch;
                bl_edit_hook_arg = &inc;
            }
            int pr = bl_prompt_edit (tty, c == '/' ? "/" : "?", pat, sizeof pat, 1);
            bl_edit_hook = NULL;
            bl_edit_hook_arg = NULL;
            if (o->incsearch && (inc.top != top || inc.lead != lead))
                top = inc.top, shown = inc.shown, lead = inc.lead;
            /* An empty pattern repeats the last one (a4-113), starting
               after the target line as n does. */
            int keep = 0, multi = 0, more = 0;
            char bare[sizeof pat];
            if (pr == 0 && pat[0]) bl_hist_add (pat);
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
            int repeat = pr == 0 && !bare[0] && last_pat[0];
            if (repeat)
                snprintf (bare, sizeof bare, "%s", last_pat);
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
                                    top, shown, bl_on_target (top, lead, bl_jump_off (o, rows)), numbered ? count : 1,
                                    &input_open) < 0)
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
                size_t hit = top, tl = bl_jump_off (o, rows);
                int other, wrapped = 0, start_file = last_reverse ? files->count - 1 : 0;
                /* ^K: the matches are highlighted where the page is. */
                if (keep)
                    found = SIZE_MAX, hl_off = 0, top = before, lead = before_lead;
                else if ((more & BL_SRCH_FIRST) && files->count > 1 && files->index != start_file)
                {
                    /* ^F in a later file: the search begins at the first
                       line of the first file (the last line of the last
                       one, searching back), going on with ^E (r93-a2-006). */
                    bl_files scan = *files;
                    scan.index = last_reverse ? files->count : -1;
                    other = bl_search_files (&scan, o, last_pat, last_reverse, &hit, multi ? INT_MAX : 1);
                    if (other < 0) notice = "Pattern not found  (press RETURN)";
                    else
                    {
                        bl_carry_search (o, files, other, hit, last_pat, last_reverse);
                        change_file = 1;
                        break;
                    }
                }
                else if ((more & BL_SRCH_FIRST)
                         ? bl_find_count (ls, o, last_pat, last_reverse && ls->n ? ls->n - 1 : 0,
                                          last_reverse, numbered ? count : 1, &hit)
                         : bl_search_wrap (ls, o, last_pat, last_reverse, repeat, top, shown,
                                           bl_on_target (top, lead, tl),
                                           numbered ? count : 1, &hit, last_wrap, &wrapped))
                {
                    bl_place_target (&top, &lead, hit, tl);
                    found = hit, seek_match = 1, hl_off = 0, prev_top = before, prev_lead = before_lead;
                    if (wrapped)
                        notice = last_reverse ? "Search hit top; continuing at bottom  (press RETURN)"
                                              : "Search hit bottom; continuing at top  (press RETURN)";
                }
                else if ((multi || (repeat && last_multi))
                         && (other = bl_search_files (files, o, last_pat, last_reverse, &hit, INT_MAX)) >= 0)
                {
                    bl_carry_search (o, files, other, hit, last_pat, last_reverse);
                    change_file = 1;
                    break;
                }
                else notice = "Pattern not found  (press RETURN)";
            }
            if (have_termios) tcsetattr (tty, TCSANOW, &raw);
        }
        else if ((c == 'n' || c == 'N') && last_pat[0])
        {
            int rev = (c == 'N') ? !last_reverse : last_reverse;
            size_t hit = top, tl = bl_jump_off (o, rows);
            size_t target_line = bl_on_target (top, lead, tl);
            size_t at = found != SIZE_MAX && found >= top && found <= target_line ? found : target_line;
            if (ls == file && bl_fill_search (file, o, last_pat, rev, last_wrap, 0, 1, top, shown, at,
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
            if (bl_search_wrap (ls, o, last_pat, rev, 1, top, shown, at,
                                numbered ? count : 1, &hit, last_wrap, &wrapped))
            {
                prev_top = top, prev_lead = lead, bl_place_target (&top, &lead, hit, tl);
                found = hit, seek_match = 1, hl_off = 0;
                if (wrapped)
                    notice = rev ? "Search hit top; continuing at bottom  (press RETURN)"
                                 : "Search hit bottom; continuing at top  (press RETURN)";
            }
            else if ((last_multi || cross)
                     && (other = bl_search_files (files, o, last_pat, rev, &hit, INT_MAX)) >= 0)
            {
                bl_carry_search (o, files, other, hit, last_pat, last_reverse);
                change_file = 1;
                break;
            }
            else notice = "Pattern not found  (press RETURN)";
        }
        else if (c == 'n' || c == 'N')
            notice = "No previous regular expression  (press RETURN)";
        else if (c == '-' || c == '_')
        {
            static char msg[160];
            bl_write (tty, c == '-' ? "-" : "_");
            int letter = bl_less_key (tty);
            /* -^PX changes X with no message; -+X puts X back to its
               default and -!X sets the opposite of the default, as in
               less 668 (r93-a2-017). */
            int quiet = 0, how = 0;
            if (c == '-' && letter == 0x10) { quiet = 1; letter = bl_less_key (tty); }
            if (c == '-' && (letter == '+' || letter == '!'))
            {
                how = letter;
                bl_write (tty, how == '+' ? "+" : "!");
                letter = bl_less_key (tty);
            }
            if (how)
            {
                int arg = bl_less_option_arg (letter);
                const char *what = NULL;
                if (arg < 0)
                {
                    if (letter > ' ' && letter < 127)
                    {
                        snprintf (msg, sizeof msg, "There is no -%c option  (press RETURN)", letter);
                        notice = msg;
                    }
                    continue;
                }
                /* less 668 takes -x, -j and -# as strings. */
                if (arg == 's' || strchr ("xj#", letter))
                    what = "Cannot use \"-+\" or \"--\" for a string option";
                else if (arg && how == '!')
                    what = "Can't use \"-!\" for a numeric option";
                else
                {
                    bl_less_reset (o, (char) letter);
                    if (how == '!') bl_less_apply (o, (char) letter, NULL);
                    what = bl_less_toggle (o, letter, 0);
                }
                if (what && !quiet)
                {
                    snprintf (msg, sizeof msg, "%s  (press RETURN)", what);
                    notice = msg;
                }
                continue;
            }
            if (letter == c) {
                /* -- and __ read a long option name, or enough of it to
                   tell it from the others, ended by RETURN (r91-a2-007). */
                char lname[64];
                bl_write (tty, "\r\033[K");
                int pr = bl_prompt_line (tty, c == '-' ? "--" : "__", lname, sizeof lname);
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                if (pr != 0 || !lname[0]) continue;
                letter = bl_less_find_long (lname);
                if (letter <= 0) {
                    snprintf (msg, sizeof msg, "There is no --%s option  (press RETURN)", lname);
                    notice = msg;
                    continue;
                }
                if (letter == 2 && c == '-' && !strncasecmp (lname, "header", strlen (lname)))
                {
                    /* --header reads L,C,N at a "Header lines: " prompt;
                       N defaults to the first line on the screen
                       (r93-a2-001). */
                    char value[64];
                    bl_write (tty, "\r\033[K");
                    int hr = bl_prompt_line (tty, "Header lines: ", value, sizeof value);
                    if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                    if (hr == 0 && value[0])
                        bl_less_header (o, value + strspn (value, " "), o->header > 0 ? o->header_start : top);
                    continue;
                }
                /* Long-only options have nothing to change here. */
                if (letter < ' ') continue;
            }
            if (letter == 'j' && c == '-') {
                /* -j takes its value at a "Target line: " prompt, as the
                   startup form does from the command line (r76-a2-005). */
                char value[64];
                bl_write (tty, "\r\033[K");
                int pr = bl_prompt_line (tty, "Target line: ", value, sizeof value);
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                if (pr != 0) continue;
                const char *v = value + strspn (value, " ");
                if (!*v) { /* Nothing typed: report the setting, as _j does. */ }
                else if (*v == '.') {
                    if (!isdigit ((unsigned char) v[1])) { notice = "Invalid fraction  (press RETURN)"; continue; }
                    bl_less_apply (o, 'j', v);
                    continue;
                } else {
                    const char *d = v + (*v == '-' || *v == '+');
                    if (!isdigit ((unsigned char) *d)) { notice = "Invalid number  (press RETURN)"; continue; }
                    bl_less_apply (o, 'j', v);
                    continue;
                }
            }
            if (letter == 'x' && c == '-') {
                /* -x reads the new stops (N or N,M,...) at a "Tab stops: "
                   prompt; a value with no usable stop leaves them as they
                   were, and nothing typed reports them as _x does, as in
                   less 668 (r79-a2-008). */
                char value[128];
                bl_write (tty, "\r\033[K");
                int pr = bl_prompt_line (tty, "Tab stops: ", value, sizeof value);
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                if (pr != 0) continue;
                if (value[0]) {
                    bl_less_opts next = *o;
                    bl_less_apply (&next, 'x', value + strspn (value, " "));
                    if (next.ntabstops > 0) *o = next;
                    continue;
                }
            }
            const char *what = letter > 0 && letter < 128 ? bl_less_toggle (o, letter, c == '-') : NULL;
            if (quiet && what) msg[0] = '\0';
            else if (what) snprintf (msg, sizeof msg, "%s  (press RETURN)", what);
            else if (letter > ' ' && letter < 127)
                snprintf (msg, sizeof msg, "There is no -%c option  (press RETURN)", letter);
            else msg[0] = '\0';
            if (msg[0]) notice = msg;
        }
        else if (c == 's' && !name && !getenv ("LESSSECURE"))
        {
            /* Save piped input. */
            char path[4096];
            if (bl_prompt_line (tty, "log file: ", path, sizeof path) == 0 && path[0])
            {
                FILE *fp = fopen (path, "w");
                if (fp) { bl_write_lines (fp, file, 0, file->n); fclose (fp); }
                else notice = "Cannot write to file  (press RETURN)";
            }
        }
        else if (c == 's')
            notice = "Input is not a pipe  (press RETURN)";
        else if (c == '|' && !getenv ("LESSSECURE"))
        {
            /* | MARK COMMAND: the text from the screen to the mark goes to
               COMMAND's input; "." is the screen, "^" and "$" the ends. */
            bl_write (tty, "|mark: ");
            int m = bl_less_key (tty);
            size_t from = top, to = top + shown;
            if (m == '^') from = 0;
            else if (m == '$') to = ls->n;
            else if (m >= 'a' && m <= 'z' && marks[m - 'a'] != SIZE_MAX)
            {
                size_t at = marks[m - 'a'];
                if (at < top) from = at; else to = at + 1;
            }
            else if (m != '.' && m != BL_KEY_RET) continue;
            char cmd[4096];
            bl_write (tty, "\r\033[K");
            if (bl_prompt_line (tty, "!", cmd, sizeof cmd) == 0)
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
                    bl_write_lines (fp, ls, from, to);
                    pclose (fp);
                    sigaction (SIGPIPE, &oldpipe, NULL);
                    bl_intr = 0;
                }
                if (have_termios) tcsetattr (tty, TCSANOW, &raw);
                /* Leave the command's output on the normal screen. Wait
                   for acknowledgement before repainting the file. */
                if (enter && leave) bl_write (tty, enter);
                bl_write (tty, "|done  (press RETURN)");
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
        int scol = o->status_col ? o->status_col_width : 0;
        int body_cols = cols > scol + 1 ? cols - scol : cols;
        bl_hl_pat = last_pat[0] && !hl_off && o->hilite != 'G' ? last_pat : NULL;
        bl_hl_icase = o->icase;
        bl_hl_line = o->hilite == 'g' ? found : SIZE_MAX;
        for (int pass = 0; pass < 2; pass++)
            for (size_t i = pass ? top : hstart; i < (pass ? top + shown : hstart + hdr) && i < ls->n; i++)
            {
                if (scol)
                {
                    int ch = ' ';
                    if (last_pat[0] && bl_search_match (ls->v[i], last_pat, o)) ch = '*';
                    else
                        for (int m = 0; m < 26; m++)
                            if (marks[m] == i) { ch = 'a' + m; break; }
                    printf ("%c%*s", ch, scol - 1, "");
                }
                bl_render_line (ls->v[i], ls->len[i], o, i, BL_FILE_LINE (ls, i), body_cols);
            }
        bl_hl_pat = NULL;
        fflush (stdout);
    }
    /* The page this file was left at, for when it is shown again. */
    if (change_file > 0 && name && ls->n)
    {
        size_t *keep = bl_files_pos (files, name, 1);
        if (keep) *keep = BL_FILE_LINE (ls, top < ls->n ? top : ls->n - 1);
    }
    free (enter); free (leave);
    free (filtered.v); free (filtered.len); free (filtered.num);
    bl_pending_tty = -1;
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
    /* Long-only options; letter 1 means "accepted, no effect", 2 takes a value. */
    { 1, "no-keypad", 0 }, { 1, "mouse", 0 }, { 1, "MOUSE", 0 }, { 1, "use-color", 0 },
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

/* The argument type ('s', 'n' or 0) of option letter LETTER, or -1 when
   there is no such option. */
static int
bl_less_option_arg (int letter)
{
    for (size_t i = 0; letter > ' ' && letter < 127 && i < BL_LESS_NOPTS; i++)
        if (bl_less_options[i].letter == letter) return bl_less_options[i].arg;
    return -1;
}

/* The letter of the long option NAME, or of the only one NAME begins,
   ignoring case as less 668 does when it compares (so "LINE-NUM" is
   not enough); 1 or 2 for long-only options, 0 when there is none. */
static int
bl_less_find_long (const char *name)
{
    size_t len = strlen (name);
    int letter = 0, matches = 0;
    for (size_t i = 0; i < BL_LESS_NOPTS; i++)
    {
        if (!strcmp (bl_less_options[i].name, name)) return bl_less_options[i].letter;
        if (!strncasecmp (bl_less_options[i].name, name, len))
        {
            matches++;
            if (!strncmp (bl_less_options[i].name, name, len)) letter = bl_less_options[i].letter;
        }
    }
    return matches == 1 ? letter : 0;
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
    case 'e': o->eof_quit = o->eof_quit == 2 ? 2 : 1; break;
    case 'E': o->eof_quit = 2; break;
    case 'F': o->quit_if_one = 1; break;
    case 'K': o->quit_on_intr = 1; break;
    case 'L': bl_no_lessopen = 1; break;
    case 'i': o->icase = o->icase == 2 ? 2 : 1; break;
    case 'I': o->icase = 2; break;
    case 'm': if (o->prompt != 'M') o->prompt = 'm'; break;
    case 'M': o->prompt = 'M'; break;
    case 'n': o->numbers = 0; break;
    case 'N': o->numbers = 1; break;
    case 's': o->squeeze = 1; break;
    case 'S': o->chop = 1; break;
    case 'x':
    {
        /* N or N,M,...: each stop must be past the one before; the others
           are ignored, and 0 alone leaves stops every 8, as in less 668. */
        const char *p = value;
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
    case 'D': if (value) bl_set_color (value); break;
    case '~': o->no_tilde = 1; break;
    case 'R': o->rawctl = 'R'; break;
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
    case '#': o->shift_step = atoi (value) > 0 ? atoi (value) : 0; break;
    case '"':
        /* One character opens and closes a quoted file name, two are the
           open and the close quote (r94-a2-012). */
        if (value[0])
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
        if (bl_lesskey_binary (value, NULL) < 0)
            fprintf (stderr, "Cannot use lesskey file \"%s\"\n", value);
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
    case 'L': bl_no_lessopen = 0; break;
    case 'i': case 'I': o->icase = 0; break;
    case 'm': case 'M': o->prompt = 0; break;
    case 'n': case 'N': o->numbers = 0; break;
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
    case '#': o->shift_step = 0; break;
    case '"': o->quotes[0] = o->quotes[1] = 0; break;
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

/* Is VALUE a less number (an optional sign and digits; -x takes a list
   such as "4,8")? */
static int
bl_less_number (const char *value)
{
    const char *p = value;
    if (*p == '-' || *p == '+') p++;
    if (*p == '.' && isdigit ((unsigned char) p[1])) return 1;   /* -j .5 */
    if (!isdigit ((unsigned char) *p)) return 0;
    while (isdigit ((unsigned char) *p)) p++;
    return !*p || *p == ',' || *p == '.';
}

/* Parse WORDS[0..N) as less does (LESS uses IN_ENV: the leading dash is
   optional and a string value ends at '$'). Options end at the first file
   name, which with the rest goes to FILES when it is set. Unknown options
   and missing values are reported as less reports them, and parsing goes
   on; a bad number in the option's own word ends less quietly, as it does
   there. Returns 1 for --help, 2 for --version, 3 to quit, -1 for a
   bash-os usage error (-n LINES), else 0. */
static int
bl_less_parse (bl_less_opts *o, char **words, int n, int in_env, char **files, int *nfiles)
{
    int end_options = 0;
    for (int i = 0; i < n; i++)
    {
        char *w = words[i];
        if (!end_options && !strcmp (w, "--") && !in_env) { end_options = 1; continue; }
        if (!end_options && w[0] == '+')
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
            }
            else if ((cmd[0] == '-' || cmd[0] == '_') && cmd[1])
            {
                /* +-X runs the -X command: it changes option X (a4-138). */
                if (cmd[0] == '-' && cmd[1] == '+') bl_less_reset (o, cmd[2]);
                else if (cmd[0] == '-' && !bl_less_toggle (o, cmd[1], 1))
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
            continue;
        }
        if (!end_options && w[0] == '-' && w[1] == '-' && w[2])
        {
            const char *name = w + 2, *eq = strchr (name, '=');
            size_t nl = eq ? (size_t) (eq - name) : strlen (name);
            int found = -1, matches = 0;
            for (size_t k = 0; k < BL_LESS_NOPTS; k++)
            {
                if (strncmp (bl_less_options[k].name, name, nl)) continue;
                if (!bl_less_options[k].name[nl]) { found = (int) k; matches = 1; break; }
                if (found < 0 || bl_less_options[k].letter <= 2
                    || bl_less_options[found].letter != bl_less_options[k].letter) matches++;
                found = (int) k;
            }
            if (matches != 1)
            {
                fprintf (stderr, "There is no %.*s option (\"less --help\" for help)\n", (int) nl, name);
                continue;
            }
            char letter = bl_less_options[found].letter, arg = bl_less_options[found].arg;
            const char *value = eq ? eq + 1 : NULL;
            char shown[64];
            if (letter > 2)
                snprintf (shown, sizeof shown, "-%c (--%s)", letter, bl_less_options[found].name);
            else
                snprintf (shown, sizeof shown, "--%s", bl_less_options[found].name);
            if (arg && !value)
            {
                if (i + 1 < n) value = words[++i];
                else
                {
                    fprintf (stderr, "%s is required after %s\n", arg == 'n' ? "Number" : "Value", shown);
                    continue;
                }
            }
            if (arg == 'n' && !bl_less_number (value))
            {
                /* less: "--window=x" names the word; "--tabs=x" is silent. */
                if (!eq)
                    fprintf (stderr, "Number is required after %s\n", shown);
                else if (letter != 'x')
                    fprintf (stderr, "Number is required after %s\n", name);
                if (eq) return 3;
                continue;
            }
            if (letter == 1 && !strcmp (bl_less_options[found].name, "use-color"))
                bl_use_color = 1;
            if (letter == 2 && !strcmp (bl_less_options[found].name, "line-num-width"))
            {
                /* As in less 668: at most 16, else the default. */
                long v = strtol (value, NULL, 10);
                if (v > 16)
                    fprintf (stderr, "Line number width must not be larger than 16\n");
                o->numwidth = v > 16 ? 7 : v < 0 ? 0 : (int) v;
            }
            if (letter == 1 && !strcmp (bl_less_options[found].name, "wordwrap"))
                o->wordwrap = 1;
            if (letter == 1 && !strcmp (bl_less_options[found].name, "incsearch"))
                o->incsearch = 1;
            if (letter == 1 && !strcmp (bl_less_options[found].name, "no-number-headers"))
                o->no_number_headers = 1;
            if (letter == 1 && !strcmp (bl_less_options[found].name, "save-marks"))
                o->save_marks = 1;
            if (letter == 1 && !strcmp (bl_less_options[found].name, "redraw-on-quit"))
                o->redraw_on_quit = 1;
            if (letter == 1 && !strcmp (bl_less_options[found].name, "follow-name"))
                o->follow_name = 1;
            if (letter == 1 && !strncasecmp (bl_less_options[found].name, "proc-", 5))
            {
                /* --proc-X handles X as without -U, --PROC-X shows it as
                   a control character (r93-a2-002). */
                const char *what = bl_less_options[found].name + 5;
                int how = bl_less_options[found].name[0] == 'P' ? 2 : 1;
                if (!strcasecmp (what, "backspace")) o->proc_bs = how;
                else if (!strcasecmp (what, "tab")) o->proc_tab = how;
                else o->proc_ret = how;
            }
            if (letter == 2 && !strcmp (bl_less_options[found].name, "header"))
                bl_less_header (o, value, 0);
            if (letter == 2 && !strcmp (bl_less_options[found].name, "status-col-width"))
            {
                /* As in less 668: 1 to 4 columns, else the default
                   (r93-a2-009). */
                long v = strtol (value, NULL, 10);
                if (v > 4)
                    fprintf (stderr, "Status column width must not be larger than 4\n");
                o->status_col_width = v > 4 ? 2 : v < 1 ? 1 : (int) v;
            }
            if (letter == 1 && !strcmp (bl_less_options[found].name, "show-preproc-errors"))
                o->preproc_errors = 1;
            if (letter == 1 && !strcasecmp (bl_less_options[found].name, "mouse"))
                o->mouse = bl_less_options[found].name[0] == 'M' ? 2 : 1;
            if (letter == 2 && !strcmp (bl_less_options[found].name, "wheel-lines"))
                o->wheel_lines = atoi (value) > 0 ? atoi (value) : 0;
            if (letter == 2 && !strcmp (bl_less_options[found].name, "modelines"))
                o->modelines = atoi (value) > 0 ? atoi (value) : 0;
            if (letter == 2 && !strcmp (bl_less_options[found].name, "match-shift"))
            {
                int frac = strchr (value, '.') != NULL;
                o->match_shift_frac = frac ? strtod (value, NULL) : 0;
                o->match_shift = frac ? -1 : atoi (value) > 0 ? atoi (value) : 0;
            }
            if (letter == 2 && !strcmp (bl_less_options[found].name, "rscroll"))
                o->rscroll = value[0] ? (unsigned char) value[0] : 0;
            if (letter == 2 && !strcmp (bl_less_options[found].name, "search-options"))
                snprintf (o->search_opts, sizeof o->search_opts, "%s", value);
            if (letter == 2 && !strcmp (bl_less_options[found].name, "lesskey-src"))
            {
                free (o->lesskey);
                o->lesskey = strdup (value);
            }
            /* --lesskey-content=TEXT: bindings over those of the lesskey
               files and LESSKEY_CONTENT (r93-a2-015). */
            if (letter == 2 && !strcmp (bl_less_options[found].name, "lesskey-content"))
                free (bl_lesskey_content (value, NULL));
            if (letter > 2)
            {
                int r = bl_less_apply (o, letter, arg ? value : NULL);
                if (r) return r;
            }
            continue;
        }
        int cluster = !end_options && ((w[0] == '-' && w[1]) || (in_env && w[0]));
        if (!cluster)
        {
            if (files) files[(*nfiles)++] = w;
            end_options = 1;
            continue;
        }
        const char *p = w[0] == '-' ? w + 1 : w;
        /* bash-os: a word "-n LINES" or "-nLINES" sets the page size. A -n
           not followed by a number is less's own -n (no line-number
           tracking), so "less -n FILE" reads FILE as less does. */
        if (!in_env && !strcmp (w, "-n") && i + 1 < n && bl_str_is_num (words[i + 1]))
        {
            o->rows = atoi (words[++i]);
            if (o->rows < 2) o->rows = bl_term_rows ();
            continue;
        }
        if (!in_env && w[0] == '-' && w[1] == 'n' && w[2])
        {
            if (!bl_str_is_num (w + 2)) { builtin_error ("-n: invalid number: %s", w + 2); return -1; }
            o->rows = atoi (w + 2);
            if (o->rows < 2) o->rows = bl_term_rows ();
            continue;
        }
        if (!in_env && !strcmp (w, "-h")) return 1;
        int reset = 0;
        for (; *p; p++)
        {
            char letter = *p;
            if (letter == '+') { reset = 1; continue; }
            if (letter == '-')
                continue;
            if (reset)
            {
                /* "-+X" puts X back to its default, overriding LESS. */
                bl_less_reset (o, letter);
                reset = 0;
                continue;
            }
            int k = -1;
            for (size_t j = 0; j < BL_LESS_NOPTS; j++)
                if (bl_less_options[j].letter == letter) { k = (int) j; break; }
            if (k < 0)
            {
                fprintf (stderr, "There is no -%c option (\"less --help\" for help)\n", letter);
                continue;
            }
            char arg = bl_less_options[k].arg;
            if (!arg)
            {
                int r = bl_less_apply (o, letter, NULL);
                if (r) return r;
                continue;
            }
            /* The value is the rest of the word, else the next word. */
            char *value = p[1] ? (char *) p + 1 : NULL;
            char *owned = NULL;
            int attached = value != NULL;
            if (!value && i + 1 < n) value = words[++i];
            if (value && in_env && arg == 's' && strchr (value, '$'))
            {
                owned = strndup (value, (size_t) (strchr (value, '$') - value));
                value = owned;
            }
            if (!value)
                fprintf (stderr, "%s is required after -%c (--%s)\n", arg == 'n' ? "Number" : "Value",
                         letter, bl_less_long_name (letter));
            else if (arg == 'n' && !bl_less_number (value))
            {
                if (!attached)
                    fprintf (stderr, "Number is required after -%c (--%s)\n", letter, bl_less_long_name (letter));
                else
                {
                    if (letter != 'x') fprintf (stderr, "Number is required after -%c\n", letter);
                    return 3;
                }
            }
            else
            {
                int r = bl_less_apply (o, letter, value);
                if (r) { free (owned); return r; }
            }
            free (owned);
            break;
        }
    }
    return 0;
}

/* The argument type ('s', 'n' or 0) of option LETTER, or of the long
   option NAME (LEN bytes, possibly abbreviated) when LETTER is 0. */
static char
bl_less_arg_type (char letter, const char *name, size_t len)
{
    for (size_t k = 0; k < BL_LESS_NOPTS; k++)
    {
        if (letter && bl_less_options[k].letter == letter) return bl_less_options[k].arg;
        if (!letter && len && !strncmp (bl_less_options[k].name, name, len))
            return bl_less_options[k].arg;
    }
    return 0;
}

/* Split LESS into words for bl_less_parse, as less reads it (r77-a2-002):
   a string option's value skips leading blanks and runs, blanks included,
   to a '$' or the end, and option letters may follow the '$' directly
   (LESS='-RmPm<prompt>$PM<prompt>$', as pydoc and man-db set it). A
   number value ends at the first character that cannot be part of it.
   BUF must hold 2 * strlen (ENV) + 2 bytes. Returns the number of words. */
static int
bl_less_env_words (const char *env, char *buf, char **words, int max)
{
    int n = 0;
    const char *p = env;
    char *o = buf;
#define BL_BLANK(ch) ((ch) == ' ' || (ch) == '\t')
    while (n < max)
    {
        while (BL_BLANK (*p)) p++;
        if (!*p) break;
        words[n++] = o;
        if (p[0] == '-' && p[1] == '-' && p[2])
        {
            /* --name=VALUE: a string value runs to '$', as above. */
            const char *q = p + 2;
            while (*q && !BL_BLANK (*q) && *q != '=') q++;
            int string = *q == '=' && bl_less_arg_type (0, p + 2, (size_t) (q - p - 2)) == 's';
            if (string)
            {
                while (p <= q) *o++ = *p++;
                while (*p && *p != '$') *o++ = *p++;
                if (*p == '$') p++;
            }
            else
                while (*p && !BL_BLANK (*p)) *o++ = *p++;
            *o++ = '\0';
            continue;
        }
        if (*p == '+')
        {
            while (*p && !BL_BLANK (*p)) *o++ = *p++;
            *o++ = '\0';
            continue;
        }
        while (*p == '-') *o++ = *p++;
        while (*p && !BL_BLANK (*p))
        {
            char c = *p++;
            *o++ = c;
            if (c == '+')
            {
                /* -+X resets X; X takes no value here. */
                if (*p && !BL_BLANK (*p)) *o++ = *p++;
                continue;
            }
            char arg = c > 2 ? bl_less_arg_type (c, NULL, 0) : 0;
            if (arg == 's')
            {
                if (!*p || BL_BLANK (*p))
                {
                    /* The value follows the blanks after the letter. */
                    while (BL_BLANK (*p)) p++;
                    if (!*p || n >= max) break;
                    *o++ = '\0';
                    words[n++] = o;
                }
                while (*p && *p != '$') *o++ = *p++;
                if (*p == '$') p++;
                break;
            }
            if (arg == 'n' && *p && !BL_BLANK (*p))
            {
                /* -x4S: the number, then the options after it. */
                const char *digits = p + (*p == '-' || *p == '+');
                if (!*digits || !strchr ("0123456789.", *digits)) continue;
                while (p < digits) *o++ = *p++;
                while (*p && strchr ("0123456789.,", *p)) *o++ = *p++;
                if (*p == '$') p++;
                if (*p && !BL_BLANK (*p) && n < max)
                {
                    *o++ = '\0';
                    words[n++] = o;
                }
            }
        }
        *o++ = '\0';
    }
#undef BL_BLANK
    return n;
}

static void
bl_less_usage (void)
{
    puts ("less [-F] [-N] [-S] [-n LINES] [FILE...]");
    puts ("less [-eEFiIMmNsSRrX] [-p PATTERN] [-x N] [-z N] [+CMD] [FILE...]");
    puts ("  --use-color     colour line numbers, the prompt, messages, control");
    puts ("                  characters, search matches and the rscroll mark");
    puts ("  -Dxcolor        the colour of part x: N, P, E, C, S, R with --use-color;");
    puts ("                  d, u, s for bold, underline and standout text");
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
    free (o->pattern);
    o->pattern = NULL;
    if (!o->every_cmd[0]) return;
    snprintf (cmd, sizeof cmd, "%s", o->every_cmd);
    bl_less_parse (o, &word, 1, 1, NULL, &none);
}

int
less_builtin (WORD_LIST *list)
{
    bl_less_opts o;
    memset (&o, 0, sizeof o);
    bl_no_lessopen = 0;
    bl_unget_n = 0;
    o.rows = bl_term_rows ();
    o.numwidth = 7;
    o.status_col_width = 2;
    o.match_shift = -1;
    o.charset = bl_less_charset ();
    bl_attr_setup ();
    bl_lines ls = { 0 };
    int rc = EXECUTION_SUCCESS;

    /* LESS first (git runs its pager with LESS=FRX), then the arguments;
       options may follow file names, as in less. */
    int nwords = 0;
    for (WORD_LIST *p = list; p; p = p->next) nwords++;
    char **words = malloc ((size_t) (nwords + 1) * sizeof *words);
    char **files = malloc ((size_t) (nwords + 1) * sizeof *files);
    /* A lesskey source file comes first; --lesskey-src may name it. */
    const char *src = NULL;
    for (WORD_LIST *p = list; p; p = p->next)
    {
        const char *w = p->word->word;
        if (!strcmp (w, "--")) break;
        if (!strncmp (w, "--lesskey-src=", 14)) src = w + 14;
        else if (!strcmp (w, "--lesskey-src") && p->next) src = p->next->word->word;
    }
    char *keyenv = bl_lesskey_load (src);
    char *env = getenv ("LESS") ? strdup (getenv ("LESS")) : keyenv;
    if (env != keyenv) free (keyenv);
    if (!words || !files || (getenv ("LESS") && !env))
    {
        free (words); free (files); free (env);
        builtin_error ("out of memory");
        return EXECUTION_FAILURE;
    }
    int nfiles = 0, r = 0;
    if (env)
    {
        char *ewords[64];
        char *ebuf = malloc (2 * strlen (env) + 2);
        if (!ebuf)
        {
            free (words); free (files); free (env);
            builtin_error ("out of memory");
            return EXECUTION_FAILURE;
        }
        int ne = bl_less_env_words (env, ebuf, ewords, 64);
        r = bl_less_parse (&o, ewords, ne, 1, NULL, NULL);
        free (ebuf);
    }
    if (!r)
    {
        nwords = 0;
        for (WORD_LIST *p = list; p; p = p->next) words[nwords++] = p->word->word;
        r = bl_less_parse (&o, words, nwords, 0, files, &nfiles);
    }
    free (env);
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
        free (words); free (files); free (o.pattern); free (o.logfile); free (o.lesskey);
        free (o.tag); free (o.tagfile);
        bl_less_reset (&o, 'P');
        return r < 0 ? EX_USAGE : EXECUTION_SUCCESS;   /* 3: less quits quietly */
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
        bl_files pages = { files, nfiles, 0, owned };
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
            }
            bl_files_unready (&pages);
            if (!ready && pages.count && pages.have_input && !strcmp (pages.names[pages.index], "-")) {
                bl_lines_free (&ls);
                ls = pages.input;
                memset (&pages.input, 0, sizeof pages.input);
                pages.have_input = 0;
                bl_preproc_status = 0;
                ready = 1;
            }
            if (!ready && pages.count && bl_less_skip_directory (pages.names[pages.index], o.force)) {
                /* With nothing left to show, less 668 fails on a terminal
                   (r98-a2-012), unless -f; copying to a pipe it succeeds. */
                if (++pages.index >= pages.count) { if (!o.force) rc = EXECUTION_FAILURE; break; }
                bl_lines_free (&ls);
                continue;
            }
            if (!ready && pages.count && bl_read_file_operand (pages.names[pages.index], &ls, &stream) < 0) {
                if (++pages.index >= pages.count) { rc = EXECUTION_FAILURE; break; }
                bl_lines_free (&ls);
                continue;
            }
            /* A pipe is read as the pages need it (r99-a2-018), unless
               an option needs all of it first: -o logs it, -s squeezes
               it, and +G, +N, +N%, -p and +F start at its end or in it. */
            struct stat in_st;
            int lazy = !pages.count && !o.logfile && !o.squeeze && !o.start_end && o.start_line <= 0
                       && o.start_pct <= 0 && !o.pattern && !o.follow
                       && fstat (STDIN_FILENO, &in_st) == 0 && !S_ISREG (in_st.st_mode);
            if (lazy)
            {
                /* bl_interactive reads it, once it watches the terminal. */
                bl_pending_end ();
                bl_pending_fd = STDIN_FILENO;
                bl_pending_cut = bl_pending_keyed = 0;
            }
            else if (!pages.count && bl_read_stream (stdin, &ls) < 0) {
                rc = EXECUTION_FAILURE;
                break;
            }
            if (!pages.count && o.logfile)
            {
                /* -o copies piped input to a file; when it exists less 668
                   asks first, and -O replaces it without asking
                   (r92-a2-008). Without a terminal to ask, nothing is
                   logged. */
                struct stat lst;
                int answer = 'O', lfd = -1;
                if (!o.log_over && stat (o.logfile, &lst) == 0)
                {
                    char q[4200];
                    snprintf (q, sizeof q, "Warning: \"%s\" exists; Overwrite, Append, Don't log, or Quit? ",
                              o.logfile);
                    answer = bl_ask (q);
                    while (!(answer > 0 && answer < 0x100 && strchr ("OoAaDdQ", answer)))
                    {
                        if (answer < 0) { answer = 'D'; break; }
                        if (answer == BL_KEY_INTR) { answer = 'Q'; break; }
                        answer = bl_ask ("Overwrite, Append, Don't log, or Quit? "
                                         "(Type \"O\", \"A\", \"D\" or \"Q\") ");
                    }
                }
                if (answer == 'Q') break;
                if (answer == 'O' || answer == 'o')
                    lfd = open (o.logfile, O_WRONLY | O_CREAT | O_TRUNC, 0666);
                else if (answer == 'A' || answer == 'a')
                    lfd = open (o.logfile, O_WRONLY | O_APPEND);
                if (lfd >= 0)
                {
                    for (size_t i = 0; i < ls.n; i++)
                        if (write (lfd, ls.v[i], ls.len[i]) < 0) break;
                    close (lfd);
                }
                else if (answer != 'D' && answer != 'd')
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
            int again = bl_interactive (&ls, &o, &pages, &stream);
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
        if (!nfiles && bl_copy_stream (stdin) < 0) rc = EXECUTION_FAILURE;
        for (int i = 0; i < nfiles; ++i) {
            if (bl_less_skip_directory (files[i], o.force)) continue;
            if (bl_read_file_operand (files[i], NULL, NULL) < 0) rc = EXECUTION_FAILURE;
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
    free (o.lesskey);
    free (o.tag);
    free (o.tagfile);
    free (o.tag_pat);
    return rc;
}

char *less_doc[] = {
    "Page through input with a small less-shaped interface.",
    "",
    "    less [-F] [-N] [-S] [-n LINES] [FILE...]",
    "    less [-eEFiIMmNsSRrX] [-p PATTERN] [-x N] [-z N] [+CMD] [FILE...]",
    "",
    "    -F          quit if content fits on one screen",
    "    -N          show line numbers",
    "    -S          chop long lines to screen width",
    "    -n LINES    override screen-page size",
    "    -e, -E      quit at the second or the first end of the input",
    "    -i, -I      searches ignore case (-i only for lower-case patterns)",
    "    -m, -M      longer prompts: percentage, then line range",
    "    -s          show runs of blank lines as one",
    "    -x N[,M...] tab stops every N columns, or at N, M, ... (the last gap repeats)",
    "    -z N        SPACE and b move N lines (N < 0: the screen less N)",
    "    -p PATTERN  start at the first line matching PATTERN",
    "    +G, +N, +/PATTERN  start at the end, at line N, at PATTERN",
    "    -R          pass ANSI colour and OSC 8 hyperlink sequences raw",
    "    --use-color, -Dxcolor  colour line numbers (N), the prompt (P),",
    "                messages (E), control characters (C), search matches (S)",
    "                and the rscroll mark (R); -Dd, -Du, -Ds colour bold,",
    "                underline and standout text",
    "    -r          pass all control characters raw",
    "    -U          show backspace, tab and carriage return as ^H, ^I, ^M",
    "    -P PROMPT   the short prompt, in less(1)'s prompt language (%f, ?e...);",
    "                -Pm, -PM, -P= and -Pw set the -m, -M, = and F prompts",
    "    -o, -O FILE copy piped input to FILE (-O replaces an existing one)",
    "    -# N        columns per sideways scroll (RIGHT, LEFT, ESC-), ESC-()",
    "    -f          open a file that looks binary without asking",
    "    -K          an interrupt (^C) quits with status 2; without -K it",
    "                cancels the current command and less goes on",
    "    -X and the other less(1) options are accepted; options may be",
    "    clustered (-FRX), and LESS is read first, as git sets LESS=FRX.",
    "",
    "On a terminal, control characters are shown as less(1) shows them unless",
    "-r or -R is given: ESC as \"ESC\" and other control characters as ^X in",
    "standout, bytes that are not characters (LESSCHARSET or the locale) as",
    "<XX>; backspace overstrike shows as bold or underline.",
    "",
    "Interactive keys: space/f next page, b previous page, j/k line",
    "movement, g/G top/bottom, / and ? search, n/N repeat search, ^V and w",
    "page forward and back too, -X and _X",
    "change and show an option, s saves piped input, | pipes text to a",
    "command, q quit. Long lines fold onto the next screen rows unless -S.",
    "When /dev/tty is unavailable, drains input without pausing.",
    "When standard output is not a terminal, input is copied as cat does",
    "whatever the options. Unknown options are reported and ignored, as",
    "less(1) does. With redirected plain output, file-open errors are",
    "printed to standard output and remaining operands are read; file-open",
    "errors alone do not set a failure status, matching less(1). With no",
    "FILE and a terminal as input, less reports \"Missing filename\".",
    (char *)NULL
};

struct builtin less_struct = {
    "less",
    less_builtin,
    BUILTIN_ENABLED,
    less_doc,
    "less [-F] [-N] [-S] [-n LINES] [FILE...]",
    0
};
