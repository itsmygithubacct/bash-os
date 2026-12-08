/* SPDX-License-Identifier: MIT */
/* more.c — POSIX more(1) as a bash builtin.
 *
 *   more [-d] [-n LINES] [FILE...]
 *
 * Page through input one terminal-screen at a time. After each screen
 * waits on /dev/tty for a single key:
 *   space / f      next screen
 *   [k]z           next k lines; k becomes the screen size
 *   enter / j      next line
 *   /pattern       search forward to the next matching line
 *   n              repeat the last search
 *   '              go back to where the last search started
 *   :n / :p        go to the next / previous file
 *   q              quit
 *   anything else  remain at the prompt
 *
 * Flags:
 *   -d        emit help hint on prompt ("Press space to continue, q to quit")
 *   -n LINES  override screen-page size (default: TIOCGWINSZ rows or 24)
 *
 * Reads /dev/tty for keypresses so it works even when stdin is a pipe
 * (the typical `cmd | more` case). If /dev/tty isn't available
 * (non-interactive container), pages out the entire input without
 * pausing — matches GNU more's heuristic.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <regex.h>
#include <signal.h>
#include <termios.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "loadables.h"
#include "unwind_prot.h"

/* Shared CSI/SS3 key decoder. Wired in 2026-05-18 so arrow keys,
 * PgUp/PgDn and Home/End map onto the existing letter bindings.
 * See scripts/loadables/_bl_key/bl_key.h for the full enum. */
#include "_bl_key_bl_key.h"

extern char *more_doc[];

/* Internal results; q quits the entire operand list, :n and :p move
   bm_skip files forward or back. */
enum { BM_QUIT = 3, BM_NEXT, BM_PREV };
static long bm_skip;
/* Whether a list of named files is being shown, so :p has somewhere to go. */
static int bm_have_files;
/* The last search pattern, which n repeats. */
static char bm_last_pat[128];

/* Reject overflow before narrowing page sizes to int. */
static int
bm_parse_rows (const char *text, int *rows)
{
    unsigned long value = 0;
    if (!text || !*text) return 0;
    for (const unsigned char *p = (const unsigned char *) text; *p; p++) {
        if (*p < '0' || *p > '9' || value > (INT_MAX - (*p - '0')) / 10UL)
            return 0;
        value = value * 10 + (*p - '0');
    }
    *rows = value < 2 ? 23 : (int) value;
    return 1;
}

static int
bm_screen_rows (void)
{
    struct winsize ws;
    if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0)
        return ws.ws_row > 1 ? ws.ws_row - 1 : 1;   /* save one row for the prompt */
    return 23;
}

static volatile sig_atomic_t bm_resize_seen = 0;

static void
bm_sigwinch (int sig)
{
    (void) sig;
    bm_resize_seen = 1;
}

static void
bm_install_sigwinch (struct sigaction *oldsa, int *installed)
{
    struct sigaction sa;

    *installed = 0;
    memset (&sa, 0, sizeof sa);
    sa.sa_handler = bm_sigwinch;
    sigemptyset (&sa.sa_mask);
    /* Resizing must not turn a blocking input read into a false EOF.
       The flag is consumed when the next record or key arrives. */
    sa.sa_flags = SA_RESTART;
    if (sigaction (SIGWINCH, &sa, oldsa) == 0)
        *installed = 1;
}

static void
bm_restore_sigwinch (const struct sigaction *oldsa, int installed)
{
    if (installed)
        sigaction (SIGWINCH, oldsa, NULL);
}

/* One invocation owns its terminal and temporary storage. Bash can unwind
   through QUIT while waiting for input, so cleanup must precede every wait. */
typedef struct {
    int tty, have_termios, have_winch;
    struct termios saved;
    struct sigaction old_winch;
    char *line;
    size_t cap;
    regex_t search;
    int have_search, count;
    off_t bytes, size;
    long line_no;
    /* Lines a search read ahead (context and the match), replayed by
       bm_read_line so they go through the normal display path. */
    char *back[5];
    size_t back_len[5];
    int back_n, back_i;
    /* The last lines a search read, kept here so an interrupt frees them. */
    char *keep[3];
    size_t keep_len[3];
    /* Where the last search started (-1: not seekable). */
    off_t mark_off;
    long mark_line;
} bm_session;

static void
bm_cleanup (void *arg)
{
    bm_session *s = arg;
    if (s->have_termios) tcsetattr (s->tty, TCSANOW, &s->saved);
    if (s->tty >= 0) close (s->tty);
    bm_restore_sigwinch (&s->old_winch, s->have_winch);
    if (s->have_search) regfree (&s->search);
    for (int i = 0; i < 5; i++) free (s->back[i]);
    for (int i = 0; i < 3; i++) free (s->keep[i]);
    free (s->line);
}

/* The columns of the prompt bm_get_key printed last. */
static int bm_prompt_cols;

/* util-linux more erases its prompt with CR and clear-to-end-of-line;
   fifty spaces left the end of the 52-column -d prompt on the screen
   (r77-a2-013). A dumb terminal, which has no ESC[K, gets spaces: fifty,
   or as many as the prompt took. */
static void
bm_erase_prompt (void)
{
    const char *term = getenv ("TERM");
    if (term && *term && strcmp (term, "dumb"))
        fputs ("\r\033[K", stderr);
    else
        fprintf (stderr, "\r%*s\r", bm_prompt_cols > 50 ? bm_prompt_cols : 50, "");
    fflush (stderr);
}

static int
bm_open_terminal (bm_session *s)
{
    if (!isatty (STDOUT_FILENO)) return 0;
    s->tty = open ("/dev/tty", O_RDONLY | O_NOCTTY | O_CLOEXEC);
    if (s->tty < 0) return 0;
    if (tcgetattr (s->tty, &s->saved) < 0) return 0;
    s->have_termios = 1;
    bl_key_reset ();
    bm_resize_seen = 0;
    bm_install_sigwinch (&s->old_winch, &s->have_winch);
    return 1;
}

static int
bm_cbreak (bm_session *s)
{
    struct termios raw = s->saved;
    raw.c_lflag &= ~(ICANON | ECHO);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    return tcsetattr (s->tty, TCSANOW, &raw);
}

/* Let Bash handle interrupts at safe points inside the decoder's retry
   loops; no SIGINT disposition or shell-global signal state is replaced. */
static void
bm_check_interrupt (void)
{
    int saved_errno = errno;
    QUIT;
    errno = saved_errno;
}

static int
bm_wait (int fd, short events)
{
    for (;;) {
        struct pollfd p = { .fd = fd, .events = events };
        QUIT;
        int ready = poll (&p, 1, -1);
        int poll_errno = errno;
        QUIT;
        errno = poll_errno;
        if (ready > 0) return 0;
        if (ready < 0 && poll_errno == EINTR) continue;
        return -1;
    }
}

/* :f and :p, which get_key returns as one key. */
#define BM_KEY_FILE 0x1f0
#define BM_KEY_PREV 0x1f1

static int
bm_get_key (bm_session *s, int hint, const char *next_file)
{
    if (bm_cbreak (s) < 0) return -1;
    int cols = fprintf (stderr, "--More--");
    if (!next_file && s->size > 0)
        cols += fprintf (stderr, "(%d%%)", (int)(100.L * s->bytes / s->size));
    if (next_file) cols += fprintf (stderr, "(Next file: %s)", next_file);
    if (hint) cols += fprintf (stderr, "[Press space to continue, 'q' to quit.]");
    bm_prompt_cols = cols > 0 ? cols : 0;
    fflush (stderr);
    s->count = 0;
    for (;;) {
        int c = bl_read_key_checked (s->tty, bm_check_interrupt);
        if (c >= '0' && c <= '9') {
            if (s->count <= (INT_MAX - 9) / 10) s->count = s->count * 10 + c - '0';
            continue;
        }
        if (c == ':') {
            c = bl_read_key_checked (s->tty, bm_check_interrupt);
            if (c == 'n') return ':';
            if (c == 'f') return BM_KEY_FILE;
            if (c == 'p') return BM_KEY_PREV;
            if (c == '!') return '!';
            continue;
        }
        switch (c) {
        case BL_KEY_NONE: return -1;
        case BL_KEY_RET:
        case BL_KEY_DOWN: return '\n';
        case BL_KEY_PGDN:
        case BL_KEY_END: return ' ';
        case BL_KEY_UP:
        case BL_KEY_PGUP:
        case BL_KEY_HOME:
        case BL_KEY_LEFT:
        case BL_KEY_RIGHT:
        case BL_KEY_INS:
        case BL_KEY_DEL:
        case BL_KEY_ESC:
        case BL_KEY_PASTE_START:
        case BL_KEY_PASTE_END:
            continue;
        default: return c;
        }
    }
}

static int
bm_prompt_search (bm_session *s, char *buf, size_t bufsz)
{
    if (bm_cbreak (s) < 0) return -1;
    fputs ("/", stderr);
    fflush (stderr);
    size_t n = 0;
    for (;;) {
        unsigned char c;
        if (bm_wait (s->tty, POLLIN) < 0) {
            tcsetattr (s->tty, TCSANOW, &s->saved);
            return -1;
        }
        ssize_t r = read (s->tty, &c, 1);
        int read_errno = errno;
        QUIT;
        if (r < 0 && read_errno == EINTR) continue;
        if (r <= 0) {
            tcsetattr (s->tty, TCSANOW, &s->saved);
            return -1;
        }
        if (c == '\n' || c == '\r') break;
        if (c == 0x7f || c == 0x08) {
            if (n) {
                n--;
                fputs ("\b \b", stderr);
                fflush (stderr);
            }
            continue;
        }
        if (!isprint (c) || n + 1 >= bufsz) continue;
        buf[n++] = (char) c;
        fputc (c, stderr);
        fflush (stderr);
    }
    buf[n] = '\0';
    tcsetattr (s->tty, TCSANOW, &s->saved);
    bm_erase_prompt ();
    return n ? 0 : -1;
}

static ssize_t
bm_read_line (bm_session *s, FILE *f)
{
    if (s->back_i < s->back_n) {
        size_t len = s->back_len[s->back_i];
        if (len + 1 > s->cap) {
            char *grown = realloc (s->line, len + 1);
            if (!grown) { errno = ENOMEM; return -1; }
            s->line = grown;
            s->cap = len + 1;
        }
        memcpy (s->line, s->back[s->back_i], len + 1);
        free (s->back[s->back_i]);
        s->back[s->back_i++] = NULL;
        ++s->line_no;
        return (ssize_t) len;
    }
    for (;;) {
        QUIT;
        ssize_t n = getline (&s->line, &s->cap, f);
        int read_errno = errno;
        QUIT;
        if (n < 0 && ferror (f) && read_errno == EINTR) {
            clearerr (f);
            continue;
        }
        errno = read_errno;
        if (n >= 0) ++s->line_no;
        return n;
    }
}

/* The command list h, H and ? show, in our own words (a4-111). */
static void
bm_show_key_help (void)
{
    static const char *lines[] = {
        "A number k typed before a command changes how far it goes; the default",
        "is in brackets, and * marks a k that is kept for the next time.",
        "-------------------------------------------------------------------------------",
        "<space>                 Show the next k lines [one screen]",
        "z                       Show the next k lines [one screen]*",
        "<return>  j             Show the next k lines [1]*",
        "d  ctrl-D               Scroll k lines [half a screen]*",
        "q  Q                    Leave more",
        "s                       Skip k lines, then show a screen [1]",
        "f                       Skip k screens [1]",
        "b  ctrl-B               Go back k screens [1]",
        "=                       Show the current line number",
        "/<regular expression>   Find the k-th line that matches [1]",
        "n                       Find the k-th next line that matches the last one [1]",
        "'                       Go back to where the last search started",
        "!<cmd>  :!<cmd>         Run <cmd> in a shell",
        "v                       Edit the file with $VISUAL or $EDITOR at this line",
        ":n                      Go to the next file",
        ":p                      Go back k files [1]",
        ":f                      Show the file name and the current line",
        ".                       Do the last command again",
        "h  H  ?                 Show this list",
        "-------------------------------------------------------------------------------",
        NULL
    };
    fputs ("\r", stderr);
    for (int i = 0; lines[i]; i++)
        fprintf (stderr, "%s\r\n", lines[i]);
    fflush (stderr);
}

/* The file being shown, for :f and v. */
static const char *bm_cur_name;

/* Run COMMAND with /bin/sh on the terminal, in cooked mode. */
static void
bm_run_shell (bm_session *s, const char *command, const char *arg1, const char *arg2)
{
    fflush (stdout);
    tcsetattr (s->tty, TCSANOW, &s->saved);
    pid_t pid = fork ();
    if (pid == 0) {
        signal (SIGINT, SIG_DFL);
        signal (SIGQUIT, SIG_DFL);
        dup2 (s->tty, STDIN_FILENO);
        execl ("/bin/sh", "sh", "-c", command, "more", arg1, arg2, (char *) NULL);
        _exit (127);
    }
    if (pid > 0) {
        int status;
        while (waitpid (pid, &status, 0) < 0 && errno == EINTR) {}
    }
}

/* Read a command line after "!" at the prompt. */
static int
bm_prompt_line (bm_session *s, const char *label, char *buf, size_t bufsz)
{
    if (bm_cbreak (s) < 0) return -1;
    fputs (label, stderr);
    fflush (stderr);
    size_t n = 0;
    for (;;) {
        int c = bl_read_key_checked (s->tty, bm_check_interrupt);
        if (c == BL_KEY_NONE) { tcsetattr (s->tty, TCSANOW, &s->saved); return -1; }
        if (c == BL_KEY_RET) break;
        if (c == BL_KEY_BS) {
            if (n) { n--; fputs ("\b \b", stderr); fflush (stderr); }
            continue;
        }
        if (c >= 0x100 || !isprint (c) || n + 1 >= bufsz) continue;
        buf[n++] = (char) c;
        fputc (c, stderr);
        fflush (stderr);
    }
    buf[n] = '\0';
    fputs ("\r\n", stderr);
    tcsetattr (s->tty, TCSANOW, &s->saved);
    return 0;
}

static int
bm_copy_stream (FILE *f)
{
    unsigned char buf[65536];
    /* These are private, newly opened streams: no stdio read-ahead exists.
       read returns available pipe bytes instead of waiting to fill fread's
       block. Flush each read so a held-open producer remains responsive. */
    if (fflush (stdout) == EOF || ferror (stdout)) goto write_error;
    for (;;) {
        QUIT;
        if (bm_wait (fileno (f), POLLIN) < 0) {
            builtin_error ("read error: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        ssize_t n = read (fileno (f), buf, sizeof buf);
        int read_errno = errno;
        QUIT;
        if (n < 0) {
            if (read_errno == EINTR) continue;
            builtin_error ("read error: %s", strerror (read_errno));
            return EXECUTION_FAILURE;
        }
        if (n == 0) return EXECUTION_SUCCESS;
        size_t offset = 0;
        while (offset < (size_t) n) {
            if (bm_wait (STDOUT_FILENO, POLLOUT) < 0) goto write_error;
            ssize_t written = write (STDOUT_FILENO, buf + offset, (size_t) n - offset);
            int write_errno = errno;
            QUIT;
            if (written < 0 && write_errno == EINTR) continue;
            if (written <= 0) {
                errno = written < 0 ? write_errno : EIO;
                goto write_error;
            }
            offset += (size_t) written;
        }
    }
write_error:
    builtin_error ("write error: %s", strerror (errno));
    return EXECUTION_FAILURE;
}

/* Read forward to the COUNT-th line matching RE, as util-linux more's
   search does: the screen then starts two lines above the match. When the
   match is within three lines, it starts at the first line read instead;
   otherwise "...skipping" marks the gap. Returns 1 when found (with the
   lines queued for bm_read_line), 0 at end of input, -1 on error. */
static int
bm_search (bm_session *s, FILE *f, regex_t *re, long count)
{
    char **keep = s->keep;
    size_t *keep_len = s->keep_len;
    long read_lines = 0;
    ssize_t n;
    int found = 0;
    if (count < 1) count = 1;
    while ((n = bm_read_line (s, f)) != -1) {
        read_lines++;
        free (keep[0]);
        keep[0] = keep[1]; keep_len[0] = keep_len[1];
        keep[1] = keep[2]; keep_len[1] = keep_len[2];
        keep[2] = malloc ((size_t) n + 1);
        if (!keep[2]) { found = -1; break; }
        memcpy (keep[2], s->line, (size_t) n + 1);
        keep_len[2] = (size_t) n;
        /* REG_STARTEND also searches past embedded NUL bytes. */
        regmatch_t bounds = { .rm_so = 0, .rm_eo = (regoff_t) n };
        if (n <= INT_MAX && regexec (re, s->line, 1, &bounds, REG_STARTEND) == 0
            && --count == 0) {
            found = 1;
            break;
        }
    }
    if (found == 1) {
        int queued = read_lines < 3 ? (int) read_lines : 3;
        if (read_lines > 3) fputs ("\n...skipping\n", stdout);
        /* Queued lines the search did not reach still follow the match. */
        char *rest[5];
        size_t rest_len[5];
        int nrest = 0;
        for (int i = s->back_i; i < s->back_n; i++) {
            rest[nrest] = s->back[i];
            rest_len[nrest++] = s->back_len[i];
            s->back[i] = NULL;
        }
        s->back_i = 0;
        s->back_n = queued + nrest;
        for (int i = 0; i < queued; i++) {
            s->back[i] = keep[3 - queued + i];
            s->back_len[i] = keep_len[3 - queued + i];
            keep[3 - queued + i] = NULL;
        }
        for (int i = 0; i < nrest; i++) {
            s->back[queued + i] = rest[i];
            s->back_len[queued + i] = rest_len[i];
        }
        s->line_no -= queued + nrest;
    }
    for (int i = 0; i < 3; i++) {
        free (keep[i]);
        keep[i] = NULL;
    }
    return found;
}

/* The offset of the next line bm_read_line returns, or -1 on a pipe. */
static off_t
bm_tell (bm_session *s, FILE *f)
{
    off_t pos = ftello (f);
    if (pos < 0) return -1;
    for (int i = s->back_i; i < s->back_n; i++) pos -= (off_t) s->back_len[i];
    return pos;
}

/* Go on reading at OFF, which is line LINE, dropping any read-ahead. */
static int
bm_seek (bm_session *s, FILE *f, off_t off, long line)
{
    if (off < 0 || fseeko (f, off, SEEK_SET) != 0) return -1;
    while (s->back_i < s->back_n) {
        free (s->back[s->back_i]);
        s->back[s->back_i++] = NULL;
    }
    s->back_i = s->back_n = 0;
    s->line_no = line;
    return 0;
}

/* Search for the COUNT-th line from here that matches PAT, keeping PAT for
   n and the place the search started for '. Returns as bm_search does, or
   -2 when PAT is not a valid expression (reported here). */
static int
bm_find (bm_session *s, FILE *f, const char *pat, long count)
{
    int regex_error = regcomp (&s->search, pat, REG_NEWLINE);
    if (regex_error) {
        char message[256];
        regerror (regex_error, &s->search, message, sizeof message);
        fprintf (stderr, "%s\r\n", message);
        return -2;
    }
    s->have_search = 1;
    if (pat != bm_last_pat) snprintf (bm_last_pat, sizeof bm_last_pat, "%s", pat);
    s->mark_off = bm_tell (s, f);
    s->mark_line = s->line_no;
    int found = bm_search (s, f, &s->search, count);
    regfree (&s->search);
    s->have_search = 0;
    return found;
}

/* The screen rows the N bytes at P take on a COLS-wide terminal with
   automatic margins: tabs go to the next multiple of eight, UTF-8
   continuation bytes, other control characters and CSI sequences take no
   column, and a trailing newline ends the last row. When the bytes take
   more than AVAIL rows, *CUT is the offset of the first byte of row
   AVAIL + 1, so the first AVAIL rows can be shown on their own as util-
   linux more does (r94-a2-002); otherwise *CUT is N. */
static long
bm_line_rows (const char *p, size_t n, int cols, long avail, size_t *cut)
{
    long rows = 1;
    int col = 0;
    *cut = n;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char) p[i];
        int w = 1;
        if (c == '\033' && i + 1 < n && p[i+1] == '[') {
            for (i += 2; i < n && ((unsigned char) p[i] < 0x40 || (unsigned char) p[i] > 0x7e); i++) {}
            continue;
        }
        if (c == '\n') { if (i + 1 == n) break; w = 0; }
        else if (c == '\r') { col = 0; continue; }
        else if (c == '\b') { if (col > 0) col--; continue; }
        else if (c == '\t') w = 8 - col % 8;
        else if (c < 0x20 || c == 0x7f || (c >= 0x80 && c < 0xc0)) w = 0;
        if (!w) continue;
        if (col >= cols) {
            rows++;
            col = 0;
            if (rows == avail + 1) *cut = i;
            if (c == '\t') w = 8;
        }
        col += w;
        if (col > cols) col = cols;
    }
    return rows;
}

/* The file name of the "::::::::::::::" header printed just before the
   input bm_pager shows, so its rows count toward the first screen. */
static const char *bm_header_name;

/* -s squeezes blank-line runs, +NUM starts at line NUM and +/PATTERN at
   the first line matching PATTERN. Like util-linux more these affect the
   terminal display only; other output is a plain copy. */
static int bm_squeeze, bm_repaint, bm_plain, bm_no_pause, bm_logical;
static long bm_start_line;
static const char *bm_start_pat;

static int
bm_pager (FILE *f, int rows, int hint)
{
    if (!isatty (STDOUT_FILENO)) return bm_copy_stream (f);

    bm_session s = { .tty = -1 };
    begin_unwind_frame ("more session");
    add_unwind_protect (bm_cleanup, &s);
    int interactive = bm_open_terminal (&s);
    int shown = 0, page = rows, half = rows > 1 ? rows / 2 : 1, prev_blank = 0;
    int last_k = 0, last_count = 0;
    /* [k]z makes k the screenful that z, space and f show (r94-a2-003). */
    int window = 0;   /* 0: the screen size */
    /* A line cut at the bottom of a screen: its rest is in s.line. */
    int cont = 0;
    ssize_t rest = 0;
    struct stat st;
    if (fstat (fileno (f), &st) == 0 && S_ISREG (st.st_mode)) s.size = st.st_size;
    int rc = EXECUTION_SUCCESS;
    ssize_t n;
    /* Before any search, ' goes back to the start, as in util-linux more. */
    s.mark_off = bm_tell (&s, f);
    s.mark_line = 0;
    if (bm_start_pat) {
        int found = bm_find (&s, f, bm_start_pat, 1);
        if (found == -1) goto input_done;
        if (found == 0) {
            fputs ("Pattern not found\r\n", stderr);
            goto input_done;
        }
    } else
        for (long skip = 1; skip < bm_start_line; skip++)
            if (bm_read_line (&s, f) == -1) break;
    /* The header's two ':' rows and its name take the first rows. */
    if (interactive && bm_header_name) {
        struct winsize ws;
        size_t cut;
        long name_rows = 1;
        if (!bm_logical && ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col)
            name_rows = bm_line_rows (bm_header_name, strlen (bm_header_name), ws.ws_col, page, &cut);
        shown = name_rows >= page ? page : (int) name_rows + 2;
        if (shown >= page) shown = page > 1 ? page - 1 : 0;
    }
    for (;;) {
        if (cont) {
            n = rest;
            cont = 0;
        } else if ((n = bm_read_line (&s, f)) == -1)
            break;
        else if (bm_squeeze) {
            int blank = n == 1 && s.line[0] == '\n';
            if (blank && prev_blank) continue;
            prev_blank = blank;
        }
        if (bm_resize_seen && interactive) {
            rows = page = bm_screen_rows ();
            bm_resize_seen = 0;
        }
        if (interactive && bm_repaint && shown == 0)
            fputs (bm_repaint == 'p' ? "\033[H\033[2J" : "\033[H", stdout);
        if (interactive && bm_plain) {
            size_t w = 0;
            for (ssize_t i = 0; i < n; ++i) {
                if (i + 2 < n && s.line[i+1] == '\b' &&
                    (s.line[i] == '_' || s.line[i] == s.line[i+2])) i += 2;
                s.line[w++] = s.line[i];
            }
            n = w;
        }
        if (interactive && bm_repaint == 'c') fputs ("\033[K", stdout);
        /* A screenful is counted in screen rows: a long line takes a row
           for each terminal width, and one that does not fit below the
           rows already shown is cut there and goes on after the prompt,
           as in util-linux more (r94-a2-002). */
        size_t show = (size_t) n;
        long line_rows = 1;
        if (interactive && !bm_logical) {
            struct winsize ws;
            if (ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col)
                line_rows = bm_line_rows (s.line, (size_t) n, ws.ws_col,
                                          page - shown > 0 ? page - shown : 1, &show);
        }
        if (fwrite (s.line, 1, show, stdout) != show || ferror (stdout))
            goto write_error;
        if (!interactive) continue; /* Complete lines stay visible on pipes. */
        if (show < (size_t) n) {
            rest = n - (ssize_t) show;
            memmove (s.line, s.line + show, (size_t) rest + 1);
            cont = 1;
            shown = page;
        } else
            shown += line_rows > page ? page : (int) line_rows;
        if (shown < page && (bm_no_pause || !memchr (s.line, '\f', show))) continue;
        /* A screen that ends with the input has no prompt of its own: the
           next file's prompt follows at once, or more ends, as in util-linux
           more (r97-a2-003). Look one line ahead and keep it queued. */
        size_t peeked = 0;
        if (!cont && s.back_i >= s.back_n) {
            ssize_t ahead = bm_read_line (&s, f);
            if (ahead == -1) goto input_done;
            char *copy = malloc ((size_t) ahead + 1);
            if (!copy) {
                builtin_error ("%s", strerror (ENOMEM));
                rc = EXECUTION_FAILURE;
                goto done;
            }
            memcpy (copy, s.line, (size_t) ahead + 1);
            s.back_i = 0;
            s.back_n = 1;
            s.back[0] = copy;
            s.back_len[0] = peeked = (size_t) ahead;
            s.line_no--;
        }
        for (;;) {
            /* A non-newline final record must be visible before the prompt. */
            if (fflush (stdout) == EOF) goto write_error;
            if (s.size > 0) s.bytes = ftello (f) - (cont ? rest : 0) - (off_t) peeked;
            int k = bm_get_key (&s, hint, NULL);
            tcsetattr (s.tty, TCSANOW, &s.saved);
            bm_erase_prompt ();
            if (bm_resize_seen) {
                rows = page = bm_screen_rows ();
                bm_resize_seen = 0;
            }
            /* "." repeats the last command with its count (a4-111). */
            if (k == '.' && last_k) { k = last_k; s.count = last_count; }
            else if (k > 0 && k != '.' && k != 'h' && k != 'H' && k != '?' && k != '='
                     && k != BM_KEY_FILE) { last_k = k; last_count = s.count; }
            if (k == 'q' || k == 'Q') { rc = BM_QUIT; goto done; }
            if (k == ':') {
                bm_skip = s.count ? s.count : 1;
                rc = BM_NEXT;
                goto done;
            }
            /* :p goes back k files; from inside a file the first step is
               to its own start, as in util-linux more (r82-a2-009). */
            if (k == BM_KEY_PREV) {
                if (!bm_have_files) continue;
                bm_skip = s.count ? s.count : 1;
                rc = BM_PREV;
                goto done;
            }
            /* ' goes back to where the last search started (r82-a2-010). */
            if (k == '\'') {
                if (bm_seek (&s, f, s.mark_off, s.mark_line) < 0) continue;
                cont = 0;
                fputs ("\n***Back***\n\n", stdout);
                prev_blank = shown = 0; page = rows;
                break;
            }
            if (k == '=') { fprintf (stderr, "%ld\r\n", s.line_no); continue; }
            if (k == BM_KEY_FILE) {
                if (bm_cur_name) fprintf (stderr, "\"%s\" line %ld\r\n", bm_cur_name, s.line_no);
                else fprintf (stderr, "line %ld\r\n", s.line_no);
                continue;
            }
            if (k == '!') {
                char cmd[1024];
                if (bm_prompt_line (&s, "!", cmd, sizeof cmd) == 0 && cmd[0]) {
                    bm_run_shell (&s, cmd, NULL, NULL);
                    fputs ("------------------------\r\n", stderr);
                }
                continue;
            }
            if (k == 'v') {
                if (bm_cur_name && strcmp (bm_cur_name, "-")) {
                    const char *ed = getenv ("VISUAL");
                    if (!ed || !*ed) ed = getenv ("EDITOR");
                    if (!ed || !*ed) ed = "vi";
                    char line[32], *cmd = NULL;
                    long at = s.line_no - rows + 1;
                    snprintf (line, sizeof line, "+%ld", at > 1 ? at : 1);
                    if (asprintf (&cmd, "%s \"$1\" \"$2\"", ed) > 0) {
                        bm_run_shell (&s, cmd, line, bm_cur_name);
                        free (cmd);
                    }
                    fputs ("------------------------\r\n", stderr);
                }
                continue;
            }
            if (k == 's') {
                long skip = s.count ? s.count : 1, done_lines = 0;
                if (cont) { cont = 0; done_lines++; }
                while (done_lines < skip && bm_read_line (&s, f) >= 0) done_lines++;
                fprintf (stderr, "\r\n...skipping %ld line%s\r\n", skip, skip == 1 ? "" : "s");
                page = rows; shown = 0;
                break;
            }
            if (k == 'b' || k == 2) {
                long pages = s.count ? s.count : 1;
                long back = pages >= LONG_MAX / rows - 1 ? LONG_MAX : (pages + 1) * rows;
                long skip = s.line_no > back ? s.line_no - back : 0;
                if (fseeko (f, 0, SEEK_SET) != 0) continue;
                cont = 0;
                while (s.back_i < s.back_n) {
                    free (s.back[s.back_i]);
                    s.back[s.back_i++] = NULL;
                }
                s.line_no = 0;
                while (s.line_no < skip && bm_read_line (&s, f) >= 0) {}
                prev_blank = shown = 0; page = rows;
                fprintf (stderr, "...back %ld page%s\r\n", pages, pages == 1 ? "" : "s");
                break;
            }
            if (k == 'd' || k == 4) {
                if (s.count) half = s.count;
                page = half; shown = 0; break;
            }
            if (k < 0) { interactive = 0; break; }
            if (k == 'h' || k == 'H' || k == '?') {
                bm_show_key_help ();
                continue; /* Help never consumes another input record. */
            }
            /* n repeats the last search from the line after the screen,
               so each n finds a later match (r82-a2-008). */
            if (k == '/' || k == 'n') {
                char pat[sizeof bm_last_pat];
                if (k == 'n') {
                    if (!bm_last_pat[0]) {
                        fputs ("No previous regular expression\r\n", stderr);
                        continue;
                    }
                    memcpy (pat, bm_last_pat, sizeof pat);
                } else if (bm_prompt_search (&s, pat, sizeof pat) < 0)
                    continue;
                cont = 0;
                int found = bm_find (&s, f, pat, s.count);
                if (found == -2) continue;
                if (found < 0) goto input_done;
                if (found == 0) {
                    fputs ("Pattern not found\r\n", stderr);
                    /* A file goes on from where the search started, as in
                       util-linux more; a pipe has nothing left to show. */
                    if (ferror (f) || bm_seek (&s, f, s.mark_off, s.mark_line) < 0)
                        goto input_done;
                }
                /* util-linux shows one line less than a screen here. */
                page = rows > 1 ? rows - 1 : 1;
                shown = 0;
                break;
            }
            if (k != ' ' && k != 'f' && k != 'z' && k != '\n' && k != '\r' && k != 'j')
                continue;
            /* [k]z shows k lines and keeps k as the screenful for z, space
               and f, as util-linux more and POSIX more do (r94-a2-003). */
            if (k == 'z' && s.count) window = s.count;
            page = s.count ? s.count : k == ' ' || k == 'f' || k == 'z' ? (window ? window : rows) : 1;
            shown = 0;
            break;
        }
    }
input_done:
    if (ferror (f)) {
        builtin_error ("read error: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
done:
    if (fflush (stdout) == EOF || ferror (stdout)) {
write_error:
        builtin_error ("write error: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    run_unwind_frame ("more session");
    return rc;
}

/* Pause between interactive operands, including when the previous file was
   shorter than a screen. Keep this session unwind-safe just like the pager. */
static int
bm_next_file (const char *name, int hint)
{
    bm_session s = { .tty = -1 };
    int result = EXECUTION_SUCCESS;
    begin_unwind_frame ("more next file");
    add_unwind_protect (bm_cleanup, &s);
    if (bm_open_terminal (&s)) {
        if (fflush (stdout) == EOF) result = EXECUTION_FAILURE;
        else for (;;) {
            int k = bm_get_key (&s, hint, name);
            tcsetattr (s.tty, TCSANOW, &s.saved);
            bm_erase_prompt ();
            if (k == 'q' || k == 'Q') { result = BM_QUIT; break; }
            if (k == BM_KEY_PREV) {
                bm_skip = s.count ? s.count : 1;
                result = BM_PREV;
                break;
            }
            if (k < 0 || k == ' ' || k == 'f' || k == 'z' || k == ':' || k == '\n' ||
                k == '\r' || k == 'j') break;
            if (k == 'h' || k == 'H' || k == '?') bm_show_key_help ();
        }
    }
    run_unwind_frame ("more next file");
    return result;
}

static void
bm_close_input (void *arg)
{
    fclose ((FILE *) arg);
}

/* The shell's persistent stdin FILE may retain read-ahead after q. Give
   every invocation a private stream without changing stdin's buffering or
   error state. Closing the duplicate never closes the shell's descriptor. */
static FILE *
bm_open_input (const char *path)
{
    if (strcmp (path, "-")) return fopen (path, "r");
    int fd = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return NULL;
    FILE *f = fdopen (fd, "r");
    if (!f) {
        int saved_errno = errno;
        close (fd);
        errno = saved_errno;
    }
    return f;
}

static int
bm_page_input (FILE *f, int rows, int hint)
{
    begin_unwind_frame ("more input");
    add_unwind_protect (bm_close_input, f);
    int result = bm_pager (f, rows, hint);
    bm_cur_name = NULL;
    run_unwind_frame ("more input");
    return result;
}

static int more_main (WORD_LIST *list);

/* Options in MORE come first, as if typed before the command line's. */
int
more_builtin (WORD_LIST *list)
{
    const char *env = getenv ("MORE");
    if (!env || !*env) return more_main (list);
    char *copy = strdup (env);
    if (!copy) return more_main (list);
    WORD_LIST *head = NULL, **tail = &head;
    for (char *t = strtok (copy, " \t"); t; t = strtok (NULL, " \t"))
    {
        *tail = make_word_list (make_word (t), NULL);
        tail = &(*tail)->next;
    }
    free (copy);
    *tail = list;
    int rc = more_main (head);
    *tail = NULL;
    dispose_words (head);
    return rc;
}

static int
more_main (WORD_LIST *list)
{
    int hint = 0;
    int rows = bm_screen_rows ();

    bm_repaint = bm_plain = bm_no_pause = bm_logical = bm_squeeze = 0; bm_start_line = 0; bm_start_pat = NULL;
    bm_have_files = 0; bm_last_pat[0] = '\0'; bm_header_name = NULL;
    while (list && (list->word->word[0] == '-' || list->word->word[0] == '+')
           && list->word->word[1]) {
        const char *w = list->word->word;
        if (w[0] == '+') {
            if (w[1] == '/') bm_start_pat = w + 2;
            else {
                char *end;
                long v = strtol (w + 1, &end, 10);
                if (*end || v < 0) {
                    builtin_error ("failed to parse number: '%s'", w + 1);
                    return EXECUTION_FAILURE;
                }
                bm_start_line = v;
            }
            list = list->next;
            continue;
        }
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "-s") || !strcmp (w, "--squeeze")) { bm_squeeze = 1; list = list->next; continue; }
        if (!strcmp (w, "--help") || !strcmp (w, "-h")) {
            for (char **p = more_doc; p && *p; p++)
                puts (*p);
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--version") || !strcmp (w, "-V")) {
            puts ("more 1.0 (bash-os POSIX more builtin)");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--print-over")) w = "-c";
        else if (!strcmp (w, "--clean-print")) w = "-p";
        else if (!strcmp (w, "--exit-on-eof")) w = "-e";
        else if (!strcmp (w, "--logical")) w = "-f";
        else if (!strcmp (w, "--no-pause")) w = "-l";
        else if (!strcmp (w, "--plain")) w = "-u";
        else if (!strcmp (w, "--silent")) w = "-d";
        else if (!strcmp (w, "--lines")) w = "-n";
        if (w[0] == '-' && w[1] && strspn (w + 1, "cdeflpsu") == strlen (w + 1)) {
            for (const char *opt = w + 1; *opt; ++opt) {
                switch (*opt) {
                case 'c': case 'p': bm_repaint = *opt; break;
                case 'd': hint = 1; break;
                case 'f': bm_logical = 1; break;
                case 'l': bm_no_pause = 1; break;
                case 's': bm_squeeze = 1; break;
                case 'u': bm_plain = 1; break;
                }
            }
            list = list->next; continue;
        }
        if (!strncmp (w, "--lines=", 8)) {
            if (!bm_parse_rows (w + 8, &rows)) { builtin_error ("invalid line count: %s", w+8); return EXECUTION_FAILURE; }
            list = list->next; continue;
        }
        if (!strcmp (w, "-n")) {
            if (!list->next) { builtin_error ("-n needs LINES"); return EXECUTION_FAILURE; }
            list = list->next;
            if (!bm_parse_rows (list->word->word, &rows)) {
                builtin_error ("-n: invalid number: %s", list->word->word);
                return EXECUTION_FAILURE;
            }
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-n", 2) && w[2]) {
            if (!bm_parse_rows (w + 2, &rows)) {
                builtin_error ("-n: invalid number: %s", w + 2);
                return EXECUTION_FAILURE;
            }
            list = list->next;
            continue;
        }
        if (w[1] >= '1' && w[1] <= '9' && bm_parse_rows (w + 1, &rows)) {
            list = list->next;
            continue;
        }
        builtin_error ("unknown flag: %s", w);
        builtin_usage ();
        return EXECUTION_FAILURE;
    }

    if (!list) {
        FILE *f = bm_open_input ("-");
        if (!f) {
            builtin_error ("stdin: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        int result = bm_page_input (f, rows, hint);
        return result == BM_QUIT || result == BM_NEXT ? EXECUTION_SUCCESS : result;
    }
    int rc = EXECUTION_SUCCESS;
    long n_files = 0;
    for (WORD_LIST *p = list; p; p = p->next) n_files++;
    bm_have_files = isatty (STDOUT_FILENO);
    WORD_LIST *p = list;
    long idx = 0;
    while (p) {
        int result;
        FILE *f = bm_open_input (p->word->word);
        if (!f) {
            builtin_error ("%s: %s", p->word->word, strerror (errno));
            /* util-linux more reports unavailable named inputs but keeps
               processing the operand list with success status. */
            p = p->next; idx++;
            continue;
        }
        struct stat st;
        if (fstat (fileno (f), &st) == 0 && S_ISDIR (st.st_mode)) {
            printf ("\n*** %s: directory ***\n\n", p->word->word);
            fclose (f);
            p = p->next; idx++;
            continue;
        }
        /* Nonterminal output labels every named file, including a single
           operand. The documented '-' extension continues to read stdin. */
        if (n_files > 1 || (!isatty (STDOUT_FILENO) && strcmp (p->word->word, "-")))
        {
            printf ("::::::::::::::\n%s\n::::::::::::::\n", p->word->word);
            bm_header_name = p->word->word;
        }
        bm_cur_name = p->word->word;
        result = bm_page_input (f, rows, hint);
        bm_header_name = NULL;
        /* Whether :n or :p moves from inside this file or from its end. */
        int inside = result == BM_NEXT || result == BM_PREV;
        if (!inside) {
            if (result != EXECUTION_SUCCESS && result != BM_QUIT)
                rc = EXECUTION_FAILURE;
            if (result == BM_QUIT) break;
            /* Output already failed: later files could only repeat the error. */
            if (ferror (stdout)) break;
            if (!p->next || !isatty (STDOUT_FILENO)) { p = p->next; idx++; continue; }
            result = bm_next_file (p->next->word->word, hint);
            if (result == BM_QUIT) break;
            if (result != EXECUTION_SUCCESS && result != BM_PREV) { rc = EXECUTION_FAILURE; break; }
            if (result == EXECUTION_SUCCESS) { p = p->next; idx++; continue; }
        }
        /* :n and :p announce the file they go to and wait at its prompt,
           as util-linux more does; :p inside a file counts the file itself
           as the first step back (r82-a2-009). */
        for (;;) {
            long target;
            if (result == BM_NEXT) {
                target = bm_skip >= n_files - idx ? n_files : idx + bm_skip;
                if (target >= n_files) { p = NULL; break; }
            } else {
                long back = inside ? bm_skip - 1 : bm_skip;
                target = back >= idx ? 0 : idx - back;
            }
            for (p = list, idx = 0; idx < target; idx++) p = p->next;
            printf ("\n...Skipping \n...Skipping %sto file %s\n\n",
                    result == BM_PREV ? "back " : "", p->word->word);
            result = bm_next_file (p->word->word, hint);
            if (result != BM_PREV) break;
            /* At the prompt before a file, the one ahead of it is done. */
            inside = 0;
            idx--;
        }
        if (result == BM_QUIT) break;
        if (p && result != EXECUTION_SUCCESS) { rc = EXECUTION_FAILURE; break; }
    }
    return rc;
}

char *more_doc[] = {
    "Page through input (POSIX more).",
    "",
    "    more [-cdeflpsu] [-n LINES] [+NUM | +/PATTERN] [FILE...]",
    "",
    "    -d         show help hint on the --More-- prompt",
    "    -s, --squeeze  show a run of blank lines as one",
    "    -c, -p     repaint from the top of the terminal",
    "    -e         exit after the final file",
    "    -f, -l     control line counting and form-feed pauses",
    "    -u         display plain text for overstruck characters",
    "    +NUM       start the display at line NUM",
    "    +/PATTERN  start the display at the first line matching PATTERN",
    "    -n LINES   override screen-page size (default: TIOCGWINSZ row",
    "               count, fallback 24)",
    "    -h/--help  show this help",
    "    -V/--version show version",
    "",
    "Reads stdin when no FILE given (or `-` in the list). Named files",
    "receive `::::::::::::::\\nFILE\\n::::::::::::::` headers on nonterminal",
    "output; terminal mode shows headers for multiple operands.",
    "Unavailable named inputs are diagnosed and skipped with success status.",
    "Pause keys (read from /dev/tty):",
    "    space / f       next page",
    "    [k]z            next k lines; k becomes the page size",
    "    b / ^B          previous page in a seekable file",
    "    d / ^D          advance by half a screen",
    "    = / :n          display the line number / advance to the next file",
    "    :p              go back to the start of this file or an earlier one",
    "    enter / j       next line",
    "    /PATTERN / n    search forward / repeat the last search",
    "    '               go back to where the last search started",
    "    h / ?           show key help",
    "    q / Q           quit",
    "When /dev/tty is not available (non-interactive), drains all input",
    "without pausing.",
    (char *)NULL
};

struct builtin more_struct = {
    "more",
    more_builtin,
    BUILTIN_ENABLED,
    more_doc,
    "more [-cdeflpsu] [-n LINES] [+NUM | +/PATTERN] [FILE...]",
    0
};
