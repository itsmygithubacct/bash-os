/* SPDX-License-Identifier: MIT */
/* more.c — POSIX more(1) as a bash builtin.
 *
 *   more [-cdeflpsu] [-n LINES] [+NUM | +/PATTERN] [FILE...]
 *
 * Shows its input a screen at a time and waits for a command between two
 * screens, as util-linux more does; h lists the commands. Standard input
 * is shown first when it is not a terminal.
 *
 * Keys are read from /dev/tty, so `cmd | more` works. Without one, or when
 * the output is not a terminal, the whole input is copied.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <stdint.h>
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
#include <wchar.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "loadables.h"
#include "unwind_prot.h"

/* Shared CSI/SS3 key decoder. Wired in 2026-05-18 so arrow keys,
 * PgUp/PgDn and Home/End map onto the existing letter bindings.
 * See scripts/loadables/_bl_key/bl_key.h for the full enum. */
#include "_bl_key_bl_key.h"
#include "utility-signal.h"

extern char *more_doc[];

/* What the options and +COMMAND ask for. */
typedef struct {
    int hint, logical, no_pause, repaint, squeeze;
    int rows;                   /* -n, 0: the terminal's */
    long start_line;
    const char *start_pat;
    int from_env;               /* the option being read is in $MORE */
} bm_options;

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

/* The last search pattern, which n repeats, and the last ! command. */
#define BM_LINE_MAX 1024

/* One invocation owns its terminal and temporary storage. Bash can unwind
   through QUIT while waiting for input, so cleanup must precede every wait. */
typedef struct {
    const bm_options *opt;
    int tty, have_termios, have_winch;
    struct termios saved;
    struct sigaction old_winch;
    /* The terminal: its strings, width and rows of text. */
    char *cap[6];
    int known, cols, rows;
    /* The input being shown. */
    int fd;
    const char *name;           /* NULL: standard input */
    unsigned char *buf;
    size_t at, len;
    off_t next, size;           /* the offset after BUF; 0: size unknown */
    int seekable, error;
    long line;                  /* whole lines read */
    /* One screen row of text. */
    char *row;
    size_t row_len, row_cap;
    int row_cols, row_ff;
    /* Where ' and ^L go back to. */
    off_t mark, top;
    long mark_line, top_line;
    int page, scroll, count;
    int prompted;               /* columns of text on the prompt row */
    int quiet;                  /* a message took the next prompt's place */
    const char *banner;         /* the file's header, still to come */
    int blank;                  /* -s: the last row shown was blank */
    int leave;                  /* ^C was typed at the / or ! prompt */
    int last_key, last_count;
    char pat[BM_LINE_MAX], cmd[BM_LINE_MAX];
    int have_pat;               /* a search was made, with PAT */
    regex_t re;
    int have_re;
} bm_session;

enum { BM_EL, BM_ED, BM_HOME, BM_CLEAR, BM_SO, BM_SE };
static const char *const bm_cap_name[6] = { "el", "ed", "home", "clear", "smso", "rmso" };

#define BM_PAGE 23              /* rows of text on an unknown terminal */
#define BM_BUFFER 8192

/* Keys that are not a character of their own. */
enum { BM_KEY_NEXT_FILE = 0x1f0, BM_KEY_PREV_FILE, BM_KEY_FILE };

static void
bm_cleanup (void *arg)
{
    bm_session *s = arg;
    if (s->have_termios) tcsetattr (s->tty, TCSANOW, &s->saved);
    if (s->tty >= 0) close (s->tty);
    if (s->fd >= 0) close (s->fd);
    bm_restore_sigwinch (&s->old_winch, s->have_winch);
    if (s->have_re) regfree (&s->re);
    for (int i = 0; i < 6; i++) free (s->cap[i]);
    free (s->buf);
    free (s->row);
}

/* This library may be omitted from a minimal shell build. */
extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

/* The terminal's strings without the padding they may ask for. Without a
   terminal database every type but dumb gets the common ones. */
static void
bm_terminal_caps (bm_session *s)
{
    static const char *const common[6] = { "\033[K", "\033[J", "\033[H", "\033[H\033[2J",
                                           "\033[7m", "\033[27m" };
    const char *term = getenv ("TERM");
    char *cr = NULL;
    int database = 0;
    if (!term) term = "";
    if (bt_compiled_lookup) {
        bt_compiled_lookup ("xterm", "cr", NULL, NULL, &cr, NULL);
        database = cr != NULL;
        free (cr);
        cr = NULL;
        bt_compiled_lookup (term, "cr", NULL, NULL, &cr, NULL);
        s->known = cr != NULL;
        free (cr);
    }
    if (!database) s->known = *term && strcmp (term, "unknown");
    for (int i = 0; i < 6; i++) {
        if (database && s->known)
            bt_compiled_lookup (term, bm_cap_name[i], NULL, NULL, &s->cap[i], NULL);
        else if (s->known && strcmp (term, "dumb"))
            s->cap[i] = strdup (common[i]);
        if (s->cap[i]) s->cap[i][strcspn (s->cap[i], "$")] = '\0';
    }
}

static void
bm_put_cap (bm_session *s, int cap)
{
    if (s->cap[cap]) fputs (s->cap[cap], stdout);
}

static void
bm_measure (bm_session *s)
{
    struct winsize ws;
    int old = s->rows;
    s->rows = BM_PAGE;
    s->cols = 80;
    /* A terminal of an unknown type has the standard size. */
    if (s->known && ioctl (STDOUT_FILENO, TIOCGWINSZ, &ws) == 0) {
        if (ws.ws_row > 0) s->rows = ws.ws_row > 1 ? ws.ws_row - 1 : 1;
        if (ws.ws_col > 0) s->cols = ws.ws_col;
    }
    if (s->rows == old) return;
    s->page = old || !s->opt->rows ? s->rows : s->opt->rows;
    s->scroll = s->rows > 2 ? (s->rows + 1) / 2 - 1 : 1;
}

/* Keys are read without echo. While more waits for one, ^C, ^\ and ^Z are
   keys too, so that more ends or stops as a program of its own does in the
   shell it runs in (r134-a5-017, r134-a5-018); otherwise they interrupt. */
static int
bm_key_mode (bm_session *s, int waiting)
{
    struct termios raw = s->saved;
    raw.c_lflag &= ~(ICANON | ECHO);
    if (waiting) raw.c_lflag &= ~ISIG;
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    return tcsetattr (s->tty, TCSANOW, &raw);
}

static void
bm_cooked (bm_session *s)
{
    tcsetattr (s->tty, TCSANOW, &s->saved);
}

static int
bm_open_terminal (bm_session *s)
{
    s->tty = open ("/dev/tty", O_RDONLY | O_NOCTTY | O_CLOEXEC);
    if (s->tty < 0) return 0;
    if (tcgetattr (s->tty, &s->saved) < 0) return 0;
    s->have_termios = 1;
    bl_key_reset ();
    bm_resize_seen = 0;
    bm_install_sigwinch (&s->old_winch, &s->have_winch);
    bm_terminal_caps (s);
    bm_measure (s);
    return bm_key_mode (s, 0) == 0;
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
        int ready = bl_poll_checked (&p, -1, bm_check_interrupt);
        if (ready > 0) return 0;
        if (ready < 0 && errno == EINTR) continue;
        return -1;
    }
}

static int
bm_copy_stream (int fd)
{
    unsigned char buf[65536];
    /* Each read is written at once, so that the lines of a producer that
       stays open are seen as they come. */
    if (fflush (stdout) == EOF || ferror (stdout)) goto write_error;
    for (;;) {
        QUIT;
        if (bm_wait (fd, POLLIN) < 0) {
            builtin_error ("read error: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        ssize_t n = read (fd, buf, sizeof buf);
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
        "<return>                Show the next k lines [1]*",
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
    for (int i = 0; lines[i]; i++)
        puts (lines[i]);
}

/* Start reading FD, the file NAME or, for NULL, standard input. */
static void
bm_start_input (bm_session *s, int fd, const char *name)
{
    struct stat st;
    if (s->fd >= 0) close (s->fd);
    s->fd = fd;
    s->name = name;
    s->at = s->len = 0;
    s->next = 0;
    s->size = 0;
    s->error = s->blank = 0;
    if (name && fstat (fd, &st) == 0 && S_ISREG (st.st_mode)) s->size = st.st_size;
    /* Standard input is never gone back in, as in util-linux more. */
    s->seekable = name && lseek (fd, 0, SEEK_CUR) >= 0;
    s->line = s->mark_line = s->top_line = 0;
    s->mark = s->top = 0;
}

static int
bm_getc (bm_session *s)
{
    if (s->at == s->len) {
        fflush (stdout);
        for (;;) {
            if (bm_wait (s->fd, POLLIN) < 0) { s->error = errno; return EOF; }
            ssize_t n = read (s->fd, s->buf, BM_BUFFER);
            int saved = errno;
            QUIT;
            if (n < 0 && (saved == EINTR || saved == EAGAIN)) continue;
            if (n < 0) { s->error = saved; return EOF; }
            if (n == 0) return EOF;
            s->at = 0;
            s->len = (size_t) n;
            s->next += n;
            break;
        }
    }
    return s->buf[s->at++];
}

static void
bm_ungetc (bm_session *s)
{
    s->at--;
}

static off_t
bm_tell (bm_session *s)
{
    return s->next - (off_t) (s->len - s->at);
}

static void
bm_seek (bm_session *s, off_t where, long line)
{
    if (lseek (s->fd, where, SEEK_SET) < 0) return;
    s->next = where;
    s->at = s->len = 0;
    s->line = line;
}

static int
bm_row_add (bm_session *s, int c)
{
    if (s->row_len + 1 >= s->row_cap) {
        size_t cap = s->row_cap ? s->row_cap * 2 : 256;
        char *grown = realloc (s->row, cap);
        if (!grown) { s->error = ENOMEM; return -1; }
        s->row = grown;
        s->row_cap = cap;
    }
    s->row[s->row_len++] = (char) c;
    s->row[s->row_len] = '\0';
    return 0;
}

/* Read the next line whole. -1 at the end of the input. */
static int
bm_read_line (bm_session *s)
{
    int c;
    s->row_len = 0;
    while ((c = bm_getc (s)) != EOF && c != '\n')
        if (bm_row_add (s, c) < 0) return -1;
    if (s->error || (c == EOF && !s->row_len)) return -1;
    s->line++;
    return bm_row_add (s, '\0');
}

/* Read what one row of the screen shows: a line, or as much of it as the
   terminal's width holds (r94-a2-002). Control characters take no column,
   a tab goes to the next multiple of eight, and a form feed is shown as ^L
   and ends the screen (r134-a5-025). 0 at the end of the input. */
static int
bm_read_row (bm_session *s)
{
    int col = 0, c;
    int fold = !s->opt->logical;
    s->row_len = 0;
    s->row_ff = 0;
    while ((c = bm_getc (s)) != EOF) {
        if (c == '\n') break;
        if (c == '\f' && !s->opt->no_pause) {
            s->row_ff = 1;
            if (bm_row_add (s, '^') < 0 || bm_row_add (s, 'L') < 0) return 0;
            col += 2;
        } else if (c >= 0xc2 && MB_CUR_MAX > 1) {
            char mb[MB_LEN_MAX + 1];
            size_t have = 0, used;
            wchar_t wc;
            mbstate_t state;
            do {
                mb[have++] = (char) c;
                memset (&state, 0, sizeof state);
                used = mbrtowc (&wc, mb, have, &state);
            } while (used == (size_t) -2 && have < MB_LEN_MAX && (c = bm_getc (s)) != EOF);
            int w = 1;
            if (used == (size_t) -1 || used == (size_t) -2) {
                /* Not a character: its first byte takes a column. */
                if (have > 1 && s->at >= have - 1) s->at -= have - 1;
                have = 1;
            } else if ((w = wcwidth (wc)) < 0)
                w = 0;
            if (fold && col + w > s->cols) {
                /* A wide character that does not fit starts the next row. */
                if (s->at >= have) s->at -= have;
                break;
            }
            for (size_t i = 0; i < have; i++)
                if (bm_row_add (s, (unsigned char) mb[i]) < 0) return 0;
            col += w;
        } else {
            if (bm_row_add (s, c) < 0) return 0;
            if (c == '\t') col = (col | 7) + 1;
            else if (c == '\b') col -= col > 0;
            else if (c == '\r') col = 0;
            else if (c >= 0x20 && c != 0x7f) col++;
        }
        if (fold && col >= s->cols) {
            /* A line as wide as the screen ends there. */
            if ((c = bm_getc (s)) == '\n') s->line++;
            else if (c != EOF) bm_ungetc (s);
            s->row_cols = col;
            return 1;
        }
    }
    s->row_cols = col;
    if (c == '\n') s->line++;
    else if (c == EOF && !s->row_len) return 0;
    return !s->error;
}

static void
bm_erase_prompt (bm_session *s)
{
    if (!s->prompted) return;
    if (s->opt->repaint == 'c' && s->cap[BM_EL]) {
        /* -c does not draw over the prompt but goes on below it. */
        bm_put_cap (s, BM_EL);
        putchar ('\n');
        s->prompted = 0;
        return;
    }
    putchar ('\r');
    if (s->cap[BM_EL]) bm_put_cap (s, BM_EL);
    else printf ("%*s\r", s->prompted, "");
    s->prompted = 0;
}

/* Text in reverse video on the prompt row (r134-a5-026). */
static void
bm_message (bm_session *s, const char *text)
{
    if (s->opt->repaint == 'c') bm_put_cap (s, BM_EL);
    else bm_erase_prompt (s);
    bm_put_cap (s, BM_SO);
    s->prompted = printf ("%s", text);
    bm_put_cap (s, BM_SE);
}

static void
bm_prompt (bm_session *s, const char *next_file)
{
    char pct[32] = "";
    if (s->quiet) { s->quiet = 0; return; }
    if (s->opt->repaint == 'c') putchar ('\r');
    else bm_erase_prompt (s);
    if (s->opt->repaint == 'c') bm_put_cap (s, BM_EL);
    if (!next_file && s->size > 0)
        snprintf (pct, sizeof pct, "(%d%%)", (int) (100.L * bm_tell (s) / s->size));
    bm_put_cap (s, BM_SO);
    if (next_file) s->prompted = printf ("--More--(Next file: %s)", next_file);
    else s->prompted = printf ("--More--%s", pct);
    if (s->opt->hint) s->prompted += printf ("[Press space to continue, 'q' to quit.]");
    bm_put_cap (s, BM_SE);
    if (s->opt->repaint == 'c') bm_put_cap (s, BM_ED);
}

/* Stop, as ^Z at a program's own prompt does. */
static void
bm_suspend (bm_session *s)
{
    struct sigaction dfl = { .sa_handler = SIG_DFL }, old;
    sigset_t set, mask;
    if (sigaction (SIGTSTP, NULL, &old) < 0) return;
    /* An interactive shell ignores it: there more is not a job. */
    if (old.sa_handler == SIG_IGN) return;
    fflush (stdout);
    bm_cooked (s);
    sigemptyset (&dfl.sa_mask);
    sigaction (SIGTSTP, &dfl, NULL);
    sigemptyset (&set);
    sigaddset (&set, SIGTSTP);
    sigprocmask (SIG_UNBLOCK, &set, &mask);
    kill (0, SIGTSTP);
    sigprocmask (SIG_SETMASK, &mask, NULL);
    sigaction (SIGTSTP, &old, NULL);
    bm_key_mode (s, 1);
}

/* Read a command key with the count before it. */
static int
bm_get_key (bm_session *s, const char *next_file)
{
    int colon = 0;
    /* Once the prompt can be seen, ^C is a key. */
    if (bm_key_mode (s, 1) < 0 || fflush (stdout) == EOF) return -1;
    s->count = 0;
    for (;;) {
        int c = bl_read_key_checked (s->tty, bm_check_interrupt);
        if (bm_resize_seen) {
            bm_resize_seen = 0;
            bm_measure (s);
        }
        if (c == BL_KEY_NONE) return -1;
        if (c == 0x1c) {
            /* ^\ only says how to leave. */
            fputs ("[Use q or Q to quit]", stdout);
            s->prompted += 20;
            fflush (stdout);
            continue;
        }
        if (c == 0x1a) {
            bm_suspend (s);
            s->quiet = 0;
            bm_prompt (s, next_file);
            fflush (stdout);
            continue;
        }
        if (c >= '0' && c <= '9') {
            if (s->count <= (INT_MAX - 9) / 10) s->count = s->count * 10 + c - '0';
            continue;
        }
        if (c == ':' && !colon) { colon = 1; continue; }
        if (colon) {
            colon = 0;
            if (c == 'n') return BM_KEY_NEXT_FILE;
            if (c == 'p') return BM_KEY_PREV_FILE;
            if (c == 'f') return BM_KEY_FILE;
            if (c != '!') { s->count = 0; continue; }
        }
        switch (c) {
        case BL_KEY_RET: return '\n';
        case BL_KEY_DOWN: case BL_KEY_PGDN: return ' ';
        case BL_KEY_UP: case BL_KEY_PGUP: case 0x02: return 'b';
        case 0x06: return 'f';
        case 0x04: return 'd';
        case 'H': case '?': return 'h';
        case 'Q': case 0x03: return 'q';
        case ' ': case 'z': case 'd': case 'q': case 's': case 'f': case 'b': case '\'':
        case '=': case '/': case 'n': case '!': case 'v': case '\f': case '.': case 'h':
            return c;
        default:
            s->count = 0;
        }
    }
}

/* Read the rest of a / or ! command. Escape ends it as Return does, and
   ^C is kept until it is done, as in util-linux more. */
static void
bm_read_command (bm_session *s, char mark, char *buf, size_t size)
{
    size_t n = 0;
    cc_t erase = s->saved.c_cc[VERASE], kill_c = s->saved.c_cc[VKILL];
    bm_erase_prompt (s);
    putchar (mark);
    for (;;) {
        unsigned char c;
        fflush (stdout);
        if (bm_wait (s->tty, POLLIN) < 0) break;
        ssize_t r = read (s->tty, &c, 1);
        int saved = errno;
        QUIT;
        if (r < 0 && saved == EINTR) continue;
        if (r <= 0) { s->leave = 1; break; }
        if (c == '\n' || c == '\r' || c == '\033') break;
        if (c == 3) { s->leave = 1; continue; }
        if (c == 0x1c || c == 0x1a) continue;
        if (n && (c == erase || c == 0x7f || c == '\b')) {
            size_t bytes = 1;
            if (MB_CUR_MAX > 1)
                while (bytes < n && ((unsigned char) buf[n - bytes] & 0xc0) == 0x80) bytes++;
            int wide = 0;
            wchar_t wc;
            if (bytes > 1 && mbtowc (&wc, buf + n - bytes, bytes) > 0) wide = wcwidth (wc) == 2;
            else if (iscntrl ((unsigned char) buf[n - 1])) wide = 1;
            n -= bytes;
            fputs (wide ? "\b\b  \b\b" : "\b \b", stdout);
            continue;
        }
        if (c == kill_c) {
            n = 0;
            printf ("\r%c", mark);
            if (s->cap[BM_EL]) bm_put_cap (s, BM_EL);
            continue;
        }
        if (n + 1 >= size) { putchar ('\a'); continue; }
        buf[n++] = (char) c;
        if (iscntrl (c)) printf ("^%c", c ^ 0x40);
        else putchar (c);
    }
    buf[n] = '\0';
    s->prompted = (int) n + 1;
}

/* Run COMMAND on the terminal, or ARGV when COMMAND is NULL. */
static void
bm_run (bm_session *s, const char *command, const char *line, const char *file)
{
    struct sigaction ign = { .sa_handler = SIG_IGN }, old_int, old_quit;
    const char *shell = getenv ("SHELL");
    fflush (stdout);
    bm_cooked (s);
    sigemptyset (&ign.sa_mask);
    sigaction (SIGINT, &ign, &old_int);
    sigaction (SIGQUIT, &ign, &old_quit);
    pid_t pid = fork ();
    if (pid == 0) {
        signal (SIGINT, SIG_DFL);
        signal (SIGQUIT, SIG_DFL);
        signal (SIGTSTP, SIG_DFL);
        dup2 (s->tty, STDIN_FILENO);
        if (!shell || !*shell || line) shell = "/bin/sh";
        execl (shell, shell, "-c", command, line ? "more" : NULL, line, file, (char *) NULL);
        _exit (127);
    }
    int status = 0;
    if (pid > 0)
        while (bos_waitpid (pid, &status, 0) < 0 && errno == EINTR) {}
    sigaction (SIGINT, &old_int, NULL);
    sigaction (SIGQUIT, &old_quit, NULL);
    /* An interrupt ends more too, once the command is done. */
    if (pid > 0 && WIFSIGNALED (status) && WTERMSIG (status) == SIGINT) s->leave = 1;
    bm_key_mode (s, 0);
    fputs ("------------------------\n", stdout);
}

/* ! runs a command in which % is the file's name and ! the last command;
   a backslash before either keeps it. */
static void
bm_shell_command (bm_session *s)
{
    char typed[BM_LINE_MAX], cmd[BM_LINE_MAX];
    size_t n = 0;
    bm_read_command (s, '!', typed, sizeof typed);
    for (const char *p = typed; *p; p++) {
        const char *add = NULL;
        if (*p == '\\' && (p[1] == '%' || p[1] == '!')) p++;
        else if (*p == '%' && s->name) add = s->name;
        else if (*p == '!') {
            if (!s->cmd[0]) {
                bm_message (s, "No previous command to substitute for");
                fputs ("\n------------------------\n", stdout);
                s->prompted = 0;
                return;
            }
            add = s->cmd;
        }
        size_t len = add ? strlen (add) : 1;
        if (n + len >= sizeof cmd) break;
        memcpy (cmd + n, add ? add : p, len);
        n += len;
    }
    cmd[n] = '\0';
    memcpy (s->cmd, cmd, n + 1);
    s->prompted = 0;
    fputs ("\n", stdout);
    bm_run (s, cmd, NULL, NULL);
}

static void
bm_edit (bm_session *s)
{
    const char *ed = getenv ("VISUAL");
    char at[32], *cmd = NULL;
    if (!ed || !*ed) ed = getenv ("EDITOR");
    if (!ed || !*ed) ed = "vi";
    /* The line in the middle of the screen, or 1 on the first. */
    long line = s->line <= s->page ? 1 : s->line - (s->page / 2 + 1);
    snprintf (at, sizeof at, "+%ld", line);
    bm_erase_prompt (s);
    printf ("%s %s %s", ed, at, s->name);
    /* $VISUAL may hold options as well as a name. */
    if (asprintf (&cmd, "%s \"$1\" \"$2\"", ed) < 0) return;
    bm_run (s, cmd, at, s->name);
    free (cmd);
}

/* glibc's messages, whichever C library the shell is built with. */
static const char *
bm_regex_message (int code)
{
    switch (code) {
    case REG_ECOLLATE: return "Invalid collation character";
    case REG_ECTYPE: return "Invalid character class name";
    case REG_EESCAPE: return "Trailing backslash";
    case REG_ESUBREG: return "Invalid back reference";
    case REG_EBRACK: return "Unmatched [, [^, [:, [., or [=";
    case REG_EPAREN: return "Unmatched ( or \\(";
    case REG_EBRACE: return "Unmatched \\{";
    case REG_BADBR: return "Invalid content of \\{\\}";
    case REG_ERANGE: return "Invalid range end";
    case REG_ESPACE: return "Memory exhausted";
    case REG_BADRPT: return "Invalid preceding regular expression";
    default: return "Invalid regular expression";
    }
}

/* A search that failed leaves a message where the next prompt would be
   and goes on from where it started (r134-a5-024). */
static void
bm_search_failed (bm_session *s, const char *why)
{
    bm_message (s, why);
    s->quiet = 1;
}

/* Where a repainted screen starts. */
static void
bm_repaint (bm_session *s)
{
    if (s->opt->repaint == 'p' && s->cap[BM_CLEAR]) bm_put_cap (s, BM_CLEAR);
    else if (s->opt->repaint == 'c' && s->cap[BM_HOME]) {
        bm_put_cap (s, BM_HOME);
        bm_put_cap (s, BM_EL);
    }
}

/* Go to the COUNT-th line from here that matches s->pat: the screen starts
   two lines above it, or at the first line read when it is nearer. Standard
   input cannot go back: there the line itself is printed. 0 when the input
   has nothing more to show. */
static int
bm_search (bm_session *s, long count)
{
    off_t start = bm_tell (s), seen[3];
    long start_line = s->line, lines = 0;
    s->mark = start;
    s->mark_line = start_line;
    s->have_pat = 1;
    int code = regcomp (&s->re, s->pat, REG_NOSUB);
    if (code) {
        bm_search_failed (s, bm_regex_message (code));
        return 1;
    }
    s->have_re = 1;
    seen[0] = seen[1] = seen[2] = start;
    int found = 0;
    if (count < 1) count = 1;
    for (;;) {
        seen[0] = seen[1];
        seen[1] = seen[2];
        seen[2] = bm_tell (s);
        if (bm_read_line (s) < 0) break;
        lines++;
        /* REG_STARTEND also searches past embedded NUL bytes. */
#ifdef REG_STARTEND
        regmatch_t bounds = { .rm_so = 0, .rm_eo = (regoff_t) s->row_len - 1 };
        if (s->row_len <= INT_MAX
            && regexec (&s->re, s->row, 1, &bounds, REG_STARTEND) == 0 && --count == 0) {
#else
        /* musl has no REG_STARTEND: the search stops at a NUL byte. */
        if (s->row_len <= INT_MAX
            && regexec (&s->re, s->row, 0, NULL, 0) == 0 && --count == 0) {
#endif
            found = 1;
            break;
        }
    }
    regfree (&s->re);
    s->have_re = 0;
    if (s->error) return 0;
    if (found) {
        if (lines > 3 || (lines > 1 && !s->seekable)) {
            fputs ("\n...skipping\n", stdout);
            s->prompted = 0;
        }
        if (s->seekable) {
            bm_seek (s, seen[0], lines < 3 ? start_line : s->line - 3);
            if (s->opt->repaint) {
                bm_repaint (s);
                s->prompted = 0;
            }
        } else {
            bm_erase_prompt (s);
            fwrite (s->row, 1, s->row_len - 1, stdout);
            fputs ("\n", stdout);
        }
        return 1;
    }
    if (!s->seekable) {
        fputs ("\nPattern not found\n", stdout);
        s->prompted = 0;
        return 0;
    }
    bm_seek (s, start, start_line);
    bm_search_failed (s, "Pattern not found");
    return 1;
}

static int
bm_at_end (bm_session *s)
{
    int c = bm_getc (s);
    if (c == EOF) return 1;
    bm_ungetc (s);
    return 0;
}

/* Show ROWS rows. */
static void
bm_show (bm_session *s, int rows)
{
    const char *el = s->cap[BM_EL];
    if (rows >= s->page) bm_repaint (s);
    if (s->banner) {
        if (s->opt->repaint) s->prompted = 0;
        else bm_erase_prompt (s);
        printf ("::::::::::::::\n%s\n::::::::::::::\n", s->banner);
        s->banner = NULL;
        /* The header takes three rows of the screen. */
        if (rows > s->rows - 3) rows = s->rows > 3 ? s->rows - 3 : 0;
    }
    s->top = bm_tell (s);
    s->top_line = s->line;
    while (rows > 0 && bm_read_row (s)) {
        if (s->opt->squeeze) {
            if (s->blank && !s->row_len) continue;
            s->blank = !s->row_len;
        }
        /* An empty row erases the prompt itself. */
        if (!s->row_len && s->opt->repaint == 'c') bm_erase_prompt (s);
        int under = s->prompted;
        if (under) putchar ('\r');
        if (el && (under || s->opt->repaint == 'c')) fputs (el, stdout);
        if (s->row_len) fwrite (s->row, 1, s->row_len, stdout);
        if (under) {
            if (!el) printf ("%*s", under > s->row_cols ? under - s->row_cols : 0, "");
            s->prompted = 0;
        }
        /* A tab may go past the last column without starting a new row. */
        if (s->opt->logical || s->row_cols <= s->cols) fputs ("\n", stdout);
        rows--;
        if (s->row_ff) break;
    }
    if (rows > 0 && s->opt->repaint == 'c') bm_put_cap (s, BM_ED);
}

/* Leave the prompt for good. */
static void
bm_end_prompt (bm_session *s)
{
    if (s->prompted && s->cap[BM_EL]) {
        putchar ('\r');
        bm_put_cap (s, BM_EL);
        s->prompted = 0;
    }
    bm_erase_prompt (s);
}

/* What a file is left for. */
enum { BM_END, BM_QUIT, BM_NEXT, BM_PREV };

/* Skip LINES lines, saying so. The rows to show next: none at the end of
   the input, where the file's name is not shown either. */
static int
bm_skipping (bm_session *s, long lines)
{
    bm_erase_prompt (s);
    printf ("\n...skipping %ld line%s\n", lines, lines == 1 ? "" : "s");
    for (; lines > 0; lines--) {
        int c;
        while ((c = bm_getc (s)) != EOF && c != '\n') {}
        if (c == EOF) break;
        s->line++;
    }
    return bm_at_end (s) ? -1 : s->page;
}

/* Do commands until one shows more text: the rows to show are in *ROWS. */
static int
bm_command (bm_session *s, int *rows, const char *next_file)
{
    bm_prompt (s, next_file);
    for (;;) {
        if (s->leave) { bm_end_prompt (s); return BM_QUIT; }
        int k = bm_get_key (s, next_file);
        bm_key_mode (s, 0);
        if (k < 0) return BM_QUIT;
        /* "." does the last command again with its count (a4-111). */
        if (k == '.') {
            if (!s->last_key) { putchar ('\a'); continue; }
            k = s->last_key;
            s->count = s->last_count;
        }
        s->last_key = k;
        s->last_count = s->count;
        int count = s->count;
        switch (k) {
        case 'q':
            bm_end_prompt (s);
            return BM_QUIT;
        case BM_KEY_NEXT_FILE:
            return BM_NEXT;
        case BM_KEY_PREV_FILE:
            if (s->name) return BM_PREV;
            putchar ('\a');
            break;
        case '\n':
            /* [k] Return keeps k as the screenful, as [k]z does
               (r94-a2-003). */
            if (count > 1) s->page = count;
            *rows = count ? count : 1;
            return BM_END;
        case 'z':
            if (count) s->page = count;
            *rows = s->page;
            return BM_END;
        case ' ':
            *rows = count ? count : s->page;
            return BM_END;
        case 'd':
            if (count) s->scroll = count;
            *rows = s->scroll;
            return BM_END;
        case 's':
            *rows = bm_skipping (s, count ? count : 1);
            return BM_END;
        case 'f':
            /* A count is of screens (r134-a5-022). */
            *rows = bm_skipping (s, (long) (count ? count : 1) * s->page);
            return BM_END;
        case 'b': {
            long pages = count ? count : 1;
            if (!s->seekable) {
                putchar ('\a');
                bm_prompt (s, next_file);
                break;
            }
            /* Each screen back keeps one line of the last (r134-a5-021). */
            long to = s->line - s->page * (pages + 1) - 1;
            bm_erase_prompt (s);
            printf ("...back %ld page%s\n", pages, pages == 1 ? "" : "s");
            bm_seek (s, 0, 0);
            while (s->line < to && bm_read_line (s) == 0) {}
            *rows = s->page;
            return BM_END;
        }
        case '\'':
            if (!s->seekable) { putchar ('\a'); break; }
            bm_erase_prompt (s);
            fputs ("\n***Back***\n\n", stdout);
            bm_seek (s, s->mark, s->mark_line);
            *rows = s->page;
            return BM_END;
        case '\f':
            if (!s->seekable) { putchar ('\a'); break; }
            if (s->cap[BM_CLEAR]) bm_put_cap (s, BM_CLEAR);
            else bm_erase_prompt (s);
            s->prompted = 0;
            bm_seek (s, s->top, s->top_line);
            *rows = s->page;
            return BM_END;
        case '=':
            bm_erase_prompt (s);
            s->prompted = printf ("%ld", s->line);
            break;
        case BM_KEY_FILE:
            bm_erase_prompt (s);
            if (s->name) s->prompted = printf ("\"%s\" line %ld", s->name, s->line);
            else s->prompted = printf ("[Not a file] line %ld", s->line);
            break;
        case 'h':
            if (s->opt->repaint && s->cap[BM_CLEAR]) bm_put_cap (s, BM_CLEAR);
            else bm_erase_prompt (s);
            s->prompted = 0;
            bm_show_key_help ();
            bm_prompt (s, next_file);
            break;
        case 'v':
            if (!s->name) { putchar ('\a'); break; }
            bm_edit (s);
            bm_prompt (s, next_file);
            break;
        case '!':
            bm_key_mode (s, 1);
            bm_shell_command (s);
            bm_key_mode (s, 0);
            bm_prompt (s, next_file);
            break;
        case '/':
        case 'n': {
            char pat[BM_LINE_MAX] = "";
            if (k == '/') {
                bm_key_mode (s, 1);
                bm_read_command (s, '/', pat, sizeof pat);
                bm_key_mode (s, 0);
                if (s->leave) continue;
            } else {
                bm_erase_prompt (s);
                putchar ('/');
                s->prompted = 1;
            }
            if (k == '/') memcpy (s->pat, pat, sizeof pat);
            else if (!s->have_pat) {
                bm_message (s, "No previous regular expression");
                break;
            }
            if (k == '/') putchar ('\r');
            if (!bm_search (s, count)) return BM_QUIT;
            /* One row less than a screen, as in util-linux more. */
            *rows = s->page > 1 ? s->page - 1 : 1;
            return BM_END;
        }
        }
    }
}

/* Show the input opened by bm_start_input. WAIT asks first, with the name
   of the file that comes next. */
static int
bm_page_input (bm_session *s, int wait)
{
    int rows = s->page, first = !wait, result;
    if (wait && (result = bm_command (s, &rows, s->name)) != BM_END) return result;
    if (first && s->opt->start_pat && !s->opt->start_pat[0])
        s->have_pat = 1;
    else if (first && s->opt->start_pat) {
        snprintf (s->pat, sizeof s->pat, "%s", s->opt->start_pat);
        if (!bm_search (s, 1)) return BM_QUIT;
        /* The page follows a message on its row. */
        s->prompted = 0;
        if (s->opt->repaint && rows > 1) rows--;
    } else if (first)
        while (s->line + 1 < s->opt->start_line && bm_read_line (s) == 0) {}
    for (;;) {
        if (rows < 0) return BM_END;
        bm_show (s, rows);
        /* A screen that ends with the input has no prompt of its own: the
           next file's prompt follows at once, or more ends (r97-a2-003). */
        if (s->error) return BM_END;
        if (bm_at_end (s)) {
            if (s->opt->repaint == 'c') bm_put_cap (s, BM_ED);
            return BM_END;
        }
        if ((result = bm_command (s, &rows, NULL)) != BM_END) return result;
    }
}

/* Open a file to show, or say why it cannot be shown. */
static int
bm_open_file (const char *name)
{
    struct stat st;
    int fd = open (name, O_RDONLY | O_CLOEXEC);
    fflush (stdout);
    if (fd < 0 || fstat (fd, &st) < 0) {
        int err = errno;
        if (fd >= 0) close (fd);
        /* A missing file is no failure (r134-a5-020). */
        builtin_error ("cannot open %s: %s", name, strerror (err));
        return -1;
    }
    if (S_ISDIR (st.st_mode)) {
        printf ("\n*** %s: directory ***\n\n", name);
        close (fd);
        return -1;
    }
    /* Programs: ELF, and the older a.out and archive formats. */
    unsigned char magic[4];
    if (S_ISREG (st.st_mode) && pread (fd, magic, 4, 0) == 4
        && (!memcmp (magic, "\177ELF", 4)
            || (magic[1] == 1 && (magic[0] == 007 || magic[0] == 010 || magic[0] == 011
                                  || magic[0] == 013))
            || (magic[0] == 0x65 && magic[1] == 0xff))) {
        printf ("\n******** %s: Not a text file ********\n\n", name);
        close (fd);
        return -1;
    }
    return fd;
}

/* A private descriptor for standard input: more never closes the shell's. */
static int
bm_dup_stdin (void)
{
    return fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
}

/* Show FILES, and before them standard input when it is not a terminal. */
static int
bm_page_files (const bm_options *opt, char **files, long n_files, int use_stdin)
{
    bm_session s = { .opt = opt, .tty = -1, .fd = -1 };
    int result = BM_END, wait = 0, rc = EXECUTION_SUCCESS;
    long i = 0;
    s.buf = malloc (BM_BUFFER);
    if (!s.buf) { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
    begin_unwind_frame ("more session");
    add_unwind_protect (bm_cleanup, &s);
    if (!bm_open_terminal (&s)) {
        /* Nothing to read keys from: show everything. */
        run_unwind_frame ("more session");
        return -1;
    }
    if (use_stdin) {
        bm_start_input (&s, bm_dup_stdin (), NULL);
        /* Before several files it has the first one's header, as in
           util-linux more. */
        if (n_files > 1) s.banner = files[0];
        result = bm_page_input (&s, 0);
        wait = 1;
    }
    while (!s.error && result != BM_QUIT) {
        if (result == BM_NEXT || result == BM_PREV) {
            /* :n and :p say which file they go to (r134-a5-023); the
               prompt before a file counts from that file. */
            long step = s.count ? s.count : 1, to_first = use_stdin && !s.name;
            long at = to_first ? 0 : i - 1;
            if (result == BM_NEXT) {
                if (at >= n_files - 1) {
                    bm_erase_prompt (&s);
                    break;
                }
                i = step >= n_files - at ? n_files - 1 : at + step;
            } else
                i = step > at ? 0 : at - step;
            bm_erase_prompt (&s);
            printf ("\n...Skipping \n...Skipping %sto file %s\n\n",
                    result == BM_PREV ? "back " : "", files[i]);
            /* Standard input counts as the first file in that message, but
               the first file is what comes after it. */
            if (to_first) i = 0;
            wait = 1;
            result = BM_END;
        }
        if (i >= n_files) break;
        int fd = bm_open_file (files[i]);
        if (fd < 0) { i++; wait = 1; continue; }
        bm_start_input (&s, fd, files[i++]);
        s.banner = n_files > 1 || use_stdin ? s.name : NULL;
        result = bm_page_input (&s, wait);
        wait = 1;
    }
    if (s.error) {
        builtin_error ("read error: %s", strerror (s.error));
        rc = EXECUTION_FAILURE;
    }
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("write error: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    run_unwind_frame ("more session");
    return rc;
}

/* Copy FILES, after standard input when it is not a terminal, to an output
   that is not one. + options count for a first file only. */
static int
bm_copy_files (const bm_options *opt, char **files, long n_files, int use_stdin)
{
    int rc = EXECUTION_SUCCESS, shown = 0;
    bm_session s = { .opt = opt, .tty = -1, .fd = -1 };
    s.buf = malloc (BM_BUFFER);
    if (!s.buf) { builtin_error ("%s", strerror (errno)); return EXECUTION_FAILURE; }
    begin_unwind_frame ("more copy");
    add_unwind_protect (bm_cleanup, &s);
    for (long i = use_stdin ? -1 : 0; i < n_files && !ferror (stdout); i++) {
        int fd = i < 0 ? bm_dup_stdin () : bm_open_file (files[i]);
        if (fd < 0) continue;
        bm_start_input (&s, fd, i < 0 ? NULL : files[i]);
        if (!shown++ && i >= 0) {
            if (opt->start_pat && opt->start_pat[0]) {
                snprintf (s.pat, sizeof s.pat, "%s", opt->start_pat);
                bm_search (&s, 1);
            } else
                while (s.line + 1 < opt->start_line && bm_read_line (&s) == 0) {}
        }
        if (i >= 0 && (n_files > 1 || use_stdin))
            printf ("::::::::::::::\n%s\n::::::::::::::\n", files[i]);
        if (s.len > s.at) fwrite (s.buf + s.at, 1, s.len - s.at, stdout);
        if (s.error) {
            builtin_error ("read error: %s", strerror (s.error));
            rc = EXECUTION_FAILURE;
        } else if (bm_copy_stream (s.fd) != EXECUTION_SUCCESS)
            rc = EXECUTION_FAILURE;
    }
    if (fflush (stdout) == EOF || ferror (stdout)) {
        if (rc == EXECUTION_SUCCESS) builtin_error ("write error: %s", strerror (errno));
        rc = EXECUTION_FAILURE;
    }
    run_unwind_frame ("more copy");
    return rc;
}

static void
bm_option_error (const bm_options *o, const char *what, const char *name)
{
    char text[512];
    snprintf (text, sizeof text, what, name);
    if (o->from_env) fprintf (stderr, "MORE environment variable: %s\n", text);
    else builtin_error ("%s", text);
}

static int
bm_usage_error (void)
{
    fputs ("Try 'more --help' for more information.\n", stderr);
    return EXECUTION_FAILURE;
}

static int
bm_parse_rows (const char *text, int *rows)
{
    char *end;
    errno = 0;
    unsigned long value = strtoul (text, &end, 10);
    if (!*text || *end || !isdigit ((unsigned char) *text)) {
        builtin_error ("argument error: '%s'", text);
        return 0;
    }
    if (errno == ERANGE || value > INT_MAX) {
        builtin_error ("argument error: '%s': Numerical result out of range", text);
        return 0;
    }
    *rows = (int) value;
    return 1;
}

static const struct { const char *name; char letter; } bm_long[] = {
    { "silent", 'd' }, { "logical", 'f' }, { "no-pause", 'l' }, { "print-over", 'c' },
    { "clean-print", 'p' }, { "exit-on-eof", 'e' }, { "squeeze", 's' }, { "plain", 'u' },
    { "lines", 'n' }, { "version", 'V' }, { "help", 'h' },
};

/* Take one option letter. -1: go on; otherwise the status to leave with. */
static int
bm_option (bm_options *o, int letter)
{
    switch (letter) {
    case 'd': o->hint = 1; break;
    case 'f': o->logical = 1; break;
    case 'l': o->no_pause = 1; break;
    case 'c': case 'p': o->repaint = letter; break;
    case 's': o->squeeze = 1; break;
    /* Underlines are shown as they are, and more always ends with the
       last file: these change nothing, as in util-linux more. */
    case 'u': case 'e': break;
    case 'h':
        for (char **p = more_doc; *p; p++) puts (*p);
        return EXECUTION_SUCCESS;
    case 'V':
        puts ("more 1.0 (bash-os POSIX more builtin)");
        return EXECUTION_SUCCESS;
    default:
        bm_option_error (o, "invalid option -- '%s'", (char[]) { (char) letter, 0 });
        return bm_usage_error ();
    }
    return -1;
}

/* Parse ARGV, which holds the words of $MORE and then those typed, and keep
   the file names at its start. */
static int
bm_parse (bm_options *o, char **argv, long *argc, long env_words)
{
    long n = *argc, files = 0;
    for (long i = 0; i < n; i++) {
        char *w = argv[i];
        int status = -1, number;
        o->from_env = i < env_words;
        if (!strcmp (w, "--")) {
            while (++i < n) argv[files++] = argv[i];
            break;
        }
        if (w[0] == '+' && w[1] == '/') { o->start_pat = w + 2; continue; }
        if (w[0] == '+' && isdigit ((unsigned char) w[1])
            && w[1 + strspn (w + 1, "0123456789")] == '\0') {
            o->start_line = strtol (w + 1, NULL, 10);
            continue;
        }
        if (w[0] == '-' && isdigit ((unsigned char) w[1])
            && w[1 + strspn (w + 1, "0123456789")] == '\0') {
            if (!bm_parse_rows (w + 1, &o->rows)) return EXECUTION_FAILURE;
            continue;
        }
        if (w[0] != '-' || !w[1]) { argv[files++] = w; continue; }
        if (w[1] == '-') {
            size_t len = strcspn (w + 2, "=");
            const char *value = w[2 + len] ? w + 3 + len : NULL;
            int match = -1, matches = 0;
            for (size_t k = 0; k < sizeof bm_long / sizeof *bm_long; k++)
                if (!strncmp (bm_long[k].name, w + 2, len)) {
                    match = (int) k;
                    matches++;
                    if (strlen (bm_long[k].name) == len) { matches = 1; break; }
                }
            if (matches > 1) {
                builtin_error ("option '%s' is ambiguous; possibilities:", w);
                for (size_t k = 0; k < sizeof bm_long / sizeof *bm_long; k++)
                    if (!strncmp (bm_long[k].name, w + 2, len))
                        fprintf (stderr, " '--%s'", bm_long[k].name);
                return bm_usage_error ();
            }
            if (!matches) {
                bm_option_error (o, "unrecognized option '%s'", w);
                return bm_usage_error ();
            }
            if (bm_long[match].letter != 'n') {
                if (value) {
                    bm_option_error (o, "option '--%s' doesn't allow an argument", bm_long[match].name);
                    return bm_usage_error ();
                }
                status = bm_option (o, bm_long[match].letter);
            } else {
                if (!value && ++i == n) {
                    bm_option_error (o, "option '%s' requires an argument", "--lines");
                    return bm_usage_error ();
                }
                if (!bm_parse_rows (value ? value : argv[i], &number)) return EXECUTION_FAILURE;
                o->rows = number;
            }
            if (status >= 0) return status;
            continue;
        }
        for (char *p = w + 1; *p; p++) {
            if (*p == 'n') {
                if (!p[1] && ++i == n) {
                    bm_option_error (o, "option requires an argument -- '%s'", "n");
                    return bm_usage_error ();
                }
                if (!bm_parse_rows (p[1] ? p + 1 : argv[i], &number)) return EXECUTION_FAILURE;
                o->rows = number;
                break;
            }
            if ((status = bm_option (o, *p)) >= 0) return status;
        }
    }
    *argc = files;
    return -1;
}

int
more_builtin (WORD_LIST *list)
{
    bm_options o = { 0 };
    const char *env = getenv ("MORE");
    char *words = env && *env ? strdup (env) : NULL;
    long n = 0, room = words ? (long) strlen (words) : 0;
    for (WORD_LIST *l = list; l; l = l->next) room++;
    char **argv = malloc ((size_t) (room + 1) * sizeof *argv);
    if (!argv) {
        free (words);
        builtin_error ("%s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    /* Options in MORE come first, as if typed before the command line's. */
    for (char *t = words ? strtok (words, " \t") : NULL; t; t = strtok (NULL, " \t"))
        argv[n++] = t;
    long env_words = n;
    for (WORD_LIST *l = list; l; l = l->next) argv[n++] = l->word->word;

    begin_unwind_frame ("more arguments");
    add_unwind_protect (free, argv);
    if (words) add_unwind_protect (free, words);
    int rc = bm_parse (&o, argv, &n, env_words);
    if (rc < 0) {
        int use_stdin = fcntl (STDIN_FILENO, F_GETFD) >= 0 && !isatty (STDIN_FILENO);
        if (!n && !use_stdin) {
            /* Nothing to show (r134-a5-019). */
            builtin_error ("bad usage");
            rc = bm_usage_error ();
        } else {
            if (isatty (STDOUT_FILENO)) rc = bm_page_files (&o, argv, n, use_stdin);
            if (rc < 0) rc = bm_copy_files (&o, argv, n, use_stdin);
        }
    }
    run_unwind_frame ("more arguments");
    return rc;
}

char *more_doc[] = {
    "Show text a screen at a time.",
    "",
    "    more [-cdeflpsu] [-n LINES | -LINES] [+NUM | +/PATTERN] [FILE...]",
    "",
    "    -d, --silent       show help on the --More-- prompt",
    "    -f, --logical      count lines of the file, not rows of the screen",
    "    -l, --no-pause     do not stop after a form feed",
    "    -c, --print-over   draw each screen over the last, without scrolling",
    "    -p, --clean-print  clear the terminal before each screen",
    "    -s, --squeeze      show a run of blank lines as one",
    "    -e, --exit-on-eof  accepted: more always ends with the last file",
    "    -u, --plain        accepted: underlines are shown as they are",
    "    -n, --lines LINES  rows of text in a screen [the terminal's less one]",
    "    -LINES             the same as -n LINES",
    "    +NUM               start at line NUM",
    "    +/PATTERN          start at the first line that matches PATTERN",
    "    -h, --help         show this help",
    "    -V, --version      show the version",
    "",
    "Standard input is shown first when it is not a terminal. Options in the",
    "variable MORE come before those given. A file that cannot be opened is",
    "reported and passed over. When the output is not a terminal the files",
    "are copied to it, each after its name.",
    "",
    "Commands at the --More-- prompt; h shows them all:",
    "    space              next screen",
    "    return             next line",
    "    d                  next half screen",
    "    f  b               skip a screen forward, go a screen back",
    "    /PATTERN  n        search forward, search again",
    "    :n  :p             next file, previous file",
    "    q                  leave",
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
