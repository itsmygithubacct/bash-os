/* SPDX-License-Identifier: MIT */
/* setterm: change the attributes of a terminal.

   Most settings are sequences printed on standard output. Sequences that
   only the Linux console knows are written for terminals called "linux..."
   and refused for others; the rest comes from terminfo. Some settings of
   the console and of the kernel's messages are system calls.

   Written for bash-os from setterm(1), console_codes(4), ioctl_console(2),
   vcs(4), syslog(2) and the behaviour of util-linux 2.41. */
#include <config.h>

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/klog.h>
#include <termios.h>
#include <unistd.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include "exported-env.h"
#include "shim-prog-name.h"
#include "finish-output.h"
#include "utility-signal.h"

/* tinfo.c */
extern int bt_compiled_lookup (const char *term, const char *cap,
                               int *flag, int32_t *num, char **str, int *npc);

/* One value for each option, in the order in which they take effect. */
enum {
    ST_TERM = BOS_OPT_FIRST, ST_RESET, ST_RESIZE, ST_INITIALIZE, ST_CURSOR, ST_LINEWRAP, ST_REPEAT, ST_APPCURSOR, ST_DEFAULT,
    ST_FOREGROUND, ST_BACKGROUND, ST_ULCOLOR, ST_HBCOLOR, ST_INVERSE, ST_BOLD, ST_HALF, ST_BLINK, ST_REVERSE, ST_UNDERLINE,
    ST_STORE, ST_CLEAR, ST_TABS, ST_CLRTABS, ST_REGTABS, ST_BLANK, ST_POWERSAVE, ST_POWERDOWN, ST_DUMP, ST_APPEND, ST_FILE,
    ST_MSG, ST_MSGLEVEL, ST_BLENGTH, ST_BFREQ, ST_HELP, ST_VERSION, ST_END
};
#define ST_COUNT (ST_END - BOS_OPT_FIRST)
#define ST_MAXTABS 161

enum { ST_STATUS = -1, ST_FORCE = -2, ST_POKE = -3 };   /* of --blank */

static WORD_LIST *st_words;
static const char *st_prog;
static struct {
    char given[ST_COUNT];
    int value[ST_COUNT];
    int tabs[ST_MAXTABS], ntabs;
    const char *term, *file;
    int screen;                         /* number of the console to dump */
    int console;                        /* TERM is a Linux console */
} st;

#define ST_GIVEN(o) (st.given[(o) - BOS_OPT_FIRST])
#define ST_VALUE(o) (st.value[(o) - BOS_OPT_FIRST])

static void
st_bad (const char *text)
{
    builtin_error ("argument error: '%s'", text);
    _exit (EXECUTION_FAILURE);
}

static void
st_out_of_range (int n)
{
    builtin_error ("argument error: %d", n);
    _exit (EXECUTION_FAILURE);
}

static int
st_number (const char *text)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    if (end == text || *end)
        st_bad (text);
    if (errno || n < INT32_MIN || n > INT32_MAX) {
        builtin_error ("argument error: '%s': %s", text, strerror (ERANGE));
        _exit (EXECUTION_FAILURE);
    }
    return (int) n;
}

static int
st_between (const char *text, int least, int most)
{
    int n = st_number (text);
    if (n < least || n > most)
        st_out_of_range (n);
    return n;
}

static int
st_switch (const char *text)
{
    if (strcmp (text, "on") && strcmp (text, "off"))
        st_bad (text);
    return !strcmp (text, "on");
}

/* The number of a color; 8 is grey and 9 is the default. */
static int
st_color (const char *text)
{
    static const char *const names[] = { "black", "red", "green", "yellow", "blue", "magenta", "cyan", "white", "grey", "default" };
    for (int i = 0; i < 10; i++)
        if (!strcmp (text, names[i]))
            return i;
    return st_number (text);
}

static int
st_color8 (const char *text)
{
    int n = st_color (text);
    if (n < 0 || n > 9 || n == 8) {
        builtin_error ("argument error: %s", text);
        _exit (EXECUTION_FAILURE);
    }
    return n;
}

/* A word that belongs to the last option although it is not its argument. */
static const char *
st_more (bos_getopt *g, int options)
{
    if (!g->next || (!options && g->next->word->word[0] == '-'))
        return NULL;
    const char *word = g->next->word->word;
    g->next = g->next->next;
    return word;
}

/* "COLOR" or "bright COLOR". Debian looks at whole words of the command
   line here, so "--ulcolor=red" is not understood. */
static int
st_color16 (bos_getopt *g)
{
    const char *text = strchr (g->word, '=') ? g->word : g->optarg;
    int bright = !strcmp (text, "bright");
    if (bright && !(text = st_more (g, 1)))
        st_bad ("bright");
    int n = st_color (text);
    if (n < 0 || n > 8) {
        builtin_error ("argument error: %s", text);
        _exit (EXECUTION_FAILURE);
    }
    if (bright && (n == 0 || n == 8)) {
        builtin_error ("argument error: bright color %s is not supported", text);
        _exit (EXECUTION_FAILURE);
    }
    return bright ? n + 8 : n;
}

/* The argument of an option that need not have one, or NULL. */
static const char *
st_optional (bos_getopt *g)
{
    return g->optarg ? g->optarg : st_more (g, 0);
}

static int
st_optional_number (bos_getopt *g, int least, int most, int otherwise)
{
    const char *text = st_optional (g);
    return text ? st_between (text, least, most) : otherwise;
}

static int
st_blank (const char *text)
{
    return !text ? ST_STATUS : !strcmp (text, "force") ? ST_FORCE : !strcmp (text, "poke") ? ST_POKE : st_between (text, 0, 60);
}

static int
st_powersave (const char *text)
{
    static const char *const names[] = { "off", "vsync", "hsync", "powerdown" };
    for (int i = 0; i < 4; i++)
        if (!strcmp (text, names[i]))
            return i;
    if (strcmp (text, "on")) {
        builtin_error ("argument error: %s", text);
        _exit (EXECUTION_FAILURE);
    }
    return 1;
}

static void
st_exclusive (int option)
{
    static const struct { int option[3]; const char *names; } sets[] = {
        { { ST_DEFAULT, ST_STORE, ST_STORE }, "--default --store" },
        { { ST_TABS, ST_CLRTABS, ST_REGTABS }, "--tabs --clrtabs --regtabs" },
        { { ST_MSG, ST_MSGLEVEL, ST_MSGLEVEL }, "--msg --msglevel" }
    };
    for (int s = 0; s < 3; s++) {
        int mine = 0, other = 0;
        for (int i = 0; i < 3; i++)
            if (sets[s].option[i] == option)
                mine = 1;
            else if (ST_GIVEN (sets[s].option[i]))
                other = 1;
        if (mine && other) {
            builtin_error ("mutually exclusive arguments: %s", sets[s].names);
            _exit (EXECUTION_FAILURE);
        }
    }
}

static void
st_parse (void)
{
    static const struct bos_longopt longs[] = {
        { "append", BOS_REQ_ARG, ST_APPEND }, { "appcursorkeys", BOS_REQ_ARG, ST_APPCURSOR },
        { "background", BOS_REQ_ARG, ST_BACKGROUND }, { "bold", BOS_REQ_ARG, ST_BOLD }, { "blink", BOS_REQ_ARG, ST_BLINK },
        { "blank", BOS_OPT_ARG, ST_BLANK }, { "blength", BOS_OPT_ARG, ST_BLENGTH }, { "bfreq", BOS_OPT_ARG, ST_BFREQ },
        { "clear", BOS_OPT_ARG, ST_CLEAR }, { "clrtabs", BOS_OPT_ARG, ST_CLRTABS }, { "cursor", BOS_REQ_ARG, ST_CURSOR },
        { "default", BOS_NO_ARG, ST_DEFAULT }, { "dump", BOS_OPT_ARG, ST_DUMP }, { "foreground", BOS_REQ_ARG, ST_FOREGROUND },
        { "file", BOS_REQ_ARG, ST_FILE }, { "hbcolor", BOS_REQ_ARG, ST_HBCOLOR }, { "half-bright", BOS_REQ_ARG, ST_HALF },
        { "help", BOS_NO_ARG, ST_HELP }, { "initialize", BOS_NO_ARG, ST_INITIALIZE },
        { "inversescreen", BOS_REQ_ARG, ST_INVERSE }, { "linewrap", BOS_REQ_ARG, ST_LINEWRAP }, { "msg", BOS_REQ_ARG, ST_MSG },
        { "msglevel", BOS_REQ_ARG, ST_MSGLEVEL }, { "powerdown", BOS_OPT_ARG, ST_POWERDOWN },
        { "powersave", BOS_REQ_ARG, ST_POWERSAVE }, { "reset", BOS_NO_ARG, ST_RESET }, { "resize", BOS_NO_ARG, ST_RESIZE },
        { "repeat", BOS_REQ_ARG, ST_REPEAT }, { "reverse", BOS_REQ_ARG, ST_REVERSE }, { "regtabs", BOS_OPT_ARG, ST_REGTABS },
        { "store", BOS_NO_ARG, ST_STORE }, { "tabs", BOS_OPT_ARG, ST_TABS }, { "term", BOS_REQ_ARG, ST_TERM },
        { "ulcolor", BOS_REQ_ARG, ST_ULCOLOR }, { "underline", BOS_REQ_ARG, ST_UNDERLINE },
        { "version", BOS_NO_ARG, ST_VERSION }, { NULL, 0, 0 }
    };
    bos_getopt g;
    const char *text;
    int option;
    bos_getopt_init (&g, st_prog, "", longs, st_words);
    g.long_only = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option < BOS_OPT_FIRST || option >= ST_END)
            _exit (EXECUTION_FAILURE);
        st_exclusive (option);
        if (ST_GIVEN (option)) {
            builtin_error ("duplicate use of an option");
            _exit (EXECUTION_FAILURE);
        }
        ST_GIVEN (option) = 1;
        int *value = &ST_VALUE (option);
        switch (option) {
        case ST_TERM: st.term = g.optarg; break;
        case ST_FILE: st.file = g.optarg; break;
        case ST_CURSOR: case ST_LINEWRAP: case ST_REPEAT: case ST_APPCURSOR: case ST_INVERSE: case ST_BOLD: case ST_HALF:
        case ST_BLINK: case ST_REVERSE: case ST_UNDERLINE: case ST_MSG:
            *value = st_switch (g.optarg);
            break;
        case ST_FOREGROUND: case ST_BACKGROUND: *value = st_color8 (g.optarg); break;
        case ST_ULCOLOR: case ST_HBCOLOR: *value = st_color16 (&g); break;
        case ST_CLEAR:
            /* A word after "--clear" is an operand, as in Debian. */
            if (g.optarg && strcmp (g.optarg, "all") && strcmp (g.optarg, "rest"))
                st_bad (g.optarg);
            *value = !g.optarg || !strcmp (g.optarg, "all");
            break;
        case ST_TABS: case ST_CLRTABS:
            for (text = st_optional (&g); text; text = st_more (&g, 0)) {
                if (st.ntabs == ST_MAXTABS) {
                    builtin_error ("too many tabs");
                    _exit (EXECUTION_FAILURE);
                }
                st.tabs[st.ntabs++] = st_number (text);
            }
            break;
        case ST_REGTABS: *value = st_optional_number (&g, 1, 160, 8); break;
        case ST_BLANK: *value = st_blank (st_optional (&g)); break;
        case ST_POWERSAVE: *value = st_powersave (g.optarg); break;
        case ST_POWERDOWN: *value = st_optional_number (&g, 0, 60, 0); break;
        case ST_BLENGTH: *value = st_optional_number (&g, 0, 2000, 0); break;
        case ST_BFREQ: *value = st_optional_number (&g, INT32_MIN, INT32_MAX, 0); break;
        case ST_MSGLEVEL: *value = st_between (g.optarg, 0, 8); break;
        case ST_DUMP: st.screen = st_optional_number (&g, 1, INT32_MAX, 0); break;
        case ST_APPEND: st.screen = st_between (g.optarg, 1, INT32_MAX); break;
        case ST_VERSION:
            puts ("setterm from util-linux 2.41 (bash-os)");
            fflush (stdout);
            _exit (EXECUTION_SUCCESS);
        case ST_HELP:
            if (!bos_gnu_help ("setterm"))
                builtin_help ();
            fflush (stdout);
            _exit (EXECUTION_SUCCESS);
        }
    }
}

/* ---- effects ---- */

/* Print the sequence CAP of terminfo, without the delays in it. */
static void
st_put (const char *cap)
{
    char *s = NULL;
    if (bt_compiled_lookup (st.term, cap, NULL, NULL, &s, NULL) == 2 && s)
        for (const char *p = s; *p; p++) {
            const char *end = p[0] == '$' && p[1] == '<' ? strchr (p, '>') : NULL;
            if (end)
                p = end;
            else
                putchar (*p);
        }
    free (s);
}

/* Whether the terminal is a console, which only OPTION works for. */
static int
st_console (const char *option)
{
    if (!st.console)
        builtin_error ("terminal %s does not support %s", st.term, option);
    return st.console;
}

static int
st_width (void)
{
    struct winsize w;
    if (!ioctl (STDOUT_FILENO, TIOCGWINSZ, &w) && w.ws_col)
        return w.ws_col;
    const char *s = bos_exported ("COLUMNS");
    long n = s ? strtol (s, NULL, 10) : 0;
    return n > 0 && n <= INT_MAX ? (int) n : 80;
}

static void
st_show_tabs (void)
{
    int width = st_width ();
    printf ("\r         ");
    for (int i = 10; i <= width - 10; i += 10)
        printf ("%-10d", i);
    putchar ('\n');
    for (int i = 1; i <= width; i++)
        putchar ('0' + i % 10);
    putchar ('\n');
    for (int i = 1; i < width; i++)
        fputs ("\tT\b", stdout);
    putchar ('\n');
}

/* Ask the terminal where its last row and column are. */
static void
st_resize (void)
{
    static const char ask[] = "\0337\033[r\033[32766E\033[32766C\033[6n\0338";
    struct termios old, raw;
    struct winsize size;
    char answer[64];
    size_t n = 0;
    int rows, columns, end = 0;
    if (!isatty (STDIN_FILENO)) {
        builtin_error ("stdin does not refer to a terminal");
        _exit (EXECUTION_FAILURE);
    }
    fflush (stdout);
    if (tcgetattr (STDIN_FILENO, &old))
        return;
    raw = old;
    raw.c_lflag &= ~(tcflag_t) (ICANON | ECHO);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    tcsetattr (STDIN_FILENO, TCSANOW, &raw);
    if (write (STDIN_FILENO, ask, sizeof ask - 1) < 0)
        builtin_error ("write failed: %s", strerror (errno));
    else
        while (n < sizeof answer - 1) {
            ssize_t got = read (STDIN_FILENO, answer + n, 1);
            if (got < 0 && errno == EINTR && !bos_program_is_dead ())
                continue;
            if (got <= 0 || answer[n++] == 'R')
                break;
        }
    answer[n] = '\0';
    tcsetattr (STDIN_FILENO, TCSANOW, &old);
    if (sscanf (answer, "\033[%d;%dR%n", &rows, &columns, &end) != 2 || !end) {
        builtin_error ("invalid cursor position: %s", answer);
        builtin_error ("reset failed");
        return;
    }
    memset (&size, 0, sizeof size);
    ioctl (STDIN_FILENO, TIOCGWINSZ, &size);
    size.ws_row = (unsigned short) rows;
    size.ws_col = (unsigned short) columns;
    ioctl (STDIN_FILENO, TIOCSWINSZ, &size);
}

/* Write the text on the console NUMBER to a file, without the blanks at
   the ends of lines. */
static void
st_dump (int number, int append)
{
    char device[32];
    unsigned char head[4], *cells = NULL;
    const char *file = st.file ? st.file : "screen.dump";
    if (number)
        snprintf (device, sizeof device, "/dev/vcsa%d", number);
    else
        strcpy (device, "/dev/vcsa");
    int in = open (device, O_RDONLY | O_CLOEXEC);
    if (in < 0)
        goto unreadable;
    ssize_t got = read (in, head, 4);
    if (got != 4) {
        errno = got < 0 ? errno : EIO;
        goto unreadable;
    }
    size_t rows = head[0], columns = head[1], size = rows * columns * 2, have = 0;
    FILE *out = fopen (file, append ? "ae" : "we");
    if (!out) {
        builtin_error ("cannot open dump file %s for output: %s", file, strerror (errno));
        _exit (255);
    }
    errno = EIO;
    if (!size)
        goto unreadable;
    cells = xmalloc (size + 1);
    while (have < size) {
        ssize_t n = read (in, cells + have, size - have);
        if (n <= 0) {
            errno = n ? errno : EIO;
            goto unreadable;
        }
        have += (size_t) n;
    }
    close (in);
    for (size_t r = 0; r < rows; r++) {
        const unsigned char *line = cells + r * columns * 2;
        size_t n = columns;
        while (n && line[2 * n - 2] == ' ')
            n--;
        for (size_t c = 0; c < n; c++)
            putc (line[2 * c], out);
        putc ('\n', out);
    }
    free (cells);
    if (fclose (out)) {
        builtin_error ("write error");
        _exit (EXECUTION_FAILURE);
    }
    return;
unreadable:
    builtin_error ("cannot read %s: %s", device, strerror (errno));
    _exit (255);
}

/* A request to the console on standard input; its first byte is WHAT. */
static int
st_request (int what, int value)
{
    char bytes[2] = { (char) what, (char) value };
    fflush (stdout);
    return ioctl (STDIN_FILENO, TIOCLINUX, bytes);
}

static void
st_klog (int type, int level)
{
    fflush (stdout);
    if (klogctl (type, NULL, level) < 0)
        builtin_error ("klogctl error: %s", strerror (errno));
}

/* Attributes that a console can take back one by one. */
static void
st_attribute (int option, const char *cap, const char *off)
{
    if (!ST_GIVEN (option))
        return;
    if (ST_VALUE (option))
        st_put (cap);
    else if (st.console)
        fputs (off, stdout);
    else
        st_put ("sgr0");
}

static void
st_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    memset (&st, 0, sizeof st);
    if (!st_words) {
        builtin_error ("bad usage");
        bos_try_help (st_prog);
        _exit (EXECUTION_FAILURE);
    }
    st_parse ();
    if (!st.term && !(st.term = bos_exported ("TERM"))) {
        builtin_error ("$TERM is not defined.");
        _exit (EXECUTION_FAILURE);
    }
    if (bt_compiled_lookup (st.term, "am", NULL, NULL, NULL, NULL) < 0) {
        builtin_error ("%s: unknown terminal type", st.term);
        _exit (EXECUTION_FAILURE);
    }
    st.console = !strncmp (st.term, "linux", 5);

    if (ST_GIVEN (ST_RESIZE))
        st_resize ();
    if (ST_GIVEN (ST_RESET))
        st_put ("rs1");
    if (ST_GIVEN (ST_INITIALIZE))
        st_put ("is2");
    if (ST_GIVEN (ST_CURSOR))
        st_put (ST_VALUE (ST_CURSOR) ? "cnorm" : "civis");
    if (ST_GIVEN (ST_LINEWRAP))
        fputs (ST_VALUE (ST_LINEWRAP) ? "\033[?7h" : "\033[?7l", stdout);
    if (ST_GIVEN (ST_REPEAT) && st_console ("--repeat"))
        fputs (ST_VALUE (ST_REPEAT) ? "\033[?8h" : "\033[?8l", stdout);
    if (ST_GIVEN (ST_APPCURSOR) && st_console ("--appcursorkeys"))
        fputs (ST_VALUE (ST_APPCURSOR) ? "\033[?1h" : "\033[?1l", stdout);
    if (ST_GIVEN (ST_DEFAULT)) {
        if (st.console)
            fputs ("\033[0m", stdout);
        else
            st_put ("sgr0");
    }
    if (ST_GIVEN (ST_FOREGROUND))
        printf ("\033[3%dm", ST_VALUE (ST_FOREGROUND));
    if (ST_GIVEN (ST_BACKGROUND))
        printf ("\033[4%dm", ST_VALUE (ST_BACKGROUND));
    if (ST_GIVEN (ST_ULCOLOR) && st_console ("--ulcolor"))
        printf ("\033[1;%d]", ST_VALUE (ST_ULCOLOR));
    if (ST_GIVEN (ST_HBCOLOR))
        printf ("\033[2;%d]", ST_VALUE (ST_HBCOLOR));
    if (ST_GIVEN (ST_INVERSE))
        fputs (ST_VALUE (ST_INVERSE) ? "\033[?5h" : "\033[?5l", stdout);
    st_attribute (ST_BOLD, "bold", "\033[22m");
    st_attribute (ST_HALF, "dim", "\033[22m");
    st_attribute (ST_BLINK, "blink", "\033[25m");
    st_attribute (ST_REVERSE, "rev", "\033[27m");
    if (ST_GIVEN (ST_UNDERLINE))
        st_put (ST_VALUE (ST_UNDERLINE) ? "smul" : "rmul");
    if (ST_GIVEN (ST_STORE) && st_console ("--store"))
        fputs ("\033[8]", stdout);
    if (ST_GIVEN (ST_CLEAR))
        st_put (ST_VALUE (ST_CLEAR) ? "clear" : "ed");
    if (ST_GIVEN (ST_TABS)) {
        if (!st.ntabs)
            st_show_tabs ();
        for (int i = 0; i < st.ntabs; i++)
            if (st.tabs[i] > 0)
                printf ("\033[%dG\033H", st.tabs[i]);
        if (st.ntabs)
            putchar ('\r');
    }
    if (ST_GIVEN (ST_CLRTABS) && st_console ("--clrtabs")) {
        if (!st.ntabs)
            fputs ("\033[3g", stdout);
        for (int i = 0; i < st.ntabs; i++)
            if (st.tabs[i] > 0)
                printf ("\033[%dG\033[g", st.tabs[i]);
        putchar ('\r');
    }
    if (ST_GIVEN (ST_REGTABS) && st_console ("--regtabs")) {
        fputs ("\033[3g\r", stdout);
        for (int i = ST_VALUE (ST_REGTABS) + 1; i <= 160; i += ST_VALUE (ST_REGTABS))
            printf ("\033[%dC\033H", ST_VALUE (ST_REGTABS));
        putchar ('\r');
    }
    if (ST_GIVEN (ST_BLANK) && st_console ("--blank")) {
        int value = ST_VALUE (ST_BLANK), n;
        if (value >= 0)
            printf ("\033[9;%d]", value);
        else if (value == ST_FORCE) {
            if (st_request (14, 0) < 0)
                builtin_error ("cannot force blank: %s", strerror (errno));
        } else if (value == ST_POKE) {
            if (st_request (4, 0) < 0)
                builtin_error ("cannot force unblank: %s", strerror (errno));
        } else if ((n = st_request (15, 0)) < 0)
            builtin_error ("cannot get blank status: %s", strerror (errno));
        else
            printf ("%d\n", n);
    }
    if (ST_GIVEN (ST_POWERSAVE) && st_request (10, ST_VALUE (ST_POWERSAVE)) < 0)
        builtin_error ("cannot (un)set powersave mode: %s", strerror (errno));
    if (ST_GIVEN (ST_POWERDOWN))
        printf ("\033[14;%d]", ST_VALUE (ST_POWERDOWN));
    if (ST_GIVEN (ST_DUMP) || ST_GIVEN (ST_APPEND)) {
        fflush (stdout);
        st_dump (st.screen, !ST_GIVEN (ST_DUMP));
    }
    if (ST_GIVEN (ST_MSG) && st_console ("--msg"))
        st_klog (ST_VALUE (ST_MSG) ? 7 : 6, 0);
    if (ST_GIVEN (ST_MSGLEVEL) && st_console ("--msglevel"))
        st_klog (ST_VALUE (ST_MSGLEVEL) ? 8 : 7, ST_VALUE (ST_MSGLEVEL));
    if (ST_GIVEN (ST_BLENGTH) && st_console ("--blength"))
        printf ("\033[11;%d]", ST_VALUE (ST_BLENGTH));
    if (ST_GIVEN (ST_BFREQ) && st_console ("--bfreq"))
        printf ("\033[10;%d]", ST_VALUE (ST_BFREQ));
}

int
setterm_builtin (WORD_LIST *list)
{
    st_prog = bos_shim_prog_name ("setterm");
    st_words = list;
    return bos_run_apart_output (list, st_main);
}

char *setterm_doc[] = {
    "Change the attributes of a terminal.",
    "",
    "Most options print a sequence on standard output. Options marked with",
    "a star work on the Linux console only. ON is on or off.",
    "",
    "Options:",
    "      --term NAME           use this terminal instead of $TERM",
    "      --reset               return to the state after power-on",
    "      --resize              ask the terminal for its size and set it",
    "      --initialize          print the sequence for the start",
    "      --default             return to the normal attributes",
    "      --store               * keep the present colors as the normal ones",
    "      --cursor ON           show the cursor",
    "      --repeat ON           * repeat keys that are held down",
    "      --appcursorkeys ON    * application mode of the cursor keys",
    "      --linewrap ON         go on in a new line at the end of a line",
    "      --inversescreen ON    exchange the colors of the whole screen",
    "      --foreground COLOR    color of text, or default",
    "      --background COLOR    color behind text, or default",
    "      --ulcolor [bright] COLOR  * color for underlined text",
    "      --hbcolor [bright] COLOR  color for dim text",
    "      --bold ON, --half-bright ON, --blink ON, --underline ON, --reverse ON",
    "      --clear[=all|rest]    clear the screen, or what follows the cursor",
    "      --tabs[=COLUMN...]    set tab stops, or show them",
    "      --clrtabs[=COLUMN...] * remove these tab stops, or all",
    "      --regtabs[=N]         * a tab stop every N columns (8)",
    "      --blank[=MINUTES|force|poke]  * when to blank the screen, blank it",
    "                            or unblank it now; without a value, show it",
    "      --powersave MODE      on, vsync, hsync, powerdown or off",
    "      --powerdown[=MINUTES] when to power the monitor down",
    "      --dump[=N]            write the text of console N to a file",
    "      --append N            add it to the end of the file",
    "      --file NAME           this file instead of screen.dump",
    "      --msg ON              * print kernel messages on the console",
    "      --msglevel N          * up to this level (0 to 8)",
    "      --blength[=MS]        * length of the bell",
    "      --bfreq[=HZ]          * pitch of the bell",
    "      --help                show this help",
    "      --version             show the version",
    "",
    "Colors: black red green yellow blue magenta cyan white; grey for",
    "--ulcolor and --hbcolor.",
    "",
    "Exit Status:",
    "0, also when the terminal lacks something; 1 for wrong use; 255 when a",
    "console cannot be read.",
    (char *) NULL
};

struct builtin setterm_struct = {
    "setterm", setterm_builtin, BUILTIN_ENABLED, setterm_doc,
    "setterm [--term NAME] OPTION [VALUE] ...", 0
};
