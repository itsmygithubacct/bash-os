/* SPDX-License-Identifier: MIT */
/* sulogin [-e] [-p] [-t SECONDS] [TTY]: ask for root's password and start a
   shell for repairs.

   Written for bash-os from sulogin(8), termios(3), passwd(5), shadow(5) and
   the behaviour of util-linux 2.41. It reads /etc/passwd and /etc/shadow
   itself, as a system in trouble may have nothing else. Left out: a prompt
   on every console of the kernel at the same time, SELinux and plymouth. */
#include <config.h>

#include <crypt.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <termios.h>
#include <unistd.h>
#include <linux/kd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "exported-env.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "_bashauth_pwverify.h"

static WORD_LIST *sl_words;
static const char *sl_prog;

static struct {
    char *hash, *home, *shell;
} sl_root;
static int sl_locked;

static struct {
    struct termios mode;
    int is_tty, is_console, unicode, saw_cr;
    cc_t erase;
} sl_term;

static void
sl_wipe (void *data, size_t n)
{
    volatile unsigned char *p = data;
    while (n--)
        *p++ = 0;
}

/* Root's line of FILE, cut at the colons into COUNT fields. 0 when the file
   cannot be read, -1 when it has no such line. */
static int
sl_line (const char *file, char **field, int count)
{
    FILE *f = fopen (file, "re");
    char *line = NULL;
    size_t size = 0;
    int found = -1;
    if (!f)
        return 0;
    while (found < 0 && getline (&line, &size, f) > 0)
        if (!strncmp (line, "root:", 5)) {
            char *rest = line;
            line[strcspn (line, "\n")] = '\0';
            for (int i = 0; i < count; i++) {
                char *part = strsep (&rest, ":");
                field[i] = savestring (part ? part : "");
            }
            found = 1;
        }
    if (line)
        sl_wipe (line, size);
    free (line);
    fclose (f);
    return found;
}

static void
sl_find_root (int force)
{
    char *pw[7], *sp[2];
    int got = sl_line ("/etc/passwd", pw, 7);
    sl_root.hash = sl_root.home = sl_root.shell = "";
    if (got <= 0) {
        if (!force) {
            builtin_error ("cannot open password database");
            /* Time to read it, before a service starts this anew. */
            sleep (2);
            _exit (EXECUTION_FAILURE);
        }
        if (!got)
            builtin_error ("cannot open /etc/passwd: %s", strerror (errno));
        else
            builtin_error ("/etc/passwd: no entry for root");
        sl_root.home = "/";
        return;
    }
    sl_root.hash = pw[1];
    sl_root.home = pw[5];
    sl_root.shell = pw[6];
    if (!strcmp (pw[1], "x") && sl_line ("/etc/shadow", sp, 2) > 0)
        sl_root.hash = sp[1];
}

static int
sl_right (const char *password)
{
    if (!strncmp (sl_root.hash, "$argon2", 7))
        return !bashos_verify_phc_secret ((const unsigned char *) password, strlen (password), sl_root.hash);
    const char *got = crypt (password, sl_root.hash);
    size_t n = strlen (sl_root.hash);
    unsigned char differ = 0;
    /* A failed crypt() gives "*0" or "*1". */
    if (!got || *got == '*' || strlen (got) != n)
        return 0;
    for (size_t i = 0; i < n; i++)
        differ |= got[i] ^ sl_root.hash[i];
    return !differ;
}

/* Make TTY (or standard input) the terminal of this process. */
static void
sl_open (const char *tty)
{
    if (tty && *tty) {
        char *path = xmalloc (strlen (tty) + 6);
        sprintf (path, "%s%s", *tty == '/' ? "" : "/dev/", tty);
        int fd = open (path, O_RDWR | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
        if (fd >= 0) {
            fcntl (fd, F_SETFL, O_RDWR);
            dup2 (fd, 0);
            if (fd > 0)
                close (fd);
        }
        free (path);
    }
    if (tcgetattr (0, &sl_term.mode) < 0) {
        /* Nobody to ask. */
        int error = errno == ENOTTY && !(tty && *tty) ? EINVAL : errno;
        builtin_error ("tcgetattr failed: %s", strerror (error));
        if (error == EBADF || (tty && *tty))
            builtin_error ("cannot read %s: %s", tty && *tty ? tty : "/dev/tty", strerror (EBADF));
        if (tty && *tty)
            puts ("");
        fflush (stdout);
        _exit (EXECUTION_SUCCESS);
    }
    sl_term.is_tty = 1;
    dup2 (0, 1);
    dup2 (0, 2);

    pid_t owner = tcgetsid (0);
    if (owner != getsid (0)) {
        if (getpgrp () != getpid ())
            setsid ();
        ioctl (0, TIOCSCTTY, 1);
    }
    if (tcgetpgrp (0) != getpgrp ())
        tcsetpgrp (0, getpgrp ());

    int mode;
    if (!ioctl (0, KDGKBMODE, &mode)) {
        sl_term.is_console = 1;
        sl_term.unicode = mode == K_UNICODE;
    }
    struct winsize size;
    if (!ioctl (0, TIOCGWINSZ, &size) && !sl_term.is_console && (!size.ws_row || !size.ws_col)) {
        if (!size.ws_row)
            size.ws_row = 24;
        if (!size.ws_col)
            size.ws_col = 80;
        ioctl (0, TIOCSWINSZ, &size);
    }
    tcflush (0, TCIFLUSH);
}

/* The terminal while a password is typed: every key comes at once, unseen. */
static void
sl_quiet (void)
{
    struct termios t = sl_term.mode;
    if (!sl_term.is_tty)
        return;
    t.c_iflag = 0;
    t.c_lflag = 0;
    t.c_oflag = OPOST | ONLCR;
    t.c_cflag |= CREAD | HUPCL;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    tcsetattr (0, TCSAFLUSH, &t);
}

/* The terminal as the shell should find it. */
static void
sl_usual (void)
{
    struct termios t = sl_term.mode;
    if (!sl_term.is_tty)
        return;
    t.c_iflag = IXON;
    t.c_oflag = OPOST | ONLCR;
    t.c_cflag |= CREAD | HUPCL;
    t.c_lflag = ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHOKE;
    if (sl_term.is_console) {
        t.c_iflag |= ICRNL | (sl_term.unicode ? IUTF8 : 0);
        t.c_lflag |= IEXTEN | ECHOCTL;
    } else
        t.c_iflag |= IXOFF | (sl_term.saw_cr ? ICRNL : 0);
    t.c_cc[VINTR] = CTRL ('c');
    t.c_cc[VQUIT] = CTRL ('\\');
    t.c_cc[VERASE] = sl_term.erase;
    t.c_cc[VKILL] = CTRL ('u');
    t.c_cc[VEOF] = CTRL ('d');
    t.c_cc[VSTART] = CTRL ('q');
    t.c_cc[VSTOP] = CTRL ('s');
    t.c_cc[VSUSP] = CTRL ('z');
    t.c_cc[VEOL] = _POSIX_VDISABLE;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    tcsetattr (0, TCSANOW, &t);
}

static void
sl_say (const char *text)
{
    size_t n = strlen (text);
    while (n) {
        ssize_t w = write (sl_term.is_tty ? 0 : 1, text, n);
        if (w <= 0)
            return;
        text += w;
        n -= w;
    }
}

static void
sl_alarm (int sig)
{
    (void) sig;
}

/* One typed line in BUF, or 0 at its end, on Control-D and after SECONDS. */
static int
sl_read (char *buf, size_t size, unsigned int seconds)
{
    size_t n = 0;
    int good = 0;
    struct sigaction act = { .sa_handler = sl_alarm };
    sigaction (SIGALRM, &act, NULL);
    sl_quiet ();
    alarm (seconds);
    for (;;) {
        unsigned char c;
        ssize_t got = read (0, &c, 1);
        if (got != 1) {
            if (got < 0 && errno != EINTR && errno != EIO && errno != ENOENT)
                builtin_error ("cannot read %s: %s", "terminal", strerror (errno));
            break;
        }
        if (c == '\r' || c == '\n') {
            if (c == '\r')
                sl_term.saw_cr = 1;
            good = 1;
            break;
        }
        if (c == CTRL ('d'))
            break;
        if (c == '\b' || c == 0x7f) {
            sl_term.erase = c;
            if (n)
                n--;
        } else if (c == CTRL ('u'))
            n = 0;
        else if (c && n < size - 1)
            buf[n++] = c;
    }
    alarm (0);
    buf[n] = '\0';
    sl_usual ();
    sl_say ("\r\n");
    return good;
}

/* The environment of the shell. setenv() is bash's own here and would work on
   shell variables. */
static char **sl_env;

static void
sl_set (const char *name, const char *value, int always)
{
    size_t n = strlen (name), i;
    for (i = 0; sl_env && sl_env[i]; i++)
        if (!strncmp (sl_env[i], name, n) && sl_env[i][n] == '=')
            break;
    if (sl_env && sl_env[i] && !always)
        return;
    if (!sl_env || !sl_env[i]) {
        sl_env = xrealloc (sl_env, (i + 2) * sizeof *sl_env);
        sl_env[i + 1] = NULL;
    }
    sl_env[i] = xmalloc (n + strlen (value) + 2);
    sprintf (sl_env[i], "%s=%s", name, value);
}

static void
sl_start (const char *shell, int login)
{
    const char *base = strrchr (shell, '/');
    char *name = xmalloc (strlen (shell) + 2);
    char *argv[] = { name, NULL };
    sprintf (name, "%s%s", login ? "-" : "", base ? base + 1 : shell);
    sl_set ("SHELL", shell, 1);
    execve (shell, argv, sl_env);
    builtin_error ("failed to execute %s: %s", shell, strerror (errno));
    free (name);
}

static void __attribute__ ((noreturn))
sl_shell (int login)
{
    const char *home = sl_root.home, *shell = bos_exported ("SUSHELL");
    if (!shell || !*shell)
        shell = bos_exported ("sushell");
    if (!shell || !*shell)
        shell = *sl_root.shell ? sl_root.shell : "/bin/sh";
    shell = savestring (shell);
    if (chdir (home) < 0) {
        builtin_error ("%s: change directory failed: %s", home, strerror (errno));
        sl_say ("Logging in with home = \"/\".\n");
        if (chdir ("/") < 0)
            builtin_error ("change directory to system root failed: %s", strerror (errno));
    }
    char *dir = getcwd (NULL, 0);
    size_t count = 0;
    maybe_make_export_env ();
    while (export_env && export_env[count])
        count++;
    sl_env = xmalloc ((count + 1) * sizeof *sl_env);
    memcpy (sl_env, export_env, count * sizeof *sl_env);
    sl_env[count] = NULL;
    struct { const char *name, *value; int always; } set[] = {
        { "HOME", dir ? dir : "/", 1 }, { "LOGNAME", "root", 1 }, { "USER", "root", 1 }, { "SHLVL", "0", !login },
        { "TERM", sl_term.is_console ? "linux" : "vt102", 0 },
    };
    for (size_t i = 0; i < sizeof set / sizeof *set; i++)
        sl_set (set[i].name, set[i].value, set[i].always);

    static const int signals[] = { SIGINT, SIGTSTP, SIGQUIT, SIGHUP, SIGALRM, SIGTERM, SIGPIPE, SIGCHLD, SIGTTIN, SIGTTOU };
    sigset_t none;
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++)
        signal (signals[i], SIG_DFL);
    sigemptyset (&none);
    sigprocmask (SIG_SETMASK, &none, NULL);
    prctl (PR_SET_PDEATHSIG, 0, 0, 0, 0);
    sl_start (shell, login);
    sl_start ("/bin/sh", login);
    _exit (EXECUTION_FAILURE);
}

static unsigned int
sl_seconds (const char *text)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    int bad = !*text || *end;
    if (bad || errno || n < 0 || n > UINT_MAX) {
        if (bad)
            builtin_error ("invalid timeout argument: '%s'", text);
        else
            builtin_error ("invalid timeout argument: '%s': %s", text, strerror (ERANGE));
        _exit (EXECUTION_FAILURE);
    }
    return n;
}

static void
sl_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "login-shell", BOS_NO_ARG, 'p' }, { "timeout", BOS_REQ_ARG, 't' }, { "force", BOS_NO_ARG, 'e' },
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int option, login = 0, force = 0;
    unsigned int seconds = 0;
    char typed[128];
    (void) argc;
    (void) argv;
    signal (SIGINT, SIG_IGN);
    signal (SIGQUIT, SIG_IGN);
    signal (SIGTSTP, SIG_IGN);
    signal (SIGHUP, SIG_IGN);
    signal (SIGTTOU, SIG_IGN);
    sl_term.erase = 0x7f;

    bos_getopt_init (&g, sl_prog, "ehpt:V", longs, sl_words);
    g.no_hint = 1;
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'p': login = 1; break;
        case 'e': force = 1; break;
        case 't': seconds = sl_seconds (g.optarg); break;
        case 'h':
            if (!bos_gnu_help ("sulogin"))
                builtin_help ();
            return;
        case 'V':
            puts ("sulogin from util-linux 2.41 (bash-os)");
            return;
        default:
            /* Said, and no reason to leave a broken system without a shell. */
            break;
        }
    fflush (stdout);
    if (geteuid ()) {
        builtin_error ("only superuser can run this program");
        _exit (EXECUTION_FAILURE);
    }
    sl_find_root (force);
    sl_locked = !force && (*sl_root.hash == '!' || *sl_root.hash == '*');
    sl_open (g.noperands ? g.operands[0] : bos_exported ("CONSOLE"));

    if (sl_locked) {
        sl_say ("\nCannot open access to console, the root account is locked.\n"
                "See sulogin(8) man page for more details.\n\nPress Enter to continue.\n");
        sl_read (typed, sizeof typed, seconds);
        _exit (EXECUTION_FAILURE);
    }
    int ask = *sl_root.hash && *sl_root.hash != '!' && *sl_root.hash != '*';
    for (;;) {
        sl_say (ask ? "Enter root password for system maintenance\n" : "Press Enter for system maintenance\n");
        sl_say ("(or press Control-D to continue): ");
        int good = sl_read (typed, sizeof typed, seconds);
        if (!good)
            _exit (EXECUTION_SUCCESS);
        int right = !ask || sl_right (typed);
        sl_wipe (typed, sizeof typed);
        if (right)
            sl_shell (login);
        sl_say ("Login incorrect\n\n");
    }
}

int
sulogin_builtin (WORD_LIST *list)
{
    sl_prog = bos_shim_prog_name ("sulogin");
    sl_words = list;
    return bos_run_apart_output (list, sl_main);
}

char *sulogin_doc[] = {
    "Ask for root's password on a terminal and start a shell for repairs.",
    "",
    "TTY is the terminal to use, or else that in CONSOLE, or standard input.",
    "Control-D goes on without a shell. The shell is that in SUSHELL, or else",
    "root's own, or else /bin/sh.",
    "",
    "Options:",
    "  -p, --login-shell      start the shell as a login shell",
    "  -t, --timeout SECONDS  wait only that long for the password",
    "  -e, --force            go on when root's entry is locked or missing",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "That of the shell; 0 without one, or 1 after an error.",
    (char *) NULL
};

struct builtin sulogin_struct = {
    "sulogin", sulogin_builtin, BUILTIN_ENABLED, sulogin_doc,
    "sulogin [-e] [-p] [-t seconds] [tty device]", 0
};
