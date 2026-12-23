/* SPDX-License-Identifier: MIT */
/* agetty [OPTION]... LINE [SPEED,...] [TERM]: open a terminal, show the issue
   files, ask for a login name and start login with it.

   Written for bash-os from agetty(8), termios(3), utmp(5), os-release(5),
   issue files and the behaviour of util-linux 2.41. Left out: plymouth and
   the notes about Num Lock, Caps Lock and Scroll Lock on a console. */
#include <config.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <limits.h>
#include <locale.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "bos-utmp.h"
#include "exported-env.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "login-terminal.h"
#include "shim-prog-name.h"

#define AG_RELOAD "/run/agetty.reload"
#define AG_UTMP "/var/run/utmp"
#define AG_WTMP "/var/log/wtmp"
#define AG_SPEEDS 10
#define AG_NAME 42

static WORD_LIST *ag_words;
static const char *ag_prog;
static struct lt_terminal ag_term;

static struct {
    const char *line, *term, *login, *login_options, *user, *host, *issue, *init;
    const char *root, *dir, *erase_chars, *kill_chars;
    speed_t speeds[AG_SPEEDS + 1];
    int nspeeds, speed;                 /* how many, and which one is used */
    int eightbits, noreset, remote, noissue, flow, noclear, local, extract, skip, nonewline, pause;
    int hangup, keep, upper, wait_cr, nohostname, longhostname, show_issue, nice, has_nice;
    unsigned int timeout, delay;
} ag;

static const struct { unsigned int number; speed_t code; } ag_speeds[] = {
    { 50, B50 }, { 75, B75 }, { 110, B110 }, { 134, B134 }, { 150, B150 }, { 200, B200 }, { 300, B300 },
    { 600, B600 }, { 1200, B1200 }, { 1800, B1800 }, { 2400, B2400 }, { 4800, B4800 }, { 9600, B9600 },
#ifdef B19200
    { 19200, B19200 },
#endif
#ifdef B38400
    { 38400, B38400 },
#endif
#ifdef B57600
    { 57600, B57600 },
#endif
#ifdef B115200
    { 115200, B115200 },
#endif
#ifdef B230400
    { 230400, B230400 },
#endif
#ifdef B460800
    { 460800, B460800 },
#endif
#ifdef B500000
    { 500000, B500000 },
#endif
#ifdef B576000
    { 576000, B576000 },
#endif
#ifdef B921600
    { 921600, B921600 },
#endif
#ifdef B1000000
    { 1000000, B1000000 },
#endif
#ifdef B1152000
    { 1152000, B1152000 },
#endif
#ifdef B1500000
    { 1500000, B1500000 },
#endif
#ifdef B2000000
    { 2000000, B2000000 },
#endif
#ifdef B2500000
    { 2500000, B2500000 },
#endif
#ifdef B3000000
    { 3000000, B3000000 },
#endif
#ifdef B3500000
    { 3500000, B3500000 },
#endif
#ifdef B4000000
    { 4000000, B4000000 },
#endif
};
#define AG_NSPEEDS (sizeof ag_speeds / sizeof *ag_speeds)

/* ---- words to the log and to the terminal ---- */

/* Usually nobody sees standard error of this command: errors go to the log. */
static void __attribute__ ((format (printf, 2, 3)))
ag_log (int level, const char *format, ...)
{
    va_list args;
    char text[512];
    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    openlog ("agetty", LOG_PID, LOG_AUTHPRIV);
    syslog (level, "%s", text);
    closelog ();
}

/* An error that ends it. The wait keeps init from starting it all the time. */
#define ag_fail(...) do { ag_log (LOG_ERR, __VA_ARGS__); fflush (stdout); close (0); sleep (10); \
    _exit (EXECUTION_FAILURE); } while (0)

static void
ag_send (const char *text, size_t n)
{
    while (n) {
        ssize_t w = write (1, text, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return;
        text += w;
        n -= w;
    }
}

static void
ag_say (const char *text)
{
    ag_send (text, strlen (text));
}

/* ---- names of the system ---- */

static const char *
ag_line_name (void)
{
    const char *name = ag.line;
    if (!name)
        return "tty1";          /* --show-issue has none */
    if (!strcmp (name, "-")) {
        name = ttyname (0);
        if (!name)
            return "";
        name = savestring (name);
    }
    return !strncmp (name, "/dev/", 5) ? name + 5 : name;
}

/* The full name of this host as the resolver knows it, or NULL. */
static char *
ag_full_name (const char *host)
{
    struct addrinfo want = { .ai_flags = AI_CANONNAME }, *info = NULL;
    char *name = NULL;
    if (!getaddrinfo (host, NULL, &want, &info) && info && info->ai_canonname)
        name = savestring (info->ai_canonname);
    if (info)
        freeaddrinfo (info);
    return name;
}

/* VALUE of NAME in os-release(5), without its outer double quotes. */
static char *
ag_release (const char *name)
{
    FILE *f = fopen ("/etc/os-release", "re");
    char *line = NULL, *value = NULL;
    size_t size = 0, n = strlen (name);
    if (!f)
        f = fopen ("/usr/lib/os-release", "re");
    while (f && *name && !value && getline (&line, &size, f) > 0) {
        char *p = line + strspn (line, " \t");
        if (strncmp (p, name, n) || p[n] != '=')
            continue;
        p += n + 1;
        size_t len = strcspn (p, "\n");
        while (len && isspace ((unsigned char) p[len - 1]))
            len--;
        if (len > 1 && *p == '"' && p[len - 1] == '"') {
            p++;
            len -= 2;
        }
        p[len] = '\0';
        value = savestring (p);
    }
    free (line);
    if (f)
        fclose (f);
    return value;
}

/* The address of interface NAME, or of the first one in use. */
static void
ag_address (FILE *out, int family, const char *name)
{
    struct ifaddrs *all = NULL, *i;
    char text[INET6_ADDRSTRLEN];
    const void *address = NULL;
    struct addrinfo *info = NULL;
    if (getifaddrs (&all) < 0)
        all = NULL;
    for (i = all; i && !address; i = i->ifa_next) {
        const unsigned int up = IFF_UP | IFF_RUNNING;
        if (!i->ifa_addr || i->ifa_addr->sa_family != family)
            continue;
        if (name ? strcmp (name, i->ifa_name) : (i->ifa_flags & up) != up || i->ifa_flags & IFF_LOOPBACK)
            continue;
        if (family == AF_INET)
            address = &((struct sockaddr_in *) i->ifa_addr)->sin_addr;
        else if (name || !IN6_IS_ADDR_LINKLOCAL (&((struct sockaddr_in6 *) i->ifa_addr)->sin6_addr))
            address = &((struct sockaddr_in6 *) i->ifa_addr)->sin6_addr;
    }
    if (!address && !name) {
        struct addrinfo want = { .ai_family = family, .ai_flags = family == AF_INET6 ? AI_V4MAPPED : 0 };
        char host[256];
        if (!gethostname (host, sizeof host) && !getaddrinfo (host, NULL, &want, &info) && info)
            address = family == AF_INET ? (void *) &((struct sockaddr_in *) info->ai_addr)->sin_addr
                                        : (void *) &((struct sockaddr_in6 *) info->ai_addr)->sin6_addr;
    }
    if (address && inet_ntop (family, address, text, sizeof text))
        fputs (text, out);
    if (info)
        freeaddrinfo (info);
    if (all)
        freeifaddrs (all);
}

static int
ag_users (void)
{
    struct utmp u;
    int n = 0;
    FILE *f = fopen (AG_UTMP, "re");
    while (f && fread (&u, sizeof u, 1, f) == 1)
        n += u.ut_type == USER_PROCESS;
    if (f)
        fclose (f);
    return n;
}

static unsigned int
ag_speed_number (void)
{
    speed_t now = cfgetospeed (&ag_term.mode);
    for (size_t i = 0; i < AG_NSPEEDS; i++)
        if (ag_speeds[i].code == now)
            return ag_speeds[i].number;
    return 9600;
}

/* ---- issue files ---- */

/* The word in braces that may follow an escape, or NULL. */
static char *
ag_braces (FILE *in)
{
    size_t n = 0, size = 32;
    int c = getc (in);
    if (c != '{') {
        if (c != EOF)
            ungetc (c, in);
        return NULL;
    }
    char *word = xmalloc (size);
    while ((c = getc (in)) != EOF && c != '}') {
        if (n + 1 == size)
            word = xrealloc (word, size *= 2);
        word[n++] = c;
    }
    word[n] = '\0';
    if (c == '}')
        return word;
    free (word);
    return NULL;
}

static void
ag_colour (FILE *out, const char *name)
{
    static const struct { const char *name, *code; } codes[] = {
        { "black", "30" }, { "blink", "5" }, { "blue", "34" }, { "bold", "1" }, { "brown", "33" }, { "cyan", "36" },
        { "darkgray", "1;30" }, { "gray", "37" }, { "green", "32" }, { "halfbright", "2" }, { "lightblue", "1;34" },
        { "lightcyan", "1;36" }, { "lightgray", "37" }, { "lightgreen", "1;32" }, { "lightmagenta", "1;35" },
        { "lightred", "1;31" }, { "magenta", "35" }, { "red", "31" }, { "reset", "0" }, { "reverse", "7" },
        { "white", "1;37" }, { "yellow", "1;33" }, { "", "" },
    };
    for (size_t i = 0; i < sizeof codes / sizeof *codes; i++)
        if (!strcmp (codes[i].name, name))
            fprintf (out, "\033[%sm", codes[i].code);
}

static void
ag_escape (FILE *out, int c, FILE *in)
{
    struct utsname u;
    char text[300] = "", *word;
    time_t now;
    uname (&u);
    switch (c) {
    case 's': fputs (u.sysname, out); break;
    case 'n': fputs (u.nodename, out); break;
    case 'r': fputs (u.release, out); break;
    case 'v': fputs (u.version, out); break;
    case 'm': fputs (u.machine, out); break;
    case 'l': fputs (ag_line_name (), out); break;
    case 'b': fprintf (out, "%u", ag_speed_number ()); break;
    case 'o':
        if (getdomainname (text, sizeof text - 1) < 0 || !*text)
            strcpy (text, "unknown_domain");
        fputs (text, out);
        break;
    case 'O':
        word = ag_full_name (u.nodename);
        fputs (word && strchr (word, '.') ? strchr (word, '.') + 1 : "unknown_domain", out);
        free (word);
        break;
    case 'd':
    case 't':
        now = time (NULL);
        strftime (text, sizeof text, c == 'd' ? "%a %b %d  %Y" : "%H:%M:%S", localtime (&now));
        fputs (text, out);
        break;
    case 'u':
    case 'U': {
        int users = ag_users ();
        fprintf (out, "%d ", users);
        if (c == 'U')
            fputs (users == 1 ? "user" : "users", out);
        break;
    }
    case 'e':
        word = ag_braces (in);
        if (word)
            ag_colour (out, word);
        else
            putc ('\033', out);
        free (word);
        break;
    case 'S': {
        word = ag_braces (in);
        char *value = ag_release (word ? word : "PRETTY_NAME");
        /* The colour is stored without the characters around it. */
        if (value && word && !strcmp (word, "ANSI_COLOR"))
            fprintf (out, "\033[%sm", value);
        else if (value || !word)
            fputs (value ? value : u.sysname, out);
        free (value);
        free (word);
        break;
    }
    case '4':
    case '6':
        word = ag_braces (in);
        ag_address (out, c == '4' ? AF_INET : AF_INET6, word);
        free (word);
        break;
    case EOF:
        break;
    default:
        putc (c, out);
    }
}

/* Add FILE to OUT with its escapes filled in. 0 when there is none. */
static int
ag_issue_file (FILE *out, const char *file)
{
    struct stat st;
    int c;
    FILE *in = !stat (file, &st) && S_ISREG (st.st_mode) ? fopen (file, "re") : NULL;
    if (!in)
        return 0;
    while ((c = getc (in)) != EOF)
        if (c == '\\')
            ag_escape (out, getc (in), in);
        else
            putc (c, out);
    fclose (in);
    return 1;
}

static int
ag_is_issue (const struct dirent *e)
{
    size_t n = strlen (e->d_name);
    return *e->d_name != '.' && n > 6 && !strcmp (e->d_name + n - 6, ".issue");
}

static void
ag_issue_dir (FILE *out, const char *dir)
{
    struct dirent **list;
    int n = scandir (dir, &list, ag_is_issue, versionsort);
    for (int i = 0; i < n; i++) {
        char *file = xmalloc (strlen (dir) + strlen (list[i]->d_name) + 2);
        sprintf (file, "%s/%s", dir, list[i]->d_name);
        ag_issue_file (out, file);
        free (file);
        free (list[i]);
    }
    if (n >= 0)
        free (list);
}

/* All issue files as one text. */
static char *
ag_issue (size_t *size)
{
    char *text = NULL;
    FILE *out = open_memstream (&text, size);
    if (!out)
        return NULL;
    if (ag.noissue)
        ;
    else if (ag.issue) {
        char *list = savestring (ag.issue), *rest = list, *path;
        while ((path = strsep (&rest, ":"))) {
            struct stat st;
            if (!stat (path, &st) && S_ISDIR (st.st_mode))
                ag_issue_dir (out, path);
            else
                ag_issue_file (out, path);
        }
        free (list);
    } else {
        /* Its directory counts only together with the file in /etc. */
        if (ag_issue_file (out, "/etc/issue"))
            ag_issue_dir (out, "/etc/issue.d");
        ag_issue_file (out, "/run/issue");
        ag_issue_dir (out, "/run/issue.d");
        ag_issue_file (out, "/usr/lib/issue");
        ag_issue_dir (out, "/usr/lib/issue.d");
    }
    fclose (out);
    return text;
}

/* ---- the prompt ---- */

static int
ag_plain_prompt (void)
{
    FILE *f = fopen ("/etc/login.defs", "re");
    char *line = NULL, name[40], value[8];
    size_t size = 0;
    int plain = 0;
    while (f && getline (&line, &size, f) > 0)
        if (sscanf (line, "%39s %7s", name, value) == 2 && !strcmp (name, "LOGIN_PLAIN_PROMPT"))
            plain = !strcasecmp (value, "yes");
    free (line);
    if (f)
        fclose (f);
    return plain;
}

static void
ag_ask (void)
{
    if (!ag.nohostname) {
        struct utsname u;
        char *full = NULL;
        uname (&u);
        if (!ag.longhostname)
            u.nodename[strcspn (u.nodename, ".")] = '\0';
        else if (!strchr (u.nodename, '.'))
            full = ag_full_name (u.nodename);
        ag_say (full ? full : u.nodename);
        ag_say (" ");
        free (full);
    }
    ag_say ("login: ");
}

static void
ag_pause (void)
{
    struct pollfd p = { .fd = 0, .events = POLLIN };
    char c;
    while (poll (&p, 1, -1) < 0 && errno == EINTR)
        ;
    if (read (0, &c, 1) < 0)
        c = 0;
}

/* The issue files and the question. AGAIN after --reload. */
static void
ag_prompt (int again)
{
    size_t n = 0;
    if (!ag_term.is_console && !again) {
        /* The other end of a line may still talk. */
        sleep (1);
        tcflush (0, TCIFLUSH);
    }
    char *text = ag_issue (&n);
    if (ag_term.is_console && (!ag.noclear || again))
        ag_say ("\033[H\033[J");
    if (!ag.nonewline || again)
        ag_say ("\r\n");
    if (text)
        ag_send (text, n);
    free (text);
    if (ag.pause && !ag.skip && !again)
        ag_say ("[press ENTER to login]\n");
    if (ag.pause && !again)
        ag_pause ();
    if (ag.skip)
        return;
    ag_ask ();
    if (ag.user) {
        ag_say (ag.user);
        ag_say (" (automatic login)\n");
    }
}

/* Wait for a key. 1 when --reload asks for a new prompt before. */
static int
ag_wait (void)
{
    struct stat old = { 0 }, now;
    int made = open (AG_RELOAD, O_RDONLY | O_CREAT | O_CLOEXEC, 0600);
    int watch = made < 0 ? -1 : inotify_init1 (IN_NONBLOCK | IN_CLOEXEC), again = 0;
    if (made >= 0) {
        fstat (made, &old);
        close (made);
    }
    if (watch >= 0 && inotify_add_watch (watch, AG_RELOAD, IN_ATTRIB | IN_MODIFY) < 0) {
        close (watch);
        watch = -1;
    }
    for (;;) {
        struct pollfd p[2] = { { .fd = 0, .events = POLLIN }, { .fd = watch, .events = POLLIN } };
        /* Without inotify, look now and then. */
        int n = poll (p, 2, made >= 0 && watch < 0 ? 2000 : -1);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0 || p[0].revents)
            break;
        if (p[1].revents || (!n && !stat (AG_RELOAD, &now) && (now.st_mtim.tv_sec != old.st_mtim.tv_sec
                                                               || now.st_mtim.tv_nsec != old.st_mtim.tv_nsec))) {
            again = 1;
            break;
        }
    }
    if (watch >= 0)
        close (watch);
    return again;
}

static void
ag_use_speed (int which)
{
    ag.speed = which;
    if (!ag.nspeeds)
        return;
    cfsetispeed (&ag_term.mode, ag.speeds[which]);
    cfsetospeed (&ag_term.mode, ag.speeds[which]);
}

/* What the eighth bits of a name say about the line. */
enum { AG_ODD = 1, AG_EVEN = 2 };

static void
ag_rub_out (char *name, size_t *n)
{
    /* The later bytes of a character in UTF-8 go with it. */
    while (*n && ag_term.unicode && ((unsigned char) name[*n - 1] & 0xc0) == 0x80)
        --*n;
    if (*n) {
        --*n;
        ag_say ("\b \b");
    }
}

/* Read a login name. NULL after a break, for another speed. */
static char *
ag_name (int *parity)
{
    static char name[256];
    size_t n = 0;
    *parity = 0;
    for (;;) {
        unsigned char byte;
        if (!n)
            while (ag_wait ())
                ag_prompt (1);
        ssize_t got = read (0, &byte, 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            _exit (EXECUTION_SUCCESS);
        unsigned char c = byte;
        if (!ag.eightbits) {
            c &= 0x7f;
            if (c != byte)
                *parity |= __builtin_popcount (byte) & 1 ? AG_ODD : AG_EVEN;
        }
        if (!c)
            return NULL;
        if (c == '\r' || c == '\n') {
            if (c == '\r')
                ag_term.saw_cr = 1;
            if (n) {
                name[n] = '\0';
                return name;
            }
            ag_say ("\r\n");
            ag_ask ();
        } else if (c == CTRL ('d'))
            _exit (EXECUTION_SUCCESS);
        else if (c == CTRL ('c'))
            ;
        else if (c == '\b' || c == 0x7f || (ag.erase_chars && strchr (ag.erase_chars, c))) {
            ag_term.erase = c;
            ag_rub_out (name, &n);
        } else if (c == CTRL ('u') || (ag.kill_chars && strchr (ag.kill_chars, c))) {
            ag_term.kill = c;
            while (n)
                ag_rub_out (name, &n);
        } else if (n + 1 >= sizeof name)
            continue;                   /* too long anyway */
        else {
            ag_send ((char *) &byte, 1);
            name[n++] = c;
        }
    }
}

/* ---- the line ---- */

static void
ag_open (void)
{
    if (strcmp (ag.line, "-")) {
        char *path = xmalloc (strlen (ag.line) + 6);
        struct stat st;
        sprintf (path, "/dev/%s", ag.line);
        const struct group *tty = getgrnam ("tty");
        int fd = open (path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            ag_fail ("%s: cannot open as standard input: %s", path, strerror (errno));
        /* Before anything is changed: it might be any file. */
        if (fstat (fd, &st) < 0 || !S_ISCHR (st.st_mode))
            ag_fail ("%s: not a character device", path);
        if (!isatty (fd))
            ag_fail ("%s: %s", path, strerror (EPERM));
        if (fchown (fd, 0, tty ? tty->gr_gid : 0) < 0 || fchmod (fd, tty ? 0620 : 0600) < 0)
            if (errno != EROFS)
                ag_log (LOG_WARNING, "%s: cannot change owner or mode: %s", path, strerror (errno));
        if (tcgetsid (fd) != getsid (0)) {
            if (getpgrp () != getpid ())
                setsid ();
            if (ioctl (fd, TIOCSCTTY, 1) < 0)
                ag_log (LOG_WARNING, "%s: cannot get controlling tty: %s", path, strerror (errno));
        }
        if (ag.hangup) {
            if (ioctl (fd, TIOCNOTTY) < 0)
                ag_log (LOG_WARNING, "TIOCNOTTY ioctl failed");
            close (fd);
            close (0);
            close (1);
            close (2);
            if (vhangup ())
                ag_fail ("%s: vhangup() failed: %s", ag.line, strerror (errno));
            fd = open (path, O_RDWR | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
            if (fd < 0)
                ag_fail ("%s: cannot open as standard input: %s", path, strerror (errno));
            if (getpgrp () != getpid ())
                setsid ();
            ioctl (fd, TIOCSCTTY, 1);
        }
        fcntl (fd, F_SETFL, O_RDWR);
        dup2 (fd, 0);
        if (fd > 2)
            close (fd);
        free (path);
    } else if ((fcntl (0, F_GETFL) & O_ACCMODE) != O_RDWR)
        ag_fail ("%s: not open for read/write", ag.line);
    if (isatty (0)) {
        dup2 (0, 1);
        dup2 (0, 2);
    }
    tcsetpgrp (0, getpgrp ());
}

static void
ag_look (void)
{
    struct lt_terminal *t = &ag_term;
    if (lt_look (t) < 0) {
        int error = errno;
        builtin_error ("failed to get terminal attributes: %s: %s", strerror (error), strerror (error));
        _exit (EXECUTION_FAILURE);
    }
    ag.eightbits |= t->is_console;
}

static void
ag_prepare (void)
{
    struct termios *m = &ag_term.mode;
    speed_t before = cfgetospeed (m);
    if (ag.keep) {
        /* The present speed first, and once more after the others. */
        for (int i = ag.nspeeds; i > 0; i--)
            ag.speeds[i] = ag.speeds[i - 1];
        ag.speeds[0] = before;
        ag.nspeeds++;
    }
    if (!ag.noreset) {
        tcflag_t kept = m->c_cflag & (CLOCAL | CBAUD | CBAUDEX | CIBAUD);
        m->c_cflag = CS8 | HUPCL | CREAD | kept;
    }
    if (ag.local)
        m->c_cflag = ag.local > 0 ? m->c_cflag | CLOCAL : m->c_cflag & ~CLOCAL;
    if (ag.flow)
        m->c_cflag |= CRTSCTS;
    ag_use_speed (0);
    tcflush (0, TCIFLUSH);
    lt_quiet (&ag_term, TCSANOW);
}

/* The speed that a modem names in its message about a connection. */
static void
ag_modem_speed (void)
{
    char text[512];
    struct termios m;
    lt_quiet (&ag_term, TCSANOW);
    tcgetattr (0, &m);
    m.c_iflag |= ISTRIP;
    m.c_cc[VMIN] = 0;
    tcsetattr (0, TCSANOW, &m);
    sleep (1);
    ssize_t n = read (0, text, sizeof text - 1);
    if (n > 0) {
        text[n] = '\0';
        char *digits = text + strcspn (text, "0123456789");
        unsigned long number = strtoul (digits, NULL, 10);
        for (size_t i = 0; i < AG_NSPEEDS; i++)
            if (*digits && ag_speeds[i].number == number) {
                cfsetispeed (&ag_term.mode, ag_speeds[i].code);
                cfsetospeed (&ag_term.mode, ag_speeds[i].code);
            }
    }
    lt_quiet (&ag_term, TCSANOW);
}

/* The modes for login. */
static void
ag_finish_line (int parity, int upper)
{
    struct termios m;
    lt_usual (&ag_term, &m);
    if (parity == AG_ODD || parity == AG_EVEN) {
        m.c_cflag = (m.c_cflag & ~(CSIZE | PARODD)) | CS7 | PARENB | (parity == AG_ODD ? PARODD : 0);
        m.c_iflag |= INPCK | ISTRIP;
    }
    if (upper) {
        m.c_iflag |= IUCLC;
        m.c_oflag |= OLCUC;
#ifdef XCASE
        m.c_lflag |= XCASE;
#endif
    }
    tcsetattr (0, TCSANOW, &m);
    ag_say ("\r\n");
}

/* ---- login records ---- */

/* Tell utmp and wtmp that this process waits for a login. */
static void
ag_record (void)
{
    struct utmp mine, u;
    const char *line = ag_line_name (), *id = line;
    off_t place = -1, end = 0;
    memset (&mine, 0, sizeof mine);
    mine.ut_type = LOGIN_PROCESS;
    mine.ut_pid = getpid ();
    mine.ut_tv.tv_sec = time (NULL);
    strncpy (mine.ut_line, line, sizeof mine.ut_line);
    memcpy (mine.ut_user, "LOGIN", 5);
    if (ag.host)
        strncpy (mine.ut_host, ag.host, sizeof mine.ut_host);
    /* What inittab usually calls it: 1 for tty1, else the last letters. */
    if (!strncmp (id, "tty", 3) && isdigit ((unsigned char) id[3]))
        id += 3;
    if (strlen (id) > sizeof mine.ut_id)
        id += strlen (id) - sizeof mine.ut_id;
    memcpy (mine.ut_id, id, strnlen (id, sizeof mine.ut_id));

    int fd = open (AG_UTMP, O_RDWR | O_CLOEXEC);
    if (fd >= 0 && !flock (fd, LOCK_EX)) {
        struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
        fcntl (fd, F_SETLKW, &lock);
        while (pread (fd, &u, sizeof u, end) == sizeof u) {
            int known = u.ut_type >= INIT_PROCESS && u.ut_type <= DEAD_PROCESS;
            /* init(8) may have made one for this process already. */
            if (known && u.ut_pid == mine.ut_pid) {
                memcpy (mine.ut_id, u.ut_id, sizeof mine.ut_id);
                place = end;
                break;
            }
            if (known && place < 0 && !memcmp (u.ut_id, mine.ut_id, sizeof mine.ut_id))
                place = end;
            end += sizeof u;
        }
        if (pwrite (fd, &mine, sizeof mine, place < 0 ? end : place) != sizeof mine)
            ag_log (LOG_WARNING, "%s: %s", AG_UTMP, strerror (errno));
    }
    if (fd >= 0)
        close (fd);
    fd = open (AG_WTMP, O_WRONLY | O_APPEND | O_CLOEXEC);
    if (fd >= 0) {
        if (write (fd, &mine, sizeof mine) != sizeof mine)
            ag_log (LOG_WARNING, "%s: %s", AG_WTMP, strerror (errno));
        close (fd);
    }
}

/* ---- login ---- */

/* The words of --login-options, with the name for each \u. */
static int
ag_login_words (char **argv, int argc, int max, const char *name)
{
    char *list = savestring (ag.login_options), *word;
    while ((word = strsep (&list, " \t")) && argc < max) {
        if (!*word)
            continue;
        size_t size = 1;
        for (char *p = word; *p; p++)
            size += 1 + (p[0] == '\\' && p[1] == 'u' ? strlen (name) : 0);
        char *full = xmalloc (size), *to = full;
        for (char *p = word; *p; p++)
            if (p[0] == '\\' && p[1] == 'u') {
                to = stpcpy (to, name);
                p++;
            } else
                *to++ = *p;
        *to = '\0';
        argv[argc++] = full;
    }
    return argc;
}

static char **ag_env;

static void
ag_environment (void)
{
    size_t n = 0, to = 0;
    maybe_make_export_env ();
    while (export_env && export_env[n])
        n++;
    ag_env = xmalloc ((n + 2) * sizeof *ag_env);
    for (size_t i = 0; i < n; i++)
        if (strncmp (export_env[i], "TERM=", 5))
            ag_env[to++] = export_env[i];
    const char *term = ag.term && *ag.term ? ag.term : ag_term.is_console ? "linux" : "vt102";
    ag_env[to] = xmalloc (strlen (term) + 6);
    sprintf (ag_env[to++], "TERM=%s", term);
    ag_env[to] = NULL;
}

static void __attribute__ ((noreturn))
ag_start_login (const char *name)
{
    char *argv[40], *line = savestring (ag_line_name ());
    int argc = 0;
    argv[argc++] = (char *) ag.login;
    if (ag.login_options)
        argc = ag_login_words (argv, argc, 39, name ? name : "");
    else {
        if (ag.remote) {
            if (ag.host && *ag.host) {
                argv[argc++] = "-h";
                argv[argc++] = (char *) ag.host;
            } else if (ag.nohostname)
                argv[argc++] = "-H";
        }
        if (name) {
            if (ag.user)
                argv[argc++] = "-f";
            argv[argc++] = "--";
            argv[argc++] = (char *) name;
        }
    }
    argv[argc] = NULL;

    ag_environment ();
    if (ag.root) {
        if (chroot (ag.root) < 0)
            ag_fail ("%s: can't change root directory %s: %s", line, ag.root, strerror (errno));
        if (chdir ("/") < 0)
            ag_fail ("%s: can't change working directory %s: %s", line, "/", strerror (errno));
    }
    if (ag.dir && chdir (ag.dir) < 0)
        ag_fail ("%s: can't change working directory %s: %s", line, ag.dir, strerror (errno));
    errno = 0;
    if (ag.has_nice && nice (ag.nice) == -1 && errno)
        ag_log (LOG_WARNING, "%s: can't change process priority: %s", line, strerror (errno));

    static const int signals[] = { SIGINT, SIGQUIT, SIGHUP, SIGALRM, SIGTERM, SIGPIPE, SIGCHLD, SIGTSTP, SIGTTIN, SIGTTOU };
    sigset_t none;
    for (size_t i = 0; i < sizeof signals / sizeof *signals; i++)
        signal (signals[i], SIG_DFL);
    sigemptyset (&none);
    sigprocmask (SIG_SETMASK, &none, NULL);
    prctl (PR_SET_PDEATHSIG, 0, 0, 0, 0);
    execve (ag.login, argv, ag_env);
    ag_fail ("%s: can't exec %s: %s", line, ag.login, strerror (errno));
}

/* ---- options ---- */

static long
ag_number (const char *text, const char *what, long least, long most)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    int bad = !*text || *end;
    if (bad || errno || n < least || n > most) {
        if (bad)
            builtin_error ("invalid %s argument: '%s'", what, text);
        else
            builtin_error ("invalid %s argument: '%s': %s", what, text, strerror (ERANGE));
        _exit (EXECUTION_FAILURE);
    }
    return n;
}

static void
ag_read_speeds (const char *text)
{
    char *list = savestring (text), *rest = list, *word;
    while ((word = strsep (&rest, ","))) {
        size_t i;
        char *end;
        if (!*word)
            continue;
        unsigned long number = strtoul (word, &end, 10);
        for (i = 0; i < AG_NSPEEDS && ag_speeds[i].number != number; i++)
            ;
        if (i == AG_NSPEEDS || *end)
            ag_fail ("bad speed: %s", word);
        if (ag.nspeeds == AG_SPEEDS)
            ag_fail ("too many alternate speeds");
        ag.speeds[ag.nspeeds++] = ag_speeds[i].code;
    }
    free (list);
}

/* An --init-string with its octal numbers turned into characters. */
static const char *
ag_octal (const char *text)
{
    char *made = xmalloc (strlen (text) + 1), *to = made;
    while (*text) {
        int n = 0, value = 0;
        if (*text != '\\') {
            *to++ = *text++;
            continue;
        }
        if (*++text == '\\') {
            *to++ = *text++;
            continue;
        }
        for (; n < 3 && *text >= '0' && *text <= '7'; n++)
            value = value * 8 + *text++ - '0';
        if (value)
            *to++ = value;
    }
    *to = '\0';
    return made;
}

static void
ag_reload (void)
{
    int fd = open (AG_RELOAD, O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
    if (fd < 0 || futimens (fd, NULL) < 0 || close (fd) < 0) {
        builtin_error ("cannot touch file %s: %s", AG_RELOAD, strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
}

/* The user that systemd was told to log in, see systemd.exec(5). */
static void
ag_credential (void)
{
    const char *dir = bos_exported ("CREDENTIALS_DIRECTORY");
    if (!dir || ag.user)
        return;
    char *path = xmalloc (strlen (dir) + 20), *line = NULL;
    size_t size = 0;
    sprintf (path, "%s/agetty.autologin", dir);
    FILE *f = fopen (path, "re");
    if (f && getline (&line, &size, f) > 0) {
        line[strcspn (line, "\n")] = '\0';
        if (*line)
            ag.user = savestring (line);
    }
    free (line);
    free (path);
    if (f)
        fclose (f);
}

static int
ag_is_speeds (const char *text)
{
    return *text && !text[strspn (text, "0123456789,")];
}

static void
ag_operands (char **word, int n)
{
    if (!n) {
        ag_log (LOG_WARNING, "not enough arguments");
        builtin_error ("not enough arguments");
        _exit (EXECUTION_FAILURE);
    }
    if (ag_is_speeds (word[0])) {
        /* The other order: speeds first. */
        if (n < 2) {
            ag_log (LOG_WARNING, "not enough arguments");
            builtin_error ("not enough arguments");
            _exit (EXECUTION_FAILURE);
        }
        ag_read_speeds (word[0]);
        ag.line = word[1];
        word += 2;
        n -= 2;
    } else {
        ag.line = word[0];
        word++;
        n--;
        if (n && ag_is_speeds (word[0])) {
            ag_read_speeds (word[0]);
            word++;
            n--;
        }
    }
    if (n && *word[0])
        ag.term = word[0];
    if (!*ag.line) {
        ag_log (LOG_WARNING, "not enough arguments");
        builtin_error ("not enough arguments");
        _exit (EXECUTION_FAILURE);
    }
}

enum { AG_NOHINTS = BOS_OPT_FIRST, AG_NOHOSTNAME, AG_LONGHOSTNAME, AG_ERASE, AG_KILL, AG_CHDIR, AG_DELAY,
       AG_NICE, AG_RELOAD_OPT, AG_LIST, AG_SHOW, AG_HELP, AG_VERSION };

static void
ag_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "8bits", BOS_NO_ARG, '8' }, { "autologin", BOS_REQ_ARG, 'a' }, { "noreset", BOS_NO_ARG, 'c' },
        { "chdir", BOS_REQ_ARG, AG_CHDIR }, { "delay", BOS_REQ_ARG, AG_DELAY }, { "remote", BOS_NO_ARG, 'E' },
        { "issue-file", BOS_REQ_ARG, 'f' }, { "show-issue", BOS_NO_ARG, AG_SHOW }, { "flow-control", BOS_NO_ARG, 'h' },
        { "host", BOS_REQ_ARG, 'H' }, { "noissue", BOS_NO_ARG, 'i' }, { "init-string", BOS_REQ_ARG, 'I' },
        { "noclear", BOS_NO_ARG, 'J' }, { "login-program", BOS_REQ_ARG, 'l' }, { "local-line", BOS_OPT_ARG, 'L' },
        { "extract-baud", BOS_NO_ARG, 'm' }, { "list-speeds", BOS_NO_ARG, AG_LIST }, { "skip-login", BOS_NO_ARG, 'n' },
        { "nonewline", BOS_NO_ARG, 'N' }, { "login-options", BOS_REQ_ARG, 'o' }, { "login-pause", BOS_NO_ARG, 'p' },
        { "nice", BOS_REQ_ARG, AG_NICE }, { "chroot", BOS_REQ_ARG, 'r' }, { "hangup", BOS_NO_ARG, 'R' },
        { "keep-baud", BOS_NO_ARG, 's' }, { "timeout", BOS_REQ_ARG, 't' }, { "detect-case", BOS_NO_ARG, 'U' },
        { "wait-cr", BOS_NO_ARG, 'w' }, { "nohints", BOS_NO_ARG, AG_NOHINTS },
        { "nohostname", BOS_NO_ARG, AG_NOHOSTNAME }, { "long-hostname", BOS_NO_ARG, AG_LONGHOSTNAME },
        { "reload", BOS_NO_ARG, AG_RELOAD_OPT }, { "version", BOS_NO_ARG, AG_VERSION }, { "help", BOS_NO_ARG, AG_HELP },
        { "erase-chars", BOS_REQ_ARG, AG_ERASE }, { "kill-chars", BOS_REQ_ARG, AG_KILL }, { NULL, 0, 0 }
    };
    bos_getopt g;
    int option;
    (void) argc;
    (void) argv;
    setlocale (LC_TIME, "C");
    signal (SIGHUP, SIG_IGN);
    signal (SIGQUIT, SIG_IGN);
    signal (SIGINT, SIG_IGN);
    signal (SIGTTOU, SIG_IGN);
    ag.login = "/bin/login";
    bos_getopt_init (&g, ag_prog, "8a:cC:d:Ef:hH:iI:Jl:L::mnNo:pP:r:Rst:Uw", longs, ag_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case '8': ag.eightbits = 1; break;
        case 'a': ag.user = g.optarg; break;
        case 'c': ag.noreset = 1; break;
        case AG_CHDIR: case 'C': ag.dir = g.optarg; break;
        case AG_DELAY: case 'd': ag.delay = ag_number (g.optarg, "delay", 0, UINT_MAX); break;
        case 'E': ag.remote = 1; break;
        case 'f': ag.issue = g.optarg; break;
        case 'h': ag.flow = 1; break;
        case 'H': ag.host = g.optarg; break;
        case 'i': ag.noissue = 1; break;
        case 'I': ag.init = ag_octal (g.optarg); break;
        case 'J': ag.noclear = 1; break;
        case 'l': ag.login = g.optarg; break;
        case 'L': {
            const char *mode = g.optarg && *g.optarg == '=' ? g.optarg + 1 : g.optarg;
            if (!mode || !strcmp (mode, "always"))
                ag.local = 1;
            else if (!strcmp (mode, "never"))
                ag.local = -1;
            else if (!strcmp (mode, "auto"))
                ag.local = 0;
            else
                ag_fail ("invalid argument of --local-line");
            break;
        }
        case 'm': ag.extract = 1; break;
        case 'n': ag.skip = 1; break;
        case 'N': ag.nonewline = 1; break;
        case 'o': ag.login_options = g.optarg; break;
        case 'p': ag.pause = 1; break;
        case AG_NICE: case 'P':
            ag.nice = ag_number (g.optarg, "nice", INT_MIN, INT_MAX);
            ag.has_nice = 1;
            break;
        case 'r': ag.root = g.optarg; break;
        case 'R': ag.hangup = 1; break;
        case 's': ag.keep = 1; break;
        case 't': ag.timeout = ag_number (g.optarg, "timeout", 0, UINT_MAX); break;
        case 'U': ag.upper = 1; break;
        case 'w': ag.wait_cr = 1; break;
        case AG_NOHINTS: break;
        case AG_NOHOSTNAME: ag.nohostname = 1; break;
        case AG_LONGHOSTNAME: ag.longhostname = 1; break;
        case AG_ERASE: ag.erase_chars = g.optarg; break;
        case AG_KILL: ag.kill_chars = g.optarg; break;
        case AG_RELOAD_OPT:
            ag_reload ();
            return;
        case AG_LIST:
            for (size_t i = 0; i < AG_NSPEEDS; i++)
                printf ("%10u\n", ag_speeds[i].number);
            return;
        case AG_SHOW: ag.show_issue = 1; break;
        case AG_VERSION:
            puts ("agetty from util-linux 2.41 (bash-os)");
            return;
        case AG_HELP:
            if (!bos_gnu_help ("agetty"))
                builtin_help ();
            return;
        default:
            _exit (EXECUTION_FAILURE);
        }
    fflush (stdout);
    if (ag.show_issue) {
        size_t n = 0;
        ag_look ();
        char *text = ag_issue (&n);
        if (text)
            ag_send (text, n);
        return;
    }
    ag_operands (g.operands, g.noperands);
    ag_credential ();

    if (ag.delay)
        sleep (ag.delay);
    ag_open ();
    ag_look ();
    ag_record ();
    signal (SIGHUP, SIG_DFL);
    ag_prepare ();
    if (ag.init)
        ag_say (ag.init);
    if (ag.timeout) {
        signal (SIGALRM, SIG_DFL);
        alarm (ag.timeout);
    }
    if (ag.extract)
        ag_modem_speed ();
    if (ag.wait_cr) {
        char c = 0;
        while (read (0, &c, 1) == 1 && (c & 0x7f) != '\r' && (c & 0x7f) != '\n')
            ;
    }
    if (ag_plain_prompt ())
        ag.nohostname = 1;

    char *name = (char *) ag.user;
    int parity = 0, upper = 0;
    ag_prompt (0);
    if (ag.user || ag.skip)
        ag_term.saw_cr = 1;
    else {
        while (!(name = ag_name (&parity))) {
            if (!ag.nspeeds) {
                /* Nothing to choose from: the usual one. */
                ag.speeds[0] = B9600;
                ag.nspeeds = 1;
            }
            ag_use_speed ((ag.speed + 1) % ag.nspeeds);
            lt_quiet (&ag_term, TCSANOW);
            ag_prompt (0);
        }
        if (ag.upper) {
            for (char *p = name; *p; p++)
                if (islower ((unsigned char) *p)) {
                    upper = 0;
                    break;
                } else if (isupper ((unsigned char) *p))
                    upper = 1;
            for (char *p = name; upper && *p; p++)
                *p = tolower ((unsigned char) *p);
        }
    }
    alarm (0);
    ag_finish_line (parity, upper);
    /* A name that login might take for an option, or that no record can hold. */
    if (name && (*name == '-' || strlen (name) > AG_NAME))
        ag_fail ("checkname failed: %s", strerror (EPERM));
    ag_start_login (name);
}

int
agetty_builtin (WORD_LIST *list)
{
    ag_prog = bos_shim_prog_name ("agetty");
    ag_words = list;
    return bos_run_apart_output (list, ag_main);
}

char *agetty_doc[] = {
    "Open a terminal, show the issue files, ask for a login name and start login.",
    "",
    "LINE is a name in /dev, or \"-\" for standard input. SPEEDS are tried in",
    "turn after a break. TERM is the value of that variable for login.",
    "",
    "Options:",
    "  -8, --8bits               all eight bits of a character count",
    "  -a, --autologin USER      log in USER without a question",
    "  -c, --noreset             leave the control modes as they are",
    "  -E, --remote              pass the name of --host on to login",
    "  -f, --issue-file LIST     show these files and directories",
    "      --show-issue          show the issue files and end",
    "  -h, --flow-control        use hardware flow control",
    "  -H, --host NAME           note NAME as the host of the login",
    "  -i, --noissue             show no issue file",
    "  -I, --init-string TEXT    send TEXT first, with octal numbers as \\015",
    "  -J, --noclear             do not clear the screen",
    "  -l, --login-program FILE  start FILE instead of /bin/login",
    "  -L, --local-line[=MODE]   no carrier signal: always, never or auto",
    "  -m, --extract-baud        take the speed from the message of a modem",
    "  -n, --skip-login          do not ask for a name",
    "  -N, --nonewline           no empty line before the issue files",
    "  -o, --login-options LIST  arguments for login, \\u for the name",
    "  -p, --login-pause         wait for a key first",
    "  -r, --chroot DIR          change the root directory",
    "  -R, --hangup              hang up the terminal first",
    "  -s, --keep-baud           start with the present speed",
    "  -t, --timeout SECONDS     end when no name comes in that time",
    "  -U, --detect-case         a name in capitals means a terminal with only those",
    "  -w, --wait-cr             wait for Enter before the issue files",
    "      --nohints             accepted, there are no hints",
    "      --nohostname          ask without the name of the host",
    "      --long-hostname       ask with its full name",
    "      --erase-chars TEXT    more characters that take back one",
    "      --kill-chars TEXT     more characters that take back all",
    "      --chdir DIR           change to DIR for login",
    "      --delay SECONDS       wait before the terminal is opened",
    "      --nice NUMBER         run login with this priority",
    "      --reload              let all waiting agetty show the issue files anew",
    "      --list-speeds         list the known speeds",
    "      --help                show this help",
    "      --version             show the version",
    "",
    "Exit Status:",
    "That of login; 1 after an error, which is written to the system log.",
    (char *) NULL
};

struct builtin agetty_struct = {
    "agetty", agetty_builtin, BUILTIN_ENABLED, agetty_doc,
    "agetty [option ...] line [speed,...] [term]", 0
};
