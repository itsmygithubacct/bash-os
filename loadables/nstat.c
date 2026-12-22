/* SPDX-License-Identifier: MIT */
/* nstat: what the counters of the network protocols gained since the last
   time, as the nstat of iproute2 shows it. Written from the manual page, the
   files in /proc/net and observed behaviour.

   With -d one process stays and takes samples; nstat then asks it over an
   abstract socket with the name nstat and the number of the user, and gets
   the text of the history file with rates.

   Unlike Debian's: JSON has numbers above 32 bits in full, a counter that
   goes back gives no rate of 2^64, and a line with fewer numbers than names
   gives them to the first names.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>

#include "loadables.h"

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "run-apart.h"

struct ns_counter {
    char *name;
    unsigned long long value;
    double rate;
    int overflow;                       /* less than before */
};

struct ns_table {
    char source[256];                   /* the text after # */
    int mixed;                          /* more than one source */
    struct ns_counter *rows;
    size_t n, room;
};

static int ns_json, ns_pretty, ns_zeros;

static void ns_end (int) __attribute__ ((noreturn));
static void
ns_end (int status)
{
    if (fflush (stdout) && !status)
        status = 1;
    _exit (status);
}

static void ns_fail (const char *) __attribute__ ((noreturn));
static void
ns_fail (const char *what)
{
    fprintf (stderr, "nstat: %s: %s\n", what, strerror (errno));
    ns_end (255);
}

/* ---- reading ---- */

/* A line that cannot be read. The number is the one Debian's nstat shows. */
static void ns_damaged (int) __attribute__ ((noreturn));
static void
ns_damaged (int place)
{
    fprintf (stderr, "nstat.c:%d: error parsing history file\n", place);
    ns_end (254);
}

static void
ns_add (struct ns_table *t, const char *prefix, const char *name, unsigned long long value, double rate)
{
    if (t->n == t->room) {
        t->room = t->room ? 2 * t->room : 512;
        t->rows = xrealloc (t->rows, t->room * sizeof *t->rows);
    }
    struct ns_counter *c = &t->rows[t->n++];
    c->name = xmalloc (strlen (prefix) + strlen (name) + 1);
    strcpy (stpcpy (c->name, prefix), name);
    c->value = value;
    c->rate = rate;
    c->overflow = 0;
}

/* Lines "NAME NUMBER [RATE]", and the source after a #. */
static void
ns_read_rows (struct ns_table *t, FILE *f)
{
    char *line = NULL, *end;
    size_t room = 0;
    while (getline (&line, &room, f) > 0) {
        line[strcspn (line, "\n")] = '\0';
        if (*line == '#') {
            if (!*t->source)
                snprintf (t->source, sizeof t->source, "%s", line + 1);
            else if (strcmp (t->source, line + 1))
                t->mixed = 1;
            continue;
        }
        char *name = line + strspn (line, " \t"), *after = name + strcspn (name, " \t");
        if (!*after)
            ns_damaged (129);
        *after++ = '\0';
        unsigned long long value = strtoull (after, &end, 10);
        if (end == after)
            ns_damaged (129);
        ns_add (t, "", name, value, strtod (end, NULL));
    }
    free (line);
}

/* Settings and states between the counters. */
static int
ns_no_counter (const char *prefix, const char *name)
{
    static const char *const ip[] = { "Forwarding", "DefaultTTL", NULL };
    static const char *const tcp[] = { "RtoAlgorithm", "RtoMin", "RtoMax", "MaxConn", "CurrEstab", NULL };
    const char *const *names = !strcmp (prefix, "Ip") ? ip : !strcmp (prefix, "Tcp") ? tcp : NULL;
    while (names && *names)
        if (!strcmp (*names++, name))
            return 1;
    return 0;
}

/* Pairs of lines: "PREFIX: NAME..." and "PREFIX: NUMBER...". */
static void
ns_read_pairs (struct ns_table *t, FILE *f)
{
    static const char blank[] = " \t\n";
    char *names = NULL, *numbers = NULL, *end;
    size_t names_room = 0, numbers_room = 0;
    while (getline (&names, &names_room, f) > 0) {
        char *colon = strchr (names, ':'), *rest = NULL;
        if (!colon)
            ns_damaged (182);
        if (getline (&numbers, &numbers_room, f) <= 0)
            ns_damaged (228);
        *colon = '\0';
        char *p = strchr (numbers, ':');
        if (!p || !p[1 + strspn (p + 1, blank)])
            ns_damaged (238);
        p++;
        for (char *name = strtok_r (colon + 1, blank, &rest); name; name = strtok_r (NULL, blank, &rest)) {
            unsigned long long value = 0;
            if (*(p += strspn (p, blank))) {
                value = strtoull (p, &end, 10);
                if (end == p)
                    ns_damaged (244);
                p = end + strcspn (end, blank);
            }
            if (!ns_no_counter (names, name))
                ns_add (t, names, name, value, 0);
        }
    }
    free (names);
    free (numbers);
}

static const char *
ns_setting (const char *name)
{
    SHELL_VAR *v = find_variable (name);
    return v && exported_p (v) && !array_p (v) && !assoc_p (v) ? value_cell (v) : NULL;
}

static void
ns_read_kernel (struct ns_table *t)
{
    static const struct { const char *variable, *path; int pairs; } files[] = {
        { "PROC_NET_SCTP_SNMP", "sctp/snmp", 0 }, { "PROC_NET_SNMP", "snmp", 1 },
        { "PROC_NET_SNMP6", "snmp6", 0 }, { "PROC_NET_NETSTAT", "netstat", 1 },
    };
    const char *root = ns_setting ("PROC_ROOT");
    if (!root || !*root)
        root = "/proc";
    for (size_t i = 0; i < sizeof files / sizeof *files; i++) {
        const char *own = ns_setting (files[i].variable);
        char *path = xmalloc (strlen (root) + 32);
        sprintf (path, "%s/net/%s", root, files[i].path);
        FILE *f = fopen (own && *own ? own : path, "re");
        free (path);
        if (!f)
            continue;
        (files[i].pairs ? ns_read_pairs : ns_read_rows) (t, f);
        fclose (f);
    }
    if (!*t->source)
        strcpy (t->source, "kernel");
}

/* ---- writing ---- */

static void
ns_json_text (const char *text)
{
    putchar ('"');
    for (; *text; text++) {
        unsigned char c = (unsigned char) *text;
        if (c < 0x20)
            printf ("\\u%04x", c);
        else {
            if (c == '"' || c == '\\')
                putchar ('\\');
            putchar (c);
        }
    }
    putchar ('"');
}

static int
ns_wanted (const char *name, char **patterns, int n)
{
    for (int i = 0; i < n; i++)
        if (!fnmatch (patterns[i], name, FNM_CASEFOLD))
            return 1;
    return !n;
}

static void
ns_write (FILE *f, const struct ns_table *t, char **patterns, int n)
{
    int json = ns_json && f == stdout, some = 0;
    if (json) {
        printf (ns_pretty ? "{\n    " : "{");
        ns_json_text (t->source);
        printf (ns_pretty ? ": {" : ":{");
    } else
        fprintf (f, "#%s\n", t->source);
    for (size_t i = 0; i < t->n; i++) {
        const struct ns_counter *c = &t->rows[i];
        if ((!ns_zeros && !c->value && c->rate == 0) || !ns_wanted (c->name, patterns, n))
            continue;
        if (json) {
            if (some++)
                putchar (',');
            if (ns_pretty)
                fputs ("\n        ", stdout);
            ns_json_text (c->name);
            printf (ns_pretty ? ": %llu" : ":%llu", c->value);
        } else
            fprintf (f, "%-32s%-16llu%6.1f%s\n", c->name, c->value, c->rate, c->overflow ? " (overflow)" : "");
    }
    if (json)
        puts (!ns_pretty ? "}}" : some ? "\n    }\n}" : "}\n}");
}

/* ---- the process that takes samples ---- */

static socklen_t
ns_address (struct sockaddr_un *a)
{
    memset (a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    int n = sprintf (a->sun_path + 1, "nstat%d", (int) getuid ());
    return (socklen_t) (offsetof (struct sockaddr_un, sun_path) + 1 + (size_t) n);
}

static long long
ns_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

/* A new sample after MS milliseconds; a rate loses nine tenths of its old
   value in CONSTANT seconds. */
static void
ns_sample (struct ns_table *t, long long ms, int constant)
{
    struct ns_table now = { .n = 0 };
    size_t next = 0;
    double weight = 1 - exp (-M_LN10 * (double) ms / 1000 / constant);
    ns_read_kernel (&now);
    for (size_t i = 0; i < t->n; i++) {
        struct ns_counter *c = &t->rows[i];
        size_t j = next;
        while (j < now.n && strcmp (now.rows[j].name, c->name))
            j++;
        if (j == now.n)
            continue;
        next = j + 1;
        double gained = now.rows[j].value >= c->value ? (double) (now.rows[j].value - c->value) : 0;
        c->rate += weight * (gained * 1000 / (double) ms - c->rate);
        c->value = now.rows[j].value;
    }
    for (size_t i = 0; i < now.n; i++)
        free (now.rows[i].name);
    free (now.rows);
}

static void ns_serve (int, int, int) __attribute__ ((noreturn));
static void
ns_serve (int s, int interval, int constant)
{
    struct ns_table t = { .n = 0 };
    ns_read_kernel (&t);
    pid_t pid = fork ();
    if (pid < 0)
        ns_fail ("daemon");
    if (pid)
        ns_end (0);
    setsid ();
    prctl (PR_SET_NAME, "nstat");
    int null = open ("/dev/null", O_RDWR | O_CLOEXEC);
    if (chdir ("/") < 0 || null < 0)
        _exit (1);
    for (int fd = 0; fd < 3; fd++)
        dup2 (null, fd);
    long most = sysconf (_SC_OPEN_MAX);
    for (int fd = 3; fd < (most > 0 && most < 4096 ? most : 4096); fd++)
        if (fd != s)
            close (fd);
    for (int sig = 1; sig < 32; sig++)
        signal (sig, sig == SIGPIPE ? SIG_IGN : SIG_DFL);
    snprintf (t.source, sizeof t.source, "%d.%lu sampling_interval=%d time_const=%d", (int) getpid (),
              (unsigned long) random (), interval, constant);
    ns_zeros = 0;
    long long last = ns_now ();
    for (;;) {
        long long passed = ns_now () - last, whole = interval * 1000LL;
        if (passed >= whole) {
            ns_sample (&t, passed, constant);
            last += passed;
            passed = 0;
        }
        struct pollfd p = { .fd = s, .events = POLLIN };
        long long left = whole - passed;
        if (poll (&p, 1, left > INT_MAX ? INT_MAX : (int) left) <= 0)
            continue;
        int client = accept (s, NULL, NULL);
        if (client < 0)
            continue;
        /* One that does not read must not stop the samples. */
        struct timeval patience = { .tv_sec = 1 };
        setsockopt (client, SOL_SOCKET, SO_SNDTIMEO, &patience, sizeof patience);
        FILE *f = fdopen (client, "w");
        if (!f) {
            close (client);
            continue;
        }
        ns_write (f, &t, NULL, 0);
        fclose (f);
    }
}

/* The table of the process that takes samples; 0 when there is none of this
   user or of root. */
static int
ns_ask (struct ns_table *t)
{
    struct sockaddr_un a;
    socklen_t size = ns_address (&a);
    struct ucred who;
    socklen_t who_size = sizeof who;
    int s = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0)
        return 0;
    if (connect (s, (struct sockaddr *) &a, size) < 0
        || getsockopt (s, SOL_SOCKET, SO_PEERCRED, &who, &who_size) < 0
        || (who.uid != getuid () && who.uid != 0)) {
        close (s);
        return 0;
    }
    FILE *f = fdopen (s, "r");
    if (!f) {
        close (s);
        return 0;
    }
    ns_read_rows (t, f);
    fclose (f);
    return 1;
}

/* ---- the history ---- */

/* Was the file last written before this machine started? */
static int
ns_aged (const struct stat *st)
{
    double up = -1;
    FILE *f = fopen ("/proc/uptime", "re");
    if (f) {
        if (fscanf (f, "%lf", &up) != 1)
            up = -1;
        fclose (f);
    }
    return up >= 0 && (double) time (NULL) >= (double) st->st_mtime + up;
}

static void
ns_subtract (struct ns_table *t, const struct ns_table *old)
{
    size_t next = 0;
    for (size_t i = 0; i < t->n; i++) {
        struct ns_counter *c = &t->rows[i];
        size_t j = next;
        while (j < old->n && strcmp (old->rows[j].name, c->name))
            j++;
        if (j == old->n)
            continue;
        next = j + 1;
        c->overflow = old->rows[j].value > c->value;
        c->value = c->overflow ? 0 : c->value - old->rows[j].value;
    }
}

/* ---- the command ---- */

static void ns_usage (void) __attribute__ ((noreturn));
static void
ns_usage (void)
{
    fflush (stdout);
    if (dup2 (2, 1) < 0 || !bos_gnu_help ("nstat"))
        fputs ("Usage: nstat [OPTION] [ PATTERN [ PATTERN ] ]\n", stderr);
    ns_end (255);
}

static void
ns_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "ignore", BOS_NO_ARG, 'a' }, { "scan", BOS_REQ_ARG, 'd' },
        { "nooutput", BOS_NO_ARG, 'n' }, { "json", BOS_NO_ARG, 'j' }, { "reset", BOS_NO_ARG, 'r' },
        { "noupdate", BOS_NO_ARG, 's' }, { "pretty", BOS_NO_ARG, 'p' }, { "interval", BOS_REQ_ARG, 't' },
        { "version", BOS_NO_ARG, 'V' }, { "zeros", BOS_NO_ARG, 'z' }, { NULL, 0, 0 }
    };
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--)
        words = make_word_list (make_word (argv[i]), words);
    int absolute = 0, quiet = 0, reset = 0, keep = 0, interval = 0, constant = 60, c;
    ns_json = ns_pretty = ns_zeros = 0;
    bos_getopt g;
    bos_getopt_init (&g, "nstat", "h?vVzrnasd:t:jp", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': absolute = 1; break;
        case 'd': interval = atoi (g.optarg); break;
        case 'j': ns_json = 1; break;
        case 'n': quiet = 1; break;
        case 'p': ns_pretty = 1; break;
        case 'r': reset = 1; break;
        case 's': keep = 1; break;
        case 'z': ns_zeros = 1; break;
        case 't':
            constant = atoi (g.optarg);
            if (constant <= 0) {
                fputs ("nstat: invalid time constant divisor\n", stderr);
                ns_end (255);
            }
            break;
        case 'v': case 'V':
            puts ("nstat utility, iproute2-6.15.0");
            ns_end (0);
        default:
            ns_usage ();
        }

    if (interval > 0) {
        struct sockaddr_un a;
        socklen_t size = ns_address (&a);
        int s = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (s < 0)
            ns_fail ("socket");
        if (bind (s, (struct sockaddr *) &a, size) < 0)
            ns_fail ("bind");
        if (listen (s, 5) < 0)
            ns_fail ("listen");
        ns_serve (s, interval, constant);
    }

    char standard[40];
    const char *path = ns_setting ("NSTAT_HISTORY");
    if (!path) {
        sprintf (standard, "/tmp/.nstat.u%d", (int) getuid ());
        path = standard;
    }
    int fd = open (path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        ns_fail ("open history file");
    FILE *history = fdopen (fd, "r+");
    if (!history)
        ns_fail ("fdopen history file");
    if (flock (fd, LOCK_EX) < 0)
        ns_fail ("flock history file");
    struct stat st;
    if (fstat (fd, &st) < 0)
        ns_fail ("fstat history file");
    if (st.st_nlink != 1 || st.st_uid != getuid ()) {
        fputs ("nstat: something is so wrong with history file, that I prefer not to proceed.\n", stderr);
        ns_end (255);
    }
    if (!reset && !absolute && ns_aged (&st)) {
        fputs ("nstat: history is aged out, resetting\n", stderr);
        reset = 1;
    }
    if (reset && ftruncate (fd, 0) < 0)
        ns_fail ("ftruncate");

    struct ns_table old = { .n = 0 }, now = { .n = 0 };
    ns_read_rows (&old, history);
    if (!ns_ask (&now))
        ns_read_kernel (&now);
    int stale = old.mixed || (*old.source && strcmp (old.source, now.source));
    if (stale)
        fputs ("nstat: history is stale, ignoring it.\n", stderr);

    /* The history gets the absolute numbers, whatever is shown. */
    if (!keep) {
        rewind (history);
        if (ftruncate (fd, 0) < 0)
            ns_fail ("ftruncate");
        ns_write (history, &now, NULL, 0);
        fflush (history);
    }
    if (!quiet) {
        if (!absolute && !stale)
            ns_subtract (&now, &old);
        ns_write (stdout, &now, g.operands, g.noperands);
    }
    fclose (history);
    ns_end (0);
}

int
nstat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ns_main);
}

char *nstat_doc[] = {
    "Show what the counters of the network protocols gained.",
    "",
    "Counts from the last call on, whose numbers are kept in a history file",
    "(NSTAT_HISTORY, or /tmp/.nstat.uUID). With a PATTERN only counters whose",
    "name fits it, large and small letters alike.",
    "",
    "  -a, --ignore           show the full numbers, not what was gained",
    "  -s, --noupdate         leave the history file as it is",
    "  -n, --nooutput         only update the history file",
    "  -r, --reset            forget the history first",
    "  -z, --zeros            show counters at zero too",
    "  -j, --json             write JSON",
    "  -p, --pretty           with -j: with line breaks",
    "  -d, --scan SECONDS     stay in the background and take a sample every",
    "                         SECONDS; nstat then shows rates too",
    "  -t, --interval SECONDS with -d: average the rates over this time (60)",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0 when all went well, 255 after an error, 254 when a file cannot be read.",
    (char *) NULL
};

struct builtin nstat_struct = {
    "nstat", nstat_builtin, BUILTIN_ENABLED, nstat_doc,
    "nstat [-anrszjp] [-d SECONDS] [-t SECONDS] [PATTERN]...", 0
};
