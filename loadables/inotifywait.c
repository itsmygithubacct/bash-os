/* SPDX-License-Identifier: MIT */
/* inotifywait: wait until something happens to files, and tell what. Written for
   bash-os from the manual page and the observed behaviour of inotify-tools
   4.23. */
#include <config.h>
#include <fcntl.h>
#include "loadables.h"
#include "inotify-watch.h"

static WORD_LIST *iv_words;

static struct {
    const char *format, *time_format, *file;
    int monitor, daemon, syslog, csv, no_newline, quiet;
    long seconds;
} iv;

enum { IV_FORMAT = IW_OWN, IV_TIMEFMT, IV_NO_NEWLINE };

static const struct bos_longopt iv_longs[] = {
    IW_LONG_OPTIONS,
    { "monitor", BOS_NO_ARG, 'm' }, { "daemon", BOS_NO_ARG, 'd' }, { "quiet", BOS_NO_ARG, 'q' },
    { "outfile", BOS_REQ_ARG, 'o' }, { "syslog", BOS_NO_ARG, 's' }, { "csv", BOS_NO_ARG, 'c' },
    { "format", BOS_REQ_ARG, IV_FORMAT }, { "no-newline", BOS_NO_ARG, IV_NO_NEWLINE },
    { "timefmt", BOS_REQ_ARG, IV_TIMEFMT }, { NULL, 0, 0 }
};

/* ---- output ---- */

/* The names of the events in MASK, with SEPARATOR between them. */
static const char *
iv_events (uint32_t mask, char separator)
{
    static const struct iw_name names[] = {
        { "ACCESS", IN_ACCESS }, { "MODIFY", IN_MODIFY }, { "ATTRIB", IN_ATTRIB }, { "CLOSE_WRITE", IN_CLOSE_WRITE },
        { "CLOSE_NOWRITE", IN_CLOSE_NOWRITE }, { "OPEN", IN_OPEN }, { "MOVED_FROM", IN_MOVED_FROM },
        { "MOVED_TO", IN_MOVED_TO }, { "CREATE", IN_CREATE }, { "DELETE", IN_DELETE },
        { "DELETE_SELF", IN_DELETE_SELF }, { "UNMOUNT", IN_UNMOUNT }, { "CLOSE", IN_CLOSE },
        { "MOVE_SELF", IN_MOVE_SELF }, { "ISDIR", IN_ISDIR }, { NULL, 0 }
    };
    static char text[256];
    char *at = text;

    *text = '\0';
    for (const struct iw_name *e = names; e->name; e++)
        if (mask & e->mask) {
            if (at > text)
                *at++ = separator;
            at = stpcpy (at, e->name);
        }
    return text;
}

static void
iv_field (const char *text, char end)
{
    size_t n = strlen (text);

    if (n && (strpbrk (text, "\",\n") || *text == ' ' || text[n - 1] == ' ')) {
        putchar ('"');
        for (; *text; text++) {
            if (*text == '"')
                putchar ('"');
            putchar (*text);
        }
        putchar ('"');
    } else
        fputs (text, stdout);
    putchar (end);
}

static void
iv_time (void)
{
    char text[4096];
    time_t now = time (NULL);

    if (strftime (text, sizeof text, iv.time_format, localtime (&now)))
        fputs (text, stdout);
}

static void
iv_print_format (const char *path, const char *name, const struct inotify_event *e)
{
    for (const char *p = iv.format; *p; p++) {
        if (*p != '%' || !p[1]) {
            putchar (*p);
            continue;
        }
        switch (*++p) {
        case 'w': fputs (path, stdout); break;
        case 'f': fputs (name, stdout); break;
        case 'e': fputs (iv_events (e->mask, ','), stdout); break;
        case 'T': iv_time (); break;
        case 'c': printf ("%x", e->cookie); break;
        case '0': putchar ('\0'); break;
        case 'n': putchar ('\n'); break;
        case '%': putchar ('%'); break;
        default:
            if (p[1] == 'e') {
                fputs (iv_events (e->mask, *p), stdout);
                p++;
            } else
                printf ("%%%c", *p);
        }
    }
    if (!iv.no_newline)
        putchar ('\n');
}

static void
iv_print (const char *path, const struct inotify_event *e)
{
    const char *name = e->len ? e->name : "";

    if (iv.format)
        iv_print_format (path, name, e);
    else if (iv.csv) {
        iv_field (path, ',');
        iv_field (iv_events (e->mask, ','), ',');
        iv_field (name, '\n');
    } else
        printf ("%s %s %s\n", path, iv_events (e->mask, ','), name);
    fflush (stdout);
}

/* ---- the program ---- */

static void
iv_options (bos_getopt *g, const char **names)
{
    bos_getopt_init (g, iw_program, "hmdPrqo:sct:e:f", iv_longs, iv_words);
    g->no_hint = 1;
    for (int c; (c = bos_getopt_next (g)) != -1;)
        switch (c) {
        case 'm': iv.monitor = 1; break;
        case 'd': iv.daemon = iv.monitor = iv.syslog = 1; break;
        case 'q': iv.quiet++; break;
        case 'o': iv.file = g->optarg; break;
        case 's': iv.syslog = 1; break;
        case 'c': iv.csv = 1; break;
        case 't':
            iv.seconds = iw_seconds (g->optarg);
            break;
        case 'f':
            iw_say ("The '--filename' option no longer exists.  The option it enabled in earlier");
            IW_FAIL ("versions of inotifywait is now turned on by default.");
        case IV_FORMAT: iv.format = g->optarg; break;
        case IV_TIMEFMT: iv.time_format = g->optarg; break;
        case IV_NO_NEWLINE: iv.no_newline = 1; break;
        default: iw_option (c, g->optarg, names);
        }
    if (iv.csv && iv.format)
        IW_FAIL ("-c and --format cannot both be specified.");
    if (!iv.format && iv.no_newline)
        IW_FAIL ("--no-newline cannot be specified without --format.");
    if (!iv.format && iv.time_format)
        IW_FAIL ("--timefmt cannot be specified without --format.");
    for (const char *p = iv.format; p && (p = strchr (p, '%')) && p[1]; p += 2)
        if (p[1] == 'T' && !iv.time_format)
            IW_FAIL ("%%T is in --format string, but --timefmt was not specified.");
    /* Debian's wants every format to give some text without names. */
    if (iv.no_newline) {
        const char *p = iv.format;
        while (*p == '%' && (p[1] == 'w' || p[1] == 'f'))
            p += 2;
        if (!*p)
            IW_FAIL ("Something is wrong with your format string.");
    }
    if (iv.daemon && !iv.file)
        IW_FAIL ("-o must be specified with -d.");
}

/* Go on without the shell. */
static void
iv_leave (void)
{
    fflush (NULL);
    pid_t pid = fork ();
    if (pid < 0)
        IW_FAIL ("Failed to fork1 whilst daemonizing!");
    if (pid)
        iw_end (0);
    setsid ();
    if (chdir ("/"))
        IW_FAIL ("Failed to chdir whilst daemonizing!");
    int none = open ("/dev/null", O_RDWR | O_CLOEXEC);
    for (int fd = 0; fd < 3; fd++)
        if (none >= 0 && (fd != 1 || !iv.file))
            dup2 (none, fd);
}

static void
iv_main (int argc, char **argv)
{
    const char *names = NULL;
    bos_getopt g;

    (void) argc;
    (void) argv;
    iw_program = "inotifywait";
    iv_options (&g, &names);
    if (!bos_pipe_ignored)
        signal (SIGPIPE, SIG_DFL);
    if ((iw_syslog = iv.syslog))
        openlog (iw_program, LOG_CONS | LOG_PID | LOG_NDELAY, LOG_DAEMON);
    if (iv.daemon && access (iv.file, F_OK)) {
        fprintf (stderr, "%s: %s\n", strerror (errno), iv.file);
        iw_end (1);
    }
    iw_take_names (names, &g);
    if (iv.file) {
        int fd = open (iv.file, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
        if (fd < 0)
            IW_FAIL ("Failed to open output file %s", iv.file);
        dup2 (fd, 1);
        close (fd);
    }
    if (iv.daemon)
        iv_leave ();
    int follow = iw_recursive && iv.monitor;
    iw_open (follow);
    if (!iv.quiet)
        iw_say (iw_recursive ? "Setting up watches.  Beware: since -r was given, this may take a while!" : "Setting up watches.");
    for (size_t i = 0; i < iw_npaths; i++)
        if (iw_add_path (iw_paths[i]))
            iw_cannot ("Couldn't watch", iw_paths[i]);
    if (!iv.quiet)
        iw_say ("Watches established.");
    if (iv.seconds < 0)
        IW_FAIL ("Negative timeout specified - abort!");
    struct timespec wait = { .tv_sec = iv.seconds };
    for (;;) {
        struct iw_file *f;
        const struct inotify_event *e = iw_next (&f, iv.seconds ? &wait : NULL, NULL, NULL);
        if (!e)
            iw_end (2);
        int wanted = (e->mask & iw_wanted) != 0;
        if (wanted ? !iw_passes (f, e) : !(e->mask & IN_IGNORED) && !follow)
            continue;
        if (wanted && iv.quiet < 2)
            iv_print (f->path, e);
        if (!iv.monitor)
            iw_end (!wanted);
        if (follow)
            iw_follow (f, e);
    }
}

int
inotifywait_builtin (WORD_LIST *list)
{
    iv_words = list;
    return bos_run_apart (list, iv_main);
}

char *inotifywait_doc[] = {
    "Wait until something happens to a FILE or to a file in a folder, and tell",
    "what it was: the name that was given, the events, and the file in the folder.",
    "",
    "Options:",
    "  -m, --monitor           go on with the next event instead of ending",
    "  -d, --daemon            the same in the background, with -s; needs -o",
    "  -r, --recursive         also watch all folders in a folder, new ones too",
    "  -P, --no-dereference    watch links themselves",
    "  -e, --event EVENT[,...] only these events",
    "  -t, --timeout SECONDS   end if nothing happens for so long",
    "      --fromfile FILE     read names from FILE, one in a line (\"-\": stdin)",
    "  @FILE                   leave out this file or folder",
    "      --exclude REGEX     leave out events of paths that match",
    "      --excludei REGEX    the same for letters of either case",
    "      --include REGEX     only events of paths that match",
    "      --includei REGEX    the same for letters of either case",
    "  -o, --outfile FILE      append the events to FILE",
    "  -s, --syslog            send messages to the system log",
    "  -q, --quiet             only tell the events; twice: nothing at all",
    "  -c, --csv               show the events as CSV",
    "      --format FORMAT     show them so: %w the watched file, %f the file in it,",
    "                          %e the events, %Xe the same with X between them, %T",
    "                          the time, %c what two halves of a move share, %0 NUL,",
    "                          %n a new line",
    "      --no-newline        no new line after FORMAT",
    "      --timefmt FORMAT    how %T looks, as for strftime",
    "  -h, --help              show this help",
    "",
    "Events:",
    "  access modify attrib close_write close_nowrite close open moved_from",
    "  moved_to move move_self create delete delete_self unmount",
    "",
    "Exit Status:",
    "0 after an event; 1 if a file is gone before one, or for errors; 2 if time",
    "ran out.",
    (char *) NULL
};

struct builtin inotifywait_struct = {
    "inotifywait", inotifywait_builtin, BUILTIN_ENABLED, inotifywait_doc,
    "inotifywait [OPTION]... FILE...", 0
};
