/* SPDX-License-Identifier: MIT */
/* inotify-watch.h: the files that inotifywait and inotifywatch watch, their
   events, and the options that both have. Written for bash-os from inotify(7),
   the manual pages and the observed behaviour of inotify-tools 4.23. */
#ifndef BASHOS_INOTIFY_WATCH_H
#define BASHOS_INOTIFY_WATCH_H

#include <sys/types.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <dirent.h>
#include <errno.h>
#include <limits.h>
#include <poll.h>
#include <regex.h>
#include <signal.h>
#include <stdarg.h>
#include <syslog.h>
#include <time.h>
#include "bos-gnu-help.h"
#include "gnu-longopt.h"
#include "run-apart.h"

#define IW_VERSION "4.23.9.0"

/* In the order in which they are named. */
static const struct iw_name { const char *name; uint32_t mask; } iw_names[] = {
    { "access", IN_ACCESS }, { "modify", IN_MODIFY }, { "attrib", IN_ATTRIB },
    { "close_write", IN_CLOSE_WRITE }, { "close_nowrite", IN_CLOSE_NOWRITE }, { "open", IN_OPEN },
    { "moved_from", IN_MOVED_FROM }, { "moved_to", IN_MOVED_TO }, { "create", IN_CREATE }, { "delete", IN_DELETE },
    { "delete_self", IN_DELETE_SELF }, { "unmount", IN_UNMOUNT }, { "close", IN_CLOSE }, { "move", IN_MOVE },
    { "move_self", IN_MOVE_SELF }, { NULL, 0 }
};

struct iw_file {
    int wd, gone;                       /* the watch is not there any more */
    char *path;                         /* a folder has a slash at its end */
    unsigned long total, count[32];     /* for each bit of the mask */
};

static struct iw_file *iw_files;
static size_t iw_nfiles;
static int iw_fd = -1, iw_syslog, iw_recursive, iw_no_follow;
static uint32_t iw_wanted, iw_mask;     /* what was asked for, and what the kernel has to tell */
static char **iw_paths, **iw_left_out;
static size_t iw_npaths, iw_nleft_out;
static regex_t iw_pattern;
static int iw_has_pattern, iw_only_matching;
static const char *iw_program;

static void __attribute__ ((format (printf, 1, 2)))
iw_say (const char *format, ...)
{
    va_list args;

    fflush (stdout);
    va_start (args, format);
    if (iw_syslog)
        vsyslog (LOG_INFO, format, args);
    else {
        vfprintf (stderr, format, args);
        putc ('\n', stderr);
    }
    va_end (args);
}

static void __attribute__ ((noreturn))
iw_end (int status)
{
    fflush (stdout);
    _exit (status);
}

#define IW_FAIL(...) (iw_say (__VA_ARGS__), iw_end (1))

static char *
iw_join (const char *a, const char *b, const char *c)
{
    char *text = xmalloc (strlen (a) + strlen (b) + strlen (c) + 1);

    return strcat (strcat (strcpy (text, a), b), c);
}

/* ---- watches ---- */

static struct iw_file *
iw_find (int wd)
{
    size_t low = 0, high = iw_nfiles;

    while (low < high) {
        size_t middle = (low + high) / 2;
        if (iw_files[middle].wd < wd)
            low = middle + 1;
        else
            high = middle;
    }
    return low < iw_nfiles && iw_files[low].wd == wd ? iw_files + low : NULL;
}

/* Watch PATH. A file that is watched already keeps its name. */
static int
iw_add (const char *path)
{
    int wd = inotify_add_watch (iw_fd, path, iw_mask | (iw_no_follow ? IN_DONT_FOLLOW : 0));

    if (wd < 0)
        return -1;
    struct iw_file *f = iw_find (wd);
    if (f)
        return 0;
    if (iw_nfiles % 64 == 0)
        iw_files = xrealloc (iw_files, (iw_nfiles + 64) * sizeof *iw_files);
    f = iw_files + iw_nfiles++;         /* the kernel counts up */
    memset (f, 0, sizeof *f);
    f->wd = wd;
    f->path = savestring (path);
    return 0;
}

static int
iw_is_left_out (const char *path)
{
    size_t n = strlen (path);

    while (n > 1 && path[n - 1] == '/')
        n--;
    for (size_t i = 0; i < iw_nleft_out; i++) {
        size_t m = strlen (iw_left_out[i]);
        while (m > 1 && iw_left_out[i][m - 1] == '/')
            m--;
        if (m == n && !strncmp (path, iw_left_out[i], n))
            return 1;
    }
    return 0;
}

/* Watch PATH and all folders in it; those inside come first, so that reading
   them is no event. In a NEW folder, nothing is left out, as with Debian's. */
static int
iw_add_tree (const char *path, int new)
{
    DIR *dir = opendir (path);
    struct stat st;

    if (!dir)
        return errno == ENOTDIR ? iw_add (path) : -1;
    char *folder = iw_join (path, path[strlen (path) - 1] == '/' ? "" : "/", "");
    for (struct dirent *e; (e = readdir (dir));) {
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        char *inner = iw_join (folder, e->d_name, "");
        if (!lstat (inner, &st) && S_ISDIR (st.st_mode) && (new || !iw_is_left_out (inner))
            && iw_add_tree (inner, new) && errno != EACCES && errno != ENOENT && errno != ELOOP) {
            int error = errno;
            closedir (dir);
            errno = error;
            return -1;
        }
        free (inner);
    }
    closedir (dir);
    int status = iw_add (folder), error = errno;
    free (folder);
    errno = error;
    return status;
}

/* Watch what the user has named. */
static int
iw_add_path (const char *path)
{
    struct stat st;

    if (iw_recursive)
        return iw_add_tree (path, 0);
    size_t n = strlen (path);
    int folder = n && path[n - 1] != '/' && !lstat (path, &st) && S_ISDIR (st.st_mode);
    char *name = iw_join (path, folder ? "/" : "", "");
    int status = iw_add (name), error = errno;
    free (name);
    errno = error;
    return status;
}

/* Open the queue; the kernel also has to tell about new folders if they are to
   be watched. */
static void
iw_open (int follow_new)
{
    if (!iw_wanted)
        iw_wanted = IN_ALL_EVENTS | IN_UNMOUNT;
    iw_mask = (iw_wanted & IN_ALL_EVENTS) | (follow_new ? IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM : 0);
    if (!iw_mask)
        iw_mask = IN_DELETE_SELF;       /* only unmount, which is always told */
    iw_fd = inotify_init1 (IN_CLOEXEC | IN_NONBLOCK);
    if (iw_fd < 0)
        IW_FAIL ("Couldn't initialize inotify: %s", strerror (errno));
}

/* Why PATH cannot be watched. */
static void __attribute__ ((noreturn))
iw_cannot (const char *what, const char *path)
{
    if (errno == ENOSPC) {
        iw_say ("Failed to watch %s; upper limit on inotify watches reached!", path);
        IW_FAIL ("Please increase the amount of inotify watches allowed per user via "
                 "`/proc/sys/fs/inotify/max_user_watches'.");
    }
    IW_FAIL ("%s %s: %s", what, path, strerror (errno));
}

/* ---- events ---- */

static int
iw_passes (const struct iw_file *f, const struct inotify_event *e)
{
    if (!iw_has_pattern)
        return 1;
    char *path = iw_join (f->path, e->len ? e->name : "", "");
    int match = !regexec (&iw_pattern, path, 0, NULL, 0);
    free (path);
    return match == iw_only_matching;
}

/* Watch the folder that E has brought to F, or learn its new name. A folder that
   went elsewhere is not watched any longer; those in it are, as with
   Debian's. */
static void
iw_follow (const struct iw_file *f, const struct inotify_event *e)
{
    static char *from;
    static uint32_t cookie;
    uint32_t what = e->mask & IN_ISDIR ? e->mask & (IN_CREATE | IN_MOVED_TO | IN_MOVED_FROM) : 0;
    int moved = from && what == IN_MOVED_TO && cookie == e->cookie;
    char *path = what ? iw_join (f->path, e->name, "/") : NULL;

    for (size_t i = 0; from && i < iw_nfiles; i++)
        if (moved && !strncmp (iw_files[i].path, from, strlen (from))) {
            char *name = iw_join (path, iw_files[i].path + strlen (from), "");
            free (iw_files[i].path);
            iw_files[i].path = name;
        } else if (!moved && !iw_files[i].gone && !strcmp (iw_files[i].path, from)) {
            inotify_rm_watch (iw_fd, iw_files[i].wd);
            iw_files[i].gone = 1;
        }
    free (from);
    from = NULL;
    if (what == IN_MOVED_FROM) {
        from = path;
        cookie = e->cookie;
        return;
    }
    if (what && !moved)
        iw_add_tree (path, 1);
    free (path);
}

/* The next event, and its file in *F. NULL after SECONDS (0: never) without
   one, or if *STOP is set by a signal that MASK lets in. */
static const struct inotify_event *
iw_next (struct iw_file **f, const struct timespec *wait, const sigset_t *mask, volatile sig_atomic_t *stop)
{
    static char block[65536] __attribute__ ((aligned (8)));
    static ssize_t size, at;

    for (;;) {
        while (at < size) {
            const struct inotify_event *e = (const struct inotify_event *) (block + at);
            at += sizeof *e + e->len;
            if ((*f = iw_find (e->wd)) && !(*f)->gone)
                return e;
        }
        at = 0;
        size = read (iw_fd, block, sizeof block);
        if (size > 0)
            continue;
        size = 0;
        if (stop && *stop)
            return NULL;
        struct pollfd p = { .fd = iw_fd, .events = POLLIN };
        int ready = ppoll (&p, 1, wait, mask);
        if (!ready || (stop && *stop))
            return NULL;
    }
}

/* ---- options that both programs have ---- */

enum { IW_FROMFILE = BOS_OPT_FIRST, IW_EXCLUDE, IW_EXCLUDEI, IW_INCLUDE, IW_INCLUDEI, IW_OWN };

#define IW_LONG_OPTIONS \
    { "help", BOS_NO_ARG, 'h' }, { "event", BOS_REQ_ARG, 'e' }, { "timeout", BOS_REQ_ARG, 't' }, \
    { "recursive", BOS_NO_ARG, 'r' }, { "no-dereference", BOS_NO_ARG, 'P' }, { "fromfile", BOS_REQ_ARG, IW_FROMFILE }, \
    { "exclude", BOS_REQ_ARG, IW_EXCLUDE }, { "excludei", BOS_REQ_ARG, IW_EXCLUDEI }, \
    { "include", BOS_REQ_ARG, IW_INCLUDE }, { "includei", BOS_REQ_ARG, IW_INCLUDEI }

static uint32_t
iw_event_mask (const char *name, size_t n)
{
    for (const struct iw_name *e = iw_names; e->name; e++)
        if (strlen (e->name) == n && !strncasecmp (e->name, name, n))
            return e->mask;
    return 0;
}

static void
iw_set_events (const char *text)
{
    uint32_t mask = 0;

    for (const char *at = text;; at++) {
        size_t n = strcspn (at, ",");
        uint32_t one = iw_event_mask (at, n);
        if (!n)                         /* an empty name: the option does not count */
            return;
        if (!one)
            IW_FAIL ("'%s' is not a valid event!  Run with the '--help' option to see a list of events.", text);
        mask |= one;
        at += n;
        if (!*at)
            break;
    }
    iw_wanted |= mask;
}

static long
iw_seconds (const char *text)
{
    char *end;
    long value = strtol (text, &end, 10);

    if (*text && !*end)
        return value;
    if (*text)
        iw_say ("'%s' is not a valid timeout value.", text);
    else
        iw_say ("The provided value is not a valid timeout value.");
    IW_FAIL ("Please specify a long int value.");
}

static void
iw_set_pattern (int option, const char *text)
{
    static int given;
    int only = option == IW_INCLUDE || option == IW_INCLUDEI;
    const char *name = only ? "include" : "exclude";

    if (given && iw_only_matching != only)
        IW_FAIL ("include and exclude regexp cannot both be specified.");
    if (given && given != option)
        IW_FAIL ("--%s and --%si cannot both be specified.", name, name);
    if (given)
        iw_say ("--%s%s: only the last option will be taken into consideration.", name,
                option == IW_EXCLUDEI || option == IW_INCLUDEI ? "i" : "");
    given = option;
    iw_only_matching = only;
    if (regcomp (&iw_pattern, text, REG_EXTENDED | REG_NOSUB | (option == IW_EXCLUDEI || option == IW_INCLUDEI ? REG_ICASE : 0)))
        IW_FAIL ("Error in `%s' regular expression.", name);
    iw_has_pattern = 1;
}

static void
iw_add_name (char *name)
{
    char ***list = *name == '@' ? &iw_left_out : &iw_paths;
    size_t *n = *name == '@' ? &iw_nleft_out : &iw_npaths;

    *list = xrealloc (*list, (*n + 1) * sizeof **list);
    (*list)[(*n)++] = name + (*name == '@');
}

/* The names in FILE and the operands, which come after them. */
static void
iw_take_names (const char *file, const bos_getopt *g)
{
    if (file) {
        FILE *in = strcmp (file, "-") ? fopen (file, "re") : stdin;
        char *line = NULL;
        size_t size = 0;
        if (!in)
            IW_FAIL ("Couldn't open %s: %s", file, strerror (errno));
        for (ssize_t n; (n = getline (&line, &size, in)) > 0;) {
            if (line[n - 1] == '\n')
                line[n - 1] = '\0';
            iw_add_name (savestring (line));
        }
        free (line);
    }
    for (int i = 0; i < g->noperands; i++)
        if (*g->operands[i])
            iw_add_name (g->operands[i]);
    if (!iw_npaths)
        IW_FAIL ("No files specified to watch!");
}

/* An option that both have; what is wrong ends the program. */
static void
iw_option (int option, const char *value, const char **file)
{
    switch (option) {
    case 'h':
        printf ("%s %s\n", iw_program, IW_VERSION);
        if (!bos_gnu_help (iw_program))
            builtin_help ();
        iw_end (1);                     /* as Debian's */
    case 'r': iw_recursive = 1; break;
    case 'P': iw_no_follow = 1; break;
    case 'e': iw_set_events (value); break;
    case IW_FROMFILE:
        if (*file)
            IW_FAIL ("Multiple --fromfile options given.");
        *file = value;
        break;
    case IW_EXCLUDE: case IW_EXCLUDEI: case IW_INCLUDE: case IW_INCLUDEI: iw_set_pattern (option, value); break;
    default: iw_end (1);
    }
}

#endif
