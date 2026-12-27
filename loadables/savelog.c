/* SPDX-License-Identifier: MIT */
/* savelog: put a log file aside and keep some older ones. Written for bash-os
   from the manual page and the observed behaviour of debianutils 5.23. */
#include <config.h>
#include "loadables.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "gnu-longopt.h"
#include "gnu-mode.h"
#include "unpack-run.h"

/* The ends that a compressed copy may have; all are moved on. */
static const char *const sl_ends[] = { "", ".gz", ".bz2", ".xz", ".Z", ".z" };
#define SL_ENDS ((int) (sizeof sl_ends / sizeof *sl_ends))

struct sl_job {
    int cycle, touch, keep_as_is, plain, dated, not_empty, quiet, clean, level;
    const char *program, *roll, *format, *hook;
    struct bos_mode_change *mode;
    mode_t umask;
    uid_t uid;
    gid_t gid;
};

__attribute__ ((format (printf, 2, 3))) static int
sl_fail (int status, const char *format, ...)
{
    char text[PATH_MAX + 200];
    va_list args;
    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fprintf (stderr, "savelog: %s\n", text);
    return status;
}

static int
sl_there (const char *path)
{
    struct stat st;
    return lstat (path, &st) == 0;
}

/* Move FROM to TO, also to another file system. */
static int
sl_move (const char *from, const char *to)
{
    struct stat st;
    /* A folder of that name would take the file in. */
    if (lstat (to, &st) == 0 && S_ISDIR (st.st_mode)) return sl_fail (6, "%s is a folder", to);
    if (rename (from, to) == 0) return 0;
    if (errno != EXDEV) return sl_fail (6, "cannot move %s to %s: %s", from, to, strerror (errno));
    const char *mv[] = { "mv", "-f", "--", from, to, NULL };
    struct bos_unpack u = { .tool = (char **) mv, .out_fd = -1 };
    return bos_unpack_run (&u) ? sl_fail (6, "cannot move %s to %s", from, to) : 0;
}

/* The mode and the owner that were asked for. */
static int
sl_dress (const struct sl_job *job, const char *path)
{
    struct stat st;
    int rc = 0;
    if (stat (path, &st) < 0) return sl_fail (1, "%s: %s", path, strerror (errno));
    if ((job->uid != (uid_t) -1 || job->gid != (gid_t) -1) && chown (path, job->uid, job->gid) < 0)
        rc = sl_fail (1, "cannot change the owner of %s: %s", path, strerror (errno));
    /* Also when the owner stays: it may take the reading from others. */
    if (job->mode && chmod (path, bos_mode_adjust (st.st_mode, 0, job->umask, job->mode, NULL)) < 0)
        rc = sl_fail (1, "cannot change the mode of %s: %s", path, strerror (errno));
    return rc;
}

static int
sl_compress (const struct sl_job *job, const char *path)
{
    char level[3] = { '-', (char) ('0' + job->level), 0 };
    const char *argv[] = { job->program, "--", path, NULL, NULL };
    if (job->plain) return 0;
    if (job->level) argv[1] = level, argv[2] = "--", argv[3] = path;
    struct bos_unpack u = { .tool = (char **) argv, .out_fd = -1 };
    return bos_unpack_run (&u) ? sl_fail (1, "cannot compress %s, it stays as it is", path) : 0;
}

/* Whether NAME is BASE, a dot and a number, with one of the ends or none
   (*END is it then). */
static int
sl_numbered (const char *name, const char *base, size_t *digits, const char **number, int *end)
{
    size_t n = strlen (base);
    if (strncmp (name, base, n) || name[n] != '.') return 0;
    *number = name + n + 1;
    *digits = strspn (*number, "0123456789");
    for (int e = 0; *digits && e < SL_ENDS; e++)
        if (!strcmp (*number + *digits, sl_ends[e])) {
            *end = e;
            return 1;
        }
    return 0;
}

/* Go through the folder ROLL: with -C, compressed copies go whose number is
   too high; with -d, copies of earlier days are compressed. */
static int
sl_folder (const struct sl_job *job, const char *roll, const char *base)
{
    DIR *dir = opendir (roll);
    struct dirent *e;
    char **found = NULL;
    size_t n = 0;
    int rc = 0;
    if (!dir) return sl_fail (7, "cannot read the folder %s: %s", roll, strerror (errno));
    while ((e = readdir (dir))) {
        const char *number;
        size_t digits;
        int end, high, old;
        if (!sl_numbered (e->d_name, base, &digits, &number, &end)) continue;
        high = job->clean && end && digits < 10 && atol (number) >= job->cycle;
        old = job->dated && !end && digits == 14;
        if (!high && !old) continue;
        found = xrealloc (found, (n + 1) * sizeof *found);
        found[n] = xmalloc (strlen (roll) + strlen (e->d_name) + 2);
        sprintf (found[n++], "%s/%s", roll, e->d_name);
    }
    closedir (dir);
    for (size_t i = 0; i < n; i++) {
        size_t len = strlen (found[i]);
        if (len && !strchr ("0123456789", found[i][len - 1])) {
            if (unlink (found[i]) < 0) rc = sl_fail (1, "cannot remove %s: %s", found[i], strerror (errno));
        } else if (sl_compress (job, found[i])) rc = 1;
        free (found[i]);
    }
    free (found);
    return rc;
}

/* Run the requested post-rotation command with FILE exported only in
   the child. A nonzero hook status does not undo the rotation. */
static void
sl_hook (const char *path, const char *script)
{
    bos_child_wait guard;
    fflush (stdout);
    pid_t pid = bos_child_fork (&guard);
    if (pid < 0) { perror ("savelog: fork"); return; }
    if (pid) { bos_child_status (&guard, pid); return; }
    bos_prepare_child ();
    maybe_make_export_env ();
    char **environ = export_env;
    size_t n = 0;
    while (environ[n]) n++;
    char **env = xmalloc ((n+2) * sizeof *env);
    size_t used = 0;
    for (size_t i = 0; i < n; i++)
        if (strncmp (environ[i], "FILE=", 5)) env[used++] = environ[i];
    env[used] = xmalloc (strlen (path)+6);
    sprintf (env[used++], "FILE=%s", path);
    env[used] = NULL;
    char *shell = get_string_value ("SHELL");
    if (!shell || !*shell) shell = "/bin/sh";
    char *args[] = {shell, "-c", (char *)script, NULL};
    bos_exec_program (shell, args, env, 0);
    perror (shell);
    _exit (1);
}

static int
sl_file (const struct sl_job *job, const char *file)
{
    char roll[PATH_MAX], from[PATH_MAX + 64], to[PATH_MAX + 64], date[256];
    const char *slash = strrchr (file, '/'), *base = slash ? slash + 1 : file;
    struct stat st;
    int there = stat (file, &st) == 0, rc = 0, n;
    time_t now = time (NULL);
    struct tm tm;
    localtime_r (&now, &tm);

    if (there && !S_ISREG (st.st_mode)) return sl_fail (3, "%s is not a regular file", file);
    if (!*base) return sl_fail (4, "'%s' is no name of a file", file);
    if (job->not_empty && (!there || !st.st_size)) return 0;
    if (job->roll && job->roll[0] == '/') n = snprintf (roll, sizeof roll, "%s", job->roll);
    else n = snprintf (roll, sizeof roll, "%.*s%s%s", slash ? (int) (slash - file + 1) : 0, file,
                       slash && !job->roll ? "." : "", job->roll ? job->roll : slash ? "" : ".");
    if (n < 0 || (size_t) n + strlen (base) + 2 > sizeof roll) return sl_fail (5, "the name of %s is too long", file);
    if (!there) {
        char folder[PATH_MAX];
        snprintf (folder, sizeof folder, "%.*s.", slash ? (int) (slash - file + 1) : 0, file);
        if (access (folder, W_OK | X_OK) < 0) {
            fprintf (stderr, "touch: cannot touch '%s': %s\n", file, strerror (errno));
            return sl_fail (4, "could not touch %s", file);
        }
    }
    if (job->roll) {
        for (char *p = roll + 1; ; p++) {
            if (*p && *p != '/') continue;
            char saved = *p;
            *p = 0;
            struct stat dir;
            if (mkdir (roll, 0777) < 0 && (errno != EEXIST || stat (roll, &dir) || !S_ISDIR (dir.st_mode))) {
                const char *prefix = slash || *roll == '/' ? "" : "./";
                fprintf (stderr, "mkdir: cannot create directory '%s%s': %s\n", prefix, roll, strerror (errno));
                return sl_fail (5, "could not mkdir %s%s", prefix, roll);
            }
            *p = saved;
            if (!saved) break;
        }
    }
    if (access (roll, W_OK | X_OK) < 0) return sl_fail (7, "the folder %s is not writable", roll);
    if (!there) {
        int fd = open (file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
        if (fd < 0 || fstat (fd, &st) < 0) {
            n = sl_fail (4, "cannot make %s: %s", file, strerror (errno));
            if (fd >= 0) close (fd);
            return n;
        }
        close (fd);
    }
    /* The name for the newest copy. Nothing is moved when it is not free. */
    if (job->dated) {
        char stamp[256];
        if (!strftime (stamp, sizeof stamp, job->format, &tm) || strchr (stamp, '/'))
            return sl_fail (1, "'%s' gives no end for a name", job->format);
        snprintf (to, sizeof to, "%s/%s.%.60s", roll, base, stamp);
        if ((rc = sl_folder (job, roll, base)) == 7) return rc;
        if (sl_there (to)) return sl_fail (6, "%s is there already, %s stays as it is", to, file);
    } else if (job->clean && (rc = sl_folder (job, roll, base)) == 7) return rc;

    for (int i = job->cycle - 2; i >= 0; i--)
        for (int e = 0; e < SL_ENDS; e++) {
            snprintf (from, sizeof from, "%s/%s.%d%s", roll, base, i, sl_ends[e]);
            snprintf (to, sizeof to, "%s/%s.%d%s", roll, base, i + 1, sl_ends[e]);
            if (i == job->cycle - 2 && sl_there (to) && unlink (to) < 0)
                return sl_fail (6, "cannot remove %s: %s", to, strerror (errno));
            if (sl_there (from) && (n = sl_move (from, to))) return n;
        }
    snprintf (from, sizeof from, "%s/%s.1", roll, base);
    if (sl_there (from) && (sl_dress (job, from) | sl_compress (job, from))) rc = 1;

    if (!job->dated) snprintf (to, sizeof to, "%s/%s.0", roll, base);
    else {
        char stamp[256];
        strftime (stamp, sizeof stamp, job->format, &tm);
        snprintf (to, sizeof to, "%s/%s.%.60s", roll, base, stamp);
    }
    if ((n = sl_move (file, to))) return n;
    if (job->touch || job->keep_as_is) {
        int fd = open (file, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, job->keep_as_is ? 0600 : 0666);
        /* The program that writes the log may have been faster. */
        if (fd < 0 && errno != EEXIST) rc = sl_fail (4, "cannot make %s: %s", file, strerror (errno));
        else if (job->keep_as_is) {
            if (fd >= 0 && (((st.st_uid != geteuid () || st.st_gid != getegid ()) && fchown (fd, st.st_uid, st.st_gid) < 0)
                            || fchmod (fd, st.st_mode & 07777) < 0))
                rc = sl_fail (1, "cannot give %s its owner and mode: %s", file, strerror (errno));
        } else if (sl_dress (job, file)) rc = 1;
        if (fd >= 0) close (fd);
    }
    if (sl_dress (job, to)) rc = 1;
    if (job->hook) {
        const char *leaf = strrchr (to, '/') + 1;
        char path[PATH_MAX + 70];
        if (job->roll && *job->roll == '/') snprintf (path, sizeof path, "%s", to);
        else snprintf (path, sizeof path, "%.*s/%s/%s", slash ? (int)(slash-file) : 1,
                       slash ? file : ".", job->roll ? job->roll : "", leaf);
        sl_hook (path, job->hook);
    }
    if (!job->quiet) {
        strftime (date, sizeof date, "%a %b %e %H:%M:%S %Z %Y", &tm);
        printf ("Rotated `%s' at %s.\n", file, date);
    }
    return rc;
}

static void
sl_usage (FILE *out)
{
    fputs ("Usage: savelog [-m mode] [-u user] [-g group] [-t] [-c cycle] [-p]\n             [-j] [-C] [-d] [-l] [-r rolldir] [-n] [-q] file ...\n"
           "Move FILE to FILE.0, FILE.0 to FILE.1.gz, FILE.1.gz to FILE.2.gz and so on.\n\n"
           "  -c CYCLE    keep so many copies, 7 without this, at least 2\n"
           "  -C          remove compressed copies with a higher number, too\n"
           "  -d          name the copy by the date and time instead of 0\n"
           "  -D FORMAT   the form of the date for -d\n"
           "  -j, -J, -l  compress with bzip2, with xz, not at all\n"
           "  -1 ... -9   how hard to compress\n"
           "  -m MODE, -u USER, -g GROUP  for the copy and a new FILE; as -t\n"
           "  -n          leave an empty FILE alone\n"
           "  -p          make a new FILE with the mode and owner of the old one\n"
           "  -q          print nothing\n"
           "  -r FOLDER   put the copies into FOLDER\n"
           "  -x SCRIPT   run SCRIPT with FILE set to the newest copy\n"
           "  -t          make a new, empty FILE\n", out);
}

int
savelog_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = { { NULL, 0, 0 } };
    struct sl_job job = { .cycle = 7, .level = 9, .program = "gzip", .format = "%Y%m%d%H%M%S",
                          .uid = (uid_t) -1, .gid = (gid_t) -1 };
    bos_getopt g;
    int c, rc = -1, level = 0, nomem;
    job.umask = umask (0);
    umask (job.umask);
    bos_getopt_init (&g, "savelog", "m:u:g:c:r:D:x:Cdhtlpnqj123456789J", longopts, list);
    g.no_hint = g.silent = g.short_only = g.posix = 1;
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1) {
        char *end;
        unsigned long id;
        switch (c) {
            case 'm':
                free (job.mode);
                if (!(job.mode = bos_mode_compile (g.optarg, &nomem))) rc = sl_fail (1, "'%s' is no mode", g.optarg);
                job.touch = 1;
                break;
            case 'u': {
                struct passwd *pw = getpwnam (g.optarg);
                errno = 0;
                id = strtoul (g.optarg, &end, 10);
                if (pw) job.uid = pw->pw_uid;
                else if (*g.optarg >= '0' && *g.optarg <= '9' && !*end && !errno && id < (uid_t) -1) job.uid = (uid_t) id;
                else rc = sl_fail (1, "there is no user '%s'", g.optarg);
                job.touch = 1;
                break;
            }
            case 'g': {
                struct group *gr = getgrnam (g.optarg);
                errno = 0;
                id = strtoul (g.optarg, &end, 10);
                if (gr) job.gid = gr->gr_gid;
                else if (*g.optarg >= '0' && *g.optarg <= '9' && !*end && !errno && id < (gid_t) -1) job.gid = (gid_t) id;
                else rc = sl_fail (1, "there is no group '%s'", g.optarg);
                job.touch = 1;
                break;
            }
            case 'c': {
                errno = 0;
                long cycle = strtol (g.optarg, &end, 10);
                if (!*g.optarg || *end || errno || cycle < 2 || cycle > 100000)
                    rc = sl_fail (2, "count must be at least 2");
                job.cycle = (int) cycle;
                break;
            }
            case 'x': job.hook = g.optarg; break;
            case 'r': job.roll = *g.optarg ? g.optarg : NULL; break;
            case 'D': job.format = g.optarg; break;
            case 'C': job.clean = 1; break;
            case 'd': job.dated = 1; break;
            case 't': job.touch = 1; break;
            case 'l': job.plain = 1; break;
            case 'p': job.keep_as_is = 1; break;
            case 'n': job.not_empty = 1; break;
            case 'q': job.quiet = 1; break;
            case 'j': job.program = "bzip2"; break;
            case 'J': job.program = "xz"; break;
            case 'h': sl_usage (stdout); rc = 0; break;
            case BOS_OPT_ERROR:
                fprintf (stderr, strchr ("mugcrDx", g.optopt) ? "No arg for -%c option\n" :
                         "Illegal option -%c\n", g.optopt);
                sl_usage (stdout);
                rc = 1;
                break;
            default: level = c - '0'; break;
        }
    }
    if (rc < 0) {
        /* xz chooses by itself. */
        job.level = level ? level : strcmp (job.program, "xz") ? 9 : 0;
        if (*job.format == '+') job.format++;
        rc = 0;
        for (int i = 0; i < g.noperands; i++) {
            int status = sl_file (&job, g.operands[i]);
            if (status) rc = status;
        }
    }
    free (job.mode);
    bos_getopt_free (&g);
    return rc;
}

char *savelog_doc[] = {
    "Put log files aside and keep some older copies of each.",
    "",
    "FILE is moved to FILE.0, FILE.0 to FILE.1.gz, FILE.1.gz to FILE.2.gz and so on.",
    "",
    "  -c CYCLE    keep so many copies, 7 without this, at least 2",
    "  -C          remove compressed copies with a higher number, too",
    "  -d          name the copy by the date and time instead of 0",
    "  -D FORMAT   the form of the date for -d, as for date",
    "  -j, -J, -l  compress with bzip2, with xz, not at all",
    "  -1 ... -9   how hard to compress; 9 without this, xz chooses by itself",
    "  -m MODE     the mode of the copy and of a new FILE; as -t",
    "  -u USER, -g GROUP  their owner and group; as -t",
    "  -n          leave an empty FILE alone",
    "  -p          make a new FILE with the mode and owner of the old one",
    "  -q          print nothing",
    "  -r FOLDER   put the copies into FOLDER, seen from the folder of FILE",
    "  -t          make a new, empty FILE",
    "",
    "FILE.0 is not compressed, since a program may still be writing to it. No copy",
    "is written over: with -d, FILE stays when there is one with that date.",
    "",
    "Exit status: 0; 1 for wrong use and when a copy could not be compressed or",
    "changed; 2 for a wrong CYCLE; 3 when FILE is no regular file; 4 to 7 when",
    "something could not be made, moved or written.",
    (char *) NULL
};

struct builtin savelog_struct = {
    "savelog", savelog_builtin, BUILTIN_ENABLED, savelog_doc, "savelog [OPTION]... FILE...", 0
};
