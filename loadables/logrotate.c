/* SPDX-License-Identifier: MIT */
/* logrotate: give old log files other names, compress them and remove the
   oldest. Written for bash-os from logrotate(8), logrotate.conf(5) and the
   observed behaviour of logrotate 3.22. The configuration is read by
   lr_read, lr_consider decides about each log, lr_rotate_set does the work. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include "bos-gnu-help.h"
#include <ctype.h>
#include <dirent.h>
#include <fnmatch.h>
#include <glob.h>
#include <grp.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <pwd.h>
#include <time.h>
#include <sys/file.h>
#include <sys/time.h>
#include <sys/xattr.h>

enum { LR_FAILED = 1, LR_USAGE = 2, LR_LOCKED = 3, LR_DAY = 86400, LR_YEAR = 365 * LR_DAY };
enum lr_when { LR_SIZE, LR_HOURLY, LR_DAILY, LR_WEEKLY, LR_MONTHLY, LR_YEARLY };
enum lr_script { LR_FIRST, LR_PRE, LR_POST, LR_LAST, LR_REMOVE, LR_SCRIPTS };

static const char *const lr_when_names[] = { "size", "hourly", "daily", "weekly", "monthly", "yearly" };
static const char *const lr_script_words[] = { "firstaction", "prerotate", "postrotate", "lastaction", "preremove" };
static const char *const lr_script_names[] = { "first action", "prerotate", "postrotate", "last action", "preremove" };

/* How new files are made: what is -1 is taken from the old one. */
struct lr_owner { int mode; uid_t uid; gid_t gid; };

struct lr_rules {
    enum lr_when when;
    int weekday, when_set;
    int64_t size, minsize, maxsize;
    long count, start, minage, maxage, shredcycles;
    int compress, delay, copy, copytruncate, renamecopy, create, createolddir, ifempty, missingok, hardlinks;
    int dateext, yesterday, hourago, mailfirst, shared, shred, su;
    struct lr_owner owner, folder;
    uid_t uid;
    gid_t gid;
    const char *compresscmd, *compressext, *compressoptions, *uncompresscmd;
    const char *extension, *addextension, *olddir, *dateformat, *mail;
    const char *scripts[LR_SCRIPTS];
};

struct lr_set {
    struct lr_rules rules;
    char *pattern;
    char **files, **olddirs;
    size_t count;
};

struct lr_state { char *name; struct tm last; int used; };

static struct lr_set *lr_sets;
static size_t lr_set_count;
static struct lr_state *lr_states;
static size_t lr_state_count;
static char **lr_taboo;
static size_t lr_taboo_count;
static int lr_debug, lr_verbose, lr_force, lr_duplicates_fine;
static const char *lr_mail_command = "/usr/bin/mail";
static FILE *lr_log;
static time_t lr_time;
static struct tm lr_now;

/* ---- messages ---- */

__attribute__ ((format (printf, 2, 0))) static void
lr_tell (const char *kind, const char *form, va_list args)
{
    va_list again;
    va_copy (again, args);
    fputs (kind, stderr);
    vfprintf (stderr, form, args);
    fflush (stderr);
    if (lr_log) {
        fputs (kind, lr_log);
        vfprintf (lr_log, form, again);
        fflush (lr_log);
    }
    va_end (again);
}

__attribute__ ((format (printf, 1, 2))) static int
lr_error (const char *form, ...)
{
    va_list args;
    va_start (args, form);
    lr_tell ("error: ", form, args);
    va_end (args);
    return LR_FAILED;
}

__attribute__ ((format (printf, 1, 2))) static void
lr_warn (const char *form, ...)
{
    va_list args;
    va_start (args, form);
    lr_tell ("warning: ", form, args);
    va_end (args);
}

/* What is said with -v. */
__attribute__ ((format (printf, 1, 2))) static void
lr_say (const char *form, ...)
{
    if (!lr_verbose)
        return;
    va_list args;
    va_start (args, form);
    lr_tell ("", form, args);
    va_end (args);
}

__attribute__ ((format (printf, 1, 2))) static char *
lr_text (const char *form, ...)
{
    char *text;
    va_list args;
    va_start (args, form);
    if (vasprintf (&text, form, args) < 0)
        mu_die (LR_FAILED, "logrotate: %s", strerror (ENOMEM));
    va_end (args);
    return text;
}

static void *
lr_more (void *list, size_t count, size_t size)
{
    return count & (count - 1) ? list : xrealloc (list, (count ? count * 2 : 1) * size);
}

/* ---- users ---- */

static int
lr_user (const char *name, uid_t *uid)
{
    char *end;
    struct passwd *who = getpwnam (name);
    if (!who && isdigit ((unsigned char) *name)) {
        unsigned long n = strtoul (name, &end, 10);
        who = *end ? NULL : getpwuid (n);
    }
    *uid = who ? who->pw_uid : 0;
    return who != NULL;
}

static int
lr_group (const char *name, gid_t *gid)
{
    char *end;
    struct group *which = getgrnam (name);
    if (!which && isdigit ((unsigned char) *name)) {
        unsigned long n = strtoul (name, &end, 10);
        which = *end ? NULL : getgrgid (n);
    }
    *gid = which ? which->gr_gid : 0;
    return which != NULL;
}

static uid_t lr_own_uid;
static gid_t lr_own_gid;
static gid_t lr_own_groups[NGROUPS_MAX];
static int lr_own_group_count;

/* Act as UID and GID, or as before. */
static int
lr_become (uid_t uid, gid_t gid)
{
    uid_t was = geteuid ();
    gid_t was_in = getegid ();
    if (was == uid && was_in == gid)
        return 0;
    lr_say ("switching euid from %u to %u and egid from %u to %u (pid %d)\n", was, uid, was_in, gid, (int) getpid ());
    if (was && seteuid (0) < 0)
        return lr_error ("error switching euid from %u to %u: %s\n", was, uid, strerror (errno));
    int home = uid == lr_own_uid && gid == lr_own_gid;
    if (!lr_own_uid && setgroups (home ? lr_own_group_count : 1, home ? lr_own_groups : &gid) < 0)
        return lr_error ("error switching groups: %s\n", strerror (errno));
    if (setegid (gid) < 0 || seteuid (uid) < 0)
        return lr_error ("error switching euid from %u to %u and egid from %u to %u: %s\n", was, uid, was_in, gid,
                         strerror (errno));
    return 0;
}

/* For a program that works on the logs: be that user for good. */
static void
lr_become_for_good (void)
{
    uid_t uid = geteuid ();
    gid_t gid = getegid ();
    if (uid == getuid () && gid == getgid ())
        return;
    lr_say ("switching uid to %u and gid to %u permanently (pid %d)\n", uid, gid, (int) getpid ());
    if (seteuid (0) < 0 || setgid (gid) < 0 || setuid (uid) < 0) {
        lr_error ("error switching uid to %u and gid to %u: %s\n", uid, gid, strerror (errno));
        _exit (LR_FAILED);
    }
}

/* ---- programs ---- */

/* Become PROGRAM. A path of the usual folders that is not there is one of
   this shell's own commands. */
static void
lr_exec (char **argv)
{
    bos_pipe_as_given ();
    bos_exec_program (argv[0], argv, export_env, 1);
    int why = errno;
    const char *name = strrchr (argv[0], '/');
    if (why == ENOENT && name && (!strncmp (argv[0], "/bin/", 5) || !strncmp (argv[0], "/usr/bin/", 9)))
        bos_run_program (name + 1, argv, NULL);
    errno = why;
}

static int
lr_wait (pid_t pid)
{
    int status;
    while (waitpid (pid, &status, 0) < 0)
        if (errno != EINTR)
            return -1;
    return status;
}

/* Run a script of the configuration with $1 and $2. */
static int
lr_script (const struct lr_set *set, enum lr_script which, const char *first, const char *second)
{
    const char *text = set->rules.scripts[which];
    lr_say ("running %s script\n", lr_script_names[which]);
    if (lr_debug) {
        lr_say ("running script with arg%s %s%s%s: \"\n%s\"\n", second ? "s" : "", first, second ? " " : "",
                second ? second : "", text);
        return 0;
    }
    pid_t pid = mu_fork ();
    if (!pid) {
        if (lr_become (lr_own_uid, lr_own_gid))
            _exit (LR_FAILED);
        bos_pipe_as_given ();
        execle ("/bin/sh", "sh", "-c", text, "logrotate_script", first, second, (char *) NULL, export_env);
        execle ("/proc/self/exe", "bash", "--posix", "-c", text, "logrotate_script", first, second, (char *) NULL,
                export_env);
        _exit (127);
    }
    return lr_wait (pid) != 0;
}

/* The words of TEXT with quotes and backslashes resolved. */
static char **
lr_words (const char *text, int *count)
{
    char **words = NULL;
    int n = 0;
    while (*text) {
        while (isspace ((unsigned char) *text))
            text++;
        if (!*text)
            break;
        char *word = xmalloc (strlen (text) + 1), *to = word, quote = 0;
        for (; *text && (quote || !isspace ((unsigned char) *text)); text++) {
            if (quote ? *text == quote : *text == '"' || *text == '\'') {
                quote = quote ? 0 : *text;
                continue;
            }
            if (*text == '\\' && text[1] && (!quote || text[1] == quote || text[1] == '\\'))
                text++;
            *to++ = *text;
        }
        *to = 0;
        words = xrealloc (words, (n + 2) * sizeof *words);
        words[n++] = word;
    }
    if (!words)
        words = xmalloc (sizeof *words);
    words[n] = NULL;
    *count = n;
    return words;
}

/* ---- the state file ---- */

static struct lr_state *
lr_find_state (const char *name)
{
    for (size_t i = 0; i < lr_state_count; i++)
        if (!strcmp (lr_states[i].name, name))
            return &lr_states[i];
    lr_states = lr_more (lr_states, lr_state_count, sizeof *lr_states);
    struct lr_state *s = &lr_states[lr_state_count++];
    s->name = savestring (name);
    s->last = lr_now;
    s->used = 0;
    return s;
}

static int
lr_read_state (const char *file)
{
    char *line = NULL;
    size_t room = 0;
    int number = 1, status = 0;
    lr_say ("Reading state from file: %s\n", file);
    FILE *in = fopen (file, "re");
    if (!in) {
        if (errno != ENOENT)
            return lr_error ("error opening state file %s: %s\n", file, strerror (errno));
        lr_say ("state file %s does not exist\n", file);
        return 0;
    }
    if (getline (&line, &room, in) < 0)
        goto done;
    if (strcmp (line, "logrotate state -- version 1\n") && strcmp (line, "logrotate state -- version 2\n")) {
        status = lr_error ("bad top line in state file %s\n", file);
        goto done;
    }
    while (!status && getline (&line, &room, in) >= 0) {
        int count, part[6] = { 0 };
        number++;
        char **words = lr_words (line, &count);
        if (!count)
            continue;
        int got = count == 2 ? sscanf (words[1], "%d-%d-%d-%d:%d:%d", part, part + 1, part + 2, part + 3, part + 4,
                                       part + 5) : 0;
        if (got < 3) {
            status = lr_error ("bad line %d in state file %s\n", number, file);
            break;
        }
        static const struct { const char *name; int least, most; } limits[] = {
            { "year", 1900, 2100 }, { "month", 1, 12 }, { "day", 1, 31 },
            { "hour", 0, 23 }, { "minute", 0, 59 }, { "second", 0, 59 }
        };
        for (int i = 0; i < 6 && !status; i++)
            if (part[i] < limits[i].least || part[i] > limits[i].most)
                status = lr_error ("bad %s %d for file %s in state file %s\n", limits[i].name, part[i], words[0], file);
        if (status)
            break;
        struct lr_state *s = lr_find_state (words[0]);
        memset (&s->last, 0, sizeof s->last);
        s->last.tm_year = part[0] - 1900;
        s->last.tm_mon = part[1] - 1;
        s->last.tm_mday = part[2];
        s->last.tm_hour = part[3];
        s->last.tm_min = part[4];
        s->last.tm_sec = part[5];
        s->last.tm_isdst = -1;
        mktime (&s->last);
    }
done:
    free (line);
    fclose (in);
    return status;
}

static int
lr_write_state (const char *file)
{
    struct stat old;
    if (stat (file, &old) < 0)
        return lr_error ("error stating %s: %s\n", file, strerror (errno));
    if (!S_ISREG (old.st_mode))
        return lr_error ("not writing state to %s because it is not a regular file\n", file);
    char *other = lr_text ("%s.tmp", file);
    if (unlink (other) < 0 && errno != ENOENT)
        return lr_error ("error removing old temporary state file %s: %s\n", other, strerror (errno));
    int fd = open (other, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    FILE *out = fd < 0 ? NULL : fdopen (fd, "w");
    if (!out)
        return lr_error ("error creating temp state file %s: %s\n", other, strerror (errno));
    if ((old.st_uid != geteuid () || old.st_gid != getegid ()) && fchown (fd, old.st_uid, old.st_gid) < 0)
        lr_error ("error setting owner of temp state file %s: %s\n", other, strerror (errno));
    fchmod (fd, old.st_mode & 0770);       /* or anybody could lock it */
    fputs ("logrotate state -- version 2\n", out);
    for (size_t i = 0; i < lr_state_count; i++) {
        struct lr_state *s = &lr_states[i];
        struct tm t = s->last;
        if (!s->used && difftime (lr_time, mktime (&t)) > LR_YEAR) {
            lr_say ("Removing %s from state file, because it does not exist and has not been rotated for one year\n",
                    s->name);
            continue;
        }
        putc ('"', out);
        for (const char *p = s->name; *p; p++) {
            if (*p == '"' || *p == '\\')
                putc ('\\', out);
            putc (*p, out);
        }
        fprintf (out, "\" %d-%d-%d-%d:%d:%d\n", s->last.tm_year + 1900, s->last.tm_mon + 1, s->last.tm_mday,
                 s->last.tm_hour, s->last.tm_min, s->last.tm_sec);
    }
    int bad = ferror (out) || fflush (out) || fsync (fd) < 0;
    int why = errno;
    if (fclose (out) || bad) {
        unlink (other);
        return lr_error ("error writing temp state file %s: %s\n", other, strerror (bad ? why : errno));
    }
    if (rename (other, file) < 0) {
        lr_error ("error renaming temp state file %s to %s: %s\n", other, file, strerror (errno));
        unlink (other);
        return LR_FAILED;
    }
    return 0;
}

/* Only one logrotate at a time works with a state file. */
static int
lr_lock_state (const char *file, int skip, int wait)
{
    int fd = open (file, O_RDWR | O_CLOEXEC);
    if (fd < 0 && errno == ENOENT) {
        lr_say ("Creating stub state file: %s\n", file);
        fd = open (file, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd < 0)
            return lr_error ("error creating stub state file %s: %s\n", file, strerror (errno));
    } else if (fd < 0)
        return lr_error ("error opening state file %s: %s\n", file, strerror (errno));
    if (skip) {
        lr_say ("Skip locking state file %s\n", file);
        close (fd);
        return 0;
    }
    struct stat s;
    if (!fstat (fd, &s) && s.st_mode & S_IROTH) {
        lr_warn ("state file %s is world-readable and thus can be locked from other unprivileged users. "
                 "Skipping lock acquisition...\n", file);
        close (fd);
        return 0;
    }
    if (flock (fd, LOCK_EX | (wait ? 0 : LOCK_NB)) < 0) {
        if (errno != EWOULDBLOCK)
            return lr_error ("error acquiring lock on state file %s: %s\n", file, strerror (errno));
        lr_error ("state file %s is already locked\n"
                  "logrotate does not support parallel execution on the same set of logfiles.\n", file);
        return LR_FAILED;
    }
    lr_say ("acquired lock on state file %s\n", file);
    return 0;                           /* held until the end */
}

/* ---- the configuration ---- */

struct lr_reader {
    const char *file;
    char *at, *end;                     /* the text */
    int line;
    int lost;                           /* the next line is no longer looked at */
};

static int lr_include (const char *path, struct lr_rules *rules, int depth);

/* The rest of the line without spaces around it. NULL when there is none and
   it is needed, as WHAT; the next line then belongs to the wrong one. */
static char *
lr_value (struct lr_reader *r, const char *what)
{
    while (r->at < r->end && (*r->at == ' ' || *r->at == '\t' || *r->at == '='))
        r->at++;
    char *from = r->at;
    while (r->at < r->end && *r->at != '\n')
        r->at++;
    char *to = r->at;
    while (to > from && isspace ((unsigned char) to[-1]))
        to--;
    if (to == from && what) {
        lr_error ("%s:%d argument expected after %s\n", r->file, r->line, what);
        r->lost = 1;
        return NULL;
    }
    char *text = xmalloc (to - from + 1);
    memcpy (text, from, to - from);
    text[to - from] = 0;
    return text;
}

/* A whole number of at least LEAST; 0 when TEXT is none. */
static int
lr_number (const char *text, long least, long *to)
{
    char *end;
    if (!text)
        return 0;
    errno = 0;
    *to = strtol (text, &end, 0);
    return end != text && !*end && *to >= least;
}

static int
lr_bytes (struct lr_reader *r, const char *word, int64_t *to)
{
    char *text = lr_value (r, NULL), *end;
    size_t n = strlen (text);
    int64_t unit = 1;
    if (!n) {
        lr_error ("%s:%d argument expected after %s\n", r->file, r->line, word);
        return 1;
    }
    if (!isdigit ((unsigned char) text[n - 1])) {
        static const char units[] = "kMG";
        const char *which = strchr (units, text[n - 1]);
        if (!which) {
            lr_error ("%s:%d unknown unit '%c'\n", r->file, r->line, text[n - 1]);
            return 0;
        }
        unit = (int64_t) 1 << (10 * (which - units + 1));
        text[n - 1] = 0;
    }
    errno = 0;
    *to = strtoll (text, &end, 0);
    if (errno || end == text || *end || *to < 0 || *to > INT64_MAX / unit) {
        lr_error ("%s:%d bad size '%s'\n", r->file, r->line, text);
        return 0;
    }
    *to *= unit;
    return 1;
}

/* [MODE] [USER GROUP] after WORD. */
static int
lr_read_owner (struct lr_reader *r, const char *word, struct lr_owner *o)
{
    int count, i = 0;
    char **words = lr_words (lr_value (r, NULL), &count), *end;
    o->mode = -1;
    o->uid = (uid_t) -1;
    o->gid = (gid_t) -1;
    if (count > 3) {
        lr_error ("%s:%d extra arguments for %s\n", r->file, r->line, word);
        return 0;
    }
    if (count > 1) {
        char **who = words + count - 2;
        if (!lr_group (who[1], &o->gid)) {
            lr_error ("%s:%d unknown group '%s'\n", r->file, r->line, who[1]);
            return 0;
        }
        if (!lr_user (who[0], &o->uid)) {
            lr_error ("%s:%d unknown user '%s'\n", r->file, r->line, who[0]);
            return 0;
        }
    }
    if (count & 1) {
        unsigned long mode = strtoul (words[i], &end, 8);
        if (*end || end == words[i] || mode > 07777) {
            lr_error ("%s:%d invalid mode '%s'\n", r->file, r->line, words[i]);
            return 0;
        }
        o->mode = mode;
    }
    return 1;
}

static void
lr_add_taboo (const char *before, const char *text)
{
    lr_taboo = lr_more (lr_taboo, lr_taboo_count, sizeof *lr_taboo);
    lr_taboo[lr_taboo_count++] = lr_text ("%s%s", before, text);
}

static void
lr_set_when (struct lr_rules *rules, enum lr_when when)
{
    if (rules->when_set && rules->when != when)
        lr_say ("note: '%s' overrides previously specified '%s'\n", lr_when_names[when], lr_when_names[rules->when]);
    rules->when = when;
    rules->when_set = 1;
}

/* What compresses with this program puts at the end of the name. */
static const char *
lr_usual_ending (const char *program)
{
    static const char *const known[][2] = {
        { "bzip2", ".bz2" }, { "compress", ".Z" }, { "xz", ".xz" }, { "zstd", ".zst" }, { "lz4", ".lz4" }
    };
    const char *name = strrchr (program, '/');
    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (!strcmp (name ? name + 1 : program, known[i][0]))
            return known[i][1];
    return NULL;
}

enum lr_result { LR_GOOD, LR_WRONG, LR_STOP };  /* LR_WRONG: leave out the log, LR_STOP: the file */

/* The directive WORD, whose arguments are next. INSIDE a log's braces. */
static enum lr_result
lr_directive (struct lr_reader *r, const char *word, struct lr_rules *rules, int inside, int *status, int depth)
{
    static const struct { const char *name; size_t at; int on; } switches[] = {
#define LR_SWITCH(name, field, on) { name, offsetof (struct lr_rules, field), on }
        LR_SWITCH ("compress", compress, 1), LR_SWITCH ("nocompress", compress, 0),
        LR_SWITCH ("delaycompress", delay, 1), LR_SWITCH ("nodelaycompress", delay, 0),
        LR_SWITCH ("copy", copy, 1), LR_SWITCH ("nocopy", copy, 0),
        LR_SWITCH ("copytruncate", copytruncate, 1), LR_SWITCH ("nocopytruncate", copytruncate, 0),
        LR_SWITCH ("renamecopy", renamecopy, 1), LR_SWITCH ("norenamecopy", renamecopy, 0),
        LR_SWITCH ("nocreate", create, 0), LR_SWITCH ("nocreateolddir", createolddir, 0),
        LR_SWITCH ("ifempty", ifempty, 1), LR_SWITCH ("notifempty", ifempty, 0),
        LR_SWITCH ("missingok", missingok, 1), LR_SWITCH ("nomissingok", missingok, 0),
        LR_SWITCH ("allowhardlink", hardlinks, 1), LR_SWITCH ("noallowhardlink", hardlinks, 0),
        LR_SWITCH ("dateext", dateext, 1), LR_SWITCH ("nodateext", dateext, 0),
        LR_SWITCH ("dateyesterday", yesterday, 1), LR_SWITCH ("datehourago", hourago, 1),
        LR_SWITCH ("mailfirst", mailfirst, 1), LR_SWITCH ("maillast", mailfirst, 0),
        LR_SWITCH ("sharedscripts", shared, 1), LR_SWITCH ("nosharedscripts", shared, 0),
        LR_SWITCH ("shred", shred, 1), LR_SWITCH ("noshred", shred, 0),
#undef LR_SWITCH
    };
    char *text;
    long n;

    for (size_t i = 0; i < sizeof switches / sizeof *switches; i++)
        if (!strcmp (word, switches[i].name)) {
            *(int *) ((char *) rules + switches[i].at) = switches[i].on;
            return LR_GOOD;
        }
    for (int i = LR_HOURLY; i <= LR_YEARLY; i++)
        if (!strcmp (word, lr_when_names[i])) {
            if (i == LR_WEEKLY) {
                char *from = r->at;
                text = lr_value (r, NULL);
                rules->weekday = 0;
                if (*text && (!isdigit ((unsigned char) *text) || text[1] || *text > '7')) {
                    lr_error ("%s:%d bad weekly directive '%.*s'\n", r->file, r->line, (int) (r->at - from), from);
                    return LR_STOP;
                }
                if (*text)
                    rules->weekday = *text - '0';
            }
            lr_set_when (rules, i);
            return LR_GOOD;
        }
    for (int i = 0; i < LR_SCRIPTS; i++)
        if (!strcmp (word, lr_script_words[i])) {
            char *from = r->at;
            for (char *line = memchr (from, '\n', r->end - from); line; line = memchr (line, '\n', r->end - line)) {
                char *first = ++line;
                r->line++;
                while (first < r->end && (*first == ' ' || *first == '\t'))
                    first++;
                if (r->end - first >= 9 && !memcmp (first, "endscript", 9)
                    && (first + 9 == r->end || isspace ((unsigned char) first[9]))) {
                    rules->scripts[i] = lr_text ("%.*s", (int) (line - from), from);
                    r->at = first + 9;
                    return LR_GOOD;
                }
            }
            lr_error ("%s:prerotate, postrotate or preremove without endscript\n", r->file);
            r->at = r->end;
            return LR_STOP;
        }

    static const struct { const char *name; size_t at; const char *what, *wrong; long least; } numbers[] = {
        { "rotate", offsetof (struct lr_rules, count), "rotate count", "rotation count", -1 },
        { "start", offsetof (struct lr_rules, start), "start count", "start count", 0 },
        { "minage", offsetof (struct lr_rules, minage), "minage count", "minimum age", 0 },
        { "maxage", offsetof (struct lr_rules, maxage), "maxage count", "maximum age", 0 },
        { "shredcycles", offsetof (struct lr_rules, shredcycles), "shred cycles", "shred cycles", 0 },
    };
    for (size_t i = 0; i < sizeof numbers / sizeof *numbers; i++)
        if (!strcmp (word, numbers[i].name)) {
            if (!(text = lr_value (r, numbers[i].what)))
                return LR_WRONG;
            int good = lr_number (text, numbers[i].least, &n);
            *(long *) ((char *) rules + numbers[i].at) = n;
            if (!good) {
                lr_error ("%s:%d bad %s '%s'\n", r->file, r->line, numbers[i].wrong, text);
                return LR_WRONG;
            }
            return LR_GOOD;
        }

    if (!strcmp (word, "size") || !strcmp (word, "minsize") || !strcmp (word, "maxsize")) {
        int64_t bytes = -1;
        if (!lr_bytes (r, word, &bytes))
            return LR_WRONG;
        if (bytes < 0)
            return LR_GOOD;
        *(*word == 's' ? &rules->size : word[1] == 'i' ? &rules->minsize : &rules->maxsize) = bytes;
        if (*word == 's')
            lr_set_when (rules, LR_SIZE);
        return LR_GOOD;
    }
    if (!strcmp (word, "create") || !strcmp (word, "createolddir")) {
        int folder = word[6] != 0;
        *(folder ? &rules->createolddir : &rules->create) = 1;
        return lr_read_owner (r, word, folder ? &rules->folder : &rules->owner) ? LR_GOOD : LR_WRONG;
    }
    if (!strcmp (word, "su")) {
        int count;
        char **words = lr_words (lr_value (r, NULL), &count);
        if (!count)
            lr_error ("%s:%d no user for su\n", r->file, r->line);
        else if (count > 2)
            lr_error ("%s:%d extra arguments for su\n", r->file, r->line);
        else if (count > 1 && !lr_group (words[1], &rules->gid))
            lr_error ("%s:%d unknown group '%s'\n", r->file, r->line, words[1]);
        else if (!lr_user (words[0], &rules->uid))
            lr_error ("%s:%d unknown user '%s'\n", r->file, r->line, words[0]);
        else if (count < 2)
            lr_error ("%s:%d no group for su\n", r->file, r->line);
        else {
            rules->su = 1;
            return LR_GOOD;
        }
        return LR_WRONG;
    }
    if (!strcmp (word, "extension") || !strcmp (word, "addextension")) {
        if (!(text = lr_value (r, *word == 'e' ? "extension name" : "addextension name")))
            return LR_WRONG;
        *(*word == 'e' ? &rules->extension : &rules->addextension) = text;
        lr_say ("%s is now %s\n", word, text);
        return LR_GOOD;
    }
    if (!strcmp (word, "compressext") || !strcmp (word, "compresscmd") || !strcmp (word, "uncompresscmd")
        || !strcmp (word, "olddir")) {
        int ending = !strcmp (word, "compressext"), un = *word == 'u', folder = *word == 'o';
        const char *what = ending ? "compress-ext" : un ? "uncompress" : folder ? "olddir" : "compress";
        if (!(text = lr_value (r, what)))
            return LR_WRONG;
        if (strpbrk (text, " \t") || (folder && *text == '-')) {
            lr_error ("%s:%d bad %s path %s\n", r->file, r->line, what, text);
            return LR_WRONG;
        }
        *(ending ? &rules->compressext : un ? &rules->uncompresscmd : folder ? &rules->olddir : &rules->compresscmd)
            = text;
        lr_say ("%s is now %s\n", ending ? "compress_ext" : un ? "uncompress_prog" : folder ? "olddir"
                : "compress_prog", text);
        if (!ending && !un && !folder && lr_usual_ending (text)) {
            rules->compressext = lr_usual_ending (text);
            lr_say ("compress_ext was changed to %s\n", rules->compressext);
        }
        return LR_GOOD;
    }
    if (!strcmp (word, "compressoptions")) {
        text = lr_value (r, NULL);
        if (!*text) {
            lr_error ("%s:%d invalid compression options\n", r->file, r->line);
            return LR_WRONG;
        }
        rules->compressoptions = text;
        lr_say ("compress_options is now  %s\n", text);
        return LR_GOOD;
    }
    if (!strcmp (word, "dateformat")) {
        text = lr_value (r, NULL);
        if (*text)
            rules->dateformat = text;
        else
            lr_error ("%s:%d argument expected after dateformat\n", r->file, r->line);
        return LR_GOOD;
    }
    if (!strcmp (word, "mail")) {
        if (!(text = lr_value (r, "mail")))
            return LR_WRONG;
        if (strpbrk (text, " \t")) {
            lr_error ("%s:%d bad mail address  %s\n", r->file, r->line, text);
            return LR_WRONG;
        }
        rules->mail = text;
        return LR_GOOD;
    }
    if (!strcmp (word, "nomail") || !strcmp (word, "noolddir")) {
        *(word[2] == 'm' ? &rules->mail : &rules->olddir) = NULL;
        return LR_GOOD;
    }
    if (!strcmp (word, "ignoreduplicates")) {
        lr_duplicates_fine = 1;
        return LR_GOOD;
    }
    if (!strcmp (word, "errors")) {
        lr_warn ("%s: %d: the errors directive is deprecated and no longer used.\n", r->file, r->line);
        return LR_GOOD;
    }
    if (!strcmp (word, "tabooext") || !strcmp (word, "taboopat")) {
        text = lr_value (r, NULL);
        if (inside) {
            lr_error ("%s:%d %s may not appear inside of log file definition\n", r->file, r->line, word);
            return LR_WRONG;
        }
        if (*text == '+')
            text++;
        else
            lr_taboo_count = 0;
        for (char *part = strtok (text, ", \t"); part; part = strtok (NULL, ", \t"))
            lr_add_taboo (word[5] == 'e' ? "*" : "", part);
        return LR_GOOD;
    }
    if (!strcmp (word, "include")) {
        if (!(text = lr_value (r, "include")))
            return LR_WRONG;
        lr_say ("including %s\n", text);
        *status |= depth > 20 ? lr_error ("%s:%d include nesting too deep\n", r->file, r->line)
                              : lr_include (text, rules, depth + 1);
        return LR_GOOD;
    }
    lr_warn ("%s:%d unknown option '%s' -- ignoring line\n", r->file, r->line, word);
    lr_value (r, NULL);
    return LR_GOOD;
}

/* The files that the PATTERN of a new set stands for. */
static int
lr_find_files (struct lr_reader *r, struct lr_set *set)
{
    int count, status = 0;
    char **words = lr_words (set->pattern, &count);
    for (int i = 0; i < count; i++) {
        glob_t found = { 0 };
        int none = glob (words[i], 0, NULL, &found);
        char *itself[] = { words[i] };
        if (none == GLOB_ABORTED || none == GLOB_NOSPACE) {
            status = lr_error ("%s:%d glob failed for %s: %s\n", r->file, r->line, words[i], strerror (errno));
            continue;
        }
        size_t n = none ? 1 : found.gl_pathc;
        char **names = none ? itself : found.gl_pathv;
        for (size_t k = 0; k < n; k++) {
            struct stat s;
            if (!lstat (names[k], &s) && S_ISDIR (s.st_mode))
                continue;
            int twice = 0;
            for (size_t j = 0; j < lr_set_count && !twice; j++)
                for (size_t m = 0; m < lr_sets[j].count && !twice; m++)
                    twice = !strcmp (lr_sets[j].files[m], names[k]);
            if (twice && lr_duplicates_fine) {
                lr_say ("%s:%d ignore duplicate log entry for %s\n", r->file, r->line, names[k]);
                continue;
            }
            if (twice) {
                status = lr_error ("%s:%d duplicate log entry for %s\n", r->file, r->line, names[k]);
                continue;
            }
            set->files = lr_more (set->files, set->count, sizeof *set->files);
            set->files[set->count++] = savestring (names[k]);
        }
    }
    return status;
}

static char *
lr_folder_of (const char *file)
{
    const char *slash = strrchr (file, '/');
    return !slash ? savestring (".") : slash == file ? savestring ("/") : lr_text ("%.*s", (int) (slash - file), file);
}

/* Where the old files of FILE go. */
static char *
lr_old_folder (const struct lr_rules *rules, const char *file)
{
    char *folder = lr_folder_of (file);
    if (!rules->olddir)
        return folder;
    return *rules->olddir == '/' ? savestring (rules->olddir) : lr_text ("%s/%s", folder, rules->olddir);
}

static int
lr_make_folder (const char *folder, const struct lr_owner *o)
{
    mode_t mode = o->mode < 0 ? 0755 : o->mode;
    uid_t uid = o->uid == (uid_t) -1 ? geteuid () : o->uid;
    gid_t gid = o->gid == (gid_t) -1 ? getegid () : o->gid;
    lr_say ("creating new directory %s mode = 0%o uid = %u gid = %u\n", folder, mode, uid, gid);
    if (lr_debug)
        return 0;
    if (mkdir (folder, 0700) < 0)
        return lr_error ("error creating %s: %s\n", folder, strerror (errno));
    if (chown (folder, uid, gid) < 0)
        return lr_error ("error setting owner of %s to uid %u and gid %u: %s\n", folder, uid, gid, strerror (errno));
    if (chmod (folder, mode) < 0)
        return lr_error ("error setting mode of %s: %s\n", folder, strerror (errno));
    return 0;
}

/* Is there an olddir for each file of SET? */
static int
lr_check_folders (struct lr_reader *r, struct lr_set *set)
{
    struct lr_rules *rules = &set->rules;
    for (size_t i = 0; rules->olddir && i < set->count; i++) {
        struct stat here, there;
        char *folder = lr_folder_of (set->files[i]), *old = lr_old_folder (rules, set->files[i]);
        if (stat (folder, &here) < 0) {
            if (rules->missingok)
                continue;
            return lr_error ("%s:%d error verifying log file path %s: %s\n", r->file, r->line, folder, strerror (errno));
        }
        if (stat (old, &there) < 0) {
            if (errno != ENOENT || !rules->createolddir)
                return lr_error ("%s:%d error verifying olddir path %s: %s\n", r->file, r->line, old, strerror (errno));
            if (lr_make_folder (old, &rules->folder))
                return LR_FAILED;
            there = here;
        }
        if (!S_ISDIR (there.st_mode))
            return lr_error ("%s:%d olddir path %s is not a directory\n", r->file, r->line, old);
        if (here.st_dev != there.st_dev && !rules->copy && !rules->copytruncate && !rules->renamecopy)
            return lr_error ("%s:%d %s and %s are on different devices\n", r->file, r->line, folder, old);
    }
    return 0;
}

/* Leave out the set that is being read. */
static void
lr_drop_set (void)
{
    lr_say ("removing last 1 log configs\n");
    lr_set_count--;
}

/* Read the text of a configuration file. */
static int
lr_read_text (struct lr_reader *r, struct lr_rules *rules, int depth)
{
    static const char begins[] = "lines must begin with a keyword or a filename (possibly in double quotes)";
    int status = 0, inside = 0;
    while (r->at < r->end) {
        struct lr_set *set = inside ? &lr_sets[lr_set_count - 1] : NULL;
        enum lr_result result = LR_GOOD;
        char c = *r->at;
        if (isspace ((unsigned char) c) && c != '\r') {
            r->line += c == '\n';
            r->at++;
            continue;
        }
        if (c == '#') {
            while (r->at < r->end && *r->at != '\n')
                r->at++;
            continue;
        }
        if (isalpha ((unsigned char) c)) {
            char *from = r->at;
            while (r->at < r->end && isalpha ((unsigned char) *r->at))
                r->at++;
            char *word = lr_text ("%.*s", (int) (r->at - from), from);
            if (r->at < r->end && !isspace ((unsigned char) *r->at) && *r->at != '=') {
                lr_error ("%s:%d keyword '%s' not properly separated, found 0x%x\n", r->file, r->line, word,
                          (unsigned char) *r->at);
                result = LR_WRONG;
            } else
                result = lr_directive (r, word, set ? &set->rules : rules, inside, &status, depth);
        } else if (c == '/' || c == '"' || c == '\'' || c == '~') {
            if (inside) {
                lr_error ("%s:%d unexpected log filename\n", r->file, r->line);
                result = LR_WRONG;
            } else {
                /* all up to {, without lines that are comments */
                char *text = xmalloc (r->end - r->at + 1), *to = text;
                while (r->at < r->end && *r->at != '{') {
                    if (*r->at == '#' && r->at[-1] == '\n') {
                        while (r->at < r->end && *r->at != '\n')
                            r->at++;
                        continue;
                    }
                    r->line += *r->at == '\n';
                    *to++ = *r->at++;
                }
                while (to > text && isspace ((unsigned char) to[-1]))
                    to--;
                *to = 0;
                lr_sets = lr_more (lr_sets, lr_set_count, sizeof *lr_sets);
                set = &lr_sets[lr_set_count++];
                memset (set, 0, sizeof *set);
                set->rules = *rules;
                set->pattern = text;
                if (r->at == r->end) {
                    lr_error ("%s:%d missing '{' after log files definition\n", r->file, r->line - (r->at[-1] == '\n'));
                    lr_drop_set ();
                    return LR_FAILED;
                }
                r->at++;
                status |= lr_find_files (r, set);
                inside = 1;
            }
        } else if (c == '}') {
            r->at++;
            if (!inside) {
                lr_error ("%s:%d unexpected }\n", r->file, r->line);
                return LR_FAILED;
            }
            inside = 0;
            if (lr_check_folders (r, set)) {
                lr_drop_set ();
                return LR_FAILED;
            }
            int more = 0;
            for (; r->at < r->end && *r->at != '\n'; r->at++)
                more |= !isspace ((unsigned char) *r->at);
            if (more)
                lr_error ("%s:%d, unexpected text after }\n", r->file, r->line);
        } else {
            lr_error ("%s:%d %s\n", r->file, r->line, begins);
            result = LR_WRONG;
        }
        if (result == LR_GOOD)
            continue;
        if (result == LR_STOP || !inside) {
            if (inside)
                lr_drop_set ();
            return LR_FAILED;
        }
        while (r->lost && r->at < r->end && isspace ((unsigned char) *r->at))
            r->line += *r->at++ == '\n';
        int more = r->lost && r->at < r->end;
        r->lost = 0;
        while (r->at < r->end && *r->at != '\n')
            r->at++;
        if (r->at == r->end && !more)
            continue;
        status = lr_error ("found error in %s, skipping\n", lr_sets[lr_set_count - 1].pattern);
        while (r->at < r->end && *r->at != '}')
            r->line += *r->at++ == '\n';
        if (r->at < r->end) {
            r->at++;
            lr_drop_set ();
            inside = 0;
        }
    }
    return status;
}

/* Read the configuration file FILE; what it says of all logs stays in RULES. */
static int
lr_read (const char *file, struct lr_rules *rules, int depth)
{
    struct stat s;
    int fd = open (file, O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0 || fstat (fd, &s) < 0)
        return lr_error ("failed to open config file %s: %s\n", file, strerror (errno));
    int status = 0;
    if (!S_ISREG (s.st_mode))
        lr_say ("Ignoring %s because it's not a regular file.\n", file);
    else if (!lr_own_uid && s.st_mode & 07022
             && (lr_warn ("Potentially dangerous mode on %s: 0%o\n", file, s.st_mode & 07777), s.st_mode & 022))
        status = lr_error ("Ignoring %s because it is writable by group or others.\n", file);
    else if (!lr_own_uid && s.st_uid)
        status = lr_error ("Ignoring %s because the file owner is wrong (should be root or user with uid 0).\n", file);
    else if (!s.st_size)
        lr_say ("Ignoring %s because it's empty.\n", file);
    else {
        size_t n = 0, size = s.st_size;
        ssize_t got = 1;
        char *text = xmalloc (size + 1);
        while (n < size && (got = read (fd, text + n, size - n)) > 0)
            n += got;
        if (got < 0)
            status = lr_error ("Error reading config file %s: %s\n", file, strerror (errno));
        else {
            text[n] = 0;
            lr_say ("reading config file %s\n", file);
            struct lr_reader r = { file, text, text + n, 1, 0 };
            int set = rules->when_set;
            rules->when_set = 0;
            status = lr_read_text (&r, rules, depth);
            rules->when_set |= set;
        }
    }
    close (fd);
    return status;
}

static int
lr_by_name (const void *a, const void *b)
{
    return strcmp (*(char *const *) a, *(char *const *) b);
}

/* Read PATH, or the files of the folder PATH. */
static int
lr_include (const char *path, struct lr_rules *rules, int depth)
{
    struct stat s;
    if (stat (path, &s) < 0)
        return lr_error ("cannot stat %s: %s\n", path, strerror (errno));
    if (!S_ISDIR (s.st_mode))
        return lr_read (path, rules, depth);
    int here = open (".", O_RDONLY | O_DIRECTORY | O_CLOEXEC), status = 0;
    if (here < 0)
        return lr_error ("cannot open current directory: %s\n", strerror (errno));
    DIR *folder = opendir (path);
    if (!folder) {
        close (here);
        return lr_error ("cannot open directory %s: %s\n", path, strerror (errno));
    }
    char **names = NULL;
    size_t count = 0;
    for (struct dirent *e; (e = readdir (folder));) {
        const char *taboo = NULL;
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, ".."))
            continue;
        for (size_t i = 0; i < lr_taboo_count && !taboo; i++)
            if (!fnmatch (lr_taboo[i], e->d_name, FNM_PERIOD))
                taboo = lr_taboo[i];
        if (taboo) {
            lr_say ("Ignoring %s, because of %s pattern match\n", e->d_name, taboo);
            continue;
        }
        names = lr_more (names, count, sizeof *names);
        names[count++] = savestring (e->d_name);
    }
    if (count)
        qsort (names, count, sizeof *names, lr_by_name);
    if (fchdir (dirfd (folder)) < 0)
        status = lr_error ("error in chdir(\"%s\"): %s\n", path, strerror (errno));
    else
        for (size_t i = 0; i < count; i++)
            if (lr_read (names[i], rules, depth))
                status = lr_error ("found error in file %s, skipping\n", names[i]);
    closedir (folder);
    if (fchdir (here) < 0)
        status = lr_error ("cannot return to the directory before: %s\n", strerror (errno));
    close (here);
    return status;
}

/* ---- which logs ---- */

static const char *
lr_date (const struct tm *t)
{
    static char text[64];
    strftime (text, sizeof text, "%Y-%m-%d %H:%M", t);
    return text;
}

/* The number of the day of T, whatever the hour. */
static long
lr_day_of (const struct tm *t)
{
    struct tm noon = *t;
    noon.tm_hour = 12;
    noon.tm_min = noon.tm_sec = 0;
    noon.tm_isdst = -1;
    return timegm (&noon) / LR_DAY;
}

/* Is it time for a log that got a new name at LAST? If not, *WHY says so. */
static int
lr_due (const struct lr_rules *rules, const struct tm *last, char **why)
{
    const struct tm *now = &lr_now;
    int year = now->tm_year != last->tm_year, month = year || now->tm_mon != last->tm_mon;
    int day = month || now->tm_mday != last->tm_mday, hour = day || now->tm_hour != last->tm_hour, due = hour;
    static const char *const spans[] = { "", "an hour", "a day", "a week", "a month", "a year" };
    if (!hour) {
        *why = "log has already been rotated";
        return 0;
    }
    if (rules->when == LR_DAILY)
        due = day;
    else if (rules->when == LR_WEEKLY) {
        long days = lr_day_of (now) - lr_day_of (last);
        due = days >= 7 || (days >= 1 && now->tm_wday == rules->weekday);
    } else if (rules->when == LR_MONTHLY)
        due = month;
    else if (rules->when == LR_YEARLY)
        due = year;
    if (!due)
        *why = lr_text ("log has been rotated at %s, which is less than %s ago", lr_date (last), spans[rules->when]);
    return due;
}

/* Is log number I of SET to be rotated? *STATUS gets the errors. */
static int
lr_consider (struct lr_set *set, size_t i, int *status)
{
    const struct lr_rules *rules = &set->rules;
    const char *file = set->files[i];
    struct stat s;
    lr_say ("considering log %s\n", file);
    if (!geteuid () && !rules->su) {
        char *folder = lr_folder_of (file);
        if (stat (folder, &s) < 0) {
            if (errno != ENOENT || !rules->missingok)
                *status = lr_error ("stat of %s failed: %s\n", folder, strerror (errno));
            return 0;
        }
        if ((s.st_gid && s.st_mode & S_IWGRP) || s.st_mode & S_IWOTH) {
            *status = lr_error ("skipping \"%s\" because parent directory has insecure permissions (It's world "
                                "writable or writable by group which is not \"root\") Set \"su\" directive in config "
                                "file to tell logrotate which user/group should be used for rotation.\n", file);
            return 0;
        }
    }
    struct lr_state *state = lr_find_state (file);
    if (lstat (file, &s) < 0) {
        if (errno == ENOENT && rules->missingok)
            lr_say ("  log %s does not exist -- skipping\n", file);
        else
            *status = lr_error ("stat of %s failed: %s\n", file, strerror (errno));
        return 0;
    }
    state->used = 1;
    if (S_ISLNK (s.st_mode)) {
        lr_say ("  log %s is symbolic link. Rotation of symbolic links is not allowed to avoid security issues "
                "-- skipping.\n", file);
        return 0;
    }
    if (s.st_nlink > 1 && !rules->hardlinks) {
        lr_say ("  log %s has multiple (%lu) hard links. Rotation of files with multiple hard links is not allowed "
                "for %s -- skipping.\n", file, (unsigned long) s.st_nlink, set->pattern);
        return 0;
    }
    lr_say ("  Now: %s\n", lr_date (&lr_now));
    lr_say ("  Last rotated at %s\n", lr_date (&state->last));

    int due = 0;
    static const char no[] = "  log does not need rotating (%s)\n";
    char *why = "";
    struct tm last = state->last;
    if (difftime (mktime (&last), lr_time) > LR_DAY) {
        lr_error ("log %s last rotated in the future -- rotation forced\n", file);
        due = 1;
    } else if (lr_force || (rules->maxsize && s.st_size > rules->maxsize))
        due = 1;
    else if (rules->when == LR_SIZE) {
        due = s.st_size >= rules->size;
        why = "log size is below the 'size' threshold";
    } else {
        due = lr_due (rules, &state->last, &why);
        int small = due && rules->minsize && s.st_size < rules->minsize;
        int young = due && rules->minage && (lr_time - s.st_mtime) / LR_DAY < rules->minage;
        if (small)
            lr_say (no, "'minsize' directive is used and the log size is smaller than the minsize value");
        if (young)
            lr_say (no, "'minage' directive is used and the log age is smaller than the minage days");
        if (small || young)
            return 0;
    }
    if (due && !rules->ifempty && !s.st_size) {
        due = 0;
        why = "log is empty";
    }
    if (due)
        lr_say ("  log needs rotating\n");
    else
        lr_say (no, why);
    return due;
}

/* ---- the work on one log ---- */

struct lr_log {
    const char *file, *zip;             /* ending of compressed files, or "" */
    char *base, *ending;                /* FOLDER/NAME and the extension */
    char *to, *gone;                    /* the new name, the file to remove at the end */
    struct stat old;
    int due, failed;
};

/* The time as strftime gives it for FORMAT, and in *MATCH a pattern for all
   such texts. Only the conversions that logrotate.conf(5) names are used. */
static char *
lr_suffix (const struct lr_rules *rules, char **match)
{
    const char *format = rules->dateformat ? rules->dateformat : rules->when == LR_HOURLY ? "-%Y%m%d%H" : "-%Y%m%d";
    char *clean = xmalloc (strlen (format) * 2 + 1), *to = clean, *text = xmalloc (strlen (format) * 12 + 1);
    char *pattern = xmalloc (strlen (format) * 60 + 1), *into = pattern;
    struct tm t = lr_now;
    t.tm_mday -= rules->yesterday;
    t.tm_hour -= rules->hourago;
    t.tm_isdst = -1;
    mktime (&t);
    for (const char *p = format; *p; p++) {
        int digits = 0;
        if (*p == '%' && p[1] && strchr ("YmdHMSVs", p[1])) {
            digits = p[1] == 'Y' ? 4 : p[1] == 's' ? 10 : 2;
            *to++ = *p++;
        } else if (*p == '%')
            *to++ = '%';
        *to++ = *p;
        if (!digits)
            *into++ = *p;
        while (digits--)
            into = stpcpy (into, "[0-9]");
    }
    *to = *into = 0;
    if (rules->dateformat)
        lr_say ("Converted '%s' -> '%s'\n", format, clean);
    text[strftime (text, strlen (format) * 12 + 1, clean, &t)] = 0;
    lr_say ("dateext suffix '%s'\n", text);
    lr_say ("glob pattern '%s'\n", pattern);
    *match = pattern;
    return text;
}

/* A new file NAME for what was in one like S, with the access list of LIKE. */
static int
lr_create (const char *name, const struct stat *s, const char *like)
{
    static const char acl[] = "system.posix_acl_access";
    char list[8192];
    int fd = open (name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        lr_error ("error creating output file %s: %s\n", name, strerror (errno));
        return -1;
    }
    struct stat made;
    if (!fstat (fd, &made) && (made.st_uid != s->st_uid || made.st_gid != s->st_gid)
        && fchown (fd, s->st_uid, s->st_gid) < 0 && !geteuid ()) {
        lr_error ("error setting owner of %s to uid %u and gid %u: %s\n", name, s->st_uid, s->st_gid, strerror (errno));
        goto wrong;
    }
    if (fchmod (fd, s->st_mode & 07777) < 0) {
        lr_error ("error setting mode of %s: %s\n", name, strerror (errno));
        goto wrong;
    }
    ssize_t n = like ? lgetxattr (like, acl, list, sizeof list) : 0;
    if (n > 0 && fsetxattr (fd, acl, list, n, 0) < 0 && errno != ENOTSUP) {
        lr_error ("setting ACL for %s: %s\n", name, strerror (errno));
        goto wrong;
    }
    return fd;
wrong:
    close (fd);
    unlink (name);
    return -1;
}

/* Take away FILE after its preremove script. */
static int
lr_remove (const struct lr_set *set, const char *file, int quiet)
{
    const struct lr_rules *rules = &set->rules;
    if (!quiet)
        lr_say ("removing old log %s\n", file);
    if (rules->scripts[LR_REMOVE] && lr_script (set, LR_REMOVE, file, NULL))
        return lr_error ("error running preremove script for %s of '%s'. Not removing this file.\n", file,
                         set->pattern);
    if (rules->shred) {
        lr_say ("Using shred to remove the file %s\n", file);
        if (lr_debug)
            return 0;
        pid_t pid = mu_fork ();
        if (!pid) {
            char *times = lr_text ("%ld", rules->shredcycles);
            char *with[] = { "shred", "-u", "-n", times, "--", (char *) file, NULL };
            char *plain[] = { "shred", "-u", "--", (char *) file, NULL };
            lr_become_for_good ();
            lr_exec (rules->shredcycles ? with : plain);
            _exit (127);
        }
        if (!lr_wait (pid))
            return 0;
        lr_error ("Failed to shred %s, trying unlink\n", file);
    }
    if (!lr_debug && unlink (file) < 0)
        return lr_error ("Failed to remove old log %s: %s\n", file, strerror (errno));
    return 0;
}

/* Run COMMAND with OPTIONS from the file IN to the descriptor OUT. What it
   says goes to a pipe, whose end for reading is *SAID. */
static pid_t
lr_filter (const char *command, const char *options, int in, int out, int *said)
{
    int count, ends[2];
    if (pipe (ends) < 0) {
        lr_error ("error opening pipe for compress: %s\n", strerror (errno));
        return -1;
    }
    pid_t pid = mu_fork ();
    if (!pid) {
        char **words = lr_words (options ? options : "", &count);
        char **argv = xmalloc ((count + 2) * sizeof *argv);
        argv[0] = (char *) command;
        memcpy (argv + 1, words, (count + 1) * sizeof *argv);
        lr_become_for_good ();
        dup2 (in, 0);
        dup2 (out, 1);
        dup2 (ends[1], 2);
        close (ends[0]);
        if (ends[1] > 2)
            close (ends[1]);
        lr_exec (argv);
        lr_error ("cannot execute compress command '%s': %s\n", command, strerror (errno));
        _exit (LR_FAILED);
    }
    close (ends[1]);
    *said = ends[0];
    return pid;
}

/* Make FILE a compressed file with the same date. */
static int
lr_compress (const struct lr_set *set, const char *file, const struct stat *s)
{
    const struct lr_rules *rules = &set->rules;
    char *name = lr_text ("%s%s", file, rules->compressext), text[4096];
    struct stat there;
    lr_say ("compressing log with: %s\n", rules->compresscmd);
    if (lr_debug)
        return 0;
    if (!lstat (name, &there)) {
        char *aside = lr_text ("%s-%04d%02d%02d%02d.backup", name, lr_now.tm_year + 1900, lr_now.tm_mon + 1,
                               lr_now.tm_mday, lr_now.tm_hour);
        lr_error ("destination %s already exists, renaming to %s\n", name, aside);
        if (rename (name, aside) < 0)
            return lr_error ("failed to rename %s to %s: %s\n", name, aside, strerror (errno));
    }
    int in = open (file, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
    if (in < 0)
        return lr_error ("unable to open %s (read-write) for compression: %s\n", file, strerror (errno));
    int out = lr_create (name, s, file), said;
    if (out < 0) {
        close (in);
        return LR_FAILED;
    }
    pid_t pid = lr_filter (rules->compresscmd, rules->compressoptions, in, out, &said);
    if (pid < 0)
        return LR_FAILED;
    int spoke = 0;
    for (ssize_t n; (n = read (said, text, sizeof text)) > 0 || (n < 0 && errno == EINTR);) {
        if (n < 0)
            continue;
        if (!spoke++)
            lr_error ("Compressing program wrote following message to stderr when compressing log %s:\n", file);
        if (write (2, text, n) < 0)
            break;
    }
    close (said);
    int status = lr_wait (pid);
    if (status || fsync (out) < 0) {
        lr_error ("failed to compress log %s\n", file);
        unlink (name);
        close (in);
        close (out);
        return LR_FAILED;
    }
    struct timespec times[2] = { s->st_atim, s->st_mtim };
    if (futimens (out, times) < 0)
        lr_error ("error setting atime/mtime of %s: %s\n", name, strerror (errno));
    close (in);
    close (out);
    return lr_remove (set, file, 1);
}

/* Send FILE to the address of the rules. */
static int
lr_mail (const struct lr_rules *rules, const char *file, const char *subject, int compressed)
{
    if (lr_debug)
        return 0;
    int in = open (file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC), ends[2] = { -1, -1 }, said = -1;
    if (in < 0)
        return lr_error ("failed to open %s for mailing: %s\n", file, strerror (errno));
    pid_t reader = 0;
    if (compressed) {
        if (pipe2 (ends, O_CLOEXEC) < 0)
            return lr_error ("error opening pipe for uncompress: %s\n", strerror (errno));
        reader = lr_filter (rules->uncompresscmd, NULL, in, ends[1], &said);
        close (ends[1]);
        close (in);
        in = ends[0];
    }
    pid_t pid = mu_fork ();
    if (!pid) {
        char *argv[] = { (char *) lr_mail_command, "-s", (char *) subject, (char *) rules->mail, NULL };
        lr_become_for_good ();
        dup2 (in, 0);
        close (1);
        lr_exec (argv);
        lr_error ("cannot execute mail command: %s\n", strerror (errno));
        _exit (LR_FAILED);
    }
    close (in);
    int status = lr_wait (pid) ? lr_error ("mail command failed for %s\n", file) : 0;
    if (said >= 0) {
        close (said);
        if (lr_wait (reader))
            status = lr_error ("uncompress command failed mailing %s\n", file);
    }
    return status;
}

/* Mail and remove an old log. */
static int
lr_dispose (const struct lr_set *set, const struct lr_log *log, const char *file)
{
    const struct lr_rules *rules = &set->rules;
    size_t n = strlen (file), z = strlen (log->zip);
    if (rules->mail && !rules->mailfirst && lr_mail (rules, file, file, z && n > z && !strcmp (file + n - z, log->zip)))
        return LR_FAILED;
    return lr_remove (set, file, 0);
}

static const char *lr_date_form;

/* Files whose names end with a date, the oldest first. */
static int
lr_by_date (const void *a, const void *b)
{
    const char *x = *(char *const *) a, *y = *(char *const *) b;
    struct tm s = { 0 }, t = { 0 };
    const char *form = lr_date_form;
    size_t n = 0;
    while (x[n] && x[n] == y[n])
        n++;
    /* The first letter that is not the same lies in the date: find where that begins. */
    for (size_t from = n + 1; form && from-- > 0;) {
        if (strncmp (x, y, from) || !strptime (x + from, form, &s) || !strptime (y + from, form, &t))
            continue;
        time_t first = timegm (&s), second = timegm (&t);
        if (first != second)
            return first < second ? -1 : 1;
        break;
    }
    return strcmp (x, y);
}

/* The files that are there for names with a date and the ending ZIP. */
static size_t
lr_dated (const struct lr_rules *rules, const struct lr_log *log, const char *match, const char *zip, char ***names)
{
    glob_t found;
    char *quoted = xmalloc (strlen (log->base) * 2 + 1), *to = quoted;
    for (const char *p = log->base; *p; p++) {
        if (strchr ("*?[]\\", *p))
            *to++ = '\\';
        *to++ = *p;
    }
    *to = 0;
    char *pattern = lr_text ("%s%s%s%s", quoted, match, log->ending, zip);
    *names = NULL;
    if (glob (pattern, 0, NULL, &found))
        return 0;
    *names = found.gl_pathv;
    lr_date_form = rules->dateformat;
    qsort (found.gl_pathv, found.gl_pathc, sizeof *found.gl_pathv, lr_by_date);
    return found.gl_pathc;
}

static int
lr_too_old (const struct lr_rules *rules, const char *file)
{
    struct stat s;
    return rules->maxage && !stat (file, &s) && (lr_time - s.st_mtime) / LR_DAY > rules->maxage;
}

static char *
lr_numbered (const struct lr_log *log, long n, const char *zip)
{
    return lr_text ("%s.%ld%s%s", log->base, n, log->ending, zip);
}

/* Make place for the new name of LOG. */
static int
lr_prepare (const struct lr_set *set, struct lr_log *log)
{
    const struct lr_rules *rules = &set->rules;
    struct stat s;
    int status = 0;
    char *match;

    if (lstat (log->file, &log->old) < 0)
        return lr_error ("stat of %s failed: %s\n", log->file, strerror (errno));
    lr_say ("rotating log %s, log->rotateCount is %ld\n", log->file, rules->count);
    char *date = lr_suffix (rules, &match);

    const char *slash = strrchr (log->file, '/');
    const char *name = slash ? slash + 1 : log->file, *ending = "";
    int length = strlen (name);
    if (rules->extension) {
        int n = strlen (rules->extension);
        if (length > n && !strcmp (name + length - n, rules->extension)) {
            ending = rules->extension;
            length -= n;
        }
    }
    if (rules->addextension)
        ending = rules->addextension;
    log->base = lr_text ("%s/%.*s", lr_old_folder (rules, log->file), length, name);
    log->ending = savestring (ending);
    log->zip = rules->compress ? rules->compressext : "";

    if (rules->compress && rules->delay) {
        /* what was left as it was the last time */
        char **names, *one[1];
        size_t n = 1;
        if (rules->dateext)
            n = lr_dated (rules, log, match, "", &names);
        else {
            one[0] = lr_numbered (log, rules->start, "");
            names = one;
        }
        for (size_t i = 0; i < n && !status; i++)
            if (stat (names[i], &s) < 0)
                lr_say ("previous log %s does not exist\n", names[i]);
            else if (S_ISREG (s.st_mode))
                status = lr_compress (set, names[i], &s);
        if (status)
            return status;
    }

    const char *zip_now = rules->delay ? "" : log->zip;
    if (rules->dateext) {
        char **names;
        size_t n = lr_dated (rules, log, match, log->zip, &names);
        for (size_t i = 0; i < n; i++) {
            long left = (long) (n - i);
            if (rules->count > 0 && left == rules->count)
                log->gone = names[i];
            else if ((rules->count >= 0 && left >= rules->count) || lr_too_old (rules, names[i])) {
                lr_say ("removing %s\n", names[i]);
                status |= lr_dispose (set, log, names[i]);
            }
        }
        log->to = lr_text ("%s%s%s", log->base, date, log->ending);
        char *final = lr_text ("%s%s", log->to, zip_now);
        if (!stat (log->to, &s) || !stat (final, &s))
            return lr_error ("destination %s already exists, skipping rotation\n", !stat (final, &s) ? final : log->to);
    } else {
        long count = rules->count ? rules->count : 1;
        for (long i = count + rules->start - 1; i >= rules->start && count > 0; i--) {
            char *from = lr_numbered (log, i, log->zip), *next = lr_numbered (log, i + 1, log->zip);
            if (rules->maxage && lstat (from, &s) < 0) {
                lr_say ("old log %s does not exist\n", from);
                continue;
            }
            if (lr_too_old (rules, from)) {
                status |= lr_dispose (set, log, from);
                continue;
            }
            lr_say ("renaming %s to %s (rotatecount %ld, logstart %ld, i %ld), \n", from, next, count, rules->start, i);
            if (lr_debug || !rename (from, next))
                continue;
            if (errno == ENOENT)
                lr_say ("old log %s does not exist\n", from);
            else
                status = lr_error ("error renaming %s to %s: %s\n", from, next, strerror (errno));
        }
        if (count > 0) {
            log->gone = lr_numbered (log, count + rules->start, log->zip);
            if (lstat (log->gone, &s) < 0) {
                lr_say ("log %s doesn't exist -- won't try to dispose of it\n", log->gone);
                log->gone = NULL;
            } else if (!rules->count)
                log->gone = NULL;
        }
        log->to = lr_numbered (log, rules->start, "");
    }
    return status;
}

/* Copy FILE to TO and, if asked, empty it. */
static int
lr_copy (const struct lr_rules *rules, const char *file, const char *to, const struct stat *s, int empty)
{
    int skip = !rules->count && !rules->renamecopy;
    lr_say (skip ? "skip copying %s to %s\n" : "copying %s to %s\n", file, to);
    if (!lr_debug) {
        char *block = xmalloc (1 << 16);
        int in = open (file, (empty ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_CLOEXEC);
        if (in < 0)
            return lr_error ("error opening %s: %s\n", file, strerror (errno));
        int out = skip ? -1 : (unlink (to), lr_create (to, s, file));
        if (!skip && out < 0)
            return LR_FAILED;
        for (ssize_t n = 1, put; !skip && n > 0;) {
            while ((n = read (in, block, 1 << 16)) < 0 && errno == EINTR)
                ;
            if (n < 0)
                return lr_error ("error reading input file: %s\n", strerror (errno));
            for (ssize_t at = 0; at < n; at += put)
                if ((put = write (out, block + at, n - at)) < 0) {
                    lr_error ("error writing to %s: %s\n", to, strerror (errno));
                    unlink (to);
                    return LR_FAILED;
                }
        }
        free (block);
        if (!skip && empty)
            fsync (out);
        if (empty && ftruncate (in, 0) < 0)
            return lr_error ("error truncating %s: %s\n", file, strerror (errno));
        if (out >= 0)
            close (out);
        close (in);
    }
    lr_say (empty ? "truncating %s\n" : "Not truncating %s\n", file);
    return 0;
}

/* Give LOG its new name. */
static int
lr_rename (const struct lr_set *set, struct lr_log *log)
{
    const struct lr_rules *rules = &set->rules;
    const char *file = log->file;
    if (rules->copy || rules->copytruncate) {
        if (lr_copy (rules, file, log->to, &log->old, rules->copytruncate))
            return LR_FAILED;
    } else {
        char *to = rules->renamecopy ? lr_text ("%s.tmp", file) : log->to;
        lr_say ("renaming %s to %s\n", file, to);
        if (!lr_debug && rename (file, to) < 0)
            return lr_error ("failed to rename %s to %s: %s\n", file, to, strerror (errno));
        if (!rules->count) {
            log->gone = lr_text ("%s%s", log->to, rules->delay ? "" : log->zip);
            lr_say ("disposeName will be %s\n", log->gone);
        }
        if (rules->create) {
            struct stat s = log->old;
            if (rules->owner.mode >= 0)
                s.st_mode = rules->owner.mode;
            if (rules->owner.uid != (uid_t) -1)
                s.st_uid = rules->owner.uid;
            if (rules->owner.gid != (gid_t) -1)
                s.st_gid = rules->owner.gid;
            lr_say ("creating new %s mode = 0%o uid = %u gid = %u\n", file, s.st_mode & 07777, s.st_uid, s.st_gid);
            if (!lr_debug) {
                int fd = lr_create (file, &s, rules->owner.mode < 0 ? to : NULL);
                if (fd < 0)
                    return LR_FAILED;
                close (fd);
            }
        }
        if (rules->renamecopy) {
            if (lr_copy (rules, to, log->to, &log->old, 0))
                return LR_FAILED;
            lr_say ("removing tmp log %s\n", to);
            if (!lr_debug && unlink (to) < 0)
                return lr_error ("error removing %s: %s\n", to, strerror (errno));
        }
    }
    struct lr_state *state = lr_find_state (file);
    state->last = lr_now;
    return 0;
}

/* Compress, mail and remove. */
static int
lr_finish (const struct lr_set *set, struct lr_log *log)
{
    const struct lr_rules *rules = &set->rules;
    struct stat s;
    int status = 0, there = lr_debug || !lstat (log->to, &s), zip = rules->compress && !rules->delay;
    if (lr_debug)
        s = log->old;
    if (zip && there)
        status = lr_compress (set, log->to, &s);
    if (!status && rules->mail && rules->mailfirst) {
        char *now = lr_text ("%s%s", log->to, zip ? log->zip : "");
        status = lr_mail (rules, now, zip ? log->file : now, zip);
    }
    if (!status && log->gone)
        status = lr_dispose (set, log, log->gone);
    return status;
}

/* ---- a set of logs ---- */

static void
lr_describe (const struct lr_set *set)
{
    const struct lr_rules *rules = &set->rules;
    static const char *const often[] = { "", "hourly ", "after 1 days ", "weekly ", "monthly ", "yearly " };
    char *text = lr_text ("rotating pattern: %s ", set->pattern), size[40] = "";
    if (rules->when == LR_SIZE)
        sprintf (size, "%" PRId64 " bytes ", rules->size);
    text = lr_text ("%s%s%s", text, lr_force ? "forced from command line " : often[rules->when], lr_force ? "" : size);
    if (rules->olddir)
        text = lr_text ("%solddir is %s, ", text, rules->olddir);
    text = lr_text ("%sempty log files are %srotated, ", text, rules->ifempty ? "" : "not ");
    if (rules->minsize)
        text = lr_text ("%sonly log files >= %" PRId64 " bytes are rotated, ", text, rules->minsize);
    if (rules->maxsize)
        text = lr_text ("%slog files >= %" PRId64 " are rotated earlier, ", text, rules->maxsize);
    if (rules->minage)
        text = lr_text ("%sonly log files older than %ld days are rotated, ", text, rules->minage);
    if (rules->mail)
        text = lr_text ("%sold logs mailed to %s, ", text, rules->mail);
    if (rules->count < 0)
        text = lr_text ("%sold logs are kept forever", text);
    else if (!rules->count)
        text = lr_text ("%sno old logs will be kept", text);
    else if (rules->maxage)
        text = lr_text ("%s(%ld rotations), old logs are removed after %ld days", text, rules->count, rules->maxage);
    else
        text = lr_text ("%s(%ld rotations), old logs are removed", text, rules->count);
    lr_say ("%s\n", text);
}

/* The logs FROM to TO, for which the scripts run once. */
static int
lr_rotate_some (struct lr_set *set, struct lr_log *logs, size_t from, size_t to)
{
    const struct lr_rules *rules = &set->rules;
    const char *kind = rules->shared ? "shared" : "non-shared";
    const char *first = rules->shared ? set->pattern : logs[from].file;
    char *of = rules->shared ? lr_text ("'%s'", set->pattern)
                             : lr_text ("%s of '%s'", logs[from].file, set->pattern);
    int status = 0, due = 0;
    for (size_t i = from; i < to; i++)
        due |= logs[i].due;
    if (rules->scripts[LR_PRE]) {
        if (!due)
            lr_say ("not running prerotate script, since no logs will be rotated\n");
        else if (lr_script (set, LR_PRE, first, NULL))
            return lr_error ("error running %s prerotate script for %s\n", kind, of);
    }
    for (size_t i = from; i < to; i++)
        if (logs[i].due)
            status |= logs[i].failed = lr_prepare (set, &logs[i]);
    for (size_t i = from; i < to; i++)
        if (logs[i].due && !logs[i].failed)
            status |= logs[i].failed = lr_rename (set, &logs[i]);
    if (rules->scripts[LR_POST]) {
        int done = 0;
        for (size_t i = from; i < to; i++)
            done |= logs[i].due && !logs[i].failed;
        if (!done)
            lr_say ("not running postrotate script, since no logs were rotated\n");
        else if (lr_script (set, LR_POST, first, rules->shared ? NULL : lr_text ("%s", logs[from].to)))
            return lr_error ("error running %s postrotate script for %s\n", kind, of);
    }
    for (size_t i = from; i < to; i++)
        if (logs[i].due && !logs[i].failed)
            status |= lr_finish (set, &logs[i]);
    return status;
}

static int
lr_rotate_set (struct lr_set *set)
{
    struct lr_rules *rules = &set->rules;
    int status = 0, due = 0;
    lr_describe (set);
    if (rules->su && lr_become (rules->uid, rules->gid))
        return LR_FAILED;
    if (!set->count)
        lr_say ("No logs found. Rotation not needed.\n");
    struct lr_log *logs = xmalloc ((set->count + 1) * sizeof *logs);
    memset (logs, 0, (set->count + 1) * sizeof *logs);
    for (size_t i = 0; i < set->count; i++) {
        logs[i].file = set->files[i];
        due |= logs[i].due = lr_consider (set, i, &status);
    }
    if (set->count && rules->scripts[LR_FIRST]) {
        if (!due)
            lr_say ("not running first action script, since no logs will be rotated\n");
        else if (lr_script (set, LR_FIRST, set->pattern, NULL)) {
            status = lr_error ("error running first action script for %s\n", set->pattern);
            goto done;
        }
    }
    if (rules->shared && set->count)
        status |= lr_rotate_some (set, logs, 0, set->count);
    for (size_t i = 0; !rules->shared && i < set->count; i++)
        if (logs[i].due)
            status |= lr_rotate_some (set, logs, i, i + 1);
    if (set->count && rules->scripts[LR_LAST]) {
        if (!due)
            lr_say ("not running last action script, since no logs will be rotated\n");
        else if (lr_script (set, LR_LAST, set->pattern, NULL))
            status = lr_error ("error running last action script for %s\n", set->pattern);
    }
done:
    free (logs);
    if (rules->su)
        status |= lr_become (lr_own_uid, lr_own_gid);
    return status;
}

static void
lr_main (int argc, char **argv)
{
    enum { SKIP_LOCK = BOS_OPT_FIRST, WAIT_LOCK, SHOW_USAGE };
    static const struct bos_longopt names[] = {
        { "debug", BOS_NO_ARG, 'd' }, { "force", BOS_NO_ARG, 'f' }, { "help", BOS_NO_ARG, '?' + 256 },
        { "log", BOS_REQ_ARG, 'l' }, { "mail", BOS_REQ_ARG, 'm' }, { "skip-state-lock", BOS_NO_ARG, SKIP_LOCK },
        { "state", BOS_REQ_ARG, 's' }, { "usage", BOS_NO_ARG, SHOW_USAGE }, { "verbose", BOS_NO_ARG, 'v' },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { "wait-for-state-lock", BOS_NO_ARG, WAIT_LOCK },
        { NULL, 0, 0 }
    };
    static const char *const taboo[] = {
        "*~", "*,v", "*.bak", "*.cfsaved", "*.disabled", "*.dpkg-bak", "*.dpkg-del", "*.dpkg-dist", "*.dpkg-new",
        "*.dpkg-old", "*.dpkg-tmp", "*.rhn-cfg-tmp-*", "*.rpmnew", "*.rpmorig", "*.rpmsave", "*.swp", "*.ucf-dist",
        "*.ucf-new", "*.ucf-old"
    };
    const char *state = "/var/lib/logrotate/status", *log = NULL;
    int skip = 0, wait = 0, status = 0;
    WORD_LIST *words = NULL;
    for (int i = argc - 1; i > 0; i--) {
        if (!strcmp (argv[i], "-?"))
            argv[i] = "--help";
        words = make_word_list (make_word (argv[i]), words);
    }
    bos_getopt g;
    bos_getopt_init (&g, this_command_name, "dfl:m:s:v", names, words);
    g.silent = g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case 'd': lr_debug = lr_verbose = 1; break;
        case 'f': lr_force = 1; break;
        case 'l': log = g.optarg; break;
        case 'm': lr_mail_command = g.optarg; break;
        case 's': state = g.optarg; break;
        case 'v': lr_verbose = 1; break;
        case SKIP_LOCK: skip = 1; break;
        case WAIT_LOCK: wait = 1; break;
        case SHOW_USAGE:
            puts ("Usage: logrotate [OPTION...] <configfile>");
            exit (EXECUTION_SUCCESS);
        case '?' + 256:
            if (!bos_gnu_help ("logrotate"))
                builtin_help ();
            exit (EXECUTION_SUCCESS);
        case BOS_OPT_VERSION:
            printf ("logrotate 3.22.0 (bash-os)\n\n"
                    "    Default mail command:       %s\n"
                    "    Default compress command:   /bin/gzip\n"
                    "    Default uncompress command: /bin/gunzip\n"
                    "    Default compress extension: .gz\n"
                    "    Default state file path:    /var/lib/logrotate/status\n"
                    "    ACL support:                yes\n"
                    "    SELinux support:            no\n", lr_mail_command);
            exit (EXECUTION_SUCCESS);
        default:
            if (g.word && !strncmp (g.word, "--", 2))
                mu_die (LR_USAGE, "logrotate: bad argument %s: unknown error", g.word);
            mu_die (LR_USAGE, "logrotate: bad argument -%c: unknown error", g.optopt);
        }
    if (lr_debug)
        lr_warn ("logrotate in debug mode does nothing except printing debug messages!  Consider using verbose mode "
                 "(-v) instead if this is not what you want.\n\n");
    if (!g.noperands)
        mu_die (LR_FAILED, "Usage: logrotate [OPTION...] <configfile>");
    if (log && !(lr_log = fopen (log, "we")))
        lr_error ("error opening log file %s: %s\n", log, strerror (errno));

    lr_own_uid = geteuid ();
    lr_own_gid = getegid ();
    lr_own_group_count = getgroups (NGROUPS_MAX, lr_own_groups);
    lr_time = time (NULL);
    localtime_r (&lr_time, &lr_now);
    for (size_t i = 0; i < sizeof taboo / sizeof *taboo; i++)
        lr_add_taboo ("", taboo[i]);

    struct lr_rules rules = {
        .size = 1 << 20, .start = 1, .ifempty = 1, .compresscmd = "/bin/gzip", .uncompresscmd = "/bin/gunzip",
        .compressext = ".gz", .owner = { -1, -1, -1 }, .folder = { -1, -1, -1 }
    };
    for (int i = 0; i < g.noperands; i++)
        status |= lr_include (g.operands[i], &rules, 0);
    if (!lr_debug && lr_lock_state (state, skip, wait))
        exit (LR_LOCKED);
    status |= lr_read_state (state);
    lr_say ("\nHandling %zu logs\n", lr_set_count);
    for (size_t i = 0; i < lr_set_count; i++) {
        lr_say ("\n");
        status |= lr_rotate_set (&lr_sets[i]);
    }
    if (!lr_debug)
        status |= lr_write_state (state);
    exit (status);
}

int
logrotate_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, lr_main);
}

char *logrotate_doc[] = {
    "Give the log files that a configuration names other names, compress them and",
    "remove the oldest. CONFIG is a file, or a folder with such files. When a log",
    "was last rotated is kept in /var/lib/logrotate/status.",
    "",
    "Options:",
    "  -d, --debug                only tell what would be done",
    "  -f, --force                rotate all logs now",
    "  -v, --verbose              tell what is done",
    "  -s, --state=FILE           keep the times in FILE",
    "  -l, --log=FILE             write the messages to FILE too",
    "  -m, --mail=COMMAND         send mail with COMMAND, not /usr/bin/mail",
    "      --skip-state-lock      do not lock the file with the times",
    "      --wait-for-state-lock  wait until no other logrotate has it",
    "  -?, --help                 show this help",
    "      --usage                show the synopsis",
    "      --version              show the version",
    "",
    "Exit Status:",
    "0 if all went well, 1 for errors, 2 for wrong options, 3 when the file with",
    "the times is locked or cannot be made.",
    (char *) NULL
};

struct builtin logrotate_struct = {
    "logrotate", logrotate_builtin, BUILTIN_ENABLED, logrotate_doc,
    "logrotate [-dfv] [-s FILE] [-l FILE] [-m COMMAND] CONFIG...", 0
};
