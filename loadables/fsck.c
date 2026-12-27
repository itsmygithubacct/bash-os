/* SPDX-License-Identifier: MIT */
/* fsck.c: starts the checker that belongs to each filesystem, fsck.TYPE,
   for the devices given or for those in /etc/fstab.

   Written from the manual page and the observed behaviour of util-linux 2.41.
   This command itself writes to no filesystem.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#include <config.h>
#include "loadables.h"
#include <blkid/blkid.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <mntent.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include "bos-gnu-help.h"
#include "command-run.h"
#include "ext-mounted.h"
#include "run-apart.h"

enum { FK_REPAIRED = 1, FK_LEFT = 4, FK_ERROR = 8, FK_USAGE = 16, FK_CANCELED = 32 };

struct fk_fs
{
    char *source, *device;              /* as it was written, and what it means */
    char *target, *type, *options;      /* or NULL */
    char *disk;                         /* the whole disk it lies on, or NULL */
    int pass, done;
};

struct fk_run
{
    struct fk_run *next;
    struct fk_fs *fs;
    pid_t pid;                          /* 0: only shown */
    char *type;
    struct timeval start;
    int lock, progress;
};

static struct fk_fs *fk_table;
static size_t fk_ntable;
static struct fk_run *fk_runs;
static int fk_running, fk_all, fk_mounted, fk_show, fk_parallel, fk_no_root, fk_serial, fk_no_title, fk_verbose, fk_lock, fk_stats, fk_most;
static int fk_stats_fd, fk_progress, fk_progress_fd, fk_progress_on;
static FILE *fk_stats_file;
static char *fk_types;
static char **fk_passed;
static size_t fk_npassed;
static volatile sig_atomic_t fk_cancel;

static _Noreturn void
fk_exit (int status)
{
    if (fflush (stdout) || ferror (stdout))
        status |= FK_ERROR;
    fflush (stderr);
    _exit (status);
}

static void __attribute__ ((format (printf, 1, 2)))
fk_warn (const char *format, ...)
{
    va_list args;

    fflush (stdout);
    fputs ("fsck: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

static void
fk_canceled (int sig)
{
    (void) sig;
    fk_cancel = 1;
}

/* ---- filesystems ---- */

/* Is WORD one of LIST, which has commas between its words? */
static int
fk_among (const char *list, const char *word)
{
    size_t n = strlen (word);

    while (list && *list)
    {
        size_t have = strcspn (list, ",");

        if (have == n && strncmp (list, word, n) == 0)
            return 1;
        list += have + (list[have] == ',');
    }
    return 0;
}

static int
fk_is_tag (const char *text)
{
    static const char *const names[] = { "LABEL=", "UUID=", "PARTLABEL=", "PARTUUID=" };

    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (strncmp (text, names[i], strlen (names[i])) == 0)
            return 1;
    return 0;
}

/* The device that TEXT stands for, a path or LABEL=... NULL: there is no such label. */
static char *
fk_resolve (const char *text)
{
    char *found;

    if (fk_is_tag (text))
        return blkid_get_devname (NULL, text, NULL);
    found = realpath (text, NULL);
    if (found == NULL)
    {
        found = savestring (text);
        for (size_t n = strlen (found); n > 1 && found[n - 1] == '/'; n--)
            found[n - 1] = '\0';
    }
    return found;
}

/* The whole disk below a block device: its name in /sys/block. */
static char *
fk_disk_of (const char *device)
{
    struct stat st;
    char link[64], *path, *slash, *part;

    if (stat (device, &st) < 0 || !S_ISBLK (st.st_mode))
        return NULL;
    snprintf (link, sizeof link, "/sys/dev/block/%u:%u", major (st.st_rdev), minor (st.st_rdev));
    path = realpath (link, NULL);
    if (path == NULL)
        return NULL;
    part = xmalloc (strlen (path) + 11);
    sprintf (part, "%s/partition", path);
    if (access (part, F_OK) == 0 && (slash = strrchr (path, '/')) != NULL)
        *slash = '\0';
    free (part);
    slash = strrchr (path, '/');
    part = savestring (slash ? slash + 1 : path);
    free (path);
    /* What is put together from other devices may share a disk with anything. */
    if (strncmp (part, "dm-", 3) == 0 || strncmp (part, "md", 2) == 0 || strncmp (part, "loop", 4) == 0)
    {
        free (part);
        return NULL;
    }
    return part;
}

static void
fk_complete (struct fk_fs *fs)
{
    if (fs->type == NULL || strcmp (fs->type, "auto") == 0)
    {
        free (fs->type);
        fs->type = blkid_get_tag_value (NULL, "TYPE", fs->device ? fs->device : fs->source);
    }
}

static struct fk_fs *
fk_add (struct fk_fs **list, size_t *n, const char *source)
{
    struct fk_fs *fs;

    *list = xrealloc (*list, (*n + 1) * sizeof **list);
    fs = *list + (*n)++;
    memset (fs, 0, sizeof *fs);
    fs->source = savestring (source);
    return fs;
}

/* The words of /etc/fstab have \040 and the like for blanks. */
static char *
fk_word (char **at)
{
    char *from = *at + strspn (*at, " \t"), *to = from, *start = from;

    if (*from == '\0')
        return NULL;
    while (*from && *from != ' ' && *from != '\t')
        if (from[0] == '\\' && from[1] >= '0' && from[1] <= '3' && from[2] >= '0' && from[2] <= '7' && from[3] >= '0' && from[3] <= '7')
        {
            *to++ = (char) ((from[1] - '0') * 64 + (from[2] - '0') * 8 + from[3] - '0');
            from += 4;
        }
        else
            *to++ = *from++;
    *at = from + (*from != '\0');
    *to = '\0';
    return start;
}

static void
fk_read_table (void)
{
    const char *name = getenv ("FSTAB_FILE");
    FILE *file;
    char *line = NULL;
    size_t room = 0;
    int number = 0;

    if (name == NULL || *name == '\0')
        name = getenv ("LIBMOUNT_FSTAB");
    if (name == NULL || *name == '\0')
        name = "/etc/fstab";
    file = fopen (name, "re");
    if (file == NULL)
        return;
    while (getline (&line, &room, file) >= 0)
    {
        char *at = line, *words[6];
        struct fk_fs *fs;
        int n = 0;

        number++;
        line[strcspn (line, "\n")] = '\0';
        at += strspn (at, " \t");
        if (*at == '\0' || *at == '#')
            continue;
        while (n < 6 && (words[n] = fk_word (&at)) != NULL)
            n++;
        if (n < 3)
        {
            fk_warn ("%s: parse error at line %d -- ignored", name, number);
            continue;
        }
        fs = fk_add (&fk_table, &fk_ntable, words[0]);
        fs->target = savestring (words[1]);
        fs->type = savestring (words[2]);
        fs->options = savestring (n > 3 ? words[3] : "");
        fs->pass = n > 5 ? atoi (words[5]) : 0;
    }
    free (line);
    fclose (file);
}

/* The line of the table for a device or a mount point. */
static struct fk_fs *
fk_find (const char *path)
{
    for (size_t i = 0; i < fk_ntable; i++)
    {
        struct fk_fs *fs = fk_table + i;

        if (strcmp (fs->source, path) == 0 || strcmp (fs->target, path) == 0)
            return fs;
        if (fs->device == NULL && (fs->source[0] == '/' || fk_is_tag (fs->source)))
            fs->device = fk_resolve (fs->source);
        if (fs->device && strcmp (fs->device, path) == 0)
            return fs;
    }
    return NULL;
}

/* ---- which are wanted ---- */

/* -t: types and opts=..., all of them with "no" or "!" before them or none. */
static int
fk_type_no (const char *word)
{
    return strncmp (word, "no", 2) == 0 ? 2 : word[0] == '!' ? 1 : 0;
}

static void
fk_check_types (void)
{
    int plain = 0, no = 0;

    for (const char *at = fk_types; at && *at; at += strcspn (at, ","), at += *at == ',')
        if ((strncmp (at, "loop", 4) == 0 && (at[4] == ',' || at[4] == '\0')) || strncmp (at + fk_type_no (at), "opts=", 5) == 0)
            ;
        else if (fk_type_no (at))
            no = 1;
        else
            plain = 1;
    if (plain && no)
    {
        fk_warn ("Either all or none of the filesystem types passed to -t must be prefixed\nwith 'no' or '!'.");
        fk_exit (FK_USAGE);
    }
}

static int
fk_type_wanted (const struct fk_fs *fs)
{
    int types = 0, found = 0, no = 0;

    if (fk_types == NULL)
        return 1;
    for (const char *at = fk_types; *at; at += strcspn (at, ","), at += *at == ',')
    {
        size_t n = strcspn (at, ","), skip = (size_t) fk_type_no (at);
        char *word = xmalloc (n + 1);

        memcpy (word, at, n);
        word[n] = '\0';
        if (strcmp (word, "loop") == 0 || strncmp (word + skip, "opts=", 5) == 0)
        {
            int has = fk_among (fs->options, strcmp (word, "loop") ? word + skip + 5 : word);

            free (word);
            if (has == (skip != 0))
                return 0;
            continue;
        }
        types = 1;
        no |= skip != 0;
        found |= fs->type && strcmp (word + skip, fs->type) == 0;
        free (word);
    }
    return !types || found != no;
}

static char *
fk_program (const char *type)
{
    char *name = xmalloc (strlen (type) + 6);

    sprintf (name, "fsck.%s", type);
    return name;
}

/* Where PROGRAM is: a file in PATH, or its own name when the shell has it. */
static char *
fk_where (const char *program)
{
    char *found = strchr (program, '/') ? NULL : find_user_command (program);

    if (found)
    {
        if (strchr (found, '/') && access (found, X_OK) == 0)
            return found;
        free (found);
    }
    return bos_program_builtin (program) && builtin_address_internal ((char *) program, 0) ? savestring (program) : NULL;
}

/* Those that are not checked in silence when their checker is missing. */
static int
fk_needed (const char *type)
{
    return fk_among ("minix,ext2,ext3,ext4,ext4dev,jfs,reiserfs", type);
}

static int
fk_is_device (const struct fk_fs *fs)
{
    struct stat st;

    return stat (fs->device ? fs->device : fs->source, &st) == 0 && S_ISBLK (st.st_mode);
}

static int
fk_in_use (const struct fk_fs *fs)
{
    char where[4096];

    return (xm_use (fs->device ? fs->device : fs->source, where, sizeof where) & XM_MOUNTED) != 0;
}

/* -A: whether the line of the table is to be left out. */
static int
fk_left_out (struct fk_fs *fs)
{
    static const char without[] = "ignore,iso9660,nfs,nfs4,cifs,smb3,smbfs,ncpfs,afs,ceph,9p,virtiofs,proc,sysfs,sw,swap,tmpfs,ramfs,devpts,devtmpfs,"
                                  "cgroup,cgroup2,securityfs,debugfs,tracefs,configfs,fusectl,mqueue,hugetlbfs,pstore,bpf,efivarfs,binfmt_misc,autofs,"
                                  "rootfs,overlay,none";
    char *program, *found;

    if (fs->pass == 0)
        return 1;
    if (fk_among (fs->options, "bind") || fk_among (fs->options, "rbind"))
    {
        fk_warn ("%s: skipping bad line in /etc/fstab: bind mount with nonzero fsck pass number", fs->target);
        return 1;
    }
    if (fs->device == NULL)
        fs->device = fk_resolve (fs->source);
    if (!fk_is_device (fs))
    {
        if (fk_among (fs->options, "nofail"))
        {
            if (fk_verbose)
                printf ("%s: skipping nonexistent device\n", fs->source);
            return 1;
        }
        if (fk_verbose)
            printf ("%s: nonexistent device (\"nofail\" fstab option may be used to skip this device)\n", fs->source);
    }
    fk_complete (fs);
    if (fs->type == NULL)
    {
        if (fk_verbose)
            printf ("%s: skipping unknown filesystem type\n", fs->source);
        return 1;
    }
    if (!fk_type_wanted (fs) || fk_among (without, fs->type) || strncmp (fs->type, "fuse", 4) == 0)
        return 1;
    program = fk_program (fs->type);
    found = fk_where (program);
    if (found == NULL && fk_needed (fs->type))
        fk_warn ("cannot check %s: %s not found", fs->source, program);
    free (program);
    free (found);
    return found == NULL;
}

/* ---- running the checkers ---- */

/* -l: nobody else that asks for the lock works on the same disk. */
static int
fk_take_lock (const struct fk_fs *fs)
{
    char path[400], text[4] = "";
    int fd;

    if (!fk_lock || fk_show || fs->disk == NULL)
        return -1;
    snprintf (path, sizeof path, "/sys/block/%s/queue/rotational", fs->disk);
    fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd >= 0)
    {
        int quick = read (fd, text, 1) == 1 && text[0] == '0';

        close (fd);
        if (quick)
            return -1;
    }
    if (mkdir ("/run/fsck", 0755) < 0 && errno != EEXIST)
    {
        fk_warn ("cannot create directory %s: %s", "/run/fsck", strerror (errno));
        return -1;
    }
    snprintf (path, sizeof path, "/run/fsck/%s.lock", fs->disk);
    fd = open (path, O_RDONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0444);
    while (fd >= 0 && flock (fd, LOCK_EX) < 0)
        if (errno != EINTR || fk_cancel)
        {
            close (fd);
            fd = -1;
        }
    if (fd < 0)
        fk_warn ("cannot lock %s: %s", path, strerror (errno));
    return fd;
}

/* ALONE: no other one is started in the meantime. */
static void
fk_start (struct fk_fs *fs, int alone)
{
    const char *type = fs->type, *device = fs->device ? fs->device : fs->source;
    struct fk_run *run = xmalloc (sizeof *run);
    char **words = xmalloc ((fk_npassed + 4) * sizeof *words), progress[16], *where;
    size_t n = 0;

    if (type == NULL)
        type = fk_types && strncmp (fk_types, "no", 2) && !strpbrk (fk_types, ",=") ? fk_types : "ext2";
    memset (run, 0, sizeof *run);
    run->fs = fs;
    run->type = fk_program (type);
    run->lock = -1;
    where = fk_where (run->type);
    if (where == NULL && !fk_needed (type))
    {
        if (alone)
            fk_warn ("%s not found; ignore %s", run->type, device);
        free (run->type);
        free (run);
        free (words);
        return;
    }
    words[n++] = run->type;
    for (size_t i = 0; i < fk_npassed; i++)
        words[n++] = fk_passed[i];
    if (fk_progress && (!fk_progress_on || fk_progress_fd) && fk_among ("ext2,ext3,ext4,ext4dev", type))
    {
        /* A negative descriptor tells subsequent e2fsck processes to
           leave progress output disabled initially. */
        snprintf (progress, sizeof progress, "-C%d", fk_progress_on ? -fk_progress_fd : fk_progress_fd);
        words[n++] = progress;
        if (!fk_progress_on) run->progress = fk_progress_on = 1;
    }
    words[n++] = (char *) device;
    words[n] = NULL;
    if (fk_verbose || fk_show)
    {
        printf ("[%s (%d) -- %s] ", where ? where : run->type, fk_running + 1, fs->target ? fs->target : device);
        for (size_t i = 0; i < n; i++)
            printf ("%s ", words[i]);
        putchar ('\n');
    }
    run->lock = fk_take_lock (fs);
    gettimeofday (&run->start, NULL);
    fflush (stdout);
    fflush (stderr);
    if (!fk_show)
    {
        run->pid = fork ();
        if (run->pid == 0)
        {
            extern char **environ;

            signal (SIGINT, SIG_DFL);
            signal (SIGTERM, SIG_DFL);
            bos_pipe_as_given ();
            bos_run_program (run->type, words, NULL);
            bos_exec_program (run->type, words, environ, 1);
            fk_warn ("error %d (%s) while executing %s for %s", errno, strerror (errno), run->type, device);
            _exit (FK_ERROR);
        }
        if (run->pid < 0)
        {
            fk_warn ("fork failed: %s", strerror (errno));
            fk_exit (FK_ERROR);
        }
    }
    free (words);
    free (where);
    run->next = fk_runs;
    fk_runs = run;
    fk_running++;
}

static void
fk_print_stats (const struct fk_run *run, int status, const struct rusage *used)
{
    const char *device = run->fs->device ? run->fs->device : run->fs->source;
    struct timeval now, took;

    gettimeofday (&now, NULL);
    timersub (&now, &run->start, &took);
    if (fk_stats_file)
        fprintf (fk_stats_file, "%s %d %ld %lld.%06ld %lld.%06ld %lld.%06ld\n", device, status, used->ru_maxrss, (long long) took.tv_sec, (long) took.tv_usec,
                 (long long) used->ru_utime.tv_sec, (long) used->ru_utime.tv_usec, (long long) used->ru_stime.tv_sec, (long) used->ru_stime.tv_usec);
    else
        printf ("%s: status %d, rss %ld, real %lld.%06ld, user %lld.%06ld, sys %lld.%06ld\n", device, status, used->ru_maxrss, (long long) took.tv_sec,
                (long) took.tv_usec, (long long) used->ru_utime.tv_sec, (long) used->ru_utime.tv_usec, (long long) used->ru_stime.tv_sec, (long) used->ru_stime.tv_usec);
    fflush (fk_stats_file ? fk_stats_file : stdout);
}

/* Wait for one checker to end; its status. */
static int
fk_wait (void)
{
    struct rusage used = { 0 };
    struct fk_run **at, *run;
    int status = 0, told = 0;
    pid_t pid = 0;

    if (fk_runs == NULL)
        return 0;
    if (!fk_show)
        for (;;)
        {
            if (fk_cancel && !told)
            {
                for (run = fk_runs; run; run = run->next)
                    kill (run->pid, SIGTERM);
                told = 1;
            }
            pid = wait4 (-1, &status, 0, &used);
            if (pid < 0 && errno == EINTR)
                continue;
            if (pid < 0)
            {
                fk_warn ("waitpid failed: %s", strerror (errno));
                fk_exit (FK_ERROR);
            }
            for (run = fk_runs; run && run->pid != pid; run = run->next)
                ;
            if (run)
                break;
        }
    for (at = &fk_runs; (*at)->pid != pid; at = &(*at)->next)
        ;
    run = *at;
    *at = run->next;
    fk_running--;
    if (WIFSIGNALED (status))
    {
        if (WTERMSIG (status) == SIGINT)
            status = FK_LEFT;
        else
        {
            fk_warn ("Warning... %s for device %s exited with signal %d.", run->type, run->fs->device ? run->fs->device : run->fs->source, WTERMSIG (status));
            status = FK_ERROR;
        }
    }
    else
        status = WEXITSTATUS (status);
    if (fk_stats && !fk_show)
        fk_print_stats (run, status, &used);
    if (run->lock >= 0)
        close (run->lock);
    if (run->progress)
        fk_progress_on = 0;
    free (run->type);
    free (run);
    return status;
}

static int
fk_wait_all (void)
{
    int status = 0;

    while (fk_runs)
        status |= fk_wait ();
    return status;
}

/* Does a checker work on the same disk? What disk it is may not be known. */
static int
fk_disk_busy (const struct fk_fs *fs)
{
    if (getenv ("FSCK_FORCE_ALL_PARALLEL"))
        return 0;
    for (const struct fk_run *run = fk_runs; run; run = run->next)
        if (fs->disk == NULL || run->fs->disk == NULL || strcmp (fs->disk, run->fs->disk) == 0)
            return 1;
    return 0;
}

static int
fk_check_all (void)
{
    int status = 0, last = 0;

    for (size_t i = 0; i < fk_ntable; i++)
    {
        struct fk_fs *fs = fk_table + i;

        fs->done = fk_left_out (fs);
        if (!fs->done)
            fs->disk = fk_disk_of (fs->device ? fs->device : fs->source);
        if (!fs->done && fs->pass > last)
            last = fs->pass;
    }
    if (fk_verbose)
        puts ("Checking all file systems.");
    /* The root before all others, alone. */
    if (!fk_parallel)
        for (size_t i = 0; i < fk_ntable; i++)
            if (!fk_table[i].done && strcmp (fk_table[i].target, "/") == 0)
            {
                if (!fk_no_root && !(fk_mounted && fk_in_use (fk_table + i)))
                {
                    fk_start (fk_table + i, 1);
                    status |= fk_wait_all ();
                }
                fk_table[i].done = 1;
                break;
            }
    for (size_t i = 0; i < fk_ntable; i++)
        if (fk_no_root && strcmp (fk_table[i].target, "/") == 0)
            fk_table[i].done = 1;
    for (int pass = 1, next; pass <= last && !fk_cancel; pass = next)
    {
        int open = 1;

        next = last + 1;
        while (open && !fk_cancel)
        {
            open = 0;
            for (size_t i = 0; i < fk_ntable && !fk_cancel; i++)
            {
                struct fk_fs *fs = fk_table + i;

                if (fs->done)
                    continue;
                if (fs->pass > pass)
                {
                    next = fs->pass < next ? fs->pass : next;
                    continue;
                }
                if (fk_mounted && fk_in_use (fs))
                {
                    fs->done = 1;
                    continue;
                }
                if (fk_disk_busy (fs) || (fk_running && (fk_serial || (fk_most && fk_running >= fk_most))))
                {
                    open = 1;
                    continue;
                }
                fk_start (fs, 1);
                fs->done = 1;
            }
            if (open)
                status |= fk_wait ();
        }
        status |= fk_wait_all ();
    }
    return status | fk_wait_all ();
}

/* ---- options ---- */

/* The number of a descriptor in the rest of a word, or in the next word. */
static int
fk_number (const char *rest, char *next, int *number, int *took)
{
    const char *text = *rest ? rest : next;
    char *end;
    long value;

    *took = 0;
    if (text == NULL || !isdigit ((unsigned char) *text))
        return 0;
    value = strtol (text, &end, 10);
    if (*end || value > INT_MAX)
        return 0;
    *number = (int) value;
    *took = *rest ? 1 : 2;
    return 1;
}

static void
fk_pass (const char *start, const char *text)
{
    char *word = xmalloc (strlen (start) + strlen (text) + 1);

    sprintf (word, "%s%s", start, text);
    fk_passed = xrealloc (fk_passed, (fk_npassed + 1) * sizeof *fk_passed);
    fk_passed[fk_npassed++] = word;
}

static _Noreturn void
fk_main (int argc, char **argv)
{
    struct fk_fs *list = NULL;
    size_t n = 0;
    int only_pass = 0, status = 0, took;
    struct sigaction action = { .sa_handler = fk_canceled };
    const char *most = getenv ("FSCK_MAX_INST");

    sigaction (SIGINT, &action, NULL);
    sigaction (SIGTERM, &action, NULL);
    for (int i = 1; i < argc; i++)
    {
        char *word = argv[i], rest[2] = "", *others;
        size_t have = 0;

        if ((word[0] == '/' && !only_pass) || strchr (word, '='))
        {
            char *device = fk_resolve (word);

            if (device == NULL)
            {
                fk_warn (geteuid () ? "must be root to scan for matching filesystems: %s" : "couldn't find matching filesystem: %s", word);
                fk_exit (FK_ERROR);
            }
            fk_add (&list, &n, device);
            free (device);
            continue;
        }
        if (word[0] != '-' || only_pass)
        {
            fk_pass ("", word);
            continue;
        }
        if (strcmp (word, "--help") == 0)
        {
            if (!bos_gnu_help ("fsck"))
                builtin_usage ();
            fk_exit (0);
        }
        if (strcmp (word, "--version") == 0)
        {
            puts ("fsck from util-linux 2.41.5");
            fk_exit (0);
        }
        others = xmalloc (strlen (word) + 2);
        for (char *at = word + 1; *at; at++)
        {
            if (only_pass)
            {
                others[have++] = *at;
                continue;
            }
            switch (*at)
            {
            case 'A': fk_all = 1; break;
            case 'l': fk_lock = 1; break;
            case 'M': fk_mounted = 1; break;
            case 'N': fk_show = 1; break;
            case 'P': fk_parallel = 1; break;
            case 'R': fk_no_root = 1; break;
            case 's': fk_serial = 1; break;
            case 'T': fk_no_title = 1; break;
            case 'V': fk_verbose = 1; break;
            case '-': only_pass = 1; break;
            case 'C':
                fk_progress = 1;
                if (fk_number (at + 1, argv[i + 1], &fk_progress_fd, &took))
                {
                    i += took == 2;
                    at = took == 1 ? strchr (at, '\0') - 1 : at;
                }
                break;
            case 'r':
                fk_stats = 1;
                if (fk_number (at + 1, argv[i + 1], &fk_stats_fd, &took))
                {
                    const char *text = took == 1 ? at + 1 : argv[i + 1];

                    fk_stats_file = fcntl (fk_stats_fd, F_GETFD) < 0 ? NULL : fdopen (fk_stats_fd, "w");
                    if (fk_stats_file == NULL)
                    {
                        fk_warn ("invalid argument of -r: %s: %s", text, strerror (errno));
                        fk_exit (FK_ERROR);
                    }
                    i += took == 2;
                    at = strchr (at, '\0') - 1;
                }
                else if (at[1])
                {
                    fk_warn ("invalid argument of -r: '%s'", at + 1);
                    fk_exit (FK_USAGE);
                }
                break;
            case 't':
                if (fk_types)
                {
                    fk_warn ("option '%s' may be specified only once", "-t");
                    fk_exit (FK_USAGE);
                }
                if (at[1] == '\0' && argv[i + 1] == NULL)
                {
                    fk_warn ("option '%s' requires an argument", "-t");
                    fk_exit (FK_USAGE);
                }
                fk_types = at[1] ? at + 1 : argv[++i];
                at = strchr (word, '\0') - 1;
                fk_check_types ();
                break;
            case '?':
                if (!bos_gnu_help ("fsck"))
                    builtin_usage ();
                fk_exit (0);
            default:
                others[have++] = *at;
            }
        }
        others[have] = '\0';
        rest[0] = '-';
        if (have)
            fk_pass (rest, others);
        free (others);
    }
    fk_most = most ? atoi (most) : 0;
    if (!fk_no_title)
        puts ("fsck from util-linux 2.41.5");
    fflush (stdout);
    fk_read_table ();
    if (fk_lock && n > 1)
    {
        fk_warn ("the -l option can be used with one device only -- ignore");
        fk_lock = 0;
    }
    if (n == 0 || fk_all)
    {
        status = fk_check_all ();
        fk_exit (status | (fk_cancel ? FK_CANCELED : 0));
    }
    for (size_t i = 0; i < n && !fk_cancel; i++)
    {
        struct fk_fs *fs = fk_find (list[i].source);

        if (fs == NULL)
            fs = list + i;
        fk_complete (fs);
        if (fs->disk == NULL)
            fs->disk = fk_disk_of (fs->device ? fs->device : fs->source);
        if (fk_mounted && fk_in_use (fs))
            continue;
        fk_start (fs, fk_serial || n == 1);
        if (fk_serial || (fk_most > 0 && fk_running >= fk_most))
            status |= fk_wait ();
    }
    status |= fk_wait_all ();
    fk_exit (status | (fk_cancel ? FK_CANCELED : 0));
}

int
fsck_builtin (WORD_LIST *list)
{
    if (list && list->next == NULL && strcmp (list->word->word, "--help") == 0)
    {
        if (!bos_gnu_help ("fsck"))
            builtin_usage ();
        return EXECUTION_SUCCESS;
    }
    return bos_run_apart (list, fk_main);
}

char *fsck_doc[] = {
    "Check filesystems and repair them. For each one the command fsck.TYPE of its",
    "type is started, such as fsck.ext4; the options that are not listed here, and",
    "all words after `--', are given to it.",
    "",
    "A FILESYSTEM is a device or image file with its path (that begins with `/'),",
    "a mount point of /etc/fstab, LABEL=... or UUID=... Without any, all of",
    "/etc/fstab are checked whose last field is not 0, in the order of that field.",
    "",
    "  -A         check all of /etc/fstab",
    "  -R         with -A: not the root filesystem",
    "  -t LIST    with -A: only these types, with commas between them; with `no'",
    "             before each: all others. `opts=OPTION' asks for a mount option.",
    "             Otherwise: the type, when it cannot be found out",
    "  -N         only show what would be run",
    "  -V         show what is run",
    "  -T         no title at the beginning",
    "  -M         leave out what is mounted",
    "  -s         one after the other",
    "  -P         with -A: the root filesystem together with others",
    "  -C[FD]     tell the progress, for fsck.ext2, fsck.ext3 and fsck.ext4",
    "  -r[FD]     show status, memory and time of each checker",
    "  -l         lock the disk against others that use this option",
    "",
    "Exit Status:",
    "The sum of: 0 in order, 1 repaired, 2 restart needed, 4 errors left,",
    "8 a check failed, 16 wrong use, 32 canceled.",
    (char *) NULL
};

struct builtin fsck_struct = {
    "fsck", fsck_builtin, BUILTIN_ENABLED, fsck_doc, "fsck [OPTION]... [--] [FS-OPTION]... [FILESYSTEM]...", 0
};
