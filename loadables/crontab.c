/* SPDX-License-Identifier: MIT */
/* crontab.c - crontab(1)-shaped user crontab manager for bash-os.
 *
 * The system tabs directory is root-only. A caller who is not root reaches
 * only their own table through /bash-os/lib/crontab-spool, the same split
 * at(1) uses for its spool helper. A private BASHCRON_SPOOL_DIR is read
 * and written here and is never that system directory. */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "loadables.h"
#include "temp-files.h"
#include "cron-access.h"
#include "cron-table.h"
#include "utility-signal.h"

static const char *
bct_spool_root (void)
{
    const char *s = getenv ("BASHCRON_SPOOL_DIR");
    return (s && *s) ? s : "/var/spool/cron";
}

static const char *
bct_user (void)
{
    struct passwd *pw = getpwuid (getuid ());
    return pw ? pw->pw_name : NULL;
}

static int
bct_mkdir_p (const char *path)
{
    char tmp[PATH_MAX];
    size_t len = strlen (path);
    if (len == 0 || len >= sizeof tmp)
        return -1;
    memcpy (tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir (tmp, 0700) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir (tmp, 0700) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int
bct_copy_stream (FILE *in, FILE *out)
{
    char buf[4096];
    size_t n;
    while ((n = fread (buf, 1, sizeof buf, in)) > 0)
        if (fwrite (buf, 1, n, out) != n)
            return -1;
    return ferror (in) || ferror (out) ? -1 : 0;
}

static FILE *
bct_temp (const char *path, const char *kind, char *tmp, size_t size)
{
    if (snprintf (tmp, size, "%s.%s.XXXXXX", path, kind) >= (int) size) {
        errno = ENAMETOOLONG;
        return NULL;
    }
    int fd = mkstemp (tmp);
    if (fd < 0) return NULL;
    FILE *stream = NULL;
    if (fcntl (fd, F_SETFD, FD_CLOEXEC) >= 0) stream = fdopen (fd, "w");
    if (!stream) {
        int saved = errno;
        close (fd);
        unlink (tmp);
        errno = saved;
    }
    return stream;
}

static int
bct_copy_file (const char *src, const char *dst)
{
    FILE *in = fopen (src, "r");
    if (!in) {
        builtin_error ("open %s: %s", src, strerror (errno));
        return EXECUTION_FAILURE;
    }
    char tmp[PATH_MAX];
    FILE *out = bct_temp (dst, "tmp", tmp, sizeof tmp);
    if (!out) {
        fclose (in);
        builtin_error ("create crontab: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    int bad = bct_copy_stream (in, out) < 0;
    if (fclose (in) != 0) bad = 1;
    if (fclose (out) != 0) bad = 1;
    if (bad) {
        unlink (tmp);
        return EXECUTION_FAILURE;
    }
    if (rename (tmp, dst) < 0) {
        unlink (tmp);
        builtin_error ("install crontab: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    return EXECUTION_SUCCESS;
}

static int
bct_cat (const char *path, const char *user)
{
    FILE *f = fopen (path, "r");
    if (!f) {
        if (errno == ENOENT) fprintf (stderr, "no crontab for %s\n", user);
        else builtin_error ("%s: %s", path, strerror (errno));
        return EXECUTION_FAILURE;
    }
    int bad = bct_copy_stream (f, stdout) < 0;
    if (fclose (f) != 0) bad = 1;
    if (fflush (stdout) == EOF || ferror (stdout)) bad = 1;
    if (bad) clearerr (stdout);
    return bad ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int bct_validate (const char *, const char *);

static int
bct_unchanged (const char *path, const char *edited)
{
    FILE *a = fopen (path, "r");
    if (!a && errno != ENOENT) return 0;
    FILE *b = fopen (edited, "r");
    int same = 0;
    if (b) {
        int x, y;
        do {
            x = a ? getc (a) : EOF;
            y = getc (b);
        } while (x == y && x != EOF);
        same = x == y && (!a || !ferror (a)) && !ferror (b);
        fclose (b);
    }
    if (a) fclose (a);
    return same;
}

/* Syntax check as Debian's crontab makes before it installs a tab: each
   line is blank, a comment, NAME=VALUE, an @keyword entry or five time
   fields then a command (x6-016). Returns 0, or prints Debian's
   "NAME":N: bad FIELD diagnostic and returns -1.
   Debian's counter moves when a newline is read. A value that fails
   before that newline is one behind the line just read, so the first
   line is 0. A token that runs into the newline is reported on the
   line itself, which keeps a lone "bad" on line 1.
   A schedule with no command is valid: "* * * * *" and a bare
   "@daily", "@weekly", or "@reboot" all check successfully.
   Debian reads each element as a number, name, star, or range, and
   then skips non-blank text glued to that element, including '#',
   up to the next blank. "* * * * *#x" is five fields and an empty
   command. "*# * * * * true" is still five fields. "@daily#" stays a
   bad time specifier, because '#' is part of that keyword.
   A step larger than (last - first) is still valid. Debian warns
   "Warning: Step size N higher than possible maximum of M", with M
   equal to last-first, or 1 when the range runs backwards. A step of
   0 stays an error and does not warn. */
static int
bct_reported_line (int lineno, int at_eol)
{
    return at_eol ? lineno : lineno - 1;
}
static int
bct_validate (const char *path, const char *label)
{
    FILE *f = strcmp (path, "-") ? fopen (path, "r") : NULL;
    if (strcmp (path, "-") && !f) {
        /* cron 3.0pl1 perror(filename): the path and the errno text, with
           no program name and no "open" word. */
        int err = errno;
        fprintf (stderr, "%s: %s\n", path, strerror (err));
        return -1;
    }
    FILE *in = f ? f : stdin;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    int lineno = 0, bad = 0;
    char field[40];
    while (!bad && (len = getline (&line, &cap, in)) >= 0) {
        if (len && line[len - 1] != '\n') {
            fputs ("new crontab file is missing newline before EOF, can't install.\n", stderr);
            bad = 1;
            break;
        }
        lineno++;
        const char *p = line, *name, *value;
        size_t name_len, value_len;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n' || *p == '#') continue;
        if (ct_assignment (p, &name, &name_len, &value, &value_len)) continue;
        struct ct_times times;
        const char *err = ct_schedule (&p, &times, stderr);
        int at_eol = *p == '\0' || *p == '\n';
        if (err)
            snprintf (field, sizeof field, "bad %s", err), err = field;
        p += strspn (p, " \t");
        /* The sixth field is the command. Debian rejects a command that
           starts with '*', so "* * * * * * true" is a bad command. The
           star is the error, before the newline is counted. A missing
           command is not an error: the line may end after the schedule. */
        if (!err && *p == '*') {
            err = "bad command";
            at_eol = 0;
        } else if (!err && strcspn (p, "\n") >= CT_MAX_COMMAND) {
            err = "command too long";
            at_eol = 1;
        }
        if (err) {
            fprintf (stderr, "\"%s\":%d: %s\n", label, bct_reported_line (lineno, at_eol), err);
            fputs ("errors in crontab file, can't install.\n", stderr);
            bad = 1;
        }
    }
    free (line);
    if (f) fclose (f);
    return bad ? -1 : 0;
}

/* Read standard input (crontab -) into a private temporary file so it can
   be checked and then installed (x6-017). */
static int
bct_stdin_copy (char *tmp, size_t size)
{
    const char *dir = getenv ("TMPDIR");
    if (snprintf (tmp, size, "%s/crontab.XXXXXX", dir && *dir ? dir : "/tmp") >= (int) size)
        return -1;
    int fd = mkstemp (tmp);
    if (fd < 0) return -1;
    FILE *out = fdopen (fd, "w");
    if (!out) { close (fd); unlink (tmp); return -1; }
    int bad = bct_copy_stream (stdin, out) < 0;
    if (fclose (out) != 0) bad = 1;
    if (bad) { unlink (tmp); return -1; }
    return 0;
}

/* Ask a yes or no question. The prompt is flushed before the reply is read,
   and the reply is read from descriptor 0 one byte at a time, so a builtin's
   redirections ("crontab -ri <answer") see the prompt and the answer in
   order and stdio keeps no stale input or EOF state between calls. Any other
   reply prints COMPLAINT and asks with AGAIN. Returns whether the answer was
   yes; the end of the input and Ctrl-C are a no. */
static int
bct_ask (const char *prompt, const char *complaint, const char *again)
{
    for (;; prompt = again) {
        fputs (prompt, stdout);
        fflush (stdout);
        char c, first = 0;
        int got = 0;
        ssize_t n;
        for (;;) {
            n = read (0, &c, 1);
            if (n < 0 && errno == EINTR) {
                /* bash's SIGINT handler is installed without SA_RESTART, so
                   Ctrl-C lands here. It cancels the question; the shell then
                   acts on the pending interrupt. Other signals (SIGCHLD,
                   SIGWINCH) just resume the read. */
                if (interrupt_state || bos_program_is_dead ()) {
                    fputc ('\n', stderr);
                    return 0;
                }
                continue;
            }
            if (n <= 0 || c == '\n') break;
            if (!got++) first = c;
        }
        first = (char) tolower ((unsigned char) first);
        if (first == 'y' || first == 'n')
            return first == 'y';
        if (n <= 0) {
            putchar ('\n');
            fflush (stdout);
            return 0;
        }
        fputs (complaint, stderr);
        fflush (stderr);
    }
}

static int
bct_confirm_remove (const char *user)
{
    char prompt[LOGIN_NAME_MAX + 64];
    snprintf (prompt, sizeof prompt, "crontab: really delete %s's crontab? (y/n) ", user);
    return bct_ask (prompt, "Please enter Y or N: ", "");
}

static const char *bct_helper (void);
static int bct_list_helper (const char *helper, const char *user);
static int bct_install_helper (const char *helper, const char *src);
static int bct_remove_helper (const char *helper, const char *user, int interactive);
static int bct_edit (const char *helper, const char *path, const char *user);
static int bct_usage (const char *problem);

int
crontab_builtin (WORD_LIST *list)
{
    char path[PATH_MAX];
    const char *user = NULL;
    /* With no arguments at all the table is standard input. */
    const char *arg = list ? NULL : "-";
    if (list && !strcmp (list->word->word, "--help")) {
        extern char *crontab_doc[];
        char *const *dp;
        for (dp = crontab_doc; *dp; dp++)
            puts (*dp);
        return EXECUTION_SUCCESS;
    }
    if (!bct_user ()) {
        builtin_error ("your UID isn't in the passwd file.");
        fputs ("bailing out.\n", stderr);
        return EXECUTION_FAILURE;
    }
    int dry_run = 0, interactive = 0, opts_done = 0;
    char op = 0;
    /* Single-letter options may be clustered as with getopt(3) ("-il",
       "-ri", "-uNAME", "-iu NAME"), as cron 3.0pl1's crontab accepts them
       (r99-a1-005). The operation (-l, -e, -r) is kept in op; arg is the
       file operand: "-", a word not starting with '-', or any word after
       "--", which ends the options as with getopt(3) ("crontab -- FILE"). */
    for (; list; list = list->next) {
        const char *word = list->word->word;
        if (opts_done || word[0] != '-' || !word[1]) {
            /* Debian installs the first file and ignores the rest. */
            if (!arg) arg = word;
            continue;
        }
        if (!strcmp (word, "--")) {
            opts_done = 1;
            continue;
        }
        for (const char *c = word + 1; *c; c++) {
            if (*c == 'u') {
                const char *name = c + 1;
                if (!*name) {
                    if (!list->next) {
                        builtin_error ("option requires an argument -- 'u'");
                        return bct_usage ("unrecognized option");
                    }
                    list = list->next;
                    name = list->word->word;
                }
                struct passwd *pw = getpwnam (name);
                if (!pw) {
                    builtin_error (" user `%s' unknown", name);
                    return EXECUTION_FAILURE;
                }
                if (getuid () && pw->pw_uid != getuid ()) {
                    fputs ("must be privileged to use -u\n", stderr);
                    return EXECUTION_FAILURE;
                }
                user = name;
                break;
            } else if (*c == 'i') interactive = 1;
            else if (*c == 'n') dry_run = 1;
            else if (*c == 'l' || *c == 'e' || *c == 'r') {
                if (op) return bct_usage ("only one operation permitted");
                op = *c;
            } else if (*c == 'h') return bct_usage (NULL);
            else if (*c == 'x') {
                /* cron's debugging flags, which a release build has none of */
                if (!c[1] && !list->next) {
                    builtin_error ("option requires an argument -- 'x'");
                    return bct_usage ("unrecognized option");
                }
                const char *flags = c[1] ? c + 1 : list->next->word->word;
                fprintf (stderr, "unrecognized debug flag <%s> <%s>\n", flags, flags);
                return bct_usage ("bad debug option");
            } else {
                builtin_error ("invalid option -- '%c'", *c);
                return bct_usage ("unrecognized option");
            }
        }
    }
    if (op && arg) return bct_usage ("no arguments permitted after this option");
    if (!op && !arg) return bct_usage ("file name must be specified for replace");
    const char *caller = bct_user ();
    if (!caller) {
        builtin_error ("cannot determine current user");
        return EXECUTION_FAILURE;
    }
    if (!cron_access ("cron", caller, 1)) {
        fprintf (stderr, "You (%s) are not allowed to use this program (crontab)\n"
                         "See crontab(1) for more information\n", caller);
        return EXECUTION_FAILURE;
    }
    if (!user) user = caller;
    char dir[PATH_MAX];
    if (strchr (user, '/') || strstr (user, "..") ||
        snprintf (dir, sizeof dir, "%s/tabs", bct_spool_root ()) >= (int) sizeof dir ||
        snprintf (path, sizeof path, "%s/%s", dir, user) >= (int) sizeof path) {
        builtin_error ("invalid crontab path");
        return EXECUTION_FAILURE;
    }
    const char *helper = bct_helper ();
    if (op == 'l') {
        if (helper)
            return bct_list_helper (helper, user);
        return bct_cat (path, user);
    }
    if (op == 'r') {
        if (helper)
            return bct_remove_helper (helper, user, interactive);
        if (interactive && access (path, F_OK) == 0) {
            if (!bct_confirm_remove (user))
                return EXECUTION_SUCCESS;
        }
        if (unlink (path) == 0) return EXECUTION_SUCCESS;
        if (errno == ENOENT) fprintf (stderr, "no crontab for %s\n", user);
        else builtin_error ("remove crontab: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    /* A directory, device, or fifo is not a table. Say so with no program
       prefix, and do not open a fifo (that would block). A missing path
       still falls through to open. */
    if (!op && strcmp (arg, "-")) {
        struct stat stbuf;
        if (stat (arg, &stbuf) == 0 && !S_ISREG (stbuf.st_mode)) {
            fprintf (stderr, "%s: Not a regular file.\n", arg);
            return EXECUTION_FAILURE;
        }
    }
    if (!dry_run && !helper && bct_mkdir_p (dir) < 0) {
        builtin_error ("create crontab directory: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (op == 'e')
        return bct_edit (helper, path, user);
    char tmp[PATH_MAX];
    const char *src = arg;
    if (!strcmp (arg, "-")) {
        if (bct_stdin_copy (tmp, sizeof tmp) < 0) {
            builtin_error ("read standard input: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        src = tmp;
    }
    int rc;
    if (bct_validate (src, arg) < 0)
        rc = EXECUTION_FAILURE;
    else if (dry_run) {
        fputs ("The syntax of the crontab file was successfully checked.\n", stderr);
        rc = EXECUTION_SUCCESS;
    } else if (helper)
        rc = bct_install_helper (helper, src);
    else
        rc = bct_copy_file (src, path);
    if (src == tmp)
        unlink (tmp);
    return rc;
}

#define BCT_HELPER_DEFAULT "/bash-os/lib/crontab-spool"

/* Root writes the system spool directly. A private spool stays direct so a
   fixture never goes through the setuid helper. */
static const char *
bct_helper (void)
{
    if (geteuid () == 0)
        return NULL;
    const char *spool = getenv ("BASHCRON_SPOOL_DIR");
    if (spool && *spool)
        return NULL;
    const char *h = getenv ("BASHCRON_HELPER");
    if (!h || !*h)
        h = BCT_HELPER_DEFAULT;
    if (h[0] != '/' || strchr (h, '\n'))
        return NULL;
    return access (h, X_OK) == 0 ? h : NULL;
}

/* Run the helper. input_fd and output_fd, when greater than 2, are moved
   onto stdin and stdout and closed here. Returns the helper status, 1 if
   it did not exit, or -1 if it could not be started. */
static int
bct_run_helper (const char *helper, char *const argv[], int input_fd, int output_fd)
{
    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &chld_set, &prev_mask) < 0)
        goto fail_fds;
    if (sigaction (SIGCHLD, &chld_dfl, &chld_save) < 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        goto fail_fds;
    }
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) {
        sigaction (SIGCHLD, &chld_save, NULL);
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        goto fail_fds;
    }
    if (pid == 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        if (input_fd > 2 && dup2 (input_fd, STDIN_FILENO) < 0)
            _exit (127);
        if (output_fd > 2 && dup2 (output_fd, STDOUT_FILENO) < 0)
            _exit (127);
        if (input_fd > 2)
            close (input_fd);
        if (output_fd > 2)
            close (output_fd);
        execv (helper, argv);
        _exit (127);
    }
    if (input_fd > 2)
        close (input_fd);
    if (output_fd > 2)
        close (output_fd);
    int st;
    pid_t waited;
    while ((waited = bos_waitpid (pid, &st, 0)) < 0 && errno == EINTR)
        ;
    sigaction (SIGCHLD, &chld_save, NULL);
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    if (waited < 0 || !WIFEXITED (st))
        return 1;
    return WEXITSTATUS (st);
fail_fds:
    if (input_fd > 2)
        close (input_fd);
    if (output_fd > 2)
        close (output_fd);
    return -1;
}

static int
bct_helper_failed (int rc)
{
    if (rc < 0 || rc == 127) {
        builtin_error ("cannot run crontab helper");
        return 1;
    }
    return 0;
}

static int
bct_list_helper (const char *helper, const char *user)
{
    char *argv[] = { (char *) "crontab-spool", (char *) "list", NULL };
    int rc = bct_run_helper (helper, argv, -1, -1);
    if (bct_helper_failed (rc))
        return EXECUTION_FAILURE;
    if (rc == 2) {
        fprintf (stderr, "no crontab for %s\n", user);
        return EXECUTION_FAILURE;
    }
    return rc == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

static int
bct_install_fd (const char *helper, int fd)
{
    char *argv[] = { (char *) "crontab-spool", (char *) "install", NULL };
    int rc = bct_run_helper (helper, argv, fd, -1);
    if (bct_helper_failed (rc))
        return EXECUTION_FAILURE;
    return rc == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

static int
bct_install_helper (const char *helper, const char *src)
{
    int fd = open (src, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        builtin_error ("open %s: %s", src, strerror (errno));
        return EXECUTION_FAILURE;
    }
    return bct_install_fd (helper, fd);
}

static int
bct_remove_helper (const char *helper, const char *user, int interactive)
{
    if (interactive) {
        char *argv[] = { (char *) "crontab-spool", (char *) "list", NULL };
        int nullfd = open ("/dev/null", O_WRONLY | O_CLOEXEC);
        if (nullfd < 0) {
            builtin_error ("cannot confirm crontab: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        int rc = bct_run_helper (helper, argv, -1, nullfd);
        if (bct_helper_failed (rc))
            return EXECUTION_FAILURE;
        if (rc == 2) {
            fprintf (stderr, "no crontab for %s\n", user);
            return EXECUTION_FAILURE;
        }
        if (rc != 0)
            return EXECUTION_FAILURE;
        if (!bct_confirm_remove (user))
            return EXECUTION_SUCCESS;
    }
    char *remove_argv[] = { (char *) "crontab-spool", (char *) "remove", NULL };
    int rc = bct_run_helper (helper, remove_argv, -1, -1);
    if (bct_helper_failed (rc))
        return EXECUTION_FAILURE;
    if (rc == 0)
        return EXECUTION_SUCCESS;
    if (rc == 2)
        fprintf (stderr, "no crontab for %s\n", user);
    return EXECUTION_FAILURE;
}

/* The opening comment of a first crontab. */
static const char bct_template[] =
    "# Jobs for cron, one per line: five time fields, then the command.\n"
    "#\n"
    "# Minute, hour, day of month, month and day of week each take a number,\n"
    "# a list (1,15), a range (1-5), a step (*/10) or * for every value.\n"
    "# Times are local to this system. Output that a job does not redirect\n"
    "# is mailed to you. This runs a backup at 05:00 every Monday:\n"
    "#\n"
    "# 0 5 * * 1 tar -czf /var/backups/home.tgz /home\n"
    "#\n"
    "# See crontab(5) and cron(8) for the details.\n"
    "#\n"
    "# m h  dom mon dow   command\n";

/* Run the user's editor on FILE. Returns 0 when it ended well; otherwise it
   has said what went wrong. */
static int
bct_run_editor (const char *file)
{
    const char *ed = getenv ("VISUAL");
    if (!ed || !*ed)
        ed = getenv ("EDITOR");
    if (!ed || !*ed)
        ed = access ("/usr/bin/sensible-editor", X_OK) == 0 ? "/usr/bin/sensible-editor" : "vi";

    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &chld_set, &prev_mask) < 0)
        return -1;
    if (sigaction (SIGCHLD, &chld_dfl, &chld_save) < 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        return -1;
    }
    fflush (stdout);
    fflush (stderr);
    /* These keys belong to the editor. */
    static const int keys[] = { SIGINT, SIGQUIT };
    struct sigaction ignore = { .sa_handler = SIG_IGN }, before[2];
    for (int i = 0; i < 2; i++)
        sigaction (keys[i], &ignore, &before[i]);
    pid_t pid = fork ();
    if (pid == 0) {
        for (int i = 0; i < 2; i++)
            sigaction (keys[i], &before[i], NULL);
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        char *command = NULL;
        if (asprintf (&command, "%s \"$1\"", ed) >= 0)
            execl ("/bin/sh", "sh", "-c", command, "/bin/sh", file, (char *) NULL);
        _exit (127);
    }
    int st = 0;
    pid_t waited = pid;
    if (pid > 0)
        while ((waited = bos_waitpid (pid, &st, 0)) < 0 && errno == EINTR)
            ;
    int err = errno;
    for (int i = 0; i < 2; i++)
        sigaction (keys[i], &before[i], NULL);
    sigaction (SIGCHLD, &chld_save, NULL);
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    if (pid < 0 || waited < 0)
        builtin_error ("cannot run the editor: %s", strerror (err));
    else if (WIFSIGNALED (st))
        fprintf (stderr, "crontab: \"%s\" killed; signal %d (%score dumped)\n", ed,
                 WTERMSIG (st), WCOREDUMP (st) ? "" : "no ");
    else if (WEXITSTATUS (st))
        fprintf (stderr, "crontab: \"%s\" exited with status %d\n", ed, WEXITSTATUS (st));
    else
        return 0;
    return -1;
}

/* Write the table being edited to OUT. Returns 1 when there was one, 0 when
   there was none, -1 on an error. */
static int
bct_fetch (const char *helper, const char *path, FILE *out)
{
    if (helper) {
        char *argv[] = { (char *) "crontab-spool", (char *) "list", NULL };
        int fd = fcntl (fileno (out), F_DUPFD_CLOEXEC, 3);
        if (fd < 0)
            return -1;
        int rc = bct_run_helper (helper, argv, -1, fd);
        if (bct_helper_failed (rc))
            return -1;
        return rc == 0 ? 1 : rc == 2 ? 0 : -1;
    }
    FILE *in = fopen (path, "r");
    if (!in)
        return errno == ENOENT ? 0 : -1;
    int bad = bct_copy_stream (in, out) < 0;
    if (fclose (in) != 0) bad = 1;
    return bad ? -1 : 1;
}

/* Editors may replace their input file. Install only a regular file, never
   an editor-created symlink or special file. */
static int
bct_check_edited (const char *file, struct stat *now)
{
    int fd = open (file, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    int bad = fd < 0 || fstat (fd, now) < 0 || !S_ISREG (now->st_mode);
    if (fd >= 0) close (fd);
    if (bad) builtin_error ("editor did not leave a readable regular crontab");
    return bad ? -1 : 0;
}

/* crontab -e. The copy being edited lives in a private directory and stays
   there, with a message naming it, whenever an edit was not installed. */
static int
bct_edit (const char *helper, const char *path, const char *user)
{
    const char *td = getenv ("TMPDIR");
    char dir[PATH_MAX], orig[PATH_MAX + 16], file[PATH_MAX + 16];
    sigset_t was;
    bos_temp_hold (&was);
    int made = snprintf (dir, sizeof dir, "%s/crontab.XXXXXX", td && *td ? td : "/tmp") < (int) sizeof dir
               && mkdtemp (dir);
    if (made)
        bos_temp_add (AT_FDCWD, dir);
    sigprocmask (SIG_SETMASK, &was, NULL);
    if (!made) {
        builtin_error ("create temp crontab: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    snprintf (orig, sizeof orig, "%s/original", dir);
    snprintf (file, sizeof file, "%s/crontab", dir);
    bos_temp_add (AT_FDCWD, orig);
    bos_temp_add (AT_FDCWD, file);
    int rc = EXECUTION_FAILURE, keep = 0;
    struct stat before, after;
    /* The editor's file is open to its owner whatever the umask. */
    mode_t mask = umask (077);
    FILE *out = fopen (orig, "we");
    umask (mask);
    int had = out ? bct_fetch (helper, path, out) : -1;
    if (had == 0) {
        fprintf (stderr, "no crontab for %s - using an empty one\n", user);
        if (fputs (bct_template, out) == EOF) had = -1;
    }
    if (out && fclose (out) != 0) had = -1;
    if (had < 0 || bct_copy_file (orig, file) != EXECUTION_SUCCESS || chmod (file, 0600) < 0
        || stat (file, &before) < 0) {
        builtin_error ("could not copy the current crontab for editing");
        goto out;
    }
    for (;;) {
        if (bct_run_editor (file) < 0 || bct_check_edited (file, &after) < 0)
            break;
        /* Saving the text again as it was installs it, as on Debian. */
        if (before.st_mtim.tv_sec == after.st_mtim.tv_sec
            && before.st_mtim.tv_nsec == after.st_mtim.tv_nsec
            && bct_unchanged (orig, file)) {
            fputs ("No modification made\n", stderr);
            rc = EXECUTION_SUCCESS;
            break;
        }
        fputs ("crontab: installing new crontab\n", stderr);
        /* from now on what was written stays, also after a signal */
        keep = 1;
        bos_temp_done (file);
        bos_temp_done (dir);
        if (bct_validate (file, file) == 0) {
            rc = helper ? bct_install_helper (helper, file) : bct_copy_file (file, path);
            keep = rc != EXECUTION_SUCCESS;
            break;
        }
        if (!bct_ask ("Do you want to retry the same edit? (y/n) ",
                      "Enter Y or N\n", "Do you want to retry the same edit? (y/n) ")) {
            rc = EXECUTION_SUCCESS;
            break;
        }
    }
    if (keep)
        fprintf (stderr, "crontab: edits left in %s\n", file);
out:
    unlink (orig);
    bos_temp_done (orig);
    if (!keep) {
        unlink (file);
        rmdir (dir);
        bos_temp_done (file);
        bos_temp_done (dir);
    }
    return rc;
}

static const char *const bct_usage_text[] = {
    "usage: crontab [-u user] [-n] file",
    "       crontab [-u user] [-i] {-e | -l | -r}",
    "",
    "    file  install file as the crontab; - is standard input",
    "    -n    only check the syntax of file",
    "    -e    edit the crontab",
    "    -l    list the crontab",
    "    -r    remove the crontab",
    "    -i    ask before -r removes it",
    "    -u    act on this user's crontab",
    NULL
};

/* Report a usage error, when there is one, and the options. */
static int
bct_usage (const char *problem)
{
    if (problem) builtin_error ("usage error: %s", problem);
    for (int i = 0; bct_usage_text[i]; i++) fprintf (stderr, "%s\n", bct_usage_text[i]);
    return EXECUTION_FAILURE;
}


char *crontab_doc[] = {
    "Install, list, edit, or remove a user crontab.",
    "",
    "    crontab FILE",
    "    crontab [-]       (read the table from standard input)",
    "    crontab -n FILE   (check FILE, or -, and install nothing)",
    "    crontab -l",
    "    crontab -e        (edit with $VISUAL, $EDITOR or sensible-editor)",
    "    crontab -r        (-i asks first)",
    "",
    "When -e cannot install the edited text it offers to edit it again, and",
    "otherwise names the file that holds it. -u USER names another account.",
    "",
    "Crontabs live under ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/tabs.",
    (char *)NULL
};

struct builtin crontab_struct = {
    "crontab",
    crontab_builtin,
    BUILTIN_ENABLED,
    crontab_doc,
    "crontab [-u USER] [-n] [FILE|-] | -l | -e | -r",
    0
};
