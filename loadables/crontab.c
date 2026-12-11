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
#include "cron-access.h"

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

static int
bct_edit (const char *path)
{
    const char *ed = getenv ("VISUAL");
    if (!ed || !*ed)
        ed = getenv ("EDITOR");
    if (!ed || !*ed)
        ed = "vi";

    char tmp[PATH_MAX];
    FILE *out = bct_temp (path, "edit", tmp, sizeof tmp);
    if (!out) {
        builtin_error ("create temp crontab: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    FILE *in = fopen (path, "r");
    int bad = 0;
    if (in) {
        bad = bct_copy_stream (in, out) < 0;
        if (fclose (in) != 0) bad = 1;
    } else if (errno != ENOENT) bad = 1;
    if (fclose (out) != 0) bad = 1;
    if (bad) {
        unlink (tmp);
        builtin_error ("could not copy the current crontab for editing");
        return EXECUTION_FAILURE;
    }

    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &chld_set, &prev_mask) < 0) {
        unlink (tmp);
        return EXECUTION_FAILURE;
    }
    if (sigaction (SIGCHLD, &chld_dfl, &chld_save) < 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        unlink (tmp);
        return EXECUTION_FAILURE;
    }

    pid_t pid = fork ();
    if (pid < 0) {
        sigaction (SIGCHLD, &chld_save, NULL);
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        unlink (tmp);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        char *command = NULL;
        if (asprintf (&command, "%s \"$1\"", ed) >= 0)
            execl ("/bin/sh", "sh", "-c", command, "crontab-editor", tmp, (char *) NULL);
        _exit (127);
    }
    int st;
    pid_t w;
    while ((w = waitpid (pid, &st, 0)) < 0 && errno == EINTR) ;
    sigaction (SIGCHLD, &chld_save, NULL);
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    if (w < 0 || !WIFEXITED (st) || WEXITSTATUS (st) != 0) {
        unlink (tmp);
        builtin_error ("editor failed");
        return EXECUTION_FAILURE;
    }
    /* Editors may replace their input file. Publish a regular file with
       private permissions, never an editor-created symlink or special file. */
    int fd = open (tmp, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    struct stat stbuf;
    bad = fd < 0;
    if (fd >= 0) {
        if (fstat (fd, &stbuf) < 0 || !S_ISREG (stbuf.st_mode) ||
            fchmod (fd, stbuf.st_mode & 0600) < 0) bad = 1;
        if (close (fd) < 0) bad = 1;
    }
    if (bad) {
        unlink (tmp);
        builtin_error ("editor did not leave a readable regular crontab");
        return EXECUTION_FAILURE;
    }
    if (bct_unchanged (path, tmp)) {
        unlink (tmp);
        fputs ("crontab: no changes made to crontab\n", stderr);
        return EXECUTION_SUCCESS;
    }
    if (bct_validate (tmp, tmp) < 0 || rename (tmp, path) < 0) {
        unlink (tmp);
        return EXECUTION_FAILURE;
    }
    fputs ("crontab: installing new crontab\n", stderr);
    return EXECUTION_SUCCESS;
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
static const char *const bct_months[] = { "jan","feb","mar","apr","may","jun","jul","aug","sep","oct","nov","dec", NULL };
static const char *const bct_days[] = { "sun","mon","tue","wed","thu","fri","sat", NULL };

/* Read one number or symbolic name the way Debian's get_number does:
   the whole alphanumeric run is one token. Digits are a number. A token
   with a letter matches a name only when the whole token is that name,
   so "monday" is not "mon" and "7mon" is not 7. *pp stops on the first
   character that is not part of the token. */
static int
bct_number (char **pp, int lo, const char *const *names, int *out)
{
    char *p = *pp;
    if (!isalnum ((unsigned char) *p))
        return -1;
    char *start = p;
    int digits = 1, over = 0;
    long v = 0;
    while (isalnum ((unsigned char) *p)) {
        if (!isdigit ((unsigned char) *p))
            digits = 0;
        else if (!over) {
            if (v > (LONG_MAX - 9) / 10)
                over = 1;
            else
                v = v * 10 + (*p - '0');
        }
        p++;
    }
    *pp = p;
    if (!digits) {
        size_t n = (size_t) (p - start);
        if (names)
            for (int i = 0; names[i]; i++)
                if (strlen (names[i]) == n && !strncasecmp (start, names[i], n)) {
                    *out = i + lo;
                    return 0;
                }
        return -1;
    }
    if (over || v > INT_MAX)
        return -1;
    *out = (int) v;
    return 0;
}

static int
bct_fail_at (char **pp, char *p, int *at_eol)
{
    *pp = p;
    *at_eol = (*p == '\0' || *p == '\n');
    return -1;
}

/* One list element: '*', N, or N-M, optionally /step. A slash on a bare
   number is an error. A step of 0 is an error. Endpoints are checked
   after the step so a newline after the step counts on that line.
   A step above (num2 - num1) warns and is still accepted. *pp is left
   on the character after the element. */
static int
bct_element (char **pp, int lo, int hi, const char *const *names, int *at_eol)
{
    char *p = *pp;
    int num1 = lo, num2 = hi, step = 1;
    int starred = 0, ranged = 0;

    if (*p == '*') {
        starred = 1;
        p++;
    } else {
        if (bct_number (&p, lo, names, &num1) < 0)
            return bct_fail_at (pp, p, at_eol);
        if (*p == '-') {
            ranged = 1;
            p++;
            if (bct_number (&p, lo, names, &num2) < 0)
                return bct_fail_at (pp, p, at_eol);
        } else
            num2 = num1;
    }
    if (*p == '/') {
        if (!starred && !ranged)
            return bct_fail_at (pp, p, at_eol);
        p++;
        if (bct_number (&p, 0, NULL, &step) < 0 || step <= 0)
            return bct_fail_at (pp, p, at_eol);
    }
    if (num1 < lo || num1 > hi || num2 < lo || num2 > hi)
        return bct_fail_at (pp, p, at_eol);
    if (step > 1) {
        int span = num2 - num1;
        if (step > span) {
            int maximum = span > 0 ? span : 1;
            fprintf (stderr,
                     "Warning: Step size %i higher than possible maximum of %i\n",
                     step, maximum);
        }
    }
    *pp = p;
    return 0;
}

/* A field is a comma-separated list of elements. Non-blank text glued
   on after the list, including '#', is ignored through the next blank. */
static int
bct_field_span (char **pp, int lo, int hi, const char *const *names, int *at_eol)
{
    char *p = *pp;
    for (;;) {
        if (bct_element (&p, lo, hi, names, at_eol) < 0) {
            *pp = p;
            return -1;
        }
        if (*p == ',') {
            p++;
            continue;
        }
        while (*p && *p != '\n' && *p != ' ' && *p != '\t')
            p++;
        *pp = p;
        return 0;
    }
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
    static const char *const what[] = { "minute", "hour", "day-of-month", "month", "day-of-week" };
    static const int lo[] = { 0, 0, 1, 1, 0 }, hi[] = { 59, 23, 31, 12, 7 };
    while (!bad && (len = getline (&line, &cap, in)) >= 0) {
        if (len && line[len - 1] != '\n') {
            fputs ("new crontab file is missing newline before EOF, can't install.\n", stderr);
            bad = 1;
            break;
        }
        lineno++;
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n' || *p == '#') continue;
        const char *err = NULL;
        int at_eol = 0;
        if (*p == '@') {
            static const char *const kw[] = { "reboot","yearly","annually","monthly","weekly","daily","midnight","hourly", NULL };
            size_t n = strcspn (p + 1, " \t\n");
            int ok = 0;
            char endc = p[1 + n];
            for (int i = 0; kw[i]; i++)
                if (strlen (kw[i]) == n && !strncmp (p + 1, kw[i], n)) ok = 1;
            if (!ok) {
                err = "time specifier";
                at_eol = (endc == '\0' || endc == '\n');
            }
            p += 1 + n;
        } else if (!isdigit ((unsigned char) *p) && *p != '*' && strchr (p, '=')) {
            continue;
        } else {
            for (int i = 0; i < 5 && !err; i++) {
                while (*p == ' ' || *p == '\t') p++;
                if (bct_field_span (&p, lo[i], hi[i],
                                    i == 3 ? bct_months : i == 4 ? bct_days : NULL,
                                    &at_eol) < 0)
                    err = what[i];
            }
        }
        p += strspn (p, " \t");
        /* The sixth field is the command. Debian rejects a command that
           starts with '*', so "* * * * * * true" is a bad command. The
           star is the error, before the newline is counted. A missing
           command is not an error: the line may end after the schedule. */
        if (!err && *p == '*') {
            err = "command";
            at_eol = 0;
        }
        if (err) {
            fprintf (stderr, "\"%s\":%d: bad %s\n", label, bct_reported_line (lineno, at_eol), err);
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

/* Ask before -r -i removes a table. The prompt is flushed before the
   reply is read, and the reply is read from descriptor 0 one byte at a
   time, so a builtin's redirections ("crontab -ri <answer 2>log") see the
   prompt and the answer in order and stdio keeps no stale input or EOF
   state between calls. */
static int
bct_confirm_remove (const char *user)
{
    fprintf (stderr, "Remove %s's crontab? (y/N) ", user);
    fflush (stderr);
    char c, first = 0;
    int got = 0;
    for (;;) {
        ssize_t n = read (0, &c, 1);
        if (n < 0 && errno == EINTR) {
            /* bash's SIGINT handler is installed without SA_RESTART, so
               Ctrl-C lands here. It cancels the prompt: answer no and leave
               the table, as the old fgets(stdin) did; the shell then acts
               on the pending interrupt. Other signals (SIGCHLD, SIGWINCH)
               just resume the read. */
            if (interrupt_state || terminating_signal) {
                fputc ('\n', stderr);
                return 0;
            }
            continue;
        }
        if (n <= 0 || c == '\n') break;
        if (!got++) first = c;
    }
    return got && tolower ((unsigned char) first) == 'y';
}

static const char *bct_helper (void);
static int bct_list_helper (const char *helper, const char *user);
static int bct_install_helper (const char *helper, const char *src);
static int bct_remove_helper (const char *helper, const char *user, int interactive);
static int bct_edit_helper (const char *helper);

int
crontab_builtin (WORD_LIST *list)
{
    char path[PATH_MAX];
    const char *user = NULL;
    if (!list) {
        builtin_error ("usage: crontab FILE | -l | -e | -r");
        return EXECUTION_FAILURE;
    }
    const char *arg = list->word->word;
    if (!strcmp (arg, "--help") || !strcmp (arg, "-h")) {
        extern char *crontab_doc[];
        char *const *dp;
        for (dp = crontab_doc; *dp; dp++)
            puts (*dp);
        return EXECUTION_SUCCESS;
    }
    int dry_run = 0, interactive = 0, opts_done = 0;
    char op = 0;
    arg = NULL;
    /* Single-letter options may be clustered as with getopt(3) ("-il",
       "-ri", "-uNAME", "-iu NAME"), as cron 3.0pl1's crontab accepts them
       (r99-a1-005). The operation (-l, -e, -r) is kept in op; arg is the
       file operand: "-", a word not starting with '-', or any word after
       "--", which ends the options as with getopt(3) ("crontab -- FILE"). */
    for (; list; list = list->next) {
        const char *word = list->word->word;
        if (opts_done || word[0] != '-' || !word[1]) {
            if (arg || op) { builtin_error ("unexpected extra argument"); return EXECUTION_FAILURE; }
            arg = word;
            continue;
        }
        if (!strcmp (word, "--")) {
            opts_done = 1;
            continue;
        }
        if (word[1] == '-') {
            builtin_error ("unknown option: %s", word);
            return EXECUTION_FAILURE;
        }
        for (const char *c = word + 1; *c; c++) {
            if (*c == 'u') {
                const char *name = c + 1;
                if (!*name) {
                    if (!list->next) { builtin_error ("-u needs a user"); return EXECUTION_FAILURE; }
                    list = list->next;
                    name = list->word->word;
                }
                struct passwd *pw = getpwnam (name);
                if (!pw || (getuid () && pw->pw_uid != getuid ())) {
                    builtin_error ("must be privileged to use -u for another user");
                    return EXECUTION_FAILURE;
                }
                user = name;
                break;
            } else if (*c == 'i') interactive = 1;
            else if (*c == 'n') dry_run = 1;
            else if (*c == 'l' || *c == 'e' || *c == 'r') {
                if (arg || op) { builtin_error ("unexpected extra argument"); return EXECUTION_FAILURE; }
                op = *c;
            } else {
                builtin_error ("unknown option: -%c", *c);
                return EXECUTION_FAILURE;
            }
        }
    }
    if (!arg && !op) { builtin_error ("missing operation or file"); return EXECUTION_FAILURE; }
    if (dry_run && op) {
        builtin_error ("-n requires a file or standard input");
        return EXECUTION_FAILURE;
    }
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
    if (op == 'e') {
        if (helper)
            return bct_edit_helper (helper);
        return bct_edit (path);
    }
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
    while ((waited = waitpid (pid, &st, 0)) < 0 && errno == EINTR)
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

static int
bct_copy_path (const char *src, const char *dst)
{
    FILE *in = fopen (src, "r");
    if (!in)
        return -1;
    FILE *out = fopen (dst, "w");
    if (!out) {
        fclose (in);
        return -1;
    }
    int bad = bct_copy_stream (in, out) < 0;
    if (fclose (in) != 0)
        bad = 1;
    if (fclose (out) != 0)
        bad = 1;
    return bad ? -1 : 0;
}

static int
bct_edit_helper (const char *helper)
{
    const char *ed = getenv ("VISUAL");
    if (!ed || !*ed)
        ed = getenv ("EDITOR");
    if (!ed || !*ed)
        ed = "vi";
    const char *td = getenv ("TMPDIR");
    if (!td || !*td)
        td = "/tmp";
    char orig[PATH_MAX], edited[PATH_MAX];
    if (snprintf (orig, sizeof orig, "%s/crontab.orig.XXXXXX", td) >= (int) sizeof orig ||
        snprintf (edited, sizeof edited, "%s/crontab.edit.XXXXXX", td) >= (int) sizeof edited)
        return EXECUTION_FAILURE;
    int ofd = mkstemp (orig);
    int efd = mkstemp (edited);
    if (ofd < 0 || efd < 0) {
        if (ofd >= 0) { close (ofd); unlink (orig); }
        if (efd >= 0) { close (efd); unlink (edited); }
        builtin_error ("create temp crontab: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    close (efd);
    char *argv[] = { (char *) "crontab-spool", (char *) "list", NULL };
    int rc = bct_run_helper (helper, argv, -1, ofd);
    if (rc != 0 && rc != 2) {
        unlink (orig);
        unlink (edited);
        (void) bct_helper_failed (rc);
        return EXECUTION_FAILURE;
    }
    if (bct_copy_path (orig, edited) < 0) {
        unlink (orig);
        unlink (edited);
        builtin_error ("could not copy the current crontab for editing");
        return EXECUTION_FAILURE;
    }

    struct sigaction chld_dfl, chld_save;
    memset (&chld_dfl, 0, sizeof chld_dfl);
    chld_dfl.sa_handler = SIG_DFL;
    sigemptyset (&chld_dfl.sa_mask);
    sigset_t chld_set, prev_mask;
    sigemptyset (&chld_set);
    sigaddset (&chld_set, SIGCHLD);
    if (sigprocmask (SIG_BLOCK, &chld_set, &prev_mask) < 0) {
        unlink (orig);
        unlink (edited);
        return EXECUTION_FAILURE;
    }
    if (sigaction (SIGCHLD, &chld_dfl, &chld_save) < 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        unlink (orig);
        unlink (edited);
        return EXECUTION_FAILURE;
    }
    pid_t pid = fork ();
    if (pid < 0) {
        sigaction (SIGCHLD, &chld_save, NULL);
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        unlink (orig);
        unlink (edited);
        return EXECUTION_FAILURE;
    }
    if (pid == 0) {
        sigprocmask (SIG_SETMASK, &prev_mask, NULL);
        char *command = NULL;
        if (asprintf (&command, "%s \"$1\"", ed) >= 0)
            execl ("/bin/sh", "sh", "-c", command, "crontab-editor", edited, (char *) NULL);
        _exit (127);
    }
    int st;
    pid_t waited;
    while ((waited = waitpid (pid, &st, 0)) < 0 && errno == EINTR)
        ;
    sigaction (SIGCHLD, &chld_save, NULL);
    sigprocmask (SIG_SETMASK, &prev_mask, NULL);
    if (waited < 0 || !WIFEXITED (st) || WEXITSTATUS (st) != 0) {
        unlink (orig);
        unlink (edited);
        builtin_error ("editor failed");
        return EXECUTION_FAILURE;
    }
    int fd = open (edited, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
    struct stat stbuf;
    int bad = fd < 0;
    if (fd >= 0) {
        if (fstat (fd, &stbuf) < 0 || !S_ISREG (stbuf.st_mode) ||
            fchmod (fd, stbuf.st_mode & 0600) < 0 ||
            lseek (fd, 0, SEEK_SET) < 0)
            bad = 1;
    }
    if (bad) {
        if (fd >= 0)
            close (fd);
        unlink (orig);
        unlink (edited);
        builtin_error ("editor did not leave a readable regular crontab");
        return EXECUTION_FAILURE;
    }
    if (bct_unchanged (orig, edited)) {
        close (fd);
        unlink (orig);
        unlink (edited);
        fputs ("crontab: no changes made to crontab\n", stderr);
        return EXECUTION_SUCCESS;
    }
    if (bct_validate (edited, edited) < 0) {
        close (fd);
        unlink (orig);
        unlink (edited);
        return EXECUTION_FAILURE;
    }
    rc = bct_install_fd (helper, fd);
    unlink (orig);
    unlink (edited);
    if (rc != EXECUTION_SUCCESS)
        return rc;
    fputs ("crontab: installing new crontab\n", stderr);
    return EXECUTION_SUCCESS;
}

char *crontab_doc[] = {
    "Install, list, edit, or remove a user crontab.",
    "",
    "    crontab FILE",
    "    crontab -         (read the tab from standard input)",
    "    crontab -n FILE   (check FILE, or -, and install nothing)",
    "    crontab -l",
    "    crontab -e",
    "    crontab -r",
    "",
    "Crontabs live under ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/tabs.",
    (char *)NULL
};

struct builtin crontab_struct = {
    "crontab",
    crontab_builtin,
    BUILTIN_ENABLED,
    crontab_doc,
    "crontab [-n] FILE|- | -l | -e | -r",
    0
};
