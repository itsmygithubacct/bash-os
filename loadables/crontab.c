/* SPDX-License-Identifier: MIT AND ISC */
/* Checking the staged table before installation adapted from
   OpenBSD cron V5.0 crontab.c 1.97. */
/* Copyright 1988,1990,1993,1994 by Paul Vixie
 * Copyright (c) 2004 by Internet Systems Consortium, Inc. ("ISC")
 * Copyright (c) 1997,2000 by Internet Software Consortium, Inc.
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND ISC DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS.  IN NO EVENT SHALL ISC BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
 * OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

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
#include "env.h"
#include "make-dirs.h"
#include "child-wait.h"
#include "temp-files.h"
#include "cron-access.h"
#include "cron-table.h"
#include "utility-signal.h"

static const char *
bct_spool_root (void)
{
    return bos_env ("BASHCRON_SPOOL_DIR", "/var/spool/cron");
}

static const char *
bct_user (void)
{
    struct passwd *pw = getpwuid (getuid ());
    return pw ? pw->pw_name : NULL;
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
    int fd = bos_temp_open (tmp);
    if (fd < 0) return NULL;
    FILE *stream = NULL;
    if (fcntl (fd, F_SETFD, FD_CLOEXEC) >= 0) stream = fdopen (fd, "w+");
    if (!stream) {
        int saved = errno;
        close (fd);
        unlink (tmp);
        bos_temp_done (tmp);
        errno = saved;
    }
    return stream;
}

/* Check the descriptor we actually read. Opening nonblocking avoids
   hanging on a FIFO substituted between the lookup and open. */
static FILE *
bct_open (const char *path, int follow)
{
    int fd = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | (follow ? 0 : O_NOFOLLOW));
    if (fd < 0) return NULL;
    struct stat st;
    FILE *in = NULL;
    if (fstat (fd, &st) == 0) {
        if (S_ISREG (st.st_mode)) in = fdopen (fd, "r");
        else errno = EINVAL;
    }
    if (!in) {
        int err = errno;
        close (fd);
        errno = err;
    }
    return in;
}

static int
bct_cat (const char *path, const char *user)
{
    FILE *f = bct_open (path, 0);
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

static int
bct_unchanged (const char *path, const char *edited)
{
    FILE *a = bct_open (path, 0);
    if (!a && errno != ENOENT) return 0;
    FILE *b = bct_open (edited, 0);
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

/* Debian counts newlines as they are consumed. An error at a blank
   is reported one line earlier than an error at the end of the line. */
static int
bct_validate (FILE *in, const char *label)
{
    char line[CT_LINE_SIZE], field[40];
    for (int lineno = 1;; lineno++) {
        enum ct_result result = ct_read (in, line);
        if (result == CT_END) return 0;
        if (result == CT_IO) {
            fprintf (stderr, "%s: %s\n", label, strerror (errno));
            return -1;
        }
        if (lineno > CT_MAX_LINES) {
            fprintf (stderr, "crontab is too long; maximum number of lines is %d.\n", CT_MAX_LINES);
            return -1;
        }
        if (result == CT_CUT) {
            fputs ("new crontab file is missing newline before EOF, can't install.\n", stderr);
            return -1;
        }
        if (result != CT_LINE) {
            fprintf (stderr, "\"%s\":%d: %s\n", label, lineno,
                     result == CT_BINARY ? "NUL in crontab" : "line too long");
            return -1;
        }
        const char *p = line, *name, *value;
        size_t name_len, value_len;
        if (*p == '\n' || ct_assignment (p, &name, &name_len, &value, &value_len)) continue;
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
            fprintf (stderr, "\"%s\":%d: %s\n", label, lineno - !at_eol, err);
            fputs ("errors in crontab file, can't install.\n", stderr);
            return -1;
        }
    }
}

static int bct_install_helper (const char *, FILE *);

/* Validate the exact bytes being published, even if the source is
   replaced. A helper reads an anonymous file. Direct installs use a
   sibling of the destination so that rename is atomic. */
static int
bct_replace (const char *src, const char *dst, const char *helper, int dry_run, int edit)
{
    FILE *in;
    if (!edit && !strcmp (src, "-")) {
        int fd = fcntl (STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
        in = fd < 0 ? NULL : fdopen (fd, "r");
        if (!in && fd >= 0) close (fd);
    } else
        in = bct_open (src, !edit);
    if (!in) {
        if (errno == EINVAL) fprintf (stderr, "%s: Not a regular file.\n", src);
        else fprintf (stderr, "%s: %s\n", src, strerror (errno));
        return 1;
    }
    if (dry_run) {
        int rc = bct_validate (in, src);
        if (fclose (in) != 0 || rc) return 1;
        fputs ("The syntax of the crontab file was successfully checked.\n", stderr);
        return 0;
    }
    char tmp[PATH_MAX];
    FILE *out = helper ? tmpfile () : bct_temp (dst, "tmp", tmp, sizeof tmp);
    if (!out) {
        builtin_error ("create crontab: %s", strerror (errno));
        fclose (in);
        return 1;
    }
    int rc = bct_copy_stream (in, out) != 0;
    if (fclose (in) != 0 || fseek (out, 0, SEEK_SET) != 0) rc = 1;
    if (rc)
        builtin_error ("copy crontab: %s", strerror (errno));
    else if (bct_validate (out, src) != 0)
        rc = -1;
    else if (helper)
        rc = bct_install_helper (helper, out);
    if (fclose (out) != 0) rc = 1;
    if (!helper) {
        if (!rc && rename (tmp, dst) < 0) {
            builtin_error ("install crontab: %s", strerror (errno));
            rc = 1;
        }
        if (rc) unlink (tmp);
        bos_temp_done (tmp);
    }
    return rc;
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
                if (bos_stopped ()) {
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
                        fputs ("crontab: option requires an argument -- 'u'\n", stderr);
                        return bct_usage ("unrecognized option");
                    }
                    list = list->next;
                    name = list->word->word;
                }
                struct passwd *pw = getpwnam (name);
                if (!pw) {
                    fprintf (stderr, "crontab:  user `%s' unknown\n", name);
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
                const char *flags = c + 1;
                if (!*flags) {
                    if (!list->next) {
                        fputs ("crontab: option requires an argument -- 'x'\n", stderr);
                        return bct_usage ("unrecognized option");
                    }
                    list = list->next;
                    flags = list->word->word;
                }
                if (ct_debug (flags) < 0) return bct_usage ("bad debug option");
                break;
            } else {
                fprintf (stderr, "crontab: invalid option -- '%c'\n", *c);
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
    if (!dry_run && !helper && bos_make_dirs (dir, 0700) < 0) {
        builtin_error ("create crontab directory: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (op == 'e')
        return bct_edit (helper, path, user);
    return bct_replace (arg, path, helper, dry_run, 0) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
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
    const char *h = bos_env ("BASHCRON_HELPER", BCT_HELPER_DEFAULT);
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
    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0)
        goto fail_fds;
    fflush (stdout);
    fflush (stderr);
    pid_t pid = fork ();
    if (pid < 0) {
        bos_child_wait_end (&guard);
        goto fail_fds;
    }
    if (pid == 0) {
        bos_child_wait_child (&guard);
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
    bos_child_wait_end (&guard);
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
bct_install_helper (const char *helper, FILE *table)
{
    if (fseek (table, 0, SEEK_SET) < 0) return 1;
    int fd = fcntl (fileno (table), F_DUPFD_CLOEXEC, 3);
    if (fd < 0) return 1;
    char *argv[] = { (char *) "crontab-spool", (char *) "install", NULL };
    int rc = bct_run_helper (helper, argv, fd, -1);
    return bct_helper_failed (rc) || rc != 0;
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
    const char *ed = bos_env2 ("VISUAL", "EDITOR", access ("/usr/bin/sensible-editor", X_OK) == 0 ? "/usr/bin/sensible-editor" : "vi");

    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0)
        return -1;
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
        bos_child_wait_child (&guard);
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
    bos_child_wait_end (&guard);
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
    FILE *in = bct_open (path, 0);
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
    FILE *copy = had < 0 ? NULL : bct_open (orig, 0);
    FILE *work = copy ? fopen (file, "wex") : NULL;
    int bad = !work || bct_copy_stream (copy, work) < 0;
    if (copy) fclose (copy);
    if (work && fclose (work) != 0) bad = 1;
    if (bad || chmod (file, 0600) < 0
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
        int installed = bct_replace (file, path, helper, 0, 1);
        if (installed >= 0) {
            rc = installed;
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

static int
bct_usage (const char *problem)
{
    if (problem) fprintf (stderr, "crontab: usage error: %s\n", problem);
    fputs ("usage:\tcrontab [-u user] [-n] file\n"
           "\tcrontab [ -u user ] [ -i ] { -e | -l | -r }\n\n"
           "\t-h\t(displays this help message)\n\n"
           "\tfile\t(default operation is replace, per 1003.2)\n"
           "\t-n\t(dry run: checks the syntax, then bails out)\n"
           "\t-u user\t(choose the user whose crontab is touched)\n\n"
           "\t-e\t(edit user's crontab)\n"
           "\t-l\t(list user's crontab)\n"
           "\t-r\t(delete user's crontab)\n\n"
           "\t-i\t(prompt before deleting user's crontab)\n", stderr);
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
    "crontab [-u USER] [-n] [FILE|-] | [-i] {-l|-e|-r}",
    0
};
