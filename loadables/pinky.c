/* SPDX-License-Identifier: MIT */
/* pinky.c — short login heading, or a password-file report for named users.
 *
 * Written from the manual summary and the observed behaviour of Debian's
 * pinky (coreutils 9.7): the heading widths, which flags accumulate, the
 * password-file lines, an & in the real name, and the option errors.
 * The sessions come from systemd-logind, through the code of who.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#include <pwd.h>
#include <sys/stat.h>
#include <time.h>
#include "loadables.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

extern char *dist_version;
extern int bashos_who_iso_times (void);
extern int bashos_login_sessions (int (*) (void *, const char *, const char *, const char *, time_t), void *);

struct pinky_opts {
    int long_fmt;
    int omit_home;
    int omit_project;
    int omit_plan;
    int omit_heading;
    int omit_name;
    int omit_where;
    int omit_idle;
};

static char *
dup_str (const char *text)
{
    size_t n = strlen (text) + 1;
    char *copy = malloc (n);
    if (copy)
        memcpy (copy, text, n);
    return copy;
}

/* Real name: the gecos field up to the first comma. Each & is the login
   name with its first ASCII letter capitalized. A backslash does not
   hide the &. */
static char *
expand_gecos (const char *gecos, const char *user)
{
    const char *comma = strchr (gecos, ',');
    size_t glen = comma ? (size_t) (comma - gecos) : strlen (gecos);
    size_t ulen = strlen (user);
    size_t need = 1;
    size_t i, outn = 0;
    char *cap, *out;

    for (i = 0; i < glen; i++)
        need += gecos[i] == '&' ? ulen : 1;
    cap = dup_str (user);
    out = malloc (need);
    if (!cap || !out) {
        free (cap);
        free (out);
        return NULL;
    }
    if (cap[0] >= 'a' && cap[0] <= 'z')
        cap[0] = (char) (cap[0] - 'a' + 'A');
    for (i = 0; i < glen; i++) {
        if (gecos[i] != '&') {
            out[outn++] = gecos[i];
            continue;
        }
        memcpy (out + outn, cap, ulen);
        outn += ulen;
    }
    out[outn] = 0;
    free (cap);
    return out;
}

/* The right-hand label starts at column 40. A longer left side is printed
   with no padding, so the label follows it immediately. */
static void
field_pair (const char *left_label, const char *left_value,
            const char *right_label, const char *right_value)
{
    size_t n = strlen (left_label) + strlen (left_value);
    fputs (left_label, stdout);
    fputs (left_value, stdout);
    while (n < 40) {
        putchar (' ');
        n++;
    }
    fputs (right_label, stdout);
    fputs (right_value, stdout);
    putchar ('\n');
}

/* A regular owner-readable file is copied after PREFIX. A symlink is
   followed. A directory prints PREFIX and no body. A missing path, or a
   file the owner cannot read, is skipped. Returns 0 when there is nothing
   to copy. */
static int
append_note (const char *home, const char *dot, const char *prefix)
{
    size_t hl;
    char *path;
    struct stat st;
    int fd, rc = 0;

    if (!home || !home[0])
        return 0;
    hl = strlen (home);
    path = malloc (hl + strlen (dot) + 2);
    if (!path)
        return -1;
    sprintf (path, home[hl - 1] == '/' ? "%s%s" : "%s/%s", home, dot);
    if (stat (path, &st) < 0) {
        free (path);
        return 0;
    }
    if (S_ISDIR (st.st_mode)) {
        fputs (prefix, stdout);
        free (path);
        return 0;
    }
    if (!S_ISREG (st.st_mode) || (st.st_mode & S_IRUSR) == 0) {
        free (path);
        return 0;
    }
    do
        fd = open (path, O_RDONLY | O_CLOEXEC);
    while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        free (path);
        return 0;
    }
    fputs (prefix, stdout);
    for (;;) {
        char buf[4096];
        ssize_t got = read (fd, buf, sizeof buf);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            rc = -1;
            break;
        }
        if (got == 0)
            break;
        if (fwrite (buf, 1, (size_t) got, stdout) != (size_t) got) {
            rc = -1;
            break;
        }
    }
    close (fd);
    if (rc < 0)
        builtin_error ("error reading %s", path);
    free (path);
    return rc;
}

static int
print_user (const char *name, const struct pinky_opts *opt)
{
    struct passwd *pw = getpwnam (name);
    char *real = NULL, *saved_name = NULL, *saved_dir = NULL, *saved_shell = NULL;
    int rc = 0;

    if (!pw) {
        field_pair ("Login name: ", name, "In real life:  ", "???");
        return ferror (stdout) ? -1 : 0;
    }
    real = expand_gecos (pw->pw_gecos ? pw->pw_gecos : "", pw->pw_name);
    saved_name = dup_str (pw->pw_name);
    saved_dir = dup_str (pw->pw_dir ? pw->pw_dir : "");
    saved_shell = dup_str (pw->pw_shell ? pw->pw_shell : "");
    if (!real || !saved_name || !saved_dir || !saved_shell) {
        builtin_error ("memory exhausted");
        rc = -1;
        goto done;
    }
    field_pair ("Login name: ", saved_name, "In real life:  ", real);
    if (!opt->omit_home)
        field_pair ("Directory: ", saved_dir, "Shell:  ", saved_shell);
    if (!opt->omit_project && saved_dir[0]
        && append_note (saved_dir, ".project", "Project: ") < 0) {
        rc = -1;
        goto done;
    }
    if (!opt->omit_plan && saved_dir[0]
        && append_note (saved_dir, ".plan", "Plan:\n") < 0) {
        rc = -1;
        goto done;
    }
    putchar ('\n');
    if (ferror (stdout))
        rc = -1;
done:
    free (real);
    free (saved_name);
    free (saved_dir);
    free (saved_shell);
    return rc;
}

/* The When column is the width of the login time plus one space.
   A C or POSIX time locale uses "Dec 10 14:51" (12). Any other locale
   uses "2026-12-10 14:51" (16). */
static int pinky_wide;

static int
wide_time_column (void)
{
    return pinky_wide;
}

static int
print_heading (const struct pinky_opts *opt)
{
    int wide = wide_time_column ();
    const char *line;

    if (opt->omit_heading)
        return 0;
    if (opt->omit_idle)
        line = wide ? "Login     TTY      When            \n"
                    : "Login     TTY      When        \n";
    else if (opt->omit_where)
        line = wide ? "Login     TTY      Idle   When            \n"
                    : "Login     TTY      Idle   When        \n";
    else if (opt->omit_name)
        line = wide ? "Login     TTY      Idle   When             Where\n"
                    : "Login     TTY      Idle   When         Where\n";
    else
        line = wide ? "Login    Name                 TTY      Idle   When             Where\n"
                    : "Login    Name                 TTY      Idle   When         Where\n";
    return fputs (line, stdout) < 0 ? -1 : 0;
}

/* One line of the short report. */
struct pinky_report {
    const struct pinky_opts *opt;
    const char **users;
    size_t nusers;
};

static int
print_session (void *data, const char *user, const char *line, const char *host, time_t when)
{
    const struct pinky_report *r = data;
    const struct pinky_opts *opt = r->opt;
    const char *space = strchr (line, ' '), *device = space ? space + 1 : line;
    char path[4096], text[64] = "?";
    struct stat st;
    struct tm tm;
    int have;

    if (r->nusers) {
        size_t i = 0;
        while (i < r->nusers && strcmp (r->users[i], user))
            i++;
        if (i == r->nusers)
            return 0;
    }
    snprintf (path, sizeof path, device[0] == '/' ? "%s" : "/dev/%s", device);
    have = stat (path, &st) == 0;
    printf ("%-8s", user);
    if (!opt->omit_name) {
        struct passwd *pw = getpwnam (user);
        char *real = pw ? expand_gecos (pw->pw_gecos ? pw->pw_gecos : "", pw->pw_name) : NULL;
        if (pw && !real) {
            builtin_error ("memory exhausted");
            return -1;
        }
        if (real)
            printf (" %-19.19s", real);
        else
            printf (" %19s", "        ???");
        free (real);
    }
    printf (" %c%-8s", !have ? '?' : st.st_mode & S_IWGRP ? ' ' : '*', line);
    if (!opt->omit_idle) {
        char idle[32] = "?????";
        if (have) {
            time_t age = time (NULL) - st.st_atime;
            if (age < 60)
                strcpy (idle, "     ");
            else if (age < 24 * 60 * 60)
                snprintf (idle, sizeof idle, "%02d:%02d", (int) (age / 3600), (int) (age / 60 % 60));
            else
                snprintf (idle, sizeof idle, "%lldd", (long long) (age / (24 * 60 * 60)));
        }
        printf (" %-6s", idle);
    }
    if (localtime_r (&when, &tm))
        strftime (text, sizeof text, wide_time_column () ? "%Y-%m-%d %H:%M" : "%b %e %H:%M", &tm);
    printf (" %s", text);
    if (!opt->omit_where && host[0])
        printf (" %s", host);
    putchar ('\n');
    return ferror (stdout) ? -1 : 0;
}

static int
exact_long (const char *body, size_t n, const char *name)
{
    return n == strlen (name) && memcmp (body, name, n) == 0;
}

/* 0 accepted, 2 help, 3 version, -1 error already reported. */
static int
long_option (const char *word, struct pinky_opts *opt)
{
    const char *body = word + 2;
    const char *eq = strchr (body, '=');
    size_t n = eq ? (size_t) (eq - body) : strlen (body);
    int known = exact_long (body, n, "lookup") || exact_long (body, n, "help")
        || exact_long (body, n, "version");

    (void) opt;
    if (!known || eq) {
        bos_shim_bad_option (word, 0, "pinky");
        return -1;
    }
    if (exact_long (body, n, "help"))
        return 2;
    if (exact_long (body, n, "version"))
        return 3;
    return 0;
}

static int
short_option (const char *word, struct pinky_opts *opt)
{
    const char *s;
    for (s = word + 1; *s; s++) {
        switch (*s) {
        case 'l': opt->long_fmt = 1; break;
        case 's': opt->long_fmt = 0; break;
        case 'b': opt->omit_home = 1; break;
        case 'h': opt->omit_project = 1; break;
        case 'p': opt->omit_plan = 1; break;
        case 'f': opt->omit_heading = 1; break;
        case 'w': opt->omit_name = 1; break;
        case 'i': opt->omit_name = 1; opt->omit_where = 1; break;
        case 'q':
            opt->omit_name = 1;
            opt->omit_where = 1;
            opt->omit_idle = 1;
            break;
        default:
            bos_shim_bad_option (word, *s, "pinky");
            return -1;
        }
    }
    return 0;
}

static int
add_user (const char ***users, size_t *n, size_t *cap, const char *word)
{
    if (*n == *cap) {
        size_t next = *cap ? *cap * 2 : 8;
        const char **grown = realloc (*users, next * sizeof *grown);
        if (!grown)
            return -1;
        *users = grown;
        *cap = next;
    }
    (*users)[(*n)++] = word;
    return 0;
}

static int
pinky_help (void)
{
    if (bos_gnu_help ("pinky"))
        return EXECUTION_SUCCESS;
    puts ("Usage: pinky [OPTION]... [USER]...");
    puts ("Print a short login report, or details for named users.");
    return ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

int
pinky_builtin (WORD_LIST *list)
{
    struct pinky_opts opt;
    const char **users = NULL;
    size_t nusers = 0, cap = 0, i;
    int ended = 0, saw_operand = 0, posix, rc = EXECUTION_SUCCESS;
    const char *cur = setlocale (LC_ALL, NULL);
    char *saved_locale = cur ? dup_str (cur) : NULL;

    /* as who does it, and before the locale of the process is set */
    pinky_wide = bashos_who_iso_times ();
    memset (&opt, 0, sizeof opt);
    if (saved_locale)
        setlocale (LC_ALL, "");
    posix = getenv ("POSIXLY_CORRECT") != NULL;

    for (; list; list = list->next) {
        const char *word = list->word->word;
        int is_option = !ended && word[0] == '-' && word[1]
            && !(posix && saw_operand);
        int kind;

        if (!ended && !strcmp (word, "--")) {
            ended = 1;
            continue;
        }
        if (!is_option) {
            if (add_user (&users, &nusers, &cap, word) < 0) {
                builtin_error ("memory exhausted");
                rc = EXECUTION_FAILURE;
                goto done;
            }
            saw_operand = 1;
            continue;
        }
        if (word[1] == '-')
            kind = long_option (word, &opt);
        else
            kind = short_option (word, &opt);
        if (kind < 0) {
            rc = EXECUTION_FAILURE;
            goto done;
        }
        if (kind == 2) {
            rc = pinky_help ();
            goto done;
        }
        if (kind == 3) {
            printf ("pinky (bash-os) %s\n", dist_version ? dist_version : "");
            rc = ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            goto done;
        }
    }

    if (opt.long_fmt) {
        if (nusers == 0) {
            builtin_error ("no username specified; at least one must be specified when using -l");
            bos_shim_try_help ("pinky");
            rc = EXECUTION_FAILURE;
            goto done;
        }
        for (i = 0; i < nusers; i++) {
            if (print_user (users[i], &opt) < 0) {
                rc = EXECUTION_FAILURE;
                goto done;
            }
        }
    } else if (print_heading (&opt) < 0) {
        rc = EXECUTION_FAILURE;
        goto done;
    } else {
        struct pinky_report report = { &opt, users, nusers };
        if (bashos_login_sessions (print_session, &report) < 0)
            rc = EXECUTION_FAILURE;
    }
    if (ferror (stdout))
        rc = EXECUTION_FAILURE;
done:
    free (users);
    if (saved_locale) {
        setlocale (LC_ALL, saved_locale);
        free (saved_locale);
    }
    return rc;
}

char *pinky_doc[] = {
    "Print a short login report, or details for named users.",
    "",
    "With no USER, list the login sessions: name, terminal, idle time,",
    "login time and remote host. With USERs, only theirs.",
    "-l prints each named user from the password file: the login",
    "name, the real name up to the first comma, the home directory",
    "and the shell. An & in the real name is the login name with",
    "its first letter capitalized. -b leaves out the directory and",
    "the shell. A missing name prints ??? and nothing more.",
    "-s selects the short report, which is the default. The last",
    "of -l and -s wins.",
    "-f leaves out the heading. -w leaves out the real name.",
    "-i also leaves out the remote place. -q also leaves out idle time.",
    "-h leaves out a project file and -p a plan file.",
    (char *) NULL
};

struct builtin pinky_struct = {
    "pinky", pinky_builtin, BUILTIN_ENABLED, pinky_doc,
    "pinky [OPTION]... [USER]...", 0
};
