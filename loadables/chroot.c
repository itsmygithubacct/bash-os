/* SPDX-License-Identifier: MIT */
/* chroot.c — run a command with a different root directory.
 *
 * Written from the chroot(8) manual and from Debian's chroot (coreutils
 * 9.7): which options exist, when --skip-chdir is refused, how a user
 * and group are applied after the root changes, and the status values.
 * The root is changed in the child, so this shell keeps its own root.
 * Status 125 is chroot's own failure. A command that cannot be found is
 * 127, and one that is found but cannot be run is 126.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <inttypes.h>
#include <grp.h>
#include <pwd.h>
#include <sys/stat.h>
#include <sys/wait.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "bos-gnu-help.h"
#include "child-wait.h"
#include "command-run.h"

extern char *dist_version;

enum { CR_FAIL = 125 };

static const struct bos_longopt cr_longopts[] = {
    { "groups", BOS_REQ_ARG, 1 },
    { "userspec", BOS_REQ_ARG, 2 },
    { "skip-chdir", BOS_NO_ARG, 3 },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static int
cr_blank (unsigned char c)
{
    return c == ' ' || (c >= '\t' && c <= '\r');
}

/* The same directory as the process's current root. A missing path is not. */
static int
cr_is_old_root (const char *path)
{
    struct stat here, root;

    if (stat (path, &here) != 0 || stat ("/", &root) != 0)
        return 0;
    return here.st_dev == root.st_dev && here.st_ino == root.st_ino;
}

/* A decimal id. Leading blanks and one '+' are skipped. USER rejects the
   all-ones value; GROUP accepts every value that fits in gid_t. */
static int
cr_number (const char *text, int user, unsigned long long *value)
{
    unsigned long long v = 0, limit;

    while (cr_blank ((unsigned char) *text))
        text++;
    if (*text == '+')
        text++;
    if (*text < '0' || *text > '9')
        return -1;
    limit = user ? (unsigned long long) (uid_t) -1 - 1
                 : (unsigned long long) (gid_t) -1;
    for (; *text >= '0' && *text <= '9'; text++)
    {
        unsigned digit = (unsigned) (*text - '0');

        if (v > (limit - digit) / 10)
            return -1;
        v = v * 10 + digit;
    }
    if (*text != '\0')
        return -1;
    *value = v;
    return 0;
}

/* 0 when TEXT names a group or is a decimal gid. The text has no leading
   blanks. A single trailing colon is ignored when the rest is a group. */
static int
cr_gid (const char *text, gid_t *gid)
{
    struct group *gr;
    unsigned long long v;
    size_t n;

    if (text[0] != '+')
    {
        gr = getgrnam (text);
        if (gr)
        {
            *gid = gr->gr_gid;
            return 0;
        }
    }
    if (cr_number (text, 0, &v) == 0)
    {
        *gid = (gid_t) v;
        return 0;
    }
    n = strlen (text);
    if (n > 1 && text[n - 1] == ':' && text[n - 2] != ':')
    {
        char *copy = strndup (text, n - 1);

        if (!copy)
            return -2;
        if (cr_gid (copy, gid) == 0)
        {
            free (copy);
            return 0;
        }
        free (copy);
    }
    return -1;
}

/* Resolve a user token that is not empty. *known is set when the password
   database has an entry. *name is that entry's name. */
static int
cr_user (const char *text, uid_t *uid, gid_t *primary, int *known, char **name)
{
    const char *token = text;
    struct passwd *pw = NULL;
    unsigned long long v;

    *name = NULL;
    *known = 0;
    while (cr_blank ((unsigned char) *token))
        token++;
    if (*token == '\0')
        return -1;
    if (token[0] != '+')
        pw = getpwnam (token);
    if (!pw && cr_number (token, 1, &v) == 0)
        pw = getpwuid ((uid_t) v);
    if (pw)
    {
        *uid = pw->pw_uid;
        *primary = pw->pw_gid;
        *known = 1;
        *name = strdup (pw->pw_name);
        return *name ? 0 : -2;
    }
    if (cr_number (token, 1, &v) == 0)
    {
        *uid = (uid_t) v;
        return 0;
    }
    return -1;
}

static void
cr_fail (const char *text)
{
    fprintf (stderr, "chroot: %s\n", text);
    _exit (CR_FAIL);
}

static void
cr_fail_err (const char *text, int err)
{
    fprintf (stderr, "chroot: %s: %s\n", text, strerror (err));
    _exit (CR_FAIL);
}

/* Supplemental groups named as g1,g2,..,gN. Empty pieces are skipped.
   A list that is only commas is refused. An empty argument clears the list. */
static int
cr_group_list (const char *text, gid_t **out, int *nout)
{
    const char *p = text;
    gid_t *list = NULL;
    int n = 0, cap = 0, any = 0;

    *out = NULL;
    *nout = 0;
    if (*text == '\0')
        return 0;
    while (*p)
    {
        const char *start, *comma;
        char *piece;
        gid_t gid;
        int rc;

        start = p;
        comma = strchr (p, ',');
        if (!comma)
            comma = p + strlen (p);
        piece = strndup (start, (size_t) (comma - start));
        if (!piece)
        {
            free (list);
            cr_fail ("memory exhausted");
        }
        p = piece;
        while (cr_blank ((unsigned char) *p))
            p++;
        if (*p != '\0')
        {
            any = 1;
            rc = cr_gid (p, &gid);
            if (rc == -2)
            {
                free (piece);
                free (list);
                cr_fail ("memory exhausted");
            }
            if (rc != 0)
            {
                const char *quoted = bos_q (p);

                fprintf (stderr, "chroot: invalid group %s\n",
                         quoted ? quoted : p);
                free (piece);
                free (list);
                _exit (CR_FAIL);
            }
            if (n == cap)
            {
                int next = cap ? cap * 2 : 8;
                gid_t *grown = realloc (list, (size_t) next * sizeof *list);

                if (!grown)
                {
                    free (piece);
                    free (list);
                    cr_fail ("memory exhausted");
                }
                list = grown;
                cap = next;
            }
            list[n++] = gid;
        }
        free (piece);
        if (*comma == '\0')
            break;
        p = comma + 1;
    }
    if (!any)
    {
        const char *quoted = bos_q (text);

        fprintf (stderr, "chroot: invalid group list %s\n",
                 quoted ? quoted : text);
        free (list);
        _exit (CR_FAIL);
    }
    *out = list;
    *nout = n;
    return 0;
}

static void
cr_set_groups (const gid_t *list, int n)
{
    if (setgroups ((size_t) n, n ? list : NULL) != 0)
        cr_fail_err ("failed to set supplemental groups", errno);
}

/* The password entry's groups, when the user named no group of their own. */
static void
cr_login_groups (const char *name, gid_t primary)
{
    int n = 16;
    gid_t *list = malloc ((size_t) n * sizeof *list);

    if (!list)
        cr_fail ("memory exhausted");
    for (;;)
    {
        int want = n;

        if (getgrouplist (name, primary, list, &want) >= 0)
        {
            cr_set_groups (list, want);
            free (list);
            return;
        }
        if (want <= n)
        {
            int err = errno;

            free (list);
            cr_fail_err ("failed to get supplemental groups", err);
        }
        {
            gid_t *grown = realloc (list, (size_t) want * sizeof *list);

            if (!grown)
            {
                free (list);
                cr_fail ("memory exhausted");
            }
            list = grown;
            n = want;
        }
    }
}

/* USER:GROUP, applied only after the root has changed so the password
   and group files are the ones inside it. A dot is accepted in place of
   the colon when that reading is a real user and group. */
static void
cr_credentials (const char *spec, const char *groups)
{
    int have_user = 0, have_group = 0, known = 0, named = 0;
    uid_t uid = 0;
    gid_t gid = 0, primary = 0;
    char *name = NULL;
    const char *use = spec ? spec : "";
    char *rewritten = NULL;
    const char *colon, *user, *group;

    if (*use && !strchr (use, ':'))
    {
        const char *dot = strchr (use, '.');
        uid_t try_uid;
        gid_t try_primary, try_gid;
        int try_known;
        char *try_name = NULL;

        if (dot && !strchr (dot + 1, '.') && dot[1] != '\0'
            && cr_user (use, &try_uid, &try_primary, &try_known, &try_name) != 0)
        {
            char *copy = strdup (use);
            const char *gtext;
            int user_ok = 1, group_ok = 0;

            free (try_name);
            if (!copy)
                cr_fail ("memory exhausted");
            copy[dot - use] = '\0';
            gtext = copy + (dot - use) + 1;
            if (copy[0] != '\0'
                && cr_user (copy, &try_uid, &try_primary, &try_known, &try_name) != 0)
                user_ok = 0;
            if (user_ok && cr_gid (gtext, &try_gid) == 0)
                group_ok = 1;
            free (try_name);
            if (user_ok && group_ok)
            {
                fprintf (stderr, "chroot: warning: '.' should be ':'\n");
                rewritten = copy;
                use = rewritten;
            }
            else
                free (copy);
        }
        else
            free (try_name);
    }

    colon = strchr (use, ':');
    user = use;
    group = colon ? colon + 1 : NULL;
    if (colon)
    {
        char *user_copy = strndup (use, (size_t) (colon - use));

        if (!user_copy)
            cr_fail ("memory exhausted");
        if (user_copy[0] != '\0')
        {
            int rc = cr_user (user_copy, &uid, &primary, &known, &name);

            if (rc == -2)
            {
                free (user_copy);
                cr_fail ("memory exhausted");
            }
            if (rc != 0)
            {
                free (user_copy);
                cr_fail ("invalid user");
            }
            have_user = 1;
            named = user_copy[0] != '+' && getpwnam (user_copy) != NULL;
        }
        free (user_copy);
        if (group[0] == ':' && group[1] == '\0')
        {
            if (!have_user)
                group = "";
            else if (named)
                group = "";
            else
            {
                free (name);
                free (rewritten);
                cr_fail ("invalid spec");
            }
        }
        if (group[0] != '\0')
        {
            const char *token = group;

            while (cr_blank ((unsigned char) *token))
                token++;
            if (*token == '\0' || cr_gid (token, &gid) != 0)
            {
                free (name);
                free (rewritten);
                cr_fail ("invalid group");
            }
            have_group = 1;
        }
    }
    else if (use[0] != '\0')
    {
        int rc = cr_user (use, &uid, &primary, &known, &name);

        if (rc == -2)
            cr_fail ("memory exhausted");
        if (rc != 0)
            cr_fail ("invalid user");
        have_user = 1;
    }
    free (rewritten);

    if (have_user && !known && !have_group)
    {
        fprintf (stderr, "chroot: no group specified for unknown uid: %ju\n",
                 (uintmax_t) uid);
        free (name);
        _exit (CR_FAIL);
    }
    if (groups)
    {
        gid_t *list = NULL;
        int n = 0;

        cr_group_list (groups, &list, &n);
        cr_set_groups (list, n);
        free (list);
    }
    else if (have_user && !have_group)
    {
        if (!name)
            cr_fail ("memory exhausted");
        cr_login_groups (name, primary);
    }
    else if (have_user && have_group && known)
        cr_set_groups (&gid, 1);
    else if (have_user && have_group)
        cr_set_groups (NULL, 0);

    if (have_group || have_user)
    {
        gid_t chosen = have_group ? gid : primary;

        if (setgid (chosen) != 0)
        {
            free (name);
            cr_fail_err ("failed to set group-ID", errno);
        }
    }
    if (have_user && setuid (uid) != 0)
    {
        free (name);
        cr_fail_err ("failed to set user-ID", errno);
    }
    free (name);
}

static int
cr_launch (const char *root, int skip, const char *spec, const char *groups,
           char **argv)
{
    bos_child_wait waiting;
    pid_t pid;
    int status = 0;

    if (bos_child_wait_begin (&waiting) < 0)
    {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        return CR_FAIL;
    }
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid = bos_owns_process () ? 0 : fork ();
    if (pid < 0)
    {
        int err = errno;

        bos_child_wait_end (&waiting);
        builtin_error ("fork: %s", strerror (err));
        return CR_FAIL;
    }
    if (pid == 0)
    {
        int err;
        const char *quoted;

        bos_prepare_child ();
        bos_child_wait_child (&waiting);
        if (chroot (root) != 0)
        {
            err = errno;
            quoted = bos_qaf (root);
            fprintf (stderr, "chroot: cannot change root directory to %s: %s\n",
                     quoted ? quoted : root, strerror (err));
            _exit (CR_FAIL);
        }
        if (!skip && chdir ("/") != 0)
            cr_fail_err ("cannot chdir to root directory", errno);
        cr_credentials (spec, groups);
        bos_exec_program (argv[0], argv, NULL, 0);
        err = errno;
        quoted = bos_q (argv[0]);
        fprintf (stderr, "chroot: failed to run command %s: %s\n",
                 quoted ? quoted : argv[0], strerror (err));
        _exit (err == ENOENT ? 127 : 126);
    }
    while (bos_wait_program (pid, &status) < 0)
    {
        if (errno == EINTR)
            continue;
        {
            int err = errno;

            bos_child_wait_end (&waiting);
            builtin_error ("waitpid: %s", strerror (err));
            return CR_FAIL;
        }
    }
    bos_child_wait_end (&waiting);
    if (WIFEXITED (status))
        return WEXITSTATUS (status);
    if (WIFSIGNALED (status))
        return 128 + WTERMSIG (status);
    return CR_FAIL;
}

int
chroot_builtin (WORD_LIST *list)
{
    bos_getopt g;
    const char *spec = NULL, *groups = NULL;
    int skip = 0, c, rc;
    char *shell_argv[3];
    char **argv;

    bos_getopt_init (&g, "chroot", "", cr_longopts, list);
    /* The first word that is not an option is the new root. Later words
       are the command, even when they look like options. */
    g.posix = 1;
    while ((c = bos_getopt_next (&g)) != -1)
    {
        switch (c)
        {
        case 1:
            groups = g.optarg;
            break;
        case 2:
            spec = g.optarg;
            break;
        case 3:
            skip = 1;
            break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("chroot"))
            {
                puts ("Usage: chroot [OPTION]... NEWROOT [COMMAND [ARG]...]");
                puts ("Run COMMAND with NEWROOT as its root directory.");
            }
            rc = ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            goto out;
        case BOS_OPT_VERSION:
            printf ("chroot (bash-os) %s\n", dist_version ? dist_version : "");
            rc = ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            goto out;
        default:
            rc = CR_FAIL;
            goto out;
        }
    }
    if (g.noperands == 0)
    {
        builtin_error ("missing operand");
        bos_try_help ("chroot");
        rc = CR_FAIL;
        goto out;
    }
    if (skip && !cr_is_old_root (g.operands[0]))
    {
        const char *quoted = bos_qaf ("/");

        builtin_error ("option --skip-chdir only permitted if NEWROOT is old %s",
                       quoted ? quoted : "/");
        bos_try_help ("chroot");
        rc = CR_FAIL;
        goto out;
    }
    if (g.noperands == 1)
    {
        const char *shell = getenv ("SHELL");

        if (!shell)
            shell = "/bin/sh";
        shell_argv[0] = (char *) shell;
        shell_argv[1] = "-i";
        shell_argv[2] = NULL;
        argv = shell_argv;
    }
    else
    {
        int i;

        argv = malloc ((size_t) g.noperands * sizeof *argv);
        if (!argv)
        {
            builtin_error ("memory exhausted");
            rc = CR_FAIL;
            goto out;
        }
        for (i = 1; i < g.noperands; i++)
            argv[i - 1] = g.operands[i];
        argv[g.noperands - 1] = NULL;
    }
    rc = cr_launch (g.operands[0], skip, spec, groups, argv);
    if (argv != shell_argv)
        free (argv);

out:
    bos_getopt_free (&g);
    return rc;
}

char *chroot_doc[] = {
    "Run a command with a different root directory.",
    "",
    "NEWROOT becomes the process's root. With no command, $SHELL is",
    "started with -i, or /bin/sh when SHELL is unset. --userspec names",
    "the user and group to adopt inside that root, and --groups replaces",
    "the supplemental groups. --skip-chdir leaves the working directory",
    "as it was, and is accepted only when NEWROOT is the current root.",
    "Status 125 is chroot's own failure.",
    (char *) NULL
};

struct builtin chroot_struct = {
    "chroot", chroot_builtin, BUILTIN_ENABLED, chroot_doc,
    "chroot [OPTION]... NEWROOT [COMMAND [ARG]...]", 0
};
