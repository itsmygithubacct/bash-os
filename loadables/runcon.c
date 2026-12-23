/* SPDX-License-Identifier: MIT */
/* runcon.c — print the current security context, or start a command in
 * another one.
 *
 * Written from the manual summary and the observed behaviour of Debian's
 * runcon (coreutils 9.7) on a kernel without SELinux. With no command, the
 * current context is the text in the process attribute, followed by a
 * blank line. A single non-option word is a context with no command.
 * Options that name one part of a context, or -c, make every following
 * word the command. Asking to run a command on a kernel that does not
 * list selinuxfs fails before the command is looked up. The command's
 * own status is 125; a missing or unusable program is 127 or 126.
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
#include <sys/wait.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "bos-gnu-help.h"
#include "child-wait.h"
#include "command-run.h"

extern char *dist_version;

enum { RC_FAIL = 125 };

static const struct bos_longopt rc_longopts[] = {
    { "compute", BOS_NO_ARG, 'c' },
    { "type", BOS_REQ_ARG, 't' },
    { "user", BOS_REQ_ARG, 'u' },
    { "role", BOS_REQ_ARG, 'r' },
    { "range", BOS_REQ_ARG, 'l' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static const char rc_short[] = "cu:r:t:l:";

struct rc
{
    const char *user, *role, *type, *range;
    int have_user, have_role, have_type, have_range;
    int compute;
};

static int
rc_selinux_kernel (void)
{
    FILE *fp = fopen ("/proc/filesystems", "r");
    char line[128];
    int on = 0;

    if (!fp)
        return 0;
    while (fgets (line, sizeof line, fp))
        if (strstr (line, "selinuxfs"))
            on = 1;
    fclose (fp);
    return on;
}

/* The attribute text already ends with a newline. One more makes the
   blank line Debian prints after the context. */
static int
rc_show (void)
{
    int fd = open ("/proc/thread-self/attr/current", O_RDONLY | O_CLOEXEC);
    char buf[4096];
    ssize_t n;

    if (fd < 0)
        fd = open ("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        builtin_error ("failed to get current context: %s", strerror (errno));
        return RC_FAIL;
    }
    n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n < 0)
    {
        builtin_error ("failed to get current context: %s", strerror (errno));
        return RC_FAIL;
    }
    buf[n] = '\0';
    printf ("%s\n", buf);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

static int
rc_read_current (char *buf, size_t cap)
{
    int fd = open ("/proc/thread-self/attr/current", O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0)
        fd = open ("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    n = read (fd, buf, cap - 1);
    close (fd);
    if (n < 0)
        return -1;
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\0'))
        n--;
    buf[n] = '\0';
    return 0;
}

/* user:role:type[:range]. Only the parts named on the command line change. */
static char *
rc_apply (const char *label, const struct rc *o)
{
    const char *field[4], *p = label;
    size_t len[4], total, at;
    int i, with_range = 0;
    char *out;

    for (i = 0; i < 3; i++)
    {
        const char *colon = strchr (p, ':');

        field[i] = p;
        if (!colon)
        {
            len[i] = strlen (p);
            p += len[i];
            for (i++; i < 3; i++)
            {
                field[i] = p;
                len[i] = 0;
            }
            field[3] = p;
            len[3] = 0;
            goto fill;
        }
        len[i] = (size_t) (colon - p);
        p = colon + 1;
    }
    field[3] = p;
    len[3] = strlen (p);
    with_range = len[3] > 0;
fill:
    if (o->have_user)
    {
        field[0] = o->user;
        len[0] = strlen (o->user);
    }
    if (o->have_role)
    {
        field[1] = o->role;
        len[1] = strlen (o->role);
    }
    if (o->have_type)
    {
        field[2] = o->type;
        len[2] = strlen (o->type);
    }
    if (o->have_range)
    {
        field[3] = o->range;
        len[3] = strlen (o->range);
        with_range = 1;
    }
    total = len[0] + len[1] + len[2] + 2;
    if (with_range)
        total += len[3] + 1;
    out = malloc (total + 1);
    if (!out)
        return NULL;
    at = 0;
    for (i = 0; i < (with_range ? 4 : 3); i++)
    {
        if (i)
            out[at++] = ':';
        memcpy (out + at, field[i], len[i]);
        at += len[i];
    }
    out[at] = '\0';
    return out;
}

static int
rc_set_exec (const char *text)
{
    int fd = open ("/proc/thread-self/attr/exec", O_WRONLY | O_CLOEXEC);
    size_t n = strlen (text);
    ssize_t w;

    if (fd < 0)
        fd = open ("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    w = write (fd, text, n);
    if (w < 0 || (size_t) w != n)
    {
        int e = errno;
        close (fd);
        errno = w < 0 ? e : EIO;
        return -1;
    }
    close (fd);
    return 0;
}

static int
rc_launch (const struct rc *o, const char *context, char **argv)
{
    char current[4096];
    char *built = NULL;
    const char *use = context;
    bos_child_wait waiting;
    pid_t pid;
    int status = 0;

    if (!o->have_user && !o->have_role && !o->have_type && !o->have_range)
        use = context;
    else
    {
        if (rc_read_current (current, sizeof current) < 0)
        {
            builtin_error ("failed to get current context: %s", strerror (errno));
            return RC_FAIL;
        }
        built = rc_apply (context ? context : current, o);
        if (!built)
        {
            builtin_error ("memory exhausted");
            return RC_FAIL;
        }
        use = built;
    }
    if (!use)
    {
        if (rc_read_current (current, sizeof current) < 0)
        {
            builtin_error ("failed to get current context: %s", strerror (errno));
            return RC_FAIL;
        }
        use = current;
    }

    if (bos_child_wait_begin (&waiting) < 0)
    {
        builtin_error ("SIGCHLD setup: %s", strerror (errno));
        free (built);
        return RC_FAIL;
    }
    maybe_make_export_env ();
    fflush (stdout);
    fflush (stderr);
    pid = bos_owns_process () ? 0 : fork ();
    if (pid < 0)
    {
        int e = errno;
        bos_child_wait_end (&waiting);
        builtin_error ("fork: %s", strerror (e));
        free (built);
        return RC_FAIL;
    }
    if (pid == 0)
    {
        int err;

        bos_prepare_child ();
        bos_child_wait_child (&waiting);
        if (rc_set_exec (use) < 0)
        {
            err = errno;
            fprintf (stderr, "runcon: failed to set security context: %s\n",
                     strerror (err));
            _exit (RC_FAIL);
        }
        bos_exec_program (argv[0], argv, NULL, 1);
        err = errno;
        {
            char *q = bos_quote (argv[0]);
            fprintf (stderr, "runcon: failed to run command %s: %s\n",
                     q ? q : argv[0], strerror (err));
            free (q);
        }
        _exit (err == ENOENT ? 127 : 126);
    }
    free (built);
    {
        pid_t got;
        while ((got = bos_wait_program (pid, &status)) < 0 && errno == EINTR)
            ;
        if (got < 0)
        {
            int e = errno;
            bos_child_wait_end (&waiting);
            builtin_error ("waitpid: %s", strerror (e));
            return RC_FAIL;
        }
    }
    bos_child_wait_end (&waiting);
    if (WIFEXITED (status))
        return WEXITSTATUS (status);
    if (WIFSIGNALED (status))
        return 128 + WTERMSIG (status);
    return RC_FAIL;
}

int
runcon_builtin (WORD_LIST *list)
{
    struct rc o;
    bos_getopt g;
    int c, shaped, rc;
    char **argv = NULL;

    memset (&o, 0, sizeof o);
    bos_getopt_init (&g, "runcon", rc_short, rc_longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
    {
        switch (c)
        {
        case 'c':
            o.compute = 1;
            break;
        case 'u':
            if (o.have_user)
            {
                builtin_error ("multiple users");
                rc = RC_FAIL;
                goto out;
            }
            o.have_user = 1;
            o.user = g.optarg;
            break;
        case 'r':
            if (o.have_role)
            {
                builtin_error ("multiple roles");
                rc = RC_FAIL;
                goto out;
            }
            o.have_role = 1;
            o.role = g.optarg;
            break;
        case 't':
            if (o.have_type)
            {
                builtin_error ("multiple types");
                rc = RC_FAIL;
                goto out;
            }
            o.have_type = 1;
            o.type = g.optarg;
            break;
        case 'l':
            if (o.have_range)
            {
                builtin_error ("multiple levelranges");
                rc = RC_FAIL;
                goto out;
            }
            o.have_range = 1;
            o.range = g.optarg;
            break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("runcon"))
            {
                puts ("Usage: runcon CONTEXT COMMAND [args]");
                puts ("Run COMMAND in a chosen SELinux context, or print the current one.");
            }
            rc = ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            goto out;
        case BOS_OPT_VERSION:
            printf ("runcon (bash-os) %s\n", dist_version ? dist_version : "");
            rc = ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            goto out;
        default:
            rc = RC_FAIL;
            goto out;
        }
    }

    shaped = o.compute || o.have_user || o.have_role || o.have_type || o.have_range;
    if (!shaped)
    {
        if (g.noperands == 0)
        {
            rc = rc_show ();
            goto out;
        }
        if (g.noperands == 1)
        {
            builtin_error ("no command specified");
            bos_try_help ("runcon");
            rc = RC_FAIL;
            goto out;
        }
    }
    else if (g.noperands == 0)
    {
        rc = rc_show ();
        goto out;
    }

    if (!rc_selinux_kernel ())
    {
        builtin_error ("runcon may be used only on a SELinux kernel");
        rc = RC_FAIL;
        goto out;
    }

    argv = malloc ((size_t) (g.noperands + 1) * sizeof *argv);
    if (!argv)
    {
        builtin_error ("memory exhausted");
        rc = RC_FAIL;
        goto out;
    }
    if (!shaped)
    {
        int i;
        for (i = 1; i < g.noperands; i++)
            argv[i - 1] = g.operands[i];
        argv[g.noperands - 1] = NULL;
        rc = rc_launch (&o, g.operands[0], argv);
    }
    else
    {
        int i;
        for (i = 0; i < g.noperands; i++)
            argv[i] = g.operands[i];
        argv[g.noperands] = NULL;
        rc = rc_launch (&o, NULL, argv);
    }

out:
    free (argv);
    bos_getopt_free (&g);
    return rc;
}

char *runcon_doc[] = {
    "Print the current security context, or run COMMAND in another one.",
    "",
    "With no command, the context of this process is printed. CONTEXT",
    "is a whole label and the next word is the command. -u, -r, -t and",
    "-l name one part of the label instead, and then every remaining",
    "word is the command. -c asks for the context a transition would",
    "produce. A repeated part is an error. On a kernel without SELinux,",
    "a request to run a command stops before the command is searched for.",
    (char *) NULL
};

struct builtin runcon_struct = {
    "runcon", runcon_builtin, BUILTIN_ENABLED, runcon_doc,
    "runcon CONTEXT COMMAND [args]", 0
};
