/* SPDX-License-Identifier: MIT */
/* chcon.c — set a file's SELinux security context.
 *
 * Written from the manual summary and the observed behaviour of Debian's
 * chcon (coreutils 9.7) on a machine without SELinux: the operand and
 * option errors, which links are followed, and the names in diagnostics.
 * A recursive walk prints a file's full path on the verbose line and, in
 * the default physical walk, only the file's own name in the error.
 * The label is the security.selinux attribute. The size passed to the
 * kernel includes the terminating NUL.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdarg.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "bos-gnu-help.h"
#include "utility-signal.h"

extern char *dist_version;

enum
{
    CC_DEREF = BOS_OPT_FIRST,
    CC_REFERENCE,
    CC_PRESERVE,
    CC_NO_PRESERVE
};

static const struct bos_longopt cc_longopts[] = {
    { "dereference", BOS_NO_ARG, CC_DEREF },
    { "no-dereference", BOS_NO_ARG, 'h' },
    { "user", BOS_REQ_ARG, 'u' },
    { "type", BOS_REQ_ARG, 't' },
    { "recursive", BOS_NO_ARG, 'R' },
    { "reference", BOS_REQ_ARG, CC_REFERENCE },
    { "role", BOS_REQ_ARG, 'r' },
    { "range", BOS_REQ_ARG, 'l' },
    { "no-preserve-root", BOS_NO_ARG, CC_NO_PRESERVE },
    { "preserve-root", BOS_NO_ARG, CC_PRESERVE },
    { "verbose", BOS_NO_ARG, 'v' },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { NULL, 0, 0 }
};

static const char cc_short[] = "hHLPRvu:r:t:l:";
static const char cc_attr[] = "security.selinux";

struct cc_anc
{
    dev_t dev;
    ino_t ino;
    const struct cc_anc *up;
};

struct cc
{
    const char *context;
    const char *user, *role, *type, *range;
    int have_user, have_role, have_type, have_range;
    int partial;
    int verbose, recurse, preserve, have_root;
    int deref;          /* -1 default, 0 -h, 1 --dereference */
    int traverse;       /* 'H', 'L' or 'P' */
    dev_t root_dev;
    ino_t root_ino;
    int status, stop;
};

static void
cc_say (const char *fmt, ...) __attribute__ ((format (printf, 1, 2)));

static void
cc_say (const char *fmt, ...)
{
    va_list ap;
    char buf[8192];

    va_start (ap, fmt);
    vsnprintf (buf, sizeof buf, fmt, ap);
    va_end (ap);
    fflush (stdout);
    builtin_error ("%s", buf);
}

static int
cc_unlabeled (int err)
{
#ifdef ENODATA
    if (err == ENODATA)
        return 1;
#endif
#ifdef ENOATTR
    if (err == ENOATTR)
        return 1;
#endif
    return 0;
}

static char *
cc_join (const char *dir, const char *name)
{
    size_t dl = strlen (dir), nl = strlen (name);
    int slash = dl > 0 && dir[dl - 1] == '/';
    char *out = malloc (dl + nl + (slash ? 1 : 2));

    if (!out)
        return NULL;
    memcpy (out, dir, dl);
    if (!slash)
        out[dl++] = '/';
    memcpy (out + dl, name, nl + 1);
    return out;
}

/* The attribute text, or -1 with errno set. The result is a C string. */
static int
cc_read_label (const char *path, int follow, char **out)
{
    ssize_t n = follow ? getxattr (path, cc_attr, NULL, 0)
                       : lgetxattr (path, cc_attr, NULL, 0);
    char *buf;
    ssize_t got;

    if (n < 0)
        return -1;
    buf = malloc ((size_t) n + 1);
    if (!buf)
    {
        errno = ENOMEM;
        return -1;
    }
    got = follow ? getxattr (path, cc_attr, buf, (size_t) n)
                 : lgetxattr (path, cc_attr, buf, (size_t) n);
    if (got < 0)
    {
        int e = errno;
        free (buf);
        errno = e;
        return -1;
    }
    buf[got] = '\0';
    *out = buf;
    return 0;
}

/* SIZE includes the terminating NUL, as the attribute write on Debian does. */
static int
cc_write_label (const char *path, int follow, const char *text)
{
    size_t n = strlen (text) + 1;

    return follow ? setxattr (path, cc_attr, text, n, 0)
                  : lsetxattr (path, cc_attr, text, n, 0);
}

/* A label is user:role:type or user:role:type:range. The range may itself
   contain colons. Each requested part replaces that field. */
static char *
cc_rebuild (const char *label, const struct cc *o)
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
    with_range = 1;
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
cc_op_follow (const struct cc *o, int top)
{
    if (o->deref == 0)
        return 0;
    if (!o->recurse || o->traverse == 'L')
        return 1;
    if (o->traverse == 'H' && top)
        return 1;
    return o->deref == 1;
}

static int
cc_stat_follow (const struct cc *o, int top)
{
    if (o->deref == 0 || !o->recurse)
        return 0;
    if (o->traverse == 'L')
        return 1;
    return o->traverse == 'H' && top;
}

static void
cc_change (struct cc *o, const char *path, const char *vname,
           const char *ename, int follow)
{
    char *quoted, *label = NULL, *next = NULL;
    const char *use;
    int e;

    if (o->verbose)
    {
        quoted = bos_quoteaf (vname);
        printf ("changing security context of %s\n", quoted ? quoted : vname);
        free (quoted);
    }
    use = o->context;
    if (o->partial)
    {
        if (cc_read_label (path, follow, &label) < 0)
        {
            e = errno;
            quoted = bos_quoteaf (ename);
            if (e == ENOMEM)
                cc_say ("memory exhausted");
            else if (cc_unlabeled (e))
                cc_say ("can't apply partial context to unlabeled file %s",
                        quoted ? quoted : ename);
            else
                cc_say ("failed to get security context of %s: %s",
                        quoted ? quoted : ename, strerror (e));
            free (quoted);
            o->status = EXECUTION_FAILURE;
            if (e == ENOMEM)
                o->stop = 1;
            return;
        }
        next = cc_rebuild (label, o);
        free (label);
        if (!next)
        {
            cc_say ("memory exhausted");
            o->status = EXECUTION_FAILURE;
            o->stop = 1;
            return;
        }
        use = next;
    }
    if (cc_write_label (path, follow, use) < 0)
    {
        char *qctx;

        e = errno;
        quoted = bos_quoteaf (ename);
        qctx = bos_quote (use);
        cc_say ("failed to change context of %s to %s: %s",
                quoted ? quoted : ename, qctx ? qctx : use, strerror (e));
        free (quoted);
        free (qctx);
        o->status = EXECUTION_FAILURE;
    }
    free (next);
}

static int
cc_cycle (const struct stat *st, const struct cc_anc *up)
{
    const struct cc_anc *a;

    for (a = up; a; a = a->up)
        if (a->dev == st->st_dev && a->ino == st->st_ino)
            return 1;
    return 0;
}

static void
cc_root_blocked (const char *ename)
{
    char *q = bos_quoteaf (ename);
    char *root = bos_quoteaf ("/");

    if (strcmp (ename, "/") == 0)
        cc_say ("it is dangerous to operate recursively on %s", q ? q : ename);
    else
        cc_say ("it is dangerous to operate recursively on %s (same as %s)",
                q ? q : ename, root ? root : "'/'");
    cc_say ("use --no-preserve-root to override this failsafe");
    free (q);
    free (root);
}

static void cc_walk (struct cc *o, const char *path, const char *vname,
                     const char *ename, int top, const struct cc_anc *up);

static void
cc_walk (struct cc *o, const char *path, const char *vname,
         const char *ename, int top, const struct cc_anc *up)
{
    struct stat lst, st;
    int have_target = 1, descend;
    DIR *dp = NULL;
    char **names = NULL;
    size_t n = 0, cap = 0, i;
    struct cc_anc here;

    if (lstat (path, &lst) != 0)
    {
        int e = errno;
        char *q = bos_quoteaf (ename);

        cc_say ("cannot access %s: %s", q ? q : ename, strerror (e));
        free (q);
        o->status = EXECUTION_FAILURE;
        return;
    }
    st = lst;
    if (cc_stat_follow (o, top) && S_ISLNK (lst.st_mode) && stat (path, &st) != 0)
        have_target = 0;

    descend = have_target && o->recurse && S_ISDIR (st.st_mode)
        && !cc_cycle (&st, up);
    if (descend)
    {
        struct dirent *de;
        int read_errno = 0;

        if (o->preserve && o->have_root && st.st_dev == o->root_dev
            && st.st_ino == o->root_ino)
        {
            cc_root_blocked (ename);
            o->status = EXECUTION_FAILURE;
            return;
        }
        dp = opendir (path);
        if (dp == NULL)
        {
            int e = errno;
            char *q = bos_quoteaf (ename);

            cc_say ("cannot read directory %s: %s", q ? q : ename, strerror (e));
            free (q);
            o->status = EXECUTION_FAILURE;
            return;
        }
        for (;;)
        {
            errno = 0;
            de = readdir (dp);
            if (de == NULL)
            {
                read_errno = errno;
                break;
            }
            if (de->d_name[0] == '.' && (de->d_name[1] == '\0'
                || (de->d_name[1] == '.' && de->d_name[2] == '\0')))
                continue;
            if (n == cap)
            {
                size_t ncap = cap ? cap * 2 : 16;
                char **v = realloc (names, ncap * sizeof *v);

                if (v == NULL)
                {
                    read_errno = ENOMEM;
                    break;
                }
                names = v;
                cap = ncap;
            }
            names[n] = strdup (de->d_name);
            if (names[n] == NULL)
            {
                read_errno = ENOMEM;
                break;
            }
            n++;
        }
        closedir (dp);
        if (read_errno)
        {
            char *q = bos_quoteaf (ename);

            if (read_errno == ENOMEM)
                cc_say ("memory exhausted");
            else
                cc_say ("cannot read directory %s: %s", q ? q : ename,
                        strerror (read_errno));
            free (q);
            for (i = 0; i < n; i++)
                free (names[i]);
            free (names);
            o->status = EXECUTION_FAILURE;
            if (read_errno == ENOMEM)
                o->stop = 1;
            return;
        }
        here.dev = st.st_dev;
        here.ino = st.st_ino;
        here.up = up;
        for (i = 0; i < n && !o->stop; i++)
        {
            char *child = cc_join (path, names[i]);
            char *vchild = cc_join (vname, names[i]);
            char *eown = NULL;
            const char *echild;

            if (interrupt_state || bos_program_is_dead ())
                o->stop = 1;
            if (!child || !vchild)
            {
                cc_say ("memory exhausted");
                o->status = EXECUTION_FAILURE;
                o->stop = 1;
            }
            else
            {
                if (o->traverse == 'L')
                    echild = vchild;
                else
                {
                    eown = strdup (names[i]);
                    echild = eown ? eown : names[i];
                    if (!eown)
                    {
                        cc_say ("memory exhausted");
                        o->status = EXECUTION_FAILURE;
                        o->stop = 1;
                    }
                }
                if (!o->stop)
                    cc_walk (o, child, vchild, echild, 0, &here);
            }
            free (child);
            free (vchild);
            free (eown);
        }
        for (i = 0; i < n; i++)
            free (names[i]);
        free (names);
        if (o->stop)
            return;
    }
    cc_change (o, path, vname, ename, cc_op_follow (o, top));
}

static int
cc_help (void)
{
    if (bos_gnu_help ("chcon"))
        return EXECUTION_SUCCESS;
    puts ("Usage: chcon [OPTION]... CONTEXT FILE...");
    puts ("Change the SELinux security context of each FILE.");
    return ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

int
chcon_builtin (WORD_LIST *list)
{
    struct cc o;
    bos_getopt g;
    const char *reference = NULL;
    char *owned = NULL;
    int c, i, first, rc;

    memset (&o, 0, sizeof o);
    o.deref = -1;
    o.traverse = 'P';
    o.status = EXECUTION_SUCCESS;
    bos_getopt_init (&g, "chcon", cc_short, cc_longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
    {
        switch (c)
        {
        case 'h': o.deref = 0; break;
        case CC_DEREF: o.deref = 1; break;
        case 'v': o.verbose = 1; break;
        case 'R': o.recurse = 1; break;
        case 'H': case 'L': case 'P': o.traverse = c; break;
        case 'u': o.have_user = 1; o.user = g.optarg; break;
        case 'r': o.have_role = 1; o.role = g.optarg; break;
        case 't': o.have_type = 1; o.type = g.optarg; break;
        case 'l': o.have_range = 1; o.range = g.optarg; break;
        case CC_REFERENCE: reference = g.optarg; break;
        case CC_PRESERVE: o.preserve = 1; break;
        case CC_NO_PRESERVE: o.preserve = 0; break;
        case BOS_OPT_HELP:
            rc = cc_help ();
            goto out;
        case BOS_OPT_VERSION:
            printf ("chcon (bash-os) %s\n", dist_version ? dist_version : "");
            rc = ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
            goto out;
        default:
            rc = EXECUTION_FAILURE;
            goto out;
        }
    }

    if (o.recurse && o.deref == 0 && o.traverse != 'P')
    {
        cc_say ("-R -h requires -P");
        rc = EXECUTION_FAILURE;
        goto out;
    }
    if (o.recurse && o.deref == 1 && o.traverse == 'P')
    {
        cc_say ("-R --dereference requires either -H or -L");
        rc = EXECUTION_FAILURE;
        goto out;
    }

    o.partial = o.have_user || o.have_role || o.have_type || o.have_range;
    if (!o.partial && !reference)
    {
        if (g.noperands == 0)
        {
            cc_say ("missing operand");
            bos_try_help ("chcon");
            rc = EXECUTION_FAILURE;
            goto out;
        }
        o.context = g.operands[0];
        first = 1;
        if (g.noperands == 1)
        {
            cc_say ("missing operand after %s", bos_q (o.context));
            bos_try_help ("chcon");
            rc = EXECUTION_FAILURE;
            goto out;
        }
    }
    else
    {
        first = 0;
        if (g.noperands == 0)
        {
            cc_say ("missing operand");
            bos_try_help ("chcon");
            rc = EXECUTION_FAILURE;
            goto out;
        }
    }

    if (reference)
    {
        char *label = NULL;

        if (cc_read_label (reference, 1, &label) < 0)
        {
            int e = errno;
            char *q = bos_quoteaf (reference);

            if (e == ENOMEM)
                cc_say ("memory exhausted");
            else
                cc_say ("failed to get security context of %s: %s",
                        q ? q : reference, strerror (e));
            free (q);
            rc = EXECUTION_FAILURE;
            goto out;
        }
        if (o.partial)
        {
            owned = cc_rebuild (label, &o);
            free (label);
            if (!owned)
            {
                cc_say ("memory exhausted");
                rc = EXECUTION_FAILURE;
                goto out;
            }
        }
        else
            owned = label;
        o.context = owned;
        o.partial = 0;
    }

    if (o.recurse && o.preserve)
    {
        struct stat root;

        if (lstat ("/", &root) != 0)
        {
            cc_say ("failed to get attributes of '/': %s", strerror (errno));
            rc = EXECUTION_FAILURE;
            goto out;
        }
        o.have_root = 1;
        o.root_dev = root.st_dev;
        o.root_ino = root.st_ino;
    }

    for (i = first; i < g.noperands && !o.stop; i++)
    {
        if (interrupt_state || bos_program_is_dead ())
            break;
        cc_walk (&o, g.operands[i], g.operands[i], g.operands[i], 1, NULL);
    }
    rc = sh_chkwrite (o.status);

out:
    bos_getopt_free (&g);
    free (owned);
    return rc;
}

char *chcon_doc[] = {
    "Change the SELinux security context of each FILE.",
    "",
    "CONTEXT replaces the whole label. -u, -r, -t and -l replace one",
    "part of the label the file already has. A file with no label is",
    "reported and left unchanged. --reference copies RFILE's label and",
    "follows a symbolic link to read it.",
    "-R enters directories. -H, -L and -P then choose symbolic links;",
    "the last one wins, and -P is the default. -H follows a link named",
    "on the command line when it points at a directory. -L follows",
    "every directory link. -h changes the link itself. Without -R, the",
    "file a link points at is changed. --dereference with -R needs -H",
    "or -L. --preserve-root refuses to enter '/'.",
    (char *) NULL
};

struct builtin chcon_struct = {
    "chcon", chcon_builtin, BUILTIN_ENABLED, chcon_doc,
    "chcon [OPTION]... CONTEXT FILE...", 0
};
