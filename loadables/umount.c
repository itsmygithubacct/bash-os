/* SPDX-License-Identifier: MIT */
/* umount: detach file systems. Written for bash-os from umount(8), umount2(2)
   and the observed behaviour of util-linux 2.41. It runs in a process of its
   own, so that a change of namespace does not touch the shell. */
#include <config.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/loop.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "kernel-root.h"
#include "mount-table.h"

enum { UM_USAGE = 1, UM_SYSTEM = 2, UM_FAILED = 32 };

static struct {
    int all, everywhere, below, exact, loop, fake, force, lazy, internal, read_only, verbose, quiet;
    const char *types, *wanted;
} um;

/* An ordinary user was refused: later names go to the kernel as they are. */
static int um_refused;
/* An ordinary user's name leads nowhere: the names after it are not tried. */
static int um_ended;
static WORD_LIST *um_words;
static const char *um_prog;

static int
um_failure (const char *target, int error)
{
    struct stat st;
    fflush (stdout);
    if (error == EINVAL && um.quiet && !lstat (target, &st))
        return UM_FAILED;
    if (error == EPERM && geteuid ()) {
        um_refused = 1;
        builtin_error ("%s: must be superuser to unmount.", target);
    } else if (error == ENOENT)
        builtin_error ("%s: no mount point specified.", target);
    else if (error == EINVAL)
        builtin_error ("%s: not mounted.", target);
    else if (error == EBUSY)
        builtin_error ("%s: target is busy.", target);
    else if (error == EACCES)
        builtin_error ("%s: block devices are not permitted on filesystem.", target);
    else if (error == ENXIO)
        builtin_error ("%s: invalid block device.", target);
    else if (error == EIO)
        builtin_error ("%s: can't write superblock.", target);
    else
        builtin_error ("%s: umount(2) system call failed: %s.", target, strerror (error));
    return UM_FAILED;
}

/* Run /sbin/umount.TYPE; its status, or -1 when there is none. */
static int
um_helper (const char *target, const char *type)
{
    static const char *const places[] = { "/sbin", "/sbin/fs.d", "/sbin/fs" };
    char path[PATH_MAX], flags[8] = "-";
    if (um.internal || !type || strchr (type, '/'))
        return -1;
    for (int i = 0; i < 3; i++) {
        int status = 0;
        snprintf (path, sizeof path, "%s/umount.%s", places[i], type);
        if (access (path, X_OK))
            continue;
        if (um.force)
            strcat (flags, "f");
        if (um.lazy)
            strcat (flags, "l");
        if (um.read_only)
            strcat (flags, "r");
        if (um.verbose)
            strcat (flags, "v");
        fflush (stdout);
        pid_t pid = fork ();
        if (!pid) {
            execl (path, path, target, flags[1] ? flags : (char *) NULL, (char *) NULL);
            _exit (127);
        }
        while (pid > 0 && waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
        return pid < 0 || !WIFEXITED (status) ? UM_SYSTEM : WEXITSTATUS (status);
    }
    return -1;
}

/* Unmount TARGET; R is its entry in the table, if it was looked up. */
static int
um_one (const char *target, const struct mt_row *r, int with_source)
{
    int flags = (um.force ? MNT_FORCE : 0) | (um.lazy ? MNT_DETACH : 0), rc = 0;
    if (!um.fake && (rc = um_helper (target, r ? r->type : NULL)) >= 0)
        return rc;
    rc = um.fake ? 0 : umount2 (target, flags);
    if (rc && errno == EBUSY && um.read_only)
        rc = mount (NULL, target, NULL, MS_REMOUNT | MS_RDONLY, NULL);
    if (rc)
        return um_failure (target, errno);
    if (um.loop && !um.fake && r && !strncmp (r->source, "/dev/loop", 9)) {
        int fd = open (r->source, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            ioctl (fd, LOOP_CLR_FD, 0);
            close (fd);
        }
    }
    if (um.verbose && !um.all) {
        if (r && with_source)
            printf ("umount: %s (%s) unmounted\n", target, r->source);
        else
            printf ("umount: %s unmounted\n", target);
    }
    return 0;
}

static int
um_table (struct mt_table *t)
{
    if (!mt_read (t, "/proc/self/mountinfo", NULL))
        return 0;
    builtin_error ("failed to parse /proc/self/mountinfo: %s", strerror (errno));
    return UM_SYSTEM;
}

/* The topmost (or, with LOWEST, the first) mount that NAME stands for. */
static struct mt_row *
um_find (struct mt_table *t, const char *name, int lowest)
{
    char *tag = kr_tag (name) >= 0 ? kr_resolve_tag (name) : NULL;
    char *real = um.exact || !*name ? NULL : realpath (tag ? tag : name, NULL);
    const char *names[2] = { tag ? tag : name, real };
    struct mt_row *found = NULL;
    for (int by_source = 0; by_source < 2 && !found && *name; by_source++)
        for (int k = 0; k < 2 && !found; k++)
            for (size_t i = 0; names[k] && i < t->count && !found; i++) {
                struct mt_row *r = &t->row[lowest ? i : t->count - 1 - i];
                if (!strcmp (by_source ? r->source : r->target, names[k]))
                    found = r;
            }
    free (tag);
    free (real);
    return found;
}

static int
um_unknown (const char *name)
{
    if (access (name, F_OK))
        builtin_error ("%s: not found", name);
    else
        builtin_error ("%s: not mounted", name);
    return UM_USAGE;
}

/* R after all that is mounted on or below it, the newest first. */
static int
um_tree (struct mt_table *t, struct mt_row *r)
{
    /* From the highest number down. The kernel gives a number out again, so
       that is not always the reverse order of the table. */
    int rc = 0;
    for (int last = INT_MAX;;) {
        struct mt_row *next = NULL;
        for (size_t i = 0; i < t->count; i++) {
            struct mt_row *c = &t->row[i];
            if (c->parent == r->id && c->id != r->id && c->id < last && (!next || c->id > next->id))
                next = c;
        }
        if (!next || (rc = um_tree (t, next)))
            break;
        last = next->id;
    }
    return rc ? rc : um_one (r->target, r, 0);
}

static int
um_name (const char *name)
{
    struct mt_table t = { 0 };
    struct mt_row *r;
    int rc;
    if (um.below || um.everywhere) {
        if ((rc = um_table (&t)))
            return rc;
        if (!(r = um_find (&t, name, um.below)))
            return um_unknown (name);
        if (!um.everywhere)
            rc = um_tree (&t, r);
        else
            for (size_t i = t.count; i-- > 0;) {
                struct mt_row *o = &t.row[i];
                if (o->major == r->major && o->minor == r->minor)
                    rc = um.below ? um_tree (&t, o) : um_one (o->target, o, 0);
                if (rc)
                    break;
            }
        mt_free (&t);
        return rc;
    }
    /* A whole path goes to the kernel as it is. */
    if (um_refused || (!geteuid () && *name == '/'))
        return um_one (name, NULL, 0);
    if ((rc = um_table (&t)))
        return rc;
    r = um_find (&t, name, 0);
    if (r)
        rc = um_one (r->target, r, 1);
    else if (geteuid () && !um.fake) {
        char *real = realpath (name, NULL);
        if (!real) {
            builtin_error ("%s: %s", name, strerror (errno));
            um_ended = 1;
        } else if (!um.quiet)
            builtin_error ("%s: not mounted.", real);
        free (real);
        rc = UM_USAGE;
    } else
        rc = um_one (name, NULL, 0);
    mt_free (&t);
    return rc;
}

static int
um_all (void)
{
    struct mt_table t = { 0 };
    int bad = 0, rc = um_table (&t);
    const char *types = um.types ? um.types : "noproc,devfs,devpts,sysfs,rpc_pipefs,nfsd";
    if (rc)
        return rc;
    mt_read_utab (&t, "/run/mount/utab");
    for (size_t i = t.count; i-- > 0;) {
        struct mt_row *r = &t.row[i];
        char *list = xmalloc (strlen (r->vfs) + strlen (r->super) + (r->user ? strlen (r->user) : 0) + 3);
        const char *state = "ignored";
        sprintf (list, "%s,%s,%s", r->vfs, r->super, r->user ? r->user : "");
        if (mt_type_wanted (r->type, types) && mt_options_wanted (list, um.wanted)) {
            state = NULL;
            if (um_one (r->target, r, 0))
                bad++;
            else
                state = "successfully unmounted";
        }
        free (list);
        if (state && um.verbose)
            printf ("%-25s: %s\n", r->target, state);
    }
    mt_free (&t);
    return bad ? UM_FAILED : 0;
}

static const struct bos_longopt um_long[] = {
    { "all", BOS_NO_ARG, 'a' }, { "all-targets", BOS_NO_ARG, 'A' }, { "detach-loop", BOS_NO_ARG, 'd' },
    { "fake", BOS_NO_ARG, BOS_OPT_FIRST }, { "force", BOS_NO_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' },
    { "internal-only", BOS_NO_ARG, 'i' }, { "lazy", BOS_NO_ARG, 'l' }, { "no-canonicalize", BOS_NO_ARG, 'c' },
    { "no-mtab", BOS_NO_ARG, 'n' }, { "quiet", BOS_NO_ARG, 'q' }, { "read-only", BOS_NO_ARG, 'r' },
    { "recursive", BOS_NO_ARG, 'R' }, { "test-opts", BOS_REQ_ARG, 'O' }, { "types", BOS_REQ_ARG, 't' },
    { "verbose", BOS_NO_ARG, 'v' }, { "version", BOS_NO_ARG, 'V' }, { "namespace", BOS_REQ_ARG, 'N' },
    { NULL, 0, 0 }
};

static int
um_command (void)
{
    const char *space = NULL;
    char path[64];
    int option, rc = 0;
    bos_getopt g;
    memset (&um, 0, sizeof um);
    bos_getopt_init (&g, um_prog, "aAcdfhilnqRrO:t:vVN:", um_long, um_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        const char *other = option == 'a' ? um.everywhere ? "--all-targets" : um.below ? "--recursive" : NULL
                            : (option == 'A' || option == 'R') && um.all ? option == 'A' ? "--all-targets" : "--recursive"
                            : NULL;
        if (other) {
            builtin_error ("mutually exclusive arguments: %s --all", other);
            return UM_USAGE;
        }
        switch (option) {
        case BOS_OPT_ERROR: return UM_USAGE;
        case 'a': um.all = 1; break;
        case 'A': um.everywhere = 1; break;
        case 'c': um.exact = 1; break;
        case 'd': um.loop = 1; break;
        case BOS_OPT_FIRST: um.fake = 1; break;
        case 'f': um.force = 1; break;
        case 'i': um.internal = 1; break;
        case 'l': um.lazy = 1; break;
        case 'n': break;
        case 'q': um.quiet = 1; break;
        case 'r': um.read_only = 1; break;
        case 'R': um.below = 1; break;
        case 'O': um.wanted = g.optarg; break;
        case 't': um.types = g.optarg; break;
        case 'v': um.verbose = 1; break;
        case 'N': space = g.optarg; break;
        case 'V':
            puts ("umount from util-linux 2.41 (bash-os)");
            return 0;
        case 'h':
            if (!bos_gnu_help ("umount"))
                builtin_help ();
            return 0;
        }
    }
    if (space) {
        if (*space && !space[strspn (space, "0123456789")]) {
            snprintf (path, sizeof path, "/proc/%.20s/ns/mnt", space);
            space = path;
        }
        int fd = open (space, O_RDONLY | O_CLOEXEC);
        if (fd < 0 || setns (fd, CLONE_NEWNS)) {
            builtin_error ("failed to set target namespace to %s: %s", space, strerror (errno));
            return UM_SYSTEM;
        }
        close (fd);
    }
    if (um.all && g.noperands) {
        builtin_error ("unexpected number of arguments");
        bos_try_help (um_prog);
        return UM_USAGE;
    }
    if (um.all)
        return um_all ();
    if (!g.noperands) {
        builtin_error ("bad usage");
        bos_try_help (um_prog);
        return UM_USAGE;
    }
    for (int i = 0; i < g.noperands && !um_ended; i++)
        rc += um_name (g.operands[i]);
    if (um_ended)
        return UM_USAGE;
    return rc < 256 ? rc : 255;
}

static void
um_main (int argc, char **argv)
{
    (void) argc;
    (void) argv;
    _exit (bos_finish_output (um_command ()));
}

int
umount_builtin (WORD_LIST *list)
{
    um_prog = bos_shim_prog_name ("umount");
    um_words = list;
    return bos_run_apart_output (list, um_main);
}

char *umount_doc[] = {
    "Detach file systems, named by their directory or their source.",
    "",
    "Options:",
    "  -a, --all              all file systems but the kernel's own, such as proc",
    "  -A, --all-targets      every place where this file system is mounted",
    "  -c, --no-canonicalize  use the names as they are given",
    "  -d, --detach-loop      also free the loop device",
    "      --fake             do everything but the unmount itself",
    "  -f, --force            also when a server does not answer",
    "  -i, --internal-only    do not run /sbin/umount.TYPE",
    "  -l, --lazy             detach now, clean up when it is no longer in use",
    "  -n, --no-mtab          accepted; there is no mtab to write",
    "  -N, --namespace NS     work in the mount namespace of a process or file",
    "  -O, --test-opts LIST   with -a: only mounts with these options",
    "  -q, --quiet            say nothing about what is not mounted",
    "  -r, --read-only        when it is in use, make it read-only",
    "  -R, --recursive        with all mounts below it",
    "  -t, --types LIST       with -a: only these types; \"no\" in front means all",
    "                         types but these",
    "  -v, --verbose          say what was done",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "0 for success, 1 for wrong use, 2 for a system error and 32 for each that",
    "failed; with -a 32 when any failed.",
    (char *) NULL
};

struct builtin umount_struct = {
    "umount", umount_builtin, BUILTIN_ENABLED, umount_doc,
    "umount [OPTION]... SOURCE|DIRECTORY...", 0
};
