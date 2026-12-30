/* SPDX-License-Identifier: MIT */
/* unshare: run a program in new namespaces. Written for bash-os from
   unshare(1), namespaces(7), user_namespaces(7) and the observed behaviour
   of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "say.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "namespace-run.h"
#include "signal-names.h"

struct us_range { unsigned long inner, outer, count; };
struct us_map {
    struct us_range range[64];
    int count, ranges;                  /* RANGES: more than the user itself */
    long self;                          /* what the user itself becomes, or -1 */
};

static WORD_LIST *us_words;
static const char *us_prog;

/* The first range of the user in /etc/subuid or /etc/subgid. */
static struct us_range
us_own_range (const char *file, int same)
{
    struct passwd *p = getpwuid (getuid ());
    char *line = NULL, name[32];
    size_t room = 0;
    struct us_range r = { 0, 0, 0 };
    FILE *f = fopen (file, "re");
    if (!f)
        bos_say_end (EXECUTION_FAILURE, "could not open '%s': %s", file, strerror (errno));
    snprintf (name, sizeof name, "%lu", (unsigned long) getuid ());
    while (!r.count && getline (&line, &room, f) >= 0) {
        char *colon = strchr (line, ':');
        if (!colon)
            continue;
        *colon = '\0';
        if ((!p || strcmp (line, p->pw_name)) && strcmp (line, name))
            continue;
        if (sscanf (colon + 1, "%lu:%lu", &r.outer, &r.count) != 2)
            r.count = 0;
    }
    free (line);
    fclose (f);
    if (!r.count)
        bos_say_end (EXECUTION_FAILURE, "no line matching user \"%s\" in %s", p ? p->pw_name : name, file);
    r.inner = same ? r.outer : 0;
    return r;
}

static void
us_add (struct us_map *m, struct us_range r)
{
    if (m->count == 64)
        bos_say_end (EXECUTION_FAILURE, "too many ranges");
    m->range[m->count++] = r;
    m->ranges = 1;
}

static void
us_parse_range (struct us_map *m, const char *text, int group)
{
    struct us_range r;
    char end;
    if (!strcmp (text, "auto") || !strcmp (text, "subids"))
        r = us_own_range (group ? "/etc/subgid" : "/etc/subuid", *text == 's');
    else if (!strcmp (text, "all")) {
        FILE *f = fopen (group ? "/proc/self/gid_map" : "/proc/self/uid_map", "re");
        while (f && fscanf (f, "%lu %lu %lu", &r.inner, &r.outer, &r.count) == 3) {
            r.outer = r.inner;
            us_add (m, r);
        }
        if (f)
            fclose (f);
        return;
    } else if (sscanf (text, "%lu:%lu:%lu%c", &r.inner, &r.outer, &r.count, &end) != 3
               && sscanf (text, "%lu,%lu,%lu%c", &r.outer, &r.inner, &r.count, &end) != 3)
        bos_say_end (EXECUTION_FAILURE, "invalid mapping '%s'", text);
    us_add (m, r);
}

/* Put OWN, the user itself, into the ranges, which make room for it. */
static void
us_with_self (struct us_map *m, unsigned long own)
{
    struct us_map all = { .self = m->self, .ranges = 1 };
    if (m->self < 0)
        return;
    unsigned long at = (unsigned long) m->self;
    us_add (&all, (struct us_range) { at, own, 1 });
    for (int i = 0; i < m->count; i++) {
        struct us_range r = m->range[i];
        if (at >= r.inner && at < r.inner + r.count) {
            struct us_range low = { r.inner, r.outer, at - r.inner };
            struct us_range high = { at + 1, r.outer + low.count, r.count - low.count - 1 };
            if (low.count)
                us_add (&all, low);
            if (high.count)
                us_add (&all, high);
        } else
            us_add (&all, r);
    }
    *m = all;
}

static void
us_write (const char *file, const char *text)
{
    int fd = open (file, O_WRONLY | O_CLOEXEC);
    if (fd < 0)
        bos_say_end (EXECUTION_FAILURE, "cannot open %s: %s", file, strerror (errno));
    if (write (fd, text, strlen (text)) != (ssize_t) strlen (text))
        bos_say_end (EXECUTION_FAILURE, "write failed %s: %s", file, strerror (errno));
    close (fd);
}

/* In the old namespaces: give PID its map with newuidmap or newgidmap, or
   directly where those are not installed. */
static void
us_map_other (pid_t pid, const struct us_map *m, int group)
{
    const char *program = group ? "newgidmap" : "newuidmap";
    char *argv[3 + 3 * 64], text[64], file[64], *whole = xmalloc (m->count * 40 + 1);
    extern char **environ;
    int n = 0, status;
    size_t used = 0;
    argv[n++] = (char *) program;
    snprintf (text, sizeof text, "%ld", (long) pid);
    argv[n++] = savestring (text);
    *whole = '\0';
    for (int i = 0; i < m->count; i++) {
        const unsigned long v[3] = { m->range[i].inner, m->range[i].outer, m->range[i].count };
        for (int k = 0; k < 3; k++) {
            snprintf (text, sizeof text, "%lu", v[k]);
            argv[n++] = savestring (text);
        }
        used += (size_t) sprintf (whole + used, "%.10lu %.10lu %.10lu\n", v[0], v[1], v[2]);
    }
    argv[n] = NULL;
    pid_t child = fork ();
    if (!child) {
        bos_exec_program (program, argv, environ, 0);
        if (errno != ENOENT)
            bos_say_end (EXECUTION_FAILURE, "failed to execute %s: %s", program, strerror (errno));
        snprintf (file, sizeof file, "/proc/%ld/%s", (long) pid, group ? "gid_map" : "uid_map");
        us_write (file, whole);
        _exit (0);
    }
    if (child < 0)
        nr_fail ("fork failed");
    while (waitpid (child, &status, 0) < 0 && errno == EINTR)
        ;
    if (status)
        _exit (WIFEXITED (status) ? WEXITSTATUS (status) : EXECUTION_FAILURE);
}

static long
us_account (const char *text, int group)
{
    char *end;
    unsigned long n = strtoul (text, &end, 10);
    if (*text >= '0' && *text <= '9' && !*end && n <= 0xffffffffUL)
        return (long) n;
    if (group) {
        struct group *g = getgrnam (text);
        if (g)
            return (long) g->gr_gid;
    } else {
        struct passwd *p = getpwnam (text);
        if (p)
            return (long) p->pw_uid;
    }
    bos_say_end (EXECUTION_FAILURE, "failed to parse %s: '%s'", group ? "gid" : "uid", text);
}

static int
us_signal (const char *name)
{
    int n = bos_signal_util_linux (name);
    if (n < 0)
        bos_say_end (EXECUTION_FAILURE, "unknown signal: %s", name);
    return n;
}

enum { UL_MOUNT_PROC = BOS_OPT_FIRST, UL_BINFMT, UL_SPREAD, UL_USER, UL_GROUP, UL_USERS, UL_GROUPS, UL_AUTO,
       UL_SUBIDS, UL_KILL, UL_SETGROUPS, UL_KEEP, UL_MONOTONIC, UL_BOOT };

static const struct bos_longopt us_long[] = {
    { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { "mount", BOS_OPT_ARG, 'm' },
    { "uts", BOS_OPT_ARG, 'u' }, { "ipc", BOS_OPT_ARG, 'i' }, { "net", BOS_OPT_ARG, 'n' },
    { "pid", BOS_OPT_ARG, 'p' }, { "user", BOS_OPT_ARG, 'U' }, { "cgroup", BOS_OPT_ARG, 'C' },
    { "time", BOS_OPT_ARG, 'T' }, { "fork", BOS_NO_ARG, 'f' }, { "kill-child", BOS_OPT_ARG, UL_KILL },
    { "mount-proc", BOS_OPT_ARG, UL_MOUNT_PROC }, { "mount-binfmt", BOS_OPT_ARG, UL_BINFMT },
    { "map-user", BOS_REQ_ARG, UL_USER }, { "map-users", BOS_REQ_ARG, UL_USERS },
    { "map-group", BOS_REQ_ARG, UL_GROUP }, { "map-groups", BOS_REQ_ARG, UL_GROUPS },
    { "map-root-user", BOS_NO_ARG, 'r' }, { "map-current-user", BOS_NO_ARG, 'c' },
    { "map-auto", BOS_NO_ARG, UL_AUTO }, { "map-subids", BOS_NO_ARG, UL_SUBIDS },
    { "propagation", BOS_REQ_ARG, UL_SPREAD }, { "setgroups", BOS_REQ_ARG, UL_SETGROUPS },
    { "keep-caps", BOS_NO_ARG, UL_KEEP }, { "setuid", BOS_REQ_ARG, 'S' }, { "setgid", BOS_REQ_ARG, 'G' },
    { "root", BOS_REQ_ARG, 'R' }, { "wd", BOS_REQ_ARG, 'w' }, { "monotonic", BOS_REQ_ARG, UL_MONOTONIC },
    { "boottime", BOS_REQ_ARG, UL_BOOT }, { "load-interp", BOS_REQ_ARG, 'l' }, { NULL, 0, 0 }
};

static long
us_offset (const char *text, const char *what)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    if (end == text || *end || errno)
        bos_say_end (EXECUTION_FAILURE, "failed to parse %s: '%s'", what, text);
    return n;
}

static void
us_main (int argc, char **unused)
{
    (void) argc;
    (void) unused;
    static const struct { const char *name; unsigned long flags; } spreads[] = {
        { "slave", MS_REC | MS_SLAVE }, { "private", MS_REC | MS_PRIVATE }, { "shared", MS_REC | MS_SHARED },
        { "unchanged", 0 }
    };
    struct us_map users = { .self = -1 }, groups = { .self = -1 };
    const char *keep[NR_COUNT] = { NULL }, *proc = NULL, *binfmt = NULL, *interp = NULL, *root = NULL, *dir = NULL;
    unsigned long spread = MS_REC | MS_PRIVATE;
    int flags = 0, forked = 0, dying = 0, setgroups_to = 0, keep_caps = 0, option, files = 0;
    int have_monotonic = 0, have_boot = 0;
    long monotonic = 0, boot = 0, uid = -1, gid = -1;
    unsigned long own_user = geteuid (), own_group = getegid ();
    char text[128];
    bos_getopt g;

    bos_getopt_init (&g, us_prog, "fhVmuinpCTUrR:w:S:G:cl:", us_long, us_words);
    g.posix = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        int space = -1;
        for (int i = 0; i < NR_COUNT; i++)
            if (nr_spaces[i].letter == option)
                space = i;
        if (space >= 0) {
            flags |= nr_spaces[space].flag;
            if (g.optarg) {
                keep[space] = g.optarg;
                files = 1;
            }
            continue;
        }
        switch (option) {
        case BOS_OPT_ERROR: _exit (EXECUTION_FAILURE);
        case 'f': forked = 1; break;
        case UL_KILL:
            forked = 1;
            dying = g.optarg ? us_signal (g.optarg) : SIGKILL;
            break;
        case UL_MOUNT_PROC:
            flags |= CLONE_NEWNS;
            proc = g.optarg ? g.optarg : "/proc";
            break;
        case 'l': case UL_BINFMT:
            flags |= CLONE_NEWNS | CLONE_NEWUSER;
            if (option == 'l')
                interp = g.optarg;
            if (option == UL_BINFMT || !binfmt)
                binfmt = option == UL_BINFMT && g.optarg ? g.optarg : "/proc/sys/fs/binfmt_misc";
            break;
        case UL_USER: flags |= CLONE_NEWUSER; users.self = us_account (g.optarg, 0); break;
        case UL_GROUP: flags |= CLONE_NEWUSER; groups.self = us_account (g.optarg, 1); break;
        case 'r': flags |= CLONE_NEWUSER; users.self = groups.self = 0; break;
        case 'c':
            flags |= CLONE_NEWUSER;
            users.self = (long) own_user;
            groups.self = (long) own_group;
            break;
        case UL_USERS: flags |= CLONE_NEWUSER; us_parse_range (&users, g.optarg, 0); break;
        case UL_GROUPS: flags |= CLONE_NEWUSER; us_parse_range (&groups, g.optarg, 1); break;
        case UL_AUTO: case UL_SUBIDS:
            flags |= CLONE_NEWUSER;
            us_parse_range (&users, option == UL_AUTO ? "auto" : "subids", 0);
            us_parse_range (&groups, option == UL_AUTO ? "auto" : "subids", 1);
            break;
        case UL_SETGROUPS:
            setgroups_to = !strcmp (g.optarg, "allow") ? 1 : !strcmp (g.optarg, "deny") ? 2 : 0;
            if (!setgroups_to)
                bos_say_end (EXECUTION_FAILURE, "unsupported --setgroups argument '%s'", g.optarg);
            break;
        case UL_SPREAD: {
            size_t i = 0;
            while (i < 4 && strcmp (g.optarg, spreads[i].name))
                i++;
            if (i == 4)
                bos_say_end (EXECUTION_FAILURE, "unsupported propagation mode: %s", g.optarg);
            spread = spreads[i].flags;
            break;
        }
        case UL_KEEP: keep_caps = 1; break;
        case 'S': uid = (long) nr_number (g.optarg, "uid"); break;
        case 'G': gid = (long) nr_number (g.optarg, "gid"); break;
        case 'R': root = g.optarg; break;
        case 'w': dir = g.optarg; break;
        case UL_MONOTONIC: monotonic = us_offset (g.optarg, "monotonic offset"); have_monotonic = 1; break;
        case UL_BOOT: boot = us_offset (g.optarg, "boottime offset"); have_boot = 1; break;
        case 'V':
            puts ("unshare from util-linux 2.41 (bash-os)");
            _exit (bos_finish_output (0));
        case 'h':
            if (!bos_gnu_help ("unshare"))
                builtin_help ();
            _exit (bos_finish_output (0));
        }
    }
    if ((have_monotonic || have_boot) && !(flags & CLONE_NEWTIME))
        bos_say_end (EXECUTION_FAILURE, "options --monotonic and --boottime require unsharing of a time namespace (-T)");
    if (users.ranges)
        us_with_self (&users, own_user);
    if (groups.ranges)
        us_with_self (&groups, own_group);

    /* A helper stays behind in the old namespaces for what needs them. */
    int go[2] = { -1, -1 };
    pid_t me = getpid (), helper = 0;
    if (files || users.ranges || groups.ranges) {
        if (pipe (go) || (helper = fork ()) < 0)
            nr_fail ("fork failed");
        if (!helper) {
            char c;
            close (go[1]);
            if (read (go[0], &c, 1) != 1)
                _exit (0);
            if (groups.ranges)
                us_map_other (me, &groups, 1);
            if (users.ranges)
                us_map_other (me, &users, 0);
            for (int i = 0; i < NR_COUNT; i++)
                if (keep[i]) {
                    snprintf (text, sizeof text, "/proc/%ld/%s", (long) me, nr_spaces[i].file);
                    if (mount (text, keep[i], NULL, MS_BIND, NULL))
                        bos_say_end (EXECUTION_FAILURE, "mount %s on %s failed: %s", text, keep[i], strerror (errno));
                }
            _exit (0);
        }
        close (go[0]);
    }
    if (unshare (flags))
        nr_fail ("unshare failed");
    if (helper) {
        int status;
        if (write (go[1], "x", 1) != 1)
            nr_fail ("write failed");
        close (go[1]);
        while (waitpid (helper, &status, 0) < 0 && errno == EINTR)
            ;
        if (status)
            _exit (WIFEXITED (status) ? WEXITSTATUS (status) : EXECUTION_FAILURE);
    }

    if (have_monotonic || have_boot) {
        char *t = text;
        if (have_monotonic)
            t += sprintf (t, "monotonic %ld 0\n", monotonic);
        if (have_boot)
            sprintf (t, "boottime %ld 0\n", boot);
        us_write ("/proc/self/timens_offsets", text);
    }
    if (forked) {
        pid_t parent = getpid ();
        void (*interrupt) (int) = signal (SIGINT, SIG_IGN), (*end) (int) = signal (SIGTERM, SIG_IGN);
        fflush (stdout);
        pid_t pid = fork ();
        if (pid < 0)
            nr_fail ("fork failed");
        if (pid)
            nr_follow (pid);
        signal (SIGINT, interrupt);
        signal (SIGTERM, end);
        /* In a new PID namespace the parent has no number. */
        prctl (PR_SET_PDEATHSIG, dying);
        if (dying && !(flags & CLONE_NEWPID) && getppid () != parent)
            _exit (EXECUTION_FAILURE);
    }

    if (users.self >= 0 && !users.ranges) {
        snprintf (text, sizeof text, "%ld %lu 1", users.self, own_user);
        us_write ("/proc/self/uid_map", text);
    }
    if (groups.self >= 0 && !groups.ranges) {
        if (setgroups_to == 1)
            bos_say_end (EXECUTION_FAILURE, "options --setgroups=allow and --map-group are mutually exclusive");
        us_write ("/proc/self/setgroups", "deny");
        snprintf (text, sizeof text, "%ld %lu 1", groups.self, own_group);
        us_write ("/proc/self/gid_map", text);
    }
    if (setgroups_to)
        us_write ("/proc/self/setgroups", setgroups_to == 1 ? "allow" : "deny");
    if (flags & CLONE_NEWNS && spread && mount ("none", "/", NULL, spread, NULL))
        nr_fail ("cannot change root filesystem propagation");
    if (root && chroot (root))
        bos_say_end (EXECUTION_FAILURE, "cannot change root directory to '%s': %s", root, strerror (errno));
    if (root && chdir ("/"))
        bos_say_end (EXECUTION_FAILURE, "cannot chdir to '%s': %s", "/", strerror (errno));
    if (dir && chdir (dir))
        bos_say_end (EXECUTION_FAILURE, "cannot chdir to '%s': %s", dir, strerror (errno));
    if (binfmt && !proc)
        proc = "/proc";
    if (proc) {
        if (!root && mount ("none", proc, NULL, MS_PRIVATE | MS_REC, NULL) && errno != EINVAL)
            bos_say_end (EXECUTION_FAILURE, "mount %s failed: %s", proc, strerror (errno));
        if (mount ("proc", proc, "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL))
            bos_say_end (EXECUTION_FAILURE, "mount %s failed: %s", proc, strerror (errno));
    }
    if (binfmt && mount ("binfmt_misc", binfmt, "binfmt_misc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL))
        bos_say_end (EXECUTION_FAILURE, "mount %s failed: %s", binfmt, strerror (errno));
    if (interp) {
        char rule[4096], *name = xmalloc (strlen (binfmt) + 12);
        int in = open (interp, O_RDONLY | O_CLOEXEC), out;
        if (in < 0)
            bos_say_end (EXECUTION_FAILURE, "cannot open %s: %s", interp, strerror (errno));
        ssize_t n = read (in, rule, sizeof rule);
        sprintf (name, "%s/register", binfmt);
        out = open (name, O_WRONLY | O_CLOEXEC);
        if (n < 0 || out < 0 || write (out, rule, (size_t) n) != n)
            bos_say_end (EXECUTION_FAILURE, "write failed %s: %s", name, strerror (errno));
        close (in);
        close (out);
    }
    if (keep_caps && uid >= 0)
        prctl (PR_SET_KEEPCAPS, 1, 0, 0, 0);
    nr_become (uid, gid, 1);
    if (keep_caps && flags & CLONE_NEWUSER)
        nr_keep_caps ();
    nr_exec_signal (g.operands, dying);
}

int
unshare_builtin (WORD_LIST *list)
{
    us_prog = bos_shim_prog_name ("unshare");
    us_words = list;
    bos_becomes_program = 1;
    return bos_run_apart_output (list, us_main);
}

char *unshare_doc[] = {
    "Run a program, or a shell, in namespaces of its own.",
    "",
    "Namespaces; with =FILE the new one is also kept at FILE:",
    "  -m, --mount[=FILE]     mounts",
    "  -u, --uts[=FILE]       host and domain name",
    "  -i, --ipc[=FILE]       System V IPC and message queues",
    "  -n, --net[=FILE]       network",
    "  -p, --pid[=FILE]       process numbers, for children (see --fork)",
    "  -U, --user[=FILE]      users and groups",
    "  -C, --cgroup[=FILE]    control groups",
    "  -T, --time[=FILE]      clocks since boot",
    "",
    "Users and groups, each with -U:",
    "  -r, --map-root-user    be root in there",
    "  -c, --map-current-user  keep the same numbers",
    "      --map-user ID, --map-group ID  be this user or group",
    "      --map-users INNER:OUTER:COUNT, --map-groups INNER:OUTER:COUNT",
    "                         map a range; also auto, subids or all",
    "      --map-auto         map the ranges of /etc/subuid and /etc/subgid",
    "      --setgroups allow|deny  whether setgroups may be used",
    "      --keep-caps        let the program keep the capabilities",
    "  -S, --setuid UID, --setgid GID (-G)  change to these at the end",
    "",
    "Others:",
    "  -f, --fork             run the program as a child",
    "      --kill-child[=SIGNAL]  end the child with its parent",
    "      --mount-proc[=DIR]  mount proc first",
    "      --mount-binfmt[=DIR]  mount binfmt_misc first",
    "  -l, --load-interp FILE  add this rule to binfmt_misc",
    "      --propagation slave|shared|private|unchanged",
    "                         how mounts spread; private without it",
    "  -R, --root DIR         use DIR as the root directory",
    "  -w, --wd DIR           start in DIR",
    "      --monotonic SECONDS, --boottime SECONDS  move the clocks, with -T",
    "  -h, --help             show this help",
    "  -V, --version          show the version",
    "",
    "Exit Status:",
    "That of the program, 126 or 127 when it cannot be run, 1 for other errors.",
    (char *) NULL
};

struct builtin unshare_struct = {
    "unshare", unshare_builtin, BUILTIN_ENABLED, unshare_doc,
    "unshare [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
