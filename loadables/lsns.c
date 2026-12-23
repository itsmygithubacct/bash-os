/* SPDX-License-Identifier: MIT */
/* lsns: the namespaces and their processes. Written for bash-os from lsns(8),
   namespaces(7), ioctl_nsfs(2), rtnetlink(7) and the observed behaviour of
   util-linux 2.41. */
#include <config.h>
#include <linux/net_namespace.h>
#include <linux/nsfs.h>
#include <linux/rtnetlink.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "list-options.h"
#include "mount-table.h"
#include "table-filter.h"

enum { LN_NS, LN_TYPE, LN_PATH, LN_NPROCS, LN_PID, LN_PPID, LN_COMMAND, LN_UID, LN_USER, LN_NETNSID, LN_NSFS, LN_PNS,
       LN_ONS, LN_COUNT };
enum { LN_BY_PROCESS, LN_BY_PARENT, LN_BY_OWNER };

static const struct lo_col ln_cols[LN_COUNT] = {
    { "NS", 10, TT_RIGHT | TT_NUMBER, "<integer>|namespace identifier (inode number)" },
    { "TYPE", 5, 0, "<string>|kind of namespace" },
    { "PATH", 0, 0, "<string>|path to the namespace" },
    { "NPROCS", 5, TT_RIGHT | TT_NUMBER, "<integer>|number of processes in the namespace" },
    { "PID", 5, TT_RIGHT | TT_NUMBER, "<integer>|lowest PID in the namespace" },
    { "PPID", 5, TT_RIGHT | TT_NUMBER, "<integer>|PPID of the PID" },
    { "COMMAND", 0, TT_TRUNC, "<string>|command line of the PID" },
    { "UID", 0, TT_RIGHT | TT_NUMBER, "<integer>|UID of the PID" },
    { "USER", 0, 0, "<string>|username of the PID" },
    { "NETNSID", 0, TT_RIGHT, "<string>|namespace ID as used by network subsystem" },
    { "NSFS", 0, TT_LINES | TT_LIST, "<string>|nsfs mountpoint (usually used network subsystem)" },
    { "PNS", 10, TT_RIGHT | TT_NUMBER, "<integer>|parent namespace identifier (inode number)" },
    { "ONS", 10, TT_RIGHT | TT_NUMBER, "<integer>|owner namespace identifier (inode number)" }
};

static const char *const ln_types[] = { "mnt", "net", "ipc", "user", "pid", "uts", "cgroup", "time" };
enum { LN_TYPES = sizeof ln_types / sizeof *ln_types, LN_NET = 1, LN_USER_NS = 3 };

typedef struct {
    int pid, ppid;
    uid_t uid;
    uint64_t ns[LN_TYPES];
    char *command;
} ln_process;

typedef struct {
    uint64_t id, parent, owner;
    int type, count, first;             /* the lowest process, or -1 */
    uid_t uid;
    char *mounts;                       /* one a line */
    char *netid;
    int row, wanted;
} ln_space;

static struct {
    ln_process *process;
    size_t processes;
    ln_space *space;
    size_t spaces;
    struct bos_columns cols;
    int joined;                         /* -W: mounts on one line */
    int json;
    int failed;
    struct tf filter;
    int filtered;
} ln;

static WORD_LIST *ln_words;
static const char *ln_prog;

typedef struct {
    const ln_space *space;
    const ln_process *process;
    char *text[LN_COUNT];               /* what the filter looked at */
} ln_line;

static char *
ln_command (int dir)
{
    char text[4096], comm[64] = "";
    int fd = openat (dir, "cmdline", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read (fd, text, sizeof text - 1);
    if (fd >= 0)
        close (fd);
    while (n > 0 && !text[n - 1])
        n--;
    if (n > 0) {
        text[n] = '\0';
        for (ssize_t i = 0; i < n; i++)
            if (!text[i])
                text[i] = ' ';
        return strdup (text);
    }
    /* A process without a command line, such as one of the kernel. */
    fd = openat (dir, "comm", O_RDONLY | O_CLOEXEC);
    n = fd < 0 ? -1 : read (fd, comm, sizeof comm - 1);
    if (fd >= 0)
        close (fd);
    comm[n > 0 ? n : 0] = '\0';
    comm[strcspn (comm, "\n")] = '\0';
    snprintf (text, sizeof text, "[%s]", comm);
    return strdup (text);
}

static ln_space *
ln_find (uint64_t id)
{
    for (size_t i = 0; i < ln.spaces; i++)
        if (ln.space[i].id == id)
            return &ln.space[i];
    return NULL;
}

/* The namespace that REQUEST gives for the one open at FD, 0 for none. */
static uint64_t
ln_related (int fd, unsigned long request)
{
    struct stat st;
    int other = ioctl (fd, request);
    uint64_t id = 0;
    if (other < 0) {
        if (errno == ENOTTY && !ln.failed)
            ln.failed = 2;
        return 0;
    }
    if (!fstat (other, &st))
        id = st.st_ino;
    close (other);
    return id;
}

static ln_space *
ln_new_space (uint64_t id, int type, int fd)
{
    ln.space = xrealloc (ln.space, (ln.spaces + 1) * sizeof *ln.space);
    ln_space *s = &ln.space[ln.spaces++];
    memset (s, 0, sizeof *s);
    s->id = id;
    s->type = type;
    s->first = -1;
    if (fd >= 0) {
        if (!strcmp (ln_types[type], "user") || !strcmp (ln_types[type], "pid"))
            s->parent = ln_related (fd, NS_GET_PARENT);
        s->owner = ln_related (fd, NS_GET_USERNS);
    }
    return s;
}

static int
ln_process_order (const void *p, const void *q)
{
    const ln_process *a = p, *b = q;
    return a->pid < b->pid ? -1 : a->pid > b->pid;
}

static int
ln_space_order (const void *p, const void *q)
{
    const ln_space *a = p, *b = q;
    return a->id < b->id ? -1 : a->id > b->id;
}

static void
ln_scan (void)
{
    DIR *d = opendir ("/proc");
    if (!d) {
        builtin_error ("cannot open %s: %s", "/proc", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    for (struct dirent *e; (e = readdir (d));) {
        ln_process p = { 0 };
        struct stat st;
        char text[1024], *end;
        if (!*e->d_name || e->d_name[strspn (e->d_name, "0123456789")])
            continue;
        p.pid = atoi (e->d_name);
        int dir = openat (dirfd (d), e->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC), some = 0;
        if (dir < 0)
            continue;
        if (!fstat (dir, &st))
            p.uid = st.st_uid;
        int fd = openat (dir, "stat", O_RDONLY | O_CLOEXEC);
        ssize_t n = fd < 0 ? -1 : read (fd, text, sizeof text - 1);
        if (fd >= 0)
            close (fd);
        if (n > 0) {
            text[n] = '\0';
            if ((end = strrchr (text, ')')))
                sscanf (end + 1, " %*c %d", &p.ppid);
        }
        for (int i = 0; i < LN_TYPES; i++) {
            snprintf (text, sizeof text, "ns/%s", ln_types[i]);
            if (fstatat (dir, text, &st, 0))
                continue;
            p.ns[i] = st.st_ino;
            some = 1;
        }
        if (some) {
            p.command = ln_command (dir);
            ln.process = xrealloc (ln.process, (ln.processes + 1) * sizeof *ln.process);
            ln.process[ln.processes++] = p;
        }
        close (dir);
    }
    closedir (d);
    if (ln.processes)
        qsort (ln.process, ln.processes, sizeof *ln.process, ln_process_order);
    for (size_t i = 0; i < ln.processes; i++)
        for (int k = 0; k < LN_TYPES; k++) {
            const ln_process *p = &ln.process[i];
            if (!p->ns[k])
                continue;
            ln_space *s = ln_find (p->ns[k]);
            if (!s) {
                char path[64];
                snprintf (path, sizeof path, "/proc/%d/ns/%s", p->pid, ln_types[k]);
                int fd = open (path, O_RDONLY | O_CLOEXEC);
                s = ln_new_space (p->ns[k], k, fd);
                if (fd >= 0)
                    close (fd);
                s->first = (int) i;
                s->uid = p->uid;
            }
            s->count++;
        }
}

/* The namespaces that are mounted, also those without a process. */
static void
ln_mounted (void)
{
    struct mt_table now = { 0 };
    mt_read (&now, "/proc/self/mountinfo", NULL);
    for (size_t i = 0; i < now.count; i++) {
        const struct mt_row *r = &now.row[i];
        size_t n = strcspn (r->root, ":");
        int type = 0;
        if (strcmp (r->type, "nsfs") || r->root[n] != ':' || r->root[n + 1] != '[')
            continue;
        while (type < LN_TYPES && (strlen (ln_types[type]) != n || strncmp (ln_types[type], r->root, n)))
            type++;
        if (type == LN_TYPES)
            continue;
        uint64_t id = strtoull (r->root + n + 2, NULL, 10);
        ln_space *s = ln_find (id);
        if (!s) {
            int fd = open (r->target, O_RDONLY | O_CLOEXEC);
            s = ln_new_space (id, type, fd);
            if (fd >= 0)
                close (fd);
        }
        char *all = NULL;
        if (asprintf (&all, "%s%s%s", s->mounts ? s->mounts : "", s->mounts ? "\n" : "", r->target) >= 0) {
            free (s->mounts);
            s->mounts = all;
        }
    }
    mt_free (&now);
}

/* What this network namespace calls the one of process PID. */
static char *
ln_netid (int pid)
{
    struct { struct nlmsghdr h; struct rtgenmsg g; char room[64]; } ask = { 0 };
    char path[64], *text = NULL;
    union { struct nlmsghdr h; char bytes[4096]; } answer;
    snprintf (path, sizeof path, "/proc/%d/ns/net", pid);
    int fd = open (path, O_RDONLY | O_CLOEXEC), s = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd >= 0 && s >= 0) {
        ask.h.nlmsg_type = RTM_GETNSID;
        ask.h.nlmsg_flags = NLM_F_REQUEST;
        ask.g.rtgen_family = AF_UNSPEC;
        struct rtattr *a = (struct rtattr *) ((char *) &ask + NLMSG_ALIGN (NLMSG_LENGTH (sizeof ask.g)));
        a->rta_type = NETNSA_FD;
        a->rta_len = RTA_LENGTH (sizeof fd);
        memcpy (RTA_DATA (a), &fd, sizeof fd);
        ask.h.nlmsg_len = NLMSG_ALIGN (NLMSG_LENGTH (sizeof ask.g)) + RTA_LENGTH (sizeof fd);
        ssize_t n = send (s, &ask, ask.h.nlmsg_len, 0) < 0 ? -1 : recv (s, &answer, sizeof answer, 0);
        if (n > 0 && NLMSG_OK (&answer.h, (size_t) n) && answer.h.nlmsg_type == RTM_NEWNSID) {
            a = (struct rtattr *) ((char *) NLMSG_DATA (&answer.h) + NLMSG_ALIGN (sizeof (struct rtgenmsg)));
            int left = (int) answer.h.nlmsg_len - (int) NLMSG_LENGTH (NLMSG_ALIGN (sizeof (struct rtgenmsg))), id;
            for (; RTA_OK (a, left); a = RTA_NEXT (a, left))
                if (a->rta_type == NETNSA_NSID && RTA_PAYLOAD (a) >= sizeof id) {
                    memcpy (&id, RTA_DATA (a), sizeof id);
                    if (id < 0)
                        text = strdup ("unassigned");
                    else if (asprintf (&text, "%d", id) < 0)
                        text = NULL;
                }
        }
    }
    if (fd >= 0)
        close (fd);
    if (s >= 0)
        close (s);
    return text;
}

static char *
ln_text (const ln_space *s, const ln_process *p, int column)
{
    char *v = NULL;
    uid_t uid = p ? p->uid : s->uid;
    int n = 0;
    switch (column) {
    case LN_NS: n = asprintf (&v, "%ju", (uintmax_t) s->id); break;
    case LN_TYPE: v = strdup (ln_types[s->type]); break;
    case LN_PATH: n = p ? asprintf (&v, "/proc/%d/ns/%s", p->pid, ln_types[s->type]) : 0; break;
    case LN_NPROCS: n = asprintf (&v, "%d", s->count); break;
    case LN_PID: n = p ? asprintf (&v, "%d", p->pid) : 0; break;
    case LN_PPID: n = p ? asprintf (&v, "%d", p->ppid) : 0; break;
    case LN_COMMAND: v = p && p->command ? strdup (p->command) : NULL; break;
    case LN_UID: n = asprintf (&v, "%u", (unsigned) uid); break;
    case LN_USER: {
        struct passwd *w = getpwuid (uid);
        if (w)
            v = strdup (w->pw_name);
        else
            n = asprintf (&v, "%u", (unsigned) uid);
        break;
    }
    case LN_NETNSID:
        if (s->type == LN_NET && p)
            v = ln_netid (p->pid);
        break;
    case LN_NSFS:
        v = s->mounts ? strdup (s->mounts) : NULL;
        if (v && ln.json)
            v[strcspn (v, "\n")] = '\0';
        for (char *q = v; ln.joined && q && (q = strchr (q, '\n'));)
            *q = ',';
        break;
    case LN_PNS: n = asprintf (&v, "%ju", (uintmax_t) s->parent); break;
    case LN_ONS: n = asprintf (&v, "%ju", (uintmax_t) s->owner); break;
    }
    return n < 0 ? NULL : v;
}

static int
ln_filter_column (const char *name)
{
    for (int i = 0; i < LN_COUNT; i++)
        if (!strcasecmp (name, ln_cols[i].name))
            return i;
    builtin_error ("unknown column: %s", name);
    return -1;
}

static const char *
ln_filter_value (void *row, int column, int *is_number)
{
    ln_line *l = row;
    *is_number = (ln_cols[column].flags & TT_NUMBER) != 0;
    /* A comparison looks at the texts of two columns. */
    if (!l->text[column])
        l->text[column] = ln_text (l->space, l->process, column);
    return l->text[column];
}

static int
ln_add (struct tt *t, ln_space *s, const ln_process *p, int parent)
{
    if (ln.filtered) {
        ln_line l = { .space = s, .process = p };
        int r = tf_test (&ln.filter, &l);
        for (int i = 0; i < LN_COUNT; i++)
            free (l.text[i]);
        if (r < 1)
            return parent;
    }
    int row = tt_add (t, parent);
    for (int c = 0; row >= 0 && c < ln.cols.count; c++)
        t->row[row].cell[c] = ln_text (s, p, ln.cols.index[c]);
    return row;
}

/* The row of the namespace that S belongs to, for the tree BY; -1: it is at
   the top. */
static ln_space *
ln_above (const ln_space *s, int by)
{
    if (by != LN_BY_PROCESS) {
        uint64_t id = by == LN_BY_PARENT ? s->parent : s->owner;
        /* The first user namespace owns the ones above all processes. */
        ln_space *up = id ? ln_find (id) : NULL;
        return up == s ? NULL : up;
    }
    if (s->first < 0)
        return NULL;
    for (size_t i = ln.spaces; i-- > 0;)
        if (ln.space[i].wanted && ln.space[i].first >= 0
            && ln.process[ln.space[i].first].pid == ln.process[s->first].ppid)
            return &ln.space[i];
    return NULL;
}

/* Show what S belongs to as well. */
static void
ln_want_above (const ln_space *s, const int *types, int depth)
{
    for (int by = LN_BY_PARENT; s->wanted && depth < 1000 && by <= LN_BY_OWNER; by++) {
        ln_space *up = ln_above (s, by);
        if (up && !up->wanted && (!types || types[up->type])) {
            up->wanted = 1;
            ln_want_above (up, types, depth + 1);
        }
    }
}

static void
ln_add_tree (struct tt *t, const ln_space *up, int parent, int by, int depth)
{
    for (size_t i = 0; i < ln.spaces; i++) {
        ln_space *s = &ln.space[i];
        if (!s->wanted || depth > 1000)
            continue;
        ln_space *above = ln_above (s, by);
        if (above && !above->wanted)
            above = NULL;
        if (above != up)
            continue;
        int row = ln_add (t, s, s->first < 0 ? NULL : &ln.process[s->first], parent);
        ln_add_tree (t, s, row, by, depth + 1);
    }
}

/* The processes in S whose parent is process UP; 0 for those without one
   there. */
static void
ln_add_processes (struct tt *t, ln_space *s, int up, int parent, int flat, int depth)
{
    for (size_t i = 0; i < ln.processes; i++) {
        const ln_process *p = &ln.process[i];
        int above = 0;
        if (p->ns[s->type] != s->id || depth > 100000)
            continue;
        for (size_t k = 0; !flat && k < ln.processes; k++)
            if (ln.process[k].pid == p->ppid && ln.process[k].ns[s->type] == s->id)
                above = p->ppid;
        if (above != up)
            continue;
        int row = ln_add (t, s, p, parent);
        if (!flat)
            ln_add_processes (t, s, p->pid, row, flat, depth + 1);
    }
}

static void
ln_main (int argc, char **argv)
{
    enum { ALL_COLUMNS = BOS_OPT_FIRST };
    static const struct bos_longopt longs[] = {
        { "json", BOS_NO_ARG, 'J' }, { "task", BOS_REQ_ARG, 'p' }, { "help", BOS_NO_ARG, 'h' },
        { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, ALL_COLUMNS }, { "persistent", BOS_NO_ARG, 'P' },
        { "notruncate", BOS_NO_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { "noheadings", BOS_NO_ARG, 'n' },
        { "nowrap", BOS_NO_ARG, 'W' }, { "list", BOS_NO_ARG, 'l' }, { "raw", BOS_NO_ARG, 'r' },
        { "type", BOS_REQ_ARG, 't' }, { "tree", BOS_OPT_ARG, 'T' }, { "filter", BOS_REQ_ARG, 'Q' },
        { "list-columns", BOS_NO_ARG, 'H' }, { NULL, 0, 0 }
    };
    struct tt t = { .title = "namespaces" };
    const char *list = NULL, *filter = NULL;
    int option, form = 0, kept = 0, whole = 0, flat = 0, by = LN_BY_PROCESS, persistent = 0, every = 0, task = 0, tree = 0;
    int types[LN_TYPES] = { 0 }, some_types = 0;
    uint64_t only = 0;
    char *end;
    bos_getopt g;
    (void) argc;
    (void) argv;
    memset (&ln, 0, sizeof ln);
    bos_getopt_init (&g, ln_prog, "JlPp:o:nruhVt:T::WQ:H", longs, ln_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && option < 256
            && (lo_exclusive (&form, option, "Jr", longs) || lo_exclusive (&kept, option, "Pp", longs)))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'J': t.mode = TT_JSON; break;
        case 'r': t.mode = TT_RAW; break;
        case 'l': flat = 1; break;
        case 'n': t.no_heads = 1; break;
        case 'u': whole = 1; break;
        case 'W': ln.joined = 1; break;
        case 'P': persistent = 1; break;
        case 'o': list = g.optarg; break;
        case ALL_COLUMNS: every = 1; break;
        case 'Q': filter = g.optarg; break;
        case 'T':
            flat = 0;
            tree = 1;
            by = LN_BY_OWNER;
            if (g.optarg) {
                const char *w = *g.optarg == '=' ? g.optarg + 1 : g.optarg;
                if (!strcmp (w, "parent"))
                    by = LN_BY_PARENT;
                else if (!strcmp (w, "process"))
                    by = LN_BY_PROCESS;
                else if (strcmp (w, "owner")) {
                    builtin_error ("unknown tree type: %s", w);
                    _exit (EXECUTION_FAILURE);
                }
            }
            break;
        case 't': {
            int i = 0;
            while (i < LN_TYPES && strcmp (g.optarg, ln_types[i]))
                i++;
            if (i == LN_TYPES) {
                builtin_error ("unknown namespace type: %s", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            types[i] = some_types = 1;
            break;
        }
        case 'p': {
            errno = 0;
            long v = strtol (g.optarg, &end, 10);
            if (!errno && v != (int) v)
                errno = ERANGE;
            if (errno || end == g.optarg || *end) {
                builtin_error ("invalid PID argument: '%s'%s%s", g.optarg, errno ? ": " : "", errno ? strerror (errno) : "");
                _exit (EXECUTION_FAILURE);
            }
            task = (int) v;
            break;
        }
        case 'H':
            lo_list (&t, "lsns", ln_cols, LN_COUNT);
            return;
        case 'V':
            puts ("lsns from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lsns"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (g.noperands) {
        if (task) {
            builtin_error ("--task is mutually exclusive with <namespace>");
            _exit (EXECUTION_FAILURE);
        }
        errno = 0;
        only = strtoull (g.operands[0], &end, 10);
        if (errno || end == g.operands[0] || *end || *g.operands[0] == '-') {
            builtin_error ("invalid namespace argument: '%s'%s%s", g.operands[0], errno ? ": " : "",
                           errno ? strerror (errno) : "");
            _exit (EXECUTION_FAILURE);
        }
    }
    if (every) {
        lo_all (&ln.cols, LN_COUNT);
        flat |= !tree && !g.noperands;
    } else {
        static const int usual[] = { LN_NS, LN_TYPE, LN_NPROCS, LN_PID, LN_USER, LN_NETNSID, LN_NSFS, LN_COMMAND };
        static const int within[] = { LN_PID, LN_PPID, LN_USER, LN_COMMAND };
        for (size_t i = 0; !g.noperands && i < sizeof usual / sizeof *usual; i++)
            if ((usual[i] != LN_NETNSID && usual[i] != LN_NSFS) || types[LN_NET])
                ln.cols.index[ln.cols.count++] = usual[i];
        for (int i = 0; g.noperands && i < 4; i++)
            ln.cols.index[ln.cols.count++] = within[i];
    }
    if (list && lo_select (&ln.cols, list, ln_cols, LN_COUNT))
        _exit (EXECUTION_FAILURE);
    if (filter && *filter) {
        ln.filter.column = ln_filter_column;
        ln.filter.value = ln_filter_value;
        if (tf_parse (&ln.filter, filter) < 0) {
            if (ln.filter.wrong[0])
                builtin_error ("failed to parse \"%s\": %s", filter, ln.filter.wrong);
            else
                builtin_error ("failed to initialize filter");
            _exit (EXECUTION_FAILURE);
        }
        ln.filtered = 1;
    }
    ln.json = t.mode == TT_JSON;
    ln.joined |= t.mode == TT_RAW;

    ln_scan ();
    ln_mounted ();
    if (ln.spaces)
        qsort (ln.space, ln.spaces, sizeof *ln.space, ln_space_order);
    lo_table (&t, &ln.cols, ln_cols);
    for (int i = 0; i < t.ncols; i++) {
        int column = ln.cols.index[i];
        if (whole)
            t.col[i].flags &= ~(unsigned) TT_TRUNC;
        if (column == LN_NSFS && (ln.json || ln.joined))
            t.col[i].flags &= ~(unsigned) (TT_LINES | TT_LIST);
        if (!flat && column == (by == LN_BY_PROCESS ? LN_COMMAND : LN_NS)) {
            t.col[i].flags = (t.col[i].flags & ~(unsigned) TT_RIGHT) | TT_TREE;
            t.tree = 1;
        }
    }
    t.ascii = tt_locale_ascii ();
    t.screen = tt_screen ();
    if (only) {
        ln_space *s = ln_find (only);
        if (!s) {
            builtin_error ("not found namespace: %ju", (uintmax_t) only);
            _exit (EXECUTION_FAILURE);
        }
        ln_add_processes (&t, s, 0, -1, flat || by != LN_BY_PROCESS, 0);
    } else {
        const ln_process *p = NULL;
        for (size_t i = 0; task && i < ln.processes; i++)
            if (ln.process[i].pid == task)
                p = &ln.process[i];
        for (size_t i = 0; i < ln.spaces; i++) {
            ln_space *s = &ln.space[i];
            s->wanted = (!some_types || types[s->type]) && (!persistent || !s->count)
                        && (!task || (p && p->ns[s->type] == s->id));
        }
        /* The namespaces above those without processes are shown with them. */
        for (size_t i = 0; persistent && !flat && by != LN_BY_PROCESS && i < ln.spaces; i++)
            if (!ln.space[i].count)
                ln_want_above (&ln.space[i], some_types ? types : NULL, 0);
        if (flat)
            for (size_t i = 0; i < ln.spaces; i++) {
                ln_space *s = &ln.space[i];
                if (s->wanted)
                    ln_add (&t, s, s->first < 0 ? NULL : &ln.process[s->first], -1);
            }
        else
            ln_add_tree (&t, NULL, -1, by, 0);
    }
    tt_print (&t);
    if (fflush (stdout) == 0 && ln.failed)
        _exit (ln.failed);
}

int
lsns_builtin (WORD_LIST *list)
{
    ln_prog = bos_shim_prog_name ("lsns");
    ln_words = list;
    return bos_run_apart_output (list, ln_main);
}

char *lsns_doc[] = {
    "Show the namespaces of all processes, or the processes in NAMESPACE.",
    "",
    "NAMESPACE is the number that ls -L -i /proc/PID/ns shows. Processes of",
    "other users are only seen by root.",
    "",
    "Options:",
    "  -t, --type TYPE       only mnt, net, ipc, user, pid, uts, cgroup or time;",
    "                        may be given several times",
    "  -p, --task PID        only the namespaces of this process",
    "  -P, --persistent      only those that are mounted and have no process",
    "  -Q, --filter EXPR     only rows for which this holds, as NPROCS > 1",
    "  -T, --tree[=BY]       a tree by owner, which is used without BY, parent",
    "                        or process",
    "  -l, --list            no tree",
    "  -o, --output LIST     these columns; with + in front, besides the usual",
    "                        ones",
    "      --output-all      all columns",
    "  -H, --list-columns    list the columns",
    "  -W, --nowrap          several mounts on one line",
    "  -u, --notruncate      do not cut text at the width of the terminal",
    "  -J, --json            print JSON",
    "  -r, --raw             print words without a table",
    "  -n, --noheadings      print no line with the names of the columns",
    "  -h, --help            show this help",
    "  -V, --version         show the version",
    "",
    "Exit Status:",
    "0, 1 for an error, or 2 when the kernel does not know a request.",
    (char *) NULL
};

struct builtin lsns_struct = {
    "lsns", lsns_builtin, BUILTIN_ENABLED, lsns_doc,
    "lsns [-JlPnruW] [-t TYPE]... [-p PID] [-Q EXPR] [-T[BY]] [-o LIST] [NAMESPACE]", 0
};
