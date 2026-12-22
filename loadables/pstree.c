/* SPDX-License-Identifier: MIT */
/* pstree: show processes as a tree. Written for bash-os from the manual
   page, the documented files of /proc and the observed output of the pstree
   of psmisc 23.7. */
#include <config.h>
#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <langinfo.h>
#include <limits.h>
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
#include "run-apart.h"

extern int bt_compiled_lookup (const char *, const char *, int *, int32_t *, char **, int *)
    __attribute__ ((weak));

enum { PT_NS = 8 };
static const char *const pt_ns_names[PT_NS] = {
    "cgroup", "ipc", "mnt", "net", "pid", "time", "user", "uts"
};

struct pt_node {
    pid_t pid, ppid, pgid;
    uid_t uid;
    int thread, marked, printed, no_args;
    double age;
    ino_t ns[PT_NS];
    char *comm, *args, *label;
    size_t args_len;
    struct pt_node *parent, **kids;
    size_t nkids, room;
};

static struct {
    int args, distinct, pids, pgids, uids, by_pid, threads, thread_names;
    int parents, ns_changes, labels, by_ns, age_color;
    int width;                          /* columns, or 0 for no limit */
} pt;

static struct pt_node **pt_all;
static size_t pt_count, pt_room;

/* ---- output with a limited width ---- */

static int pt_at;

static void
pt_cell (const char *bytes)
{
    pt_at++;
    if (!pt.width || pt_at < pt.width)
        fputs (bytes, stdout);
    else if (pt_at == pt.width)
        for (; *bytes; bytes++)
            putchar ('+');
}

static void
pt_text (const char *s)
{
    char one[2] = "";
    for (; *s; s++) {
        one[0] = *s;
        pt_cell (one);
    }
}

/* Bytes that are not plain ASCII are shown as octal numbers. */
static void
pt_quoted (const char *s, size_t n)
{
    char text[8];
    for (; n--; s++) {
        unsigned char c = (unsigned char) *s;
        if (c == '\\')
            pt_text ("\\\\");
        else {
            snprintf (text, sizeof text, c >= ' ' && c < 0x7f ? "%c" : "\\%03o", c);
            pt_text (text);
        }
    }
}

/* The columns that decide whether a word fits: a backslash counts once. */
static size_t
pt_quoted_length (const char *s, size_t n)
{
    size_t len = 0;
    for (; n--; s++)
        len += (unsigned char) *s >= ' ' && (unsigned char) *s < 0x7f ? 1 : 4;
    return len;
}

static void
pt_newline (void)
{
    putchar ('\n');
    pt_at = 0;
}

/* ---- lines ---- */

enum { PT_ONLY, PT_FIRST, PT_BRANCH, PT_LAST, PT_DOWN };
struct pt_lines { const char *before, *cells[5][3], *after; };

static const struct pt_lines pt_ascii = {
    "", { { "-", "-", "-" }, { "-", "+", "-" }, { "|", "-" }, { "`", "-" }, { "|" } }, ""
};
static const struct pt_lines pt_utf8 = {
    "", { { "\342\224\200", "\342\224\200", "\342\224\200" },
          { "\342\224\200", "\342\224\254", "\342\224\200" },
          { "\342\224\234", "\342\224\200" }, { "\342\224\224", "\342\224\200" },
          { "\342\224\202" } }, ""
};
static const struct pt_lines pt_vt100 = {
    "\033(0\017", { { "q", "q", "q" }, { "q", "w", "q" }, { "t", "q" }, { "m", "q" }, { "x" } },
    "\033(B"
};
static const struct pt_lines *pt_lines;

static void
pt_line (int kind)
{
    pt_text (pt_lines->before);
    for (int i = 0; i < 3 && pt_lines->cells[kind][i]; i++)
        pt_cell (pt_lines->cells[kind][i]);
    pt_text (pt_lines->after);
}

/* ---- reading /proc ---- */

/* Up to LIMIT bytes of a file, with a zero byte after them. */
static char *
pt_file (const char *path, size_t limit, size_t *length)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    size_t n = 0, room = limit < 4096 ? limit : 4096;
    char *text;
    ssize_t got;

    if (fd < 0)
        return NULL;
    text = xmalloc (room + 1);
    for (;;) {
        if (n == room) {
            if (room == limit)
                break;
            room = room > limit / 2 ? limit : room * 2;
            text = xrealloc (text, room + 1);
        }
        got = read (fd, text + n, room - n);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            break;
        n += (size_t) got;
    }
    close (fd);
    text[n] = '\0';
    if (length)
        *length = n;
    return text;
}

static struct pt_node *
pt_new (pid_t pid, const char *comm)
{
    struct pt_node *p = xmalloc (sizeof *p);
    memset (p, 0, sizeof *p);
    p->pid = pid;
    p->comm = savestring (comm);
    if (pt_count == pt_room) {
        pt_room = pt_room ? pt_room * 2 : 256;
        pt_all = xrealloc (pt_all, pt_room * sizeof *pt_all);
    }
    pt_all[pt_count++] = p;
    return p;
}

static struct pt_node *
pt_find (pid_t pid)
{
    for (size_t i = 0; i < pt_count; i++)
        if (pt_all[i]->pid == pid)
            return pt_all[i];
    return NULL;
}

static char *
pt_label (const char *dir)
{
    char path[96];
    char *text;
    snprintf (path, sizeof path, "%s/attr/current", dir);
    text = pt_file (path, 4096, NULL);
    if (text)
        text[strcspn (text, "\n")] = '\0';
    return text;
}

/* The name, parent, group and start of the process or thread in DIR. */
static int
pt_stat (const char *dir, char **comm, long *ppid, long *pgid, unsigned long long *start)
{
    char path[96], *text, *open_at, *close_at;
    int ok;

    snprintf (path, sizeof path, "%s/stat", dir);
    text = pt_file (path, 8192, NULL);
    if (!text)
        return 0;
    open_at = strchr (text, '(');
    close_at = strrchr (text, ')');
    ok = open_at && close_at && close_at > open_at
        && sscanf (close_at + 1, " %*c %ld %ld %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s %*s"
                   " %*s %*s %*s %*s %llu", ppid, pgid, start) == 3;
    if (ok) {
        *close_at = '\0';
        *comm = savestring (open_at + 1);
    }
    free (text);
    return ok;
}

static int
pt_number_order (const void *a, const void *b)
{
    pid_t x = *(const pid_t *) a, y = *(const pid_t *) b;
    return x < y ? -1 : x > y;
}

/* The numbers that name entries of the directory PATH, in order. */
static pid_t *
pt_numbers (const char *path, size_t *count)
{
    DIR *d = opendir (path);
    struct dirent *e;
    pid_t *list = NULL;
    size_t n = 0, room = 0;

    *count = 0;
    if (!d)
        return NULL;
    while ((e = readdir (d))) {
        char *end;
        long v = strtol (e->d_name, &end, 10);
        if (*end || v <= 0 || v > INT_MAX)
            continue;
        if (n == room) {
            room = room ? room * 2 : 64;
            list = xrealloc (list, room * sizeof *list);
        }
        list[n++] = (pid_t) v;
    }
    closedir (d);
    if (n)
        qsort (list, n, sizeof *list, pt_number_order);
    *count = n;
    return list;
}

static void
pt_threads (struct pt_node *p)
{
    char dir[64], name[96], *comm;
    size_t n;
    pid_t *list;

    snprintf (dir, sizeof dir, "/proc/%d/task", (int) p->pid);
    list = pt_numbers (dir, &n);
    for (size_t i = 0; i < n; i++) {
        long ppid, pgid;
        unsigned long long start;
        if (list[i] == p->pid)
            continue;
        snprintf (dir, sizeof dir, "/proc/%d/task/%d", (int) p->pid, (int) list[i]);
        if (!pt_stat (dir, &comm, &ppid, &pgid, &start))
            continue;
        snprintf (name, sizeof name, "{%.90s}", pt.thread_names ? comm : p->comm);
        struct pt_node *t = pt_new (list[i], name);
        t->thread = 1;
        t->ppid = p->pid;
        t->pgid = (pid_t) pgid;
        t->uid = p->uid;
        t->age = p->age;
        memcpy (t->ns, p->ns, sizeof t->ns);
        if (pt.labels)
            t->label = pt_label (dir);
        free (comm);
    }
    free (list);
}

static double
pt_uptime (void)
{
    char *text = pt_file ("/proc/uptime", 256, NULL);
    double up = text ? strtod (text, NULL) : 0;
    free (text);
    return up;
}

static void
pt_read (int argc, char **argv)
{
    size_t n;
    pid_t *list = pt_numbers ("/proc", &n);
    double up = pt.age_color ? pt_uptime () : 0;
    long ticks = sysconf (_SC_CLK_TCK);
    pid_t self = getpid ();

    if (!n) {
        fputs ("/proc is empty (not mounted ?)\n", stderr);
        fflush (stdout);
        _exit (1);
    }
    for (size_t i = 0; i < n; i++) {
        char dir[64], path[96], *comm;
        long ppid, pgid;
        unsigned long long start;
        struct stat st;

        snprintf (dir, sizeof dir, "/proc/%d", (int) list[i]);
        if (stat (dir, &st) < 0 || !pt_stat (dir, &comm, &ppid, &pgid, &start))
            continue;
        struct pt_node *p = pt_new (list[i], list[i] == self ? "pstree" : comm);
        free (comm);
        p->ppid = (pid_t) ppid;
        p->pgid = (pid_t) pgid;
        p->uid = st.st_uid;
        p->age = up - (double) start / (double) (ticks > 0 ? ticks : 100);
        if (pt.ns_changes || pt.by_ns)
            for (int k = 0; k < PT_NS; k++) {
                snprintf (path, sizeof path, "%s/ns/%s", dir, pt_ns_names[k]);
                if (stat (path, &st) == 0)
                    p->ns[k] = st.st_ino;
            }
        if (pt.labels)
            p->label = pt_label (dir);
        if (pt.args) {
            size_t limit = pt.width ? (size_t) pt.width : 8192;
            if (list[i] == self) {
                /* This may be a process of the shell: show the command. */
                size_t len = 0;
                for (int k = 0; k < argc; k++)
                    len += strlen (argv[k]) + 1;
                p->args = xmalloc (len + 1);
                len = 0;
                for (int k = 0; k < argc; k++) {
                    strcpy (p->args + len, argv[k]);
                    len += strlen (argv[k]) + 1;
                }
                p->args_len = len < limit ? len : limit;
            } else {
                snprintf (path, sizeof path, "%s/cmdline", dir);
                p->args = pt_file (path, limit, &p->args_len);
            }
            p->no_args = !p->args || !p->args_len;
        }
        if (pt.threads)
            pt_threads (p);
    }
    free (list);
}

/* ---- the tree ---- */

static void
pt_adopt (struct pt_node *parent, struct pt_node *child)
{
    if (parent->nkids == parent->room) {
        parent->room = parent->room ? parent->room * 2 : 4;
        parent->kids = xrealloc (parent->kids, parent->room * sizeof *parent->kids);
    }
    parent->kids[parent->nkids++] = child;
    child->parent = parent;
}

static int
pt_order (const void *a, const void *b)
{
    const struct pt_node *x = *(struct pt_node *const *) a, *y = *(struct pt_node *const *) b;
    int c = pt.by_pid ? 0 : strcmp (x->comm, y->comm);
    if (!c && !pt.by_pid)
        c = x->uid < y->uid ? -1 : x->uid > y->uid;
    return c ? c : x->pid < y->pid ? -1 : x->pid > y->pid;
}

static int
pt_pid_order (const void *a, const void *b)
{
    const struct pt_node *x = *(struct pt_node *const *) a, *y = *(struct pt_node *const *) b;
    return x->pid < y->pid ? -1 : x->pid > y->pid;
}

static struct pt_node *
pt_search (struct pt_node **sorted, size_t n, pid_t pid)
{
    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (sorted[mid]->pid < pid)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo < n && sorted[lo]->pid == pid ? sorted[lo] : NULL;
}

static void
pt_link (void)
{
    struct pt_node **sorted = xmalloc ((pt_count + 1) * sizeof *sorted), *zero = NULL;
    size_t n = 0;

    for (size_t i = 0; i < pt_count; i++)
        if (!pt_all[i]->thread)
            sorted[n++] = pt_all[i];
    qsort (sorted, n, sizeof *sorted, pt_pid_order);
    size_t all = pt_count;
    for (size_t i = 0; i < all; i++) {
        struct pt_node *p = pt_all[i], *up = p->ppid ? pt_search (sorted, n, p->ppid) : NULL;
        if (!up || up == p) {
            if (!zero)
                zero = pt_new (0, "?");
            up = zero;
        }
        /* A number used again meanwhile must not close a circle. */
        for (struct pt_node *q = up; q; q = q->parent)
            if (q == p) {
                up = zero ? zero : (zero = pt_new (0, "?"));
                break;
            }
        pt_adopt (up, p);
    }
    for (size_t i = 0; i < pt_count; i++)
        if (pt_all[i]->nkids > 1)
            qsort (pt_all[i]->kids, pt_all[i]->nkids, sizeof *pt_all[i]->kids, pt_order);
    free (sorted);
}

/* Whether two subtrees look the same. */
static int
pt_same (const struct pt_node *a, const struct pt_node *b)
{
    if (strcmp (a->comm, b->comm) || a->nkids != b->nkids 
        || (pt.uids && a->uid != b->uid) || (pt.pgids && a->pgid != b->pgid)
        || (pt.labels && strcmp (a->label ? a->label : "", b->label ? b->label : "")))
        return 0;
    if (pt.ns_changes && memcmp (a->ns, b->ns, sizeof a->ns))
        return 0;
    for (size_t i = 0; i < a->nkids; i++)
        if (!pt_same (a->kids[i], b->kids[i]))
            return 0;
    return 1;
}

/* What the levels above leave to print at the start of a line. */
struct pt_level { int width, more; };
static struct pt_level *pt_levels;
static int pt_levels_room;

static const char *
pt_separator (int *shown)
{
    return (*shown)++ || pt.args ? "," : "(";
}

static void
pt_arguments (const struct pt_node *p)
{
    const char *s = p->args + strnlen (p->args, p->args_len), *end = p->args + p->args_len;

    /* S is at the zero byte after a word. A word that was cut off at the
       limit has none, and is not set apart. */
    while (s < end && ++s < end) {
        size_t n = strnlen (s, (size_t) (end - s));
        int whole = s + n < end;
        if (whole && n)
            pt_text (" ");
        /* A word that is not the last leaves room for the dots. */
        if (pt.width && n && (size_t) pt_at + pt_quoted_length (s, n) + (whole ? 5 : 1)
            > (size_t) pt.width) {
            pt_text ("...");
            break;
        }
        pt_quoted (s, n);
        s += n;
    }
}

static void
pt_show (struct pt_node *p, int level, int repeat, int first, int last, uid_t outer, int closing)
{
    char text[64];
    int shown = 0, from, apart = pt.args || pt.labels;

    p->printed = 1;
    if (level >= pt_levels_room) {
        pt_levels_room = pt_levels_room ? pt_levels_room * 2 : 64;
        pt_levels = xrealloc (pt_levels, (size_t) pt_levels_room * sizeof *pt_levels);
    }
    if (!first)
        for (int i = 0; i < level; i++) {
            for (int k = 0; k <= pt_levels[i].width; k++)
                pt_cell (" ");
            if (i == level - 1)
                pt_line (last ? PT_LAST : PT_BRANCH);
            else {
                if (pt_levels[i + 1].more)
                    pt_line (PT_DOWN);
                else
                    pt_cell (" ");
                pt_cell (" ");
            }
        }
    pt_levels[level].more = !last;
    from = pt_at;
    if (repeat > 1) {
        snprintf (text, sizeof text, "%d*[", repeat);
        pt_text (text);
        closing++;
    }
    if (p->marked)
        fputs ("\033[1m", stdout);
    else if (pt.age_color)
        fputs (p->age < 60 ? "\033[32m" : p->age < 3600 ? "\033[33m" : "\033[31m", stdout);
    int swapped = pt.args && !p->thread && p->no_args;
    if (swapped)
        pt_text ("(");
    pt_quoted (p->comm, strlen (p->comm));
    if (pt.pids) {
        pt_text (pt_separator (&shown));
        if (p->pid) {
            snprintf (text, sizeof text, "%d", (int) p->pid);
            pt_text (text);
        }
    }
    if (pt.pgids) {
        pt_text (pt_separator (&shown));
        if (p->pgid) {
            snprintf (text, sizeof text, "%d", (int) p->pgid);
            pt_text (text);
        }
    }
    if (pt.uids && p->uid != outer) {
        struct passwd *pw = getpwuid (p->uid);
        pt_text (pt_separator (&shown));
        snprintf (text, sizeof text, "%u", (unsigned) p->uid);
        pt_text (pw ? pw->pw_name : text);
    }
    if (pt.ns_changes && p->parent)
        for (int k = 0; k < PT_NS; k++)
            if (p->ns[k] && p->parent->ns[k] && p->ns[k] != p->parent->ns[k]) {
                pt_text (pt_separator (&shown));
                pt_text (pt_ns_names[k]);
            }
    if (pt.labels) {
        pt_text (pt_separator (&shown));
        pt_text ("`");
        if (p->label)
            pt_quoted (p->label, strlen (p->label));
        pt_text ("'");
    }
    if (shown && !pt.args)
        pt_text (")");
    if (swapped)
        pt_text (")");
    if (p->marked)
        fputs ("\033[0m", stdout);
    if (pt.args && !p->thread && !p->no_args)
        pt_arguments (p);
    if (!p->marked && pt.age_color)
        fputs ("\033[0m", stdout);

    if (apart)
        pt_levels[level].width = (strlen (p->comm) > 1 ? 1 : 0) - (pt.args ? 0 : 1);
    else
        pt_levels[level].width = pt_at - from;

    if (apart || !p->nkids) {
        while (closing > 0) {
            pt_text ("]");
            closing--;
        }
        pt_newline ();
    }
    if (!p->nkids)
        return;

    /* Children that look the same are counted at the first of them. */
    char *skip = xmalloc (p->nkids);
    int *times = xmalloc (p->nkids * sizeof *times);
    size_t groups = 0, done = 0;
    memset (skip, 0, p->nkids);
    for (size_t i = 0; i < p->nkids; i++) {
        if (skip[i])
            continue;
        times[i] = 1;
        groups++;
        if (pt.distinct || ((pt.args || pt.labels) && !p->kids[i]->thread))
            continue;
        for (size_t k = i + 1; k < p->nkids; k++)
            if (!skip[k] && pt_same (p->kids[i], p->kids[k])) {
                skip[k] = 1;
                times[i]++;
            }
    }
    if (!apart) {
        pt_line (groups > 1 ? PT_FIRST : PT_ONLY);
        int start = 2 * level;
        for (int i = 0; i <= level; i++)
            start += pt_levels[i].width + 1;
        if (pt.width && start >= pt.width) { /* no room for the children */
            pt_newline ();
            free (skip);
            free (times);
            return;
        }
    }
    for (size_t i = 0; i < p->nkids; i++) {
        if (skip[i])
            continue;
        int is_last = ++done == groups;
        pt_show (p->kids[i], level + 1, times[i], !apart && done == 1, is_last, p->uid,
                 closing);
    }
    free (skip);
    free (times);
}

static void
pt_user_trees (struct pt_node *p, uid_t uid)
{
    if (p->uid == uid && p->pid && !p->thread) {
        pt_show (p, 0, 1, 1, 1, uid, 0);
        return;
    }
    for (size_t i = 0; i < p->nkids; i++)
        pt_user_trees (p->kids[i], uid);
}

/* ---- trees by namespace ---- */

struct pt_group { ino_t id; struct pt_node **roots; size_t n; };
static struct pt_group *pt_groups;
static size_t pt_ngroups;

static void
pt_collect (struct pt_node *p, int kind, int top)
{
    if (top || p->ns[kind] != p->parent->ns[kind]) {
        size_t g = 0;
        while (g < pt_ngroups && pt_groups[g].id != p->ns[kind])
            g++;
        if (g == pt_ngroups) {
            pt_groups = xrealloc (pt_groups, ++pt_ngroups * sizeof *pt_groups);
            pt_groups[g] = (struct pt_group) { .id = p->ns[kind] };
        }
        pt_groups[g].roots = xrealloc (pt_groups[g].roots, (pt_groups[g].n + 1) * sizeof (struct pt_node *));
        pt_groups[g].roots[pt_groups[g].n++] = p;
    }
    for (size_t i = 0; i < p->nkids; i++)
        pt_collect (p->kids[i], kind, 0);
}

static void
pt_cut (struct pt_node *p, int kind)
{
    size_t n = 0;
    for (size_t i = 0; i < p->nkids; i++) {
        struct pt_node *q = p->kids[i];
        pt_cut (q, kind);
        if (q->ns[kind] == p->ns[kind])
            p->kids[n++] = q;
    }
    p->nkids = n;
}

/* ---- options ---- */

static void
pt_usage (void)
{
    fflush (stdout);
    fputs ("Usage: pstree [-acglpsStTuZ] [ -h | -H PID ] [ -n | -N type ]\n"
           "              [ -A | -G | -U ] [ PID | USER ]\n"
           "   or: pstree -V\n\n"
           "Show the running processes as a tree.\n\n"
           "  -a, --arguments         with the arguments of each command\n"
           "  -A, --ascii             draw lines with ASCII characters\n"
           "  -c, --compact-not       show identical subtrees one by one\n"
           "  -C, --color=TYPE        color names by an attribute: age\n"
           "  -g, --show-pgids        with process group numbers\n"
           "  -G, --vt100             draw lines with the VT100 character set\n"
           "  -h, --highlight-all     highlight this process and those above it\n"
           "  -H PID, --highlight-pid=PID\n"
           "                          the same for process PID\n"
           "  -l, --long              do not cut long lines\n"
           "  -n, --numeric-sort      order by process number, not by name\n"
           "  -N TYPE, --ns-sort=TYPE\n"
           "                          a tree for each namespace of a type: cgroup,\n"
           "                          ipc, mnt, net, pid, time, user or uts\n"
           "  -p, --show-pids         with process numbers; identical subtrees are\n"
           "                          then shown one by one\n"
           "  -s, --show-parents      with the parents of the chosen process\n"
           "  -S, --ns-changes        name the namespaces that differ from the parent's\n"
           "  -t, --thread-names      with the names of threads\n"
           "  -T, --hide-threads      without threads\n"
           "  -u, --uid-changes       name the user where it differs from the parent's\n"
           "  -U, --unicode           draw lines with UTF-8 characters\n"
           "  -V, --version           show the version\n"
           "  -Z, --security-context  with security contexts\n\n"
           "The tree begins at process PID (1 when there is none), or there is one\n"
           "for each topmost process of USER.\n\n", stderr);
}

static int
pt_columns (void)
{
    const char *text = getenv ("COLUMNS");
    struct winsize size;
    if (text && *text) {
        char *end;
        long v = strtol (text, &end, 10);
        if (!*end && v > 0 && v <= 0xffff)
            return (int) v;
    }
    if ((ioctl (1, TIOCGWINSZ, &size) >= 0 || ioctl (2, TIOCGWINSZ, &size) >= 0
         || ioctl (0, TIOCGWINSZ, &size) >= 0) && size.ws_col)
        return size.ws_col;
    return 132;
}

/* Whether the terminal can show bold text: 1, 0, or -1 when it is unknown. */
static int
pt_bold (const char *term)
{
    char *text = NULL;
    int kind = bt_compiled_lookup ? bt_compiled_lookup (term, "bold", NULL, NULL, &text, NULL) : -1;
    int has = text && *text;
    free (text);
    return kind < 0 ? -1 : has;
}

static void
pt_exit (int status)
{
    fflush (stdout);
    fflush (stderr);
    _exit (status);
}

static void
pt_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "arguments", BOS_NO_ARG, 'a' }, { "ascii", BOS_NO_ARG, 'A' },
        { "compact-not", BOS_NO_ARG, 'c' }, { "color", BOS_REQ_ARG, 'C' },
        { "vt100", BOS_NO_ARG, 'G' }, { "highlight-all", BOS_NO_ARG, 'h' },
        { "highlight-pid", BOS_REQ_ARG, 'H' }, { "long", BOS_NO_ARG, 'l' },
        { "numeric-sort", BOS_NO_ARG, 'n' }, { "ns-sort", BOS_REQ_ARG, 'N' },
        { "show-pids", BOS_NO_ARG, 'p' }, { "show-pgids", BOS_NO_ARG, 'g' },
        { "show-parents", BOS_NO_ARG, 's' }, { "ns-changes", BOS_NO_ARG, 'S' },
        { "thread-names", BOS_NO_ARG, 't' }, { "hide-threads", BOS_NO_ARG, 'T' },
        { "uid-changes", BOS_NO_ARG, 'u' }, { "unicode", BOS_NO_ARG, 'U' },
        { "version", BOS_NO_ARG, 'V' }, { "security-context", BOS_NO_ARG, 'Z' },
        { NULL, 0, 0 }
    };
    bos_getopt g;
    int c, lines = 0, wide = 0, kind = -1;
    long mark = 0, pid = 1;
    const char *user = NULL, *term = getenv ("TERM");
    char *end;
    struct passwd *pw = NULL;

    prctl (PR_SET_NAME, "pstree");
    memset (&pt, 0, sizeof pt);
    pt.threads = 1;
    if (isatty (1) && !strcmp (nl_langinfo (CODESET), "UTF-8"))
        lines = 'U';
    WORD_LIST *words = strvec_to_word_list (argv + 1, 1, 0);
    bos_getopt_init (&g, "pstree", "aAcC:GhH:nN:pglsStTuUVZ", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'a': pt.args = 1; break;
        case 'A': case 'G': case 'U': lines = c; break;
        case 'c': pt.distinct = 1; break;
        case 'C':
            if (strcasecmp (g.optarg, "age")) {
                pt_usage ();
                pt_exit (1);
            }
            pt.age_color = 1;
            break;
        case 'g': pt.pgids = 1; break;
        case 'h': case 'H':
            if (mark) {
                pt_usage ();
                pt_exit (1);
            }
            if (c == 'H') {
                mark = strtol (g.optarg, &end, 10);
                if (*end || mark <= 0) {
                    pt_usage ();
                    pt_exit (1);
                }
                if (!term) {
                    fputs ("TERM is not set\n", stderr);
                    pt_exit (1);
                }
            } else
                mark = getpid ();
            {
                int bold = term ? pt_bold (term) : -1;
                if (bold < 0 && c == 'H') {
                    fputs ("Can't get terminal capabilities\n", stderr);
                    pt_exit (1);
                }
                if (bold <= 0)
                    mark = -1;
            }
            break;
        case 'l': wide = 1; break;
        case 'n': pt.by_pid = 1; break;
        case 'N':
            for (kind = 0; kind < PT_NS && strcmp (pt_ns_names[kind], g.optarg); kind++)
                ;
            if (kind == PT_NS) {
                pt_usage ();
                pt_exit (1);
            }
            pt.by_ns = 1;
            break;
        case 'p': pt.pids = pt.distinct = 1; break;
        case 's': pt.parents = 1; break;
        case 'S': pt.ns_changes = 1; break;
        case 't': pt.thread_names = 1; break;
        case 'T': pt.threads = 0; break;
        case 'u': pt.uids = 1; break;
        case 'V':
            puts ("pstree (bash-os), compatible with psmisc 23.7");
            pt_exit (0);
            break;
        case 'Z': pt.labels = 1; break;
        default:
            pt_usage ();
            pt_exit (1);
        }
    pt_lines = lines == 'U' ? &pt_utf8 : lines == 'G' ? &pt_vt100 : &pt_ascii;
    if (g.noperands > 1) {
        pt_usage ();
        pt_exit (1);
    }
    if (g.noperands) {
        const char *word = g.operands[0];
        if (isdigit ((unsigned char) *word)) {
            pid = strtol (word, &end, 10);
            if (*end) {
                pt_usage ();
                pt_exit (1);
            }
        } else if (!(pw = getpwnam (word))) {
            fprintf (stderr, "No such user name: %s\n", word);
            pt_exit (1);
        } else
            user = word;
    }
    pt.width = wide ? 0 : pt_columns ();
    pt_read (argc, argv);
    pt_link ();
    if (mark > 0)
        for (struct pt_node *p = pt_find ((pid_t) mark); p; p = p->parent)
            p->marked = 1;

    if (pt.parents && !user && !pt_find ((pid_t) pid)) {
        fprintf (stderr, "Process %ld not found.\n", pid);
        pt_exit (1);
    }
    struct pt_node *zero = pt_find (0), *root = pt_find ((pid_t) pid);
    if (pt.by_ns) {
        for (size_t i = 0; zero && i < zero->nkids; i++)
            pt_collect (zero->kids[i], kind, 1);
        for (size_t i = 0; zero && i < zero->nkids; i++)
            pt_cut (zero->kids[i], kind);
        for (size_t i = 0; i < pt_ngroups; i++) {
            printf ("[%llu]\n", (unsigned long long) pt_groups[i].id);
            for (size_t k = 0; k < pt_groups[i].n; k++)
                pt_show (pt_groups[i].roots[k], 0, 1, 1, 1, pt_groups[i].roots[k]->uid, 0);
        }
    } else if (user) {
        if (zero)
            pt_user_trees (zero, pw->pw_uid);
        int any = 0;
        for (size_t i = 0; i < pt_count; i++)
            any |= pt_all[i]->printed;
        if (!any) {
            fputs ("No processes found.\n", stderr);
            pt_exit (1);
        }
    } else if (root) {
        if (pt.parents)
            for (; root->parent && root->parent->pid; root = root->parent) {
                root->parent->kids[0] = root;
                root->parent->nkids = 1;
            }
        pt_show (root, 0, 1, 1, 1, root->uid, 0);
    }
    pt_exit (0);
}

int
pstree_builtin (WORD_LIST *list)
{
    if (list && !list->next && !strcmp (list->word->word, "--help") && bos_gnu_help ("pstree"))
        return EXECUTION_SUCCESS;
    return bos_run_apart (list, pt_main);
}

char *pstree_doc[] = {
    "Show the running processes as a tree.",
    "",
    "The tree begins at process PID, by default 1, or there is one for each",
    "topmost process of USER. Identical branches are shown once with their",
    "number, as in 3*[sleep], and threads in braces.",
    "",
    "  -a, --arguments         with the arguments of each command",
    "  -A, --ascii             draw lines with ASCII characters",
    "  -c, --compact-not       show identical subtrees one by one",
    "  -C, --color=TYPE        color names by an attribute: age",
    "  -g, --show-pgids        with process group numbers",
    "  -G, --vt100             draw lines with the VT100 character set",
    "  -h, --highlight-all     highlight this process and those above it",
    "  -H, --highlight-pid=PID the same for process PID",
    "  -l, --long              do not cut long lines",
    "  -n, --numeric-sort      order by process number, not by name",
    "  -N, --ns-sort=TYPE      a tree for each namespace of a type: cgroup, ipc,",
    "                          mnt, net, pid, time, user or uts",
    "  -p, --show-pids         with process numbers",
    "  -s, --show-parents      with the parents of the chosen process",
    "  -S, --ns-changes        name the namespaces that differ from the parent's",
    "  -t, --thread-names      with the names of threads",
    "  -T, --hide-threads      without threads",
    "  -u, --uid-changes       name the user where it differs from the parent's",
    "  -U, --unicode           draw lines with UTF-8 characters",
    "  -V, --version           show the version",
    "  -Z, --security-context  with security contexts",
    (char *) NULL
};

struct builtin pstree_struct = {
    "pstree", pstree_builtin, BUILTIN_ENABLED, pstree_doc,
    "pstree [OPTION]... [PID | USER]", 0
};
