/* SPDX-License-Identifier: MIT */
/* pidstat: what each process does with the processors, the memory, the disks.
   Written for bash-os from pidstat(1), proc(5) and the observed behaviour of
   version 12.7.5. */
#include <config.h>
#include "loadables.h"
#include <fcntl.h>
#include <math.h>
#include <pwd.h>
#include <regex.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "system-stats.h"

extern char *this_command_name;

/* The values of a task that only grow. */
enum { PD_USER, PD_SYSTEM, PD_GUEST, PD_WAIT, PD_CHILD_USER, PD_CHILD_SYSTEM, PD_CHILD_GUEST,
       PD_MINOR, PD_MAJOR, PD_CHILD_MINOR, PD_CHILD_MAJOR, PD_DELAY, PD_READ, PD_WRITTEN,
       PD_CANCELLED, PD_SWITCH, PD_FORCED, PD_COUNTERS };

/* And those that go up and down. */
enum { PD_SIZE, PD_RESIDENT, PD_THREADS, PD_FILES, PD_STACK, PD_STACK_USED, PD_LEVELS };

struct pd_values {
    ss_count c[PD_COUNTERS];
    long long level[PD_LEVELS];
    int cpu, priority, policy;
};

struct pd_task {
    int pid, tid;                       /* tid is 0 for the process as a whole */
    unsigned uid;
    char name[64], *command;
    int samples, no_io;                 /* no_io: the kernel does not tell */
    struct pd_values now, before, first;
    double sum[PD_LEVELS];
};

/* What to show, in the order in which it is shown. */
enum { PD_USE, PD_FAULTS, PD_STACKS, PD_IO, PD_SWITCHES, PD_TABLES, PD_SCHEDULE, PD_REPORTS };

static struct {
    int report[PD_REPORTS], reports;
    int own, children, threads, one_line, with_arguments, of_all_cpus, seconds, users;
    int everything, chosen, self;
    int *pid, pids;
    int has_command, has_process;
    regex_t command, process;
    const char *user;
    double memory, ticks;
    pid_t program;
} pd;

static struct pd_task *pd_tasks;
static size_t pd_count, pd_space;

static volatile sig_atomic_t pd_ended;

static void
pd_child_ended (int sig)
{
    (void) sig;
    pd_ended = 1;
}

static ssize_t
pd_read_file (const char *folder, const char *name, char *text, size_t size)
{
    char path[200];
    snprintf (path, sizeof path, "%s/%s", folder, name);
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    ssize_t n, all = 0;
    if (fd < 0)
        return -1;
    while (all < (ssize_t) size - 1 && (n = read (fd, text + all, size - 1 - all)) > 0)
        all += n;
    close (fd);
    text[all] = 0;
    return all;
}

static ss_count
pd_line_value (const char *text, const char *name)
{
    const char *at = strstr (text, name);
    return at ? strtoull (at + strlen (name), NULL, 10) : 0;
}

/* The size of the stack, and how much of it is in use. */
static int
pd_read_stack (const char *folder, struct pd_values *v)
{
    char path[200], *line = NULL;
    size_t space = 0;
    int within = 0;
    snprintf (path, sizeof path, "%s/smaps", folder);
    FILE *f = fopen (path, "re");
    if (!f)
        return -1;
    while (getline (&line, &space, f) > 0) {
        if (strstr (line, "[stack"))
            within = 1;
        else if (within && !strncmp (line, "Size:", 5))
            v->level[PD_STACK] = atoll (line + 5);
        else if (within && !strncmp (line, "Referenced:", 11)) {
            v->level[PD_STACK_USED] = atoll (line + 11);
            break;
        }
    }
    int bad = ferror (f);
    free (line);
    fclose (f);
    return bad ? -1 : 0;
}

static long long
pd_open_files (const char *folder)
{
    char path[200];
    long long n = 0;
    snprintf (path, sizeof path, "%s/fd", folder);
    DIR *d = opendir (path);
    if (!d)
        return -1;
    for (struct dirent *e; (e = readdir (d));)
        n += *e->d_name != '.';
    closedir (d);
    return n;
}

/* Read the task whose folder in /proc is FOLDER. */
static int
pd_read_task (const char *folder, struct pd_task *t, struct pd_values *v)
{
    char text[4096], *open, *close;
    ss_count f[50] = { 0 };
    memset (v, 0, sizeof *v);
    if (pd_read_file (folder, "stat", text, sizeof text) <= 0
        || !(open = strchr (text, '(')) || !(close = strrchr (text, ')')) || close < open)
        return -1;
    *close = 0;
    snprintf (t->name, sizeof t->name, "%s", open + 1);
    /* The state is field 3 and a letter; numbers follow. */
    char *p = close + 1 + strspn (close + 1, " ");
    if (*p)
        p++;
    for (int i = 4; i < 50 && *p; i++) {
        char *end;
        f[i] = strtoull (p, &end, 10);
        if (end == p)
            break;
        p = end;
    }
    v->c[PD_MINOR] = f[10], v->c[PD_CHILD_MINOR] = f[11], v->c[PD_MAJOR] = f[12], v->c[PD_CHILD_MAJOR] = f[13];
    v->c[PD_USER] = f[14], v->c[PD_SYSTEM] = f[15], v->c[PD_CHILD_USER] = f[16], v->c[PD_CHILD_SYSTEM] = f[17];
    v->level[PD_THREADS] = (long long) f[20];
    v->level[PD_SIZE] = (long long) (f[23] / 1024);
    v->level[PD_RESIDENT] = (long long) (f[24] * (ss_count) (sysconf (_SC_PAGESIZE) / 1024));
    v->cpu = (int) f[39], v->priority = (int) f[40], v->policy = (int) f[41];
    v->c[PD_DELAY] = f[42], v->c[PD_GUEST] = f[43], v->c[PD_CHILD_GUEST] = f[44];
    if (pd_read_file (folder, "status", text, sizeof text) > 0) {
        t->uid = (unsigned) pd_line_value (text, "\nUid:");
        v->c[PD_SWITCH] = pd_line_value (text, "\nvoluntary_ctxt_switches:");
        v->c[PD_FORCED] = pd_line_value (text, "\nnonvoluntary_ctxt_switches:");
    }
    if (pd.report[PD_USE] && pd_read_file (folder, "schedstat", text, sizeof text) > 0) {
        strtoull (text, &p, 10);
        v->c[PD_WAIT] = strtoull (p, NULL, 10);
    }
    if (pd.report[PD_IO]) {
        t->no_io = pd_read_file (folder, "io", text, sizeof text) <= 0;
        if (!t->no_io) {
            v->c[PD_READ] = pd_line_value (text, "\nread_bytes:");
            v->c[PD_WRITTEN] = pd_line_value (text, "\nwrite_bytes:");
            v->c[PD_CANCELLED] = pd_line_value (text, "\ncancelled_write_bytes:");
        }
    }
    if (pd.report[PD_TABLES])
        v->level[PD_FILES] = pd_open_files (folder);
    if (pd.report[PD_STACKS] && pd_read_stack (folder, v) < 0)
        return -1;
    return 0;
}

static int
pd_order (const void *a, const void *b)
{
    int x = *(const int *) a, y = *(const int *) b;
    return (x > y) - (x < y);
}

/* The numbers that are names in FOLDER, sorted. */
static int
pd_numbers (const char *folder, int **list)
{
    int n = 0, space = 0;
    *list = NULL;
    DIR *d = opendir (folder);
    if (!d)
        return 0;
    for (struct dirent *e; (e = readdir (d));) {
        if (!isdigit ((unsigned char) *e->d_name))
            continue;
        if (n == space)
            *list = xrealloc (*list, (space = space ? space * 2 : 64) * sizeof **list);
        (*list)[n++] = atoi (e->d_name);
    }
    closedir (d);
    if (n)
        qsort (*list, n, sizeof **list, pd_order);
    return n;
}

/* Add the task to LIST, with what is known of it from the last sample. OLD
   goes through that sample, which is in the same order. */
static void
pd_take (struct pd_task **list, size_t *count, size_t *space, size_t *old, int pid, int tid)
{
    char folder[100];
    struct pd_task t;
    struct pd_values v;
    if (tid)
        snprintf (folder, sizeof folder, "/proc/%d/task/%d", pid, tid);
    else
        snprintf (folder, sizeof folder, "/proc/%d", pid);
    while (*old < pd_count && (pd_tasks[*old].pid < pid || (pd_tasks[*old].pid == pid && pd_tasks[*old].tid < tid)))
        free (pd_tasks[(*old)++].command);
    if (*old < pd_count && pd_tasks[*old].pid == pid && pd_tasks[*old].tid == tid)
        t = pd_tasks[(*old)++];
    else
        memset (&t, 0, sizeof t);
    t.pid = pid, t.tid = tid;
    if (pd_read_task (folder, &t, &v) < 0) {
        free (t.command);
        return;
    }
    /* A new process can have the number of an old one. */
    if (v.c[PD_USER] < t.now.c[PD_USER] && v.c[PD_SYSTEM] < t.now.c[PD_SYSTEM]) {
        memset (&t.now, 0, sizeof t.now);
        memset (&t.first, 0, sizeof t.first);
        memset (t.sum, 0, sizeof t.sum);
        t.samples = 0;
    }
    t.before = t.now;
    t.now = v;
    if (pd.with_arguments && !tid && !t.command) {
        char text[4096];
        ssize_t n = pd_read_file (folder, "cmdline", text, sizeof text);
        while (n > 0 && !text[n - 1])
            n--;
        for (ssize_t i = 0; i < n; i++)
            if (!text[i] || text[i] == '\n')
                text[i] = ' ';
        if (n > 0) {
            text[n] = 0;
            t.command = savestring (text);
        }
    }
    if (*count == *space)
        *list = xrealloc (*list, (*space = *space ? *space * 2 : 256) * sizeof **list);
    (*list)[(*count)++] = t;
}

static void
pd_sample (int first)
{
    struct pd_task *list = NULL;
    size_t count = 0, space = 0, old = 0;
    int *pids = pd.pid, n = pd.pids;
    if (!pd.chosen)
        n = pd_numbers ("/proc", &pids);
    for (int i = 0; i < n; i++) {
        size_t had = count;
        pd_take (&list, &count, &space, &old, pids[i], 0);
        if (!pd.threads || count == had)
            continue;
        char folder[64];
        int *tids, m;
        snprintf (folder, sizeof folder, "/proc/%d/task", pids[i]);
        m = pd_numbers (folder, &tids);
        for (int k = 0; k < m; k++)
            pd_take (&list, &count, &space, &old, pids[i], tids[k]);
        free (tids);
    }
    while (old < pd_count)
        free (pd_tasks[old++].command);
    if (!pd.chosen)
        free (pids);
    free (pd_tasks);
    pd_tasks = list, pd_count = count, pd_space = space;
    for (size_t i = 0; i < count; i++) {
        struct pd_task *t = list + i;
        if (first) {
            t->first = t->now;
            continue;
        }
        t->samples++;
        for (int k = 0; k < PD_LEVELS; k++)
            t->sum[k] += (double) t->now.level[k];
    }
}

static int
pd_changed (const struct pd_values *a, const struct pd_values *b, int first, int last)
{
    for (int i = first; i <= last; i++)
        if (a->c[i] != b->c[i])
            return 1;
    return 0;
}

/* Did the task do something that REPORT is about? */
static int
pd_active (const struct pd_task *t, const struct pd_values *was, int report, int children)
{
    const struct pd_values *now = &t->now;
    switch (report) {
    case PD_USE:
        return pd_changed (now, was, PD_USER, PD_SYSTEM)
               || (children && pd_changed (now, was, PD_CHILD_USER, PD_CHILD_SYSTEM));
    case PD_FAULTS:
        return pd_changed (now, was, PD_MINOR, PD_MAJOR)
               || (children && pd_changed (now, was, PD_CHILD_MINOR, PD_CHILD_MAJOR));
    case PD_STACKS:
        return now->level[PD_STACK] != was->level[PD_STACK] || now->level[PD_STACK_USED] != was->level[PD_STACK_USED];
    case PD_IO:
        return pd_changed (now, was, PD_DELAY, PD_CANCELLED);
    case PD_SWITCHES:
        return pd_changed (now, was, PD_SWITCH, PD_FORCED);
    case PD_TABLES:
        return !t->tid && (now->level[PD_THREADS] != was->level[PD_THREADS] || now->level[PD_FILES] != was->level[PD_FILES]);
    default:
        return now->priority != was->priority || now->policy != was->policy;
    }
}

static const char *
pd_user_name (unsigned uid)
{
    static unsigned last = ~0u;
    static char name[64];
    static int known;
    if (uid != last || !known) {
        struct passwd *p = getpwuid (uid);
        last = uid;
        known = 1;
        snprintf (name, sizeof name, "%s", p ? p->pw_name : "");
    }
    return *name ? name : NULL;
}

/* 0: leave the task out; 1: show it; 2: a thread whose process is left out. */
static int
pd_wanted (const struct pd_task *t, const struct pd_task *process)
{
    const char *user;
    if (pd.user && (user = pd_user_name (t->uid)) && strcmp (user, pd.user))
        return 0;
    if (pd.has_process && regexec (&pd.process, process->name, 0, NULL, 0))
        return 0;
    if (!pd.has_command)
        return 1;
    if (regexec (&pd.command, t->name, 0, NULL, 0))
        return 0;
    return t->tid && regexec (&pd.command, process->name, 0, NULL, 0) ? 2 : 1;
}

struct pd_span {
    double seconds;                     /* how long it was */
    double cpu;                         /* ticks of all processors in that time */
    int average, since_start;
};

static double
pd_rate (const struct pd_task *t, const struct pd_values *was, int what, const struct pd_span *span)
{
    return (double) ss_minus (t->now.c[what], was->c[what]) / span->seconds;
}

static double
pd_level (const struct pd_task *t, int what, const struct pd_span *span)
{
    return span->average && t->samples ? t->sum[what] / t->samples : (double) t->now.level[what];
}

static void
pd_kilobytes (int width, double value)
{
    if (ss.human)
        ss_amount (width, value, "kMGTP");
    else
        ss_whole (width, (long long) (value + 0.5));
}

static const char *
pd_policy (int policy)
{
    static const char *const names[] = { "NORMAL", "FIFO", "RR", "BATCH", "ISO", "IDLE", "DEADLN" };
    return policy >= 0 && policy < 7 ? names[policy] : "?";
}

static void
pd_print_values (const struct pd_task *t, const struct pd_values *was, const struct pd_span *span, int report)
{
    double per_cent = 100 / pd.ticks, value;
    char text[32];
    switch (report) {
    case PD_USE: {
        double user = pd_rate (t, was, PD_USER, span), guest = pd_rate (t, was, PD_GUEST, span);
        double system = pd_rate (t, was, PD_SYSTEM, span);
        ss_percent (8, (user > guest ? user - guest : 0) * per_cent, SS_HIGH);
        ss_percent (8, system * per_cent, SS_HIGH);
        ss_percent (8, guest * per_cent, SS_HIGH);
        ss_percent (8, pd_rate (t, was, PD_WAIT, span) / 1e7, SS_HIGH);
        value = (user + system) * per_cent;
        if (pd.of_all_cpus)
            value = span->cpu > 0 ? 100 * (user + system) * span->seconds / span->cpu : 0;
        ss_percent (8, value, SS_HIGH);
        if (span->average)
            ss_item ("     -");
        else
            ss_item (" %5d", t->now.cpu);
        break;
    }
    case PD_FAULTS:
        ss_number (10, pd_rate (t, was, PD_MINOR, span));
        ss_number (10, pd_rate (t, was, PD_MAJOR, span));
        pd_kilobytes (8, pd_level (t, PD_SIZE, span));
        pd_kilobytes (8, pd_level (t, PD_RESIDENT, span));
        ss_percent (7, pd.memory > 0 ? 100 * pd_level (t, PD_RESIDENT, span) / pd.memory : 0, SS_HIGH);
        break;
    case PD_STACKS:
        pd_kilobytes (8, pd_level (t, PD_STACK, span));
        pd_kilobytes (8, pd_level (t, PD_STACK_USED, span));
        break;
    case PD_IO:
        for (int i = PD_READ; i <= PD_CANCELLED; i++)
            if (t->no_io)
                ss_number (10, -1);
            else if (ss.human)
                ss_amount (10, pd_rate (t, was, i, span), "BkMGTP");
            else
                ss_number (10, pd_rate (t, was, i, span) / 1024);
        value = (double) ss_minus (t->now.c[PD_DELAY], was->c[PD_DELAY]);
        if (span->average && t->samples)
            value = value / t->samples + 0.5;
        ss_whole (8, (long long) value);
        break;
    case PD_SWITCHES:
        ss_number (10, pd_rate (t, was, PD_SWITCH, span));
        ss_number (10, pd_rate (t, was, PD_FORCED, span));
        break;
    case PD_TABLES:
        ss_whole (8, (long long) (pd_level (t, PD_THREADS, span) + 0.5));
        value = pd_level (t, PD_FILES, span);
        ss_whole (8, (long long) (value < 0 ? value : value + 0.5));
        break;
    default:
        ss_whole (5, t->now.priority);
        snprintf (text, sizeof text, " %6s", pd_policy (t->now.policy));
        ss_paint (ss.item, text, "");
    }
}

/* The same with the children that have ended, in milliseconds. */
static void
pd_print_children (const struct pd_task *t, const struct pd_values *was, const struct pd_span *span, int report)
{
    static const int use[] = { PD_USER, PD_CHILD_USER, PD_SYSTEM, PD_CHILD_SYSTEM, PD_GUEST, PD_CHILD_GUEST };
    static const int faults[] = { PD_MINOR, PD_CHILD_MINOR, PD_MAJOR, PD_CHILD_MAJOR };
    const int *of = report == PD_USE ? use : faults;
    double v[3] = { 0 }, factor = report == PD_USE ? 1000 / pd.ticks : 1;
    int n = report == PD_USE ? 3 : 2;
    for (int i = 0; i < 2 * n; i++)
        v[i / 2] += (double) ss_minus (t->now.c[of[i]], was->c[of[i]]) * factor;
    if (report == PD_USE)
        v[0] = v[0] > v[2] ? v[0] - v[2] : 0;
    for (int i = 0; i < n; i++)
        ss_whole (10, (long long) (span->average && t->samples ? nearbyint (v[i] / t->samples) : v[i]));
}

static void
pd_heading (const char *stamp, int children, int only)
{
    static const char *const own[PD_REPORTS] = {
        "    %usr %system  %guest   %wait    %CPU   CPU", "  minflt/s  majflt/s     VSZ     RSS   %MEM",
        " StkSize  StkRef", "   kB_rd/s   kB_wr/s kB_ccwr/s iodelay", "   cswch/s nvcswch/s",
        " threads   fd-nr", " prio policy"
    };
    static const char *const with[] = { "    usr-ms system-ms  guest-ms", " minflt-nr majflt-nr" };
    putchar ('\n');
    printf ("%-11s", pd.one_line ? "# Time" : stamp);
    printf (pd.users ? "     USER" : "   UID");
    printf (pd.threads ? "      TGID       TID" : "       PID");
    for (int i = 0; i < PD_REPORTS; i++)
        if (pd.report[i] && (only < 0 || only == i) && (!children || i <= PD_FAULTS))
            fputs (children ? with[i] : own[i], stdout);
    printf ("  Command\n");
}

static void
pd_row_start (const struct pd_task *t, const char *stamp, int wanted)
{
    const char *user = pd.users ? pd_user_name (t->uid) : NULL;
    printf ("%-11s", stamp);
    if (user)
        ss_item (" %8s", user);
    else
        ss_item (" %5u", t->uid);
    if (!pd.threads)
        ss_item (" %9d", t->pid);
    else if (!t->tid)
        ss_item (" %9d         -", t->pid);
    else if (wanted == 2)
        ss_item (" %9d %9d", t->pid, t->tid);
    else
        ss_item ("         - %9d", t->tid);
}

static void
pd_row_end (const struct pd_task *t, const struct pd_task *process, int wanted)
{
    if (ss.colour)
        printf ("\033[%sm", t->tid ? ss.zero : ss.number);
    if (wanted == 2)
        printf ("  (%s)__%s\n", process->name, t->name);
    else
        printf ("  %s%s\n", t->tid ? "|__" : "", !t->tid && t->command ? t->command : t->name);
    if (ss.colour)
        printf ("\033[0m");
}

/* One table: all that is asked for in one line each when ONLY is negative,
   else the report ONLY. The result is the number of lines. */
static long
pd_table (const char *head, const char *stamp, const struct pd_span *span, int only, int children, int heading)
{
    static const struct pd_values nothing;
    const struct pd_task *process = NULL;
    long rows = 0;
    if (heading)
        pd_heading (head, children, only);
    for (size_t i = 0; i < pd_count; i++) {
        const struct pd_task *t = pd_tasks + i;
        const struct pd_values *was = span->since_start ? &nothing : span->average ? &t->first : &t->before;
        int wanted, active = pd.everything;
        if (!t->tid)
            process = t;
        if (!process || !(wanted = pd_wanted (t, process)))
            continue;
        for (int r = 0; r < PD_REPORTS && !active; r++)
            if (pd.report[r] && (only < 0 || only == r) && (!children || r <= PD_FAULTS))
                active = pd_active (t, was, r, children);
        if (!active)
            continue;
        pd_row_start (t, stamp, wanted);
        for (int r = 0; r < PD_REPORTS; r++) {
            if (!pd.report[r] || (only >= 0 && only != r))
                continue;
            if (!children)
                pd_print_values (t, was, span, r);
            else if (r <= PD_FAULTS)
                pd_print_children (t, was, span, r);
        }
        pd_row_end (t, process, wanted);
        rows++;
    }
    return rows;
}

static long
pd_report (const char *head, const char *stamp, const struct pd_span *span, int heading)
{
    long rows = 0;
    if (pd.one_line) {
        if (pd.own)
            rows += pd_table (head, stamp, span, -1, 0, heading);
        if (pd.children && (pd.report[PD_USE] || pd.report[PD_FAULTS]))
            rows += pd_table (head, stamp, span, -1, 1, heading);
        return rows;
    }
    for (int r = 0; r < PD_REPORTS; r++) {
        if (!pd.report[r])
            continue;
        if (pd.own || r > PD_FAULTS)
            rows += pd_table (head, stamp, span, r, 0, heading);
        if (pd.children && r <= PD_FAULTS)
            rows += pd_table (head, stamp, span, r, 1, heading);
    }
    return rows;
}

static void
pd_stamp (char *text, size_t size)
{
    time_t now = time (NULL);
    if (pd.seconds)
        snprintf (text, size, "%lld", (long long) now);
    else
        snprintf (text, size, "%s", ss_clock (now));
}

/* Start the program of -e. */
static int
pd_start (char **argv)
{
    struct sigaction act;
    memset (&act, 0, sizeof act);
    act.sa_handler = pd_child_ended;
    sigaction (SIGCHLD, &act, NULL);
    sigset_t set;
    sigemptyset (&set);
    sigaddset (&set, SIGCHLD);
    sigprocmask (SIG_UNBLOCK, &set, NULL);
    fflush (stdout);
    pid_t pid = fork ();
    if (!pid) {
        signal (SIGCHLD, SIG_DFL);
        signal (SIGINT, SIG_DFL);
        execvp (argv[0], argv);
        fprintf (stderr, "exec: %s\n", strerror (errno));
        _exit (4);
    }
    if (pid < 0) {
        fprintf (stderr, "fork: %s\n", strerror (errno));
        return -1;
    }
    pd.program = pid;
    if (!pd.chosen && !pd.everything) {
        pd.pid = xrealloc (pd.pid, sizeof *pd.pid);
        pd.pid[0] = pid;
        pd.pids = 1;
        pd.chosen = pd.everything = 1;
    }
    if (ss.interval <= 0)
        ss.interval = 1;
    return 0;
}

/* Wait for the next report. The end of the program of -e ends it at once. */
static int
pd_wait (void)
{
    fflush (stdout);
    if (ferror (stdout))
        return 0;
    ss_next.tv_sec += ss.interval;
    while (!ss_stopped && !pd_ended
           && clock_nanosleep (CLOCK_MONOTONIC, TIMER_ABSTIME, &ss_next, NULL) == EINTR)
        ;
    return !ss_stopped && !pd_ended;
}

/* The exit status: that of the program of -e when it has ended. */
static int
pd_result (int wait_for_it)
{
    int state;
    if (!pd.program || !(wait_for_it || pd_ended))
        return 0;
    fflush (stdout);
    while (waitpid (pd.program, &state, 0) < 0)
        if (errno != EINTR)
            return 0;
    return WIFEXITED (state) ? WEXITSTATUS (state) : 128 + WTERMSIG (state);
}

static int
pd_reports (void)
{
    struct ss_cpu cpu[3];                       /* the first one, before, now */
    ss_count up[3];
    struct pd_span span = { 0 };
    int always = pd.reports > 1 || pd.pids != 1 || !pd.chosen;
    long done = 0, lines = 0, page = ss_page ();
    char head[64], stamp[64];
    ss_start_clock ();
    up[0] = ss_uptime ();
    if (ss_read_cpus (&cpu[0], NULL, 0, NULL) < 0)
        return 2;
    pd_sample (1);
    pd_stamp (head, sizeof head);
    /* Only the processes that are there now will be watched. */
    if (pd.chosen) {
        pd.pids = 0;
        for (size_t i = 0; i < pd_count; i++)
            if (!pd_tasks[i].tid)
                pd.pid[pd.pids++] = pd_tasks[i].pid;
    }
    if (ss.interval <= 0 || (pd.chosen && !pd.pids)) {
        span.seconds = up[0] ? (double) up[0] / 100 : 0.01;
        span.since_start = 1;
        for (int i = SS_USER; i <= SS_STEAL; i++)
            span.cpu += (double) cpu[0].v[i];
        pd_report (head, head, &span, 1);
        return pd_result (1);
    }
    up[2] = up[0], cpu[2] = cpu[0];
    int more = 1;
    while (more) {
        more = pd_wait ();
        if (!more && done)
            break;
        if (ss_stopped)
            break;
        up[1] = up[2], cpu[1] = cpu[2];
        up[2] = ss_uptime ();
        if (ss_read_cpus (&cpu[2], NULL, 0, NULL) < 0)
            return 2;
        pd_sample (0);
        pd_stamp (stamp, sizeof stamp);
        span.seconds = (double) ss_minus (up[2], up[1]) / 100;
        if (span.seconds <= 0)
            span.seconds = 0.01;
        span.cpu = (double) ss_cpu_time (&cpu[2], &cpu[1]);
        int heading = always || !done || lines >= page;
        if (heading)
            lines = 0;
        lines += pd_report (head, stamp, &span, heading);
        strcpy (head, stamp);
        if (++done == ss.count)
            break;
    }
    if (done && (ss_stopped || (pd_ended && done > 1 && !more)))
        putchar ('\n');
    if (done && !pd.one_line) {
        span.average = 1;
        span.seconds = (double) ss_minus (up[2], up[0]) / 100;
        if (span.seconds <= 0)
            span.seconds = 0.01;
        span.cpu = (double) ss_cpu_time (&cpu[2], &cpu[0]);
        pd_report ("Average:", "Average:", &span, always);
    }
    return pd_result (0);
}

static int
pd_usage (void)
{
    fputs ("Usage: pidstat [ options ] [ <interval> [ <count> ] ] [ -e <program> <args> ]\n"
           "Options: -d -H -h -I -l -R -r -s -t -u -V -v -w --dec={0|1|2} --human -C <command>\n"
           "  -G <process_name> -p {<pid>[,...]|SELF|ALL} -T {TASK|CHILD|ALL} -U [<username>]\n", stderr);
    return EXECUTION_FAILURE;
}

static int
pd_choose (const char *text)
{
    char *copy = savestring (text), *rest = copy;
    int result = 0;
    pd.everything = 1;
    for (char *one; !result && (one = strsep (&rest, ","));) {
        int pid;
        if (!strcmp (one, "ALL")) {
            pd.chosen = -1;             /* no matter what else is there */
            continue;
        }
        if (!strcmp (one, "SELF"))
            pid = (int) getpid ();
        else if (*one && strspn (one, "0123456789") == strlen (one) && strlen (one) < 10)
            pid = atoi (one);
        else {
            result = *one ? -1 : 0;
            continue;
        }
        int known = 0;
        for (int i = 0; i < pd.pids; i++)
            known |= pd.pid[i] == pid;
        if (!known) {
            pd.pid = xrealloc (pd.pid, (pd.pids + 1) * sizeof *pd.pid);
            pd.pid[pd.pids++] = pid;
        }
    }
    if (!pd.chosen)
        pd.chosen = 1;
    free (copy);
    return result;
}

static int
pd_flags (const char *word)
{
    for (const char *p = word + 1; *p; p++)
        switch (*p) {
        case 'd': pd.report[PD_IO] = 1; break;
        case 'H': pd.seconds = 1; break;
        case 'h': pd.one_line = 1; break;
        case 'I': pd.of_all_cpus = 1; break;
        case 'l': pd.with_arguments = 1; break;
        case 'R': pd.report[PD_SCHEDULE] = 1; break;
        case 'r': pd.report[PD_FAULTS] = 1; break;
        case 's': pd.report[PD_STACKS] = 1; break;
        case 't': pd.threads = 1; break;
        case 'U': pd.users = 1; break;
        case 'u': pd.report[PD_USE] = 1; break;
        case 'v': pd.report[PD_TABLES] = 1; break;
        case 'w': pd.report[PD_SWITCHES] = 1; break;
        case 'V': return 1;
        default: return -1;
        }
    return 0;
}

/* A pattern that cannot be read matches nothing. */
static void
pd_pattern (regex_t *to, int *has, const char *text)
{
    if (*has)
        regfree (to);
    if (regcomp (to, text, REG_EXTENDED | REG_NOSUB))
        regcomp (to, "a^", REG_EXTENDED | REG_NOSUB);
    *has = 1;
}

static int
pd_main (int argc, char **argv)
{
    int result;
    char **program = NULL;
    for (int i = 1; i < argc; i++) {
        const char *word = argv[i], *next = argv[i + 1];
        if (!strcmp (word, "--help")) {
            if (!bos_gnu_help (this_command_name))
                builtin_help ();
            return EXECUTION_SUCCESS;
        } else if (!strcmp (word, "-p")) {
            if (!next || pd_choose (next) < 0)
                return pd_usage ();
            i++;
        } else if (!strcmp (word, "-C") || !strcmp (word, "-G")) {
            if (!next || !*next)
                return pd_usage ();
            if (word[1] == 'C')
                pd_pattern (&pd.command, &pd.has_command, next);
            else
                pd_pattern (&pd.process, &pd.has_process, next);
            i++;
        } else if (!strcmp (word, "-T")) {
            if (!next || (strcmp (next, "TASK") && strcmp (next, "CHILD") && strcmp (next, "ALL")))
                return pd_usage ();
            pd.own = *next != 'C';
            pd.children = *next != 'T';
            i++;
        } else if (!strcmp (word, "-U") && next && *next != '-' && !isdigit ((unsigned char) *next)) {
            pd.users = 1;
            pd.user = next;
            i++;
        } else if (!strcmp (word, "-e")) {
            if (!next)
                return pd_usage ();
            program = argv + i + 1;
            break;
        } else if (!strcmp (word, "--human"))
            ss.human = 1;
        else if (!strncmp (word, "--", 2)) {
            if (!ss_decimals (word))
                return pd_usage ();
        } else if (*word == '-') {
            if ((result = pd_flags (word)) < 0)
                return pd_usage ();
            if (result) {
                puts ("pidstat (bash-os)");
                return EXECUTION_SUCCESS;
            }
        } else if (ss_interval (word) <= 0)
            return pd_usage ();
    }
    if (pd.chosen < 0)
        pd.chosen = 0;
    if (pd.pids)
        qsort (pd.pid, pd.pids, sizeof *pd.pid, pd_order);
    for (int i = 0; i < PD_REPORTS; i++)
        pd.reports += pd.report[i];
    if (!pd.reports)
        pd.reports = pd.report[PD_USE] = 1;
    pd.ticks = (double) sysconf (_SC_CLK_TCK);
    char text[4096];
    if (pd_read_file ("/proc", "meminfo", text, sizeof text) > 0)
        pd.memory = (double) pd_line_value (text, "MemTotal:");
    ss_head (ss_processors ());
    if (program && pd_start (program) < 0)
        return 4;
    return pd_reports ();
}

static void
pd_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    prctl (PR_SET_NAME, this_command_name);
    ss_begin ();
    memset (&pd, 0, sizeof pd);
    pd.own = 1;
    pd_tasks = NULL;
    pd_count = pd_space = 0;
    pd_ended = 0;
    int result = pd_main (argc, argv);
    fflush (stdout);
    _exit (result);
}

int
pidstat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, pd_program);
}

char *pidstat_doc[] = {
    "Show what the processes do with the processors, the memory and the disks.",
    "",
    "Without an INTERVAL, the report is about the time since the system started.",
    "With one, there is a report every INTERVAL seconds, COUNT times or until",
    "Ctrl-C, and the average at the end. Processes that did nothing are left out,",
    "unless -p names them.",
    "",
    "What to show:",
    "  -u                the use of the processors, which is the default",
    "  -r                page faults and memory",
    "  -d                reading and writing",
    "  -w                how often another task got the processor",
    "  -s                the size of the stack",
    "  -v                threads and open files",
    "  -R                the priority and the policy of the scheduler",
    "  -T TASK|CHILD|ALL the processes; with the children that have ended; both",
    "  -t                the threads, too",
    "",
    "Which processes:",
    "  -p PID,...        these; SELF is pidstat, ALL is every process",
    "  -C TEXT           whose name matches the regular expression TEXT",
    "  -G TEXT           the same, and with -t all the threads of those",
    "  -U [NAME]         names of users, not numbers; only the user NAME",
    "  -e PROGRAM ARG... run PROGRAM and watch it until it ends",
    "",
    "How to show it:",
    "  -h                all in one line for each process, and no average",
    "  -H                the time in seconds since 1970",
    "  -I                %CPU as a part of all processors",
    "  -l                commands with their arguments",
    "  --dec=N           N digits after the point: 0, 1 or 2",
    "  --human           sizes with units",
    "      --help        show this help",
    "  -V                show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong options; with -e, that of PROGRAM.",
    (char *) NULL
};

struct builtin pidstat_struct = {
    "pidstat", pidstat_builtin, BUILTIN_ENABLED, pidstat_doc,
    "pidstat [-dHhIlRrstuvw] [-p PID,...] [-C TEXT] [-T KIND] [-U [NAME]] [INTERVAL [COUNT]]", 0
};
