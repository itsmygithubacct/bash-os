/* SPDX-License-Identifier: MIT */
/* Interactive Linux process monitor. All terminal state belongs to the
   private command process, including during job control and resize. */
#include <config.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"

static WORD_LIST *words;
static void monitor (int, char **);

int
htop_builtin (WORD_LIST *list)
{
    words = list;
    return bos_run_apart (list, monitor);
}

char *htop_doc[] = {
    "Explore CPU, memory and live processes. Press h for keys and q to leave.",
    "Use -n for a limited number of updates and -p for selected process IDs.",
    NULL
};
struct builtin htop_struct = {
    "htop", htop_builtin, BUILTIN_ENABLED, htop_doc, "htop [OPTION]...", 0
};

#define HT_VERSION "htop 3.4.1"
#define COUNT(a) (int)(sizeof (a) / sizeof *(a))
#define MAX_TASKS 65536
#define MAX_CPU 4096
#define MAX_WIDTH 2048

static const struct bos_longopt options[] = {
    {"no-color", BOS_NO_ARG, 'C'}, {"no-colour", BOS_NO_ARG, 'C'},
    {"delay", BOS_REQ_ARG, 'd'}, {"filter", BOS_REQ_ARG, 'F'},
    {"help", BOS_NO_ARG, 'h'}, {"highlight-changes", BOS_OPT_ARG, 'H'},
    {"no-mouse", BOS_NO_ARG, 'M'}, {"max-iterations", BOS_REQ_ARG, 'n'},
    {"pid", BOS_REQ_ARG, 'p'}, {"readonly", BOS_NO_ARG, BOS_OPT_FIRST},
    {"sort-key", BOS_REQ_ARG, 's'}, {"tree", BOS_NO_ARG, 't'},
    {"user", BOS_OPT_ARG, 'u'}, {"no-unicode", BOS_NO_ARG, 'U'},
    {"version", BOS_NO_ARG, 'V'}, {NULL, 0, 0}
};

static void
usage (void)
{
    puts (HT_VERSION "\n"
          "Interactive process monitor\n\n"
          "-C --no-color                   Display without colors\n"
          "-d --delay=DELAY                Refresh every DELAY tenths of a second\n"
          "-F --filter=FILTER              Match commands against terms separated by |\n"
          "-h --help                       List command options\n"
          "-H --highlight-changes[=DELAY]  Mark changes for DELAY seconds\n"
          "-M --no-mouse                   Ignore mouse events\n"
          "-n --max-iterations=NUMBER      Stop after NUMBER frames\n"
          "-p --pid=PID[,PID,PID...]       Restrict the display to these processes\n"
          "   --readonly                   Prevent changes to running tasks\n"
          "-s --sort-key=COLUMN            Order rows by COLUMN (help lists names)\n"
          "-t --tree                       Group children under their parent\n"
          "-u --user[=USERNAME]            Select a user by name or ID (default: self)\n"
          "-U --no-unicode                 Draw using ASCII symbols\n"
          "-V --version                    Display the version number\n\n"
          "F1 shows keyboard shortcuts. Press q to close the monitor.");
}

static const struct { const char *name, *description; } fields[] = {
    {"PID", "Task identifier"},
    {"Command", "Program and arguments"},
    {"STATE", "Current run state"},
    {"PPID", "Parent identifier"},
    {"PGRP", "Process group"},
    {"SESSION", "Login session"},
    {"TTY", "Terminal device"},
    {"TPGID", "Foreground group"},
    {"MINFLT", "Minor page faults"},
    {"CMINFLT", "Minor faults in children"},
    {"MAJFLT", "Major page faults"},
    {"CMAJFLT", "Major faults in children"},
    {"UTIME", "Time in user mode"},
    {"STIME", "Time in kernel mode"},
    {"CUTIME", "Child user time"},
    {"CSTIME", "Child system time"},
    {"PRIORITY", "Scheduling priority"},
    {"NICE", "Scheduling adjustment"},
    {"STARTTIME", "Launch time"},
    {"PROCESSOR", "Last CPU"},
    {"M_VIRT", "Virtual address space"},
    {"M_RESIDENT", "Resident memory"},
    {"M_SHARE", "Shared memory"},
    {"M_TRS", "Code pages"},
    {"M_DRS", "Stack and data"},
    {"M_LRS", "Library pages"},
    {"ST_UID", "Numeric owner"},
    {"PERCENT_CPU", "CPU utilization"},
    {"PERCENT_MEM", "Resident share of RAM"},
    {"USER", "Owner name"},
    {"TIME", "Accumulated CPU time"},
    {"NLWP", "Thread count"},
    {"TGID", "Thread group"},
    {"PERCENT_NORM_CPU", "CPU use across all cores"},
    {"ELAPSED", "Task age"},
    {"SCHEDULERPOLICY", "Scheduling class"},
    {"CTID", "OpenVZ environment"},
    {"VPID", "Virtual PID"},
    {"VXID", "VServer context"},
    {"RCHAR", "Characters read"},
    {"WCHAR", "Characters written"},
    {"SYSCR", "Read calls"},
    {"SYSCW", "Write calls"},
    {"RBYTES", "Storage reads"},
    {"WBYTES", "Storage writes"},
    {"CNCLWB", "Cancelled writes"},
    {"IO_READ_RATE", "Storage read speed"},
    {"IO_WRITE_RATE", "Storage write speed"},
    {"IO_RATE", "Combined transfer speed"},
    {"CGROUP", "Control group path"},
    {"OOM", "Memory pressure kill score"},
    {"IO_PRIORITY", "Storage priority"},
    {"PERCENT_CPU_DELAY", "CPU wait"},
    {"PERCENT_IO_DELAY", "Storage wait"},
    {"PERCENT_SWAP_DELAY", "Swap wait"},
    {"M_PSS", "Proportional resident memory"},
    {"M_SWAP", "Swapped memory"},
    {"M_PSSWP", "Proportional swap"},
    {"CTXT", "Context switch count"},
    {"SECATTR", "Security context"},
    {"COMM", "Task name"},
    {"EXE", "Executable name"},
    {"CWD", "Working directory"},
    {"AUTOGROUP_ID", "Scheduling group"},
    {"AUTOGROUP_NICE", "Group scheduling adjustment"},
    {"CCGROUP", "Short control group"},
    {"CONTAINER", "Container"},
    {"M_PRIV", "Unshared resident memory"},
    {"GPU_TIME", "GPU execution time"},
    {"GPU_PERCENT", "GPU utilization"},
    {"ISCONTAINER", "Nested container flag"},
};

static int delay = 15, iterations, mono, ascii, readonly_mode, no_mouse;
static int tree, descending = 1, highlight, restrict_user, pid_count;
static uid_t owner;
static int pids[MAX_TASKS];
static const char *sort_key = "PERCENT_CPU";
static char filter[4096], self_command[1024];
static volatile sig_atomic_t stopped, resized;

static int
bound (int v, int min, int max)
{
    return v < min ? min : v > max ? max : v;
}

static void
sort_by (const char *key)
{
    sort_key = key;
    descending = !strncmp (key, "M_", 2) || !strncmp (key, "PERCENT_", 8)
        || strstr (key, "TIME") || strstr (key, "FLT") || strstr (key, "RATE")
        || strstr (key, "BYTES") || !strcmp (key, "NLWP") || !strcmp (key, "OOM");
}

static int
compare_pid (const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int
parse (void)
{
    bos_getopt g;
    bos_getopt_init (&g, "htop", "Cd:F:hH::Mn:p:s:tu::UV", options, words);
    g.no_hint = 1;
    int c, explicit_sort = 0;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *arg = g.optarg;
        if ((c == 'H' || c == 'u') && !arg && g.next && g.next->word->word[0] != '-') {
            arg = g.next->word->word;
            g.next = g.next->next;
        }
        switch (c) {
        case 'h': usage (); return 0;
        case 'V': puts (HT_VERSION); return 0;
        case 'M': no_mouse = 1; break;
        case 'C': mono = 1; break;
        case 'U': ascii = 1; break;
        case 't': tree = 1; break;
        case BOS_OPT_FIRST: readonly_mode = 1; break;
        case 'F': snprintf (filter, sizeof filter, "%s", arg); break;
        case 'n': case 'd': case 'H': {
            char *end, number[17];
            if (!arg) arg = "5";
            /* Numeric options scan at most 16 characters after whitespace. */
            snprintf (number, sizeof number, "%.16s", arg + strspn (arg, " \t\r\n\v\f"));
            int value = (int)strtol (number, &end, 10);
            if (number == end) {
                fprintf (stderr, "Error: invalid %s \"%s\".\n",
                         c == 'n' ? "maximum iteration count" :
                         c == 'd' ? "delay value" : "highlight delay value", arg);
                return 1;
            }
            if (c == 'n' && value <= 0) {
                fputs ("Error: maximum iteration count must be positive.\n", stderr);
                return 1;
            }
            if (c == 'n') iterations = value;
            if (c == 'd') delay = bound (value, 1, 100);
            if (c == 'H') highlight = bound (value, 1, 86400);
            break;
        }
        case 'u': {
            restrict_user = 1;
            struct passwd *pw;
            if (!arg) owner = getuid ();
            else if (strspn (arg, "0123456789") == strlen (arg))
                owner = strtoul (arg, NULL, 10);
            else if ((pw = getpwnam (arg))) owner = pw->pw_uid;
            else {
                fprintf (stderr, "Error: invalid user \"%s\".\n", arg);
                return 1;
            }
            break;
        }
        case 'p':
            for (;;) {
                if (pid_count == MAX_TASKS) return 1;
                pids[pid_count++] = (int)strtol (arg, NULL, 10);
                arg = strchr (arg, ',');
                if (!arg) break;
                arg++;
            }
            break;
        case 's': {
            if (!strcmp (arg, "help")) {
                for (int i = 0; i < COUNT (fields); i++)
                    printf ("%19s %s\n", fields[i].name, fields[i].description);
                return 0;
            }
            int i = 0;
            while (i < COUNT (fields) && strcmp (arg, fields[i].name)) i++;
            if (i == COUNT (fields)) {
                fprintf (stderr, "Error: invalid column \"%s\".\n", arg);
                return 1;
            }
            sort_by (fields[i].name);
            explicit_sort = 1;
            break;
        }
        default: return 1;
        }
    }
    if (g.noperands) {
        fputs ("Error: unsupported non-option ARGV-elements:", stderr);
        for (int i = 0; i < g.noperands; i++) fprintf (stderr, " %s", g.operands[i]);
        fputc ('\n', stderr);
        return 1;
    }
    qsort (pids, pid_count, sizeof *pids, compare_pid);
    if (tree && !explicit_sort) sort_by ("PID");
    return -1;
}

typedef unsigned long long Counter;
typedef struct Task Task;
struct Task {
    int pid, group, parent, kernel, tagged, collapsed, depth, gone, seen;
    uid_t uid;
    char state, user[32], comm[64], command[1024];
    long long stat[42];
    Counter virt, res, shared, code, data, ticks, read_bytes, written, io[7];
    double cpu, read_rate, write_rate, changed;
    Task *child, *next, *up;
};

static Task *tasks, **order;
static int ntasks, live, visible, threads, kernels, running, hide_threads, hide_kernel = 1;
static int io_view, paused, selected, offset, scroll_x, follow, short_path;
static int width, height, header, page, dumb;
static long hz, page_kb;
static double now, previous, uptime, load[3];
static Counter ram, free_ram, shared_ram, cached, buffers, swap, swap_free, swap_cache;
static struct { Counter total, idle; double percent; } cpus[MAX_CPU];
static int ncpu;

/* Read the display preferences shared by the built-in views. Never replace
   an existing configuration: it may have additional screens and meters. */
static int hide_bar, hide_tabs, cpu_from_one, thread_names;
static void
preferences (void)
{
    const char *path = getenv ("HTOPRC");
    char file[4096];
    if (!path || !*path) {
        const char *xdg = getenv ("XDG_CONFIG_HOME"), *home = getenv ("HOME");
        if (xdg && *xdg) snprintf (file, sizeof file, "%s/htop/htoprc", xdg);
        else if (home && *home) snprintf (file, sizeof file, "%s/.config/htop/htoprc", home);
        else return;
        path = file;
    }
    struct stat st;
    if (stat (path, &st) || !S_ISREG (st.st_mode) || st.st_size > 1024*1024) return;
    FILE *f = fopen (path, "r");
    if (!f) return;
    char buf[4096];
    int changes = 0, duration = 5;
    for (int lines = 0; lines < 4096 && fgets (buf, sizeof buf, f); lines++) {
        char *p = strchr (buf, '=');
        if (!p) continue;
        *p++ = 0;
        int n = atoi (p);
        if (!strcmp (buf, "hide_kernel_threads")) hide_kernel = !!n;
        if (!strcmp (buf, "hide_userland_threads")) hide_threads = !!n;
        if (!strcmp (buf, "show_thread_names")) thread_names = !!n;
        if (!strcmp (buf, "show_program_path")) short_path = !n;
        if (!strcmp (buf, "cpu_count_from_one")) cpu_from_one = !!n;
        if (!strcmp (buf, "screen_tabs")) hide_tabs = !n;
        if (!strcmp (buf, "hide_function_bar")) hide_bar = n == 2;
        if (!strcmp (buf, "highlight_changes")) changes = !!n;
        if (!strcmp (buf, "highlight_changes_delay_secs")) duration = bound (n, 1, 86400);
        if (!strcmp (buf, "color_scheme")) mono = n == 1;
        if (!strcmp (buf, "enable_mouse")) no_mouse = !n;
        if (!strcmp (buf, "delay")) delay = bound (n, 1, 100);
        if (!strcmp (buf, "tree_view")) tree = !!n;
        if (!strcmp (buf, "sort_direction")) descending = n < 0;
        if (!strcmp (buf, "screen:I/O")) break;
        if (!strcmp (buf, ".sort_key")) {
            p[strcspn (p, "\r\n")] = 0;
            for (int i = 0; i < COUNT (fields); i++)
                if (!strcmp (fields[i].name, p)) sort_key = fields[i].name;
        }
    }
    highlight = changes ? duration : 0;
    fclose (f);
}

static double
seconds (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static void
summary (void)
{
    char line[512], key[64];
    FILE *f = fopen ("/proc/stat", "r");
    if (f) {
        ncpu = 0;
        while (fgets (line, sizeof line, f) && !strncmp (line, "cpu", 3)) {
            Counter u, n, s, id, wait, irq, soft, steal;
            int i;
            if (sscanf (line, "cpu%d %llu %llu %llu %llu %llu %llu %llu %llu",
                        &i, &u, &n, &s, &id, &wait, &irq, &soft, &steal) != 9
                || !isdigit ((unsigned char)line[3]) || i < 0 || i >= MAX_CPU) continue;
            Counter total = u+n+s+id+wait+irq+soft+steal;
            Counter delta = total - cpus[i].total;
            Counter idle = id + wait - cpus[i].idle;
            cpus[i].percent = delta > idle ? 100.0 * (delta-idle) / delta : 0;
            cpus[i].total = total;
            cpus[i].idle = id + wait;
            ncpu = i + 1;
        }
        fclose (f);
    }
    f = fopen ("/proc/meminfo", "r");
    if (f) {
        Counter value;
        while (fgets (line, sizeof line, f)) {
            if (sscanf (line, "%63s %llu", key, &value) != 2) continue;
            if (!strcmp (key, "MemTotal:")) ram = value;
            if (!strcmp (key, "MemFree:")) free_ram = value;
            if (!strcmp (key, "Shmem:")) shared_ram = value;
            if (!strcmp (key, "SwapCached:")) swap_cache = value;
            if (!strcmp (key, "Buffers:")) buffers = value;
            if (!strcmp (key, "Cached:")) cached = value;
            if (!strcmp (key, "SReclaimable:")) cached += value;
            if (!strcmp (key, "SwapTotal:")) swap = value;
            if (!strcmp (key, "SwapFree:")) swap_free = value;
        }
        fclose (f);
    }
    f = fopen ("/proc/uptime", "r");
    if (f) {
        if (fscanf (f, "%lf", &uptime) != 1) uptime = 0;
        fclose (f);
    }
    f = fopen ("/proc/loadavg", "r");
    if (f) {
        if (fscanf (f, "%lf %lf %lf %d", load, load+1, load+2, &running) != 4)
            running = 0;
        fclose (f);
    }
    if (running > ncpu) running = ncpu;
}

/* Replace terminal controls, including those in argv and comm. */
static void
sanitize (char *s)
{
    for (; *s; s++)
        if ((unsigned char)*s < 32 || *s == 127) *s = ' ';
}

static int
task_file (int dir, const char *name, char *buf, int size)
{
    int fd = openat (dir, name, O_RDONLY | O_CLOEXEC);
    int n = fd < 0 ? 0 : read (fd, buf, size-1);
    if (fd >= 0) close (fd);
    if (n < 0) n = 0;
    buf[n] = 0;
    return n;
}

static int
read_task (Task *t, int pid, int group)
{
    char path[64], buf[4096];
    snprintf (path, sizeof path, "/proc/%d", pid);
    int dir = open (path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return 0;
    struct stat st;
    task_file (dir, "stat", buf, sizeof buf);
    char *start = strchr (buf, '('), *end = strrchr (buf, ')');
    if (!start || !end || end <= start || strlen (end) < 4 || fstat (dir, &st)) {
        close (dir);
        return 0;
    }
    *end = 0;
    snprintf (t->comm, sizeof t->comm, "%.63s", start+1);
    sanitize (t->comm);
    t->pid = pid;
    t->group = group;
    t->uid = st.st_uid;
    t->state = end[2];
    char *p = end + 4;
    for (int i = 4; i < COUNT (t->stat); i++)
        t->stat[i] = strtoll (p, &p, 10);
    t->parent = group == pid ? (int)t->stat[4] : group;
    t->ticks = t->stat[14] + t->stat[15];
    t->kernel = !!(t->stat[9] & 0x200000);
    task_file (dir, "statm", buf, sizeof buf);
    if (sscanf (buf, "%llu %llu %llu %llu %*u %llu",
                &t->virt, &t->res, &t->shared, &t->code, &t->data) == 5) {
        t->virt *= page_kb;
        t->res *= page_kb;
        t->shared *= page_kb;
        t->code *= page_kb;
        t->data *= page_kb;
    }
    int n = task_file (dir, "cmdline", t->command, sizeof t->command);
    while (n && !t->command[n-1]) n--;
    for (int i = 0; i < n; i++) if (!t->command[i]) t->command[i] = ' ';
    sanitize (t->command);
    if (!n) snprintf (t->command, sizeof t->command, "%s", t->comm);
    if (pid == getpid ()) {
        strcpy (t->comm, "htop");
        strcpy (t->command, self_command);
    }
    task_file (dir, "io", buf, sizeof buf);
    p = buf;
    for (int i = 0; i < 7 && (p = strchr (p, ':')); i++)
        t->io[i] = strtoull (p+1, &p, 10);
    t->read_bytes = t->io[4];
    t->written = t->io[5];
    close (dir);
    struct passwd *pw = getpwuid (t->uid);
    if (pw) snprintf (t->user, sizeof t->user, "%.31s", pw->pw_name);
    else snprintf (t->user, sizeof t->user, "%u", (unsigned)t->uid);
    sanitize (t->user);
    return 1;
}

static int
by_pid (const void *a, const void *b)
{
    return ((const Task *)a)->pid - ((const Task *)b)->pid;
}

static Task *
lookup (Task *array, int count, int pid)
{
    Task key;
    key.pid = pid;
    return count ? bsearch (&key, array, count, sizeof key, by_pid) : NULL;
}

static int
sample (void)
{
    DIR *proc = opendir ("/proc");
    if (!proc) return -1;
    now = seconds ();
    summary ();
    int cap = 64, count = 0;
    if (highlight) cap = bound (ntasks * 2, 64, MAX_TASKS);
    Task *fresh = malloc (cap * sizeof *fresh);
    if (!fresh) { closedir (proc); return -1; }
    threads = kernels = 0;
    struct dirent *entry;
    while (!stopped && count < MAX_TASKS && (entry = readdir (proc))) {
        int group = atoi (entry->d_name);
        if (!group) continue;
        char path[64];
        snprintf (path, sizeof path, "/proc/%d/task", group);
        DIR *dir = opendir (path);
        if (!dir) continue;
        struct dirent *de;
        while (count < MAX_TASKS && (de = readdir (dir))) {
            int pid = atoi (de->d_name);
            if (!pid) continue;
            if (count == cap) {
                Task *more = realloc (fresh, (cap *= 2) * sizeof *fresh);
                if (!more) {
                    closedir (dir);
                    closedir (proc);
                    free (fresh);
                    return -1;
                }
                fresh = more;
            }
            Task *t = &fresh[count];
            memset (t, 0, sizeof *t);
            if (!read_task (t, pid, group)) continue;
            if (t->kernel) kernels++;
            else if (pid != group) threads++;
            Task *old = lookup (tasks, ntasks, pid);
            if (old) old->seen = 1;
            if (old && !old->gone && old->stat[22] == t->stat[22] && now > previous) {
                double dt = now - previous;
                t->cpu = t->ticks > old->ticks ? 100.0 * (t->ticks - old->ticks) / hz / dt : 0;
                if (t->read_bytes > old->read_bytes)
                    t->read_rate = (double)(t->read_bytes - old->read_bytes) / dt;
                if (t->written > old->written)
                    t->write_rate = (double)(t->written - old->written) / dt;
                t->tagged = old->tagged;
                t->collapsed = old->collapsed;
                t->changed = old->changed;
            } else {
                t->cpu = -1;
                if (previous) t->changed = now;
            }
            count++;
        }
        closedir (dir);
    }
    closedir (proc);
    live = count;
    /* Keep recently departed tasks dimmed until the highlight expires. */
    if (highlight) {
        for (int i = 0; i < ntasks && count < cap; i++) {
            Task *old = &tasks[i];
            if (old->seen || (old->gone && now-old->changed >= highlight)) continue;
            if (!old->gone) old->changed = now;
            old->gone = 1;
            old->tagged = 0;
            fresh[count++] = *old;
        }
    }
    free (tasks);
    free (order);
    tasks = fresh;
    ntasks = count;
    previous = now;
    qsort (tasks, ntasks, sizeof *tasks, by_pid);
    order = malloc ((ntasks+1) * sizeof *order);
    return order ? 0 : -1;
}

static int
matches (const char *command, const char *pattern)
{
    if (!*pattern) return 1;
    do {
        size_t n = strcspn (pattern, "|");
        if (n)
            for (const char *p = command; *p; p++)
                if (!strncasecmp (p, pattern, n)) return 1;
        pattern += n;
    } while (*pattern++);
    return 0;
}

static int
wanted (Task *t)
{
    if ((restrict_user && t->uid != owner) || (hide_kernel && t->kernel)
        || (hide_threads && t->pid != t->group) || !matches (t->command, filter)) return 0;
    if (!pid_count) return 1;
    return bsearch (&t->group, pids, pid_count, sizeof *pids, compare_pid) != NULL;
}

static double
metric (Task *t)
{
    if (!strcmp (sort_key, "PID")) return t->pid;
    if (!strcmp (sort_key, "PERCENT_CPU") || !strcmp (sort_key, "PERCENT_NORM_CPU"))
        return t->cpu;
    static const char *const stat_names[] = {
        [4]="PPID", "PGRP", "SESSION", "TTY", "TPGID",
        [10]="MINFLT", "CMINFLT", "MAJFLT", "CMAJFLT", "UTIME", "STIME",
        "CUTIME", "CSTIME", "PRIORITY", "NICE", "NLWP", [22]="STARTTIME",
        [39]="PROCESSOR", [41]="SCHEDULERPOLICY"
    };
    for (int i = 4; i < COUNT (stat_names); i++)
        if (stat_names[i] && !strcmp (stat_names[i], sort_key)) return t->stat[i];
    static const char *const io_names[] = {
        "RCHAR", "WCHAR", "SYSCR", "SYSCW", "RBYTES", "WBYTES", "CNCLWB"
    };
    for (int i = 0; i < COUNT (io_names); i++)
        if (!strcmp (io_names[i], sort_key)) return t->io[i];
    if (!strcmp (sort_key, "PERCENT_MEM") || !strcmp (sort_key, "M_RESIDENT")) return t->res;
    if (!strcmp (sort_key, "M_SHARE")) return t->shared;
    if (!strcmp (sort_key, "M_PRIV")) return t->res - t->shared;
    if (!strcmp (sort_key, "M_VIRT")) return t->virt;
    if (!strcmp (sort_key, "M_TRS")) return t->code;
    if (!strcmp (sort_key, "M_DRS")) return t->data;
    if (!strcmp (sort_key, "ST_UID")) return t->uid;
    if (!strcmp (sort_key, "TGID")) return t->group;
    if (!strcmp (sort_key, "TIME")) return t->ticks;
    if (!strcmp (sort_key, "ELAPSED")) return -t->stat[22];
    if (!strcmp (sort_key, "STATE")) return t->state;
    if (!strcmp (sort_key, "IO_READ_RATE")) return t->read_rate;
    if (!strcmp (sort_key, "IO_WRITE_RATE")) return t->write_rate;
    if (!strcmp (sort_key, "IO_RATE")) return t->read_rate + t->write_rate;
    return t->pid;
}

static int
compare_tasks (const void *ap, const void *bp)
{
    Task *a = *(Task *const *)ap, *b = *(Task *const *)bp;
    int cmp;
    if (!strcmp (sort_key, "USER")) cmp = strcmp (a->user, b->user);
    else if (!strcmp (sort_key, "Command")) cmp = strcmp (a->command, b->command);
    else if (!strcmp (sort_key, "COMM")) cmp = strcmp (a->comm, b->comm);
    else {
        double x = metric (a), y = metric (b);
        cmp = (x > y) - (x < y);
    }
    return cmp ? (descending ? -cmp : cmp) : a->pid - b->pid;
}

/* Construct the whole tree before filtering so a PID selection preserves
   indentation even when its parents are outside the selection. */
static void
arrange (void)
{
    for (int i = 0; i < ntasks; i++) {
        Task *t = order[i] = &tasks[i];
        t->up = t->child = t->next = NULL;
        t->depth = 0;
    }
    qsort (order, ntasks, sizeof *order, compare_tasks);
    visible = 0;
    if (tree) {
        Task *roots = NULL;
        for (int i = ntasks-1; i >= 0; i--) {
            Task *t = order[i];
            t->up = lookup (tasks, ntasks, t->parent);
            Task **head = t->up ? &t->up->child : &roots;
            t->next = *head;
            *head = t;
        }
        for (Task *t = roots; t;) {
            if (t->up) t->depth = t->up->depth + 1;
            if (wanted (t)) order[visible++] = t;
            if (t->child && !t->collapsed) t = t->child;
            else {
                while (t && !t->next) t = t->up;
                if (t) t = t->next;
            }
        }
    } else {
        for (int i = 0; i < ntasks; i++)
            if (wanted (order[i])) order[visible++] = order[i];
    }
    if (follow)
        for (int i = 0; i < visible; i++) if (order[i]->pid == follow) selected = i;
    selected = bound (selected, 0, visible ? visible-1 : 0);
    if (selected < offset) offset = selected;
    if (selected >= offset+page) offset = selected-page+1;
    offset = bound (offset, 0, visible > page ? visible-page : 0);
}

enum { HT_MAIN, HT_HELP, HT_SEARCH, HT_FILTER, HT_SORT, HT_SIGNALS, HT_SETUP, HT_USERS, HT_COMMAND };
static int mode, choice, menu_size, pid_search;
static char query[256], notice[128];
static const char *const columns[] = {
    "PID", "USER", "PRIORITY", "NICE", "M_VIRT", "M_RESIDENT", "M_SHARE",
    "STATE", "PERCENT_CPU", "PERCENT_MEM", "TIME", "Command"
};
static const int marks[] = {7,18,22,26,32,38,44,46,52,57,66,74};
static const char *const signals[] = {
    "0  NULL", "1  HUP", "2  INT", "3  QUIT", "4  ILL", "5  TRAP", "6  ABRT",
    "7  BUS", "8  FPE", "9  KILL", "10 USR1", "11 SEGV", "12 USR2", "13 PIPE",
    "14 ALRM", "15 TERM", "16 STKFLT", "17 CHLD", "18 CONT", "19 STOP",
    "20 TSTP", "21 TTIN", "22 TTOU", "23 URG", "24 XCPU", "25 XFSZ",
    "26 VTALRM", "27 PROF", "28 WINCH", "29 IO", "30 PWR", "31 SYS"
};
static const char *const settings[] = {
    "Hide kernel threads", "Hide userland process threads", "Show program path",
    "Tree view", "Monochrome", "ASCII symbols"
};
static uid_t user_ids[256];
static const char *user_names[256];

static void
dimensions (void)
{
    struct winsize ws = {0};
    ioctl (1, TIOCGWINSZ, &ws);
    width = bound (ws.ws_col ? ws.ws_col : 80, 1, MAX_WIDTH);
    height = bound (ws.ws_row ? ws.ws_row : 24, 1, 512);
    if (getenv ("COLUMNS") && atoi (getenv ("COLUMNS")) > 0)
        width = bound (atoi (getenv ("COLUMNS")), 1, MAX_WIDTH);
    if (getenv ("LINES") && atoi (getenv ("LINES")) > 0)
        height = bound (atoi (getenv ("LINES")), 1, 512);
    int rows = ncpu <= 2 ? 1 : (ncpu + (ncpu > 8 ? 3 : 1)) / (ncpu > 8 ? 4 : 2);
    header = bound (rows + 6 - hide_tabs, 0, height > 3 ? height-3 : 0);
    page = height-header-2+hide_bar;
    if (page < 1) page = 1;
}

enum { HT_NORMAL, HT_LABEL, HT_METER, HT_TITLE, HT_ACTIVE, HT_TAG, HT_NEW_TASK, HT_DIM };
static void
style (int color)
{
    static const char *const sgr[] = {"0", "0;36", "0;1;32", "0;30;42", "0;30;46",
                                      "0;1;33", "0;30;42", "0;90"};
    static const char *const bw[] = {"0","0","0;1","0;7","0;7","0;1","0;7","0;2"};
    if (!dumb) printf ("\033[%sm", mono ? bw[color] : sgr[color]);
}

/* Lengths and horizontal offsets refer to terminal columns, not UTF-8 bytes. */
static int
span (const char *s, int cells)
{
    int i = 0;
    while (s[i] && cells-- > 0) {
        i++;
        while ((s[i] & 0xc0) == 0x80) i++;
    }
    return i;
}

static void
draw (int y, int x, int color, const char *s)
{
    if (y < 0 || y >= height || x >= width) return;
    if (x < 0) {
        s += span (s, -x);
        x = 0;
    }
    if (!dumb) printf ("\033[%d;%dH", y+1, x+1);
    style (color);
    fwrite (s, 1, span (s, width-x), stdout);
    if (dumb) putchar ('\n');
}

static void
line_at (int y, int color, const char *s)
{
    if (!dumb && y >= 0 && y < height) {
        style (color);
        printf ("\033[%d;1H\033[K", y+1);
    }
    draw (y, 0, color, s);
}

static void
human (char *buf, Counter kb, int meter)
{
    double size = kb;
    int unit = 0;
    while (unit < 5 && size >= (meter ? 1000 : 100000)) {
        size /= 1024;
        unit++;
    }
    if (!unit && !meter) snprintf (buf, 32, "%llu", kb);
    else snprintf (buf, 32, "%.*f%c", meter && unit >= 2 && size < 100 ? (size < 10 ? 2 : 1) : 0,
                   size, "KMGTPE"[unit]);
}

static void
bar (int y, int x, int length, const char *name, double fraction, const char *value)
{
    int n = length - 5;
    if (n <= 0 || n > MAX_WIDTH) return;
    char buf[MAX_WIDTH+1];
    memset (buf, ' ', n);
    int used = bound ((int)(fraction*n + 0.999), 0, n);
    memset (buf, '|', used);
    if (!strcmp (name, "Mem") && ram) {
        int shared = bound (used + (int)(n * (double)shared_ram / ram + .999), used, n);
        int b = bound (shared + (int)(n * (double)buffers / ram + .999), shared, n);
        int end = bound (b + (int)(n * (double)cached / ram + .999), b, n);
        memset (buf+used, mono ? '#' : '|', shared-used);
        memset (buf+shared, mono ? '@' : '|', b-shared);
        memset (buf+b, mono ? '$' : '|', end-b);
    } else if (!strcmp (name, "Swp") && swap && swap_cache && used < n)
        buf[used] = mono ? '#' : '|';
    int len = strlen (value);
    if (len <= n) memcpy (buf+n-len, value, len);
    buf[n] = ']';
    buf[n+1] = 0;
    draw (y, x, HT_LABEL, name);
    draw (y, x+3, HT_NORMAL, "[");
    draw (y, x+4, HT_METER, buf);
}

static void
draw_summary (void)
{
    char buf[256], name[16], a[32], b[32];
    int cols = ncpu <= 2 ? 1 : ncpu > 8 ? 4 : 2;
    int rows = (ncpu+cols-1)/cols;
    int half = (width+1)/2;
    for (int i = 0; i < ncpu; i++) {
        int col = i/rows, y = 1+i%rows;
        if (y >= header-1) continue;
        int right = cols > 1 && col >= cols/2;
        int x = right ? half : 2;
        int end = right ? width-2 : half-1;
        if (cols == 4) {
            int sub = (end-x)/2;
            if (col % 2) x = end-sub;
            else end = x+sub;
        }
        snprintf (name, sizeof name, "%3d", i+cpu_from_one);
        snprintf (buf, sizeof buf, "%.1f%%", cpus[i].percent);
        bar (y, x, end-x, name, cpus[i].percent/100, buf);
    }
    int y = rows+1;
    if (y >= header-1) return;
    Counter unused = free_ram + cached + buffers;
    Counter used = ram >= unused ? ram-unused : 0;
    human (a, used, 1);
    human (b, ram, 1);
    snprintf (buf, sizeof buf, "%s/%s", a, b);
    bar (y, 2, half-3, "Mem", ram ? (double)used/ram : 0, buf);
    human (a, swap-swap_free, 1);
    human (b, swap, 1);
    snprintf (buf, sizeof buf, "%s/%s", a, b);
    bar (y+1, 2, half-3, "Swp", swap ? (double)(swap-swap_free)/swap : 0, buf);
    if (ncpu <= 2) y = 1;
    snprintf (buf, sizeof buf, "Tasks: %d, %d thr, %d kthr; %d running",
              live-threads-kernels, threads, kernels, running);
    draw (y, half, HT_LABEL, buf);
    snprintf (buf, sizeof buf, "Load average: %.2f %.2f %.2f", load[0], load[1], load[2]);
    draw (y+1, half, HT_LABEL, buf);
    long sec = (long)uptime, days = sec/86400;
    char prefix[64] = "";
    if (days) snprintf (prefix, sizeof prefix, "%ld day%s, ", days, days == 1 ? "" : "s");
    snprintf (buf, sizeof buf, "Uptime: %s%02ld:%02ld:%02ld", prefix, sec/3600%24, sec/60%60, sec%60);
    draw (y+2, half, HT_LABEL, buf);
}

static void
draw_header (void)
{
    if (!hide_tabs) draw (header-1, 2, io_view ? HT_DIM : HT_TITLE, "[Main]");
    if (!hide_tabs) draw (header-1, 9, io_view ? HT_TITLE : HT_DIM, "[I/O]");
    const char *text = io_view ?
        "    PID USER       IO    DISK R/W   DISK READ  DISK WRITE SWPD%  IOD% Command " :
        "    PID USER       PRI  NI  VIRT   RES   SHR S  CPU% MEM%   TIME+  Command ";
    int pos = -1, start = 0;
    if (io_view) { pos = 33; start = 22; }
    else for (int i = 0; i < COUNT (columns); i++)
        if (!strcmp (sort_key, columns[i])) {
            pos = marks[i];
            start = i ? marks[i-1]+1 : 0;
        }
    char buf[160];
    if (pos >= 0)
        snprintf (buf, sizeof buf, "%.*s%s%s", pos, text,
                  ascii ? (descending ? "-" : "+") : (descending ? "▽" : "△"), text+pos+1);
    else snprintf (buf, sizeof buf, "%s", text);
    line_at (header, HT_TITLE, buf + span (buf, scroll_x));
    if (!mono && !dumb && pos >= 0) {
        buf[span (buf, pos+1)] = 0;
        draw (header, start-scroll_x, HT_ACTIVE, buf+start);
    }
}

static void
draw_task (int y, int i)
{
    Task *t = order[i];
    char row[4096], v[32], r[32], s[32], cpu[32], runtime[64];
    human (v, t->virt, 0);
    human (r, t->res, 0);
    human (s, t->shared, 0);
    Counter cs = t->ticks * 100 / hz;
    snprintf (runtime, sizeof runtime, "%llu:%02llu.%02llu", cs/6000, cs/100%60, cs%100);
    if (t->cpu < 0) strcpy (cpu, "N/A");
    else snprintf (cpu, sizeof cpu, "%.1f", t->cpu);
    int len;
    if (io_view)
        len = snprintf (row, sizeof row, "%7d %-10.10s B4 %7.2f B/s %7.2f B/s %7.2f B/s   0.0   0.0 ",
                        t->pid, t->user, t->read_rate+t->write_rate, t->read_rate, t->write_rate);
    else
        len = snprintf (row, sizeof row, "%7d %-10.10s %3lld %3lld %5s %5s %5s %c %5s %4.1f %8s ",
                        t->pid, t->user, t->stat[18], t->stat[19], v, r, s, t->state, cpu,
                        ram ? 100.0*t->res/ram : 0, runtime);
    if (tree && t->depth) {
        int depth = bound (t->depth, 1, 128);
        for (int j = depth-1; j; j--) {
            Task *a = t;
            for (int k = 0; k < j; k++) a = a->up;
            len += snprintf (row+len, sizeof row-len, "%s", a->next ? (ascii ? "|  " : "│  ") : "   ");
        }
        len += snprintf (row+len, sizeof row-len, "%s%s ", ascii ? (t->next ? "|" : "`") : (t->next ? "├" : "└"),
                         t->collapsed ? "+" : ascii ? "-" : "─");
    }
    const char *cmd = thread_names && t->pid != t->group ? t->comm : t->command;
    if (short_path)
        for (const char *p = cmd; *p && *p != ' '; p++) if (*p == '/') cmd = p+1;
    snprintf (row+len, sizeof row-len, "%s", cmd);
    int color = i == selected ? HT_ACTIVE : t->gone ? HT_DIM : t->tagged ? HT_TAG :
        highlight && t->changed && now-t->changed < highlight ? HT_NEW_TASK :
        t->pid != t->group ? HT_METER : HT_NORMAL;
    line_at (y, color, row + span (row, scroll_x));
}

static void
footer (void)
{
    const char *labels[] = {"Help", "Setup", "Search", *filter ? "FILTER" : "Filter", tree ? "List" : "Tree",
                            "SortBy", "Nice -", "Nice +", "Kill", "Quit"};
    if (readonly_mode) labels[6] = labels[7] = labels[8] = "";
    int y = height-1;
    char buf[sizeof filter + 64];
    if (mode == HT_SEARCH || mode == HT_FILTER) {
        snprintf (buf, sizeof buf, "%s: %s", mode == HT_SEARCH ? "Search" : "Filter",
                  mode == HT_SEARCH ? query : filter);
        sanitize (buf);
        line_at (y, HT_ACTIVE, buf);
    } else if (*notice) line_at (y, HT_ACTIVE, notice);
    else if (mode != HT_MAIN) line_at (y, HT_ACTIVE, "Enter Select   Esc Cancel");
    else {
        line_at (y, HT_ACTIVE, "");
        for (int i = 0; i < 10; i++) {
            snprintf (buf, sizeof buf, "F%d", i+1);
            draw (y, i*8, HT_NORMAL, buf);
            snprintf (buf, sizeof buf, "%-6s", labels[i]);
            draw (y, i*8+(i == 9 ? 3 : 2), HT_ACTIVE, buf);
        }
    }
}

static void
render (void)
{
    static const char *const help[] = {
        HT_VERSION, "", "Arrows  Move through the list     Space  Tag a task",
        "N P M T Sort by PID, CPU, memory or time     I  Reverse order",
        "t  Toggle tree    + -  Fold/unfold    F  Follow a task",
        "H  Toggle user threads    K  Toggle kernel threads",
        "/  Search    \\  Filter    u  Choose user    Tab  Switch view",
        "Z  Pause or resume    w  Read command    p  Toggle paths",
        "k  Send signal    [ ]  Adjust niceness    U  Clear tags",
        "q  Quit", "", "Press a key to return."
    };
    if (!dumb) fputs ("\033[0m\033[H\033[2J", stdout);
    if (mode == HT_HELP) {
        for (int i = 0; i < COUNT (help); i++) draw (i, 1, i ? HT_NORMAL : HT_METER, help[i]);
    } else if (mode == HT_COMMAND && visible) {
        line_at (0, HT_TITLE, "Command line");
        const char *s = order[selected]->command;
        for (int y = 1; y < height-1 && *s; y++) {
            draw (y, 0, HT_NORMAL, s);
            s += span (s, width);
        }
        line_at (height-1, HT_ACTIVE, "Esc Back");
    } else {
        draw_summary ();
        draw_header ();
        for (int i = 0; i < page && i+offset < visible; i++)
            draw_task (header+1+i, offset+i);
        if (mode == HT_SORT || mode == HT_USERS || mode == HT_SIGNALS || mode == HT_SETUP) {
            int checks[] = {hide_kernel, hide_threads, !short_path, tree, mono, ascii};
            draw (header, 0, HT_ACTIVE, mode == HT_SORT ? "Sort by             " :
                  mode == HT_SIGNALS ? "Send signal:        " :
                  mode == HT_USERS ? "Show processes of:  " : "Display options                     ");
            int first = choice >= page ? choice-page+1 : 0;
            for (int i = first; i < menu_size && i < first+page; i++) {
                char buf[128];
                if (mode == HT_SETUP) snprintf (buf, sizeof buf, "[%c] %-32s", checks[i] ? 'x' : ' ', settings[i]);
                else snprintf (buf, sizeof buf, " %-19.19s", mode == HT_SORT ? columns[i] :
                               mode == HT_USERS ? user_names[i] : signals[i]);
                draw (header+1+i-first, 0, choice == i ? HT_ACTIVE : HT_NORMAL, buf);
            }
        }
        if (paused) draw (header-1, 16, HT_TAG, "PAUSED");
        if (iterations != 1 && (!hide_bar || mode != HT_MAIN)) footer ();
    }
    style (HT_NORMAL);
    fflush (stdout);
}

enum { HT_UP = 256, HT_DOWN, HT_LEFT, HT_RIGHT, HT_HOME_KEY, HT_END_KEY, HT_PGUP, HT_PGDN, HT_FN = 300 };

/* The shared four-function-key decoder aliases F5..F8 to F1..F4.
   This monitor needs all ten distinct keys, including signal selection. */
static int
read_key (void)
{
    unsigned char ch;
    if (read (0, &ch, 1) != 1) return -1;
    if (ch != 27) return ch;
    struct pollfd input = {0, POLLIN, 0};
    char buf[40] = {0};
    for (int n = 0; n < (int)sizeof buf-1; n++) {
        if (poll (&input, 1, 35) <= 0 || read (0, &ch, 1) != 1) return 27;
        buf[n] = ch;
        if (!n) {
            if (ch != '[' && ch != 'O') return 27;
            continue;
        }
        if (ch < 64) continue;
        if (ch == 'A') return HT_UP;
        if (ch == 'B') return HT_DOWN;
        if (ch == 'C') return HT_RIGHT;
        if (ch == 'D') return HT_LEFT;
        if (ch == 'H') return HT_HOME_KEY;
        if (ch == 'F') return HT_END_KEY;
        if (ch >= 'P' && ch <= 'S') return HT_FN+1+ch-'P';
        if (ch == '~') {
            int k = (int)strtol (buf+1, NULL, 10);
            if (k == 1 || k == 7) return HT_HOME_KEY;
            if (k == 4 || k == 8) return HT_END_KEY;
            if (k == 5) return HT_PGUP;
            if (k == 6) return HT_PGDN;
            if (k >= 11 && k <= 15) return HT_FN+k-10;
            if (k >= 17 && k <= 21) return HT_FN+k-11;
        }
        if (ch == 'M' && !no_mouse) {
            int button, x, y;
            if (sscanf (buf, "[<%6d;%6d;%6dM", &button, &x, &y) != 3) return 0;
            if (button == 64) return HT_UP;
            if (button == 65) return HT_DOWN;
            if (button || x <= 0 || y <= 0) return 0;
            if (y == height && x <= 81) return HT_FN+1+bound ((x-1)/8, 0, 9);
            if (y == header+1 && mode == HT_MAIN) {
                for (int i = 0; i < COUNT (columns); i++)
                    if (x-1 <= marks[i]) {
                        if (!strcmp (sort_key, columns[i])) descending = !descending;
                        else sort_by (columns[i]);
                        break;
                    }
            } else if (y > header+1 && y < height && mode == HT_MAIN)
                selected = offset+y-header-2;
        }
        return 0;
    }
    return 0;
}

static void
act (int sig, int adjustment)
{
    if (readonly_mode || !visible) return;
    int tagged = 0;
    for (int i = 0; i < visible; i++) tagged |= order[i]->tagged;
    for (int i = 0; i < visible; i++) {
        Task *t = order[i], current = {0};
        if (tagged ? !t->tagged : i != selected) continue;
        if (t->gone || t->pid <= 0 || !read_task (&current, t->pid, t->group)
            || current.stat[22] != t->stat[22]) continue;
        int result = adjustment ?
            setpriority (PRIO_PROCESS, t->pid, bound (current.stat[19]+adjustment, -20, 19)) :
            kill (t->pid, sig);
        if (result < 0) snprintf (notice, sizeof notice, "%d: %s", t->pid, strerror (errno));
    }
}

static void
edit_query (int k)
{
    char *s = mode == HT_SEARCH ? query : filter;
    int len = strlen (s);
    if (k == 27) {
        if (mode == HT_FILTER) filter[0] = 0;
        mode = HT_MAIN;
        return;
    }
    if (k == '\r' || k == '\n') { mode = HT_MAIN; return; }
    if ((k == 127 || k == 8) && len) s[len-1] = 0;
    if (k == 21) *s = 0;
    if (k >= 32 && k < 127 && len < (mode == HT_SEARCH ? (int)sizeof query : (int)sizeof filter)-1) {
        s[len] = k;
        s[len+1] = 0;
    }
    if (mode == HT_FILTER) selected = offset = 0;
    else for (int i = 0; i < visible; i++) {
        int idx = (selected+i+(k == HT_FN+3)) % visible;
        if (matches (order[idx]->command, s)) { selected = idx; break; }
    }
}

static void
menu_key (int k)
{
    if (k == 27 || k == 'q' || k == HT_FN+10) { mode = HT_MAIN; return; }
    if (k == HT_UP) choice--;
    if (k == HT_DOWN) choice++;
    if (k == HT_HOME_KEY) choice = 0;
    if (k == HT_END_KEY) choice = menu_size-1;
    if (k == HT_PGUP) choice -= page;
    if (k == HT_PGDN) choice += page;
    choice = bound (choice, 0, menu_size-1);
    if (k != '\r' && k != '\n' && k != ' ') return;
    if (mode == HT_SORT) sort_by (columns[choice]);
    if (mode == HT_SIGNALS) act (choice, 0);
    if (mode == HT_USERS) {
        restrict_user = choice != 0;
        owner = user_ids[choice];
    }
    if (mode == HT_SETUP) {
        int *items[] = {&hide_kernel, &hide_threads, &short_path, &tree, &mono, &ascii};
        *items[choice] ^= 1;
        return;
    }
    mode = HT_MAIN;
}

static void
handle (int k)
{
    *notice = 0;
    if (k < 0 || k == 3) { stopped = 1; return; }
    if (!k) return;
    if (mode == HT_HELP || mode == HT_COMMAND) { mode = HT_MAIN; return; }
    if (mode == HT_SEARCH || mode == HT_FILTER) { edit_query (k); return; }
    if (mode != HT_MAIN) { menu_key (k); return; }
    Task *t = visible ? order[selected] : NULL;
    if (k >= '0' && k <= '9') {
        pid_search = (pid_search % 10000000)*10+k-'0';
        for (int i = 0; i < visible; i++) if (order[i]->pid == pid_search) selected = i;
        return;
    }
    pid_search = 0;
    if (k >= HT_UP && k <= HT_PGDN) follow = 0;
    switch (k) {
    case 'q': case HT_FN+10: stopped = 1; break;
    case HT_UP: selected--; break;
    case HT_DOWN: selected++; break;
    case HT_PGUP: selected -= page; break;
    case HT_PGDN: selected += page; break;
    case HT_HOME_KEY: selected = 0; break;
    case HT_END_KEY: selected = visible-1; break;
    case HT_LEFT: scroll_x = bound (scroll_x-5, 0, 1024); break;
    case HT_RIGHT: scroll_x = bound (scroll_x+5, 0, 1024); break;
    case 1: case '^': scroll_x = 0; break;
    case 5: case '$': if (t) scroll_x = bound (67+(int)strlen (t->command)-width, 0, 1024); break;
    case 'h': case '?': case HT_FN+1: mode = HT_HELP; break;
    case 'S': case HT_FN+2: mode = HT_SETUP; choice = 0; menu_size = COUNT (settings); break;
    case '/': case HT_FN+3: mode = HT_SEARCH; *query = 0; break;
    case '\\': case HT_FN+4: mode = HT_FILTER; break;
    case 't': case HT_FN+5: tree ^= 1; sort_by (tree ? "PID" : "PERCENT_CPU"); break;
    case '<': case '>': case HT_FN+6:
        mode = HT_SORT;
        menu_size = COUNT (columns);
        choice = 0;
        for (int i = 0; i < menu_size; i++) if (!strcmp (sort_key, columns[i])) choice = i;
        break;
    case ']': case HT_FN+7: act (0, -1); break;
    case '[': case HT_FN+8: act (0, 1); break;
    case 'k': case HT_FN+9:
        if (!readonly_mode && t) { mode = HT_SIGNALS; choice = 15; menu_size = COUNT (signals); }
        break;
    case 'u':
        mode = HT_USERS;
        menu_size = 1;
        user_names[0] = "All users";
        choice = 0;
        for (int i = 0; i < ntasks && menu_size < COUNT (user_ids); i++) {
            int j = 1;
            while (j < menu_size && user_ids[j] != tasks[i].uid) j++;
            if (j == menu_size) {
                user_ids[j] = tasks[i].uid;
                user_names[j] = tasks[i].user;
                menu_size++;
            }
        }
        break;
    case 'N': case 'M': case 'P': case 'T':
        tree = 0;
        sort_by (k == 'N' ? "PID" : k == 'M' ? "PERCENT_MEM" : k == 'T' ? "TIME" : "PERCENT_CPU");
        break;
    case 'I': descending ^= 1; break;
    case 'F': follow = !follow && t ? t->pid : 0; break;
    case 'H': hide_threads ^= 1; break;
    case 'K': hide_kernel ^= 1; break;
    case 'p': short_path ^= 1; break;
    case 'Z': paused ^= 1; break;
    case 'w': if (t) mode = HT_COMMAND; break;
    case '\t': io_view ^= 1; sort_by (io_view ? "IO_RATE" : "PERCENT_CPU"); break;
    case ' ': if (t) { t->tagged ^= 1; selected++; } break;
    case 'c':
        if (t) {
            for (int i = 0; i < ntasks; i++) {
                Task *a = tasks+i;
                for (int j = 0; a && j < ntasks; j++) {
                    if (a == t) { tasks[i].tagged = 1; break; }
                    a = lookup (tasks, ntasks, a->parent);
                }
            }
        }
        break;
    case 'U': for (int i = 0; i < ntasks; i++) tasks[i].tagged = 0; break;
    case '+': case '-': if (tree && t) t->collapsed = k == '-'; break;
    case '*': for (int i = 0; i < ntasks; i++) if (!tasks[i].up) tasks[i].collapsed ^= 1; break;
    }
}

static void
note_signal (int sig)
{
    if (sig == SIGWINCH) resized = 1;
    else stopped = sig;
}

static int
terminal_known (const char *name)
{
    if (!name || !*name || strchr (name, '/') || strlen (name) > 128) return 0;
    static const char *const terms[] = {"xterm", "screen", "tmux", "linux", "vt100",
        "vt102", "vt220", "ansi", "rxvt", "dumb", "alacritty", "foot", "konsole", "st"};
    for (int i = 0; i < COUNT (terms); i++) {
        size_t n = strlen (terms[i]);
        if (!strncmp (name, terms[i], n) && (!name[n] || name[n] == '-')) return 1;
    }
    char path[256];
    snprintf (path, sizeof path, "/usr/share/terminfo/%c/%s", *name, name);
    return access (path, R_OK) == 0;
}

static int
run_monitor (void)
{
    const char *term = getenv ("TERM");
    if (!terminal_known (term)) {
        fprintf (stderr, "Error opening terminal: %s.\n", term && *term ? term : "unknown");
        return 1;
    }
    dumb = !strcmp (term, "dumb");
    const char *locale = getenv ("LC_ALL");
    if (!locale || !*locale) locale = getenv ("LC_CTYPE");
    if (!locale || !*locale) locale = getenv ("LANG");
    if (!locale || (!strstr (locale, "UTF") && !strstr (locale, "utf"))) ascii = 1;
    hz = sysconf (_SC_CLK_TCK);
    page_kb = sysconf (_SC_PAGESIZE)/1024;
    if (hz <= 0 || page_kb <= 0 || sample () < 0) return 1;
    struct sigaction sa = {0};
    sa.sa_handler = note_signal;
    sigemptyset (&sa.sa_mask);
    sigaction (SIGWINCH, &sa, NULL);
    sigaction (SIGINT, &sa, NULL);
    sigaction (SIGHUP, &sa, NULL);
    sigaction (SIGTERM, &sa, NULL);
    sigaction (SIGQUIT, &sa, NULL);
    signal (SIGTSTP, SIG_IGN);
    struct termios old, raw;
    int tty = tcgetattr (0, &old) == 0;
    if (tty) {
        raw = old;
        raw.c_lflag &= ~(ICANON | ECHO);
        raw.c_iflag &= ~(IXON | ICRNL);
        raw.c_cc[VMIN] = 1;
        raw.c_cc[VTIME] = 0;
        if (tcsetattr (0, TCSANOW, &raw)) return 1;
    }
    if (!dumb) {
        fputs ("\033[?1049h\033[?25l\033[?7l", stdout);
        if (!no_mouse) fputs ("\033[?1006;1000h", stdout);
    }
    int frames = 0, status = 0;
    poll (NULL, 0, 75);
    double next = 0;
    while (!stopped) {
        resized = 0;
        if (seconds () >= next) {
            if (!paused && mode != HT_USERS && mode != HT_SIGNALS && sample () < 0) {
                status = 1;
                break;
            }
            frames++;
            next = seconds () + delay/10.0;
        }
        dimensions ();
        arrange ();
        render ();
        if (ferror (stdout)) { status = 1; break; }
        if (iterations && frames >= iterations) break;
        struct pollfd input = {0, POLLIN, 0};
        int wait = bound ((int)((next - seconds ())*1000)+1, 0, 10000);
        if (stopped || resized) continue;
        int rc = poll (&input, 1, wait);
        if (rc < 0 && errno != EINTR) { status = 1; break; }
        if (rc > 0) handle (read_key ());
    }
    if (tty) tcsetattr (0, TCSANOW, &old);
    if (!dumb) {
        if (!no_mouse) fputs ("\033[?1006;1000l", stdout);
        fputs ("\033[0m\033[?7h\033[?25h\033[?1049l", stdout);
    }
    return status;
}

static void
monitor (int argc, char **argv)
{
    size_t used = 0;
    for (int i = 0; i < argc && used < sizeof self_command; i++)
        used += snprintf (self_command + used, sizeof self_command - used,
                          "%s%s", i ? " " : "", argv[i]);
    sanitize (self_command);
    preferences ();
    int rc = parse ();
    if (rc < 0) rc = run_monitor ();
    if (fflush (stdout) || ferror (stdout)) rc = 1;
    _exit (rc);
}
