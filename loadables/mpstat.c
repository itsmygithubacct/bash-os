/* SPDX-License-Identifier: MIT */
/* mpstat: what each processor does.
   Written for bash-os from mpstat(1), proc(5) and the observed behaviour of
   version 12.7.5. */
#include <config.h>
#include "loadables.h"
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "system-stats.h"

extern char *this_command_name;

/* The columns of /proc/interrupts or /proc/softirqs. */
struct mp_table {
    int rows, space;
    char (*name)[16];
    ss_count *value;                    /* rows of one value per processor */
};

struct mp_sample {
    time_t when;
    ss_count uptime, interrupts;
    struct ss_cpu all, *cpu, *node;
    struct mp_table irq, soft;
};

static struct {
    int cpus, nodes;
    unsigned char *cpu, *node;          /* which to show; [0] is for all together */
    int cpu_given, node_given;
    int use, by_node, sum, each, soft, topology;
    int *node_of, *core_of, *socket_of;
} mp;

/* The first number in the file cpuCPU/topology/NAME. */
static int
mp_topology (int cpu, const char *name)
{
    char path[200];
    int value = 0;
    snprintf (path, sizeof path, "/sys/devices/system/cpu/cpu%d/topology/%s", cpu, name);
    FILE *f = fopen (path, "re");
    if (f) {
        if (fscanf (f, "%d", &value) != 1 || value < 0)
            value = 0;
        fclose (f);
    }
    return value;
}

static void
mp_find_nodes (void)
{
    mp.node_of = xmalloc (mp.cpus * sizeof (int));
    mp.core_of = xmalloc (mp.cpus * sizeof (int));
    mp.socket_of = xmalloc (mp.cpus * sizeof (int));
    mp.nodes = 1;
    for (int i = 0; i < mp.cpus; i++) {
        char path[200];
        mp.node_of[i] = 0;
        mp.core_of[i] = mp_topology (i, "thread_siblings_list");
        mp.socket_of[i] = mp_topology (i, "physical_package_id");
        snprintf (path, sizeof path, "/sys/devices/system/cpu/cpu%d", i);
        DIR *d = opendir (path);
        if (!d)
            continue;
        for (struct dirent *e; (e = readdir (d));)
            if (!strncmp (e->d_name, "node", 4) && isdigit ((unsigned char) e->d_name[4])) {
                unsigned long n = strtoul (e->d_name + 4, NULL, 10);
                if (n < 1024)
                    mp.node_of[i] = (int) n;
            }
        closedir (d);
        if (mp.node_of[i] >= mp.nodes)
            mp.nodes = mp.node_of[i] + 1;
    }
}

/* Both files begin with a line that names the processors that are on. A line
   can have fewer values than that. */
static void
mp_read_table (const char *path, struct mp_table *t)
{
    FILE *f = fopen (path, "re");
    char *line = NULL, *end;
    size_t space = 0;
    int *cpu = xmalloc (mp.cpus * sizeof *cpu), columns = 0;
    t->rows = 0;
    if (!f) {
        free (cpu);
        return;
    }
    if (getline (&line, &space, f) > 0)
        for (char *p = line; (p = strstr (p, "CPU")) && columns < mp.cpus; columns++) {
            cpu[columns] = (int) strtol (p + 3, &end, 10);
            p = end;
        }
    while (getline (&line, &space, f) > 0) {
        char *name = line + strspn (line, " \t"), *colon = strchr (name, ':');
        if (!colon)
            continue;
        *colon = 0;
        if (t->rows == t->space) {
            t->space = t->space ? t->space * 2 : 64;
            t->name = xrealloc (t->name, t->space * sizeof *t->name);
            t->value = xrealloc (t->value, (size_t) t->space * mp.cpus * sizeof *t->value);
        }
        ss_count *value = t->value + (size_t) t->rows * mp.cpus;
        memset (value, 0, mp.cpus * sizeof *value);
        snprintf (t->name[t->rows], sizeof *t->name, "%s", name);
        char *p = colon + 1;
        for (int i = 0; i < columns; i++, p = end) {
            ss_count n = strtoull (p, &end, 10);
            if (end == p || (*end && !isspace ((unsigned char) *end)))
                break;
            if (cpu[i] >= 0 && cpu[i] < mp.cpus)
                value[cpu[i]] = n;
        }
        t->rows++;
    }
    free (cpu);
    free (line);
    fclose (f);
}

static int
mp_read (struct mp_sample *s)
{
    if (!s->cpu) {
        s->cpu = xmalloc (mp.cpus * sizeof *s->cpu);
        s->node = xmalloc (mp.nodes * sizeof *s->node);
    }
    s->when = time (NULL);
    s->uptime = ss_uptime ();
    if (ss_read_cpus (&s->all, s->cpu, mp.cpus, &s->interrupts) < 0)
        return -1;
    if (mp.each || mp.sum)
        mp_read_table ("/proc/interrupts", &s->irq);
    if (mp.soft)
        mp_read_table ("/proc/softirqs", &s->soft);
    return 0;
}

/* What a processor did between two samples, in per cent. */
static void
mp_shares (double *out, const ss_count *d)
{
    double whole = 0;
    for (int i = SS_USER; i <= SS_STEAL; i++)
        whole += (double) d[i];
    double v[] = { (double) ss_minus (d[SS_USER], d[SS_GUEST]), (double) ss_minus (d[SS_NICE], d[SS_GUEST_NICE]),
                   (double) d[SS_SYSTEM], (double) d[SS_IOWAIT], (double) d[SS_IRQ], (double) d[SS_SOFTIRQ],
                   (double) d[SS_STEAL], (double) d[SS_GUEST], (double) d[SS_GUEST_NICE], (double) d[SS_IDLE] };
    for (int i = 0; i < 10; i++)
        out[i] = whole > 0 ? 100 * v[i] / whole : 0;
}

static void
mp_time (const char *stamp)
{
    printf ("%-11s", stamp);
}

static const char *const mp_columns[] = { "usr", "nice", "sys", "iowait", "irq", "soft", "steal", "guest",
                                          "gnice", "idle" };

static void
mp_share_row (const char *stamp, const char *kind, int number, const double *v, int *rows)
{
    char name[16] = "all";
    if (number >= 0)
        snprintf (name, sizeof name, "%d", number);
    if (ss.json) {
        printf ("%s\n\t\t\t\t\t\t{\"%s\": \"%s\"", (*rows)++ ? "," : "", kind, name);
        if (mp.topology && *kind == 'c' && number >= 0)
            printf (", \"core\": \"%d\", \"socket\": \"%d\", \"node\": \"%d\"", mp.core_of[number],
                    mp.socket_of[number], mp.node_of[number]);
        else if (mp.topology && *kind == 'c')
            printf (", \"core\": \"\", \"socket\": \"\", \"node\": \"\"");
        for (int i = 0; i < 10; i++)
            printf (", \"%s\": %.*f", mp_columns[i], ss.decimals, v[i]);
        putchar ('}');
        return;
    }
    mp_time (stamp);
    ss_item (" %4s", name);
    if (mp.topology && *kind == 'c') {
        if (number >= 0)
            ss_item (" %4d %4d %4d", mp.core_of[number], mp.socket_of[number], mp.node_of[number]);
        else
            printf ("%15s", "");
    }
    for (int i = 0; i < 10; i++)
        ss_percent (8, v[i], i == 9 ? SS_LOW : SS_HIGH);
    putchar ('\n');
}

static void
mp_share_heading (const char *stamp, const char *what)
{
    putchar ('\n');
    mp_time (stamp);
    printf (" %4s", what);
    if (mp.topology && *what == 'C')
        printf (" CORE SOCK NODE");
    for (int i = 0; i < 10; i++)
        printf ("%*s%%%s", (int) (7 - strlen (mp_columns[i])), "", mp_columns[i]);
    putchar ('\n');
}

static void
mp_print_shares (const struct mp_sample *now, const struct mp_sample *before, const char *head,
                 const char *stamp, int heading, int by_node)
{
    int units = by_node ? mp.nodes : mp.cpus, rows = 0;
    const unsigned char *show = by_node ? mp.node : mp.cpu;
    const char *kind = by_node ? "node" : "cpu";
    ss_count *sum = xmalloc ((units + 1) * SS_CPU_FIELDS * sizeof *sum);
    unsigned char *there = xmalloc (units + 1);
    int since_start = !before->uptime;
    memset (sum, 0, (units + 1) * SS_CPU_FIELDS * sizeof *sum);
    memset (there, 0, units + 1);
    for (int c = 0; c < mp.cpus; c++) {
        if (!now->cpu[c].present)
            continue;
        int at = 1 + (by_node ? mp.node_of[c] : c);
        there[0] = there[at] = 1;
        for (int k = 0; k < SS_CPU_FIELDS; k++) {
            ss_count d = before->cpu && before->cpu[c].present
                         ? ss_minus (now->cpu[c].v[k], before->cpu[c].v[k]) : now->cpu[c].v[k];
            sum[k] += d;
            sum[at * SS_CPU_FIELDS + k] += d;
        }
    }
    if (ss.json) {
        ss_json_section (by_node ? "node-load" : "cpu-load");
        putchar ('[');
    } else if (heading)
        mp_share_heading (head, by_node ? "NODE" : "CPU");
    for (int i = 0; i <= units; i++) {
        double v[10], whole = 0;
        if (!show[i] || !there[i])
            continue;
        mp_shares (v, sum + i * SS_CPU_FIELDS);
        for (int k = 0; k < 10; k++)
            whole += v[k];
        /* The clock of an idle processor can stand still. */
        int still = i && !whole && !since_start;
        if (still)
            v[9] = 100;
        mp_share_row (stamp, kind, i - 1, v, &rows);
        if (ss.json && still && !by_node)
            putchar ('\n');             /* as sysstat does */
    }
    if (ss.json)
        printf ("\n\t\t\t\t\t]");
    free (sum);
    free (there);
}

static ss_count
mp_value (const struct mp_table *t, int row, int cpu)
{
    return t->value[(size_t) row * mp.cpus + cpu];
}

/* The row of T that has the name of row ROW of OTHER, or -1. */
static int
mp_same_row (const struct mp_table *t, const struct mp_table *other, int row)
{
    if (row < t->rows && !strcmp (t->name[row], other->name[row]))
        return row;
    for (int i = 0; i < t->rows; i++)
        if (!strcmp (t->name[i], other->name[row]))
            return i;
    return -1;
}

static double
mp_rate (const struct mp_table *now, const struct mp_table *before, int row, int cpu, double seconds)
{
    int old = mp_same_row (before, now, row);
    ss_count was = old < 0 ? 0 : mp_value (before, old, cpu);
    return (double) ss_minus (mp_value (now, row, cpu), was) / seconds;
}

static void
mp_print_sum (const struct mp_sample *now, const struct mp_sample *before, const char *head,
              const char *stamp, int heading, double seconds)
{
    int rows = 0;
    if (ss.json) {
        ss_json_section ("sum-interrupts");
        putchar ('[');
    } else if (heading) {
        putchar ('\n');
        mp_time (head);
        printf ("  CPU    intr/s\n");
    }
    for (int i = 0; i <= mp.cpus; i++) {
        char name[16] = "all";
        double rate = 0;
        if (!mp.cpu[i] || (i && !now->cpu[i - 1].present))
            continue;
        if (!i)
            rate = (double) ss_minus (now->interrupts, before->interrupts) / seconds;
        else {
            snprintf (name, sizeof name, "%d", i - 1);
            for (int row = 0; row < now->irq.rows; row++)
                rate += mp_rate (&now->irq, &before->irq, row, i - 1, seconds);
        }
        if (ss.json) {
            printf ("%s\n\t\t\t\t\t\t{\"cpu\": \"%s\", \"intr\": %.*f}", rows++ ? "," : "", name, ss.decimals, rate);
            continue;
        }
        mp_time (stamp);
        ss_item (" %4s", name);
        ss_number (10, rate);
        putchar ('\n');
    }
    if (ss.json)
        printf ("\n\t\t\t\t\t]");
}

static void
mp_print_table (const struct mp_sample *now, const struct mp_sample *before, const struct mp_table *t,
                const struct mp_table *old, const char *head, const char *stamp, int heading, double seconds)
{
    int rows = 0;
    if (ss.json) {
        ss_json_section (t == &now->irq ? "individual-interrupts" : "soft-interrupts");
        putchar ('[');
    } else if (heading) {
        putchar ('\n');
        mp_time (head);
        printf ("  CPU");
        for (int i = 0; i < t->rows; i++)
            printf (" %8s/s", t->name[i]);
        putchar ('\n');
    }
    for (int c = 0; c < mp.cpus; c++) {
        if (!now->cpu[c].present || (mp.cpu_given && !mp.cpu[c + 1]))
            continue;
        if (ss.json)
            printf ("%s\n\t\t\t\t\t\t{\"cpu\": \"%d\", \"intr\": [", rows++ ? "," : "", c);
        else {
            mp_time (stamp);
            ss_item (" %4d", c);
        }
        for (int i = 0; i < t->rows; i++) {
            double rate = mp_rate (t, old, i, c, seconds);
            if (ss.json) {
                printf ("%s\n\t\t\t\t\t\t\t{\"name\": ", i ? "," : "");
                bos_json_text (t->name[i], 0);
                printf (", \"value\": %.*f}", ss.decimals, rate);
            } else
                ss_number (11, rate);
        }
        printf (ss.json ? "\n\t\t\t\t\t\t] }" : "\n");
    }
    if (ss.json)
        printf ("\n\t\t\t\t\t]");
    (void) before;
}

static void
mp_report (const struct mp_sample *now, const struct mp_sample *before, const char *head, const char *stamp,
           int heading)
{
    double seconds = (double) ss_minus (now->uptime, before->uptime) / 100;
    if (seconds <= 0)
        seconds = 0.01;
    if (ss.json) {
        ss_json_report ();
        ss_json_section ("timestamp");
        bos_json_text (stamp, 0);
    }
    if (mp.use)
        mp_print_shares (now, before, head, stamp, heading, 0);
    if (mp.by_node)
        mp_print_shares (now, before, head, stamp, heading, 1);
    if (mp.sum)
        mp_print_sum (now, before, head, stamp, heading, seconds);
    if (mp.each)
        mp_print_table (now, before, &now->irq, &before->irq, head, stamp, heading, seconds);
    if (mp.soft)
        mp_print_table (now, before, &now->soft, &before->soft, head, stamp, heading, seconds);
    if (ss.json)
        ss_json_report_end ();
}

static int
mp_reports (void)
{
    static const struct mp_sample never;
    struct mp_sample sample[3] = { { 0 } };     /* the first one, and the last two */
    int tables = mp.use + mp.by_node + mp.sum + mp.each + mp.soft, now = 1;
    int always = tables > 1 || mp.cpu_given || mp.node_given;
    long done = 0, page = ss_page ();
    char head[64], stamp[64];
    ss_start_clock ();
    if (mp_read (&sample[0]) < 0)
        return 2;
    if (ss.interval <= 0) {
        snprintf (stamp, sizeof stamp, "%s", ss_clock (sample[0].when));
        mp_report (&sample[0], &never, stamp, stamp, 1);
        ss_tail ();
        return 0;
    }
    snprintf (head, sizeof head, "%s", ss_clock (sample[0].when));
    while (ss_wait ()) {
        if (mp_read (&sample[now]) < 0)
            return 2;
        snprintf (stamp, sizeof stamp, "%s", ss_clock (sample[now].when));
        mp_report (&sample[now], &sample[done ? 3 - now : 0], head, stamp, always || done % page == 0);
        strcpy (head, stamp);
        now = 3 - now;
        if (++done == ss.count)
            break;
    }
    if (done && !ss.json)
        mp_report (&sample[3 - now], &sample[0], "Average:", "Average:", always);
    ss_tail ();
    return 0;
}

static int
mp_usage (void)
{
    fputs ("Usage: mpstat [ options ] [ <interval> [ <count> ] ]\n"
           "Options: -A -H -n -T -u -V -I {SUM|CPU|SCPU|ALL} -N {<node_list>|ALL} --dec={0|1|2}\n"
           "  -o JSON -P {<cpu_list>|ALL}\n", stderr);
    return EXECUTION_FAILURE;
}

/* A list like `0,2-4,all' or the word ALL. SHOW has an entry for `all' at
   first, and COUNT more. */
static int
mp_list (const char *text, unsigned char *show, int count)
{
    if (!strcmp (text, "ALL")) {
        memset (show, 1, count + 1);
        return 0;
    }
    char *copy = savestring (text), *rest = copy;
    int result = 0;
    for (char *one; !result && (one = strsep (&rest, ","));) {
        char *end;
        if (!strcmp (one, "all")) {
            show[0] = 1;
            continue;
        }
        if (!isdigit ((unsigned char) *one)) {
            result = -1;
            continue;
        }
        unsigned long from = strtoul (one, &end, 10), to = from;
        if (*end == '-')
            to = end[1] ? strtoul (end + 1, &end, 10) : (unsigned long) count - 1;
        if ((*end && *end != '-') || to < from || to >= (unsigned long) count)
            result = -1;
        else
            memset (show + 1 + from, 1, to - from + 1);
    }
    free (copy);
    return result;
}

static int
mp_interrupts (const char *text)
{
    char *copy = savestring (text), *rest = copy;
    int result = 0;
    for (char *one; (one = strsep (&rest, ","));)
        if (!strcmp (one, "SUM"))
            mp.sum = 1;
        else if (!strcmp (one, "CPU"))
            mp.each = 1;
        else if (!strcmp (one, "SCPU"))
            mp.soft = 1;
        else if (!strcmp (one, "ALL"))
            mp.sum = mp.each = mp.soft = 1;
        else
            result = -1;
    free (copy);
    return result;
}

static int
mp_flags (const char *word)
{
    for (const char *p = word + 1; *p; p++)
        switch (*p) {
        case 'A':
            mp.use = mp.by_node = mp.sum = mp.each = mp.soft = 1;
            if (!mp.cpu_given)
                memset (mp.cpu, 1, mp.cpus + 1);
            if (!mp.node_given)
                memset (mp.node, 1, mp.nodes + 1);
            mp.cpu_given = mp.node_given = 1;
            break;
        case 'H': break;
        case 'n': mp.by_node = 1; break;
        case 'T': mp.topology = 1; break;
        case 'u': mp.use = 1; break;
        case 'V': return 1;
        default: return -1;
        }
    return 0;
}

static int
mp_main (int argc, char **argv)
{
    int result;
    mp.cpus = ss_processors ();
    mp_find_nodes ();
    mp.cpu = xmalloc (mp.cpus + 1);
    mp.node = xmalloc (mp.nodes + 1);
    memset (mp.cpu, 0, mp.cpus + 1);
    memset (mp.node, 0, mp.nodes + 1);
    for (int i = 1; i < argc; i++) {
        const char *word = argv[i], *next = argv[i + 1];
        if (!strcmp (word, "--help")) {
            if (!bos_gnu_help (this_command_name))
                builtin_help ();
            return EXECUTION_SUCCESS;
        } else if (!strcmp (word, "-I")) {
            if (!next || mp_interrupts (next) < 0)
                return mp_usage ();
            i++;
        } else if (!strcmp (word, "-P")) {
            if (!next || mp_list (next, mp.cpu, mp.cpus) < 0)
                return mp_usage ();
            mp.cpu_given = 1;
            i++;
        } else if (!strcmp (word, "-N")) {
            if (!next || mp_list (next, mp.node, mp.nodes) < 0)
                return mp_usage ();
            mp.node_given = mp.by_node = 1;
            i++;
        } else if (!strcmp (word, "-o")) {
            if (!next || strcmp (next, "JSON"))
                return mp_usage ();
            ss.json = 1;
            i++;
        } else if (!strncmp (word, "--", 2)) {
            if (!ss_decimals (word))
                return mp_usage ();
        } else if (*word == '-') {
            if ((result = mp_flags (word)) < 0)
                return mp_usage ();
            if (result) {
                puts ("mpstat (bash-os)");
                return EXECUTION_SUCCESS;
            }
        } else if (ss_interval (word) <= 0)
            return mp_usage ();
    }
    if (!mp.by_node && !mp.sum && !mp.each && !mp.soft)
        mp.use = 1;
    if (mp.cpu_given && mp.by_node && !mp.sum && !mp.each && !mp.soft)
        mp.use = 1;
    if (!mp.cpu_given)
        mp.cpu[0] = 1;
    if (!mp.node_given)
        mp.node[0] = 1;
    if (ss.json)
        ss.decimals = 2;
    ss_head (mp.cpus);
    return ss_finish (mp_reports ());
}

static void
mp_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    ss_begin ();
    memset (&mp, 0, sizeof mp);
    int result = mp_main (argc, argv);
    fflush (stdout);
    _exit (result);
}

int
mpstat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, mp_program);
}

char *mpstat_doc[] = {
    "Show what the processors do: how much of the time goes to programs, to the",
    "system, to waiting, and how many interrupts there are.",
    "",
    "Without an INTERVAL, the report is about the time since the system started.",
    "With one, there is a report every INTERVAL seconds, COUNT times or until",
    "Ctrl-C, and the average at the end.",
    "",
    "Options:",
    "  -P LIST|ALL       these processors, as in `0,2-4,all'; ALL: each one",
    "  -u                the use of the processors, which is the default",
    "  -n                the use by NUMA node",
    "  -N LIST|ALL       these nodes",
    "  -I SUM            interrupts per second",
    "  -I CPU            the same for each source",
    "  -I SCPU           the same for each kind of software interrupt",
    "  -I ALL            these three",
    "  -A                all of the above, for each processor and node",
    "  -T                the core, socket and node of each processor",
    "  -H                accepted; processors that are off are never counted",
    "  --dec=N           N digits after the point: 0, 1 or 2",
    "  -o JSON           as JSON",
    "      --help        show this help",
    "  -V                show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong options.",
    (char *) NULL
};

struct builtin mpstat_struct = {
    "mpstat", mpstat_builtin, BUILTIN_ENABLED, mpstat_doc,
    "mpstat [-AHnTu] [-I KIND] [-P LIST] [-N LIST] [-o JSON] [INTERVAL [COUNT]]", 0
};
