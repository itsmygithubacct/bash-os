/* SPDX-License-Identifier: MIT */
/* iostat: how busy the disks and the processors are.
   Written for bash-os from iostat(1), the kernel's Documentation/block/stat.rst
   and the observed behaviour of version 12.7.5. */
#include <config.h>
#include "loadables.h"
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include "bos-gnu-help.h"
#include "run-apart.h"
#include "system-stats.h"

extern char *this_command_name;

/* The columns of /sys/block/NAME/stat and /proc/diskstats. */
enum { IO_READS, IO_READS_MERGED, IO_READ_SECTORS, IO_READ_MS, IO_WRITES, IO_WRITES_MERGED,
       IO_WRITE_SECTORS, IO_WRITE_MS, IO_IN_FLIGHT, IO_BUSY_MS, IO_QUEUE_MS, IO_DISCARDS,
       IO_DISCARDS_MERGED, IO_DISCARD_SECTORS, IO_DISCARD_MS, IO_FLUSHES, IO_FLUSH_MS, IO_FIELDS };

struct io_disk {
    char *name;                         /* as in /sys/block */
    int whole;                          /* a disk and no partition */
    int asked;                          /* named on the command line */
    int parts;                          /* and its partitions, too */
    int group;                          /* -g: the group's name, without counters */
    int member;                         /* of the group that comes after it */
    int number_major, number_minor;     /* to find what is not in /sys/block */
    int seen, known;                    /* in this sample, in the one before */
    ss_count now[IO_FIELDS], before[IO_FIELDS];
    char *shown;
};

static struct {
    int cpu, disk, extended, megabytes, kilobytes, mapped, narrow, stamp, skip_first, omit_idle;
    int pretty, compact, only_groups, everything, all_parts, groups, chosen;
    int naming;                         /* the command line is being read */
    int blocks;                         /* units of 512 bytes */
    const char *other_sys;              /* -f, +f */
    int both_sys;
    char *by;                           /* -j: a folder of /dev/disk */
} io;

static struct io_disk *io_disks;
static size_t io_count, io_space;

static struct io_disk *
io_add (const char *name, int at_end)
{
    size_t at = io_count;
    if (io_count == io_space)
        io_disks = xrealloc (io_disks, (io_space = io_space ? io_space * 2 : 32) * sizeof *io_disks);
    if (!at_end)
        for (at = 0; at < io_count && strcmp (io_disks[at].name, name) < 0;)
            at++;
    else if (io_count && io_disks[io_count - 1].group && !io.naming)
        at--;                           /* found later: into the last group */
    memmove (io_disks + at + 1, io_disks + at, (io_count - at) * sizeof *io_disks);
    io_count++;
    memset (io_disks + at, 0, sizeof *io_disks);
    io_disks[at].name = savestring (name);
    io_disks[at].member = io.groups;
    return io_disks + at;
}

static struct io_disk *
io_find (const char *name)
{
    for (size_t i = 0; i < io_count; i++)
        if (!io_disks[i].group && !strcmp (io_disks[i].name, name))
            return io_disks + i;
    return NULL;
}

static int
io_exists (const char *folder, const char *name)
{
    char path[PATH_MAX];
    snprintf (path, sizeof path, "%s/%s", folder, name);
    return access (path, F_OK) == 0;
}

/* The last part of what the link FOLDER/NAME leads to, or NULL. */
static const char *
io_link (const char *folder, const char *name)
{
    static char to[PATH_MAX];
    char path[PATH_MAX];
    snprintf (path, sizeof path, "%s/%s", folder, name);
    ssize_t n = readlink (path, to, sizeof to - 1);
    if (n <= 0)
        return NULL;
    to[n] = 0;
    char *slash = strrchr (to, '/');
    return slash ? slash + 1 : to;
}

/* A disk that the user names: with or without /dev, by a link in /dev/disk
   (-j) or by the name that the device mapper has for it (-N). */
static struct io_disk *
io_choose (const char *word, int parts)
{
    char real[PATH_MAX], path[PATH_MAX + 8];
    const char *name = word, *to;
    struct stat st;
    if (io.by && (to = io_link (io.by, strrchr (word, '/') ? strrchr (word, '/') + 1 : word)))
        name = to;
    else if (io.mapped && (to = io_link ("/dev/mapper", word)))
        name = to;
    else if (strchr (word, '/') && realpath (word, real))
        name = real;
    if (!strncmp (name, "/dev/", 5))
        name += 5;
    char *own = savestring (name);
    for (char *p = own; (p = strchr (p, '/'));)
        *p = '!';
    struct io_disk *d = io_find (own);
    if (!d)
        d = io_add (own, io.groups);
    d->asked = 1;
    d->parts |= parts;
    d->whole = io_exists ("/sys/block", own);
    snprintf (path, sizeof path, "/dev/%s", name);
    if (stat (path, &st) == 0 && S_ISBLK (st.st_mode)) {
        d->number_major = (int) major (st.st_rdev);
        d->number_minor = (int) minor (st.st_rdev);
    }
    free (own);
    io.chosen = 1;
    return d;
}

static int
io_store (struct io_disk *d, const char *text)
{
    char *end;
    int n = 0;
    ss_count v[IO_FIELDS] = { 0 };
    for (; n < IO_FIELDS; n++, text = end) {
        v[n] = strtoull (text, &end, 10);
        if (end == text)
            break;
    }
    if (n < IO_IN_FLIGHT + 3)
        return -1;
    memcpy (d->now, v, sizeof v);
    d->seen = 1;
    return 0;
}

static int
io_read_file (struct io_disk *d, const char *path)
{
    char line[1024];
    FILE *f = fopen (path, "re");
    int result = -1;
    if (f) {
        if (fgets (line, sizeof line, f))
            result = io_store (d, line);
        fclose (f);
    }
    return result;
}

/* The partitions of the disk NAME are folders with a file `stat' in its own. */
static void
io_read_parts (const char *sys, const char *name)
{
    char folder[PATH_MAX], path[PATH_MAX + 300];
    snprintf (folder, sizeof folder, "%s/block/%s", sys, name);
    DIR *d = opendir (folder);
    if (!d)
        return;
    for (struct dirent *e; (e = readdir (d));) {
        snprintf (path, sizeof path, "%s/%s/stat", folder, e->d_name);
        if (*e->d_name == '.' || access (path, R_OK))
            continue;
        struct io_disk *part = io_find (e->d_name);
        if (!part)
            part = io_add (e->d_name, io.groups);
        io_read_file (part, path);
    }
    closedir (d);
}

static void
io_read_disks (const char *sys)
{
    char path[PATH_MAX];
    snprintf (path, sizeof path, "%s/block", sys);
    DIR *d = opendir (path);
    if (!d)
        return;
    for (struct dirent *e; (e = readdir (d));) {
        if (*e->d_name == '.')
            continue;
        struct io_disk *disk = io_find (e->d_name);
        if (!disk)
            disk = io_add (e->d_name, io.groups);
        disk->whole = 1;
        snprintf (path, sizeof path, "%s/block/%s/stat", sys, e->d_name);
        io_read_file (disk, path);
    }
    closedir (d);
}

/* With the partitions of all disks, the order is that of the kernel. */
static void
io_read_diskstats (void)
{
    FILE *f = fopen ("/proc/diskstats", "re");
    char *line = NULL, name[256];
    size_t space = 0;
    int used;
    if (!f)
        return;
    while (getline (&line, &space, f) > 0) {
        if (sscanf (line, "%*d %*d %255s%n", name, &used) != 1)
            continue;
        struct io_disk *d = io_find (name);
        if (!d) {
            d = io_add (name, 1);
            d->whole = io_exists ("/sys/block", name);
        }
        io_store (d, line + used);
    }
    free (line);
    fclose (f);
}

static void
io_read_chosen (const char *sys)
{
    char path[PATH_MAX];
    /* The list can grow, so go by the names that were there at first. */
    size_t n = io_count;
    char **names = xmalloc ((n + 1) * sizeof *names);
    for (size_t i = 0; i < n; i++)
        names[i] = io_disks[i].asked && !io_disks[i].group ? io_disks[i].name : NULL;
    for (size_t i = 0; i < n; i++) {
        struct io_disk *d = names[i] ? io_find (names[i]) : NULL;
        if (!d)
            continue;
        if (d->whole)
            snprintf (path, sizeof path, "%s/block/%s/stat", sys, d->name);
        else
            snprintf (path, sizeof path, "%s/dev/block/%d:%d/stat", sys, d->number_major, d->number_minor);
        io_read_file (d, path);
        if (d->parts && d->whole)
            io_read_parts (sys, names[i]);
    }
    free (names);
}

static void
io_sample (void)
{
    for (size_t i = 0; i < io_count; i++) {
        struct io_disk *d = io_disks + i;
        memcpy (d->before, d->now, sizeof d->now);
        d->known = d->seen;
        d->seen = d->group;
    }
    if (io.all_parts && !io.chosen)
        io_read_diskstats ();
    else {
        const char *folder[2] = { io.other_sys && !io.both_sys ? NULL : "/sys", io.other_sys };
        for (int i = 0; i < 2; i++)
            if (folder[i] && io.chosen)
                io_read_chosen (folder[i]);
            else if (folder[i])
                io_read_disks (folder[i]);
    }
    /* A disk that came anew, or came back with less than before. */
    for (size_t i = 0; i < io_count; i++) {
        struct io_disk *d = io_disks + i;
        if (d->group || !d->seen)
            continue;
        int again = 0;
        for (int k = 0; k < IO_FIELDS; k++)
            again |= k != IO_IN_FLIGHT && d->now[k] < d->before[k] && d->before[k] - d->now[k] > UINT_MAX / 2;
        if (!d->known || again || d->now[IO_READS] + d->now[IO_WRITES] < d->before[IO_READS] + d->before[IO_WRITES])
            memset (d->before, 0, sizeof d->before);
    }
}

/* What a row shows. */
struct io_row {
    const char *name;
    double d[IO_FIELDS], seconds, busy;
};

static double
io_share (double part, double whole)
{
    return whole > 0 ? part / whole : 0;
}

static const char *
io_show_name (struct io_disk *d)
{
    if (d->shown)
        return d->shown;
    char text[PATH_MAX + 2];
    const char *name = d->name;
    snprintf (text, sizeof text, "%s", name);
    if (d->group)
        snprintf (text, sizeof text, " %s", name);
    else if (io.mapped && !strncmp (name, "dm-", 3)) {
        char path[PATH_MAX];
        snprintf (path, sizeof path, "/sys/block/%s/dm/name", name);
        FILE *f = fopen (path, "re");
        if (f) {
            if (fgets (path, sizeof path, f) && *path && *path != '\n') {
                path[strcspn (path, "\n")] = 0;
                snprintf (text, sizeof text, "%s", path);
            }
            fclose (f);
        }
    }
    if (io.by && !d->group) {
        DIR *folder = opendir (io.by);
        const char *to;
        char best[300] = "";
        if (folder) {
            for (struct dirent *e; (e = readdir (folder));)
                if ((to = io_link (io.by, e->d_name)) && !strcmp (to, name)
                    && (!*best || strcmp (e->d_name, best) < 0))
                    snprintf (best, sizeof best, "%s", e->d_name);
            closedir (folder);
        }
        if (*best)
            snprintf (text, sizeof text, "%s", best);
    }
    for (char *p = text; (p = strchr (p, '!'));)
        *p = '/';
    return d->shown = savestring (text);
}

static void
io_size (int width, double kilobytes, double divisor)
{
    if (ss.human)
        ss_amount (width, kilobytes, "kMGTP");
    else
        ss_number (width, kilobytes / divisor);
}

/* VALUE per second. The clock counts hundredths, and dividing by those rounds halves as Debian's does. */
static double
io_rate (const struct io_row *r, double value)
{
    return value / (r->seconds * 100) * 100;
}

/* The four parts of an extended line: reads, writes, discards, the rest. */
static void
io_extended_part (const struct io_row *r, int part, double divisor)
{
    static const int first[] = { IO_READS, IO_WRITES, IO_DISCARDS };
    if (part < 3) {
        const double *v = r->d + first[part];   /* done, merged, sectors, time */
        ss_number (8, io_rate (r, v[0]));
        io_size (10, io_rate (r, v[2] / 2), divisor);
        ss_number (9, io_rate (r, v[1]));
        ss_percent (7, 100 * io_share (v[1], v[0] + v[1]), SS_LOW);
        ss_number (8, io_share (v[3], v[0]));
        io_size (9, io_share (v[2] / 2, v[0]), 1);
    } else {
        ss_number (8, io_rate (r, r->d[IO_FLUSHES]));
        ss_number (8, io_share (r->d[IO_FLUSH_MS], r->d[IO_FLUSHES]));
        ss_number (8, r->d[IO_QUEUE_MS] / r->seconds / 1000);
        ss_percent (7, r->busy, SS_HIGH);
    }
}

static void
io_row_name (const char *name, int first)
{
    if (first && !io.pretty)
        ss_item ("%-13s", name);
    else if (!first && io.pretty) {
        ss_item (" %s", name);
        putchar ('\n');
    } else if (!first)
        putchar ('\n');
}

struct io_sums {
    double all, sectors, merged, ms;
};

static struct io_sums
io_sum (const struct io_row *r)
{
    struct io_sums s;
    s.all = r->d[IO_READS] + r->d[IO_WRITES] + r->d[IO_DISCARDS];
    s.sectors = r->d[IO_READ_SECTORS] + r->d[IO_WRITE_SECTORS] + r->d[IO_DISCARD_SECTORS];
    s.merged = r->d[IO_READS_MERGED] + r->d[IO_WRITES_MERGED] + r->d[IO_DISCARDS_MERGED];
    s.ms = r->d[IO_READ_MS] + r->d[IO_WRITE_MS] + r->d[IO_DISCARD_MS];
    return s;
}

static void
io_print_row (const struct io_row *r, int part, double divisor)
{
    struct io_sums s = io_sum (r);
    io_row_name (r->name, 1);
    if (io.extended && !io.narrow) {
        if (part >= 0)
            io_extended_part (r, part, divisor);
        else
            for (int i = 0; i < 4; i++)
                io_extended_part (r, i, divisor);
    } else if (io.extended) {
        ss_number (9, io_rate (r, s.all));
        io_size (10, io_rate (r, s.sectors / 2), divisor);
        ss_number (9, io_rate (r, s.merged));
        ss_number (8, io_share (s.ms, s.all));
        io_size (9, io_share (s.sectors / 2, s.all), 1);
        ss_number (8, r->d[IO_QUEUE_MS] / r->seconds / 1000);
        ss_percent (7, r->busy, SS_HIGH);
    } else {
        double sectors[3] = { r->d[IO_READ_SECTORS], r->d[IO_WRITE_SECTORS], r->d[IO_DISCARD_SECTORS] };
        int n = 3;
        if (io.narrow)
            sectors[1] += sectors[2], n = 2;
        ss_number (9, io_rate (r, s.all));
        for (int i = 0; i < n; i++)
            io_size (13, io_rate (r, sectors[i] / 2), divisor);
        for (int i = 0; i < n; i++)
            if (ss.human)
                ss_amount (11, sectors[i] / 2, "kMGTP");
            else
                ss_whole (11, (long long) (sectors[i] / 2 / divisor));
    }
    io_row_name (r->name, 0);
}

static void
io_json_row (const struct io_row *r, double divisor)
{
    const char *unit = io.extended && io.blocks ? "sec" : io.blocks ? "Blk_" : io.megabytes ? "MB" : "kB";
    int p = ss.decimals;
    struct io_sums s = io_sum (r);
    double t = r->seconds;
    printf ("\t\t\t\t\t\t{\"disk_device\": ");
    bos_json_text (r->name, 0);
    if (io.extended && !io.narrow) {
        static const int first[] = { IO_READS, IO_WRITES, IO_DISCARDS };
        static const char letter[] = "rwd";
        const double *v[3];
        for (int i = 0; i < 3; i++)
            v[i] = r->d + first[i];
        for (int i = 0; i < 3; i++)
            printf (", \"%c/s\": %.*f", letter[i], p, v[i][0] / t);
        printf (", \"f/s\": %.*f", p, r->d[IO_FLUSHES] / t);
        for (int i = 0; i < 3; i++)
            printf (", \"%c%s/s\": %.*f", letter[i], unit, p, v[i][2] / 2 / t / divisor);
        for (int i = 0; i < 3; i++)
            printf (", \"%crqm/s\": %.*f", letter[i], p, v[i][1] / t);
        for (int i = 0; i < 3; i++)
            printf (", \"%crqm\": %.*f", letter[i], p, 100 * io_share (v[i][1], v[i][0] + v[i][1]));
        for (int i = 0; i < 3; i++)
            printf (", \"%c_await\": %.*f", letter[i], p, io_share (v[i][3], v[i][0]));
        printf (", \"f_await\": %.*f", p, io_share (r->d[IO_FLUSH_MS], r->d[IO_FLUSHES]));
        for (int i = 0; i < 3; i++)
            printf (", \"%careq-sz\": %.*f", letter[i], p, io_share (v[i][2] / 2, v[i][0]));
        printf (", \"aqu-sz\": %.*f, \"util\": %.*f}", p, r->d[IO_QUEUE_MS] / t / 1000, p, r->busy);
    } else if (io.extended)
        printf (", \"tps\": %.*f, \"%s/s\": %.*f, \"rqm/s\": %.*f, \"await\": %.*f, \"areq-sz\": %.*f, "
                "\"aqu-sz\": %.*f, \"util\": %.*f}", p, s.all / t, unit, p, s.sectors / 2 / t / divisor, p,
                s.merged / t, p, io_share (s.ms, s.all), p, io_share (s.sectors / 2, s.all), p,
                r->d[IO_QUEUE_MS] / t / 1000, p, r->busy);
    else {
        const char *names[3] = { "read", io.narrow ? "w+d" : "wrtn", "dscd" };
        double sectors[3] = { r->d[IO_READ_SECTORS], r->d[IO_WRITE_SECTORS], r->d[IO_DISCARD_SECTORS] };
        const char *line = io.blocks ? "" : "_";
        int n = 3;
        if (io.narrow)
            sectors[1] += sectors[2], n = 2;
        printf (", \"tps\": %.*f", p, s.all / t);
        for (int i = 0; i < n; i++)
            printf (", \"%s%s%s/s\": %.*f", unit, line, names[i], p, sectors[i] / 2 / t / divisor);
        for (int i = 0; i < n; i++)
            printf (", \"%s%s%s\": %lld", unit, line, names[i], (long long) (sectors[i] / 2 / divisor));
        putchar ('}');
    }
}

static void
io_heading (int part)
{
    const char *unit = io.blocks ? "Blk" : io.megabytes ? "MB" : "kB";
    char text[32];
    if (!io.pretty)
        printf ("%-13s", "Device");
    if (io.extended && !io.narrow) {
        const char *sectors = io.blocks ? "sec" : unit;
        for (int i = 0; i < 4; i++) {
            if (part >= 0 && i != part)
                continue;
            if (i == 3) {
                printf ("     f/s f_await  aqu-sz  %%util");
                continue;
            }
            char c = "rwd"[i];
            snprintf (text, sizeof text, "%c%s/s", c, sectors);
            printf ("     %c/s %9s   %crqm/s  %%%crqm %c_await %careq-sz", c, text, c, c, c, c);
        }
    } else if (io.extended) {
        snprintf (text, sizeof text, "%s/s", io.blocks ? "sec" : unit);
        printf ("      tps %9s    rqm/s   await  areq-sz  aqu-sz  %%util", text);
    } else {
        const char *names[3] = { "read", io.narrow ? "w+d" : "wrtn", "dscd" };
        int n = io.narrow ? 2 : 3;
        printf ("      tps");
        for (int i = 0; i < n; i++) {
            snprintf (text, sizeof text, "%s_%s/s", unit, names[i]);
            printf (" %12s", text);
        }
        for (int i = 0; i < n; i++) {
            snprintf (text, sizeof text, "%s_%s", unit, names[i]);
            printf (" %10s", text);
        }
    }
    printf (io.pretty ? " Device\n" : "\n");
}

/* Find the rows to show; the members of a group come before its name. */
static size_t
io_rows (struct io_row *rows, double seconds)
{
    size_t n = 0;
    struct io_row group = { 0 };
    int members = 0;
    for (size_t i = 0; i < io_count; i++) {
        struct io_disk *d = io_disks + i;
        struct io_row r = { 0 };
        int idle = 1, unused = 1;
        if (!d->seen)
            continue;
        r.seconds = seconds;
        if (d->group) {
            r = group;
            r.seconds = seconds;
            r.busy = members ? group.busy / members : 0;
            for (int k = 0; k < IO_FIELDS; k++)
                idle &= !r.d[k];
            memset (&group, 0, sizeof group);
            members = 0;
        } else {
            for (int k = 0; k < IO_FIELDS; k++) {
                if (k == IO_IN_FLIGHT)
                    continue;
                r.d[k] = (double) ss_minus (d->now[k], d->before[k]);
                unused &= !d->now[k];
            }
            idle = !(r.d[IO_READS] + r.d[IO_WRITES] + r.d[IO_DISCARDS]);
            r.busy = r.d[IO_BUSY_MS] / seconds / 10;
            if (r.busy > 100)
                r.busy = 100;
            /* A disk that was never used is only shown when asked for. */
            if (unused && !d->asked && !io.everything && !io.chosen)
                continue;
            for (int k = 0; k < IO_FIELDS && d->member; k++)
                group.d[k] += r.d[k];
            group.busy += d->member ? r.busy : 0;
            members += d->member;
            if (io.groups && io.only_groups)
                continue;
        }
        if (io.omit_idle && idle)
            continue;
        r.name = io_show_name (d);
        rows[n++] = r;
    }
    return n;
}

static void
io_print_disks (double seconds)
{
    double divisor = io.blocks ? 0.5 : io.megabytes ? 1024 : 1;
    struct io_row *rows = xmalloc ((io_count + 1) * sizeof *rows);
    size_t n = io_rows (rows, seconds);
    if (ss.json) {
        ss_json_section ("disk");
        putchar ('[');
        for (size_t i = 0; i < n; i++) {
            printf ("%s\n", i ? "," : "");
            io_json_row (rows + i, divisor);
        }
        printf ("\n\t\t\t\t\t]");
    } else {
        int parts = io.pretty && io.extended && !io.narrow ? 4 : 1;
        for (int part = 0; part < parts; part++) {
            if (part)
                putchar ('\n');
            io_heading (parts > 1 ? part : -1);
            for (size_t i = 0; i < n; i++)
                io_print_row (rows + i, parts > 1 ? part : -1, divisor);
        }
    }
    free (rows);
}

static void
io_print_cpu (const struct ss_cpu *now, const struct ss_cpu *before)
{
    static const char *const names[] = { "user", "nice", "system", "iowait", "steal", "idle" };
    double d[SS_CPU_FIELDS], whole = (double) ss_cpu_time (now, before), v[6];
    for (int i = 0; i < SS_CPU_FIELDS; i++)
        d[i] = whole > 0 ? 100 * (double) ss_minus (now->v[i], before->v[i]) / whole : 0;
    v[0] = d[SS_USER], v[1] = d[SS_NICE], v[2] = d[SS_SYSTEM] + d[SS_IRQ] + d[SS_SOFTIRQ];
    v[3] = d[SS_IOWAIT], v[4] = d[SS_STEAL], v[5] = d[SS_IDLE];
    if (ss.json) {
        ss_json_section ("avg-cpu");
        for (int i = 0; i < 6; i++)
            printf ("%s\"%s\": %.*f", i ? ", " : " {", names[i], ss.decimals, v[i]);
        putchar ('}');
        return;
    }
    printf ("avg-cpu:  %%user   %%nice %%system %%iowait  %%steal   %%idle\n       ");
    for (int i = 0; i < 6; i++)
        ss_percent (8, v[i], i == 5 ? SS_LOW : SS_HIGH);
    printf ("\n\n");
}

static void
io_print_time (void)
{
    char text[128];
    time_t now = time (NULL);
    struct tm tm;
    const char *form = getenv ("S_TIME_FORMAT");
    localtime_r (&now, &tm);
    if (form && !strcmp (form, "ISO"))
        strftime (text, sizeof text, "%Y-%m-%dT%H:%M:%S%z", &tm);
    else
        strftime (text, sizeof text, "%x %X", &tm);
    if (ss.json) {
        ss_json_section ("timestamp");
        bos_json_text (text, 0);
    } else
        puts (text);
}

static int
io_reports (void)
{
    struct ss_cpu now = { 0 }, before = { 0 };
    ss_count up_now = 0, up_before = 0;
    long left = ss.interval <= 0 ? 1 : ss.count > 0 ? ss.count : -1;
    int skip = io.skip_first && ss.interval > 0;
    ss_start_clock ();
    for (;;) {
        before = now;
        up_before = up_now;
        up_now = ss_uptime ();
        if (ss_read_cpus (&now, NULL, 0, NULL) < 0)
            return 2;
        io_sample ();
        if (skip) {
            skip = 0;
            putchar ('\n');
        } else {
            double seconds = (double) ss_minus (up_now, up_before) / 100;
            if (ss.json)
                ss_json_report ();
            if (io.stamp)
                io_print_time ();
            if (io.cpu)
                io_print_cpu (&now, &before);
            if (io.disk)
                io_print_disks (seconds > 0 ? seconds : 0.01);
            if (ss.json)
                ss_json_report_end ();
            else
                printf ("\n\n");
            if (left > 0 && !--left)
                break;
        }
        if (!ss_wait ())
            break;
    }
    ss_tail ();
    return 0;
}

static int
io_usage (void)
{
    fputs ("Usage: iostat [ options ] [ <interval> [ <count> ] ]\n"
           "Options: -c -d -h -k -m -N -s -t -V -x -y -z --compact --dec={0|1|2} --human --pretty\n"
           "  {-f|+f} <directory>, [-H] -g <group_name>, -j {ID|LABEL|PATH|UUID|...}, -o JSON,\n"
           "  -p [<device>[,...]|ALL], [<device>...|ALL]\n", stderr);
    return EXECUTION_FAILURE;
}

/* -j TYPE: /dev/disk/by-type must be there. */
static int
io_by (const char *type)
{
    char path[300];
    snprintf (path, sizeof path, "/dev/disk/by-%s", type);
    for (char *p = path; *p; p++)
        *p = (char) tolower ((unsigned char) *p);
    if (strchr (type, '/') || access (path, R_OK)) {
        fputs ("Invalid type of persistent device name\n", stderr);
        return -1;
    }
    io.by = savestring (path);
    io.pretty = 1;
    return 0;
}

static int
io_flags (const char *word)
{
    for (const char *p = word + 1; *p; p++)
        switch (*p) {
        case 'c': io.cpu = 1; break;
        case 'd': io.disk = 1; break;
        case 'h': ss.human = io.pretty = 1; break;
        case 'k': io.kilobytes = 1; break;
        case 'm': io.megabytes = 1; break;
        case 'N': io.mapped = 1; break;
        case 's': io.narrow = 1; break;
        case 't': io.stamp = 1; break;
        case 'x': io.extended = 1; break;
        case 'y': io.skip_first = 1; break;
        case 'z': io.omit_idle = 1; break;
        case 'H': io.only_groups = 1; break;
        case 'V': return 1;
        default: return -1;
        }
    return 0;
}

static int
io_main (int argc, char **argv)
{
    const char *group = NULL;
    int number, result, named = 0;
    io.naming = 1;
    for (int i = 1; i < argc; i++) {
        const char *word = argv[i], *next = argv[i + 1];
        if (!strcmp (word, "--help")) {
            if (!bos_gnu_help (this_command_name))
                builtin_help ();
            return EXECUTION_SUCCESS;
        } else if (!strcmp (word, "-p")) {
            /* The next word only belongs to it when it is no number and no option. */
            named = 1;
            if (!next || *next == '-' || isdigit ((unsigned char) *next) || !strcmp (next, "ALL")) {
                io.all_parts = 1;
                if (next && !strcmp (next, "ALL"))
                    io.everything = 1, i++;
                continue;
            }
            char *list = savestring (next), *rest = list;
            for (char *one; (one = strsep (&rest, ","));)
                if (!strcmp (one, "ALL"))
                    io.all_parts = io.everything = 1;
                else if (*one)
                    io_choose (one, 1);
            free (list);
            i++;
        } else if (!strcmp (word, "-g")) {
            if (!next)
                return io_usage ();
            if (group)
                io_add (group, 1)->group = 1;
            io.groups = 1;
            group = next;
            i++;
        } else if (!strcmp (word, "-f") || !strcmp (word, "+f")) {
            struct stat st;
            if (!next || stat (next, &st) || !S_ISDIR (st.st_mode))
                return io_usage ();
            io.other_sys = next;
            io.both_sys = *word == '+';
            i++;
        } else if (!strcmp (word, "-j")) {
            if (!next)
                return io_usage ();
            if (io_by (next) < 0)
                return EXECUTION_FAILURE;
            i++;
        } else if (!strcmp (word, "-o")) {
            if (!next || strcmp (next, "JSON"))
                return io_usage ();
            ss.json = 1;
            i++;
        } else if (!strcmp (word, "--human"))
            ss.human = 1;
        else if (!strcmp (word, "--pretty"))
            io.pretty = 1;
        else if (!strcmp (word, "--compact"))
            io.compact = 1;
        else if (!strncmp (word, "--", 2)) {
            if (!ss_decimals (word))
                return io_usage ();
        } else if (*word == '-') {
            if ((result = io_flags (word)) < 0)
                return io_usage ();
            if (result) {
                puts ("iostat (bash-os)");
                return EXECUTION_SUCCESS;
            }
        } else if (!word[strspn (word, "0123456789")]) {
            if ((number = ss_interval (word)) <= 0)
                return io_usage ();
        } else {
            named = 1;
            if (!strcmp (word, "ALL"))
                io.everything = 1;
            else
                io_choose (word, 0);
        }
    }
    if (group)
        io_add (group, 1)->group = 1;
    io.naming = 0;
    if ((io.kilobytes && io.megabytes) || (io.only_groups && !io.groups))
        return io_usage ();
    io.blocks = getenv ("POSIXLY_CORRECT") && !io.kilobytes && !io.megabytes;
    if (io.extended || (!io.cpu && !io.disk)) {
        io.cpu |= !io.disk;
        io.disk = 1;
    }
    io.disk |= named;                   /* a disk was asked for, so it is shown beside -c too */
    if (ss.json)
        ss.decimals = 2, io.narrow &= io.extended;
    if (io.everything)
        io.chosen = 0;
    ss_head (ss_processors ());
    if (!ss.json)
        putchar ('\n');
    return io_reports ();
}

static void
io_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    ss_begin ();
    memset (&io, 0, sizeof io);
    io_disks = NULL;
    io_count = io_space = 0;
    int result = io_main (argc, argv);
    fflush (stdout);
    _exit (result);
}

int
iostat_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, io_program);
}

char *iostat_doc[] = {
    "Show how busy the processors and the disks are.",
    "",
    "Without an INTERVAL, there is one report about the time since the system",
    "started. With one, a report follows every INTERVAL seconds, COUNT times or",
    "until Ctrl-C, about the time since the report before it.",
    "",
    "What to show:",
    "  -c                only the processors",
    "  -d                only the disks",
    "  -x                more about each disk: waiting times, sizes, queue",
    "  -s                fewer columns",
    "  -p [DISK,...|ALL] the partitions, too",
    "  -g NAME DISK...   a line with the sum of the DISKs; with -H, only that line",
    "  -y                leave out the first report, about the time since the start",
    "  -z                leave out disks that did nothing",
    "  -t                the time of each report",
    "",
    "How to show it:",
    "  -k, -m            in kilobytes, in megabytes",
    "  -h                with units, and the names at the end: --human --pretty",
    "  --human           with units",
    "  --pretty          the names at the end",
    "  --compact         accepted; there is always one line for a disk",
    "  --dec=N           N digits after the point: 0, 1 or 2",
    "  -N                the names that the device mapper has",
    "  -j TYPE           the names in /dev/disk/by-TYPE: id, label, path, uuid ...",
    "  -o JSON           as JSON",
    "  -f DIR, +f DIR    read DIR in place of /sys, or both",
    "",
    "      --help        show this help",
    "  -V                show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong options.",
    (char *) NULL
};

struct builtin iostat_struct = {
    "iostat", iostat_builtin, BUILTIN_ENABLED, iostat_doc,
    "iostat [-cdhkmNstxyz] [-p [DISK,...]] [-g NAME] [-o JSON] [DISK...] [INTERVAL [COUNT]]", 0
};
