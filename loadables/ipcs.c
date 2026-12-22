/* SPDX-License-Identifier: MIT */
/* ipcs: show System V message queues, shared memory and semaphores. Written
   for bash-os from ipcs(1), msgctl(2), shmctl(2), semctl(2), proc(5) and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <errno.h>
#include <grp.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"

enum { IS_QUEUE = 1, IS_SHM = 2, IS_SEM = 4, IS_ALL = 7 };
enum { IS_LIST, IS_TIME, IS_PID, IS_CREATOR, IS_LIMITS, IS_SUMMARY };
enum { IS_DEFAULT, IS_BYTES, IS_HUMAN };

/* One object; which fields count depends on its kind. */
struct is_item {
    unsigned key, mode, uid, gid, cuid, cgid;
    int id, pid1, pid2;                 /* last send and receive, or creator and last use */
    uintmax_t size, count;              /* bytes and messages, attached processes or semaphores */
    long long time1, time2, changed;
};

static WORD_LIST *is_words;
static const char *is_prog;
static int is_unit;

static void __attribute__ ((noreturn))
is_fail (const char *what)
{
    fflush (stdout);
    builtin_error ("%s: %s", what, strerror (errno));
    _exit (EXECUTION_FAILURE);
}

/* The objects of KIND, or only the one with ID; their number. */
static size_t
is_read (int kind, int id, struct is_item **out)
{
    FILE *f = fopen (kind == IS_QUEUE ? "/proc/sysvipc/msg" : kind == IS_SHM ? "/proc/sysvipc/shm"
                     : "/proc/sysvipc/sem", "re");
    char *line = NULL;
    size_t room = 0, n = 0;
    *out = NULL;
    if (!f)
        return 0;
    while (getline (&line, &room, f) > 0) {
        struct is_item i = { 0 };
        int key, ok;
        if (kind == IS_QUEUE)
            ok = sscanf (line, "%d %d %o %ju %ju %d %d %u %u %u %u %lld %lld %lld", &key, &i.id, &i.mode, &i.size,
                         &i.count, &i.pid1, &i.pid2, &i.uid, &i.gid, &i.cuid, &i.cgid, &i.time1, &i.time2,
                         &i.changed) == 14;
        else if (kind == IS_SHM)
            ok = sscanf (line, "%d %d %o %ju %d %d %ju %u %u %u %u %lld %lld %lld", &key, &i.id, &i.mode, &i.size,
                         &i.pid1, &i.pid2, &i.count, &i.uid, &i.gid, &i.cuid, &i.cgid, &i.time1, &i.time2,
                         &i.changed) == 14;
        else
            ok = sscanf (line, "%d %d %o %ju %u %u %u %u %lld %lld", &key, &i.id, &i.mode, &i.count, &i.uid, &i.gid,
                         &i.cuid, &i.cgid, &i.time1, &i.changed) == 10;
        i.key = (unsigned) key;
        /* A negative ID stands for all of them. */
        if (!ok || (id >= 0 && i.id != id))
            continue;
        *out = xrealloc (*out, (n + 1) * sizeof **out);
        (*out)[n++] = i;
    }
    free (line);
    fclose (f);
    return n;
}

static const char *
is_user (unsigned id, char space[24])
{
    struct passwd *p = getpwuid (id);
    if (p)
        return p->pw_name;
    snprintf (space, 24, "%u", id);
    return space;
}

static const char *
is_group (unsigned id, char space[24])
{
    struct group *g = getgrgid (id);
    if (g)
        return g->gr_name;
    snprintf (space, 24, "%u", id);
    return space;
}

/* N bytes with one digit after the point at most, as 4.9K. */
static const char *
is_human (uintmax_t n, char space[24])
{
    static const char units[] = "BKMGTPE";
    int u = 0;
    while (u < 6 && n >> (10 * (u + 1)))
        u++;
    uintmax_t whole = n >> (10 * u), part = u ? (n >> (10 * (u - 1))) & 1023 : 0;
    part = (part * 10 + 512) >> 10;
    if (part == 10) {
        whole++;
        part = 0;
    }
    if (part)
        snprintf (space, 24, "%ju.%ju%c", whole, part, units[u]);
    else
        snprintf (space, 24, "%ju%c", whole, units[u]);
    return space;
}

/* A size in a column WIDTH wide. */
static void
is_size (uintmax_t n, int width)
{
    char text[24], shown[32];
    if (is_unit == IS_HUMAN) {
        snprintf (shown, sizeof shown, "%6s", is_human (n, text));
        printf ("%-*s ", width, shown);
    } else
        printf ("%-*ju ", width, n);
}

/* "NAME = N", with the unit as asked for; KB: kilobytes by default. */
static void
is_amount (const char *name, uintmax_t n, uintmax_t kilo, int kb)
{
    char text[24];
    if (is_unit == IS_HUMAN)
        printf ("%s = %s\n", name, is_human (n, text));
    else if (kb && is_unit == IS_DEFAULT)
        printf ("%s (kbytes) = %ju\n", name, kilo);
    else
        printf ("%s (bytes) = %ju\n", name, n);
}

static const char *
is_time (long long when, char space[32])
{
    time_t t = (time_t) when;
    if (!when || !ctime_r (&t, space))
        strcpy (space, "Not set");
    space[strcspn (space, "\n")] = '\0';
    return space;
}

/* A time without the day of the week and the year. */
static void
is_short_time (long long when)
{
    char text[32];
    const char *s = is_time (when, text);
    printf (" %-20.16s", when ? s + 4 : s);
}

static uintmax_t
is_setting (const char *name)
{
    char path[64];
    uintmax_t n = 0;
    snprintf (path, sizeof path, "/proc/sys/kernel/%s", name);
    FILE *f = fopen (path, "re");
    if (!f || fscanf (f, "%ju", &n) != 1)
        n = 0;
    if (f)
        fclose (f);
    return n;
}

static void
is_limits (int kind)
{
    if (kind == IS_QUEUE) {
        printf ("------ Messages Limits --------\nmax queues system wide = %ju\n", is_setting ("msgmni"));
        uintmax_t n = is_setting ("msgmax");
        is_amount ("max size of message", n, 0, 0);
        n = is_setting ("msgmnb");
        is_amount ("default max size of queue", n, 0, 0);
    } else if (kind == IS_SHM) {
        uintmax_t page = (uintmax_t) sysconf (_SC_PAGESIZE), n = is_setting ("shmmax"), all = is_setting ("shmall");
        uintmax_t kilo = page / 1024 ? page / 1024 : 1;
        printf ("------ Shared Memory Limits --------\nmax number of segments = %ju\n", is_setting ("shmmni"));
        is_amount ("max seg size", n, n / 1024, 1);
        is_amount ("max total shared memory", (all > UINTMAX_MAX / page ? UINTMAX_MAX / page : all) * page,
                   (all > UINTMAX_MAX / kilo ? UINTMAX_MAX / kilo : all) * kilo, 1);
        is_amount ("min seg size", 1, 0, 0);
    } else {
        unsigned long per = 0, all = 0, calls = 0, sets = 0;
        FILE *f = fopen ("/proc/sys/kernel/sem", "re");
        if (f && fscanf (f, "%lu %lu %lu %lu", &per, &all, &calls, &sets) != 4)
            per = all = calls = sets = 0;
        if (f)
            fclose (f);
        printf ("------ Semaphore Limits --------\nmax number of arrays = %lu\nmax semaphores per array = %lu\n"
                "max semaphores system wide = %lu\nmax ops per semop call = %lu\nsemaphore max value = 32767\n",
                sets, per, all, calls);
    }
}

union is_semun { int val; struct semid_ds *buf; unsigned short *array; struct seminfo *info; };

static void
is_summary (int kind)
{
    if (kind == IS_QUEUE) {
        struct msginfo m;
        char text[24];
        memset (&m, 0, sizeof m);
        if (msgctl (0, MSG_INFO, (struct msqid_ds *) (void *) &m) < 0) {
            puts ("kernel not configured for message queues");
            return;
        }
        printf ("------ Messages Status --------\nallocated queues = %d\nused headers = %d\n", m.msgpool, m.msgmap);
        if (is_unit == IS_HUMAN)
            printf ("used space = %s\n", is_human ((uintmax_t) m.msgtql, text));
        else if (is_unit == IS_BYTES)
            printf ("used space (bytes) = %d\n", m.msgtql);
        else
            printf ("used space = %d bytes\n", m.msgtql);
    } else if (kind == IS_SHM) {
        struct shm_info s;
        memset (&s, 0, sizeof s);
        if (shmctl (0, SHM_INFO, (struct shmid_ds *) (void *) &s) < 0) {
            puts ("kernel not configured for shared memory");
            return;
        }
        printf ("------ Shared Memory Status --------\nsegments allocated %d\npages allocated %lu\npages resident  %lu\n"
                "pages swapped   %lu\nSwap performance: %lu attempts\t %lu successes\n",
                s.used_ids, (unsigned long) s.shm_tot, (unsigned long) s.shm_rss, (unsigned long) s.shm_swp,
                (unsigned long) s.swap_attempts, (unsigned long) s.swap_successes);
    } else {
        struct seminfo s;
        memset (&s, 0, sizeof s);
        if (semctl (0, 0, SEM_INFO, (union is_semun) { .info = &s }) < 0) {
            puts ("kernel not configured for semaphores");
            return;
        }
        printf ("------ Semaphore Status --------\nused arrays = %d\nallocated semaphores = %d\n", s.semusz, s.semaem);
    }
}

static void
is_heading (int kind, int what)
{
    static const char *const titles[3][4] = {
        { "Message Queues", "Message Queues Send/Recv/Change Times", "Message Queues PIDs",
          "Message Queues Creators/Owners" },
        { "Shared Memory Segments", "Shared Memory Attach/Detach/Change Times", "Shared Memory Creator/Last-op PIDs",
          "Shared Memory Segment Creators/Owners" },
        { "Semaphore Arrays", "Semaphore Operation/Change Times", NULL, "Semaphore Arrays Creators/Owners" }
    };
    static const char *const ids[] = { "msqid", "shmid", "semid" };
    int k = kind == IS_QUEUE ? 0 : kind == IS_SHM ? 1 : 2, human = is_unit == IS_HUMAN;
    printf ("------ %s --------\n", titles[k][what]);
    if (what == IS_CREATOR)
        printf ("%-10s %-10s %-10s %-10s %-10s %-10s\n", ids[k], "perms", "cuid", "cgid", "uid", "gid");
    else if (what == IS_LIST && kind == IS_QUEUE)
        printf ("%-10s %-10s %-10s %-10s %-12s %-12s\n", "key", "msqid", "owner", "perms",
                human ? "size" : "used-bytes", "messages");
    else if (what == IS_LIST && kind == IS_SHM)
        printf ("%-10s %-10s %-10s %-10s %-10s %-10s %-12s\n", "key", "shmid", "owner", "perms",
                human ? "size" : "bytes", "nattch", "status");
    else if (what == IS_LIST)
        printf ("%-10s %-10s %-10s %-10s %-10s\n", "key", "semid", "owner", "perms", "nsems");
    else if (what == IS_PID)
        printf ("%-10s %-10s %-10s %-10s\n", ids[k], "owner", kind == IS_QUEUE ? "lspid" : "cpid",
                kind == IS_QUEUE ? "lrpid" : "lpid");
    else if (kind == IS_QUEUE)
        printf ("%-8s %-10s %-20s %-20s %-20s\n", "msqid", "owner", "send", "recv", "change");
    else if (kind == IS_SHM)
        printf ("%-10s %-10s %-20s %-20s %-20s\n", "shmid", "owner", "attached", "detached", "changed");
    else
        printf ("%-8s %-10s %-26.24s %-26.24s\n", "semid", "owner", "last-op", "last-changed");
}

static void
is_table (int kind, int what)
{
    struct is_item *item;
    if (what == IS_PID && kind == IS_SEM)
        return;
    size_t n = is_read (kind, -1, &item);
    is_heading (kind, what);
    for (size_t k = 0; k < n; k++) {
        struct is_item *i = &item[k];
        char a[24], b[24], c[24], d[24], when[32];
        const char *owner = is_user (i->uid, a);
        switch (what) {
        case IS_CREATOR:
            printf ("%-10d %-10o %-10s %-10s", i->id, i->mode & 0777, is_user (i->cuid, a), is_group (i->cgid, b));
            printf (" %-10s %-10s\n", is_user (i->uid, c), is_group (i->gid, d));
            break;
        case IS_TIME:
            printf (kind == IS_SHM ? "%-10d %-10s" : "%-8d %-10s", i->id, owner);
            if (kind == IS_SEM) {
                printf ("  %-26.24s", is_time (i->time1, when));
                printf (" %-26.24s\n", is_time (i->changed, when));
            } else {
                is_short_time (i->time1);
                is_short_time (i->time2);
                is_short_time (i->changed);
                putchar ('\n');
            }
            break;
        case IS_PID:
            if (kind == IS_QUEUE)
                printf ("%-8d %-10s  %5d     %5d\n", i->id, owner, i->pid1, i->pid2);
            else
                printf ("%-10d %-10s %-10d %-10d\n", i->id, owner, i->pid1, i->pid2);
            break;
        default:
            printf ("0x%08x %-10d %-10s %-10o ", i->key, i->id, owner, i->mode & 0777);
            if (kind == IS_SEM)
                printf ("%-10ju\n", i->count);
            else {
                is_size (i->size, kind == IS_QUEUE ? 12 : 10);
                if (kind == IS_QUEUE)
                    printf ("%-12ju\n", i->count);
                else
                    printf ("%-10ju %-6s %-6s\n", i->count, i->mode & SHM_DEST ? "dest" : " ",
                            i->mode & SHM_LOCKED ? "locked" : " ");
            }
        }
    }
    free (item);
}

static void
is_sem_values (int id, uintmax_t count)
{
    static const int asks[] = { GETVAL, GETNCNT, GETZCNT, GETPID };
    printf ("%-10s %-10s %-10s %-10s %-10s\n", "semnum", "value", "ncount", "zcount", "pid");
    for (uintmax_t s = 0; s < count; s++) {
        int v[4];
        for (int k = 0; k < 4; k++)
            if ((v[k] = semctl (id, (int) s, asks[k])) < 0)
                is_fail ("semctl failed");
        printf ("%-10ju %-10d %-10d %-10d %-10d\n", s, v[0], v[1], v[2], v[3]);
    }
}

static void
is_details (int kind, int id)
{
    struct is_item *i;
    char text[32], other[24];
    if (!is_read (kind, id, &i)) {
        fflush (stdout);
        builtin_error ("id %d not found", id);
        return;
    }
    if (kind == IS_QUEUE) {
        struct msqid_ds m;
        uintmax_t most = msgctl (i->id, IPC_STAT, &m) ? is_setting ("msgmnb") : m.msg_qbytes;
        printf ("\nMessage Queue msqid=%d\nuid=%u\tgid=%u\tcuid=%u\tcgid=%u\tmode=%#o\n", id, i->uid, i->gid,
                i->cuid, i->cgid, i->mode);
        if (is_unit == IS_HUMAN)
            printf ("csize=%s\tqsize=%s", is_human (i->size, text), is_human (most, other));
        else
            printf ("cbytes=%ju\tqbytes=%ju", i->size, most);
        printf ("\tqnum=%ju\tlspid=%d\tlrpid=%d\n", i->count, i->pid1, i->pid2);
        printf ("send_time=%-26.24s\n", is_time (i->time1, text));
        printf ("rcv_time=%-26.24s\n", is_time (i->time2, text));
    } else if (kind == IS_SHM) {
        printf ("\nShared memory Segment shmid=%d\nuid=%u\tgid=%u\tcuid=%u\tcgid=%u\nmode=%#o\taccess_perms=%#o\n",
                id, i->uid, i->gid, i->cuid, i->cgid, i->mode, i->mode & 0777);
        if (is_unit == IS_HUMAN)
            printf ("size=%s", is_human (i->size, text));
        else
            printf ("bytes=%ju", i->size);
        printf ("\tlpid=%d\tcpid=%d\tnattch=%ju\n", i->pid2, i->pid1, i->count);
        printf ("att_time=%-26.24s\n", is_time (i->time1, text));
        printf ("det_time=%-26.24s\n", is_time (i->time2, text));
    } else {
        printf ("\nSemaphore Array semid=%d\nuid=%u\t gid=%u\t cuid=%u\t cgid=%u\nmode=%#o, access_perms=%#o\n",
                id, i->uid, i->gid, i->cuid, i->cgid, i->mode, i->mode & 0777);
        printf ("nsems = %ju\n", i->count);
        printf ("otime = %-26.24s\n", is_time (i->time1, text));
        printf ("ctime = %-26.24s\n", is_time (i->changed, text));
        is_sem_values (i->id, i->count);
    }
    if (kind != IS_SEM)
        printf ("change_time=%-26.24s\n", is_time (i->changed, text));
    putchar ('\n');
    free (i);
}

static void
is_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "id", BOS_REQ_ARG, 'i' }, { "queues", BOS_NO_ARG, 'q' }, { "shmems", BOS_NO_ARG, 'm' },
        { "semaphores", BOS_NO_ARG, 's' }, { "all", BOS_NO_ARG, 'a' }, { "time", BOS_NO_ARG, 't' },
        { "pid", BOS_NO_ARG, 'p' }, { "creator", BOS_NO_ARG, 'c' }, { "limits", BOS_NO_ARG, 'l' },
        { "summary", BOS_NO_ARG, 'u' }, { "human", BOS_NO_ARG, BOS_OPT_FIRST }, { "bytes", BOS_NO_ARG, 'b' },
        { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    int option, kinds = 0, what = IS_LIST, id = 0, one = 0;
    bos_getopt g;
    (void) argc;
    (void) unused;
    is_unit = IS_DEFAULT;
    bos_getopt_init (&g, is_prog, "i:qmsatpclubVh", longs, is_words);
    while ((option = bos_getopt_next (&g)) != -1)
        switch (option) {
        case 'i': {
            char *end;
            errno = 0;
            long n = strtol (g.optarg, &end, 10);
            if (end == g.optarg || *end) {
                builtin_error ("failed to parse id argument: '%s'", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            if (errno || n < INT_MIN || n > INT_MAX) {
                builtin_error ("failed to parse id argument: '%s': %s", g.optarg, strerror (ERANGE));
                _exit (EXECUTION_FAILURE);
            }
            id = (int) n;
            one = 1;
            break;
        }
        case 'a': kinds = IS_ALL; break;
        case 'q': kinds |= IS_QUEUE; break;
        case 'm': kinds |= IS_SHM; break;
        case 's': kinds |= IS_SEM; break;
        case 't': what = IS_TIME; break;
        case 'p': what = IS_PID; break;
        case 'c': what = IS_CREATOR; break;
        case 'l': what = IS_LIMITS; break;
        case 'u': what = IS_SUMMARY; break;
        case 'b': is_unit = IS_BYTES; break;
        case BOS_OPT_FIRST: is_unit = IS_HUMAN; break;
        case 'h':
            if (!bos_gnu_help ("ipcs"))
                builtin_help ();
            return;
        case 'V':
            puts ("ipcs from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    if (one) {
        if (kinds != IS_QUEUE && kinds != IS_SHM && kinds != IS_SEM) {
            builtin_error ("when using an ID, a single resource must be specified");
            _exit (EXECUTION_FAILURE);
        }
        is_details (kinds, id);
        return;
    }
    putchar ('\n');
    for (int kind = IS_QUEUE; kind <= IS_SEM; kind <<= 1)
        if (!kinds || kinds & kind) {
            if (what == IS_LIMITS)
                is_limits (kind);
            else if (what == IS_SUMMARY)
                is_summary (kind);
            else
                is_table (kind, what);
            putchar ('\n');
        }
}

int
ipcs_builtin (WORD_LIST *list)
{
    is_prog = bos_shim_prog_name ("ipcs");
    is_words = list;
    return bos_run_apart_output (list, is_main);
}

char *ipcs_doc[] = {
    "Show System V message queues, shared memory and semaphores.",
    "",
    "What to show:",
    "  -q, --queues      message queues",
    "  -m, --shmems      shared memory segments",
    "  -s, --semaphores  semaphores",
    "  -a, --all         all three, as without these options",
    "  -i, --id ID       everything about one of them, with -q, -m or -s",
    "",
    "How to show it, the last one counts:",
    "  -t, --time        times of the last uses and changes",
    "  -p, --pid         the processes that made or used them",
    "  -c, --creator     creators and owners",
    "  -l, --limits      limits of the system",
    "  -u, --summary     how much is in use",
    "      --human       sizes with a unit",
    "  -b, --bytes       sizes in bytes",
    "  -h, --help        show this help",
    "  -V, --version     show the version",
    "",
    "Exit Status:",
    "0, also when the ID does not exist, or 1 for wrong use.",
    (char *) NULL
};

struct builtin ipcs_struct = {
    "ipcs", ipcs_builtin, BUILTIN_ENABLED, ipcs_doc,
    "ipcs [-qmsa] [-tpclu] [--human | -b] | -q|-m|-s -i ID", 0
};
