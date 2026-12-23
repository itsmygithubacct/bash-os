/* SPDX-License-Identifier: MIT */
/* lsipc: the message queues, shared memory and semaphores, System V and
   POSIX. Written for bash-os from lsipc(1), sysvipc(7), proc_sysvipc(5),
   mq_overview(7), sem_overview(7) and the observed behaviour of util-linux
   2.41. */
#include <config.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <mqueue.h>
#include <pwd.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "list-options.h"
#include "human-size.h"

enum { LI_KEY, LI_ID, LI_OWNER, LI_PERMS, LI_CUID, LI_CUSER, LI_CGID, LI_CGROUP, LI_UID, LI_USER, LI_GID, LI_GROUP,
       LI_CTIME, LI_NAME, LI_MTIME, LI_SIZE, LI_NATTCH, LI_STATUS, LI_ATTACH, LI_DETACH, LI_COMMAND, LI_CPID, LI_LPID,
       LI_USEDBYTES, LI_MSGS, LI_SEND, LI_RECV, LI_LSPID, LI_LRPID, LI_NSEMS, LI_OTIME, LI_SVAL, LI_RESOURCE,
       LI_DESCRIPTION, LI_LIMIT, LI_USED, LI_USE, LI_COUNT };

/* The help is the text before the value when one object is shown. */
static const struct lo_col li_cols[LI_COUNT] = {
    { "KEY", 0, 0, "Key" }, { "ID", 0, 0, "ID" }, { "OWNER", 0, TT_RIGHT, "Owner" },
    { "PERMS", 0, TT_RIGHT, "Permissions" }, { "CUID", 0, TT_RIGHT, "Creator UID" }, { "CUSER", 0, 0, "Creator user" },
    { "CGID", 0, TT_RIGHT, "Creator GID" }, { "CGROUP", 0, 0, "Creator group" }, { "UID", 0, TT_RIGHT, "UID" },
    { "USER", 0, 0, "User name" }, { "GID", 0, TT_RIGHT, "GID" }, { "GROUP", 0, 0, "Group name" },
    { "CTIME", 0, TT_RIGHT, "Last change" }, { "NAME", 0, 0, "Name" }, { "MTIME", 0, TT_RIGHT, "Last action" },
    { "SIZE", 0, TT_RIGHT, "Segment size" }, { "NATTCH", 0, TT_RIGHT, "Attached processes" },
    { "STATUS", 0, 0, "Status" }, { "ATTACH", 0, TT_RIGHT, "Attach time" }, { "DETACH", 0, TT_RIGHT, "Detach time" },
    { "COMMAND", 0, TT_TRUNC, "Creator command" }, { "CPID", 0, TT_RIGHT, "Creator PID" },
    { "LPID", 0, TT_RIGHT, "Last user PID" }, { "USEDBYTES", 0, TT_RIGHT, "Bytes used" }, { "MSGS", 0, 0, "Messages" },
    { "SEND", 0, TT_RIGHT, "Msg sent" }, { "RECV", 0, TT_RIGHT, "Msg received" }, { "LSPID", 0, TT_RIGHT, "Msg sender" },
    { "LRPID", 0, TT_RIGHT, "Msg receiver" }, { "NSEMS", 0, TT_RIGHT, "Semaphores" },
    { "OTIME", 0, TT_RIGHT, "Last operation" }, { "SVAL", 0, TT_RIGHT, "Value" }, { "RESOURCE", 0, 0, "Resource" },
    { "DESCRIPTION", 0, 0, "Description" }, { "LIMIT", 0, TT_RIGHT, "Limit" }, { "USED", 0, TT_RIGHT, "Used" },
    { "USE%", 0, TT_RIGHT, "Use" }
};

/* The kinds, in the order in which they are shown. */
enum { LK_QUEUE, LK_PQUEUE, LK_SHM, LK_PSHM, LK_SEM, LK_PSEM, LK_COUNT, LK_ALL };
static const char li_letters[] = "qQmMsS";
#define POSIX(k) ((k) & 1)

#define END (-1)
/* What is shown of each kind: in a table, for one object, and what -t adds. */
static const signed char li_usual[LK_COUNT][16] = {
    { LI_KEY, LI_ID, LI_PERMS, LI_OWNER, LI_USEDBYTES, LI_MSGS, LI_LSPID, LI_LRPID, END },
    { LI_NAME, LI_PERMS, LI_OWNER, LI_MTIME, LI_USEDBYTES, LI_MSGS, END },
    { LI_KEY, LI_ID, LI_PERMS, LI_OWNER, LI_SIZE, LI_NATTCH, LI_STATUS, LI_CTIME, LI_CPID, LI_LPID, LI_COMMAND, END },
    { LI_NAME, LI_PERMS, LI_OWNER, LI_SIZE, LI_MTIME, END },
    { LI_KEY, LI_ID, LI_PERMS, LI_OWNER, LI_NSEMS, END },
    { LI_NAME, LI_PERMS, LI_OWNER, LI_MTIME, LI_SVAL, END }
};
static const signed char li_special[LK_COUNT][10] = {
    { LI_USEDBYTES, LI_MSGS, LI_SEND, LI_RECV, LI_LSPID, LI_LRPID, END },
    { LI_USEDBYTES, LI_MSGS, END },
    { LI_SIZE, LI_NATTCH, LI_STATUS, LI_ATTACH, LI_DETACH, LI_COMMAND, LI_CPID, LI_LPID, END },
    { LI_SIZE, END },
    { LI_NSEMS, LI_OTIME, END },
    { LI_SVAL, END }
};
static const signed char li_times[LK_COUNT][4] = {
    { LI_SEND, LI_RECV, LI_CTIME, END }, { END }, { LI_ATTACH, LI_DETACH, END }, { END }, { LI_OTIME, LI_CTIME, END }, { END }
};
static const char *const li_titles[LK_COUNT] = {
    "messages", "posix-messages", "sharedmemory", "posix-sharedmemory", "semaphores", "posix-semaphores"
};

enum { LT_NONE, LT_SHORT, LT_FULL, LT_ISO };

/* One object; what it does not have is -1 or NULL. */
typedef struct {
    int kind, id;
    unsigned key, mode;
    long long uid, gid, cuid, cgid;
    long long size, attached, cpid, lpid, messages, count, value;
    time_t changed, one, two;           /* -1: does not apply */
    const char *name;
} li_object;

static struct {
    struct tt t;
    struct bos_columns cols;
    int bytes, numeric, when, pretty, shown;
    int id;                             /* -1: any */
    const char *name;
    int kinds[LK_COUNT];
} li;

static WORD_LIST *li_words;
static const char *li_prog;

static char *
li_format (const char *format, ...)
{
    char *s = NULL;
    va_list ap;
    va_start (ap, format);
    int n = vasprintf (&s, format, ap);
    va_end (ap);
    return n < 0 ? NULL : s;
}

static char *
li_time (time_t t)
{
    char text[80];
    struct tm tm, today;
    time_t now = time (NULL);
    int how = li.when ? li.when : li.pretty ? LT_FULL : LT_SHORT;
    if (t <= 0 || !localtime_r (&t, &tm) || !localtime_r (&now, &today))
        return NULL;
    if (how == LT_FULL)
        strftime (text, sizeof text, "%a %b %e %H:%M:%S %Y", &tm);
    else if (how == LT_ISO) {
        char zone[16];
        size_t n = strftime (text, sizeof text, "%Y-%m-%dT%H:%M:%S", &tm);
        strftime (zone, sizeof zone, "%z", &tm);
        snprintf (text + n, sizeof text - n, "%.3s:%s", zone, strlen (zone) > 3 ? zone + 3 : "");
    } else
        strftime (text, sizeof text, tm.tm_year != today.tm_year ? "%Y-%b%d" : tm.tm_yday != today.tm_yday ? "%b%d" : "%H:%M",
                  &tm);
    return strdup (text);
}

static char *
li_bytes (unsigned long long n)
{
    char text[64];
    return li.bytes ? li_format ("%llu", n) : strdup (bos_human_size (n, 0, text, sizeof text));
}

static char *
li_user (long long id)
{
    struct passwd *p = getpwuid ((uid_t) id);
    return p ? strdup (p->pw_name) : li_format ("%lld", id);
}

static char *
li_group (long long id)
{
    struct group *g = getgrgid ((gid_t) id);
    return g ? strdup (g->gr_name) : li_format ("%lld", id);
}

static char *
li_command (long long pid)
{
    char path[64], text[4096];
    snprintf (path, sizeof path, "/proc/%lld/cmdline", pid);
    int fd = pid > 0 ? open (path, O_RDONLY | O_CLOEXEC) : -1;
    ssize_t n = fd < 0 ? -1 : read (fd, text, sizeof text - 1);
    if (fd >= 0)
        close (fd);
    if (n < 1)
        return NULL;
    text[n] = '\0';
    for (ssize_t i = 0; i < n - 1; i++)
        if (!text[i])
            text[i] = ' ';
    return strdup (text);
}

static char *
li_text (const li_object *o, int column)
{
    int sysv = !POSIX (o->kind), shm = o->kind == LK_SHM, queue = o->kind == LK_QUEUE;
    unsigned mode = o->mode & 0777;
    switch (column) {
    case LI_KEY: return sysv ? li_format ("0x%08x", o->key) : NULL;
    case LI_ID: return sysv ? li_format ("%d", o->id) : NULL;
    case LI_OWNER: return li_user (o->uid);
    case LI_PERMS: {
        char text[10] = "rwxrwxrwx";
        if (li.numeric)
            /* util-linux shows nothing for queues. */
            return o->kind == LK_QUEUE || o->kind == LK_PQUEUE ? NULL : li_format (mode ? "0%03o" : "0", mode);
        for (int i = 0; i < 9; i++)
            if (!(mode & (0400u >> i)))
                text[i] = '-';
        return strdup (text);
    }
    case LI_CUID: return li_format ("%lld", o->cuid);
    case LI_CUSER: return li_user (o->cuid);
    case LI_CGID: return li_format ("%lld", o->cgid);
    case LI_CGROUP: return li_group (o->cgid);
    case LI_UID: return sysv ? li_format ("%lld", o->uid) : NULL;
    case LI_USER: return sysv ? li_user (o->uid) : NULL;
    case LI_GID: return sysv ? li_format ("%lld", o->gid) : NULL;
    case LI_GROUP: return sysv ? li_group (o->gid) : NULL;
    case LI_CTIME: return sysv ? li_time (o->changed) : NULL;
    case LI_NAME: return sysv ? NULL : strdup (o->name);
    case LI_MTIME: return sysv ? NULL : li_time (o->changed);
    case LI_SIZE: return shm || o->kind == LK_PSHM ? li_bytes ((unsigned long long) o->size) : NULL;
    case LI_NATTCH: return shm ? li_format ("%lld", o->attached) : NULL;
    case LI_STATUS: {
        static const struct { unsigned bit; const char *name; } states[] = {
            { 01000, "dest" }, { 02000, "locked" }, { 04000, "hugetlb" }, { 010000, "noreserve" }
        };
        char text[48] = "";
        if (!shm)
            return NULL;
        for (int i = 0; i < 4; i++)
            if (o->mode & states[i].bit)
                sprintf (text + strlen (text), "%s%s", *text ? "," : "", states[i].name);
        return strdup (text);
    }
    case LI_ATTACH: return shm ? li_time (o->one) : NULL;
    case LI_DETACH: return shm ? li_time (o->two) : NULL;
    case LI_COMMAND: return shm ? li_command (o->cpid) : NULL;
    case LI_CPID: return shm ? li_format ("%lld", o->cpid) : NULL;
    case LI_LPID: return shm ? li_format ("%lld", o->lpid) : NULL;
    case LI_USEDBYTES: return queue || o->kind == LK_PQUEUE ? li_bytes ((unsigned long long) o->size) : NULL;
    case LI_MSGS: return queue || o->kind == LK_PQUEUE ? li_format ("%lld", o->messages) : NULL;
    case LI_SEND: return queue ? li_time (o->one) : NULL;
    case LI_RECV: return queue ? li_time (o->two) : NULL;
    case LI_LSPID: return queue ? li_format ("%lld", o->cpid) : NULL;
    case LI_LRPID: return queue ? li_format ("%lld", o->lpid) : NULL;
    case LI_NSEMS: return o->kind == LK_SEM ? li_format ("%lld", o->count) : NULL;
    case LI_OTIME: return o->kind == LK_SEM ? li_time (o->one) : NULL;
    case LI_SVAL: return o->kind == LK_PSEM ? li_format ("%lld", o->value) : NULL;
    }
    return NULL;
}

/* The single semaphores of the set ID. */
static void
li_elements (int id, long long count)
{
    static const char *const names[] = { "SEMNUM", "VALUE", "NCOUNT", "ZCOUNT", "PID", "COMMAND" };
    static const int requests[] = { 0, GETVAL, GETNCNT, GETZCNT, GETPID };
    struct tt t = { .ncols = 6, .screen = li.t.screen, .ascii = li.t.ascii };
    for (int c = 0; c < 6; c++)
        t.col[c] = (struct tt_col) { .name = names[c], .flags = TT_RIGHT };
    for (int i = 0; i < count; i++) {
        int row = tt_add (&t, -1), v = i;
        for (int c = 0; row >= 0 && c < 5; c++) {
            if (c)
                v = semctl (id, i, requests[c]);
            if (v < 0)
                break;
            t.row[row].cell[c] = li_format ("%d", v);
        }
        if (row >= 0 && v > 0)
            t.row[row].cell[5] = li_command (v);
    }
    fputs ("Elements:\n\n", stdout);
    tt_print (&t);
    tt_free (&t);
}

static void
li_show (const li_object *o)
{
    if ((li.id >= 0 && !POSIX (o->kind) && o->id != li.id) || (li.name && POSIX (o->kind) && strcmp (o->name, li.name)))
        return;
    li.shown |= 1 << o->kind;
    if (li.pretty) {
        /* Only the first object is printed. */
        if (li.pretty++ > 1)
            return;
        for (int c = 0; c < li.cols.count; c++) {
            char *s = li_text (o, li.cols.index[c]);
            if (s)
                printf ("%s:%-*s%-36s\n", li_cols[li.cols.index[c]].help, 35 - (int) strlen (li_cols[li.cols.index[c]].help),
                        "", s);
            free (s);
        }
        if (o->kind == LK_SEM)
            li_elements (o->id, o->count);
        return;
    }
    int row = tt_add (&li.t, -1);
    for (int c = 0; row >= 0 && c < li.cols.count; c++)
        li.t.row[row].cell[c] = li_text (o, li.cols.index[c]);
}

/* The next line of FILE as numbers, the first in octal where OCTAL says so. */
static int
li_numbers (FILE *f, long long *v, int octal)
{
    char *line = NULL, *p, *end;
    size_t room = 0;
    int n = 0;
    if (getline (&line, &room, f) >= 0)
        for (p = line; n < 16; p = end) {
            long long x = strtoll (p, &end, n == octal ? 8 : 10);
            if (end == p)
                break;
            v[n++] = x;
        }
    free (line);
    return n;
}

static void
li_sysv (int kind)
{
    static const char *const files[] = { "msg", NULL, "shm", NULL, "sem" };
    char path[40];
    long long v[16];
    snprintf (path, sizeof path, "/proc/sysvipc/%s", files[kind]);
    FILE *f = fopen (path, "re");
    if (!f)
        return;
    li_numbers (f, v, -1);              /* the heading */
    for (int n; !feof (f) && (n = li_numbers (f, v, 2)) >= 0;) {
        li_object o = { .kind = kind, .key = (unsigned) v[0], .id = (int) v[1], .mode = (unsigned) v[2] };
        if (kind == LK_QUEUE && n >= 14) {
            o.size = v[3], o.messages = v[4], o.cpid = v[5], o.lpid = v[6];
            o.uid = v[7], o.gid = v[8], o.cuid = v[9], o.cgid = v[10];
            o.one = (time_t) v[11], o.two = (time_t) v[12], o.changed = (time_t) v[13];
        } else if (kind == LK_SHM && n >= 14) {
            o.size = v[3], o.cpid = v[4], o.lpid = v[5], o.attached = v[6];
            o.uid = v[7], o.gid = v[8], o.cuid = v[9], o.cgid = v[10];
            o.one = (time_t) v[11], o.two = (time_t) v[12], o.changed = (time_t) v[13];
        } else if (kind == LK_SEM && n >= 10) {
            o.count = v[3], o.uid = v[4], o.gid = v[5], o.cuid = v[6], o.cgid = v[7];
            o.one = (time_t) v[8], o.changed = (time_t) v[9];
        } else
            continue;
        li_show (&o);
    }
    fclose (f);
}

static void
li_posix (int kind)
{
    const char *dir = kind == LK_PQUEUE ? "/dev/mqueue" : "/dev/shm";
    DIR *d = opendir (dir);
    if (!d)
        return;
    for (struct dirent *e; (e = readdir (d));) {
        struct stat st;
        char name[300];
        int sem = !strncmp (e->d_name, "sem.", 4), fd;
        if (!strcmp (e->d_name, ".") || !strcmp (e->d_name, "..") || (kind != LK_PQUEUE && sem != (kind == LK_PSEM))
            || fstatat (dirfd (d), e->d_name, &st, 0))
            continue;
        li_object o = { .kind = kind, .mode = (unsigned) st.st_mode, .uid = st.st_uid, .gid = st.st_gid, .cuid = st.st_uid,
                        .cgid = st.st_gid, .size = st.st_size, .changed = st.st_mtime };
        snprintf (name, sizeof name, "%s%s", kind == LK_PQUEUE ? "/" : "", e->d_name + (kind == LK_PSEM ? 4 : 0));
        o.name = name;
        if (kind == LK_PQUEUE) {
            char text[256];
            ssize_t n = 0;
            struct mq_attr a;
            fd = openat (dirfd (d), e->d_name, O_RDONLY | O_CLOEXEC);
            if (fd < 0)
                continue;
            n = read (fd, text, sizeof text - 1);
            close (fd);
            text[n > 0 ? n : 0] = '\0';
            o.size = strncmp (text, "QSIZE:", 6) ? 0 : strtoll (text + 6, NULL, 10);
            mqd_t q = mq_open (name, O_RDONLY | O_CLOEXEC);
            if (q != (mqd_t) -1) {
                if (!mq_getattr (q, &a))
                    o.messages = a.mq_curmsgs;
                mq_close (q);
            }
        } else if (kind == LK_PSEM) {
            /* The value is what the semaphore begins with. */
            unsigned value = 0;
            /* Anybody can put a link or a pipe there, which would block. */
            fd = openat (dirfd (d), e->d_name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if (fd < 0)
                continue;
            if (fstat (fd, &st) || !S_ISREG (st.st_mode)) {
                close (fd);
                continue;
            }
            if (read (fd, &value, sizeof value) > 0)
                o.value = value;
            close (fd);
        }
        li_show (&o);
    }
    closedir (d);
}

static unsigned long long
li_limit (const char *path, int nth)
{
    unsigned long long v = 0;
    FILE *f = fopen (path, "re");
    if (!f)
        return 0;
    while (nth-- >= 0 && fscanf (f, "%llu", &v) == 1)
        continue;
    fclose (f);
    return v;
}

static void
li_global (void)
{
    enum { QUEUES, PQUEUES, SEGMENTS, PAGES, SETS, SEMS, NOTHING };
#define K "/proc/sys/kernel/"
#define Q "/proc/sys/fs/mqueue/"
    static const struct { const char *name, *what, *path; int nth, kind, bytes, used; } all[] = {
        { "MSGMNI", "Number of System V message queues", K "msgmni", 0, LK_QUEUE, 0, QUEUES },
        { "MSGMAX", "Max size of System V message (bytes)", K "msgmax", 0, LK_QUEUE, 1, NOTHING },
        { "MSGMNB", "Default max size of System V queue (bytes)", K "msgmnb", 0, LK_QUEUE, 1, NOTHING },
        { "MQUMNI", "Number of POSIX message queues", Q "queues_max", 0, LK_PQUEUE, 0, PQUEUES },
        { "MQUMAX", "Max size of POSIX message (bytes)", Q "msgsize_max", 0, LK_PQUEUE, 1, NOTHING },
        { "MQUMNB", "Number of messages in POSIX message queue", Q "msg_max", 0, LK_PQUEUE, 0, NOTHING },
        { "SHMMNI", "Shared memory segments", K "shmmni", 0, LK_SHM, 0, SEGMENTS },
        { "SHMALL", "Shared memory pages", K "shmall", 0, LK_SHM, 0, PAGES },
        { "SHMMAX", "Max size of shared memory segment (bytes)", K "shmmax", 0, LK_SHM, 1, NOTHING },
        { "SHMMIN", "Min size of shared memory segment (bytes)", NULL, 0, LK_SHM, 1, NOTHING },
        { "SEMMNI", "Number of semaphore identifiers", K "sem", 3, LK_SEM, 0, SETS },
        { "SEMMNS", "Total number of semaphores", K "sem", 1, LK_SEM, 0, SEMS },
        { "SEMMSL", "Max semaphores per semaphore set.", K "sem", 0, LK_SEM, 0, NOTHING },
        { "SEMOPM", "Max number of operations per semop(2)", K "sem", 2, LK_SEM, 0, NOTHING },
        { "SEMVMX", "Semaphore max value", NULL, 0, LK_SEM, 0, NOTHING }
    };
    unsigned long long used[NOTHING] = { 0 };
    union { struct msginfo m; struct shm_info s; struct seminfo e; int *v; } info;
    union semun { int val; struct semid_ds *buf; unsigned short *array; struct seminfo *info; } arg;
    if (msgctl (0, MSG_INFO, (struct msqid_ds *) &info.m) >= 0)
        used[QUEUES] = (unsigned long long) info.m.msgpool;
    if (shmctl (0, SHM_INFO, (struct shmid_ds *) &info.s) >= 0) {
        used[SEGMENTS] = (unsigned long long) info.s.used_ids;
    }
    /* The pages that the sizes add up to. */
    long long v[16];
    FILE *f = fopen ("/proc/sysvipc/shm", "re");
    if (f) {
        for (int n; !feof (f) && (n = li_numbers (f, v, 2)) >= 0;)
            used[PAGES] += n > 3 ? (unsigned long long) v[3] : 0;
        fclose (f);
        used[PAGES] /= (unsigned long long) sysconf (_SC_PAGESIZE);
    }
    arg.info = &info.e;
    if (semctl (0, 0, SEM_INFO, arg) >= 0) {
        used[SETS] = (unsigned long long) info.e.semusz;
        used[SEMS] = (unsigned long long) info.e.semaem;
    }
    DIR *d = opendir ("/dev/mqueue");
    for (struct dirent *e; d && (e = readdir (d));)
        used[PQUEUES] += e->d_name[0] != '.';
    if (d)
        closedir (d);
    for (size_t i = 0; i < sizeof all / sizeof *all; i++) {
        if (!li.kinds[all[i].kind])
            continue;
        unsigned long long limit = all[i].path ? li_limit (all[i].path, all[i].nth) : all[i].kind == LK_SHM ? 1 : 32767;
        int row = tt_add (&li.t, -1);
        for (int c = 0; row >= 0 && c < li.cols.count; c++) {
            char *s = NULL;
            switch (li.cols.index[c]) {
            case LI_RESOURCE: s = strdup (all[i].name); break;
            case LI_DESCRIPTION: s = strdup (all[i].what); break;
            case LI_LIMIT: s = all[i].bytes ? li_bytes (limit) : li_format ("%llu", limit); break;
            case LI_USED: s = all[i].used == NOTHING ? strdup ("-") : li_format ("%llu", used[all[i].used]); break;
            case LI_USE:
                s = all[i].used == NOTHING ? strdup ("-")
                    : li_format ("%2.2f%%", limit ? (double) used[all[i].used] / (double) limit * 100 : 0.0);
                break;
            }
            li.t.row[row].cell[c] = s;
        }
    }
}

static void
li_add (const signed char *columns)
{
    for (; *columns != END && li.cols.count < TT_COLUMNS; columns++) {
        int i = 0;
        /* Of one object nothing is printed twice. */
        while (li.pretty && i < li.cols.count && li.cols.index[i] != *columns)
            i++;
        if (!li.pretty || i == li.cols.count)
            li.cols.index[li.cols.count++] = *columns;
    }
}

/* The names in LIST; those that KIND, the last one that was named, does not
   have are refused. */
static int
li_select (const char *list, int kind, int global)
{
    if (*list == '+')
        list++;
    else
        li.cols.count = 0;
    for (const char *p = list;; p++) {
        size_t n = strcspn (p, ",");
        int c = 0, known;
        if (!n)
            return -1;
        while (c < LI_COUNT && (strlen (li_cols[c].name) != n || strncasecmp (li_cols[c].name, p, n)))
            c++;
        if (c == LI_COUNT || (p[n] && !p[n + 1])) {
            builtin_error ("unknown column: %.*s", (int) (n + (p[n] && !p[n + 1])), p);
            return -1;
        }
        known = c <= LI_CTIME || (global && c >= LI_RESOURCE);
        if (!global && kind < LK_COUNT) {
            if (POSIX (kind))
                known |= c == LI_NAME || c == LI_MTIME;
            else
                for (const signed char *s = li_special[kind]; *s != END; s++)
                    known |= *s == c;
        }
        if (!known) {
            builtin_error ("column %s does not apply to the specified IPC", p);
            return -1;
        }
        if (li.cols.count == TT_COLUMNS) {
            builtin_error ("too many output columns");
            return -1;
        }
        li.cols.index[li.cols.count++] = c;
        p += n;
        if (!*p)
            return 0;
    }
}

static void
li_main (int argc, char **argv)
{
    enum { NO_HEADS = BOS_OPT_FIRST, NO_TRUNC, TIME_FORMAT };
    static const struct bos_longopt longs[] = {
        { "bytes", BOS_NO_ARG, 'b' }, { "creator", BOS_NO_ARG, 'c' }, { "export", BOS_NO_ARG, 'e' },
        { "global", BOS_NO_ARG, 'g' }, { "help", BOS_NO_ARG, 'h' }, { "id", BOS_REQ_ARG, 'i' }, { "json", BOS_NO_ARG, 'J' },
        { "list", BOS_NO_ARG, 'l' }, { "name", BOS_REQ_ARG, 'N' }, { "newline", BOS_NO_ARG, 'n' },
        { "noheadings", BOS_NO_ARG, NO_HEADS }, { "notruncate", BOS_NO_ARG, NO_TRUNC },
        { "numeric-perms", BOS_NO_ARG, 'P' }, { "output", BOS_REQ_ARG, 'o' }, { "queues", BOS_NO_ARG, 'q' },
        { "posix-mqueues", BOS_NO_ARG, 'Q' }, { "posix-semaphores", BOS_NO_ARG, 'S' }, { "posix-shmems", BOS_NO_ARG, 'M' },
        { "raw", BOS_NO_ARG, 'r' }, { "semaphores", BOS_NO_ARG, 's' }, { "shell", BOS_NO_ARG, 'y' },
        { "shmems", BOS_NO_ARG, 'm' }, { "time", BOS_NO_ARG, 't' }, { "time-format", BOS_REQ_ARG, TIME_FORMAT },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    static const signed char summary[] = { LI_RESOURCE, LI_DESCRIPTION, LI_LIMIT, LI_USED, LI_USE, END },
                             sysv_generic[] = { LI_KEY, LI_ID, LI_OWNER, LI_PERMS, LI_CUID, LI_CUSER, LI_CGID, LI_CGROUP,
                                                LI_UID, LI_USER, LI_GID, LI_GROUP, LI_CTIME, END },
                             posix_generic[] = { LI_OWNER, LI_PERMS, LI_CUID, LI_CUSER, LI_CGID, LI_CGROUP, LI_NAME, LI_MTIME,
                                                 END },
                             sysv_creator[] = { LI_CUID, LI_CGID, LI_UID, LI_GID, END },
                             posix_creator[] = { LI_CUID, LI_CGID, END };
    int option, form = 0, one = 0, extra = 0, sysv = 0, global = 0, whole = 0, last = LK_ALL, newline = 0, order[LK_COUNT],
        kinds = 0;
    const char *list = NULL;
    char *end;
    bos_getopt g;
    (void) argc;
    (void) argv;
    memset (&li, 0, sizeof li);
    li.id = -1;
    li.t.title = "";
    bos_getopt_init (&g, li_prog, "bceghi:JlmMnN:o:PqQrsStVy", longs, li_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        const char *k;
        if (option > 0 && option < 256
            && (lo_exclusive (&form, option, "Jelnr", longs) || lo_exclusive (&one, option, "Ngi", longs)
                || lo_exclusive (&extra, option, "cot", longs)))
            _exit (EXECUTION_FAILURE);
        if (option > 0 && option < 256 && strchr ("mqs", option)) {
            if (sysv && sysv != option) {
                builtin_error ("mutually exclusive arguments: --posix-shmems --posix-mqueues --posix-semaphores --shmems"
                               " --queues --semaphores");
                _exit (EXECUTION_FAILURE);
            }
            sysv = option;
        }
        if (option > 0 && option < 256 && (k = strchr (li_letters, option))) {
            last = (int) (k - li_letters);
            if (!li.kinds[last])
                order[kinds++] = last;
            li.kinds[last] = 1;
            continue;
        }
        switch (option) {
        case 'b': li.bytes = 1; break;
        case 'g': global = 1; break;
        case 'P': li.numeric = 1; break;
        case 'J': li.t.mode = TT_JSON; break;
        case 'e': li.t.mode = TT_PAIRS; break;
        case 'n': newline = 1; break;
        case 'r': li.t.mode = TT_RAW; break;
        case 'y': li.t.shell_names = 1; break;
        case 'o': list = g.optarg; break;
        case 'N': li.name = g.optarg; break;
        case 'i': {
            errno = 0;
            long v = strtol (g.optarg, &end, 10);
            if (!errno && v != (int) v)
                errno = ERANGE;
            if (errno || end == g.optarg || *end) {
                builtin_error ("failed to parse IPC identifier: '%s'%s%s", g.optarg, errno ? ": " : "",
                               errno ? strerror (errno) : "");
                _exit (EXECUTION_FAILURE);
            }
            li.id = (int) v;
            break;
        }
        case NO_HEADS: li.t.no_heads = 1; break;
        case NO_TRUNC: whole = 1; break;
        case TIME_FORMAT:
            li.when = !strcmp (g.optarg, "short") ? LT_SHORT : !strcmp (g.optarg, "full") ? LT_FULL
                      : !strcmp (g.optarg, "iso") ? LT_ISO : LT_NONE;
            if (!li.when) {
                builtin_error ("unknown time format: %s", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'c': case 't': case 'l': break;
        case 'V':
            puts ("lsipc from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lsipc"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (!kinds) {
        if (li.id >= 0 || li.name || extra == 'c' || extra == 't') {
            builtin_error ("--global is mutually exclusive with --creator, --id, --name and --time");
            _exit (EXECUTION_FAILURE);
        }
        global = 1;
        for (int i = 0; i < LK_COUNT; i++)
            li.kinds[i] = 1;
    }
    li.pretty = !global && !form && (li.id >= 0 || li.name);
    if (!list || *list == '+') {
        for (int i = 0; i < kinds; i++)
            if (li.pretty && (!extra || list)) {
                li_add (POSIX (order[i]) ? posix_generic : sysv_generic);
                li_add (li_special[order[i]]);
            } else if (order[i] == LK_SHM && extra == 't' && kinds == 1 && !global) {
                /* The command stays last. */
                li_add (li_usual[LK_SHM]);
                li.cols.count--;
                li_add (li_times[LK_SHM]);
                li.cols.index[li.cols.count++] = LI_COMMAND;
            } else
                li_add (li_usual[order[i]]);
        if (global)
            li_add (summary);
        if (extra == 'c')
            li_add (POSIX (last) ? posix_creator : sysv_creator);
        if (extra == 't')
            for (int i = 0; i < kinds; i++)
                if (order[i] != LK_SHM || kinds > 1 || global)
                    li_add (li_times[order[i]]);
    }
    if (list && li_select (list, last, global))
        _exit (EXECUTION_FAILURE);
    lo_table (&li.t, &li.cols, li_cols);
    for (int c = 0; whole && c < li.t.ncols; c++)
        li.t.col[c].flags &= ~(unsigned) TT_TRUNC;
    li.t.ascii = tt_locale_ascii ();
    li.t.screen = tt_screen ();

    int no_queues = li.kinds[LK_PQUEUE] && access ("/dev/mqueue", F_OK);
    if (no_queues)
        builtin_error ("/dev/mqueue does not seem to be mounted. Use 'mount -t mqueue none /dev/mqueue' to mount it.");
    if (global) {
        li.t.title = "ipclimits";
        li_global ();
    } else
        for (int k = 0; k < LK_COUNT; k++) {
            if (!li.kinds[k] || (k == LK_PQUEUE && no_queues))
                continue;
            if (k == LK_PQUEUE && li.name && *li.name != '/') {
                builtin_error ("mqueue name must start with '/': %s", li.name);
                continue;
            }
            if (POSIX (k))
                li_posix (k);
            else
                li_sysv (k);
            if (li.shown & 1 << k || k == LK_SEM)
                li.t.title = li_titles[k];
            if (!(li.shown & 1 << k)) {
                if (POSIX (k) && li.name)
                    builtin_error ("%s %s not found", k == LK_PSHM ? "shm" : "mqueue", li.name);
                else if (!POSIX (k) && li.id >= 0)
                    builtin_error ("id %d not found", li.id);
            }
        }
    if (li.pretty)
        return;
    if (!newline) {
        tt_print (&li.t);
        return;
    }
    /* One value a line. */
    struct tt line = li.t;
    line.mode = TT_PAIRS;
    for (int r = 0; r < li.t.nrows; r++)
        for (int c = 0; c < li.t.ncols; c++) {
            char name[40];
            const char *s = li.t.row[r].cell[c];
            tt_name (&line, c, 0, name, sizeof name);
            printf ("%s=", name);
            tt_quoted (s ? s : "");
            putchar ('\n');
        }
}

int
lsipc_builtin (WORD_LIST *list)
{
    li_prog = bos_shim_prog_name ("lsipc");
    li_words = list;
    return bos_run_apart_output (list, li_main);
}

char *lsipc_doc[] = {
    "Show message queues, shared memory and semaphores, or their limits.",
    "",
    "Without an option for a kind show the limits of the system and how much of",
    "them is used.",
    "",
    "Kinds:",
    "  -m, --shmems            shared memory of System V",
    "  -M, --posix-shmems      shared memory of POSIX, in /dev/shm",
    "  -q, --queues            message queues of System V",
    "  -Q, --posix-mqueues     message queues of POSIX, in /dev/mqueue",
    "  -s, --semaphores        semaphores of System V",
    "  -S, --posix-semaphores  semaphores of POSIX, in /dev/shm",
    "",
    "Options:",
    "  -g, --global            the limits, also of a kind",
    "  -i, --id ID             all about this object of System V",
    "  -N, --name NAME         all about this object of POSIX",
    "  -c, --creator           also who made it and who owns it",
    "  -t, --time              also when it was used",
    "      --time-format HOW   times as short, full or iso",
    "  -b, --bytes             sizes in bytes",
    "  -P, --numeric-perms     permissions as a number",
    "  -o, --output LIST       these columns",
    "  -l, --list              a table, also with -i and -N",
    "  -J, --json              print JSON",
    "  -e, --export            print NAME=\"value\" pairs",
    "  -y, --shell             names of columns that are names of variables",
    "  -n, --newline           a pair on each line",
    "  -r, --raw               print words without a table",
    "      --noheadings        print no line with the names of the columns",
    "      --notruncate        do not cut text at the width of the terminal",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin lsipc_struct = {
    "lsipc", lsipc_builtin, BUILTIN_ENABLED, lsipc_doc,
    "lsipc [-m|-M|-q|-Q|-s|-S] [-g | -i ID | -N NAME] [-ct] [-o LIST] [-JernlbPy]", 0
};
