/* SPDX-License-Identifier: MIT */
/* lslocks: the locks on files. Written for bash-os from lslocks(8),
   proc_locks(5), proc_pid_fdinfo(5) and the observed behaviour of util-linux
   2.41. */
#include <config.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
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
#include "human-size.h"
#include "mount-table.h"

enum { LL_COMMAND, LL_PID, LL_TYPE, LL_SIZE, LL_INODE, LL_DEVICE, LL_MODE, LL_M, LL_START, LL_END, LL_PATH, LL_BLOCKER,
       LL_HOLDERS, LL_COUNT };

static const struct lo_col ll_cols[LL_COUNT] = {
    { "COMMAND", 15, 0, "<string>|command of the process holding the lock" },
    { "PID", 5, TT_RIGHT | TT_NUMBER, "<integer>|PID of the process holding the lock" },
    { "TYPE", 5, TT_RIGHT, "<string>|kind of lock" },
    { "SIZE", 4, TT_RIGHT, "<string|number>|size of the lock, use <number> if --bytes is given" },
    { "INODE", 5, TT_RIGHT | TT_NUMBER, "<integer>|inode number" },
    { "MAJ:MIN", 6, 0, "<string>|major:minor device number" },
    { "MODE", 5, 0, "<string>|lock access mode" },
    { "M", 1, 0, "<boolean>|mandatory state of the lock: 0 (none), 1 (set)" },
    { "START", 10, TT_RIGHT | TT_NUMBER, "<integer>|relative byte offset of the lock" },
    { "END", 10, TT_RIGHT | TT_NUMBER, "<integer>|ending offset of the lock" },
    { "PATH", 0, TT_TRUNC, "<string>|path of the locked file" },
    { "BLOCKER", 0, TT_RIGHT | TT_NUMBER, "<integer>|PID of the process blocking the lock" },
    { "HOLDERS", 0, TT_LINES | TT_LIST, "<string>|holders of the lock" }
};

typedef struct {
    long id;
    char type[16], mode[8];
    int mandatory, blocked, pid, fd;
    dev_t device;
    uint64_t inode, start, end;
    char *path, *command;
    uint64_t size;
} ll_lock;

typedef struct { ll_lock *lock; size_t count; } ll_list;

static WORD_LIST *ll_words;
static const char *ll_prog;

/* "N: [->] TYPE ADVISORY|MANDATORY|... MODE PID MAJ:MIN:INODE START END" */
static int
ll_parse (char *line, ll_lock *l)
{
    char *w[10], *save, *end;
    int n = 0, i = 1;
    unsigned major, minor;
    memset (l, 0, sizeof *l);
    l->fd = -1;
    for (char *p = strtok_r (line, " \t\n", &save); p && n < 10; p = strtok_r (NULL, " \t\n", &save))
        w[n++] = p;
    if (n > 1 && !strcmp (w[1], "->")) {
        l->blocked = 1;
        i++;
    }
    if (n < i + 7)
        return -1;
    l->id = strtol (w[0], NULL, 10);
    snprintf (l->type, sizeof l->type, "%s", w[i]);
    l->mandatory = *w[i + 1] == 'M';
    snprintf (l->mode, sizeof l->mode, "%.6s", w[i + 2]);
    l->pid = (int) strtol (w[i + 3], NULL, 10);
    major = (unsigned) strtoul (w[i + 4], &end, 16);
    if (*end++ != ':')
        return -1;
    minor = (unsigned) strtoul (end, &end, 16);
    if (*end++ != ':')
        return -1;
    l->device = makedev (major, minor);
    l->inode = strtoull (end, NULL, 10);
    l->start = strtoull (w[i + 5], NULL, 10);
    l->end = strtoull (w[i + 6], NULL, 10);     /* 0 for EOF */
    return 0;
}

static void
ll_put (ll_list *all, const ll_lock *l)
{
    all->lock = xrealloc (all->lock, (all->count + 1) * sizeof *all->lock);
    all->lock[all->count++] = *l;
}

static char *
ll_command (int pid)
{
    char path[48], name[64] = "";
    snprintf (path, sizeof path, "/proc/%d/comm", pid);
    FILE *f = fopen (path, "re");
    if (!f)
        return NULL;
    if (!fgets (name, sizeof name, f))
        *name = '\0';
    fclose (f);
    name[strcspn (name, "\n")] = '\0';
    return strdup (name);
}

static int
ll_is_number (const char *s)
{
    return *s && !s[strspn (s, "0123456789")];
}

/* The locks of all descriptors that may be read. */
static void
ll_descriptors (ll_list *held)
{
    DIR *proc = opendir ("/proc");
    char *line = NULL;
    size_t room = 0;
    if (!proc)
        return;
    for (struct dirent *p; (p = readdir (proc));) {
        char path[300];
        char *command = NULL;
        if (!ll_is_number (p->d_name))
            continue;
        snprintf (path, sizeof path, "/proc/%s/fdinfo", p->d_name);
        DIR *fds = opendir (path);
        if (!fds)
            continue;
        for (struct dirent *e; (e = readdir (fds));) {
            int fd;
            FILE *f;
            if (!ll_is_number (e->d_name) || (fd = openat (dirfd (fds), e->d_name, O_RDONLY | O_CLOEXEC)) < 0)
                continue;
            if (!(f = fdopen (fd, "r"))) {
                close (fd);
                continue;
            }
            while (getline (&line, &room, f) >= 0) {
                ll_lock l;
                if (strncmp (line, "lock:", 5) || ll_parse (line + 5, &l))
                    continue;
                if (!command)
                    command = ll_command (atoi (p->d_name));
                l.command = command ? strdup (command) : NULL;
                l.fd = atoi (e->d_name);
                l.id = l.pid;           /* the one of the list in /proc/locks */
                l.pid = atoi (p->d_name);
                ll_put (held, &l);
            }
            fclose (f);
        }
        free (command);
        closedir (fds);
    }
    free (line);
    closedir (proc);
}

static int
ll_same (const ll_lock *l, const ll_lock *held)
{
    return l->device == held->device && l->inode == held->inode && l->start == held->start && l->end == held->end
           && l->mandatory == held->mandatory && !strcmp (l->type, held->type) && !strcmp (l->mode, held->mode);
}

/* The name and the size of the file of L among the descriptors of its process. */
static void
ll_find_file (ll_lock *l)
{
    char path[64], name[4096];
    snprintf (path, sizeof path, "/proc/%d/fd", l->pid);
    DIR *d = opendir (path);
    if (!d)
        return;
    for (struct dirent *e; !l->path && (e = readdir (d));) {
        struct stat st;
        if (!ll_is_number (e->d_name) || fstatat (dirfd (d), e->d_name, &st, 0) || st.st_ino != l->inode
            || st.st_dev != l->device)
            continue;
        ssize_t n = readlinkat (dirfd (d), e->d_name, name, sizeof name - 1);
        if (n < 1)
            continue;
        name[n] = '\0';
        l->path = strdup (name);
        l->size = (uint64_t) st.st_size;
    }
    closedir (d);
}

/* Where the device of L is mounted, for a file that cannot be found. */
static void
ll_mount_point (ll_lock *l, const struct mt_table *now)
{
    for (size_t i = now->count; i-- > 0;)
        if (makedev (now->row[i].major, now->row[i].minor) == l->device) {
            const char *t = now->row[i].target;
            if (asprintf (&l->path, "%s...", t) < 0)
                l->path = NULL;
            return;
        }
}

static void
ll_cell (char **to, const ll_lock *l, int column, const struct tt *t, int bytes, const ll_list *all, const ll_list *held)
{
    char *s = NULL, text[64];
    int n = 0;
    switch (column) {
    case LL_COMMAND: s = l->command ? strdup (l->command) : NULL; break;
    case LL_PID: n = asprintf (&s, "%d", l->pid); break;
    case LL_TYPE: s = strdup (l->type); break;
    case LL_SIZE:
        if (l->size && bytes)
            n = asprintf (&s, "%ju", (uintmax_t) l->size);
        else if (l->size)
            s = strdup (bos_human_size (l->size, 0, text, sizeof text));
        break;
    case LL_INODE: n = asprintf (&s, "%ju", (uintmax_t) l->inode); break;
    case LL_DEVICE: n = asprintf (&s, "%u:%u", major (l->device), minor (l->device)); break;
    case LL_MODE: n = asprintf (&s, "%s%s", l->mode, l->blocked ? "*" : ""); break;
    case LL_M: s = strdup (t->mode == TT_JSON ? l->mandatory ? "true" : "false" : l->mandatory ? "1" : "0"); break;
    case LL_START: n = asprintf (&s, "%ju", (uintmax_t) l->start); break;
    case LL_END: n = asprintf (&s, "%ju", (uintmax_t) l->end); break;
    case LL_PATH: s = l->path ? strdup (l->path) : NULL; break;
    case LL_BLOCKER:
        for (size_t i = 0; l->blocked && !s && n >= 0 && i < all->count; i++)
            if (all->lock[i].id == l->id && !all->lock[i].blocked)
                n = asprintf (&s, "%d", all->lock[i].pid);
        break;
    case LL_HOLDERS: {
        size_t room = 0;
        FILE *f = l->blocked ? NULL : open_memstream (&s, &room);
        for (size_t i = 0, some = 0; f && i < held->count; i++) {
            const ll_lock *h = &held->lock[i];
            if (ll_same (l, h))
                fprintf (f, "%s%d,%s,%d", some++ ? "\n" : "", h->pid, h->command ? h->command : "", h->fd);
        }
        if (f)
            fclose (f);
        break;
    }
    }
    *to = n < 0 ? NULL : s;
}

static void
ll_main (int argc, char **argv)
{
    enum { ALL_COLUMNS = BOS_OPT_FIRST };
    static const struct bos_longopt longs[] = {
        { "bytes", BOS_NO_ARG, 'b' }, { "json", BOS_NO_ARG, 'J' }, { "pid", BOS_REQ_ARG, 'p' },
        { "list-columns", BOS_NO_ARG, 'H' }, { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, ALL_COLUMNS },
        { "notruncate", BOS_NO_ARG, 'u' }, { "noheadings", BOS_NO_ARG, 'n' }, { "raw", BOS_NO_ARG, 'r' },
        { "noinaccessible", BOS_NO_ARG, 'i' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 }
    };
    struct bos_columns cols;
    struct tt t = { .title = "locks" };
    const char *list = NULL;
    int option, form = 0, bytes = 0, whole = 0, reachable = 0, pid = 0, names = 0;
    ll_list all = { 0 }, held = { 0 };
    struct mt_table now = { 0 };
    char *line = NULL, *end;
    size_t room = 0;
    bos_getopt g;
    (void) argc;
    (void) argv;
    lo_all (&cols, LL_COUNT);
    cols.count = 0;
    for (int i = 0; i <= LL_PATH; i++)
        if (i != LL_INODE && i != LL_DEVICE)
            cols.index[cols.count++] = i;
    bos_getopt_init (&g, ll_prog, "biJp:o:nruHhV", longs, ll_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        if (option > 0 && option < 256 && lo_exclusive (&form, option, "Jr", longs))
            _exit (EXECUTION_FAILURE);
        switch (option) {
        case 'b': bytes = 1; break;
        case 'i': reachable = 1; break;
        case 'J': t.mode = TT_JSON; break;
        case 'r': t.mode = TT_RAW; break;
        case 'n': t.no_heads = 1; break;
        case 'u': whole = 1; break;
        case 'H': names = 1; break;
        case 'o': list = g.optarg; break;
        case ALL_COLUMNS: lo_all (&cols, LL_COUNT); break;
        case 'p': {
            errno = 0;
            long v = strtol (g.optarg, &end, 10);
            if (!errno && v != (int) v)
                errno = ERANGE;
            if (errno || end == g.optarg || *end) {
                builtin_error ("invalid PID argument: '%s'%s%s", g.optarg, errno ? ": " : "", errno ? strerror (errno) : "");
                _exit (EXECUTION_FAILURE);
            }
            pid = (int) v;
            break;
        }
        case 'V':
            puts ("lslocks from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lslocks"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (names) {
        lo_list (&t, "lslocks", ll_cols, LL_COUNT);
        return;
    }
    if (list && lo_select (&cols, list, ll_cols, LL_COUNT))
        _exit (EXECUTION_FAILURE);

    ll_descriptors (&held);
    FILE *f = fopen ("/proc/locks", "re");
    if (!f) {
        builtin_error ("cannot open %s: %s", "/proc/locks", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    while (getline (&line, &room, f) >= 0) {
        ll_lock l;
        if (ll_parse (line, &l))
            continue;
        if (l.pid > 0)
            l.command = ll_command (l.pid);
        /* A lock of an open file has no process, and the one that made a lock
           may have ended: take the first holder. */
        for (size_t i = 0; !l.blocked && !l.command && i < held.count; i++)
            if (ll_same (&l, &held.lock[i])) {
                l.pid = held.lock[i].pid;
                l.command = strdup (held.lock[i].command ? held.lock[i].command : "");
            }
        if (!l.command)
            l.command = strdup (l.pid > 0 ? "(unknown)" : "(undefined)");
        if (l.pid > 0)
            ll_find_file (&l);
        if (!l.path) {
            if (reachable)
                continue;
            if (!now.count)
                mt_read (&now, "/proc/self/mountinfo", NULL);
            ll_mount_point (&l, &now);
        }
        ll_put (&all, &l);
    }
    fclose (f);
    lo_table (&t, &cols, ll_cols);
    for (int i = 0; i < t.ncols; i++) {
        if (cols.index[i] == LL_SIZE && bytes)
            t.col[i].flags |= TT_NUMBER;
        if (cols.index[i] == LL_M && t.mode == TT_JSON)
            t.col[i].flags |= TT_NUMBER;
        if (whole)
            t.col[i].flags &= ~(unsigned) TT_TRUNC;
    }
    t.ascii = tt_locale_ascii ();
    t.screen = tt_screen ();
    /* The last lock is the first in the table. */
    for (size_t i = all.count; i-- > 0;) {
        if (pid && all.lock[i].pid != pid)
            continue;
        int row = tt_add (&t, -1);
        for (int c = 0; row >= 0 && c < cols.count; c++)
            ll_cell (&t.row[row].cell[c], &all.lock[i], cols.index[c], &t, bytes, &all, &held);
    }
    tt_print (&t);
}

int
lslocks_builtin (WORD_LIST *list)
{
    ll_prog = bos_shim_prog_name ("lslocks");
    ll_words = list;
    return bos_run_apart_output (list, ll_main);
}

char *lslocks_doc[] = {
    "Show the locks on files and which processes hold them.",
    "",
    "A * after the mode marks a lock that a process waits for. A path that ends",
    "in ... is where the file system is mounted, for a file that is not known.",
    "",
    "Options:",
    "  -p, --pid PID         only the locks of this process",
    "  -i, --noinaccessible  leave out locks whose file is not known",
    "  -b, --bytes           sizes in bytes",
    "  -o, --output LIST     these columns; with + in front, besides the usual",
    "                        ones",
    "      --output-all      all columns",
    "  -H, --list-columns    list the columns",
    "  -u, --notruncate      do not cut text at the width of the terminal",
    "  -J, --json            print JSON",
    "  -r, --raw             print words without a table",
    "  -n, --noheadings      print no line with the names of the columns",
    "  -h, --help            show this help",
    "  -V, --version         show the version",
    "",
    "Exit Status:",
    "0, or 1 for an error.",
    (char *) NULL
};

struct builtin lslocks_struct = {
    "lslocks", lslocks_builtin, BUILTIN_ENABLED, lslocks_doc, "lslocks [-biJnru] [-p PID] [-o LIST] | -H", 0
};
