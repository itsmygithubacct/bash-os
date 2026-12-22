/* SPDX-License-Identifier: MIT */
/* lslogins: what is known about the accounts. Written for bash-os from
   lslogins(1), passwd(5), shadow(5), crypt(5), utmp(5), lastlog(8) and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <shadow.h>
#include <stdarg.h>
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
#include "list-options.h"

enum { LG_USER, LG_UID, LG_GECOS, LG_HOMEDIR, LG_SHELL, LG_NOLOGIN, LG_LOCK, LG_EMPTY, LG_DENY, LG_METHOD, LG_GROUP, LG_GID,
       LG_SGROUPS, LG_SGIDS, LG_LLOGIN, LG_LTTY, LG_LHOST, LG_FLOGIN, LG_FTTY, LG_HUSHED, LG_WARN, LG_CHANGE, LG_MIN, LG_MAX,
       LG_EXPIR, LG_CONTEXT, LG_PROC, LG_COUNT };

/* The help is the text before the value when one account is shown. */
static const struct lo_col lg_cols[LG_COUNT] = {
    { "USER", 0, TT_NOEXT, "Username" }, { "UID", 0, TT_RIGHT, "UID" }, { "GECOS", 0, TT_TRUNC, "Gecos field" },
    { "HOMEDIR", 0, 0, "Home directory" }, { "SHELL", 0, 0, "Shell" }, { "NOLOGIN", 0, TT_RIGHT, "No login" },
    { "PWD-LOCK", 0, TT_RIGHT, "Password is locked" }, { "PWD-EMPTY", 0, TT_RIGHT, "Password not required (empty)" },
    { "PWD-DENY", 0, TT_RIGHT, "Login by password disabled" }, { "PWD-METHOD", 0, 0, "Password encryption method" },
    { "GROUP", 0, 0, "Primary group" }, { "GID", 0, TT_RIGHT, "GID" }, { "SUPP-GROUPS", 0, 0, "Supplementary groups" },
    { "SUPP-GIDS", 0, 0, "Supplementary group IDs" }, { "LAST-LOGIN", 0, TT_RIGHT, "Last login" },
    { "LAST-TTY", 0, 0, "Last terminal" }, { "LAST-HOSTNAME", 0, 0, "Last hostname" }, { "FAILED-LOGIN", 0, 0, "Failed login" },
    { "FAILED-TTY", 0, 0, "Failed login terminal" }, { "HUSHED", 0, TT_RIGHT, "Hushed" },
    { "PWD-WARN", 0, TT_RIGHT, "Password expiration warn interval" }, { "PWD-CHANGE", 0, TT_RIGHT, "Password changed" },
    { "PWD-MIN", 0, TT_RIGHT, "Minimum change time" }, { "PWD-MAX", 0, TT_RIGHT, "Maximum change time" },
    { "PWD-EXPIR", 0, TT_RIGHT, "Password expiration" }, { "CONTEXT", 0, 0, "Selinux context" },
    { "PROC", 0, TT_RIGHT, "Running processes" }
};

/* The records of wtmp, btmp and lastlog as Linux writes them. */
typedef struct {
    int16_t type, pad;
    int32_t pid;
    char line[32], id[4], user[32], host[256];
    int16_t termination, exit;
    int32_t session, seconds, micro;
    int32_t address[4];
    char unused[20];
} lg_record;

typedef struct { int32_t seconds; char line[32], host[256]; } lg_last;

typedef struct {
    char *name, *gecos, *home, *shell;
    uid_t uid;
    gid_t gid;
    int nologin, hushed;                /* hushed: -1 unknown */
    int shadowed, locked, empty, denied;
    const char *method;
    long warn, change, min, max, expire;
    int64_t login, failed;
    char *tty, *host, *failed_tty, *groups, *gids;
    long processes;
} lg_user;

typedef struct { lg_record *r; size_t count; } lg_log;

enum { LT_SHORT, LT_FULL, LT_ISO };

static struct {
    int when;
    lg_log wtmp, btmp;
    const char *lastlog;
    uid_t *owner;                       /* of all processes */
    size_t owners;
    char *hush;                         /* HUSHLOGIN_FILE */
} lg;

static WORD_LIST *lg_words;
static const char *lg_prog;

static char *
lg_format (const char *format, ...)
{
    char *s = NULL;
    va_list ap;
    va_start (ap, format);
    int n = vasprintf (&s, format, ap);
    va_end (ap);
    return n < 0 ? NULL : s;
}

static char *
lg_time (int64_t seconds, int day)
{
    char text[80];
    struct tm tm, today;
    time_t t = (time_t) seconds, now = time (NULL);
    if (!localtime_r (&t, &tm) || !localtime_r (&now, &today))
        return NULL;
    if (lg.when == LT_FULL)
        strftime (text, sizeof text, "%a %b %e %H:%M:%S %Y", &tm);
    else if (lg.when == LT_ISO && day)
        strftime (text, sizeof text, "%Y-%m-%d", &tm);
    else if (lg.when == LT_ISO) {
        char zone[16];
        size_t n = strftime (text, sizeof text, "%Y-%m-%dT%H:%M:%S", &tm);
        strftime (zone, sizeof zone, "%z", &tm);
        snprintf (text + n, sizeof text - n, "%.3s:%s", zone, strlen (zone) > 3 ? zone + 3 : "");
    } else
        strftime (text, sizeof text,
                  tm.tm_year != today.tm_year ? "%Y-%b%d" : tm.tm_yday != today.tm_yday ? "%b%d/%H:%M" : "%H:%M", &tm);
    return strdup (text);
}

static void
lg_read_log (lg_log *log, const char *path)
{
    struct stat st;
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0)
        return;
    if (!fstat (fd, &st) && S_ISREG (st.st_mode) && st.st_size >= (off_t) sizeof (lg_record)
        && (log->r = malloc ((size_t) st.st_size))) {
        size_t got = 0;
        ssize_t n;
        while (got < (size_t) st.st_size && (n = read (fd, (char *) log->r + got, (size_t) st.st_size - got)) > 0)
            got += (size_t) n;
        log->count = got / sizeof (lg_record);
    }
    close (fd);
}

/* The last record of NAME; TYPE 0 is any. */
static const lg_record *
lg_latest (const lg_log *log, const char *name, int type)
{
    for (size_t i = log->count; i-- > 0;)
        if ((!type || log->r[i].type == type) && !strncmp (log->r[i].user, name, sizeof log->r[i].user))
            return &log->r[i];
    return NULL;
}

/* A number or a text of login.defs. */
static char *
lg_setting (const char *name)
{
    FILE *f = fopen ("/etc/login.defs", "re");
    char *line = NULL, *value = NULL;
    size_t room = 0, n = strlen (name);
    while (f && getline (&line, &room, f) >= 0) {
        char *p = line + strspn (line, " \t");
        if (strncmp (p, name, n) || !strchr (" \t", p[n]))
            continue;
        p += n;
        p += strspn (p, " \t\"");
        p[strcspn (p, " \t\"\n")] = '\0';
        free (value);
        value = strdup (p);
    }
    if (f)
        fclose (f);
    free (line);
    return value;
}

static unsigned long
lg_limit (const char *name, unsigned long usual)
{
    char *s = lg_setting (name), *end;
    unsigned long v = s ? strtoul (s, &end, 0) : usual;
    if (s && (end == s || *end))
        v = usual;
    free (s);
    return v;
}

/* 1 for a user whom login greets with nothing, 0 if not, -1 unknown. */
static int
lg_hushed (const lg_user *u)
{
    const char *file = lg.hush ? lg.hush : ".hushlogin";
    if (*file == '/') {
        FILE *f = fopen (file, "re");
        char *line = NULL;
        size_t room = 0;
        int yes = 0;
        struct stat st;
        if (!f)
            return 0;
        if (!fstat (fileno (f), &st) && !st.st_size)
            yes = 1;
        while (!yes && getline (&line, &room, f) >= 0) {
            line[strcspn (line, "\n")] = '\0';
            yes = !strcmp (line, *line == '/' ? u->shell : u->name);
        }
        free (line);
        fclose (f);
        return yes;
    }
    char *path = lg_format ("%s/%s", u->home, file);
    int yes = path && *u->home && !access (path, F_OK) ? 1 : errno == EACCES && *u->home ? -1 : 0;
    free (path);
    return yes;
}

static void
lg_password (lg_user *u, const struct spwd *s)
{
    static const struct { const char *id, *name; } methods[] = {
        { "1", "MD5" }, { "2a", "Blowfish" }, { "2b", "bcrypt" }, { "2y", "Blowfish" }, { "3", "NT" }, { "5", "SHA-256" },
        { "6", "SHA-512" }, { "7", "scrypt" }, { "y", "yescrypt" }, { "gy", "gost-yescrypt" }
    };
    const char *p = s->sp_pwdp ? s->sp_pwdp : "", *hash = p + strspn (p, "!");
    const char *end = *hash == '$' ? strchr (hash + 1, '$') : NULL;
    u->shadowed = 1;
    u->empty = !*hash || !strcmp (hash, "*");
    u->locked = *p == '!' && (!*hash || end);
    u->denied = !u->empty && !u->locked && (*p == '!' || *p == '*');
    if (end) {
        size_t n = (size_t) (end - hash - 1);
        for (size_t i = 0; i < sizeof methods / sizeof *methods; i++)
            if (strlen (methods[i].id) == n && !strncmp (hash + 1, methods[i].id, n))
                u->method = methods[i].name;
        if (!u->method && n == 1)
            u->method = "unknown";
    }
    u->warn = s->sp_warn;
    u->change = s->sp_lstchg;
    u->min = s->sp_min;
    u->max = s->sp_max;
    u->expire = s->sp_expire;
}

/* The other groups of U. The last one takes the place of the primary one,
   which the C library puts first: that is the order util-linux shows. */
static void
lg_groups (lg_user *u)
{
    size_t names = 0, ids = 0;
    int count = 64, room;
    gid_t *g = NULL;
    do {
        room = count;
        g = xrealloc (g, (size_t) room * sizeof *g);
        if (getgrouplist (u->name, u->gid, g, &count) >= 0)
            break;
        if (count <= room)
            count = room * 2;
    } while (count <= 1 << 20);
    if (count > room)
        count = 0;
    for (int i = 0; i < count; i++)
        if (g[i] == u->gid) {
            g[i] = g[--count];
            break;
        }
    FILE *n = open_memstream (&u->groups, &names), *l = open_memstream (&u->gids, &ids);
    for (int i = 0; n && l && i < count; i++) {
        struct group *one = getgrgid (g[i]);
        if (one)
            fprintf (n, "%s%s", i ? "," : "", one->gr_name);
        else
            fprintf (n, "%s%u", i ? "," : "", (unsigned) g[i]);
        fprintf (l, "%s%u", i ? "," : "", (unsigned) g[i]);
    }
    if (n)
        fclose (n);
    if (l)
        fclose (l);
    free (g);
}

static lg_user *
lg_fill (const struct passwd *p)
{
    lg_user *u = xmalloc (sizeof *u);
    memset (u, 0, sizeof *u);
    u->name = strdup (p->pw_name);
    u->gecos = strdup (p->pw_gecos ? p->pw_gecos : "");
    u->home = strdup (p->pw_dir ? p->pw_dir : "");
    u->shell = strdup (p->pw_shell ? p->pw_shell : "");
    u->uid = p->pw_uid;
    u->gid = p->pw_gid;
    return u;
}

static void
lg_details (lg_user *u)
{
    const lg_record *r = lg_latest (&lg.wtmp, u->name, 7);
    struct spwd *s = getspnam (u->name);
    if (s)
        lg_password (u, s);
    if (r) {
        u->login = r->seconds;
        u->tty = strndup (r->line, sizeof r->line);
        u->host = strndup (r->host, sizeof r->host);
    } else {
        lg_last l;
        int fd = open (lg.lastlog, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        if (fd >= 0 && pread (fd, &l, sizeof l, (off_t) u->uid * (off_t) sizeof l) == (ssize_t) sizeof l && l.seconds) {
            u->login = l.seconds;
            u->tty = strndup (l.line, sizeof l.line);
            u->host = strndup (l.host, sizeof l.host);
        }
        if (fd >= 0)
            close (fd);
    }
    if ((r = lg_latest (&lg.btmp, u->name, 0))) {
        u->failed = r->seconds;
        u->failed_tty = strndup (r->line, sizeof r->line);
    }
    u->nologin = strstr (u->shell, "nologin") != NULL
                 || (u->uid && (!access ("/etc/nologin", F_OK) || !access ("/run/nologin", F_OK)));
    u->hushed = lg_hushed (u);
    lg_groups (u);
    for (size_t i = 0; i < lg.owners; i++)
        u->processes += lg.owner[i] == u->uid;
}

static char *
lg_text (const lg_user *u, int column, int words)
{
#define YESNO(v) strdup ((v) ? words ? "yes" : "1" : words ? "no" : "0")
    switch (column) {
    case LG_USER: return strdup (u->name);
    case LG_UID: return lg_format ("%u", (unsigned) u->uid);
    case LG_GECOS: return strdup (u->gecos);
    case LG_HOMEDIR: return strdup (u->home);
    case LG_SHELL: return strdup (u->shell);
    case LG_NOLOGIN: return YESNO (u->nologin);
    case LG_LOCK: return u->shadowed ? YESNO (u->locked) : NULL;
    case LG_EMPTY: return u->shadowed ? YESNO (u->empty) : NULL;
    case LG_DENY: return u->shadowed ? YESNO (u->denied) : NULL;
    case LG_METHOD: return u->method ? strdup (u->method) : NULL;
    case LG_GROUP: return NULL;         /* util-linux 2.41 leaves it empty */
    case LG_GID: return lg_format ("%u", (unsigned) u->gid);
    case LG_SGROUPS: return u->groups && *u->groups ? strdup (u->groups) : NULL;
    case LG_SGIDS: return u->gids && *u->gids ? strdup (u->gids) : NULL;
    case LG_LLOGIN: return u->login ? lg_time (u->login, 0) : NULL;
    case LG_LTTY: return strdup (u->tty ? u->tty : "");
    case LG_LHOST: return strdup (u->host ? u->host : "");
    case LG_FLOGIN: return u->failed ? lg_time (u->failed, 0) : NULL;
    case LG_FTTY: return u->failed_tty ? strdup (u->failed_tty) : NULL;
    case LG_HUSHED: return u->hushed < 0 ? NULL : YESNO (u->hushed);
    case LG_WARN: return u->shadowed && u->warn >= 0 ? lg_format ("%ld", u->warn) : NULL;
    case LG_CHANGE: return u->shadowed ? lg_time ((int64_t) u->change * 86400, 1) : NULL;
    case LG_MIN: return u->shadowed && u->min > 0 ? lg_format ("%ld", u->min) : NULL;
    case LG_MAX: return u->shadowed && u->max > 0 ? lg_format ("%ld", u->max) : NULL;
    case LG_EXPIR: return u->shadowed && u->expire >= 0 ? lg_time ((int64_t) u->expire * 86400, 1) : NULL;
    case LG_CONTEXT: return NULL;
    case LG_PROC: return lg_format ("%ld", u->processes);
    }
#undef YESNO
    return NULL;
}

static int
lg_order (const void *p, const void *q)
{
    const lg_user *a = *(lg_user *const *) p, *b = *(lg_user *const *) q;
    return a->uid < b->uid ? -1 : a->uid > b->uid;
}

/* Whether NAME is one of the words of LIST. */
static int
lg_listed (const char *list, const char *name)
{
    size_t n = strlen (name);
    for (const char *p = list; *p; p += strcspn (p, ","), p += *p == ',')
        if (strcspn (p, ",") == n && !strncmp (p, name, n))
            return 1;
    return 0;
}

static int
lg_uid_listed (const char *list, uid_t uid)
{
    for (const char *p = list; *p; p += strcspn (p, ","), p += *p == ',') {
        char *end;
        unsigned long v = strtoul (p, &end, 10);
        if (end != p && (*end == ',' || !*end) && v == uid)
            return 1;
    }
    return 0;
}

static int
lg_in_groups (const char *list, const char *name)
{
    struct group *g;
    int yes = 0;
    setgrent ();
    while (!yes && (g = getgrent ()))
        if (lg_listed (list, g->gr_name))
            for (char **m = g->gr_mem; m && *m; m++)
                yes |= !strcmp (*m, name);
    endgrent ();
    return yes;
}

static void
lg_owners (void)
{
    DIR *d = opendir ("/proc");
    struct stat st;
    for (struct dirent *e; d && (e = readdir (d));) {
        if (e->d_name[strspn (e->d_name, "0123456789")] || fstatat (dirfd (d), e->d_name, &st, 0))
            continue;
        if (!(lg.owners % 512))
            lg.owner = xrealloc (lg.owner, (lg.owners + 512) * sizeof *lg.owner);
        lg.owner[lg.owners++] = st.st_uid;
    }
    if (d)
        closedir (d);
}

static void
lg_add (struct bos_columns *cols, const signed char *more)
{
    for (; *more >= 0 && cols->count < TT_COLUMNS; more++)
        cols->index[cols->count++] = *more;
}

static void
lg_one (const char *name, const struct bos_columns *chosen, int all)
{
    static const signed char usual[] = {
        LG_USER, LG_UID, LG_GECOS, LG_HOMEDIR, LG_SHELL, LG_NOLOGIN, LG_LOCK, LG_EMPTY, LG_DENY, LG_METHOD, LG_GROUP, LG_GID,
        LG_SGROUPS, LG_SGIDS, LG_LLOGIN, LG_LTTY, LG_LHOST, LG_FLOGIN, LG_FTTY, LG_HUSHED, LG_WARN, LG_CHANGE, LG_MIN, LG_MAX,
        LG_EXPIR, LG_CONTEXT, LG_PROC, -1
    };
    struct passwd *p = getpwnam (name);
    struct bos_columns cols = *chosen;
    char *end;
    int number = !*name;
    if (!p && *name) {
        errno = 0;
        unsigned long id = strtoul (name, &end, 0);
        number = !errno && end != name && !*end;
        if (number)
            p = getpwuid ((uid_t) id);
    }
    /* A number that nobody has is no error in util-linux. */
    if (!p && number) {
        fputs ("\nLast logs:\n\n", stdout);
        return;
    }
    if (!p) {
        builtin_error ("cannot found '%s'", name);
        _exit (EXECUTION_FAILURE);
    }
    lg_user *u = lg_fill (p);
    lg_details (u);
    if (all) {
        cols.count = 0;
        lg_add (&cols, usual);
    }
    for (int c = 0; c < cols.count; c++) {
        char *s = lg_text (u, cols.index[c], 1);
        const char *title = lg_cols[cols.index[c]].help;
        if (s)
            printf ("%s:%-*s%-36s\n", title, 35 - (int) strlen (title), "", s);
        free (s);
    }
    /* The journal of systemd is not read. */
    fputs ("\nLast logs:\n\n", stdout);
}

static void
lg_main (int argc, char **argv)
{
    enum { NO_HEADS = BOS_OPT_FIRST, NO_TRUNC, TIME_FORMAT, ALL_COLUMNS, WTMP, BTMP, LASTLOG, LASTLOG2 };
    static const struct bos_longopt longs[] = {
        { "acc-expiration", BOS_NO_ARG, 'a' }, { "colon-separate", BOS_NO_ARG, 'c' }, { "export", BOS_NO_ARG, 'e' },
        { "shell", BOS_NO_ARG, 'y' }, { "failed", BOS_NO_ARG, 'f' }, { "groups", BOS_REQ_ARG, 'g' },
        { "help", BOS_NO_ARG, 'h' }, { "logins", BOS_REQ_ARG, 'l' }, { "supp-groups", BOS_NO_ARG, 'G' },
        { "newline", BOS_NO_ARG, 'n' }, { "notruncate", BOS_NO_ARG, NO_TRUNC }, { "noheadings", BOS_NO_ARG, NO_HEADS },
        { "output", BOS_REQ_ARG, 'o' }, { "output-all", BOS_NO_ARG, ALL_COLUMNS }, { "last", BOS_NO_ARG, 'L' },
        { "raw", BOS_NO_ARG, 'r' }, { "system-accs", BOS_NO_ARG, 's' }, { "time-format", BOS_REQ_ARG, TIME_FORMAT },
        { "user-accs", BOS_NO_ARG, 'u' }, { "version", BOS_NO_ARG, 'V' }, { "pwd", BOS_NO_ARG, 'p' },
        { "print0", BOS_NO_ARG, 'z' }, { "wtmp-file", BOS_REQ_ARG, WTMP }, { "btmp-file", BOS_REQ_ARG, BTMP },
        { "lastlog-file", BOS_REQ_ARG, LASTLOG }, { "lastlog2-file", BOS_REQ_ARG, LASTLOG2 },
        { "context", BOS_NO_ARG, 'Z' }, { NULL, 0, 0 }
    };
    static const signed char usual[] = { LG_UID, LG_USER, LG_PROC, LG_LOCK, LG_DENY, LG_LLOGIN, LG_GECOS, -1 },
                             base[] = { LG_UID, LG_USER, -1 },
                             aging[] = { LG_WARN, LG_MIN, LG_MAX, LG_CHANGE, LG_EXPIR, -1 },
                             failed[] = { LG_FLOGIN, LG_FTTY, -1 }, last[] = { LG_LTTY, LG_LHOST, LG_LLOGIN, -1 },
                             groups[] = { LG_GID, LG_GROUP, LG_SGIDS, LG_SGROUPS, -1 },
                             pwd[] = { LG_EMPTY, LG_LOCK, LG_DENY, LG_NOLOGIN, LG_HUSHED, LG_METHOD, -1 },
                             context[] = { LG_CONTEXT, -1 };
    const char *wtmp = "/var/log/wtmp", *btmp = "/var/log/btmp", *list = NULL, *logins = NULL, *in = NULL;
    struct bos_columns cols = { 0 };
    struct tt t = { .title = "" };
    int option, form = 0, whole = 0, every = 0, system = 0, people = 0, chosen[6] = { 0 };
    bos_getopt g;
    (void) argc;
    (void) argv;
    memset (&lg, 0, sizeof lg);
    lg.lastlog = "/var/log/lastlog";
    lg_add (&cols, base);
    bos_getopt_init (&g, lg_prog, "acefGg:hLl:no:prsuVyzZ", longs, lg_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        static const char pairs[][3] = { "ao", "fo", "Go", "Lo", "op", "Zo" };
        if (option > 0 && option < 256) {
            if (lo_exclusive (&form, option, "cnrz", longs))
                _exit (EXECUTION_FAILURE);
            for (int i = 0; i < 6; i++)
                if (lo_exclusive (&chosen[i], option, pairs[i], longs))
                    _exit (EXECUTION_FAILURE);
        }
        switch (option) {
        case 'a': lg_add (&cols, aging); break;
        case 'f': lg_add (&cols, failed); break;
        case 'G': lg_add (&cols, groups); break;
        case 'L': lg_add (&cols, last); break;
        case 'p': lg_add (&cols, pwd); break;
        case 'Z': lg_add (&cols, context); break;
        case 'c': case 'r': case 'z': case 'n': break;
        case 'e': t.mode = TT_PAIRS; break;
        case 'y': t.shell_names = 1; break;
        case 'g': in = g.optarg; break;
        case 'l': logins = g.optarg; break;
        case 'o': list = g.optarg; break;
        case 's': system = 1; break;
        case 'u': people = 1; break;
        case NO_HEADS: t.no_heads = 1; break;
        case NO_TRUNC: whole = 1; break;
        case ALL_COLUMNS: every = 1; break;
        case WTMP: wtmp = g.optarg; break;
        case BTMP: btmp = g.optarg; break;
        case LASTLOG: lg.lastlog = g.optarg; break;
        case LASTLOG2: break;           /* a database of sqlite */
        case TIME_FORMAT:
            lg.when = !strcmp (g.optarg, "short") ? LT_SHORT : !strcmp (g.optarg, "full") ? LT_FULL
                      : !strcmp (g.optarg, "iso") ? LT_ISO : -1;
            if (lg.when < 0) {
                builtin_error ("unknown time format: %s", g.optarg);
                _exit (EXECUTION_FAILURE);
            }
            break;
        case 'V':
            puts ("lslogins from util-linux 2.41 (bash-os)");
            return;
        case 'h':
            if (!bos_gnu_help ("lslogins"))
                builtin_help ();
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (g.noperands > 1) {
        builtin_error ("Only one user may be specified. Use -l for multiple users.");
        _exit (EXECUTION_FAILURE);
    }
    int plain = cols.count == 2;
    if (plain) {
        cols.count = 0;
        lg_add (&cols, usual);
    }
    if (every)
        lo_all (&cols, LG_COUNT);
    if (list && lo_select (&cols, list, lg_cols, LG_COUNT))
        _exit (EXECUTION_FAILURE);

    lg.hush = lg_setting ("HUSHLOGIN_FILE");
    lg_read_log (&lg.wtmp, wtmp);
    lg_read_log (&lg.btmp, btmp);
    lg_owners ();
    if (g.noperands) {
        lg_one (g.operands[0], &cols, !list);
        return;
    }

    lg_user **all = NULL;
    size_t n = 0, room = 0;
    unsigned long low = lg_limit ("UID_MIN", 1000), high = lg_limit ("UID_MAX", 60000),
                  system_low = lg_limit ("SYS_UID_MIN", 101), system_high = lg_limit ("SYS_UID_MAX", 999);
    setpwent ();
    for (struct passwd *p; (p = getpwent ());) {
        uid_t id = p->pw_uid;
        if ((logins || in)
            && !(logins && (lg_listed (logins, p->pw_name) || lg_uid_listed (logins, id)))
            && !(in && lg_in_groups (in, p->pw_name)))
            continue;
        if (system != people && ((system && (id < system_low || id > system_high)) || (people && id && (id < low || id > high))))
            continue;
        int known = 0;
        for (size_t i = 0; i < n; i++)
            known |= all[i]->uid == id;
        if (known)
            continue;
        if (n == room)
            all = xrealloc (all, (room += 64) * sizeof *all);
        all[n++] = lg_fill (p);
    }
    endpwent ();
    if (n)
        qsort (all, n, sizeof *all, lg_order);
    if (t.mode != TT_PAIRS && (form == 'c' || form == 'r' || form == 'z'))
        t.mode = TT_RAW;
    lo_table (&t, &cols, lg_cols);
    for (int c = 0; whole && c < t.ncols; c++)
        t.col[c].flags &= ~(unsigned) TT_TRUNC;
    t.ascii = tt_locale_ascii ();
    t.screen = tt_screen ();
    for (size_t i = 0; i < n; i++) {
        lg_details (all[i]);
        int row = tt_add (&t, -1);
        for (int c = 0; row >= 0 && c < cols.count; c++)
            t.row[row].cell[c] = lg_text (all[i], cols.index[c], 0);
    }
    if (form == 'n' && t.mode != TT_PAIRS) {
        for (int r = 0; r < t.nrows; r++)
            for (int c = 0; c < t.ncols; c++) {
                char name[40];
                tt_name (&t, c, 0, name, sizeof name);
                printf ("%s=", name);
                tt_quoted (t.row[r].cell[c] ? t.row[r].cell[c] : "");
                putchar ('\n');
            }
    } else if ((form == 'c' || form == 'z') && t.mode == TT_RAW) {
        for (int r = t.no_heads ? 0 : -1; t.nrows && r < t.nrows; r++)
            for (int c = 0; c < t.ncols; c++) {
                char name[40];
                tt_name (&t, c, 0, name, sizeof name);
                tt_raw (r < 0 ? name : t.row[r].cell[c] ? t.row[r].cell[c] : "");
                putchar (c + 1 < t.ncols ? form == 'c' ? ':' : ' ' : form == 'c' ? '\n' : '\0');
            }
    } else
        tt_print (&t);
}

int
lslogins_builtin (WORD_LIST *list)
{
    lg_prog = bos_shim_prog_name ("lslogins");
    lg_words = list;
    return bos_run_apart_output (list, lg_main);
}

char *lslogins_doc[] = {
    "Show the accounts of the system, or all about the account USER.",
    "",
    "Only root sees what is in the shadow file and the failed logins.",
    "",
    "Options:",
    "  -u, --user-accs         only root and the accounts of people",
    "  -s, --system-accs       only the accounts of the system",
    "  -l, --logins LIST       only these names or numbers",
    "  -g, --groups LIST       only the members of these groups",
    "  -a, --acc-expiration    when passwords were changed and end",
    "  -f, --failed            the last failed login",
    "  -L, --last              the last login",
    "  -G, --supp-groups       the groups",
    "  -p, --pwd               the state of the password",
    "  -Z, --context           the SELinux context, which is always empty",
    "  -o, --output LIST       these columns; with + in front, besides the",
    "                          usual ones",
    "      --output-all        all columns",
    "      --time-format HOW   times as short, full or iso",
    "  -c, --colon-separate    colons between the values",
    "  -e, --export            print NAME=\"value\" pairs",
    "  -y, --shell             names of columns that are names of variables",
    "  -n, --newline           a pair on each line",
    "  -r, --raw               print words without a table",
    "  -z, --print0            end accounts with a NUL",
    "      --noheadings        print no line with the names of the columns",
    "      --notruncate        do not cut text at the width of the terminal",
    "      --wtmp-file FILE    logins, instead of /var/log/wtmp",
    "      --btmp-file FILE    failed logins, instead of /var/log/btmp",
    "      --lastlog-file FILE last logins, instead of /var/log/lastlog",
    "  -h, --help              show this help",
    "  -V, --version           show the version",
    "",
    "Exit Status:",
    "0, or 1 for wrong use or an unknown USER.",
    (char *) NULL
};

struct builtin lslogins_struct = {
    "lslogins", lslogins_builtin, BUILTIN_ENABLED, lslogins_doc,
    "lslogins [-us] [-l LIST] [-g LIST] [-afLGpZ | -o LIST] [-cenrzy] [USER]", 0
};
