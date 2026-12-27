/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <dirent.h>
#include <pwd.h>
#include <grp.h>
#include <sys/resource.h>
#include <limits.h>
#include "runit.h"

static _Noreturn void
cp_error (const char *action, const char *name)
{
    fprintf (stderr, "chpst: fatal: unable to %s%s%s: %s\n", action,
             name ? ": " : "", name ? name : "", svr_why (errno));
    _exit (111);
}

/* Keep a private environment: the shell also has variables called UID and
   GID, and they need not describe the requested credentials. */
static char **cp_env;
static size_t cp_count, cp_capacity;

static void
cp_set (const char *key, const char *value)
{
    size_t n = strlen (key);
    for (size_t i = 0; i < cp_count; i++)
        if (!strncmp (cp_env[i], key, n) && cp_env[i][n] == '=') {
            memmove (cp_env + i, cp_env + i + 1, (cp_count-- - i) * sizeof *cp_env);
            break;
        }
    if (!value) return;
    if (cp_count + 2 > cp_capacity) {
        cp_capacity *= 2;
        cp_env = realloc (cp_env, cp_capacity * sizeof *cp_env);
        if (!cp_env) cp_error ("allocate memory", NULL);
    }
    char *entry = malloc (n + strlen (value) + 2);
    if (!entry) cp_error ("allocate memory", NULL);
    sprintf (entry, "%s=%s", key, value);
    cp_env[cp_count++] = entry;
    cp_env[cp_count] = NULL;
}

static void
cp_envdir (const char *path)
{
    DIR *d = opendir (path);
    if (!d) cp_error ("switch to directory", path);
    struct dirent *e;
    while ((e = readdir (d))) {
        if (*e->d_name == '.') continue;
        int fd = openat (dirfd (d), e->d_name, O_RDONLY | O_NONBLOCK);
        if (fd < 0 && errno == ENOENT) continue;
        if (fd < 0) cp_error ("open", e->d_name);
        struct stat st;
        if (fstat (fd, &st)) cp_error ("stat", e->d_name);
        if (S_ISDIR (st.st_mode)) { close (fd); continue; }
        char buf[131072];
        size_t len = 0;
        while (len < sizeof buf - 1) {
            ssize_t n = read (fd, buf + len, sizeof buf - 1 - len);
            if (n < 0) cp_error ("read", e->d_name);
            if (!n) break;
            len += n;
            if (memchr (buf + len - n, '\n', n)) break;
        }
        close (fd);
        int empty = !len;
        for (size_t i = 0; i < len; i++) {
            if (buf[i] == '\n') { len = i; break; }
            if (!buf[i]) buf[i] = '\n';
        }
        while (len && (buf[len-1] == ' ' || buf[len-1] == '\t')) len--;
        buf[len] = 0;
        cp_set (e->d_name, empty ? NULL : buf);
    }
    closedir (d);
}

static void
cp_identity (const char *arg, int apply)
{
    int numeric = *arg == ':';
    char *rest = strdup (arg + numeric);
    if (!rest) cp_error ("allocate memory", NULL);
    char *name = strsep (&rest, ":");
    uid_t uid;
    gid_t gids[65536];
    size_t count = 0;
    if (numeric) {
        if (!rest || strspn (name, "0123456789") != strlen (name)) goto bad;
        uid = strtoul (name, NULL, 10);
    } else {
        struct passwd *pw = getpwnam (name);
        if (!pw && errno == ENOENT && access ("/etc/passwd", F_OK) < 0)
            cp_error ("get password/group file entry", NULL);
        if (!pw) goto bad;
        uid = pw->pw_uid;
        if (!rest) gids[count++] = pw->pw_gid;
    }
    while (rest) {
        if (count == sizeof gids / sizeof *gids) goto bad;
        name = strsep (&rest, ":");
        if (numeric) {
            if (strspn (name, "0123456789") != strlen (name)) goto bad;
            gids[count++] = strtoul (name, NULL, 10);
        } else {
            struct group *gr = getgrnam (name);
            if (!gr) goto bad;
            gids[count++] = gr->gr_gid;
        }
    }
    if (apply) {
        if (setgroups (count, gids)) cp_error ("setgroups", NULL);
        if (setgid (gids[0])) cp_error ("setgid", NULL);
        if (setuid (uid)) cp_error ("setuid", NULL);
    } else {
        char num[32];
        snprintf (num, sizeof num, "%u", gids[0]);
        cp_set ("GID", num);
        snprintf (num, sizeof num, "%u", uid);
        cp_set ("UID", num);
    }
    return;
bad:
    fprintf (stderr, "chpst: fatal: %s: %s\n", numeric ? "invalid uid/gids" : "unknown user/group", arg + numeric);
    _exit (111);
}

static void
chpst_main (int argc, char **argv)
{
    struct ru_options o = { argv + 1,
        "chpst [-vVP012] [-u user[:group]] [-U user[:group]] [-b argv0] [-e dir] [-/ root] [-C pwd] [-n nice] [-l|-L lock] [-m n] [-d n] [-o n] [-p n] [-f n] [-c n] [-t n] prog",
        "e46a05449578fd7b8ee604f3ea6e81cd77d7d6f8", 100 };
    char *args[256] = {0}, *lock = NULL;
    int c, nonblock = 0, inc = 0;
    struct { int option, resource; rlim_t value; int set; } limits[] = {
        {'d', RLIMIT_DATA}, {'m', RLIMIT_STACK}, {'m', RLIMIT_MEMLOCK},
        {'m', RLIMIT_AS}, {'r', RLIMIT_RSS}, {'o', RLIMIT_NOFILE},
        {'p', RLIMIT_NPROC}, {'f', RLIMIT_FSIZE}, {'c', RLIMIT_CORE}, {'t', RLIMIT_CPU}, {0}
    };
    while ((c = ru_next (&o, "vP012u:U:b:e:/:C:n:l:L:m:d:o:p:f:c:t:r:"))) {
        args[c] = o.arg ? o.arg : "";
        if (c == 'l' || c == 'L') { lock = o.arg; nonblock = c == 'L'; }
        if (strchr ("nmdopfctr", c)) {
            const char *digits = o.arg;
            if (c == 'n' && (*digits == '+' || *digits == '-')) digits++;
            if (digits[strspn (digits, "0123456789")]) ru_usage (o.usage, 100);
            unsigned long n = strtoul (digits, NULL, 10);
            if (c == 'n') inc = *o.arg == '-' ? (int)(0UL - n) : (int)n;
            for (int i = 0; limits[i].option; i++)
                if (limits[i].option == c || (c == 'm' && limits[i].option == 'd')) {
                    limits[i].set = 1;
                    limits[i].value = n;
                }
        }
    }
    const char *program = *o.args;
    if (!program) ru_usage (o.usage, 100);
    bos_pipe_as_given ();
    while (environ[cp_count]) cp_count++;
    cp_capacity = cp_count + 4;
    cp_env = calloc (cp_capacity, sizeof *cp_env);
    if (!cp_env) cp_error ("allocate memory", NULL);
    memcpy (cp_env, environ, cp_count * sizeof *cp_env);
    if (args['P'] && setpgid (0, 0) && getpgrp () != getpid ()) cp_error ("set process group", NULL);
    if (args['e']) cp_envdir (args['e']);
    if (args['/']) {
        if (chdir (args['/'])) cp_error ("change directory", args['/']);
        if (chroot (".")) cp_error ("chroot", args['/']);
    }
    if (args['C'] && chdir (args['C'])) cp_error ("change directory", args['C']);
    errno = 0;
    if (inc && nice (inc) == -1 && errno) cp_error ("set nice level", NULL);
    if (args['U']) cp_identity (args['U'], 0);
    if (args['u']) cp_identity (args['u'], 1);
    if (lock) {
        int fd = open (lock, O_CREAT | O_WRONLY, 0600);
        if (fd < 0) cp_error ("open lock", lock);
        if (flock (fd, LOCK_EX | (nonblock ? LOCK_NB : 0))) cp_error ("lock", lock);
    }
    for (int i = 0; limits[i].option; i++) {
        if (!limits[i].set) continue;
        struct rlimit r;
        if (getrlimit (limits[i].resource, &r)) cp_error ("get limit", NULL);
        r.rlim_cur = limits[i].value > r.rlim_max ? r.rlim_max : limits[i].value;
        if (setrlimit (limits[i].resource, &r)) cp_error ("set limit", NULL);
    }
    for (int i = 0; i <= 2; i++) if (args['0'+i]) close (i);
    if (args['b']) *o.args = args['b'];
    bos_exec_program (program, o.args, cp_env, !args['/'] && !args['u']);
    cp_error ("run", *o.args);
}

RU_COMMAND (chpst, "[OPTIONS] PROG [ARG...]",
            "Run PROG with changed credentials (-u), environment (-U, -e), directory (-C, -/), lock (-l, -L), priority (-n), process group (-P), descriptors (-012) or limits (-mdropfct).");
