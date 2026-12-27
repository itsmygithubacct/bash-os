/* SPDX-License-Identifier: MIT */
/* users.c — list logged-in names on one line, as users(1) does.
 *
 * Written from the command's manual, utmp(5), and the observed behaviour
 * of Debian's users (coreutils 9.7): which records count, the sort, a
 * missing file, and the option errors. The login list with no file name
 * follows the same session rules as who.c on this tree.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <dirent.h>
#include <dlfcn.h>
#include <stdint.h>
#include <sys/stat.h>
#include <utmp.h>
#include "bos-utmp.h"
#include "loadables.h"
#include "utility-signal.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"

extern char *dist_version;

#define USERS_UTMP "/var/run/utmp"

struct users_sd {
    int (*get_sessions) (char ***);
    int (*get_start_time) (const char *, uint64_t *);
    int (*get_seat) (const char *, char **);
    int (*get_tty) (const char *, char **);
    int (*get_type) (const char *, char **);
    int (*get_service) (const char *, char **);
    int (*get_uid) (const char *, uid_t *);
    int (*get_username) (const char *, char **);
    int (*get_leader) (const char *, pid_t *);
    int (*get_class) (const char *, char **);
};

typedef int (*users_sd_str) (const char *, char **);

static void
free_names (char **names, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
        free (names[i]);
    free (names);
}

static int
add_name (char ***names, size_t *n, size_t *cap, const char *text, size_t len)
{
    char *copy;
    if (*n == *cap) {
        size_t next = *cap ? *cap * 2 : 8;
        char **grown = realloc (*names, next * sizeof *grown);
        if (!grown)
            return -1;
        *names = grown;
        *cap = next;
    }
    copy = malloc (len + 1);
    if (!copy)
        return -1;
    memcpy (copy, text, len);
    copy[len] = 0;
    (*names)[(*n)++] = copy;
    return 0;
}

static int
name_cmp (const void *va, const void *vb)
{
    const char *const *a = va;
    const char *const *b = vb;
    return strcmp (*a, *b);
}

static int
emit_names (char **names, size_t n)
{
    size_t i;
    if (n)
        qsort (names, n, sizeof *names, name_cmp);
    for (i = 0; i < n; i++) {
        if (i && putchar (' ') == EOF)
            return EXECUTION_FAILURE;
        if (fputs (names[i], stdout) == EOF)
            return EXECUTION_FAILURE;
    }
    if (n && putchar ('\n') == EOF)
        return EXECUTION_FAILURE;
    return ferror (stdout) ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* A user row whose leader has already exited is not a current login.
   A missing permission to signal the leader means the process is there. */
static int
leader_dead (pid_t pid)
{
    return pid > 0 && kill (pid, 0) < 0 && errno == ESRCH;
}

/* utmp(5) user field, without the padding spaces. An all-space name
   becomes empty and is still printed, so it sorts before every letter. */
static void
trimmed_user (const struct utmp *u, char *out, size_t *len)
{
    size_t n = 0;
    while (n < sizeof u->ut_user && u->ut_user[n])
        n++;
    while (n > 0 && u->ut_user[n - 1] == ' ')
        n--;
    memcpy (out, u->ut_user, n);
    out[n] = 0;
    *len = n;
}

/* An unreadable FILE is an empty list: glibc's utmp reader reports no
   error for a missing path, a directory, or a short trailing record. */
static int
names_from_file (const char *path, int check_pids,
                 char ***names, size_t *n, size_t *cap)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return 0;
    for (;;) {
        struct utmp u;
        ssize_t got;
        do
            got = read (fd, &u, sizeof u);
        while (got < 0 && errno == EINTR && !bos_program_is_dead ());
        if (got != (ssize_t) sizeof u)
            break;
        char user[sizeof u.ut_user + 1];
        size_t len;
        if (u.ut_type != USER_PROCESS || !u.ut_user[0])
            continue;
        if (check_pids && leader_dead (u.ut_pid))
            continue;
        trimmed_user (&u, user, &len);
        if (add_name (names, n, cap, user, len) < 0) {
            close (fd);
            return -1;
        }
    }
    close (fd);
    return 0;
}

static int
load_sd (struct users_sd *out)
{
    static int state;
    static struct users_sd cached;
    static void *hold;
    const char *libs[] = { "libsystemd.so.0", "libsystemd.so", NULL };
    void *handle = NULL;
    int i;
    if (state) {
        *out = cached;
        return state > 0;
    }
    for (i = 0; libs[i] && !handle; i++)
        handle = dlopen (libs[i], RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        state = -1;
        return 0;
    }
#define USERS_SYM(field, name) do { \
        void *sym = dlsym (handle, name); \
        if (!sym) { dlclose (handle); state = -1; return 0; } \
        memcpy (&cached.field, &sym, sizeof cached.field); \
    } while (0)
    USERS_SYM (get_sessions, "sd_get_sessions");
    USERS_SYM (get_start_time, "sd_session_get_start_time");
    USERS_SYM (get_seat, "sd_session_get_seat");
    USERS_SYM (get_tty, "sd_session_get_tty");
    USERS_SYM (get_type, "sd_session_get_type");
    USERS_SYM (get_service, "sd_session_get_service");
    USERS_SYM (get_uid, "sd_session_get_uid");
    USERS_SYM (get_username, "sd_session_get_username");
    USERS_SYM (get_leader, "sd_session_get_leader");
    USERS_SYM (get_class, "sd_session_get_class");
#undef USERS_SYM
    hold = handle;
    if (!hold)
        return 0;
    state = 1;
    *out = cached;
    return 1;
}

static char *
sd_str (users_sd_str fn, const char *session)
{
    char *p = NULL;
    if (!fn || fn (session, &p) < 0)
        return NULL;
    return p;
}

/* Earliest pts node this user owns, created within five seconds of the
   session start. The returned name has no /dev/ prefix. */
static char *
guess_pty (uid_t uid, time_t sec, long nsec)
{
    DIR *dir = opendir ("/dev/pts");
    char best[32];
    int have = 0;
    time_t best_sec = 0;
    long best_nsec = 0;
    struct dirent *dp;
    if (!dir)
        return NULL;
    while ((dp = readdir (dir)) != NULL) {
        char path[64];
        struct stat st;
        time_t cs;
        long cn;
        if (dp->d_name[0] == '.' || strlen (dp->d_name) > 10)
            continue;
        snprintf (path, sizeof path, "/dev/pts/%s", dp->d_name);
        if (stat (path, &st) < 0 || st.st_uid != uid)
            continue;
        cs = st.st_ctim.tv_sec;
        cn = st.st_ctim.tv_nsec;
        if (cs < sec || (cs == sec && cn < nsec))
            continue;
        if (!have || cs < best_sec || (cs == best_sec && cn < best_nsec)) {
            snprintf (best, sizeof best, "pts/%s", dp->d_name);
            best_sec = cs;
            best_nsec = cn;
            have = 1;
        }
    }
    closedir (dir);
    if (!have)
        return NULL;
    if (best_sec > sec + 5 || (best_sec == sec + 5 && best_nsec > nsec))
        return NULL;
    return strdup (best);
}

/* One name per seat row and one per tty row. A class that starts with
   "manager" is a greeter, not a user. A failed session query is an empty
   list, not a read of /var/run/utmp. Returns 1 when libsystemd is present. */
static int
names_from_logind (int check_pids, char ***names, size_t *n, size_t *cap)
{
    struct users_sd sd;
    char **sessions = NULL;
    int count, rc = 0;
    char **sp;
    if (!load_sd (&sd))
        return 0;
    count = sd.get_sessions (&sessions);
    if (count < 0 || !sessions)
        return 1;
    for (sp = sessions; *sp; sp++) {
        char *session = *sp;
        char *seat = NULL, *tty = NULL, *type = NULL, *user = NULL;
        char *clasz = NULL, *service = NULL, *pty = NULL;
        uint64_t usec = 0;
        pid_t leader = 0;
        int user_row = 1;
        if (sd.get_start_time (session, &usec) < 0)
            usec = 0;
        seat = sd_str (sd.get_seat, session);
        tty = sd_str (sd.get_tty, session);
        if (!tty) {
            type = sd_str (sd.get_type, session);
            if (type && !strcmp (type, "tty")) {
                uid_t uid = 0;
                service = sd_str (sd.get_service, session);
                if (sd.get_uid (session, &uid) >= 0)
                    pty = guess_pty (uid, (time_t) (usec / 1000000),
                                     (long) ((usec % 1000000) * 1000));
                if (service && pty) {
                    size_t ns = strlen (service), np = strlen (pty);
                    tty = malloc (ns + 1 + np + 1);
                    if (!tty) {
                        rc = -1;
                        goto done;
                    }
                    memcpy (tty, service, ns);
                    tty[ns] = ' ';
                    memcpy (tty + ns + 1, pty, np + 1);
                } else if (service) {
                    tty = service;
                    service = NULL;
                } else if (pty) {
                    tty = pty;
                    pty = NULL;
                }
            } else if (type && !strcmp (type, "web")) {
                tty = sd_str (sd.get_service, session);
            }
        }
        if (seat || tty) {
            user = sd_str (sd.get_username, session);
            clasz = sd_str (sd.get_class, session);
            if (sd.get_leader (session, &leader) < 0)
                leader = 0;
            if (clasz && !strncmp (clasz, "manager", 7))
                user_row = 0;
            if (user_row && !(user && user[0]))
                user_row = 0;
            if (user_row && check_pids && leader_dead (leader))
                user_row = 0;
            if (user_row && seat &&
                add_name (names, n, cap, user, strlen (user)) < 0)
                rc = -1;
            if (rc == 0 && user_row && tty &&
                add_name (names, n, cap, user, strlen (user)) < 0)
                rc = -1;
        }
    done:
        free (seat);
        free (tty);
        free (type);
        free (user);
        free (clasz);
        free (service);
        free (pty);
        free (session);
        if (rc < 0) {
            for (sp++; *sp; sp++)
                free (*sp);
            free (sessions);
            return -1;
        }
    }
    free (sessions);
    return 1;
}

static int
names_from_logins (int check_pids, char ***names, size_t *n, size_t *cap)
{
    int used = names_from_logind (check_pids, names, n, cap);
    if (used < 0)
        return -1;
    if (used)
        return 0;
    return names_from_file (USERS_UTMP, check_pids, names, n, cap);
}

static void
users_help (void)
{
    const char *name = bos_shim_prog_name ("users");
    printf ("Usage: %s [OPTION]... [FILE]\n", name);
    puts ("Print the login names of users currently logged in, on one line.\n"
          "FILE names a utmp file. With no FILE, use the current login list;\n"
          "spelling that list /var/run/utmp does the same. Names are sorted,\n"
          "and a person logged in twice is printed twice.\n"
          "\n"
          "      --help        display this help and exit\n"
          "      --version     output version information and exit");
}

static int
users_option (const char *word)
{
    if (!strcmp (word, "--help")) {
        users_help ();
        return 2;
    }
    if (!strcmp (word, "--version")) {
        printf ("users (bash-os) %s\n", dist_version ? dist_version : "");
        return 2;
    }
    bos_shim_bad_option (word, word[1], "users");
    return 1;
}

int
users_builtin (WORD_LIST *list)
{
    int posixly = getenv ("POSIXLY_CORRECT") != NULL;
    int ended = 0, operands = 0;
    const char *file = NULL, *extra = NULL;
    char **names = NULL;
    size_t n = 0, cap = 0;
    int rc;

    if (list && list->word && !strcmp (list->word->word, "--help") &&
        bos_gnu_help ("users"))
        return EXECUTION_SUCCESS;

    for (; list; list = list->next) {
        const char *word = list->word->word;
        int option;
        if (!ended && !strcmp (word, "--")) {
            ended = 1;
            continue;
        }
        option = !ended && word[0] == '-' && word[1] && strcmp (word, "-");
        if (option && posixly && operands)
            option = 0;
        if (option) {
            int handled = users_option (word);
            if (handled == 2)
                return EXECUTION_SUCCESS;
            if (handled == 1)
                return EXECUTION_FAILURE;
            continue;
        }
        if (!file)
            file = word;
        else if (!extra)
            extra = word;
        operands++;
    }
    if (operands > 1) {
        builtin_error ("extra operand %s", bos_q (extra));
        bos_shim_try_help ("users");
        return EXECUTION_FAILURE;
    }

    if (!file)
        rc = names_from_logins (1, &names, &n, &cap);
    else if (!strcmp (file, USERS_UTMP))
        rc = names_from_logins (0, &names, &n, &cap);
    else
        rc = names_from_file (file, 0, &names, &n, &cap);
    if (rc < 0) {
        free_names (names, n);
        builtin_error ("memory exhausted");
        return EXECUTION_FAILURE;
    }
    rc = emit_names (names, n);
    free_names (names, n);
    return rc;
}

char *users_doc[] = {
    "Print the login names of users currently logged in, on one line.",
    "",
    "    users [--help|--version] [FILE]",
    "",
    "FILE is a utmp file. With no FILE, or with FILE spelled /var/run/utmp,",
    "read the current login list. Names are sorted. A repeated login is",
    "printed again. A missing FILE prints nothing.",
    (char *) NULL
};

struct builtin users_struct = {
    "users", users_builtin, BUILTIN_ENABLED, users_doc,
    "users [--help|--version] [FILE]", 0
};
