/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"

static void lpc_main (int argc, char **argv);

int lpc_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, lpc_main);
}

char *lpc_doc[] = { "Inspect and manage local printer queues.", NULL };
struct builtin lpc_struct = {
    "lpc", lpc_builtin, BUILTIN_ENABLED, lpc_doc,
    "lpc [command [argument ...]]", 0
};

#include <grp.h>
#include "lp-printcap.h"

enum lpc_command {
    C_ABORT, C_CLEAN, C_ENABLE, C_EXIT, C_DISABLE, C_DOWN, C_HELP, C_QUIT,
    C_RESTART, C_START, C_STATUS, C_STOP, C_TOPQ, C_UP, C_QUERY, C_COUNT
};

static const struct { const char *name, *description; } commands[] = {
    {"abort", "interrupt the daemon and suspend printing"},
    {"clean", "delete incomplete jobs"},
    {"enable", "accept new jobs"},
    {"exit", "leave the command interpreter"},
    {"disable", "refuse new jobs"},
    {"down", "suspend printing and submissions with a status message"},
    {"help", "list commands or explain selected commands"},
    {"quit", "leave the command interpreter"},
    {"restart", "ask the service to restart a printer"},
    {"start", "resume processing queued jobs"},
    {"status", "report printer activity and queue settings"},
    {"stop", "suspend printing after the current job"},
    {"topq", "move selected jobs to the front"},
    {"up", "resume submissions and printing"},
    {"?", "list commands or explain selected commands"}
};

typedef struct { int cmd, count; char **args; } request;

static int lookup (const char *word)
{
    int match = -1;
    for (int i = 0; i < C_COUNT; i++) {
        if (strncmp (commands[i].name, word, strlen (word))) continue;
        if (match >= 0) return -2;
        match = i;
    }
    return match;
}

static int privileged (void)
{
    if (!getuid ()) return 1;
    struct group *gr = getgrnam ("operator");
    if (!gr) return 0;
    if (getgid () == gr->gr_gid) return 1;
    gid_t groups[256];
    int n = getgroups (256, groups);
    for (int i = 0; i < n; i++) if (groups[i] == gr->gr_gid) return 1;
    return 0;
}

static void status_printer (lp_printer *q, mode_t mode, int busy)
{
    printf ("\tqueuing is %sabled\n\tprinting is %sabled\n",
            mode & S_IXGRP ? "dis" : "en", mode & S_IXUSR ? "dis" : "en");
    lp_job *jobs = NULL;
    int n = q->private && q->fd < 0 ? 0 : lp_jobs (q, &jobs, 0);
    if (n < 0) puts ("\tcannot examine spool directory");
    else {
        if (n) printf ("\t%d entr%s in spool area\n", n, n == 1 ? "y" : "ies");
        else puts ("\tno entries");
        for (int i = 0; i < n; i++) if (jobs[i].active) busy = 1;
        if (!busy) puts ("\tprinter idle");
        else { putchar ('\t'); lp_show_status (q); }
    }
    free (jobs);
}

/* Order control, temporary, and data files together by job suffix. */
static int spool_filter (const struct dirent *e)
{
    const char *s = e->d_name;
    return strlen (s) > 3 && s[1] == 'f' && strchr ("ctd", *s);
}

static int spool_order (const struct dirent **a, const struct dirent **b)
{
    const char *x = (*a)->d_name, *y = (*b)->d_name;
    int diff = strcmp (x+3, y+3);
    if (diff) return diff;
    const char *order = "ctd";
    return strchr (order, *x) - strchr (order, *y);
}

static void clean_queue (lp_printer *q)
{
    if (q->private) {
        lp_job *jobs;
        int n = lp_jobs (q, &jobs, 0);
        for (int i = 0; i < n; i++) {
            char id[BLPR_ID_LEN+1];
            if (!jobs[i].active && blpr_valid_id (jobs[i].file, id) &&
                !blpr_cancel (dup (q->fd), q->path, id, 1))
                printf ("\tremoved %s/%s\n", q->path, jobs[i].file);
        }
        free (jobs);
        return;
    }
    struct dirent **entries;
    int cwd = open (".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    int n = -1;
    if (cwd >= 0) {
        if (!fchdir (q->fd)) {
            n = scandir (".", &entries, spool_filter, spool_order);
            if (fchdir (cwd)) _exit (1);
        }
        close (cwd);
    }
    if (n < 0) { puts ("\tcannot examine spool directory"); return; }
    for (int i = 0; i < n;) {
        int last = i+1;
        while (last < n && !strcmp (entries[i]->d_name+3, entries[last]->d_name+3)) last++;
        int complete = entries[i]->d_name[0] == 'c' && last > i+1 &&
                       entries[i+1]->d_name[0] == 'd';
        for (; i < last; i++) {
            char *name = entries[i]->d_name;
            if (!complete) printf ("\t%s %s/%s\n", unlinkat (q->fd, name, 0)
                                  ? "cannot remove" : "removed", q->path, name);
            free (entries[i]);
        }
    }
    free (entries);
}

static int job_matches (lp_job *j, const char *s, int private)
{
    if (!strcmp (j->owner, s)) return 1;
    if (private) return !strcmp (j->file, s) ||
        (strlen (s) == BLPR_ID_LEN && !strncmp (j->file, s, BLPR_ID_LEN));
    const char *sep = strchr (s, ':');
    char *host, *end;
    long id = strtol (j->file+3, &host, 10);
    if (sep && (strlen (host) != (size_t)(sep-s) || strncmp (s, host, sep-s))) return 0;
    if (sep) s = sep+1;
    return *s >= '0' && *s <= '9' && strtol (s, &end, 10) == id &&
           (!*end || !strcmp (end, host));
}

static void top_queue (lp_printer *q, request *r, mode_t mode)
{
    lp_job *jobs;
    int n = lp_jobs (q, &jobs, 1);
    if (n < 0) printf ("\tcannot chdir to %s\n", q->path);
    if (n <= 0) { free (jobs); return; }
    struct timespec times[2] = {jobs[0].time, jobs[0].time};
    int moved = 0;
    for (int i = r->count-1; i >= 0; i--) {
        int found = 0;
        for (int k = n-1; k >= 0; k--) {
            if (!job_matches (&jobs[k], r->args[i], q->private)) continue;
            times[0].tv_sec = --times[1].tv_sec;
            if (utimensat (q->fd, jobs[k].file, times, AT_SYMLINK_NOFOLLOW) == 0) {
                printf ("\tmoved %s\n", jobs[k].file);
                moved = found = 1;
            }
        }
        if (!found) printf ("\tjob %s is not in the queue\n", r->args[i]);
    }
    if (!moved) puts ("\tqueue order unchanged");
    else if (mode) {
        int fd = lp_open (q, q->lock, O_RDONLY);
        if (fd >= 0) { fchmod (fd, (mode & 0777) | S_IXOTH); close (fd); }
    }
    free (jobs);
}

static int control_file (lp_printer *q, const char *name)
{
    int fd = lp_open (q, name, O_WRONLY | O_CREAT | O_EXCL);
    if (fd < 0 && errno == EEXIST) return lp_open (q, name, O_WRONLY);
    if (fd >= 0) {
        struct stat st;
        if (fstat (q->fd, &st) || fchown (fd, st.st_uid, st.st_gid) || fchmod (fd, 0660)) {
            close (fd);
            unlinkat (q->fd, name, 0);
            return -1;
        }
    }
    return fd;
}

static void set_status (lp_printer *q, request *r)
{
    int fd = control_file (q, q->status);
    if (fd < 0) { puts ("\tcannot create status file"); return; }
    if (!flock (fd, LOCK_EX) && !ftruncate (fd, 0)) {
        if (r->cmd != C_DOWN) dprintf (fd, "printing disabled");
        else for (int i = 0; i < r->count; i++)
            dprintf (fd, "%s%s", i ? " " : "", r->args[i]);
        dprintf (fd, "\n");
    }
    close (fd);
}

static int manage (lp_printer *q, void *arg)
{
    request *r = arg;
    int cmd = r->cmd, busy;
    mode_t mode = lp_lock (q, &busy, NULL);
    printf ("%s:\n", q->name);
    if (cmd == C_STATUS) { status_printer (q, mode, busy); return 0; }
    if (cmd == C_CLEAN) { clean_queue (q); return 0; }
    if (cmd == C_TOPQ) { top_queue (q, r, mode); return 0; }
    if (cmd != C_RESTART) {
        int disable = cmd == C_DISABLE || cmd == C_DOWN || cmd == C_STOP || cmd == C_ABORT;
        if (disable || mode) {
            int fd = control_file (q, q->lock);
            if (fd < 0) { puts ("\tcannot create lock file"); return 0; }
            mode_t mask = cmd == C_DOWN || cmd == C_UP ? 0110 :
                          cmd == C_DISABLE || cmd == C_ENABLE ? 0010 : 0100;
            mode = mode ? mode & 0777 : 0660;
            if (fchmod (fd, disable ? mode | mask : mode & ~mask))
                puts ("\tcannot change mode of lock file");
            else {
                printf ("\t%s %sabled\n", cmd == C_DOWN ? "printer and queuing" :
                        mask == 0010 ? "queuing" : "printing", disable ? "dis" : "en");
                if (disable && mask & 0100) set_status (q, r);
            }
            close (fd);
        }
    }
    if (cmd == C_ABORT || cmd == C_RESTART) {
        if (!mode) puts ("\tcannot open lock file");
        else if (!busy) puts ("\tno daemon to abort");
        else {
            pid_t pid = lp_abort_daemon (q);
            if (pid > 0) printf ("\tdaemon (pid %ld) killed\n", (long)pid);
            else puts ("\tcannot kill daemon");
        }
    }
    if (cmd == C_RESTART) printf ("%s:\n", q->name);
    if (cmd == C_UP || cmd == C_START || cmd == C_RESTART)
        puts (lp_start_daemon (q, "lpc") ? "\tdaemon started" : "\tcouldn't start daemon");
    return 0;
}

static int dispatch (int argc, char **argv)
{
    int cmd = lookup (*argv);
    argc--;
    argv++;
    if (cmd < 0) { puts (cmd == -2 ? "?Ambiguous command" : "?Invalid command"); return 1; }
    if (cmd == C_QUIT || cmd == C_EXIT) return -1;
    if (cmd == C_HELP || cmd == C_QUERY) {
        if (!argc) {
            puts ("Use a command below or its unique prefix.\n");
            for (int row = 0; row < 2; row++) {
                for (int i = row; i < C_COUNT; i += 2)
                    printf ("%s%s", commands[i].name, i == C_COUNT-1 ? "" : "\t");
                putchar ('\n');
            }
        }
        for (int i = 0; i < argc; i++) {
            int match = lookup (argv[i]);
            if (match < 0) printf ("?%s help command %s\n",
                                   match == -2 ? "Ambiguous" : "Invalid", argv[i]);
            else printf ("%-10s\t%s\n", commands[match].name, commands[match].description);
        }
        return 0;
    }
    if (cmd != C_RESTART && cmd != C_STATUS && !privileged ()) {
        puts ("?Privileged command");
        return 1;
    }
    if (cmd == C_TOPQ && argc < 2) puts ("Usage: topq printer [jobnum ...] [user ...]");
    else if (!argc && cmd == C_DOWN) puts ("Usage: down {all | printer} [message ...]");
    else if (!argc && cmd != C_STATUS) printf ("Usage: %s {all | printer ...}\n", commands[cmd].name);
    else {
        request r = {cmd, 0, NULL};
        if (cmd == C_DOWN || cmd == C_TOPQ) {
            r.count = argc-1;
            r.args = argv+1;
            argc = 1;
        }
        if (!argc || (argc == 1 && cmd != C_TOPQ && !strcmp (*argv, "all")))
            lp_each (NULL, manage, &r);
        else for (int i = 0; i < argc; i++) {
            int rc = lp_each (argv[i], manage, &r);
            if (rc == -2) puts ("cannot open printer description file");
            else if (rc == -1) printf (cmd == C_TOPQ ? "%s: unknown printer\n" :
                                       "unknown printer %s\n", argv[i]);
        }
    }
    return 0;
}

static void lpc_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    if (argc > 1) {
        int rc = dispatch (argc-1, argv+1);
        fflush (stdout);
        _exit (rc > 0);
    }
    int prompt = isatty (0);
    char line[8192], *words[4096];
    for (;;) {
        if (prompt) { printf ("lpc> "); fflush (stdout); }
        if (!fgets (line, sizeof line, stdin)) break;
        if (!strchr (line, '\n') && !feof (stdin)) {
            int c;
            while ((c = getchar ()) != EOF && c != '\n') {}
            puts ("?Invalid command");
            continue;
        }
        int n = 0;
        for (char *s = strtok (line, " \t\n"); s; s = strtok (NULL, " \t\n"))
            words[n++] = s;
        if (n && dispatch (n, words) < 0) break;
        fflush (stdout);
    }
}
