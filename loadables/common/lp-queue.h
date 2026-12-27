/* SPDX-License-Identifier: MIT */
/* BSD queue selection and control-file records for lpq and lprm. */
#ifndef BOS_LP_QUEUE_H
#define BOS_LP_QUEUE_H
#include "gnu-longopt.h"
#include "lp-printcap.h"

typedef struct {
    int remove, verbose, all, purge, n;
    char **args;
    char host[256];
} lp_request;

static int lp_matches (lp_request *r, lp_printer *q, lp_job *j)
{
    if (r->purge) return !getuid () || !strcmp (j->owner, lp_user ());
    if (!r->n) return !r->remove || j->active;
    for (int i = 0; i < r->n; i++) {
        char *s = r->args[i];
        if (q->private && (!strcmp (s, j->file) ||
            (strlen (s) == BLPR_ID_LEN && !strncmp (s, j->file, BLPR_ID_LEN)))) return 1;
        if (*s >= '0' && *s <= '9') {
            char *host;
            long number = strtol (j->file + 3, &host, 10);
            if (!q->private && number == strtol (s, NULL, 10) &&
                (r->remove || !strcmp (host, r->host))) return 1;
        } else if (!strcmp (s, j->owner)) return 1;
    }
    return 0;
}

static void lp_dequeue (lp_printer *q, const char *file)
{
    if (!lp_component (file)) return;
    if (unlinkat (q->fd, file, 0)) printf ("cannot dequeue %s\n", file);
    else printf ("%s dequeued\n", file);
}

static void lp_remove (lp_printer *q, lp_job *j)
{
    if (q->private) {
        char id[BLPR_ID_LEN+1];
        if (blpr_valid_id (j->file, id) && !blpr_cancel (dup (q->fd), q->path, id, 1))
            printf ("%s dequeued\n", j->file);
        return;
    }
    if (getuid () && strcmp (lp_user (), j->owner)) {
        printf ("%s: Permission denied\n", j->file);
        return;
    }
    FILE *f = lp_read (q, j->file);
    if (!f) return;
    char buf[8192];
    while (fgets (buf, sizeof buf, f)) {
        buf[strcspn (buf, "\n")] = 0;
        if (!strncmp (buf, "Udf", 3)) lp_dequeue (q, buf+1);
    }
    fclose (f);
    lp_dequeue (q, j->file);
}

typedef struct {
    char names[64];
    int full;
    unsigned long long bytes;
} lp_summary;

static void lp_file (lp_summary *sum, int verbose, const char *name, int copies,
                     off_t size, time_t stamp)
{
    if (!strcmp (name, " ")) name = "(standard input)";
    if (!verbose) {
        if (size >= 0) sum->bytes += (unsigned long long) size * copies;
        if (sum->full) return;
        size_t n = strlen (sum->names);
        if (n + strlen (name) + (n ? 2 : 0) > 33) {
            strcat (sum->names, " ...");
            sum->full = 1;
        } else {
            if (n) strcat (sum->names, ", ");
            strcat (sum->names, name);
        }
        return;
    }
    putchar ('\t');
    if (copies > 1) printf ("%-2d copies of %-19s", copies, name);
    else printf ("%-32s", name);
    if (size < 0) puts (" ??? bytes");
    else {
        char date[32];
        printf ("        %lld bytes -- %s", (long long)size,
                ctime_r (&stamp, date) ? date : "\n");
    }
}

static void lp_display (lp_printer *q, lp_job *j, int rank, int verbose)
{
    static const char *suffix[] = { "th", "st", "nd", "rd" };
    int unit = rank % 10;
    char order[32] = "active";
    if (!j->active)
        snprintf (order, sizeof order, "%d%s", rank,
                  suffix[unit > 3 || rank / 10 % 10 == 1 ? 0 : unit]);
    char number[32];
    if (q->private) snprintf (number, sizeof number, "%.16s", j->file);
    else snprintf (number, sizeof number, "%ld", strtol (j->file+3, NULL, 10));
    if (*j->owner) {
        if (verbose) {
            int used = printf ("\n%s: %s", j->owner, order) - 1;
            printf ("%*s[job %s]\n", used < 41 ? 41-used : 0, "",
                    q->private ? number : j->file+3);
        } else printf ("%-7s%-10s %-4s ", order, j->owner, number);
    }
    lp_summary sum = {0};
    if (q->private) lp_file (&sum, verbose, j->file, 1, j->size, j->time.tv_sec);
    else {
        FILE *f = lp_read (q, j->file);
        if (!f) return;
        char line[8192], data[256] = "";
        int copies = 0;
        while (fgets (line, sizeof line, f)) {
            line[strcspn (line, "\n")] = 0;
            if (*line >= 'a' && *line <= 'z') {
                snprintf (data, sizeof data, "%.255s", line+1);
                if (copies < 1000000) copies++;
            } else if (*line == 'N') {
                struct stat st;
                int found = lp_component (data) && !fstatat (q->fd, data, &st, AT_SYMLINK_NOFOLLOW)
                            && S_ISREG (st.st_mode);
                lp_file (&sum, verbose, line+1, copies, found ? st.st_size : -1,
                         found ? st.st_mtime : 0);
                copies = 0;
                data[0] = 0;
            }
        }
        fclose (f);
    }
    if (!verbose) printf ("%-*s%llu bytes\n", *j->owner ? 38 : 0, sum.names, sum.bytes);
}

static int lp_process (lp_printer *q, void *arg)
{
    lp_request *r = arg;
    lp_job *jobs = NULL;
    int n = q->private && q->fd < 0 ? 0 : lp_jobs (q, &jobs, !r->remove);
    if (n < 0) {
        free (jobs);
        if (r->all) return 0;
        printf ("%s: %s: cannot chdir to %s directory\n", r->remove ? "lprm" : "lpq",
                q->name, r->remove ? "spool" : "spooling");
        return 1;
    }
    int busy;
    char current[256] = "";
    mode_t mode = lp_lock (q, &busy, current);
    if (!r->remove && (!r->all || n)) {
        if (r->all) printf ("%s:\n", q->name);
        if (mode & S_IXUSR) {
            printf ("Warning: %s is down: ", q->name);
            lp_show_status (q);
        }
        if (mode & S_IXGRP) printf ("Warning: %s queue is turned off\n", q->name);
        if (!n) puts ("no entries");
        else {
            if (busy) lp_show_status (q);
            else if (!q->private) puts ("Warning: no daemon present");
            if (!r->verbose)
                puts ("Rank   Owner      Job  Files                                 Total Size");
        }
    }
    int rank = 0, restart = 0;
    for (int i = 0; i < n; i++) {
        lp_job *j = &jobs[i];
        if (!strcmp (j->file, current)) j->active = 1;
        if (!j->active) rank++;
        if (*j->owner && !lp_matches (r, q, j)) continue;
        if (r->remove) {
            if (!*j->owner && !(r->purge && !getuid ())) continue;
            if (!q->private && j->active && (!getuid () || !strcmp (lp_user (), j->owner))) {
                if (lp_abort_daemon (q) < 0) {
                    printf ("lprm: %s: cannot kill daemon\n", q->name);
                    free (jobs);
                    return 1;
                }
                restart = 1;
            }
            lp_remove (q, j);
        } else lp_display (q, j, rank, r->verbose);
    }
    if (r->all && n) putchar ('\n');
    free (jobs);
    if (restart && !lp_start_daemon (q, "lprm")) return 1;
    return 0;
}

static void lp_queue (WORD_LIST *words, int remove_jobs)
{
    bos_pipe_as_given ();
    const char *prog = remove_jobs ? "lprm" : "lpq", *printer = NULL;
    lp_request r = { .remove = remove_jobs };
    gethostname (r.host, sizeof r.host-1);
    bos_getopt opt;
    bos_getopt_init (&opt, prog, remove_jobs ? "P:" : "alP:", NULL, words);
    opt.short_only = opt.no_hint = 1;
    int c;
    while ((c = bos_getopt_next (&opt)) != -1) {
        if (c == 'a') r.all = 1;
        else if (c == 'l') r.verbose = 1;
        else if (c == 'P') printer = opt.optarg;
        else {
            fputs (remove_jobs ? "usage: lprm [-] [-Pprinter] [[job# ...] [user ...]]\n"
                               : "usage: lpq [-al] [-Pprinter] [job# ...] [user ...]\n", stderr);
            _exit (remove_jobs ? 2 : 1);
        }
    }
    if (!printer && !r.all) {
        printer = getenv ("PRINTER");
        if (!printer) printer = "lp";
    }
    r.args = opt.operands;
    r.n = opt.noperands;
    r.purge = remove_jobs && r.n == 1 && !strcmp (r.args[0], "-");
    int users = 0, nums = 0;
    for (int i = 0; i < r.n; i++) {
        char ch = *r.args[i];
        if (ch >= '0' && ch <= '9') nums++;
        else users++;
        if (users > 50 || nums > 50) {
            printf ("%s: %s%s%coo many %s\n", prog, printer ? printer : "",
                    printer ? ": " : "", remove_jobs ? 'T' : 't',
                    users > 50 ? "users" : "requests");
            fflush (stdout);
            _exit (1);
        }
    }
    int rc = lp_each (r.all ? NULL : printer, lp_process, &r);
    if (rc < 0) printf ("%s: %s: %s\n", prog, printer,
                        rc == -2 ? "can't open printer description file" : "unknown printer");
    if (rc) { fflush (stdout); _exit (1); }
}
#endif
