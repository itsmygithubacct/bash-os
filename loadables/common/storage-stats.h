/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "system-stats.h"

typedef struct {
    char name[1024];
    ss_count v[9];
} Storage;

static int
tapes (Storage *rows, int limit)
{
    static const char *keys[] = {"read_cnt","write_cnt","read_byte_cnt","write_byte_cnt",
        "read_ns","write_ns","io_ns","resid_cnt","other_cnt"};
    int n = 0;
    for (int i = 0; i < limit; i++) {
        char path[128];
        snprintf (path, sizeof path, "/sys/class/scsi_tape/st%d/stats", i);
        if (access (path, R_OK)) continue;
        Storage *r = rows + n++;
        snprintf (r->name, sizeof r->name, "st%d", i);
        for (int k = 0; k < 9; k++) {
            snprintf (path, sizeof path, "/sys/class/scsi_tape/st%d/stats/%s", i, keys[k]);
            FILE *f = fopen (path, "r");
            if (!f) continue;
            if (fscanf (f, "%llu", r->v + k) != 1) r->v[k] = 0;
            fclose (f);
        }
    }
    return n;
}

static int
shares (Storage *rows, int limit)
{
    FILE *f = fopen ("/proc/fs/cifs/Stats", "r");
    if (!f) return 0;
    char line[2048], name[1024];
    int n = 0;
    while (fgets (line, sizeof line, f)) {
        if (sscanf (line, "%*u) %1023s", name) == 1) {
            if (n == limit) break;
            strcpy (rows[n++].name, name);
        } else if (n) {
            ss_count *v = rows[n-1].v;
            sscanf (line, " Reads: %llu Bytes: %llu", v + 2, v);
            sscanf (line, " Writes: %llu Bytes: %llu", v + 3, v + 1);
            sscanf (line, " Opens: %llu Closes: %llu Deletes: %llu", v + 4, v + 5, v + 6);
            sscanf (line, " Creates: %llu", v + 4);
            sscanf (line, " Closes: %llu", v + 5);
        }
    }
    fclose (f);
    return n;
}

static int
storage_main (int argc, char **argv, int tape)
{
    int pretty = 0, stamp = 0, skip = 0, quiet = 0, unit = 0;
    for (int i = 1; i < argc; i++) {
        char *w = argv[i];
        if (!strcmp (w, "--human")) ss.human = 1;
        else if (!tape && !strcmp (w, "--pretty")) pretty = 1;
        else if (!tape && ss_decimals (w)) continue;
        else if (*w != '-') {
            long t = strtol (w, NULL, 10);
            if (t < 0 || t > INT_MAX) goto usage;
            if (ss.interval < 0) ss.interval = t;
            else if (!t || !ss.interval || ss.count >= 0) goto usage;
            else ss.count = t;
        } else for (char *p = w+1; *p; p++) {
            if (*p == 'V') { puts ("sysstat version 12.7.5"); return 0; }
            if (*p == 't') stamp = 1;
            else if (*p == 'h' && !tape) ss.human = pretty = 1;
            else if (*p == 'y' && tape) skip = 1;
            else if (*p == 'z' && tape) quiet = 1;
            else if (*p == 'k' && unit != 2) unit = 1;
            else if (*p == 'm' && unit != 1) unit = 2;
            else goto usage;
        }
    }
    if (tape && !unit) unit = 1;
    const char *prefix = unit == 2 ? "M" : unit ? "k" : "";
    double scale = unit == 2 ? 1048576 : unit ? 1024 : 1;
    enum { limit = 256 };
    Storage *old = calloc (limit, sizeof *old), *now = calloc (limit, sizeof *now);
    if (!old || !now) return 4;
    ss_head (ss_processors ());
    puts ("");
    fflush (stdout);
    ss_start_clock ();
    ss_count before = 0;
    int previous = 0;
    do {
        memset (now, 0, limit*sizeof *now);
        int n = tape ? tapes (now, limit) : shares (now, limit);
        if (tape && !n) {
            fputs ("No tape drives with statistics found\n", stderr);
            return 1;
        }
        ss_count up = ss_uptime ();
        double seconds = up > before ? (up-before)/100. : 1;
        if (!skip || ss.interval <= 0) {
            if (stamp) {
                time_t when = time (NULL);
                struct tm tm;
                char buf[128];
                localtime_r (&when, &tm);
                const char *fmt = getenv ("S_TIME_FORMAT");
                strftime (buf, sizeof buf, fmt && !strcmp (fmt,"ISO") ? "%Y-%m-%dT%H:%M:%S%z" : "%x %X", &tm);
                puts (buf);
            }
            if (tape) printf ("Tape:     r/s     w/s   %sB_read/s   %sB_wrtn/s  %%Rd  %%Wr  %%Oa    Rs/s    Ot/s\n", prefix, prefix);
            else {
                if (!pretty) printf ("%-22s", "Filesystem");
                printf ("%*sr%sB/s%*sw%sB/s    rops/s    wops/s         fo/s         fc/s         fd/s%s\n",
                        9-!!unit, "", prefix, 9-!!unit, "", prefix, pretty ? " Filesystem" : "");
            }
            for (int i = 0; i < n; i++) {
                int j = 0;
                while (j < previous && strcmp (old[j].name, now[i].name)) j++;
                double v[9];
                for (int k = 0; k < 9; k++)
                    v[k] = ss_minus (now[i].v[k], j < previous ? old[j].v[k] : 0)/seconds;
                if (quiet && !v[0] && !v[1] && !v[8]) continue;
                if (!pretty) ss_item (tape ? "%-5s" : "%-22s", now[i].name);
                for (int k = 0; k < (tape ? 9 : 7); k++) {
                    if (k/2 == tape) {
                        int width = tape ? 12 : 13;
                        if (ss.human) ss_amount (width, tape ? (double)(ss_count)(v[k]/1024) : v[k], tape ? "kMGTPE" : "BkMGTPE");
                        else if (tape) ss_whole (width, (long long)(v[k]/scale));
                        else ss_number (width, v[k]/scale);
                    } else if (!tape) ss_number (k < 4 ? 10 : 13, v[k]);
                    else if (k >= 4 && k <= 6) {
                        int pct = v[k] >= 1e9 ? 100 : (int)(v[k]/1e7);
                        printf (ss.human ? "%4d%%" : "%5d", pct);
                    } else ss_whole (8, v[k] >= LLONG_MAX ? LLONG_MAX : (long long)v[k]);
                }
                if (pretty) ss_item (" %s", now[i].name);
                putchar ('\n');
            }
            putchar ('\n');
            if (ss.count > 0 && !--ss.count) break;
        }
        skip = 0;
        before = up;
        previous = n;
        Storage *swap = old;
        old = now;
        now = swap;
    } while (ss.interval > 0 && ss_wait ());
    return ss_finish (0);
usage:
    fprintf (stderr, "Usage: %s [ options ] [ <interval> [ <count> ] ]\n%s\n",
             tape ? "tapestat" : "cifsiostat", tape ? "  -k | -m  -t -V -y -z --human" :
             "  -h -k | -m  -t -V --dec=N --human --pretty");
    return 1;
}
