/* SPDX-License-Identifier: MIT */
/* at.c - small at(1)-shaped scheduler loadable for bash-os.
 *
 *   at TIME      read a script from stdin and schedule it
 *   at -l        list queued jobs
 *   at -r JOBID  remove a queued job
 *   at -c JOBID  print a queued job's script
 *
 * Jobs live under ${BASHCRON_SPOOL_DIR:-/var/spool/cron}/atjobs.
 * TIME accepts now, noon, midnight, teatime, @EPOCH, EPOCH,
 * +N[s|m|h|d], or HH:MM.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <pwd.h>

#include "loadables.h"
#include "cron-access.h"

#include "at_job.h"

/* Parse civil times in one calendar so rollover follows local DST. */
static int
bat_calendar (char *text, time_t *out)
{
    time_t now = time (NULL);
    size_t n = strlen (text);
    int utc = n > 4 && !strcasecmp (text + n - 4, " UTC");
    if (utc) text[n - 4] = 0;
    struct tm today;
    if (!(utc ? gmtime_r (&now, &today) : localtime_r (&now, &today))) return -1;
    struct tm tm = today;
    tm.tm_sec = 0;
    char *date = text, *end = NULL;
    int has_clock = 0, explicit_day = 0, roll_year = 0;
    const char *clocks[] = {"%I:%M %p", "%I %p", "%H:%M", NULL};
    for (int i = 0; clocks[i]; i++) {
        struct tm trial = tm;
        trial.tm_min = 0;
        end = strptime (text, clocks[i], &trial);
        if (end && (!*end || *end == ' ')) { tm = trial; has_clock = 1; break; }
    }
    if (!has_clock) {
        size_t k = strcspn (text, " ");
        if (k == 4 && strspn (text, "0123456789") == 4) {
            char digits[5]; memcpy (digits, text, 4); digits[4] = 0;
            tm.tm_min = atoi (digits + 2); digits[2] = 0; tm.tm_hour = atoi (digits);
            if (tm.tm_min > 59 || tm.tm_hour > 23) return -1;
        } else if (k == 4 && !strncasecmp (text, "noon", k)) tm.tm_hour = 12, tm.tm_min = 0;
        else if (k == 8 && !strncasecmp (text, "midnight", k)) tm.tm_hour = tm.tm_min = 0;
        else if (k == 7 && !strncasecmp (text, "teatime", k)) tm.tm_hour = 16, tm.tm_min = 0;
        else k = 0;
        if (k) { end = text + k; has_clock = 1; }
    }
    if (has_clock) date = end + strspn (end, " ");
    if (!strcasecmp (date, "tomorrow")) { tm.tm_mday++; explicit_day = 1; }
    else if (!strcasecmp (date, "today")) explicit_day = 1;
    else if (*date) {
        const char *formats[] = {"%m%d%y", "%m%d%Y", "%m/%d/%Y", "%m/%d/%y",
                                "%d.%m.%Y", "%d.%m.%y", "%Y-%m-%d", "%b %d %Y", "%b %d", NULL};
        int parsed = 0;
        for (int i = 0; formats[i]; i++) {
            size_t len = strlen (date);
            if ((i == 0 && len != 6) || (i == 1 && len != 8)) continue;
            struct tm trial = tm;
            end = strptime (date, formats[i], &trial);
            if (!end || *end) continue;
            if (trial.tm_year < 0) continue;
            tm = trial; parsed = 1; roll_year = i == 8; break;
        }
        if (!parsed) return -1;
        explicit_day = 1;
    } else if (!has_clock) return -1;
    int day = tm.tm_mday;
    tm.tm_isdst = -1;
    time_t t = utc ? timegm (&tm) : mktime (&tm);
    if (t == (time_t)-1 || (day <= 31 && tm.tm_mday != day && strcasecmp (date, "tomorrow"))) return -1;
    if (t < now - now % 60) {
        if (roll_year) tm.tm_year++;
        else if (!explicit_day) tm.tm_mday++;
        else return -2;   /* a given day already gone: refused, not garbled */
        tm.tm_isdst = -1;
        t = utc ? timegm (&tm) : mktime (&tm);
    }
    *out = t;
    return 0;
}

static int
bat_parse_base (const char *s, time_t *out)
{
    time_t now = time (NULL);
    if (!s || !*s)
        return -1;
    if (!strcmp (s, "now")) {
        *out = now;
        return 0;
    }
    if (!strcmp (s, "noon") || !strcmp (s, "midnight") || !strcmp (s, "teatime")) {
        struct tm tm;
        localtime_r (&now, &tm);
        if (!strcmp (s, "noon")) {
            tm.tm_hour = 12;
            tm.tm_min = 0;
        } else if (!strcmp (s, "teatime")) {
            tm.tm_hour = 16;
            tm.tm_min = 0;
        } else {
            tm.tm_hour = 0;
            tm.tm_min = 0;
        }
        tm.tm_sec = 0;
        time_t t = mktime (&tm);
        if (t < now)
            t += 86400;
        *out = t;
        return 0;
    }
    if (s[0] == '@')
        s++;
    if (isdigit ((unsigned char)s[0])) {
        char *end = NULL;
        errno = 0;
        long long v = strtoll (s, &end, 10);
        if (end && *end == '\0') {
            if (errno == ERANGE || v < 0 || (long long) (time_t) v != v) return -1;
            *out = (time_t) v;
            return 0;
        }
    }
    if (s[0] == '+') {
        char *end = NULL;
        if (!isdigit ((unsigned char) s[1])) return -1;
        errno = 0;
        long long n = strtoll (s + 1, &end, 10);
        if (errno == ERANGE || end == s + 1 || n < 0)
            return -1;
        long mult = 1;
        if (*end == 'm') mult = 60;
        else if (*end == 'h') mult = 3600;
        else if (*end == 'd') mult = 86400;
        else if (*end == 's' || *end == '\0') mult = 1;
        else return -1;
        if (end[0] && end[1])
            return -1;
        if (now < 0 || (unsigned long long) n >
            ((unsigned long long) LLONG_MAX - (unsigned long long) now) / (unsigned long) mult)
            return -1;
        long long value = (long long) now + n * mult;
        if ((long long) (time_t) value != value) return -1;
        *out = (time_t) value;
        return 0;
    }
    char *hend, *mend;
    errno = 0;
    long hh = strtol (s, &hend, 10);
    if (errno || !isdigit ((unsigned char) *s) || *hend != ':' || hh < 0 || hh > 23 ||
        !isdigit ((unsigned char) hend[1])) return -1;
    long mm = strtol (hend + 1, &mend, 10);
    if (!errno && !*mend && mm >= 0 && mm <= 59) {
        struct tm tm;
        localtime_r (&now, &tm);
        tm.tm_hour = hh;
        tm.tm_min = mm;
        tm.tm_sec = 0;
        time_t t = mktime (&tm);
        if (t < now)
            t += 86400;
        *out = t;
        return 0;
    }
    return -1;
}


/* TIME as at(1) takes it, possibly in several words: a base time
   (now, noon, midnight, teatime, HH:MM, @EPOCH, EPOCH or +N[smhd]),
   then optionally today or tomorrow and "+ N UNIT" with UNIT minutes,
   hours, days, weeks, months or years, or next UNIT (x6-018, a1-112). */
static int
bat_parse_time (const char *given, time_t *out)
{
    time_t t;
    char calendar[512], spec[512];
    /* "next PERIOD" is at's other increment, the same as "+ 1 PERIOD". */
    size_t o = 0;
    for (const char *g = given; *g && o + 4 < sizeof spec; ) {
        if (!strncasecmp (g, "next", 4) && (g == given || g[-1] == ' ') && (g[4] == ' ' || !g[4])) {
            memcpy (spec + o, "+ 1", 3); o += 3; g += 4;
        } else spec[o++] = *g++;
    }
    spec[o] = 0;
    snprintf (calendar, sizeof calendar, "%s", spec);
    char *relative = calendar[0] == '+' ? NULL : strchr (calendar, '+');
    char *r = relative ? (char *) spec + (relative - calendar) : (char *) spec + strlen (spec);
    if (relative) {
        while (relative > calendar && relative[-1] == ' ') relative--;
        *relative = 0;
    }
    int cal = bat_calendar (calendar, &t);
    if (cal == -2) return -2;
    if (cal < 0) {
        if (strspn (calendar, "0123456789") == strlen (calendar) &&
            (strlen (calendar) == 4 || strlen (calendar) == 6 || strlen (calendar) == 8)) return -1;
        if (bat_parse_base (calendar, &t) < 0) return -1;
    }
    if (*r == '+') {
        r++;
        while (*r == ' ') r++;
        if (!isdigit ((unsigned char) *r)) return -1;
        char *end;
        errno = 0;
        long long count = strtoll (r, &end, 10);
        if (errno || count < 0 || count > 1000000) return -1;
        while (*end == ' ') end++;
        static const struct { const char *name; long mult; } units[] = {
            { "minute", 60 }, { "minutes", 60 }, { "min", 60 }, { "hour", 3600 },
            { "hours", 3600 }, { "day", 86400 }, { "days", 86400 },
            { "week", 604800 }, { "weeks", 604800 }, { "month", -1 }, { "months", -1 },
            { "year", -12 }, { "years", -12 }, { NULL, 0 } };
        long mult = 0;
        size_t ul = strcspn (end, " ");
        for (int k = 0; units[k].name; k++)
            if (strlen (units[k].name) == ul && !strncasecmp (end, units[k].name, ul))
                mult = units[k].mult;
        if (!mult) return -1;
        if (mult < 0) {
            /* Months and years move the calendar date, not a fixed span. */
            struct tm tm;
            localtime_r (&t, &tm);
            tm.tm_mon += (int) (count * -mult);
            tm.tm_isdst = -1;
            t = mktime (&tm);
            if (t == (time_t) -1) return -1;
        } else
            t += (time_t) (count * mult);
        r = end + ul;
        while (*r == ' ') r++;
    }
    if (*r)
        return -1;
    *out = t;
    return 0;
}

/* -t [[CC]YY]MMDDhhmm[.ss] (x6-040). */
static int
bat_parse_stamp (const char *s, time_t *out)
{
    size_t len = strlen (s), digits = strcspn (s, ".");
    int sec = 0;
    if (digits < len) {
        if (len - digits != 3 || !isdigit ((unsigned char) s[digits + 1]) ||
            !isdigit ((unsigned char) s[digits + 2]))
            return -1;
        sec = (s[digits + 1] - '0') * 10 + (s[digits + 2] - '0');
    }
    if (digits != 8 && digits != 10 && digits != 12)
        return -1;
    int v[6] = { 0 };
    for (size_t k = 0; k < digits; k++)
        if (!isdigit ((unsigned char) s[k])) return -1;
    const char *p = s;
    struct tm tm;
    time_t now = time (NULL);
    localtime_r (&now, &tm);
    int year = tm.tm_year + 1900;
    if (digits == 12) {
        year = 0;
        for (int k = 0; k < 4; k++) year = year * 10 + (*p++ - '0');
    } else if (digits == 10) {
        int yy = (p[0] - '0') * 10 + (p[1] - '0');
        p += 2;
        year = yy < 69 ? 2000 + yy : 1900 + yy;
    }
    for (int k = 0; k < 4; k++, p += 2)
        v[k] = (p[0] - '0') * 10 + (p[1] - '0');
    if (v[0] < 1 || v[0] > 12 || v[1] < 1 || v[1] > 31 || v[2] > 23 || v[3] > 59 || sec > 60)
        return -1;
    memset (&tm, 0, sizeof tm);
    tm.tm_year = year - 1900;
    tm.tm_mon = v[0] - 1;
    tm.tm_mday = v[1];
    tm.tm_hour = v[2];
    tm.tm_min = v[3];
    tm.tm_sec = sec;
    tm.tm_isdst = -1;
    time_t t = mktime (&tm);
    if (t == (time_t) -1)
        return -1;
    *out = t;
    return 0;
}

static int
bat_job_path (const char *jobid, char *buf, size_t buflen)
{
    if (!jobid || !*jobid || strchr (jobid, '/') || strstr (jobid, ".."))
        return -1;
    char dir[PATH_MAX];
    if (bat_at_dir (dir, sizeof dir) < 0)
        return -1;
    return snprintf (buf, buflen, "%s/%s.job", dir, jobid) < (int) buflen ? 0 : -1;
}

static int
bat_output_status (int bad)
{
    if (fflush (stdout) == EOF || ferror (stdout)) bad = 1;
    if (bad) clearerr (stdout);
    return bad ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

static int
bat_name_cmp (const void *a, const void *b)
{
    const char *x = *(const char *const *) a, *y = *(const char *const *) b;
    char *ex, *ey;
    unsigned long long nx = strtoull (x, &ex, 10), ny = strtoull (y, &ey, 10);
    if (nx != ny) return nx < ny ? -1 : 1;
    return strcmp (x, y);
}

static int
bat_print_entry (const char *id, int idlen, long long run_at, char q, const char *user)
{
    time_t t = (time_t) run_at;
    struct tm tm;
    char when[64] = "";
    if (localtime_r (&t, &tm))
        strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", &tm);
    return printf ("%.*s\t%s %c %s\n", idlen, id, when, q, user) < 0;
}

/* Through the helper: one "ID RUN_AT QUEUE USER" line per job the caller
   owns, already in job order. */
static int
bat_list_helper (const char *helper, char queue)
{
    char q[2] = { queue, 0 }, *out = NULL;
    char *argv[] = { (char *) "at-spool", (char *) "list", queue ? q : NULL, NULL };
    int rc = bat_run_helper (helper, argv, NULL, 0, &out);
    int bad = rc != 0 || !out;
    for (char *line = out, *nl; line && *line; line = nl ? nl + 1 : line + strlen (line)) {
        nl = strchr (line, '\n');
        if (nl) *nl = 0;
        char id[64], user[256], qq;
        long long run_at;
        if (sscanf (line, "%63s %lld %c %255s", id, &run_at, &qq, user) == 4)
            bad |= bat_print_entry (id, (int) strlen (id), run_at, qq, user);
        if (!nl) break;
    }
    free (out);
    return bat_output_status (bad);
}

/* atq's listing: job number, scheduled time, queue and owner, for the
   jobs in QUEUE (every queue when 0) (x6-019, x6-041). The owner is the
   job file's owner, which is who the job runs as. */
static int
bat_list (char queue)
{
    const char *helper = bat_helper ();
    if (helper)
        return bat_list_helper (helper, queue);
    char dir[PATH_MAX];
    if (bat_at_dir (dir, sizeof dir) < 0)
        return EXECUTION_FAILURE;

    DIR *d = opendir (dir);
    if (!d) {
        builtin_error ("open atjobs: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    char **names = NULL;
    size_t n = 0, cap = 0;
    struct dirent *de;
    while ((de = readdir (d)) != NULL) {
        const char *name = de->d_name;
        size_t len = strlen (name);
        if (name[0] == '.' || len <= 4 || strcmp (name + len - 4, ".job") != 0)
            continue;
        if (n == cap) {
            cap = cap ? cap * 2 : 16;
            char **g = realloc (names, cap * sizeof *names);
            if (!g) break;
            names = g;
        }
        names[n++] = savestring (name);
    }
    int bad = closedir (d) < 0;
    if (n > 1) qsort (names, n, sizeof *names, bat_name_cmp);
    for (size_t i = 0; i < n; i++) {
        char path[PATH_MAX], line[512];
        long long run_at = 0;
        char q = 'a', user[256] = "";
        size_t len = strlen (names[i]);
        /* batch(1) names its jobs SECONDS.PID.SEQ: queue b. */
        if (strchr (names[i], '.') != names[i] + len - 4) q = 'b';
        if (snprintf (path, sizeof path, "%s/%s", dir, names[i]) < (int) sizeof path) {
            struct stat st;
            struct passwd *pw;
            if (stat (path, &st) == 0 && st.st_uid != geteuid ()
                && (pw = getpwuid (st.st_uid)) && pw->pw_name)
                snprintf (user, sizeof user, "%s", pw->pw_name);
            FILE *f = fopen (path, "r");
            if (f) {
                for (int k = 0; k < 3 && fgets (line, sizeof line, f); k++) {
                    (void) sscanf (line, "# run_at=%lld", &run_at);
                    (void) sscanf (line, "# queue=%c", &q);
                    if (!*user) (void) sscanf (line, "# user=%255s", user);
                }
                fclose (f);
            }
        }
        if (!queue || q == queue)
            bad |= bat_print_entry (names[i], (int) (len - 4), run_at, q, *user ? user : bat_user ());
        free (names[i]);
    }
    free (names);
    return bat_output_status (bad);
}
static int
bat_cat (const char *jobid)
{
    const char *helper = bat_helper ();
    if (helper) {
        char *argv[] = { (char *) "at-spool", (char *) "cat", (char *) jobid, NULL };
        return bat_run_helper (helper, argv, NULL, 0, NULL) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
    }
    char path[PATH_MAX];
    if (bat_job_path (jobid, path, sizeof path) < 0) {
        builtin_error ("bad job id");
        return EX_USAGE;
    }
    FILE *f = fopen (path, "r");
    if (!f) {
        if (errno == ENOENT) fprintf (stderr, "Cannot find jobid %s\n", jobid);
        else builtin_error ("open job: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    char line[4096];
    if (fgets (line, sizeof line, f) == NULL) {
        fclose (f);
        return EXECUTION_FAILURE;
    }
    size_t n;
    int bad = 0;
    while ((n = fread (line, 1, sizeof line, f)) > 0)
        if (fwrite (line, 1, n, stdout) != n) { bad = 1; break; }
    if (ferror (f)) bad = 1;
    if (fclose (f) != 0) bad = 1;
    return bat_output_status (bad);
}

static int
bat_remove (WORD_LIST *ids)
{
    int rc = EXECUTION_SUCCESS;
    const char *helper = bat_helper ();
    if (helper) {
        int n = 0;
        for (WORD_LIST *l = ids; l; l = l->next) n++;
        char **argv = calloc ((size_t) n + 3, sizeof *argv);
        if (!argv) return EXECUTION_FAILURE;
        argv[0] = (char *) "at-spool";
        argv[1] = (char *) "remove";
        n = 2;
        for (WORD_LIST *l = ids; l; l = l->next) argv[n++] = l->word->word;
        rc = bat_run_helper (helper, argv, NULL, 0, NULL) == 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
        free (argv);
        return rc;
    }
    for (; ids; ids = ids->next) {
        char path[PATH_MAX];
        const char *id = ids->word->word;
        if (bat_job_path (id, path, sizeof path) < 0 || unlink (path) < 0) {
            fprintf (stderr, "Cannot find jobid %s\n", id);
            rc = EXECUTION_FAILURE;
        }
    }
    return rc;
}

static int
bat_queue_ok (const char *q)
{
    return q && isalpha ((unsigned char) q[0]) && !q[1];
}

static int at_run (char mode, char queue, int batch, const char *file, const char *stamp, WORD_LIST *list);

int
at_builtin (WORD_LIST *list)
{
    struct passwd *caller = getpwuid (getuid ());
    if (!cron_access ("at", caller ? caller->pw_name : NULL, 0)) {
        fputs ("You do not have permission to use at.\n", stderr);
        return EXECUTION_FAILURE;
    }
    char queue = 0, mode = 0;
    int batch = 0;
    const char *file = NULL, *stamp = NULL;
    if (!list) {
        builtin_error ("usage: at [-q QUEUE] [-f FILE] [-t TIME | TIME] | at -l | at -r JOBID... | at -c JOBID...");
        return EX_USAGE;
    }
    /* Options: -q QUEUE, -f FILE, -t STAMP (x6-037, x6-040), -m, -M, -v;
       -l lists, -r and -d remove, -c prints, -b is batch (a1-135).
       Options may follow the time words, as with glibc getopt; only --
       ends them (a1-125). */
    WORD_LIST *ops = NULL, **tail = &ops;
    int rc = -1;
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (w[0] != '-' || !w[1]) {
            WORD_LIST *n = (WORD_LIST *) xmalloc (sizeof *n);
            n->word = list->word; n->next = NULL;
            *tail = n; tail = &n->next;
            continue;
        }
        for (const char *c = w + 1; *c; c++) {
            switch (*c) {
            case 'm': case 'M': case 'v': break;
            case 'V': fputs ("at version 0.1.5 (bash-os)\n", stderr); rc = EXECUTION_SUCCESS; goto out;
            case 'l': mode = 'l'; break;
            case 'r': case 'd': mode = 'r'; break;
            case 'c': mode = 'c'; break;
            case 'b': batch = 1; break;
            case 'q': case 'f': case 't': {
                const char *val = c[1] ? c + 1 : (list->next ? list->next->word->word : NULL);
                if (!val) {
                    builtin_error ("option requires an argument -- '%c'", *c);
                    rc = EX_USAGE; goto out;
                }
                if (!c[1]) list = list->next;
                if (*c == 'q') {
                    if (!bat_queue_ok (val)) { builtin_error ("bad queue specification"); rc = EX_USAGE; goto out; }
                    queue = val[0];
                } else if (*c == 'f') file = val;
                else stamp = val;
                goto next_word;  /* the value ends this word */
            }
            default:
                builtin_error ("invalid option -- '%c'", *c);
                rc = EX_USAGE; goto out;
            }
        }
    next_word:
        if (!list) break;
    }
    for (; list; list = list->next) {
        WORD_LIST *n = (WORD_LIST *) xmalloc (sizeof *n);
        n->word = list->word; n->next = NULL;
        *tail = n; tail = &n->next;
    }
    rc = at_run (mode, queue, batch, file, stamp, ops);
out:
    while (ops) { WORD_LIST *n = ops->next; free (ops); ops = n; }
    return rc;
}

static int
at_run (char mode, char queue, int batch, const char *file, const char *stamp, WORD_LIST *list)
{
    if (mode == 'l') {
        if (list) {
            builtin_error ("-l takes no arguments (got '%s')", list->word->word);
            return EX_USAGE;
        }
        return bat_list (queue);
    }
    if (mode == 'r' || mode == 'c') {
        if (!list) {
            builtin_error ("-%c requires a JOBID", mode);
            return EX_USAGE;
        }
        if (mode == 'r')
            return bat_remove (list);
        int rc = EXECUTION_SUCCESS;
        for (; list; list = list->next)
            if (bat_cat (list->word->word) != EXECUTION_SUCCESS) rc = EXECUTION_FAILURE;
        return rc;
    }
    time_t run_at;
    if (stamp) {
        if (list) {
            builtin_error ("unexpected extra argument");
            return EX_USAGE;
        }
        if (bat_parse_stamp (stamp, &run_at) < 0) {
            fputs ("Garbled time\n", stderr);
            return EXECUTION_FAILURE;
        }
    } else if (batch && !list) {
        run_at = time (NULL);
        run_at -= run_at % 60;
    } else {
        if (!list) {
            fputs ("Garbled time\n", stderr);
            return EXECUTION_FAILURE;
        }
        char spec[512] = "";
        for (WORD_LIST *l = list; l; l = l->next) {
            size_t sl = strlen (spec);
            if (snprintf (spec + sl, sizeof spec - sl, "%s%s", sl ? " " : "", l->word->word) >= (int) (sizeof spec - sl)) {
                builtin_error ("time specification too long");
                return EX_USAGE;
            }
        }
        int prc = bat_parse_time (spec, &run_at);
        if (prc == -2) {
            fputs ("at: refusing to create job destined in the past\n", stderr);
            return EXECUTION_FAILURE;
        }
        if (prc < 0) {
            /* at's own wording and status for a time it cannot read (a1-112). */
            const char *last = strrchr (spec, ' ');
            fprintf (stderr, "syntax error. Last token seen: %s\nGarbled time\n", last ? last + 1 : spec);
            return EXECUTION_FAILURE;
        }
        if (spec[0] != '@' && spec[0] != '+' && strspn (spec, "0123456789") != strlen (spec))
            run_at -= run_at % 60;
    }
    char *script = NULL;
    size_t len = 0;
    int infd = STDIN_FILENO, saved = -1;
    if (file) {
        infd = open (file, O_RDONLY | O_CLOEXEC);
        if (infd < 0) {
            fprintf (stderr, "Cannot open input file %s: %s\n", file, strerror (errno));
            return EXECUTION_FAILURE;
        }
        saved = dup (STDIN_FILENO);
        dup2 (infd, STDIN_FILENO);
        close (infd);
    }
    int rd = bat_read_stdin (&script, &len);
    int rerr = errno;
    if (saved >= 0) {
        dup2 (saved, STDIN_FILENO);
        close (saved);
    }
    if (rd < 0) {
        builtin_error ("read stdin: %s", strerror (rerr));
        return EXECUTION_FAILURE;
    }
    int rc = bat_schedule (run_at, script, len, queue ? queue : batch ? 'b' : 'a');
    free (script);
    return rc;
}

char *at_doc[] = {
    "Schedule one-shot jobs (small POSIX at subset).",
    "",
    "    at TIME      read commands from stdin and queue them",
    "    at -l        list queued job ids",
    "    at -r JOBID  remove a queued job",
    "    at -c JOBID  print a queued job script",
    "",
    "TIME accepts now, noon, midnight, teatime, @EPOCH, EPOCH,",
    "+N[s|m|h|d], or HH:MM.",
    "",
    "TIME may take several words: today or tomorrow, then + N minutes,",
    "hours, days, weeks, months or years; next UNIT is the same as",
    "+ 1 UNIT.  -t [[CC]YY]MMDDhhmm[.ss] gives the time as a stamp,",
    "-f FILE reads the commands from FILE and -q Q picks the queue",
    "(a by default).  -l lists job number, time, queue and owner; -r and",
    "-c take several job ids.  -b queues the job like batch.  Options",
    "may also follow the time.  The job runs in the current directory with",
    "the current umask and exported variables.",
    (char *)NULL
};

struct builtin at_struct = {
    "at",
    at_builtin,
    BUILTIN_ENABLED,
    at_doc,
    "at [-b] [-q Q] [-f FILE] [-t STAMP | TIME] | at -l | at -r JOBID... | at -c JOBID...",
    0
};
