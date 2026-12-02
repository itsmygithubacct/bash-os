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

static const char *
bat_spool_root (void)
{
    const char *s = getenv ("BASHCRON_SPOOL_DIR");
    return (s && *s) ? s : "/var/spool/cron";
}

static int
bat_mkdir_p (const char *path)
{
    char tmp[PATH_MAX];
    size_t len = strlen (path);
    if (len == 0 || len >= sizeof tmp)
        return -1;
    memcpy (tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir (tmp, 0700) < 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir (tmp, 0700) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int
bat_at_dir (char *buf, size_t buflen)
{
    if (snprintf (buf, buflen, "%s/atjobs", bat_spool_root ()) >= (int) buflen)
        return -1;
    return bat_mkdir_p (buf);
}

static int
bat_read_stdin (char **out, size_t *outlen)
{
    size_t cap = 4096, len = 0;
    char *buf = malloc (cap);
    if (!buf)
        return -1;
    for (;;) {
        if (len + 2048 + 1 > cap) {
            if (cap > SIZE_MAX / 2) { free (buf); errno = EOVERFLOW; return -1; }
            cap *= 2;
            char *nb = realloc (buf, cap);
            if (!nb) {
                free (buf);
                return -1;
            }
            buf = nb;
        }
        ssize_t n = read (STDIN_FILENO, buf + len, 2048);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) { free (buf); return -1; }
        if (n == 0) break;
        len += (size_t) n;
    }
    buf[len] = '\0';
    *out = buf;
    *outlen = len;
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
   hours, days or weeks (x6-018). */
static int
bat_parse_time (const char *spec, time_t *out)
{
    char buf[512];
    if (snprintf (buf, sizeof buf, "%s", spec) >= (int) sizeof buf)
        return -1;
    char *words[16];
    int n = 0;
    for (char *t = strtok (buf, " \t"); t; t = strtok (NULL, " \t")) {
        if (n == 16) return -1;
        words[n++] = t;
    }
    if (n == 0)
        return -1;
    /* "now+1" and "+1day" come apart from their neighbours. */
    char base[64];
    char *plus = (words[0][0] != '+') ? strchr (words[0], '+') : NULL;
    if (plus) {
        size_t bl = (size_t) (plus - words[0]);
        if (bl >= sizeof base) return -1;
        memcpy (base, words[0], bl);
        base[bl] = '\0';
    } else if (snprintf (base, sizeof base, "%s", words[0]) >= (int) sizeof base)
        return -1;
    for (char *c = base; *c; c++) *c = tolower ((unsigned char) *c);
    time_t t;
    if (bat_parse_base (base, &t) < 0)
        return -1;
    int i = 1;
    char rest[512] = "";
    if (plus) snprintf (rest, sizeof rest, "%s", plus);
    for (; i < n; i++) {
        size_t rl = strlen (rest);
        if (snprintf (rest + rl, sizeof rest - rl, "%s%s", rl ? " " : "", words[i]) >= (int) (sizeof rest - rl))
            return -1;
    }
    char *r = rest;
    while (*r == ' ') r++;
    if (!strncasecmp (r, "today", 5) && (!r[5] || r[5] == ' ')) {
        r += 5;
    } else if (!strncasecmp (r, "tomorrow", 8) && (!r[8] || r[8] == ' ')) {
        r += 8;
        struct tm a, b;
        time_t now = time (NULL);
        localtime_r (&now, &a);
        localtime_r (&t, &b);
        if (!strcmp (base, "now") || (a.tm_yday == b.tm_yday && a.tm_year == b.tm_year))
            t += 86400;
    }
    while (*r == ' ') r++;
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
            { "week", 604800 }, { "weeks", 604800 }, { NULL, 0 } };
        long mult = 0;
        size_t ul = strcspn (end, " ");
        for (int k = 0; units[k].name; k++)
            if (strlen (units[k].name) == ul && !strncasecmp (end, units[k].name, ul))
                mult = units[k].mult;
        if (!mult) return -1;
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

static void
bat_quote (FILE *f, const char *v)
{
    fputc ('\'', f);
    for (; *v; v++) {
        if (*v == '\'') fputs ("'\\''", f);
        else fputc (*v, f);
    }
    fputc ('\'', f);
}

static int
bat_valid_name (const char *s, size_t n)
{
    if (!n || !(isalpha ((unsigned char) *s) || *s == '_')) return 0;
    for (size_t i = 1; i < n; i++)
        if (!(isalnum ((unsigned char) s[i]) || s[i] == '_')) return 0;
    return 1;
}

/* The job runs where it was submitted, with the submitter's umask and
   exported variables, as at(1) jobs do (x6-107). */
static void
bat_write_context (FILE *f)
{
    static const char *const skip[] = { "TERM", "DISPLAY", "_", "SHELLOPTS", "BASHOPTS",
        "BASH_VERSINFO", "EUID", "GROUPS", "PPID", "UID", "SHLVL", NULL };
    mode_t mask = umask (0);
    umask (mask);
    fprintf (f, "umask %03o\n", (unsigned) mask);
    maybe_make_export_env ();
    for (char **e = export_env; e && *e; e++) {
        const char *eq = strchr (*e, '=');
        if (!eq || !bat_valid_name (*e, (size_t) (eq - *e))) continue;
        int skipped = 0;
        for (int k = 0; skip[k]; k++)
            if (strlen (skip[k]) == (size_t) (eq - *e) && !strncmp (*e, skip[k], eq - *e)) skipped = 1;
        if (skipped) continue;
        fprintf (f, "%.*s=", (int) (eq - *e), *e);
        bat_quote (f, eq + 1);
        fprintf (f, "; export %.*s\n", (int) (eq - *e), *e);
    }
    char cwd[PATH_MAX];
    if (getcwd (cwd, sizeof cwd)) {
        fputs ("cd ", f);
        bat_quote (f, cwd);
        fputs (" || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n", f);
    }
}

static const char *
bat_user (void)
{
    struct passwd *pw = getpwuid (geteuid ());
    if (pw && pw->pw_name) return pw->pw_name;
    const char *u = getenv ("USER");
    return u && *u ? u : "unknown";
}

/* Next job number from the spool's .SEQ, as at(1) numbers its jobs. */
static long
bat_next_seq (const char *dir)
{
    char seqpath[PATH_MAX];
    long seq = 0;
    if (snprintf (seqpath, sizeof seqpath, "%s/.SEQ", dir) >= (int) sizeof seqpath)
        return 1;
    FILE *f = fopen (seqpath, "r");
    if (f) {
        if (fscanf (f, "%lx", &seq) != 1) seq = 0;
        fclose (f);
    }
    return seq + 1;
}

static void
bat_save_seq (const char *dir, long seq)
{
    char seqpath[PATH_MAX];
    if (snprintf (seqpath, sizeof seqpath, "%s/.SEQ", dir) >= (int) sizeof seqpath)
        return;
    FILE *f = fopen (seqpath, "w");
    if (f) {
        fprintf (f, "%lx\n", seq);
        fclose (f);
    }
}

static int
bat_schedule (time_t run_at, const char *script, size_t script_len, char queue)
{
    char dir[PATH_MAX], path[PATH_MAX], tmp[PATH_MAX];
    if (bat_at_dir (dir, sizeof dir) < 0) {
        builtin_error ("mkdir atjobs: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (snprintf (tmp, sizeof tmp, "%s/.new.%ld.XXXXXX", dir, (long) getpid ()) >= (int) sizeof tmp) {
        builtin_error ("job path too long");
        return EXECUTION_FAILURE;
    }
    /* Cron scans only *.job. Keep an incomplete script hidden until close. */
    int fd = mkstemp (tmp);
    if (fd < 0) { builtin_error ("create job: %s", strerror (errno)); return EXECUTION_FAILURE; }
    FILE *f = NULL;
    if (fcntl (fd, F_SETFD, FD_CLOEXEC) >= 0) f = fdopen (fd, "w");
    if (!f) {
        close (fd);
        unlink (tmp);
        builtin_error ("create job: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    int bad = fprintf (f, "# run_at=%lld\n# queue=%c\n# user=%s\n",
                       (long long) run_at, queue, bat_user ()) < 0;
    bat_write_context (f);
    if (script_len && fwrite (script, 1, script_len, f) != script_len) bad = 1;
    if (script_len == 0 || script[script_len - 1] != '\n')
        if (fputc ('\n', f) == EOF) bad = 1;
    if (ferror (f)) bad = 1;
    if (fclose (f) != 0) bad = 1;
    if (bad) {
        unlink (tmp);
        builtin_error ("write job: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    /* link publishes atomically without replacing an existing job. */
    long seq = bat_next_seq (dir);
    int linked = -1, saved = 0;
    for (int tries = 0; tries < 100000; tries++, seq++) {
        if (snprintf (path, sizeof path, "%s/%ld.job", dir, seq) >= (int) sizeof path) break;
        if ((linked = link (tmp, path)) == 0 || errno != EEXIST) { saved = errno; break; }
    }
    if (linked < 0) {
        unlink (tmp);
        builtin_error ("publish job: %s", strerror (saved));
        return EXECUTION_FAILURE;
    }
    bat_save_seq (dir, seq);
    if (unlink (tmp) < 0) builtin_warning ("remove job temp: %s", strerror (errno));
    int output_error = printf ("job %ld scheduled for %lld\n", seq, (long long) run_at) < 0;
    return bat_output_status (output_error);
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

/* atq's listing: job number, scheduled time, queue and owner, for the
   jobs in QUEUE (every queue when 0) (x6-019, x6-041). */
static int
bat_list (char queue)
{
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
            FILE *f = fopen (path, "r");
            if (f) {
                for (int k = 0; k < 3 && fgets (line, sizeof line, f); k++) {
                    (void) sscanf (line, "# run_at=%lld", &run_at);
                    (void) sscanf (line, "# queue=%c", &q);
                    (void) sscanf (line, "# user=%255s", user);
                }
                fclose (f);
            }
        }
        if (!queue || q == queue) {
            time_t t = (time_t) run_at;
            struct tm tm;
            char when[64] = "";
            if (localtime_r (&t, &tm))
                strftime (when, sizeof when, "%a %b %e %H:%M:%S %Y", &tm);
            if (printf ("%.*s\t%s %c %s\n", (int) (len - 4), names[i], when, q,
                        *user ? user : bat_user ()) < 0)
                bad = 1;
        }
        free (names[i]);
    }
    free (names);
    return bat_output_status (bad);
}
static int
bat_cat (const char *jobid)
{
    char path[PATH_MAX];
    if (bat_job_path (jobid, path, sizeof path) < 0) {
        builtin_error ("bad job id");
        return EX_USAGE;
    }
    FILE *f = fopen (path, "r");
    if (!f) {
        builtin_error ("open job: %s", strerror (errno));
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

int
at_builtin (WORD_LIST *list)
{
    char queue = 0, mode = 0;
    const char *file = NULL, *stamp = NULL;
    if (!list) {
        builtin_error ("usage: at [-q QUEUE] [-f FILE] [-t TIME | TIME] | at -l | at -r JOBID... | at -c JOBID...");
        return EX_USAGE;
    }
    /* Options: -q QUEUE, -f FILE, -t STAMP (x6-037, x6-040), -m, -M, -v;
       -l lists, -r and -d remove, -c prints. */
    while (list && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        for (const char *c = w + 1; *c; c++) {
            switch (*c) {
            case 'm': case 'M': case 'v': break;
            case 'l': mode = 'l'; break;
            case 'r': case 'd': mode = 'r'; break;
            case 'c': mode = 'c'; break;
            case 'q': case 'f': case 't': {
                const char *val = c[1] ? c + 1 : (list->next ? list->next->word->word : NULL);
                if (!val) {
                    builtin_error ("option requires an argument -- '%c'", *c);
                    return EX_USAGE;
                }
                if (!c[1]) list = list->next;
                if (*c == 'q') {
                    if (!bat_queue_ok (val)) { builtin_error ("bad queue specification"); return EX_USAGE; }
                    queue = val[0];
                } else if (*c == 'f') file = val;
                else stamp = val;
                goto next_word;  /* the value ends this word */
            }
            default:
                builtin_error ("invalid option -- '%c'", *c);
                return EX_USAGE;
            }
        }
    next_word:
        list = list->next;
    }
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
        if (bat_parse_time (spec, &run_at) < 0) {
            builtin_error ("unsupported time: %s", spec);
            return EX_USAGE;
        }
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
    int rc = bat_schedule (run_at, script, len, queue ? queue : 'a');
    free (script);
    return rc;
}

char *at_doc[] = {
    "Schedule one-shot jobs (small POSIX at subset).",
    "",
    "    at [-q Q] [-f FILE] TIME   queue commands (from stdin or FILE)",
    "    at [-q Q] [-f FILE] -t [[CC]YY]MMDDhhmm[.ss]",
    "    at -l [-q Q]               list queued jobs",
    "    at -r JOBID...             remove queued jobs",
    "    at -c JOBID...             print queued job scripts",
    "",
    "TIME is now, noon, midnight, teatime, HH:MM, @EPOCH, EPOCH or",
    "+N[s|m|h|d], optionally followed by today or tomorrow and by",
    "+ N minutes|hours|days|weeks.  The job runs in the current directory",
    "with the current umask and exported variables.",
    (char *)NULL
};

struct builtin at_struct = {
    "at",
    at_builtin,
    BUILTIN_ENABLED,
    at_doc,
    "at [-q Q] [-f FILE] [-t STAMP | TIME] | at -l | at -r JOBID... | at -c JOBID...",
    0
};
