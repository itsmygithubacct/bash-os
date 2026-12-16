/* bashdate.c — POSIX date(1) as a bash builtin.
 *
 *   bashdate [-u] [-d STRING|-f FILE|-r FILE] [-I[FMT]|--iso-8601[=FMT]]
 *            [--rfc-3339=FMT] [+FORMAT]
 *   bashdate [-u] -s STRING|--set=STRING [+FORMAT]
 *   bashdate [-u] MMDDhhmm[[CC]YY][.ss]
 *
 *   -u           use UTC (gmtime instead of localtime)
 *   -s STRING    set the system clock to STRING (same shapes as -d), then
 *   --set=STRING print that time; a refused request is diagnosed, the time
 *                is still printed and the status is 1
 *   MMDDhhmm[[CC]YY][.ss]
 *                POSIX form of the same request; a two-digit year 00-68 is
 *                20YY and 69-99 is 19YY
 *   -d STRING    parse STRING (the GNU date-string items below) instead
 *   --date=STRING
 *                of the current time
 *   -f FILE, --file=FILE
 *                like -d once per line of FILE ("-" is standard input)
 *   -I[FMT], --iso-8601[=FMT]
 *                GNU ISO-8601 output forms: date, hours, minutes, seconds, ns.
 *   --rfc-3339=FMT
 *                GNU RFC 3339 output forms: date, seconds, ns.
 *   +FORMAT      strftime(3) format plus GNU %N, %q and %:z/%::z/%:::z forms.
 *                Default: %a %b %e %T %Z %Y
 *
 * Closes the POSIX-2024 medium-impact gap (POSIX-CONFORMANCE-RESEARCH
 * §4.1: bashclock has time underpinnings but no date(1) shape).
 *
 * The -d parser (common/date-parse.h, shared with touch -d) accepts:
 *   YYYY-MM-DDTHH:MM[:SS[.FRAC]][Z|+HH:MM|-HHMM]
 *                              (ISO 8601 with optional zone; THH alone
 *                               needs a numeric zone, as in GNU)
 *   YYYY-MM-DD HH[:MM[:SS[.FRAC]]]   (separator space variant)
 *   [DAY[,]] D Mon YYYY HH:MM:SS UTC|GMT|+HHMM|-HH:MM
 *                              (RFC/email timestamp)
 *   Mon D[, YYYY], D Mon [YYYY], D-Mon-YYYY, MM/DD[/YY[YY]], YYYY/MM/DD,
 *   YYYYMMDD                  (calendar dates; no year = this year)
 *   H[H][:MM[:SS[.FRAC]]] [am|pm] [UTC|GMT|EST|...|+HHMM]
 *                              (time of day, in any order with the date;
 *                               no time = 00:00:00, no date = today)
 *   ZONE[+-]HH[[:]MM]         (a zone plus an offset: UTC+3, UTC-0500)
 *   TZ="ZONE" STRING          (STRING read in time zone ZONE)
 *   @SECONDS[.FRAC]           (epoch seconds — useful for scripts)
 *   now, today, yesterday, tomorrow, [+-]N UNIT [ago], next/last UNIT,
 *   a day of the week         (GNU relative items, alone or after a date)
 * Unsupported formats return failure.
 *
 * --- LICENSE --- MIT, same boilerplate as binhex.c.
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <limits.h>
#include <time.h>
#include <sys/stat.h>

#include "loadables.h"
#include "shim-prog-name.h"

#include "date-parse.h"
#include "zone-display.h"
#include "date-debug.h"
#include "date-format.h"
#include "gnu-quote.h"

static void
bdate_name_error (const char *name, int error)
{
    char *q = bos_quotef (name);
    fprintf (stderr, "date: %s: %s\n", q ? q : name, strerror (error));
    free (q);
}

static void
date_invalid (const char *value)
{
    char *quoted = bos_quote (value);
    fprintf (stderr, "date: invalid date %s\n", quoted ? quoted : value);
    free (quoted);
}


static long
bd_tm_offset (const struct tm *tm, time_t t, int utc)
{
    struct tm copy;

    if (utc)
        return 0;
    copy = *tm;
    return (long) (timegm (&copy) - t);
}

/* GNU argmatch: WORD is one of NAMES or an unambiguous prefix of one.
   Returns the index or -1. */
static int
bd_argmatch (const char *word, const char *const *names)
{
    size_t n = strlen (word);
    int found = -1;
    if (!n)
        return -1;
    for (int i = 0; names[i]; i++) {
        if (!strcmp (word, names[i]))
            return i;
        if (!strncmp (word, names[i], n)) {
            if (found >= 0)
                return -1;
            found = i;
        }
    }
    return found;
}

static const char *
bd_iso8601_format (const char *level)
{
    static const char *const names[] = {
        "date", "hours", "minutes", "seconds", "ns", NULL
    };
    static const char *const fmts[] = {
        "%Y-%m-%d", "%Y-%m-%dT%H%:z", "%Y-%m-%dT%H:%M%:z",
        "%Y-%m-%dT%H:%M:%S%:z", "%Y-%m-%dT%H:%M:%S,%N%:z"
    };
    if (level == NULL || *level == '\0')
        return fmts[0];
    int i = bd_argmatch (level, names);
    return i < 0 ? NULL : fmts[i];
}

static const char *
bd_rfc3339_format (const char *level)
{
    static const char *const names[] = { "date", "seconds", "ns", NULL };
    static const char *const fmts[] = {
        "%Y-%m-%d", "%Y-%m-%d %H:%M:%S%:z", "%Y-%m-%d %H:%M:%S.%N%:z"
    };
    int i = bd_argmatch (level, names);
    return i < 0 ? NULL : fmts[i];
}

/* The POSIX clock-setting operand MMDDhhmm[[CC]YY][.ss]. A missing year is
   the current one; 00-68 means 2000-2068 and 69-99 means 1969-1999. Fields
   that do not name a real instant are rejected; seconds 60 is the second
   after :59, as POSIX requires. */
static int
bd_parse_posix_set (const char *s, int utc, time_t *out)
{
    const char *dot = strchr (s, '.');
    size_t digits = dot ? (size_t) (dot - s) : strlen (s);
    int pair[6], sec = 0, leap = 0;
    struct tm t;

    if (digits != 8 && digits != 10 && digits != 12)
        return -1;
    for (size_t i = 0; i < digits; i++)
        if (s[i] < '0' || s[i] > '9')
            return -1;
    for (size_t i = 0; i < digits / 2; i++)
        pair[i] = (s[2 * i] - '0') * 10 + (s[2 * i + 1] - '0');
    if (dot) {
        if (dot[1] < '0' || dot[1] > '9' || dot[2] < '0' || dot[2] > '9' || dot[3] != '\0')
            return -1;
        sec = (dot[1] - '0') * 10 + (dot[2] - '0');
        if (sec == 60) {
            sec = 59;
            leap = 1;
        }
    }

    memset (&t, 0, sizeof t);
    if (digits == 8) {
        time_t now = time (NULL);
        struct tm cur;
        if (!(utc ? gmtime_r (&now, &cur) : localtime_r (&now, &cur)))
            return -1;
        t.tm_year = cur.tm_year;
    } else if (digits == 10)
        t.tm_year = pair[4] <= 68 ? pair[4] + 100 : pair[4];
    else
        t.tm_year = pair[4] * 100 + pair[5] - 1900;
    t.tm_mon = pair[0] - 1;
    t.tm_mday = pair[1];
    t.tm_hour = pair[2];
    t.tm_min = pair[3];
    t.tm_sec = sec;
    t.tm_isdst = -1;
    if (bd_convert_tm (&t, utc, out) < 0)
        return -1;
    *out += leap;
    return 0;
}

/* Print T (+NSEC) in FMT on one line.  Returns -1 after a diagnostic. */
static int
bd_print (time_t t, long nsec, const char *fmt, int utc)
{
    struct tm tm;
    if (!(utc ? gmtime_r (&t, &tm) : localtime_r (&t, &tm))) {
        fprintf (stderr, "date: time '%lld' is out of range\n", (long long) t);
        putchar ('\n');   /* coreutils ends the line all the same */
        return -1;
    }

    char name[256];
    const char *zone = bd_zone_display (&tm, utc, name, sizeof name);
    if (!zone) {
        if (!strftime (name, sizeof name, "%Z", &tm))
            name[0] = '\0';
        zone = name;
    }
    char *buf = bos_date_format (fmt, &tm, t, nsec, bd_tm_offset (&tm, t, utc), zone);
    if (!buf) {
        builtin_error ("out of memory");
        return -1;
    }
    puts (buf);
    free (buf);
    return 0;
}

/* GNU date -f FILE: parse each line as -d would and print it; a line that
   does not parse is diagnosed, the rest still print, and the status is 1. */
static int
bd_batch (const char *path, const char *fmt, int utc, int debug)
{
    int is_stdin = !strcmp (path, "-");
    FILE *fp;
    if (is_stdin) {
        int fd = dup (0);
        fp = fd < 0 ? NULL : fdopen (fd, "r");
        if (!fp && fd >= 0)
            close (fd);
    } else {
        fp = fopen (path, "r");
    }
    if (!fp) {
        bdate_name_error (path, errno);
        return EXECUTION_FAILURE;
    }
    int rc = EXECUTION_SUCCESS;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline (&line, &cap, fp)) >= 0) {
        if (len > 0 && line[len - 1] == '\n')
            line[--len] = '\0';
        struct timespec now = { 0, 0 };
        time_t t = 0;
        long nsec = 0;
        int ok = clock_gettime (CLOCK_REALTIME, &now) == 0 &&
                 bd_parse_date (line, &now, &t, &nsec, utc) == 0;
        if (debug)
            bdd_trace (line, &now, ok, t, nsec, utc);
        if (!ok) {
            fflush (stdout);
            date_invalid (line);
            rc = EXECUTION_FAILURE;
            continue;
        }
        if (debug)
            bdd_output_format (fmt);
        if (bd_print (t, nsec, fmt, utc) < 0)
            rc = EXECUTION_FAILURE;
    }
    if (ferror (fp)) {
        bdate_name_error (path, errno);
        rc = EXECUTION_FAILURE;
    }
    free (line);
    fclose (fp);
    return rc;
}

/* Take F as the output format of an option (-R, -I, --rfc-3339). GNU
   date allows one output format: a second, even the same one, is an
   error at once (r99-a1-003). */
static int
bd_set_output_format (const char **slot, const char *f)
{
    if (*slot) {
        fprintf (stderr, "date: multiple output formats specified\n");
        return -1;
    }
    *slot = f;
    return 0;
}

static int
date_main (WORD_LIST *list)
{
    int utc = 0, debug = 0;
    int set_clock = 0, set_failed = 0;
    const char *set_str = NULL;
    const char *posix_str = NULL;
    const char *date_str = NULL;
    const char *ref_file = NULL;
    const char *batch_file = NULL;
    const char *fmt = NULL;       /* the +FORMAT operand */
    const char *opt_fmt = NULL;   /* -R, -I[FMT], --iso-8601[=FMT], --rfc-3339=FMT */

    while (list) {
        const char *w = list->word->word;
        /* Clustered short options, as GNU getopt (x1-006): the flags
           -u and -R may lead a group such as -ur FILE or -ud STRING. */
        while (w[0] == '-' && (w[1] == 'u' || w[1] == 'R') && w[2] && w[2] != '-') {
            static char *slot[6];
            static size_t slotlen[6];
            static int next_slot;
            size_t n = strlen (w + 2) + 2;
            int k = next_slot++ % 6;
            if (w[1] == 'u')
                utc = 1;
            else if (bd_set_output_format (&opt_fmt, "%a, %d %b %Y %H:%M:%S %z") < 0)
                return EXECUTION_FAILURE;
            if (slotlen[k] < n) {
                slot[k] = xrealloc (slot[k], n);
                slotlen[k] = n;
            }
            slot[k][0] = '-';
            memcpy (slot[k] + 1, w + 2, n - 1);
            w = slot[k];
        }
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help")) {
            builtin_help ();
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--version")) {
            puts ("date (bash-os) 1.0");
            return EXECUTION_SUCCESS;
        }
        /* coreutils 9.5+ (guest pass 65, G277): --resolution prints the
           clock's timestamp resolution. --debug writes GNU's parse notes
           to stderr (r99-a1-002, date-debug.h). */
        if (!strcmp (w, "--resolution")) {
            puts ("0.000000001");
            return EXECUTION_SUCCESS;
        }
        if (!strcmp (w, "--debug")) {
            debug = 1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-u") || !strcmp (w, "--utc") || !strcmp (w, "--universal")) {
            utc = 1;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-R") || !strcmp (w, "--rfc-email")) {
            /* RFC 5322 date, C-locale equivalent of
               "+%a, %d %b %Y %H:%M:%S %z". */
            if (bd_set_output_format (&opt_fmt, "%a, %d %b %Y %H:%M:%S %z") < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-I") || !strcmp (w, "--iso-8601")) {
            if (bd_set_output_format (&opt_fmt, bd_iso8601_format ("date")) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-I", 2) && w[2]) {
            const char *f = bd_iso8601_format (w + 2);
            if (!f) {
                builtin_error ("invalid ISO-8601 timespec: %s", w + 2);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (bd_set_output_format (&opt_fmt, f) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--iso-8601=", 11)) {
            const char *f = bd_iso8601_format (w + 11);
            if (!f) {
                builtin_error ("invalid ISO-8601 timespec: %s", w + 11);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (bd_set_output_format (&opt_fmt, f) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "--rfc-3339")) {
            builtin_error ("--rfc-3339 needs TIMESPEC");
            builtin_usage ();
            return EXECUTION_FAILURE;
        }
        if (!strncmp (w, "--rfc-3339=", 11)) {
            const char *f = bd_rfc3339_format (w + 11);
            if (!f) {
                builtin_error ("invalid RFC 3339 timespec: %s", w + 11);
                builtin_usage ();
                return EXECUTION_FAILURE;
            }
            if (bd_set_output_format (&opt_fmt, f) < 0)
                return EXECUTION_FAILURE;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-d") || !strcmp (w, "--date")) {
            if (!list->next) {
                bos_shim_missing_arg (w, w[1], "date");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            date_str = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--date=", 7)) {
            date_str = w + 7;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-d", 2) && w[2]) {
            date_str = w + 2;
            list = list->next;
            continue;
        }
        /* -r FILE: the modification time of FILE (GNU). */
        if (!strcmp (w, "-r") || !strcmp (w, "--reference")) {
            if (!list->next) {
                fprintf (stderr, "date: option requires an argument -- 'r'\n");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            ref_file = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--reference=", 12)) {
            ref_file = w + 12;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-r", 2) && w[2]) {
            ref_file = w + 2;
            list = list->next;
            continue;
        }
        /* -f FILE: like -d once per line of FILE ("-" is stdin). */
        if (!strcmp (w, "-f") || !strcmp (w, "--file")) {
            if (!list->next) {
                fprintf (stderr, "date: option requires an argument -- 'f'\n");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            batch_file = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--file=", 7)) {
            batch_file = w + 7;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-f", 2) && w[2]) {
            batch_file = w + 2;
            list = list->next;
            continue;
        }
        if (!strcmp (w, "-s") || !strcmp (w, "--set")) {
            if (!list->next) {
                bos_shim_missing_arg (w, w[1], "date");
                return EXECUTION_FAILURE;
            }
            list = list->next;
            set_str = list->word->word;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "--set=", 6)) {
            set_str = w + 6;
            list = list->next;
            continue;
        }
        if (!strncmp (w, "-s", 2) && w[2]) {
            set_str = w + 2;
            list = list->next;
            continue;
        }
        /* One operand at most, as GNU: +FORMAT or the POSIX set form. */
        if (w[0] != '-' && (fmt || posix_str)) {
            fprintf (stderr, "date: extra operand '%s'\nTry 'date --help' for more information.\n", w);
            return EXECUTION_FAILURE;
        }
        if (w[0] == '+') {
            fmt = w + 1;
            list = list->next;
            continue;
        }
        if (w[0] != '-') {
            posix_str = w;
            list = list->next;
            continue;
        }
        bos_shim_bad_option (w, w[1], "date");
        return EXECUTION_FAILURE;
    }
    /* Words after "--" are operands: a format or the POSIX set form. */
    for (; list; list = list->next) {
        const char *w = list->word->word;
        if (fmt || posix_str) {
            fprintf (stderr, "date: extra operand '%s'\nTry 'date --help' for more information.\n", w);
            return EXECUTION_FAILURE;
        }
        if (w[0] == '+')
            fmt = w + 1;
        else
            posix_str = w;
    }
    if ((ref_file != NULL) + (date_str != NULL) + (batch_file != NULL) > 1) {
        fprintf (stderr, "date: the options to specify dates for printing are mutually exclusive\n");
        return EXECUTION_FAILURE;
    }
    if (set_str && (date_str || ref_file || batch_file)) {
        fprintf (stderr, "date: the options to print and set the time may not be used together\n");
        return EXECUTION_FAILURE;
    }
    if (posix_str && (set_str || date_str || ref_file || batch_file)) {
        fprintf (stderr, "date: the argument '%s' lacks a leading '+';\n"
                 "when using an option to specify date(s), any non-option\n"
                 "argument must be a format string beginning with '+'\n", posix_str);
        return EXECUTION_FAILURE;
    }

    /* GNU checks this after the operand count: "-R +%s +%F" is an extra
       operand, "-R +%s" two formats (r99-a1-003). */
    if (fmt && opt_fmt) {
        fprintf (stderr, "date: multiple output formats specified\n");
        return EXECUTION_FAILURE;
    }
    /* GNU's spelling of the default, as --debug shows it. */
    const char *use_fmt = fmt ? fmt : (opt_fmt ? opt_fmt : "%a %b %e %H:%M:%S %Z %Y");
    struct timespec now;
    if (clock_gettime (CLOCK_REALTIME, &now) < 0) {
        builtin_error ("clock_gettime: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    if (batch_file)
        return bd_batch (batch_file, use_fmt, utc, debug);

    time_t t = 0;
    long nsec = 0;
    if (set_str) {
        int ok = bd_parse_date (set_str, &now, &t, &nsec, utc) == 0;
        if (debug)
            bdd_trace (set_str, &now, ok, t, nsec, utc);
        if (!ok) {
            date_invalid (set_str);
            return EXECUTION_FAILURE;
        }
        set_clock = 1;
    } else if (posix_str) {
        if (bd_parse_posix_set (posix_str, utc, &t) < 0) {
            date_invalid (posix_str);
            return EXECUTION_FAILURE;
        }
        nsec = 0;
        set_clock = 1;
    } else if (ref_file) {
        struct stat st;
        if (stat (ref_file, &st) < 0) {
            bdate_name_error (ref_file, errno);
            return EXECUTION_FAILURE;
        }
        t = st.st_mtim.tv_sec;
        nsec = st.st_mtim.tv_nsec;
    } else if (date_str) {
        int ok = bd_parse_date (date_str, &now, &t, &nsec, utc) == 0;
        if (debug)
            bdd_trace (date_str, &now, ok, t, nsec, utc);
        if (!ok) {
            date_invalid (date_str);
            return EXECUTION_FAILURE;
        }
    } else {
        t = now.tv_sec;
        nsec = now.tv_nsec;
    }

    /* Like GNU date: request the change, then print the requested time
       whether or not the kernel accepted it. */
    if (set_clock) {
        struct timespec when;
        when.tv_sec = t;
        when.tv_nsec = nsec;
        if (clock_settime (CLOCK_REALTIME, &when) != 0) {
            fprintf (stderr, "date: cannot set date: %s\n", strerror (errno));
            set_failed = 1;
        }
    }

    if (debug)
        bdd_output_format (use_fmt);
    if (bd_print (t, nsec, use_fmt, utc) < 0)
        return EXECUTION_FAILURE;
    return set_failed ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* TZ=Area/Name is looked up under $TZDIR when that variable is set, as
   glibc's tzset does (tzset(3)). musl ignores TZDIR, so the relative name
   is turned into an absolute path for the run of this builtin and put
   back afterwards (a2-086). Nothing changes when TZDIR is unset or has no
   such file. */
int
date_builtin (WORD_LIST *list)
{
    SHELL_VAR *v = find_variable ("TZ");
    char *dir = get_string_value ("TZDIR");
    const char *name = v && !invisible_p (v) && !array_p (v) && !assoc_p (v)
                       && !readonly_p (v) ? value_cell (v) : NULL;
    if (name && *name == ':')
        name++;
    if (!name || !*name || *name == '/' || !dir || !*dir || strstr (name, ".."))
        return date_main (list);
    size_t n = strlen (dir) + strlen (name) + 2;
    char *path = xmalloc (n);
    struct stat st;
    snprintf (path, n, "%s/%s", dir, name);
    if (stat (path, &st) != 0 || !S_ISREG (st.st_mode)) {
        free (path);
        return date_main (list);
    }
    char *saved = value_cell (v);
    int attributes = v->attributes;
    var_setvalue (v, path);
    VSETATTR (v, att_exported);
    INVALIDATE_EXPORTSTR (v);
    array_needs_making = 1;
    sv_tz ("TZ");
    int rc = date_main (list);
    v = find_variable ("TZ");
    if (v && value_cell (v) == path) {
        free (path);
        var_setvalue (v, saved);
        v->attributes = attributes;
        INVALIDATE_EXPORTSTR (v);
    } else
        free (saved);
    array_needs_making = 1;
    sv_tz ("TZ");
    return rc;
}

char *date_doc[] = {
    "Print the date or convert a timestamp (POSIX date).",
    "",
    "    bashdate [-u] [-d STRING|-f FILE|-r FILE] [-I[FMT]|--iso-8601[=FMT]] [--rfc-3339=FMT] [+FORMAT]",
    "    bashdate [-u] -s STRING|--set=STRING [+FORMAT]",
    "    bashdate [-u] MMDDhhmm[[CC]YY][.ss]",
    "    bashdate --help | --version",
    "",
    "    -u           UTC instead of local time",
    "    -s STRING, --set=STRING",
    "                 set the system clock to STRING (the -d shapes), then",
    "                 print that time; a refused request is diagnosed, the",
    "                 time is still printed and the status is 1",
    "    MMDDhhmm[[CC]YY][.ss]",
    "                 POSIX form of the same request; YY 00-68 is 20YY,",
    "                 69-99 is 19YY, no year is the current year",
    "    -R, --rfc-email",
    "                 RFC 5322 date (%a, %d %b %Y %H:%M:%S %z in C locale)",
    "    -r FILE, --reference=FILE",
    "                 print the last modification time of FILE",
    "    -d STRING, --date=STRING",
    "                 parse STRING; accepted shapes:",
    "                   YYYY-MM-DD[THH:MM[:SS[.FRAC]]][Z|+HH:MM|-HHMM]",
    "                   YYYY-MM-DD HH[:MM[:SS[.FRAC]]]",
    "                   [DAY[,]] D Mon YYYY HH:MM:SS UTC|GMT|+HHMM|-HH:MM",
    "                   Mon D[, YYYY]  D Mon [YYYY]  D-Mon-YYYY  MM/DD[/YYYY]",
    "                   H[H][:MM[:SS[.FRAC]]] [am|pm] [ZONE], with or without a date",
    "                   @SECONDS[.FRAC]          (epoch)",
    "                   now, yesterday, [+-]N UNIT [ago], next/last DAY or UNIT,",
    "                   alone or after a date (\"2024-03-05 +1 month\")",
    "                   a zone with an offset: UTC+3, UTC-0500, UTC+05:30",
    "                   TZ=\"ZONE\" first: the rest is read in time zone ZONE",
    "    -f FILE, --file=FILE",
    "                 like -d for each line of FILE (- is standard input)",
    "    -I[FMT], --iso-8601[=FMT]",
    "                 print GNU ISO-8601 form; FMT is date, hours, minutes, seconds, ns",
    "    --rfc-3339=FMT",
    "                 print GNU RFC 3339 form; FMT is date, seconds, ns",
    "    +FORMAT      strftime(3) format plus GNU %N with an optional width, %q, %:z/%::z/%:::z,",
    "                 case-fold %^X/%#X, the + year flag (%+4Y, %+6Y), and zero-padded %0k/%0l forms",
    "                 Default: %a %b %e %T %Z %Y",
    "                 One output format: -R, -I, --rfc-3339 and +FORMAT exclude each other.",
    "    --debug      note on stderr how a date string was read, as GNU date does",
    (char *)NULL
};

struct builtin bashdate_struct = {
    "bashdate",
    date_builtin,
    BUILTIN_ENABLED,
    date_doc,
    "bashdate [-u] [-d STRING|-f FILE|-r FILE] [-I[FMT]|--iso-8601[=FMT]] [--rfc-3339=FMT] [+FORMAT]",
    0
};
