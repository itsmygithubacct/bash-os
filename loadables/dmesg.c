/* SPDX-License-Identifier: MIT */
/* dmesg.c — dmesg(1) subset: read the kernel ring buffer via
 *               /dev/kmsg (record-level, RFC-shaped) instead of the
 *               legacy klogctl(SYSLOG_ACTION_READ_ALL) path.
 *
 * Modeled after Documentation/ABI/testing/dev-kmsg + util-linux
 * sys-utils/dmesg.c + toybox toys/lsb/dmesg.c. Mode flags follow the
 * dmesg(1) UX:
 *
 *   dmesg            print decoded ring buffer (default output)
 *   dmesg -k         kernel-facility messages only
 *   dmesg -T         human-readable timestamps via boot offset
 *   dmesg -r         raw "<priority>[timestamp] message" lines
 *   dmesg -x         decode facility and level names
 *   dmesg -t         suppress timestamp column
 *   dmesg -l LEVELS  comma list: emerg/alert/crit/err/warn/notice/info/debug
 *   dmesg -f FACILS  comma list: kern/user/mail/daemon/... facilities
 *   dmesg --since S  print records at/after S seconds since boot
 *   dmesg --until S  print records at/before S seconds since boot
 *   dmesg -w|--follow
 *                        keep waiting for new records after current drain
 *   dmesg -n LEVEL   set console log level (CAP_SYSLOG via klogctl 8)
 *   dmesg -c         clear ring buffer (CAP_SYSLOG via klogctl 5)
 *
 * /dev/kmsg record format (each read returns exactly one record,
 * Linux >= 3.5):
 *
 *   <priority>,<seqnum>,<timestamp_us>,<flag>[,subsys=val,...];<text>\n
 *   ...optional continuation lines beginning with ' ' (extra metadata)
 *
 * priority = facility * 8 + level. Kernel facility is 0; level is the
 * low three bits.
 *
 * Test hook: $BASHDMESG_DEV_KMSG_FILE overrides the device path so a
 * fixture file with mock records can be parsed without CAP_SYSLOG or
 * an actual kernel ring buffer. $BASHDMESG_BOOT_EPOCH overrides the
 * monotonic offset used by -T so the rendered wall-clock string is
 * deterministic across hosts.
 *
 * --- LICENSE ---
 * MIT License — same boilerplate as binhex.c. When statically linked
 * into GNU bash the resulting binary is governed by GPL-3+; MIT is
 * GPL-3+-compatible so the binary's licence is unchanged.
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
#include <ctype.h>
#include <time.h>
#include <sys/time.h>
#include <sys/syscall.h>
#include <poll.h>
#include <limits.h>
#include <math.h>

/* Userspace declarations of klogctl(3). musl ships <sys/klog.h>; we
   prefer the syscall wrapper to keep the header surface portable. */
#ifndef SYSLOG_ACTION_CLEAR
#  define SYSLOG_ACTION_CLEAR 5
#endif
#ifndef SYSLOG_ACTION_CONSOLE_LEVEL
#  define SYSLOG_ACTION_CONSOLE_LEVEL 8
#endif
#ifndef SEEK_DATA
#  define SEEK_DATA 3
#endif

#include "loadables.h"
#include "shim-prog-name.h"

/* Linux ABI: priority byte = (facility << 3) | level. */
#define BD_LEVEL(p)    ((p) & 0x07)
#define BD_FACILITY(p) ((p) >> 3)
/* Reserve for the complete record on the first read: on Linux, an EINVAL
   for a short buffer may already advance the reader's sequence cursor. */
#define BD_RECORD_CAP (64U * 1024U)

static const char * const bd_level_names[8] = {
    "emerg", "alert", "crit", "err",
    "warn",  "notice","info", "debug"
};

#define BD_FACILITY_COUNT 24
static const char * const bd_facility_names[BD_FACILITY_COUNT] = {
    "kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
    "uucp", "cron", "authpriv", "ftp", "res0", "res1", "res2", "res3",
    "local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7"
};

/* Resolve a level token (numeric or name) to 0..7, or -1 on unknown. */
static int
bd_level_index (const char *tok)
{
    if (!tok || !*tok) return -1;
    if (tok[0] >= '0' && tok[0] <= '7' && tok[1] == '\0')
        return tok[0] - '0';
    for (int i = 0; i < 8; i++)
        if (!strcmp (tok, bd_level_names[i]))
            return i;
    /* dmesg(1) also accepts the older "warning" spelling for "warn". */
    if (!strcmp (tok, "warning")) return 4;
    return -1;
}

/* Resolve a facility token (numeric or name) to 0..23, or -1 on unknown. */
static int
bd_facility_index (const char *tok)
{
    if (!tok || !*tok) return -1;
    if (isdigit ((unsigned char) tok[0])) {
        char *end = NULL;
        long v = strtol (tok, &end, 10);
        if (end && *end == '\0' && v >= 0 && v < BD_FACILITY_COUNT)
            return (int) v;
        return -1;
    }
    for (int i = 0; i < BD_FACILITY_COUNT; i++)
        if (!strcmp (tok, bd_facility_names[i]))
            return i;
    /* Common alias; util-linux accepts the canonical authpriv spelling. */
    if (!strcmp (tok, "auth-private")) return 10;
    return -1;
}

/* Parse comma-separated list of level names/numbers into a bitmask
   over 0..7. Returns -1 if any token is unknown. */
static int
bd_parse_level_mask (const char *spec)
{
    int mask = 0;
    char buf[64];
    if (strlen (spec) >= sizeof buf) return -1;
    strcpy (buf, spec);
    char *save = NULL;
    char *t = strtok_r (buf, ",", &save);
    while (t) {
        int idx = bd_level_index (t);
        if (idx < 0) return -1;
        mask |= 1 << idx;
        t = strtok_r (NULL, ",", &save);
    }
    return mask ? mask : -1;
}

/* Parse comma-separated list of facility names/numbers into a bitmask
   over 0..23. Returns -1 if any token is unknown. */
static int
bd_parse_facility_mask (const char *spec)
{
    int mask = 0;
    char buf[128];
    if (strlen (spec) >= sizeof buf) return -1;
    strcpy (buf, spec);
    char *save = NULL;
    char *t = strtok_r (buf, ",", &save);
    while (t) {
        int idx = bd_facility_index (t);
        if (idx < 0) return -1;
        mask |= 1 << idx;
        t = strtok_r (NULL, ",", &save);
    }
    return mask ? mask : -1;
}

static int
bd_parse_seconds_us (const char *spec, unsigned long long *out)
{
    char *end = NULL;
    double v;
    if (!spec || !*spec) return -1;
    errno = 0;
    v = strtod (spec, &end);
    if (errno || end == spec || *end != '\0' || v < 0 || !isfinite (v))
        return -1;
    double us = v * 1000000.0;
    /* ULLONG_MAX rounds upward to 2^64 as a double on Linux. Reject that
       boundary before a floating-to-integer conversion can overflow. */
    if (!isfinite (us) || us >= (double) ULLONG_MAX) return -1;
    *out = (unsigned long long) us;
    return 0;
}

/* Boot wall-clock offset for -T, in microseconds since the epoch. The
   record's timestamp is microseconds since boot. As util-linux: the boot
   time is now less CLOCK_BOOTTIME, to the microsecond, and record times
   also count the time spent suspended (CLOCK_BOOTTIME less
   CLOCK_MONOTONIC). $BASHDMESG_BOOT_EPOCH (seconds) overrides it so tests
   can render deterministic dates. */
static time_t
bd_boot_epoch (void)
{
    const char *env = getenv ("BASHDMESG_BOOT_EPOCH");
    if (env && *env) {
        time_t us;
        /* A boot time that cannot be held in microseconds makes every record
           fall back to its seconds since boot. */
        if (__builtin_mul_overflow (strtoll (env, NULL, 10), 1000000LL, &us)) return (time_t) LLONG_MAX;
        return us;
    }
    struct timespec mono, boot;
    struct timeval now;
    if (clock_gettime (CLOCK_BOOTTIME, &boot) == 0 && gettimeofday (&now, NULL) == 0) {
        long long up_us = (long long) boot.tv_sec * 1000000LL + boot.tv_nsec / 1000;
        long long epoch = (long long) now.tv_sec * 1000000LL + now.tv_usec - up_us;
        if (clock_gettime (CLOCK_MONOTONIC, &mono) == 0) {
            long long suspended = up_us - ((long long) mono.tv_sec * 1000000LL + mono.tv_nsec / 1000);
            if (suspended > 0) epoch += suspended;
        }
        return (time_t) epoch;
    }
    if (clock_gettime (CLOCK_MONOTONIC, &mono) == 0)
        return (time (NULL) - (time_t) mono.tv_sec) * 1000000;
    return 0;
}

static const char *
bd_kmsg_path (void)
{
    const char *e = getenv ("BASHDMESG_DEV_KMSG_FILE");
    /* Presence of the hook also suppresses clearing and selects fixture
       parsing.  An empty value must not silently select the live device. */
    return e ? e : "/dev/kmsg";
}

/* Decode one /dev/kmsg record line into priority/seq/time_us + pointer
   to the message text. Returns 0 on success, -1 on malformed input. */
static int
bd_parse_record (const char *line, unsigned int *pri,
                 unsigned long long *seq, unsigned long long *us,
                 const char **text)
{
    const char *semi = strchr (line, ';');
    if (!semi) return -1;
    unsigned long long fields[3];
    const char *cursor = line;
    for (int i = 0; i < 3; i++) {
        if (*cursor < '0' || *cursor > '9') return -1;
        char *end;
        errno = 0;
        fields[i] = strtoull (cursor, &end, 10);
        if (errno || end > semi) return -1;
        if (i < 2 && *end != ',') return -1;
        if (i == 2 && *end != ',' && end != semi) return -1;
        cursor = end + 1;
    }
    /* The ABI reserves three priority bits and eight facility bits. */
    if (fields[0] > 2047) return -1;
    *pri = (unsigned int) fields[0];
    *seq = fields[1];
    *us = fields[2];
    *text = semi + 1;
    return 0;
}

/* Print one record honoring the mode flags. text already points past
   the ';' delimiter; the trailing newline (if any) is stripped. */
static void
bd_emit (unsigned int pri, unsigned long long us, const char *text,
         int raw, int no_ts, int human_ts, time_t boot_epoch, int decode)
{
    char tbuf[64];
    tbuf[0] = '\0';
    if (!no_ts) {
        if (human_ts) {
            time_t when;
            struct tm tm;
            if (us <= (unsigned long long) LLONG_MAX
                && !__builtin_add_overflow (boot_epoch, (time_t) us, &when)
                && (when /= 1000000, 1) &&
                localtime_r (&when, &tm))
                strftime (tbuf, sizeof tbuf, "[%a %b %e %H:%M:%S %Y] ", &tm);
        }
        if (!tbuf[0]) {
            unsigned long long secs = us / 1000000ULL;
            unsigned long long frac = us % 1000000ULL;
            snprintf (tbuf, sizeof tbuf, "[%5llu.%06llu] ", secs, frac);
        }
    }

    /* Strip a trailing newline; the kernel always terminates a record
       with \n. */
    size_t tl = strlen (text);
    char *copy = malloc (tl + 1);
    if (!copy) return;
    memcpy (copy, text, tl + 1);
    if (tl && copy[tl - 1] == '\n') copy[tl - 1] = '\0';

    if (decode && BD_FACILITY (pri) < BD_FACILITY_COUNT)
        printf ("%-6s:%-6s: ", bd_facility_names[BD_FACILITY (pri)],
                bd_level_names[BD_LEVEL (pri)]);
    if (raw) {
        /* "<pri>tbuf<text>" — keeps callers that grep for <N> happy. */
        printf ("<%u>%s%s\n", pri, tbuf, copy);
    } else {
        printf ("%s%s\n", tbuf, copy);
    }
    free (copy);
}

static int
bd_selected (unsigned int pri, unsigned long long us, int kernel_only,
             int facility_mask, int level_mask, int have_since,
             unsigned long long since_us, int have_until, unsigned long long until_us)
{
    if (kernel_only && BD_FACILITY (pri) != 0) return 0;
    if (facility_mask && (BD_FACILITY (pri) >= BD_FACILITY_COUNT ||
                          !((facility_mask >> BD_FACILITY (pri)) & 1))) return 0;
    if (level_mask && !((level_mask >> BD_LEVEL (pri)) & 1)) return 0;
    if (have_since && us < since_us) return 0;
    if (have_until && us > until_us) return 0;

    return 1;
}

/* -F reads the textual syslog format, not /dev/kmsg's comma-separated records. */
static int
bd_read_syslog (const char *path, int kernel_only, int facility_mask, int level_mask,
                int raw, int no_ts, int human_ts, int decode, int have_since,
                unsigned long long since_us, int have_until, unsigned long long until_us)
{
    FILE *fp = fopen (path, "r");
    if (!fp) { builtin_error ("cannot open %s: %s", path, strerror (errno)); return EXECUTION_FAILURE; }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    time_t boot = bd_boot_epoch ();
    unsigned int pri = 0;
    unsigned long long us = 0;
    int first = 1;
    while ((n = getline (&line, &cap, fp)) >= 0) {
        char *text = line, *end;
        int continuation = !first;
        first = 0;
        if (*text == '<' && isdigit ((unsigned char)text[1])) {
            unsigned long v = strtoul (text + 1, &end, 10);
            if (*end == '>' && v <= 191) {
                pri = (unsigned int)v; text = end + 1;
                continuation = 0; us = 0;
            }
        }
        if (*text == '[' && (end = strchr (text + 1, ']'))) {
            *end = 0;
            unsigned long long stamp;
            if (bd_parse_seconds_us (text + 1, &stamp) == 0) {
                us = stamp; text = end + 1;
                if (*text == ' ') text++;
                continuation = 0;
            }
            *end = ']';
        }
        if (!bd_selected (pri, us, kernel_only, facility_mask, level_mask,
                          have_since, since_us, have_until, until_us)) continue;
        if (raw) {
            fwrite (line, 1, (size_t)n, stdout);
            if (!n || line[n - 1] != '\n') putchar ('\n');
        } else if (continuation) {
            printf ("%*s", (no_ts ? 0 : human_ts ? 27 : 15) + (decode ? 15 : 0), "");
            fputs (text, stdout);
            if (!n || line[n - 1] != '\n') putchar ('\n');
        } else bd_emit (pri, us, text, 0, no_ts, human_ts, boot, decode);
    }
    int failed = ferror (fp) || ferror (stdout);
    free (line);
    fclose (fp);
    return failed ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* Read /dev/kmsg records until EAGAIN (no more records) or EOF on a
   fixture file. Decoded records that pass the filters are emitted. */
static int
bd_process_record (const char *record, int kernel_only, int facility_mask,
                   int level_mask,
                   int raw, int no_ts, int human_ts, time_t boot_epoch,
                   int have_since, unsigned long long since_us,
                   int have_until, unsigned long long until_us, int decode)
{
    unsigned int pri;
    unsigned long long seq, us;
    const char *text;

    if (bd_parse_record (record, &pri, &seq, &us, &text) != 0) return 0;
    (void) seq;

    if (!bd_selected (pri, us, kernel_only, facility_mask, level_mask,
                      have_since, since_us, have_until, until_us)) return 0;

    bd_emit (pri, us, text, raw, no_ts, human_ts, boot_epoch, decode);
    return 1;
}

static int
bd_drain (int fd, int kernel_only, int facility_mask, int level_mask,
          int raw, int no_ts,
          int human_ts, time_t boot_epoch,
          int have_since, unsigned long long since_us,
          int have_until, unsigned long long until_us,
          unsigned long long *emitted, int decode)
{
    char *buf = malloc (BD_RECORD_CAP + 1);
    int fixture_file = getenv ("BASHDMESG_DEV_KMSG_FILE") != NULL;
    char *pending = NULL;
    size_t pending_len = 0;
    if (!buf) { builtin_error ("out of memory reading %s", bd_kmsg_path ()); return EXECUTION_FAILURE; }
    for (;;) {
        ssize_t n = read (fd, buf, BD_RECORD_CAP);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) break;
            /* EPIPE on /dev/kmsg means the record we tried to read
               was overrun while we were reading; just keep going. */
            if (errno == EPIPE) continue;
            if (errno == EINTR) continue;
            builtin_error ("read %s: %s", bd_kmsg_path (), strerror (errno));
            free (pending);
            free (buf);
            return EXECUTION_FAILURE;
        }
        if (n == 0) {
            if (pending_len) {
                pending[pending_len] = '\0';
                *emitted += bd_process_record (pending, kernel_only,
                                               facility_mask, level_mask,
                                               raw, no_ts, human_ts,
                                               boot_epoch, have_since,
                                               since_us, have_until, until_us, decode);
            }
            break;
        }
        buf[n] = '\0';

        if (fixture_file) {
            size_t need = pending_len + (size_t)n + 1;
            char *grown = realloc (pending, need);
            if (!grown) {
                builtin_error ("out of memory reading %s", bd_kmsg_path ());
                free (pending);
                free (buf);
                return EXECUTION_FAILURE;
            }
            pending = grown;
            memcpy (pending + pending_len, buf, (size_t)n);
            pending_len += (size_t)n;
            pending[pending_len] = '\0';

            char *line = pending;
            char *nl;
            while ((nl = memchr (line, '\n',
                                 pending_len - (size_t)(line - pending))) != NULL) {
                *nl = '\0';
                *emitted += bd_process_record (line, kernel_only,
                                               facility_mask, level_mask,
                                               raw, no_ts, human_ts,
                                               boot_epoch, have_since,
                                               since_us, have_until,
                                               until_us, decode);
                line = nl + 1;
            }
            pending_len -= (size_t)(line - pending);
            if (pending_len)
                memmove (pending, line, pending_len);
            pending[pending_len] = '\0';
        } else {
            *emitted += bd_process_record (buf, kernel_only, facility_mask,
                                           level_mask, raw, no_ts, human_ts,
                                           boot_epoch, have_since, since_us,
                                           have_until, until_us, decode);
        }
    }
    free (pending);
    free (buf);
    return EXECUTION_SUCCESS;
}

static unsigned long long
bd_follow_max_records (void)
{
    const char *e = getenv ("BASHDMESG_FOLLOW_MAX_RECORDS");
    char *end = NULL;
    unsigned long long v;

    if (!getenv ("BASHDMESG_DEV_KMSG_FILE") || !e || !*e)
        return 0;
    errno = 0;
    v = strtoull (e, &end, 10);
    if (errno || !end || *end != '\0')
        return 0;
    return v;
}

static int
bd_wait_for_more (int fd, int fixture_file)
{
    if (fixture_file) {
        struct timespec ts;
        ts.tv_sec = 0;
        ts.tv_nsec = 100000000L;
        while (nanosleep (&ts, &ts) < 0) {
            if (errno == EINTR) continue;
            return EXECUTION_FAILURE;
        }
        return EXECUTION_SUCCESS;
    }

    for (;;) {
        struct pollfd pfd;
        int prc;

        pfd.fd = fd;
        pfd.events = POLLIN | POLLERR | POLLHUP;
        pfd.revents = 0;
        prc = poll (&pfd, 1, -1);
        if (prc > 0) return EXECUTION_SUCCESS;
        if (prc < 0 && errno == EINTR) continue;
        if (prc < 0) {
            builtin_error ("poll %s: %s", bd_kmsg_path (), strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
}

int
dmesg_builtin (WORD_LIST *list)
{
    int kernel_only = 0;
    int facility_mask = 0;    /* 0 = no filter */
    int level_mask  = 0;       /* 0 = no filter */
    int raw         = 0;
    int decode      = 0;
    int no_ts       = 0;
    int human_ts    = 0;
    int do_clear    = 0;
    const char *saved = NULL;
    int set_console = -1;      /* -n LEVEL */
    int have_since = 0;
    int have_until = 0;
    int follow = 0;
    unsigned long long since_us = 0;
    unsigned long long until_us = 0;

    while (list && list->word->word[0] == '-') {
        const char *w = list->word->word;
        if (!strcmp (w, "-k")) kernel_only = 1;
        else if (!strcmp (w, "--kernel")) kernel_only = 1;
        else if (!strcmp (w, "-T") || !strcmp (w, "--ctime")) human_ts = 1;
        else if (!strcmp (w, "-r") || !strcmp (w, "--raw")) raw = 1;
        else if (!strcmp (w, "-x") || !strcmp (w, "--decode")) decode = 1;
        else if (!strcmp (w, "-t") || !strcmp (w, "--notime")) no_ts = 1;
        else if (!strcmp (w, "-w") || !strcmp (w, "--follow")) follow = 1;
        else if (!strcmp (w, "-c") || !strcmp (w, "-C")) do_clear = 1;
        else if (!strcmp (w, "--since")) {
            list = list->next;
            if (!list) { bos_shim_missing_arg ("--since", 0, "dmesg"); return EXECUTION_FAILURE; }
            if (bd_parse_seconds_us (list->word->word, &since_us) < 0) {
                builtin_error ("--since: invalid seconds '%s'", list->word->word);
                bos_shim_try_help ("dmesg");
                return EXECUTION_FAILURE;
            }
            have_since = 1;
        }
        else if (!strncmp (w, "--since=", 8)) {
            if (bd_parse_seconds_us (w + 8, &since_us) < 0) {
                builtin_error ("--since: invalid seconds '%s'", w + 8);
                bos_shim_try_help ("dmesg");
                return EXECUTION_FAILURE;
            }
            have_since = 1;
        }
        else if (!strcmp (w, "--until")) {
            list = list->next;
            if (!list) { bos_shim_missing_arg ("--until", 0, "dmesg"); return EXECUTION_FAILURE; }
            if (bd_parse_seconds_us (list->word->word, &until_us) < 0) {
                builtin_error ("--until: invalid seconds '%s'", list->word->word);
                bos_shim_try_help ("dmesg");
                return EXECUTION_FAILURE;
            }
            have_until = 1;
        }
        else if (!strncmp (w, "--until=", 8)) {
            if (bd_parse_seconds_us (w + 8, &until_us) < 0) {
                builtin_error ("--until: invalid seconds '%s'", w + 8);
                bos_shim_try_help ("dmesg");
                return EXECUTION_FAILURE;
            }
            have_until = 1;
        }
        else if (!strcmp (w, "-F") || !strcmp (w, "--file")) {
            if (!(list = list->next)) { bos_shim_missing_arg (w, 'F', "dmesg"); return EXECUTION_FAILURE; }
            saved = list->word->word;
        }
        else if (!strncmp (w, "--file=", 7)) saved = w + 7;
        else if (!strncmp (w, "-F", 2) && w[2]) saved = w + 2;
        else if (!strcmp (w, "-f")) {
            list = list->next;
            if (!list) { bos_shim_missing_arg ("-f", 'f', "dmesg"); return EXECUTION_FAILURE; }
            int mask = bd_parse_facility_mask (list->word->word);
            if (mask < 0) {
                builtin_error ("unknown facility '%s'", list->word->word);
                return EXECUTION_FAILURE;
            }
            facility_mask = mask;
        }
        else if (!strcmp (w, "-l")) {
            list = list->next;
            if (!list) { bos_shim_missing_arg ("-l", 'l', "dmesg"); return EXECUTION_FAILURE; }
            int mask = bd_parse_level_mask (list->word->word);
            if (mask < 0) {
                builtin_error ("unknown level '%s'", list->word->word);
                return EXECUTION_FAILURE;
            }
            level_mask = mask;
        }
        else if (!strcmp (w, "-n")) {
            list = list->next;
            if (!list) {
                /* util-linux's getopt diagnostic and status. */
                bos_shim_missing_arg ("-n", 'n', "dmesg");
                return EXECUTION_FAILURE;
            }
            const char *arg = list->word->word;
            /* Console thresholds are 1..8; named priorities are 0..7.
               Numeric arguments already denote the kernel threshold. */
            int lvl = (arg[0] >= '0' && arg[0] <= '8' && !arg[1])
                ? arg[0] - '0' : bd_level_index (arg) + 1;
            if (lvl == 0 && strcmp (arg, "0") != 0) {
                builtin_error ("unknown level '%s'", list->word->word);
                return EXECUTION_FAILURE;
            }
            set_console = lvl;
        }
        else if (!strcmp (w, "--version") || !strcmp (w, "-V")) {
            puts ("dmesg from util-linux 2.41.5");
            return EXECUTION_SUCCESS;
        }
        else if (!strcmp (w, "--help") || !strcmp (w, "-h")) {
            builtin_help ();
            return EXECUTION_SUCCESS;
        }
        else {
            bos_shim_bad_option (w, w[1], "dmesg");
            return EXECUTION_FAILURE;
        }
        list = list->next;
    }
    if (list) {
        builtin_error ("bad usage");
        bos_shim_try_help ("dmesg");
        return EXECUTION_FAILURE;
    }

    /* These output formats are mutually exclusive in dmesg(1), including
       fixture reads. A test hook must not change option semantics. */
    if (raw && (no_ts || human_ts || decode)) {
        builtin_error ("mutually exclusive arguments: --raw %s",
                       no_ts ? "--notime" : human_ts ? "--ctime" : "--decode");
        return EXECUTION_FAILURE;
    }

    if (saved) {
        if (do_clear || set_console >= 0 || follow) {
            builtin_error ("--file cannot be combined with a live kernel operation");
            return EXECUTION_FAILURE;
        }
        return bd_read_syslog (saved, kernel_only, facility_mask, level_mask,
                               raw, no_ts, human_ts, decode, have_since, since_us,
                               have_until, until_us);
    }

    /* -n LEVEL: set console log level. SYSLOG_ACTION_CONSOLE_LEVEL
       expects level in arg3 (the "len" slot of klogctl). */
    if (set_console >= 0) {
        long rc = syscall (SYS_syslog, SYSLOG_ACTION_CONSOLE_LEVEL,
                           (char *) NULL, set_console);
        if (rc < 0) {
            builtin_error ("klogctl failed: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        return EXECUTION_SUCCESS;
    }

    /* Reader path: open /dev/kmsg (or fixture) non-blocking so we
       stop at the end of the current buffer rather than blocking
       forever waiting for new records. */
    const char *path = bd_kmsg_path ();
    int fd = open (path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        builtin_error ("read kernel buffer failed: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    int fixture_file = getenv ("BASHDMESG_DEV_KMSG_FILE") != NULL;
    /* SEEK_DATA starts after the last SYSLOG_ACTION_CLEAR. SEEK_SET would
       replay records that remain physically stored before that clear point. */
    if (fixture_file)
        (void) lseek (fd, 0, SEEK_SET);
    else if (lseek (fd, 0, SEEK_DATA) < 0) {
        builtin_error ("seek kernel buffer failed: %s", strerror (errno));
        close (fd);
        return EXECUTION_FAILURE;
    }

    time_t boot_epoch = human_ts ? bd_boot_epoch () : 0;
    unsigned long long emitted = 0;
    unsigned long long follow_max = bd_follow_max_records ();
    int rc;

    for (;;) {
        rc = bd_drain (fd, kernel_only, facility_mask, level_mask, raw, no_ts,
                       human_ts, boot_epoch, have_since, since_us,
                       have_until, until_us, &emitted, decode);
        if (rc != EXECUTION_SUCCESS) break;
        fflush (stdout);
        if (!follow) break;
        if (follow_max && emitted >= follow_max) break;
        rc = bd_wait_for_more (fd, fixture_file);
        if (rc != EXECUTION_SUCCESS) break;
    }
    close (fd);
    if (rc != EXECUTION_SUCCESS) return rc;

    /* -c after printing: SYSLOG_ACTION_CLEAR. Ignored for fixture
       paths so the test hook cannot accidentally drain the host's
       ring buffer when BASHDMESG_DEV_KMSG_FILE is set. */
    if (do_clear) {
        if (getenv ("BASHDMESG_DEV_KMSG_FILE")) return EXECUTION_SUCCESS;
        if (syscall (SYS_syslog, SYSLOG_ACTION_CLEAR,
                     (char *) NULL, 0) < 0) {
            builtin_error ("clear ring buffer: %s",
                           errno == EPERM ? "need CAP_SYSLOG" : strerror (errno));
            return EXECUTION_FAILURE;
        }
    }
    return EXECUTION_SUCCESS;
}

char *dmesg_doc[] = {
    "Read / control the kernel ring buffer via /dev/kmsg.",
    "",
    "    dmesg [-k] [-T] [-r] [-t] [-x] [--since S] [--until S]",
    "               [-f FACILITIES] [-l LEVELS] [-w|--follow] [-n LEVEL] [-c]",
    "",
    "    -k, --kernel  kernel-facility messages only",
    "    -T, --ctime   human-readable wall-clock timestamps",
    "    -r, --raw   raw output (keeps the leading <priority> column)",
    "    -x          decode facility and level names (may be combined with -t)",
    "                -r is incompatible with -t, -T and -x",
    "    -t, --notime  suppress the timestamp column",
    "    -f FACILS   comma list: kern,user,mail,daemon,auth,syslog,...",
    "    -l LEVELS   comma list: emerg,alert,crit,err,warn,notice,info,debug",
    "    --since S   records at/after S seconds since boot",
    "    --until S   records at/before S seconds since boot",
    "    -w, --follow",
    "                wait for new records after the current drain",
    "    -n LEVEL    set console log level (needs CAP_SYSLOG)",
    "    -c          clear ring buffer after printing (needs CAP_SYSLOG)",
    "",
    "Reads /dev/kmsg non-blocking, stopping at the current end of the",
    "ring buffer unless --follow is set. Set $BASHDMESG_DEV_KMSG_FILE to point at a fixture",
    "file for testing without root; -c is suppressed in that mode so",
    "the host's real ring buffer is never touched.",
    (char *)NULL
};

struct builtin dmesg_struct = {
    "dmesg",
    dmesg_builtin,
    BUILTIN_ENABLED,
    dmesg_doc,
    "dmesg [-k] [-T] [-r] [-t] [-x] [--since S] [--until S] [-f FACILITIES] [-l LEVELS] [-w|--follow] [-n LEVEL] [-c]",
    0
};
