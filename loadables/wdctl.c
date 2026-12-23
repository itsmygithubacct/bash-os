/* SPDX-License-Identifier: MIT */
/* wdctl [DEVICE]...: show and set hardware watchdogs.

   A watchdog restarts the computer when nothing talks to it for a while, and
   opening its device starts it. So what sysfs has is read from there, and the
   device is opened only when sysfs knows nothing of it, or to set a timeout.
   The letter V, written before it is closed, stops it again.

   Written for bash-os from wdctl(8), linux/watchdog.h, the kernel's
   documentation of the watchdog interface and the behaviour of util-linux
   2.41. */
#include <config.h>

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include <linux/watchdog.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "gnu-longopt.h"
#include "list-options.h"
#include "shim-prog-name.h"

static const struct { unsigned bit; const char *name, *text; } wd_flags[] = {
    { WDIOF_CARDRESET, "CARDRESET", "Card previously reset the CPU" },
    { WDIOF_EXTERN1, "EXTERN1", "External relay 1" },
    { WDIOF_EXTERN2, "EXTERN2", "External relay 2" },
    { WDIOF_FANFAULT, "FANFAULT", "Fan failed" },
    { WDIOF_KEEPALIVEPING, "KEEPALIVEPING", "Keep alive ping reply" },
    { WDIOF_MAGICCLOSE, "MAGICCLOSE", "Supports magic close char" },
    { WDIOF_OVERHEAT, "OVERHEAT", "Reset due to CPU overheat" },
    { WDIOF_POWEROVER, "POWEROVER", "Power over voltage" },
    { WDIOF_POWERUNDER, "POWERUNDER", "Power bad/power fault" },
    { WDIOF_PRETIMEOUT, "PRETIMEOUT", "Pretimeout (in seconds)" },
    { WDIOF_SETTIMEOUT, "SETTIMEOUT", "Set timeout (in seconds)" },
    { WDIOF_ALARMONLY, "ALARMONLY", "Not trigger reboot" },
};
#define WD_FLAGS ((int) (sizeof wd_flags / sizeof *wd_flags))

enum { WC_FLAG, WC_DESCRIPTION, WC_STATUS, WC_BOOT, WC_DEVICE, WC_COLUMNS };
static const struct lo_col wd_columns[] = {
    [WC_FLAG] = { "FLAG", 14, 0, "name of the flag" },
    [WC_DESCRIPTION] = { "DESCRIPTION", 0, TT_TRUNC, "what it is" },
    [WC_STATUS] = { "STATUS", 1, TT_RIGHT, "set now" },
    [WC_BOOT] = { "BOOT-STATUS", 1, TT_RIGHT, "set when the system started" },
    [WC_DEVICE] = { "DEVICE", 0, 0, "the device" },
};

/* What is known of a watchdog. */
struct wd_info {
    char identity[256], governor[128], governors[512];
    unsigned long firmware, options, status, boot;
    int timeout, pretimeout, timeleft;
    unsigned has_timeout : 1, has_pretimeout : 1, has_timeleft : 1, has_governor : 1, has_governors : 1;
};

static WORD_LIST *wd_words;
static const char *wd_prog;

/* The directory in sysfs for the device PATH, or -1. */
static int
wd_sysfs (const char *path)
{
    char name[64];
    struct stat st;
    if (stat (path, &st) || !S_ISCHR (st.st_mode))
        return -1;
    snprintf (name, sizeof name, "/sys/dev/char/%u:%u", major (st.st_rdev), minor (st.st_rdev));
    return open (name, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
}

static int
wd_read (int dir, const char *name, char *text, size_t room)
{
    int fd = openat (dir, name, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    ssize_t n = read (fd, text, room - 1);
    close (fd);
    if (n < 0)
        return -1;
    while (n && text[n - 1] == '\n')
        n--;
    text[n] = '\0';
    return 0;
}

static int
wd_number (int dir, const char *name, int *out)
{
    char text[64], *end;
    if (wd_read (dir, name, text, sizeof text))
        return 0;
    long v = strtol (text, &end, 10);
    if (end == text)
        return 0;
    *out = (int) v;
    return 1;
}

static unsigned long
wd_bits (int dir, const char *name, int base)
{
    char text[64];
    return wd_read (dir, name, text, sizeof text) ? 0 : strtoul (text, NULL, base);
}

/* Tell a watchdog to stop when it is closed. The original writes into any file
   that it is given by mistake; here only a device gets the letter. */
static void
wd_disarm (int fd, const char *path)
{
    struct stat st;
    if (!fstat (fd, &st) && !S_ISCHR (st.st_mode))
        return;
    if (write (fd, "V", 1) != 1)
        builtin_error ("%s: failed to disarm watchdog: %s", path, strerror (errno));
}

/* Nothing may end this process while it holds a running watchdog. */
static void
wd_hold (int on)
{
    static sigset_t before;
    sigset_t all;
    if (on) {
        sigfillset (&all);
        sigprocmask (SIG_BLOCK, &all, &before);
    } else
        sigprocmask (SIG_SETMASK, &before, NULL);
}

/* Ask the device PATH itself. 0, or an errno. */
static int
wd_ask (const char *path, struct wd_info *w)
{
    struct watchdog_info ident;
    int status = 0, boot = 0;
    memset (&ident, 0, sizeof ident);
    wd_hold (1);
    int fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        int error = errno;
        wd_hold (0);
        return error;
    }
    if (ioctl (fd, WDIOC_GETSUPPORT, &ident))
        builtin_error ("%s: failed to get information about watchdog: %s", path, strerror (errno));
    else {
        if (ioctl (fd, WDIOC_GETSTATUS, &status))
            status = 0;
        if (ioctl (fd, WDIOC_GETBOOTSTATUS, &boot))
            boot = 0;
        w->has_timeout = !ioctl (fd, WDIOC_GETTIMEOUT, &w->timeout);
        w->has_pretimeout = !ioctl (fd, WDIOC_GETPRETIMEOUT, &w->pretimeout);
        w->has_timeleft = !ioctl (fd, WDIOC_GETTIMELEFT, &w->timeleft);
    }
    wd_disarm (fd, path);
    close (fd);
    wd_hold (0);
    snprintf (w->identity, sizeof w->identity, "%.*s", (int) sizeof ident.identity, (const char *) ident.identity);
    w->firmware = ident.firmware_version;
    w->status = (unsigned) status;
    w->boot = (unsigned) boot;
    /* Some drivers set bits that they do not announce. */
    w->options = ident.options | w->status | w->boot;
    return 0;
}

static int
wd_get (const char *path, struct wd_info *w)
{
    int dir = wd_sysfs (path);
    memset (w, 0, sizeof *w);
    if (dir < 0 || wd_read (dir, "identity", w->identity, sizeof w->identity)) {
        if (dir >= 0)
            close (dir);
        return wd_ask (path, w);
    }
    w->firmware = wd_bits (dir, "fw_version", 10);
    w->options = wd_bits (dir, "options", 16);
    w->status = wd_bits (dir, "status", 16);
    w->boot = wd_bits (dir, "bootstatus", 10);
    w->has_timeout = wd_number (dir, "timeout", &w->timeout);
    w->has_pretimeout = wd_number (dir, "pretimeout", &w->pretimeout);
    w->has_timeleft = wd_number (dir, "timeleft", &w->timeleft);
    w->has_governor = !wd_read (dir, "pretimeout_governor", w->governor, sizeof w->governor);
    w->has_governors = !wd_read (dir, "pretimeout_available_governors", w->governors, sizeof w->governors);
    close (dir);
    return 0;
}

static void
wd_was_set (const char *what, int n)
{
    printf ("%s has been set to %d second%s.\n", what, n, n == 1 ? "" : "s");
}

/* Set the timeouts of the device PATH; NULL leaves one as it is. */
static int
wd_set (const char *path, const int *timeout, const int *pretimeout)
{
    int rc = 0, n;
    wd_hold (1);
    int fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) {
        int error = errno;
        wd_hold (0);
        if (error == EBUSY)
            builtin_error ("%s: watchdog already in use, terminating.", path);
        builtin_error ("cannot open %s: %s", path, strerror (error));
        return -1;
    }
    /* Said at once: whatever goes wrong below, the watchdog stops. */
    wd_disarm (fd, path);
    if (timeout) {
        n = *timeout;
        if (ioctl (fd, WDIOC_SETTIMEOUT, &n)) {
            builtin_error ("cannot set timeout for %s: %s", path, strerror (errno));
            rc = -1;
        } else
            wd_was_set ("Timeout", n);
    }
    if (pretimeout) {
        n = *pretimeout;
        if (ioctl (fd, WDIOC_SETPRETIMEOUT, &n)) {
            builtin_error ("cannot set pretimeout for %s: %s", path, strerror (errno));
            rc = -1;
        } else
            wd_was_set ("Pre-timeout", n);
    }
    if (close (fd)) {
        builtin_error ("write failed: %s", strerror (errno));
        rc = -1;
    }
    wd_hold (0);
    return rc;
}

static int
wd_set_governor (const char *path, const char *governor)
{
    int dir = wd_sysfs (path), fd = -1, error = ENOENT;
    if (dir >= 0) {
        size_t n = strlen (governor);
        fd = openat (dir, "pretimeout_governor", O_WRONLY | O_CLOEXEC);
        error = fd < 0 ? errno : 0;
        if (fd >= 0 && write (fd, governor, n) != (ssize_t) n)
            error = errno;
        if (fd >= 0 && close (fd) && !error)
            error = errno;
        close (dir);
    }
    if (!error)
        return 0;
    builtin_error ("cannot set pre-timeout governor: %s", strerror (error));
    return -1;
}

static void
wd_seconds (const char *what, int n)
{
    printf ("%-14s %2i second%s\n", what, n, n == 1 ? "" : "s");
}

static void
wd_pair (const char *name, const char *more, const char *value)
{
    printf (" %s%s=", name, more);
    tt_quoted (value);
}

static void
wd_pair_number (const char *name, const char *more, int n)
{
    char text[16];
    snprintf (text, sizeof text, "%d", n);
    wd_pair (name, more, text);
}

struct wd_show { int oneline, no_identity, no_timeouts, no_flags, raw, no_heads; unsigned long wanted; };

static void
wd_line (const char *path, const struct wd_info *w, const struct wd_show *how)
{
    char text[32];
    printf ("%s:", path);
    if (!how->no_identity) {
        snprintf (text, sizeof text, "%lx", w->firmware);
        wd_pair ("VERSION", "", text);
        wd_pair ("IDENTITY", "", w->identity);
    }
    if (!how->no_timeouts) {
        if (w->has_timeout)
            wd_pair_number ("TIMEOUT", "", w->timeout);
        if (w->has_pretimeout)
            wd_pair_number ("PRETIMEOUT", "", w->pretimeout);
        if (w->has_timeleft)
            wd_pair_number ("TIMELEFT", "", w->timeleft);
    }
    for (int i = 0; !how->no_flags && i < WD_FLAGS; i++)
        if ((w->options & wd_flags[i].bit) && (!how->wanted || (how->wanted & wd_flags[i].bit))) {
            wd_pair_number (wd_flags[i].name, "", (w->status & wd_flags[i].bit) != 0);
            wd_pair_number (wd_flags[i].name, "_BOOT", (w->boot & wd_flags[i].bit) != 0);
        }
    putchar ('\n');
}

static void
wd_table (const char *path, const struct wd_info *w, const struct wd_show *how, const struct bos_columns *columns)
{
    struct tt t = { .mode = how->raw ? TT_RAW : TT_TABLE, .no_heads = how->no_heads };
    unsigned long unknown = w->options;
    lo_table (&t, columns, wd_columns);
    for (int i = 0; i < WD_FLAGS; i++) {
        unsigned long bit = wd_flags[i].bit;
        unknown &= ~bit;
        if (!(w->options & bit) || (how->wanted && !(how->wanted & bit)))
            continue;
        int row = tt_add (&t, -1);
        for (int c = 0; c < columns->count; c++) {
            const char *s = path;
            switch (columns->index[c]) {
            case WC_FLAG: s = wd_flags[i].name; break;
            case WC_DESCRIPTION: s = wd_flags[i].text; break;
            case WC_STATUS: s = w->status & bit ? "1" : "0"; break;
            case WC_BOOT: s = w->boot & bit ? "1" : "0"; break;
            }
            t.row[row].cell[c] = strdup (s);
        }
    }
    if (unknown) {
        builtin_error ("%s: unknown flags 0x%lx", path, unknown);
        fputc ('\n', stderr);
    }
    if (t.nrows)
        tt_print (&t);
    tt_free (&t);
}

static void
wd_print (const char *path, const struct wd_info *w, const struct wd_show *how, const struct bos_columns *columns)
{
    if (how->oneline) {
        wd_line (path, w, how);
        return;
    }
    if (!how->no_identity) {
        printf ("%-14s %s\n", "Device:", path);
        printf ("%-14s %s [version %lx]\n", "Identity:", w->identity, w->firmware);
    }
    if (!how->no_timeouts) {
        if (w->has_timeout)
            wd_seconds ("Timeout:", w->timeout);
        if (w->has_timeleft)
            wd_seconds ("Timeleft:", w->timeleft);
        if (w->has_pretimeout)
            wd_seconds ("Pre-timeout:", w->pretimeout);
    }
    if (w->has_governor)
        printf ("%-14s %s\n", "Pre-timeout governor:", w->governor);
    if (w->has_governors)
        printf ("%-14s %s\n", "Available pre-timeout governors:", w->governors);
    if (!how->no_flags)
        wd_table (path, w, how, columns);
}

/* Read a list of flags; 0, or -1 after a message. */
static int
wd_list (const char *list, unsigned long *out)
{
    *out = 0;
    while (*list) {
        size_t n = strcspn (list, ",");
        int i;
        if (list[n] && !list[n + 1])
            n++;                        /* a comma at the end belongs to it */
        for (i = 0; i < WD_FLAGS; i++)
            if (strlen (wd_flags[i].name) == n && !strncasecmp (list, wd_flags[i].name, n))
                break;
        if (i == WD_FLAGS) {
            builtin_error ("unknown flag: %.*s", (int) n, list);
            return -1;
        }
        *out |= wd_flags[i].bit;
        list += n;
        if (*list)
            list++;
    }
    return 0;
}

static int
wd_argument (const char *text, const char *what)
{
    char *end;
    errno = 0;
    long v = strtol (text, &end, 10);
    if (end == text || *end)
        builtin_error ("invalid %s argument: '%s'", what, text);
    else if (errno || v < INT_MIN || v > INT_MAX)
        builtin_error ("invalid %s argument: '%s': %s", what, text, strerror (ERANGE));
    else
        return (int) v;
    _exit (EXECUTION_FAILURE);
}

static void
wd_main (int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "flags", BOS_REQ_ARG, 'f' }, { "flags-only", BOS_NO_ARG, 'x' }, { "help", BOS_NO_ARG, 'h' },
        { "noflags", BOS_NO_ARG, 'F' }, { "noheadings", BOS_NO_ARG, 'n' }, { "noident", BOS_NO_ARG, 'I' },
        { "notimeouts", BOS_NO_ARG, 'T' }, { "settimeout", BOS_REQ_ARG, 's' },
        { "setpretimeout", BOS_REQ_ARG, 'p' }, { "setpregovernor", BOS_REQ_ARG, 'g' },
        { "output", BOS_REQ_ARG, 'o' }, { "oneline", BOS_NO_ARG, 'O' }, { "raw", BOS_NO_ARG, 'r' },
        { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 }
    };
    bos_getopt g;
    struct bos_columns columns = { 0 };
    struct wd_show how = { 0 };
    const char *governor = NULL, *output = NULL;
    int option, taken = 0, timeout = 0, pretimeout = 0, set_timeout = 0, set_pretimeout = 0, rc = 0;
    (void) argc;
    (void) argv;
    bos_getopt_init (&g, wd_prog, "f:g:hFnITp:o:s:OrVx", longs, wd_words);
    while ((option = bos_getopt_next (&g)) != -1) {
        /* The message names --noflags first. */
        if ((option == 'f' || option == 'F') && taken && taken != option) {
            builtin_error ("mutually exclusive arguments: --noflags --flags");
            _exit (EXECUTION_FAILURE);
        }
        if (option == 'f' || option == 'F')
            taken = option;
        switch (option) {
        case 'o':
            output = g.optarg;
            columns.count = 0;
            if (*output == '+') {
                builtin_error ("unknown column: %s", output);
                _exit (EXECUTION_FAILURE);
            }
            if (lo_select (&columns, output, wd_columns, WC_COLUMNS))
                _exit (EXECUTION_FAILURE);
            break;
        case 's': timeout = wd_argument (g.optarg, "timeout"); set_timeout = 1; break;
        case 'p': pretimeout = wd_argument (g.optarg, "pretimeout"); set_pretimeout = 1; break;
        case 'g': governor = g.optarg; break;
        case 'f':
            if (wd_list (g.optarg, &how.wanted))
                _exit (EXECUTION_FAILURE);
            break;
        case 'F': how.no_flags = 1; break;
        case 'I': how.no_identity = 1; break;
        case 'T': how.no_timeouts = 1; break;
        case 'n': how.no_heads = 1; break;
        case 'r': how.raw = 1; break;
        case 'O': how.oneline = 1; break;
        case 'x': how.no_identity = how.no_timeouts = 1; break;
        case 'h':
            if (!bos_gnu_help ("wdctl"))
                builtin_help ();
            return;
        case 'V':
            puts ("wdctl from util-linux 2.41 (bash-os)");
            return;
        default: _exit (EXECUTION_FAILURE);
        }
    }
    if (!output)
        for (int c = WC_FLAG; c <= WC_BOOT; c++)
            columns.index[columns.count++] = c;
    const char *usual = "/dev/watchdog0";
    if (!g.noperands && access (usual, F_OK) && access (usual = "/dev/watchdog", F_OK)) {
        builtin_error ("No default device is available.: %s", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    for (int i = 0; i < (g.noperands ? g.noperands : 1); i++) {
        const char *path = g.noperands ? g.operands[i] : usual;
        struct wd_info w;
        if (i)
            putchar ('\n');
        if ((set_timeout || set_pretimeout)
            && wd_set (path, set_timeout ? &timeout : NULL, set_pretimeout ? &pretimeout : NULL))
            rc = 1;
        if (governor && wd_set_governor (path, governor))
            rc = 1;
        int error = wd_get (path, &w);
        if (error) {
            builtin_error ("cannot read information about %s: %s", path, strerror (error));
            rc = 1;
        } else
            wd_print (path, &w, &how, &columns);
    }
    if (rc) {
        fflush (stdout);
        _exit (EXECUTION_FAILURE);
    }
}

int
wdctl_builtin (WORD_LIST *list)
{
    wd_prog = bos_shim_prog_name ("wdctl");
    wd_words = list;
    return bos_run_apart_output (list, wd_main);
}

char *wdctl_doc[] = {
    "Show the state of hardware watchdogs, or set their timeouts.",
    "",
    "A watchdog restarts the computer when it hears nothing for a while. The",
    "default DEVICE is /dev/watchdog0.",
    "",
    "Set:",
    "  -s, --settimeout SEC       restart after this many seconds",
    "  -p, --setpretimeout SEC    warn this many seconds before that",
    "  -g, --setpregovernor NAME  what happens at that warning",
    "",
    "Show:",
    "  -f, --flags LIST           only these flags",
    "  -F, --noflags              no flags",
    "  -I, --noident              no name of the watchdog",
    "  -T, --notimeouts           no timeouts",
    "  -x, --flags-only           as -I and -T",
    "  -O, --oneline              all in one line of NAME=\"value\"",
    "  -o, --output LIST          the columns of the table of flags: FLAG",
    "                             DESCRIPTION STATUS BOOT-STATUS DEVICE",
    "  -n, --noheadings           no line with their names",
    "  -r, --raw                  one blank between them",
    "",
    "  -h, --help                 show this help",
    "  -V, --version              show the version",
    "",
    "Exit Status:",
    "0, or 1 after an error.",
    (char *) NULL
};

struct builtin wdctl_struct = {
    "wdctl", wdctl_builtin, BUILTIN_ENABLED, wdctl_doc,
    "wdctl [-FInOrTx] [-f LIST] [-o LIST] [-s SEC] [-p SEC] [-g NAME] [DEVICE]...", 0
};
