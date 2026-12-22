/* bashpgrep.c — pgrep(1) + pkill(1) via /proc walking.
 *
 * Bundled loadable: bashpgrep.c exports the pgrep entry point and the
 * shared backend bp_dispatch(); the sibling bashpkill.c shim exports
 * the pkill entry point and forwards into bp_dispatch() with the
 * signal-delivery flag set. Both names are registered in
 * config/bash-loadables-bash-os.list. This mirrors the
 * procps-ng/busybox shape where a single binary serves both names
 * (argv[0] dispatch) — here the dispatch is via the per-entry flag.
 *
 * Surfaces:
 *   bashpgrep [-f] [-u USER] PATTERN     — pgrep extended-regex match (default: comm)
 *   bashpgrep [-f] -u USER               — list all PIDs for USER
 *   bashpkill [-SIGNAL] [-f] [-u USER] PATTERN — pkill (default signal TERM)
 *   bashkillall [-SIGNAL] [-f] [-u USER] NAME [NAME ...]
 *                                            — exact-name killall
 *   bashkillall5 [-SIGNAL] [-o PID[,PID...]] [--dry-run|-n]
 *                                            — SysV broadcast killall5
 *
 * Match modes:
 *   default — match against /proc/PID/comm (basename of the command name,
 *             capped at 15 chars by kernel)
 *   -f      — match against /proc/PID/cmdline (full command line, nul-joined-as-space)
 *   -u/-U   — effective/real uid; -G real gid; -P parent; -g group; -s session
 *             (comma-separated alternatives, combined selectors are ANDed)
 *
 * Self-exclusion: the calling pgrep/pkill PID is never matched (mirrors
 * procps-ng default; busybox respects the same invariant).
 *
 * Exit codes:
 *   0 — pgrep printed at least one PID / pkill signalled at least one process
 *   1 — no match
 *   2 — usage error (EX_USAGE)
 *   3 — fatal (proc unreadable, etc.) — distinct from "no match"
 *
 * --- LICENSE --- MIT, same boilerplate as the other scripts/loadables/ TUs.
 */

#ifndef _GNU_SOURCE
#  define _GNU_SOURCE 1
#endif
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <dirent.h>
#include <poll.h>
#include <sys/syscall.h>
#include <signal.h>
#include <ctype.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <pwd.h>
#include <grp.h>
#include <limits.h>
#include <langinfo.h>
#include "stdout-block.h"
#include <wchar.h>
#include <wctype.h>

/* Procps uses GNU regex syntax and its parser diagnostics.
   Use the same private GNU engine as grep and sed on other libcs. */
#if defined (__GLIBC__) && !defined (BASHPGREP_PORTABLE_REGEX)
#  include <regex.h>
#else
#  include "sed-regex.h"
#endif

#include "loadables.h"
#include "shim-prog-name.h"

/* Set by the shell (patches/builtin-sole-child.patch) in the child it forks
   for one simple command: a pipeline element or `CMD &'. Weak, so a build
   without that patch still links. */
extern sh_builtin_func_t *bashos_sole_builtin;
extern int bashos_sole_depth;
extern int executing_builtin;
#pragma weak bashos_sole_builtin
#pragma weak bashos_sole_depth

/* Backend dispatch flag — bashpkill.c / bashkillall.c set this via bp_dispatch. */
#define BP_MODE_GREP    0
#define BP_MODE_KILL    1
/* BP_MODE_KILLALL: exact /proc/PID/comm strcmp (no substring), then signal.
   Mirrors psmisc killall(1): match on comm equality so `killall sleep`
   targets every sleep process without also signalling `gpg-agent-sleeper`.
   pkill (regex) and killall (exact) intentionally differ here. */
#define BP_MODE_KILLALL 2
/* BP_MODE_KILLALL5: SysV killall5 semantics. Pattern-less broadcast over
   every non-kernel-thread PID outside the caller's session, with optional
   -o omit PID list. */
#define BP_MODE_KILLALL5 3

/* BP_MODE_WAIT: pidwait, which waits for the processes to end. */
#define BP_MODE_WAIT 4
/* The programs of procps, which share their options. */
#define BP_PROCPS(m) ((m) == BP_MODE_GREP || (m) == BP_MODE_KILL || (m) == BP_MODE_WAIT)
#define BP_DELIVERS_SIGNAL(m) ((m) == BP_MODE_KILL || (m) == BP_MODE_KILLALL || (m) == BP_MODE_KILLALL5)
#define BP_PATH_MAX 1024
#define BP_OMIT_MAX 256

/* Bash preserves $$ across pipeline and subshell forks. */
extern pid_t dollar_dollar_pid;
#include "shell-copies.h"

/* ---- /proc helpers ------------------------------------------------------ */

static const char *
bp_proc_root (void)
{
    const char *root = getenv ("BASHOS_PROC_ROOT");
    return (root && *root) ? root : "/proc";
}

static int
bp_using_proc_fixture (void)
{
    const char *root = getenv ("BASHOS_PROC_ROOT");
    return root && *root;
}

static int
bp_proc_path (char *buf, size_t bufsz, const char *name)
{
    int n = snprintf (buf, bufsz, "%s/%s", bp_proc_root (), name);
    return (n < 0 || (size_t)n >= bufsz) ? -1 : 0;
}

static int
bp_proc_pid_path (char *buf, size_t bufsz, int pid, const char *name)
{
    char rel[64];
    int n = snprintf (rel, sizeof rel, "%d/%s", pid, name);
    if (n < 0 || (size_t)n >= sizeof rel)
        return -1;
    return bp_proc_path (buf, bufsz, rel);
}

static int
bp_read_file (const char *path, char *out, size_t cap, int complete)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n;
    do n = read (fd, out, cap - 1); while (n < 0 && errno == EINTR);
    if (n >= 0 && complete && (size_t)n == cap - 1) {
        char extra;
        ssize_t more;
        do more = read (fd, &extra, 1); while (more < 0 && errno == EINTR);
        if (more != 0) {
            close (fd);
            if (more > 0) errno = EOVERFLOW;
            return -1;  /* never claim an exact match on a truncated prefix */
        }
    }
    int saved_errno = errno;
    close (fd);
    errno = saved_errno;
    if (n < 0) return -1;
    out[n] = '\0';
    return (int)n;
}

static int
bp_read_comm (int pid, char *out, size_t cap)
{
    char path[BP_PATH_MAX];
    if (bp_proc_pid_path (path, sizeof path, pid, "comm") < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int n = bp_read_file (path, out, cap, 1);
    if (n <= 0 || memchr (out, '\0', (size_t)n)) return -1;
    /* Strip trailing newline (always present). */
    if (out[n - 1] == '\n') out[n - 1] = '\0';
    return 0;
}

/* Read argv[0] without confusing argument separators or spaces in its name. */
static int
bp_read_argv0 (int pid, char **out, size_t *cap)
{
    char path[BP_PATH_MAX];
    if (bp_proc_pid_path (path, sizeof path, pid, "cmdline") < 0) return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t n = 0;
    for (;;) {
        if (*cap - n < 2) {
            size_t next = *cap ? *cap * 2 : 256;
            if (next <= *cap) { close (fd); errno = ENOMEM; return -1; }
            char *buf = realloc (*out, next);
            if (!buf) { close (fd); return -1; }
            *out = buf;
            *cap = next;
        }
        ssize_t got = read (fd, *out + n, *cap - n - 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { close (fd); return -1; }
        if (!got) break;
        char *end = memchr (*out + n, '\0', (size_t)got);
        if (end) { n = (size_t)(end - *out); break; }
        n += (size_t)got;
    }
    close (fd);
    (*out)[n] = '\0';
    return n ? 0 : -1;
}

/* Reuse a growable buffer across entries: command lines can exceed 4 KiB.
   Keep every argument. Procps normalizes newlines; exact killall keeps them.
   Both modes replace NUL argument separators with spaces. */
static int
bp_read_cmdline (int pid, char **out, size_t *cap, int normalize_newlines)
{
    char path[BP_PATH_MAX];
    if (bp_proc_pid_path (path, sizeof path, pid, "cmdline") < 0)
        return -1;
    int fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t n = 0;
    for (;;) {
        if (*cap - n < 2) {
            size_t next = *cap ? *cap * 2 : 4096;
            if (next <= *cap) { close (fd); errno = ENOMEM; return -1; }
            char *buf = realloc (*out, next);
            if (!buf) { close (fd); return -1; }
            *out = buf;
            *cap = next;
        }
        ssize_t got = read (fd, *out + n, *cap - n - 1);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) { close (fd); return -1; }
        if (got == 0) break;
        n += got;
    }
    close (fd);
    /* All trailing NULs go, as in procps: a process that shortened its
       own command line leaves its argument area padded with them. */
    while (n && (*out)[n - 1] == '\0') n--;
    for (size_t i = 0; i < n; i++)
        if ((*out)[i] == '\0' || (normalize_newlines && (*out)[i] == '\n')) (*out)[i] = ' ';
    (*out)[n] = '\0';
    return 0;
}

/* Length of the UTF-8 sequence a lead byte starts, or -1 for a byte that
   cannot start one (procps-ng's UTF_tab). */
static int
bp_utf8_lead (unsigned char c)
{
    if (c < 0x80) return 1;
    if (c >= 0xc2 && c <= 0xdf) return 2;
    if (c >= 0xe0 && c <= 0xef) return 3;
    if (c >= 0xf0 && c <= 0xf4) return 4;
    return -1;
}

/* procps-ng escape_str, in place: outside a UTF-8 locale every byte that is
   not printable becomes '?'. In a UTF-8 locale control characters do, and
   from the first byte that cannot start a sequence (or a sequence cut off
   by the end) every non-printable byte does. Replacement is byte for byte. */
static void
bp_procps_escape (char *s)
{
    const char *codeset = nl_langinfo (CODESET);
    int utf8 = codeset && strcasecmp (codeset, "UTF-8") == 0;
    size_t len = strlen (s), i = 0;
    while (utf8 && i < len) {
        int n = bp_utf8_lead ((unsigned char) s[i]);
        if (n < 0 || i + (size_t) n > len)
            break;
        if ((unsigned char) s[i] < 0x20 || (unsigned char) s[i] == 0x7f)
            s[i] = '?';
        i += (size_t) n;
    }
    for (; i < len; i++)
        if (!isprint ((unsigned char) s[i])) s[i] = '?';
}

/* The command line procps-ng pgrep both matches with -f and prints with -a:
   arguments joined by spaces, "[comm]" when the process has none (kernel
   threads), with " <defunct>" for a zombie, then escaped. */
static int
bp_procps_cmdline (int pid, char **out, size_t *cap)
{
    if (bp_read_cmdline (pid, out, cap, 1) < 0)
        return -1;
    if (!**out) {
        char comm[64], path[BP_PATH_MAX], stat[1024];
        int zombie = 0;
        if (bp_read_comm (pid, comm, sizeof comm) < 0)
            return -1;
        if (bp_proc_pid_path (path, sizeof path, pid, "stat") >= 0 &&
            bp_read_file (path, stat, sizeof stat, 0) > 0) {
            const char *paren = strrchr (stat, ')');
            zombie = paren && paren[1] == ' ' && paren[2] == 'Z';
        }
        size_t need = strlen (comm) + sizeof "[] <defunct>";
        if (*cap < need) {
            char *buf = realloc (*out, need);
            if (!buf) return -1;
            *out = buf;
            *cap = need;
        }
        snprintf (*out, *cap, "[%s]%s", comm, zombie ? " <defunct>" : "");
    }
    bp_procps_escape (*out);
    return 0;
}

/* A selector list is ORed internally; distinct lists are ANDed. */
enum { BP_EUID, BP_RUID, BP_RGID, BP_PARENT, BP_PGROUP, BP_SESSION, BP_SELECTORS };
struct bp_selector { unsigned long *ids; int count, cap; };
struct bp_selection {
    struct bp_selector list[BP_SELECTORS];
    int age;                         /* 1 newest, -1 oldest, 0 all */
};

static int
bp_selector_kind (int c)
{
    switch (c) {
        case 'u': return BP_EUID;
        case 'U': return BP_RUID;
        case 'G': return BP_RGID;
        case 'P': return BP_PARENT;
        case 'g': return BP_PGROUP;
        case 's': return BP_SESSION;
        default: return -1;
    }
}

/* No process has this id: it stands for selector values procps accepts
   but nothing can match (negative or out-of-range numbers, a list of
   separators only). */
#define BP_ID_NONE ULONG_MAX

static int
bp_selector_add (struct bp_selector *sel, unsigned long id)
{
    for (int i = 0; i < sel->count; i++)
        if (sel->ids[i] == id) return 0;
    if (sel->count == sel->cap) {
        int cap = sel->cap ? sel->cap * 2 : 16;
        unsigned long *ids = realloc (sel->ids, (size_t) cap * sizeof *ids);
        if (!ids) return -1;
        sel->ids = ids;
        sel->cap = cap;
    }
    sel->ids[sel->count++] = id;
    return 0;
}

static void
bp_selection_free (struct bp_selection *selection)
{
    for (int i = 0; i < BP_SELECTORS; i++)
        free (selection->list[i].ids);
}

/* procps-ng splits the list on commas and converts every element with
   strict_atol(): an optional sign then digits, so an empty element, "-"
   and "+" are 0, and "+5" is 5. Process ids may be negative or exceed
   INT_MAX, user and group ids may exceed UINT_MAX, and such values simply
   match no process. A value that overflows is "not a number"; a user or
   group element that is not a number must name one. A process group or
   session of 0 means the caller's own. The list has no length limit. */
static int
bp_selector_parse (struct bp_selector *sel, int kind, const char *spec)
{
    const char *p = spec;
    if (!*p) return -1;
    for (;;) {
        const char *comma = strchr (p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen (p);
        size_t i = len && (p[0] == '+' || p[0] == '-');
        int negative = len && p[0] == '-', numeric = 1;
        unsigned long value = 0, id;
        for (size_t j = i; j < len; j++) {
            if (!isdigit ((unsigned char)p[j])) { numeric = 0; break; }
            unsigned digit = (unsigned)(p[j] - '0');
            if (value > ((unsigned long) LONG_MAX - digit) / 10) return -1;
            value = value * 10 + digit;
        }
        if (numeric)
            id = negative && value ? BP_ID_NONE : value;
        else {
            char token[256];
            if (len >= sizeof token) return -1;
            memcpy (token, p, len);
            token[len] = '\0';
            if (kind == BP_EUID || kind == BP_RUID) {
                struct passwd *pw = getpwnam (token);
                if (!pw) return -1;
                id = pw->pw_uid;
            } else if (kind == BP_RGID) {
                struct group *gr = getgrnam (token);
                if (!gr) return -1;
                id = gr->gr_gid;
            } else return -1;
        }
        if (numeric && id == 0 && kind == BP_PGROUP) id = getpgrp ();
        if (numeric && id == 0 && kind == BP_SESSION) {
            pid_t sid = getsid (0);
            if (sid < 0) return -1;
            id = sid;
        }
        if (bp_selector_add (sel, id) < 0) return -1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static int
bp_selector_has (const struct bp_selector *sel, unsigned long id)
{
    if (!sel->count) return 1;
    for (int i = 0; i < sel->count; i++)
        if (sel->ids[i] == id) return 1;
    return 0;
}

static int
bp_read_ids (int pid, unsigned long *ruid, unsigned long *euid, unsigned long *rgid)
{
    char path[BP_PATH_MAX], buf[8192];
    if (bp_proc_pid_path (path, sizeof path, pid, "status") < 0 ||
        bp_read_file (path, buf, sizeof buf, 0) <= 0) return -1;
    int uid_ok = 0, gid_ok = 0;
    for (char *line = buf; line && *line;) {
        char *next = strchr (line, '\n');
        if (next) *next++ = '\0';
        /* Require the complete four-field records, not partial or signed IDs. */
        if (!strncmp (line, "Uid:", 4) || !strncmp (line, "Gid:", 4)) {
            unsigned long ids[4];
            char *q = line + 4, *end;
            for (int i = 0; i < 4; i++) {
                while (*q == ' ' || *q == '\t') q++;
                if (!isdigit ((unsigned char)*q)) return -1;
                errno = 0;
                ids[i] = strtoul (q, &end, 10);
                if (errno || ids[i] > UINT_MAX || (*end && *end != ' ' && *end != '\t')) return -1;
                q = end;
            }
            while (*q == ' ' || *q == '\t') q++;
            if (*q) return -1;
            if (line[0] == 'U') { *ruid = ids[0]; *euid = ids[1]; uid_ok = 1; }
            else { *rgid = ids[0]; gid_ok = 1; }
        }
        line = next;
    }
    return uid_ok && gid_ok ? 0 : -1;
}

/* stat comm may contain spaces and right parentheses: use the last ')'. */
static int
bp_read_selection_stat (int pid, unsigned long ids[3], unsigned long long *start)
{
    char path[BP_PATH_MAX], buf[4096];
    if (bp_proc_pid_path (path, sizeof path, pid, "stat") < 0 ||
        bp_read_file (path, buf, sizeof buf, 0) <= 0) return -1;
    char *p = strrchr (buf, ')');
    if (!p || p[1] != ' ' || !p[2] || p[3] != ' ') return -1;
    p += 4;
    for (int field = 4; field <= 22; field++) {
        char *end;
        while (*p == ' ') p++;
        if (!*p) return -1;
        errno = 0;
        if (field <= 6 || field == 22) {
            if (!isdigit ((unsigned char)*p)) return -1;
            unsigned long long v = strtoull (p, &end, 10);
            if (errno || (field <= 6 && v > INT_MAX)) return -1;
            if (field <= 6) ids[field - 4] = (unsigned long)v;
            else *start = v;
        } else {
            strtoll (p, &end, 10);
            if (errno || end == p) return -1;
        }
        if (*end && *end != ' ' && *end != '\n') return -1;
        p = end;
    }
    return 0;
}

static int
bp_read_session_from_stat (int pid, pid_t *out)
{
    char path[BP_PATH_MAX], buf[1024];
    if (bp_proc_pid_path (path, sizeof path, pid, "stat") < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    int n = bp_read_file (path, buf, sizeof buf, 0);
    if (n <= 0) return -1;

    char *rp = strrchr (buf, ')');
    if (!rp) return -1;
    char *p = rp + 1;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '\0') return -1;

    /* Field 3 is state. Fields 4, 5, 6 are ppid, pgrp, session. */
    while (*p && *p != ' ' && *p != '\t') p++;
    for (int field = 4; field <= 6; field++) {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') return -1;
        char *end = NULL;
        long v = strtol (p, &end, 10);
        if (end == p) return -1;
        if (field == 6) {
            *out = (pid_t)v;
            return 0;
        }
        p = end;
    }
    return -1;
}

static int
bp_read_session_id (int pid, pid_t *out)
{
    if (bp_using_proc_fixture ())
        return bp_read_session_from_stat (pid, out);

    pid_t sid = getsid ((pid_t)pid);
    if (sid < 0) return -1;
    *out = sid;
    return 0;
}

static int
bp_resolve_user (const char *spec, uid_t *out)
{
    /* All-digit form: numeric uid. */
    int alldigit = (spec[0] != '\0');
    for (const char *q = spec; *q && alldigit; q++)
        if (!isdigit ((unsigned char)*q)) alldigit = 0;
    if (alldigit) {
        char *end = NULL;
        errno = 0;
        unsigned long v = strtoul (spec, &end, 10);
        if (errno || end == spec || *end != '\0' || v > UINT_MAX) return -1;
        *out = (uid_t)v;
        return 0;
    }
    /* Name form: resolve via getpwnam. */
    struct passwd *pw = getpwnam (spec);
    if (!pw) return -1;
    *out = pw->pw_uid;
    return 0;
}

/* ---- Signal name → number ----------------------------------------------- */

static const struct { const char *name; int num; } bp_signals[] = {
    { "HUP",   SIGHUP   }, { "INT",  SIGINT  }, { "QUIT", SIGQUIT },
    { "ILL",   SIGILL   }, { "TRAP", SIGTRAP }, { "ABRT", SIGABRT },
    { "BUS",   SIGBUS   }, { "FPE",  SIGFPE  }, { "KILL", SIGKILL },
    { "USR1",  SIGUSR1  }, { "SEGV", SIGSEGV }, { "USR2", SIGUSR2 },
    { "PIPE",  SIGPIPE  }, { "ALRM", SIGALRM }, { "TERM", SIGTERM },
    { "CHLD",  SIGCHLD  }, { "CONT", SIGCONT }, { "STOP", SIGSTOP },
    { "TSTP",  SIGTSTP  }, { "TTIN", SIGTTIN }, { "TTOU", SIGTTOU },
    { "URG",   SIGURG   }, { "XCPU", SIGXCPU }, { "XFSZ", SIGXFSZ },
    { "VTALRM",SIGVTALRM}, { "PROF", SIGPROF }, { "WINCH",SIGWINCH},
    { "IO",    SIGIO    }, { "PWR",  SIGPWR  }, { "SYS",  SIGSYS  },
    { NULL, 0 }
};

static int
bp_parse_signal (const char *spec, int mode)
{
    /* Strip leading SIG if present. */
    if (strncasecmp (spec, "SIG", 3) == 0) spec += 3;
    /* Numeric form. */
    if (isdigit ((unsigned char)spec[0])) {
        char *end = NULL;
        errno = 0;
        unsigned long v = strtoul (spec, &end, 10);
        /* procps accepts numeric pkill options through 127 - SIGRTMIN,
           even if the kernel will reject the signal at delivery. */
        unsigned long max = mode == BP_MODE_KILL ? 127 - SIGRTMIN : NSIG - 1;
        if (errno || end == spec || *end != '\0' || v > max) return -1;
        return (int)v;
    }
    for (int i = 0; bp_signals[i].name; i++)
        if (strcasecmp (spec, bp_signals[i].name) == 0)
            return bp_signals[i].num;
    return -1;
}

static int
bp_omit_contains (const int *omit_pids, int omit_count, int pid)
{
    for (int i = 0; i < omit_count; i++)
        if (omit_pids[i] == pid)
            return 1;
    return 0;
}

static int
bp_parse_omit_list (const char *spec, int *omit_pids, int *omit_count)
{
    const char *p = spec;
    if (!p || !*p) return -1;

    while (*p) {
        if (*omit_count >= BP_OMIT_MAX) return -1;
        char *end = NULL;
        unsigned long v = strtoul (p, &end, 10);
        if (end == p || v == 0 || v > 2147483647UL) return -1;
        omit_pids[*omit_count] = (int)v;
        (*omit_count)++;
        if (*end == '\0') return 0;
        if (*end != ',') return -1;
        p = end + 1;
        if (*p == '\0') return -1;
    }
    return 0;
}

/* ---- Core: walk /proc and act ------------------------------------------- */

static int
bp_match (const char *hay, WORD_LIST *patterns, int pattern_count, int mode,
          const regex_t *regex)
{
    if (mode == BP_MODE_KILLALL5)
        return 1;

    if (pattern_count == 0) {
        /* With only selectors, every process they admit is a match. */
        return 1;
    }

    if (mode == BP_MODE_KILLALL) {
        /* killall semantics: exact comm equality (psmisc killall(1)).
           When -f is in effect the comparand is the joined cmdline,
           which is uncommon for killall but kept consistent with the
           shared walker. */
        for (WORD_LIST *p = patterns; p && p->word && p->word->word; p = p->next)
            if (strcmp (hay, p->word->word) == 0)
                return 1;
        return 0;
    }

    return regexec (regex, hay, 0, NULL, 0) == 0;
}

static void
bp_print_pid (int pid, int lflag, int aflag, const char *delim, int *first,
              char **cmdline, size_t *cap)
{
    if (!*first) fputs (delim, stdout);
    printf ("%d", pid);
    /* -a wins over -l whichever comes first, as in procps-ng. */
    if (aflag) {
        if (bp_procps_cmdline (pid, cmdline, cap) == 0) printf (" %s", *cmdline);
    } else if (lflag) {
        char name[64];
        if (bp_read_comm (pid, name, sizeof name) == 0) printf (" %s", name);
    }
    *first = 0;
}

/* Count successful requests, not merely selected processes. A process exiting
   between selection and kill is an ordinary race; diagnose other failures. */
static int
bp_signal_pid (int pid, int sig)
{
    if (kill (pid, sig) == 0) return 1;
    if (errno != ESRCH)
        builtin_error ("kill (%d): %s", pid, strerror (errno));
    return 0;
}

/* procps 4.0.4 selection and action options beyond the selector lists
   (G163): -F/--pidfile, -L/--logpidfile, -r/--runstates,
   -A/--ignore-ancestors, -w/--lightweight, --ns/--nslist, --cgroup,
   -H/--require-handler, pkill -e/--echo and -q/--queue. Reset by every
   dispatch. */
#define BP_NS_KINDS 6
static const char *bp_ns_names[BP_NS_KINDS] = { "ipc", "mnt", "net", "pid", "user", "uts" };
static struct {
    int active;
    int pidfile_set, pidfile_pid, need_lock;
    const char *pidfile;
    const char *runstates;
    int ignore_ancestors;
    pid_t *ancestors; int nancestors;
    int lightweight;
    int ns_set; char ns_links[BP_NS_KINDS][64]; int ns_mask;
    const char *cgroups;
    int require_handler;
    int echo;
    int queue_set; int queue_value;
    int icase;
    const char *terminals;
    long older;                      /* -O SECS; -1 unset */
} bp_x;

static void
bp_extra_reset (void)
{
    free (bp_x.ancestors);
    memset (&bp_x, 0, sizeof bp_x);
    bp_x.older = -1;
}

/* Fields 7 (tty_nr) and 22 (starttime, ticks) of /proc/PID/stat. */
static int
bp_read_tty_start (int pid, unsigned long *tty, unsigned long long *start)
{
    char path[BP_PATH_MAX], buf[1024], *rp, *tok, *save = NULL;
    int field = 3;
    bp_proc_pid_path (path, sizeof path, pid, "stat");
    if (bp_read_file (path, buf, sizeof buf, 0) < 0) return -1;
    rp = strrchr (buf, ')');
    if (!rp) return -1;
    for (tok = strtok_r (rp + 1, " ", &save); tok; tok = strtok_r (NULL, " ", &save), field++) {
        if (field == 7) *tty = strtoul (tok, NULL, 10);
        if (field == 22) { *start = strtoull (tok, NULL, 10); return 0; }
    }
    return -1;
}

/* -t LIST: tty names (pts/0, tty1, /dev/pts/0) or "?"/"-" for none. */
static int
bp_tty_match (unsigned long tty)
{
    const char *w = bp_x.terminals;
    while (*w) {
        const char *e = strchr (w, ',');
        size_t len = e ? (size_t)(e - w) : strlen (w);
        char name[256], path[300];
        struct stat st;
        snprintf (name, sizeof name, "%.*s", (int) len, w);
        if (!strcmp (name, "?") || !strcmp (name, "-")) {
            if (tty == 0) return 1;
        } else {
            snprintf (path, sizeof path, "%s%s", strncmp (name, "/dev/", 5) ? "/dev/" : "", name);
            if (stat (path, &st) == 0 && S_ISCHR (st.st_mode) && (unsigned long) st.st_rdev == tty)
                return 1;
        }
        if (!e) break;
        w = e + 1;
    }
    return 0;
}

static double
bp_uptime (void)
{
    char path[BP_PATH_MAX], buf[128];
    bp_proc_path (path, sizeof path, "uptime");
    if (bp_read_file (path, buf, sizeof buf, 0) < 0) return 0;
    return strtod (buf, NULL);
}

static int
bp_read_stat_fields (int pid, char *state, pid_t *ppid)
{
    char path[BP_PATH_MAX], buf[1024], *rp;
    bp_proc_pid_path (path, sizeof path, pid, "stat");
    if (bp_read_file (path, buf, sizeof buf, 0) < 0) return -1;
    rp = strrchr (buf, ')');
    if (!rp || rp[1] != ' ' || !rp[2]) return -1;
    if (state) *state = rp[2];
    if (ppid) *ppid = (pid_t) strtol (rp + 3, NULL, 10);
    return 0;
}

static void
bp_collect_ancestors (void)
{
    pid_t p = getpid ();
    int guard = 0;
    while (p > 0 && guard++ < 4096) {
        pid_t *n = realloc (bp_x.ancestors, (size_t)(bp_x.nancestors + 1) * sizeof *n);
        if (!n) return;
        bp_x.ancestors = n;
        bp_x.ancestors[bp_x.nancestors++] = p;
        pid_t pp = 0;
        if (bp_read_stat_fields ((int)p, NULL, &pp) < 0 || pp == p) break;
        p = pp;
    }
}

static int
bp_ns_link (int pid, int kind, char *out, size_t cap)
{
    char path[BP_PATH_MAX], name[32];
    ssize_t n;
    snprintf (name, sizeof name, "ns/%s", bp_ns_names[kind]);
    bp_proc_pid_path (path, sizeof path, pid, name);
    n = readlink (path, out, cap - 1);
    if (n < 0) return -1;
    out[n] = '\0';
    return 0;
}

static int
bp_parse_nslist (const char *spec)
{
    char buf[256], *tok, *save = NULL;
    int mask = 0;
    snprintf (buf, sizeof buf, "%s", spec);
    for (tok = strtok_r (buf, ",", &save); tok; tok = strtok_r (NULL, ",", &save)) {
        int i, hit = -1;
        for (i = 0; i < BP_NS_KINDS; i++)
            if (!strcmp (tok, bp_ns_names[i])) hit = i;
        if (hit < 0) return -1;
        mask |= 1 << hit;
    }
    return mask;
}

/* Lines "0::/path" (cgroup v2) against a comma list of names. */
static int
bp_cgroup_match (int pid)
{
    char path[BP_PATH_MAX], buf[4096], *line, *save = NULL;
    bp_proc_pid_path (path, sizeof path, pid, "cgroup");
    if (bp_read_file (path, buf, sizeof buf, 0) < 0) return 0;
    for (line = strtok_r (buf, "\n", &save); line; line = strtok_r (NULL, "\n", &save)) {
        if (strncmp (line, "0::", 3)) continue;
        const char *cg = line + 3, *w = bp_x.cgroups;
        while (*w) {
            const char *e = strchr (w, ',');
            size_t len = e ? (size_t)(e - w) : strlen (w);
            if (strlen (cg) == len && !strncmp (cg, w, len)) return 1;
            if (!e) break;
            w = e + 1;
        }
    }
    return 0;
}

static int
bp_has_handler (int pid, int sig)
{
    char path[BP_PATH_MAX], buf[4096], *l;
    bp_proc_pid_path (path, sizeof path, pid, "status");
    if (bp_read_file (path, buf, sizeof buf, 0) < 0) return 0;
    l = strstr (buf, "SigCgt:");
    if (!l || sig <= 0 || sig > 64) return 0;
    unsigned long long mask = strtoull (l + 7, NULL, 16);
    return (mask >> (sig - 1)) & 1;
}

static int
bp_extra_match (int pid, int sig)
{
    if (bp_x.pidfile_set && pid != bp_x.pidfile_pid) return 0;
    if (bp_x.runstates) {
        char st = 0;
        if (bp_read_stat_fields (pid, &st, NULL) < 0 || !strchr (bp_x.runstates, st)) return 0;
    }
    if (bp_x.ignore_ancestors)
        for (int i = 0; i < bp_x.nancestors; i++)
            if (bp_x.ancestors[i] == pid) return 0;
    if (bp_x.ns_set) {
        char link[64];
        for (int k = 0; k < BP_NS_KINDS; k++) {
            if (!(bp_x.ns_mask & (1 << k))) continue;
            if (!bp_x.ns_links[k][0]) return 0;   /* no such process, or not ours to see */
            if (bp_ns_link (pid, k, link, sizeof link) < 0 || strcmp (link, bp_x.ns_links[k])) return 0;
        }
    }
    if (bp_x.cgroups && !bp_cgroup_match (pid)) return 0;
    if (bp_x.require_handler && !bp_has_handler (pid, sig)) return 0;
    if (bp_x.terminals || bp_x.older >= 0) {
        unsigned long tty = 0;
        unsigned long long start = 0;
        if (bp_read_tty_start (pid, &tty, &start) < 0) return 0;
        if (bp_x.terminals && !bp_tty_match (tty)) return 0;
        if (bp_x.older >= 0) {
            long hz = sysconf (_SC_CLK_TCK);
            double age = bp_uptime () - (double) start / (hz > 0 ? hz : 100);
            if (age < (double) bp_x.older) return 0;
        }
    }
    return 1;
}

/* -L: another holder has a flock(2) or fcntl(2) lock on the pidfile.
   procps tests both, since daemons use either. The builtin runs in the
   shell's process, so it must not take or release fcntl locks the shell
   holds: an open file description lock query (F_OFD_GETLK) sees every
   other owner, this process's classic locks included, as a forked pgrep
   would; kernels without it fall back to F_GETLK. A shared flock taken
   on our own descriptor ends with it. */
static int
bp_pidfile_locked (int fd)
{
    if (flock (fd, LOCK_SH | LOCK_NB) < 0 && errno == EWOULDBLOCK)
        return 1;
    struct flock fl;
    memset (&fl, 0, sizeof fl);
    fl.l_type = F_RDLCK;
    fl.l_whence = SEEK_SET;
#ifdef F_OFD_GETLK
    if (fcntl (fd, F_OFD_GETLK, &fl) == 0)
        return fl.l_type != F_UNLCK;
    if (errno != EINVAL)
        return 0;
    memset (&fl, 0, sizeof fl);
    fl.l_type = F_RDLCK;
    fl.l_whence = SEEK_SET;
#endif
    return fcntl (fd, F_GETLK, &fl) == 0 && fl.l_type != F_UNLCK;
}

/* -F FILE: the PID at the start of a non-empty regular file, followed by
   whitespace or nothing; -L: the file must also be locked. Anything else
   (missing, empty, not a number, not locked) is -1, which procps reports
   as "pidfile not valid" (r97-a1-005, r97-a1-006). */
static int
bp_read_pidfile (const char *file, int need_lock)
{
    char buf[12];
    struct stat st;
    int fd = open (file, O_RDONLY | O_NOCTTY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat (fd, &st) < 0 || !S_ISREG (st.st_mode) || st.st_size < 1
        || (need_lock && !bp_pidfile_locked (fd))) {
        close (fd);
        return -1;
    }
    ssize_t n = read (fd, buf, sizeof buf - 1);
    close (fd);
    if (n < 1) return -1;
    buf[n] = '\0';
    char *e = NULL;
    errno = 0;
    unsigned long v = strtoul (buf, &e, 10);
    if (e == buf || errno || v < 1 || v > INT_MAX
        || (*e && !isspace ((unsigned char) *e)))
        return -1;
    return (int) v;
}

static void
bp_print_tasks (int pid, const char *delim, int *first)
{
    char path[BP_PATH_MAX];
    DIR *td;
    struct dirent *te;
    bp_proc_pid_path (path, sizeof path, pid, "task");
    td = opendir (path);
    if (!td) { printf ("%s%d", *first ? "" : delim, pid); *first = 0; return; }
    while ((te = readdir (td))) {
        if (te->d_name[0] < '0' || te->d_name[0] > '9') continue;
        printf ("%s%s", *first ? "" : delim, te->d_name);
        *first = 0;
    }
    closedir (td);
}

static int
bp_deliver (int pid, int sig)
{
    int ok;
    if (bp_x.queue_set) {
        union sigval v = { .sival_int = bp_x.queue_value };
        ok = sigqueue (pid, sig, v) == 0;
        if (!ok && errno != ESRCH)
            builtin_error ("kill (%d): %s", pid, strerror (errno));
    } else
        ok = bp_signal_pid (pid, sig);
    if (ok && bp_x.echo) {
        char comm[64];
        if (bp_read_comm (pid, comm, sizeof comm) < 0) snprintf (comm, sizeof comm, "%d", pid);
        printf ("%s killed (pid %d)\n", comm, pid);
    }
    return ok;
}

/* pidwait: the processes to wait for. This runs in a child process. */
static struct bp_waiting { int pid, fd; char comm[64]; } *bp_waits;
static int bp_nwaits;

static void
bp_wait_add (int pid)
{
    struct bp_waiting *more = realloc (bp_waits, ((size_t) bp_nwaits + 1) * sizeof *more);
    if (!more)
        return;
    bp_waits = more;
    more += bp_nwaits++;
    more->pid = pid;
    more->fd = (int) syscall (SYS_pidfd_open, pid, 0);
    if (more->fd < 0 && errno != ESRCH)
        builtin_error ("opening pid %d failed: %s", pid, strerror (errno));
    if (bp_read_comm (pid, more->comm, sizeof more->comm) < 0)
        more->comm[0] = '\0';
}

static void
bp_wait_all (void)
{
    if (bp_x.echo)
        for (int i = 0; i < bp_nwaits; i++)
            printf ("waiting for %s (pid %d)\n", bp_waits[i].comm, bp_waits[i].pid);
    fflush (stdout);
    for (int i = 0; i < bp_nwaits; i++) {
        struct pollfd one = { .fd = bp_waits[i].fd, .events = POLLIN };
        if (one.fd < 0)
            continue;
        while (poll (&one, 1, -1) < 0 && errno == EINTR && !interrupt_state && !terminating_signal)
            ;
        close (one.fd);
    }
    free (bp_waits);
    bp_waits = NULL;
    bp_nwaits = 0;
}

static int
bp_walk (WORD_LIST *patterns, int pattern_count, int by_cmdline,
         int filter_uid_set, uid_t want_uid, int mode, int sig,
         int count_only, const regex_t *regex, const struct bp_selection *selection,
         int lflag, int aflag, int vflag, const char *odelim,
         int killall5_dry_run, pid_t killall5_sid,
         const int *omit_pids, int omit_count)
{
    int delivers = BP_DELIVERS_SIGNAL (mode) && !(mode == BP_MODE_KILLALL5 && killall5_dry_run);

    if (delivers && bp_using_proc_fixture ()) {
        builtin_error ("BASHOS_PROC_ROOT is read-only for signal operations");
        return 3;
    }

    DIR *d = opendir (bp_proc_root ());
    if (!d) {
        builtin_error ("opendir %s: %s", bp_proc_root (), strerror (errno));
        return mode == BP_MODE_KILLALL5 ? 1 : 3;
    }

    int matched = 0;
    unsigned char *found = NULL;
    if (mode == BP_MODE_KILLALL) {
        found = calloc ((size_t)pattern_count, 1);
        if (!found) { closedir (d); builtin_error ("out of memory"); return 3; }
    }
    int first_print = 1;
    struct dirent *de;
    /* A fixture's record of this shell stands for pgrep itself, also when the
       shell runs pgrep in a child process (as it does under a limit). */
    pid_t self_pid = bp_using_proc_fixture () ? dollar_dollar_pid : getpid ();
    if (mode == BP_MODE_KILLALL)
        ka_collect_shell_copies (self_pid);

    char comm[64];
    char *cmdline = NULL;
    size_t cmdcap = 0;
    char *argv0 = NULL;
    size_t argv0cap = 0;
    int best_pid = 0;
    unsigned long long best_start = 0;

    while ((de = readdir (d))) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char *end = NULL;
        errno = 0;
        long lpid = strtol (de->d_name, &end, 10);
        if (errno == ERANGE || lpid <= 0 || lpid > INT_MAX ||
            de->d_name[0] == '0' || (end && *end != '\0')) continue;
        int pid = (int)lpid;
        if (pid == (int)self_pid ||
            (mode == BP_MODE_KILLALL && (pid == (int)dollar_dollar_pid
                                         || ka_is_shell_copy (pid))))
            continue;  /* never signal the invoking shell, including in a pipeline */

        if (mode == BP_MODE_KILLALL5) {
            pid_t sid = -1;
            if (bp_omit_contains (omit_pids, omit_count, pid))
                continue;
            if (bp_read_session_id (pid, &sid) < 0)
                continue;
            if (sid == killall5_sid)
                continue;
            if (bp_read_cmdline (pid, &cmdline, &cmdcap, mode != BP_MODE_KILLALL) < 0)
                continue;
            if (cmdline[0] == '\0')
                continue;  /* kernel threads: empty cmdline */
        }

        if (filter_uid_set) {
            unsigned long ruid, euid, rgid;
            if (bp_read_ids (pid, &ruid, &euid, &rgid) < 0) continue;
            if (ruid != want_uid) continue;
        }

        int selected = 1;
        unsigned long long start = 0;
        if (selection) {
            const struct bp_selector *sel = selection->list;
            if (sel[BP_EUID].count || sel[BP_RUID].count || sel[BP_RGID].count) {
                unsigned long ruid, euid, rgid;
                if (bp_read_ids (pid, &ruid, &euid, &rgid) < 0) continue;
                selected = bp_selector_has (&sel[BP_EUID], euid) &&
                           bp_selector_has (&sel[BP_RUID], ruid) &&
                           bp_selector_has (&sel[BP_RGID], rgid);
            }
            if (sel[BP_PARENT].count || sel[BP_PGROUP].count || sel[BP_SESSION].count || selection->age) {
                unsigned long ids[3];
                if (bp_read_selection_stat (pid, ids, &start) < 0) continue;
                selected = selected && bp_selector_has (&sel[BP_PARENT], ids[0]) &&
                           bp_selector_has (&sel[BP_PGROUP], ids[1]) &&
                           bp_selector_has (&sel[BP_SESSION], ids[2]);
            }
        }

        if (selected && bp_x.active && BP_PROCPS (mode))
            selected = bp_extra_match (pid, sig);

        const char *hay = NULL;
        if (mode == BP_MODE_KILLALL5) {
            hay = "";
        } else if (by_cmdline && mode != BP_MODE_KILLALL) {
            if (bp_procps_cmdline (pid, &cmdline, &cmdcap) < 0) continue;
            hay = cmdline;
        } else if (by_cmdline) {
            if (bp_read_cmdline (pid, &cmdline, &cmdcap, 0) < 0) continue;
            if (cmdline[0] == '\0') continue;  /* kernel threads: empty cmdline */
            hay = cmdline;
        } else {
            if (bp_read_comm (pid, comm, sizeof comm) < 0) continue;
            hay = comm;
        }

        {
            int m = 0;
            if (selected && mode == BP_MODE_KILLALL) {
                int i = 0, argv_read = 0;
                for (WORD_LIST *p = patterns; p && p->word && p->word->word; p = p->next, i++) {
                    const char *name = p->word->word;
                    int hit = strcmp (hay, name) == 0;
                    if (!hit && !by_cmdline && strlen (name) > 15 &&
                        strlen (comm) == 15 && strncmp (comm, name, 15) == 0) {
                        if (!argv_read) {
                            argv_read = bp_read_argv0 (pid, &argv0, &argv0cap) == 0 ? 1 : -1;
                        }
                        if (argv_read > 0) {
                            const char *base = strrchr (argv0, '/');
                            hit = strcmp (base ? base + 1 : argv0, name) == 0;
                        }
                    }
                    if (hit) { found[i] = 1; m = 1; }
                }
            } else if (selected) {
                m = bp_match (hay, patterns, pattern_count, mode, regex);
            }
            if (vflag) m = !m;            /* -v: keep the NON-matching processes */
            if (!m) continue;
        }

        if (selection && selection->age) {
            if (!best_pid || (selection->age > 0 ?
                (start > best_start || (start == best_start && pid > best_pid)) :
                (start < best_start || (start == best_start && pid < best_pid)))) {
                best_pid = pid;
                best_start = start;
            }
            continue;
        }

        if (delivers) {
            matched += mode == BP_MODE_KILL ? bp_deliver (pid, sig) : bp_signal_pid (pid, sig);
        } else {
            matched++;
            if (mode == BP_MODE_WAIT)
                bp_wait_add (pid);
            else if (!count_only) {
                if (bp_x.lightweight && !lflag && !aflag)
                    bp_print_tasks (pid, odelim, &first_print);
                else
                    bp_print_pid (pid, lflag, aflag, odelim, &first_print, &cmdline, &cmdcap);
            }
        }
    }
    closedir (d);
    if (best_pid) {
        if (delivers)
            matched = mode == BP_MODE_KILL ? bp_deliver (best_pid, sig) : bp_signal_pid (best_pid, sig);
        else {
            matched = 1;
            if (mode == BP_MODE_WAIT)
                bp_wait_add (best_pid);
            else if (!count_only && bp_x.lightweight && !lflag && !aflag)
                bp_print_tasks (best_pid, odelim, &first_print);
            else if (!count_only)
                bp_print_pid (best_pid, lflag, aflag, odelim, &first_print, &cmdline, &cmdcap);
        }
    }
    free (cmdline);
    free (argv0);
    /* psmisc killall succeeds only when every NAME matched something. */
    int names_missing = 0;
    if (found) {
        int i = 0;
        for (WORD_LIST *p = patterns; p && p->word && p->word->word; p = p->next, i++)
            if (!found[i]) {
                fprintf (stderr, "%s: no process found\n", p->word->word);
                names_missing = 1;
            }
        free (found);
    }
    /* -c/--count: print only the tally (procps-ng prints "0" + exit 1 on
       no match, for both pgrep and pkill). */
    if (count_only)
        printf ("%d\n", matched);
    else if (!delivers && matched > 0 && mode != BP_MODE_WAIT)
        putchar ('\n');
    if (fflush (stdout) == EOF || ferror (stdout)) {
        builtin_error ("write error: %s", strerror (errno));
        return 3;
    }
    if (mode == BP_MODE_WAIT)
        bp_wait_all ();
    if (mode == BP_MODE_KILLALL5)
        return matched > 0 ? EXECUTION_SUCCESS : 2;
    if (names_missing)
        return EXECUTION_FAILURE;
    return matched > 0 ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
}

/* ---- Shared dispatch (called from both bashpgrep and bashpkill) --------- */

extern char *pgrep_doc[];

extern char *pkill_doc[] __attribute__ ((weak));

static const char *
bp_name (int mode)
{
    return mode == BP_MODE_KILL ? "pkill" : mode == BP_MODE_WAIT ? "pidwait" : "pgrep";
}

/* The options, for --help and for a usage error. */
static void
bp_usage (FILE *fp, int mode)
{
    const char *name = bp_name (mode);
    fprintf (fp, "\nUsage:\n %s [options] <pattern>\n\nOptions:\n", name);
    if (mode == BP_MODE_KILL)
        fputs (" -<sig>                    the signal, by name or number (TERM)\n"
               " -H, --require-handler     only processes that handle the signal\n"
               " -q, --queue <value>       send this number along with the signal\n"
               " -e, --echo                name each process signalled\n", fp);
    else if (mode == BP_MODE_WAIT)
        fputs (" -e, --echo                name each process before waiting\n", fp);
    else
        fputs (" -d, --delimiter <string>  put this between the PIDs, not a newline\n"
               " -l, --list-name           print the name after each PID\n"
               " -a, --list-full           print the command line after each PID\n"
               " -v, --inverse             print the processes that do not match\n"
               " -w, --lightweight         print the IDs of all threads\n", fp);
    fputs (" -c, --count               print how many matched\n"
           " -f, --full                look at the command line, not the name\n"
           " -g, --pgroup <PGID,...>   in these process groups\n"
           " -G, --group <GID,...>     with these real group IDs\n"
           " -i, --ignore-case         upper and lower case are the same\n"
           " -n, --newest              only the one started last\n"
           " -o, --oldest              only the one started first\n"
           " -O, --older <seconds>     only those older than this\n"
           " -P, --parent <PPID,...>   children of these processes\n"
           " -s, --session <SID,...>   in these sessions\n"
           "     --signal <sig>        the signal, by name or number\n"
           " -t, --terminal <tty,...>  on these terminals\n"
           " -u, --euid <ID,...>       of these effective users\n"
           " -U, --uid <ID,...>        of these real users\n"
           " -x, --exact               the pattern is the whole name\n"
           " -F, --pidfile <file>      the process whose PID is in the file\n"
           " -L, --logpidfile          with -F, fail if the file is not locked\n"
           " -r, --runstates <state>   in these states [D,S,Z,...]\n"
           " -A, --ignore-ancestors    leave out the parents of this program\n"
           " --cgroup <grp,...>        in these version 2 control groups\n"
           " --ns <PID>                in the same namespaces as this process\n"
           " --nslist <ns,...>         the namespaces that --ns compares:\n"
           "                           ipc, mnt, net, pid, user, uts\n\n"
           " -h, --help     print this help\n"
           " -V, --version  print the version\n", fp);
    fprintf (fp, "\nFor more details see %s(1).\n", mode == BP_MODE_WAIT ? "pgrep" : name);
}

static int
bp_pkill_help (void)
{
    bp_usage (stdout, BP_MODE_KILL);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

static int
bp_pidwait_help (void)
{
    bp_usage (stdout, BP_MODE_WAIT);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

static int
bp_pgrep_help (void)
{
    bp_usage (stdout, BP_MODE_GREP);
    return sh_chkwrite (EXECUTION_SUCCESS);
}

/* After a message: where to look. */
static int
bp_try_help (void)
{
    fprintf (stderr, "Try `%s --help' for more information.\n", bos_shim_prog_name (this_command_name));
    return EX_USAGE;
}

/* Option word W, or its letter C in a cluster, has no argument. */
static int
bp_no_argument (const char *w, int c, int mode)
{
    if (w[1] == '-') builtin_error ("option '%s' requires an argument", w);
    else builtin_error ("option requires an argument -- '%c'", c);
    if (BP_PROCPS (mode)) bp_usage (stderr, mode);
    else builtin_usage ();
    return EX_USAGE;
}

static int
bp_bad_option (const char *w, int c, int mode)
{
    if (!BP_PROCPS (mode)) {
        bos_shim_procps_usage (w, c, "[options] <pattern>", "1", this_command_name);
        return EX_USAGE;
    }
    fflush (stdout);
    if (w && w[1] == '-') bos_shim_unrecognized (w);
    else if (w) builtin_error ("invalid option -- '%c'", c);
    bp_usage (stderr, mode);
    return EX_USAGE;
}

/* -u, -U, -G, -P, -g or -s was given LIST, which has a bad entry. */
static int
bp_bad_selector (int kind, const char *list, int mode)
{
    static const char *const what[BP_SELECTORS] = {
        [BP_EUID] = "invalid user name", [BP_RUID] = "invalid user name",
        [BP_RGID] = "invalid group name", [BP_PARENT] = "not a number",
        [BP_PGROUP] = "invalid process group", [BP_SESSION] = "invalid session id",
    };
    if (!*list) return bp_bad_option (NULL, 0, mode);
    while (*list) {
        size_t len = strcspn (list, ",");
        struct bp_selector one = { 0 };
        char word[300];
        snprintf (word, sizeof word, "%.*s", len < 299 ? (int) len : 299, list);
        int bad = !*word || bp_selector_parse (&one, kind, word) < 0;
        free (one.ids);
        if (bad) { builtin_error ("%s: %s", what[kind], word); break; }
        list += len + (list[len] == ',');
    }
    return EX_USAGE;
}

struct bp_selection;
static int bp_dispatch_words (WORD_LIST *list, int mode, struct bp_selection *selp);
static int bp_dispatch_perm (WORD_LIST *list, int mode, struct bp_selection *selp);

/* procps pkill takes the first argument anywhere in argv that names a
   signal (signal_option()) before option parsing, so `pkill -P -1` sends
   SIGHUP and leaves -P without its argument. The word is unlinked for the
   parse and linked back afterwards, since the shell owns the list. */
/* Does option word W take the next word as its value (pgrep/pkill)? */
static int
bp_opt_takes_value (const char *w, int mode)
{
    static const char *const longs[] = {
        "--delimiter", "--euid", "--uid", "--group", "--parent", "--pgroup",
        "--session", "--pidfile", "--runstates", "--terminal", "--signal",
        "--ns", "--nslist", "--cgroup", "--queue", "--older", NULL
    };
    if (w[1] == '-') {
        for (int i = 0; longs[i]; i++)
            if (!strcmp (w, longs[i])) return 1;
        return 0;
    }
    if (mode == BP_MODE_KILL && bp_parse_signal (w + 1, mode) >= 0) return 0;
    for (const char *c = w + 1; *c; c++)
        if (strchr (mode == BP_MODE_GREP ? "duUGPgsFrtO" : "uUGPgsFrtqO", *c))
            return c[1] == '\0';
    return 0;
}

/* procps parses options with getopt_long, which permutes: `pgrep sleep -x`
   is `pgrep -x sleep`. Reorder a copy of the list (the shell owns the
   words) so the options come first; "--" ends the options. */
static WORD_LIST *
bp_permute (WORD_LIST *list, int mode, WORD_LIST **nodes_out)
{
    int n = 0, k = 0, after_dd = 0;
    WORD_LIST *w, *nodes;
    for (w = list; w; w = w->next) n++;
    *nodes_out = NULL;
    if (n < 2) return list;
    nodes = calloc ((size_t) n, sizeof *nodes);
    WORD_LIST **pos = calloc ((size_t) n, sizeof *pos);
    if (!nodes || !pos) { free (nodes); free (pos); return list; }
    int np = 0;
    for (w = list; w; w = w->next) {
        const char *s = w->word ? w->word->word : NULL;
        if (after_dd || !s || s[0] != '-' || !s[1]) { pos[np++] = w; continue; }
        nodes[k].word = w->word; k++;
        if (!strcmp (s, "--")) { k--; after_dd = 1; continue; }
        if (bp_opt_takes_value (s, mode) && w->next) {
            w = w->next;
            nodes[k].word = w->word; k++;
        }
    }
    if (np && after_dd) {
        /* Keep "--" between the options and the operands. */
        for (w = list; w; w = w->next)
            if (w->word && !strcmp (w->word->word, "--")) { nodes[k].word = w->word; k++; break; }
    }
    for (int i = 0; i < np; i++) { nodes[k].word = pos[i]->word; k++; }
    free (pos);
    for (int i = 0; i < k - 1; i++) nodes[i].next = &nodes[i + 1];
    if (k) nodes[k - 1].next = NULL;
    *nodes_out = nodes;
    return k ? nodes : list;
}

int
bp_dispatch (WORD_LIST *list, int mode)
{
    struct bp_selection selection = {0};
    int rc;
    WORD_LIST *perm_nodes = NULL;
    bp_extra_reset ();
    if (BP_PROCPS (mode))
        list = bp_permute (list, mode, &perm_nodes);
    rc = bp_dispatch_perm (list, mode, &selection);
    bp_selection_free (&selection);
    free (perm_nodes);
    bp_extra_reset ();
    return rc;
}

static int
bp_dispatch_perm (WORD_LIST *list, int mode, struct bp_selection *selp)
{
    struct bp_selection selection = {0};
    int rc;
    (void) selp;
    if (mode != BP_MODE_KILL) {
        rc = bp_dispatch_words (list, mode, &selection);
        bp_selection_free (&selection);
        return rc;
    }
    WORD_LIST *prev = NULL, *w;
    for (w = list; w; prev = w, w = w->next)
        if (w->word && w->word->word[0] == '-' && w->word->word[1]
            && bp_parse_signal (w->word->word + 1, mode) >= 0)
            break;
    if (!w || !prev) {
        rc = bp_dispatch_words (list, mode, &selection);  /* leading -SIG: parsed in place */
        bp_selection_free (&selection);
        return rc;
    }
    prev->next = w->next;
    WORD_LIST sig = { .next = list, .word = w->word };
    rc = bp_dispatch_words (&sig, mode, &selection);
    prev->next = w;
    bp_selection_free (&selection);
    return rc;
}

static int
bp_dispatch_words (WORD_LIST *list, int mode, struct bp_selection *selp)
{
    clearerr (stdout);
    struct bp_selection *selection = selp;
    int has_selection = 0;
    int by_cmdline = 0;
    int filter_uid_set = 0;
    uid_t want_uid = 0;
    int sig = SIGTERM;
    int count_only = 0;
    int exact = 0;
    int lflag = 0, aflag = 0, vflag = 0;   /* pgrep-only: -l/-a list, -v invert */
    const char *odelim = "\n";             /* -d DELIM */
    int killall5_dry_run = 0;
    int killall5_signal_set = 0;
    pid_t killall5_sid = -1;
    int omit_pids[BP_OMIT_MAX];
    int omit_count = 0;
    WORD_LIST *patterns = NULL;
    int pattern_count = 0;
    const char *self;
    switch (mode) {
        case BP_MODE_KILL:    self = "bashpkill";    break;
        case BP_MODE_KILLALL: self = "bashkillall";  break;
        case BP_MODE_KILLALL5:self = "bashkillall5"; break;
        case BP_MODE_WAIT:    self = "bashpidwait";  break;
        default:              self = "bashpgrep";    break;
    }

    /* Standard help/version short-circuit (must precede missing-arg). */
    if (list && list->word && list->word->word) {
        const char *w = list->word->word;
        if (strcmp (w, "--help") == 0 || strcmp (w, "-h") == 0) {
            if (mode == BP_MODE_GREP) return bp_pgrep_help ();
            if (mode == BP_MODE_WAIT) return bp_pidwait_help ();
            return bp_pkill_help ();
        }
        if (strcmp (w, "--version") == 0 || strcmp (w, "-V") == 0) {
            printf ("%s (bash-os) 1.0\n", self + 4);
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
    }

    while (list && list->word && list->word->word[0] == '-' && list->word->word[1]) {
        const char *w = list->word->word;
        if (!strcmp (w, "--")) { list = list->next; break; }
        if (!strcmp (w, "--help") || !strcmp (w, "-h")) {
            if (mode == BP_MODE_GREP) return bp_pgrep_help ();
            if (mode == BP_MODE_WAIT) return bp_pidwait_help ();
            return bp_pkill_help ();
        }
        if (!strcmp (w, "--version") || !strcmp (w, "-V")) {
            printf ("%s (bash-os) 1.0\n", self + 4);
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        /* Signal names such as -USR1, -URG, -PIPE and -PWR overlap
           attached -U/-P selectors. Preserve whole-signal precedence. */
        if (mode == BP_MODE_KILL) {
            int signal_number = bp_parse_signal (w + 1, mode);
            if (signal_number >= 0) {
                sig = signal_number;
                list = list->next;
                continue;
            }
        }
        if (BP_PROCPS (mode)) {
            int kind = -1;
            const char *value = NULL;
            static const char *longopts[BP_SELECTORS] = {
                "--euid", "--uid", "--group", "--parent", "--pgroup", "--session"
            };
            if (w[1] != '-' && bp_selector_kind (w[1]) >= 0) {
                kind = bp_selector_kind (w[1]);
                if (w[2]) value = w + 2;
            } else {
                for (int i = 0; i < BP_SELECTORS; i++) {
                    size_t len = strlen (longopts[i]);
                    if (!strncmp (w, longopts[i], len) && (w[len] == '\0' || w[len] == '=')) {
                        kind = i;
                        if (w[len] == '=') value = w + len + 1;
                        break;
                    }
                }
            }
            if (kind >= 0) {
                if (!value) {
                    list = list->next;
                    if (!list || !list->word) return bp_no_argument (w, w[1], mode);
                    value = list->word->word;
                }
                if (bp_selector_parse (&selection->list[kind], kind, value) < 0) {
                    return bp_bad_selector (kind, value, mode);
                }
                has_selection = 1;
                list = list->next;
                continue;
            }
        }
        if (BP_PROCPS (mode)) {
            /* procps 4.0.4 options (G163). Value options take "--opt=V",
               "-oV" or the next word. */
            static const struct { char s; const char *l; int val; } xo[] = {
                { 'F', "--pidfile", 1 }, { 'L', "--logpidfile", 0 },
                { 'r', "--runstates", 1 }, { 'A', "--ignore-ancestors", 0 },
                { 'w', "--lightweight", 0 }, { 0, "--ns", 1 },
                { 0, "--nslist", 1 }, { 0, "--cgroup", 1 },
                { 'H', "--require-handler", 0 }, { 0, "--signal", 1 },
                { 'e', "--echo", 0 }, { 'q', "--queue", 1 },
                { 'i', "--ignore-case", 0 }, { 't', "--terminal", 1 },
                { 'O', "--older", 1 },
            };
            int hit = -1;
            const char *value = NULL;
            for (int i = 0; i < (int)(sizeof xo / sizeof xo[0]); i++) {
                size_t len = strlen (xo[i].l);
                if (xo[i].s == 'q' && mode != BP_MODE_KILL) continue;
                if (xo[i].s == 'e' && mode == BP_MODE_GREP) continue;
                if (!strncmp (w, xo[i].l, len) && (w[len] == '\0' || (w[len] == '=' && xo[i].val))) {
                    hit = i; if (w[len] == '=') value = w + len + 1; break;
                }
                if (xo[i].s && w[1] == xo[i].s && !(w[1] == 'w' && mode == BP_MODE_WAIT) && (w[2] == '\0' || xo[i].val)) {
                    hit = i; if (w[2]) value = w + 2; break;
                }
            }
            if (hit >= 0) {
                if (xo[hit].val && !value) {
                    list = list->next;
                    if (!list || !list->word) return bp_no_argument (w, w[1], mode);
                    value = list->word->word;
                }
                bp_x.active = 1;
                switch (hit) {
                case 0: bp_x.pidfile = value; bp_x.pidfile_set = 1; has_selection = 1; break;
                case 1: bp_x.need_lock = 1; break;
                case 2: bp_x.runstates = value; has_selection = 1; break;
                case 3: bp_x.ignore_ancestors = 1; break;
                case 4: bp_x.lightweight = 1; break;
                case 5: {
                    long np = strtol (value, NULL, 10);   /* what is no number is 0: no process */
                    if (np < 0) {
                        builtin_error ("Error reading reference namespace information\n");
                        return 3;
                    }
                    if (!bp_x.ns_mask) bp_x.ns_mask = (1 << BP_NS_KINDS) - 1;
                    for (int k = 0; k < BP_NS_KINDS; k++)
                        if (bp_ns_link ((int) np, k, bp_x.ns_links[k], sizeof bp_x.ns_links[k]) < 0)
                            bp_x.ns_links[k][0] = '\0';
                    bp_x.ns_set = 1; has_selection = 1; break; }
                case 6: {
                    int m = bp_parse_nslist (value);
                    if (m <= 0) return EX_USAGE;
                    bp_x.ns_mask = m; break; }
                case 7: bp_x.cgroups = value; has_selection = 1; break;
                case 8: bp_x.require_handler = 1; break;
                case 9: {
                    int sv = bp_parse_signal (value, mode);
                    if (sv < 0) {
                        fprintf (stderr, "Unknown signal \"%s\".", value);
                        return bp_bad_option (NULL, 0, mode);
                    }
                    sig = sv; break; }
                case 10: bp_x.echo = 1; break;
                case 12: bp_x.icase = 1; break;
                case 13: bp_x.terminals = value; has_selection = 1; break;
                case 14: {
                    /* procps takes a word that is no number for 0 here, and
                       `pkill --older WORD` then ends every process. */
                    char *e = NULL;
                    long ov = strtol (value, &e, 10);
                    if (e == value || *e) {
                        builtin_error ("not a number: %s", value);
                        return bp_bad_option (NULL, 0, mode);
                    }
                    bp_x.older = ov; has_selection = 1; break; }
                case 11: {
                    char *e = NULL; long qv = strtol (value, &e, 10);
                    if (e == value || *e) return bp_bad_option (NULL, 0, mode);
                    bp_x.queue_set = 1; bp_x.queue_value = (int) qv; break; }
                }
                list = list->next;
                continue;
            }
        }
        if (BP_PROCPS (mode) && (!strcmp (w, "-n") || !strcmp (w, "--newest") ||
                                     !strcmp (w, "-o") || !strcmp (w, "--oldest"))) {
            int age = (!strcmp (w, "-n") || !strcmp (w, "--newest")) ? 1 : -1;
            if (selection->age && selection->age != age) return bp_bad_option (NULL, 0, mode);
            selection->age = age;
            list = list->next;
            continue;
        }
        if (mode != BP_MODE_KILLALL5 && (!strcmp (w, "-f") || !strcmp (w, "--full"))) { by_cmdline = 1; list = list->next; continue; }
        if (mode == BP_MODE_KILLALL5 && (!strcmp (w, "-n") || !strcmp (w, "--dry-run"))) {
            killall5_dry_run = 1;
            list = list->next;
            continue;
        }
        if (mode == BP_MODE_KILLALL5 && !strcmp (w, "-o")) {
            list = list->next;
            if (!list || !list->word || !list->word->word) {
                builtin_error ("-o: missing PID argument");
                builtin_usage ();
                return EX_USAGE;
            }
            if (bp_parse_omit_list (list->word->word, omit_pids, &omit_count) < 0) {
                builtin_error ("-o: invalid omit pid list: %s", list->word->word);
                builtin_usage ();
                return EX_USAGE;
            }
            list = list->next;
            continue;
        }
        if (mode == BP_MODE_KILLALL5 && !strncmp (w, "-o", 2) && w[2]) {
            if (bp_parse_omit_list (w + 2, omit_pids, &omit_count) < 0) {
                builtin_error ("-o: invalid omit pid list: %s", w + 2);
                builtin_usage ();
                return EX_USAGE;
            }
            list = list->next;
            continue;
        }
        if (mode != BP_MODE_KILLALL5 && (!strcmp (w, "-c") || !strcmp (w, "--count"))) {
            count_only = 1;
            list = list->next;
            continue;
        }
        if (mode != BP_MODE_KILLALL5 && (!strcmp (w, "-x") || !strcmp (w, "--exact"))) {
            exact = 1;
            list = list->next;
            continue;
        }
        /* pgrep-only output/selection flags (kept out of the signal modes so
           they cannot be mistaken for `-SIGNAL` selectors in pkill/killall). */
        if (mode == BP_MODE_GREP) {
            if (!strcmp (w, "-l") || !strcmp (w, "--list-name")) { lflag = 1; list = list->next; continue; }
            if (!strcmp (w, "-a") || !strcmp (w, "--list-full")) { aflag = 1; list = list->next; continue; }
            if (!strcmp (w, "-v") || !strcmp (w, "--inverse"))   { vflag = 1; list = list->next; continue; }
            if (!strcmp (w, "-d") || !strcmp (w, "--delimiter")) {
                list = list->next;
                if (!list || !list->word) return bp_no_argument (w, w[1], mode);
                odelim = list->word->word; list = list->next; continue;
            }
            if (!strncmp (w, "-d", 2) && w[2]) { odelim = w + 2; list = list->next; continue; }  /* attached -d, */
            if (!strncmp (w, "--delimiter=", 12)) { odelim = w + 12; list = list->next; continue; }
        }
        if (mode == BP_MODE_KILLALL &&
            (!strcmp (w, "-s") || (!strncmp (w, "-s", 2) &&
                                    bp_parse_signal (w + 1, mode) < 0) ||
             !strcmp (w, "--signal") || !strncmp (w, "--signal=", 9))) {
            const char *value;
            int parsed;
            if (!strcmp (w, "-s") || !strcmp (w, "--signal")) {
                list = list->next;
                if (!list || !list->word || !list->word->word) {
                    builtin_error ("%s: missing signal argument", w);
                    return EX_USAGE;
                }
                value = list->word->word;
            } else
                value = w[1] == '-' ? w + 9 : w + 2;
            parsed = bp_parse_signal (value, mode);
            if (parsed <= 0) {
                builtin_error ("invalid signal: %s", value);
                return EX_USAGE;
            }
            sig = parsed;
            list = list->next;
            continue;
        }
        if (mode == BP_MODE_KILLALL &&
            (!strcmp (w, "-l") || !strcmp (w, "--list") ||
             !strcmp (w, "-q") || !strcmp (w, "--quiet") ||
             !strcmp (w, "-w") || !strcmp (w, "--wait") ||
             !strcmp (w, "-I") || !strcmp (w, "--ignore-case") ||
             !strcmp (w, "-r") || !strcmp (w, "--regexp") ||
             !strcmp (w, "-g") || !strcmp (w, "--process-group") ||
             !strcmp (w, "-y") || !strcmp (w, "--younger-than") ||
             !strcmp (w, "-o") || !strcmp (w, "--older-than") ||
             !strcmp (w, "-v") || !strcmp (w, "--verbose"))) {
            builtin_error ("unsupported killall option: %s", w);
            return EX_USAGE;
        }
        if (mode == BP_MODE_KILLALL && !strcmp (w, "-e")) {
            /* psmisc killall -e asks for exact matching. That is already
               bashkillall's default, so accept it as a compatibility no-op. */
            list = list->next;
            continue;
        }
        if (mode != BP_MODE_KILLALL5 && !strcmp (w, "-u")) {
            list = list->next;
            if (!list || !list->word || !list->word->word) {
                builtin_error ("-u: missing USER argument");
                builtin_usage ();
                return EX_USAGE;
            }
            if (bp_resolve_user (list->word->word, &want_uid) < 0) {
                builtin_error ("-u: unknown user: %s", list->word->word);
                builtin_usage ();
                return EX_USAGE;
            }
            filter_uid_set = 1;
            list = list->next;
            continue;
        }
        /* Shared short-option clusters. Whole pkill signal names were handled
           above, before selector parsing, so -USR1/-PIPE retain precedence.
           Listing, inversion and delimiter options remain pgrep-only. */
        if (BP_PROCPS (mode) && w[0] == '-' && w[1] && w[1] != '-') {
            const char *c;
            for (c = w + 1; *c; c++) {
                if (mode == BP_MODE_GREP && *c == 'h') return bp_pgrep_help ();
                if (mode == BP_MODE_WAIT && *c == 'h') return bp_pidwait_help ();
                if (mode == BP_MODE_GREP && *c == 'V') {
                    printf ("%s (bash-os) 1.0\n", self + 4);
                    return sh_chkwrite (EXECUTION_SUCCESS);
                }
                if (*c == 'f') { by_cmdline = 1; continue; }
                if (*c == 'i') { bp_x.icase = 1; bp_x.active = 1; continue; }
                if (*c == 'A') { bp_x.ignore_ancestors = 1; bp_x.active = 1; continue; }
                if (*c == 'w' && mode != BP_MODE_WAIT) { bp_x.lightweight = 1; bp_x.active = 1; continue; }
                if (*c == 'H') { bp_x.require_handler = 1; bp_x.active = 1; continue; }
                if (mode != BP_MODE_GREP && *c == 'e') { bp_x.echo = 1; bp_x.active = 1; continue; }
                if (*c == 'c') { count_only = 1; continue; }
                if (*c == 'x') { exact = 1; continue; }
                if (mode == BP_MODE_GREP && *c == 'l') { lflag = 1; continue; }
                if (mode == BP_MODE_GREP && *c == 'a') { aflag = 1; continue; }
                if (mode == BP_MODE_GREP && *c == 'v') { vflag = 1; continue; }
                if (*c == 'n' || *c == 'o') {
                    int age = *c == 'n' ? 1 : -1;
                    if (selection->age && selection->age != age) return bp_bad_option (NULL, 0, mode);
                    selection->age = age;
                    continue;
                }
                if ((mode == BP_MODE_GREP && *c == 'd') || bp_selector_kind (*c) >= 0) {
                    /* Value flag: its argument is the rest of the cluster when
                       attached (-fdX), else the next argv element (-fu USER).
                       Either way it consumes the cluster remainder. */
                    const char *val = c + 1;
                    if (*val == '\0') {
                        list = list->next;
                        if (!list || !list->word || !list->word->word) return bp_no_argument ("-", *c, mode);
                        val = list->word->word;
                    }
                    if (*c == 'd') {
                        odelim = val;
                    } else {
                        int kind = bp_selector_kind (*c);
                        if (bp_selector_parse (&selection->list[kind], kind, val) < 0) {
                            return bp_bad_selector (kind, val, mode);
                        }
                        has_selection = 1;
                    }
                    break;
                }
                return bp_bad_option (w, *c, mode);
            }
            list = list->next;
            continue;
        }
        /* In any signal-delivering mode, an unrecognised -X / -SIG is
           interpreted as a signal selector (pkill and killall both
           accept `-SIGNAL`). */
        if (BP_DELIVERS_SIGNAL (mode)) {
            int s = bp_parse_signal (w + 1, mode);
            if (s > 0 || (s == 0 && mode == BP_MODE_KILL)) {
                sig = s;
                if (mode == BP_MODE_KILLALL5) killall5_signal_set = 1;
                list = list->next;
                continue;
            }
        }
        return bp_bad_option (w, w[1], mode);
    }

    if (bp_x.pidfile_set) {
        int pv = bp_read_pidfile (bp_x.pidfile, bp_x.need_lock);
        if (pv < 0) {
            builtin_error ("pidfile not valid");
            fprintf (stderr, "Try `%s --help' for more information.\n",
                     bos_shim_prog_name (this_command_name));
            return EXECUTION_FAILURE;
        }
        bp_x.pidfile_pid = pv;
    } else if (bp_x.need_lock) {
        builtin_error ("-L without -F makes no sense");
        return bp_try_help ();
    }
    if (bp_x.ignore_ancestors)
        bp_collect_ancestors ();
    if (list && list->word && list->word->word) {
        patterns = list;
        if (mode == BP_MODE_KILLALL) {
            WORD_LIST *p;
            for (p = list; p && p->word && p->word->word; p = p->next)
                pattern_count++;
            list = p;
        } else {
            pattern_count = 1;
            list = list->next;
        }
    }
    /* Extra positional args are an error for pgrep/pkill/killall5. killall accepts
       NAME [NAME ...] and matches any exact name. */
    if (list) {
        if (BP_PROCPS (mode)) {
            builtin_error ("only one pattern can be provided");
            return bp_try_help ();
        }
        builtin_error ("extra positional arg: %s", list->word->word);
        builtin_usage ();
        return EX_USAGE;
    }
    /* killall always requires NAME (psmisc killall errors with
       "killall: no process found" if no NAME is supplied — we surface
       it as EX_USAGE because there is no useful default). pgrep/pkill
       still accept `-u USER` alone with no pattern. */
    if (mode == BP_MODE_KILLALL && pattern_count == 0) {
        builtin_error ("NAME required");
        builtin_usage ();
        return EX_USAGE;
    }
    if (mode == BP_MODE_KILLALL5) {
        if (pattern_count != 0) {
            builtin_error ("killall5 takes no pattern arguments");
            builtin_usage ();
            return EX_USAGE;
        }
        if (!killall5_dry_run && !killall5_signal_set) {
            builtin_error ("signal number required");
            builtin_usage ();
            return EX_USAGE;
        }
        killall5_sid = getsid (0);
        if (killall5_sid < 0) {
            builtin_error ("getsid: %s", strerror (errno));
            return 1;
        }
    }
    if (pattern_count == 0 && !filter_uid_set && !has_selection && !selection->age &&
        mode != BP_MODE_KILLALL5) {
        if (mode == BP_MODE_KILL && sig >= NSIG) {
            builtin_error ("invalid signal: %d", sig);
            return EXECUTION_FAILURE;
        }
        if (mode == BP_MODE_KILLALL) { builtin_usage (); return EX_USAGE; }
        builtin_error ("no matching criteria specified");
        return bp_try_help ();
    }
    if (selection->age && vflag) return bp_bad_option (NULL, 0, mode);

    regex_t regex;
    int compiled = 0;
    if (BP_PROCPS (mode) && pattern_count) {
        const char *pattern = patterns->word->word;
        char *anchored = NULL;
        if (exact) {
            size_t len = strlen (pattern);
            anchored = malloc (len + 5);
            if (!anchored) { builtin_error ("out of memory"); return 3; }
            snprintf (anchored, len + 5, "^(%s)$", pattern);
            pattern = anchored;
        }
        int err = regcomp (&regex, pattern, REG_EXTENDED | REG_NOSUB | (bp_x.icase ? REG_ICASE : 0));
        free (anchored);
        if (err) {
            char message[256];
            regerror (err, &regex, message, sizeof message);
            builtin_error ("regex error: %s", message);
            return 2;
        }
        compiled = 1;
        /* /proc/PID/comm holds 15 characters, so a longer name without
           alternatives finds nothing (r134-a6-029). */
        if (!by_cmdline && !vflag && strlen (patterns->word->word) > 15
            && !strpbrk (patterns->word->word, "|[")) {
            const char *name = bos_shim_prog_name (bp_name (mode));
            fflush (stdout);
            builtin_error ("pattern that searches for process name longer than 15 characters"
                           " will result in zero matches");
            fprintf (stderr, "Try `%s -f' option to match against the complete command line.\n",
                     name);
        }
    }
    /* A standalone pgrep has its own PID, distinct from its caller.  Use a
       child for live pgrep enumeration so excluding self does not also hide
       the calling shell.  Fixture trees retain their established convention:
       their record for the invoking process represents self.  Signal modes
       must continue to exclude the shell that invoked them. */
    int child_walk = (mode == BP_MODE_GREP || mode == BP_MODE_WAIT) && !bp_using_proc_fixture ();
    /* Run as the external pgrep (the /bin shim or pgrep.sh names it in
       BASHOS_SHIM_COMMAND), this shell is the pgrep process: exclude it. */
    {
        static const char none[] = "";
        if (child_walk && bos_shim_prog_name (none) != none)
            child_walk = 0;
    }
    /* Likewise when the shell forked this process for pgrep alone (a
       pipeline element such as "pgrep -f x | wc -l", or "pgrep ... &"):
       the process is pgrep, and the shell shows it as "pgrep -f x"
       (r78-a3-004), which a walker child would match. The shell that
       forked it is the parent and stays visible. Read, not consumed. */
    if (child_walk && &bashos_sole_builtin && &bashos_sole_depth &&
        bashos_sole_builtin && bashos_sole_builtin == this_shell_builtin &&
        executing_builtin == bashos_sole_depth)
        child_walk = 0;
    pid_t child = -1;
    sigset_t chld_block, chld_oldmask;
    if (child_walk) {
        if (fflush (stdout) == EOF) {
            builtin_error ("write error: %s", strerror (errno));
            if (compiled) regfree (&regex);
            return 3;
        }
        /* Hold SIGCHLD until the walker is reaped here.  Bash's handler
           (armed whenever the shell has children, such as a coprocess)
           would otherwise reap it first and leave waitpid with ECHILD.
           The pending signal reaches Bash once the mask is restored. */
        sigemptyset (&chld_block);
        sigaddset (&chld_block, SIGCHLD);
        sigprocmask (SIG_BLOCK, &chld_block, &chld_oldmask);
        child = fork ();
        if (child < 0) {
            sigprocmask (SIG_SETMASK, &chld_oldmask, NULL);
            builtin_error ("fork: %s", strerror (errno));
            if (compiled) regfree (&regex);
            return 3;
        }
        if (child == 0) {
            sigprocmask (SIG_SETMASK, &chld_oldmask, NULL);
            bos_stdout_block (NULL);
        }
        if (child > 0) {
            int status;
            pid_t waited;
            do { waited = waitpid (child, &status, 0); }
            while (waited < 0 && errno == EINTR);
            sigprocmask (SIG_SETMASK, &chld_oldmask, NULL);
            if (compiled) regfree (&regex);
            if (waited < 0) {
                builtin_error ("waitpid: %s", strerror (errno));
                return 3;
            }
            if (WIFEXITED (status)) return WEXITSTATUS (status);
            if (WIFSIGNALED (status)) return 128 + WTERMSIG (status);
            return 3;
        }
    }
    int result = bp_walk (patterns, pattern_count, by_cmdline, filter_uid_set,
                          want_uid, mode, sig, count_only, compiled ? &regex : NULL,
                          BP_PROCPS (mode) ? selection : NULL,
                          lflag, aflag, vflag, odelim,
                          killall5_dry_run, killall5_sid, omit_pids, omit_count);
    if (compiled) regfree (&regex);
    if (child_walk) { fflush (stdout); _exit (result); }
    return result;
}

/* ---- pgrep entry --------------------------------------------------------- */

int
pgrep_builtin (WORD_LIST *list)
{
    return bp_dispatch (list, BP_MODE_GREP);
}

char *pgrep_doc[] = {
    "Find PIDs of running processes by name or cmdline.",
    "",
    "    pgrep [-cflaxv] [-n|-o] [-u|-U USER] [-G GROUP] [-P PID] [-g PGRP] [-s SID] [PATTERN]",
    "    pgrep [-cf] -u USER",
    "    pgrep -h | --help | -V | --version",
    "",
    "    -f         match against the full command line (/proc/PID/cmdline)",
    "               instead of the comm field (kernel-truncated to 15 chars)",
    "    -c, --count  print only the count of matching processes",
    "    -x, --exact  require the regex to match the whole comm/cmdline",
    "    -u, --euid USER,...  filter effective uid (numeric or user name)",
    "    -U, --uid USER,...   filter real uid (numeric or user name)",
    "    -G, --group GROUP,... filter real gid (numeric or group name)",
    "    -P, --parent PID,... filter parent PID",
    "    -g, --pgroup PID,... filter process group (0 means own group)",
    "    -s, --session SID,... filter session (0 means own session)",
    "    -n, --newest / -o, --oldest select one by start time (ties by PID)",
    "    -l         list the process name after each PID",
    "    -a         list the full command line after each PID",
    "    -d DELIM   delimit output PIDs with DELIM (default newline)",
    "    -v         negate: print processes that do NOT match",
    "",
    "PATTERN is a POSIX extended regular expression. Self is never matched.",
    "Returns 0 if any PID matched, 1 if none, 2 on usage error, 3 on fatal.",
    (char *)NULL
};

struct builtin bashpgrep_struct = {
    "bashpgrep",
    pgrep_builtin,
    BUILTIN_ENABLED,
    pgrep_doc,
    "bashpgrep [-cflaxv] [-n|-o] [-u|-U USER] [-G GROUP] [-P PID] [-g PGRP] [-s SID] [PATTERN] [-h|--help|-V|--version]",
    0
};
