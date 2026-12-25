/* SPDX-License-Identifier: MIT */
/* capsh: look at and change the capabilities of a process and what it starts.
   Written for bash-os from capsh(1), capabilities(7), prctl(2) and the observed
   behaviour of libcap 2.75; the descriptions are its own. */
#include <config.h>
#include <errno.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <linux/capability.h>
#include <linux/securebits.h>
#include "loadables.h"
#include "cap-live.h"
#include "run-apart.h"

/* Every bit but that for keeping capabilities, all locked. */
#define CS_PURE 0xef

static const char *const cs_about[] = {
    "change the owner and the group of any file",
    "read, write and run files whatever their permissions say",
    "read files and search folders whatever their permissions say",
    "do what only the owner of a file may, as changing its\npermissions or times",
    "keep the set-user-ID and set-group-ID bits when a file is\nchanged, and set the latter for any group",
    "send signals to processes of other users",
    "change its groups to any",
    "change its users to any",
    "pass on capabilities, take them out of the bounding set and\nchange the secure bits",
    "change the immutable and append-only attributes of files",
    "use network ports below 1024",
    "send broadcasts and listen to multicasts",
    "configure the network: interfaces, routes, firewalls",
    "use raw and packet sockets, as ping does",
    "lock memory, so that it is not swapped out",
    "use System V IPC objects whatever their permissions say",
    "load and unload kernel modules",
    "use I/O ports, kernel memory and raw disk commands",
    "use chroot",
    "trace and read other processes",
    "switch process accounting on and off",
    "do much of what an administrator does: mount, name the host,\nset up swap and disks, and more",
    "restart the machine and load another kernel",
    "raise the priority of processes and choose their scheduling\nand processors",
    "go over limits: quotas, reserved disk space, resource limits",
    "set the clock",
    "configure terminals and hang them up",
    "make device files",
    "take leases on files of others",
    "write to the audit log",
    "configure the audit log",
    "give capabilities to files",
    "override the rules of mandatory access control",
    "configure mandatory access control",
    "read and clear the kernel log and set what reaches the\nconsole",
    "wake the system from sleep with a timer",
    "keep the system from sleeping",
    "read the audit log",
    "watch performance",
    "load BPF programs",
    "save and restore processes",
};

static int cs_strict, cs_keep_environment;
static const char *cs_shell = "/bin/bash";
static pid_t cs_child;

/* Of the modes capsh speaks on standard output, also when it fails. */
static FILE *cs_errors;

static void __attribute__ ((noreturn, format (printf, 1, 2)))
cs_fail (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (cs_errors, format, args);
    va_end (args);
    putc ('\n', cs_errors);
    fflush (cs_errors);
    _exit (1);
}

static void
cs_usage (void)
{
    fputs ("usage: capsh [args ...]\n"
           "Each argument is done when it is read, in their order.\n"
           "Show:\n"
           "  --print, --current    all about this process, or only its capabilities\n"
           "  --mode, --modes       the mode it is in, and those there are\n"
           "  --decode=HEX          the names in a mask\n"
           "  --explain=CAP         what a capability permits\n"
           "  --suggest=TEXT        those whose description has TEXT\n"
           "Check, and end with 1 when it is not so:\n"
           "  --has-p=CAP, --has-i=CAP, --has-a=CAP, --has-b=CAP\n"
           "                        permitted, inheritable, ambient, in the bounding set\n"
           "  --supports=CAP, --has-ambient, --has-no-new-privs\n"
           "  --is-uid=N, --is-gid=N, --inmode=MODE\n"
           "Change:\n"
           "  --caps=TEXT           all capabilities, as cap_from_text(3) has them\n"
           "  --inh=CAP,...         the inheritable ones\n"
           "  --addamb=CAP,..., --delamb=CAP,..., --noamb  the ambient ones\n"
           "  --drop=CAP,...        out of the bounding set\n"
           "  --iab=TEXT            these three, as !out, ^ambient and %inheritable\n"
           "  --mode=MODE, --secbits=N, --keep=0|1, --no-new-privs\n"
           "  --uid=N, --gid=N, --groups=GROUP,..., --cap-uid=N (keeps what is permitted)\n"
           "  --user=NAME           user, groups, HOME and USER; --noenv leaves the last two\n"
           "  --chroot=DIR\n"
           "  --strict              do not take up capabilities that a change needs\n"
           "Start:\n"
           "  --shell=PROGRAM       instead of /bin/bash\n"
           "  -- [ARG]...           the shell, with the rest as its arguments\n"
           "  -+ [ARG]...           the same in a process of its own\n"
           "  == [ARG]..., =+ [ARG]...  capsh anew, in the same two ways\n"
           "  --forkfor=N, --killit=SIGNAL  a child that sleeps, and a signal to it\n"
           "  --help, -h, --license, --quiet\n", stdout);
}

static const char *
cs_after (const char *word, const char *option)
{
    size_t n = strlen (option);
    return strncmp (word, option, n) ? NULL : word + n;
}

static unsigned long
cs_number (const char *text, const char *what)
{
    char *end;
    unsigned long n = strtoul (text, &end, 0);
    if (!isdigit ((unsigned char) *text) || *end) cs_fail ("invalid %s value: want non-negative integer, got \"%s\"", what, text);
    return n;
}

static int
cs_put (const cap_state *c)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct data[2];
    for (int i = 0; i < 2; i++) {
        data[i].effective = (uint32_t) (c->set[CAP_E] >> 32 * i);
        data[i].inheritable = (uint32_t) (c->set[CAP_I] >> 32 * i);
        data[i].permitted = (uint32_t) (c->set[CAP_P] >> 32 * i);
    }
    return syscall (SYS_capset, &head, data);
}

/* Take up CAP, as it is permitted, unless --strict. OLD is for giving it back. */
static int
cs_raise (int cap, cap_state *old)
{
    cap_of_process (0, old);
    if (cs_strict) return 0;
    if (!(old->set[CAP_P] >> cap & 1)) {
        errno = EPERM;
        return -1;
    }
    cap_state now = *old;
    now.set[CAP_E] |= 1ULL << cap;
    return cs_put (&now);
}

/* Do STEP for each name of LIST, or for all that there are. */
static void
cs_each (const char *list, int (*step) (int), const char *one, const char *any)
{
    if (!strcmp (list, "all")) {
        for (int cap = 0; cap < cap_count (); cap++) if (step (cap) < 0) cs_fail ("%s [%s]", any, cap_name (cap));
        return;
    }
    while (*list) {
        size_t n = strcspn (list, ",");
        int cap = cap_find (list, n);
        if (cap < 0 || cap >= cap_count ()) cs_fail ("capability [%.*s] is unknown to libcap", (int) n, list);
        if (step (cap) < 0) cs_fail ("%s [%.*s=%d]", one, (int) n, list, cap);
        list += n;
        if (*list) list++;
    }
}

static int cs_drop_one (int cap) { return prctl (PR_CAPBSET_DROP, cap, 0, 0, 0); }
static int cs_ambient_up (int cap) { return prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0); }
static int cs_ambient_down (int cap) { return prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, cap, 0, 0); }

static void
cs_drop (const char *list)
{
    cap_state old;
    size_t first = strcspn (list, ",");
    if (!*list) return;
    if (strncmp (list, "all", 4) && cap_find (list, first) < 0)
        cs_fail ("capability [%.*s] is unknown to libcap", (int) first, list);
    if (cs_raise (CAP_SETPCAP, &old) < 0) cs_fail ("unable to raise CAP_SETPCAP for BSET changes: %s", strerror (errno));
    cs_each (list, cs_drop_one, "failed to drop", "Unable to drop bounding capability");
    if (!cs_strict) cs_put (&old);
}

static void
cs_inherit (const char *list)
{
    cap_state old, now;
    uint64_t set = 0;
    if (!strcmp (list, "all")) set = (1ULL << cap_count ()) - 1;
    else while (*list) {
        size_t n = strcspn (list, ",");
        int cap = cap_find (list, n);
        if (cap < 0) cs_fail ("Fatal error internalizing capabilities: %s", strerror (EINVAL));
        set |= 1ULL << cap;
        list += n;
        if (*list) list++;
    }
    cs_raise (CAP_SETPCAP, &old);
    cap_of_process (0, &now);
    now.set[CAP_I] = set;
    if (cs_put (&now) < 0) cs_fail ("Unable to set inheritable capabilities: %s", strerror (errno));
    now.set[CAP_E] = old.set[CAP_E];
    cs_put (&now);
}

/* !cap out of the bounding set, ^cap ambient, %cap or cap inheritable. */
static void
cs_passed (const char *text)
{
    uint64_t out = 0, ambient = 0, inherit = 0;
    cap_state old, now;
    for (const char *p = text; *p;) {
        int no = 0, a = 0, i = 0;
        for (; *p && strchr ("!^%", *p); p++) *p == '!' ? (no = 1) : *p == '^' ? (a = 1) : (i = 1);
        size_t n = strcspn (p, ",");
        int cap = cap_find (p, n);
        if (cap < 0 || (p[n] && !p[n + 1])) cs_fail ("iab: '%s' malformed", text);
        if (no) out |= 1ULL << cap;
        if (a) ambient |= 1ULL << cap;
        if (a || i || !no) inherit |= 1ULL << cap;
        p += n;
        if (*p) p++;
    }
    int bad = cs_raise (CAP_SETPCAP, &old) < 0 && (out || inherit & ~old.set[CAP_I]);
    if (!bad) {
        cap_of_process (0, &now);
        now.set[CAP_I] = inherit;
        bad = cs_put (&now) < 0 || (prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0 && ambient);
        for (int cap = 0; !bad && cap < cap_count (); cap++)
            bad = (ambient >> cap & 1 && cs_ambient_up (cap) < 0) || (out >> cap & 1 && cs_drop_one (cap) < 0);
    }
    if (bad) cs_fail ("unable to set IAB tuple: %s", strerror (errno));
    now.set[CAP_E] = old.set[CAP_E];
    cs_put (&now);
}

/* ---- modes ---- */

static const char *const cs_modes[] = { "UNCERTAIN", "NOPRIV", "PURE1E_INIT", "PURE1E", "HYBRID" };

static int
cs_mode_now (void)
{
    cap_state c;
    int bits = prctl (PR_GET_SECUREBITS, 0, 0, 0, 0);
    if (!bits) return 4;
    if (bits != CS_PURE || cap_status (0, "CapAmb:")) return 0;
    cap_of_process (0, &c);
    if (c.set[CAP_I]) return 3;
    return c.set[CAP_P] || c.set[CAP_E] || cap_status (0, "CapBnd:") ? 2 : 1;
}

static void
cs_mode_set (const char *name)
{
    int mode;
    cap_state c;
    cs_errors = stdout;
    for (mode = 1; mode < 5 && strcmp (cs_modes[mode], name); mode++)
        ;
    if (mode == 5) cs_fail ("unsupported mode: %s", name);
    cs_strict = 0;
    int bad = cs_raise (CAP_SETPCAP, &c) < 0;
    if (!bad && mode != 4) bad = prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0;
    if (!bad) bad = prctl (PR_SET_SECUREBITS, mode == 4 ? 0 : CS_PURE, 0, 0, 0) < 0;
    if (!bad && mode == 1) {
        for (int cap = 0; cap < cap_count (); cap++) bad |= cs_drop_one (cap) < 0;
        bad |= prctl (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0;
        c.set[CAP_P] = 0;
    }
    if (!bad) {
        c.set[CAP_E] = 0;
        if (mode < 3) c.set[CAP_I] = 0;
        bad = cs_put (&c) < 0;
    }
    if (bad) cs_fail ("failed to set mode [%s]: %s", name, strerror (errno));
    cs_errors = stderr;
}

/* ---- showing ---- */

static void
cs_current (void)
{
    cap_state c;
    cap_of_process (0, &c);
    char *text = cap_to_words (&c);
    printf ("Current: %s\n", text ? text : "");
    free (text);
}

static void
cs_current_passed (void)
{
    fputs ("Current IAB: ", stdout);
    cap_show_passed (0);
    putchar ('\n');
}

static void
cs_names (uint64_t set, int count)
{
    int some = 0;
    for (int cap = 0; cap < count; cap++) if (set >> cap & 1) printf ("%s%s", some++ ? "," : "", cap_name (cap));
    putchar ('\n');
}

static const char *
cs_user (uid_t id)
{
    struct passwd *p = getpwuid (id);
    return p ? p->pw_name : "???";
}

static const char *
cs_group (gid_t id)
{
    struct group *g = getgrgid (id);
    return g ? g->gr_name : "???";
}

static void
cs_print (void)
{
    static const char *const bits[] = { "secure-noroot", "secure-no-suid-fixup", "secure-keep-caps", "secure-no-ambient-raise" };
    unsigned set = (unsigned) prctl (PR_GET_SECUREBITS, 0, 0, 0, 0), width = 1;
    gid_t groups[65536];
    cs_current ();
    fputs ("Bounding set =", stdout);
    cs_names (cap_status (0, "CapBnd:"), cap_count ());
    fputs ("Ambient set =", stdout);
    cs_names (cap_status (0, "CapAmb:"), cap_count ());
    cs_current_passed ();
    while (set >> width) width++;
    printf ("Securebits: 0%o/0x%x/%u'b", set, set, width);
    while (width--) putchar ('0' + (set >> width & 1));
    printf (" (no-new-privs=%d)\n", prctl (PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    for (int i = 0; i < 4; i++) printf (" %s: %s (%slocked)\n", bits[i], set >> 2 * i & 1 ? "yes" : "no", set >> (2 * i + 1) & 1 ? "" : "un");
    printf ("uid=%u(%s) ", getuid (), cs_user (getuid ()));
    printf ("euid=%u(%s)\n", geteuid (), cs_user (geteuid ()));
    printf ("gid=%u(%s)\ngroups=", getgid (), cs_group (getgid ()));
    int n = getgroups (sizeof groups / sizeof *groups, groups);
    for (int i = 0; i < n; i++) printf ("%s%u(%s)", i ? "," : "", groups[i], cs_group (groups[i]));
    int mode = cs_mode_now ();
    printf ("\nGuessed mode: %s (%d)\n", cs_modes[mode], mode);
}

static void
cs_describe (int cap)
{
    printf ("%s (%d) [/proc/self/status:CapXXX: 0x%016llx]\n", cap < CAP_NAMED ? cap_names[cap] : "<unsupported>", cap, 1ULL << cap);
    if (cap >= (int) (sizeof cs_about / sizeof *cs_about)) return;
    fputs ("\n    Allows a process to ", stdout);
    for (const char *p = cs_about[cap]; *p; p++) {
        putchar (*p);
        if (*p == '\n') fputs ("    ", stdout);
    }
    puts (".");
}

/* ---- checks ---- */

static int
cs_known (const char *name)
{
    int cap = cap_find (name, strlen (name));
    if (cap < 0 || cap >= CAP_NAMED) cs_fail ("cap[%s] not recognized by library", name);
    if (cap >= cap_count ()) cs_fail ("cap[%s=%d] not supported by kernel", name, cap);
    return cap;
}

static void
cs_check (const char *name, const char *key, const char *otherwise)
{
    int cap = cs_known (name);
    if (!(cap_status (0, key) >> cap & 1)) cs_fail ("cap[%s] not %s", name, otherwise);
}

/* ---- identities ---- */

/* Become UID, but keep what is permitted. */
static int
cs_become (uid_t uid)
{
    cap_state old;
    int keep = prctl (PR_GET_KEEPCAPS, 0, 0, 0, 0);
    if (cs_raise (CAP_SETUID, &old) < 0 && uid != getuid ()) return -1;
    if (prctl (PR_SET_KEEPCAPS, 1, 0, 0, 0) < 0 || setuid (uid) < 0) return -1;
    prctl (PR_SET_KEEPCAPS, keep, 0, 0, 0);
    cap_of_process (0, &old);
    old.set[CAP_E] = 0;
    return cs_put (&old);
}

static void
cs_groups (const char *list)
{
    gid_t ids[65536];
    size_t count = 0;
    while (*list && count < sizeof ids / sizeof *ids) {
        char name[256];
        size_t n = strcspn (list, ",");
        snprintf (name, sizeof name, "%.*s", (int) n, list);
        if (isdigit ((unsigned char) *name)) ids[count++] = cs_number (name, "--groups");
        else {
            struct group *g = getgrnam (name);
            if (!g) cs_fail ("Failed to identify gid for group [%s]", name);
            ids[count++] = g->gr_gid;
        }
        list += n;
        if (*list) list++;
    }
    if (setgroups (count, ids) < 0) cs_fail ("Failed to setgroups.");
}

/* A new value for a variable that is there. For the program only: setenv would
   set a variable of the shell. */
static void
cs_variable (const char *name, const char *value)
{
    extern char **environ;
    size_t length = strlen (name);
    for (char **e = environ; *e; e++)
        if (!strncmp (*e, name, length) && (*e)[length] == '=') {
            *e = xmalloc (length + strlen (value) + 2);
            sprintf (*e, "%s=%s", name, value);
        }
}

static void
cs_as (const char *name)
{
    struct passwd *p = getpwnam (name);
    gid_t ids[65536];
    int count = sizeof ids / sizeof *ids;
    cap_state old;
    if (!p) cs_fail ("User [%s] not known", name);
    if (!cs_keep_environment) {
        cs_variable ("HOME", p->pw_dir);
        cs_variable ("USER", name);
    }
    getgrouplist (name, p->pw_gid, ids, &count);
    if (cs_raise (CAP_SETGID, &old) < 0 || setgid (p->pw_gid) < 0 || setgroups (count, ids) < 0)
        cs_fail ("Unable to set group list for user: %s", strerror (errno));
    if (cs_become (p->pw_uid) < 0) cs_fail ("Failed to set uid=%u(user=%s): %s", p->pw_uid, name, strerror (errno));
}

/* ---- programs ---- */

/* Start the shell with the arguments after the one at I, or capsh again, here
   or in a child. */
static void
cs_start (int argc, char **argv, int again, int apart)
{
    char **words = xmalloc ((argc + 7) * sizeof *words);
    const char *program = again ? "/proc/self/exe" : cs_shell;
    int n = 0, status = 0;
    fflush (stdout);
    if (again) {
        words[n++] = "bash";
        words[n++] = "-p";
        words[n++] = "-c";
        words[n++] = "capsh \"$@\"";
        words[n++] = "capsh";
    } else words[n++] = (char *) cs_shell;
    for (int i = 0; i < argc; i++) words[n++] = argv[i];
    words[n] = NULL;
    pid_t pid = apart ? fork () : 0;
    if (pid < 0) cs_fail ("child failed to start: %s", strerror (errno));
    if (!pid) {
        extern char **environ;
        execve (program, words, environ);
        cs_fail ("execve '%s' failed!", again ? "capsh" : cs_shell);
    }
    while (waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (WIFSIGNALED (status)) cs_fail ("child PID=%d terminated by signo=%d", (int) pid, WTERMSIG (status));
    _exit (WEXITSTATUS (status));
}

static void
cs_wrong (void)
{
    cs_usage ();
    fflush (stdout);
    _exit (1);
}

static void
cs_main (int argc, char **argv)
{
    cap_state c;
    const char *v;
    cs_errors = stderr;
    bos_pipe_as_given ();
    for (int i = 1; i < argc; i++) {
        const char *w = argv[i];
        if (!strcmp (w, "--quiet")) continue;
        if (!strcmp (w, "--")) cs_start (argc - i - 1, argv + i + 1, 0, 0);
        else if (!strcmp (w, "-+")) cs_start (argc - i - 1, argv + i + 1, 0, 1);
        else if (!strcmp (w, "==")) cs_start (argc - i - 1, argv + i + 1, 1, 0);
        else if (!strcmp (w, "=+")) cs_start (argc - i - 1, argv + i + 1, 1, 1);
        else if (!strcmp (w, "--print")) cs_print ();
        else if (!strcmp (w, "--current")) {
            cs_current ();
            cs_current_passed ();
        } else if (!strcmp (w, "--mode")) printf ("Mode: %s\n", cs_modes[cs_mode_now ()]);
        else if (!strcmp (w, "--modes")) {
            fputs ("Supported modes:", stdout);
            for (int k = 1; k < 5; k++) printf (" %s", cs_modes[k]);
            putchar ('\n');
        } else if ((v = cs_after (w, "--mode="))) cs_mode_set (v);
        else if ((v = cs_after (w, "--inmode="))) {
            const char *now = cs_modes[cs_mode_now ()];
            cs_errors = stdout;
            if (strcmp (v, now)) cs_fail ("mismatched mode got=%s want=%s", now, v);
            cs_errors = stderr;
        } else if ((v = cs_after (w, "--decode="))) {
            unsigned long long set = strtoull (v, NULL, 16);
            printf ("0x%016llx=", set);
            cs_names (set, 64);
        } else if ((v = cs_after (w, "--explain="))) {
            int cap = cap_find (v, strlen (v));
            if (cap < 0) cs_fail ("unrecognised value '%s'", v);
            cs_describe (cap);
        } else if ((v = cs_after (w, "--suggest="))) {
            for (int cap = 0; cap < CAP_NAMED; cap++)
                if (strcasestr (cap_names[cap], v) || strcasestr (cs_about[cap], v)) {
                    cs_describe (cap);
                    putchar ('\n');
                }
        } else if ((v = cs_after (w, "--supports="))) cs_known (v);
        else if ((v = cs_after (w, "--has-p="))) cs_check (v, "CapPrm:", "permitted");
        else if ((v = cs_after (w, "--has-i="))) cs_check (v, "CapInh:", "inheritable");
        else if ((v = cs_after (w, "--has-a="))) cs_check (v, "CapAmb:", "in ambient vector");
        else if ((v = cs_after (w, "--has-b="))) cs_check (v, "CapBnd:", "in bounding vector");
        else if (!strcmp (w, "--has-ambient")) {
            if (prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 0, 0, 0) < 0) cs_fail ("ambient set not supported");
        } else if (!strcmp (w, "--has-no-new-privs")) {
            if (prctl (PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1) cs_fail ("no-new-privs not set");
        } else if ((v = cs_after (w, "--is-uid="))) {
            unsigned want = cs_number (v, "--is-uid");
            if (want != getuid ()) cs_fail ("uid: got=%d, want=%d", getuid (), want);
        } else if ((v = cs_after (w, "--is-gid="))) {
            unsigned want = cs_number (v, "--is-gid");
            if (want != getgid ()) cs_fail ("gid: got=%d, want=%d", getgid (), want);
        } else if ((v = cs_after (w, "--caps="))) {
            if (!cap_from_words (v, &c)) cs_fail ("unable to interpret [%s]", w);
            if (cs_put (&c) < 0) cs_fail ("Unable to set capabilities [%s]", w);
        } else if ((v = cs_after (w, "--inh="))) cs_inherit (v);
        else if ((v = cs_after (w, "--drop="))) cs_drop (v);
        else if ((v = cs_after (w, "--addamb="))) cs_each (v, cs_ambient_up, "failed to raise ambient", "Unable to raise ambient capability");
        else if ((v = cs_after (w, "--delamb="))) cs_each (v, cs_ambient_down, "failed to lower ambient", "Unable to lower ambient capability");
        else if (!strcmp (w, "--noamb")) {
            if (prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0) cs_fail ("failed to reset ambient set");
        } else if ((v = cs_after (w, "--iab="))) cs_passed (v);
        else if ((v = cs_after (w, "--secbits="))) {
            unsigned bits = cs_number (v, "--secbits");
            if (cs_raise (CAP_SETPCAP, &c) < 0 || prctl (PR_SET_SECUREBITS, bits, 0, 0, 0) < 0) cs_fail ("failed to set securebits to 0%o/0x%x", bits, bits);
            cs_put (&c);
        } else if ((v = cs_after (w, "--keep="))) {
            unsigned keep = cs_number (v, "--keep");
            if (prctl (PR_SET_KEEPCAPS, keep, 0, 0, 0) < 0) cs_fail ("prctl(PR_SET_KEEPCAPS, %u) failed: %s", keep, strerror (errno));
        } else if (!strcmp (w, "--no-new-privs")) {
            if (prctl (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) cs_fail ("unable to set no-new-privs");
        } else if (!strcmp (w, "--strict")) cs_strict = !cs_strict;
        else if (!strcmp (w, "--noenv")) cs_keep_environment = 1;
        else if ((v = cs_after (w, "--uid="))) {
            unsigned id = cs_number (v, "--uid");
            if (setuid (id) < 0) cs_fail ("Failed to set uid=%u: %s", id, strerror (errno));
        } else if ((v = cs_after (w, "--cap-uid="))) {
            unsigned id = cs_number (v, "--cap-uid");
            if (cs_become (id) < 0) cs_fail ("Failed to cap_setuid(%u): %s", id, strerror (errno));
        } else if ((v = cs_after (w, "--gid="))) {
            unsigned id = cs_number (v, "--gid");
            if (setgid (id) < 0) cs_fail ("Failed to set gid=%u: %s", id, strerror (errno));
        } else if ((v = cs_after (w, "--groups="))) cs_groups (v);
        else if ((v = cs_after (w, "--user="))) cs_as (v);
        else if ((v = cs_after (w, "--chroot="))) {
            if (cs_raise (CAP_SYS_CHROOT, &c) < 0) cs_fail ("unable to raise CAP_SYS_CHROOT: %s", strerror (errno));
            if (chroot (v) < 0 || chdir ("/") < 0) cs_fail ("Unable to chroot/chdir to [%s]", v);
            if (!cs_strict) cs_put (&c);
        } else if ((v = cs_after (w, "--shell="))) cs_shell = v;
        else if ((v = cs_after (w, "--forkfor="))) {
            unsigned seconds = cs_number (v, "--forkfor");
            if (!seconds) {
                fputs ("require non-zero --forkfor value\n", stderr);
                cs_wrong ();
            }
            if (cs_child) cs_fail ("already forked");
            fflush (stdout);
            if ((cs_child = fork ()) < 0) cs_fail ("unable to fork()");
            if (!cs_child) {
                sleep (seconds);
                _exit (0);
            }
        } else if ((v = cs_after (w, "--killit="))) {
            int status, number = cs_number (v, "--killit signo");
            if (!cs_child) cs_fail ("no forked process to kill");
            if (kill (cs_child, number) < 0) cs_fail ("Unable to kill child process: %s", strerror (errno));
            if (waitpid (cs_child, &status, 0) < 0 || (number && (!WIFSIGNALED (status) || WTERMSIG (status) != number)))
                cs_fail ("child terminated with odd signal (%d != %d)", number, WIFSIGNALED (status) ? WTERMSIG (status) : 0);
            cs_child = 0;
        } else if (!strcmp (w, "--license")) puts ("capsh: part of bash-os, MIT licence");
        else if (i == 1 && (!strcmp (w, "--help") || !strcmp (w, "-h"))) {
            cs_usage ();
            break;
        } else cs_wrong ();
    }
    if (fflush (stdout) || ferror (stdout)) _exit (1);
}

int
capsh_builtin (WORD_LIST *list)
{
    int status = bos_run_apart (list, cs_main);
    QUIT;
    return status;
}

char *capsh_doc[] = {
    "Look at and change capabilities, and start a shell with them.",
    "",
    "Each argument is done when it is read, in their order, in a process of its",
    "own: the calling shell stays as it is.",
    "",
    "  --print, --current  show the state; --decode=HEX the names in a mask",
    "  --explain=CAP, --suggest=TEXT  what capabilities are for",
    "  --has-p=CAP, --has-i, --has-a, --has-b, --is-uid=N, ...  check, and end",
    "                      with 1 when it is not so",
    "  --caps=TEXT, --inh=CAPS, --addamb=CAPS, --drop=CAPS, --iab=TEXT, --mode=MODE",
    "                      change capabilities",
    "  --user=NAME, --uid=N, --gid=N, --groups=LIST, --chroot=DIR  change the rest",
    "  -- [ARG]...         become /bin/bash, or the program of --shell=PROGRAM",
    "  == [ARG]...         become capsh again",
    "",
    "capsh --help has all of them.",
    "",
    "Exit status: that of the shell it becomes, or 1 when something failed.",
    (char *) NULL
};

struct builtin capsh_struct = { "capsh", capsh_builtin, BUILTIN_ENABLED, capsh_doc, "capsh [OPTION]... [-- [ARG]...]", 0 };
