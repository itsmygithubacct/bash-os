/* SPDX-License-Identifier: MIT AND BSD-3-Clause */
/* capsh: option handling, help, IAB and identity changes adapted from libcap 2.75
   progs/capsh.c, libcap/cap_proc.c, libcap/cap_text.c.

Copyright (c) 2008-11,16,19,2020 Andrew G. Morgan <morgan@kernel.org>
Copyright (c) 1997-8,2007,11,19-21 Andrew G Morgan <morgan@kernel.org>
Copyright (c) 1997-8,2007-8,2019,2021 Andrew G Morgan <morgan@kernel.org>
Copyright (c) 1997 Andrew Main <zefram@dcs.warwick.ac.uk>

Redistribution and use in source and binary forms of libcap, with
or without modification, are permitted provided that the following
conditions are met:

1. Redistributions of source code must retain any existing copyright
   notice, and this entire permission notice in its entirety,
   including the disclaimer of warranties.

2. Redistributions in binary form must reproduce all prior and current
   copyright notices, this list of conditions, and the following
   disclaimer in the documentation and/or other materials provided
   with the distribution.

3. The name of any author may not be used to endorse or promote
   products derived from this software without their specific prior
   written permission.

THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
IN NO EVENT SHALL THE AUTHOR(S) BE LIABLE FOR ANY DIRECT, INDIRECT,
INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS
OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH
DAMAGE.
*/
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

#include "capsh-doc.h"

static int cs_strict, cs_keep_environment, cs_quiet, cs_count;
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
           "  --addamb=xxx   add xxx,... capabilities to ambient set\n"
           "  --cap-uid=<n>  use libcap cap_setuid() to change uid\n"
           "  --caps=xxx     set caps as per cap_from_text()\n"
           "  --chroot=path  chroot(2) to this path\n"
           "  --current      show current caps and IAB vectors\n"
           "  --decode=xxx   decode a hex string to a list of caps\n"
           "  --delamb=xxx   remove xxx,... capabilities from ambient\n"
           "  --drop=xxx     drop xxx,... caps from bounding set\n"
           "  --explain=xxx  explain what capability xxx permits\n"
           "  --forkfor=<n>  fork and make child sleep for <n> sec\n"
           "  --gid=<n>      set gid to <n> (hint: id <username>)\n"
           "  --groups=g,... set the supplemental groups\n"
           "  --has-a=xxx    exit 1 if capability xxx not ambient\n"
           "  --has-b=xxx    exit 1 if capability xxx not dropped\n"
           "  --has-ambient  exit 1 unless ambient vector supported\n"
           "  --has-i=xxx    exit 1 if capability xxx not inheritable\n"
           "  --has-p=xxx    exit 1 if capability xxx not permitted\n"
           "  --has-no-new-privs  exit 1 if privs not limited\n"
           "  --help, -h     this message (or try 'man capsh')\n"
           "  --iab=...      use cap_iab_from_text() to set iab\n"
           "  --inh=xxx      set xxx,.. inheritable set\n"
           "  --inmode=<xxx> exit 1 if current mode is not <xxx>\n"
           "  --is-uid=<n>   exit 1 if uid != <n>\n"
           "  --is-gid=<n>   exit 1 if gid != <n>\n"
           "  --keep=<n>     set keep-capability bit to <n>\n"
           "  --killit=<n>   send signal(n) to child\n"
           "  --license      display license info\n"
           "  --mode         display current libcap mode\n"
           "  --mode=<xxx>   set libcap mode to <xxx>\n"
           "  --modes        list libcap named modes\n"
           "  --no-new-privs set sticky process privilege limiter\n"
           "  --noamb        reset (drop) all ambient capabilities\n"
           "  --noenv        no fixup of env vars (for --user)\n"
           "  --print        display capability relevant state\n"
           "  --quiet        if first argument skip max cap check\n"
           "  --secbits=<n>  write a new value for securebits\n"
           "  --shell=/xx/yy use /xx/yy instead of /bin/bash for --\n"
           "  --strict       toggle --caps, --drop and --inh fixups\n"
           "  --suggest=text search cap descriptions for text\n"
           "  --supports=xxx exit 1 if capability xxx unsupported\n"
           "  --uid=<n>      set uid to <n> (hint: id <username>)\n"
           "  --user=<name>  set uid,gid and groups to that of user\n"
           "  ==             re-exec(capsh) with args as for --\n"
           "  =+             cap_launch capsh with args as for -+\n"
           "  --             remaining arguments are for /bin/bash\n"
           "  -+             cap_launch /bin/bash with remaining args\n"
           "                 (without -- [capsh] will simply exit(0))\n", stdout);
}

static const char *
cs_after (const char *word, const char *option)
{
    size_t n = strlen (option);
    return strncmp (word, option, n) ? NULL : word + n;
}

static unsigned
cs_number (const char *text, const char *what)
{
    char *end;
    errno = 0;
    unsigned long n = strtoul (text, &end, 0);
    /* Narrowing a UID or GID can silently select a different identity. */
    if (errno || n > UINT32_MAX || end == text || *end || text[strspn (text, " \t\n\r\f\v")] == '-')
        cs_fail ("invalid %s value: want non-negative integer, got \"%s\"", what, text);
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

/* Save the old state for restoring the effective set after the operation. */
static int
cs_raise (int cap, cap_state *old)
{
    if (cap_of_process (0, old) < 0) cs_fail ("Capabilities not available: %s", strerror (errno));
    if (old->set[CAP_E] >> cap & 1) return 0;
    if (!(old->set[CAP_P] >> cap & 1)) {
        errno = EPERM;
        return -1;
    }
    cap_state now = *old;
    now.set[CAP_E] |= 1ULL << cap;
    return cs_put (&now);
}

/* Single-name options use libcap's token lookup. Set expressions must
   consume the entire name, including any numeric suffix. */
static int
cs_lookup (const char *name)
{
    if (isdigit ((unsigned char) *name)) {
        unsigned long n = strtoul (name, NULL, 0);
        return n < 64 ? (int) n : -1;
    }
    size_t n = 0;
    while (isalpha ((unsigned char) name[n]) || name[n] == '_') n++;
    return cap_find (name, n);
}

/* Do STEP for each nonempty name of LIST, or for every kernel bit. */
static void
cs_each (const char *list, int (*step) (int), const char *one, const char *any)
{
    if (!strcmp (list, "all")) {
        char number[12];
        for (int cap = 0; cap < cs_count; cap++)
            if (step (cap) < 0) cs_fail ("%s [%s]", any, cap_name (cap, number));
        return;
    }
    while (*(list += strspn (list, ","))) {
        size_t n = strcspn (list, ",");
        int cap = cs_lookup (list);
        if (cap < 0) cs_fail ("capability [%.*s] is unknown to libcap", (int) n, list);
        if (step (cap) < 0) cs_fail ("%s [%.*s=%d]", one, (int) n, list, cap);
        list += n;
    }
}

static int cs_drop_one (int cap) { return prctl (PR_CAPBSET_DROP, cap, 0, 0, 0); }
static int cs_ambient_up (int cap) { return prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0); }
static int cs_ambient_down (int cap) { return prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, cap, 0, 0); }

static void
cs_drop (const char *list)
{
    cap_state old;
    const char *first = list + strspn (list, ",");
    if (!*first) return;
    if (strcmp (list, "all") && cs_lookup (first) < 0)
        cs_fail ("capability [%.*s] is unknown to libcap", (int) strcspn (first, ","), first);
    if (!cs_strict && cs_raise (CAP_SETPCAP, &old) < 0)
        cs_fail ("unable to raise CAP_SETPCAP for BSET changes: %s", strerror (errno));
    cs_each (list, cs_drop_one, "failed to drop", "Unable to drop bounding capability");
    if (!cs_strict && cs_put (&old) < 0)
        cs_fail ("unable to lower CAP_SETPCAP post BSET change: %s", strerror (errno));
}

static void
cs_install (cap_state *now, const char *option)
{
    cap_state old;
    /* Raising SETPCAP is optional when all new inheritable bits are permitted. */
    if (!cs_strict) cs_raise (CAP_SETPCAP, &old);
    if (cs_put (now) == 0) return;
    if (option) cs_fail ("Unable to set capabilities [%s]", option);
    cs_fail ("Unable to set inheritable capabilities: %s", strerror (errno));
}

static void
cs_inherit (const char *list)
{
    cap_state now;
    if (cap_of_process (0, &now) < 0) cs_fail ("Capabilities not available: %s", strerror (errno));
    now.set[CAP_I] = 0;
    if (*list && strcmp (list, "none")) {
        char *text = xmalloc (strlen (list) + 3);
        sprintf (text, "%s+i", list);
        int good = cap_apply_words (text, &now, cs_count);
        free (text);
        if (!good) cs_fail ("Fatal error internalizing capabilities: %s", strerror (EINVAL));
    }
    cs_install (&now, NULL);
}

static int
cs_ambient (int cap)
{
    return prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0);
}

static int
cs_bound (int cap)
{
    return prctl (PR_CAPBSET_READ, cap, 0, 0, 0);
}

static uint64_t
cs_vector (int (*read_bit) (int))
{
    uint64_t result = 0;
    for (int cap = 0; cap < cs_count; cap++)
        if (read_bit (cap) > 0) result |= 1ULL << cap;
    return result;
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
        if (!*p) break;
        size_t n = strcspn (p, ",");
        int cap = cap_find (p, n);
        if (cap < 0) cs_fail ("iab: '%s' malformed", text);
        if (no) out |= 1ULL << cap;
        if (a) ambient |= 1ULL << cap;
        if (a || i || !no) inherit |= 1ULL << cap;
        p += n;
        if (*p) p++;
    }
    if (cap_of_process (0, &old) < 0) cs_fail ("unable to set IAB tuple: %s", strerror (errno));
    if (out) out &= cs_vector (cs_bound);
    now = old;
    now.set[CAP_I] = inherit;
    if (out || (inherit & ~(old.set[CAP_I] | old.set[CAP_P]))) now.set[CAP_E] |= 1ULL << CAP_SETPCAP;
    if (cs_put (&now) < 0 || prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0)
        cs_fail ("unable to set IAB tuple: %s", strerror (errno));
    for (int cap = cs_count; cap-- > 0; )
        if ((ambient >> cap & 1 && cs_ambient_up (cap) < 0) || (out >> cap & 1 && cs_drop_one (cap) < 0))
            cs_fail ("unable to set IAB tuple: %s", strerror (errno));
    now.set[CAP_E] = old.set[CAP_E];
    if (cs_put (&now) < 0) cs_fail ("unable to set IAB tuple: %s", strerror (errno));
}

/* ---- modes ---- */

static const char *const cs_modes[] = { "UNCERTAIN", "NOPRIV", "PURE1E_INIT", "PURE1E", "HYBRID" };

static int
cs_mode_now (void)
{
    cap_state c;
    int bits = prctl (PR_GET_SECUREBITS, 0, 0, 0, 0);
    if (!bits) return 4;
    if (bits != CS_PURE || cs_vector (cs_ambient) || cap_of_process (0, &c) < 0) return 0;
    if (c.set[CAP_I]) return 3;
    return c.set[CAP_P] || c.set[CAP_E] || cs_vector (cs_bound) ? 2 : 1;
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
    int bad = cs_raise (CAP_SETPCAP, &c) < 0;
    if (!bad && mode != 4) bad = prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0;
    if (!bad) bad = prctl (PR_SET_SECUREBITS, mode == 4 ? 0 : CS_PURE, 0, 0, 0) < 0;
    if (!bad && mode == 1) {
        for (int cap = 0; cap < cs_count; cap++) bad |= cs_drop_one (cap) < 0;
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
cs_names (uint64_t set, int count)
{
    char number[12];
    int some = 0;
    for (int cap = 0; cap < count; cap++) if (set >> cap & 1) printf ("%s%s", some++ ? "," : "", cap_name (cap, number));
    putchar ('\n');
}

static void
cs_current (int full)
{
    cap_state c;
    cap_text text;
    if (cap_of_process (0, &c) < 0) cs_fail ("failed to get process capabilities: %s", strerror (errno));
    printf ("Current: %s\n", cap_to_words (&c, &text, cs_count));
    uint64_t bound = cs_vector (cs_bound), ambient = cs_vector (cs_ambient);
    if (full) {
        fputs ("Bounding set =", stdout);
        cs_names (bound, cs_count);
        fputs ("Ambient set =", stdout);
        cs_names (ambient, cs_count);
    }
    fputs ("Current IAB: ", stdout);
    cap_show_passed (c.set[CAP_I], ambient, bound, cs_count);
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
    cs_current (1);
    if (set == (unsigned) -1) cs_fail ("failed to get securebits: %s", strerror (errno));
    while (width < 32 && set >> width) width++;
    printf ("Securebits: 0%o/0x%x/%u'b", set, set, width);
    while (width--) putchar ('0' + (set >> width & 1));
    printf (" (no-new-privs=%d)\n", prctl (PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    for (int i = 0; i < 4; i++) printf (" %s: %s (%slocked)\n", bits[i], set >> 2 * i & 1 ? "yes" : "no", set >> (2 * i + 1) & 1 ? "" : "un");
    printf ("uid=%u(%s) ", getuid (), cs_user (getuid ()));
    printf ("euid=%u(%s)\n", geteuid (), cs_user (geteuid ()));
    printf ("gid=%u(%s)\ngroups=", getgid (), cs_group (getgid ()));
    int n = getgroups (0, NULL);
    gid_t *groups = n > 0 ? xmalloc ((size_t) n * sizeof *groups) : NULL;
    if (n > 0) n = getgroups (n, groups);
    for (int i = 0; i < n; i++) printf ("%s%u(%s)", i ? "," : "", groups[i], cs_group (groups[i]));
    free (groups);
    int mode = cs_mode_now ();
    printf ("\nGuessed mode: %s (%d)\n", cs_modes[mode], mode);
}

static void
cs_describe (int cap)
{
    printf ("%s (%d) [/proc/self/status:CapXXX: 0x%016llx]\n", cap < CAP_NAMED ? cap_names[cap] : "<unsupported>", cap, 1ULL << cap);
    if (cap >= CAP_NAMED) return;
    putchar ('\n');
    for (const char *p = cs_about[cap]; *p; p++) {
        if (p == cs_about[cap] || p[-1] == '\n') fputs ("    ", stdout);
        putchar (*p);
    }
}

/* ---- checks ---- */

static int
cs_known (const char *name)
{
    int cap = cs_lookup (name);
    if (cap < 0) cs_fail ("cap[%s] not recognized by library", name);
    return cap;
}

static void
cs_check (const char *name, int set, const char *otherwise)
{
    cap_state c;
    int cap = cs_known (name);
    if (cap_of_process (0, &c) < 0) cs_fail ("failed to get process capabilities: %s", strerror (errno));
    if (!(c.set[set] >> cap & 1)) cs_fail ("cap[%s] not %s", name, otherwise);
}

/* ---- identities ---- */

/* Become UID, but keep what is permitted. */
static int
cs_become (uid_t uid)
{
    cap_state old;
    prctl (PR_SET_KEEPCAPS, 1, 0, 0, 0);
    if (cs_raise (CAP_SETUID, &old) < 0 || setuid (uid) < 0) return -1;
    prctl (PR_SET_KEEPCAPS, 0, 0, 0, 0);
    if (cap_of_process (0, &old) < 0) return -1;
    old.set[CAP_E] = 0;
    return cs_put (&old);
}

static void
cs_groups (const char *list)
{
    size_t limit = 1, count = 0;
    for (const char *p = list; *p && limit < 65536; p++) if (*p == ',') limit++;
    gid_t *ids = xmalloc (limit * sizeof *ids);
    char *names = savestring (list), *rest = names, *name;
    while ((name = strsep (&rest, ","))) {
        if (!*name) continue;
        if (count >= limit) cs_fail ("Too many groups specified (%zu)", count);
        if (isdigit ((unsigned char) *name)) ids[count++] = cs_number (name, "--groups");
        else {
            struct group *g = getgrnam (name);
            if (!g) cs_fail ("Failed to identify gid for group [%s]", name);
            ids[count++] = g->gr_gid;
        }
    }
    free (names);
    if (setgroups (count, ids) < 0) cs_fail ("Failed to setgroups.");
    free (ids);
}

static void
cs_as (const char *name)
{
    struct passwd *p = getpwnam (name);
    if (!p) cs_fail ("User [%s] not known", name);
    int count = 16;
    gid_t *ids = xmalloc (count * sizeof *ids);
    cap_state old;
    if (getgrouplist (name, p->pw_gid, ids, &count) < 1) {
        if (count < 1 || count > 65536) cs_fail ("Unable to get group list for user: %s", strerror (EINVAL));
        ids = xrealloc (ids, count * sizeof *ids);
        if (getgrouplist (name, p->pw_gid, ids, &count) < 1)
            cs_fail ("Unable to get group list for user: %s", strerror (errno));
    }
    if (cs_raise (CAP_SETGID, &old) < 0 || setgid (p->pw_gid) < 0 || setgroups (count, ids) < 0)
        cs_fail ("Unable to set group list for user: %s", strerror (errno));
    free (ids);
    if (cs_become (p->pw_uid) < 0) cs_fail ("Failed to set uid=%u(user=%s): %s", p->pw_uid, name, strerror (errno));
    if (!cs_keep_environment) {
        if (setenv ("HOME", p->pw_dir, 1)) cs_fail ("unable to set HOME: %s", strerror (errno));
        if (setenv ("USER", name, 1)) cs_fail ("unable to set USER: %s", strerror (errno));
    }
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
        if (cs_quiet) words[n++] = "--quiet";
    } else words[n++] = (char *) cs_shell;
    for (int i = 0; i < argc; i++) words[n++] = argv[i];
    words[n] = NULL;
    pid_t pid = apart ? fork () : 0;
    if (pid < 0) cs_fail ("child failed to start: %s", strerror (errno));
    if (!pid) {
        extern char **environ;
        execve (program, words, environ);
        if (apart) cs_fail ("child failed to start: %s", strerror (errno));
        cs_fail ("execve '%s' failed!", again ? "capsh" : cs_shell);
    }
    while (waitpid (pid, &status, 0) < 0)
        if (errno != EINTR) cs_fail ("failed to wait for PID=%d: %s", (int) pid, strerror (errno));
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
    cs_count = cap_count ();
    for (int i = 1; i < argc; i++) {
        const char *w = argv[i];
        if (!strcmp (w, "--quiet")) { cs_quiet = 1; continue; }
        if (i == 1 && cs_count > CAP_NAMED)
            printf ("WARNING: libcap needs an update (cap=%d should have a name).\n", cs_count - 1);
        if (!strcmp (w, "--")) cs_start (argc - i - 1, argv + i + 1, 0, 0);
        else if (!strcmp (w, "-+")) cs_start (argc - i - 1, argv + i + 1, 0, 1);
        else if (!strcmp (w, "==")) cs_start (argc - i - 1, argv + i + 1, 1, 0);
        else if (!strcmp (w, "=+")) cs_start (argc - i - 1, argv + i + 1, 1, 1);
        else if (!strcmp (w, "--print")) cs_print ();
        else if (!strcmp (w, "--current")) cs_current (0);
        else if (!strcmp (w, "--mode")) printf ("Mode: %s\n", cs_modes[cs_mode_now ()]);
        else if (!strcmp (w, "--modes")) {
            fputs ("Supported modes:", stdout);
            for (int k = 1; k < 5; k++) printf (" %s", cs_modes[k]);
            putchar ('\n');
        } else if ((v = cs_after (w, "--mode="))) cs_mode_set (v);
        else if (cs_after (w, "--mode")) {
            printf ("unrecognized command [%s]\n", w);
            cs_wrong ();
        } else if ((v = cs_after (w, "--inmode="))) {
            const char *now = cs_modes[cs_mode_now ()];
            cs_errors = stdout;
            if (strcmp (v, now)) cs_fail ("mismatched mode got=%s want=%s", now, v);
            cs_errors = stderr;
        } else if ((v = cs_after (w, "--decode="))) {
            unsigned long long set = strtoull (v, NULL, 16);
            printf ("0x%016llx=", set);
            cs_names (set, 64);
        } else if ((v = cs_after (w, "--explain="))) {
            int cap = cs_lookup (v);
            if (cap < 0) cs_fail ("unrecognised value '%s'", v);
            cs_describe (cap);
        } else if ((v = cs_after (w, "--suggest="))) {
            int hits = 0;
            for (int cap = 0; cap < CAP_NAMED; cap++)
                if (strcasestr (cap_names[cap], v) || (!strchr (v, '\n') && strcasestr (cs_about[cap], v))) {
                    if (hits++) putchar ('\n');
                    cs_describe (cap);
                }
        } else if ((v = cs_after (w, "--supports="))) {
            int cap = cs_known (v);
            if (cap >= cs_count) cs_fail ("cap[%s=%d] not supported by kernel", v, cap);
        } else if ((v = cs_after (w, "--has-p="))) cs_check (v, CAP_P, "permitted");
        else if ((v = cs_after (w, "--has-i="))) cs_check (v, CAP_I, "inheritable");
        else if ((v = cs_after (w, "--has-a="))) {
            if (cs_ambient (cs_known (v)) != 1) cs_fail ("cap[%s] not in ambient vector", v);
        } else if ((v = cs_after (w, "--has-b="))) {
            if (cs_bound (cs_known (v)) != 1) cs_fail ("cap[%s] not in bounding vector", v);
        } else if ((v = cs_after (w, "--dropped="))) {
            if (cs_bound (cs_known (v)) > 0) cs_fail ("cap[%s] raised in bounding vector", v);
        } else if (!strcmp (w, "--has-ambient")) {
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
            if (!cap_from_words (v, &c, cs_count)) cs_fail ("unable to interpret [%s]", w);
            cs_install (&c, w);
        } else if ((v = cs_after (w, "--inh="))) cs_inherit (v);
        else if ((v = cs_after (w, "--drop="))) cs_drop (v);
        else if ((v = cs_after (w, "--addamb="))) cs_each (v, cs_ambient_up, "failed to raise ambient", "Unable to raise ambient capability");
        else if ((v = cs_after (w, "--delamb="))) cs_each (v, cs_ambient_down, "failed to clear ambient", "Unable to clear ambient capability");
        else if (!strcmp (w, "--noamb")) {
            if (prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) < 0) cs_fail ("failed to reset ambient set");
        } else if ((v = cs_after (w, "--iab="))) cs_passed (v);
        else if ((v = cs_after (w, "--secbits="))) {
            unsigned bits = cs_number (v, "--secbits");
            if (prctl (PR_SET_SECUREBITS, bits, 0, 0, 0) < 0) cs_fail ("failed to set securebits to 0%o/0x%x", bits, bits);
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
            int result = chroot (v);
            if (cs_put (&c) < 0) cs_fail ("unable to lower CAP_SYS_CHROOT: %s", strerror (errno));
            if (result < 0 || chdir ("/") < 0) {
                fprintf (stderr, "Unable to chroot/chdir to [%s]", v);
                fflush (stderr);
                fflush (stdout);
                _exit (1);
            }
        } else if ((v = cs_after (w, "--shell="))) cs_shell = v;
        else if ((v = cs_after (w, "--forkfor="))) {
            if (cs_child) cs_fail ("already forked");
            unsigned seconds = cs_number (v, "--forkfor");
            if (!seconds) {
                fputs ("require non-zero --forkfor value\n", stderr);
                cs_wrong ();
            }
            fflush (stdout);
            pid_t parent = getpid ();
            if ((cs_child = fork ()) < 0) cs_fail ("unable to fork()");
            if (!cs_child) {
                if (prctl (PR_SET_PDEATHSIG, SIGKILL) < 0 || getppid () != parent) _exit (1);
                sleep (seconds);
                _exit (0);
            }
        } else if ((v = cs_after (w, "--killit="))) {
            int status = 0, number = cs_number (v, "--killit signo");
            if (!cs_child) cs_fail ("no forked process to kill");
            if (kill (cs_child, number) < 0) cs_fail ("Unable to kill child process: %s", strerror (errno));
            if (waitpid (cs_child, &status, 0) < 0 || (number && (!WIFSIGNALED (status) || WTERMSIG (status) != number)))
                cs_fail ("child terminated with odd signal (%d != %d)", number, WIFSIGNALED (status) ? WTERMSIG (status) : 0);
            cs_child = 0;
        } else if (!strcmp (w, "--license")) {
            puts ("capsh: part of bash-os, MIT licence, with parts from libcap under BSD-3-Clause");
            break;
        } else if (i == 1 && (!strcmp (w, "--help") || !strcmp (w, "-h"))) {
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
    "  --dropped=CAP       check that CAP is out of the bounding set",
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
