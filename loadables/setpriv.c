/* SPDX-License-Identifier: MIT */
/* setpriv: run a program with other privileges. Written for bash-os from
   setpriv(1), capabilities(7), prctl(2), landlock(7), seccomp(2) and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "namespace-run.h"

static const char *const sp_caps[] = {
    "chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap",
    "linux_immutable", "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner",
    "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace", "sys_pacct", "sys_admin", "sys_boot", "sys_nice",
    "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control", "setfcap",
    "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf",
    "checkpoint_restore"
};
enum { SP_NAMED = sizeof sp_caps / sizeof *sp_caps };
static const struct { const char *name; int bit; } sp_bits[] = {
    { "noroot", 0 }, { "noroot_locked", 1 }, { "no_setuid_fixup", 2 }, { "no_setuid_fixup_locked", 3 },
    { "keep_caps_locked", 5 }
};
/* The rights of landlock for files, in the order of their bits. */
static const char *const sp_rights[] = {
    "execute", "write-file", "read-file", "read-dir", "remove-dir", "remove-file", "make-char", "make-dir",
    "make-reg", "make-sock", "make-fifo", "make-block", "make-sym", "refer", "truncate"
};

struct sp_change { uint64_t add, drop; int given; };
struct sp_rule { uint64_t rights; int fd; };

static WORD_LIST *sp_words;
static const char *sp_prog;
static int sp_death;                    /* the shell's own death signal */

/* End with a message: 1 for wrong use, 127 when a change failed. */
static void __attribute__ ((noreturn, format (printf, 2, 3)))
sp_end (int status, const char *format, ...)
{
    char text[1024];
    va_list args;
    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fflush (stdout);
    builtin_error ("%s", text);
    _exit (status);
}

static void __attribute__ ((noreturn))
sp_fail (const char *what)
{
    sp_end (127, "%s: %s", what, strerror (errno));
}

static int
sp_last (void)
{
    int cap = 0;
    while (cap < 63 && prctl (PR_CAPBSET_READ, cap + 1, 0, 0, 0) >= 0)
        cap++;
    return cap;
}

/* ---- the present state ---- */

static void
sp_show_caps (const char *title, uint64_t set)
{
    int any = 0, last = sp_last ();
    printf ("%s: ", title);
    for (int i = 0; i <= last; i++)
        if (set >> i & 1) {
            if (any++)
                putchar (',');
            if (i < SP_NAMED)
                fputs (sp_caps[i], stdout);
            else
                printf ("cap_%d", i);
        }
    puts (any ? "" : "[none]");
}

static void
sp_label (const char *title, const char *file)
{
    char text[512];
    int fd = open (file, O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read (fd, text, sizeof text - 1);
    if (fd >= 0)
        close (fd);
    if (n <= 0)
        return;
    text[n] = '\0';
    text[strcspn (text, "\n")] = '\0';
    printf ("%s: %s\n", title, text);
}

static void
sp_dump (int level)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = { { 0, 0, 0 }, { 0, 0, 0 } };
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;
    uint64_t ambient = 0, bounding = 0;
    int n = getgroups (0, NULL), bits, any = 0, last = sp_last ();
    getresuid (&ruid, &euid, &suid);
    getresgid (&rgid, &egid, &sgid);
    printf ("uid: %u\neuid: %u\n", ruid, euid);
    if (ruid != suid)
        printf ("suid: %u\n", suid);
    printf ("gid: %u\negid: %u\n", rgid, egid);
    if (rgid != sgid)
        printf ("sgid: %u\n", sgid);
    gid_t *groups = xmalloc ((size_t) (n > 0 ? n : 1) * sizeof *groups);
    n = getgroups (n, groups);
    printf ("Supplementary groups: ");
    for (int i = 0; i < n; i++)
        printf ("%s%u", i ? "," : "", groups[i]);
    puts (n > 0 ? "" : "[none]");
    free (groups);
    printf ("no_new_privs: %d\n", prctl (PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0));
    syscall (SYS_capget, &head, d);
#define WHOLE(what) ((uint64_t) d[1].what << 32 | d[0].what)
    if (level > 1) {
        sp_show_caps ("Effective capabilities", WHOLE (effective));
        sp_show_caps ("Permitted capabilities", WHOLE (permitted));
    }
    for (int i = 0; i <= last; i++) {
        ambient |= (uint64_t) (prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, i, 0, 0) == 1) << i;
        bounding |= (uint64_t) (prctl (PR_CAPBSET_READ, i, 0, 0, 0) == 1) << i;
    }
    sp_show_caps ("Inheritable capabilities", WHOLE (inheritable));
#undef WHOLE
    sp_show_caps ("Ambient capabilities", ambient);
    sp_show_caps ("Capability bounding set", bounding);
    printf ("Securebits: ");
    bits = prctl (PR_GET_SECUREBITS, 0, 0, 0, 0);
    for (size_t i = 0; bits > 0 && i < sizeof sp_bits / sizeof *sp_bits; i++)
        if (bits >> sp_bits[i].bit & 1) {
            printf ("%s%s", any++ ? "," : "", sp_bits[i].name);
            bits &= ~(1 << sp_bits[i].bit);
        }
    if (bits > 0)
        printf ("%s0x%x", any++ ? "," : "", (unsigned) bits);
    puts (any ? "" : "[none]");
    char *name = sp_death > 0 ? signal_name (sp_death) : NULL;
    if (!sp_death)
        puts ("Parent death signal: [none]");
    else if (name && !strncmp (name, "SIG", 3))
        printf ("Parent death signal: %s\n", name + 3);
    else
        printf ("Parent death signal: %d\n", sp_death);
    if (!access ("/sys/module/apparmor", F_OK))
        sp_label ("AppArmor profile", "/proc/self/attr/current");
}

/* ---- values of the options ---- */

/* The next word of a comma separated list, with its sign: 1, -1 or 0. */
static char *
sp_signed (char **rest, int *sign)
{
    char *word = strsep (rest, ",");
    *sign = word && *word == '+' ? 1 : word && *word == '-' ? -1 : 0;
    return word && *sign ? word + 1 : word;
}

static void
sp_parse_caps (struct sp_change *c, const char *text, const char *option)
{
    char *copy = savestring (text), *rest = copy;
    int sign, last = sp_last ();
    if (c->given)
        sp_end (1, "duplicate --%s option", option);
    c->given = 1;
    for (char *word; (word = sp_signed (&rest, &sign));) {
        uint64_t set = 0;
        if (!sign)
            sp_end (1, "bad capability string");
        if (!strcmp (word, "all"))
            set = last == 63 ? ~(uint64_t) 0 : ((uint64_t) 1 << (last + 1)) - 1;
        else {
            int cap = -1, n = 0;
            for (int i = 0; i < SP_NAMED && i <= last; i++)
                if (!strcasecmp (word, sp_caps[i]))
                    cap = i;
            if (cap < 0 && sscanf (word, "cap_%d%n", &cap, &n) == 1 && (word[n] || cap < 0 || cap > last))
                cap = -1;
            if (cap < 0)
                sp_end (1, "unknown capability \"%s\"", word);
            set = (uint64_t) 1 << cap;
        }
        if (sign > 0) {
            c->add |= set;
            c->drop &= ~set;
        } else {
            c->drop |= set;
            c->add &= ~set;
        }
    }
    free (copy);
}

static void
sp_parse_bits (struct sp_change *c, const char *text)
{
    char *copy = savestring (text), *rest = copy;
    int sign;
    if (c->given)
        sp_end (1, "duplicate --securebits option");
    c->given = 1;
    for (char *word; (word = sp_signed (&rest, &sign));) {
        uint64_t set = 0;
        if (!sign)
            sp_end (1, "bad securebits string");
        if (!strcmp (word, "all")) {
            if (sign > 0)
                sp_end (1, "+all securebits is not allowed");
            set = ~(uint64_t) 0;
        }
        for (size_t i = 0; i < sizeof sp_bits / sizeof *sp_bits; i++)
            if (!strcmp (word, sp_bits[i].name))
                set = (uint64_t) 1 << sp_bits[i].bit;
        if (!set)
            sp_end (1, !strcmp (word, "keep_caps") ? "adjusting keep_caps does not make sense"
                       : "unrecognized securebit");
        if (sign > 0)
            c->add |= set;
        else
            c->drop |= set;
    }
    free (copy);
}

static long
sp_number (const char *text, const char *what)
{
    char *end;
    errno = 0;
    long n = strtol (text, &end, 10);
    if (errno && end != text && !*end)
        sp_end (1, "failed to parse %s: '%s': %s", what, text, strerror (errno));
    if (end == text || *end)
        sp_end (1, "failed to parse %s: '%s'", what, text);
    return n;
}

static long
sp_id (const char *text, int group, const char *what)
{
    struct passwd *p = group ? NULL : getpwnam (text);
    struct group *g = group ? getgrnam (text) : NULL;
    if (p || g)
        return p ? (long) p->pw_uid : (long) g->gr_gid;
    return sp_number (text, what);
}

static uint64_t
sp_landlock_rights (const char *text)
{
    enum { COUNT = sizeof sp_rights / sizeof *sp_rights };
    char *copy = savestring (text), *rest = copy;
    uint64_t set = 0;
    if (!*text)
        set = (1u << COUNT) - 1;
    for (char *word; *text && (word = strsep (&rest, ","));) {
        if (!*word)
            sp_end (1, "could not parse landlock fs access: %s", text);
        /* The beginning of a name stands for the first one that fits. */
        int i = 0;
        while (i < COUNT && strncmp (word, sp_rights[i], strlen (word)))
            i++;
        if (i == COUNT)
            sp_end (1, "could not parse landlock fs access: %s", text);
        set |= (uint64_t) 1 << i;
    }
    free (copy);
    return set;
}

/* TYPE:RIGHTS:PATH */
static struct sp_rule
sp_parse_rule (const char *text)
{
    static const char kind[] = "path-beneath:";
    struct sp_rule r;
    const char *path = strncmp (text, kind, sizeof kind - 1) ? NULL : strchr (text + sizeof kind - 1, ':');
    if (!path)
        sp_end (1, "invalid landlock rule: %s", text);
    char *rights = substring (text, (int) sizeof kind - 1, (int) (path - text));
    r.rights = sp_landlock_rights (rights);
    free (rights);
    r.fd = open (path + 1, O_PATH | O_CLOEXEC);
    if (r.fd < 0)
        sp_end (1, "could not open file for landlock: %s: %s", path + 1, strerror (errno));
    return r;
}

/* ---- changes ---- */

static void
sp_landlock (uint64_t handled, const struct sp_rule *rule, int rules)
{
    struct { uint64_t fs; } set = { handled };
    int abi = (int) syscall (444, NULL, 0, 1);
    /* Rights that this kernel does not know are left out. */
    if (abi > 0)
        set.fs &= abi >= 3 ? 0x7fff : abi == 2 ? 0x3fff : 0x1fff;
    int fd = (int) syscall (444 /* landlock_create_ruleset */, &set, sizeof set, 0);
    if (fd < 0)
        sp_fail ("landlock_create_ruleset failed");
    for (int i = 0; i < rules; i++) {
        struct __attribute__ ((packed)) { uint64_t rights; int32_t fd; } one = { rule[i].rights & set.fs, rule[i].fd };
        if (one.rights && syscall (445 /* landlock_add_rule */, fd, 1, &one, 0))
            sp_fail ("adding landlock rule failed");
    }
    if (prctl (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        sp_fail ("disallow granting new privileges for landlock failed");
    if (syscall (446 /* landlock_restrict_self */, fd, 0))
        sp_fail ("landlock_restrict_self failed");
    close (fd);
}

static void
sp_seccomp (const char *file)
{
    struct stat st;
    int fd = open (file, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || fstat (fd, &st))
        sp_end (127, "cannot open %s: %s", file, strerror (errno));
    if (st.st_size % (off_t) sizeof (struct sock_filter))
        sp_end (127, "invalid filter");
    /* A wrong count is left to the kernel to refuse. */
    if (st.st_size > (off_t) (0xffff * sizeof (struct sock_filter)))
        st.st_size = 0;
    struct sock_filter *code = xmalloc ((size_t) st.st_size + 1);
    for (size_t n = 0; n < (size_t) st.st_size;) {
        ssize_t got = read (fd, (char *) code + n, (size_t) st.st_size - n);
        if (got <= 0)
            sp_end (127, "cannot read %s", file);
        n += (size_t) got;
    }
    close (fd);
    struct sock_fprog program = { (unsigned short) ((size_t) st.st_size / sizeof *code), code };
    if (prctl (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        sp_fail ("Could not run prctl(PR_SET_NO_NEW_PRIVS)");
    if (syscall (SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &program))
        sp_fail ("Could not load seccomp filter");
}

static void
sp_new_environment (void)
{
    extern char **environ;
    struct passwd *p = getpwuid (getuid ());
    char *list[8];
    int n = 0;
    if (!p)
        return;
    const char *shell = p->pw_shell && *p->pw_shell ? p->pw_shell : "/bin/sh";
    const char *term = getenv ("TERM");
    const struct { const char *name, *value; } v[] = {
        { "TERM", term }, { "SHELL", shell }, { "HOME", p->pw_dir }, { "USER", p->pw_name },
        { "LOGNAME", p->pw_name },
        { "PATH", p->pw_uid ? "/usr/local/bin:/usr/bin" : "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin" }
    };
    for (size_t i = 0; i < sizeof v / sizeof *v; i++)
        if (v[i].value) {
            list[n] = xmalloc (strlen (v[i].name) + strlen (v[i].value) + 2);
            sprintf (list[n++], "%s=%s", v[i].name, v[i].value);
        }
    list[n] = NULL;
    environ = xmalloc (sizeof list);
    memcpy (environ, list, sizeof list);
}

enum { SL_NNP = BOS_OPT_FIRST, SL_LIST, SL_AMBIENT, SL_INH, SL_BOUND, SL_RUID, SL_EUID, SL_RGID, SL_EGID, SL_REUID,
       SL_REGID, SL_CLEAR, SL_KEEP, SL_INIT, SL_GROUPS, SL_BITS, SL_DEATH, SL_PTRACER, SL_SELINUX, SL_APPARMOR,
       SL_ACCESS, SL_RULE, SL_SECCOMP, SL_ENV };

static const struct bos_longopt sp_long[] = {
    { "dump", BOS_NO_ARG, 'd' }, { "nnp", BOS_NO_ARG, SL_NNP }, { "no-new-privs", BOS_NO_ARG, SL_NNP },
    { "inh-caps", BOS_REQ_ARG, SL_INH }, { "ambient-caps", BOS_REQ_ARG, SL_AMBIENT },
    { "list-caps", BOS_NO_ARG, SL_LIST }, { "ruid", BOS_REQ_ARG, SL_RUID }, { "euid", BOS_REQ_ARG, SL_EUID },
    { "rgid", BOS_REQ_ARG, SL_RGID }, { "egid", BOS_REQ_ARG, SL_EGID }, { "reuid", BOS_REQ_ARG, SL_REUID },
    { "regid", BOS_REQ_ARG, SL_REGID }, { "clear-groups", BOS_NO_ARG, SL_CLEAR },
    { "keep-groups", BOS_NO_ARG, SL_KEEP }, { "init-groups", BOS_NO_ARG, SL_INIT },
    { "groups", BOS_REQ_ARG, SL_GROUPS }, { "bounding-set", BOS_REQ_ARG, SL_BOUND },
    { "securebits", BOS_REQ_ARG, SL_BITS }, { "pdeathsig", BOS_REQ_ARG, SL_DEATH },
    { "ptracer", BOS_REQ_ARG, SL_PTRACER }, { "selinux-label", BOS_REQ_ARG, SL_SELINUX },
    { "apparmor-profile", BOS_REQ_ARG, SL_APPARMOR }, { "landlock-access", BOS_REQ_ARG, SL_ACCESS },
    { "landlock-rule", BOS_REQ_ARG, SL_RULE }, { "seccomp-filter", BOS_REQ_ARG, SL_SECCOMP },
    { "help", BOS_NO_ARG, 'h' }, { "reset-env", BOS_NO_ARG, SL_ENV }, { "version", BOS_NO_ARG, 'V' },
    { NULL, 0, 0 }
};

static void
sp_main (int argc, char **unused)
{
    (void) argc;
    (void) unused;
    struct sp_change ambient = { 0, 0, 0 }, inherit = ambient, bound = ambient, bits = ambient;
    long id[4] = { -1, -1, -1, -1 };    /* ruid, euid, rgid, egid */
    int have = 0;                       /* a bit for each that was given */
    static const char *const names[] = { "ruid", "euid", "rgid", "egid" };
    int dump = 0, list = 0, others = 0, nnp = 0, clear_groups = 0, death = -1, clear_env = 0, option, groups = 0;
    int rules = 0, have_ptracer = 0;
    unsigned long ptracer = 0;
    uint64_t access_rights = 0;
    gid_t *group = NULL;
    struct sp_rule *rule = NULL;
    const char *apparmor = NULL, *seccomp = NULL, *selinux = NULL;
    bos_getopt g;

    bos_getopt_init (&g, sp_prog, "dhV", sp_long, sp_words);
    g.posix = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        int who = option == SL_RUID ? 1 : option == SL_EUID ? 2 : option == SL_REUID ? 3
                  : option == SL_RGID ? 4 : option == SL_EGID ? 8 : option == SL_REGID ? 12 : 0;
        if (who) {
            static const char *const both[] = { "reuid", "regid" };
            int is_group = who > 3;
            for (int i = 0; i < 4; i++)
                if (who & have & 1 << i)
                    sp_end (1, "duplicate %s", names[i]);
            long n = sp_id (g.optarg, is_group, who == 3 || who == 12 ? both[is_group]
                            : names[who == 1 ? 0 : who == 2 ? 1 : who == 4 ? 2 : 3]);
            for (int i = 0; i < 4; i++)
                if (who >> i & 1)
                    id[i] = n;
            have |= who;
        }
        others += option != 'd' && option != SL_LIST;
        switch (option) {
        case BOS_OPT_ERROR: _exit (1);
        case 'd': dump++; break;
        case SL_LIST: list = 1; break;
        case SL_NNP:
            if (nnp++)
                sp_end (1, "duplicate --no-new-privs option");
            break;
        case SL_CLEAR: case SL_KEEP: case SL_INIT: case SL_GROUPS:
            if (clear_groups && clear_groups != option)
                sp_end (1, "mutually exclusive arguments: --clear-groups --keep-groups --init-groups --groups");
            if (clear_groups)
                sp_end (1, option == SL_CLEAR ? "duplicate --clear-groups option"
                           : option == SL_KEEP ? "duplicate --keep-groups option"
                           : option == SL_INIT ? "duplicate --init-groups option" : "duplicate --groups option");
            clear_groups = option;
            if (option == SL_GROUPS) {
                char *copy = savestring (g.optarg), *rest = copy;
                for (char *word; (word = strsep (&rest, ","));) {
                    struct group *found = getgrnam (word);
                    char *end = word;
                    errno = 0;
                    long n = found ? (long) found->gr_gid : strtol (word, &end, 10);
                    if (!found && end != word && !*end && errno)
                        sp_end (1, "Invalid supplementary group id: '%s': %s", word, strerror (errno));
                    if (!found && (end == word || *end))
                        sp_end (1, "Invalid supplementary group id: '%s'", word);
                    group = xrealloc (group, (size_t) (groups + 1) * sizeof *group);
                    group[groups++] = (gid_t) n;
                }
                free (copy);
            }
            break;
        case SL_AMBIENT: sp_parse_caps (&ambient, g.optarg, "ambient-caps"); break;
        case SL_INH: sp_parse_caps (&inherit, g.optarg, "inh-caps"); break;
        case SL_BOUND: sp_parse_caps (&bound, g.optarg, "bounding-set"); break;
        case SL_BITS: sp_parse_bits (&bits, g.optarg); break;
        case SL_DEATH:
            if (death >= 0)
                sp_end (1, "duplicate --keep-pdeathsig option");
            death = !strcmp (g.optarg, "keep") ? sp_death : !strcmp (g.optarg, "clear") ? 0
                    : *g.optarg >= '0' && *g.optarg <= '9' ? -1
                    : decode_signal ((char *) g.optarg, DSIG_SIGPREFIX | DSIG_NOCASE);
            if (death < 0 || (!death && strcmp (g.optarg, "clear") && strcmp (g.optarg, "keep")))
                sp_end (1, "unknown signal: %s", g.optarg);
            break;
        case SL_PTRACER:
            if (have_ptracer++)
                sp_end (1, "duplicate --ptracer option");
            ptracer = !strcmp (g.optarg, "any") ? -1UL : !strcmp (g.optarg, "none") ? 0
                      : (unsigned long) sp_number (g.optarg, "ptracer pid");
            if (*g.optarg != 'a' && ptracer > INT_MAX)
                sp_end (1, "failed to parse ptracer pid: '%s': %s", g.optarg, strerror (ERANGE));
            break;
        case SL_SELINUX:
            if (selinux)
                sp_end (1, "duplicate --selinux-label option");
            selinux = g.optarg;
            break;
        case SL_APPARMOR:
            if (apparmor)
                sp_end (1, "duplicate --apparmor-profile option");
            apparmor = g.optarg;
            break;
        case SL_ACCESS:
            if (!strcmp (g.optarg, "fs"))
                access_rights |= sp_landlock_rights ("");
            else if (!strncmp (g.optarg, "fs:", 3))
                access_rights |= sp_landlock_rights (g.optarg + 3);
            break;
        case SL_RULE:
            rule = xrealloc (rule, (size_t) (rules + 1) * sizeof *rule);
            rule[rules++] = sp_parse_rule (g.optarg);
            break;
        case SL_SECCOMP: seccomp = g.optarg; break;
        case SL_ENV: clear_env = 1; break;
        case 'V':
            puts ("setpriv from util-linux 2.41 (bash-os)");
            _exit (bos_finish_output (0));
        case 'h':
            if (!bos_gnu_help ("setpriv"))
                builtin_help ();
            _exit (bos_finish_output (0));
        }
    }
    if (dump) {
        if (others || list || g.noperands)
            sp_end (1, "--dump is incompatible with all other options");
        sp_dump (dump);
        _exit (bos_finish_output (0));
    }
    if (list) {
        if (others || g.noperands)
            sp_end (1, "--list-caps must be specified alone");
        for (int i = 0, last = sp_last (); i <= last; i++)
            if (i < SP_NAMED)
                puts (sp_caps[i]);
            else
                printf ("cap_%d\n", i);
        _exit (bos_finish_output (0));
    }
    if (!g.noperands)
        sp_end (1, "No program specified");
    if (have & 12 && !clear_groups)
        sp_end (1, "--[re]gid requires --keep-groups, --clear-groups, --init-groups, or --groups");
    if (clear_groups == SL_INIT && !(have & 1))
        sp_end (1, "--init-groups requires --ruid or --reuid");
    struct passwd *owner = clear_groups == SL_INIT ? getpwuid ((uid_t) id[0]) : NULL;
    if (clear_groups == SL_INIT && !owner)
        sp_end (1, "uid %ld not found, --init-groups requires an user that can be found on the system", id[0]);

    if (nnp && prctl (PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
        sp_fail ("disallow granting new privileges failed");
    if (selinux)
        sp_end (127, "SELinux is not running");
    if (apparmor) {
        int fd = open ("/sys/kernel/security/apparmor", O_RDONLY | O_CLOEXEC);
        if (fd < 0 && access ("/sys/module/apparmor", F_OK))
            sp_end (127, "AppArmor is not running");
        if (fd >= 0)
            close (fd);
        fd = open ("/proc/self/attr/exec", O_RDWR | O_CLOEXEC);
        if (fd < 0)
            sp_fail ("cannot open /proc/self/attr/exec");
        if (dprintf (fd, "exec %s", apparmor) < 0)
            sp_fail ("write failed: /proc/self/attr/exec");
        close (fd);
    }
    if (seccomp)
        sp_seccomp (seccomp);
    if (have & 3 && prctl (PR_SET_KEEPCAPS, 1, 0, 0, 0))
        sp_fail ("keep process capabilities failed");
    if (have & 12 && setresgid ((gid_t) id[2], (gid_t) id[3], (gid_t) id[3]))
        sp_fail ("setresgid failed");
    if (clear_groups == SL_INIT && initgroups (owner->pw_name, owner->pw_gid))
        sp_fail ("initialize supplementary groups failed");
    if ((clear_groups == SL_CLEAR || clear_groups == SL_GROUPS) && setgroups ((size_t) groups, group))
        sp_fail ("setgroups failed");
    if (have & 3) {
        if (setresuid ((uid_t) id[0], (uid_t) id[1], (uid_t) id[1]))
            sp_fail ("setresuid failed");
    }

    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = { { 0, 0, 0 }, { 0, 0, 0 } };
    if (syscall (SYS_capget, &head, d))
        sp_fail ("activate capabilities");
    if (have & 3 && (d[0].permitted | d[1].permitted)) {
        /* What was kept over the change of the user is not in effect yet. */
        d[0].effective = d[0].permitted;
        d[1].effective = d[1].permitted;
        if (syscall (SYS_capset, &head, d))
            sp_fail ("reactivate capabilities");
    }
    if (bits.given) {
        int now = prctl (PR_GET_SECUREBITS, 0, 0, 0, 0);
        if (now < 0)
            sp_fail ("getting process secure bits failed");
        now = (int) (((uint64_t) now & ~bits.drop) | bits.add);
        if (prctl (PR_SET_SECUREBITS, now, 0, 0, 0) < 0)
            sp_fail ("set process securebits failed");
    }
    for (int i = 0, last = sp_last (); bound.given && i <= last; i++) {
        int now = prctl (PR_CAPBSET_READ, i, 0, 0, 0);
        if ((now == 1 && bound.drop >> i & 1 && prctl (PR_CAPBSET_DROP, i, 0, 0, 0) < 0)
            || (!now && bound.add >> i & 1 && (errno = EPERM)))
            sp_fail ("apply bounding set");
    }
    if (inherit.given) {
        d[0].inheritable = (d[0].inheritable & ~(uint32_t) inherit.drop) | (uint32_t) inherit.add;
        d[1].inheritable = (d[1].inheritable & ~(uint32_t) (inherit.drop >> 32)) | (uint32_t) (inherit.add >> 32);
        if (syscall (SYS_capset, &head, d))
            sp_fail ("apply capabilities");
    }
    /* Only what is permitted and inheritable can be ambient; the rest is
       left out without a word. */
    for (int i = 0, last = sp_last (); ambient.given && i <= last; i++) {
        if (ambient.drop >> i & 1)
            prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, i, 0, 0);
        else if (ambient.add >> i & 1)
            prctl (PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, i, 0, 0);
    }
    if (have_ptracer && prctl (PR_SET_PTRACER, ptracer, 0, 0, 0) < 0)
        sp_fail ("set ptracer");
    if (access_rights)
        sp_landlock (access_rights, rule, rules);
    if (clear_env)
        sp_new_environment ();
    nr_exec_signal (g.operands, death < 0 ? sp_death : death);
}

int
setpriv_builtin (WORD_LIST *list)
{
    sp_prog = bos_shim_prog_name ("setpriv");
    sp_words = list;
    sp_death = 0;
    prctl (PR_GET_PDEATHSIG, &sp_death, 0, 0, 0);
    return bos_run_apart_output (list, sp_main);
}

char *setpriv_doc[] = {
    "Run a program with other privileges, or show the present ones.",
    "",
    "Options:",
    "  -d, --dump               show the present state; twice shows more",
    "      --list-caps          show the names of all capabilities",
    "      --nnp, --no-new-privs  setuid programs get no more rights",
    "      --ruid ID, --euid ID, --reuid ID  the real user, the effective one, both",
    "      --rgid ID, --egid ID, --regid ID  the same for the group",
    "      --clear-groups       no other groups",
    "      --keep-groups        keep the other groups",
    "      --init-groups        the other groups that the user has",
    "      --groups LIST        these other groups",
    "      --inh-caps CAPS, --ambient-caps CAPS, --bounding-set CAPS",
    "                           change a set of capabilities; CAPS is a list of",
    "                           +NAME and -NAME, also +all and -all",
    "      --securebits BITS    a list of +NAME and -NAME",
    "      --pdeathsig keep|clear|SIGNAL  the signal when the parent ends",
    "      --ptracer PID|any|none  who may trace the program",
    "      --apparmor-profile NAME  change to this AppArmor profile",
    "      --selinux-label LABEL  not supported",
    "      --landlock-access fs[:RIGHTS]  take away access to files",
    "      --landlock-rule path-beneath:RIGHTS:PATH  but allow this",
    "      --seccomp-filter FILE  load a compiled filter",
    "      --reset-env          only TERM, SHELL, HOME, USER, LOGNAME and PATH",
    "  -h, --help               show this help",
    "  -V, --version            show the version",
    "",
    "Exit Status:",
    "That of the program, 126 or 127 when it cannot be run, 127 when a change",
    "failed, and 1 for wrong use.",
    (char *) NULL
};

struct builtin setpriv_struct = {
    "setpriv", setpriv_builtin, BUILTIN_ENABLED, setpriv_doc,
    "setpriv [OPTION]... PROGRAM [ARGUMENT]...", 0
};
