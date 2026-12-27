/* SPDX-License-Identifier: MIT */
/* setarch, linux32, linux64, i386 and x86_64: run a program with another
   personality. Written for bash-os from setarch(8), personality(2) and the
   observed behaviour of util-linux 2.41. */
#include <config.h>
#include <sys/personality.h>
#include <sys/utsname.h>
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "finish-output.h"
#include "namespace-run.h"

#define SA_UNAME26 0x0020000
#define SA_FDPIC 0x0080000

static const struct { unsigned bit; const char *name; } sa_flags[] = {
    { SA_UNAME26, "UNAME26" }, { 0x0040000, "ADDR_NO_RANDOMIZE" }, { SA_FDPIC, "FDPIC_FUNCPTRS" },
    { 0x0100000, "MMAP_PAGE_ZERO" }, { 0x0200000, "ADDR_COMPAT_LAYOUT" }, { 0x0400000, "READ_IMPLIES_EXEC" },
    { 0x0800000, "ADDR_LIMIT_32BIT" }, { 0x1000000, "SHORT_INODE" }, { 0x2000000, "WHOLE_SECONDS" },
    { 0x4000000, "STICKY_TIMEOUTS" }, { 0x8000000, "ADDR_LIMIT_3GB" }
};
/* The option of each flag, in the same order. */
static const char sa_letters[] = "\001RFZLXBIST3";

static const struct { unsigned value; const char *name; } sa_whole[] = {
    { 0, "PER_LINUX" }, { 0x0800000, "PER_LINUX_32BIT" }, { SA_FDPIC, "PER_LINUX_FDPIC" },
    { 0x4100001, "PER_SVR4" }, { 0x5000002, "PER_SVR3" }, { 0x7000003, "PER_SCOSVR3" }, { 0x6000003, "PER_OSR5" },
    { 0x5000004, "PER_WYSEV386" }, { 0x4000005, "PER_ISCR4" }, { 6, "PER_BSD" }, { 0x4000006, "PER_SUNOS" },
    { 0x5000007, "PER_XENIX" }, { 8, "PER_LINUX32" }, { 0x8000008, "PER_LINUX32_3GB" }, { 0x4000009, "PER_IRIX32" },
    { 0x400000a, "PER_IRIXN32" }, { 0x400000b, "PER_IRIX64" }, { 0xc, "PER_RISCOS" }, { 0x400000d, "PER_SOLARIS" },
    { 0x410000e, "PER_UW7" }, { 0xf, "PER_OSF4" }, { 0x10, "PER_HPUX" }
};

/* Names of architectures; "" ends the list of a family. */
struct sa_arch { const char *name; int bits; };
static const struct sa_arch sa_all[] = { { "uname26", 0 }, { "linux32", 32 }, { "linux64", 64 }, { NULL, 0 } };
static const struct sa_arch sa_x86[] = {
    { "i386", 32 }, { "i486", 32 }, { "i586", 32 }, { "i686", 32 }, { "athlon", 32 }, { "x86_64", 64 }, { NULL, 0 }
};
static const struct sa_arch sa_arm[] = {
    { "armv7l", 32 }, { "armv8l", 32 }, { "armh", 32 }, { "arm", 32 }, { "arm64", 64 }, { "aarch64", 64 }, { NULL, 0 }
};
static const struct sa_arch sa_riscv[] = { { "riscv32", 32 }, { "rv32", 32 }, { "riscv64", 64 }, { "rv64", 64 },
                                           { NULL, 0 } };

static WORD_LIST *sa_words;
static const char *sa_prog, *sa_name;

static const struct sa_arch *
sa_family (const char *machine)
{
    if (!strcmp (machine, "x86_64") || (*machine == 'i' && !strcmp (machine + 2, "86")))
        return sa_x86;
    if (!strncmp (machine, "arm", 3) || !strcmp (machine, "aarch64"))
        return sa_arm;
    return !strncmp (machine, "riscv", 5) ? sa_riscv : sa_all + 3;
}

static const struct sa_arch *
sa_find (const char *name)
{
    struct utsname u;
    uname (&u);
    const struct sa_arch *both[] = { sa_all, sa_family (u.machine) };
    for (int i = 0; i < 2; i++)
        for (const struct sa_arch *a = both[i]; a->name; a++)
            if (!strcmp (a->name, name))
                return a;
    return NULL;
}

static const char *
sa_whole_name (unsigned value)
{
    for (size_t i = 0; i < sizeof sa_whole / sizeof *sa_whole; i++)
        if (sa_whole[i].value == value)
            return sa_whole[i].name;
    return NULL;
}

static void
sa_show (const char *text)
{
    unsigned value;
    const char *name;
    int any = 0;
    if (!text || !strcmp (text, "current"))
        value = (unsigned) personality (0xffffffff);
    else {
        char *end;
        errno = 0;
        long n = strtol (text, &end, 16);
        int range = errno || n > INT_MAX || n < INT_MIN;
        if (end == text || *end) {
            builtin_error ("could not parse personality: '%s'", text);
            _exit (EXECUTION_FAILURE);
        }
        if (range) {
            builtin_error ("could not parse personality: '%s': %s", text, strerror (ERANGE));
            _exit (EXECUTION_FAILURE);
        }
        value = (unsigned) n;
    }
    if ((name = sa_whole_name (value))) {
        puts (name);
        return;
    }
    if ((name = sa_whole_name (value & 0xff)))
        fputs (name, stdout);
    else
        printf ("0x%02x", value & 0xff);
    value &= ~0xffu;
    for (size_t i = 0; i < sizeof sa_flags / sizeof *sa_flags; i++)
        if (value & sa_flags[i].bit) {
            printf ("%s%s", any++ ? " " : " (", sa_flags[i].name);
            value &= ~sa_flags[i].bit;
        }
    if (value)
        printf ("%s0x%08x", any++ ? " " : " (", value);
    puts (any ? ")" : "");
}

enum { SAO_4GB = BOS_OPT_FIRST, SAO_LIST, SAO_SHOW };

static void
sa_main (int argc, char **unused)
{
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'V' }, { "verbose", BOS_NO_ARG, 'v' },
        { "addr-no-randomize", BOS_NO_ARG, 'R' }, { "fdpic-funcptrs", BOS_NO_ARG, 'F' },
        { "mmap-page-zero", BOS_NO_ARG, 'Z' }, { "addr-compat-layout", BOS_NO_ARG, 'L' },
        { "read-implies-exec", BOS_NO_ARG, 'X' }, { "32bit", BOS_NO_ARG, 'B' }, { "short-inode", BOS_NO_ARG, 'I' },
        { "whole-seconds", BOS_NO_ARG, 'S' }, { "sticky-timeouts", BOS_NO_ARG, 'T' }, { "3gb", BOS_NO_ARG, '3' },
        { "4gb", BOS_NO_ARG, SAO_4GB }, { "uname-2.6", BOS_NO_ARG, 1 },
        /* Only setarch itself has these two. */
        { "list", BOS_NO_ARG, SAO_LIST }, { "show", BOS_OPT_ARG, SAO_SHOW }, { NULL, 0, 0 }
    };
    struct bos_longopt own[sizeof longs / sizeof *longs];
    const struct sa_arch *arch = NULL;
    const char *wanted = NULL;
    unsigned flags = 0;
    int option, verbose = 0, is_setarch = !strcmp (sa_name, "setarch");
    bos_getopt g;
    (void) argc;
    (void) unused;
    memcpy (own, longs, sizeof longs);
    if (!is_setarch) {
        memset (own + sizeof longs / sizeof *longs - 3, 0, sizeof *own);
        wanted = sa_name;
    } else if (sa_words && *sa_words->word->word != '-') {
        wanted = sa_words->word->word;
        sa_words = sa_words->next;
    } else if (!sa_words) {
        builtin_error ("no architecture argument or personality flags specified");
        _exit (EXECUTION_FAILURE);
    }
    bos_getopt_init (&g, sa_prog, "hVv3BFILRSTXZ", own, sa_words);
    g.posix = 1;
    while ((option = bos_getopt_next (&g)) != -1) {
        const char *at = option > 0 && option < 256 ? strchr (sa_letters, option) : NULL;
        if (at) {
            if (verbose)
                printf ("Switching on %s.\n", sa_flags[at - sa_letters].name);
            flags |= sa_flags[at - sa_letters].bit;
            continue;
        }
        switch (option) {
        case 'v': verbose = 1; break;
        case SAO_4GB: break;
        case SAO_SHOW:
            sa_show (g.optarg);
            return;
        case SAO_LIST: {
            struct utsname u;
            uname (&u);
            for (const struct sa_arch *a = sa_all; a->name; a++)
                puts (a->name);
            for (const struct sa_arch *a = sa_family (u.machine); a->name; a++)
                puts (a->name);
            return;
        }
        case 'h':
            if (!bos_gnu_help (sa_name))
                builtin_help ();
            return;
        case 'V':
            printf ("%s from util-linux 2.41 (bash-os)\n", sa_name);
            return;
        default:
            fflush (stdout);
            _exit (EXECUTION_FAILURE);
        }
    }
    fflush (stdout);
    if (!wanted && !flags) {
        builtin_error ("no architecture argument or personality flags specified");
        _exit (EXECUTION_FAILURE);
    }
    if (wanted && !(arch = sa_find (wanted))) {
        builtin_error ("%s: Unrecognized architecture", wanted);
        _exit (EXECUTION_FAILURE);
    }
    if (arch)
        flags |= !arch->bits ? SA_UNAME26 : arch->bits == 32 ? 8 : 0;
    if (personality (flags) < 0) {
        builtin_error ("failed to set personality to %s: %s", wanted ? wanted : "", strerror (errno));
        _exit (EXECUTION_FAILURE);
    }
    if (verbose)
        printf ("Execute command `%s'.\n", g.noperands ? g.operands[0] : "/bin/sh");
    fflush (stdout);
    if (g.noperands)
        nr_exec (g.operands);
    execl ("/bin/sh", "-sh", (char *) NULL);
    builtin_error ("failed to execute /bin/sh: %s", strerror (errno));
    _exit (errno == ENOENT ? 127 : 126);
}

static int
sa_run (WORD_LIST *list, const char *name)
{
    sa_name = name;
    sa_prog = bos_shim_prog_name (name);
    sa_words = list;
    bos_becomes_program = 1;
    return bos_run_apart_output (list, sa_main);
}

int setarch_builtin (WORD_LIST *list) { return sa_run (list, "setarch"); }
int sa_linux32 (WORD_LIST *list) { return sa_run (list, "linux32"); }
int sa_linux64 (WORD_LIST *list) { return sa_run (list, "linux64"); }
int sa_i386 (WORD_LIST *list) { return sa_run (list, "i386"); }
int sa_x86_64 (WORD_LIST *list) { return sa_run (list, "x86_64"); }

char *setarch_doc[] = {
    "Run a program, or /bin/sh, that sees another architecture.",
    "",
    "Options:",
    "  -B, --32bit               addresses of 32 bits only",
    "  -F, --fdpic-funcptrs      function pointers point to descriptors",
    "  -I, --short-inode         short inode numbers",
    "  -L, --addr-compat-layout  the old layout of memory",
    "  -R, --addr-no-randomize   the same addresses on every run",
    "  -S, --whole-seconds       time limits in whole seconds",
    "  -T, --sticky-timeouts     select and others leave the time limit alone",
    "  -X, --read-implies-exec   memory that can be read can be executed",
    "  -Z, --mmap-page-zero      map the page at address 0",
    "  -3, --3gb                 at most 3 GB of addresses",
    "      --4gb                 no effect",
    "      --uname-2.6           show a kernel version 2.6",
    "  -v, --verbose             say what is switched on",
    "      --list                show the known architectures",
    "      --show[=VALUE]        show the present or the given personality",
    "  -h, --help                show this help",
    "  -V, --version             show the version",
    "",
    "Exit Status:",
    "That of the program, 126 or 127 when it cannot be run, or 1 for an error.",
    (char *) NULL
};

struct builtin setarch_struct = {
    "setarch", setarch_builtin, BUILTIN_ENABLED, setarch_doc,
    "setarch [ARCH] [OPTION]... [PROGRAM [ARGUMENT]...]", 0
};
