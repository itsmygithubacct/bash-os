/* SPDX-License-Identifier: MIT */
/* Select fields from a single kernel snapshot. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/utsname.h>

#include "loadables.h"
#include "gnu-longopt.h"

char *uname_doc[] = {
    "Print system information.",
    "",
    "Select one or more fields. Each appears once in the order shown.",
    "  -a, --all                include all known fields",
    "  -s, --kernel-name        kernel name (the default), also --sysname",
    "  -n, --nodename           network node name",
    "  -r, --kernel-release     kernel release, also --release",
    "  -v, --kernel-version     kernel build version",
    "  -m, --machine            machine architecture",
    "  -p, --processor          processor type, or unknown",
    "  -i, --hardware-platform  hardware platform, or unknown",
    "  -o, --operating-system   operating system name",
    "      --help               show the field list",
    "      --version            identify this implementation",
    NULL
};

enum {
    UNAME_NAME = 1, UNAME_NODE = 2, UNAME_RELEASE = 4, UNAME_VERSION = 8,
    UNAME_MACHINE = 16, UNAME_CPU = 32, UNAME_PLATFORM = 64, UNAME_OS = 128,
    UNAME_KERNEL_FIELDS = UNAME_NAME | UNAME_NODE | UNAME_RELEASE
                          | UNAME_VERSION | UNAME_MACHINE
};

static int
uname_report (unsigned int fields)
{
    struct utsname system_info;
    const char *separator = "";

    if ((fields & UNAME_KERNEL_FIELDS) && uname (&system_info) < 0) {
        builtin_error ("cannot get system name: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }

    /* Linux supplies neither a processor type nor a hardware platform
       separately from the machine string. Keep the two selectors distinct. */
    const struct {
        unsigned int bit;
        const char *text;
    } columns[] = {
        { UNAME_NAME,     system_info.sysname },
        { UNAME_NODE,     system_info.nodename },
        { UNAME_RELEASE,  system_info.release },
        { UNAME_VERSION,  system_info.version },
        { UNAME_MACHINE,  system_info.machine },
        { UNAME_CPU,      "unknown" },
        { UNAME_PLATFORM, "unknown" },
        { UNAME_OS,       "GNU/Linux" }
    };
    for (size_t i = 0; i < sizeof columns / sizeof columns[0]; ++i) {
        if (fields & columns[i].bit) {
            if (printf ("%s%s", separator, columns[i].text) < 0)
                return sh_chkwrite (EXECUTION_FAILURE);
            separator = " ";
        }
    }
    putchar ('\n');
    return sh_chkwrite (EXECUTION_SUCCESS);
}

int
uname_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "all",               BOS_NO_ARG, 'a' },
        { "kernel-name",       BOS_NO_ARG, 's' },
        { "sysname",           BOS_NO_ARG, 's' },
        { "nodename",          BOS_NO_ARG, 'n' },
        { "kernel-release",    BOS_NO_ARG, 'r' },
        { "release",           BOS_NO_ARG, 'r' },
        { "kernel-version",    BOS_NO_ARG, 'v' },
        { "machine",           BOS_NO_ARG, 'm' },
        { "processor",         BOS_NO_ARG, 'p' },
        { "hardware-platform", BOS_NO_ARG, 'i' },
        { "operating-system",  BOS_NO_ARG, 'o' },
        { "help",              BOS_NO_ARG, BOS_OPT_HELP },
        { "version",           BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    unsigned int fields = 0;
    int opt, all = 0;

    bos_getopt_init (&args, "uname", "amnrsvpio", options, list);
    while ((opt = bos_getopt_next (&args)) != -1) {
        switch (opt) {
        case 'a': all = 1; break;
        case 's': fields |= UNAME_NAME; break;
        case 'n': fields |= UNAME_NODE; break;
        case 'r': fields |= UNAME_RELEASE; break;
        case 'v': fields |= UNAME_VERSION; break;
        case 'm': fields |= UNAME_MACHINE; break;
        case 'p': fields |= UNAME_CPU; break;
        case 'i': fields |= UNAME_PLATFORM; break;
        case 'o': fields |= UNAME_OS; break;
        case BOS_OPT_HELP:
            bos_getopt_free (&args);
            puts ("Usage: uname [OPTION]...");
            for (int i = 0; uname_doc[i]; ++i)
                puts (uname_doc[i]);
            return sh_chkwrite (EXECUTION_SUCCESS);
        case BOS_OPT_VERSION:
            bos_getopt_free (&args);
            puts ("uname (bash-os) 1.0");
            return sh_chkwrite (EXECUTION_SUCCESS);
        default:
            bos_getopt_free (&args);
            return EXECUTION_FAILURE;
        }
    }
    if (args.noperands) {
        builtin_error ("extra operand %s", bos_q (args.operands[0]));
        bos_try_help ("uname");
        bos_getopt_free (&args);
        return EXECUTION_FAILURE;
    }
    bos_getopt_free (&args);

    /* -a suppresses unavailable fields even in -api or -pia. */
    if (all)
        fields = UNAME_KERNEL_FIELDS | UNAME_OS;
    return uname_report (fields ? fields : UNAME_NAME);
}

struct builtin uname_struct = {
    "uname",
    uname_builtin,
    BUILTIN_ENABLED,
    uname_doc,
    "uname [-amnrsvpio]",
    0
};
