/* SPDX-License-Identifier: MIT */
/* arch: print the machine's hardware name, as `uname -m' does. Written for
   bash-os from the manual page and the observed behaviour of coreutils 9.7. */
#include <config.h>
#include "loadables.h"
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/utsname.h>
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "shim-prog-name.h"

int
arch_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "help", BOS_NO_ARG, 'H' }, { "version", BOS_NO_ARG, 'V' }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, rc = -1;
    bos_getopt_init (&g, "arch", "", longopts, list);
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'H':
                puts ("Usage: arch [OPTION]...\n"
                      "Print the hardware name of this machine, such as x86_64.\n\n"
                      "      --help\n"
                      "      --version");
                rc = EXECUTION_SUCCESS;
                break;
            case 'V': puts ("arch (bash-os)"); rc = EXECUTION_SUCCESS; break;
            default: rc = EXECUTION_FAILURE; break;
        }
    if (rc < 0 && g.noperands) {
        builtin_error ("extra operand %s", bos_q (g.operands[0]));
        bos_shim_try_help ("arch");
        rc = EXECUTION_FAILURE;
    }
    bos_getopt_free (&g);
    if (rc < 0) {
        struct utsname u;
        if (uname (&u) < 0) {
            builtin_error ("cannot get system name: %s", strerror (errno));
            return EXECUTION_FAILURE;
        }
        puts (u.machine);
        rc = EXECUTION_SUCCESS;
    }
    return sh_chkwrite (rc);
}

char *arch_doc[] = {
    "Print the hardware name of this machine.",
    "",
    "The answer is that of `uname -m', such as x86_64 or aarch64.",
    "",
    "Exit status: 0, or 1 for a wrong option or an operand.",
    (char *) NULL
};

struct builtin arch_struct = {
    "arch", arch_builtin, BUILTIN_ENABLED, arch_doc, "arch [OPTION]...", 0
};
