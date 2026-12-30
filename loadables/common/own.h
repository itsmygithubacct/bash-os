/* SPDX-License-Identifier: MIT */
/* --help, --version and wrong operands for ls. */
#ifndef BASHOS_OWN_H
#define BASHOS_OWN_H

#include <limits.h>
#include <stdbool.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"

#define OWN_LONGOPTS { "help", BOS_NO_ARG, BOS_OPT_HELP }, { "version", BOS_NO_ARG, BOS_OPT_VERSION }, { NULL, 0, 0 }

/* What --help, --version and a wrong option, which has its message, come to. The
 * version is that of Bash OS. */
#define OWN_VERSION " (bash-os builtin, Bash 5.3)"
static inline int own_other(bos_getopt *g, int option, const char *version, int wrong)
{
    if (option == BOS_OPT_HELP)
        builtin_help();
    if (option == BOS_OPT_VERSION)
        printf("%s%s\n", g->prog, version);
    bos_getopt_free(g);
    return option == BOS_OPT_HELP || option == BOS_OPT_VERSION ? EXECUTION_SUCCESS : wrong;
}

/* The operands are more or fewer than there can be. */
static inline int own_operands(bos_getopt *g, int most, int wrong)
{
    if (g->noperands > most)
        builtin_error("extra operand %s", bos_q(g->operands[most]));
    else
        builtin_error("missing operand");
    bos_try_help(g->prog);
    bos_getopt_free(g);
    return wrong;
}

#endif
