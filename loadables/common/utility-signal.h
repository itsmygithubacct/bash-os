/* SPDX-License-Identifier: MIT */
/* A signal that would have ended this tool, were it a program. The shell only
   notes it (patches/utility-signal.patch): the tool then ends as after an
   error, without a word, and the shell gives the status. */
#ifndef BASHOS_UTILITY_SIGNAL_H
#define BASHOS_UTILITY_SIGNAL_H

#include <signal.h>

/* A module may be loaded into a shell without it. */
extern volatile sig_atomic_t bashos_utility_signal __attribute__ ((weak));

static inline int
bos_program_is_dead (void)
{
    return &bashos_utility_signal && bashos_utility_signal;
}
#endif
