/* SPDX-License-Identifier: MIT */
/* The capabilities that processes have now. */
#ifndef BASHOS_CAP_LIVE_H
#define BASHOS_CAP_LIVE_H

#include <sys/syscall.h>
#include <unistd.h>
#include "cap-text.h"

static int
cap_of_process (long pid, cap_state *c)
{
    struct __user_cap_header_struct head = { _LINUX_CAPABILITY_VERSION_3, (int) pid };
    struct __user_cap_data_struct data[2];
    memset (c, 0, sizeof *c);
    if (syscall (SYS_capget, &head, data) < 0) return -1;
    for (int i = 0; i < 2; i++) {
        c->set[CAP_E] |= (uint64_t) data[i].effective << 32 * i;
        c->set[CAP_I] |= (uint64_t) data[i].inheritable << 32 * i;
        c->set[CAP_P] |= (uint64_t) data[i].permitted << 32 * i;
    }
    return 0;
}

/* What it may pass on: ! is out of the bounding set, ^ is ambient. */
static inline void
cap_show_passed (uint64_t inherit, uint64_t ambient, uint64_t bound, int count)
{
    int some = 0;
    for (int cap = 0; cap < count; cap++) {
        char number[12];
        int i = inherit >> cap & 1, a = ambient >> cap & 1, no = !(bound >> cap & 1);
        if (i || a || no)
            printf ("%s%s%s%s", some++ ? "," : "", no ? "!" : "", a ? "^" : i && no ? "%" : "", cap_name (cap, number));
    }
}

#endif
