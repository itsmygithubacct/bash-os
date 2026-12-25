/* SPDX-License-Identifier: MIT */
/* The capabilities that processes have now. */
#ifndef BASHOS_CAP_LIVE_H
#define BASHOS_CAP_LIVE_H

#include <sys/syscall.h>
#include <unistd.h>
#include "cap-text.h"

/* A set from /proc, as KEY names it; that of this process for PID 0. */
static uint64_t
cap_status (long pid, const char *key)
{
    char path[64], line[256];
    uint64_t value = 0;
    snprintf (path, sizeof path, pid ? "/proc/%ld/status" : "/proc/self/status", pid);
    FILE *in = fopen (path, "r");
    while (in && fgets (line, sizeof line, in))
        if (!strncmp (line, key, strlen (key))) value = strtoull (line + strlen (key), NULL, 16);
    if (in) fclose (in);
    return value;
}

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
static void
cap_show_passed (long pid)
{
    uint64_t inherit = cap_status (pid, "CapInh:"), ambient = cap_status (pid, "CapAmb:"), bound = cap_status (pid, "CapBnd:");
    int some = 0;
    for (int cap = 0; cap < cap_count (); cap++) {
        int i = inherit >> cap & 1, a = ambient >> cap & 1, no = !(bound >> cap & 1);
        if (i || a || no) printf ("%s%s%s%s", some++ ? "," : "", no ? "!" : "", a ? "^" : i && no ? "%" : "", cap_name (cap));
    }
}

#endif
