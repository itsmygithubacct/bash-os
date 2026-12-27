/* SPDX-License-Identifier: MIT */
/* A clock for time limits and durations, which a change of the date does not move. */
#ifndef BASHOS_CLOCK_H
#define BASHOS_CLOCK_H

#include <time.h>

/* Milliseconds, more than a long holds on a 32-bit machine. */
static inline long long
bos_now_ms (void)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    return now.tv_sec * 1000LL + now.tv_nsec / 1000000;
}

static inline double
bos_now_seconds (void)
{
    struct timespec now;
    clock_gettime (CLOCK_MONOTONIC, &now);
    return (double) now.tv_sec + (double) now.tv_nsec / 1e9;
}
#endif
