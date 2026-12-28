/* SPDX-License-Identifier: MIT */
/* Sum the requested intervals before suspending the calling shell. */
#ifndef _GNU_SOURCE
# define _GNU_SOURCE 1
#endif
#include <config.h>

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <time.h>

#include "loadables.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

char *sleep_doc[] = {
    "Suspend execution for specified period.",
    "",
    "Add all GNU-style time intervals and wait at least that long unless",
    "interrupted. A number alone counts seconds. Append s for seconds,",
    "m for minutes, h for hours or d for days.",
    "",
    "Fractions and exponents are accepted. In a combined interval such",
    "as 1m2.5s, give every number a unit. Use nonnegative intervals with",
    "a total of at most 2147483647 seconds.",
    "  --help     show the interval syntax",
    "  --version  identify this implementation",
    NULL
};

/* Use the longer conversion when the current locale and the portable
   decimal point differ. Neither conversion changes the shell's locale. */
static long double
sleep_number (const char *start, char **end, locale_t portable)
{
    errno = 0;
    long double value = strtold (start, end);
    if (portable) {
        int saved = errno;
        char *other;
        errno = 0;
        long double alternative = strtold_l (start, &other, portable);
        if (other > *end) {
            *end = other;
            return alternative;
        }
        errno = saved;
    }
    return value;
}

/* A bare number is valid only as the entire word. Commit the sum only
   after the last suffix, so a malformed word contributes nothing. */
static int
sleep_add (const char *word, locale_t portable, long double *total)
{
    const char *part = word;
    long double sum = *total;

    for (;;) {
        char *end;
        int scale;
        long double number = sleep_number (part, &end, portable);
        /* The upper bound also keeps infinities out of the arithmetic.
           Testing the whole range positively excludes NaNs. */
        if (end == part || errno == ERANGE || !(number >= 0 && number <= INT_MAX))
            return 0;
        switch (*end) {
        case '\0':
            if (part != word)
                return 0;
            scale = 1;
            break;
        case 's': scale = 1; break;
        case 'm': scale = 60; break;
        case 'h': scale = 3600; break;
        case 'd': scale = 86400; break;
        default: return 0;
        }
        /* Keep the accumulated delay representable on 32-bit time_t. */
        long double increment = number * scale;
        if (increment > INT_MAX - sum)
            return 0;
        sum += increment;
        if (!*end || !end[1])
            break;
        part = end + 1;
        if (*part == '+' || *part == '-' || isspace ((unsigned char) *part))
            return 0;
        if (bos_stopped ())
            return 0;
    }
    *total = sum;
    return 1;
}

/* A signal between checking the shell flags and entering a blocking call
   must also wake us. Have pselect restore the caller's mask atomically for
   the wait. Leave all handlers and the shell's timers alone. */
static int
sleep_pause (const struct timespec *delay)
{
    sigset_t blocked, original;
    sigfillset (&blocked);
    if (sigprocmask (SIG_BLOCK, &blocked, &original) < 0)
        return -1;
    int rc = bos_stopped () ? 0 : pselect (0, NULL, NULL, NULL, delay, &original);
    int error = errno;
    if (sigprocmask (SIG_SETMASK, &original, NULL) < 0)
        return -1;
    errno = error;
    return rc;
}

static int
sleep_wait (long double seconds)
{
    const int64_t billion = 1000000000;
    struct timespec start, now;
    /* Round up once for the entire request. INT_MAX seconds fits in a
       signed 64-bit nanosecond count on both target word sizes. */
    long double ns = seconds * billion;
    int64_t duration = (int64_t) ns;
    if (duration < ns)
        ++duration;

    QUIT;
    if (bos_stopped ())
        return EXECUTION_FAILURE;
    if (duration == 0)
        return EXECUTION_SUCCESS;
    if (clock_gettime (CLOCK_MONOTONIC, &start) < 0)
        goto failed;

    int64_t left = duration;
    while (left > 0) {
        struct timespec delay = {
            .tv_sec = (time_t) (left / billion),
            .tv_nsec = (long) (left % billion)
        };
        int rc = sleep_pause (&delay);
        int error = errno;
        QUIT;
        if (bos_stopped ())
            return EXECUTION_FAILURE;
        if (rc == 0)
            break;
        if (error != EINTR) {
            errno = error;
            goto failed;
        }
        /* Count time spent handling unrelated signals towards the delay. */
        if (clock_gettime (CLOCK_MONOTONIC, &now) < 0)
            goto failed;
        int64_t elapsed = ((int64_t) now.tv_sec - start.tv_sec) * billion
                          + now.tv_nsec - start.tv_nsec;
        left = duration - elapsed;
    }
    return EXECUTION_SUCCESS;

failed:
    builtin_error ("cannot sleep: %s", strerror (errno));
    return EXECUTION_FAILURE;
}

int
sleep_builtin (WORD_LIST *list)
{
    static const struct bos_longopt options[] = {
        { "help",    BOS_NO_ARG, BOS_OPT_HELP },
        { "version", BOS_NO_ARG, BOS_OPT_VERSION },
        { NULL, 0, 0 }
    };
    bos_getopt args;
    long double total = 0;
    int invalid = 0;

    /* An explicit -- by itself denotes an empty sum. */
    if (!list) {
        builtin_error ("missing operand");
        bos_try_help ("sleep");
        return EXECUTION_FAILURE;
    }
    bos_getopt_init (&args, "sleep", "", options, list);
    int opt = bos_getopt_next (&args);
    if (opt != -1) {
        bos_getopt_free (&args);
        if (opt == BOS_OPT_HELP) {
            puts ("Usage: sleep NUMBER[SUFFIX]...");
            for (int i = 0; sleep_doc[i]; ++i)
                puts (sleep_doc[i]);
        } else if (opt == BOS_OPT_VERSION)
            puts ("sleep (bash-os) 1.0");
        else
            return EXECUTION_FAILURE;
        return sh_chkwrite (EXECUTION_SUCCESS);
    }

    locale_t portable = (locale_t) 0;
    if (strcmp (localeconv ()->decimal_point, ".") != 0) {
        portable = newlocale (LC_NUMERIC_MASK, "C", (locale_t) 0);
        if (!portable) {
            builtin_error ("cannot create numeric locale: %s", strerror (errno));
            bos_getopt_free (&args);
            return EXECUTION_FAILURE;
        }
    }
    for (int i = 0; i < args.noperands && !bos_stopped (); ++i) {
        const char *word = args.operands[i];
        if (!sleep_add (word, portable, &total) && !bos_stopped ()) {
            builtin_error ("invalid time interval %s", bos_q (word));
            invalid = 1;
        }
    }
    if (portable)
        freelocale (portable);
    bos_getopt_free (&args);
    if (invalid) {
        if (!bos_stopped ())
            bos_try_help ("sleep");
        return EXECUTION_FAILURE;
    }
    return sleep_wait (total);
}

struct builtin sleep_struct = {
    "sleep",
    sleep_builtin,
    BUILTIN_ENABLED,
    sleep_doc,
    "sleep NUMBER[SUFFIX]...",
    0
};
