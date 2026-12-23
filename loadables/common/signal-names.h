/* SPDX-License-Identifier: MIT */
/* The signals as the programs of procps name and list them: skill, kill. */

#ifndef BASHOS_SIGNAL_NAMES_H
#define BASHOS_SIGNAL_NAMES_H

#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static const struct { const char *name; int number; } sk_signals[] = {
    { "HUP", SIGHUP }, { "INT", SIGINT }, { "QUIT", SIGQUIT }, { "ILL", SIGILL },
    { "TRAP", SIGTRAP }, { "ABRT", SIGABRT }, { "BUS", SIGBUS }, { "FPE", SIGFPE },
    { "KILL", SIGKILL }, { "USR1", SIGUSR1 }, { "SEGV", SIGSEGV }, { "USR2", SIGUSR2 },
    { "PIPE", SIGPIPE }, { "ALRM", SIGALRM }, { "TERM", SIGTERM },
#ifdef SIGSTKFLT
    { "STKFLT", SIGSTKFLT },
#endif
    { "CHLD", SIGCHLD }, { "CONT", SIGCONT }, { "STOP", SIGSTOP }, { "TSTP", SIGTSTP },
    { "TTIN", SIGTTIN }, { "TTOU", SIGTTOU }, { "URG", SIGURG }, { "XCPU", SIGXCPU },
    { "XFSZ", SIGXFSZ }, { "VTALRM", SIGVTALRM }, { "PROF", SIGPROF }, { "WINCH", SIGWINCH },
    { "POLL", SIGIO }, { "PWR", SIGPWR }, { "SYS", SIGSYS }
};
enum { SK_SIGNALS = sizeof sk_signals / sizeof *sk_signals };

/* The number of a signal given by name or number, or -1. */
static int
sk_signal (const char *text)
{
    long v;
    if (isdigit ((unsigned char) *text))
    {
        char *end;
        errno = 0;
        v = strtol (text, &end, 10);
        return !*end && !errno && v >= 0 && v < SIGRTMIN ? (int) v : -1;
    }
    if (!strncasecmp (text, "SIG", 3))
        text += 3;
    for (int i = 0; i < SK_SIGNALS; i++)
        if (!strcasecmp (sk_signals[i].name, text))
            return sk_signals[i].number;
    return -1;
}

/* All of them, as a table or as names only. */
static void
sk_list_signals (int table)
{
    int at = 0;
    for (int i = 0; i < SK_SIGNALS; i++)
        if (table) {
            if (i % 7 == 6)
                printf ("%2d %s\n", sk_signals[i].number, sk_signals[i].name);
            else
                printf ("%2d %-8s", sk_signals[i].number, sk_signals[i].name);
        } else {
            int len = (int) strlen (sk_signals[i].name) + 1;
            if (at + len > 80) {
                putchar ('\n');
                at = 0;
            }
            printf ("%s%s", at ? " " : "", sk_signals[i].name);
            at += len;
        }
    putchar ('\n');
}

#endif
