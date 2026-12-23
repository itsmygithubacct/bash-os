/* SPDX-License-Identifier: MIT */
/* The names of signals. Debian's programs come in families that read them
   differently, so there is one reader for each. */

#ifndef BASHOS_SIGNAL_NAMES_H
#define BASHOS_SIGNAL_NAMES_H

#include <ctype.h>
#include <errno.h>
#include <limits.h>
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

/* The number of a signal given by name or number, or -1: kill of procps. */
static int __attribute__ ((unused))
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

/* A name in any case, with or without SIG, or -1. */
static int __attribute__ ((unused))
bos_signal_word (const char *text)
{
    if (!strncasecmp (text, "SIG", 3))
        text += 3;
    for (int i = 0; i < SK_SIGNALS; i++)
        if (!strcasecmp (sk_signals[i].name, text))
            return sk_signals[i].number;
    return !strcasecmp (text, "IOT") ? SIGABRT : !strcasecmp (text, "CLD") ? SIGCHLD
           : !strcasecmp (text, "IO") ? SIGIO : !strcasecmp (text, "EXIT") ? 0 : -1;
}

/* All of TEXT as a number, blanks and a sign in front allowed. */
static int __attribute__ ((unused))
bos_signal_count (const char *text, long *value)
{
    char *end;
    errno = 0;
    *value = strtol (text, &end, 10);
    return end != text && !*end && !errno;
}

/* timeout and env (coreutils): -1, or a number; 0 is EXIT. A number may be
   the status of a program that a signal ended, 128+N as a shell has it or a
   word as wait gives it. RTMIN+N and RTMAX-N reach from RTMIN to RTMAX. */
static int __attribute__ ((unused))
bos_signal_coreutils (const char *text)
{
    long v;
    if (isdigit ((unsigned char) *text)) {
        if (!bos_signal_count (text, &v) || v > INT_MAX)
            return -1;
        v &= v <= 0xff ? 0x7f : 0xff;
        return v <= SIGRTMAX ? (int) v : -1;
    }
    const char *name = strncasecmp (text, "SIG", 3) ? text : text + 3;
    if (isdigit ((unsigned char) *name))
        return bos_signal_count (name, &v) && v <= SIGRTMAX ? (int) v : -1;
    int low = !strncasecmp (name, "RTMIN", 5);
    if (low || !strncasecmp (name, "RTMAX", 5)) {
        int base = low ? SIGRTMIN : SIGRTMAX, span = SIGRTMAX - SIGRTMIN;
        v = 0;
        if (name[5] && !bos_signal_count (name + 5, &v))
            return -1;
        return v < (low ? 0 : -span) || v > (low ? span : 0) ? -1 : base + (int) v;
    }
    return bos_signal_word (text);
}

/* pkill and skill (procps): 0 and the number in *NUMBER, or -1. RTMIN+N has
   no upper end and there is no RTMAX. WHOLE is for `-SIGNAL', where a number
   must be nothing but one that procps takes for a signal; after --signal
   what follows its digits does not count. */
static int __attribute__ ((unused))
bos_signal_procps (const char *text, int whole, int *number)
{
    const char *name = strncasecmp (text, "SIG", 3) ? text : text + 3;
    const char *digits = name;
    long v;
    while (isspace ((unsigned char) *digits))
        digits++;
    digits += *digits == '+';
    if (isdigit ((unsigned char) *digits)) {
        /* Behind SIG nothing may follow it, wherever it stands. */
        if ((whole || name != text) &&
            (!bos_signal_count (name, &v) || v > 127 - SIGRTMIN))
            return -1;
        *number = (int) strtol (name, NULL, 10);
        return 0;
    }
    if (!strncasecmp (name, "RTMIN", 5)) {
        v = 0;
        if (name[5] && (name[5] != '+' || !bos_signal_count (name + 6, &v)))
            return -1;
        *number = (int) (SIGRTMIN + v);
        return 0;
    }
    return (*number = bos_signal_word (text)) < 0 ? -1 : 0;
}

/* setpriv and unshare (util-linux), which take names only: -1 or a number.
   RTMIN and RTMAX need their +N and -N. */
static int __attribute__ ((unused))
bos_signal_util_linux (const char *text)
{
    const char *name = strncasecmp (text, "SIG", 3) ? text : text + 3;
    int low = !strncasecmp (name, "RTMIN+", 6);
    if (low || !strncasecmp (name, "RTMAX-", 6)) {
        long v = isdigit ((unsigned char) name[6]) ? strtol (name + 6, NULL, 10) : -1;
        return v < 0 || v > SIGRTMAX - SIGRTMIN ? -1 : low ? SIGRTMIN + (int) v : SIGRTMAX - (int) v;
    }
    int number = bos_signal_word (text);
    return number ? number : -1;
}

/* What coreutils calls a signal: a name, RTMIN+N in the lower half of the
   real-time signals, RTMAX-N in the upper, else the number. */
static __attribute__ ((unused)) const char *
bos_signal_label (int number, char *room, size_t size)
{
    int up = number - SIGRTMIN, down = SIGRTMAX - number;
    for (int i = 0; i < SK_SIGNALS; i++)
        if (sk_signals[i].number == number)
            return sk_signals[i].name;
    if (!number)
        return "EXIT";
    if (!up || !down)
        return up ? "RTMAX" : "RTMIN";
    if (up < 0 || down < 0)
        snprintf (room, size, "%d", number);
    else if (up <= (SIGRTMAX - SIGRTMIN) / 2)
        snprintf (room, size, "RTMIN+%d", up);
    else
        snprintf (room, size, "RTMAX-%d", down);
    return room;
}

/* All of them, as a table or as names only. */
static void __attribute__ ((unused))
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
