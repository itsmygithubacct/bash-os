/* SPDX-License-Identifier: MIT */
/* say.h: a message on standard error behind what the command has printed. */
#ifndef BASHOS_SAY_H
#define BASHOS_SAY_H

#include "runtime.h"
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

/* Write out standard output, then "NAME: " and the text. */
BOS_SHARED void bos_say (const char *format, ...) __attribute__ ((format (printf, 1, 2)));
/* The same, then end the process with STATUS. */
BOS_SHARED void bos_say_end (int status, const char *format, ...) __attribute__ ((noreturn, format (printf, 2, 3)));

#ifdef BOS_BODIES
static void
bos_vsay (const char *format, va_list args)
{
    char text[2 * PATH_MAX + 400];
    vsnprintf (text, sizeof text, format, args);
    fflush (stdout);
    builtin_error ("%s", text);
}

BOS_SHARED void
bos_say (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    bos_vsay (format, args);
    va_end (args);
}

BOS_SHARED void
bos_say_end (int status, const char *format, ...)
{
    va_list args;
    va_start (args, format);
    bos_vsay (format, args);
    va_end (args);
    _exit (status);
}
#endif
#endif
