/* SPDX-License-Identifier: MIT */
#pragma once
#include <sys/stat.h>
#include <sys/file.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>
#include <fcntl.h>
#include "loadables.h"
#include "run-apart.h"
#include "runit-error.h"
extern char **environ;

#define RU_COMMAND(name, synopsis, description) \
int name##_builtin (WORD_LIST *list) { \
    int saved = bos_becomes_program; \
    bos_becomes_program = 1; \
    int result = bos_run_apart (list, name##_main); \
    bos_becomes_program = saved; \
    return result; \
} \
char *name##_doc[] = { description, NULL }; \
struct builtin name##_struct = { #name, name##_builtin, BUILTIN_ENABLED, \
                                 name##_doc, #name " " synopsis, 0 }

static inline _Noreturn void
ru_usage (const char *usage, int code)
{
    fprintf (stderr, "usage: %s\n\n", usage);
    _exit (code);
}

struct ru_options {
    char **args;
    const char *usage, *version;
    int status;
    char *tail, *arg;
};

/* A double dash ends option scanning, even with more letters after it. */
static inline int
ru_next (struct ru_options *o, const char *spec)
{
    if (!o->tail || !*o->tail) {
        char *s = *o->args;
        if (!s || *s != '-' || !s[1]) return 0;
        o->args++;
        if (s[1] == '-') return 0;
        o->tail = s + 1;
    }
    int c = (unsigned char)*o->tail++;
    const char *p = strchr (spec, c);
    if (c == 'V') {
        fprintf (stderr, "$Id: %s $\n", o->version);
        ru_usage (o->usage, o->status);
    }
    if (!p || c == ':' || (p[1] == ':' && !*o->tail && !*o->args)) {
        fprintf (stderr, "%.*s: %s -- %c\n", (int)strcspn (o->usage, " "), o->usage,
                 !p || c == ':' ? "illegal option" : "option requires an argument", c);
        ru_usage (o->usage, o->status);
    }
    if (p[1] == ':') {
        o->arg = *o->tail ? o->tail : *o->args++;
        o->tail = NULL;
    }
    return c;
}

static inline void
ru_tai (unsigned char stamp[12])
{
    struct timespec now;
    clock_gettime (CLOCK_REALTIME, &now);
    uint64_t seconds = now.tv_sec + 0x400000000000000aULL;
    for (int i = 7; i >= 0; --i, seconds >>= 8) stamp[i] = seconds;
    for (int i = 11; i >= 8; --i, now.tv_nsec >>= 8) stamp[i] = now.tv_nsec;
}

static inline void
ru_signal (int sig, void (*handler)(int))
{
    struct sigaction action = { .sa_handler = handler };
    sigemptyset (&action.sa_mask);
    sigaction (sig, &action, NULL);
}
