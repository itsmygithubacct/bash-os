/* SPDX-License-Identifier: MIT */
/* Stands in for the system calls that load and remove kernel modules, for
   tests/kmod-tools-smoke.py: it says what was asked for on standard error and
   keeps /sys/module, which is a tmpfs there, up to date. Nothing reaches the
   kernel. FAILINS="NAME=ERRNO ..." and FAILDEL make calls fail. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int
failure (const char *variable, const char *name)
{
    const char *all = getenv (variable);
    char text[200];

    snprintf (text, sizeof text, "%s", all ? all : "");
    for (char *word = strtok (text, " "); word; word = strtok (NULL, " "))
    {
        char *equal = strchr (word, '=');

        if (equal == NULL)
            continue;
        *equal = '\0';
        if (strcmp (word, name) == 0)
            return atoi (equal + 1);
    }
    return 0;
}

/* NAME is $n in SCRIPT. */
static void
change (const char *script, const char *name)
{
    char text[2000];

    snprintf (text, sizeof text, "/usr/bin/env -u LD_PRELOAD PATH=/usr/bin /bin/dash -c 'n=$1; %s' - '%s'", script, name);
    if (system (text) != 0)
        dprintf (2, "kmod-tools-smoke: no change for %s\n", name);
}

int
delete_module (const char *name, int flags)
{
    int wrong = failure ("FAILDEL", name);

    dprintf (2, "DEL %s %x%s\n", name, flags, wrong ? " fails" : "");
    if (wrong)
    {
        errno = wrong;
        return -1;
    }
    change ("rm -rf /sys/module/$n; for h in /sys/module/*/holders/$n; do [ -d $h ] || continue;"
            " rmdir $h; d=${h%/holders/*}; read r < $d/refcnt; echo $((r-1)) > $d/refcnt; done", name);
    return 0;
}

static int
load (const char *path, const char *how, long number, const char *parameters)
{
    const char *base = strrchr (path, '/');
    char name[300];
    int wrong;

    snprintf (name, sizeof name, "%s", base ? base + 1 : path);
    name[strcspn (name, ".")] = '\0';
    wrong = failure ("FAILINS", name);
    dprintf (2, "%s %s %lx [%s]%s\n", how, name, number, parameters, wrong ? " fails" : "");
    if (wrong)
    {
        errno = wrong;
        return -1;
    }
    change ("mkdir -p /sys/module/$n/holders; echo live > /sys/module/$n/initstate; echo 0 > /sys/module/$n/refcnt", name);
    return 0;
}

int
init_module (void *image, unsigned long size, const char *parameters)
{
    (void) image;
    return load ("mem", "INIT", (long) size, parameters);
}

long
syscall (long number, ...)
{
    static long (*real) (long, ...);
    long v[6];
    va_list args;

    va_start (args, number);
    for (int i = 0; i < 6; i++)
        v[i] = va_arg (args, long);
    va_end (args);
    if (number == SYS_finit_module)
    {
        char link[64], path[4096];
        ssize_t n;

        snprintf (link, sizeof link, "/proc/self/fd/%ld", v[0]);
        n = readlink (link, path, sizeof path - 1);
        path[n < 0 ? 0 : n] = '\0';
        return load (path, "FINIT", v[2], (const char *) v[1]);
    }
    if (number == SYS_init_module)
        return init_module ((void *) v[0], (unsigned long) v[1], (const char *) v[2]);
    if (number == SYS_delete_module)
        return delete_module ((const char *) v[0], (int) v[1]);
    if (real == NULL)
        *(void **) &real = dlsym (RTLD_NEXT, "syscall");
    return real (number, v[0], v[1], v[2], v[3], v[4], v[5]);
}
