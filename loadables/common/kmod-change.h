/* SPDX-License-Identifier: MIT */
/* Putting modules into the kernel and taking them out, for insmod, rmmod and
   modprobe. Written from the manual pages and observed behaviour.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_KMOD_CHANGE_H
#define BASHOS_KMOD_CHANGE_H

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#include "kmod-files.h"

#define KC_VERSIONS 1           /* the kernel is not to compare the versions of symbols */
#define KC_MAGIC 2              /* nor what it was built for */
#define KC_PACKED 4             /* the kernel unpacks the file itself */

static int kc_to_log;           /* with -s */
static int kc_quiet;

/* KIND is ERROR, FATAL or WARNING. */
static void KF_UNUSED __attribute__ ((format (printf, 2, 3)))
kc_say (const char *kind, const char *format, ...)
{
    char text[PATH_MAX + 400];
    va_list args;

    if (kc_quiet)
        return;
    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    if (kc_to_log)
        syslog (strcmp (kind, "WARNING") ? LOG_ERR : LOG_WARNING, "%s", text);
    else
        builtin_error ("%s: %s", kind, text);
}

/* ---- the state in /sys/module ---- */

/* The number in FILE of the module NAME: 0, or a negative error. */
static int KF_UNUSED
kc_number (const char *name, const char *file, long *value)
{
    char path[PATH_MAX], text[32], *end;
    int fd;
    ssize_t n;

    snprintf (path, sizeof path, "/sys/module/%s/%s", name, file);
    fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    n = read (fd, text, sizeof text - 1);
    close (fd);
    if (n < 0)
        return -EIO;
    text[n] = '\0';
    errno = 0;
    *value = strtol (text, &end, 10);
    return end == text || errno || (*end && !isspace ((unsigned char) *end)) ? -EINVAL : 0;
}

enum { KC_ABSENT, KC_THERE, KC_LIVE };

/* Whether the kernel has the module, and has started it. */
static int KF_UNUSED
kc_state (const char *name)
{
    char path[PATH_MAX], text[32];
    struct stat st;
    int fd;
    ssize_t n;

    snprintf (path, sizeof path, "/sys/module/%s/initstate", name);
    fd = open (path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
    {
        path[strlen (path) - strlen ("/initstate")] = '\0';
        return stat (path, &st) == 0 && S_ISDIR (st.st_mode) ? KC_THERE : KC_ABSENT;
    }
    n = read (fd, text, sizeof text - 1);
    close (fd);
    text[n < 0 ? 0 : n] = '\0';
    if (strcmp (text, "live\n") == 0)
        return KC_LIVE;
    if (strcmp (text, "coming\n") && strcmp (text, "going\n"))
        kc_say ("ERROR", "unknown %s: '%s'", path, text);
    return KC_THERE;
}

/* The modules that use NAME, as the directory lists them. */
static void KF_UNUSED
kc_holders (const char *name, struct kf_strings *l)
{
    char path[PATH_MAX];
    struct dirent *e;
    DIR *d;

    snprintf (path, sizeof path, "/sys/module/%s/holders", name);
    d = opendir (path);
    if (d == NULL)
    {
        kc_say ("ERROR", "could not open '%s': %s", path, strerror (errno));
        return;
    }
    while ((e = readdir (d)))
        if (strcmp (e->d_name, ".") && strcmp (e->d_name, ".."))
            kf_strings_add (l, e->d_name, strlen (e->d_name));
    closedir (d);
}

/* ---- parameters ---- */

/* Add the word PARAMETER to TEXT. With QUOTED a value with a blank gets the
   quotation marks that the kernel wants, unless it has some. */
static char * KF_UNUSED
kc_parameter (char *text, const char *parameter, int quoted)
{
    const char *value = strchr (parameter, '=');
    size_t length = text ? strlen (text) : 0, room = length + strlen (parameter) + 4;

    text = kf_alloc (text, room);
    if (length)
        text[length++] = ' ';
    if (quoted && value && strchr (value, ' ') && value[1] != '"' && value[1] != '\'')
        snprintf (text + length, room - length, "%.*s\"%s\"", (int) (value + 1 - parameter), parameter, value + 1);
    else
        strcpy (text + length, parameter);
    return text;
}

/* ---- the system calls ---- */

/* The kernel unpacks modules of this KIND ("xz", "zstd") itself. */
static int KF_UNUSED
kc_kernel_unpacks (const char *kind)
{
    char text[32];
    int fd = open ("/sys/module/compression", O_RDONLY | O_CLOEXEC);
    ssize_t n = fd < 0 ? -1 : read (fd, text, sizeof text - 1);

    if (fd >= 0)
        close (fd);
    if (n <= 0)
        return 0;
    text[n] = '\0';
    text[strcspn (text, "\n")] = '\0';
    return strcmp (text, kind) == 0;
}

/* Load the file PATH; 0 or the error's number. */
static int KF_UNUSED
kc_insert (const char *path, const char *parameters, int flags)
{
    unsigned char start[6];
    const char *packed = NULL;
    int fd = open (path, O_RDONLY | O_CLOEXEC), wrong = 0;
    ssize_t n;

    if (fd < 0)
        return errno;
    n = pread (fd, start, sizeof start, 0);
    if (n < (ssize_t) sizeof start)
    {
        wrong = n < 0 ? errno : EINVAL;
        close (fd);
        return wrong;
    }
    if (memcmp (start, "\3757zXZ", 6) == 0)
        packed = "xz";
    else if (memcmp (start, "\050\265\057\375", 4) == 0)
        packed = "zstd";
    if (start[0] == 0x1f && start[1] == 0x8b)
        wrong = ENOSYS;
    else if (packed && !kc_kernel_unpacks (packed))
    {
        struct kf_file f = { 0 };

        wrong = kf_open (path, &f);
        if (wrong == 0 && syscall (SYS_init_module, f.data, f.size, parameters) != 0)
            wrong = errno;
        kf_close (&f);
    }
    else if (syscall (SYS_finit_module, fd, parameters, flags | (packed ? KC_PACKED : 0)) != 0)
        wrong = errno;
    close (fd);
    return wrong;
}

static double KF_UNUSED
kc_now (void)
{
    struct timespec t;

    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec / 1e6;
}

/* Take NAME out; 0 or the error's number, which is said. While it is in use,
   try again for WAIT milliseconds, more and more rarely. */
static int KF_UNUSED
kc_delete (const char *name, int force, unsigned long wait)
{
    double end = kc_now () + (double) wait, pause = 1;

    while (syscall (SYS_delete_module, name, O_NONBLOCK | (force ? O_TRUNC : 0)) != 0)
    {
        int wrong = errno;
        double left = end - kc_now ();

        if (wrong != EAGAIN || wait == 0)
        {
            kc_say ("ERROR", "could not remove '%s': %s", name, strerror (wrong));
            return wrong;
        }
        if (left <= 0)
            return 0;
        if (pause > left)
            pause = left;
        struct timespec t = { (time_t) (pause / 1000), (long) ((pause - 1000.0 * (time_t) (pause / 1000)) * 1e6) };
        nanosleep (&t, NULL);
        pause *= 2;
    }
    return 0;
}

#endif
