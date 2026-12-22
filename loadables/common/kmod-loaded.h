/* SPDX-License-Identifier: MIT */
/* The table of the loaded kernel modules, for lsmod and `kmod list'. Written
   from proc_modules(5), the files below /sys/module and observed output.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_KMOD_LOADED_H
#define BASHOS_KMOD_LOADED_H

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

static int kl_to_log;           /* with -s */

static void kl_error (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static void
kl_error (const char *format, ...)
{
    char text[8192];
    va_list args;

    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fflush (stdout);
    if (kl_to_log)
        syslog (LOG_ERR, "%s", text);
    else
        builtin_error ("ERROR: %s", text);
}

/* The number in the file NAME below DIR; 0 or a negative error. */
static int
kl_number (int dir, const char *name, long *value)
{
    char text[32], *end;
    int fd = openat (dir, name, O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0)
        return -errno;
    n = read (fd, text, sizeof text - 1);
    close (fd);
    if (n < 0)
        return -EIO;
    text[n] = '\0';
    errno = 0;
    *value = strtol (text, &end, 10);
    return end == text || !isspace ((unsigned char) *end) ? -EINVAL : 0;
}

/* The size of NAME as /proc/modules has it. */
static long
kl_size_listed (const char *name)
{
    FILE *in = fopen ("/proc/modules", "re");
    char line[4096];
    long size = -ENOENT;

    if (in == NULL)
        return -errno;
    while (fgets (line, sizeof line, in))
    {
        char *save, *end, *word = strtok_r (line, " \t", &save);
        long value;

        if (word == NULL || strcmp (word, name) != 0)
            continue;
        word = strtok_r (NULL, " \t", &save);
        if (word == NULL)
            break;
        value = strtol (word, &end, 10);
        if (end == word || *end != '\0')
            break;
        size = value;
        break;
    }
    fclose (in);
    return size;
}

static void
kl_plain_name (char *name)
{
    for (; *name && *name != '.'; name++)
        if (*name == '-')
            *name = '_';
    *name = '\0';
}

static void
kl_show (char *name)
{
    char path[4200], file[4300];
    long size, users;
    int dir, r;
    DIR *holders;

    kl_plain_name (name);
    snprintf (path, sizeof path, "/sys/module/%s", name);
    dir = open (path, O_RDONLY | O_CLOEXEC);
    if (dir < 0)
        size = users = -errno;
    else
    {
        r = kl_number (dir, "refcnt", &users);
        if (r < 0)
        {
            users = r;
            if (r == -EINVAL)
                kl_error ("could not read integer from '%s/refcnt': '%s'", path, strerror (EINVAL));
        }
        r = kl_number (dir, "coresize", &size);
        if (r == -EINVAL || r == -EIO)
        {
            size = 0;
            kl_error ("failed to read coresize from %s", path);
        }
        else if (r < 0)
            size = kl_size_listed (name);
        close (dir);
    }
    printf ("%-19s %8ld  %d", name, size, (int) users);

    snprintf (file, sizeof file, "%s/holders", path);
    holders = opendir (file);
    if (holders == NULL)
        kl_error ("could not open '%s': %s", file, strerror (errno));
    else
    {
        struct dirent *e;
        const char *before = " ";

        while ((e = readdir (holders)))
        {
            if (strcmp (e->d_name, ".") == 0 || strcmp (e->d_name, "..") == 0)
                continue;
            kl_plain_name (e->d_name);
            printf ("%s%s", before, e->d_name);
            before = ",";
        }
        closedir (holders);
    }
    putchar ('\n');
}

/* Print the table; the status. */
static int
kl_list (void)
{
    FILE *in = fopen ("/proc/modules", "re");
    char line[4096], *save, *name;

    if (in == NULL)
    {
        int wrong = errno;
        kl_error ("could not open /proc/modules: %s", strerror (wrong));
        kl_error ("could not get list of modules: %s", strerror (wrong));
        return 1;
    }
    puts ("Module                  Size  Used by");
    while (fgets (line, sizeof line, in))
        if ((name = strtok_r (line, " \t", &save)))
            kl_show (name);
    fclose (in);
    return 0;
}

#endif
