/* SPDX-License-Identifier: MIT */
/* swap-areas.h: what swapon and swapoff share: the active areas of
   /proc/swaps, the swap entries of fstab, the label and UUID in the header
   of an area, and how a device is named. Written for bash-os from proc(5),
   fstab(5), the manual pages and observed behaviour. */
#ifndef BASHOS_SWAP_AREAS_H
#define BASHOS_SWAP_AREAS_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "kernel-root.h"

struct sa_area {
    char *path, *type;                  /* "partition" or "file" */
    unsigned long long size, used;      /* KiB */
    int prio;
};
struct sa_areas { struct sa_area *v; size_t n; };

struct sa_entry { char *source, *options; };
struct sa_entries { struct sa_entry *v; size_t n; };

/* The next word of *LINE, a copy with \ooo made characters again, or NULL. */
static char *
sa_word (char **line)
{
    char *s = *line + strspn (*line, " \t\n"), *end = s + strcspn (s, " \t\n"), *word, *to;

    *line = end;
    if (s == end)
        return NULL;
    word = to = xmalloc ((size_t) (end - s) + 1);
    while (s < end)
        if (end - s >= 4 && s[0] == '\\' && s[1] >= '0' && s[1] <= '3' && s[2] >= '0' && s[2] <= '7'
            && s[3] >= '0' && s[3] <= '7') {
            *to++ = (char) ((s[1] - '0') * 64 + (s[2] - '0') * 8 + (s[3] - '0'));
            s += 4;
        } else
            *to++ = *s++;
    *to = '\0';
    return word;
}

/* A number at *LINE that ends at a blank or the end of the line. One without a
   sign of its own may have one all the same, as in Debian. */
static int
sa_number (char **line, int is_signed, unsigned long long *value)
{
    char *s = *line + strspn (*line, " \t"), *end;

    if (!isdigit ((unsigned char) s[*s == '-' || *s == '+']))
        return 0;
    errno = 0;
    *value = is_signed ? (unsigned long long) strtol (s, &end, 10) : strtoull (s, &end, 10);
    *line = end;
    return end != s && !errno && (!*end || isspace ((unsigned char) *end));
}

/* Lines of IN that are neither empty nor a comment, one a call. A line with
   a NUL in it comes as "", which is no valid entry. */
static char *
sa_line (FILE *in, char **line, size_t *room, size_t *number)
{
    ssize_t n;

    while ((n = getline (line, room, in)) > 0) {
        char *s = *line + strspn (*line, " \t");
        ++*number;
        if (memchr (*line, 0, (size_t) n)) {
            **line = '\0';
            return *line;
        }
        if (*s && *s != '\n' && *s != '#')
            return s;
    }
    return NULL;
}

static void
sa_free_areas (struct sa_areas *t)
{
    for (size_t i = 0; i < t->n; i++) {
        free (t->v[i].path);
        free (t->v[i].type);
    }
    free (t->v);
    memset (t, 0, sizeof *t);
}

/* The active areas. -1: the table cannot be read. */
static int
sa_read_areas (struct sa_areas *t)
{
    static const char gone[] = " (deleted)";
    FILE *in = fopen ("/proc/swaps", "re");
    char *line = NULL, *s;
    size_t room = 0, number = 0;

    memset (t, 0, sizeof *t);
    if (!in)
        return -1;
    while ((s = sa_line (in, &line, &room, &number))) {
        struct sa_area a = { 0 };
        unsigned long long prio = 0;
        if (!strncmp (s, "Filename\t", 9))
            continue;
        a.path = sa_word (&s);
        a.type = sa_word (&s);
        if (!a.path || !a.type || !sa_number (&s, 0, &a.size) || !sa_number (&s, 0, &a.used)
            || !sa_number (&s, 1, &prio)) {
            free (a.path);
            free (a.type);
            builtin_error ("%s: parse error at line %zu -- ignored", "/proc/swaps", number);
            continue;
        }
        a.prio = (int) prio;
        size_t n = strlen (a.path);
        if (n >= sizeof gone && !strcmp (a.path + n - (sizeof gone - 1), gone))
            a.path[n - (sizeof gone - 1)] = '\0';
        t->v = xrealloc (t->v, (t->n + 1) * sizeof *t->v);
        t->v[t->n++] = a;
    }
    free (line);
    if (ferror (in)) {
        /* Half a table is none. */
        int why = errno;
        sa_free_areas (t);
        fclose (in);
        errno = why;
        return -1;
    }
    fclose (in);
    return 0;
}

static int
sa_active (const struct sa_areas *t, const char *path)
{
    for (size_t i = 0; i < t->n; i++)
        if (!strcmp (t->v[i].path, path))
            return 1;
    return 0;
}

/* The swap entries of fstab file NAME. -1 with errno: it cannot be opened. */
static int
sa_read_entries (struct sa_entries *t, const char *name)
{
    FILE *in = fopen (name, "re");
    char *line = NULL, *s;
    size_t room = 0, number = 0;

    memset (t, 0, sizeof *t);
    if (!in)
        return -1;
    while ((s = sa_line (in, &line, &room, &number))) {
        unsigned long long unused;
        struct sa_entry e = { 0 };
        e.source = sa_word (&s);
        char *target = sa_word (&s), *type = sa_word (&s);
        e.options = sa_word (&s);
        int good = type != NULL;
        for (int i = 0; i < 2 && good; i++)
            if (s[strspn (s, " \t\n")])
                good = sa_number (&s, 1, &unused);
        if (!good)
            builtin_error ("%s: parse error at line %zu -- ignored", name, number);
        if (good && !strcmp (type, "swap")) {
            t->v = xrealloc (t->v, (t->n + 1) * sizeof *t->v);
            t->v[t->n++] = e;
        } else {
            free (e.source);
            free (e.options);
        }
        free (target);
        free (type);
    }
    free (line);
    fclose (in);
    return 0;
}

static void
sa_free_entries (struct sa_entries *t)
{
    for (size_t i = 0; i < t->n; i++) {
        free (t->v[i].source);
        free (t->v[i].options);
    }
    free (t->v);
    memset (t, 0, sizeof *t);
}

struct sa_header { char uuid[37], label[17]; };

/* The UUID and label in the first page of an area, which ends at PAGE. */
static void
sa_header (const unsigned char *page, struct sa_header *h)
{
    const unsigned char *u = page + 1036, *label = page + 1052;
    static const unsigned char none[16];
    size_t n = strnlen ((const char *) label, 16);

    memset (h, 0, sizeof *h);
    if (memcmp (u, none, 16))
        for (int i = 0, at = 0; i < 16; i++)
            at += snprintf (h->uuid + at, sizeof h->uuid - (size_t) at,
                            i == 4 || i == 6 || i == 8 || i == 10 ? "-%02x" : "%02x", u[i]);
    while (n && (label[n - 1] == ' ' || label[n - 1] == '\t' || label[n - 1] == '\n'))
        n--;
    memcpy (h->label, label, n);
}

/* The same of the area PATH. -1 with errno: it cannot be read. */
static int
sa_probe (const char *path, struct sa_header *h)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    unsigned char *buf;

    memset (h, 0, sizeof *h);
    if (fd < 0)
        return -1;
    buf = xmalloc (65536);
    ssize_t got = read (fd, buf, 65536);
    for (ssize_t page = 4096; page <= 65536 && page <= got; page *= 2)
        if (!memcmp (buf + page - 10, "SWAPSPACE2", 10)) {
            sa_header (buf, h);
            break;
        }
    free (buf);
    close (fd);
    return 0;
}

/* The path of device SPEC: a tag through the links in /dev/disk, a file that
   exists without links in its name, any other as it is. NULL: not found. */
static char *
sa_resolve (const char *spec)
{
    if (!*spec)
        return NULL;
    if (kr_tag (spec) >= 0)
        return kr_resolve_tag (spec);
    char *path = realpath (spec, NULL);
    return path ? path : savestring (spec);
}

/* A new "TAGVALUE". */
static char *
sa_join (const char *tag, const char *value)
{
    char *s = xmalloc (strlen (tag) + strlen (value) + 1);
    strcpy (s, tag);
    return strcat (s, value);
}

#endif
