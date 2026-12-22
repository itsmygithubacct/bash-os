/* SPDX-License-Identifier: MIT */
/* lastlog.c: the last login of each user, from /var/log/lastlog, as a bash
 * builtin. Debian 13 has no program that reads this file any more, but the
 * login of bash-os writes it. Written for bash-os from lastlog(8).
 */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "loadables.h"
#include "bos-gnu-help.h"
#include "bos-utmp.h"
#include "gnu-longopt.h"

#define LASTLOG_FILE "/var/log/lastlog"

struct lastlog_view {
    int fd, headed;
    int has_before, has_time;
    double before, recent;              /* days */
    int has_user;
    unsigned long first, last;
};

/* A number of days that is not below 0. */
static int
lastlog_days (const char *s, double *out)
{
    char *end;

    errno = 0;
    *out = strtod (s, &end);
    if (*s >= '0' && *s <= '9' && !*end && !errno && *out < 1e9)
        return 0;
    builtin_error ("invalid numeric argument '%s'", s);
    return -1;
}

static void
lastlog_plain (char *out, const char *field, size_t size)
{
    size_t i;

    for (i = 0; i < size && field[i]; i++)
        out[i] = (unsigned char) field[i] < 32 || field[i] == 127 ? '?' : field[i];
    out[i] = '\0';
}

/* 0, or -1 after an error of reading. */
static int
lastlog_user (struct lastlog_view *v, const struct passwd *pw)
{
    char line[33], host[257], when[64];
    struct lastlog entry;
    struct tm tm;

    if (v->has_user && (pw->pw_uid < v->first || pw->pw_uid > v->last))
        return 0;
    memset (&entry, 0, sizeof entry);
    ssize_t n = pread (v->fd, &entry, sizeof entry, (off_t) pw->pw_uid * (off_t) sizeof entry);
    if (n < 0) {
        builtin_error ("%s: %s", LASTLOG_FILE, strerror (errno));
        return -1;
    }
    if (n < (ssize_t) sizeof entry)
        memset (&entry, 0, sizeof entry);

    time_t t = (time_t) entry.ll_time;
    double age = difftime (time (NULL), t) / 86400;
    if ((v->has_time && (!t || age > v->recent)) || (v->has_before && t && age < v->before))
        return 0;
    if (!v->headed++)
        printf ("%-16s %-8s %-42s %s\n", "Username", "Port", "From", "Latest");
    lastlog_plain (line, entry.ll_line, sizeof entry.ll_line);
    lastlog_plain (host, entry.ll_host, sizeof entry.ll_host);
    if (!t)
        strcpy (when, "**Never logged in**");
    else if (!localtime_r (&t, &tm) || !strftime (when, sizeof when, "%a %b %e %H:%M:%S %z %Y", &tm))
        snprintf (when, sizeof when, "%lld", (long long) t);
    printf ("%-16s %-8.8s %-42s %s\n", pw->pw_name, line, host, when);
    return 0;
}

/* The users of option -u: LOGIN, UID, FIRST-LAST, FIRST- or -LAST. */
static int
lastlog_range (struct lastlog_view *v, const char *s)
{
    struct passwd *pw = getpwnam (s);
    char *end = (char *) s;

    v->has_user = 1;
    v->first = 0;
    v->last = UINT_MAX;
    if (pw) {
        v->first = v->last = pw->pw_uid;
        return 0;
    }
    if (!*s)
        return -1;
    errno = 0;
    if (*s >= '0' && *s <= '9') {
        v->first = strtoul (s, &end, 10);
        if (!*end)
            v->last = v->first;
    }
    if (*end == '-' && (end[1] || end != s)) {
        s = end + 1;
        end++;
        if (*s >= '0' && *s <= '9')
            v->last = strtoul (s, &end, 10);
    }
    if (*s && !*end && !errno && end != s && v->first <= v->last && v->last <= UINT_MAX)
        return 0;
    if (!*s && !errno && v->first <= UINT_MAX)
        return 0;
    return -1;
}

int
lastlog_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longopts[] = {
        { "before", BOS_REQ_ARG, 'b' }, { "clear", BOS_NO_ARG, 'C' }, { "help", BOS_NO_ARG, 'h' },
        { "root", BOS_REQ_ARG, 'R' }, { "set", BOS_NO_ARG, 'S' }, { "time", BOS_REQ_ARG, 't' },
        { "user", BOS_REQ_ARG, 'u' }, { NULL, 0, 0 }
    };
    struct lastlog_view v = { .fd = -1 };
    int c, rc = EXECUTION_FAILURE;
    struct passwd *pw;
    bos_getopt g;

    bos_getopt_init (&g, "lastlog", "b:ChR:St:u:", longopts, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'b': if (lastlog_days (g.optarg, &v.before) < 0) goto done; v.has_before = 1; break;
        case 't': if (lastlog_days (g.optarg, &v.recent) < 0) goto done; v.has_time = 1; break;
        case 'u':
            if (lastlog_range (&v, g.optarg) < 0) {
                builtin_error ("Unknown user or range: %s", g.optarg);
                goto done;
            }
            break;
        case 'h': bos_gnu_help ("lastlog"); rc = EXECUTION_SUCCESS; goto done;
        case 'C': case 'S': case 'R':
            builtin_error ("option -%c is not supported", c);
            goto done;
        default: goto done;
        }
    if (g.operands && *g.operands) {
        builtin_error ("unexpected argument: %s", *g.operands);
        goto done;
    }
    v.fd = open (LASTLOG_FILE, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (v.fd < 0) {
        builtin_error ("%s: %s", LASTLOG_FILE, strerror (errno));
        goto done;
    }
    rc = EXECUTION_SUCCESS;
    if (v.has_user && v.first == v.last) {
        /* also a user that the list of all does not have */
        if ((pw = getpwuid ((uid_t) v.first)) && lastlog_user (&v, pw) < 0)
            rc = EXECUTION_FAILURE;
    } else {
        setpwent ();
        while (rc == EXECUTION_SUCCESS && (pw = getpwent ()))
            if (lastlog_user (&v, pw) < 0)
                rc = EXECUTION_FAILURE;
        endpwent ();
    }
    close (v.fd);
done:
    bos_getopt_free (&g);
    return rc ? rc : sh_chkwrite (EXECUTION_SUCCESS);
}

char *lastlog_doc[] = {
    "Show when each user logged in last, from /var/log/lastlog.",
    "",
    "Options:",
    "  -b, --before DAYS        only logins that are older than DAYS",
    "  -t, --time DAYS          only logins of the last DAYS",
    "  -u, --user USER          only USER: a name, a number or a range such as",
    "                             1000-1999, 1000- or -999",
    "  -h, --help               show this help",
    (char *) NULL
};

struct builtin lastlog_struct = {
    "lastlog",
    lastlog_builtin,
    BUILTIN_ENABLED,
    lastlog_doc,
    "lastlog [-b DAYS] [-t DAYS] [-u USER]",
    0
};
