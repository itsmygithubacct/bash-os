/* SPDX-License-Identifier: MIT AND BSD-2-Clause */
/* Boot names, session states, time filters and option conflicts adapted
   from src/wtmpdb.c in wtmpdb 0.73.0.

BSD 2-Clause License

Copyright (c) 2023, Thorsten Kukuk

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
*/
/* login-list.h: the list of logins that last and lastb print, from rows that
   come newest first, and the reading of utmp(5) records into such rows.
   Written for bash-os from wtmpdb(8), last(1), utmp(5) and the observed
   behaviour of wtmpdb 0.73. */
#ifndef BASHOS_LOGIN_LIST_H
#define BASHOS_LOGIN_LIST_H

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "bos-utmp.h"
#include "gnu-longopt.h"

enum { LL_NOTIME, LL_SHORT, LL_FULL, LL_ISO };
enum { LL_BOOT = 1, LL_USER = 3 };          /* kinds of rows, as in wtmp.db */

static const char *const ll_formats[] = { "notime", "short", "full", "iso" };

struct ll {
    const char *name;                       /* of the source in the last line */
    int format, begins;                     /* of the times, of the last line */
    int hostlast, dns, ip, nohost, service, wide, system, json;
    unsigned long limit;                    /* zero: none */
    int has_since, has_until, has_present;
    int64_t since, until, present;          /* seconds since 1970 */
    char **match;                           /* users and terminals */

    int rows, booted;                       /* seen so far */
    unsigned long shown;
    uint64_t start, boot;                   /* oldest login, newer start of the system */
};

struct ll_row {
    int type, open;                         /* open: no end is known */
    const char *user, *tty, *host, *service;
    uint64_t login, logout;                 /* microseconds since 1970 */
};

static const char *
ll_time (uint64_t usec, int format, int end, char *buf, size_t room)
{
    time_t t = (time_t) (usec / 1000000);
    struct tm tm;

    *buf = '\0';
    if (format != LL_NOTIME && localtime_r (&t, &tm)
        && !strftime (buf, room, format == LL_FULL ? "%a %b %e %H:%M:%S %Y" : format == LL_ISO
                      ? "%Y-%m-%dT%H:%M:%S%z" : end ? "%H:%M" : "%a %b %e %H:%M", &tm))
        *buf = '\0';
    return buf;
}

static void
ll_length (uint64_t from, uint64_t to, char *buf, size_t room)
{
    uint64_t minutes = (to - from) / 60000000, days = minutes / 1440;
    unsigned h = (unsigned) (minutes % 1440 / 60), m = (unsigned) (minutes % 60);

    if (days)
        snprintf (buf, room, "(%llu+%02u:%02u)", (unsigned long long) days, h, m);
    else
        snprintf (buf, room, " (%02u:%02u)", h, m);
}

/* S without the bytes that would do something to a terminal. */
static char *
ll_plain (const char *s)
{
    char *copy = savestring (s);

    for (char *p = copy; *p; p++)
        if ((unsigned char) *p < 32 || *p == 127)
            *p = '?';
    return copy;
}

static void
ll_json (const char *key, const char *value, const char *after)
{
    printf ("\"%s\": \"", key);
    for (const unsigned char *p = (const unsigned char *) value; *p; p++)
        if (*p == '"' || *p == '\\')
            printf ("\\%c", *p);
        else if (*p < 32 || *p == 127)
            printf ("\\u%04x", *p);
        else
            putchar (*p);
    printf ("\"%s", after);
}

/* The host as the options want it: the name of an address, or the address of
   a name. */
static const char *
ll_host (const struct ll *l, const char *host, char *buf, size_t room)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM }, *found = NULL;
    unsigned char raw[16];
    const char *result = host;

    if (!*host || !(l->dns || l->ip))
        return host;
    if (l->dns) {
        if (inet_pton (AF_INET, host, raw) != 1 && inet_pton (AF_INET6, host, raw) != 1)
            return host;
        hints.ai_flags = AI_NUMERICHOST;
    }
    if (getaddrinfo (host, NULL, &hints, &found) || !found)
        return host;
    if (!getnameinfo (found->ai_addr, found->ai_addrlen, buf, (socklen_t) room, NULL, 0,
                      l->dns ? NI_NAMEREQD : NI_NUMERICHOST))
        result = buf;
    freeaddrinfo (found);
    return result;
}

static void
ll_line (const struct ll *l, const char *user, const char *tty, const char *host, const char *service,
         const char *login, const char *logout, const char *length)
{
    static const int widths[] = { 0, 16, 24, 25 };
    int in = widths[l->format], out = l->format == LL_SHORT ? 5 : in;
    if (!l->wide && !strcmp (user, "soft-reboot")) user = "s-reboot";
    char *text[4] = { ll_plain (user), ll_plain (tty), ll_plain (host), ll_plain (service) };

    printf ("%-8.*s %-12.12s ", l->wide ? -1 : 8, text[0], text[1]);
    if (!l->nohost && !l->hostlast)
        printf ("%-16.*s ", l->wide ? -1 : 16, text[2]);
    if (l->service)
        printf ("%-12.12s ", text[3]);
    printf ("%-*.*s - %-*.*s ", in, in, login, out, out, logout);
    if (l->hostlast)
        printf ("%-12.12s %s\n", length, text[2]);
    else
        printf ("%s\n", length);
    for (int i = 0; i < 4; i++)
        free (text[i]);
}

/* Print one entry. Without a LENGTH in parentheses it has not ended. */
static void
ll_entry (const struct ll *l, const char *user, const char *tty, const char *host, const char *service,
          const char *login, const char *logout, const char *length)
{
    char text[128];

    if (!l->json) {
        ll_line (l, user, tty, host, service, login, logout, length);
        return;
    }
    printf ("%s     { ", l->shown ? ",\n" : "");
    ll_json ("user", user, ",\n       ");
    ll_json ("tty", tty, ",\n       ");
    if (!l->nohost)
        ll_json ("hostname", host, ",\n       ");
    if (l->service) {
        snprintf (text, sizeof text, " %-12.12s", service);
        ll_json ("service", text, ",\n       ");
    }
    ll_json ("login", login, ",\n       ");
    if (strchr (length, ')')) {
        ll_json ("logout", logout, ",\n       ");
        length += strspn (length, " (");
        snprintf (text, sizeof text, "%.*s", (int) strcspn (length, ")"), length);
        ll_json ("length", text, "\n     }");
    } else {
        snprintf (text, sizeof text, "%s %s", logout, length);
        ll_json ("logout", text, "\n     }");
    }
}

static void
ll_begin (const struct ll *l)
{
    if (l->json)
        printf ("{\n   \"entries\": [\n");
}

/* Take one row. 1: enough were shown. */
static int
ll_take (struct ll *l, const struct ll_row *r)
{
    char login[64], logout[64], length[48], name[NI_MAXHOST];
    const char *tty = r->type == LL_BOOT ? "system boot" : r->tty;

    if (!l->rows || r->login < l->start)
        l->start = r->login;
    l->rows = 1;
    int64_t from = (int64_t) (r->login / 1000000), to = (int64_t) (r->logout / 1000000);
    if ((l->has_since && from < l->since) || (l->has_until && from > l->until)
        || (l->has_present && (from > l->present || (!r->open && to > 0 && to < l->present))))
        return 0;
    if (l->match && *l->match) {
        char **w = l->match;
        while (*w && strcmp (*w, r->user) && strcmp (*w, r->tty))
            w++;
        if (!*w)
            return 0;
    }

    const char *host = ll_host (l, r->host, name, sizeof name);
    ll_time (r->login, l->format, 0, login, sizeof login);
    *length = '\0';
    if (!r->open) {
        ll_time (r->logout, l->format, 1, logout, sizeof logout);
        ll_length (r->login, r->logout, length, sizeof length);
    } else if (l->booted)
        strcpy (logout, "crash");
    else if (r->type != LL_USER && r->type != LL_BOOT) {
        strcpy (logout, "ERROR");
        snprintf (length, sizeof length, "Unknown: %d", r->type);
    } else if (l->format == LL_SHORT) {
        strcpy (logout, "still");
        strcpy (length, r->type == LL_BOOT ? "running" : "logged in");
    } else
        strcpy (logout, r->type == LL_BOOT ? "still running" : "still logged in");

    ll_entry (l, r->user, tty, host, r->service, login, logout, length);
    l->shown++;
    if (r->type == LL_BOOT) {
        /* what came after this start until the next one */
        if (l->system && l->boot && r->logout) {
            ll_time (r->logout, l->format, 0, login, sizeof login);
            ll_time (l->boot, l->format, 1, logout, sizeof logout);
            ll_length (r->logout, l->boot, length, sizeof length);
            ll_entry (l, "shutdown", "system down", host, r->service, login, logout, length);
        }
        l->booted = 1;
        l->boot = r->login;
    }
    return l->limit > 0 && l->shown >= l->limit;
}

static void
ll_finish (const struct ll *l)
{
    char start[64];

    ll_time (l->start, l->begins, 0, start, sizeof start);
    if (l->json) {
        if (l->rows) {
            printf ("\n   ]");
            if (l->begins != LL_NOTIME) {
                printf (",\n   ");
                ll_json ("start", start, "");
            }
            putchar ('\n');
        }
        puts ("}");
    } else if (!l->rows)
        printf ("%s has no entries\n", l->name);
    else if (l->begins != LL_NOTIME)
        printf ("\n%s begins %s\n", l->name, start);
}

/* A point in time, in seconds since 1970. -1: S is none. */
static int
ll_parse_time (const char *s, int64_t *out)
{
    static const char *const layouts[] = { "%Y%m%d%H%M%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M",
                                           "%Y-%m-%d", "%H:%M:%S", "%H:%M" };
    time_t now = time (NULL);
    struct tm today, tm;

    localtime_r (&now, &today);
    today.tm_isdst = -1;
    if (!strcmp (s, "now")) {
        *out = now;
        return 0;
    }
    today.tm_sec = today.tm_min = today.tm_hour = 0;
    tm = today;
    if (!strcmp (s, "yesterday"))
        tm.tm_mday--;
    else if (!strcmp (s, "tomorrow"))
        tm.tm_mday++;
    else if (strcmp (s, "today")) {
        size_t i;
        for (i = 0; i < sizeof layouts / sizeof *layouts; i++) {
            tm = today;
            const char *end = strptime (s, layouts[i], &tm);
            if (end && !*end)
                break;
        }
        if (i == sizeof layouts / sizeof *layouts)
            return -1;
        tm.tm_isdst = -1;
    }
    *out = mktime (&tm);
    return 0;
}

/* The options that last and lastb share. 0: go on with the source, whose name
   is in *FILE if one was given. 1: *RC is the status. */
static int
ll_options (struct ll *l, bos_getopt *g, const char *name, WORD_LIST *list, const char **file, int *rc)
{
    enum { O_FORMAT = BOS_OPT_FIRST, O_HELP, O_VERSION };
    static const struct bos_longopt longopts[] = {
        { "hostlast", BOS_NO_ARG, 'a' }, { "dns", BOS_NO_ARG, 'd' }, { "file", BOS_REQ_ARG, 'f' },
        { "fullnames", BOS_NO_ARG, 'w' },
        { "fulltimes", BOS_NO_ARG, 'F' }, { "ip", BOS_NO_ARG, 'i' }, { "json", BOS_NO_ARG, 'j' },
        { "limit", BOS_REQ_ARG, 'n' }, { "present", BOS_REQ_ARG, 'p' }, { "nohostname", BOS_NO_ARG, 'R' },
        { "service", BOS_NO_ARG, 'S' }, { "since", BOS_REQ_ARG, 's' }, { "until", BOS_REQ_ARG, 't' },
        { "system", BOS_NO_ARG, 'x' },
        { "time-format", BOS_REQ_ARG, O_FORMAT }, { "help", BOS_NO_ARG, O_HELP },
        { "version", BOS_NO_ARG, O_VERSION }, { NULL, 0, 0 }
    };
    int c;

    memset (l, 0, sizeof *l);
    l->format = LL_SHORT;
    l->begins = LL_FULL;
    *rc = EXECUTION_FAILURE;
    bos_getopt_init (g, name, "0123456789adf:Fijn:p:RSs:t:wx", longopts, list);
    while ((c = bos_getopt_next (g)) != -1) {
        int64_t *when = c == 's' ? &l->since : c == 't' ? &l->until : &l->present;
        switch (c) {
        case '0': case '1': case '2': case '3': case '4':
        case '5': case '6': case '7': case '8': case '9':
            l->limit = l->limit * 10 + c - '0';
            break;
        case 'a': l->hostlast = 1; break;
        case 'd': l->dns = 1; break;
        case 'f': *file = g->optarg; break;
        case 'F': l->format = LL_FULL; break;
        case 'i': l->ip = 1; break;
        case 'j': l->json = 1; break;
        case 'n': l->limit = strtoul (g->optarg, NULL, 10); break;
        case 'R': l->nohost = 1; break;
        case 'S': l->service = 1; break;
        case 's': case 't': case 'p':
            if (ll_parse_time (g->optarg, when) < 0) {
                fprintf (stderr, "Invalid time value '%s'\n", g->optarg);
                return 1;
            }
            *(c == 's' ? &l->has_since : c == 't' ? &l->has_until : &l->has_present) = *when != 0;
            break;
        case 'w': l->wide = 1; break;
        case 'x': l->system = 1; break;
        case O_FORMAT: {
            int i = 0;
            while (i < 4 && strcmp (g->optarg, ll_formats[i]))
                i++;
            if (i == 4) {
                fprintf (stderr, "Invalid time format '%s'\n", g->optarg);
                return 1;
            }
            l->format = l->begins = i;
            break;
        }
        case O_HELP: bos_gnu_help (name); *rc = EXECUTION_SUCCESS; return 1;
        case O_VERSION: puts ("wtmpdb 0.73.0"); *rc = EXECUTION_SUCCESS; return 1;
        default: return 1;
        }
    }
    const char *conflict = l->nohost && l->hostlast ? "a and -R" :
                           l->nohost && l->dns ? "d and -R" :
                           l->nohost && l->ip ? "i and -R" :
                           l->dns && l->ip ? "d and -i" : NULL;
    if (conflict) {
        fprintf (stderr, "The options -%s cannot be used together.\n", conflict);
        return 1;
    }
    l->match = g->operands;
    return 0;
}

/* The records of a utmp(5) file such as /var/log/wtmp, newest first. FAILED:
   each stands for itself, as in btmp. */
struct ll_line_end { char line[33]; uint64_t when; };

static int
ll_records (struct ll *l, int fd, int failed)
{
    struct ll_line_end *ends = NULL;
    size_t count = 0, room = 0;
    struct utmp block[64];
    struct stat st;
    uint64_t down = 0;
    int has_down = 0, stop = 0;

    if (fstat (fd, &st) < 0)
        return -1;
    for (off_t left = st.st_size / (off_t) sizeof *block; left > 0 && !stop && !interrupt_state;) {
        int n = left < 64 ? (int) left : 64;
        ssize_t got = pread (fd, block, (size_t) n * sizeof *block, (left - n) * (off_t) sizeof *block);
        if (got < 0) {
            free (ends);
            return -1;
        }
        left -= n;
        if (got < (ssize_t) ((size_t) n * sizeof *block))
            continue;                       /* cut off meanwhile */
        while (n-- > 0 && !stop) {
            const struct utmp *u = &block[n];
            char user[sizeof u->ut_user + 1], line[33], host[sizeof u->ut_host + 1];
            snprintf (user, sizeof user, "%.*s", (int) sizeof u->ut_user, u->ut_user);
            snprintf (line, sizeof line, "%.*s", (int) sizeof u->ut_line, u->ut_line);
            snprintf (host, sizeof host, "%.*s", (int) sizeof u->ut_host, u->ut_host);
            struct ll_row row = { .type = LL_USER, .open = 1, .user = user, .tty = line, .host = host,
                                  .service = "", .login = (uint64_t) (uint32_t) u->ut_tv.tv_sec * 1000000 };
            if (failed) {
                row.open = 0;
                row.logout = row.login;
                stop = ll_take (l, &row);
            } else if (u->ut_type == BOOT_TIME) {
                row.type = LL_BOOT;
                row.user = "reboot";
                row.open = !has_down;
                row.logout = down;
                stop = ll_take (l, &row);
                has_down = 0;
                count = 0;
            } else if (u->ut_type == RUN_LVL && !strcmp (user, "shutdown")) {
                has_down = 1;
                down = row.login;
                count = 0;
            } else if ((u->ut_type == USER_PROCESS || u->ut_type == DEAD_PROCESS) && *line) {
                /* it ends with the next record of its line, or with the system */
                size_t i = 0;
                while (i < count && strcmp (ends[i].line, line))
                    i++;
                if (u->ut_type == USER_PROCESS && *user) {
                    row.open = i == count && !has_down;
                    row.logout = i < count ? ends[i].when : down;
                    stop = ll_take (l, &row);
                }
                if (i == count) {
                    if (count == room) {
                        /* A corrupt log can contain a different tty in every row. */
                        if (room >= 65536) {
                            free (ends);
                            errno = EOVERFLOW;
                            return -1;
                        }
                        room = room ? room * 2 : 16;
                        struct ll_line_end *more = realloc (ends, room * sizeof *ends);
                        if (!more) { free (ends); errno = ENOMEM; return -1; }
                        ends = more;
                    }
                    strcpy (ends[count++].line, line);
                }
                ends[i].when = row.login;
            }
        }
    }
    free (ends);
    return 0;
}

#endif
