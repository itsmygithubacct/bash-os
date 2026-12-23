/* SPDX-License-Identifier: MIT */
/* logger — write messages to the system log. Written for bash-os from the
   manual page, RFC 3164, RFC 5424, RFC 6587 and the observed behaviour of
   the logger of util-linux 2.41. */
#include <config.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/un.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <pwd.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "utility-signal.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "bos-gnu-help.h"
#include "gai-text.h"

enum { LG_LOCAL, LG_3164, LG_5424 };

struct lg_element { char *id, *params; struct lg_element *next; };

static struct {
    const char *prog;
    char *tag, *msgid, *server, *port, *socket_name;
    int priority, form, silent_time, silent_host, no_quality, given_form;
    int no_act, copy, skip_empty, prefix, octets, udp, tcp, stream, fd;
    long id;                            /* 0: none */
    size_t most;
    struct lg_element *elements;
    char host[HOST_NAME_MAX + 1];
} lg;

static void
lg_say (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fprintf (stderr, "%s: ", lg.prog);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputc ('\n', stderr);
}

/* ---- priorities ---- */

static const struct { const char *name; int value; } lg_levels[] = {
    { "alert", 1 }, { "crit", 2 }, { "debug", 7 }, { "emerg", 0 }, { "err", 3 }, { "error", 3 }, { "info", 6 },
    { "none", 16 }, { "notice", 5 }, { "panic", 0 }, { "warn", 4 }, { "warning", 4 }, { NULL, 0 }
}, lg_facilities[] = {
    { "auth", 4 }, { "authpriv", 10 }, { "cron", 9 }, { "daemon", 3 }, { "ftp", 11 }, { "kern", 0 }, { "lpr", 6 },
    { "mail", 2 }, { "news", 7 }, { "security", 4 }, { "syslog", 5 }, { "user", 1 }, { "uucp", 8 }, { "local0", 16 },
    { "local1", 17 }, { "local2", 18 }, { "local3", 19 }, { "local4", 20 }, { "local5", 21 }, { "local6", 22 },
    { "local7", 23 }, { NULL, 0 }
};

static int
lg_priority (const char *text)
{
    const char *dot = strchr (text, '.'), *level = dot ? dot + 1 : text;
    int facility = 1, i;
    if (dot) {
        size_t n = dot - text;
        for (i = 0; lg_facilities[i].name; i++)
            if (strlen (lg_facilities[i].name) == n && !strncasecmp (lg_facilities[i].name, text, n))
                break;
        if (!lg_facilities[i].name) {
            lg_say ("unknown facility name: %.*s", (int) n, text);
            return -1;
        }
        /* Only the kernel writes with its facility. */
        facility = lg_facilities[i].value ? lg_facilities[i].value : 1;
    }
    for (i = 0; lg_levels[i].name; i++)
        if (!strcasecmp (lg_levels[i].name, level))
            return facility << 3 | lg_levels[i].value;
    lg_say ("unknown priority name: %s", level);
    return -1;
}

/* ---- where messages go ---- */

static int
lg_unix_socket (const char *name, int loud)
{
    struct sockaddr_un at = { .sun_family = AF_UNIX };
    int fd = -1;
    if (strlen (name) >= sizeof at.sun_path) {
        lg_say ("openlog %s: pathname too long", name);
        return -2;
    }
    strcpy (at.sun_path, name);
    for (int stream = 0; stream < 2; stream++) {
        if ((stream && lg.udp) || (!stream && lg.tcp))
            continue;
        fd = socket (AF_UNIX, (stream ? SOCK_STREAM : SOCK_DGRAM) | SOCK_CLOEXEC, 0);
        if (fd < 0)
            continue;
        if (!connect (fd, (struct sockaddr *) &at, sizeof at)) {
            lg.stream = stream;
            return fd;
        }
        int error = errno;
        close (fd);
        errno = error;
        fd = -1;
    }
    if (loud) {
        lg_say ("socket %s: %s", name, strerror (errno));
        return -2;
    }
    return -1;
}

static int
lg_net_socket (void)
{
    const char *port = lg.port;
    for (int stream = 0; stream < 2; stream++) {
        if ((stream && lg.udp) || (!stream && lg.tcp))
            continue;
        struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = stream ? SOCK_STREAM : SOCK_DGRAM }, *found, *a;
        if (!lg.port)
            port = stream ? "syslog-conn" : "syslog";
        int r = getaddrinfo (lg.server, port, &hints, &found);
        if (r && !lg.port)              /* without /etc/services */
            r = getaddrinfo (lg.server, stream ? "601" : "514", &hints, &found);
        if (r) {
            lg_say ("failed to resolve name %s port %s: %s", lg.server, port, bos_gai_text (r));
            return -2;
        }
        int fd = -1;
        for (a = found; a && fd < 0; a = a->ai_next) {
            fd = socket (a->ai_family, a->ai_socktype | SOCK_CLOEXEC, a->ai_protocol);
            if (fd >= 0 && connect (fd, a->ai_addr, a->ai_addrlen)) {
                close (fd);
                fd = -1;
            }
        }
        freeaddrinfo (found);
        if (fd >= 0) {
            lg.stream = stream;
            return fd;
        }
    }
    lg_say ("failed to connect to %s port %s", lg.server, port);
    return -2;
}

/* ---- one message ---- */

/* The part before the text; made anew for each message. */
static char *
lg_header (void)
{
    static const char months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    struct timeval now;
    struct tm at;
    char id[32] = "", *head = NULL;
    size_t room = 0;
    FILE *out = open_memstream (&head, &room);
    if (!out)
        return NULL;
    gettimeofday (&now, NULL);
    localtime_r (&now.tv_sec, &at);
    if (lg.form != LG_5424) {
        if (lg.id)
            snprintf (id, sizeof id, "[%ld]", lg.id);
        fprintf (out, "<%d>%.3s %2d %02d:%02d:%02d ", lg.priority, months + 3 * at.tm_mon, at.tm_mday, at.tm_hour,
                 at.tm_min, at.tm_sec);
        if (lg.form == LG_3164)
            fprintf (out, "%.*s ", (int) strcspn (lg.host, "."), lg.host);
        fprintf (out, "%.200s%s: ", lg.tag, id);
        fclose (out);
        return head;
    }
    char when[64] = "-";
    if (!lg.silent_time) {
        long off = at.tm_gmtoff / 60, plus = off < 0 ? -off : off;
        size_t n = strftime (when, sizeof when, "%Y-%m-%dT%H:%M:%S", &at);
        snprintf (when + n, sizeof when - n, ".%06ld%c%02ld:%02ld", (long) now.tv_usec, off < 0 ? '-' : '+', plus / 60,
                  plus % 60);
    }
    if (lg.id)
        snprintf (id, sizeof id, "%ld", lg.id);
    fprintf (out, "<%d>1 %s %s %.48s %s %s ", lg.priority, when, lg.silent_host ? "-" : lg.host, lg.tag, lg.id ? id : "-",
             lg.msgid ? lg.msgid : "-");
    int any = 0, own = 0;
    for (struct lg_element *e = lg.elements; e; e = e->next) {
        if (!strcmp (e->id, "timeQuality"))
            own = 1;
        if (e->params) {
            fprintf (out, "[%s%s]", e->id, e->params);
            any = 1;
        }
    }
    if (!lg.no_quality && !lg.silent_time && !own) {
        struct timex clock = { 0 };
        int state = adjtimex (&clock);
        fprintf (out, "[timeQuality tzKnown=\"1\" isSynced=\"%d\"", state == TIME_OK);
        if (state == TIME_OK)
            fprintf (out, " syncAccuracy=\"%ld\"", clock.maxerror);
        fputc (']', out);
        any = 1;
    }
    fputs (any ? " " : "- ", out);
    fclose (out);
    return head;
}

static int
lg_send (const char *text, size_t n)
{
    char *head = lg_header (), *whole = NULL;
    size_t room = 0;
    if (!head) {
        lg_say ("%s", strerror (errno));
        return 1;
    }
    FILE *out = open_memstream (&whole, &room);
    if (n > lg.most)
        n = lg.most;
    if (lg.octets)
        fprintf (out, "%zu ", strlen (head) + n);
    fputs (head, out);
    fwrite (text, 1, n, out);
    fputc ('\n', out);
    fclose (out);
    free (head);
    if (!lg.no_act && lg.fd >= 0) {
        /* A new line ends a message only in a stream without counts. */
        size_t left = room - !(lg.stream && !lg.octets);
        const char *p = whole;
        while (left) {
            ssize_t sent = send (lg.fd, p, left, MSG_NOSIGNAL);
            if (sent < 0 && errno == EINTR && !bos_program_is_dead ())
                continue;
            if (sent < 0) {
                lg_say ("send message failed: %s", strerror (errno));
                break;
            }
            p += sent;
            left -= sent;
        }
    }
    if (lg.copy)
        fwrite (whole, 1, room, stderr);
    free (whole);
    return 0;
}

/* The words as one message, or more when they do not fit. */
static void
lg_send_words (char **words)
{
    char *text = xmalloc (lg.most + 1);
    size_t used = 0;
    for (; *words; words++) {
        size_t n = strlen (*words);
        if (used && used + n + 1 > lg.most) {
            lg_send (text, used);
            used = 0;
        }
        if (n > lg.most) {
            lg_send (*words, n);
            continue;
        }
        if (used)
            text[used++] = ' ';
        memcpy (text + used, *words, n);
        used += n;
    }
    if (used)
        lg_send (text, used);
    free (text);
}

static int
lg_fill (int fd, char *buffer, size_t size, size_t *at, size_t *n)
{
    ssize_t got;
    do
        got = read (fd, buffer, size);
    while (got < 0 && errno == EINTR && !bos_program_is_dead ());
    if (got <= 0)
        return EOF;
    *n = got;
    *at = 1;
    return (unsigned char) buffer[0];
}

/* Each line as a message. */
static void
lg_send_lines (int fd)
{
    char *text = xmalloc (lg.most + 1), buffer[8192];
    size_t used = 0, at = 0, n = 0;
    int usual = lg.priority, over = 0, start = 1;
#define LG_NEXT (at < n ? (unsigned char) buffer[at++] : lg_fill (fd, buffer, sizeof buffer, &at, &n))
    int c = LG_NEXT;
    while (c != EOF) {
        used = 0;
        if (start && lg.prefix && c == '<') {
            int number = 0;
            text[used++] = c;
            while (isdigit (c = LG_NEXT) && used < 4 && used < lg.most) {
                text[used++] = c;
                number = number * 10 + c - '0';
            }
            if (c == '>' && number <= 191) {
                lg.priority = number < 8 ? number | (usual & ~7) : number;
                used = 0;
                c = LG_NEXT;
            } else
                lg.priority = usual;
        }
        while (c != EOF && c != '\n' && used < lg.most) {
            text[used++] = c;
            c = LG_NEXT;
        }
        text[used] = '\0';
        if (used || !lg.skip_empty)
            lg_send (text, strlen (text));
        over = c != '\n';
        start = !over;
        if (over && c != EOF && !lg.most)
            c = LG_NEXT;
        if (c == '\n')
            c = LG_NEXT;
    }
#undef LG_NEXT
    free (text);
}

/* ---- the journal ---- */

static int
lg_journal (int fd)
{
    /* Lines are FIELD=VALUE; those of MESSAGE make one value of many lines. */
    FILE *in = fdopen (dup (fd), "r");
    char *line = NULL, *message = NULL, *data = NULL;
    size_t room = 0, size = 0, n_message = 0;
    ssize_t n;
    int fields = 0;
    if (!in)
        return 1;
    FILE *out = open_memstream (&data, &size);
    while ((n = getline (&line, &room, in)) > 0) {
        if (line[n - 1] == '\n')
            line[--n] = '\0';
        if (!n)
            continue;
        if (!strncmp (line, "MESSAGE=", 8)) {
            message = xrealloc (message, n_message + n);
            if (n_message)
                message[n_message++] = '\n';
            memcpy (message + n_message, line + 8, n - 8);
            n_message += n - 8;
            fields++;
            continue;
        }
        size_t name = strspn (line, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_");
        if (!name || line[name] != '=' || line[0] == '_' || isdigit ((unsigned char) line[0])) {
            fields = 0;
            break;
        }
        fprintf (out, "%s\n", line);
        fields++;
    }
    if (message) {
        fputs ("MESSAGE\n", out);
        for (int i = 0; i < 8; i++)
            fputc (i < (int) sizeof n_message ? n_message >> 8 * i & 0xff : 0, out);
        fwrite (message, 1, n_message, out);
        fputc ('\n', out);
    }
    fclose (out);
    fclose (in);
    free (line);
    free (message);
    struct sockaddr_un at = { .sun_family = AF_UNIX, .sun_path = "/run/systemd/journal/socket" };
    int to = socket (AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int good = fields && to >= 0 &&
        sendto (to, data, size, MSG_NOSIGNAL, (struct sockaddr *) &at, sizeof at) == (ssize_t) size;
    if (to >= 0)
        close (to);
    free (data);
    if (!good)
        lg_say ("journald entry could not be written");
    return !good;
}

/* ---- options ---- */

/* An identifier of RFC 5424: its own names need no number after an @. */
static int
lg_good_id (const char *id)
{
    const char *at = strchr (id, '@');
    if (!*id || strpbrk (id, " =]\""))
        return 0;
    if (!at)
        return !strcmp (id, "timeQuality") || !strcmp (id, "origin") || !strcmp (id, "meta");
    if (at == id || !at[1])
        return 0;
    for (const char *p = at + 1; *p; p++)
        if (!isdigit ((unsigned char) *p) && !(*p == '.' && isdigit ((unsigned char) p[1]) && p > at + 1))
            return 0;
    return 1;
}

/* NAME="VALUE", with \ before the characters that need it. */
static int
lg_good_param (const char *text)
{
    const char *eq = strchr (text, '=');
    if (!eq || eq == text || eq[1] != '"' || strcspn (text, " ]\"") < (size_t) (eq - text))
        return 0;
    for (const char *p = eq + 2; *p; p++) {
        if (*p == '\\' && p[1])
            p++;
        else if (*p == ']')
            return 0;
        else if (*p == '"')
            return !p[1];
    }
    return 0;
}

static int
lg_size (const char *text, size_t *out)
{
    static const char units[] = "KMGTPE";
    char *end = (char *) text;
    double n = 0, by = 1;
    if (isdigit ((unsigned char) *text)) {
        n = strncasecmp (text, "0x", 2) ? strtod (text, &end) : (double) strtoull (text, &end, 16);
        const char *unit = *end ? strchr (units, toupper ((unsigned char) *end)) : NULL;
        if (unit) {
            int decimal = end[1] == 'B' && !end[2];
            for (int i = 0; i <= unit - units; i++)
                by *= decimal ? 1000 : 1024;
            end += !strcmp (end + 1, "iB") ? 3 : decimal ? 2 : 1;
        }
    }
    if (end == text || *end) {
        lg_say ("failed to parse message size: '%s': %s", text, strerror (EINVAL));
        return -1;
    }
    /* No entry is longer than this. */
    *out = n * by > 1 << 26 ? 1 << 26 : n * by;
    return 0;
}

enum { LG_ID = BOS_OPT_FIRST, LG_NO_ACT, LG_OCTETS, LG_PREFIX, LG_RFC3164, LG_RFC5424, LG_SD_ID, LG_SD_PARAM, LG_MSGID,
       LG_ERRORS, LG_JOURNAL };

static const struct bos_longopt lg_options[] = {
    { "id", BOS_OPT_ARG, LG_ID }, { "stderr", BOS_NO_ARG, 's' }, { "file", BOS_REQ_ARG, 'f' },
    { "no-act", BOS_NO_ARG, LG_NO_ACT }, { "priority", BOS_REQ_ARG, 'p' }, { "tag", BOS_REQ_ARG, 't' },
    { "socket", BOS_REQ_ARG, 'u' }, { "socket-errors", BOS_OPT_ARG, LG_ERRORS }, { "udp", BOS_NO_ARG, 'd' },
    { "tcp", BOS_NO_ARG, 'T' }, { "server", BOS_REQ_ARG, 'n' }, { "port", BOS_REQ_ARG, 'P' },
    { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { "octet-count", BOS_NO_ARG, LG_OCTETS },
    { "prio-prefix", BOS_NO_ARG, LG_PREFIX }, { "rfc3164", BOS_NO_ARG, LG_RFC3164 },
    { "rfc5424", BOS_OPT_ARG, LG_RFC5424 }, { "size", BOS_REQ_ARG, 'S' }, { "msgid", BOS_REQ_ARG, LG_MSGID },
    { "skip-empty", BOS_NO_ARG, 'e' }, { "sd-id", BOS_REQ_ARG, LG_SD_ID }, { "sd-param", BOS_REQ_ARG, LG_SD_PARAM },
    { "journald", BOS_OPT_ARG, LG_JOURNAL }, { NULL, 0, 0 }
};

static int
lg_open (const char *name)
{
    return open (name, O_RDONLY | O_CLOEXEC);
}

int
logger_builtin (WORD_LIST *list)
{
    bos_getopt g;
    struct lg_element *last = NULL;
    int c, rc = 1, in = -1, journal = 0;
    int errors = access ("/run/systemd/system", F_OK) == 0;     /* told by themselves there */
    const char *id = NULL;

    memset (&lg, 0, sizeof lg);
    lg.prog = bos_shim_prog_name ("logger");
    lg.priority = 13;
    lg.fd = -1;
    lg.most = 1024;
    if (gethostname (lg.host, sizeof lg.host))
        strcpy (lg.host, "-");
    bos_getopt_init (&g, lg.prog, "ef:ip:S:st:u:dTn:P:Vh", lg_options, list);
    while ((c = bos_getopt_next (&g)) != -1)
        switch (c) {
        case 'e': lg.skip_empty = 1; break;
        case 'f':
            if (in >= 0)
                close (in);
            in = lg_open (g.optarg);
            if (in < 0) {
                lg_say ("file %s: %s", g.optarg, strerror (errno));
                goto done;
            }
            break;
        case 'i': lg.id = getpid (); break;
        case LG_ID:
            lg.id = getpid ();
            if (g.optarg) {
                char *end;
                id = g.optarg;
                errno = 0;
                lg.id = strtol (id, &end, 10);
                if (!errno && *id && !*end && lg.id < 0)
                    errno = ERANGE;
                if (!*id || *end || errno) {
                    lg_say ("failed to parse id: '%s'%s%s", id, errno ? ": " : "", errno ? strerror (errno) : "");
                    goto done;
                }
            }
            break;
        case 'p':
            lg.priority = lg_priority (g.optarg);
            if (lg.priority < 0)
                goto done;
            break;
        case 's': lg.copy = 1; break;
        case 't': lg.tag = (char *) g.optarg; break;
        case 'u': lg.socket_name = (char *) g.optarg; break;
        case 'S':
            if (lg_size (g.optarg, &lg.most))
                goto done;
            break;
        case 'd': lg.udp = 1; lg.tcp = 0; break;
        case 'T': lg.tcp = 1; lg.udp = 0; break;
        case 'n': lg.server = (char *) g.optarg; break;
        case 'P': lg.port = (char *) g.optarg; break;
        case LG_OCTETS: lg.octets = 1; break;
        case LG_PREFIX: lg.prefix = 1; break;
        case LG_NO_ACT: lg.no_act = 1; break;
        case LG_RFC3164: lg.form = LG_3164; lg.given_form = 1; break;
        case LG_RFC5424:
            lg.form = LG_5424;
            lg.given_form = 1;
            for (const char *p = g.optarg; p && *p;) {
                size_t n = strcspn (p, ",");
                if (n == 6 && !strncmp (p, "notime", n))
                    lg.silent_time = lg.no_quality = 1;
                else if (n == 4 && !strncmp (p, "notq", n))
                    lg.no_quality = 1;
                else if (n == 6 && !strncmp (p, "nohost", n))
                    lg.silent_host = 1;
                else
                    lg_say ("ignoring unknown option argument: %.*s", (int) n, p);
                p += n + (p[n] == ',');
            }
            break;
        case LG_MSGID:
            if (strchr (g.optarg, ' ')) {
                lg_say ("--msgid cannot contain space");
                goto done;
            }
            lg.msgid = (char *) g.optarg;
            break;
        case LG_SD_ID:
            if (!lg_good_id (g.optarg)) {
                lg_say ("invalid structured data ID: '%s'", g.optarg);
                goto done;
            }
            for (struct lg_element *e = lg.elements; e; e = e->next)
                if (!strcmp (e->id, g.optarg)) {
                    lg_say ("structured data ID '%s' is not unique", g.optarg);
                    goto done;
                }
            {
                struct lg_element *e = xmalloc (sizeof *e);
                e->id = (char *) g.optarg;
                e->params = NULL;
                e->next = NULL;
                *(last ? &last->next : &lg.elements) = e;
                last = e;
            }
            break;
        case LG_SD_PARAM: {
            if (!lg_good_param (g.optarg)) {
                lg_say ("invalid structured data parameter: '%s'", g.optarg);
                goto done;
            }
            if (!last) {
                lg_say ("--sd-id was not specified for --sd-param %s", g.optarg);
                goto done;
            }
            size_t used = last->params ? strlen (last->params) : 0;
            last->params = xrealloc (last->params, used + strlen (g.optarg) + 2);
            sprintf (last->params + used, " %s", g.optarg);
            break;
        }
        case LG_ERRORS:
            if (!g.optarg || !strcmp (g.optarg, "on"))
                errors = 1;
            else if (!strcmp (g.optarg, "off"))
                errors = -1;
            else if (strcmp (g.optarg, "auto"))
                lg_say ("invalid argument: %s: using automatic errors", g.optarg);
            break;
        case LG_JOURNAL:
            journal = 1;
            if (g.optarg) {
                if (in >= 0)
                    close (in);
                in = lg_open (g.optarg);
                if (in < 0) {
                    lg_say ("cannot open %s: %s", g.optarg, strerror (errno));
                    goto done;
                }
            }
            break;
        case 'V':
            puts ("logger from util-linux 2.41.5");
            rc = 0;
            goto done;
        case 'h':
            if (!bos_gnu_help ("logger"))
                builtin_help ();
            rc = 0;
            goto done;
        default:
            goto done;
        }
    if (journal) {
        rc = lg_journal (in >= 0 ? in : STDIN_FILENO);
        goto done;
    }
    if (in >= 0 && g.noperands)
        lg_say ("--file <file> and <message> are mutually exclusive; file is ignored");
    if (!lg.tag) {
        struct passwd *who = getpwuid (geteuid ());
        const char *login = getlogin ();
        lg.tag = savestring (login && *login ? login : who ? who->pw_name : "<someone>");
    } else
        lg.tag = savestring (lg.tag);
    if (lg.server && !lg.given_form)
        lg.form = LG_5424;
    if (lg.server)
        lg.fd = lg_net_socket ();
    else
        lg.fd = lg_unix_socket (lg.socket_name ? lg.socket_name : "/dev/log",
                                errors > 0 || (!errors && (lg.no_act || lg.copy)));
    if (lg.fd != -2) {
        if (g.noperands)
            lg_send_words (g.operands);
        else
            lg_send_lines (in >= 0 ? in : STDIN_FILENO);
        rc = 0;
    }
    free (lg.tag);
done:
    if (lg.fd >= 0)
        close (lg.fd);
    if (in >= 0)
        close (in);
    while (lg.elements) {
        struct lg_element *next = lg.elements->next;
        free (lg.elements->params);
        free (lg.elements);
        lg.elements = next;
    }
    bos_getopt_free (&g);
    if (fflush (stdout) == EOF || ferror (stdout)) {
        lg_say ("write error: %s", strerror (errno));
        clearerr (stdout);
        rc = 1;
    }
    return rc;
}

char *logger_doc[] = {
    "Write a message to the system log.",
    "",
    "MESSAGE is written as one entry. Without it each line of standard input, or",
    "of the file of -f, is an entry.",
    "",
    "Options:",
    "  -p, --priority PRI    facility and level, as in mail.err; user.notice is usual",
    "  -t, --tag TAG         begin entries with TAG and not the login name",
    "  -i, --id[=ID]         add the process number, or ID",
    "  -s, --stderr          write the entry to standard error too",
    "  -f, --file FILE       read the entries from FILE",
    "  -e, --skip-empty      leave out empty lines",
    "      --prio-prefix     a line may begin with its priority, as in <11>",
    "  -S, --size SIZE       the most bytes of one entry; 1024 when not given",
    "      --no-act          do everything but write to the log",
    "  -u, --socket SOCKET   use this socket and not /dev/log",
    "      --socket-errors[=on|off|auto]",
    "                        say when the socket does not work",
    "  -n, --server HOST     send the entries to HOST over the network",
    "  -P, --port PORT       the port there",
    "  -T, --tcp             use only TCP",
    "  -d, --udp             use only UDP",
    "      --rfc3164         the older form of entries, with the host name",
    "      --rfc5424[=notime,notq,nohost]",
    "                        the newer form, without the named parts",
    "      --msgid ID        the kind of message, for --rfc5424",
    "      --sd-id ID        begin a data element, for --rfc5424",
    "      --sd-param DATA   add NAME=\"VALUE\" to that element",
    "      --octet-count     put the length before each entry",
    "      --journald[=FILE] write one entry of FIELD=VALUE lines to the journal",
    "  -V, --version         show the version",
    "  -h, --help            show this help",
    "",
    "Exit Status:",
    "0 when the entries were written or nothing listens to the log, 1 after an error.",
    (char *) NULL
};

struct builtin logger_struct = {
    "logger", logger_builtin, BUILTIN_ENABLED, logger_doc,
    "logger [OPTION]... [MESSAGE]...", 0
};
