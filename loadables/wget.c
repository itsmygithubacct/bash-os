/* SPDX-License-Identifier: MIT */
/* wget — fetch files over HTTP and HTTPS. Written for bash-os from the
   manual, the HTTP standards and the observed behaviour of Debian's wget.

   Everything after the options runs in one child process: its memory goes
   with it, and an interrupt or a closed pipe ends it as it would a program.
   Data is written as it arrives, so files may be of any size. HTTPS goes
   through the crypto builtin, which takes one request for a connection. */
#include <config.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/ioctl.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#include "loadables.h"
#include "child-wait.h"
#include "command-run.h"
#include "gnu-longopt.h"
#include "gnu-quote.h"
#include "md5-digest.h"
#include "shim-prog-name.h"

#define WG_AGENT "Wget/1.25.0"
#define WG_HEAD_MAX (1024 * 1024)

/* Exit statuses, as the manual lists them. */
enum { WG_OK, WG_GENERIC, WG_USAGE, WG_FILE, WG_NETWORK, WG_TLS, WG_AUTH, WG_PROTOCOL, WG_SERVER };

/* ---- options ---- */

typedef struct { char **v; int n; } wg_list;

static struct wg_options {
    int verbose, quiet, server_response, debug, show_progress, spider;
    int noclobber, resume, timestamping, if_modified, server_times, unlink_first;
    int force_dirs, no_dirs, host_dirs, protocol_dirs, content_disposition, content_on_error;
    int trust_names, adjust_extension, save_headers, ignore_length, cache, keepalive, cookies;
    int session_cookies, auth_first, check_certificate, use_proxy, netrc, background, random_wait;
    int retry_refused, retry_host, https_only, ipv4, ipv6, ask_password, report_bits, config;
    int gzip;
    long long tries, cut_dirs, max_redirect, quota, limit_rate, start_pos;
    double dns_timeout, connect_timeout, read_timeout, wait, waitretry;
    char *output, *logfile, *appendlog, *input, *base, *prefix, *user, *password, *http_user, *http_password;
    char *proxy_user, *proxy_password, *agent, *referer, *post_data, *post_file, *method, *body_data, *body_file;
    char *load_cookies, *save_cookies, *ca_certificate, *default_page, *progress, *restrict_names, *retry_on;
    char *bind_address, *http_proxy, *https_proxy, *no_proxy, *config_file, *prefer_family, *none;
    wg_list headers;
} wg;

enum wg_kind { WG_BOOL, WG_COUNT, WG_TIME, WG_BYTES, WG_TEXT, WG_LIST, WG_TIMEOUTS, WG_NOVERBOSE,
               WG_QUIET, WG_COMPRESS, WG_EXECUTE, WG_NOLETTER, WG_VERSION, WG_REFUSE, WG_SKIP, WG_SKIPARG };

/* Long name, its letter, what it takes and where that goes. The same names
   without `-' and `_' are the commands of a wgetrc file and of -e; a third
   name is one that only such files know. REFUSE stands for work that is not
   done here: better said than left out. SKIP changes nothing here. */
static const struct wg_option {
    const char *name;
    char letter;
    enum wg_kind kind;
    void *to;
    const char *rc;
} wg_options[] = {
    { "accept", 'A', WG_SKIPARG, NULL, NULL },
    { "accept-regex", 0, WG_SKIPARG, NULL, NULL },
    { "adjust-extension", 'E', WG_BOOL, &wg.adjust_extension, NULL },
    { "append-output", 'a', WG_TEXT, &wg.appendlog, NULL },
    { "ask-password", 0, WG_BOOL, &wg.ask_password, NULL },
    { "auth-no-challenge", 0, WG_BOOL, &wg.auth_first, NULL },
    { "background", 'b', WG_BOOL, &wg.background, NULL },
    { "backup-converted", 'K', WG_REFUSE, NULL, NULL },
    { "backups", 0, WG_REFUSE, NULL, NULL },
    { "base", 'B', WG_TEXT, &wg.base, NULL },
    { "bind-address", 0, WG_TEXT, &wg.bind_address, NULL },
    { "body-data", 0, WG_TEXT, &wg.body_data, NULL },
    { "body-file", 0, WG_TEXT, &wg.body_file, NULL },
    { "ca-certificate", 0, WG_TEXT, &wg.ca_certificate, NULL },
    { "ca-directory", 0, WG_REFUSE, NULL, NULL },
    { "cache", 0, WG_BOOL, &wg.cache, NULL },
    { "certificate", 0, WG_REFUSE, NULL, NULL },
    { "certificate-type", 0, WG_SKIPARG, NULL, NULL },
    { "check-certificate", 0, WG_BOOL, &wg.check_certificate, NULL },
    { "ciphers", 0, WG_REFUSE, NULL, NULL },
    { "clobber", 0, WG_NOLETTER, "c", NULL },
    { "compression", 0, WG_COMPRESS, NULL, NULL },
    { "config", 0, WG_TEXT, &wg.config_file, NULL },
    { "connect-timeout", 0, WG_TIME, &wg.connect_timeout, NULL },
    { "content-disposition", 0, WG_BOOL, &wg.content_disposition, NULL },
    { "content-on-error", 0, WG_BOOL, &wg.content_on_error, NULL },
    { "continue", 'c', WG_BOOL, &wg.resume, NULL },
    { "convert-file-only", 0, WG_REFUSE, NULL, NULL },
    { "convert-links", 'k', WG_REFUSE, NULL, NULL },
    { "cookies", 0, WG_BOOL, &wg.cookies, NULL },
    { "crl-file", 0, WG_REFUSE, NULL, NULL },
    { "cut-dirs", 0, WG_COUNT, &wg.cut_dirs, NULL },
    { "debug", 'd', WG_BOOL, &wg.debug, NULL },
    { "default-page", 0, WG_TEXT, &wg.default_page, NULL },
    { "delete-after", 0, WG_REFUSE, NULL, NULL },
    { "directories", 0, WG_NOLETTER, "d", NULL },
    { "directory-prefix", 'P', WG_TEXT, &wg.prefix, "dirprefix" },
    { "dns-cache", 0, WG_SKIP, NULL, NULL },
    { "dns-timeout", 0, WG_TIME, &wg.dns_timeout, NULL },
    { "domains", 'D', WG_SKIPARG, NULL, NULL },
    { "exclude-directories", 'X', WG_SKIPARG, NULL, NULL },
    { "exclude-domains", 0, WG_SKIPARG, NULL, NULL },
    { "execute", 'e', WG_EXECUTE, NULL, NULL },
    { "follow-ftp", 0, WG_SKIP, NULL, NULL },
    { "follow-tags", 0, WG_SKIPARG, NULL, NULL },
    { "force-directories", 'x', WG_BOOL, &wg.force_dirs, "dirstruct" },
    { "force-html", 'F', WG_REFUSE, NULL, NULL },
    { "ftp-password", 0, WG_SKIPARG, NULL, NULL },
    { "ftp-user", 0, WG_SKIPARG, NULL, NULL },
    { "glob", 0, WG_SKIP, NULL, NULL },
    { "header", 0, WG_LIST, &wg.headers, NULL },
    { "host-directories", 0, WG_NOLETTER, "H", "addhostdir" },
    { "hsts", 0, WG_SKIP, NULL, NULL },
    { "hsts-file", 0, WG_SKIPARG, NULL, NULL },
    { "http-keep-alive", 0, WG_BOOL, &wg.keepalive, NULL },
    { "http-password", 0, WG_TEXT, &wg.http_password, "http-passwd" },
    { "http-proxy", 0, WG_TEXT, &wg.http_proxy, "" },
    { "http-user", 0, WG_TEXT, &wg.http_user, NULL },
    { "https-only", 0, WG_BOOL, &wg.https_only, NULL },
    { "https-proxy", 0, WG_TEXT, &wg.https_proxy, "" },
    { "if-modified-since", 0, WG_BOOL, &wg.if_modified, NULL },
    { "ignore-case", 0, WG_SKIP, NULL, NULL },
    { "ignore-length", 0, WG_BOOL, &wg.ignore_length, NULL },
    { "ignore-tags", 0, WG_SKIPARG, NULL, NULL },
    { "include-directories", 'I', WG_SKIPARG, NULL, NULL },
    { "inet4-only", '4', WG_BOOL, &wg.ipv4, NULL },
    { "inet6-only", '6', WG_BOOL, &wg.ipv6, NULL },
    { "input-file", 'i', WG_TEXT, &wg.input, "input" },
    { "iri", 0, WG_SKIP, NULL, NULL },
    { "keep-session-cookies", 0, WG_BOOL, &wg.session_cookies, NULL },
    { "level", 'l', WG_SKIPARG, NULL, "reclevel" },
    { "limit-rate", 0, WG_BYTES, &wg.limit_rate, NULL },
    { "load-cookies", 0, WG_TEXT, &wg.load_cookies, NULL },
    { "local-encoding", 0, WG_SKIPARG, NULL, NULL },
    { "max-redirect", 0, WG_COUNT, &wg.max_redirect, NULL },
    { "method", 0, WG_TEXT, &wg.method, NULL },
    { "mirror", 'm', WG_REFUSE, NULL, NULL },
    { "netrc", 0, WG_BOOL, &wg.netrc, NULL },
    { "no", 'n', WG_NOLETTER, NULL, "" },
    { "no-config", 0, WG_BOOL, &wg.config, "" },
    { "no-proxy-for", 0, WG_TEXT, &wg.no_proxy, "no-proxy" },
    { "output-document", 'O', WG_TEXT, &wg.output, NULL },
    { "output-file", 'o', WG_TEXT, &wg.logfile, "logfile" },
    { "page-requisites", 'p', WG_REFUSE, NULL, NULL },
    { "parent", 0, WG_SKIP, NULL, NULL },
    { "passive-ftp", 0, WG_SKIP, NULL, NULL },
    { "password", 0, WG_TEXT, &wg.password, NULL },
    { "pinnedpubkey", 0, WG_REFUSE, NULL, NULL },
    { "post-data", 0, WG_TEXT, &wg.post_data, NULL },
    { "post-file", 0, WG_TEXT, &wg.post_file, NULL },
    { "prefer-family", 0, WG_TEXT, &wg.prefer_family, NULL },
    { "preserve-permissions", 0, WG_SKIP, NULL, NULL },
    { "private-key", 0, WG_REFUSE, NULL, NULL },
    { "private-key-type", 0, WG_SKIPARG, NULL, NULL },
    { "progress", 0, WG_TEXT, &wg.progress, NULL },
    { "protocol-directories", 0, WG_BOOL, &wg.protocol_dirs, NULL },
    { "proxy", 0, WG_BOOL, &wg.use_proxy, "use-proxy" },
    { "proxy-password", 0, WG_TEXT, &wg.proxy_password, "proxy-passwd" },
    { "proxy-user", 0, WG_TEXT, &wg.proxy_user, NULL },
    { "quiet", 'q', WG_QUIET, &wg.quiet, NULL },
    { "quota", 'Q', WG_BYTES, &wg.quota, NULL },
    { "random-wait", 0, WG_BOOL, &wg.random_wait, NULL },
    { "read-timeout", 0, WG_TIME, &wg.read_timeout, NULL },
    { "recursive", 'r', WG_REFUSE, NULL, NULL },
    { "referer", 0, WG_TEXT, &wg.referer, NULL },
    { "regex-type", 0, WG_SKIPARG, NULL, NULL },
    { "reject", 'R', WG_SKIPARG, NULL, NULL },
    { "reject-regex", 0, WG_SKIPARG, NULL, NULL },
    { "rejected-log", 0, WG_SKIPARG, NULL, NULL },
    { "relative", 'L', WG_SKIP, NULL, NULL },
    { "remote-encoding", 0, WG_SKIPARG, NULL, NULL },
    { "remove-listing", 0, WG_SKIP, NULL, NULL },
    { "report-speed", 0, WG_TEXT, &wg.none, NULL },
    { "restrict-file-names", 0, WG_TEXT, &wg.restrict_names, NULL },
    { "retr-symlinks", 0, WG_SKIP, NULL, NULL },
    { "retry-connrefused", 0, WG_BOOL, &wg.retry_refused, NULL },
    { "retry-on-host-error", 0, WG_BOOL, &wg.retry_host, NULL },
    { "retry-on-http-error", 0, WG_TEXT, &wg.retry_on, NULL },
    { "robots", 0, WG_SKIP, NULL, "robots" },
    { "save-cookies", 0, WG_TEXT, &wg.save_cookies, NULL },
    { "save-headers", 0, WG_BOOL, &wg.save_headers, NULL },
    { "secure-protocol", 0, WG_SKIPARG, NULL, NULL },
    { "server-response", 'S', WG_BOOL, &wg.server_response, NULL },
    { "show-progress", 0, WG_BOOL, &wg.show_progress, NULL },
    { "span-hosts", 'H', WG_SKIP, NULL, NULL },
    { "spider", 0, WG_BOOL, &wg.spider, NULL },
    { "start-pos", 0, WG_BYTES, &wg.start_pos, NULL },
    { "strict-comments", 0, WG_SKIP, NULL, NULL },
    { "timeout", 'T', WG_TIMEOUTS, NULL, NULL },
    { "timestamping", 'N', WG_BOOL, &wg.timestamping, NULL },
    { "tries", 't', WG_COUNT, &wg.tries, NULL },
    { "trust-server-names", 0, WG_BOOL, &wg.trust_names, NULL },
    { "unlink", 0, WG_BOOL, &wg.unlink_first, NULL },
    { "use-askpass", 0, WG_REFUSE, NULL, NULL },
    { "use-server-timestamps", 0, WG_BOOL, &wg.server_times, NULL },
    { "user", 0, WG_TEXT, &wg.user, NULL },
    { "user-agent", 'U', WG_TEXT, &wg.agent, NULL },
    { "verbose", 'v', WG_BOOL, &wg.verbose, NULL },
    { "wait", 'w', WG_TIME, &wg.wait, NULL },
    { "waitretry", 0, WG_TIME, &wg.waitretry, NULL },
    { "warc-file", 0, WG_REFUSE, NULL, NULL },
    { "xattr", 0, WG_SKIP, NULL, NULL },
};
#define WG_NOPTIONS ((int) (sizeof wg_options / sizeof wg_options[0]))

/* ---- memory, messages ---- */

static FILE *wg_log;            /* NULL: standard error */
static const char *wg_prog;

static void *
wg_need (void *p)
{
    if (!p) {
        builtin_error ("memory exhausted");
        fflush (stderr);
        _exit (WG_GENERIC);
    }
    return p;
}

static char *__attribute__ ((format (printf, 1, 2)))
wg_text (const char *fmt, ...)
{
    char *s = NULL;
    va_list ap;
    va_start (ap, fmt);
    int n = vasprintf (&s, fmt, ap);
    va_end (ap);
    return wg_need (n < 0 ? NULL : s);
}

static char *wg_dup (const char *s) { return wg_need (strdup (s)); }
static char *wg_ndup (const char *s, size_t n) { return wg_need (strndup (s, n)); }

static void
wg_vsay (const char *fmt, va_list ap)
{
    FILE *to = wg_log ? wg_log : stderr;
    vfprintf (to, fmt, ap);
    fflush (to);
}

/* Said always, unless --quiet, and only when verbose. */
static void __attribute__ ((format (printf, 1, 2)))
wg_put (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    wg_vsay (fmt, ap);
    va_end (ap);
}

static void __attribute__ ((format (printf, 1, 2)))
wg_say (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    if (!wg.quiet)
        wg_vsay (fmt, ap);
    va_end (ap);
}

static void __attribute__ ((format (printf, 1, 2)))
wg_tell (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    if (!wg.quiet && wg.verbose)
        wg_vsay (fmt, ap);
    va_end (ap);
}

static const char *
wg_now (void)
{
    static char text[32];
    time_t t = time (NULL);
    struct tm tm;
    strftime (text, sizeof text, "%Y-%m-%d %H:%M:%S", localtime_r (&t, &tm));
    return text;
}

static double
wg_clock (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return (double) t.tv_sec + (double) t.tv_nsec / 1e9;
}

static void
wg_sleep (double seconds)
{
    if (seconds <= 0)
        return;
    struct timespec t = { (time_t) seconds, (long) ((seconds - floor (seconds)) * 1e9) };
    while (nanosleep (&t, &t) < 0 && errno == EINTR)
        ;
}

/* 195K, 1.6M; below 1024 the plain number. */
static char *
wg_size (double n, int decimals)
{
    static const char units[] = "KMGTPE";
    if (n < 1024)
        return wg_text ("%.0f", n);
    int u = -1;
    while (n >= 1024 && units[u + 1]) {
        n /= 1024;
        u++;
    }
    return wg_text ("%.*f%c", decimals >= 0 ? decimals : n < 9.95 ? 1 : 0, n, units[u]);
}

static int
wg_digits (double n)
{
    return n >= 99.95 ? 0 : n >= 9.995 ? 1 : 2;
}

/* Bytes a second, scaled; the unit counts thousands of 1024. */
static double
wg_rate (double bytes, double seconds, int *unit)
{
    double r = bytes / (seconds > 1e-6 ? seconds : 1e-6);
    double step = 1024;
    if (wg.report_bits) {
        r *= 8;
        step = 1000;
    }
    for (*unit = 0; *unit < 3 && r >= step; ++*unit)
        r /= step;
    return r;
}

static char *
wg_speed (double bytes, double seconds)
{
    static const char *const names[] = { "B/s", "KB/s", "MB/s", "GB/s" };
    static const char *const bits[] = { "b/s", "Kb/s", "Mb/s", "Gb/s" };
    int u;
    double r = bytes > 0 ? wg_rate (bytes, seconds, &u) : (u = 0, 0.0);
    return wg_text ("%.*f %s", wg_digits (r), r, wg.report_bits ? bits[u] : names[u]);
}

static char *
wg_seconds (double s, const char *gap)
{
    long n = (long) (s + 0.5);
    if (n >= 100) {
        if (n < 100 * 60)
            return wg_text ("%ldm%s%lds", n / 60, gap, n % 60);
        n /= 60;
        if (n < 48 * 60)
            return wg_text ("%ldh%s%ldm", n / 60, gap, n % 60);
        return wg_text ("%ldd%s%ldh", n / 1440, gap, n % 1440 / 60);
    }
    return s >= 9.95 ? wg_text ("%lds", n) : s < 0.0005 ? wg_dup ("0s")
        : wg_text ("%.*fs", s >= 0.095 ? 1 : s >= 0.0095 ? 2 : 3, s);
}

/* ---- URLs ---- */

typedef struct {
    int https, port;
    char *host, *path;          /* the path as it is requested, with its query */
    char *user, *password;
} wg_url;

static int
wg_hex (int c)
{
    return c >= '0' && c <= '9' ? c - '0' : (c | 32) >= 'a' && (c | 32) <= 'f' ? (c | 32) - 'a' + 10 : -1;
}

static char *
wg_unescape (const char *s, size_t n)
{
    char *out = wg_need (malloc (n + 1)), *o = out;
    for (size_t i = 0; i < n; i++) {
        int hi, lo;
        if (s[i] == '%' && i + 2 < n && (hi = wg_hex (s[i + 1])) >= 0 && (lo = wg_hex (s[i + 2])) >= 0 && (hi || lo)) {
            *o++ = (char) (hi * 16 + lo);
            i += 2;
        } else
            *o++ = s[i];
    }
    *o = 0;
    return out;
}

/* What may not stand in a request line goes in as %XX. */
static char *
wg_escape (const char *s)
{
    char *out = wg_need (malloc (strlen (s) * 3 + 1)), *o = out;
    for (; *s; s++) {
        unsigned char c = (unsigned char) *s;
        int bad = c <= ' ' || c >= 0x7f || strchr ("\"<>\\^`{|}", c)
            || (c == '%' && (wg_hex (s[1]) < 0 || wg_hex (s[2]) < 0));
        if (bad)
            o += sprintf (o, "%%%02X", c);
        else
            *o++ = (char) c;
    }
    *o = 0;
    return out;
}

/* Take `.' and `..' out of the part of PATH before its query. */
static void
wg_plain_path (char *path)
{
    size_t end = strcspn (path, "?");
    char *query = wg_dup (path + end), *o = path;
    path[end] = 0;
    char *copy = wg_dup (path);
    for (char *p = copy; *p;) {
        size_t n = 1 + strcspn (p + 1, "/");
        int last = !p[n];
        if ((n == 2 && p[1] == '.') || (n == 3 && p[1] == '.' && p[2] == '.')) {
            if (n == 3)
                while (o > path && *--o != '/')
                    ;
            if (last)
                *o++ = '/';
        } else {
            memmove (o, p, n);
            o += n;
        }
        p += n;
    }
    *o = 0;
    if (o == path)
        *o++ = '/';
    strcpy (o, query);
    free (copy);
    free (query);
}

/* NULL and *WHY, or the parts of TEXT. */
static wg_url *
wg_parse_url (const char *text, const char **why)
{
    wg_url *u = wg_need (calloc (1, sizeof *u));
    if (!strncasecmp (text, "https://", 8))
        u->https = 1, text += 8;
    else if (!strncasecmp (text, "http://", 7))
        text += 7;
    else {
        *why = !strncasecmp (text, "ftp://", 6) || !strncasecmp (text, "ftps://", 7)
            ? "FTP is not supported; only HTTP and HTTPS are" : "Unsupported scheme";
        return NULL;
    }
    u->port = u->https ? 443 : 80;
    size_t n = strcspn (text, "/?#");
    char *place = wg_ndup (text, n), *host = place, *at = strrchr (place, '@');
    if (at) {
        *at = 0;
        host = at + 1;
        char *colon = strchr (place, ':');
        u->user = wg_unescape (place, colon ? (size_t) (colon - place) : strlen (place));
        if (colon)
            u->password = wg_unescape (colon + 1, strlen (colon + 1));
        if (!*u->user) {
            *why = "Invalid user name";
            return NULL;
        }
    }
    char *port = NULL;
    if (*host == '[') {
        char *close = strchr (host, ']');
        struct in6_addr a;
        if (close)
            *close = 0;
        if (!close || inet_pton (AF_INET6, ++host, &a) != 1 || (close[1] && close[1] != ':')) {
            *why = close ? "Invalid IPv6 numeric address" : "Unterminated IPv6 numeric address";
            return NULL;
        }
        if (close[1])
            port = close + 2;
    } else if ((port = strchr (host, ':')))
        *port++ = 0;
    if (port && *port) {
        char *end;
        long v = strspn (port, "0123456789") == strlen (port) ? strtol (port, &end, 10) : 0;
        if (v < 1 || v > 65535) {
            *why = "Bad port number";
            return NULL;
        }
        u->port = (int) v;
    }
    int bad = !*host;
    for (char *p = host; *p; p++) {
        unsigned char c = (unsigned char) *p;
        bad |= c <= ' ' || c == 0x7f || strchr ("#%\"<>\\^`{|}", c) != NULL;
        *p = (char) tolower (c);
    }
    if (bad) {
        *why = "Invalid host name";
        return NULL;
    }
    u->host = wg_dup (host);
    free (place);
    text += n;
    char *rest = wg_ndup (text, strcspn (text, "#"));
    char *full = wg_text ("%s%s", *rest == '/' ? "" : "/", rest);
    u->path = wg_escape (full);
    wg_plain_path (u->path);
    free (rest);
    free (full);
    return u;
}

/* HOST, HOST:PORT or [V6]:PORT; the port only where it says something. */
static char *
wg_place (const wg_url *u, int always)
{
    int six = strchr (u->host, ':') != NULL;
    char *host = wg_text (six ? "[%s]" : "%s", u->host);
    if (!always && u->port == (u->https ? 443 : 80))
        return host;
    return wg_text ("%s:%d", host, u->port);
}

static char *
wg_url_text (const wg_url *u, int hide)
{
    char *login = wg_dup ("");
    if (u->user) {
        char *user = wg_escape (u->user);
        login = u->password ? wg_text ("%s:%s@", user, hide ? "*password*" : wg_escape (u->password)) : wg_text ("%s@", user);
    }
    return wg_text ("%s://%s%s%s", u->https ? "https" : "http", login, wg_place (u, 0), u->path);
}

/* LINK as it stands in a page or a Location header of BASE. */
static char *
wg_resolve (const wg_url *base, const char *link)
{
    size_t n = strcspn (link, ":/?#");
    if (link[n] == ':' && n && isalpha ((unsigned char) *link))
        return wg_dup (link);
    char *root = wg_text ("%s://%s", base->https ? "https" : "http", wg_place (base, 0));
    if (link[0] == '/' && link[1] == '/')
        return wg_text ("%s:%s", base->https ? "https" : "http", link);
    if (*link == '/')
        return wg_text ("%s%s", root, link);
    size_t path = strcspn (base->path, "?");
    if (*link == '?' || !*link || *link == '#')
        return wg_text ("%s%.*s%s", root, (int) (*link == '?' ? path : strlen (base->path)), base->path, link);
    while (path && base->path[path - 1] != '/')
        path--;
    return wg_text ("%s%.*s%s", root, (int) path, base->path, link);
}

/* ---- file names ---- */

static int wg_windows, wg_case, wg_nocontrol, wg_ascii;

static void
wg_name_part (char **name, const char *part)
{
    char *out = wg_need (malloc (strlen (part) * 3 + 1)), *o = out;
    int utf8 = bos_quote_utf8 ();
    if (!strcmp (part, "..") || !strcmp (part, "."))
        part = !part[1] ? "%2E" : "%2E%2E";
    for (; *part; part++) {
        unsigned char c = (unsigned char) *part;
        if (c == '/' || (wg_windows && strchr ("\\|<>?:*\"", c))
            || (!wg_nocontrol && (c < 32 || c == 127 || (!utf8 && c >= 128 && c < 160)))
            || (wg_ascii && c >= 128))
            o += sprintf (o, "%%%02X", c);
        else
            *o++ = (char) (wg_case < 0 ? tolower (c) : wg_case > 0 ? toupper (c) : c);
    }
    *o = 0;
    char *whole = wg_text ("%s%s", *name, out);
    free (out);
    free (*name);
    *name = whole;
}

/* Where the document of U goes; NAMED is a name the server gave. */
static char *
wg_file_name (const wg_url *u, const char *named)
{
    char *name = wg_dup (wg.prefix ? wg.prefix : "");
    size_t n = strlen (name);
    while (n > 1 && name[n - 1] == '/')
        name[--n] = 0;
    if (*name && strcmp (name, "/"))
        name = wg_text ("%s/", name);
    size_t path = strcspn (u->path, "?"), file = path;
    while (file && u->path[file - 1] != '/')
        file--;
    if (wg.force_dirs && !wg.no_dirs) {
        if (wg.protocol_dirs)
            name = wg_text ("%s%s/", name, u->https ? "https" : "http");
        if (wg.host_dirs) {
            char *host = u->port == (u->https ? 443 : 80) ? wg_dup (u->host)
                : wg_text ("%s%c%d", u->host, wg_windows ? '+' : ':', u->port);
            name = wg_text ("%s%s/", name, host);
        }
        long long cut = wg.cut_dirs;
        for (size_t at = 1; at < file;) {
            size_t len = strcspn (u->path + at, "/");
            if (len && cut-- <= 0) {
                wg_name_part (&name, wg_unescape (u->path + at, len));
                name = wg_text ("%s/", name);
            }
            at += len + 1;
        }
    }
    if (named) {
        wg_name_part (&name, named);
        return name;
    }
    char *last = wg_unescape (u->path + file, path - file);
    wg_name_part (&name, *last ? last : wg.default_page ? wg.default_page : "index.html");
    if (u->path[path]) {
        name = wg_text ("%s%c", name, wg_windows ? '@' : '?');
        wg_name_part (&name, wg_unescape (u->path + path + 1, strlen (u->path + path + 1)));
    }
    return name;
}

static char *
wg_unused_name (char *name)
{
    struct stat st;
    if (lstat (name, &st) < 0 || S_ISDIR (st.st_mode))
        return name;
    for (unsigned i = 1;; i++) {
        char *other = wg_text ("%s.%u", name, i);
        if (lstat (other, &st) < 0)
            return other;
        free (other);
    }
}

/* Make the directories above NAME. */
static void
wg_make_dirs (char *name)
{
    for (char *p = strchr (name + (*name == '/'), '/'); p; p = strchr (p + 1, '/')) {
        *p = 0;
        if (mkdir (name, 0777) < 0 && errno != EEXIST && !strchr (p + 1, '/'))
            wg_say ("%s: %s\n", name, strerror (errno));
        *p = '/';
    }
}

/* ---- connections ---- */

static struct wg_connection {
    int in, out;                /* the same socket, or two pipes of the TLS child */
    pid_t tls;
    char *place;                /* what it leads to; NULL when closed */
    unsigned char *buf;
    size_t at, end;
    int error;                  /* of the last read: errno, or 0 at the end */
} wg_c = { -1, -1, 0, NULL, NULL, 0, 0, 0 };
#define WG_BUFFER 65536

/* Whether what came up to the end of a connection was cut off. TLS has a word
   for the end; without it anybody on the way can have ended it. The child
   knows: it has no more to give, so it ends by itself. */
static int
wg_cut_off (void)
{
    int status = 0;
    if (wg_c.tls <= 0)
        return 0;
    while (waitpid (wg_c.tls, &status, 0) < 0)
        if (errno != EINTR)
            return 0;
    wg_c.tls = 0;
    return status != 0;
}

/* The exit status of the TLS child, or 0. */
static int
wg_close (void)
{
    int status = 0;
    if (wg_c.out >= 0 && wg_c.out != wg_c.in)
        close (wg_c.out);
    if (wg_c.in >= 0)
        close (wg_c.in);
    if (wg_c.tls > 0) {
        /* A child that ended says why; one that still reads is not needed. */
        for (int i = 0; waitpid (wg_c.tls, &status, WNOHANG) == 0; i++) {
            if (i == 20)
                kill (wg_c.tls, SIGTERM);
            wg_sleep (0.001);
        }
    }
    wg_c.in = wg_c.out = -1;
    wg_c.tls = 0;
    free (wg_c.place);
    wg_c.place = NULL;
    wg_c.at = wg_c.end = 0;
    return WIFEXITED (status) ? WEXITSTATUS (status) : 0;
}

/* More data in the buffer: its length, 0 at the end, -1 for an error. */
static ssize_t
wg_fill (double timeout)
{
    if (wg_c.at < wg_c.end)
        return (ssize_t) (wg_c.end - wg_c.at);
    if (!wg_c.buf)
        wg_c.buf = wg_need (malloc (WG_BUFFER));
    wg_c.at = wg_c.end = 0;
    wg_c.error = 0;
    for (;;) {
        struct pollfd p = { wg_c.in, POLLIN, 0 };
        int r = poll (&p, 1, timeout > 0 ? (int) fmin (timeout * 1000 + 0.5, 2e9) : -1);
        if (r < 0 && errno == EINTR)
            continue;
        if (r == 0)
            errno = ETIMEDOUT;
        ssize_t n = r > 0 ? read (wg_c.in, wg_c.buf, WG_BUFFER) : -1;
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0)
            wg_c.error = errno;
        else
            wg_c.end = (size_t) n;
        return n;
    }
}

static int
wg_send (int fd, const char *data, size_t n)
{
    while (n) {
        ssize_t w = write (fd, data, n);
        if (w < 0 && errno == EINTR)
            continue;
        if (w <= 0)
            return -1;
        data += w;
        n -= (size_t) w;
    }
    return 0;
}

static const char *
wg_address (const struct sockaddr *sa)
{
    static char text[INET6_ADDRSTRLEN];
    if (sa->sa_family == AF_INET6)
        inet_ntop (AF_INET6, &((const struct sockaddr_in6 *) sa)->sin6_addr, text, sizeof text);
    else
        inet_ntop (AF_INET, &((const struct sockaddr_in *) sa)->sin_addr, text, sizeof text);
    return text;
}

static int
wg_connect_one (const struct addrinfo *a, int port)
{
    struct sockaddr_storage to;
    memcpy (&to, a->ai_addr, a->ai_addrlen);
    if (a->ai_family == AF_INET6)
        ((struct sockaddr_in6 *) &to)->sin6_port = htons ((uint16_t) port);
    else
        ((struct sockaddr_in *) &to)->sin_port = htons ((uint16_t) port);
    int fd = socket (a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    if (wg.bind_address) {
        struct addrinfo hints = { 0 }, *from = NULL;
        hints.ai_family = a->ai_family;
        hints.ai_socktype = SOCK_STREAM;
        if (!getaddrinfo (wg.bind_address, NULL, &hints, &from)) {
            int bad = bind (fd, from->ai_addr, from->ai_addrlen);
            freeaddrinfo (from);
            if (bad < 0)
                goto fail;
        }
    }
    int flags = fcntl (fd, F_GETFL);
    fcntl (fd, F_SETFL, flags | O_NONBLOCK);
    if (connect (fd, (struct sockaddr *) &to, a->ai_addrlen) < 0) {
        if (errno != EINPROGRESS)
            goto fail;
        struct pollfd p = { fd, POLLOUT, 0 };
        int r;
        while ((r = poll (&p, 1, wg.connect_timeout > 0 ? (int) fmin (wg.connect_timeout * 1000 + 0.5, 2e9) : -1)) < 0
               && errno == EINTR)
            ;
        if (r == 0)
            errno = ETIMEDOUT;
        int error = 0;
        socklen_t len = sizeof error;
        if (r > 0 && !getsockopt (fd, SOL_SOCKET, SO_ERROR, &error, &len))
            errno = error;
        if (r <= 0 || error)
            goto fail;
    }
    fcntl (fd, F_SETFL, flags);
    return fd;
fail:;
    int saved = errno;
    close (fd);
    errno = saved;
    return -1;
}

enum { WG_CONNECTED, WG_NO_HOST, WG_REFUSED, WG_FAILED };

/* Connect to HOST; errno says why when it could not be reached. */
static int
wg_reach (const char *host, int port, int *fd)
{
    static char *known;
    static struct addrinfo *found;
    unsigned char raw[16];
    int numeric = inet_pton (AF_INET, host, raw) == 1 || inet_pton (AF_INET6, host, raw) == 1;

    if (!known || strcmp (known, host)) {
        struct addrinfo hints = { 0 };
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_family = wg.ipv4 ? AF_INET : wg.ipv6 ? AF_INET6 : AF_UNSPEC;
        if (!numeric)
            wg_tell ("Resolving %s (%s)... ", host, host);
        found = NULL;           /* the last list stays; this process is short */
        free (known);
        known = NULL;
        int r = getaddrinfo (host, NULL, &hints, &found);
        if (r) {
            /* The words of the C library that wget runs with. */
            const char *why = r == EAI_NONAME ? "Name or service not known"
                : r == EAI_AGAIN ? "Temporary failure in name resolution" : gai_strerror (r);
            wg_tell ("failed: %s.\n", why);
            wg_say ("%s: unable to resolve host address %s\n", wg_prog, bos_q (host));
            found = NULL;
            return WG_NO_HOST;
        }
        known = wg_dup (host);
        if (wg.prefer_family && *wg.prefer_family != 'n') {
            int first = !strcasecmp (wg.prefer_family, "IPv6") ? AF_INET6 : AF_INET;
            struct addrinfo *lists[2] = { NULL, NULL }, **tail[2] = { &lists[0], &lists[1] };
            for (struct addrinfo *a = found; a; a = a->ai_next) {
                int k = a->ai_family != first;
                *tail[k] = a;
                tail[k] = &a->ai_next;
            }
            *tail[1] = NULL;
            *tail[0] = lists[1];
            found = lists[0];
        }
        if (!numeric) {
            int n = 0;
            for (struct addrinfo *a = found; a; a = a->ai_next, n++)
                wg_tell (n == 3 ? ", ..." : n > 3 ? "" : n ? ", %s" : "%s", wg_address (a->ai_addr));
            wg_tell ("\n");
        }
    }
    int refused = 0, saved = EADDRNOTAVAIL;
    for (struct addrinfo *a = found; a; a = a->ai_next) {
        if (numeric)
            wg_tell (strchr (host, ':') ? "Connecting to [%s]:%d... " : "Connecting to %s:%d... ", host, port);
        else
            wg_tell ("Connecting to %s (%s)|%s|:%d... ", host, host, wg_address (a->ai_addr), port);
        *fd = wg_connect_one (a, port);
        if (*fd >= 0) {
            wg_tell ("connected.\n");
            return WG_CONNECTED;
        }
        saved = errno;
        refused |= errno == ECONNREFUSED;
        wg_say ("failed: %s.\n", errno == ETIMEDOUT ? "Connection timed out" : strerror (errno));
    }
    errno = saved;
    return refused ? WG_REFUSED : WG_FAILED;
}

/* TLS over the connected FD: the crypto builtin runs in a child that takes
   the request from a pipe and hands back what the server sends. */
static int
wg_start_tls (const wg_url *u, int fd)
{
    int to[2], from[2];
    if (pipe2 (to, O_CLOEXEC) < 0)
        return -1;
    if (pipe2 (from, O_CLOEXEC) < 0) {
        close (to[0]);
        close (to[1]);
        return -1;
    }
    pid_t pid = fork ();
    if (pid == 0) {
        char *place = wg_text ("%s:%d", u->host, u->port), number[16];
        /* Out of the way of the numbers that the child gets. */
        int in = fcntl (to[0], F_DUPFD, 10), out = fcntl (from[1], F_DUPFD, 10), net = fcntl (fd, F_DUPFD, 10);
        dup2 (in, 0);
        dup2 (out, 1);
        close (in);
        close (out);
        close (to[1]);
        close (from[0]);
        if (wg.quiet) {
            int null = open ("/dev/null", O_WRONLY);
            dup2 (null, 2);
        } else if (wg_log)
            dup2 (fileno (wg_log), 2);
        snprintf (number, sizeof number, "%d", net);
        char *argv[16];
        int n = 0;
        argv[n++] = "crypto";
        argv[n++] = "tls";
        argv[n++] = "connect";
        argv[n++] = "--curl-status";
        argv[n++] = "--max-request";
        argv[n++] = "0";
        argv[n++] = "--fd";
        argv[n++] = number;
        argv[n++] = place;
        argv[n++] = "-s";
        argv[n++] = u->host;
        if (wg.ca_certificate) {
            argv[n++] = "-c";
            argv[n++] = wg.ca_certificate;
        }
        if (!wg.check_certificate)
            argv[n++] = "-k";
        argv[n] = NULL;
        bos_prepare_child ();
        bos_run_builtin ("crypto", argv, NULL);
        fprintf (stderr, "%s: HTTPS needs the crypto builtin\n", wg_prog);
        fflush (stderr);
        _exit (127);
    }
    int saved = errno;
    close (fd);
    close (to[0]);
    close (from[1]);
    if (pid < 0) {
        close (to[1]);
        close (from[0]);
        errno = saved;
        return -1;
    }
    wg_c.tls = pid;
    wg_c.in = from[0];
    wg_c.out = to[1];
    return 0;
}

/* ---- headers ---- */

/* The value of the first header NAME after *AT, or NULL. */
static char *
wg_next_header (const char **at, const char *name)
{
    size_t n = strlen (name);
    for (const char *p = *at; p && (p = strchr (p, '\n')) && *++p;)
        if (!strncasecmp (p, name, n) && p[n] == ':') {
            *at = p;
            for (p += n + 1; *p == ' ' || *p == '\t'; p++)
                ;
            size_t len = strcspn (p, "\r\n");
            while (len && (p[len - 1] == ' ' || p[len - 1] == '\t'))
                len--;
            return wg_ndup (p, len);
        }
    return NULL;
}

static char *
wg_header (const char *head, const char *name)
{
    return wg_next_header (&head, name);
}

/* The time in an HTTP date, any of its three forms, or -1. */
static time_t
wg_parse_date (const char *s)
{
    static const char months[] = "janfebmaraprmayjunjulaugsepoctnovdec";
    int day = -1, month = -1, year = -1, h = -1, m = 0, sec = 0;
    while (*s) {
        if (isalpha ((unsigned char) *s)) {
            size_t n = strspn (s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz");
            for (int i = 0; n >= 3 && i < 12 && month < 0; i++)
                if (!strncasecmp (s, months + 3 * i, 3))
                    month = i;
            s += n;
        } else if (isdigit ((unsigned char) *s)) {
            char *end;
            long v = strtol (s, &end, 10);
            if (*end == ':' && h < 0) {
                if (sscanf (s, "%d:%d:%d", &h, &m, &sec) < 2)
                    return -1;
                end += strspn (end, "0123456789:");
            } else if (day < 0)
                day = (int) v;
            else if (year < 0 && v <= 9999)
                year = (int) (end - s > 2 ? v : v < 70 ? 2000 + v : 1900 + v);
            s = end;
        } else
            s++;
    }
    if (day < 1 || day > 31 || month < 0 || year < 1970 || h < 0 || h > 23 || m < 0 || m > 59 || sec < 0 || sec > 60)
        return -1;
    struct tm tm = { .tm_mday = day, .tm_mon = month, .tm_year = year - 1900, .tm_hour = h, .tm_min = m, .tm_sec = sec };
    return timegm (&tm);
}

/* ---- cookies ---- */

typedef struct wg_cookie {
    struct wg_cookie *next;
    char *domain, *path, *name, *value;
    int exact, secure, port;
    time_t until;               /* 0: until this run ends */
} wg_cookie;
static wg_cookie *wg_jar;

static void
wg_keep_cookie (wg_cookie *c)
{
    wg_cookie **p = &wg_jar;
    while (*p) {
        wg_cookie *old = *p;
        if (!strcasecmp (old->domain, c->domain) && !strcmp (old->path, c->path) && !strcmp (old->name, c->name)) {
            *p = old->next;
            free (old);
        } else
            p = &old->next;
    }
    *p = c;
}

static int
wg_in_domain (const char *host, const char *domain, int exact)
{
    size_t h = strlen (host), d = strlen (domain);
    unsigned char raw[16];
    if (!strcasecmp (host, domain))
        return 1;
    return !exact && h > d && host[h - d - 1] == '.' && !strcasecmp (host + h - d, domain)
        && inet_pton (AF_INET, host, raw) != 1;
}

static int
wg_in_path (const char *path, const char *prefix)
{
    size_t n = strlen (prefix);
    return !strncmp (path, prefix, n) && (!n || prefix[n - 1] == '/' || !path[n] || strchr ("/?", path[n]));
}

static void
wg_take_cookies (const wg_url *u, const char *head)
{
    char *line;
    while (wg.cookies && (line = wg_next_header (&head, "Set-Cookie"))) {
        wg_cookie *c = wg_need (calloc (1, sizeof *c));
        char *rest = line, *part = strsep (&rest, ";"), *eq = strchr (part, '=');
        if (!eq || eq == part)
            continue;
        *eq = 0;
        c->name = wg_dup (part);
        c->value = wg_dup (eq + 1);
        c->domain = wg_dup (u->host);
        c->exact = 1;
        size_t dir = strcspn (u->path, "?");
        while (dir > 1 && u->path[dir - 1] != '/')
            dir--;
        c->path = wg_ndup (u->path, dir);
        int aged = 0, refuse = 0;
        while ((part = strsep (&rest, ";"))) {
            part += strspn (part, " \t");
            char *v = strchr (part, '=');
            if (v)
                *v++ = 0;
            if (!strcasecmp (part, "secure"))
                c->secure = 1;
            else if (!v)
                continue;
            else if (!strcasecmp (part, "path") && *v == '/')
                c->path = wg_dup (v);
            else if (!strcasecmp (part, "domain") && *v) {
                v += *v == '.';
                /* Only its own domain, and none as wide as `com'. */
                refuse |= !wg_in_domain (u->host, v, 0) || (!strchr (v, '.') && strcasecmp (v, u->host));
                c->domain = wg_dup (v);
                c->exact = 0;
            } else if (!strcasecmp (part, "max-age")) {
                long long s = strtoll (v, NULL, 10);
                aged = 1;
                c->until = s <= 0 ? 1 : time (NULL) + (time_t) (s > 4000000000LL ? 4000000000LL : s);
            } else if (!strcasecmp (part, "expires") && !aged) {
                time_t t = wg_parse_date (v);
                c->until = t == -1 ? 0 : t < 1 ? 1 : t;
            }
        }
        if (!refuse)
            wg_keep_cookie (c);
    }
}

static char *
wg_cookie_line (const wg_url *u)
{
    char *line = NULL;
    time_t now = time (NULL);
    for (wg_cookie *c = wg_jar; c; c = c->next)
        if (wg_in_domain (u->host, c->domain, c->exact) && wg_in_path (u->path, c->path)
            && (!c->secure || u->https) && (!c->until || c->until > now) && (!c->port || c->port == u->port))
            line = line ? wg_text ("%s; %s=%s", line, c->name, c->value) : wg_text ("%s=%s", c->name, c->value);
    return line;
}

/* The cookie file format of Netscape: seven fields between tabs. */
static void
wg_load_cookies (const char *file)
{
    FILE *f = fopen (file, "r");
    char *line = NULL;
    size_t cap = 0;
    if (!f) {
        wg_say ("Cannot open cookies file %s: %s\n", bos_q (file), strerror (errno));
        return;
    }
    while (getline (&line, &cap, f) > 0) {
        char *rest = line, *field[7];
        int n = 0;
        line[strcspn (line, "\r\n")] = 0;
        if (*line == '#')
            continue;
        while (n < 7 && (field[n] = strsep (&rest, "\t")))
            n++;
        if (n < 7)
            continue;
        wg_cookie *c = wg_need (calloc (1, sizeof *c));
        char *port = strrchr (field[0], ':');
        if (port) {
            *port++ = 0;
            c->port = atoi (port);
        }
        c->domain = wg_dup (field[0] + (*field[0] == '.'));
        c->exact = strcasecmp (field[1], "TRUE");
        c->path = wg_dup (field[2]);
        c->secure = !strcasecmp (field[3], "TRUE");
        c->until = (time_t) strtoll (field[4], NULL, 10);
        c->name = wg_dup (field[5]);
        c->value = wg_dup (field[6]);
        wg_keep_cookie (c);
    }
    free (line);
    fclose (f);
}

static void
wg_save_cookies (const char *file, const wg_url *last)
{
    /* Cookies open doors: nobody else reads the file. */
    int fd = open (file, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    FILE *f = fd < 0 ? NULL : fdopen (fd, "w");
    if (!f) {
        wg_say ("Cannot open cookies file %s: %s\n", bos_q (file), strerror (errno));
        return;
    }
    fprintf (f, "# HTTP Cookie File\n# Generated by Wget on %s.\n# Edit at your own risk.\n\n", wg_now ());
    time_t now = time (NULL);
    for (wg_cookie *c = wg_jar; c; c = c->next) {
        if (c->until ? c->until <= now : !wg.session_cookies)
            continue;
        int port = c->port ? c->port : last && !strcmp (last->host, c->domain) && last->port != 80 && last->port != 443 ? last->port : 0;
        char *place = port ? wg_text ("%s:%d", c->domain, port) : wg_dup (c->domain);
        fprintf (f, "%s%s\t%s\t%s\t%s\t%lld\t%s\t%s\n", c->exact ? "" : ".", place, c->exact ? "FALSE" : "TRUE", c->path,
                 c->secure ? "TRUE" : "FALSE", (long long) c->until, c->name, c->value);
    }
    if (fclose (f) == EOF)
        wg_say ("Error writing to %s: %s\n", bos_q (file), strerror (errno));
}

/* ---- logins ---- */

static char *
wg_base64 (const char *s)
{
    static const char set[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t n = strlen (s);
    char *out = wg_need (malloc ((n + 2) / 3 * 4 + 1)), *o = out;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned) (unsigned char) s[i] << 16;
        if (i + 1 < n)
            v |= (unsigned) (unsigned char) s[i + 1] << 8;
        if (i + 2 < n)
            v |= (unsigned char) s[i + 2];
        *o++ = set[v >> 18];
        *o++ = set[v >> 12 & 63];
        *o++ = i + 1 < n ? set[v >> 6 & 63] : '=';
        *o++ = i + 2 < n ? set[v & 63] : '=';
    }
    *o = 0;
    return out;
}

/* The login for HOST in ~/.netrc. */
static void
wg_read_netrc (const char *host, char **user, char **password)
{
    const char *home = getenv ("HOME");
    FILE *f = home ? fopen (wg_text ("%s/.netrc", home), "r") : NULL;
    char word[512], value[512];
    int here = 0;
    while (f && fscanf (f, "%511s", word) == 1) {
        if (!strcmp (word, "default")) {
            if (*user)
                break;
            here = 1;
        } else if (!strcmp (word, "macdef")) {
            char *line = NULL;
            size_t cap = 0;
            while (getline (&line, &cap, f) > 1)
                ;
            free (line);
        } else if (fscanf (f, "%511s", value) != 1)
            break;
        else if (!strcmp (word, "machine")) {
            if (here)
                break;
            here = !strcasecmp (value, host);
        } else if (here && !strcmp (word, "login"))
            *user = wg_dup (value);
        else if (here && !strcmp (word, "password"))
            *password = wg_dup (value);
    }
    if (f)
        fclose (f);
}

static void
wg_find_login (const wg_url *u, char **user, char **password)
{
    *user = *password = NULL;
    if (u->user) {
        *user = u->user;
        *password = u->password;
    } else {
        *user = wg.http_user ? wg.http_user : wg.user;
        *password = wg.http_password ? wg.http_password : wg.password;
        if (!*user && wg.netrc)
            wg_read_netrc (u->host, user, password);
    }
    if (*user && !*password)
        *password = wg_dup ("");
}

/* ---- proxies ---- */

static const wg_url *
wg_proxy_for (const wg_url *u)
{
    if (!wg.use_proxy)
        return NULL;
    const char *skip = wg.no_proxy ? wg.no_proxy : getenv ("no_proxy");
    for (const char *p = skip; p && *p;) {
        p += strspn (p, ", \t");
        size_t n = strcspn (p, ", \t"), h = strlen (u->host);
        if (n && n <= h && !strncasecmp (u->host + h - n, p, n) && (n == h || *p == '.' || u->host[h - n - 1] == '.'))
            return NULL;
        if (n == 1 && *p == '*')
            return NULL;
        p += n;
    }
    const char *text = u->https ? (wg.https_proxy ? wg.https_proxy : getenv ("https_proxy"))
        : wg.http_proxy ? wg.http_proxy : getenv ("http_proxy");
    if (!text || !*text)
        return NULL;
    const char *why = NULL;
    if (!strstr (text, "://")) {
        wg_say ("Prepended http:// to '%s'\n", text);
        text = wg_text ("http://%s", text);
    }
    wg_url *proxy = wg_parse_url (text, &why);
    if (!proxy || proxy->https) {
        wg_say ("Error parsing proxy URL %s: %s.\n", text, why ? why : "Must be HTTP");
        fflush (stderr);
        _exit (WG_GENERIC);
    }
    return proxy;
}

static char *
wg_proxy_login (const wg_url *proxy)
{
    const char *user = wg.proxy_user ? wg.proxy_user : proxy->user;
    const char *password = wg.proxy_password ? wg.proxy_password : proxy->password;
    return user ? wg_text ("Proxy-Authorization: Basic %s\r\n", wg_base64 (wg_text ("%s:%s", user, password ? password : "")))
        : wg_dup ("");
}

/* The head of an answer, or NULL: *LEN is how much came of it. */
static char *
wg_read_head (size_t *len)
{
    char *head = NULL;
    *len = 0;
    for (;;) {
        ssize_t n = wg_fill (wg.read_timeout);
        if (n <= 0) {
            free (head);
            return NULL;
        }
        for (; wg_c.at < wg_c.end; wg_c.at++) {
            if (*len % 4096 == 0)
                head = wg_need (realloc (head, *len + 4097));
            head[(*len)++] = (char) wg_c.buf[wg_c.at];
            head[*len] = 0;
            size_t l = *len;
            int plain = l <= 5 && strncmp (head, "HTTP/", l);
            if (plain || l >= WG_HEAD_MAX) {
                /* Not HTTP: the caller gets back what was read. */
                wg_c.at++;
                *head = plain ? *head : 0;
                return head;
            }
            if (head[l - 1] == '\n' && l > 2 && (head[l - 2] == '\n' || (head[l - 2] == '\r' && head[l - 3] == '\n'))) {
                wg_c.at++;
                head[l - (head[l - 2] == '\r' ? 2 : 1)] = 0;
                return head;
            }
        }
    }
}

static int
wg_status (const char *head, char **reason)
{
    const char *p = strchr (head, ' ');
    int status = p ? atoi (p) : 0;
    if (p) {
        p += strspn (p, " ");
        p += strspn (p, "0123456789");
        p += strspn (p, " ");
    }
    *reason = p && *p && *p != '\r' && *p != '\n' ? wg_ndup (p, strcspn (p, "\r\n")) : NULL;
    return status >= 100 && status <= 999 ? status : -1;
}

/* Connect for a request to U. WG_CONNECTED, or what went wrong. */
static int
wg_open (const wg_url *u, const wg_url *proxy)
{
    const wg_url *next = proxy ? proxy : u;
    char *place = wg_place (next, 1);
    int fd;

    if (wg_c.place && !strcmp (wg_c.place, place)) {
        struct pollfd p = { wg_c.in, POLLIN, 0 };
        if (wg_c.at == wg_c.end && poll (&p, 1, 0) == 0) {
            wg_tell ("Reusing existing connection to %s.\n", place);
            return WG_CONNECTED;
        }
    }
    wg_close ();
    int r = wg_reach (next->host, next->port, &fd);
    if (r != WG_CONNECTED)
        return r;
    if (!u->https) {
        wg_c.in = wg_c.out = fd;
        wg_c.place = place;
        return r;
    }
    if (proxy) {
        /* The proxy joins us with the server, and TLS runs through it. */
        char *there = wg_place (u, 1), *reason;
        char *ask = wg_text ("CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n%s\r\n", there, there,
                             wg.agent ? wg.agent : WG_AGENT, wg_proxy_login (proxy));
        size_t len;
        wg_c.in = wg_c.out = fd;
        char *head = wg_send (fd, ask, strlen (ask)) < 0 ? NULL : wg_read_head (&len);
        int status = head ? wg_status (head, &reason) : -1;
        wg_c.in = wg_c.out = -1;
        if (status < 200 || status > 299) {
            wg_say ("Proxy tunneling failed: %s", status > 0 && reason ? reason : "no answer");
            wg_say ("Unable to establish SSL connection.\n");
            close (fd);
            errno = EPROTO;
            return WG_FAILED;
        }
        wg_c.at = wg_c.end = 0;
    }
    return wg_start_tls (u, fd) < 0 ? WG_FAILED : WG_CONNECTED;
}

/* ---- progress ---- */

static struct wg_progress {
    int show, bar, columns;
    long long dot_bytes;
    int row_dots, spacing;
    long long total, base, got;         /* TOTAL -1: not known */
    long long row_bytes, pending;       /* of the row and dot being filled */
    int dots;
    long long rows;                     /* finished rows of dots */
    double begin, row_begin, drawn;
    const char *name;
} wg_p;

static void
wg_row_label (void)
{
    wg_put ("\n%6lldK", wg_p.rows * wg_p.row_dots * wg_p.dot_bytes / 1024);
}

static void
wg_row_end (int last)
{
    double now = wg_clock (), spent = now - wg_p.row_begin;
    int u = 0;
    /* More may have come than this row shows. */
    long long done = last ? wg_p.base + wg_p.got : wg_p.rows * wg_p.row_dots * wg_p.dot_bytes;
    if (wg_p.total > 0)
        wg_put ("%3d%%", (int) (100.0 * (double) (done < wg_p.total ? done : wg_p.total) / (double) wg_p.total));
    double r = wg_p.row_bytes ? wg_rate ((double) wg_p.row_bytes, spent, &u) : 0;
    wg_put (" %4.*f%c", wg_digits (r), r, " KMG"[u]);
    if (last)
        wg_put ("=%s", wg_seconds (now - wg_p.begin, ""));
    else if (wg_p.total > 0 && wg_p.got)
        wg_put (" %s", wg_seconds ((double) (wg_p.total - done) * (now - wg_p.begin) / (double) wg_p.got, ""));
    wg_p.row_begin = now;
    wg_p.row_bytes = 0;
}

static void
wg_draw_bar (int last)
{
    double now = wg_clock (), spent = now - wg_p.begin;
    if (!last && now - wg_p.drawn < 0.2)
        return;
    wg_p.drawn = now;
    long long done = wg_p.base + wg_p.got;
    int width = wg_p.columns - 1 - 59, u = 0;
    char name[21], *size = wg_size ((double) done, done < 1024 ? 0 : 2), tail[32] = "", rate[32] = "  --.-KB/s";
    if (width < 5)
        width = 5;
    snprintf (name, sizeof name, "%-19.19s ", wg_p.name);
    wg_put ("\r%s", name);
    char *bar = wg_need (malloc ((size_t) width + 1));
    memset (bar, ' ', (size_t) width);
    bar[width] = 0;
    if (wg_p.total > 0) {
        int fill = (int) ((double) width * (double) (done < wg_p.total ? done : wg_p.total) / (double) wg_p.total);
        int old = (int) ((double) width * (double) wg_p.base / (double) wg_p.total);
        for (int i = 0; i < fill; i++)
            bar[i] = i < old ? '+' : i == fill - 1 ? '>' : '=';
        wg_put ("%3d%%[%s]", (int) (100.0 * (double) (done < wg_p.total ? done : wg_p.total) / (double) wg_p.total), bar);
    } else {
        int at = (int) (now * 5) % (2 * (width - 3) + 1);
        at = at > width - 3 ? 2 * (width - 3) - at : at;
        memcpy (bar + (at < 0 ? 0 : at), "<=>", 3);
        wg_put ("    [%s]", bar);
    }
    if (wg_p.got && spent > 0.001) {
        char *text = wg_speed ((double) wg_p.got, spent);
        wg_rate ((double) wg_p.got, spent, &u);
        text[strcspn (text, " ")] = 0;
        snprintf (rate, sizeof rate, "  %4s%s", text, (const char *[]) { "B/s ", "KB/s", "MB/s", "GB/s" }[u]);
    }
    if (last)
        snprintf (tail, sizeof tail, "    in %s", wg_seconds (spent, " "));
    else if (wg_p.total > 0 && wg_p.got && spent > 3)
        snprintf (tail, sizeof tail, "    eta %s", wg_seconds ((double) (wg_p.total - done) * spent / (double) wg_p.got, " "));
    wg_put (" %7s%s%-15s", size, rate, tail);
    free (bar);
    free (size);
}

static void
wg_progress_begin (const char *name, long long base, long long total)
{
    wg_p.name = name;
    wg_p.base = base;
    wg_p.total = total;
    wg_p.got = wg_p.row_bytes = wg_p.pending = wg_p.rows = 0;
    wg_p.dots = 0;
    wg_p.begin = wg_p.row_begin = wg_clock ();
    wg_p.drawn = 0;
    if (!wg_p.show)
        return;
    if (wg_p.bar) {
        struct winsize ws;
        FILE *to = wg_log ? wg_log : stderr;
        wg_p.columns = ioctl (fileno (to), TIOCGWINSZ, &ws) == 0 && ws.ws_col ? ws.ws_col : 80;
        wg_put ("\n");
        wg_draw_bar (0);
        return;
    }
    long long row = wg_p.dot_bytes * wg_p.row_dots;
    if (base) {
        wg_p.rows = base / row;
        if (wg_p.rows) {
            char *k = wg_text ("%lldK", wg_p.rows * row / 1024);
            wg_put ("\n%*s[ skipping %s ]", 8, "", k);
        }
        wg_row_label ();
        for (long long left = base % row; left >= wg_p.dot_bytes; left -= wg_p.dot_bytes)
            wg_put (wg_p.dots++ % wg_p.spacing ? "," : " ,");
        wg_p.pending = base % wg_p.dot_bytes;
    }
}

static void
wg_progress_add (long long n)
{
    wg_p.got += n;
    wg_p.row_bytes += n;
    if (!wg_p.show)
        return;
    if (wg_p.bar) {
        wg_draw_bar (0);
        return;
    }
    for (wg_p.pending += n; wg_p.pending >= wg_p.dot_bytes; wg_p.pending -= wg_p.dot_bytes) {
        if (!wg_p.dots)
            wg_row_label ();
        wg_put (wg_p.dots++ % wg_p.spacing ? "." : " .");
        if (wg_p.dots == wg_p.row_dots) {
            wg_p.rows++;
            wg_p.dots = 0;
            wg_row_end (0);
        }
    }
}

static double
wg_progress_end (void)
{
    double spent = wg_clock () - wg_p.begin;
    if (!wg_p.show)
        return spent;
    if (wg_p.bar)
        wg_draw_bar (1);
    else {
        if (!wg_p.dots)
            wg_row_label ();
        for (; wg_p.dots < wg_p.row_dots; wg_p.dots++)
            wg_put (wg_p.dots % wg_p.spacing ? " " : "  ");
        wg_row_end (1);
    }
    wg_put ("\n\n");
    return spent;
}

/* ---- the body of an answer ---- */

typedef struct {
    enum { WG_NONE, WG_LENGTH, WG_CHUNKED, WG_TO_END } form;
    long long left;             /* of the length or the chunk */
    int started;                /* a chunk came before */
    double timeout;
} wg_body;

static int
wg_line (char *line, size_t cap, double timeout)
{
    size_t n = 0;
    for (;;) {
        if (wg_fill (timeout) <= 0)
            return -1;
        char c = (char) wg_c.buf[wg_c.at++];
        if (c == '\n')
            break;
        if (n + 1 < cap)
            line[n++] = c;
    }
    line[n] = 0;
    return 0;
}

/* The next piece: 1 with *DATA and *N, 0 when all came, -1 when it broke. */
static int
wg_next_piece (wg_body *b, unsigned char **data, size_t *n)
{
    if (b->form == WG_NONE || (b->form == WG_LENGTH && b->left <= 0))
        return 0;
    if (b->form == WG_CHUNKED && !b->left) {
        char line[128];
        if (b->started && wg_line (line, sizeof line, b->timeout) < 0)
            return -1;
        if (wg_line (line, sizeof line, b->timeout) < 0 || wg_hex (*line) < 0)
            return -1;
        b->started = 1;
        errno = 0;
        b->left = strtoll (line, NULL, 16);
        if (errno || b->left < 0)
            return -1;
        if (!b->left) {
            while (wg_line (line, sizeof line, b->timeout) == 0 && *line && *line != '\r')
                ;
            b->form = WG_NONE;
            return 0;
        }
    }
    ssize_t r = wg_fill (b->timeout);
    if (r <= 0)
        return !r && b->form == WG_TO_END ? 0 : -1;
    *data = wg_c.buf + wg_c.at;
    *n = (size_t) r;
    if (b->form != WG_TO_END && (long long) *n > b->left)
        *n = (size_t) b->left;
    b->left -= (long long) *n;
    wg_c.at += *n;
    return 1;
}

/* Read past a short body, so that the connection can serve again. */
static void
wg_pass_body (wg_body *b, int keep)
{
    unsigned char *data;
    size_t n;
    long long sum = 0;
    int r = keep && b->form != WG_TO_END && (b->form != WG_LENGTH || b->left <= WG_BUFFER) ? 1 : -1;
    while (r > 0 && sum <= WG_BUFFER)
        if ((r = wg_next_piece (b, &data, &n)) > 0)
            sum += (long long) n;
    if (r)
        wg_close ();
}

/* ---- requests ---- */

typedef struct { char *name[64], *value[64]; int n; } wg_fields;

static void
wg_set_field (wg_fields *f, const char *name, const char *value)
{
    int i;
    for (i = 0; i < f->n && strcasecmp (f->name[i], name); i++)
        ;
    if (i == 64)
        return;
    if (i == f->n)
        f->n++;
    f->name[i] = wg_dup (name);
    f->value[i] = wg_dup (value);
}

static int
wg_challenge_has (const char *text, const char *scheme)
{
    size_t n = strlen (scheme);
    return !strncasecmp (text, scheme, n) && (!text[n] || text[n] == ' ');
}

static char *
wg_challenge_part (const char *text, const char *name)
{
    size_t n = strlen (name);
    for (const char *p = text; *p;) {
        p += strspn (p, " ,\t");
        size_t word = strcspn (p, "=, \t");
        if (p[word] != '=') {
            p += word;
            continue;
        }
        const char *v = p + word + 1;
        size_t len;
        const char *end;
        if (*v == '"') {
            v++;
            len = strcspn (v, "\"");
            end = v + len + (v[len] == '"');
        } else {
            len = strcspn (v, ", \t");
            end = v + len;
        }
        if (word == n && !strncasecmp (p, name, n))
            return wg_ndup (v, len);
        p = end;
    }
    return NULL;
}

static char *
wg_md5 (const char *text)
{
    unsigned char sum[16];
    char *out = wg_need (malloc (33));
    bos_md5 m;
    bos_md5_init (&m);
    bos_md5_add (&m, text, strlen (text));
    bos_md5_end (&m, sum);
    for (int i = 0; i < 16; i++)
        sprintf (out + 2 * i, "%02x", sum[i]);
    return out;
}

/* The Authorization value that answers CHALLENGE, or NULL. */
static char *
wg_authorize (const char *challenge, const char *user, const char *password, const char *method, const char *path)
{
    if (wg_challenge_has (challenge, "Basic"))
        return wg_text ("Basic %s", wg_base64 (wg_text ("%s:%s", user, password)));
    if (!wg_challenge_has (challenge, "Digest"))
        return NULL;
    const char *parts = challenge + 6;
    char *realm = wg_challenge_part (parts, "realm"), *nonce = wg_challenge_part (parts, "nonce");
    char *opaque = wg_challenge_part (parts, "opaque"), *qop = wg_challenge_part (parts, "qop");
    char *algorithm = wg_challenge_part (parts, "algorithm");
    if (!realm || !nonce || (algorithm && strcasecmp (algorithm, "MD5") && strcasecmp (algorithm, "MD5-sess")))
        return NULL;
    char *cnonce = wg_text ("%08lx%08lx", (unsigned long) time (NULL) & 0xffffffff, (unsigned long) (wg_clock () * 1e6) & 0xffffffff);
    char *one = wg_md5 (wg_text ("%s:%s:%s", user, realm, password));
    if (algorithm && !strcasecmp (algorithm, "MD5-sess"))
        one = wg_md5 (wg_text ("%s:%s:%s", one, nonce, cnonce));
    char *two = wg_md5 (wg_text ("%s:%s", method, path));
    int auth = qop && strstr (qop, "auth");
    char *answer = wg_md5 (auth ? wg_text ("%s:%s:00000001:%s:auth:%s", one, nonce, cnonce, two)
                           : wg_text ("%s:%s:%s", one, nonce, two));
    char *all = wg_text ("Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\", response=\"%s\"", user, realm, nonce, path, answer);
    if (auth)
        all = wg_text ("%s, qop=auth, nc=00000001, cnonce=\"%s\"", all, cnonce);
    if (opaque)
        all = wg_text ("%s, opaque=\"%s\"", all, opaque);
    return algorithm ? wg_text ("%s, algorithm=\"%s\"", all, algorithm) : all;
}

/* ---- one URL ---- */

static FILE *wg_out;            /* the file of -O, for all documents */
static time_t wg_out_time;
static wg_url *wg_last_url;
static int wg_files;
static double wg_bytes, wg_spent;

/* The name in a Content-Disposition header. */
static char *
wg_given_name (const char *head)
{
    char *line = wg_header (head, "Content-Disposition"), *p = line ? strchr (line, ';') : NULL, *name = NULL;
    if (!p)
        return NULL;
    for (char *c = p; *c; c++)
        if (*c == ';')
            *c = ',';
    char *star = wg_challenge_part (p, "filename*");
    if (star && strchr (star, '\'') && strchr (strchr (star, '\'') + 1, '\'')) {
        char *text = strchr (strchr (star, '\'') + 1, '\'') + 1;
        name = wg_unescape (text, strlen (text));
    } else
        name = wg_challenge_part (p, "filename");
    for (char *c = name; c && *c; c++)
        if (*c == '/' || *c == '\\')
            name = c + 1;
    return name && *name ? name : NULL;
}

static int
wg_retry_status (int status)
{
    for (const char *p = wg.retry_on; p && *p; p += strcspn (p, ","), p += *p == ',')
        if (atoi (p) == status)
            return 1;
    return 0;
}

/* How much of a document -c finds in the file NAME. */
static long long
wg_size_to_continue (const char *name)
{
    struct stat st;
    return wg.resume && !wg.spider && stat (name, &st) == 0 && S_ISREG (st.st_mode) ? (long long) st.st_size : 0;
}

static char *
wg_name_for (const wg_url *u, const char *given, const char *html)
{
    if (wg.output)
        return wg_dup (wg.output);
    char *name = wg_file_name (u, given);
    size_t n = strlen (name);
    if (html && !(n > 5 && !strcasecmp (name + n - 5, ".html")) && !(n > 4 && !strcasecmp (name + n - 4, ".htm")))
        name = wg_text ("%s.html", name);
    return wg.resume || wg.timestamping || wg.noclobber ? name : wg_unused_name (name);
}

static int
wg_fetch (const char *text, const char *from)
{
    const char *why = NULL;
    char *url = wg_dup (text);
    size_t colon = strcspn (url, ":/");
    if (!strstr (url, "://") && !(url[colon] == ':' && url[colon + 1] && !isdigit ((unsigned char) url[colon + 1]))) {
        wg_say ("Prepended http:// to '%s'\n", url);
        url = wg_text ("http://%s", url);
    }
    wg_url *u = wg_parse_url (url, &why);
    if (!u) {
        if (from)
            wg_say ("%s: Invalid URL %s: %s\n", from, url, why);
        else
            wg_say ("%s: %s.\n", url, why);
        return WG_GENERIC;
    }
    wg_url *first = u;
    static int said_authority;
    const wg_url *proxy = wg_proxy_for (u);
    char *name = wg_name_for (u, NULL, NULL), *method, *authorization = NULL;
    const char *data = wg.post_data ? wg.post_data : wg.body_data, *data_file = wg.post_file ? wg.post_file : wg.body_file;
    int posting = wg.post_data || wg.post_file, moves = 0, whole_get = 0;
    long long have = 0;         /* bytes of the document that we hold */
    int resuming = 0, held = 0, named = 0; /* HELD: an earlier try has opened NAME */
    struct stat st;

    method = wg_dup (wg.method ? wg.method : posting ? "POST" : "GET");
    if (wg.noclobber && !wg.output && !wg.spider && stat (name, &st) == 0) {
        wg_tell ("File %s already there; not retrieving.\n\n", bos_q (name));
        return WG_OK;
    }
    if (wg.start_pos >= 0)
        resuming = 1, have = wg.start_pos;
    else if (wg.resume && !wg.spider) {
        if (wg.output)
            /* Each document goes on where the file ends by now, so the second
               of two mirrors does not come again behind the first. */
            have = wg_out && wg_out != stdout && fflush (wg_out) == 0 && fstat (fileno (wg_out), &st) == 0 && S_ISREG (st.st_mode)
                   ? (long long) st.st_size : 0;
        else
            have = wg_size_to_continue (name);
        resuming = have > 0;
    }

    for (long long try = 1;; try++) {
        if (try > 1) {
            int over = wg.tries && try > wg.tries;
            wg_tell (over ? "Giving up.\n\n" : "Retrying.\n\n");
            if (over)
                return WG_NETWORK;
            wg_sleep (wg.waitretry > 0 ? fmin ((double) (try - 1), wg.waitretry) : wg.wait);
        }
    moved:
        if (wg.spider)
            wg_tell ("Spider mode enabled. Check if remote file exists.\n");
        if (try > 1)
            wg_tell ("--%s--  (try:%2lld)  %s\n", wg_now (), try, wg_url_text (u, 1));
        else
            wg_tell ("--%s--  %s\n", wg_now (), wg_url_text (u, 1));

        char *user, *password;
        wg_find_login (u, &user, &password);
        if (u->https && wg.ca_certificate && !said_authority++)
            wg_tell ("Loaded CA certificate '%s'\n", wg.ca_certificate);
        long long body_size = data ? (long long) strlen (data) : 0;
        int body_fd = -1;
        if (data_file) {
            body_fd = open (data_file, O_RDONLY | O_CLOEXEC);
            if (body_fd < 0 || fstat (body_fd, &st) < 0) {
                wg_say ("BODY data file %s missing: %s\n", bos_q (data_file), strerror (errno));
                return WG_FILE;
            }
            body_size = (long long) st.st_size;
        }
        const char *verb = wg.spider && !whole_get && !wg.method && !posting ? "HEAD" : method;
        int login_tried = 0;
        if (user && wg.auth_first)
            authorization = wg_authorize ("Basic", user, password, verb, u->path);

    again:;
        int r = wg_open (u, proxy);
        if (r != WG_CONNECTED) {
            if ((r == WG_REFUSED && wg.retry_refused) || (r == WG_NO_HOST && wg.retry_host)
                || (r == WG_FAILED && errno == ETIMEDOUT))
                continue;
            return WG_NETWORK;
        }

        /* The request, in the order that servers see from wget. */
        wg_fields f = { .n = 0 };
        time_t local_time = -1;
        long long local_size = -1;
        wg_set_field (&f, "Host", wg_place (u, 0));
        if (wg.referer)
            wg_set_field (&f, "Referer", wg.referer);
        if (!wg.cache) {
            wg_set_field (&f, "Cache-Control", "no-cache");
            wg_set_field (&f, "Pragma", "no-cache");
        }
        if (wg.timestamping && !wg.output && !held && stat (name, &st) == 0 && S_ISREG (st.st_mode)) {
            local_time = st.st_mtime;
            local_size = (long long) st.st_size;
            if (wg.if_modified && !have) {
                static const char days[] = "SunMonTueWedThuFriSat", months[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
                struct tm tm;
                gmtime_r (&local_time, &tm);
                wg_set_field (&f, "If-Modified-Since", wg_text ("%.3s, %02d %.3s %04d %02d:%02d:%02d GMT", days + 3 * tm.tm_wday,
                              tm.tm_mday, months + 3 * tm.tm_mon, tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec));
            }
        }
        if (have)
            wg_set_field (&f, "Range", wg_text ("bytes=%lld-", have));
        if (!wg.agent || *wg.agent)
            wg_set_field (&f, "User-Agent", wg.agent ? wg.agent : WG_AGENT);
        wg_set_field (&f, "Accept", "*/*");
        wg_set_field (&f, "Accept-Encoding", wg.gzip ? "gzip" : "identity");
        if (authorization)
            wg_set_field (&f, "Authorization", authorization);
        wg_set_field (&f, "Connection", wg.keepalive && !wg.ignore_length ? "Keep-Alive" : "Close");
        if (data || data_file) {
            wg_set_field (&f, "Content-Type", "application/x-www-form-urlencoded");
            wg_set_field (&f, "Content-Length", wg_text ("%lld", body_size));
        } else if (!strcasecmp (method, "POST") || !strcasecmp (method, "PUT") || !strcasecmp (method, "PATCH"))
            wg_set_field (&f, "Content-Length", "0");
        char *cookies = wg_cookie_line (u);
        if (cookies)
            wg_set_field (&f, "Cookie", cookies);
        if (proxy && !u->https)
            wg_set_field (&f, "Proxy-Connection", wg.keepalive ? "Keep-Alive" : "Close");
        for (int i = 0; i < wg.headers.n; i++) {
            char *h = wg.headers.v[i], *v = strchr (h, ':');
            char *own = wg_ndup (h, (size_t) (v - h));
            /* What a login to one place says is not for another. */
            if (strcasecmp (first->host, u->host) && (!strcasecmp (own, "Authorization") || !strcasecmp (own, "Cookie")))
                continue;
            wg_set_field (&f, own, v + 1 + strspn (v + 1, " \t"));
        }
        char *plain = proxy && !u->https ? wg_text ("http://%s", wg_place (u, 0)) : "";
        char *request = NULL;
        size_t request_size = 0;
        FILE *q = wg_need (open_memstream (&request, &request_size));
        fprintf (q, "%s %s%s HTTP/1.1\r\n", verb, plain, u->path);
        for (int i = 0; i < f.n; i++)
            fprintf (q, "%s: %s\r\n", f.name[i], f.value[i]);
        if (*plain)
            fputs (wg_proxy_login (proxy), q);
        fputs ("\r\n", q);
        fclose (q);
        if (wg.debug)
            wg_put ("\n---request begin---\n%s---request end---\n", request);

        int broken = wg_send (wg_c.out, request, request_size) < 0;
        if (data && !broken)
            broken = wg_send (wg_c.out, data, strlen (data)) < 0;
        if (body_fd >= 0) {
            char part[16384];
            ssize_t n;
            lseek (body_fd, 0, SEEK_SET);
            while (!broken && (n = read (body_fd, part, sizeof part)) > 0)
                broken = wg_send (wg_c.out, part, (size_t) n) < 0;
        }
        if (wg_c.tls > 0) {
            /* crypto sends when it has seen the end of the request. */
            close (wg_c.out);
            wg_c.out = -1;
        }
        /* TLS begins only now, and may end it before any request. */
        if (wg_c.tls <= 0 || wg_fill (wg.read_timeout) > 0 || wg_c.error)
            wg_tell ("%s request sent, awaiting response... ", proxy ? "Proxy" : "HTTP");
        size_t head_size;
        char *head = wg_read_head (&head_size), *reason = NULL;
        int ancient = head && strncmp (head, "HTTP/", 5), status = ancient ? 200 : head ? wg_status (head, &reason) : 0;
        while (head && !ancient && status >= 100 && status < 200) {
            head = wg_read_head (&head_size);
            status = head ? wg_status (head, &reason) : 0;
        }
        if (!head) {
            int error = wg_c.error, tls = wg_c.tls > 0, left = wg_close ();
            if (tls && left == 60) {
                wg_say ("ERROR: The certificate of %s is not trusted.\n", bos_q (u->host));
                return WG_TLS;
            }
            if (tls && left && left != 57 && !error) {
                wg_say ("Unable to establish SSL connection.\n");
                return WG_NETWORK;
            }
            if (error)
                wg_tell ("Read error (%s) in headers.\n", error == ETIMEDOUT ? "Connection timed out" : strerror (error));
            else
                wg_say ("No data received.\n");
            continue;
        }
        if (status < 0) {
            wg_tell ("%s\n", bos_q ("Malformed status line"));
            wg_close ();
            continue;
        }
        if (ancient) {
            reason = wg_dup ("No headers, assuming HTTP/0.9");
        } else if (!reason)
            reason = wg_dup ("(no description)");
        if (!wg.server_response || ancient)
            wg_tell ("%d %s\n", status, reason);
        else {
            wg_tell ("\n");
            for (const char *p = head; *p;) {
                size_t n = strcspn (p, "\r\n");
                if (n)
                    wg_put ("  %s\n", wg_ndup (p, n));
                p += n + strspn (p + n, "\r\n");
            }
        }
        if (!ancient)
            wg_take_cookies (u, head);

        /* How the body is framed, and whether the connection lives on. */
        wg_body body = { .form = WG_TO_END, .timeout = wg.read_timeout };
        long long length = -1;
        char *coding = ancient ? NULL : wg_header (head, "Transfer-Encoding");
        char *size = ancient ? NULL : wg_header (head, "Content-Length");
        char *alive = ancient ? NULL : wg_header (head, "Connection");
        int keep = wg.keepalive && !ancient && !wg_c.tls && wg_c.place
            && (alive ? strcasecmp (alive, "close") != 0 : strncmp (head, "HTTP/1.0", 8) != 0);
        if (size && isdigit ((unsigned char) *size) && !wg.ignore_length) {
            errno = 0;
            length = strtoll (size, NULL, 10);
            if (errno)
                length = -1;
        }
        if (coding && strcasecmp (coding, "identity"))
            body.form = WG_CHUNKED, length = -1;
        else if (length >= 0)
            body.form = WG_LENGTH, body.left = length;
        if (!strcmp (verb, "HEAD") || status == 204 || status == 304)
            body.form = WG_NONE;

        if (status == 401) {
            wg_pass_body (&body, keep);
            const char *at = head;
            char *challenge, *best = NULL;
            while ((challenge = wg_next_header (&at, "WWW-Authenticate")))
                if (wg_challenge_has (challenge, "Digest") || (!best && wg_challenge_has (challenge, "Basic")))
                    best = challenge;
            if (user && !login_tried && (authorization = best ? wg_authorize (best, user, password, verb, u->path) : NULL)) {
                login_tried = 1;
                wg_say ("Authentication selected: %s\n", best);
                goto again;
            }
            if (user && !best)
                wg_say ("Unknown authentication scheme.\n");
            wg_tell ("\n");
            wg_say ("Username/Password Authentication Failed.\n");
            return WG_AUTH;
        }

        char *location = ancient ? NULL : wg_header (head, "Location");
        if (location && (status == 300 || status == 301 || status == 302 || status == 303 || status == 307 || status == 308)) {
            wg_pass_body (&body, keep && strcmp (verb, "HEAD"));
            wg_tell ("Location: %s [following]\n", location);
            if (moves++ >= wg.max_redirect && wg.max_redirect >= 0) {
                wg_say ("%lld redirections exceeded.\n", wg.max_redirect);
                return WG_SERVER;
            }
            char *to = wg_resolve (u, location);
            wg_url *next = wg_parse_url (to, &why);
            if (!next) {
                wg_say ("%s: %s.\n", to, why);
                return WG_GENERIC;
            }
            if (status == 303 || (posting && status != 307 && status != 308)) {
                if (strcasecmp (method, "HEAD"))
                    method = wg_dup ("GET");
                data = data_file = NULL;
                posting = 0;
            }
            if (body_fd >= 0)
                close (body_fd);
            if (strcasecmp (next->host, u->host) || next->port != u->port || next->https != u->https)
                authorization = NULL;
            else if (!next->user)
                next->user = u->user, next->password = u->password;
            u = next;
            proxy = wg_proxy_for (u);
            if (wg.trust_names) {
                name = wg_name_for (u, NULL, NULL);
                /* What we hold is in the file of the other name. */
                if (!wg.output && wg.start_pos < 0)
                    have = wg_size_to_continue (name), resuming = have > 0;
                else if (held && !wg.output)
                    have = wg.start_pos;
                held = named = 0;
            }
            try = 1;
            goto moved;
        }
        if (body_fd >= 0)
            close (body_fd);

        if (status == 304 && wg.timestamping) {
            wg_pass_body (&body, keep);
            wg_tell ("File %s not modified on server. Omitting download.\n\n", bos_q (name));
            return WG_OK;
        }
        if (have && (status == 416 || (status == 200 && length >= 0 && have >= length && resuming))) {
            wg_pass_body (&body, keep);
            wg_tell ("\n    The file is already fully retrieved; nothing to do.\n\n");
            return WG_OK;
        }
        int failed = status < 200 || status > 299;
        if (failed && wg_retry_status (status)) {
            wg_pass_body (&body, keep);
            if (!wg.verbose)
                wg_say ("%s:\n", wg_url_text (u, 1));
            continue;
        }
        if (failed && wg.spider) {
            wg_pass_body (&body, keep);
            if (!strcmp (verb, "HEAD") && !wg.method && (status == 405 || status == 500 || status == 501)) {
                whole_get = 1;
                wg_tell ("\n");
                goto moved;
            }
            if (!wg.verbose)
                wg_say ("%s:\n", wg_url_text (u, 1));
            wg_say ("Remote file does not exist -- broken link!!!\n");
            wg_tell ("\n");
            return WG_SERVER;
        }
        if (failed && !wg.content_on_error) {
            wg_pass_body (&body, keep);
            if (!wg.verbose)
                wg_say ("%s:\n", wg_url_text (u, 1));
            wg_say ("%s ERROR %d: %s.\n", wg_now (), status, reason);
            wg_tell ("\n");
            return WG_SERVER;
        }

        /* The document. */
        char *type = ancient ? NULL : wg_header (head, "Content-Type"), *range = ancient ? NULL : wg_header (head, "Content-Range");
        char *changed = ancient ? NULL : wg_header (head, "Last-Modified"), *encoding = ancient ? NULL : wg_header (head, "Content-Encoding");
        if (type)
            type[strcspn (type, "; \t")] = 0;
        int html = type && (!strcasecmp (type, "text/html") || !strcasecmp (type, "application/xhtml+xml"));
        time_t modified = changed ? wg_parse_date (changed) : -1;
        long long skip = 0, passed, total = length;
        if (status == 206) {
            long long start = 0, last = -1;
            if (!range || sscanf (range, "bytes %lld-%lld", &start, &last) < 1 || start > have) {
                wg_say ("The server sent another part of the file than was asked for.\n");
                wg_close ();
                return WG_PROTOCOL;
            }
            skip = have - start;
            total = length >= 0 ? start + length : last >= start ? last + 1 : -1;
        } else {
            skip = failed ? 0 : have;
            if (failed)
                have = 0;
        }
        passed = skip;
        if (!failed && status != 204) {
            wg_tell ("Length: ");
            if (total >= 0) {
                wg_tell (total >= 1024 ? "%lld (%s)" : "%lld", total, wg_size ((double) total, -1));
                long long rest = total - have;
                if (have && status == 206)
                    wg_tell (rest >= 1024 ? ", %lld (%s) remaining" : ", %lld remaining", rest, wg_size ((double) rest, -1));
            } else
                wg_tell (wg.ignore_length && size ? "ignored" : "unspecified");
            wg_tell (type && *type ? " [%s]\n" : "\n", type);
        }
        if (wg.spider) {
            if (body.form != WG_NONE)
                wg_close ();
            wg_tell (html ? "Remote file exists and could contain further links,\nbut recursion is disabled -- not retrieving.\n\n"
                     : "Remote file exists.\n\n");
            if (!wg.verbose)
                wg_say ("%s URL: %s %d %s\n", wg_now (), wg_url_text (u, 1), status, reason);
            return WG_OK;
        }
        if (local_time != -1 && !have && modified != -1 && modified <= local_time && (total < 0 || total == local_size)) {
            wg_pass_body (&body, keep);
            wg_tell ("Server file no newer than local file %s -- not retrieving.\n\n", bos_q (name));
            return WG_OK;
        }
        char *given = wg.content_disposition && !ancient ? wg_given_name (head) : NULL;
        if (!wg.output && !held && !named && (given || (wg.adjust_extension && html))) {
            name = wg_name_for (wg.trust_names ? u : first, given, wg.adjust_extension && html ? "html" : NULL);
            named = 1;
            long long size_now = wg_size_to_continue (name);
            if (wg.resume && size_now != have) {
                /* The part that was asked for goes on another file. */
                have = size_now;
                resuming = have > 0;
                wg_close ();
                wg_tell ("\n");
                goto moved;
            }
        }

        FILE *to = wg_out;
        int to_stdout = wg.output && !strcmp (wg.output, "-");
        if (!to && status != 204) {
            if (wg.unlink_first && !have)
                unlink (name);
            wg_make_dirs (name);
            to = fopen (name, have && (held || wg.start_pos < 0) ? "ab" : "wb");
            if (!to) {
                int saved = errno;
                wg_say ("%s: %s\n", name, strerror (saved));
                wg_tell ("\n");
                wg_say ("Cannot write to %s (%s).\n", bos_q (name), strerror (saved));
                wg_close ();
                return WG_FILE;
            }
            held = 1;
        }
        if (status != 204)
            wg_tell ("Saving to: %s\n", bos_q (to_stdout ? "STDOUT" : name));
        if (wg.save_headers && !have && !ancient && to)
            fprintf (to, "%s\r\n", head);

        const char *base = strrchr (name, '/');
        int show = wg_p.show;
        if (status == 204)
            wg_p.show = 0;
        wg_progress_begin (to_stdout ? "-" : base ? base + 1 : name, have, total);
        z_stream z;
        int unzip = wg.gzip && encoding && (!strcasecmp (encoding, "gzip") || !strcasecmp (encoding, "x-gzip")) && !have, zdone = 0;
        memset (&z, 0, sizeof z);
        if (unzip && inflateInit2 (&z, 15 + 16) != Z_OK)
            unzip = 0;
        long long written = 0, came = 0;
        int state = 0, bad_write = 0;
        unsigned char *piece = (unsigned char *) head;
        size_t n = ancient ? head_size : 0;
        for (int start = ancient;; start = 0) {
            if (!start && (state = wg_next_piece (&body, &piece, &n)) <= 0)
                break;
            came += (long long) n;
            if (skip > 0) {
                size_t s = skip < (long long) n ? (size_t) skip : n;
                skip -= (long long) s;
                piece += s;
                n -= s;
            }
            if (wg.limit_rate > 0)
                wg_sleep ((double) (wg_p.got + (long long) n) / (double) wg.limit_rate - (wg_clock () - wg_p.begin));
            wg_progress_add ((long long) n);
            if (unzip) {
                unsigned char plain_data[32768];
                z.next_in = piece;
                z.avail_in = (uInt) n;
                while (z.avail_in && !zdone && !bad_write) {
                    z.next_out = plain_data;
                    z.avail_out = sizeof plain_data;
                    int e = inflate (&z, Z_NO_FLUSH);
                    size_t m = sizeof plain_data - z.avail_out;
                    bad_write = fwrite (plain_data, 1, m, to) != m;
                    written += (long long) m;
                    if (e == Z_STREAM_END)
                        zdone = 1;
                    else if (e != Z_OK)
                        break;
                }
            } else {
                bad_write = fwrite (piece, 1, n, to) != n;
                written += (long long) n;
            }
            if (bad_write)
                break;
            if (to_stdout)
                bad_write = fflush (to) == EOF;
        }
        int read_error = wg_c.error;
        if (!bad_write && !state && body.form == WG_TO_END && (total < 0 ? wg_cut_off () : have + came - passed < total))
            state = -1;
        if (unzip)
            inflateEnd (&z);
        if (!bad_write && to)
            bad_write = fflush (to) == EOF;
        int saved = errno;
        double spent = wg_progress_end ();
        wg_p.show = show;
        if (to && to != wg_out) {
            if (!bad_write && state == 0 && modified != -1 && wg.server_times) {
                struct timespec t[2] = { { modified, 0 }, { modified, 0 } };
                futimens (fileno (to), t);
            }
            if (fclose (to) == EOF && !bad_write) {
                saved = errno;
                bad_write = 1;
            }
        } else
            wg_out_time = modified;
        if (bad_write) {
            if (to_stdout && saved == EPIPE) {
                signal (SIGPIPE, SIG_DFL);
                raise (SIGPIPE);
            }
            wg_close ();
            wg_say ("Cannot write to %s (%s).\n", bos_q (to_stdout ? "-" : name), strerror (saved));
            return WG_FILE;
        }
        if (!keep || state < 0 || body.form == WG_TO_END)
            wg_close ();
        wg_bytes += (double) came;
        wg_spent += spent;
        char *speed = wg_speed ((double) wg_p.got, spent);
        if (state < 0 && !failed) {
            have += wg_p.got;
            wg_tell (read_error ? "%s (%s) - Read error at byte %lld (%s). " : "%s (%s) - Connection closed at byte %lld. ",
                     wg_now (), speed, have, read_error == ETIMEDOUT ? "Connection timed out" : strerror (read_error));
            /* What was unpacked cannot be taken up in the middle. */
            if (unzip && have) {
                wg_tell ("\n");
                return WG_NETWORK;
            }
            continue;
        }
        if (failed) {
            if (!wg.verbose)
                wg_say ("%s:\n", wg_url_text (u, 1));
            wg_say ("%s ERROR %d: %s.\n", wg_now (), status, reason);
            wg_tell ("\n");
            return WG_SERVER;
        }
        if (wg.timestamping && modified == -1)
            wg_tell ("Last-modified header missing -- time-stamps turned off.\n");
        wg_last_url = u;
        wg_files++;
        char *sizes = total >= 0 && !unzip && status != 204 ? wg_text ("%lld/%lld", have + wg_p.got, total) : wg_text ("%lld", have + written);
        if (to_stdout)
            wg_tell ("%s (%s) - written to stdout [%s]\n\n", wg_now (), speed, sizes);
        else
            wg_tell ("%s (%s) - %s saved [%s]\n\n", wg_now (), speed, bos_q (name), sizes);
        if (!wg.verbose)
            wg_say ("%s URL:%s [%s] -> \"%s\" [%lld]\n", wg_now (), wg_url_text (u, 0), sizes, name, try);
        return WG_OK;
    }
}

/* ---- reading options ---- */

/* What was wrong with VALUE is said here, after the name it was given to. */
static int
wg_number (const char *name, const char *value, enum wg_kind kind, void *to)
{
    char *end;
    const char *what = kind == WG_COUNT ? "number" : kind == WG_BYTES ? "byte value" : "time period";
    double v = !strcasecmp (value, "inf") || !strcasecmp (value, "infinity") ? 0 : -1;
    if (v < 0 && (isdigit ((unsigned char) *value) || *value == '.')) {
        v = strtod (value, &end);
        double unit = 1;
        if (*end) {
            static const char sizes[] = "kmgt", times[] = "smhdw";
            static const double seconds[] = { 1, 60, 3600, 86400, 604800 };
            const char *p = kind == WG_COUNT || end[1] ? NULL : strchr (kind == WG_BYTES ? sizes : times, tolower ((unsigned char) *end));
            unit = !p ? -1 : kind == WG_BYTES ? pow (1024, (double) (p - sizes + 1)) : seconds[p - times];
        }
        v *= unit;
    }
    if (!(v >= 0 && v < 9e18)) {
        builtin_error ("%s: Invalid %s %s", name, what, bos_q (value));
        return -1;
    }
    if (kind == WG_TIME)
        *(double *) to = v;
    else
        *(long long *) to = (long long) v;
    return 0;
}

static int wg_command (const char *line);

static int
wg_no_letter (const char *letters)
{
    for (const char *p = letters; *p; p++)
        switch (*p) {
        case 'c': wg.noclobber = 1; break;
        case 'd': wg.no_dirs = 1; break;
        case 'h': case 'H': wg.host_dirs = 0; break;
        case 'p': break;
        case 'v': wg.verbose = 0; break;
        default:
            builtin_error ("illegal option -- `-n%c'", *p);
            fprintf (stderr, "Usage: %s [OPTION]... [URL]...\n\nTry `%s --help' for more options.\n", wg_prog, wg_prog);
            return WG_GENERIC;
        }
    return 0;
}

/* Take one option under the NAME it was given; 0 or an exit status. */
static int
wg_set (const struct wg_option *o, const char *name, const char *value, int yes)
{
    if (o->kind == WG_BOOL || o->kind == WG_QUIET || o->kind == WG_SKIP || o->kind == WG_REFUSE || (o->kind == WG_NOLETTER && o->to)) {
        if (value) {
            if (!strcasecmp (value, "on") || !strcasecmp (value, "yes") || !strcmp (value, "1"))
                ;
            else if (!strcasecmp (value, "off") || !strcasecmp (value, "no") || !strcmp (value, "0"))
                yes = !yes;
            else if (o->kind != WG_REFUSE) {
                builtin_error ("%s: Invalid boolean %s; use `on' or `off'.", name, bos_q (value));
                return WG_USAGE;
            }
        }
    }
    switch (o->kind) {
    case WG_BOOL:
        *(int *) o->to = yes;
        break;
    case WG_QUIET:
        wg.quiet = yes;
        break;
    case WG_NOLETTER:
        if (!o->to)
            return wg_no_letter (value);
        if (!yes)
            return wg_no_letter (o->to);
        if (*(const char *) o->to == 'c')
            wg.noclobber = 0;
        else if (*(const char *) o->to == 'd')
            wg.no_dirs = 0, wg.force_dirs = 1;
        else
            wg.host_dirs = 1;
        break;
    case WG_COUNT: case WG_TIME: case WG_BYTES:
        return wg_number (name, value, o->kind, o->to) < 0 ? WG_USAGE : 0;
    case WG_TIMEOUTS:
        if (wg_number (name, value, WG_TIME, &wg.read_timeout) < 0)
            return WG_USAGE;
        wg.dns_timeout = wg.connect_timeout = wg.read_timeout;
        break;
    case WG_TEXT:
        *(char **) o->to = wg_dup (value);
        break;
    case WG_LIST: {
        wg_list *l = o->to;
        const char *colon = strchr (value, ':');
        if (!*value) {
            l->n = 0;
            break;
        }
        if (!colon || strcspn (value, " \t:") < (size_t) (colon - value) || colon == value || strpbrk (value, "\r\n")) {
            builtin_error ("%s: Invalid header %s.", name, bos_q (value));
            return WG_USAGE;
        }
        l->v = wg_need (realloc (l->v, sizeof *l->v * (size_t) (l->n + 1)));
        l->v[l->n++] = wg_dup (value);
        break;
    }
    case WG_COMPRESS:
        if (!strcasecmp (value, "auto"))
            wg.gzip = 1;
        else if (!strcasecmp (value, "gzip"))
            wg.gzip = 2;            /* also at the price of -c */
        else if (!strcasecmp (value, "none"))
            wg.gzip = 0;
        else {
            builtin_error ("%s: Invalid value %s.", name, bos_q (value));
            return WG_USAGE;
        }
        break;
    case WG_EXECUTE:
        if (wg_command (value) != 0) {
            builtin_error ("Invalid --execute command %s", bos_q (value));
            return WG_USAGE;
        }
        break;
    case WG_REFUSE:
        if (!yes)
            break;
        builtin_error ("%s is not supported: this wget fetches the files that are named to it", name);
        return WG_USAGE;
    default:
        break;
    }
    return 0;
}

/* A line of a wgetrc file: 0, 1 for one that says nothing, -1 for a wrong one. */
static int
wg_command (const char *line)
{
    char *copy = wg_dup (line), *p = copy + strspn (copy, " \t"), name[64];
    size_t n = 0, end = strlen (p);
    while (end && isspace ((unsigned char) p[end - 1]))
        p[--end] = 0;
    if (!*p || *p == '#')
        return 1;
    for (; *p && *p != '=' && *p != ' ' && *p != '\t'; p++)
        if (*p != '-' && *p != '_' && n + 1 < sizeof name)
            name[n++] = (char) tolower ((unsigned char) *p);
    name[n] = 0;
    p += strspn (p, " \t");
    if (*p != '=')
        return -1;
    p++;
    p += strspn (p, " \t");
    for (int i = 0; i < WG_NOPTIONS; i++) {
        const struct wg_option *o = &wg_options[i];
        for (int k = 0; k < 2; k++) {
            const char *known = k ? o->rc : o->name, *q = name;
            if (!known || !*known || (!k && o->rc && !*o->rc && strncmp (o->name, "http", 4)))
                continue;
            for (; *known; known++)
                if (*known != '-' && *known != '_' && *q++ != *known)
                    break;
            if (*known || *q)
                continue;
            if (o->kind == WG_EXECUTE)
                return -1;
            return wg_set (o, name, p, 1) ? -1 : 0;
        }
    }
    return -1;
}

static int
wg_read_config (const char *file, int must)
{
    FILE *f = fopen (file, "r");
    char *line = NULL;
    size_t cap = 0;
    int at = 0, bad = 0;
    if (!f) {
        if (must)
            builtin_error ("Cannot read %s (%s).", file, strerror (errno));
        return must ? WG_USAGE : 0;
    }
    while (getline (&line, &cap, f) > 0) {
        at++;
        if (wg_command (line) < 0) {
            line[strcspn (line, "\r\n")] = 0;
            char *word = line + strspn (line, " \t");
            size_t n = strcspn (word, "= \t");
            if (strchr (word, '='))
                builtin_error ("Unknown command %s in %s at line %d.", bos_q (wg_ndup (word, n)), file, at);
            else
                builtin_error ("Syntax error in %s at line %d.", file, at);
            bad = WG_USAGE;
        }
    }
    free (line);
    fclose (f);
    return bad;
}

static int
wg_check_choices (void)
{
    if (wg.restrict_names) {
        char *copy = wg_dup (wg.restrict_names), *rest = copy, *word;
        while ((word = strsep (&rest, ","))) {
            if (!strcasecmp (word, "windows")) wg_windows = 1;
            else if (!strcasecmp (word, "unix") || !strcasecmp (word, "vms")) wg_windows = 0;
            else if (!strcasecmp (word, "lowercase")) wg_case = -1;
            else if (!strcasecmp (word, "uppercase")) wg_case = 1;
            else if (!strcasecmp (word, "nocontrol")) wg_nocontrol = 1;
            else if (!strcasecmp (word, "ascii")) wg_ascii = 1;
            else {
                builtin_error ("--restrict-file-names: Invalid restriction %s,\n"
                               "    use [unix|vms|windows],[lowercase|uppercase],[nocontrol],[ascii].", bos_q (wg.restrict_names));
                return WG_USAGE;
            }
        }
    }
    if (wg.none) {
        if (strcasecmp (wg.none, "bits")) {
            builtin_error ("--report-speed: Invalid value %s.", bos_q (wg.none));
            return WG_USAGE;
        }
        wg.report_bits = 1;
    }
    if (wg.prefer_family && strcasecmp (wg.prefer_family, "IPv4") && strcasecmp (wg.prefer_family, "IPv6")
        && strcasecmp (wg.prefer_family, "none")) {
        builtin_error ("--prefer-family: Invalid value %s.", bos_q (wg.prefer_family));
        return WG_USAGE;
    }

    /* Dots for a file, a bar for a terminal. */
    int force = 0;
    const char *style = "";
    wg_p.bar = 1;
    if (wg.progress) {
        size_t n = strcspn (wg.progress, ":");
        if ((n == 3 && !strncmp (wg.progress, "dot", 3)))
            wg_p.bar = 0;
        else if (n != 3 || strncmp (wg.progress, "bar", 3)) {
            builtin_error ("--progress: Invalid progress type %s.", bos_q (wg.progress));
            return WG_USAGE;
        }
        style = wg.progress[n] ? wg.progress + n + 1 : "";
        force = wg_p.bar && strstr (style, "force") != NULL;
    }
    const char *term = getenv ("TERM");
    if (wg_p.bar && !force && (wg.logfile || wg.appendlog || wg.background || !isatty (2) || !term || !strcmp (term, "dumb")))
        wg_p.bar = 0;
    wg_p.dot_bytes = 1024;
    wg_p.spacing = 10;
    wg_p.row_dots = 50;
    if (!wg_p.bar && !strncmp (style, "binary", 6))
        wg_p.dot_bytes = 8192, wg_p.spacing = 16, wg_p.row_dots = 48;
    else if (!wg_p.bar && !strncmp (style, "mega", 4))
        wg_p.dot_bytes = 65536, wg_p.spacing = 8, wg_p.row_dots = 48;
    else if (!wg_p.bar && !strncmp (style, "giga", 4))
        wg_p.dot_bytes = 1048576, wg_p.spacing = 8, wg_p.row_dots = 32;
    return 0;
}

/* ---- the run ---- */

static int
wg_ask_password (void)
{
    char *text = NULL;
    size_t cap = 0;
    struct termios was, quiet;
    FILE *tty = fopen ("/dev/tty", "r+e");
    FILE *in = tty ? tty : stdin;
    int hide = tcgetattr (fileno (in), &was) == 0;
    if (!wg.user && !wg.http_user)
        fputs ("WARNING: No username set with --ask-password. This is usually not what you want.\n", stderr);
    if (hide) {
        quiet = was;
        quiet.c_lflag &= ~(tcflag_t) ECHO;
        tcsetattr (fileno (in), TCSAFLUSH, &quiet);
    }
    /* Asked once nothing typed is shown or thrown away any more. */
    fputs (wg.user ? wg_text ("Password for user %s: ", bos_q (wg.user)) : "Password: ", stderr);
    fflush (stderr);
    ssize_t n = getline (&text, &cap, in);
    if (hide)
        tcsetattr (fileno (in), TCSAFLUSH, &was);
    if (hide)
        fputc ('\n', stderr);
    if (tty)
        fclose (tty);
    if (n < 0)
        return WG_GENERIC;
    text[strcspn (text, "\r\n")] = 0;
    wg.password = text;
    return 0;
}

static void
wg_take_status (int *final, int status)
{
    /* The first of the statuses in the manual counts most. */
    if (status && (!*final || status < *final))
        *final = status;
}

static int
wg_run (char **urls, int n)
{
    int final = 0, asked = n;
    double begin = wg_clock ();

    if (wg.background) {
        char *log = wg.logfile ? wg.logfile : wg.appendlog;
        if (!log) {
            struct stat st;
            log = wg.logfile = wg_dup ("wget-log");
            for (int i = 1; lstat (wg.logfile, &st) == 0; i++)
                wg.logfile = wg_text ("wget-log.%d", i);
            log = wg.logfile;
        } else
            log = NULL;
        pid_t pid = fork ();
        if (pid < 0) {
            builtin_error ("fork: %s", strerror (errno));
            return WG_GENERIC;
        }
        if (pid) {
            printf ("Continuing in background, pid %ld.\n", (long) pid);
            if (log && !wg.quiet)
                printf ("Output will be written to %s.\n", bos_q (log));
            return fflush (stdout) == EOF ? WG_GENERIC : 0;
        }
        setsid ();
        int null = open ("/dev/null", O_RDWR);
        dup2 (null, 0);
        if (!wg.output || strcmp (wg.output, "-"))
            dup2 (null, 1);
    }
    if (wg.logfile || wg.appendlog) {
        const char *file = wg.logfile ? wg.logfile : wg.appendlog;
        wg_log = fopen (file, wg.logfile ? "we" : "ae");
        if (!wg_log) {
            fprintf (stderr, "%s: %s\n", file, strerror (errno));
            return WG_GENERIC;
        }
        if (wg.background)
            dup2 (fileno (wg_log), 2);
    }
    if (wg.ask_password && (final = wg_ask_password ()))
        return final;
    if (wg.load_cookies)
        wg_load_cookies (wg.load_cookies);

    if (wg.output) {
        struct stat st;
        if (wg.timestamping) {
            wg_say ("WARNING: timestamping does nothing in combination with -O. See the manual\nfor details.\n\n");
            wg.timestamping = 0;
        }
        if (!strcmp (wg.output, "-"))
            wg_out = stdout;
        else if (wg.noclobber && stat (wg.output, &st) == 0) {
            wg_say ("File %s already there; not retrieving.\n", bos_q (wg.output));
            return WG_GENERIC;
        } else if (!wg.spider) {
            if (wg.unlink_first && !wg.resume)
                unlink (wg.output);
            wg_out = fopen (wg.output, wg.resume ? "ab" : "wb");
            if (!wg_out) {
                wg_say ("%s: %s\n", wg.output, strerror (errno));
                return WG_GENERIC;
            }
        }
    }

    int rounds = 0;
    for (int i = 0; i < n; i++) {
        if (rounds++)
            wg_sleep (wg.random_wait ? wg.wait * (0.5 + (double) (rand () % 1000) / 1000) : wg.wait);
        wg_take_status (&final, wg_fetch (urls[i], NULL));
    }
    if (wg.input) {
        int read_stdin = !strcmp (wg.input, "-"), found = 0;
        FILE *f = read_stdin ? stdin : fopen (wg.input, "re");
        char *line = NULL;
        size_t cap = 0;
        const char *why;
        wg_url *base = wg.base ? wg_parse_url (wg.base, &why) : NULL;
        if (!f)
            wg_say ("%s: %s\n", wg.input, strerror (errno));
        while (f && getline (&line, &cap, f) > 0) {
            char *p = line + strspn (line, " \t\r\n");
            size_t end = strlen (p);
            while (end && isspace ((unsigned char) p[end - 1]))
                p[--end] = 0;
            if (!*p)
                continue;
            found++;
            asked++;
            if (wg.quota > 0 && wg_bytes > (double) wg.quota)
                break;
            if (rounds++)
                wg_sleep (wg.random_wait ? wg.wait * (0.5 + (double) (rand () % 1000) / 1000) : wg.wait);
            wg_take_status (&final, wg_fetch (base ? wg_resolve (base, p) : p, wg.input));
        }
        if (!found)
            wg_say ("No URLs found in %s.\n", wg.input);
    }
    wg_close ();

    if (wg_out) {
        int bad = fflush (wg_out) == EOF || ferror (wg_out);
        if (wg_out != stdout) {
            if (wg_out_time > 0 && wg.server_times) {
                struct timespec t[2] = { { wg_out_time, 0 }, { wg_out_time, 0 } };
                futimens (fileno (wg_out), t);
            }
            bad |= fclose (wg_out) == EOF;
        }
        if (bad)
            wg_take_status (&final, WG_FILE);
    }
    if ((asked > 1 || wg.input) && wg_bytes > 0) {
        wg_say ("FINISHED --%s--\nTotal wall clock time: %s\nDownloaded: %d files, %s in %s (%s)\n", wg_now (),
                wg_seconds (wg_clock () - begin, " "), wg_files, wg_size (wg_bytes, -1), wg_seconds (wg_spent, " "),
                wg_speed (wg_bytes, wg_spent));
        if (wg.quota > 0 && wg_bytes > (double) wg.quota)
            wg_say ("Download quota of %s EXCEEDED!\n", wg_size ((double) wg.quota, -1));
    }
    if (wg.save_cookies)
        wg_save_cookies (wg.save_cookies, wg_last_url);
    return final;
}

static int
wg_usage (void)
{
    fflush (stdout);
    fprintf (stderr, "Usage: %s [OPTION]... [URL]...\n", wg_prog);
    return WG_GENERIC;
}

static int
wg_options_and_run (WORD_LIST *list)
{
    static struct bos_longopt longs[2 * sizeof wg_options / sizeof wg_options[0] + 3];
    static char letters[3 * sizeof wg_options / sizeof wg_options[0]];
    static const struct wg_options start = {
        .verbose = -1, .show_progress = -1, .if_modified = 1, .server_times = 1, .host_dirs = 1, .cache = 1,
        .keepalive = 1, .cookies = 1, .check_certificate = 1, .use_proxy = 1, .netrc = 1, .tries = 20,
        .max_redirect = 20, .start_pos = -1, .read_timeout = 900, .waitretry = 10
    };
    bos_getopt g;
    int n = 0, l = 0, c, rc = 0;

    wg = start;
    tzset ();
    for (int i = 0; i < WG_NOPTIONS; i++) {
        const struct wg_option *o = &wg_options[i];
        int refuse_arg = o->kind == WG_REFUSE && strchr ("bcpuw", o->name[0]) && !o->letter
            && strcmp (o->name, "convert-file-only") && strcmp (o->name, "backups");
        int flag = o->kind == WG_BOOL || o->kind == WG_QUIET || o->kind == WG_SKIP || (o->kind == WG_REFUSE && !refuse_arg)
            || (o->kind == WG_NOLETTER && o->to);
        longs[n++] = (struct bos_longopt) { o->name, flag ? !strcmp (o->name, "no-config") ? BOS_NO_ARG : BOS_OPT_ARG : BOS_REQ_ARG, BOS_OPT_FIRST + 2 * i };
        if (flag && strncmp (o->name, "no-", 3))
            longs[n++] = (struct bos_longopt) { wg_text ("no-%s", o->name), BOS_NO_ARG, BOS_OPT_FIRST + 2 * i + 1 };
        if (o->letter) {
            letters[l++] = o->letter;
            if (!flag)
                letters[l++] = ':';
        }
    }
    letters[l++] = 'V';
    letters[l++] = 'h';
    longs[n++] = (struct bos_longopt) { "help", BOS_NO_ARG, 'h' };
    longs[n++] = (struct bos_longopt) { "version", BOS_NO_ARG, 'V' };

    /* The files are read before the options, which win. */
    int config = 1;
    const char *own = NULL;
    for (WORD_LIST *w = list; w && strcmp (w->word->word, "--"); w = w->next) {
        if (!strcmp (w->word->word, "--no-config"))
            config = 0;
        else if (!strncmp (w->word->word, "--config=", 9))
            own = w->word->word + 9;
        else if (!strcmp (w->word->word, "--config") && w->next)
            own = w->next->word->word;
    }
    if (config) {
        const char *home = getenv ("HOME"), *env = getenv ("WGETRC");
        if (!own && (rc = wg_read_config ("/etc/wgetrc", 0)))
            return rc;
        if (own || (env && *env))
            rc = wg_read_config (own ? own : env, 1);
        else if (home)
            rc = wg_read_config (wg_text ("%s/.wgetrc", home), 0);
        if (rc)
            return rc;
    }

    bos_getopt_init (&g, wg_prog, letters, longs, list);
    g.no_hint = 1;
    while ((c = bos_getopt_next (&g)) != -1) {
        if (c == 'h') {
            builtin_help ();
            return 0;
        }
        if (c == 'V') {
            puts ("wget (bash-os), with the options of Wget 1.25.0");
            return 0;
        }
        if (c == BOS_OPT_ERROR) {
            wg_usage ();
            fprintf (stderr, "\nTry `%s --help' for more options.\n", wg_prog);
            return WG_USAGE;
        }
        const struct wg_option *o = NULL;
        char name[64];
        int yes = 1;
        if (c >= BOS_OPT_FIRST) {
            o = &wg_options[(c - BOS_OPT_FIRST) / 2];
            yes = !((c - BOS_OPT_FIRST) & 1);
            snprintf (name, sizeof name, "--%s%s", yes ? "" : "no-", o->name);
        } else {
            for (int i = 0; i < WG_NOPTIONS; i++)
                if (wg_options[i].letter == c)
                    o = &wg_options[i];
            /* Messages use the long name, as wget's do. */
            if (o->kind == WG_REFUSE)
                snprintf (name, sizeof name, "-%c", c);
            else
                snprintf (name, sizeof name, "--%s", o->name);
        }
        if ((rc = wg_set (o, name, g.optarg, yes)))
            return rc;
    }

    if (wg.verbose == 1 && wg.quiet) {
        fputs ("Can't be verbose and quiet at the same time.\n", stderr);
        return wg_usage ();
    }
    if (wg.timestamping && wg.noclobber) {
        fputs ("Can't timestamp and not clobber old files at the same time.\n", stderr);
        return wg_usage ();
    }
    if (wg.ipv4 && wg.ipv6) {
        fputs ("Cannot specify both --inet4-only and --inet6-only.\n", stderr);
        return wg_usage ();
    }
    if (wg.post_data && wg.post_file) {
        fputs ("You cannot specify both --post-data and --post-file.\n", stderr);
        return WG_GENERIC;
    }
    if (wg.method && (wg.post_data || wg.post_file)) {
        fputs ("You cannot use --post-data or --post-file along with --method. "
               "--method expects data through --body-data and --body-file options\n", stderr);
        return WG_GENERIC;
    }
    if (!wg.method && (wg.body_data || wg.body_file)) {
        fputs ("You must specify a method through --method=HTTPMethod to use with --body-data or --body-file.\n", stderr);
        return WG_GENERIC;
    }
    if (wg.body_data && wg.body_file) {
        fputs ("You cannot specify both --body-data and --body-file.\n", stderr);
        return WG_GENERIC;
    }
    /* A place in the packed document says nothing about one in the file. */
    if (wg.gzip && (wg.resume || wg.start_pos >= 0)) {
        if (wg.gzip == 1)
            wg.gzip = 0;
        else {
            fputs ("Compression does not work with --continue or --start-pos, they will be disabled.\n", stderr);
            wg.resume = 0;
            wg.start_pos = -1;
        }
    }
    if (wg.resume && wg.start_pos >= 0) {
        fputs ("Specifying both --start-pos and --continue is not recommended; --continue will be disabled.\n", stderr);
        wg.resume = 0;
    }
    if (wg.method)
        for (char *p = wg.method; *p; p++)
            *p = (char) toupper ((unsigned char) *p);
    if (wg.method && !strcmp (wg.method, "HEAD"))
        wg.spider = 1;
    for (const char *p = wg.method; p && *p; p++)
        if (!isalnum ((unsigned char) *p) && *p != '-') {
            builtin_error ("--method: Invalid value %s.", bos_q (wg.method));
            return WG_USAGE;
        }
    const char *lines[] = { wg.agent, wg.referer };
    for (int i = 0; i < 2; i++)
        if (lines[i] && strpbrk (lines[i], "\r\n")) {
            builtin_error ("%s: Invalid value %s.", i ? "--referer" : "--user-agent", bos_q (lines[i]));
            return WG_USAGE;
        }
    if (!g.noperands && !wg.input) {
        builtin_error ("missing URL");
        wg_usage ();
        fprintf (stderr, "\nTry `%s --help' for more options.\n", wg_prog);
        return WG_GENERIC;
    }
    if (wg.verbose < 0)
        wg.verbose = 1;
    if ((rc = wg_check_choices ()))
        return rc;
    wg_p.show = wg.show_progress >= 0 ? wg.show_progress : wg.verbose && !wg.quiet;
    if (wg.logfile || wg.appendlog)
        wg_p.show = wg.verbose && !wg.quiet;
    return wg_run (g.operands, g.noperands);
}

int
wget_builtin (WORD_LIST *list)
{
    fflush (stdout);
    fflush (stderr);
    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        return WG_GENERIC;
    }
    pid_t pid = fork ();
    if (pid == 0) {
        bos_child_wait_child (&guard);
        bos_prepare_child ();
        signal (SIGPIPE, SIG_IGN);
        wg_prog = bos_shim_prog_name ("wget");
        int rc = wg_options_and_run (list);
        if (fflush (stdout) == EOF && !rc)
            rc = WG_FILE;
        fflush (stderr);
        _exit (rc);
    }
    int status = 0;
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    while (pid > 0 && bos_waitpid (pid, &status, 0) < 0)
        if (errno != EINTR) {
            pid = -1;
            break;
        }
    bos_child_wait_end (&guard);
    if (pid < 0)
        return WG_GENERIC;
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

char *wget_doc[] = {
    "Fetch files over HTTP and HTTPS.",
    "",
    "Each URL is saved under the last part of its name in the current directory;",
    "a name that is taken gets a number after it. A download that breaks off is",
    "taken up again where it stopped.",
    "",
    "Where files go:",
    "  -O, --output-document=FILE   write everything to FILE, - for standard output",
    "  -P, --directory-prefix=DIR   save below DIR",
    "  -x, -nH, --cut-dirs=N        make the directories of the URL, without the",
    "                               host, without the first N",
    "  -nc, -c, -N                  leave files that exist, complete them, or fetch",
    "                               only what is newer on the server",
    "  --content-disposition, --trust-server-names, -E, --default-page=NAME,",
    "  --restrict-file-names=HOW, --unlink, --no-use-server-timestamps",
    "",
    "What is fetched and how:",
    "  -i, --input-file=FILE        take URLs from FILE, one a line; -B URL is what",
    "                               they are relative to",
    "  --spider                     only look whether the URL is there",
    "  --header=LINE, -U AGENT, --referer=URL, --no-cache, --compression=TYPE",
    "  --post-data=TEXT, --post-file=FILE, --method=NAME, --body-data=TEXT,",
    "  --body-file=FILE             send data",
    "  --user=NAME, --password=TEXT, --ask-password, --auth-no-challenge",
    "  --load-cookies=FILE, --save-cookies=FILE, --keep-session-cookies, --no-cookies",
    "  --no-check-certificate, --ca-certificate=FILE",
    "  --max-redirect=N, --content-on-error, --ignore-length, --start-pos=N, -4, -6",
    "",
    "Waiting and trying again:",
    "  -t, --tries=N                try N times (20), 0 without end",
    "  -T, --timeout=SECONDS        also --dns-timeout, --connect-timeout and",
    "                               --read-timeout",
    "  -w SECONDS, --random-wait, --waitretry=SECONDS, --retry-connrefused,",
    "  --retry-on-http-error=LIST, --limit-rate=BYTES, -Q BYTES",
    "",
    "What is said:",
    "  -q, -nv, -v                  nothing, a line for each file, everything",
    "  -S, --server-response        show the headers of the answers",
    "  -o FILE, -a FILE             write messages to FILE, or add them to it",
    "  -b                           go on in the background",
    "  --progress=TYPE              dot or bar; --show-progress shows it with -q",
    "",
    "/etc/wgetrc and ~/.wgetrc, or the file in WGETRC, set options as lines",
    "`name = value', and -e takes one such line. http_proxy, https_proxy and",
    "no_proxy in the environment name proxies; --no-proxy leaves them out.",
    "Fetching whole sites (-r, -m, -p, -k) and FTP are not supported.",
    "",
    "Exit Status:",
    "0 when everything was fetched, 1 for other errors, 2 for a wrong option, 3 for",
    "a file, 4 for the network, 5 for a certificate, 6 for a login, 7 for a broken",
    "answer, 8 when the server answered with an error.",
    (char *) NULL
};

struct builtin wget_struct = {
    "wget", wget_builtin, BUILTIN_ENABLED, wget_doc,
    "wget [OPTION]... [URL]...", 0
};
