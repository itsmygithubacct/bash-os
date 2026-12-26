/* SPDX-License-Identifier: MIT */
/* whois: who has a domain, an address or an AS number, asked with RFC 3912.
   Written for bash-os from whois(1), whois.conf(5) and what version 5.6.3 was
   seen to send to servers of a test. Which registry has an address or an AS
   number comes from IANA's public registries of 2026-12. A top-level domain
   that is not listed here is looked up at whois.iana.org, which then gets the
   name of that domain only. */
#include <config.h>
#include "loadables.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <langinfo.h>
#include <netdb.h>
#include <poll.h>
#include <regex.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
#include "bos-gnu-help.h"
#include "dns-label.h"
#include "gai-text.h"
#include "gnu-longopt.h"
#include "run-apart.h"

extern char *this_command_name;

enum { WH_NONE = 1, WH_FAILED = 2, WH_WAIT = 60, WH_REFERRALS = 8 };

#define WH_ARIN "whois.arin.net"
#define WH_RIPE "whois.ripe.net"
#define WH_APNIC "whois.apnic.net"
#define WH_LACNIC "whois.lacnic.net"
#define WH_AFRINIC "whois.afrinic.net"
#define WH_IANA "whois.iana.org"
#define WH_VERISIGN "whois.verisign-grs.com"
#define WH_VERISIGN_CC "ccwhois.verisign-grs.com"
#define WH_CENTRALNIC "whois.centralnic.net"

static struct {
    const char *port;
    int verbose, no_legal, no_recursion, iana_first;
    char *flags;                        /* for servers like that of RIPE */
    int utf8;
} wh;

/* ---- who has what ---- */

/* The registry of each /8 of IPv4: a letter for wh_registry, or `-'. The
   blocks 10 and 127 are IANA's own; ARIN's server describes them. */
static const char wh_v4[] =
    "-praaraaaaaaaapaaaaaaaaaarapaaaraaaaprapafppaaraapararaaarppppra"
    "aaaaaaaaaaaaarrrrrrrrrrrrrrrrrrraaaaapfpafpaarpppppppppppppppppa"
    "aaaaapaaaaaaaraaaraaaaprapfaaaaaaaapaaaaaaapaaaprlrlplpparllrlll"
    "arrrffaallppaaaaaapprraaarpppppp--------------------------------";

struct wh_range { uint32_t first, last; char registry; };

static const struct wh_range wh_as[] = {
    {1, 1876, 'a'}, {1877, 1901, 'r'}, {1902, 2042, 'a'}, {2043, 2043, 'r'}, {2044, 2046, 'a'}, {2047, 2047, 'r'},
    {2048, 2106, 'a'}, {2107, 2136, 'r'}, {2137, 2584, 'a'}, {2585, 2614, 'r'}, {2615, 2772, 'a'},
    {2773, 2822, 'r'}, {2823, 2829, 'a'}, {2830, 2879, 'r'}, {2880, 3153, 'a'}, {3154, 3353, 'r'},
    {3354, 4607, 'a'}, {4608, 4865, 'p'}, {4866, 5376, 'a'}, {5377, 5631, 'r'}, {5632, 6655, 'a'},
    {6656, 6911, 'r'}, {6912, 7466, 'a'}, {7467, 7722, 'p'}, {7723, 8191, 'a'}, {8192, 9215, 'r'},
    {9216, 10239, 'p'}, {10240, 12287, 'a'}, {12288, 13311, 'r'}, {13312, 15359, 'a'}, {15360, 16383, 'r'},
    {16384, 17407, 'a'}, {17408, 18431, 'p'}, {18432, 20479, 'a'}, {20480, 21503, 'r'}, {21504, 23455, 'a'},
    {23457, 23551, 'a'}, {23552, 24575, 'p'}, {24576, 25599, 'r'}, {25600, 27647, 'a'}, {27648, 28671, 'l'},
    {28672, 29695, 'r'}, {29696, 30719, 'a'}, {30720, 31743, 'r'}, {31744, 33791, 'a'}, {33792, 35839, 'r'},
    {35840, 36863, 'a'}, {36864, 37887, 'f'}, {37888, 38911, 'p'}, {38912, 39935, 'r'}, {39936, 40959, 'a'},
    {40960, 45055, 'r'}, {45056, 46079, 'p'}, {46080, 47103, 'a'}, {47104, 52223, 'r'}, {52224, 53247, 'l'},
    {53248, 55295, 'a'}, {55296, 56319, 'p'}, {56320, 58367, 'r'}, {58368, 59391, 'p'}, {59392, 61439, 'r'},
    {61440, 61951, 'l'}, {61952, 62463, 'r'}, {62464, 63487, 'a'}, {63488, 64098, 'p'}, {64099, 64197, 'l'},
    {64198, 64296, 'a'}, {64297, 64395, 'p'}, {64396, 64495, 'r'}, {131072, 155961, 'p'}, {196608, 219547, 'r'},
    {262144, 275868, 'l'}, {327680, 330751, 'f'}, {393216, 404380, 'a'},
};

/* The first 32 bits of IPv6 networks. */
static const struct wh_range wh_v6[] = {
    {0x20010200, 0x200103ff, 'p'}, {0x20010400, 0x200105ff, 'a'}, {0x20010600, 0x20010bff, 'r'},
    {0x20010c00, 0x20010fff, 'p'}, {0x20011200, 0x200113ff, 'l'}, {0x20011400, 0x200117ff, 'r'},
    {0x20011800, 0x200119ff, 'a'}, {0x20011a00, 0x200141ff, 'r'}, {0x20014200, 0x200143ff, 'f'},
    {0x20014400, 0x200145ff, 'p'}, {0x20014600, 0x200147ff, 'r'}, {0x20014800, 0x200149ff, 'a'},
    {0x20014a00, 0x20014dff, 'r'}, {0x20015000, 0x20015fff, 'r'}, {0x20018000, 0x2001bfff, 'p'},
    {0x20030000, 0x20033fff, 'r'}, {0x24000000, 0x241fffff, 'p'}, {0x26000000, 0x261001ff, 'a'},
    {0x26200000, 0x262001ff, 'a'}, {0x26300000, 0x263fffff, 'a'}, {0x28000000, 0x280fffff, 'l'},
    {0x2a000000, 0x2a1fffff, 'r'}, {0x2c000000, 0x2c0fffff, 'f'},
};

/* Domains and their server, or `=' and the page that answers instead. */
static const struct { const char *domains, *server; } wh_domains[] = {
    { "com net", WH_VERISIGN },
    { "cc", WH_VERISIGN_CC },
    { "org", "whois.pir.org" },
    { "edu", "whois.educause.edu" },
    { "int arpa", WH_IANA },
    { "aero", "whois.aero" },
    { "au", "whois.auda.org.au" },
    { "be", "whois.dns.be" },
    { "br", "whois.registro.br" },
    { "ca", "whois.cira.ca" },
    { "cn", "whois.cnnic.cn" },
    { "co", "whois.registry.co" },
    { "de", "whois.denic.de" },
    { "dk", "whois.punktum.dk" },
    { "es", "=https://www.dominios.es/en" },
    { "eu", "whois.eu" },
    { "fi", "whois.fi" },
    { "gg", "whois.gg" },
    { "hk", "whois.hkirc.hk" },
    { "ie", "whois.weare.ie" },
    { "in", "whois.nixiregistry.in" },
    { "jp", "whois.jprs.jp" },
    { "kr", "whois.kr" },
    { "mil", "=" },
    { "mx", "whois.mx" },
    { "nl", "whois.domain-registry.nl" },
    { "no", "whois.norid.no" },
    { "nz", "whois.irs.net.nz" },
    { "pl", "whois.dns.pl" },
    { "pt", "whois.dns.pt" },
    { "ru su xn--p1ai", "whois.tcinet.ru" },
    { "se", "whois.iis.se" },
    { "sg", "whois.sgnic.sg" },
    { "to", "whois.tonic.to" },
    { "tw", "whois.twnic.net.tw" },
    { "ua", "whois.ua" },
    { "ws", "whois.website.ws" },
    { "za", "whois.registry.net.za" },
    /* registries below a top-level domain */
    { "eu.org", "whois.eu.org" },
    { "ac.uk", "whois.nic.ac.uk" },
    { "gov.uk", "whois.gov.uk" },
    { "priv.at", "whois.nic.priv.at" },
    { "e164.arpa", WH_RIPE },
    { "br.com cn.com de.com eu.com jpn.com ru.com sa.com uk.com us.com za.com", WH_CENTRALNIC },
    { "gb.net hu.net in.net jp.net se.net uk.net com.de", WH_CENTRALNIC },
    { NULL, NULL }
};

/* Those with a server that is called whois.nic.DOMAIN. */
static const char wh_nic[] =
    "ai ar asia at biz cat ch cl cloud club coop cz fr gov io it me museum name online post site store tech tel "
    "top tv uk us xxx xyz";

/* Names of the databases, before or behind a hyphen. */
static const struct { const char *part, *server; } wh_ends[] = {
    { "ripe", WH_RIPE }, { "mnt", WH_RIPE }, { "arin", WH_ARIN }, { "ap", WH_APNIC }, { "lacnic", WH_LACNIC },
    { "afrinic", WH_AFRINIC }, { "norid", "whois.norid.no" }, { "frnic", "whois.nic.fr" },
    { "nicat", "whois.nic.at" }, { "tel", "whois.nic.tel" }, { NULL, NULL }
}, wh_starts[] = {
    { "as", WH_RIPE }, { "fltr", WH_RIPE }, { "form", WH_RIPE }, { "pgpkey", WH_RIPE }, { "poem", WH_RIPE },
    { "prng", WH_RIPE }, { "rs", WH_RIPE }, { "rtrs", WH_RIPE }, { NULL, NULL }
};

/* ---- messages ---- */

static void __attribute__ ((noreturn, format (printf, 1, 2)))
wh_die (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
    exit (WH_FAILED);
}

static void __attribute__ ((noreturn))
wh_no_server (const char *why)
{
    puts (why);
    exit (WH_NONE);
}

#define WH_UNKNOWN_KIND "No whois server is known for this kind of object."
#define WH_UNKNOWN_NUMBER "Unknown AS number or IP network. Please upgrade this program."

static void
wh_interrupted (int signal_number)
{
    char text[] = "Interrupted by signal 00...\n";
    char *number = strchr (text, '0');
    if (signal_number > 9)
        *number++ = '0' + signal_number / 10;
    *number++ = '0' + signal_number % 10;
    memcpy (number, "...\n", 5);
    ssize_t done = write (STDERR_FILENO, text, strlen (text));
    (void) done;
    _exit (WH_FAILED);
}

/* ---- small things about text ---- */

static int
wh_starts_with (const char *text, const char *start)
{
    return !strncmp (text, start, strlen (start));
}

static int
wh_ends_with (const char *text, const char *end)
{
    size_t n = strlen (text), m = strlen (end);
    return n >= m && !strcmp (text + n - m, end);
}

/* Whether WORD is one of WORDS, which have a space between them. */
static int
wh_among (const char *words, const char *word)
{
    size_t n = strlen (word);
    for (const char *p = words; n && *p; p += strspn (p, " ")) {
        size_t m = strcspn (p, " ");
        if (m == n && !memcmp (p, word, n))
            return 1;
        p += m;
    }
    return 0;
}

static char *__attribute__ ((format (printf, 1, 2)))
wh_text (const char *format, ...)
{
    char *text;
    va_list args;
    va_start (args, format);
    int n = vasprintf (&text, format, args);
    va_end (args);
    if (n < 0)
        wh_die ("%s", strerror (ENOMEM));
    return text;
}

/* An IPv4 address with an optional network size: its first number, or -1. */
static int
wh_is_v4 (const char *s)
{
    int first = -1;
    for (int i = 0; i < 4; i++) {
        int n = 0, digits = 0;
        for (; isdigit ((unsigned char) *s) && digits < 4; digits++)
            n = n * 10 + *s++ - '0';
        if (!digits || n > 255 || (i < 3 && *s++ != '.'))
            return -1;
        if (!i)
            first = n;
    }
    return !*s || *s == '/' ? first : -1;
}

/* The number of `as123', or -1. */
static long long
wh_is_as (const char *s)
{
    size_t digits = strncasecmp (s, "as", 2) ? 0 : strspn (s + 2, "0123456789");
    return digits && digits < 16 && !s[2 + digits] ? atoll (s + 2) : -1;
}

/* What is asked for, as the servers want it: small letters, names in the
   form of DNS, and no dots and spaces at the end. Words before the last one
   are for the server and stay as they are. */
static char *
wh_normal (const char *text)
{
    char *s = xmalloc (strlen (text) * 4 + 1), *to = s;
    size_t used = strlen (text);
    while (used && (text[used - 1] == '.' || text[used - 1] == ' '))
        used--;
    const char *last = text;
    for (size_t i = 0; i < used; i++)
        if (text[i] == ' ')
            last = text + i;
    if (*text == '!')                   /* so does a NIC handle */
        last = text + used;
    mbstate_t from = { 0 }, back = { 0 };
    for (size_t left = used; left;) {
        wchar_t w;
        size_t n = mbrtowc (&w, text, left, &from);
        if (n == 0 || n > left) {
            memset (&from, 0, sizeof from);
            *to++ = *text++;
            left--;
            continue;
        }
        char out[MB_LEN_MAX];
        size_t m = text < last ? (size_t) -1 : wcrtomb (out, towlower (w), &back);
        if (m == (size_t) -1 || m > n * 4)
            memcpy (to, text, m = n);
        else
            memcpy (to, out, m);
        to += m;
        text += n;
        left -= n;
    }
    *to = '\0';
    if (!wh.utf8)
        return s;
    /* Every part between dots and spaces, when it has other letters. */
    char *dns = xmalloc (strlen (s) * 8 + 128), *end = dns;
    for (const char *p = s; *p;) {
        size_t n = strcspn (p, ". "), i = 0;
        while (i < n && (unsigned char) p[i] < 0x80)
            i++;
        char label[256];
        int m = i < n ? bos_dns_label (p, n, label, sizeof label) : -1;
        if (m > 0 && m <= 63) {
            memcpy (end, label, m);
            end += m;
        }
        else {
            memcpy (end, p, n);
            end += n;
        }
        p += n;
        if (*p)
            *end++ = *p++;
    }
    *end = '\0';
    free (s);
    return dns;
}

/* ---- asking ---- */

static double
wh_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}

static int
wh_ready (int fd, short what, double until)
{
    for (;;) {
        double left = until - wh_now ();
        struct pollfd p = { .fd = fd, .events = what };
        int n = left <= 0 ? 0 : poll (&p, 1, (int) (left * 1000) + 1);
        if (n > 0)
            return 1;
        if (!n)
            wh_die ("Timeout.");
        if (errno != EINTR)
            return 0;
    }
}

static int
wh_connect (const char *host, const char *port)
{
    struct addrinfo want = { .ai_socktype = SOCK_STREAM, .ai_flags = AI_ADDRCONFIG }, *list;
    if (!port || !*port)
        port = port ? "0" : "43";
    fflush (stdout);
    int error = getaddrinfo (host, port, &want, &list);
    if (error)
        wh_die ("getaddrinfo(%s): %s", host, bos_gai_text (error));
    int fd = -1, why = 0;
    double until = wh_now () + WH_WAIT;
    for (struct addrinfo *a = list; a && fd < 0; a = a->ai_next) {
        fd = socket (a->ai_family, a->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK, a->ai_protocol);
        if (fd < 0) {
            why = errno;
            continue;
        }
        why = connect (fd, a->ai_addr, a->ai_addrlen) ? errno : 0;
        if (why == EINPROGRESS) {
            socklen_t size = sizeof why;
            if (!wh_ready (fd, POLLOUT, until) || getsockopt (fd, SOL_SOCKET, SO_ERROR, &why, &size))
                why = errno;
        }
        if (why) {
            close (fd);
            fd = -1;
        }
    }
    freeaddrinfo (list);
    if (fd < 0)
        wh_die ("connect: %s", strerror (why));
    return fd;
}

/* The whole answer of HOST to QUERY. */
static char *
wh_ask (const char *host, const char *port, const char *query, size_t *size)
{
    int fd = wh_connect (host, port);
    char *line = wh_text ("%s\r\n", query);
    double until = wh_now () + WH_WAIT;
    for (size_t sent = 0, all = strlen (line); sent < all;) {
        ssize_t n = send (fd, line + sent, all - sent, MSG_NOSIGNAL);
        if (n > 0)
            sent += n;
        else if (n < 0 && errno == EAGAIN)
            wh_ready (fd, POLLOUT, until);
        else if (n < 0 && errno != EINTR)
            wh_die ("write: %s", strerror (errno));
    }
    free (line);
    size_t used = 0, space = 8192;
    char *answer = xmalloc (space);
    for (;;) {
        if (used + 1 == space)
            answer = xrealloc (answer, space *= 2);
        ssize_t n = recv (fd, answer + used, space - used - 1, 0);
        if (n > 0) {
            used += n;
            until = wh_now () + WH_WAIT;
        }
        else if (n < 0 && errno == EAGAIN)
            wh_ready (fd, POLLIN, until);
        else if (n < 0 && errno == EINTR)
            continue;
        else if (n < 0 && !used)
            wh_die ("read: %s", strerror (errno));
        else
            break;
    }
    close (fd);
    answer[used] = '\0';
    *size = used;
    return answer;
}

/* ---- answers ---- */

/* The next line of an answer of SIZE bytes, without what follows a carriage
   return or a zero byte; NULL behind the last one. */
static char *
wh_line (char *answer, size_t size, size_t *at)
{
    if (*at >= size)
        return NULL;
    char *line = answer + *at, *end = memchr (line, '\n', size - *at);
    if (end)
        *end = '\0';
    *at = end ? (size_t) (end - answer) + 1 : size;
    line[strcspn (line, "\r")] = '\0';
    return line;
}

/* A line that is no UTF-8 is taken for Latin-1. */
static void
wh_put (const char *line)
{
    if (wh.utf8 && mbstowcs (NULL, line, 0) == (size_t) -1)
        for (; *line; line++) {
            unsigned char c = *line;
            if (c >= 0x80)
                putchar (0xc0 | c >> 6);
            putchar (c < 0x80 ? c : 0x80 | (c & 0x3f));
        }
    else
        fputs (line, stdout);
    putchar ('\n');
}

/* Whether a paragraph is about what one may do with the answer. */
static int
wh_is_legal (char *const *lines, size_t count)
{
    static const char *const signs[] = {
        "terms of use", "terms and conditions", "terms & conditions", "copyright", "lawful purpose", "you agree",
        "not authorized", "information purposes only", "informational purposes", "legal notice", "all rights reserved",
        "registry database contains only", NULL
    };
    for (size_t i = 0; i < count; i++)
        for (int k = 0; signs[k]; k++)
            if (strcasestr (lines[i], signs[k]))
                return 1;
    return 0;
}

/* Show an answer, cutting it into LINES, which end with NULL. */
static char **
wh_show (char *answer, size_t size)
{
    size_t count = 0, space = 64, at = 0;
    char **lines = xmalloc (space * sizeof *lines), *line;
    while ((line = wh_line (answer, size, &at))) {
        if (count + 1 == space)
            lines = xrealloc (lines, (space *= 2) * sizeof *lines);
        lines[count++] = line;
    }
    lines[count] = NULL;
    for (size_t i = 0; i < count;) {
        size_t end = i;
        while (end < count && lines[end][strspn (lines[end], " \t%#")])
            end++;
        int hide = wh.no_legal && end > i && wh_is_legal (lines + i, end - i);
        for (; i < end; i++)
            if (!hide)
                wh_put (lines[i]);
        if (i < count) {
            if (!hide)
                wh_put (lines[i]);
            i++;
        }
    }
    fflush (stdout);
    if (ferror (stdout))
        wh_die ("write: %s", strerror (errno));
    return lines;
}

/* What follows LABEL at the start of a line, without spaces around it. */
static char *
wh_value (char *line, const char *label)
{
    if (!wh_starts_with (line, label))
        return NULL;
    line += strlen (label);
    line += strspn (line, " \t");
    size_t n = strlen (line);
    while (n && isspace ((unsigned char) line[n - 1]))
        n--;
    line[n] = '\0';
    return line;
}

/* Cut `host:port', `[address]:port' and `whois://host:port/' into the host
   and the port, which is NULL without one. */
static char *
wh_split (const char *text, char **port)
{
    const char *scheme = strstr (text, "://");
    if (scheme)
        text = scheme + 3;
    char *host = savestring (text + (*text == '[')), *end;
    *port = NULL;
    if (*text == '[' && (end = strchr (host, ']'))) {
        *end++ = '\0';
        if (*end == ':')
            *port = end + 1;
    }
    else {
        end = strchr (host, ':');
        if (end && !strchr (end + 1, ':')) {    /* two are an IPv6 address */
            *end = '\0';
            *port = end + 1;
        }
        host[strcspn (host, "/")] = '\0';
    }
    if (*port)
        (*port)[strcspn (*port, "/")] = '\0';
    if (*port && !**port)
        *port = NULL;
    return host;
}

/* ---- which server ---- */

static const char *
wh_registry (char letter)
{
    switch (letter) {
    case 'a': return WH_ARIN;
    case 'r': return WH_RIPE;
    case 'p': return WH_APNIC;
    case 'l': return WH_LACNIC;
    case 'f': return WH_AFRINIC;
    default: return NULL;
    }
}

static const char *
wh_in_ranges (const struct wh_range *ranges, size_t count, uint32_t number)
{
    for (size_t i = 0; i < count; i++)
        if (number >= ranges[i].first && number <= ranges[i].last)
            return wh_registry (ranges[i].registry);
    return NULL;
}

#define WH_IN(table, number) wh_in_ranges (table, sizeof (table) / sizeof *(table), number)

/* The first line of /etc/whois.conf whose expression fits. */
static char *
wh_configured (const char *object)
{
    FILE *f = fopen ("/etc/whois.conf", "re");
    char *line = NULL, *server = NULL;
    size_t space = 0;
    while (f && !server && getline (&line, &space, f) > 0) {
        char *rest = line, *pattern, *host;
        do
            pattern = strsep (&rest, " \t\r\n");
        while (pattern && !*pattern);
        if (!pattern || *pattern == '#')
            continue;
        do
            host = strsep (&rest, " \t\r\n");
        while (host && !*host);
        if (!host)
            wh_die ("Cannot parse this line of /etc/whois.conf: %s", pattern);
        regex_t re;
        if (regcomp (&re, pattern, REG_EXTENDED | REG_ICASE | REG_NOSUB))
            wh_die ("Invalid regular expression in /etc/whois.conf: %s", pattern);
        if (!regexec (&re, object, 0, NULL, 0))
            server = savestring (host);
        regfree (&re);
    }
    if (f)
        fclose (f);
    free (line);
    return server;
}

/* The server for a domain from the lists; `=' and a page when it has none. */
static const char *
wh_listed (const char *domain)
{
    for (int i = 0; wh_domains[i].domains; i++)
        if (wh_among (wh_domains[i].domains, domain))
            return wh_domains[i].server;
    return wh_among (wh_nic, domain) ? wh_text ("whois.nic.%s", domain) : NULL;
}

/* The same from IANA. The records of some domains name no server although
   there is one, with the usual name. */
static const char *
wh_from_iana (const char *top)
{
    size_t size, at = 0;
    char *answer = wh_ask (WH_IANA, NULL, top, &size), *line, *value, *page = "";
    int known = 0;
    while ((line = wh_line (answer, size, &at)))
        if ((value = wh_value (line, "whois:")) && *value)
            return value;
        else if (wh_value (line, "domain:"))
            known = 1;
        else if ((value = wh_value (line, "remarks:")) && (value = wh_value (value, "Registration information:")))
            page = value;
    if (!known)
        return NULL;
    char *usual = wh_text ("whois.nic.%s", top);
    struct addrinfo want = { .ai_socktype = SOCK_STREAM }, *list;
    if (getaddrinfo (usual, "43", &want, &list))
        return wh_text ("=%s", page);
    freeaddrinfo (list);
    return usual;
}

static const char *
wh_for_v4 (const char *object)
{
    int first = wh_is_v4 (object);
    const char *server = first < 0 ? NULL : wh_registry (wh_v4[first]);
    if (!server)
        wh_no_server (WH_UNKNOWN_KIND);
    return server;
}

/* The server for an IPv6 address or network. An address that has one of IPv4
   within it is changed to that. */
static const char *
wh_for_v6 (char **object)
{
    char *address = savestring (*object);
    address[strcspn (address, "/")] = '\0';
    struct in6_addr a;
    int whole = inet_pton (AF_INET6, address, &a) == 1;
    char *end;
    unsigned long first = strtoul (address, &end, 16), second = *end == ':' ? strtoul (end + 1, NULL, 16) : 0;
    free (address);
    if (!first)
        wh_no_server (WH_UNKNOWN_KIND);
    int six = first == 0x2002;
    if (six || (first == 0x2001 && !second)) {
        unsigned char v4[4] = { 0 };
        for (int i = 0; whole && i < 4; i++)
            v4[i] = six ? a.s6_addr[2 + i] : a.s6_addr[12 + i] ^ 0xff;
        *object = wh_text ("%d.%d.%d.%d", v4[0], v4[1], v4[2], v4[3]);
        printf ("\nQuerying for the IPv4 endpoint %s of a %s IPv6 address.\n\n", *object, six ? "6to4" : "Teredo");
        return wh_for_v4 (*object);
    }
    const char *server = first > 0xffff || second > 0xffff ? NULL : WH_IN (wh_v6, (uint32_t) (first << 16 | second));
    if (!server)
        wh_no_server (WH_UNKNOWN_NUMBER);
    return server;
}

/* The server for the names of addresses below in-addr.arpa and ip6.arpa;
   NULL when OBJECT is none of them. */
static const char *
wh_for_reverse (const char *object)
{
    int six = wh_ends_with (object, ".ip6.arpa");
    if (!six && !wh_ends_with (object, ".in-addr.arpa"))
        return NULL;
    const char *end = object + strlen (object) - strlen (six ? ".ip6.arpa" : ".in-addr.arpa"), *p = end;
    uint32_t bits = 0;
    int labels = 0;
    while (p > object) {                /* from the last label to the first */
        const char *stop = p;
        while (p > object && p[-1] != '.')
            p--;
        size_t n = stop - p;
        if (!n || n > (six ? 1 : 3) || strspn (p, six ? "0123456789abcdef" : "0123456789") < n)
            wh_no_server (WH_UNKNOWN_KIND);
        if (six && labels < 8)
            bits |= (uint32_t) strtoul ((char[]) { *p, 0 }, NULL, 16) << (28 - 4 * labels);
        else if (!six && !labels)
            bits = strtoul (p, NULL, 10);
        labels++;
        if (p > object)
            p--;
    }
    const char *server = six ? labels > 4 ? WH_IN (wh_v6, bits) : NULL
                             : labels < 4 && bits < 256 ? wh_registry (wh_v4[bits]) : NULL;
    if (!server)
        wh_no_server (six && labels > 4 ? WH_UNKNOWN_NUMBER : WH_UNKNOWN_KIND);
    return server;
}

/* The server for a domain, or for a top-level domain itself. */
static const char *
wh_for_domain (const char *object)
{
    const char *dot = strrchr (object, '.'), *top = dot ? dot + 1 : object;
    size_t letters = strspn (top, "abcdefghijklmnopqrstuvwxyz");
    int name = wh_starts_with (top, "xn--") ? strspn (top, "abcdefghijklmnopqrstuvwxyz0123456789-") == strlen (top)
                                            : letters > 1 && !top[letters];
    if (!name || dot == object || strlen (top) > 63 || strpbrk (object, "@/")
        || (!dot && wh_among ("root localhost", top)))
        wh_no_server (WH_UNKNOWN_KIND);
    if (dot) {                          /* the last two labels may have a registry of their own */
        const char *two = dot;
        while (two > object && two[-1] != '.')
            two--;
        const char *server = two > object ? wh_listed (two) : NULL;
        if (server)
            return server;
        if ((server = wh_for_reverse (object)))
            return server;
    }
    const char *server = wh_listed (top);
    if (!server)
        server = wh_from_iana (top);
    if (!server)
        wh_no_server (WH_UNKNOWN_KIND);
    if (!dot)
        return WH_IANA;
    if (*server == '=') {
        if (server[1])
            printf ("This TLD has no whois server, but you can access the whois database at\n%s\n", server + 1);
        else
            puts ("This TLD has no whois server.");
        exit (WH_NONE);
    }
    return server;
}

/* The server for OBJECT. It ends the command when there is none. */
static const char *
wh_choose (char **object)
{
    const char *s = *object, *server = wh_configured (s);
    if (server)
        return server;
    if (!*s)
        return WH_RIPE;
    if (strchr (s, ':') && (*s == ':' || s[strspn (s, "0123456789abcdef")] == ':'))
        return wh_for_v6 (object);
    if (wh_is_v4 (s) >= 0)
        return wh_for_v4 (s);
    long long as = wh_is_as (s);
    if (!as)
        wh_no_server (WH_UNKNOWN_NUMBER);
    if (as > 0) {
        server = as > UINT32_MAX ? NULL : WH_IN (wh_as, (uint32_t) as);
        if (!server && as < 65536)      /* set apart for special uses */
            server = as < 64512 ? WH_ARIN : WH_RIPE;
        if (!server)
            wh_no_server (WH_UNKNOWN_KIND);
        return server;
    }
    if (wh_starts_with (s, "as "))
        return WH_ARIN;
    const char *hyphen = strchr (s, '-');
    if (!strpbrk (s, ".@ ") && !wh_starts_with (s, "xn--")) {
        if (hyphen) {
            const char *last = strrchr (s, '-') + 1;
            for (int i = 0; wh_ends[i].part; i++)
                if (!strcasecmp (last, wh_ends[i].part))
                    return wh_ends[i].server;
            for (int i = 0; wh_starts[i].part; i++)
                if (strlen (wh_starts[i].part) == (size_t) (hyphen - s)
                    && !strncasecmp (s, wh_starts[i].part, hyphen - s))
                    return wh_starts[i].server;
            return WH_ARIN;
        }
        if (*s == '!')
            return "whois.networksolutions.com";
    }
    return wh_for_domain (s);
}

/* ---- what the servers want to read ---- */

/* The line for SERVER that asks for OBJECT. */
static char *
wh_query (const char *server, const char *object)
{
    static const char like_ripe[] = WH_RIPE " " WH_APNIC " " WH_AFRINIC " whois.tcinet.ru whois.ripn.net whois.nic.ir "
                                    "whois.register.si";
    const char *flags = wh.flags ? wh.flags : "";
    if (wh_among (like_ripe, server))
        return wh_text ("-V Md5.6.3 %s%s%s", flags, strcmp (server, WH_RIPE) ? "" : "--charset UTF-8 ", object);
    int spaces = strchr (object, ' ') != NULL;
    if (!strcmp (server, WH_ARIN) && !spaces) {
        if (wh_is_as (object) >= 0)
            return wh_text ("%sa %s", flags, object + 2);
        if (wh_is_v4 (object) >= 0 || strchr (object, ':'))
            return wh_text ("%s%s%s", flags, strchr (object, '/') ? "r + = " : "n + ", object);
    }
    if (!*flags && !strcmp (server, "whois.denic.de") && !spaces && strchr (object, '.'))
        return wh_text ("-T dn,ace %s", object);
    if (!*flags && wh_among ("whois.punktum.dk whois.dk-hostmaster.dk", server))
        return wh_text ("--charset=utf-8 %s%s", spaces ? "" : "--show-handles ", object);
    if (!*flags && !strcmp (server, "whois.corenic.net"))
        return wh_text ("-C UTF-8 %s", object);
    if (!*flags && wh_among ("whois.jprs.jp whois.nic.ad.jp", server) && !strchr (object, '/'))
        return wh_text ("%s/e", object);        /* in English */
    return wh_text ("%s%s", flags, object);
}

static void
wh_say_server (const char *server, const char *query)
{
    if (!wh.verbose)
        return;
    printf ("Using server %s.\n", server);
    if (query)
        printf ("Query string: \"%s\"\n\n", query);
}

/* Ask SERVER for OBJECT, and the servers that an answer names. */
static void
wh_follow (const char *server, const char *port, const char *object)
{
    for (int i = 0; i < WH_REFERRALS; i++) {
        char *query = wh_query (server, object);
        wh_say_server (server, query);
        size_t size;
        char *answer = wh_ask (server, port, query, &size), **lines = wh_show (answer, size), *next = NULL, *value;
        const char *label = !strcmp (server, WH_ARIN) ? "ReferralServer:" : !strcmp (server, WH_IANA) ? "refer:" : NULL;
        for (char **l = lines; label && *l; l++)
            if ((value = wh_value (*l, label)) && *value && !wh_starts_with (value, "http"))
                next = value;           /* the last one is the closest */
        if (!next || wh.no_recursion || strchr (object, ' '))
            return;
        char *new_port, *host = wh_split (next, &new_port);
        if (!*host || !strcasecmp (host, server))
            return;
        printf ("\n\nFound a referral to %s%s%s.\n\n", host, new_port ? ":" : "", new_port ? new_port : "");
        server = host;
        port = new_port;
    }
}

/* Ask the registry of a domain that leaves the details to the registrar, and
   then the registrar. The registry's line about it is wanted for success. */
static int
wh_ask_registrar (const char *server, const char *object)
{
    const char *dot = strchr (object, '.');
    int verisign = !strcmp (server, WH_VERISIGN) || !strcmp (server, WH_VERISIGN_CC);
    char *query = verisign && dot && dot != object && !strchr (dot + 1, '.') && !strchr (object, ' ')
                      ? wh_text ("domain %s", object) : savestring (object);
    wh_say_server (server, NULL);
    size_t size;
    char *answer = wh_ask (server, NULL, query, &size), **lines = wh_show (answer, size), *registrar = NULL;
    int named = 0, host_name = 0;
    for (char **l = lines; *l && !registrar; l++) {
        char *line = *l + strspn (*l, " ");
        named |= wh_starts_with (line, "Domain Name:");
        host_name |= wh_starts_with (line, "Server Name:");
        if (named || host_name)
            registrar = wh_value (line, "Registrar WHOIS Server:");
    }
    if (!registrar)
        return WH_NONE;
    char *port, *host = wh_split (registrar, &port);
    if (!strcasecmp (host, server))
        return WH_NONE;
    if (!*host || host_name || wh.no_recursion)
        return EXECUTION_SUCCESS;
    wh_say_server (host, object);
    answer = wh_ask (host, port, object, &size);
    wh_show (answer, size);
    return EXECUTION_SUCCESS;
}

/* First IANA, whose answer is shown, then the server that it names. */
static int
wh_ask_iana (const char *object)
{
    wh_say_server (WH_IANA, NULL);
    size_t size;
    char *answer = wh_ask (WH_IANA, NULL, object, &size), **lines = wh_show (answer, size), *next = NULL;
    for (char **l = lines; *l && !next; l++)
        next = wh_value (*l, "refer:");
    char *port, *host = next ? wh_split (next, &port) : NULL;
    if (!host || !*host || !strcasecmp (host, WH_IANA))
        return WH_NONE;
    wh_follow (host, port, object);
    return EXECUTION_SUCCESS;
}

/* ---- the command ---- */

enum { WH_VERBOSE = BOS_OPT_FIRST, WH_NO_RECURSION, WH_LONG_FLAG, WH_LONG_FLAG_VALUE, WH_TYPES };

static const struct bos_longopt wh_long[] = {
    { "version", BOS_NO_ARG, BOS_OPT_VERSION },
    { "verbose", BOS_NO_ARG, WH_VERBOSE },
    { "help", BOS_NO_ARG, BOS_OPT_HELP },
    { "host", BOS_REQ_ARG, 'h' },
    { "port", BOS_REQ_ARG, 'p' },
    { "no-recursion", BOS_NO_ARG, WH_NO_RECURSION },
    /* the long names of RIPE's own flags */
    { "no-referenced", BOS_NO_ARG, 'r' },
    { "no-filtering", BOS_NO_ARG, 'B' },
    { "no-grouping", BOS_NO_ARG, 'G' },
    { "no-personal", BOS_NO_ARG, WH_LONG_FLAG },
    { "no-tag-info", BOS_NO_ARG, WH_LONG_FLAG },
    { "abuse-contact", BOS_NO_ARG, 'b' },
    { "all-sources", BOS_NO_ARG, 'a' },
    { "brief", BOS_NO_ARG, 'F' },
    { "diff-versions", BOS_REQ_ARG, WH_LONG_FLAG_VALUE },
    { "filter-tag-exclude", BOS_REQ_ARG, WH_LONG_FLAG_VALUE },
    { "filter-tag-include", BOS_REQ_ARG, WH_LONG_FLAG_VALUE },
    { "list-versions", BOS_NO_ARG, WH_LONG_FLAG },
    { "primary-keys", BOS_NO_ARG, 'K' },
    { "resource", BOS_NO_ARG, WH_LONG_FLAG },
    { "select-types", BOS_REQ_ARG, 'T' },
    { "show-tag-info", BOS_NO_ARG, WH_LONG_FLAG },
    { "show-version", BOS_REQ_ARG, WH_LONG_FLAG_VALUE },
    { "sources", BOS_REQ_ARG, 's' },
    { "template", BOS_REQ_ARG, 't' },
    { "types", BOS_NO_ARG, WH_TYPES },
    { NULL, 0, 0 }
};

static const char *wh_host;
static int wh_no_object;                /* a flag that asks about the server */

static void __attribute__ ((noreturn))
wh_misuse (void)
{
    fflush (stdout);
    dup2 (STDERR_FILENO, STDOUT_FILENO);
    if (!bos_gnu_help ("whois"))
        builtin_help ();
    fflush (stdout);
    exit (WH_NONE);
}

static void
wh_add_flag (const char *flag, const char *value)
{
    char *old = wh.flags;
    wh.flags = wh_text ("%s%s%s%s ", old ? old : "", flag, value ? " " : "", value ? value : "");
    free (old);
}

static void
wh_options (bos_getopt *g)
{
    for (int c; (c = bos_getopt_next (g)) != -1;)
        switch (c) {
        case 'h': wh_host = g->optarg; break;
        case 'p': wh.port = g->optarg; break;
        case 'H': wh.no_legal = 1; break;
        case 'I': wh.iana_first = 1; wh_host = NULL; break;
        case WH_VERBOSE: wh.verbose = 1; break;
        case WH_NO_RECURSION: wh.no_recursion = 1; break;
        case WH_LONG_FLAG:
        case WH_LONG_FLAG_VALUE:
        case WH_TYPES:
            wh_add_flag (wh_text ("--%s", g->longname), c == WH_LONG_FLAG_VALUE ? g->optarg : NULL);
            wh_no_object |= c == WH_TYPES;
            break;
        case 'g': case 'i': case 's': case 'T':
            wh_add_flag ((char[]) { '-', c, 0 }, g->optarg);
            break;
        case 'q': case 't': case 'v':
            wh_no_object = 1;
            wh_add_flag ((char[]) { '-', c, 0 }, g->optarg);
            break;
        case BOS_OPT_HELP:
            if (!bos_gnu_help ("whois"))
                builtin_help ();
            fflush (stdout);
            exit (EXECUTION_SUCCESS);
        case BOS_OPT_VERSION:
            puts ("Version 5.6.3.\n\nThis is the one of bash-os, which follows that version.");
            exit (EXECUTION_SUCCESS);
        case BOS_OPT_ERROR:
            wh_misuse ();
        default:
            wh_add_flag ((char[]) { '-', c, 0 }, NULL);
        }
}

static WORD_LIST *wh_words;

static void
wh_program (int argc, char **argv)
{
    static const char letters[] = "abBcdFg:Gh:Hi:IKlLmMp:q:rRs:t:T:v:x";
    static const char registrars[] = WH_VERISIGN " " WH_VERISIGN_CC " whois.nic.tv whois.nic.me whois.nic.pr "
                                     "whois.nixiregistry.in whois.identitydigital.services";
    (void) argc;
    (void) argv;
    bos_pipe_as_given ();
    if (signal (SIGINT, SIG_IGN) != SIG_IGN)
        signal (SIGINT, wh_interrupted);
    signal (SIGTERM, wh_interrupted);
    wh.utf8 = !strcmp (nl_langinfo (CODESET), "UTF-8");

    bos_getopt g;
    const char *given = getenv ("WHOIS_OPTIONS");
    if (given && *given) {              /* read before those of the command line */
        WORD_LIST *words = NULL;
        char *rest = savestring (given), *word;
        while ((word = strsep (&rest, " \t")))
            if (*word)
                words = make_word_list (make_word (word), words);
        bos_getopt_init (&g, "whois", letters, wh_long, REVERSE_LIST (words, WORD_LIST *));
        g.no_hint = 1;
        wh_options (&g);
    }
    bos_getopt_init (&g, "whois", letters, wh_long, wh_words);
    g.no_hint = 1;
    wh_options (&g);
    if (!g.noperands && !wh_no_object)
        wh_misuse ();

    size_t size = 1;
    for (int i = 0; i < g.noperands; i++)
        size += strlen (g.operands[i]) + 1;
    char *all = xmalloc (size), *end = all;
    *all = '\0';
    for (int i = 0; i < g.noperands && !wh_no_object; i++)
        end += sprintf (end, "%s%s", i ? " " : "", g.operands[i]);
    char *object = wh_normal (all);
    int nothing = *all && !*object;     /* only dots and spaces */

    if (wh_host) {
        char *port, *host = wh_split (wh_host, &port);
        for (char *p = host; *p; p++)
            *p = tolower ((unsigned char) *p);
        if (port)
            wh.port = port;
        const char *server = *host ? host : WH_ARIN;
        if (wh.flags && !wh_starts_with (wh_query (server, ""), "-V "))
            puts ("Warning: RIPE flags used with a traditional server.");
        wh_follow (server, wh.port, object);
        exit (EXECUTION_SUCCESS);
    }
    if (wh.iana_first)
        exit (wh_ask_iana (object));
    if (nothing && !wh.flags)
        wh_no_server (WH_UNKNOWN_KIND);
    const char *server = wh.flags ? WH_RIPE : wh_choose (&object);
    if (wh_among (registrars, server))
        exit (wh_ask_registrar (server, object));
    wh_follow (server, wh.port, object);
    exit (EXECUTION_SUCCESS);
}

int
whois_builtin (WORD_LIST *list)
{
    wh_words = list;
    return bos_run_apart (list, wh_program);
}

char *whois_doc[] = {
    "Show who has a domain, an IP address or network, an AS number or another",
    "OBJECT of the registries. The server is chosen by the kind of object.",
    "",
    "  -h, --host=HOST[:PORT]  ask HOST",
    "  -p, --port=PORT        connect to PORT, a number or a name",
    "  -I                     ask whois.iana.org first, then the server it names;",
    "                         IANA sees all that you ask for",
    "  -H                     leave out paragraphs about terms of use",
    "      --verbose          name the servers, and show what is sent to them",
    "      --no-recursion     do not go on to the servers that an answer names",
    "      --help             show this help",
    "      --version          show the version",
    "",
    "For the server of RIPE and those that understand the same flags:",
    "  -l, -L                 the next larger network, or all larger ones",
    "  -m, -M                 the next smaller networks, or all smaller ones",
    "  -c                     the smallest one that names a team for incidents",
    "  -x                     only the network exactly as given",
    "  -b                     only the network and where to report abuse",
    "  -B                     show everything, with addresses for mail",
    "  -G                     do not sort related objects together",
    "  -d                     also the domains for looking up names of addresses",
    "  -i ATTR[,ATTR]...      objects that have OBJECT in one of these attributes",
    "  -T TYPE[,TYPE]...      only objects of these types",
    "  -K                     only the main attributes",
    "  -r                     without the contacts",
    "  -R                     the copy that the server has, without going on",
    "  -a                     look in all databases of the server",
    "  -s NAME[,NAME]...      look in these databases",
    "  -g NAME:FIRST-LAST     the changes with these numbers in a database",
    "  -t TYPE, -v TYPE       the attributes of a type, briefly or explained",
    "  -q KEYWORD             about the server: version, sources or types",
    "",
    "WHOIS_OPTIONS may hold options that are read first. A line of",
    "/etc/whois.conf has a regular expression and the server for what fits it.",
    "",
    "A top-level domain that this command does not know is looked up at",
    "whois.iana.org, which sees only that part of the name.",
    "",
    "Exit Status:",
    "0; 1 without a server or an entry of the registrar, or for wrong options;",
    "2 when a server cannot be reached.",
    (char *) NULL
};

struct builtin whois_struct = {
    "whois", whois_builtin, BUILTIN_ENABLED, whois_doc,
    "whois [-h HOST] [-p PORT] [-HI] [--verbose] [--no-recursion] [RIPE-FLAG]... OBJECT...", 0
};
