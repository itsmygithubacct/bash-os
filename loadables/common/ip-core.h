/* SPDX-License-Identifier: MIT */
/* The common parts of the ip command: options, words, one writer for text and
   JSON, netlink, and the names of tables, protocols and scopes. Written from
   the manual pages, the headers of the kernel and what the ip of Debian does. */
#ifndef BASHOS_IP_CORE_H
#define BASHOS_IP_CORE_H

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fib_rules.h>
#include <linux/if_addr.h>
#include <linux/if_link.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netdb.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#ifndef ALTIFNAMSIZ
#define ALTIFNAMSIZ 128
#endif
#ifndef RTA_FLOWLABEL
#define RTA_FLOWLABEL 31
#endif
/* Names that headers older than Linux 6.10 lack; the numbers are fixed. */
#ifndef FRA_DSCP
#define FRA_DSCP 25
#endif
#ifndef IFLA_BOND_COUPLED_CONTROL
#define IFLA_BOND_COUPLED_CONTROL 32
#endif
#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif

enum ip_color { IP_PLAIN, IP_CYAN, IP_YELLOW, IP_MAGENTA, IP_BLUE, IP_GREEN, IP_RED };

/* What is allocated while a command runs; all of it goes at the end. */
struct ip_piece { struct ip_piece *next; _Alignas (max_align_t) char data[]; };

struct ip_state {
    int family, stats, details, oneline, brief, json, pretty, human, iec, numeric, resolve, color, stamp, echo, force, all;
    int loops;                          /* -l: how often flush repeats */
    int fd;                             /* the netlink socket, or -1 */
    int protocol, rcvbuf;
    uint32_t seq;
    WORD_LIST *w;                       /* the next word */
    const char *last;                   /* the word before it */
    const char *object;
    jmp_buf stop;
    struct ip_piece *pieces;
    /* JSON: what is open, and whether it has members already. */
    int netns_fd;                       /* for link set netns, or -1 */
    int depth;
    char open[32], filled[32];
    int apart;                          /* this process is only for one command */
    int hard;                           /* the command ended with an error that ends a batch too */
};

static struct ip_state ip = { .fd = -1 };

/* End the command. 255 ends a batch as well; IP_SOFT is also 255 for the
   caller, but a batch with -force goes on after it. */
enum { IP_SOFT = 256 + 255 };

static void ip_die (int status) __attribute__ ((noreturn));
static void
ip_die (int status)
{
    ip.hard |= status == 255;
    if (status == IP_SOFT)
        status = 255;
    fflush (stdout);
    longjmp (ip.stop, status + 1);
}

/* A message as ip writes them, without a name before it, and the end. */
static void ip_fail (int, const char *, ...) __attribute__ ((noreturn, format (printf, 2, 3)));
static void
ip_fail (int status, const char *format, ...)
{
    va_list ap;
    fflush (stdout);
    va_start (ap, format);
    vfprintf (stderr, format, ap);
    va_end (ap);
    fputc ('\n', stderr);
    ip_die (status);
}

static void *
ip_alloc (size_t n)
{
    struct ip_piece *p = calloc (1, sizeof *p + n);
    if (!p)
        ip_fail (1, "%s", strerror (ENOMEM));
    p->next = ip.pieces;
    ip.pieces = p;
    return p->data;
}

static char *
ip_copy (const char *text)
{
    size_t n = strlen (text) + 1;
    return memcpy (ip_alloc (n), text, n);
}

static char *ip_text (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static char *
ip_text (const char *format, ...)
{
    char small[512], *text = small;
    va_list ap;
    va_start (ap, format);
    int n = vsnprintf (small, sizeof small, format, ap);
    va_end (ap);
    if (n < 0)
        ip_fail (1, "%s", strerror (errno));
    if ((size_t) n >= sizeof small) {
        text = ip_alloc ((size_t) n + 1);
        va_start (ap, format);
        vsnprintf (text, (size_t) n + 1, format, ap);
        va_end (ap);
        return text;
    }
    return ip_copy (small);
}

static void
ip_free_until (struct ip_piece *kept)
{
    while (ip.pieces && ip.pieces != kept) {
        struct ip_piece *next = ip.pieces->next;
        free (ip.pieces);
        ip.pieces = next;
    }
}

/* ---- words ---- */

/* Whether WORD is NAME or the start of it. */
static int
ip_is (const char *word, const char *name)
{
    return *word && !strncmp (word, name, strlen (word));
}

static int
ip_same (const char *word, const char *name)
{
    return !strcmp (word, name);
}

static const char *
ip_word (void)
{
    return ip.w ? ip.w->word->word : NULL;
}

/* The word after an option. */
static const char *
ip_need (void)
{
    if (!ip.w)
        ip_fail (255, "Command line is not complete. Try option \"help\"");
    const char *word = ip.w->word->word;
    ip.w = ip.w->next;
    return ip.last = word;
}

/* WORD in full: the first of WORDS that starts with it, or WORD itself. A name
   after = is only for the whole word. The order says what a short word means. */
static const char *
ip_full (const char *word, const char *words)
{
    size_t n = strlen (word);
    while (*words) {
        int whole = *words == '=';
        const char *name = words + whole;
        size_t length = strcspn (name, " ");
        if (n && (whole ? n == length : n <= length) && !strncmp (word, name, n)) {
            char *full = ip_alloc (length + 1);
            memcpy (full, name, length);
            return full;
        }
        words = name + length;
        words += strspn (words, " ");
    }
    return word;
}

static void ip_bad (const char *, const char *) __attribute__ ((noreturn));
static void
ip_bad (const char *word, const char *why)
{
    ip_fail (255, "Error: argument \"%s\" is wrong: %s", word, why);
}

/* A few of the messages end with an empty line. */
static void ip_bad2 (const char *, const char *) __attribute__ ((noreturn));
static void
ip_bad2 (const char *word, const char *why)
{
    ip_fail (255, "Error: argument \"%s\" is wrong: %s\n", word, why);
}

static void ip_twice (const char *, const char *) __attribute__ ((noreturn));
static void
ip_twice (const char *name, const char *word)
{
    ip_fail (255, "Error: either \"%s\" is duplicate, or \"%s\" is garbage.", name, word);
}

static void ip_second (const char *, const char *) __attribute__ ((noreturn));
static void
ip_second (const char *name, const char *word)
{
    ip_fail (255, "Error: duplicate \"%s\": \"%s\" is the second value.", name, word);
}

static void ip_no_device (const char *) __attribute__ ((noreturn));
static void
ip_no_device (const char *name)
{
    ip_fail (1, "Cannot find device \"%s\"", name);
}

/* A number of at most MOST in any base of C. */
static int
ip_number (const char *word, unsigned long long most, unsigned long long *value)
{
    char *end;
    if (!*word || strchr (word, '-') || isspace ((unsigned char) *word))
        return -1;
    errno = 0;
    *value = strtoull (word, &end, 0);
    return *end || errno || *value > most ? -1 : 0;
}

static unsigned
ip_need_number (const char *why, unsigned long long most, int two)
{
    unsigned long long v;
    const char *word = ip_need ();
    if (ip_number (word, most, &v) < 0) {
        if (two)
            ip_bad2 (word, why);
        ip_bad (word, why);
    }
    return (unsigned) v;
}

static int
ip_on_off (const char *option)
{
    const char *word = ip_need ();
    if (ip_same (word, "on"))
        return 1;
    if (ip_same (word, "off"))
        return 0;
    ip_fail (1, "Error: argument of \"%s\" must be \"on\" or \"off\", not \"%s\"", option, word);
}

/* The same where Debian's ip says it in another way, each with its own status. */
static int
ip_off_on (const char *option, int status)
{
    const char *word = ip_need ();
    if (strcmp (word, "on") && strcmp (word, "off"))
        ip_fail (status, "Error: argument of \"%s\" must be one of \"off\", \"on\", not \"%s\"", option, word);
    return word[1] == 'n';
}

/* ---- the writer ---- */

static void
ip_json_text (const char *text)
{
    putchar ('"');
    for (; *text; text++) {
        unsigned char c = (unsigned char) *text;
        if (c == '"' || c == '\\')
            printf ("\\%c", c);
        else if (c == '\n')
            fputs ("\\n", stdout);
        else if (c == '\t')
            fputs ("\\t", stdout);
        else if (c == '\r')
            fputs ("\\r", stdout);
        else if (c == '\b')
            fputs ("\\b", stdout);
        else if (c == '\f')
            fputs ("\\f", stdout);
        else if (c < 0x20)
            printf ("\\u%04x", c);
        else
            putchar (c);
    }
    putchar ('"');
}

static void
ip_json_line (void)
{
    if (ip.pretty)
        printf ("\n%*s", 4 * ip.depth, "");
}

/* Before a member with the name KEY, or before one of a list. */
static void
ip_json_next (const char *key)
{
    if (ip.depth && ip.filled[ip.depth - 1])
        putchar (',');
    if (ip.depth) {
        ip.filled[ip.depth - 1] = 1;
        if (ip.open[ip.depth - 1] == '{' || (key && *key))
            ip_json_line ();
    }
    if (key && *key) {
        ip_json_text (key);
        fputs (ip.pretty ? ": " : ":", stdout);
    }
}

static void
ip_open (const char *key, int kind)
{
    if (!ip.json)
        return;
    ip_json_next (key);
    putchar (kind);
    if (kind == '[' && ip.pretty)
        putchar (' ');
    if (ip.depth < (int) sizeof ip.open) {
        ip.open[ip.depth] = (char) kind;
        ip.filled[ip.depth++] = 0;
    }
}

static void
ip_close (void)
{
    if (!ip.json || !ip.depth)
        return;
    ip.depth--;
    if (ip.open[ip.depth] == '{') {
        if (ip.filled[ip.depth])
            ip_json_line ();
        putchar ('}');
    } else
        fputs (ip.pretty && ip.filled[ip.depth] ? " ]" : "]", stdout);
}

/* The list around all output of a command. */
static void
ip_begin (void)
{
    ip.depth = 0;
    ip_open (NULL, '[');
}

static void
ip_end (void)
{
    if (ip.json) {
        while (ip.depth)
            ip_close ();
        putchar ('\n');
    }
}

/* The end of a line; with -o a backslash. */
static void
ip_line (void)
{
    if (!ip.json)
        putchar (ip.oneline ? '\\' : '\n');
}

/* Text that JSON does not have. */
static void ip_only (const char *, ...) __attribute__ ((format (printf, 1, 2)));
static void
ip_only (const char *format, ...)
{
    va_list ap;
    if (ip.json)
        return;
    va_start (ap, format);
    vprintf (format, ap);
    va_end (ap);
}

static const char *
ip_paint (enum ip_color color)
{
    static const char *const codes[2][7] = {
        { "", "\033[36m", "\033[33m", "\033[35m", "\033[34m", "\033[32m", "\033[31m" },
        { "", "\033[1;36m", "\033[1;33m", "\033[1;35m", "\033[1;34m", "\033[1;32m", "\033[1;31m" } };
    return codes[ip.color == 2][color];
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-nonliteral"
/* VALUE as the member KEY, or as text by FORMAT. Without a FORMAT only JSON
   has it, without a KEY only the text; "" is a member of a list. */
static void
ip_put_in (enum ip_color color, const char *key, const char *format, const char *value)
{
    if (ip.json) {
        if (key) {
            ip_json_next (key);
            ip_json_text (value);
        }
    } else if (format) {
        int paint = ip.color && color;
        if (paint)
            fputs (ip_paint (color), stdout);
        printf (format, value);
        if (paint)
            fputs ("\033[0m", stdout);
    }
}

static void
ip_put (const char *key, const char *format, const char *value)
{
    ip_put_in (IP_PLAIN, key, format, value);
}

static void
ip_put_u (const char *key, const char *format, unsigned long long value)
{
    if (ip.json) {
        if (key) {
            ip_json_next (key);
            printf ("%llu", value);
        }
    } else if (format)
        printf (format, value);
}

/* In JSON a text such as "0x10". */
static void
ip_put_x (const char *key, const char *format, unsigned long long value)
{
    if (ip.json) {
        if (key) {
            char text[32];
            snprintf (text, sizeof text, value ? "%#llx" : "0", value);
            ip_json_next (key);
            ip_json_text (text);
        }
    } else if (format)
        printf (format, value);
}
#pragma GCC diagnostic pop

static void
ip_put_true (const char *key, const char *text, int value)
{
    if (ip.json) {
        ip_json_next (key);
        fputs (value ? "true" : "false", stdout);
    } else if (text && value)
        fputs (text, stdout);
}

static void
ip_put_null (const char *key, const char *text)
{
    if (ip.json) {
        ip_json_next (key);
        fputs ("null", stdout);
    } else if (text)
        fputs (text, stdout);
}

/* "NAME on " or "NAME off "; a truth value in JSON. */
static void
ip_put_on (const char *key, const char *name, int value)
{
    if (ip.json)
        ip_put_true (key, NULL, value);
    else
        printf ("%s %s ", name, value ? "on" : "off");
}

/* ---- attributes ---- */

typedef struct rtattr *ip_attrs;

static void
ip_attrs_of (ip_attrs *tb, int most, const void *data, int n)
{
    const struct rtattr *a = data;
    memset (tb, 0, sizeof *tb * (size_t) (most + 1));
    for (; RTA_OK (a, n); a = RTA_NEXT (a, n)) {
        int type = a->rta_type & ~NLA_F_NESTED;
        if (type <= most && !tb[type])
            tb[type] = (struct rtattr *) a;
    }
}

static void
ip_nested (ip_attrs *tb, int most, const struct rtattr *a)
{
    ip_attrs_of (tb, most, a ? RTA_DATA (a) : NULL, a ? (int) RTA_PAYLOAD (a) : 0);
}

static size_t
ip_size (const struct rtattr *a)
{
    return a ? RTA_PAYLOAD (a) : 0;
}

/* The number in an attribute of 1, 2, 4 or 8 bytes. */
static unsigned long long
ip_value (const struct rtattr *a)
{
    uint8_t b;
    uint16_t h;
    uint32_t w;
    uint64_t d;
    size_t n = ip_size (a);
    if (n >= 8)
        return memcpy (&d, RTA_DATA (a), 8), d;
    if (n >= 4)
        return memcpy (&w, RTA_DATA (a), 4), w;
    if (n >= 2)
        return memcpy (&h, RTA_DATA (a), 2), h;
    return n ? (memcpy (&b, RTA_DATA (a), 1), b) : 0;
}

/* The text in an attribute, ended, or "". */
static const char *
ip_string (const struct rtattr *a)
{
    size_t n = ip_size (a);
    if (!n)
        return "";
    char *text = ip_alloc (n + 1);
    memcpy (text, RTA_DATA (a), n);
    return text;
}

static const char *
ip_mac (const void *data, size_t n)
{
    const uint8_t *b = data;
    char *text = ip_alloc (3 * n + 1), *to = text;
    for (size_t i = 0; i < n; i++)
        to += sprintf (to, "%s%02x", i ? ":" : "", b[i]);
    return text;
}

/* ---- netlink ---- */

struct ip_request { struct nlmsghdr h; char room[16 * 1024]; };

struct ip_message { struct ip_message *next; struct nlmsghdr h; };

struct ip_answer { struct ip_message *first, **end; };

static void *
ip_request_of (struct ip_request *r, int type, int flags, size_t head)
{
    memset (r, 0, sizeof *r);
    r->h.nlmsg_len = NLMSG_LENGTH (NLMSG_ALIGN (head));
    r->h.nlmsg_type = (uint16_t) type;
    r->h.nlmsg_flags = (uint16_t) (NLM_F_REQUEST | flags);
    return NLMSG_DATA (&r->h);
}

static struct rtattr *
ip_add (struct ip_request *r, int type, const void *data, size_t n)
{
    size_t at = NLMSG_ALIGN (r->h.nlmsg_len);
    if (n > sizeof *r || at + RTA_SPACE (n) > sizeof *r)
        ip_fail (1, "The request is too long.");
    struct rtattr *a = (struct rtattr *) ((char *) r + at);
    a->rta_type = (uint16_t) type;
    a->rta_len = (uint16_t) RTA_LENGTH (n);
    if (n)
        memcpy (RTA_DATA (a), data, n);
    r->h.nlmsg_len = (uint32_t) (at + RTA_ALIGN (a->rta_len));
    return a;
}

static void
ip_add_text (struct ip_request *r, int type, const char *text)
{
    ip_add (r, type, text, strlen (text) + 1);
}

static void
ip_add_u32 (struct ip_request *r, int type, uint32_t v)
{
    ip_add (r, type, &v, 4);
}

static void
ip_add_u16 (struct ip_request *r, int type, uint16_t v)
{
    ip_add (r, type, &v, 2);
}

static void
ip_add_u8 (struct ip_request *r, int type, uint8_t v)
{
    ip_add (r, type, &v, 1);
}

static struct rtattr *
ip_nest (struct ip_request *r, int type)
{
    return ip_add (r, type, NULL, 0);
}

static void
ip_nest_end (struct ip_request *r, struct rtattr *a)
{
    a->rta_len = (uint16_t) ((char *) r + r->h.nlmsg_len - (char *) a);
}

static void
ip_socket_protocol (int protocol)
{
    struct sockaddr_nl to = { .nl_family = AF_NETLINK };
    int on = 1, room = ip.rcvbuf ? ip.rcvbuf : 1 << 20;
    if (ip.fd >= 0) {
        if (ip.protocol == protocol)
            return;
        close (ip.fd);
    }
    ip.protocol = protocol;
    ip.fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (ip.fd < 0)
        ip_fail (1, "Cannot open netlink socket: %s", strerror (errno));
    setsockopt (ip.fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof room);
    setsockopt (ip.fd, SOL_NETLINK, NETLINK_EXT_ACK, &on, sizeof on);
    setsockopt (ip.fd, SOL_NETLINK, NETLINK_GET_STRICT_CHK, &on, sizeof on);
    if (bind (ip.fd, (struct sockaddr *) &to, sizeof to) < 0)
        ip_fail (1, "Cannot bind netlink socket: %s", strerror (errno));
}

/* What the kernel says about a request: its own words, or those for ERROR.
   Returns -1 for an error. */
static int
ip_verdict (const struct nlmsghdr *h, int error, int head, int quiet)
{
    const char *text = NULL;
    if (h->nlmsg_flags & NLM_F_ACK_TLVS && (int) h->nlmsg_len > head) {
        ip_attrs tb[NLMSGERR_ATTR_MAX + 1];
        ip_attrs_of (tb, NLMSGERR_ATTR_MAX, (const char *) h + NLMSG_ALIGN (head), (int) h->nlmsg_len - (int) NLMSG_ALIGN (head));
        if (tb[NLMSGERR_ATTR_MSG])
            text = ip_string (tb[NLMSGERR_ATTR_MSG]);
    }
    if (quiet && error)
        return -1;
    if (text && *text) {
        fflush (stdout);
        fprintf (stderr, "%s: %s%s\n", error ? "Error" : "Warning", text, text[strlen (text) - 1] == '.' ? "" : ".");
    } else if (error) {
        fflush (stdout);
        fprintf (stderr, "RTNETLINK answers: %s\n", strerror (error));
    }
    return error ? -1 : 0;
}

/* Send R and take the answers. Returns 0, or -1 with errno; then the message
   is out unless QUIET. */
static int
ip_ask_protocol (int protocol, struct ip_request *r, struct ip_answer *answer, int quiet)
{
    static _Alignas (struct nlmsghdr) char buf[256 * 1024];
    struct sockaddr_nl to = { .nl_family = AF_NETLINK };
    int dump = (r->h.nlmsg_flags & NLM_F_DUMP) == NLM_F_DUMP && (protocol != NETLINK_ROUTE || r->h.nlmsg_type % 4 == 2);

    ip_socket_protocol (protocol);
    if (!dump && (!answer || r->h.nlmsg_flags & NLM_F_ACK))
        r->h.nlmsg_flags |= NLM_F_ACK;
again:
    if (answer)
        answer->first = NULL, answer->end = &answer->first;
    r->h.nlmsg_seq = ++ip.seq;
    if (sendto (ip.fd, &r->h, r->h.nlmsg_len, 0, (struct sockaddr *) &to, sizeof to) < 0)
        ip_fail (2, "Cannot send to netlink: %s", strerror (errno));
    for (int broken = 0;;) {
        struct sockaddr_nl from;
        struct iovec v = { buf, sizeof buf };
        struct msghdr m = { .msg_name = &from, .msg_namelen = sizeof from, .msg_iov = &v, .msg_iovlen = 1 };
        ssize_t got = recvmsg (ip.fd, &m, 0);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0 && errno == ENOBUFS)
            goto again;
        if (got <= 0)
            ip_fail (2, "netlink receive error %s (%d)", strerror (errno), errno);
        if (m.msg_namelen != sizeof from || from.nl_pid)
            continue;
        int n = (int) got;
        for (struct nlmsghdr *h = (struct nlmsghdr *) buf; NLMSG_OK (h, n); h = NLMSG_NEXT (h, n)) {
            if (h->nlmsg_seq != ip.seq)
                continue;
            broken |= h->nlmsg_flags & NLM_F_DUMP_INTR;
            if (h->nlmsg_type == NLMSG_DONE) {
                int error = 0;
                if (h->nlmsg_len >= NLMSG_LENGTH (sizeof error))
                    memcpy (&error, NLMSG_DATA (h), sizeof error);
                if (error < 0) {
                    int rc = ip_verdict (h, -error, (int) NLMSG_LENGTH (sizeof error), quiet);
                    errno = -error;
                    return rc;
                }
                if (broken && broken++ < 8)
                    goto again;
                return 0;
            }
            if (h->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr e;
                if (h->nlmsg_len < NLMSG_LENGTH (sizeof e))
                    ip_fail (2, "ERROR truncated");
                memcpy (&e, NLMSG_DATA (h), sizeof e);
                int head = (int) NLMSG_LENGTH (sizeof e);
                if (!(h->nlmsg_flags & NLM_F_CAPPED) && e.msg.nlmsg_len > sizeof e.msg)
                    head += (int) (NLMSG_ALIGN (e.msg.nlmsg_len) - sizeof e.msg);
                int rc = ip_verdict (h, -e.error, head, quiet);
                errno = -e.error;
                return rc;
            }
            if (!answer)
                continue;
            struct ip_message *one = ip_alloc (offsetof (struct ip_message, h) + h->nlmsg_len);
            memcpy (&one->h, h, h->nlmsg_len);
            *answer->end = one;
            answer->end = &one->next;
            if (!dump && !(r->h.nlmsg_flags & NLM_F_ACK))
                return 0;
        }
    }
}

static int
ip_ask (struct ip_request *r, struct ip_answer *answer, int quiet)
{
    return ip_ask_protocol (NETLINK_ROUTE, r, answer, quiet);
}

/* Attributes of the message H behind its head of N bytes. NULL for a message
   that is too short. */
static void *
ip_message_attrs (const struct nlmsghdr *h, size_t n, ip_attrs *tb, int most)
{
    if (h->nlmsg_len < NLMSG_LENGTH (n))
        return NULL;
    void *head = NLMSG_DATA (h);
    ip_attrs_of (tb, most, (char *) head + NLMSG_ALIGN (n), (int) (h->nlmsg_len - NLMSG_LENGTH (n)));
    return head;
}

/* ---- devices ---- */

/* Names that monitor has seen, for devices that are gone. */
struct ip_seen { struct ip_seen *next; unsigned index; char name[IFNAMSIZ]; };

static struct ip_seen *ip_seen_list;
static int ip_remember;                 /* monitor: keep every name that is looked up */

static void
ip_see (unsigned index, const char *name)
{
    struct ip_seen *s = ip_seen_list;
    while (s && s->index != index)
        s = s->next;
    if (!s) {
        s = ip_alloc (sizeof *s);
        s->index = index;
        s->next = ip_seen_list;
        ip_seen_list = s;
    }
    snprintf (s->name, sizeof s->name, "%s", name);
}

static const char *
ip_device (unsigned index)
{
    char name[IFNAMSIZ];
    if (!index)
        return "*";
    if (if_indextoname (index, name)) {
        if (ip_remember)
            ip_see (index, name);
        return ip_copy (name);
    }
    for (struct ip_seen *s = ip_seen_list; s; s = s->next)
        if (s->index == index)
            return s->name;
    return ip_text ("if%u", index);
}

/* The number of the device NAME, also by another name of it; 0 if none. */
static unsigned
ip_index (const char *name)
{
    unsigned index = strlen (name) < IFNAMSIZ ? if_nametoindex (name) : 0;
    if (!index && *name && strlen (name) < ALTIFNAMSIZ) {
        struct ip_request r;
        struct ip_answer a;
        struct ifinfomsg *i = ip_request_of (&r, RTM_GETLINK, 0, sizeof *i);
        ip_add_text (&r, IFLA_ALT_IFNAME, name);
        if (ip_ask (&r, &a, 1) == 0 && a.first && a.first->h.nlmsg_len >= NLMSG_LENGTH (sizeof *i))
            index = (unsigned) ((struct ifinfomsg *) NLMSG_DATA (&a.first->h))->ifi_index;
    }
    if (!index && !strncmp (name, "if", 2)) {
        unsigned long long v;
        char text[IFNAMSIZ];
        if (ip_number (name + 2, INT_MAX, &v) == 0 && if_indextoname ((unsigned) v, text))
            index = (unsigned) v;
    }
    return index;
}

static unsigned
ip_need_device (const char *name)
{
    unsigned index = ip_index (name);
    if (!index)
        ip_no_device (name);
    return index;
}

/* ---- addresses ---- */

struct ip_prefix { int family, bits, given; uint8_t b[16]; };   /* family 0: any or default */

static int
ip_bits (int family)
{
    return family == AF_INET6 ? 128 : family == AF_INET ? 32 : 0;
}

/* The labels of MPLS at B, up to the one that is the last of its stack. */
static const char *
ip_labels (const uint8_t *b, size_t n)
{
    char *text = ip_alloc (8 * (n / 4) + 1), *to = text;
    for (size_t i = 0; i + 4 <= n; i += 4) {
        to += sprintf (to, "%s%u", i ? "/" : "", (unsigned) b[i] << 12 | (unsigned) b[i + 1] << 4 | b[i + 2] >> 4);
        if (b[i + 2] & 1)
            break;
    }
    return text;
}

static const char *
ip_address (int family, const void *b, size_t n)
{
    char text[INET6_ADDRSTRLEN];
    if (family == AF_MPLS)
        return ip_labels (b, n);
    if ((family == AF_INET && n >= 4) || (family == AF_INET6 && n >= 16))
        if (inet_ntop (family, b, text, sizeof text))
            return ip_copy (text);
    return ip_mac (b, n);
}

static const char *
ip_address_of (int family, const struct rtattr *a)
{
    return ip_address (family, RTA_DATA (a), ip_size (a));
}

static enum ip_color
ip_family_color (int family)
{
    return family == AF_INET ? IP_MAGENTA : family == AF_INET6 ? IP_BLUE : IP_PLAIN;
}

/* An address without a length: 0, or -1. A short IPv4 one, as 10.1, is filled
   up with zeros. */
static int
ip_read_address (struct ip_prefix *p, const char *word, int family)
{
    memset (p, 0, sizeof *p);
    if (strchr (word, ':')) {
        p->family = AF_INET6;
        p->bits = 128;
        return family && family != AF_INET6 ? -1 : inet_pton (AF_INET6, word, p->b) == 1 ? 0 : -1;
    }
    p->family = AF_INET;
    p->bits = 32;
    if (family && family != AF_INET)
        return -1;
    int i = 0;
    for (const char *s = word;; s++) {
        unsigned long v = 0;
        int digits = 0;
        for (; isdigit ((unsigned char) *s) && digits < 4; s++, digits++)
            v = v * 10 + (unsigned long) (*s - '0');
        if (!digits || v > 255 || i > 3)
            return -1;
        p->b[i++] = (uint8_t) v;
        if (!*s)
            return 0;
        if (*s != '.')
            return -1;
    }
}

static int
ip_read_prefix (struct ip_prefix *p, const char *word, int family)
{
    const char *slash = strchr (word, '/');
    unsigned long long v;

    if (ip_same (word, "default") || ip_same (word, "any") || ip_same (word, "all")) {
        memset (p, 0, sizeof *p);
        p->family = family;
        return 0;
    }
    char *base = ip_copy (word);
    if (slash)
        base[slash - word] = '\0';
    if (ip_read_address (p, base, family) < 0)
        return -1;
    if (slash) {
        p->given = 1;
        if (ip_number (slash + 1, (unsigned long long) p->bits, &v) == 0)
            p->bits = (int) v;
        else {
            /* A mask in the older form. */
            struct ip_prefix mask;
            if (ip_read_address (&mask, slash + 1, p->family) < 0)
                return -1;
            int n = 0;
            while (n < p->bits && mask.b[n / 8] & (0x80 >> n % 8))
                n++;
            for (int i = n; i < p->bits; i++)
                if (mask.b[i / 8] & (0x80 >> i % 8))
                    return -1;
            p->bits = n;
        }
    }
    return 0;
}

static const char *
ip_family_name (int family)
{
    return family == AF_INET ? "inet" : family == AF_INET6 ? "inet6" : family == AF_PACKET ? "link"
           : family == AF_MPLS ? "mpls" : family == AF_BRIDGE ? "bridge" : "???";
}

static void ip_not_prefix (const char *, int, const char *) __attribute__ ((noreturn));
static void
ip_not_prefix (const char *word, int family, const char *what)
{
    ip.hard = 1;
    ip_fail (1, "Error: %s %s is expected rather than \"%s\".",
             family == AF_INET || family == AF_INET6 || family == AF_MPLS || family == AF_BRIDGE || family == RTNL_FAMILY_IPMR || family == RTNL_FAMILY_IP6MR ? ip_family_name (family) : "any valid", what, word);
}

static struct ip_prefix
ip_need_prefix (const char *word, int family)
{
    struct ip_prefix p;
    if (ip_read_prefix (&p, word, family) < 0)
        ip_not_prefix (word, family, "prefix");
    return p;
}

static struct ip_prefix
ip_need_address (const char *word, int family)
{
    struct ip_prefix p;
    if (ip_read_address (&p, word, family) < 0)
        ip_not_prefix (word, family, "address");
    return p;
}

/* The labels in WORD, with / between them, as an attribute. Returns the first. */
static uint32_t
ip_add_labels (struct ip_request *r, int type, const char *word)
{
    uint32_t *b = ip_alloc ((strlen (word) + 1) * sizeof *b);
    char *rest = ip_copy (word), *one;
    size_t n = 0;
    while ((one = strsep (&rest, "/"))) {
        unsigned long long v;
        if (ip_number (one, 0xfffff, &v) < 0)
            ip_not_prefix (word, AF_MPLS, "address");
        b[n++] = htonl ((uint32_t) v << 12 | (rest ? 0 : 0x100));
    }
    ip_add (r, type, b, 4 * n);
    return b[0];
}

/* Whether the first BITS of A and B are the same. */
static int
ip_agree (const void *a, const void *b, int bits)
{
    const uint8_t *x = a, *y = b;
    if (memcmp (x, y, (size_t) (bits / 8)))
        return 0;
    return !(bits % 8) || !((x[bits / 8] ^ y[bits / 8]) & (0xff00 >> bits % 8 & 0xff));
}

static size_t
ip_read_mac (const char *word, uint8_t *b, size_t most)
{
    size_t n = 0;
    char *copy = ip_copy (word), *part = copy;
    /* An address of four numbers is one for tunnels. */
    if (strchr (word, '.') && !strchr (word, ':')) {
        struct ip_prefix p;
        if (ip_read_address (&p, word, AF_INET) == 0 && most >= 4) {
            memcpy (b, p.b, 4);
            return 4;
        }
        ip_fail (1, "Invalid address \"%s\"", word);
    }
    for (;;) {
        char *end = strchr (part, ':'), *stop;
        if (end)
            *end = '\0';
        unsigned long v = strtoul (part, &stop, 16);
        if (stop == part || v > 255)
            ip_fail (1, "\"%s\" is invalid lladdr.", part);
        if (n < most)
            b[n++] = (uint8_t) v;
        if (!end)
            return n;
        part = end + 1;
    }
}

/* The time before a message of monitor, with -t and -ts. */
static void
ip_time (void)
{
    struct timeval now;
    struct tm tm;
    char text[64];
    if (!ip.stamp)
        return;
    gettimeofday (&now, NULL);
    localtime_r (&now.tv_sec, &tm);
    if (ip.stamp > 1) {
        strftime (text, sizeof text, "%Y-%m-%dT%H:%M:%S", &tm);
        printf ("[%s.%06ld] ", text, (long) now.tv_usec);
    } else {
        strftime (text, sizeof text, "%a %b %e %H:%M:%S %Y", &tm);
        printf ("Timestamp: %s %ld usec\n", text, (long) now.tv_usec);
    }
}

/* ---- names of numbers ---- */

struct ip_label { unsigned number; const char *name; };

static const struct ip_label ip_tables[] = { { 255, "local" }, { 254, "main" }, { 253, "default" }, { 0, NULL } };
static const struct ip_label ip_scopes[] = { { 0, "global" }, { 255, "nowhere" }, { 254, "host" }, { 253, "link" }, { 200, "site" }, { 0, NULL } };
static const struct ip_label ip_groups[] = { { 0, "default" }, { 0, NULL } };
static const struct ip_label ip_protocols[] = {
    { 0, "unspec" }, { 1, "redirect" }, { 2, "kernel" }, { 3, "boot" }, { 4, "static" }, { 8, "gated" }, { 9, "ra" }, { 10, "mrt" },
    { 11, "zebra" }, { 12, "bird" }, { 13, "dnrouted" }, { 14, "xorp" }, { 15, "ntk" }, { 16, "dhcp" }, { 18, "keepalived" },
    { 42, "babel" }, { 84, "ovn" }, { 99, "openr" }, { 186, "bgp" }, { 187, "isis" }, { 188, "ospf" }, { 189, "rip" }, { 192, "eigrp" }, { 0, NULL } };
static const struct ip_label ip_origins[] = { { 0, "unspec" }, { 1, "kernel_lo" }, { 2, "kernel_ra" }, { 3, "kernel_ll" }, { 0, NULL } };

enum { IP_OF_TABLES, IP_OF_SCOPES, IP_OF_GROUPS, IP_OF_PROTOCOLS, IP_OF_ORIGINS, IP_KINDS };

struct ip_names { struct ip_label *read; int n, loaded; };

static struct ip_names ip_names[IP_KINDS];
static const struct { const char *file; const struct ip_label *own; } ip_name_files[IP_KINDS] = {
    { "rt_tables", ip_tables }, { "rt_scopes", ip_scopes }, { "group", ip_groups }, { "rt_protos", ip_protocols }, { "rt_addrprotos", ip_origins } };

static void
ip_names_read (struct ip_names *t, const char *path)
{
    char line[512], name[128];
    FILE *f = fopen (path, "re");
    if (!f)
        return;
    while (fgets (line, sizeof line, f)) {
        const char *s = line + strspn (line, " \t");
        char *end;
        unsigned long v = strtoul (s, &end, 0);
        if (*s == '#' || end == s || sscanf (end, "%127s", name) != 1 || *name == '#')
            continue;
        struct ip_label *more = ip_alloc ((size_t) (t->n + 1) * sizeof *more);
        if (t->n)
            memcpy (more, t->read, (size_t) t->n * sizeof *more);
        more[t->n++] = (struct ip_label) { (unsigned) v, ip_copy (name) };
        t->read = more;
    }
    fclose (f);
}

static struct ip_names *
ip_names_of (int kind)
{
    struct ip_names *t = &ip_names[kind];
    if (t->loaded)
        return t;
    t->loaded = 1;
    const char *file = ip_name_files[kind].file, *dirs[] = { "/etc/iproute2", "/usr/share/iproute2" };
    int found = 0;
    for (int i = 0; i < 2 && !found; i++) {
        const char *path = ip_text ("%s/%s", dirs[i], file);
        found = access (path, R_OK) == 0;
        if (found)
            ip_names_read (t, path);
    }
    for (int i = 2; i-- > 0;) {
        const char *dir = ip_text ("%s/%s.d", dirs[i], file);
        DIR *d = opendir (dir);
        for (struct dirent *e; d && (e = readdir (d));) {
            size_t n = strlen (e->d_name);
            if (*e->d_name != '.' && n > 5 && !strcmp (e->d_name + n - 5, ".conf"))
                ip_names_read (t, ip_text ("%s/%s", dir, e->d_name));
        }
        if (d)
            closedir (d);
    }
    return t;
}

/* Whether no list of names was read since the last call. */
static int
ip_names_quiet (void)
{
    static int before;
    int now = 0;
    for (int i = 0; i < IP_KINDS; i++)
        now += ip_names[i].loaded;
    int same = now == before;
    before = now;
    return same;
}

static const char *
ip_name (int kind, unsigned number)
{
    if (!ip.numeric) {
        struct ip_names *t = ip_names_of (kind);
        for (int i = t->n; i-- > 0;)
            if (t->read[i].number == number)
                return t->read[i].name;
        for (const struct ip_label *l = ip_name_files[kind].own; l->name; l++)
            if (l->number == number)
                return l->name;
    }
    return ip_text (kind == IP_OF_ORIGINS ? "%#x" : "%u", number);
}

static int
ip_name_number (int kind, const char *word, unsigned long long most, unsigned *number)
{
    struct ip_names *t = ip_names_of (kind);
    unsigned long long v;
    for (int i = 0; i < t->n; i++)
        if (ip_same (word, t->read[i].name))
            return *number = t->read[i].number, 0;
    for (const struct ip_label *l = ip_name_files[kind].own; l->name; l++)
        if (ip_same (word, l->name))
            return *number = l->number, 0;
    if (ip_number (word, most, &v) < 0)
        return -1;
    *number = (unsigned) v;
    return 0;
}

static const char *
ip_label_of (const struct ip_label *l, unsigned number)
{
    for (; l->name; l++)
        if (l->number == number)
            return l->name;
    return ip_text ("%u", number);
}

/* A protocol of IP by name or number. */
static int
ip_protocol_number (const char *word, unsigned *number)
{
    unsigned long long v;
    static const struct ip_label known[] = { { 1, "icmp" }, { 6, "tcp" }, { 17, "udp" }, { 58, "ipv6-icmp" }, { 58, "icmpv6" }, { 0, NULL } };
    for (const struct ip_label *l = known; l->name; l++)
        if (ip_same (word, l->name))
            return *number = l->number, 0;
    if (ip_number (word, 255, &v) == 0)
        return *number = (unsigned) v, 0;
    struct protoent *p = getprotobyname (word);
    if (!p)
        return -1;
    *number = (unsigned) p->p_proto;
    return 0;
}

/* The name of a host, with -r. */
static const char *
ip_host (int family, const struct rtattr *a)
{
    if (ip.resolve && (family == AF_INET || family == AF_INET6) && ip_size (a) >= (size_t) ip_bits (family) / 8) {
        struct sockaddr_in s4 = { .sin_family = AF_INET };
        struct sockaddr_in6 s6 = { .sin6_family = AF_INET6 };
        char name[1025];
        if (family == AF_INET)
            memcpy (&s4.sin_addr, RTA_DATA (a), 4);
        else
            memcpy (&s6.sin6_addr, RTA_DATA (a), 16);
        if (!getnameinfo (family == AF_INET ? (struct sockaddr *) &s4 : (struct sockaddr *) &s6,
                          family == AF_INET ? sizeof s4 : sizeof s6, name, sizeof name, NULL, 0, NI_NAMEREQD))
            return ip_copy (name);
    }
    return ip_address_of (family, a);
}

/* Requests to remove what a dump showed. */
static struct { struct ip_request **v; int n, room; } ip_doomed;

static void
ip_doom (const struct ip_request *r)
{
    if (ip_doomed.n == ip_doomed.room) {
        int room = ip_doomed.room ? 2 * ip_doomed.room : 64;
        struct ip_request **v = ip_alloc ((size_t) room * sizeof *v);
        if (ip_doomed.n)
            memcpy (v, ip_doomed.v, (size_t) ip_doomed.n * sizeof *v);
        ip_doomed.v = v;
        ip_doomed.room = room;
    }
    /* Only as much of the request as is used. */
    void *copy = ip_alloc (NLMSG_ALIGN (r->h.nlmsg_len));
    memcpy (copy, r, r->h.nlmsg_len);
    ip_doomed.v[ip_doomed.n++] = copy;
}

/* One round after another, until COLLECT finds nothing more. */
static int
ip_flush_rounds (void (*collect) (void *), void *filter, const char *what)
{
    for (int rounds = 0;;) {
        int failed = 0;
        ip_doomed.n = 0;
        collect (filter);
        if (!ip_doomed.n) {
            if (ip.stats && rounds)
                printf ("*** Flush is complete after %d round%s ***\n", rounds, rounds > 1 ? "s" : "");
            else if (ip.stats)
                puts ("Nothing to flush.");
            return 0;
        }
        rounds++;
        if (ip.stats) {
            printf ("\n*** Round %d, deleting %d %s ***\n", rounds, ip_doomed.n, what);
            fflush (stdout);
        }
        for (int i = 0; i < ip_doomed.n; i++)
            if (ip_ask (ip_doomed.v[i], NULL, 1) < 0 && errno != ENOENT && errno != ESRCH && errno != EADDRNOTAVAIL && errno != ENODEV) {
                fflush (stdout);
                fprintf (stderr, "RTNETLINK answers: %s\n", strerror (errno));
                failed++;
            }
        if (failed)
            return 1;
        if (ip.loops > 0 && rounds >= ip.loops) {
            fflush (stdout);
            fprintf (stderr, "*** Flush remains incomplete after %d rounds. ***\n", ip.loops);
            return 1;
        }
    }
}

#endif
