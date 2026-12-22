/* SPDX-License-Identifier: MIT */
/* ssh-keyscan - collect the host keys of ssh servers.
 *
 * Takes the options of the ssh-keyscan of OpenSSH 10.0. A server shows its
 * host key in the answer to the first message of the key exchange, before
 * anything is encrypted, so only the start of RFC 4253 is spoken here: the
 * version line, the lists of algorithms and one public value. The value is
 * made of random bytes, since the secret that would follow is never needed.
 * Written for bash-os from the manual, RFC 4253, RFC 5656, RFC 8731, RFC 4255
 * and what the command was seen to do.
 *
 * The build and config/build-packages.py write the table entry, whose name
 * in C would need a hyphen.
 */
#include <config.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "ssh-keys.h"
#include "gai-text.h"
#include "ssh-time.h"

#define KN_KINDS 5
#define KN_PACKET (256 * 1024)

/* A kind of key: how -t calls it and what is asked for in its name. */
static const struct kn_kind {
    const char *name, *sshfp, *plain, *cert;
} kn_kinds[KN_KINDS] = {
    { "rsa", "1", "rsa-sha2-512,rsa-sha2-256,ssh-rsa",
      "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,ssh-rsa-cert-v01@openssh.com" },
    { "ecdsa", "3", "ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521",
      "ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384-cert-v01@openssh.com,"
      "ecdsa-sha2-nistp521-cert-v01@openssh.com" },
    { "ed25519", "4", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com" },
    { "ecdsa-sk", NULL, "sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com" },
    { "ed25519-sk", NULL, "sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com" }
};

/* The ways to agree on a secret whose first message needs no calculation. */
static const char kn_exchanges[] = "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,"
    "diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group14-sha1";
static const char kn_ciphers[] = "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,"
    "aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc,aes192-cbc,aes256-cbc,3des-cbc";
static const char kn_macs[] = "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,"
    "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,"
    "hmac-sha2-256,hmac-sha2-512,hmac-sha1";

/* What one connection is at. */
enum { KN_FREE, KN_GREETING, KN_LISTS, KN_KEY };

struct kn_scan {
    int state, fd, kind, greeted;
    char *hosts, *names;                /* still to be tried; in the output */
    char *at;                           /* the host that we talk to */
    unsigned char *data;
    size_t n, room;
    long long until;
};

static struct {
    struct kn_scan *scan;
    int most, busy, family, port, certs, sshfp, hash_names, quiet, verbose, digest, kinds, found;
    long long wait;                     /* in milliseconds */
} kn;

/* ---- messages ---- */

static void __attribute__ ((format (printf, 1, 2)))
kn_say (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputs ("\r\n", stderr);
    fflush (stderr);
}
#define kn_debug(...) do { if (kn.verbose) kn_say ("debug1: " __VA_ARGS__); } while (0)

static int
kn_usage (void)
{
    fflush (stdout);
    fputs ("usage: ssh-keyscan [-46cDHqv] [-f file] [-O option] [-p port] [-T timeout]\n"
           "                   [-t type] [host | addrlist namelist]\n", stderr);
    return 1;
}

static long long
kn_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

/* ---- the key that was found ---- */

static char *
kn_shown_name (const char *host)
{
    return kn.port == 22 ? sk_fmt ("%s", host) : sk_fmt ("[%s]:%d", host, kn.port);
}

static void
kn_print_records (const char *host, int kind, const unsigned char *blob, size_t len)
{
    if (kn.certs || !kn_kinds[kind].sshfp || kn.digest < 0) {
        kn_say ("export_dns_rr: unsupported algorithm and/or digest_type");
        return;
    }
    for (int digest = 1; digest <= 2; digest++) {
        unsigned char sum[64];
        if (kn.digest && kn.digest != digest)
            continue;
        size_t n = sk_digest (blob, len, digest == 1 ? SK_SHA1 : SK_SHA256, sum);
        printf ("%s IN SSHFP %s %d ", host, kn_kinds[kind].sshfp, digest);
        for (size_t i = 0; i < n; i++)
            printf ("%02x", sum[i]);
        putchar ('\n');
    }
}

static void
kn_print (struct kn_scan *s, const unsigned char *blob, size_t len)
{
    char *type = sk_algorithm (blob, len), *names, *save = NULL;
    const char *wanted = kn.certs ? kn_kinds[s->kind].cert : kn_kinds[s->kind].plain;
    size_t n = type ? strlen (type) : 0;
    int good = 0;
    /* The key has to be of the kind that was asked for. */
    for (const char *p = wanted; n && *p; p += strcspn (p, ","), p += *p == ',')
        good |= !strncmp (p, type, n) && (p[n] == ',' || !p[n]);
    if (!good) {
        free (type);
        return;
    }
    kn.found = 1;
    char *code = sk_encode (blob, len);
    names = sk_fmt ("%s", s->names ? s->names : s->at);
    for (char *name = strtok_r (names, ",", &save); name; name = strtok_r (NULL, ",", &save)) {
        if (kn.sshfp) {
            kn_print_records (name, s->kind, blob, len);
            continue;
        }
        char *shown = kn_shown_name (name), *hashed = kn.hash_names ? sk_hash_host (shown) : NULL;
        if (!kn.certs)
            printf ("%s ", hashed ? hashed : shown);
        printf ("%s %s\n", type, code);
        free (shown);
        free (hashed);
    }
    fflush (stdout);
    free (names);
    free (code);
    free (type);
}

/* ---- the protocol ---- */

struct kn_message { unsigned char p[4096]; size_t n; };

static void
kn_add (struct kn_message *m, const void *data, size_t n)
{
    if (n <= sizeof m->p - m->n) {
        memcpy (m->p + m->n, data, n);
        m->n += n;
    }
}

static void
kn_add_string (struct kn_message *m, const void *data, size_t n)
{
    unsigned char size[4] = { n >> 24, n >> 16, n >> 8, n };
    kn_add (m, size, 4);
    kn_add (m, data, n);
}

static int
kn_send (struct kn_scan *s, const void *data, size_t n)
{
    /* A few hundred bytes fit into the empty buffer of a new connection. */
    return send (s->fd, data, n, MSG_NOSIGNAL | MSG_DONTWAIT) == (ssize_t) n;
}

static int
kn_send_packet (struct kn_scan *s, const struct kn_message *body)
{
    struct kn_message packet = { .n = 0 };
    size_t fill = 8 - (body->n + 5) % 8;
    fill += fill < 4 ? 8 : 0;
    size_t size = body->n + fill + 1;
    unsigned char head[5] = { size >> 24, size >> 16, size >> 8, size, fill }, zeros[16] = { 0 };
    kn_add (&packet, head, 5);
    kn_add (&packet, body->p, body->n);
    kn_add (&packet, zeros, fill);
    return kn_send (s, packet.p, packet.n);
}

static int
kn_send_lists (struct kn_scan *s)
{
    struct kn_message m = { .p = { 20 }, .n = 1 };
    unsigned char cookie[16];
    const char *lists[] = { kn_exchanges, kn.certs ? kn_kinds[s->kind].cert : kn_kinds[s->kind].plain, kn_ciphers, kn_ciphers,
                            kn_macs, kn_macs, "none,zlib@openssh.com", "none,zlib@openssh.com", "", "" };
    sk_random (cookie, sizeof cookie);
    kn_add (&m, cookie, sizeof cookie);
    for (size_t i = 0; i < sizeof lists / sizeof *lists; i++)
        kn_add_string (&m, lists[i], strlen (lists[i]));
    kn_add (&m, "\0\0\0\0", 5);
    kn_debug ("SSH2_MSG_KEXINIT sent");
    return kn_send_packet (s, &m);
}

/* The first name of the list OURS that is also in THEIRS. */
static const char *
kn_agree (const char *ours, const unsigned char *theirs, size_t n, size_t *len)
{
    for (; *ours; ours += *len, ours += *ours == ',') {
        *len = strcspn (ours, ",");
        for (size_t at = 0; at < n;) {
            const unsigned char *end = memchr (theirs + at, ',', n - at);
            size_t size = end ? (size_t) (end - theirs) - at : n - at;
            if (size == *len && !memcmp (theirs + at, ours, size))
                return ours;
            at += size + 1;
        }
    }
    return NULL;
}

/* The server's lists have come: send the public value of the first way that
   both know. Returns 0 when there is nothing in common. */
static int
kn_send_value (struct kn_scan *s, const unsigned char *p, size_t n)
{
    static const unsigned char point[65] = {    /* a point of the curve P-256: its generator */
        4, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81,
        0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
        0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40, 0x68,
        0x37, 0xbf, 0x51, 0xf5
    };
    size_t at = 17, size = 0, way_n = 0, key_n = 0;
    const unsigned char *list = sk_field (p, n, &at, &size);
    const char *way = list ? kn_agree (kn_exchanges, list, size, &way_n) : NULL;
    list = sk_field (p, n, &at, &size);
    const char *key = list ? kn_agree (kn.certs ? kn_kinds[s->kind].cert : kn_kinds[s->kind].plain, list, size, &key_n) : NULL;
    if (!way || !key)
        return 0;
    kn_debug ("kex: algorithm: %.*s", (int) way_n, way);
    kn_debug ("kex: host key algorithm: %.*s", (int) key_n, key);
    struct kn_message m = { .p = { 30 }, .n = 1 };
    unsigned char value[256];
    sk_random (value, sizeof value);
    if (!strncmp (way, "curve25519", 10))
        kn_add_string (&m, value, 32);
    else if (!strncmp (way, "ecdh", 4))
        kn_add_string (&m, point, sizeof point);
    else {
        /* A number below the prime of every group that is offered. */
        value[0] = 0x40 | (value[0] & 0x3f);
        kn_add_string (&m, value, sizeof value);
    }
    return kn_send_packet (s, &m);
}

/* ---- connections ---- */

static void
kn_close (struct kn_scan *s)
{
    if (s->fd >= 0)
        close (s->fd);
    s->fd = -1;
    s->greeted = 0;
    free (s->at);
    s->at = NULL;
    s->n = 0;
}

static void
kn_finish (struct kn_scan *s)
{
    kn_close (s);
    free (s->hosts);
    free (s->names);
    free (s->data);
    memset (s, 0, sizeof *s);
    s->fd = -1;
    kn.busy--;
}

static int
kn_connect (const char *host)
{
    struct addrinfo hints = { .ai_family = kn.family, .ai_socktype = SOCK_STREAM }, *all = NULL;
    char port[16];
    int fd = -1, status;
    snprintf (port, sizeof port, "%d", kn.port);
    if ((status = getaddrinfo (host, port, &hints, &all))) {
        kn_say ("getaddrinfo %s: %s", host, bos_gai_text (status));
        return -1;
    }
    for (struct addrinfo *a = all; a && fd < 0; a = a->ai_next) {
        fd = socket (a->ai_family, a->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, a->ai_protocol);
        if (fd < 0) {
            kn_say ("socket: %s", strerror (errno));
            continue;
        }
        if (fd < 3) {
            /* A standard file is closed: what is printed must not go to the server. */
            int higher = fcntl (fd, F_DUPFD_CLOEXEC, 3);
            close (fd);
            if ((fd = higher) < 0)
                continue;
        }
        if (connect (fd, a->ai_addr, a->ai_addrlen) < 0 && errno != EINPROGRESS) {
            kn_say ("connect (`%s'): %s", host, strerror (errno));
            close (fd);
            fd = -1;
        }
    }
    freeaddrinfo (all);
    return fd;
}

/* Go on with the next of the hosts of S; without one it is done. */
static void
kn_next (struct kn_scan *s)
{
    kn_close (s);
    while (s->hosts && *s->hosts) {
        size_t n = strcspn (s->hosts, ",");
        char *host = sk_dup (s->hosts, n), *rest = sk_fmt ("%s", s->hosts + n + (s->hosts[n] == ','));
        free (s->hosts);
        s->hosts = rest;
        if (*host && (s->fd = kn_connect (host)) >= 0) {
            s->at = host;
            s->state = KN_GREETING;
            s->until = kn_now () + kn.wait;
            return;
        }
        free (host);
    }
    kn_finish (s);
}

static void
kn_forget (struct kn_scan *s, size_t n)
{
    s->n -= n;
    memmove (s->data, s->data + n, s->n);
}

/* Whole lines have come: skip those before the version. Returns 0 when the
   connection is of no use. */
static int
kn_greeting (struct kn_scan *s)
{
    unsigned char *end;
    while ((end = memchr (s->data, '\n', s->n))) {
        size_t n = end - s->data;
        char *line = sk_dup ((char *) s->data, n);
        kn_forget (s, n + 1);
        line[strcspn (line, "\r")] = '\0';
        if (strncmp (line, "SSH-", 4)) {
            free (line);
            continue;
        }
        int good = !strncmp (line, "SSH-2.", 6) || !strncmp (line, "SSH-1.99", 8);
        if (good && !kn.quiet) {
            printf ("%c %s:%d %s\n", kn.sshfp ? ';' : '#', s->at, kn.port, line);
            fflush (stdout);
        }
        free (line);
        if (good) {
            s->state = KN_LISTS;
            good = kn_send_lists (s);
        }
        return good;
    }
    return 1;
}

/* Take the packets that are complete. Returns 0 at the end of the scan. */
static int
kn_packets (struct kn_scan *s)
{
    while (s->n >= 5) {
        size_t size = (size_t) s->data[0] << 24 | s->data[1] << 16 | s->data[2] << 8 | s->data[3], fill = s->data[4];
        if (size < 5 || size > KN_PACKET) {
            kn_say ("Bad packet length %zu.", size);
            return 0;
        }
        if (s->n < size + 4)
            return 1;
        const unsigned char *body = s->data + 5;
        if (fill + 2 > size)
            return 0;
        size_t n = size - fill - 1, at = 1, len = 0;
        if (*body == 1)
            return 0;
        if (*body == 20 && s->state == KN_LISTS) {
            kn_debug ("SSH2_MSG_KEXINIT received");
            if (!kn_send_value (s, body, n))
                return 0;
            s->state = KN_KEY;
        } else if (*body == 31 && s->state == KN_KEY) {
            const unsigned char *key = sk_field (body, n, &at, &len);
            if (key)
                kn_print (s, key, len);
            return 0;
        }
        kn_forget (s, size + 4);
    }
    return 1;
}

static void
kn_read (struct kn_scan *s)
{
    if (s->room - s->n < 8192) {
        unsigned char *more = realloc (s->data, s->room + 16384);
        if (!more) {
            kn_finish (s);
            return;
        }
        s->data = more;
        s->room += 16384;
    }
    ssize_t n = recv (s->fd, s->data + s->n, s->room - s->n, 0);
    if (n < 0 && (errno == EAGAIN || errno == EINTR))
        return;
    if (n <= 0) {
        if (s->state != KN_GREETING) {
            kn_finish (s);
            return;
        }
        if (!n)
            kn_say ("%s: Connection closed by remote host", s->at);
        else if (errno != ECONNREFUSED && errno != EHOSTUNREACH && errno != ENETUNREACH && errno != ETIMEDOUT)
            kn_say ("read (%s): %s", s->at, strerror (errno));
        kn_next (s);
        return;
    }
    s->n += n;
    s->until = kn_now () + kn.wait;
    if (!s->greeted) {
        static const char hello[] = "SSH-2.0-OpenSSH-keyscan\r\n";
        s->greeted = kn_send (s, hello, sizeof hello - 1);
    }
    if (s->state == KN_GREETING && !kn_greeting (s)) {
        kn_next (s);
        return;
    }
    if (s->state == KN_GREETING ? s->n > KN_PACKET : !kn_packets (s))
        kn_finish (s);
}

/* Wait until something comes, or a connection has waited for too long. */
static void
kn_wait (void)
{
    static struct pollfd *files;
    if (!files && !(files = calloc (kn.most, sizeof *files)))
        _exit (255);
    long long now = kn_now (), until = now + 60000;
    for (int i = 0; i < kn.most; i++) {
        files[i] = (struct pollfd) { .fd = kn.scan[i].state ? kn.scan[i].fd : -1, .events = POLLIN };
        if (kn.scan[i].state && kn.scan[i].until < until)
            until = kn.scan[i].until;
    }
    int n = poll (files, kn.most, until > now ? (int) (until - now) : 0);
    now = kn_now ();
    for (int i = 0; i < kn.most; i++)
        if (kn.scan[i].state) {
            if (n > 0 && files[i].fd >= 0 && files[i].revents)
                kn_read (&kn.scan[i]);
            else if (kn.scan[i].until <= now)
                kn_next (&kn.scan[i]);
        }
}

/* ---- what to scan ---- */

static void
kn_start (const char *hosts, const char *names)
{
    for (int kind = 0; kind < KN_KINDS; kind++) {
        if (!(kn.kinds & 1 << kind))
            continue;
        while (kn.busy == kn.most)
            kn_wait ();
        struct kn_scan *s = kn.scan;
        while (s->state)
            s++;
        kn.busy++;
        s->state = KN_GREETING;
        s->kind = kind;
        s->hosts = sk_fmt ("%s", hosts);
        s->names = names ? sk_fmt ("%s", names) : NULL;
        kn_next (s);
    }
}

/* TEXT as an address, with or without the length of a prefix. All addresses
   of the range are scanned. */
static int
kn_range (const char *text)
{
    char name[INET6_ADDRSTRLEN + 1], *end;
    unsigned char address[16];
    size_t n = strcspn (text, "/");
    int family = AF_INET, size = 4;
    if (n >= sizeof name)
        return 0;
    memcpy (name, text, n);
    name[n] = '\0';
    if (inet_pton (AF_INET, name, address) != 1) {
        family = AF_INET6;
        size = 16;
        if (inet_pton (AF_INET6, name, address) != 1)
            return 0;
    }
    long prefix = size * 8;
    if (text[n]) {
        if (!isdigit ((unsigned char) text[n + 1]))
            return 0;
        prefix = strtol (text + n + 1, &end, 10);
        if (*end || prefix > size * 8)
            return 0;
    }
    kn_debug ("CIDR range %s", text);
    for (int bit = prefix; bit < size * 8; bit++)
        address[bit / 8] &= ~(0x80 >> bit % 8);
    for (;;) {
        inet_ntop (family, address, name, sizeof name);
        kn_debug ("CIDR expand: address %s", name);
        kn_start (name, NULL);
        int bit = size * 8;
        while (bit > prefix && address[(bit - 1) / 8] & 0x80 >> (bit - 1) % 8) {
            bit--;
            address[bit / 8] &= ~(0x80 >> bit % 8);
        }
        if (bit == prefix)
            return 1;
        bit--;
        address[bit / 8] |= 0x80 >> bit % 8;
    }
}

/* "addresses names" or just a host; without names the addresses are them. */
static void
kn_host (char *text)
{
    text += strspn (text, " \t");
    size_t n = strcspn (text, " \t");
    char *names = text + n + strspn (text + n, " \t");
    int alone = !text[n];
    text[n] = '\0';
    if (!*text || (alone && kn_range (text)))
        return;
    kn_start (text, *names ? names : text);
}

static int
kn_file (const char *path)
{
    FILE *in = strcmp (path, "-") ? fopen (path, "re") : stdin;
    char *line = NULL;
    size_t room = 0;
    if (!in) {
        kn_say ("ssh-keyscan: %s: %s", path, strerror (errno));
        return 255;
    }
    while (getline (&line, &room, in) >= 0) {
        size_t n = strcspn (line, "#\n");
        while (n && strchr (" \t\r", line[n - 1]))
            n--;
        line[n] = '\0';
        kn_host (line);
    }
    free (line);
    if (in != stdin)
        fclose (in);
    return 0;
}

/* ---- options ---- */

static int
kn_port (const char *text)
{
    char *end;
    errno = 0;
    long port = strtol (text, &end, 10);
    if (isdigit ((unsigned char) *text) && !*end)
        return errno || port < 1 || port > 65535 ? 0 : (int) port;
    struct servent *service = getservbyname (text, "tcp");
    return service ? ntohs (service->s_port) : 0;
}

static int
kn_kind_list (const char *text)
{
    char *copy = sk_fmt ("%s", text), *save = NULL;
    kn.kinds = 0;
    for (char *word = strtok_r (copy, ",", &save); word; word = strtok_r (NULL, ",", &save)) {
        int found = -1;
        for (int i = 0; i < KN_KINDS; i++) {
            const char *plain = kn_kinds[i].plain;
            size_t n = strlen (word);
            if (!strcasecmp (word, kn_kinds[i].name))
                found = i;
            for (; *plain; plain += strcspn (plain, ","), plain += *plain == ',')
                if (!strncasecmp (plain, word, n) && (plain[n] == ',' || !plain[n]))
                    found = i;
        }
        if (found < 0) {
            kn_say ("Unknown key type \"%s\"", word);
            free (copy);
            return 0;
        }
        kn.kinds |= 1 << found;
    }
    free (copy);
    return 1;
}

static int
kn_run (WORD_LIST *list, const char **files, int files_n)
{
    int status = 0;
    WORD_LIST *l = list;
    for (; l; l = l->next) {
        const char *p = l->word->word;
        if (*p != '-' || !p[1])
            break;
        if (!strcmp (p, "--")) {
            l = l->next;
            break;
        }
        while (*++p) {
            static const char known[] = "46cDHqvfOpTt";
            const char *arg = NULL;
            if (!strchr (known, *p)) {
                fprintf (stderr, "unknown option -- %c\r\n", *p);
                return kn_usage ();
            }
            if (strchr ("fOpTt", *p)) {
                arg = p[1] ? p + 1 : l->next ? (l = l->next)->word->word : NULL;
                if (!arg) {
                    fprintf (stderr, "option requires an argument -- %c\r\n", *p);
                    return kn_usage ();
                }
            }
            long seconds;
            switch (*p) {
            case '4': kn.family = AF_INET; break;
            case '6': kn.family = AF_INET6; break;
            case 'c': kn.certs = 1; break;
            case 'D': kn.sshfp = 1; break;
            case 'H': kn.hash_names = 1; break;
            case 'q': kn.quiet = 1; break;
            case 'v': kn.verbose = 1; break;
            case 'f': files[files_n++] = strcmp (arg, "-") ? arg : "-"; break;
            case 'O':
                if (strncmp (arg, "hashalg=", 8)) {
                    kn_say ("Unsupported -O option");
                    return 255;
                }
                kn.digest = !strcasecmp (arg + 8, "sha1") ? 1 : !strcasecmp (arg + 8, "sha256") ? 2 : -1;
                break;
            case 'p':
                if (!(kn.port = kn_port (arg))) {
                    fprintf (stderr, "Bad port '%s'\n", arg);
                    return 1;
                }
                break;
            case 'T':
                if ((seconds = st_time (arg)) <= 0) {
                    fprintf (stderr, "Bad timeout '%s'\n", arg);
                    return kn_usage ();
                }
                kn.wait = seconds * 1000LL;
                break;
            case 't':
                if (!kn_kind_list (arg))
                    return 255;
            }
            if (arg)
                break;
        }
    }
    if (!l && !files_n)
        return kn_usage ();
    for (; l; l = l->next)
        kn_host (l->word->word);
    for (int i = 0; i < files_n && !status; i++)
        status = kn_file (files[i]);
    while (!status && kn.busy)
        kn_wait ();
    return status ? status : !kn.found;
}

static int
kn_main (WORD_LIST *list, int own)
{
    struct rlimit limit;
    int words = 1;
    (void) own;
    memset (&kn, 0, sizeof kn);
    kn.port = 22;
    kn.wait = 5000;
    kn.kinds = (1 << KN_KINDS) - 1;
    kn.most = 256;
    if (!getrlimit (RLIMIT_NOFILE, &limit) && limit.rlim_cur < (rlim_t) kn.most + 40)
        kn.most = limit.rlim_cur > 48 ? (int) limit.rlim_cur - 40 : 8;
    for (WORD_LIST *l = list; l; l = l->next)
        words++;
    const char **files = calloc (words, sizeof *files);
    kn.scan = calloc (kn.most, sizeof *kn.scan);
    if (!files || !kn.scan) {
        kn_say ("%s", strerror (ENOMEM));
        return 255;
    }
    for (int i = 0; i < kn.most; i++)
        kn.scan[i].fd = -1;
    int status = kn_run (list, files, 0);
    fflush (stdout);
    if (ferror (stdout))
        clearerr (stdout);
    for (int i = 0; i < kn.most; i++)
        if (kn.scan[i].state)
            kn_finish (&kn.scan[i]);
    free (kn.scan);
    free (files);
    return status;
}

int
ssh_keyscan_builtin (WORD_LIST *list)
{
    return sk_command (list, kn_main);
}

char *ssh_keyscan_doc[] = {
    "Collect the host keys of ssh servers.",
    "",
    "Ask every HOST for its keys and print them as lines for known_hosts. HOST",
    "is a name, an address, a range of addresses such as 192.0.2.0/28, or",
    "\"ADDRESS,... NAME,...\" to print other names than the ones that are asked.",
    "",
    "  -4, -6      use only IPv4 or IPv6",
    "  -c          ask for certificates",
    "  -D          print SSHFP records for DNS",
    "  -f FILE     read hosts from FILE, one on a line; - is the standard input",
    "  -H          put hashes in the place of the names",
    "  -O hashalg=sha1|sha256",
    "              use only this kind of hash for -D",
    "  -p PORT     the port of the servers",
    "  -q          leave out the comments with the versions of the servers",
    "  -T TIME     how long to wait for a server (5 seconds)",
    "  -t TYPE,... only keys of these types: rsa, ecdsa, ed25519, ecdsa-sk,",
    "              ed25519-sk",
    "  -v          say what happens",
    "",
    "The keys are not verified: whoever answers for a host can send another key.",
    "",
    "Exit Status:",
    "0 when at least one key was found, 1 when none was, 255 after an error.",
    (char *) NULL
};
