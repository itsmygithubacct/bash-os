/* SPDX-License-Identifier: MIT */
/* ssh-keys.h: what ssh and ssh-keygen share: public keys as they stand in
   files, fingerprints, the lines of known_hosts and questions on the
   terminal. Written for bash-os from RFC 4251, RFC 4253, the manuals of
   OpenSSH and its observed behaviour. */
#ifndef BASHOS_SSH_KEYS_H
#define BASHOS_SSH_KEYS_H

#include <sys/types.h>
#include <sys/wait.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <unistd.h>

#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS 1      /* mbedtls_md_hmac */
#endif
#include "_mbedtls_base64.h"
#include "_mbedtls_md.h"
#include "_mbedtls_md5.h"
#include "_mbedtls_sha1.h"
#include "_mbedtls_sha256.h"
#include "_mbedtls_sha512.h"

#define SK_BLOB 16384

static char *__attribute__ ((format (printf, 1, 2)))
sk_fmt (const char *format, ...)
{
    va_list args;
    char *text = NULL;
    va_start (args, format);
    if (vasprintf (&text, format, args) < 0)
        text = NULL;
    va_end (args);
    if (!text) {
        fputs ("ssh: out of memory\n", stderr);
        _exit (255);
    }
    return text;
}

static char *
sk_dup (const char *text, size_t n)
{
    return sk_fmt ("%.*s", (int) n, text);
}

/* ---- key blobs ---- */

static size_t
sk_decode (const char *text, size_t n, unsigned char *out, size_t room)
{
    size_t len = 0;
    return mbedtls_base64_decode (out, room, &len, (const unsigned char *) text, n) ? 0 : len;
}

static char *
sk_encode (const unsigned char *data, size_t n)
{
    size_t room = (n + 2) / 3 * 4 + 1, len = 0;
    char *text = malloc (room);
    if (!text || mbedtls_base64_encode ((unsigned char *) text, room, &len, data, n)) {
        free (text);
        return sk_fmt ("%s", "");
    }
    return text;
}

/* The field at *AT of a blob: a length of four bytes and that many bytes. */
static const unsigned char *
sk_field (const unsigned char *blob, size_t len, size_t *at, size_t *n)
{
    if (len < 4 || *at > len - 4)
        return NULL;
    const unsigned char *p = blob + *at;
    size_t size = (size_t) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
    if (size > len - *at - 4)
        return NULL;
    *at += 4 + size;
    *n = size;
    return p + 4;
}

/* Whether a public key ends where its last field does: one that was cut off
   is no key. The numbers in a certificate have no length of their own. */
static int
sk_is_whole (const unsigned char *blob, size_t len)
{
    size_t at = 0, n = 0, fields = 0;
    while (at < len && sk_field (blob, len, &at, &n))
        fields++;
    return at == len && fields > 1;
}

/* The algorithm a blob names, to be freed. */
static char *
sk_algorithm (const unsigned char *blob, size_t len)
{
    size_t at = 0, n = 0;
    const unsigned char *p = sk_field (blob, len, &at, &n);
    if (!p || !n || n > 64 || memchr (p, 0, n))
        return NULL;
    return sk_dup ((const char *) p, n);
}

static int
sk_is_cert (const char *algorithm)
{
    return strstr (algorithm, "-cert-v0") != NULL;
}

/* ED25519, ECDSA and so on, as the messages name an algorithm. */
static const char *
sk_name (const char *algorithm)
{
    static const struct { const char *start, *plain, *cert; } names[] = {
        { "sk-ssh-ed25519", "ED25519-SK", "ED25519-SK-CERT" },
        { "sk-ecdsa-", "ECDSA-SK", "ECDSA-SK-CERT" },
        { "ssh-ed25519", "ED25519", "ED25519-CERT" },
        { "ecdsa-", "ECDSA", "ECDSA-CERT" },
        { "ssh-rsa", "RSA", "RSA-CERT" },
        { "rsa-sha2-", "RSA", "RSA-CERT" },
    };
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (!strncmp (algorithm, names[i].start, strlen (names[i].start)))
            return sk_is_cert (algorithm) ? names[i].cert : names[i].plain;
    return "UNKNOWN";
}

static int
sk_bits (const unsigned char *blob, size_t len)
{
    char *algorithm = sk_algorithm (blob, len);
    if (!algorithm)
        return 0;
    int bits = 256;
    if (strstr (algorithm, "nistp384"))
        bits = 384;
    else if (strstr (algorithm, "nistp521"))
        bits = 521;
    else if (!strncmp (algorithm, "ssh-rsa", 7)) {
        size_t at = 0, n = 0;
        sk_field (blob, len, &at, &n);
        if (sk_is_cert (algorithm))
            sk_field (blob, len, &at, &n);
        sk_field (blob, len, &at, &n);
        const unsigned char *p = sk_field (blob, len, &at, &n);
        while (p && n && !*p)
            p++, n--;
        bits = p && n ? (int) n * 8 - __builtin_clz (*p) + 24 : 0;
    }
    free (algorithm);
    return bits;
}

/* A public key at TEXT: algorithm, base64 and a comment. The end of the
   base64 goes to *REST. Returns the length of the blob or 0. */
static size_t
sk_parse_public (const char *text, unsigned char *blob, size_t room, const char **rest)
{
    while (*text == ' ' || *text == '\t')
        text++;
    size_t name = strcspn (text, " \t\r\n");
    const char *code = text + name;
    while (*code == ' ' || *code == '\t')
        code++;
    size_t n = strcspn (code, " \t\r\n");
    size_t len = name && n ? sk_decode (code, n, blob, room) : 0;
    char *algorithm = len ? sk_algorithm (blob, len) : NULL;
    int good = algorithm && strlen (algorithm) == name && !strncmp (algorithm, text, name) &&
        (strstr (algorithm, "-cert-v0") || sk_is_whole (blob, len));
    free (algorithm);
    if (rest)
        *rest = code + n;
    return good ? len : 0;
}

/* ---- fingerprints ---- */

/* SK_SHA256 is 0 and SK_MD5 is 1, so that "whether MD5" will do as well. */
enum sk_hash { SK_SHA256, SK_MD5, SK_SHA1, SK_SHA384, SK_SHA512, SK_HASHES };
static const char *const sk_hashes[] __attribute__ ((unused)) = { "SHA256", "MD5", "SHA1", "SHA384", "SHA512" };

static size_t
sk_digest (const unsigned char *blob, size_t len, int hash, unsigned char out[64])
{
    if (hash == SK_MD5) {
        mbedtls_md5 (blob, len, out);
        return 16;
    }
    if (hash == SK_SHA1) {
        mbedtls_sha1 (blob, len, out);
        return 20;
    }
    if (hash == SK_SHA384 || hash == SK_SHA512) {
        mbedtls_sha512 (blob, len, out, hash == SK_SHA384);
        return hash == SK_SHA384 ? 48 : 64;
    }
    mbedtls_sha256 (blob, len, out, 0);
    return 32;
}

static char *
sk_fingerprint (const unsigned char *blob, size_t len, int hash)
{
    unsigned char sum[64];
    size_t n = sk_digest (blob, len, hash, sum);
    if (hash == SK_MD5) {
        char text[4 + 16 * 3 + 1] = "MD5";
        for (size_t i = 0; i < n; i++)
            sprintf (text + 3 + i * 3, ":%02x", sum[i]);
        return sk_fmt ("%s", text);
    }
    char *code = sk_encode (sum, n);
    code[strcspn (code, "=")] = '\0';
    char *text = sk_fmt ("%s:%s", sk_hashes[hash], code);
    free (code);
    return text;
}

/* The picture of a fingerprint: a walk over 17 by 9 squares, two bits a
   step, that counts the visits to each. */
static char *
sk_picture (const unsigned char *blob, size_t len, int hash)
{
    enum { WIDE = 17, HIGH = 9 };
    static const char marks[] = " .o+=*BOX@%&#/^SE";
    const int last = sizeof marks - 2;
    unsigned char sum[64], seen[WIDE][HIGH] = { { 0 } };
    size_t n = sk_digest (blob, len, hash, sum);
    int x = WIDE / 2, y = HIGH / 2;
    for (size_t i = 0; i < n * 4; i++) {
        int step = sum[i / 4] >> i % 4 * 2;
        x += step & 1 ? 1 : -1;
        y += step & 2 ? 1 : -1;
        x = x < 0 ? 0 : x >= WIDE ? WIDE - 1 : x;
        y = y < 0 ? 0 : y >= HIGH ? HIGH - 1 : y;
        if (seen[x][y] < last - 2)
            seen[x][y]++;
    }
    seen[WIDE / 2][HIGH / 2] = last - 1;
    seen[x][y] = last;
    char *algorithm = sk_algorithm (blob, len), title[2][24], out[(WIDE + 3) * (HIGH + 2) + 1], *p = out;
    const char *name = algorithm ? sk_name (algorithm) : "UNKNOWN";
    if (snprintf (title[0], sizeof title[0], "[%s %d]", name, sk_bits (blob, len)) > WIDE)
        snprintf (title[0], sizeof title[0], "[%s]", name);
    snprintf (title[1], sizeof title[1], "[%s]", sk_hashes[hash]);
    free (algorithm);
    for (int row = -1; row <= HIGH; row++) {
        if (row < 0 || row == HIGH) {
            const char *t = title[row == HIGH];
            int size = (int) strlen (t);
            size = size > WIDE ? WIDE : size;
            int before = (WIDE - size) / 2;
            *p++ = '+';
            memset (p, '-', WIDE);
            memcpy (p + before, t, size);
            p += WIDE;
            *p++ = '+';
        } else {
            *p++ = '|';
            for (int i = 0; i < WIDE; i++)
                *p++ = marks[seen[i][row]];
            *p++ = '|';
        }
        *p++ = '\n';
    }
    p[-1] = '\0';
    return sk_fmt ("%s", out);
}

/* ---- known hosts ---- */

/* The mark of HOST under SALT, as hashed lines have it. */
static void
sk_host_mark (const unsigned char *salt, size_t n, const char *host, unsigned char mark[20])
{
    memset (mark, 0, 20);
    mbedtls_md_hmac (mbedtls_md_info_from_type (MBEDTLS_MD_SHA1), salt, n,
                     (const unsigned char *) host, strlen (host), mark);
}

static int
sk_random (unsigned char *data, size_t n)
{
    int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
    size_t at = 0;
    while (fd >= 0 && at < n) {
        ssize_t got = read (fd, data + at, n - at);
        if (got <= 0 && errno != EINTR)
            break;
        at += got > 0 ? got : 0;
    }
    if (fd >= 0)
        close (fd);
    return at == n;
}

static char *
sk_hash_host (const char *host)
{
    unsigned char salt[20], mark[20];
    if (!sk_random (salt, sizeof salt))
        return sk_fmt ("%s", host);
    /* Marked in small letters; a search takes the name as it is given. */
    char *low = sk_fmt ("%s", host);
    for (char *p = low; *p; p++)
        *p = tolower ((unsigned char) *p);
    sk_host_mark (salt, sizeof salt, low, mark);
    free (low);
    char *a = sk_encode (salt, sizeof salt), *b = sk_encode (mark, sizeof mark);
    char *text = sk_fmt ("|1|%s|%s", a, b);
    free (a);
    free (b);
    return text;
}

/* Whether TEXT fits PATTERN with its * and ?, letters of either case. */
static int
sk_glob (const char *text, const char *pattern, size_t n)
{
    for (; n; text++, pattern++, n--) {
        if (*pattern == '*') {
            while (n && *pattern == '*')
                pattern++, n--;
            if (!n)
                return 1;
            for (; *text; text++)
                if (sk_glob (text, pattern, n))
                    return 1;
            return 0;
        }
        if (!*text || (*pattern != '?' &&
                       tolower ((unsigned char) *pattern) != tolower ((unsigned char) *text)))
            return 0;
    }
    return !*text;
}

/* TEXT against patterns with commas or blanks between them: 1, or -1 for a
   pattern with !, or 0. */
static int
sk_match_list (const char *text, const char *list, size_t n)
{
    int found = 0;
    const char *end = list + n;
    while (list < end) {
        size_t k = 0;
        while (list + k < end && !strchr (", \t", list[k]))
            k++;
        int not = k && *list == '!';
        if (k > (size_t) not && sk_glob (text, list + not, k - not)) {
            if (not)
                return -1;
            found = 1;
        }
        list += k + 1;
    }
    return found;
}

/* HOST against the first field of a line of known_hosts. */
static int
sk_match_hosts (const char *host, const char *field, size_t n)
{
    if (n < 3 || strncmp (field, "|1|", 3))
        return sk_match_list (host, field, n);
    const char *bar = memchr (field + 3, '|', n - 3);
    unsigned char salt[64], want[64], mark[20];
    if (!bar)
        return 0;
    size_t salt_n = sk_decode (field + 3, bar - field - 3, salt, sizeof salt);
    size_t want_n = sk_decode (bar + 1, field + n - bar - 1, want, sizeof want);
    if (!salt_n || want_n != 20)
        return 0;
    sk_host_mark (salt, salt_n, host, mark);
    return !memcmp (mark, want, 20);
}

struct sk_line {
    char marker;                        /* '@' and the first letter: c or r */
    const char *hosts, *key;            /* in the line itself */
    size_t hosts_n;
};

/* The parts of a line of known_hosts; 0 when it has none. */
static int
sk_known_line (const char *line, struct sk_line *out)
{
    memset (out, 0, sizeof *out);
    line += strspn (line, " \t");
    if (!*line || *line == '#' || *line == '\n' || *line == '\r')
        return 0;
    if (*line == '@') {
        out->marker = line[1];
        line += strcspn (line, " \t\n");
        line += strspn (line, " \t");
    }
    out->hosts = line;
    out->hosts_n = strcspn (line, " \t\n");
    out->key = line + out->hosts_n;
    out->key += strspn (out->key, " \t");
    return out->hosts_n && *out->key && *out->key != '\n';
}

/* ---- questions ---- */

enum { SK_ECHO = 1, SK_STDIN = 2, SK_CONFIRM = 4 };

/* Ask the program of SSH_ASKPASS. */
static char *
sk_ask_program (const char *program, const char *question, int flags)
{
    int pipes[2];
    fflush (stdout);
    if (pipe (pipes))
        return NULL;
    void (*before) (int) = signal (SIGCHLD, SIG_DFL);
    pid_t pid = fork ();
    if (!pid) {
        close (pipes[0]);
        if (pipes[1] != 1)
            dup2 (pipes[1], 1);
        if (flags & SK_CONFIRM)
            setenv ("SSH_ASKPASS_PROMPT", "confirm", 1);
        execlp (program, program, question, (char *) NULL);
        fprintf (stderr, "ssh_askpass: exec(%s): %s\r\n", program, strerror (errno));
        _exit (255);
    }
    close (pipes[1]);
    char text[1024];
    size_t at = 0;
    for (;;) {
        ssize_t got = pid < 0 ? 0 : read (pipes[0], text + at, sizeof text - 1 - at);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0)
            break;
        at += got;
        if (at >= sizeof text - 1)
            break;
    }
    text[at] = '\0';
    close (pipes[0]);
    int status = 1;
    while (pid > 0 && waitpid (pid, &status, 0) < 0 && errno == EINTR)
        ;
    signal (SIGCHLD, before);
    char *answer = NULL;
    if (!status) {
        text[strcspn (text, "\r\n")] = '\0';
        answer = sk_fmt ("%s", text);
    }
    explicit_bzero (text, sizeof text);
    return answer;
}

static volatile sig_atomic_t sk_signal;

static void
sk_note_signal (int number)
{
    sk_signal = number;
}

/* The answer to QUESTION, read from the terminal without showing it, or
   from the program of SSH_ASKPASS. NULL when nobody can be asked. */
static char *
sk_ask (const char *question, int flags)
{
    const char *require = getenv ("SSH_ASKPASS_REQUIRE"), *program = getenv ("SSH_ASKPASS");
    int display = getenv ("DISPLAY") || getenv ("WAYLAND_DISPLAY");
    int in = -1, out = -1, opened = -1;
    if (require && !strcasecmp (require, "force"))
        display = 1;
    else {
        if (require && !strcasecmp (require, "never"))
            display = 0;
        int prefer = display && require && !strcasecmp (require, "prefer");
        if (!prefer && !((flags & SK_STDIN) && !isatty (0) && display))
            opened = open ("/dev/tty", O_RDWR | O_CLOEXEC);
        if (opened >= 0)
            in = out = opened;
        else if ((flags & SK_STDIN) && !display)
            in = 0, out = 2;
    }
    if (in < 0) {
        if (!display)
            return NULL;
        return sk_ask_program (program && *program ? program : "/usr/bin/ssh-askpass", question, flags);
    }
    static const int numbers[] = { SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGTSTP };
    enum { SIGNALS = sizeof numbers / sizeof *numbers };
    struct sigaction old[SIGNALS], note = { .sa_handler = sk_note_signal };
    struct termios before, quiet;
    sk_signal = 0;
    for (int i = 0; i < SIGNALS; i++)
        sigaction (numbers[i], &note, &old[i]);
    int terminal = !tcgetattr (in, &before);
    if (terminal && !(flags & SK_ECHO)) {
        quiet = before;
        quiet.c_lflag &= ~(ECHO | ECHONL);
        tcsetattr (in, TCSAFLUSH, &quiet);
    }
    dprintf (out, "%s%s", opened >= 0 && !(flags & SK_STDIN) ? "\r" : "", question);
    char text[1024];
    size_t at = 0;
    int end = 0;
    while (!sk_signal) {
        char c;
        ssize_t got = read (in, &c, 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            end = !at;
            break;
        }
        if (c == '\n' || c == '\r')
            break;
        if (at < sizeof text - 1)
            text[at++] = c;
    }
    text[at] = '\0';
    if (terminal && !(flags & SK_ECHO)) {
        tcsetattr (in, TCSAFLUSH, &before);
        dprintf (out, "\n");
    }
    for (int i = 0; i < SIGNALS; i++)
        sigaction (numbers[i], &old[i], NULL);
    if (opened >= 0)
        close (opened);
    if (sk_signal) {
        explicit_bzero (text, sizeof text);
        kill (getpid (), sk_signal);
        return NULL;
    }
    char *answer = end ? NULL : sk_fmt ("%s", text);
    explicit_bzero (text, sizeof text);
    return answer;
}

static void
sk_forget (char *secret)
{
    if (secret) {
        explicit_bzero (secret, strlen (secret));
        free (secret);
    }
}

/* ---- running as a builtin ---- */

#include "child-wait.h"
#include "trap.h"

/* Run WORK on the words. A child does it, so that ^C ends it and not the
   shell; a process that the shell started for this command alone does it
   itself, so that a signal to it reaches the command. */
static int
sk_command (WORD_LIST *list, int (*work) (WORD_LIST *, int))
{
    static const int numbers[] = { SIGHUP, SIGINT, SIGTERM, SIGQUIT, SIGTSTP };
    enum { COUNT = sizeof numbers / sizeof *numbers };
    struct sigaction before[COUNT], usual = { .sa_handler = SIG_DFL };
    int changed[COUNT] = { 0 };
    int here = subshell_environment & (SUBSHELL_ASYNC | SUBSHELL_PIPE) || find_variable ("BASHOS_SHIM_COMMAND");
    bos_child_wait guard;
    fflush (stdout);
    if (!here && bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    pid_t pid = here ? 0 : fork ();
    if (!pid) {
        if (!here)
            bos_child_wait_child (&guard);
        for (int i = 0; i < COUNT; i++)
            if (!sigaction (numbers[i], NULL, &before[i]) && before[i].sa_handler != SIG_IGN &&
                !(here && signal_is_trapped (numbers[i])))
                changed[i] = !sigaction (numbers[i], &usual, NULL);
        struct sigaction child;
        sigaction (SIGCHLD, &usual, &child);
        int status = work (list, !here);
        sigaction (SIGCHLD, &child, NULL);
        for (int i = 0; i < COUNT; i++)
            if (changed[i])
                sigaction (numbers[i], &before[i], NULL);
        if (!here)
            _exit (status);
        return status;
    }
    int status = 1 << 8;
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    else
        while (bos_waitpid (pid, &status, 0) < 0 && errno == EINTR)
            ;
    bos_child_wait_end (&guard);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

#endif
