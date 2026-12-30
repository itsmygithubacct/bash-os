/* SPDX-License-Identifier: MIT */
/* openssl — digests, message authentication, encryption, base64, random
   data, password hashes, primes and keys from the command line. Written for bash-os
   from the manual pages, the standards and the observed behaviour of OpenSSL
   3.5; no code is copied from it.

   The work is done in a child process, which takes keys and passwords with
   it when it ends. Digests are in openssl-digest.h, ciphers in
   openssl-cipher.h, keys in openssl-key.h and openssl-key-commands.h. */
#include <config.h>
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS 1
#endif
#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include <sys/types.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <termios.h>
#include <unistd.h>
#include "loadables.h"
#include "order.h"
#include "base64.h"
#include "trap.h"
#include "utility-signal.h"
#include "child-wait.h"
#include "command-run.h"
#include "bos-gnu-help.h"
#include "_mbedtls_bignum.h"
#include "openssl-digest.h"
#include "openssl-cipher.h"

#define OS_VERSION "OpenSSL 3.5.7 9 Jun 2026"
#if defined (__x86_64__)
#define OS_PLATFORM "debian-amd64"
#define OS_LIBRARIES "/usr/lib/x86_64-linux-gnu"
#elif defined (__aarch64__)
#define OS_PLATFORM "debian-arm64"
#define OS_LIBRARIES "/usr/lib/aarch64-linux-gnu"
#else
#define OS_PLATFORM "linux"
#define OS_LIBRARIES "/usr/lib"
#endif

static const char *os_prog;             /* the command, as in messages */
static char os_command[64];

/* ---- options ---- */

/* An option of a command. TYPE is 0 without a value, 's' with one, 'p' with a
   number above zero, 'n' with one of zero or more, 'i' with any one, 'l' with a large one, 'f' with the form of a
   file and 'F' with PEM or DER only; TEXT is for the help. */
struct os_option { const char *name; int id; char type; const char *text; };

enum { OS_END = -1, OS_WRONG = -2, OS_HELP = 1, OS_OTHER = 2 };

static struct { char **argv; int argc, at; char *arg; long number; const char *other, *first, *wrong; } os_opt;

static int
os_usage (void)
{
    fprintf (stderr, "%s: Use -help for summary.\n", os_prog);
    return 1;
}

static int
os_number (const char *text, long *out)
{
    char *end;
    errno = 0;
    *out = strtol (text, &end, 0);
    if (*end || end == text || errno) {
        fprintf (stderr, "%s: Can't parse \"%s\" as a number\n", os_prog, text);
        return -1;
    }
    return 0;
}

/* The form of a file that TEXT names: 0 for one that is neither PEM nor DER,
   which only stands for the form of the input. */
static int
os_form (const char *text, int only_two, const char *option, long *out)
{
    static const char others[] = "bBtThHeEmMsSnN";
    *out = !strcmp (text, "PEM") || !strcmp (text, "pem") || !strcmp (text, "P") || !strcmp (text, "p") ? 1
        : *text == 'D' || *text == 'd' ? 2 : 0;
    int known = *out || (*text && strchr (others, *text)) || !strcasecmp (text, "P12") || !strcasecmp (text, "PKCS12") ||
                !strcasecmp (text, "PVK");
    if (known && (*out || !only_two))
        return 0;
    fprintf (stderr, "%s: Bad format \"%s\"%s\n%s: Invalid format \"%s\" for option -%s\n", os_prog, text,
             known ? "; must be one of:  pem der" : "", os_prog, text, option);
    return -1;
}

static int os_named_provider;           /* there was one, so others do not count */
static const char *os_random_file;      /* gets random bytes at the end */

/* The options that most commands share. Returns 0 when NAME is none of them for
   this command, 1 when it was dealt with, or OS_WRONG. */
static int
os_shared_option (const char *name)
{
    static const char *const names[] = { "provider", "provider-path", "provparam", "propquery", "engine", "rand", "writerand" };
    static const char *const without[] = { "asn1parse", "help", "version", NULL };
    static const char *const providers[] = { "crl", "kdf", "list", "mac", "prime", NULL };
    static const char *const engines[] = { "ec", "pkey", "rsa", "verify", NULL };
    int which = 0, most = 7;
    size_t n = strcspn (name, "=");
    while (which < 7 && (strlen (names[which]) != n || strncmp (names[which], name, n)))
        which++;
    for (int i = 0; without[i]; i++)
        most = strcmp (without[i], os_prog) ? most : 0;
    for (int i = 0; providers[i]; i++)
        most = strcmp (providers[i], os_prog) ? most : 4;
    for (int i = 0; engines[i]; i++)
        most = strcmp (engines[i], os_prog) ? most : 5;
    if (which >= most || (which == 4 && !strcmp (os_prog, "passwd")))
        return 0;
    const char *value = name[n] ? name + n + 1 : os_opt.at < os_opt.argc ? os_opt.argv[os_opt.at++] : NULL;
    if (!value) {
        fprintf (stderr, "%s: Option -%s needs a value\n", os_prog, name);
        os_usage ();
        return OS_WRONG;
    }
    os_named_provider |= which == 0;
    if (which == 0 && !strcmp (value, "legacy"))
        oc_legacy = 1;
    else if (which == 0 && strcmp (value, "default") && strcmp (value, "base") && strcmp (value, "null")) {
        fprintf (stderr, "%s: unable to load provider %s\n"
                 "Hint: use -provider-path option or OPENSSL_MODULES environment variable.\n", os_prog, value);
        return OS_WRONG;
    } else if (which == 2 && !strchr (value, '=')) {
        fprintf (stderr, "%s: malformed '-provparam' option value: '%s'\n", os_prog, value);
        return OS_WRONG;
    } else if (which == 4) {
        fprintf (stderr, "Invalid engine \"%s\"\n", value);
        if (!strcmp (os_prog, "verify"))
            return OS_WRONG;
    } else if (which == 5) {
        char *all = savestring (value), *rest = all, *one;
        int bad = 0;
        while (!bad && (one = strsep (&rest, ":"))) {
            bad = access (one, R_OK) != 0;
            if (bad)
                fprintf (stderr, "Can't load %s into RNG\n", one);
        }
        free (all);
        return bad ? OS_WRONG : 1;
    } else if (which == 6)
        os_random_file = value;
    return 1;
}

/* The next option. An unknown one is OS_OTHER when the command takes names of
   digests or ciphers there. */
static int
os_next (const struct os_option *options, int others)
{
    if (os_opt.at >= os_opt.argc)
        return OS_END;
    char *word = os_opt.argv[os_opt.at];
    if (word[0] != '-' || !word[1])
        return OS_END;
    os_opt.at++;
    if (!strcmp (word, "--"))
        return OS_END;
    char *name = word + 1 + (word[1] == '-');
    if (!strcmp (name, "help") || !strcmp (name, "h"))
        return OS_HELP;
    for (const struct os_option *o = options; o->name; o++) {
        size_t n = strlen (o->name);
        if (strncmp (o->name, name, n) || (name[n] && !(name[n] == '=' && o->type)))
            continue;
        os_opt.arg = NULL;
        if (!o->type)
            return o->id;
        if (name[n])
            os_opt.arg = name + n + 1;
        else if (os_opt.at < os_opt.argc)
            os_opt.arg = os_opt.argv[os_opt.at++];
        else {
            fprintf (stderr, "%s: Option -%s needs a value\n", os_prog, name);
            os_usage ();
            return OS_WRONG;
        }
        if (o->type == 'f' || o->type == 'F') {
            if (os_form (os_opt.arg, o->type == 'F', o->name, &os_opt.number) < 0) {
                os_usage ();
                return OS_WRONG;
            }
        } else if (o->type != 's') {
            if (os_number (os_opt.arg, &os_opt.number) < 0) {
                os_usage ();
                return OS_WRONG;
            }
            if (o->type != 'l' && (os_opt.number > INT_MAX || os_opt.number < INT_MIN)) {
                fprintf (stderr, "%s: Value \"%s\" outside integer range\n", os_prog, os_opt.arg);
                os_usage ();
                return OS_WRONG;
            }
            if (o->type != 'i' && o->type != 'l' && os_opt.number < (o->type == 'p')) {
                fprintf (stderr, "%s: Non-positive number \"%s\" for option -%s\n", os_prog, os_opt.arg, o->name);
                os_usage ();
                return OS_WRONG;
            }
        }
        return o->id;
    }
    int shared = os_shared_option (name);
    if (shared)
        return shared < 0 ? shared : os_next (options, others);
    if (others) {
        name[strcspn (name, "=")] = '\0';
        os_opt.other = name;
        if (!os_opt.first)
            os_opt.first = name;
        return OS_OTHER;
    }
    fprintf (stderr, "%s: Unknown option: -%.*s\n", os_prog, (int) strcspn (name, "="), name);
    os_usage ();
    return OS_WRONG;
}

static int
os_help (const struct os_option *options, const char *operands, const char *what)
{
    fprintf (stderr, "Usage: %s [options]%s%s\n%s\n\nOptions:\n %-19s Show this summary\n", os_prog, *operands ? " " : "",
            operands, what, "-help");
    for (const struct os_option *o = options; o->name; o++)
        if (o->text) {
            char left[40];
            snprintf (left, sizeof left, "-%s%s", o->name, !o->type ? "" : o->type == 's' ? " val" : o->type == 'p' || o->type == 'n' ? " int"
                      : " form");
            fprintf (stderr, " %-19s %s\n", left, o->text);
        }
    return 0;
}

/* No operand is allowed here. A word that names no digest or cipher is
   reported now too, after the operands. */
static int
os_no_extra (void)
{
    if (os_opt.at < os_opt.argc && os_opt.first)
        fprintf (stderr, "%s: Extra (unknown) options: \"%s\" \"%s\"\n", os_prog, os_opt.first, os_opt.argv[os_opt.at]);
    else if (os_opt.at < os_opt.argc)
        fprintf (stderr, "%s: Extra option: \"%s\"\n", os_prog, os_opt.argv[os_opt.at]);
    else if (os_opt.wrong) {
        if (*os_opt.wrong)
            fprintf (stderr, "%s: Unknown option or %s: %s\n", os_prog, os_opt.wrong, os_opt.first);
        else
            fprintf (stderr, "%s: AEAD ciphers not supported\n", os_prog);
        if (!strcmp (os_prog, "genrsa"))
            return 1;
    } else
        return 0;
    return os_usage ();
}

/* ---- input and output ---- */

static FILE *os_in, *os_out;

static int
os_open_in (const char *name)
{
    if (!name || !strcmp (name, "-")) {
        os_in = stdin;
        return 0;
    }
    os_in = fopen (name, "rb");
    if (os_in)
        return 0;
    fprintf (stderr, "Can't open \"%s\" for reading, %s\n", name, strerror (errno));
    return -1;
}

static int
os_open_out (const char *name)
{
    if (!name || !strcmp (name, "-")) {
        os_out = stdout;
        return 0;
    }
    os_out = fopen (name, "wb");
    if (os_out)
        return 0;
    fprintf (stderr, "Can't open \"%s\" for writing, %s\n", name, strerror (errno));
    return -1;
}

static int
os_random (void *unused, unsigned char *out, size_t n)
{
    (void) unused;
    while (n) {
        ssize_t got = getrandom (out, n, 0);
        if (got < 0 && errno == EINTR && !bos_program_is_dead ())
            continue;
        if (got <= 0) {
            fputs ("Error reading random data\n", stderr);
            fflush (stderr);
            _exit (1);
        }
        out += got;
        n -= got;
    }
    return 0;
}

static int
os_hex_digit (int c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

/* The bytes of the hexadecimal TEXT, or NULL. */
static uint8_t *
os_hex (const char *text, size_t *n)
{
    size_t len = strlen (text);
    uint8_t *out = xmalloc (len / 2 + 1);
    *n = 0;
    while (*text) {
        if (*text == ':') {
            text++;
            continue;
        }
        int high = os_hex_digit (text[0]), low = high < 0 ? -1 : os_hex_digit (text[1]);
        if (low < 0) {
            explicit_bzero (out, *n);
            free (out);
            return NULL;
        }
        out[(*n)++] = high << 4 | low;
        text += 2;
    }
    return out;
}

static volatile sig_atomic_t os_signal;

static void
os_note_signal (int number)
{
    os_signal = number;
}

/* A signal can arrive between checking os_signal and entering a read.
   Unblock it only in ppoll. The private terminal is nonblocking so even
   a flush of the input queue after ppoll cannot strand the reader. */
static ssize_t
os_prompt_line (int fd, const sigset_t *mask, char **line, size_t *room)
{
    struct pollfd in = { .fd = fd, .events = POLLIN };
    size_t n = 0;
    while (!os_signal) {
        if (ppoll (&in, 1, NULL, mask) < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        char c;
        ssize_t got = read (fd, &c, 1);
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            return -1;
        }
        if (!got)
            return n ? (ssize_t) n : -1;
        if (n + 1 >= *room) {
            if (*room > SSIZE_MAX / 2)
                return -1;
            size_t size = *room ? *room * 2 : 128;
            char *p = realloc (*line, size);
            if (!p)
                return -1;
            *line = p;
            *room = size;
        }
        (*line)[n++] = c;
        (*line)[n] = 0;
        if (c == '\n')
            return n;
    }
    return -1;
}

/* Without a terminal the password comes from standard input. A signal ends the
   question and not the shell before the terminal shows again what is typed;
   ^C and ^\ are only no answer. */
static char *
os_ask_once (const char *prompt)
{
    static const int numbers[] = { SIGINT, SIGQUIT, SIGTERM, SIGHUP };
    enum { SIGNALS = sizeof numbers / sizeof *numbers };
    struct sigaction old[SIGNALS], note = { .sa_handler = os_note_signal };
    sigset_t block, mask;
    sigemptyset (&block);
    for (int i = 0; i < SIGNALS; i++)
        sigaddset (&block, numbers[i]);
    if (sigprocmask (SIG_BLOCK, &block, &mask) < 0)
        return NULL;
    os_signal = 0;
    /* A shell ignores SIGQUIT for itself. */
    for (int i = 0; i < SIGNALS; i++)
        if (!sigaction (numbers[i], NULL, &old[i]) && (old[i].sa_handler != SIG_IGN || numbers[i] == SIGQUIT))
            sigaction (numbers[i], &note, NULL);
    int tty = open ("/dev/tty", O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOCTTY);
    int fd = tty >= 0 ? tty : STDIN_FILENO;
    struct termios was, quiet;
    int terminal = tcgetattr (fd, &was) == 0;
    fflush (stdout);
    if (terminal) {
        quiet = was;
        quiet.c_lflag &= ~(ECHO | ECHONL);
        tcsetattr (fd, TCSAFLUSH, &quiet);
    }
    /* Asked once nothing typed is shown or thrown away any more. */
    fputs (prompt, stderr);
    fflush (stderr);
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    if (terminal)
        n = os_prompt_line (fd, &mask, &line, &room);
    else {
        sigprocmask (SIG_SETMASK, &mask, NULL);
        n = os_signal ? -1 : getline (&line, &room, stdin);
    }
    if (terminal) {
        tcsetattr (fd, TCSAFLUSH, &was);
        sigprocmask (SIG_SETMASK, &mask, NULL);
    }
    for (int i = 0; i < SIGNALS; i++)
        sigaction (numbers[i], &old[i], NULL);
    fputc ('\n', stderr);
    if (tty >= 0)
        close (tty);
    else if (os_signal)
        clearerr (stdin);
    int number = os_signal;
    if (number == SIGTERM || number == SIGHUP || (number && signal_is_trapped (number)))
        kill (getpid (), number);
    if (number && line)
        explicit_bzero (line, room);
    if (n < 0 || number) {
        free (line);
        return NULL;
    }
    if (n && line[n - 1] == '\n')
        line[n - 1] = '\0';
    return line;
}

static char *
os_ask (const char *what, int verify)
{
    char prompt[160];
    snprintf (prompt, sizeof prompt, "%s:", what);
    char *first = os_ask_once (prompt);
    if (!first || !verify)
        return first;
    snprintf (prompt, sizeof prompt, "Verifying - %s:", what);
    if (!strncmp (what, "Enter PEM", 9) && strlen (first) < 4)
        return NULL;
    char *second = os_ask_once (prompt);
    if (second && !strcmp (first, second))
        return first;
    if (second)
        fputs ("Verify failure\n", stderr);
    return NULL;
}

static char *
os_first_line (FILE *f)
{
    char *line = NULL;
    size_t room = 0;
    if (getline (&line, &room, f) < 0)
        return savestring ("");
    line[strcspn (line, "\r\n")] = '\0';
    return line;
}

/* The password that SOURCE (pass:, env:, file:, fd:, stdin) names. */
static char *
os_password_line (FILE *f)
{
    int c = getc (f);
    if (c == EOF) {
        fputs ("Error reading password from BIO\n", stderr);
        return NULL;
    }
    ungetc (c, f);
    return os_first_line (f);
}

static char *
os_password (const char *source)
{
    if (!strncmp (source, "pass:", 5))
        return savestring (source + 5);
    if (!strncmp (source, "env:", 4)) {
        const char *value = getenv (source + 4);
        if (value)
            return savestring (value);
        fprintf (stderr, "No environment variable %s\n", source + 4);
        return NULL;
    }
    if (!strncmp (source, "file:", 5) || !strncmp (source, "fd:", 3)) {
        int by_name = source[1] == 'i';
        FILE *f = by_name ? fopen (source + 5, "r") : fdopen (atoi (source + 3), "r");
        if (!f) {
            if (by_name)
                fprintf (stderr, "Can't open file %s\n", source + 5);
            else
                fputs ("Error reading password from BIO\n", stderr);
            return NULL;
        }
        return os_password_line (f);
    }
    if (!strcmp (source, "stdin"))
        return os_password_line (stdin);
    if (memchr (source, ':', strnlen (source, 5)))
        fprintf (stderr, "Invalid password argument, starting with \"%.*s\"\n", (int) strcspn (source, ":") + 1, source);
    else
        fputs ("Invalid password argument, missing ':' within the first 5 chars\n", stderr);
    return NULL;
}

/* ---- base64 ---- */

struct os_encoder { uint8_t held[3]; int n, column, one_line; char line[68]; };

static void
os_encode_group (struct os_encoder *e)
{
    bos_base64_encode (e->held, e->n, e->line + e->column, bos_base64_letters, 1);
    e->line[e->column + 4] = '\n';
    e->column += 4;
    if (e->column == 64) {
        fwrite (e->line, 1, 64 + !e->one_line, os_out);
        e->column = 0;
    }
    e->n = 0;
}

static void
os_encode (struct os_encoder *e, const uint8_t *data, size_t n)
{
    while (n--) {
        if (!e->n && !e->column && n >= 47) {   /* a whole line */
            bos_base64_encode (data, 48, e->line, bos_base64_letters, 1);
            e->line[64] = '\n';
            fwrite (e->line, 1, 64 + !e->one_line, os_out);
            data += 48;
            n -= 47;
            continue;
        }
        e->held[e->n++] = *data++;
        if (e->n == 3)
            os_encode_group (e);
    }
}

static void
os_encode_end (struct os_encoder *e)
{
    if (e->n)
        os_encode_group (e);
    if (e->column)
        fwrite (e->line, 1, e->column + !e->one_line, os_out);
}

/* Decoding, 64 characters at a time as OpenSSL does. */
struct os_decoder { char held[64]; int n; };

/* What is held, as bytes; -1 when it has more than two equals signs. */
static ssize_t
os_decode_held (struct os_decoder *d, uint8_t *out)
{
    int fill = 0;
    while (fill < d->n && d->held[d->n - 1 - fill] == '=')
        fill++;
    if (fill > 2)
        return -1;
    int whole = bos_base64_groups (d->held, d->n, out, 0);
    out += whole / 4 * 3;
    for (int i = whole; i < d->n; i += 4) {
        uint32_t bits = 0;
        for (int j = 0; j < 4; j++)
            bits = bits << 6 | (d->held[i + j] == '=' ? 0 : bos_base64_value (d->held[i + j], 0));
        *out++ = bits >> 16;
        *out++ = bits >> 8;
        *out++ = bits;
    }
    ssize_t made = d->n / 4 * 3 - fill;
    d->n = 0;
    return made;
}

/* Returns 1 when more may follow, 0 at the end of the data, -1 when something
   is wrong; then nothing of this stretch counts. */
static int
os_decode (struct os_decoder *d, const uint8_t *in, size_t n, uint8_t *out, ssize_t *made)
{
    int filled = d->n && d->held[d->n - 1] == '=', over = 0;
    ssize_t got;
    *made = 0;
    for (size_t i = 0; i < n; i++) {
        int c = in[i];
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r')
            continue;
        if (c == '-') {                 /* as at the end of a PEM block */
            over = 1;
            break;
        }
        if (!c || (c == '=' ? 0 : filled || bos_base64_value (c, 0) < 0))
            return -1;
        filled |= c == '=';
        d->held[d->n++] = c;
        if (d->n == 64) {
            if ((got = os_decode_held (d, out + *made)) < 0)
                return -1;
            *made += got;
        }
    }
    if (d->n % 4 == 0) {
        if ((got = os_decode_held (d, out + *made)) < 0)
            return -1;
        *made += got;
    } else if (over)
        return -1;
    return !over && !(filled && !d->n);
}

/* Reading, through base64 when asked for. */
static struct { int decode, one_line, started, ended; struct os_decoder d; uint8_t left[1024]; size_t n_left, at; } os_from;

static size_t
os_read_decoded (uint8_t *out)
{
    static uint8_t block[1024];
    ssize_t made;
    size_t n = 0, at = 0;
    int in_long = 0;                    /* within a line that is too long */
    /* The data starts with the first line that is base64 or blank. */
    while (!os_from.started && !os_from.one_line) {
        size_t more = fread (block + n, 1, sizeof block - n, os_in);
        n += more;
        const uint8_t *end;
        for (at = 0; (end = memchr (block + at, '\n', n - at)); at = end + 1 - block) {
            os_from.d.n = 0;
            if (in_long) {
                in_long = 0;
                continue;
            }
            int state = os_decode (&os_from.d, block + at, end + 1 - block - at, out, &made);
            if (state > 0 || made) {
                os_from.started = 1;
                break;
            }
        }
        os_from.d.n = 0;
        if (os_from.started)
            break;
        if (!more) {
            os_from.ended = 1;
            return 0;
        }
        if (at || n < sizeof block)
            memmove (block, block + at, n -= at);
        else
            n = 0, in_long = 1;
    }
    while (!os_from.ended) {
        if (n == 0)
            n = fread (block, 1, sizeof block, os_in);
        if (!n)
            break;
        int state = os_decode (&os_from.d, block + at, n - at, out, &made);
        n = at = 0;
        if (state <= 0)
            os_from.ended = 1;
        if (state >= 0 && made)
            return made;
    }
    os_from.ended = 1;
    return 0;
}

static size_t
os_read (uint8_t *out, size_t n)
{
    size_t got = 0;
    if (!os_from.decode)
        return fread (out, 1, n, os_in);
    while (got < n) {
        if (os_from.at == os_from.n_left) {
            os_from.at = 0;
            os_from.n_left = os_read_decoded (os_from.left);
            if (!os_from.n_left)
                break;
        }
        size_t take = os_from.n_left - os_from.at < n - got ? os_from.n_left - os_from.at : n - got;
        memcpy (out + got, os_from.left + os_from.at, take);
        os_from.at += take;
        got += take;
    }
    return got;
}

/* A number without zeros before it. */
static int
os_number_print (const mbedtls_mpi *x, int radix, FILE *to)
{
    size_t n = 0;
    mbedtls_mpi_write_string (x, radix, NULL, 0, &n);
    char *text = xmalloc (n + 4), *p = text;
    if (mbedtls_mpi_write_string (x, radix, text, n + 4, &n)) {
        free (text);
        return -1;
    }
    while (*p == '0' && p[1])
        p++;
    fputs (p, to);
    free (text);
    return 0;
}

#include "openssl/openssl-key.h"
#include "openssl/openssl-key-commands.h"
#include "openssl/openssl-asn1.h"
#include "openssl/openssl-cert.h"
#include "openssl/openssl-verify.h"
#include "openssl/openssl-make.h"
#include "openssl/openssl-x509.h"
#include "openssl/openssl-client.h"
#include "openssl/openssl-ca.h"
#include "openssl/openssl-pkcs12.h"
#include "openssl/openssl-crl.h"
#include "openssl/openssl-pkcs8.h"
#include "openssl/openssl-pkcs7.h"
#include "openssl/openssl-storeutl.h"
#include "openssl/openssl-ciphers.h"
#include "openssl/openssl-rehash.h"
#include "openssl/openssl-rsautl.h"

/* ---- enc ---- */

enum { OE_IN = 10, OE_OUT, OE_PASS, OE_E, OE_D, OE_P, OE_ONLY_P, OE_V, OE_NOPAD, OE_SALT, OE_NOSALT, OE_SALTLEN, OE_A,
       OE_ONE_LINE, OE_K, OE_KFILE, OE_KEY, OE_S, OE_IV, OE_MD, OE_ITER, OE_PBKDF2, OE_NONE, OE_BUFSIZE, OE_LIST,
       OE_DEBUG, OE_CIPHER };

static const struct os_option os_enc_options[] = {
    { "in", OE_IN, 's', "Read this file" }, { "out", OE_OUT, 's', "Write this file" },
    { "e", OE_E, 0, "Encrypt; the default" }, { "d", OE_D, 0, "Decrypt" },
    { "a", OE_A, 0, "The encrypted side is base64" }, { "base64", OE_A, 0, "Same as -a" },
    { "A", OE_ONE_LINE, 0, "With -a: all on one line" },
    { "k", OE_K, 's', "The password" }, { "kfile", OE_KFILE, 's', "The password is the first line of this file" },
    { "pass", OE_PASS, 's', "Where the password is: pass:, env:, file:, fd: or stdin" },
    { "pbkdf2", OE_PBKDF2, 0, "Make the key from the password by PBKDF2" },
    { "iter", OE_ITER, 'p', "Rounds of PBKDF2; 10000 when not given" },
    { "md", OE_MD, 's', "The digest that makes the key; sha256 when not given" },
    { "S", OE_S, 's', "The salt, in hexadecimal" }, { "saltlen", OE_SALTLEN, 'p', "Bytes of salt with PBKDF2" },
    { "salt", OE_SALT, 0, "Use a salt; the default" }, { "nosalt", OE_NOSALT, 0, "Do without a salt" },
    { "K", OE_KEY, 's', "The key itself, in hexadecimal" }, { "iv", OE_IV, 's', "The start value, in hexadecimal" },
    { "nopad", OE_NOPAD, 0, "Do not fill up the last block" },
    { "p", OE_P, 0, "Show salt, key and start value" }, { "P", OE_ONLY_P, 0, "Show them and do nothing else" },
    { "v", OE_V, 0, "Say how much was read and written" }, { "bufsize", OE_BUFSIZE, 's', "Read this much at once" },
    { "none", OE_NONE, 0, "No cipher" }, { "cipher", OE_CIPHER, 's', NULL }, { "debug", OE_DEBUG, 0, NULL },
    { "list", OE_LIST, 0, "List the ciphers" }, { "ciphers", OE_LIST, 0, "Same as -list" },
    { NULL, 0, 0, NULL }
};

static const char *const os_cipher_names[] = {
    "aes-128-cbc", "aes-128-cfb", "aes-128-cfb1", "aes-128-cfb8", "aes-128-ctr", "aes-128-ecb", "aes-128-ofb",
    "aes-192-cbc", "aes-192-cfb", "aes-192-cfb1", "aes-192-cfb8", "aes-192-ctr", "aes-192-ecb", "aes-192-ofb",
    "aes-256-cbc", "aes-256-cfb", "aes-256-cfb1", "aes-256-cfb8", "aes-256-ctr", "aes-256-ecb", "aes-256-ofb",
    "aes128", "aes192", "aes256", "chacha20", "des-ede", "des-ede-cbc", "des-ede-cfb", "des-ede-ofb", "des-ede3",
    "des-ede3-cbc", "des-ede3-cfb", "des-ede3-cfb1", "des-ede3-cfb8", "des-ede3-ofb", "des3", NULL
};

/* Names in columns, as wide as they need. */
static void
os_columns (FILE *to, const char *const *names, const char *before, int per_line, int width)
{
    int i = 0;
    for (; names[i]; i++) {
        fprintf (to, "%s%-*s", before, width - (int) strlen (before), names[i]);
        if (i % per_line == per_line - 1)
            putc ('\n', to);
    }
    if (i % per_line)
        putc ('\n', to);
}

/* A value of SIZE bytes from hexadecimal, filled up or cut. */
static int
os_set_hex (const char *text, uint8_t *out, size_t size, const char *what)
{
    size_t n = strlen (text);
    memset (out, 0, size);
    if (n > size * 2) {
        fputs ("hex string is too long, ignoring excess\n", stderr);
        n = size * 2;
    } else if (n < size * 2)
        fputs ("hex string is too short, padding with zero bytes to length\n", stderr);
    for (size_t i = 0; i < n; i++) {
        int digit = os_hex_digit (text[i]);
        if (digit < 0) {
            fprintf (stderr, "non-hex digit\ninvalid hex %s value\n", what);
            return -1;
        }
        out[i / 2] |= i % 2 ? digit : digit << 4;
    }
    return 0;
}

static void
os_show_hex (const char *before, const uint8_t *data, size_t n)
{
    fputs (before, stdout);
    for (size_t i = 0; i < n; i++)
        printf ("%02X", data[i]);
    putchar ('\n');
}

static int
os_enc (void)
{
    struct oc_cipher cipher;
    int have = 0, decrypt = 0, show = 0, verbose = 0, pad = 1, salted = 1, base64 = 0, one_line = 0, pbkdf2 = 0, option;
    const char *in = NULL, *out = NULL, *password_from = NULL, *key_hex = NULL, *salt_hex = NULL, *iv_hex = NULL;
    const char *unknown = NULL, *cipher_word = NULL;
    char *password = NULL;
    long rounds = 0, salt_size = 0, size = 8192;
    const struct od_digest *digest = od_find ("sha256");
    memset (&cipher, 0, sizeof cipher);
    if (!strcmp (os_prog, "base64"))
        base64 = 1;
    else if (strcmp (os_prog, "enc")) {
        have = oc_find (os_prog, &cipher);
        cipher_word = os_prog;
    }
    while ((option = os_next (os_enc_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_enc_options, "", "Encrypt or decrypt, or convert to and from base64.");
        case OE_LIST:
            puts ("Supported ciphers:");
            os_columns (stdout, os_cipher_names, "-", 3, 27);
            putchar ('\n');
            return 0;
        case OE_IN: in = os_opt.arg; break;
        case OE_OUT: out = os_opt.arg; break;
        case OE_E: decrypt = 0; break;
        case OE_D: decrypt = 1; break;
        case OE_A: base64 = 1; break;
        case OE_ONE_LINE: one_line = 1; break;
        case OE_K: password = os_opt.arg; break;
        case OE_KFILE: {
            FILE *f = fopen (os_opt.arg, "r");
            if (!f) {
                fprintf (stderr, "Can't open \"%s\" for reading, %s\n", os_opt.arg, strerror (errno));
                return 1;
            }
            password = os_first_line (f);
            fclose (f);
            if (!*password) {
                fprintf (stderr, "%s Can't read key from %s\n", os_prog, os_opt.arg);
                return 1;
            }
            break;
        }
        case OE_PASS: password_from = os_opt.arg; break;
        case OE_KEY: key_hex = os_opt.arg; break;
        case OE_S: salt_hex = os_opt.arg; break;
        case OE_IV: iv_hex = os_opt.arg; break;
        case OE_ITER: rounds = os_opt.number; pbkdf2 = 1; break;
        case OE_PBKDF2: pbkdf2 = 1; break;
        case OE_SALTLEN: salt_size = os_opt.number; break;
        case OE_SALT: salted = 1; break;
        case OE_NOSALT: salted = 0; break;
        case OE_NOPAD: pad = 0; break;
        case OE_P: show = 1; break;
        case OE_ONLY_P: show = 2; break;
        case OE_V: verbose = 1; break;
        case OE_NONE: have = 0; cipher_word = NULL; break;
        case OE_DEBUG: break;
        case OE_BUFSIZE: {
            char *text = savestring (os_opt.arg);
            size_t n = strlen (text);
            int kilo = n && text[n - 1] == 'k';
            if (kilo)
                text[n - 1] = '\0';
            if (os_number (text, &size) < 0)
                return os_usage ();
            if (kilo)
                size *= 1024;
            if (size < 80)
                size = 80;
            break;
        }
        case OE_MD:
            digest = od_find (os_opt.arg);
            if (!digest || digest->kind == OD_NONE) {
                fprintf (stderr, "%s: Unknown option or message digest: %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            break;
        case OE_CIPHER:
            os_opt.other = os_opt.arg;
            /* fall through */
        default:
            if (cipher_word && strcmp (os_prog, cipher_word) && !unknown) {
                fprintf (stderr, "%s: Multiple cipher or unknown options: -%s and -%s\n", os_prog, cipher_word,
                         os_opt.other);
                return os_usage ();
            }
            cipher_word = os_opt.other;
        }
    if (os_opt.at < os_opt.argc) {
        if (!cipher_word || !strcmp (cipher_word, os_prog))
            return os_no_extra ();
        fprintf (stderr, "%s: Extra (unknown) options: \"%s\"", os_prog, cipher_word);
        for (int i = os_opt.at; i < os_opt.argc; i++)
            fprintf (stderr, " \"%s\"", os_opt.argv[i]);
        fputc ('\n', stderr);
        return os_usage ();
    }
    if (cipher_word) {
        size_t n = strlen (cipher_word);
        if ((n > 4 && (!strcasecmp (cipher_word + n - 4, "-gcm") || !strcasecmp (cipher_word + n - 4, "-ccm") ||
                       !strcasecmp (cipher_word + n - 4, "-ocb") || !strcasecmp (cipher_word + n - 4, "-siv"))) ||
            !strcasecmp (cipher_word, "chacha20-poly1305")) {
            fprintf (stderr, "%s: AEAD ciphers not supported\n", os_prog);
            return os_usage ();
        }
        if (n > 4 && !strcasecmp (cipher_word + n - 4, "-xts")) {
            fprintf (stderr, "%s XTS ciphers not supported\n", os_prog);
            return os_usage ();
        }
        have = oc_find (cipher_word, &cipher);
        if (!have || (cipher.kind == OC_NONE && os_named_provider && !oc_legacy)) {
            fprintf (stderr, "%s: Unknown option or cipher: %s\n", os_prog, cipher_word);
            return os_usage ();
        }
    }
    if (verbose)
        fprintf (stderr, "bufsize=%ld\n", size);
    if (password_from && !password && !(password = os_password (password_from))) {
        fputs ("Error getting password\n", stderr);
        return 1;
    }
    if (os_open_in (in) < 0)
        return 1;
    if (have && !password && !key_hex) {
        char what[96];
        snprintf (what, sizeof what, "enter %s %s password", cipher.name, decrypt ? "decryption" : "encryption");
        password = os_ask (what, !decrypt);
        if (!password) {
            fputs ("bad password read\n", stderr);
            return 1;
        }
        if (!*password)
            return 1;
    }
    if (os_open_out (out) < 0)
        return 1;
    if (decrypt && base64)
        os_from.decode = 1, os_from.one_line = one_line;

    struct os_encoder encoder = { .one_line = one_line };
    static struct oc_ctx ctx;
    uint8_t key[64] = { 0 }, iv[16] = { 0 }, salt[16] = { 0 };
    size_t read = 0, written = 0, n_salt = 0;
    if (have) {
        if (password) {
            uint8_t both[80];
            n_salt = salted ? pbkdf2 && salt_size ? salt_size > 16 ? 16 : salt_size : 8 : 0;
            if (salted) {
                if (salt_hex) {
                    if (os_set_hex (salt_hex, salt, n_salt, "salt") < 0)
                        return 1;
                } else if (!decrypt) {
                    os_random (NULL, salt, n_salt);
                    if (show != 2) {
                        written += 8 + n_salt;
                        if (base64) {
                            os_encode (&encoder, (const uint8_t *) "Salted__", 8);
                            os_encode (&encoder, salt, n_salt);
                        } else {
                            fwrite ("Salted__", 1, 8, os_out);
                            fwrite (salt, 1, n_salt, os_out);
                        }
                    }
                } else {
                    uint8_t magic[8];
                    if (os_read (magic, 8) != 8 || (!memcmp (magic, "Salted__", 8) && os_read (salt, n_salt) != n_salt)) {
                        fputs ("error reading input file\n", stderr);
                        return 1;
                    }
                    if (memcmp (magic, "Salted__", 8)) {
                        fputs ("bad magic number\n", stderr);
                        return 1;
                    }
                }
            }
            if (pbkdf2)
                od_pbkdf2 (digest, password, strlen (password), salt, n_salt, rounds ? rounds : 10000, both,
                           cipher.key + cipher.iv);
            else {
                fputs ("*** WARNING : deprecated key derivation used.\nUsing -iter or -pbkdf2 would be better.\n", stderr);
                od_bytes_to_key (digest, password, strlen (password), salt, n_salt, both, cipher.key + cipher.iv);
            }
            memcpy (key, both, cipher.key);
            memcpy (iv, both + cipher.key, cipher.iv);
        }
        if (iv_hex) {
            if (!cipher.iv)
                fputs ("warning: iv not used by this cipher\n", stderr);
            else if (os_set_hex (iv_hex, iv, cipher.iv, "iv") < 0)
                return 1;
        }
        if (!iv_hex && !password && cipher.iv) {
            fputs ("iv undefined\n", stderr);
            return 1;
        }
        if (key_hex && os_set_hex (key_hex, key, cipher.key, "key") < 0)
            return 1;
        if (cipher.kind == OC_NONE) {
            fprintf (stderr, "Error setting cipher %s\n", cipher.name);
            return 1;
        }
        if (show) {
            if (n_salt)
                os_show_hex ("salt=", salt, n_salt);
            os_show_hex ("key=", key, cipher.key);
            if (cipher.iv)
                os_show_hex ("iv =", iv, cipher.iv);
            if (show == 2)
                return 0;
        }
        oc_start (&ctx, &cipher, key, iv, !decrypt, pad);
    }

    uint8_t *data = xmalloc (size), *made = xmalloc (size + 32);
    int status = 0;
    for (;;) {
        size_t n = os_read (data, size);
        int end = n == 0;
        read += n;
        uint8_t *from = data;
        if (have) {
            ssize_t got = end ? oc_end (&ctx, made) : (ssize_t) oc_update (&ctx, data, n, made);
            if (got < 0) {
                fprintf (stderr, "bad %scrypt\n", decrypt ? "de" : "en");
                status = 1;
                got = 0;
            }
            from = made;
            n = got;
        }
        written += n;
        if (base64 && !decrypt)
            os_encode (&encoder, from, n);
        else if (fwrite (from, 1, n, os_out) != n) {
            fputs ("error writing output file\n", stderr);
            return 1;
        }
        if (end)
            break;
    }
    if (ferror (os_in)) {
        fputs ("error reading input file\n", stderr);
        status = 1;
    }
    if (base64 && !decrypt && !status)
        os_encode_end (&encoder);
    if (verbose && !status) {
        long long out_bytes = ftello (os_out);
        fflush (os_out);
        if (out_bytes < 0)
            out_bytes = base64 && !decrypt ? (long long) (one_line ? (written + 2) / 3 * 4 : (written + 2) / 3 * 4 +
                                                          ((written + 2) / 3 * 4 + 63) / 64) : (long long) written;
        fprintf (stderr, "bytes read   : %8zu\nbytes written: %8lld\n", read, out_bytes);
    }
    return status;
}

/* ---- dgst ---- */

enum { OG_C = 10, OG_R, OG_OUT, OG_HEX, OG_BINARY, OG_XOFLEN, OG_HMAC, OG_MAC, OG_MACOPT, OG_LIST, OG_SIGN, OG_VERIFY, OG_PRVERIFY,
       OG_SIGNATURE, OG_SIGOPT, OG_KEYFORM, OG_PASSIN, OG_NOTHING };

static const struct os_option os_dgst_options[] = {
    { "c", OG_C, 0, "Colons between the bytes" }, { "r", OG_R, 0, "One line for each file as sha256sum writes it" },
    { "hex", OG_HEX, 0, "Hexadecimal; the default" }, { "binary", OG_BINARY, 0, "The bytes themselves" },
    { "out", OG_OUT, 's', "Write this file" },
    { "xoflen", OG_XOFLEN, 'p', "How many bytes shake128 and shake256 make" },
    { "hmac", OG_HMAC, 's', "An HMAC with this key" }, { "mac", OG_MAC, 's', "This kind of MAC: HMAC or CMAC" },
    { "macopt", OG_MACOPT, 's', "For -mac: key:TEXT, hexkey:HEX or cipher:NAME" },
    { "sign", OG_SIGN, 's', "Sign the digest with the private key in this file" },
    { "verify", OG_VERIFY, 's', "Check a signature with the public key in this file" },
    { "prverify", OG_PRVERIFY, 's', "Check a signature with the private key in this file" },
    { "signature", OG_SIGNATURE, 's', "The signature to check" },
    { "sigopt", OG_SIGOPT, 's', "NAME:VALUE, such as rsa_padding_mode:pss" },
    { "keyform", OG_KEYFORM, 'f', "The form of the key: PEM or DER" },
    { "passin", OG_PASSIN, 's', "Where the password of the key comes from" },
    { "list", OG_LIST, 0, "List the digests" }, { "d", OG_NOTHING, 0, NULL }, { "debug", OG_NOTHING, 0, NULL },
    { "engine_impl", OG_NOTHING, 0, NULL }, { NULL, 0, 0, NULL }
};

/* CMAC, RFC 4493, with any of the block ciphers. */
struct os_cmac { struct oc_ctx c; uint8_t sum[16], held[16], extra[2][16]; int n; };

static void
os_cmac_start (struct os_cmac *m, const struct oc_cipher *cipher, const uint8_t *key)
{
    memset (m, 0, sizeof *m);
    oc_start (&m->c, cipher, key, m->sum, 1, 0);
    uint8_t x[16] = { 0 };
    int size = cipher->block;
    oc_one_block (&m->c, 1, x, x);
    for (int k = 0; k < 2; k++) {
        int carry = x[0] >> 7;
        for (int i = 0; i < size; i++)
            x[i] = x[i] << 1 | (i + 1 < size ? x[i + 1] >> 7 : 0);
        if (carry)
            x[size - 1] ^= size == 16 ? 0x87 : 0x1b;
        memcpy (m->extra[k], x, size);
    }
}

static void
os_cmac_update (struct os_cmac *m, const uint8_t *data, size_t n)
{
    int size = m->c.cipher->block;
    while (n--) {
        if (m->n == size) {
            for (int i = 0; i < size; i++)
                m->sum[i] ^= m->held[i];
            oc_one_block (&m->c, 1, m->sum, m->sum);
            m->n = 0;
        }
        m->held[m->n++] = *data++;
    }
}

static void
os_cmac_final (struct os_cmac *m, uint8_t *out)
{
    int size = m->c.cipher->block, whole = m->n == size;
    if (!whole) {
        m->held[m->n] = 0x80;
        memset (m->held + m->n + 1, 0, size - m->n - 1);
    }
    for (int i = 0; i < size; i++)
        m->sum[i] ^= m->held[i] ^ m->extra[!whole][i];
    oc_one_block (&m->c, 1, m->sum, out);
}

/* What a MAC is made with, from the options -macopt, -digest and -cipher. An
   option gives 0, -1 for a value that is not possible, or, after a message
   when TELL is set, -2 for one that is not known or has a wrong form. */
struct os_mac {
    const char *kind;
    uint8_t *key;
    size_t n_key;
    const struct od_digest *digest;
    struct oc_cipher cipher;
};

static int
os_mac_option (struct os_mac *m, const char *text, int tell)
{
    int hmac = !strcasecmp (m->kind, "HMAC"), cmac = !strcasecmp (m->kind, "CMAC");
    if (!strchr (text, ':')) {
        if (tell)
            fprintf (stderr, "Parameter error '%s'\n", text);
        return -2;
    }
    if (!strncmp (text, "key:", 4)) {
        m->key = (uint8_t *) savestring (text + 4);
        m->n_key = strlen (text + 4);
        return 0;
    }
    if (!strncmp (text, "hexkey:", 7)) {
        m->key = os_hex (text + 7, &m->n_key);
        if (!m->key && tell)
            fprintf (stderr, "Parameter error '%s'\n", text);
        return m->key ? 0 : -2;
    }
    if (hmac && !strncmp (text, "digest:", 7))
        return (m->digest = od_find (text + 7)) && m->digest->kind != OD_NONE && m->digest->size ? 0 : -1;
    if (cmac && !strncmp (text, "cipher:", 7))
        return oc_find (text + 7, &m->cipher) && m->cipher.kind != OC_NONE && m->cipher.mode == OC_CBC ? 0 : -1;
    if (tell)
        fprintf (stderr, "Parameter unknown '%s'\n", text);
    return -2;
}

/* Whether the MAC can be made with what is there. */
static int
os_mac_ready (const struct os_mac *m)
{
    if (!m->key)
        return 0;
    if (!strcasecmp (m->kind, "HMAC"))
        return m->digest != NULL;
    if (!strcasecmp (m->kind, "POLY1305"))
        return m->n_key == 32;
    return m->cipher.key && m->n_key == (size_t) m->cipher.key;
}

struct os_sum { struct od_ctx digest; struct od_hmac hmac; struct os_cmac cmac; crypto_poly1305_ctx poly; };

/* The digest or MAC of what os_in holds; the number of bytes, or -1. */
static ssize_t
os_sum_input (const struct od_digest *digest, const struct os_mac *mac, long length, uint8_t *out)
{
    static struct os_sum sum;
    static uint8_t data[65536];
    int cmac = mac && !strcasecmp (mac->kind, "CMAC"), poly = mac && !strcasecmp (mac->kind, "POLY1305");
    size_t n;
    if (poly)
        crypto_poly1305_init (&sum.poly, mac->key);
    else if (cmac)
        os_cmac_start (&sum.cmac, &mac->cipher, mac->key);
    else if (mac)
        od_hmac_key (&sum.hmac, digest, mac->key, mac->n_key);
    else
        od_init (&sum.digest, digest);
    while ((n = fread (data, 1, sizeof data, os_in)) > 0)
        if (poly)
            crypto_poly1305_update (&sum.poly, data, n);
        else if (cmac)
            os_cmac_update (&sum.cmac, data, n);
        else
            od_update (mac ? &sum.hmac.inner : &sum.digest, data, n);
    if (ferror (os_in))
        return -1;
    if (poly) {
        crypto_poly1305_final (&sum.poly, out);
        return 16;
    }
    if (cmac) {
        os_cmac_final (&sum.cmac, out);
        return mac->cipher.block;
    }
    if (mac) {
        od_hmac_final (&sum.hmac, out);
        return digest->size;
    }
    od_final (&sum.digest, out, length);
    return digest->size ? digest->size : length;
}

/* What dgst is to sign or verify, and how. */
struct os_signing {
    int work, form, n_options, hex, colons, coreutils;
    const char *key, *passin, *signature, *out;
    char **options;
    const struct od_digest *digest;     /* NULL when none was named */
};

static int
os_sign (struct os_signing *s)
{
    char *password;
    struct ok_key k;
    struct ok_buf data = { 0 }, sig = { 0 };
    int status = 1;
    if (ok_passwords (s->passin, NULL, &password, NULL, "Error getting password") < 0 || os_open_out (s->out) < 0 ||
        ok_load (&k, s->key, s->form, s->work == OG_VERIFY, password, s->work == OG_VERIFY ? "public key" : "") < 0)
        return 1;
    struct ok_use use = { .padding = OP_PKCS1, .salt = s->work == OG_SIGN ? OK_SALT_AUTO_DIGEST : OK_SALT_AUTO };
    use.digest = k.type == OK_ED25519 ? s->digest : s->digest ? s->digest : od_find ("sha256");
    if (k.type == OK_X25519 || (k.type == OK_ED25519 && use.digest) ||
        (use.digest && (!use.digest->size || use.digest->kind == OD_NONE)) || (k.type == OK_RSA && ok_digest_oid (use.digest) == -1)) {
        fputs ("Error setting context\n", stderr);
        goto out;
    }
    for (int i = 0; i < s->n_options; i++)
        if (ok_use_option (&use, &k, s->options[i], 0, 0) < 0) {
            fprintf (stderr, "Signature parameter error \"%s\"\n", s->options[i]);
            goto out;
        }
    if (s->work != OG_SIGN) {
        FILE *f = fopen (s->signature, "rb");
        if (!f || ok_read_all (f, &sig) < 0) {
            fprintf (stderr, "Error %s signature file %s\n", f ? "reading" : "opening", s->signature);
            goto out;
        }
        fclose (f);
    }
    const char *name = os_opt.at < os_opt.argc ? os_opt.argv[os_opt.at] : "-";
    int standard = !strcmp (name, "-");
    os_in = standard ? stdin : fopen (name, "rb");
    if (!os_in) {
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        goto out;
    }
    uint8_t sum[128];
    ssize_t n = use.digest ? os_sum_input (use.digest, NULL, 0, sum) : ok_read_all (os_in, &data);
    if (n < 0) {
        fprintf (stderr, "Read error in %s\n", standard ? "stdin" : name);
        goto out;
    }
    if (use.digest)
        ok_put (&data, sum, n);
    if (s->work != OG_SIGN) {
        int good = ok_verify (&k, &use, data.p, data.n, sig.p, sig.n);
        status = good != 1;
        if (good < 0)
            fputs ("Error verifying data\n", stderr);
        else
            fputs (status ? "Verification failure\n" : "Verified OK\n", os_out);
        goto out;
    }
    if (ok_sign (&k, &use, data.p, data.n, &sig) < 0) {
        fputs ("Error signing data\n", stderr);
        goto out;
    }
    status = 0;
    if (!s->hex) {
        fwrite (sig.p, 1, sig.n, os_out);
        goto out;
    }
    if (!s->coreutils) {
        if (!standard)
            fprintf (os_out, "%s%s", ok_type_name (&k), use.digest ? "-" : "");
        fprintf (os_out, "%s(%s)= ", use.digest ? use.digest->shown : "", standard ? "stdin" : name);
    }
    for (size_t i = 0; i < sig.n; i++)
        fprintf (os_out, "%s%02x", i && s->colons && !s->coreutils ? ":" : "", sig.p[i]);
    fprintf (os_out, s->coreutils ? " *%s\n" : "\n", standard ? "stdin" : name);
out:
    ok_free (&data);
    ok_free (&sig);
    ok_key_free (&k);
    return status;
}

/* SHA2-512/256 was SHA512-256 once, and BLAKE2B-512 was BLAKE2b512. */
static void
os_older_name (const struct od_digest *d, char *to)
{
    const char *from = d->shown;
    int blake = d->kind == OD_BLAKE2B || d->kind == OD_BLAKE2S;
    if (!strncmp (from, "SHA2-", 5)) {
        to = stpcpy (to, "SHA");
        from += 5;
    }
    for (; *from; from++)
        if (*from == '/')
            *to++ = '-';
        else if (*from != '-' || d->kind == OD_SHA3 || d->kind == OD_MD5SHA1)
            *to++ = blake && from == d->shown + 6 ? tolower ((unsigned char) *from) : *from;
    *to = '\0';
}

static int
os_dgst (void)
{
    int colons = 0, coreutils = 0, binary = -1, option, own = strcmp (os_prog, "dgst") != 0;
    long length = 0;
    const char *out = NULL, *word = NULL;
    const struct od_digest *digest = own ? od_find (os_prog) : NULL;
    const char *shown = digest ? digest->shown : "SHA256";
    struct os_mac mac = { 0 };
    char *options[32], **sign_options = xmalloc (os_opt.argc * sizeof *sign_options);
    int n_options = 0, n_sign_options = 0, sign = 0, key_form = OF_ANY;
    const char *key_name = NULL, *signature = NULL, *passin = NULL;
    int signature_name = 0, simple = 0;     /* a name such as RSA-SHA256; -hmac */
    while ((option = os_next (os_dgst_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_dgst_options, "[file...]", "Show the digests of files. -NAME chooses the digest.");
        case OG_LIST: {
            const char *names[sizeof od_digests / sizeof *od_digests];
            int n = 0;
            for (const struct od_digest *d = od_digests; d->name; d++)
                if (d->kind != OD_NONE)
                    names[n++] = d->name;
            names[n] = NULL;
            puts ("Supported digests:");
            os_columns (stdout, names, "-", 3, 27);
            putchar ('\n');
            return 0;
        }
        case OG_C: colons = 1; break;
        case OG_R: coreutils = 1; break;
        case OG_HEX: binary = 0; break;
        case OG_BINARY: binary = 1; break;
        case OG_OUT: out = os_opt.arg; break;
        case OG_XOFLEN: length = os_opt.number; break;
        case OG_HMAC:
            simple = 1;
            mac.key = (uint8_t *) os_opt.arg;
            mac.n_key = strlen (os_opt.arg);
            break;
        case OG_MAC: mac.kind = os_opt.arg; break;
        case OG_MACOPT:
            if (n_options < 32)
                options[n_options++] = os_opt.arg;
            break;
        case OG_SIGN: case OG_VERIFY: case OG_PRVERIFY: sign = option; key_name = os_opt.arg; break;
        case OG_SIGNATURE: signature = os_opt.arg; break;
        case OG_SIGOPT: sign_options[n_sign_options++] = os_opt.arg; break;
        case OG_KEYFORM: key_form = os_opt.number; break;
        case OG_PASSIN: passin = os_opt.arg; break;
        case OG_NOTHING: break;
        default:
            if (word) {
                fprintf (stderr, "%s: Multiple digest or unknown options: -%s and -%s\n", os_prog, word, os_opt.other);
                return os_usage ();
            }
            word = os_opt.other;
        }
    int both = simple && mac.kind;
    if (simple && !both) {
        mac.kind = "HMAC";
        n_options = 0;                  /* they count for -mac only */
    } else if (!both)
        mac.key = NULL;
    if (word) {
        digest = od_find (word);
        if (!digest) {
            fprintf (stderr, "%s: Unknown option or message digest: %s\n", os_prog, word);
            return os_usage ();
        }
        shown = digest->shown;
        if (!strncasecmp (word, "RSA-", 4)) {   /* names of signatures show the older name */
            static char name[24];
            os_older_name (digest, name);
            shown = name;
            signature_name = 1;
        }
    }
    /* A dash alone before the files counts as an option without a name, and
       then the digest is shown under its older name. */
    char older[24];
    for (; os_opt.at < os_opt.argc && !strcmp (os_opt.argv[os_opt.at], "-"); os_opt.at++)
        if (!word && digest) {
            os_older_name (digest, older);
            shown = older;
            if (mac.kind) {
                fputs ("Error setting context\n", stderr);
                return 1;
            }
        }
    if (sign) {
        if (os_opt.argc - os_opt.at > 1) {
            fprintf (stderr, "%s: Can only sign or verify one file.\n", os_prog);
            return 1;
        }
        if (sign != OG_SIGN && !signature) {
            fputs ("No signature to verify: use the -signature option\n", stderr);
            return 1;
        }
        if (mac.kind) {
            fputs ("MAC and signing key cannot both be specified\n", stderr);
            return 1;
        }
        struct os_signing s = { .work = sign, .key = key_name, .form = key_form, .passin = passin, .signature = signature,
                                .options = sign_options, .n_options = n_sign_options, .digest = digest, .out = out,
                                .hex = !binary, .colons = colons, .coreutils = coreutils };
        return os_sign (&s);
    }
    free (sign_options);
    if (both) {
        fputs ("MAC and signing key cannot both be specified\n", stderr);
        return 1;
    }
    binary = binary == 1;
    if (!digest)
        digest = od_find ("sha256");
    if (os_open_out (out) < 0)
        return 1;
    if (mac.kind) {
        int hmac = !strcasecmp (mac.kind, "HMAC");
        if (!hmac && strcasecmp (mac.kind, "CMAC") && strcasecmp (mac.kind, "POLY1305")) {
            fprintf (stderr, "Error initializing %s context\n", mac.kind);
            return 1;
        }
        for (int i = 0; i < n_options; i++)
            if ((hmac && !strncmp (options[i], "digest:", 7)) || os_mac_option (&mac, options[i], 0) < 0) {
                fprintf (stderr, "MAC parameter error \"%s\"\n", options[i]);
                return 1;
            }
        if (!word && !own && n_options) {
            if (hmac) {
                fputs ("Error setting context\n", stderr);
                return 1;
            }
            shown = "";
        }
        mac.digest = digest;
        if (!mac.key) {
            fprintf (stderr, "%s: Error generating %s key\n", os_prog, mac.kind);
            return 1;
        }
        if (!os_mac_ready (&mac) || (hmac && signature_name)) {
            fputs ("Error setting context\n", stderr);
            return 1;
        }
        mac.kind = hmac ? "HMAC" : !strcasecmp (mac.kind, "CMAC") ? "CMAC" : "POLY1305";
    }
    int no_hmac = mac.kind && !digest->size && !strcasecmp (mac.kind, "HMAC");
    if (digest->kind == OD_NONE || no_hmac) {
        fputs (no_hmac ? "Error setting context\n" : "Error setting digest\n", stderr);
        return 1;
    }
    if (length && digest->size) {
        fputs ("Length can only be specified for XOF\n", stderr);
        return 1;
    }
    if (!length && !digest->size && !mac.kind) {     /* it has no length of its own */
        for (; os_opt.at < os_opt.argc; os_opt.at++) {
            FILE *f = fopen (os_opt.argv[os_opt.at], "rb");
            if (f)
                fclose (f);
            else
                fprintf (stderr, "%s: %s\n", os_opt.argv[os_opt.at], strerror (errno));
        }
        return 1;
    }

    int status = 0, files = os_opt.argc - os_opt.at;
    uint8_t *sum = xmalloc (length + 128);
    for (int i = 0; i < (files ? files : 1); i++) {
        const char *name = files ? os_opt.argv[os_opt.at + i] : "-";
        int standard = !files;
        os_in = standard ? stdin : fopen (name, "rb");
        if (!os_in) {
            fprintf (stderr, "%s: %s\n", name, strerror (errno));
            status = 1;
            continue;
        }
        ssize_t n = os_sum_input (digest, mac.kind ? &mac : NULL, length, sum);
        if (!standard)
            fclose (os_in);
        if (n < 0) {
            fprintf (stderr, "Read error in %s\n", standard ? "stdin" : name);
            status = 1;
            continue;
        }
        if (binary) {
            fwrite (sum, 1, n, os_out);
            continue;
        }
        if (!coreutils)
            fprintf (os_out, "%s%s%s(%s)= ", mac.kind && files ? mac.kind : "", mac.kind && files && *shown ? "-" : "",
                     shown, standard ? "stdin" : name);
        for (ssize_t k = 0; k < n; k++)
            fprintf (os_out, "%s%02x", k && colons && !coreutils ? ":" : "", sum[k]);
        if (coreutils)
            fprintf (os_out, " *%s", standard ? "stdin" : name);
        putc ('\n', os_out);
    }
    return status;
}

/* ---- mac and kdf ---- */

enum { OM_MACOPT = 10, OM_CIPHER, OM_DIGEST, OM_IN, OM_OUT, OM_BINARY, OM_KEYLEN, OM_KDFOPT, OM_MAC };

static const struct os_option os_mac_options[] = {
    { "macopt", OM_MACOPT, 's', "key:TEXT, hexkey:HEX, digest:NAME or cipher:NAME" },
    { "cipher", OM_CIPHER, 's', "The cipher of a CMAC" }, { "digest", OM_DIGEST, 's', "The digest of an HMAC" },
    { "in", OM_IN, 's', "Read this file" }, { "out", OM_OUT, 's', "Write this file" },
    { "binary", OM_BINARY, 0, "The bytes themselves" }, { NULL, 0, 0, NULL }
};

static int
os_mac (void)
{
    struct os_mac mac = { 0 };
    const char *in = NULL, *out = NULL;
    char *options[32];
    int n_options = 0, binary = 0, option;
    while ((option = os_next (os_mac_options, 0)) != OS_END) {
        const char *before = option == OM_CIPHER ? "cipher:" : option == OM_DIGEST ? "digest:" : "";
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_mac_options, "HMAC|CMAC", "Show the message authentication code of a file.");
        case OM_IN: in = os_opt.arg; break;
        case OM_OUT: out = os_opt.arg; break;
        case OM_BINARY: binary = 1; break;
        default: {
            size_t n = strlen (before) + strlen (os_opt.arg) + 1;
            if (n_options == 32)
                break;
            snprintf (options[n_options++] = xmalloc (n), n, "%s%s", before, os_opt.arg);
        }
        }
    }
    if (os_opt.at >= os_opt.argc) {
        fprintf (stderr, "%s: Missing argument: MAC name\n", os_prog);
        return os_usage ();
    }
    mac.kind = os_opt.argv[os_opt.at++];
    if (os_opt.at < os_opt.argc) {
        fprintf (stderr, "%s: Extra argument after MAC name: \"%s\"\n", os_prog, os_opt.argv[os_opt.at]);
        return os_usage ();
    }
    int poly = !strcasecmp (mac.kind, "POLY1305");
    if (strcasecmp (mac.kind, "HMAC") && strcasecmp (mac.kind, "CMAC") && !poly) {
        fprintf (stderr, "Invalid MAC name %s\n", mac.kind);
        return os_usage ();
    }
    for (int i = 0; i < n_options; i++) {
        int bad = os_mac_option (&mac, options[i], 1);
        if (bad == -1)
            fputs ("MAC parameter error\n", stderr);
        if (bad)
            return 1;
    }
    if (poly && mac.key && mac.n_key != 32) {
        fputs ("MAC parameter error\n", stderr);
        return 1;
    }
    if (!strcasecmp (mac.kind, "CMAC") && mac.key && mac.n_key != (size_t) mac.cipher.key) {
        fputs ("MAC parameter error\n", stderr);
        return 1;
    }
    if (n_options && !strcasecmp (mac.kind, "HMAC") && !mac.digest) {
        fputs ("MAC parameter error\n", stderr);
        return 1;
    }
    if (os_open_in (in) < 0 || os_open_out (out) < 0)
        return 1;
    if (!os_mac_ready (&mac)) {
        fputs (poly ? "EVP_MAC_update failed\n" : "EVP_MAC_Init failed\n", stderr);
        return 1;
    }
    uint8_t sum[64];
    ssize_t n = os_sum_input (mac.digest, &mac, 0, sum);
    if (n < 0) {
        fprintf (stderr, "Read error in %s\n", in ? in : "stdin");
        return 1;
    }
    if (binary) {
        fwrite (sum, 1, n, os_out);
        return 0;
    }
    for (ssize_t i = 0; i < n; i++)
        fprintf (os_out, "%02X", sum[i]);
    if (!out)
        putc ('\n', os_out);
    return 0;
}

static const struct os_option os_kdf_options[] = {
    { "kdfopt", OM_KDFOPT, 's', "digest:, pass:, key:, salt:, info: or iter:, with hex before the names of bytes" },
    { "cipher", OM_CIPHER, 's', NULL }, { "digest", OM_DIGEST, 's', "The digest" }, { "mac", OM_MAC, 's', NULL },
    { "keylen", OM_KEYLEN, 'p', "How many bytes to make" }, { "out", OM_OUT, 's', "Write this file" },
    { "binary", OM_BINARY, 0, "The bytes themselves" }, { NULL, 0, 0, NULL }
};

static int
os_kdf (void)
{
    long length = 0, rounds = 2048;
    const char *out = NULL;
    const struct od_digest *digest = NULL;
    /* In the order pass, key, salt, info. */
    struct { const char *name; uint8_t *data; size_t n; } part[4] = {
        { "pass", NULL, 0 }, { "key", NULL, 0 }, { "salt", NULL, 0 }, { "info", NULL, 0 } };
    char *options[32];
    int n_options = 0, binary = 0, option;
    while ((option = os_next (os_kdf_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_kdf_options, "PBKDF2|HKDF|SCRYPT", "Make a key from a password or another key.");
        case OM_KEYLEN: length = os_opt.number; break;
        case OM_OUT: out = os_opt.arg; break;
        case OM_BINARY: binary = 1; break;
        case OM_DIGEST:
        case OM_KDFOPT: {
            size_t n = strlen (os_opt.arg) + 8;
            if (n_options < 32)
                snprintf (options[n_options++] = xmalloc (n), n, "%s%s", option == OM_DIGEST ? "digest:" : "", os_opt.arg);
            break;
        }
        default: break;
        }
    if (os_opt.at + 1 != os_opt.argc)
        return os_usage ();
    const char *kind = os_opt.argv[os_opt.at];
    int hkdf = !strcasecmp (kind, "HKDF"), scrypt = !strcasecmp (kind, "SCRYPT") || !strcasecmp (kind, "id-scrypt");
    struct oh_cost cost = { 1048576, 8, 1 };
    uint64_t most = 1025ULL * 1024 * 1024;
    if (!hkdf && !scrypt && strcasecmp (kind, "PBKDF2")) {
        fprintf (stderr, "Invalid KDF name %s\n", kind);
        return os_usage ();
    }
    for (int i = 0; i < n_options; i++) {
        char *value = strchr (options[i], ':');
        int good = 0, known = 0;
        if (value) {
            static const char *const numbers[] = { "n", "r", "p", "maxmem_bytes", "iter" };
            uint64_t *const to[] = { &cost.n, &cost.r, &cost.p, &most, NULL };
            *value++ = '\0';
            for (int j = 0; j < 5; j++) {
                char *end;
                if (strcmp (options[i], numbers[j]) || (j < 4 ? !scrypt : scrypt || hkdf))
                    continue;
                uint64_t x = strtoull (value, &end, 0);
                if (!*value || *end || *value == '-') {
                    fprintf (stderr, "Parameter error '%s:%s'\n", options[i], value);
                    return 1;
                }
                if (to[j])
                    *to[j] = x;
                known = 1;
                good = j == 0 ? x > 1 && !(x & (x - 1)) : x > 0;
            }
            if (scrypt)
                ;
            else if (!strcmp (options[i], "digest"))
                good = (known = 1, digest = od_find (value)) && digest->size;
            else if (!hkdf && !strcmp (options[i], "iter"))
                good = (known = 1, rounds = strtol (value, NULL, 0)) > 0;
            else if (hkdf && !strcmp (options[i], "mode"))
                known = 1, good = !strcasecmp (value, "EXTRACT_AND_EXPAND");
            for (int k = 0; k < 4; k++) {
                int hex = !strncmp (options[i], "hex", 3);
                if (strcmp (options[i] + 3 * hex, part[k].name) || (k == 0 ? hkdf : k != 2 && !hkdf))
                    continue;
                known = 1;
                part[k].data = hex ? os_hex (value, &part[k].n) : (uint8_t *) value;
                if (!hex)
                    part[k].n = strlen (value);
                good = part[k].data != NULL;
                if (!good)
                    fprintf (stderr, "Parameter error '%s:%s'\n", options[i], value);
                if (!good)
                    return 1;
            }
        }
        if (!known) {
            fprintf (stderr, value ? "Parameter unknown '%s:%s'\n" : "Parameter error '%s'\n", options[i], value);
            return 1;
        }
        if (!good) {
            fputs ("KDF parameter error\n", stderr);
            return 1;
        }
    }
    if (!length) {
        fputs ("Invalid derived key length.\n", stderr);
        return 1;
    }
    if (os_open_out (out) < 0)
        return 1;
    if (scrypt ? !part[0].data || !part[2].data || !oh_good_cost (&cost, most) : !digest || (hkdf ? !part[1].data || length > 255L * digest->size : !part[0].data || !part[2].data)) {
        fputs ("EVP_KDF_derive failed\n", stderr);
        return 1;
    }
    uint8_t *key = xmalloc (length);
    if (scrypt) {
        if (oh_scrypt ((char *) part[0].data, part[0].n, part[2].data, part[2].n, &cost, key, length) < 0) {
            fputs ("EVP_KDF_derive failed\n", stderr);
            return 1;
        }
    } else if (hkdf)
        od_hkdf (digest, part[1].data, part[1].n, part[2].data, part[2].n, part[3].data, part[3].n, key, length);
    else
        od_pbkdf2 (digest, part[0].data, part[0].n, part[2].data, part[2].n, rounds, key, length);
    if (binary) {
        fwrite (key, 1, length, os_out);
        return 0;
    }
    for (long i = 0; i < length; i++)
        fprintf (os_out, "%s%02X", i ? ":" : "", key[i]);
    fputs ("\n\n", os_out);
    return 0;
}

/* ---- rand ---- */

enum { OR_OUT = 60, OR_BASE64, OR_HEX };

static const struct os_option os_rand_options[] = {
    { "out", OR_OUT, 's', "Write this file" }, { "base64", OR_BASE64, 0, "As base64" },
    { "hex", OR_HEX, 0, "In hexadecimal" }, { NULL, 0, 0, NULL }
};

static int
os_rand (void)
{
    const char *out = NULL;
    int form = 0, option;
    while ((option = os_next (os_rand_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_rand_options, "num[K|M|G|T]", "Write random bytes.");
        case OR_OUT: out = os_opt.arg; break;
        default: form = option;
        }
    unsigned long long left = 0;
    if (os_opt.at + 1 == os_opt.argc) {
        char *text = savestring (os_opt.argv[os_opt.at]), *end = text + strspn (text, "0123456789");
        if (*end && end != text) {
            static const char sizes[] = "KMGT";
            const char *size = strchr (sizes, *end);
            if (!size || end[1]) {
                fprintf (stderr, "Invalid size suffix %s\n", end);
                return os_usage ();
            }
            left = 1024ULL << (10 * (size - sizes));
            *end = '\0';
        } else if (*end) {
            fprintf (stderr, "Invalid size suffix %s\n", text);
            return os_usage ();
        } else
            left = 1;
        long n;
        if (os_number (text, &n) < 0 || n <= 0 || n > (long) (LONG_MAX / left))
            return os_usage ();
        left *= n;
    } else if (os_opt.at < os_opt.argc)
        return os_no_extra ();
    if (os_open_out (out) < 0)
        return 1;
    struct os_encoder encoder = { 0 };
    static uint8_t data[16384];
    while (left) {
        size_t n = left < sizeof data ? left : sizeof data;
        os_random (NULL, data, n);
        if (form == OR_BASE64)
            os_encode (&encoder, data, n);
        else if (form == OR_HEX)
            for (size_t i = 0; i < n; i++) {
                putc ("0123456789abcdef"[data[i] >> 4], os_out);
                putc ("0123456789abcdef"[data[i] & 15], os_out);
            }
        else
            fwrite (data, 1, n, os_out);
        if (ferror (os_out))
            return 1;
        left -= n;
    }
    if (form == OR_BASE64)
        os_encode_end (&encoder);
    else if (form == OR_HEX)
        putc ('\n', os_out);
    return 0;
}

/* ---- passwd ---- */

enum { OP_IN = 10, OP_NOVERIFY, OP_STDIN, OP_QUIET, OP_TABLE, OP_REVERSE, OP_SALT, OP_1, OP_5, OP_6, OP_APR1, OP_AIX };

static const struct os_option os_passwd_options[] = {
    { "6", OP_6, 0, "SHA-512" }, { "5", OP_5, 0, "SHA-256" }, { "1", OP_1, 0, "MD5; the default" },
    { "apr1", OP_APR1, 0, "MD5 as in the files of Apache" }, { "aixmd5", OP_AIX, 0, "MD5 as on AIX" },
    { "salt", OP_SALT, 's', "Use this salt" }, { "in", OP_IN, 's', "Read the passwords from this file" },
    { "stdin", OP_STDIN, 0, "Read the passwords from standard input" },
    { "noverify", OP_NOVERIFY, 0, "Ask for the password only once" },
    { "quiet", OP_QUIET, 0, "No warnings" }, { "table", OP_TABLE, 0, "Show the password before the hash" },
    { "reverse", OP_REVERSE, 0, "With -table: the hash first" }, { NULL, 0, 0, NULL }
};

static const char os_crypt_letters[] = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

static char *
os_crypt_put (char *out, uint32_t x, int n)
{
    for (; n--; x >>= 6)
        *out++ = os_crypt_letters[x & 63];
    return out;
}

/* The MD5 hash of passwords; MAGIC is 1, apr1 or nothing for AIX. */
static void
os_md5_crypt (const char *pass, const char *magic, const char *salt, char *out)
{
    const struct od_digest *md5 = od_find ("md5");
    size_t n = strlen (pass), n_salt = strlen (salt);
    uint8_t sum[16];
    struct od_ctx c, other;
    od_init (&other, md5);
    od_update (&other, pass, n);
    od_update (&other, salt, n_salt);
    od_update (&other, pass, n);
    od_final (&other, sum, 0);
    od_init (&c, md5);
    od_update (&c, pass, n);
    if (*magic) {
        od_update (&c, "$", 1);
        od_update (&c, magic, strlen (magic));
        od_update (&c, "$", 1);
    }
    od_update (&c, salt, n_salt);
    for (size_t left = n; left; left -= left > 16 ? 16 : left)
        od_update (&c, sum, left > 16 ? 16 : left);
    for (size_t left = n; left; left >>= 1)
        od_update (&c, left & 1 ? "" : pass, 1);
    od_final (&c, sum, 0);
    for (int i = 0; i < 1000; i++) {
        od_init (&c, md5);
        od_update (&c, i & 1 ? (const void *) pass : sum, i & 1 ? n : 16);
        if (i % 3)
            od_update (&c, salt, n_salt);
        if (i % 7)
            od_update (&c, pass, n);
        od_update (&c, i & 1 ? (const void *) sum : pass, i & 1 ? 16 : n);
        od_final (&c, sum, 0);
    }
    out += *magic ? sprintf (out, "$%s$%s$", magic, salt) : sprintf (out, "%s$", salt);
    for (int i = 0; i < 5; i++)
        out = os_crypt_put (out, sum[i] << 16 | sum[i + 6] << 8 | sum[i == 4 ? 5 : i + 12], 4);
    *os_crypt_put (out, sum[11], 2) = '\0';
}

/* The SHA-2 hash of passwords, by its published description. */
static int
os_sha_crypt (const char *pass, int big, const char *salt, char *out)
{
    const struct od_digest *d = od_find (big ? "sha512" : "sha256");
    int size = d->size;
    long rounds = 5000;
    int given = 0;
    size_t n = strlen (pass);
    if (!strncmp (salt, "rounds=", 7)) {
        char *end;
        rounds = strtoul (salt + 7, &end, 10);
        if (*end != '$')
            return -1;
        salt = end + 1;
        given = 1;
        rounds = rounds > 999999999 ? 999999999 : rounds < 1000 ? 1000 : rounds;
    }
    size_t n_salt = strnlen (salt, 16);
    uint8_t a[64], b[64], p[64], s[64];
    struct od_ctx c;
    od_init (&c, d);
    od_update (&c, pass, n);
    od_update (&c, salt, n_salt);
    od_update (&c, pass, n);
    od_final (&c, b, 0);
    od_init (&c, d);
    od_update (&c, pass, n);
    od_update (&c, salt, n_salt);
    for (size_t left = n; left; left -= left > (size_t) size ? (size_t) size : left)
        od_update (&c, b, left > (size_t) size ? (size_t) size : left);
    for (size_t left = n; left; left >>= 1)
        od_update (&c, left & 1 ? (const void *) b : pass, left & 1 ? (size_t) size : n);
    od_final (&c, a, 0);
    od_init (&c, d);
    for (size_t i = 0; i < n; i++)
        od_update (&c, pass, n);
    od_final (&c, p, 0);
    od_init (&c, d);
    for (int i = 0; i < 16 + a[0]; i++)
        od_update (&c, salt, n_salt);
    od_final (&c, s, 0);
    for (long i = 0; i < rounds; i++) {
        od_init (&c, d);
        for (int part = 0; part < 4; part++) {
            if (part == 1 ? i % 3 == 0 : part == 2 ? i % 7 == 0 : 0)
                continue;
            if (part == 1)
                od_update (&c, s, n_salt);
            else if (part == 2 || (part == 0) == (i & 1))
                for (size_t left = n; left; left -= left > (size_t) size ? (size_t) size : left)
                    od_update (&c, p, left > (size_t) size ? (size_t) size : left);
            else
                od_update (&c, a, size);
        }
        od_final (&c, a, 0);
    }
    out += sprintf (out, "$%d$", big ? 6 : 5);
    if (given)
        out += sprintf (out, "rounds=%ld$", rounds);
    out += sprintf (out, "%.*s$", (int) n_salt, salt);
    /* Three bytes at a time, a third of the digest apart, in turning order. */
    int third = big ? 21 : 10;
    for (int i = 0; i < third; i++) {
        int x = i, y = i + third, z = i + 2 * third, turn = big ? i % 3 : (3 - i % 3) % 3;
        int order[3] = { x, y, z };
        out = os_crypt_put (out, (uint32_t) a[order[turn]] << 16 | a[order[(turn + 1) % 3]] << 8 |
                            a[order[(turn + 2) % 3]], 4);
    }
    out = big ? os_crypt_put (out, a[63], 2) : os_crypt_put (out, a[31] << 8 | a[30], 3);
    *out = '\0';
    return 0;
}

static int
os_hash_one (const char *pass, int kind, const char *salt, int table, int reverse, int quiet)
{
    char made[320], own[17];
    size_t most = kind == OP_5 || kind == OP_6 ? 16 : 8;
    if (!salt) {
        os_random (NULL, (uint8_t *) own, most);
        for (size_t i = 0; i < most; i++)
            own[i] = os_crypt_letters[own[i] & 63];
        own[most] = '\0';
        salt = own;
    }
    char *use = savestring (salt), *shown = savestring (pass);
    if (most == 8)
        use[strnlen (use, 8)] = '\0';
    if (strlen (shown) > 256) {
        if (!quiet)
            fprintf (stderr, "Warning: truncating password to %u characters\n", 256u);
        shown[256] = '\0';
    }
    if (kind == OP_5 || kind == OP_6) {
        if (strlen (use) > 64)
            use[64] = '\0';
        /* OpenSSL makes no SHA-2 hash of the empty password. */
        if (!*shown || os_sha_crypt (shown, kind == OP_6, use, made) < 0) {
            fputs ("Error computing password hash\n", stderr);
            return 1;
        }
    } else
        os_md5_crypt (shown, kind == OP_AIX ? "" : kind == OP_APR1 ? "apr1" : "1", use, made);
    if (table && reverse)
        printf ("%s\t%s\n", made, shown);
    else if (table)
        printf ("%s\t%s\n", shown, made);
    else
        puts (made);
    return 0;
}

static int
os_passwd (void)
{
    int kind = 0, table = 0, reverse = 0, quiet = 0, from_input = 0, verify = 1, option;
    const char *salt = NULL, *in = NULL;
    while ((option = os_next (os_passwd_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_passwd_options, "[password]", "Show the hash of passwords as in /etc/shadow.");
        case OP_IN: in = os_opt.arg; from_input = 1; break;
        case OP_STDIN: from_input = 1; break;
        case OP_NOVERIFY: verify = 0; break;
        case OP_QUIET: quiet = 1; break;
        case OP_TABLE: table = 1; break;
        case OP_REVERSE: reverse = 1; break;
        case OP_SALT: salt = os_opt.arg; break;
        default:
            if (kind)
                return os_usage ();
            kind = option;
        }
    if (from_input && os_opt.at < os_opt.argc)
        return os_usage ();
    if (!kind)
        kind = OP_1;
    if (from_input) {
        if (os_open_in (in) < 0)
            return 1;
        char *line = NULL;
        size_t room = 0;
        ssize_t n;
        while ((n = getline (&line, &room, os_in)) >= 0) {
            if (n && line[n - 1] == '\n')
                line[n - 1] = '\0';
            if (os_hash_one (line, kind, salt, table, reverse, quiet))
                return 1;
        }
        return 0;
    }
    if (os_opt.at >= os_opt.argc) {
        /* A salt that is given means that the hash is to be compared. */
        char *pass = os_ask_once ("Password: ");
        if (!pass)
            return 1;
        if (verify && !salt) {
            char *again = os_ask_once ("Verifying - Password: ");
            if (!again || strcmp (again, pass)) {
                fputs ("Verify failure\n", stderr);
                return 1;
            }
        }
        return os_hash_one (pass, kind, salt, table, reverse, quiet);
    }
    for (int i = os_opt.at; i < os_opt.argc; i++)
        if (os_hash_one (os_opt.argv[i], kind, salt, table, reverse, quiet))
            return 1;
    return 0;
}

/* ---- prime ---- */

enum { OQ_HEX = 40, OQ_GENERATE, OQ_BITS, OQ_SAFE, OQ_CHECKS };

static const struct os_option os_prime_options[] = {
    { "hex", OQ_HEX, 0, "Numbers are hexadecimal" }, { "generate", OQ_GENERATE, 0, "Make a prime" },
    { "bits", OQ_BITS, 'p', "The size of the prime in bits" },
    { "safe", OQ_SAFE, 0, "Half of it, less one, is to be prime too" }, { "checks", OQ_CHECKS, 'p', NULL },
    { "in", OP_IN, 's', "Read the numbers from this file" }, { NULL, 0, 0, NULL }
};

static int
os_prime_make (long bits, int safe, int hex)
{
    size_t n = (bits + 7) / 8;
    uint8_t *data = xmalloc (n);
    mbedtls_mpi x, half;
    mbedtls_mpi_init (&x);
    mbedtls_mpi_init (&half);
    if (bits < 2 || bits > MBEDTLS_MPI_MAX_BITS || (safe && bits < 6 && bits != 3)) {
        fputs ("Failed to generate prime.\n", stderr);
        return 1;
    }
    for (;;) {
        os_random (NULL, data, n);
        data[0] &= 0xff >> (n * 8 - bits);
        if (mbedtls_mpi_read_binary (&x, data, n) || mbedtls_mpi_set_bit (&x, bits - 1, 1) ||
            (bits > 1 && mbedtls_mpi_set_bit (&x, bits - 2, 1)) || (bits > 2 && mbedtls_mpi_set_bit (&x, 0, 1)) ||
            (safe && bits > 3 && mbedtls_mpi_set_bit (&x, 1, 1)))
            return 1;
        if (mbedtls_mpi_is_prime_ext (&x, 30, os_random, NULL))
            continue;
        if (!safe)
            break;
        if (mbedtls_mpi_copy (&half, &x) || mbedtls_mpi_shift_r (&half, 1))
            return 1;
        if (!mbedtls_mpi_is_prime_ext (&half, 30, os_random, NULL))
            break;
    }
    os_number_print (&x, hex ? 16 : 10, stdout);
    putchar ('\n');
    return 0;
}

static int
os_prime_check (const char *text, int hex)
{
    mbedtls_mpi x;
    mbedtls_mpi_init (&x);
    if (!*text || strspn (text, hex ? "0123456789abcdefABCDEF" : "0123456789") != strlen (text) ||
        mbedtls_mpi_read_string (&x, hex ? 16 : 10, text)) {
        fprintf (stderr, "Failed to process value (%s)\n", text);
        return 1;
    }
    int prime = mbedtls_mpi_cmp_int (&x, 1) > 0 &&
                (!mbedtls_mpi_cmp_int (&x, 2) || !mbedtls_mpi_is_prime_ext (&x, 40, os_random, NULL));
    os_number_print (&x, 16, stdout);
    printf (" (%s) %s prime\n", text, prime ? "is" : "is not");
    mbedtls_mpi_free (&x);
    return 0;
}

static int
os_prime (void)
{
    int hex = 0, make = 0, safe = 0, option;
    long bits = 0;
    const char *in = NULL;
    while ((option = os_next (os_prime_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (os_prime_options, "[number...]", "Say whether numbers are prime, or make one.");
        case OQ_HEX: hex = 1; break;
        case OQ_GENERATE: make = 1; break;
        case OQ_SAFE: safe = 1; break;
        case OQ_BITS: bits = os_opt.number; break;
        case OP_IN: in = os_opt.arg; break;
        default: break;
        }
    if (make) {
        if (os_opt.at < os_opt.argc)
            return os_no_extra ();
        if (!bits) {
            fputs ("Specify the number of bits.\n", stderr);
            return 1;
        }
        return os_prime_make (bits, safe, hex);
    }
    if (in) {
        char *line = NULL;
        size_t room = 0;
        int status = 0;
        if (os_open_in (in) < 0)
            return 1;
        while (!status && getline (&line, &room, os_in) > 0) {
            line[strcspn (line, "\r\n")] = '\0';
            status = os_prime_check (line, hex);
        }
        return status;
    }
    if (os_opt.at >= os_opt.argc) {
        fputs ("Missing number (s) to check\n", stderr);
        return os_usage ();
    }
    for (; os_opt.at < os_opt.argc; os_opt.at++)
        if (os_prime_check (os_opt.argv[os_opt.at], hex))
            return 1;
    return 0;
}

/* ---- version, list and the front ---- */

enum { OV_A = 10, OV_B, OV_D, OV_E, OV_M, OV_F, OV_O, OV_P, OV_R, OV_V, OV_C };

static const struct os_option os_version_options[] = {
    { "a", OV_A, 0, "All of it" }, { "b", OV_B, 0, "When it was built" }, { "d", OV_D, 0, "The directory of settings" },
    { "e", OV_E, 0, "The directory of engines" }, { "m", OV_M, 0, "The directory of modules" },
    { "f", OV_F, 0, "The compiler" }, { "o", OV_O, 0, "Sizes of the internal types" },
    { "p", OV_P, 0, "The platform" }, { "r", OV_R, 0, "Where random data comes from" },
    { "v", OV_V, 0, "The version; the default" }, { "c", OV_C, 0, "The processor" }, { NULL, 0, 0, NULL }
};

static int
os_version (void)
{
    unsigned show = 0;
    int option;
    while ((option = os_next (os_version_options, 0)) != OS_END)
        if (option == OS_WRONG)
            return 1;
        else if (option == OS_HELP)
            return os_help (os_version_options, "", "Show the version whose command line this follows.");
        else
            show |= option == OV_A ? ~0u : 1u << option;
    if (os_opt.at < os_opt.argc)
        return os_no_extra ();
    if (!show || show & 1u << OV_V)
        puts (OS_VERSION " (Library: " OS_VERSION ")");
    if (show & 1u << OV_B)
        puts ("built on: not recorded; this is the bash-os built-in openssl");
    if (show & 1u << OV_P)
        puts ("platform: " OS_PLATFORM);
    if (show & 1u << OV_O)
        puts ("options:  bn(64,64)");
    if (show & 1u << OV_F)
        puts ("compiler: gcc");
    if (show & 1u << OV_D)
        puts ("OPENSSLDIR: \"/usr/lib/ssl\"");
    if (show & 1u << OV_E)
        puts ("ENGINESDIR: \"" OS_LIBRARIES "/engines-3\"");
    if (show & 1u << OV_M)
        puts ("MODULESDIR: \"" OS_LIBRARIES "/ossl-modules\"");
    if (show & 1u << OV_R)
        puts ("Seeding source: os-specific");
    if (show & 1u << OV_C)
        puts ("CPUINFO: N/A");
    return 0;
}

static int os_list (void);

static const struct { const char *name; int (*run) (void); } os_commands[] = {
    { "asn1parse", os_asn1parse }, { "ca", os_ca }, { "crl", os_crl },
    { "dgst", os_dgst }, { "ec", os_ec }, { "ecparam", os_ecparam }, { "enc", os_enc },
    { "genpkey", os_genpkey }, { "genrsa", os_genrsa }, { "help", NULL }, { "kdf", os_kdf }, { "list", os_list }, { "mac", os_mac },
    { "passwd", os_passwd }, { "ciphers", os_ciphers }, { "info", os_info }, { "rehash", os_rehash }, { "rsautl", os_rsautl }, { "crl2pkcs7", os_crl2pkcs7 }, { "storeutl", os_storeutl }, { "pkcs12", os_pkcs12 }, { "pkcs7", os_pkcs7 }, { "pkcs8", os_pkcs8 }, { "pkey", os_pkey }, { "pkeyutl", os_pkeyutl },
    { "prime", os_prime }, { "rand", os_rand },
    { "req", os_req }, { "rsa", os_rsa }, { "s_client", os_s_client }, { "verify", os_verify }, { "version", os_version }, { "x509", os_x509 }, { NULL, NULL }
};

/* Commands of OpenSSL that are not here. */
static const char *const os_missing[] = {
    "cmp", "cms", "dhparam", "dsa", "dsaparam",
    "engine", "errstr", "fipsinstall", "gendsa", "nseq", "ocsp",
    "pkeyparam", "s_server", "s_time", "sess_id",
    "skeyutl", "smime", "speed", "spkac", "srp", "ts", NULL
};

static const char *const os_digest_commands[] = {
    "blake2b512", "blake2s256", "md5", "rmd160", "sha1", "sha224", "sha256", "sha3-224", "sha3-256", "sha3-384",
    "sha3-512", "sha384", "sha512", "sha512-224", "sha512-256", "shake128", "shake256", "sm3", NULL
};

static const char *const os_cipher_commands[] = {
    "aes-128-cbc", "aes-128-ecb", "aes-192-cbc", "aes-192-ecb", "aes-256-cbc", "aes-256-ecb", "base64", "des-ede",
    "des-ede-cbc", "des-ede-cfb", "des-ede-ofb", "des-ede3", "des-ede3-cbc", "des-ede3-cfb", "des-ede3-ofb", "des3", NULL
};

enum { OL_ONE = 10, OL_COMMANDS, OL_DIGESTS, OL_CIPHERS, OL_NOTHING };

static const struct os_option os_list_options[] = {
    { "1", OL_ONE, 0, "One name on each line" }, { "commands", OL_COMMANDS, 0, "The commands" },
    { "standard-commands", OL_COMMANDS, 0, "The commands" }, { "digest-commands", OL_DIGESTS, 0, "The digests" },
    { "cipher-commands", OL_CIPHERS, 0, "The ciphers" }, { "verbose", OL_NOTHING, 0, NULL }, { NULL, 0, 0, NULL }
};

static void
os_command_names (const char **names)
{
    int n = 0;
    for (; os_commands[n].name; n++)
        names[n] = os_commands[n].name;
    names[n] = NULL;
}

static int
os_list (void)
{
    int option, per_line = 4, any = 0;
    while ((option = os_next (os_list_options, 0)) != OS_END) {
        const char *own[sizeof os_commands / sizeof *os_commands];
        os_command_names (own);
        const char *const *names = option == OL_COMMANDS ? own : option == OL_DIGESTS ? os_digest_commands
            : os_cipher_commands;
        if (option == OS_WRONG)
            return 1;
        if (option == OS_HELP)
            return os_help (os_list_options, "", "List what there is.");
        if (option == OL_NOTHING)
            continue;
        if (option == OL_ONE) {
            any = per_line = 1;
            continue;
        }
        any = 1;
        if (per_line == 1)
            for (; *names; names++)
                puts (*names);
        else {
            os_columns (stdout, names, "", per_line, 18);
            putchar ('\n');
        }
    }
    if (os_opt.at < os_opt.argc)
        return os_no_extra ();
    return any ? 0 : os_usage ();
}

static int
os_front_help (void)
{
    const char *names[sizeof os_commands / sizeof *os_commands];
    os_command_names (names);
    fputs ("help:\n\nStandard commands\n", stderr);
    os_columns (stderr, names, "", 4, 18);
    fputs ("\nMessage Digest commands (see the `dgst' command for more details)\n", stderr);
    os_columns (stderr, os_digest_commands, "", 4, 18);
    fputs ("\nCipher commands (see the `enc' command for more details)\n", stderr);
    os_columns (stderr, os_cipher_commands, "", 4, 18);
    putc ('\n', stderr);
    return 0;
}

static int (*os_find_command (const char *name)) (void)
{
    static const char *const same[] = { "ripemd", "ripemd160", "md4", "aes128", "aes192", "aes256", "des", "des-cbc",
                                        "des-ecb", "bf", "bf-cbc", "rc4", "rc2", "cast", "seed", NULL };
    struct oc_cipher cipher;
    for (int i = 0; os_commands[i].name; i++)
        if (!strcmp (os_commands[i].name, name))
            return os_commands[i].run ? os_commands[i].run : os_front_help;
    if (!strcmp (name, "base64"))
        return os_enc;
    if (od_find (name))
        return os_dgst;
    if (oc_find (name, &cipher))
        return os_enc;
    for (int i = 0; same[i]; i++)
        if (!strcasecmp (same[i], name))
            return i < 3 ? os_dgst : os_enc;
    return NULL;
}

static int
os_run (int argc, char **argv)
{
    if (!argc)
        return os_front_help ();
    char *name = argv[0];
    if (name[0] == '-' && name[1]) {
        char *plain = name + 1 + (name[1] == '-');
        if (!strcmp (plain, "help") || !strcmp (plain, "h")) {
            if (bos_gnu_help ("openssl"))
                return 0;
            return os_front_help ();
        }
        if (!strcmp (plain, "version") || !strcmp (plain, "v"))
            name = argv[0] = "version";
    }
    int (*run) (void) = os_find_command (name);
    if (run == os_front_help && argc > 1) {
        /* `help NAME' is `NAME -help'. */
        static char *again[] = { NULL, "-help" };
        again[0] = argv[1];
        if (strcmp (argv[1], "help"))
            return os_run (2, again);
    }
    if (!run && !strncmp (name, "no-", 3)) {
        int there = os_find_command (name + 3) != NULL;
        puts (there ? name + 3 : name);
        return there;
    }
    if (!run) {
        for (int i = 0; os_missing[i]; i++)
            if (!strcmp (os_missing[i], name)) {
                fprintf (stderr, "%s: this command of OpenSSL is not built into bash-os\n", name);
                return 1;
            }
        size_t n = strlen (name);
        if (op_other_cipher (name) && !strstr (name, "wrap") && !strstr (name, "siv")) {
            os_prog = name;
            fprintf (stderr, n > 4 && !strcmp (name + n - 4, "-xts") ? "%s XTS ciphers not supported\n" : "%s: AEAD ciphers not supported\n", name);
            return os_usage ();
        }
        fprintf (stderr, "Invalid command '%s'; type \"help\" for a list.\n", name);
        return 1;
    }
    snprintf (os_command, sizeof os_command, "%s", name);
    os_prog = os_command;
    os_opt.argv = argv;
    os_opt.argc = argc;
    os_opt.at = 1;
    os_opt.first = os_opt.wrong = NULL;
    oc_legacy = os_named_provider = 0;
    os_random_file = NULL;
    int status = run ();
    if (os_random_file) {
        uint8_t bytes[1024];
        FILE *f = os_random (NULL, bytes, sizeof bytes) ? NULL : fopen (os_random_file, "wb");
        if (!f || fwrite (bytes, 1, sizeof bytes, f) != sizeof bytes) {
            fputs ("Cannot write random bytes:\n", stderr);
            status = 1;
        }
        if (f)
            fclose (f);
    }
    return status;
}

/* HUP and TERM can be sent to the shell alone. Let the child end its
   question and restore echo before the shell acts on either signal. Do
   not reap it here: until the final wait its PID still belongs to it. */
static void
os_wait_for_cleanup (pid_t pid, const sigset_t *mask)
{
    sigset_t set;
    sigemptyset (&set);
    sigaddset (&set, SIGCHLD);
    const int ends[] = { SIGHUP, SIGTERM };
    for (int i = 0; i < 2; i++) {
        struct sigaction old;
        int sig = ends[i];
        if (!sigismember (mask, sig) && !sigaction (sig, NULL, &old) && old.sa_handler != SIG_IGN)
            sigaddset (&set, sig);
    }
    int chld = 0;
    for (;;) {
        siginfo_t info = {0};
        if (waitid (P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (info.si_pid)
            break;
        int sig = sigwaitinfo (&set, NULL);
        if (sig == SIGCHLD)
            chld = 1;
        else if (sig == SIGHUP || sig == SIGTERM) {
            kill (pid, sig);
            /* Leave it pending for the shell. A second signal of the
               same kind must not be mistaken for another request. */
            sigdelset (&set, sig);
            raise (sig);
        } else if (sig < 0 && errno != EINTR)
            break;
    }
    /* A background job may have ended too. The guard keeps SIGCHLD
       blocked until the shell's handler is back in place. */
    if (chld)
        raise (SIGCHLD);
}

int
openssl_builtin (WORD_LIST *list)
{
    int argc = 0;
    for (WORD_LIST *l = list; l; l = l->next)
        argc++;
    fflush (stdout);
    fflush (stderr);
    bos_child_wait guard;
    if (bos_child_wait_begin (&guard) < 0) {
        builtin_error ("cannot guard SIGCHLD: %s", strerror (errno));
        return EXECUTION_FAILURE;
    }
    /* The child may already be asking a question before fork returns
       in the parent. Defer these signals until its wait is ready. */
    sigset_t block, mask;
    sigemptyset (&block);
    sigaddset (&block, SIGINT);
    sigaddset (&block, SIGQUIT);
    sigaddset (&block, SIGHUP);
    sigaddset (&block, SIGTERM);
    if (sigprocmask (SIG_BLOCK, &block, &mask) < 0) {
        builtin_error ("cannot defer terminal signals: %s", strerror (errno));
        bos_child_wait_end (&guard);
        return EXECUTION_FAILURE;
    }
    pid_t pid = fork ();
    if (pid == 0) {
        bos_prepare_child ();
        bos_child_wait_child (&guard);
        char **argv = xmalloc ((argc + 1) * sizeof *argv);
        argc = 0;
        for (WORD_LIST *l = list; l; l = l->next)
            argv[argc++] = l->word->word;
        argv[argc] = NULL;
        static char room[65536];
#ifdef __GLIBC__
        /* The shell's stream has been in use by lines, and glibc would still
           send the first piece of output at once after setvbuf. */
        FILE *fresh = fdopen (STDOUT_FILENO, "w");
        if (fresh)
            stdout = fresh;
#endif
        if (!isatty (STDOUT_FILENO))
            setvbuf (stdout, room, _IOFBF, sizeof room);
        int status = os_run (argc, argv);
        if ((os_out && os_out != stdout && fclose (os_out)) || fflush (stdout) || ferror (stdout)) {
            if (!status)
                fprintf (stderr, "openssl: error writing output: %s\n", strerror (errno));
            status = 1;
        }
        fflush (stderr);
        _exit (status);
    }
    int status = 1 << 8;
    if (pid < 0)
        builtin_error ("fork: %s", strerror (errno));
    else {
        os_wait_for_cleanup (pid, &mask);
        /* Reap the child before a pending HUP or TERM can end us. */
        sigaddset (&mask, SIGHUP);
        sigaddset (&mask, SIGTERM);
        bos_wait_program_masked (pid, &status, &mask);
    }
    bos_child_wait_end (&guard);
    return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

char *openssl_doc[] = {
    "Digests, encryption, keys, base64, random data and password hashes.",
    "",
    "Commands:",
    "  dgst [-NAME] [FILE]...   digests: -sha256, -sha512, -sha1, -md5, -sha3-256,",
    "                           -blake2b512 and more; -r, -c, -binary, -hmac KEY",
    "  sha256, md5, ...         the same with the name of the digest first",
    "  enc -CIPHER              encrypt, or decrypt with -d: -aes-256-cbc,",
    "                           -aes-128-ctr, -des-ede3-cbc, -chacha20 and more;",
    "                           -pbkdf2, -pass SOURCE, -K HEX, -iv HEX, -a",
    "  base64 [-d] [-A]         convert to and from base64",
    "  rand [-hex|-base64] NUM  random bytes",
    "  passwd [-6|-5|-1|-apr1]  the hash of a password; -salt TEXT, -stdin",
    "  genpkey, genrsa          make a key: -algorithm RSA, EC, ED25519 or X25519",
    "  pkey, rsa, ec, ecparam   show, check or convert keys; -pubout, -text, -aes256",
    "  pkeyutl, dgst -sign      sign, verify, encrypt and share secrets with keys",
    "  mac, kdf                 HMAC and CMAC; PBKDF2 and HKDF",
    "  crl                      show a revocation list: -text, -issuer, -lastupdate,",
    "                           -fingerprint, -crlnumber, -CAfile",
    "  pkcs12                   read or write a PKCS#12 file: -export, -inkey,",
    "                           -certfile, -name, -keypbe, -certpbe, -macalg",
    "  x509                     show a certificate: -text, -subject, -dates,",
    "                           -fingerprint, -checkend SECONDS, -checkhost NAME",
    "  req                      make a certificate request, or with -x509 a",
    "                           certificate: -new, -newkey rsa:2048, -nodes,",
    "                           -keyout FILE, -subj /CN=NAME, -addext, -days",
    "  x509 -req                sign a request: -CA FILE, -CAkey FILE, -extfile",
    "  ca                       be a small authority with a database: -in, -out,",
    "                           -revoke FILE, -gencrl, -updatedb, -config FILE",
    "  verify                   check certificates: -CAfile FILE, -untrusted FILE",
    "  s_client                 connect to a TLS server and show its certificates",
    "  asn1parse                show the elements of ASN.1 data",
    "  prime                    check numbers, or make a prime",
    "  list, version, help      what there is",
    "",
    "`openssl COMMAND -help' lists the options of a command. The commands",
    "for revocation lists, bundles and others (crl, pkcs12, ca, s_server)",
    "for connections, revocation lists and others (s_client, crl, pkcs12)",
    "are not built in; the crypto builtin has its own commands for some of that.",
    "",
    "Exit Status:",
    "0 when all went well, 1 after an error.",
    (char *) NULL
};

struct builtin openssl_struct = {
    "openssl", openssl_builtin, BUILTIN_ENABLED, openssl_doc,
    "openssl COMMAND [OPTION]... [ARG]...", 0
};
