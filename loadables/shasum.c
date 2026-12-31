/* SPDX-License-Identifier: MIT */
/* shasum: print and check SHA checksums, also of a number of bits. Written for
   bash-os from the manual page and the observed behaviour of shasum 6.04, with
   the hashes of the bundled mbedTLS. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "_mbedtls_sha1.h"
#include "_mbedtls_sha256.h"
#include "_mbedtls_sha512.h"
#include "gnu-longopt.h"
#include "utility-signal.h"

/* BLOCK: bytes that are hashed at once; MODE: what mbedTLS calls the variant. */
static const struct shas_kind { int number, digits, block, mode; const char *tag; } shas_kinds[] = {
    { 1, 40, 64, 0, "SHA1" },
    { 224, 56, 64, 1, "SHA224" },
    { 256, 64, 64, 0, "SHA256" },
    { 384, 96, 128, 1, "SHA384" },
    { 512, 128, 128, 0, "SHA512" },
    { 512224, 56, 128, 3, "SHA512/224" },
    { 512256, 64, 128, 2, "SHA512/256" },
};
#define SHAS_KINDS (sizeof shas_kinds / sizeof *shas_kinds)

typedef struct {
    const struct shas_kind *kind;
    union {
        mbedtls_sha1_context one;
        mbedtls_sha256_context small;
        mbedtls_sha512_context big;
    } c;
    unsigned long long bytes;
} shas_hash;

static int
shas_start (shas_hash *h, const struct shas_kind *kind)
{
    h->kind = kind;
    h->bytes = 0;
    if (kind->number == 1) {
        mbedtls_sha1_init (&h->c.one);
        return mbedtls_sha1_starts (&h->c.one);
    }
    if (kind->block == 64) {
        mbedtls_sha256_init (&h->c.small);
        return mbedtls_sha256_starts (&h->c.small, kind->mode);
    }
    mbedtls_sha512_init (&h->c.big);
    return mbedtls_sha512_starts (&h->c.big, kind->mode);
}

static int
shas_add (shas_hash *h, const unsigned char *data, size_t size)
{
    h->bytes += size;
    if (h->kind->number == 1) return mbedtls_sha1_update (&h->c.one, data, size);
    if (h->kind->block == 64) return mbedtls_sha256_update (&h->c.small, data, size);
    return mbedtls_sha512_update (&h->c.big, data, size);
}

/* End the data with the first BITS (0 to 7) bits of LAST. mbedTLS ends on whole
   bytes only, so the padding is made here; the state after the last whole block
   is the checksum. */
static int
shas_end (shas_hash *h, unsigned last, int bits, char *hex)
{
    unsigned char pad[256] = { 0 };
    size_t block = (size_t)h->kind->block, field = block / 8;
    size_t used = (size_t)(h->bytes % block), size = block - used;
    unsigned long long total = h->bytes;
    int rc;
    if (size < 1 + field) size += block;
    pad[0] = (unsigned char)((last & (0xff00u >> bits) & 0xff) | (0x80u >> bits));
    /* The number of bits, which has more than 64 bits itself for a big one. */
    pad[size - 1] = (unsigned char)((total << 3) | (unsigned)bits);
    total >>= 5;
    for (size_t i = size - 2; i >= size - 8; i--, total >>= 8) pad[i] = (unsigned char)total;
    rc = shas_add (h, pad, size);
    for (int i = 0; i < h->kind->digits / 8; i++)
        if (h->kind->number == 1) sprintf (hex + 8 * i, "%08x", (unsigned)h->c.one.state[i]);
        else if (block == 64) sprintf (hex + 8 * i, "%08x", (unsigned)h->c.small.state[i]);
        else sprintf (hex + 8 * i, "%08x", (unsigned)(h->c.big.state[i / 2] >> (i % 2 ? 0 : 32)));
    if (h->kind->number == 1) mbedtls_sha1_free (&h->c.one);
    else if (block == 64) mbedtls_sha256_free (&h->c.small);
    else mbedtls_sha512_free (&h->c.big);
    return rc;
}

static void __attribute__ ((format (printf, 1, 2)))
shas_say (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    fputs ("shasum: ", stderr);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    putc ('\n', stderr);
}

/* The checksum of the file NAME, read as MODE says: ' ' or '*' as it is, 'U'
   with every kind of line end as a newline, '^' as the digits 0 and 1. 0, or
   an errno value, with which nothing has been said. */
static int
shas_file (const char *name, int mode, const struct shas_kind *kind, char *hex)
{
    unsigned char in[32768], out[32768];
    unsigned last = 0;
    int fd = 0, own = strcmp (name, "-") != 0, bits = 0, after_cr = 0, rc = 0;
    struct stat st;
    shas_hash hash;
    if (own) {
        fd = open (name, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return errno;
        if (!fstat (fd, &st) && S_ISDIR (st.st_mode)) { close (fd); return EISDIR; }
    }
    if (shas_start (&hash, kind)) rc = EIO;
    while (!rc) {
        ssize_t n = bos_program_is_dead () ? 0 : read (fd, in, sizeof in);
        size_t size = 0;
        if (bos_program_is_dead ()) { rc = EINTR; break; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) rc = errno;
        if (n <= 0) break;
        if (mode == 'U') {
            for (ssize_t i = 0; i < n; i++) {
                if (in[i] != '\n' || !after_cr) out[size++] = in[i] == '\r' ? '\n' : in[i];
                after_cr = in[i] == '\r';
            }
        } else if (mode == '^') {
            for (ssize_t i = 0; i < n; i++) {
                if (in[i] != '0' && in[i] != '1') continue;
                if (in[i] == '1') last |= 0x80u >> bits;
                if (++bits == 8) { out[size++] = (unsigned char)last; last = 0; bits = 0; }
            }
        }
        if (shas_add (&hash, mode == 'U' || mode == '^' ? out : in,
                      mode == 'U' || mode == '^' ? size : (size_t)n)) rc = EIO;
    }
    if (shas_end (&hash, last, bits, hex) && !rc) rc = EIO;
    if (own) close (fd);
    return rc;
}

/* Returns in how many pieces the line was printed. */
static int
shas_print (const char *name, const char *hex, int mode, const char *tag)
{
    int escape = strpbrk (name, "\\\n") != NULL;
    if (escape) putchar ('\\');
    if (tag) printf ("%s (", tag);
    else printf ("%s %c", hex, mode);
    for (; *name; name++)
        if (escape && *name == '\\') fputs ("\\\\", stdout);
        else if (escape && *name == '\n') fputs ("\\n", stdout);
        else putchar ((unsigned char)*name);
    if (tag) printf (") = %s", hex);
    putchar ('\n');
    return 1 + escape;
}

struct shas_checks { int ignore, quiet, status, strict, warn; };

static size_t
shas_digits (const char *s)
{
    return strspn (s, "0123456789abcdefABCDEF");
}

/* Take LINE apart, in its own place. 0 when it has no checksum. KIND is the one
   asked for: it counts where the number of digits fits two. */
static int
shas_line (char *line, const struct shas_kind **kind, char **digest, int *mode, char **name)
{
    const struct shas_kind *asked = *kind;
    char *p = line + strspn (line, " \t"), *to;
    int escaped = *p == '\\';
    size_t n;
    p += escaped;
    *kind = NULL;
    *mode = ' ';
    for (size_t i = 0; i < SHAS_KINDS && !*kind; i++) {
        size_t size = strlen (shas_kinds[i].tag);
        if (!strncmp (p, shas_kinds[i].tag, size) && !strncmp (p + size, " (", 2)) {
            *kind = shas_kinds + i;
            *name = p + size + 2;
        }
    }
    if (*kind) {
        char *end = NULL;
        for (char *q = *name; (q = strstr (q, ") = ")); q++) end = q;
        if (!end || end == *name) return 0;
        *end = '\0';
        *digest = end + 4;
        /* What follows the digits does not count; too few of them do not match. */
        if (!(n = shas_digits (*digest))) return 0;
        (*digest)[n] = '\0';
    } else {
        n = shas_digits (p);
        if (asked && (size_t)asked->digits == n) *kind = asked;
        for (size_t i = 0; i < SHAS_KINDS && !*kind; i++)
            if ((size_t)shas_kinds[i].digits == n) *kind = shas_kinds + i;
        if (!*kind || p[n] != ' ' || !p[n + 1] || !strchr (" *U^", p[n + 1]) || !p[n + 2]) return 0;
        p[n] = '\0';
        *digest = p;
        *mode = p[n + 1];
        *name = p + n + 2;
    }
    if (!escaped) return 1;
    for (char *from = to = *name; ; from++) {
        if (*from == '\\' && (from[1] == '\\' || from[1] == 'n')) *to++ = *++from == 'n' ? '\n' : '\\';
        else if (!(*to++ = *from)) return 1;
    }
}

static int shas_lines;          /* printed so far */

static int
shas_check (const char *file, const struct shas_kind *asked, const struct shas_checks *o)
{
    const char *shown = strcmp (file, "-") ? file : "standard input";
    unsigned long number = 0, wrong = 0, right = 0, failed = 0, unread = 0, matched = 0;
    int fd = strcmp (file, "-") ? open (file, O_RDONLY | O_CLOEXEC) : dup (0), rc = 0, trouble;
    char *line = NULL, hex[129];
    size_t size = 0;
    ssize_t n;
    FILE *in = fd < 0 ? NULL : fdopen (fd, "r");
    if (!in) {
        if (fd < 0 && errno == EBADF) { shas_say ("%s: no properly formatted SHA checksum lines found", shown); return 1; }
        shas_say ("%s: %s", shown, strerror (errno));
        if (fd >= 0) close (fd);
        return 2;
    }
    while (errno = 0, !bos_program_is_dead () && (n = getline (&line, &size, in)) >= 0) {
        const struct shas_kind *kind = asked;
        char *digest, *name;
        int mode;
        number++;
        if (n && line[n - 1] == '\n') line[--n] = '\0';
        if (*line == '#') continue;
        if (strlen (line) != (size_t)n || !shas_line (line, &kind, &digest, &mode, &name)) {
            wrong++;
            if (o->warn) shas_say ("%s: %lu: improperly formatted SHA checksum line", shown, number);
            continue;
        }
        right++;
        trouble = shas_file (name, mode, kind, hex);
        if (bos_program_is_dead ()) break;
        if (trouble == ENOENT && o->ignore) continue;
        if (trouble) {
            shas_say ("%s: %s", name, strerror (trouble));
            unread++;
            if (!o->status) { printf ("%s: FAILED open or read\n", name); shas_lines++; }
        } else if (strcasecmp (hex, digest)) {
            failed++;
            if (!o->status) { printf ("%s: FAILED\n", name); shas_lines++; }
        } else {
            matched++;
            if (!o->status && !o->quiet) { printf ("%s: OK\n", name); shas_lines++; }
        }
    }
    trouble = ferror (in) && errno != EISDIR ? errno : 0;
    free (line);
    fclose (in);
    if (bos_program_is_dead ()) return 1;
    if (trouble) { shas_say ("%s: %s", shown, strerror (trouble)); return 1; }
    if (!right) { shas_say ("%s: no properly formatted SHA checksum lines found", shown); return 1; }
    if (o->ignore && !matched) rc = 1;
    if (failed || unread || (wrong && o->strict)) rc = 1;
    if (o->status) return rc;
    if (wrong) shas_say (wrong == 1 ? "WARNING: %lu line is improperly formatted" : "WARNING: %lu lines are improperly formatted", wrong);
    if (unread) shas_say (unread == 1 ? "WARNING: %lu listed file could not be read" : "WARNING: %lu listed files could not be read", unread);
    if (failed) shas_say (failed == 1 ? "WARNING: %lu computed checksum did NOT match" : "WARNING: %lu computed checksums did NOT match", failed);
    if (o->ignore && !matched) shas_say ("%s: no file was verified", shown);
    return rc;
}

static void
shas_usage (void)
{
    puts ("Usage: shasum [OPTION]... [FILE]...\n"
          "Print the SHA checksum of each FILE, or check files against such a list.\n"
          "Standard input is read without a FILE and for the name -.\n"
          "\n"
          "  -a, --algorithm N   1 (without this option), 224, 256, 384, 512, 512224 or\n"
          "                      512256\n"
          "  -b, --binary        mark the file as binary; the checksum is the same\n"
          "  -t, --text          mark the file as text, as without an option\n"
          "  -U, --UNIVERSAL     take CR and CR LF for a newline\n"
          "  -0, --01            each digit 0 or 1 is one bit, all else is left out\n"
          "      --tag           print lines in the form of BSD\n"
          "  -c, --check         FILE is a list of checksums: check the files in it\n"
          "\n"
          "With --check:\n"
          "      --ignore-missing  pass over files that are not there\n"
          "  -q, --quiet         print only the files that fail\n"
          "  -s, --status        print nothing, the exit status tells\n"
          "      --strict        fail for a line that is no checksum\n"
          "  -w, --warn          name each line that is no checksum\n"
          "\n"
          "  -h, --help          print this text\n"
          "  -v, --version       print the version");
}

int
shasum_builtin (WORD_LIST *list)
{
    shas_lines = 0;
    enum { TAG = 256, IGNORE, STRICT };
    static const struct bos_longopt longopts[] = {
        { "algorithm", 1, 'a' }, { "binary", 0, 'b' }, { "check", 0, 'c' }, { "tag", 0, TAG },
        { "text", 0, 't' }, { "UNIVERSAL", 0, 'U' }, { "01", 0, '0' },
        { "ignore-missing", 0, IGNORE }, { "quiet", 0, 'q' }, { "status", 0, 's' },
        { "strict", 0, STRICT }, { "warn", 0, 'w' }, { "help", 0, 'h' }, { "version", 0, 'v' },
        { NULL, 0, 0 }
    };
    static char *input[] = { "-", NULL };
    const struct shas_kind *kind = NULL;
    struct shas_checks o = { 0 };
    int c, rc = -1, check = 0, tag = 0, modes = 0, mode = ' ';
    long number = 1;
    char *end;
    bos_getopt g;
    bos_getopt_init (&g, "shasum", "a:bctU0qswhv", longopts, list);
    g.no_hint = 1;
    while (rc < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'a':
                errno = 0;
                number = strtol (g.optarg, &end, 10);
                if (errno || end == g.optarg || *end) {
                    shas_say ("'%s' is no number of an algorithm", g.optarg);
                    rc = 1;
                }
                break;
            case 'b': modes |= 1; mode = '*'; break;
            case 't': modes |= 2; mode = ' '; break;
            case 'U': modes |= 4; mode = 'U'; break;
            case '0': modes |= 8; mode = '^'; break;
            case 'c': check = 1; break;
            case TAG: tag = 1; break;
            case IGNORE: o.ignore = 1; break;
            case STRICT: o.strict = 1; break;
            case 'q': o.quiet = 1; break;
            case 's': o.status = 1; break;
            case 'w': o.warn = 1; break;
            case 'h': shas_usage (); rc = 0; break;
            case 'v': puts ("shasum (bash-os), as 6.04"); rc = 0; break;
            default: rc = 1; break;
        }
    for (size_t i = 0; i < SHAS_KINDS; i++) if (shas_kinds[i].number == number) kind = shas_kinds + i;
    if (rc < 0) {
        const char *only = o.ignore ? "ignore-missing" : o.quiet ? "quiet" : o.status ? "status" : o.strict ? "strict" : o.warn ? "warn" : NULL;
        rc = 1;
        if (!kind) shas_say ("there is no SHA algorithm %ld", number);
        else if (modes & (modes - 1)) shas_say ("only one of -b, -t, -U and -0 can be given");
        else if (tag && !check && (mode == 'U' || mode == '^')) shas_say ("--tag cannot say that a file is read with -%c", mode == 'U' ? 'U' : '0');
        else if (only && !check) shas_say ("--%s has a meaning only with --check", only);
        else rc = -1;
    }
    if (rc == 1) fputs ("Try 'shasum --help' for more information.\n", stderr);
    if (rc < 0) {
        char **names = g.noperands ? g.operands : input, hex[129];
        rc = 0;
        for (; *names && !bos_program_is_dead (); names++) {
            if (check) {
                int one = shas_check (*names, kind, &o);
                if (one) rc = one;
                if (one == 2) break;
            } else {
                int trouble = shas_file (*names, mode, kind, hex);
                if (bos_program_is_dead ()) break;
                if (!trouble) shas_lines += shas_print (*names, hex, mode, tag ? kind->tag : NULL);
                else { shas_say ("%s: %s", *names, strerror (trouble)); rc = 1; }
            }
        }
    }
    bos_getopt_free (&g);
    /* Perl finds a lost write at its end, but not that of a single piece: a
       line, or the mark before a name with escapes. */
    errno = 0;
    if ((fflush (stdout) == EOF || ferror (stdout)) && shas_lines > 1 && errno != EPIPE) {
        int why = fcntl (STDOUT_FILENO, F_GETFD) < 0 ? EBADF : errno ? errno : ENOSPC;
        fprintf (stderr, "Unable to flush stdout: %s\n", strerror (why));
        clearerr (stdout);
        rc = 1;
    }
    return sh_chkwrite (rc);
}

char *shasum_doc[] = {
    "Print or check SHA checksums, in the forms of the program of Perl.",
    "",
    "Options are listed by --help. -0 hashes a number of bits, -U files with",
    "any kind of line end.",
    NULL
};

struct builtin shasum_struct = {
    "shasum", shasum_builtin, BUILTIN_ENABLED, shasum_doc, "shasum [OPTION]... [FILE]...", 0
};
