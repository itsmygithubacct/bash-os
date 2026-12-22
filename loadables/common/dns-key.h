/* SPDX-License-Identifier: MIT */
/* dns-key.h - sign questions and check answers with a shared key (TSIG,
 * RFC 8945), for dig -y and dig -k.
 */
#ifndef BASHOS_DNS_KEY_H
#define BASHOS_DNS_KEY_H

#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include "_mbedtls_md.h"
#include "_mbedtls_sha256.h"
#include "dns-lookup.h"

static struct {
    char *name, *algorithm, *secret, *file;     /* as given */
    int changed, bits;
    int ready;                          /* the rest is filled in */
    uint8_t wire[DN_NAME], method[DN_NAME];
    const mbedtls_md_info_t *md;        /* NULL for SHA-224, which that table does not have */
    int full;                           /* the bytes of a whole signature; 0: no such method */
    uint8_t *key;
    size_t key_size;
    struct dn_text seen;                /* what the next signature covers before the message itself */
    int later;                          /* the first answer of a transfer has been checked */
    int bad;                            /* the last answer was not signed as it should be */
} dk;

static const struct { const char *name; mbedtls_md_type_t md; const char *full; } dk_methods[] = {
    { "hmac-md5", MBEDTLS_MD_MD5, "hmac-md5.sig-alg.reg.int." }, { "hmac-sha1", MBEDTLS_MD_SHA1, "hmac-sha1." },
    { "hmac-sha224", MBEDTLS_MD_SHA224, "hmac-sha224." }, { "hmac-sha256", MBEDTLS_MD_SHA256, "hmac-sha256." },
    { "hmac-sha384", MBEDTLS_MD_SHA384, "hmac-sha384." }, { "hmac-sha512", MBEDTLS_MD_SHA512, "hmac-sha512." }
};

static void
dk_set (char **where, const char *value)
{
    char *copy = value ? dn_copy (value) : NULL;
    free (*where);
    *where = copy;
}

/* Which HMAC is it, and how many bits of it are sent? */
static void
dk_method (const char *s)
{
    dk.md = NULL;
    dk.bits = dk.full = 0;
    for (size_t i = 0; i < DN_COUNT (dk_methods); i++) {
        size_t n = strlen (dk_methods[i].name);
        if (strncasecmp (s, dk_methods[i].name, n))
            continue;
        const mbedtls_md_info_t *md = mbedtls_md_info_from_type (dk_methods[i].md);
        const char *why;
        int absolute, size = dk_methods[i].md == MBEDTLS_MD_SHA224 ? 28 : mbedtls_md_get_size (md);
        if (s[n] == '-') {
            unsigned long bits, most = size * 8ul;
            char what[40];
            sprintf (what, "digest-bits [0..%lu]", most);
            if (!dn_read_number (s + n + 1, most, what, &bits))
                dn_die (1, "couldn't parse digest bits");
            dk.bits = (int) bits;
        } else if (s[n])
            dn_die (1, "unknown key type '%s'", s);
        dk.md = md;
        dk.full = size;
        dn_name_read (dk_methods[i].full, dk.method, &absolute, &why);
        return;
    }
    fflush (stdout);
    fprintf (stderr, ";; Warning, ignoring invalid TSIG algorithm %s\n", s);
}

/* [HMAC:]NAME:SECRET; 0 when it is not that. */
static int
dk_given (const char *value)
{
    char *copy = dn_copy (value), *a = copy + strspn (copy, ":"), *b = strchr (a, ':'), *c;
    if (!b || !*a) {
        free (copy);
        return 0;
    }
    *b++ = 0;
    b += strspn (b, ":");
    if (!*b) {
        free (copy);
        return 0;
    }
    c = strchr (b, ':');
    if (c && c[1]) {
        *c++ = 0;
        dk_method (a);
        dk_set (&dk.algorithm, a);
        a = b;
        b = c;
    } else {
        dk_method ("hmac-md5");
        dk_set (&dk.algorithm, "hmac-md5");
    }
    dk_set (&dk.name, a);
    dk_set (&dk.secret, b);
    dk.changed = 1;
    free (copy);
    return 1;
}

static void
dk_file (const char *path)
{
    dk_set (&dk.file, path);
    dk.changed = 1;
}

/* The next word of a file in the language of named.conf; "" at its end. */
static char *
dk_word (FILE *f)
{
    struct dn_text t = { 0 };
    int c;
    for (;;) {
        do
            c = getc (f);
        while (c != EOF && isspace (c));
        int next = c == '/' ? getc (f) : EOF;
        if (c == '#' || (c == '/' && next == '/')) {
            while (c != EOF && c != '\n')
                c = getc (f);
        } else if (c == '/' && next == '*') {
            int before = 0;
            while ((c = getc (f)) != EOF && !(before == '*' && c == '/'))
                before = c;
        } else {
            if (c == '/' && next != EOF)
                ungetc (next, f);
            break;
        }
    }
    char one = (char) c;
    if (c == EOF)
        return dn_copy ("");
    if (c == '"') {
        dn_put (&t, "\"", 1);           /* so that "{" is not a brace */
        while ((c = getc (f)) != EOF && c != '"' && t.n < 65536) {
            if (c == '\\' && (c = getc (f)) == EOF)
                break;
            one = (char) c;
            dn_put (&t, &one, 1);
        }
    } else {
        dn_put (&t, &one, 1);
        while (!strchr ("{};", one) && (c = getc (f)) != EOF && t.n < 65536) {
            if (isspace (c) || strchr ("{};\"", c)) {
                ungetc (c, f);
                break;
            }
            one = (char) c;
            dn_put (&t, &one, 1);
        }
    }
    return t.s;
}

/* Is the next word WHAT? */
static int
dk_expect (FILE *f, const char *what)
{
    char *w = dk_word (f);
    int same = !strcmp (w, what);
    free (w);
    return same;
}

/* A word that stands for something, without its quote. */
static char *
dk_value (FILE *f)
{
    char *w = dk_word (f);
    if (!*w || strchr ("{};", *w)) {
        free (w);
        return NULL;
    }
    if (*w == '"')
        memmove (w, w + 1, strlen (w));
    return w;
}

/* key "NAME" { algorithm X; secret "Y"; }; The result is what is wrong. */
static const char *
dk_parse (FILE *f)
{
    int keys = 0;
    for (;;) {
        char *w = dk_word (f);
        if (!*w) {
            free (w);
            return keys ? NULL : "not found";
        }
        if (strcmp (w, "key")) {
            free (w);
            w = dk_word (f);
            int block = *w == '{';
            free (w);
            return block ? "failure" : "unexpected token";
        }
        free (w);
        char *name = dk_value (f), *algorithm = NULL, *secret = NULL;
        int good = name && dk_expect (f, "{");
        while (good) {
            w = dk_word (f);
            char **where = !strcmp (w, "algorithm") ? &algorithm : !strcmp (w, "secret") ? &secret : NULL;
            int end = *w == '}';
            free (w);
            if (end) {
                good = dk_expect (f, ";");
                break;
            }
            good = where && !*where && (*where = dk_value (f)) && dk_expect (f, ";");
        }
        if (good && !keys++) {
            dk_set (&dk.name, name);
            dk_set (&dk.algorithm, algorithm);
            dk_set (&dk.secret, secret);
        }
        free (name);
        free (algorithm);
        free (secret);
        if (!good)
            return "failure";
        if (keys > 1)
            return "already exists";
    }
}

static const char *
dk_read_file (void)
{
    struct stat st;
    FILE *f;
    if (stat (dk.file, &st) == 0 && !S_ISREG (st.st_mode))
        return "not a file";
    if (!(f = fopen (dk.file, "r")))
        return errno == ENOENT || errno == ENOTDIR ? "file not found" : errno == EACCES ? "permission denied" : "failure";
    const char *why = dk_parse (f);
    fclose (f);
    return why;
}

/* The bytes that TEXT is the base64 of, or NULL. */
static uint8_t *
dk_base64 (const char *text, size_t *size)
{
    static const char letters[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    uint8_t *raw = dn_alloc (strlen (text) + 1);
    uint32_t v = 0;
    int have = 0, pads = 0;
    *size = 0;
    for (; *text; text++) {
        const char *at = strchr (letters, *text);
        if (isspace ((unsigned char) *text))
            continue;
        if (*text == '=')
            pads++;
        else if (!at || pads)
            goto bad;
        v = v << 6 | (at ? (uint32_t) (at - letters) : 0);
        if (++have < 4)
            continue;
        if (pads > 2 || (pads && v & (pads == 1 ? 0xff : 0xffff)))
            goto bad;
        for (int i = 0; i < 3 - pads; i++)
            raw[(*size)++] = (uint8_t) (v >> (16 - 8 * i));
        have = 0;
        v = 0;
        if (pads)
            pads = 3;
    }
    if (!have)
        return raw;
bad:
    free (raw);
    return NULL;
}

static uint8_t *
dk_number (uint8_t *p, uint64_t v, int bytes)
{
    while (bytes--)
        *p++ = (uint8_t) (v >> bytes * 8);
    return p;
}

/* HMAC with SHA-224 over the N parts in P. */
static int
dk_sha224 (const struct dn_text *p, int n, uint8_t *mac)
{
    uint8_t pad[64] = { 0 };
    mbedtls_sha256_context c;
    int bad = 0;
    if (dk.key_size > sizeof pad)
        bad |= mbedtls_sha256 (dk.key, dk.key_size, pad, 1);
    else
        memcpy (pad, dk.key, dk.key_size);
    for (int round = 0; round < 2; round++) {
        for (size_t i = 0; i < sizeof pad; i++)
            pad[i] ^= round ? 0x36 ^ 0x5c : 0x36;
        mbedtls_sha256_init (&c);
        bad |= mbedtls_sha256_starts (&c, 1) | mbedtls_sha256_update (&c, pad, sizeof pad);
        if (round)
            bad |= mbedtls_sha256_update (&c, mac, 28);
        else
            for (int i = 0; i < n; i++)
                if (p[i].n)
                    bad |= mbedtls_sha256_update (&c, (const uint8_t *) p[i].s, p[i].n);
        bad |= mbedtls_sha256_finish (&c, mac);
        mbedtls_sha256_free (&c);
    }
    return bad;
}

/* The HMAC over what was seen before, N bytes at M and the text T. */
static void
dk_digest (const uint8_t *m, size_t n, const struct dn_text *t, uint8_t *mac)
{
    struct dn_text parts[3] = { dk.seen, { .s = (char *) m, .n = n }, *t };
    int bad;
    if (dk.md) {
        mbedtls_md_context_t c;
        mbedtls_md_init (&c);
        bad = mbedtls_md_setup (&c, dk.md, 0) || mbedtls_md_hmac_setup (&c, dk.md)
            || mbedtls_md_hmac_starts (&c, dk.key, dk.key_size);
        for (int i = 0; i < 3 && !bad; i++)
            if (parts[i].n)
                bad = mbedtls_md_hmac_update (&c, (const uint8_t *) parts[i].s, parts[i].n);
        bad = bad || mbedtls_md_hmac_finish (&c, mac);
        mbedtls_md_free (&c);
    } else
        bad = dk_sha224 (parts, 3, mac);
    if (bad)
        dn_die (1, "cannot compute a signature");
}

/* What is signed of the TSIG record itself. */
static void
dk_variables (struct dn_text *t, const uint8_t *time_fudge, int error, const uint8_t *other, int other_n)
{
    uint8_t name[DN_NAME], rest[6] = { 0, 255, 0, 0, 0, 0 };
    if (dk.later) {
        dn_put (t, (const char *) time_fudge, 8);
        return;
    }
    int n = dn_name_size (dk.wire);
    for (int i = 0; i < n; i++)
        name[i] = (uint8_t) (dk.wire[i] >= 'A' && dk.wire[i] <= 'Z' ? dk.wire[i] + 32 : dk.wire[i]);
    dn_put (t, (const char *) name, n);
    dn_put (t, (const char *) rest, 6);
    dn_put (t, (const char *) dk.method, dn_name_size (dk.method));
    dn_put (t, (const char *) time_fudge, 8);
    dk_number (rest, (uint64_t) error << 16 | (unsigned) other_n, 4);
    dn_put (t, (const char *) rest, 4);
    if (other_n)
        dn_put (t, (const char *) other, other_n);
}

/* From now on MAC is what the next signature begins with. */
static void
dk_remember (const uint8_t *mac, int n)
{
    uint8_t size[2];
    dk.seen.n = 0;
    dk_number (size, n, 2);
    dn_put (&dk.seen, (const char *) size, 2);
    if (n)
        dn_put (&dk.seen, (const char *) mac, n);
}

/* Put a signature at the end of the question in Q. */
static void
dk_sign (struct dn_query *q)
{
    uint8_t when[8], mac[MBEDTLS_MD_MAX_SIZE], *p = q->out + q->out_n;
    int size = dk.bits ? (dk.bits + 7) / 8 : dk.full, name = dn_name_size (dk.wire),
        method = dn_name_size (dk.method);
    struct dn_text t = { 0 };
    if (q->out_n + 1024 > sizeof q->out)
        return;
    dk.seen.n = 0;
    dk.later = 0;
    dk_number (when, (uint64_t) time (NULL), 6);
    dk_number (when + 6, 300, 2);
    dk_variables (&t, when, 0, NULL, 0);
    dk_digest (q->out, q->out_n, &t, mac);
    free (t.s);
    dk_remember (mac, size);
    memcpy (p, dk.wire, name);
    p = dk_number (p + name, DN_TSIG, 2);
    p = dk_number (p, 255, 2);
    p = dk_number (p, 0, 4);
    p = dk_number (p, method + 16 + size, 2);
    memcpy (p, dk.method, method);
    memcpy (p + method, when, 8);
    p = dk_number (p + method + 8, size, 2);
    memcpy (p, mac, size);
    p = dk_number (p + size, q->id, 2);
    p = dk_number (p, 0, 4);
    q->out_n = p - q->out;
    dk_number (q->out + 10, (q->out[10] << 8 | q->out[11]) + 1, 2);
}

/* Where the last record of the message in Q begins. */
static size_t
dk_last (const struct dn_query *q)
{
    const uint8_t *m = q->in;
    uint8_t name[DN_NAME];
    size_t at = 12, start = 12;
    int questions = m[4] << 8 | m[5], records = (m[6] << 8 | m[7]) + (m[8] << 8 | m[9]) + (m[10] << 8 | m[11]);
    for (int i = 0; i < questions + records; i++) {
        start = at;
        if (dn_name_take (m, q->in_n, &at, name, 1) || q->in_n - at < (i < questions ? 4u : 10u))
            return 0;
        if (i < questions)
            at += 4;
        else {
            size_t size = m[at + 8] << 8 | m[at + 9];
            at += 10;
            if (q->in_n - at < size)
                return 0;
            at += size;
        }
    }
    return start;
}

/* Why the signature of the answer M in Q is not good, or NULL. */
static const char *
dk_wrong (struct dn_query *q, struct dn_message *m)
{
    uint8_t mac[MBEDTLS_MD_MAX_SIZE], *copy;
    int full = dk.full, want = dk.bits ? (dk.bits + 7) / 8 : full;
    if (m->tsig < 0) {
        if (!dk.later || q->last)
            return "expected a TSIG or SIG(0)";
        dn_put (&dk.seen, (const char *) q->in, q->in_n);
        return NULL;
    }
    const struct dn_record *r = &m->records[m->tsig];
    size_t start = dk_last (q);
    int method = r->data ? dn_name_size (r->data) : 0;
    if (!r->data || !start || r->size < (size_t) method + 16)
        return "FORMERR";
    const uint8_t *p = r->data + method;
    int n = p[8] << 8 | p[9];
    const uint8_t *given = p + 10, *rest = given + n;       /* the sizes were looked at when it was read */
    int error = rest[2] << 8 | rest[3], other_n = rest[4] << 8 | rest[5];
    if (!dn_name_same (r->name, dk.wire) || !dn_name_same (r->data, dk.method))
        return "tsig verify failure";
    if (n > full || (n && (n < 10 || n < full / 2)))
        return "FORMERR";
    if (!n)
        return error == 16 || error == 17 ? "tsig indicates error" : "tsig verify failure";
    struct dn_text t = { 0 };
    copy = dn_alloc (start);
    memcpy (copy, q->in, start);
    dk_number (copy, rest[0] << 8 | rest[1], 2);
    dk_number (copy + 10, (copy[10] << 8 | copy[11]) - 1, 2);
    dk_variables (&t, p, error, rest + 6, other_n);
    dk_digest (copy, start, &t, mac);
    free (copy);
    free (t.s);
    dk_remember (given, n);
    dk.later = 1;
    if (memcmp (mac, given, n))
        return "tsig verify failure";
    int64_t at = 0, now = time (NULL);
    for (int i = 0; i < 6; i++)
        at = at << 8 | p[i];
    int fudge = p[6] << 8 | p[7];
    if (at > now + fudge || at < now - fudge)
        return "clocks are unsynchronized";
    if (n != want)
        return "tsig verify failure";
    return error == 18 ? "clocks are unsynchronized" : error ? "tsig indicates error" : NULL;
}

/* Say so when the answer is not signed with the key. */
static void
dk_check (struct dn_lookup *l, struct dn_query *q, struct dn_message *m)
{
    dk.bad = 0;
    if (!dk.ready)
        return;
    const char *why = dk_wrong (q, m);
    if (!why)
        return;
    dk.bad = 1;
    if (!l->style.yaml)
        printf (";; Couldn't verify signature: %s\n", why);
}

/* After the options: make the key that was given with them. */
static void
dk_prepare (void)
{
    const char *why = NULL;
    int absolute;
    if (!dk.changed)
        return;
    dk.changed = dk.ready = 0;
    dn_sign = NULL;
    if (dk.file && *dk.file) {
        dk_set (&dk.name, NULL);
        if ((why = dk_read_file ())) {
            fflush (stdout);
            fprintf (stderr, "Couldn't read key from %s: %s\n", dk.file, why);
            return;
        }
        if (!dk.algorithm || !dk.secret)
            dn_die (1, "key must have algorithm and secret");
        dk_method (dk.algorithm);
    }
    if (!dk.name)
        return;
    free (dk.key);
    dk.key = dk_base64 (dk.secret, &dk.key_size);
    if (!dk.key)
        why = "bad base64 encoding";
    else if (!dn_name_read (dk.name, dk.wire, &absolute, &why))
        ;
    else if (!dk.full)
        why = "algorithm is unsupported";
    else {
        dk.ready = 1;
        dn_sign = dk_sign;
        if (dk.key_size < 8) {
            struct timeval now;
            struct tm tm;
            char when[40];
            gettimeofday (&now, NULL);
            localtime_r (&now.tv_sec, &tm);
            strftime (when, sizeof when, "%d-%b-%Y %H:%M:%S", &tm);
            fflush (stdout);
            fprintf (stderr, "%s.%03ld the key '%s' is too short to be secure\n", when, (long) now.tv_usec / 1000, dk.name);
        }
        return;
    }
    printf (";; Couldn't create key %s: %s\n", dk.name, why);
}

#endif
