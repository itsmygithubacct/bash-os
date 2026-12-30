/* SPDX-License-Identifier: MIT */
/* Names of objects, configuration files, values described in words
   (ASN1_generate_nconf(3)) and the command asn1parse of the openssl builtin. */
#ifndef OPENSSL_ASN1_H
#define OPENSSL_ASN1_H

#include <glob.h>
#include <sys/stat.h>
#include "openssl/openssl-names.h"
#include "own-stdin.h"

enum { OA_BOOLEAN = 0x01, OA_ENUMERATED = 0x0a, OA_UTF8 = 0x0c, OA_NUMERIC = 0x12, OA_PRINTABLE = 0x13, OA_T61 = 0x14,
       OA_IA5 = 0x16, OA_UTCTIME = 0x17, OA_GENTIME = 0x18, OA_VISIBLE = 0x1a, OA_GENERAL = 0x1b, OA_UNIVERSAL = 0x1c,
       OA_BMP = 0x1e, OA_SET = 0x31 };

/* ---- objects ---- */

static struct on_name *oa_added;        /* names from a configuration file */
static int oa_n_added;

static void
oa_add_name (const char *oid, const char *brief, const char *full)
{
    oa_added = xrealloc (oa_added, (oa_n_added + 1) * sizeof *oa_added);
    oa_added[oa_n_added++] = (struct on_name) { savestring (oid), savestring (brief), full ? savestring (full) : NULL };
}

/* The number of an object with dots. Returns -1 when it is not well formed. */
static int
oa_oid_number (struct ok_der oid, char *out, size_t size)
{
    size_t at = 0;
    unsigned __int128 value = 0;
    int first = 1, begin = 1;
    if (!oid.n || oid.p[oid.n - 1] & 0x80)
        return -1;
    for (size_t i = 0; i < oid.n; i++) {
        if ((begin && oid.p[i] == 0x80) || value >> 120)
            return -1;
        value = value << 7 | (oid.p[i] & 0x7f);
        begin = !(oid.p[i] & 0x80);
        if (!begin)
            continue;
        char digits[48];
        int n = sizeof digits, top = 0;
        if (first) {
            top = value < 40 ? 0 : value < 80 ? 1 : 2;
            value -= 40 * top;
        }
        digits[--n] = '\0';
        do
            digits[--n] = '0' + (int) (value % 10);
        while (value /= 10);
        int wrote = first ? snprintf (out, size, "%d.%s", top, digits + n) : snprintf (out + at, size - at, ".%s", digits + n);
        if (wrote < 0 || (size_t) wrote >= size - at)
            return -1;
        at += wrote;
        first = 0;
        value = 0;
    }
    return 0;
}

static const struct on_name *
oa_find_number (const char *oid)
{
    for (int i = 0; i < oa_n_added; i++)
        if (!strcmp (oa_added[i].oid, oid))
            return &oa_added[i];
    for (const struct on_name *o = on_names; o->oid; o++)
        if (!strcmp (o->oid, oid))
            return o;
    return NULL;
}

static const struct on_name *
oa_find_name (const char *name)
{
    for (int i = 0; i < oa_n_added; i++)
        if (!strcmp (oa_added[i].brief, name) || (oa_added[i].full && !strcmp (oa_added[i].full, name)))
            return &oa_added[i];
    for (const struct on_name *o = on_names; o->oid; o++)
        if (!strcmp (o->brief, name) || (o->full && !strcmp (o->full, name)))
            return o;
    return NULL;
}

enum { OA_BRIEF, OA_FULL };

/* The name of an object, or its number when it has none. OUT has room for the
   number. NULL when it is not well formed. */
static const char *
oa_object (struct ok_der oid, int full, char *out, size_t size)
{
    if (oa_oid_number (oid, out, size) < 0)
        return NULL;
    const struct on_name *o = oa_find_number (out);
    return !o ? out : full && o->full ? o->full : o->brief;
}

/* The bytes of an object that TEXT names or numbers. */
static int
oa_oid_bytes (const char *text, struct ok_buf *out)
{
    const struct on_name *o = oa_find_name (text);
    const char *at = o ? o->oid : text;
    unsigned long long top = 0;
    int count = 0;
    size_t start = out->n;
    while (*at) {
        unsigned long long value = 0;
        if (!isdigit ((unsigned char) *at))
            goto bad;
        for (; isdigit ((unsigned char) *at); at++) {
            if (value > (~0ull >> 4) / 10)
                goto bad;
            value = value * 10 + (*at - '0');
        }
        if (*at == '.') {
            at++;
        } else if (*at)
            goto bad;
        if (!count++) {
            top = value;
            if (top > 2)
                goto bad;
            continue;
        }
        if (count == 2) {
            if (top < 2 && value > 39)
                goto bad;
            value += 40 * top;
        }
        uint8_t bytes[10];
        int n = sizeof bytes;
        bytes[--n] = value & 0x7f;
        while (value >>= 7)
            bytes[--n] = 0x80 | (value & 0x7f);
        ok_put (out, bytes + n, sizeof bytes - n);
    }
    if (count >= 2)
        return 0;
bad:
    out->n = start;
    return -1;
}

/* ---- configuration files, config(5) ---- */

struct oa_value { char *section, *name, *value; };      /* NAME is NULL for the section itself */
struct oa_conf { struct oa_value *values; int n, dollar; };

static void
oa_conf_free (struct oa_conf *c)
{
    for (int i = 0; i < c->n; i++) {
        free (c->values[i].section);
        free (c->values[i].name);
        free (c->values[i].value);
    }
    free (c->values);
    memset (c, 0, sizeof *c);
}

static int
oa_conf_has (const struct oa_conf *c, const char *section)
{
    for (int i = 0; i < c->n; i++)
        if (!strcmp (c->values[i].section, section))
            return 1;
    return 0;
}

/* The value of NAME in SECTION, or else in the default section. */
static const char *
oa_conf_get (const struct oa_conf *c, const char *section, const char *name)
{
    for (int pass = 0; pass < 2; pass++) {
        const char *in = pass ? "default" : section;
        for (int i = 0; in && i < c->n; i++)
            if (c->values[i].name && !strcmp (c->values[i].section, in) && !strcmp (c->values[i].name, name))
                return c->values[i].value;
        if (!pass && section && !strcmp (section, "ENV") && getenv (name))
            return getenv (name);
    }
    return NULL;
}

/* A value that was there before goes away, and the new one is the last. */
static void
oa_conf_set (struct oa_conf *c, const char *section, const char *name, const char *value)
{
    for (int i = 0; name && i < c->n; i++)
        if (c->values[i].name && !strcmp (c->values[i].section, section) && !strcmp (c->values[i].name, name)) {
            free (c->values[i].section);
            free (c->values[i].name);
            free (c->values[i].value);
            memmove (c->values + i, c->values + i + 1, (--c->n - i) * sizeof *c->values);
            break;
        }
    c->values = xrealloc (c->values, (c->n + 1) * sizeof *c->values);
    c->values[c->n++] = (struct oa_value) { savestring (section), name ? savestring (name) : NULL, value ? savestring (value) : NULL };
}

static int
oa_name_char (int c)
{
    return c && (isalnum ((unsigned char) c) || strchr ("_!.%&*+,/;?@^~|-", c));
}

static int
oa_word_char (int c)
{
    return c == '_' || isalnum ((unsigned char) c);
}

/* Cut off a comment and the space at the end. */
static void
oa_conf_strip (char *line)
{
    char *end = line + strspn (line, " \t\r\f\v");
    if (*end == '#')
        *end = '\0';
    for (char *p = end; *p; p++) {
        if (*p == '#') {
            *p = '\0';
            break;
        }
        if (*p == '\\' && p[1])
            p++;
        else if (*p == '"' || *p == '\'' || *p == '`') {
            char quote = *p;
            while (p[1] && p[1] != quote)
                p += p[1] == '\\' && p[2] ? 2 : 1;
            if (!p[1])
                break;
            p++;
        }
        end = p + 1;
    }
    size_t n = strlen (line);
    while (n && isspace ((unsigned char) line[n - 1]))
        line[--n] = '\0';
}

/* Quotes, escapes and variables of a value. NULL when it is wrong. */
static char *
oa_conf_expand (const struct oa_conf *c, const char *section, const char *from)
{
    struct ok_buf b = { 0 };
    while (*from) {
        if (*from == '"' || *from == '\'' || *from == '`') {
            char quote = *from++;
            while (*from && *from != quote) {
                if (*from == '\\' && from[1])
                    from++;
                ok_put (&b, from++, 1);
            }
            if (*from)
                from++;
        } else if (*from == '\\') {
            static const char codes[] = "rnbt", means[] = "\r\n\b\t";
            if (!*++from)
                break;
            const char *code = strchr (codes, *from);
            ok_put (&b, code ? means + (code - codes) : from, 1);
            from++;
        } else if (*from == '$' && !(c->dollar && from[1] != '{' && from[1] != '(')) {
            char close = from[1] == '{' ? '}' : from[1] == '(' ? ')' : 0, *in = NULL, *name;
            const char *start = from + 1 + !!close, *end = start;
            while (oa_word_char (*end))
                end++;
            if (end[0] == ':' && end[1] == ':') {
                in = strndup (start, end - start);
                start = end += 2;
                while (oa_word_char (*end))
                    end++;
            }
            name = strndup (start, end - start);
            const char *value = close && *end != close ? NULL : oa_conf_get (c, in ? in : section, name);
            free (in);
            free (name);
            if (!value || b.n + strlen (value) > 65536) {
                ok_free (&b);
                return NULL;
            }
            ok_put (&b, value, strlen (value));
            from = end + !!close;
        } else
            ok_put (&b, from++, 1);
    }
    ok_put (&b, "", 1);
    return (char *) b.p;
}

static int oa_conf_file (struct oa_conf *c, const char *name, FILE *f, char **section, int depth);

/* .include and .pragma. An included file that is not there is no error. */
static int
oa_conf_order (struct oa_conf *c, char *line, char **section, int depth)
{
    int include = !strncmp (line, ".include", 8);
    char *value = line + (include ? 8 : 7);
    value += strspn (value, " \t");
    if (*value == '=')
        value += 1 + strspn (value + 1, " \t");
    if (!include) {
        if (!strncmp (value, "dollarid:", 9))
            c->dollar = !strcmp (value + 9, "true") || !strcmp (value + 9, "on");
        return 0;
    }
    char *path = oa_conf_expand (c, *section, value), *patterns[2] = { path, NULL };
    struct stat st;
    int status = path ? 0 : -1;
    if (path && !stat (path, &st) && S_ISDIR (st.st_mode)) {
        if (asprintf (&patterns[0], "%s/*.cnf", path) < 0 || asprintf (&patterns[1], "%s/*.conf", path) < 0)
            abort ();
        glob_t found;
        int more = 0;
        for (int i = 0; i < 2; i++)
            more = !glob (patterns[i], more ? GLOB_APPEND : 0, NULL, &found) || more;
        for (size_t i = 0; more && !status && i < found.gl_pathc; i++) {
            FILE *f = fopen (found.gl_pathv[i], "r");
            if (f)
                status = oa_conf_file (c, found.gl_pathv[i], f, section, depth + 1);
        }
        if (more)
            globfree (&found);
        free (patterns[0]);
        free (patterns[1]);
    } else if (path) {
        FILE *f = depth < 8 ? fopen (path, "r") : NULL;
        if (f)
            status = oa_conf_file (c, path, f, section, depth + 1);
    }
    free (path);
    return status;
}

/* Read F, which is closed. */
static int
oa_conf_file (struct oa_conf *c, const char *name, FILE *f, char **section, int depth)
{
    char *part = NULL, *line = NULL;
    size_t room = 0;
    int number = 0, status = 0;
    ssize_t n;
    while (!status && (n = getline (&part, &room, f)) >= 0) {
        number++;
        while (n && (part[n - 1] == '\n' || part[n - 1] == '\r'))
            part[--n] = '\0';
        int slashes = 0;
        while (slashes < n && part[n - 1 - slashes] == '\\')
            slashes++;
        int goes_on = slashes % 2;
        if (goes_on)
            part[--n] = '\0';
        size_t have = line ? strlen (line) : 0;
        line = xrealloc (line, have + n + 1);
        strcpy (line + have, part);
        if (goes_on)
            continue;
        oa_conf_strip (line);
        char *p = line + strspn (line, " \t\r\f\v");
        if (*p == '[') {
            char *start = p + 1 + strspn (p + 1, " \t"), *end = start;
            while (*end && *end != ']' && (oa_name_char (*end) || isblank ((unsigned char) *end)))
                end++;
            if (*end != ']')
                status = -1;
            else {
                while (end > start && isblank ((unsigned char) end[-1]))
                    end--;
                free (*section);
                *section = strndup (start, end - start);
                if (!oa_conf_has (c, *section))
                    oa_conf_set (c, *section, NULL, NULL);
            }
        } else if (!strncmp (p, ".include", 8) || !strncmp (p, ".pragma", 7))
            status = oa_conf_order (c, p, section, depth);
        else if (*p) {
            char *end = p, *key = NULL, *in = NULL;
            while (oa_name_char (*end))
                end++;
            if (end[0] == ':' && end[1] == ':') {
                in = strndup (p, end - p);
                p = end += 2;
                while (oa_name_char (*end))
                    end++;
            }
            key = strndup (p, end - p);
            end += strspn (end, " \t");
            char *value = NULL;
            if (*end == '=')
                value = oa_conf_expand (c, in ? in : *section, end + 1 + strspn (end + 1, " \t"));
            if (value)
                oa_conf_set (c, in ? in : *section, key, value);
            else
                status = -1;
            free (value);
            free (key);
            free (in);
        }
        if (status == -1) {
            fprintf (stderr, "%s: Error on line %d of config file \"%s\"\n", os_prog, number, name);
            status = -2;
        }
        *line = '\0';
    }
    free (part);
    free (line);
    fclose (f);
    return status;
}

static int
oa_conf_load (struct oa_conf *c, const char *name)
{
    memset (c, 0, sizeof *c);
    FILE *f = !strcmp (name, "-") ? bos_own_stdin () : fopen (name, "r");
    if (!f) {
        fprintf (stderr, "Can't open \"%s\" for reading, %s\n", name, strerror (errno));
        return -1;
    }
    char *section = savestring ("default");
    int status = oa_conf_file (c, name, f, &section, 0);
    free (section);
    if (status < 0)
        oa_conf_free (c);
    return status;
}

/* ---- text in the types of ASN.1 ---- */

/* The next character of UTF-8, or -1. */
static long
oa_utf8 (const uint8_t **at, const uint8_t *end)
{
    const uint8_t *p = *at;
    int c = *p++, more = c < 0x80 ? 0 : c >= 0xc2 && c < 0xe0 ? 1 : c >= 0xe0 && c < 0xf0 ? 2 : c >= 0xf0 && c < 0xf5 ? 3 : -1;
    if (more < 0 || end - p < more)
        return -1;
    long value = more ? c & (0x3f >> more) : c;
    for (int i = 0; i < more; i++) {
        if ((*p & 0xc0) != 0x80)
            return -1;
        value = value << 6 | (*p++ & 0x3f);
    }
    if ((more == 2 && value < 0x800) || (more == 3 && (value < 0x10000 || value > 0x10ffff)) || (value >= 0xd800 && value < 0xe000))
        return -1;
    *at = p;
    return value;
}

static void
oa_put_utf8 (struct ok_buf *b, unsigned long c)
{
    uint8_t out[4];
    int n = c < 0x80 ? 1 : c < 0x800 ? 2 : c < 0x10000 ? 3 : 4;
    for (int i = n - 1; i > 0; i--, c >>= 6)
        out[i] = 0x80 | (c & 0x3f);
    out[0] = n == 1 ? c : (0xf00 >> n & 0xff) | c;
    ok_put (b, out, n);
}

static int
oa_printable (unsigned long c)
{
    return c < 128 && c && (isalnum ((int) c) || strchr (" '()+,-./:=?", (int) c));
}

/* Put TEXT, which is Latin-1 or UTF-8, as a string of type TAG. */
static int
oa_put_text (struct ok_buf *b, int tag, const char *text, size_t n, int utf8)
{
    const uint8_t *p = (const uint8_t *) text, *end = p + n;
    size_t start = b->n;
    while (p < end) {
        long c = utf8 ? oa_utf8 (&p, end) : *p++;
        if (c < 0 || (tag == OA_PRINTABLE && !oa_printable (c)) || (tag == OA_IA5 && c > 127) || (tag == OA_T61 && c > 255) ||
            (tag == OA_NUMERIC && c != ' ' && (c < '0' || c > '9')) || (tag == OA_BMP && c > 0xffff)) {
            b->n = start;
            return -1;
        }
        if (tag == OA_UTF8 || tag == OA_VISIBLE || tag == OA_GENERAL)
            oa_put_utf8 (b, c);
        else {
            uint8_t bytes[4] = { c >> 24, c >> 16, c >> 8, c };
            int size = tag == OA_UNIVERSAL ? 4 : tag == OA_BMP ? 2 : 1;
            ok_put (b, bytes + 4 - size, size);
        }
    }
    ok_wrap (b, start, tag);
    return 0;
}

/* Put a whole number, which TEXT gives as decimal or with 0x before. */
static int
oa_put_number (struct ok_buf *b, int tag, const char *text)
{
    mbedtls_mpi x;
    size_t start = b->n;
    int minus = *text == '-', hex, bad;
    text += minus;
    hex = text[0] == '0' && (text[1] == 'x' || text[1] == 'X');
    text += 2 * hex;
    if (!*text || text[strspn (text, hex ? "0123456789abcdefABCDEF" : "0123456789")] || strlen (text) > 2000)
        return -1;
    mbedtls_mpi_init (&x);
    bad = mbedtls_mpi_read_string (&x, hex ? 16 : 10, text);
    if (!bad && minus && mbedtls_mpi_cmp_int (&x, 0)) {
        /* Two's complement: the bits of what is one less, turned over. */
        bad = mbedtls_mpi_sub_int (&x, &x, 1);
        size_t n = mbedtls_mpi_bitlen (&x) / 8 + 1;
        uint8_t *to = ok_room (b, n);
        bad = bad || mbedtls_mpi_write_binary (&x, to, n);
        for (size_t i = 0; !bad && i < n; i++)
            to[i] = ~to[i];
        b->n += bad ? 0 : n;
        if (!bad)
            ok_wrap (b, start, OK_INTEGER);
    } else if (!bad)
        ok_put_mpi (b, &x);
    mbedtls_mpi_free (&x);
    if (!bad)
        b->p[start] = tag;
    return bad ? -1 : 0;
}

/* 1 or 0 for a word that means yes or no, else -1. */
static int
oa_truth (const char *text)
{
    static const char *const words[] = { "TRUE", "true", "Y", "y", "YES", "yes", "FALSE", "false", "N", "n", "NO", "no" };
    for (int i = 0; i < 12; i++)
        if (!strcmp (text, words[i]))
            return i < 6;
    return -1;
}

/* A time as YYMMDDHHMMSSZ, or with four digits of the year. */
static int
oa_time_parse (const uint8_t *p, size_t n, int long_year, struct tm *tm)
{
    int digits[14], count = long_year ? 14 : 12;
    if (n != (size_t) count + 1 || p[count] != 'Z')
        return -1;
    for (int i = 0; i < count; i++) {
        if (p[i] < '0' || p[i] > '9')
            return -1;
        digits[i] = p[i] - '0';
    }
    int *d = digits, year = d[0] * 10 + d[1];
    d += 2;
    if (long_year) {
        year = year * 100 + d[0] * 10 + d[1];
        d += 2;
    } else
        year += year < 50 ? 2000 : 1900;
    static const int days[] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    *tm = (struct tm) { .tm_year = year - 1900, .tm_mon = d[0] * 10 + d[1] - 1, .tm_mday = d[2] * 10 + d[3],
                        .tm_hour = d[4] * 10 + d[5], .tm_min = d[6] * 10 + d[7], .tm_sec = d[8] * 10 + d[9] };
    if (tm->tm_mon < 0 || tm->tm_mon > 11 || tm->tm_hour > 23 || tm->tm_min > 59 || tm->tm_sec > 59)
        return -1;
    int leap = (year % 4 == 0 && year % 100) || year % 400 == 0;
    return tm->tm_mday < 1 || tm->tm_mday > days[tm->tm_mon] + (leap && tm->tm_mon == 1) ? -1 : 0;
}

/* The elements from START on in the order that DER wants for a set. */
static void
oa_sort_set (struct ok_buf *b, size_t start)
{
    struct ok_der rest = { b->p + start, b->n - start }, body, *all = NULL;
    int n = 0;
    while (rest.n) {
        all = xrealloc (all, (n + 1) * sizeof *all);
        if (ok_next (&rest, &body, &all[n]) < 0)
            break;
        n++;
    }
    for (int i = 1; i < n; i++)
        for (int j = i; j > 0; j--) {
            size_t less = all[j].n < all[j - 1].n ? all[j].n : all[j - 1].n;
            int order = memcmp (all[j].p, all[j - 1].p, less);
            if (order > 0 || (!order && all[j].n >= all[j - 1].n))
                break;
            struct ok_der swap = all[j];
            all[j] = all[j - 1];
            all[j - 1] = swap;
        }
    struct ok_buf sorted = { 0 };
    for (int i = 0; i < n; i++)
        ok_put (&sorted, all[i].p, all[i].n);
    if (!rest.n && sorted.n)
        memcpy (b->p + start, sorted.p, sorted.n);
    ok_free (&sorted);
    free (all);
}

/* ---- values described in words ---- */

enum { OA_WRAP_BITS = 256, OA_FORMAT, OA_EXPLICIT, OA_IMPLICIT };

static const struct { const char *name; int tag; } oa_types[] = {
    { "BOOL", OA_BOOLEAN }, { "BOOLEAN", OA_BOOLEAN }, { "NULL", OK_NULL }, { "INT", OK_INTEGER }, { "INTEGER", OK_INTEGER },
    { "ENUM", OA_ENUMERATED }, { "ENUMERATED", OA_ENUMERATED }, { "OID", OK_OID }, { "OBJECT", OK_OID },
    { "UTCTIME", OA_UTCTIME }, { "UTC", OA_UTCTIME }, { "GENERALIZEDTIME", OA_GENTIME }, { "GENTIME", OA_GENTIME },
    { "OCT", OK_OCTETS }, { "OCTETSTRING", OK_OCTETS }, { "BITSTR", OK_BITS }, { "BITSTRING", OK_BITS },
    { "UNIVERSALSTRING", OA_UNIVERSAL }, { "UNIV", OA_UNIVERSAL }, { "IA5", OA_IA5 }, { "IA5STRING", OA_IA5 },
    { "UTF8", OA_UTF8 }, { "UTF8String", OA_UTF8 }, { "BMP", OA_BMP }, { "BMPSTRING", OA_BMP },
    { "VISIBLESTRING", OA_VISIBLE }, { "VISIBLE", OA_VISIBLE }, { "PRINTABLESTRING", OA_PRINTABLE },
    { "PRINTABLE", OA_PRINTABLE }, { "T61", OA_T61 }, { "T61STRING", OA_T61 }, { "TELETEXSTRING", OA_T61 },
    { "GeneralString", OA_GENERAL }, { "GENSTR", OA_GENERAL }, { "NUMERIC", OA_NUMERIC }, { "NUMERICSTRING", OA_NUMERIC },
    { "SEQUENCE", OK_SEQUENCE }, { "SEQ", OK_SEQUENCE }, { "SET", OA_SET }, { NULL, 0 }
}, oa_changes[] = {
    { "EXP", OA_EXPLICIT }, { "EXPLICIT", OA_EXPLICIT }, { "IMP", OA_IMPLICIT }, { "IMPLICIT", OA_IMPLICIT },
    { "BITWRAP", OA_WRAP_BITS }, { "OCTWRAP", OK_OCTETS }, { "SEQWRAP", OK_SEQUENCE }, { "SETWRAP", OA_SET },
    { "FORMAT", OA_FORMAT }, { "FORM", OA_FORMAT }, { NULL, 0 }
};

static int oa_generate (const struct oa_conf *c, const char *text, struct ok_buf *b, int depth);

/* The value of a string in one of the formats. */
static int
oa_generate_bytes (struct ok_buf *b, int tag, const char *value, const char *format)
{
    size_t start = b->n;
    if (!strncmp (format, "HEX", 3)) {
        size_t n;
        uint8_t *bytes = os_hex (value, &n);
        if (!bytes)
            return -1;
        if (tag == OK_BITS)
            ok_put (b, "", 1);
        ok_put (b, bytes, n);
        free (bytes);
    } else if (!strncmp (format, "BITLIST", 7) && tag == OK_BITS) {
        uint8_t bits[130] = { 0 };
        int last = -1;
        while (*value) {
            char *end;
            long bit = strtol (value, &end, 10);
            if (end == value || bit < 0 || bit > 1023 || (*end && *end != ','))
                return -1;
            bits[1 + bit / 8] |= 0x80 >> bit % 8;
            if (bit > last)
                last = bit;
            value = end + (*end == ',');
        }
        if (last < 0)
            return -1;
        bits[0] = 7 - last % 8;
        ok_put (b, bits, 2 + last / 8);
    } else if (!strncmp (format, "ASCII", 5)) {
        if (tag == OK_BITS)
            ok_put (b, "", 1);
        ok_put (b, value, strlen (value));
    } else
        return -1;
    ok_wrap (b, start, tag);
    return 0;
}

static int
oa_generate_section (const struct oa_conf *c, const char *section, struct ok_buf *b, int tag, int depth)
{
    size_t start = b->n;
    if (!c || depth > 20 || !oa_conf_has (c, section))
        return -1;
    for (int i = 0; i < c->n; i++)
        if (c->values[i].name && !strcmp (c->values[i].section, section) &&
            oa_generate (c, c->values[i].value, b, depth + 1) < 0)
            return -1;
    if (tag == OA_SET)
        oa_sort_set (b, start);
    ok_wrap (b, start, tag);
    return 0;
}

static int
oa_generate (const struct oa_conf *c, const char *text, struct ok_buf *b, int depth)
{
    struct { int kind, tag; } outer[20];
    int n_outer = 0, tag = 0;
    const char *value = "", *format = "ASCII";
    size_t start = b->n;
    while (!tag) {
        text += strspn (text, " \t");
        size_t n = strcspn (text, ":,");
        int change = 0;
        for (int i = 0; oa_changes[i].name; i++)
            if (strlen (oa_changes[i].name) == n && !memcmp (oa_changes[i].name, text, n))
                change = oa_changes[i].tag;
        if (!change) {
            for (int i = 0; oa_types[i].name; i++)
                if (strlen (oa_types[i].name) == n && !memcmp (oa_types[i].name, text, n))
                    tag = oa_types[i].tag;
            if (!tag || (text[n] != ':' && (tag != OK_NULL || text[n])))
                return -1;
            value = text + n + (text[n] == ':');
            break;
        }
        const char *argument = text[n] == ':' ? text + n + 1 : "";
        if (change == OA_FORMAT)
            format = argument;
        else {
            if (n_outer == 20)
                return -1;
            outer[n_outer].kind = change;
            if (change == OA_EXPLICIT || change == OA_IMPLICIT) {
                char *end;
                long number = strtol (argument, &end, 10);
                int class = *end == 'U' ? 0 : *end == 'A' ? 0x40 : *end == 'P' ? 0xc0 : 0x80;
                if (end == argument || number < 0 || number > 30)
                    return -1;
                outer[n_outer].tag = class | number;
                if (n_outer && outer[n_outer - 1].kind == OA_IMPLICIT)
                    return -1;
            }
            n_outer++;
        }
        text += strcspn (text, ",");
        if (!*text++)
            return -1;
    }
    int status = 0, truth;
    struct tm tm;
    size_t n = strlen (value);
    switch (tag) {
    case OA_BOOLEAN:
        if ((truth = oa_truth (value)) < 0)
            return -1;
        ok_put_tlv (b, tag, truth ? "\xff" : "", 1);
        break;
    case OK_NULL:
        if (n)
            return -1;
        ok_put_tlv (b, tag, "", 0);
        break;
    case OK_INTEGER:
    case OA_ENUMERATED:
        status = oa_put_number (b, tag, value);
        break;
    case OK_OID:
        status = oa_oid_bytes (value, b);
        if (!status)
            ok_wrap (b, start, tag);
        break;
    case OA_UTCTIME:
    case OA_GENTIME:
        if (oa_time_parse ((const uint8_t *) value, n, tag == OA_GENTIME, &tm) < 0)
            return -1;
        ok_put_tlv (b, tag, value, n);
        break;
    case OK_OCTETS:
    case OK_BITS:
        status = oa_generate_bytes (b, tag, value, format);
        break;
    case OK_SEQUENCE:
    case OA_SET:
        status = oa_generate_section (c, value, b, tag, depth);
        break;
    default:
        if (strncmp (format, "ASCII", 5) && strncmp (format, "UTF8", 4))
            return -1;
        status = oa_put_text (b, tag, value, n, !strncmp (format, "UTF8", 4));
    }
    for (int i = n_outer; !status && i-- > 0;) {
        if (outer[i].kind == OA_IMPLICIT) {
            b->p[start] = outer[i].tag | (b->p[start] & 0x20);
            continue;
        }
        if (outer[i].kind == OA_WRAP_BITS) {
            ok_room (b, 1);
            memmove (b->p + start + 1, b->p + start, b->n++ - start);
            b->p[start] = 0;
        }
        ok_wrap (b, start, outer[i].kind == OA_EXPLICIT ? outer[i].tag | 0x20 : outer[i].kind == OA_WRAP_BITS ? OK_BITS : outer[i].kind);
    }
    return status;
}

/* ---- asn1parse ---- */

struct oa_view { const uint8_t *base; int indent; long dump; };     /* DUMP: -1 for all, 0 for none */

static void
oa_show_hex (const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        fprintf (os_out, "%02X", p[i]);
}

/* A whole number with its sign, or -1 when it is not well formed. */
static int
oa_show_number (const uint8_t *p, size_t n)
{
    if (!n || (n > 1 && ((!p[0] && !(p[1] & 0x80)) || (p[0] == 0xff && p[1] & 0x80))))
        return -1;
    int minus = p[0] >> 7;
    struct ok_buf b = { 0 };
    ok_put (&b, p, n);
    for (size_t i = n, carry = 1; minus && i-- > 0;) {
        carry += (uint8_t) ~b.p[i];
        b.p[i] = carry;
        carry >>= 8;
    }
    size_t skip = 0;
    while (skip + 1 < n && !b.p[skip])
        skip++;
    if (minus)
        fputc ('-', os_out);
    oa_show_hex (b.p + skip, n - skip);
    ok_free (&b);
    return 0;
}

static void
oa_parse_value (const struct oa_view *v, int tag, const uint8_t *p, size_t n)
{
    char name[300];
    const char *shown;
    int plain = 1;
    switch (tag) {
    case OA_PRINTABLE: case OA_T61: case OA_IA5: case OA_VISIBLE: case OA_NUMERIC: case OA_UTF8: case OA_UTCTIME: case OA_GENTIME:
        fputc (':', os_out);
        fwrite (p, 1, n, os_out);
        break;
    case OK_OID:
        shown = oa_object ((struct ok_der) { p, n }, OA_FULL, name, sizeof name);
        fprintf (os_out, ":%s", shown ? shown : "BAD OBJECT:[");
        if (!shown) {
            oa_show_hex (p, n);
            fputc (']', os_out);
        }
        break;
    case OA_BOOLEAN:
        if (n == 1)
            fprintf (os_out, ":%u", p[0]);
        else {
            fputs (":BAD BOOLEAN:", os_out);
            if (n)
                fprintf (os_out, "%u:", p[0]);
            fputc ('[', os_out);
            oa_show_hex (p, n);
            fputc (']', os_out);
        }
        break;
    case OK_INTEGER: case OA_ENUMERATED:
        fputc (':', os_out);
        if (oa_show_number (p, n) < 0) {
            fprintf (os_out, "BAD %s:[", tag == OK_INTEGER ? "INTEGER" : "ENUMERATED");
            oa_show_hex (p, n);
            fputc (']', os_out);
        }
        break;
    default:
        for (size_t i = 0; i < n; i++)
            plain &= tag == OK_OCTETS && ((p[i] >= ' ' && p[i] <= '~') || p[i] == '\n' || p[i] == '\r' || p[i] == '\t');
        if (!n)
            break;
        if (plain) {
            fputc (':', os_out);
            fwrite (p, 1, n, os_out);
        } else if (v->dump && tag >= 0 && tag != OA_BMP) {
            fputc ('\n', os_out);
            ok_dump (p, v->dump < 0 || (size_t) v->dump > n ? n : (size_t) v->dump, 6);
            return;
        } else if (tag == OK_OCTETS) {
            fputs ("[HEX DUMP]:", os_out);
            oa_show_hex (p, n);
        }
    }
    fputc ('\n', os_out);
}

/* Show the elements in P up to END. Returns where it stopped, or NULL after an
   error. OPEN means that a mark ends the elements. */
static const uint8_t *
oa_parse (const struct oa_view *v, const uint8_t *p, const uint8_t *end, int depth, int open)
{
    static const char *const names[] = { "EOC", "BOOLEAN", "INTEGER", "BIT STRING", "OCTET STRING", "NULL", "OBJECT",
        "OBJECT DESCRIPTOR", "EXTERNAL", "REAL", "ENUMERATED", "<ASN1 11>", "UTF8STRING", "<ASN1 13>", "<ASN1 14>", "<ASN1 15>",
        "SEQUENCE", "SET", "NUMERICSTRING", "PRINTABLESTRING", "T61STRING", "VIDEOTEXSTRING", "IA5STRING", "UTCTIME",
        "GENERALIZEDTIME", "GRAPHICSTRING", "VISIBLESTRING", "GENERALSTRING", "UNIVERSALSTRING", "<ASN1 29>", "BMPSTRING" };
    if (depth > 128) {
        fputs ("BAD RECURSION DEPTH\n", os_out);
        return NULL;
    }
    while (p < end) {
        const uint8_t *start = p;
        int first = *p++, made = first & 0x20, class = first & 0xc0, endless = 0;
        unsigned long tag = first & 0x1f, n = 0;
        if (tag == 0x1f) {
            tag = 0;
            do {
                if (p >= end || tag >> 24)
                    goto bad;
                tag = tag << 7 | (*p & 0x7f);
            } while (*p++ & 0x80);
        }
        if (p >= end)
            goto bad;
        n = *p++;
        if (n == 0x80) {
            if (!made)
                goto bad;
            endless = 1;
            n = 0;
        } else if (n & 0x80) {
            int more = n & 0x7f;
            n = 0;
            while (more--) {
                if (p >= end || n > (0xffffffffUL >> 8))
                    goto bad;
                n = n << 8 | *p++;
            }
        }
        if (n > (size_t) (end - p))
            goto bad;
        fprintf (os_out, "%5ld:d=%-2d hl=%ld ", (long) (start - v->base), depth, (long) (p - start));
        if (endless)
            fputs ("l=inf  ", os_out);
        else
            fprintf (os_out, "l=%4lu ", n);
        char kind[40];
        if (class)
            snprintf (kind, sizeof kind, "%s [ %lu ]", class == 0x40 ? "appl" : class == 0x80 ? "cont" : "priv", tag);
        else if (tag > 30)
            snprintf (kind, sizeof kind, "<ASN1 %lu>", tag);
        else
            snprintf (kind, sizeof kind, "%s", names[tag]);
        fprintf (os_out, "%s%*s%-18s", made ? "cons: " : "prim: ", v->indent ? depth : 0, "", kind);
        if (made) {
            fputc ('\n', os_out);
            p = oa_parse (v, p, endless ? end : p + n, depth + 1, endless);
            if (!p)
                return NULL;
            continue;
        }
        oa_parse_value (v, class ? -1 : (int) tag, p, n);
        p += n;
        if (open && !class && !tag && !n)
            return p;
    }
    return p;                           /* the mark at the end may be missing */
bad:
    fputs ("Error in encoding\n", os_out);
    return NULL;
}

enum { OY_IN = 10, OY_B64, OY_INFORM, OY_OUT, OY_NOOUT, OY_OFFSET, OY_LENGTH, OY_STRPARSE, OY_GENSTR, OY_GENCONF, OY_STRICT, OY_ITEM,
       OY_INDENT, OY_DUMP, OY_LIMIT, OY_OID };

static const struct os_option oa_options[] = {
    { "in", OY_IN, 's', "Read the data from this file" },
    { "inform", OY_INFORM, 'f', "Form of the input: PEM or DER" },
    { "out", OY_OUT, 's', "Write the data as DER to this file" },
    { "noout", OY_NOOUT, 0, "Do not show the elements" },
    { "offset", OY_OFFSET, 'p', "Start at this byte" },
    { "length", OY_LENGTH, 'p', "Read only so many bytes" },
    { "strparse", OY_STRPARSE, 'p', "Look into the element at this byte; may be given again" },
    { "genstr", OY_GENSTR, 's', "Make the data from this description" },
    { "genconf", OY_GENCONF, 's', "Make the data from the value asn1 in this file" },
    { "oid", OY_OID, 's', "Read more names of objects from this file" },
    { "strictpem", OY_STRICT, 0, "Take PEM input only" },
    { "i", OY_INDENT, 0, "Indent by the depth" },
    { "dump", OY_DUMP, 0, "Dump data of unknown kind" },
    { "dlimit", OY_LIMIT, 'p', "Dump only so many bytes of each element" },
    { "item", OY_ITEM, 's', NULL },
    { NULL, 0, 0, NULL }
};

/* Lines with a number, a short and a long name. */
static int
oa_read_names (const char *name)
{
    if (os_open_in (name) < 0)
        return -1;
    char line[1024];
    while (fgets (line, sizeof line, os_in)) {
        char *oid = strtok (line, " \t\r\n"), *brief = strtok (NULL, " \t\r\n"), *full = strtok (NULL, "\r\n");
        if (oid && brief)
            oa_add_name (oid, brief, full);
    }
    if (os_in != stdin)
        fclose (os_in);
    return 0;
}

static int
os_asn1parse (void)
{
    const char *in = NULL, *out = NULL, *text = NULL, *conf_name = NULL, *item = NULL, *names = NULL;
    int option, form = OF_PEM, noout = 0, n_inner = 0, status = 1;
    long offset = 0, length = 0;
    struct { const char *text; long at; } inner[64];
    struct oa_view view = { 0 };
    struct oa_conf conf = { 0 };
    struct ok_buf data = { 0 }, text_in = { 0 };
    while ((option = os_next (oa_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (oa_options, "", "Show the elements of ASN.1 data.");
        case OY_IN: in = os_opt.arg; break;
        case OY_INFORM: form = *os_opt.arg == 'b' || *os_opt.arg == 'B' ? OY_B64 : os_opt.number; break;
        case OY_OUT: out = os_opt.arg; break;
        case OY_NOOUT: noout = 1; break;
        case OY_OFFSET: offset = os_opt.number; break;
        case OY_LENGTH: length = os_opt.number; break;
        case OY_STRPARSE:
            if (n_inner < 64) {
                inner[n_inner].text = os_opt.arg;
                inner[n_inner++].at = os_opt.number;
            }
            break;
        case OY_GENSTR: text = os_opt.arg; break;
        case OY_GENCONF: conf_name = os_opt.arg; break;
        case OY_OID: names = os_opt.arg; break;
        case OY_INDENT: view.indent = 1; break;
        case OY_DUMP: view.dump = -1; break;
        case OY_LIMIT: view.dump = os_opt.number; break;
        case OY_ITEM: item = os_opt.arg; break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (item) {
        fprintf (stderr, "%s: -item is not supported\n", os_prog);
        return 1;
    }
    if (names && oa_read_names (names) < 0)
        return 1;
    if (os_open_in (in) < 0)
        return 1;
    FILE *der = NULL;
    if (out && !(der = fopen (out, "wb"))) {
        fprintf (stderr, "Can't open \"%s\" for writing, %s\n", out, strerror (errno));
        goto out;
    }
    os_out = stdout;
    if (text || conf_name) {
        if (conf_name && oa_conf_load (&conf, conf_name) < 0)
            goto out;
        if (!text && !(text = oa_conf_get (&conf, "default", "asn1"))) {
            fprintf (stderr, "Can't find 'asn1' in '%s'\n", conf_name);
            goto out;
        }
        if (oa_generate (&conf, text, &data, 0) < 0)
            goto out;
    } else if (form == OY_B64) {
        uint8_t part[4096];
        size_t n;
        memset (&os_from, 0, sizeof os_from);
        os_from.decode = 1;
        while ((n = os_read (part, sizeof part)) > 0)
            ok_put (&data, part, n);
    } else if (ok_read_all (os_in, form == OF_PEM ? &text_in : &data) < 0)
        goto out;
    else if (form == OF_PEM) {
        const char *at = (char *) text_in.p;
        struct ok_block block;
        int found = ok_next_pem (&at, at + text_in.n, &block);
        data = block.der;
        if (found <= 0) {
            fputs ("Error reading PEM file\n", stderr);
            goto out;
        }
    }
    struct ok_der all = { data.p, data.n };
    for (int i = 0; i < n_inner; i++) {
        struct ok_der rest, body, whole;
        if ((size_t) inner[i].at >= all.n) {
            fprintf (stderr, "'%s' is out of range\n", inner[i].text);
            continue;
        }
        rest = (struct ok_der) { all.p + inner[i].at, all.n - inner[i].at };
        int tag = ok_next (&rest, &body, &whole);
        if (tag < 0) {
            fputs ("Error parsing structure\n", stderr);
            goto out;
        }
        if (tag == OK_OID || tag == OA_BOOLEAN || tag == OK_NULL) {
            fprintf (stderr, "Can't parse %s type\n", tag == OK_OID ? "OBJECT" : tag == OK_NULL ? "NULL" : "BOOLEAN");
            goto out;
        }
        if (tag == OK_BITS && body.n)
            body.p++, body.n--;
        all = tag & 0xe0 ? whole : body;
    }
    if ((size_t) offset >= all.n && (offset || !all.n)) {
        fputs ("Error: offset out of range\n", stderr);
        goto out;
    }
    all.p += offset;
    all.n -= offset;
    if (length && (size_t) length < all.n)
        all.n = length;
    if (der)
        fwrite (all.p, 1, all.n, der);
    view.base = all.p;
    status = !noout && !oa_parse (&view, all.p, all.p + all.n, 0, 0);
out:
    if (der && fclose (der)) {
        fputs ("Error writing output\n", stderr);
        status = 1;
    }
    oa_conf_free (&conf);
    ok_free (&data);
    ok_free (&text_in);
    return status;
}

#endif
