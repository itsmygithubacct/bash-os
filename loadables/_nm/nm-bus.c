/* SPDX-License-Identifier: MIT */
/* D-Bus messages, written from the public D-Bus specification. */
#include "nm-bus.h"
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NB_LITTLE (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)

static size_t
nb_width (char type)
{
    switch (type) {
    case 'n': case 'q': return 2;
    case 'b': case 'i': case 'u': case 'h': case 's': case 'o': case 'a': return 4;
    case 'x': case 't': case 'd': case '(': case '{': return 8;
    default: return 1;
    }
}

/* Writer */

static void *
nb_room (struct nb_out *o, size_t n)
{
    if (n > o->cap - o->n) {
        size_t cap = o->cap ? o->cap : 128;
        while (cap - o->n < n) { if (cap > SIZE_MAX / 2) abort (); cap *= 2; }
        if (!(o->d = realloc (o->d, cap))) abort ();
        o->cap = cap;
    }
    o->n += n;
    return o->d + o->n - n;
}

void
nb_align (struct nb_out *o, size_t to)
{
    size_t pad = -o->n & (to - 1);
    if (pad) memset (nb_room (o, pad), 0, pad);
}

static void
nb_number (struct nb_out *o, const void *v, size_t n)
{
    nb_align (o, n);
    memcpy (nb_room (o, n), v, n);
}

void nb_u8 (struct nb_out *o, uint8_t v) { nb_number (o, &v, 1); }
void nb_u16 (struct nb_out *o, uint16_t v) { nb_number (o, &v, 2); }
void nb_u32 (struct nb_out *o, uint32_t v) { nb_number (o, &v, 4); }
void nb_u64 (struct nb_out *o, uint64_t v) { nb_number (o, &v, 8); }
void nb_double (struct nb_out *o, double v) { nb_number (o, &v, 8); }

void
nb_text (struct nb_out *o, const char *s)
{
    size_t n = strlen (s);
    nb_u32 (o, n);
    memcpy (nb_room (o, n + 1), s, n + 1);
}

void
nb_sig (struct nb_out *o, const char *s)
{
    size_t n = strlen (s);
    if (n > 255) abort ();
    nb_u8 (o, n);
    memcpy (nb_room (o, n + 1), s, n + 1);
}

/* The length does not count the padding before the first element, so the mark is
   the place of the elements; the length stands before that padding. */
size_t
nb_array (struct nb_out *o, char first)
{
    size_t at;
    nb_u32 (o, 0);
    at = o->n;
    nb_align (o, nb_width (first));
    return o->n << 3 | (o->n - at);
}

void
nb_end (struct nb_out *o, size_t mark)
{
    size_t start = mark >> 3;
    uint32_t n = o->n - start;
    memcpy (o->d + start - (mark & 7) - 4, &n, 4);
}

/* Reader */

static const unsigned char *
nb_take (struct nb_in *i, size_t n)
{
    static const unsigned char none[8];
    if (i->bad || n > i->n - i->at) { i->bad = 1; return NULL; }
    if (!n) return none;
    i->at += n;
    return i->d + i->at - n;
}

void
nb_get_align (struct nb_in *i, size_t to)
{
    size_t pad = -i->at & (to - 1);
    const unsigned char *p = nb_take (i, pad);
    while (p && pad) if (p[--pad]) { i->bad = 1; return; }
}

static uint64_t
nb_get (struct nb_in *i, size_t n)
{
    const unsigned char *p;
    uint64_t v = 0;
    nb_get_align (i, n);
    if (!(p = nb_take (i, n))) return 0;
    for (size_t k = 0; k < n; k++) v = v << 8 | p[NB_LITTLE != i->swap ? n - 1 - k : k];
    return v;
}

uint8_t nb_get_u8 (struct nb_in *i) { return nb_get (i, 1); }
uint16_t nb_get_u16 (struct nb_in *i) { return nb_get (i, 2); }
uint32_t nb_get_u32 (struct nb_in *i) { return nb_get (i, 4); }
uint64_t nb_get_u64 (struct nb_in *i) { return nb_get (i, 8); }
double nb_get_double (struct nb_in *i) { uint64_t v = nb_get (i, 8); double d; memcpy (&d, &v, 8); return d; }

static const char *
nb_chars (struct nb_in *i, size_t n)
{
    const unsigned char *p = n < i->n ? nb_take (i, n + 1) : NULL;
    if (!p || p[n] || memchr (p, 0, n)) { i->bad = 1; return ""; }
    return (const char *) p;
}

const char *
nb_get_text (struct nb_in *i)
{
    size_t n = nb_get_u32 (i);
    const char *s = nb_chars (i, n);
    if (!i->bad && !nb_utf8_ok (s, n)) i->bad = 1;
    return i->bad ? "" : s;
}

const char *
nb_get_sig (struct nb_in *i)
{
    const char *s = nb_chars (i, nb_get_u8 (i));
    if (!i->bad && !nb_sig_ok (s)) i->bad = 1;
    return i->bad ? "" : s;
}

size_t
nb_get_array (struct nb_in *i, char first)
{
    size_t n = nb_get_u32 (i);
    nb_get_align (i, nb_width (first));
    if (i->bad || n > NB_MAX_ARRAY || n > i->n - i->at) { i->bad = 1; return i->at; }
    return i->at + n;
}

/* Signatures and names */

static size_t
nb_type (const char *s, int arrays, int structs)
{
    size_t n = 1, k;
    if (!*s) return 0;
    if (strchr ("ybnqiuxtdhsogv", *s)) return 1;
    if (*s == 'a') {
        if (arrays == 32) return 0;
        if (s[1] != '{') return (k = nb_type (s + 1, arrays + 1, structs)) ? k + 1 : 0;
        if (structs == 32 || !s[2] || !strchr ("ybnqiuxtdhsog", s[2])) return 0;
        if (!(k = nb_type (s + 3, arrays + 1, structs + 1)) || s[3 + k] != '}') return 0;
        return k + 4;
    }
    if (*s != '(' || structs == 32 || s[1] == ')') return 0;
    while (s[n] != ')') {
        if (!(k = nb_type (s + n, arrays, structs + 1))) return 0;
        n += k;
    }
    return n + 1;
}

size_t nb_type_length (const char *s) { return nb_type (s, 0, 0); }

int
nb_sig_ok (const char *s)
{
    if (strlen (s) > 255) return 0;
    for (size_t k; *s; s += k) if (!(k = nb_type_length (s))) return 0;
    return 1;
}

int
nb_utf8_ok (const char *t, size_t n)
{
    const unsigned char *s = (const unsigned char *) t, *e = s + n;
    while (s < e) {
        unsigned c = *s++, more = c < 0x80 ? 0 : c >= 0xc2 && c < 0xe0 ? 1 : c >= 0xe0 && c < 0xf0 ? 2 : c >= 0xf0 && c < 0xf5 ? 3 : 4;
        uint32_t v = c & (0x3f >> more);
        if (more == 4 || (size_t) (e - s) < more) return 0;
        for (unsigned k = 0; k < more; k++, s++) { if ((*s & 0xc0) != 0x80) return 0; v = v << 6 | (*s & 0x3f); }
        if ((more == 2 && (v < 0x800 || (v >= 0xd800 && v < 0xe000))) || (more == 3 && (v < 0x10000 || v > 0x10ffff))) return 0;
    }
    return 1;
}

static int
nb_letter (char c, int digit)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (digit && c >= '0' && c <= '9');
}

int
nb_path_ok (const char *s)
{
    if (*s != '/') return 0;
    if (!s[1]) return 1;
    for (; *s; ) {
        if (*s++ != '/' || !nb_letter (*s, 1)) return 0;
        while (nb_letter (*s, 1)) s++;
    }
    return 1;
}

/* Words with dots between them, 255 characters, at least LEAST words. */
static int
nb_dotted (const char *s, int digit, int dash, int least)
{
    int words = 0;
    if (strlen (s) > 255) return 0;
    for (;; s++) {
        if (!nb_letter (*s, digit) && !(dash && *s == '-')) return 0;
        while (nb_letter (*s, 1) || (dash && *s == '-')) s++;
        words++;
        if (!*s) return words >= least;
        if (*s != '.') return 0;
    }
}

int nb_interface_ok (const char *s) { return nb_dotted (s, 0, 0, 2); }
int nb_name_ok (const char *s) { return *s == ':' ? strlen (s) < 256 && nb_dotted (s + 1, 1, 1, 1) : nb_dotted (s, 0, 1, 2); }

int
nb_member_ok (const char *s)
{
    size_t n = 0;
    if (!nb_letter (*s, 0)) return 0;
    while (nb_letter (s[n], 1)) n++;
    return !s[n] && n < 256;
}

/* Values of a signature: checked, and written to O when there is one. */
static void
nb_walk (struct nb_in *i, struct nb_out *o, const char *s, const char *end, int depth)
{
    while (s < end && !i->bad) {
        size_t k = nb_type_length (*s == '{' ? "y" : s);
        char type = *s;
        if (!k || depth > 64) { i->bad = 1; return; }
        switch (type) {
        case 'y': { uint8_t v = nb_get_u8 (i); if (o) nb_u8 (o, v); break; }
        case 'n': case 'q': { uint16_t v = nb_get_u16 (i); if (o) nb_u16 (o, v); break; }
        case 'b': case 'i': case 'u': case 'h': {
            uint32_t v = nb_get_u32 (i);
            if (type == 'b' && v > 1) i->bad = 1;
            if (o) nb_u32 (o, v);
            break;
        }
        case 'x': case 't': case 'd': { uint64_t v = nb_get_u64 (i); if (o) nb_u64 (o, v); break; }
        case 's': case 'o': {
            const char *v = nb_get_text (i);
            if (type == 'o' && !nb_path_ok (v)) i->bad = 1;
            if (o) nb_text (o, v);
            break;
        }
        case 'g': { const char *v = nb_get_sig (i); if (o) nb_sig (o, v); break; }
        case 'v': {
            const char *v = nb_get_sig (i);
            if (i->bad || !*v || v[nb_type_length (v)]) { i->bad = 1; return; }
            if (o) nb_sig (o, v);
            nb_walk (i, o, v, v + strlen (v), depth + 1);
            break;
        }
        case 'a': {
            size_t stop = nb_get_array (i, s[1]), mark = o ? nb_array (o, s[1]) : 0, all = i->n;
            if (i->bad) return;
            i->n = stop;
            while (i->at < stop && !i->bad) {
                if (s[1] == '{') {
                    nb_get_align (i, 8);
                    if (o) nb_align (o, 8);
                    nb_walk (i, o, s + 2, s + k - 1, depth + 2);
                } else nb_walk (i, o, s + 1, s + k, depth + 1);
            }
            i->n = all;
            if (o) nb_end (o, mark);
            break;
        }
        case '(':
            nb_get_align (i, 8);
            if (o) nb_align (o, 8);
            nb_walk (i, o, s + 1, s + k - 1, depth + 1);
            break;
        }
        s += k;
    }
}

void nb_skip (struct nb_in *i, const char *sig) { nb_walk (i, NULL, sig, sig + strlen (sig), 0); }
void nb_copy (struct nb_in *i, struct nb_out *o, const char *sig) { nb_walk (i, o, sig, sig + strlen (sig), 0); }

/* Messages */

struct nb_msg *
nb_new (int type)
{
    struct nb_msg *m = calloc (1, sizeof *m);
    if (!m) abort ();
    m->type = type;
    return m;
}

void
nb_free (struct nb_msg *m)
{
    if (!m) return;
    for (uint32_t i = 0; i < m->nfds && i < NB_MAX_FDS; i++) if (m->fd[i] > 0) close (m->fd[i]);
    free (m->path); free (m->interface); free (m->member); free (m->error);
    free (m->destination); free (m->sender); free (m->sig); free (m->body.d);
    free (m);
}

void
nb_set (char **field, const char *value)
{
    char *v = value ? strdup (value) : NULL;
    if (value && !v) abort ();
    free (*field);
    *field = v;
}

struct nb_in
nb_read (const struct nb_msg *m)
{
    return (struct nb_in) { m->body.d, m->body.n, 0, 0, 0 };
}

static void
nb_field (struct nb_out *o, int code, char type, const char *text, uint32_t number)
{
    if (type != 'u' && (!text || !*text)) return;
    if (type == 'u' && !number) return;
    nb_align (o, 8);
    nb_u8 (o, code);
    nb_sig (o, (char[]) { type, 0 });
    if (type == 'u') nb_u32 (o, number);
    else if (type == 'g') nb_sig (o, text);
    else nb_text (o, text);
}

void
nb_encode (const struct nb_msg *m, struct nb_out *o)
{
    size_t mark;
    o->n = 0;
    nb_u8 (o, NB_LITTLE ? 'l' : 'B');
    nb_u8 (o, m->type);
    nb_u8 (o, m->flags);
    nb_u8 (o, 1);
    nb_u32 (o, m->body.n);
    nb_u32 (o, m->serial);
    mark = nb_array (o, '(');
    nb_field (o, 1, 'o', m->path, 0);
    nb_field (o, 2, 's', m->interface, 0);
    nb_field (o, 3, 's', m->member, 0);
    nb_field (o, 4, 's', m->error, 0);
    nb_field (o, 5, 'u', NULL, m->reply_to);
    nb_field (o, 6, 's', m->destination, 0);
    nb_field (o, 7, 's', m->sender, 0);
    nb_field (o, 8, 'g', m->sig, 0);
    nb_field (o, 9, 'u', NULL, m->nfds);
    nb_end (o, mark);
    nb_align (o, 8);
    if (m->body.n) memcpy (nb_room (o, m->body.n), m->body.d, m->body.n);
}

long long
nb_length (const unsigned char *d, size_t n)
{
    struct nb_in i = { d, 16, 4, 0, 0 };
    uint64_t body, fields;
    if (n && *d != 'l' && *d != 'B') return -1;
    if (n < 16) return 0;
    if (d[3] != 1) return -1;
    i.swap = (*d == 'l') != NB_LITTLE;
    body = nb_get_u32 (&i);
    nb_get_u32 (&i);
    fields = nb_get_u32 (&i);
    if (fields > NB_MAX_ARRAY || 16 + ((fields + 7) & ~7ull) + body > NB_MAX_MESSAGE) return -1;
    return 16 + ((fields + 7) & ~7ull) + body;
}

struct nb_msg *
nb_decode (const unsigned char *d, size_t n)
{
    struct nb_in i = { d, n, 4, 0, 0 };
    struct nb_msg *m;
    size_t stop;
    uint32_t body;

    if (nb_length (d, n) != (long long) n || !n) return NULL;
    m = nb_new (d[1]);
    m->flags = d[2];
    i.swap = (*d == 'l') != NB_LITTLE;
    body = nb_get_u32 (&i);
    m->serial = nb_get_u32 (&i);
    stop = nb_get_array (&i, '(');
    if (!m->type || !m->serial) i.bad = 1;
    while (i.at < stop && !i.bad) {
        static const char types[] = " osssussgu";
        char **const text[] = { NULL, &m->path, &m->interface, &m->member, &m->error, NULL, &m->destination, &m->sender, &m->sig };
        int code;
        const char *type;
        nb_get_align (&i, 8);
        code = nb_get_u8 (&i);
        type = nb_get_sig (&i);
        if (i.bad || !code || !*type || type[nb_type_length (type)]) { i.bad = 1; break; }
        if (code > 9) { nb_skip (&i, type); continue; }
        if (type[0] != types[code] || type[1]) { i.bad = 1; break; }
        if (type[0] == 'u') {
            uint32_t v = nb_get_u32 (&i), *to = code == 5 ? &m->reply_to : &m->nfds;
            if (*to || (code == 5 && !v)) i.bad = 1;
            *to = v;
        } else {
            const char *v = type[0] == 'g' ? nb_get_sig (&i) : nb_get_text (&i);
            if (i.bad || *text[code] || (code == 1 && !nb_path_ok (v)) || ((code == 2 || code == 4) && !nb_interface_ok (v))
                || (code == 3 && !nb_member_ok (v)) || ((code == 6 || code == 7) && !nb_name_ok (v))) { i.bad = 1; break; }
            nb_set (text[code], v);
        }
    }
    if (i.at != stop) i.bad = 1;
    nb_get_align (&i, 8);
    if ((m->type == NB_CALL && (!m->path || !m->member)) || (m->type == NB_SIGNAL && (!m->path || !m->member || !m->interface))
        || (m->type == NB_ERROR && (!m->error || !m->reply_to)) || (m->type == NB_RETURN && !m->reply_to)
        || m->nfds > NB_MAX_FDS || (body && !m->sig)) i.bad = 1;
    if (!i.bad) {
        struct nb_in b = { d + i.at, body, 0, i.swap, 0 };
        nb_copy (&b, &m->body, m->sig ? m->sig : "");
        if (b.bad || b.at != b.n) i.bad = 1;
    }
    if (!i.bad) return m;
    m->nfds = 0;
    nb_free (m);
    return NULL;
}
