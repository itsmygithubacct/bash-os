/* SPDX-License-Identifier: MIT */
/* The connection in memory, and the text helpers. See nm-conn.h. */
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/random.h>
#include "nm-conn.h"
#include "nm-table.h"

static void *
nm_need (void *p)
{
    if (!p) { fputs ("nmcli: out of memory\n", stderr); abort (); }
    return p;
}
static char *nm_dup (const char *s) { return nm_need (strdup (s)); }

const struct nm_section *nm_section_at (size_t i) { return i < NM_SECTIONS ? &nm_sections[i] : NULL; }

const struct nm_section *
nm_section_named (const char *name)
{
    for (size_t i = 0; i < NM_SECTIONS; i++)
        if (!strcmp (name, nm_sections[i].name) || !strcmp (name, nm_sections[i].file)
            || (nm_sections[i].alias && !strcmp (name, nm_sections[i].alias))) return &nm_sections[i];
    return NULL;
}

const struct nm_prop *
nm_prop_named (const struct nm_section *s, const char *name)
{
    for (int i = 0; i < s->count; i++) if (!strcmp (name, s->prop[i].name)) return &s->prop[i];
    return NULL;
}

struct nm_conn *nm_conn_new (void) { return nm_need (calloc (1, sizeof (struct nm_conn))); }

static void
nm_value_empty (struct nm_value *v)
{
    for (size_t i = 0; i < v->n; i++) { free (v->item[i]); free (v->key[i]); }
    free (v->item); free (v->key);
    v->item = v->key = NULL; v->n = 0;
}

static void
nm_setting_empty (struct nm_setting *s)
{
    for (size_t i = 0; i < s->n; i++) nm_value_empty (&s->value[i]);
    free (s->value);
    s->value = NULL; s->n = 0;
}

void
nm_conn_free (struct nm_conn *c)
{
    if (!c) return;
    for (size_t i = 0; i < c->n; i++) nm_setting_empty (&c->setting[i]);
    nm_peers_free (c);
    free (c->setting); free (c);
}

void
nm_peers_free (struct nm_conn *c)
{
    for (size_t i = 0; i < c->npeers; i++) {
        struct nm_peer *p = &c->peer[i];
        for (size_t k = 0; k < p->nallowed; k++) free (p->allowed[k]);
        free (p->allowed); free (p->key); free (p->endpoint); free (p->keepalive); free (p->psk); free (p->psk_flags);
    }
    free (c->peer);
    c->peer = NULL; c->npeers = 0;
}

struct nm_setting *
nm_setting_get (const struct nm_conn *c, const char *section)
{
    for (size_t i = 0; i < c->n; i++) if (!strcmp (c->setting[i].section->name, section)) return &c->setting[i];
    return NULL;
}

/* Settings are kept in the order of the table, which is that of a file. */
struct nm_setting *
nm_setting_add (struct nm_conn *c, const struct nm_section *section)
{
    size_t i;

    for (i = 0; i < c->n && c->setting[i].section < section; i++) ;
    if (i < c->n && c->setting[i].section == section) return &c->setting[i];
    c->setting = nm_need (realloc (c->setting, (c->n + 1) * sizeof *c->setting));
    memmove (&c->setting[i + 1], &c->setting[i], (c->n++ - i) * sizeof *c->setting);
    c->setting[i] = (struct nm_setting) { section, NULL, 0 };
    return &c->setting[i];
}

void
nm_setting_remove (struct nm_conn *c, const char *section)
{
    struct nm_setting *s = nm_setting_get (c, section);

    if (!s) return;
    nm_setting_empty (s);
    memmove (s, s + 1, (--c->n - (s - c->setting)) * sizeof *s);
}

static struct nm_value *
nm_value_in (const struct nm_setting *s, const struct nm_prop *p)
{
    for (size_t i = 0; s && i < s->n; i++) if (s->value[i].prop == p) return &s->value[i];
    return NULL;
}

struct nm_value *
nm_value_get (const struct nm_conn *c, const char *section, const char *prop)
{
    struct nm_setting *s = nm_setting_get (c, section);
    return s ? nm_value_in (s, nm_prop_named (s->section, prop)) : NULL;
}

struct nm_value *
nm_value_make (struct nm_setting *s, const struct nm_prop *p)
{
    struct nm_value *v = nm_value_in (s, p);

    if (v) { nm_value_empty (v); return v; }
    s->value = nm_need (realloc (s->value, (s->n + 1) * sizeof *s->value));
    v = &s->value[s->n++];
    *v = (struct nm_value) { p, NULL, NULL, 0 };
    return v;
}

void
nm_value_clear (struct nm_setting *s, const struct nm_prop *p)
{
    struct nm_value *v = nm_value_in (s, p);

    if (!v) return;
    nm_value_empty (v);
    memmove (v, v + 1, (--s->n - (v - s->value)) * sizeof *v);
}

void
nm_value_push (struct nm_value *v, const char *item, const char *key)
{
    v->item = nm_need (realloc (v->item, (v->n + 1) * sizeof *v->item));
    v->key = nm_need (realloc (v->key, (v->n + 1) * sizeof *v->key));
    v->item[v->n] = nm_dup (item);
    v->key[v->n++] = key ? nm_dup (key) : NULL;
}

void
nm_value_drop (struct nm_value *v, size_t i)
{
    if (i >= v->n) return;
    free (v->item[i]); free (v->key[i]);
    v->n--;
    memmove (&v->item[i], &v->item[i + 1], (v->n - i) * sizeof *v->item);
    memmove (&v->key[i], &v->key[i + 1], (v->n - i) * sizeof *v->key);
}

void nm_value_set (struct nm_setting *s, const struct nm_prop *p, const char *text) { nm_value_push (nm_value_make (s, p), text, NULL); }

const char *
nm_text (const struct nm_conn *c, const char *section, const char *prop)
{
    struct nm_value *v = nm_value_get (c, section, prop);
    const struct nm_section *s;
    const struct nm_prop *p;

    if (v && v->n) return v->item[0];
    return (s = nm_section_named (section)) && (p = nm_prop_named (s, prop)) ? p->usual : NULL;
}

int64_t
nm_number (const struct nm_conn *c, const char *section, const char *prop)
{
    const char *t = nm_text (c, section, prop);
    return !t ? 0 : !strcmp (t, "true") ? 1 : strtoll (t, NULL, 10);
}

void
nm_put (struct nm_conn *c, const char *section, const char *prop, const char *text)
{
    const struct nm_section *s = nm_section_named (section);
    nm_value_set (nm_setting_add (c, s), nm_prop_named (s, prop), text);
}

/* --- text ------------------------------------------------------------- */

void
nm_buf_add (struct nm_buf *b, const char *s, size_t n)
{
    if (b->n + n + 1 > b->room) {
        b->room = (b->n + n + 1) * 2;
        b->s = nm_need (realloc (b->s, b->room));
    }
    if (n) memcpy (b->s + b->n, s, n);
    b->s[b->n += n] = 0;
}
void nm_buf_puts (struct nm_buf *b, const char *s) { nm_buf_add (b, s, strlen (s)); }

void
nm_buf_printf (struct nm_buf *b, const char *format, ...)
{
    char *s;
    va_list ap;

    va_start (ap, format);
    if (vasprintf (&s, format, ap) < 0) s = NULL;
    va_end (ap);
    nm_buf_puts (b, nm_need (s));
    free (s);
}

int
nm_is_uuid (const char *s)
{
    int i;
    for (i = 0; s[i]; i++)
        if (i >= 36 || ((i == 8 || i == 13 || i == 18 || i == 23) ? s[i] != '-' : !isxdigit ((unsigned char) s[i]))) return 0;
    return i == 36;
}

int
nm_is_ifname (const char *s)
{
    size_t n = strlen (s);
    if (!n || n > 15 || !strcmp (s, ".") || !strcmp (s, "..") || !strcmp (s, "all") || !strcmp (s, "default") || !strcmp (s, "bonding_masters")) return 0;
    for (; *s; s++) if (*s == '/' || *s == ':' || *s == '%' || isspace ((unsigned char) *s)) return 0;
    return 1;
}

/* What Open vSwitch takes as a name. */
int
nm_is_ovsname (const char *s)
{
    if (!*s) return 0;
    for (; *s; s++) if (!isgraph ((unsigned char) *s) || *s == '/' || *s == '\\') return 0;
    return 1;
}

int
nm_parse_mac (const char *s, unsigned char *out, size_t max)
{
    size_t n = 0;
    char sep = 0;

    while (*s) {
        int hi, lo;
        if (!isxdigit ((unsigned char) s[0]) || n >= max) return -1;
        hi = isdigit ((unsigned char) *s) ? *s - '0' : tolower ((unsigned char) *s) - 'a' + 10; s++;
        if (isxdigit ((unsigned char) *s)) { lo = isdigit ((unsigned char) *s) ? *s - '0' : tolower ((unsigned char) *s) - 'a' + 10; s++; }
        else { lo = hi; hi = 0; }
        out[n++] = hi << 4 | lo;
        if (!*s) return n;
        if ((*s != ':' && *s != '-') || (sep && *s != sep) || !s[1]) return -1;
        sep = *s++;
    }
    return -1;
}

/* Numbers may be written in decimal, octal (0...) or hexadecimal (0x...). */
int
nm_parse_int (const char *s, int64_t min, uint64_t max, int64_t *out)
{
    char *end;
    uint64_t u;
    int neg;

    while (isspace ((unsigned char) *s)) s++;
    neg = *s == '-';
    if (neg || *s == '+') s++;
    if (!isdigit ((unsigned char) *s)) return -1;
    errno = 0;
    u = strtoull (s, &end, 0);
    while (isspace ((unsigned char) *end)) end++;
    if (errno || *end) return -1;
    if (neg) { if (min >= 0 ? u : u > (uint64_t) -(min + 1) + 1) return -2; }
    else if (u > max || (min > 0 && u < (uint64_t) min)) return -2;
    *out = neg ? (int64_t) -u : (int64_t) u;
    return 0;
}

int
nm_ip_text (int family, const char *s, char out[64])
{
    unsigned char a[16];
    return inet_pton (family, s, a) == 1 && inet_ntop (family, a, out, 64) ? 0 : -1;
}

void
nm_new_uuid (char out[37])
{
    unsigned char r[16];

    if (getrandom (r, sizeof r, 0) != sizeof r) {
        FILE *f = fopen ("/dev/urandom", "re");
        if (!f || fread (r, 1, sizeof r, f) != sizeof r) abort ();
        fclose (f);
    }
    r[6] = (r[6] & 0x0f) | 0x40;
    r[8] = (r[8] & 0x3f) | 0x80;
    for (int i = 0, k = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[k++] = '-';
        k += sprintf (out + k, "%02x", r[i]);
    }
}

int
nm_word_in (const char *list, const char *word)
{
    size_t k = strlen (word);
    for (const char *s = list; s; s = strchr (s, ',') ? strchr (s, ',') + 1 : NULL)
        if (!strncmp (s, word, k) && (!s[k] || s[k] == ',')) return 1;
    return 0;
}

int
nm_parse_dec (const char *s, uint64_t max, int64_t *out)
{
    uint64_t v = 0;

    if (!*s) return -1;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || v > (uint64_t) INT64_MAX / 10 - 1) return -1;
        v = v * 10 + (*s - '0');
    }
    if (v > max) return -1;
    *out = v;
    return 0;
}
