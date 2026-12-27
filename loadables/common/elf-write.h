/* SPDX-License-Identifier: MIT */
/* ELF serialization for tools running under bos_run_apart. Indices in this
   interface are output indices. Keep the program image of linked files at
   its original offsets and pack the remaining sections around the tables. */
#ifndef BASHOS_ELF_WRITE_H
#define BASHOS_ELF_WRITE_H
#include "elf-read.h"

typedef unsigned char ew_byte;
typedef struct {
    struct er_section h;
    const ew_byte *data;
    uint64_t align, lma;
    unsigned original, name;
    int fixed, reloc;
} ew_section;

typedef struct {
    const char *name;
    uint64_t value, size;
    unsigned section, other, bind, type, original;
} ew_symbol;

typedef struct {
    int width, big, machine, type, headers;
    uint64_t start;
    const struct er_file *source;
    ew_section *sec;
    unsigned count; /* including section zero, reserve three extra slots */
    ew_symbol *sym;
    unsigned symbols; /* excluding symbol zero, locals first */
} ew_object;

#define EW_LIMIT (512u * 1024 * 1024)
static _Noreturn void
ew_fail (void)
{
    fprintf (stderr, "%s: object too large or malformed\n", this_command_name);
    _exit (1);
}

static void *
ew_alloc (size_t n, size_t unit)
{
    /* Bound cumulative work as well as individual sizes. Overlapping
       sections, compressed data and repeated names can multiply input. */
    static size_t budget = 3u * EW_LIMIT;
    if (!unit || n > EW_LIMIT / unit || n * unit > budget) ew_fail ();
    budget -= n * unit;
    void *p = calloc (n ? n : 1, unit);
    if (!p) ew_fail ();
    return p;
}

static void
ew_put (ew_byte *p, uint64_t value, unsigned width, int big)
{
    for (unsigned i = 0; i < width; i++, value >>= 8)
        p[big ? width - 1 - i : i] = value;
}

/* ELF strings may share a terminating suffix. Sort from the right to
   find those suffixes, then emit in first-use order. */
struct ew_name { const char *s; size_t len; unsigned pos, owner, offset; };

static int
ew_compare (const void *a, const void *b)
{
    const struct ew_name *x = a, *y = b;
    size_t i = x->len, j = y->len;
    while (i && j) {
        int d = (unsigned char)x->s[--i] - (unsigned char)y->s[--j];
        if (d) return -d;
    }
    return i ? -1 : j ? 1 : (int)x->pos - (int)y->pos;
}

static ew_byte *
ew_strings (struct ew_name *names, unsigned n, uint64_t *size)
{
    struct ew_name *sorted = ew_alloc (n, sizeof *sorted);
    size_t total = 1;
    for (unsigned i = 0; i < n; i++) {
        names[i].pos = i;
        names[i].len = strlen (names[i].s);
        total += names[i].len + 1;
        if (total > EW_LIMIT) ew_fail ();
        sorted[i] = names[i];
    }
    qsort (sorted, n, sizeof *sorted, ew_compare);
    for (unsigned i = 0, k = 0; i < n; i++) {
        struct ew_name *x = sorted + i, *y = sorted + k;
        if (x->len > y->len || memcmp (x->s, y->s + y->len - x->len, x->len)) k = i;
        names[x->pos].owner = sorted[k].pos;
    }
    free (sorted);
    ew_byte *p = ew_alloc (total, 1);
    *size = 1;
    for (unsigned i = 0; i < n; i++)
        if (names[i].owner == i && names[i].len) {
            names[i].offset = *size;
            memcpy (p + *size, names[i].s, names[i].len);
            *size += names[i].len + 1;
        }
    for (unsigned i = 0; i < n; i++) {
        struct ew_name *y = names + names[i].owner;
        if (names[i].len) names[i].offset = y->offset + y->len - names[i].len;
    }
    return p;
}

static void
ew_tables (ew_object *o)
{
    unsigned first = o->count, w = o->width, b = o->big;
    if (first >= SHN_LORESERVE - 3) ew_fail ();
    if (o->symbols) {
        ew_section *sym = o->sec + o->count++, *str = o->sec + o->count++;
        sym->h = (struct er_section){ .name=".symtab", .type=SHT_SYMTAB, .link=first+1, .info=1, .entry=8+2*w };
        sym->align = w;
        str->h = (struct er_section){ .name=".strtab", .type=SHT_STRTAB };
        str->align = 1;
        struct ew_name *names = ew_alloc (o->symbols, sizeof *names);
        for (unsigned i = 0; i < o->symbols; i++) names[i].s = o->sym[i].name;
        str->data = ew_strings (names, o->symbols, &str->h.size);
        sym->h.size = (o->symbols + 1) * sym->h.entry;
        ew_byte *data = ew_alloc (sym->h.size, 1);
        sym->data = data;
        for (unsigned i = 0; i < o->symbols; i++) {
            ew_symbol *y = o->sym + i;
            ew_byte *p = data + (i + 1) * sym->h.entry;
            unsigned info = w == 8 ? 4 : 12;
            ew_put (p, names[i].offset, 4, b);
            p[info] = ELF64_ST_INFO (y->bind, y->type);
            p[info+1] = y->other;
            ew_put (p + info + 2, y->section, 2, b);
            ew_put (p + w, y->value, w, b);
            ew_put (p + 2*w, y->size, w, b);
            if (!y->bind) sym->h.info++;
        }
        free (names);
    }
    ew_section *sh = o->sec + o->count++;
    sh->h = (struct er_section){ .name=".shstrtab", .type=SHT_STRTAB };
    sh->align = 1;
    struct ew_name *names = ew_alloc (o->count, sizeof *names);
    for (unsigned i = 1; i < o->count; i++)
        names[i >= first ? i-first : i-1+o->count-first].s = o->sec[i].h.name;
    sh->data = ew_strings (names, o->count-1, &sh->h.size);
    for (unsigned i = 1; i < o->count; i++)
        o->sec[i].name = names[i >= first ? i-first : i-1+o->count-first].offset;
    free (names);
}

static uint64_t
ew_align (uint64_t pos, uint64_t align)
{
    if (!align) return pos;
    if (align > EW_LIMIT || (align & (align-1))) ew_fail ();
    return (pos + align - 1) & ~(align - 1);
}

static ew_byte *
ew_render (ew_object *o, size_t *size)
{
    const struct er_file *f = o->source;
    unsigned w = o->width, b = o->big, eh = w == 8 ? 64 : 52, sh = 16+6*w;
    uint64_t base = eh, end = eh;
    if (f && f->type != ET_REL) {
        if (w != (f->wide ? 8 : 4)) ew_fail ();
        uint64_t off = er_number (f, 24+w, w), n = er_number (f, eh-8, 2);
        if (off > f->size) ew_fail ();
        if (n) base = off + n * er_number (f, eh-10, 2);
        if (base < eh || base > f->size) ew_fail ();
        end = base;
    }
    if (o->headers) ew_tables (o);
    /* Place fixed sections first, relocation records after the symbols. */
    for (int pass = 0; pass < 4; pass++)
        for (unsigned i = 1; i < o->count; i++) {
            ew_section *s = o->sec + i;
            if (pass != (s->fixed ? 0 : i == o->count-1 && o->headers ? 3 : s->reloc ? 2 : 1)) continue;
            if (!s->fixed) s->h.offset = ew_align (end, s->align);
            if (s->h.type == SHT_NOBITS) continue;
            if (s->h.offset > EW_LIMIT || s->h.size > EW_LIMIT - s->h.offset) ew_fail ();
            if (end < s->h.offset + s->h.size) end = s->h.offset + s->h.size;
        }
    uint64_t table = o->headers ? ew_align (end, w) : 0;
    *size = o->headers ? table + sh * o->count : end;
    ew_byte *p = ew_alloc (*size, 1);
    if (f && f->size >= base && w == (f->wide ? 8 : 4)) memcpy (p, f->data, base);
    memcpy (p, ELFMAG, SELFMAG);
    p[EI_CLASS] = w == 8 ? ELFCLASS64 : ELFCLASS32;
    p[EI_DATA] = b ? ELFDATA2MSB : ELFDATA2LSB;
    p[EI_VERSION] = EV_CURRENT;
    ew_put (p+16, o->type, 2, b);
    ew_put (p+18, o->machine, 2, b);
    ew_put (p+20, EV_CURRENT, 4, b);
    ew_put (p+24, o->start, w, b);
    ew_put (p+24+2*w, table, w, b);
    ew_put (p+eh-12, eh, 2, b);
    ew_put (p+eh-6, table ? sh : 0, 2, b);
    ew_put (p+eh-4, table ? o->count : 0, 2, b);
    ew_put (p+eh-2, table ? o->count-1 : 0, 2, b);
    for (unsigned i = 1; i < o->count; i++) {
        ew_section *s = o->sec + i;
        struct er_section *h = &s->h;
        if (h->type != SHT_NOBITS && h->size) {
            if (!s->data || (s->fixed && h->offset < base)) ew_fail ();
            memcpy (p+h->offset, s->data, h->size);
        }
        if (!table) continue;
        ew_byte *q = p + table + i*sh;
        ew_put (q, s->name, 4, b);
        ew_put (q+4, h->type, 4, b);
        ew_put (q+8, h->flags, w, b);
        ew_put (q+8+w, h->addr, w, b);
        ew_put (q+8+2*w, h->offset, w, b);
        ew_put (q+8+3*w, h->size, w, b);
        ew_put (q+8+4*w, h->link, 4, b);
        ew_put (q+12+4*w, h->info, 4, b);
        ew_put (q+16+4*w, s->align, w, b);
        ew_put (q+16+5*w, h->entry, w, b);
    }
    return p;
}
#endif
