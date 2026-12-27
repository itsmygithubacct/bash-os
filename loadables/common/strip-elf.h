/* SPDX-License-Identifier: MIT */
/* ELF output for strip. Keep input indices until all selection decisions
   have been made, then translate references in one pass. */
#ifndef BOS_STRIP_ELF_H
#define BOS_STRIP_ELF_H
#include "elf-read.h"

#define EW_LIMIT (512u * 1024 * 1024)
typedef unsigned char ew_byte;
struct ew_buf { ew_byte *p; size_t len, cap; };

static int
ew_grow (struct ew_buf *b, uint64_t end)
{
    if (end > EW_LIMIT) return 0;
    if (end > b->cap) {
        size_t cap = end + end / 4;
        void *p = realloc (b->p, cap);
        if (!p) return 0;
        b->p = p;
        b->cap = cap;
    }
    if (end > b->len) {
        memset (b->p + b->len, 0, end - b->len);
        b->len = end;
    }
    return 1;
}

static int
ew_append (struct ew_buf *b, const void *data, size_t size)
{
    size_t pos = b->len;
    if (size > EW_LIMIT || !ew_grow (b, pos + size)) return 0;
    if (size) memcpy (b->p + pos, data, size);
    return 1;
}

struct ew_part {
    struct ew_buf bytes;
    uint64_t align, off;
    unsigned index, name;
    int drop, reloc, nobits;
};
struct ew_object {
    struct er_file f;
    struct ew_part *part;
    unsigned sym, str, names, w, phnum, phsize, shsize;
    size_t phoff, shoff, prefix;
};

static void
ew_put (const struct ew_object *e, ew_byte *p, uint64_t value, int bytes)
{
    for (int i = 0; i < bytes; i++, value >>= 8)
        p[e->f.swapped ? bytes - 1 - i : i] = value;
}

static void
ew_close (struct ew_object *e)
{
    if (e->part)
        for (size_t i = 0; i < e->f.count; i++) free (e->part[i].bytes.p);
    free (e->part);
    er_close (&e->f);
}

static int
ew_open (struct ew_object *e, const ew_byte *data, size_t size)
{
    struct er_file *f = &e->f;
    if (size > EW_LIMIT || !er_open (f, data, size) || f->count < 2 ||
        f->count >= SHN_LORESERVE || (f->type != ET_REL && f->type != ET_EXEC && f->type != ET_DYN)) return 0;
    unsigned w = e->w = f->wide ? 8 : 4;
    e->phoff = er_number (f, 24 + w, w);
    e->shoff = er_number (f, 24 + 2*w, w);
    e->phsize = er_number (f, 30 + 3*w, 2);
    e->phnum = er_number (f, 32 + 3*w, 2);
    e->shsize = er_number (f, 34 + 3*w, 2);
    e->names = er_number (f, 38 + 3*w, 2);
    if (e->names >= f->count || f->sections[e->names].type != SHT_STRTAB ||
        e->shsize != 16 + 6*w || (e->phnum && e->phsize != 8 + 6*w) ||
        e->phoff > size || e->phnum * e->phsize > size - e->phoff) return 0;
    e->prefix = 40 + 3*w;
    if (e->phnum) {
        if (e->phoff < e->prefix) return 0;
        e->prefix = e->phoff + e->phnum * e->phsize;
    }
    if (e->prefix > size || !(e->part = calloc (f->count, sizeof *e->part))) return 0;
    uint64_t total = 0;
    for (unsigned i = 1; i < f->count; i++) {
        struct er_section *s = f->sections + i;
        struct ew_part *p = e->part + i;
        p->align = er_number (f, e->shoff + i*e->shsize + 16 + 4*w, w);
        if (s->link >= f->count || p->align > EW_LIMIT || (p->align & (p->align - 1))) return 0;
        p->nobits = s->type == SHT_NOBITS;
        if (!p->nobits && (s->offset > size || s->size > size - s->offset ||
                           (total += s->size) > EW_LIMIT)) return 0;
        if (s->type == SHT_SYMTAB) {
            if (s->flags & SHF_INFO_LINK) return 0;
            if (e->sym || !s->link || s->link == e->names || f->sections[s->link].type != SHT_STRTAB) return 0;
            e->sym = i;
            e->str = s->link;
        }
        p->reloc = (s->type == SHT_RELA || s->type == SHT_REL) && !(s->flags & SHF_ALLOC);
        if ((p->reloc || (s->flags & SHF_INFO_LINK)) && s->info >= f->count) return 0;
        if (s->type == SHT_SYMTAB_SHNDX) return 0;
    }
    return 1;
}

/* ELF string tables allow a name to start inside a longer name. Sort
   backwards to group suffixes, then emit in order of first occurrence. */
struct ew_name { const char *s; size_t len; unsigned pos, parent; };
static int
ew_compare (const void *a, const void *b)
{
    const struct ew_name *x = *(struct ew_name *const *)a, *y = *(struct ew_name *const *)b;
    for (size_t i = 1; i <= x->len && i <= y->len; i++) {
        int d = (unsigned char)x->s[x->len-i] - (unsigned char)y->s[y->len-i];
        if (d) return -d;
    }
    return x->len == y->len ? (x > y) - (x < y) : x->len < y->len ? 1 : -1;
}

static int
ew_strings (struct ew_name *v, unsigned count, struct ew_buf *b)
{
    struct ew_name **order = calloc (count + 1, sizeof *order);
    if (!order) return 0;
    for (unsigned i = 0; i < count; i++) {
        v[i].len = strlen (v[i].s);
        order[i] = v+i;
    }
    qsort (order, count, sizeof *order, ew_compare);
    struct ew_name *base = NULL;
    for (unsigned i = 0; i < count; i++) {
        struct ew_name *n = order[i];
        if (!base || base->len < n->len || memcmp (base->s + base->len - n->len, n->s, n->len)) base = n;
        n->parent = base - v;
    }
    free (order);
    if (!ew_append (b, "", 1)) return 0;
    for (unsigned i = 0; i < count; i++)
        if (v[i].len && v[i].parent == i) {
            v[i].pos = b->len;
            if (!ew_append (b, v[i].s, v[i].len + 1)) return 0;
        }
    for (unsigned i = 0; i < count; i++) {
        struct ew_name *n = v + v[i].parent;
        if (v[i].len) v[i].pos = n->pos + n->len - v[i].len;
    }
    return 1;
}

static int
ew_names (struct ew_object *e)
{
    struct ew_name *v = calloc (e->f.count, sizeof *v);
    if (!v) return 0;
    unsigned n = 0;
    for (int pass = 0; pass < 2; pass++)
        for (unsigned i = 1; i < e->f.count; i++) {
            int table = i == e->sym || i == e->str || i == e->names;
            if (e->part[i].drop || table == pass) continue;
            e->part[i].name = n;
            v[n++].s = e->f.sections[i].name;
        }
    int ok = ew_strings (v, n, &e->part[e->names].bytes);
    for (unsigned i = 1; i < e->f.count; i++)
        e->part[i].name = v[e->part[i].name].pos;
    free (v);
    return ok;
}

static uint64_t
ew_align (uint64_t n, uint64_t alignment)
{
    return alignment ? (n + alignment - 1) & -alignment : n;
}

/* A separate debug file keeps the virtual extent of each load segment.
   Only notes occupy space on disk. Non-load program headers follow the
   section that supplied their contents. */
static int
ew_debug_segments (struct ew_object *e, struct ew_buf *out)
{
    struct er_file *f = &e->f;
    unsigned w = e->w, offset = w, filesz = 4*w;
    uint64_t cursor = e->prefix;
    if ((uint64_t)e->phnum * f->count > 16000000) return 0;
    for (int pass = 0; pass < 2; pass++)
        for (unsigned j = 0; j < e->phnum; j++) {
            size_t at = e->phoff + j*e->phsize;
            unsigned type = er_number (f, at, 4);
            if ((type == PT_LOAD) == pass || type == PT_PHDR) continue;
            uint64_t addr = er_number (f, at+offset+w, w);
            uint64_t mem = er_number (f, at+filesz+w, w);
            uint64_t align = er_number (f, at+e->phsize-w, w);
            uint64_t start = er_number (f, at+offset, w);
            if (!mem) continue;
            if (!align) align = 1;
            if (align > EW_LIMIT || (align & (align-1))) return 0;
            uint64_t base = start ? cursor + ((addr-cursor) & (align-1)) : 0;
            uint64_t end = start ? base : e->prefix;
            int found = 0;
            for (unsigned i = 1; i < f->count; i++) {
                struct er_section *s = f->sections+i;
                struct ew_part *p = e->part+i;
                if (!(s->flags & SHF_ALLOC) || p->drop || s->addr < addr || s->addr-addr >= mem) continue;
                if (!pass) {
                    p->off = end;
                    if (!p->nobits) {
                        if (s->addr-addr > EW_LIMIT) return 0;
                        p->off = base+(s->addr-addr);
                        end = p->off+s->size;
                    }
                } else {
                    if (!found) base = end = p->off;
                    if (!p->nobits) end = p->off+s->size;
                }
                found = 1;
            }
            if (pass && !found) continue;
            if (!pass && end > base) cursor = end;
            ew_put (e, out->p+at+offset, end == base && !pass ? addr % align : base, w);
            ew_put (e, out->p+at+filesz, end-base, w);
        }
    return 1;
}

/* In a loadable image preserve the file mappings used by the loader.
   Relocatable objects instead pack section contents, then symbols, then
   relocation records and finally section names. */
static int
ew_write (struct ew_object *e, struct ew_buf *out, int bare, int binary, int debug)
{
    struct er_file *f = &e->f;
    unsigned w = e->w, count = 1;
    uint64_t low = UINT64_MAX;
    if (!binary && !ew_append (out, f->data, e->prefix)) return 0;
    for (unsigned i = 1; i < f->count; i++) {
        struct ew_part *p = e->part + i;
        struct er_section *s = f->sections + i;
        if (p->drop) continue;
        p->index = count++;
        if ((s->flags & SHF_ALLOC) && !p->nobits && s->size && s->addr < low) low = s->addr;
    }
    if (debug && !binary && !ew_debug_segments (e, out)) return 0;
    if (!binary && !bare && !ew_names (e)) return 0;
    for (int pass = 0; pass < 5; pass++)
        for (unsigned i = 1; i < f->count; i++) {
            struct er_section *s = f->sections + i;
            struct ew_part *p = e->part + i;
            int fixed = e->phnum && (s->flags & SHF_ALLOC);
            int phase = fixed ? 0 : i == e->names ? 4 : p->reloc ? 3 : (i == e->sym || i == e->str) ? 2 : 1;
            if (p->drop || phase != pass || (bare && !(s->flags & SHF_ALLOC) && i != e->sym && i != e->str && !p->reloc)) continue;
            if (binary && (!(s->flags & SHF_ALLOC) || p->nobits || !s->size)) continue;
            p->off = binary ? s->addr - low : fixed ? (debug ? p->off : s->offset) : ew_align (out->len, p->align);
            if (p->nobits) continue;
            size_t size = p->bytes.p ? p->bytes.len : s->size;
            if (p->off > EW_LIMIT || !ew_grow (out, p->off + size)) return 0;
            if (size) memcpy (out->p + p->off, p->bytes.p ? p->bytes.p : f->data + s->offset, size);
            if (s->type == SHT_DYNSYM) {
                unsigned step = 8 + 2*w;
                if (size % step) return 0;
                for (size_t j = w == 8 ? 6 : 14; j < size; j += step) {
                    unsigned k = er_number (f, s->offset+j, 2);
                    if (k < f->count) ew_put (e, out->p + p->off+j, e->part[k].index, 2);
                }
            }
        }
    if (binary) return 1;
    size_t at = bare ? 0 : ew_align (out->len, w);
    if (!bare && !ew_grow (out, at + count*e->shsize)) return 0;
    ew_put (e, out->p + 24 + 2*w, at, w);
    ew_put (e, out->p + 34 + 3*w, bare ? 0 : e->shsize, 2);
    ew_put (e, out->p + 36 + 3*w, bare ? 0 : count, 2);
    ew_put (e, out->p + 38 + 3*w, bare ? 0 : e->part[e->names].index, 2);
    if (bare) return 1;
    for (unsigned i = 1; i < f->count; i++) {
        struct er_section *s = f->sections + i;
        struct ew_part *p = e->part + i;
        if (p->drop) continue;
        ew_byte *h = out->p + at + p->index*e->shsize;
        memcpy (h, f->data + e->shoff + i*e->shsize, e->shsize);
        ew_put (e, h, p->name, 4);
        ew_put (e, h+8, p->nobits ? s->flags & ~(uint64_t)SHF_INFO_LINK : s->flags, w);
        if (p->nobits) ew_put (e, h+4, SHT_NOBITS, 4);
        ew_put (e, h+8+2*w, p->off, w);
        if (p->bytes.p) ew_put (e, h+8+3*w, p->bytes.len, w);
        ew_put (e, h+8+4*w, e->part[s->link].index, 4);
        ew_put (e, h+12+4*w, p->reloc || (s->flags & SHF_INFO_LINK) ? e->part[s->info].index : s->info, 4);
    }
    return 1;
}

/* The binary input target presents one writable section and three
   linker symbols. Build a small ELF image so ordinary filters apply. */
static int
ew_binary (const struct er_map *m, const char *target, unsigned machine, struct ew_buf *result)
{
    unsigned w = !strncmp (target, "elf64", 5) ? 8 : 4;
    unsigned eh = 40+3*w, sh = 16+6*w, step = 8+2*w;
    struct ew_object e = {0};
    e.f.swapped = strstr (target, "-big") != NULL;
    static const char sections[] = "\0.data\0.symtab\0.strtab\0.shstrtab";
    static const char *suffix[] = {"start", "end", "size"};
    struct ew_buf img = {0};
    int ok = 0;
    size_t at = eh+5*sh, strings = at+4*step;
    if (!ew_grow (&img, strings+1)) return 0;
    char *name = malloc (strlen (m->path)+16);
    if (!name) goto done;
    for (unsigned i = 0; i < 3; i++) {
        sprintf (name, "_binary_%s_%s", m->path, suffix[i]);
        for (char *p = name; *p; p++)
            if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9'))) *p = '_';
        ew_byte *sym = img.p+at+(i+1)*step;
        ew_put (&e, sym, img.len-strings, 4);
        ew_put (&e, sym+w, i ? m->size : 0, w);
        sym[w == 8 ? 4 : 12] = ELF64_ST_INFO (STB_GLOBAL, STT_NOTYPE);
        ew_put (&e, sym+(w == 8 ? 6 : 14), i == 2 ? SHN_ABS : 1, 2);
        if (!ew_append (&img, name, strlen (name)+1)) goto done;
    }
    size_t names = img.len;
    if (!ew_append (&img, sections, sizeof sections) || !ew_append (&img, m->data, m->size)) goto done;
    memcpy (img.p, ELFMAG, SELFMAG);
    img.p[EI_CLASS] = w == 8 ? ELFCLASS64 : ELFCLASS32;
    img.p[EI_DATA] = e.f.swapped ? ELFDATA2MSB : ELFDATA2LSB;
    img.p[EI_VERSION] = EV_CURRENT;
    ew_put (&e, img.p+16, ET_REL, 2);
    ew_put (&e, img.p+18, machine, 2);
    ew_put (&e, img.p+20, EV_CURRENT, 4);
    ew_put (&e, img.p+24+2*w, eh, w);
    ew_put (&e, img.p+28+3*w, eh, 2);
    ew_put (&e, img.p+34+3*w, sh, 2);
    ew_put (&e, img.p+36+3*w, 5, 2);
    ew_put (&e, img.p+38+3*w, 4, 2);
    size_t positions[] = {0, names+sizeof sections, at, strings, names};
    size_t sizes[] = {0, m->size, 4*step, names-strings, sizeof sections};
    unsigned labels[] = {0,1,7,15,23};
    for (unsigned i = 1; i <= 4; i++) {
        ew_byte *h = img.p+eh+i*sh;
        ew_put (&e, h, labels[i], 4);
        ew_put (&e, h+4, i == 1 ? SHT_PROGBITS : i == 2 ? SHT_SYMTAB : SHT_STRTAB, 4);
        ew_put (&e, h+8, i == 1 ? SHF_ALLOC|SHF_WRITE : 0, w);
        ew_put (&e, h+8+2*w, positions[i], w);
        ew_put (&e, h+8+3*w, sizes[i], w);
        ew_put (&e, h+16+4*w, i == 2 ? w : 1, w);
        if (i == 2) {
            ew_put (&e, h+8+4*w, 3, 4);
            ew_put (&e, h+12+4*w, 1, 4);
            ew_put (&e, h+16+5*w, step, w);
        }
    }
    *result = img;
    ok = 1;
done:
    free (name);
    if (!ok) free (img.p);
    return ok;
}
#endif
