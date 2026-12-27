/* SPDX-License-Identifier: MIT */
/* DWARF reader private to addr2line. All tables live for one invocation
   in the process created by bos_run_apart. */
#ifndef BOS_ADDR2LINE_DWARF_H
#define BOS_ADDR2LINE_DWARF_H
#include "elf-read.h"
#include <zlib.h>
#include <zstd.h>

typedef uint64_t dw_num;
typedef unsigned char dw_byte;
typedef struct { const dw_byte *p; size_t size, at; int bad; } dw_cursor;
enum { INFO, ABBREV, LINE, STR, LINE_STR, RANGES, RNGLISTS, ADDR, STR_OFFSETS, DW_SECTIONS };
static dw_cursor dw_sec[DW_SECTIONS];
static struct er_file elf;
static dw_num *section_base;

static void *
dw_resize (void *p, size_t count, size_t width)
{
    if (count > (256u << 20) / width || !(p = realloc (p, count * width))) {
        fprintf (stderr, "addr2line: out of memory\n");
        _exit (1);
    }
    return p;
}

#define DW_APPEND(array, n, item) do { \
    if (!(n) || !((n) & ((n) - 1))) \
        (array) = dw_resize (array, (n) ? 2 * (n) : 1, sizeof *(array)); \
    (array)[(n)++] = (item); \
} while (0)

static void
dw_fail (dw_cursor *c)
{
    c->bad = 1;
    c->at = c->size;
}

static dw_cursor
dw_take (dw_cursor *c, dw_num length)
{
    if (length > c->size - c->at || !c->p || c->bad) {
        dw_fail (c);
        return (dw_cursor){ .bad = 1 };
    }
    dw_cursor part = { c->p + c->at, length, 0, 0 };
    c->at += length;
    return part;
}

static dw_num
dw_read (dw_cursor *c, unsigned width)
{
    if (width > 8 || width > c->size - c->at) { dw_fail (c); return 0; }
    dw_num v = 0;
    for (unsigned i = 0; i < width; i++)
        v |= (dw_num)c->p[c->at++] << (8 * (elf.swapped ? width - 1 - i : i));
    return v;
}

static dw_num
dw_leb (dw_cursor *c, int sign)
{
    dw_num v = 0;
    for (int shift = 0; shift < 64; shift += 7) {
        unsigned b = dw_read (c, 1);
        v |= (dw_num)(b & 127) << shift;
        if (!(b & 128)) {
            if (sign && (b & 64) && shift < 57) v |= UINT64_MAX << (shift + 7);
            return v;
        }
    }
    dw_fail (c);
    return 0;
}

static const char *
dw_string (dw_cursor *c)
{
    if (c->at < c->size) {
        const dw_byte *p = c->p + c->at, *end = memchr (p, 0, c->size - c->at);
        if (end) { c->at += end - p + 1; return (const char *)p; }
    }
    dw_fail (c);
    return NULL;
}

static dw_cursor
dw_at (int section, dw_num offset)
{
    dw_cursor c = dw_sec[section];
    if (offset > c.size) dw_fail (&c);
    else c.at = offset;
    return c;
}

static dw_cursor
dw_unit (dw_cursor *c, unsigned *width)
{
    dw_num len = dw_read (c, 4);
    *width = len == UINT32_MAX ? 8 : 4;
    if (*width == 8) len = dw_read (c, 8);
    return dw_take (c, len);
}

static int
dw_valid (const struct er_section *s)
{
    return s->type != SHT_NOBITS && s->offset <= elf.size && s->size <= elf.size - s->offset;
}

struct dw_symbol { const char *name; dw_num value; unsigned section, type, bind; };

static struct dw_symbol
dw_symbol_at (const struct er_section *s, dw_num index)
{
    unsigned step = elf.wide ? 24 : 16;
    if (!dw_valid (s) || index >= s->size / step) return (struct dw_symbol){0};
    size_t pos = s->offset + index * step;
    unsigned info = er_number (&elf, pos + (elf.wide ? 4 : 12), 1);
    return (struct dw_symbol){
        er_string (&elf, s->link, er_number (&elf, pos, 4)),
        er_number (&elf, pos + (elf.wide ? 8 : 4), elf.wide ? 8 : 4),
        er_number (&elf, pos + (elf.wide ? 6 : 14), 2), info & 15, info >> 4
    };
}

/* Assign disjoint addresses to relocatable sections so offsets in separate
   .text.* sections remain distinguishable, including in range lists. */
static void
dw_relocate (dw_cursor *c, const struct er_section *r, int copied)
{
    unsigned w = elf.wide ? 8 : 4, step = w * (r->type == SHT_RELA ? 3 : 2);
    if (!dw_valid (r) || r->link >= elf.count || !c->size) return;
    dw_byte *data = (dw_byte *)c->p;
    if (!copied) {
        data = dw_resize (NULL, c->size, 1);
        memcpy (data, c->p, c->size);
        c->p = data;
    }
    for (size_t i = 0; i + step <= r->size; i += step) {
        size_t pos = r->offset + i;
        dw_num off = er_number (&elf, pos, w), code = er_number (&elf, pos + w, w);
        unsigned type = elf.wide ? (uint32_t)code : code & 255;
        struct dw_symbol sym = dw_symbol_at (&elf.sections[r->link], code >> (elf.wide ? 32 : 8));
        unsigned width = 4;
        if (!type || !sym.name) continue;
        if (elf.machine == EM_X86_64 && type == 1) width = 8;
        else if (elf.machine == EM_AARCH64 && type == 257) width = 8;
        else if (elf.machine == EM_RISCV && type == 2) width = 8;
        if (off > c->size || width > c->size - off) continue;
        dw_cursor add = *c;
        add.at = off;
        dw_num value = sym.value + (r->type == SHT_RELA ? er_number (&elf, pos + 2*w, w) : dw_read (&add, width));
        if (sym.section < elf.count) value += section_base[sym.section];
        for (unsigned k = 0; k < width; k++)
            data[off + k] = value >> (8 * (elf.swapped ? width - 1 - k : k));
    }
}

static void
dw_load (void)
{
    static const char *names[] = { "info", "abbrev", "line", "str", "line_str", "ranges", "rnglists", "addr", "str_offsets" };
    size_t indices[DW_SECTIONS] = {0};
    section_base = dw_resize (NULL, elf.count + 1, sizeof *section_base);
    dw_num base = 0;
    for (size_t i = 0; i < elf.count; i++) {
        struct er_section *s = elf.sections + i;
        section_base[i] = s->addr;
        if (elf.type == ET_REL && (s->flags & SHF_ALLOC)) {
            section_base[i] = base;
            base += s->size;
        }
        int legacy = !strncmp (s->name, ".zdebug_", 8);
        if ((!legacy && strncmp (s->name, ".debug_", 7)) || !dw_valid (s)) continue;
        int id = 0;
        while (id < DW_SECTIONS && strcmp (s->name + 7 + legacy, names[id])) id++;
        if (id == DW_SECTIONS || indices[id]) continue;
        dw_cursor c = { elf.data + s->offset, s->size, 0, 0 };
        if (legacy || (s->flags & SHF_COMPRESSED)) {
            unsigned type = 1;
            dw_num size = 0;
            if (legacy) {
                if (c.size < 12 || memcmp (c.p, "ZLIB", 4)) continue;
                c.at = 4;
                while (c.at < 12) size = size * 256 + dw_read (&c, 1);
            } else {
                type = dw_read (&c, 4);
                if (elf.wide) dw_read (&c, 4);
                size = dw_read (&c, elf.wide ? 8 : 4);
                dw_read (&c, elf.wide ? 8 : 4);
            }
            if (!size || c.bad || size > (256u << 20)) continue;
            dw_byte *buf = dw_resize (NULL, size, 1);
            uLongf n = size;
            if (type == 1 ? uncompress (buf, &n, c.p + c.at, c.size - c.at) != Z_OK || n != size
                          : type != 2 || ZSTD_decompress (buf, size, c.p + c.at, c.size - c.at) != size) {
                free (buf);
                continue;
            }
            c = (dw_cursor){buf, size, 0, 0};
        }
        dw_sec[id] = c;
        indices[id] = i;
    }
    if (elf.type == ET_REL) {
        int copied[DW_SECTIONS] = {0};
        for (size_t i = 0; i < elf.count; i++) {
            struct er_section *r = elf.sections + i;
            if (!r->info || (r->type != SHT_RELA && r->type != SHT_REL)) continue;
            for (int j = 0; j < DW_SECTIONS; j++)
                if (indices[j] == r->info && dw_valid (r) && r->link < elf.count) {
                    dw_relocate (&dw_sec[j], r, copied[j]);
                    copied[j] = 1;
                }
        }
    }
}

struct dw_file { const char *name; dw_num dir; };
struct dw_cu {
    unsigned addr, offset, version, line_version;
    dw_num start, stmt, low, strings, addresses, lists;
    const char *dir;
    const char **dirs;
    struct dw_file *files;
    size_t ndirs, nfiles;
};
struct dw_form { dw_num kind, v; const char *str; };

static dw_num
dw_index (int sec, dw_num base, dw_num index, unsigned w)
{
    if (!w || index > (UINT64_MAX - base) / w) return 0;
    dw_cursor c = dw_at (sec, base + index * w);
    return dw_read (&c, w);
}

static dw_num
dw_address (struct dw_cu *u, dw_num index)
{
    return dw_index (ADDR, u->addresses, index, u->addr);
}

static const char *
dw_text (struct dw_cu *u, struct dw_form f)
{
    if (f.str) return f.str;
    if (f.kind == 0x1a || (f.kind >= 0x25 && f.kind <= 0x28))
        f.v = dw_index (STR_OFFSETS, u->strings, f.v, u->offset);
    else if (f.kind != 0xe && f.kind != 0x1f) return NULL;
    dw_cursor c = dw_at (f.kind == 0x1f ? LINE_STR : STR, f.v);
    return dw_string (&c);
}

/* Decode the form independently of the attribute. Indexed values are
   resolved once the CU's base attributes are available. */
static struct dw_form
dw_form_read (dw_cursor *c, struct dw_cu *u, dw_num kind, dw_num implicit)
{
    if (kind == 0x16) kind = dw_leb (c, 0);
    struct dw_form f = {kind, 0, NULL};
    unsigned w = 0;
    switch (kind) {
    case 1: w = u->addr; break;
    case 3: dw_take (c, dw_read (c, 2)); break;
    case 4: dw_take (c, dw_read (c, 4)); break;
    case 5: case 0x12: case 0x26: case 0x2a: w = 2; break;
    case 6: case 0x13: case 0x1c: case 0x28: case 0x2c: w = 4; break;
    case 7: case 0x14: case 0x20: case 0x24: w = 8; break;
    case 8: f.str = dw_string (c); break;
    case 9: case 0x18: dw_take (c, dw_leb (c, 0)); break;
    case 10: dw_take (c, dw_read (c, 1)); break;
    case 11: case 12: case 0x11: case 0x25: case 0x29: w = 1; break;
    case 13: f.v = dw_leb (c, 1); break;
    case 0x10: w = u->version == 2 ? u->addr : u->offset; break;
    case 14: case 0x17: case 0x1d: case 0x1f: case 0x1f20: case 0x1f21: w = u->offset; break;
    case 15: case 0x15: case 0x1a: case 0x1b: case 0x22: case 0x23: f.v = dw_leb (c, 0); break;
    case 0x19: f.v = 1; break;
    case 0x1e: dw_take (c, 16); break;
    case 0x21: f.v = implicit; break;
    case 0x27: case 0x2b: w = 3; break;
    default: dw_fail (c);
    }
    if (w) f.v = dw_read (c, w);
    return f;
}

struct dw_func {
    dw_num die, origin, call_file, call_line;
    const char *name, *linkage;
    size_t parent;
    int inlined;
};
struct dw_span { dw_num lo, hi, max_end; size_t func; };
struct dw_row {
    dw_num pc, end, file, line, disc;
    struct dw_cu *unit;
};
static struct dw_row *dw_rows;
static size_t dw_nrows;
static struct dw_func *dw_funcs;
static struct dw_span *dw_spans;
static size_t dw_nfunc, dw_nspan;

static void
dw_span (dw_num lo, dw_num hi, size_t func)
{
    if (hi > lo) {
        struct dw_span range = {lo, hi, 0, func};
        DW_APPEND (dw_spans, dw_nspan, range);
    }
}

static void
dw_ranges (struct dw_cu *u, struct dw_form ranges, size_t func)
{
    dw_num off = ranges.v, base = u->low;
    if (ranges.kind == 0x23) off = u->lists + dw_index (RNGLISTS, u->lists, off, u->offset);
    dw_cursor c = dw_at (u->version < 5 ? RANGES : RNGLISTS, off);
    while (c.at < c.size) {
        dw_num lo, hi;
        if (u->version < 5) {
            lo = dw_read (&c, u->addr);
            hi = dw_read (&c, u->addr);
            if (!lo && !hi) return;
            if (lo == (u->addr == 8 ? UINT64_MAX : UINT32_MAX)) { base = hi; continue; }
            lo += base;
            hi += base;
        } else {
            switch (dw_read (&c, 1)) {
            case 1: base = dw_address (u, dw_leb (&c, 0)); continue;
            case 2: lo = dw_address (u, dw_leb (&c, 0)); hi = dw_address (u, dw_leb (&c, 0)); break;
            case 3: lo = dw_address (u, dw_leb (&c, 0)); hi = lo + dw_leb (&c, 0); break;
            case 4: lo = base + dw_leb (&c, 0); hi = base + dw_leb (&c, 0); break;
            case 5: base = dw_read (&c, u->addr); continue;
            case 6: lo = dw_read (&c, u->addr); hi = dw_read (&c, u->addr); break;
            case 7: lo = dw_read (&c, u->addr); hi = lo + dw_leb (&c, 0); break;
            default: return;
            }
        }
        if (!c.bad) dw_span (lo, hi, func);
    }
}

struct dw_abbrev { dw_num tag; int children; dw_cursor attrs; };

/* Abbreviations describe the sequence of attributes, including constants
   stored in the abbreviation itself rather than in the DIE. */
static struct dw_abbrev *
dw_abbrevs (dw_num offset, size_t *count)
{
    dw_cursor c = dw_at (ABBREV, offset);
    struct dw_abbrev *a = NULL;
    *count = 0;
    while (c.at < c.size) {
        dw_num id = dw_leb (&c, 0);
        if (!id || id >= 65536) break;
        if (id >= *count) {
            size_t old = *count;
            *count = 2 * (id + 1);
            a = dw_resize (a, *count, sizeof *a);
            memset (a + old, 0, (*count - old) * sizeof *a);
        }
        a[id].tag = dw_leb (&c, 0);
        a[id].children = dw_read (&c, 1);
        a[id].attrs = c;
        while (c.at < c.size) {
            dw_num attr = dw_leb (&c, 0), kind = dw_leb (&c, 0);
            if (!attr && !kind) break;
            if (kind == 0x21) dw_leb (&c, 1);
        }
        a[id].attrs.size = c.at;
    }
    return a;
}

static int
dw_addr_form (struct dw_form f)
{
    return f.kind == 1 || f.kind == 0x1b || (f.kind >= 0x29 && f.kind <= 0x2c);
}

static void
dw_info (dw_cursor c, struct dw_cu *u)
{
    u->version = dw_read (&c, 2);
    if (u->version < 2 || u->version > 5) return;
    if (u->version == 5) {
        unsigned type = dw_read (&c, 1);
        if (type != 1 && type != 3) return;
        u->addr = dw_read (&c, 1);
    }
    dw_num abbrev = dw_read (&c, u->offset);
    if (u->version < 5) u->addr = dw_read (&c, 1);
    if (c.bad || (u->addr != 4 && u->addr != 8)) return;
    size_t count, depth = 0, parents[512] = {0};
    struct dw_abbrev *table = dw_abbrevs (abbrev, &count);
    while (c.at < c.size) {
        struct dw_func fn = { .die = (c.p - dw_sec[INFO].p) + c.at, .parent = parents[depth] };
        dw_num id = dw_leb (&c, 0);
        if (!id) {
            if (!depth) break;
            depth--;
            continue;
        }
        if (id >= count || !table[id].tag) break;
        struct dw_abbrev a = table[id];
        struct dw_row variable = {.unit = u};
        int located = 0;
        struct dw_form low = {0}, high = {0}, ranges = {0}, dir = {0}, name = {0}, link = {0};
        while (a.attrs.at < a.attrs.size) {
            dw_num attr = dw_leb (&a.attrs, 0), kind = dw_leb (&a.attrs, 0);
            if (!attr && !kind) break;
            dw_num implicit = kind == 0x21 ? dw_leb (&a.attrs, 1) : 0;
            dw_cursor value = c;
            struct dw_form f = dw_form_read (&c, u, kind, implicit);
            if (c.bad) break;
            switch (attr) {
            case 2: /* DW_AT_location, an absolute address or an address index */
                if (a.tag == 0x34 && (kind == 0x18 || kind == 9 || kind == 10)) {
                    dw_num bytes = kind == 10 ? dw_read (&value, 1) : dw_leb (&value, 0);
                    dw_cursor expr = dw_take (&value, bytes);
                    unsigned op = dw_read (&expr, 1);
                    if (op == 3 || op == 0xa1) {
                        variable.pc = op == 3 ? dw_read (&expr, u->addr) : dw_address (u, dw_leb (&expr, 0));
                        located = !expr.bad && expr.at == expr.size;
                    }
                }
                break;
            case 3: name = f; break;
            case 0x10: if (!depth) u->stmt = f.v; break;
            case 0x11: low = f; break;
            case 0x12: high = f; break;
            case 0x1b: dir = f; break;
            case 0x31: case 0x47: fn.origin = f.v + (kind == 0x10 ? 0 : u->start); break;
            case 0x3a: variable.file = f.v; break;
            case 0x3b: variable.line = f.v; break;
            case 0x55: ranges = f; break;
            case 0x58: fn.call_file = f.v; break;
            case 0x59: fn.call_line = f.v; break;
            case 0x6e: case 0x2007: link = f; break;
            case 0x72: u->strings = f.v; break;
            case 0x73: u->addresses = f.v; break;
            case 0x74: u->lists = f.v; break;
            }
        }
        if (c.bad) break;
        if (low.kind && low.kind != 1) low.v = dw_address (u, low.v);
        size_t parent = fn.parent;
        if (!depth) {
            u->dir = dw_text (u, dir);
            u->low = low.v;
        } else if (located && variable.line && u->stmt < dw_sec[LINE].size) {
            variable.end = variable.pc + 1;
            DW_APPEND (dw_rows, dw_nrows, variable);
        } else if (a.tag == 0x2e || a.tag == 0x1d || a.tag == 3) {
            fn.name = dw_text (u, name);
            fn.linkage = dw_text (u, link);
            fn.inlined = a.tag == 0x1d;
            DW_APPEND (dw_funcs, dw_nfunc, fn);
            parent = dw_nfunc;
            if (ranges.kind) dw_ranges (u, ranges, parent);
            else if (low.kind && high.kind) {
                if (!dw_addr_form (high)) high.v += low.v;
                else if (high.kind != 1) high.v = dw_address (u, high.v);
                dw_span (low.v, high.v, parent);
            }
        }
        if (a.children) {
            if (++depth >= sizeof parents / sizeof *parents) break;
            parents[depth] = parent;
        } else if (!depth) break;
    }
    free (table);
}

static const char *
dw_name (size_t index)
{
    const char *name = NULL;
    for (int i = 0; index && i < 32; i++) {
        struct dw_func *fn = dw_funcs + index - 1;
        if (fn->linkage) return fn->linkage;
        if (fn->name) name = fn->name;
        if (!fn->origin) break;
        size_t lo = 0, hi = dw_nfunc;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (dw_funcs[mid].die < fn->origin) lo = mid + 1;
            else hi = mid;
        }
        if (lo == dw_nfunc || dw_funcs[lo].die != fn->origin) break;
        index = lo + 1;
    }
    return name;
}

static void
dw_old_file (dw_cursor *c, struct dw_cu *u, const char *name)
{
    struct dw_file f = {name, dw_leb (c, 0)};
    dw_leb (c, 0);
    dw_leb (c, 0);
    if (!c->bad) DW_APPEND (u->files, u->nfiles, f);
}

/* DWARF 5 carries a column description before each directory/file table. */
static void
dw_paths (dw_cursor *c, struct dw_cu *u, int files)
{
    unsigned columns = dw_read (c, 1);
    dw_num content[256], kind[256];
    for (unsigned i = 0; i < columns; i++) {
        content[i] = dw_leb (c, 0);
        kind[i] = dw_leb (c, 0);
    }
    dw_num count = dw_leb (c, 0);
    if (count > c->size - c->at) { dw_fail (c); return; }
    for (dw_num i = 0; i < count && !c->bad; i++) {
        struct dw_file f = {0};
        size_t start = c->at;
        for (unsigned j = 0; j < columns; j++) {
            struct dw_form v = dw_form_read (c, u, kind[j], 0);
            if (content[j] == 1) f.name = dw_text (u, v);
            if (content[j] == 2) f.dir = v.v;
        }
        if (start == c->at) { dw_fail (c); return; }
        if (files) DW_APPEND (u->files, u->nfiles, f);
        else DW_APPEND (u->dirs, u->ndirs, f.name);
    }
}

static void
dw_lines (struct dw_cu *u)
{
    dw_cursor section = dw_at (LINE, u->stmt);
    unsigned width;
    dw_cursor c = dw_unit (&section, &width);
    u->line_version = dw_read (&c, 2);
    if (u->line_version < 2 || u->line_version > 5) return;
    if (u->line_version == 5) {
        u->addr = dw_read (&c, 1);
        if (dw_read (&c, 1) || (u->addr != 4 && u->addr != 8)) return;
    }
    dw_cursor header = dw_take (&c, dw_read (&c, width));
    unsigned step = dw_read (&header, 1), ops = u->line_version >= 4 ? dw_read (&header, 1) : 1;
    dw_read (&header, 1); /* default_is_stmt */
    int delta = (int8_t)dw_read (&header, 1);
    unsigned range = dw_read (&header, 1), first = dw_read (&header, 1);
    if (!range || !first || !ops) return;
    dw_cursor lengths = dw_take (&header, first - 1);
    if (u->line_version == 5) {
        u->offset = width;
        dw_paths (&header, u, 0);
        dw_paths (&header, u, 1);
    } else {
        const char *name;
        DW_APPEND (u->dirs, u->ndirs, u->dir);
        struct dw_file empty = {0};
        DW_APPEND (u->files, u->nfiles, empty);
        while ((name = dw_string (&header)) && *name) DW_APPEND (u->dirs, u->ndirs, name);
        while ((name = dw_string (&header)) && *name) dw_old_file (&header, u, name);
    }
    if (header.bad) return;
    struct dw_row initial = {.unit = u, .line = 1, .file = 1}, row = initial, previous = {0};
    dw_num op = 0;
    while (c.at < c.size) {
        unsigned code = dw_read (&c, 1);
        int emit = 0, end = 0;
        dw_num advance = 0;
        if (code >= first) {
            advance = (code - first) / range;
            row.line += delta + (int)((code - first) % range);
            emit = 1;
        } else switch (code) {
        case 0: {
            dw_cursor ext = dw_take (&c, dw_leb (&c, 0));
            switch (dw_read (&ext, 1)) {
            case 1: end = emit = 1; break;
            case 2: row.pc = dw_read (&ext, u->addr); op = 0; break;
            case 3: {
                const char *name = dw_string (&ext);
                if (name) dw_old_file (&ext, u, name);
                break;
            }
            case 4: row.disc = dw_leb (&ext, 0); break;
            }
            if (ext.bad) return;
            break;
        }
        case 1: emit = 1; break;
        case 2: advance = dw_leb (&c, 0); break;
        case 3: row.line += dw_leb (&c, 1); break;
        case 4: row.file = dw_leb (&c, 0); break;
        case 8: advance = (255 - first) / range; break;
        case 9: row.pc += dw_read (&c, 2); op = 0; break;
        default:
            for (unsigned k = 0; k < lengths.p[code - 1]; k++) dw_leb (&c, 0);
        }
        op += advance;
        row.pc += step * (op / ops);
        op %= ops;
        if (emit && !c.bad) {
            /* Same-PC views replace the preceding view. A sequence ends at
               an exclusive bound and must never fill a gap before the next. */
            if (previous.unit && previous.pc < row.pc) {
                previous.end = row.pc;
                DW_APPEND (dw_rows, dw_nrows, previous);
            }
            if (end) {
                previous.unit = NULL;
                row = initial;
                op = 0;
            } else {
                previous = row;
                row.disc = 0;
            }
        }
    }
}

static int
dw_row_order (const void *a, const void *b)
{
    const struct dw_row *x = a, *y = b;
    return (x->pc > y->pc) - (x->pc < y->pc);
}

static int
dw_span_order (const void *a, const void *b)
{
    const struct dw_span *x = a, *y = b;
    return (x->lo > y->lo) - (x->lo < y->lo);
}

static void
dw_parse (void)
{
    dw_load ();
    dw_cursor c = dw_sec[INFO];
    while (c.at < c.size) {
        struct dw_cu *u = dw_resize (NULL, 1, sizeof *u);
        *u = (struct dw_cu){ .start = c.at, .stmt = UINT64_MAX };
        dw_cursor unit = dw_unit (&c, &u->offset);
        if (unit.size) dw_info (unit, u);
        if (u->stmt < dw_sec[LINE].size) dw_lines (u);
        else free (u);
    }
    if (dw_nspan) qsort (dw_spans, dw_nspan, sizeof *dw_spans, dw_span_order);
    dw_num end = 0;
    for (size_t i = 0; i < dw_nspan; i++) {
        if (dw_spans[i].hi > end) end = dw_spans[i].hi;
        dw_spans[i].max_end = end;
    }
    if (dw_nrows) qsort (dw_rows, dw_nrows, sizeof *dw_rows, dw_row_order);
}

static const struct dw_row *
dw_lookup (dw_num pc)
{
    size_t lo = 0, hi = dw_nrows;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (dw_rows[mid].pc <= pc) lo = mid + 1;
        else hi = mid;
    }
    return lo && dw_rows[lo - 1].end > pc ? &dw_rows[lo - 1] : NULL;
}

static size_t
dw_function (dw_num pc)
{
    /* The deepest inline DIE follows its parents. Search backwards only
       while some earlier range can still contain this address. */
    size_t best = 0, lo = 0, hi = dw_nspan;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (dw_spans[mid].lo <= pc) lo = mid + 1;
        else hi = mid;
    }
    while (lo && dw_spans[lo - 1].max_end > pc) {
        struct dw_span *s = dw_spans + --lo;
        if (s->hi > pc && s->func > best) best = s->func;
    }
    return best;
}
#undef DW_APPEND
#endif
