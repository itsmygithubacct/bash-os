/* SPDX-License-Identifier: MIT */
/* nm: the symbols of object files. Written for bash-os from nm(1), elf(5) and
   the observed behaviour of binutils 2.44. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "demangle.h"
#include "elf-read.h"

static cf_parser cpp_parser;
static struct cf_options cpp_options = CF_DEFAULT;

enum nm_form { NM_BSD, NM_POSIX, NM_SYSV, NM_NAMES };

struct nm_symbol { const char *name, *bare, *section; size_t at; char *versioned; uint64_t value, size; char letter; unsigned char type, bind; int absent; };

static struct {
    enum nm_form form;
    int radix, all, file, dynamic, outside, undefined, defined, weakless, sizes, by_value, by_size, unsorted, reverse,
        index, quiet, plain, mapped, decode, many;
} nm;

/* ---- reading ---- */

static char
nm_letter (const struct er_file *f, const struct nm_symbol *y, uint32_t section)
{
    if (section == SHN_COMMON) return 'C';
    int weak = y->bind == STB_WEAK, object = y->type == STT_OBJECT;
    if (section == SHN_UNDEF) return weak ? object ? 'v' : 'w' : 'U';
    if (y->type == STT_GNU_IFUNC) return 'i';
    if (weak) return object ? 'V' : 'W';
    if (y->bind == STB_GNU_UNIQUE) return 'u';
    if (y->bind != STB_GLOBAL && y->bind != STB_LOCAL) return '?';
    char c = '?';
    if (section == SHN_ABS || section >= f->count) c = 'a';
    else {
        const struct er_section *s = &f->sections[section];
        if (s->flags & SHF_EXECINSTR) c = 't';
        else if (s->flags & SHF_ALLOC) c = s->type == SHT_NOBITS ? 'b' : s->flags & SHF_WRITE ? 'd' : 'r';
        else if (!strncmp (s->name, ".debug", 6) || !strncmp (s->name, ".zdebug", 7) || !strncmp (s->name, ".gnu.debug", 10)
                 || !strncmp (s->name, ".line", 5) || !strncmp (s->name, ".stab", 5)) c = 'N';
        else if (s->type != SHT_NOBITS && !(s->flags & SHF_WRITE)) c = 'n';
    }
    return y->bind == STB_GLOBAL && c != '?' ? toupper ((unsigned char) c) : c;
}

/* Marks for the assembler in code of ARM and RISC-V, as $x and $d.1. */
static int
nm_mark (const struct er_file *f, const char *name)
{
    if (*name != '$') return 0;
    if (f->machine == EM_ARM) return strchr ("atd", name[1]) && name[1] && (!name[2] || name[2] == '.');
    if (f->machine == EM_AARCH64) return strchr ("xd", name[1]) && name[1] && (!name[2] || name[2] == '.');
    return f->machine == EM_RISCV && (name[1] == 'x' || (name[1] == 'd' && (!name[2] || name[2] == '.')));
}

/* The name of version WHICH, from the needed or the defined ones. */
static const char *
nm_version (const struct er_file *f, unsigned which, int *needed)
{
    for (size_t i = 0; i < f->count; i++) {
        const struct er_section *s = &f->sections[i];
        if ((s->type != SHT_GNU_verneed && s->type != SHT_GNU_verdef) || s->offset > f->size || s->size > f->size - s->offset) continue;
        *needed = s->type == SHT_GNU_verneed;
        uint64_t end = s->offset + s->size, at = s->offset;
        for (int guard = 0; guard < 65536 && at + 16 <= end; guard++) {
            uint64_t next;
            if (*needed) {              /* version count file aux next */
                uint64_t aux = at + er_number (f, at + 8, 4);
                for (unsigned k = (unsigned) er_number (f, at + 2, 2); k && aux + 16 <= end; k--) {
                    if ((er_number (f, aux + 6, 2) & 0x7fff) == which) return er_string (f, s->link, er_number (f, aux + 8, 4));
                    uint64_t step = er_number (f, aux + 12, 4);
                    if (!step) break;
                    aux += step;
                }
                next = er_number (f, at + 12, 4);
            } else {                    /* version flags index count hash aux next */
                if ((er_number (f, at + 4, 2) & 0x7fff) == which) {
                    if (er_number (f, at + 2, 2) & VER_FLG_BASE) return NULL;
                    return er_string (f, s->link, er_number (f, at + er_number (f, at + 12, 4), 4));
                }
                next = er_number (f, at + 16, 4);
            }
            if (!next) break;
            at += next;
        }
    }
    return NULL;
}

static struct nm_symbol *
nm_read (const struct er_file *f, size_t *count, int *any)
{
    size_t which = 0, versions = 0, wide = 0;
    *count = *any = 0;
    for (size_t i = 0; i < f->count; i++) {
        if (f->sections[i].type == (nm.dynamic ? SHT_DYNSYM : SHT_SYMTAB) && !which) which = i;
        if (f->sections[i].type == SHT_GNU_versym) versions = i;
        if (f->sections[i].type == SHT_SYMTAB_SHNDX) wide = i;
    }
    const struct er_section *t = which ? &f->sections[which] : NULL;
    size_t step = f->wide ? 24 : 16;
    if (!t || t->offset > f->size || t->size > f->size - t->offset) return NULL;
    size_t n = t->size / step;
    struct nm_symbol *all = calloc (n + 1, sizeof *all);
    if (!all) return NULL;
    for (size_t i = 1; i < n; i++) {
        size_t at = t->offset + i * step;
        struct nm_symbol *y = &all[*count];
        memset (y, 0, sizeof *y);
        unsigned info = (unsigned) er_number (f, at + (f->wide ? 4 : 12), 1);
        uint32_t section = (uint32_t) er_number (f, at + (f->wide ? 6 : 14), 2);
        y->name = er_string (f, t->link, er_number (f, at, 4));
        y->value = er_number (f, at + (f->wide ? 8 : 4), f->wide ? 8 : 4);
        y->size = er_number (f, at + (f->wide ? 16 : 8), f->wide ? 8 : 4);
        y->type = info & 15;
        y->bind = info >> 4;
        if (section == SHN_XINDEX && wide) section = (uint32_t) er_number (f, f->sections[wide].offset + 4 * i, 4);
        y->bare = y->name;
        y->at = i;
        *any = 1;
        if (y->type == STT_SECTION || y->type == STT_FILE) {
            if (!nm.all) continue;
            if (y->type == STT_SECTION && !*y->name && section < f->count) y->bare = y->name = f->sections[section].name;
        }
        if (!nm.mapped && nm_mark (f, y->name)) continue;
        y->absent = section == SHN_UNDEF;
        y->letter = nm_letter (f, y, section);
        y->section = y->absent ? "*UND*" : section == SHN_COMMON ? "*COM*" : section == SHN_ABS || section >= f->count ? "*ABS*" : f->sections[section].name;
        if (section == SHN_COMMON) y->value = y->size;
        /* In an object file that is not linked yet it counts from the section. */
        else if (f->type == ET_REL && !y->absent && section < f->count) y->value += f->sections[section].addr;
        if (nm.outside && y->bind == STB_LOCAL) continue;
        if (nm.undefined && !y->absent) continue;
        if (nm.defined && y->absent) continue;
        if (nm.weakless && y->bind == STB_WEAK) continue;
        if (nm.by_size && (y->absent || !y->size)) continue;
        if (nm.plain) {
            const char *at_sign = strchr (y->name, '@');
            if (at_sign && (y->versioned = strndup (y->name, at_sign - y->name)))
                y->name = y->versioned;
        }
        if (nm.dynamic && versions && !nm.plain && f->sections[versions].size / 2 > i) {
            unsigned v = (unsigned) er_number (f, f->sections[versions].offset + 2 * i, 2);
            int needed = 0;
            const char *name = (v & 0x7fff) > 1 ? nm_version (f, v & 0x7fff, &needed) : NULL;
            if (name && *name && strcmp (name, y->name)
                && asprintf (&y->versioned, "%s%s%s", y->name, needed || v & 0x8000 || y->absent ? "@" : "@@", name) > 0) y->name = y->versioned;
        }
        ++*count;
    }
    return all;
}

/* ---- order ---- */

static int
nm_compare (const void *a, const void *b)
{
    const struct nm_symbol *x = a, *y = b;
    int c = 0;
    if (nm.by_size) c = (x->size > y->size) - (x->size < y->size);
    else if (nm.by_value) c = x->absent != y->absent ? y->absent - x->absent : x->absent ? 0 : (x->value > y->value) - (x->value < y->value);
    if (!c) c = strcoll (x->bare, y->bare);
    if (!c && nm.by_size) c = (x->value > y->value) - (x->value < y->value);
    if (!c) c = (x->at > y->at) - (x->at < y->at);
    return nm.reverse ? -c : c;
}

/* ---- writing ---- */

static void
nm_value (uint64_t n, int width)
{
    printf (nm.radix == 8 ? "%0*llo" : nm.radix == 10 ? "%0*llu" : "%0*llx", width, (unsigned long long) n);
}

static void
nm_line (const struct nm_symbol *y, int width, const char *archive, const char *file)
{
    static const char *const types[] = { "NOTYPE", "OBJECT", "FUNC", "SECTION", "FILE", "COMMON", "TLS" };
    char other[32];
    switch (nm.form) {
        case NM_NAMES: puts (y->name); return;
        case NM_BSD:
            if (nm.file) printf (archive ? "%s:%s:" : "%s:", archive ? archive : file, file);
            if (y->absent) printf ("%*s", width, "");
            else {
                nm_value (nm.by_size && !nm.sizes ? y->size : y->value, width);
                if (nm.sizes && y->size) {
                    putchar (' ');
                    nm_value (y->size, width);
                }
            }
            printf (" %c %s\n", y->letter, y->name);
            return;
        case NM_POSIX:
            if (nm.file) printf (archive ? "%s[%s]: " : "%s: ", archive ? archive : file, file);
            printf ("%s %c ", y->name, y->letter);
            if (y->absent) fputs ("        ", stdout);
            else {
                nm_value (y->value, 0);
                putchar (' ');
                if (y->size) nm_value (y->size, 0);
            }
            putchar ('\n');
            return;
        case NM_SYSV:
            if (nm.file) printf (archive ? "%s:%s:" : "%s:", archive ? archive : file, file);
            printf ("%-20s|", y->name);
            if (y->absent) printf ("%*s", width, "");
            else nm_value (y->value, width);
            if (y->type < 7) snprintf (other, sizeof other, "%s", types[y->type]);
            else snprintf (other, sizeof other, y->type >= STT_LOPROC ? "<processor specific>: %d" : y->type >= STT_LOOS ? "<OS specific>: %d" : "<unknown>: %d", y->type);
            printf ("|   %c  |%18s|", y->letter, other);
            if (y->size) nm_value (y->size, width);
            else printf ("%*s", width, "");
            printf ("|     |%s\n", y->section);
    }
}

static void
nm_file (const struct er_file *f, const char *name, const char *archive)
{
    size_t count;
    int any, width = f->wide ? 16 : 8;
    if (nm.form == NM_NAMES)
        ;
    else if (nm.form == NM_BSD) {
        if (!nm.file && (archive || nm.many)) printf ("\n%s:\n", name);
    } else if (nm.form == NM_POSIX) {
        if (!nm.file && archive) printf ("%s[%s]:\n", archive, name);
        else if (!nm.file && nm.many) printf ("%s:\n", name);
    } else {
        printf (nm.undefined ? "\n\nUndefined symbols from " : "\n\nSymbols from ");
        printf (archive ? "%s[%s]:\n\n" : "%s:\n\n", archive ? archive : name, name);
        puts (f->wide ? "Name                  Value           Class        Type         Size             Line  Section\n"
                      : "Name                  Value   Class        Type         Size     Line  Section\n");
    }
    struct nm_symbol *all = nm_read (f, &count, &any);
    if (!any && !nm.quiet) {
        fflush (stdout);
        fprintf (stderr, "nm: %s: no symbols\n", name);
    }
    if (all && !nm.unsorted) qsort (all, count, sizeof *all, nm_compare);
    for (size_t i = 0; i < count; i++) {
        if (!interrupt_state) {
            if (nm.decode) all[i].name = cf_render (&cpp_parser, all[i].name, cpp_options, CF_BFD);
            nm_line (&all[i], width, archive, name);
            cf_clear (&cpp_parser);
        }
        free (all[i].versioned);
    }
    free (all);
}

static int
nm_unknown (const char *name)
{
    fflush (stdout);
    fprintf (stderr, "nm: %s: file format not recognized\n", name);
    return 1;
}

/* The index of an archive: which member has which symbol. */
static void
nm_index (const struct er_map *m)
{
    struct er_member in, of;
    size_t at = 0;
    if (!er_member (m, &at, &in) || (in.kind != '/' && in.kind != 'S')) return;
    struct er_file raw = { .data = in.data, .size = in.size, .swapped = 1 };
    int w = in.kind == 'S' ? 8 : 4;
    uint64_t n = er_number (&raw, 0, w), last = 0;
    puts ("\nArchive index:");
    if (n > in.size / w) return;
    const char *p = (const char *) in.data + w * (n + 1), *end = (const char *) in.data + in.size;
    *of.name = 0;
    for (uint64_t i = 0; i < n && p < end && memchr (p, 0, end - p); i++, p += strlen (p) + 1) {
        uint64_t member = er_number (&raw, w * (i + 1), w);
        if (member != last) {
            /* From the start each time, for the table of long names. */
            size_t next = 0;
            while (er_member (m, &next, &of) && of.at != member)
                ;
            last = member;
        }
        printf ("%s in %s\n", nm.decode ? cf_render (&cpp_parser, p, cpp_options, CF_BFD) : p, of.name);
        cf_clear (&cpp_parser);
    }
}

static int
nm_path (const char *path)
{
    struct er_map m;
    struct er_file f;
    int status = 0;
    if (!er_map ("nm", path, &m)) return 1;
    if (!m.size) status = 1;
    else if (er_is_archive (&m)) {
        if (nm.many && nm.form == NM_BSD) printf ("\n%s:\n", path);
        if (nm.index) nm_index (&m);
        struct er_member in;
        for (size_t at = 0; !interrupt_state && er_member (&m, &at, &in);) {
            if (in.kind) continue;
            if (!er_contents ("nm", &m, &in)) break;
            if (er_open (&f, in.data, in.size)) nm_file (&f, in.name, path);
            else nm_unknown (in.name);
            er_close (&f);
            er_unmap (&in.own);
        }
    } else {
        if (er_open (&f, m.data, m.size)) nm_file (&f, path, NULL);
        else status = nm_unknown (path);
        er_close (&f);
    }
    er_unmap (&m);
    return status;
}

static void
nm_usage (FILE *to)
{
    fputs ("Usage: nm [option(s)] [file(s)]\n Show the symbols of object files, programs and libraries, or of a.out\n"
           "  -a, --debug-syms        Also those of sections and source files\n"
           "  -A, -o, --print-file-name  The file before each symbol\n"
           "  -D, --dynamic           The symbols for the dynamic loader\n"
           "  -f, --format=FORMAT     bsd, posix, sysv or just-symbols; -B, -P and -j are three of them\n"
           "  -g, --extern-only       Only those seen from outside\n"
           "  -n, -v, --numeric-sort  In the order of the addresses\n"
           "  -p, --no-sort           In the order of the file\n"
           "  -r, --reverse-sort      In the reverse order\n"
           "  -s, --print-armap       Also the index of an archive\n"
           "  -S, --print-size        Also the sizes\n"
           "      --size-sort         In the order of the sizes\n"
           "  -t, --radix=RADIX       Numbers in d, o or x\n"
           "  -u, --undefined-only    Only those that are needed\n"
           "  -C, --demangle[=STYLE]  Decode symbol names using the selected style\n"
           "      --no-demangle       Keep original symbol names\n"
           "      --[no-]recurse-limit  Control the decoder input limit\n"
           "  -U, --defined-only      Only those that are here\n"
           "  -W, --no-weak           No weak ones\n"
           "      --quiet             No word about files without symbols\n"
           "      --with-symbol-versions, --without-symbol-versions\n"
           "  -h, --help              Show this\n"
           "  -V, --version           Show the version\n", to);
}

int
nm_builtin (WORD_LIST *list)
{
    enum { NM_BY_SIZE = 1, NM_QUIET, NM_SPECIAL, NM_WITH, NM_WITHOUT, NM_OFF, NM_LIMIT, NM_UNLIMIT, NM_SKIP };
    static const struct bos_longopt longs[] = {
        { "debug-syms", BOS_NO_ARG, 'a' }, { "demangle", BOS_OPT_ARG, 'C' }, { "dynamic", BOS_NO_ARG, 'D' },
        { "extern-only", BOS_NO_ARG, 'g' }, { "format", BOS_REQ_ARG, 'f' }, { "help", BOS_NO_ARG, 'h' },
        { "ifunc-chars", BOS_REQ_ARG, NM_SKIP }, { "just-symbols", BOS_NO_ARG, 'j' }, { "line-numbers", BOS_NO_ARG, 'l' },
        { "no-cplus", BOS_NO_ARG, NM_OFF }, { "no-demangle", BOS_NO_ARG, NM_OFF }, { "no-recurse-limit", BOS_NO_ARG, NM_UNLIMIT },
        { "no-recursion-limit", BOS_NO_ARG, NM_UNLIMIT }, { "no-sort", BOS_NO_ARG, 'p' }, { "numeric-sort", BOS_NO_ARG, 'n' },
        { "plugin", BOS_REQ_ARG, NM_SKIP }, { "portability", BOS_NO_ARG, 'P' }, { "print-armap", BOS_NO_ARG, 's' },
        { "print-file-name", BOS_NO_ARG, 'A' }, { "print-size", BOS_NO_ARG, 'S' }, { "quiet", BOS_NO_ARG, NM_QUIET },
        { "radix", BOS_REQ_ARG, 't' }, { "recurse-limit", BOS_NO_ARG, NM_LIMIT }, { "recursion-limit", BOS_NO_ARG, NM_LIMIT },
        { "reverse-sort", BOS_NO_ARG, 'r' }, { "size-sort", BOS_NO_ARG, NM_BY_SIZE }, { "special-syms", BOS_NO_ARG, NM_SPECIAL },
        { "synthetic", BOS_NO_ARG, NM_SKIP }, { "target", BOS_REQ_ARG, NM_SKIP }, { "defined-only", BOS_NO_ARG, 'U' },
        { "undefined-only", BOS_NO_ARG, 'u' }, { "unicode", BOS_REQ_ARG, NM_SKIP }, { "version", BOS_NO_ARG, 'V' },
        { "no-weak", BOS_NO_ARG, 'W' }, { "with-symbol-versions", BOS_NO_ARG, NM_WITH },
        { "without-symbol-versions", BOS_NO_ARG, NM_WITHOUT }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, status = -1;
    memset (&nm, 0, sizeof nm);
    cpp_options = (struct cf_options)CF_DEFAULT;
    nm.radix = 16;
    bos_getopt_init (&g, "nm", "aABCDef:ghjlnopPrsSt:uUvVWX:", longs, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'a': nm.all = 1; break;
            case 'A': case 'o': nm.file = 1; break;
            case 'B': nm.form = NM_BSD; break;
            case 'C':
                if (!cf_style (&cpp_options, g.optarg)) {
                    fprintf (stderr, "nm: unknown demangling style `%s'\n", g.optarg);
                    fflush (stderr);
                    status = 1;
                }
                nm.decode = cpp_options.style != CF_NONE;
                break;
            case NM_OFF: nm.decode = 0; break;
            case NM_LIMIT: case NM_UNLIMIT: cpp_options.limit = c == NM_LIMIT; break;
            case 'D': nm.dynamic = 1; break;
            case 'f':
                switch (*g.optarg) {
                    case '0': case 'b': case 'B': nm.form = NM_BSD; break;
                    case '1': case 'p': case 'P': nm.form = NM_POSIX; break;
                    case '2': case 's': case 'S': nm.form = NM_SYSV; break;
                    case 'j': nm.form = NM_NAMES; break;
                    default: fprintf (stderr, "nm: %s: invalid output format\n", g.optarg); status = 1;
                }
                break;
            case 'g': nm.outside = 1; break;
            case 'j': nm.form = NM_NAMES; break;
            case 'n': case 'v': nm.by_value = 1; nm.unsorted = nm.by_size = 0; break;
            case 'p': nm.unsorted = 1; nm.by_value = nm.by_size = 0; break;
            case NM_BY_SIZE: nm.by_size = 1; nm.unsorted = nm.by_value = 0; break;
            case 'P': nm.form = NM_POSIX; break;
            case 'r': nm.reverse = 1; break;
            case 's': nm.index = 1; break;
            case 'S': nm.sizes = 1; break;
            case 't':
                nm.radix = *g.optarg == 'd' ? 10 : *g.optarg == 'o' ? 8 : 16;
                if (!*g.optarg || !strchr ("dox", *g.optarg)) {
                    fprintf (stderr, "nm: %s: invalid radix\n", g.optarg);
                    status = 1;
                }
                break;
            case 'u': nm.undefined = 1; nm.defined = 0; break;
            case 'U': nm.defined = 1; nm.undefined = 0; break;
            case 'W': nm.weakless = 1; break;
            case NM_QUIET: nm.quiet = 1; break;
            case NM_SPECIAL: nm.mapped = 1; break;
            case NM_WITH: nm.plain = 0; break;
            case NM_WITHOUT: nm.plain = 1; break;
            case 'e': case 'l': case 'X': case NM_SKIP: break;
            case 'V': puts ("nm (bash-os)"); status = 0; break;
            case 'h': nm_usage (stdout); status = 0; break;
            default: nm_usage (stderr); status = 1; break;
        }
    if (status < 0) {
        status = 0;
        nm.many = g.noperands > 1;
        if (!g.noperands) status = nm_path ("a.out");
        for (int i = 0; i < g.noperands && !interrupt_state; i++) status += nm_path (g.operands[i]);
    }
    bos_getopt_free (&g);
    QUIT;
    return sh_chkwrite (status);
}

char *nm_doc[] = {
    "Show the symbols of object files, programs and libraries.",
    "",
    "Each has its address, a letter and its name. The letters: T program, D data,",
    "B data that starts as zeros, R data that is only read, A a fixed number,",
    "C common, U needed from elsewhere, W and V weak, w and v weak and needed,",
    "i chosen when loaded, u unique, N for debuggers. Small letters are local.",
    "",
    "  -a  also those of sections and source files",
    "  -A  the file before each symbol",
    "  -D  the symbols for the dynamic loader, with their versions",
    "  -f FORMAT  bsd, posix (-P), sysv or just-symbols (-j)",
    "  -g  only those seen from outside; -u only needed ones, -U only others",
    "  -n  in the order of the addresses; -p as in the file; -r reversed",
    "  --size-sort  in the order of the sizes",
    "  -s  also the index of an archive",
    "  -S  also the sizes",
    "  -t RADIX  numbers in d, o or x",
    "  -W  no weak ones",
    "",
    "Without a FILE it is a.out. Names of C++ are not decoded, also with -C, and",
    "-l shows no lines of the source; --synthetic adds nothing.",
    "",
    "Exit status: how many files could not be read or are of another kind.",
    (char *) NULL
};

struct builtin nm_struct = {
    "nm", nm_builtin, BUILTIN_ENABLED, nm_doc, "nm [-aADgnprsSuUW] [-f FORMAT] [-t RADIX] [--size-sort] [FILE]...", 0
};
