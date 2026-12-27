/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "run-apart.h"
#include "gnu-longopt.h"
#include "demangle.h"
#include "addr2line-dwarf.h"
#include <ctype.h>
#include <inttypes.h>

static cf_parser cpp_parser;
static struct cf_options cpp_options = CF_DEFAULT;

static int demangle, addresses, functions, pretty, inlines, basenames;
static size_t selected;
static const struct er_section *symbols;

static void
usage (FILE *out)
{
    fputs ("Usage: addr2line [option(s)] [addr(s)]\n"
           "Find source locations for hexadecimal addresses or symbol+offset.\n"
           "Without operands, read one lookup per line from standard input.\n"
           "  @FILE                 Load arguments from FILE\n"
           "  -a --addresses        Include the address in each result\n"
           "  -b --target=FORMAT    Select an object format\n"
           "  -e --exe=FILE         Look up addresses in FILE (default a.out)\n"
           "  -f --functions        Include the enclosing function\n"
           "  -i --inlines          Follow inline calls out to their callers\n"
           "  -j --section=NAME     Interpret addresses as offsets within NAME\n"
           "  -p --pretty-print     Use a single line per frame\n"
           "  -s --basenames        Omit source directories\n"
           "  -C --demangle[=STYLE] Request readable symbol names\n"
           "  -r --no-recurse-limit Disable the demangler recursion bound\n"
           "  -R --recurse-limit    Restore the demangler recursion bound\n"
           "  -h --help             Show this summary\n"
           "  -v --version          Print version information\n", out);
}

static int
one_of (const char *s, const char *const *values)
{
    for (; *values; values++) if (!strcmp (s, *values)) return 1;
    return 0;
}

static int
open_object (const char *path, const char *target, const char *section)
{
    static const char *const targets[] = {
        "default", "elf64-x86-64", "elf32-i386", "elf32-iamcu", "elf32-x86-64",
        "elf64-little", "elf64-big", "elf32-little", "elf32-big", "binary",
        "pei-i386", "pe-x86-64", "pei-x86-64", "pe-bigobj-x86-64", "pe-i386",
        "pdb", "srec", "symbolsrec", "verilog", "tekhex", "ihex", "plugin", NULL
    };
    struct er_map file;
    if (!er_map ("addr2line", path, &file) || !file.size) return 0;
    const char *why = NULL;
    if (!one_of (target, targets)) why = "invalid bfd target";
    else if (!strcmp (target, "binary")) {
        if (!section || !strcmp (section, ".data")) return 1;
    } else if (er_is_archive (&file)) why = "cannot get addresses from archive";
    else if (!er_open (&elf, file.data, file.size) || (elf.wide && file.size < 64))
        why = "file format not recognized";
    if (why) {
        fprintf (stderr, "addr2line: %s: %s\n", path, why);
        return 0;
    }
    for (size_t i = 1; i < elf.count; i++) {
        struct er_section *s = elf.sections + i;
        if (section && !selected && s->type != SHT_SYMTAB
            && (s->type != SHT_STRTAB || (s->flags & SHF_ALLOC))
            && !strcmp (section, s->name)) selected = i;
        if (s->type == SHT_SYMTAB || (!symbols && s->type == SHT_DYNSYM))
            if (dw_valid (s)) symbols = s;
    }
    if (section && !selected) {
        fprintf (stderr, "addr2line: %s: cannot find section %s\n", path, section);
        return 0;
    }
    dw_parse ();
    return 1;
}

static dw_num
parse_address (const char *s)
{
    while (isspace ((unsigned char)*s)) s++;
    const char *plus = strchr (s, '+');
    if (isdigit ((unsigned char)*s) || (!plus && isxdigit ((unsigned char)*s)))
        return strtoull (s, NULL, 16);
    if (plus == s && symbols && symbols->type == SHT_SYMTAB) return strtoull (s + 1, NULL, 0);
    if (!symbols) return 0;
    size_t len = strcspn (s, "+ \t\r\n");
    if (!len) return 0;
    for (size_t i = 0; i < symbols->size / (elf.wide ? 24 : 16); i++) {
        struct dw_symbol sym = dw_symbol_at (symbols, i);
        if (!strncmp (s, sym.name, len) && !sym.name[len]) {
            const char *offset = plus ? plus + 1 : "";
            dw_num add = !strncmp (offset, "0b", 2) ? strtoull (offset + 2, NULL, 2)
                                                     : strtoull (offset, NULL, 0);
            return sym.value + add;
        }
    }
    return 0;
}

/* When debug information is absent, binutils uses the preceding function
   or untyped label and, where unambiguous, its STT_FILE marker. Build the
   index lazily, since a line table often answers every query. */
struct label {
    dw_num value;
    size_t section, order;
    const char *name, *file;
    int local;
};

static int
label_order (const void *a, const void *b)
{
    const struct label *x = a, *y = b;
    if (x->section != y->section) return x->section < y->section ? -1 : 1;
    if (x->value != y->value) return x->value < y->value ? -1 : 1;
    return (x->order > y->order) - (x->order < y->order);
}

static const char *
nearest_symbol (size_t section, dw_num pc, const char **file)
{
    static struct label *labels;
    static size_t count, files;
    if (!symbols) return NULL;
    if (!labels) {
        const char *source = NULL;
        size_t entries = symbols->size / (elf.wide ? 24 : 16);
        labels = dw_resize (NULL, 1, sizeof *labels);
        for (size_t i = 0; i < entries; i++) {
            struct dw_symbol sym = dw_symbol_at (symbols, i);
            if (sym.type == STT_FILE) { source = sym.name; files++; continue; }
            if (!sym.section || sym.section >= elf.count || !*sym.name) continue;
            if (sym.type != STT_FUNC && sym.type != STT_NOTYPE && sym.type != 10) continue;
            if (count && !(count & (count - 1))) labels = dw_resize (labels, 2 * count, sizeof *labels);
            /* Prefer functions and break ties by the first table entry. */
            size_t order = sym.type == STT_FUNC ? 2 * entries - i : entries - i;
            labels[count++] = (struct label){sym.value, sym.section, order, sym.name, source, sym.bind == STB_LOCAL};
        }
        qsort (labels, count, sizeof *labels, label_order);
    }
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        struct label *s = labels + mid;
        if (s->section < section || (s->section == section && s->value <= pc)) lo = mid + 1;
        else hi = mid;
    }
    if (!lo || labels[lo - 1].section != section) return NULL;
    struct label *s = labels + lo - 1;
    *file = s->local || files <= 1 ? s->file : NULL;
    return s->name;
}

static void
source_path (struct dw_cu *u, dw_num index, const char *fallback)
{
    const char *name = fallback, *dir = NULL;
    if (u && index < u->nfiles) {
        struct dw_file *file = u->files + index;
        name = file->name;
        if (file->dir < u->ndirs) dir = u->dirs[file->dir];
    }
    if (!name || !*name) name = "??";
    if (basenames) {
        const char *slash = strrchr (name, '/');
        if (slash) name = slash + 1;
    } else if (*name != '/' && u) {
        if ((!dir || *dir != '/') && u->dir && *u->dir && dir != u->dir)
            printf ("%s/", u->dir);
        if (dir && *dir) printf ("%s/", dir);
    }
    fputs (name, stdout);
}

static void
lookup (const char *s)
{
    dw_num address = parse_address (s);
    if (addresses)
        printf ("0x%0*" PRIx64 "%s", elf.wide ? 16 : 8, elf.wide ? address : (uint32_t)address,
                pretty ? ": " : "\n");
    const struct dw_row *row = NULL;
    const char *name = NULL, *fallback = NULL;
    size_t func = 0;
    for (size_t i = selected ? selected : 1; i < elf.count; i++) {
        struct er_section *sec = elf.sections + i;
        dw_num offset = selected ? address : address - sec->addr;
        if ((sec->flags & SHF_ALLOC) && offset < sec->size) {
            dw_num pc = section_base[i] + offset;
            row = dw_lookup (pc);
            func = dw_function (pc);
            name = dw_name (func);
            if (!name) name = nearest_symbol (i, sec->addr + offset, &fallback);
            if (row || name) break;
        }
        if (selected) break;
    }
    dw_num file = row ? row->file : 0, line = row ? row->line : 0;
    int found = row || name;
    for (;;) {
        if (functions) {
            const char *shown = name ? name : "??";
            if (name && demangle) shown = cf_render (&cpp_parser, name, cpp_options, CF_BFD);
            printf ("%s%s", shown, !pretty ? "\n" : found ? " at " : " ");
            cf_clear (&cpp_parser);
        }
        source_path (row ? row->unit : NULL, file, fallback);
        if (found && !line) fputs (":?", stdout);
        else printf (":%" PRIu64, line);
        if (row && row->disc) printf (" (discriminator %" PRIu64 ")", row->disc);
        putchar ('\n');
        if (!inlines || !func || !row) break;
        struct dw_func *fn = dw_funcs + func - 1;
        if (!fn->inlined || !fn->parent) break;
        file = fn->call_file;
        line = fn->call_line;
        func = fn->parent;
        name = dw_name (func);
        if (pretty) fputs (" (inlined by) ", stdout);
    }
    fflush (stdout);
}

static WORD_LIST **
argument (WORD_LIST **tail, const char *s, unsigned depth)
{
    static size_t total, words;
    if (*s == '@') {
        if (depth >= 64) {
            fputs ("addr2line: error: too many @-files encountered\n", stderr);
            _exit (1);
        }
        int fd = open (s + 1, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        struct stat st;
        int known = fd >= 0 && !fstat (fd, &st);
        if (known && S_ISDIR (st.st_mode)) {
            fputs ("addr2line: error: @-file refers to a directory\n", stderr);
            _exit (1);
        }
        if (known && S_ISREG (st.st_mode) && st.st_size >= 0
            && st.st_size <= (16 << 20) - total) {
            size_t size = st.st_size, n = 0;
            char *buf = dw_resize (NULL, size + 1, 1);
            total += size;
            while (n < size) {
                ssize_t got = read (fd, buf + n, size - n);
                if (got <= 0) break;
                n += got;
            }
            close (fd);
            buf[n] = 0;
            char *p = buf;
            while (*p) {
                while (isspace ((unsigned char)*p)) p++;
                if (!*p) break;
                char *start = p, *out = p;
                int quote = 0;
                while (*p) {
                    char ch = *p++;
                    if (!quote && isspace ((unsigned char)ch)) break;
                    if (ch == '\\' && *p) *out++ = *p++;
                    else if (quote && quote == ch) quote = 0;
                    else if (!quote && (ch == '\'' || ch == '"')) quote = ch;
                    else *out++ = ch;
                }
                *out = 0;
                tail = argument (tail, start, depth + 1);
            }
            free (buf);
            return tail;
        }
        if (fd >= 0) close (fd);
    }
    if (++words > 1000000) _exit (1);
    *tail = make_word_list (make_word (s), NULL);
    return &(*tail)->next;
}

static void
addr2line_main (int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        {"addresses", BOS_NO_ARG, 'a'}, {"basenames", BOS_NO_ARG, 's'},
        {"demangle", BOS_OPT_ARG, 'C'}, {"exe", BOS_REQ_ARG, 'e'},
        {"functions", BOS_NO_ARG, 'f'}, {"inlines", BOS_NO_ARG, 'i'},
        {"pretty-print", BOS_NO_ARG, 'p'}, {"recurse-limit", BOS_NO_ARG, 'R'},
        {"recursion-limit", BOS_NO_ARG, 'R'}, {"no-recurse-limit", BOS_NO_ARG, 'r'},
        {"no-recursion-limit", BOS_NO_ARG, 'r'}, {"section", BOS_REQ_ARG, 'j'},
        {"target", BOS_REQ_ARG, 'b'}, {"help", BOS_NO_ARG, 'h'},
        {"version", BOS_NO_ARG, 'v'}, {NULL, 0, 0}
    };
    const char *path = "a.out", *target = "default", *section = NULL;
    WORD_LIST *list = NULL, **tail = &list;
    bos_pipe_as_given ();
    for (int i = 1; i < argc; i++) tail = argument (tail, argv[i], 0);
    bos_getopt g;
    bos_getopt_init (&g, "addr2line", "ab:Ce:fhHij:prRsvV", opts, list);
    g.no_hint = 1;
    int option;
    while ((option = bos_getopt_next (&g)) != -1) {
        switch (option) {
        case 'a': addresses = 1; break;
        case 'b': target = g.optarg; break;
        case 'C':
            if (!cf_style (&cpp_options, g.optarg)) {
                fprintf (stderr, "addr2line: unknown demangling style `%s'\n", g.optarg);
                _exit (1);
            }
            demangle = cpp_options.style != CF_NONE;
            break;
        case 'e': path = g.optarg; break;
        case 'f': functions = 1; break;
        case 'i': inlines = 1; break;
        case 'j': section = g.optarg; break;
        case 'p': pretty = 1; break;
        case 'r': case 'R': cpp_options.limit = option == 'R'; break;
        case 's': basenames = 1; break;
        case 'h': case 'H': usage (stdout); return;
        case 'v': case 'V': puts ("addr2line (bash-os)"); return;
        default: usage (stderr); _exit (1);
        }
    }
    if (!open_object (path, target, section)) _exit (1);
    if (g.noperands) {
        for (int i = 0; i < g.noperands; i++) lookup (g.operands[i]);
    } else {
        char line[100];
        while (fgets (line, sizeof line, stdin)) lookup (line);
    }
}

int
addr2line_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, addr2line_main);
}

char *addr2line_doc[] = { "Find source locations for addresses or symbols with optional offsets.", NULL };
struct builtin addr2line_struct = {
    "addr2line", addr2line_builtin, BUILTIN_ENABLED, addr2line_doc,
    "addr2line [-aCfiprsR] [-b TARGET] [-e FILE] [-j SECTION] [ADDRESS]...", 0
};
