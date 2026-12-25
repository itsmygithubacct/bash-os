/* SPDX-License-Identifier: MIT */
/* size: the sizes of the sections of object files. Written for bash-os from
   size(1) and the observed behaviour of binutils 2.44. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "elf-read.h"

enum sz_form { SZ_BERKELEY, SZ_SYSV, SZ_GNU };
static struct { enum sz_form form; int radix, totals, common, headed; uint64_t text, data, bss; } sz;

/* N in the radix, with its prefix, on the right of WIDTH. */
static void
sz_number (uint64_t n, int width)
{
    char text[32];
    snprintf (text, sizeof text, sz.radix == 16 ? "0x%llx" : sz.radix == 8 ? "0%llo" : "%llu", (unsigned long long) n);
    printf ("%*s", width, text);
}

static int
sz_length (uint64_t n)
{
    return snprintf (NULL, 0, sz.radix == 16 ? "0x%llx" : sz.radix == 8 ? "0%llo" : "%llu", (unsigned long long) n);
}

/* A line of sizes, with the header before the first; that of the sums when
   NAME is NULL. */
static void
sz_line (uint64_t text, uint64_t data, uint64_t bss, const char *name, const char *archive)
{
    uint64_t sum = text + data + bss;
    if (!sz.headed && name) {
        if (sz.form == SZ_GNU) puts ("      text       data        bss      total filename");
        else printf ("   text\t   data\t    bss\t    %s\t    hex\tfilename\n", sz.radix == 8 ? "oct" : "dec");
        sz.headed = 1;
    }
    if (sz.form == SZ_GNU) {
        sz_number (text, 10);
        putchar (' ');
        sz_number (data, 10);
        putchar (' ');
        sz_number (bss, 10);
        putchar (' ');
        sz_number (sum, 10);
        putchar (' ');
    } else {
        sz_number (text, 7);
        putchar ('\t');
        sz_number (data, 7);
        putchar ('\t');
        sz_number (bss, 7);
        printf (sz.radix == 8 ? "\t%7llo" : "\t%7llu", (unsigned long long) sum);
        printf ("\t%7llx\t", (unsigned long long) sum);
    }
    fputs (name ? name : "(TOTALS)", stdout);
    if (archive) printf (" (ex %s)", archive);
    putchar ('\n');
}

/* The sections that hold names, symbols and relocations are not counted
   unless they are part of the program. */
static int
sz_counted (const struct er_file *f, const struct er_section *s)
{
    if (s->type == SHT_NULL) return 0;
    if (s->flags & SHF_ALLOC) return 1;
    if (s->type == SHT_SYMTAB || s->type == SHT_SYMTAB_SHNDX || s->type == SHT_DYNSYM || s->type == SHT_REL || s->type == SHT_RELA) return 0;
    if (s->type == SHT_STRTAB) {
        if (!strcmp (s->name, ".shstrtab")) return 0;
        for (size_t i = 0; i < f->count; i++)
            if ((f->sections[i].type == SHT_SYMTAB || f->sections[i].type == SHT_DYNSYM) && &f->sections[f->sections[i].link < f->count ? f->sections[i].link : 0] == s) return 0;
    }
    return 1;
}

/* What symbols without a place yet will take. */
static uint64_t
sz_common (const struct er_file *f)
{
    uint64_t sum = 0;
    size_t step = f->wide ? 24 : 16;
    for (size_t i = 0; i < f->count; i++) {
        const struct er_section *s = &f->sections[i];
        if (s->type != SHT_SYMTAB || s->offset > f->size || s->size > f->size - s->offset) continue;
        for (uint64_t at = s->offset; at + step <= s->offset + s->size; at += step)
            if (er_number (f, at + (f->wide ? 6 : 14), 2) == SHN_COMMON) sum += er_number (f, at + (f->wide ? 16 : 8), f->wide ? 8 : 4);
    }
    return sum;
}

static void
sz_sysv (const struct er_file *f, const char *name, const char *archive)
{
    uint64_t total = 0, last = 0, common = sz.common ? sz_common (f) : 0;
    int wide = 7;
    for (size_t i = 0; i < f->count; i++) {
        const struct er_section *s = &f->sections[i];
        if (!sz_counted (f, s)) continue;
        total += s->size;
        if (s->addr > last) last = s->addr;
        if ((int) strlen (s->name) > wide) wide = strlen (s->name);
    }
    total += common;
    int size = sz_length (total), addr = sz_length (last);
    if (size < 4) size = 4;
    if (addr < 4) addr = 4;
    printf ("%s  ", name);
    if (archive) printf (" (ex %s)", archive);
    printf (":\n%-*s%*s%*s\n", wide, "section", size + 3, "size", addr + 3, "addr");
    for (size_t i = 0; i < f->count; i++) {
        const struct er_section *s = &f->sections[i];
        if (!sz_counted (f, s)) continue;
        printf ("%-*s", wide, s->name);
        sz_number (s->size, size + 3);
        sz_number (s->addr, addr + 3);
        putchar ('\n');
    }
    if (sz.common) {
        printf ("%-*s", wide, "*COM*");
        sz_number (common, size + 3);
        sz_number (0, addr + 3);
        putchar ('\n');
    }
    printf ("%-*s", wide, "Total");
    sz_number (total, size + 3);
    fputs ("\n\n\n", stdout);
}

static void
sz_file (const struct er_file *f, const char *name, const char *archive)
{
    if (sz.form == SZ_SYSV) {
        sz_sysv (f, name, archive);
        return;
    }
    uint64_t text = 0, data = 0, bss = sz.common ? sz_common (f) : 0;
    for (size_t i = 0; i < f->count; i++) {
        const struct er_section *s = &f->sections[i];
        if (!(s->flags & SHF_ALLOC) || s->type == SHT_NULL) continue;
        /* What is only read goes with the program, but not for -G. */
        if (s->flags & SHF_EXECINSTR || (sz.form == SZ_BERKELEY && !(s->flags & SHF_WRITE))) text += s->size;
        else if (s->type != SHT_NOBITS) data += s->size;
        else bss += s->size;
    }
    sz.text += text;
    sz.data += data;
    sz.bss += bss;
    sz_line (text, data, bss, name, archive);
}

static int
sz_unknown (const char *name)
{
    fflush (stdout);
    fprintf (stderr, "size: %s: file format not recognized\n", name);
    return 3;
}

static int
sz_path (const char *path)
{
    struct er_map m;
    struct er_file f;
    int status = 0;
    if (!er_map ("size", path, &m)) return 1;
    if (!m.size) status = 1;
    else if (er_is_archive (&m)) {
        struct er_member in;
        for (size_t at = 0; !interrupt_state && er_member (&m, &at, &in);) {
            if (in.kind) continue;
            if (!er_contents ("size", &m, &in)) {
                status = 2;
                break;
            }
            if (er_open (&f, in.data, in.size)) sz_file (&f, in.name, path);
            else status = sz_unknown (in.name);
            er_close (&f);
            er_unmap (&in.own);
        }
    } else {
        if (er_open (&f, m.data, m.size)) sz_file (&f, path, NULL);
        else status = sz_unknown (path);
        er_close (&f);
    }
    er_unmap (&m);
    return status;
}

static void
sz_usage (FILE *to)
{
    fputs ("Usage: size [option(s)] [file(s)]\n Show the sizes of the sections of object files and programs, or of a.out\n"
           "  -A|-B|-G  --format={sysv|berkeley|gnu}  How it is shown (berkeley)\n"
           "  -o|-d|-x  --radix={8|10|16}         Numbers in octal, decimal or hexadecimal\n"
           "  -t        --totals                  Also the sums (not with -A)\n"
           "            --common                  Count common symbols\n"
           "  -h        --help                    Show this\n"
           "  -v|-V     --version                 Show the version\n", to);
}

int
size_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "common", BOS_NO_ARG, 1 }, { "format", BOS_REQ_ARG, 2 }, { "radix", BOS_REQ_ARG, 3 }, { "target", BOS_REQ_ARG, 4 },
        { "totals", BOS_NO_ARG, 't' }, { "version", BOS_NO_ARG, 'V' }, { "help", BOS_NO_ARG, 'h' }, { NULL, 0, 0 } };
    bos_getopt g;
    int c, status = -1;
    memset (&sz, 0, sizeof sz);
    sz.radix = 10;
    bos_getopt_init (&g, "size", "ABGHhVvdfotx", longs, list);
    g.no_hint = 1;
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 1: sz.common = 1; break;
            case 2:
                if (*g.optarg == 'B' || *g.optarg == 'b') sz.form = SZ_BERKELEY;
                else if (*g.optarg == 'S' || *g.optarg == 's') sz.form = SZ_SYSV;
                else if (*g.optarg == 'G' || *g.optarg == 'g') sz.form = SZ_GNU;
                else {
                    fprintf (stderr, "size: invalid argument to --format: %s\n", g.optarg);
                    sz_usage (stderr);
                    status = 1;
                }
                break;
            case 3: {
                long n = strtol (g.optarg, NULL, 10);
                if (n == 8 || n == 10 || n == 16) sz.radix = n;
                else {
                    fprintf (stderr, "size: Invalid radix: %s\n\n", g.optarg);
                    sz_usage (stderr);
                    status = 1;
                }
                break;
            }
            case 4: case 'f': break;
            case 'A': sz.form = SZ_SYSV; break;
            case 'B': sz.form = SZ_BERKELEY; break;
            case 'G': sz.form = SZ_GNU; break;
            case 'd': sz.radix = 10; break;
            case 'o': sz.radix = 8; break;
            case 'x': sz.radix = 16; break;
            case 't': sz.totals = 1; break;
            case 'V': case 'v': puts ("size (bash-os)"); status = 0; break;
            case 'h': case 'H': sz_usage (stdout); status = 0; break;
            default: sz_usage (stderr); status = 1; break;
        }
    if (status < 0) {
        status = 0;
        if (!g.noperands) status = sz_path ("a.out");
        for (int i = 0; i < g.noperands && !interrupt_state; i++) {
            int one = sz_path (g.operands[i]);
            if (one) status = one;
        }
        if (sz.totals && sz.form != SZ_SYSV) sz_line (sz.text, sz.data, sz.bss, NULL, NULL);
    }
    bos_getopt_free (&g);
    QUIT;
    return sh_chkwrite (status);
}

char *size_doc[] = {
    "Show the sizes of the sections of object files and programs.",
    "",
    "  -B, --format=berkeley  a line for each file: text, which is what is run or",
    "                         only read, data, and bss, which starts as zeros",
    "  -A, --format=sysv      each section with its address",
    "  -G, --format=gnu       as -B, but what is only read counts as data",
    "  -o, -d, -x, --radix=N  numbers in octal, decimal or hexadecimal",
    "  -t, --totals           also the sums",
    "      --common           count common symbols",
    "",
    "Without a FILE it is a.out. An archive is shown file by file.",
    "",
    "Exit status: 0, 1 for a file that cannot be read or is empty, 3 for one of another kind.",
    (char *) NULL
};

struct builtin size_struct = {
    "size", size_builtin, BUILTIN_ENABLED, size_doc, "size [-ABG] [-odx] [-t] [--common] [FILE]...", 0
};
