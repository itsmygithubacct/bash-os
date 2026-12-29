/* SPDX-License-Identifier: MIT */
/* Object conversion, from objcopy(1), ELF and the observed file formats. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "run-apart.h"
#include "elf-write.h"
#include "crc32.h"
#include <fnmatch.h>
#include <stdarg.h>
#include <inttypes.h>
#include <zlib.h>
#include <zstd.h>

enum {
    OC_DEBUGGING = BOS_OPT_FIRST,
    OC_ADD_GNU_DEBUGLINK,
    OC_REMOVE_RELOCATIONS,
    OC_STRIP_SECTION_HEADERS,
    OC_STRIP_DWO,
    OC_STRIP_UNNEEDED,
    OC_STRIP_UNNEEDED_SYMBOL,
    OC_ONLY_KEEP_DEBUG,
    OC_EXTRACT_DWO,
    OC_EXTRACT_SYMBOL,
    OC_KEEP_SECTION,
    OC_KEEP_SECTION_SYMBOLS,
    OC_KEEP_FILE_SYMBOLS,
    OC_LOCALIZE_HIDDEN,
    OC_GLOBALIZE_SYMBOL,
    OC_WEAKEN,
    OC_INTERLEAVE_WIDTH,
    OC_GAP_FILL,
    OC_PAD_TO,
    OC_SET_START,
    OC_CHANGE_START,
    OC_ADJUST_START,
    OC_CHANGE_ADDRESSES,
    OC_ADJUST_VMA,
    OC_CHANGE_SECTION_ADDRESS,
    OC_ADJUST_SECTION_VMA,
    OC_CHANGE_SECTION_LMA,
    OC_CHANGE_SECTION_VMA,
    OC_CHANGE_WARNINGS,
    OC_ADJUST_WARNINGS,
    OC_NO_CHANGE_WARNINGS,
    OC_NO_ADJUST_WARNINGS,
    OC_SET_SECTION_FLAGS,
    OC_SET_SECTION_ALIGNMENT,
    OC_ADD_SECTION,
    OC_UPDATE_SECTION,
    OC_DUMP_SECTION,
    OC_RENAME_SECTION,
    OC_LONG_SECTION_NAMES,
    OC_CHANGE_LEADING_CHAR,
    OC_REMOVE_LEADING_CHAR,
    OC_REVERSE_BYTES,
    OC_REDEFINE_SYM,
    OC_REDEFINE_SYMS,
    OC_SREC_LEN,
    OC_SREC_FORCES3,
    OC_STRIP_SYMBOLS,
    OC_STRIP_UNNEEDED_SYMBOLS,
    OC_KEEP_SYMBOLS,
    OC_LOCALIZE_SYMBOLS,
    OC_GLOBALIZE_SYMBOLS,
    OC_KEEP_GLOBAL_SYMBOLS,
    OC_WEAKEN_SYMBOLS,
    OC_ADD_SYMBOL,
    OC_ALT_MACHINE_CODE,
    OC_WRITABLE_TEXT,
    OC_READONLY_TEXT,
    OC_PURE,
    OC_IMPURE,
    OC_PREFIX_SYMBOLS,
    OC_PREFIX_SECTIONS,
    OC_PREFIX_ALLOC_SECTIONS,
    OC_FILE_ALIGNMENT,
    OC_HEAP,
    OC_IMAGE_BASE,
    OC_SECTION_ALIGNMENT,
    OC_STACK,
    OC_SUBSYSTEM,
    OC_COMPRESS_DEBUG_SECTIONS,
    OC_DECOMPRESS_DEBUG_SECTIONS,
    OC_ELF_STT_COMMON,
    OC_VERILOG_DATA_WIDTH,
    OC_NO_MERGE_NOTES,
    OC_INFO,
    OC_MAX
};
static const struct bos_longopt options[] = {
    { "add-gnu-debuglink", BOS_REQ_ARG, OC_ADD_GNU_DEBUGLINK },
    { "add-section", BOS_REQ_ARG, OC_ADD_SECTION },
    { "add-symbol", BOS_REQ_ARG, OC_ADD_SYMBOL },
    { "adjust-section-vma", BOS_REQ_ARG, OC_ADJUST_SECTION_VMA },
    { "adjust-start", BOS_REQ_ARG, OC_ADJUST_START },
    { "adjust-vma", BOS_REQ_ARG, OC_ADJUST_VMA },
    { "adjust-warnings", BOS_NO_ARG, OC_ADJUST_WARNINGS },
    { "alt-machine-code", BOS_REQ_ARG, OC_ALT_MACHINE_CODE },
    { "binary-architecture", BOS_REQ_ARG, 'B' },
    { "byte", BOS_REQ_ARG, 'b' },
    { "change-addresses", BOS_REQ_ARG, OC_CHANGE_ADDRESSES },
    { "change-leading-char", BOS_NO_ARG, OC_CHANGE_LEADING_CHAR },
    { "change-section-address", BOS_REQ_ARG, OC_CHANGE_SECTION_ADDRESS },
    { "change-section-lma", BOS_REQ_ARG, OC_CHANGE_SECTION_LMA },
    { "change-section-vma", BOS_REQ_ARG, OC_CHANGE_SECTION_VMA },
    { "change-start", BOS_REQ_ARG, OC_CHANGE_START },
    { "change-warnings", BOS_NO_ARG, OC_CHANGE_WARNINGS },
    { "compress-debug-sections", BOS_OPT_ARG, OC_COMPRESS_DEBUG_SECTIONS },
    { "debugging", BOS_NO_ARG, OC_DEBUGGING },
    { "decompress-debug-sections", BOS_NO_ARG, OC_DECOMPRESS_DEBUG_SECTIONS },
    { "disable-deterministic-archives", BOS_NO_ARG, 'U' },
    { "discard-all", BOS_NO_ARG, 'x' },
    { "discard-locals", BOS_NO_ARG, 'X' },
    { "dump-section", BOS_REQ_ARG, OC_DUMP_SECTION },
    { "elf-stt-common", BOS_REQ_ARG, OC_ELF_STT_COMMON },
    { "enable-deterministic-archives", BOS_NO_ARG, 'D' },
    { "extract-dwo", BOS_NO_ARG, OC_EXTRACT_DWO },
    { "extract-symbol", BOS_NO_ARG, OC_EXTRACT_SYMBOL },
    { "file-alignment", BOS_REQ_ARG, OC_FILE_ALIGNMENT },
    { "gap-fill", BOS_REQ_ARG, OC_GAP_FILL },
    { "globalize-symbol", BOS_REQ_ARG, OC_GLOBALIZE_SYMBOL },
    { "globalize-symbols", BOS_REQ_ARG, OC_GLOBALIZE_SYMBOLS },
    { "heap", BOS_REQ_ARG, OC_HEAP },
    { "help", BOS_NO_ARG, 'h' },
    { "image-base", BOS_REQ_ARG, OC_IMAGE_BASE },
    { "impure", BOS_NO_ARG, OC_IMPURE },
    { "info", BOS_NO_ARG, OC_INFO },
    { "input-target", BOS_REQ_ARG, 'I' },
    { "interleave", BOS_OPT_ARG, 'i' },
    { "interleave-width", BOS_REQ_ARG, OC_INTERLEAVE_WIDTH },
    { "keep-file-symbols", BOS_NO_ARG, OC_KEEP_FILE_SYMBOLS },
    { "keep-global-symbol", BOS_REQ_ARG, 'G' },
    { "keep-global-symbols", BOS_REQ_ARG, OC_KEEP_GLOBAL_SYMBOLS },
    { "keep-section", BOS_REQ_ARG, OC_KEEP_SECTION },
    { "keep-symbol", BOS_REQ_ARG, 'K' },
    { "keep-symbols", BOS_REQ_ARG, OC_KEEP_SYMBOLS },
    { "keep-section-symbols", BOS_REQ_ARG, OC_KEEP_SECTION_SYMBOLS },
    { "localize-hidden", BOS_NO_ARG, OC_LOCALIZE_HIDDEN },
    { "localize-symbol", BOS_REQ_ARG, 'L' },
    { "localize-symbols", BOS_REQ_ARG, OC_LOCALIZE_SYMBOLS },
    { "long-section-names", BOS_REQ_ARG, OC_LONG_SECTION_NAMES },
    { "merge-notes", BOS_NO_ARG, 'M' },
    { "no-merge-notes", BOS_NO_ARG, OC_NO_MERGE_NOTES },
    { "no-adjust-warnings", BOS_NO_ARG, OC_NO_ADJUST_WARNINGS },
    { "no-change-warnings", BOS_NO_ARG, OC_NO_CHANGE_WARNINGS },
    { "only-keep-debug", BOS_NO_ARG, OC_ONLY_KEEP_DEBUG },
    { "only-section", BOS_REQ_ARG, 'j' },
    { "output-target", BOS_REQ_ARG, 'O' },
    { "pad-to", BOS_REQ_ARG, OC_PAD_TO },
    { "prefix-alloc-sections", BOS_REQ_ARG, OC_PREFIX_ALLOC_SECTIONS },
    { "prefix-sections", BOS_REQ_ARG, OC_PREFIX_SECTIONS },
    { "prefix-symbols", BOS_REQ_ARG, OC_PREFIX_SYMBOLS },
    { "preserve-dates", BOS_NO_ARG, 'p' },
    { "pure", BOS_NO_ARG, OC_PURE },
    { "readonly-text", BOS_NO_ARG, OC_READONLY_TEXT },
    { "redefine-sym", BOS_REQ_ARG, OC_REDEFINE_SYM },
    { "redefine-syms", BOS_REQ_ARG, OC_REDEFINE_SYMS },
    { "remove-leading-char", BOS_NO_ARG, OC_REMOVE_LEADING_CHAR },
    { "remove-section", BOS_REQ_ARG, 'R' },
    { "remove-relocations", BOS_REQ_ARG, OC_REMOVE_RELOCATIONS },
    { "strip-section-headers", BOS_NO_ARG, OC_STRIP_SECTION_HEADERS },
    { "rename-section", BOS_REQ_ARG, OC_RENAME_SECTION },
    { "reverse-bytes", BOS_REQ_ARG, OC_REVERSE_BYTES },
    { "section-alignment", BOS_REQ_ARG, OC_SECTION_ALIGNMENT },
    { "set-section-flags", BOS_REQ_ARG, OC_SET_SECTION_FLAGS },
    { "set-section-alignment", BOS_REQ_ARG, OC_SET_SECTION_ALIGNMENT },
    { "set-start", BOS_REQ_ARG, OC_SET_START },
    { "srec-forceS3", BOS_NO_ARG, OC_SREC_FORCES3 },
    { "srec-len", BOS_REQ_ARG, OC_SREC_LEN },
    { "stack", BOS_REQ_ARG, OC_STACK },
    { "strip-all", BOS_NO_ARG, 'S' },
    { "strip-debug", BOS_NO_ARG, 'g' },
    { "strip-dwo", BOS_NO_ARG, OC_STRIP_DWO },
    { "strip-symbol", BOS_REQ_ARG, 'N' },
    { "strip-symbols", BOS_REQ_ARG, OC_STRIP_SYMBOLS },
    { "strip-unneeded", BOS_NO_ARG, OC_STRIP_UNNEEDED },
    { "strip-unneeded-symbol", BOS_REQ_ARG, OC_STRIP_UNNEEDED_SYMBOL },
    { "strip-unneeded-symbols", BOS_REQ_ARG, OC_STRIP_UNNEEDED_SYMBOLS },
    { "subsystem", BOS_REQ_ARG, OC_SUBSYSTEM },
    { "target", BOS_REQ_ARG, 'F' },
    { "update-section", BOS_REQ_ARG, OC_UPDATE_SECTION },
    { "verbose", BOS_NO_ARG, 'v' },
    { "verilog-data-width", BOS_REQ_ARG, OC_VERILOG_DATA_WIDTH },
    { "version", BOS_NO_ARG, 'V' },
    { "weaken", BOS_NO_ARG, OC_WEAKEN },
    { "weaken-symbol", BOS_REQ_ARG, 'W' },
    { "weaken-symbols", BOS_REQ_ARG, OC_WEAKEN_SYMBOLS },
    { "wildcard", BOS_NO_ARG, 'w' },
    { "writable-text", BOS_NO_ARG, OC_WRITABLE_TEXT },
    { NULL, 0, 0 }
};

static const char shorts[] = "I:O:B:F:pDUj:R:SgN:K:L:G:W:wxXi:b:MvVhHd:s:";
enum oc_format {
    OC_ELF64_X86_64,
    OC_ELF32_I386,
    OC_ELF32_IAMCU,
    OC_ELF32_X86_64,
    OC_PEI_I386,
    OC_PE_X86_64,
    OC_PEI_X86_64,
    OC_ELF64_LITTLE,
    OC_ELF64_BIG,
    OC_ELF32_LITTLE,
    OC_ELF32_BIG,
    OC_PE_BIGOBJ_X86_64,
    OC_PE_I386,
    OC_PDB,
    OC_SREC,
    OC_SYMBOLSREC,
    OC_VERILOG,
    OC_TEKHEX,
    OC_BINARY,
    OC_IHEX,
    OC_PLUGIN
};

static const char *targets[] = {
    [OC_ELF64_X86_64] = "elf64-x86-64",
    [OC_ELF32_I386] = "elf32-i386",
    [OC_ELF32_IAMCU] = "elf32-iamcu",
    [OC_ELF32_X86_64] = "elf32-x86-64",
    [OC_PEI_I386] = "pei-i386",
    [OC_PE_X86_64] = "pe-x86-64",
    [OC_PEI_X86_64] = "pei-x86-64",
    [OC_ELF64_LITTLE] = "elf64-little",
    [OC_ELF64_BIG] = "elf64-big",
    [OC_ELF32_LITTLE] = "elf32-little",
    [OC_ELF32_BIG] = "elf32-big",
    [OC_PE_BIGOBJ_X86_64] = "pe-bigobj-x86-64",
    [OC_PE_I386] = "pe-i386",
    [OC_PDB] = "pdb",
    [OC_SREC] = "srec",
    [OC_SYMBOLSREC] = "symbolsrec",
    [OC_VERILOG] = "verilog",
    [OC_TEKHEX] = "tekhex",
    [OC_BINARY] = "binary",
    [OC_IHEX] = "ihex",
    [OC_PLUGIN] = "plugin",
    NULL
};

static int
target (const char *s)
{
    for (int i = 0; targets[i]; i++) if (!strcmp (s, targets[i])) return i;
    return -1;
}

static void
usage (FILE *fp)
{
    fputs ("Usage: objcopy [option(s)] in-file [out-file]\n"
           "Rewrite an object in place or save a converted copy.\n"
           "Use -I and -O for formats, -j to select sections, -R to omit them,\n"
           "and -S or -g to strip symbols or debugging information.\n", fp);
    for (const struct bos_longopt *p = options; p->name; p++)
        fprintf (fp, "  %c%c  --%s%s\n", p->val < 256 ? '-' : ' ', p->val < 256 ? p->val : ' ',
                 p->name, p->has_arg == BOS_REQ_ARG ? " VALUE" : p->has_arg ? "[=VALUE]" : "");
    fputs ("objcopy: supported targets:", fp);
    for (int i = 0; targets[i]; i++) fprintf (fp, " %s", targets[i]);
    fputc ('\n', fp);
    fflush (fp);
    _exit (fp == stderr);
}

static void
info (void)
{
    int masks[] = {1,1,2,1,1,1,1,3,3,3,3,1,1,0,3,3,3,3,3,3,0};
    puts ("BFD header file version (GNU Binutils for Debian) 2.44");
    for (int i = 0; targets[i]; i++) {
        puts (targets[i]);
        const char *order = i == 8 || i == 10 ? "big endian" : i >= 14 && i < 20 ? "endianness unknown" : "little endian";
        printf (" (header %s, data %s)\n", order, order);
        if (masks[i]&1) puts ("  i386");
        if (masks[i]&2) puts ("  iamcu");
    }
    int breaks[] = {0,6,11,19,21};
    for (int k = 0; k < 4; k++) {
        puts ("");
        for (int row = 0; row < 3; row++) {
            printf ("%8s", row == 0 ? "" : row == 1 ? "i386" : "iamcu");
            for (int i = breaks[k]; i < breaks[k+1]; i++)
                printf (" %.*s", (int)strlen (targets[i]), !row || (masks[i]&row) ? targets[i] : "--------------------");
            puts (row ? "" : " ");
        }
    }
    fflush (stdout);
    _exit (0);
}

struct rule {
    struct rule *next;
    const char *key, *value;
    uint64_t number;
    int absolute, used;
    ew_byte *data;
    size_t size;
};
static const char *oc_prog;
static struct rule *rules[OC_MAX];
static const char *arg[OC_MAX], *input, *output, *from, *to;
static int stride, lane = -1, width = 1, reverse, vwidth = 1, slen = 16, warnings = 1;
static uint64_t delta, start_delta, start, pad, fill;
static struct stat original;
static ew_object obj;
static struct er_file elf;

static _Noreturn void
fail (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    fprintf (stderr, "%s: ", oc_prog);
    vfprintf (stderr, fmt, ap);
    fputc ('\n', stderr);
    va_end (ap);
    _exit (1);
}

static const char *
join (const char *a, const char *b)
{
    size_t n = strlen (a), m = strlen (b);
    char *s = ew_alloc (n+m+1,1);
    memcpy (s,a,n);
    memcpy (s+n,b,m);
    return s;
}

static ew_byte *
read_file (const char *path, size_t *len, int main_file)
{
    struct stat st;
    if (stat (path, &st)) {
        if (main_file) fail ("'%s': No such file", path);
        fail ("cannot open: %s: %s", path, strerror (errno));
    }
    if (S_ISDIR (st.st_mode)) fail ("Warning: '%s' is a directory", path);
    if (!S_ISREG (st.st_mode)) fail ("Warning: '%s' is not an ordinary file",path);
    if ((uint64_t)st.st_size >= EW_LIMIT) ew_fail ();
    if (main_file) {
        original = st;
        if (!st.st_size) fail ("error: the input file '%s' is empty", path);
    }
    FILE *fp = fopen (path, "rb");
    if (!fp) fail ("%s: %s", path, strerror (errno));
    *len = st.st_size;
    ew_byte *p = ew_alloc (*len+1, 1);
    if (fread (p, 1, *len, fp) != *len) fail ("%s: file truncated", path);
    fclose (fp);
    return p;
}

static uint64_t
number (const char *option, const char *s)
{
    char *end;
    uint64_t n = strtoull (s, &end, 0);
    if (!*s || *end) fail ("--%s: bad number: %s", option, s);
    return n;
}

static struct rule *
add_rule (int c, const char *key, const char *value)
{
    struct rule *r = ew_alloc (1, sizeof *r);
    r->next = rules[c];
    rules[c] = r;
    r->key = key;
    r->value = value;
    return r;
}

static struct rule *
match (int c, const char *s, int wildcard)
{
    struct rule *found = NULL;
    for (struct rule *r = rules[c]; r; r = r->next) {
        int neg = wildcard && *r->key == '!';
        if (!(wildcard ? fnmatch (r->key + neg, s, 0) : strcmp (r->key, s))) {
            if (neg) return NULL;
            if (!found) found = r;
        }
    }
    if (found) found->used = 1;
    return found;
}

static void
symbol_file (int c, const char *path)
{
    FILE *fp = fopen (path, "r");
    if (!fp) {
        fprintf (stderr, "%s: '%s': No such file\n",oc_prog, path);
        fail ("cannot open '%s': %s", path, strerror (errno));
    }
    char *line = NULL;
    size_t cap = 0;
    while (getline (&line, &cap, fp) >= 0) {
        line[strcspn (line, "#")] = 0;
        char *s = strtok (line, " \t\r\n");
        if (!s) continue;
        char *t = strtok (NULL, " \t\r\n");
        if (!t && c == OC_REDEFINE_SYM) fail ("%s: missing new symbol name", path);
        add_rule (c, savestring (s), t ? savestring (t) : NULL);
    }
    fclose (fp);
    free (line);
}

/* Expand response files before scanning options. Quoting here only groups
   characters, it does not perform shell substitutions. */
static WORD_LIST *
words (char *s, WORD_LIST *tail, unsigned depth)
{
    static size_t expanded;
    if (++expanded > 1000000) ew_fail ();
    if (*s == '@' && access (s+1, R_OK) == 0) {
        size_t len;
        if (depth > 16) fail ("too many response files");
        char *p = (char *)read_file (s+1, &len, 0);
        WORD_LIST *head = NULL, **next = &head;
        while (*p) {
            while (isspace ((unsigned char)*p)) p++;
            if (!*p) break;
            char *a = p, *q = p;
            int quote = 0;
            while (*p && (quote || !isspace ((unsigned char)*p))) {
                if (*p == '\\' && p[1]) p++;
                else if (*p == quote) { quote = 0; p++; continue; }
                else if (!quote && (*p == '"' || *p == '\'')) { quote = *p++; continue; }
                *q++ = *p++;
            }
            if (*p) p++;
            *q = 0;
            *next = words (a, NULL, depth+1);
            while (*next) next = &(*next)->next;
        }
        *next = tail;
        return head;
    }
    return make_word_list (make_bare_word (s), tail);
}

static void
parse (int argc, char **argv)
{
    WORD_LIST *list = NULL;
    while (--argc) list = words (argv[argc], list, 0);
    bos_getopt g;
    bos_getopt_init (&g, oc_prog, shorts, options, list);
    g.no_hint = 1;
    int c;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *s = g.optarg, *name = g.longname;
        if (c == 's') c = 'I';
        if (c == 'd') c = 'O';
        if (c == OC_ADJUST_SECTION_VMA) c = OC_CHANGE_SECTION_ADDRESS;
        arg[c] = s ? s : "";
        switch (c) {
        case '?': usage (stderr); break;
        case 'h': case 'H': usage (stdout); break;
        case 'V': puts ("objcopy (bash-os)"); fflush (stdout); _exit (0);
        case OC_INFO: info (); break;
        case 'I': from = s; break;
        case 'O': to = s; break;
        case 'F': from = to = s; break;
        case 'B':
            if (strcmp (s,"i386") && strcmp (s,"i386:x86-64") && strcmp (s,"i386:x64-32")
                && strcmp (s,"i386:intel") && strcmp (s,"iamcu") && strcmp (s,"i386:x86-64:intel"))
                fail ("architecture %s unknown", s);
            break;
        case 'i':
            stride = s ? atoi (s) : 4;
            if (stride <= 0) fail ("interleave must be positive");
            break;
        case 'b':
            lane = atoi (s);
            if (lane < 0) fail ("byte number must be non-negative");
            break;
        case OC_INTERLEAVE_WIDTH:
            width = atoi (s);
            if (width <= 0) fail ("interleave width must be positive");
            break;
        case OC_REVERSE_BYTES:
            reverse = atoi (s);
            if (reverse <= 0 || reverse % 2) fail ("number of bytes to reverse must be positive and even");
            break;
        case OC_SREC_LEN:
            slen = atoi (s);
            if (slen <= 0 || slen > 250) slen = 250;
            break;
        case OC_VERILOG_DATA_WIDTH:
            vwidth = atoi (s);
            if (vwidth <= 0 || vwidth > 16 || (vwidth & (vwidth-1)))
                fail ("error: verilog data width must be 1, 2, 4, 8 or 16");
            break;
        case OC_GAP_FILL:
            fill = number (name, s);
            if (fill > 255) fprintf (stderr, "%s: Warning: truncating gap-fill from 0x%"PRIx64" to 0x%x\n",oc_prog, fill, (unsigned)fill&255);
            fill &= 255;
            break;
        case OC_PAD_TO: pad = number (name, s); break;
        case OC_SET_START: start = number (name, s); break;
        case OC_CHANGE_START: case OC_ADJUST_START: start_delta = number ("change-start", s); break;
        case OC_CHANGE_ADDRESSES: case OC_ADJUST_VMA:
            delta = number ("change-addresses", s);
            start_delta = delta;
            break;
        case OC_ADJUST_WARNINGS: case OC_CHANGE_WARNINGS: warnings = 1; break;
        case OC_NO_ADJUST_WARNINGS: case OC_NO_CHANGE_WARNINGS: warnings = 0; break;
        case 'j': case 'R': case 'N': case 'K': case 'G': case 'L': case 'W':
        case OC_KEEP_SECTION: case OC_REMOVE_RELOCATIONS:
        case OC_STRIP_UNNEEDED_SYMBOL: case OC_GLOBALIZE_SYMBOL:
            add_rule (c, s, NULL);
            break;
        case OC_REDEFINE_SYMS: symbol_file (OC_REDEFINE_SYM, s); break;
        case OC_STRIP_SYMBOLS: symbol_file ('N', s); break;
        case OC_STRIP_UNNEEDED_SYMBOLS: symbol_file (OC_STRIP_UNNEEDED_SYMBOL, s); break;
        case OC_KEEP_SYMBOLS: symbol_file ('K', s); break;
        case OC_KEEP_GLOBAL_SYMBOLS: symbol_file ('G', s); break;
        case OC_LOCALIZE_SYMBOLS: symbol_file ('L', s); break;
        case OC_GLOBALIZE_SYMBOLS: symbol_file (OC_GLOBALIZE_SYMBOL, s); break;
        case OC_WEAKEN_SYMBOLS: symbol_file ('W', s); break;
        case OC_ADD_SECTION: case OC_UPDATE_SECTION: case OC_DUMP_SECTION:
        case OC_RENAME_SECTION: case OC_SET_SECTION_ALIGNMENT: case OC_SET_SECTION_FLAGS:
        case OC_ADD_SYMBOL: case OC_REDEFINE_SYM:
        case OC_CHANGE_SECTION_LMA: case OC_CHANGE_SECTION_VMA: case OC_CHANGE_SECTION_ADDRESS: {
            int addr = c == OC_CHANGE_SECTION_ADDRESS || c == OC_CHANGE_SECTION_LMA || c == OC_CHANGE_SECTION_VMA;
            const char *sep = strpbrk (s, addr ? "=+-" : "=");
            if (!sep) fail ("bad format for --%s", name);
            char *key = strndup (s, sep-s);
            if (!key) ew_fail ();
            if (c == OC_RENAME_SECTION && match (c,key,0)) fail ("Multiple renames of section %s",key);
            if (c == OC_REDEFINE_SYM)
                for (struct rule *p = rules[c]; p; p = p->next) {
                    if (!strcmp (p->key, key)) fail ("--redefine-sym: Multiple redefinition of symbol \"%s\"", key);
                    if (!strcmp (p->value, sep+1)) fail ("--redefine-sym: Symbol \"%s\" is target of more than one redefinition", sep+1);
                }
            struct rule *r = add_rule (c, key, sep+1);
            if (addr) {
                r->absolute = *sep == '=';
                r->number = number (name, sep+1);
                if (*sep == '-') r->number = -r->number;
            } else if (c == OC_SET_SECTION_ALIGNMENT) {
                r->number = strtoull (sep+1, NULL, 0);
                if (!r->number) fail ("bad format for --%s: numeric argument needed", name);
                if (r->number & (r->number-1)) fail ("bad format for --%s: alignment is not a power of two", name);
            } else if (c == OC_ADD_SECTION || c == OC_UPDATE_SECTION)
                r->data = read_file (sep+1, &r->size, 0);
            break;
        }
        case OC_LONG_SECTION_NAMES:
            if (strcmp (s,"enable") && strcmp (s,"disable") && strcmp (s,"keep"))
                fail ("unknown long section names option '%s'", s);
            break;
        case OC_ELF_STT_COMMON:
            if (strcmp (s,"yes") && strcmp (s,"no")) fail ("unrecognized --elf-stt-common= option `%s'", s);
            break;
        case OC_COMPRESS_DEBUG_SECTIONS:
            if (s && strcmp (s,"none") && strcmp (s,"zlib") && strcmp (s,"zlib-gnu") && strcmp (s,"zlib-gabi") && strcmp (s,"zstd"))
                fail ("unrecognized --compress-debug-sections type `%s'", s);
            break;
        case OC_STRIP_SECTION_HEADERS: arg['S'] = ""; break;
        }
    }
    if (lane >= stride) fail ("byte number must be less than interleave");
    if (stride && lane < 0) fail ("interleave start byte must be set with --byte");
    if (width > (int64_t)stride-lane) fail ("interleave width must be less than or equal to interleave - byte`");
    if (g.noperands < 1 || g.noperands > 2) usage (stderr);
    input = g.operands[0];
    output = g.noperands == 2 ? g.operands[1] : input;
}

static int
debug_name (const char *s)
{
    return !strncmp (s,".debug",6) || !strncmp (s,".zdebug",7) || !strncmp (s,".stab",5)
        || !strncmp (s,".line",5) || !strncmp (s,".gnu.debug",10) || !strcmp (s,".gdb_index");
}

static void
compress_debug (ew_section *s)
{
    struct er_section *h = &s->h;
    const char *mode = arg[OC_COMPRESS_DEBUG_SECTIONS];
    if ((!mode && !arg[OC_DECOMPRESS_DEBUG_SECTIONS]) || !s->data || !h->size) return;
    int legacy = !strncmp (h->name,".zdebug",7), w = obj.width, b = obj.big;
    if (!legacy && strncmp (h->name,".debug",6)) return;
    if (legacy || (h->flags & SHF_COMPRESSED)) {
        struct er_file src = { .data=s->data, .size=h->size, .swapped=legacy || b };
        unsigned head = legacy ? 12 : 3*w;
        if (h->size < head || (legacy && memcmp (s->data,"ZLIB",4))) ew_fail ();
        uint64_t len = er_number (&src, legacy ? 4 : w, legacy ? 8 : w);
        ew_byte *buf = ew_alloc (len, 1);
        uLongf actual = len;
        if (!legacy && er_number (&src,0,4) == 2) {
            if (ZSTD_decompress (buf,len,s->data+head,h->size-head) != len) ew_fail ();
        } else if (uncompress (buf,&actual,s->data+head,h->size-head) != Z_OK || actual != len) ew_fail ();
        if (legacy) h->name = join (".",h->name+2);
        s->align = legacy ? 1 : er_number (&src,2*w,w);
        h->flags &= ~SHF_COMPRESSED;
        h->size = len;
        s->data = buf;
    }
    if (!mode || !strcmp (mode,"none") || arg[OC_DECOMPRESS_DEBUG_SECTIONS]) return;
    legacy = !strcmp (mode,"zlib-gnu");
    int zstd = !strcmp (mode,"zstd");
    unsigned head = legacy ? 12 : 3*w;
    uLongf n = zstd ? ZSTD_compressBound (h->size) : compressBound (h->size);
    ew_byte *buf = ew_alloc (head+n,1);
    if (zstd) {
        n = ZSTD_compress (buf+head,n,s->data,h->size,ZSTD_CLEVEL_DEFAULT);
        if (ZSTD_isError (n)) ew_fail ();
    } else if (compress (buf+head,&n,s->data,h->size) != Z_OK) ew_fail ();
    if (head+n >= h->size) { free (buf); return; }
    if (legacy) {
        memcpy (buf,"ZLIB",4);
        ew_put (buf+4,h->size,8,1);
        h->name = join (".z",h->name+1);
        s->align = 1;
    } else {
        ew_put (buf,zstd ? 2 : 1,4,b);
        ew_put (buf+w,h->size,w,b);
        ew_put (buf+2*w,s->align,w,b);
        h->flags |= SHF_COMPRESSED;
        s->align = w;
    }
    s->data = buf;
    h->size = head+n;
}

static void
section_flags (ew_section *s, const char *flags, int rename)
{
    char *str = savestring (flags), *p;
    uint64_t f = SHF_WRITE;
    int contents = 0, load = 0;
    while ((p = strsep (&str, ","))) {
        if (!strcasecmp (p,"alloc")) f |= SHF_ALLOC;
        else if (!strcasecmp (p,"readonly")) f &= ~SHF_WRITE;
        else if (!strcasecmp (p,"code")) f |= SHF_EXECINSTR;
        else if (!strcasecmp (p,"merge")) f |= SHF_MERGE;
        else if (!strcasecmp (p,"strings")) f |= SHF_STRINGS;
        else if (!strcasecmp (p,"exclude")) f |= SHF_EXCLUDE;
        else if (!strcasecmp (p,"large")) f |= 0x10000000;
        else if (!strcasecmp (p,"contents")) contents = 1;
        else if (!strcasecmp (p,"load")) load = 1;
        else if (strcasecmp (p,"noload") && strcasecmp (p,"debug")
                 && strcasecmp (p,"data") && strcasecmp (p,"rom") && strcasecmp (p,"share"))
            fail ("unrecognized section flag `%s'\n%s: supported flags: alloc, load, noload, readonly, debug, code, data, rom, exclude, contents, merge, strings, (COFF specific) share, (ELF x86-64 specific) large",p,oc_prog);
    }
    if (!rename && !elf.count && !strcmp (s->h.name,".data")) f |= SHF_WRITE | SHF_ALLOC;
    s->h.flags = f;
    if (rename && !contents) {
        if (!load && (f & SHF_ALLOC)) s->h.type = SHT_NOBITS;
        else s->data = ew_alloc (s->h.size,1);
    }
    if (contents && !s->data) {
        s->data = ew_alloc (s->h.size,1);
        s->h.type = SHT_PROGBITS;
    }
}

static uint64_t
address (const char *name, int c, uint64_t old)
{
    struct rule *r = match (c,name,1);
    if (!r) r = match (OC_CHANGE_SECTION_ADDRESS,name,1);
    return r ? (r->absolute ? 0 : old) + r->number : old + delta;
}

/* Some late conversion failures leave a newly created empty destination.
   Never truncate the original or an existing alias on an error path. */
static void
empty_destination (void)
{
    if (output != input) {
        int fd = open (output,O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,0666);
        if (fd >= 0) close (fd);
    }
}

static void
transform (ew_section *s, int added)
{
    struct er_section *h = &s->h;
    const char *name = h->name;
    struct rule *r;
    h->addr = address (name,OC_CHANGE_SECTION_VMA,h->addr);
    s->lma = address (name,OC_CHANGE_SECTION_LMA,s->lma);
    if (h->addr && s->align && h->addr % s->align) s->align = h->addr & -h->addr;
    if (!added && (r = match (OC_SET_SECTION_ALIGNMENT,name,1))) s->align = r->number;
    if ((r = match (OC_SET_SECTION_FLAGS,name,1))) section_flags (s,r->value,0);
    if (!added && (r = match (OC_RENAME_SECTION,name,0))) {
        char *n = savestring (r->value), *flags = strchr (n,',');
        if (flags) { *flags++ = 0; section_flags (s,flags,1); }
        h->name = n;
    }
    const char *prefix = h->flags & SHF_ALLOC && arg[OC_PREFIX_ALLOC_SECTIONS] ? arg[OC_PREFIX_ALLOC_SECTIONS] : arg[OC_PREFIX_SECTIONS];
    if (!added && prefix) h->name = join (prefix,h->name);
    if (!added && (r = match (OC_UPDATE_SECTION,name,0))) {
        if (s->fixed && r->size > h->size) fail ("%s: section %s would overlap the load image",output,name);
        s->data = r->data;
        h->size = r->size;
    }
    if (arg[OC_ONLY_KEEP_DEBUG] && (h->flags & SHF_ALLOC) && h->type != SHT_NOTE) {
        h->type = SHT_NOBITS;
        h->flags &= ~SHF_INFO_LINK;
    }
    if (arg[OC_EXTRACT_SYMBOL]) h->size = 0;
    if (h->type == SHT_NOBITS || !h->size || added) return;
    compress_debug (s);
    if (reverse || stride) {
        ew_byte *p = ew_alloc (h->size,1);
        if (reverse && h->size % reverse) {
            empty_destination ();
            fail ("cannot reverse bytes: length of section %s must be evenly divisible by %d", name,reverse);
        }
        size_t n = 0;
        for (size_t i = 0; i < h->size; i++) {
            if (stride && ((int)(i%stride) < lane || (int)(i%stride) >= lane+width)) continue;
            p[n++] = s->data[reverse ? i-i%reverse + reverse-1-i%reverse : i];
        }
        if (stride) s->lma = s->lma/stride * width;
        s->data = p;
        h->size = n;
    }
}

static int
omit (const char *name)
{
    int only = match ('j',name,1) != NULL, remove = match ('R',name,1) != NULL;
    if (only && remove) fail ("error: %s both copied and removed",name);
    if (match (OC_KEEP_SECTION,name,1)) return 0;
    if (remove || (rules['j'] && !only)) return 1;
    size_t len = strlen (name);
    int dwo = len >= 4 && !strcmp (name+len-4,".dwo");
    if (arg[OC_EXTRACT_DWO]) return !dwo;
    if (arg[OC_STRIP_DWO] && dwo) return 1;
    return (arg['S'] || arg['g'] || arg['x'] || arg[OC_STRIP_UNNEEDED]) && debug_name (name);
}

static unsigned
find_section (const char *name)
{
    for (unsigned i = 1; i < obj.count; i++) if (!strcmp (obj.sec[i].h.name,name)) return i;
    return 0;
}

static void
extra_sections (void)
{
    for (struct rule *r = rules[OC_UPDATE_SECTION]; r; r = r->next)
        if (!r->used) fail ("error: %s not found, can't be updated",r->key);
    for (struct rule *r = rules[OC_ADD_SECTION]; r; r = r->next) {
        if (find_section (r->key)) fail ("%s: can't add section '%s': %s",output,r->key,elf.count ? "file format not recognized" : "bad value");
        ew_section *s = obj.sec + obj.count++;
        s->h = (struct er_section){ .name=r->key, .size=r->size, .type=SHT_PROGBITS };
        s->align = !strncmp (to,"pe-",3) ? 4 : 1;
        s->data = r->data;
        transform (s,1);
    }
    const char *path = arg[OC_ADD_GNU_DEBUGLINK];
    if (!path) return;
    if (find_section (".gnu_debuglink")) {
        fprintf (stderr,"%s: %s: debuglink section already exists\n",oc_prog,input);
        return;
    }
    if (access (path,R_OK)) fail ("%s: cannot fill debug link section `%s': %s",output,path,strerror (errno));
    const char *name = strrchr (path,'/');
    name = name ? name+1 : path;
    size_t n, offset = ew_align (strlen (name)+1,4);
    ew_byte *data = read_file (path,&n,0), *buf = ew_alloc (offset+4,1);
    memcpy (buf,name,strlen (name));
    ew_put (buf+offset,bos_crc32 (0,data,n),4,obj.big);
    ew_section *s = obj.sec + obj.count++;
    s->h = (struct er_section){ .name=".gnu_debuglink", .size=offset+4, .type=SHT_PROGBITS };
    s->align = 4;
    s->data = buf;
}

/* Relocations refer to indices, so find required symbols before filtering
   and rewrite each reference after the stable locals-first partition. */
static unsigned *sections, *symbols, symtab, nsym;
static const char **required, **missing;

static void
relocations (int rewrite)
{
    unsigned w = obj.width;
    for (unsigned i = 1; i < obj.count; i++) {
        ew_section *s = obj.sec+i;
        if (!s->reloc) continue;
        size_t step = w * (s->h.type == SHT_RELA ? 3 : 2);
        if (s->h.size % step || !s->data || obj.width != (elf.wide ? 8 : 4)) ew_fail ();
        struct er_file f = { .data=s->data, .size=s->h.size, .swapped=obj.big };
        ew_byte *p = NULL;
        if (rewrite) {
            p = ew_alloc (s->h.size,1);
            memcpy (p,s->data,s->h.size);
            s->data = p;
            s->h.link = obj.symbols ? obj.count : 0;
        }
        for (size_t j = w; j < s->h.size; j += step) {
            unsigned shift = w == 8 ? 32 : 8;
            uint64_t info = er_number (&f,j,w);
            unsigned index = info >> shift;
            if (index > nsym) ew_fail ();
            if (!rewrite) required[index] = s->h.name;
            else if (missing[index])
                fail ("%s: symbol `%s' required but not present\n%s: %s: no symbols",output,missing[index],oc_prog,output);
            else ew_put (p+j, ((uint64_t)symbols[index]<<shift) | (info & ((1ULL<<shift)-1)),w,obj.big);
        }
    }
}

static int
sym_match (int c, const char *name)
{
    return match (c,name,arg['w'] != NULL) != NULL;
}

static const char *
symbol_name (const char *name)
{
    struct rule *r = match (OC_REDEFINE_SYM,name,0);
    if (r) name = r->value;
    return *name && arg[OC_PREFIX_SYMBOLS] ? join (arg[OC_PREFIX_SYMBOLS],name) : name;
}

static void
filter_symbol (ew_symbol y)
{
    const char *name = symbol_name (y.name);
    int local = y.bind == STB_LOCAL, section = y.type == STT_SECTION, file = y.type == STT_FILE;
    int keep = sym_match ('K',name) || (section && arg[OC_KEEP_SECTION_SYMBOLS]) || (file && arg[OC_KEEP_FILE_SYMBOLS]);
    int needed = required[y.original] != NULL;
    int drop = arg[OC_EXTRACT_DWO] || arg['S'] || (arg['j'] && (y.section == SHN_ABS || !y.section))
        || (section && !needed && arg['g'])
        || (file && (arg['g'] || arg[OC_STRIP_UNNEEDED]))
        || (!needed && ((local && ((!file && !section && arg['x']) || (arg['X'] && !strncmp (name,".L",2))))
            || (arg[OC_STRIP_UNNEEDED] && (local || !y.section || obj.type != ET_REL))
            || ((arg['g'] || arg['x'] || arg['X'] || rules['N'] || rules['K'] || rules['R'] || rules['j']
                 || arg[OC_STRIP_UNNEEDED]) && sym_match (OC_STRIP_UNNEEDED_SYMBOL,name))));
    if (sym_match ('N',name)) {
        if (needed) {
            fprintf (stderr,"%s: not stripping symbol `%s' because it is named in a relocation\n",oc_prog,name);
            _exit (1);
        } else drop = 1;
    }
    if (y.section && y.section < SHN_LORESERVE) {
        if (y.section >= elf.count && elf.count) ew_fail ();
        if (section && !*name && !sections[y.section]) name = elf.sections[y.section].name;
        y.section = sections[y.section];
        if (!y.section) { drop = 1; keep = 0; }
    }
    if (drop && !keep) {
        if (needed) missing[y.original] = name;
        return;
    }
    if (y.section && !local) {
        if (sym_match ('L',name) || (rules['G'] && !sym_match ('G',name))
            || (arg[OC_LOCALIZE_HIDDEN] && ((y.other&3)==STV_HIDDEN || (y.other&3)==STV_INTERNAL))) y.bind = STB_LOCAL;
        else if (arg[OC_WEAKEN] || sym_match ('W',name)) y.bind = STB_WEAK;
    } else if (local && sym_match (OC_GLOBALIZE_SYMBOL,name)) y.bind = STB_GLOBAL;
    if (y.section == SHN_COMMON && arg[OC_ELF_STT_COMMON])
        y.type = !strcmp (arg[OC_ELF_STT_COMMON],"yes") ? STT_COMMON : STT_OBJECT;
    y.name = name;
    obj.sym[obj.symbols++] = y;
}

static void
add_symbol (struct rule *r)
{
    char *v = savestring (r->value), *flags = strchr (v,','), *before = NULL;
    ew_symbol y = { .name=r->key, .section=SHN_ABS, .bind=STB_GLOBAL };
    if (flags) *flags++ = 0;
    char *colon = strchr (v,':');
    if (colon) {
        *colon = 0;
        y.section = find_section (v);
        if (!y.section) {
            empty_destination ();
            fail ("Section %s not found",v);
        }
        v = colon+1;
    }
    y.value = strtoull (v,NULL,0);
    while (flags) {
        char *p = strsep (&flags,",");
        if (!strcmp (p,"local")) y.bind = STB_LOCAL;
        else if (!strcmp (p,"global") || !strcmp (p,"export")) y.bind = STB_GLOBAL;
        else if (!strcmp (p,"weak")) y.bind = STB_WEAK;
        else if (!strcmp (p,"function")) y.type = STT_FUNC;
        else if (!strcmp (p,"object")) y.type = STT_OBJECT;
        else if (!strcmp (p,"file")) y.type = STT_FILE;
        else if (!strcmp (p,"section")) y.type = STT_SECTION;
        else if (!strcmp (p,"indirect-function")) y.type = STT_GNU_IFUNC;
        else if (!strcmp (p,"unique-object")) { y.type = STT_OBJECT; y.bind = STB_GNU_UNIQUE; }
        else if (!strncmp (p,"before=",7)) before = p+7;
        else if (strcmp (p,"debug") && strcmp (p,"constructor") && strcmp (p,"warning") && strcmp (p,"indirect") && strcmp (p,"synthetic"))
            fail ("unrecognized symbol flag `%s'\n%s: supported flags: local, global, export, debug, function, weak, section, constructor, warning, indirect, file, object, synthetic, indirect-function, unique-object, before=<othersym>",p,oc_prog);
    }
    unsigned i = obj.symbols;
    if (before) for (i = 0; i < obj.symbols && strcmp (before,obj.sym[i].name); i++) {}
    memmove (obj.sym+i+1,obj.sym+i,(obj.symbols-i)*sizeof y);
    obj.sym[i] = y;
    obj.symbols++;
}

static void
make_symbols (size_t binary_size)
{
    struct er_section *tab = symtab ? elf.sections+symtab : NULL;
    unsigned w = elf.wide ? 8 : 4, step = 8+2*w;
    if (tab && (tab->size % step || tab->entry != step)) ew_fail ();
    nsym = tab && tab->size ? tab->size/step-1 : binary_size ? 3 : 0;
    size_t cap = nsym;
    struct rule *adds = NULL;
    for (struct rule *r = rules[OC_ADD_SYMBOL], *next; r; r = next) {
        next = r->next;
        r->next = adds;
        adds = r;
        cap++;
    }
    obj.sym = ew_alloc (cap,sizeof *obj.sym);
    symbols = ew_alloc (nsym+1,sizeof *symbols);
    required = ew_alloc (nsym+1,sizeof *required);
    missing = ew_alloc (nsym+1,sizeof *missing);
    relocations (0);
    if (binary_size) {
        char *base = savestring (input);
        for (char *p = base; *p; p++) if (!isalnum ((unsigned char)*p)) *p = '_';
        const char *prefix = join ("_binary_",base), *suffix[] = {"_start","_end","_size"};
        for (int i = 0; i < 3; i++)
            filter_symbol ((ew_symbol){ .name=join (prefix,suffix[i]), .bind=STB_GLOBAL, .section=i==2 ? SHN_ABS : 1,
                                         .value=i ? binary_size : 0, .original=i+1 });
    } else if (tab) {
        for (unsigned i = 1; i <= nsym; i++) {
            size_t p = tab->offset + i*step, q = p + (w == 8 ? 4 : 12);
            unsigned info = elf.data[q];
            ew_symbol y = { .name=er_string (&elf,tab->link,er_number (&elf,p,4)), .original=i,
                .bind=info>>4, .type=info&15, .other=elf.data[q+1], .section=er_number (&elf,q+2,2),
                .value=er_number (&elf,p+w,w), .size=er_number (&elf,p+2*w,w) };
            filter_symbol (y);
        }
    }
    for (struct rule *r = adds; r; r = r->next) add_symbol (r);
    rules[OC_ADD_SYMBOL] = NULL;
    while (adds) {
        struct rule *next = adds->next;
        adds->next = rules[OC_ADD_SYMBOL];
        rules[OC_ADD_SYMBOL] = adds;
        adds = next;
    }
    ew_symbol *ordered = ew_alloc (obj.symbols,sizeof *ordered);
    unsigned n = 0;
    for (int global = 0; global < 2; global++)
        for (unsigned i = 0; i < obj.symbols; i++) {
            ew_symbol y = obj.sym[i];
            if (!!y.bind != global) continue;
            ordered[n++] = y;
            if (y.original) symbols[y.original] = n;
        }
    free (obj.sym);
    obj.sym = ordered;
    relocations (1);
}

static void
dump_section (const struct er_section *h, const ew_byte *data)
{
    for (struct rule *r = rules[OC_DUMP_SECTION]; r; r = r->next) {
        if (strcmp (r->key,h->name)) continue;
        r->used = 1;
        if (!data) {
            fprintf (stderr,"%s: %s[%s]: can't dump section - it has no contents: file format not recognized\n",oc_prog, input,h->name);
            continue;
        }
        FILE *fp = fopen (r->value,"wb");
        if (!fp) fprintf (stderr,"%s: %s: could not open section dump file: bad value\n",oc_prog,r->value);
        else {
            int bad = fwrite (data,1,h->size,fp) != h->size;
            if (fclose (fp) || bad) fail ("%s: %s",r->value,strerror (errno));
        }
    }
}

static void
reserve_sections (size_t n)
{
    for (struct rule *r = rules[OC_ADD_SECTION]; r; r = r->next) n++;
    obj.sec = ew_alloc (n+6,sizeof *obj.sec);
    sections = ew_alloc (n+2,sizeof *sections);
    obj.count = 1;
}

static void
load_address (ew_section *s)
{
    unsigned w = elf.wide ? 8 : 4, eh = elf.wide ? 64 : 52;
    uint64_t off = er_number (&elf,24+w,w);
    unsigned step = er_number (&elf,eh-10,2), n = er_number (&elf,eh-8,2);
    if (off > elf.size || (n && (step < 8+6*w || n > (elf.size-off)/step))) ew_fail ();
    s->lma = s->h.addr;
    if (!(s->h.flags & SHF_ALLOC)) return;
    for (unsigned i = 0; i < n; i++, off += step) {
        if (er_number (&elf,off,4) != PT_LOAD) continue;
        uint64_t v = er_number (&elf,off+2*w,w), size = er_number (&elf,off+5*w,w);
        if (s->h.addr >= v && s->h.addr-v < size) {
            s->lma = er_number (&elf,off+3*w,w) + (s->h.addr-v);
            s->fixed = 1;
            return;
        }
    }
}

/* -S -K keeps just the relocations that name a retained symbol. */
static size_t
kept_relocations (const struct er_section *h, const ew_byte **data)
{
    if (!rules['K']) return 0;
    const struct er_section *tab = elf.sections+symtab;
    unsigned w = elf.wide ? 8 : 4, step = w*(h->type == SHT_RELA ? 3 : 2);
    if (h->size % step || tab->entry != 8+2*w) ew_fail ();
    ew_byte *buf = ew_alloc (h->size,1);
    size_t n = 0;
    for (size_t i = 0; i < h->size; i += step) {
        uint64_t sym = er_number (&elf,h->offset+i+w,w) >> (w == 8 ? 32 : 8);
        if (sym >= tab->size/tab->entry) ew_fail ();
        const char *name = er_string (&elf,tab->link,er_number (&elf,tab->offset+sym*tab->entry,4));
        if (sym_match ('K',symbol_name (name))) {
            memcpy (buf+n,*data+i,step);
            n += step;
        }
    }
    *data = buf;
    return n;
}

static _Noreturn void bad_input (void);

static void
read_elf (void)
{
    unsigned w = elf.wide ? 8 : 4, eh = elf.wide ? 64 : 52;
    uint64_t off = er_number (&elf,24+2*w,w);
    unsigned step = er_number (&elf,eh-6,2), names = er_number (&elf,eh-2,2);
    if (elf.count >= SHN_LORESERVE || elf.size < eh) ew_fail ();
    if (elf.count * er_number (&elf,eh-8,2) > 16000000) ew_fail ();
    if (elf.type != ET_REL && elf.type != ET_DYN && elf.type != ET_EXEC && elf.type != ET_CORE) bad_input ();
    reserve_sections (elf.count);
    obj.source = &elf;
    obj.type = elf.type;
    obj.start = er_number (&elf,24,w);
    uint64_t total = 0;
    for (unsigned i = 1; i < elf.count; i++) {
        struct er_section *h = elf.sections+i;
        if (h->type != SHT_NOBITS && (h->offset > elf.size || h->size > elf.size-h->offset))
            fail ("%s: file truncated",input);
        if (h->type != SHT_NOBITS) total += h->size;
        if (total > EW_LIMIT) ew_fail ();
        if (h->type == SHT_SYMTAB) symtab = i;
    }
    if (symtab && (elf.sections[symtab].link >= elf.count || elf.sections[elf.sections[symtab].link].type != SHT_STRTAB)) ew_fail ();
    if (arg['B']) fprintf (stderr,"%s: Input file `%s' ignores binary architecture parameter.\n",oc_prog,input);
    for (unsigned i = 1; i < elf.count; i++) {
        struct er_section *h = elf.sections+i;
        if (i == names || i == symtab || (symtab && i == elf.sections[symtab].link)) continue;
        const ew_byte *p = h->type == SHT_NOBITS ? NULL : elf.data+h->offset;
        int rel = (h->type == SHT_REL || h->type == SHT_RELA) && symtab && h->link == symtab;
        size_t size = h->size;
        if (rel) {
            if (!h->info || h->info >= elf.count) ew_fail ();
            const char *target_name = elf.sections[h->info].name;
            if (arg['S'] && !(size = kept_relocations (h,&p))) continue;
            if (omit (target_name) || match (OC_REMOVE_RELOCATIONS,target_name,1) || match ('R',h->name,1)) continue;
        } else {
            dump_section (h,p);
            if ((!obj.headers && !(h->flags & SHF_ALLOC)) || omit (h->name) || (arg['S'] && h->type == SHT_GROUP)) continue;
        }
        sections[i] = obj.count;
        ew_section *s = obj.sec+obj.count++;
        s->h = *h;
        s->h.size = size;
        s->data = p;
        s->original = i;
        s->align = er_number (&elf,off+i*step+16+4*w,w);
        s->reloc = rel;
        if (arg['S']) s->h.flags &= ~SHF_GROUP;
        if (rel && arg[OC_EXTRACT_SYMBOL]) s->h.size = 0;
        load_address (s);
        if (!rel) transform (s,0);
    }
    for (unsigned i = 1; i < obj.count; i++) {
        ew_section *s = obj.sec+i;
        struct er_section *h = &s->h;
        h->link = h->link < elf.count ? sections[h->link] : 0;
        if (s->reloc || (h->flags & SHF_INFO_LINK) || h->type == SHT_REL || h->type == SHT_RELA)
            h->info = h->info < elf.count ? sections[h->info] : 0;
        if (s->reloc) h->name = join (h->type == SHT_RELA ? ".rela" : ".rel",obj.sec[h->info].h.name);
    }
}

/* With only debugging data retained, load segments still describe the
   original virtual memory. Only notes and the headers occupy file space. */
static void
debug_layout (void)
{
    if (!arg[OC_ONLY_KEEP_DEBUG] || !elf.count || obj.type == ET_REL) return;
    unsigned w = elf.wide ? 8 : 4, eh = elf.wide ? 64 : 52;
    uint64_t begin = er_number (&elf,24+w,w);
    unsigned n = er_number (&elf,eh-8,2), step = er_number (&elf,eh-10,2);
    if (begin > elf.size || step < 8+6*w || n > (elf.size-begin)/step) ew_fail ();
    uint64_t end = begin + step*n;
    for (int pass = 0; pass < 2; pass++)
        for (unsigned i = 0; i < n; i++) {
            size_t at = begin + i*step;
            unsigned kind = er_number (&elf,at,4);
            if ((kind == PT_LOAD) != !pass || kind == PT_PHDR) continue;
            uint64_t v = er_number (&elf,at+2*w,w), mem = er_number (&elf,at+5*w,w);
            uint64_t align = er_number (&elf,at+6*w,w), off = er_number (&elf,at+w,w);
            uint64_t span = 0;
            if (!pass) {
                if (!align) align = 1;
                if (align > EW_LIMIT || (align & (align-1))) ew_fail ();
                if (off == 0) span = end;
                else off = end + ((v-end)&(align-1));
            }
            int found = 0;
            for (unsigned j = 1; j < obj.count; j++) {
                ew_section *s = obj.sec+j;
                if (!s->fixed || s->h.addr < v || s->h.addr-v >= mem) continue;
                if (!pass) {
                    if (s->h.type == SHT_NOTE) {
                        s->h.offset = off+s->h.addr-v;
                        span = s->h.offset+s->h.size-off;
                    } else s->h.offset = off+span;
                } else {
                    if (!found) off = s->h.offset;
                    if (s->h.type == SHT_NOTE) span = s->h.offset+s->h.size-off;
                }
                found = 1;
            }
            if (!pass && span) end = off+span;
            if (!pass && !span) off = v%align;
            if (found) {
                ew_byte *ph = (ew_byte *)elf.data+at;
                ew_put (ph+w,off,w,obj.big);
                ew_put (ph+4*w,span,w,obj.big);
            }
        }
}

static void
fix_groups (void)
{
    for (unsigned i = 1; i < obj.count; i++) {
        ew_section *s = obj.sec+i;
        if (s->h.type != SHT_GROUP) continue;
        if (!s->data || s->h.info > nsym || s->h.size < 4 || s->h.size%4) ew_fail ();
        s->h.link = obj.count;
        s->h.info = symbols[s->h.info];
        ew_byte *p = ew_alloc (s->h.size,1);
        memcpy (p,s->data,4);
        unsigned n = 4;
        for (size_t j = 4; j < s->h.size; j += 4) {
            uint64_t index = er_number (&elf,s->h.offset+j,4);
            if (index >= elf.count) ew_fail ();
            if (sections[index]) {
                ew_put (p+n,sections[index],4,obj.big);
                n += 4;
            }
        }
        s->data = p;
        s->h.size = n;
    }
}

static void
raw_section (const char *name, const ew_byte *p, size_t n, uint64_t addr)
{
    struct er_section h = { .name=name, .type=SHT_PROGBITS, .flags=SHF_ALLOC|SHF_WRITE, .size=n, .addr=addr };
    dump_section (&h,p);
    if (omit (name)) return;
    sections[1] = obj.count;
    ew_section *s = obj.sec + obj.count++;
    s->h = h;
    s->data = p;
    s->align = 1;
    s->lma = addr;
    transform (s,0);
}

static _Noreturn void
bad_input (void)
{
    fail ("%s: file format not recognized",input);
}

static int
hex_digit (unsigned char c)
{
    if (c >= '0' && c <= '9') return c-'0';
    c |= 32;
    if (c >= 'a' && c <= 'f') return c-'a'+10;
    bad_input ();
}

static void
records_in (const ew_byte *p, size_t len, int intel)
{
    const ew_byte *end = p+len;
    ew_byte *data = ew_alloc (len,1);
    uint64_t base = 0, first = 0;
    size_t n = 0;
    unsigned count = 0, line_number = 1;
    reserve_sections (len/8 < 65536 ? len/8+1 : 65536);
    while (p < end) {
        if (isspace (*p)) { if (*p == '\n') line_number++; p++; continue; }
        if (end-p < 4 || *p++ != (intel ? ':' : 'S')) bad_input ();
        int kind = intel ? 0 : *p++ - '0';
        unsigned bytes = hex_digit (p[0])*16 + hex_digit (p[1]);
        p += 2;
        unsigned sum = bytes, total = bytes + (intel ? 4 : 0);
        ew_byte line[260];
        if (end-p < 2*total) bad_input ();
        for (unsigned i = 0; i < total; i++,p+=2) {
            line[i] = hex_digit (p[0])*16 + hex_digit (p[1]);
            sum += line[i];
        }
        if ((sum & 255) != (intel ? 0 : 255)) {
            if (intel) fprintf (stderr,"%s: %s:%u: bad checksum in Intel Hex file (expected %u, found %u)\n",oc_prog,
                                input,line_number,(line[total-1]-sum)&255,line[total-1]);
            else fprintf (stderr,"%s: %s:%u: bad checksum in S-record file\n",oc_prog,input,line_number);
            bad_input ();
        }
        unsigned w = intel || kind <= 1 || kind == 9 ? 2 : kind == 2 || kind == 8 ? 3 : 4;
        if (total <= w) bad_input ();
        uint64_t addr = 0;
        for (unsigned i = 0; i < w; i++) addr = addr*256 + line[i];
        if (intel) {
            kind = line[2];
            if (kind == 1) break;
            if (kind == 2 || kind == 4) {
                if (bytes != 2) bad_input ();
                base = (uint64_t)(line[3]*256+line[4]) << (kind == 2 ? 4 : 16);
                continue;
            }
            if (kind == 3 || kind == 5) {
                if (bytes != 4) bad_input ();
                obj.start = (uint64_t)(line[3]*256+line[4]) * (kind == 3 ? 16 : 65536) + line[5]*256 + line[6];
                continue;
            }
            if (kind) bad_input ();
            addr += base;
            w++;
        } else if (kind >= 7) { obj.start = addr; break; }
        else if (kind < 1 || kind > 3) continue;
        if (n && addr != first+n) {
            char name[32];
            if (++count >= 65535) ew_fail ();
            snprintf (name,sizeof name,".sec%u",count);
            raw_section (savestring (name),data,n,first);
            data += n;
            n = 0;
        }
        if (!n) first = addr;
        memcpy (data+n,line+w,total-w-1);
        n += total-w-1;
    }
    if (n) {
        char name[32];
        snprintf (name,sizeof name,".sec%u",count+1);
        raw_section (savestring (name),data,n,first);
    }
}

static int
by_address (const void *x, const void *y)
{
    const ew_section *a = *(ew_section *const *)x, *b = *(ew_section *const *)y;
    return a->lma < b->lma ? -1 : a->lma > b->lma ? 1 : a < b ? -1 : a != b;
}

static ew_section **
loadable (unsigned *count)
{
    ew_section **v = ew_alloc (obj.count,sizeof *v);
    unsigned n = 0;
    for (unsigned i = 1; i < obj.count; i++) {
        ew_section *s = obj.sec+i;
        if (!(s->h.flags & SHF_ALLOC) || s->h.type == SHT_NOBITS || !s->h.size || !s->data) continue;
        if (s->lma > UINT64_MAX-s->h.size && (!strcmp (to,"tekhex") || arg[OC_GAP_FILL] || pad)) ew_fail ();
        v[n++] = s;
    }
    qsort (v,n,sizeof *v,by_address);
    for (unsigned i = 0; i < n; i++) {
        ew_section *s = v[i];
        uint64_t top = i+1 == n ? pad : arg[OC_GAP_FILL] ? v[i+1]->lma : 0;
        if (!top || top <= s->lma+s->h.size) continue;
        uint64_t size = top-s->lma;
        ew_byte *p = ew_alloc (size,1);
        memcpy (p,s->data,s->h.size);
        memset (p+s->h.size,fill,size-s->h.size);
        s->h.size = size;
        s->data = p;
    }
    *count = n;
    return v;
}

static void
record (FILE *fp, int intel, unsigned kind, uint64_t addr, unsigned w, const ew_byte *p, size_t len)
{
    unsigned sum = len + (intel ? 0 : w+1);
    if (intel) fputc (':',fp);
    else fprintf (fp,"S%u",kind);
    fprintf (fp,"%02X",sum);
    while (w) {
        unsigned byte = (addr >> (8*--w)) & 255;
        fprintf (fp,"%02X",byte);
        sum += byte;
    }
    if (intel) { fprintf (fp,"%02X",kind); sum += kind; }
    for (size_t i = 0; i < len; i++) {
        fprintf (fp,"%02X",p[i]);
        sum += p[i];
    }
    fprintf (fp,"%02X\r\n",(intel ? -sum : ~sum)&255);
}

/* Extended Tektronix records use a character checksum and variable
   length numbers. A length nibble of zero denotes sixteen characters. */
static unsigned
tek_sum (const char *s)
{
    const char *digits = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ$%._abcdefghijklmnopqrstuvwxyz";
    unsigned sum = 0;
    for (; *s; s++) {
        const char *p = strchr (digits,*s);
        if (p) sum += p-digits;
    }
    return sum;
}

static int
tek_text (char *p, const char *s)
{
    unsigned n = strnlen (s,16);
    return sprintf (p,"%X%.*s",n&15,n,s);
}

static int
tek_number (char *p, uint64_t value)
{
    char s[17];
    snprintf (s,sizeof s,"%"PRIX64,value);
    return tek_text (p,s);
}

static void
tek_line (FILE *fp, unsigned kind, char *s)
{
    char head[16];
    snprintf (head,sizeof head,"%02X%X",(unsigned)strlen (s)+5,kind);
    fprintf (fp,"%%%s%02X%s\n",head,(tek_sum (head)+tek_sum (s))&255,s);
}

static void
tekhex (FILE *fp, ew_section **v, unsigned n)
{
    char buf[128];
    uint64_t prev = UINT64_MAX;
    for (unsigned i = 0; i < n; i++) {
        uint64_t last = (v[i]->lma+v[i]->h.size-1) & ~31ULL;
        for (uint64_t a = v[i]->lma & ~31ULL; ; a += 32) {
            if (a != prev) {
                ew_byte block[32] = {0};
                for (unsigned j = i; j < n && v[j]->lma-a < 32; j++) {
                    size_t offset = v[j]->lma-a, len = v[j]->h.size;
                    if (len > 32-offset) len = 32-offset;
                    memcpy (block+offset,v[j]->data,len);
                }
                if (a > v[i]->lma) {
                    size_t k = a-v[i]->lma, len = v[i]->h.size-k;
                    memcpy (block,v[i]->data+k,len > 32 ? 32 : len);
                }
                int k = tek_number (buf,a);
                for (int j = 0; j < 32; j++) k += sprintf (buf+k,"%02X",block[j]);
                tek_line (fp,6,buf);
                prev = a;
            }
            if (a == last) break;
        }
    }
    for (unsigned i = 1; i < obj.count; i++) {
        struct er_section *h = &obj.sec[i].h;
        if (obj.sec[i].reloc) continue;
        int k = tek_text (buf,h->name);
        buf[k++] = '1';
        k += tek_number (buf+k,h->addr);
        tek_number (buf+k,h->addr+h->size);
        tek_line (fp,3,buf);
    }
    for (unsigned i = 0; i < obj.symbols; i++) {
        ew_symbol *y = obj.sym+i;
        if (!*y->name || y->type == STT_FILE || y->type == STT_SECTION || !y->section) continue;
        const char *name = y->section < obj.count ? obj.sec[y->section].h.name : "*ABS*";
        int k = tek_text (buf,name);
        buf[k++] = (y->bind ? '2' : '6') + (y->section < obj.count ? 2 : 0);
        k += tek_text (buf+k,y->name);
        tek_number (buf+k,y->value);
        tek_line (fp,3,buf);
    }
    tek_line (fp,8,"10");
}

static void
records_out (FILE *fp, ew_section **v, unsigned count)
{
    int intel = !strcmp (to,"ihex"), verilog = !strcmp (to,"verilog");
    unsigned w = arg[OC_SREC_FORCES3] ? 4 : 2;
    uint64_t base = 0;
    ew_byte bytes[4];
    if (!strcmp (to,"symbolsrec") && obj.symbols) {
        fprintf (fp,"$$ %s\r\n",output);
        for (unsigned i = 0; i < obj.symbols; i++) {
            ew_symbol *y = obj.sym+i;
            if (!*y->name || y->type == STT_FILE || y->type == STT_SECTION || !y->section) continue;
            uint64_t value = y->value;
            if (y->section < obj.count && obj.type == ET_REL) value += obj.sec[y->section].h.addr;
            fprintf (fp,"  %s $%"PRIx64"\r\n",y->name,value);
        }
        fputs ("$$ \r\n",fp);
    }
    if (!intel && !verilog) {
        size_t len = strlen (output);
        record (fp,0,0,0,2,(const ew_byte *)output,len > 40 ? 40 : len);
        for (unsigned i = 0; i < count; i++) {
            uint64_t end = v[i]->lma+v[i]->h.size;
            if (end > 0x1000000) w = 4;
            else if (end > 0x10000 && w < 3) w = 3;
        }
    }
    for (unsigned i = 0; i < count; i++) {
        ew_section *s = v[i];
        uint64_t a = s->lma;
        if (verilog) fprintf (fp,"@%08"PRIX64"\r\n",a/vwidth);
        for (size_t j = 0; j < s->h.size;) {
            size_t n = s->h.size-j, limit = intel || verilog ? 16 : slen;
            if (n > limit) n = limit;
            if (intel) {
                if (a >> 16 != base) {
                    base = a >> 16;
                    ew_put (bytes,base < 16 ? base<<12 : base,2,1);
                    record (fp,1,base < 16 ? 2 : 4,0,2,bytes,2);
                }
                if (n > 65536-(a&65535)) n = 65536-(a&65535);
                record (fp,1,0,a,2,s->data+j,n);
            } else if (verilog) {
                int little = elf.count && !elf.swapped;
                for (unsigned k = 0; k < n; k += vwidth) {
                    unsigned len = n-k < (unsigned)vwidth ? n-k : (unsigned)vwidth;
                    for (unsigned l = 0; l < len; l++)
                        fprintf (fp,"%02X",s->data[j+k+(little ? len-1-l : l)]);
                    if (k+len < n || (!little && vwidth > 1 && len == (unsigned)vwidth)) fputc (' ',fp);
                }
                fputs ("\r\n",fp);
            } else record (fp,0,w-1,a,w,s->data+j,n);
            a += n;
            j += n;
        }
    }
    if (verilog) return;
    if (intel && obj.start) {
        uint64_t value = obj.start;
        if (value < 0x100000) value = ((value & ~65535ULL)<<12) | (value & 65535);
        ew_put (bytes,value,4,1);
        record (fp,1,obj.start < 0x100000 ? 3 : 5,0,2,bytes,4);
    }
    record (fp,intel,intel ? 1 : 11-w,intel ? 0 : obj.start,w,NULL,0);
}

static void
write_output (const ew_byte *data, size_t len, ew_section **v, unsigned n)
{
    struct stat st;
    int exists = !lstat (output,&st);
    int replace = exists && S_ISREG (st.st_mode) && st.st_nlink == 1 && st.st_ino == original.st_ino && st.st_dev == original.st_dev;
    char *tmp = NULL;
    FILE *fp;
    if (replace) {
        const char *slash = strrchr (output,'/');
        if (asprintf (&tmp,"%.*sstXXXXXX",slash ? (int)(slash-output+1) : 0,output) < 0) ew_fail ();
        int fd = mkstemp (tmp);
        if (fd < 0) fail ("%s: %s",output,strerror (errno));
        fp = fdopen (fd,"wb");
    } else fp = fopen (output,"wb");
    if (!fp) {
        int err = errno;
        if (tmp) unlink (tmp);
        fail ("%s: %s",output,strerror (err));
    }
    if (arg['v'] && from && to) printf ("copy from `%s' [%s] to `%s' [%s]\n",input,from,tmp ? tmp : output,to);
    if (data) fwrite (data,1,len,fp);
    else if (!strcmp (to,"tekhex")) tekhex (fp,v,n);
    else records_out (fp,v,n);
    int bad = ferror (fp) || fflush (fp);
    if (!bad && !fstat (fileno (fp),&st) && S_ISREG (st.st_mode)) {
        mode_t mask = umask (0);
        umask (mask);
        int executable = (obj.type == ET_EXEC || obj.type == ET_DYN) && to && !strncmp (to,"elf",3);
        int same = st.st_dev == original.st_dev && st.st_ino == original.st_ino;
        mode_t mode = replace || same ? original.st_mode & 0777 : (executable ? 0777 : 0666) & ~mask;
        fchmod (fileno (fp),mode);
        if (arg['p']) {
            struct timespec times[] = {original.st_atim, original.st_mtim};
            if (futimens (fileno (fp),times)) bad = 1;
        }
    }
    if (fclose (fp) || bad || (tmp && rename (tmp,output))) {
        int err = errno;
        if (tmp) unlink (tmp);
        fail ("%s: %s",output,strerror (err));
    }
}

/* COFF data objects. Short names are inline. Long section names refer to
   the same string table as the symbols, using a decimal /offset. */
static ew_byte *
coff_data (int format, size_t *length)
{
    int bigobj = format == OC_PE_BIGOBJ_X86_64, i386 = format == OC_PE_I386;
    unsigned head = bigobj ? 56 : 20, step = bigobj ? 20 : 18;
    int truncate = arg[OC_LONG_SECTION_NAMES] && !strcmp (arg[OC_LONG_SECTION_NAMES],"disable");
    if (obj.count > 65536 || obj.start) fail ("%s: invalid operation",output);
    size_t end = head+40*(obj.count-1), names = 4;
    size_t *sizes = ew_alloc (obj.count,sizeof *sizes);
    for (unsigned i = 1; i < obj.count; i++) {
        ew_section *s = obj.sec+i;
        if (s->reloc || s->h.type == SHT_GROUP) fail ("%s: invalid operation",output);
        if (!truncate && strlen (s->h.name)>8) names += strlen (s->h.name)+1;
        if (!s->align) s->align = 1;
        if (s->align > 8192) ew_fail ();
        if (s->h.type != SHT_NOBITS && s->h.size) {
            s->h.offset = end;
            sizes[i] = s->h.size;
            s->h.size = ew_align (s->h.size,s->align);
            if (s->h.size > EW_LIMIT-end) ew_fail ();
            end += s->h.size;
        }
    }
    for (unsigned i = 0; i < obj.symbols; i++) {
        ew_symbol *y = obj.sym+i;
        if (i386 && arg[OC_CHANGE_LEADING_CHAR] && y->bind) y->name = join ("_",y->name);
        if (strlen (y->name)>8) names += strlen (y->name)+1;
    }
    size_t tab = obj.symbols || names>4 ? ew_align (end,4) : 0;
    size_t strings = tab+step*obj.symbols;
    *length = tab ? strings+names : end;
    ew_byte *p = ew_alloc (*length,1);
    unsigned machine = arg['B'] || elf.count ? (i386 ? 0x14c : 0x8664) : 0;
    if (bigobj) {
        /* Class identifier for the big object variant of COFF. */
        static const ew_byte id[16] = {0xc7,0xa1,0xba,0xd1,0xee,0xba,0xa9,0x4b,0xaf,0x20,0xfa,0xf6,0x6a,0xa4,0xdc,0xb8};
        ew_put (p+2,0xffff,2,0);
        ew_put (p+4,2,2,0);
        ew_put (p+6,machine,2,0);
        memcpy (p+12,id,16);
        ew_put (p+44,obj.count-1,4,0);
        ew_put (p+48,tab,4,0);
        ew_put (p+52,obj.symbols,4,0);
    } else {
        ew_put (p,machine,2,0);
        ew_put (p+2,obj.count-1,2,0);
        ew_put (p+8,tab,4,0);
        ew_put (p+12,obj.symbols,4,0);
        ew_put (p+18,5 | (i386 ? 256 : 0) | (obj.symbols ? 0 : 8),2,0);
    }
    if (tab) ew_put (p+strings,names,4,0);
    size_t at = 4;
    for (unsigned i = 1; i < obj.count; i++) {
        ew_section *s = obj.sec+i;
        struct er_section *h = &s->h;
        ew_byte *q = p+head+40*(i-1);
        size_t n = strlen (h->name);
        if (truncate || n<=8) memcpy (q,h->name,n>8 ? 8 : n);
        else {
            char offset[32];
            int len = snprintf (offset,sizeof offset,"/%zu",at);
            if (len>8) ew_fail ();
            memcpy (q,offset,len);
            memcpy (p+strings+at,h->name,n+1);
            at += n+1;
        }
        ew_put (q+12,h->addr,4,0);
        ew_put (q+16,h->size,4,0);
        unsigned flags = 0x40000000u | ((1+__builtin_ctzll (s->align))<<20);
        if (h->flags & SHF_WRITE) flags |= 0x80000000u;
        if (h->type == SHT_NOBITS) flags |= 0x80;
        else {
            flags |= h->flags & SHF_EXECINSTR ? 0x20000020 : 0x40;
            if (h->size) {
                ew_put (q+20,h->offset,4,0);
                memcpy (p+h->offset,s->data,sizes[i]);
            }
        }
        ew_put (q+36,flags,4,0);
    }
    for (unsigned i = 0; i < obj.symbols; i++) {
        ew_symbol *y = obj.sym+i;
        ew_byte *q = p+tab+i*step;
        size_t n = strlen (y->name);
        if (n<=8) memcpy (q,y->name,n);
        else {
            ew_put (q+4,at,4,0);
            memcpy (p+strings+at,y->name,n+1);
            at += n+1;
        }
        ew_put (q+8,y->value,4,0);
        ew_put (q+12,y->section == SHN_ABS ? UINT32_MAX : y->section,step-16,0);
        if (y->type == STT_FUNC) q[step-4] = 32;
        q[step-2] = y->bind ? 2 : 3;
    }
    return p;
}

static const char *
coff_name (const ew_byte *p, int section, const ew_byte *names, size_t len)
{
    uint64_t offset;
    if (section && *p == '/') {
        char number[8] = {0};
        memcpy (number,p+1,7);
        offset = strtoul (number,NULL,10);
    } else if (!section && !memcmp (p,"\0\0\0\0",4)) {
        struct er_file f = { .data=p, .size=8 };
        offset = er_number (&f,4,4);
    } else {
        char *name = ew_alloc (9,1);
        memcpy (name,p,8);
        return name;
    }
    if (offset < 4 || offset >= len || !memchr (names+offset,0,len-offset)) bad_input ();
    return (const char *)names+offset;
}

/* Normalize relocation-free COFF objects to the same section and symbol
   representation as ELF before applying any editing options. */
static int
coff_input (const ew_byte *p, size_t len)
{
    struct er_file f = { .data=p, .size=len };
    int bigobj = len >= 56 && er_number (&f,0,4) == 0xffff0000 && er_number (&f,4,2) == 2;
    unsigned machine = er_number (&f,bigobj ? 6 : 0,2);
    if (len < 20 || (machine != 0x14c && machine != 0x8664)) return 0;
    const char *type = targets[bigobj ? OC_PE_BIGOBJ_X86_64 : machine == 0x14c ? OC_PE_I386 : OC_PE_X86_64];
    if (from && strcmp (from,type)) bad_input ();
    from = type;
    unsigned head = bigobj ? 56 : 20, step = bigobj ? 20 : 18;
    uint64_t n = er_number (&f,bigobj ? 44 : 2,bigobj ? 4 : 2);
    uint64_t tab = er_number (&f,bigobj ? 48 : 8,4), count = er_number (&f,bigobj ? 52 : 12,4);
    if (!n || n >= SHN_LORESERVE || n > (len-head)/40 || tab>len || count>(len-tab)/step) bad_input ();
    if (!bigobj && er_number (&f,16,2)) bad_input ();
    uint64_t names = tab+step*count, bytes = tab ? er_number (&f,names,4) : 0;
    if (bytes > len-names) bad_input ();
    ew_object o = { .type=ET_REL, .headers=1, .width=machine==0x14c ? 4 : 8,
                    .machine=machine==0x14c ? EM_386 : EM_X86_64, .count=n+1 };
    o.sec = ew_alloc (n+4,sizeof *o.sec);
    for (unsigned i = 1; i <= n; i++) {
        size_t at = head+(i-1)*40;
        if (er_number (&f,at+32,2)) fail ("%s: unsupported COFF relocations",input);
        unsigned flags = er_number (&f,at+36,4), power = (flags>>20)&15;
        ew_section *s = o.sec+i;
        s->h.name = coff_name (p+at,1,p+names,bytes);
        s->h.flags = (flags & 0x80000000u ? SHF_WRITE : 0) | (flags & 0x20000000 ? SHF_EXECINSTR : 0);
        if (!(flags & 0x02000800)) s->h.flags |= SHF_ALLOC;
        s->align = power ? 1u<<(power-1) : 4;
        s->h.type = flags & 128 ? SHT_NOBITS : SHT_PROGBITS;
        s->h.size = er_number (&f,at+16,4);
        s->h.addr = er_number (&f,at+12,4);
        uint64_t pos = er_number (&f,at+20,4);
        if (s->h.type != SHT_NOBITS) {
            if (pos>len || s->h.size>len-pos) bad_input ();
            s->data = p+pos;
        }
    }
    o.sym = ew_alloc (count,sizeof *o.sym);
    for (unsigned i = 0; i < count; i++) {
        size_t at = tab+i*step;
        unsigned cls = p[at+step-2], aux = p[at+step-1];
        if (aux || (cls != 2 && cls != 3)) fail ("%s: unsupported COFF symbol class",input);
        ew_symbol *y = o.sym+o.symbols++;
        y->name = coff_name (p+at,0,p+names,bytes);
        y->section = er_number (&f,at+12,step-16);
        if (y->section == (bigobj ? UINT32_MAX : UINT16_MAX)) y->section = SHN_ABS;
        else if (y->section > n) bad_input ();
        y->value = er_number (&f,at+8,4);
        y->type = p[at+step-4]&32 ? STT_FUNC : STT_NOTYPE;
        y->bind = cls == 2 ? STB_GLOBAL : STB_LOCAL;
    }
    size_t size;
    ew_byte *data = ew_render (&o,&size);
    if (!er_open (&elf,data,size)) ew_fail ();
    return 1;
}

static void
convert (ew_byte *p, size_t size, const ew_byte **member, size_t *member_len)
{
    if (from && target (from) < 0) fail ("%s: invalid bfd target",input);
    int auto_detect = !from;
    if (!from && *p == ':') from = "ihex";
    if (!from && *p == 'S' && isdigit (p[1])) from = "srec";
    int binary = from && !strcmp (from,"binary");
    int records = from && (!strcmp (from,"srec") || !strcmp (from,"ihex"));
    if (!binary && !records && !coff_input (p,size)) {
        /* Extended section counts are outside this writer's index range.
           Check before allocating the reader's section array. */
        if (size >= sizeof (Elf32_Ehdr) && !memcmp (p,ELFMAG,SELFMAG)) {
            int w = p[EI_CLASS] == ELFCLASS64 ? 8 : 4;
            struct er_file probe = { .data=p, .size=size, .swapped=p[EI_DATA] == ELFDATA2MSB };
            if (!er_number (&probe,w == 8 ? 60 : 48,2) && er_number (&probe,24+2*w,w)) bad_input ();
        }
        if (!er_open (&elf,p,size)) bad_input ();
        if (!elf.count && (elf.type == ET_EXEC || elf.type == ET_DYN))
            fail ("error: the input file '%s' has no sections",input);
        if (!elf.count) bad_input ();
        const char *type = elf.machine == EM_X86_64 ? (elf.wide ? targets[OC_ELF64_X86_64] : targets[OC_ELF32_X86_64])
            : elf.machine == EM_386 ? targets[OC_ELF32_I386] : elf.machine == 6 ? targets[OC_ELF32_IAMCU]
            : targets[(elf.wide ? OC_ELF64_LITTLE : OC_ELF32_LITTLE)+elf.swapped];
        if (from && strncmp (from,"elf",3)) bad_input ();
        if (!to && from) to = from;
        from = type;
    }
    if ((binary || records) && arg[OC_STRIP_SECTION_HEADERS])
        fail ("--strip-section-headers is unsupported on `%s'",input);
    if (!to) to = from;
    int format = target (to);
    if (format < OC_ELF64_X86_64) fail ("%s: invalid bfd target",output);
    int outelf = format <= OC_ELF32_X86_64 || (format >= OC_ELF64_LITTLE && format <= OC_ELF32_BIG);
    int coff = format == OC_PE_I386 || format == OC_PE_X86_64 || format == OC_PE_BIGOBJ_X86_64;
    if (!outelf && !coff && (format < OC_SREC || format > OC_IHEX))
        fail ("%s: invalid bfd target",output);
    obj.width = outelf ? (!strncmp (to,"elf64",5) ? 8 : 4) : elf.wide ? 8 : 4;
    obj.big = outelf ? format == OC_ELF64_BIG || format == OC_ELF32_BIG : elf.swapped;
    if (outelf && elf.count && obj.big != elf.swapped) fail ("unable to change endianness of '%s'",input);
    obj.machine = format == OC_ELF64_X86_64 || format == OC_ELF32_X86_64 ? EM_X86_64 : format == OC_ELF32_I386 ? EM_386 : format == OC_ELF32_IAMCU ? 6 : elf.machine;
    if (format >= OC_ELF64_LITTLE && format <= OC_ELF32_BIG) obj.machine = EM_NONE;
    obj.type = ET_REL;
    obj.headers = !arg[OC_STRIP_SECTION_HEADERS];
    if (arg[OC_DEBUGGING]) {
        fprintf (stderr,"%s: %s: no recognized debugging information\n",oc_prog,input);
        arg['g'] = "";
    }
    if (arg['M'] && !arg[OC_NO_MERGE_NOTES])
        fprintf (stderr,"%s: %s: Could not find any mergeable note sections\n",oc_prog,input);
    if (binary) {
        reserve_sections (1);
        raw_section (".data",p,size,0);
    } else if (records) records_in (p,size,!strcmp (from,"ihex"));
    else read_elf ();
    if (records && auto_detect && !arg['B'] && to && !strcmp (to,"binary"))
        fail ("Unable to recognise the format of the input file `%s'",input);
    if (arg[OC_SET_START]) obj.start = start;
    obj.start += start_delta;
    if (arg[OC_ALT_MACHINE_CODE]) {
        obj.machine = atoi (arg[OC_ALT_MACHINE_CODE]);
        fprintf (stderr,"%s: this target does not support %d alternative machine codes\n"
                 "%s: treating that number as an absolute e_machine value instead\n",oc_prog,obj.machine,oc_prog);
    }
    for (struct rule *r = rules[OC_DUMP_SECTION]; r; r = r->next)
        if (!r->used) fprintf (stderr,"%s: %s: can't dump section '%s' - it does not exist: %s\n",oc_prog,
                              input,r->key,binary ? "bad value" : "file format not recognized");
    extra_sections ();
    if (outelf || coff || format == OC_SYMBOLSREC || format == OC_TEKHEX || arg[OC_ADD_SYMBOL]) make_symbols (binary ? size : 0);
    if (outelf) { fix_groups (); debug_layout (); }
    unsigned n;
    ew_section **v = loadable (&n);
    if (format == OC_IHEX)
        for (unsigned i = 0; i < n; i++) {
            uint64_t addr = v[i]->lma & UINT32_MAX;
            if (addr + v[i]->h.size > UINT64_C (0x100000000))
                fail ("%s: address 0x100000000 out of range for Intel Hex file\n%s: %s: bad value",output,oc_prog,output);
        }
    if (format == OC_TEKHEX)
        for (unsigned i = 1; i < obj.count; i++)
            if (!obj.sec[i].reloc && obj.sec[i].h.size && !(obj.sec[i].h.flags & SHF_ALLOC))
                fail ("%s[%s]: %s",output,obj.sec[i].h.name,binary ? "bad value" : "file format not recognized");
    size_t length = 0;
    ew_byte *data = NULL;
    if (outelf) data = ew_render (&obj,&length);
    else if (coff) data = coff_data (format,&length);
    else if (format == OC_BINARY) {
        for (unsigned i = 0; i < n; i++) {
            if (v[i]->lma-v[0]->lma > EW_LIMIT) ew_fail ();
            uint64_t end = v[i]->lma-v[0]->lma+v[i]->h.size;
            if (end > EW_LIMIT) ew_fail ();
            if (end > length) length = end;
        }
        data = ew_alloc (length,1);
        for (unsigned i = 0; i < n; i++) memcpy (data+(v[i]->lma-v[0]->lma),v[i]->data,v[i]->h.size);
    }
    if (member) {
        *member = data;
        *member_len = length;
    } else write_output (data,length,v,n);
    int changes[] = {OC_CHANGE_SECTION_ADDRESS,OC_CHANGE_SECTION_VMA,OC_CHANGE_SECTION_LMA};
    if (warnings) for (int i = 0; i < 3; i++)
        for (struct rule *r = rules[changes[i]]; r; r = r->next)
            if (!r->used) for (int k = 1; k <= 2; k++)
                if (!i || i == k) fprintf (stderr,"%s: --change-section-%s %s%c0x%"PRIx64" never used\n",oc_prog,
                                          k == 1 ? "vma" : "lma",r->key,r->absolute ? '=' : '+',r->number);
}

/* A regular SysV archive is rebuilt in memory. Keep long-name references
   intact and generate the network-order symbol index from the new objects. */
struct member {
    const ew_byte *header, *data;
    size_t size, offset;
    struct member *next;
};
struct definition {
    const char *name;
    struct member *member;
    struct definition *next;
};

static void
archive (ew_byte *data, size_t size)
{
    struct er_map map = { .data=data, .size=size, .path=input };
    struct er_member m;
    struct member *head = NULL, **tail = &head;
    struct definition *defs = NULL, **link = &defs;
    size_t at = 0, bytes = 0, strings = 0, count = 0;
    const char *src = from, *dest = to;
    int index = 0;
    if (dest && strncmp (dest,"elf",3)) fail ("%s: invalid operation",output);
    while (er_member (&map,&at,&m)) {
        if (m.kind == '/' || m.kind == 'S') { index = 1; continue; }
        struct member *file = ew_alloc (1,sizeof *file);
        *tail = file;
        tail = &file->next;
        file->offset = bytes;
        file->header = data+m.at;
        file->data = m.data;
        file->size = m.size;
        if (!m.kind && m.size >= SELFMAG && !memcmp (m.data,ELFMAG,SELFMAG)) {
            obj = (ew_object){0};
            elf = (struct er_file){0};
            symtab = 0;
            from = src;
            to = dest;
            convert ((ew_byte *)m.data,m.size,&file->data,&file->size);
            for (unsigned i = 0; i < obj.symbols; i++) {
                ew_symbol *y = obj.sym+i;
                if (!y->bind || !y->section || !*y->name) continue;
                struct definition *d = ew_alloc (1,sizeof *d);
                *link = d;
                link = &d->next;
                d->name = y->name;
                d->member = file;
                strings += strlen (d->name)+1;
                count++;
            }
        } else if (!m.kind)
            fprintf (stderr,"%s: %s(%s): Unable to recognise the format of file: file format not recognized\n",oc_prog,input,m.name);
        bytes += 60+file->size+(file->size&1);
        if (bytes > EW_LIMIT || strings > EW_LIMIT) ew_fail ();
    }
    if (at > size+1 || (at && at < size)) fail ("%s: malformed archive",input);
    size_t table = index && !arg['S'] ? 4+4*count+strings+(strings&1) : 0;
    size_t first = 8 + (table ? 60+table : 0);
    ew_byte *buf = ew_alloc (first+bytes,1);
    memcpy (buf,"!<arch>\n",8);
    if (table) {
        char hdr[80];
        snprintf (hdr,sizeof hdr,"%-16s%-12d%-6d%-6d%-8d%-10zu`\n","/",0,0,0,0,table);
        memcpy (buf+8,hdr,60);
        ew_put (buf+68,count,4,1);
        size_t p = 72, q = p+4*count;
        for (struct definition *d = defs; d; d = d->next) {
            ew_put (buf+p,first+d->member->offset,4,1);
            p += 4;
            size_t len = strlen (d->name)+1;
            memcpy (buf+q,d->name,len);
            q += len;
        }
    }
    for (struct member *file = head; file; file = file->next) {
        ew_byte *p = buf+first+file->offset;
        memcpy (p,file->header,60);
        if (!arg['U'] && memcmp (p,"//",2)) memcpy (p+16,"0           0     0     644     ",32);
        char num[32];
        snprintf (num,sizeof num,"%-10zu",file->size);
        memcpy (p+48,num,10);
        memcpy (p+60,file->data,file->size);
        if (file->size&1) p[60+file->size] = '\n';
    }
    write_output (buf,first+bytes,NULL,0);
}

static void
objcopy_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    oc_prog = bos_shim_prog_name ("objcopy");
    parse (argc,argv);
    size_t n;
    ew_byte *p = read_file (input,&n,1);
    if (n >= 8 && !memcmp (p,"!<arch>\n",8) && (!from || strcmp (from,"binary"))) archive (p,n);
    else convert (p,n,NULL,NULL);
    fflush (stdout);
    _exit (0);
}

int
objcopy_builtin (WORD_LIST *list)
{
    return bos_run_apart (list,objcopy_main);
}

char *objcopy_doc[] = {
    "Copy an object file, convert its format, or edit sections and symbols.",
    "Without an output name the input file is replaced. See objcopy --help.",
    NULL
};
struct builtin objcopy_struct = {
    "objcopy", objcopy_builtin, BUILTIN_ENABLED, objcopy_doc,
    "objcopy [option(s)] in-file [out-file]", NULL
};
