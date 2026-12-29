/* SPDX-License-Identifier: MIT */
/* objdump for bash-os. Based on elf(5), objdump(1) and experiments with
   Debian binutils 2.44. All file offsets refer to the current member. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "shim-prog-name.h"
#include "demangle.h"
#include "elf-read.h"
#include "finish-output.h"
#include <time.h>

static const char *od_prog;
static cf_parser cpp_parser;
static struct cf_options cpp_options = CF_DEFAULT;

typedef unsigned long long Addr;
typedef struct er_section Section;

typedef struct {
    int opt[256], custom_width, nsec, matched, error, raw, prefix, noaddr, width, intel, mode, suffix, address, data, intel64;
    const char **sections, *target, *machine, *symbol, *ctf, *sframe;
    Addr start, stop, adjust;
} Options;

typedef struct {
    struct er_file elf;
    Options *o;
    const char *path, *format, *arch;
    int w, binary, flags;
    size_t sym, dyn, vers, phoff, phnum, phstep;
    size_t *rel;
    struct version { const char *name; int needed; } *versions;
} Object;

static Addr
num (Object *b, size_t at, int n)
{
    return er_number (&b->elf, at, n);
}

static int
valid (Object *b, Section *s)
{
    return s->offset <= b->elf.size && s->size <= b->elf.size - s->offset;
}

static int
selected (Options *o, const char *name)
{
    if (!o->nsec) return 1;
    for (int i = 0; i < o->nsec; i++)
        if (!strcmp (name, o->sections[i])) return o->matched = 1;
    return 0;
}

static int
power (Addr value)
{
    int n = 0;
    while (value > 1) value >>= 1, n++;
    return n;
}

static int
debug_section (const char *name)
{
    return !strncmp (name, ".debug", 6) || !strncmp (name, ".zdebug", 7)
        || !strncmp (name, ".stab", 5) || !strcmp (name, ".line");
}

static int
visible (Section *s)
{
    switch (s->type) {
        case SHT_NULL: case SHT_SYMTAB: case SHT_SYMTAB_SHNDX: return 0;
        case SHT_STRTAB: return (s->flags & SHF_ALLOC) != 0;
        case SHT_REL: case SHT_RELA: return (s->flags & SHF_ALLOC) || !s->info;
        default: return 1;
    }
}

static void
print_flag (int *first, const char *name)
{
    printf ("%s%s", *first ? "" : ", ", name);
    *first = 0;
}

static void
file_header (Object *b)
{
    int f = b->flags, first = 1;
    printf ("architecture: %s, flags 0x%08x:\n", b->arch, f);
    if (f & 1) print_flag (&first, "HAS_RELOC");
    if (f & 2) print_flag (&first, "EXEC_P");
    if (f & 16) print_flag (&first, "HAS_SYMS");
    if (f & 64) print_flag (&first, "DYNAMIC");
    if (f & 256) print_flag (&first, "D_PAGED");
    printf ("\nstart address 0x%0*llx\n", 2*b->w, b->binary ? 0ULL : num (b, 24, b->w));
}

/* ELF compression headers use the file's byte order. Older GNU headers
   have an eight-byte big-endian length after the magic. */
static int
compression (Object *b, Section *s, Addr *size, int *align)
{
    if (!valid (b,s) || s->type == SHT_NOBITS) return 0;
    if ((s->flags & SHF_COMPRESSED) && s->size >= 3u*b->w) {
        *size = num (b,s->offset+b->w,b->w);
        *align = power (num (b,s->offset+2*b->w,b->w));
        return 3*b->w;
    }
    if (!strncmp (s->name,".zdebug",7) && s->size >= 12 && !memcmp (b->elf.data+s->offset,"ZLIB",4)) {
        *size = 0;
        for (int i = 4; i < 12; i++) *size = (*size << 8) | b->elf.data[s->offset+i];
        return 12;
    }
    return 0;
}

static void
section_headers (Object *b)
{
    Options *o = b->o;
    int wide = o->opt['w'], width = 13, w = b->w;
    struct er_file *f = &b->elf;
    if (wide)
        for (size_t i = 1; i < f->count; i++) {
            Section *s = &f->sections[i];
            if (visible (s) && selected (o, s->name)) {
                size_t n = strlen (s->name);
                if (n > (size_t) width && n < 65536) width = n;
            }
        }
    printf ("Sections:\nIdx %-*s Size      %-*s  %-*s  File off  Algn%s\n",
            width, "Name", 2*w, "VMA", 2*w, "LMA", wide ? "  Flags" : "");
    size_t base = num (b, w == 8 ? 40 : 32, w), step = num (b, w == 8 ? 58 : 46, 2);
    int index = -1;
    for (size_t i = 1; i < f->count && !interrupt_state; i++) {
        Section *s = &f->sections[i];
        if (!visible (s)) continue;
        index++;
        if (!selected (o, s->name)) continue;
        int align = b->binary ? 0 : power (num (b, base + i*step + 16 + 4*w, w));
        Addr length = s->size;
        int expanded_align = align;
        int compressed = compression (b,s,&length,&expanded_align);
        if (o->opt['s'] && !o->opt['Z']) length = s->size;
        else align = expanded_align;
        Addr v = s->addr, l = v, adjust = debug_section (s->name) ? 0 : o->adjust;
        for (size_t j = 0; j < b->phnum; j++) {
            size_t p = b->phoff + j*b->phstep;
            if (num (b,p,4) != PT_LOAD) continue;
            Addr va = num (b,p+2*w,w);
            if (v-va < num (b,p+5*w,w)) { l = v-va+num (b,p+3*w,w); break; }
        }
        printf ("%3d %-*s %08llx  %0*llx  %0*llx  %08llx  2**%d", index, width, s->name,
                length, 2*w, v+adjust, 2*w, l+(b->flags & 1 ? adjust : 0), (Addr)s->offset, align);
        fputs (wide ? "  " : "\n                  ", stdout);
        int first = 1, data = s->type != SHT_NOBITS, alloc = !!(s->flags & SHF_ALLOC);
        if (data) print_flag (&first, "CONTENTS");
        if (alloc) print_flag (&first, "ALLOC");
        if (alloc && data) print_flag (&first, "LOAD");
        if (b->rel[i]) print_flag (&first, "RELOC");
        if (!(s->flags & SHF_WRITE)) print_flag (&first, "READONLY");
        if (s->flags & SHF_EXECINSTR) print_flag (&first, "CODE");
        else if (alloc && data) print_flag (&first, "DATA");
        if (s->flags & SHF_TLS) print_flag (&first, "THREAD_LOCAL");
        if (debug_section (s->name)) print_flag (&first, "DEBUGGING"), print_flag (&first, "OCTETS");
        if (compressed) print_flag (&first,"COMPRESSED");
        if (s->type == SHT_GROUP) {
            print_flag (&first,"GROUP");
            if (s->size >= 4 && valid (b,s) && (num (b,s->offset,4) & GRP_COMDAT))
                print_flag (&first,"LINK_ONCE_DISCARD");
        }
        if (s->flags & SHF_EXCLUDE) print_flag (&first, "EXCLUDE");
        putchar ('\n');
    }
}

static int
bounds (Object *b, Section *s, size_t *lo, size_t *hi)
{
    Options *o = b->o;
    if (!selected (o, s->name) || (s->type == SHT_NOBITS && !o->nsec) || !s->size) return 0;
    Addr base = s->addr + (debug_section (s->name) ? 0 : o->adjust);
    if (base >= o->stop || (o->start > base && o->start-base >= s->size)) return 0;
    if (s->type == SHT_NOBITS ? s->size > 256*1024*1024 : !valid (b,s)) {
        fprintf (stderr, "%s: section '%s' is outside the file\n",od_prog, s->name);
        o->error = 1;
        return 0;
    }
    *lo = o->start > base ? o->start-base : 0;
    *hi = o->stop-base < s->size ? o->stop-base : s->size;
    return *lo < *hi;
}

static const unsigned char zero_bytes[64];

/* Use zlib when it is already linked into the shell. Standalone builds
   do not require it. */
extern int uncompress (unsigned char *, unsigned long *, const unsigned char *,
                       unsigned long) __attribute__ ((weak));

static void
contents (Object *b)
{
    for (size_t i = 1; i < b->elf.count && !interrupt_state; i++) {
        Section *s = &b->elf.sections[i];
        size_t lo, hi;
        if (!visible (s) || !selected (b->o,s->name)) continue;
        int align = 0;
        Addr expanded = 0;
        int skip = compression (b,s,&expanded,&align);
        unsigned char *plain = NULL;
        if (skip && b->o->opt['Z']) {
            unsigned long size = expanded;
            if (!uncompress || !expanded || expanded > 128*1024*1024 ||
                (skip != 12 && num (b,s->offset,4) != 1) ||
                !(plain = malloc (size)) ||
                uncompress (plain,&size,b->elf.data+s->offset+skip,s->size-skip) || size != expanded) {
                fprintf (stderr,"%s: cannot decompress section '%s'\n",od_prog,s->name);
                b->o->error = 1;
                free (plain);
                continue;
            }
            Section copy = *s;
            copy.size = expanded;
            copy.offset = 0;
            Object view = *b;
            view.elf.size = expanded;
            if (!bounds (&view,&copy,&lo,&hi)) { free (plain); continue; }
        } else if (!bounds (b,s,&lo,&hi)) continue;
        printf ("Contents of section %s:", s->name);
        if (b->o->opt['F']) printf ("  (Starting at file offset: 0x%llx)", (Addr)s->offset+lo);
        putchar ('\n');
        if (skip && !plain) puts (" NOTE: This section is compressed, but its contents have NOT been expanded for this dump.");
        Addr base = s->addr + (debug_section (s->name) ? 0 : b->o->adjust);
        int width = power (base+hi-1)/4+1;
        for (size_t p = lo; p < hi && !interrupt_state && !ferror (stdout); p += 16) {
            const unsigned char *d = plain ? plain+p : s->type == SHT_NOBITS ? zero_bytes : b->elf.data+s->offset+p;
            printf (" %0*llx ", width < 4 ? 4 : width, base+p);
            for (int j = 0; j < 16; j++) {
                if (p+j < hi) printf ("%02x", d[j]); else printf ("  ");
                if ((p+j)%4 == 3) putchar (' ');
            }
            putchar (' ');
            for (int j = 0; j < 16; j++)
                putchar (p+j >= hi ? ' ' : d[j] >= 32 && d[j] < 127 ? d[j] : '.');
            putchar ('\n');
        }
        free (plain);
    }
}

static const char *
segment_name (unsigned type)
{
    static const char *const names[] = {"NULL","LOAD","DYNAMIC","INTERP","NOTE","SHLIB","PHDR","TLS"};
    if (type < 8) return names[type];
    switch (type) {
        case PT_GNU_EH_FRAME: return "EH_FRAME";
        case PT_GNU_STACK: return "STACK";
        case PT_GNU_RELRO: return "RELRO";
        default: return NULL;
    }
}

static const char *
dynamic_name (Addr tag)
{
    static const char *const names[] = {
        "NULL","NEEDED","PLTRELSZ","PLTGOT","HASH","STRTAB","SYMTAB","RELA","RELASZ","RELAENT",
        "STRSZ","SYMENT","INIT","FINI","SONAME","RPATH","SYMBOLIC","REL","RELSZ","RELENT",
        "PLTREL","DEBUG","TEXTREL","JMPREL","BIND_NOW","INIT_ARRAY","FINI_ARRAY","INIT_ARRAYSZ",
        "FINI_ARRAYSZ","RUNPATH","FLAGS",NULL,"PREINIT_ARRAY","PREINIT_ARRAYSZ","SYMTAB_SHNDX",
        "RELRSZ","RELR","RELRENT"
    };
    if (tag < sizeof names/sizeof *names) return names[tag];
    switch (tag) {
        case DT_GNU_HASH: return "GNU_HASH";
        case DT_VERSYM: return "VERSYM";
        case DT_RELACOUNT: return "RELACOUNT";
        case DT_RELCOUNT: return "RELCOUNT";
        case DT_FLAGS_1: return "FLAGS_1";
        case DT_VERDEF: return "VERDEF";
        case DT_VERDEFNUM: return "VERDEFNUM";
        case DT_VERNEED: return "VERNEED";
        case DT_VERNEEDNUM: return "VERNEEDNUM";
        default: return NULL;
    }
}

static void
private_headers (Object *b)
{
    int w = b->w;
    if (b->phnum) puts ("\nProgram Header:");
    for (size_t i = 0; i < b->phnum; i++) {
        size_t p = b->phoff+i*b->phstep;
        unsigned type = num (b,p,4), flags = num (b,p+(w == 8 ? 4 : 24),4);
        const char *name = segment_name (type);
        if (name) printf ("%8s", name); else printf ("0x%08x", type);
        printf (" off    0x%0*llx vaddr 0x%0*llx paddr 0x%0*llx align 2**%d\n",
                2*w,num (b,p+w,w),2*w,num (b,p+2*w,w),2*w,num (b,p+3*w,w),
                power (num (b,p+(w == 8 ? 48 : 28),w)));
        printf ("         filesz 0x%0*llx memsz 0x%0*llx flags %c%c%c\n",
                2*w,num (b,p+4*w,w),2*w,num (b,p+5*w,w),
                flags & 4 ? 'r':'-', flags & 2 ? 'w':'-', flags & 1 ? 'x':'-');
    }
    for (size_t i = 1; i < b->elf.count; i++) {
        Section *s = &b->elf.sections[i];
        if (s->type != SHT_DYNAMIC || !valid (b,s)) continue;
        puts ("\nDynamic Section:");
        for (size_t j = 0; j+2*w <= s->size; j += 2*w) {
            Addr tag = num (b,s->offset+j,w), val = num (b,s->offset+j+w,w);
            if (!tag) break;
            const char *name = dynamic_name (tag);
            if (name) printf ("  %-20s ", name); else printf ("  0x%-18llx ", tag);
            if (tag == DT_NEEDED || tag == DT_SONAME || tag == DT_RUNPATH || tag == DT_RPATH)
                puts (er_string (&b->elf,s->link,val));
            else printf ("0x%0*llx\n",2*w,val);
        }
    }
}

/* Both the symbol and relocation printers need indexed version names.
   Follow forward offsets only within the containing section. */
static void
versions (Object *b)
{
    int print = b->o->opt['p'];
    for (size_t i = 1; i < b->elf.count; i++) {
        Section *s = &b->elf.sections[i];
        int need = s->type == SHT_GNU_verneed;
        if ((!need && s->type != SHT_GNU_verdef) || !valid (b,s)) continue;
        if (!b->versions && !(b->versions = calloc (32768,sizeof *b->versions))) {
            b->o->error = 1;
            return;
        }
        if (print) puts (need ? "\nVersion References:" : "\nVersion definitions:");
        size_t end = s->offset+s->size, len = need ? 16 : 20;
        for (size_t p = s->offset; p+len <= end; ) {
            size_t aux = p+num (b,p+len-8,4), next = num (b,p+len-4,4);
            size_t limit = next && next <= end-p ? p+next : end;
            unsigned count = num (b,p+(need ? 2 : 6),2);
            if (print && need)
                printf ("  required from %s:\n",er_string (&b->elf,s->link,num (b,p+4,4)));
            for (unsigned k = 0; k < count && aux+(need ? 16 : 8) <= limit; k++) {
                const char *name = er_string (&b->elf,s->link,num (b,aux+(need ? 8 : 0),4));
                unsigned index = num (b,need ? aux+6 : p+4,2) & 32767;
                if (!k || need) b->versions[index] = (struct version){ name, need };
                if (print) {
                    if (need) printf ("    0x%08llx 0x%02llx %02u %s\n",num (b,aux,4),num (b,aux+4,2),index,name);
                    else if (!k) printf ("%u 0x%02llx 0x%08llx %s\n",index,num (b,p+2,2),num (b,p+8,4),name);
                    else printf ("\t%s \n",name);
                }
                size_t step = num (b,aux+(need ? 12 : 4),4);
                if (!step) break;
                aux += step;
            }
            if (!next) break;
            p += next;
        }
    }
}

typedef struct {
    const char *name, *section, *version;
    Addr value, size;
    unsigned index, bind, type, vis, hidden;
} Symbol;

static size_t
symbol_count (Object *b, size_t table)
{
    if (!table || table >= b->elf.count) return 0;
    Section *s = &b->elf.sections[table];
    return valid (b,s) ? s->size/(b->w == 8 ? 24 : 16) : 0;
}

static Symbol
symbol (Object *b, size_t table, size_t n)
{
    Symbol y = { .name = "*ABS*", .section = "*ABS*" };
    if (!n || n >= symbol_count (b,table)) return y;
    Section *s = &b->elf.sections[table];
    int w = b->w;
    size_t p = s->offset+n*(w == 8 ? 24 : 16), info = p+(w == 8 ? 4 : 12);
    y.name = er_string (&b->elf,s->link,num (b,p,4));
    y.value = num (b,p+w,w);
    y.size = num (b,p+2*w,w);
    y.index = num (b,info+2,2);
    y.bind = num (b,info,1) >> 4;
    y.type = num (b,info,1) & 15;
    y.vis = num (b,info+1,1) & 3;
    if (!y.index) y.section = "*UND*";
    else if (y.index == SHN_COMMON) {
        y.section = "*COM*";
        Addr align = y.value;
        y.value = y.size;
        y.size = align;
    } else if (y.index < b->elf.count && y.index != SHN_ABS) {
        y.section = b->elf.sections[y.index].name;
        if ((b->flags & 1) && !debug_section (y.section)) y.value += b->o->adjust;
    }
    if (y.type == STT_SECTION && !*y.name) y.name = y.section;
    if (table == b->dyn && b->vers) {
        Section *vs = &b->elf.sections[b->vers];
        if (valid (b,vs) && n < vs->size/2) {
            unsigned v = num (b,vs->offset+2*n,2);
            struct version *ver = b->versions ? &b->versions[v & 32767] : NULL;
            /* Index zero leaves the version field blank.  Index one
               denotes the global, unversioned namespace (Base). */
            if (v & 32767)
                y.version = ver && ver->name && (v & 32767) > 1 ? ver->name : "Base";
            y.hidden = (v >> 15) || (ver && ver->needed);
        }
    }
    return y;
}

static const char *
cpp_name (Options *o, const char *raw)
{
    cf_clear (&cpp_parser);
    return o->opt['C'] ? cf_render (&cpp_parser,raw,cpp_options,CF_BFD) : raw;
}

static void
print_name (Options *o, const char *raw)
{
    const unsigned char *p = (const unsigned char *)cpp_name (o,raw);
    int style = o->opt['U'];
    if (!style || style == 'd' || style == 'l') { fputs ((const char *)p,stdout); return; }
    while (*p) {
        int bytes = *p < 0xc0 || *p >= 0xf8 ? 1 : *p < 0xe0 ? 2 : *p < 0xf0 ? 3 : 4;
        if (bytes == 1) { putchar (*p++); continue; }
        unsigned code = *p & (127 >> bytes);
        int i = 1;
        for (; i < bytes && (p[i] & 192) == 128; i++) code = (code << 6) | (p[i] & 63);
        if (i != bytes) { putchar (*p++); continue; }
        if (style == 'x' || style == 'i') {
            printf ("%c0x",style == 'x' ? '<':'{');
            for (i = 0; i < bytes; i++) printf ("%02x",p[i]);
            putchar (style == 'x' ? '>':'}');
        } else printf ("\\u%04x",code);
        p += bytes;
    }
}

static void
symbols (Object *b, int dyn)
{
    size_t table = dyn ? b->dyn : b->sym, count = symbol_count (b,table);
    puts (dyn ? "DYNAMIC SYMBOL TABLE:" : "SYMBOL TABLE:");
    if (count < 2) puts ("no symbols");
    for (size_t i = 1; i < count && !interrupt_state && !ferror (stdout); i++) {
        Symbol y = symbol (b,table,i);
        if (!selected (b->o,y.section)) continue;
        char bind = y.bind == STB_LOCAL ? 'l' : y.bind == STB_GNU_UNIQUE ? 'u' :
            y.bind == STB_GLOBAL && y.index && y.index != SHN_COMMON ? 'g' : ' ';
        char type = y.type == STT_FUNC ? 'F' : y.type == STT_FILE ? 'f' : y.type == STT_OBJECT ? 'O' : ' ';
        char kind = dyn ? 'D' : y.type == STT_SECTION || y.type == STT_FILE ? 'd' : ' ';
        printf ("%0*llx %c%c  %c%c%c %s\t%0*llx ",2*b->w,y.value,bind,y.bind == STB_WEAK ? 'w':' ',
                y.type == STT_GNU_IFUNC ? 'i':' ',kind,type,y.section,2*b->w,y.size);
        if (b->vers && !y.version) printf ("%13s","");
        if (y.version) {
            if (y.hidden) printf ("(%s)%-*s ",y.version,(int)(strlen (y.version) < 10 ? 10-strlen (y.version) : 0),"");
            else printf (" %-11s ",y.version);
        }
        static const char *const visibility[] = {"",".internal ",".hidden ",".protected "};
        fputs (visibility[y.vis],stdout);
        print_name (b->o,y.name);
        putchar ('\n');
    }
    puts ("\n");
}

static const char *
relocation_name (Object *b, unsigned type, char *buf)
{
    static const char *const x64[] = {
        "NONE","64","PC32","GOT32","PLT32","COPY","GLOB_DAT","JUMP_SLOT","RELATIVE","GOTPCREL",
        "32","32S","16","PC16","8","PC8","DTPMOD64","DTPOFF64","TPOFF64","TLSGD","TLSLD",
        "DTPOFF32","GOTTPOFF","TPOFF32","PC64","GOTOFF64","GOTPC32","GOT64","GOTPCREL64",
        "GOTPC64","GOTPLT64","PLTOFF64","SIZE32","SIZE64","GOTPC32_TLSDESC","TLSDESC_CALL",
        "TLSDESC","IRELATIVE","RELATIVE64",NULL,NULL,"GOTPCRELX","REX_GOTPCRELX","CODE_4_GOTPCRELX"
    };
    static const char *const x32[] = {
        "NONE","32","PC32","GOT32","PLT32","COPY","GLOB_DAT","JUMP_SLOT","RELATIVE","GOTOFF",
        "GOTPC","32PLT",NULL,NULL,"TLS_TPOFF","TLS_IE","TLS_GOTIE","TLS_LE","TLS_GD","TLS_LDM",
        "16","PC16","8","PC8","TLS_GD_32","TLS_GD_PUSH","TLS_GD_CALL","TLS_GD_POP","TLS_LDM_32",
        "TLS_LDM_PUSH","TLS_LDM_CALL","TLS_LDM_POP","TLS_LDO_32","TLS_IE_32","TLS_LE_32",
        "TLS_DTPMOD32","TLS_DTPOFF32","TLS_TPOFF32","SIZE32","TLS_GOTDESC","TLS_DESC_CALL",
        "TLS_DESC","IRELATIVE","GOT32X"
    };
    if (b->elf.machine == EM_X86_64 && type < sizeof x64/sizeof *x64 && x64[type])
        sprintf (buf,"R_X86_64_%s",x64[type]);
    else if (b->elf.machine == EM_386 && type < sizeof x32/sizeof *x32 && x32[type])
        sprintf (buf,"R_386_%s",x32[type]);
    else return "UNKNOWN";
    return buf;
}

static int
relstep (Object *b, Section *r)
{
    return b->w*(r->type == SHT_RELA ? 3 : 2);
}

static void
relocation (Object *b, Section *r, size_t at, int in_code)
{
    int w = b->w;
    Addr addr = num (b,at,w), info = num (b,at+w,w);
    unsigned index = info >> (w == 8 ? 32 : 8);
    Symbol y = symbol (b,r->link,index);
    char buf[64];
    const char *name = relocation_name (b,w == 8 ? (unsigned)info : info & 255,buf);
    if (in_code) {
        fputs (b->o->opt['w'] ? "\t" : "\n\t\t\t",stdout);
        if (!b->o->noaddr) printf ("%llx: ",addr+b->o->adjust);
        printf ("%s\t",name);
    }
    else printf ("%0*llx %-16s  ",2*w,addr,name);
    print_name (b->o,y.name);
    if (y.version) printf ("%s%s",y.index && !y.hidden ? "@@":"@",y.version);
    if (r->type == SHT_RELA) {
        Addr add = num (b,at+2*w,w);
        if (w == 4) add = (int32_t)add;
        if (add) printf ("%c0x%0*llx",add >> 63 ? '-' : '+',in_code ? 0 : 2*w,add >> 63 ? -add : add);
    }
    if (!in_code) putchar ('\n');
}

static void
relocations (Object *b, int dyn)
{
    if (dyn) {
        int any = 0;
        for (size_t i = 1; i < b->elf.count; i++) {
            Section *r = &b->elf.sections[i];
            if ((r->type == SHT_REL || r->type == SHT_RELA) && (r->flags & SHF_ALLOC) && r->size) any = 1;
        }
        if (b->dyn && !any) { puts ("DYNAMIC RELOCATION RECORDS (none)\n"); return; }
        puts ("DYNAMIC RELOCATION RECORDS");
        if (!b->dyn) {
            fflush (stdout);
            fprintf (stderr,"%s: failed to read relocs in: %s\n%s: error message was: invalid operation\n",od_prog,b->path,od_prog);
            return;
        }
    }
    int header = 0;
    for (size_t i = 1; i < b->elf.count; i++) {
        Section *s = &b->elf.sections[i], *r = s;
        if (dyn) {
            if ((r->type != SHT_REL && r->type != SHT_RELA) || !(r->flags & SHF_ALLOC)) continue;
        } else {
            if (!visible (s) || !selected (b->o,s->name) || !b->rel[i]) continue;
            r = &b->elf.sections[b->rel[i]];
            printf ("RELOCATION RECORDS FOR [%s]:\n",s->name);
        }
        if (!header || !dyn) printf ("%-*s TYPE              VALUE\n",2*b->w,"OFFSET");
        header = 1;
        int step = relstep (b,r);
        if (valid (b,r))
            for (size_t j = 0; j+step <= r->size && !ferror (stdout); j += step) {
                Addr a = num (b,r->offset+j,b->w);
                if (a >= b->o->start && a <= b->o->stop) relocation (b,r,r->offset+j,0);
            }
        if (!dyn) puts ("\n");
    }
    if (dyn) puts ("\n");
}

static void disassemble (Object *b);

static void
archive_header (const unsigned char *head, const char *name, size_t size)
{
    if (!head) { puts (name); return; }
    char fields[13] = {0}, date[64] = "";
    memcpy (fields,head+16,12);
    time_t stamp = strtoll (fields,NULL,10);
    struct tm tm;
    if (localtime_r (&stamp,&tm)) strftime (date,sizeof date,"%b %e %H:%M %Y",&tm);
    char mode[9] = {0};
    memcpy (mode,head+40,8);
    unsigned bits = strtoul (mode,NULL,8);
    for (int i = 0; i < 9; i++) putchar (bits & (256 >> i) ? "rwx"[i%3] : '-');
    printf (" %d/%d %6zu %s %s\n",atoi ((const char *)head+28),atoi ((const char *)head+34),size,date,name);
}

static void
dump (Options *o, const char *path, const unsigned char *data, size_t size, const unsigned char *head)
{
    Object obj = { .o=o, .path=path, .arch="UNKNOWN!" };
    Object *b = &obj;
    struct er_file *f = &b->elf;
    if (o->target && !strcmp (o->target,"binary")) {
        b->binary = 1;
        b->format = "binary";
        f->data = data;
        f->size = size;
        f->count = 2;
        if (!(f->sections = calloc (2,sizeof (Section)))) { o->error = 1; return; }
        f->sections[1] = (Section){ .name=".data", .type=SHT_PROGBITS, .flags=SHF_ALLOC|SHF_WRITE, .size=size };
    } else if (!er_open (f,data,size) || data[EI_VERSION] != EV_CURRENT || (f->wide && size < 64)) {
        fflush (stdout);
        fprintf (stderr,"%s: %s: file format not recognized\n",od_prog,path);
        o->error = 1;
        er_close (f);
        return;
    }
    int w = b->w = f->wide ? 8 : 4;
    if (!b->binary) {
        b->format = f->wide ? (f->swapped ? "elf64-big":"elf64-little") : (f->swapped ? "elf32-big":"elf32-little");
        if (!f->swapped && (!o->target || strcmp (o->target,b->format))) {
            if (f->machine == EM_X86_64) {
                b->format = f->wide ? "elf64-x86-64":"elf32-x86-64";
                b->arch = f->wide ? "i386:x86-64":"i386:x64-32";
            } else if (f->machine == EM_386 && !f->wide) b->format = "elf32-i386", b->arch = "i386";
        }
        b->phoff = num (b,24+w,w);
        b->phstep = num (b,w == 8 ? 54 : 42,2);
        b->phnum = num (b,w == 8 ? 56 : 44,2);
        if (b->phoff > size || b->phstep < (w == 8 ? 56 : 32) || b->phnum > (size-b->phoff)/b->phstep)
            b->phnum = 0;
        if (f->type == ET_EXEC) b->flags |= 2;
        if (f->type == ET_DYN) b->flags |= 64;
        for (size_t i = 0; i < b->phnum; i++)
            if (num (b,b->phoff+i*b->phstep,4) == PT_LOAD) b->flags |= 256;
    }
    if (!(b->rel = calloc (f->count+1,sizeof *b->rel))) { er_close (f); o->error = 1; return; }
    for (size_t i = 1; i < f->count; i++) {
        Section *s = &f->sections[i];
        switch (s->type) {
            case SHT_SYMTAB: b->sym = i; break;
            case SHT_DYNSYM: b->dyn = i; break;
            case SHT_GNU_versym: b->vers = i; break;
            case SHT_REL: case SHT_RELA:
                if (!(s->flags & SHF_ALLOC) && s->info && s->info < f->count) {
                    b->rel[s->info] = i;
                    b->flags |= 1;
                }
        }
    }
    if (b->sym || b->dyn) b->flags |= 16;
    int *a = o->opt;
    printf ("\n%s:     file format %s\n",path,b->format);
    if (a['a']) archive_header (head,path,size);
    if (a['f']) file_header (b);
    if (a['p']) private_headers (b);
    if (a['P']) {
        fflush (stdout);
        fprintf (stderr,"%s: option -P/--private not supported by this file\n",od_prog);
    }
    if (a['p'] || a['T'] || a['R'] || a['d']) versions (b);
    putchar ('\n');
    if (a['h']) section_headers (b);
    if ((a['T'] || a['R']) && !b->dyn) {
        fflush (stdout);
        fprintf (stderr,"%s: %s: not a dynamic object\n",od_prog,path);
        o->error = 1;
    }
    if (a['t']) symbols (b,0);
    if (a['T']) symbols (b,1);
    if (a['r'] && !a['d']) relocations (b,0);
    if (a['R'] && !a['d']) relocations (b,1);
    const char *extra[] = {o->ctf,o->sframe};
    for (int i = 0; i < 2; i++) {
        if (!extra[i]) continue;
        int present = 0;
        for (size_t j = 1; j < f->count; j++)
            if (!strcmp (f->sections[j].name,extra[i])) present = 1;
        if (present) fprintf (stderr,"%s: cannot decode section '%s'\n",od_prog,extra[i]);
        else {
            printf ("No %s section present\n\n",extra[i]);
            fflush (stdout);
            fprintf (stderr,"%s: %s: file format not recognized\n",od_prog,path);
        }
        o->error = 1;
    }
    if (a['s']) contents (b);
    if (a['d']) disassemble (b);
    free (b->versions);
    free (b->rel);
    er_close (f);
}

static int one_of (const char *, const char *);

static void
process_file (Options *o, const char *path)
{
    struct er_map map;
    if (!er_map (od_prog,path,&map)) { o->error = 1; return; }
    if (!map.size) o->error = 1;
    else if (o->target && strcmp (o->target,"binary") && strcmp (o->target,"default")
             && !one_of (o->target,"elf64-x86-64 elf32-i386 elf32-iamcu elf32-x86-64 elf64-little elf64-big elf32-little elf32-big")) {
        fprintf (stderr,"%s: %s: invalid bfd target\n",od_prog,path);
        o->error = 1;
    } else if (er_is_archive (&map) && (!o->target || strcmp (o->target,"binary"))) {
        size_t next = 0;
        struct er_member m;
        printf ("In archive %s:\n",path);
        while (er_member (&map,&next,&m)) {
            if (m.kind) continue;
            if (er_contents (od_prog,&map,&m)) {
                dump (o,m.name,m.data,m.size,map.data+m.at);
                er_unmap (&m.own);
            } else o->error = 1;
        }
    } else dump (o,path,map.data,map.size,NULL);
    er_unmap (&map);
}

enum { OD_START = BOS_OPT_FIRST, OD_STOP, OD_ADJUST, OD_WIDTH, OD_PREFIX, OD_NOADDR, OD_RAW, OD_NORAW, OD_LIMIT, OD_UNLIMIT, OD_IGNORE,
       OD_STRIP, OD_JUMPS, OD_COLOR, OD_CTF, OD_SFRAME };
static const struct bos_longopt options[] = {
    {"adjust-vma",1,OD_ADJUST}, {"all-headers",0,'x'}, {"architecture",1,'m'}, {"archive-headers",0,'a'},
    {"ctf",2,OD_CTF}, {"ctf-parent",1,OD_IGNORE}, {"debugging",0,'g'},
    {"debugging-tags",0,'e'}, {"decompress",0,'Z'}, {"demangle",2,'C'},
    {"disassemble",2,'d'}, {"disassemble-all",0,'D'}, {"disassemble-zeroes",0,'z'}, {"disassembler-options",1,'M'},
    {"dwarf",2,'W'}, {"dwarf-check",0,OD_IGNORE}, {"dwarf-depth",1,OD_IGNORE}, {"dwarf-start",1,OD_IGNORE},
    {"dynamic-reloc",0,'R'}, {"dynamic-syms",0,'T'}, {"endian",1,'E'}, {"file-headers",0,'f'},
    {"file-offsets",0,'F'}, {"file-start-context",0,OD_IGNORE}, {"full-contents",0,'s'}, {"headers",0,'h'},
    {"help",0,'H'}, {"include",1,'I'}, {"info",0,'i'}, {"inlines",0,OD_IGNORE},
    {"insn-width",1,OD_WIDTH}, {"line-numbers",0,'l'}, {"no-addresses",0,OD_NOADDR}, {"no-recurse-limit",0,OD_UNLIMIT}, {"no-recursion-limit",0,OD_UNLIMIT},
    {"no-show-raw-insn",0,OD_NORAW}, {"prefix",1,OD_IGNORE}, {"prefix-addresses",0,OD_PREFIX}, {"prefix-strip",1,OD_STRIP},
    {"private",1,'P'}, {"private-headers",0,'p'}, {"process-links",0,'L'},
    {"recurse-limit",0,OD_LIMIT}, {"recursion-limit",0,OD_LIMIT}, {"reloc",0,'r'},
    {"section",1,'j'}, {"section-headers",0,'h'}, {"sframe",2,OD_SFRAME},
    {"show-all-symbols",0,OD_IGNORE}, {"show-raw-insn",0,OD_RAW}, {"source",0,'S'},
    {"source-comment",2,'S'}, {"special-syms",0,OD_IGNORE},
    {"stabs",0,'G'}, {"start-address",1,OD_START}, {"stop-address",1,OD_STOP}, {"syms",0,'t'},
    {"target",1,'b'}, {"unicode",1,'U'}, {"version",0,'V'},
    {"visualize-jumps",2,OD_JUMPS}, {"wide",0,'w'}, {"disassembler-color",1,OD_COLOR}, {NULL,0,0}
};

static void
objdump_usage (FILE *out)
{
    fputs ("Usage: objdump <option(s)> <file(s)>\n"
           "Inspect ELF programs, object files and archives. Choose one or more views.\n"
           "  -a, --archive-headers   Member permissions, size and time\n"
           "  -f, --file-headers      Architecture, flags and entry address\n"
           "  -p, --private-headers   Segments, loader tags and version records\n"
           "  -h, --section-headers   Section addresses, sizes and attributes\n"
           "  -t, --syms              Ordinary symbols (-T for dynamic symbols)\n"
           "  -r, --reloc             Relocations (-R for dynamic relocations)\n"
           "  -x, --all-headers       Combine -afphtr\n"
           "  -s, --full-contents     Hexadecimal and text side by side\n"
           "  -C, --demangle[=STYLE]  Decode symbol names in the selected style\n"
           "  -d, --disassemble[=SYM] Decode x86 code, optionally for SYM alone\n"
           "  -D, --disassemble-all   Decode data as well\n"
           "  -j, --section=NAME      Select a section, repeat for more\n"
           "  -b, --target=binary     Treat the input as raw bytes\n"
           "  -m, --architecture=CPU  Select i386 or i386:x86-64\n"
           "  -M intel                Use Intel operand order and register names\n"
           "  -w, --wide              Keep long records on one line\n"
           "  -F, --file-offsets      Include positions in the input\n"
           "  -z, --disassemble-zeroes  Decode runs of zero bytes\n"
           "  --start-address=N  --stop-address=N  --adjust-vma=N\n"
           "  --no-addresses  --prefix-addresses  --no-show-raw-insn  --insn-width=N\n"
           "  -i, --info              List supported input formats\n"
           "  -H, --help              Show this summary\n"
           "  -V, --version           Identify this implementation\n",out);
}

static int
one_of (const char *s, const char *words)
{
    size_t n = strlen (s);
    while (*words) {
        size_t m = strcspn (words," ");
        if (n == m && !memcmp (s,words,n)) return 1;
        words += m;
        if (*words) words++;
    }
    return 0;
}

static void
machine_options (Options *o, const char *s)
{
    while (*s) {
        size_t n = strcspn (s,",");
        if ((n == 5 && !strncmp (s,"intel",5)) || (n == 14 && !strncmp (s,"intel-mnemonic",14))) o->intel = 1;
        if (n == 12 && !strncmp (s,"att-mnemonic",12)) o->intel = 0;
        if (n == 7 && !strncmp (s,"intel64",7)) o->intel64 = 1;
        if (n == 5 && !strncmp (s,"amd64",5)) o->intel64 = 0;
        if (n == 6 && !strncmp (s,"data16",6)) o->data = 2;
        if (n == 6 && !strncmp (s,"data32",6)) o->data = 4;
        if (n == 6 && !strncmp (s,"addr16",6)) o->address = 2;
        if (n == 6 && !strncmp (s,"addr32",6)) o->address = 4;
        if (n == 6 && !strncmp (s,"addr64",6)) o->address = 8;
        if (n == 3 && !strncmp (s,"att",3)) o->intel = 0;
        if (n == 6 && !strncmp (s,"suffix",6)) o->suffix = 1;
        if (n == 6 && !strncmp (s,"x86-64",6)) o->mode = 64, o->address = o->data = 0;
        if (n == 4 && !strncmp (s,"i386",4)) o->mode = 32, o->address = o->data = 0;
        if (n == 5 && !strncmp (s,"i8086",5)) o->mode = 16, o->address = o->data = 0;
        s += n;
        if (*s) s++;
    }
}

static int
objdump_run (int argc, char **argv)
{
    Options opts = { .stop=~0ULL, .width=7, .raw=-1 }, *o = &opts;
    bos_getopt g;
    bos_getopt_init (&g,od_prog,"ab:CdDE:efFgGhHiI:j:lLm:M:pP:rRsStTU:VwW::xzZ",options,
                     strvec_to_word_list (argv+1,1,0));
    g.no_hint = 1;
    o->sections = calloc (argc,sizeof *o->sections);
    if (!o->sections) return 1;
    int c, action = 0, have_start = 0, have_stop = 0;
    while ((c = bos_getopt_next (&g)) != -1) {
        const char *s = g.optarg;
        if (c < 256) {
            o->opt[c] = 1;
            if (strchr ("adDefgGhpPrRsStTWx",c)) action = 1;
        }
        switch (c) {
            case 'H': objdump_usage (stdout); return 0;
            case 'V': puts ("objdump (bash-os)"); return 0;
            case 'i': puts ("bash-os objdump\nelf64-x86-64\nelf32-i386\nelf32-x86-64\nelf64-little\nelf64-big\nelf32-little\nelf32-big\nbinary"); return 0;
            case '?': objdump_usage (stderr); return 1;
            case 'b': o->target = s; break;
            case 'x': for (const char *p = "afphtr"; *p; p++) o->opt[(int)*p] = 1; break;
            case 'd': o->symbol = s; break;
            case 'D': case 'S': o->opt['d'] = 1; break;
            case 'j': {
                int j = 0;
                while (j < o->nsec && strcmp (o->sections[j],s)) j++;
                if (j == o->nsec) o->sections[o->nsec++] = s;
                break;
            }
            case 'm': o->machine = s; break;
            case 'M': machine_options (o,s); break;
            case OD_LIMIT: case OD_UNLIMIT: cpp_options.limit = c == OD_LIMIT; break;
            case 'C':
                if (!cf_style (&cpp_options,s)) {
                    fprintf (stderr,"%s: unknown demangling style `%s'\n",od_prog,s);
                    return 1;
                }
                o->opt['C'] = cpp_options.style != CF_NONE;
                break;
            case 'U':
                o->opt['U'] = !strcmp (s,"hex") ? 'x' : *s;
                if (!one_of (s,"d l i x e h default locale invalid hex escape highlight")) {
                    fprintf (stderr,"%s: invalid argument to -U/--unicode: %s\n",od_prog,s);
                    return 1;
                }
                break;
            case 'E':
                if (!one_of (s,"big little B L b l")) {
                    if (g.longname) fprintf (stderr,"%s: unrecognized --endian type `%s'\n",od_prog,s);
                    else fprintf (stderr,"%s: unrecognized -E option\n",od_prog);
                    objdump_usage (stderr);
                    return 1;
                }
                break;
            case OD_START: case OD_STOP: case OD_ADJUST: {
                char *end;
                Addr n = strtoull (s,&end,0);
                if (*end || end == s) {
                    fprintf (stderr,"%s: --%s: bad number: %s\n",od_prog,g.longname,s);
                    return 1;
                }
                if (c == OD_ADJUST) o->adjust = n;
                else if (c == OD_START) o->start = n, have_start = 1;
                else o->stop = n, have_stop = 1;
                if (have_start && have_stop && o->start >= o->stop) {
                    fprintf (stderr,"%s: error: the %s\n",od_prog,c == OD_START ?
                        "start address should be before the end address":"stop address should be after the start address");
                    return 1;
                }
                break;
            }
            case OD_WIDTH:
                o->custom_width = 1;
                o->width = atoi (s);
                if (o->width < 1 || o->width > 49) {
                    fprintf (stderr,"%s: error: instruction width must be in the range 1 to 49\n",od_prog);
                    return 1;
                }
                break;
            case OD_STRIP:
                if (atoi (s) < 0) {
                    fprintf (stderr,"%s: error: prefix strip must be non-negative\n",od_prog);
                    return 1;
                }
                break;
            case OD_RAW: case OD_NORAW: o->raw = c == OD_RAW; break;
            case OD_PREFIX: o->prefix = 1; break;
            case OD_NOADDR: o->noaddr = 1; break;
            case OD_CTF: o->ctf = s ? s:".ctf"; action = 1; break;
            case OD_SFRAME: o->sframe = s ? s:".sframe"; action = 1; break;
            case OD_JUMPS: case OD_COLOR:
                if (s && !one_of (s,c == OD_JUMPS ? "off color extended-color":"off terminal on extended")) {
                    fprintf (stderr,"%s: unrecognized argument to --%s\n",od_prog,c == OD_JUMPS ? "visualize-option":"disassembler-color");
                    objdump_usage (stderr);
                    return 1;
                }
                break;
        }
    }
    if (!action) { objdump_usage (stderr); return 2; }
    if (o->raw < 0) o->raw = !o->prefix;
    if (!g.noperands) process_file (o,"a.out");
    for (int i = 0; i < g.noperands; i++) process_file (o,g.operands[i]);
    if (!o->matched && o->nsec) {
        fflush (stdout);
        for (int i = o->nsec; i-- > 0;)
            fprintf (stderr,"%s: section '%s' mentioned in a -j option, but not found in any input file\n",od_prog,o->sections[i]);
        o->error = 1;
    }
    bos_getopt_free (&g);
    free (o->sections);
    return o->error;
}

static void
objdump_main (int argc, char **argv)
{
    od_prog = bos_shim_prog_name ("objdump");
    int status = objdump_run (argc,argv);
    fflush (stderr);
    _exit (bos_finish_output (status));
}

int
objdump_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list,objdump_main);
}

char *objdump_doc[] = {
    "Inspect ELF files and members of archives. With no file, try a.out.",
    "Choose headers (-afph), symbols (-tT), relocations (-rR), bytes (-s)",
    "or x86 instructions (-dD). Use -j NAME to select sections.",
    "The x86 decoder is partial. Debug information and source are not decoded.",
    NULL
};

struct builtin objdump_struct = {
    "objdump", objdump_builtin, BUILTIN_ENABLED, objdump_doc,
    "objdump [-afphxtTrRsdD] [-j SECTION] [-b TARGET] [-m MACHINE] [FILE]...", 0
};

/* x86. Keep operands in destination-first order until printing. A read
   past the current instruction window invalidates the entire decode. */
typedef struct {
    const unsigned char *bytes;
    int n, limit, bad, mode, rex, intel, address, seg, rep, lock;
    int relative, rip, vector_rex, oword, rex2, evbase, evindex, last_seg, tuple, broadcast, vsib, suffix, memory, seg_used, base, sib, lowbyte;
    Addr disp;
    char mnemonic[160], dst[160], src[160], extra[160], last[40];
} Insn;

static Addr
take (Insn *x, int count)
{
    if (x->n+count > x->limit) { x->bad = 1; return 0; }
    Addr value = 0;
    for (int i = 0; i < count; i++) value |= (Addr)x->bytes[x->n++] << (8*i);
    return value;
}

static Addr
extend (Addr value, int bytes)
{
    Addr high = 1ULL << (8*bytes-1);
    return (value ^ high)-high;
}

static const char *
regname (int n, int size, int rex)
{
    static const char *const names[][16] = {
        {"al","cl","dl","bl","spl","bpl","sil","dil","r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"},
        {"ax","cx","dx","bx","sp","bp","si","di","r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w"},
        {"eax","ecx","edx","ebx","esp","ebp","esi","edi","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d"},
        {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15"},
        {"xmm0","xmm1","xmm2","xmm3","xmm4","xmm5","xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15"}
    };
    static const char *const high[] = {"ah","ch","dh","bh"};
    static const char *const apx[][16] = {
        {"r16b","r17b","r18b","r19b","r20b","r21b","r22b","r23b","r24b","r25b","r26b","r27b","r28b","r29b","r30b","r31b"},
        {"r16w","r17w","r18w","r19w","r20w","r21w","r22w","r23w","r24w","r25w","r26w","r27w","r28w","r29w","r30w","r31w"},
        {"r16d","r17d","r18d","r19d","r20d","r21d","r22d","r23d","r24d","r25d","r26d","r27d","r28d","r29d","r30d","r31d"},
        {"r16","r17","r18","r19","r20","r21","r22","r23","r24","r25","r26","r27","r28","r29","r30","r31"},
    };
    if (n >= 16 && size <= 8) return apx[power (size)][n & 15];
    if (size == 1 && !rex && n >= 4 && n < 8) return high[n-4];
    return names[power (size)][n & 15];
}

static void
regop (Insn *x, char *to, int n, int size)
{
    if (size == 1 && n >= 4 && n < 8) x->lowbyte = 1;
    sprintf (to,"%s%s",x->intel ? "" : "%",regname (n,size,x->rex));
}

static void
immediate (Insn *x, char *to, int n, int size)
{
    Addr val = take (x,n);
    if (size > n) val = extend (val,n);
    if (size < 8) val &= (1ULL << (8*size))-1;
    sprintf (to,"%s0x%llx",x->intel ? "" : "$",val);
}

static char
suffix (int size)
{
    return size == 1 ? 'b' : size == 2 ? 'w' : size == 4 ? 'l' : 'q';
}

static const char *
segname (int seg)
{
    return seg == 0x26 ? "es" : seg == 0x2e ? "cs" : seg == 0x36 ? "ss" :
        seg == 0x3e ? "ds" : seg == 0x64 ? "fs":"gs";
}

static void
rmop (Insn *x, char *to, int modrm, int size, int lea)
{
    int mod = modrm >> 6, rm = modrm & 7, ext = (x->rex & 1)*8+(x->rex2 & 16)+x->evbase;
    x->base = 1;
    if (mod == 3) { regop (x,to,rm+ext,size); return; }
    x->memory = 1;
    int width = x->address, scale = 1, count = mod == 1 ? 1 : mod == 2 ? (width == 2 ? 2 : 4) : 0;
    const char *base = NULL, *index = NULL;
    char vector_index[16];
    if (width == 2) {
        static const char *const bases[] = {"bx","bx","bp","bp","si","di","bp","bx"};
        base = bases[rm];
        if (rm < 4) index = rm & 1 ? "di":"si";
        if (rm == 6 && !mod) base = NULL, count = 2;
    } else if (rm == 4) {
        x->sib = 1;
        int sib = take (x,1), id = ((sib >> 3) & 7) + (x->rex & 2)*4+(x->rex2 & 32)/2+x->evindex;
        scale = 1 << (sib >> 6);
        if ((sib & 7) == 5 && !mod) count = 4;
        else base = regname ((sib & 7)+ext,width,1);
        if (x->vsib) {
            sprintf (vector_index,"%cmm%d",x->vsib == 64 ? 'z' : x->vsib == 32 ? 'y':'x',id);
            index = vector_index;
        } else if (id != 4) index = regname (id,width,1);
        else if (scale != 1 || (base && (sib & 7) != 4) || (!base && width == 4)) index = width == 8 ? "riz":"eiz";
    } else if (!mod && rm == 5) {
        count = 4;
        if (x->mode == 64) base = width == 8 ? "rip":"eip", x->rip = 1;
    } else base = regname (rm+ext,width,1);

    Addr disp = take (x,count);
    if (count && (base || index || width == 8)) disp = extend (disp,count);
    if (mod == 1 && x->tuple) disp *= x->tuple;
    if (x->rip) x->disp = disp;
    char off[32] = "", idx[32] = "";
    int negative = !(x->intel && x->rip) && (base || index) && (disp >> 63);
    if (count) sprintf (off,"%s0x%llx",negative ? "-" : x->intel && (base || index) ? "+" : "",negative ? -disp : disp);
    char seg[5] = "";
    if (x->seg && (x->mode != 64 || x->seg >= 0x64)) {
        sprintf (seg,"%s:",segname (x->seg));
        x->seg_used = 1;
    }
    if (x->intel) {
        const char *ptr = lea ? "" : x->broadcast ? (size == 8 ? "QWORD BCST ":"DWORD BCST ") : size == 1 ? "BYTE PTR " : size == 2 ? "WORD PTR " :
            size == 4 ? "DWORD PTR " : size == 8 ? "QWORD PTR " : size == 10 ? "TBYTE PTR " : size == 6 ? "FWORD PTR " :
            size == 64 ? "ZMMWORD PTR " : size == 32 ? "YMMWORD PTR " : x->oword ? "OWORD PTR ":"XMMWORD PTR ";
        if (index && width == 2) sprintf (idx,"+%s",index);
        else if (index) sprintf (idx,"%s%s*%d",base ? "+":"",index,scale);
        if (!base && !index) sprintf (to,"%s%s%s",ptr,*seg ? seg : "ds:",off);
        else sprintf (to,"%s%s[%s%s%s]",ptr,seg,base ? base:"",idx,off);
    } else {
        if (index) {
            if (width == 2) sprintf (idx,",%%%s",index);
            else sprintf (idx,",%%%s,%d",index,scale);
        }
        char *p = to;
        if (*seg) p += sprintf (p,"%%%s",seg);
        p += sprintf (p,"%s",off);
        if (base || index) sprintf (p,"(%s%s%s)",base ? "%":"",base ? base:"",idx);
    }
}

/* Register classes for operands whose register width can differ from
   their memory width. Positive widths below 16 are general registers. */
enum { MM = -1, MASK = -2 };

static void
vreg (Insn *x, char *to, int r, int size)
{
    if ((x->mode != 64 || size == MASK) && r >= 8) {
        strcpy (to,"(bad)");
        return;
    }
    if (size > 0 && size < 16) {
        regop (x,to,r,size);
        return;
    }
    const char *kind = size == MASK ? "k" : size == MM ? "mm" :
        size == 64 ? "zmm" : size == 32 ? "ymm":"xmm";
    sprintf (to,"%s%s%d",x->intel ? "":"%",kind,size < 0 ? r & 7 : r);
}

/* Tables indexed by the final opcode byte. Unassigned entries are
   reserved or have a separate operand layout below. */
static const char *const packed[256] = {
    [0x60]="punpcklbw","punpcklwd","punpckldq","packsswb",
    "pcmpgtb","pcmpgtw","pcmpgtd","packuswb",
    "punpckhbw","punpckhwd","punpckhdq","packssdw","punpcklqdq","punpckhqdq",
    [0x74]="pcmpeqb","pcmpeqw","pcmpeqd",
    [0xd1]="psrlw","psrld","psrlq","paddq","pmullw",
    [0xd8]="psubusb","psubusw","pminub","pand","paddusb","paddusw","pmaxub","pandn",
    "pavgb","psraw","psrad","pavgw","pmulhuw","pmulhw",
    [0xe8]="psubsb","psubsw","pminsw","por","paddsb","paddsw","pmaxsw","pxor",
    [0xf1]="psllw","pslld","psllq","pmuludq","pmaddwd","psadbw",
    [0xf8]="psubb","psubw","psubd","psubq","paddb","paddw","paddd"
};

static const char *const map38[256] = {
    "pshufb","phaddw","phaddd","phaddsw","pmaddubsw","phsubw","phsubd","phsubsw",
    "psignb","psignw","psignd","pmulhrsw","permilps","permilpd","testps","testpd",
    "pblendvb",[0x14]="blendvps","blendvpd","permps","ptest",
    "broadcastss","broadcastsd","broadcastf128",NULL,"pabsb","pabsw","pabsd","pabsq",
    "pmovsxbw","pmovsxbd","pmovsxbq","pmovsxwd","pmovsxwq","pmovsxdq",
    [0x28]="pmuldq","pcmpeqq","movntdqa","packusdw","maskmovps","maskmovpd","maskmovps","maskmovpd",
    "pmovzxbw","pmovzxbd","pmovzxbq","pmovzxwd","pmovzxwq","pmovzxdq",
    "permd","pcmpgtq","pminsb","pminsd","pminuw","pminud","pmaxsb","pmaxsd","pmaxuw","pmaxud",
    "pmulld","phminposuw",[0x45]="psrlvd","psravd","psllvd",
    [0x50]="pdpbusd","pdpbusds","pdpwssd","pdpwssds",
    [0x58]="pbroadcastd","pbroadcastq","broadcasti128",
    [0x78]="pbroadcastb","pbroadcastw","pbroadcastb","pbroadcastw","pbroadcastd",
    [0x8c]="pmaskmovd",[0x8e]="pmaskmovd",
    [0xc8]="sha1nexte","sha1msg1","sha1msg2","sha256rnds2","sha256msg1","sha256msg2",
    [0xdb]="aesimc","aesenc","aesenclast","aesdec","aesdeclast"
};

static const char *const map3a[256] = {
    "permq","permpd","pblendd",[4]="permilps","permilpd","perm2f128",
    [8]="roundps","roundpd","roundss","roundsd","blendps","blendpd","pblendw","palignr",
    [0x14]="pextrb","pextrw","pextrd","extractps","insertf128","extractf128",
    [0x20]="pinsrb","insertps","pinsrd",[0x38]="inserti128","extracti128",
    [0x40]="dpps","dppd","mpsadbw",[0x44]="pclmulqdq","",
    "perm2i128",[0x4a]="blendvps","blendvpd","pblendvb",
    [0x60]="pcmpestrm","pcmpestri","pcmpistrm","pcmpistri",
    [0xcc]="sha1rnds4",[0xdf]="aeskeygenassist"
};

/* A rejected EVEX encoding can still display the mask and rounding
   fields. The ModR/M byte belongs to the following instruction. */
static int
bad_vector (Insn *x, int n, int mask, int zero, int bc, int rounding)
{
    x->n = n;
    strcpy (x->mnemonic,"(bad)");
    if (bc) sprintf (x->dst,"{%s-bad}",(const char *[]){"rn","rd","ru","rz"}[rounding]);
    char *dst = x->dst+strlen (x->dst);
    if (bc && (mask || zero)) *dst++ = ',';
    if (mask) sprintf (dst,"{%sk%d}",x->intel ? "":"%",mask);
    if (zero) strcat (dst,mask ? "{z}":"{bad}");
    return 1;
}

static int
vector_op (Insn *x, int op, int two, int data16)
{
    int vex = !two, ev = vex && op == 0x62, xop = vex && op == 0x8f;
    int map = 1, pp = x->rep == 0xf2 ? 3 : x->rep ? 2 : !!data16;
    int v = 0, vl = 16, rounding = 0, mask = 0, zero = 0, bc = 0, high = 0;
    if (vex) {
        int a = take (x,1);
        if ((op == 0xc4 && (!(a & 31) || ((a & 31) > 3 && (a & 31) != 5 && (a & 31) != 7))) ||
            (ev && (!(a & 7) || (x->mode != 64 && (a & 7) == 4)))) {
            x->n--;
            strcpy (x->mnemonic,"(bad)");
            return 1;
        }
        int b = op == 0xc5 ? a : (int)take (x,1);
        map = op == 0xc5 ? 1 : a & (ev ? 7 : 31);
        x->rex = 0x40 | ((~a >> 5) & (op == 0xc5 ? 4 : 7));
        if (op != 0xc5 && (b & 128)) x->rex |= 8;
        v = (~b >> 3) & 15;
        pp = b & 3;
        if (b & 4) vl = 32;
        if (ev) {
            int c = take (x,1);
            high = ~a & 16;
            v |= (~c & 8)*2;
            mask = c & 7;
            zero = c & 128;
            bc = c & 16;
            rounding = c >> 5 & 3;
            if (x->mode != 64 && (a & 8)) return bad_vector (x,x->n-1,mask,zero,bc,rounding);
            if (x->mode == 64) {
                x->evbase = (a & 8)*2;
                x->evindex = (~b & 4)*4;
            }
            vl = c & 64 ? 64 : c & 32 ? 32 : 16;
        }
        if (x->mode != 64) x->rex &= 0x48;
        op = take (x,1);
    } else if (op == 0x38 || op == 0x3a) {
        map = op == 0x38 ? 2 : 3;
        op = take (x,1);
    } else if (!((op >= 0x10 && op <= 0x17) || (op >= 0x28 && op <= 0x2f) ||
                 (op >= 0x50 && op <= 0x77) || (op >= 0x7c && op <= 0x7f) ||
                 op == 0xc2 || (op >= 0xc4 && op <= 0xc6) || (op >= 0xd0 && op < 0xff))) return 0;
    if (map == 1 && op == 0x77) {
        if (ev || (vex && (pp || v))) return bad_vector (x,x->n,v & 15 ? 0:mask,0,0,0);
        strcpy (x->mnemonic,!vex ? "emms" : vl == 32 ? "vzeroall":"vzeroupper");
        return 1;
    }
    int start = x->n, m = take (x,1), group = m >> 3 & 7, mem = m < 192;
    int reg = group + (x->rex & 4)*2 + high, rm = (m & 7)+(x->rex & 1)*8 + (ev ? (x->rex & 2)*8 : 0);
    if (x->rex2) {
        if (map == 1 && (op == 0xd7 || op == 0x50 || op == 0xc5)) reg += (x->rex2 & 64)/4;
        rm += x->rex2 & 16;
    }
    int wide = x->rex & 8, gpr = wide ? 8 : 4;
    if (ev && bc && !mem) vl = (map == 1 && pp >= 2) || ((map == 2 || map == 6) && (op & 1)) ? 16:64;
    int four = 0, gather = 0, unary = 0;
    int d = vl, s = vl, bytes = vl, third = vex, store = 0, imm = map == 3, prefix = vex;
    int scalar = pp >= 2, unit = pp & 1 ? 8 : 4;
    const char *type = (const char *[]){"ps","pd","ss","sd"}[pp];
    const char *mn = NULL;
    char name[32];
    if (map == 1) {
        if (vex && op == 0xae && (group == 2 || group == 3)) {
            mn = group == 2 ? "ldmxcsr":"stmxcsr";
            bytes = 4; unary = 1; third = 0;
        } else if (vex && !ev && ((op >= 0x90 && op <= 0x93) || op == 0x98 || op == 0x99 ||
                            (op >= 0x41 && op <= 0x47) || op == 0x4a || op == 0x4b)) {
            const char *base = op == 0x98 ? "kortest" : op == 0x99 ? "ktest" : op >= 0x90 ? "kmov" :
                op == 0x4a ? "kadd" : op == 0x4b ? "kunpck" :
                (const char *[]){"kand","kandn",NULL,"knot","kor","kxnor","kxor"}[op-0x41];
            bytes = pp == 3 ? gpr : (pp ? 1:2)*(wide ? 4:1);
            if (base) {
                sprintf (name,"%s%c",base,bytes == 4 ? 'd':suffix (bytes));
                mn = name;
            }
            d = s = MASK;
            if (op == 0x92) s = bytes == 8 ? 8:4;
            if (op == 0x93) d = bytes == 8 ? 8:4;
            if (op == 0x4b) mn = wide ? "kunpckdq" : pp ? "kunpckbw":"kunpckwd";
            store = op == 0x91;
            third = op < 0x90 && op != 0x44;
            prefix = 0;
        } else if (packed[op] && pp < 2 && (!vex || pp)) {
            mn = ev && wide && op == 0xe2 ? "psraq":packed[op];
            if (!pp && !vex) d = s = MM, bytes = op < 0x63 ? 4 : 8;
            if (vex && ((op >= 0xd1 && op <= 0xd3) || (op >= 0xe1 && op <= 0xe2) ||
                        (op >= 0xf1 && op <= 0xf3))) bytes = s = 16;
            if (ev && (op == 0xdb || op == 0xdf || op == 0xeb || op == 0xef))
                sprintf (name,"%s%c",mn,wide ? 'q':'d'), mn = name;
            if (ev && ((op >= 0x64 && op <= 0x66) || (op >= 0x74 && op <= 0x76))) d = MASK;
        } else if (op == 0x10 || op == 0x11 || op == 0x28 || op == 0x29 || op == 0x2b) {
            sprintf (name,"mov%s%s",op == 0x2b ? "nt" : scalar ? "" : op < 0x28 ? "u":"a",type);
            mn = name;
            if (scalar) bytes = unit;
            store = op & 1;
            third = vex && scalar && !mem;
        } else if (op >= 0x12 && op <= 0x17) {
            if (op == 0x14 || op == 0x15) {
                sprintf (name,"unpck%c%s",op & 1 ? 'h':'l',type);
                mn = name;
            } else if (scalar) {
                mn = pp == 3 ? "movddup" : op == 0x12 ? "movsldup":"movshdup";
                third = 0;
                if (pp == 3 && vl == 16) bytes = 8;
            } else {
                sprintf (name,"mov%s%s",op < 0x16 ? (mem ? "l":"hl") : (mem ? "h":"lh"),type);
                mn = name;
                bytes = 8;
                store = op & 1;
                third = vex && !store;
            }
        } else if (ev && op == 0x7b && pp == 1 && wide) {
            mn = "cvtpd2qq"; third = 0;
        } else if (ev && op == 0x7b && scalar) {
            s = bytes = gpr;
            sprintf (name,"cvtusi2%s%s",type,(mem || x->suffix) && !x->intel ? (wide ? "q":"l"):"");
            mn = name;
        } else if (op == 0x2a || op == 0x2c || op == 0x2d) {
            third = vex && op == 0x2a;
            const char *integer = scalar ? "si":"pi";
            if (op == 0x2a) {
                s = scalar ? gpr : MM;
                bytes = scalar ? gpr : 8;
                sprintf (name,"cvt%s2%s%s",integer,type,scalar && (mem || x->suffix) && !x->intel ? (wide ? "q":"l"):"");
            } else {
                d = scalar ? gpr : MM;
                bytes = scalar ? unit : unit*2;
                sprintf (name,"cvt%s%s2%s",op == 0x2c ? "t":"",type,integer);
            }
            mn = name;
        } else if (op == 0x2e || op == 0x2f) {
            mn = pp ? (op & 1 ? "comisd":"ucomisd") : (op & 1 ? "comiss":"ucomiss");
            bytes = unit; third = 0;
        } else if (op == 0x50 || op == 0xd7) {
            mn = op == 0xd7 ? "pmovmskb" : pp ? "movmskpd":"movmskps";
            d = vex ? 4:gpr; third = 0;
            if (op == 0xd7 && !pp) s = MM;
        } else if (op == 0x5a || op == 0x5b || op == 0xe6) {
            if (op == 0x5a) mn = (const char *[]){"cvtps2pd","cvtpd2ps","cvtss2sd","cvtsd2ss"}[pp];
            if (op == 0x5b) mn = (const char *[]){"cvtdq2ps","cvtps2dq","cvttps2dq",NULL}[pp];
            if (op == 0xe6) mn = (const char *[]){NULL,"cvttpd2dq","cvtdq2pd","cvtpd2dq"}[pp];
            third = vex && op == 0x5a && scalar;
            if (ev && op == 0xe6 && pp == 2 && wide) mn = "cvtqq2pd";
            else if (op == 0x5a && scalar) bytes = unit;
            else if ((!pp && op == 0x5a) || (pp == 2 && op == 0xe6)) bytes = vl/2, s = vl > 32 ? 32 : 16;
            else if (op != 0x5b) {
                d = vl > 32 ? 32 : 16;
                if (mn && vex && mem && !x->intel && vl < 64 && !bc) {
                    sprintf (name,"%s%c",mn,vl == 32 ? 'y':'x');
                    mn = name;
                }
            }
        } else if ((op >= 0x51 && op <= 0x5f) || op == 0x7c || op == 0x7d ||
                   op == 0xc6 || op == 0xc2 || op == 0xd0) {
            static const char *const stem[] = {"sqrt","rsqrt","rcp","and","andn","or","xor","add","mul","","","sub","min","div","max"};
            const char *base = op == 0x7c ? "hadd" : op == 0x7d ? "hsub" : op == 0xc6 ? "shuf" :
                op == 0xc2 ? "cmp" : op == 0xd0 ? "addsub" : stem[op-0x51];
            if (op == 0x7c || op == 0x7d || op == 0xd0) type = pp == 1 ? "pd":"ps";
            else if (scalar) bytes = unit;
            if (op <= 0x53 && !scalar) third = 0;
            if (op == 0xc2 && ev) d = MASK;
            sprintf (name,"%s%s",base,type);
            mn = name; imm = op == 0xc6 || op == 0xc2;
        } else if (op == 0x6f || op == 0x7f || op == 0xe7 || op == 0xf0) {
            mn = op == 0xf0 ? "lddqu" : op == 0xe7 ? (pp ? "movntdq":"movntq") :
                !pp ? "movq" : pp == 1 ? "movdqa":"movdqu";
            if (!pp) d = s = MM, bytes = 8;
            if (ev && op != 0xe7) sprintf (name,"%s%d",mn,pp == 3 ? (wide ? 16:8) : gpr*8), mn = name;
            store = op == 0x7f || op == 0xe7; third = 0;
        } else if (op == 0x6e || op == 0x7e || op == 0xd6) {
            third = 0;
            store = op != 0x6e && pp != 2;
            if (op == 0xd6 && scalar) {
                mn = pp == 2 ? "movq2dq":"movdq2q";
                if (pp == 2) s = MM; else d = MM;
                store = 0;
            } else if (pp == 2 || op == 0xd6) mn = "movq", bytes = 8;
            else {
                mn = wide ? "movq":"movd";
                if (!pp) d = MM;
                s = bytes = gpr;
            }
        } else if (op == 0x70) {
            mn = (const char *[]){"pshufw","pshufd","pshufhw","pshuflw"}[pp];
            if (!pp) d = s = MM, bytes = 8;
            imm = 1; third = 0;
        } else if (op >= 0x71 && op <= 0x73) {
            if (ev && op == 0x72 && (group == 0 || group == 1))
                mn = group ? (wide ? "prolq":"prold") : (wide ? "prorq":"prord");
            else if (ev && op == 0x72 && group == 4 && wide) mn = "psraq";
            else if (group == 2 || group == 4 || group == 6) {
                sprintf (name,"ps%s%c",group == 2 ? "rl" : group == 4 ? "ra":"ll","wdq"[op-0x71]);
                mn = name;
            } else if (op == 0x73 && (group == 3 || group == 7)) mn = group == 3 ? "psrldq":"pslldq";
            if (!pp) d = s = MM;
            reg = vex ? v : rm;
            third = 0; imm = 1;
            if (!vex) s = 0;
        } else if (op == 0xc4 || op == 0xc5) {
            mn = op == 0xc4 ? "pinsrw":"pextrw"; imm = 1;
            if (op == 0xc4) {
                s = 4; bytes = 2;
                if (!pp) d = MM;
            } else {
                d = 4; third = 0;
                if (!pp) s = MM;
            }
        } else if (op == 0xf7) {
            mn = pp ? "maskmovdqu":"maskmovq"; third = 0;
            if (!pp) d = s = MM;
        }
    } else if (map == 2) {
        mn = map38[op];
        if (vex && op == 0x13 && pp == 1) {
            mn = "cvtph2ps"; third = 0;
            bytes = vl/2; s = vl > 32 ? 32:16;
        }
        if (vex && op == 0xda && (!ev || mem))
            mn = (const char *[]){"sm3msg1","sm3msg2","sm4key4","sm4rnds4"}[pp];
        if (ev && (op == 0x26 || op == 0x27)) {
            sprintf (name,"ptest%sm%c",pp == 2 ? "n":"",op == 0x26 ? (wide ? 'w':'b') : (wide ? 'q':'d'));
            mn = name; d = MASK;
        }
        if (!pp && !vex && (op <= 0xb || (op >= 0x1c && op <= 0x1e))) d = s = MM, bytes = 8;
        if ((op >= 0x1c && op <= 0x1f) || op == 0xdb || op == 0x41 || op == 0x2a ||
            op == 0x17 || op == 0xe || op == 0xf) third = 0;
        if ((op & 0xef) >= 0x20 && (op & 0xef) <= 0x25) {
            bytes = vl >> (int[]){1,2,3,1,2,1}[op & 7];
            s = bytes < 16 ? 16 : bytes;
            third = 0;
        }
        if ((op >= 0x18 && op <= 0x1a) || (op >= 0x58 && op <= 0x5a) || (op >= 0x78 && op <= 0x7c)) {
            bytes = op >= 0x78 ? (op == 0x7c ? gpr : 1 << (op & 1)) : 4 << (op & 3);
            s = op >= 0x7a ? (bytes < 4 ? 4 : bytes) : 16;
            if (op == 0x7c && wide) mn = "pbroadcastq";
            third = 0;
        }
        if (op == 0x2e || op == 0x2f || op == 0x8e) store = 1;
        if (wide && (op == 0x45 || op == 0x46 || op == 0x47 || op == 0x8c || op == 0x8e ||
                     op == 0x40 || op == 0x36 || op == 0x16 || op == 0x39 || op == 0x3b || op == 0x3d || op == 0x3f)) {
            strcpy (name,mn); name[strlen (name)-1] = op == 0x16 ? 'd':'q'; mn = name;
        }
        if (ev && (op == 0x1a || op == 0x1b || op == 0x5a || op == 0x5b)) {
            bytes = op & 1 ? 32:16;
            sprintf (name,"broadcast%c%dx%d",op & 64 ? 'i':'f',8*gpr,bytes/gpr);
            mn = name; s = bytes; third = 0;
        }
        if (vex && (op == 0xb4 || op == 0xb5)) mn = op & 1 ? "pmadd52huq":"pmadd52luq";
        if (ev && op == 0x64) mn = wide ? "pblendmq":"pblendmd";
        if (ev && op == 0x65) mn = wide ? "blendmpd":"blendmps";
        if (ev && op == 0x66) mn = wide ? "pblendmw":"pblendmb";
        if (ev && (op >= 0x75 && op <= 0x77))
            mn = op == 0x75 ? (wide ? "permi2w":"permi2b") : op == 0x76 ? (wide ? "permi2q":"permi2d") : (wide ? "permi2pd":"permi2ps");
        if (ev && (op >= 0x7d && op <= 0x7f))
            mn = op == 0x7d ? (wide ? "permt2w":"permt2b") : op == 0x7e ? (wide ? "permt2q":"permt2d") : (wide ? "permt2pd":"permt2ps");
        if (ev && op == 0x8d) mn = wide ? "permw":"permb";
        if (ev && op == 0xc4) mn = wide ? "pconflictq":"pconflictd", third = 0;
        if (ev && (op == 0x29 || op == 0x37) && pp == 1) d = MASK;
        if (ev && pp == 2 && (op == 0x3a || op == 0x2a))
            mn = op == 0x3a ? "pbroadcastmw2d":"pbroadcastmb2q", s = MASK, third = 0;
        if (ev && pp == 1 && (op & 0xfc) == 0x88) {
            store = !!(op & 2);
            sprintf (name,"%s%s%s",op & 1 ? "p":"",store ? "compress":"expand",
                     op & 1 ? (wide ? "q":"d") : (wide ? "pd":"ps"));
            mn = name; third = 0;
        }
        if (ev && pp == 1 && (op & 0xfe) == 0x62) {
            store = op & 1;
            mn = store ? (wide ? "pcompressw":"pcompressb") : (wide ? "pexpandw":"pexpandb");
            third = 0;
        }
        if (ev && pp == 1 && ((op & 0xfe) == 0x2c || (op & 0xfe) == 0x42 ||
            (op & 0xfc) == 0x4c || (op & 0xfc) == 0xc8)) {
            const char *base = op < 0x40 ? "scalef" : op < 0x4c ? "getexp" :
                op < 0x50 ? (op & 2 ? "rsqrt14":"rcp14") : (op & 2 ? "rcp28":"rsqrt28");
            sprintf (name,"%s%c%c",base,op & 1 ? 's':'p',wide ? 'd':'s');
            mn = name; third = op < 0x40 || (op & 1);
            if (op & 1) bytes = gpr;
        }
        if (ev && op == 0x44) mn = wide ? "plzcntq":"plzcntd", third = 0;
        if (ev && op == 0x55) mn = wide ? "popcntq":"popcntd", third = 0;
        if (ev && op == 0x54) mn = wide ? "popcntw":"popcntb", third = 0;
        if (ev && (op == 0x14 || op == 0x15)) mn = op == 0x14 ? (wide ? "prorvq":"prorvd") : (wide ? "prolvq":"prolvd");
        if (vex && ((op & 0xfc) == 0x90 || (ev && (op & 0xfc) == 0xa0))) {
            store = op >= 0xa0;
            sprintf (name,"%s%s%c%s",op & 2 ? "":"p",store ? "scatter":"gather",
                     op & 1 ? 'q':'d',op & 2 ? (wide ? "pd":"ps") : (wide ? "q":"d"));
            mn = name;
            bytes = gpr;
            x->evindex = v & 16;
            x->vsib = wide && !(op & 1) && vl > 16 ? vl/2:vl;
            if (!wide && (op & 1) && vl > 16) d = vl/2;
            gather = !ev; third = 0;
        }
        if (ev && pp == 1 && op >= 0x10 && op <= 0x12)
            mn = (const char *[]){"psrlvw","psravw","psllvw"}[op-0x10];
        if (ev && op == 0x83) mn = "pmultishiftqb";
        if (ev && op == 0x8f) mn = "pshufbitqmb", d = MASK;
        if (op == 0xcf && pp == 1) mn = "gf2p8mulb";
        if (ev && pp == 2 && (op == 0x28 || op == 0x29 || op == 0x38 || op == 0x39)) {
            char kind = op < 0x38 ? (wide ? 'w':'b') : (wide ? 'q':'d');
            if (op & 1) sprintf (name,"pmov%c2m",kind), d = MASK;
            else sprintf (name,"pmovm2%c",kind), s = MASK;
            mn = name; third = 0;
        }
        if (ev && pp == 2 && op >= 0x10 && op < 0x36 && (op & 15) <= 5) {
            int index = op & 15;
            const char *pair = (const char *[]){"wb","db","qb","dw","qw","qd"}[index];
            sprintf (name,"pmov%s%s",op < 0x20 ? "us" : op < 0x30 ? "s":"",pair);
            mn = name;
            bytes = vl >> (int[]){1,2,3,1,2,1}[index];
            s = bytes < 16 ? 16:bytes;
            store = 1; third = 0;
        }
        if (op >= 0xf0) {
            prefix = 0;
            d = s = bytes = gpr;
            if (!vex && op <= 0xf1) {
                mn = pp == 3 ? "crc32":"movbe";
                store = pp != 3 && op == 0xf1;
                if (pp == 3 && op == 0xf0) s = bytes = 1;
                else if (data16) s = bytes = 2;
                if (pp != 3) d = s;
                else if (mem && !x->intel) sprintf (name,"crc32%c",suffix (s)), mn = name;
            } else if (!vex && ((op == 0xf6 && !pp) || (op == 0xf5 && pp == 1))) {
                mn = op == 0xf6 ? (wide ? "wrssq":"wrssd") : (wide ? "wrussq":"wrussd");
                store = 1;
            } else if (!vex && op == 0xf6) mn = pp == 2 ? "adox":"adcx";
            else if (vex) {
                if (op == 0xf2) mn = "andn";
                if (op == 0xf3) {
                    mn = (const char *[]){NULL,"blsr","blsmsk","blsi",NULL,NULL,NULL,NULL}[group];
                    reg = v; third = 0;
                }
                if (op == 0xf5) mn = (const char *[]){"bzhi",NULL,"pext","pdep"}[pp];
                if (op == 0xf6) mn = "mulx";
                if (op == 0xf7) mn = (const char *[]){"bextr","shlx","sarx","shrx"}[pp];
            }
        }
    } else if (map == 3) {
        mn = map3a[op];
        if (op <= 1 || op == 4 || op == 5 || op == 8 || op == 9 || op >= 0x60) third = 0;
        if (vex && op == 0x1d) {
            mn = "cvtps2ph"; third = 0; store = 1;
            bytes = vl/2; s = vl > 32 ? 32:16;
        }
        if (ev && ((op & 0xfc) == 8 || (op & 0xfe) == 0x26 ||
                   (op & 0xfc) == 0x50 || (op & 0xfe) == 0x56 || (op & 0xfe) == 0x66)) {
            const char *base = op < 12 ? "rndscale" : op < 0x50 ? "getmant" :
                op < 0x52 ? "range" : op < 0x54 ? "fixupimm" : op < 0x58 ? "reduce":"fpclass";
            scalar = op < 12 ? op & 2 : op & 1;
            sprintf (name,"%s%c%c",base,scalar ? 's':'p',!pp ? 'h':wide ? 'd':'s');
            mn = name; third = op < 0x66 && (scalar || (op & 0xfc) == 0x50);
            if (scalar) s = d = vl = 16, bytes = gpr;
            if (op >= 0x66) d = MASK;
        }
        if (ev && op == 0x42) mn = "dbpsadbw";
        if (ev && (pp == 0 || pp == 2) && op == 0xc2) {
            type = pp ? "sh":"ph"; mn = pp ? "cmpsh":"cmpph";
            d = MASK; third = 1;
            if (pp) bytes = 2;
        }
        if (ev && op == 0x66) {
            const char *width = mem && !x->intel && !bc ? (vl == 64 ? "z":vl == 32 ? "y":"x"):"";
            sprintf (name,"fpclassp%c%s",!pp ? 'h':wide ? 'd':'s',width);
            mn = name;
        }
        if (ev && op == 0x25) mn = wide ? "pternlogq":"pternlogd";
        if (ev && ((op & 0xde) == 0x1e)) {
            mn = "pcmp";
            d = MASK;
        }
        if (op == 0xa || op == 0xb) bytes = op == 0xa ? 4 : 8;
        if (op == 0xf && !pp) d = s = MM, bytes = 8;
        if ((op >= 0x14 && op <= 0x17) || (op >= 0x20 && op <= 0x22)) {
            store = op < 0x20; third = vex && !store;
            bytes = op == 0x14 || op == 0x20 ? 1 : op == 0x15 ? 2 : op == 0x16 || op == 0x22 ? gpr:4;
            if (op != 0x21) s = bytes < 4 ? 4 : bytes;
            if (wide && (op == 0x16 || op == 0x22)) mn = store ? "pextrq":"pinsrq";
        }
        if ((op & 0xde) == 0x18) {
            store = op & 1; third = !store; s = bytes = 16;
        }
        if (vex && !ev && pp == 1 && (op & 0xfc) == 0x5c) {
            sprintf (name,"fm%sp%c",op & 2 ? "subadd":"addsub",op & 1 ? 'd':'s');
            mn = name; four = third = 1;
        }
        if (vex && !ev && pp == 1 && ((op & 0xe8) == 0x68)) {
            sprintf (name,"f%sm%s%s",op & 16 ? "n":"",op & 4 ? "sub":"add",
                     (const char *[]){"ps","pd","ss","sd"}[op & 3]);
            mn = name; four = third = 1;
            if (op & 2) bytes = op & 1 ? 8:4;
        }
        if (ev && op == 3) mn = wide ? "alignq":"alignd";
        if (ev && (op & 0xdc) == 0x18) {
            store = op & 1; third = !store;
            s = bytes = op & 2 ? 32:16;
            sprintf (name,"%s%c%dx%d",store ? "extract":"insert",op & 32 ? 'i':'f',8*gpr,bytes/gpr);
            mn = name;
        }
        if (ev && (op == 0x23 || op == 0x43)) {
            sprintf (name,"shuf%c%dx%d",op == 0x43 ? 'i':'f',8*gpr,16/gpr);
            mn = name;
        }
        if (op == 0xce || op == 0xcf) {
            mn = op == 0xce ? "gf2p8affineqb":"gf2p8affineinvqb";
            third = vex;
        }
        if (vex && op >= 0x30 && op <= 0x33) {
            sprintf (name,"kshift%c%c",op & 2 ? 'l':'r',op & 1 ? (wide ? 'q':'d') : (wide ? 'w':'b'));
            mn = name;
            prefix = third = 0;
            d = s = MASK;
        }
        if (ev && (op == 0x70 || op == 0x72)) {
            mn = op == 0x70 ? "pshldw":"pshrdw";
            third = 1;
        }
        if (ev && (op == 0x71 || op == 0x73)) {
            mn = op == 0x71 ? (wide ? "pshldq":"pshldd") : (wide ? "pshrdq":"pshrdd");
            third = 1;
        }
        if (op == 0xf0 && vex) mn = "rorx", d = s = bytes = gpr, prefix = 0;
    }
    if (ev && map == 5) {
        if (op == 0x1d && !pp) {
            mn = "cvtss2sh"; bytes = 4;
        } else if ((op == 0x6e || op == 0x7e) && pp == 1) {
            mn = "movw"; store = op == 0x7e; third = 0; bytes = 2; s = 4;
        } else if ((op & 0xfe) == 0x10 && pp == 2) {
            mn = "movsh"; store = op & 1; third = !mem; bytes = 2;
        } else if ((op & 0xfe) == 0x2e && !pp) {
            mn = op & 1 ? "comish":"ucomish"; bytes = 2; third = 0;
        } else if (op == 0x74 && (pp == 0 || pp == 3)) {
            mn = pp ? "cvt2ph2bf8s":"cvtbiasph2bf8s";
            if (!pp && vl > 16) d = vl/2;
        } else if ((pp == 0 || pp == 2) && op >= 0x51 && op <= 0x5f) {
            static const char *const half[] = {
                "sqrt",NULL,NULL,NULL,NULL,NULL,NULL,"add","mul",NULL,NULL,"sub","min","div","max"
            };
            if (half[op-0x51]) {
                sprintf (name,"%s%ch",half[op-0x51],pp ? 's':'p');
                mn = name;
                if (pp) d = s = vl = 16, bytes = 2;
                else if (op == 0x51) third = 0;
            }
        }
    }
    if (vex && (map == 2 || (ev && map == 6 && pp == 1)) && op >= 0x96 && op <= 0xbf && (op & 15) >= 6) {
        const char *base = (const char *[]){"fmaddsub","fmsubadd","fmadd","fmadd","fmsub","fmsub","fnmadd","fnmadd","fnmsub","fnmsub"}[(op & 15)-6];
        scalar = op > 0 && (op & 15) >= 9 && (op & 1);
        sprintf (name,"%s%d%c%c",base,op < 0xa0 ? 132 : op < 0xb0 ? 213:231,scalar ? 's':'p',map == 6 ? 'h':wide ? 'd':'s');
        if (scalar) bytes = map == 6 ? 2:gpr;
        mn = name;
    }
    if (ev && map == 6 && pp == 1 && ((op & 0xfe) == 0x2c ||
        (op & 0xfe) == 0x42 || (op & 0xfc) == 0x4c)) {
        const char *base = op < 0x40 ? "scalef" : op < 0x4c ? "getexp" : op & 2 ? "rsqrt":"rcp";
        sprintf (name,"%s%ch",base,op & 1 ? 's':'p');
        mn = name; third = op < 0x40 || (op & 1);
        if (op & 1) bytes = 2;
    }
    if (xop && map == 8) {
        static const char *const mac[256] = {
            [0x85]="pmacssww","pmacsswd","pmacssdql",[0x8e]="pmacssdd","pmacssdqh",
            [0x95]="pmacsww","pmacswd","pmacsdql",[0x9e]="pmacsdd","pmacsdqh",
            [0xa2]="pcmov","pperm",[0xa6]="pmadcsswd",[0xb6]="pmadcswd"
        };
        mn = mac[op];
        if (mn) four = imm = 1;
    } else if (xop && map == 9) {
        static const char *const horizontal[256] = {
            [0xc1]="phaddbw","phaddbd","phaddbq",[0xc6]="phaddwd","phaddwq",[0xcb]="phadddq",
            [0xd1]="phaddubw","phaddubd","phaddubq",[0xd6]="phadduwd","phadduwq",[0xdb]="phaddudq",
            [0xe1]="phsubbw","phsubwd","phsubdq"
        };
        mn = horizontal[op];
        if (mn) third = 0;
        if (op >= 0x94 && op <= 0x9b) {
            sprintf (name,"psh%c%c",op < 0x98 ? 'l':'a',"bwdq"[op & 3]);
            mn = name;
        }
    }
    if (xop && (map == 8 || map == 9)) {
        if ((map == 8 && (op & 0xfc) == 0xc0) || (map == 9 && (op & 0xfc) == 0x90)) {
            sprintf (name,"prot%c","bwdq"[op & 3]); mn = name;
            imm = map == 8; third = !imm;
        }
    }
    if (x->mode != 64 && !prefix && vex) {
        if (s == 8) s = bytes = 4;
        if (d == 8) d = 4;
        gpr = 4;
    }
    /* Reject reserved mandatory-prefix and VEX.vvvv combinations
       before consuming the address, SIB or immediate. */
    if (map == 1 && (op == 0x28 || op == 0x29 || op == 0x50) && scalar) mn = NULL;
    if (vex && map == 1 && v && (op == 0x28 || op == 0x29 || op == 0x50 ||
        op == 0x70 || op == 0xd7 || (op == 0x12 && scalar))) mn = NULL;
    if (map == 1 && (((op == 0x7c || op == 0x7d || op == 0xd0) && pp != 1 && pp != 3) ||
                     (vex && ((op == 0x2a || op == 0x2c || op == 0x2d) && !scalar)) ||
                     (vex && (op == 0x6e || op == 0x7e) && pp != 1 && !(op == 0x7e && pp == 2)))) mn = NULL;
    if (xop && (pp || (vl != 16 && op != 0xa2))) mn = NULL;
    if (ev && rounding == 3 && (!bc || mem)) mn = NULL;
    if (vex && v && map == 1 && (op == 0xe6 || op == 0x5b || (op == 0x5a && !scalar))) mn = NULL;
    if (ev && map == 2 && (op == 0x66 || op == 0x77 || op == 0x7f) && pp != 1) mn = NULL;
    if (map == 2 && op >= 0x90 && op <= 0xbf && pp != 1) mn = NULL;
    if (vex && map == 1 && op == 0x70 && !pp) mn = NULL;
    if (vex && v && !third && !gather && map == 1 && (op == 0x2b || op == 0x17 || op == 0x13)) mn = NULL;
    if (ev && bc && map == 2 && ((op & 0xef) >= 0x20 && (op & 0xef) <= 0x25)) mn = NULL;
    if (ev && map == 3 && pp != 1 && mn && !(op == 0xc2 && pp == 2) && !(!pp && (op == 0xc2 || op == 0x66 || op == 0x26 || op == 0x56)))
        return bad_vector (x,start,0,0,0,0);
    if (vex && map == 1 && !ev && op >= 0x90 && op <= 0x93 && (vl != 16 || v)) mn = NULL;
    if (vex && map == 1 && (op == 0x98 || op == 0x99 || (op >= 0x41 && op <= 0x4b)) && pp > 1) mn = NULL;
    if (map == 1 && op == 0xf7 && mem && !vex && !pp) {
        vreg (x,x->dst,reg,MM);
        strcpy (x->src,"(bad)");
        strcpy (x->mnemonic,"maskmovq");
        x->n = start-1;
        return 1;
    }
    if (map == 1 && ((!pp && (op == 0x6c || op == 0x6d)) ||
        ((op == 0x52 || op == 0x53) && (pp & 1)) ||
        (vex && ((op == 0xd6 && pp != 1) || ((op == 0xc4 || op == 0xc5) && (pp != 1 || vl != 16)) ||
                 ((op == 0x6f || op == 0x7f) && v))))) mn = NULL;
    if (map == 1 && vex && !pp && (op == 0x6f || op == 0x7f)) mn = NULL;
    if (map == 1 && vex && pp != 1 && op >= 0x71 && op <= 0x73) mn = NULL;
    if (map == 2 && vex && !ev && op <= 0x41 && pp != 1) mn = NULL;
    if (map == 1 && ((op == 0xf0 && pp != 3) || (op == 0x93 && mem) ||
        ((op == 0x2e || op == 0x2f) && scalar))) mn = NULL;
    if (map == 1 && ((op == 0xf7 && mem) || (scalar && (op == 0x14 || op == 0x15)) || ((op == 0x13 || op == 0x17) && scalar))) mn = NULL;
    if (ev && map == 2 && op <= 0x41 && pp != 1 && !(pp == 2 &&
        ((op >= 0x10 && op <= 0x35 && (op & 15) <= 5) ||
         (op >= 0x26 && op <= 0x29) || op == 0x38 || op == 0x39 || op == 0x3a || op == 0x2a))) mn = NULL;
    if (map == 2 && vex && op >= 0xc8 && op <= 0xcd && !(ev && pp == 1 && op <= 0xcb)) mn = NULL;
    if (!mn || !*mn) {
        if ((v & 15) || map == 4) return bad_vector (x,start,0,0,0,0);
        return bad_vector (x,start,mask,zero,bc && !mem,rounding);
    }
    /* Track extension bits by operand class, including when a scalar
       memory operand replaces the only visible XMM register. */
    if (d != MM) x->vector_rex |= 4;
    if (s != MM || mem) x->vector_rex |= 1;
    if (map != 1 || op == 0x50 || op == 0xd7 || op == 0x6e || op == 0x7e ||
        (scalar && (op == 0x2a || op == 0x2c || op == 0x2d))) x->vector_rex |= 8;
    if (map == 1 && mem && (op == 0x50 || op == 0xd7)) {
        if (vex || x->rex2) x->n = start;
        else x->n = op == 0xd7 && pp ? start:start-1;
        if (op == 0xd7 && pp && !vex) strcpy (x->mnemonic,"(bad)");
        else {
            sprintf (x->mnemonic,"%s%s",prefix ? "v":"",mn);
            vreg (x,x->dst,reg,d);
            strcpy (x->src,"(bad)");
        }
        return 1;
    }
    char *rd = store ? x->src:x->dst, *rs = store ? x->dst:x->src;
    if (third) {
        vreg (x,x->src,v,prefix ? vl : d == MASK ? MASK:gpr);
        if (store) rd = x->extra;
        else if (map == 2 && (op == 0xf7 || (op == 0xf5 && !pp))) {
            strcpy (x->extra,x->src);
            rs = x->src;
        } else rs = x->extra;
    }
    if (unary) rs = x->dst;
    else vreg (x,rd,reg,d);
    if (gather) vreg (x,x->extra,v,d);
    if (four && wide) rs = x->last;
    if (mem && d == MASK && s == MASK && op != 0x90 && op != 0x91) {
        strcpy (rs,"(bad)");
        x->n = start;
    } else if (mem) {
        if (ev && bc) bytes = gpr, x->broadcast = 1;
        x->tuple = ev ? bytes : 1;
        if (ev && map == 2 && (op & 0xfc) == 0x88) x->tuple = gpr;
        if (ev && map == 2 && (op & 0xfe) == 0x62) x->tuple = wide ? 2:1;
        rmop (x,rs,m,bytes,map == 1 && op == 0xf0);
        if (ev && bc && !x->intel) sprintf (rs+strlen (rs),"{1to%d}",vl/bytes);
    } else if (s) vreg (x,rs,rm,s);
    if (ev && bc && !mem) {
        int sae = map == 3 || ((map == 2 || map == 6) && (op & 0xfe) == 0x42) ||
            (map == 5 && (op == 0x5d || op == 0x5f)) ||
            (map == 1 && (op == 0xc2 || op == 0x5d || op == 0x5f || (op == 0x5a && !wide)));
        char *last = x->intel ? rs+strlen (rs) : third ? x->last:x->extra;
        if (sae) strcpy (last,"{sae}");
        else sprintf (last,"{%s-sae}",(const char *[]){"rn","rd","ru","rz"}[rounding]);
    }
    if (mask) sprintf (x->dst+strlen (x->dst),"{%sk%d}",x->intel ? "":"%",mask);
    if (zero) strcat (x->dst,"{z}");
    if (map == 2 && (op == 0xcb || op == 0x10 || op == 0x14 || op == 0x15) && !vex)
        vreg (x,x->extra,0,16);
    if (imm) {
        int value = take (x,1);
        char *last = third ? x->last : s ? x->extra:x->src;
        if (ev && bc && !mem && !x->intel && map == 3)
            sprintf (last,"$0x%x,{sae}",value);
        else if (four) vreg (x,wide ? x->extra:x->last,value >> 4,vl);
        else if (ev && map == 3 && (op & 0xde) == 0x1e) {
            const char *predicate = value < 8 ? (const char *[]){"eq","lt","le",NULL,"neq","nlt","nle",NULL}[value]:NULL;
            if (!predicate) sprintf (last,"%s0x%x",x->intel ? "":"$",value);
            sprintf (name,"pcmp%s%s%c",predicate ? predicate:"",op & 1 ? "":"u",
                     op & 32 ? (wide ? 'w':'b') : (wide ? 'q':'d'));
            mn = name;
        } else if ((map == 1 || map == 3) && op == 0xc2 && value < (vex ? 32 : 8)) {
            static const char *const predicates[] = {
                "eq","lt","le","unord","neq","nlt","nle","ord","eq_uq","nge","ngt","false","neq_oq","ge","gt","true",
                "eq_os","lt_oq","le_oq","unord_s","neq_us","nlt_uq","nle_uq","ord_s","eq_us","nge_uq","ngt_uq","false_os","neq_os","ge_oq","gt_oq","true_us"
            };
            sprintf (name,"cmp%s%s",predicates[value],type); mn = name;
        } else if (map == 3 && op == 0x44 && !(value & ~17)) {
            sprintf (name,"pclmul%cq%cqdq",value & 1 ? 'h':'l',value & 16 ? 'h':'l'); mn = name;
        } else if (map == 3 && op >= 0x4a && op <= 0x4c) vreg (x,last,value >> 4,vl);
        else sprintf (last,"%s0x%x",x->intel ? "":"$",value);
    }
    const char *encoding = vex && !ev && map == 2 && ((op & 0xfc) == 0x50 || (op & 0xfe) == 0xb4) ? "{vex} ":"";
    if (ev && vl < 64 && !mask && !zero && !bc && reg < 16 && v < 16 && (mem || rm < 16) &&
        ((map == 3 && op == 0x44) || (map == 2 && (op == 0x0b || (op >= 0xdc && op <= 0xdf))))) encoding = "{evex} ";
    snprintf (x->mnemonic,sizeof x->mnemonic,"%s%s%s",encoding,prefix ? "v":"",mn);
    return 1;
}

/* Floating point register-stack operations and memory formats. */
static int
floating (Insn *x, int op)
{
    static const char *const arithmetic[] = {"fadd","fmul","fcom","fcomp","fsub","fsubr","fdiv","fdivr"};
    int m = take (x,1), group = (m >> 3) & 7;
    if (m < 192) {
        static const char *const memory[][8] = {
            {"fld",NULL,"fst","fstp","fldenv","fldcw","fnstenv","fnstcw"},
            {"fild","fisttp","fist","fistp",NULL,"fld",NULL,"fstp"},
            {"fld","fisttp","fst","fstp","frstor",NULL,"fnsave","fnstsw"},
            {"fild","fisttp","fist","fistp","fbld","fild","fbstp","fistp"}
        };
        int size = op < 0xdc ? 4 : 8;
        const char *mn = arithmetic[group], *ending = size == 4 ? "s":"l";
        if (op & 1) {
            mn = memory[(op-0xd9)/2][group];
            if (!mn) mn = "(bad)", ending = "";
            else if (op == 0xdf && (group == 4 || group == 6)) size = 10, ending = "";
            else if (op == 0xdb) {
                size = group >= 5 ? 10 : 4;
                ending = size == 10 ? "t":"l";
            } else if (op == 0xdf) {
                size = group >= 5 ? 8 : 2;
                ending = size == 8 ? "ll":"s";
            } else if (group >= 4) size = 2, ending = "";
            else if (op == 0xdd && group == 1) ending = "ll";
        } else if (op == 0xda || op == 0xde) {
            size = op == 0xda ? 4 : 2;
            sprintf (x->mnemonic,"fi%s%s",mn+1,x->intel ? "" : size == 4 ? "l":"s");
        }
        if (!*x->mnemonic) sprintf (x->mnemonic,"%s%s",mn,x->intel ? "":ending);
        rmop (x,x->dst,m,size,!strcmp (mn,"(bad)") || ((op == 0xd9 || op == 0xdd) && (group == 4 || group == 6)));
        return !x->bad;
    }
    const char *mn = NULL, *prefix = x->intel ? "" : "%";
    int reverse = 0, single = 0;
    if (op == 0xd9 && m >= 0xd0) {
        static const char *const special[48] = {
            "fnop",[16]="fchs","fabs",NULL,NULL,"ftst","fxam",NULL,NULL,
            "fld1","fldl2t","fldl2e","fldpi","fldlg2","fldln2","fldz",NULL,
            "f2xm1","fyl2x","fptan","fpatan","fxtract","fprem1","fdecstp","fincstp",
            "fprem","fyl2xp1","fsqrt","fsincos","frndint","fscale","fsin","fcos"
        };
        mn = special[m-0xd0];
    } else if (op == 0xda && m == 0xe9) mn = "fucompp";
    else if (op == 0xdb && m >= 0xe0 && m <= 0xe4)
        mn = (const char *[]){"fneni(8087 only)","fndisi(8087 only)","fnclex","fninit","fnsetpm(287 only)"}[m-0xe0];
    else if (op == 0xde && m == 0xd9) mn = "fcompp";
    else if (op == 0xdf && m == 0xe0) mn = "fnstsw", regop (x,x->dst,0,2);
    if (mn) {
        strcpy (x->mnemonic,mn);
        return !x->bad;
    }
    if ((op == 0xda || op == 0xdb) && group < 4)
        mn = (const char *[]){"fcmovb","fcmove","fcmovbe","fcmovu","fcmovnb","fcmovne","fcmovnbe","fcmovnu"}[group+4*(op & 1)];
    else if (op == 0xdf && !group) mn = "ffree", single = 1;
    else if (op == 0xd9 && group < 2) mn = group ? "fxch":"fld", single = 1;
    else if (op == 0xdd && group < 6) {
        static const char *const stack[] = {"ffree",NULL,"fst","fstp","fucom","fucomp"};
        mn = stack[group]; single = 1;
    } else if ((op == 0xdb || op == 0xdf) && (group == 5 || group == 6))
        mn = group == 5 ? "fucomi":"fcomi";
    else if (op == 0xd8 || op == 0xdc || op == 0xde) {
        reverse = op != 0xd8;
        single = group == 2 || group == 3;
        if (single && reverse) return 0;
        mn = arithmetic[group ^ (reverse && x->intel && group >= 4)];
    }
    if (!mn) return 0;
    sprintf (x->mnemonic,"%s%s",mn,op == 0xde || op == 0xdf ? "p":"");
    sprintf (single || reverse ? x->dst:x->src,"%sst(%d)",prefix,m & 7);
    if (!single) sprintf (reverse ? x->src:x->dst,"%sst",prefix);
    return !x->bad;
}

static void
string_op (Insn *x, int op, int size)
{
    const char *ptr = size == 8 ? "QWORD" : size == 4 ? "DWORD" : size == 2 ? "WORD":"BYTE";
    char ds[40], es[40];
    const char *si = regname (6,x->address,1), *di = regname (7,x->address,1);
    const char *source = "ds";
    if (x->seg && (op == 0xa4 || op == 0xac || op == 0xa6 || op == 0x6e)) {
        if (x->mode != 64 || x->seg >= 0x64) source = segname (x->seg);
        x->seg_used = 1;
    }
    if (x->intel) {
        sprintf (ds,"%s PTR %s:[%s]",ptr,source,si);
        sprintf (es,"%s PTR es:[%s]",ptr,di);
    } else {
        sprintf (ds,"%%%s:(%%%s)",source,si);
        sprintf (es,"%%es:(%%%s)",di);
    }
    if (op == 0x6c || op == 0x6e) {
        strcpy (x->mnemonic,op == 0x6c ? "ins":"outs");
        if (!x->intel) x->mnemonic[strlen (x->mnemonic)] = suffix (size);
        strcpy (op == 0x6c ? x->dst:x->src,op == 0x6c ? es:ds);
        strcpy (op == 0x6c ? x->src:x->dst,x->intel ? "dx":"(%dx)");
        return;
    }
    const char *mn = op == 0xa4 ? "movs" : op == 0xa6 ? "cmps" : op == 0xaa ? "stos" : op == 0xac ? "lods":"scas";
    strcpy (x->mnemonic,mn);
    if (!x->intel && op < 0xa8) x->mnemonic[strlen (x->mnemonic)] = suffix (size);
    if (op == 0xa4 || op == 0xaa) strcpy (x->dst,es);
    else if (op == 0xa6) strcpy (x->dst,ds);
    else regop (x,x->dst,0,size);
    if (op == 0xaa) regop (x,x->src,0,size);
    else strcpy (x->src,op == 0xa4 || op == 0xac ? ds:es);
}

/* Prefixes that did not select an operand or an opcode remain visible.
   REX is printed as a whole when even one extension bit is unused. */
static void
decorate (Insn *x, int count, int op, int two, int size, int pair, int vector)
{
    char pre[192] = "";
    int seg = x->seg, rex = x->rex;
    int byte = size == 1 && !(two && (op & 0xf6) == 0xb6), branch = x->relative;
    int stack = !two && ((op >= 0x50 && op <= 0x5f) || op == 0x68 || op == 0x6a ||
        op == 0xc2 || op == 0xc3 || op == 0xc9 || op == 0x8f || (op == 0xff && !pair &&
        strncmp (x->mnemonic,"inc",3) && strncmp (x->mnemonic,"dec",3)));
    int used = (pair ? 4 : 0) | (x->sib ? 2 : 0) | (x->base ? 1 : 0);
    if (!two && ((op >= 0x40 && op < 0x60) || (op >= 0x90 && op <= 0x97) ||
                 (op >= 0xb0 && op <= 0xbf))) used |= 1;
    if (size == 8 && !stack && !branch && strcmp (x->mnemonic,"nop") &&
        strcmp (x->mnemonic,"(bad)")) used |= 8;
    if (!two && x->memory && (op == 0x8c || op == 0x8e)) {
        used &= ~8;
        byte = 1;
    }
    if (vector) used = (used & 2) | x->vector_rex;
    if (two && op >= 0xc8 && op <= 0xcf) used |= 1;
    if (two && op == 0xc7 && size == 16) used |= 8;
    if ((!two && op == 0x63) || (two && (op & 0xf6) == 0xb6)) used |= 8;
    if (!two && ((op >= 0xe4 && op <= 0xef) || op == 0xc8 || op == 0xd7 || op == 0xf4 || op == 0xcc || (op >= 0xf8 && op <= 0xfd))) used &= ~8;
    if (!x->intel && branch && (x->mnemonic[0] == 'j' || !strncmp (x->mnemonic,"loop",4)) &&
        strncmp (x->mnemonic,"jmp",3)) {
        int taken = memchr (x->bytes,0x3e,count) != NULL;
        int unlikely = memchr (x->bytes,0x2e,count) != NULL;
        if (taken != unlikely) {
            strcat (x->mnemonic,taken ? ",pt":",pn");
            seg = 0;
        }
    }
    int flag_op = !two && (op == 0xd7 || op == 0x9e || op == 0x9f || op == 0xf1 || op == 0x9b || op == 0xcc || op == 0xf4 || op == 0xf5 || (op >= 0xf8 && op <= 0xfd));
    int short_branch = branch && op != 0xe8 && op != 0xe9 && !two;
    int data_unused = !vector && (byte || (!two && (op & 0xf8) == 0xd8) || flag_op || short_branch || (rex & 8) ||
        (!two && op >= 0x27 && op < 0x40 && (op & 7) == 7) || !strcmp (x->mnemonic,"(bad)"));
    if (two && op == 0xae && (!strcmp (x->mnemonic,"clflushopt") || !strcmp (x->mnemonic,"clwb"))) data_unused = 0;
    int addr_unused = !x->memory && (two || (op & 0xfc) != 0xe0 || (x->intel && op != 0xe3));
    int indirect = !two && op == 0xff && (!strcmp (x->mnemonic,"jmp") || !strcmp (x->mnemonic,"call"));
    for (int i = 0; i < count; i++) {
        int b = x->bytes[i];
        const char *word = NULL;
        int repeated = memchr (x->bytes+i+1,b,count-i-1) != NULL;
        if (b == 0x66) {
            if (repeated || data_unused) word = x->mode == 16 ? "data32":"data16";
        } else if (b == 0x67) {
            if (repeated || addr_unused) word = x->address == 2 ? "addr16":"addr32";
        } else if (b == 0xf0) word = "lock";
        else if (b == 0xf2 || b == 0xf3) {
            if (repeated || memchr (x->bytes+i+1,b^1,count-i-1)) word = b == 0xf2 ? "repnz":"repz";
            else if (x->rep && !two && ((op & 0xfc) == 0x6c || (op & 0xfe) == 0xa4 ||
                     (op & 0xfe) == 0xaa || (op & 0xfe) == 0xac)) word = b == 0xf2 ? "repnz":"rep";
            else if (x->rep && (x->lock || (!two && (op & 0xfe) == 0x86)) && x->memory && (two || op < 0xc0 || op >= 0xf6)) word = b == 0xf2 ? "xacquire":"xrelease";
            else if (x->rep && b == 0xf2) word = (branch && (two || (op & 0xfc) != 0xe0)) || indirect || op == 0xc3 || op == 0xc2 ? "bnd":"repnz";
            else if (x->rep) word = !two && x->memory &&
                (op == 0x88 || op == 0x89 || op == 0xc6 || op == 0xc7) ? "xrelease":"repz";
        } else if ((b & 0xe7) == 0x26 || b == 0x64 || b == 0x65) {
            if (i+1 != x->last_seg || (seg && !x->seg_used)) word = segname (b);
            if (b == 0x3e && indirect) word = "notrack";
        } else if (b == rex && ((b & 15 & ~used) || (b == 0x40 && !x->lowbyte))) {
            sprintf (pre+strlen (pre),"rex%s%s%s%s%s ",b & 15 ? ".":"",b & 8 ? "W":"",b & 4 ? "R":"",b & 2 ? "X":"",b & 1 ? "B":"");
        }
        if (word) { strcat (pre,word); strcat (pre," "); }
    }
    if (x->rex2 && (!(x->rex2 & 0x70) || (x->rex2 & 0x7f & ~(used | (used << 4)))))
        sprintf (pre+strlen (pre),"{rex2 0x%x} ",x->rex2 & 255);
    size_t n = strlen (pre);
    if (n && n+strlen (x->mnemonic) < sizeof x->mnemonic) {
        memmove (x->mnemonic+n,x->mnemonic,strlen (x->mnemonic)+1);
        memcpy (x->mnemonic,pre,n);
    }
}

static int
decode (Insn *x, Options *o)
{
    static const char *const alu[] = {"add","or","adc","sbb","and","sub","xor","cmp"};
    static const char *const cond[] = {"o","no","b","ae","e","ne","be","a","s","ns","p","np","l","ge","le","g"};
    static const char *const shifts[] = {"rol","ror","rcl","rcr","shl","shr","shl","sar"};
    static const char *const unary[] = {"test","test","not","neg","mul","imul","div","idiv"};
    int pair = 0, wait = 0;
    int op, data16 = 0, addr = 0, use_suffix = 0, implicit = 0;
    const char *mn = NULL;
    char name[24] = "";
    do {
        op = take (x,1);
        if (x->bad) break;
        if (x->rex && (op == 0x9b || op == 0xd5 || (op & 0xf0) == 0x40 || (op >= 0x64 && op <= 0x67) || (op & 0xe7) == 0x26 || op == 0xf0 || op == 0xf2 || op == 0xf3)) {
            x->n--;
            decorate (x,x->n,0,0,1,0,0);
            size_t len = strlen (x->mnemonic);
            if (len) x->mnemonic[len-1] = 0;
            return x->n;
        }
        if (op == 0x9b && x->n < x->limit && (x->bytes[x->n] & 0xf8) == 0xd8) wait = 1;
        else if (op == 0x66) data16++;
        else if (op == 0x67) addr = 1;
        else if ((op & 0xe7) == 0x26 || op == 0x64 || op == 0x65) {
            x->last_seg = x->n;
            if (x->mode != 64 || op >= 0x64 || x->seg < 0x64) x->seg = op;
        }
        else if (op == 0xf3 || op == 0xf2) x->rep = op;
        else if (op == 0xf0) x->lock = 1;
        else if (x->mode == 64 && (op & 0xf0) == 0x40) x->rex = op;
        else break;
    } while (1);
    int prefixes = x->n-1;
    if (op == 0xd5 && x->mode == 64) {
        x->rex2 = 256+take (x,1);
        x->rex = 0x40 | (x->rex2 & 15);
        op = take (x,1);
    }
    int small = o->data ? o->data == 2 : x->mode == 16;
    int w = x->rex & 8 ? 8 : (small != !!data16) ? 2 : 4;
    x->suffix = o->suffix;
    int stack = w == 2 ? 2 : x->mode == 64 ? 8 : w;
    x->address = o->address ? o->address : x->mode/8;
    if (addr) x->address = x->address == 4 ? (x->mode == 64 ? 8:2):4;
    int r = (op & 7)+8*(x->rex & 1)+(x->rex2 & 16);
    int two = x->rex2 ? !!(x->rex2 & 128) : op == 0x0f;
    if (two && !x->rex2) op = take (x,1);
    if (two && x->rex2 && (op == 0x38 || op == 0x3a)) {
        strcpy (x->mnemonic,"rex2");
        return 1;
    }
    int vex = !two && (op == 0xc4 || op == 0xc5 || op == 0x62) &&
        (x->mode == 64 || (x->n < x->limit && x->bytes[x->n] >= 192));
    if (!two && op == 0x8f && x->n < x->limit && (x->bytes[x->n] & 31) >= 8 &&
        (x->bytes[x->n] & 31) <= 10) vex = 1;

    if (x->rex2 && !x->bad && (two ? (op >> 4) == 8 :
        (op >= 0xa0 && op <= 0xaf) || (op & 0xfc) == 0xe4 ||
        (op >> 4) == 7 || (op & 0xfc) == 0xe0 || op == 0xe8 || op == 0xe9 || op == 0xeb)) {
        strcpy (x->mnemonic,"(bad)");
        return x->n;
    }
    if ((two || vex) && !x->bad && vector_op (x,op,two,data16)) {
        if (!x->bad) {
            if (!vex) {
                x->rep = 0;
                decorate (x,prefixes,op,two,w,0,1);
            }
            else if (x->rex2 && !strcmp (x->mnemonic,"(bad)")) decorate (x,prefixes,op,two,0,0,0);
            else if (prefixes && (strcmp (x->mnemonic,"(bad)") ||
                     (x->n == prefixes+1 && !(op == 0x62 && x->mode != 64 &&
                      x->n < x->limit && (x->bytes[x->n] & 7) == 4)))) {
                x->rex = x->bytes[prefixes-1];
                if ((x->rex & 0xf0) != 0x40) x->rex = 0;
                decorate (x,prefixes,op,two,0,0,0);
            }
            return x->n;
        }
        goto invalid;
    }
    int branch = two ? (op >> 4) == 8 : (op >> 4) == 7 || op == 0xe8 || op == 0xe9 || op == 0xeb || (op & 0xfc) == 0xe0;
    if (!two && !x->bad && op >= 0xd8 && op <= 0xdf) {
        if (floating (x,op)) {
            if (wait && !strncmp (x->mnemonic,"fn",2) && strcmp (x->mnemonic,"fnop"))
                memmove (x->mnemonic+1,x->mnemonic+2,strlen (x->mnemonic+2)+1);
            decorate (x,prefixes,op,two,0,0,0);
            return x->n;
        }
        mn = "(bad)"; goto finish;
    }
    if (!two && !x->bad && ((op >= 0xa4 && op <= 0xaf && (op & 0xfe) != 0xa8) || (op & 0xfc) == 0x6c)) {
        x->memory = 1;
        if (op < 0x70 && w == 8) w = 4;
        string_op (x,op & 0xfe,op & 1 ? w : 1);
        decorate (x,prefixes,op,two,op & 1 ? w:1,0,0);
        return x->n;
    }
    if (branch) {
        if (x->mode == 64 && o->intel64) w = 4;
        int n = two || op == 0xe8 || op == 0xe9 ? (w == 2 ? 2 : 4) : 1;
        x->relative = 1;
        x->disp = extend (take (x,n),n);
        if (op == 0xe8) mn = "call";
        else if (op == 0xe9 || op == 0xeb) mn = "jmp";
        else if (op >= 0xe0) mn = op == 0xe0 ? "loopne" : op == 0xe1 ? "loope" : op == 0xe2 ? "loop" : x->address == 8 ? "jrcxz" : x->address == 4 ? "jecxz":"jcxz";
        else sprintf (name,"j%s",cond[op & 15]), mn = name;
        if (addr && !x->intel && !two && op >= 0xe0 && op < 0xe3) {
            sprintf (name,"%.10s%c",mn,suffix (x->address)); mn = name;
        }
    } else if (!two && op >= 0x40 && op < 0x60) {
        mn = op < 0x48 ? "inc" : op < 0x50 ? "dec" : op < 0x58 ? "push" : "pop";
        if (op >= 0x50) w = stack;
        regop (x,x->dst,r,w);
        use_suffix = 1;
    } else if (!two && (op >> 4) == 11) {
        if (op < 0xb8) w = 1;
        mn = w == 8 ? "movabs" : "mov";
        regop (x,x->dst,r,w);
        immediate (x,x->src,w,w);
        use_suffix = 1;
    } else if (!two && ((op < 0x40 && (op & 6) == 4) || (op & 0xfe) == 0xa8)) {
        mn = op >= 0xa8 ? "test" : alu[op >> 3];
        if (!(op & 1)) w = 1;
        regop (x,x->dst,0,w);
        immediate (x,x->src,w == 8 ? 4 : w,w);
        use_suffix = 1;
    } else if (!two && op >= 0x90 && op <= 0x97) {
        if (!r && !data16) { mn = x->rep == 0xf3 ? "pause" : "nop"; if (x->rep == 0xf3) x->rep = 0; }
        else {
            mn = "xchg"; use_suffix = 1;
            regop (x,x->dst,r,w);
            regop (x,x->src,0,w);
        }
    } else if (two && op >= 0xc8 && op <= 0xcf) {
        mn = "bswap";
        regop (x,x->dst,(op & 7)+8*(x->rex & 1)+(x->rex2 & 16),w);
    } else {
        switch (op + 256*two) {
            case 0x06: case 0x07: case 0x0e: case 0x16: case 0x17: case 0x1e: case 0x1f:
                if (x->mode == 64) mn = "(bad)";
                else {
                    static const char *const seg[] = {"es","cs","ss","ds"};
                    mn = op & 1 ? (w == 2 ? "popw":"pop") : (w == 2 ? "pushw":"push");
                    sprintf (x->dst,"%s%s",x->intel ? "":"%",seg[op >> 3]);
                }
                break;
            case 0x68: case 0x6a:
                mn = "push"; w = stack; use_suffix = 1;
                immediate (x,x->dst,op == 0x6a ? 1 : w == 2 ? 2 : 4,w);
                break;
            case 0x98: mn = w == 2 ? (x->intel ? "cbw":"cbtw") : x->intel ? (w == 8 ? "cdqe":"cwde") : (w == 8 ? "cltq":"cwtl"); break;
            case 0x99: mn = w == 2 ? (x->intel ? "cwd":"cwtd") : x->intel ? (w == 8 ? "cqo":"cdq") : (w == 8 ? "cqto":"cltd"); break;
            case 0x9c: mn = w == 2 ? "pushfw":"pushf"; break;
            case 0x9d: mn = w == 2 ? "popfw":"popf"; break;
            case 0xc2: immediate (x,x->dst,2,2); /* fall through */
            case 0xc3: mn = "ret"; use_suffix = 1; w = stack; break;
            case 0xc9: mn = w == 2 ? "leavew":"leave"; break;
            case 0xcc: mn = "int3"; break;
            case 0xcd: mn = "int"; immediate (x,x->dst,1,1); break;
            case 0x27: case 0x2f: case 0x37: case 0x3f:
                mn = x->mode == 64 ? "(bad)" : (const char *[]){"daa","das","aaa","aas"}[(op-0x27)/8]; break;
            case 0x60: case 0x61:
                mn = x->mode == 64 ? "(bad)" : op & 1 ? (w == 2 ? "popaw":"popa") : (w == 2 ? "pushaw":"pusha");
                break;
            case 0x9a: case 0xea:
                if (x->mode == 64) mn = "(bad)";
                else if (x->intel) {
                    mn = op == 0x9a ? "call":"jmp";
                    Addr offset = take (x,w);
                    sprintf (x->dst,"0x%llx:0x%llx",take (x,2),offset);
                } else {
                    mn = op == 0x9a ? "lcall":"ljmp";
                    immediate (x,x->dst,w,w); immediate (x,x->src,2,2);
                }
                break;
            case 0x9b: mn = x->rex2 ? "(bad)":"fwait"; break;
            case 0x9e: mn = "sahf"; break;
            case 0x9f: mn = "lahf"; break;
            case 0xa0: case 0xa1: case 0xa2: case 0xa3: {
                x->seg_used = x->seg && (x->seg >= 0x64 || x->mode != 64);
                mn = x->address == 8 ? "movabs":"mov";
                if (!(op & 1)) w = 1;
                regop (x,op & 2 ? x->src:x->dst,0,w);
                const char *seg = x->seg_used ? segname (x->seg):"ds";
                char *mem = op & 2 ? x->dst:x->src;
                Addr a = take (x,x->address);
                if (x->intel || x->seg_used) sprintf (mem,"%s%s:0x%llx",x->intel ? "":"%",seg,a);
                else sprintf (mem,"0x%llx",a);
                break;
            }
            case 0xc8:
                mn = w == 2 ? "enterw":"enter";
                immediate (x,x->intel ? x->dst:x->src,2,2);
                immediate (x,x->intel ? x->src:x->dst,1,1);
                break;
            case 0xca: case 0xcb:
                if (op == 0xca) immediate (x,x->dst,2,2);
                mn = x->intel ? "retf":"lret";
                if (w != 4) { sprintf (name,"%.5s%c",mn,suffix (w)); mn = name; }
                break;
            case 0xce: mn = x->mode == 64 ? "(bad)":"into"; break;
            case 0xcf: mn = w == 8 ? "iretq" : w == 2 ? "iretw":"iret"; break;
            case 0xd4: case 0xd5:
                if (x->mode == 64) mn = "(bad)";
                else {
                    mn = op == 0xd4 ? "aam":"aad";
                    immediate (x,x->dst,1,1);
                }
                break;
            case 0xd6: mn = "(bad)"; break;
            case 0xd7:
                mn = "xlat";
                x->memory = 1;
                x->seg_used = x->seg && (x->seg >= 0x64 || x->mode != 64);
                sprintf (x->dst,x->intel ? "BYTE PTR %s:[%s]":"%%%s:(%%%s)",
                         x->seg_used ? segname (x->seg):"ds",regname (3,x->address,1));
                break;
            case 0xe4: case 0xe5: case 0xe6: case 0xe7:
            case 0xec: case 0xed: case 0xee: case 0xef: {
                char *port = op & 2 ? x->dst:x->src;
                mn = op & 2 ? "out":"in";
                if (op & 8) strcpy (port,x->intel ? "dx":"(%dx)");
                else immediate (x,port,1,1);
                w = op & 1 ? (w == 8 ? 4:w):1;
                regop (x,op & 2 ? x->src:x->dst,0,w);
                break;
            }
            case 0xf1: mn = "int1"; break;
            case 0x106: mn = "clts"; break;
            case 0x107: mn = w == 8 ? "sysretq" : x->intel ? "sysretd":"sysretl"; break;
            case 0x108: mn = "invd"; break;
            case 0x109: mn = "wbinvd"; break;
            case 0x10e: mn = "femms"; break;
            case 0x130: mn = "wrmsr"; break;
            case 0x132: mn = "rdmsr"; break;
            case 0x133: mn = "rdpmc"; break;
            case 0x135: mn = x->mode == 32 ? "sysexit" : w == 8 ? "sysexitq" : x->intel ? "sysexitd":"sysexitl"; break;
            case 0x137: mn = "getsec"; break;
            case 0x1a0: case 0x1a1: case 0x1a8: case 0x1a9:
                mn = op & 1 ? "pop":"push";
                sprintf (x->dst,"%s%cs",x->intel ? "":"%",op & 8 ? 'g':'f');
                break;
            case 0x1aa: mn = "rsm"; break;
            case 0xf4: mn = "hlt"; break;
            case 0xf5: mn = "cmc"; break;
            case 0xf8: mn = "clc"; break;
            case 0xf9: mn = "stc"; break;
            case 0xfa: mn = "cli"; break;
            case 0xfb: mn = "sti"; break;
            case 0xfc: mn = "cld"; break;
            case 0xfd: mn = "std"; break;
            case 0x105: mn = "syscall"; break;
            case 0x10b: mn = "ud2"; break;
            case 0x11e:
                if (x->rep == 0xf3) {
                    int byte = take (x,1);
                    if (byte == 0xfa || byte == 0xfb) mn = byte == 0xfa ? "endbr64":"endbr32";
                    else if ((byte & 0xf8) == 0xc8) {
                        mn = w == 8 ? "rdsspq":"rdsspd"; x->base = 1;
                        regop (x,x->dst,(byte & 7)+(x->rex & 1)*8,w);
                    } else { x->n--; break; }
                    x->rep = 0;
                }
                break;
            case 0x131: mn = "rdtsc"; break;
            case 0x134: mn = "sysenter"; break;
            case 0x1a2: mn = "cpuid"; break;
        }
    }
    if (!mn) {
        int m = take (x,1), group = (m >> 3) & 7, reg = group+2*(x->rex & 4)+(x->rex2 & 64)/4;
        int reverse = 0, imm = 0, rw = w, indirect = 0;
        use_suffix = 1;
        if (!two) {
            if (op == 0xc6 && (m & 63) == 0x38 && m != 0xf8) {
                mn = "xabort";
                strcpy (x->dst,"(bad)");
                sprintf (x->src,"%s0x%x",x->intel ? "":"$",m);
                goto finish;
            } else if (op == 0xc7 && (m & 63) == 0x38 && m != 0xf8) {
                mn = "xbegin";
                int n = w == 2 ? 2:4;
                x->relative = 1;
                x->n--;
                x->disp = extend (take (x,n),n);
                strcpy (x->dst,"(bad)");
                goto finish;
            } else if (op == 0x8f && group) {
                x->n--;
                mn = "(bad)"; goto finish;
            } else if ((op == 0xfe && group > 1) || (op == 0xff && group == 7) ||
                ((op == 0xc6 || op == 0xc7) && group && m != 0xf8) ||
                (op == 0x82 && x->mode == 64)) {
                mn = "(bad)"; x->n--; goto finish;
            } else if (op == 0x8d && m >= 192) {
                x->n--; mn = "lea";
                regop (x,x->dst,reg,w); strcpy (x->src,"(bad)");
                goto finish;
            } else if (op == 0x8c || op == 0x8e) {
                const char *seg = (const char *[]){"es","cs","ss","ds","fs","gs","?","?"}[group];
                mn = "mov";
                sprintf (op == 0x8c ? x->src:x->dst,"%s%s",x->intel ? "":"%",seg);
                rmop (x,op == 0x8c ? x->dst:x->src,m,m >= 192 ? w:2,0);
                goto finish;
            } else if (op == 0xc7 && m == 0xf8) {
                mn = "xbegin"; x->relative = 1;
                int n = w == 2 ? 2:4;
                x->disp = extend (take (x,n),n);
                goto finish;
            } else if (op == 0x63 && x->mode != 64) {
                mn = "arpl"; pair = 1; if (m < 192) w = 2;
            } else if (op == 0x62 || op == 0xc4 || op == 0xc5) {
                mn = op == 0x62 ? "bound" : op == 0xc4 ? "les":"lds";
                pair = 1; reverse = op != 0x62 || x->intel;
                if (x->intel && m < 192) {
                    regop (x,x->dst,reg,w);
                    rmop (x,x->src,m,op == 0x62 ? w*2:w+2,0);
                    goto finish;
                }
            } else if (op < 0x40 && (op & 7) < 4) {
                mn = alu[op >> 3]; pair = 1; reverse = op & 2;
                if (!(op & 1)) w = 1;
            } else if (op >= 0x84 && op <= 0x8d && op != 0x8c) {
                mn = op < 0x86 ? "test" : op < 0x88 ? "xchg" : op == 0x8d ? "lea" : "mov";
                pair = 1; reverse = op >= 0x8a;
                if (!(op & 1)) w = 1;
            } else if (op == 0x63 && x->mode == 64) {
                mn = x->intel || w != 8 ? "movsxd" : "movslq"; w = 4; pair = reverse = 1; use_suffix = 0;
            } else if (op == 0x69 || op == 0x6b) {
                mn = "imul"; pair = reverse = 1;
                imm = op == 0x6b ? 1 : w == 2 ? 2 : 4;
            } else if (op == 0x80 || op == 0x81 || op == 0x82 || op == 0x83 || op == 0xc6 || op == 0xc7) {
                mn = op == 0xc6 && m == 0xf8 ? "xabort" : op >= 0xc6 ? "mov" : alu[group];
                if (!(op & 1)) w = 1;
                imm = op == 0x83 ? 1 : w == 8 ? 4 : w;
            } else if (op == 0xfe || op == 0xff || op == 0x8f) {
                if (op == 0xfe) w = 1;
                if (op == 0x8f) mn = "pop", w = stack;
                else if (group < 2) mn = group ? "dec":"inc";
                else if (group == 2 || group == 4) mn = group == 2 ? "call":"jmp", indirect = 1, w = stack;
                else if (group == 6) mn = "push", w = stack;
                else {
                    mn = group == 3 ? (x->intel ? "call":"lcall") : (x->intel ? "jmp":"ljmp");
                    if (m >= 192) { x->n--; strcpy (x->dst,"(bad)"); goto finish; }
                    indirect = 1;
                    if (w == 2 && !x->intel) mn = group == 3 ? "lcallw":"ljmpw";
                    w = w == 2 ? 4:6;
                }
            } else if ((op & 0xfe) == 0xf6) {
                mn = unary[group];
                if (!(op & 1)) w = 1;
                if (group < 2) imm = w == 8 ? 4 : w;
            } else if ((op & 0xfe) == 0xc0 || (op & 0xfc) == 0xd0) {
                mn = shifts[group];
                if (!(op & 1)) w = 1;
                if (op < 0xd0) imm = 1;
                else if (op & 2) regop (x,x->src,1,1);
                else strcpy (x->src,x->intel ? "1":"$1");
            }
            if (op == 0xc6 && m == 0xf8) { immediate (x,x->dst,1,1); goto finish; }
            if (op != 0x63) rw = w;
        } else {
            pair = reverse = 1;
            if (op == 0x0f) {
                /* 3DNow! selects the operation after the address bytes. */
                static const char *const amd[256] = {
                    [0x0c]="pi2fw","pi2fd",[0x1c]="pf2iw","pf2id",
                    [0x8a]="pfnacc",[0x8e]="pfpnacc",[0x90]="pfcmpge",[0x94]="pfmin",
                    [0x96]="pfrcp","pfrsqrt",[0x9a]="pfsub",[0x9e]="pfadd",
                    [0xa0]="pfcmpgt",[0xa4]="pfmax",[0xa6]="pfrcpit1","pfrsqit1",
                    [0xaa]="pfsubr",[0xae]="pfacc",[0xb0]="pfcmpeq",[0xb4]="pfmul",
                    [0xb6]="pfrcpit2","pmulhrw",[0xbb]="pswapd",[0xbf]="pavgusb"
                };
                if (m < 192) rmop (x,x->src,m,8,0);
                else vreg (x,x->src,m & 7,MM);
                mn = amd[take (x,1)];
                if (mn) vreg (x,x->dst,group,MM);
                else {
                    x->n = prefixes+1;
                    x->rip = x->src[0] = 0;
                    mn = "(bad)";
                }
                use_suffix = 0;
                goto finish;
            } else if (op == 0xae || op == 0xc7 || op == 0x18 || op == 0x0d || op <= 1) {
                reverse = pair = use_suffix = 0;
                int pointer = 1;
                if (op == 0xae) {
                    if (m >= 192 && x->rep == 0xf3 && group < 4) {
                        mn = (const char *[]){"rdfsbase","rdgsbase","wrfsbase","wrgsbase"}[group];
                        x->rep = 0;
                    } else if (m >= 192 && x->rep == 0xf3 && group == 5) {
                        mn = w == 8 ? "incsspq":"incsspd"; x->rep = 0;
                    } else if (m >= 192 && group == 6 && (data16 || x->rep)) {
                        mn = data16 ? "tpause" : x->rep == 0xf2 ? "umwait":"umonitor";
                        w = x->rep == 0xf3 ? x->address:4;
                        x->rep = 0;
                    } else if (m >= 192 && group >= 5 && !(m & 7)) {
                        mn = (const char *[]){"lfence","mfence","sfence"}[group-5];
                        goto finish;
                    } else if (m < 192) {
                        mn = (const char *[]){"fxsave","fxrstor","ldmxcsr","stmxcsr","xsave","xrstor","xsaveopt","clflush"}[group];
                        if (data16 && group >= 6) mn = group == 6 ? "clwb":"clflushopt";
                        pointer = group == 2 || group == 3 || group == 7 || (data16 && group == 6);
                        if (!pointer && w == 8) sprintf (name,"%s64",mn), mn = name;
                        w = group >= 6 ? 1:4;
                    }
                } else if (op == 0xc7) {
                    if (m >= 192 && group >= 6) {
                        mn = group == 6 ? "rdrand" : x->rep ? "rdpid":"rdseed";
                        if (x->rep) w = stack;
                        x->rep = 0;
                    } else if (m < 192 && group == 1) {
                        x->oword = w == 8;
                        mn = x->oword ? "cmpxchg16b":"cmpxchg8b";
                        w = x->oword ? 16:8;
                    }
                    else if (m < 192 && group >= 3) {
                        mn = (const char *[]){"xrstors","xsavec","xsaves","vmptrld","vmptrst"}[group-3];
                        if (group == 6 && (data16 || x->rep)) mn = data16 ? "vmclear":"vmxon", x->rep = 0;
                        pointer = group >= 6; w = 8;
                    }
                } else if (op == 0x18 || op == 0x0d) {
                    if (op == 0x18 && (m >= 192 || group >= 4)) mn = "nop", use_suffix = 1;
                    else if (op == 0x0d && m >= 192) {
                        x->n -= x->rex2 ? 1:2;
                        strcpy (x->dst,"(bad)");
                        mn = "prefetch";
                        goto finish;
                    }
                    else {
                        mn = op == 0x18 ? (const char *[]){"prefetchnta","prefetcht0","prefetcht1","prefetcht2"}[group] :
                            group == 1 ? "prefetchw" : group == 2 ? "prefetchwt1":"prefetch";
                        w = 1;
                    }
                } else if (!op) {
                    mn = (const char *[]){"sldt","str","lldt","ltr","verr","verw",NULL,NULL}[group];
                    if (m < 192) w = 2;
                } else if (x->rep == 0xf3 && (m == 0xea || m == 0xe8 || (m < 192 && group == 5))) {
                    x->rep = 0;
                    if (m >= 192) { mn = m == 0xea ? "saveprevssp":"setssbsy"; goto finish; }
                    mn = "rstorssp"; w = 8;
                } else if (m >= 192 && group != 4 && group != 6) {
                    static const char *const system[64] = {
                        [1]="vmcall","vmlaunch","vmresume","vmxoff",[8]="monitor","mwait","clac","stac",
                        [15]="encls","xgetbv","xsetbv",NULL,NULL,"vmfunc","xend","xtest","enclu",
                        "vmrun","vmmcall","vmload","vmsave","stgi","clgi","skinit","invlpga",
                        [40]="serialize",[46]="rdpkru","wrpkru",[56]="swapgs","rdtscp","monitorx","mwaitx"
                    };
                    mn = system[m-192];
                    if (!x->intel && ((m & 0xfe) == 0xc8 || (m & 0xfe) == 0xfa)) {
                        const char *acc = !(m & 1) && x->mode == 64 ? "%rax":"%eax";
                        snprintf (x->dst,sizeof x->dst,"%s,%%ecx%s",acc,
                                  m == 0xfb ? ",%ebx" : m == 0xc9 ? "":",%edx");
                    }
                    if (mn) goto finish;
                } else {
                    mn = (const char *[]){"sgdt","sidt","lgdt","lidt","smsw",NULL,"lmsw","invlpg"}[group];
                    if (group < 4 && x->mode != 64 && !x->intel) {
                        sprintf (name,"%.4s%c",mn,suffix (w)); mn = name;
                    }
                    pointer = group == 4 || group == 6 || group == 7;
                    if (m < 192 || group == 6) w = group == 7 ? 1:2;
                }
                if (mn && !use_suffix) {
                    rmop (x,x->dst,m,w,!pointer);
                    goto finish;
                }
            } else if ((op == 0x1a || op == 0x1b) && (m < 192 || data16 || x->rep)) {
                int store = op == 0x1b && !x->rep;
                char *bound = store ? x->src:x->dst, *other = store ? x->dst:x->src;
                const char *pct = x->intel ? "":"%";
                if (reg < 4) sprintf (bound,"%sbnd%d",pct,reg);
                else strcpy (bound,"(bad)");
                mn = data16 ? "bndmov" : x->rep == 0xf2 ? (op & 1 ? "bndcn":"bndcu") :
                    x->rep ? (op & 1 ? "bndmk":"bndcl") : store ? "bndstx":"bndldx";
                if (m >= 192 && data16) {
                    if ((m & 7) < 4) sprintf (other,"%sbnd%d",pct,m & 7);
                    else strcpy (other,"(bad)");
                } else {
                    rmop (x,other,m,x->mode == 64 ? 8:4,1);
                    if (!data16 && !x->rep && x->rip) x->rip = 0, strcpy (other,"(bad)");
                }
                x->rep = use_suffix = 0;
                goto finish;
            } else if ((op == 0xa6 || op == 0xa7) && m >= 192 && !(m & 7)) {
                static const char *const via[2][8] = {
                    {NULL,"xsha1","xsha256",NULL,"xsha512"},
                    {"xstore-rng","xcrypt-ecb","xcrypt-cbc","xcrypt-ctr","xcrypt-cfb","xcrypt-ofb",NULL,"xrng2"}
                };
                mn = via[op & 1][group];
                if (mn) goto finish;
            } else if (op == 2 || op == 3) {
                mn = op == 2 ? "lar":"lsl";
                if (m < 192) w = 2;
            } else if (op == 0x78 || op == 0x79) {
                if (data16 || x->rep == 0xf2) {
                    x->rep = 0;
                    mn = data16 ? "extrq":"insertq";
                    int single = data16 && op == 0x78;
                    if (!single) regop (x,x->dst,reg & 15,16);
                    rmop (x,single ? x->dst:x->src,m,16,0);
                    if (op == 0x78) {
                        immediate (x,single ? x->src:x->extra,1,1);
                        immediate (x,single ? x->extra:x->last,1,1);
                    }
                    goto finish;
                }
                mn = op == 0x78 ? "vmread":"vmwrite";
                reverse = op & 1; w = rw = stack;
            } else if (op == 0xb2 || op == 0xb4 || op == 0xb5) {
                mn = op == 0xb2 ? "lss" : op == 0xb4 ? "lfs":"lgs";
                regop (x,x->dst,reg,w);
                if (m >= 192) { strcpy (x->src,"(bad)"); x->n -= 2; }
                else rmop (x,x->src,m,w+2,0);
                goto finish;
            } else if ((op >= 0x20 && op <= 0x23) ||
                       (x->mode != 64 && (op == 0x24 || op == 0x26))) {
                mn = "mov";
                sprintf (op & 2 ? x->dst:x->src,"%s%cr%d",x->intel ? "":"%",op & 4 ? 't' : op & 1 ? 'd':'c',reg);
                regop (x,op & 2 ? x->src:x->dst,(m & 7)+(x->rex & 1)*8,stack);
                goto finish;
            } else if ((op & 0xfe) == 0xb0 || (op & 0xfe) == 0xc0) {
                mn = op < 0xc0 ? "cmpxchg":"xadd";
                reverse = 0;
                if (!(op & 1)) w = rw = 1;
            } else if ((op & 0xf6) == 0xa4) {
                mn = op & 8 ? "shrd":"shld";
                reverse = 0;
                if (op & 1) regop (x,x->extra,1,1);
                else imm = 1;
            } else if (x->rep == 0xf3 && (op == 0xb8 || op == 0xbc || op == 0xbd)) {
                mn = op == 0xb8 ? "popcnt" : op == 0xbc ? "tzcnt":"lzcnt";
                x->rep = 0;
            } else if (op == 0xc3) mn = "movnti", reverse = 0;
            else if (op >= 0x19 && op <= 0x1f) mn = "nop", reverse = pair = 0;
            else if (op == 0xff || op == 0xb9) mn = op == 0xff ? "ud0":"ud1";
            else if (op == 0xaf) mn = "imul";
            else if (op == 0xbc || op == 0xbd) mn = op == 0xbc ? "bsf":"bsr";
            else if (op == 0xa3 || op == 0xab || op == 0xb3 || op == 0xbb || (op == 0xba && group >= 4)) {
                static const char *const bit[] = {"bt","bts","btr","btc"};
                mn = bit[op == 0xba ? group-4 : (op-0xa3)/8];
                reverse = 0;
                if (op == 0xba) pair = 0, imm = 1;
            } else if ((op >> 4) == 4) sprintf (name,"cmov%s",cond[op & 15]), mn = name;
            else if ((op >> 4) == 9) {
                sprintf (name,"set%s",cond[op & 15]); mn = name;
                w = 1; reverse = pair = use_suffix = 0;
            } else if ((op & 0xf6) == 0xb6) {
                w = (op & 1) ? 2 : 1;
                if (x->intel) mn = op & 8 ? "movsx":"movzx";
                else sprintf (name,"mov%c%c%c",op & 8 ? 's':'z',suffix (w),suffix (rw)), mn = name;
                use_suffix = 0;

            }
        }
        if (mn) {
            char *rm = reverse ? x->src:x->dst;
            if (indirect && !x->intel) *rm++ = '*';
            int notrack = indirect && (group == 2 || group == 4) && x->seg == 0x3e;
            if (notrack) x->seg = 0;
            rmop (x,rm,m,w,!strcmp (mn,"lea"));
            if (notrack) x->seg = 0x3e;
            if (pair) regop (x,reverse ? x->dst:x->src,reg,rw);
            if (imm) immediate (x,pair ? x->extra:x->src,imm,op == 0x83 || op == 0x6b || imm == 4 ? w : imm);
            implicit = !pair && m < 192 && !indirect && strcmp (mn,"push") && strcmp (mn,"pop");
        }
    }
finish:
    if (!mn && !x->bad) mn = "(bad)", x->n--;
invalid:
    if (!mn || x->bad) {
        x->last[0] = 0;
        x->relative = x->rip = x->dst[0] = x->src[0] = x->extra[0] = 0;
        int byte = x->bytes[0];
        if (x->mode == 64 && (byte >> 4) == 4)
            sprintf (x->mnemonic,"rex%s%s%s%s%s",byte & 15 ? ".":"",byte & 8 ? "W":"",byte & 4 ? "R":"",byte & 2 ? "X":"",byte & 1 ? "B":"");
        else if (byte == 0xd5 && x->mode == 64) strcpy (x->mnemonic,"rex2");
        else if (byte == 0x64) strcpy (x->mnemonic,"fs");
        else if (byte == 0x65) strcpy (x->mnemonic,"gs");
        else if (!byte) strcpy (x->mnemonic,".byte 0");
        else if (byte == 0x66) strcpy (x->mnemonic,x->mode == 16 ? "data32":"data16");
        else if (byte == 0xf3) strcpy (x->mnemonic,"repz");
        else if (byte == 0xf2) strcpy (x->mnemonic,"repnz");
        else if ((byte & 0xe7) == 0x26) strcpy (x->mnemonic,segname (byte));
        else if (byte == 0xf0) strcpy (x->mnemonic,"lock");
        else if (byte == 0x67) strcpy (x->mnemonic,x->mode == 32 ? "addr16":"addr32");
        else sprintf (x->mnemonic,".byte 0x%x",byte);
        return 1;
    }
    char end[2] = {0};
    if (!strcmp (mn,"call") || !strcmp (mn,"leave") || (!strcmp (mn,"jmp") && op != 0xeb)) use_suffix = 1, w = stack;
    int stack16 = w == 2 && !two && strcmp (mn,"(bad)") && (op == 0x68 || op == 0x6a || op == 0xe8 || op == 0xe9 ||
        op == 0xc2 || op == 0xc3 || (!x->intel && (op == 0x9a || op == 0xea ||
        (x->memory && (!strcmp (mn,"push") || !strcmp (mn,"pop"))))));
    if (stack16 || (!x->intel && use_suffix && (o->suffix || implicit))) end[0] = suffix (w);
    snprintf (x->mnemonic,sizeof x->mnemonic,"%s%s",mn,end);
    decorate (x,prefixes,op,two,w,pair,0);
    return x->n;
}

/* Ordinary labels, exact dynamic relocation targets, and names of stubs
   synthesized from jumps through the global offset table. */
typedef struct {
    Symbol y;
    int plt, exact, absolute;
    Addr resolver;
    size_t previous, order;
    Addr definition;
} Label;

typedef struct {
    Label *items;
    size_t count, cap;
    int relocatable;
} Labels;

static int
add_label (Labels *l, Label item)
{
    if (l->count == l->cap) {
        if (l->cap >= 1048576) return 0;
        size_t n = l->cap ? 2*l->cap : 128;
        Label *p = realloc (l->items,n*sizeof *p);
        if (!p) return 0;
        l->items = p;
        l->cap = n;
    }
    item.order = l->count;
    l->items[l->count++] = item;
    return 1;
}

static int
compare_label (const void *a, const void *b)
{
    const Label *x = a, *y = b;
    if (x->y.value != y->y.value) return x->y.value < y->y.value ? -1 : 1;
    if (x->exact != y->exact) return y->exact-x->exact;
    /* Prefer a typed definition to a linker boundary marker. */
    if ((x->y.type == STT_NOTYPE) != (y->y.type == STT_NOTYPE))
        return x->y.type == STT_NOTYPE ? 1:-1;
    if ((x->y.bind == STB_LOCAL) != (y->y.bind == STB_LOCAL))
        return x->y.bind == STB_LOCAL ? 1:-1;
    if (x->y.bind != y->y.bind) return (int)x->y.bind-(int)y->y.bind;
    if ((x->y.type == STT_OBJECT) != (y->y.type == STT_OBJECT))
        return x->y.type == STT_OBJECT ? -1:1;
    if (!!x->y.size != !!y->y.size) return x->y.size ? -1:1;
    int by_name = strcmp (x->y.name,y->y.name);
    if (by_name) return by_name;
    if (x->y.size != y->y.size) return x->y.size > y->y.size ? -1:1;
    /* Equal-size aliases with identical spelling retain table order. */
    return (x->order > y->order)-(x->order < y->order);
}

static size_t
lower_label (Labels *l, Addr addr)
{
    size_t lo = 0, hi = l->count;
    while (lo < hi) {
        size_t mid = lo+(hi-lo)/2;
        if (l->items[mid].y.value < addr) lo = mid+1;
        else hi = mid;
    }
    return lo;
}

static int
collect_labels (Object *b, Labels *l)
{
    size_t table = b->sym ? b->sym : b->dyn;
    l->relocatable = b->elf.type == ET_REL;
    for (size_t i = 1, n = symbol_count (b,table); i < n; i++) {
        Symbol y = symbol (b,table,i);
        if (!y.index || (y.index >= b->elf.count && !(y.index == SHN_ABS && table == b->dyn)) || y.type == STT_SECTION || y.type == STT_FILE || !*y.name) continue;
        if (!add_label (l,(Label){ .y=y })) return 0;
    }
    if (symbol_count (b,b->dyn) < 2) goto sort;
    for (size_t i = 1; i < b->elf.count; i++) {
        Section *r = &b->elf.sections[i];
        if ((r->type != SHT_REL && r->type != SHT_RELA) || r->link != b->dyn || !valid (b,r)) continue;
        int step = relstep (b,r);
        for (size_t j = 0; j+step <= r->size; j += step) {
            Addr info = num (b,r->offset+j+b->w,b->w);
            unsigned index = info >> (b->w == 8 ? 32 : 8);
            /* IRELATIVE stubs have a resolver address instead of a name. */
            if (!index && !(b->w == 8 && info == 37 && r->type == SHT_RELA)) continue;
            Addr resolver = index ? 0 : num (b,r->offset+j+16,8);
            Symbol y = symbol (b,b->dyn,index);
            /* Undefined dynamic functions may still have a nonzero
               PLT value in non-PIE executables. It is not a definition. */
            Addr definition = y.index ? y.value:0;
            y.value = num (b,r->offset+j,b->w)+b->o->adjust;
            if (!add_label (l,(Label){ .y=y, .exact=1, .absolute=(b->w == 8 && (unsigned)info == 1),
                                        .resolver=resolver, .definition=definition })) return 0;
        }
    }
    if (!l->count) return 1;
    qsort (l->items,l->count,sizeof (Label),compare_label);
    Labels sorted = *l;
    for (size_t i = 1; i < b->elf.count; i++) {
        Section *s = &b->elf.sections[i];
        if (strncmp (s->name,".plt",4) || !valid (b,s)) continue;
        for (size_t j = 0; j+6 <= s->size; j += 8) {
            size_t p = s->offset+j;
            if (s->size-j >= 10 && num (b,p,4) == 0xfa1e0ff3) p += 4;
            if (s->size-(p-s->offset) >= 7 && num (b,p,1) == 0xf2) p++;
            if (num (b,p,2) != 0x25ff) continue;
            Addr addr = s->addr+j+b->o->adjust;
            Addr target = num (b,p+2,4);
            if (b->w == 8) target = addr+(p-s->offset-j)+6+extend (target,4);
            sorted.items = l->items;
            size_t k = lower_label (&sorted,target);
            if (k >= sorted.count || sorted.items[k].y.value != target) continue;
            Symbol y = sorted.items[k].y;
            y.index = i;
            y.value = addr;
            if (y.type != STT_OBJECT) y.type = STT_FUNC;
            y.version = NULL;
            if (!add_label (l,(Label){ .y=y, .plt=1, .resolver=sorted.items[k].resolver })) return 0;
        }
    }
sort:
    if (l->count) qsort (l->items,l->count,sizeof (Label),compare_label);
    /* Skip entire runs of GOT slots and aliases in constant time. */
    for (size_t i = 0, previous = 0; i < l->count; i++) {
        Label *p = &l->items[i];
        p->previous = previous;
        if (!p->exact && (!previous || l->items[previous-1].y.value != p->y.value))
            previous = i+1;
    }
    return 1;
}

static Label *
lookup (Labels *l, size_t section, Addr addr, int heading)
{
    size_t k = lower_label (l,addr);
    for (size_t i = k; i < l->count && l->items[i].y.value == addr; i++) {
        Label *p = &l->items[i];
        if (p->exact && p->resolver) continue;
        if (p->exact && !heading) {
            /* COPY slots have their own definition. An absolute pointer
               stored in a named object instead describes its target.
               Otherwise a PLT or same-section label takes precedence. */
            if (p->definition == addr) continue;
            if (p->absolute && i+1 < l->count) {
                Label *next = &l->items[i+1];
                if (!next->exact && next->y.value == addr && next->y.type == STT_OBJECT)
                    return p;
            }
            if (p->previous) {
                Label *prev = &l->items[p->previous-1];
                if (prev->plt || prev->y.index == section) return prev;
            }
            return p;
        }
        if (!p->exact && p->y.index == section) return p;
        if (!heading && !l->relocatable && p->y.bind == STB_GLOBAL && p->y.type != STT_NOTYPE) return p;
    }
    if (!heading && !l->relocatable && k < l->count && l->items[k].y.value == addr && !(l->items[k].exact && l->items[k].resolver)) return &l->items[k];
    if (!heading && !l->relocatable && k && l->items[k-1].exact && l->items[k-1].previous)
        return &l->items[l->items[k-1].previous-1];
    for (size_t i = k; i > 0; ) {
        Label *p = &l->items[--i];
        if (!p->exact && (p->y.index == section || (!heading && !l->relocatable))) {
            /* Use the same alias for offsets as for the label itself. */
            while (i && l->items[i-1].y.value == p->y.value &&
                   ((!heading && !l->relocatable) || l->items[i-1].y.index == p->y.index) && !l->items[i-1].exact)
                p = &l->items[--i];
            return p;
        }
    }
    for (; k < l->count; k++) {
        Label *p = &l->items[k];
        if (!p->exact && (p->y.index == section || (!heading && !l->relocatable))) return p;
    }
    return NULL;
}

static void
print_address (Object *b, Labels *l, size_t section, Addr addr, int heading, int width)
{
    Section *s = &b->elf.sections[section];
    Options *o = b->o;
    int full = heading || o->prefix;
    if ((b->binary || !l->count) && (!heading || o->prefix)) {
        if (!o->noaddr) printf ("0x%0*llx",full ? width : 0,addr);
        if (o->opt['F']) printf (" (File Offset: 0x%llx)",addr-o->adjust);
        return;
    }
    Label *p = lookup (l,section,addr,heading);
    if (!o->noaddr) printf ("%0*llx ",full ? width : 0,addr);
    putchar ('<');
    print_name (o,p ? p->y.name:s->name);
    if (p && p->plt && p->resolver) printf ("+0x%llx",p->resolver);
    if (p && p->plt) printf ("@plt");
    else if (p && p->y.version) printf ("%s%s",(p->exact && !p->y.index) || p->y.hidden ? "@":"@@",p->y.version);
    Addr base = p ? p->y.value : s->addr+o->adjust;
    if (p && p->exact && p->y.index) base = p->definition;
    if (addr != base) printf ("%c0x%llx",addr < base ? '-':'+',addr < base ? base-addr : addr-base);
    putchar ('>');
    if (o->opt['F']) printf (" (File Offset: 0x%llx)",addr-s->addr-o->adjust+s->offset);
}

static void
asm_text (Object *b, Labels *l, size_t section, Insn *x, Addr next, int width)
{
    int operands = x->relative || x->dst[0];
    printf ("%s",x->mnemonic);
    if (operands && !strcmp (x->mnemonic,"(bad)")) putchar (' ');
    else if (operands) printf ("%*s",(int)strlen (x->mnemonic) < 7 ? 7-(int)strlen (x->mnemonic) : 1,"");
    if (x->relative || x->rip) {
        Addr target = next+x->disp;
        if (x->mode == 32) target &= 0xffffffff;
        if (x->relative) {
            if (*x->dst && x->intel) printf ("%s,",x->dst);
            print_address (b,l,section,target,0,width);
            if (*x->dst && !x->intel) printf (",%s",x->dst);
            return;
        }
    }
    if (x->intel) {
        fputs (x->dst,stdout);
        if (*x->src) printf (",%s",x->src);
        if (*x->extra) printf (",%s",x->extra);
        if (*x->last) printf (",%s",x->last);
    } else {
        if (*x->last) printf ("%s,",x->last);
        if (*x->extra) printf ("%s,",x->extra);
        if (*x->src) printf ("%s,",x->src);
        fputs (x->dst,stdout);
    }
    if (x->rip) {
        printf ("        # ");
        print_address (b,l,section,next+x->disp,0,width);
    }
}

static void
line_address (Options *o, int digits, Addr addr)
{
    if (!o->noaddr) printf ("%*llx:",digits,addr);
    putchar ('\t');
}

static void
code_section (Object *b, Labels *l, size_t section, int mode, int intel)
{
    Options *o = b->o;
    Section *s = &b->elf.sections[section];
    size_t pos, hi;
    if (!visible (s) || (!o->opt['D'] && !o->nsec && !(s->flags & SHF_EXECINSTR))
        || !bounds (b,s,&pos,&hi)) return;
    printf ("\nDisassembly of section %s:\n",s->name);
    const unsigned char *data = s->type == SHT_NOBITS ? NULL : b->elf.data+s->offset;
    Addr base = s->addr+(debug_section (s->name) ? 0 : o->adjust);
    int width = mode == 64 ? 16 : 8, digits = 4*(1+(power (base+hi)/4+1)/4);
    size_t k = lower_label (l,base+pos), rp = 0;
    Section *rel = o->opt['r'] && b->rel[section] ? &b->elf.sections[b->rel[section]] : NULL;
    if (rel && !valid (b,rel)) rel = NULL;
    int step = rel ? relstep (b,rel) : 0, first = 1, active = !o->symbol;
    int as_data = 0;
    while (pos < hi && !ferror (stdout)) {
        Addr addr = base+pos;
        Label *here = NULL;
        while (k < l->count && l->items[k].y.value <= addr) {
            Label *p = &l->items[k++];
            if (!here && p->y.value == addr && !p->exact && p->y.index == section) here = p;
        }
        if (here) as_data = !o->opt['D'] && here->y.type == STT_OBJECT;
        if (o->symbol && here) {
            if (active && here->y.type == STT_FUNC) break;
            if (!strcmp (cpp_name (o,here->y.name),o->symbol)) {
                active = 1;
                if (here->y.size && here->y.size < hi-pos) hi = pos+here->y.size;
            }
        }
        while (k < l->count && (l->items[k].y.index != section || l->items[k].exact)) k++;
        size_t end = hi;
        if (k < l->count && l->items[k].y.value-addr < hi-pos) end = l->items[k].y.value-base;
        if (!active) { pos = end; continue; }
        if (!o->prefix && (first || here)) {
            putchar ('\n');
            print_address (b,l,section,addr,1,width);
            puts (":");
        }
        if (o->opt['l'] && here && here->y.type == STT_FUNC && !here->plt && b->sym)
            printf ("%s%s:\n",cpp_name (o,here->y.name),o->opt['C'] ? "" : "()");
        first = 0;
        if (!o->opt['z'] && (!data || data[pos] == 0)) {
            size_t z = data ? pos : end;
            while (z < end && !data[z]) z++;
            if (z-pos >= 8 || (z == end && z-pos < 3)) {
                size_t next = z == end ? z : pos+((z-pos) & ~(size_t)3);
                if (o->opt['F'] && next < hi)
                    printf ("\t... (skipping %zu zeroes, resuming at file offset: 0x%llx)\n",next-pos,(Addr)s->offset+next);
                else puts ("\t...");
                pos = next;
                continue;
            }
        }
        const unsigned char *bytes = data ? data+pos : zero_bytes;
        /* -D can decode through a symbol or the requested stop address,
           but only bytes in the displayed range appear in the hex column. */
        size_t remaining = (o->opt['D'] ? s->size : end)-pos;
        Insn x = { .bytes=bytes, .limit=remaining > 15 ? 15 : (int)remaining, .mode=mode, .intel=intel };
        int line = as_data && !o->custom_width ? 16 : o->width;
        int len = as_data ? (remaining < (size_t)line ? (int)remaining : line) : decode (&x,o);
        if (o->opt['w'] && len > line) line = len;
        if (o->prefix && !o->noaddr) {
            print_address (b,l,section,addr,1,width);
            putchar (' ');
        } else line_address (o,digits,addr);
        if (o->raw) {
            for (int j = 0; j < line; j++) {
                if (j >= len) printf ("   ");
                else if (pos+j < hi) printf ("%02x ",bytes[j]);
                else putchar (' ');
            }
            fputs (as_data ? "    " : "\t",stdout);
        }
        if (as_data) {
            for (int j = 0; j < len; j++) putchar (bytes[j] >= 32 && bytes[j] < 127 ? bytes[j] : '.');
        } else asm_text (b,l,section,&x,addr+len,width);
        if (o->raw)
            for (int j = line; j < len && pos+j < hi; j++) {
                if (j%line == 0) { putchar ('\n'); line_address (o,digits,addr+j); }
                printf ("%02x ",bytes[j]);
            }
        while (rel && rp+step <= rel->size) {
            Addr off = num (b,rel->offset+rp,b->w);
            if (off >= pos+len) break;
            if (off >= pos) relocation (b,rel,rel->offset+rp,1);
            rp += step;
        }
        putchar ('\n');
        pos += len;
    }
}

static void
disassemble (Object *b)
{
    Options *o = b->o;
    int mode = b->elf.machine == EM_X86_64 ? 64 : b->elf.machine == EM_386 ? 32 : 0;
    int intel = o->intel;
    if (o->machine) {
        if (one_of (o->machine,"i386 i386:intel i386:x86-64 i386:x86-64:intel i386:x64-32 i386:x64-32:intel i8086 iamcu iamcu:intel")) {
            mode = strstr (o->machine,"64") ? 64 : !strcmp (o->machine,"i8086") ? 16 : 32;
            if (strstr (o->machine,"intel")) intel = 1;
        } else {
            fflush (stdout);
            fprintf (stderr,"%s: can't use supplied machine %s\n",od_prog,o->machine);
            o->error = 1;
        }
    }
    if (!mode) {
        fflush (stdout);
        fprintf (stderr,"%s: can't disassemble for architecture %s\n\n",od_prog,b->arch);
        o->error = 1;
        return;
    }
    Labels labels = {0};
    if (!collect_labels (b,&labels)) o->error = 1;
    else for (size_t i = 1; i < b->elf.count; i++)
        code_section (b,&labels,i,o->mode ? o->mode : mode,intel);
    free (labels.items);
}
