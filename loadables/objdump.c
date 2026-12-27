/* SPDX-License-Identifier: MIT */
/* objdump for bash-os. Based on elf(5), objdump(1) and experiments with
   Debian binutils 2.44. All file offsets refer to the current member. */
#include <config.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "elf-read.h"
#include "finish-output.h"
#include <time.h>

typedef unsigned long long Addr;
typedef struct er_section Section;

typedef struct {
    int opt[256], custom_width, nsec, matched, error, raw, prefix, noaddr, width, intel, mode, suffix;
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
        fprintf (stderr, "objdump: section '%s' is outside the file\n", s->name);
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
                fprintf (stderr,"objdump: cannot decompress section '%s'\n",s->name);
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
            y.version = ver && ver->name && (v & 32767) > 1 ? ver->name : "Base";
            y.hidden = (v >> 15) || (ver && ver->needed);
        }
    }
    return y;
}

/* A small subset of Itanium names. If a component is unfamiliar, keep
   the entire original spelling rather than displaying a partial name. */
static const char *
cpp_name (Options *o, const char *raw, char out[1024])
{
    static const char *const basic[128] = {
        ['v']="void", ['b']="bool", ['c']="char", ['a']="signed char", ['h']="unsigned char",
        ['s']="short", ['t']="unsigned short", ['i']="int", ['j']="unsigned int",
        ['l']="long", ['m']="unsigned long", ['x']="long long", ['y']="unsigned long long",
        ['f']="float", ['d']="double", ['e']="long double", ['w']="wchar_t", ['z']="..."
    };
    if (!o->opt['C'] || strncmp (raw,"_Z",2)) return raw;
    const char *p = raw+2, *last = NULL;
    int nested = *p == 'N', constant = 0;
    if (nested) {
        p++;
        if (*p == 'K') constant = 1, p++;
    }
    size_t n = 0, previous = 0;
    do {
        const char *word;
        size_t length = 0;
        if (n && (*p == 'C' || *p == 'D') && p[1] >= '0' && p[1] <= '3') {
            if (n+previous+4 >= 1024) return raw;
            if (*p == 'D') out[n++] = '~';
            word = last;
            length = previous;
            p += 2;
        } else {
            while (*p >= '0' && *p <= '9') {
                length = length*10 + (*p++-'0');
                if (length > 1000) return raw;
            }
            if (!length || strnlen (p,length) < length) return raw;
            word = p;
            p += length;
        }
        if (n+length+3 >= 1024) return raw;
        memcpy (out+n,word,length);
        last = word;
        previous = length;
        n += length;
        if (!nested || *p == 'E') break;
        out[n++] = ':';
        out[n++] = ':';
    } while (*p);
    if (nested && *p++ != 'E') return raw;
    if (*p) {
        out[n++] = '(';
        if (!strcmp (p,"v")) p++;
        int first = 1;
        while (*p) {
            const char *mods = p;
            while (*p && strchr ("PROK",*p)) p++;
            unsigned code = (unsigned char)*p;
            if (code >= 128 || !basic[code] || n+32 >= 1024) return raw;
            if (!first) out[n++] = ',', out[n++] = ' ';
            first = 0;
            n += sprintf (out+n,"%s",basic[code]);
            for (const char *q = p; q != mods; ) {
                char c = *--q;
                if (n+8 >= 1024) return raw;
                n += sprintf (out+n,"%s",c == 'K' ? " const" : c == 'R' ? "&" : c == 'O' ? "&&":"*");
            }
            p++;
        }
        if (n+8 >= 1024) return raw;
        out[n++] = ')';
        if (constant) n += sprintf (out+n," const");
    }
    out[n] = 0;
    return out;
}

static void
print_name (Options *o, const char *raw)
{
    char decoded[1024];
    const unsigned char *p = (const unsigned char *)cpp_name (o,raw,decoded);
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
        if (b->vers && !dyn) printf ("%13s","");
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
            fprintf (stderr,"objdump: failed to read relocs in: %s\nobjdump: error message was: invalid operation\n",b->path);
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
        fprintf (stderr,"objdump: %s: file format not recognized\n",path);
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
        fprintf (stderr,"objdump: option -P/--private not supported by this file\n");
    }
    if (a['p'] || a['T'] || a['R'] || a['d']) versions (b);
    putchar ('\n');
    if (a['h']) section_headers (b);
    if ((a['T'] || a['R']) && !b->dyn) {
        fflush (stdout);
        fprintf (stderr,"objdump: %s: not a dynamic object\n",path);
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
        if (present) fprintf (stderr,"objdump: cannot decode section '%s'\n",extra[i]);
        else {
            printf ("No %s section present\n\n",extra[i]);
            fflush (stdout);
            fprintf (stderr,"objdump: %s: file format not recognized\n",path);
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
    if (!er_map ("objdump",path,&map)) { o->error = 1; return; }
    if (!map.size) o->error = 1;
    else if (o->target && strcmp (o->target,"binary") && strcmp (o->target,"default")
             && !one_of (o->target,"elf64-x86-64 elf32-i386 elf32-iamcu elf32-x86-64 elf64-little elf64-big elf32-little elf32-big")) {
        fprintf (stderr,"objdump: %s: invalid bfd target\n",path);
        o->error = 1;
    } else if (er_is_archive (&map) && (!o->target || strcmp (o->target,"binary"))) {
        size_t next = 0;
        struct er_member m;
        printf ("In archive %s:\n",path);
        while (er_member (&map,&next,&m)) {
            if (m.kind) continue;
            if (er_contents ("objdump",&map,&m)) {
                dump (o,m.name,m.data,m.size,map.data+m.at);
                er_unmap (&m.own);
            } else o->error = 1;
        }
    } else dump (o,path,map.data,map.size,NULL);
    er_unmap (&map);
}

enum { OD_START = BOS_OPT_FIRST, OD_STOP, OD_ADJUST, OD_WIDTH, OD_PREFIX, OD_NOADDR, OD_RAW, OD_NORAW, OD_IGNORE,
       OD_STRIP, OD_JUMPS, OD_COLOR, OD_CTF, OD_SFRAME };
static const struct bos_longopt options[] = {
    {"archive-headers",0,'a'}, {"target",1,'b'}, {"demangle",2,'C'}, {"disassemble",2,'d'},
    {"disassemble-all",0,'D'}, {"disassemble-zeroes",0,'z'}, {"endian",1,'E'},
    {"file-headers",0,'f'}, {"file-offsets",0,'F'}, {"file-start-context",0,OD_IGNORE},
    {"debugging",0,'g'}, {"debugging-tags",0,'e'}, {"headers",0,'h'}, {"section-headers",0,'h'},
    {"info",0,'i'}, {"include",1,'I'}, {"section",1,'j'}, {"line-numbers",0,'l'},
    {"source",0,'S'}, {"source-comment",2,'S'}, {"architecture",1,'m'}, {"disassembler-options",1,'M'},
    {"private-headers",0,'p'}, {"private",1,'P'}, {"reloc",0,'r'}, {"dynamic-reloc",0,'R'},
    {"full-contents",0,'s'}, {"decompress",0,'Z'}, {"dwarf",2,'W'}, {"process-links",0,'L'},
    {"ctf",2,OD_CTF}, {"sframe",2,OD_SFRAME}, {"stabs",0,'G'}, {"syms",0,'t'}, {"dynamic-syms",0,'T'},
    {"all-headers",0,'x'}, {"wide",0,'w'}, {"start-address",1,OD_START}, {"stop-address",1,OD_STOP},
    {"no-addresses",0,OD_NOADDR}, {"prefix-addresses",0,OD_PREFIX}, {"show-raw-insn",0,OD_RAW},
    {"no-show-raw-insn",0,OD_NORAW}, {"adjust-vma",1,OD_ADJUST}, {"show-all-symbols",0,OD_IGNORE},
    {"dwarf-depth",1,OD_IGNORE}, {"dwarf-start",1,OD_IGNORE}, {"dwarf-check",0,OD_IGNORE},
    {"ctf-parent",1,OD_IGNORE}, {"no-recurse-limit",0,OD_IGNORE}, {"recurse-limit",0,OD_IGNORE},
    {"special-syms",0,OD_IGNORE}, {"inlines",0,OD_IGNORE}, {"prefix",1,OD_IGNORE}, {"prefix-strip",1,OD_STRIP},
    {"insn-width",1,OD_WIDTH}, {"visualize-jumps",2,OD_JUMPS}, {"disassembler-color",1,OD_COLOR},
    {"unicode",1,'U'}, {"version",0,'V'}, {"help",0,'H'}, {NULL,0,0}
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
        if (n == 5 && !strncmp (s,"intel",5)) o->intel = 1;
        if (n == 3 && !strncmp (s,"att",3)) o->intel = 0;
        if (n == 6 && !strncmp (s,"suffix",6)) o->suffix = 1;
        if (n == 6 && !strncmp (s,"x86-64",6)) o->mode = 64;
        if (n == 4 && !strncmp (s,"i386",4)) o->mode = 32;
        if (n == 5 && !strncmp (s,"i8086",5)) o->mode = 16;
        s += n;
        if (*s) s++;
    }
}

static int
objdump_run (int argc, char **argv)
{
    Options opts = { .stop=~0ULL, .width=7, .raw=-1 }, *o = &opts;
    bos_getopt g;
    bos_getopt_init (&g,"objdump","ab:CdDE:efFgGhHiI:j:lLm:M:pP:rRsStTU:VwW::xzZ",options,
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
            case 'C':
                if (s && !strcmp (s,"none")) o->opt['C'] = 0;
                if (s && !one_of (s,"none auto gnu-v3 java gnat dlang rust")) {
                    fprintf (stderr,"objdump: unknown demangling style `%s'\n",s);
                    return 1;
                }
                break;
            case 'U':
                o->opt['U'] = !strcmp (s,"hex") ? 'x' : *s;
                if (!one_of (s,"d l i x e h default locale invalid hex escape highlight")) {
                    fprintf (stderr,"objdump: invalid argument to -U/--unicode: %s\n",s);
                    return 1;
                }
                break;
            case 'E':
                if (!one_of (s,"big little B L b l")) {
                    if (g.longname) fprintf (stderr,"objdump: unrecognized --endian type `%s'\n",s);
                    else fprintf (stderr,"objdump: unrecognized -E option\n");
                    objdump_usage (stderr);
                    return 1;
                }
                break;
            case OD_START: case OD_STOP: case OD_ADJUST: {
                char *end;
                Addr n = strtoull (s,&end,0);
                if (*end || end == s) {
                    fprintf (stderr,"objdump: --%s: bad number: %s\n",g.longname,s);
                    return 1;
                }
                if (c == OD_ADJUST) o->adjust = n;
                else if (c == OD_START) o->start = n, have_start = 1;
                else o->stop = n, have_stop = 1;
                if (have_start && have_stop && o->start >= o->stop) {
                    fprintf (stderr,"objdump: error: the %s\n",c == OD_START ?
                        "start address should be before the end address":"stop address should be after the start address");
                    return 1;
                }
                break;
            }
            case OD_WIDTH:
                o->custom_width = 1;
                o->width = atoi (s);
                if (o->width < 1 || o->width > 49) {
                    fprintf (stderr,"objdump: error: instruction width must be in the range 1 to 49\n");
                    return 1;
                }
                break;
            case OD_STRIP:
                if (atoi (s) < 0) {
                    fprintf (stderr,"objdump: error: prefix strip must be non-negative\n");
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
                    fprintf (stderr,"objdump: unrecognized argument to --%s\n",c == OD_JUMPS ? "visualize-option":"disassembler-color");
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
            fprintf (stderr,"objdump: section '%s' mentioned in a -j option, but not found in any input file\n",o->sections[i]);
        o->error = 1;
    }
    bos_getopt_free (&g);
    free (o->sections);
    return o->error;
}

static void
objdump_main (int argc, char **argv)
{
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
    int relative, rip;
    Addr disp;
    char mnemonic[48], dst[160], src[160], extra[40];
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
    if (size == 1 && !rex && n >= 4 && n < 8) return high[n-4];
    return names[power (size)][n];
}

static void
regop (Insn *x, char *to, int n, int size)
{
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

static void
rmop (Insn *x, char *to, int modrm, int size, int lea)
{
    int mod = modrm >> 6, rm = modrm & 7, ext = (x->rex & 1)*8;
    if (mod == 3) { regop (x,to,rm+ext,size); return; }
    int width = x->address, scale = 1, count = mod == 1 ? 1 : mod == 2 ? (width == 2 ? 2 : 4) : 0;
    const char *base = NULL, *index = NULL;
    if (width == 2) {
        static const char *const bases[] = {"bx","bx","bp","bp","si","di","bp","bx"};
        base = bases[rm];
        if (rm < 4) index = rm & 1 ? "di":"si";
        if (rm == 6 && !mod) base = NULL, count = 2;
    } else if (rm == 4) {
        int sib = take (x,1), id = ((sib >> 3) & 7) + (x->rex & 2)*4;
        scale = 1 << (sib >> 6);
        if ((sib & 7) == 5 && !mod) count = 4;
        else base = regname ((sib & 7)+ext,width,1);
        if (id != 4) index = regname (id,width,1);
        else if (scale != 1 || (base && (sib & 7) != 4)) index = width == 8 ? "riz":"eiz";
    } else if (!mod && rm == 5) {
        count = 4;
        if (x->mode == 64) base = width == 8 ? "rip":"eip", x->rip = 1;
    } else base = regname (rm+ext,width,1);

    Addr disp = take (x,count);
    if (count && (base || index || width == 8)) disp = extend (disp,count);
    if (x->rip) x->disp = disp;
    char off[32] = "", idx[32] = "";
    int negative = !(x->intel && x->rip) && (base || index) && (disp >> 63);
    if (count) sprintf (off,"%s0x%llx",negative ? "-" : x->intel && (base || index) ? "+" : "",negative ? -disp : disp);
    const char *seg = x->seg == 0x64 ? "fs:" : x->seg == 0x65 ? "gs:" : "";
    if (x->intel) {
        const char *ptr = lea ? "" : size == 1 ? "BYTE PTR " : size == 2 ? "WORD PTR " :
            size == 4 ? "DWORD PTR " : size == 8 ? "QWORD PTR " : size == 10 ? "TBYTE PTR " : "XMMWORD PTR ";
        if (index) sprintf (idx,"%s%s*%d",base ? "+":"",index,scale);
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

/* Floating point register-stack operations and memory formats. */
static int
floating (Insn *x, int op)
{
    static const char *const arithmetic[] = {"fadd","fmul","fcom","fcomp","fsub","fsubr","fdiv","fdivr"};
    int m = take (x,1), group = (m >> 3) & 7;
    if (m < 192) {
        static const char *const memory[][8] = {
            {"fld",NULL,"fst","fstp",NULL,"fldcw",NULL,"fnstcw"},
            {"fild","fisttp","fist","fistp",NULL,"fld",NULL,"fstp"},
            {"fld","fisttp","fst","fstp",NULL,NULL,"fnsave","fnstsw"},
            {"fild","fisttp","fist","fistp",NULL,"fild",NULL,"fistp"}
        };
        int size = op < 0xdc ? 4 : 8;
        const char *mn = arithmetic[group], *ending = size == 4 ? "s":"l";
        if (op & 1) {
            mn = memory[(op-0xd9)/2][group];
            if (!mn) return 0;
            if (op == 0xdb) {
                size = group >= 5 ? 10 : 4;
                ending = size == 10 ? "t":"l";
            } else if (op == 0xdf) {
                size = group >= 5 ? 8 : 2;
                ending = size == 8 ? "ll":"s";
            } else if (group >= 5) size = 2, ending = "";
            else if (op == 0xdd && group == 1) ending = "ll";
        } else if (op == 0xda || op == 0xde) {
            size = op == 0xda ? 4 : 2;
            sprintf (x->mnemonic,"fi%s%s",mn+1,x->intel ? "" : size == 4 ? "l":"s");
        }
        if (!*x->mnemonic) sprintf (x->mnemonic,"%s%s",mn,x->intel ? "":ending);
        rmop (x,x->dst,m,size,0);
        return !x->bad;
    }
    const char *mn = NULL, *prefix = x->intel ? "" : "%";
    int reverse = 0, single = 0;
    if (op == 0xd9 && group < 2) mn = group ? "fxch":"fld", single = 1;
    else if (op == 0xdd && group <= 3) {
        static const char *const stack[] = {"ffree","fxch","fst","fstp"};
        mn = stack[group]; single = 1;
    } else if ((op == 0xdb || op == 0xdf) && (group == 5 || group == 6))
        mn = group == 5 ? "fucomi":"fcomi";
    else if (op == 0xd8 || op == 0xdc || op == 0xde) {
        reverse = op != 0xd8;
        single = group == 2 || group == 3;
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
    if (x->intel) {
        sprintf (ds,"%s PTR ds:[%s]",ptr,si);
        sprintf (es,"%s PTR es:[%s]",ptr,di);
    } else {
        sprintf (ds,"%%ds:(%%%s)",si);
        sprintf (es,"%%es:(%%%s)",di);
    }
    if (op == 0x6c || op == 0x6e) {
        const char *seg = x->seg == 0x65 ? "gs " : x->seg == 0x64 ? "fs " : "";
        sprintf (x->mnemonic,"%s%s%s",seg,x->rep ? "rep ":"",op == 0x6c ? "ins":"outs");
        if (!x->intel) x->mnemonic[strlen (x->mnemonic)] = suffix (size);
        strcpy (op == 0x6c ? x->dst:x->src,op == 0x6c ? es:ds);
        strcpy (op == 0x6c ? x->src:x->dst,x->intel ? "dx":"(%dx)");
        return;
    }
    const char *mn = op == 0xa4 ? "movs" : op == 0xa6 ? "cmps" : op == 0xaa ? "stos" : op == 0xac ? "lods":"scas";
    const char *rep = x->rep == 0xf2 ? "repnz " : !x->rep ? "" : op == 0xa6 || op == 0xae ? "repz ":"rep ";
    sprintf (x->mnemonic,"%s%s",rep,mn);
    if (!x->intel && op < 0xa8) x->mnemonic[strlen (x->mnemonic)] = suffix (size);
    if (op == 0xa4 || op == 0xaa) strcpy (x->dst,es);
    else if (op == 0xa6) strcpy (x->dst,ds);
    else regop (x,x->dst,0,size);
    if (op == 0xaa) regop (x,x->src,0,size);
    else strcpy (x->src,op == 0xa4 || op == 0xac ? ds:es);
}

static int
decode (Insn *x, Options *o)
{
    static const char *const alu[] = {"add","or","adc","sbb","and","sub","xor","cmp"};
    static const char *const cond[] = {"o","no","b","ae","e","ne","be","a","s","ns","p","np","l","ge","le","g"};
    static const char *const shifts[] = {"rol","ror","rcl","rcr","shl","shr","shl","sar"};
    static const char *const unary[] = {"test","test","not","neg","mul","imul","div","idiv"};
    int op, data16 = 0, addr = 0, use_suffix = 0, implicit = 0;
    const char *mn = NULL;
    char name[24] = "";
    do {
        op = take (x,1);
        if (x->bad) break;
        if (x->rex && (op == 0x65 || op == 0x64 || op == 0x66 || op == 0x67)) {
            x->bad = 1;
            break;
        }
        if (op == 0x66) data16++;
        else if (op == 0x67) addr = 1;
        else if (op == 0x2e || op == 0x3e || op == 0x64 || op == 0x65) x->seg = op;
        else if (op == 0xf3 || op == 0xf2) x->rep = op;
        else if (op == 0xf0) x->lock = 1;
        else if (x->mode == 64 && (op & 0xf0) == 0x40) x->rex = op;
        else break;
    } while (1);
    int w = x->rex & 8 ? 8 : ((x->mode == 16) != !!data16) ? 2 : 4;
    int stack = w == 2 ? 2 : x->mode == 64 ? 8 : w;
    x->address = addr ? (x->mode == 32 ? 2 : 4) : x->mode/8;
    int r = (op & 7)+8*(x->rex & 1), two = op == 0x0f;
    if (two) op = take (x,1);
    int branch = two ? (op >> 4) == 8 : (op >> 4) == 7 || op == 0xe8 || op == 0xe9 || op == 0xeb || (op & 0xfc) == 0xe0;
    if (!two && !x->bad && op >= 0xd8 && op <= 0xdf) {
        if (floating (x,op)) return x->n;
        x->bad = 1;
    }
    if (!two && !x->bad && ((op >= 0xa4 && op <= 0xaf && (op & 0xfe) != 0xa8) || (op & 0xfc) == 0x6c)) {
        string_op (x,op & 0xfe,op & 1 ? w : 1);
        return x->n;
    }
    if (branch) {
        int n = two || op == 0xe8 || op == 0xe9 ? (w == 2 ? 2 : 4) : 1;
        x->relative = 1;
        x->disp = extend (take (x,n),n);
        if (op == 0xe8) mn = "call";
        else if (op == 0xe9 || op == 0xeb) mn = "jmp";
        else if (op >= 0xe0) mn = op == 0xe0 ? "loopne" : op == 0xe1 ? "loope" : op == 0xe2 ? "loop" : x->mode == 64 ? "jrcxz":"jecxz";
        else sprintf (name,"j%s",cond[op & 15]), mn = name;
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
        if (!r && !data16) mn = x->rep == 0xf3 ? "pause" : "nop", x->rep = 0;
        else {
            mn = "xchg"; use_suffix = 1;
            regop (x,x->dst,r,w);
            regop (x,x->src,0,w);
        }
    } else if (two && op >= 0xc8 && op <= 0xcf) {
        mn = "bswap";
        regop (x,x->dst,(op & 7)+8*(x->rex & 1),w);
    } else {
        switch (op + 256*two) {
            case 0x06: case 0x07: case 0x0e: case 0x16: case 0x17: case 0x1e: case 0x1f:
                if (x->mode == 64) mn = "(bad)";
                else {
                    static const char *const seg[] = {"es","cs","ss","ds"};
                    mn = op & 1 ? "pop":"push";
                    sprintf (x->dst,"%s%s",x->intel ? "":"%",seg[op >> 3]);
                }
                break;
            case 0x68: case 0x6a:
                mn = "push"; w = stack; use_suffix = 1;
                immediate (x,x->dst,op == 0x6a ? 1 : w == 2 ? 2 : 4,w);
                break;
            case 0x98: mn = x->intel ? (w == 8 ? "cdqe":"cwde") : (w == 8 ? "cltq":"cwtl"); break;
            case 0x99: mn = x->intel ? (w == 8 ? "cqo":"cdq") : (w == 8 ? "cqto":"cltd"); break;
            case 0x9c: mn = "pushf"; break;
            case 0x9d: mn = "popf"; break;
            case 0xc2: immediate (x,x->dst,2,2); /* fall through */
            case 0xc3: mn = "ret"; use_suffix = 1; w = stack; break;
            case 0xc9: mn = "leave"; break;
            case 0xcb: mn = "lret"; break;
            case 0xcc: mn = "int3"; break;
            case 0xcd: mn = "int"; immediate (x,x->dst,1,1); break;
            case 0xec: mn = "in"; strcpy (x->src,x->intel ? "dx":"(%dx)"); regop (x,x->dst,0,1); break;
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
                    x->rep = 0;
                }
                break;
            case 0x131: mn = "rdtsc"; break;
            case 0x134: mn = "sysenter"; break;
            case 0x1a2: mn = "cpuid"; break;
        }
    }
    if (!mn) {
        int m = take (x,1), group = (m >> 3) & 7, reg = group+2*(x->rex & 4);
        int reverse = 0, pair = 0, imm = 0, rw = w, indirect = 0;
        use_suffix = 1;
        if (!two) {
            if (op < 0x40 && (op & 7) < 4) {
                mn = alu[op >> 3]; pair = 1; reverse = op & 2;
                if (!(op & 1)) w = 1;
            } else if (op >= 0x84 && op <= 0x8d && op != 0x8c) {
                mn = op < 0x86 ? "test" : op < 0x88 ? "xchg" : op == 0x8d ? "lea" : "mov";
                pair = 1; reverse = op >= 0x8a;
                if (!(op & 1)) w = 1;
            } else if (op == 0x63 && x->mode == 64) {
                mn = x->intel ? "movsxd" : "movslq"; w = 4; pair = reverse = 1; use_suffix = 0;
            } else if (op == 0x69 || op == 0x6b) {
                mn = "imul"; pair = reverse = 1;
                imm = op == 0x6b ? 1 : w == 2 ? 2 : 4;
            } else if (op == 0x80 || op == 0x81 || op == 0x83 || op == 0xc6 || op == 0xc7) {
                mn = op >= 0xc6 ? "mov" : alu[group];
                if (!(op & 1)) w = 1;
                imm = op == 0x83 ? 1 : w == 8 ? 4 : w;
            } else if (op == 0xfe || op == 0xff || op == 0x8f) {
                if (op == 0xfe) w = 1;
                if (op == 0x8f) mn = "pop", w = stack;
                else if (group < 2) mn = group ? "dec":"inc";
                else if (group == 2 || group == 4) mn = group == 2 ? "call":"jmp", indirect = 1, w = stack;
                else if (group == 6) mn = "push", w = stack;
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
            if (op != 0x63) rw = w;
        } else {
            pair = reverse = 1;
            if (op == 0x1f || op == 0x1e) mn = "nop", reverse = pair = 0;
            else if (op == 0xff || op == 0xb9) mn = op == 0xff ? "ud0":"ud1";
            else if (op == 0xaf) mn = "imul";
            else if (op == 0xbc || op == 0xbd) mn = op == 0xbc ? "bsf":"bsr";
            else if (op == 0xa3 || op == 0xab || op == 0xb3 || op == 0xbb || (op == 0xba && group >= 4)) {
                static const char *const bit[] = {"bt","bts","btr","btc"};
                mn = bit[op == 0xba ? group-4 : (op-0xa3)/8];
                reverse = 0;
                if (op == 0xba) pair = 0, imm = 1;
            } else if ((op == 0x6e || op == 0x7e) && data16) {
                rw = 16; w = x->rex & 8 ? 8 : 4;
                mn = w == 8 ? "movq":"movd";
                reverse = op == 0x6e;
                use_suffix = 0;
            } else if ((op == 0x7e && x->rep == 0xf3) || (data16 && op == 0xd6)) {
                mn = "movq";
                w = m >= 192 ? 16 : 8;
                rw = 16; reverse = op == 0x7e;
                x->rep = use_suffix = 0;
            } else if ((data16 && (op == 0x76 || op == 0xdb || op == 0xd4)) || (op == 0x12 && m >= 192)) {
                mn = op == 0x76 ? "pcmpeqd" : op == 0xdb ? "pand" : op == 0xd4 ? "paddq":"movhlps";
                w = rw = 16;
                use_suffix = 0;
            } else if (data16 && (op == 0x6c || op == 0x62 || op == 0xeb || op == 0x73 || op == 0xc6)) {
                mn = op == 0x6c ? "punpcklqdq" : op == 0x62 ? "punpckldq" :
                     op == 0xeb ? "por" : op == 0x73 ? (group == 3 ? "psrldq":"pslldq") : "shufpd";
                w = rw = 16;
                if (op == 0x73) pair = reverse = 0;
                if (op == 0x73 || op == 0xc6) imm = 1;
                use_suffix = 0;
            } else if (op == 0x16 || op == 0x2f || (x->rep && (op == 0x10 || op == 0x11 ||
                       op == 0x2a || op == 0x2c || op == 0x58 || op == 0x59 || op == 0x5c || op == 0x5e))) {
                int scalar = x->rep == 0xf2 || data16 ? 8 : 4;
                w = m >= 192 ? 16 : scalar;
                rw = 16;
                if (op == 0x16) mn = "movhps", w = 8;
                else if (op == 0x2f) mn = data16 ? "comisd":"comiss";
                else {
                    const char *stem = op == 0x2a ? "cvtsi2" : op == 0x2c ? "cvtt" : op == 0x58 ? "add" :
                        op == 0x59 ? "mul" : op == 0x5c ? "sub" : op == 0x5e ? "div":"mov";
                    if (op == 0x2a) w = x->rex & 8 ? 8 : 4;
                    if (op == 0x2c) rw = x->rex & 8 ? 8 : 4;
                    sprintf (name,"%ss%c%s",stem,scalar == 8 ? 'd':'s',op == 0x2c ? "2si":"");
                    mn = name;
                    reverse = op != 0x11;
                }
                use_suffix = x->rep = 0;
            } else if ((op >> 4) == 4) sprintf (name,"cmov%s",cond[op & 15]), mn = name;
            else if ((op >> 4) == 9) {
                sprintf (name,"set%s",cond[op & 15]); mn = name;
                w = 1; reverse = pair = use_suffix = 0;
            } else if ((op & 0xf6) == 0xb6) {
                w = (op & 1) ? 2 : 1;
                if (x->intel) mn = op & 8 ? "movsx":"movzx";
                else sprintf (name,"mov%c%c%c",op & 8 ? 's':'z',suffix (w),suffix (rw)), mn = name;
                use_suffix = 0;
            } else if (op == 0x10 || op == 0x11 || op == 0x28 || op == 0x29 || op == 0x57 ||
                       (data16 && (op == 0xef || op == 0x6f || op == 0x7f)) ||
                       (x->rep == 0xf3 && (op == 0x6f || op == 0x7f))) {
                mn = op == 0xef ? "pxor" : op == 0x57 ? (data16 ? "xorpd":"xorps") :
                     op >= 0x6f ? (data16 ? "movdqa":"movdqu") :
                     op >= 0x28 ? (data16 ? "movapd":"movaps") : (data16 ? "movupd":"movups");
                reverse = op != 0x11 && op != 0x29 && op != 0x7f;
                w = rw = 16; use_suffix = x->rep = 0;
            }
        }
        if (mn) {
            char *rm = reverse ? x->src:x->dst;
            if (indirect && !x->intel) *rm++ = '*';
            rmop (x,rm,m,w,!strcmp (mn,"lea"));
            if (pair) regop (x,reverse ? x->dst:x->src,reg,rw);
            if (imm) immediate (x,pair ? x->extra:x->src,imm,op == 0x83 || op == 0x6b || imm == 4 ? w : imm);
            implicit = !pair && m < 192 && !indirect && strcmp (mn,"push") && strcmp (mn,"pop");
        }
    }
    if (!mn || x->bad) {
        x->relative = x->rip = x->dst[0] = x->src[0] = x->extra[0] = 0;
        int byte = x->bytes[0];
        if (x->mode == 64 && (byte >> 4) == 4)
            sprintf (x->mnemonic,"rex%s%s%s%s%s",byte & 15 ? ".":"",byte & 8 ? "W":"",byte & 4 ? "R":"",byte & 2 ? "X":"",byte & 1 ? "B":"");
        else if (byte == 0x64) strcpy (x->mnemonic,"fs");
        else if (byte == 0x65) strcpy (x->mnemonic,"gs");
        else if (!byte) strcpy (x->mnemonic,".byte 0");
        else if (byte == 0x66) strcpy (x->mnemonic,"data16");
        else if (byte == 0xf3) strcpy (x->mnemonic,"repz");
        else if (byte == 0xf2) strcpy (x->mnemonic,"repnz");
        else if (byte == 0x2e) strcpy (x->mnemonic,"cs");
        else sprintf (x->mnemonic,".byte 0x%x",byte);
        return 1;
    }
    char end[2] = {0};
    if (!strcmp (mn,"call") || !strcmp (mn,"leave") || (branch && op == 0xe9)) use_suffix = 1, w = stack;
    if (!x->intel && use_suffix && (o->suffix || implicit)) end[0] = suffix (w);
    snprintf (x->mnemonic,sizeof x->mnemonic,"%s%s%s%s%s%s",x->lock ? "lock ":"",
              x->rep == 0xf3 ? "repz " : x->rep ? "repnz ":"",data16 > 1 ? "data16 ":"",
              x->seg == 0x2e ? "cs " : x->seg == 0x3e ? "notrack ":"",mn,end);
    return x->n;
}

/* Ordinary labels, exact dynamic relocation targets, and names of stubs
   synthesized from jumps through the global offset table. */
typedef struct {
    Symbol y;
    int plt, exact;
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
    l->items[l->count++] = item;
    return 1;
}

static int
compare_label (const void *a, const void *b)
{
    const Label *x = a, *y = b;
    if (x->y.value != y->y.value) return x->y.value < y->y.value ? -1 : 1;
    if (x->exact != y->exact) return y->exact-x->exact;
    if (x->y.bind != y->y.bind) return (int)x->y.bind-(int)y->y.bind;
    return strcmp (x->y.name,y->y.name);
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
        if (!y.index || y.index >= b->elf.count || y.type == STT_SECTION || y.type == STT_FILE || !*y.name) continue;
        if (!add_label (l,(Label){ .y=y })) return 0;
    }
    if (!b->dyn) goto sort;
    for (size_t i = 1; i < b->elf.count; i++) {
        Section *r = &b->elf.sections[i];
        if ((r->type != SHT_REL && r->type != SHT_RELA) || r->link != b->dyn || !valid (b,r)) continue;
        int step = relstep (b,r);
        for (size_t j = 0; j+step <= r->size; j += step) {
            Addr info = num (b,r->offset+j+b->w,b->w);
            unsigned index = info >> (b->w == 8 ? 32 : 8);
            if (!index) continue;
            Symbol y = symbol (b,b->dyn,index);
            Addr definition = y.value;
            y.value = num (b,r->offset+j,b->w)+b->o->adjust;
            if (!add_label (l,(Label){ .y=y, .exact=1, .definition=definition })) return 0;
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
            if (num (b,p,2) != 0x25ff) continue;
            Addr addr = s->addr+j+b->o->adjust;
            Addr target = num (b,p+2,4);
            if (b->w == 8) target = addr+6+extend (target,4);
            sorted.items = l->items;
            size_t k = lower_label (&sorted,target);
            if (k >= sorted.count || sorted.items[k].y.value != target) continue;
            Symbol y = sorted.items[k].y;
            y.index = i;
            y.value = addr;
            y.type = STT_FUNC;
            y.version = NULL;
            if (!add_label (l,(Label){ .y=y, .plt=1 })) return 0;
        }
    }
sort:
    if (l->count) qsort (l->items,l->count,sizeof (Label),compare_label);
    return 1;
}

static Label *
lookup (Labels *l, size_t section, Addr addr, int heading)
{
    size_t k = lower_label (l,addr);
    for (size_t i = k; i < l->count && l->items[i].y.value == addr; i++) {
        Label *p = &l->items[i];
        if (p->exact && !heading) {
            size_t j = k;
            while (j && l->items[j-1].exact) j--;
            if (!p->y.index && j && l->items[j-1].y.index == section) return &l->items[j-1];
            return p;
        }
        if (!p->exact && p->y.index == section) return p;
        if (!heading && !l->relocatable && p->y.bind == STB_GLOBAL && p->y.type != STT_NOTYPE) return p;
    }
    if (!heading && !l->relocatable && k < l->count && l->items[k].y.value == addr) return &l->items[k];
    for (size_t i = k; i > 0; ) {
        Label *p = &l->items[--i];
        if (!p->exact && (p->y.index == section || (!heading && !l->relocatable))) return p;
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
    if (b->binary && (!heading || o->prefix)) {
        if (!o->noaddr) printf ("0x%0*llx",full ? width : 0,addr);
        if (o->opt['F']) printf (" (File Offset: 0x%llx)",addr-o->adjust);
        return;
    }
    Label *p = lookup (l,section,addr,heading);
    if (!o->noaddr) printf ("%0*llx ",full ? width : 0,addr);
    putchar ('<');
    print_name (o,p ? p->y.name:s->name);
    if (p && p->plt) printf ("@plt");
    else if (p && p->y.version) printf ("%s%s",p->exact || p->y.hidden ? "@":"@@",p->y.version);
    Addr base = p ? p->y.value : s->addr+o->adjust;
    if (p && p->exact && p->definition) base = p->definition;
    if (addr != base) printf ("%c0x%llx",addr < base ? '-':'+',addr < base ? base-addr : addr-base);
    putchar ('>');
    if (o->opt['F']) printf (" (File Offset: 0x%llx)",addr-s->addr-o->adjust+s->offset);
}

static void
asm_text (Object *b, Labels *l, size_t section, Insn *x, Addr next, int width)
{
    int operands = x->relative || x->dst[0];
    printf ("%s",x->mnemonic);
    if (operands) printf ("%*s",(int)strlen (x->mnemonic) < 7 ? 7-(int)strlen (x->mnemonic) : 1,"");
    if (x->relative || x->rip) {
        Addr target = next+x->disp;
        if (x->mode == 32) target &= 0xffffffff;
        if (x->relative) print_address (b,l,section,target,0,width);
    }
    if (x->intel) {
        fputs (x->dst,stdout);
        if (*x->src) printf (",%s",x->src);
        if (*x->extra) printf (",%s",x->extra);
    } else {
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
            if (p->y.value == addr && !p->exact && p->y.index == section) here = p;
        }
        if (here) as_data = !o->opt['D'] && here->y.type == STT_OBJECT;
        if (o->symbol && here) {
            if (active && here->y.type == STT_FUNC) break;
            char decoded[1024];
            if (!strcmp (cpp_name (o,here->y.name,decoded),o->symbol)) {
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
            printf ("%s():\n",here->y.name);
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
            fprintf (stderr,"objdump: can't use supplied machine %s\n",o->machine);
            o->error = 1;
        }
    }
    if (!mode) {
        fflush (stdout);
        fprintf (stderr,"objdump: can't disassemble for architecture %s\n\n",b->arch);
        o->error = 1;
        return;
    }
    Labels labels = {0};
    if (!collect_labels (b,&labels)) o->error = 1;
    else for (size_t i = 1; i < b->elf.count; i++)
        code_section (b,&labels,i,o->mode ? o->mode : mode,intel);
    free (labels.items);
}
