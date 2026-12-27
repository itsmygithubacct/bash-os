/* SPDX-License-Identifier: MIT */
/* Inspect ELF objects and archives. Layout based on elf(5) and the
   output of Debian readelf 2.44. */
#include <config.h>
#include <stdarg.h>
#include <zlib.h>
#include <zstd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "demangle.h"
#include "run-apart.h"
#include "stdout-block.h"
#include "elf-read.h"
#include "readelf-names.h"

static cf_parser cpp_parser;
static struct cf_options cpp_options = CF_DEFAULT;

typedef unsigned long long U;
typedef struct er_section Sec;
static struct er_file elf;
static int w, base, unicode_mode;
static unsigned char opt[256];
static U ph, sh, entry, phnum, phstep, shstep;
static const char *kind, *machine;
static int object(const unsigned char *, size_t);
static int inspect(const char *);
static void usage(FILE *out)
{
    fputs("Usage: readelf <option(s)> elf-file(s)\n"
          "Inspect an ELF object or members of an archive.\n"
          "  -a --all             Combine standard reports\n"
          "  -e --headers         Combine -h, -l and -S\n"
          "  -h --file-header     Identification and layout\n"
          "  -l --segments        Program headers and section mapping\n"
          "  -S --sections        Section table (-t for details, -g for groups)\n"
          "  -s --symbols         List symbols (--dyn-syms for dynamic only)\n"
          "     --lto-syms        GCC link-time optimization symbols\n"
          "  -X --extra-sym-info  Include section names in symbol listings\n"
          "  -C --demangle        Decode common C++ names\n"
          "  -U --unicode=MODE    Choose default, locale, escape, hex, highlight or invalid\n"
          "     --sym-base=BASE   Show sizes in base 8, 10, 16 or automatic (0)\n"
          "  -D --use-dynamic     Select dynamic symbols and relocations\n"
          "  -r --relocs          Relocation records\n"
          "  -d --dynamic         Loader metadata\n"
          "  -V --version-info    Symbol version tables\n"
          "  -n --notes           Object notes\n"
          "  -I --histogram       Hash bucket statistics\n"
          "  -c --archive-index   Symbols indexed by archive member\n"
          "  -x --hex-dump=SEC    Section bytes and ASCII\n"
          "  -p --string-dump=SEC Strings in a section\n"
          "  -R --relocated-dump=SEC  Bytes after relocation\n"
          "  -j --display-section=SEC  Choose a report by section type\n"
          "  -z --decompress      Expand zlib and Zstandard data before dumping\n"
          "  -L --lint            Check the object while reading it\n"
          "  -w --debug-dump      Decode supported DWARF records\n"
          "     -wi info, -wa abbreviations, -wr ranges, -ws strings, -wk links\n"
          "     -wl line program, -wL line table, -wf frames, -wF frame rules\n"
          "  -T --silent-truncation  Omit the marker on shortened names\n"
          "  -W --wide            Print full names and wider rows\n"
          "  -H --help            Show this summary\n"
          "  -v --version         Identify the implementation\n", out);
}

enum { DYN=1, LTO, BASE, NOX, SKIP, DEPTH, START, CTF, SFRAME, NOC, LIMIT, UNLIMIT, SECTIONS, LINT_ALL };
struct request { const char *name; int action; };
static struct request *requests;
static int nr, many;
static unsigned char debug_opts[256];
static void debug_sections(void);

static int debug_option(const char *arg,int longform)
{
    static const struct { const char *name; char code; } map[]={
        {"abbrev",'a'},{"info",'i'},{"str",'s'},{"aranges",'r'},{"decodedline",'L'},{"rawline",'l'},
        {"frames",'f'},{"frames-interp",'F'},{"links",'k'},{"follow-links",'K'},{"no-follow-links",'N'},
        {"addr",'A'},{"cu_index",'c'},{"gdb_index",'g'},{"loc",'o'},{"macro",'m'},{"pubnames",'p'},
        {"pubtypes",'t'},{"Ranges",'R'},{"str-offsets",'O'},{"trace_abbrev",'u'},{"trace_aranges",'T'},
        {"trace_info",'U'},{NULL,0}
    };
    if (!arg) arg="aisrlfk",longform=0,debug_opts[0]=1;
    int active=0;
    while (*arg) {
        size_t len=longform?strcspn(arg,","):1;
        int code=0;
        for (int i=0;map[i].name;i++)
            if (longform?(strlen(map[i].name)==len && !strncmp(arg,map[i].name,len)):map[i].code==*arg)
                code=map[i].code;
        if (!code) {
            if (longform) fprintf(stderr,"readelf: Warning: Unrecognized debug option '%.*s'\n",(int)len,arg);
            else fprintf(stderr,"readelf: Warning: Unrecognized debug letter option '%c'\n",*arg);
        } else {
            debug_opts[code]=1;
            if (code!='N') active=1;
        }
        arg+=len;
        if (longform && *arg) arg++;
    }
    return active;
}

/* Build a word list in the isolated command process. Response files are
   tokenized as data only, with quote and backslash handling. */
struct arguments {
    WORD_LIST *head,**tail;
    size_t count,bytes;
};
static int add_argument(struct arguments *args,char *word,unsigned depth)
{
    struct stat st;
    if (word[0]=='@' && !stat(word+1,&st) && S_ISREG(st.st_mode)) {
        if (depth>=16 || st.st_size<0 || (U)st.st_size>16777216-args->bytes) {
            fprintf(stderr,"readelf: Error: response file limit exceeded\n");
            return 0;
        }
        FILE *in=fopen(word+1,"r");
        if (in) {
            args->bytes+=st.st_size;
            char *data=malloc(st.st_size+1);
            if (!data) { fclose(in); return 0; }
            size_t size=fread(data,1,st.st_size,in);
            fclose(in);
            data[size]=0;
            char *p=data;
            while (*p) {
                p+=strspn(p," \t\n\r\f\v");
                if (!*p) break;
                char *token=p,*dst=p,quote=0;
                while (*p) {
                    char ch=*p++;
                    if (!quote && strchr(" \t\n\r\f\v",ch)) break;
                    if (ch=='\\' && *p) ch=*p++;
                    else if (ch==quote) { quote=0; continue; }
                    else if (!quote && (ch=='"' || ch=='\'')) { quote=ch; continue; }
                    *dst++=ch;
                }
                *dst=0;
                if (!add_argument(args,token,depth+1)) return 0;
            }
            return 1;
        }
    }
    if (++args->count>262144) return 0;
    WORD_LIST *node=calloc(1,sizeof *node);
    if (!node || !(node->word=calloc(1,sizeof *node->word))) return 0;
    node->word->word=word;
    *args->tail=node;
    args->tail=&node->next;
    return 1;
}

static U dwarf_start,dwarf_depth=~0ULL;
static int one_of(const char *arg,const char *set)
{
    size_t n=strlen(arg);
    while (*set) {
        size_t size=strcspn(set," ");
        if (size==n && !memcmp(arg,set,n)) return 1;
        set+=size;
        if (*set) set++;
    }
    return 0;
}

static void run(int argc, char **argv)
{
    static const struct bos_longopt longs[] = {
        { "all", BOS_NO_ARG, 'a' },
        { "file-header", BOS_NO_ARG, 'h' },
        { "program-headers", BOS_NO_ARG, 'l' },
        { "segments", BOS_NO_ARG, 'l' },
        { "section-groups", BOS_NO_ARG, 'g' },
        { "section-headers", BOS_NO_ARG, 'S' },
        { "sections", BOS_NO_ARG, SECTIONS },
        { "section-details", BOS_NO_ARG, 't' },
        { "headers", BOS_NO_ARG, 'e' },
        { "symbols", BOS_NO_ARG, 's' },
        { "syms", BOS_NO_ARG, 's' },
        { "dyn-syms", BOS_NO_ARG, DYN },
        { "lto-syms", BOS_NO_ARG, LTO },
        { "sym-base", BOS_REQ_ARG, BASE },
        { "demangle", BOS_OPT_ARG, 'C' },
        { "no-demangle", BOS_NO_ARG, NOC },
        { "recurse-limit", BOS_NO_ARG, LIMIT },
        { "recursion-limit", BOS_NO_ARG, LIMIT },
        { "no-recurse-limit", BOS_NO_ARG, UNLIMIT },
        { "no-recursion-limit", BOS_NO_ARG, UNLIMIT },
        { "unicode", BOS_REQ_ARG, 'U' },
        { "extra-sym-info", BOS_NO_ARG, 'X' },
        { "no-extra-sym-info", BOS_NO_ARG, NOX },
        { "notes", BOS_NO_ARG, 'n' },
        { "relocs", BOS_NO_ARG, 'r' },
        { "unwind", BOS_NO_ARG, 'u' },
        { "dynamic", BOS_NO_ARG, 'd' },
        { "version-info", BOS_NO_ARG, 'V' },
        { "arch-specific", BOS_NO_ARG, 'A' },
        { "archive-index", BOS_NO_ARG, 'c' },
        { "use-dynamic", BOS_NO_ARG, 'D' },
        { "lint", BOS_NO_ARG, 'L' },
        { "enable-checks", BOS_NO_ARG, 'L' },
        { "hex-dump", BOS_REQ_ARG, 'x' },
        { "string-dump", BOS_REQ_ARG, 'p' },
        { "relocated-dump", BOS_REQ_ARG, 'R' },
        { "display-section", BOS_REQ_ARG, 'j' },
        { "decompress", BOS_NO_ARG, 'z' },
        { "debug-dump", BOS_OPT_ARG, 'w' },
        { "process-links", BOS_NO_ARG, 'P' },
        { "dwarf-depth", BOS_REQ_ARG, DEPTH },
        { "dwarf-start", BOS_REQ_ARG, START },
        { "ctf", BOS_REQ_ARG, CTF },
        { "ctf-parent", BOS_REQ_ARG, SKIP },
        { "ctf-symbols", BOS_REQ_ARG, SKIP },
        { "ctf-strings", BOS_REQ_ARG, SKIP },
        { "sframe", BOS_OPT_ARG, SFRAME },
        { "histogram", BOS_NO_ARG, 'I' },
        { "wide", BOS_NO_ARG, 'W' },
        { "silent-truncation", BOS_NO_ARG, 'T' },
        { "help", BOS_NO_ARG, 'H' },
        { "version", BOS_NO_ARG, 'v' },
        { NULL, 0, 0 }
    };
    bos_pipe_as_given();
    bos_stdout_block("readelf");
    struct arguments args={0};
    args.tail=&args.head;
    for (int i=1;i<argc;i++) if (!add_argument(&args,argv[i],0)) _exit(1);
    requests=calloc(args.count+1,sizeof *requests);
    if (!requests) _exit(1);
    bos_getopt g;
    bos_getopt_init(&g,"readelf","ahlSgtesCU:XnrudVAcDLx:p:R:j:zw::PIWTHv",longs,args.head);
    g.no_hint=1;
    int c, action=0, rc=0;
    while ((c=bos_getopt_next(&g))!=-1) {
        if (c==LIMIT || c==UNLIMIT) { cpp_options.limit=c==LIMIT; continue; }
        if (c==SECTIONS) c='S';
        if (c=='H') { usage(stdout); return; }
        if (c=='v') { puts("readelf (bash-os)"); return; }
        if (c=='?') goto bad;
        if (c==CTF || c==SFRAME) requests[nr++]=(struct request){g.optarg?g.optarg:".sframe",'j'};
        if (c=='w' && !debug_option(g.optarg,g.longname!=NULL)) continue;
        if (c==BASE) base=strtol(g.optarg,NULL,10);
        if (c==DEPTH) dwarf_depth=strtoull(g.optarg,NULL,0);
        if (c==START) dwarf_start=strtoull(g.optarg,NULL,0);
        if (c=='U' && !one_of(g.optarg,"default locale escape hex highlight invalid d l e x h i"))
            fprintf(stderr,"readelf: Error: invalid argument to -U/--unicode: %s",g.optarg);
        if (c=='C' && !cf_style(&cpp_options,g.optarg)) {
            fprintf(stderr,"readelf: Error: unknown demangling style `%s'",g.optarg);
            fflush(stderr);
        }
        if (c=='U') unicode_mode=!strcmp(g.optarg,"hex")?'x':*g.optarg;
        if (c==NOC || (c=='C' && cpp_options.style==CF_NONE)) {
            opt['C']=0;
            continue;
        }
        if (c==NOX) opt['X']=0;
        if (c=='a' || c=='e')
            for (const char *p=c=='a'?"hlSgsrnudVAI":"hlS"; *p; p++) opt[(int)*p]=1;
        if (c=='t') opt['S']=1;
        if (strchr("xpRj",c)) requests[nr++]=(struct request){g.optarg,c};
        if (strchr("aehlSgtsnrudVAcLxpRjwI",c) || c==DYN || c==LTO || c==CTF || c==SFRAME) action|=c=='L'?1:2;
        opt[c]=1;
    }
    if (!action) goto bad;
    if (action==1 && opt['L']) {
        opt[LINT_ALL]=1;
        debug_opts['k']=1;
        for (const char *p="hlSgsrnudVAI";*p;p++) opt[(int)*p]=1;
    }
    if (!g.noperands) { fprintf(stderr,"readelf: Warning: Nothing to do.\n"); goto bad; }
    many=g.noperands>1;
    for (int i=0;i<g.noperands;i++) rc |= inspect(g.operands[i]);
    fflush(stderr);
    fflush(stdout);
    _exit(rc);
bad:
    usage(stderr);
    fflush(stderr);
    _exit(1);
}
int readelf_builtin(WORD_LIST *list) { return bos_run_apart(list,run); }
char *readelf_doc[] = { "Inspect ELF files and archives. Use readelf -H for options.", NULL };
struct builtin readelf_struct = {
    "readelf", readelf_builtin, BUILTIN_ENABLED, readelf_doc, "readelf [OPTION]... FILE...", 0
};

static U num(U at,int width) { return at>elf.size ? 0 : er_number(&elf,at,width); }
static int fits(U at,U len) { return at<=elf.size && len<=elf.size-at; }
static int valid(Sec *s) { return s && s->type!=SHT_NOBITS && fits(s->offset,s->size); }
static Sec *section(U i) { return i<elf.count ? elf.sections+i : NULL; }
static Sec *find_type(unsigned type)
{
    for (size_t i=1;i<elf.count;i++)
        if (section(i)->type==type) return section(i);
    return NULL;
}
static const char *plural(U n) { return n==1?"entry":"entries"; }
static void name_field(const char *s,int width,int pad)
{
    size_t n=strlen(s);
    if (n>(size_t)width && !opt['W']) {
        int dots=opt['T']?0:(width<5?width:5);
        printf("%.*s%.*s",width-dots,s,dots,"[...]");
    } else printf("%-*s",pad?width:0,s);
}
static const char *cpu(unsigned id)
{
    if (id<sizeof re_machines/sizeof *re_machines && re_machines[id]) return re_machines[id];
    if (id==0x9026) return "Alpha";
    static char buf[40];
    snprintf(buf,sizeof buf,"<unknown>: 0x%x",id);
    return buf;
}

static void machine_flags(unsigned flags)
{
    if (!flags) return;
    switch (elf.machine) {
    case 21:
        if ((flags&3)==1 || (flags&3)==2) printf(", abiv%u",flags&3);
        break;
    case 40:
        if (flags&1) printf(", relocatable executable");
        if (flags&2) printf(", has entry point");
        if (flags>>24) printf(", Version%u EABI",flags>>24);
        else printf(", GNU EABI");
        if (flags&0x200) printf(", soft-float ABI");
        if (flags&0x400) printf(", hard-float ABI");
        break;
    case 243: {
        static const char *const abi[]={"soft","single","double","quad"};
        if (flags&1) printf(", RVC");
        if (flags&8) printf(", RVE");
        if (flags&16) printf(", TSO");
        printf(", %s-float ABI",abi[(flags>>1)&3]);
        break;
    }
    case 258:
        if ((flags&7)==3) printf(", DOUBLE-FLOAT");
        if ((flags&7)==2) printf(", SINGLE-FLOAT");
        if ((flags&7)==1) printf(", SOFT-FLOAT");
        if (flags&64) printf(", OBJ-v1");
        break;
    case 8: {
        static const char *const arch[]={"mips1","mips2","mips3","mips4","mips5","mips32","mips64",
                                        "mips32r2","mips64r2","mips32r6","mips64r6"};
        if (flags&1) printf(", noreorder");
        if (flags&2) printf(", pic");
        if (flags&4) printf(", cpic");
        if (flags&32) printf(", abi2");
        if ((flags&0xf000)==0x1000) printf(", o32");
        if ((flags>>28)<11) printf(", %s",arch[flags>>28]);
        break;
    }
    }
}

static void header(void)
{
    const unsigned char *d=elf.data;
    unsigned os=d[7];
    printf("ELF Header:\n  Magic:   ");
    for (int i=0;i<16;i++) printf("%02x ",d[i]);
    putchar('\n');
#define FIELD(k,fmt,...) printf("  %-35s" fmt "\n",k ":",__VA_ARGS__)
    if (d[4]>2) FIELD("Class","<unknown: %x>",d[4]);
    else FIELD("Class","%s",d[4]==2?"ELF64":d[4]==1?"ELF32":"none");
    if (d[5]>2) FIELD("Data","<unknown: %x>",d[5]);
    else FIELD("Data","%s",d[5]==2?"2's complement, big endian":d[5]==1?"2's complement, little endian":"none");
    FIELD("Version","%d%s",d[6],d[6]==1?" (current)":d[6]?" <unknown>":"");
    if (os<sizeof re_abis/sizeof *re_abis && re_abis[os]) FIELD("OS/ABI","%s",re_abis[os]);
    else FIELD("OS/ABI","<unknown: %x>",os);
    FIELD("ABI Version","%d",d[8]);
    FIELD("Type","%s",kind);
    FIELD("Machine","%s",machine);
    FIELD("Version","0x%llx",num(20,4));
    FIELD("Entry point address","0x%llx",entry);
    FIELD("Start of program headers","%llu (bytes into file)",ph);
    FIELD("Start of section headers","%llu (bytes into file)",sh);
    int p=24+3*w;
    printf("  %-35s0x%llx","Flags:",num(p,4));
    machine_flags(num(p,4));
    putchar('\n');
    FIELD("Size of this header","%llu (bytes)",num(p+4,2));
    FIELD("Size of program headers","%llu (bytes)",phstep);
    FIELD("Number of program headers","%llu",phnum);
    FIELD("Size of section headers","%llu (bytes)",shstep);
    U count=num(p+12,2),strings=num(p+14,2);
    if (!count && sh) FIELD("Number of section headers","0 (%zu)",elf.count);
    else FIELD("Number of section headers","%llu",count);
    if (strings==SHN_XINDEX && sh && section(0))
        FIELD("Section header string table index","%llu (%u)",strings,section(0)->link);
    else FIELD("Section header string table index","%llu%s",strings,
               strings && strings>=(count?count:elf.count)?" <corrupt: out of range>":"");
#undef FIELD
}

static const char *stype(unsigned t)
{
    static const char *names[]={"NULL","PROGBITS","SYMTAB","STRTAB","RELA","HASH","DYNAMIC","NOTE","NOBITS","REL","SHLIB","DYNSYM",NULL,NULL,"INIT_ARRAY","FINI_ARRAY","PREINIT_ARRAY","GROUP","SYMTAB SECTION INDICES","RELR"};
    if (t<20 && names[t]) return names[t];
    const char *name=elf.data[EI_OSABI]==6?re_section_type(RE_SOLARIS,t):NULL;
    if (!name) name=re_section_type(elf.machine,t);
    if (name) return name;
    if ((elf.machine==20 || elf.machine==21) && t>=0x70000000 && t<0x80000000)
        return t==0x7fffffff?"ORDERED":"(null)";
    name=re_section_type(RE_GENERIC,t);
    if (name) return name;
    static char buf[40];
    if (t>=0x80000000) snprintf(buf,sizeof buf,"LOUSER+%#x",t-0x80000000);
    else if (t>=0x70000000) snprintf(buf,sizeof buf,"LOPROC+%#x",t-0x70000000);
    else if (t>=0x60000000) snprintf(buf,sizeof buf,"LOOS+%#x",t-0x60000000);
    else snprintf(buf,sizeof buf,"%08x: <unknown>",t);
    return buf;
}

static int gnu_extensions(void)
{
    return elf.data[EI_OSABI]==3 || elf.data[EI_OSABI]==9;
}

static int gnu_mbind(void)
{
    return !elf.data[EI_OSABI] || gnu_extensions();
}

static int large_sections(void)
{
    return elf.machine==62 || elf.machine==180 || elf.machine==181;
}

/* Compact output walks the bits in order. The first generic OS or
   processor marker consumes the rest of that field. The detailed report
   instead identifies all the known bits before showing residual masks. */
static void section_flags(U mask,char flags[65],int detail)
{
    static const char *const common[]={
        "WRITE","ALLOC","EXEC",NULL,"MERGE","STRINGS","INFO LINK",
        "LINK ORDER","OS NONCONF","GROUP","TLS","COMPRESSED"
    };
    const U os=0x0ff00000,proc=0xf0000000;
    const char *sep="";
    char *out=flags;
    for (unsigned bit=0;bit<64 && mask;bit++) {
        U value=1ULL<<bit;
        if (!(mask&value)) continue;
        const char *name=NULL;
        char code=0;
        if (bit<12) {
            code="WAXxMSILOGTC"[bit];
            name=common[bit];
        } else if (bit==21 && gnu_extensions()) {
            name="GNU_RETAIN"; code='R';
        } else if (bit==24 && gnu_mbind()) {
            name="GNU_MBIND"; code='D';
        } else if (bit==28) {
            if (large_sections()) code='l';
            if (elf.machine==20) { code='v'; name="VLE"; }
            if (elf.machine==40) name="ENTRYSECT";
            if (elf.machine==50) name="SHORT";
        } else if (bit==29) {
            if (elf.machine==40) { code='y'; name="ARM_PURECODE"; }
            if (elf.machine==50) name="NORECOV";
        } else if (bit==30) {
            switch (elf.machine) {
            case 2:case 3:case 6:case 11:case 18:case 43:case 62:case 180:case 181:
                name="ORDERED"; break;
            }
        } else if (bit==31) {
            name="EXCLUDE"; code='E';
        }
        if (detail) {
            if (!name) continue;
            printf("%s%s",sep,name);
            sep=", ";
        } else if (code) *out++=code;
        else if (value&os) { *out++='o'; mask&=~os; }
        else if (value&proc) { *out++='p'; break; }
        else *out++='x';
        mask&=~value;
    }
    *out=0;
    if (detail) {
        if (mask&os) { printf("%sOS (%0*llx)",sep,2*w,mask&os); sep=", "; }
        if (mask&proc) { printf("%sPROC (%0*llx)",sep,2*w,mask&proc); sep=", "; }
        mask&=~(os|proc);
        if (mask) printf("%sUNKNOWN (%0*llx)",sep,2*w,mask);
    }
}

static void compression_header(Sec *s)
{
    if (!fits(s->offset,3*w)) return;
    U format=num(s->offset,4);
    if (format==1 || format==2) printf("       %s",format==1?"ZLIB":"ZSTD");
    else printf("       [<unknown>: 0x%llx]",format);
    printf(", %0*llx, %llu\n",2*w,num(s->offset+w,w),num(s->offset+2*w,w));
}

static void sections(void)
{
    int detail=opt['t'], split=w==8&&!opt['W'];
    if (!elf.count) { puts("\nThere are no sections in this file."); return; }
    if (!opt['h']) printf("There are %zu section headers, starting at offset 0x%llx:\n",elf.count,sh);
    puts("\nSection Headers:");
    if (detail) {
        puts("  [Nr] Name");
        if (split) puts("       Type              Address          Offset            Link\n       Size              EntSize          Info              Align");
        else printf("       Type            %-*s Off    Size   ES   Lk Inf Al\n",2*w,w==8?"Address":"Addr");
        puts("       Flags");
    } else if (split)
        puts("  [Nr] Name              Type             Address           Offset\n       Size              EntSize          Flags  Link  Info  Align");
    else printf("  [Nr] Name              Type            %-*s Off    Size   ES Flg Lk Inf Al\n",2*w,w==8?"Address":"Addr");
    for (size_t i=0;i<elf.count;i++) {
        Sec *s=section(i);
        Sec *link=section(s->link),*target=section(s->info);
        int rel=s->type==SHT_REL || s->type==SHT_RELA;
        int sym=s->type==SHT_SYMTAB || s->type==SHT_DYNSYM;
        int str=sym || s->type==SHT_DYNAMIC || s->type==0x6ffffffe || s->type==0x6ffffffd;
        if (str && (!link || link->type!=SHT_STRTAB))
            fprintf(stderr,"readelf: Warning: [%2zu]: Link field (%u) should index a string section.\n",i,s->link);
        if ((rel || s->type==5 || s->type==0x6ffffff6 || s->type==0x6fffffff || s->type==SHT_GROUP) &&
            (!link || (link->type!=SHT_SYMTAB && link->type!=SHT_DYNSYM)))
            fprintf(stderr,"readelf: Warning: [%2zu]: Link field (%u) should index a symtab section.\n",i,s->link);
        if (rel) {
            if ((!s->info && elf.type!=ET_EXEC && elf.type!=ET_DYN) ||
                (s->info && (!target || (target->type>19 && target->type<0x60000000))))
                fprintf(stderr,"readelf: Warning: [%2zu]: Info field (%u) should index a relocatable section.\n",i,s->info);
        } else if ((s->flags&64) && !s->info)
            fprintf(stderr,"readelf: Warning: [%2zu]: Expected link to another section in info field",i);
        else if (s->info && !sym && !(s->flags&64) && s->type>19 && s->type<0x60000000)
            fprintf(stderr,"readelf: Warning: [%2zu]: Unexpected value (%u) in info field.\n",i,s->info);
        U align=num(sh+i*shstep+16+4*w,w);
        char flags[65];
        if (!detail) section_flags(s->flags,flags,0);
        const char *label=num(38+3*w,2)?s->name:"<no-strings>";
        printf("  [%2zu] ",i);
        if (detail) printf("%s\n      ",label);
        else name_field(label,17,1);
        if (split) {
            printf(" %-16.15s %016llx  %0*llx",stype(s->type),(U)s->addr,detail?16:8,(U)s->offset);
            if (detail) printf("  %u",s->link);
            printf("\n       %016llx %s%016llx",(U)s->size,detail?"":" ",(U)s->entry);
            if (detail) printf("  %-16u  %llu\n",s->info,align);
            else printf(" %3s      %2u   %3u     %llu\n",flags,s->link,s->info,align);
        } else {
            printf(" %-15.*s %0*llx %06llx %06llx %02llx",opt['W']?64:15,stype(s->type),2*w,(U)s->addr,(U)s->offset,(U)s->size,(U)s->entry);
            if (!detail) printf(" %3s",flags);
            else putchar(' ');
            printf(" %2u %3u %2llu\n",s->link,s->info,align);
        }
        if (detail) {
            printf("       [%0*llx]: ",2*w,(U)s->flags);
            section_flags(s->flags,flags,1);
            putchar('\n');
            if (s->flags&2048) compression_header(s);
        }
    }
    if (!detail)
        printf("Key to Flags:\n  W (write), A (alloc), X (execute), M (merge), S (strings), I (info),\n"
               "  L (link order), O (extra OS processing required), G (group), T (TLS),\n"
               "  C (compressed), x (unknown), o (OS specific), E (exclude),\n"
               "  %s%s%sp (processor specific)\n",gnu_extensions()?"R (retain), ":"",
               gnu_mbind()?"D (mbind), ":"",large_sections()?"l (large), ":
               elf.machine==20?"v (VLE), ":elf.machine==40?"y (purecode), ":"");
}

struct segment { U type,flags,off,va,pa,filesz,memsz,align; };
static struct segment segment_at(U i)
{
    U pos=ph+i*phstep, p=pos+w;
    return (struct segment){num(pos,4),num(pos+(w==8?4:24),4),num(p,w),
        num(p+w,w),num(p+2*w,w),num(p+3*w,w),num(p+4*w,w),num(pos+(w==8?48:28),w)};
}

static const char *ptype(U t)
{
    static const char *types[]={"NULL","LOAD","DYNAMIC","INTERP","NOTE","SHLIB","PHDR","TLS"};
    if (t<8) return types[t];
    const char *name=elf.data[EI_OSABI]==6?re_segment_type(RE_SOLARIS,t):NULL;
    if (!name) name=re_segment_type(elf.machine,t);
    if (!name) name=re_segment_type(RE_GENERIC,t);
    if (name) return name;
    static char buf[40];
    if (gnu_extensions() && t>=0x6474e555 && t<0x6474f555)
        snprintf(buf,sizeof buf,"GNU_MBIND+%#llx",t-0x6474e555);
    else if (t>=0x70000000 && t<0x80000000) snprintf(buf,sizeof buf,"LOPROC+%#llx",t-0x70000000);
    else if (t>=0x60000000 && t<0x70000000) snprintf(buf,sizeof buf,"LOOS+%#llx",t-0x60000000);
    else snprintf(buf,sizeof buf,"<unknown>: %llx",t);
    return buf;
}

static int contains(U start,U length,U addr,U size)
{
    return addr>=start && addr-start<(length?length:1) && size<=length-(addr-start);
}

static int belongs(struct segment p,Sec *s)
{
    int tls=(s->flags&SHF_TLS)!=0;
    if (p.type==PT_PHDR || (p.type==PT_TLS && !tls)) return 0;
    if (!(s->flags&SHF_ALLOC))
        return p.type!=PT_LOAD && p.type!=PT_TLS && p.type!=PT_DYNAMIC && p.type!=0x6474e552 && p.type!=0x6474e550 && p.type!=0x6474e551
                && (s->type==SHT_NOBITS || contains(p.off,p.filesz,s->offset,s->size));
    if (tls && p.type!=PT_TLS && ((p.type!=PT_LOAD && p.type!=0x6474e552) || s->type==SHT_NOBITS)) return 0;
    return contains(p.va,p.memsz,s->addr,s->size)
        && (s->type==SHT_NOBITS || contains(p.off,p.filesz,s->offset,s->size));
}

static void programs(void)
{
    int split=w==8&&!opt['W'];
    if (!phnum) { puts("\nThere are no program headers in this file."); return; }
    if (!opt['h'])
        printf("\nElf file type is %s\nEntry point 0x%llx\nThere are %llu program headers, starting at offset %llu\n",kind,entry,phnum,ph);
    puts("\nProgram Headers:");
    if (split) puts("  Type           Offset             VirtAddr           PhysAddr\n                 FileSiz            MemSiz              Flags  Align");
    else if (w==8) puts("  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align");
    else puts("  Type           Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align");
    for (U i=0;i<phnum;i++) {
        struct segment p=segment_at(i);
        int width=split?16:w==8?6:5;
        printf("  %-14.14s 0x%0*llx 0x%0*llx 0x%0*llx",ptype(p.type),split?16:6,p.off,2*w,p.va,2*w,p.pa);
        printf("%s0x%0*llx 0x%0*llx %s%c%c%c%s0x%llx\n",split?"\n                 ":" ",
               width,p.filesz,width,p.memsz,split?" ":"",p.flags&4?'R':' ',p.flags&2?'W':' ',
               p.flags&1?'E':' ',split?"    ":" ",p.align);
        if (p.type==PT_INTERP && fits(p.off,p.filesz) && memchr(elf.data+p.off,0,p.filesz)) {
            printf("      [Requesting program interpreter: ");
            for (const unsigned char *q=elf.data+p.off;*q;q++) {
                if (*q<32) printf("^%c",*q+64);
                else putchar(*q);
            }
            puts("]");
        }
    }
    if (!elf.count) return;
    puts("\n Section to Segment mapping:\n  Segment Sections...");
    for (U i=0;i<phnum;i++) {
        struct segment p=segment_at(i);
        printf("   %02llu     ",i);
        for (size_t j=1;j<elf.count;j++)
            if (belongs(p,section(j))) printf("%s ",section(j)->name);
        putchar('\n');
    }
}

static const char *tagname(U t)
{
    static const char *names[]={"NULL","NEEDED","PLTRELSZ","PLTGOT","HASH","STRTAB","SYMTAB",
        "RELA","RELASZ","RELAENT","STRSZ","SYMENT","INIT","FINI","SONAME","RPATH","SYMBOLIC",
        "REL","RELSZ","RELENT","PLTREL","DEBUG","TEXTREL","JMPREL","BIND_NOW","INIT_ARRAY",
        "FINI_ARRAY","INIT_ARRAYSZ","FINI_ARRAYSZ","RUNPATH","FLAGS","ENCODING","PREINIT_ARRAY",
        "PREINIT_ARRAYSZ","SYMTAB_SHNDX","RELRSZ","RELR","RELRENT"};
    if (t<sizeof names/sizeof *names) return names[t];
    const char *name=NULL;
    if (t<=UINT32_MAX) {
        if (elf.data[EI_OSABI]==6) name=re_dynamic_tag(RE_SOLARIS,t);
        if (!name) name=re_dynamic_tag(elf.machine,t);
        if (!name) name=re_dynamic_tag(RE_GENERIC,t);
    }
    if (name) return name;
    static char buf[64];
    if (t>=0x70000000 && t<=0x7fffffff) snprintf(buf,sizeof buf,"Processor Specific: %llx",t);
    else if (t>=0x6000000d && (t<=0x6ffff000 || (elf.machine==15 && t<0x70000000)))
        snprintf(buf,sizeof buf,"Operating System specific: %llx",t);
    else snprintf(buf,sizeof buf,"<unknown>: %llx",t);
    return buf;
}
static Sec *dyn;
static U dynamic_value(U tag)
{
    if (valid(dyn))
        for (U i=0;i+2*w<=dyn->size;i+=2*w) {
            U t=num(dyn->offset+i,w);
            if (!t) break;
            if (t==tag) return num(dyn->offset+i+w,w);
        }
    return 0;
}
static void dynamic_table(void)
{
    if (!valid(dyn)) { puts("\nThere is no dynamic section in this file."); return; }
    U count=0;
    while (count<dyn->size/(2*w)) {
        if (!num(dyn->offset+count++*2*w,w)) break;
    }
    printf("\nDynamic section at offset 0x%llx contains %llu %s:\n  Tag        Type                         Name/Value\n",(U)dyn->offset,count,plural(count));
    for (U i=0;i<count;i++) {
        U p=dyn->offset+i*2*w,t=num(p,w),v=num(p+w,w);
        const char *name=tagname(t);
        int pad=35-2*w-(int)strlen(name);
        printf(" 0x%0*llx (%s)%*s",2*w,t,name,pad>0?pad:1,"");
        switch (t) {
        case 1:case 14:case 15:case 29:
            printf("%s: [%s]",t==1?"Shared library":t==14?"Library soname":t==15?"Library rpath":"Library runpath",er_string(&elf,dyn->link,v));
            break;
        case 2:case 8:case 9:case 10:case 11:case 18:case 19:case 27:case 28:case 33:case 35:case 37:case 0x6ffffdf6:case 0x6ffffdf7:case 0x6ffffdf9:case 0x6ffffdfa:case 0x6ffffdfb:
            printf("%llu (bytes)",v); break;
        case 20:printf("%s",tagname(v)); break;
        case 30:case 0x6ffffffb: {
            static const char *flags[]={"ORIGIN","SYMBOLIC","TEXTREL","BIND_NOW","STATIC_TLS"};
            static const char *flags1[]={"NOW","GLOBAL","GROUP","NODELETE","LOADFLTR","INITFIRST","NOOPEN","ORIGIN","DIRECT","TRANS","INTERPOSE","NODEFLIB","NODUMP","CONFALT","ENDFILTEE","DISPRELDNE","DISPRELPND","NODIRECT","IGNMULDEF","NOKSYMS","NOHDR","EDITED","NORELOC","SYMINTPOSE","GLOBAUDIT","SINGLETON","STUB","PIE"};
            const char *sep="";
            if (t!=30) { printf("Flags:%s",v?"":" None"); sep=" "; }
            for (int j=0;j<(t==30?5:28);j++) if (v&(1U<<j)) {
                printf("%s%s",sep,t==30?flags[j]:flags1[j]);
                sep=" ";
            }
            break;
        }
        case 0x6ffffff9:case 0x6ffffffa:case 0x6ffffffd:case 0x6fffffff:
            printf("%llu",v); break;
        default:printf("0x%llx",v);
        }
        putchar('\n');
    }
}

/* The version index is 15 bits. Keep references into the mapped string
   tables and distinguish definitions from imported versions. */
static const char *versions[32768];
static unsigned char imported[32768];
static Sec *versym;
static void version_table(Sec *s,int show)
{
    int need=s->type==0x6ffffffe;
    U start=s->offset,end=start+s->size;
    if (!valid(s)) return;
    if (show) {
        U n=s->type==0x6fffffff?s->size/2:s->info;
        printf("\nVersion %s section '%s' contains %llu %s:\n",s->type==0x6fffffff?"symbols":need?"needs":"definition",s->name,n,plural(n));
        printf(" Addr: 0x%0*llx  Offset: 0x%08llx  Link: %u (%s)\n",w*2,(U)s->addr,start,s->link,section(s->link)?section(s->link)->name:"");
    }
    if (s->type==0x6fffffff) {
        for (U i=0;i<s->size/2;i++) {
            unsigned v=num(start+2*i,2),id=v&32767;
            const char *name=!id?"*local*":id==1?"*global*":versions[id];
            if (!name) name="";
            if (!(i%4)) printf("  %03llx:",i);
            int pad=11-(int)strlen(name);
            printf("%4x%c(%s)%*s",id,v&32768?'h':' ',name,pad>0?pad:pad<-2?-pad-2:0,"");
            if (i%4==3 || i+1==s->size/2) putchar('\n');
        }
        return;
    }
    for (U p=start;p+(need?16:20)<=end;) {
        U count=num(p+(need?2:6),2),next=num(p+(need?12:16),4);
        U a=p+num(p+(need?8:12),4);
        unsigned id=num(p+4,2)&32767;
        if (show) {
            printf("  %#06llx: ",p-start);
            if (need) printf("Version: %llu  File: %s  Cnt: %llu\n",num(p,2),er_string(&elf,s->link,num(p+4,4)),count);
            else printf("Rev: %llu  Flags: %s  Index: %u  Cnt: %llu  ",num(p,2),
                        num(p+2,2)==1?"BASE":num(p+2,2)==2?"WEAK":"none",id,count);
        }
        for (U j=0;j<count && a+(need?16:8)<=end;j++) {
            const char *name=er_string(&elf,s->link,num(a+(need?8:0),4));
            if (need) id=num(a+6,2)&32767;
            if (need || !j) {
                versions[id]=name;
                imported[id]=need;
            }
            if (show) {
                if (need) printf("  %#06llx:   Name: %s  Flags: %s  Version: %u\n",a-start,name,num(a+4,2)?"WEAK":"none",id);
                else if (!j) printf("Name: %s\n",name);
                else printf("  %#06llx: Parent %llu: %s\n",a-start,j,name);
            }
            U delta=num(a+(need?12:4),4);
            if (!delta) break;
            a+=delta;
        }
        if (!next) break;
        p+=next;
    }
}

struct symbol { const char *name; U value,size; unsigned type,bind,vis,index,ver; };
static struct symbol symbol_at(Sec *s,U i)
{
    struct symbol sym={.name=""};
    if (!valid(s) || i>=s->size/(8+2*w)) return sym;
    U p=s->offset+i*(8+2*w),info=p+(w==8?4:12);
    sym.type=num(info,1)&15;
    sym.bind=num(info,1)>>4;
    sym.vis=num(info+1,1)&3;
    sym.index=num(info+2,2);
    sym.name=er_string(&elf,s->link,num(p,4));
    if (sym.type==3 && !*sym.name && section(sym.index)) sym.name=section(sym.index)->name;
    sym.value=num(p+w,w);
    sym.size=num(p+2*w,w);
    if (s->type==SHT_DYNSYM && valid(versym) && i<versym->size/2)
        sym.ver=num(versym->offset+2*i,2);
    return sym;
}

/* Scratch space for escaped Unicode names. */
struct spelling { char data[4096]; size_t n; };
static int append_part(struct spelling *out,const char *text,size_t n)
{
    if (n>=sizeof out->data-out->n) return 0;
    memcpy(out->data+out->n,text,n);
    out->n+=n;
    out->data[out->n]=0;
    return 1;
}
static int append_text(struct spelling *out,const char *text)
{
    return append_part(out,text,strlen(text));
}
static const char *unicode_name(const char *name,struct spelling *out)
{
    if (!unicode_mode || unicode_mode=='l' || unicode_mode=='d') return name;
    const unsigned char *p=(const unsigned char *)name;
    out->n=0;
    while (*p) {
        unsigned n=*p<0xc0?1:*p<0xe0?2:*p<0xf0?3:4;
        unsigned cp=*p&(127>>n),bytes=*p;
        for (unsigned i=1;i<n;i++) {
            if ((p[i]&192)!=128) { n=1; break; }
            cp=(cp<<6)|(p[i]&63);
            bytes=(bytes<<8)|p[i];
        }
        if (n==1) {
            if (!append_part(out,(const char *)p,1)) return name;
        } else {
            char text[40];
            if (unicode_mode=='x' || unicode_mode=='i')
                snprintf(text,sizeof text,unicode_mode=='x'?"<0x%x>":"{0x%x}",bytes);
            else snprintf(text,sizeof text,"\\u%04x",cp);
            if (!append_text(out,text)) return name;
        }
        p+=n;
    }
    return out->n?out->data:name;
}

static void symbol_name(struct symbol sym,int reloc)
{
    unsigned id=sym.ver&32767;
    const char *v=id>1?versions[id]:NULL;
    if (v && sym.index==SHN_ABS && !strcmp(v,sym.name)) v=NULL;
    int twice=v && !imported[id] && !(sym.ver&32768);
    char suffix[24]="";
    if (v && imported[id] && !reloc) snprintf(suffix,sizeof suffix," (%u)",id);
    int width=reloc?22:21, pad=0;
    if (v && !reloc) {
        size_t len=strlen(v);
        width-=1+twice+(int)(len>4096?4096:len)+(int)strlen(suffix);
        if (width<0) width=-width,pad=!opt['W'];
        if (!opt['W'] && !opt['T'] && !opt['X'] && width>0 && width<5 && strlen(sym.name)>(size_t)width) {
            printf("[...]%s%s%s",twice?"@@":"@",v,suffix); return;
        }
    }
    struct spelling escaped;
    const char *decoded=opt['C']?cf_render(&cpp_parser,sym.name,cpp_options,CF_ELF):sym.name;
    const char *printed=unicode_name(decoded,&escaped);
    if (opt['X'] && !reloc) fputs(printed,stdout);
    else name_field(printed,width,pad);
    cf_clear(&cpp_parser);
    if (v) printf("%s%s%s",twice?"@@":"@",v,suffix);
}
static const char *symbol_class(unsigned id,int binding,char *buf,size_t size)
{
    static const char *const types[]={"NOTYPE","OBJECT","FUNC","SECTION","FILE","COMMON","TLS",NULL,"RELC","SRELC"};
    static const char *const binds[]={"LOCAL","GLOBAL","WEAK"};
    if (binding) {
        if (id<3) return binds[id];
        if (id==10 && elf.data[EI_OSABI]==3) return "UNIQUE";
    } else {
        if (id<10 && types[id]) return types[id];
        if (id==10 && gnu_extensions()) return "IFUNC";
        if (elf.machine==15 && id==11) return "HP_OPAQUE";
        if (elf.machine==15 && id==12) return "HP_STUB";
        if (id==13) {
            if (elf.machine==15) return "PARISC_MILLI";
            if (elf.machine==40) return "THUMB_FUNC";
            if (elf.machine==43) return "REGISTER";
        }
    }
    snprintf(buf,size,"<%s>: %u",id>=13?"processor specific":id>=10?"OS specific":"unknown",id);
    return buf;
}

static void check_symbol_size(Sec *s)
{
    if (s->size && s->entry>s->size)
        fprintf(stderr,"readelf: Error: Section %s has an invalid sh_entsize of 0x%llx\n",s->name,(U)s->entry);
}

static void symbols(Sec *s)
{
    static const char *vis[]={"DEFAULT","INTERNAL","HIDDEN","PROTECTED"};
    if (!valid(s)) return;
    check_symbol_size(s);
    U n=s->size/(8+2*w);
    if (opt['D']) printf("\nSymbol table for image");
    else printf("\nSymbol table '%s'",s->name);
    printf(" contains %llu %s:\n   Num:    Value%*sSize Type    Bind   %s\n",n,plural(n),2*w-6,"",
           opt['X']?w==4?"Vis+Other  Ndx(SecName) Name [+ Version Info]":"Vis+Other Ndx(SecName) Name [+ Version Info]":"Vis      Ndx Name");
    for (U i=0;i<n;i++) {
        struct symbol sym=symbol_at(s,i);
        unsigned k=sym.index,b=sym.bind;
        char typebuf[40],bindbuf[40];
        const char *type=symbol_class(sym.type,0,typebuf,sizeof typebuf);
        const char *bind=symbol_class(b,1,bindbuf,sizeof bindbuf);
        char ndx[16];
        snprintf(ndx,sizeof ndx,"%u",k);
        printf("%6llu: %0*llx ",i,2*w,sym.value);
        if (base==16 || (base!=10 && base!=8 && sym.size>=100000)) printf("0x%05llx",sym.size);
        else printf(base==8?"%5llo":"%5llu",sym.size);
        printf(" %-7s %-6s %-7s %4s ",type,bind,vis[sym.vis],!k?"UND":k==SHN_ABS?"ABS":k==SHN_COMMON?"COM":ndx);
        if (opt['X']) {
            if (k && section(k)) {
                int len=printf("(%s)",section(k)->name);
                printf("%*s",len<10?10-len:1,"");
            } else printf("          ");
        }
        symbol_name(sym,0);
        putchar('\n');
    }
}

static void lto_symbols(Sec *s)
{
    if (!valid(s)) return;
    static const char *const kinds[]={"DEF","WEAKDEF","UNDEF","WEAKUNDEF","COMMON"};
    static const char *const visibility[]={"DEFAULT","PROTECTED","INTERNAL","HIDDEN"};
    printf("\nLTO Symbol table '%s' contains:\n"
           "  Comdat_Key       Kind  Visibility     Size      Slot Name\n",s->name);
    const unsigned char *end=elf.data+s->offset+s->size;
    for (const unsigned char *p=elf.data+s->offset;p<end;) {
        const char *name=(const char *)p;
        p=memchr(p,0,end-p);
        if (!p) break;
        const char *key=(const char *)++p;
        p=memchr(p,0,end-p);
        if (!p || end-p<15) break;
        U pos=++p-elf.data;
        printf("%12s %10s %11s %08llx  %08llx _",*key?key:"-",
               p[0]<5?kinds[p[0]]:"unknown",p[1]<4?visibility[p[1]]:"unknown",
               num(pos+2,8),num(pos+10,4));
        name_field(name,21,0);
        putchar('\n');
        p+=14;
    }
}

static void groups(void)
{
    int found=0;
    for (size_t i=1;i<elf.count;i++) {
        Sec *s=section(i);
        if (s->type!=SHT_GROUP || !valid(s) || s->size<4) continue;
        found=1;
        printf("\n%s group section [%5zu] `.group' [%s] contains %llu sections:\n   [Index]    Name\n",
               num(s->offset,4)&1?"COMDAT":"",i,symbol_at(section(s->link),s->info).name,(U)s->size/4-1);
        for (U j=4;j+4<=s->size;j+=4) {
            U k=num(s->offset+j,4);
            printf("   [%5llu]   %s\n",k,section(k)?section(k)->name:"<corrupt>");
        }
    }
    if (!found) puts("\nThere are no section groups in this file.");
}

static const char *relname(unsigned t)
{
    const char *name=re_relocation(elf.machine,t);
    if (name) return name;
    static char buf[40];
    snprintf(buf,sizeof buf,"unrecognized: %x",t);
    return buf;
}

static void relr(Sec *s)
{
    U count=0,addr=0;
    for (U i=0;i<s->size/w;i++) {
        U v=num(s->offset+i*w,w);
        count+=(v&1)?__builtin_popcountll(v>>1):1;
    }
    printf(" which relocate %llu locations:\nIndex: Entry            Address           Symbolic Address\n",count);
    for (U i=0;i<s->size/w;i++) {
        U v=num(s->offset+i*w,w);
        int first=1;
        if (!(v&1)) addr=v;
        for (U bits=(v&1)?v>>1:1;bits;bits>>=1) {
            if (bits&1) {
                if (first) printf("%04llu:  %016llx ",i,v);
                else printf("%24s","");
                first=0;
                printf("%016llx",addr);
                for (size_t j=1;j<elf.count;j++) {
                    Sec *a=section(j);
                    if ((a->flags&2) && contains(a->addr,a->size,addr,1)) {
                        printf("  %s",a->name);
                        if (addr>a->addr) printf(" + 0x%llx",addr-a->addr);
                        break;
                    }
                }
                putchar('\n');
            }
            addr+=w;
            if (bits==1 && (v&1)) {
                int used=64-__builtin_clzll(v)-1;
                addr+=(w*8-1-used)*w;
            }
        }
        if (v==1) addr+=(8*w-1)*w;
    }
}

static int relocation_table(Sec *s)
{
    int add=s->type==SHT_RELA,wide=opt['W'];
    int step=s->type==19?w:(2+add)*w;
    U count=s->size/step;
    if (!valid(s)) return 0;
    if (opt['D'])
        printf("\n'%s' relocation section at offset 0x%llx contains %llu bytes",strstr(s->name,".plt")?"PLT":stype(s->type),(U)s->offset,(U)s->size);
    else printf("\nRelocation section '%s' at offset 0x%llx contains %llu %s",s->name,(U)s->offset,count,plural(count));
    if (s->type==19) { relr(s); return 1; }
    puts(":");
    Sec *link=section(s->link);
    if (s->link && link && link->type!=SHT_SYMTAB && link->type!=SHT_DYNSYM) return 0;
    if (w==8)
        printf("%s",wide?"    Offset             Info             Type               Symbol's Value  Symbol's Name":"  Offset          Info           Type           Sym. Value    Sym. Name");
    else printf("%s",wide?" Offset     Info    Type                Sym. Value  Symbol's Name":" Offset     Info    Type            Sym.Value  Sym. Name");
    puts(add?" + Addend":"");
    for (U i=0;i<count;i++) {
        U p=s->offset+i*step,off=num(p,w),info=num(p+w,w);
        /* MIPS64 stores the symbol index followed by four byte fields. */
        int mips=w==8 && elf.machine==8;
        if (mips && elf.data[EI_DATA]==ELFDATA2LSB)
            info=(info<<32)|(num(p+12,1)<<24)|(num(p+13,1)<<16)|(num(p+14,1)<<8)|num(p+15,1);
        U idx=info>>(w==8?32:8),a=num(p+2*w,w);
        if (w==4) a=(int32_t)a;
        unsigned type=w==8 && !mips?(unsigned)info:info&255;
        int len=wide?22:17, digits=w==4?8:wide?16:12;
        const char *name=re_relocation(elf.machine,type);
        if (!name) { name=relname(type); len=21; }
        printf("%0*llx  %0*llx %-*.*s",digits,off,digits,info,len,len==21 || wide?63:len,name);
        if (idx && (!valid(link) || idx>=link->size/(8+2*w))) {
            fprintf(stderr,"readelf: Error:  bad symbol index: %08llx in reloc\n",idx);
            putchar('\n');
            continue;
        }
        putchar(' ');
        if (idx) {
            struct symbol sym=symbol_at(section(s->link),idx);
            printf("%0*llx%s",2*w,sym.value,w==8?" ":"   ");
            symbol_name(sym,1);
            if (add) printf(" %c %llx",(long long)a<0?'-':'+',(long long)a<0?-a:a);
        } else if (add) printf("%*s%llx",w==8?19:11,"",a);
        putchar('\n');
        if (mips) for (int n=2;n<=3;n++)
            printf("                    Type%d: %-17s\n",n,relname((info>>(8*(n-1)))&255));
    }
    return 1;
}

/* Apply plain absolute and PC-relative relocations to a private copy.
   Never use an address from the object as a pointer. */
static int relocate(Sec *target,unsigned char *data,U size)
{
    int found=0;
    for (size_t i=1;i<elf.count;i++) {
        Sec *s=section(i);
        if ((s->type!=4 && s->type!=9) || section(s->info)!=target || !valid(s)) continue;
        found=1;
        if (!data || elf.type!=ET_REL) continue;
        Sec *link=section(s->link);
        if (!link || (link->type!=SHT_SYMTAB && link->type!=SHT_DYNSYM)) return -1;
        int step=w*(s->type==4?3:2);
        for (U j=0;j<s->size/step;j++) {
            U p=s->offset+j*step,off=num(p,w),info=num(p+w,w);
            unsigned t=w==8?(unsigned)info:info&255;
            int len=0,pc=0;
            if (elf.machine==62) {
                if (t==1 || t==24) len=8;
                if (t==2 || t==10 || t==11) len=4;
                pc=t==2 || t==24;
            } else if (elf.machine==3 && (t==1 || t==2)) len=4,pc=t==2;
            else if (elf.machine==183 && t>=257 && t<=262) len=8>>((t-257)%3),pc=t>=260;
            if (!len && t) fprintf(stderr,"readelf: Warning: unable to apply unsupported reloc type %u to section %s\n",t,target->name);
            if (!len || off>size || (U)len>size-off) continue;
            U v=symbol_at(section(s->link),info>>(w==8?32:8)).value;
            if (s->type==4) v+=num(p+2*w,w);
            else for (int k=0;k<len;k++) v+=(U)data[off+k]<<(8*(elf.swapped?len-1-k:k));
            if (pc) v-=off;
            for (int k=0;k<len;k++) data[off+k]=v>>(8*(elf.swapped?len-1-k:k));
        }
    }
    return found;
}

static int compressed(Sec *s)
{
    return (s->flags&2048) || (s->size>=12 && !memcmp(elf.data+s->offset,"ZLIB",4));
}
static unsigned char *expand_section(Sec *s,U *length)
{
    const unsigned char *data=elf.data+s->offset;
    int modern=(s->flags&2048)!=0;
    unsigned skip=modern?3*w:12;
    if (s->size<skip) return NULL;
    U size=0,format=modern?num(s->offset,4):1;
    if (modern && format!=1 && format!=2) {
        fprintf(stderr,"readelf: Warning: section '%s' has unsupported compress type: %d\n",s->name,(int32_t)format);
        return NULL;
    }
    if (modern) size=num(s->offset+w,w);
    else for (int j=4;j<12;j++) size=(size<<8)|data[j];
    if (!size || size>256*1024*1024) return NULL;
    unsigned char *buf=malloc(size);
    if (!buf) return NULL;
    uLongf out=size;
    if (format==1 ? uncompress(buf,&out,data+skip,s->size-skip)!=Z_OK || out!=size :
        format!=2 || ZSTD_decompress(buf,size,data+skip,s->size-skip)!=size) {
        free(buf);
        fprintf(stderr,"readelf: Error: Unable to decompress section '%s'\n",s->name);
        return NULL;
    }
    *length=size;
    return buf;
}
static int dump(Sec *s,int mode)
{
    U n=s->size;
    if (!n || s->type==8) { printf("Section '%s' has no data to dump.\n",s->name); return 0; }
    if (!valid(s)) {
        fprintf(stderr,"readelf: Error: Reading %llu bytes extends past end of file for section data\n",n);
        return 1;
    }
    const unsigned char *data=elf.data+s->offset;
    unsigned char *buf=NULL;
    if (mode=='s') printf("Contents of the %s section:\n\n",s->name);
    else printf("\n%s dump of section '%s':\n",mode=='p'?"String":"Hex",s->name);
    if ((opt['z'] || mode=='s') && compressed(s)) {
        buf=expand_section(s,&n);
        if (!buf) return 1;
        data=buf;
    }
    if (!buf && compressed(s))
        puts(" NOTE: This section is compressed, but its contents have NOT been expanded for this dump.");
    if (mode=='R' && elf.type==ET_REL) {
        if (!buf) {
            if (!(buf=malloc(n))) return 1;
            memcpy(buf,data,n);
            data=buf;
        }
        if (relocate(s,buf,n)<0) { free(buf); return 1; }
    } else if (mode!='R' && relocate(s,NULL,n))
        puts(" NOTE: This section has relocations against it, but these have NOT been applied to this dump.");
    if (mode=='p') {
        int found=0;
        for (U i=0;i<n;i++) {
            if (data[i]<32 || data[i]>126) continue;
            found=1;
            printf("  [%6llx]  ",i);
            for (;i<n && data[i];i++) {
                if (data[i]=='\n') {
                    printf("\\n");
                    if (i+1<n && data[i+1]) {
                        printf("\n            ");
                        while (i+1<n && (data[i+1]<32 || data[i+1]>126)) i++;
                    }
                } else if (data[i]<32) printf("^%c",data[i]+64);
                else putchar(data[i]);
            }
            putchar('\n');
        }
        if (!found) printf("  No strings found in this section.");
    } else {
        for (U i=0;i<n;i+=16) {
            printf("  0x%08llx ",s->addr+i);
            for (int j=0;j<16;j++) {
                if (i+j<n) printf("%02x",data[i+j]);
                else printf("  ");
                if (j%4==3) putchar(' ');
            }
            for (U j=i;j<i+16 && j<n;j++) putchar(data[j]>=32 && data[j]<=126?data[j]:'.');
            putchar('\n');
        }
    }
    putchar('\n');
    free(buf);
    return 0;
}

static void histogram(Sec *s)
{
    int gnu=s->type!=5;
    if (!valid(s) || s->size<8) return;
    U n=num(s->offset,4),first=num(s->offset+4,4);
    U buckets=gnu?16+w*num(s->offset+8,4):8;
    U chains=buckets+4*n;
    if (!n || chains>s->size) return;
    U limit=(s->size-chains)/4, total=0, max=0;
    if (limit>16000000) return;
    unsigned *freq=calloc(limit+1,sizeof *freq);
    if (!freq) return;
    for (U i=0;i<n;i++) {
        U b=num(s->offset+buckets+4*i,4),len=0;
        while (b) {
            U j=gnu?b-first:b;
            if (j>=limit || ++total>limit) { free(freq); return; }
            U v=num(s->offset+chains+j*4,4);
            len++;
            if (gnu && (v&1)) break;
            b=gnu?b+1:v;
        }
        freq[len]++;
        if (len>max) max=len;
    }
    printf("\nHistogram for %sbucket list length (total of %llu bucket%s):\n Length  Number     %% of total  Coverage\n",gnu?"`.gnu.hash' ":"",n,n==1?"":"s");
    U cumulative=0;
    for (U i=0;i<=max;i++) {
        cumulative+=freq[i]*i;
        printf("%7llu  %-10u (%5.1f%%)",i,freq[i],100.0*freq[i]/n);
        if (i) printf("    %5.1f%%",100.0*cumulative/total);
        putchar('\n');
    }
    free(freq);
}

static void notes(Sec *s)
{
    if (!valid(s) || !s->size) return;
    if (s->name && elf.type!=ET_CORE) printf("\nDisplaying notes found in: %s\n",s->name);
    else printf("\nDisplaying notes found at file offset 0x%08llx with length 0x%08llx:\n",(U)s->offset,(U)s->size);
    puts("  Owner                Data size \tDescription");
    U end=s->offset+s->size;
    unsigned char *copy=NULL;
    struct er_file view={.data=elf.data+s->offset,.size=s->size,.swapped=elf.swapped};
    for (U p=s->offset;p+12<=end;) {
        U len=num(p,4),n=num(p+4,4),t=num(p+8,4);
        U d=p+12+((len+3)&~3ULL);
        if (d+n>end || len>65536) break;
        const char *owner=(const char *)elf.data+p+12;
        int gnu=len==4 && !memcmp(owner,"GNU",4);
        const char *sep=opt['W']?"\t":"\n";
        printf("  %-20.*s 0x%08llx\t",(int)len,owner,n);
        if (len==4 && !memcmp(owner,"FDO",4) && t==0xcafe1a7e && n<=1048576)
            printf("FDO_PACKAGING_METADATA%s    Packaging Metadata: %.*s",sep,(int)n,elf.data+d);
        else if (t==3 && len==8 && !memcmp(owner,"stapsdt",8) && n>=3u*w) {
            if (!copy && elf.type==ET_REL && s->size<=256*1024*1024) {
                copy=malloc(s->size);
                if (copy) {
                    memcpy(copy,view.data,s->size);
                    relocate(s,copy,s->size);
                    view.data=copy;
                }
            }
            U at=d-s->offset;
            const char *field[3];
            size_t pos=at+3*w;
            printf("NT_STAPSDT (SystemTap probe descriptors)%s",sep);
            for (int k=0;k<3;k++) {
                field[k]=(const char *)view.data+pos;
                const unsigned char *zero=memchr(view.data+pos,0,at+n-pos);
                if (!zero) { field[k]=NULL; break; }
                pos=zero-view.data+1;
            }
            if (!field[0] || !field[1] || !field[2]) printf("    <corrupt>");
            else printf("    Provider: %s\n    Name: %s\n"
                        "    Location: 0x%0*llx, Base: 0x%0*llx, Semaphore: 0x%0*llx\n"
                        "    Arguments: %s",field[0],field[1],2*w,(U)er_number(&view,at,w),
                        2*w,(U)er_number(&view,at+w,w),2*w,(U)er_number(&view,at+2*w,w),field[2]);
        } else if (gnu && t==3) {
            printf("NT_GNU_BUILD_ID (unique build ID bitstring)%s    Build ID: ",sep);
            for (U j=0;j<n;j++) printf("%02x",elf.data[d+j]);
        } else if (gnu && t==1 && n>=16) {
            printf("NT_GNU_ABI_TAG (ABI version tag)%s    OS: %s, ABI: %llu.%llu.%llu",sep,num(d,4)==0?"Linux":"Unknown",num(d+4,4),num(d+8,4),num(d+12,4));
        } else if (gnu && t==5) {
            printf("NT_GNU_PROPERTY_TYPE_0%s      Properties: ",sep);
            for (U j=0;j+12<=n;) {
                U type=num(d+j,4),size=num(d+j+4,4),bits=num(d+j+8,4);
                if (j) printf("%s",opt['W']?", ":"\n\t");
                if (type>=0xc0000000 && type<=0xdfffffff && elf.machine!=62 && elf.machine!=3 && elf.machine!=6) {
                    printf("<processor-specific type 0x%llx data: ",type);
                    for (U k=0;k<size && j+8+k<n;k++) printf("%02x ",elf.data[d+j+8+k]);
                    putchar('>');
                } else if (type==0xc0008002) {
                    printf("x86 ISA needed: ");
                    const char *names[]={"x86-64-baseline","x86-64-v2","x86-64-v3","x86-64-v4"};
                    for (int k=0;k<4;k++) if ((bits>>k)&1) printf("%s%s",bits% (1<<k)?", ":"",names[k]);
                } else if (type==0xc0000002)
                    printf("x86 feature: %s%s%s",bits&1?"IBT":"",(bits&3)==3?", ":"",bits&2?"SHSTK":"");
                else printf("<unknown type 0x%llx>",type);
                j+=8+((size+w-1)&-(U)w);
            }
        } else {
            printf("Unknown note type: (0x%08llx)%s   description data: ",t,sep);
            for (U j=0;j<n;j++) printf("%02x ",elf.data[d+j]);
        }
        putchar('\n');
        p=d+((n+3)&~3ULL);
    }
    free(copy);
}

static int dumps(void)
{
    int rc=0;
    unsigned char *actions=calloc(elf.count+1,1);
    if (!actions) return 1;
    for (int i=nr-1;i>=0;i--) {
        const char *name=requests[i].name;
        char *end;
        U number=strtoull(name,&end,0);
        int numeric=*name && *name!='-' && !*end,found=0;
        for (size_t j=0;j<elf.count;j++) {
            Sec *s=section(j);
            if (numeric?number!=j:strcmp(name,s->name)) continue;
            found=1;
            int mode=requests[i].action;
            if (mode=='j') { actions[j]|=8; continue; }
            actions[j]|=mode=='x'?1:mode=='R'?2:4;
        }
        if (!found) {
            if (numeric) rc=1, fprintf(stderr,"readelf: Warning: Section %llu was not dumped because it does not exist!\n",number);
            else fprintf(stderr,"readelf: Warning: Section '%s' was not dumped because it does not exist\n",name);
        }
    }
    for (size_t j=0;j<elf.count;j++) {
        Sec *s=section(j);
        if (actions[j]&8) {
            switch (s->type) {
            case 1:rc|=dump(s,'x');break;
            case 3:rc|=dump(s,'p');break;
            case 2:case 11:symbols(s);break;
            case 4:case 9:case 19:relocation_table(s);break;
            case 7:notes(s);break;
            case 0:fprintf(stderr,"readelf: Info: Unable to display section %zu - it has a NULL type\n",j);break;
            case 8:fprintf(stderr,"readelf: Info: Unable to display section %zu - it has no contents\n",j);break;
            default:rc=1;fprintf(stderr,"readelf: Warning: Unable to determine how to dump section %zu (type 0x%x)\n",j,s->type);
            }
        }
        for (int k=0;k<3;k++) if (actions[j]&(1<<k)) rc|=dump(s,"xRp"[k]);
    }
    free(actions);
    return rc;
}

/* Sectionless images still describe loader tables by virtual address.
   Restrict every synthesized range to its file-backed LOAD segment. */
static Sec image_table(U tag,unsigned type,const char *name,U length)
{
    U addr=dynamic_value(tag);
    if (addr) for (U i=0;i<phnum;i++) {
        struct segment p=segment_at(i);
        if (p.type!=PT_LOAD || !contains(p.va,p.filesz,addr,1) || !fits(p.off,p.filesz)) continue;
        U off=p.off+(addr-p.va),max=p.filesz-(addr-p.va);
        if (length && length>max) break;
        return (Sec){.type=type,.name=name,.flags=2,.addr=addr,.offset=off,.size=length?length:max,.link=1};
    }
    /* Without a matching LOAD, try the address as a file offset. */
    if (addr && fits(addr,length?length:1))
        return (Sec){.type=type,.name=name,.flags=2,.addr=addr,.offset=addr,
                     .size=length?length:elf.size-addr,.link=1};
    return (Sec){.name=""};
}
static void image_tables(Sec *table)
{
    table[1]=image_table(5,3,".dynstr",dynamic_value(10));
    table[2]=image_table(6,11,".dynsym",0);
    table[3]=image_table(4,5,".hash",0);
    table[4]=image_table(0x6ffffef5,0x6ffffff6,".gnu.hash",0);
    U count=0;
    if (table[3].size>=8) {
        U off=table[3].offset;
        count=num(off+4,4);
        U bytes=8+4*(count+num(off,4));
        if (bytes<=table[3].size) table[3].size=bytes;
    }
    if (table[4].size>=16) {
        U off=table[4].offset,n=num(off,4),first=num(off+4,4);
        U b=16+num(off+8,4)*w,chain=b+4*n;
        if (chain<=table[4].size) {
            U last=0;
            for (U i=0;i<n;i++) {
                U head=num(off+b+4*i,4);
                if (head>last) last=head;
            }
            if (last>=first && last) {
                chain+=(last-first)*4;
                while (chain+4<=table[4].size) {
                    last++;
                    chain+=4;
                    if (num(off+chain-4,4)&1) break;
                }
            } else last=first;
            if (chain<=table[4].size) table[4].size=chain;
            if (!count) count=last;
        }
    }
    if (count>table[2].size/(8+2*w)) count=0;
    table[2].size=count*(8+2*w);
    table[5]=image_table(0x6ffffff0,0x6fffffff,".gnu.version",count*2);
    table[6]=image_table(0x6ffffffe,0x6ffffffe,".gnu.version_r",0);
    table[7]=image_table(0x6ffffffc,0x6ffffffd,".gnu.version_d",0);
    table[8]=image_table(7,4,".rela.dyn",dynamic_value(8));
    table[9]=image_table(17,9,".rel.dyn",dynamic_value(18));
    table[10]=image_table(23,dynamic_value(20)==7?4:9,".plt",dynamic_value(2));
    table[11]=image_table(36,19,".relr.dyn",dynamic_value(35));
    for (int i=8;i<=11;i++) table[i].link=2;
}

static int segment_notes(void)
{
    int rc=0;
    for (U i=0;i<phnum;i++) {
        struct segment p=segment_at(i);
        if (p.type!=PT_NOTE) continue;
        if (!fits(p.off,p.filesz)) {
            fprintf(stderr,"readelf: Error: Reading %llu bytes extends past end of file for notes\n",p.filesz);
            rc=1;
        } else {
            Sec s={.type=7,.offset=p.off,.size=p.filesz};
            notes(&s);
        }
    }
    return rc;
}

static void program_error(void)
{
    if (!phstep) return;
    if (phstep<(w==8?56:32))
        fprintf(stderr,"readelf: Error: The e_phentsize field in the ELF header is less than the size of an ELF program header\n");
    else fprintf(stderr,"readelf: Error: Too many program headers - 0x%llx - the file is not that big\n",phnum);
}

static const char *path;
static int object(const unsigned char *data,size_t size)
{
    if (size<52 || (data[4]==2 && size<64)) {
        fprintf(stderr,"readelf: Error: %s: Failed to read file header\n",path);
        return 1;
    }
    if (memcmp(data,ELFMAG,SELFMAG)) {
        fprintf(stderr,"readelf: Error: Not an ELF file - it has the wrong magic bytes at the start\n");
        return 1;
    }
    /* Preserve the file header even if er_open rejects a damaged
       section table. Other reports use only successfully parsed tables. */
    int ok=er_open(&elf,data,size);
    /* Section labels, including those used for STT_SECTION symbols,
       are limited to 256 bytes even in wide output. */
    size_t long_names=0;
    for (size_t i=0;i<elf.count;i++)
        if (strnlen(section(i)->name,257)>256) long_names++;
    char *labels=long_names?calloc(long_names,257):NULL;
    if (labels) {
        char *next=labels;
        for (size_t i=0;i<elf.count;i++) {
            Sec *s=section(i);
            if (strnlen(s->name,257)<=256) continue;
            memcpy(next,s->name,256);
            s->name=next;
            next+=257;
        }
    }
    if (!ok) {
        elf.swapped=data[5]==2;
        elf.type=num(16,2);
        elf.machine=num(18,2);
    }
    w=data[4]==2?8:4;
    entry=num(24,w);
    ph=num(24+w,w);
    sh=num(24+2*w,w);
    phstep=num(30+3*w,2);
    phnum=num(32+3*w,2);
    shstep=num(34+3*w,2);
    U count=num(36+3*w,2);
    int phok=!phnum || (phstep>=(w==8?56:32) && fits(ph,phstep*phnum));
    if (!phok && elf.type==3 && opt['h']) program_error();
    U minstep=w==8?64:40;
    if (sh && shstep && shstep!=minstep)
        fprintf(stderr,"readelf: %s: The e_shentsize field in the ELF header is %s than the size of an ELF section header\n",
                shstep<minstep?"Error":"Warning",shstep<minstep?"less":"larger");
    if (sh && !count && !elf.count)
        fprintf(stderr,"readelf: Warning: possibly corrupt ELF file header - it has a non-zero section header offset, but no section headers\n");
    if (ph && !phnum)
        fprintf(stderr,"readelf: Warning: possibly corrupt ELF header - it has a non-zero program header offset, but no program headers\n");
    if (!ok && sh && count && shstep>=minstep)
        fprintf(stderr,"readelf: Error: Reading %llu bytes extends past end of file for section headers\n",shstep*count);
    int broken=!elf.count && count;
    if (broken && opt['g']) fprintf(stderr,"readelf: Error: Section headers are not available!\n");
    if (!phok) {
        program_error();
        if (elf.type==3 && opt['l'] && !opt['h']) program_error();
    } else if (phnum && phstep>(w==8?56:32))
        fprintf(stderr,"readelf: Warning: The e_phentsize field in the ELF header is larger than the size of an ELF program header\n");
    Sec fallback={.type=SHT_DYNAMIC,.link=1};
    dyn=phnum?NULL:find_type(SHT_DYNAMIC);
    if (phok && phnum) {
        int has_phdr=0,covered=0;
        for (U i=0;i<phnum;i++) {
            struct segment p=segment_at(i);
            if (p.type==PT_PHDR) has_phdr=1;
            if (p.type==PT_LOAD && contains(p.off,p.filesz,ph,phstep*phnum)) covered=1;
        }
        if (has_phdr && !covered)
            fprintf(stderr,"readelf: Error: the PHDR segment is not covered by a LOAD segment\n");
    }
    if (phok && !dyn) for (U i=0;i<phnum;i++) {
        struct segment seg=segment_at(i);
        if (seg.type!=PT_DYNAMIC) continue;
        if (fits(seg.off,seg.filesz)) {
            fallback.offset=seg.off;
            fallback.size=seg.filesz;
            dyn=find_type(SHT_DYNAMIC);
            if (!dyn) {
                dyn=&fallback;
                U strings=dynamic_value(5);
                for (size_t j=1;j<elf.count;j++)
                    if (section(j)->type==SHT_STRTAB && section(j)->addr==strings) {
                        fallback.link=j;
                        break;
                    }
            }
            break;
        } else
            fprintf(stderr,"readelf: Error: the dynamic segment offset + size exceeds the size of the file\n");
    }
    machine=cpu(elf.machine);
    char unknown[40];
    switch (elf.type) {
    case 0:kind="NONE (None)";break;
    case 1:kind="REL (Relocatable file)";break;
    case 2:kind="EXEC (Executable file)";break;
    case 3:kind=(dynamic_value(0x6ffffffb)&0x8000000)?"DYN (Position-Independent Executable file)":"DYN (Shared object file)";break;
    case 4:kind="CORE (Core file)";break;
    default:
        snprintf(unknown,sizeof unknown,elf.type>=0xff00?"Processor Specific: (%x)":
                 elf.type>=0xfe00?"OS Specific: (%x)":"<unknown>: %x",elf.type);
        kind=unknown;
    }
    for (size_t i=1;i<elf.count;i++) {
        Sec *s=section(i);
        if (opt['L'] && !s->size && s->type==1)
            fprintf(stderr,"readelf: Warning: Section '%s': has a size of zero - is this intended ?\n",s->name);
        unsigned expected=0;
        if (s->type==SHT_DYNSYM || s->type==SHT_SYMTAB) expected=8+2*w;
        if (s->type==SHT_REL || s->type==SHT_RELA) expected=(2+(s->type==SHT_RELA))*w;
        if (expected && s->entry!=expected) {
            fprintf(stderr,"readelf: Error: Section %zu has invalid sh_entsize of %llx\n",i,(U)s->entry);
            fprintf(stderr,"readelf: Error: (Using the expected size of %x for the rest of this dump)\n",expected);
            s->entry=expected;
        }
        if (s->type==SHT_DYNSYM) check_symbol_size(s);
    }
    if (opt['h']) header();
    if (!broken && opt['S']) sections();
    if (broken && opt['S'] && !opt['h'])
        printf("There are %llu section headers, starting at offset 0x%llx:\n",count,sh);
    if (!broken && opt['g']) groups();
    if (opt['l'] && phok) programs();
    if (!phok && opt['l'] && !opt['h'])
        printf("\nElf file type is %s\nEntry point 0x%llx\nThere are %llu program headers, starting at offset %llu\n",kind,entry,phnum,ph);
    Sec tables[12]={0},*original=elf.sections;
    size_t original_count=elf.count;
    int image=dyn && (!elf.count || (opt['D'] && phok && phnum));
    if (opt['d'] && original_count) dynamic_table();
    if (image) {
        image_tables(tables);
        elf.sections=tables;
        elf.count=12;
    }
    if (opt['d'] && !original_count) dynamic_table();
    int rc=0;
    if (broken) {
        if (image) elf.sections=original,elf.count=original_count;   /* the tables here are not to be freed */
        goto finish;
    }
    memset(versions,0,sizeof versions);
    versym=dyn?find_type(0x6fffffff):NULL;
    /* The loader can locate version records even if section types were lost. */
    if (dyn && !image && phok) {
        if (!versym) {
            tables[5]=image_table(0x6ffffff0,0x6fffffff,".gnu.version",0);
            if (tables[5].size) versym=&tables[5];
        }
        if (!find_type(0x6ffffffe)) {
            tables[6]=image_table(0x6ffffffe,0x6ffffffe,".gnu.version_r",0);
            tables[6].link=dyn->link;
            if (tables[6].size) version_table(&tables[6],0);
        }
    }
    for (size_t i=1;i<elf.count;i++) {
        Sec *s=section(i);
        if (s->type==0x6ffffffd || s->type==0x6ffffffe) version_table(s,0);
    }
    if (opt['r']) {
        int found=0;
        for (size_t i=1;i<elf.count;i++) {
            Sec *s=section(i);
            if ((opt['D'] && (!dyn || !(s->flags&2))) || (image && !opt['D'])) continue;
            if (s->type==4 || s->type==9 || s->type==19) found|=relocation_table(s);
        }
        if (!found && !opt['D'] && dyn && (dynamic_value(7) || dynamic_value(17) || dynamic_value(23)))
            puts("\nThere are no static relocations in this file.\nTo see the dynamic relocations add --use-dynamic to the command line.");
        else if (!found) printf("\nThere are no %srelocations in this file.\n",opt['D']?"dynamic ":"");
    }
    if (opt['u']) {
        if (elf.machine==62 || elf.machine==3) puts("No processor specific unwind information to decode");
        else if (elf.machine==40 && !elf.count) rc=1;
        else if (elf.machine==50 || elf.machine==40 || elf.machine==15 || elf.machine==140) puts("\nThere are no unwind sections in this file.");
        else printf("\nThe decoding of unwind sections for machine type %s is not currently supported.\n",machine);
    }
    if (opt['s'] || opt[DYN]) {
        int found=0;
        for (size_t i=1;i<elf.count;i++) {
            Sec *s=section(i);
            if ((image && !opt['D']) || (opt['D'] && !dyn)) continue;
            if (s->type==11 || (s->type==2 && !opt['D'] && opt['s'])) symbols(s),found=1;
        }
        if (!found && opt['s'] && (opt['D'] || !original_count)) puts("\nDynamic symbol information is not available for displaying symbols.");
    }
    if (opt[LTO]) for (size_t i=1;i<elf.count;i++)
        if (!strncmp(section(i)->name,".gnu.lto_.symtab.",17)) lto_symbols(section(i));
    if (opt['I'] && dyn && phok && phnum) {
        if (!image) image_tables(tables);
        for (int i=3;i<=4;i++) if (tables[i].size) histogram(&tables[i]);
    }
    if (image) {
        elf.sections=original;
        elf.count=original_count;
        versym=find_type(0x6fffffff);
    }
    if (opt['V']) {
        int found=0;
        for (size_t i=1;i<elf.count;i++) {
            Sec *s=section(i);
            if (s->type>=0x6ffffffd && s->type<=0x6fffffff) version_table(s,1),found=1;
        }
        if (!found) puts("\nNo version information found in this file.");
    }
    if (nr) rc|=dumps();
finish:
    if (opt['n'] && !elf.count) {
        if (phok) rc|=segment_notes();
        else program_error();
    }
    if (opt['w'] || debug_opts['k']) debug_sections();
    if (opt['n']) for (size_t i=1;i<elf.count;i++)
        if (section(i)->type==7) notes(section(i));
    free(labels);
    er_close(&elf);
    return rc;
}

static void archive_index(struct er_map *m,struct er_member *idx)
{
    int width=idx->kind=='/'?4:8;
    struct er_file index_file={.data=idx->data,.size=idx->size,.swapped=1};
    U n=er_number(&index_file,0,width);
    if (n>=idx->size/width) return;
    if (!n) {
        fprintf(stderr,"readelf: Error: %s: the archive has an index but no symbols\n",path);
        return;
    }
    U pos=(n+1)*width,last=0;
    printf("Index of archive %s: (%llu entries, 0x%llx bytes in the symbol table)\n",path,n,idx->size-pos);
    struct er_member member;
    size_t cursor=0;
    for (U i=0;i<n && pos<idx->size;i++) {
        U at=er_number(&index_file,(i+1)*width,width);
        if (at!=last) {
            if (at<cursor) cursor=0;
            do {
                if (!er_member(m,&cursor,&member)) return;
            } while (member.at<at);
            printf("Contents of binary %s%c%s%c at offset 0x%llx\n",path,m->thin?'[':'(',member.name,m->thin?']':')',at);
            last=at;
        }
        const unsigned char *str=idx->data+pos,*end=memchr(str,0,idx->size-pos);
        if (!end) return;
        printf("\t%s\n",str);
        pos=end-idx->data+1;
    }
}

static int inspect(const char *file)
{
    struct stat st;
    struct er_map m;
    int rc=0;
    path=file;
    if (stat(path,&st)<0) {
        fprintf(stderr,"readelf: Error: '%s': %s\n",path,errno==ENOENT?"No such file":strerror(errno));
        return 1;
    }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr,"readelf: Error: '%s' is not an ordinary file\n",path);
        return 1;
    }
    if (!er_map("readelf",path,&m)) return 1;
    if (m.size<8) {
        fprintf(stderr,"readelf: Error: %s: Failed to read file's magic number\n",path);
        rc=1;
    } else if (!er_is_archive(&m)) {
        if (opt['c']) fprintf(stderr,"readelf: Error: File %s is not an archive so its index cannot be displayed.\n",path);
        if (many && m.size>=(m.data[4]==2?64:52)) printf("\nFile: %s\n",path);
        rc=object(m.data,m.size);
    } else {
        size_t next=0;
        struct er_member member;
        /* Standalone lint includes the index only for archives. */
        int show_index=opt['c'] || opt[LINT_ALL];
        int indexed=0,report=nr || opt[DYN] || opt[LTO];
        for (const char *p="hlSgsrnudVAIw";*p;p++) report|=opt[(int)*p];
        if (m.thin) {
            while (er_member(&m,&next,&member) && member.kind) {
                if (member.kind=='N' && member.size<8) {
                    fprintf(stderr,"readelf: Error: %s: long name table is too small, (size = %zu)\n",path,member.size);
                    er_unmap(&m);
                    return 1;
                }
            }
            next=0;
        }
        while (er_member(&m,&next,&member)) {
            if (member.kind) {
                if (show_index && member.kind!='N') archive_index(&m,&member),indexed=1;
                continue;
            }
            if (!report) continue;
            if (!er_contents("readelf",&m,&member)) { rc=1; continue; }
            char label[5120];
            snprintf(label,sizeof label,"%s%c%s%c",file,m.thin?'[':'(',member.name,m.thin?']':')');
            path=label;
            if (member.size>=52 && member.size>=(member.data[4]==2?64:52)) printf("\nFile: %s\n",path);
            rc|=object(member.data,member.size);
            path=file;
            er_unmap(&member.own);
        }
        if ((next?next:8)<m.size) {
            fprintf(stderr,"readelf: Error: %s: failed to read archive header\n",path);
            rc=1;
        }
        if (show_index && !indexed) {
            if (next) printf("%s has no archive index\n",path);
            fprintf(stderr,"readelf: Error: %s: unable to dump the index as none was found\n",path);
        }
    }
    er_unmap(&m);
    return rc;
}

/* DWARF records use both fixed-width fields and LEB128. A failed read
   exhausts just the current record. */
typedef struct {
    const unsigned char *data;
    size_t pos,end;
    int bad;
} Cursor;
static U take(Cursor *c,unsigned bytes)
{
    if (bytes>8 || c->end-c->pos<bytes) {
        c->bad=1;
        c->pos=c->end;
        return 0;
    }
    U value=0;
    for (unsigned i=0;i<bytes;i++)
        value|=(U)c->data[c->pos++]<<(8*(elf.swapped?bytes-1-i:i));
    return value;
}
static U leb(Cursor *c,int sign)
{
    U value=0;
    for (unsigned shift=0;shift<64;shift+=7) {
        unsigned b=take(c,1);
        value|=(U)(b&127)<<shift;
        if (!(b&128)) {
            if (sign && (b&64) && shift<57) value|=~0ULL<<(shift+7);
            return value;
        }
    }
    c->bad=1;
    return 0;
}
static const char *cstring(Cursor *c)
{
    const unsigned char *p=c->data+c->pos;
    const unsigned char *end=memchr(p,0,c->end-c->pos);
    if (!end) { c->bad=1; c->pos=c->end; return ""; }
    c->pos=end-c->data+1;
    return (const char *)p;
}
static Sec *named(const char *name)
{
    for (size_t i=1;i<elf.count;i++)
        if (!strcmp(section(i)->name,name)) return section(i);
    return NULL;
}
/* Other records may refer repeatedly to the same abbreviation or
   string table. Share the decompressed data for the life of the object. */
static struct debug_table {
    const char *name;
    const unsigned char *data;
    unsigned char *owned;
    U length;
} debug_tables[]={{.name=".debug_abbrev"},{.name=".debug_str"},{.name=".debug_line_str"}};

static const char *debug_string(const char *name,U off)
{
    struct debug_table *t=&debug_tables[!strcmp(name,".debug_str")?1:2];
    if (off>=t->length || !memchr(t->data+off,0,t->length-off)) return "";
    return (const char *)t->data+off;
}
static const char *dw_name(const char *const *names,size_t n,U index)
{
    return index<n && names[index]?names[index]:"unknown";
}
#define DW_NAME(a,i) dw_name(a,sizeof a/sizeof *a,i)
static const char *const tags[]={
    [1]="array_type",[2]="class_type",[4]="enumeration_type",[5]="formal_parameter",
    [11]="lexical_block",[13]="member",[15]="pointer_type",[16]="reference_type",
    [17]="compile_unit",[19]="structure_type",[21]="subroutine_type",[22]="typedef",
    [23]="union_type",[24]="unspecified_parameters",[28]="inheritance",[29]="inlined_subroutine",
    [33]="subrange_type",[36]="base_type",[38]="const_type",[40]="enumerator",[46]="subprogram",
    [52]="variable",[53]="volatile_type",[55]="restrict_type",[57]="namespace",[72]="call_site",
    [73]="call_site_parameter"
};
static const char *const attrs[]={
    [1]="sibling",[2]="location",[3]="name",[9]="ordering",[11]="byte_size",[12]="bit_offset",
    [13]="bit_size",[16]="stmt_list",[17]="low_pc",[18]="high_pc",[19]="language",
    [27]="comp_dir",[28]="const_value",[29]="containing_type",[32]="inline",[34]="lower_bound",
    [37]="producer",[39]="prototyped",[47]="upper_bound",[49]="abstract_origin",[50]="accessibility",
    [52]="artificial",[55]="count",[56]="data_member_location",[57]="decl_column",[58]="decl_file",
    [59]="decl_line",[60]="declaration",[62]="encoding",[63]="external",[64]="frame_base",
    [71]="specification",[73]="type",[85]="ranges",[87]="call_column",[88]="call_file",
    [89]="call_line",[110]="linkage_name",[122]="call_all_calls",[125]="call_return_pc",
    [127]="call_origin",[129]="call_tail_call",[126]="call_value"
};
static const char *const forms[]={
    [1]="addr",[3]="block2",[4]="block4",[5]="data2",[6]="data4",[7]="data8",[8]="string",
    [9]="block",[10]="block1",[11]="data1",[12]="flag",[13]="sdata",[14]="strp",[15]="udata",
    [16]="ref_addr",[17]="ref1",[18]="ref2",[19]="ref4",[20]="ref8",[21]="ref_udata",
    [22]="indirect",[23]="sec_offset",[24]="exprloc",[25]="flag_present",[31]="line_strp",
    [33]="implicit_const"
};

struct abbreviation { U tag; int children; size_t offset; };
static void abbreviations(Cursor a,struct abbreviation *table,size_t count)
{
    if (!table) printf("  Number TAG (%#zx)\n",a.pos);
    while (a.pos<a.end && !a.bad) {
        U code=leb(&a,0);
        if (!code) break;
        U tag=leb(&a,0);
        int children=take(&a,1);
        if (!table) printf("   %llu      DW_TAG_%s    [%s children]\n",code,DW_NAME(tags,tag),children?"has":"no");
        else if (code<count) table[code]=(struct abbreviation){tag,children,a.pos};
        while (a.pos<a.end && !a.bad) {
            U attr=leb(&a,0),form=leb(&a,0);
            if (!attr && !form) break;
            if (!table) printf("    DW_AT_%-12s DW_FORM_%s",(attr==0x2117?"GNU_all_call_sites":DW_NAME(attrs,attr)),DW_NAME(forms,form));
            if (form==33) {
                long long value=leb(&a,1);
                if (!table) printf(": %lld",value);
            }
            if (!table) putchar('\n');
        }
        if (!table) puts("    DW_AT value: 0     DW_FORM value: 0");
    }
    if (!table) putchar('\n');
}

static void attr_print(int show,const char *format,...)
{
    if (!show) return;
    va_list ap;
    va_start(ap,format);
    vprintf(format,ap);
    va_end(ap);
}

static void attribute(int show,Cursor *c,Cursor *a,U attr,U form,unsigned address_size,U start)
{
    U v=0;
    attr_print(show,"    <%zx>   DW_AT_%-12s: ",c->pos,(attr==0x2117?"GNU_all_call_sites":DW_NAME(attrs,attr)));
    switch (form) {
    case 1:attr_print(show,"%#llx",take(c,address_size));return;
    case 5:case 6:case 7:v=take(c,1U<<(form-4));break;
    case 8:attr_print(show,"%s",cstring(c));return;
    case 11:case 12:v=take(c,1);break;
    case 13:v=leb(c,1);break;
    case 14:case 31:
        v=take(c,4);
        attr_print(show,"(indirect %sstring, offset: %#llx): %s",form==31?"line ":"",v,
               debug_string(form==31?".debug_line_str":".debug_str",v));
        return;
    case 15:v=leb(c,0);break;
    case 16:case 17:case 18:case 19:case 20:case 21:
        v=form==21?leb(c,0):take(c,form==16?4:1U<<(form-17));
        attr_print(show,"<%#llx>",form==16?v:start+v);
        return;
    case 23:attr_print(show,"%#llx",take(c,4));return;
    case 24:case 10:case 9: {
        U n=form==10?take(c,1):leb(c,0);
        if (n>c->end-c->pos) { c->bad=1; return; }
        attr_print(show,"%llu byte block: ",n);
        Cursor expr=*c;
        expr.end=expr.pos+n;
        for (U i=0;i<n;i++) attr_print(show,"%llx ",take(c,1));
        switch (take(&expr,1)) {
        case 3:attr_print(show,"\t(DW_OP_addr: %llx)",take(&expr,address_size));break;
        case 0x91:attr_print(show,"\t(DW_OP_fbreg: %lld)",(long long)leb(&expr,1));break;
        case 0x9c:attr_print(show,"\t(DW_OP_call_frame_cfa)");break;
        default:break;
        }
        return;
    }
    case 25:v=1;break;
    case 33:v=leb(a,1);break;
    default:c->bad=1;return;
    }
    if (form==7 || attr==18) attr_print(show,"%#llx",v);
    else attr_print(show,"%lld",(long long)v);
    if (attr==19) attr_print(show,"\t(%s)",v==29?"C11":v==12?"ANSI C99":v==2?"non-ANSI C":v==33?"C++14":"unknown");
    if (attr==62) {
        static const char *const enc[]={NULL,"address","boolean","complex float","float","signed","signed char","unsigned","unsigned char"};
        attr_print(show,"\t(%s)",DW_NAME(enc,v));
    }
}
static void debug_info(Cursor all)
{
    struct debug_table *s=&debug_tables[0];
    if (!s->length) return;
    while (all.end-all.pos>=4) {
        U start=all.pos,n=take(&all,4);
        if (n>all.end-all.pos || !n) return;
        Cursor c=all;
        c.end=all.pos+=n;
        U version=take(&c,2),type=0,addr=0;
        if (version>=5) { type=take(&c,1); addr=take(&c,1); }
        U offset=take(&c,4);
        if (version<5) addr=take(&c,1);
        if (c.bad || offset>=s->length || (addr!=4 && addr!=8)) return;
        if (!dwarf_start) {
            printf("  Compilation Unit @ offset %#llx:\n   Length:        %#llx (32-bit)\n   Version:       %llu\n",start,n,version);
            if (type) printf("   Unit Type:     DW_UT_compile (%llu)\n",type);
            printf("   Abbrev Offset: %#llx\n   Pointer Size:  %llu\n",offset,addr);
        }
        Cursor abbrev={s->data,offset,s->length,0};
        size_t count=s->length<65536?s->length:65536;
        struct abbreviation *table=calloc(count,sizeof *table);
        if (!table) return;
        abbreviations(abbrev,table,count);
        int depth=0,hidden=0;
        while (c.pos<c.end && !c.bad) {
            size_t pos=c.pos;
            U code=leb(&c,0);
            int show=pos>=dwarf_start && (U)depth<dwarf_depth;
            if (show) {
                hidden=0;
                printf(" <%d><%zx>: Abbrev Number: %llu",depth,pos,code);
            } else if (pos>=dwarf_start && !hidden && dwarf_depth) {
                printf(" <%d><%zx>: ...\n",depth,pos);
                hidden=1;
            }
            if (!code) {
                if (show) putchar('\n');
                if (!depth) break;
                depth--;
                continue;
            }
            if (code>=count || !table[code].offset) { if (show) putchar('\n'); break; }
            if (show) printf(" (DW_TAG_%s)\n",DW_NAME(tags,table[code].tag));
            Cursor a=abbrev;
            a.pos=table[code].offset;
            while (!a.bad && !c.bad && a.pos<a.end) {
                U attr=leb(&a,0),form=leb(&a,0);
                if (!attr && !form) break;
                attribute(show,&c,&a,attr,form,addr,start);
                if (show) putchar('\n');
            }
            if (table[code].children) depth++;
        }
        free(table);
        if (!dwarf_start) putchar('\n');
    }
}

static void aranges(Cursor c)
{
    while (c.end-c.pos>=12) {
        U start=c.pos,n=take(&c,4),version=take(&c,2),off=take(&c,4);
        unsigned addr=take(&c,1),seg=take(&c,1);
        if ((addr!=4 && addr!=8) || n<8 || n>c.end-start-4) return;
        printf("  Length:                   %llu\n  Version:                  %llu\n"
               "  Offset into .debug_info:  %#llx\n  Pointer Size:             %u\n  Segment Size:             %u\n\n",n,version,off,addr,seg);
        printf("    %-*s   Length\n",addr*2,"Address");
        c.pos=start+16;
        while (c.pos+2*addr<=start+n+4) {
            U a=take(&c,addr),len=take(&c,addr);
            printf("    %0*llx %0*llx\n",addr*2,a,addr*2,len);
        }
        c.pos=start+n+4;
        putchar('\n');
    }
}

/* Standard DWARF 2-5 line machine, with the fixed-width and LEB forms
   used by GCC for file and directory tables. */
static void lines(Cursor c,int raw)
{
    U n=take(&c,4);
    if (n>c.end-c.pos) return;
    c.end=c.pos+n;
    U version=take(&c,2);
    unsigned address_size=w;
    if (version>=5) {
        address_size=take(&c,1);
        take(&c,1);
    }
    U length=take(&c,4);
    if (length>c.end-c.pos) return;
    size_t program=c.pos+length;
    unsigned unit=take(&c,1);
    unsigned max_ops=version>=4?take(&c,1):1;
    int initial=take(&c,1),bias=(int8_t)take(&c,1);
    unsigned range=take(&c,1),baseop=take(&c,1),args[256]={0};
    if (!range || !baseop || address_size>8) return;
    for (unsigned i=1;i<baseop;i++) args[i]=take(&c,1);
    if (raw) {
        printf("  Offset:                      0\n  Length:                      %llu\n  DWARF Version:               %llu\n",n,version);
        if (version>=5) printf("  Address size (bytes):        %u\n  Segment selector (bytes):    0\n",address_size);
        printf("  Prologue Length:             %llu\n  Minimum Instruction Length:  %u\n",length,unit);
        if (version>=4) printf("  Maximum Ops per Instruction: %u\n",max_ops);
        printf("  Initial value of 'is_stmt':  %d\n  Line Base:                   %d\n  Line Range:                  %u\n  Opcode Base:                 %u\n\n Opcodes:\n",initial,bias,range,baseop);
        for (unsigned i=1;i<baseop;i++) printf("  Opcode %u has %u arg%s\n",i,args[i],args[i]==1?"":"s");
    }
    const char *files[256]={0};
    if (version>=5) {
        for (int table=0;table<2;table++) {
            unsigned cols=take(&c,1);
            U content[256],form[256];
            for (unsigned j=0;j<cols;j++) {
                content[j]=leb(&c,0);
                form[j]=leb(&c,0);
            }
            U rows=leb(&c,0);
            if (rows>65536 || !cols) return;
            if (raw) {
                printf("\n The %s Table (offset %#zx, lines %llu, columns %u):\n  Entry",table?"File Name":"Directory",c.pos,rows,cols);
                for (unsigned j=0;j<cols;j++) if (content[j]!=1) printf("\t%s",content[j]==2?"Dir":"Value");
                puts("\tName");
            }
            for (U row=0;row<rows && !c.bad;row++) {
                const char *path_name="";
                U offset=0,path_form=0;
                if (raw) printf("  %llu",row);
                for (unsigned j=0;j<cols;j++) {
                    U value=0;
                    const char *name=NULL;
                    switch (form[j]) {
                    case 8:name=cstring(&c);break;
                    case 31:case 14:
                        value=take(&c,4);
                        name=debug_string(form[j]==31?".debug_line_str":".debug_str",value);
                        break;
                    case 11:value=take(&c,1);break;
                    case 5:value=take(&c,2);break;
                    case 6:value=take(&c,4);break;
                    case 15:value=leb(&c,0);break;
                    case 30:take(&c,8); take(&c,8);break;
                    default:return;
                    }
                    if (content[j]==1 && name) {
                        path_name=name; offset=value; path_form=form[j];
                        if (table && row<256) files[row]=name;
                    } else if (raw) printf("\t%llu",value);
                }
                if (raw) {
                    putchar('\t');
                    if (path_form==31 || path_form==14)
                        printf("(indirect %sstring, offset: %#llx): ",path_form==31?"line ":"",offset);
                    puts(path_name);
                }
            }
        }
    } else {
        unsigned dirs=0;
        while (c.pos<program) {
            const char *dir=cstring(&c);
            if (!*dir) break;
            dirs++;
            if (raw) printf("  %u\t%s\n",dirs,dir);
        }
        if (raw) {
            if (!dirs) puts("\n The Directory Table is empty.");
            printf("\n The File Name Table (offset %#zx):\n  Entry\tDir\tTime\tSize\tName\n",c.pos);
        }
        for (unsigned j=1;j<256 && c.pos<program;j++) {
            files[j]=cstring(&c);
            if (!*files[j]) break;
            U dir=leb(&c,0),time=leb(&c,0),size=leb(&c,0);
            if (raw) printf("  %u\t%llu\t%llu\t%llu\t%s\n",j,dir,time,size,files[j]);
        }
    }
    if (c.bad || !files[1]) return;
    if (raw) puts("\n Line Number Statements:");
    else printf("%s%s:\nFile name                        Line number    Starting address    View    Stmt\n",version<5?"CU: ":"",files[1]);
    c.pos=program;
    U addr=0,line=1,file=1,prev=~0ULL,view=0;
    int stmt=initial;
    while (c.pos<c.end && !c.bad) {
        if (raw) printf("  [0x%08zx]  ",c.pos);
        unsigned op=take(&c,1);
        int end=0;
        if (op>=baseop) {
            unsigned delta=(op-baseop)/range*unit;
            int change=bias+(int)((op-baseop)%range);
            addr+=delta;
            line+=change;
            if (raw) printf("Special opcode %u: advance Address by %u to %#llx and Line by %d to %llu\n",op-baseop,delta,addr,change,line);
        } else switch (op) {
        case 0: {
            U len=leb(&c,0);
            if (!len || len>c.end-c.pos) return;
            size_t next=c.pos+len;
            U ext=take(&c,1);
            if (ext==2) addr=take(&c,address_size);
            if (raw) {
                printf("Extended opcode %llu: ",ext);
                if (ext==2) printf("set Address to %#llx\n",addr);
                else if (ext==1) puts("End of Sequence\n");
                else putchar('\n');
            }
            c.pos=next;
            if (ext!=1) continue;
            end=1;
            break;
        }
        case 1:if (raw) puts("Copy");break;
        case 2: {
            U step=unit*leb(&c,0);
            addr+=step;
            if (raw) printf("Advance PC by %llu to %#llx\n",step,addr);
            continue;
        }
        case 3: {
            long long step=leb(&c,1);
            line+=step;
            if (raw) printf("Advance Line by %lld to %llu\n",step,line);
            continue;
        }
        case 5: {
            U col=leb(&c,0);
            if (raw) printf("Set column to %llu\n",col);
            continue;
        }
        case 4:file=leb(&c,0);continue;
        case 6:stmt=!stmt;continue;
        case 8:addr+=(255-baseop)/range*unit;continue;
        case 9:addr+=take(&c,2);continue;
        default:for (unsigned j=0;j<args[op];j++) leb(&c,0);continue;
        }
        if (raw) continue;
        const char *name=file<256 && files[file]?files[file]:"<unknown>";
        printf("%-36s",name);
        if (end) printf("%8s","-");
        else printf("%8llu",line);
        printf("%#20llx",addr);
        view=prev==addr?view+1:0;
        if (!end && view) printf("%8llu",view);
        if (!end && stmt) printf("%*sx",view?7:15,"");
        putchar('\n');
        prev=addr;
        if (end) {
            putchar('\n');
            addr=0; line=file=1; stmt=initial; prev=~0ULL;
        }
    }
    putchar('\n');
}

static const char *regname(U r)
{
    static const char *const x64[]={"rax","rdx","rcx","rbx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip"};
    static const char *const x32[]={"eax","ecx","edx","ebx","esp","ebp","esi","edi","eip"};
    static const char *const rv[]={"zero","ra","sp","gp","tp","t0","t1","t2","s0","s1",
        "a0","a1","a2","a3","a4","a5","a6","a7","s2","s3","s4","s5","s6","s7","s8","s9","s10","s11","t3","t4","t5","t6"};
    static const char *const loong[]={"$zero","$ra","$tp","$sp","$a0","$a1","$a2","$a3",
        "$a4","$a5","$a6","$a7","$t0","$t1","$t2","$t3","$t4","$t5","$t6","$t7","$t8","$r21",
        "$fp","$s0","$s1","$s2","$s3","$s4","$s5","$s6","$s7","$s8"};
    static char buf[32];
    if (large_sections() && r<17) return x64[r];
    if ((elf.machine==3 || elf.machine==6) && r<9) return x32[r];
    if (elf.machine==243 && r<32) return rv[r];
    if (elf.machine==258 && r<32) return loong[r];
    if (elf.machine==183 && r<31) snprintf(buf,sizeof buf,"x%llu",r);
    else if (elf.machine==3 && r>=11 && r<=18) snprintf(buf,sizeof buf,"st%llu",r-11);
    else if (elf.machine==22 && r==16) return "f0";
    else snprintf(buf,sizeof buf,"r%llu",r);
    return buf;
}
static const char *frame_reg(U r)
{
    static char buf[64];
    const char *name=regname(r);
    if (*name=='r' && !large_sections()) return name;
    snprintf(buf,sizeof buf,"r%llu (%s)",r,name);
    return buf;
}
static void frame_header(Sec *s)
{
    U p=s->offset;
    if (s->size<12 || num(p,1)!=1 || num(p+1,1)!=0x1b || num(p+2,1)!=3 || num(p+3,1)!=0x3b) return;
    U start=4+(U)(int32_t)num(p+4,4),count=num(p+8,4);
    if (count>(s->size-12)/8) return;
    printf("Contents of the %s section:\n\n  Version:                 1\n"
           "  Pointer Encoding Format: 0x1b (sdata4, pcrel)\n"
           "  Count Encoding Format:   0x3 (udata4, absolute)\n"
           "  Table Encoding Format:   0x3b (sdata4, datarel)\n"
           "  Start of frame section:  %#llx (offset: %#llx)\n"
           "  Entries in search table: %#llx\n",s->name,start-4,s->addr+start,count);
    for (U i=0;i<count;i++) {
        U val=(int32_t)num(p+12+i*8,4),fde=(int32_t)num(p+16+i*8,4);
        printf("  %#llx (offset: %#llx) -> %#llx fde=[%6llx]\n",val,s->addr+val,fde,fde-start);
    }
    putchar('\n');
}

static void cfa_expression(Cursor *c,int display)
{
    U n=leb(c,0);
    if (n>c->end-c->pos) { c->bad=1; return; }
    Cursor expr=*c;
    expr.end=c->pos+=n;
    if (!display) return;
    printf("  DW_CFA_def_cfa_expression (");
    const char *sep="";
    while (expr.pos<expr.end) {
        U op=take(&expr,1);
        printf("%sDW_OP_",sep);
        if (op>=0x70 && op<0x90)
            printf("breg%llu (%s): %lld",op-0x70,regname(op-0x70),(long long)leb(&expr,1));
        else if (op>=0x30 && op<0x50) printf("lit%llu",op-0x30);
        else printf("%s",op==0x1a?"and":op==0x22?"plus":op==0x24?"shl":op==0x2a?"ge":"unknown");
        sep="; ";
    }
    puts(")");
}

struct frame_state {
    U reg,offset;
    long long saved[32];
    int expression;
};
static void frame_row(struct frame_state *state,U mask,U ret,U pc,int heading)
{
    char field[64];
    if (heading) printf("   LOC%*s CFA      ",2*w-6,"");
    else {
        snprintf(field,sizeof field,"%s+%llu",regname(state->reg),state->offset);
        printf("%0*llx %-9s",2*w,pc,state->expression?"exp":field);
    }
    for (unsigned i=0;i<32;i++) if (mask&(1ULL<<i)) {
        if (heading) printf("%-6s",i==ret?"ra":regname(i));
        else {
            snprintf(field,sizeof field,"c%lld",state->saved[i]);
            printf("%-6s",state->saved[i]?field:"u");
        }
    }
    putchar('\n');
}

/* First determine which columns are used, then emit a row at each
   instruction boundary. The CIE provides the initial rules for an FDE. */
static void frame_rows(Cursor data,U pc,U code,U factor,U ret,struct frame_state *initial,int cie)
{
    U mask=ret<32?1ULL<<ret:0;
    if (cie) memset(initial,0,sizeof *initial);
    for (int pass=0;pass<2;pass++) {
        struct frame_state cur=*initial,saved=cur;
        Cursor c=data;
        int any=0;
        U loc=pc;
        while (c.pos<c.end && !c.bad) {
            U op=take(&c,1),r=op&63;
            if (!op) continue;
            any=1;
            if ((op>>6)==1 || (op>=2 && op<=4)) {
                if (pass) frame_row(&cur,mask,ret,loc,0);
                loc+=code*(op>=64?r:take(&c,1<<(op-2)));
            } else if (op>=128 || op==7 || op==8) {
                if (op<64) r=leb(&c,0);
                if (r>=32) break;
                mask|=1ULL<<r;
                cur.saved[r]=op>=192?initial->saved[r]:op>=128?(long long)(factor*leb(&c,0)):0;
            } else switch (op) {
            case 10:saved=cur;break;
            case 11:cur=saved;break;
            case 12:cur.reg=leb(&c,0);cur.offset=leb(&c,0);cur.expression=0;break;
            case 13:cur.reg=leb(&c,0);break;
            case 14:cur.offset=leb(&c,0);break;
            case 15:cfa_expression(&c,0);cur.expression=1;break;
            default:c.bad=1;break;
            }
        }
        if (!any) return;
        frame_row(&cur,mask,ret,loc,!pass);
        if (pass && cie) *initial=cur;
    }
}

static void frames(Cursor all,U address)
{
    U code=1,factor=-w,ret=0;
    struct frame_state initial={0};
    int interp=debug_opts['F'];
    unsigned encoding=0;
    while (all.end-all.pos>=4) {
        U start=all.pos,len=take(&all,4);
        if (!len) { printf("\n%08llx ZERO terminator\n\n\n",start); return; }
        if (len<4 || len>all.end-all.pos) return;
        Cursor c=all;
        c.end=all.pos+=len;
        U ref=take(&c,4),pc=0;
        printf("\n%08llx %0*llx %08llx ",start,2*w,len,ref);
        if (!ref) {
            U ver=take(&c,1);
            const char *aug=cstring(&c);
            code=leb(&c,0);
            factor=leb(&c,1);
            ret=leb(&c,0);
            if (interp) printf("CIE \"%s\" cf=%llu df=%lld ra=%llu\n",aug,code,(long long)factor,ret);
            else printf("CIE\n  Version:               %llu\n  Augmentation:          \"%s\"\n"
                   "  Code alignment factor: %llu\n  Data alignment factor: %lld\n  Return address column: %llu\n",
                   ver,aug,code,(long long)factor,ret);
            if (*aug=='z') {
                U n=leb(&c,0);
                if (n>c.end-c.pos) return;
                if (!interp) printf("  Augmentation data:    ");
                for (U j=0;j<n;j++) {
                    encoding=take(&c,1);
                    if (!interp) printf(" %02x",encoding);
                }
                if (!interp) putchar('\n');
            }
        } else {
            int width=(encoding&7)==3?4:w;
            pc=address+c.pos;
            U val=take(&c,width),size=take(&c,width);
            if ((encoding&0x70)==0x10) pc+=(width==4?(U)(int32_t)val:val);
            else pc=val;
            if (w==4) pc=(uint32_t)pc;
            printf("FDE cie=%08llx pc=%0*llx..%0*llx\n",start+4-ref,2*w,pc,2*w,pc+size);
            U n=leb(&c,0);
            if (n>c.end-c.pos) return;
            c.pos+=n;
        }
        if (interp) {
            frame_rows(c,pc,code,factor,ret,&initial,!ref);
            continue;
        }
        while (c.pos<c.end && !c.bad) {
            U op=take(&c,1),r=op&63;
            if ((op>>6)==1 || (op>=2 && op<=4)) {
                U step=code*(op>=64?r:take(&c,1<<(op-2)));
                pc+=step;
                printf("  DW_CFA_advance_loc%s: %llu to %0*llx\n",op==2?"1":op==3?"2":op==4?"4":"",step,w*2,pc);
            } else if ((op>>6)==2)
                printf("  DW_CFA_offset: %s at cfa%+lld\n",frame_reg(r),(long long)(factor*leb(&c,0)));
            else if ((op>>6)==3)
                printf("  DW_CFA_restore: %s\n",frame_reg(r));
            else switch (op) {
            case 0:puts("  DW_CFA_nop");break;
            case 7:case 8:case 13:
                r=leb(&c,0);
                printf("  DW_CFA_%s: %s\n",op==7?"undefined":op==8?"same_value":"def_cfa_register",frame_reg(r));
                break;
            case 10:puts("  DW_CFA_remember_state");break;
            case 11:puts("  DW_CFA_restore_state");break;
            case 12:
                r=leb(&c,0);
                printf("  DW_CFA_def_cfa: %s ofs %llu\n",frame_reg(r),leb(&c,0));
                break;
            case 15:cfa_expression(&c,1);break;
            case 14:printf("  DW_CFA_def_cfa_offset: %llu\n",leb(&c,0));break;
            default:c.bad=1;break;
            }
        }
    }
    putchar('\n');
}
static void debug_record(Sec *s,int code)
{
    U len=s->size;
    if (len>256*1024*1024) return;
    unsigned char *buf;
    if (compressed(s)) buf=expand_section(s,&len);
    else {
        buf=malloc(len);
        if (buf) memcpy(buf,elf.data+s->offset,len);
    }
    if (!buf) return;
    if (relocate(s,buf,len)<0) { free(buf); return; }
    Cursor c={buf,0,len,0};
    if (code=='l') puts("Raw dump of debug contents of section .debug_line:\n");
    else if (!dwarf_start || code!='i') printf("Contents of the %s section:\n\n",s->name);
    if (code=='i') debug_info(c);
    if (code=='a') abbreviations(c,NULL,0);
    if (code=='r') aranges(c);
    if (code=='f') frames(c,s->addr);
    if (code=='L' || code=='l') lines(c,code=='l');
    free(buf);
}
static void debug_sections(void)
{
    for (int j=0;j<3;j++) {
        struct debug_table *t=debug_tables+j;
        Sec *s=named(t->name);
        t->length=0;
        t->owned=NULL;
        if (!valid(s)) continue;
        if (compressed(s)) t->data=t->owned=expand_section(s,&t->length);
        else { t->data=elf.data+s->offset; t->length=s->size; }
    }
    for (size_t i=1;i<elf.count;i++) {
        Sec *s=section(i);
        if (!valid(s)) continue;
        if (debug_opts['i'] && !strcmp(s->name,".debug_info")) debug_record(s,'i');
        if (debug_opts['a'] && !strcmp(s->name,".debug_abbrev")) debug_record(s,'a');
        if (debug_opts['r'] && !strcmp(s->name,".debug_aranges")) debug_record(s,'r');
        if (debug_opts['l'] && !strcmp(s->name,".debug_line")) debug_record(s,'l');
        if (debug_opts[0] && !strcmp(s->name,".debug_line_str")) dump(s,'s');
        if (debug_opts['L'] && !strcmp(s->name,".debug_line")) debug_record(s,'L');
        if (debug_opts['f'] || debug_opts['F']) {
            if (!strcmp(s->name,".eh_frame_hdr")) frame_header(s);
            if (!strcmp(s->name,".eh_frame")) debug_record(s,'f');
        }
        if (debug_opts['s'] && !strcmp(s->name,".debug_str")) dump(s,'s');
        if (debug_opts['k'] && (!strcmp(s->name,".gnu_debuglink") || !strcmp(s->name,".gnu_debugaltlink"))) {
            U size=s->size;
            unsigned char *buf=NULL;
            if (compressed(s) && !(buf=expand_section(s,&size))) continue;
            const unsigned char *data=buf?buf:elf.data+s->offset;
            const char *file=(const char *)data;
            if (size && *file && memchr(file,0,size)) {
                printf("Contents of the %s section:\n\n  Separate debug info file: %s\n",s->name,file);
                if (!strcmp(s->name,".gnu_debuglink")) {
                    struct er_file view={.data=data,.size=size,.swapped=elf.swapped};
                    if (size>=4) printf("  CRC value: 0x%llx\n",(U)er_number(&view,size-4,4));
                } else {
                    U off=strlen(file)+1;
                    printf("  Build-ID (0x%llx bytes):\n",size-off);
                    for (;off<size;off++) printf(" %02x",data[off]);
                    putchar('\n');
                }
                putchar('\n');
            }
            free(buf);
        }
    }
    for (int j=0;j<3;j++) free(debug_tables[j].owned);
}
