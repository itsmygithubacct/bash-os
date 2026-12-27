/* SPDX-License-Identifier: MIT */
/* SMBIOS structures, decoded from the firmware tables or a saved image. */
#include <config.h>
#include <unistd.h>
#include <stdio.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include "loadables.h"
#include "finish-output.h"
#include "gnu-longopt.h"

typedef unsigned char byte;
typedef unsigned long long wide;
#define COUNT(a) (sizeof (a) / sizeof *(a))
#define SPEC "<OUT OF SPEC>"
#define UNKNOWN "Unknown"
#define LOOK(a,i) ((unsigned)(i) < COUNT(a) && (a)[i] ? (a)[i] : SPEC)
#define CHOICE(i,...) LOOK(((const char *const[]){__VA_ARGS__}),i)

static unsigned word(const byte *p) { return p[0] | p[1]<<8; }
static unsigned dword(const byte *p) { return word(p) | word(p+2)<<16; }
static wide quad(const byte *p) { return dword(p) | (wide)dword(p+4)<<32; }

static const struct { const char *name; byte type, offset; } keys[] = {
    {"bios-vendor",0,4}, {"bios-version",0,5}, {"bios-release-date",0,8},
    {"bios-revision",0,20}, {"firmware-revision",0,22},
    {"system-manufacturer",1,4}, {"system-product-name",1,5},
    {"system-version",1,6}, {"system-serial-number",1,7}, {"system-uuid",1,8},
    {"system-sku-number",1,25}, {"system-family",1,26},
    {"baseboard-manufacturer",2,4}, {"baseboard-product-name",2,5},
    {"baseboard-version",2,6}, {"baseboard-serial-number",2,7}, {"baseboard-asset-tag",2,8},
    {"chassis-manufacturer",3,4}, {"chassis-type",3,5}, {"chassis-version",3,6},
    {"chassis-serial-number",3,7}, {"chassis-asset-tag",3,8},
    {"processor-family",4,6}, {"processor-manufacturer",4,7},
    {"processor-version",4,16}, {"processor-frequency",4,22}
};
static const struct { const char *name; int types[6]; } groups[] = {
    {"bios",{0,13,-1}}, {"system",{1,12,15,23,32,-1}}, {"baseboard",{2,10,41,-1}},
    {"chassis",{3,-1}}, {"processor",{4,-1}}, {"memory",{5,6,16,17,-1}},
    {"cache",{7,-1}}, {"connector",{8,-1}}, {"slot",{9,-1}}
};
static struct {
    int quiet, raw, exact, nosys, filter, handle, key, oem;
    byte selected[256];
    const char *from, *dest, *mem;
    unsigned version;
} opt;

static void keywords(int strings, int error)
{
    FILE *fp = error ? stderr : stdout;
    if (error) fprintf(fp,"Valid %s keywords are:\n",strings ? "string" : "type");
    for (unsigned i=0; i<(strings ? COUNT(keys) : COUNT(groups)); ++i)
        fprintf(fp,"%s%s\n",error ? "  " : "",strings ? keys[i].name : groups[i].name);
}

static int select_types(const char *a)
{
    opt.filter=1;
    for (unsigned i=0; i<COUNT(groups); i++)
        if (!strcasecmp(a,groups[i].name)) {
            for (const int *t=groups[i].types; *t>=0; ++t) opt.selected[*t]=1;
            return 0;
        }
    while (*a) {
        char *end;
        unsigned long n=strtoul(a,&end,0);
        if (a==end || (*end && *end!=',')) {
            fprintf(stderr,"Invalid type keyword: %s\n",a);
            keywords(0,1);
            return 2;
        }
        if (n>255) {
            fprintf(stderr,"Invalid type number: %lu\n",n);
            return 2;
        }
        opt.selected[n]=1;
        while (*end==',') ++end;
        a=end;
    }
    return 0;
}

static void usage(void)
{
    puts("Usage: dmidecode [OPTIONS]\n"
         " -d, --dev-mem FILE    Use FILE for physical memory\n"
         " -h, --help            Show this summary\n"
         " -q, --quiet           Omit headers and references\n"
         "     --no-quirks       Skip firmware corrections\n"
         " -s, --string KEYWORD  Print a single field\n"
         "     --list-strings    Show field names\n"
         " -t, --type TYPE       Select a group or numeric types\n"
         "     --list-types      Show group names\n"
         " -H, --handle HANDLE   Select a record by handle\n"
         " -u, --dump            Print hexadecimal records\n"
         "     --dump-bin FILE   Save a binary table image\n"
         "     --from-dump FILE  Decode a saved image\n"
         "     --no-sysfs        Bypass the kernel tables\n"
         "     --oem-string N    Print OEM string N or count\n"
         " -V, --version         Show the program version");
}

static int run(void);
static int options(WORD_LIST *list)
{
    enum { EXACT=BOS_OPT_FIRST, STRINGS, TYPES, SAVE, FROM, NOSYS, OEM };
    static const struct bos_longopt longs[]={
        {"dev-mem",1,'d'},{"help",0,'h'},{"quiet",0,'q'},{"no-quirks",0,EXACT},
        {"string",1,'s'},{"list-strings",0,STRINGS},{"type",1,'t'},{"list-types",0,TYPES},
        {"handle",1,'H'},{"dump",0,'u'},{"dump-bin",1,SAVE},{"from-dump",1,FROM},
        {"no-sysfs",0,NOSYS},{"oem-string",1,OEM},{"version",0,'V'},{NULL,0,0}
    };
    bos_getopt g;
    bos_getopt_init(&g,"dmidecode","d:hqs:t:H:uV",longs,list);
    g.no_hint=1;
    int c,help=0,version=0;
    opt.mem="/dev/mem";
    opt.handle=opt.key=opt.oem=-1;
    while ((c=bos_getopt_next(&g))!=-1) {
        const char *a=g.optarg;
        char *end;
        unsigned long n;
        switch (c) {
        case 'h': help=1; break;
        case 'V': version=1; break;
        case 'd': opt.mem=a; break;
        case 'q': opt.quiet=1; break;
        case 'u': opt.raw=1; break;
        case NOSYS: opt.nosys=1; break;
        case EXACT: opt.exact=1; break;
        case SAVE: opt.dest=a; break;
        case FROM: opt.from=a; break;
        case STRINGS: case TYPES: keywords(c==STRINGS,0); return 0;
        case 'H':
            n=strtoul(a,&end,0);
            if (end==a || n>65535 || *end) {
                fprintf(stderr,"Invalid handle number: %s\n",a);
                return 2;
            }
            opt.handle=n;
            break;
        case 't': if (select_types(a)) return 2; break;
        case 's': case OEM:
            if (opt.key>=0 || opt.oem>=0) {
                fputs("Only one string can be specified\n",stderr);
                return 2;
            }
            opt.quiet=1;
            if (c=='s') {
                for (unsigned i=0;i<COUNT(keys);i++)
                    if (!strcasecmp(a,keys[i].name)) opt.key=i;
                if (opt.key<0) {
                    fprintf(stderr,"Invalid string keyword: %s\n",a);
                    keywords(1,1);
                    return 2;
                }
            } else if (!strcmp(a,"count")) opt.oem=0;
            else {
                n=strtoul(a,&end,10);
                if (!n || n>255 || *end) {
                    fprintf(stderr,"Invalid OEM string number: %s\n",a);
                    return 2;
                }
                opt.oem=n;
            }
            break;
        default:
            if (g.longname) c=!strcmp(g.longname,"string")?'s':!strcmp(g.longname,"type")?'t':0;
            else if (g.word && g.word[1]!='-') c=g.optopt;
            if (c=='s' || c=='t') {
                fputs(c=='s'?"String keyword expected\n":"Type number or keyword expected\n",stderr);
                keywords(c=='s',1);
            }
            return 2;
        }
    }
    if ((opt.key>=0 || opt.oem>=0)+opt.filter+(opt.handle>=0)+!!opt.dest>1) {
        fputs("Options --string, --type, --handle and --dump-bin are mutually exclusive\n",stderr);
        return 2;
    }
    if (opt.dest && opt.from) {
        fputs("Options --from-dump and --dump-bin are mutually exclusive\n",stderr);
        return 2;
    }
    if (help) usage();
    else if (version) puts("3.6");
    else return run();
    return 0;
}

static WORD_LIST *arguments;
static void main_part(int argc, char **argv)
{
    (void)argc; (void)argv;
    _exit(bos_finish_output(options(arguments)));
}
int dmidecode_builtin(WORD_LIST *list)
{
    arguments=list;
    return bos_run_apart_output(list,main_part);
}
char *dmidecode_doc[]={"Inspect SMBIOS hardware records or a saved DMI table.",NULL};
struct builtin dmidecode_struct={
    "dmidecode",dmidecode_builtin,BUILTIN_ENABLED,dmidecode_doc,"dmidecode [OPTIONS]",0
};
static const char *const families[] = {
    [1]="Other", [2]="Unknown", [3]="8086", [4]="80286", [5]="80386", [6]="80486", [7]="8087",
    [8]="80287", [9]="80387", [10]="80487", [11]="Pentium", [12]="Pentium Pro", [13]="Pentium II",
    [14]="Pentium MMX", [15]="Celeron", [16]="Pentium II Xeon", [17]="Pentium III", [18]="M1",
    [19]="M2", [20]="Celeron M", [21]="Pentium 4 HT", [22]="Intel", [24]="Duron", [25]="K5",
    [26]="K6", [27]="K6-2", [28]="K6-3", [29]="Athlon", [30]="AMD29000", [31]="K6-2+",
    [32]="Power PC", [33]="Power PC 601", [34]="Power PC 603", [35]="Power PC 603+",
    [36]="Power PC 604", [37]="Power PC 620", [38]="Power PC x704", [39]="Power PC 750",
    [40]="Core Duo", [41]="Core Duo Mobile", [42]="Core Solo Mobile", [43]="Atom", [44]="Core M",
    [45]="Core m3", [46]="Core m5", [47]="Core m7", [48]="Alpha", [49]="Alpha 21064",
    [50]="Alpha 21066", [51]="Alpha 21164", [52]="Alpha 21164PC", [53]="Alpha 21164a",
    [54]="Alpha 21264", [55]="Alpha 21364", [56]="Turion II Ultra Dual-Core Mobile M",
    [57]="Turion II Dual-Core Mobile M", [58]="Athlon II Dual-Core M", [59]="Opteron 6100",
    [60]="Opteron 4100", [61]="Opteron 6200", [62]="Opteron 4200", [63]="FX", [64]="MIPS",
    [65]="MIPS R4000", [66]="MIPS R4200", [67]="MIPS R4400", [68]="MIPS R4600", [69]="MIPS R10000",
    [70]="C-Series", [71]="E-Series", [72]="A-Series", [73]="G-Series", [74]="Z-Series",
    [75]="R-Series", [76]="Opteron 4300", [77]="Opteron 6300", [78]="Opteron 3300", [79]="FirePro",
    [80]="SPARC", [81]="SuperSPARC", [82]="MicroSPARC II", [83]="MicroSPARC IIep",
    [84]="UltraSPARC", [85]="UltraSPARC II", [86]="UltraSPARC IIi", [87]="UltraSPARC III",
    [88]="UltraSPARC IIIi", [96]="68040", [97]="68xxx", [98]="68000", [99]="68010", [100]="68020",
    [101]="68030", [102]="Athlon X4", [103]="Opteron X1000", [104]="Opteron X2000",
    [105]="Opteron A-Series", [106]="Opteron X3000", [107]="Zen", [112]="Hobbit",
    [120]="Crusoe TM5000", [121]="Crusoe TM3000", [122]="Efficeon TM8000", [128]="Weitek",
    [130]="Itanium", [131]="Athlon 64", [132]="Opteron", [133]="Sempron", [134]="Turion 64",
    [135]="Dual-Core Opteron", [136]="Athlon 64 X2", [137]="Turion 64 X2",
    [138]="Quad-Core Opteron", [139]="Third-Generation Opteron", [140]="Phenom FX",
    [141]="Phenom X4", [142]="Phenom X2", [143]="Athlon X2", [144]="PA-RISC", [145]="PA-RISC 8500",
    [146]="PA-RISC 8000", [147]="PA-RISC 7300LC", [148]="PA-RISC 7200", [149]="PA-RISC 7100LC",
    [150]="PA-RISC 7100", [160]="V30", [161]="Quad-Core Xeon 3200", [162]="Dual-Core Xeon 3000",
    [163]="Quad-Core Xeon 5300", [164]="Dual-Core Xeon 5100", [165]="Dual-Core Xeon 5000",
    [166]="Dual-Core Xeon LV", [167]="Dual-Core Xeon ULV", [168]="Dual-Core Xeon 7100",
    [169]="Quad-Core Xeon 5400", [170]="Quad-Core Xeon", [171]="Dual-Core Xeon 5200",
    [172]="Dual-Core Xeon 7200", [173]="Quad-Core Xeon 7300", [174]="Quad-Core Xeon 7400",
    [175]="Multi-Core Xeon 7400", [176]="Pentium III Xeon", [177]="Pentium III Speedstep",
    [178]="Pentium 4", [179]="Xeon", [180]="AS400", [181]="Xeon MP", [182]="Athlon XP",
    [183]="Athlon MP", [184]="Itanium 2", [185]="Pentium M", [186]="Celeron D", [187]="Pentium D",
    [188]="Pentium EE", [189]="Core Solo", [190]="Core 2 or K7", [191]="Core 2 Duo",
    [192]="Core 2 Solo", [193]="Core 2 Extreme", [194]="Core 2 Quad", [195]="Core 2 Extreme Mobile",
    [196]="Core 2 Duo Mobile", [197]="Core 2 Solo Mobile", [198]="Core i7",
    [199]="Dual-Core Celeron", [200]="IBM390", [201]="G4", [202]="G5", [203]="ESA/390 G6",
    [204]="z/Architecture", [205]="Core i5", [206]="Core i3", [207]="Core i9", [210]="C7-M",
    [211]="C7-D", [212]="C7", [213]="Eden", [214]="Multi-Core Xeon", [215]="Dual-Core Xeon 3xxx",
    [216]="Quad-Core Xeon 3xxx", [217]="Nano", [218]="Dual-Core Xeon 5xxx",
    [219]="Quad-Core Xeon 5xxx", [221]="Dual-Core Xeon 7xxx", [222]="Quad-Core Xeon 7xxx",
    [223]="Multi-Core Xeon 7xxx", [224]="Multi-Core Xeon 3400", [228]="Opteron 3000",
    [229]="Sempron II", [230]="Embedded Opteron Quad-Core", [231]="Phenom Triple-Core",
    [232]="Turion Ultra Dual-Core Mobile", [233]="Turion Dual-Core Mobile",
    [234]="Athlon Dual-Core", [235]="Sempron SI", [236]="Phenom II", [237]="Athlon II",
    [238]="Six-Core Opteron", [239]="Sempron M", [250]="i860", [251]="i960", [256]="ARMv7",
    [257]="ARMv8", [258]="ARMv9", [259]="ARM", [260]="SH-3", [261]="SH-4", [280]="ARM",
    [281]="StrongARM", [300]="6x86", [301]="MediaGX", [302]="MII", [320]="WinChip", [350]="DSP",
    [500]="Video Processor",
    [512]="RV32",
    [513]="RV64",
    [514]="RV128",
    [600]="LoongArch",
    [601]="Loongson 1",
    [602]="Loongson 2",
    [603]="Loongson 3",
    [604]="Loongson 2K",
    [605]="Loongson 3A",
    [606]="Loongson 3B",
    [607]="Loongson 3C",
    [608]="Loongson 3D",
    [609]="Loongson 3E",
    [610]="Dual-Core Loongson 2K 2xxx",
    [620]="Quad-Core Loongson 3A 5xxx",
    [621]="Multi-Core Loongson 3A 5xxx",
    [622]="Quad-Core Loongson 3B 5xxx",
    [623]="Multi-Core Loongson 3B 5xxx",
    [624]="Multi-Core Loongson 3C 5xxx",
    [625]="Multi-Core Loongson 3D 5xxx",
};
static const char *const cases[] = {
    [1]="Other", [2]="Unknown", [3]="Desktop", [4]="Low Profile Desktop", [5]="Pizza Box",
    [6]="Mini Tower", [7]="Tower", [8]="Portable", [9]="Laptop", [10]="Notebook", [11]="Hand Held",
    [12]="Docking Station", [13]="All In One", [14]="Sub Notebook", [15]="Space-saving",
    [16]="Lunch Box", [17]="Main Server Chassis", [18]="Expansion Chassis", [19]="Sub Chassis",
    [20]="Bus Expansion Chassis", [21]="Peripheral Chassis", [22]="RAID Chassis",
    [23]="Rack Mount Chassis", [24]="Sealed-case PC", [25]="Multi-system", [26]="CompactPCI",
    [27]="AdvancedTCA", [28]="Blade", [29]="Blade Enclosing", [30]="Tablet", [31]="Convertible",
    [32]="Detachable", [33]="IoT Gateway", [34]="Embedded PC", [35]="Mini PC", [36]="Stick PC",
};
static const char *const upgrades[] = {
    [1]="Other", [2]="Unknown", [3]="Daughter Board", [4]="ZIF Socket",
    [5]="Replaceable Piggy Back", [6]="None", [7]="LIF Socket", [8]="Slot 1", [9]="Slot 2",
    [10]="370-pin Socket", [11]="Slot A", [12]="Slot M", [13]="Socket 423",
    [14]="Socket A (Socket 462)", [15]="Socket 478", [16]="Socket 754", [17]="Socket 940",
    [18]="Socket 939", [19]="Socket mPGA604", [20]="Socket LGA771", [21]="Socket LGA775",
    [22]="Socket S1", [23]="Socket AM2", [24]="Socket F (1207)", [25]="Socket LGA1366",
    [26]="Socket G34", [27]="Socket AM3", [28]="Socket C32", [29]="Socket LGA1156",
    [30]="Socket LGA1567", [31]="Socket PGA988A", [32]="Socket BGA1288", [33]="Socket rPGA988B",
    [34]="Socket BGA1023", [35]="Socket BGA1224", [36]="Socket BGA1155", [37]="Socket LGA1356",
    [38]="Socket LGA2011", [39]="Socket FS1", [40]="Socket FS2", [41]="Socket FM1",
    [42]="Socket FM2", [43]="Socket LGA2011-3", [44]="Socket LGA1356-3", [45]="Socket LGA1150",
    [46]="Socket BGA1168", [47]="Socket BGA1234", [48]="Socket BGA1364", [49]="Socket AM4",
    [50]="Socket LGA1151", [51]="Socket BGA1356", [52]="Socket BGA1440", [53]="Socket BGA1515",
    [54]="Socket LGA3647-1", [55]="Socket SP3", [56]="Socket SP3r2", [57]="Socket LGA2066",
    [58]="Socket BGA1392", [59]="Socket BGA1510", [60]="Socket BGA1528", [61]="Socket LGA4189",
    [62]="Socket LGA1200", [63]="Socket LGA4677", [64]="Socket LGA1700", [65]="Socket BGA1744",
    [66]="Socket BGA1781", [67]="Socket BGA1211", [68]="Socket BGA2422", [69]="Socket LGA1211",
    [70]="Socket LGA2422", [71]="Socket LGA5773", [72]="Socket BGA5773", [73]="Socket AM5",
    [74]="Socket SP5", [75]="Socket SP6", [76]="Socket BGA883", [77]="Socket BGA1190",
    [78]="Socket BGA4129", [79]="Socket LGA4710", [80]="Socket LGA7529",
};
static const char *const bios_bits[] = {
    [0]="ISA is supported", [1]="MCA is supported", [2]="EISA is supported", [3]="PCI is supported",
    [4]="PC Card (PCMCIA) is supported", [5]="PNP is supported", [6]="APM is supported",
    [7]="BIOS is upgradeable", [8]="BIOS shadowing is allowed", [9]="VLB is supported",
    [10]="ESCD support is available", [11]="Boot from CD is supported",
    [12]="Selectable boot is supported", [13]="BIOS ROM is socketed",
    [14]="Boot from PC Card (PCMCIA) is supported", [15]="EDD is supported",
    [16]="Japanese floppy for NEC 9800 1.2 MB is supported (int 13h)",
    [17]="Japanese floppy for Toshiba 1.2 MB is supported (int 13h)",
    [18]="5.25\"/360 kB floppy services are supported (int 13h)",
    [19]="5.25\"/1.2 MB floppy services are supported (int 13h)",
    [20]="3.5\"/720 kB floppy services are supported (int 13h)",
    [21]="3.5\"/2.88 MB floppy services are supported (int 13h)",
    [22]="Print screen service is supported (int 5h)",
    [23]="8042 keyboard services are supported (int 9h)",
    [24]="Serial services are supported (int 14h)", [25]="Printer services are supported (int 17h)",
    [26]="CGA/mono video services are supported (int 10h)", [27]="NEC PC-98",
    [28]="ACPI is supported", [29]="USB legacy is supported", [30]="AGP is supported",
    [31]="I2O boot is supported", [32]="LS-120 boot is supported",
    [33]="ATAPI Zip drive boot is supported", [34]="IEEE 1394 boot is supported",
    [35]="Smart battery is supported", [36]="BIOS boot specification is supported",
    [37]="Function key-initiated network boot is supported",
    [38]="Targeted content distribution is supported", [39]="UEFI is supported",
    [40]="System is a virtual machine", [41]="Manufacturing mode is supported",
    [42]="Manufacturing mode is enabled",
};
static const char *const cpu_bits[] = {
    [0]="FPU (Floating-point unit on-chip)", [1]="VME (Virtual mode extension)",
    [2]="DE (Debugging extension)", [3]="PSE (Page size extension)", [4]="TSC (Time stamp counter)",
    [5]="MSR (Model specific registers)", [6]="PAE (Physical address extension)",
    [7]="MCE (Machine check exception)", [8]="CX8 (CMPXCHG8 instruction supported)",
    [9]="APIC (On-chip APIC hardware supported)", [11]="SEP (Fast system call)",
    [12]="MTRR (Memory type range registers)", [13]="PGE (Page global enable)",
    [14]="MCA (Machine check architecture)", [15]="CMOV (Conditional move instruction supported)",
    [16]="PAT (Page attribute table)", [17]="PSE-36 (36-bit page size extension)",
    [18]="PSN (Processor serial number present and enabled)",
    [19]="CLFSH (CLFLUSH instruction supported)", [21]="DS (Debug store)",
    [22]="ACPI (ACPI supported)", [23]="MMX (MMX technology supported)",
    [24]="FXSR (FXSAVE and FXSTOR instructions supported)", [25]="SSE (Streaming SIMD extensions)",
    [26]="SSE2 (Streaming SIMD extensions 2)", [27]="SS (Self-snoop)", [28]="HTT (Multi-threading)",
    [29]="TM (Thermal monitor supported)", [31]="PBE (Pending break enabled)",
};

/* Only complete, double-NUL terminated records reach the field decoders.
   The index is local to the current string-set. Preserve bytes for -u. */
static const char *strings[256];
static const char *str(unsigned i)
{
    return strings[i] ? strings[i] : "<BAD INDEX>";
}

static void hex(const byte *p, size_t n)
{
    for (size_t i=0;i<n;i++)
        printf("%s%02X",i%16 ? " " : i ? "\n\t\t" : "\t\t",p[i]);
    putchar('\n');
}

static void raw_record(byte *p)
{
    puts("\tHeader and Data:");
    hex(p,p[1]);
    p+=p[1];
    if (*p) puts("\tStrings:");
    while (*p) {
        size_t n=strlen((char *)p);
        if (opt.raw) hex(p,n+1);
        printf("\t\t");
        for (size_t i=0;i<n;i++) putchar(p[i]<32 || p[i]>=127 ? '.' : p[i]);
        putchar('\n');
        p+=n+1;
    }
}

static void uuid(const byte *p)
{
    static const byte order[]={3,2,1,0,5,4,7,6};
    int i;
    for (i=1;i<16 && p[i]==p[0];i++);
    if (i==16 && (!*p || *p==255)) {
        puts(*p?"Not Present":"Not Settable");
        return;
    }
    for (i=0;i<16;i++) {
        if (i==4 || i==6 || i==8 || i==10) putchar('-');
        printf("%02x",p[i<8 && opt.version>=0x20600 ? order[i] : i]);
    }
    putchar('\n');
}

static unsigned family(const byte *p)
{
    return p[6]==254 && p[1]>=42 ? word(p+40) : p[6];
}

static void frequency(unsigned mhz)
{
    if (mhz) printf("%u MHz\n",mhz);
    else puts(UNKNOWN);
}

/* Keep table output and diagnostics in record order when both streams
   are redirected to the same file. */
static void diagnostic(const char *format, ...) __attribute__((format(printf,1,2)));
static void diagnostic(const char *format, ...)
{
    va_list ap;
    fflush(stdout);
    va_start(ap,format);
    vfprintf(stderr,format,ap);
    va_end(ap);
}

static void one_field(const byte *p)
{
    if (opt.oem>=0) {
        if (*p!=11) return;
        if (p[1]<5) {
            diagnostic("No OEM string number %d\n",opt.oem);
            return;
        }
        if (!opt.oem) printf("%u\n",p[4]);
        else if (opt.oem>p[4]) diagnostic("No OEM string number %d\n",opt.oem);
        else puts(str(opt.oem));
        return;
    }
    unsigned i=keys[opt.key].offset;
    if (*p!=keys[opt.key].type || p[1]<=i) return;
    if (*p==0 && i>=20) {
        if (p[1]>i+1 && p[i]!=255 && p[i+1]!=255) printf("%u.%u\n",p[i],p[i+1]);
    } else if (*p==1 && i==8) {
        if (p[1]>=24) uuid(p+8);
    } else if (*p==3 && i==5) puts(LOOK(cases,p[5]&127));
    else if (*p==4 && i==6) puts(LOOK(families,family(p)));
    else if (*p==4 && i==22) {
        if (p[1]>=24) frequency(word(p+22));
    } else puts(str(p[i]));
}

static void field(const char *label, const char *s)
{
    printf("\t%s: %s\n",label,s);
}

static void reference(const char *label, unsigned handle)
{
    if (!opt.quiet) printf("\t%s: 0x%04X\n",label,handle);
}

static void size_unit(wide n, int unit)
{
    static const char *const units[]={"bytes","kB","MB","GB","TB","PB","EB"};
    while (n && !(n%1024) && unit<6) { n/=1024; ++unit; }
    printf("%llu %s\n",n,units[unit]);
}

static void bits(unsigned flags,const char *const *labels,unsigned count,int lines)
{
    if (!flags) printf(" None");
    for (unsigned i=0;i<count;i++)
        if ((flags>>i & 1) && labels[i]) printf("%s%s",lines?"\n\t\t":" ",labels[i]);
    putchar('\n');
}
#define BITS(f,l,...) bits(f,((const char *const[]){__VA_ARGS__}),COUNT(((const char *const[]){__VA_ARGS__})),l)
#define S(i) str(p[i])
#define W(i) word(p+(i))
#define D(i) dword(p+(i))
#define Q(i) quad(p+(i))

static void bios(const byte *p)
{
    unsigned n=p[1];
    if (n<18) return;
    field("Vendor",S(4));
    field("Version",S(5));
    field("Release Date",S(8));
    if (W(6)) {
        printf("\tAddress: 0x%04X0\n\tRuntime Size: ",W(6));
        size_unit((65536-W(6))*16,0);
    }
    printf("\tROM Size: ");
    if (p[9]!=255) size_unit((p[9]+1)*64,1);
    else if (n>=26) printf("%u %s\n",W(24)&16383,CHOICE(W(24)>>14,"MB","GB"));
    else puts("16 MB");
    puts("\tCharacteristics:");
    if (p[10]&8) puts("\t\tBIOS characteristics not supported");
    else for (unsigned i=4;i<32;i++)
        if (D(10)>>i & 1) printf("\t\t%s\n",bios_bits[i-4]);
    for (unsigned i=0;i<15 && 18+i/8<n;i++)
        if (p[18+i/8]>>(i%8) & 1) printf("\t\t%s\n",bios_bits[i+28]);
    if (n>=24) {
        if (p[20]!=255 && p[21]!=255) printf("\tBIOS Revision: %u.%u\n",p[20],p[21]);
        if (p[22]!=255 && p[23]!=255) printf("\tFirmware Revision: %u.%u\n",p[22],p[23]);
    }
}

static const char *const short_names[] = {
    [0]="BIOS", [1]="System", [2]="Base Board", [3]="Chassis", [4]="Processor",
    [5]="Memory Controller", [6]="Memory Module", [7]="Cache", [8]="Port Connector",
    [9]="System Slots", [10]="On Board Devices", [11]="OEM Strings",
    [12]="System Configuration Options", [13]="BIOS Language", [14]="Group Associations",
    [15]="System Event Log", [16]="Physical Memory Array", [17]="Memory Device",
    [18]="32-bit Memory Error", [19]="Memory Array Mapped Address",
    [20]="Memory Device Mapped Address", [21]="Built-in Pointing Device", [22]="Portable Battery",
    [23]="System Reset", [24]="Hardware Security", [25]="System Power Controls",
    [26]="Voltage Probe", [27]="Cooling Device", [28]="Temperature Probe",
    [29]="Electrical Current Probe", [30]="Out-of-band Remote Access",
    [31]="Boot Integrity Services", [32]="System Boot", [33]="64-bit Memory Error",
    [34]="Management Device", [35]="Management Device Component",
    [36]="Management Device Threshold Data", [37]="Memory Channel", [38]="IPMI Device",
    [39]="Power Supply", [40]="Additional Information", [41]="Onboard Device",
    [42]="Management Controller Host Interface", [43]="TPM Device", [44]="Processor",
    [45]="Firmware",
};
static const char *const board_types[]={NULL,UNKNOWN,"Other","Server Blade","Connectivity Switch",
    "System Management Module","Processor Module","I/O Module","Memory Module","Daughter Board",
    "Motherboard","Processor+Memory Module","Processor+I/O Module","Interconnect Board"};

static void identity(const byte *p)
{
    unsigned n=p[1];
    if (n<8) return;
    field("Manufacturer",S(4));
    field("Product Name",S(5));
    field("Version",S(6));
    field("Serial Number",S(7));
    if (*p==1) {
        if (n<25) return;
        printf("\tUUID: ");
        uuid(p+8);
        field("Wake-up Type",CHOICE(p[24],"Reserved","Other",UNKNOWN,"APM Timer","Modem Ring",
                                   "LAN Remote","Power Switch","PCI PME#","AC Power Restored"));
        if (n>=27) {
            field("SKU Number",S(25));
            field("Family",S(26));
        }
    } else if (n>=9) {
        field("Asset Tag",S(8));
        if (n<10) return;
        printf("\tFeatures:");
        BITS(p[9]&31,1,"Board is a hosting board","Board requires at least one daughter board",
             "Board is removable","Board is replaceable","Board is hot swappable");
        if (n<14) return;
        field("Location In Chassis",S(10));
        reference("Chassis Handle",W(11));
        field("Type",LOOK(board_types,p[13]));
        if (!opt.quiet && n>=15 && n>=15u+2*p[14]) {
            printf("\tContained Object Handles: %u\n",p[14]);
            for (int i=0;i<p[14];i++) printf("\t\t0x%04X\n",W(15+2*i));
        }
    }
}

static void chassis(const byte *p)
{
    static const char *const states[]={NULL,"Other",UNKNOWN,"Safe","Warning","Critical","Non-recoverable"};
    unsigned n=p[1];
    if (n<9) return;
    field("Manufacturer",S(4));
    field("Type",LOOK(cases,p[5]&127));
    field("Lock",p[5]&128?"Present":"Not Present");
    field("Version",S(6));
    field("Serial Number",S(7));
    field("Asset Tag",S(8));
    if (n<13) return;
    field("Boot-up State",LOOK(states,p[9]));
    field("Power Supply State",LOOK(states,p[10]));
    field("Thermal State",LOOK(states,p[11]));
    field("Security Status",CHOICE(p[12],NULL,"Other",UNKNOWN,"None",
        "External Interface Locked Out","External Interface Enabled"));
    if (n<17) return;
    printf("\tOEM Information: 0x%08X\n",D(13));
    if (n<19) return;
    if (p[17]) printf("\tHeight: %u U\n",p[17]);
    else field("Height","Unspecified");
    if (p[18]) printf("\tNumber Of Power Cords: %u\n",p[18]);
    else field("Number Of Power Cords","Unspecified");
    if (n<21) return;
    unsigned last=21+p[19]*p[20];
    if (last>n) return;
    printf("\tContained Elements: %u\n",p[19]);
    if (p[20]>=3) for (unsigned i=21;i<last;i+=p[20]) {
        printf("\t\t%s (%u",p[i]&128?LOOK(short_names,p[i]&127):LOOK(board_types,p[i]),p[i+1]);
        if (p[i+1]!=p[i+2]) printf("-%u",p[i+2]);
        puts(")");
    }
    if (last<n) field("SKU Number",S(last));
}

static void processor(const byte *p)
{
    unsigned n=p[1];
    if (n<26) return;
    field("Socket Designation",S(4));
    field("Type",CHOICE(p[5],NULL,"Other",UNKNOWN,"Central Processor","Math Processor",
                        "DSP Processor","Video Processor"));
    unsigned f=family(p);
    field("Family",LOOK(families,f));
    field("Manufacturer",S(7));
    if (!opt.quiet) {
        printf("\tID:");
        for (int i=8;i<16;i++) printf(" %02X",p[i]);
        putchar('\n');
    }
    int amd=(f>=24 && f<=29) || f==31 || (f>=56 && f<=63) || (f>=70 && f<=79) ||
            (f>=102 && f<=107) || (f>=131 && f<=143) || f==182 || f==183 || (f>=228 && f<=239);
    int intel=(f>=11 && f<=21) || (f>=40 && f<=47) || (f>=161 && f<=179) || f==181 ||
              (f>=185 && f<=199) || (f>=205 && f<=207) || (f>=210 && f<=219) || (f>=221 && f<=224);
    if (f==1 || f==2) {
        intel=strstr(S(16),"Intel")!=NULL;
        amd=strstr(S(16),"AMD")!=NULL;
    }
    if ((f>=256 && f<=258) || f==280 || f==281) {
        if (n>=40 && (p[39]&2))
            printf("\tSignature: JEP-106 Bank 0x%02x Manufacturer 0x%02x, SoC ID 0x%04x, SoC Revision 0x%08x\n",
                   p[11]&127,p[10]&127,W(8),D(12));
        else if (D(8))
            printf("\tSignature: Implementor 0x%02x, Variant 0x%x, Architecture %u, Part 0x%03x, Revision %u\n",
                   p[11],p[10]>>4,p[10]&15,W(8)>>4,p[8]&15);
    } else if ((f>=600 && f<=610) || (f>=620 && f<=625))
        printf("\tSignature: Processor Identity 0x%08x\n\n",D(8));
    else if (f==5)
        printf("\tSignature: Type %u, Family %u, Major Stepping %u, Minor Stepping %u\n",
               p[9]>>4&15,p[9]&15,p[8]>>4,p[8]&15);
    else if (f==6)
        printf("\tSignature: Type %u, Family %u, Model %u, Stepping %u\n",
               p[9]>>4&3,p[9]&15,p[8]>>4,p[8]&15);
    else if (amd || intel) {
        unsigned id=D(8),fam=id>>8&15,model=id>>4&15;
        printf("\tSignature: ");
        if (!amd) printf("Type %u, ",id>>12&3);
        if (fam==15 || (!amd && fam==6)) model|=id>>12&240;
        if (fam==15) fam+=id>>20&255;
        printf("Family %u, Model %u, Stepping %u\n\tFlags:",fam,model,id&15);
        bits(D(12)&0xbfeffbff,cpu_bits,COUNT(cpu_bits),1);
    }
    field("Version",S(16));
    printf("\tVoltage:");
    if (p[17]&128) printf(" %.1f V\n",(p[17]&127)/10.);
    else if (!(p[17]&7)) puts(" Unknown");
    else BITS(p[17],0,"5.0 V","3.3 V","2.9 V");
    printf("\tExternal Clock: "); frequency(W(18));
    printf("\tMax Speed: "); frequency(W(20));
    printf("\tCurrent Speed: "); frequency(W(22));
    if (p[24]&64) printf("\tStatus: Populated, %s\n",CHOICE(p[24]&7,UNKNOWN,"Enabled",
        "Disabled By User","Disabled By BIOS","Idle",NULL,NULL,"Other"));
    else field("Status","Unpopulated");
    field("Upgrade",LOOK(upgrades,p[25]));
    if (n<32) return;
    if (!opt.quiet) for (int i=0;i<3;i++) {
        printf("\tL%d Cache Handle: ",i+1);
        if (W(26+2*i)==65535) puts(opt.version>=0x20300?"Not Provided":"No Cache");
        else printf("0x%04X\n",W(26+2*i));
    }
    if (n<35) return;
    field("Serial Number",S(32)); field("Asset Tag",S(33)); field("Part Number",S(34));
    if (n<40) return;
    for (int i=0;i<3;i++) {
        unsigned value=p[35+i];
        if (value==255 && n>=48) value=W(42+2*i);
        if (p[35+i]) printf("\t%s: %u\n",CHOICE(i,"Core Count","Core Enabled","Thread Count"),value);
    }
    if (n>=50 && W(48)) printf("\tThread Enabled: %u\n",W(48));
    printf("\tCharacteristics:");
    BITS((p[38]&252)?(W(38)>>2&255):0,1,"64-bit capable","Multi-Core","Hardware Thread","Execute Protection",
         "Enhanced Virtualization","Power/Performance Control","128-bit Capable","Arm64 SoC ID");
}

static void error_handle(unsigned h)
{
    if (opt.quiet) return;
    if (h>=65534) field("Error Information Handle",h==65534?"Not Provided":"No Error");
    else reference("Error Information Handle",h);
}

static const char *const connectors[] = {
    [0]="None", [1]="Centronics", [2]="Mini Centronics", [3]="Proprietary", [4]="DB-25 male",
    [5]="DB-25 female", [6]="DB-15 male", [7]="DB-15 female", [8]="DB-9 male", [9]="DB-9 female",
    [10]="RJ-11", [11]="RJ-45", [12]="50 Pin MiniSCSI", [13]="Mini DIN", [14]="Micro DIN",
    [15]="PS/2", [16]="Infrared", [17]="HP-HIL", [18]="Access Bus (USB)", [19]="SSA SCSI",
    [20]="Circular DIN-8 male", [21]="Circular DIN-8 female", [22]="On Board IDE",
    [23]="On Board Floppy", [24]="9 Pin Dual Inline (pin 10 cut)",
    [25]="25 Pin Dual Inline (pin 26 cut)", [26]="50 Pin Dual Inline", [27]="68 Pin Dual Inline",
    [28]="On Board Sound Input From CD-ROM", [29]="Mini Centronics Type-14",
    [30]="Mini Centronics Type-26", [31]="Mini Jack (headphones)", [32]="BNC", [33]="IEEE 1394",
    [34]="SAS/SATA Plug Receptacle", [35]="USB Type-C Receptacle", [160]="PC-98",
    [161]="PC-98 Hireso", [162]="PC-H98", [163]="PC-98 Note", [164]="PC-98 Full", [255]="Other",
};
static const char *const ports[] = {
    [0]="None", [1]="Parallel Port XT/AT Compatible", [2]="Parallel Port PS/2",
    [3]="Parallel Port ECP", [4]="Parallel Port EPP", [5]="Parallel Port ECP/EPP",
    [6]="Serial Port XT/AT Compatible", [7]="Serial Port 16450 Compatible",
    [8]="Serial Port 16550 Compatible", [9]="Serial Port 16550A Compatible", [10]="SCSI Port",
    [11]="MIDI Port", [12]="Joystick Port", [13]="Keyboard Port", [14]="Mouse Port",
    [15]="SSA SCSI", [16]="USB", [17]="Firewire (IEEE P1394)", [18]="PCMCIA Type I",
    [19]="PCMCIA Type II", [20]="PCMCIA Type III", [21]="Cardbus", [22]="Access Bus Port",
    [23]="SCSI II", [24]="SCSI Wide", [25]="PC-98", [26]="PC-98 Hireso", [27]="PC-H98",
    [28]="Video Port", [29]="Audio Port", [30]="Modem Port", [31]="Network Port", [32]="SATA",
    [33]="SAS", [34]="MFDP (Multi-Function Display Port)", [35]="Thunderbolt",
    [160]="8251 Compatible", [161]="8251 FIFO Compatible", [255]="Other",
};
static const char *const slot_types[] = {
    [1]="Other", [2]="Unknown", [3]="ISA", [4]="MCA", [5]="EISA", [6]="PCI", [7]="PC Card (PCMCIA)",
    [8]="VLB", [9]="Proprietary", [10]="Processor Card", [11]="Proprietary Memory Card",
    [12]="I/O Riser Card", [13]="NuBus", [14]="PCI-66", [15]="AGP", [16]="AGP 2x", [17]="AGP 4x",
    [18]="PCI-X", [19]="AGP 8x", [20]="M.2 Socket 1-DP", [21]="M.2 Socket 1-SD",
    [22]="M.2 Socket 2", [23]="M.2 Socket 3", [24]="MXM Type I", [25]="MXM Type II",
    [26]="MXM Type III", [27]="MXM Type III-HE", [28]="MXM Type IV", [29]="MXM 3.0 Type A",
    [30]="MXM 3.0 Type B", [31]="PCI Express 2 SFF-8639 (U.2)", [32]="PCI Express 3 SFF-8639 (U.2)",
    [33]="PCI Express Mini 52-pin with bottom-side keep-outs",
    [34]="PCI Express Mini 52-pin without bottom-side keep-outs", [35]="PCI Express Mini 76-pin",
    [36]="PCI Express 4 SFF-8639 (U.2)", [37]="PCI Express 5 SFF-8639 (U.2)",
    [38]="OCP NIC 3.0 Small Form Factor (SFF)", [39]="OCP NIC 3.0 Large Form Factor (LFF)",
    [40]="OCP NIC Prior to 3.0", [48]="CXL FLexbus 1.0", [160]="PC-98/C20", [161]="PC-98/C24",
    [162]="PC-98/E", [163]="PC-98/Local Bus", [164]="PC-98/Card", [165]="PCI Express",
    [166]="PCI Express x1", [167]="PCI Express x2", [168]="PCI Express x4", [169]="PCI Express x8",
    [170]="PCI Express x16", [171]="PCI Express 2", [172]="PCI Express 2 x1",
    [173]="PCI Express 2 x2", [174]="PCI Express 2 x4", [175]="PCI Express 2 x8",
    [176]="PCI Express 2 x16", [177]="PCI Express 3", [178]="PCI Express 3 x1",
    [179]="PCI Express 3 x2", [180]="PCI Express 3 x4", [181]="PCI Express 3 x8",
    [182]="PCI Express 3 x16", [184]="PCI Express 4", [185]="PCI Express 4 x1",
    [186]="PCI Express 4 x2", [187]="PCI Express 4 x4", [188]="PCI Express 4 x8",
    [189]="PCI Express 4 x16", [190]="PCI Express 5", [191]="PCI Express 5 x1",
    [192]="PCI Express 5 x2", [193]="PCI Express 5 x4", [194]="PCI Express 5 x8",
    [195]="PCI Express 5 x16", [196]="PCI Express 6+", [197]="EDSFF E1", [198]="EDSFF E3",
};
static const char *const widths[] = {
    [1]="Other", [2]="Unknown", [3]="8 bit", [4]="16 bit", [5]="32 bit", [6]="64 bit",
    [7]="128 bit", [8]="1x or x1", [9]="2x or x2", [10]="4x or x4", [11]="8x or x8",
    [12]="12x or x12", [13]="16x or x16", [14]="32x or x32",
};
static const char *const forms[] = {
    [1]="Other", [2]="Unknown", [3]="SIMM", [4]="SIP", [5]="Chip", [6]="DIP", [7]="ZIP",
    [8]="Proprietary Card", [9]="DIMM", [10]="TSOP", [11]="Row Of Chips", [12]="RIMM",
    [13]="SODIMM", [14]="SRIMM", [15]="FB-DIMM", [16]="Die",
};
static const char *const ram_types[] = {
    [1]="Other", [2]="Unknown", [3]="DRAM", [4]="EDRAM", [5]="VRAM", [6]="SRAM", [7]="RAM",
    [8]="ROM", [9]="Flash", [10]="EEPROM", [11]="FEPROM", [12]="EPROM", [13]="CDRAM", [14]="3DRAM",
    [15]="SDRAM", [16]="SGRAM", [17]="RDRAM", [18]="DDR", [19]="DDR2", [20]="DDR2 FB-DIMM",
    [21]="Reserved", [22]="Reserved", [23]="Reserved", [24]="DDR3", [25]="FBD2", [26]="DDR4",
    [27]="LPDDR", [28]="LPDDR2", [29]="LPDDR3", [30]="LPDDR4", [31]="Logical non-volatile device",
    [32]="HBM", [33]="HBM2", [34]="DDR5", [35]="LPDDR5", [36]="HBM3",
};
static const char *const associations[] = {
    [1]="Other", [2]="Unknown", [3]="Direct Mapped", [4]="2-way Set-associative",
    [5]="4-way Set-associative", [6]="Fully Associative", [7]="8-way Set-associative",
    [8]="16-way Set-associative", [9]="12-way Set-associative", [10]="24-way Set-associative",
    [11]="32-way Set-associative", [12]="48-way Set-associative", [13]="64-way Set-associative",
    [14]="20-way Set-associative",
};
static const char *const boot[] = {
    [0]="No errors detected", [1]="No bootable media", [2]="Operating system failed to load",
    [3]="Firmware-detected hardware failure", [4]="Operating system-detected hardware failure",
    [5]="User-requested boot", [6]="System security violation", [7]="Previously-requested image",
    [8]="System watchdog timer expired",
};

static void memory_array(const byte *p)
{
    if (p[1]<15) return;
    field("Location",p[4]>=160?CHOICE(p[4]-160,"PC-98/C20 Add-on Card","PC-98/C24 Add-on Card",
        "PC-98/E Add-on Card","PC-98/Local Bus Add-on Card","CXL Flexbus 1.0"):
        CHOICE(p[4],NULL,"Other",UNKNOWN,"System Board Or Motherboard",
        "ISA Add-on Card","EISA Add-on Card","PCI Add-on Card","MCA Add-on Card",
        "PCMCIA Add-on Card","Proprietary Add-on Card","NuBus"));
    field("Use",CHOICE(p[5],NULL,"Other",UNKNOWN,"System Memory","Video Memory","Flash Memory",
                       "Non-volatile RAM","Cache Memory"));
    field("Error Correction Type",CHOICE(p[6],NULL,"Other",UNKNOWN,"None","Parity",
          "Single-bit ECC","Multi-bit ECC","CRC"));
    printf("\tMaximum Capacity: ");
    if (D(7)!=0x80000000) size_unit(D(7),1);
    else if (p[1]>=23) size_unit(Q(15),0);
    else puts(UNKNOWN);
    error_handle(W(11));
    printf("\tNumber Of Devices: %u\n",W(13));
}

static void speed(unsigned value)
{
    if (!value || value==65535) puts(UNKNOWN);
    else printf("%u MT/s\n",value);
}

static void memory(const byte *p)
{
    unsigned n=p[1];
    if (n<21) return;
    reference("Array Handle",W(4));
    error_handle(W(6));
    for (int i=8;i<=10;i+=2) {
        printf("\t%s Width: ",i==8?"Total":"Data");
        if ((!W(i) && !opt.exact) || W(i)==65535) puts(UNKNOWN);
        else printf("%u bits\n",W(i));
    }
    printf("\tSize: ");
    unsigned sz=W(12);
    if (!sz) puts("No Module Installed");
    else if (sz==65535) puts(UNKNOWN);
    else if (sz==32767 && n>=32) size_unit(D(28)&0x7fffffff,2);
    else size_unit(sz&32767,sz&32768?1:2);
    field("Form Factor",LOOK(forms,p[14]));
    if (!p[15] || p[15]==255) field("Set",p[15]?UNKNOWN:"None");
    else printf("\tSet: %u\n",p[15]);
    field("Locator",S(16)); field("Bank Locator",S(17));
    field("Type",LOOK(ram_types,p[18]));
    printf("\tType Detail:");
    BITS(W(19)>>1,0,"Other",UNKNOWN,"Fast-paged","Static Column","Pseudo-static","RAMBus",
         "Synchronous","CMOS","EDO","Window DRAM","Cache DRAM","Non-Volatile","Registered (Buffered)",
         "Unbuffered (Unregistered)","LRDIMM");
    if (n<23 || (!sz && !opt.exact)) return;
    printf("\tSpeed: "); speed(W(21)==65535 && n>=88 ? D(84)&0x7fffffff : W(21));
    if (n<27) return;
    field("Manufacturer",S(23)); field("Serial Number",S(24));
    field("Asset Tag",S(25)); field("Part Number",S(26));
    if (n<28) return;
    if (p[27]&15) printf("\tRank: %u\n",p[27]&15);
    else field("Rank",UNKNOWN);
    if (n<34) return;
    printf("\tConfigured Memory Speed: ");
    speed(W(32)==65535 && n>=92 ? D(88)&0x7fffffff : W(32));
    if (n<40) return;
    for (int i=0;i<3;i++) {
        unsigned mv=W(34+i*2);
        printf("\t%s Voltage: ",CHOICE(i,"Minimum","Maximum","Configured"));
        if (!mv) puts(UNKNOWN);
        else printf("%.*f V\n",mv%100?mv%10?3:2:1,mv/1000.);
    }
    if (n<52) return;
    field("Memory Technology",CHOICE(p[40],NULL,"Other",UNKNOWN,"DRAM","NVDIMM-N","NVDIMM-F",
          "NVDIMM-P","Intel Optane DC persistent memory"));
    printf("\tMemory Operating Mode Capability:");
    BITS(W(41)>>1&31,0,"Other",UNKNOWN,"Volatile memory","Byte-accessible persistent memory",
         "Block-accessible persistent memory");
    field("Firmware Version",S(43));
    for (int i=0;i<4;i++) {
        printf("\t%s %s ID: ",i<2?"Module":"Memory Subsystem Controller",i%2?"Product":"Manufacturer");
        unsigned id=W(44+i*2);
        if (!id) puts(UNKNOWN);
        else if (i%2) printf("0x%04X\n",id);
        else printf("Bank %u, Hex 0x%02X\n",(id&127)+1,id>>8);
    }
    for (int i=0;i<4;i++) {
        if (n<60u+8*i) return;
        wide value=Q(52+8*i);
        printf("\t%s Size: ",CHOICE(i,"Non-Volatile","Volatile","Cache","Logical"));
        if (!value || value==~0ULL) puts(value?UNKNOWN:"None");
        else size_unit(value,0);
    }
}

static void mapped(const byte *p)
{
    int array=*p==19, off=array?15:19;
    if (p[1]<off) return;
    if (D(4)==0xffffffff && p[1]>=off+16) {
        wide start=Q(off),end=Q(off+8);
        printf("\tStarting Address: 0x%016llXk\n\tEnding Address: 0x%016llXk\n\tRange Size: ",start,end);
        if (start==end) puts("Invalid");
        else size_unit(end-start+1,0);
    } else {
        printf("\tStarting Address: 0x%011llX\n\tEnding Address: 0x%011llX\n\tRange Size: ",
               (wide)D(4)<<10,((wide)D(8)<<10)+1023);
        size_unit(D(8)-D(4)+1,1);
    }
    if (array) {
        reference("Physical Array Handle",W(12));
        printf("\tPartition Width: %u\n",p[14]);
    } else {
        reference("Physical Device Handle",W(12));
        reference("Memory Array Mapped Address Handle",W(14));
        for (int i=16;i<=18;i++) {
            if (i!=16 && !p[i]) continue;
            printf("\t%s: ",CHOICE(i-16,"Partition Row Position","Interleave Position","Interleaved Data Depth"));
            if (!p[i] || p[i]==255) puts(p[i]?UNKNOWN:SPEC);
            else printf("%u\n",p[i]);
        }
    }
}

static const char *const titles[]={
    "BIOS Information","System Information","Base Board Information","Chassis Information",
    "Processor Information","Memory Controller Information","Memory Module Information",
    "Cache Information","Port Connector Information","System Slot Information",NULL,"OEM Strings",
    "System Configuration Options","BIOS Language Information","Group Associations","System Event Log",
    "Physical Memory Array","Memory Device","32-bit Memory Error Information","Memory Array Mapped Address",
    "Memory Device Mapped Address","Built-in Pointing Device","Portable Battery","System Reset",
    "Hardware Security","System Power Controls","Voltage Probe","Cooling Device","Temperature Probe",
    "Electrical Current Probe","Out-of-band Remote Access","Boot Integrity Services Entry Point",
    "System Boot Information","64-bit Memory Error Information","Management Device","Management Device Component",
    "Management Device Threshold Data","Memory Channel","IPMI Device Information","System Power Supply",
    NULL,"Onboard Device","Management Controller Host Interface","TPM Device",NULL,"Firmware Inventory Information",
    [126]="Inactive",[127]="End Of Table"
};

static void device_type(byte value)
{
    field("Type",CHOICE(value&127,NULL,"Other",UNKNOWN,"Video","SCSI Controller","Ethernet",
           "Token Ring","Sound","PATA Controller","SATA Controller","SAS Controller",
           "Wireless LAN","Bluetooth","WWAN","eMMC","NVMe Controller","UFS Controller"));
    field("Status",value&128?"Enabled":"Disabled");
}

static void bus(const byte *p)
{
    if (word(p)!=65535 || p[2]!=255 || p[3]!=255)
        printf("\tBus Address: %04x:%02x:%02x.%x\n",word(p),p[2],p[3]>>3,p[3]&7);
}

static void other(const byte *p, size_t available);

static void decode(byte *p, size_t available)
{
    int n=p[1];
    if (*p==40 && opt.quiet && n>=5) return;
    if (*p<COUNT(titles) && titles[*p]) puts(titles[*p]);
    switch (*p) {
    case 0: bios(p); break;
    case 1: case 2: identity(p); break;
    case 3: chassis(p); break;
    case 4: processor(p); break;
    case 10:
        for (int i=4;i+1<n;i+=2) {
            if (n<8) puts("On Board Device Information");
            else printf("On Board Device %d Information\n",i/2-1);
            device_type(p[i]);
            field("Description",S(i+1));
        }
        break;
    case 11: case 12:
        if (n>=5) for (int i=1;i<=p[4];i++)
            printf("\t%s %d: %s\n",*p==11?"String":"Option",i,str(i));
        break;
    case 13:
        if (n>=22) {
            if (opt.version>=0x20100) field("Language Description Format",p[5]&1?"Abbreviated":"Long");
            printf("\tInstallable Languages: %u\n",p[4]);
            for (int i=1;i<=p[4];i++) printf("\t\t%s\n",str(i));
            field("Currently Installed Language",S(21));
        }
        break;
    case 16: memory_array(p); break;
    case 17: memory(p); break;
    case 19: case 20: mapped(p); break;
    case 32:
        if (n>=11) field("Status",p[10]>=192?"Product-specific":p[10]>=128?"OEM-specific":
            LOOK(boot,p[10]));
        break;
    case 41:
        if (n>=11) {
            field("Reference Designation",S(4));
            device_type(p[5]);
            printf("\tType Instance: %u\n",p[6]);
            bus(p+7);
        }
        break;
    default:
        if (*p>=COUNT(titles) || (!titles[*p] && *p!=40)) {
            if (opt.quiet) return;
            puts(*p>=128?"OEM-specific Type":"Unknown Type");
            raw_record(p);
        } else other(p,available);
    }
    putchar('\n');
}

static void record(byte *p, size_t available, int truncated)
{
    if ((opt.filter && !opt.selected[*p]) || (opt.handle>=0 && W(2)!=(unsigned)opt.handle) ||
        (opt.quiet && (*p==126 || *p==127))) return;
    if (!opt.quiet || (opt.raw && opt.key<0 && opt.oem<0))
        printf("Handle 0x%04X, DMI type %u, %u bytes\n",W(2),*p,p[1]);
    if (truncated) {
        if (!opt.quiet) puts("\t<TRUNCATED>\n");
        else putchar('\n');
        return;
    }
    if (opt.raw && opt.key<0 && opt.oem<0) {
        raw_record(p);
        putchar('\n');
        return;
    }
    memset(strings,0,sizeof strings);
    strings[0]="Not Specified";
    byte *s=p+p[1];
    for (int i=1;i<256 && *s;i++) {
        strings[i]=(char *)s;
        while (*s) {
            if (*s<32 || *s>=127) *s='.';
            ++s;
        }
        ++s;
    }
    if (opt.key>=0 || opt.oem>=0) one_field(p);
    else decode(p,available);
}

static void walk(byte *data, size_t length, unsigned count)
{
    size_t pos=0;
    unsigned seen=0;
    while (pos+4<=length && (!count || seen<count)) {
        byte *p=data+pos;
        if (p[1]<4) {
            if (!opt.quiet)
                diagnostic("Invalid entry length (%u). DMI table is broken! Stop.\n\n",p[1]);
            return;
        }
        size_t next=pos+p[1];
        while (next+1<length && (data[next] || data[next+1])) ++next;
        next+=2;
        record(p,length-pos,next>length);
        seen++;
        pos=next;
        if (*p==127 && (!count || opt.quiet)) break;
    }
    if (!opt.quiet && count && seen!=count)
        diagnostic("Wrong DMI structures count: %u announced, only %u decoded.\n",count,seen);
    if (!opt.quiet && (count || pos>length) && pos!=length)
        diagnostic("Wrong DMI structures length: %zu bytes announced, structures occupy %zu bytes.\n",length,pos);
}

/* An entry point provides an absolute physical/file address, except for
   sysfs where the table itself is exported as a separate file. */
struct entry {
    byte ep[32];
    unsigned kind, len, size, count, version;
    wide address;
};

static byte sum(const byte *p, unsigned n)
{
    byte s=0;
    while (n--) s+=*p++;
    return s;
}

static int parse_entry(struct entry *e, const byte *p, unsigned available)
{
    if (available<15) return 0;
    memset(e,0,sizeof *e);
    int sm3=!memcmp(p,"_SM3_",5);
    if (sm3 || !memcmp(p,"_SM_",4)) {
        unsigned length=p[sm3?6:5];
        if (length>32) {
            diagnostic("Entry point length too large (%u bytes, expected %u).\n",length,sm3?24:31);
            return 0;
        }
    }
    if (sm3) {
        if (available<24 || p[6]<24 || p[6]>available || sum(p,p[6])) return 0;
        e->kind=3;
        e->len=p[6];
        e->version=p[7]<<16 | p[8]<<8 | p[9];
        e->size=D(12);
        e->address=Q(16);
    } else {
        unsigned off=0;
        if (!memcmp(p,"_SM_",4)) {
            if (available<31 || p[5]<30 || p[5]>available || sum(p,p[5])) return 0;
            e->kind=2;
            e->len=p[5];
            e->version=p[6]<<16 | p[7]<<8;
            off=16;
        } else {
            e->kind=1;
            e->len=15;
            e->version=(p[14]>>4)<<16 | (p[14]&15)<<8;
        }
        if (memcmp(p+off,"_DMI_",5) || sum(p+off,15)) return 0;
        e->size=W(off+6);
        e->address=D(off+8);
        e->count=W(off+12);
    }
    memcpy(e->ep,p,e->len);
    return 1;
}

static void save_table(struct entry *e, byte *data, size_t length)
{
    byte *p=e->ep;
    if (e->kind==3) {
        memset(p+16,0,8);
        p[16]=32;
        p[5]-=sum(p,e->len);
    } else {
        byte *d=p+(e->kind==2?16:0);
        memset(d+8,0,4);
        d[8]=32;
        d[5]-=sum(d,15);
    }
    int fd=open(opt.dest,O_WRONLY|O_CREAT|O_EXCL,0666);
    if (fd<0) {
        diagnostic("%s: open: %s\n",opt.dest,strerror(errno));
        return;
    }
    if (!opt.quiet) printf("# Writing %u bytes to %s.\n",e->len,opt.dest);
    if (write(fd,p,e->len)!=(ssize_t)e->len || lseek(fd,32,SEEK_SET)<0) goto fail;
    if (!opt.quiet) printf("# Writing %zu bytes to %s.\n",length,opt.dest);
    while (length) {
        ssize_t n=write(fd,data,length);
        if (n<=0) goto fail;
        length-=n;
        data+=n;
    }
    close(fd);
    return;
fail:
    diagnostic("%s: write: %s\n",opt.dest,strerror(errno));
    close(fd);
}

/* Limit memory even for a sparse file claiming a multi-gigabyte table.
   Grow only as bytes arrive. */
static ssize_t read_at(const char *path, wide offset, size_t want, byte **buffer, int physical)
{
    int fd=open(path,O_RDONLY);
    if (fd<0) {
        if (!physical && errno!=ENOENT) diagnostic("%s: %s\n",path,strerror(errno));
        return -1;
    }
    struct stat st;
    size_t used=0;
    *buffer=NULL;
    if (fstat(fd,&st)<0) goto fail;
    if (S_ISDIR(st.st_mode)) { errno=EISDIR; goto fail; }
    if (!physical && offset>=(wide)st.st_size) {
        diagnostic("%s: Can't read data beyond EOF\n",path);
        close(fd);
        return -1;
    }
    if (offset>INT64_MAX) { errno=EOVERFLOW; goto fail; }
    if (offset && lseek(fd,offset,SEEK_SET)<0) goto fail;
    while (used<want) {
        if (used>=64u*1024*1024) { errno=EFBIG; goto fail; }
        size_t block=want-used;
        if (block>65536) block=65536;
        byte *b=realloc(*buffer,used+block);
        if (!b) goto fail;
        *buffer=b;
        ssize_t got=read(fd,b+used,block);
        if (got<0) goto fail;
        if (!got) break;
        used+=got;
    }
    close(fd);
    return used;
fail:
    if (!physical) diagnostic("%s: %s\n",path,strerror(errno));
    close(fd);
    return -1;
}

static void table(struct entry *e, int sys)
{
    unsigned v=e->version;
    if (!opt.exact && e->kind==2 && (v==0x21f00 || v==0x22100 || v==0x23300)) {
        v=v==0x23300?0x20600:0x20300;
        if (!opt.quiet) diagnostic("SMBIOS version fixup (2.%u -> 2.%u).\n",
                                e->version>>8&255,v>>8&255);
    }
    opt.version=v;
    if (!opt.quiet) {
        printf("%s %u.%u",e->kind==1?"Legacy DMI":"SMBIOS",v>>16,v>>8&255);
        if (e->kind==3) printf(".%u",v&255);
        puts(" present.");
        if (v>0x30700) puts("# SMBIOS implementations newer than version 3.7.0 are not\n"
                            "# fully supported by this version of dmidecode.");
        if (!opt.filter) {
            if (e->count) printf("%u structures occupying %u bytes.\n",e->count,e->size);
            if (!opt.from && e->address) printf("Table at 0x%08llX.\n",e->address);
        }
        putchar('\n');
    }
    byte *data;
    const char *file=sys?"/sys/firmware/dmi/tables/DMI":opt.from?opt.from:opt.mem;
    ssize_t len=read_at(file,sys?0:e->address,e->size,&data,!sys && !opt.from);
    if (len<0) {
        diagnostic("Failed to read table, sorry.\n");
        return;
    }
    if (e->count && (unsigned)len<e->size && !opt.quiet)
        diagnostic("Wrong DMI structures length: %u bytes announced, only %zd bytes available.\n",e->size,len);
    if (opt.dest) save_table(e,data,len);
    else walk(data,len,e->count);
}

static int run(void)
{
    struct entry e;
    byte *p;
    int status=0;
    if (!opt.quiet) puts("# dmidecode 3.6");
    if (opt.from) {
        if (!opt.quiet) printf("Reading SMBIOS/DMI data from file %s.\n",opt.from);
        ssize_t n=read_at(opt.from,0,32,&p,0);
        if (n<0) return 1;
        if (n<32) status=1;
        else if (parse_entry(&e,p,n)) { table(&e,0); return 0; }
    } else {
        if (!opt.nosys) {
            ssize_t n=read_at("/sys/firmware/dmi/tables/smbios_entry_point",0,32,&p,0);
            if (n>0 && parse_entry(&e,p,n)) {
                if (!opt.quiet) puts("Getting SMBIOS data from sysfs.");
                table(&e,1);
                return 0;
            }
        }
        if (!opt.quiet) printf("Scanning %s for entry point.\n",opt.mem);
        if (read_at(opt.mem,0xf0000,65536,&p,1)!=65536) {
            diagnostic("Can't read memory from %s\n",opt.mem);
            return 1;
        }
        for (int pass=0;pass<2;pass++) {
            for (unsigned i=0;i<65536;i+=16)
                if (parse_entry(&e,p+i,65536-i) && (e.kind==3)==(pass==0)) {
                    table(&e,0);
                    return 0;
                }
        }
    }
    if (!opt.quiet) puts("# No SMBIOS nor DMI entry point found, sorry.");
    return status;
}

static const char *const old_ram[]={"Other",UNKNOWN,"Standard","FPM","EDO","Parity","ECC",
                                     "SIMM","DIMM","Burst EDO","SDRAM"};
static const char *const correction[]={"Other",UNKNOWN,"None","Single-bit Error Correcting",
                                       "Double-bit Error Correcting","Error Scrubbing"};
static const char *const interleave[]={NULL,"Other",UNKNOWN,"One-way Interleave","Two-way Interleave",
                                       "Four-way Interleave","Eight-way Interleave","Sixteen-way Interleave"};

static void controller(const byte *p)
{
    if (p[1]<15) return;
    field("Error Detecting Method",CHOICE(p[4],NULL,"Other",UNKNOWN,"None","8-bit Parity",
          "32-bit ECC","64-bit ECC","128-bit ECC","CRC"));
    printf("\tError Correcting Capabilities:");
    bits(p[5]&63,correction,COUNT(correction),1);
    field("Supported Interleave",LOOK(interleave,p[6]));
    field("Current Interleave",LOOK(interleave,p[7]));
    unsigned size=1u<<(p[8]&31);
    printf("\tMaximum Memory Module Size: %u MB\n\tMaximum Total Memory Size: %u MB\n",size,size*p[14]);
    printf("\tSupported Speeds:");
    BITS(W(9)&31,1,"Other",UNKNOWN,"70 ns","60 ns","50 ns");
    printf("\tSupported Memory Types:");
    bits(W(11)&2047,old_ram,COUNT(old_ram),1);
    printf("\tMemory Module Voltage:");
    if (p[13]&7) BITS(p[13]&7,0,"5.0 V","3.3 V","2.9 V");
    else puts(" Unknown");
    int end=15+2*p[14];
    if (end>p[1]) return;
    printf("\tAssociated Memory Slots: %u\n",p[14]);
    for (int i=15;i<end;i+=2) printf("\t\t0x%04X\n",W(i));
    if (end<p[1]) {
        printf("\tEnabled Error Correcting Capabilities:");
        bits(p[end]&63,correction,COUNT(correction),1);
    }
}

static void module_info(const byte *p)
{
    if (p[1]<12) return;
    field("Socket Designation",S(4));
    printf("\tBank Connections:");
    if (p[5]==255) printf(" None");
    if (p[5]>>4!=15) printf(" %u",p[5]>>4);
    if ((p[5]&15)!=15) printf(" %u",p[5]&15);
    printf("\n\tCurrent Speed: ");
    if (p[6]) printf("%u ns\n",p[6]); else puts(UNKNOWN);
    printf("\tType:");
    bits(W(7)&2047,old_ram,COUNT(old_ram),0);
    for (int i=9;i<=10;i++) {
        unsigned value=p[i]&127;
        printf("\t%s Size: ",i==9?"Installed":"Enabled");
        if (value==127) { puts("Not Installed"); continue; }
        if (value==126) printf("Disabled");
        else if (value==125) printf("Not Determinable");
        else printf("%u MB",1u<<(value&31));
        printf(" (%s-bank Connection)\n",p[i]&128?"Double":"Single");
    }
    field("Error Status",p[11]&4?"See Event Log":CHOICE(p[11]&3,"OK","Uncorrectable Errors",
          "Correctable Errors","Correctable and Uncorrectable Errors"));
}

static void cache_info(const byte *p)
{
    static const char *const ram[]={"Other",UNKNOWN,"Non-burst","Burst","Pipeline Burst",
                                     "Synchronous","Asynchronous"};
    if (p[1]<15) return;
    field("Socket Designation",S(4));
    printf("\tConfiguration: %s, %sSocketed, Level %u\n",p[5]&128?"Enabled":"Disabled",
           p[5]&8?"":"Not ",(p[5]&7)+1);
    field("Operational Mode",CHOICE(p[6]&3,"Write Through","Write Back","Varies With Memory Address",UNKNOWN));
    field("Location",CHOICE(p[5]>>5&3,"Internal","External",NULL,UNKNOWN));
    for (int i=1;i>=0;i--) {
        unsigned v=W(7+2*i);
        wide size=(v&32767)*(v&32768?64:1);
        if (p[1]>=27) {
            v=D(19+4*i);
            size=(wide)(v&0x7fffffff)*(v>>31?64:1);
        }
        printf("\t%s Size: ",i?"Installed":"Maximum");
        size_unit(size,1);
    }
    printf("\tSupported SRAM Types:");
    bits(W(11)&127,ram,COUNT(ram),1);
    printf("\tInstalled SRAM Type:");
    bits(W(13)&127,ram,COUNT(ram),0);
    if (p[1]<19) return;
    if (p[15]) printf("\tSpeed: %u ns\n",p[15]); else field("Speed",UNKNOWN);
    field("Error Correction Type",CHOICE(p[16],NULL,"Other",UNKNOWN,"None","Parity",
          "Single-bit ECC","Multi-bit ECC"));
    field("System Type",CHOICE(p[17],NULL,"Other",UNKNOWN,"Instruction","Data","Unified"));
    field("Associativity",LOOK(associations,p[18]));
}

static void slot_info(const byte *p)
{
    int n=p[1];
    if (n<12) return;
    field("Designation",S(4));
    field("Type",LOOK(slot_types,p[5]));
    field("Data Bus Width",LOOK(widths,p[6]));
    field("Current Usage",CHOICE(p[7],NULL,"Other",UNKNOWN,"Available","In Use","Unavailable"));
    field("Length",CHOICE(p[8],NULL,"Other",UNKNOWN,"Short","Long","2.5\" drive form factor",
          "3.5\" drive form factor"));
    if (p[5]==7) printf("\tID: Adapter %u, Socket %u\n",p[9],p[10]);
    else if (p[5]==4 || p[5]==5 || p[5]==6 || p[5]==14 || p[5]==18 || (p[5]>=165 && p[5]<=196))
        printf("\tID: %u\n",p[9]);
    printf("\tCharacteristics:");
    if (p[11]&1) puts(" Unknown");
    else BITS((n>=13?W(11):p[11])>>1,1,"5.0 V is provided","3.3 V is provided","Opening is shared",
        "PC Card-16 is supported","Cardbus is supported","Zoom Video is supported",
        "Modem ring resume is supported","PME signal is supported","Hot-plug devices are supported",
        "SMBus signal is supported","PCIe slot bifurcation is supported","Async/surprise removal is supported",
        "Flexbus slot, CXL 1.0 capable","Flexbus slot, CXL 2.0 capable","Flexbus slot, CXL 3.0 capable");
    if (n>=17) bus(p+13);
    if (n<19 || n<19+5*p[18]) return;
    printf("\tData Bus Width (Base): %u\n\tPeer Devices: %u\n",p[17],p[18]);
    int i=19;
    for (;i<19+5*p[18];i+=5)
        printf("\t\t%04x:%02x:%02x.%x (Width %u)\n",W(i),p[i+2],p[i+3]>>3,p[i+3]&7,p[i+4]);
    if (n<i+4) return;
    if (p[i]) printf("\tPCI Express Generation: %u\n",p[i]);
    if (p[i+1]) field("Slot Physical Width",LOOK(widths,p[i+1]));
    if (W(i+2)) printf("\tPitch: %.2f mm\n",W(i+2)/100.);
    if (n>i+4) field("Height",CHOICE(p[i+4],"Not applicable","Other",UNKNOWN,"Full height","Low-profile"));
}

static void error_info(const byte *p)
{
    int wide_addr=*p==33;
    if (p[1]<(wide_addr?31:23)) return;
    field("Type",CHOICE(p[4],NULL,"Other",UNKNOWN,"OK","Bad Read","Parity Error","Single-bit Error",
        "Double-bit Error","Multi-bit Error","Nibble Error","Checksum Error","CRC Error",
        "Corrected Single-bit Error","Corrected Error","Uncorrectable Error"));
    field("Granularity",CHOICE(p[5],NULL,"Other",UNKNOWN,"Device Level","Memory Partition Level"));
    field("Operation",CHOICE(p[6],NULL,"Other",UNKNOWN,"Read","Write","Partial Write"));
    if (D(7)) printf("\tVendor Syndrome: 0x%08X\n",D(7)); else field("Vendor Syndrome",UNKNOWN);
    int i=11;
    for (int j=0;j<3;j++) {
        int big=wide_addr && j<2;
        wide value=big?Q(i):D(i);
        printf("\t%s: ",CHOICE(j,"Memory Array Address","Device Address","Resolution"));
        if (value==(big?1ULL<<63:1ULL<<31)) puts(UNKNOWN);
        else printf("0x%0*llX\n",big?16:8,value);
        i+=big?8:4;
    }
}

static void system_reset(const byte *p)
{
    if (p[1]<13) return;
    field("Status",p[4]&1?"Enabled":"Disabled");
    field("Watchdog Timer",p[4]&32?"Present":"Not Present");
    if (!(p[4]&32)) return;
    for (int i=0;i<2;i++)
        field(i?"Boot Option On Limit":"Boot Option",CHOICE((p[4]>>(1+2*i))&3,
              NULL,"Operating System","System Utilities","Do Not Reboot"));
    for (int i=0;i<4;i++) {
        printf("\t%s: ",CHOICE(i,"Reset Count","Reset Limit","Timer Interval","Timeout"));
        if (W(5+2*i)==65535) puts(UNKNOWN);
        else printf("%u%s\n",W(5+2*i),i<2?"":" min");
    }
}

static void event_log(const byte *p)
{
    if (p[1]<20) return;
    printf("\tArea Length: %u bytes\n\tHeader Start Offset: 0x%04X\n",W(4),W(6));
    if (W(8)>W(6)) printf("\tHeader Length: %u bytes\n",W(8)-W(6));
    printf("\tData Start Offset: 0x%04X\n",W(8));
    field("Access Method",p[10]>=128?"OEM-specific":CHOICE(p[10],
          "Indexed I/O, one 8-bit index port, one 8-bit data port",
          "Indexed I/O, two 8-bit index ports, one 8-bit data port",
          "Indexed I/O, one 16-bit index port, one 8-bit data port",
          "Memory-mapped physical 32-bit address","General-purpose non-volatile data functions"));
    if (p[10]<=2) printf("\tAccess Address: Index 0x%04X, Data 0x%04X\n",W(16),W(18));
    else if (p[10]==3) printf("\tAccess Address: 0x%08X\n",D(16));
    else if (p[10]==4) printf("\tAccess Address: 0x%04X\n",W(16));
    printf("\tStatus: %s, %sFull\n\tChange Token: 0x%08X\n",
           p[11]&1?"Valid":"Invalid",p[11]&2?"":"Not ",D(12));
    if (p[1]<23) return;
    field("Header Format",p[20]>=128?"OEM-specific":CHOICE(p[20],"No Header","Type 1"));
    printf("\tSupported Log Type Descriptors: %u\n",p[21]);
    if (p[22]<2 || 23+p[21]*p[22]>p[1]) return;
    for (int i=0;i<p[21];i++) {
        const byte *d=p+23+i*p[22];
        printf("\tDescriptor %d: %s\n",i+1,d[0]>=128?"OEM-specific":CHOICE(d[0],NULL,
            "Single-bit ECC memory error","Multi-bit ECC memory error","Parity memory error",
            "Bus timeout","I/O channel block","Software NMI","POST memory resize","POST error",
            "PCI parity error","PCI system error","CPU failure","EISA failsafe timer timeout",
            "Correctable memory log disabled","Logging disabled",NULL,"System limit exceeded",
            "Asynchronous hardware timer expired","System configuration information",
            "Hard disk information","System reconfigured","Uncorrectable CPU-complex error",
            "Log area reset/cleared","System boot"));
        printf("\tData Format %d: %s\n",i+1,d[1]>=128?"OEM-specific":CHOICE(d[1],
            "None","Handle","Multiple-event","Multiple-event handle","POST results bitmap",
            "System management","Multiple-event system management"));
    }
}

static void battery(const byte *p)
{
    if (p[1]<16) return;
    int ext=p[1]>=26;
    field("Location",S(4));
    field("Manufacturer",S(5));
    if (!ext || p[6]) field("Manufacture Date",S(6));
    if (!ext || p[7]) field("Serial Number",S(7));
    field("Name",S(8));
    if (!ext || p[9]!=2) field("Chemistry",CHOICE(p[9],NULL,"Other",UNKNOWN,"Lead Acid",
        "Nickel Cadmium","Nickel Metal Hydride","Lithium Ion","Zinc Air","Lithium Polymer"));
    if (W(10)) printf("\tDesign Capacity: %u mWh\n",W(10)*(ext?p[21]:1));
    else field("Design Capacity",UNKNOWN);
    if (W(12)) printf("\tDesign Voltage: %u mV\n",W(12));
    else field("Design Voltage",UNKNOWN);
    field("SBDS Version",S(14));
    if (p[15]==255) field("Maximum Error",UNKNOWN);
    else printf("\tMaximum Error: %u%%\n",p[15]);
    if (!ext) return;
    if (!p[7]) printf("\tSBDS Serial Number: %04X\n",W(16));
    if (!p[6]) printf("\tSBDS Manufacture Date: %u-%02u-%02u\n",1980+(W(18)>>9),W(18)>>5&15,W(18)&31);
    if (p[9]==2) field("SBDS Chemistry",S(20));
    printf("\tOEM-specific Information: 0x%08X\n",D(22));
}

static const char *const health[]={NULL,"Other",UNKNOWN,"OK","Non-critical","Critical","Non-recoverable"};

static void probe(const byte *p)
{
    int temp=*p==28;
    if (p[1]<20) return;
    field("Description",S(4));
    field("Location",CHOICE(p[5]&31,NULL,"Other",UNKNOWN,"Processor","Disk","Peripheral Bay",
          "System Management Module","Motherboard","Memory Module","Processor Module","Power Unit",
          "Add-in Card","Front Panel Board","Back Panel Board","Power System Board","Drive Back Plane"));
    field("Status",LOOK(health,p[5]>>5));
    for (int i=0;i<6;i++) {
        if (i==5) {
            printf("\tOEM-specific Information: 0x%08X\n",D(16));
            if (p[1]<22) return;
        }
        unsigned v=W(i==5?20:6+2*i);
        printf("\t%s: ",CHOICE(i,"Maximum Value","Minimum Value","Resolution","Tolerance",
               "Accuracy","Nominal Value"));
        if (v==0x8000) puts(UNKNOWN);
        else if (i==4) printf("%.2f%%\n",v/100.);
        else if (i==2) {
            if (temp) printf("%.3f deg C\n",v/1000.);
            else printf("%.1f m%c\n",v/10.,*p==26?'V':'A');
        } else if (temp) printf("%.1f deg C\n",(int16_t)v/10.);
        else printf("%.3f %c\n",(int16_t)v/1000.,*p==26?'V':'A');
    }
}

static void cooling(const byte *p)
{
    if (p[1]<12) return;
    if (W(4)!=65535) reference("Temperature Probe Handle",W(4));
    field("Type",CHOICE(p[6]&31,NULL,"Other",UNKNOWN,"Fan","Centrifugal Blower","Chip Fan",
          "Cabinet Fan","Power Supply Fan","Heat Pipe","Integrated Refrigeration",
          NULL,NULL,NULL,NULL,NULL,NULL,"Active Cooling","Passive Cooling"));
    field("Status",LOOK(health,p[6]>>5));
    if (p[7]) printf("\tCooling Unit Group: %u\n",p[7]);
    printf("\tOEM-specific Information: 0x%08X\n",D(8));
    if (p[1]<14) return;
    if (W(12)==32768) field("Nominal Speed","Unknown Or Non-rotating");
    else printf("\tNominal Speed: %u rpm\n",W(12));
    if (p[1]>=15) field("Description",S(14));
}

static void ipmi(const byte *p)
{
    if (p[1]<16) return;
    field("Interface Type",CHOICE(p[4],UNKNOWN,"KCS (Keyboard Control Style)",
          "SMIC (Server Management Interface Chip)","BT (Block Transfer)","SSIF (SMBus System Interface)"));
    printf("\tSpecification Version: %u.%u\n\tI2C Slave Address: 0x%02X\n",p[5]>>4,p[5]&15,p[6]>>1);
    if (p[7]==255) field("NV Storage Device","Not Present");
    else printf("\tNV Storage Device Address: %u\n",p[7]);
    if (p[4]==4) printf("\tBase Address: 0x%02X (SMBus)\n",p[8]>>1);
    else {
        wide addr=Q(8)&~1ULL;
        if (p[1]>=18 && p[16]&16) addr++;
        printf("\tBase Address: 0x%016llX (%s)\n",addr,p[8]&1?"I/O":"Memory-mapped");
    }
    if (p[1]<18) return;
    if (p[4]!=4) field("Register Spacing",CHOICE(p[16]>>6,"Successive Byte Boundaries",
        "32-bit Boundaries","16-byte Boundaries"));
    if (p[16]&8) {
        field("Interrupt Polarity",p[16]&2?"Active High":"Active Low");
        field("Interrupt Trigger Mode",p[16]&1?"Level":"Edge");
    }
    if (p[17]) printf("\tInterrupt Number: %u\n",p[17]);
}

static void supply(const byte *p)
{
    if (p[1]<16) return;
    if (p[4]) printf("\tPower Unit Group: %u\n",p[4]);
    for (int i=5;i<=11;i++) field(CHOICE(i-5,"Location","Name","Manufacturer","Serial Number",
        "Asset Tag","Model Part Number","Revision"),S(i));
    if (W(12)==32768) field("Max Power Capacity",UNKNOWN);
    else printf("\tMax Power Capacity: %u W\n",W(12));
    if (p[14]&2) printf("\tStatus: Present, %s\n",LOOK(health,W(14)>>7&7));
    else field("Status","Not Present");
    field("Type",CHOICE(W(14)>>10&15,NULL,"Other",UNKNOWN,"Linear","Switching","Battery","UPS",
          "Converter","Regulator"));
    field("Input Voltage Range Switching",CHOICE(p[14]>>3&15,NULL,"Other",UNKNOWN,"Manual",
        "Auto-switch","Wide Range","N/A"));
    field("Plugged",p[14]&4?"No":"Yes");
    field("Hot Replaceable",p[14]&1?"Yes":"No");
    if (p[1]>=22) for (int i=0;i<3;i++)
        if (W(16+2*i)!=65535) reference(CHOICE(i,"Input Voltage Probe Handle","Cooling Device Handle",
            "Input Current Probe Handle"),W(16+2*i));
}

static void tpm(const byte *p)
{
    if (p[1]<27) return;
    printf("\tVendor ID: ");
    for (int i=4;i<8 && p[i];i++) putchar(p[i]<32 || p[i]>=127?'.':p[i]);
    printf("\n\tSpecification Version: %u.%u\n",p[8],p[9]);
    if (p[8]==1) printf("\tFirmware Revision: %u.%u\n",p[12],p[13]);
    if (p[8]==2) printf("\tFirmware Revision: %u.%u\n",W(12),W(10));
    field("Description",S(18));
    puts("\tCharacteristics:");
    if (p[19]&4) puts("\t\tTPM Device characteristics not supported");
    else {
        if (p[19]&8) puts("\t\tFamily configurable via firmware update");
        if (p[19]&16) puts("\t\tFamily configurable via platform software support");
        if (p[19]&32) puts("\t\tFamily configurable via OEM proprietary mechanism");
    }
    if (p[1]>=31) printf("\tOEM-specific Information: 0x%08X\n",D(27));
}

static void firmware(const byte *p)
{
    if (p[1]<24) return;
    field("Firmware Component Name",S(4));
    field("Firmware Version",S(5));
    field("Firmware ID",S(7));
    field("Release Date",S(9));
    field("Manufacturer",S(10));
    field("Lowest Supported Firmware Version",S(11));
    printf("\tImage Size: ");
    if (!Q(12) || Q(12)==~0ULL) puts(Q(12)?UNKNOWN:"None");
    else size_unit(Q(12),0);
    printf("\tCharacteristics:\n\t\tUpdatable: %s\n\t\tWrite-Protect: %s\n",
           p[20]&1?"Yes":"No",p[20]&2?"Yes":"No");
    field("State",CHOICE(p[22],NULL,"Other",UNKNOWN,"Disabled","Enabled","Absent",
          "Stand-by Offline","Stand-by Spare","Unavailable Offline"));
    if (opt.quiet || 24+2*p[23]>p[1]) return;
    printf("\tAssociated Components: %u\n",p[23]);
    for (int i=0;i<p[23];i++) printf("\t\t0x%04X\n",W(24+2*i));
}

static void additional(const byte *p)
{
    if (p[1]<5 || opt.quiet) return;
    int pos=5;
    for (int i=1;i<=p[4] && pos+5<=p[1];i++) {
        int len=p[pos];
        if (len<5 || pos+len>p[1]) return;
        printf("Additional Information %u\n",i);
        reference("Referenced Handle",W(pos+1));
        printf("\tReferenced Offset: 0x%02X\n",p[pos+3]);
        field("String",S(pos+4));
        printf("\tValue: ");
        if (len==6) printf("0x%02X\n",p[pos+5]);
        else if (len==7) printf("0x%04X\n",W(pos+5));
        else if (len==9) printf("0x%08X\n",D(pos+5));
        else puts("Unexpected size");
        pos+=len;
    }
}

static void redfish(const byte *p, unsigned len)
{
    if (len<91) return;
    printf("\t\tService UUID: ");
    uuid(p);
    for (int i=0;i<2;i++) {
        const byte *ip=p+16+i*34;
        const char *name=i?"Redfish Service":"Host";
        const char *format=CHOICE(ip[1],UNKNOWN,"IPv4","IPv6");
        printf("\t\t%s IP %s Type: %s\n",name,i?"Discovery":"Assignment",
               CHOICE(ip[0],UNKNOWN,"Static","DHCP","AutoConf","Host Selected"));
        printf("\t\t%s IP Address Format: %s\n",name,format);
        if (*ip!=1 && *ip!=3) continue;
        for (int j=0;j<2;j++) {
            char buf[INET6_ADDRSTRLEN];
            const char *addr=NULL;
            if (ip[1]==1 || ip[1]==2)
                addr=inet_ntop(ip[1]==1?AF_INET:AF_INET6,ip+2+16*j,buf,sizeof buf);
            printf("\t\t%s %s%s: %s\n",format,i?"Redfish Service ":"",j?"Mask":"Address",addr?addr:SPEC);
        }
        if (i) printf("\t\tRedfish Service Port: %u\n\t\tRedfish Service Vlan: %u\n",W(84),D(86));
    }
    if (p[90]<=len-91) printf("\t\tRedfish Service Hostname: %.*s\n",(int)p[90],(const char *)p+91);
}

static void host_interface(const byte *p)
{
    unsigned n=p[1];
    if (n<11) return;
    const char *name=p[4]<64?"MCTP":p[4]==64?"Network":p[4]==240?"OEM":SPEC;
    if (p[4]>=2 && p[4]<=8)
        name=CHOICE(p[4]-2,"KCS: Keyboard Controller Style","8250 UART Register Compatible",
            "16450 UART Register Compatible","16550/16550A UART Register Compatible",
            "16650/16650A UART Register Compatible","16750/16750A UART Register Compatible",
            "16850/16850A UART Register Compatible");
    field("Host Interface Type",name);
    if (p[4]!=64 || !p[5] || 6u+p[5]>=n) return;
    field("Device Type",p[6]>=240?"OEM":CHOICE(p[6],NULL,NULL,"USB","PCI/PCIe","USB v2","PCI/PCIe v2"));
    if (p[6]==2 && p[5]>=5)
        printf("\tidVendor: 0x%04x\n\tidProduct: 0x%04x\n",W(7),W(9));
    if (p[6]==3 && p[5]>=9)
        printf("\tVendorID: 0x%04x\n\tDeviceID: 0x%04x\n\tSubVendorID: 0x%04x\n\tSubDeviceID: 0x%04x\n",
               W(7),W(9),W(11),W(13));
    if (p[6]>=240 && p[5]>=5)
        printf("\tVendor ID: 0x%02x:0x%02x:0x%02x:0x%02x\n",p[7],p[8],p[9],p[10]);
    unsigned pos=6+p[5],count=p[pos++];
    for (unsigned i=0;i<count && pos+2<=n;i++) {
        unsigned protocol=p[pos],len=p[pos+1];
        if (pos+2+len>n) return;
        printf("\tProtocol ID: %02x (%s)\n",protocol,protocol==240?"OEM":
               CHOICE(protocol,"Reserved","Reserved","IPMI","MCTP","Redfish over IP"));
        if (protocol==4) redfish(p+pos+2,len);
        pos+=2+len;
    }
}

static void other(const byte *p, size_t available)
{
    int n=p[1];
    switch (*p) {
    case 5: controller(p); break;
    case 6: module_info(p); break;
    case 7: cache_info(p); break;
    case 8:
        if (n<9) break;
        field("Internal Reference Designator",S(4));
        field("Internal Connector Type",LOOK(connectors,p[5]));
        field("External Reference Designator",S(6));
        field("External Connector Type",LOOK(connectors,p[7]));
        field("Port Type",LOOK(ports,p[8]));
        break;
    case 9: slot_info(p); break;
    case 14:
        if (n<5) break;
        field("Name",S(4));
        printf("\tItems: %d\n",(n-5)/3);
        for (int i=5;i+2<n;i+=3)
            printf("\t\t0x%04X (%s)\n",W(i+1),p[i]>=128?"OEM-specific":LOOK(short_names,p[i]));
        break;
    case 15: event_log(p); break;
    case 18: case 33: error_info(p); break;
    case 21:
        if (n<7) break;
        field("Type",CHOICE(p[4],NULL,"Other",UNKNOWN,"Mouse","Track Ball","Track Point",
            "Glide Point","Touch Pad","Touch Screen","Optical Sensor"));
        field("Interface",p[5]<160?CHOICE(p[5],NULL,"Other",UNKNOWN,"Serial","PS/2","Infrared",
            "HP-HIL","Bus Mouse","ADB (Apple Desktop Bus)"):
            CHOICE(p[5]-160,"Bus Mouse DB-9","Bus Mouse Micro DIN","USB","I2C","SPI"));
        printf("\tButtons: %u\n",p[6]);
        break;
    case 22: battery(p); break;
    case 23: system_reset(p); break;
    case 24:
        if (n>=5) for (int i=0;i<4;i++)
            field(CHOICE(i,"Power-On Password Status","Keyboard Password Status",
                "Administrator Password Status","Front Panel Reset Status"),
                CHOICE(p[4]>>(6-2*i)&3,"Disabled","Enabled","Not Implemented",UNKNOWN));
        break;
    case 25:
        if (n<9) break;
        printf("\tNext Scheduled Power-on: ");
        for (int i=4;i<9;i++) {
            unsigned value=(p[i]>>4)*10+(p[i]&15);
            if ((p[i]&15)>9 || (i<6 && !value) || value>(i==4?12:i==5?31:i==6?23:59))
                putchar('*');
            else printf("%02u",value);
            putchar("- ::\n"[i-4]);
        }
        break;
    case 26: case 28: case 29: probe(p); break;
    case 27: cooling(p); break;
    case 30:
        if (n<6) break;
        field("Manufacturer Name",S(4));
        field("Inbound Connection",p[5]&1?"Enabled":"Disabled");
        field("Outbound Connection",p[5]&2?"Enabled":"Disabled");
        break;
    case 31:
        if (n<28) break;
        field("Checksum",sum(p,n)?"Invalid":"OK");
        printf("\t16-bit Entry Point Address: %04X:%04X\n",W(10),W(8));
        printf("\t32-bit Entry Point Address: 0x%08X\n",D(12));
        break;
    case 34:
        if (n<11) break;
        field("Description",S(4));
        field("Type",CHOICE(p[5],NULL,"Other",UNKNOWN,"LM75","LM78","LM79","LM80","LM81",
            "ADM9240","DS1780","MAX1617","GL518SM","W83781D","HT82H791"));
        printf("\tAddress: 0x%08X\n",D(6));
        field("Address Type",CHOICE(p[10],NULL,"Other",UNKNOWN,"I/O Port","Memory","SMBus"));
        break;
    case 35:
        if (n<11) break;
        field("Description",S(4));
        reference("Management Device Handle",W(5));
        reference("Component Handle",W(7));
        if (W(9)!=65535) reference("Threshold Handle",W(9));
        break;
    case 36:
        if (n>=16) for (int i=0;i<6;i++)
            if (W(4+2*i)!=32768) printf("\t%s %s Threshold: %d\n",i&1?"Upper":"Lower",
                CHOICE(i/2,"Non-critical","Critical","Non-recoverable"),(int16_t)W(4+2*i));
        break;
    case 37:
        if (n<7) break;
        field("Type",CHOICE(p[4],NULL,"Other",UNKNOWN,"RamBus","SyncLink"));
        printf("\tMaximal Load: %u\n\tDevices: %u\n",p[5],p[6]);
        /* 3.6 numbers slots from one even when calculating their byte
           offsets. Its last triple can include the string terminators
           and the next type byte. Never read past the table. */
        if (n>=7+3*p[6]) for (int i=1;i<=p[6];i++) {
            size_t off=7+3*i;
            unsigned load=off<available?p[off]:0;
            unsigned h=off+1<available?p[off+1]:0;
            if (off+2<available) h|=p[off+2]<<8;
            printf("\tDevice %d Load: %u\n",i,load);
            if (!opt.quiet) printf("\tDevice %d Handle: 0x%04X\n",i,h);
        }
        break;
    case 38: ipmi(p); break;
    case 39: supply(p); break;
    case 40: additional(p); break;
    case 42: host_interface(p); break;
    case 43: tpm(p); break;
    case 45: firmware(p); break;
    }
}
