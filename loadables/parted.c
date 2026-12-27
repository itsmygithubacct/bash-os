/* SPDX-License-Identifier: MIT */
/* Partition editor. The argument stream and the prompt use the same command
   interpreter. A successful edit is committed before the next command, so
   filesystem hints have session lifetime while labels survive a reopen.
   See parted(8) and the image and disk interoperability tests. */
#include <config.h>
#include <blkid/blkid.h>
#include <dirent.h>
#include <limits.h>
#include <sys/sysmacros.h>
#include "loadables.h"
#include "run-apart.h"
#include "gnu-longopt.h"
#include "disk-label.h"

static WORD_LIST *words;
static void parted_main(int argc, char **argv);
int parted_builtin(WORD_LIST *list)
{
    words = list;
    return bos_run_apart(list, parted_main);
}
char *parted_doc[] = { "View and edit partition tables on disks and images.", NULL };
struct builtin parted_struct = {
    "parted", parted_builtin, BUILTIN_ENABLED, parted_doc,
    "parted [OPTION]... [DEVICE [COMMAND [PARAMETERS]...]...]", 0
};

typedef uint64_t Sector;
typedef struct dl_part Part;
typedef unsigned char Byte;
enum { LABEL_AMIGA=3, LABEL_BSD, LABEL_DVH, LABEL_MAC, LABEL_PC98, LABEL_SUN, LABEL_ATARI, LABEL_LOOP, LABEL_AIX };
static const char *const labels[] = {
    "unknown","msdos","gpt","amiga","bsd","dvh","mac","pc98","sun","atari","loop","aix",NULL
};
enum { SEC, BYTE_UNIT, KB, MB, GB, TB, COMPACT, CYL, CHS, PCT, KIB, MIB, GIB, TIB };
static const char *const units[] = {
    "s","B","kB","MB","GB","TB","compact","cyl","chs","%","kiB","MiB","GiB","TiB",NULL
};
static const char *const aligns[] = {"none","cylinder","minimal","optimal",NULL};
enum { HUMAN, MACHINE, JSON };
static int script, mode, fix, alignment=3, unit=COMPACT, dialogue, pretend_tty, readonly_disk;
static struct dl_disk d = {.fd=-1};
static char path[PATH_MAX], model[256], transport[32];
static unsigned heads, track;
static int maxparts;
static const char *hints[DL_GPT_MAX];
static char *args[8192], line[65536];
static int pos, count;

static int error_msg(const char *fmt, ...)
{
    va_list ap;
    fflush(stdout);
    va_start(ap,fmt);
    vfprintf(stderr,fmt,ap);
    va_end(ap);
    fputc('\n',stderr);
    if (!script) printf("\r%74s\r","");
    return 0;
}

static int match(const char *s, const char *const *names)
{
    int found=-1;
    if (!s || !*s) return -1;
    for (int i=0; names[i]; i++) {
        if (!strcasecmp(s,names[i])) return i;
        if (!strncasecmp(s,names[i],strlen(s))) found=found==-1 ? i : -2;
    }
    return found;
}

static int tokenize(char *s)
{
    while (*s) {
        while (isspace((unsigned char)*s)) s++;
        if (!*s) break;
        if (count>=8192) return error_msg("Error: Too many parameters.");
        args[count++]=s;
        char quote=0, *to=s;
        while (*s) {
            char c=*s++;
            if (!quote && isspace((unsigned char)c)) break;
            if (c=='\\' && *s) c=*s++;
            else if (quote && c==quote) { quote=0; continue; }
            else if (!quote && (c=='\'' || c=='"')) { quote=c; continue; }
            *to++=c;
        }
        *to=0;
    }
    return 1;
}

static char *next_arg(const char *prompt)
{
    if (pos<count) return args[pos++];
    if (!prompt || (!dialogue && (script || (!isatty(0) && !pretend_tty) || !strcmp(prompt,"(parted)")))) return NULL;
    printf("\r%74s\r%s ","",prompt);
    fflush(stdout);
    if (!fgets(line,sizeof line,stdin)) { puts(""); return NULL; }
    if (!isatty(0)) fputs(line,stdout);
    if (!strchr(line,'\n') && !feof(stdin)) {
        int c;
        while ((c=getchar())!=EOF && c!='\n') {}
        return NULL;
    }
    pos=count=0;
    if (!tokenize(line) || !count) return "";
    return args[pos++];
}

static int choice(const char *prompt, const char *const *names)
{
    char *s=next_arg(prompt);
    int n=match(s,names);
    if (s && n<0) error_msg("parted: invalid token: %s",s);
    return n;
}

static double scale(int u)
{
    static const double factors[]={0,1,1e3,1e6,1e9,1e12,1e6,0,0,0,1024,1048576,1073741824,1099511627776.};
    if (u==SEC || u==CHS) return d.sector;
    if (u==CYL) return (double)heads*track*d.sector;
    if (u==PCT) return d.bytes/100.;
    return factors[u];
}

/* End positions are inclusive, even when expressed in bytes. */
static void format_size(char out[64],Sector n,int end,int u)
{
    Sector bytes=n*d.sector+(end?d.sector-1:0);
    if (!bytes && u==COMPACT) { strcpy(out,"0.00B"); return; }
    if (u==COMPACT) {
        u=BYTE_UNIT;
        while (u<TB && bytes>=10000*scale(u)) u++;
    }
    if (u==CHS) snprintf(out,64,"%llu,%u,%u",(unsigned long long)(n/track/heads),
                         (unsigned)(n/track%heads),(unsigned)(n%track));
    else if (u==CYL || u==SEC || u==BYTE_UNIT)
        snprintf(out,64,"%llu%s",(unsigned long long)(u==SEC?n:u==CYL?n/track/heads:bytes),units[u]);
    else {
        double v=bytes/scale(u);
        int digits=v>=99.95?0:v>=9.995?1:2;
        double factor=digits==2?100:digits==1?10:1;
        v=(Sector)(v*factor+0.5)/factor;
        snprintf(out,64,"%.*f%s",digits,v,units[u]);
    }
}

static void set_name(Part *p,const char *s)
{
    memset(p->name,0,sizeof p->name);
    int n=0;
    while (*s && n<36) {
        unsigned c=(unsigned char)*s++;
        if (c>=128) {
            int k=c>=240?3:c>=224?2:1;
            c &= 63>>k;
            while (k-- && ((unsigned char)*s&192)==128) c=c*64+(*s++&63);
        }
        if (c>65535 && n<35) {
            c-=65536;
            p->name[n++]=0xd800+(c>>10);
            c=0xdc00+(c&1023);
        }
        p->name[n++]=c;
    }
}

static void get_name(const Part *p,char *out)
{
    for (int i=0;i<36 && p->name[i];i++) {
        unsigned c=p->name[i];
        if ((c>>10)==54 && i<35 && (p->name[i+1]>>10)==55)
            c=65536+((c&1023)<<10)+(p->name[++i]&1023);
        if (c<128) *out++=c;
        else {
            if (c>=65536) { *out++=240|(c>>18); *out++=128|((c>>12)&63); }
            else if (c>=2048) *out++=224|(c>>12);
            else *out++=192|(c>>6);
            if (c>=2048) *out++=128|((c>>6)&63);
            *out++=128|(c&63);
        }
    }
    *out=0;
}

static void filesystem(Sector start,Sector length,char *out)
{
    *out=0;
    if (!length || start>=d.sectors || length>d.sectors-start) return;
    blkid_probe pr=blkid_new_probe();
    if (!pr) return;
    const char *s;
    if (!blkid_probe_set_device(pr,d.fd,start*d.sector,length*d.sector) &&
        !blkid_do_safeprobe(pr) && !blkid_probe_lookup_value(pr,"TYPE",&s,NULL)) {
        if (!strcmp(s,"vfat")) {
            const char *v;
            s=!blkid_probe_lookup_value(pr,"VERSION",&v,NULL) && !strcmp(v,"FAT32")?"fat32":"fat16";
        } else if (!strcmp(s,"swap")) s="linux-swap(v1)";
        else if (!strcmp(s,"hfsplus")) s="hfs+";
        snprintf(out,64,"%s",s);
    }
    blkid_free_probe(pr);
}

enum { BOOT, ROOT_FLAG, SWAP, HIDDEN, RAID, LVM, LBA, HP, PALO, PREP, MSRES, BIOS, ATV,
       DIAG, LEGACY, DATA, IRST, ESP, CHROME, BLS, HOME_FLAG, NOAUTO, NFLAGS };
static const char *const flags[]={
    "boot","root","swap","hidden","raid","lvm","lba","hp-service","palo","prep","msftres",
    "bios_grub","atvrecv","diag","legacy_boot","msftdata","irst","esp","chromeos_kernel",
    "bls_boot","linux-home","no_automount",NULL
};
static const char *const kinds[NFLAGS]={
    [BOOT]="EFI System",[SWAP]="Linux swap",[RAID]="Linux RAID",[LVM]="Linux LVM",
    [PREP]="9E1A2D38-C612-4316-AA26-8B49521E5A8B",[MSRES]="Microsoft reserved",
    [BIOS]="BIOS boot",[ATV]="5265636F-7665-11AA-AA11-00306543ECAC",
    [DIAG]="DE94BBA4-06D1-4D40-A16A-BFD50179D6AC",[DATA]="Microsoft basic data",
    [IRST]="D3BFE2DE-3DAF-11DF-BA40-E3A556D89593",[ESP]="EFI System",
    [CHROME]="ChromeOS kernel",[BLS]="Linux extended boot",[HOME_FLAG]="Linux home"
};
static const Byte ids[NFLAGS]={
    [SWAP]=0x82,[RAID]=0xfd,[LVM]=0x8e,[HP]=0x12,[PALO]=0xf0,[PREP]=0x41,[DIAG]=0x27,
    [IRST]=0x84,[ESP]=0xef,[BLS]=0xea
};

static const char *guid_for(const char *name)
{
    for (size_t i=0;i<sizeof dl_gpt_types/sizeof *dl_gpt_types;i++)
        if (!strcmp(dl_gpt_types[i].name,name)) return dl_gpt_types[i].guid;
    return name;
}

static int has_flag(Part *p,int f)
{
    if (d.label==DL_GPT) {
        if (f==HIDDEN || f==LEGACY || f==NOAUTO)
            return (p->attrs>>(f==HIDDEN?0:f==LEGACY?2:63))&1;
        char g[37];
        return kinds[f] && !strcasecmp(dl_guid_text(p->kind,g),guid_for(kinds[f]));
    }
    if (f==BOOT) return !!p->boot;
    if (d.label!=DL_DOS) return (p->attrs>>f)&1;
    if (f==HIDDEN) return p->type>=0x11 && p->type<=0x1e && p->type!=0x12;
    if (f==LBA) return (p->type&~16)==12 || (p->type&~16)==14 || p->type==15;
    return ids[f] && ids[f]==p->type;
}

static int named(void)
{
    return d.label==DL_GPT || d.label==LABEL_MAC || d.label==LABEL_PC98 || d.label==LABEL_AMIGA || d.label==LABEL_DVH;
}

static int typed(void) { return d.label==DL_DOS || d.label==LABEL_DVH || d.label==LABEL_ATARI; }

struct row {
    int number;
    char num[16],start[64],end[64],size[64],fs[64],name[128],fl[256];
    const char *type;
};

static void fill_row(struct row *r,int number,Sector start,Sector length)
{
    r->number=number;
    format_size(r->start,start,0,unit);
    format_size(r->end,start+length-1,1,unit);
    format_size(r->size,length,0,unit);
    if (!number) {
        r->type="free";
        strcpy(r->fs,"Free Space");
        return;
    }
    Part *p=d.part+number-1;
    r->type=number==d.ext+1?"extended":d.label==DL_DOS && number>4?"logical":"primary";
    snprintf(r->num,sizeof r->num,"%2d",number);
    if (named()) get_name(p,r->name);
    if (hints[number-1]) strcpy(r->fs,hints[number-1]);
    else if (number!=d.ext+1) filesystem(start,length,r->fs);
    for (int f=0;f<NFLAGS;f++)
        if (has_flag(p,f)) {
            if (*r->fl) strcat(r->fl,", ");
            strcat(r->fl,flags[f]);
        }
}

static int compare_start(const void *a,const void *b)
{
    Sector x=d.part[*(const int *)a].start,y=d.part[*(const int *)b].start;
    return (x>y)-(x<y);
}

static int rows(struct row *r,int spaces,int inside)
{
    int indexes[DL_GPT_MAX],n=0,k=0;
    Sector at=inside?d.part[d.ext].start+(d.label==LABEL_DVH?1:track):d.first;
    Sector stop=inside?d.part[d.ext].start+d.part[d.ext].size:d.last+1;
    for (int i=0;i<d.slots;i++)
        if (d.part[i].used && (d.label==DL_DOS && i>=4)==inside) indexes[n++]=i;
    qsort(indexes,n,sizeof *indexes,compare_start);
    for (int i=0;i<n;i++) {
        int j=indexes[i];
        Part *p=d.part+j;
        if (!i && !inside && d.label==DL_DOS && p->start<track) at=0;
        Sector reserve=d.label==LABEL_DVH?0:heads*track;
        Sector before=inside && reserve && p->start?(p->start-1)/reserve*reserve:p->start;
        if (spaces && before>at) fill_row(r+k++,0,at,before-at);
        fill_row(r+k++,j+1,p->start,p->size);
        if (j==d.ext) k+=rows(r+k,spaces,1);
        if (p->start+p->size>at) at=p->start+p->size;
    }
    if (spaces && stop>at) fill_row(r+k++,0,at,stop-at);
    return k;
}

static void human_rows(struct row *r,int n)
{
    const char *header[]={"Number","Start","End","Size","Type","File system","Name","Flags"};
    int width[8]={0};
    for (int pass=0;pass<2;pass++) {
        for (int i=-1;i<n;i++) {
            struct row *v=r+(i<0?0:i);
            const char *cells[]={v->num,v->start,v->end,v->size,v->number?v->type:"",v->fs,v->name,v->fl};
            const char **s=i<0?header:cells;
            int pad=0;
            for (int j=0;j<8;j++) {
                if ((j==3 && unit==CHS) || (j==4 && !typed()) || (j==6 && !named())) continue;
                int len=strlen(s[j]);
                if (width[j]<len) width[j]=len;
                if (pass && len) { printf("%*s%s",pad,"",s[j]); pad=0; }
                pad+=width[j]+2-len;
            }
            if (pass) putchar('\n');
        }
    }
    putchar('\n');
}

static void escaped(const char *s)
{
    for (;*s;s++) {
        if (mode==JSON && (unsigned char)*s<32) { printf("\\u%04x",(unsigned char)*s); continue; }
        if (*s=='\\' || *s==(mode==JSON?'"':':')) putchar('\\');
        putchar(*s);
    }
}

static void json_field(const char *key,const char *value)
{
    printf(",\n%12s\"%s\": \"","",key);
    escaped(value);
    putchar('"');
}

static char *guid(Byte *g,char buf[37])
{
    dl_guid_text(g,buf);
    for (int i=0;i<36;i++) buf[i]=tolower(buf[i]);
    return buf;
}

static void json_row(struct row *r)
{
    char buf[37];
    printf("{\n            \"number\": %d",r->number);
    json_field("start",r->start);
    json_field("end",r->end);
    if (unit!=CHS) json_field("size",r->size);
    json_field("type",r->type);
    if (r->number) {
        Part *p=d.part+r->number-1;
        if (d.label==DL_DOS) {
            snprintf(buf,sizeof buf,"0x%02x",p->type);
            json_field("type-id",buf);
        } else if (d.label==DL_GPT) {
            json_field("type-uuid",guid(p->kind,buf));
            json_field("uuid",guid(p->uuid,buf));
        }
        if (*r->name) json_field("name",r->name);
        if (*r->fs) json_field("filesystem",r->fs);
        if (*r->fl) {
            printf(",\n            \"flags\": [\n                ");
            int first=1;
            for (int f=0;f<NFLAGS;f++) if (has_flag(p,f)) {
                printf("%s\"%s\"",first?"":", ",flags[f]);
                first=0;
            }
            printf("\n            ]");
        }
    }
    printf("\n         }");
}

static int show(int spaces)
{
    char size[64],cylinder[64],buf[37];
    int geom=unit==CHS || unit==CYL;
    const char *label=labels[d.label],*fl=d.label==DL_GPT && d.mbr[446]?"pmbr_boot":
                   d.label==DL_DOS && alignment==1?"cylinder_alignment":"";
    if (!d.label) error_msg("Error: %s: unrecognised disk label",path);
    format_size(size,d.sectors-geom,0,unit);
    format_size(cylinder,heads*track,0,COMPACT);
    unsigned long long cylinders=d.sectors/heads/track;
    struct row *r=calloc(2*d.slots+4,sizeof *r);
    if (!r) return 0;
    int n=d.label?rows(r,spaces,0):0;
    if (mode==HUMAN) {
        printf("Model: %s (%s)\nDisk %s: %s\nSector size (logical/physical): %uB/%uB\n",
               model,transport,path,size,d.sector,d.physical);
        if (geom) printf("BIOS cylinder,head,sector geometry: %llu,%u,%u.  Each cylinder is %s.\n",
                         cylinders,heads,track,cylinder);
        printf("Partition Table: %s\nDisk Flags: %s\n",label,fl);
        if (d.label) { putchar('\n'); human_rows(r,n); }
    } else if (mode==MACHINE) {
        puts(unit==CHS?"CHS;":unit==CYL?"CYL;":"BYT;");
        escaped(path);
        printf(":%s:%s:%u:%u:%s:",size,transport,d.sector,d.physical,label);
        escaped(model);
        printf(":%s;\n",fl);
        if (geom) printf("%llu:%u:%u:%s;\n",cylinders,heads,track,cylinder);
        for (int i=0;i<n;i++) {
            struct row *v=r+i;
            printf("%d:%s:%s:",v->number?v->number:1,v->start,v->end);
            if (unit!=CHS) printf("%s:",v->size);
            if (!v->number) puts("free;");
            else { printf("%s:",v->fs); escaped(v->name); printf(":%s;\n",v->fl); }
        }
    } else {
        printf("{\n   \"disk\": {\n      \"path\": \"");
        escaped(path);
        printf("\",\n      \"size\": \"%s\",\n      \"model\": \"",size);
        escaped(model);
        printf("\",\n      \"transport\": \"%s\",\n      \"logical-sector-size\": %u,\n"
               "      \"physical-sector-size\": %u,\n      \"label\": \"%s\"",transport,d.sector,d.physical,label);
        if (d.label) {
            if (d.label==DL_GPT) printf(",\n      \"uuid\": \"%s\"",guid(d.gpt_id,buf));
            printf(",\n      \"max-partitions\": %d",maxparts);
            if (geom) printf(",\n      \"geometry\": \"%llu,%u,%u %s\"",cylinders,heads,track,cylinder);
            if (*fl) printf(",\n      \"flags\": [\n          \"%s\"\n      ]",fl);
            printf(",\n      \"partitions\": [\n");
            for (int i=0;i<n;i++) { if (i) putchar(','); else printf("         "); json_row(r+i); }
            printf("\n      ]");
        }
        puts("\n   }\n}");
    }
    free(r);
    return d.label || !script;
}

static int legacy_read(void);
static int legacy_write(void);
static int legacy_new(int label);
static int modify(int cmd);
static int valid_table(void)
{
    for (int i=0;i<d.slots;i++) {
        Part *p=d.part+i;
        if (!p->used) continue;
        if (!p->size || p->start>=d.sectors || p->size>d.sectors-p->start)
            return error_msg("Error: Can't have a partition outside the disk!");
        if (d.label==DL_GPT && (p->start<d.first || p->start+p->size-1>d.last))
            return error_msg("Error: Can't have a partition outside the disk!");
        if (d.label==DL_DOS && (!p->start || p->size>UINT32_MAX || p->start>UINT32_MAX))
            return error_msg("Error: Invalid partition table.");
        if (d.label==DL_DOS && i>=4 && (d.ext<0 || p->ebr>=p->start ||
            p->ebr<d.part[d.ext].start || p->start+p->size>d.part[d.ext].start+d.part[d.ext].size))
            return error_msg("Error: Invalid partition table.");
        for (int j=0;j<i;j++) {
            Part *q=d.part+j;
            if (!q->used || (j==d.ext && i>=4)) continue;
            Sector begin=d.label==DL_DOS && i>=4?p->ebr:p->start;
            Sector other=d.label==DL_DOS && j>=4?q->ebr:q->start;
            if (begin<q->start+q->size && other<p->start+p->size)
                return error_msg("Error: Can't have overlapping partitions.");
        }
    }
    return 1;
}

static void sys_value(const char *key,char *buf,size_t n)
{
    struct stat st;
    char file[256];
    *buf=0;
    if (fstat(d.fd,&st)) return;
    snprintf(file,sizeof file,"/sys/dev/block/%u:%u/%s",major(st.st_rdev),minor(st.st_rdev),key);
    FILE *fp=fopen(file,"r");
    if (fp) {
        if (fgets(buf,n,fp)) {
            size_t len=strlen(buf);
            while (len && isspace((unsigned char)buf[len-1])) buf[--len]=0;
        }
        fclose(fp);
    }
}

static void geometry(void)
{
    heads=4; track=32;
    *model=0;
    strcpy(transport,"file");
    if (!d.regular) {
        char vendor[64],name[128];
        sys_value("device/vendor",vendor,sizeof vendor);
        sys_value("device/model",name,sizeof name);
        snprintf(model,sizeof model,"%s%s%s",vendor,*vendor?" ":"",name);
        strcpy(transport,"scsi");
        if (!strncmp(path,"/dev/vd",7)) { strcpy(transport,"virtblk"); strcpy(model,"Virtio Block Device"); }
        if (!strncmp(path,"/dev/nvme",9)) strcpy(transport,"nvme");
        if (!strncmp(path,"/dev/loop",9)) { strcpy(transport,"loopback"); strcpy(model,"Loopback device"); }
        heads=255; track=63;
        struct { unsigned char heads,sectors; unsigned short cylinders; unsigned long start; } geo;
        if (!ioctl(d.fd,0x0301,&geo) && geo.heads && geo.sectors) {
            heads=geo.heads; track=geo.sectors;
        }
        if (heads==255 && track==63 && d.sectors<UINT64_C(255)*63*65536)
            track=2;
    }
    d.grain=(d.io_opt>1048576?d.io_opt:1048576)/d.sector;
    if (!d.grain) d.grain=1;
}

static int open_disk(const char *name)
{
    struct stat st;
    if (!name || !*name) return error_msg("Error: No device found");
    if (stat(name,&st)) return error_msg("Error: Could not stat device %s - %s.",name,strerror(errno));
    char resolved[PATH_MAX];
    if (!realpath(name,resolved)) return error_msg("Error: %s",strerror(errno));
    if (!S_ISBLK(st.st_mode) && (!S_ISREG(st.st_mode) || st.st_size<512) && !S_ISDIR(st.st_mode)) {
        error_msg("Error: The device %s is so small that it cannot possibly store a file system or partition table.  Perhaps you selected the wrong device?",resolved);
        if (S_ISCHR(st.st_mode)) error_msg("Warning: Error fsyncing/closing %s: Invalid argument",resolved);
        return 0;
    }
    struct dl_disk tmp;
    int e=dl_open(&tmp,resolved,1,0),ro=!!e;
    if (e) {
        error_msg("Warning: Unable to open %s read-write (%s).  %s has been opened read-only.",resolved,strerror(e),resolved);
        if (S_ISDIR(st.st_mode)) {
            memset(&tmp,0,sizeof tmp);
            tmp.fd=-1; tmp.regular=1; tmp.sector=tmp.physical=512;
            tmp.sectors=st.st_size/512; tmp.bytes=tmp.sectors*512;
        } else if ((e=dl_open(&tmp,resolved,0,0))) return error_msg("Error: %s",strerror(e));
    }
    dl_close(&d);
    d=tmp;
    memset(hints,0,sizeof hints);
    d.path=strcpy(path,resolved);
    readonly_disk=ro;
    geometry();
    maxparts=d.label==DL_DOS?4:d.slots;
    if (d.slots>DL_GPT_MAX) {
        dl_clear(&d);
        return error_msg("Error: Too many partitions.");
    }
    if (d.label==DL_DOS) {
        d.first=track;
        for (int i=0;i<4;i++) if (d.part[i].type==0xee) { dl_clear(&d); break; }
    }
    if (d.label==DL_GPT) {
        Byte sig[8];
        if (dl_read(&d,1,sig,8) || memcmp(sig,"EFI PART",8)) dl_clear(&d);
    }
    if (d.label==DL_GPT && d.misplaced) {
        Sector old=dl_le64(d.header+32);
        error_msg("Warning: Not all of the space available to %s appears to be used, you can fix the GPT to use all of the space (an extra %llu blocks) or continue with the current setting? ",
                  path,(unsigned long long)(d.sectors-old-1));
        if (fix && script && !ro && d.regular) {
            Sector entries=dl_le64(d.header+72),each=dl_gpt_sectors(&d,d.slots);
            if (!valid_table() || entries<2 || entries>d.first || d.first-entries<each ||
                d.first>d.last || d.last>=d.sectors-each-1) return 0;
            fputs("Fixing, due to --fix\n",stderr);
            if (dl_commit(&d)) return error_msg("Error: %s",strerror(errno));
        }
    }
    if (d.fd>=0 && d.label!=DL_GPT) legacy_read();
    if (d.label && !valid_table()) dl_clear(&d);
    return 1;
}

static int devices(int action)
{
    struct dirent **files;
    int n=scandir("/sys/block",&files,NULL,alphasort),found=0;
    for (int i=0;i<n;i++) {
        char dev[PATH_MAX];
        const char *s=files[i]->d_name;
        snprintf(dev,sizeof dev,"/dev/%s",s);
        int skip=*s=='.' || !strncmp(s,"ram",3) || !strncmp(s,"sr",2);
        free(files[i]);
        struct stat st;
        if (skip || (!action && found) || stat(dev,&st) || !S_ISBLK(st.st_mode)) continue;
        int fd=open(dev,O_RDONLY|O_NONBLOCK|O_CLOEXEC);
        Sector bytes=0;
        if (fd<0) continue;
        ioctl(fd,BLKGETSIZE64,&bytes);
        close(fd);
        if (!bytes || !open_disk(dev)) continue;
        found++;
        if (action==1) {
            char size[64];
            format_size(size,d.sectors,0,unit);
            printf("%s (%s)\n",path,size);
        } else if (action==2) { show(0); putchar(10); }
    }
    if (n>=0) free(files);
    return action || found || error_msg("Error: No device found");
}

enum { CHECK, HELP_CMD, LABEL, TABLE_CMD, MAKE, NAME_CMD, PRINT_CMD, QUIT_CMD, RESCUE, RESIZE,
       REMOVE_CMD, SELECT_CMD, DISK_SET, DISK_TOGGLE, SET_CMD, TOGGLE, TYPE_CMD, UNIT_CMD, VERSION_CMD };
static const char *const commands[]={
    "align-check","help","mklabel","mktable","mkpart","name","print","quit","rescue","resizepart",
    "rm","select","disk_set","disk_toggle","set","toggle","type","unit","version",NULL
};
static const char *const descriptions[]={
    "TYPE N                 Check minimal or optimal alignment",
    "[COMMAND]              Explain a command",
    "LABEL                  Replace the partition table","LABEL                  Alias for mklabel",
    "[TYPE] [NAME] [FS] START END   Allocate a partition",
    "N NAME                 Assign a partition name",
    "[free|all|devices]     Show partitions, gaps or disks",
    "                       End the session",
    "START END              Search for a file system",
    "N END                  Move the last sector of partition N",
    "N                      Remove partition N",
    "DEVICE                 Switch disks",
    "FLAG on|off            Set a disk flag",
    "FLAG                   Invert a disk flag",
    "N FLAG on|off          Set a partition flag",
    "N FLAG                 Invert a partition flag",
    "N ID                   Set the partition type code or GUID",
    "UNIT                   Choose position and size units",
    "                       Identify this program"
};

static void usage(int cmd)
{
    if (cmd<0) puts("Usage: parted [OPTION]... [DEVICE [COMMAND [PARAMETERS]...]...]\n"
        "Inspect or edit a disk or image. With no command, read commands interactively.\n\n"
        "  -h, --help          Show this summary\n"
        "  -l, --list          Print all discovered disks\n"
        "  -m, --machine       Use colon-separated records\n"
        "  -j, --json          Write JSON\n"
        "  -s, --script        Disable questions\n"
        "  -f, --fix           Accept repairs in scripts\n"
        "  -v, --version       Show program version\n"
        "  -a, --align TYPE    none, cylinder, minimal or optimal\n\nCommands:");
    for (int i=0;commands[i];i++) if (cmd<0 || i==cmd)
        printf("  %-13s %s\n",commands[i],descriptions[i]);
    const char *const *list=cmd==UNIT_CMD?units:cmd==LABEL || cmd==TABLE_CMD?labels+1:
                            cmd==SET_CMD || cmd==TOGGLE?flags:NULL;
    if (list) {
        printf("  Choices");
        while (*list) printf(" %s",*list++);
        puts("");
    }
}

static int partition_number(void)
{
    const char *s=next_arg("Partition number?");
    if (!s) return error_msg("Error: Expecting a partition number.");
    long n=strtol(s,NULL,10);
    if (n<1 || n>d.slots || !d.part[n-1].used) return error_msg("Error: Partition doesn't exist.");
    return n;
}

static int execute(int cmd)
{
    char *s=pos<count?args[pos]:NULL;
    if (cmd==HELP_CMD) { usage(s?match(args[pos++],commands):-1); return 1; }
    if (cmd==VERSION_CMD) { puts("GNU Parted 3.6"); return 1; }
    if (cmd==SELECT_CMD) {
        if (!open_disk(next_arg("New device?"))) return 0;
        if (!script) printf("Using %s\n",path);
        return 1;
    }
    if (cmd==UNIT_CMD) {
        if (!s && !dialogue) return 1;
        int n=choice("Unit?",units);
        if (n<0) return 0;
        unit=n;
        return 1;
    }
    if (cmd==PRINT_CMD) {
        if (s && isdigit((unsigned char)*s)) return !!partition_number();
        if (s && (!strcmp(s,"devices") || !strcmp(s,"list") || !strcmp(s,"all"))) {
            char save[PATH_MAX];
            strcpy(save,path); pos++;
            devices(!strcmp(s,"devices")?1:2);
            return open_disk(save);
        }
        int spaces=s && !strcmp(s,"free");
        pos+=spaces;
        return show(spaces);
    }
    if (cmd!=LABEL && cmd!=TABLE_CMD && !d.label)
        return error_msg("Error: %s: unrecognised disk label",path);
    if (cmd==CHECK) {
        int a=choice("alignment type(min/opt)?",aligns+2);
        if (a<0) return 0;
        int n=partition_number();
        if (!n) return 0;
        Sector grain=a?d.grain:d.physical/d.sector;
        int ok=!grain || !(d.part[n-1].start%grain);
        if (!script) {
            if (ok) printf("%d aligned\n",n);
            else printf("%d not aligned: %llus %% %llus != 0s\n",n,
                        (unsigned long long)d.part[n-1].start,(unsigned long long)grain);
        }
        return ok || !script;
    }
    if (readonly_disk) return error_msg("Error: Can't write to %s, because it is opened read-only.",path);
    /* Claim a block device exclusively while changing its table. This also
       protects partitions mounted between selection and the edit. */
    int claim=-1;
    if (!d.regular) {
        for (int attempt=0;attempt<20;attempt++) {
            claim=open(path,O_RDWR|O_EXCL|O_CLOEXEC);
            if (claim>=0 || errno!=EBUSY) break;
            usleep(100000);
        }
        struct stat selected,locked;
        if (claim<0 || fstat(d.fd,&selected) || fstat(claim,&locked) ||
            selected.st_rdev!=locked.st_rdev) {
            if (claim>=0) close(claim);
            return error_msg("Error: Partition(s) on %s are being used.",path);
        }
    }
    int original=d.fd;
    if (claim>=0) d.fd=claim;
    int result=modify(cmd);
    d.fd=original;
    if (claim>=0) close(claim);
    return result;
}

static int run(WORD_LIST *list)
{
    static const struct bos_longopt opts[]={
        {"help",0,'h'},{"version",0,'v'},{"list",0,'l'},{"machine",0,'m'},{"json",0,'j'},
        {"script",0,'s'},{"fix",0,'f'},{"align",1,'a'},{"-pretend-input-tty",0,256+20},{NULL,0,0}
    };
    bos_getopt g;
    bos_getopt_init(&g,"parted","hlmjsfva:",opts,list);
    g.no_hint=1;
    int opt,all=0;
    while ((opt=bos_getopt_next(&g))!=-1) switch(opt) {
    case 'h': usage(-1); return 0;
    case 'v': puts("parted (GNU parted) 3.6"); return 0;
    case 's': script=1; break;
    case 'f': fix=1; break;
    case 'l': all=1; break;
    case 'm': mode=MACHINE; break;
    case 'j': mode=JSON; break;
    case 'a':
        alignment=bos_argmatch(NULL,"--align",g.optarg,aligns,NULL);
        if (alignment<0) return 1;
        break;
    case 276: pretend_tty=1; break;
    default:
        fputs("Usage: parted [-hlmsfv] [-a<align>] [DEVICE [COMMAND [PARAMETERS]]...]\n",stderr);
        return 1;
    }
    if (all) { devices(2); return 0; }
    if (!(g.noperands?open_disk(g.operands[0]):devices(0))) return 1;
    for (int i=1;i<g.noperands;i++)
        if (!tokenize(g.operands[i])) return 1;
    dialogue=!count && !script;
    if (dialogue) printf("GNU Parted 3.6\nUsing %s\nWelcome to GNU Parted! Type 'help' to view a list of commands.\n",path);
    int status=0;
    for (;;) {
        char *s=next_arg("(parted)");
        if (!s) break;
        if (!*s) continue;
        int cmd=match(s,commands);
        if (cmd==QUIT_CMD) break;
        if (cmd<0) { usage(-1); pos=count; continue; }
        if (!execute(cmd)) {
            if (!dialogue) { status=1; break; }
            pos=count;
            if (d.fd>=0 && !open_disk(path)) return 1;
        }
    }
    return status;
}

static void parted_main(int argc,char **argv)
{
    (void)argc; (void)argv;
    (void)dl_free; (void)dl_type_name;
    bos_pipe_as_given();
    int status=run(words);
    dl_close(&d);
    if (fflush(stdout) || ferror(stdout)) status=1;
    _exit(status);
}

static const char *const fsnames[]={
    "zfs","udf","btrfs","nilfs2","ext4","ext3","ext2","f2fs","fat32","fat16","hfsx","hfs+",
    "hfs","jfs","swsusp","linux-swap(v1)","linux-swap(v0)","ntfs","reiserfs","freebsd-ufs",
    "hp-ufs","sun-ufs","xfs","apfs2","apfs1","asfs","amufs5","amufs4","amufs3","amufs2",
    "amufs1","amufs0","amufs","affs7","affs6","affs5","affs4","affs3","affs2","affs1",
    "affs0","linux-swap","linux-swap(new)","linux-swap(old)",NULL
};

struct location { Sector at,tolerance; };

static int location(char *s,int end,struct location *loc)
{
    if (!s) return 0;
    char *suffix;
    if (strchr(s,',')) {
        char *field=s;
        Sector value=0;
        for (int i=0;i<3;i++) {
            unsigned base=i==1?heads:track;
            unsigned long long x=strtoull(field,&suffix,10);
            if (suffix==field || *suffix!=(i==2?0:',') || x>=d.sectors ||
                (i && x>=base) || value>(d.sectors-1-x)/base)
                return error_msg("Error: Invalid number.");
            value=value*base+x;
            field=suffix+1;
        }
        *loc=(struct location){value,0};
        return 1;
    }
    double value=strtod(s,&suffix);
    int u=unit;
    if (*suffix) {
        for (u=0;units[u];u++) if (!strcasecmp(suffix,units[u])) break;
        if (!units[u] && strlen(suffix)==1) {
            const char *names="kmgt",*letter=strchr(names,tolower((unsigned char)*suffix));
            if (letter) u=KB+(letter-names);
        }
        if (!units[u]) return error_msg("Error: Invalid number.");
    }
    if (suffix==s) return error_msg("Error: Invalid number.");
    double sectors=value*scale(u)/d.sector;
    if (*s=='-') sectors+=d.sectors;
    if (!(sectors>=0 && sectors<=d.sectors))
        return error_msg("Error: The location %s is outside of the device %s.",s,path);
    loc->at=(Sector)sectors;
    if (u>=KIB && loc->at==d.sectors) return error_msg("Error: The location %s is outside of the device %s.",s,path);
    if (end && u>=KIB && *s!='-' && loc->at) loc->at--;
    loc->tolerance=u>=KIB || u==SEC || u==BYTE_UNIT?0:(Sector)(scale(u)/d.sector/2);
    if (loc->at==d.sectors) {
        if (loc->tolerance) loc->at--;
        else return error_msg("Error: The location %s is outside of the device %s.",s,path);
    }
    return 1;
}

static Sector distance(Sector x,Sector y) { return x>y?x-y:y-x; }

static Sector aligned(Sector x,Sector tolerance,int end)
{
    Sector step=alignment==3?d.grain:alignment==2?d.physical/d.sector:
                alignment==1?heads*track:1;
    if (!tolerance || step<=1) return x;
    Sector near=(x+end+step/2)/step*step;
    if (near>end && distance(near-end,x)<=tolerance) return near-end;
    return x;
}

static int bounds(struct location a,struct location b,Sector low,Sector high,Part *p)
{
    if (a.at>b.at) return error_msg("Error: Can't have the end before the start! (start sector=%llu length=%lld)",
        (unsigned long long)a.at,(long long)b.at-(long long)a.at+1);
    if (low>high) return error_msg("Error: Can't have overlapping partitions.");
    Sector start=aligned(a.at,a.tolerance,0),end=aligned(b.at,b.tolerance,1);
    if (distance(high,b.at)<=b.tolerance) end=high;
    if (alignment==3) {
        Sector first=(low+d.grain-1)/d.grain*d.grain;
        Sector after=(high+1)/d.grain*d.grain;
        if (start<low && first<=high && distance(first,a.at)<=a.tolerance) start=first;
        if (end>=high && after>low && distance(after-1,b.at)<b.tolerance) end=after-1;
    }
    if (start<low || start>high) start=low;
    if (alignment==3 && start%d.grain && end!=high && b.at%d.grain) end=b.at;
    if (end>high) end=high;
    if (end<low) end=low;
    if (distance(start,a.at)>a.tolerance || distance(end,b.at)>b.tolerance || end<start) {
        char aa[64],bb[64],cc[64],dd[64];
        format_size(aa,a.at,0,unit); format_size(bb,b.at,0,unit);
        format_size(cc,start,0,unit); format_size(dd,end,0,unit);
        return error_msg("Error: You requested a partition from %s to %s (sectors %llu..%llu).\n"
            "The closest location we can manage is %s to %s (sectors %llu..%llu).",
            aa,bb,(unsigned long long)a.at,(unsigned long long)b.at,cc,dd,
            (unsigned long long)start,(unsigned long long)end);
    }
    p->start=start;
    p->size=end-start+1;
    return 1;
}

static void assign_type(Part *p,const char *fs)
{
    int swap=!strncmp(fs,"linux-swap",10),fat=!strncmp(fs,"fat",3),ntfs=!strcmp(fs,"ntfs");
    if (d.label==DL_GPT) {
        dl_guid_read(guid_for(swap?"Linux swap":fat || ntfs?"Microsoft basic data":"Linux filesystem"),p->kind);
        dl_guid_new(p->uuid);
    } else if (d.label==DL_DOS) p->type=swap?0x82:ntfs?7:fat?(!strcmp(fs,"fat16")?14:12):0x83;
    else p->type=swap?1:fat?8:7;
}

static int make_part(void)
{
    static const char *const types[]={"primary","logical","extended",NULL};
    int type=typed()?choice("Partition type?",types):0;
    if (type<0 || (type==1 && d.ext<0) || (type==2 && d.ext>=0)) {
        if (type>=0 && pos>0) error_msg("parted: invalid token: %s",args[pos-1]);
        return error_msg("Error: Expecting a partition type.");
    }
    int i=type==1?4:0,limit=type==1?d.slots:maxparts;
    if (limit>d.slots) limit=d.slots;
    if (d.label==LABEL_ATARI && limit>4) limit=4;
    while (i<limit && (d.part[i].used || (d.label==LABEL_SUN && i==2) || (d.label==LABEL_DVH && i==10))) i++;
    if (i>=limit) return error_msg("Error: Too many primary partitions.");
    Part *p=d.part+i;
    memset(p,0,sizeof *p);
    if (named() && d.label!=LABEL_DVH) {
        char *name=next_arg("Partition name?  []?");
        if (!name) return 0;
        set_name(p,name);
    }
    const char *fs="";
    if (type!=2 && (pos<count || dialogue)) {
        char *s=next_arg("File system type?  [ext2]?");
        if (!s) return 0;
        if (isdigit((unsigned char)*s) || *s=='-' || *s=='+' || *s=='.') pos--;
        else if (*s) {
            int idx=match(s,fsnames);
            if (idx<0) { error_msg("parted: invalid token: %s",s); return error_msg("Error: Expecting a file system type."); }
            fs=fsnames[idx];
        }
    }
    struct location a,b;
    if (!location(next_arg("Start?"),0,&a) || !location(next_arg("End?"),1,&b)) return 0;
    Sector low=d.label==DL_DOS?1:d.first,high=d.last;
    if (type!=0 && d.label!=DL_DOS) return error_msg("Error: Unsupported logical partition.");
    if (type==1) {
        Part *ext=d.part+d.ext;
        low=ext->start+track;
        high=ext->start+ext->size-1;
    }
    for (int j=0;j<d.slots;j++) {
        Part *q=d.part+j;
        if (!q->used || (d.label==DL_DOS && ((j>=4)!=(type==1)))) continue;
        Sector after=q->start+q->size+(type==1?track:0);
        if (q->start<=a.at && after>low) low=after;
        else if (q->start>a.at && q->start<=high) high=q->start-1;
    }
    if (!bounds(a,b,low,high,p)) return 0;
    p->used=1;
    assign_type(p,fs);
    hints[i]=!strcmp(fs,"linux-swap")?"linux-swap(v1)":fs;
    if (d.label==LABEL_PC98) p->boot=1;
    if (type==2) { d.ext=i; p->type=15; }
    if (type==1) {
        p->ebr=d.logicals?(p->start-1)/(heads*track)*(heads*track):d.part[d.ext].start;
        if (d.logicals && p->ebr<low-track) p->ebr=p->start-track;
        d.logicals++;
    }
    if (alignment==3 && p->start%d.grain)
        error_msg("Warning: The resulting partition is not properly aligned for best performance: %llus %% %llus != 0s",
                  (unsigned long long)p->start,(unsigned long long)d.grain);
    return 1;
}

static int set_flag(Part *p,int f,int on)
{
    if (d.label==DL_GPT) {
        if (f==HIDDEN || f==LEGACY || f==NOAUTO) {
            Sector bit=UINT64_C(1)<<(f==HIDDEN?0:f==LEGACY?2:63);
            if (on) p->attrs|=bit; else p->attrs&=~bit;
            return 1;
        }
        if (kinds[f]) {
            if (on || has_flag(p,f)) dl_guid_read(guid_for(on?kinds[f]:"Linux filesystem"),p->kind);
            return 1;
        }
    } else if (d.label==DL_DOS) {
        if (f==BOOT) {
            if (on) for (int i=0;i<d.slots;i++) d.part[i].boot=0;
            p->boot=on?128:0;
            return 1;
        }
        if (f==LBA && (dl_is_extended(p->type) || (p->type&~16)<=14)) {
            switch (p->type&~16) {
            case 5: case 15: p->type=on?15:5; break;
            case 6: case 14: p->type=(p->type&16)|(on?14:6); break;
            case 11: case 12: p->type=(p->type&16)|(on?12:11); break;
            }
            return 1;
        }
        if (f==HIDDEN && (p->type&~16)<=14 && !dl_is_extended(p->type)) {
            p->type=(p->type&~16)|(on?16:0);
            return 1;
        }
        if (ids[f] && !dl_is_extended(p->type)) {
            if (on || has_flag(p,f)) p->type=on?ids[f]:0x83;
            return 1;
        }
    } else if (f==BOOT || f==SWAP || f==ROOT_FLAG) {
        if (f==BOOT) p->boot=on;
        else if (on) p->attrs|=1ULL<<f; else p->attrs&=~(1ULL<<f);
        return 1;
    }
    return error_msg("parted: invalid token: %s",flags[f]);
}

static int edit_part(int cmd)
{
    static const char *const states[]={"off","on",NULL};
    static const char *const disk_flags[]={"cylinder_alignment","pmbr_boot",NULL};
    if (cmd==DISK_SET || cmd==DISK_TOGGLE) {
        int f=choice("Disk Flags?",disk_flags);
        if (f<0) return 0;
        int on=cmd==DISK_SET && (pos<count || dialogue)?choice("State?",states):!d.mbr[446];
        if (on<0) return 0;
        if (f==1 && d.label==DL_GPT) d.mbr[446]=on?128:0;
        else if (!f && d.label==DL_DOS) alignment=on?1:3;
        else return error_msg("parted: invalid token: %s",disk_flags[f]);
        return 1;
    }
    int n=partition_number();
    if (!n) return 0;
    Part *p=d.part+n-1;
    if (cmd==NAME_CMD) {
        if (!named()) return error_msg("Error: %s disk labels do not support partition name.",labels[d.label]);
        const char *s=next_arg("Partition name?");
        if (!s) return 0;
        set_name(p,s);
    } else if (cmd==REMOVE_CMD) {
        hints[n-1]=NULL;
        if (n==d.ext+1 && d.label==DL_DOS) {
            for (int j=4;j<d.slots;j++) d.part[j].used=0;
            d.ext=-1; d.logicals=0;
        }
        if (d.label==DL_DOS && n>4) {
            if (d.ext<0 || n>d.logicals+4) return 0;
            free(p->sector);
            memmove(hints+n-1,hints+n,(4+d.logicals-n)*sizeof *hints);
            memmove(p,p+1,(4+d.logicals-n)*sizeof *p);
            p=d.part+3+d.logicals--;
            if (d.logicals) d.part[4].ebr=d.part[d.ext].start;
        }
        memset(p,0,sizeof *p);
    } else if (cmd==RESIZE) {
        struct location b;
        if (!location(next_arg("End?"),1,&b)) return 0;
        if (distance(d.last,b.at)<=b.tolerance) b.at=d.last;
        if (b.at<p->start) return error_msg("Error: Can't have the end before the start! (start sector=%llu length=%lld)",
            (unsigned long long)p->start,(long long)b.at-(long long)p->start+1);
        if (b.at+1<p->start+p->size) {
            error_msg("Warning: Shrinking a partition can cause data loss, are you sure you want to continue?");
            char *s=!script && (isatty(0) || pretend_tty)?next_arg("Yes/No?"):NULL;
            if (!s || (strcasecmp(s,"yes") && strcasecmp(s,"y"))) return 0;
        }
        if (b.at>d.last) return error_msg("Error: Can't have a partition outside the disk!");
        p->size=b.at+1-p->start;
    } else if (cmd==TYPE_CMD) {
        char *s=next_arg("Type?");
        if (!s) return 0;
        if (d.label==DL_GPT) {
            if (dl_guid_read(s,p->kind)) return error_msg("Error: Invalid type-uuid.");
        } else if (d.label==DL_DOS) {
            char *tail;
            long id=strtol(s,&tail,16);
            if (*tail || id<1 || id>255 || dl_is_extended(id)!=dl_is_extended(p->type))
                return error_msg("Error: Invalid type-id.");
            p->type=id;
        } else return 0;
    } else {
        int f=choice("Flags?",flags);
        if (f<0) return 0;
        int on=cmd==SET_CMD && (pos<count || dialogue)?choice("State?",states):!has_flag(p,f);
        return on>=0 && set_flag(p,f,on);
    }
    return 1;
}

static int rescue_part(void)
{
    struct location a,b;
    if (!location(next_arg("Start?"),0,&a) || !location(next_arg("End?"),1,&b)) return 0;
    if (a.at>b.at) return 0;
    char fs[64];
    filesystem(a.at,b.at-a.at+1,fs);
    if (!*fs) return 1;
    if (dialogue) {
        printf("Found %s at sector %llu.\n",fs,(unsigned long long)a.at);
        char *answer=next_arg("Add partition? Yes/No?");
        if (!answer || strcasecmp(answer,"yes")) return 1;
    } else return 1;
    for (int i=0;i<maxparts && i<d.slots;i++) if (!d.part[i].used) {
        Part *p=d.part+i;
        if (a.at<d.first || b.at>d.last) return 0;
        p->used=1; p->start=a.at; p->size=b.at-a.at+1;
        assign_type(p,fs);
        return 2;
    }
    return 0;
}

static int modify(int cmd)
{
    int old=d.label,newtable=cmd==LABEL || cmd==TABLE_CMD;
    if (newtable) {
        int label=choice("New disk label type?",labels+1)+1;
        if (label<1) return error_msg("Error: Expecting a disk label type.");
        memset(hints,0,sizeof hints);
        if (!script && old) {
            error_msg("Warning: The existing disk label on %s will be destroyed and all data on this disk will be lost. Do you want to continue?",path);
            char *s=(isatty(0) || pretend_tty)?next_arg("Yes/No?"):NULL;
            if (!s || (strcasecmp(s,"yes") && strcasecmp(s,"y"))) return 0;
        }
        Byte id[16];
        dl_guid_new(id);
        d.last=d.sectors-1;
        memset(d.mbr,0,d.sector);
        if (label==DL_GPT) {
            if (dl_new_gpt(&d,id)) return error_msg("Error: device is too small for GPT");
            d.first=2+dl_gpt_sectors(&d,d.slots);
            maxparts=d.slots;
        } else if (label==DL_DOS) {
            if (dl_new_dos(&d,dl_le32(id))) return 0;
            d.first=track; maxparts=4;
        } else if (!legacy_new(label)) return 0;
    } else if (cmd==RESCUE) {
        int r=rescue_part();
        if (r!=2) return r;
    } else if (!(cmd==MAKE?make_part():edit_part(cmd))) return 0;
    if (!valid_table()) return 0;
    if (d.label==DL_GPT) {
        Sector each=dl_gpt_sectors(&d,d.slots);
        if (dl_le64(d.header+72)>d.first || d.first-dl_le64(d.header+72)<each)
            return error_msg("Error: Invalid partition table.");
        if (d.first<2+each || d.backup>=d.sectors || d.backup<=d.last+each ||
            d.first>d.last || d.last>=d.sectors) return error_msg("Error: Invalid partition table.");
    }
    if (newtable && old==LABEL_AMIGA && d.label!=LABEL_AMIGA && d.sectors>2) {
        Byte empty[512]={0};
        if (dl_write(&d,2,empty,512)) return error_msg("Error: %s",strerror(errno));
    }
    if (newtable && old==DL_GPT && d.label!=DL_GPT) {
        Byte *zero=calloc(1,d.sector);
        if (!zero || dl_write(&d,1,zero,d.sector) || dl_write(&d,d.sectors-1,zero,d.sector)) {
            free(zero);
            return error_msg("Error: %s",strerror(errno));
        }
        free(zero);
    }
    if (d.label==DL_DOS) {
        /* The shared DOS writer defaults to 255/63. Set both CHS triples
           explicitly so readers infer the selected device geometry. */
        for (int i=0;i<4;i++) if (d.part[i].used) {
            Part *p=d.part+i;
            Byte *e=d.mbr+446+i*16;
            dl_put(e+8,p->start,4);
            dl_put(e+12,p->size,4);
            for (int j=0;j<2;j++) {
                Sector lba=p->start+(j?p->size-1:0);
                unsigned c=lba/heads/track;
                Byte *t=e+1+j*4;
                t[0]=lba/track%heads;
                t[1]=(lba%track+1)|((c>>2)&192);
                t[2]=c;
            }
        }
    }
    if (d.label<=DL_GPT?dl_commit(&d):legacy_write() || fsync(d.fd))
        return error_msg("Error: %s",strerror(errno));
    if (!d.regular) {
        /* udev may still have the old partitions open after the last edit. */
        for (int attempt=0;ioctl(d.fd,BLKRRPART);attempt++) {
            if (errno!=EBUSY || attempt>=30) return error_msg("Error: %s",strerror(errno));
            usleep(100000);
        }
    }
    return 1;
}

/* Legacy labels. All offsets below are byte offsets into a 512-byte record.
   Keep conversions local because BSD and PC98 are little endian, while the
   workstation labels and Apple maps use big endian records. */
static unsigned be16(const Byte *p) { return p[0]*256u+p[1]; }
static unsigned le16(const Byte *p) { return p[1]*256u+p[0]; }
static uint32_t be32(const Byte *p) { return (be16(p)<<16)|be16(p+2); }
static void put16(Byte *p,unsigned x) { p[0]=x>>8; p[1]=x; }
static void put32(Byte *p,uint32_t x) { put16(p,x>>16); put16(p+2,x); }

static uint32_t sum32(const Byte *b,int bytes)
{
    uint32_t sum=0;
    for (int i=0;i<bytes;i+=4) sum+=be32(b+i);
    return sum;
}

static unsigned xor16(const Byte *b,int bytes)
{
    unsigned sum=0;
    for (int i=0;i<bytes;i+=2) sum^=be16(b+i);
    return sum;
}

static int legacy_new(int label)
{
    static const int slots[]={0,0,0,128,8,16,63,16,8,12,1};
    static const int first[]={0,0,0,275,1,0,1,128,0,2,0};
    if (label==LABEL_AIX) {
        error_msg("No Implementation: Support for adding partitions to AIX disk labels is not implemented yet.");
        return error_msg("No Implementation: Support for writing AIX disk labels is is not implemented yet.");
    }
    if (d.sector!=512 || d.sectors>UINT32_MAX || d.sectors<=first[label] ||
        (label==LABEL_DVH && d.sectors<4096) || (label==LABEL_MAC && d.sectors<64))
        return error_msg("Error: Invalid device size for %s disk label.",labels[label]);
    dl_clear(&d);
    maxparts=slots[label];
    if (dl_slots(&d,maxparts)) return 0;
    d.label=label;
    d.first=first[label];
    d.last=d.sectors-1;
    if (label==LABEL_LOOP) d.part[0]=(Part){.used=1,.size=d.sectors};
    if (label==LABEL_DVH) {
        d.ext=8;
        d.part[8]=(Part){.used=1,.size=4096};
    }
    if (label==LABEL_MAC) {
        d.part[0]=(Part){.used=1,.start=1,.size=63};
        set_name(d.part,"Apple");
    }
    return 1;
}

static void read_name(Part *p,const Byte *s,unsigned len)
{
    char buf[33];
    if (len>32) len=32;
    memcpy(buf,s,len);
    while (len && buf[len-1]==' ') len--;
    buf[len]=0;
    set_name(p,buf);
}

static int legacy_read(void)
{
    Byte *b=d.mbr,second[512]={0},rdb[512]={0};
    int label=0;
    if (d.sector!=512) return 0;
    if (d.sectors>1) dl_read(&d,1,second,512);
    if (d.sectors>2) dl_read(&d,2,rdb,512);
    if (!memcmp(b+4,"IPL1",4) && d.label==DL_DOS) label=LABEL_PC98;
    else if (d.label) return 0;
    else if (!memcmp(b,"GNU Parted Loopback 0",21)) label=LABEL_LOOP;
    else if (be16(b)==0x4552 && be16(second)==0x504d) label=LABEL_MAC;
    else if (dl_le32(b+64)==0x82564557 && dl_le32(b+196)==0x82564557) label=LABEL_BSD;
    else if (be32(b)==0x0be5a941 && !sum32(b,512)) label=LABEL_DVH;
    else if (be16(b+508)==0xdabe && !xor16(b,512)) label=LABEL_SUN;
    else if (!memcmp(rdb,"RDSK",4) && !sum32(rdb,256)) label=LABEL_AMIGA;
    else if (be32(b+450)==d.sectors && (be32(b+502)==1 || !memcmp(b+455,"PARTEDATARI",11))) label=LABEL_ATARI;
    else {
        char fs[64];
        filesystem(0,d.sectors,fs);
        if (*fs) label=LABEL_LOOP;
    }
    if (!label || !legacy_new(label)) return 0;
    unsigned cyl=heads*track;
    uint32_t link=be32(rdb+28);
    if (label==LABEL_SUN && be16(b+436) && be16(b+438)) cyl=be16(b+436)*be16(b+438);
    for (int i=0;i<d.slots;i++) {
        Part *p=d.part+i;
        Byte record[512],*e;
        switch (label) {
        case LABEL_MAC:
            if ((unsigned)i>=be32(second+4) || (Sector)i+1>=d.sectors ||
                dl_read(&d,i+1,record,512) || be16(record)!=0x504d) return 1;
            if (!memcmp(record+48,"Apple_Free",10)) continue;
            p->start=be32(record+8); p->size=be32(record+12);
            read_name(p,record+16,32);
            break;
        case LABEL_BSD:
            e=b+212+i*16;
            p->size=dl_le32(e); p->start=dl_le32(e+4); p->type=e[12];
            if (!p->type) continue;
            break;
        case LABEL_SUN:
            e=b+444+i*8;
            p->type=b[143+i*4];
            if (p->type==5 || !p->type) continue;
            p->start=(Sector)be32(e)*cyl; p->size=be32(e+4);
            break;
        case LABEL_DVH:
            e=b+312+i*12;
            if (be32(e+8)==6) continue;
            p->size=be32(e); p->start=be32(e+4); p->type=be32(e+8);
            break;
        case LABEL_PC98:
            e=second+i*32;
            if (!e[0]) continue;
            p->boot=e[0]>>7;
            p->start=(Sector)le16(e+10)*cyl;
            p->size=(Sector)(le16(e+14)+1)*cyl-p->start;
            read_name(p,e+16,16);
            break;
        case LABEL_ATARI:
            if (i>=4) return 1;
            e=b+454+i*12;
            if (!(e[0]&1)) continue;
            p->boot=e[0]>>7;
            p->start=be32(e+4); p->size=be32(e+8);
            break;
        case LABEL_AMIGA:
            if (link>=d.sectors || dl_read(&d,link,record,512) || memcmp(record,"PART",4) ||
                sum32(record,256)) return 1;
            link=be32(record+16);
            p->start=(Sector)be32(record+164)*cyl;
            p->size=((Sector)be32(record+168)+1)*cyl-p->start;
            read_name(p,record+37,record[36]);
            p->boot=be32(record+20)&1;
            break;
        default: return 1;
        }
        p->used=p->size && p->start<d.sectors && p->size<=d.sectors-p->start;
    }
    return 1;
}

static int mac_write(void)
{
    Byte e[512];
    int indexes[63],n=0,last=0;
    Sector cursor=1;
    struct dl_range gaps[64];
    int freecount=0;
    if (!d.part[0].used || d.part[0].start!=1 || d.part[0].size!=63) return errno=EINVAL,-1;
    for (int i=0;i<63;i++) if (d.part[i].used) { indexes[n++]=i; last=i+1; }
    qsort(indexes,n,sizeof *indexes,compare_start);
    for (int i=0;i<=n;i++) {
        Part *p=i<n?d.part+indexes[i]:NULL;
        Sector start=p?p->start:d.sectors;
        if (start>cursor) gaps[freecount++]=(struct dl_range){cursor,start-1};
        if (p) cursor=start+p->size;
    }
    int total=last>n+freecount?last:n+freecount;
    if (total>63) return errno=ENOSPC,-1;
    int gap=0;
    for (int i=0;i<total;i++) {
        Part *p=d.part+i;
        char name[128]="Extra";
        Sector start=0,size=0;
        if (p->used) { start=p->start; size=p->size; get_name(p,name); }
        else if (gap<freecount) {
            start=gaps[gap].from; size=gaps[gap++].to-start+1;
        }
        memset(e,0,sizeof e);
        put16(e,0x504d); put32(e+4,total); put32(e+8,start); put32(e+12,size);
        memcpy(e+16,name,strnlen(name,32));
        strcpy((char *)e+48,!i?"Apple_partition_map":p->used?"Apple_UNIX_SVR2":"Apple_Free");
        put32(e+84,size);
        if (i && p->used) put32(e+88,0x33);
        if (dl_write(&d,i+1,e,512)) return -1;
    }
    put16(d.mbr,0x4552); put16(d.mbr+2,512); put32(d.mbr+4,d.sectors);
    return 0;
}

static int amiga_write(unsigned cyl)
{
    Byte b[512]={0},e[512];
    unsigned count_used=0;
    for (int i=0;i<d.slots;i++) if (d.part[i].used) count_used++;
    memcpy(b,"RDSK",4);
    put32(b+4,64); put32(b+16,512);
    memset(b+24,255,20);
    if (count_used) put32(b+28,3);
    put32(b+64,d.sectors/cyl); put32(b+68,track); put32(b+72,heads);
    put32(b+80,d.sectors/cyl); put32(b+96,d.sectors/cyl); put32(b+100,d.sectors/cyl);
    put32(b+132,383); put32(b+136,3); put32(b+140,d.sectors/cyl-1);
    put32(b+144,cyl); put32(b+152,3+count_used);
    put32(b+8,-sum32(b,256));
    unsigned at=3;
    for (int i=0;i<d.slots;i++) if (d.part[i].used) {
        Part *p=d.part+i;
        char name[128]; get_name(p,name);
        memset(e,0,sizeof e);
        memcpy(e,"PART",4); put32(e+4,64);
        put32(e+16,at==2+count_used?UINT32_MAX:at+1);
        put32(e+20,!!p->boot);
        e[36]=strnlen(name,31); memcpy(e+37,name,e[36]);
        put32(e+128,19); put32(e+132,128); put32(e+140,heads);
        put32(e+144,1); put32(e+148,track); put32(e+152,2);
        put32(e+164,p->start/cyl); put32(e+168,(p->start+p->size-1)/cyl);
        put32(e+172,30); put32(e+180,INT32_MAX); put32(e+184,UINT32_MAX);
        put32(e+8,-sum32(e,256));
        if (dl_write(&d,at++,e,512)) return -1;
    }
    return dl_write(&d,2,b,512);
}

static int legacy_write(void)
{
    Byte *b=d.mbr,second[512]={0};
    unsigned cyl=heads*track,ncyl=d.sectors/cyl,n=1;
    if (d.label==LABEL_AMIGA || d.label==LABEL_PC98 || d.label==LABEL_SUN)
        for (int i=0;i<d.slots;i++) if (d.part[i].used &&
            (d.part[i].start%cyl || (d.label!=LABEL_SUN && d.part[i].size%cyl))) return errno=EINVAL,-1;
    switch (d.label) {
    case LABEL_LOOP: memcpy(b,"GNU Parted Loopback 0",21); break;
    case LABEL_MAC: if (mac_write()) return -1; break;
    case LABEL_AMIGA: if (amiga_write(cyl)) return -1; break;
    case LABEL_PC98:
        b[0]=0xcb; memcpy(b+4,"IPL1",4); b[510]=85; b[511]=170;
        for (int i=0;i<16;i++) if (d.part[i].used) {
            Part *p=d.part+i;
            Byte *e=second+i*32;
            char name[128]; get_name(p,name);
            e[0]=p->boot?0xa0:0x20; e[1]=0xe2;
            dl_put(e+6,p->start/cyl,2); dl_put(e+10,p->start/cyl,2);
            dl_put(e+14,(p->start+p->size-1)/cyl,2);
            memset(e+16,' ',16); memcpy(e+16,name,strnlen(name,16));
        }
        if (dl_write(&d,1,second,512)) return -1;
        break;
    case LABEL_BSD:
        memset(b+64,0,276);
        dl_put(b+64,0x82564557,4); dl_put(b+196,0x82564557,4);
        dl_put(b+68,4,2); dl_put(b+104,512,4); dl_put(b+108,track,4);
        dl_put(b+112,heads,4); dl_put(b+116,ncyl,4); dl_put(b+120,cyl,4);
        dl_put(b+124,d.sectors,4); dl_put(b+136,3600,2); dl_put(b+138,1,2);
        dl_put(b+204,8192,4); dl_put(b+208,8192,4);
        for (int i=0;i<8;i++) if (d.part[i].used) {
            Byte *e=b+212+i*16;
            Part *p=d.part+i;
            dl_put(e,p->size,4); dl_put(e+4,p->start,4); e[12]=p->type==7?8:p->type;
            n=i+2;
        }
        if (n>8) n=8;
        dl_put(b+202,n,2);
        put16(b+200,xor16(b+64,148+16*n));
        break;
    case LABEL_SUN:
        memset(b,0,512);
        snprintf((char *)b,128,"Custom cyl %u alt 0 hd %u sec %u",ncyl,heads,track);
        put32(b+128,1); put16(b+140,8); put32(b+188,0x600ddeee);
        put16(b+420,5400); put16(b+422,ncyl); put16(b+430,1); put16(b+432,ncyl);
        put16(b+436,heads); put16(b+438,track);
        b[151]=5; put32(b+464,d.sectors);
        for (int i=0;i<8;i++) if (d.part[i].used) {
            Part *p=d.part+i;
            b[143+i*4]=p->type==7?0x83:p->type;
            put32(b+444+i*8,p->start/cyl); put32(b+448+i*8,p->size);
        }
        put16(b+508,0xdabe); put16(b+510,xor16(b,510));
        break;
    case LABEL_DVH:
        put32(b,0x0be5a941); put32(b+4,UINT32_MAX);
        put16(b+28,ncyl); put16(b+32,heads); put16(b+38,track); put16(b+40,512);
        memset(b+312,0,200);
        for (int i=0;i<16;i++) if (d.part[i].used) {
            Byte *e=b+312+i*12;
            Part *p=d.part+i;
            put32(e,p->size); put32(e+4,p->start); put32(e+8,i==8?0:3);
        }
        put32(b+432,d.sectors); put32(b+440,6); put32(b+504,-sum32(b,512));
        break;
    case LABEL_ATARI:
        put32(b+450,d.sectors);
        for (int i=0;i<4;i++) {
            Byte *e=b+454+i*12;
            Part *p=d.part+i;
            if (!p->used) memcpy(e,"\0PARTEDATARI",12);
            else {
                e[0]=p->boot?129:1; memcpy(e+1,"RAW",3);
                put32(e+4,p->start); put32(e+8,p->size);
            }
        }
        put32(b+502,1); put32(b+506,1);
        second[3]=0xa5;
        if (dl_write(&d,1,second,512)) return -1;
        break;
    default: return errno=EINVAL,-1;
    }
    return dl_write(&d,0,b,512);
}
