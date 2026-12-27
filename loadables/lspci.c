/* SPDX-License-Identifier: MIT */
/* lspci -- Linux PCI inventory and saved configuration space dumps.
   All per-call state belongs to the child started by bos_run_apart. */
#include <config.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <sys/utsname.h>
#include <fnmatch.h>
#include "loadables.h"
#include "run-apart.h"

typedef unsigned char byte;
typedef struct device Device;
struct device {
    unsigned domain, bus, slot, func;
    int len, irq, numa, selected, visible;
    byte data[4096], raw_header[64];
    int saved_header, config_len;
    unsigned long long size[7], base[7];
    char driver[128], group[32], physical[64];
    Device *parent;
};

static Device **devices;
static int count, domains, verbose, machine, numeric, tree, path_level, hex,
           kernel, bus_view, debug, mapping, force_domain;
static char *ids, *dump = "", *sysroot = "/sys/bus/pci", *method;
static unsigned filter[8], mask[8];

static void __attribute__((noreturn, format(printf,1,2)))
fail (const char *fmt, ...)
{
    va_list ap;
    va_start (ap, fmt);
    fputs ("lspci: ", stderr);
    vfprintf (stderr, fmt, ap);
    va_end (ap);
    fputc ('\n', stderr);
    fflush (NULL);
    _exit (1);
}

static void *
alloc_zero (size_t n)
{
    void *p = calloc (1, n);
    if (!p) fail ("Out of memory");
    return p;
}

static unsigned
word16 (const byte *p)
{
    return p[0] | (p[1] << 8);
}

static unsigned
word32 (const byte *p)
{
    return word16 (p) | (word16 (p+2) << 16);
}

static void
select_fields (char *arg, int by_id)
{
    static const char *const names[] = {
        "domain number", "bus number", "slot number", "function number",
        "vendor ID", "device ID", "class code", "programming interface code"
    };
    static const unsigned limits[] = {~0u,255,31,7,65535,65535,65535,255};
    char *parts[4] = {0}, *s = arg, opt = by_id ? 'd' : 's';
    int n = 0;
    while (s) {
        if (n == (by_id ? 4 : 3)) fail ("-%c: Too many fields", opt);
        parts[n++] = strsep (&s, ":");
    }
    if (by_id && n < 2) fail ("-d: At least two fields must be given");
    int start = by_id ? 4 : 3-n;
    if (!by_id) {
        char *dot = strchr (parts[n-1], '.');
        if (dot) {
            *dot++ = 0;
            if (strchr (dot, '.')) fail ("-s: Invalid slot/function number");
            parts[n++] = dot;
        }
    }
    for (int j = 0; j < n; j++) {
        int i = start+j;
        s = parts[j];
        if (!*s || !strcmp (s, "*")) continue;
        unsigned bits = ~0u;
        if (i == 6) {
            for (char *p = s; *p; p++) {
                bits <<= 4;
                if (*p == 'x' || *p == 'X') *p = '0';
                else bits |= 15;
            }
        }
        char *end;
        unsigned long v = strtoul (s, &end, 16);
        if (*end || v > limits[i]) fail ("-%c: Invalid %s", opt, names[i]);
        filter[i] = v;
        mask[i] = bits;
    }
}

static int
matches (Device *d)
{
    byte *p = d->data;
    unsigned values[] = {d->domain,d->bus,d->slot,d->func,word16(p),word16(p+2),word16(p+10),p[9]};
    for (int i = 0; i < 8; i++)
        if ((values[i] & mask[i]) != filter[i]) return 0;
    return 1;
}

static Device *
new_device (unsigned domain, unsigned bus, unsigned slot, unsigned func)
{
    if (bus>255 || slot>255 || func>15) fail ("Invalid device address");
    if (count >= 65536) fail ("Too many devices");
    if (!(count % 64)) {
        devices = realloc (devices, (count+64) * sizeof *devices);
        if (!devices) fail ("Out of memory");
    }
    Device *d = devices[count++] = alloc_zero (sizeof *d);
    memset (d->data, 255, sizeof d->data);
    d->domain = domain;
    d->bus = bus;
    d->slot = slot;
    d->func = func;
    d->irq = d->numa = -1;
    if (domain) domains = 1;
    return d;
}

static int
compare_devices (const void *a, const void *b)
{
    Device *x = *(Device *const *)a, *y = *(Device *const *)b;
    if (x->domain != y->domain) return x->domain > y->domain ? 1 : -1;
    if (x->bus != y->bus) return (int)x->bus - (int)y->bus;
    if (x->slot != y->slot) return (int)x->slot - (int)y->slot;
    return (int)x->func - (int)y->func;
}

static int
digit16 (char c)
{
    if (c >= '0' && c <= '9') return c-'0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c-'a'+10 : -1;
}

static void
read_dump (void)
{
    FILE *f = fopen (dump, "r");
    if (!f) fail ("dump: Cannot open %s: %s", dump, strerror(errno));
    char line[256];
    Device *d = NULL;
    while (fgets (line, sizeof line, f)) {
        size_t len = strcspn (line, "\r\n");
        if (strlen(line)>=sizeof line-1 || !strchr(line,'\n'))
            fail ("dump: line too long or unterminated");
        line[len] = 0;
        if (!len) { d = NULL; continue; }
        unsigned dom = 0, b, s, fn;
        int n = 0;
        if (len >= 13 && line[4] == ':' && line[7] == ':' && line[10] == '.')
            sscanf (line, "%4x:%2x:%2x.%1x%n", &dom, &b, &s, &fn, &n);
        else if (len >= 8 && line[2] == ':' && line[5] == '.')
            sscanf (line, "%2x:%2x.%1x%n", &b, &s, &fn, &n);
        if ((n == 7 || n == 12) && line[n] == ' ') {
            d = new_device (dom,b,s,fn);
            continue;
        }
        if (!d || digit16 (*line) < 0) continue;
        char *p;
        unsigned long off = strtoul (line, &p, 16);
        if (p-line < 2 || *p != ':' || p[1] != ' ') continue;
        p++;
        while (*p) {
            p++;
            if (!*p) break;
            int hi = digit16 (*p), lo = digit16 (p[1]);
            if (hi < 0 || lo < 0 || (p[2] && p[2] != ' ')) fail ("dump: Malformed line");
            if (off >= sizeof d->data) fail ("dump: At most 4096 bytes of config space are supported");
            d->data[off++] = hi*16 + lo;
            if ((int)off > d->len) d->len = off;
            p += 2;
        }
    }
    fclose (f);
    /* Multi-byte fields beyond EOF are unavailable as a whole. */
    for (int i=0; i<count; i++) {
        Device *x=devices[i];
        if (x->len==1 || x->len==3 || x->len==11 || x->len==45 || x->len==47)
            x->data[x->len-1]=255;
    }
}

static int
read_number (int dir, const char *name, int fallback)
{
    char buf[64];
    int fd = openat (dir, name, O_RDONLY);
    if (fd < 0) return fallback;
    ssize_t n = read (fd, buf, sizeof buf-1);
    close (fd);
    if (n <= 0) return fallback;
    buf[n] = 0;
    return strtol (buf, NULL, 0);
}

static void
link_name (int dir, const char *name, char *out, size_t len)
{
    if (faccessat(dir,name,F_OK,0)<0) return;
    char link[4096];
    ssize_t n = readlinkat (dir, name, link, sizeof link-1);
    if (n < 0) return;
    link[n] = 0;
    char *p = strrchr (link, '/');
    snprintf (out, len, "%.*s", (int)len-1, p ? p+1 : link);
}

static void
read_config (Device *d, int fd)
{
    byte *p = d->data;
    ssize_t n = read (fd,p,64);
    if (n<=0) return;
    d->len=n;
    if (n<64 || !matches(d)) return;
    int want = hex>=4 ? 4096 : hex>=3 ? 256 : (p[14]&127)==2 ? 128 : 64;
    if (want>64) {
        n=read (fd,p+64,want-64);
        if (n>0) d->len+=n;
    }
    d->config_len=d->len;
    /* Only read individual advertised capabilities in verbose mode.
       A regular listing must not walk the entire configuration space. */
    if (verbose && !machine && (p[6]&16) && d->len>=64) {
        int express=0;
        byte seen[256]={0};
        for (int pos=p[52]&252; pos>=64 && !seen[pos]; pos=p[pos+1]&252) {
            seen[pos]=1;
            if (pread(fd,p+pos,4,pos)!=4) break;
            if (d->len<pos+4) d->len=pos+4;
            if (p[pos]==16) express=1;
            if (verbose>1 || p[pos]==13) {
                int extra = p[pos]==16 ? ((p[pos+2]&15)>1 ? 40 : 8) :
                            p[pos]==9 && p[pos+2]>=16 ? (p[pos+2]>=20 ? 16 : 12) :
                            p[pos]==5 ? 12 : p[pos]==17 ? 8 :
                            (p[pos]==1 || p[pos]==13 || p[pos]==18) ? 4 : 0;
                if (extra && pos+4+extra<=256 && pread(fd,p+pos+4,extra,pos+4)==extra &&
                    d->len<pos+4+extra) d->len=pos+4+extra;
            }
        }
        if (express && d->len<=256) {
            for (int off=256; off>=256 && off<=4092;) {
                if (pread(fd,p+off,4,off)!=4) break;
                unsigned h=word32(p+off);
                if (!h || h==~0u) break;
                d->len=off+4;
                int extra = (h&65535)==3 ? 8 : (h&65535)==1 && verbose>1 ? 40 : 0;
                if (extra && off+4+extra<=4096 && pread(fd,p+off+4,extra,off+4)==extra)
                    d->len+=extra;
                int next=(h>>20)&4092;
                if (next<=off) break;
                off=next;
            }
        }
    }
}

static char *procroot="/proc/bus/pci";

static void
read_proc (void)
{
    char file[4096], line[2048];
    if (snprintf(file,sizeof file,"%s/devices",procroot)>=(int)sizeof file)
        fail ("Cannot open %s/devices",procroot);
    FILE *f=fopen (file,"r");
    if (!f) fail ("Cannot open %s",file);
    while (fgets(line,sizeof line,f)) {
        unsigned long long fields[17]={0};
        char *p=line, *end;
        int n=0;
        while (n<17) {
            fields[n]=strtoull (p,&end,16);
            if (end==p) break;
            p=end;
            n++;
        }
        if (n<9) fail ("proc: parse error (read only %d items)",n);
        unsigned bus=(fields[0]>>8)&255, slot=(fields[0]>>3)&31, fn=fields[0]&7;
        Device *d=new_device (0,bus,slot,fn);
        int fd=-1;
        for (int i=0; i<2 && fd<0; i++) {
            if (snprintf(file,sizeof file,"%s/%s%02x/%02x.%x",procroot,i?"0000:":"",bus,slot,fn)
                >=(int)sizeof file) fail ("Path too long");
            fd=open(file,O_RDONLY);
        }
        if (fd<0) fprintf (stderr,"pcilib: Cannot open %s\n",file);
        else { read_config(d,fd); close(fd); }
        d->data[0]=fields[1]>>16;
        d->data[1]=fields[1]>>24;
        d->data[2]=fields[1];
        d->data[3]=fields[1]>>8;
        if (!bus_view) d->irq=fields[2];
        for (int i=0; i<7; i++) {
            unsigned long long bar=fields[i+3];
            if (!bus_view) d->base[i]=bar & (bar&1 ? ~3ULL : ~15ULL);
            d->size[i]=fields[i+10];
        }
        if (n==17) sscanf (p,"%127s",d->driver);
    }
    fclose(f);
}

static void
read_slots (void)
{
    char dir[4096];
    if (snprintf (dir,sizeof dir,"%s/slots",sysroot)>=(int)sizeof dir) return;
    DIR *dp=opendir(dir);
    if (!dp) return;
    struct dirent *e;
    while ((e=readdir(dp))) {
        if (e->d_name[0]=='.') continue;
        char file[320], buf[64];
        snprintf (file,sizeof file,"%s/address",e->d_name);
        int fd=openat(dirfd(dp),file,O_RDONLY);
        if (fd<0) continue;
        ssize_t n=read(fd,buf,sizeof buf-1);
        close(fd);
        if (n<=0) continue;
        buf[n]=0;
        unsigned dom,b,s;
        if (sscanf(buf,"%8x:%2x:%2x",&dom,&b,&s)!=3) continue;
        for (int i=0; i<count; i++) {
            Device *d=devices[i];
            if (d->domain==dom && d->bus==b && d->slot==s)
                snprintf(d->physical,sizeof d->physical,"%.63s",e->d_name);
        }
    }
    closedir(dp);
}

static void
read_sysfs (void)
{
    char dir[4096];
    if (snprintf (dir,sizeof dir,"%s/devices",sysroot) >= (int)sizeof dir)
        fail ("Cannot open %s/devices", sysroot);
    DIR *dp = opendir (dir);
    if (!dp) fail ("Cannot open %s", dir);
    struct dirent *e;
    while ((e = readdir (dp))) {
        unsigned dom,b,s,fn;
        char extra;
        if (sscanf (e->d_name,"%8x:%2x:%2x.%1x%c",&dom,&b,&s,&fn,&extra) != 4) continue;
        int fd = openat (dirfd(dp),e->d_name,O_RDONLY|O_DIRECTORY);
        if (fd < 0) continue;
        Device *d = new_device (dom,b,s,fn);
        byte *p = d->data;
        int cfg = openat (fd,"config",O_RDONLY);
        if (cfg >= 0) {
            read_config (d,cfg);
            close (cfg);
            if (hex && d->len>=64) {
                memcpy (d->raw_header,p,64);
                d->saved_header=1;
            }
        } else fprintf (stderr,"pcilib: Cannot open %s/%s/config\n",dir,e->d_name);
        static const char *fields[] = {"vendor","device","subsystem_vendor","subsystem_device","class","revision"};
        int offsets[] = {0,2,44,46,9,8};
        for (int i=0; i<6; i++) {
            if (bus_view || ((i==2 || i==3) && (p[14]&127)==1)) continue;
            int v = read_number (fd, fields[i], -1);
            if (v < 0) continue;
            for (int j=0; j<(i==4 ? 3 : i==5 ? 1 : 2); j++) p[offsets[i]+j] = v >> (8*j);
        }
        d->numa = read_number (fd,"numa_node",-1);
        if (!bus_view) d->irq = read_number (fd,"irq",-1);
        link_name (fd,"driver",d->driver,sizeof d->driver);
        link_name (fd,"iommu_group",d->group,sizeof d->group);
        int res = openat (fd,"resource",O_RDONLY);
        if (res >= 0) {
            FILE *f = fdopen (res,"r");
            if (!f) close (res);
            else {
                unsigned long long a,z,flags;
                for (int i=0; i<7 && fscanf(f,"%llx%llx%llx",&a,&z,&flags)==3; i++) {
                    if (!bus_view && z >= a && z) d->size[i] = z-a+1;
                    if (!bus_view) d->base[i] = a;
                }
                fclose (f);
            }
        }
        close (fd);
    }
    closedir (dp);
    if (verbose) read_slots ();
}

/* pci.ids has separate namespaces for devices, subsystems and classes.
   Keep the numeric key and the entry type separate so zero IDs work too. */
typedef struct entry {
    struct entry *next;
    uint64_t key;
    char kind, text[];
} Entry;
static Entry *names[16384];

static Entry **
lookup (char kind, uint64_t key)
{
    unsigned h = (key ^ (key>>32)) * 2654435761u + kind;
    Entry **slot = &names[h>>18];
    while (*slot && ((*slot)->key != key || (*slot)->kind != kind))
        slot = &(*slot)->next;
    return slot;
}

static const char *
name_of (char kind, uint64_t key)
{
    Entry *e = *lookup (kind,key);
    return e ? e->text : NULL;
}

static int
id_number (char **str, int width)
{
    int v = 0;
    char *p = *str;
    while (width--) {
        int n = digit16 (*p++);
        if (n < 0) return -1;
        v = 16*v+n;
    }
    if (*p != ' ' && *p != '\t') return -1;
    while (*p == ' ' || *p == '\t') p++;
    *str = p;
    return v;
}

static void
read_names (void)
{
    if (!ids) ids = "/usr/share/misc/pci.ids";
    FILE *f = fopen (ids,"r");
    if (!f) return;
    char line[1024], section = 0;
    uint64_t keys[3] = {0};
    int last = -1, lineno = 0;
    size_t total = 0;
    while (fgets (line,sizeof line,f)) {
        lineno++;
        line[strcspn (line,"\r\n")] = 0;
        if (!line[0] || line[0]=='#') continue;
        int level = strspn (line,"\t");
        char *p = line+level;
        if (!level) {
            section = 'V';
            if (p[1]==' ') { section = *p; p+=2; }
        }
        if (section && section!='V' && section!='C' && section!='S') continue;
        int width = section=='C' ? 2 : 4;
        int v = id_number (&p,width);
        if (level > 2 || level > last+1 || !section || v<0 || !*p) goto bad;
        uint64_t k = level ? keys[level-1] : 0;
        k = (k<<(4*width)) | v;
        if (section=='V' && level==2) {
            int sub = id_number (&p,4);
            if (sub<0) goto bad;
            k = (k<<16) | sub;
        }
        keys[level] = k;
        last = level;
        if (section=='S' && !level) continue;
        char kind = section=='C' ? "CBP"[level] : section=='S' ? 'S' : "VDU"[level];
        Entry **slot = lookup (kind,k);
        if (*slot) fail ("Duplicate entry at %s, line %d\n",ids,lineno);
        size_t size = sizeof (Entry)+strlen(p)+1;
        total += size;
        if (total > 32*1024*1024) fail ("ID database too large");
        Entry *e = *slot = alloc_zero (size);
        e->key = k;
        e->kind = kind;
        strcpy (e->text,p);
        continue;
bad:
        fail ("Parse error at %s, line %d\n",ids,lineno);
    }
    fclose (f);
}

typedef struct {
    unsigned cl, v, id, sv, sub;
    const char *vendor, *product, *svendor, *sproduct, *prog;
    char class_name[1100];
} Description;

static void
label (char *buf, size_t len, const char *name, const char *fallback, unsigned id, int mode)
{
    if (mode==1) snprintf (buf,len,"%04x",id);
    else if (mode>=2) snprintf (buf,len,"%s [%04x]",name ? name : fallback,id);
    else if (name) snprintf (buf,len,"%s",name);
    else snprintf (buf,len,"%s %04x",fallback,id);
}

static Description
describe (Device *d)
{
    const byte *p = d->data;
    Description a = {.cl=word16(p+10),.v=word16(p),.id=word16(p+2)};
    unsigned pair = (a.v<<16)|a.id;
    a.vendor = name_of ('V',a.v);
    a.product = name_of ('D',pair);
    a.prog = name_of ('P',(a.cl<<8)|p[9]);
    if (!a.prog && a.cl==0x100 && !p[9]) a.prog="Vendor specific";
    const char *cl = name_of ('B',a.cl);
    int mode = numeric;
    if (!cl && numeric!=1 && (cl=name_of ('C',a.cl>>8))) mode = 2;
    label (a.class_name,sizeof a.class_name,cl,"Class",a.cl,mode);
    int header = p[14]&127;
    int off = header==2 ? 64 : 44;
    if (header==0 || header==2 || (d->len<64 && !strcmp(method,"linux-sysfs"))) {
        a.sv = word16 (p+off);
        a.sub = word16 (p+off+2);
        if (a.sv==65535) a.sv=0;
        a.svendor = name_of ('V',a.sv);
        unsigned spair = (a.sv<<16)|a.sub;
        a.sproduct = name_of ('U',((uint64_t)pair<<32)|spair);
        if (!a.sproduct) a.sproduct = name_of ('S',spair);
        if (!a.sproduct && pair==spair) a.sproduct = a.product;
    }
    return a;
}

static void
pair_name (const Description *a, int subsystem)
{
    const char *v = subsystem ? a->svendor : a->vendor;
    const char *p = subsystem ? a->sproduct : a->product;
    unsigned vid = subsystem ? a->sv : a->v, id = subsystem ? a->sub : a->id;
    if (numeric!=1) {
        if (v) printf ("%s ",v);
        printf ("%s",v && p ? p : "Device");
        if (!numeric && v && p) return;
        putchar (' ');
    }
    if (numeric>=2) putchar ('[');
    if (numeric || !v) printf ("%04x:",vid);
    printf ("%04x",id);
    if (numeric>=2) putchar (']');
}

static void
address (Device *d)
{
    if (path_level && d->parent) {
        address (d->parent);
        putchar ('/');
        if (path_level>1) printf ("%02x:",d->bus);
    } else {
        if (force_domain || d->domain || (domains && !machine)) printf ("%04x:",d->domain);
        printf ("%02x:",d->bus);
    }
    printf ("%02x.%x",d->slot,d->func);
}

static void
quoted (const char *s)
{
    fputs (" \"",stdout);
    for (; *s; s++) {
        if (*s=='"' || *s=='\\') putchar ('\\');
        putchar (*s);
    }
    putchar ('"');
}

static void
drivers (Device *d, Description *a)
{
    static int tried;
    static FILE *aliases;
    if (*d->driver) printf (machine ? "Driver:\t%s\n" : "\tKernel driver in use: %s\n",d->driver);
    if (!tried++) {
        struct utsname u;
        char file[256];
        if (!uname (&u)) {
            snprintf (file,sizeof file,"/lib/modules/%s/modules.alias",u.release);
            aliases = fopen (file,"r");
        }
        if (!aliases) fprintf (stderr,"lspci: Unable to load libkmod resources: error -2\n");
    }
    if (!aliases) return;
    rewind (aliases);
    char id[128], line[1024], pattern[256], module[256], prev[256] = "";
    snprintf (id,sizeof id,"pci:v%08Xd%08Xsv%08Xsd%08Xbc%02Xsc%02Xi%02X",
              a->v,a->id,a->sv,a->sub,a->cl>>8,a->cl&255,d->data[9]);
    while (fgets (line,sizeof line,aliases)) {
        if (strncmp (line,"alias pci:",10) || sscanf (line,"alias %255s %255s",pattern,module)!=2 ||
            fnmatch (pattern,id,0) || !strcmp (module,prev)) continue;
        if (machine) printf ("Module:\t%s\n",module);
        else printf ("%s%s",*prev ? ", " : "\tKernel modules: ",module);
        strcpy (prev,module);
    }
    if (*prev && !machine) putchar ('\n');
}

static void
machine_output (Device *d, Description *a)
{
    char v[1100], dev[1100], sv[1100]="", sub[1100]="";
    label (v,sizeof v,a->vendor,"Vendor",a->v,numeric);
    label (dev,sizeof dev,a->product,"Device",a->id,numeric);
    if (a->sv) {
        label (sv,sizeof sv,a->svendor,"Unknown vendor",a->sv,numeric);
        label (sub,sizeof sub,a->sproduct,"Device",a->sub,numeric);
    }
    byte *p = d->data;
    if (verbose) {
        printf ("\nClass:\t%s\nVendor:\t%s\nDevice:\t%s\n",a->class_name,v,dev);
        if (a->sv) printf ("SVendor:\t%s\nSDevice:\t%s\n",sv,sub);
        if (*d->physical) printf ("PhySlot:\t%s\n",d->physical);
        if (p[8]) printf ("Rev:\t%02x\n",p[8]);
        printf ("ProgIf:\t%02x\n",p[9]);
        if (kernel) drivers (d,a);
        if (d->numa>=0) printf ("NUMANode:\t%d\n",d->numa);
        if (*d->group) printf ("IOMMUGroup:\t%s\n",d->group);
    } else {
        quoted (a->class_name);
        quoted (v);
        quoted (dev);
        if (p[8]) printf (" -r%02x",p[8]);
        printf (" -p%02x",p[9]);
        quoted (sv);
        quoted (sub);
        putchar ('\n');
    }
}

static void
print_size (unsigned long long n)
{
    if (!n) return;
    int unit = 0;
    while (!(n%1024) && unit<5) { unit++; n/=1024; }
    printf (" [size=%llu",n);
    if (unit) putchar (" KMGTP"[unit]);
    putchar (']');
}

static void
regions (Device *d, unsigned header)
{
    byte *p = d->data;
    int bars = header==1 ? 2 : header==2 ? 1 : 6;
    for (int i=0; i<bars; i++) {
        unsigned raw = word32 (p+16+4*i);
        unsigned long long size = d->size[i], addr = d->base[i];
        if (raw==~0u) raw=0;
        if (!raw && !size && !addr) continue;
        int io = raw&1, type = (raw>>1)&3;
        if (verbose>1) printf ("\tRegion %d: ",i);
        else putchar ('\t');
        if (!addr) addr = raw & (io ? ~3u : ~15u);
        if (!io && type==2 && i+1<bars) {
            i++;
            if (!d->base[i-1]) addr |= (uint64_t)word32(p+16+4*i)<<32;
        }
        printf ("%s at ",io ? "I/O ports" : "Memory");
        int enabled = p[4] & (io ? 1 : 2);
        if (addr || enabled) printf ("%0*llx",io ? 4 : 8,addr);
        else printf ("<unassigned>");
        if (!io) printf (" (%s, %sprefetchable)",type==2 ? "64-bit" : type==1 ? "low-1M" :
                         type==3 ? "type 3" : "32-bit",raw&8 ? "" : "non-");
        if (!enabled) printf (" [disabled]");
        print_size (size);
        putchar ('\n');
    }
}

static void
bits (unsigned v, const char *const *labels, int n)
{
    for (int i=0; i<n; i++)
        if (labels[i]) printf (" %s%c",labels[i],v & (1u<<i) ? '+' : '-');
}

static const char *
speed (unsigned status)
{
    static const char *const speeds[] = {"fast","medium","slow","??"};
    return speeds[(status>>9)&3];
}

static void
status_line (unsigned v, int secondary)
{
    static const char *const status[] = {"Cap","66MHz","UDF","FastB2B","ParErr"};
    static const char *const sec[] = {NULL,"66MHz",NULL,"FastB2B","ParErr"};
    const char *errors[] = {">TAbort","<TAbort","<MAbort",secondary ? "<SERR" : ">SERR","<PERR"};
    printf (secondary ? "\tSecondary status:" : "\tStatus:");
    bits (v>>4,secondary ? sec : status,5);
    printf (" DEVSEL=%s",speed(v));
    bits (v>>11,errors,5);
    if (!secondary) printf (" INTx%c",v&8 ? '+' : '-');
    putchar ('\n');
}

static void
bridge (byte *p)
{
    printf ("\tBus: primary=%02x, secondary=%02x, subordinate=%02x, sec-latency=%u\n",
            p[24],p[25],p[26],p[27]);
    for (int i=0; i<3; i++) {
        int off = i ? 28+4*i : 28;
        int wide = p[off]&1;
        unsigned long long start, end;
        if (!i) {
            start = (p[28]&240)<<8;
            end = ((p[29]&240)<<8)|4095;
            if (wide) { start |= word16(p+48)<<16; end |= word16(p+50)<<16; }
        } else {
            start = (word16(p+off)&0xfff0u)<<16;
            end = ((word16(p+off+2)&0xfff0u)<<16)|0xfffff;
            if (i==2 && wide) {
                start |= (uint64_t)word32(p+40)<<32;
                end |= (uint64_t)word32(p+44)<<32;
            }
        }
        int width = !i ? (wide ? 8 : 4) : i==2 && wide ? 16 : 8;
        if (start>end && verbose<3) continue;
        printf ("\t%s behind bridge: ",!i ? "I/O" : i==1 ? "Memory" : "Prefetchable memory");
        printf ("%0*llx-%0*llx",width,start,width,end);
        if (start>end) printf (" [disabled]");
        else print_size (end-start+1);
        printf (" [%d-bit]\n",width*4);
    }
    if (verbose>1) {
        static const char *const ctl[] = {"Parity","SERR","NoISA","VGA","VGA16","MAbort",">Reset","FastB2B"};
        static const char *const timer[] = {"PriDiscTmr","SecDiscTmr","DiscTmrStat","DiscTmrSERREn"};
        status_line (word16(p+30),1);
        printf ("\tBridgeCtl:");
        bits (p[62],ctl,8);
        printf ("\n\t\t");
        for (int i=0; i<4; i++) printf ("%s%s%c",i?" ":"",timer[i],p[63]&(1<<i)?'+':'-');
        putchar ('\n');
    }
}

static char
flag (unsigned v, int bit)
{
    return (v>>bit)&1 ? '+' : '-';
}

static void
express_device (byte *q, int available)
{
    if (available<12) return;
    unsigned cap=word32(q+4), ctl=word16(q+8), st=word16(q+10);
    printf ("\t\tDevCap:\tMaxPayload %u bytes, PhantFunc %u\n",128u<<(cap&7),(1u<<((cap>>3)&3))-1);
    printf ("\t\t\tExtTag%c RBE%c FLReset%c TEE-IO%c\n",flag(cap,5),flag(cap,15),flag(cap,28),flag(cap,30));
    printf ("\t\tDevCtl:\tCorrErr%c NonFatalErr%c FatalErr%c UnsupReq%c\n",
            flag(ctl,0),flag(ctl,1),flag(ctl,2),flag(ctl,3));
    printf ("\t\t\tRlxdOrd%c ExtTag%c PhantFunc%c AuxPwr%c NoSnoop%c\n",
            flag(ctl,4),flag(ctl,8),flag(ctl,9),flag(ctl,10),flag(ctl,11));
    printf ("\t\t\tMaxPayload %u bytes, MaxReadReq %u bytes\n",128u<<((ctl>>5)&7),128u<<((ctl>>12)&7));
    printf ("\t\tDevSta:\tCorrErr%c NonFatalErr%c FatalErr%c UnsupReq%c AuxPwr%c TransPend%c\n",
            flag(st,0),flag(st,1),flag(st,2),flag(st,3),flag(st,4),flag(st,5));
    if ((q[2]&15)<2 || available<44) return;
    cap=word32(q+36);
    ctl=word16(q+40);
    static const char *const obff[]={"Not Supported","Via message","Via WAKE#","Via message/WAKE#"};
    static const char *const enabled[]={"Disabled","Message A","Message B","WAKE#"};
    printf ("\t\tDevCap2: Completion Timeout: ");
    if (!(cap&15)) printf ("Not Supported");
    for (int i=0; i<4; i++) if (cap&(1u<<i)) printf ("Range %c",'A'+i);
    printf (", TimeoutDis%c NROPrPrP%c LTR%c\n",flag(cap,4),flag(cap,10),flag(cap,11));
    printf ("\t\t\t 10BitTagComp%c 10BitTagReq%c OBFF %s, ExtFmt%c EETLPPrefix%c",
            flag(cap,16),flag(cap,17),obff[(cap>>18)&3],flag(cap,20),flag(cap,21));
    if (cap&(1u<<21)) printf (", MaxEETLPPrefixes %u",((cap>>22)&3) ? (cap>>22)&3 : 4);
    printf ("\n\t\t\t EmergencyPowerReduction %s, EmergencyPowerReductionInit%c\n",
            (cap>>24)&3 ? "Supported" : "Not Supported",flag(cap,26));
    printf ("\t\t\t FRS%c\n",flag(cap,31));
    printf ("\t\t\t AtomicOpsCap: 32bit%c 64bit%c 128bitCAS%c\n",flag(cap,7),flag(cap,8),flag(cap,9));
    printf ("\t\tDevCtl2: Completion Timeout: ");
    if (ctl&15) printf ("code %x",ctl&15);
    else printf ("50us to 50ms");
    printf (", TimeoutDis%c\n\t\t\t AtomicOpsCtl: ReqEn%c\n",flag(ctl,4),flag(ctl,6));
    printf ("\t\t\t IDOReq%c IDOCompl%c LTR%c EmergencyPowerReductionReq%c\n",
            flag(ctl,8),flag(ctl,9),flag(ctl,10),flag(ctl,11));
    printf ("\t\t\t 10BitTagReq%c OBFF %s, EETLPPrefixBlk%c\n",
            flag(ctl,12),enabled[(ctl>>13)&3],flag(ctl,15));
}

static void
error_registers (const byte *q)
{
    static const char *const tags[]={"UESta","UEMsk","UESvrt","CESta","CEMsk"};
    static const char *const ue[]={
        "DLP","SDES","TLP","FCP","CmpltTO","CmpltAbrt","UnxCmplt","RxOF","MalfTLP",
        "ECRC","UnsupReq","ACSViol","UncorrIntErr","BlockedTLP","AtomicOpBlocked","TLPBlockedErr",
        "PoisonTLPBlocked","DMWrReqBlocked","IDECheck","MisIDETLP","PCRC_CHECK","TLPXlatBlocked"
    };
    static const char *const ce[]={"RxErr","BadTLP","BadDLLP","Rollover","Timeout","AdvNonFatalErr","CorrIntErr","HeaderOF"};
    static const int pos[]={0,6,7,8,12,13,14,15};
    for (int i=0; i<5; i++) {
        unsigned v=word32(q+4+i*4);
        printf ("\t\t%s:\t",tags[i]);
        if (i<3) {
            for (int j=0; j<22; j++) {
                if (j==9 || j==16) printf ("\n\t\t\t");
                else if (j) putchar (' ');
                printf ("%s%c",ue[j],flag(v,j<2 ? j+4 : j+10));
            }
        } else for (int j=0; j<8; j++) printf ("%s%s%c",j?" ":"",ce[j],flag(v,pos[j]));
        putchar ('\n');
    }
    unsigned v=word32(q+24);
    printf ("\t\tAERCap:\tFirst Error Pointer: %02x, ECRCGenCap%c ECRCGenEn%c ECRCChkCap%c ECRCChkEn%c\n",
            v&31,flag(v,5),flag(v,6),flag(v,7),flag(v,8));
    printf ("\t\t\tMultHdrRecCap%c MultHdrRecEn%c TLPPfxPres%c HdrLogCap%c\n",
            flag(v,9),flag(v,10),flag(v,11),flag(v,12));
    printf ("\t\tHeaderLog: %08x %08x %08x %08x\n",word32(q+28),word32(q+32),word32(q+36),word32(q+40));
}

static void
extended_caps (Device *d)
{
    byte seen[1024]={0};
    for (int off=256; off>=256 && off+4<=d->len && !seen[off/4];) {
        seen[off/4]=1;
        byte *q=d->data+off;
        unsigned h=word32(q);
        if (!h || h==~0u) break;
        printf ("\tCapabilities: [%03x",off);
        if (verbose>1) printf (" v%u",(h>>16)&15);
        printf ("] ");
        switch (h&65535) {
        case 1:
            puts ("Advanced Error Reporting");
            if (verbose>1 && off+44<=d->len) error_registers(q);
            break;
        case 3:
            printf ("Device Serial Number");
            if (off+12<=d->len)
                for (int i=11; i>=4; i--) printf ("%c%02x",i==11?' ':'-',q[i]);
            putchar ('\n');
            break;
        default: printf ("Extended Capability ID 0x%04x\n",h&65535);
        }
        off=(h>>20)&4092;
    }
}

static void
capabilities (Device *d)
{
    byte *p = d->data;
    int off = p[52]&252;
    byte seen[256] = {0};
    while (off >= 64) {
        if (off+2>d->len) { puts ("\tCapabilities: <access denied>"); return; }
        printf ("\tCapabilities: [%02x] ",off);
        if (seen[off]) { puts ("<chain looped>"); return; }
        seen[off]=1;
        byte *q = p+off;
        unsigned v = word16(q+2);
        switch (*q) {
        case 0: puts ("Null"); break;
        case 1: {
            static const int current[] = {0,55,100,160,220,270,320,375};
            printf ("Power Management version %u\n",v&7);
            if (verbose<2 || d->len<off+8) break;
            unsigned status=word16(q+4);
            printf ("\t\tFlags: PMEClk%c DSI%c D1%c D2%c AuxCurrent=%dmA PME(",
                    v&8?'+':'-',v&32?'+':'-',v&512?'+':'-',v&1024?'+':'-',current[(v>>6)&7]);
            static const char *const states[] = {"D0","D1","D2","D3hot","D3cold"};
            for (int i=0; i<5; i++)
                printf ("%s%s%c",i?",":"",states[i],v&(2048<<i)?'+':'-');
            printf (")\n\t\tStatus: D%u NoSoftRst%c PME-Enable%c DSel=%u DScale=%u PME%c\n",
                    status&3,status&8?'+':'-',status&256?'+':'-',(status>>9)&15,
                    (status>>13)&3,status&32768?'+':'-');
            break;
        }
        case 3: puts ("Vital Product Data"); break;
        case 5: {
            int wide=v&128;
            printf ("MSI: Enable%c Count=%d/%d Maskable%c 64bit%c\n",v&1?'+':'-',
                    1<<((v>>4)&7),1<<((v>>1)&7),v&256?'+':'-',wide?'+':'-');
            if (verbose>1 && d->len>=off+(wide?14:10)) {
                printf ("\t\tAddress: ");
                if (wide) printf ("%08x",word32(q+8));
                printf ("%08x  Data: %04x\n",word32(q+4),word16(q+(wide?12:8)));
            }
            break;
        }
        case 7: puts ("PCI-X non-bridge device"); break;
        case 9:
            if (word16(p)==0x1af4 && q[2]>=16) {
                static const char *const types[]={"<unknown>","CommonCfg","Notify","ISR","DeviceCfg"};
                printf ("Vendor Specific Information: VirtIO: %s\n",types[q[3]<5 ? q[3] : 0]);
                if (verbose>1 && off+16<=d->len) {
                    printf ("\t\tBAR=%u offset=%08x size=%08x",q[4],word32(q+8),word32(q+12));
                    if (q[3]==2 && off+20<=d->len) printf (" multiplier=%08x",word32(q+16));
                    putchar ('\n');
                }
            } else printf ("Vendor Specific Information: Len=%02x <?>\n",q[2]);
            break;
        case 13: {
            Description a = {.sv=word16(q+4),.sub=word16(q+6)};
            a.svendor=name_of('V',a.sv);
            uint64_t device=((uint64_t)word16(p)<<16)|word16(p+2);
            a.sproduct=name_of('U',(device<<32)|(a.sv<<16)|a.sub);
            printf ("Subsystem: ");
            pair_name (&a,1);
            putchar ('\n');
            break;
        }
        case 16: {
            static const char *const types[] = {
                "Endpoint","Legacy Endpoint","Unknown","Unknown","Root Port","Upstream Port",
                "Downstream Port","PCI-Express to PCI/PCI-X Bridge","PCI/PCI-X to PCI-Express Bridge",
                "Root Complex Integrated Endpoint","Root Complex Event Collector"
            };
            unsigned type=(v>>4)&15;
            printf ("Express ");
            if (verbose>1) printf ("(v%u) ",v&15);
            printf ("%s",type<11 ? types[type] : "Unknown");
            if (type==4 || type==6) printf (" (Slot%c)",v&256?'+':'-');
            printf (", IntMsgNum %u\n",v>>9);
            if (verbose>1 && type==9) express_device(q,d->len-off);
            break;
        }
        case 17:
            printf ("MSI-X: Enable%c Count=%u Masked%c\n",v&32768?'+':'-',(v&2047)+1,v&16384?'+':'-');
            if (verbose>1 && d->len>=off+12) {
                printf ("\t\tVector table: BAR=%u offset=%08x\n",q[4]&7,word32(q+4)&~7u);
                printf ("\t\tPBA: BAR=%u offset=%08x\n",q[8]&7,word32(q+8)&~7u);
            }
            break;
        case 18:
            printf ("SATA HBA v%u.%u",q[2]>>4,q[2]&15);
            if (verbose>1 && d->len>=off+8) {
                unsigned bar=q[4]&15;
                if (bar>=4 && bar<=9) printf (" BAR%u Offset=%08x",bar-4,word32(q+4)>>4);
                else printf (" BAR??%x",bar);
            }
            putchar ('\n');
            break;
        case 255: puts ("<chain broken>"); return;
        default: printf ("Capability ID 0x%02x [%04x]\n",*q,v);
        }
        off = q[1]&252;
    }
}

static void
details (Device *d)
{
    byte *p = d->data;
    unsigned header = p[14]&127, cmd = word16(p+4), st = word16(p+6);
    int irq = d->irq<0 ? p[60] : d->irq;
    if (d->len<64 || header>2) {
        if (d->len>=64) printf ("\t!!! Unknown header type %02x\n",header);
        if (verbose>1) printf ("\tInterrupt: pin ? routed to IRQ %d\n",irq);
        return;
    }
    if ((header==0 && word16(p+10)==0x604) || (header==1 && word16(p+10)!=0x604))
        printf ("\t!!! Invalid class %04x for header type %02x\n",word16(p+10),header);
    if (verbose==1) {
        printf ("\tFlags: ");
        if (cmd&4) printf ("bus master, ");
        if (cmd&32) printf ("VGA palette snoop, ");
        if (cmd&128) printf ("stepping, ");
        if (st&128) printf ("fast Back2Back, ");
        if (st&32) printf ("66MHz, ");
        if (st&64) printf ("user-definable features, ");
        printf ("%s devsel",speed(st));
        if (cmd&4) printf (", latency %d",p[13]);
        if (irq && irq!=255) printf (", IRQ %d",irq);
        if (d->numa>=0) printf (", NUMA node %d",d->numa);
        if (*d->group) printf (", IOMMU group %s",d->group);
        putchar ('\n');
    } else {
        static const char *const control[] = {"I/O","Mem","BusMaster","SpecCycle","MemWINV","VGASnoop","ParErr","Stepping","SERR","FastB2B","DisINTx"};
        printf ("\tControl:");
        bits (cmd,control,11);
        putchar ('\n');
        status_line (st,0);
        if (cmd&4) {
            printf ("\tLatency: %u",p[13]);
            if (!header && (p[62] || p[63])) {
                printf (" (");
                if (p[62]) printf ("%dns min",250*p[62]);
                if (p[63]) printf ("%s%dns max",p[62]?", ":"",250*p[63]);
                putchar (')');
            }
            if (p[12]) printf (", Cache Line Size: %d bytes",4*p[12]);
            putchar ('\n');
        }
        if (p[61] || (irq && irq!=255)) printf ("\tInterrupt: pin %c routed to IRQ %d\n",p[61] && p[61]<=4 ? '@'+p[61] : '?',irq);
        if (d->numa>=0) printf ("\tNUMA node: %d\n",d->numa);
        if (*d->group) printf ("\tIOMMU group: %s\n",d->group);
    }
    regions (d,header);
    if (header==1) bridge (p);
    unsigned rom = word32 (p+(header==1 ? 56 : 48));
    if (header!=2 && ((rom && rom!=~0u) || d->size[6])) {
        unsigned long long base = d->base[6] ? d->base[6] : rom&~2047u;
        printf ("\tExpansion ROM at ");
        if (base) printf ("%08llx",base);
        else printf ("<unassigned>");
        if (!(rom&1)) printf (" [disabled]");
        print_size (d->size[6]);
        putchar ('\n');
    }
    if (st&16) capabilities (d);
    if (d->len>256) extended_caps (d);
}

static void
display (Device *d)
{
    if (machine && verbose) printf (machine==1 ? "Device:\t" : "Slot:\t");
    address (d);
    static int loaded;
    if (!loaded && (numeric!=1 || (verbose && !machine))) { read_names (); loaded=1; }
    Description a = describe (d);
    byte *p = d->data;
    if (machine) machine_output (d,&a);
    else {
        printf (" %s: ",a.class_name);
        pair_name (&a,0);
        if (p[8]) printf (" (rev %02x)",p[8]);
        if (verbose && (p[9] || a.prog)) {
            printf (" (prog-if %02x",p[9]);
            if (a.prog) printf (" [%s]",a.prog);
            putchar (')');
        }
        putchar ('\n');
        if ((kernel || verbose) && a.sv) {
            printf ("\tSubsystem: ");
            pair_name (&a,1);
            putchar ('\n');
        }
        if (verbose && *d->physical) printf ("\tPhysical Slot: %s\n",d->physical);
        if (verbose) details (d);
        if (kernel || verbose) drivers (d,&a);
    }
    if (hex) {
        int n = (p[14]&127)==2 ? 128 : 64;
        int available=d->config_len ? d->config_len : d->len;
        if (hex>=3 && available>=256) n=256;
        if (hex>=4 && available>=4096) n=4096;
        if (d->len<n) puts ("WARNING: Cannot show hex-dump of the config space");
        else for (int i=0; i<n; i+=16) {
            printf ("%02x:",i);
            for (int j=0; j<16; j++) printf (" %02x",i<64 && d->saved_header ? d->raw_header[i+j] : p[i+j]);
            putchar ('\n');
        }
    }
    if (verbose || hex) putchar ('\n');
}

/* Bridges are processed in bus order. Only forward ranges can be
   ancestors, which also bounds recursion on malformed dumps. */
static int
is_bridge (Device *d)
{
    return (d->data[14]&127)==1 && d->len>=27;
}

static void
topology (int first, int end)
{
    Device *owners[256] = {0};
    for (int i=first; i<end; i++) {
        Device *d = devices[i];
        d->parent = owners[d->bus];
        if (is_bridge(d) && d->data[25]>d->bus)
            for (int b=d->data[25]; b<=d->data[26]; b++) owners[b]=d;
        d->visible = d->selected || (d->parent && d->parent->selected);
        for (Device *p=d->parent; p; p=p->parent) {
            if (p->selected) d->visible=1;
            if (d->selected) p->visible=1;
        }
    }
}

static char indent[16384];
static int column;

static void
branch (int first, int last)
{
    if (first && last) printf ("--");
    else {
        if (!first) printf ("%.*s",column,indent);
        printf ("%c-",last ? '\\' : '+');
        indent[column] = last ? ' ' : '|';
    }
    column+=2;
}

static void
tree_buses (int begin, int end, Device *parent)
{
    int buses = 0, prev = -1, start = column, all = 0, last_bus = -1;
    for (int i=begin; i<end; i++) {
        Device *d = devices[i];
        if (d->parent==parent && (int)d->bus!=last_bus) {
            all++;
            last_bus=d->bus;
        }
        if (d->visible && d->parent==parent && (int)d->bus!=prev) {
            buses++;
            prev=d->bus;
        }
    }
    if (!buses) { putchar ('\n'); return; }
    int index = 0;
    for (int i=begin; i<end;) {
        Device *d = devices[i];
        int stop = i+1;
        while (stop<end && devices[stop]->bus==d->bus) stop++;
        int n=0;
        for (int j=i; j<stop; j++)
            if (devices[j]->visible && devices[j]->parent==parent) n++;
        if (n) {
            column=start;
            if (buses>1) branch (index==0,index==buses-1);
            index++;
            if (!parent || all>1) column+=printf ("[%04x:%02x]-",d->domain,d->bus);
            int level=column, k=0;
            for (int j=i; j<stop; j++) {
                Device *x=devices[j];
                if (!x->visible || x->parent!=parent) continue;
                column=level;
                branch (k==0,k==n-1);
                k++;
                column+=printf ("%02x.%x",x->slot,x->func);
                if (is_bridge(x)) {
                    column+=printf ("-[%02x",x->data[25]);
                    if (x->data[26]!=x->data[25]) column+=printf ("-%02x",x->data[26]);
                    column+=printf ("]--");
                    tree_buses (stop,end,x);
                } else {
                    if (verbose) {
                        Description a=describe(x);
                        printf ("  ");
                        pair_name (&a,0);
                    }
                    putchar ('\n');
                }
                memset (indent+level,' ',column-level);
            }
        }
        i=stop;
    }
    column=start;
}

static void
usage (void)
{
    fputs ("Usage: lspci [<switches>]\n\n"
           "  -m, -mm    machine output (use -v for tagged fields)\n"
           "  -t         draw the bus hierarchy\n"
           "  -v, -vv, -vvv  increase device detail\n"
           "  -k         include driver and module names\n"
           "  -x, -xxx, -xxxx  dump the header, 256 bytes or 4096 bytes\n"
           "  -b         report addresses and interrupts from PCI registers\n"
           "  -D         include domain zero\n"
           "  -P, -PP    show paths through bridges, optionally with bus numbers\n"
           "  -n, -nn    print IDs alone or alongside names\n"
           "  -s [[domain:]bus:]slot[.function]  select by address\n"
           "  -d vendor:device[:class[:interface]]  select by IDs\n"
           "  -i FILE    read names from FILE\n"
           "  -F FILE    inspect a saved hex dump\n"
           "  -A METHOD  choose an access method (-A help lists methods)\n"
           "  -O KEY=VALUE  configure access (-O help lists keys)\n"
           "  -G         trace access selection\n"
           "  -M         summarize buses\n",stderr);
    _exit (1);
}

static const char *const methods[] = {
    "linux-sysfs","linux-proc","intel-conf1","intel-conf2","dump",
    "mmio-conf1","mmio-conf1-ext","ecam",NULL
};

static void
parameter (char *s)
{
    static const char *const keys[] = {
        "devmem.path","dump.name","ecam.acpimcfg","ecam.addrs","ecam.efisystab",
        "ecam.x86bios","hwdb.disable","mmio-conf1-ext.addrs","mmio-conf1.addrs",
        "net.cache_name","net.domain","proc.path","sysfs.path",NULL
    };
    if (!strcmp(s,"help")) {
        puts ("Known PCI access parameters:\n");
        for (int i=0; keys[i]; i++) puts (keys[i]);
        fflush (stdout);
        _exit (0);
    }
    char *eq=strchr(s,'=');
    if (!eq) fail ("Invalid PCI access parameter syntax: %s",s);
    *eq++=0;
    for (int i=0; keys[i]; i++)
        if (!strcmp(s,keys[i])) {
            if (!strcmp(s,"dump.name")) dump=eq;
            if (!strcmp(s,"sysfs.path")) sysroot=eq;
            if (!strcmp(s,"proc.path")) procroot=eq;
            return;
        }
    fail ("Unrecognized PCI access parameter: %s (see `-O help' for a list)",s);
}

static void
options (int argc, char **argv)
{
    int operand=0;
    for (int i=1; i<argc; i++) {
        char *p=argv[i];
        if (!strcmp(p,"--")) { if (i+1<argc) operand=1; break; }
        if (*p!='-' || !p[1]) { operand=1; continue; }
        p++;
        while (*p) {
            char c=*p++, *arg=NULL;
            if (strchr ("sdipAOHF",c)) {
                if (*p) { arg=p; p+=strlen(p); }
                else if (++i<argc) arg=argv[i];
                else {
                    fprintf (stderr,"lspci: option requires an argument -- '%c'\n",c);
                    usage ();
                }
            }
            switch (c) {
            case 'v': verbose++; break;
            case 'm': machine++; break;
            case 'n': numeric++; break;
            case 't': tree=1; break;
            case 'P': path_level++; break;
            case 'b': bus_view=1; break;
            case 'D': force_domain=1; break;
            case 'k': kernel=1; break;
            case 'x': hex++; break;
            case 'G': debug++; break;
            case 'M': mapping=1; break;
            case 's': case 'd': select_fields (arg,c=='d'); break;
            case 'i': ids=arg; break;
            case 'F': method="dump"; dump=arg; break;
            case 'p': case 'q': case 'Q': break;
            case 'O': parameter (arg); break;
            case 'H':
                if (!strcmp(arg,"1")) method="intel-conf1";
                else if (!strcmp(arg,"2")) method="intel-conf2";
                else fail ("Unknown hardware configuration type %s",arg);
                break;
            case 'A':
                if (!strcmp(arg,"help")) {
                    puts ("Known PCI access methods:\n");
                    for (int j=0; methods[j]; j++) puts(methods[j]);
                    fflush (stdout);
                    _exit (0);
                }
                method=NULL;
                for (int j=0; methods[j]; j++)
                    if (!strcmp(arg,methods[j])) method=arg;
                if (!method) fail ("No such PCI access method: %s (see `-A help' for a list)",arg);
                break;
            default:
                fprintf (stderr,"lspci: invalid option -- '%c'\n",c);
                usage ();
            }
        }
    }
    if (operand) usage ();
}

/* Mapping visits function zero of each slot first. The multifunction
   flag there determines whether the other seven functions are probed. */
static void
map_buses (void)
{
    Device **slots=alloc_zero(256*32*8*sizeof *slots);
    int buses[256]={0};
    puts ("WARNING: Bus mapping can be reliable only with direct hardware access enabled.\n");
    domains=0;
    for (int i=0; i<count; i++) {
        Device *d=devices[i];
        if (d->domain==filter[0] && d->slot<32 && d->func<8)
            slots[d->bus*256+d->slot*8+d->func]=d;
    }
    for (unsigned b=0; b<256; b++) {
        if (mask[1] && b!=filter[1]) continue;
        for (unsigned s=0; s<32; s++) {
            if (mask[2] && s!=filter[2]) continue;
            unsigned functions=1;
            for (unsigned fn=0; fn<functions; fn++) {
                if (mask[3] && fn!=filter[3]) continue;
                Device *d=slots[b*256+s*8+fn];
                if (!d) {
                    if (!strcmp(method,"linux-sysfs")) {
                        char file[4096];
                        int n=snprintf(file,sizeof file,"%s/devices/%04x:%02x:%02x.%x/config",
                                       sysroot,filter[0],b,s,fn);
                        if (n>0 && n<(int)sizeof file && access(file,R_OK)<0)
                            fprintf(stderr,"pcilib: Cannot open %s\n",file);
                    }
                    continue;
                }
                buses[b]=1;
                if (!fn && (d->data[14]&128)) functions=8;
                if (!d->selected) continue;
                display(d);
                if (d->len<64) fail ("Internal bug: Accessing non-read configuration byte at position e");
                if (is_bridge(d))
                    printf ("## %02x:%02x.%x is a bridge from %02x to %02x-%02x\n",
                            b,s,fn,d->data[24],d->data[25],d->data[26]);
            }
        }
    }
    puts ("\nSummary of buses:\n");
    for (int b=0; b<256; b++) if (buses[b]) {
        printf ("%02x: %s\n",b,b ? "Secondary host bus (?)" : "Primary host bus");
        for (int i=0; i<256; i++) {
            Device *d=slots[b*256+i];
            if (d && d->selected && is_bridge(d))
                printf ("\t%02x.%x Bridge to %02x-%02x\n",d->slot,d->func,d->data[25],d->data[26]);
        }
    }
}

static void
pci_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    if (argc==2 && !strcmp(argv[1],"--version")) { puts ("lspci version 3.13.0"); return; }
    options (argc,argv);
    if (mapping && (tree || path_level)) fail ("Bus mapping mode does not recognize bus topology");
    if (!method) {
        if (debug) printf ("Trying method linux-sysfs......using %s...",sysroot);
        if (!access(sysroot,R_OK)) {
            method="linux-sysfs";
            if (debug) puts ("OK");
        } else method="linux-proc";
    }
    if (debug) printf ("Decided to use %s\n",method);
    if (!strcmp(method,"dump")) read_dump ();
    else if (!strcmp(method,"linux-sysfs")) read_sysfs ();
    else if (!strcmp(method,"linux-proc")) read_proc ();
    else if (!strncmp(method,"intel-conf",10) && geteuid())
        fail ("No permission to access I/O ports (you probably have to be root).");
    else if (!strncmp(method,"mmio-conf",9))
        fail ("Option %s.addrs was not specified.",method);
    else fail ("Access method %s is not available",method);
    if (count) qsort (devices,count,sizeof *devices,compare_devices);
    for (int i=0; i<count; i++) devices[i]->selected=matches(devices[i]);
    if (tree || path_level) {
        if (tree && verbose && numeric!=1) read_names ();
        for (int i=0; i<count;) {
            int j=i+1;
            while (j<count && devices[j]->domain==devices[i]->domain) j++;
            topology (i,j);
            if (tree) {
                memset (indent,' ',sizeof indent);
                column=1;
                putchar ('-');
                tree_buses (i,j,NULL);
            }
            i=j;
        }
        if (tree) return;
    }
    if (mapping) map_buses ();
    else for (int i=0; i<count; i++) if (devices[i]->selected) display (devices[i]);
}

int
lspci_builtin (WORD_LIST *list)
{
    return bos_run_apart (list,pci_main);
}

char *lspci_doc[] = {
    "List PCI devices from Linux sysfs or a saved -x dump.",
    "Use -n for numbers, -nn for names and numbers, -v for details,",
    "-mm for machine output, -t for a tree and -s or -d to select devices.",
    (char *)NULL
};

struct builtin lspci_struct = {
    "lspci",lspci_builtin,BUILTIN_ENABLED,lspci_doc,
    "lspci [-mmtvkxbDPn] [-s SLOT] [-d ID] [-i FILE] [-F FILE]",0
};
