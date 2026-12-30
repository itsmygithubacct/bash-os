/* SPDX-License-Identifier: MIT */
#include "sa-file.h"
static int sadf_main (int, char **);

char *sadf_doc[] = {
    "Export system activity records in text, database, JSON, XML, raw or SVG format.",
    "Select -d for semicolon records, -p for tabular fields, -j for JSON,",
    "-x for XML, -r for counters, -g for SVG or -H for file metadata.",
    "Use -T for local time, -t for collector time or -U for Unix seconds.",
    "Use -s and -e to restrict times, -C for comments and -P for processors.",
    "Place activity choices such as -u ALL or -n DEV after --.",
    "Supply an interval in seconds and an optional report count.",
    NULL
};

static void
sadf_program (int argc, char **argv)
{
    bos_pipe_as_given ();
    ss_begin ();
    int rc = sadf_main (argc, argv);
    fflush (stdout);
    _exit (rc);
}

int
sadf_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, sadf_program);
}

struct builtin sadf_struct = {
    "sadf", sadf_builtin, BUILTIN_ENABLED, sadf_doc,
    "sadf [OPTIONS] [INTERVAL [COUNT]] [FILE] [-- SAR_OPTIONS]", 0
};

static int mode, zone, horizontal, header_only, debug, json, xml;
static int custom, autoscale;
static int showidle, height = -1, bw, showinfo, showtoc, skipempty, packed, oneday;
static const char *const activity_name[] = {
    "", "CPU","PCSW","IRQ","SWAP","PAGE","IO","MEMORY","KTABLES","QUEUE","SERIAL","DISK",
    "NET_DEV","NET_EDEV","NET_NFS","NET_NFSD","NET_SOCK","NET_IP","NET_EIP","NET_ICMP",
    "NET_EICMP","NET_TCP","NET_ETCP","NET_UDP","NET_SOCK6","NET_IP6","NET_EIP6","NET_ICMP6",
    "NET_EICMP6","NET_UDP6","PWR_CPU","PWR_FAN","PWR_TEMP","PWR_IN","HUGE","PWR_FREQ",
    "PWR_USB","FS","NET_FC","NET_SOFT","PSI_CPU","PSI_IO","PSI_MEM","PWR_BAT"
};
static int
extras (char *s)
{
    char *p;
    while ((p = strsep (&s, ","))) {
        if (!strcmp (p,"debug")) debug = 1;
        else if (!strcmp (p,"showidle")) showidle = 1;
        else if (!strcmp (p,"showinfo")) showinfo = 1;
        else if (!strcmp (p,"showtoc")) showtoc = 1;
        else if (!strcmp (p,"packed")) packed = 1;
        else if (!strcmp (p,"skipempty")) skipempty = 1;
        else if (!strcmp (p,"oneday")) oneday = 1;
        else if (!strcmp (p,"bwcol")) bw = 1;
        else if (!strncmp (p,"height=",7) && digits (p+7)) height = atoi (p+7) < 100 ? 100 : atoi (p+7);
        else if (!strcmp (p,"customcol")) custom=1;
        else if (!strcmp (p,"autoscale")) autoscale=1;
        else if (strncmp (p,"pcparchive=",11) && (strncmp (p,"hz=",3) || !digits (p+3))) return 0;
    }
    return 1;
}

static int
parse (int argc, char **argv)
{
    int sar = 0;
    opt.read = 1;
    opt.days = opt.start = opt.end = -1;
    for (int i = 1; i < argc; i++) {
        char *w = argv[i], *n = argv[i+1];
        if (!strcmp (w,"--")) sar = 1;
        else if (digits (w)) {
            if (ss.interval>0 && ss.count<0 && !strtol (w,NULL,10)) ss.count=0;
            else if (ss_interval (w) != 1 || !ss.interval || ss.interval > INT_MAX || ss.count > INT_MAX) goto usage;
        } else if (*w != '-') {
            if (opt.path || opt.days >= 0) goto usage;
            opt.path = w;
        } else if (digits (w+1)) {
            if (opt.path || opt.days >= 0 || strlen (w)>3) goto usage;
            opt.days = atoi (w+1);
        } else if (!strncmp (w,"--dev=",6)) opt.dev = w+6;
        else if (!strncmp (w,"--iface=",8)) opt.iface = w+8;
        else if (!strncmp (w,"--fs=",5)) opt.fs = w+5;
        else if (!strncmp (w,"--int=",6)) opt.irq = w+6;
        else if (!strcmp (w,"-P")) {
            if (!n || !processors (argv[++i])) goto usage;
        } else if (!strcmp (w,"-s") || !strcmp (w,"-e")) {
            long t = w[1]=='s' ? 28800 : 64800;
            if (n && (strchr (n,':') || (digits (n) && strlen (n)==10))) t = time_arg (argv[++i]);
            if (t < 0) goto usage;
            if (w[1]=='s') opt.start = t;
            else opt.end = t;
        } else if (!sar && !strcmp (w,"-O")) {
            if (!n || !extras (argv[++i])) goto usage;
        } else if (sar && (!strcmp (w,"-n") || !strcmp (w,"-m"))) {
            if (!n || !keywords (w[1],argv[++i])) goto usage;
        } else if (sar && !strcmp (w,"-j")) {
            if (!n) goto usage;
            opt.sid = !strcmp (n,"SID");
            snprintf (opt.persistent,sizeof opt.persistent,"/dev/disk/by-%s",opt.sid ? "id" : n);
            for (char *p = opt.persistent; *p; p++) *p = tolower ((unsigned char)*p);
            if (strchr (n,'/') || (!opt.sid && access (opt.persistent,R_OK))) {
                fputs ("Invalid type of persistent device name\n",stderr);
                return 1;
            }
            i++;
        } else for (char *p = w+1; *p; p++) {
            if (*p=='C') opt.comments = 1;
            else if (sar) {
                char *arg = argv[i+1];
                if (*p=='q' && arg && !opt.path && !strchr (arg,',') &&
                    !matches ("CPU,IO,MEM,PSI,LOAD,ALL",arg)) arg=NULL;
                if (!strchr ("phxz",*p) && !activity (*p,arg,&i)) goto usage;
            } else if (*p=='V') { puts ("sysstat version 12.7.5"); return 0; }
            else if (*p=='H') header_only = 1;
            else if (*p=='h') horizontal = 1;
            else if (!mode && strchr ("cdgjlprx",*p)) mode = *p;
            else if ((!zone || zone==*p) && strchr ("TtU",*p)) zone = *p;
            else goto usage;
        }
    }
    if (mode=='l') { fputs ("PCP support not compiled in\n",stderr); return 1; }
    if (!mode) mode = header_only ? 'H' : 'p';
    json = mode=='j';
    xml = mode=='x';
    horizontal &= mode=='d';
    opt.original = zone=='t';
    if (!memchr (opt.cpu,1,sizeof opt.cpu)) memset (opt.cpu,1,opt.all ? sizeof opt.cpu : 1);
    if (!memchr (opt.want,1,sizeof opt.want)) opt.want[CPU] = 1;
    return -1;
usage:
    fputs ("Usage: sadf [ options ] [ <interval> [ <count> ] ] [ <datafile> | -[0-9]+ ]\n"
           "  -c -d -g -j -l -p -r -x   -C -H -h -T -t -U -V\n"
           "  -P LIST -O LIST -s [TIME] -e [TIME] --dev=LIST --iface=LIST --fs=LIST --int=LIST\n"
           "  -- SAR_OPTIONS\n", stderr);
    return 1;
}

typedef struct { char date[20], clock[16], tz[64], text[112]; } Date;
static Date
date_of (Stamp s)
{
    Date d = {0};
    struct tm tm;
    time_t t = s.epoch;
    if (!((zone=='T' || zone=='t') ? localtime_r (&t,&tm) : gmtime_r (&t,&tm))) invalid ();
    strftime (d.date,sizeof d.date,"%Y-%m-%d",&tm);
    strftime (d.clock,sizeof d.clock,"%H:%M:%S",&tm);
    strftime (d.tz,sizeof d.tz,"%Z",&tm);
    if (zone!='T') strcpy (d.tz,"UTC");
    if (zone=='t') {
        snprintf (d.clock,sizeof d.clock,"%02u:%02u:%02u",s.hour,s.min,s.sec);
        snprintf (d.tz,sizeof d.tz,"%.8s",header+403);
    }
    if (zone=='U') snprintf (d.text,sizeof d.text,"%llu",s.epoch);
    else snprintf (d.text,sizeof d.text,"%s%s%s %s",mode=='r' ? "" : d.date,mode=='r' ? "" : " ",d.clock,d.tz);
    return d;
}

static void
metadata (Date d)
{
    printf ("System activity data file: %s (0x2175)\n",opt.path);
    printf ("File created by sar/sadc from sysstat version %u.%u.%u",header[4],header[5],header[6]);
    if (header[7]) printf (".%u",header[7]);
    printf ("\nGenuine sa datafile: %s (%u)\nHost: ",small (header,26) ? "no" : "yes",small (header,26));
    file_head ();
    printf ("File date: %s\nFile time: %s UTC (%llu)\nTimezone: %.8s\n",d.date,d.clock,wide (header+76,0),header+403);
    printf ("File composition: (%u,%u,%u),(%u,%u,%u),(%u,%u,%u)\n",
            small (header,4),small (header,5),small (header,6),small (header,26),small (header,27),
            small (header,28),small (header,29),small (header,30),small (header,31));
    printf ("Size of a long int: %u\nHZ = %llu\nNumber of activities in file: %u\n"
            "Extra structures available: N\nList of activities:\n",header[142],wide (header+76,1),activities);
    for (unsigned i = 0; i < activities; i++) {
        Layout a = file_types[i];
        printf ("%02u: [%02x] A_%-18s %c:%4u",a.id,a.magic,a.id<=BAT ? activity_name[a.id] : "UNKNOWN",
                a.variable ? 'Y' : 'N',a.rows);
        if (a.cols>1) printf ("x%u",a.cols);
        printf ("\t(%u,%u,%u)\n",a.wide,a.longs,a.ints);
    }
}

static const char *const item[LIMIT] = {
    [CPU]="CPU",[IRQ]="INTR",[DISK]="DEV",[NET]="IFACE",[ERRNET]="IFACE",[TTY]="TTY",[SOFT]="CPU",
    [FS]="FILESYSTEM",[MOUNTS]="MOUNTPOINT",[MHZ]="CPU",[FREQ]="CPU",[FAN]="FAN",[TEMP]="TEMP",
    [VOLT]="IN",[FC]="FCHOST",[BAT]="BAT"
};

static const char *
columns (int id)
{
    if (id==CPU && !opt.fullcpu) return "%user %nice %system %iowait %steal %idle";
    if (id==MEM && !opt.fullmem) return "kbmemfree kbavail kbmemused %memused kbbuffers kbcached kbcommit %commit kbactive kbinact kbdirty";
    if (id==IRQ) return "CPU*";
    if (id==USB) return "manufact product BUS idvendor idprod maxpower";
    return labels[id==MOUNTS ? FS : id];
}

static void
db_heading (int only)
{
    const char *colour = event_colour (0);
    ss_paint (colour, "# hostname;interval;timestamp", "");
    for (int j = 0; order[j]; j++) {
        int id = order[j];
        if (!opt.want[id] || (only && only!=id)) continue;
        if (ss.colour) printf ("\033[%sm",colour);
        if (item[id]) printf (";%s",item[id]);
        if (id==FAN || id==TEMP || id==VOLT) printf (";DEVICE");
        putchar (';');
        for (const char *p = columns (id); *p; p++) {
            putchar (*p==' ' ? ';' : *p);
        }
        if (id==BAT) printf (";status");
        if (ss.colour) fputs ("\033[0m",stdout);
        if (horizontal && types[source (id)].variable && types[source (id)].rows>1)
            ss_paint (colour,"[...]","");
    }
    putchar ('\n');
}

static const char *const section[LIMIT] = {
    "", "cpu-load","process-and-context-switch","interrupts","swap-pages","paging","io","memory",
    "kernel","queue","serial","disk","net-dev","net-edev","net-nfs","net-nfsd","net-sock","net-ip",
    "net-eip","net-icmp","net-eicmp","net-tcp","net-etcp","net-udp","net-sock6","net-ip6","net-eip6",
    "net-icmp6","net-eicmp6","net-udp6","cpu-frequency","fan-speed","temperature","voltage-input",
    "hugepages","cpu-weighted-frequency","usb-devices","filesystems","fchosts","softnet",
    "psi-cpu","psi-io","psi-mem","battery","memory","filesystems"
};
static const char *const element[LIMIT] = {
    [CPU]="cpu",[TTY]="tty",[DISK]="disk-device",[NET]="net-dev",[ERRNET]="net-edev",[SOFT]="softnet",
    [FC]="fchost",[MHZ]="cpufreq",[FREQ]="cpuwfreq",[USB]="usb",[BAT]="bat",[TEMP]="temp",
    [FAN]="fan",[VOLT]="in",[FS]="filesystem",[MOUNTS]="filesystem",[IRQ]="irq"
};
static const char *const key[LIMIT] = {
    [CPU]="cpu",[TTY]="line",[DISK]="disk-device",[NET]="iface",[ERRNET]="iface",[SOFT]="cpu",
    [FC]="fchost",[MHZ]="number",[FREQ]="number",[BAT]="number",[TEMP]="number",
    [FAN]="number",[VOLT]="number",[FS]="filesystem",[MOUNTS]="mountpoint",[IRQ]="intr"
};

static void
tabs (int n)
{
    while (n-- > 0) putchar ('\t');
}

static void
field (const char *name, const char *value, int quoted)
{
    if (json) {
        printf ("\"%s\": ",name);
        if (quoted) bos_json_text (value, 0);
        else fputs (value,stdout);
    } else {
        printf (" %s=\"",name);
        for (; *value; value++) {
            if (*value=='&') fputs ("&amp;",stdout);
            else if (*value=='<') fputs ("&lt;",stdout);
            else if (*value=='"') fputs ("&quot;",stdout);
            else putchar (*value);
        }
        putchar ('"');
    }
}

static const char *
metric (int id, int k, const char *label)
{
    static const char *const psi[] = {"some_avg10","some_avg60","some_avg300","some_avg",
                                      "full_avg10","full_avg60","full_avg300","full_avg"};
    static char buf[64];
    if (id>=PCPU && id<=PMEM) return psi[k];
    if (k==2 && (id==BAT || id==VOLT || id==TEMP)) return label;
    if (id==BAT) return k ? "variation" : "percent-capacity";
    if (id==MHZ) return "frequency";
    if (id==FREQ) return "weighted-frequency";
    if (id==VOLT && k) return "percent-in";
    if (id==TEMP && k) return "percent-temp";
    if (id==MEM && k==9) return "inactive";
    if (json && (id==FS || id==MOUNTS)) return label;
    if (!strncmp (label,"kb",2)) label+=2;
    int pct = *label=='%';
    label+=pct;
    snprintf (buf,sizeof buf,"%.*s%s",(int)strcspn (label,"/"),label,pct && id!=CPU ? "-percent" : "");
    return buf;
}

static char prefix[256];
static void
begin_row (int id, int level, int nth, const char *name)
{
    if (mode=='d') {
        if (!horizontal) fputs (prefix,stdout);
        if (item[id]) printf (";%s",name);
    } else if (json && element[id]) {
        if (nth) putchar (',');
        putchar ('\n');
        tabs (level+1);
        putchar ('{');
    } else if (xml && element[id] && id!=IRQ) {
        tabs (level + (level==4 || (id>=MHZ && id<=USB) || id==BAT));
        printf ("<%s",element[id]);
    }
    if ((json || xml) && key[id] && !(xml && id==IRQ)) {
        const char *attr = key[id];
        if (xml) {
            if (id==CPU) attr = "number";
            if (id==FC) attr = "name";
            if (id==DISK) attr = "dev";
            if (id==FS) attr = "fsname";
            if (id==MOUNTS) attr = "mountp";
        }
        field (attr,name,id!=TTY && id!=FAN && id!=TEMP && id!=VOLT && id!=BAT);
    }
}

static void
emit (int id, int k, const char *name, const char *label, const char *value, int quoted)
{
    if (mode=='d') printf (";%s",value);
    else if (mode=='p') printf ("%s\t%s\t%s\t%s\n",prefix,*name ? name : "-",label,value);
    else {
        if (json && (k || key[id] || (id==SWSPACE && opt.want[MEM]))) fputs (", ",stdout);
        const char *tag = metric (id,k,label);
        if (xml && (id==MEM || id==SWSPACE || id==HUGE))
            printf ("\t\t\t\t\t<%s>%s</%s>\n",tag,value,tag);
        else field (tag,value,quoted);
    }
}

static void
io_fields (Values *v)
{
    double *x = v->value;
    if (json) printf ("\"tps\": %.2f, \"io-reads\": {\"rtps\": %.2f, \"bread\": %.2f}, "
                      "\"io-writes\": {\"wtps\": %.2f, \"bwrtn\": %.2f}, "
                      "\"io-discard\": {\"dtps\": %.2f, \"bdscd\": %.2f}",x[0],x[1],x[4],x[2],x[5],x[3],x[6]);
    else printf ("\t\t\t\t\t<tps>%.2f</tps>\n\t\t\t\t\t<io-reads rtps=\"%.2f\" bread=\"%.2f\"/>\n"
                 "\t\t\t\t\t<io-writes wtps=\"%.2f\" bwrtn=\"%.2f\"/>\n"
                 "\t\t\t\t\t<io-discard dtps=\"%.2f\" bdscd=\"%.2f\"/>\n",x[0],x[1],x[4],x[2],x[5],x[3],x[6]);
}

static void
raw_row (int id, const char *name, const byte *a, const byte *b, const char *device)
{
    int src = source (id);
    Layout l = types[src];
    int n = l.wide + l.longs;
    ss_count from[18]={0}, to[18]={0};
    for (int k = 0; k < n+(int)l.ints; k++) {
        from[k] = k<n ? wide (a,k) : small (a,k+n);
        to[k] = k<n ? wide (b,k) : small (b,k+n);
    }
    printf ("%s;",prefix);
    if (id==DISK) printf (" major; %u; minor; %u;",small (b,16),small (b,17));
    if (src==FS) printf (" %s; \"%s\";",item[id],name);
    else if (item[id]) printf (" %s; %s;",item[id],name);
    int map[18];
    for (int k = 0; k<18; k++) map[k] = k;
    unsigned pair = ~0u;
    const char *names = columns (id);
#define MAP(...) memcpy (map,(int[]){__VA_ARGS__},sizeof (int[]){__VA_ARGS__})
    switch (id) {
    case CPU:
        MAP (0,1,2,4,5,6,7,8,9,3);
        if (!opt.fullcpu) {
            map[5] = 3;
            from[2] += from[6]+from[7];
            to[2] += to[6]+to[7];
        }
        break;
    case TASK: MAP (1,0); break;
    case IO: MAP (0,1,2,5,3,4,6); break;
    case MEM:
        MAP (0,16,3,1,2,7,8,9,10,11,12,13,14,15);
        names = opt.fullmem ? "kbmemfree kbavail kbttlmem kbbuffers kbcached kbcommit kbactive kbinact kbdirty kbanonpg kbslab kbkstack kbpgtbl kbvmused" :
                "kbmemfree kbavail kbttlmem kbbuffers kbcached kbcommit kbactive kbinact kbdirty";
        pair = 0;
        break;
    case SWSPACE: MAP (4,5,6); names = "kbswpfree kbttlswp kbswpcad"; pair = 0; break;
    case HUGE: names = "kbhugfree hugtotal kbhugrsvd kbhugsurp"; pair = 0; break;
    case TABLE: MAP (2,0,1,3); pair = 0; break;
    case LOAD: MAP (0,2,3,4,5,1); pair = 0; break;
    case DISK: MAP (0,3,4,5,6,7,12,8,9); names = "tps rkB/s wkB/s dkB/s rd_ticks wr_ticks dc_ticks tot_ticks aqu-sz"; break;
    case NET: names = "rxpck/s txpck/s rxkB/s txkB/s rxcmp/s txcmp/s rxmcst/s speed duplex"; to[8]=b[76]; pair=127; break;
    case SOCK: MAP (0,1,3,4,5,2); pair=0; break;
    case SOCK6: case MHZ: pair=0; break;
    case SOFT: pair=31; break;
    case FS: case MOUNTS: MAP (1,0,2,4,3); names="f_bfree f_blocks f_bavail Ifree f_files"; pair=0; break;
    case PCPU: MAP (1,2,3,0); pair=8; break;
    case PIO: case PMEM: MAP (2,3,4,0,5,6,7,1); pair=136; break;
    case USB:
        printf (" manufact; \"%.24s\"; product; \"%.48s\"; BUS; %u; idvendor; %x; idprod; %x; maxpower; %u;",
                b+16,b+40,small (b,0),small (b,1),small (b,2),small (b,3));
        return;
    case FAN: case TEMP: case VOLT: {
        double d[3];
        memcpy (d,b,n*8);
        printf (" DEVICE; %s;",device);
        if (id==FAN) printf (" rpm; %f; rpm_min; %f;",d[0],d[1]);
        else if (id==VOLT) printf (" inV; %f; in_min; %f; in_max; %f;",d[0],d[1],d[2]);
        else printf (" degC; %f; temp_min; %f; temp_max; %f;",d[0],d[1],d[2]);
        return;
    }
    case BAT: printf (" %%cap; %u; %u; status; %u;",a[1],b[1],b[2]); return;
    case FREQ:
        for (unsigned k=0; k<l.cols && wide (b,2*k+1); k++)
            printf (" freq; %llu; tminst; %llu; %llu;",wide (b,2*k+1),a==zeros ? 0 : wide (a,2*k),wide (b,2*k));
        return;
    }
#undef MAP
    char buf[512], *s=buf, *label;
    snprintf (buf,sizeof buf,"%s",names);
    for (int k=0; k<18 && (label=strsep (&s," ")); k++) {
        printf (" %s;",label);
        if ((pair>>k)&1) printf (" %llu;",from[map[k]]);
        printf (" %llu;",to[map[k]]);
    }
}

static void
interrupt_row (Sample *a, Sample *b, unsigned i, const char *name, double seconds)
{
    if (mode=='r') printf ("%s; INTR; %s;",prefix,name);
    for (int j=0; j<=cpus; j++) {
        if (!opt.cpu[j]) continue;
        unsigned x = j<(int)a->rows[IRQ] ? small (row (a,IRQ,j)+12*i,0) : 0;
        unsigned y = j<(int)b->rows[IRQ] ? small (row (b,IRQ,j)+12*i,0) : 0;
        char cpu[24]="all", buf[64];
        if (j) snprintf (cpu,sizeof cpu,"%s%d",xml ? "" : mode=='p' ? "cpu" : "CPU",j-1);
        snprintf (buf,sizeof buf,"%.2f",ratio ((unsigned)(y-x),seconds));
        if (mode=='r') printf (" %s; %u; %u;",cpu,x,y);
        else if (xml) {
            printf ("\t\t\t\t\t\t<irq");
            field ("intr",name,1);
            field ("cpu",cpu,1);
            field ("value",buf,0);
            puts ("/>");
        }
        else emit (IRQ,0,name,cpu,buf,0);
    }
}

static void
usb_fields (const byte *b)
{
    char bus[32], vendor[32], prod[32], power[32], manuf[25], text[49], name[32];
    snprintf (bus,sizeof bus,"%u",small (b,0));
    snprintf (name,sizeof name,"bus%u",small (b,0));
    snprintf (vendor,sizeof vendor,"%x",small (b,1));
    snprintf (prod,sizeof prod,"%x",small (b,2));
    snprintf (power,sizeof power,"%u",2*small (b,3));
    snprintf (manuf,sizeof manuf,"%.24s",b+16);
    snprintf (text,sizeof text,"%.48s",b+40);
    if (mode!='p') emit (USB,0,name,"bus_number",bus,0);
    emit (USB,1,name,"idvendor",vendor,1);
    emit (USB,2,name,"idprod",prod,1);
    emit (USB,3,name,"maxpower",power,0);
    emit (USB,4,name,"manufact",manuf,1);
    emit (USB,5,name,"product",text,1);
}

static void graph_row (int, unsigned, const char *, Values *, Stamp, Stamp, const byte *);

static void
rows (Sample *a, Sample *b, int id, int level)
{
    if (id==FS && opt.want[MOUNTS] && (horizontal || mode=='g')) return;
    int src = source (id), nth = 0;
    double seconds = ss_minus (b->stamp.up,a->stamp.up)/100.;
    unsigned count = b->rows[src];
    if (id==IRQ && count) count = opt.sum ? 1 : types[IRQ].cols;
    if (mode!='r') {
        aggregate (a,src);
        aggregate (b,src);
    }
    for (unsigned i=0; i<count; i++) {
        const byte *now = row (b,src,i), *old = previous (a,src,i,now);
        char name[256]="", device[25]="";
        if (processor_table (id)) {
            if (i>NCPU || !opt.cpu[i] || (!i && id==SOFT && mode=='r')) continue;
            if (mode=='d' || mode=='r') snprintf (name,sizeof name,"%d",(int)i-1);
            else if (!i) strcpy (name,"all");
            else snprintf (name,sizeof name,"%s%u",mode=='p' ? "cpu" : "",i-1);
        } else if (id==IRQ) {
            snprintf (name,sizeof name,"%.8s",b->data[IRQ]+12*i+4);
            if (!irq_selected (name)) continue;
        } else if (id==DISK) {
            device_name (name,sizeof name,now);
            if (!matches (opt.dev,name)) continue;
        } else if (id==NET || id==ERRNET) {
            snprintf (name,sizeof name,"%.16s",now+(id==NET ? 60 : 72));
            if (!matches (opt.iface,name)) continue;
        } else if (src==FS) {
            snprintf (name,sizeof name,"%.128s",now+(id==FS ? 40 : 168));
            if (!matches (opt.fs,name)) continue;
        } else if (id==FC) snprintf (name,sizeof name,"%.16s",now+32);
        else if (id==TTY) snprintf (name,sizeof name,"%s%u",mode=='p' ? "ttyS" : "",small (now,6));
        else if (id==BAT) snprintf (name,sizeof name,"%s%u",mode=='p' ? "BAT" : "",now[0]);
        else if (id==FAN || id==TEMP || id==VOLT) {
            snprintf (device,sizeof device,"%.24s",now+(id==FAN ? 16 : 24));
            const char *type = id==FAN ? "fan" : id==TEMP ? "temp" : "in";
            snprintf (name,sizeof name,"%s%u",mode=='p' ? type : "",i+(id!=VOLT));
        }
        if (mode=='r' && id!=IRQ) {
            raw_row (id,name,old,now,device);
            putchar ('\n');
            continue;
        }
        Values v = {0};
        if (id!=IRQ && id!=USB) values (&v,id==MOUNTS ? FS : id,old,now,seconds);
        for (int k=0; k<v.n; k++)
            if ((id==LOAD && k>=2 && k<=4) || id==MHZ || (id>=PCPU && id<=PMEM && ((v.gauge>>k)&1)))
                v.value[k] /= 100.;
        if (mode=='g') {
            if (id==VOLT || id==FAN || id==TEMP) snprintf (name,sizeof name,"%u: %s",i+1,device);
            if (id==BAT) snprintf (name,sizeof name,"BAT%u",now[0]);
            graph_row (id,i,name,&v,a->stamp,b->stamp,old);
            continue;
        }
        begin_row (id,level,nth++,name);
        if (id==IRQ) interrupt_row (a,b,i,name,seconds);
        else if (id==USB) usb_fields (now);
        else if ((json || xml) && id==IO) io_fields (&v);
        else {
            char buf[512], *s=buf;
            snprintf (buf,sizeof buf,"%s",columns (id));
            if (*device && !json && !xml) emit (id,0,name,"DEVICE",device,1);
            for (int k=0; k<v.n; k++) {
                char *label = strsep (&s," "), value[384];
                if (!label) break;
                if (id==DISK && (json || xml)) {
                    if (k==1) for (int j=1; j<=3; j++) {
                        snprintf (value,sizeof value,"%.2f",2*v.value[j]);
                        emit (id,k,name,j==1 ? "rd_sec" : j==2 ? "wr_sec" : "dc_sec",value,0);
                    }
                    if (k==4 || k==5) {
                        snprintf (value,sizeof value,"%.2f",v.value[k]*(k==4 ? 2 : 1));
                        emit (id,k,name,k==4 ? "avgrq-sz" : "avgqu-sz",value,0);
                    }
                }
                int whole = strchr ("iKm",v.fmt[k])!=NULL || (id==FAN && (json || xml));
                snprintf (value,sizeof value,whole ? "%.0f" : "%.2f",v.value[k]);
                emit (id,k,name,label,value,0);
            }
            if ((json || xml) && *device) emit (id,2,name,"device",device,1);
            if (id==BAT) emit (id,2,name,"status",battery_status[now[2]<5 ? now[2] : 0],1);
        }
        if (json && element[id]) putchar ('}');
        if (xml && element[id] && id!=IRQ) puts ("/>");
        if ((mode=='d' && !horizontal) || mode=='r') putchar ('\n');
    }
    if (json && element[id] && !nth) putchar ('\n');
}

static const char *
group_name (int id)
{
    if ((id>=NET && id<=UDP6) || id==FC || id==SOFT) return "network";
    if ((id>=MHZ && id<=USB && id!=HUGE) || id==BAT) return "power-management";
    if (id>=PCPU && id<=PMEM) return "psi";
    return NULL;
}

static void
document_rows (Sample *a, Sample *b)
{
    const char *group = NULL;
    int nested = 0;
    for (int j=0; ; j++) {
        int id = order[j];
        if (id && (!opt.want[id] || (id==FS && opt.want[MOUNTS]) || (id==SWSPACE && opt.want[MEM]))) continue;
        const char *g = group_name (id);
        if (group!=g) {
            if (group) {
                if (json) printf ("\n\t\t\t\t\t}");
                else printf ("\t\t\t\t</%s>\n",group);
            }
            group = g;
            nested = 0;
            if (g) {
                if (json) printf (",\n\t\t\t\t\t\"%s\": {",g);
                else printf ("\t\t\t\t<%s%s>\n",g,*g=='p' && g[1]=='o' ? "" : " per=\"second\"");
            }
        }
        if (!id) break;
        int level = (json ? 5 : 4) + !!g;
        int array = !!element[id];
        int wrap = id==MEM || id==SWSPACE || id==HUGE || id==IO ||
                   (array && (!g || id==MHZ || id==FREQ || id==FAN || id==TEMP || id==VOLT || id==BAT || id==USB));
        const char *tag = section[id];
        if (json) {
            if (!g || nested++) putchar (',');
            putchar ('\n');
            tabs (level);
            printf ("\"%s\": %c",tag,array ? '[' : '{');
        } else if (wrap || !array) {
            tabs (level);
            printf ("<%s",tag);
            if (id==TASK || id==SWAP || id==PAGE || id==IO || id==DISK || id==TTY) printf (" per=\"second\"");
            if (id==MEM || id==SWSPACE || id==HUGE) printf (" unit=\"kB\"");
            if (id==MHZ || id==FREQ) printf (" unit=\"MHz\"");
            if (id==BAT) printf (" unit=\"minute\"");
            if (id==FAN) printf (" unit=\"rpm\"");
            if (id==VOLT) printf (" unit=\"V\"");
            if (id==TEMP) printf (" unit=\"degree Celsius\"");
            if (wrap) puts (">");
            if (id==IRQ) puts ("\t\t\t\t\t<int-global per=\"second\">");
        }
        rows (a,b,id,level);
        if (id==MEM && opt.want[SWSPACE]) rows (a,b,SWSPACE,level);
        if (json) {
            if (array) { putchar ('\n'); tabs (level); }
            putchar (array ? ']' : '}');
        } else if (wrap) {
            if (id==IRQ) puts ("\t\t\t\t\t</int-global>");
            tabs (level);
            printf ("</%s>\n",tag);
        } else if (!array) puts ("/>");
    }
}

static void
document_head (Date date)
{
    const char *keys[] = {"nodename","sysname","release","machine","number-of-cpus","file-date","file-utc-time","timezone"};
    char number[24];
    snprintf (number,sizeof number,"%d",cpus);
    const char *v[] = {(char *)header+208,(char *)header+143,(char *)header+273,(char *)header+338,
                       number,date.date,date.clock,(char *)header+403};
    if (json) printf ("{\"sysstat\": {\n\t\"hosts\": [\n\t\t{\n");
    else printf ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<sysstat\nxmlns=\"https://sysstat.github.io\"\n"
                 "xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n"
                 "xsi:schemaLocation=\"https://sysstat.github.io https://sysstat.github.io/sysstat.xsd\">\n"
                 "\t<sysdata-version>3.16</sysdata-version>\n\t<host nodename=\"%s\">\n",v[0]);
    for (int i=!json; i<8; i++) {
        if (json) {
            tabs (3);
            field (keys[i],v[i],i!=4);
            if (i!=7) printf (",\n");
        } else printf ("\t\t<%s>%s</%s>\n",keys[i],v[i],keys[i]);
    }
}

static int
in_range (Stamp t)
{
    if (zone=='T' || zone=='t') return chosen (t);
    time_t epoch = t.epoch;
    struct tm tm;
    if (!gmtime_r (&epoch,&tm)) return 0;
    t.hour=tm.tm_hour; t.min=tm.tm_min; t.sec=tm.tm_sec;
    opt.original=1;
    int ok=chosen (t);
    opt.original=0;
    return ok;
}

static void
event (Stamp s)
{
    Date d = date_of (s);
    char sep = mode=='p' ? '\t' : ';';
    if (mode=='r') printf ("%s; ",d.text);
    else printf ("%s%c-1%c%s%c",header+208,sep,sep,d.text,sep);
    if (s.kind==4) printf ("COM %.64s\n",comment);
    else printf ("LINUX-RESTART%c(%u CPU)\n",mode=='r' ? ' ' : '\t',restarted>1 ? restarted-1 : 1);
}

static void
timestamp_fields (Date d)
{
    if (json) printf ("\"date\": \"%s\", \"time\": \"%s\", \"tz\": \"%s\", ",d.date,d.clock,d.tz);
    else printf (" date=\"%s\" time=\"%s\" tz=\"%s\"",d.date,d.clock,d.tz);
}

static void
document_events (int kind)
{
    const char *tag = kind==2 ? "restarts" : "comments", *name = kind==2 ? "boot" : "comment";
    if (json) printf (",\n\t\t\t\"%s\": [",tag);
    else printf ("\t\t<%s>\n",tag);
    Sample s={0};
    if (fseek (stream,first_record,SEEK_SET)) invalid ();
    int n=0;
    finish_partial=1;
    while (!ss_stopped && read_sample (&s,CPU)) {
        if (s.stamp.kind!=kind || !in_range (s.stamp)) continue;
        if (json) printf ("%s\n\t\t\t\t{\n\t\t\t\t\t\"%s\": {",n++ ? "," : "",name);
        else printf ("\t\t\t<%s",name);
        timestamp_fields (date_of (s.stamp));
        if (kind==4) field ("com",comment,1);
        else {
            char buf[24];
            snprintf (buf,sizeof buf,"%u",restarted>1 ? restarted-1 : 1);
            field ("cpu_count",buf,0);
        }
        if (json) printf ("}\n\t\t\t\t}");
        else puts ("/>");
    }
    clear_sample (&s);
    if (json) printf ("\n\t\t\t]");
    else printf ("\t\t</%s>\n",tag);
}

static Stamp begin_time, end_time;
static int reports, baseline_debug, empty_graph;
static byte sampled[LIMIT];
static void
output (Sample *a, Sample *b, int only)
{
    Date d = date_of (b->stamp);
    ss_count dt = ss_minus (b->stamp.up,a->stamp.up);
    ss_count interval = dt/100 + (dt%100>=50);
    if (json || xml) {
        if (json) printf ("%s\n\t\t\t\t{\n\t\t\t\t\t\"timestamp\": {",reports++ ? "," : "");
        else printf ("\t\t\t<timestamp");
        timestamp_fields (d);
        if (json) printf ("\"interval\": %llu}",interval);
        else printf (" interval=\"%llu\">\n",interval);
        document_rows (a,b);
        if (json) printf ("\n\t\t\t\t}");
        else puts ("\t\t\t</timestamp>");
        return;
    }
    if (mode=='g') {
        for (int j=0; order[j]; j++) {
            int id=order[j];
            if (opt.want[id] && id!=IRQ && id!=TTY && id!=USB && id!=FREQ &&
                !(id==FS && opt.want[MOUNTS]) && b->rows[source (id)]) sampled[id]=1;
        }
    }
    char sep = mode=='p' ? '\t' : ';';
    if (mode=='r') snprintf (prefix,sizeof prefix,"%s",d.text);
    else snprintf (prefix,sizeof prefix,"%s%c%llu%c%s",header+208,sep,interval,sep,d.text);
    if (horizontal) fputs (prefix,stdout);
    if (only) rows (a,b,only,0);
    else for (int j=0; order[j]; j++)
        if (opt.want[order[j]]) rows (a,b,order[j],0);
    if (horizontal) putchar ('\n');
}

/* Text tables are replayed independently. Structured formats use a single
   pass over all counters, with separate passes for comments and restarts. */
static long
scan (int id, Stamp *restart)
{
    Sample pair[2]={0}, *prev=NULL, *cur=pair;
    if (fseek (stream,first_record,SEEK_SET)) invalid ();
    long next=0, count=0;
    int after_restart=0;
    ss_count target=0, last=0, step=ss.interval>0 ? ss.interval*100 : 0;
    while (!ss_stopped && !ferror (stdout)) {
        finish_partial=(json || xml || mode=='g') && prev;
        json_open=json;
        int kind=read_sample (cur,source (id));
        if (!kind) break;
        Stamp s=cur->stamp;
        if (mode=='r' && debug && (prev || !baseline_debug)) {
            char info[192];
            snprintf (info,sizeof info,"# uptime_cs; %llu; ust_time; %llu; extra_next; 0; record_type; %d; HH:MM:SS; %02u:%02u:%02u\n",
                    s.up,s.epoch,s.kind,s.hour,s.min,s.sec);
            ss_paint (event_colour (0),info,"");
        }
        if (kind==2) {
            if (json || xml || mode=='g') {
                if (mode=='g') after_restart=1;
                prev=NULL;
                count=0;
                if (restarted && restarted<=NCPU+1) cpus=restarted>1 ? restarted-1 : 1;
                continue;
            }
            *restart=s;
            next=ftell (stream);
            break;
        }
        if (!in_range (s)) {
            if (json && prev && kind==1 && opt.end>=0 && (!ss.count || count!=ss.count)) {
                printf ("%s\n\t\t\t\t{\n\t\t\t\t}",reports++ ? "," : "");
                prev=NULL;
                count=0;
            }
            continue;
        }
        if (kind==4) {
            if (opt.comments && !json && !xml && mode!='g') event (s);
            continue;
        }
        if (!prev) {
            if (mode=='d') db_heading (id);
            baseline_debug=1;
            target=s.up+step;
            if (mode=='g' && !begin_time.kind) begin_time=s;
        } else {
            if (ss.count>0 && count==ss.count) continue;
            ss_count half=ss_minus (s.up,last)/2;
            last=s.up;
            if (step && after_restart) {
                /* Draw the first point after a restart, then resume the
                   spacing of the original time axis. */
                ss_count elapsed=ss_minus (s.epoch,begin_time.epoch)*100;
                target=s.up+step-elapsed%step;
            } else if (step && target>s.up && target-s.up>half) {
                if (json) printf ("%s\n\t\t\t\t{\n\t\t\t\t}",reports++ ? "," : "");
                continue;
            }
            if (step && !after_restart) target+=((ss_minus (s.up,target)+half)/step+1)*step;
            if (mode=='r' && debug) {
                int src=source (id);
                unsigned n=cur->rows[src];
                char info[160];
                snprintf (info,sizeof info,"# name; A_%s; nr_curr; %u; nr_alloc; %u; nr_ini; %u\n",activity_name[src],n,n,types[src].rows);
                ss_paint (event_colour (0),info,"");
            }
            output (prev,cur,id);
            after_restart=0;
            count++;
            if (mode=='g' && count==ss.count) break;
        }
        last=s.up;
        prev=cur;
        cur=cur==pair ? pair+1 : pair;
    }
    if (mode=='g' && prev && !end_time.kind) {
        empty_graph=1;
        output (prev,prev,id);
    }
    clear_sample (pair);
    clear_sample (pair+1);
    return next;
}

static void draw (void);
static int
sadf_main (int argc, char **argv)
{
    int rc=parse (argc,argv);
    if (rc>=0) return rc;
    rc=open_data ();
    if (rc) return rc;
    if (mode=='c') { fputs ("\nFile format already up-to-date\n",stderr); return 0; }
    for (int i=0; i<4; i++) header[143+65*i+64]=0;
    header[411]=0;
    int saved=zone;
    zone=0;
    Date date=date_of ((Stamp){.epoch=wide (header+76,0)});
    zone=saved;
    time_t created=wide (header+76,0);
    struct tm local;
    if (!localtime_r (&created,&local)) invalid ();
    if (opt.original) {
        if (small (header,25)>8099 || header[141]>11 || header[140]>31) invalid ();
        local.tm_year=small (header,25);
        local.tm_mon=header[141];
        local.tm_mday=header[140];
    }
    strftime (date.date,sizeof date.date,"%Y-%m-%d",&local);
    if (mode=='H' || mode=='g') opt.original=0;
    if (mode=='g' || xml) {
        /* Keep strings from the archive out of markup. */
        for (int i=143; i<411; i++)
            if (header[i] && strchr ("<>&\"",header[i])) header[i]='_';
    }
    if (mode=='H') { metadata (date); return 0; }
    int metadata_only=header_only && (json || xml || mode=='g');
    if (first_record<0 && !metadata_only) {
        errno=ESPIPE;
        perror ("lseek");
        return 2;
    }
    if (!available () && !metadata_only) {
        fprintf (stderr,"Requested activities not available in file %s\n",opt.path);
        return 1;
    }
    ss_start_clock ();
    if (json || xml) {
        document_head (date);
        if (!header_only) {
            if (json) printf (",\n\t\t\t\"statistics\": [");
            else puts ("\t\t<statistics>");
            scan (0,NULL);
            if (json) printf ("\n\t\t\t]");
            else puts ("\t\t</statistics>");
            document_events (2);
            if (opt.comments) document_events (4);
        }
        puts (json ? "\n\t\t}\n\t]\n}}" : "\t</host>\n</sysstat>");
    } else if (mode=='g') {
        if (!header_only) scan (0,NULL);
        draw ();
    } else while (!ss_stopped) {
        long next=0;
        Stamp restart={0};
        baseline_debug=0;
        if (horizontal) next=scan (0,&restart);
        else for (int j=0; order[j] && !ss_stopped; j++)
            if (opt.want[order[j]]) next=scan (order[j],&restart);
        if (next<=first_record) break;
        if (in_range (restart)) event (restart);
        if (restarted && restarted<=NCPU+1) cpus=restarted>1 ? restarted-1 : 1;
        first_record=next;
    }
    return 0;
}

/* Retain only plotted values. Each activity can have several vertically
   aligned views with independent scales. */
typedef struct {
    ss_count start, end;
    double v[18], initial;
} Point;
typedef struct {
    int id, n;
    double initial;
    size_t count, cap;
    Point *points;
    char name[256], fmt[19];
} Graph;

static Graph *graphs[LIMIT];
static unsigned graph_count[LIMIT];
static size_t graph_bytes;

static const char *const graph_titles[LIMIT] = {
    [CPU]="CPU utilization",[TASK]="Task creation and switching activity",[SWAP]="Swap activity",
    [MEM]="Memory utilization",[SWSPACE]="Swap utilization",[HUGE]="Huge pages utilization",
    [LOAD]="Queue length",[IO]="I/O and transfer rate statistics",[TABLE]="Kernel tables statistics",
    [PAGE]="Paging activity",[DISK]="Block devices statistics",[NET]="Network interfaces statistics",
    [ERRNET]="Network interfaces errors statistics",[MHZ]="CPU clock frequency",
    [NFS]="NFS client statistics",[NFSD]="NFS server statistics",[SOCK]="IPv4 sockets statistics",
    [IP]="IPv4 traffic statistics",[EIP]="IPv4 traffic errors statistics",
    [ICMP]="ICMPv4 traffic statistics",[EICMP]="ICMPv4 traffic errors statistics",
    [TCP]="TCPv4 traffic statistics",[ETCP]="TCPv4 traffic errors statistics",[UDP]="UDPv4 traffic statistics",
    [SOCK6]="IPv6 sockets statistics",[IP6]="IPv6 traffic statistics",[EIP6]="IPv6 traffic errors statistics",
    [ICMP6]="ICMPv6 traffic statistics",[EICMP6]="ICMPv6 traffic errors statistics",[UDP6]="UDPv6 traffic statistics",
    [SOFT]="Software-based network processing statistics",[FS]="Filesystems statistics",[MOUNTS]="Filesystems statistics",
    [FC]="Fibre Channel HBA statistics",[FAN]="Fans speed",[TEMP]="Devices temperature",
    [VOLT]="Voltage inputs statistics",[BAT]="Batteries capacity",[PCPU]="Pressure-stall CPU statistics",
    [PIO]="Pressure-stall I/O statistics",[PMEM]="Pressure-stall memory statistics"
};
static const char *const sizes[LIMIT] = {
    [TASK]="11",[MEM]="313135",[SWSPACE]="311",[LOAD]="213",[IO]="43",[TABLE]="31",
    [PAGE]="2242",[HUGE]="41",[DISK]="13211",[NET]="2231",[ERRNET]="2223",
    [NFS]="222",[NFSD]="23222",[SOCK]="15",[IP]="422",[EIP]="323",[ICMP]="2444",
    [EICMP]="222222",[TCP]="22",[ETCP]="23",[UDP]="22",[IP6]="4222",[EIP6]="4223",
    [ICMP6]="23534",[EICMP6]="122222",[UDP6]="22",[SOFT]="231",[FS]="2221",[MOUNTS]="2221",
    [FC]="22",[TEMP]="11",[VOLT]="11",[PCPU]="31",[PIO]="3131",[PMEM]="3131"
};
static char palette[][7] = {
    "000000","1a1aff","1affb2","b21aff","1ab2ff","ff1a1a","ffb31a","b2ff1a",
    "efefef","000000","1a1aff","1affb2","b21aff","1ab2ff","ff1a1a","ffb31a",
    "bebebe","000000","000000","ffffff","000000","000000","000000","000000"
};

static void
custom_palette (void)
{
    const char *keys="0123456789ABCDEFGHIKLTWX";
    const char *s=getenv ("S_COLORS_PALETTE");
    while (s && *s) {
        size_t n=strcspn (s,":");
        const char *p=strchr (keys,*s);
        if (p && n==8 && s[1]=='=' && strspn (s+2,"0123456789abcdefABCDEF")==6) {
            for (int i=0; i<6; i++) palette[p-keys][i]=tolower ((unsigned char)s[i+2]);
        }
        s+=n;
        if (*s) s++;
    }
}

static const char *
colour (int k)
{
    static const char *const colours[] = {"00cc00","ff00bf","00ffff","ff0000","e85f00","0000ff","006020",
        "7030a0","ffff00","666635","d60093","00bfbf","cc3300","50040f","ffffbf","193d55"};
    static const char *const grey[] = {"696969","bebebe","000000","a9a9a9","708090","c0c0c0","808080","d3d3d3","909090"};
    return custom ? palette[k%16] : bw ? grey[k%9] : colours[k%16];
}

static void
graph_row (int id, unsigned i, const char *name, Values *v, Stamp a, Stamp b, const byte *old)
{
    if (!v->n || id==TTY || id==FREQ) return;
    if (!begin_time.kind) begin_time=a;
    end_time=b;
    if (i>=graph_count[id]) {
        unsigned n=i+1;
        Graph *p=realloc (graphs[id],n*sizeof *p);
        if (!p) _exit (4);
        memset (p+graph_count[id],0,(n-graph_count[id])*sizeof *p);
        graphs[id]=p;
        graph_count[id]=n;
    }
    Graph *g=graphs[id]+i;
    if (!g->count) {
        g->id=id;
        g->n=(id==BAT || id==FAN) ? 1 : v->n-(id==CPU && !showidle);
        strcpy (g->name,name);
        for (char *p=g->name; *p; p++) if (*p=='<' || *p=='>' || *p=='&') *p='_';
    }
    if (g->count==g->cap) {
        size_t grow=g->cap ? g->cap : 4;
        graph_bytes+=grow*sizeof (Point);
        if (graph_bytes>128*1024*1024) _exit (4);
        g->cap+=grow;
        g->points=realloc (g->points,g->cap*sizeof (Point));
        if (!g->points) _exit (4);
    }
    Point *p=g->points+g->count++;
    if (id==MHZ) p->initial=wide (old,0)/100.;
    if (id==FAN) memcpy (&p->initial,old,8);
    p->start=a.epoch;
    p->end=b.epoch;
    static const int queue[]={0,5,1,2,3,4}, swap[]={0,1,3,2,4}, huge[]={0,1,3,4,2};
    for (int k=0; k<g->n; k++) {
        static const int errors[]={0,1,3,4,7,8,2,5,6}, fs[]={0,1,3,2,4,5,6};
        int j=id==ERRNET ? errors[k] : source (id)==FS ? fs[k] : id==LOAD ? queue[k] : id==SWSPACE ? swap[k] : id==HUGE ? huge[k] : k;
        g->fmt[k]=v->fmt[j];
        if (id==HUGE && k<4) g->fmt[k]='i';
        if (source (id)==FS && (j==4 || j==5)) g->fmt[k]='n';
        p->v[k]=v->value[j]/(g->fmt[k]=='K' ? 1024 : source (id)==FS && (j==4 || j==5) ? 1000 : 1);
    }
}

static const char *fg, *bg, *grid, *title;
static ss_count origin, duration;
static double sx;

static void
axes (double max, int bars)
{
    double sy=200/max;
    if (debug) puts ("<!-- Hgrid -->");
    double step=25;
    if (!bars) {
        double unit=1;
        while (unit<1e300 && unit*30<=max) unit*=10;
        step=unit*(int)(max/(3*unit));
    }
    for (int i=0; i<=10; i++) {
        double y=max<3 ? (int)(max*100*i/3+.5)/100. : step*i;
        if (max<3 ? i>3 : y>max) break;
        if (i) printf ("<polyline points=\"0,%.2f 720,%.2f\" style=\"vector-effect: non-scaling-stroke; stroke: #%s\" transform=\"scale(1,-%f)\"/>\n",y,y,grid,sy);
        printf ("<text x=\"0\" y=\"%d\" style=\"fill: #%s; stroke: none; font-size: 12px; text-anchor: end\">%.*f.</text>\n",
                -(int)(y*sy),fg,max<3 ? 2 : 0,y);
    }
    if (debug) puts ("<!-- Vgrid -->");
    ss_count stride=oneday ? 7200 : duration>=10 ? duration/10 : 1;
    for (ss_count x=0; x<=duration; x+=stride) {
        printf ("<polyline points=\"%llu,0 %llu,-200\" style=\"vector-effect: non-scaling-stroke; stroke: #%s\" transform=\"scale(%f,1)\"/>\n",x,x,grid,sx);
        int px=(int)(x*sx);
        if (oneday)
            printf ("<text x=\"%d\" y=\"15\" style=\"fill: #%s; stroke: none; font-size: 14px; text-anchor: start\">%2llu:00</text>\n",px-15,fg,(origin/3600+x/3600)%24);
        else {
            Stamp stamp={.epoch=origin+x};
            if (zone=='t') {
                int t=(begin_time.hour*3600+begin_time.min*60+begin_time.sec+x)%86400;
                stamp.hour=t/3600; stamp.min=t/60%60; stamp.sec=t%60;
            }
            printf ("<text x=\"%d\" y=\"10\" style=\"fill: #%s; stroke: none; font-size: 12px; text-anchor: start\" transform=\"rotate(45,%d,0)\">%s</text>\n",px,fg,px,date_of (stamp).clock);
        }
    }
    printf ("<text x=\"-10\" y=\"30\" style=\"fill: #%s; stroke: none; font-size: 12px; text-anchor: end\">%s</text>\n",title,date_of (begin_time).tz);
    if (debug) puts ("<!-- Graphs -->");
}

static void
plot (Graph *g, int first, int stop, int view, int position, char **names)
{
    int id=g->id, x=packed ? 1060*position : 0, y=packed ? 0 : 310*position;
    double low[18], high[18], factor[18], max=0;
    int bars=id==CPU || id==BAT || (source (id)==FS && view==1) || (stop-first==1 && g->fmt[first]=='p');
    const char *heading=graph_titles[id] ? graph_titles[id] : section[id];
    char buf[128];
    if (id==TASK) heading=view ? "Switching activity" : "Task creation";
    else if (id==LOAD) heading=view==2 ? "Load average statistics" : view ? "Task list statistics" : "Queue length";
    else if (id>=PCPU && id<=PMEM) {
        snprintf (buf,sizeof buf,"%s %s (%s)",id==PCPU ? "CPU" : id==PIO ? "I/O" : "Memory",
                  view%2 ? "stall time" : "pressure trends",view<2 ? "some tasks" : "full");
        heading=buf;
    } else if (sizes[id]) {
        snprintf (buf,sizeof buf,"%s (%d)",heading,view+1);
        heading=buf;
    }
    for (int k=first; k<stop; k++) {
        low[k]=high[k]=g->points[0].v[k];
        for (size_t j=1; j<g->count; j++) {
            double v=g->points[j].v[k];
            if (v<low[k]) low[k]=v;
            if (v>high[k]) high[k]=v;
        }
        if (high[k]>max) max=high[k];
    }
    if (bars) max=100;
    else if (!(max>0)) max=1;
    else if (max<0.03) max=0.03;
    if (max>1e100) invalid ();
    printf ("<rect x=\"%d\" y=\"%d\" height=\"300\" width=\"1050\" fill=\"#%s\"/>\n",x,y,bg);
    printf ("<text x=\"%d\" y=\"%d\" style=\"fill: #%s; stroke: none\">%s",x,y+20,title,heading);
    if (*g->name) printf (" [%s]",g->name);
    printf ("\n<tspan x=\"%d\" y=\"%d\" style=\"fill: #%s; stroke: none; font-size: 12px\">(Min, Max values)</tspan>\n</text>\n",x+795,y+25,title);
    if (empty_graph) {
        printf ("<text x=\"%d\" y=\"%d\" style=\"fill: #ff0000; stroke: none\">No data</text>\n",x,y+50);
        return;
    }
    printf ("<polyline points=\"%d,%d %d,%d %d,%d\" style=\"fill: #%s; stroke: #%s; stroke-width: 2\"/>\n",
            x+70,y+50,x+70,y+250,x+790,y+250,bg,fg);
    for (int k=first; k<stop; k++) {
        char multiplier[32]="";
        factor[k]=1;
        if (autoscale && !bars && high[k]>0) {
            while (factor[k]<1e18 && high[k]*factor[k]*10<=max) factor[k]*=10;
            if (factor[k]>1) snprintf (multiplier,sizeof multiplier," x%.0f",factor[k]);
        }
        int dec=g->fmt[k]=='i' || g->fmt[k]=='m' || id==FAN || (id==TEMP && !k) ? 0 : 2;
        printf ("<text x=\"%d\" y=\"%d\" style=\"fill: #%s; stroke: none; font-size: 12px\">%s%s (%.*f, %.*f)</text>\n",
                x+795,y+50+15*(k-first),colour (bw ? k-first : k),names[k],multiplier,dec,low[k]*factor[k],dec,high[k]*factor[k]);
    }
    if (showinfo) {
        time_t t=begin_time.epoch;
        struct tm tm;
        localtime_r (&t,&tm);
        printf ("<text x=\"%d\" y=\"%d\" style=\"fill: #%s; text-anchor: end; stroke: none; font-size: 14px\">%s\n"
                "<tspan x=\"%d\" y=\"%d\" style=\"fill: #%s; text-anchor: end; stroke: none; font-size: 14px\">%s</tspan>\n</text>\n",
                x+1045,y+250,title,header+208,x+1045,y+264,title,ss_date (&tm));
    }
    printf ("<g transform=\"translate(%d,%d)\">\n",x+70,y+250);
    axes (max,bars);
    for (int k=first; k<stop; k++) {
        if (bars && !high[k]) continue;
        if (bars) printf ("<g style=\"fill: #%s; stroke: none\" transform=\"scale(%f,-2.000000)\">\n",colour (bw ? k-first : k),sx);
        else printf ("<path d=\"");
        for (size_t j=0; j<g->count; j++) {
            Point *p=g->points+j;
            if (bars) {
                if (p->v[k]<=0) continue;
                double bottom=0;
                if (id==CPU) for (int m=first; m<k; m++) bottom+=p->v[m];
                printf ("<rect x=\"%llu\" y=\"%.2f\" height=\"%.2f\" width=\"%llu\"/>",
                        ss_minus (p->start,origin),bottom,p->v[k],ss_minus (p->end,p->start));
            } else {
                int move=!j || p->start!=g->points[j-1].end;
                if (move && (id==FAN || id==MHZ)) {
                    printf (" M%llu,%.2f",ss_minus (p->start,origin),p->initial);
                    move=0;
                }
                printf (" %c%llu,%.*f",move ? 'M' : 'L',ss_minus (p->end,origin),g->fmt[k]=='i' ? 0 : 2,p->v[k]);
            }
        }
        if (bars) puts ("\n</g>");
        else printf ("\" style=\"vector-effect: non-scaling-stroke; stroke: #%s; stroke-width: 1; fill-opacity: 0\" transform=\"scale(%f,-%f)\"/>\n",colour (bw ? k-first : k),sx,200*factor[k]/max);
    }
    puts ("</g>");
}

static void
draw (void)
{
    if (custom) custom_palette ();
    fg=custom ? palette[23] : bw ? "000000" : "ffffff";
    bg=custom ? palette[19] : bw ? "ffffff" : "000000";
    title=custom ? palette[21] : bw ? "000000" : "ffff00";
    grid=custom ? palette[16] : bw ? "bebebe" : "202020";
    puts ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
          "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" \"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">");
    printf ("<svg xmlns=\"http://www.w3.org/2000/svg\"");
    if (header_only) { puts (">\n</svg>"); return; }
    origin=begin_time.epoch;
    duration=ss_minus (end_time.epoch,origin);
    if (oneday) {
        time_t t=origin;
        struct tm tm;
        localtime_r (&t,&tm);
        origin=ss_minus (origin,tm.tm_hour*3600+tm.tm_min*60+tm.tm_sec);
        duration=86400;
    }
    sx=duration ? 720./duration : 1;
    int width=1, views=0, toc=0;
    for (int id=1; id<LIMIT; id++) {
        if (!sampled[id] || (id==SWSPACE && sampled[MEM])) continue;
        int n=sizes[id] ? strlen (sizes[id]) : 1;
        if (id==MEM || id==SWSPACE) n=packed ? 6 : 9;
        if (packed && width<n) width=n;
        int count=0;
        for (unsigned i=0; i<graph_count[id]; i++) count+=graphs[id][i].count!=0;
        if (processor_table (id)) count=cpus+1;
        else if (!count) count=1;
        if (packed && id==MEM && graph_count[SWSPACE]) count++;
        views+=(packed ? 1 : n)*count;
        if (showtoc) toc+=20;
    }
    if (showtoc) printf (" xmlns:xlink=\"http://www.w3.org/1999/xlink\"");
    printf (" width=\"%d\" height=\"%d\" fill=\"black\" stroke=\"#%s\" stroke-width=\"1\">\n",width*1060,
            height>0 ? height : views ? 60+toc+310*views : 100,custom ? palette[20] : bw ? "000000" : "808080");
    printf ("<text x=\"0\" y=\"30\" text-anchor=\"start\" stroke=\"#%s\">",custom ? palette[17] : bw ? "000000" : "a52a2a");
    file_head ();
    puts ("</text>");
    if (!views) {
        puts ("<text x= \"0\" y=\"60\" text-anchor=\"start\" stroke=\"#ff0000\">No data!</text>\n<!-- Actual canvas height: 60 -->\n</svg>");
        return;
    }
    int y=60, serial[LIMIT]={0};
    if (showtoc) for (int j=0; order[j]; j++) {
        int id=order[j], src=source (id);
        if (!sampled[id] || (id==SWSPACE && sampled[MEM])) continue;
        printf ("<a xlink:href=\"#g%d-0\" xlink:title=\"A_%s\">\n<text x=\"10\" y=\"%d\">%s</text></a>\n",
                src,activity_name[src],y,src==MEM ? "Memory and/or swap utilization" : id==LOAD ? "Queue length and load average statistics" : graph_titles[id] ? graph_titles[id] : section[id]);
        y+=20;
    }
    for (int j=0; order[j]; j++) {
        int id=order[j], src=source (id);
        if (!graph_count[id]) continue;
        for (unsigned i=0; i<graph_count[id]; i++) {
            Graph *g=graphs[id]+i;
            if (!g->count || (empty_graph && (skipempty || i || id==NET || id==ERRNET ||
                id==DISK || src==FS || id==FC))) continue;
            if (debug) printf ("<!-- Name: A_%s -->\n",activity_name[src]);
            char buf[512], *s=buf, *names[18];
            const char *labels=id==LOAD ? "runq-sz blocked plist-sz ldavg-1 ldavg-5 ldavg-15" :
                id==SWSPACE ? "MBswpfree MBswpused MBswpcad %swpused %swpcad" :
                id==ERRNET ? "rxerr/s txerr/s rxdrop/s txdrop/s rxfifo/s txfifo/s coll/s txcarr/s rxfram/s" :
                source (id)==FS ? "MBfsfree MBfsused %ufsused %fsused Ifree/1000 Iused/1000 %Iused" :
                id==HUGE ? "kbhugfree kbhugused kbhugrsvd kbhugsurp %hugused" : columns (id);
            snprintf (buf,sizeof buf,"%s",labels);
            for (int k=0; k<g->n; k++) {
                names[k]=strsep (&s," ");
                if (!names[k]) invalid ();
                if (id!=HUGE && !strncmp (names[k],"kb",2)) memcpy (names[k],"MB",2);
            }
            int pos=0;
            for (int k=0, view=0; k<g->n; view++) {
                int stop=sizes[id] ? k+sizes[id][view]-'0' : g->n;
                if (stop>g->n || stop<=k) invalid ();
                int active=!skipempty;
                for (size_t t=0; !active && t<g->count; t++)
                    for (int m=k; m<stop; m++) if (g->points[t].v[m]) active=1;
                if (active) {
                    if (debug) printf ("<!-- View %d -->\n",view+1);
                    if (!pos) printf ("<g id=\"g%d-%d\" transform=\"translate(0,%d)\">\n",src,serial[src]++,y);
                    plot (g,k,stop,view,pos++,names);
                }
                k=stop;
            }
            if (pos) {
                puts ("</g>");
                y+=310*(packed ? 1 : pos);
            }
        }
    }
    if (y==60) puts ("<text x= \"0\" y=\"60\" text-anchor=\"start\" stroke=\"#ff0000\">No data!</text>");
    printf ("<!-- Actual canvas height: %d -->\n</svg>\n",y);
}
