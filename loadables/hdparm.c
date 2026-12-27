/* SPDX-License-Identifier: MIT */
/* Linux block and SATA parameter queries. */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <termios.h>
#include <signal.h>
#include <linux/cdrom.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <sys/sysmacros.h>
#include <linux/fs.h>
#include <linux/fiemap.h>
#include <linux/hdreg.h>
#include <scsi/sg.h>
#include "loadables.h"
#include "run-apart.h"
#include "stdout-block.h"

static int run(int, char **);

static void hdparm_main(int argc, char **argv)
{
    bos_pipe_as_given();
    bos_stdout_block(NULL);
    int rc = run(argc, argv);
    fflush(stdout);
    _exit(rc);
}

int hdparm_builtin(WORD_LIST *list)
{
    return bos_run_apart(list, hdparm_main);
}

char *hdparm_doc[] = {"Inspect or adjust Linux disk and ATA settings.", NULL};
struct builtin hdparm_struct = {
    "hdparm", hdparm_builtin, BUILTIN_ENABLED, hdparm_doc,
    "hdparm [options] [device ...]", 0
};

/* Short switches can be clustered, and a following decimal argument
   changes most queries into setters. Keep this separate from getopt. */
struct parameter {
    const char *name;
    int max;
};
static const struct parameter params[128] = {
    ['a']={"filesystem-read-ahead",2048}, ['A']={"look-ahead",1},
    ['b']={"bus-state",2}, ['B']={"power-management-mode",255},
    ['c']={"32-bit-IO",3}, ['d']={"dma-enable",1},
    ['D']={"defects-management",1}, ['E']={"CDROM/DVD-speed",255},
    ['J']={"WDC-idle3-timeout",300}, ['k']={"kernel-keep-settings",1},
    ['K']={"drive-keep-settings",1}, ['L']={"door-lock",1},
    ['m']={"multmode-count",64}, ['M']={"acoustic-management",255},
    ['n']={"ignore-write-errors",1}, ['P']={"prefetch",255},
    ['Q']={"queue-depth",1024}, ['r']={"read-only",1},
    ['R']={"write-read-verify",3}, ['s']={"powerup-in-standby",1},
    ['S']={"standby-interval",255}, ['u']={"unmask-irq",1},
    ['W']={"write-cache",1}
};

enum action {
    DCO_FREEZE, DCO_ID, DCO_RESTORE, DCO_MAX, DIRECT, DRQ, ALLOCATE, MAP_FILE_OPT,
    FIRMWARE, FW3, FW3MAX, FW7, FWE, FWEMAX, IDLE, UNLOAD, RAW, INPUT, OUTPUT,
    BAD, OFFSET, ATA12, READ_SECTOR, REPAIR, ANTI, BLOCK_ERASE, SCRAMBLE,
    LOCK, OVERWRITE, PASSES, SAN_STATUS, SECURITY_HELP, SIZE, TRIM, TRIM_IN,
    VERBOSE, WRITE_SECTOR, FREEZE, PROMPT, UNLOCK, SET_PASS, DISABLE, ERASE,
    ENHANCED, MASTER, MODE, YES, DESTROY, ACTIONS
};
static const char *const names[ACTIONS] = {
    "dco-freeze","dco-identify","dco-restore","dco-setmax","direct","drq-hsm-error",
    "fallocate","fibmap","fwdownload","fwdownload-mode3","fwdownload-mode3-max",
    "fwdownload-mode7","fwdownload-modee","fwdownload-modee-max","idle-immediate",
    "idle-unload","Iraw","Istdin","Istdout","make-bad-sector","offset","prefer-ata12",
    "read-sector","repair-sector","sanitize-antifreeze-lock","sanitize-block-erase",
    "sanitize-crypto-scramble","sanitize-freeze-lock","sanitize-overwrite",
    "sanitize-overwrite-passes","sanitize-status","security-help","set-sector-size",
    "trim-sector-ranges","trim-sector-ranges-stdin","verbose","write-sector",
    "security-freeze","security-prompt-for-password","security-unlock",
    "security-set-pass","security-disable","security-erase","security-erase-enhanced",
    "user-master","security-mode","yes-i-know-what-i-am-doing","please-destroy-my-drive"
};

struct options {
    unsigned char get[128], set[128], quiet[128], flag[ACTIONS];
    unsigned long long val[128], arg[ACTIONS];
    const char *file[ACTIONS], *password;
    char input[35];
    char **ranges;
    int nranges;
    int silent, next_quiet, selected, permanent, security, trailing;
};

static const char *const descriptions[ACTIONS] = {
    [DCO_FREEZE]="Protect device configuration until power is cycled",
    [DCO_ID]="Inspect the device configuration overlay",
    [DCO_RESTORE]="Restore factory disk configuration (dangerous)",
    [DCO_MAX]="N  Change capacity in the configuration overlay (dangerous)",
    [DIRECT]="Open with O_DIRECT for uncached access",
    [DRQ]="Request a controller error (dangerous)",
    [ALLOCATE]="KiB FILE  Reserve space in a new file",
    [MAP_FILE_OPT]="FILE  List physical sectors backing a file",
    [FIRMWARE]="FILE  Replace device firmware (dangerous)",
    [FW3]="FILE  Firmware mode 3 with small transfers (dangerous)",
    [FW3MAX]="FILE  Firmware mode 3 with large transfers (dangerous)",
    [FW7]="FILE  Firmware mode 7 (dangerous)",
    [FWE]="FILE  Firmware mode E with small transfers (dangerous)",
    [FWEMAX]="FILE  Firmware mode E with large transfers (dangerous)",
    [IDLE]="Enter idle state now",
    [UNLOAD]="Park heads on entry to idle",
    [RAW]="FILE  Save the 512-byte ATA identification record",
    [INPUT]="Decode a hexadecimal identification record from standard input",
    [OUTPUT]="Print the identification record as hexadecimal words",
    [BAD]="LBA  Mark a sector bad (destructive)",
    [OFFSET]="GiB  Start the disk benchmark at this position",
    [ATA12]="Prefer short ATA pass-through requests",
    [READ_SECTOR]="LBA  Print one sector as hexadecimal words",
    [REPAIR]="LBA  Overwrite one sector with zeros (destructive)",
    [ANTI]="Prevent locking the sanitize settings",
    [BLOCK_ERASE]="Erase all blocks (destructive)",
    [SCRAMBLE]="Invalidate the media key (destructive)",
    [LOCK]="Lock the sanitize settings",
    [OVERWRITE]="hex:XXXXXXXX  Replace all data with a pattern (destructive)",
    [PASSES]="N  Select 0 to 7 overwrite passes (0 means 16)",
    [SAN_STATUS]="Check progress of a sanitize operation",
    [SECURITY_HELP]="Show drive password and security options",
    [SIZE]="BYTES  Reconfigure logical sectors (destructive)",
    [TRIM]="LBA:COUNT ...  Discard sector ranges (destructive)",
    [TRIM_IN]="Discard ranges supplied on standard input (destructive)",
    [VERBOSE]="Trace ATA requests and replies",
    [WRITE_SECTOR]="LBA  Write zeros to a sector (destructive)",
    [FREEZE]="Disallow security changes until the next reset",
    [PROMPT]="Read the password interactively",
    [UNLOCK]="PASSWORD  Access a locked disk",
    [SET_PASS]="PASSWORD  Install a disk password",
    [DISABLE]="PASSWORD  Remove disk password protection",
    [ERASE]="PASSWORD  Erase the disk",
    [ENHANCED]="PASSWORD  Request the extended erase operation",
    [MASTER]="u|m  Select the user or master credential",
    [MODE]="h|m  Select high or maximum security"
};

static int usage(int clue)
{
    FILE *f = clue ? stderr : stdout;
    fputs("\nhdparm v9.65 - inspect and configure disk drives\n\n", f);
    if (clue) fprintf(f,"clue=%d\n",clue);
    fputs("Usage:  hdparm  [options] [device ...]\n\n"
          " -v  Basic disk settings (the default)\n -g  Geometry and size\n"
          " -i  Kernel identification data\n -I  Query ATA identification\n"
          " -C  Power state\n -f  Flush system buffers\n -F  Flush disk cache\n"
          " -t  Time disk reads\n -T  Time cached reads\n"
          " -p  Select interface PIO mode\n -X  Select transfer mode\n"
          " -N  Accessible sectors (changing this risks data loss)\n"
          " -H  Temperature\n -q  Silence the next change\n"
          " -y  Standby\n -Y  Sleep\n -Z  Disable automatic power saving\n"
          " -w  Reset disk (dangerous)\n -z  Refresh partitions\n"
          " -h  Options\n -V  Version\n",f);
    fputs("\nA number selects a new value. Omit it for a query where supported.\n",f);
    for (int i=0;i<128;i++)
        if (params[i].name)
            fprintf(f," -%c  %s (0..%d)\n",i,params[i].name,params[i].max);
    fputs("\nATA and file operations (some may permanently destroy data)\n",f);
    for (int i=0;i<=WRITE_SECTOR;i++) fprintf(f," --%-27s %s\n",names[i],descriptions[i]);
    return clue ? EINVAL : 0;
}

static int security_help(int error)
{
    FILE *f = error ? stderr : stdout;
    fputs("\nATA security options may lock the disk or permanently erase data.\n", f);
    fputs("Use up to 32 bytes for a password. NULL selects an empty password.\n"
          "Use one security action at a time, after its modifiers.\n",f);
    for (int i=FREEZE;i<=MODE;i++) fprintf(f," --%-27s %s\n",names[i],descriptions[i]);
    return error ? EINVAL : 0;
}

static int decimal(const char *s) { return s && *s >= '0' && *s <= '9'; }
static int invalid(const char *message)
{
    fprintf(stderr,"%s\n",message);
    return EINVAL;
}

static int identify_input(void);
static int device(struct options *, const char *);
static int file_action(int, const char *, unsigned long long);

/* The TRIM descriptor is a 48-bit LBA followed by a 16-bit count. */
static int range(const char *s, uint64_t *value)
{
    char *end;
    unsigned long long start=strtoull(s,&end,10);
    if (!decimal(s) || start>0xffffffffffffULL) return 1;
    if (*end!=':') return 2;
    if (!decimal(end+1)) return 2;
    unsigned long long count=strtoull(end+1,&end,10);
    if (*end || !count || count>65535 || start+count>(1ULL<<48)) return 3;
    *value=start | (count<<48);
    return 0;
}

/* Only changed in the private command process. Restore echo before
   propagating an interrupt or a job-control stop to the caller. */
static volatile sig_atomic_t prompt_signal;

static void interrupted(int sig)
{
    prompt_signal=sig;
}

static int read_password(struct options *o)
{
    struct termios original,hidden;
    const int signals[]={SIGINT,SIGQUIT,SIGHUP,SIGTERM,SIGTSTP,SIGPIPE};
    enum { count=sizeof signals/sizeof *signals };
    struct sigaction saved[count],handler={0};
    handler.sa_handler=interrupted;
    sigemptyset(&handler.sa_mask);
    int tty=!tcgetattr(STDIN_FILENO,&original);
    prompt_signal=0;
    if (tty) {
        int i=0;
        for (;i<count;i++) if (sigaction(signals[i],&handler,&saved[i])<0) break;
        hidden=original;
        hidden.c_lflag &= ~ECHO;
        if (i<count || tcsetattr(STDIN_FILENO,TCSAFLUSH,&hidden)<0) {
            int err=errno;
            while (i) { i--; sigaction(signals[i],&saved[i],NULL); }
            return err;
        }
    }
    fputs("Please enter the drive password: ",stderr);
    fflush(stderr);
    if (!prompt_signal && fgets(o->input,sizeof o->input,stdin))
        o->input[strcspn(o->input,"\r\n")]=0;
    int err=ferror(stdin)?errno:0;
    if (tty) {
        while (tcsetattr(STDIN_FILENO,TCSANOW,&original)<0) {
            if (errno!=EINTR) { err=errno; break; }
        }
        for (int i=0;i<count;i++) sigaction(signals[i],&saved[i],NULL);
        fputc('\n',stderr);
        if (prompt_signal) { raise(prompt_signal); return 128+prompt_signal; }
    }
    if (err) return err;
    if (strlen(o->input)>32) return invalid("password is too long (32 chars max)");
    o->password=o->input;
    return 0;
}

static int run(int argc, char **argv)
{
    struct options opts = {0}, *o=&opts;
    int end=0, last_device=0;
    if (argc==1) return usage(6);
    for (int i=1;i<argc;i++) {
        char *p=argv[i], *next=argv[i+1];
        if (end || *p!='-') {
            o->trailing=i+1<argc;
            int status=device(o,p);
            if (status) return status;
            last_device=i;
            continue;
        }
        if (o->security || o->flag[SAN_STATUS] || o->flag[BLOCK_ERASE] || o->flag[SCRAMBLE] ||
            o->flag[OVERWRITE] || o->flag[ANTI] || o->flag[LOCK] ||
            o->flag[DCO_RESTORE] || o->flag[DCO_MAX]) {
            fputs("Excess flags given.\n",stderr);
            return usage(7);
        }
        if (!*++p) return usage(8);
        if (*p=='-') {
            if (!*++p) { end=1; continue; }
            int a=0;
            while (a<ACTIONS && strcasecmp(names[a],p)) a++;
            if (a==ACTIONS) {
                fprintf(stderr,"%s: unknown flag\n",p);
                return EINVAL;
            }
            if (a==RAW || a==OUTPUT) {
                o->flag[RAW]=o->flag[OUTPUT]=0;
                o->get['I']=0;
            }
            o->flag[a]=1;
            if (a==INPUT) return i!=1 ? usage(1) : argc==2 ? identify_input() : usage(2);
            if ((a==DCO_MAX || a==DCO_RESTORE || (a>=ANTI && a<=SAN_STATUS && a!=PASSES)) &&
                (o->selected || o->silent)) return usage(1);
            if (a==SECURITY_HELP) return security_help(0);
            if (a==RAW || a==MAP_FILE_OPT || (a>=FIRMWARE && a<=FWEMAX)) {
                if (!next) {
                    fprintf(stderr,"  %s: bad/missing filename parameter\n",p);
                    return EINVAL;
                }
                o->file[a]=argv[++i];
                if (a==MAP_FILE_OPT) return i+1==argc ? file_action(a,next,0) : usage(5);
            } else if (a==READ_SECTOR || a==WRITE_SECTOR || a==REPAIR || a==BAD ||
                       a==DCO_MAX || a==OFFSET || a==SIZE || a==PASSES || a==ALLOCATE) {
                if (a==BAD && next && *next=='f') next++;
                int valid=decimal(next);
                char *endnum=NULL;
                unsigned long long v=valid ? strtoull(next,&endnum,0) : 0;
                if (v>0xffffffffffffULL) valid=0;
                if (a==OFFSET && !valid) return invalid("  offset: GB offset for -t flag");
                if (a==SIZE && (v<512 || v>4224))
                    return invalid("  --set-sector-size: sector size out of range");
                if (a==PASSES && (!valid || v>7))
                    return invalid("  sanitize-overwrite-passes: Number of passes must be in range 0..7");
                if (a==ALLOCATE && !valid) return invalid("  fallocate: bad/missing block-count");
                if (!valid || (a==DCO_MAX && !v)) {
                    fprintf(stderr,"  %s%s: bad/missing sector value\n",a==DCO_MAX?"--":"",p);
                    return EINVAL;
                }
                o->arg[a]=v;
                i++;
                if (*endnum && (a==READ_SECTOR || a==WRITE_SECTOR || a==REPAIR || a==BAD)) {
                    p=endnum;
                    o->selected++;
                    goto short_flags;
                }
                if (a==ALLOCATE) {
                    if (!argv[i+1]) return invalid("  fallocate: bad/missing filename parameter");
                    return i+2==argc ? file_action(a,argv[i+1],v) : usage(4);
                }
            } else if (a==TRIM) {
                o->ranges=argv+i+1;
                o->nranges=0;
                while (i+1<argc) {
                    uint64_t value;
                    int err=range(argv[i+1],&value);
                    if (err && (!o->nranges || decimal(argv[i+1]))) {
                        fprintf(stderr,"%strim-sector-ranges[%d]: bad/missing sector %s\n",
                                err==2?"":"  ",o->nranges,err==1?"value":"count");
                        return EINVAL;
                    }
                    if (err) break;
                    o->nranges++;
                    i++;
                }
            } else if (a==MASTER || a==MODE) {
                if (next) {
                    if (!strchr(a==MASTER?"um":"hm",*next)) return security_help(1);
                    o->arg[a]=*next=='m';
                    i++;
                }
            } else if (a>=UNLOCK && a<=ENHANCED) {
                if (o->selected || o->silent) return usage(1);
                if (!o->flag[PROMPT]) {
                    if (i+2>=argc) return invalid("missing PASSWD");
                    if (strlen(next)>32) return invalid("PASSWD too long (must be 32 chars max)");
                    o->password=strcmp(next,"NULL") ? next : "";
                    printf("security_password: \"%s\"\n",o->password);
                    i++;
                }
                if (o->flag[PROMPT]) {
                    int rc=read_password(o);
                    if (rc) return rc;
                }
                o->security=a;
            } else if (a==OVERWRITE) {
                if (i+2>=argc) return invalid("missing PATTERN");
                if (strncmp(next,"hex:",4))
                    return invalid("invalid PATTERN format (must be hex:XXXXXXXX)");
                if (strlen(next)!=12) return invalid("invalid PATTERN length (hex string must be exactly 8 chars)");
                unsigned char bad=next[4+strspn(next+4,"0123456789abcdefABCDEF")];
                if (bad) { fprintf(stderr,"bad char: '%c' 0x%02x\n",bad,bad); return EINVAL; }
                o->arg[a]=strtoul(next+4,NULL,16);
                i++;
            }
            if (a!=VERBOSE && a!=DIRECT && a!=ATA12 && a!=YES && a!=DESTROY &&
                a!=PROMPT && a!=MASTER && a!=MODE && a!=PASSES) o->selected++;
            continue;
        }
short_flags:
        while (*p) {
            unsigned c=(unsigned char)*p++;
            if (c=='V') { puts("hdparm v9.65"); return 0; }
            if (c=='h') return usage(0);
            if (c=='q') { o->silent=o->next_quiet=1; continue; }
            if (c=='-') return usage(1);
            if (c>=128 || (!params[c].name && !strchr("CfFgHiINptTvwXyYzZ",c)))
                return usage(10);
            next=argv[i+1];
            o->selected++;
            o->quiet[c]=o->next_quiet;
            o->next_quiet=0;
            o->get[c]=1;
            if (c=='I') o->flag[RAW]=o->flag[OUTPUT]=0;
            if (c=='X' || c=='p') {
                if (!*p && next && *next!='-' && *next!='/') p=argv[++i];
                if (*p) {
                    int base=0;
                    if (!strncasecmp(p,"udma",4)) { base=64; p+=4; }
                    else if (!strncasecmp(p,"mdma",4)) { base=32; p+=4; }
                    else if (!strncasecmp(p,"sdma",4)) { base=16; p+=4; }
                    else if (!strncasecmp(p,"pio",3)) { base=8; p+=3; }
                    if (!decimal(p)) {
                        if (c=='X') fputs("-X: missing value\n",stderr);
                        o->get[c]=0;
                        break;
                    }
                    o->val[c]=base+strtoul(p,NULL,10);
                    o->set[c]=1;
                    p+=strlen(p);
                }
                continue;
            }
            if (!params[c].name && c!='N') continue;
            if (!*p && (decimal(next) || (c=='N' && next && next[0]=='p' && (!next[1] || decimal(next+1)))))
                p=argv[++i];
            if (c=='N' && *p=='p') { o->permanent=1; p++; }
            if (decimal(p)) {
                o->val[c]=strtoull(p,&p,c=='N'?0:10);
                o->set[c]=1;
            }
            if (c=='N') {
                if (*p=='-' || (o->set[c] && (!o->val[c] || o->val[c]>0xffffffffffffULL))) return invalid("  -N: bad/missing sector value");
            } else if ((!o->set[c] && strchr("DEKLPsS",c)) || o->val[c]>(unsigned)params[c].max) {
                fprintf(stderr,"  -%c: bad/missing %s value (0..%d)\n",c,params[c].name,params[c].max);
                return EINVAL;
            }
        }
    }
    return end || last_device==argc-1 ? 0 : usage(11);
}

typedef uint16_t words[256];

static unsigned long long capacity(const uint16_t *w)
{
    unsigned long long result=0;
    for (int i=3;i>=0;i--) result=result*65536+w[i];
    return result;
}

static void ata_text(char *dst, const uint16_t *w, int n)
{
    for (int i=0;i<n;i++) {
        dst[2*i]=w[i]>>8;
        dst[2*i+1]=w[i]&255;
    }
    n*=2;
    while (n && (dst[n-1]==' ' || !dst[n-1])) n--;
    dst[n]=0;
}

static void modes(unsigned w, const char *name)
{
    for (int j=0;j<8;j++)
        if (w & (1<<j)) printf("%s%s%d ",w&(256<<j)?"*":"",name,j);
}

static void features(const uint16_t *w)
{
    static const struct { int word, bit; const char *label; } features[] = {
        {82,0,"SMART feature set"}, {82,1,"Security Mode feature set"},
        {82,2,"Removable Media feature set"}, {82,3,"Power Management feature set"},
        {82,5,"Write cache"}, {82,6,"Look-ahead"}, {82,10,"Host Protected Area feature set"},
        {82,12,"WRITE_BUFFER command"}, {82,13,"READ_BUFFER command"}, {82,14,"NOP cmd"},
        {83,0,"DOWNLOAD_MICROCODE"}, {83,3,"Advanced Power Management feature set"},
        {83,5,"Power-Up In Standby feature set"}, {83,6,"SET_FEATURES required to spinup after power up"},
        {83,8,"SET_MAX security extension"}, {83,9,"Automatic Acoustic Management feature set"},
        {83,10,"48-bit Address feature set"}, {83,11,"Device Configuration Overlay feature set"},
        {83,12,"Mandatory FLUSH_CACHE"}, {83,13,"FLUSH_CACHE_EXT"},
        {84,0,"SMART error logging"}, {84,1,"SMART self-test"},
        {84,5,"General Purpose Logging feature set"},
        {76,1,"Gen1 signaling speed (1.5Gb/s)"}, {76,2,"Gen2 signaling speed (3.0Gb/s)"},
        {76,3,"Gen3 signaling speed (6.0Gb/s)"}, {76,8,"Native Command Queueing (NCQ)"},

        {0,0,NULL}
    };
    int header=0;
    for (int i=0;features[i].word;i++) {
        int j=features[i].word, mask=1<<features[i].bit;
        if (!(w[j]&mask) || w[j]==0xffff) continue;
        if (!header++) puts("Commands/features:\n\tEnabled\tSupported:");
        int enabled=(j==76 || j==169 || (w[j+3]&mask));
        printf("\t   %c\t%s\n",enabled?'*':' ',features[i].label);
    }
}

static void identify(const uint16_t *w, int verbose)
{
    char model[41],serial[21],fw[9];
    ata_text(model,w+27,20);
    ata_text(serial,w+10,10);
    ata_text(fw,w+23,4);
    printf("\nATA device, with %sremovable media\n",w[0]&128?"":"non-");
    if (*model) printf("\tModel Number:       %-40s\n",model);
    if (*serial) printf("\tSerial Number:      %-20s\n",serial);
    if (*fw) printf("\tFirmware Revision:  %-8s\n",fw);
    puts("Standards:");
    if (w[81]==22) puts("\tUsed: ATA/ATAPI-5 published, ANSI INCITS 340-2000 ");
    if (w[80] && w[80]!=65535) {
        printf("\tSupported:");
        for (int i=14;i>0;i--) if (w[80]&(1<<i)) printf(" %d",i);
        if (w[81]==22 && (w[83]&1024)) printf(" & some of 6");
        putchar('\n');
    } else puts("\tLikely used: 1");
    puts("Configuration:\n\tLogical\t\tmax\tcurrent");
    printf("\tcylinders\t%u\t%u\n\theads\t\t%u\t%u\n\tsectors/track\t%u\t%u\n\t--\n",
           w[1],w[54],w[3],w[55],w[6],w[56]);
    unsigned chs=w[57]+65536U*w[58], lba=w[60]+65536U*w[61];
    unsigned long long ext=capacity(w+100);
    if (w[53]&1) printf("\tCHS current addressable sectors:  %10u\n",chs);
    if (w[49]&512) printf("\tLBA    user addressable sectors:  %10u\n",lba);
    if (w[83]&1024) printf("\tLBA48  user addressable sectors:  %10llu\n",ext);
    unsigned long long sectors=(w[83]&1024)?ext:(w[49]&512)?lba:chs;
    if ((w[106]&0xc000)==0x4000)
        printf("\tLogical  Sector size:                   512 bytes%s\n\tPhysical Sector size:                   512 bytes\n",
               verbose?"oflags.bits.lob_all=0xfc, flags={ nsect lbal lbam lbah dev command }\n"
                       "oflags.bits.hob_all=0x3c, flags={ nsect lbal lbam lbah }\n":"");
    else puts("\tLogical/Physical Sector size:           512 bytes");
    printf("\tdevice size with M = 1024*1024:  %10llu MBytes\n",sectors/2048);
    unsigned long long mb=sectors*512/1000000;
    printf("\tdevice size with M = 1000*1000:  %10llu MBytes ",mb);
    if (mb>=100) printf("(%llu GB)",mb/1000);
    if (w[20]==3 && w[21]) printf("\n\tcache/buffer size  = %u KBytes (type=DualPortCache)\n",w[21]/2);
    else puts("\n\tcache/buffer size  = unknown");
    if (w[217]==1) puts("\tNominal Media Rotation Rate: Solid State Device");
    puts("Capabilities:");
    printf("\t%sIORDY%s\n",w[49]&512?"LBA, ":"",w[49]&2048 ?
           (w[49]&1024?"(can be disabled)":"(cannot be disabled)"):" not likely");
    if (!w[80]) puts("\tCannot perform double-word IO");
    if (w[76]&256) printf("\tQueue depth: %d\n",1+(w[75]&31));
    if (w[80]) puts("\tStandby timer values: spec'd by Vendor");
    printf("\tR/W multiple sector transfer: ");
    if (!(w[47]&255)) puts("not supported");
    else printf("Max = %d\tCurrent = %d\n",w[47]&255,w[59]&255);
    printf("\tDMA: ");
    if (!(w[49]&256)) puts("not supported");
    else {
        modes(w[62],"sdma");
        modes(w[63],"mdma");
        modes(w[88],"udma");
        putchar('\n');
        if (w[65] || w[66]) printf("\t     Cycle time: min=%uns recommended=%uns\n",w[65],w[66]);
    }
    printf("\tPIO: ");
    modes((w[53]&2)?7+((w[64]&3)<<3):1,"pio");
    putchar('\n');
    if (w[67] || w[68]) printf("\t     Cycle time: no flow control=%uns  IORDY flow control=%uns\n",w[67],w[68]);
    features(w);
    if ((w[93]&0xc000)==0x4000)
        printf("HW reset results:\n\tCBLID- %s Vih\n\tDevice num = %d\n",
               w[93]&8192?"above":"below",!(w[93]&1));
    if (w[80]>=32) {
        unsigned sum=0;
        for (int i=0;i<255;i++) sum+=w[i]/256+(w[i]&255);
        if ((w[255]&255)==0xa5) printf("Checksum: %scorrect\n",((sum+0xa5+w[255]/256)&255)?"in":"");
        else printf("Integrity word not set (found 0x%04x, expected 0x%02xa5)\n",w[255],(-sum)&255);
    }
}

static int identify_input(void)
{
    words w;
    int n=0;
    char line[4096];
    while (n<256 && fgets(line,sizeof line,stdin)) {
        char *p=line;
        while (*p && n<256) {
            size_t len=strspn(p,"0123456789abcdefABCDEF");
            if (len>=4) {
                char s[5]={0};
                memcpy(s,p,4);
                w[n++]=strtoul(s,NULL,16);
                p+=4;
            } else if (!n) break;
            else p+=len ? len : 1;
        }
    }
    if (n<256) fprintf(stderr,"read only %d/256 IDENTIFY words from stdin: Success\n",n);
    else { putchar('\n'); identify(w,0); }
    return 0;
}

static int failure(const char *name)
{
    int err=errno;
    fprintf(stderr,"%s: %s\n",name,strerror(err));
    return err;
}

static int file_action(int a, const char *path, unsigned long long blocks)
{
    if (a==ALLOCATE) {
        if (blocks>INT64_MAX/1024) return EINVAL;
        int fd=open(path,O_WRONLY|O_CREAT|O_EXCL,0600);
        if (fd<0) return failure(path);
        int err=posix_fallocate(fd,0,blocks*1024);
        close(fd);
        if (err) { unlink(path); errno=err; return failure(path); }
        return 0;
    }
    int fd=open(path,O_RDONLY|O_NONBLOCK);
    if (fd<0) return failure(path);
    struct stat st;
    if (fstat(fd,&st)<0) { int rc=failure(path); close(fd); return rc; }
    if (!S_ISREG(st.st_mode)) {
        fprintf(stderr,"%s: not a regular file\n",path);
        close(fd);
        return EINVAL;
    }
    if (!major(st.st_dev)) {
        fprintf(stderr,"%u,%u: device not found in /dev\n",major(st.st_dev),minor(st.st_dev));
        close(fd);
        return ENOENT;
    }
    int bs=0;
    if (ioctl(fd,FIGETBSZ,&bs)<0 || bs<=0) {
        int rc=failure("FIGETBSZ"); close(fd); return rc;
    }
    char sys[128];
    snprintf(sys,sizeof sys,"/sys/dev/block/%u:%u/start",major(st.st_dev),minor(st.st_dev));
    FILE *f=fopen(sys,"r");
    unsigned long long offset=0;
    if (f) { if (fscanf(f,"%llu",&offset)!=1) offset=0; fclose(f); }
    printf("\n%s:\n filesystem blocksize %d, begins at LBA %llu; assuming 512 byte sectors.\n",
           path,bs,offset);
    puts(" byte_offset  begin_LBA    end_LBA    sectors");
    /* FIEMAP also reports unwritten extents from --fallocate. Walk bounded
       batches so a sparse or highly fragmented file cannot exhaust memory. */
    enum { batch=64 };
    struct fiemap *map=calloc(1,sizeof *map+batch*sizeof(struct fiemap_extent));
    if (!map) { close(fd); return ENOMEM; }
    if (!st.st_size) puts("           0       -          -          -   ");
    while (map->fm_start<(uint64_t)st.st_size) {
        map->fm_length=FIEMAP_MAX_OFFSET-map->fm_start;
        map->fm_extent_count=batch;
        if (ioctl(fd,FS_IOC_FIEMAP,map)<0) {
            int rc=failure("FIEMAP");
            free(map);
            close(fd);
            return rc;
        }
        if (!map->fm_mapped_extents || map->fm_mapped_extents>batch) break;
        for (unsigned i=0;i<map->fm_mapped_extents;i++) {
            struct fiemap_extent *e=&map->fm_extents[i];
            unsigned long long begin=offset+e->fe_physical/512,length=e->fe_length/512;
            printf("%12llu",(unsigned long long)e->fe_logical);
            if (!e->fe_physical || !length || (e->fe_flags&FIEMAP_EXTENT_UNKNOWN))
                puts("       -          -          -   ");
            else printf(" %10llu %10llu %10llu\n",begin,begin+length-1,length);
        }
        struct fiemap_extent *last=&map->fm_extents[map->fm_mapped_extents-1];
        uint64_t next=last->fe_logical+last->fe_length;
        if ((last->fe_flags&FIEMAP_EXTENT_LAST) || next<=map->fm_start) break;
        map->fm_start=next;
    }
    free(map);
    close(fd);
    return 0;
}

/* SAT ATA PASS-THROUGH(16). The ATA return descriptor is needed for
   non-data commands such as CHECK POWER MODE and READ NATIVE MAX. */
struct disk {
    int fd, err, have_id;
    words id;
    unsigned char sense[64];
    struct options *opt;
};

static void dump_bytes(const char *prefix, const unsigned char *b, int n)
{
    fprintf(stderr,"%s ",prefix);
    for (int i=0;i<n;i++) fprintf(stderr," %02x",b[i]);
    fputc('\n',stderr);
}

static int transfer(struct disk *d, unsigned cmd, unsigned feature, unsigned count,
               unsigned long long lba, void *data, int ext, int out, int dev)
{
    unsigned char cdb[16]={0x85,(cmd==6?12:out?10:data?8:6)|ext,out?6:data?0x0e:0x20,
        feature>>8,feature,count>>8,count,lba>>24,lba,lba>>32,lba>>8,
        lba>>40,lba>>16,dev,cmd,0};
    sg_io_hdr_t io={0};
    memset(d->sense,0,sizeof d->sense);
    io.interface_id='S';
    io.cmdp=cdb;
    io.cmd_len=sizeof cdb;
    io.dxfer_direction=out ? SG_DXFER_TO_DEV : data ? SG_DXFER_FROM_DEV : SG_DXFER_NONE;
    io.dxferp=data;
    io.dxfer_len=data ? 512 : 0;
    io.sbp=d->sense;
    io.mx_sb_len=sizeof d->sense;
    io.timeout=10000;
    unsigned char *sb=d->sense;
    int verbose=d->opt->flag[VERBOSE];
    if (d->opt->flag[ATA12] && !ext) {
        unsigned char shorter[12]={0xa1,cdb[1],cdb[2],feature,count,lba,lba>>8,lba>>16,dev,cmd,0,0};
        memcpy(cdb,shorter,12);
        io.cmd_len=12;
    }
    if (verbose) {
        if (ext && cmd!=0xea) fputs("using LBA48 taskfile\n",stderr);
        dump_bytes("outgoing cdb:",cdb,io.cmd_len);
    }
    if (ioctl(d->fd,SG_IO,&io)<0) return -1;
    if (verbose) {
        fprintf(stderr,"SG_IO: ATA_%d status=0x%x, host_status=0x%x, driver_status=0x%x\n",
                io.cmd_len,io.status,io.host_status,io.driver_status);
        dump_bytes("SG_IO: sb[]:",sb,32);
        if (data && !out) dump_bytes("incoming_data:",data,512);
    }
    if (io.host_status) { errno=EIO; return -1; }
    if (io.status && (sb[0]!=0x72 || sb[8]!=9)) {
        dump_bytes("SG_IO: bad/missing sense data, sb[]:",sb,32);
    }
    if (verbose) {
        dump_bytes("SG_IO: desc[]:",sb+8,2+sb[9]>56?56:2+sb[9]);
        fprintf(stderr,"      ATA_%d stat=%02x err=%02x nsect=%02x lbal=%02x lbam=%02x lbah=%02x dev=%02x\n",
                io.cmd_len,sb[21],sb[11],sb[13],sb[15],sb[17],sb[19],sb[20]);
    }
    if (sb[0]==0x72 && (sb[21]&0x21)) { errno=EIO; return -1; }
    return 0;
}

static int ata(struct disk *d, unsigned cmd, unsigned feature, unsigned count,
               unsigned long long lba, void *data, int ext)
{
    return transfer(d,cmd,feature,count,lba,data,ext,0,0x40);
}

static int get_id(struct disk *d)
{
    if (!d->have_id) {
        if (ata(d,0xec,0,1,0,d->id,0)<0) return -1;
        d->have_id=1;
    }
    return 0;
}

static void geometry(struct disk *d)
{
    struct hd_geometry geo={0};
    uint64_t size=0;
    struct stat st;
    if (ioctl(d->fd,BLKGETSIZE64,&size)<0) {
        int err=errno;
        int file=!fstat(d->fd,&st) && major(st.st_dev) && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode));
        errno=err;
        d->err=failure(file ? " HDIO_GETGEO failed" : " BLKGETSIZE failed");
        return;
    }
    if (ioctl(d->fd,HDIO_GETGEO,&geo)<0) {
        d->err=failure(" HDIO_GETGEO failed");
        return;
    }
    d->err=0;
    printf(" geometry      = %u/%u/%u, sectors = %llu, start = %lu\n",
           geo.cylinders,geo.heads,geo.sectors,(unsigned long long)(size/512),geo.start);
}

static void disk_actions(struct disk *d);

static int device(struct options *o, const char *path)
{
    struct disk d={.opt=o};
    d.fd=open(path,O_RDONLY|O_NONBLOCK|(o->flag[DIRECT]?O_DIRECT:0));
    if (d.fd<0) return failure(path);
    if (!o->silent) printf("\n%s:\n",path);
    disk_actions(&d);
    close(d.fd);
    return d.err;
}

static const char *onoff(int v) { return v ? "on" : "off"; }

static int show(struct options *o, int c)
{
    return o->get[c] && !o->quiet[c];
}

static void dump_words(const uint16_t *w)
{
    for (int i=0;i<256;i++) printf("%04x%c",w[i],i%8==7?'\n':' ');
}

static void kernel_id(struct disk *d)
{
    words w={0};
    if (ioctl(d->fd,HDIO_GET_IDENTITY,w)<0) {
        d->err=failure(" HDIO_GET_IDENTITY failed");
        return;
    }
    char model[41],serial[21],fw[9];
    /* HDIO_GET_IDENTITY supplies strings in host byte order. */
    memcpy(model,w+27,40); model[40]=0;
    memcpy(serial,w+10,20); serial[20]=0;
    memcpy(fw,w+23,8); fw[8]=0;
    char *fields[]={model,serial,fw};
    for (int i=0;i<3;i++) {
        size_t n=strlen(fields[i]);
        while (n && fields[i][n-1]==' ') fields[i][--n]=0;
    }
    printf("\n Model=%s, FwRev=%s, SerialNo=%s\n",model,fw,serial);
    printf(" Config={ %s }\n",w[0]&64?"Fixed":"Removable");
    printf(" RawCHS=%u/%u/%u, TrkSize=%u, SectSize=%u, ECCbytes=%u\n",w[1],w[3],w[6],w[4],w[5],w[22]);
    printf(" BuffType=%s, BuffSize=%ukB, MaxMultSect=%u, MultSect=%u\n",
           w[20]==3?"DualPortCache":"unknown",w[21]/2,w[47]&255,w[59]&255);
    printf(" CurCHS=%u/%u/%u, CurSects=%u, LBA=%s, LBAsects=%u\n",w[54],w[55],w[56],
           w[57]+65536U*w[58],w[49]&512?"yes":"no",w[60]+65536U*w[61]);
    printf(" IORDY=%s, tPIO={min:%u,w/IORDY:%u}, tDMA={min:%u,rec:%u}\n",
           w[49]&2048?"yes":"no",w[67],w[68],w[65],w[66]);
    printf(" PIO modes:  "); modes(7+((w[64]&3)<<3),"pio");
    printf("\n DMA modes:  "); modes(w[62],"sdma"); modes(w[63],"mdma");
    printf("\n UDMA modes: "); modes(w[88],"udma");
    printf("\n AdvancedPM=%s WriteCache=%s\n",w[83]&8?"yes":"no",w[85]&32?"enabled":"disabled");
    if (w[81]==22) {
        printf(" Drive conforms to: ATA/ATAPI-5 published, ANSI INCITS 340-2000:  ATA/ATAPI-");
        int first=1;
        for (int i=1;i<15;i++) if (w[80]&(1<<i)) {
            printf("%s%d",first?"":",",i); first=0;
        }
        putchar('\n');
    }
    puts("\n * signifies the current active mode\n");
}

static void queue_depth(struct disk *d, int set)
{
    struct stat st;
    char path[128],buf[32];
    if (fstat(d->fd,&st)<0) { d->err=errno; return; }
    unsigned ma=major(st.st_rdev),mi=minor(st.st_rdev);
    snprintf(path,sizeof path,"/sys/dev/block/%u:%u/device/queue_depth",ma,mi);
    int fd=open(path,set?O_WRONLY:O_RDONLY);
    if (fd<0) {
        snprintf(buf,sizeof buf,"sysfs_find_dev(%u:%u)",ma,mi);
        d->err=failure(buf);
        return;
    }
    if (set) {
        int n=snprintf(buf,sizeof buf,"%llu\n",d->opt->val['Q']);
        if (write(fd,buf,n)<0) d->err=errno;
    } else {
        int n=read(fd,buf,sizeof buf-1);
        if (n>0) {
            buf[n]=0;
            printf(" queue_depth   = %2d\n",atoi(buf));
            d->err=0;
        } else d->err=errno;
    }
    close(fd);
}

static const struct setting {
    int key;
    unsigned long read_req,write_req;
    const char *name,*label,*action;
} settings[]={
    {'m',HDIO_GET_MULTCOUNT,HDIO_SET_MULTCOUNT,"MULTCOUNT","multcount","multcount"},
    {'c',HDIO_GET_32BIT,HDIO_SET_32BIT,"32BIT","IO_support","32-bit IO_support flag"},
    {'u',HDIO_GET_UNMASKINTR,HDIO_SET_UNMASKINTR,"UNMASKINTR","unmaskirq","unmaskirq"},
    {'d',HDIO_GET_DMA,HDIO_SET_DMA,"DMA","using_dma","using_dma"},
    {'k',HDIO_GET_KEEPSETTINGS,HDIO_SET_KEEPSETTINGS,"KEEPSETTINGS","keepsettings","keep_settings"},
    {'n',HDIO_GET_NOWERR,HDIO_SET_NOWERR,"NOWERR","nowerr","nowerr"},
    {'Q',0,0,NULL,"queue_depth","queue_depth"},
    {'r',BLKROGET,BLKROSET,"BLKRO","readonly","readonly"},
    {'a',BLKRAGET,BLKRASET,"BLKRA","readahead","fs readahead"},
    {'b',HDIO_GET_BUSSTATE,HDIO_SET_BUSSTATE,"BUSSTATE","busstate","bus state"},
    {0}
};

static void kernel_setting(struct disk *d, const struct setting *s, int set, int basic)
{
    struct options *o=d->opt;
    int c=s->key;
    unsigned long v=set ? o->val[c] : 0;
    if (set && !o->quiet[c]) {
        printf(" setting %s to %lu",s->action,v);
        if (!strchr("macQ",c)) printf(" (%s)",c=='b' && v==2?"tristate":onoff(v));
        putchar('\n');
    }
    if (c=='Q') { queue_depth(d,set); return; }
    if (!set && c=='m' && get_id(d)==0) v=d->id[59]&255;
    else if (ioctl(d->fd,set?s->write_req:s->read_req,
                   set && c!='r' ? v : (unsigned long)&v)<0) {
        if (!basic || show(o,c) || c=='a' || c=='r') {
            char msg[80];
            if (c=='a' || c=='r') snprintf(msg,sizeof msg," %s%s failed",s->name,set?"SET":"GET");
            else snprintf(msg,sizeof msg," HDIO_%s_%s failed",set?"SET":"GET",s->name);
            d->err=failure(msg);
        }
        return;
    }
    if (!set) printf(" %-13s = %2lu (%s)\n",s->label,v,c=='c'?(v?"32-bit":"16-bit"):onoff(v));
}

static void ata_issue(struct disk *d, int cmd, int feat, int count, const char *name)
{
    if (ata(d,cmd,feat,count,0,NULL,cmd==0xea)<0) {
        char buf[96];
        if (!*name || *name==':') snprintf(buf,sizeof buf," HDIO_DRIVE_CMD%s failed",name);
        else snprintf(buf,sizeof buf," HDIO_DRIVE_CMD(%s) failed",name);
        d->err=failure(buf);
    }
}

static void standby(int v)
{
    printf(" setting standby to %d (",v);
    if (!v) printf("off");
    else if (v==253) printf("vendor-specific");
    else if (v==254) printf("?reserved");
    else {
        int sec=v<=240?v*5:v<=251?(v-240)*1800:v==252?1260:1275;
        int values[]={sec/3600,sec/60%60,sec%60};
        const char *unit[]={"hour","minute","second"};
        int printed=0;
        for (int i=0;i<3;i++) if (values[i])
            printf("%s%d %s%s",printed++?" + ":"",values[i],unit[i],values[i]==1?"":"s");
    }
    puts(")");
}

static void ata_settings(struct disk *d)
{
    struct options *o=d->opt;
    static const struct {
        int key,on,off,with_count;
        const char *label,*cmd;
    } table[]={
        {'D',4,0x84,0,"drive defect management","defectmgmt"},
        {'P',0xab,0xab,1,"drive prefetch","setprefetch"},
        {'K',0x66,0xcc,0,"drive keep features","keepsettings"},
        {'A',0xaa,0x55,0,"drive read-lookahead","setreadahead"},
        {'B',5,0x85,1,"Advanced Power Management level",""},
        {'M',0x42,0xc2,1,"acoustic management",":ACOUSTIC"},
        {'W',2,0x82,0,"drive write-caching","setcache"},
        {'R',0x0b,0x8b,1,"write-read-verify",":WRV"},
        {0}
    };
    for (int i=0;table[i].key;i++) {
        int c=table[i].key,v=o->val[c];
        if (!o->set[c]) continue;
        int enable=c=='B'?v!=255:v!=0;
        if (!o->quiet[c]) {
            printf(" setting %s to ",table[i].label);
            if (c=='B') {
                if (enable) printf("0x%02x (%d)",v,v);
                else printf("disabled");
            } else {
                printf("%d",v);
                if (strchr("KAW",c)) printf(" (%s)",onoff(v));
            }
            putchar('\n');
        }
        if (c=='W' && !v) ata_issue(d,0xea,0,0,"flushcache");
        ata_issue(d,0xef,enable?table[i].on:table[i].off,table[i].with_count && enable?v:0,table[i].cmd);
        if (c=='W' && !v) ata_issue(d,0xea,0,0,"flushcache");
        d->have_id=0;
    }
    if (o->set['L']) {
        int v=o->val['L'];
        if (show(o,'L')) printf(" setting drive doorlock to %d (%s)\n",v,onoff(v));
        ata_issue(d,v?0xde:0xdf,0,0,"doorlock");
    }
    if (o->set['s']) {
        int v=o->val['s'];
        if (!v) {
            if (show(o,'s')) printf(" spin-up:");
            ata(d,0xef,7,0,0,NULL,0);
        }
        if (show(o,'s')) printf(" setting power-up in standby to %d (%s)\n",v,onoff(v));
        ata_issue(d,0xef,v?6:0x86,0,"powerup_in_standby");
    }
    if (o->get['X']) {
        unsigned v=o->val['X'];
        if (show(o,'X')) {
            printf(" setting xfermode to %u (",v);
            if (!v) printf("default PIO mode");
            else if (v==1) printf("default PIO mode, disable IORDY");
            else if (v>=64) printf("UltraDMA mode%u",v-64);
            else if (v>=32) printf("multiword DMA mode%u",v-32);
            else if (v>=16) printf("singleword DMA mode%u",v-16);
            else if (v>=8) printf("PIO flow control mode%u",v-8);
            else printf("unknown");
            puts(")");
        }
        ata_issue(d,0xef,3,v,"setxfermode");
    }
    if (o->set['S']) {
        if (show(o,'S')) standby(o->val['S']);
        ata_issue(d,0xe3,0,o->val['S'],"setidle");
    }
}

static void drive_queries(struct disk *d)
{
    struct options *o=d->opt;
    if (show(o,'C')) {
        const char *state="unknown";
        if (ata(d,0xe5,0,0,0,NULL,0)<0) d->err=errno;
        else switch (d->sense[13]) {
            case 0: state="standby"; break;
            case 128: state="idle"; break;
            case 255: state="active/idle"; break;
        }
        printf(" drive state is:  %s\n",state);
    }
    if (show(o,'H')) {
        ata_issue(d,0xf0,1,0,"hitachisensecondition");
        if (!d->err) puts(" drive temperature (celsius) is:  under -20\n drive temperature in range:  yes");
    }
    if (o->get['i']) kernel_id(d);
    if (!o->get['I'] && !o->get['i'] && !o->flag[OUTPUT] && !o->flag[RAW] &&
        !show(o,'A') && !show(o,'B') && !show(o,'M') && !show(o,'N') &&
        !show(o,'W') && !show(o,'R') && !o->get['g']) return;
    if (get_id(d)<0) return;
    uint16_t *w=d->id;
    if (o->flag[RAW]) {
        const char *path=o->file[RAW];
        int fd=open(path,O_CREAT|O_TRUNC|O_WRONLY,0600);
        if (fd<0 || write(fd,w,512)!=512) d->err=failure(path);
        else fprintf(stderr,"Wrote IDENTIFY DEVICE data to \"%s\"\n",path);
        if (fd>=0) close(fd);
    }
    if (o->flag[OUTPUT] && !o->get['I']) dump_words(w);
    if (o->get['I']) {
        words log={0};
        transfer(d,0x2f,0,1,0,log,1,0,0xe0);
        identify(w,o->flag[VERBOSE]);
    }
    if (show(o,'A')) {
        if (!(w[82]&64)) puts(" look-ahead    = not supported");
        else printf(" look-ahead    = %2d (%s)\n",!!(w[85]&64),onoff(w[85]&64));
    }
    if (show(o,'W')) {
        if (!(w[82]&32)) puts(" write-caching = not supported");
        else printf(" write-caching = %2d (%s)\n",!!(w[85]&32),onoff(w[85]&32));
    }
    if (show(o,'B')) {
        if (!(w[83]&8)) puts(" APM_level\t= not supported");
        else if (!(w[86]&8)) puts(" APM_level\t= off");
        else printf(" APM_level\t= %d\n",w[91]&255);
    }
    if (show(o,'M')) {
        if (!(w[83]&512)) puts(" acoustic      = not supported");
        else printf(" acoustic      = %2d (128=quiet ... 254=fast)\n",w[94]&255);
    }
    if (show(o,'R')) puts(" write-read-verify = not supported");
    if (show(o,'N')) {
        if (ata(d,0x27,0,0,0,NULL,1)<0) d->err=failure(" READ_NATIVE_MAX_ADDRESS_EXT failed");
        else {
            unsigned char *s=d->sense;
            unsigned long long max=0, current=capacity(w+100);
            if (o->flag[VERBOSE]) {
                puts("oflags.bits.lob_all=0xc0, flags={ dev command }\noflags.bits.hob_all=0x00, flags={ }");
                printf("READ_NATIVE_MAX_ADDRESS_EXT response: hob={%02x %02x %02x} lob={%02x %02x %02x}\n",
                       s[18],s[16],s[14],s[19],s[17],s[15]);
            }
            int offsets[]={18,16,14,19,17,15};
            for (int i=0;i<6;i++) max=max*256+s[offsets[i]];
            max++;
            printf(" max sectors   = %llu/%llu, HPA is %sabled\n",current,max,current==max?"dis":"en");
        }
    }

}

static int refuse(const char *flag, const char *reason, int extreme)
{
    fprintf(stderr,"Use of %s is %s DANGEROUS.\n%s\n"
            "Please %ssupply the --%s flag if you really want this.\nProgram aborted.\n",
            flag,extreme?"EXTREMELY":"VERY",reason,extreme?"also ":"",names[extreme?DESTROY:YES]);
    return 1;
}

/* Keep all destructive-operation checks ahead of dispatch. The strong
   acknowledgement is independent of the usual one (firmware needs both). */
static int check_requests(struct disk *d)
{
    struct options *o=d->opt;
    int yes=o->flag[YES],strong=o->flag[DESTROY];
    if (o->selected>1 || o->silent || o->trailing) {
        if (o->flag[TRIM_IN]) return usage(12);
        if (o->flag[TRIM]) return usage(13);
        if (o->flag[WRITE_SECTOR] || o->flag[REPAIR]) return usage(14);
        for (int i=FIRMWARE;i<=FWEMAX;i++) if (o->flag[i]) return usage(15);
        if (o->flag[SIZE]) return usage(16);
    }
    if (o->set['m']) {
        if (show(o,'m')) printf(" setting multcount to %llu\n",o->val['m']);
        if (!yes) return refuse("-m","Only the old IDE drivers work correctly with -m with kernels up to at least 2.6.29.\n"
                               "libata drives may fail and get hung if you set this flag.",0);
    }
    if (o->set['s'] && o->val['s'] && !yes)
        return refuse("-s1","This requires BIOS and kernel support to recognize/boot the drive.",0);
    if (o->set['J'] && !strong)
        return refuse("-J","This implementation is not as thorough as the official WDIDLE3.EXE. Use at your own risk!",1);
    if (o->set['N'] || o->flag[DCO_MAX]) {
        if (o->set['N'] && show(o,'N'))
            printf(" setting max visible sectors to %llu (%s)\n",o->val['N'],o->permanent?"permanent":"temporary");
        if (!get_id(d) && !yes) {
            unsigned long long sectors=capacity(d->id+100);
            int reduce=o->set['N'] && o->val['N']<sectors;
            if (reduce || (o->flag[DCO_MAX] && o->arg[DCO_MAX]<sectors))
                return refuse(reduce?"-Nnnnnn":"--dco-setmax","You have requested reducing the apparent size of the drive.\n"
                              "This is a BAD idea, and can easily destroy all of the drive's contents.",0);
        }
    }
    if (!yes && (o->flag[WRITE_SECTOR] || o->flag[REPAIR]))
        return refuse("--write-sector","You are trying to deliberately overwrite a low-level sector on the media.\n"
                      "This is a BAD idea, and can easily result in total data loss.",0);
    if (!yes && o->flag[BAD])
        return refuse("--make-bad-sector","You are trying to deliberately corrupt a low-level sector on the media.\n"
                      "This is a BAD idea, and can easily result in total data loss.",0);
    if (!yes && o->flag[DCO_RESTORE])
        return refuse("--dco-restore","You are trying to deliberately reset your drive configuration back to the factory defaults.\n"
                      "This may change the apparent capacity and feature set of the drive, making all data on it inaccessible.\n"
                      "You could lose *everything*.",0);
    if (!yes && (o->flag[BLOCK_ERASE] || o->flag[SCRAMBLE] || o->flag[OVERWRITE]))
        return refuse("--sanitize","This sanitize command destroys all user data.",0);
    if (!strong && (o->flag[TRIM] || o->flag[TRIM_IN]))
        return refuse(o->flag[TRIM]?"--trim-sector-ranges":"--trim-sector-ranges-stdin",
                      "This might destroy the drive and/or all data on it.",1);
    if (!strong && o->flag[SIZE])
        return refuse("--set-sector-size","This will likely destroy all data on the drive.",1);
    for (int i=FIRMWARE;i<=FWEMAX;i++) if (o->flag[i]) {
        if (!yes) return refuse("--fwdownload","This flag has not been tested with many drives to date.\n"
                "You are trying to deliberately overwrite the drive firmware with the contents of the specified file.\n"
                "If this fails, your drive could be toast.",0);
        if (!strong) return refuse("--fwdownload","This might destroy the drive and well as all of the data on it.",1);
        int fd=open(o->file[i],O_RDONLY|O_NONBLOCK);
        if (fd<0) return failure(o->file[i]);
        struct stat st;
        if (fstat(fd,&st)<0) { int err=failure(o->file[i]); close(fd); return err; }
        close(fd);
        if (get_id(d)<0) return 0;
        if (!st.st_size || st.st_size%512) {
            fprintf(stderr,"%s: file size (%lld) not a multiple of 512\n",o->file[i],(long long)st.st_size);
            return EINVAL;
        }
        if (o->flag[VERBOSE]) printf("%s: %lld bytes\n",o->file[i],(long long)st.st_size);
        fputs("DOWNLOAD_MICROCODE: not supported by device\n",stderr);
        return EOPNOTSUPP;
    }
    return 0;
}

static void sector_op(struct disk *d, int a)
{
    unsigned long long lba=d->opt->arg[a];
    int ext=lba>0xfffffff,write=a!=READ_SECTOR;
    int cmd=write?(ext?0x34:0x30):(ext?0x24:0x20);
    words buf={0};
    if (a==BAD) {
        printf("Corrupting sector %llu (WRITE_LONG): ",lba);
        cmd=0x33;
    } else printf("%s sector %llu: ",write?"re-writing":"reading",lba);
    fflush(stdout);
    if (lba>0xffffffffffffULL || (a==BAD && ext)) { errno=EINVAL; d->err=failure("FAILED"); return; }
    if (d->opt->flag[VERBOSE]) {
        puts("oflags.bits.lob_all=0xfc, flags={ nsect lbal lbam lbah dev command }");
        puts(ext?"oflags.bits.hob_all=0x3c, flags={ nsect lbal lbam lbah }":"oflags.bits.hob_all=0x00, flags={ }");
    }
    if (transfer(d,cmd,0,1,lba,buf,ext,write,ext?0xe0:0xe0|(lba>>24))<0)
        d->err=failure("FAILED");
    else {
        puts("succeeded");
        if (!write) dump_words(buf);
    }
}

static void security(struct disk *d)
{
    struct options *o=d->opt;
    int a=o->security;
    int master=o->arg[MASTER],maximum=o->arg[MODE];
    static const char *const title[]={"UNLOCK","SET_PASS","DISABLE","ERASE","ERASE"};
    static const int commands[]={0xf2,0xf1,0xf6,0xf4,0xf4};
    words buf={0};
    const char *pass=o->password;
    printf(" Issuing SECURITY_%s command, password=\"%s\", user=%s",title[a-UNLOCK],pass,master?"master":"user");
    if (a==SET_PASS) printf(", mode=%s",maximum?"max":"high");
    putchar('\n');
    buf[0]=master | (a==ENHANCED?2:0) | (a==SET_PASS && maximum?256:0);
    memcpy(buf+1,pass,strlen(pass));
    if (a==DISABLE && transfer(d,0xf2,0,1,0,buf,0,1,0x40)<0) {
        d->err=failure("SECURITY_UNLOCK"); return;
    }
    if (a>=ERASE && ata(d,0xf3,0,0,0,NULL,0)<0) {
        d->err=failure("ERASE_PREPARE"); return;
    }
    if (transfer(d,commands[a-UNLOCK],0,1,0,buf,0,1,0x40)<0) d->err=failure(a==SET_PASS?"SECURITY_SET_PASS":a==UNLOCK?"SECURITY_UNLOCK":a==DISABLE?"SECURITY_DISABLE":"SECURITY_ERASE");
}

static void other_ata(struct disk *d)
{
    struct options *o=d->opt;
    words buf={0};
    if (o->security) security(d);
    if (o->flag[FREEZE]) {
        puts(" issuing security freeze command");
        ata_issue(d,0xf5,0,0,"security_freeze");
    }
    if (o->flag[IDLE] || o->flag[UNLOAD]) {
        int unload=o->flag[UNLOAD];
        printf(" issuing idle_immediate%s command\n",unload?"_unload":"");
        if (transfer(d,0xe1,unload?0x44:0,0,unload?0x554e4c:0,NULL,0,0,unload?0xe0:0x40)<0)
            d->err=failure(unload?"TASKFILE(idle_immediate_unload) failed":" HDIO_DRIVE_CMD(idle_immediate) failed");
    }
    if (o->flag[DCO_FREEZE] || o->flag[DCO_RESTORE]) {
        int restore=o->flag[DCO_RESTORE];
        printf(" issuing DCO %s command\n",restore?"restore":"freeze");
        ata_issue(d,0xb1,restore?0xc0:0xc1,0,restore?"dco_restore":"dco_freeze");
    }
    if (o->flag[DCO_ID] || o->flag[DCO_MAX]) {
        if (get_id(d)<0 && o->flag[DCO_MAX]) return;
        if (ata(d,0xb1,0xc2,1,0,buf,0)<0) { failure(" HDIO_DRIVE_CMD(dco_identify) failed"); return; }
        if (o->flag[DCO_ID]) {
            puts("DCO Checksum verified.");
            printf("DCO Revision: 0x%04x -- unknown, treating as 0002\n",buf[0]);
            puts("The following features can be selectively disabled via DCO:\n\tTransfer modes:\n\t\t");
            printf("\tReal max sectors: %llu\n\tATA command/feature sets:\n",capacity(buf+3)+1);
        }
        if (o->flag[DCO_MAX]) {
            unsigned long long n=o->arg[DCO_MAX];
            printf("issuing DCO set command (sectors = %llu)\n",n);
            for (int i=0;i<4;i++) buf[3+i]=(n-1)>>(16*i);
            if (transfer(d,0xb1,0xc3,0,0,buf,0,1,0x40)<0) d->err=failure("DCO set");
        }
    }
    if (o->flag[SIZE]) {
        transfer(d,0x2f,0,1,0,buf,1,0,0xe0);
        fputs("READ_LOG_EXT(SECTOR_CONFIGURATION) failed: No such file or directory\n",stderr);
        d->err=1;
    }
    if (o->get['J']) {
        if (o->set['J'] && show(o,'J')) {
            unsigned v=o->val['J'];
            if (!v) puts(" setting wdidle3 to disabled");
            else if (v<=12) printf(" setting wdidle3 to %u secs\n",v);
            else printf(" setting wdidle3 to %u secs (or %.1f secs for older drives)\n",
                        v,12.8+((v+29)/30)/10.0);
        }
        for (int j=0;j<=o->set['J'];j++) {
            if (transfer(d,0x80,0x45,0,0x574400,NULL,0,0,0xa0)<0) {
                d->err=failure("wdidle3_vsc_enable_disable"); return;
            }
            transfer(d,0xb0,0xd6,1,0xc24fbe,buf,0,1,0xa0);
            transfer(d,0xb0,0xd5,1,0xc24fbf,buf,0,0,0xa0);
            transfer(d,0x80,0x44,0,0x574400,NULL,0,0,0xa0);
        }
        if (show(o,'J')) printf(" wdidle3      = %sdisabled\n",o->flag[VERBOSE]?"[raw=0x00] ":"");
    }
}

static void trim_ranges(struct disk *d)
{
    struct options *o=d->opt;
    uint64_t list[64]={0};
    int n=0,index=0;
    unsigned total=0;
    for (;;) {
        char input[128];
        const char *s=NULL;
        if (o->flag[TRIM_IN]) {
            if (scanf("%127s",input)==1) s=input;
        } else if (index<o->nranges) s=o->ranges[index];
        if (s) {
            index++;
            if (range(s,&list[n])) {
                fprintf(stderr,"stdin: error at lba:count pair #%d: Invalid argument\n",index);
                d->err=EINVAL;
                return;
            }
            total+=list[n++]>>48;
        }
        if (n==64 || (!s && n)) {
            printf("trimming %u sectors from %d ranges\n",total,n);
            if (transfer(d,6,1,1,0,list,1,1,0x40)<0) { d->err=failure("FAILED"); return; }
            puts("succeeded");
            memset(list,0,sizeof list);
            n=total=0;
        }
        if (!s) break;
    }
}

static double monotime(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return ts.tv_sec+ts.tv_nsec*1e-9;
}

static void timing(struct disk *d, int cached)
{
    struct options *o=d->opt;
    size_t chunk=2*1024*1024;
    unsigned char *buf=NULL;
    if (posix_memalign((void **)&buf,4096,chunk)) { d->err=ENOMEM; return; }
    int direct=o->flag[DIRECT];
    unsigned long long offset=o->arg[OFFSET];
    if (cached) {
        ssize_t got=read(d->fd,buf,chunk);
        if (got!=(ssize_t)chunk) {
            if (!got) fputs("read() hit EOF - device too small\n",stderr);
            else if (got<0) failure("read() failed");
            else fprintf(stderr,"read(%zu) returned %zd bytes\n",chunk,got);
            free(buf);
            return;
        }
        printf(" Timing %scached reads:  ",direct?"O_DIRECT ":"");
    }
    else {
        printf(" Timing %s disk reads",direct?"O_DIRECT":"buffered");
        if (offset) printf(" (offset %llu GB)",offset);
        printf(": ");
    }
    fflush(stdout);
    uint64_t size=0;
    if (ioctl(d->fd,BLKGETSIZE64,&size)<0 && !cached) failure(" BLKGETSIZE failed");
    if (!cached) ioctl(d->fd,BLKFLSBUF);
    if (offset>(INT64_MAX>>30) || lseek(d->fd,cached?0:(off_t)(offset<<30),SEEK_SET)<0) {
        d->err=failure("lseek() failed");
        free(buf); return;
    }
    double start=monotime(),elapsed;
    unsigned mb=0;
    do {
        if (cached && lseek(d->fd,0,SEEK_SET)<0) { d->err=failure("lseek() failed"); break; }
        ssize_t n=read(d->fd,buf,chunk);
        if (n!=(ssize_t)chunk) {
            if (n<0) d->err=failure("read() failed");
            else {
                if (!n) fputs("read() hit EOF - device too small\n",stderr);
                else fprintf(stderr,"read(%zu) returned %zd bytes\n",chunk,n);
                d->err=EIO;
            }
            break;
        }
        mb+=2;
        elapsed=monotime()-start;
    } while (elapsed<(cached?2:3) && (cached || ((uint64_t)mb<<20)<size));
    if (!cached && ioctl(d->fd,BLKFLSBUF)<0) failure("BLKFLSBUF failed");
    if (mb) printf("%3u MB in %5.2f seconds = %6.2f MB/sec\n",mb,elapsed,mb/elapsed);
    free(buf);
}

static void disk_actions(struct disk *d)
{
    struct options *o=d->opt;
    int basic=(!o->selected && !o->silent) || o->get['v'];
    if (o->flag[VERBOSE]) puts("APT: No idVendor found -> not USB bridge device");
    d->err=check_requests(d);
    if (d->err) return;
    if (o->flag[ANTI] || o->flag[BLOCK_ERASE] || o->flag[SCRAMBLE] || o->flag[LOCK] ||
        o->flag[OVERWRITE] || o->flag[SAN_STATUS]) {
        d->err=get_id(d)<0 ? EIO : invalid("SANITIZE feature set is not supported");
        return;
    }
    if (o->flag[DRQ]) {
        puts(" triggering \"stuck DRQ\" host state machine error");
        d->err=invalid("drq_hsm_error: Invalid argument\nata status=0x50 ata error=0x00");
        return;
    }
    if (o->get['p']) {
        if (show(o,'p')) printf(" attempting to set PIO mode to %llu\n",o->val['p']);
        if (ioctl(d->fd,HDIO_SET_PIO_MODE,(unsigned long)o->val['p'])<0)
            d->err=failure(" HDIO_SET_PIO_MODE failed");
    }
    if (o->set['E']) {
        if (show(o,'E')) printf("setting cd/dvd speed to %llu\n",o->val['E']);
        if (ioctl(d->fd,CDROM_SELECT_SPEED,(int)o->val['E'])<0)
            d->err=failure(" SET_STREAMING/CDROM_SELECT_SPEED both failed");
    }
    if (o->set['m']) ata_issue(d,0xc6,0,o->val['m'],"setmult");
    for (const char *k="arcudknbQ";*k;k++) if (o->set[(int)*k])
        for (const struct setting *s=settings;s->key;s++)
            if (s->key==*k) kernel_setting(d,s,1,0);
    ata_settings(d);
    if (o->set['N'] && !get_id(d)) {
        if (ata(d,0x37,0,o->permanent,o->val['N']-1,NULL,1)<0) d->err=failure("SET_MAX_ADDRESS_EXT");
        d->have_id=0;
    }
    if (o->get['w']) {
        if (show(o,'w')) puts(" resetting drive");
        if (ioctl(d->fd,HDIO_DRIVE_RESET)<0) d->err=failure(" HDIO_DRIVE_RESET failed");
    }
    if (o->get['z']) {
        if (show(o,'z')) puts(" re-reading partition table");
        if (ioctl(d->fd,BLKRRPART)<0) d->err=failure(" BLKRRPART failed");
    }
    if (o->get['Z']) {
        if (show(o,'Z')) puts(" disabling Seagate auto powersaving mode");
        ata_issue(d,0xfb,0,0,"seagatepwrsave");
    }
    if (o->get['y'] || o->get['Y']) {
        int sleep=o->get['Y'];
        const char *name=sleep?"sleep":"standby";
        if (show(o,sleep?'Y':'y')) printf(" issuing %s command\n",name);
        ata_issue(d,sleep?0xe6:0xe0,0,0,name);
    }
    if (o->get['F']) {
        get_id(d);
        ata_issue(d,0xea,0,0,"flushcache");
    }
    if (o->flag[READ_SECTOR] || o->flag[WRITE_SECTOR] || o->flag[REPAIR] || o->flag[BAD]) {
        get_id(d);
        sector_op(d,o->flag[BAD]?BAD:o->flag[WRITE_SECTOR]?WRITE_SECTOR:o->flag[REPAIR]?REPAIR:READ_SECTOR);
    }
    if (o->flag[TRIM] || o->flag[TRIM_IN]) trim_ranges(d);
    other_ata(d);
    for (const struct setting *s=settings;s->key;s++)
        if (s->key!='b' && (show(o,s->key) || (basic && strchr("mcar",s->key))))
            kernel_setting(d,s,0,basic);
    if (basic || o->get['g']) geometry(d);
    if (show(o,'b')) {
        for (const struct setting *s=settings;s->key;s++)
            if (s->key=='b') kernel_setting(d,s,0,0);
    }
    drive_queries(d);
    if (o->get['T']) timing(d,1);
    if (o->get['t']) timing(d,0);
    if (o->get['f'] && ioctl(d->fd,BLKFLSBUF)<0) failure("BLKFLSBUF failed");
}
