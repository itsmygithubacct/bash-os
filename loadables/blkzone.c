/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <linux/blkzoned.h>
#include <linux/fs.h>

static void __attribute__((noreturn))
zone_usage_error (void)
{
    /* A subcommand can have its own diagnostic prefix. Keep the
       program name in the help hint in that case. */
    fprintf (stderr,"%s: ",opts.prog);
    if (opts.longname)
        fprintf (stderr,"option '--%s' %s\n",opts.longname,
                 strchr (opts.word,'=') ? "doesn't allow an argument" : "requires an argument");
    else if (!strncmp (opts.word,"--",2)) {
        size_t len = strcspn (opts.word+2,"=");
        int matches = 0;
        for (const struct bos_longopt *o = opts.longopts; o->name; o++)
            if (!strncmp (o->name,opts.word+2,len)) {
                if (!matches++) fprintf (stderr,"option '%s' is ambiguous; possibilities:",opts.word);
                fprintf (stderr," '--%s'",o->name);
            }
        if (!matches) fprintf (stderr,"unrecognized option '%s'",opts.word);
        fputc ('\n',stderr);
    } else {
        const char *spec = strchr (opts.shortopts,opts.optopt);
        fprintf (stderr,"%s -- '%c'\n",spec && spec[1] == ':' ?
                 "option requires an argument" : "invalid option",opts.optopt);
    }
    bos_try_help (prog);
    _exit (1);
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {
        {"offset",1,'o'}, {"count",1,'c'}, {"length",1,'l'}, {"verbose",0,'v'}, {"force",0,'f'}, STANDARD};
    const char *commands[] = {"report","capacity","reset","open","close","finish"};
    unsigned long ops[] = {0,0,BLKRESETZONE,BLKOPENZONE,BLKCLOSEZONE,BLKFINISHZONE};
    int c, cmd = -1, force = 0, verbose = 0, limits = 0;
    uint64_t start = 0, length = 0, count = 0, sectors, total = 0;
    if (argc > 1 && argv[1][0] != '-') {
        for (int i = 0; i < 6; i++) if (!strcmp (argv[1],commands[i])) cmd = i;
        if (cmd < 0) fail (1, "%s is not valid command name", argv[1]);
        words = words->next;
    }
    parse ("o:c:l:vfhV", options);
    if (cmd >= 0) {
        opts.prog = commands[cmd];
        opts.silent = 1;
    }
    while ((c = option ("\nUsage:\n blkzone <command> [options] <device>\n"
        " report, capacity, reset, open, close or finish zones\n"
        " -o, --offset SECTOR   -l, --length SECTORS   -c, --count ZONES\n"
        " -v, --verbose         -f, --force")) != -1) {
        switch (c) {
        case '?': zone_usage_error ();
        case 'o': start = quantity (opts.optarg, "failed to parse zone offset"); break;
        case 'l': length = quantity (opts.optarg, "failed to parse number of sectors"); limits |= 1; break;
        case 'c': count = number (opts.optarg,10,UINT_MAX,"failed to parse number of zones",1); limits |= 2; break;
        case 'v': verbose = 1; break;
        case 'f': force = 1; break;
        }
        if (limits == 3) fail (1, "mutually exclusive arguments: --count --length");
    }
    if (cmd < 0) fail (1, "no command specified");
    if (!opts.noperands) fail (1, "no device specified");
    if (opts.noperands > 1) fail (1, "unexpected number of arguments");
    char *path = opts.operands[0];
    struct stat st;
    if (cmd >= 2 && (stat (path,&st) || !S_ISBLK (st.st_mode)))
        fail (1,"%s: unable to determine zone size",path);
    int fd = device_open (path, cmd < 2 ? O_RDONLY : O_RDWR | (force ? 0 : O_EXCL));
    unsigned size;
    if (fstat (fd, &st) || !S_ISBLK (st.st_mode)) fail (1, "%s: not a block device", path);
    if (ioctl (fd, BLKGETZONESZ, &size) || !size || ioctl (fd, BLKGETSIZE64, &sectors))
        fail (1, "%s: unable to determine zone size", path);
    sectors /= 512;
    if (start >= sectors) fail (1, "%s: offset is greater than or equal to device size",path);
    if (count) length = count*size;
    if (!length || length > sectors-start) length = sectors-start;
    if (cmd >= 2) {
        static const char *const requests[] = {NULL,NULL,"BLKRESETZONE","BLKOPENZONE","BLKCLOSEZONE","BLKFINISHZONE"};
        if (start % size)
            fail (1,"%s: offset %" PRIu64 " is not aligned to zone size %u",path,start,size);
        if (length % size && start+length != sectors)
            fail (1,"%s: number of sectors %" PRIu64 " is not aligned to zone size %u",path,length,size);
        struct blk_zone_range range = {start,length};
        if (ioctl (fd, ops[cmd], &range)) fail (1, "%s: %s ioctl failed: %s",path,requests[cmd],strerror (errno));
        if (verbose) printf ("%s: successful %s of zones in range from %" PRIu64 ", to %" PRIu64,
                             path,commands[cmd],start,start+length);
        return;
    }

    static const char *const types[] = {"UNKNOWN","CONVENTIONAL","SEQ_WRITE_REQUIRED","SEQ_WRITE_PREFERRED"};
    static const char *const conditions[16] = {
        [0]="nw", [1]="em", [2]="oi", [3]="oe", [4]="cl", [13]="ro", [14]="fu", [15]="ol"
    };
    enum { BATCH = 4096 };
    struct blk_zone_report *r = calloc (1, sizeof *r + BATCH*sizeof (struct blk_zone));
    if (!r) fail (1, "out of memory");
    uint64_t remaining = length/size + !!(length%size);
    while (remaining) {
        r->sector = start;
        r->nr_zones = remaining < BATCH ? remaining : BATCH;
        if (ioctl (fd, BLKREPORTZONE, r)) fail (1, "%s: BLKREPORTZONE ioctl failed: %s", path, strerror (errno));
        if (!r->nr_zones) break;
        if (verbose) printf ("Found %u zones from 0x%" PRIx64 "\n",r->nr_zones,start);
        remaining -= r->nr_zones;
        for (unsigned i = 0; i < r->nr_zones; i++) {
            struct blk_zone *z = r->zones+i;
            if (z->start+z->len <= start) fail (1, "invalid zone range");
            start = z->start+z->len;
            unsigned long long cap = r->flags & BLK_ZONE_REP_CAPACITY ? z->capacity : z->len;
            total += cap;
            if (cmd) continue;
            const char *cond = z->cond < 16 ? conditions[z->cond] : NULL;
            printf ("  start: 0x%09llx, len 0x%06llx, cap 0x%06llx, wptr 0x%06llx "
                    "reset:%u non-seq:%u, zcond:%2u(%s) [type: %u(%s)]\n",
                    z->start,z->len,cap,z->type == 1 ? 0 : z->wp-z->start,z->reset,z->non_seq,
                    z->cond,cond ? cond : "x?",z->type,types[z->type <= 3 ? z->type : 0]);
        }
    }
    if (cmd) printf ("0x%09" PRIx64 "\n",total);
}

DISK_TOOL (blkzone, "blkzone", "Inspect and manage zones on a disk.",
           "blkzone <command> [options] <device>");
