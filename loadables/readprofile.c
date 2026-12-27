/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include <sys/utsname.h>
#include <zlib.h>

static int verbose;

static void
summary (unsigned long long addr, const char *name, unsigned long long hits, uint64_t len)
{
    if (verbose) printf ("%016llx %-40s %6llu",addr,name,hits);
    else printf ("%6llu %-40s",hits,name);
    printf (" %8.4f\n",len ? (double)hits/len : 0);
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {
        {"all",0,'a'},{"histbin",0,'b'},{"info",0,'i'},{"mapfile",1,'m'},{"multiplier",1,'M'},
        {"profile",1,'p'},{"reset",0,'r'},{"counters",0,'s'},{"verbose",0,'v'},{"no-auto",0,'n'},STANDARD};
    int c, all = 0, bins = 0, info = 0, native = 0, counters = 0, reset = 0, mult = 0;
    const char *map = NULL, *profile = "/proc/profile";
    parse ("abim:M:p:rsvnhV",options);
    while ((c = option ("\nUsage:\n readprofile [options]\n"
        " -m, --mapfile FILE    -p, --profile FILE    -M, --multiplier N\n"
        " -a, --all  -b, --histbin  -i, --info  -s, --counters\n"
        " -v, --verbose  -r, --reset  -n, --no-auto")) != -1)
        switch (c) {
        case 'm': map = opts.optarg; break;
        case 'p': profile = opts.optarg; break;
        case 'M': {
            char *end;
            errno = 0;
            mult = (int)strtoll (opts.optarg,&end,10);
            if (*end || end == opts.optarg || errno)
                fail (1,"failed to parse multiplier: '%s'%s%s",opts.optarg,
                      errno ? ": " : "",errno ? strerror (errno) : "");
            reset = 1;
            break;
        }
        case 'a': all = 1; break;
        case 'b': bins = 1; break;
        case 'i': info = 1; break;
        case 'r': reset = 1; break;
        case 'v': verbose = 1; break;
        case 's': counters = 1; break;
        case 'n': native = 1; break;
        }
    if (reset) {
        int fd = open ("/proc/profile",O_WRONLY);
        int len = mult ? sizeof mult : 1;
        if (fd < 0 || write (fd,&mult,len) != len) fail (1,"/proc/profile: %s",strerror (errno));
        return;
    }
    FILE *fp = fopen (profile,"rb");
    if (!fp) fail (1,"%s: %s",profile,strerror (errno));
    size_t cap = 4096, used = 0;
    uint32_t *data = NULL;
    do {
        if (cap > (1u<<28) || !(data = realloc (data,cap+4))) fail (1,"profile too large");
        used += fread ((char *)data+used,1,cap-used,fp);
        if (ferror (fp)) fail (1,"%s: %s",profile,strerror (errno));
        cap *= 2;
    } while (!feof (fp));
    if (!used) fail (1,"%s: input file is empty",profile);
    memset ((char *)data+used,0,4);
    size_t words_read = (used+3)/4;
    if (!native && data[0] > 65535 && __builtin_bswap32 (data[0]) < 65536) {
        fprintf (stderr,"%s: Assuming reversed byte order. Use -n to force native byte order.\n",prog);
        for (size_t i = 0; i < words_read; i++) data[i] = __builtin_bswap32 (data[i]);
    }
    unsigned step = data[0];
    if (info) { printf ("Sampling_step: %u\n",step); return; }
    char path[256];
    if (!map) {
        struct utsname u;
        uname (&u);
        snprintf (path,sizeof path,"/boot/System.map-%s",u.release);
        map = access (path,R_OK) ? "/boot/System.map" : path;
    }
    gzFile f = gzopen (map,"rb");
    if (!f) fail (1,"%s: %s",map,strerror (errno));
    unsigned long long addr, base = 0, prev = 0, total = 0;
    char line[4096], sym[2048], name[2048], type;
    unsigned lineno = 0;
    size_t pos = 1;
    int found = 0;
    while (gzgets (f,line,sizeof line)) {
        lineno++;
        if (sscanf (line,"%llx %c %2047s",&addr,&type,sym) != 3)
            fail (1,"%s(%u): wrong map line",map,lineno);
        if (!found) {
            if (strcmp (sym,"_stext")) continue;
            base = prev = addr;
            strcpy (name,sym);
            found = 1;
            continue;
        }
        if (!strchr ("TtWw",type)) break;
        if (addr < prev || !step || (addr-base)/step > words_read)
            fail (1,"%s(%u): profile address out of range",map,lineno);
        size_t end = (addr-base)/step;
        unsigned long long hits = 0;
        int printed = 0;
        for (; pos < end; pos++) {
            hits += data[pos];
            if (bins && (data[pos] || all)) {
                if (!printed++) printf ("%s:\n",name);
                printf ("\t%llx\t%u\n",base+(pos-1)*step,data[pos]);
            }
        }
        if (bins) {
            if (hits) printf ("  total\t\t\t\t%llu\n",hits);
        } else if (hits || all) {
            summary (prev,name,hits,addr-prev);
            if (counters)
                for (size_t j = (prev-base)/step+1; j < end; j++)
                    if (data[j] || all)
                        printf ("\t%#llx\t%s+%#llx\t%u\n",base+(j-1)*step,name,
                                base+(j-1)*step-prev,data[j]);
        }
        total += hits;
        prev = addr;
        strcpy (name,sym);
    }
    if (!found) fail (1,"can't find \"_stext\" in %s",map);
    printf ("%6u *unknown*\n",data[words_read-1]);
    summary (0,"total",total,prev-base);
}

DISK_TOOL (readprofile, "readprofile", "Decode kernel profile counters.",
           "readprofile [options]");
