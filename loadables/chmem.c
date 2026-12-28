/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include "hotplug.h"
#define MEMORY_ROOT "/sys/devices/system/memory/"

static int
memory_dir (const struct dirent *d)
{
    return !strncmp (d->d_name,"memory",6) && isdigit ((unsigned char)d->d_name[6])
        && !d->d_name[6+strspn (d->d_name+6,"0123456789")];
}

static int
compare_blocks (const struct dirent **a, const struct dirent **b)
{
    unsigned long x = strtoul ((*a)->d_name+6,NULL,10), y = strtoul ((*b)->d_name+6,NULL,10);
    return (x > y)-(x < y);
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {{"enable",0,'e'},{"disable",0,'d'},
        {"blocks",0,'b'},{"verbose",0,'v'},{"zone",1,'z'},STANDARD};
    const char *zones[] = {"DMA","DMA32","Normal","Highmem","Movable","Device",NULL};
    if (access (MEMORY_ROOT,R_OK))
        fail (1,"Failed to read /sys/devices/system/memory: %s",strerror (errno));
    int c, cmd = 0, blocks = 0, verbose = 0;
    const char *zone = NULL;
    parse ("edbvz:hV",options);
    while ((c = option ("\nUsage:\n chmem [options] [SIZE|RANGE|BLOCKRANGE]\n"
        " -e, --enable    -d, --disable    -b, --blocks    -v, --verbose\n"
        " -z, --zone DMA|DMA32|Normal|Highmem|Movable|Device")) != -1) {
        if (c == 'b') blocks = 1;
        else if (c == 'v') verbose = 1;
        else if (c == 'z') zone = opts.optarg;
        else {
            if (cmd && c != cmd) fail (1,"mutually exclusive arguments: --disable --enable");
            cmd = c;
        }
    }
    if (!cmd || opts.noperands != 1) fail (0,"bad usage");
    char buf[128], path[128], valid[256];
    if (attribute (MEMORY_ROOT "block_size_bytes",buf,sizeof buf)) fail (1,"cannot read memory block size");
    unsigned long long size = number (buf,16,LLONG_MAX,"invalid block size",1);
    if (!size) fail (1,"invalid block size");
    char *arg = strdup (opts.operands[0]);
    if (!arg) fail (1,"out of memory");
    char *dash = strchr (arg,'-');
    int range = blocks || dash, enable = cmd == 'e';
    unsigned long long first = 0, last = UINT64_MAX, target = 0;
    if (range) {
        if (dash && strchr (dash+1,'-')) fail (1,"Invalid parameter: %s",arg);
        if (dash) *dash++ = 0;
        if (!blocks) {
            if (strncasecmp (arg,"0x",2)) fail (1,"Invalid start address format: %s",arg);
            if (strncasecmp (dash,"0x",2)) fail (1,"Invalid end address format: %s",dash);
        }
        first = number (arg,blocks ? 10 : 16,UINT64_MAX,
                        dash ? "Failed to parse start" : "Failed to parse block number",1);
        last = dash && *dash ? number (dash,blocks ? 10 : 16,UINT64_MAX,"Failed to parse end",1) : first;
        if (last < first) fail (1,"Invalid range: %s",opts.operands[0]);
        if (!blocks) {
            if (first%size || (last+1)%size)
                fail (1,"Start address and (end address + 1) must be aligned to memory block size (%lluM)",size>>20);
            first /= size; last /= size;
        }
    } else {
        uint64_t amount = quantity (arg,"Failed to parse size");
        if (!arg[strspn (arg,"0123456789")]) {
            if (amount > UINT64_MAX>>20) fail (1,"Size too large");
            amount <<= 20;
        }
        if (amount%size) fail (1,"Size must be aligned to memory block size (%lluM)",size>>20);
        target = amount/size;
    }
    if (zone) {
        int i = 0;
        while (zones[i] && strcasecmp (zones[i],zone)) i++;
        if (!zones[i]) fail (0,"unknown memory zone: %s",zone);
        zone = zones[i];
    }
    if (!range && !target) return;
    struct dirent **dirs;
    int n = scandir (MEMORY_ROOT,&dirs,memory_dir,compare_blocks);
    if (n < 0) fail (1,"cannot list memory blocks: %s",strerror (errno));
    unsigned long long done = 0;
    int errors = 0;
    const char *verb = enable ? "enable" : "disable";
    for (int j = 0; j < n; j++) {
        unsigned long long i = strtoull (dirs[enable ? j : n-1-j]->d_name+6,NULL,10);
        if (i < first || i > last) continue;
        snprintf (path,sizeof path,MEMORY_ROOT "memory%llu/state",i);
        if (attribute (path,buf,sizeof buf)) continue;
        int already = !strcmp (buf,enable ? "online" : "offline");
        if (already && !range) continue;
        snprintf (path,sizeof path,MEMORY_ROOT "memory%llu/valid_zones",i);
        if (attribute (path,valid,sizeof valid)) valid[0] = 0;
        if (!already && zone && !strstr (valid,zone)) continue;
        const char *value = !enable ? "offline" : zone ? (!strcmp (zone,"Movable") ? "online_movable" :
                            "online_kernel") : strstr (valid,"Movable") ? "online_movable" : "online";
        snprintf (path,sizeof path,MEMORY_ROOT "memory%llu/state",i);
        int error = !already && change (path,value);
        if (verbose) printf ("Memory Block %llu (0x%016llx-0x%016llx) %s%s%s\n",i,i*size,(i+1)*size-1,
                            already ? "already " : "",verb,error ? " failed" : "d");
        if (error) errors++;
        else if (++done == target) break;
    }
    if (!range && done != target) {
        if (!done) fail (1,"Could only %s 0B of memory",verb);
        fail (64,"Could only %s %lluM of memory",verb,done*size>>20);
    }
    if (!done || errors || (range && done-1 != last-first)) _exit (bos_finish_output (done ? 64 : 1));
}

DISK_TOOL (chmem, "chmem", "Change memory block availability.",
           "chmem [options] [SIZE");
