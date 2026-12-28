/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "disk-cli.h"
#include "hotplug.h"
#define CPU_ROOT "/sys/devices/system/cpu/"

static unsigned long
index_arg (const char **p, const char *list)
{
    char *end;
    if (!isdigit ((unsigned char)**p)) fail (1, "failed to parse CPU list: %s", list);
    unsigned long n = strtoul (*p, &end, 10);
    *p = end;
    return n;
}

static int
cpu_action (int i, int cmd)
{
    char path[128], val[64];
    int config = cmd == 'c' || cmd == 'g', on = cmd == 'c' || cmd == 'e';
    const char *action = config ? (on ? "configured" : "deconfigured") : (on ? "enabled" : "disabled");
    snprintf (path,sizeof path,CPU_ROOT "cpu%d",i);
    if (access (path,F_OK)) {
        fprintf (stderr,"%s: CPU %d does not exist\n",prog,i);
        return 1;
    }
    strcat (path, config ? "/configure" : "/online");
    if (attribute (path,val,sizeof val)) {
        fprintf (stderr,"%s: CPU %d is not %s\n",prog,i,config ? "configurable" : "hot pluggable");
        return 1;
    }
    if (atoi (val) == on) printf ("CPU %d is already %s\n",i,action);
    else if (change (path,on ? "1" : "0")) {
        fprintf (stderr,"%s: CPU %d %s failed: %s\n",prog,i,
                 config ? (on ? "configure" : "deconfigure") : (on ? "enable" : "disable"),strerror (errno));
        return 1;
    } else printf ("CPU %d %s\n",i,action);
    return 0;
}

static void
cpu_list (const char *list, unsigned char *selected, unsigned long limit)
{
    memset (selected,0,limit);
    const char *p = list;
    for (;;) {
        unsigned long first = index_arg (&p,list), last = first, step = 1;
        if (*p == '-') {
            p++; last = index_arg (&p,list);
            if (*p == ':') { p++; step = index_arg (&p,list); }
        }
        if (!step || last < first || (*p && *p != ',')) fail (1,"failed to parse CPU list: %s",list);
        if (last >= limit) fail (1,"invalid CPU number in CPU list: %s",list);
        for (unsigned long i = first;; i += step) {
            selected[i] = 1;
            if (step > last-i) break;
        }
        if (!*p) break;
        p++;
    }
}

static void
run (int argc, char **argv)
{
    static const struct bos_longopt options[] = {{"enable",1,'e'},{"disable",1,'d'},
        {"configure",1,'c'},{"deconfigure",1,'g'},{"dispatch",1,'p'},{"rescan",0,'r'},STANDARD};
    int c, cmd = 0, rescan = 0;
    const char *list = NULL;
    char possible[4096];
    unsigned long limit = 64;
    if (!attribute (CPU_ROOT "possible",possible,sizeof possible)) {
        unsigned long last = strtoul (possible,NULL,10);
        char *sep = strrchr (possible,'-');
        if (sep) last = strtoul (sep+1,NULL,10);
        if (last < 1048576) limit = (last/64+1)*64;
    }
    unsigned char *selected = calloc (limit,1);
    if (!selected) fail (1,"out of memory");
    parse ("e:d:c:g:p:rhV", options);
    while ((c = option ("\nUsage:\n chcpu [options]\n"
        " -e, --enable LIST       -d, --disable LIST\n -c, --configure LIST    -g, --deconfigure LIST\n"
        " -r, --rescan            -p, --dispatch horizontal|vertical")) != -1) {
        if (c == 'r') { rescan = 1; continue; }
        if (cmd && cmd != c)
            fail (1,"mutually exclusive arguments: --configure --disable --enable --deconfigure --dispatch");
        cmd = c;
        /* The utility parses the last consumed argument word, including
           its option spelling for an attached argument. */
        list = opts.optarg;
        if ((opts.word[1] == '-' && strchr (opts.word,'=')) ||
            (opts.word[1] != '-' && opts.word[2] && opts.word[1] == c))
            list = opts.word;
        if (cmd != 'p') cpu_list (list,selected,limit);
        else if (strcmp (list,"horizontal") && strcmp (list,"vertical"))
            fail (1,"unsupported argument: %s",list);
    }
    if (opts.noperands || (!cmd && !rescan)) fail (0,"bad usage");
    if (rescan) {
        if (access (CPU_ROOT "rescan",F_OK)) fail (1,"This system does not support rescanning of CPUs");
        if (change (CPU_ROOT "rescan","1")) fail (1,"Failed to trigger rescan of CPUs: %s",strerror (errno));
        puts ("Triggered rescan of CPUs");
        if (!cmd) return;
    }
    if (cmd == 'p') {
        int vertical = !strcmp (list,"vertical");
        if (access (CPU_ROOT "dispatching",F_OK))
            fail (1,"This system does not support setting the dispatching mode of CPUs");
        if (change (CPU_ROOT "dispatching",vertical ? "1" : "0"))
            fail (1,"Failed to set dispatching mode: %s",strerror (errno));
        printf ("Successfully set %s dispatching mode\n",list);
        return;
    }
    int errors = 0;
    for (unsigned long i = 0; i < limit; i++)
        if (selected[i]) errors += cpu_action (i,cmd);
    if (errors) _exit (bos_finish_output (64));
}

DISK_TOOL (chcpu, "chcpu", "Change CPU availability.",
           "chcpu [options]");
