/* SPDX-License-Identifier: MIT */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "loadables.h"
#include "run-apart.h"
#include "gnu-longopt.h"

#include "libc-options.h"
#include <dirent.h>

#ifndef GCONV_DIR
#if defined(__x86_64__)
#define GCONV_DIR "/usr/lib/x86_64-linux-gnu/gconv/"
#elif defined(__aarch64__)
#define GCONV_DIR "/usr/lib/aarch64-linux-gnu/gconv/"
#else
#define GCONV_DIR "/usr/lib/gconv/"
#endif
#endif

typedef uint16_t Half;
typedef struct { char *from, *to, *dir, *module; } Edge;
typedef struct { char *name, *target; int index; } Name;
typedef struct { char *s; size_t len; Half pos; int sequence; } String;
typedef struct { Half name, outdir, out, indir, in, extra; } Record;
enum { LIMIT=8192 };
static Edge *edges;
static Name *names;
static String *strings;
static int ne, nn, ns, alias_count;
static char pool[65536];
static Half extra[32768];
static Record *records;
static WORD_LIST *args;
static const char *prefix="";

static void overflow(void)
{
    fputs("iconvconfig: configuration too large\n",stderr);
    _exit(1);
}

static char *concat(const char *a, const char *b)
{
    char *s;
    if (asprintf(&s,"%s%s",a,b)<0) _exit(1);
    return s;
}

static char *upper(char *s)
{
    for (char *p=s; *p; p++) *p=toupper((unsigned char)*p);
    return s;
}

static void remember(char *s)
{
    if (!*s) return;
    if (ns>=LIMIT*3) overflow();
    strings[ns]=(String){s,strlen(s),0,ns};
    ns++;
}

static Name *add_name(char *s, char *target)
{
    for (int i=0;i<nn;i++) if (!strcmp(names[i].name,s)) return names+i;
    if (nn>=LIMIT) overflow();
    if (target) {
        alias_count++;
        size_t n=strlen(s), m=strlen(target);
        if (m>n && !strcmp(target+m-n,s)) remember(target);
    }
    remember(s);
    names[nn]=(Name){s,target,-1};
    return names+nn++;
}

static void edge(char *from, char *to, char *dir, char *module)
{
    if (ne>=LIMIT) overflow();
    for (int i=0;i<ne;i++)
        if (!strcmp(edges[i].from,from) && !strcmp(edges[i].to,to)) return;
    edges[ne++]=(Edge){from,to,dir,module};
    remember(dir);
    remember(module);
}

static void defaults(void)
{
    /* Canonical spellings and aliases exposed by an empty configuration. */
    static const char *const base[][3]={
        {"INTERNAL",NULL,"WCHAR_T//"},
        {"ANSI_X3.4-1968//","ascii","ANSI_X3.4-1986// ANSI_X3.4// ASCII// CP367// IBM367// ISO-IR-6// ISO646-US// ISO_646.IRV:1991// OSF00010020// US-ASCII// CSASCII// US//"},
        {"UNICODEBIG//","ucs2reverse","UCS-2BE//"},
        {"UCS-4LE//","ucs4le",""},
        {"ISO-10646/UTF8/","utf8","ISO-10646/UTF-8/ ISO-IR-193// OSF05010001// UTF-8// UTF8//"},
        {"ISO-10646/UCS4/","ucs4","10646-1:1993// 10646-1:1993/UCS4/ CSUCS4// ISO-10646// OSF00010104// OSF00010105// OSF00010106// UCS-4// UCS-4BE// UCS4//"},
        {"ISO-10646/UCS2/","ucs2","OSF00010100// OSF00010101// OSF00010102// UCS-2// UCS-2LE// UCS2// UNICODELITTLE//"}
    };
    static const int order[]={0,5,3,6,2,4,1};
    for (size_t j=0;j<sizeof order/sizeof *order;j++) {
        int i=order[j];
        char *name=(char *)base[i][0], *list=savestring(base[i][2]);
        if (i) {
            edge("INTERNAL",name,"",concat("=INTERNAL->",base[i][1]));
            edge(name,"INTERNAL","",concat(concat("=",base[i][1]),"->INTERNAL"));
        }
        for (char *p=strtok(list," ");p;p=strtok(NULL," ")) add_name(p,name);
    }
}

static int config_file(char *dir, char *path)
{
    FILE *f=fopen(path,"r");
    if (!f) return 0;
    char line[8192];
    while (fgets(line,sizeof line,f)) {
        if (!strchr(line,'\n') && !feof(f)) overflow();
        line[strcspn(line,"#")]=0;
        const char *ws=" \r\t\n";
        char *key=strtok(line,ws), *from=strtok(NULL,ws), *to=strtok(NULL,ws);
        if (!key || !from || !to) continue;
        upper(from);
        upper(to);
        if (!strcmp(key,"alias")) add_name(savestring(from),savestring(to));
        if (strcmp(key,"module")) continue;
        char *file=strtok(NULL,ws);
        if (!file) continue;
        size_t n=strlen(file);
        char *module=n>=3 && !strcmp(file+n-3,".so") ? savestring(file) : concat(file,".so");
        edge(savestring(from),savestring(to),dir,module);
    }
    fclose(f);
    return 1;
}

static int directory(const char *arg)
{
    char *dir=concat(arg,*arg && arg[strlen(arg)-1]=='/' ? "" : "/");
    char *root=*dir=='/' ? concat(prefix,dir) : dir;
    int read_any=config_file(dir,concat(root,"gconv-modules"));
    char *folder=concat(root,"gconv-modules.d/");
    DIR *d=opendir(folder);
    if (d) {
        struct dirent *ent;
        while ((ent=readdir(d))) {
            size_t n=strlen(ent->d_name);
            if (n>5 && !strcmp(ent->d_name+n-5,".conf"))
                read_any |= config_file(dir,concat(folder,ent->d_name));
        }
        closedir(d);
    }
    if (!read_any) {
        fprintf(stderr,"iconvconfig: failed to open gconv configuration files in `%s': No such file or directory\n",dir);
        fputs("iconvconfig: ensure that the directory contains either a valid gconv-modules file or a gconv-modules.d directory with configuration files with names ending in .conf.\n",stderr);
    }
    return !read_any;
}

static int by_pair(const void *x,const void *y)
{
    const Edge *a=x,*b=y;
    int c=strcmp(a->from,b->from);
    return c ? c : strcmp(b->to,a->to);
}

static int by_name(const void *x,const void *y)
{
    return strcmp(((const Name *)x)->name,((const Name *)y)->name);
}

static int by_suffix(const void *x,const void *y)
{
    const String *a=x,*b=y;
    for (size_t i=1;i<=a->len && i<=b->len;i++) {
        int diff=(unsigned char)a->s[a->len-i]-(unsigned char)b->s[b->len-i];
        if (diff) return diff;
    }
    return (a->len>b->len)-(a->len<b->len);
}

/* Names that are suffixes of a longer string share its terminator. */
static size_t pack(void)
{
    qsort(strings,ns,sizeof *strings,by_suffix);
    size_t len=1;
    for (int i=0;i<ns;) {
        int end=i;
        while (end+1<ns && strings[end+1].len>=strings[end].len &&
               !strcmp(strings[end].s,strings[end+1].s+strings[end+1].len-strings[end].len)) end++;
        if (len+strings[end].len+1>=sizeof pool) overflow();
        strcpy(pool+len,strings[end].s);
        len+=strings[end].len+1;
        for (;i<=end;i++) strings[i].pos=len-strings[i].len-1;
    }
    /* Resolve ambiguous suffixes to the first spelling registered. */
    for (int i=ns-1;i>=0;i--) {
        int chosen=-1;
        for (int j=i+1;j<ns;j++) {
            if (strings[j].len<strings[i].len ||
                strcmp(strings[i].s,strings[j].s+strings[j].len-strings[i].len)) break;
            if (strings[j].len>strings[i].len &&
                (chosen<0 || strings[j].sequence<strings[chosen].sequence)) chosen=j;
        }
        if (chosen>=0) strings[i].pos=strings[chosen].pos+strings[chosen].len-strings[i].len;
    }
    return (len+1)&~(size_t)1;
}

static Half offset(char *s)
{
    if (!*s) return 0;
    String key={s,strlen(s),0,0};
    String *v=bsearch(&key,strings,ns,sizeof *strings,by_suffix);
    return v ? v->pos : 0;
}

static unsigned hash_name(const char *p)
{
    unsigned h=0;
    while (*p) {
        h=(h<<4)+(unsigned char)*p++;
        unsigned top=h&0xf0000000U;
        h^=top^(top>>24);
    }
    return h;
}

static int prime(int n)
{
    for (int i=2;i*i<=n;i++) if (n%i==0) return 0;
    return 1;
}

static int index_of(char *s)
{
    Name key={s,NULL,0};
    Name *v=bsearch(&key,names,nn,sizeof *names,by_name);
    return v ? v->index : -1;
}

static void cache(const char *path)
{
    defaults();
    qsort(edges,ne,sizeof *edges,by_pair);
    add_name("INTERNAL",NULL)->index=0;
    int count=1;
    for (int i=0;i<ne;i++) {
        Name *a=add_name(edges[i].from,NULL), *b=add_name(edges[i].to,NULL);
        if (a->index<0) a->index=count++;
        if (b->index<0) b->index=count++;
    }
    qsort(names,nn,sizeof *names,by_name);
    /* Unresolved aliases still contribute their strings, but have no
       conversion record and do not occupy a hash bucket. */
    for (int i=0;i<nn;i++) if (names[i].target && index_of(names[i].target)<0) {
        remember(names[i].target);
        alias_count--;
    }
    size_t length=pack();
    int slots=(ne+alias_count)*3/2+1;
    while (!prime(slots)) slots++;
    size_t module=16+length+slots*4, end=module+count*sizeof(Record);
    if (end>65535) overflow();
    Half *hash=calloc(2*slots,sizeof *hash);
    if (!hash) overflow();
    for (int i=0;i<nn;i++) {
        Name *n=names+i;
        int id=n->target ? index_of(n->target) : n->index;
        if (id<0) continue;
        Half pos=offset(n->name);
        if (!n->target) records[id].name=pos;
        unsigned h=hash_name(n->name), j=h%slots;
        while (hash[2*j]) j=(j+1+h%(slots-2))%slots;
        hash[j*2]=pos;
        hash[j*2+1]=id;
    }
    int used=0;
    for (int i=0;i<ne;i++) {
        Edge *e=edges+i;
        int a=index_of(e->from), b=index_of(e->to);
        if (a<0 || b<0) continue;
        if (!a) {
            records[b].outdir=offset(e->dir);
            records[b].out=offset(e->module);
        } else if (!b) {
            records[a].indir=offset(e->dir);
            records[a].in=offset(e->module);
        }
    }
    for (int j=1;j<count;j++) {
        for (int i=ne-1;i>=0;i--) {
            Edge *e=edges+i;
            if (index_of(e->from)!=j) continue;
            int b=index_of(e->to);
            if (b<=0) continue;
            if (used+5>=32768) overflow();
            if (!records[j].extra) records[j].extra=used*2+1;
            extra[used++]=1;
            extra[used++]=b;
            extra[used++]=offset(e->dir);
            extra[used++]=offset(e->module);
        }
        if (records[j].extra) extra[used++]=0;
    }
    Half header[]={0x0324,0x2001,16,16+length,slots,module,end,0};
    char *tmp=concat(path,".XXXXXX");
    int fd=mkstemp(tmp);
    if (fd<0) _exit(1);
    FILE *f=fdopen(fd,"wb");
    if (f) {
        fchmod(fd,0644);
        fwrite(header,1,16,f);
        fwrite(pool,1,length,f);
        fwrite(hash,4,slots,f);
        fwrite(records,sizeof(Record),count,f);
        fwrite(extra,sizeof(Half),used,f);
        if (!ferror(f) && !fclose(f) && !rename(tmp,path)) return;
    }
    unlink(tmp);
    _exit(1);
}

static void run(int argc, char **argv)
{
    bos_pipe_as_given();
    const char *out=NULL;
    bos_getopt g;
    int only=compiler_options(&g,args,0,&out,&prefix);
    if (only<0) return;
    if (only && !g.noperands) {
        fputs("iconvconfig: Directory arguments required when using --nostdlib\n",stderr);
        _exit(2);
    }
    edges=calloc(LIMIT,sizeof *edges);
    if (!edges) overflow();
    names=calloc(LIMIT,sizeof *names);
    if (!names) overflow();
    strings=calloc(LIMIT*3,sizeof *strings);
    if (!strings) overflow();
    records=calloc(LIMIT,sizeof *records);
    if (!records) overflow();
    int errors=0;
    for (int i=0;i<g.noperands;i++) errors+=directory(g.operands[i]);
    if (!only) errors+=directory(GCONV_DIR);
    if (errors) {
        fputs("iconvconfig: no output file produced because warnings were issued\n",stderr);
        _exit(1);
    }
    cache(out ? out : concat(prefix,GCONV_DIR "gconv-modules.cache"));
}

int iconvconfig_builtin(WORD_LIST *list)
{
    args = list;
    int result = bos_run_apart(list, run);
    args = NULL;
    return result;
}
char *iconvconfig_doc[] = {"iconvconfig [OPTION...] [DIR...]", NULL};
struct builtin iconvconfig_struct = {
    "iconvconfig", iconvconfig_builtin, BUILTIN_ENABLED, iconvconfig_doc, "iconvconfig [OPTION...] [DIR...]", 0
};
