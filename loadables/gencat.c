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
#include <stdarg.h>
#include <iconv.h>
#include <langinfo.h>
#include <locale.h>

typedef unsigned int Id;
typedef struct Message {
    Id id;
    char *symbol, *text;
    const char *file;
    int line;
    struct Message *next;
} Message;
typedef struct Group {
    Id id;
    char *symbol;
    const char *file;
    int line;
    Message *messages;
    struct Group *next;
} Group;
static Group *groups, *current;
static WORD_LIST *args;
static const char *file;
static int line, errors, total;
static size_t bytes;
static Id highest;
static const Id magic = 0x960408de;

static void diagnostic(const char *fmt, ...)
{
    fprintf(stderr,"%s:%d: ",file,line);
    va_list ap;
    va_start(ap,fmt);
    vfprintf(stderr,fmt,ap);
    va_end(ap);
    putc('\n',stderr);
    errors=1;
}

static Group *group(Id id)
{
    for (Group *s=groups;s;s=s->next) if (s->id==id) return s;
    Group *s=xmalloc(sizeof *s);
    *s=(Group){id,NULL,file,line,NULL,groups};
    if (highest<id) highest=id;
    return groups=s;
}

static void insert(Group *s, Id id, char *symbol, char *text, int old)
{
    Message **p=&s->messages;
    if (symbol) {
        for (Message *m=*p;m;m=m->next) {
            if (m->symbol && !strcmp(symbol,m->symbol)) {
                diagnostic("duplicated message identifier");
                fprintf(stderr,"%s:%d: this is the first definition\n",m->file,m->line);
                return;
            }
            if (m->id>=id) id=m->id+1;
        }
    }
    while (*p && (*p)->id<id) p=&(*p)->next;
    if (*p && (*p)->id==id) {
        if (old) {
            if (!*(*p)->text) {
                *p=(*p)->next;
                total--;
            }
            return;
        }
        if (!(*p)->symbol) {
            diagnostic("duplicated message number");
            fprintf(stderr,"%s:%d: this is the first definition\n",(*p)->file,(*p)->line);
            return;
        }
        Message *m=*p;
        *p=m->next;
        Message **q=p;
        Id next=id+1;
        while (*q) { next=(*q)->id+1; q=&(*q)->next; }
        m->id=next;
        m->next=NULL;
        *q=m;
    }
    if (++total>100000) _exit(1);
    Message *m=xmalloc(sizeof *m);
    *m=(Message){id,symbol,text,file,line,*p};
    *p=m;
}

static void read_old(const char *path)
{
    FILE *f=fopen(path,"rb");
    if (!f) {
        if (errno==ENOENT) return;
        goto bad;
    }
    struct stat st;
    if (fstat(fileno(f),&st) || st.st_size<12 || st.st_size>128*1024*1024) goto bad;
    size_t n=st.st_size;
    Id *b=xmalloc(n);
    if (fread(b,1,n,f)!=n || b[0]!=magic || !b[1] || b[2]>(n-12)/24/b[1]) goto bad;
    size_t slots=b[1]*b[2], base=12+24*slots;
    for (size_t i=0;i<slots;i++) {
        Id *p=b+3+i*3;
        if (!p[0]) continue;
        if (p[2]>=n-base || !memchr((char *)b+base+p[2],0,n-base-p[2])) goto bad;
        insert(group(p[0]-1),p[1],NULL,(char *)b+base+p[2],1);
    }
    fclose(f);
    return;
bad:
    fputs("while opening old catalog file: Invalid argument\n",stderr);
    _exit(1);
}

/* Validate each message in its declared encoding. The catalog retains
   the original byte encoding, including when the locale differs. */
static int valid_text(iconv_t converter, char *text)
{
    if (converter==(iconv_t)-1) return 0;
    iconv(converter,NULL,NULL,NULL,NULL);
    size_t left=strlen(text);
    while (left) {
        char buf[1024], *p=buf;
        size_t room=sizeof buf;
        if (iconv(converter,&text,&left,&p,&room)==(size_t)-1 && errno!=E2BIG) return 0;
    }
    return 1;
}

static char *unescape(char *p, int quote, iconv_t converter)
{
    int quoted=quote && *p==quote;
    if (quoted) p++;
    char *start=p, *q=p;
    while (*p) {
        if (quoted && *p==quote) { quoted=0; break; }
        if (*p!='\\') { *q++=*p++; continue; }
        if (!*++p) break;
        if (*p>='0' && *p<='7') {
            int v=0;
            for (int i=0;i<3 && *p>='0' && *p<='7';i++) v=v*8+*p++-'0';
            char one[]={(char)v,0};
            if (v>255 || !valid_text(converter,one)) diagnostic("invalid escape sequence");
            else *q++=v;
        } else {
            const char *esc="ntvbrf", *x=strchr(esc,*p);
            *q++=x ? "\n\t\v\b\r\f"[x-esc] : *p;
            p++;
        }
    }
    if (quoted) diagnostic("unterminated message");
    *q=0;
    return start;
}

static void source(const char *path)
{
    FILE *f=!strcmp(path,"-") ? stdin : fopen(path,"r");
    if (!f) {
        fprintf(stderr,"cannot open input file `%s': %s\n",path,strerror(errno));
        _exit(1);
    }
    file=f==stdin ? "*standard input*" : path;
    line=0;
    iconv_t converter=iconv_open("UTF-8",nl_langinfo(CODESET));
    int quote=0;
    char buf[65536];
    size_t used=0;
    while (fgets(buf+used,sizeof buf-used,f)) {
        line++;
        size_t n=strlen(buf);
        bytes+=n-used;
        if (bytes>128*1024*1024) _exit(1);
        if (n==sizeof buf-1 && buf[n-1]!='\n') _exit(1);
        if (n && buf[n-1]=='\n') buf[--n]=0;
        if (n && buf[n-1]=='\\' && (n==1 || buf[n-2]!='\\')) { used=n-1; continue; }
        used=0;
        if (!n || strspn(buf," \t")==n) continue;
        char *s=buf;
        if (*s=='$') {
            s++;
            if (!*s || isspace((unsigned char)*s)) {
                s+=strspn(s," \t");
                if (!strncasecmp(s,"codeset=",8)) {
                    s+=8;
                    s[strcspn(s," \t")]=0;
                    if (converter!=(iconv_t)-1) iconv_close(converter);
                    converter=iconv_open("UTF-8",s);
                    if (converter==(iconv_t)-1) {
                        fputs("conversion modules not available\n",stderr);
                        errors=1;
                        break;
                    }
                }
                continue;
            }
            char *key=strsep(&s," \t");
            if (!s) s="";
            s+=strspn(s," \t");
            if ((!strcmp(key,"set") || !strcmp(key,"delset")) && !isalnum((unsigned char)*s) && *s!='_') {
                diagnostic("illegal set number");
                continue;
            }
            if (!strcmp(key,"quote")) quote=*s;
            else if (!strcmp(key,"set")) {
                s=strsep(&s," \t");
                if (isdigit((unsigned char)*s)) {
                    Id id=strtoul(s,NULL,10);
                    if (id) {
                        current=group(id);
                        current->symbol=NULL;
                        if (highest<id) highest=id;
                    }
                } else {
                    Group *t=groups;
                    while (t && (!t->symbol || strcmp(t->symbol,s))) t=t->next;
                    if (t) {
                        diagnostic("duplicate set definition");
                        fprintf(stderr,"%s:%d: this is the first definition\n",t->file,t->line);
                    } else {
                        current=group(++highest);
                        current->file=file;
                        current->line=line;
                        current->symbol=savestring(s);
                    }
                }
            } else if (strcmp(key,"delset")) diagnostic("unknown directive `%s': line ignored",key);
            continue;
        }
        if (!isalnum((unsigned char)*s) && *s!='_') { diagnostic("malformed line ignored"); continue; }
        char *key=strsep(&s," \t");
        char *symbol=NULL;
        Id id=1;
        if (isdigit((unsigned char)*key)) {
            id=strtoul(key,NULL,10);
            if (!id) continue;
        } else symbol=savestring(key);
        if (s && !valid_text(converter,s)) {
            diagnostic("invalid character: message ignored");
            continue;
        }
        char *text=s ? unescape(s,quote,converter) : "";
        insert(current,id,symbol,savestring(text),0);
    }
    if (ferror(f)) errors=1;
    if (converter!=(iconv_t)-1) iconv_close(converter);
    if (f!=stdin) fclose(f);
}

static FILE *destination(const char *path)
{
    FILE *f=!strcmp(path,"-") ? stdout : fopen(path,"wb");
    if (!f) {
        fprintf(stderr,"cannot open output file `%s': %s\n",path,strerror(errno));
        _exit(1);
    }
    return f;
}

static void header(FILE *f)
{
    int printed=0;
    for (Group *s=groups;s;s=s->next) {
        char automatic[64];
        snprintf(automatic,sizeof automatic,"AutomaticSet%u",s->id+1);
        if (s->symbol) {
            if (printed++) putc('\n',f);
            fprintf(f,"#define %sSet 0x%x\t/* %s:%d */\n",s->symbol,s->id,s->file,s->line);
        }
        for (Message *m=s->messages;m;m=m->next) if (m->symbol)
            fprintf(f,"#define %s%s 0x%x\t/* %s:%d */\n",s->symbol?s->symbol:automatic,
                    m->symbol,m->id,m->file,m->line);
    }
}

/* The catalog has parallel little and big endian arrays of
   (set + 1, number, byte offset). Collisions occupy successive rows. */
static void catalog(FILE *f)
{
    size_t cap=total*2+3, width=1, height=total ? cap : 1;
    Id *depth=xmalloc(cap*sizeof *depth);
    for (size_t w=1+total/5; w<=width*height && w<cap; w++) {
        memset(depth,0,w*sizeof *depth);
        size_t h=1;
        for (Group *s=groups;s;s=s->next)
            for (Message *m=s->messages;m;m=m->next) {
                Id d=++depth[((s->id+1)*m->id)%w];
                if (h<d) h=d;
            }
        if (w*h<=width*height) { width=w; height=h; }
        if (total>4096 && w>=(size_t)total/5+64) break;
    }
    Id words[]={magic,width,height};
    fwrite(words,sizeof words,1,f);
    size_t n=width*height*3, offset=0;
    Id *table=calloc(n,sizeof *table);
    if (!table) _exit(1);
    memset(depth,0,width*sizeof *depth);
    for (Group *s=groups;s;s=s->next)
        for (Message *m=s->messages;m;m=m->next) {
            size_t slot=((s->id+1)*m->id)%width;
            Id *p=table+3*(slot+width*depth[slot]++);
            p[0]=s->id+1; p[1]=m->id; p[2]=offset;
            offset+=strlen(m->text)+1;
            if (offset>UINT32_MAX) _exit(1);
        }
    fwrite(table,sizeof *table,n,f);
    for (size_t i=0;i<n;i++) table[i]=__builtin_bswap32(table[i]);
    fwrite(table,sizeof *table,n,f);
    for (Group *s=groups;s;s=s->next)
        for (Message *m=s->messages;m;m=m->next) fwrite(m->text,1,strlen(m->text)+1,f);
}

static void run(int argc, char **argv)
{
    bos_pipe_as_given();
    const char *out=NULL,*h=NULL;
    bos_getopt g;
    int fresh=compiler_options(&g,args,1,&out,&h);
    if (fresh<0) return;
    int i=0;
    setlocale(LC_CTYPE,"");
    current=group(1);
    highest=0;
    if (!out) out=g.noperands ? g.operands[i++] : "-";
    if (i==g.noperands) source("-");
    while (i<g.noperands) source(g.operands[i++]);
    if (!fresh && strcmp(out,"-")) read_old(out);
    FILE *f=destination(out);
    catalog(f);
    if (ferror(f) || fflush(f)) errors=1;
    if (h) {
        f=destination(h);
        header(f);
        if (ferror(f) || fflush(f)) errors=1;
    }
    if (errors) _exit(1);
}

int gencat_builtin(WORD_LIST *list)
{
    args = list;
    int result = bos_run_apart(list, run);
    args = NULL;
    return result;
}
char *gencat_doc[] = {"gencat [OPTION...] [OUTPUT [INPUT...]]", NULL};
struct builtin gencat_struct = {
    "gencat", gencat_builtin, BUILTIN_ENABLED, gencat_doc, "gencat [OPTION...] [OUTPUT [INPUT...]]", 0
};
