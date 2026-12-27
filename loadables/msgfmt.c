/* SPDX-License-Identifier: MIT */
/* Compile message catalogs. Based on msgfmt(1) and experiments with
   Debian gettext 0.23.1. All catalog storage lives in the command child. */
#include <config.h>
#include <ctype.h>
#include <errno.h>
#include <iconv.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"

enum {
    JAVA = BOS_OPT_FIRST, CSHARP, RESOURCES, TCL, QT, DESKTOP, XML,
    JAVA2, SOURCE, TEMPLATE, REPLACE, STRINGS, ACCEL, DOMAIN, FORMAT,
    HEADER, RAW, NOHASH, NORED, ORDER, STRICT, STATS
};
static const char *modes[] = {"java","csharp","csharp-resources","tcl","qt","desktop","xml"};
static const struct bos_longopt options[] = {
    {"alignment",1,'a'}, {"check",0,'c'}, {"check-accelerators",2,ACCEL},
    {"check-compatibility",0,'C'}, {"check-domain",0,DOMAIN}, {"check-format",0,FORMAT},
    {"check-header",0,HEADER}, {"csharp",0,CSHARP}, {"csharp-resources",0,RESOURCES},
    {"desktop",0,DESKTOP}, {"directory",1,'D'}, {"endianness",1,ORDER},
    {"help",0,'h'}, {"java",0,JAVA}, {"java2",0,JAVA2}, {"keyword",2,'k'},
    {"language",1,'L'}, {"locale",1,'l'}, {"no-convert",0,RAW},
    {"no-hash",0,NOHASH}, {"no-redundancy",0,NORED}, {"output-file",1,'o'},
    {"properties-input",0,'P'}, {"qt",0,QT}, {"replace-text",0,REPLACE},
    {"resource",1,'r'}, {"source",0,SOURCE}, {"statistics",0,STATS},
    {"strict",0,STRICT}, {"stringtable-input",0,STRINGS}, {"tcl",0,TCL},
    {"template",1,TEMPLATE}, {"use-fuzzy",0,'f'}, {"verbose",0,'v'},
    {"version",0,'V'}, {"xml",0,XML}, {NULL,0,0}
};
static WORD_LIST *words;
static bos_getopt args;
static struct {
    int mode, syntax, verbose, fuzzy, header, format, domain, compat, accel,
        raw, nohash, nored, big, strict, source, replace, nodefault;
    unsigned align;
    const char *out, *locale, *dir, *resource, *tmpl, *language;
    const char **dirs, **keys;
    int ndirs, nkeys;
} opt;
static int errors, translated, fuzzy, untranslated;
static const char *file;

static void
statistics (void)
{
    if (opt.verbose) {
        if (opt.verbose>1) for (int i=0;i<args.noperands;i++)
            fprintf (stderr,"%s%s",args.operands[i],i+1==args.noperands?": ":", ");
        fprintf (stderr,"%d translated message%s",translated,translated==1?"":"s");
        if (fuzzy) fprintf (stderr,", %d fuzzy translation%s",fuzzy,fuzzy==1?"":"s");
        if (untranslated) fprintf (stderr,", %d untranslated message%s",untranslated,untranslated==1?"":"s");
        fprintf (stderr,".\n");
    }
}

enum { OUTPUT_ERROR=-1 };
static void
fail (int hint, const char *fmt, ...)
{
    va_list ap;
    va_start (ap,fmt);
    fprintf (stderr,"msgfmt: ");
    vfprintf (stderr,fmt,ap);
    va_end (ap);
    fputc ('\n',stderr);
    if (hint>0) bos_try_help ("msgfmt");
    if (hint==OUTPUT_ERROR) statistics ();
    _exit (1);
}

static int group_line;
static void
diagnose (int line, const char *fmt, ...)
{
    if (group_line==line) { errors++; return; }
    if (group_line<0) group_line=line;
    va_list ap;
    va_start (ap,fmt);
    fprintf (stderr,"%s:%d: ",file,line);
    vfprintf (stderr,fmt,ap);
    va_end (ap);
    fputc ('\n',stderr);
    if (++errors >= 20) fail (0,"too many errors, aborting");
}

static void
summary (void)
{
    fprintf (stderr,"msgfmt: found %d fatal error%s\n",errors,errors==1?"":"s");
}

#define LIMIT (256u * 1024 * 1024)
static void *
resize (void *p, size_t n)
{
    if (n>LIMIT || !(p=realloc (p,n?n:1))) fail (0,"memory exhausted");
    return p;
}

typedef struct { char *s; size_t n, cap; } Buffer;
static void
reserve (Buffer *b, size_t n)
{
    if (n>=LIMIT || b->n>=LIMIT-n) fail (0,"memory exhausted");
    if (b->n+n+1>b->cap) {
        b->cap = (b->n+n+1)*2;
        if (b->cap<32) b->cap=32;
        if (b->cap>LIMIT) b->cap=LIMIT;
        b->s=resize (b->s,b->cap);
    }
}

static void
append (Buffer *b, const void *s, size_t n)
{
    reserve (b,n);
    if (n) memcpy (b->s+b->n,s,n);
    b->s[b->n+=n]=0;
}
static void add (Buffer *b, const char *s) { append (b,s,strlen(s)); }
static void byte (Buffer *b, char c) { append (b,&c,1); }
static char *
join (const char *a, const char *b, const char *c)
{
    Buffer z={0};
    add (&z,a); add (&z,b); add (&z,c);
    return z.s;
}

static int
parse_options (int argc)
{
    opt.align=1;
    opt.dirs=resize (NULL,argc*sizeof(char *));
    opt.keys=resize (NULL,argc*sizeof(char *));
    bos_getopt_init (&args,"msgfmt","a:cCd:D:fhjk::l:L:o:Pr:vVx",options,words);
    int c, help=0, version=0, selected[XML+1]={0};
    while ((c=bos_getopt_next (&args))!=-1) {
        const char *a=args.optarg;
        switch (c) {
        case 'h': help=1; break;
        case 'V': version=1; break;
        case 'D': opt.dirs[opt.ndirs++]=a; break;
        case 'd': opt.dir=a; break;
        case 'l': opt.locale=a; break;
        case 'L': opt.language=a; break;
        case 'r': opt.resource=a; break;
        case 'o': opt.out=a; break;
        case 'k': if (a) opt.keys[opt.nkeys++]=a; else opt.nodefault=1; break;
        case 'a': {
            unsigned long n=strtoul (a,NULL,0);
            if (n && n<LIMIT) opt.align=n;
            else if (*a=='0' || n>=LIMIT) fail (0,"invalid alignment: %s",a);
            break;
        }
        case 'v': case STATS: opt.verbose++; break;
        case 'f': opt.fuzzy=1; break;
        case 'C': opt.compat=1; break;
        case 'c': opt.format=opt.header=opt.domain=1; break;
        case FORMAT: opt.format=1; break;
        case HEADER: opt.header=1; break;
        case DOMAIN: opt.domain=1; break;
        case ACCEL:
            if (a && (!ispunct ((unsigned char)*a) || a[1]))
                fail (0,"the argument to --check-accelerators should be a single punctuation character");
            opt.accel=a?*a:'&'; break;
        case ORDER:
            if (!strcmp (a,"big")) opt.big=1;
            else if (!strcmp (a,"little")) opt.big=0;
            else fail (0,"invalid endianness: %s",a);
            break;
        case NOHASH: opt.nohash=1; break;
        case NORED: opt.nored=1; break;
        case RAW: opt.raw=1; break;
        case STRICT: opt.strict=1; break;
        case SOURCE: opt.source=1; break;
        case TEMPLATE: opt.tmpl=a; break;
        case REPLACE: opt.replace=1; break;
        case STRINGS: case 'P': opt.syntax=c; break;
        case 'j': case JAVA2: selected[JAVA]=1; break;
        case 'x': selected[XML]=1; break;
        case JAVA: case CSHARP: case RESOURCES: case TCL: case QT: case DESKTOP: case XML:
            selected[c]=1; break;
        default: _exit (1);
        }
    }
    if (help) {
        puts ("Usage: msgfmt [OPTION] filename.po ...\n"
              "Compile PO translations into a message catalog. Use - for a stream.\n"
              "  -D, --directory=DIR      search DIR for inputs\n"
              "  -o, --output-file=FILE   select the catalog path (default messages.mo)\n"
              "  -f, --use-fuzzy          include entries marked fuzzy\n"
              "  -c, --check              run domain, header and format checks\n"
              "      --check-domain --check-header --check-format --check-accelerators[=CHAR]\n"
              "  -C, --check-compatibility  diagnose nonportable entries\n"
              "  -P, --properties-input   read properties instead of PO\n"
              "      --stringtable-input  read strings files\n"
              "  -a, --alignment=N        set the string boundary in bytes\n"
              "      --endianness=big|little --no-hash --no-convert --no-redundancy --strict\n"
              "  -j, --java --java2 --source --csharp --csharp-resources --tcl --qt\n"
              "  -r, --resource=NAME   -l, --locale=NAME   -d DIR\n"
              "      --desktop --xml --template=FILE --replace-text\n"
              "  -k, --keyword[=KEY]   -L, --language=NAME\n"
              "  -v, --verbose --statistics   report translation counts\n"
              "  -h, --help   -V, --version");
        return 0;
    }
    if (version) { puts ("msgfmt (GNU gettext-tools) 0.23.1\nbash-os implementation (MIT)"); return 0; }
    for (int i=JAVA;i<=XML;i++) if (selected[i]) {
        if (opt.mode) fail (0,"--%s and --%s are mutually exclusive",modes[opt.mode-JAVA],modes[i-JAVA]);
        opt.mode=i;
    }
    int m=opt.mode, merge=m==DESKTOP || m==XML;
    const char *name=m?modes[m-JAVA]:"";
    if (!args.noperands && !(merge && opt.dir)) fail (1,"no input file given");
    if (merge && opt.dir && args.noperands)
        fail (1,"no input file should be given if --%s and -d are specified",name);
    if (m==JAVA || m==CSHARP || m==TCL) {
        if (opt.out) fail (0,"--%s and --output-file are mutually exclusive",name);
        if (m!=JAVA && !opt.locale) fail (1,"--%s requires a \"-l locale\" specification",name);
        if (!opt.dir) fail (1,"--%s requires a \"-d directory\" specification",name);
    } else if (merge) {
        if (opt.dir && opt.locale) fail (0,"-d and -l are mutually exclusive in --%s",name);
        if (opt.dir && opt.replace) fail (0,"--replace-text and -d are mutually exclusive in --xml");
        if (!opt.tmpl) fail (1,"--%s requires a \"--template template\" specification",name);
        if (!opt.out) fail (1,"--%s requires a \"-o file\" specification",name);
        if (!opt.locale && !opt.dir) fail (1,"--%s requires a \"-l locale\" specification",name);
    } else {
        if (opt.resource) fail (1,"--resource is only valid with --java or --csharp");
        if (opt.locale) fail (1,"--locale is only valid with --java, --csharp or --tcl");
        if (opt.dir) fail (1,"-d is only valid with --java, --csharp or --tcl");
    }
    if (opt.resource && m!=JAVA && m!=CSHARP) fail (1,"--resource is only valid with --java or --csharp");
    if (opt.replace && m!=XML) fail (1,"--replace-text is only valid with --xml");
    return 1;
}

/* Keep source order for diagnostics, and a separate hash chain for
   duplicate detection. The MO index is sorted only when serializing. */
typedef struct Message {
    struct Catalog *catalog;
    char *id, *ctx, *plural, *key, *str;
    size_t len;
    const char *path;
    int first, line, count, fuzzy, fmt, use, indexed;
    struct Message *next;
} Message;
typedef struct Catalog {
    const char *name, *locale;
    Message **list, *head;
    int n, cap;
    struct Catalog *next;
} Catalog;
static Catalog *catalogs, *current;
static Message *buckets[65536];
static int has_header, warned, last_line;
static uint32_t
mo_hash (const char *s)
{
    uint32_t h=0;
    while (*s) {
        h=(h<<4)+(unsigned char)*s++;
        uint32_t top=h&0xf0000000u;
        h=(h^ (top>>24)) & 0x0fffffff;
    }
    return h;
}

static void
select_catalog (const char *name)
{
    Catalog **p=&catalogs;
    while (*p && strcmp ((*p)->name,name)) p=&(*p)->next;
    if (!*p) {
        *p=resize (NULL,sizeof **p);
        **p=(Catalog){.name=name};
    }
    current=*p;
}

static char *
charset (char *header)
{
    char *p=strstr (header,"charset=");
    if (!p) return NULL;
    p+=8;
    size_t n=strcspn (p," \t\r\n;");
    char *s=resize (NULL,n+1);
    memcpy (s,p,n); s[n]=0;
    return s;
}

static int
known_encoding (const char *cs)
{
    /* iconv accepts aliases that are not portable PO charset names. */
    static const char *names[]={
        "ASCII","US-ASCII","UTF-8","KOI8-R","KOI8-U","KOI8-T","CP850","CP866","CP874",
        "CP932","CP949","CP950","CP1250","CP1251","CP1252","CP1253","CP1254","CP1255",
        "CP1256","CP1257","CP1258","GB2312","EUC-JP","EUC-KR","EUC-TW","BIG5",
        "BIG5-HKSCS","GBK","GB18030","SHIFT_JIS","TIS-620","VISCII","GEORGIAN-PS",NULL
    };
    int valid=!strncasecmp(cs,"ISO-8859-",9) || !strncasecmp(cs,"ISO_8859-",9);
    for (int i=0;!valid && names[i];i++) valid=!strcasecmp(cs,names[i]);
    if (!valid || strchr (cs,'/')) return 0;
    iconv_t cd=iconv_open ("UTF-8",cs);
    if (cd==(iconv_t)-1) return 0;
    iconv_close (cd);
    return 1;
}

static void
record (Message *m)
{
    m->path=file;
    m->key=m->ctx?join (m->ctx,"\004",m->id):m->id;
    unsigned bucket=(mo_hash (m->key)^mo_hash (current->name))&65535;
    for (Message *q=buckets[bucket];q;q=q->next)
        if (!strcmp (q->key,m->key)) {
            /* A key can occur once in each domain. */
            if (q->catalog!=current) continue;
            diagnose (m->first,"duplicate message definition...");
            fprintf (stderr,"%s:%d: ...this is the location of the first definition\n",q->path,q->line);
            return;
        }
    int header=!*m->key;
    if (header) {
        char *cs=charset (m->str);
        if (!cs)
            fprintf (stderr,"%s: warning: Charset missing in header.\n%*sMessage conversion to user's charset will not work.\n",
                     file,(int)strlen(file)+11,"");
        else if (!known_encoding (cs))
            fprintf (stderr,"%s: warning: Charset \"%s\" is not a portable encoding name.\n%*sMessage conversion to user's charset might not work.\n",
                     file,cs,(int)strlen(file)+11,"");
        if (*m->str) has_header=1;
    }
    if (!*m->str) untranslated++;
    else if (!header) {
        if (m->fuzzy) fuzzy++;
        else translated++;
    }
    m->use=*m->str && (header || !m->fuzzy || opt.fuzzy);
    if (!m->use && opt.compat) {
        if (*m->str && !warned++) {
            fprintf (stderr,"msgfmt: %s: warning: source file contains fuzzy translation\n",file);
            errors++;
        }
        diagnose (m->line,"%s 'msgstr' entry ignored",*m->str?"fuzzy":"empty");
    }
    Message *copy=resize (NULL,sizeof *m);
    *copy=*m;
    copy->catalog=current;
    copy->next=buckets[bucket]; buckets[bucket]=copy;
    if (!m->use) return;
    if (header) current->head=copy;
    if (current->n==current->cap) {
        current->cap=current->cap?current->cap*2:16;
        current->list=resize (current->list,current->cap*sizeof *current->list);
    }
    current->list[current->n++]=copy;
}

static void
utf8 (Buffer *b, unsigned n)
{
    if (n<128) byte (b,n);
    else {
        if (n<2048) byte (b,192|(n>>6));
        else {
            if (n<65536) byte (b,224|(n>>12));
            else { byte (b,240|(n>>18)); byte (b,128|((n>>12)&63)); }
            byte (b,128|((n>>6)&63));
        }
        byte (b,128|(n&63));
    }
}

static char *
decode (Buffer *b, char *s, char *base, int line, int quoted)
{
    const char *esc="abfnrtv\\\"'?", *val="\a\b\f\n\r\t\v\\\"'?";
    reserve (b,0); b->s[b->n]=0;
    while (*s && (!quoted || *s!='"')) {
        unsigned char c=*s++;
        if (c=='\\' && *s) {
            c=*s++;
            const char *match=strchr (esc,c);
            if (match) c=val[match-esc];
            else if (c>='0' && c<='7' && opt.syntax!='P') {
                c-='0';
                for (int i=0;i<2 && *s>='0' && *s<='7';i++) c=c*8+*s++-'0';
            } else if ((c=='x' && !opt.syntax) || (opt.syntax && (c=='u'||c=='U'))) {
                unsigned n=0;
                int i=0;
                while (isxdigit ((unsigned char)*s) && (!opt.syntax || i<4)) {
                    int d=tolower ((unsigned char)*s++);
                    n=n*16+(d<='9'?d-'0':d-'a'+10); i++;
                }
                if (opt.syntax) { utf8 (b,n); continue; }
                if (!i) {
                    fprintf (stderr,"%s:%d:%ld: invalid control sequence\n",file,line,(long)(s-base)+1);
                    errors++;
                }
                c=n;
            } else if (!opt.syntax) {
                fprintf (stderr,"%s:%d:%ld: invalid control sequence\n",file,line,(long)(s-base));
                errors++;
            }
        } else if (opt.syntax=='P' && c>=128) { utf8 (b,c); continue; }
        byte (b,c);
    }
    if (quoted && !*s) {
        if (last_line) diagnose (line,"end-of-file within string");
        else diagnose (line+1,"end-of-line within string");
    }
    return s+(*s!=0);
}

static char *
skip (char *s)
{
    return s+strspn (s," \r\t\f\v");
}

static void
syntax_error (int line, int col)
{
    fprintf (stderr,"%s:%d:%d: syntax error\n",file,line,col);
    if (++errors>=20) fail (0,"too many errors, aborting");
}

static void
finish (Message *m, Buffer *str)
{
    if (m->id) {
        if (m->indexed && !m->plural) diagnose (m->first,"missing 'msgid_plural' section");
        if (!m->count || !str->s) diagnose (m->first,"missing '%s' section",m->plural?"msgstr[]":"msgstr");
        else {
            m->str=str->s; m->len=str->n;
            record (m);
        }
    }
    *m=(Message){0}; *str=(Buffer){0};
}

static void
flags (Message *m, char *s)
{
    for (char *t=strtok (s,", \t");t;t=strtok (NULL,", \t")) {
        if (!strcmp (t,"fuzzy")) m->fuzzy=1;
        if (!strcmp (t,"c-format") || !strcmp (t,"possible-c-format") ||
            !strcmp (t,"objc-format")) m->fmt=1;
        if (!strcmp (t,"python-format")) m->fmt=2;
        if (!strcmp (t,"python-brace-format")) m->fmt=3;
        if (!strcmp (t,"java-format")) m->fmt=4;
        if (!strcmp (t,"csharp-format")) m->fmt=5;
        if (!strcmp (t,"sh-format")) m->fmt=6;
        if (!strcmp (t,"javascript-format") || !strcmp (t,"java-printf-format") ||
            !strcmp (t,"php-format") || !strcmp (t,"perl-format")) m->fmt=1;
    }
}

static void
parse_po (char *input)
{
    Message m={0};
    Buffer str={0}, field={0};
    char **target=NULL;
    int line=0, pending=0, bad=0, eofcol=1;
    for (char *base; (base=strsep (&input,"\n"));) {
        line++;
        last_line=!input; eofcol=strlen(base)+1;
        char *p=skip (base);
        if (*p=='#') {
            if (m.count) { finish (&m,&str); target=NULL; }
            if (p[1]==',') flags (&m,p+2);
            continue;
        }
        while (*p) {
            int col=p-base;
            if (*p=='"') {
                if (!target) { syntax_error (line,col+1); break; }
                Buffer *b=target==&m.str?&str:&field;
                size_t previous=b->n;
                p=decode (b,p+1,base,line,1);
                if (target==&m.str && !m.plural) b->n=previous+strlen(b->s+previous);
                *target=b->s;
                pending=0;
                p=skip (p);
                continue;
            }
            if (*p=='#') break;
            char *word=p;
            while (isalnum ((unsigned char)*p) || *p=='_') p++;
            int n=p-word;
            if (!n) { syntax_error (line,col+2); bad=1; break; }
            p=skip (p);
#define IS(w) (n==sizeof(w)-1 && !memcmp (word,w,n))
            if (IS("domain")) {
                finish (&m,&str);
                target=NULL;
                if (*p!='"') { syntax_error (line,col+1); break; }
                Buffer d={0};
                p=skip (decode (&d,p+1,base,line,1));
                if (opt.out || opt.mode) {
                    if (opt.domain) diagnose (line,"'domain %s' directive ignored",d.s);
                } else if (strpbrk (d.s,"/ \t")) {
                    fprintf (stderr,"msgfmt: domain name \"%s\" not suitable as file name%s\n",d.s,
                             strcspn(d.s,"/ \t")?": will use prefix":"");
                    errors++;
                } else select_catalog (d.s);
                continue;
            }
            if (IS("msgid") || IS("msgctxt")) {
                if (m.id) finish (&m,&str);
                target=IS("msgid")?&m.id:&m.ctx;
                m.first=line;
                field=(Buffer){0};
            } else if (IS("msgid_plural") && m.id && !m.count && !m.plural) {
                target=&m.plural; field=(Buffer){0};
            } else if (IS("msgstr") && m.id && (!m.count || m.plural || m.indexed)) {
                if (*p=='[') {
                    char *end;
                    long index=strtol (p+1,&end,10);
                    if (*end!=']') {
                        char *quote=*end=='"'?strchr (end+1,'"'):NULL;
                        syntax_error (line,(quote?quote:end)-base+2); bad=1; break;
                    }
                    if (!m.plural || index!=m.count)
                        diagnose (line,!m.count && m.plural?"first plural form has nonzero index":"plural form has wrong index");
                    m.indexed=1;
                    p=skip (end+1);
                } else if (m.plural) {
                    char *end=*p=='"'?strchr (p+1,'"'):NULL;
                    syntax_error (line,end?end-base+2:p-base+1); bad=1; break;
                }
                if (!m.count) m.line=line;
                else byte (&str,0);
                m.count++; target=&m.str;
            } else {
                if (!IS("msgstr") && !IS("msgid_plural")) {
                    diagnose (line,"keyword \"%.*s\" unknown",n,word);
                    syntax_error (line,*p?col+n+1:1);
                } else syntax_error (line,col+n+1);
                bad=1; break;
            }
#undef IS
            pending=1;
            if (*p && *p!='"' && !isalpha ((unsigned char)*p)) {
                syntax_error (line,p-base+1); bad=1; break;
            }
        }
        if (bad) break;
    }
    if ((pending || (m.ctx && !m.id)) && !bad) syntax_error (line,eofcol);
    else if (!bad) finish (&m,&str);
}

static char *
string_space (char *s, int *line)
{
    for (;;) {
        s=skip (s);
        if (*s=='\n') { (*line)++; s++; }
        else if (!strncmp(s,"//",2)) s+=strcspn(s,"\n");
        else if (!strncmp(s,"/*",2)) {
            s+=2;
            while (*s && strncmp(s,"*/",2)) if (*s++=='\n') (*line)++;
            if (*s) s+=2;
        } else return s;
    }
}

static char *
table_word (Buffer *word, char *s, int line)
{
    if (*s=='"') return decode (word,s+1,s,line,1);
    size_t n=strcspn (s," \t\r\n=");
    append (word,s,n);
    return s+n;
}

static void
parse_strings (char *s)
{
    int line=1;
    while (*(s=string_space (s,&line))) {
        Buffer key={0}, value={0};
        int first=line;
        char *start=s;
        s=string_space (table_word (&key,s,line),&line);
        if (*s=='=') {
            if (*start!='"' && s==start+key.n && s[1] && (s[1]=='\n' || !isspace((unsigned char)s[1]))) {
                diagnose (line+(s[1]=='\n'),"warning: syntax error, expected '=' or ';' after string");
                return;
            }
            s=string_space (s+1,&line);
            s=string_space (table_word (&value,s,line),&line);
            if (*s!=';') {
                diagnose (line,"warning: syntax error, expected ';' after string");
                return;
            }
        } else if (*s==';') add (&value,"");
        else {
            diagnose (line,*s?"warning: syntax error, expected '=' or ';' after string":
                      "warning: unterminated key/value pair");
            return;
        }
        s++;
        Message m={.first=first,.line=line,.id=key.s,.str=value.s,.len=value.n,.count=1};
        record (&m);
    }
}

static void
parse_properties (char *input)
{
    int line=0;
    for (char *s; (s=strsep (&input,"\n"));) {
        int first=++line;
        s=skip (s);
        if (!*s || *s=='#') continue;
        int fuzzy_key=*s=='!';
        if (fuzzy_key && (!*++s || isspace ((unsigned char)*s))) continue;
        Buffer key={0}, value={0};
        Buffer logical={0};
        for (;;) {
            size_t n=strlen (s), i=n;
            while (i && s[i-1]=='\\') i--;
            if (!((n-i)&1) || !input) break;
            append (&logical,s,n-1);
            s=skip (strsep (&input,"\n")); line++;
        }
        add (&logical,s);
        char *p=logical.s;
        while (*p && !strchr ("=:\t\f ",*p)) {
            if (*p=='\\' && p[1]) p++;
            p++;
        }
        char *end=p;
        p=skip (p);
        if (*p=='=' || *p==':') p=skip (p+1);
        *end=0;
        decode (&key,logical.s,logical.s,first,0);
        decode (&value,p,p,first,0);
        Message m={.fuzzy=fuzzy_key,.first=first,.line=first,.id=key.s,.str=value.s,.len=value.n,.count=1};
        record (&m);
    }
}

static char *
read_file (const char *name, int search)
{
    FILE *f=NULL;
    const char *path=name;
    if (!strcmp (name,"-")) { f=stdin; path="<stdin>"; }
    for (int i=0; !f && i<(search && opt.ndirs && *name!='/'?opt.ndirs:1);i++) {
        const char *base=search && opt.ndirs && *name!='/'?join (opt.dirs[i],"/",name):name;
        path=base;
        f=fopen (path,"rb");
        if (!f && errno==ENOENT && search) {
            path=join (base,"",".po");
            f=fopen (path,"rb");
            if (!f && errno==ENOENT) {
                path=join (base,"",".pot");
                f=fopen (path,"rb");
            }
        }
    }
    if (!f) fail (search?0:OUTPUT_ERROR,"error while opening \"%s\" for reading: %s",name,strerror(errno));
    file=search && opt.ndirs && !strncmp(path,"./",2)?path+2:path;
    Buffer b={0};
    char block[8192];
    size_t n;
    while ((n=fread (block,1,sizeof block,f))) append (&b,block,n);
    if (ferror (f)) fail (0,"error while reading \"%s\": %s",path,strerror(errno));
    if (f!=stdin) fclose (f);
    add (&b,"");
    return b.s;
}

static void
parse_file (const char *path)
{
    char *s=read_file (path,1);
    has_header=warned=last_line=0;
    if (!opt.mode) select_catalog ("messages");
    char *q=s;
    for (char *p=s; *p;p++) {
        if (*p=='\r' && p[1]=='\n') continue;
        if (!opt.syntax && *p=='\\' && p[1]=='\n') { p++; continue; }
        *q++=*p;
    }
    *q=0;
    if (opt.syntax==STRINGS) parse_strings (s);
    else if (opt.syntax) parse_properties (s);
    else parse_po (s);
    if (!has_header && opt.header) {
        fprintf (stderr,"msgfmt: %s: warning: PO file header missing or invalid\n%*swarning: charset conversion will not work\n",
                 file,(int)strlen(file)+10,"");
        errors++;
    }
    if (errors) { summary (); _exit (1); }
}

static char *
convert_string (iconv_t cd, char *s, size_t n, size_t *len)
{
    Buffer b={0};
    reserve (&b,n*4+8);
    char *p=b.s;
    size_t avail=b.cap-1;
    if (iconv (cd,&s,&n,&p,&avail)==(size_t)-1)
        fail (0,"conversion to UTF-8 failed: %s",strerror(errno));
    *p=0;
    if (len) *len=p-b.s;
    return b.s;
}

static void
convert_catalog (Catalog *cat)
{
    if (opt.raw && !opt.mode) return;
    Message *h=cat->head;
    char *cs=h?charset (h->str):NULL;
    if (!cs) {
        for (int i=0;i<cat->n;i++) {
            Message *m=cat->list[i];
            for (int j=0;j<3;j++) {
                char *s=j==0?m->key:j==1?m->str:m->plural;
                size_t n=j==1?m->len:s?strlen(s):0;
                for (size_t k=0;k<n;k++) if ((unsigned char)s[k]>=128)
                    fail (0,"input file doesn't contain a header entry with a charset specification");
            }
        }
        return;
    }
    if (!known_encoding (cs) && strcmp (cs,"CHARSET"))
        fail (0,"present charset \"%s\" is not a portable encoding name",cs);
    char *start=strstr (h->str,"charset=")+8;
    *start=0;
    h->str=join (h->str,"UTF-8",start+strlen(cs));
    h->len=strlen(h->str);
    if (!strcasecmp (cs,"UTF-8") || !strcmp (cs,"CHARSET")) return;
    iconv_t cd=iconv_open ("UTF-8",cs);
    if (cd==(iconv_t)-1) fail (0,"cannot convert from %s to UTF-8",cs);
    for (int i=0;i<cat->n;i++) {
        Message *m=cat->list[i];
        m->str=convert_string (cd,m->str,m->len,&m->len);
        m->id=convert_string (cd,m->id,strlen(m->id),NULL);
        if (m->ctx) m->ctx=convert_string (cd,m->ctx,strlen(m->ctx),NULL);
        m->key=m->ctx?join (m->ctx,"\004",m->id):m->id;
        if (m->plural) m->plural=convert_string (cd,m->plural,strlen(m->plural),NULL);
    }
    iconv_close (cd);
}

/* Evaluate plural rules with bounded precedence climbing. Parsing the
   unused branch of a conditional must not evaluate its divisions. */
typedef struct { char *p; unsigned long n; int err; } Expr;
static unsigned long
expression (Expr *e, int level, int depth, int live)
{
    static const char *ops[]={"||","&&","==","!=","<=",">=","<",">","+","-","*","/","%"};
    static const int prec[]={2,3,4,4,5,5,5,5,6,6,7,7,7};
    if (depth>80 || e->err) { e->err=1; return 0; }
    char *p=skip (e->p);
    unsigned long x=0;
    if (*p=='n') { x=e->n; e->p=p+1; }
    else if (isdigit ((unsigned char)*p)) x=strtoul (p,&e->p,10);
    else if (*p=='!') { e->p=p+1; x=!expression (e,8,depth+1,live); }
    else if (*p=='(') {
        e->p=p+1; x=expression (e,1,depth+1,live);
        e->p=skip (e->p);
        if (*e->p==')') e->p++; else e->err=1;
    } else e->err=1;
    while (!e->err) {
        p=e->p=skip (e->p);
        if (*p=='?' && level==1) {
            e->p++;
            unsigned long a=expression (e,1,depth+1,live && x);
            if (*e->p!=':') { e->err=1; break; }
            e->p++;
            unsigned long b=expression (e,1,depth+1,live && !x);
            return x?a:b;
        }
        int i=0;
        while (i<13 && strncmp (p,ops[i],strlen(ops[i]))) i++;
        if (i==13 || prec[i]<level) break;
        e->p+=strlen (ops[i]);
        unsigned long y=expression (e,prec[i]+1,depth+1,live && !(i==0 && x) && !(i==1 && !x));
        switch (i) {
        case 0: x=x||y; break; case 1: x=x&&y; break;
        case 2: x=x==y; break; case 3: x=x!=y; break;
        case 4: x=x<=y; break; case 5: x=x>=y; break;
        case 6: x=x<y; break; case 7: x=x>y; break;
        case 8: x+=y; break; case 9: x-=y; break;
        case 10: x*=y; break;
        default:
            if (y) x=i==11?x/y:x%y;
            else if (live && !e->err) e->err=2;
        }
    }
    return x;
}

static void
plural_hint (Message *h)
{
    const char *lang=strstr (h->str,"Language: ");
    if (lang) {
        lang+=10;
        const char *name=!strncmp(lang,"fr",2)?"French":!strncmp(lang,"en",2)?"English":
            !strncmp(lang,"de",2)?"German":!strncmp(lang,"es",2)?"Spanish":NULL;
        if (name) {
            int indent=strlen(file)+4;
            fprintf (stderr,"%*sTry using the following, valid for %s:\n%*s\"Plural-Forms: nplurals=2; plural=(n %s 1);\\n\"\n",
                     indent,"",name,indent,"",*lang=='f'?">":"!=");
        }
    }
}

static void
check_header (Catalog *cat)
{
    Message *h=cat->head, *pl=NULL;
    if (!h) return;
    file=h->path;
    char *np=strstr (h->str,"nplurals="), *rule=strstr (h->str,"plural=");
    for (int i=0;i<cat->n;i++) if (cat->list[i]->plural) { pl=cat->list[i]; break; }
    if (pl && (!np || !rule)) {
        for (int j=0;j<2;j++) if (!(j?np:rule)) {
            if (!j || rule || !strstr(h->str,"Language: "))
                fprintf (stderr,"%s:%d: message catalog has plural form translations...\n",pl->path,pl->line);
            diagnose (h->line,"...but header entry lacks a \"%s\" attribute",j?"nplurals=INTEGER":"plural=EXPRESSION");
            plural_hint (h);
        }
    } else if (np && rule) {
        unsigned long count=strtoul (np+9,NULL,10);
        int before=errors;
        if (!isdigit ((unsigned char)*skip(np+9))) {
            diagnose (h->line,"invalid nplurals value");
            plural_hint (h);
        }
        for (int i=0;i<1000 && before==errors;i++) {
            Expr e={rule+7,i,0};
            unsigned long x=expression (&e,1,0,1);
            if (e.err==2) diagnose (h->line,"plural expression can produce division by zero");
            else if (e.err || (*e.p && *e.p!=';' && *e.p!='\n')) {
                diagnose (h->line,"invalid plural expression");
                plural_hint (h);
            }
            else if (x>=count) diagnose (h->line,"nplurals = %lu but plural expression can produce values as large as %lu",count,x);
        }
        for (int i=0;i<cat->n && before==errors;i++) {
            Message *m=cat->list[i];
            if (m->plural && (unsigned)m->count!=count) {
                diagnose (h->line,"nplurals = %lu...",count);
                if (m->count==1)
                    fprintf (stderr,"%s:%d: ...but some messages have only one plural form\n",m->path,m->line);
                else fprintf (stderr,"%s:%d: ...but some messages have %s%d plural forms\n",
                              m->path,m->line,(unsigned)m->count<count?"only ":"",m->count);
            }
        }
    }
    static const char *fields[]={"Project-Id-Version","PO-Revision-Date","Last-Translator","Language-Team",
                                  "MIME-Version","Content-Type","Content-Transfer-Encoding","Language"};
    static const char *defaults[]={"PACKAGE VERSION","YEAR-MO-DA HO:MI+ZONE","FULL NAME <EMAIL@ADDRESS>",
                                    "LANGUAGE <LL@li.org>",NULL,"text/plain; charset=CHARSET","ENCODING",""};
    for (int i=0;i<8;i++) {
        char *p=strstr (h->str,join (fields[i],":",""));
        if (p) {
            p=skip (p+strlen(fields[i])+1);
            if (!defaults[i] || strcspn(p,"\n")!=strlen(defaults[i]) || strncmp(p,defaults[i],strlen(defaults[i]))) continue;
        }
        fprintf (stderr,"%s:%d: warning: header field '%s' %s\n",file,h->line,fields[i],
                 p?"still has the initial default value":"missing in header");
    }
}

typedef struct {
    int type[256], n, named, invalid, directives;
    char names[64][64];
} Signature;

static void
signature (Signature *sig, const char *s, int fmt)
{
    int next=0;
    while (*s) {
        char marker=fmt==6?'$':fmt>=3?'{':'%';
        if (*s++!=marker) continue;
        if (*s==marker) { s++; continue; }
        sig->directives++;
        int pos=next;
        if (fmt>=3 || (fmt==2 && *s=='(')) {
            if (fmt==2) s++;
            if (fmt==6 && *s=='{') s++;
            size_t n=fmt==6?strspn(s,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_"):
                strcspn (s,fmt==2?")":"}:!,");
            if (fmt==4 && !isdigit((unsigned char)*s)) { sig->invalid=-1; return; }
            if (fmt==3 && !n && *s=='}' && sig->named<64)
                snprintf (sig->names[sig->named++],64,"%d",next++);
            if (n && n<64 && sig->named<64) {
                memcpy (sig->names[sig->named++],s,n);
                s+=n;
            }
            if (fmt>=3) continue;
            if (*s==')') s++;
        } else if (fmt==1 && isdigit ((unsigned char)*s)) {
            char *end;
            unsigned long index=strtoul (s,&end,10);
            if (*end=='$' && index && index<256) { pos=index-1; s=end+1; }
        }
        s+=strspn (s," #0-+'I");
        for (int i=0;i<2;i++) {
            if (*s=='*') {
                if (next<256) sig->type[next++]='d';
                pos=next; s++;
            } else s+=strspn (s,"0123456789");
            if (*s!='.') break;
            s++;
        }
        int width=0;
        while (*s && strchr ("hljztLq",*s)) width=(width*31+*s++)&65535;
        if (!*s) { sig->invalid=-1; return; }
        int c=(unsigned char)*s++;
        if (c=='<' && !strncmp(s,"PRI",3) && s[3] && strchr(s,'>')) {
            c=s[3];
            width=0;
            for (const char *q=s;*q!='>';q++) width=(width*31+*q)&65535;
            s=strchr(s,'>')+1;
        }
        if (fmt==1 && c=='m') continue;
        if (!strchr ("diouxXfFeEgGaAcCsSpnSr@",c)) { sig->invalid=c; return; }
        if (strchr ("di",c)) c='d';
        else if (strchr ("ouxX",c)) c=fmt==2?'d':'u';
        else if (strchr ("fFeEgGaA",c)) c='f';
        if (pos<256) {
            sig->type[pos]=c+256*width;
            if (sig->n<=pos) sig->n=pos+1;
            next++;
        }
    }
}

static void
check_format (Message *m, char *s, const char *label)
{
    Signature a={0}, b={0};
    const char *id=m->plural?"msgid_plural":"msgid";
    signature (&a,m->plural?m->plural:m->id,m->fmt);
    signature (&b,s,m->fmt);
    if (a.invalid) return;
    for (int i=0;i<b.n;i++) if (!b.type[i]) {
        int j=i+1;
        while (j<b.n && !b.type[j]) j++;
        diagnose (m->line,"'%s' is not a valid C format string, unlike '%s'. Reason: The string refers to argument number %d but ignores argument number %d.",label,id,j+1,i+1);
        return;
    }
    if (b.invalid) {
        char reason[160]="The string ends in the middle of a directive.";
        if (b.invalid>0)
            snprintf (reason,sizeof reason,"In the directive number %d, the character '%c' is not a valid conversion specifier.",b.directives,b.invalid);
        diagnose (m->line,"'%s' is not a valid %s format string, unlike '%s'. Reason: %s",
                  label,m->fmt==2?"Python":"C",id,reason);
    } else if (a.named || b.named) {
        const char *missing=NULL;
        int from_id=0;
        for (int j=0;j<2;j++) {
            Signature *x=j?&a:&b, *y=j?&b:&a;
            for (int i=0;i<x->named;i++) {
                int k=0;
                while (k<y->named && strcmp (x->names[i],y->names[k])) k++;
                if (k==y->named && (!missing || strcmp(x->names[i],missing)<0)) {
                    missing=x->names[i];
                    from_id=j;
                } else if (k<y->named && m->fmt==2 && x->type[i]!=y->type[k]) {
                    diagnose (m->line,"format specifications in '%s' and '%s' for argument '%s' are not the same",id,label,x->names[i]);
                    return;
                }
            }
        }
        if (!missing) return;
        if (m->fmt==5)
            diagnose (m->line,"number of format specifications in '%s' and '%s' does not match",id,label);
        else if (m->fmt==4)
            diagnose (m->line,"a format specification for argument {%s} doesn't exist in '%s'",missing,from_id?label:id);
        else if ((m->fmt==2 || m->fmt==6) && !from_id)
            diagnose (m->line,"a format specification for argument '%s', as in '%s', doesn't exist in '%s'",missing,label,id);
        else diagnose (m->line,"a format specification for argument '%s' doesn't exist in '%s'",missing,from_id?label:id);
    } else if (a.n!=b.n && !(m->plural && a.n>b.n))
        diagnose (m->line,"number of format specifications in '%s' and '%s' does not match",id,label);
    else for (int i=0;i<b.n;i++) if (a.type[i]!=b.type[i]) {
        diagnose (m->line,"format specifications in '%s' and '%s' for argument %d are not the same",id,label,i+1);
        break;
    }
}

static int
marks (const char *s)
{
    int n=0;
    while (*s) if (*s++==opt.accel) {
        if (*s==opt.accel) s++;
        else n++;
    }
    return n;
}

static int
ends_nl (char *s)
{
    return *s && s[strlen(s)-1]=='\n';
}

static void
check_messages (Catalog *cat)
{
    if (opt.header) check_header (cat);
    for (int i=0;i<cat->n;i++) {
        Message *m=cat->list[i];
        if (m==cat->head) continue;
        file=m->path; group_line=-1;
        if (opt.compat && m->plural) diagnose (m->line,"plural handling is a GNU gettext extension");
        char *s=m->str;
        for (int j=m->plural?-1:0;j<m->count;j++) {
            char label[48]="msgstr";
            if (m->plural) snprintf (label,sizeof label,"msgstr[%d]",j);
            char *part=j<0?m->plural:s;
            const char *name=j<0?"msgid_plural":label;
            if ((*m->id=='\n')!=(*part=='\n'))
                diagnose (m->line,"'msgid' and '%s' entries do not both begin with '\\n'",name);
            if (ends_nl(m->id)!=ends_nl(part))
                diagnose (m->line,"'msgid' and '%s' entries do not both end with '\\n'",name);
            if (j>=0) {
                if (opt.format && m->fmt) check_format (m,s,label);
                s+=strlen(s)+1;
            }
        }
        if (opt.accel && marks(m->id)==1 && !m->plural) {
            int n=marks(m->str);
            if (n!=1) diagnose (m->line,n?"msgstr has too many keyboard accelerator marks '%c'":
                                "msgstr lacks the keyboard accelerator mark '%c'",opt.accel);
        }
        group_line=0;
    }
}

static void
put32 (char *p, uint32_t v, int big)
{
    for (int i=0;i<4;i++) p[big?3-i:i]=(v>>(8*i))&255;
}

static void
zeroes (Buffer *b, size_t n)
{
    reserve (b,n);
    memset (b->s+b->n,0,n+1);
    b->n+=n;
}

static int
compare_keys (const void *a, const void *b)
{
    return strcmp ((*(Message *const *)a)->key,(*(Message *const *)b)->key);
}

static unsigned
mo_size (unsigned n)
{
    unsigned size=n==1?3:n==2?5:((n*4/3)|1);
    for (;;size+=2) {
        unsigned i=3;
        while (i<=size/i && size%i) i+=2;
        if (i>size/i) return size;
    }
}

/* Revision 1 stores the literal pieces of system-dependent strings in
   the data area. A sequence of (piece size, macro index) pairs tells
   the reader where to insert each expansion. */
typedef struct {
    Buffer text, expansion[2], pairs;
    unsigned desc;
} Pieces;

typedef struct {
    char names[256][24];
    unsigned n;
} Macros;

static int
macro_width (const char *name)
{
    if (strncmp (name,"PRI",3) || !name[3] || !strchr("diouxX",name[3])) return -1;
    const char *width=name+4;
    if (!strcmp(width,"PTR")) return 1;
    if (!strcmp(width,"MAX")) return 2;
    if (!strncmp(width,"FAST",4)) width+=4;
    if (!strncmp(width,"LEAST",5)) width+=5;
    if (!strcmp(width,"64")) return 2;
    if (!strcmp(width,"8") || !strcmp(width,"16") || !strcmp(width,"32")) return 0;
    return -1;
}

static void
pair (Pieces *p, unsigned len, unsigned index)
{
    char data[8];
    put32 (data,len,opt.big); put32 (data+4,index,opt.big);
    append (&p->pairs,data,8);
}

static void
split_macros (Macros *macros, Pieces *p, const char *s)
{
    const char *start=s;
    for (const char *q=s; (q=strstr(q,"<PRI"));q++) {
        size_t len=strcspn (q+1,">");
        if (len>=24 || q[len+1]!='>') continue;
        char name[24];
        memcpy (name,q+1,len); name[len]=0;
        int width=macro_width (name);
        if (width<0) continue;
        unsigned j=0;
        while (j<macros->n && strcmp(macros->names[j],name)) j++;
        if (j==macros->n) {
            if (j>=256) fail (0,"too many system dependent segments");
            strcpy (macros->names[macros->n++],name);
        }
        pair (p,q-start,j);
        append (&p->text,start,q-start);
        for (int i=0;i<2;i++) {
            append (&p->expansion[i],start,q-start);
            if (width) append (&p->expansion[i],"ll",width-1+i);
            byte (&p->expansion[i],name[3]);
        }
        q+=len+1; start=q+1;
    }
    size_t len=strlen(start)+1;
    pair (p,len,UINT32_MAX);
    append (&p->text,start,len);
    for (int i=0;i<2;i++) append (&p->expansion[i],start,len);
}

static void
align_data (Buffer *b)
{
    zeroes (b,(opt.align-b->n%opt.align)%opt.align);
}

/* The two descriptor arrays use lengths excluding the final NUL, but
   including the interior separators in plural strings. */
static Buffer
mo (Catalog *cat)
{
    unsigned n=0, special=0;
    Message **list=resize (NULL,2*cat->n*sizeof *list);
    Pieces *pieces=NULL;
    Macros macros={0};
    for (int i=0;i<cat->n;i++) {
        Message *m=cat->list[i];
        if (m->fmt!=1 || m->plural || (!strstr(m->key,"<PRI") && !strstr(m->str,"<PRI"))) {
            list[n++]=m;
            continue;
        }
        Pieces parts[2]={0};
        split_macros (&macros,&parts[0],m->key);
        split_macros (&macros,&parts[1],m->str);
        if (parts[0].pairs.n==8 && parts[1].pairs.n==8) { list[n++]=m; continue; }
        pieces=resize (pieces,2*(special+1)*sizeof *pieces);
        memcpy (pieces+2*special++,parts,sizeof parts);
        if (!opt.nored) for (int k=0;k<2;k++) {
            if (k && !strcmp(parts[0].expansion[0].s,parts[0].expansion[1].s)) continue;
            Message *copy=resize (NULL,sizeof *copy);
            *copy=*m;
            copy->key=parts[0].expansion[k].s;
            copy->str=parts[1].expansion[k].s;
            copy->len=parts[1].expansion[k].n-1;
            list[n++]=copy;
        }
    }
    unsigned size=opt.nohash && !special?0:mo_size(n+special);
    unsigned base=special?48:28, table=base+16*n;
    unsigned segments=table+4*size, index=segments+8*macros.n;
    Buffer b={0};
    zeroes (&b,index+8*special);
    uint32_t header[]={0x950412de,special!=0,n,base,base+8*n,size,table,
                       macros.n,segments,special,index,index+4*special};
    for (unsigned i=0;i<base/4;i++) put32 (b.s+4*i,header[i],opt.big);
    for (unsigned pass=0;pass<2;pass++) for (unsigned i=0;i<special;i++) {
        Pieces *part=&pieces[2*i+pass];
        part->desc=b.n;
        put32 (b.s+index+4*(pass*special+i),b.n,opt.big);
        zeroes (&b,4); append (&b,part->pairs.s,part->pairs.n);
    }
    qsort (list,n,sizeof(Message *),compare_keys);
    if (size) for (unsigned i=0;i<n;i++) {
        unsigned h=mo_hash (list[i]->key), slot=h%size, step=1+h%(size-2);
        while (memcmp (b.s+table+slot*4,"\0\0\0\0",4)) slot=(slot+step)%size;
        put32 (b.s+table+4*slot,i+1,opt.big);
    }
    for (int pass=0;pass<2;pass++) for (unsigned i=0;i<n;i++) {
        Message *m=list[i];
        align_data (&b);
        size_t off=b.n;
        if (pass) append (&b,m->str,m->len+1);
        else {
            append (&b,m->key,strlen(m->key)+1);
            if (m->plural) append (&b,m->plural,strlen(m->plural)+1);
        }
        char *desc=b.s+base+8*(pass*n+i);
        put32 (desc,b.n-off-1,opt.big);
        put32 (desc+4,off,opt.big);
    }
    for (unsigned i=0;i<macros.n;i++) {
        align_data (&b);
        size_t len=strlen(macros.names[i])+1;
        put32 (b.s+segments+8*i,len,opt.big);
        put32 (b.s+segments+8*i+4,b.n,opt.big);
        append (&b,macros.names[i],len);
    }
    for (unsigned pass=0;pass<2;pass++) for (unsigned i=0;i<special;i++) {
        Pieces *part=&pieces[2*i+pass];
        align_data (&b);
        put32 (b.s+part->desc,b.n,opt.big);
        append (&b,part->text.s,part->text.n);
    }
    return b;
}

static unsigned
codepoint (const char **s)
{
    unsigned c=(unsigned char)*(*s)++;
    if (c<128) return c;
    int left=c<224?1:c<240?2:3;
    c&=127>>(left+1);
    while (left--) {
        if ((**s&192)!=128) return 0xfffd;
        c=(c<<6)|(*(*s)++&63);
    }
    return c;
}

static void
be16 (Buffer *b, unsigned x)
{
    byte (b,x>>8); byte (b,x);
}

static void
be32 (Buffer *b, unsigned x)
{
    be16 (b,x>>16); be16 (b,x);
}

static void
qt_field (Buffer *b, int tag, const char *s, size_t n)
{
    byte (b,tag); be32 (b,n); append (b,s,n);
}

typedef struct { unsigned hash, index; } Offset;
static int
compare_offset (const void *a, const void *b)
{
    const Offset *x=a, *y=b;
    if (x->hash!=y->hash) return x->hash<y->hash?-1:1;
    return (int)x->index-(int)y->index;
}

/* Qt stores keys in Latin-1, even though translations are UTF-16. */
static char *
qt_key (const char *s, int context)
{
    Buffer b={0};
    add (&b,"");
    while (*s) {
        unsigned c=codepoint (&s);
        if (c>255)
            fail (OUTPUT_ERROR,"message catalog has %s strings containing characters outside ISO-8859-1\n"
                  "        but the Qt message catalog format supports Unicode only in the translated\n"
                  "        strings, not in the %s strings",context?"msgctxt":"msgid",context?"context":"untranslated");
        byte (&b,c);
    }
    return b.s;
}

static Buffer
qm (Catalog *cat)
{
    Buffer b={0}, data={0}, offsets={0};
    append (&b,"\x3c\xb8\x64\x18\xca\xef\x9c\x95\xcd\x21\x1c\xbf\x60\xa1\xbd\xdd",16);
    Offset *a=resize (NULL,cat->n*sizeof *a);
    int count=0, contexts=1;
    for (int i=0;i<cat->n;i++) {
        Message *m=cat->list[i];
        if (m==cat->head) continue;
        m->id=qt_key (m->id,0);
        char *context=m->ctx?qt_key(m->ctx,1):"";
        if (!m->ctx) contexts=0;
        unsigned h=mo_hash (m->id);
        a[count++]=(Offset){h,data.n};
        Buffer str={0};
        for (const char *s=m->str;*s;) {
            unsigned c=codepoint (&s);
            if (c>=65536) { c-=65536; be16 (&str,0xd800+(c>>10)); c=0xdc00+(c&1023); }
            be16 (&str,c);
        }
        qt_field (&data,3,str.s,str.n);
        qt_field (&data,8,"",1);
        qt_field (&data,6,m->id,strlen(m->id)+1);
        qt_field (&data,7,context,strlen(context)+1);
        byte (&data,5); be32 (&data,h); byte (&data,1);
    }
    qsort (a,count,sizeof *a,compare_offset);
    for (int i=0;i<count;i++) { be32 (&offsets,a[i].hash); be32 (&offsets,a[i].index); }
    if (count) {
        qt_field (&b,0x42,offsets.s,offsets.n);
        qt_field (&b,0x69,data.s,data.n);
    }
    if (contexts) {
        Buffer pool={0};
        unsigned slots=count<=8?19:count<=18?41:count<=38?79:count<=78?167:count<=158?337:673;
        size_t base=2+2*slots;
        be16 (&pool,slots); zeroes (&pool,2*slots+2);
        Buffer *chains=resize (NULL,slots*sizeof *chains);
        memset (chains,0,slots*sizeof *chains);
        for (int i=0;i<cat->n;i++) {
            char *s=cat->list[i]->ctx;
            if (!s) continue;
            Buffer *chain=&chains[mo_hash(s)%slots];
            size_t n=strlen(s), pos=0;
            if (n>255) n=255;
            while (pos<chain->n) {
                unsigned len=(unsigned char)chain->s[pos];
                if (len==n && !memcmp(chain->s+pos+1,s,n)) break;
                pos+=len+1;
            }
            if (pos==chain->n) { byte (chain,n); append (chain,s,n); }
        }
        for (unsigned slot=0;slot<slots;slot++) if (chains[slot].n) {
            unsigned off=(pool.n-base)/2;
            pool.s[2+2*slot]=off>>8; pool.s[3+2*slot]=off;
            append (&pool,chains[slot].s,chains[slot].n);
            zeroes (&pool,2-pool.n%2);
        }
        qt_field (&b,0x2f,pool.s,pool.n);
    }
    return b;
}

static void
write_output (const char *path, Buffer b)
{
    FILE *f=!strcmp(path,"-")?stdout:fopen (path,"wb");
    if (!f) fail (OUTPUT_ERROR,"error while opening \"%s\" for writing: %s",path,strerror(errno));
    if ((b.n && fwrite (b.s,1,b.n,f)!=b.n) || fflush (f) || (f!=stdout && fclose (f)))
        fail (OUTPUT_ERROR,"error while writing \"%s\": %s",path,strerror(errno));
}

static void
quoted (Buffer *b, const char *s, int tcl)
{
    byte (b,'"');
    while (*s) {
        unsigned c=codepoint (&s);
        if (c=='\n') add (b,"\\n");
        else if (c=='\r') add (b,"\\r");
        else if (c=='\t') add (b,"\\t");
        else if (c<32 || c>=127) {
            char escape[32];
            if (c>65535) {
                c-=65536;
                snprintf (escape,sizeof escape,"\\u%04x\\u%04x",0xd800+(c>>10),0xdc00+(c&1023));
            } else snprintf (escape,sizeof escape,"\\u%04x",c);
            add (b,escape);
        } else {
            if (c=='"' || c=='\\' || (tcl && strchr ("$[]{}",c))) byte (b,'\\');
            byte (b,c);
        }
    }
    byte (b,'"');
}

static void
tcl_output (Catalog *cat)
{
    char *locale=join (opt.locale,"","");
    locale[strcspn(locale,".")]=0;
    for (char *p=locale;*p;p++) *p=tolower ((unsigned char)*p);
    if (strchr (locale,'/')) fail (0,"invalid locale name");
    Buffer b={0};
    for (int i=0;i<cat->n;i++) {
        Message *m=cat->list[i];
        if (m==cat->head) add (&b,"set ::msgcat::header ");
        else {
            add (&b,"::msgcat::mcset "); add (&b,locale); byte (&b,' ');
            quoted (&b,m->id,1); byte (&b,' ');
        }
        quoted (&b,m->str,1); byte (&b,'\n');
    }
    write_output (join (opt.dir,"/",join(locale,".msg","")),b);
}

static void
java_output (Catalog *cat)
{
    if (!opt.source)
        fail (OUTPUT_ERROR,"Java compiler not found, try setting $JAVAC\nmsgfmt: compilation of Java class failed, please try %sset $JAVAC",opt.verbose?"to ":"--verbose or ");
    char *full=join (opt.resource?opt.resource:"Messages",opt.locale?"_":"",opt.locale?opt.locale:"");
    for (char *s=full;*s;s++)
        if (!(isalnum ((unsigned char)*s) || strchr ("_.$",*s)) ||
            ((s==full || s[-1]=='.') && isdigit ((unsigned char)*s)))
            fail (OUTPUT_ERROR,"not a valid Java class name: %s",full);
    Buffer b={0};
    add (&b,"/* Automatically generated by GNU msgfmt.  Do not modify!  */\n");
    char *base=strrchr (full,'.'), *dir=join (opt.dir,"","");
    if (base) {
        *base++=0;
        add (&b,"package "); add (&b,full); add (&b,";\n");
        char *part;
        while ((part=strsep (&full,"."))) {
            dir=join (dir,"/",part); mkdir (dir,0777);
        }
    } else base=full;
    add (&b,"public class "); add (&b,base);
    add (&b," extends java.util.ResourceBundle {\n"
         "  private static final java.util.Hashtable<java.lang.String,java.lang.Object> table;\n"
         "  static {\n"
         "    java.util.Hashtable<java.lang.String,java.lang.Object> t = new java.util.Hashtable<java.lang.String,java.lang.Object>();\n");
    for (int i=0;i<cat->n;i++) {
        Message *m=cat->list[i];
        add (&b,"    t.put("); quoted (&b,m->key,0); byte (&b,',');
        if (m->plural) add (&b,"new java.lang.String[] {");
        char *s=m->str;
        for (int j=0;j<m->count;j++,s+=strlen(s)+1) {
            if (j) byte (&b,',');
            quoted (&b,s,0);
        }
        if (m->plural) byte (&b,'}');
        add (&b,");\n");
    }
    add (&b,"    table = t;\n  }\n"
         "  public java.lang.Object handleGetObject (java.lang.String msgid) throws java.util.MissingResourceException {\n"
         "    return table.get(msgid);\n  }\n"
         "  public java.util.Enumeration<java.lang.String> getKeys () {\n"
         "    return table.keys();\n  }\n"
         "  public java.util.ResourceBundle getParent () {\n"
         "    return parent;\n  }\n}\n");
    write_output (join(dir,"/",join(base,".java","")),b);
}

static Message *
lookup (Catalog *cat, const char *id)
{
    for (int i=0;i<cat->n;i++)
        if (!strcmp (cat->list[i]->key,id)) return cat->list[i];
    return NULL;
}

static int
keyword (char *s)
{
    if (!opt.nodefault && (!strcmp(s,"Name") || !strcmp(s,"GenericName") ||
        !strcmp(s,"Comment") || !strcmp(s,"Keywords"))) return 1;
    for (int i=0;i<opt.nkeys;i++) if (!strcmp (s,opt.keys[i])) return 1;
    return 0;
}

/* Directory mode gives each language its own message namespace. */
static void
read_languages (void)
{
    const char *path=join (opt.dir,"/","LINGUAS");
    if (access (path,F_OK)) {
        fprintf (stderr,"msgfmt: LINGUAS does not exist\n");
        return;
    }
    char *text=read_file (path,0);
    for (char *line; (line=strsep (&text,"\n"));) {
        line[strcspn(line,"#")]=0;
        for (char *lang; (lang=strsep (&line," \t\r"));) {
            if (!*lang || strchr(lang,'/')) continue;
            const char *wanted=getenv ("LINGUAS");
            if (wanted && !strstr (wanted,lang)) continue;
            const char *name=join (lang,".po","");
            select_catalog (lang);
            current->locale=lang;
            parse_file (!strcmp(opt.dir,".")?name:join(opt.dir,"/",name));
        }
    }
}

static void
xml_text (Buffer *b, const char *s)
{
    while (*s) {
        if (*s=='&') add (b,"&amp;");
        else if (*s=='<') add (b,"&lt;");
        else if (*s=='>') add (b,"&gt;");
        else if (*s=='"') add (b,"&quot;");
        else byte (b,*s);
        s++;
    }
}

static void
indent (Buffer *b, int depth)
{
    while (depth-->0) add (b,"  ");
}

static int
suffix (const char *s, const char *ending)
{
    size_t n=strlen(s), k=strlen(ending);
    return n>=k && !strcmp (s+n-k,ending);
}

/* Match common ITS families by root and suffix. No external entities
   or user-supplied rules are loaded. Preserve untranslated leaf text. */
static void
merge_xml (void)
{
    const char *path=opt.tmpl, *lang=opt.language;
    int meta=lang?!strcasecmp(lang,"metainfo"):suffix(path,".metainfo.xml") || suffix(path,".appdata.xml");
    int gtk=lang?!strcasecmp(lang,"glade"):suffix(path,".ui") || suffix(path,".glade");
    int schema=lang?!strcasecmp(lang,"gschema"):suffix(path,".gschema.xml");
    if (access (path,R_OK)) {
        if (suffix(path,".xml")) for (int i=0;i<3;i++)
            fprintf (stderr,"msgfmt: cannot read %s: failed to load external entity \"%s\"\n\n",path,path);
        fail (0,"cannot locate ITS rules for %s",path);
    }
    char *p=read_file (path,0);
    if (!((meta && (strstr(p,"<component") || strstr(p,"<application"))) ||
          (gtk && strstr(p,"<interface")) || (schema && strstr(p,"<schemalist"))))
        fail (0,"cannot locate ITS rules for %s",path);
    Buffer b={0};
    add (&b,"<?xml version=\"1.0\"?>\n");
    int depth=0;
    while ((p=strchr (p,'<'))) {
        char *end=strchr (p,'>');
        if (!end) break;
        if (p[1]=='?') {
            if (!strncmp(p,"<?xml ",6)) {
                b.n=0;
                append (&b,p,end-p+1); byte (&b,'\n');
            }
            p=end+1; continue;
        }
        if (p[1]=='/' || p[1]=='!' || end[-1]=='/') {
            if (p[1]=='/' && depth) depth--;
            indent (&b,depth); append (&b,p,end-p+1); byte (&b,'\n');
            p=end+1; continue;
        }
        char *close=strchr (end+1,'<');
        if (!close || close[1]!='/') {
            if (depth>=256) fail (0,"XML nesting too deep");
            indent (&b,depth++); append (&b,p,end-p+1); byte (&b,'\n');
            p=end+1; continue;
        }
        char *last=strchr (close,'>');
        if (!last) break;
        *end=0; *close=0;
        size_t n=strcspn (p+1," \t\r\n");
        char *name=resize (NULL,n+1);
        memcpy (name,p+1,n); name[n]=0;
        int translate=gtk?(strstr(p,"translatable=\"yes\"")!=NULL):
            !strcmp(name,"summary") || !strcmp(name,"description") ||
            (meta && (!strcmp(name,"name") || !strcmp(name,"p") || !strcmp(name,"li") ||
                      !strcmp(name,"caption") || !strcmp(name,"keyword") || !strcmp(name,"developer_name")));
        if (strstr (p,"xml:lang=") || strstr(p,"translate=\"no\"")) translate=0;
        size_t start=b.n;
        indent (&b,depth); add (&b,p); byte (&b,'>'); add (&b,end+1);
        byte (&b,'<'); append (&b,close+1,last-close); byte (&b,'\n');
        for (Catalog *cat=catalogs;translate && cat;cat=cat->next) {
            Message *m=lookup (cat,end+1);
            if (!m || !cat->locale || !*m->key) continue;
            if (opt.replace) b.n=start;
            indent (&b,depth); add (&b,p); add (&b," xml:lang=\"");
            xml_text (&b,cat->locale); add (&b,"\">"); xml_text (&b,m->str);
            byte (&b,'<'); append (&b,close+1,last-close); byte (&b,'\n');
        }
        p=last+1;
    }
    write_output (opt.out,b);
}

static char *
desktop_key (const char *s)
{
    Buffer key={0};
    add (&key,"");
    while (*s) {
        if (*s=='\\' && s[1]) {
            const char *letters="sntr\\;", *decode=" \n\t\r\\;";
            const char *at=strchr (letters,s[1]);
            if (at) { byte (&key,decode[at-letters]); s+=2; continue; }
        }
        byte (&key,*s++);
    }
    return key.s;
}

static void
desktop_value (Buffer *b, const char *s)
{
    while (*s==' ') { add (b,"\\s"); s++; }
    while (*s) {
        if (*s=='\n') add (b,"\\n");
        else if (*s=='\r') add (b,"\\r");
        else if (*s=='\\') add (b,"\\\\");
        else byte (b,*s);
        s++;
    }
}

static void
merge_output (void)
{
    if (opt.mode==XML) { merge_xml (); return; }
    char *input=read_file (opt.tmpl,0);
    Buffer b={0};
    int line=0;
    for (char *s; (s=strsep (&input,"\n"));) {
        line++;
        if (!*s && !input) break;
        if (!*s || *s=='#' || *s=='[') add (&b,s);
        else if (s!=skip(s)) {
            if (*skip(s)) fprintf (stderr,"%s:%d:0: warning: invalid non-blank line\n",file,line);
            continue;
        } else {
            char *end=s+strcspn(s,"= \t");
            char *eq=skip (end);
            if (*eq!='=') {
                fprintf (stderr,"%s:%d:0: warning: missing '=' after \"%.*s\"\n",file,line,(int)(end-s),s);
                continue;
            }
            *end=0;
            char *value=skip(eq+1);
            if (keyword(s)) {
                char *key=desktop_key (value);
                for (Catalog *cat=catalogs;cat;cat=cat->next) {
                    Message *m=lookup (cat,key);
                    if (m && cat->locale && *m->key) {
                        add (&b,s); byte (&b,'['); add (&b,cat->locale); add (&b,"]=");
                        desktop_value (&b,m->str); byte (&b,'\n');
                    }
                }
            }
            add (&b,s); byte (&b,'='); add (&b,value);
        }
        byte (&b,'\n');
    }
    write_output (opt.out,b);
}

static void
output (Catalog *cat)
{
    int mode=opt.mode;
    if (!cat->n) return;
    if (mode==TCL || mode==QT || mode==RESOURCES) {
        const char *kind=mode==TCL?"Tcl message catalog":mode==QT?"Qt message catalog":"C# .resources";
        for (int i=0;i<cat->n;i++) {
            if (cat->list[i]->ctx && mode!=QT)
                fail (OUTPUT_ERROR,"message catalog has context dependent translations\n        but the %s format doesn't support contexts",kind);
            if (cat->list[i]->plural)
                fail (OUTPUT_ERROR,"message catalog has plural form translations\n        but the %s format doesn't support plural handling",kind);
        }
    }
    switch (mode) {
    case JAVA: java_output (cat); return;
    case CSHARP:
        if (!strchr(opt.locale,'/')) mkdir (join(opt.dir,"/",opt.locale),0777);
        fail (OUTPUT_ERROR,"C# compiler not found, try installing mono or dotnet\nmsgfmt: compilation of C# class failed%s",opt.verbose?"":", please try --verbose");
        return;
    case RESOURCES: fail (0,"C# virtual machine not found, try installing mono or dotnet"); return;
    case TCL: tcl_output (cat); return;
    }
    const char *path=opt.out?opt.out:
        suffix(cat->name,".mo") || suffix(cat->name,".gmo")?cat->name:join (cat->name,".mo","");
    if (opt.strict && strcmp(path,"-") && !suffix(path,".mo") && !suffix(path,".gmo")) path=join(path,".mo","");
    write_output (path,mode==QT?qm(cat):mo(cat));
}

static void
run_msgfmt (int argc, char **argv)
{
    (void)argv;
    bos_pipe_as_given ();
    if (!parse_options (argc)) return;
    select_catalog ("messages");
    int merge=opt.mode==XML || opt.mode==DESKTOP;
    current->locale=opt.locale;
    if (merge && opt.dir) read_languages ();
    for (int i=0;i<args.noperands;i++) parse_file (args.operands[i]);
    for (Catalog *cat=catalogs;cat;cat=cat->next) check_messages (cat);
    if (errors) summary ();
    for (Catalog *cat=catalogs;cat;cat=cat->next) {
        convert_catalog (cat);
        if (!merge) output (cat);
    }
    if (merge) merge_output ();
    statistics ();
    if (errors) _exit (1);
}

int
msgfmt_builtin (WORD_LIST *list)
{
    words=list;
    int status=bos_run_apart (list,run_msgfmt);
    words=NULL;
    return status;
}
char *msgfmt_doc[] = { "Compile message catalogs.", 0 };
struct builtin msgfmt_struct = {
    "msgfmt", msgfmt_builtin, BUILTIN_ENABLED, msgfmt_doc, "msgfmt [OPTION] filename.po ...", 0
};
