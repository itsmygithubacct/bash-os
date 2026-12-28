/* SPDX-License-Identifier: MIT */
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

#include "po-utf8.h"

static int check_ascii, check_utf8;

static void
check_quoted (const char *s, const char *base, int line)
{
    int col=1;
    for (const char *p=base;p<s;p++) col+=*p=='\t'?8-(col-1)%8:1;
    while (*s && *s!='"') {
        int n=check_ascii ? (unsigned char)*s<128 : po_utf8_length (s);
        if (!n) {
            fprintf (stderr,"%s:%d:%d: invalid multibyte sequence\n",file,line,col);
            if (++errors>=20) fail (0,"too many errors, aborting");
            n=1;
        }
        if (*s=='\\' && s[1]=='"') { n++; col++; }
        col+=*s=='\t'?8-(col-1)%8:1;
        s+=n;
    }
}

static char *
decode (Buffer *b, char *s, char *base, int line, int quoted)
{
    const char *esc="abfnrtv\\\"'?", *val="\a\b\f\n\r\t\v\\\"'?";
    if (!opt.syntax && (check_ascii || check_utf8)) check_quoted (s,base,line);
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
finish (PoEntry *m, Buffer *str)
{
    if (m->id) {
        if (m->indexed && !m->plural) diagnose (m->first,"missing 'msgid_plural' section");
        if (!m->count || !str->s) diagnose (m->first,"missing '%s' section",m->plural?"msgstr[]":"msgstr");
        else {
            m->str=str->s; m->len=str->n;
            if (!m->ctx && !*m->id) {
                const char *cs=charset (m->str);
                check_ascii=cs && (!strcasecmp (cs,"ASCII") || !strcasecmp (cs,"US-ASCII"));
                check_utf8=cs && !strcasecmp (cs,"UTF-8");
            }
            record (m);
        }
    }
    *m=(PoEntry){0}; *str=(Buffer){0};
}

static void
parse_po (char *input)
{
    check_ascii=check_utf8=0;
    PoEntry m={0};
    Buffer str={0}, field={0};
    char **target=NULL;
    int line=0, pending=0, bad=0, eofcol=1;
    for (char *base; (base=strsep (&input,"\n"));) {
        line++;
        last_line=!input; eofcol=strlen(base)+1;
        char *p=skip (base);
        if (*p=='#') {
            if (m.count && !po_continuation (p)) { finish (&m,&str); target=NULL; }
            if (po_annotation (&m,&p)) continue;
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
                po_domain (d.s,line);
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
                    while (isalpha ((unsigned char)*p)) {
                        char *start=p;
                        while (isalnum ((unsigned char)*p) || *p=='_') p++;
                        diagnose (line,"keyword \"%.*s\" unknown",(int)(p-start),start);
                        p=skip (p);
                    }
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
        PoEntry m={.first=first,.line=line,.id=key.s,.str=value.s,.len=value.n,.count=1};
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
        if (!*s) continue;
        if (*s=='#') { PoEntry empty={0}; po_annotation (&empty,&s); continue; }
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
        PoEntry m={.fuzzy=fuzzy_key,.first=first,.line=first,.id=key.s,.str=value.s,.len=value.n,.count=1};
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
