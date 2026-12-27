/* SPDX-License-Identifier: MIT */
/* Character repertoire and the three-level compressed tables shared by
   LC_CTYPE and LC_COLLATE. All offsets are relative to the table start. */
#include <zlib.h>
enum { UNICODE_COUNT = 0x110000 };
static void *ld_alloc(size_t n, size_t size)
{
    void *p = calloc(n ? n : 1, size);
    if (!p) fail("out of memory");
    return p;
}

typedef struct { byte n, mb[6], width; } Mapping;
static Mapping *repertoire;
static unsigned max_bytes=1;
static u32 singles[256];
static Buffer mapped;
static const char *find_source(const char *,const char *);
static char *skip_space(char *);
static char *parse_value(char **,char);
static u32 decode(const char **);
static void missing_source(const char *,int);
static void word32(Buffer *,u32);
static void octet(Buffer *,byte);

static int hexadecimal(char ch)
{
    if (ch>='0' && ch<='9') return ch-'0';
    if (ch>='a' && ch<='f') return ch-'a'+10;
    if (ch>='A' && ch<='F') return ch-'A'+10;
    return -1;
}

/* On failure leave the cursor where it was. */
static u32 ucs_symbol(const char **cursor)
{
    const char *s=*cursor;
    if (*s!='<' || s[1]!='U') return UNICODE_COUNT;
    s+=2;
    u32 c=0;
    int digit;
    while ((digit=hexadecimal(*s))>=0) {
        c=c*16+digit;
        if (c>=UNICODE_COUNT) return UNICODE_COUNT;
        s++;
    }
    if (*s!='>' || s==*cursor+2) return UNICODE_COUNT;
    *cursor=s+1;
    return c;
}

static u32 source_char(const char **cursor)
{
    if (!**cursor) return UNICODE_COUNT;
    u32 c=ucs_symbol(cursor);
    if (c==UNICODE_COUNT) c=decode(cursor);
    return c<UNICODE_COUNT ? c : UNICODE_COUNT;
}

static void enter_mapping(u32 c, Mapping m)
{
    if (!m.n || c>=UNICODE_COUNT || repertoire[c].n) return;
    repertoire[c]=m;
    if (m.n==1) singles[m.mb[0]]=c;
    word32(&mapped,c);
}

static int read_charmap(const char *path)
{
    gzFile f=gzopen(path,"rb");
    if (!f) return 0;
    Buffer raw={0};
    byte buf[32768];
    int n;
    while ((n=gzread(f,buf,sizeof(buf)))>0) {
        if (raw.n>64*1024*1024) fail("character map too large");
        append(&raw,buf,n);
    }
    if (gzclose(f)!=Z_OK || n<0 || !raw.n) return 0;
    append(&raw,NULL,1);
    char *rest=(char *)raw.p, *line;
    int lineno=0, started=0, ended=0, width=0;
    while ((line=strsep(&rest,"\n"))) {
        char *s=skip_space(line);
        lineno++;
        if (!*s || *s=='#' || *s=='%') continue;
        if (!strncmp(s,"CHARMAP",7)) { started=1; continue; }
        if (!strncmp(s,"END CHARMAP",11)) { ended=1; continue; }
        if (!strncmp(s,"WIDTH",5)) { width=1; continue; }
        if (!strncmp(s,"END WIDTH",9)) break;
        if (!started) {
            if (!strncmp(s,"<code_set_name>",15)) {
                char *q=skip_space(s+15);
                if (*q=='"') codeset=join(parse_value(&q,'\\'),"");
                else codeset=join(strsep(&q," \t\r"),"");
            } else if (!strncmp(s,"<mb_cur_max>",12)) {
                int mb=atoi(s+12);
                if (mb>=1 && mb<=6) max_bytes=mb;
            } else if (*s!='<') {
                fprintf(stderr,"%s:%d: syntax error in prolog: invalid definition\n",path,lineno);
                warning=1;
            }
            continue;
        }
        const char *p=s;
        u32 first=ucs_symbol(&p),last=first;
        if (first>=UNICODE_COUNT) continue;
        if (p[0]=='.' && p[1]=='.') {
            p+=2;
            int decimal=*p=='.';
            if (decimal) p++;
            last=ucs_symbol(&p);
            if (last>=UNICODE_COUNT || (!width && first>last)) continue;
            if (decimal && !width) {
                fprintf(stderr,"%s:%d: <U%08X> and <U%08X> are invalid names for range\n",path,lineno,first,last);
                warning=1;
                continue;
            }
        }
        while (*p==' ' || *p=='\t') p++;
        if (width) {
            int w=atoi(p);
            /* Width ranges name endpoints in the encoded repertoire. */
            Mapping a=repertoire[first],b=repertoire[last];
            if (first==last || !strcmp(codeset,"UTF-8")) {
                for (u32 c=first;c<=last;c++) repertoire[c].width=w+1;
            } else if (a.n && a.n==b.n) {
                for (size_t i=0;i<mapped.n;i+=4) {
                    Mapping *m=repertoire+get32(mapped.p+i);
                    if (m->n==a.n && memcmp(m->mb,a.mb,a.n)>=0 && memcmp(m->mb,b.mb,b.n)<=0)
                        m->width=w+1;
                }
            }
            continue;
        }
        Mapping m={0};
        while (m.n<sizeof(m.mb) && (*p=='/' || *p=='\\') && p[1]=='x' &&
               hexadecimal(p[2])>=0 && hexadecimal(p[3])>=0) {
            m.mb[m.n++]=16*hexadecimal(p[2])+hexadecimal(p[3]);
            p+=4;
        }
        for (u32 c=first;c<=last;c++) {
            enter_mapping(c,m);
            for (int j=m.n-1;j>=0;j--) if (++m.mb[j]) break;
        }
    }
    free(raw.p);
    if (!ended) {
        if (!quiet) fprintf(stderr,"[error] %s: premature end of file\n",path);
        errors=1;
    }
    return 1;
}

/* Some minimal images have no locale data at all. Keep the portable
   characters available to definitions read from stdin in that case. */
static void choose_map(void)
{
    codeset=charmap ? charmap : "ANSI_X3.4-1968";
    repertoire=ld_alloc(UNICODE_COUNT,sizeof(Mapping));
    for (int i=0;i<256;i++) singles[i]=UNICODE_COUNT;
    const char *file=find_source(codeset,"charmaps/");
    if (!file) {
        char *gz=join(codeset,".gz");
        file=find_source(gz,"charmaps/");
    }
    if (!file || !read_charmap(file)) {
        if (strcmp(codeset,"UTF-8") && strcmp(codeset,"ANSI_X3.4-1968")) {
            if (!quiet) fprintf(stderr,"[error] character map file `%s' not found%s\n",codeset,
                                file && *codeset=='/' ? "" : ": No such file or directory");
            errors=1;
            codeset="ANSI_X3.4-1968";
        }
        max_bytes=!strcmp(codeset,"UTF-8") ? 6 : 1;
        for (u32 c=0;c<128;c++) enter_mapping(c,(Mapping){1,{c},0});
    }
    if (warn_ascii) for (int i=0;i<128;i++) if (singles[i]!=(u32)i) {
        if (!quiet) fprintf(stderr,"[warning] character map `%s' is not ASCII compatible, locale not ISO C compliant [--no-warnings=ascii]\n",codeset);
        warning=1;
        break;
    }
    utf8=!strcmp(codeset,"UTF-8");
}

typedef struct {
    int shift;
    unsigned size,planes;
    u32 *index[17],plane_order[17],plane_count;
    Buffer data;
    byte fill;
} Sparse;

static void sparse_init(Sparse *t,int shift,unsigned size,byte fill)
{
    memset(t,0,sizeof(*t));
    t->shift=shift;
    t->size=size;
    t->fill=fill;
}

static byte *leaf(Sparse *t,u32 c)
{
    u32 hi=c>>16;
    if (hi>=17) fail("invalid code point");
    if (!t->index[hi]) {
        t->index[hi]=ld_alloc(1u<<(16-t->shift),sizeof(u32));
        t->plane_order[t->plane_count++]=hi;
        if (hi>=t->planes) t->planes=hi+1;
    }
    u32 *idx=&t->index[hi][(c&65535)>>t->shift];
    if (!*idx) {
        *idx=t->data.n+1;
        append(&t->data,NULL,t->size);
        if (t->fill) memset(t->data.p+*idx-1,t->fill,t->size);
    }
    return t->data.p+*idx-1;
}

/* Intern identical leaves in first-use order, then do the same for the
   vectors which point at them. Entries store offsets plus one until final
   placement, since zero denotes an absent child. */
static u32 *compact(Buffer *data,size_t size)
{
    size_t n=data->n/size, cap=n*2+1;
    u32 *slots=ld_alloc(cap,sizeof(u32)), *result=ld_alloc(n,sizeof(u32));
    size_t used=0;
    for (size_t i=0;i<n;i++) {
        byte *p=data->p+i*size;
        u32 h=hash_bytes(p,size)%cap;
        while (slots[h] && memcmp(data->p+slots[h]-1,p,size)) h=(h+1)%cap;
        if (!slots[h]) {
            slots[h]=used+1;
            if (used!=i*size) memmove(data->p+used,p,size);
            used+=size;
        }
        result[i]=slots[h];
    }
    data->n=used;
    free(slots);
    return result;
}

static void emit_sparse(Buffer *b,Sparse *t)
{
    u32 *idx=compact(&t->data,t->size);
    Buffer middle={0};
    unsigned count=1u<<(16-t->shift), top[17]={0};
    for (unsigned i=0;i<t->plane_count;i++) {
        u32 plane=t->plane_order[i], *row=t->index[plane];
        for (unsigned j=0;j<count;j++) if (row[j]) row[j]=idx[(row[j]-1)/t->size];
        append(&middle,row,count*4);
        free(row);
    }
    free(idx);
    u32 *offsets=compact(&middle,count*4);
    unsigned base=20+t->planes*4;
    for (unsigned i=0;i<t->plane_count;i++) top[t->plane_order[i]]=base+offsets[i]-1;
    free(offsets);
    word32(b,16); word32(b,t->planes); word32(b,t->shift);
    word32(b,count-1); word32(b,t->shift==9?15:(1u<<t->shift)-1);
    for (unsigned i=0;i<t->planes;i++) word32(b,top[i]);
    for (size_t i=0;i<middle.n/4;i++) {
        u32 v=((u32 *)middle.p)[i];
        word32(b,v?base+middle.n+v-1:0);
    }
    append(b,t->data.p,t->data.n);
    free(t->data.p);
    free(middle.p);
}
