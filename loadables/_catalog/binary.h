/* SPDX-License-Identifier: MIT */
typedef struct {
    const char *name;
    Buffer bytes;
    int big;
} Binary;

static uint32_t
word_at (Binary *f, size_t offset)
{
    if (offset>f->bytes.n || f->bytes.n-offset<4) error_out (0,"file \"%s\" is truncated",f->name);
    unsigned char *p=(unsigned char *)f->bytes.s+offset;
    uint32_t n=0;
    for (int i=0;i<4;i++) n=(n<<8)|p[f->big?i:3-i];
    return n;
}

static char *
binary_string (Binary *f, size_t table, size_t *length)
{
    *length=word_at (f,table);
    size_t offset=word_at (f,table+4);
    if (offset>=f->bytes.n || *length>=f->bytes.n-offset)
        error_out (0,"file \"%s\" is truncated",f->name);
    char *s=f->bytes.s+offset;
    if (s[*length]) error_out (0,"file \"%s\" contains a non-NUL-terminated string",f->name);
    return s;
}

/* Revision 1 stores the literal runs separately from the segment names.
   Each run ends in an index, with UINT32_MAX marking the final NUL. */
static char *
segmented (Binary *f, size_t descriptor, size_t *size)
{
    size_t segments=word_at (f,28), table=word_at (f,32);
    size_t pos=word_at (f,descriptor), offset=word_at (f,pos);
    Buffer b={0};
    for (pos+=4;;pos+=8) {
        size_t len=word_at (f,pos);
        uint32_t index=word_at (f,pos+4);
        if (offset>f->bytes.n || len>f->bytes.n-offset)
            error_out (0,"file \"%s\" is truncated",f->name);
        append (&b,f->bytes.s+offset,len);
        offset+=len;
        if (index==UINT32_MAX) break;
        if (index>=segments || (size_t)index>=f->bytes.n/8)
            error_out (0,"file \"%s\" contains an invalid system dependent segment",f->name);
        size_t entry=table+8*(size_t)index;
        size_t n=word_at (f,entry), start=word_at (f,entry+4);
        if (!n || start>=f->bytes.n || n>f->bytes.n-start || f->bytes.s[start+n-1])
            error_out (0,"file \"%s\" is truncated",f->name);
        buffer_byte (&b,'<');
        append (&b,f->bytes.s+start,n-1);
        buffer_byte (&b,'>');
    }
    if (!b.n || b.s[b.n-1]) error_out (0,"file \"%s\" is truncated",f->name);
    *size=b.n-1;
    return b.s;
}

static void
read_binary (Messages *result, const char *name)
{
    Binary f={.name=name};
    FILE *in=EQ (name,"-")?stdin:fopen (name,"rb");
    if (!in) error_out (0,"error while opening \"%s\" for reading: %s",name,strerror (errno));
    char block[8192];
    size_t n;
    while ((n=fread (block,1,sizeof block,in))) append (&f.bytes,block,n);
    if (ferror (in)) error_out (0,"error while reading \"%s\": %s",name,strerror (errno));
    if (in!=stdin) fclose (in);
    uint32_t magic=word_at (&f,0);
    if (magic==0xde120495) f.big=1;
    else if (magic!=0x950412de) error_out (0,"file \"%s\" is not in GNU .mo format",name);
    if (word_at (&f,4)>>16>1) error_out (0,"file \"%s\" is not in GNU .mo format",name);
    size_t count=word_at (&f,8), ids=word_at (&f,12), strings=word_at (&f,16);
    if (count>f.bytes.n/8 || ids>f.bytes.n-8*count || strings>f.bytes.n-8*count)
        error_out (0,"file \"%s\" is truncated",name);
    size_t special=0, orig=0, trans=0;
    if ((word_at (&f,4)&65535)>0) {
        special=word_at (&f,36); orig=word_at (&f,40); trans=word_at (&f,44);
        if (special>f.bytes.n/4 || orig>f.bytes.n-4*special || trans>f.bytes.n-4*special)
            error_out (0,"file \"%s\" is truncated",name);
    }
    for (size_t i=0;i<count+special;i++) {
        size_t len, size;
        char *id=i<count?binary_string (&f,ids+8*i,&len):segmented (&f,orig+4*(i-count),&len);
        char *s=i<count?binary_string (&f,strings+8*i,&size):segmented (&f,trans+4*(i-count),&size);
        Message *m=grow (NULL,sizeof *m);
        /* A binary catalog carries no PO line numbers. Use the location
           reported by msgunfmt for output formats that lose information. */
        *m=(Message){.origin="read-mo.c",.po_line=258,.po_input=1,.id=id};
        if (i>=count) PUSH (m->flags,"c-format");
        size_t key=strlen (id);
        if (key<len) m->plural=id+key+1;
        char *ctx=memchr (id,4,key);
        if (ctx) { m->ctx=part (id,ctx-id); m->id=ctx+1; }
        for (size_t j=0;j<=size;j+=strlen (s+j)+1) PUSH (m->translations,s+j);
        PUSH (*result,m);
    }
}

/* Parse literal catalog records only. Input is data, never a Tcl script. */
static char *
tcl_word (char **cursor, int line)
{
    char *s=skip (*cursor), *start=s;
    if (*s=='"') {
        Buffer b={0};
        *cursor=decode (&b,s+1,s,line,1);
        return b.s;
    }
    if (*s=='{') {
        int depth=1;
        start=++s;
        while (*s && depth) {
            if (*s=='{') depth++;
            else if (*s=='}') depth--;
            if (depth) s++;
        }
        *cursor=s+!!*s;
        return part (start,s-start);
    }
    *cursor=s+strcspn (s," \t");
    return part (s,*cursor-s);
}

static Messages
read_tcl (void)
{
    char *locale=part (opt.locale,strcspn (opt.locale,"."));
    for (char *p=locale;*p;p++) *p=tolower ((unsigned char)*p);
    if (strchr (locale,'/')) error_out (0,"invalid locale name");
    const char *path=EQ (opt.directory,".")?fmt ("%s.msg",locale):fmt ("%s/%s.msg",opt.directory,locale);
    char *s=read_file (path,0), *line;
    int number=0;
    Messages result={0};
    Message *h=grow (NULL,sizeof *h);
    *h=(Message){.id="",.origin=path,.po_input=1};
    PUSH (h->translations,"MIME-Version: 1.0\nContent-Type: text/plain; charset=UTF-8\nContent-Transfer-Encoding: 8bit\n");
    PUSH (result,h);
    opt.syntax=STRINGS;
    while ((line=strsep (&s,"\n"))) {
        number++;
        line=skip (line);
        if (!*line || *line=='#') continue;
        const char *cmd=tcl_word (&line,number);
        if (EQ (cmd,"set") && EQ (tcl_word (&line,number),"::msgcat::header"))
            h->translations.v[0]=tcl_word (&line,number);
        else if (EQ (cmd,"::msgcat::mcset") || EQ (cmd,"msgcat::mcset") || EQ (cmd,"mcset")) {
            tcl_word (&line,number);
            Message *m=grow (NULL,sizeof *m);
            *m=(Message){.id=tcl_word (&line,number),.origin=path,.po_input=1,.po_line=number};
            PUSH (m->translations,tcl_word (&line,number));
            PUSH (result,m);
        } else diagnose (number,"unrecognized Tcl catalog entry");
    }
    summary ();
    return result;
}
