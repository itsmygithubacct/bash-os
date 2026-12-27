/* SPDX-License-Identifier: MIT */
/* Locale collation compiler. Names are interned before resolving weights:
   references can point forward, and tailoring can move an existing row. */
typedef struct CollName CollName;
typedef struct {
    u32 wide;
    u32 *byte;
    CollName **parts;             /* NULL ends each comparison level */
} CollWeights;

struct CollName {
    CollName *chain,*prev,*next,*alias;
    char *name;
    u32 code,sequence;
    u32 *chars;
    size_t length;
    Buffer bytes;
    unsigned rule;
    int ordered,local;
    CollWeights w;
};

typedef struct {
    char *name;
    CollName *first,*last;
    unsigned rule;
} CollSection;

static struct {
    CollName **slots,*head,*tail,*cursor;
    size_t cap,used;
    unsigned levels,nrules,current;
    Buffer rules,sections;
    int reorder,section_order,ellipsis,backward,skip,codepoint;
    char *range;
    CollSection *section;
} co;

static u32 symbol_hash(const char *s)
{
    u32 h=strlen(s);
    for (;*s;s++) h=8*h+(byte)*s;
    return h ? h : 1;
}

static CollName *intern(const char *name)
{
    if (co.used>=co.cap*3/4) {
        size_t n=co.cap ? 2*co.cap : 1024;
        CollName **tab=ld_alloc(n,sizeof(*tab));
        for (size_t i=0;i<co.cap;i++) {
            CollName *p=co.slots[i];
            while (p) {
                CollName *next=p->chain;
                size_t j=symbol_hash(p->name)%n;
                p->chain=tab[j]; tab[j]=p;
                p=next;
            }
        }
        free(co.slots);
        co.slots=tab; co.cap=n;
    }
    size_t slot=symbol_hash(name)%co.cap;
    for (CollName *p=co.slots[slot];p;p=p->chain)
        if (!strcmp(p->name,name)) return p->alias ? p->alias:p;
    CollName *p=ld_alloc(1,sizeof(*p));
    p->name=join(name,"");
    p->chain=co.slots[slot]; co.slots[slot]=p; co.used++;
    p->code=UNICODE_COUNT;
    if (name[0]=='U' && name[1]) {
        char *end;
        unsigned long c=strtoul(name+1,&end,16);
        if (!*end && c<UNICODE_COUNT) p->code=c;
    }
    return p;
}

static CollName *character_name(u32 c)
{
    char name[16];
    snprintf(name,sizeof(name),c<65536?"U%04X":"U%08X",c);
    return intern(name);
}

static CollName *coll_token(char **cursor)
{
    char *s=skip_space(*cursor);
    if (*s=='<') {
        char *end=strchr(s+1,'>');
        if (!end) return NULL;
        *end=0;
        CollName *v=intern(s+1);
        *end='>'; *cursor=end+1;
        return v;
    }
    if (!*s || *s=='%' || *s=='#') return NULL;
    const char *p=s;
    u32 c=source_char(&p);
    *cursor=(char *)p;
    return c<UNICODE_COUNT ? character_name(c):NULL;
}

static void move_after(CollName *p,CollName *after)
{
    if (p==after) return;
    if (p->ordered) {
        if (p->prev) p->prev->next=p->next;
        else co.head=p->next;
        if (p->next) p->next->prev=p->prev;
        else co.tail=p->prev;
    }
    p->ordered=1;
    p->prev=after;
    p->next=after ? after->next:co.head;
    if (p->next) p->next->prev=p;
    else co.tail=p;
    if (after) after->next=p;
    else co.head=p;
}

static void coll_row(CollName *p,char *s)
{
    int new_row=!p->ordered;
    move_after(p,co.reorder ? co.cursor : co.tail);
    co.cursor=p;
    if (co.section && !co.reorder) {
        if (!co.section->first) co.section->first=p;
        co.section->last=p;
    }
    if (!new_row && !*s) return;
    p->rule=co.current;
    if (p->code<UNICODE_COUNT && !p->length) {
        p->chars=&p->code;
        p->length=1;
    }
    if (!co.levels || !p->length) return;
    Buffer parts={0};
    for (unsigned k=0;k<co.levels;k++) {
        s=skip_space(s);
        CollName *part=NULL;
        if (!strncmp(s,"IGNORE",6)) s+=6;
        else if (*s=='"') {
            s++;
            while (*s && *s!='"') {
                part=coll_token(&s);
                if (!part) break;
                append(&parts,&part,sizeof(part));
            }
            if (*s=='"') s++;
        } else {
            if (!*s || *s==';' || *s=='%' || *s=='#') part=p;
            else if (!strncmp(s,"..",2)) { s+=strspn(s,"."); part=p; }
            else part=coll_token(&s);
            if (part) append(&parts,&part,sizeof(part));
        }
        part=NULL;
        append(&parts,&part,sizeof(part));
        s=skip_space(s);
        if (*s==';') s++;
    }
    free(p->w.parts);
    p->w.parts=(CollName **)parts.p;
}

static CollSection *get_section(char *name)
{
    CollSection *v=(CollSection *)co.sections.p;
    for (size_t i=0;i<co.sections.n/sizeof(*v);i++)
        if (!strcmp(v[i].name,name)) return v+i;
    CollSection sec={.name=name};
    append(&co.sections,&sec,sizeof(sec));
    return (CollSection *)(co.sections.p+co.sections.n-sizeof(sec));
}

static int collate_line(char *key,char *arg,int local)
{
    if (!strcmp(key,"define")) { co.backward=1; return 1; }
    if (!strcmp(key,"ifdef")) { co.skip=!co.backward; return 1; }
    if (!strcmp(key,"else")) { co.skip=!co.skip; return 1; }
    if (!strcmp(key,"endif")) { co.skip=0; return 1; }
    if (co.skip) return 1;
    if (!strcmp(key,"codepoint_collation")) { co.codepoint=1; return 1; }
    if (!strcmp(key,"script") || !strcmp(key,"collating-symbol")) return 1;
    if (!strcmp(key,"symbol-equivalence")) {
        CollName *alias=coll_token(&arg), *base=coll_token(&arg);
        if (alias) alias->alias=base;
        return alias && base;
    }
    if (!strcmp(key,"collating-element")) {
        CollName *p=coll_token(&arg);
        arg=strchr(arg,'"');
        if (!p || !arg) return 0;
        const char *s=arg+1;
        Buffer chars={0};
        while (*s && *s!='"') {
            u32 c=source_char(&s);
            if (c>=UNICODE_COUNT) return 0;
            append(&chars,&c,4);
        }
        p->local=local;
        p->length=chars.n/4;
        p->chars=(u32 *)chars.p;
        return p->length>0;
    }
    if (!strcmp(key,"order_start")) {
        co.section=NULL;
        if (*arg=='<') {
            CollName *p=coll_token(&arg);
            if (!p) return 0;
            co.section=get_section(p->name);
            if (*arg==';') arg++;
        }
        Buffer flags={0};
        char *spec;
        while ((spec=strsep(&arg,";"))) {
            byte v=strstr(spec,"backward")?2:1;
            if (strstr(spec,"position")) v|=4;
            octet(&flags,v);
        }
        if (!co.levels) co.levels=flags.n;
        if (flags.n!=co.levels) return 0;
        unsigned i=0;
        while (i<co.nrules && memcmp(co.rules.p+i*co.levels,flags.p,co.levels)) i++;
        if (i==co.nrules) {
            append(&co.rules,flags.p,flags.n);
            co.nrules++;
        }
        co.current=i;
        if (co.section) co.section->rule=i;
        free(flags.p);
        return 1;
    }
    if (!strcmp(key,"order_end")) { co.section=NULL; return 1; }
    if (!strcmp(key,"reorder-after") || !strcmp(key,"reorder-sections-after")) {
        CollName *anchor=coll_token(&arg);
        if (!anchor) return 0;
        co.section_order=!strcmp(key,"reorder-sections-after");
        if (co.section_order) {
            co.section=NULL;
            anchor=get_section(anchor->name)->last;
        }
        co.cursor=anchor && anchor->ordered ? anchor:co.tail;
        if (co.cursor && co.cursor->length) co.current=co.cursor->rule;
        co.reorder=1;
        return 1;
    }
    if (!strcmp(key,"reorder-end") || !strcmp(key,"reorder-sections-end")) {
        co.reorder=co.section_order=0;
        return 1;
    }
    if (!strncmp(key,"..",2)) {
        co.ellipsis=1; co.range=arg; return 1;
    }
    if (!strcmp(key,"UNDEFINED")) return 1;
    if (*key!='<' && (byte)*key<128 && key[1]) return 0;
    CollName *p=coll_token(&key);
    if (!p) return 0;
    if (co.section_order) {
        CollSection *sec=get_section(p->name);
        size_t left=co.used;
        for (CollName *q=sec->first;q && left--;) {
            CollName *next=q->next;
            move_after(q,co.cursor); co.cursor=q;
            if (q==sec->last) break;
            q=next;
        }
        return 1;
    }
    if (co.ellipsis) {
        co.ellipsis=0;
        if (!co.cursor || p->code>=UNICODE_COUNT) return 0;
        for (u32 c=co.cursor->code+1;c<p->code;c++) coll_row(character_name(c),co.range);
    }
    coll_row(p,arg);
    return 1;
}

/* Determine the subset of elements available in this charmap before
   numbering weights. A wide weight has one rank, a byte weight one rank
   per level, and a contraction also gets a collating-element name. */
static void assign_weights(void)
{
    u32 seq=0,wide=2;
    u32 *ranks=ld_alloc(co.levels,sizeof(u32));
    for (unsigned i=0;i<co.levels;i++) ranks[i]=2;
    for (CollName *p=co.head;p;p=p->next) {
        if (!p->w.parts) continue;
        int available=1;
        for (size_t j=0;j<p->length;j++) {
            Mapping m=repertoire[p->chars[j]];
            if (m.n) append(&p->bytes,m.mb,m.n);
            else if (!p->local || !encoded_char(&p->bytes,p->chars[j])) {
                available=0;
                break;
            }
        }
        if (!available) { p->bytes.n=0; continue; }
        p->sequence=seq++;
        CollName **a=p->w.parts;
        for (unsigned k=0;k<co.levels;k++,a++) while (*a) {
            CollName *v=*a++;
            v->w.wide=1;
            if (!v->w.byte) v->w.byte=ld_alloc(co.levels,sizeof(u32));
            v->w.byte[k]=1;
        }
    }
    for (CollName *p=co.head;p;p=p->next) if (p->w.wide) {
        p->w.wide=wide++;
        for (unsigned k=0;k<co.levels;k++)
            if (p->w.byte[k]) p->w.byte[k]=ranks[k]++;
    }
}

static void weight_bytes(Buffer *b,u32 w)
{
    if (w<128) { octet(b,w); return; }
    unsigned n=w<2048?1:w<65536?2:w<2097152?3:w<67108864?4:5;
    octet(b,(255u<<(7-n)) | (w>>(6*n)));
    while (n--) octet(b,128|((w>>(6*n))&63));
}

static u32 weight_list(Buffer *b,CollName *p,int wc)
{
    u32 offset=(p->rule<<24) | (b->n/(wc?4:1));
    CollName **v=p->w.parts;
    for (unsigned k=0;k<co.levels;k++,v++) {
        size_t pos=b->n;
        if (wc) word32(b,0); else octet(b,0);
        while (*v) {
            CollName *a=*v++;
            if (wc) word32(b,a->w.wide);
            else weight_bytes(b,a->w.byte[k]);
        }
        if (wc) put32(b->p+pos,(b->n-pos)/4-1);
        else b->p[pos]=b->n-pos-1;
    }
    return offset;
}

static int sorting_wide;
static size_t key_size(CollName *p) {return sorting_wide ? p->length:p->bytes.n;}
static u32 unit(CollName *p,size_t i) {return sorting_wide ? p->chars[i]:p->bytes.p[i];}
static int compare_keys(const void *a,const void *b)
{
    CollName *x=*(CollName *const *)a,*y=*(CollName *const *)b;
    size_t nx=key_size(x),ny=key_size(y);
    if (unit(x,0)!=unit(y,0)) return (int)unit(x,0)-(int)unit(y,0);
    if (nx!=ny) return nx<ny ? 1:-1;
    for (size_t i=1;i<nx;i++) if (unit(x,i)!=unit(y,i)) return (int)unit(y,i)-(int)unit(x,i);
    return 0;
}

static int adjacent(CollName *a,CollName *b)
{
    size_t n=key_size(a);
    if (n<=1 || n!=key_size(b)) return 0;
    for (size_t j=0;j<n-1;j++) if (unit(a,j)!=unit(b,j)) return 0;
    return unit(a,n-1)==unit(b,n-1)+1;
}

static void key_tail(Buffer *b,CollName *p)
{
    for (size_t j=1;j<key_size(p);j++) {
        if (sorting_wide) word32(b,unit(p,j));
        else octet(b,unit(p,j));
    }
}

static void coll_index(Buffer *fields,CollName **list,size_t n,int wc)
{
    Buffer *table=fields+(wc?9:2),*weights=table+1,*extra=table+2,*indirect=table+3;
    Sparse tree;
    sparse_init(&tree,6,256,0);
    sorting_wide=wc;
    qsort(list,n,sizeof(*list),compare_keys);
    if (!wc) append(table,NULL,1024);
    word32(extra,0); word32(indirect,0);
    for (size_t i=0;i<n;) {
        u32 c=unit(list[i],0),index;
        size_t end=i+1;
        while (end<n && unit(list[end],0)==c) end++;
        if (!wc && !c) { i=end; continue; }
        if (end==i+1 && key_size(list[i])==1) index=weight_list(weights,list[i],wc);
        else {
            index=-(extra->n/(wc?4:1));
            for (size_t j=i;j<end;) {
                size_t k=j;
                while (k+1<end && adjacent(list[k],list[k+1])) k++;
                if (k>j) {
                    word32(extra,-(indirect->n/4));
                    for (size_t r=k+1;r>j;r--) word32(indirect,weight_list(weights,list[r-1],wc));
                } else word32(extra,weight_list(weights,list[j],wc));
                if (wc) word32(extra,key_size(list[j])-1);
                else octet(extra,key_size(list[j])-1);
                key_tail(extra,list[k]);
                if (j!=k) key_tail(extra,list[j]);
                pad(extra,4);
                j=k+1;
            }
            if (key_size(list[end-1])!=1) append(extra,NULL,8);
        }
        if (wc) put32(leaf(&tree,c)+4*(c%64),index);
        else put32(table->p+c*4,index);
        i=end;
    }
    if (wc) emit_sparse(table,&tree);
    pad(weights,4);
}

static u32 next_prime(u32 n)
{
    if (n<2) return 2;
    for (u32 v=(n+1)|1u;;v+=2) {
        u32 d=3;
        while (d<=v/d && v%d) d+=2;
        if (d>v/d) return v;
    }
}

static void coll_symbols(Buffer *f,unsigned elements)
{
    Sparse seq;
    sparse_init(&seq,6,256,255);
    u32 size=elements>1 ? next_prime((elements/2)*3):1;
    word32(f+13,size); append(f+14,NULL,size*8); append(f+16,NULL,256);
    unsigned rank=0;
    for (CollName *p=co.head;p;p=p->next) if (p->bytes.n) {
        if (p->bytes.n==1) f[16].p[p->bytes.p[0]]=rank++;
        if (p->length==1) {
            u32 c=p->chars[0];
            put32(leaf(&seq,c)+4*(c%64),p->sequence);
        } else {
            Buffer *s=f+15;
            u32 h=symbol_hash(p->name),i=h%size;
            while (get32(f[14].p+i*8)) i=(i+1+h%(size-2))%size;
            put32(f[14].p+i*8,h);
            put32(f[14].p+i*8+4,s->n);
            size_t n=strlen(p->name);
            octet(s,n); append(s,p->name,n);
            octet(s,p->bytes.n); append(s,p->bytes.p,p->bytes.n); pad(s,4);
            word32(s,0); word32(s,p->length);
            for (size_t j=0;j<p->length;j++) word32(s,p->chars[j]);
            word32(s,p->sequence);
        }
    }
    emit_sparse(f+17,&seq);
}

static void compile_collate(Buffer *b)
{
    if (!co.levels || co.codepoint) { make_collate(b,co.codepoint); return; }
    assign_weights();
    Buffer f[19]={{0}};
    word32(f,co.levels); f[1]=co.rules; pad(f+1,4);
    CollName **list=ld_alloc(co.used,sizeof(*list));
    size_t n=0;
    unsigned elements=0;
    for (CollName *p=co.head;p;p=p->next) if (p->bytes.n) {
        list[n++]=p;
        if (p->length>1) elements++;
    }
    coll_index(f,list,n,0);
    coll_index(f,list,n,1);
    coll_symbols(f,elements);
    string_field(f+18,codeset);
    start_category(b,3,19);
    for (int j=0;j<19;j++) {
        mark(b,j);
        append(b,f[j].p,f[j].n);
        free(f[j].p);
    }
}
