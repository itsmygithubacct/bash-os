/* SPDX-License-Identifier: MIT */
/* The narrow class masks, UCS-4 mappings and sparse wide tables are views
   of a single set of class and map declarations. */
typedef struct { const char *name; u32 *values; } CaseMap;
typedef struct Replacement {
    const char *source;
    Buffer suffix,alternatives;
    struct Replacement *next;
} Replacement;
static struct {
    const char *classes[32];
    unsigned nclass,nmap;
    CaseMap *maps;
    u32 *mask;
    byte *seen;
    Buffer order,digits,outdigits;
    Replacement **trans;
    u32 default_missing;
    u32 defined;
    const char *source;
    int translating;
} ct;

static void note_code(u32 c)
{
    if (!ct.seen[c]) {
        ct.seen[c]=1;
        word32(&ct.order,c);
    }
}

static unsigned map_number(const char *name)
{
    for (unsigned i=0;i<ct.nmap;i++) if (!strcmp(name,ct.maps[i].name)) return i;
    ct.maps=realloc(ct.maps,(ct.nmap+1)*sizeof(*ct.maps));
    if (!ct.maps) fail("out of memory");
    ct.maps[ct.nmap]=(CaseMap){name,ld_alloc(UNICODE_COUNT,sizeof(u32))};
    return ct.nmap++;
}

static int class_number(const char *name)
{
    for (unsigned i=0;i<ct.nclass;i++) if (!strcmp(name,ct.classes[i])) return i;
    if (ct.nclass==32) {
        fprintf(stderr,"[error] implementation limit: no more than 32 character classes allowed\n");
        finish(2);
    }
    ct.classes[ct.nclass]=name;
    return ct.nclass++;
}

static void start_ctype(void)
{
    static const char *const names[]={"upper","lower","alpha","digit","xdigit",
        "space","print","graph","blank","cntrl","punct","alnum"};
    ct.mask=ld_alloc(UNICODE_COUNT,sizeof(u32));
    ct.seen=ld_alloc(UNICODE_COUNT,1);
    ct.trans=ld_alloc(UNICODE_COUNT,sizeof(*ct.trans));
    for (int i=0;i<12;i++) class_number(names[i]);
    map_number("toupper");
    map_number("tolower");
    for (int c=0;c<256;c++) note_code(c);
}

static void replacement(const char *key,const char *p)
{
    int sequence=*key=='"';
    if (sequence) key++;
    u32 c=source_char(&key);
    if (c>=UNICODE_COUNT) return;
    Buffer suffix={0};
    if (sequence) while (*key && *key!='"') word32(&suffix,source_char(&key));
    Replacement **slot=ct.trans+c;
    while (*slot) {
        Buffer a=(*slot)->suffix;
        size_t j=0;
        while (j<a.n && j<suffix.n && get32(a.p+j)==get32(suffix.p+j)) j+=4;
        if (j==a.n && j==suffix.n) break;
        if (j==suffix.n || (j<a.n && get32(a.p+j)>get32(suffix.p+j))) break;
        slot=&(*slot)->next;
    }
    Replacement *r=*slot;
    if (!r || r->suffix.n!=suffix.n || (suffix.n && memcmp(r->suffix.p,suffix.p,suffix.n))) {
        r=ld_alloc(1,sizeof(*r));
        r->next=*slot;
        *slot=r;
        r->suffix=suffix;
    } else {
        free(suffix.p);
        if (r->source==ct.source) return;
    }
    r->source=ct.source;
    Buffer *b=&r->alternatives;
    b->n=0;
    if (!sequence) while (*key) word32(b,source_char(&key));
    while (*p) {
        p+=strspn(p," \t;");
        if (!*p || *p=='%') break;
        size_t start=b->n;
        int quoted=*p=='"',valid=1;
        if (quoted) p++;
        while (*p && *p!='"' && (quoted || *p!=';')) {
            if (quoted && *p=='/' && p[1]) p++;
            u32 v=source_char(&p);
            if (v>=UNICODE_COUNT || (quoted && !repertoire[v].n)) valid=0;
            word32(b,v);
            if (!quoted && *p!='<') break;
        }
        if (*p=='"') p++;
        if (valid && b->n>start) word32(b,0);
        else b->n=start;
        p+=strspn(p," \t");
        if (*p!=';') break;
    }
    word32(b,0);
}

static int ctype_line(char *key,char *arg,int line)
{
    if (!ct.mask) start_ctype();
    if (!strcmp(key,"translit_start")) { ct.translating=1; return 1; }
    if (!strcmp(key,"translit_end")) { ct.translating=0; return 1; }
    if (!strcmp(key,"default_missing")) {
        const char *s=arg;
        ct.default_missing=source_char(&s);
        return 1;
    }
    if (ct.translating) { replacement(key,arg); return 1; }
    if (!strcmp(key,"charclass") || !strcmp(key,"charconv")) {
        char *name;
        while ((name=strsep(&arg,"; \t"))) if (*name) {
            if (!strcmp(key,"charclass")) class_number(name);
            else map_number(name);
        }
        return 1;
    }
    int map=-1,cls=-1,output=!strcmp(key,"outdigit");
    if (!strcmp(key,"class") || !strcmp(key,"map")) {
        char *name=*arg=='"' ? parse_value(&arg,'/') : strsep(&arg,";");
        if (!arg) return 0;
        if (*key=='c') cls=class_number(name);
        else map=map_number(name);
    } else {
        for (unsigned i=0;i<ct.nclass;i++) if (!strcmp(key,ct.classes[i])) cls=i;
        for (unsigned i=0;i<ct.nmap;i++) if (!strcmp(key,ct.maps[i].name)) map=i;
    }
    if (cls<0 && map<0 && !output) return 0;
    if (cls>=0) ct.defined|=1u<<cls;
    const char *p=arg;
    while (*p) {
        p+=strspn(p," ;\t(");
        if (!*p || *p=='%') break;
        u32 first=source_char(&p);
        if (first>=UNICODE_COUNT) return 0;
        if (map>=0) {
            p+=strspn(p," ,\t");
            u32 to=source_char(&p);
            if (to>=UNICODE_COUNT) return 0;
            note_code(first);
            ct.maps[map].values[first]=to-first;
            if (*p==')') p++;
        } else {
            u32 last=first,step=1;
            if (!strncmp(p,"..",2)) {
                p+=strspn(p,".");
                if (!strncmp(p,"(2)",3)) { step=2; p+=3; }
                last=source_char(&p);
            }
            if (last>=UNICODE_COUNT) return 0;
            if (last<first) {
                fprintf(stderr,"%s:%d: to-value <U%04X> of range is smaller than from-value <U%04X>\n",
                        ct.source,line,last,first);
                warning=1;
                continue;
            }
            for (u32 c=first;c<=last;c+=step) {
                note_code(c);
                if (output) word32(&ct.outdigits,c);
                else {
                    ct.mask[c]|=1u<<cls;
                    if (cls==3) word32(&ct.digits,c);
                }
            }
        }
    }
    return 1;
}

static void translit_fields(Buffer *b)
{
    Buffer offsets={0},targets={0};
    Buffer keys={0};
    mark(b,61);
    size_t count_offset=b->n;
    word32(b,0);
    mark(b,62);
    for (u32 c=0;c<UNICODE_COUNT;c++) for (Replacement *r=ct.trans[c];r;r=r->next) {
        word32(b,keys.n/4);
        word32(&keys,c);
        append(&keys,r->suffix.p,r->suffix.n);
        word32(&keys,0);
        word32(&offsets,targets.n/4);
        append(&targets,r->alternatives.p,r->alternatives.n);
    }
    put32(b->p+count_offset,offsets.n/4);
    mark(b,63); append(b,keys.p,keys.n);
    free(keys.p);
    mark(b,64); append(b,offsets.p,offsets.n);
    mark(b,65); append(b,targets.p,targets.n);
    mark(b,66); word32(b,ct.default_missing!=0);
    mark(b,67); if (ct.default_missing) word32(b,ct.default_missing);
    mark(b,68); word32(b,0);
    int changed_case=0;
    for (u32 c=0;c<128;c++)
        if (c+ct.maps[0].values[c]>=128 || c+ct.maps[1].values[c]>=128) changed_case=1;
    mark(b,69); mark(b,70); word32(b,changed_case || ct.outdigits.n);
    int nonascii=changed_case;
    for (int j=128;j<256;j++) {
        u32 c=singles[j];
        if (c>=UNICODE_COUNT) continue;
        for (unsigned k=0;k<2;k++) {
            u32 d=c+ct.maps[k].values[c];
            if (d!=c && repertoire[d].n==1) nonascii=1;
        }
    }
    mark(b,71); word32(b,nonascii);
}

/* The width pages are allocated in charmap traversal order. On growth,
   that order becomes the previous slot order, followed by new entries. */
static u32 next_prime(u32);
static void width_order(void)
{
    size_t n=mapped.n/4;
    if (n<193) return;
    u32 cap=257, *slots=ld_alloc(cap,sizeof(u32));
    u32 *hashes=ld_alloc(UNICODE_COUNT,sizeof(u32));
    for (size_t j=0;j<n;j++) {
        u32 c=get32(mapped.p+4*j);
        char key[10];
        snprintf(key,sizeof(key),"U%08X",c);
        hashes[c]=hash_bytes((const byte *)key,9);
    }
    for (size_t j=0;j<n;) {
        u32 c=get32(mapped.p+4*j), h=hashes[c];
        u32 pos=h%cap,step=1+h%(cap-2);
        while (slots[pos]) pos=(pos+cap-step)%cap;
        slots[pos]=c+1;
        if (++j*4>cap*3) {
            size_t k=0;
            for (u32 i=0;i<cap;i++) if (slots[i]) put32(mapped.p+4*k++,slots[i]-1);
            free(slots);
            cap=next_prime(2*cap);
            slots=ld_alloc(cap,sizeof(u32));
            j=0;
        }
    }
    free(slots);
    free(hashes);
}

static void width_table(Buffer *b)
{
    Sparse tree;
    sparse_init(&tree,7,128,255);
    width_order();
    for (size_t j=0;j<mapped.n;j+=4) {
        u32 c=get32(mapped.p+j);
        if (c && !(ct.mask[c]&64)) continue;
        byte w=repertoire[c].width;
        leaf(&tree,c)[c%128]=!c ? 0 : w ? w-1 : 1;
    }
    emit_sparse(b,&tree);
}

static void emit_class(Buffer *b,unsigned index)
{
    u32 mask=1u<<index;
    for (int k=0;k<8;k++) {
        u32 bits=0;
        for (int j=0;j<32;j++) {
            u32 c=singles[k*32+j];
            if (index<12 && c<UNICODE_COUNT && (ct.mask[c]&mask)) bits|=1u<<j;
        }
        word32(b,bits);
    }
    mark(b,72+index);
    Sparse t;
    sparse_init(&t,9,64,0);
    for (size_t j=0;j<ct.order.n;j+=4) {
        u32 c=get32(ct.order.p+j);
        if (ct.mask[c]&mask) {
            byte *p=leaf(&t,c)+4*((c>>5)&15);
            put32(p,get32(p)|(1u<<(c%32)));
        }
    }
    emit_sparse(b,&t);
}

static void emit_case_map(Buffer *b,unsigned index)
{
    mark(b,72+ct.nclass+index);
    Sparse t;
    sparse_init(&t,7,512,0);
    for (size_t j=0;j<ct.order.n;j+=4) {
        u32 c=get32(ct.order.p+j),v=ct.maps[index].values[c];
        if (v) put32(leaf(&t,c)+4*(c%128),v);
    }
    emit_sparse(b,&t);
}

static void compile_ctype(Buffer *b)
{
    if (!ct.mask) start_ctype();
    for (int c=0;c<128;c++) {
        int upper=c>='A' && c<='Z',lower=c>='a' && c<='z',digit=c>='0' && c<='9';
        if (!ct.maps[0].values[c] && lower) ct.maps[0].values[c]=(u32)-32;
        if (!ct.maps[1].values[c] && upper) ct.maps[1].values[c]=32;
        u32 def=upper | (lower<<1) | (digit<<3) |
            ((digit || (upper && c<='F') || (lower && c<='f'))<<4) |
            ((c==32 || (c>=9 && c<=13))<<5) | ((c==9 || c==32)<<8);
        ct.mask[c]|=def & ~ct.defined;
    }
    for (size_t i=0;i<ct.order.n;i+=4) {
        u32 c=get32(ct.order.p+i);
        u32 *m=ct.mask+c;
        if ((*m&3) && !(ct.defined&4)) *m|=4;
        if (*m&12) *m|=2048;
        if ((*m&(2048|1024)) && !(ct.defined&128)) *m|=128;
        if (((*m&128) || c==32) && !(ct.defined&64)) *m|=64;
    }
    start_category(b,0,72+ct.nclass+ct.nmap);
    size_t width_size=0;
    for (int i=0;i<61;i++) {
        mark(b,i);
        if (i==0 || i==5) {
            for (int j=i==0 ? -128:0;j<256;j++) {
                u32 c=i==5 ? (u32)j : singles[(byte)j];
                u32 m=j==-1 || c>=UNICODE_COUNT ? 0 : ct.mask[c];
                if (i==0) m&=4095;
                if (i==5) { octet(b,m>>24); octet(b,m>>16); }
                octet(b,m>>8); octet(b,m);
            }
        } else if (i==1 || i==3 || i==15 || i==16) {
            u32 *map=ct.maps[i==3 || i==16].values;
            for (int j=i<5?-128:0;j<256;j++) {
                u32 v=(byte)j,c=singles[v];
                if (i>=15) v+=map[v];
                else if (j==-1) v=UINT32_MAX;
                else if (c<UNICODE_COUNT) {
                    u32 d=c+map[c];
                    if (repertoire[d].n==1) v=repertoire[d].mb[0];
                }
                word32(b,v);
            }
        } else if (i==10 || i==11) {
            unsigned n=i==10 ? ct.nclass:ct.nmap;
            for (unsigned j=0;j<n;j++) string_field(b,i==10?ct.classes[j]:ct.maps[j].name);
            octet(b,0); pad(b,4);
        } else if (i==12) {
            size_t start=b->n;
            width_table(b);
            width_size=b->n-start;
        }
        else if (i==13) word32(b,max_bytes);
        else if (i==14) { string_field(b,codeset); pad(b,4); }
        else if (i==17 || i==18) word32(b,i==17?72:72+ct.nclass);
        else if (i==19 || i==30) word32(b,!ct.digits.n && i==19 ? 1:ct.digits.n/40);
        else if (i>=20) {
            if (i>=31 && i<=40 && !ct.digits.n) continue;
            int wide_digit=(i>=31 && i<=40) || i>=51;
            unsigned digit=i>=41 ? (i-41)%10 : (i-20)%11;
            Buffer digits=i>=41 ? ct.outdigits:ct.digits;
            for (size_t j=0;j<(digits.n?digits.n:40);j+=40) {
                u32 c=j+digit*4<digits.n ? get32(digits.p+j+digit*4) : '0'+digit;
                if (wide_digit) word32(b,c);
                else {
                    append(b,repertoire[c].mb,repertoire[c].n);
                    octet(b,0);
                }
            }
            if (i==29 || i==50) pad(b,4);
        }
    }
    translit_fields(b);
    for (unsigned k=0;k<ct.nclass+ct.nmap;k++) {
        size_t start=b->n;
        int is_class=k<ct.nclass;
        if (is_class) emit_class(b,k);
        else emit_case_map(b,k-ct.nclass);
        if (verbose && !quiet)
            fprintf(stderr,"[verbose] LC_CTYPE: table for %s \"%s\": %zu bytes\n",
                    is_class?"class":"map",is_class?ct.classes[k]:ct.maps[k-ct.nclass].name,b->n-start);
    }
    if (verbose && !quiet)
        fprintf(stderr,"[verbose] LC_CTYPE: table for width: %zu bytes\n",width_size);
}
