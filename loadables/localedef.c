/* SPDX-License-Identifier: MIT */
/* localedef: locale category files and the GNU locale archive.
   Layouts determined by comparing localedef(1) output on Debian 13. */
#include <config.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <dirent.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"
#include "md5-digest.h"

static WORD_LIST *arguments;
typedef uint32_t u32;
typedef unsigned char byte;
typedef struct { byte *p; size_t n, cap; } Buffer;
enum { ALL_SLOT = 6, COUNT = 13, LIMIT = 512 * 1024 * 1024 };
static const char *const cats[COUNT] = {
    "LC_CTYPE", "LC_NUMERIC", "LC_TIME", "LC_COLLATE", "LC_MONETARY",
    "LC_MESSAGES", NULL, "LC_PAPER", "LC_NAME", "LC_ADDRESS",
    "LC_TELEPHONE", "LC_MEASUREMENT", "LC_IDENTIFICATION"
};
#define EACH(i) for (int i = 0; i < COUNT; ++i) if (i != ALL_SLOT)
static const char *prefix = "", *aliasfile, *input, *charmap;
static int quiet, verbose, replace_mode, noarchive, force, big, nolinks;
static const char *filename(int i)
{
    return i == 5 ? "LC_MESSAGES/SYS_LC_MESSAGES" : cats[i];
}

static void finish(int code)
{
    fflush(stdout);
    fflush(stderr);
    _exit(code);
}

static void fail(const char *msg)
{
    fprintf(stderr, "%s\n", msg);
    finish(1);
}

static char *join(const char *a, const char *b)
{
    size_t n = strlen(a) + strlen(b) + 1;
    char *s = malloc(n);
    if (!s) fail("out of memory");
    return strcat(strcpy(s, a), b);
}

static void append(Buffer *b, const void *src, size_t n)
{
    if (!n) return;
    if (n > LIMIT - b->n) fail("locale data too large");
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 3 / 2 + 64;
        b->p = realloc(b->p, b->cap);
        if (!b->p) fail("out of memory");
    }
    if (src) memcpy(b->p + b->n, src, n);
    else memset(b->p + b->n, 0, n);
    b->n += n;
}

static void pad(Buffer *b, size_t align)
{
    append(b, NULL, -b->n % align);
}

static u32 order(u32 value)
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
    return big ? value : __builtin_bswap32(value);
#else
    return big ? __builtin_bswap32(value) : value;
#endif
}

static u32 get32(const byte *p)
{
    u32 v;
    memcpy(&v, p, 4);
    return order(v);
}

static void put32(byte *p, u32 v)
{
    v = order(v);
    memcpy(p, &v, 4);
}

static int read_data(int fd, Buffer *data, size_t limit)
{
    byte tmp[16384];
    for (;;) {
        ssize_t n = read(fd, tmp, sizeof(tmp));
        if (n <= 0) return n;
        if ((size_t)n > limit - data->n) { errno = EFBIG; return -1; }
        append(data, tmp, n);
    }
}

static int write_data(int fd, Buffer b)
{
    size_t pos = 0;
    while (pos < b.n) {
        ssize_t n = write(fd, b.p + pos, b.n - pos);
        if (n <= 0) return -1;
        pos += n;
    }
    return 0;
}

/* An archive has four fixed tables followed by aligned category data.
   Use byte offsets throughout so resizing the backing buffer is safe. */
enum { MAGIC = 0xde020109, NAMES = 8, STRINGS = 20, RECORDS = 32, SUMS = 44 };
typedef struct {
    Buffer file;
    u32 names, strings, records, sums;
    u32 nn, ns, nr, nh;
} Archive;
static Archive ar;
#define AT(offset) (ar.file.p + (offset))
static u32 field(u32 off) { return get32(AT(off)); }
static void setfield(u32 off, u32 v) { put32(AT(off), v); }
static int inside(u32 off, size_t len)
{
    return off <= ar.file.n && len <= ar.file.n - off;
}

static u32 hash_bytes(const byte *p, size_t n)
{
    u32 h = n;
    while (n--) h = ((h << 9) | (h >> 23)) + *p++;
    return h ? h : 1;
}

static int valid_archive(void)
{
    if (ar.file.n < 56 || field(0) != MAGIC) return 0;
    const int widths[] = {12, 1, 108, 20};
    size_t end = 56;
    for (int i = 0; i < 4; i++) {
        int k = 8 + i * 12;
        u32 off = field(k), cap = field(k+8);
        if (off < end || cap < 3 || cap > (u32)LIMIT / widths[i] ||
            field(k+4) > cap || !inside(off, cap * widths[i])) return 0;
        end = off + cap * widths[i];
    }
    ar.names = field(NAMES); ar.nn = field(NAMES+8);
    ar.strings = field(STRINGS); ar.ns = field(STRINGS+8);
    ar.records = field(RECORDS); ar.nr = field(RECORDS+8);
    ar.sums = field(SUMS); ar.nh = field(SUMS+8);
    for (u32 i = 0; i < ar.nn; i++) {
        u32 entry = ar.names + 12*i, s = field(entry+4), r = field(entry+8);
        if (!field(entry) && !s && !r) continue;
        if (s < ar.strings || s >= ar.strings + ar.ns ||
            !memchr(AT(s), 0, ar.strings + ar.ns - s)) return 0;
        if (!r) continue;
        if (r < ar.records || (r-ar.records)%108 || (r-ar.records)/108 >= field(RECORDS+4))
            return 0;
        for (int j = 0; j < COUNT; j++) {
            u32 off = field(r+4+8*j), n = field(r+8+8*j);
            if (n && (off < end || !inside(off,n))) return 0;
        }
    }
    return 1;
}

static void empty_archive(void)
{
    const u32 hdr[] = {MAGIC,0,56,0,907,10940,0,7500,18440,0,420,63800,0,2003};
    append(&ar.file, NULL, 103860);
    for (int i = 0; i < 14; i++) setfield(4*i, hdr[i]);
}

static u32 lookup(const char *name, int create)
{
    size_t len = strlen(name);
    u32 h = hash_bytes((const byte *)name,len);
    u32 i = h % ar.nn, step = 1 + h % (ar.nn-2);
    for (u32 tries = 0; tries < ar.nn; tries++, i = (i+step)%ar.nn) {
        u32 e = ar.names + i*12;
        if (!field(e)) {
            if (!create) return 0;
            u32 used = field(STRINGS+4);
            if (len >= ar.ns-used) break;
            memcpy(AT(ar.strings+used),name,len+1);
            setfield(e,h);
            setfield(e+4,ar.strings+used);
            setfield(STRINGS+4,used+len+1);
            setfield(NAMES+4,field(NAMES+4)+1);
            return e;
        }
        if (field(e)==h && !strcmp(name,(char *)AT(field(e+4)))) return e;
    }
    if (create) fail("locale archive is full");
    return 0;
}

/* Deleted names leave their strings, records and checksums behind. Only
   reuse a block if an active record still describes it. */
static int referenced_block(u32 off,size_t size)
{
    for (u32 i=0;i<ar.nn;i++) {
        u32 r=field(ar.names+12*i+8);
        if (!r) continue;
        for (int j=0;j<COUNT;j++)
            if (field(r+4+8*j)==off && field(r+8+8*j)==size) return 1;
    }
    return 0;
}

static u32 store_block(Buffer data)
{
    bos_md5 ctx;
    byte digest[16];
    bos_md5_init(&ctx);
    bos_md5_add(&ctx,data.p,data.n);
    bos_md5_end(&ctx,digest);
    u32 h = hash_bytes(digest,16);
    u32 i = h % ar.nh, step = 1 + h % (ar.nh-2);
    for (u32 t = 0; t < ar.nh; t++, i = (i+step)%ar.nh) {
        u32 e = ar.sums + i*20, off = field(e+16);
        if (!off) {
            pad(&ar.file,16);
            off = ar.file.n;
            append(&ar.file,data.p,data.n);
            memcpy(AT(e),digest,16);
            setfield(e+16,off);
            setfield(SUMS+4,field(SUMS+4)+1);
            return off;
        }
        if (!memcmp(AT(e),digest,16) && inside(off,data.n) &&
            referenced_block(off,data.n) && !memcmp(AT(off),data.p,data.n)) return off;
    }
    fail("locale archive is full");
    return 0;
}

static char *normalize(const char *s)
{
    char *out = join(s,""), *dot = strchr(out,'.');
    if (!dot) return out;
    char *dst = dot+1, *p = dst;
    for (; *p && *p != '@'; p++)
        if (isalnum((byte)*p)) *dst++ = tolower((byte)*p);
    memmove(dst,p,strlen(p)+1);
    return out;
}

static int bind_name(const char *s, u32 r)
{
    u32 e = lookup(s,1);
    if (field(e+8) && !replace_mode) {
        if (!quiet) fprintf(stderr,"locale '%s' already exists\n",s);
        return -1;
    }
    setfield(e+8,r);
    return 0;
}

static int add_locale(const char *raw, Buffer *data)
{
    char *name = normalize(raw);
    u32 used = field(RECORDS+4), r = ar.records + 108*used;
    u32 e = lookup(name,0), old = e ? field(e+8) : 0;
    if (old && replace_mode && field(old)<=1) r=old;
    else if (used == ar.nr) fail("locale archive is full");
    if (bind_name(name,r)) { free(name); return 255; }
    if (r!=old) setfield(RECORDS+4,used+1);
    if (r!=old) memset(AT(r),0,108);
    setfield(r,1);
    /* Small categories share a checksum and an 8 KiB storage unit. */
    Buffer small = {0};
    u32 rel[COUNT] = {0};
    int packed[COUNT] = {0};
    EACH(i) {
        setfield(r+8+8*i,data[i].n);
        if (data[i].n + small.n > 8192)
            setfield(r+4+8*i,store_block(data[i]));
        else {
            packed[i]=1;
            rel[i] = small.n;
            append(&small,data[i].p,data[i].n);
            pad(&small,16);
        }
    }
    if (small.n) {
        u32 base = store_block(small);
        setfield(r+4+8*ALL_SLOT,base);
        setfield(r+8+8*ALL_SLOT,small.n);
        EACH(i) if (packed[i]) setfield(r+4+8*i,base+rel[i]);
        free(small.p);
    }
    if (!strchr(name,'.') && data[0].n >= 68) {
        u32 off = get32(data[0].p+64);
        if (off < data[0].n && memchr(data[0].p+off,0,data[0].n-off)) {
            char *ext = join(".", (char *)data[0].p+off);
            char *mod = strchr(name,'@');
            if (mod) *mod = 0;
            char *tmp = join(name,ext);
            if (mod) *mod = '@';
            char *full = join(tmp,mod ? mod : "");
            char *alias = normalize(full);
            u32 prior=lookup(alias,0);
            if (prior && field(prior+8)==r && replace_mode) setfield(r,0);
            bind_name(alias,r);
            free(ext); free(tmp); free(full); free(alias);
        }
    }
    if (aliasfile) {
        FILE *f = fopen(aliasfile,"r");
        if (!f) {
            fprintf(stderr,"locale alias file `%s' not found: %s\n",aliasfile,strerror(errno));
            free(name);
            return 1;
        }
        char line[4096], a[1024], b[1024];
        while (fgets(line,sizeof(line),f))
            if (sscanf(line,"%1023s%1023s",a,b)==2 && *a!='#') {
                char *target=normalize(b);
                if (!strcmp(target,name)) bind_name(a,r);
                free(target);
            }
        fclose(f);
    }
    free(name);
    return 0;
}

static int cmp_entry(const void *a, const void *b)
{
    return strcmp((char *)AT(field(*(const u32 *)a+4)),(char *)AT(field(*(const u32 *)b+4)));
}

static void list_archive(void)
{
    u32 *entries = calloc(ar.nn,sizeof(u32));
    u32 *refs = calloc(ar.nh,sizeof(u32));
    if (!entries || !refs) fail("out of memory");
    size_t count = 0;
    for (u32 i = 0; i < ar.nn; i++) {
        u32 e = ar.names+12*i, r = field(e+8);
        if (r) {
            entries[count++] = e;
            if (verbose) for (u32 k=0;k<ar.nh;k++) {
                u32 key=field(ar.sums+20*k+16);
                if (!key) continue;
                for (int j=0;j<COUNT;j++) if (field(r+4+8*j)==key) {
                    refs[k]++;
                    break;
                }
            }
        }
    }
    qsort(entries,count,sizeof(u32),cmp_entry);
    for (size_t j = 0; j < count; j++) {
        u32 e = entries[j], r = field(e+8);
        char *name = (char *)AT(field(e+4));
        if (!verbose) { puts(name); continue; }
        u32 base = field(r+4+8*ALL_SLOT), len = field(r+8+8*ALL_SLOT);
        EACH(i) {
            u32 off = field(r+4+i*8), n = field(r+8+i*8);
            int grouped = off >= base && off-base < len;
            u32 key = grouped ? base : off;

            for (u32 k = 0; k < ar.nh; k++) {
                u32 sum = ar.sums+20*k;
                if (field(sum+16)==key) {
                    printf("%6u %7x %3u%c ",n,off,refs[k],grouped?'+':' ');
                    for (int b = 0; b < 16; b++) printf("%02x",AT(sum)[b]);
                    break;
                }
            }
            printf(" %s/%s\n",name,filename(i));
        }
    }
}

static int load_dir(const char *path, Buffer *data)
{
    int dir = open(path,O_DIRECTORY|O_RDONLY);
    if (dir < 0) return 0;
    int ok = 1;
    EACH(i) {
        int fd = openat(dir,filename(i),O_RDONLY|O_NONBLOCK);
        struct stat st;
        if (fd < 0 || fstat(fd,&st) || !S_ISREG(st.st_mode) ||
            read_data(fd,&data[i],32*1024*1024) || !data[i].n) ok = 0;
        if (fd >= 0) close(fd);
        if (!ok) break;
    }
    close(dir);
    return ok;
}

static int add_dir(const char *path)
{
    struct stat st;
    if (!quiet) { printf("Adding %s\n",path); fflush(stdout); }
    if (stat(path,&st))
        fprintf(stderr,"stat of \"%s\" failed: %s: ignored\n",path,strerror(errno));
    else if (!S_ISDIR(st.st_mode))
        fprintf(stderr,"\"%s\" is no directory; ignored\n",path);
    else {
        Buffer data[COUNT] = {{0}};
        int rc = 0;
        if (!load_dir(path,data))
            fprintf(stderr,"incomplete set of locale files in \"%s\"\n",path);
        else {
            const char *base = strrchr(path,'/');
            rc = add_locale(base ? base+1 : path,data);
        }
        EACH(i) free(data[i].p);
        return rc;
    }
    return 0;
}

enum { LIST_AR=300, ADD_AR, DELETE_AR, NO_AR, REPLACE_AR, BIG_END, LITTLE_END,
       PREFIX_OPT, QUIET_OPT, POSIX_OPT, WARN_OPT, NOWARN_OPT, NOLINK_OPT, USAGE_OPT };

static int archive_action(int mode, char **names, int count, Buffer *compiled)
{
    int listing = mode == LIST_AR, explicit_path = listing && count;
    char *dir = join(prefix,"/usr/lib/locale");
    char *path = explicit_path ? names[0] : join(dir,"/locale-archive");
    char *tmp = join(path,".XXXXXX");
    int lockfd = -1;
    if (!listing) {
        lockfd = open(dir,O_RDONLY|O_DIRECTORY);
        if (lockfd >= 0 && flock(lockfd,LOCK_EX)) fail("cannot lock locale archive");
    }
    int fd = open(path,O_RDONLY|O_NONBLOCK);
    if (fd < 0 && errno == ENOENT && !explicit_path) {
        if (listing) return 0;
        empty_archive();
    } else {
        if (fd < 0) {
            fprintf(stderr,"cannot open locale archive \"%s\": %s\n",path,strerror(errno));
            return 1;
        }
        if (read_data(fd,&ar.file,LIMIT)) {
            fprintf(stderr,"cannot read archive header: %s\n",strerror(errno));
            return 1;
        }
        close(fd);
        if (ar.file.n < 56) fail("cannot read archive header");
        if (field(0)!=MAGIC) fail("bad magic value in archive header");
    }
    if (!valid_archive()) fail("invalid locale archive");
    if (listing) { list_archive(); return 0; }
    int rc = 0;
    if (compiled) {
        replace_mode = 1;
        rc = add_locale(names[0],compiled);
    } else for (int i = 0; i < count; i++) {
        if (mode == ADD_AR) rc |= add_dir(names[i]);
        else {
            u32 e = lookup(names[i],0);
            if (e && field(e+8)) setfield(e+8,0);
            else if (!quiet) fprintf(stderr,"locale \"%s\" not in archive\n",names[i]);
        }
    }
    fd = mkstemp(tmp);
    if (fd < 0) {
        fprintf(stderr,"cannot create temporary file: %s: %s\n",tmp,strerror(errno));
        return 1;
    }
    if (write_data(fd,ar.file) || fchmod(fd,0644) || close(fd) || rename(tmp,path)) {
        unlink(tmp);
        fail("cannot write locale archive");
    }
    return rc;
}

/* Category files start with a magic number and a vector of offsets.
   Repeated offsets represent empty fields. */
static const u32 magic[COUNT] = {
    0x20090720,0x20031114,0x20031117,0x20051017,0x20031111,0x20031110,0,
    0x20031112,0x2003111d,0x2003111c,0x2003111f,0x2003111e,0x20031119
};
static const int counts[COUNT] = {86,6,159,19,46,5,0,3,7,13,5,2,16};
static const char *codeset;
static int german;
static int latin1;
static int utf8, warning, errors;
static void word32(Buffer *b, u32 v)
{
    v = order(v);
    append(b,&v,4);
}
static void octet(Buffer *b, byte v) { append(b,&v,1); }
/* Keep locale source strings in UTF-8 for the wide fields. For narrow
   strings try each replacement in the compiled LC_CTYPE repertoire. */
static Buffer *conversion;
static u32 decode(const char **s);
static void encoded_char(Buffer *b, u32 c)
{
    u32 limit=latin1 ? 255 : 127;
    if (c<=limit) { octet(b,c); return; }
    Buffer *t=conversion;
    if (t && t->n>=276) {
        u32 left=0, index=get32(t->p+8+62*4), from=get32(t->p+8+63*4);
        u32 targets=get32(t->p+8+64*4), to=get32(t->p+8+65*4);
        u32 end=get32(t->p+8+66*4);
        if (index<=from && from<=targets && targets<=to && to<=end && end<=t->n &&
            (targets-from)>=2*(from-index) && (to-targets)>=from-index) {
            u32 right=(from-index)/4;
            while (left<right) {
                u32 mid=(left+right)/2;
                u32 key=get32(t->p+from+8*mid);
                if (key>c) right=mid;
                else if (key<c) left=mid+1;
                else {
                    size_t off=to+4ULL*get32(t->p+targets+4*mid);
                    while (off+4<=end && get32(t->p+off)) {
                        size_t first=off;
                        int ok=1;
                        while (off+4<=end && get32(t->p+off)) {
                            if (get32(t->p+off)>limit) ok=0;
                            off+=4;
                        }
                        if (ok) {
                            for (;first<off;first+=4) octet(b,get32(t->p+first));
                            return;
                        }
                        off+=4;
                    }
                    break;
                }
            }
        }
    }
    octet(b,'?');
}
static void string_field(Buffer *b, const char *s)
{
    if (utf8 || !conversion) { append(b,s,strlen(s)+1); return; }
    while (*s) encoded_char(b,decode(&s));
    octet(b,0);
}

static void mark(Buffer *b, int i) { put32(b->p+8+4*i,b->n); }
static void start_category(Buffer *b, int cat, int n)
{
    word32(b,magic[cat]);
    word32(b,n);
    append(b,NULL,4*n);
}

static void trie(Buffer *b, int shift, int present)
{
    int n = 1 << (16-shift);
    word32(b,16);
    word32(b,present);
    word32(b,shift);
    word32(b,n-1);
    word32(b,shift == 9 ? 15 : (1u<<shift)-1);
    if (present) {
        word32(b,24);
        word32(b,24+4*n);
        if (shift==6) word32(b,24+4*n+256);
        append(b,NULL,4*(n-(shift==6?2:1)));
    }
}

/* Four collation passes for the ASCII subset of the international order.
   Control characters precede whitespace, then punctuation, currency,
   digits, lowercase and uppercase. The byte weights exclude NUL. */
static void ascii_collate(Buffer *b)
{
    byte rank[128]={0};
    int next=0;
    for (int c=0;c<32;c++) if (c<9 || c>13) rank[c]=next++;
    rank[127]=next++;
    for (int c=9;c<=13;c++) rank[c]=next++;
    for (int c=32;c<127;c++) if (!isalnum(c) && c!='$') rank[c]=next++;
    rank['$']=next++;
    for (int c='0';c<='9';c++) rank[c]=next++;
    for (int c='a';c<='z';c++) rank[c]=next++;
    for (int c='A';c<='Z';c++) rank[c]=next++;
    Buffer bytes={0}, wide_weights={0};
    u32 mb[256]={0}, wc[128]={0};
    for (int c=0;c<128;c++) {
        int alpha=isalpha(c)!=0;
        int primary=c=='$' ? 2 : isdigit(c) ? c-'0'+3 : alpha ? tolower(c)-'a'+13 : 0;
        int rule=alpha ? 1<<24 : 0;
        mb[c]=rule+bytes.n;
        wc[c]=rule+wide_weights.n/4;
        int weights[]={primary,primary ? 2 : 0,primary ? (isupper(c)?3:2) : 0,rank[c]+2};
        int offsets[]={3,2,0,40};
        for (int k=0;k<4;k++) {
            int w=weights[k];
            word32(&wide_weights,w!=0);
            if (w) word32(&wide_weights,w+offsets[k]);
            if (!c) continue;
            octet(&bytes,w>=128 ? 2 : w!=0);
            if (w>=128) octet(&bytes,194);
            if (w) octet(&bytes,w);
        }
    }
    pad(&bytes,4);
    start_category(b,3,19);
    for (int i=0;i<19;i++) {
        mark(b,i);
        switch (i) {
        case 0: word32(b,4); break;
        case 1: append(b,"\1\2\1\5\1\1\1\5",8); break;
        case 2: for (int c=0;c<256;c++) word32(b,mb[c]); break;
        case 3: append(b,bytes.p,bytes.n); break;
        case 4: case 5: case 11: case 12: word32(b,0); break;
        case 9: case 17:
            trie(b,6,1);
            for (int c=0;c<128;c++) word32(b,i==9 ? wc[c] : rank[c]);
            break;
        case 10: append(b,wide_weights.p,wide_weights.n); break;
        case 13: word32(b,1); break;
        case 14: append(b,NULL,8); break;
        case 16: append(b,rank,128); append(b,NULL,128); break;
        case 18: string_field(b,codeset); break;
        }
    }
}

static void make_collate(Buffer *b, int posix, int simple)
{
    start_category(b,3,19);
    for (int i = 0; i < 19; i++) {
        mark(b,i);
        if (i==0 || i==13) word32(b,posix);
        else if (i==16 && (simple || posix)) {
            for (int c=0;c<256;c++) octet(b,simple || c<128 ? c : 0);
        } else if (i==17 && simple) {
            const int head[] = {8,1,8,0,255,24,28};
            for (int j=0;j<7;j++) word32(b,head[j]);
            for (int c=0;c<256;c++) word32(b,c);
        } else if (i==18 && (simple || posix)) string_field(b,codeset);
        else if (posix) switch (i) {
        case 1: octet(b,1); pad(b,4); break;
        case 2:
            for (int c=0;c<256;c++) word32(b,c==127 ? 253 : c && c<128 ? 2*c-2 : 0);
            break;
        case 3:
            for (int c=3;c<130;c++) {
                octet(b,c<128 ? 1 : 2);
                if (c>=128) octet(b,194);
                octet(b,c);
            }
            break;
        case 4: case 5: case 11: case 12: word32(b,0); break;
        case 9: case 17:
            trie(b,6,1);
            for (int c=0;c<128;c++) word32(b,i==9 ? 2*c : c);
            break;
        case 10:
            for (int c=0;c<128;c++) { word32(b,1); word32(b,c+2); }
            break;
        case 14: append(b,NULL,8); break;
        }
    }
}

static void make_width(Buffer *b, const u32 *classes)
{
    trie(b,7,1);
    octet(b,0);
    for (int c=1;c<128;c++) octet(b,classes[c] & 64 ? 1 : 255);
}

static void make_ctype(Buffer *b, int posix)
{
    u32 classes[256] = {0}, bits[12][8] = {{0}};
    for (int c=0;c<128;c++) {
        int upper = c>='A' && c<='Z', lower = c>='a' && c<='z';
        int digit = c>='0' && c<='9', alnum = upper || lower || digit;
        int print = posix ? (c>=32 && c<127) : alnum || c==32;
        int flags[] = { upper,lower,upper||lower,digit,
            digit||(upper&&c<='F')||(lower&&c<='f'),c==32||(c>=9&&c<=13),
            print,print&&c!=32,c==9||c==32,posix&&(c<32||c==127),
            print&&c!=32&&!alnum,alnum };
        for (int j=0;j<12;j++) if (flags[j]) {
            classes[c] |= 1u<<j;
            bits[j][c/32] |= 1u<<(c%32);
        }
    }
    start_category(b,0,86);
    for (int i=0;i<86;i++) {
        mark(b,i);
        if (i==0 || i==5) {
            append(b,NULL,i==0?256:0);
            for (int c=0;c<256;c++) {
                if (i==5) append(b,NULL,2);
                octet(b,classes[c]>>8); octet(b,classes[c]);
            }
        } else if (i==1 || i==3 || i==15 || i==16) {
            for (int j=i<5?-128:0;j<256;j++) {
                int c = j==-1 ? -1 : (byte)j;
                if ((i==1||i==15) && c>='a'&&c<='z') c-=32;
                if ((i==3||i==16) && c>='A'&&c<='Z') c+=32;
                word32(b,c);
            }
        } else if (i==10) {
            static const char names[]="upper\0lower\0alpha\0digit\0xdigit\0space\0print\0graph\0blank\0cntrl\0punct\0alnum\0";
            append(b,names,sizeof(names)); pad(b,4);
        } else if (i==11) {
            append(b,"toupper\0tolower\0",17); pad(b,4);
        } else if (i==12) make_width(b,classes);
        else if (i==13) word32(b,utf8 ? 6 : 1);
        else if (i==14) { string_field(b,codeset); pad(b,4); }
        else if (i==17 || i==18) word32(b,i==17?72:84);
        else if (i==19 || i==30) word32(b,i==19 || posix);
        else if ((i>=20 && i<30) || (i>=41 && i<51)) {
            octet(b,'0'+(i>=41 ? i-41 : i-20)); octet(b,0);
        } else if ((posix && i>=31 && i<41) || (i>=51 && i<61))
            word32(b,'0'+(i>=51 ? i-51 : i-31));
        else if (i==61 || i==66 || i==68 || i==70 || i==71) word32(b,0);
        else if (i>=72 && i<=83) {
            int k = i-72, present = posix || (k!=9 && k!=10);
            trie(b,9,present);
            if (present) {
                for (int j=0;j<8;j++) word32(b,bits[k][j]);
                append(b,NULL,32);
            }
        } else if (i>=84) {
            trie(b,7,1);
            for (int c=0;c<128;c++) {
                int first = i==84?'a':'A';
                word32(b,c>=first && c<first+26 ? (i==84?-32:32) : 0);
            }
        }
        if (i>=71 && i<83)
            for (int j=0;j<8;j++) word32(b,bits[i-71][j]);
    }
}

static u32 decode(const char **s)
{
    const byte *p = (const byte *)*s;
    u32 c = *p++;
    if (c>=192) {
        int n = c<224 ? 1 : c<240 ? 2 : 3;
        c &= 127>>(n+1);
        while (n-- && (*p&192)==128) c = (c<<6) | (*p++&63);
    }
    *s = (const char *)p;
    return c;
}

static void wide(Buffer *b, const char *s)
{
    while (*s) word32(b,decode(&s));
    word32(b,0);
}

typedef struct {
    int seen;
    const char *copy;
    const char *values[160];
} Section;
static Section sections[COUNT];
static const char *value(int cat, int i, const char *fallback)
{
    const char *v = sections[cat].values[i];
    return v ? v : fallback;
}

static const char *const calendar[] = {
    "Sun","Mon","Tue","Wed","Thu","Fri","Sat",
    "Sunday","Monday","Tuesday","Wednesday","Thursday","Friday","Saturday",
    "Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec",
    "January","February","March","April","May","June","July","August","September",
    "October","November","December","AM","PM","%a %b %e %H:%M:%S %Y","%m/%d/%y",
    "%H:%M:%S","%I:%M:%S %p"
};

static void time_field(Buffer *b, int i, int complete)
{
    const char *date = value(2,108,"%a %b %e %H:%M:%S %Z %Y");
    if (i<44) string_field(b,value(2,i,calendar[i]));
    else if (i==44 || i==51) return;
    else if (i==47 || i==98) append(b,NULL,i==47?100:400);
    else if (i==50) word32(b,0);
    else if (i>=52 && i<=95) {
        int k = i-52;
        wide(b,value(2,k,complete || k==43 ? calendar[k] : ""));
    } else if (i>=96 && i<=100) wide(b,"");
    else if (i==101) { octet(b,7); pad(b,4); }
    else if (i==102) word32(b,19971130);
    else if (i>=103 && i<=106) {
        const int defaults[] = {7,1,2,1};
        octet(b,sections[2].values[i] ? atoi(sections[2].values[i]) : defaults[i-103]);
    } else if (i==108) string_field(b,date);
    else if (i==109) wide(b,date);
    else if (i==110) string_field(b,codeset);
    else if (i>=111) {
        int k = (i-111)%12 + (i<135 ? 26 : 14);
        const char *v = value(2,k,complete ? calendar[k] : "");
        if ((i-111)%24>=12) wide(b,v);
        else string_field(b,v);
    } else string_field(b,value(2,i,""));
}

static void grouping(Buffer *b, const char *s)
{
    if (!s) { octet(b,0); return; }
    int first=1;
    while (*s) {
        char *end;
        long v = strtol(s,&end,10);
        if (v<0 && first) break;
        if (v>=127 || s==end) break;
        octet(b,v<0 ? 127 : !v ? 255 : v);
        first=0;
        if (*end!=';') break;
        s=end+1;
    }
    octet(b,0);
}

static void money_field(Buffer *b, int i, int posix)
{
    const char *v = value(4,i,NULL);
    if (i==15) {
        octet(b,atoi(value(4,9,"1")) ? '-' : '+');
        string_field(b,value(4,1,""));
        return;
    }
    if (i==22 || i==23) v=value(4,i-22,NULL);
    if (i>=24 && i<38) {
        static const int international[]={7,8,9,10,11,12,16,17,18,19,13,14,20,21};
        int k=international[i-24];
        v=value(4,k,k>=16 ? value(4,k-7,NULL) : NULL);
    }
    if (i==4) {
        if (v) grouping(b,v);
        else octet(b,posix ? 0 : 127);
    }
    else if (i<7 || i==15 || i==22 || i==23)
        string_field(b,v ? v : i==2 ? "." : i==15 ? "-" : "");
    else if (i<38) {
        if (!v && i>=16 && i<22) v = value(4,i-7,NULL);
        octet(b,v ? atoi(v) : 255);
    } else if (i<42) word32(b,i%2 ? 99991231 : 10101);
    else if (i==42) { word32(b,1); word32(b,1); }
    else {
        const char *s = value(4,i-41,i==43?".":"");
        word32(b,decode(&s));
    }
}

static void make_category(Buffer *b, int cat)
{
    const char *copy = sections[cat].copy;
    int posix = copy && !strcmp(copy,"POSIX");
    if (cat==0) { make_ctype(b,posix); return; }
    if (cat==3) { make_collate(b,posix,copy && !strcmp(copy,"C")); return; }
    int n = counts[cat];
    start_category(b,cat,n);
    for (int i=0;i<n;i++) {
        if ((cat==1 && i==3) || (cat==2 && (i==50||i==109||i==123||i==147)) ||
            (cat==4 && i==38) || (cat==9 && i==6)) pad(b,4);
        mark(b,i);
        if (cat==2) { time_field(b,i,posix); continue; }
        if (i==n-1) { string_field(b,codeset); continue; }
        const char *v = value(cat,i,NULL), *def = "";
        switch (cat) {
        case 1:
            if (i==2) { grouping(b,v); continue; }
            if (i>=3) {
                const char *s = value(cat,i-3,i==3?".":"");
                word32(b,decode(&s)); continue;
            }
            if (!i) def = ".";
            break;
        case 4: money_field(b,i,posix); continue;
        case 5:
            def = !i ? "^[yY]" : i==1 ? "^[nN]" : !posix ? "" : i==2 ? "Yes" : "No";
            break;
        case 7: word32(b,v ? atoi(v) : i ? 210 : 297); continue;
        case 8: if (!i) def = "%p%t%g%t%m%t%f"; break;
        case 9:
            if (!i) def = "%a%N%f%N%d%N%b%N%s %h %e %r%N%C-%z %T%N%c%N";
            if (i==3) def = "  ";
            if (i==4) def = "   ";
            if (i==6) { word32(b,v ? atoi(v) : 0); continue; }
            break;
        case 10: if (!i) def = "+%c %a%t%l"; break;
        case 11: octet(b,v ? atoi(v) : 1); continue;
        case 12:
            if (i==14) {
                EACH(j) string_field(b,value(12,20+j,""));
                continue;
            }
            break;
        }
        string_field(b,v ? v : def);
    }
}

/* Reuse installed compiled Unicode data, including the weight and
   transliteration tables. These are data files, never executable helpers. */
static Buffer c_data[COUNT], us_data[COUNT];
static int installed_us(void)
{
    int fd = open("/usr/lib/locale/locale-archive",O_RDONLY);
    if (fd < 0) return 0;
    int saved = big, ok = 0;
    big = 0;
    if (!read_data(fd,&ar.file,LIMIT) && valid_archive()) {
        u32 e = lookup("en_US.utf8",0);
        if (e && field(e+8)) {
            u32 r = field(e+8);
            EACH(i) append(&us_data[i],AT(field(r+4+8*i)),field(r+8+8*i));
            ok = 1;
        }
    }
    free(ar.file.p);
    memset(&ar,0,sizeof(ar));
    close(fd);
    big = saved;
    return ok;
}

static u32 little(const byte *p)
{
    return (u32)p[0] | ((u32)p[1]<<8) | ((u32)p[2]<<16) | ((u32)p[3]<<24);
}

/* Project Unicode weights onto the Latin-1 repertoire. The two L + middle
   dot contractions survive. Each pass uses the ranks of the retained
   weights, in reverse pass order for wide characters. */
typedef struct {
    u32 weight[4][8], n[4], rule;
} Element;

static int weight_cmp(const void *a,const void *b)
{
    u32 x=*(const u32 *)a, y=*(const u32 *)b;
    return (x>y)-(x<y);
}

static int latin_collate(Buffer *b, Buffer src)
{
    if (src.n<84 || little(src.p+4)!=19) return 0;
    u32 offsets[20];
    for (int i=0;i<20;i++) {
        offsets[i]=i==19 ? src.n : little(src.p+8+4*i);
        if (offsets[i]>src.n || (i && offsets[i]<offsets[i-1])) return 0;
    }
    const byte *table=src.p+offsets[9], *weights=src.p+offsets[10], *extra=src.p+offsets[11];
    u32 nt=offsets[10]-offsets[9], nw=(offsets[11]-offsets[10])/4, ne=(offsets[12]-offsets[11])/4;
    if (nt<24 || little(table+20)>nt-16) return 0;
    Element *els=calloc(258,sizeof(Element));
    u32 ranks[4][2064], count[4]={0}, base[4];
    if (!els) fail("out of memory");
    for (int i=0;i<258;i++) {
        int c=i<256 ? i : i==256 ? 'l' : 'L';
        u32 block=little(table+little(table+20)+4*(c/64));
        if (nt<256 || block>nt-256) return 0;
        u32 index=little(table+block+4*(c%64));
        if (index>>31) {
            u32 k=-index;
            while (1) {
                if (k+1>=ne) return 0;
                u32 n=little(extra+4*k+4);
                if (n>ne-k-2) return 0;
                if (!n || (i>=256 && n==1 && little(extra+4*k+8)==183)) break;
                k+=n+2;
            }
            index=little(extra+4*k);
        }
        els[i].rule=index&0xff000000;
        u32 pos=index&0xffffff;
        for (int k=0;k<4;k++) {
            if (pos>=nw) return 0;
            u32 n=els[i].n[k]=little(weights+4*pos++);
            if (n>8 || n>nw-pos) return 0;
            for (u32 j=0;j<n;j++) {
                u32 w=little(weights+4*pos++);
                ranks[k][count[k]++]=w;
                els[i].weight[k][j]=w;
            }
        }
    }
    for (int k=0;k<4;k++) {
        qsort(ranks[k],count[k],4,weight_cmp);
        u32 n=0;
        for (u32 j=0;j<count[k];j++)
            if (!n || ranks[k][n-1]!=ranks[k][j]) ranks[k][n++]=ranks[k][j];
        count[k]=n;
    }
    base[2]=2; base[1]=base[2]+count[2]; base[0]=base[1]+count[1]; base[3]=base[0]+count[0];
    Buffer fields[19]={{0}};
    word32(fields,4);
    append(fields+1,"\1\2\1\5\1\1\1\5",8);
    word32(fields+4,0); word32(fields+5,0);
    word32(fields+11,0); word32(fields+12,0);
    u32 seq[258];
    for (int i=0;i<258;i++) {
        if (!els[i].n[3]) return 0;
        for (int k=0;k<4;k++) for (u32 j=0;j<els[i].n[k];j++) {
            u32 *w=&els[i].weight[k][j];
            u32 *r=bsearch(w,ranks[k],count[k],4,weight_cmp);
            if (!r) return 0;
            *w=r-ranks[k];
        }
        seq[i]=els[i].weight[3][0];
    }
    for (int pass=0;pass<2;pass++) {
        Buffer *idx=fields+(pass?9:2), *data=fields+(pass?10:3), *ex=fields+(pass?11:4);
        if (pass) {
            trie(idx,6,1);
            put32(idx->p+32,4632);
            put32(idx->p+36,4888);
        }
        for (int c=0;c<256;c++) {
            int pair=c=='L'||c=='l';
            if (pair) word32(idx,-(ex->n/(pass?4:1)));
            for (int p=pair;p>=0;p--) {
                int i=p ? (c=='L'?257:256) : c;
                Element *e=els+i;
                word32(pair?ex:idx,e->rule+data->n/(pass?4:1));
                if (pair) {
                    if (pass) { word32(ex,p); if (p) word32(ex,183); }
                    else { octet(ex,p); if (p) octet(ex,183); pad(ex,4); }
                }
                if (!pass && !i) continue;
                for (int k=0;k<4;k++) {
                    size_t len=data->n;
                    if (pass) word32(data,e->n[k]);
                    else octet(data,0);
                    for (u32 j=0;j<e->n[k];j++) {
                        u32 w=e->weight[k][j];
                        if (pass) word32(data,w+base[k]);
                        else {
                            w+=2;
                            if (w>=128) { octet(data,192|(w>>6)); w=128|(w&63); }
                            octet(data,w);
                        }
                    }
                    if (!pass) data->p[len]=data->n-len-1;
                }
            }
        }
        pad(data,4);
    }
    word32(fields+13,5);
    append(fields+14,NULL,40);
    for (int j=0;j<2;j++) {
        Buffer *names=fields+15;
        u32 hash=j ? 0x5ef7de47 : 0x5effde47;
        put32(fields[14].p+8*(hash%5),hash);
        put32(fields[14].p+8*(hash%5)+4,names->n);
        octet(names,10); append(names,j?"U004C_00B7":"U006C_00B7",10);
        octet(names,2); octet(names,j?'L':'l'); octet(names,183); pad(names,4);
        word32(names,0); word32(names,2); word32(names,j?'L':'l');
        word32(names,183); word32(names,seq[256+j]);
    }
    trie(fields+17,6,1);
    put32(fields[17].p+32,4632); put32(fields[17].p+36,4888);
    for (int c=0;c<256;c++) {
        octet(fields+16,seq[c]-(seq[c]>seq[256])-(seq[c]>seq[257]));
        word32(fields+17,seq[c]);
    }
    string_field(fields+18,codeset);
    start_category(b,3,19);
    for (int i=0;i<19;i++) {
        mark(b,i);
        append(b,fields[i].p,fields[i].n);
        free(fields[i].p);
    }
    return 1;
}

static void copy_numbers(Buffer *b, const byte *s, size_t n)
{
    for (size_t j=0;j+4<=n;j+=4) word32(b,little(s+j));
}

static int numeric_field(int cat, int i)
{
    switch (cat) {
    case 0: return i==1 || i==3 || i==13 || (i>=15 && i<=19) ||
                   (i>=30 && i<=40) || i>=51;
    case 1: return i==3 || i==4;
    case 2: return (i>=50 && i<=100) || i==102 || i==109 || (i>=123&&i<135) || i>=147;
    case 3: return i!=16 && i!=18 && i!=1 && i!=3;
    case 4: return i>=38 && i<45;
    case 7: return i<2;
    case 9: return i==6;
    default: return 0;
    }
}

/* A quoted transliteration alternative must be encodable in the target
   charmap. A single symbolic code point can be kept as a wide character. */
static byte *quoted_targets(void)
{
    byte *flags=calloc(0x110000,1);
    if (!flags) fail("out of memory");
    DIR *dir=opendir("/usr/share/i18n/locales");
    if (!dir) return flags;
    struct dirent *ent;
    while ((ent=readdir(dir))) {
        if (strncmp(ent->d_name,"translit_",9)) continue;
        int fd=openat(dirfd(dir),ent->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
        if (fd<0) continue;
        FILE *f=fdopen(fd,"r");
        if (!f) { close(fd); continue; }
        char line[4096];
        while (fgets(line,sizeof(line),f)) {
            unsigned c;
            int pos=0;
            if (sscanf(line," <U%x> %n",&c,&pos)!=1 || !pos || c>=0x110000) continue;
            char *p=line+pos;
            byte quoted=0;
            for (int j=0;j<8;j++) {
                p+=strspn(p," \t");
                if (*p=='"') quoted|=1<<j;
                p=strchr(p,';');
                if (!p) break;
                p++;
            }
            flags[c]=quoted;
        }
        fclose(f);
    }
    closedir(dir);
    return flags;
}

static int transliterations(Buffer *dest, Buffer src)
{
    u32 from=little(src.p+8+4*63), index=little(src.p+8+4*64);
    u32 to=little(src.p+8+4*65), end=little(src.p+8+4*66);
    if (from>index || index>to || to>end || end>src.n ||
        (to-index)%4 || (end-to)%4 || (to-index)*2>index-from) return 0;
    Buffer targets={0};
    byte *quoted=utf8 ? NULL : quoted_targets();
    for (u32 j=index;j<to;j+=4) {
        u32 code=little(src.p+from+(j-index)*2);
        u32 start=little(src.p+j), stop=j+4==to ? (end-to)/4 : little(src.p+j+4);
        if (stop<start || stop>(end-to)/4) return 0;
        word32(dest,targets.n/4);
        if (german && (code==196 || code==197 || code==214 || code==220 ||
                       code==228 || code==229 || code==246 || code==252)) {
            u32 base=code&~32u;
            int lower=code&32, ring=base==197;
            int first=(base==220 ? 'U' : base==214 ? 'O' : 'A')+lower;
            if (utf8) { word32(&targets,first); word32(&targets,ring?778:776); word32(&targets,0); }
            word32(&targets,first); word32(&targets,(ring?'A':'E')+lower);
            word32(&targets,0); word32(&targets,0);
            continue;
        }
        if (german && code>=8220 && code<=8223) {
            word32(&targets,code==8220||code==8223 ? 171:187);
            word32(&targets,0);
        }
        const byte *base=src.p+to;
        if (quoted && code<0x110000 && quoted[code]) {
            u32 x=start, mask=quoted[code];
            while (x<stop) {
                int ok=1;
                u32 k=x;
                while (k<stop && little(base+4*k)) {
                    if ((mask&1) && little(base+4*k)>(latin1 ? 255 : 127)) ok=0;
                    k++;
                }
                if (k<stop) k++;
                if (ok) copy_numbers(&targets,base+4*x,(k-x)*4);
                x=k;
                mask>>=1;
            }
        } else copy_numbers(&targets,base+4*start,(stop-start)*4);
    }
    mark(dest,65);
    append(dest,targets.p,targets.n);
    free(targets.p);
    free(quoted);
    return 1;
}

static int import_category(Buffer *dest, Buffer src, int cat)
{
    if (src.n<8 || little(src.p)!=magic[cat]) return 0;
    u32 n = little(src.p+4);
    if (n<2 || n>256 || src.n<8+4*n) return 0;
    if (utf8 && !big && (cat || !german)) { append(dest,src.p,src.n); return 1; }
    if (latin1 && cat==3 && n==19 && src.n>2000) return latin_collate(dest,src);
    start_category(dest,cat,n);
    const byte *classes=NULL;
    if (latin1 && !cat && n>5) {
        u32 offset=little(src.p+8+5*4);
        if (offset+1024ULL>src.n) return 0;
        classes=src.p+offset;
    }
    for (u32 i=0;i<n;i++) {
        u32 x=little(src.p+8+4*i), y=i+1==n ? src.n : little(src.p+12+4*i);
        if (x>y || y>src.n) return 0;
        const byte *s = src.p+x;
        size_t len = y-x;
        if (cat==2 && (i==123 || i==147)) pad(dest,4);
        mark(dest,i);
        if (classes && !i) {
            for (int c=-128;c<256;c++)
                if (c==-1) append(dest,NULL,2);
                else append(dest,classes+4*(byte)c+2,2);
        } else if (classes && (i==1 || i==3)) {
            for (int c=-128;c<256;c++) {
                int v=(byte)c;
                if (i==1 && ((v>='a' && v<='z') || (v>=224 && v!=247 && v!=255))) v-=32;
                if (i==3 && ((v>='A' && v<='Z') || (v>=192 && v<223 && v!=215))) v+=32;
                word32(dest,c==-1 ? -1 : v);
            }
        } else if (classes && i>=71 && i<=82 && len>=32) {
            if (i==71) word32(dest,1);
            else copy_numbers(dest,s,len-32);
            for (int k=0;k<8;k++) {
                u32 bits=0;
                for (int j=0;j<32;j++) {
                    const byte *p=classes+4*(32*k+j);
                    if (((p[2]<<8)|p[3]) & (1<<(i-71))) bits|=1u<<j;
                }
                word32(dest,bits);
            }
        } else if (cat==0 && i==64 && n>66 && (german || !utf8)) {
            if (!transliterations(dest,src)) return 0;
            i++;
        } else if (!utf8 && ((cat==0 && i==14) || (cat==2 && i==110) ||
                      (cat!=0 && cat!=2 && i==n-1))) {
            string_field(dest,codeset);
            if (!cat) pad(dest,4);
        } else if (!cat && i==12) {
            if (!utf8) {
                u32 cl[128] = {0};
                for (int j=32;j<127;j++) cl[j]=64;
                size_t before=dest->n;
                make_width(dest,cl);
                if (latin1) {
                    put32(dest->p+before+28,2200);
                    for (int c=128;c<256;c++) octet(dest,c<160 ? 255 : 1);
                }
            } else {
                /* The last level of the width trie stores bytes. */
                if (len<24) return 0;
                size_t table = 20+4ULL*little(s+4);
                if (table>len) return 0;
                size_t end = table;
                for (size_t j=20;j<table;j+=4) {
                    size_t off = little(s+j);
                    if (off && off+2048>end) end=off+2048;
                }
                if (end>len) return 0;
                copy_numbers(dest,s,end);
                append(dest,s+end,len-end);
            }
        } else if (!cat && !utf8 && i==13) word32(dest,1);
        else if (cat==3 && (i==4 || i==15)) {
            size_t k=0;
            if (i==4 && len>=4) { word32(dest,0); k=4; }
            while (k<len) {
                size_t start=k;
                if (i==4) {
                    if (len-k<5) return 0;
                    u32 weight=little(s+k);
                    word32(dest,weight);
                    k+=4;
                    start=k;
                    k+=1+s[k]*(weight>>31 ? 2 : 1);
                } else {
                    k+=1+s[k];
                    if (k>=len) return 0;
                    k+=1+s[k];
                }
                k=(k+3)&~(size_t)3;
                if (k>len) return 0;
                append(dest,s+start,k-start);
                if (i==15) {
                    if (len-k<8) return 0;
                    size_t size=12+4ULL*little(s+k+4);
                    if (size>len-k) return 0;
                    copy_numbers(dest,s+k,size);
                    k+=size;
                }
            }
        } else if (numeric_field(cat,i)) copy_numbers(dest,s,len);
        else append(dest,s,len);
    }
    return 1;
}

static const char *find_source(const char *name, const char *kind)
{
    if (!access(name,R_OK)) return name;
    if (*name=='/') return NULL;
    const char *path = getenv("I18NPATH");
    char *paths = join(path ? path : "",":/usr/share/i18n");
    char *rest = paths, *dir;
    while ((dir=strsep(&rest,":"))) if (*dir) {
        char *base = join(dir,"/");
        for (int i=0;i<2;i++) {
            char *p = i ? base : join(base,kind);
            char *f = join(p,name);
            if (!i) free(p);
            if (!access(f,R_OK)) { free(base); free(paths); return f; }
            free(f);
        }
        free(base);
    }
    free(paths);
    return NULL;
}

static void missing_source(const char *name, int err)
{
    fprintf(stderr,"[error] cannot open locale definition file `%s'%s%s\n",
            name ? name : "(null)",err ? ": " : "",err ? strerror(err) : "");
    finish(4);
}

static const char *const keys[COUNT][48] = {
    [1]={"decimal_point","thousands_sep","grouping"},
    [2]={"abday",[7]="day",[14]="abmon",[26]="mon",[38]="am_pm",
         [40]="d_t_fmt","d_fmt","t_fmt","t_fmt_ampm","era","era_year","era_d_fmt","alt_digits"},
    [4]={"int_curr_symbol","currency_symbol","mon_decimal_point","mon_thousands_sep",
         "mon_grouping","positive_sign","negative_sign","int_frac_digits","frac_digits",
         "p_cs_precedes","p_sep_by_space","n_cs_precedes","n_sep_by_space",
         "p_sign_posn","n_sign_posn","crncystr","int_p_cs_precedes","int_p_sep_by_space",
         "int_n_cs_precedes","int_n_sep_by_space","int_p_sign_posn","int_n_sign_posn"},
    [5]={"yesexpr","noexpr","yesstr","nostr"},
    [7]={"height","width"},
    [8]={"name_fmt","name_gen","name_mr","name_mrs","name_miss","name_ms"},
    [9]={"postal_fmt","country_name","country_post","country_ab2","country_ab3",
         "country_car","country_num","country_isbn","lang_name","lang_ab","lang_term","lang_lib"},
    [10]={"tel_int_fmt","tel_dom_fmt","int_select","int_prefix"},
    [11]={"measurement"},
    [12]={"title","source","address","contact","email","tel","fax","language",
          "territory","audience","application","abbreviation","revision","date","category"}
};

static int category(const char *s)
{
    EACH(i) if (!strcmp(cats[i],s)) return i;
    return -1;
}

static char *skip_space(char *p)
{
    while (isspace((byte)*p)) p++;
    return p;
}

static char *parse_value(char **cursor, char escape)
{
    char *s = skip_space(*cursor);
    if (*s!='"') { *cursor = s+strlen(s); return s; }
    char *out = ++s, *dst = out;
    while (*s && *s!='"') {
        if (*s==escape && s[1]) s++;
        else if (*s=='<' && s[1]=='U' && isxdigit((byte)s[2])) {
            char *end;
            unsigned long c = strtoul(s+2,&end,16);
            if (*end=='>' && c<=0x10ffff) {
                s=end+1;
                if (c>=128) {
                    if (c>=65536) *dst++=240|(c>>18);
                    if (c>=2048) *dst++=(c>=65536?128:224)|((c>>12)&63);
                    *dst++=(c>=2048?128:192)|((c>>6)&63);
                    c=128|(c&63);
                }
                *dst++=c;
                continue;
            }
        }
        *dst++=*s++;
    }
    *cursor = *s ? s+1 : s;
    *dst=0;
    return out;
}

static void parse_source(char *text, const char *file, int only, int depth)
{
    static size_t parsed;
    parsed+=strlen(text)+1;
    if (parsed>32*1024*1024) fail("locale data too large");
    if (depth>12) fail("circular locale definition");
    int section=-1, line=0;
    int system_data=!strncmp(file,"/usr/share/i18n/",16);
    char comment='#', escape='\\', *p;
    while ((p=strsep(&text,"\n"))) {
        if (!*p && !text) break;
        line++;
        size_t length=strlen(p);
        while (text && length && p[length-1]==escape) {
            p[length-1]=' ';
            p[length]=' ';
            char *next=strsep(&text,"\n");
            line++;
            length+=strlen(next)+1;
        }
        p=skip_space(p);
        if (!*p || *p==comment) continue;
        char *key = strsep(&p," \t\r");
        if (!p) p=key+strlen(key);
        p=skip_space(p);
        if (!strcmp(key,"comment_char")) { if (*p) comment=*p; continue; }
        if (!strcmp(key,"escape_char")) { if (*p) escape=*p; continue; }
        if (section<0) {
            section=category(key);
            if (section>=0) {
                if (only<0 || only==section) sections[section].seen=1;
            } else if (only<0 && !system_data) {
                fprintf(stderr,"%s:%d: syntax error: not inside a locale definition section\n",file,line);
                warning=1;
            }
            continue;
        }
        if (!strcmp(key,"END")) { section=-1; continue; }
        if (only>=0 && section!=only) continue;
        Section *sec=&sections[section];
        if (system_data && section==3) {
            sec->copy="en_US";
            continue;
        }
        if (system_data && section==0) {
            if (strstr(file,"/de_")) german=1;
            sec->copy="C";
            continue;
        }
        if (!strcmp(key,"copy")) {
            const char *name=parse_value(&p,escape);
            if (!strcmp(name,"POSIX") || !strcmp(name,"C") || !strcmp(name,"en_US"))
                sec->copy=name;
            else {
                const char *path=find_source(name,"locales/");
                int fd=path ? open(path,O_RDONLY) : -1;
                Buffer src={0};
                if (fd<0 || read_data(fd,&src,4*1024*1024)) missing_source(name,ENOENT);
                close(fd);
                append(&src,NULL,1);
                parse_source((char *)src.p,path,section,depth+1);
            }
            continue;
        }
        int k=-1;
        for (int i=0;i<48;i++) if (keys[section][i] && !strcmp(keys[section][i],key)) k=i;
        if (section==2) {
            if (!strcmp(key,"date_fmt")) k=108;
            if (!strcmp(key,"first_weekday")) k=104;
            if (!strcmp(key,"first_workday")) k=105;
            if (!strcmp(key,"cal_direction")) k=106;
        }
        if (section==2 && !strcmp(key,"week")) {
            char *q=strrchr(p,';');
            if (q) sec->values[103]=q+1;
            continue;
        }
        if (k<0 || !*p) {
            if (system_data) continue;
            if (section!=0 && section!=3 && !quiet)
                fprintf(stderr,"%s:%d: %s: syntax error\n",file,line,cats[section]);
            warning=1;
            continue;
        }
        int n = section!=2 ? 1 : k==0 || k==7 ? 7 : k==14 || k==26 ? 12 : k==38 ? 2 : 1;
        for (int j=0;j<n;j++) {
            char *v=parse_value(&p,escape);
            if (section==1 && k==2 && strtol(v,NULL,10)>=127) {
                fprintf(stderr,"%s:%d: LC_NUMERIC: values for field `grouping' must be smaller than 127\n",file,line);
                warning=1;
            }
            if (section==12 && k==14) {
                char *q=strstr(p,"LC_");
                if (q) {
                    q[strcspn(q," \t\r")]=0;
                    int idx=category(q);
                    if (idx>=0) sec->values[20+idx]=v;
                }
            } else if (section==1 && k<2 && *v) {
                const char *q=v;
                decode(&q);
                if (*q) {
                    if (!quiet) fprintf(stderr,"%s:%d: LC_NUMERIC: value for field `%s' must be a single character\n",file,line,key);
                } else sec->values[k]=v;
            } else sec->values[k+j]=v;
            p=skip_space(p);
            if (*p!=';') break;
            p++;
        }
    }
    if (section>=0 && !system_data) {
        fprintf(stderr,"%s:%d: %s: premature end of file\n",file,line,cats[section]);
        warning=1;
    }
}

static int warn_ascii=1, warn_currency=1;
static void check_currency(const char *s)
{
    if (!s || !*s) return;
    if (strlen(s)!=4) {
        if (!quiet) fprintf(stderr,"[error] LC_MONETARY: value of field `int_curr_symbol' has wrong length\n");
        errors=1;
        return;
    }
    if (!warn_currency) return;
    static const char symbols[] =
        "AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BZD "
        "CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP "
        "GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW "
        "KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN "
        "NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK "
        "SGD SHP SLE SLL SOS SRD SSP STN SYP SZL THB TJS TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS "
        "VES VND VUV WST XAF XCD XOF XPF YER ZAR ZMW ZWL ";
    for (size_t i=0;i+3<sizeof(symbols);i+=4)
        if (!memcmp(symbols+i,s,3)) return;
    if (!quiet) fprintf(stderr,"[warning] LC_MONETARY: value of field `int_curr_symbol' does not correspond to a valid name in ISO 4217 [--no-warnings=intcurrsym]\n");
    warning=1;
}

static void check_sections(void)
{
    EACH(i) {
        if (!sections[i].seen) {
            if (!quiet) fprintf(stderr,"[warning] No definition for %s category found\n",cats[i]);
            warning=1;
            continue;
        }
        if (sections[i].copy) continue;
        if (i==4) check_currency(sections[4].values[0]);
        if (i==2 || i==4) {
            int limit=i==2?43:15;
            for (int k=0;k<limit;k++) if (keys[i][k] && !sections[i].values[k]) {
                if (!quiet) fprintf(stderr,"[%s] %s: field `%s' not defined%s\n",
                    i==2?"error":"warning",cats[i],keys[i][k],
                    i==4 && (k==2 || k==3) ? ", using defaults" : "");
                if (i==2) errors=1;
                else warning=1;
            }
        }
        int required = i==1 ? 5 : i==5 || i==7 ? 3 : i==8 || i==9 || i==10 || i==11 ? 1 : 0;
        for (int j=0;j<3;j++) if ((required & (1<<j)) && !sections[i].values[j]) {
            if (!quiet) fprintf(stderr,"[error] %s: field `%s' %s\n",cats[i],keys[i][j],
                                i==5 ? "undefined" : "not defined");
            errors=1;
        }
        if (i==1 && !*value(1,0,".")) {
            if (!quiet) fprintf(stderr,"[error] LC_NUMERIC: value for field `decimal_point' must not be an empty string\n");
            errors=1;
        }
    }
}

static void read_source(void)
{
    int from_stdin = !input || !strcmp(input,"-");
    const char *path = from_stdin ? "<stdin>" : find_source(input,"locales/");
    if (!path) missing_source(input,ENOENT);
    if (!from_stdin && !strncmp(path,"/usr/share/i18n/locales/",24)) {
        const char *base = strrchr(path,'/')+1;
        int posix = !strcmp(base,"POSIX");
        if (posix || !strcmp(base,"C") || (!strcmp(base,"en_US") && utf8)) {
            EACH(i) if (!posix || i<6) {
                sections[i].seen=1;
                sections[i].copy=base;
            }
            return;
        }
    }
    int fd = from_stdin ? 0 : open(path,O_RDONLY);
    Buffer src={0};
    if (fd<0 || read_data(fd,&src,8*1024*1024)) missing_source(input,errno);
    if (!src.n) missing_source(input,input && input[0]!='/' ? ENOENT : 0);
    if (fd) close(fd);
    append(&src,NULL,1);
    parse_source((char *)src.p,path,-1,0);
}


static void warning_options(const char *list, int enable)
{
    char *tmp=join(list,""), *tail=tmp, *part;
    while ((part=strsep(&tail,","))) {
        if (!strcmp(part,"ascii")) warn_ascii=enable;
        if (!strcmp(part,"intcurrsym")) warn_currency=enable;
    }
    free(tmp);
}

static int read_charmap(const char *path)
{
    int fd=open(path,O_RDONLY);
    Buffer raw={0};
    if (fd<0) return 0;
    int rc=read_data(fd,&raw,16*1024*1024);
    close(fd);
    if (rc || !raw.n) return 0;
    append(&raw,NULL,1);
    char *rest=(char *)raw.p, *line;
    int lineno=0, started=0, ended=0;
    byte ascii[128]={0};
    while ((line=strsep(&rest,"\n"))) {
        char *s=skip_space(line);
        lineno++;
        if (!*s || *s=='#' || *s=='%') continue;
        if (!strcmp(s,"CHARMAP")) { started=1; continue; }
        if (!strncmp(s,"END CHARMAP",11)) { ended=1; break; }
        if (!started) {
            if (!strncmp(s,"<code_set_name>",15)) {
                char *q=s+15;
                codeset=join(parse_value(&q,'\\'),"");
            } else if (*s!='<') {
                fprintf(stderr,"%s:%d: syntax error in prolog: invalid definition\n",path,lineno);
                warning=1;
            }
            continue;
        }
        unsigned first,last,v;
        int off=0;
        if (sscanf(s,"<U%x>...<U%x>%n",&first,&last,&off)==2 && off) {
            fprintf(stderr,"%s:%d: <U%08X> and <U%08X> are invalid names for range\n",
                    path,lineno,first,last);
            warning=1;
            continue;
        }
        if (sscanf(s,"<U%x>..<U%x>%n",&first,&last,&off)!=2 || !off) {
            off=0;
            if (sscanf(s,"<U%x>%n",&first,&off)!=1 || !off) continue;
            last=first;
        }
        s=skip_space(s+off);
        if ((*s=='/' || *s=='\\') && sscanf(s+1,"x%x",&v)==1 && v==first)
            for (unsigned j=first;j<128 && j<=last;j++) ascii[j]=1;
    }
    free(raw.p);
    if (!ended) {
        if (!quiet) fprintf(stderr,"[error] %s: premature end of file\n",path);
        errors=1;
    }
    if (warn_ascii && memchr(ascii,0,sizeof(ascii))) {
        if (!quiet) fprintf(stderr,"[warning] character map `%s' is not ASCII compatible, locale not ISO C compliant [--no-warnings=ascii]\n",codeset);
        warning=1;
    }
    return 1;
}

static void choose_map(void)
{
    codeset = charmap ? charmap : "ANSI_X3.4-1968";
    if (charmap && strcmp(charmap,"UTF-8") && strcmp(charmap,"ANSI_X3.4-1968")) {
        const char *file = find_source(charmap,"charmaps/");
        char *gz = join(charmap,".gz");
        if (file ? !read_charmap(file) : !find_source(gz,"charmaps/")) {
            if (!quiet) fprintf(stderr,"[error] character map file `%s' not found%s\n",charmap,
                                file && *charmap=='/' ? "" : ": No such file or directory");
            errors=1;
            codeset="ANSI_X3.4-1968";
        }
        free(gz);
    }
    utf8=!strcmp(codeset,"UTF-8");
    latin1=!strcmp(codeset,"ISO-8859-1");
}

/* Reuse identical regular files from sibling locale directories. Compare
   the open file and check the new link against its inode before publishing. */
static int link_sibling(const char *path, int cat, Buffer data, const char *tmp)
{
    char *parent=join(path,"");
    size_t len=strlen(parent);
    while (len>1 && parent[len-1]=='/') parent[--len]=0;
    char *slash=strrchr(parent,'/');
    if (!slash) { free(parent); return 0; }
    const char *self=slash+1;
    *slash=0;
    DIR *dir=opendir(*parent ? parent : "/");
    if (!dir) { free(parent); return 0; }
    struct dirent *ent;
    int linked=0;
    while (!linked && (ent=readdir(dir))) {
        if (ent->d_name[0]=='.' || !strcmp(self,ent->d_name)) continue;
        int base=openat(dirfd(dir),ent->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
        if (base<0) continue;
        if (cat==5) {
            int msg=openat(base,"LC_MESSAGES",O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
            close(base);
            base=msg;
            if (base<0) continue;
        }
        const char *leaf=cat==5 ? "SYS_LC_MESSAGES" : filename(cat);
        struct stat before, after;
        if (!fstatat(base,leaf,&before,AT_SYMLINK_NOFOLLOW) && S_ISREG(before.st_mode)
            && before.st_uid==geteuid() && (before.st_mode&07777)==0644
            && before.st_size==(off_t)data.n) {
            int fd=openat(base,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK);
            if (fd>=0) {
                Buffer candidate={0};
                if (!read_data(fd,&candidate,data.n) && candidate.n==data.n &&
                    !memcmp(candidate.p,data.p,data.n) && !linkat(base,leaf,AT_FDCWD,tmp,0)) {
                    linked=!lstat(tmp,&after) && before.st_dev==after.st_dev && before.st_ino==after.st_ino;
                    if (!linked) unlink(tmp);
                }
                free(candidate.p);
                close(fd);
            }
        }
        close(base);
    }
    closedir(dir);
    free(parent);
    return linked;
}

static int write_categories(const char *path, Buffer *data)
{
    char *root = join(path,"/");
    char *msg = join(root,"LC_MESSAGES");
    if (mkdir(msg,0777) && errno!=EEXIST) return -1;
    struct stat st;
    if (lstat(msg,&st) || !S_ISDIR(st.st_mode)) { errno=ENOTDIR; return -1; }
    EACH(i) {
        char *dest=join(root,filename(i)), *tmp=join(dest,".XXXXXX");
        int fd=mkstemp(tmp);
        if (fd<0) return -1;
        if (!nolinks) {
            char *alt=join(tmp,".link");
            if (link_sibling(path,i,data[i],alt)) {
                close(fd);
                unlink(tmp);
                if (rename(alt,dest)) { unlink(alt); return -1; }
                unlink(alt);
                continue;
            }
        }
        if (write_data(fd,data[i]) || fchmod(fd,0644) || close(fd) || rename(tmp,dest)) {
            int err=errno;
            unlink(tmp);
            errno=err;
            return -1;
        }
    }
    return 0;
}

static int compile_locale(char *name)
{
    char *dir = strchr(name,'/') ? name : NULL;
    if (!dir && noarchive) dir=join(join(prefix,"/usr/lib/locale/"),normalize(name));
    int err=0;
    if (dir && mkdir(dir,0777) && errno!=EEXIST) err=errno;
    choose_map();
    read_source();
    check_sections();
    if (verbose && sections[8].copy && strcmp(sections[8].copy,"POSIX")) {
        warning=1;
        if (!quiet) {
            int full=!strcmp(sections[8].copy,"C");
            for (int i=1;i<=(full ? 5 : 1);i++)
                fprintf(stderr,"[warning] LC_NAME: field `%s' not defined\n",keys[8][i]);
            if (full) {
                int fields[]={1,2,5,7,8,10,9,6};
                for (int j=0;j<8;j++)
                    fprintf(stderr,"[warning] LC_ADDRESS: field `%s' not defined\n",keys[9][fields[j]]);
                for (int j=2;j<=3;j++)
                    fprintf(stderr,"[warning] LC_TELEPHONE: field `%s' not defined\n",keys[10][j]);
            }
        }
    }
    if (errors && !force) {
        fprintf(stderr,"[error] no output file produced because errors were issued\n");
        return 4;
    }
    Buffer data[COUNT]={{0}};
    int have_c=0, have_us=0;
    EACH(i) {
        if (i) conversion=data;
        const char *copy = sections[i].copy;
        if (copy && !strcmp(copy,"C")) {
            if (!have_c) have_c=load_dir("/usr/lib/locale/C.utf8",c_data);
            if (have_c && import_category(data+i,c_data[i],i)) continue;
        }
        if (copy && !strcmp(copy,"en_US")) {
            if (i==3 && !utf8 && !latin1) { ascii_collate(data+i); continue; }
            if (!have_us) have_us=installed_us();
            if (have_us && import_category(data+i,us_data[i],i)) continue;
        }
        data[i].n=0;
        make_category(data+i,i);
    }
    if (dir) {
        if (err || write_categories(dir,data)) {
            fprintf(stderr,"[error] cannot write output files to `%s': %s\n",name,strerror(err?err:errno));
            return 4;
        }
    } else {
        int rc=archive_action(ADD_AR,&name,1,data);
        if (rc) return rc;
    }
    return warning || errors;
}

static void usage(int full)
{
    puts("Usage: localedef [OPTION...] NAME\n"
         "  or:  localedef [OPTION...] [--add-to-archive|--delete-from-archive] FILE...\n"
         "  or:  localedef [OPTION...] --list-archive [FILE]");
    if (full) puts(
        "Build locale files from a definition or maintain a locale archive.\n\n"
        "  -i, --inputfile=FILE       Read a definition from FILE (default stdin)\n"
        "  -f, --charmap=FILE         Select the character encoding\n"
        "  -u, --repertoire-map=FILE  Specify a character repertoire\n"
        "  -c, --force                Write files despite input errors\n"
        "  -v, --verbose              Show category details when listing\n"
        "      --quiet                Omit routine messages\n"
        "      --posix                Request POSIX checks\n"
        "      --warnings=LIST        Enable selected warnings\n"
        "      --no-warnings=LIST     Disable selected warnings\n"
        "      --prefix=PATH          Use PATH as the installation root\n"
        "      --no-archive           Write a directory of category files\n"
        "      --no-hard-links        Write separate copies of category files\n"
        "      --big-endian           Store the high byte first\n"
        "      --little-endian        Store the low byte first\n"
        "      --add-to-archive       Import compiled directories\n"
        "      --delete-from-archive  Remove named entries\n"
        "      --list-archive         Print the names stored in an archive\n"
        "  -A, --alias-file=FILE      Read additional locale names from FILE\n"
        "      --replace              Allow overwriting a name\n"
        "  -?, --help                 Explain the options\n"
        "      --usage                Show invocation forms\n"
        "  -V, --version              Show version information");
}

static void bad_usage(void)
{
    fprintf(stderr,"Try `localedef --help' or `localedef --usage' for more information.\n");
    finish(4);
}

static void ld_main(int argc, char **argv)
{
    static const struct bos_longopt opts[] = {
        {"charmap",1,'f'},{"inputfile",1,'i'},{"repertoire-map",1,'u'},
        {"force",0,'c'},{"no-hard-links",0,NOLINK_OPT},{"no-warnings",1,NOWARN_OPT},
        {"posix",0,POSIX_OPT},{"prefix",1,PREFIX_OPT},{"quiet",0,QUIET_OPT},
        {"verbose",0,'v'},{"warnings",1,WARN_OPT},{"add-to-archive",0,ADD_AR},
        {"alias-file",1,'A'},{"big-endian",0,BIG_END},{"delete-from-archive",0,DELETE_AR},
        {"list-archive",0,LIST_AR},{"little-endian",0,LITTLE_END},{"no-archive",0,NO_AR},
        {"replace",0,REPLACE_AR},{"help",0,BOS_OPT_HELP},{"usage",0,USAGE_OPT},
        {"version",0,'V'},{NULL,0,0}
    };
    (void)argc;
    (void)argv;
    bos_pipe_as_given();
    verbose=getenv("POSIXLY_CORRECT")!=NULL;
    bos_getopt g;
    bos_getopt_init(&g,"localedef","f:i:u:cvA:?V",opts,arguments);
    g.no_hint=1;
    int c, listing=0, add=0, del=0;
    while ((c=bos_getopt_next(&g))!=-1) {
        switch (c) {
        case 'f': charmap=g.optarg; break;
        case 'i': input=g.optarg; break;
        case 'A': aliasfile=g.optarg; break;
        case 'c': force=1; break;
        case 'v': case POSIX_OPT: verbose=1; break;
        case WARN_OPT: case NOWARN_OPT: warning_options(g.optarg,c==WARN_OPT); break;
        case PREFIX_OPT: prefix=g.optarg; break;
        case QUIET_OPT: quiet=1; break;
        case NO_AR: noarchive=1; break;
        case NOLINK_OPT: nolinks=1; break;
        case REPLACE_AR: replace_mode=1; break;
        case BIG_END: big=1; break;
        case LITTLE_END: big=0; break;
        case LIST_AR: listing=1; break;
        case ADD_AR: add=1; break;
        case DELETE_AR: del=1; break;
        case 'V': puts("localedef (Debian GLIBC 2.41-12+deb13u6) 2.41"); return;
        case BOS_OPT_ERROR:
            if (g.optopt!='?' || !g.word || g.word[1]=='-') bad_usage();
            /* fall through */
        case BOS_OPT_HELP: case USAGE_OPT: usage(c!=USAGE_OPT); return;
        }
    }
    if (listing || add || del)
        finish(archive_action(listing?LIST_AR:add?ADD_AR:DELETE_AR,g.operands,g.noperands,NULL));
    if (g.noperands!=1) {
        puts("Try `localedef --help' or `localedef --usage' for more information.");
        finish(4);
    }
    finish(compile_locale(g.operands[0]));
}
int localedef_builtin(WORD_LIST *list)
{
    arguments = list;
    int rc = bos_run_apart(list, ld_main);
    arguments = NULL;
    return rc;
}
char *localedef_doc[] = {"Compile locale data or manage a locale archive.", NULL};
struct builtin localedef_struct = {
    "localedef", localedef_builtin, BUILTIN_ENABLED, localedef_doc,
    "localedef [OPTION...] NAME", 0
};
