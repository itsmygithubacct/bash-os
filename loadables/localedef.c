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

static u32 next_prime(u32);

/* Resize before taking offsets into the tables. Category blocks keep their
   relative positions and alignment. Both hash tables need new probe chains. */
static void reserve_archive(size_t chars,unsigned records)
{
    if (field(NAMES+4)+1<ar.nn*3/4 && chars<=ar.ns-field(STRINGS+4) &&
        records<=ar.nr-field(RECORDS+4) && field(SUMS+4)+records*COUNT<ar.nh*3/4)
        return;
    Archive old=ar;
    u32 nn=next_prime(ar.nn*2), nh=next_prime(ar.nh*2);
    size_t ns=ar.ns*2ULL+chars, nr=ar.nr*2ULL;
    ns=(ns+3)&~(size_t)3;
    size_t start=56+12ULL*nn+ns+108*nr+20ULL*nh;
    size_t before=old.sums+20ULL*old.nh;
    if (start>LIMIT || start<before) fail("locale archive too large");
    size_t delta=(start-before+15)&~(size_t)15;
    if (delta>LIMIT-old.file.n) fail("locale archive too large");
    u32 header[]={MAGIC,field(4),56,0,nn,56+12*nn,0,ns,
        56+12*nn+ns,field(RECORDS+4),nr,56+12*nn+ns+108*nr,field(SUMS+4),nh};
    memset(&ar,0,sizeof(ar));
    append(&ar.file,NULL,before+delta);
    append(&ar.file,old.file.p+before,old.file.n-before);
    for (int i=0;i<14;i++) setfield(i*4,header[i]);
    if (!valid_archive()) fail("invalid resized archive");
    for (u32 i=0;i<header[9];i++) {
        u32 r=ar.records+108*i;
        memcpy(AT(r),old.file.p+old.records+108*i,108);
        for (int j=0;j<COUNT;j++) {
            u32 k=r+4+8*j;
            if (field(k)) setfield(k,field(k)+delta);
        }
    }
    for (u32 i=0;i<old.nn;i++) {
        byte *entry=old.file.p+old.names+12*i;
        u32 r=get32(entry+8);
        if (!r) continue;
        u32 e=lookup((char *)old.file.p+get32(entry+4),1);
        setfield(e+8,ar.records+(r-old.records));
    }
    for (u32 i=0;i<old.nh;i++) {
        byte *sum=old.file.p+old.sums+20*i;
        u32 off=get32(sum+16);
        if (!off) continue;
        u32 h=hash_bytes(sum,16), k=h%nh;
        while (field(ar.sums+20*k+16)) k=(k+1+h%(nh-2))%nh;
        memcpy(AT(ar.sums+20*k),sum,16);
        setfield(ar.sums+20*k+16,off+delta);
    }
    free(old.file.p);
}

static void bind_alias(const char *s,u32 *r)
{
    u32 offset=*r-ar.records;
    reserve_archive(strlen(s)+1,0);
    *r=ar.records+offset;
    bind_name(s,*r);
}

static int add_locale(const char *raw, Buffer *data)
{
    char *name = normalize(raw);
    reserve_archive(strlen(name)+1,1);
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
            bind_alias(alias,&r);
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
                if (!strcmp(target,name)) bind_alias(a,&r);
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
static int warn_ascii=1, warn_currency=1;
static int utf8, warning, errors;
static void word32(Buffer *b, u32 v)
{
    v = order(v);
    append(b,&v,4);
}
static void octet(Buffer *b, byte v) { append(b,&v,1); }
#include "localedef-data.h"

static int encoded_char(Buffer *b,u32 c);
static int converting;
static void string_field(Buffer *b, const char *s)
{
    if (utf8 || !converting) { append(b,s,strlen(s)+1); return; }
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

static void make_collate(Buffer *b,int simple)
{
    start_category(b,3,19);
    for (int i=0;i<19;i++) {
        mark(b,i);
        if (i==0 || i==13) word32(b,0);
        else if (simple && i==16) {
            for (int c=0;c<256;c++) octet(b,c);
        } else if (simple && i==17) {
            const int head[]={8,1,8,0,255,24,28};
            for (int j=0;j<7;j++) word32(b,head[j]);
            for (int c=0;c<256;c++) word32(b,c);
        } else if (simple && i==18) string_field(b,codeset);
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

#include "localedef-ctype.h"
#include "localedef-collate.h"

static int encoded_char(Buffer *b,u32 c)
{
    if (c<UNICODE_COUNT && repertoire[c].n) {
        append(b,repertoire[c].mb,repertoire[c].n);
        return 1;
    }
    if (c<UNICODE_COUNT && ct.trans && ct.trans[c] && !ct.trans[c]->suffix.n) {
        Buffer a=ct.trans[c]->alternatives;
        for (size_t i=0;i+4<=a.n;) {
            size_t before=b->n;
            int valid=1;
            while (i+4<=a.n && get32(a.p+i)) {
                u32 v=get32(a.p+i);
                if (v>=UNICODE_COUNT || !repertoire[v].n) valid=0;
                else append(b,repertoire[v].mb,repertoire[v].n);
                i+=4;
            }
            if (valid && i+4<a.n) return 1;
            b->n=before;
            i+=4;
        }
    }
    octet(b,'?');
    return 0;
}

static void wide(Buffer *b, const char *s)
{
    while (*s) word32(b,decode(&s));
    word32(b,0);
}

typedef struct {
    int seen;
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

static Buffer era_names;
static const char *alternative_digits[100];
static void era_date(Buffer *b,const char *s)
{
    if (!strcmp(s,"+*") || !strcmp(s,"-*")) {
        for (int j=0;j<3;j++) word32(b,*s=='+' ? INT32_MAX:0x80000000u);
        return;
    }
    int year=0,month=0,day=0;
    if (sscanf(s,"%d/%d/%d",&year,&month,&day)!=3) errors=1;
    word32(b,(u32)year+(year<0)-1900);
    word32(b,(u32)month-1);
    word32(b,day);
}

static void emit_eras(Buffer *b,int packed)
{
    for (size_t j=0;j<era_names.n/sizeof(char *);j++) {
        const char *s=((char **)era_names.p)[j];
        if (!packed) { string_field(b,s); continue; }
        char *parts=join(s,""), *p=parts, *v[5];
        for (int k=0;k<5;k++) v[k]=strsep(&p,":");
        if (!p) { free(parts); continue; }
        word32(b,*v[0]); word32(b,atoi(v[1]));
        era_date(b,v[2]); era_date(b,v[3]);
        string_field(b,v[4]); string_field(b,p); pad(b,4);
        wide(b,v[4]); wide(b,p);
        free(parts);
    }
}

static void time_field(Buffer *b, int i)
{
    const char *ampm=calendar[43];
    if (!*value(2,38,"AM") && !*value(2,39,"PM")) ampm=value(2,42,ampm);
    if (i==43) { string_field(b,value(2,i,ampm)); return; }
    const char *date = value(2,108,"%a %b %e %H:%M:%S %Z %Y");
    if (i<44) string_field(b,value(2,i,calendar[i]));
    else if (i==44 || i==51) emit_eras(b,i==51);
    else if (i==47 || i==98) {
        for (int j=0;j<100;j++) {
            const char *s=alternative_digits[j] ? alternative_digits[j] : "";
            if (i==47) string_field(b,s); else wide(b,s);
        }
    }
    else if (i==50) word32(b,era_names.n/sizeof(char *));
    else if (i>=52 && i<=95) {
        int k = i-52;
        wide(b,value(2,k,k==43 ? ampm : ""));
    } else if (i>=96 && i<=100) wide(b,value(2,i-51,""));
    else if (i==101) { octet(b,7); pad(b,4); }
    else if (i==102) word32(b,atoi(value(2,102,"19971130")));
    else if (i>=103 && i<=106) {
        const int defaults[] = {7,1,2,1};
        octet(b,sections[2].values[i] ? atoi(sections[2].values[i]) : defaults[i-103]);
    } else if (i==108) string_field(b,date);
    else if (i==109) wide(b,date);
    else if (i==110) string_field(b,codeset);
    else if (i>=111) {
        int k = (i-111)%12 + (i<135 ? 26 : 14);
        const char *v = value(2,(i<135?111:135)+(i-111)%12,value(2,k,""));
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

static void money_field(Buffer *b, int i)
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
        else octet(b,127);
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
    int n = counts[cat];
    start_category(b,cat,n);
    for (int i=0;i<n;i++) {
        if ((cat==1 && i==3) || (cat==2 && (i==50||i==109||i==123||i==147)) ||
            (cat==4 && i==38) || (cat==9 && i==6)) pad(b,4);
        mark(b,i);
        if (cat==2) { time_field(b,i); continue; }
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
        case 4: money_field(b,i); continue;
        case 5:
            def = !i ? "^[yY]" : i==1 ? "^[nN]" : "";
            break;
        case 7: word32(b,v ? atoi(v) : i ? 210 : 297); continue;
        case 8: if (!i) def = "%p%t%g%t%m%t%f"; break;
        case 9:
            if (!i) def = "%a%N%f%N%d%N%b%N%s %h %e %r%N%C-%z %T%N%c%N";
            if (i==3) def = "  ";
            if (i==4) def = "   ";
            if (i==11) def=value(9,10,"");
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

static Buffer ctype_files;
static const char *money_source;
static int loading_translit;

static int seen_ctype(const char *path)
{
    for (size_t i=0;i<ctype_files.n;i+=sizeof(path))
        if (!strcmp(path,*(const char **)(ctype_files.p+i))) return 1;
    return 0;
}

static void parse_source(char *text, const char *file, int only, int depth)
{
    static size_t parsed;
    parsed+=strlen(text)+1;
    if (parsed>32*1024*1024) fail("locale data too large");
    if (depth>12) fail("circular locale definition");

    int section=-1, line=0;
    char comment='#', escape='\\', *p;
    while ((p=strsep(&text,"\n"))) {
        if (!*p && !text) break;
        line++;
        if (*skip_space(p)==comment) continue;
        size_t length=strlen(p);
        while (text && length && p[length-1]==escape) {
            char *next=strsep(&text,"\n");
            if (*next==comment && text && section==0) { line++; continue; }
            size_t n=strlen(next);
            /* A continuation can follow an inline comment on a list. */
            if (section==2 && n && next[n-1]==escape) {
                char *after=strrchr(next,'"');
                char *note=after ? strchr(after+1,comment) : NULL;
                if (note) { *note=escape; note[1]=0; n=note-next+1; }
            }
            memmove(p+length-1,next,n+1);
            line++;
            length+=n-1;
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
            } else if (only<0) {
                fprintf(stderr,"%s:%d: syntax error: not inside a locale definition section\n",file,line);
                warning=1;
            }
            continue;
        }
        if (!strcmp(key,"END")) {
            size_t n=strcspn(p," \t\r");
            if ((only<0 || section==only) &&
                (strlen(cats[section])!=n || strncmp(p,cats[section],n))) {
                fprintf(stderr,"%s:%d: %s: definition does not end with `END %s'\n",
                        file,line,cats[section],cats[section]);
                warning=1;
            }
            if (section==3 && (only<0 || only==3) && !co.codepoint && !co.levels && !co.head) {
                fprintf(stderr,"%s:%d: LC_COLLATE: empty category description not allowed\n",file,line);
                fail("[error] too many errors; giving up");
            }
            section=-1;
            continue;
        }
        if (only>=0 && section!=only) continue;
        Section *sec=&sections[section];
        if (!strcmp(key,"copy") || (section==0 && !strcmp(key,"include"))) {
            const char *name=parse_value(&p,escape);
            const char *path=find_source(name,"locales/");
            if (path && section==0 && (loading_translit || !strcmp(key,"copy")) && seen_ctype(path)) continue;
            int fd=path ? open(path,O_RDONLY) : -1;
            Buffer src={0};
            if (fd<0 || read_data(fd,&src,16*1024*1024)) missing_source(name,ENOENT);
            close(fd);
            append(&src,NULL,1);
            int translating=ct.translating;
            parse_source((char *)src.p,path,section,depth+1);
            ct.translating=translating;
            continue;
        }
        if (section==0 || section==3) {
            ct.source=file;
            if (!(section==0 ? ctype_line(key,p,line) : collate_line(key,p,depth==0))) {
                fprintf(stderr,"%s:%d: %s: syntax error\n",file,line,cats[section]);
                warning=1;
            }
            continue;
        }
        if (section==4 && only==4) money_source=file;
        int k=-1;
        for (int i=0;i<48;i++) if (keys[section][i] && !strcmp(keys[section][i],key)) k=i;
        if (section==2) {
            if (!strcmp(key,"date_fmt")) k=108;
            if (!strcmp(key,"era_d_t_fmt")) k=48;
            if (!strcmp(key,"era_t_fmt")) k=49;
            if (!strcmp(key,"alt_mon")) k=111;
            if (!strcmp(key,"ab_alt_mon")) k=135;
            if (k==44 || k==47) {
                int j=0;
                do {
                    char *v=parse_value(&p,escape);
                    if (k==44) append(&era_names,&v,sizeof(v));
                    else if (j<100) alternative_digits[j++]=v;
                    p=skip_space(p);
                    if (*p!=';') break;
                    p=skip_space(p+1);
                } while (*p);
                continue;
            }
            if (!strcmp(key,"first_weekday")) k=104;
            if (!strcmp(key,"first_workday")) k=105;
            if (!strcmp(key,"cal_direction")) k=106;
        }
        if (section==2 && !strcmp(key,"week")) {
            char *q=strchr(p,';');
            if (q) sec->values[102]=q+1;
            q=strrchr(p,';');
            if (q) sec->values[103]=q+1;
            continue;
        }
        if (k<0 || !*p) {
            fprintf(stderr,"%s:%d: %s: syntax error\n",file,line,cats[section]);
            warning=1;
            continue;
        }
        int n = section!=2 ? 1 : k==0 || k==7 ? 7 : k==14 || k==26 || k==111 || k==135 ? 12 : k==38 ? 2 : 1;
        for (int j=0;j<n;j++) {
            int broken=*p=='"' && !strchr(p+1,'"');
            char *v=parse_value(&p,escape);
            if (broken) {
                fprintf(stderr,"%s:%d: unterminated string\n",file,line);
                warning=1;
                if (section==1 && k<2) {
                    fprintf(stderr,"%s:%d: LC_NUMERIC: unknown character in field `%s'\n",file,line,key);
                    *v=0;
                }
            }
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
    if (only==0) append(&ctype_files,&file,sizeof(file));
    if (section>=0) {
        fprintf(stderr,"%s:%d: %s: premature end of file\n",file,line,cats[section]);
        warning=1;
    }
}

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
        "AED AFN ALL AMD ANG AOA ARS AUD AWG AZN BAM BBD BDT BGN BHD BIF BMD BND BOB BRL BSD BTN BWP BYN BYR BZD "
        "CAD CDF CHF CLP CNY COP CRC CUP CVE CZK DJF DKK DOP DZD EGP ERN ETB EUR FJD FKP GBP GEL GHS GIP "
        "GMD GNF GTQ GYD HKD HNL HRK HTG HUF IDR ILS INR IQD IRR ISK JMD JOD JPY KES KGS KHR KMF KPW KRW "
        "KWD KYD KZT LAK LBP LKR LRD LSL LYD MAD MDL MGA MKD MMK MNT MOP MRU MUR MVR MWK MXN MYR MZN "
        "NAD NGN NIO NOK NPR NZD OMR PAB PEN PGK PHP PKR PLN PYG QAR RON RSD RUB RWF SAR SBD SCR SDG SEK "
        "SGD SHP SLE SLL SOS SRD SSP STN SYP SZL THB TJS TMM TMT TND TOP TRY TTD TWD TZS UAH UGX USD UYU UZS "
        "VEF VES VND VUV WST XAF XCD XDR XOF XPF YER ZAR ZMW ZWL ";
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
        if (verbose && i>=8 && i<=10) {
            static const int optional[][9]={
                {1,2,3,4,5},{1,2,5,7,8,10,9,6},{2,3}
            };
            for (const int *k=optional[i-8];*k;k++) if (!sections[i].values[*k]) {
                if (!quiet) fprintf(stderr,"[warning] %s: field `%s' not defined\n",cats[i],keys[i][*k]);
                warning=1;
            }
        }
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
        if (i==1 && !*value(1,0,".")) {
            if (!quiet) fprintf(stderr,"[error] LC_NUMERIC: value for field `decimal_point' must not be an empty string\n");
            errors=1;
        }
        int required = i==1 ? 5 : i==5 || i==7 ? 3 : i==8 || i==9 || i==10 || i==11 ? 1 : 0;
        for (int j=0;j<3;j++) if ((required & (1<<j)) && !sections[i].values[j]) {
            if (!quiet) fprintf(stderr,"[error] %s: field `%s' %s\n",cats[i],keys[i][j],
                                i==5 ? "undefined" : "not defined");
            errors=1;
        }

    }
}

static void read_source(void)
{
    int from_stdin = !input || !strcmp(input,"-");
    const char *path = from_stdin ? "<stdin>" : find_source(input,"locales/");
    if (!path) missing_source(input,ENOENT);
    int fd = from_stdin ? 0 : open(path,O_RDONLY);
    Buffer src={0};
    if (fd<0 || read_data(fd,&src,8*1024*1024)) missing_source(input,errno);
    if (!src.n) missing_source(input,input && input[0]!='/' ? ENOENT : 0);
    if (fd) close(fd);
    append(&src,NULL,1);
    parse_source((char *)src.p,path,-1,0);

    /* Converting an unrepresentable monetary string also loads the
       transliterations of the locale from which the field was copied.
       Its base LC_CTYPE may already have been read through another copy. */
    if (!utf8 && money_source && !seen_ctype(money_source)) {
        for (int k=1;k<=3;k++) {
            const char *s=value(4,k,"");
            while (*s) {
                u32 c=decode(&s);
                if (c<UNICODE_COUNT && repertoire[c].n) continue;
                Buffer copied={0};
                fd=open(money_source,O_RDONLY);
                if (fd<0 || read_data(fd,&copied,16*1024*1024)) missing_source(money_source,errno);
                close(fd);
                append(&copied,NULL,1);
                loading_translit=1;
                parse_source((char *)copied.p,money_source,0,1);
                loading_translit=0;
                return;
            }
        }
    }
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
    if (errors && !force) {
        fprintf(stderr,"[error] no output file produced because errors were issued\n");
        return 4;
    }
    Buffer data[COUNT]={{0}};
    EACH(i) {
        converting=i!=0 && i!=3;
        if (i==0) compile_ctype(data+i);
        else if (i==3) compile_collate(data+i);
        else make_category(data+i,i);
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
        "  -v, --verbose              Show compiler and archive details\n"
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
