/* SPDX-License-Identifier: MIT */
/* OpenPGP v4 packets (RFC 4880 and legacy Ed25519 from RFC 9580).
   All state, including decoded secret material, lives in the command child. */
#include <config.h>
#define MBEDTLS_ALLOW_PRIVATE_ACCESS 1
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <sys/random.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>
#include <zlib.h>
#include "loadables.h"
#include "run-apart.h"
#include "base64.h"
#include "_mbedtls_bignum.h"
#include "openssl-digest.h"
#include "openssl-cipher.h"
#include "_mbedtls_rsa.h"
#include "_mbedtls_rsa_alt_helpers.h"
#include "_monocypher_monocypher-ed25519.h"

typedef unsigned char byte;
typedef struct { byte *p; size_t n, cap; } Buf;
enum action { PGP_AUTO, PGP_VERIFY, PGP_DECRYPT, PGP_SYMMETRIC, PGP_ENCRYPT, PGP_SIGN, PGP_DETACH, PGP_CLEAR,
              PGP_IMPORT, PGP_EXPORT, PGP_SECRET, PGP_LIST, PGP_SECLIST, PGP_SHOW, PGP_ARMOR, PGP_UNARMOR,
              PGP_STORE, PGP_PACKETS, PGP_HASH, PGP_GENERATE };
static struct {
    enum action cmd;
    int verifier, armor, quiet, yes, colon, status, passfd, cipher, digest,
        s2k, count, compression, fingerprint, dry, trust, text, sign, sym;
    char *home, *ring, *output, *passfile, *pass, *user, *recipient, *hash, *name;
} opt;
static const char *pgp_prog;
static const char *hashes[] = { NULL,"MD5","SHA1","RMD160",NULL,NULL,NULL,NULL,
                                "SHA256","SHA384","SHA512","SHA224" };

static void pgp_finish(int rc) __attribute__((noreturn));
static void pgp_finish(int rc)
{
    if (fflush(stdout) || ferror(stdout)) rc = 2;
    fflush(stderr);
    _exit(rc);
}

static void pgp_msg(const char *fmt, ...)
{
    va_list ap;
    va_start(ap,fmt);
    fprintf(stderr,"%s: ",pgp_prog);
    vfprintf(stderr,fmt,ap);
    fputc('\n',stderr);
    va_end(ap);
}

static void pgp_fail(const char *why) __attribute__((noreturn));
static void pgp_fail(const char *why)
{
    pgp_msg("%s",why);
    pgp_finish(2);
}

static void pgp_status(const char *fmt, ...)
{
    if (opt.status < 0) return;
    va_list ap;
    va_start(ap,fmt);
    dprintf(opt.status,"[GNUPG:] ");
    vdprintf(opt.status,fmt,ap);
    dprintf(opt.status,"\n");
    va_end(ap);
}

static char *join(const char *a, const char *b)
{
    char *s;
    if (asprintf(&s,"%s%s",a,b)<0) pgp_fail("out of memory");
    return s;
}

static int rng(void *unused, byte *p, size_t n)
{
    while (n) {
        ssize_t r=getrandom(p,n,0);
        if (r<0 && errno==EINTR) continue;
        if (r<=0) pgp_fail("random generation failed");
        p+=r; n-=r;
    }
    return 0;
}

/* Borrowed slices have zero capacity and are never extended. */
#define LIMIT (64u*1024*1024)
static size_t allocated;
static void reserve(Buf *b, size_t n)
{
    if (b->n>LIMIT || n>LIMIT-b->n) pgp_fail("input too large");
    if (b->n+n<=b->cap && b->p) return;
    size_t cap=(b->n+n)*3/2+64;
    if (allocated+cap>5ul*LIMIT) pgp_fail("input too large");
    allocated+=cap-b->cap;
    byte *p=realloc(b->p,cap+1);
    if (!p) pgp_fail("out of memory");
    b->p=p; b->cap=cap;
}

static void put(Buf *b,const void *p,size_t n)
{
    reserve(b,n);
    if (n) memcpy(b->p+b->n,p,n);
    b->n+=n;
    b->p[b->n]=0;
}
static void append(Buf *b,Buf x) { put(b,x.p,x.n); }
static void str(Buf *b,const char *s) { put(b,s,strlen(s)); }
static void num(Buf *b,uint32_t x,int n)
{
    byte a[4]={x>>24,x>>16,x>>8,x};
    put(b,a+4-n,n);
}
static void oct(Buf *b,int x) { num(b,x,1); }
static Buf take(Buf *b,size_t n)
{
    if (n>b->n) pgp_fail("invalid packet");
    Buf r={b->p,n};
    if (n) b->p+=n;
    b->n-=n;
    return r;
}
static uint32_t getnum(Buf *b,int n)
{
    Buf r=take(b,n);
    uint32_t v=0;
    for (int i=0;i<n;i++) v=v*256+r.p[i];
    return v;
}
static int one(Buf *b) { return getnum(b,1); }
static int first(Buf b,const char *s)
{
    return b.n>=strlen(s) && !memcmp(b.p,s,strlen(s));
}
static Buf pgp_line(Buf *in)
{
    byte *p=memchr(in->p,'\n',in->n);
    Buf l=take(in,p?(size_t)(p-in->p):in->n);
    if (p) one(in);
    if (l.n && l.p[l.n-1]=='\r') l.n--;
    return l;
}
static char *hex(const byte *p,size_t n)
{
    char *s=malloc(n*2+1);
    if (!s) pgp_fail("out of memory");
    for (size_t i=0;i<n;i++) sprintf(s+i*2,"%02X",p[i]);
    s[n*2]=0;
    return s;
}
static Buf pgp_readfile(const char *path)
{
    int fd=(!path || !strcmp(path,"-"))?0:open(path,O_RDONLY|O_CLOEXEC);
    if (fd<0) {
        int e=errno;
        if (opt.cmd==PGP_HASH) { pgp_msg("%s: %s",path,strerror(e)); pgp_finish(2); }
        pgp_msg("can't open '%s': %s",path,strerror(e));
        if (opt.cmd==PGP_VERIFY) {
            pgp_msg("verify signatures failed: %s",strerror(e));
            if (!opt.verifier) pgp_status("FAILURE verify 33587281");
        } else if (opt.cmd==PGP_ARMOR || opt.cmd==PGP_UNARMOR)
            pgp_msg("%sarmoring failed: %s",opt.cmd==PGP_ARMOR?"en":"de",strerror(e));
        else if (opt.cmd==PGP_DECRYPT) pgp_msg("decrypt_message failed: %s",strerror(e));
        else if (opt.cmd==PGP_IMPORT) pgp_msg("Total number processed: 0");
        pgp_finish(2);
    }
    Buf b={0};
    byte block[16384];
    for (;;) {
        ssize_t n=read(fd,block,sizeof block);
        if (n<0 && errno==EINTR) continue;
        if (n<0) pgp_fail(strerror(errno));
        put(&b,block,n);
        if (!n) break;
    }
    if (fd) close(fd);
    return b;
}
static void writeall(int fd,Buf b)
{
    while (b.n) {
        ssize_t n=write(fd,b.p,b.n);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) pgp_fail("write error");
        take(&b,n);
    }
}
static void pgp_output(Buf b,const char *suffix)
{
    const char *path=opt.output;
    if (!path && suffix && opt.name && strcmp(opt.name,"-")) path=join(opt.name,suffix);
    if (!path || !strcmp(path,"-")) {
        if (opt.cmd==PGP_SECRET) {
            struct stat st;
            if (fstat(1,&st) || isatty(1) || (S_ISREG(st.st_mode) &&
                (st.st_uid!=geteuid() || st.st_nlink!=1 || fchmod(1,0600))))
                pgp_fail("unsafe secret key destination");
        }
        writeall(1,b);
        return;
    }
    int fd=open(path,O_WRONLY|O_CREAT|O_NOFOLLOW|(opt.yes?0:O_EXCL),0600);
    if (fd<0) { pgp_msg("can't create '%s': %s",path,strerror(errno)); pgp_finish(2); }
    struct stat st;
    if (fstat(fd,&st) || (S_ISREG(st.st_mode) &&
        (st.st_nlink!=1 || fchmod(fd,0600) || ftruncate(fd,0)))) pgp_fail("unsafe output file");
    writeall(fd,b);
    if (close(fd)) pgp_fail("write error");
}

/* ASCII armor CRC-24, RFC 4880 section 6. */
static unsigned crc24(Buf b)
{
    unsigned c=0xb704ce;
    for (size_t i=0;i<b.n;i++) {
        c^=(unsigned)b.p[i]<<16;
        for (int j=0;j<8;j++) c=(c<<1)^((c&0x800000)?0x1864cfb:0);
    }
    return c;
}
static Buf armor(Buf b,const char *type)
{
    Buf r={0};
    str(&r,"-----BEGIN PGP "); str(&r,type); str(&r,"-----\n");
    if (opt.cmd==PGP_ARMOR) str(&r,"Comment: Use \"gpg --dearmor\" for unpacking\n");
    oct(&r,'\n');
    unsigned c=crc24(b);
    char s[65];
    while (b.n) {
        Buf t=take(&b,b.n>48?48:b.n);
        bos_base64_encode(t.p,t.n,s,bos_base64_letters,1);
        str(&r,s); oct(&r,'\n');
    }
    byte v[3]={c>>16,c>>8,c};
    bos_base64_encode(v,3,s,bos_base64_letters,1);
    oct(&r,'='); str(&r,s); str(&r,"\n-----END PGP "); str(&r,type); str(&r,"-----\n");
    return r;
}
static void nodata(int empty)
{
    if (!empty) { pgp_msg("no valid OpenPGP data found."); pgp_status("NODATA 1"); }
    if (opt.cmd==PGP_VERIFY) {
        pgp_status("NODATA 2");
        if (empty) {
            pgp_msg("verify signatures failed: Unknown system error");
            if (!opt.verifier) pgp_status("FAILURE verify 4294967295");
        } else pgp_msg("the signature could not be verified.\nPlease remember that the signature file (.sig or .asc)\nshould be the first file given on the command line.");
    } else if (opt.cmd==PGP_IMPORT) {
        pgp_msg("Total number processed: 0");
        pgp_status("IMPORT_RES 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0");
    } else if (opt.cmd!=PGP_UNARMOR && opt.cmd!=PGP_SHOW) {
        pgp_status("NODATA 2");
        pgp_status("FAILURE %s 4294967295",opt.cmd==PGP_DECRYPT?"decrypt":"-");
        pgp_msg("%s failed: Unknown system error",opt.cmd==PGP_DECRYPT?"decrypt_message":"processing message");
    }
    if (!opt.verifier && ((opt.cmd==PGP_VERIFY && !empty) || opt.cmd==PGP_UNARMOR || opt.cmd==PGP_IMPORT))
        pgp_status("FAILURE gpg-exit 33554433");
    pgp_finish(2);
}
static Buf decode(Buf in)
{
    int empty=!in.n;
    if (in.n && (*in.p&128) && opt.cmd!=PGP_UNARMOR) return in;
    Buf out={0};
    int found=0;
    while (in.n) {
        Buf h=pgp_line(&in);
        if (!first(h,"-----BEGIN ")) {
            if (opt.cmd==PGP_VERIFY && found && h.n) pgp_fail("unexpected text outside signature");
            continue;
        }
        found++;
        while (in.n && pgp_line(&in).n) {}
        Buf letters={0};
        unsigned check=0;
        int crc=0,end=0;
        while (in.n) {
            Buf l=pgp_line(&in);
            if (first(l,"-----END ")) { end=1; break; }
            if (crc) pgp_fail("invalid armor");
            if (l.n==5 && l.p[0]=='=') {
                for (int i=1;i<5;i++) {
                    int v=bos_base64_value(l.p[i],0);
                    if (v<0) pgp_fail("malformed CRC");
                    check=check*64+v;
                }
                crc=1;
            } else for (size_t i=0;i<l.n;i++) {
                int c=l.p[i];
                if (c==' ' || c=='\t') continue;
                if (c!='=' && bos_base64_value(c,0)<0) pgp_fail("invalid radix64 character");
                oct(&letters,c);
            }
        }
        if (!end || letters.n%4) pgp_fail("invalid armor");
        size_t digits=letters.n;
        while (digits && letters.p[digits-1]=='=') digits--;
        if (letters.n-digits>2 || (digits && memchr(letters.p,'=',digits))) pgp_fail("invalid armor");
        reserve(&out,letters.n/4*3+4);
        byte *p=out.p+out.n;
        size_t n=bos_base64_decode_loose(letters.p,letters.n,p,1);
        if (crc && check!=crc24((Buf){p,n})) pgp_fail("CRC error");
        out.n+=n; out.p[out.n]=0;
    }
    if (!found) nodata(empty && opt.cmd!=PGP_UNARMOR && opt.cmd!=PGP_IMPORT);
    return out;
}

static void packet(Buf *out,int tag,Buf body)
{
    oct(out,192|tag);
    if (body.n<192) oct(out,body.n);
    else if (body.n<8384) num(out,body.n-192+49152,2);
    else { oct(out,255); num(out,body.n,4); }
    append(out,body);
}
static size_t newlen(Buf *in,int c)
{
    if (c<192) return c;
    if (c==255) return getnum(in,4);
    return (c-192)*256+192+one(in);
}
static int nextpacket(Buf *in,Buf *body)
{
    int c=one(in);
    if (!(c&128)) pgp_fail("invalid packet");
    if (!(c&64)) {
        size_t n=(c&3)==3?in->n:getnum(in,1<<(c&3));
        *body=take(in,n);
        return (c>>2)&15;
    }
    int len=one(in);
    Buf b={0};
    while (len>=224 && len<255) {
        append(&b,take(in,1u<<(len&31)));
        len=one(in);
    }
    Buf last=take(in,newlen(in,len));
    if (b.n) { append(&b,last); *body=b; } else *body=last;
    return c&63;
}
static Buf mpi(Buf *in)
{
    unsigned bits=getnum(in,2);
    Buf v=take(in,(bits+7)/8);
    if (bits && (v.p[0]>>((bits-1)%8))!=1) pgp_fail("invalid MPI");
    return v;
}
static void putmpi(Buf *b,Buf v)
{
    while (v.n && !*v.p) one(&v);
    if (v.n>8191) pgp_fail("MPI too large");
    unsigned bits=v.n*8;
    if (bits) for (int i=128;!(*v.p&i);i>>=1) bits--;
    num(b,bits,2); append(b,v);
}
static void pad(Buf v,byte *out,size_t n)
{
    if (v.n>n) pgp_fail("invalid MPI");
    memset(out,0,n-v.n);
    memcpy(out+n-v.n,v.p,v.n);
}
static const struct od_digest *digest(int id)
{
    if (id<1 || id>11 || !hashes[id]) pgp_fail("unsupported hash algorithm");
    return od_find(hashes[id]);
}
static void pgp_hash(int id,Buf a,Buf b,byte *out)
{
    struct od_ctx ctx;
    od_init(&ctx,digest(id));
    if (a.n) od_update(&ctx,a.p,a.n);
    if (b.n) od_update(&ctx,b.p,b.n);
    od_final(&ctx,out,0);
}

typedef struct Key Key;
struct Key {
    Buf pub, secret, block, private_block, point;
    byte fp[20];
    char *fpr,*uid;
    int alg,bits,flags,revoked,valid,kdf,wrap;
    uint32_t created,expires;
    mbedtls_rsa_context rsa;
    Key *primary,*next;
};
static Key *pgp_keys, **tail=&pgp_keys;
static const byte cvoid_bytes[]={0x2b,6,1,4,1,0x97,0x55,1,5,1};
static const byte edoid[]={0x2b,6,1,4,1,0xda,0x47,15,1};
static const char *algname(int a)
{
    return a==22?"EDDSA":a==18?"ECDH":a==19?"ECDSA":a==17?"DSA":"RSA";
}
static void keyprefix(Buf *b,Buf pub)
{
    if (pub.n>65535) pgp_fail("invalid key");
    oct(b,153); num(b,pub.n,2); append(b,pub);
}
static void readmpi(mbedtls_mpi *m,Buf v)
{
    if (!v.n || v.n>1024 || mbedtls_mpi_read_binary(m,v.p,v.n)) pgp_fail("invalid RSA key");
}
static Key *parsekey(Buf body,int priv)
{
    Key *k=calloc(1,sizeof *k);
    if (!k) pgp_fail("out of memory");
    Buf v=body;
    if (one(&v)!=4) pgp_fail("unsupported key version");
    k->created=getnum(&v,4);
    k->alg=one(&v);
    if (k->alg>=1 && k->alg<=3) {
        mbedtls_rsa_context *r=&k->rsa;
        mbedtls_rsa_init(r);
        readmpi(&r->N,mpi(&v)); readmpi(&r->E,mpi(&v));
        k->bits=mbedtls_mpi_bitlen(&r->N);
        r->len=(k->bits+7)/8;
        if (k->bits<1024 || mbedtls_mpi_bitlen(&r->E)>64 || mbedtls_rsa_check_pubkey(r))
            pgp_fail("invalid RSA public key");
    } else if (k->alg==22 || k->alg==18 || k->alg==19) {
        Buf oid=take(&v,one(&v));
        k->point=mpi(&v);
        if (k->alg==22 && (oid.n!=sizeof edoid || memcmp(oid.p,edoid,sizeof edoid) ||
            k->point.n!=33 || k->point.p[0]!=64)) pgp_fail("unsupported EdDSA key");
        if (k->alg==18) {
            Buf params=take(&v,one(&v));
            if (oid.n==sizeof cvoid_bytes && !memcmp(oid.p,cvoid_bytes,oid.n) &&
                k->point.n==33 && *k->point.p==64 && params.n==3 && *params.p==1 &&
                params.p[1]>=8 && params.p[1]<=10 && params.p[2]>=7 && params.p[2]<=9) {
                k->kdf=params.p[1]; k->wrap=params.p[2];
            }
        }
        k->bits=k->point.n==33?255:(int)k->point.n*4-4;
    } else if (k->alg==16 || k->alg==17) {
        k->bits=mpi(&v).n*8; mpi(&v); mpi(&v);
        if (k->alg==17) mpi(&v);
    } else pgp_fail("unsupported public key algorithm");
    if (priv) k->secret=v;
    else if (v.n) pgp_fail("invalid public key");
    k->pub=take(&body,body.n-v.n);
    Buf b={0};
    keyprefix(&b,k->pub); pgp_hash(2,b,(Buf){0},k->fp);
    k->fpr=hex(k->fp,20);
    return k;
}

typedef struct {
    int type,alg,md,flags,unknown;
    uint32_t when,lifetime,expiry;
    Buf issuer,header,check,values,binding;
} Signature;
static void attributes(Signature *s,Buf a,int trusted)
{
    while (a.n) {
        Buf v=take(&a,newlen(&a,one(&a)));
        int code=one(&v),t=code&127;
        if (t==16 && v.n==8 && !s->issuer.n) s->issuer=v;
        if (t==32) { s->binding=v; continue; }
        if (!trusted) continue;
        if (t==33 && v.n==21 && one(&v)==4) s->issuer=v;
        else if (t==2 && v.n==4) s->when=getnum(&v,4);
        else if (t==3 && v.n==4) s->expiry=getnum(&v,4);
        else if (t==9 && v.n==4) s->lifetime=getnum(&v,4);
        else if (t==27 && v.n) s->flags=one(&v);
        else if (code&128) s->unknown=1;
    }
}
static Signature pgp_signature(Buf body)
{
    Signature s={0};
    Buf v=body;
    if (one(&v)!=4) pgp_fail("unsupported signature version");
    s.type=one(&v); s.alg=one(&v); s.md=one(&v);
    attributes(&s,take(&v,getnum(&v,2)),1);
    s.header=take(&body,body.n-v.n);
    attributes(&s,take(&v,getnum(&v,2)),0);
    s.check=take(&v,2); s.values=v;
    return s;
}
static void sighash(Signature s,Buf data,byte *out)
{
    Buf trailer={0};
    append(&trailer,s.header); num(&trailer,0x04ff,2); num(&trailer,s.header.n,4);
    pgp_hash(s.md,data,trailer,out);
}
static mbedtls_md_type_t mdtype(int id)
{
    switch (id) {
    case 2: return MBEDTLS_MD_SHA1;
    case 8: return MBEDTLS_MD_SHA256;
    case 9: return MBEDTLS_MD_SHA384;
    case 10: return MBEDTLS_MD_SHA512;
    case 11: return MBEDTLS_MD_SHA224;
    default: pgp_fail("unsupported digest algorithm");
    }
}
static int authentic(Key *k,Signature s,Buf data)
{
    if ((s.alg==22 && s.md==11) || s.unknown || s.alg!=k->alg || s.md<8 || s.md>11 ||
        !s.when || s.when<k->created || s.when>(uint64_t)time(NULL)+300 ||
        (s.issuer.n && memcmp(k->fp+20-s.issuer.n,s.issuer.p,s.issuer.n))) return 0;
    byte h[64],sig[1024];
    sighash(s,data,h);
    if (memcmp(s.check.p,h,2)) return 0;
    Buf a=mpi(&s.values);
    if (s.alg==22) {
        pad(a,sig,32); pad(mpi(&s.values),sig+32,32);
        return !s.values.n && !crypto_ed25519_check(sig,k->point.p+1,h,digest(s.md)->size);
    }
    if (s.alg!=1 && s.alg!=3) return 0;
    pad(a,sig,k->rsa.len);
    return !s.values.n && !mbedtls_rsa_pkcs1_verify(&k->rsa,mdtype(s.md),digest(s.md)->size,h,sig);
}
static char *userid(Buf uid)
{
    if (!uid.n || uid.n>4096) pgp_fail("invalid user ID");
    char *p=malloc(uid.n+1);
    if (!p) pgp_fail("out of memory");
    for (size_t i=0;i<uid.n;i++) p[i]=uid.p[i]<32 || uid.p[i]==127?'?':uid.p[i];
    p[uid.n]=0;
    return p;
}

/* Retain transferable public packets separately. Never put secret packets
   in a public ring, even when importing a complete secret key block. */
static void parsekeys(Buf in)
{
    Key *root=NULL,*k=NULL;
    Buf uid={0};
    unsigned count=0;
    while (in.n) {
        if (++count>16384) pgp_fail("too many key packets");
        Buf body;
        int tag=nextpacket(&in,&body);
        if (tag==5 || tag==6 || tag==7 || tag==14) {
            if (body.n>65535) pgp_fail("key packet too large");
            int sub=tag==7 || tag==14;
            if (sub && !root) pgp_fail("orphaned subkey");
            k=parsekey(body,tag==5 || tag==7);
            *tail=k; tail=&k->next;
            if (!sub) root=k;
            k->primary=root;
            uid=(Buf){0};
            packet(&root->block,sub?14:6,k->pub);
        } else if (root && (tag==13 || tag==2 || tag==17)) {
            if (tag==13 && body.n>4096) pgp_fail("user ID too large");
            packet(&root->block,tag,body);
            if (tag==13 || tag==17) {
                k=root; uid=tag==13?body:(Buf){0};
            } else if (body.n && *body.p==4) {
                Signature s=pgp_signature(body);
                Buf signed_data={0};
                keyprefix(&signed_data,root->pub);
                if (s.type>=16 && s.type<=19 && uid.n) {
                    oct(&signed_data,180); num(&signed_data,uid.n,4); append(&signed_data,uid);
                } else if ((s.type==24 || s.type==40) && k!=root) keyprefix(&signed_data,k->pub);
                else if (s.type==32 || s.type==31) k=root;
                else continue;
                if (authentic(root,s,signed_data)) {
                    /* A signing subkey must also certify the primary key. */
                    if (s.type==24 && (s.flags&2)) {
                        if (!s.binding.n) continue;
                        Signature back=pgp_signature(s.binding);
                        if (back.type!=25 || !authentic(k,back,signed_data)) continue;
                    }
                    if (s.type==32 || s.type==40) k->revoked=1;
                    else {
                        k->valid=1; k->flags=s.flags;
                        if (s.lifetime && s.lifetime<=UINT32_MAX-k->created) k->expires=k->created+s.lifetime;
                        if (k==root && uid.n && s.type<=19) root->uid=userid(uid);
                    }
                }
            }
        } else continue;
        if (root->secret.n) packet(&root->private_block,tag,body);
    }
}
static int pgp_matches(Key *k,const char *name)
{
    if (!name) return 1;
    if (!strncasecmp(name,"0x",2)) name+=2;
    size_t n=strlen(name);
    return ((n==8 || n==16 || n==40) && !strcasecmp(k->fpr+40-n,name)) ||
        (k->primary->uid && strcasestr(k->primary->uid,name));
}
static int usable(Key *k)
{
    return k->valid && !k->revoked && (!k->expires || time(NULL)<k->expires);
}
static const char *datefmt(uint32_t when,int full)
{
    time_t t=when;
    static char buf[96];
    struct tm tm;
    if (!localtime_r(&t,&tm)) pgp_fail("invalid timestamp");
    strftime(buf,sizeof buf,full?"%a %b %e %H:%M:%S %Y %Z":"%Y-%m-%d",&tm);
    return buf;
}
static Buf pgp_canonical(Buf data,int clear)
{
    Buf r={0};
    while (data.n) {
        Buf l=pgp_line(&data);
        int newline=l.p+l.n<data.p;
        if (clear) while (l.n && (l.p[l.n-1]==' ' || l.p[l.n-1]=='\t')) l.n--;
        append(&r,l);
        if (data.n || (!clear && newline)) str(&r,"\r\n");
    }
    return r;
}
static void pgp_verify(Buf body,Buf data,int clear)
{
    Signature s=pgp_signature(body);
    if (s.type>1 || (clear && s.type!=1) || !s.issuer.n) pgp_fail("invalid signature");
    char *issuer=hex(s.issuer.p,s.issuer.n), *id=issuer+s.issuer.n*2-16;
    pgp_status("NEWSIG");
    if (!opt.quiet) {
        pgp_msg("Signature made %s",datefmt(s.when,1));
        pgp_msg("               using %s key %s",algname(s.alg),issuer);
    }
    Key *k=pgp_keys;
    while (k && memcmp(k->fp+20-s.issuer.n,s.issuer.p,s.issuer.n)) k=k->next;
    if (!k) {
        pgp_status("ERRSIG %s %d %d %02x %u 9 %s",id,s.alg,s.md,s.type,s.when,s.issuer.n==20?issuer:"-");
        pgp_status("NO_PUBKEY %s",id);
        pgp_fail("Can't check signature: No public key");
    }
    Key *root=k->primary;
    const char *uid=root->uid?root->uid:"[unknown]";
    pgp_status("KEY_CONSIDERED %s 0",root->fpr);
    if (!usable(root) || !usable(k) || (k->flags && !(k->flags&2)) ||
        (k!=root && !(k->flags&2)) ||
        (s.expiry && (uint64_t)s.when+s.expiry<time(NULL))) pgp_fail("unusable signing key or expired signature");
    if (!authentic(k,s,s.type?pgp_canonical(data,clear):data)) {
        pgp_status("BADSIG %s %s",id,uid);
        pgp_msg("BAD signature from \"%s\"%s",uid,opt.verifier?"":" [unknown]");
        pgp_finish(1);
    }
    if (opt.status>=0) {
        Buf header={0};
        byte sum[20];
        char encoded[29];
        oct(&header,s.alg); oct(&header,s.md); num(&header,s.when,4);
        pgp_hash(2,header,s.values,sum);
        bos_base64_encode(sum,20,encoded,bos_base64_letters,0);
        pgp_status("SIG_ID %s %s %u",encoded,datefmt(s.when,0),s.when);
    }
    pgp_status("GOODSIG %s %s",id,uid);
    if (!opt.quiet) pgp_msg("Good signature from \"%s\"%s",uid,opt.verifier?"":" [unknown]");
    pgp_status("VALIDSIG %s %s %u 0 4 0 %d %d %02x %s",k->fpr,datefmt(s.when,0),s.when,s.alg,s.md,s.type,root->fpr);
    if (!opt.verifier && !opt.trust) {
        pgp_status("TRUST_UNDEFINED 0 pgp");
        if (!opt.quiet) pgp_msg("WARNING: This key is not certified with a trusted signature!\n%s:          There is no indication that the signature belongs to the owner.",pgp_prog);
        if (!opt.quiet) {
            fprintf(stderr,"Primary key fingerprint:");
            for (int i=0;i<40;i+=4) fprintf(stderr,"%s%.4s",i==20?"  ":" ",root->fpr+i);
            fputc('\n',stderr);
        }
    }
}

static char *password(void)
{
    if (opt.pass) return opt.pass;
    int fd=opt.passfile?open(opt.passfile,O_RDONLY|O_CLOEXEC):opt.passfd;
    if (fd<0) pgp_fail("no passphrase supplied");
    Buf b={0};
    for (;;) {
        byte c;
        ssize_t r=read(fd,&c,1);
        if (r<0 && errno==EINTR) continue;
        if (r<0 || b.n>65535) pgp_fail("error reading passphrase");
        if (!r || c=='\n') break;
        oct(&b,c);
    }
    if (opt.passfile) close(fd);
    oct(&b,0);
    return opt.pass=(char *)b.p;
}
static int keysize(int cipher)
{
    if (cipher<7 || cipher>9) pgp_fail("unsupported cipher algorithm");
    return 16+8*(cipher-7);
}
static Buf cfb(int cipher,byte *key,byte *iv,Buf input,int encrypt)
{
    struct oc_cipher alg={"AES",OC_AES,OC_CFB,keysize(cipher),16,16};
    struct oc_ctx c;
    Buf b={0};
    reserve(&b,input.n);
    oc_start(&c,&alg,key,iv,encrypt,0);
    b.n=oc_update(&c,input.p,input.n,b.p);
    mbedtls_aes_free(&c.aes);
    explicit_bzero(&c,sizeof c);
    return b;
}
static unsigned iterations(int code)
{
    return (16u+(code&15))<<((code>>4)+6);
}
/* RFC 4880 section 3.7.1.3 counts octets, including the repeated salt. */
static void derive(Buf *desc,int cipher,byte *key)
{
    int mode=one(desc),md=one(desc);
    if (mode!=0 && mode!=1 && mode!=3) pgp_fail("unsupported S2K mode");
    Buf unit={0};
    if (mode) append(&unit,take(desc,8));
    unsigned count=mode==3?iterations(one(desc)):0;
    str(&unit,password());
    if (unit.n>count) count=unit.n;
    size_t len=unit.n;
    if (len && len<4096 && count>4096) {
        reserve(&unit,8192);
        while (unit.n<4096) {
            memcpy(unit.p+unit.n,unit.p,len);
            unit.n+=len;
        }
    }
    const struct od_digest *d=digest(md);
    for (int i=0,need=keysize(cipher);need>0;i++) {
        struct od_ctx c;
        byte h[64]={0};
        od_init(&c,d);
        od_update(&c,h,i);
        for (unsigned left=count;left;) {
            size_t n=left<unit.n?left:unit.n;
            od_update(&c,unit.p,n);
            left-=n;
        }
        od_final(&c,h,0);
        int n=need<d->size?need:d->size;
        memcpy(key,h,n); key+=n; need-=n;
    }
}
static Buf s2k(void)
{
    Buf b={0};
    byte salt[8];
    rng(NULL,salt,8);
    oct(&b,3); oct(&b,opt.s2k); put(&b,salt,8); oct(&b,opt.count);
    return b;
}
static unsigned checksum(Buf b)
{
    unsigned v=0;
    for (size_t i=0;i<b.n;i++) v+=b.p[i];
    return v&65535;
}
/* GnuPG can store an Ed25519 seed or Curve25519 scalar as an opaque
   256-bit string, retaining leading zero bits. In both cases unlock()
   checks the resulting public key before using the secret. */
static void curve_secret(Buf *material,byte *value)
{
    if (material->n==34 && material->p[0]==1 && !material->p[1]) {
        take(material,2);
        memcpy(value,take(material,32).p,32);
    } else pad(mpi(material),value,32);
}
static void unlock(Key *k,byte *ed)
{
    Buf v=k->secret;
    if (!v.n) pgp_fail("No secret key");
    int usage=one(&v);
    if (usage==254 || usage==255) {
        int cipher=one(&v);
        byte key[32];
        derive(&v,cipher,key);
        Buf iv=take(&v,16);
        v=cfb(cipher,key,iv.p,v,0);
    } else if (usage) pgp_fail("unsupported secret key protection");
    size_t n=usage==254?20:2;
    if (v.n<n) pgp_fail("bad secret key");
    Buf material=take(&v,v.n-n);
    if (usage==254) {
        byte h[20];
        pgp_hash(2,material,(Buf){0},h);
        if (memcmp(v.p,h,20)) pgp_fail("Bad passphrase");
    } else if (getnum(&v,2)!=checksum(material)) pgp_fail("bad secret key checksum");
    if (k->alg==22 && ed) {
        byte seed[32],pub[32];
        curve_secret(&material,seed);
        crypto_ed25519_key_pair(ed,pub,seed);
        if (memcmp(k->point.p+1,pub,32)) pgp_fail("bad secret key");
    } else if (k->alg==18 && k->kdf && ed) {
        byte scalar[32],pub[32];
        curve_secret(&material,scalar);
        for (int i=0;i<32;i++) ed[i]=scalar[31-i];
        crypto_x25519_public_key(pub,ed);
        if (crypto_verify32(pub,k->point.p+1)) pgp_fail("bad secret key");
    } else if (k->alg>=1 && k->alg<=3) {
        mbedtls_rsa_context *r=&k->rsa;
        readmpi(&r->D,mpi(&material)); readmpi(&r->P,mpi(&material)); readmpi(&r->Q,mpi(&material));
        mpi(&material);
        if (mbedtls_rsa_deduce_crt(&r->P,&r->Q,&r->D,&r->DP,&r->DQ,&r->QP) ||
            mbedtls_rsa_check_privkey(r)) pgp_fail("bad secret key");
    } else pgp_fail("unsupported secret key");
    if (material.n) pgp_fail("invalid secret key");
}
/* Curve25519Legacy ECDH, RFC 9580 sections 11.4-11.5. */
static void kek(Key *k,byte *secret,byte *peer,byte *out)
{
    byte shared[32],zero[32]={0};
    crypto_x25519(shared,secret,peer);
    if (!crypto_verify32(shared,zero)) pgp_fail("invalid ECDH point");
    Buf b={0};
    num(&b,1,4); put(&b,shared,32);
    oct(&b,sizeof cvoid_bytes); put(&b,cvoid_bytes,sizeof cvoid_bytes);
    oct(&b,18); oct(&b,3); oct(&b,1); oct(&b,k->kdf); oct(&b,k->wrap);
    str(&b,"Anonymous Sender    "); put(&b,k->fp,20);
    pgp_hash(k->kdf,b,(Buf){0},out);
}

/* RFC 3394 wraps at most five 64-bit words for the AES session keys here.
   The tree supplies the AES block cipher but has no compiled NIST KW module. */
static void wrap_key(Key *k,byte *key,byte *buf,int words,int encrypt)
{
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int bits=keysize(k->wrap)*8;
    if (encrypt?mbedtls_aes_setkey_enc(&aes,key,bits):mbedtls_aes_setkey_dec(&aes,key,bits))
        pgp_fail("invalid wrapping key");
    for (int j=0;j<6*words;j++) {
        int t=encrypt?j+1:6*words-j;
        byte block[16],*r=buf+8*(1+(t-1)%words);
        memcpy(block,buf,8); memcpy(block+8,r,8);
        if (!encrypt) block[7]^=t;
        if (mbedtls_aes_crypt_ecb(&aes,encrypt?MBEDTLS_AES_ENCRYPT:MBEDTLS_AES_DECRYPT,block,block))
            pgp_fail("key wrap failed");
        if (encrypt) block[7]^=t;
        memcpy(buf,block,8); memcpy(r,block+8,8);
    }
    mbedtls_aes_free(&aes);
}
static void ecdh_encrypt(Key *k,Buf *session,Buf info)
{
    byte secret[32],point[33]={64},key[64],wrapped[48];
    rng(NULL,secret,32);
    crypto_x25519_public_key(point+1,secret);
    kek(k,secret,k->point.p+1,key);
    putmpi(session,(Buf){point,33});
    int padlen=8-info.n%8;
    int n=8+info.n+padlen;
    memset(wrapped,0xa6,8); memcpy(wrapped+8,info.p,info.n);
    memset(wrapped+8+info.n,padlen,padlen);
    wrap_key(k,key,wrapped,n/8-1,1);
    oct(session,n); put(session,wrapped,n);
}
static size_t ecdh_decrypt(Key *k,Buf session,byte *info)
{
    byte secret[32],key[64],wrapped[48];
    unlock(k,secret);
    Buf point=mpi(&session);
    int n=one(&session);
    if (point.n!=33 || *point.p!=64 || session.n!=n || n<32 || n>48 || n%8)
        pgp_fail("invalid ECDH session key");
    kek(k,secret,point.p+1,key);
    memcpy(wrapped,session.p,n);
    wrap_key(k,key,wrapped,n/8-1,0);
    unsigned bad=0;
    for (int i=0;i<8;i++) bad|=wrapped[i]^0xa6;
    int padlen=wrapped[n-1];
    if (!padlen || padlen>n-8) pgp_fail("decryption failed: Bad session key");
    for (int i=0;i<padlen;i++) bad|=wrapped[n-1-i]^padlen;
    if (bad) pgp_fail("decryption failed: Bad session key");
    memcpy(info,wrapped+8,n-8-padlen);
    return n-8-padlen;
}
static Buf seal(Buf data,Key *recipient)
{
    Buf out={0},session={0},plain={0},body={0};
    byte key[32],iv[16]={0},h[20],prefix[16];
    int cipher=opt.cipher;
    if (recipient) {
        mbedtls_rsa_context *r=&recipient->rsa;
        byte enc[1024];
        int n=keysize(cipher);
        rng(NULL,key,n);
        Buf info={0};
        oct(&info,cipher); put(&info,key,n); num(&info,checksum((Buf){key,n}),2);
        oct(&session,3); put(&session,recipient->fp+12,8); oct(&session,recipient->alg);
        if (recipient->kdf) ecdh_encrypt(recipient,&session,info);
        else {
            if (mbedtls_rsa_pkcs1_encrypt(r,rng,NULL,info.n,info.p,enc)) pgp_fail("encryption failed");
            putmpi(&session,(Buf){enc,r->len});
        }
        packet(&out,1,session);
    } else {
        if (!*password()) pgp_fail("error creating passphrase: Invalid passphrase");
        Buf desc=s2k();
        oct(&session,4); oct(&session,cipher); append(&session,desc);
        derive(&desc,cipher,key); packet(&out,3,session);
    }
    pgp_status("BEGIN_ENCRYPTION 2 %d",cipher);
    rng(NULL,prefix,16);
    put(&plain,prefix,16); put(&plain,prefix+14,2); append(&plain,data);
    num(&plain,0xd314,2); pgp_hash(2,plain,(Buf){0},h); put(&plain,h,20);
    oct(&body,1); append(&body,cfb(cipher,key,iv,plain,1));
    packet(&out,18,body);
    pgp_status("END_ENCRYPTION");
    return out;
}
static Buf unseal(int tag,Buf session,Buf body)
{
    byte key[32],iv[16]={0},h[20];
    int cipher;
    if (tag==3) {
        if (one(&session)!=4) pgp_fail("unsupported session key version");
        cipher=one(&session); keysize(cipher);
        if (!opt.quiet) pgp_msg("%s.CFB encrypted data",cipher==7?"AES":cipher==8?"AES192":"AES256");
        derive(&session,cipher,key);
        if (session.n) {
            Buf sk=cfb(cipher,key,iv,session,0);
            cipher=one(&sk);
            if (sk.n!=keysize(cipher)) pgp_fail("decryption failed: Bad session key");
            memcpy(key,sk.p,sk.n);
        }
        if (!opt.quiet) pgp_msg("encrypted with 1 passphrase");
    } else {
        if (one(&session)!=3) pgp_fail("unsupported session key version");
        Buf id=take(&session,8);
        int alg=one(&session);
        Key *k=pgp_keys;
        while (k && (!k->secret.n || memcmp(k->fp+12,id.p,8))) k=k->next;
        if (!k || k->alg!=alg || (alg!=1 && alg!=2 && !k->kdf)) pgp_fail("decryption failed: No secret key");
        byte enc[1024],info[1024];
        size_t n;
        if (k->kdf) n=ecdh_decrypt(k,session,info);
        else {
            unlock(k,NULL);
            pad(mpi(&session),enc,k->rsa.len);
            if (mbedtls_rsa_pkcs1_decrypt(&k->rsa,rng,NULL,&n,enc,info,sizeof info))
                pgp_fail("decryption failed: Bad session key");
        }
        if (n<3 ||
            info[0]<7 || info[0]>9 || n!=keysize(info[0])+3 ||
            checksum((Buf){info+1,n-3})!=((info[n-2]<<8)|info[n-1]))
            pgp_fail("decryption failed: Bad session key");
        cipher=info[0]; memcpy(key,info+1,n-3);
    }
    if (one(&body)!=1 || body.n<40) pgp_fail("invalid encrypted data");
    pgp_status("BEGIN_DECRYPTION");
    Buf plain=cfb(cipher,key,iv,body,0);
    Buf signed_data=take(&plain,plain.n-20);
    pgp_hash(2,signed_data,(Buf){0},h);
    if (memcmp(signed_data.p+14,signed_data.p+16,2)) pgp_fail("decryption failed: Bad session key");
    if (memcmp(signed_data.p+signed_data.n-2,"\xd3\x14",2) || memcmp(plain.p,h,20)) {
        pgp_status("BADMDC"); pgp_fail("WARNING: encrypted message has been manipulated!");
    }
    take(&signed_data,18); signed_data.n-=2;
    pgp_status("DECRYPTION_OKAY"); pgp_status("GOODMDC"); pgp_status("END_DECRYPTION");
    return signed_data;
}
static Buf decompress(Buf data)
{
    int mode=one(&data);
    if (!mode) return data;
    if (mode>2) pgp_fail("unsupported compression algorithm");
    z_stream z={0};
    if (inflateInit2(&z,mode==1?-15:15)!=Z_OK) pgp_fail("inflate failed");
    z.next_in=data.p; z.avail_in=data.n;
    Buf out={0};
    for (;;) {
        byte work[16384];
        z.next_out=work; z.avail_out=sizeof work;
        int rc=inflate(&z,Z_NO_FLUSH);
        put(&out,work,sizeof work-z.avail_out);
        if (rc==Z_STREAM_END) break;
        if (rc!=Z_OK) pgp_fail("invalid compressed data");
    }
    inflateEnd(&z);
    return out;
}
static Buf compress_data(Buf data)
{
    if (!opt.compression) return data;
    z_stream z={0};
    if (deflateInit2(&z,6,Z_DEFLATED,opt.compression==1?-15:15,8,Z_DEFAULT_STRATEGY)!=Z_OK)
        pgp_fail("compression failed");
    Buf body={0},out={0};
    oct(&body,opt.compression);
    reserve(&body,deflateBound(&z,data.n));
    z.next_in=data.p; z.avail_in=data.n; z.next_out=body.p+1; z.avail_out=body.cap-1;
    if (deflate(&z,Z_FINISH)!=Z_STREAM_END || z.total_out>=LIMIT) pgp_fail("compression failed");
    body.n+=z.total_out; deflateEnd(&z);
    packet(&out,8,body);
    return out;
}

static Buf make_signature(Key *k,int type,Buf data,byte *secret)
{
    Signature s={.type=type,.alg=k->alg,.md=opt.digest,.when=time(NULL)};
    if (s.md<8 || (s.alg==22 && s.md==11)) pgp_fail("weak signature digest");
    Buf a={0},b={0},out={0};
    oct(&a,22); oct(&a,33); oct(&a,4); put(&a,k->fp,20);
    oct(&a,5); oct(&a,2); num(&a,s.when,4);
    if (type==24) { oct(&a,2); oct(&a,27); oct(&a,12); }
    if (type==19) {
        oct(&a,2); oct(&a,27); oct(&a,k->flags);
        put(&a,"\x04\x0b\x09\x08\x07\x04\x15\x0a\x09\x08\x02\x1e\x01",13);
    }
    oct(&b,4); oct(&b,type); oct(&b,k->alg); oct(&b,s.md);
    num(&b,a.n,2); append(&b,a);
    s.header=b;
    byte h[64],sig[1024];
    sighash(s,data,h);
    num(&b,10,2); oct(&b,9); oct(&b,16); put(&b,k->fp+12,8);
    put(&b,h,2);
    if (k->alg==22) {
        crypto_ed25519_sign(sig,secret,h,digest(s.md)->size);
        putmpi(&b,(Buf){sig,32}); putmpi(&b,(Buf){sig+32,32});
    } else {
        if (mbedtls_rsa_pkcs1_sign(&k->rsa,rng,NULL,mdtype(s.md),digest(s.md)->size,h,sig))
            pgp_fail("signing failed");
        putmpi(&b,(Buf){sig,k->rsa.len});
    }
    packet(&out,2,b);
    if (type<=1) pgp_status("SIG_CREATED %c %d %d %02x %u %s",opt.cmd==PGP_CLEAR?'C':opt.cmd==PGP_DETACH?'D':'S',
                         k->alg,s.md,type,s.when,k->fpr);
    return out;
}
static void write_mpi(Buf *b,mbedtls_mpi *m)
{
    byte v[1024];
    size_t n=mbedtls_mpi_size(m);
    if (n>sizeof v || mbedtls_mpi_write_binary(m,v,n)) pgp_fail("invalid RSA parameter");
    putmpi(b,(Buf){v,n});
}
static Buf protect(Buf pub,Buf material,char *pass)
{
    Buf body={0};
    append(&body,pub);
    if (*pass) {
        byte iv[16],key[32],h[20];
        rng(NULL,iv,16);
        Buf desc=s2k();
        oct(&body,254); oct(&body,9); append(&body,desc); put(&body,iv,16);
        derive(&desc,9,key);
        pgp_hash(2,material,(Buf){0},h); put(&material,h,20);
        append(&body,cfb(9,key,iv,material,1));
    } else {
        oct(&body,0); append(&body,material); num(&body,checksum(material),2);
    }
    return body;
}
static Buf pgp_generate(int argc,char **args)
{
    if (!argc || argc>4 || !*args[0] || strlen(args[0])>4096) pgp_fail("invalid user ID");
    char *algo=argc>1?args[1]:"default";
    if (argc>3 && strcmp(args[3],"0") && strcmp(args[3],"never")) pgp_fail("unsupported expiration");
    int with_subkey=!strcasecmp(algo,"default") && (argc<3 || !strcasecmp(args[2],"default"));
    int ed=!strcasecmp(algo,"ed25519") || !strcasecmp(algo,"default");
    int bits=!strcasecmp(algo,"rsa2048")?2048:!strcasecmp(algo,"rsa4096")?4096:3072;
    if (!ed && strcasecmp(algo,"default") && strcasecmp(algo,"rsa") &&
        strcasecmp(algo,"rsa3072") && bits==3072) pgp_fail("unsupported key algorithm");
    char *pass=password();
    Buf pub={0},material={0},body={0},block={0},data={0};
    oct(&pub,4); num(&pub,time(NULL),4); oct(&pub,ed?22:1);
    byte sk[64]={0};
    mbedtls_rsa_context rsa;
    if (ed) {
        byte seed[32],point[33]={64};
        rng(NULL,seed,32); putmpi(&material,(Buf){seed,32});
        crypto_ed25519_key_pair(sk,point+1,seed);
        oct(&pub,sizeof edoid); put(&pub,edoid,sizeof edoid); putmpi(&pub,(Buf){point,33});
    } else {
        mbedtls_rsa_init(&rsa);
        if (mbedtls_rsa_gen_key(&rsa,rng,NULL,bits,65537)) pgp_fail("key generation failed");
        write_mpi(&pub,&rsa.N); write_mpi(&pub,&rsa.E);
        write_mpi(&material,&rsa.D); write_mpi(&material,&rsa.Q);
        write_mpi(&material,&rsa.P); write_mpi(&material,&rsa.QP);
    }
    Key *k=parsekey(pub,0);
    if (!ed && mbedtls_rsa_copy(&k->rsa,&rsa)) pgp_fail("key generation failed");
    k->flags=ed || (argc>2 && !strcmp(args[2],"sign"))?3:15;
    body=protect(pub,material,pass);
    packet(&block,5,body);
    Buf uid={(byte *)args[0],strlen(args[0])};
    packet(&block,13,uid);
    keyprefix(&data,pub); oct(&data,180); num(&data,uid.n,4); append(&data,uid);
    append(&block,make_signature(k,19,data,sk));
    if (with_subkey) {
        byte scalar[32],rev[32],point[33]={64};
        rng(NULL,scalar,32);
        scalar[0]&=248; scalar[31]=(scalar[31]&127)|64;
        crypto_x25519_public_key(point+1,scalar);
        for (int i=0;i<32;i++) rev[i]=scalar[31-i];
        Buf sub={0},sec={0},binding={0};
        oct(&sub,4); num(&sub,k->created,4); oct(&sub,18);
        oct(&sub,sizeof cvoid_bytes); put(&sub,cvoid_bytes,sizeof cvoid_bytes);
        putmpi(&sub,(Buf){point,33}); num(&sub,0x03010807,4);
        putmpi(&sec,(Buf){rev,32});
        packet(&block,7,protect(sub,sec,pass));
        keyprefix(&binding,pub); keyprefix(&binding,sub);
        append(&block,make_signature(k,24,binding,sk));
    }
    return block;
}
static char *secretpath;
static void loadring(char *path,int secret)
{
    struct stat st;
    if (lstat(path,&st)) {
        if (errno!=ENOENT) pgp_fail(strerror(errno));
        if (opt.verifier) pgp_msg("keyblock resource '%s': No such file or directory",path);
        return;
    }
    if (secret && (!S_ISREG(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&077)))
        pgp_fail("unsafe secret keyring permissions");
    Buf in=pgp_readfile(path);
    if (!in.n) return;
    if (in.n>=12 && !memcmp(in.p+8,"KBXf",4)) {
        while (in.n) {
            Buf record=in;
            unsigned n=getnum(&record,4);
            if (n<5) pgp_fail("invalid keybox");
            record=take(&in,n); take(&record,4);
            if (one(&record)!=2) continue;
            take(&record,3);
            unsigned off=getnum(&record,4),size=getnum(&record,4);
            if (off>n || size>n-off) pgp_fail("invalid keybox");
            parsekeys((Buf){record.p-16+off,size});
        }
    } else parsekeys(decode(in));
}
static void storekeys(char *path,Buf data)
{
    if (!data.n) return;
    int fd=open(path,O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC,0600);
    struct stat st;
    if (fd<0 || fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid!=geteuid() ||
        st.st_nlink!=1 || (st.st_mode&077) || flock(fd,LOCK_EX)) pgp_fail("cannot update keyring");
    writeall(fd,data);
    if (close(fd)) pgp_fail("keyring write failed");
}
static void importkeys(Buf in)
{
    Key **start=tail;
    parsekeys(in);
    if (!*start) nodata(0);
    int count=0,added=0,secrets=0,priv=0;
    Buf pub={0},sec={0};
    for (Key *k=*start;k;k=k->next) {
        if (k!=k->primary) continue;
        count++;
        if (!k->valid || !k->uid) { pgp_msg("key %s: no valid user IDs",k->fpr+24); continue; }
        int existing=0,have_secret=0;
        for (Key *p=pgp_keys;p!=k;p=p->next) if (!strcmp(p->fpr,k->fpr)) {
            existing=1;
            if (p->secret.n) have_secret=1;
        }
        if (!existing) { append(&pub,k->block); added++; }
        if (k->secret.n) {
            secrets++;
            if (!have_secret) { append(&sec,k->private_block); priv++; }
        }
        if (opt.cmd==PGP_GENERATE) pgp_status("KEY_CREATED P %s",k->fpr);
        else {
            if (!opt.quiet) pgp_msg("key %s: public key \"%s\" %s",k->fpr+24,k->uid,existing?"not changed":"imported");
            if (!existing) pgp_status("IMPORTED %s %s",k->fpr+24,k->uid);
            pgp_status("IMPORT_OK %d %s",!existing,k->fpr);
        }
    }
    if (!opt.dry) {
        if (pub.n && strlen(opt.ring)>=4 && !strcmp(opt.ring+strlen(opt.ring)-4,".kbx"))
            pgp_fail("writing keyboxes is unsupported");
        storekeys(opt.ring,pub); storekeys(secretpath,sec);
    }
    if (opt.cmd==PGP_GENERATE) {
        if (!priv) pgp_fail("key generation failed");
        return;
    }
    if (!opt.quiet) {
        pgp_msg("Total number processed: %d",count);
        if (added) pgp_msg("              imported: %d",added);
        if (count>added) pgp_msg("             unchanged: %d",count-added);
        if (secrets) pgp_msg("      secret keys read: %d",secrets);
        if (priv) pgp_msg("  secret keys imported: %d",priv);
    }
    pgp_status("IMPORT_RES %d 0 %d 0 %d 0 0 0 0 %d %d %d 0 0 0",count,added,count-added,secrets,priv,secrets-priv);
}
static void showkey(Key *k,int secret)
{
    int sub=k!=k->primary;
    char *tag=secret?(sub?"ssb":"sec"):(sub?"sub":"pub");
    char *uid=k->uid;
    char caps[10]={0};
    if (k->flags&2) strcat(caps,"s");
    if (k->flags&1) strcat(caps,"c");
    if (k->flags&12) strcat(caps,"e");
    if (k->flags&32) strcat(caps,"a");
    if (opt.colon) {
        char expiry[16]="";
        if (k->expires) snprintf(expiry,sizeof expiry,"%u",k->expires);
        printf("%s:%s:%d:%d:%s:%u:%s:::::%s",tag,k->revoked?"r":"-",k->bits,k->alg,k->fpr+24,k->created,expiry,caps);
        if (!sub) {
            int flags=0;
            for (Key *p=k;p && p->primary==k;p=p->next) flags|=p->flags;
            if (flags&2) putchar('S');
            if (flags&1) putchar('C');
            if (flags&12) putchar('E');
            if (flags&32) putchar('A');
        }
        printf(":::::%s:::0:\nfpr:::::::::%s:\n",k->alg==22?"ed25519":k->alg==18?"cv25519":"",k->fpr);
        if (uid) {
            byte h[20];
            pgp_hash(3,(Buf){(byte *)uid,strlen(uid)},(Buf){0},h);
            printf("uid:-::::%u::%s::",k->created,hex(h,20));
            for (;*uid;uid++) if (*uid==':') printf("\\x3a"); else putchar(*uid);
            puts("::::::::::0:");
        }
    } else {
        printf("%s   ",tag);
        if (k->alg==22 || k->alg==18) printf("%s",k->alg==22?"ed25519":"cv25519");
        else printf("%s%d",k->alg==19?"nistp":"rsa",k->bits);
        printf(" %s [",datefmt(k->created,0));
        for (char *p=caps;*p;p++) putchar(*p-'a'+'A');
        puts("]");
        if (!sub || opt.fingerprint>1) printf("      %s\n",k->fpr);
        if (uid) printf("uid           [ unknown] %s\n",uid);
    }
}
static void listkeys(Key *start,int n,char **args)
{
    int secret=opt.cmd==PGP_SECRET || opt.cmd==PGP_SECLIST;
    int exporting=opt.cmd==PGP_SECRET || opt.cmd==PGP_EXPORT;
    Buf out={0};
    int count=0;
    for (Key *k=start;k;k=k->next) {
        if (k!=k->primary || (secret && !k->secret.n) || (!secret && k->secret.n && opt.cmd!=PGP_SHOW)) continue;
        int match=!n;
        for (int i=0;i<n;i++) if (pgp_matches(k,args[i])) match=1;
        if (!match) continue;
        if (exporting) {
            append(&out,secret?k->private_block:k->block);
            pgp_status("EXPORTED %s",k->fpr);
        } else {
            if (!count && !opt.colon && !n && opt.cmd!=PGP_SHOW) {
                puts(opt.ring);
                for (size_t j=0;j<strlen(opt.ring);j++) putchar('-');
                putchar('\n');
            }
            for (Key *p=k;p && p->primary==k;p=p->next) showkey(p,secret);
            if (!opt.colon) putchar('\n');
        }
        count++;
    }
    if (exporting) {
        if (!count) pgp_msg("WARNING: nothing exported");
        else pgp_output(opt.armor?armor(out,secret?"PRIVATE KEY BLOCK":"PUBLIC KEY BLOCK"):out,NULL);
        pgp_status("EXPORT_RES %d %d %d",count,secret?count:0,count);
    } else if (!count && n) pgp_fail(secret?"error reading key: No secret key":"error reading key: No public key");
}

static Key *pgp_selectkey(int sign)
{
    const char *name=sign?opt.user:opt.recipient;
    Key *found=NULL;
    if (!sign && !name) pgp_fail("no valid addressees");
    for (Key *k=pgp_keys;k;k=k->next) {
        if (!usable(k) || !usable(k->primary) || (!pgp_matches(k,name) && !pgp_matches(k->primary,name))) continue;
        if (sign) {
            if (k->secret.n && (k->flags&2) && (k->alg==1 || k->alg==3 || k->alg==22)) return k;
        } else if ((k->flags&12) && (k->alg==1 || k->alg==2 || k->kdf)) {
            if (found && strcmp(found->primary->fpr,k->primary->fpr)) pgp_fail("ambiguous recipient");
            found=k;
        }
    }
    if (!found) {
        if (sign) {
            if (!opt.user) pgp_msg("no default secret key: No secret key");
            else pgp_msg("skipped \"%s\": No secret key",opt.user);
            pgp_fail("signing failed: No secret key");
        }
        pgp_msg("%s: skipped: No public key",name);
        pgp_fail("encryption failed: No public key");
    }
    if (!opt.trust && !found->primary->secret.n && strcasecmp(name,found->primary->fpr))
        pgp_fail("encryption failed: Unusable public key");
    return found;
}
static void pgp_create(Buf data)
{
    Buf signed_packet={0},out={0};
    int clear=opt.cmd==PGP_CLEAR,text=opt.text || clear;
    if (opt.sign) {
        Key *k=pgp_selectkey(1);
        byte secret[64];
        unlock(k,secret);
        pgp_status("BEGIN_SIGNING H%d",opt.digest);
        signed_packet=make_signature(k,text,text?pgp_canonical(data,clear):data,secret);
        if (clear || opt.cmd==PGP_DETACH) {
            if (clear) {
                str(&out,"-----BEGIN PGP SIGNED MESSAGE-----\nHash: ");
                str(&out,hashes[opt.digest]); str(&out,"\n\n");
                while (data.n) {
                    Buf l=pgp_line(&data);
                    if (first(l,"-")) str(&out,"- ");
                    append(&out,l); oct(&out,'\n');
                }
            }
            append(&out,clear || opt.armor?armor(signed_packet,"SIGNATURE"):signed_packet);
            pgp_output(out,clear || opt.armor?".asc":".sig");
            return;
        }
        Buf pre={0};
        oct(&pre,3); oct(&pre,text); oct(&pre,opt.digest); oct(&pre,k->alg);
        put(&pre,k->fp+12,8); oct(&pre,1);
        packet(&out,4,pre);
    }
    Buf literal={0};
    char *name=opt.name && strcmp(opt.name,"-")?opt.name:"";
    if (strrchr(name,'/')) name=strrchr(name,'/')+1;
    size_t n=strlen(name);
    if (n>255) pgp_fail("file name too long");
    oct(&literal,text?'t':'b'); oct(&literal,n); str(&literal,name); num(&literal,time(NULL),4);
    append(&literal,text?pgp_canonical(data,0):data);
    packet(&out,11,literal); append(&out,signed_packet);
    out=compress_data(out);
    if (opt.cmd==PGP_ENCRYPT || opt.sym) out=seal(out,opt.cmd==PGP_ENCRYPT?pgp_selectkey(0):NULL);
    pgp_output(opt.armor?armor(out,"MESSAGE"):out,opt.armor?".asc":".gpg");
}
static Buf detached(int n,char **args)
{
    Buf data={0};
    if (n>1) {
        for (int i=1;i<n;i++) append(&data,pgp_readfile(args[i]));
    } else {
        const char *path=opt.name;
        size_t len=path?strlen(path):0;
        if (len>4 && (!strcmp(path+len-4,".sig") || !strcmp(path+len-4,".asc"))) {
            char *p=strndup(path,len-4);
            if (p && !access(p,R_OK)) return pgp_readfile(p);
        }
        if (opt.verifier) { pgp_msg("no signed data"); pgp_fail("can't hash datafile: No data"); }
        data=pgp_readfile(NULL);
    }
    return data;
}
static void process(Buf input,int n,char **args)
{
    Buf data={0};
    int clear=first(input,"-----BEGIN PGP SIGNED MESSAGE-----"),literal=0,checked=0,external=0;
    if (clear) {
        if (n>1) pgp_fail("not a detached signature");
        pgp_line(&input);
        while (input.n && pgp_line(&input).n) {}
        while (input.n && !first(input,"-----BEGIN PGP SIGNATURE-----")) {
            Buf l=pgp_line(&input);
            if (first(l,"- ")) take(&l,2);
            append(&data,l); oct(&data,'\n');
        }
    }
    Buf in=decode(input);
    int depth=0,onepass=0;
    unsigned packets=0;
    while (in.n) {
        if (++packets>1024) pgp_fail("too many packets");
        Buf b,prev=in;
        int tag=nextpacket(&in,&b);
        if (opt.cmd==PGP_PACKETS) {
            printf("# off=%zu ctb=%02x tag=%d hlen=%zu plen=%zu%s\n",input.n>=prev.n?input.n-prev.n:0,
                   prev.p[0],tag,prev.n-in.n-b.n,b.n,prev.p[0]&64?" new-ctb":"");
            if (tag==2) {
                Signature s=pgp_signature(b);
                printf(":signature packet: algo %d, keyid %s\n",s.alg,s.issuer.n?hex(s.issuer.p+s.issuer.n-8,8):"0000000000000000");
                printf("\tversion 4, created %u, md5len 0, sigclass 0x%02x\n\tdigest algo %d, begin of digest %02x %02x\n",
                       s.when,s.type,s.md,s.check.p[0],s.check.p[1]);
            } else if (tag==11) {
                int mode=one(&b); Buf filename=take(&b,one(&b));
                printf(":literal data packet:\n\tmode %c (%X), created %u, name=\"%.*s\",\n",mode,mode,getnum(&b,4),(int)filename.n,filename.p);
                printf("\traw data: %zu bytes\n",b.n);
            } else if (tag==8) {
                if (++depth>5) pgp_fail("too many nested packets");
                printf(":compressed packet: algo=%d\n",b.n?b.p[0]:0);
                in=decompress(b);
            } else printf(":%s packet:\n",tag==6?"public key":tag==13?"user ID":tag==18?"encrypted data":tag==3?"symkey enc":"unknown");
            continue;
        }
        if (tag==10 && b.n==3 && first(b,"PGP")) continue;
        if (tag==8 || tag==1 || tag==3) {
            if (++depth>5 || checked || literal || clear || onepass) pgp_fail("unexpected packet");
            if (tag==8) {
                if (in.n) pgp_fail("trailing data");
                in=decompress(b);
            } else {
                Buf body;
                if (opt.cmd==PGP_VERIFY || !in.n || nextpacket(&in,&body)!=18 || in.n) pgp_fail("unexpected encrypted data");
                in=unseal(tag,b,body);
            }
        } else if (tag==4) {
            if (clear || literal || checked || b.n!=13 || *b.p!=3) pgp_fail("unexpected signature packet");
            onepass++;
        } else if (tag==11) {
            if (n>1 || clear || literal || checked) pgp_fail("unexpected literal data");
            literal=1;
            int mode=one(&b);
            take(&b,one(&b)); unsigned when=getnum(&b,4);
            pgp_status("PLAINTEXT %02X %u ",mode,when);
            pgp_status("PLAINTEXT_LENGTH %zu",b.n);
            data=b;
        } else if (tag==2) {
            if (!literal && !clear && !external) { data=detached(n,args); external=1; }
            pgp_verify(b,data,clear); checked++;
            if (onepass) onepass--;
        } else pgp_fail("unexpected packet");
    }
    if (opt.cmd==PGP_PACKETS) return;
    if (onepass || (!checked && (opt.cmd==PGP_VERIFY || !literal))) pgp_fail("no signature found");
    if ((literal || clear) && (opt.cmd!=PGP_VERIFY || opt.output)) pgp_output(data,NULL);
}
static int hashid(char *name)
{
    for (int i=1;i<=11;i++) if (hashes[i] &&
        !strcasecmp(name,i==3?"RIPEMD160":hashes[i])) return i;
    pgp_msg("invalid hash algorithm '%s'",name); pgp_finish(2);
    return 0;
}
static void print_hash(char *path)
{
    if (path && !strcmp(path,"-")) pgp_fail("-: No such file or directory");
    Buf b=pgp_readfile(path);
    int order[]={1,2,3,11,8,9,10};
    for (int j=0;j<7;j++) {
        int id=order[j];
        if (opt.hash && hashid(opt.hash)!=id) continue;
        byte h[64]; pgp_hash(id,b,(Buf){0},h);
        int size=digest(id)->size;
        if (opt.colon) {
            printf("%s:%d:%s:\n",path?path:"",id,hex(h,size)); continue;
        }
        int start=0;
        if (path) start=printf("%s: ",path);
        if (!opt.hash) {
            start+=printf("%6s = ",hashes[id]);
        }
        int width=size==16?1:size==20?2:4,col=start;
        for (int i=0;i<size;i++) {
            if (i && i%width==0) {
                if (col+1+width*2>79) { printf("\n%*s",start,""); col=start; }
                else { putchar(' '); col++; if (width<4 && i==size/2) { putchar(' '); col++; } }
            }
            printf("%02X",h[i]); col+=2;
        }
        putchar('\n');
    }
}

/* GnuPG stops parsing at the first operand. Its option abbreviations and
   combined command switches are handled here, independently of getopt. */
enum option_code { PGP_HELP=100,PGP_VERSION,PGP_DUMP,PGP_HOME,PGP_RING,PGP_OUT,PGP_PASS,PGP_PASSFILE,PGP_PASSFD,
    PGP_STATUS,PGP_USER,PGP_RECIP,PGP_YES,PGP_QUIET,PGP_COLON,PGP_ASCII,PGP_FINGER,PGP_DRY,PGP_TRUST,PGP_TEXTMODE,
    PGP_MD,PGP_CIPHER,PGP_S2KMD,PGP_S2KCOUNT,PGP_COMPRESS,PGP_LEVEL,PGP_PRINTMD,PGP_IGNORE,PGP_IMPORTOPT,PGP_LISTOPT,
    PGP_EVEN,PGP_NOARMOR };
struct option_spec { const char *name; char letter; int code,arg; };
static const struct option_spec options[]={
    {"help",'h',PGP_HELP},{"version",0,PGP_VERSION},{"dump-options",0,PGP_DUMP},
    {"homedir",0,PGP_HOME,1},{"keyring",0,PGP_RING,1},{"output",'o',PGP_OUT,1},
    {"status-fd",0,PGP_STATUS,1},{"quiet",'q',PGP_QUIET},{"verbose",'v',PGP_IGNORE},
    {"weak-digest",0,PGP_EVEN,1},{"enable-special-filenames",0,PGP_IGNORE},
    { "verify",0,PGP_VERIFY },{"decrypt",'d',PGP_DECRYPT},{"symmetric",'c',PGP_SYMMETRIC},
    {"sign",'s',PGP_SIGN},{"detach-sign",'b',PGP_DETACH},{"clear-sign",0,PGP_CLEAR},{"clearsign",0,PGP_CLEAR},
    {"encrypt",'e',PGP_ENCRYPT},{"store",0,PGP_STORE},{"list-packets",0,PGP_PACKETS},
    {"import",0,PGP_IMPORT},{"export",0,PGP_EXPORT},{"export-secret-keys",0,PGP_SECRET},
    {"show-keys",0,PGP_SHOW},{"list-keys",'k',PGP_LIST},{"list-public-keys",0,PGP_LIST},
    {"list-secret-keys",'K',PGP_SECLIST},{"fingerprint",0,PGP_FINGER},{"with-fingerprint",0,PGP_FINGER},
    {"quick-generate-key",0,PGP_GENERATE},{"quick-gen-key",0,PGP_GENERATE},
    {"armor",'a',PGP_ASCII},{"armour",0,PGP_ASCII},{"no-armor",0,PGP_NOARMOR},{"no-armour",0,PGP_NOARMOR},
    {"dearmor",0,PGP_UNARMOR},{"dearmour",0,PGP_UNARMOR},{"enarmor",0,PGP_ARMOR},{"enarmour",0,PGP_ARMOR},
    {"print-md",0,PGP_PRINTMD},{"print-mds",0,PGP_HASH},{"with-colons",0,PGP_COLON},
    {"passphrase",0,PGP_PASS,1},{"passphrase-file",0,PGP_PASSFILE,1},{"passphrase-fd",0,PGP_PASSFD,1},
    {"pinentry-mode",0,PGP_IGNORE,1},{"batch",0,PGP_IGNORE},{"yes",0,PGP_YES},{"no",0,PGP_IGNORE},
    {"no-tty",0,PGP_IGNORE},{"no-options",0,PGP_IGNORE},{"no-default-keyring",0,PGP_IGNORE},
    {"no-auto-key-retrieve",0,PGP_IGNORE},{"no-symkey-cache",0,PGP_IGNORE},{"no-autostart",0,PGP_IGNORE},
    {"no-permission-warning",0,PGP_IGNORE},{"no-greeting",0,PGP_IGNORE},{"no-emit-version",0,PGP_IGNORE},
    {"no-comments",0,PGP_IGNORE},{"no-version",0,PGP_IGNORE},{"no-use-agent",0,PGP_IGNORE},
    {"force-mdc",0,PGP_IGNORE},{"no-random-seed-file",0,PGP_IGNORE},{"fixed-list-mode",0,PGP_IGNORE},
    {"dry-run",'n',PGP_DRY},{"local-user",'u',PGP_USER,1},{"default-key",0,PGP_USER,1},
    {"recipient",'r',PGP_RECIP,1},{"trust-model",0,PGP_TRUST,1},{"always-trust",0,PGP_TRUST},
    {"textmode",'t',PGP_TEXTMODE},{"digest-algo",0,PGP_MD,1},{"cipher-algo",0,PGP_CIPHER,1},
    {"s2k-cipher-algo",0,PGP_CIPHER,1},{"s2k-digest-algo",0,PGP_S2KMD,1},{"s2k-count",0,PGP_S2KCOUNT,1},
    {"compress-algo",0,PGP_COMPRESS,1},{"compress-level",'z',PGP_LEVEL,1},
    {"import-options",0,PGP_IMPORTOPT,1},{"list-options",0,PGP_LISTOPT,1},{"keyid-format",0,PGP_IGNORE,1},
    {"with-subkey-fingerprint",0,PGP_FINGER},{"no-auto-check-trustdb",0,PGP_IGNORE},
    {NULL}
};
static void pgp_command(int cmd)
{
    if (opt.cmd==cmd) return;
    if (cmd==PGP_SIGN || cmd==PGP_CLEAR || cmd==PGP_DETACH) opt.sign=1;
    if (cmd==PGP_SYMMETRIC) opt.sym=1;
    if (opt.cmd==PGP_SIGN && (cmd==PGP_SYMMETRIC || cmd==PGP_ENCRYPT || cmd==PGP_DETACH || cmd==PGP_CLEAR)) opt.cmd=cmd;
    else if (cmd==PGP_SIGN && (opt.cmd==PGP_SYMMETRIC || opt.cmd==PGP_ENCRYPT || opt.cmd==PGP_DETACH || opt.cmd==PGP_CLEAR)) return;
    else if (opt.cmd!=PGP_AUTO) pgp_fail("conflicting commands");
    else opt.cmd=cmd;
}
static int pgp_number(const char *s)
{
    char *end;
    long n=strtol(s,&end,10);
    if (!*s || *end || n<0 || n>INT_MAX) pgp_fail("invalid argument");
    return n;
}
static void pgp_option(int code,char *v)
{
    switch (code) {
    case PGP_HELP:
        if (opt.verifier) puts("Usage: gpgv [options] [files]\nCheck a signature against a trusted keyring.\n  --keyring FILE   use FILE for verification\n  --status-fd N    write machine-readable results to N");
        else puts("Usage: gpg [options] [files]\nProcess OpenPGP keys and messages.\n  --verify SIG [DATA]    check a signature\n  -c, --symmetric        protect data with a passphrase\n  -e, --encrypt          encrypt for the -r recipient\n  -d, --decrypt          unpack a message\n  -s, --sign             sign with the -u key\n  -b, --detach-sign      write a separate signature\n  -k, --list-keys        show public keys\n  --import, --export     transfer keys\n  -a, --armor            use printable output\n  -o, --output FILE      choose the destination");
        pgp_finish(0);
    case PGP_VERSION:
        printf("%s (GnuPG) 2.4.7\nbash-os OpenPGP (mbed TLS and Monocypher)\n",pgp_prog);
        if (!opt.verifier) printf("\nHome: %s\nSupported algorithms:\nPubkey: RSA, ECDH, EDDSA\nCipher: AES, AES192, AES256\nHash: SHA1, RIPEMD160, SHA256, SHA384, SHA512, SHA224\nCompression: Uncompressed, ZIP, ZLIB\n",opt.home);
        pgp_finish(0);
    case PGP_DUMP:
        for (const struct option_spec *p=options;p->name && (!opt.verifier || p->code!=PGP_VERIFY);p++) printf("--%s\n",p->name);
        pgp_finish(0);
    case PGP_HOME: opt.home=v; break;
    case PGP_RING: if (opt.ring) pgp_fail("multiple keyrings are unsupported"); opt.ring=v; break;
    case PGP_OUT: opt.output=v; break;
    case PGP_PASS: opt.pass=v; break;
    case PGP_PASSFILE: opt.passfile=v; break;
    case PGP_PASSFD: opt.passfd=pgp_number(v); break;
    case PGP_STATUS: opt.status=pgp_number(v); break;
    case PGP_USER: opt.user=v; break;
    case PGP_RECIP: if (opt.recipient) pgp_fail("multiple recipients are unsupported"); opt.recipient=v; break;
    case PGP_YES: opt.yes=1; break;
    case PGP_QUIET: opt.quiet=1; break;
    case PGP_COLON: opt.colon=1; break;
    case PGP_ASCII: opt.armor=1; break;
    case PGP_NOARMOR: opt.armor=0; break;
    case PGP_FINGER: opt.fingerprint++; break;
    case PGP_DRY: opt.dry=1; break;
    case PGP_TRUST: opt.trust=!v || !strcmp(v,"always"); break;
    case PGP_TEXTMODE: opt.text=1; break;
    case PGP_MD: opt.digest=hashid(v); break;
    case PGP_S2KMD: opt.s2k=hashid(v); break;
    case PGP_S2KCOUNT:
        opt.count=0;
        while (opt.count<255 && iterations(opt.count)<pgp_number(v)) opt.count++;
        break;
    case PGP_CIPHER:
        if (!strcasecmp(v,"AES") || !strcasecmp(v,"AES128")) opt.cipher=7;
        else if (!strcasecmp(v,"AES192")) opt.cipher=8;
        else if (!strcasecmp(v,"AES256")) opt.cipher=9;
        else pgp_fail("invalid cipher algorithm");
        break;
    case PGP_LEVEL: if (!pgp_number(v)) opt.compression=0; break;
    case PGP_COMPRESS:
        if (!strcasecmp(v,"none") || !strcasecmp(v,"uncompressed") || !strcmp(v,"0")) opt.compression=0;
        else if (!strcasecmp(v,"zip") || !strcmp(v,"1")) opt.compression=1;
        else if (!strcasecmp(v,"zlib") || !strcmp(v,"2")) opt.compression=2;
        else pgp_fail("invalid compression algorithm");
        break;
    case PGP_IMPORTOPT: if (strstr(v,"show-only")) opt.dry=2; else pgp_fail("unsupported import option"); break;
    case PGP_LISTOPT: if (strstr(v,"show-only-fpr-mbox")) pgp_fail("unsupported list option"); break;
    case PGP_EVEN: if (hashid(v)>=8) pgp_fail("unsupported weak digest setting"); break;
    case PGP_IGNORE: break;
    case PGP_PRINTMD: pgp_command(PGP_HASH); opt.hash=""; break;
    default: pgp_command(code);
    }
}
static int pgp_parse(int argc,char **argv)
{
    int i;
    for (i=1;i<argc;i++) {
        char *arg=argv[i];
        if (*arg!='-' || !arg[1]) break;
        if (!strcmp(arg,"--")) { i++; break; }
        int lng=arg[1]=='-';
        char *s=arg+1+lng;
        do {
            const struct option_spec *p=NULL;
            size_t len=strcspn(s,"=");
            int ambiguous=0;
            for (const struct option_spec *q=options;q->name && (!opt.verifier || q->code!=PGP_VERIFY);q++) {
                if (lng?!strncmp(q->name,s,len):*s==q->letter) {
                    if (!lng || len==strlen(q->name)) { p=q; ambiguous=0; break; }
                    if (p && p->code!=q->code) ambiguous=1;
                    p=q;
                }
            }
            if (!p || ambiguous) {
                pgp_msg("%s option \"%s\"",ambiguous?"ambiguous":"invalid",arg);
                pgp_finish(2);
            }
            s+=lng?len:1;
            char *v=NULL;
            if (p->arg) {
                if (*s) v=s+lng;
                else if (++i<argc) v=argv[i];
                else { pgp_msg("missing argument for option \"%s\"",arg); pgp_finish(2); }
            }
            pgp_option(p->code,v);
            if (lng || p->arg) break;
        } while (*s);
    }
    return i;
}
static void mainpart(int argc,char **argv,int verifier)
{
    bos_pipe_as_given();
    if (prctl(PR_SET_DUMPABLE,0)<0) _exit(2);
    umask(077);
    pgp_prog=verifier?"gpgv":"gpg";
    opt.verifier=verifier;
    opt.passfd=opt.status=-1;
    opt.cipher=9; opt.digest=opt.s2k=10; opt.count=255; opt.compression=1;
    opt.home=getenv("GNUPGHOME");
    if (!opt.home || !*opt.home) opt.home=join(getenv("HOME")?getenv("HOME"):".","/.gnupg");
    if (verifier) opt.cmd=PGP_VERIFY;
    int i=pgp_parse(argc,argv),n=argc-i;
    char **args=argv+i;
    opt.name=args[0];
    if (opt.cmd==PGP_AUTO && opt.fingerprint) opt.cmd=PGP_LIST;
    if (opt.cmd==PGP_IMPORT && opt.dry==2) opt.cmd=PGP_SHOW;
    if (opt.cmd==PGP_ARMOR || opt.cmd==PGP_UNARMOR) {
        if (n>1) { fprintf(stderr,"usage: gpg [options] --%sarmor [file]\n",opt.cmd==PGP_ARMOR?"en":"de"); pgp_finish(2); }
        Buf b=pgp_readfile(opt.name);
        if (opt.cmd==PGP_ARMOR) pgp_output(armor(b,"ARMORED FILE"),".asc");
        else pgp_output(decode(b),".gpg");
        pgp_finish(0);
    }
    if (opt.cmd==PGP_HASH) {
        if (opt.hash) {
            if (!n) { fprintf(stderr,"usage: gpg [options] --print-md algo [files]\n"); pgp_finish(2); }
            opt.hash=*args++; n--; hashid(opt.hash);
        }
        if (!n) print_hash(NULL);
        for (int j=0;j<n;j++) print_hash(args[j]);
        pgp_finish(0);
    }
    if (opt.passfd>=0 || opt.passfile) password();
    if (!opt.ring) {
        opt.ring=join(opt.home,verifier?"/trustedkeys.gpg":"/pubring.gpg");
        char *box=join(opt.home,verifier?"/trustedkeys.kbx":"/pubring.kbx");
        if (access(opt.ring,F_OK) && !access(box,F_OK)) opt.ring=box;
    } else if (!strchr(opt.ring,'/')) opt.ring=join(join(opt.home,"/"),opt.ring);
    secretpath=join(opt.home,"/secring.gpg");
    if (opt.cmd==PGP_GENERATE || (opt.cmd==PGP_IMPORT && !opt.dry)) {
        if (mkdir(opt.home,0700) && errno!=EEXIST) pgp_fail(strerror(errno));
        struct stat st;
        if (lstat(opt.home,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=geteuid() || (st.st_mode&022))
            pgp_fail("unsafe home directory");
    }
    if (opt.cmd!=PGP_SHOW && opt.cmd!=PGP_PACKETS && opt.cmd!=PGP_STORE && (opt.cmd!=PGP_SYMMETRIC || opt.sign))
        loadring(opt.ring,0);
    if (!verifier && (opt.sign || opt.cmd==PGP_SECRET || opt.cmd==PGP_SECLIST || opt.cmd==PGP_IMPORT ||
        opt.cmd==PGP_GENERATE || opt.cmd==PGP_DECRYPT || opt.cmd==PGP_AUTO || opt.cmd==PGP_ENCRYPT)) loadring(secretpath,1);
    switch (opt.cmd) {
    case PGP_GENERATE: importkeys(pgp_generate(n,args)); break;
    case PGP_LIST: case PGP_SECLIST: case PGP_EXPORT: case PGP_SECRET: listkeys(pgp_keys,n,args); break;
    case PGP_IMPORT: case PGP_SHOW: {
        Buf all={0};
        for (int j=0;j<n || !j;j++) append(&all,decode(pgp_readfile(args[j])));
        if (opt.cmd==PGP_IMPORT) importkeys(all);
        else { parsekeys(all); listkeys(pgp_keys,0,NULL); }
        break;
    }
    case PGP_AUTO: case PGP_DECRYPT: case PGP_VERIFY: case PGP_PACKETS:
        if (opt.cmd==PGP_AUTO) pgp_msg("WARNING: no command supplied.  Trying to guess what you mean ...");
        if (opt.cmd!=PGP_VERIFY && n>1) pgp_fail("too many arguments");
        process(pgp_readfile(opt.name),n,args); break;
    default:
        if (n>1) pgp_fail("too many arguments");
        pgp_create(pgp_readfile(opt.name));
    }
    pgp_finish(0);
}
static void gpg_main(int argc,char **argv) { mainpart(argc,argv,0); }
static void gpgv_main(int argc,char **argv) { mainpart(argc,argv,1); }
int bos_gpg_run(WORD_LIST *list,int verifier)
{
    return bos_run_apart(list,verifier?gpgv_main:gpg_main);
}
int gpg_builtin(WORD_LIST *list) { return bos_gpg_run(list,0); }
char *gpg_doc[]={"Sign, verify, encrypt and decrypt OpenPGP data and manage keys.",NULL};
