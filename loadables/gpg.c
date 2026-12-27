/* SPDX-License-Identifier: MIT */
/* OpenPGP v4 packets (RFC 4880 and legacy Ed25519 from RFC 9580).
   All state, including decoded secret material, lives in the command child. */
#include <config.h>
#define MBEDTLS_ALLOW_PRIVATE_ACCESS 1
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#include <sys/random.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <termios.h>
#include <signal.h>
#include <fcntl.h>
#include <errno.h>
#include <ctype.h>
#include <limits.h>
#include <stdint.h>
#include <stddef.h>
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
#include "_mbedtls_ecp.h"
#include "_mbedtls_ecdsa.h"
#include "_monocypher_monocypher-ed25519.h"

typedef unsigned char byte;
typedef struct { byte *p; size_t n, cap; } Buf;
enum action { PGP_AUTO, PGP_VERIFY, PGP_DECRYPT, PGP_SYMMETRIC, PGP_ENCRYPT, PGP_SIGN, PGP_DETACH, PGP_CLEAR,
              PGP_IMPORT, PGP_EXPORT, PGP_SECRET, PGP_LIST, PGP_SECLIST, PGP_SHOW, PGP_ARMOR, PGP_UNARMOR,
              PGP_STORE, PGP_PACKETS, PGP_HASH, PGP_GENERATE };
static struct {
    enum action cmd;
    int batch, no_default, verifier, armor, quiet, yes, colon, status, passfd, cipher, digest,
        s2k, count, compression, fingerprint, dry, trust, text, sign, sym;
    char *home, *ring, *output, *passfile, *pass, *user, *hash, *name;
    char **recipients, **rings;
    int nrecipients, nrings, ring_error;
    unsigned weak;
} opt;
static const char *pgp_prog;
static const char *hashes[] = { NULL,"MD5","SHA1","RMD160",NULL,NULL,NULL,NULL,
                                "SHA256","SHA384","SHA512","SHA224" };

/* Buffers can contain passphrases, plaintext or session keys. Keep an
   allocation list so all exits wipe them, including parse failures. */
struct allocation {
    struct allocation *next, **link;
    size_t size;
    byte data[];
};
static struct allocation *buffers;
static void restore_tty(void);
static void pgp_finish(int rc) __attribute__((noreturn));
static void pgp_finish(int rc)
{
    restore_tty();
    for (struct allocation *a=buffers;a;a=a->next) explicit_bzero(a->data,a->size);
    if (fflush(stdout) || ferror(stdout) || (!rc && opt.ring_error)) rc = 2;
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
    if (b->p && !b->cap) pgp_fail("invalid buffer");
    if (b->n>LIMIT || n>LIMIT-b->n) pgp_fail("input too large");
    if (b->n+n<=b->cap && b->p) return;
    size_t cap=(b->n+n)*3/2+64;
    if (allocated+cap>5ul*LIMIT) pgp_fail("input too large");
    allocated+=cap-b->cap;
    struct allocation *a=malloc(sizeof *a+cap+1);
    if (!a) pgp_fail("out of memory");
    a->next=buffers; a->link=&buffers;
    if (buffers) buffers->link=&a->next;
    buffers=a; a->size=cap+1;
    byte *p=a->data;
    if (b->p) {
        memcpy(p,b->p,b->n);
        explicit_bzero(b->p,b->cap+1);
        struct allocation *old=(struct allocation *)(b->p - offsetof(struct allocation,data));
        *old->link=old->next;
        if (old->next) old->next->link=old->link;
        free(old);
    }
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
    if (p && l.n && l.p[l.n-1]=='\r') l.n--;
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
    explicit_bzero(block,sizeof block);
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
    int found=0,preamble=0;
    while (in.n) {
        Buf h=pgp_line(&in);
        if (!first(h,"-----BEGIN ")) {
            if (h.n) preamble=1;
            if (opt.cmd==PGP_VERIFY && found && h.n) pgp_fail("unexpected text outside signature");
            continue;
        }
        if (h.n<16 || memcmp(h.p+h.n-5,"-----",5)) pgp_fail("invalid armor header");
        if (opt.cmd==PGP_VERIFY && (preamble || found ||
            !((h.n==29 && first(h,"-----BEGIN PGP SIGNATURE-----")) ||
              (h.n==27 && first(h,"-----BEGIN PGP MESSAGE-----")))))
            pgp_fail("invalid signature armor");
        found++;
        while (in.n) {
            Buf field=pgp_line(&in);
            if (!field.n) break;
            if (!memchr(field.p,':',field.n)) pgp_fail("invalid armor header");
        }
        Buf letters={0};
        unsigned check=0;
        int crc=0,end=0;
        while (in.n) {
            Buf l=pgp_line(&in);
            if (first(l,"-----END ")) {
                if (l.n+2!=h.n || memcmp(l.p+9,h.p+11,l.n-9)) pgp_fail("invalid armor trailer");
                end=1; break;
            }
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
        if (letters.n-digits>2 || (digits && memchr(letters.p,'=',digits)) ||
            (digits%4==2 && (bos_base64_value(letters.p[digits-1],0)&15)) ||
            (digits%4==3 && (bos_base64_value(letters.p[digits-1],0)&3))) pgp_fail("invalid armor");
        reserve(&out,letters.n/4*3+4);
        byte *p=out.p+out.n;
        size_t n=bos_base64_decode_loose(letters.p,letters.n,p,1);
        if (crc && check!=crc24((Buf){p,n})) {
            pgp_msg("CRC error; %06X - %06X",crc24((Buf){p,n}),check);
            if (opt.cmd==PGP_VERIFY) {
                pgp_msg("no signature found");
                pgp_status("NODATA 4");
                pgp_msg("the signature could not be verified.\nPlease remember that the signature file (.sig or .asc)\nshould be the first file given on the command line.");
                if (!opt.verifier) pgp_status("FAILURE gpg-exit 33554433");
            }
            pgp_finish(2);
        }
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
        if ((c&3)==3 && ((c>>2)&15)!=8) pgp_fail("invalid packet length");
        size_t n=(c&3)==3?in->n:getnum(in,1<<(c&3));
        *body=take(in,n);
        return (c>>2)&15;
    }
    int len=one(in);
    Buf b={0};
    while (len>=224 && len<255) {
        int tag=c&63;
        if (tag!=8 && tag!=11 && tag!=18) pgp_fail("invalid partial length");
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
    Buf pub, block, point, oid;
    const struct pgp_curve *curve;
    mbedtls_ecp_group group;
    mbedtls_ecp_point q;
    mbedtls_mpi dsa[4];
    byte fp[20];
    char *fpr,*uid;
    int alg,bits,flags,revoked,valid,kdf,wrap,missing_back;
    uint32_t created,bound;
    uint64_t expires;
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
    if (!v.n || v.n>1024 || mbedtls_mpi_read_binary(m,v.p,v.n)) pgp_fail("invalid public key parameter");
}
/* Public curve identifiers from RFC 9580 table 18. The bundled mbed TLS
   profile provides the NIST tables. For Brainpool, supply RFC 5639's
   fixed parameters to the same short Weierstrass implementation. */
struct pgp_curve {
    const char *name;
    int bits;
    mbedtls_ecp_group_id id;
    byte len,oid[9];
};
static const struct pgp_curve curves[]={
    {"nistp256",256,MBEDTLS_ECP_DP_SECP256R1,8,{42,134,72,206,61,3,1,7}},
    {"nistp384",384,MBEDTLS_ECP_DP_SECP384R1,5,{43,129,4,0,34}},
    {"nistp521",521,MBEDTLS_ECP_DP_SECP521R1,5,{43,129,4,0,35}},
    {"brainpoolP256r1",256,MBEDTLS_ECP_DP_BP256R1,9,{43,36,3,3,2,8,1,1,7}},
    {"brainpoolP384r1",384,MBEDTLS_ECP_DP_BP384R1,9,{43,36,3,3,2,8,1,1,11}},
    {"brainpoolP512r1",512,MBEDTLS_ECP_DP_BP512R1,9,{43,36,3,3,2,8,1,1,13}}
};
static const char *const brainpool[][6]={
    {
        "A9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377",
        "7D5A0975FC2C3057EEF67530417AFFE7FB8055C126DC5C6CE94A4B44F330B5D9",
        "26DC5C6CE94A4B44F330B5D9BBD77CBF958416295CF7E1CE6BCCDC18FF8C07B6",
        "8BD2AEB9CB7E57CB2C4B482FFC81B7AFB9DE27E1E3BD23C23A4453BD9ACE3262",
        "547EF835C3DAC4FD97F8461A14611DC9C27745132DED8E545C1D54C72F046997",
        "A9FB57DBA1EEA9BC3E660A909D838D718C397AA3B561A6F7901E0E82974856A7"
    },
    {
        "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53",
        "7BC382C63D8C150C3C72080ACE05AFA0C2BEA28E4FB22787139165EFBA91F90F8AA5814A503AD4EB04A8C7DD22CE2826",
        "04A8C7DD22CE28268B39B55416F0447C2FB77DE107DCD2A62E880EA53EEB62D57CB4390295DBC9943AB78696FA504C11",
        "1D1C64F068CF45FFA2A63A81B7C13F6B8847A3E77EF14FE3DB7FCAFE0CBD10E8E826E03436D646AAEF87B2E247D4AF1E",
        "8ABE1D7520F9C2A45CB1EB8E95CFD55262B70B29FEEC5864E19C054FF99129280E4646217791811142820341263C5315",
        "8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B31F166E6CAC0425A7CF3AB6AF6B7FC3103B883202E9046565"
    },
    {
        "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3",
        "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
        "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
        "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098EFF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
        "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
        "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069"
    }
};
static void read_curve(Key *k,Buf oid)
{
    size_t i;
    for (i=0;i<sizeof curves/sizeof *curves;i++)
        if (oid.n==curves[i].len && !memcmp(oid.p,curves[i].oid,oid.n)) break;
    if (i==sizeof curves/sizeof *curves) pgp_fail("unsupported elliptic curve");
    mbedtls_ecp_group *g=&k->group;
    mbedtls_ecp_group_init(g);
    mbedtls_ecp_point_init(&k->q);
    k->curve=&curves[i];
    k->bits=k->curve->bits;
    if (i<3) {
        if (mbedtls_ecp_group_load(g,k->curve->id)) pgp_fail("curve unavailable");
    } else {
        mbedtls_mpi *values[]={&g->P,&g->A,&g->B,&g->G.X,&g->G.Y,&g->N};
        for (int j=0;j<6;j++)
            if (mbedtls_mpi_read_string(values[j],16,brainpool[i-3][j])) pgp_fail("invalid curve parameters");
        if (mbedtls_mpi_lset(&g->G.Z,1)) pgp_fail("invalid generator");
        g->id=k->curve->id;
        g->nbits=g->pbits=k->bits;
    }
    if (k->point.n!=1+2*((k->bits+7)/8) || k->point.p[0]!=4 ||
        mbedtls_ecp_point_read_binary(g,&k->q,k->point.p,k->point.n) ||
        mbedtls_ecp_check_pubkey(g,&k->q)) pgp_fail("invalid EC public key");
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
        k->oid=oid;
        k->bits=255;
        if (k->alg==19 || (k->alg==18 &&
            (oid.n!=sizeof cvoid_bytes || memcmp(oid.p,cvoid_bytes,oid.n)))) read_curve(k,oid);
        if (k->alg==18) {
            Buf params=take(&v,one(&v));
            if ((!k->curve && (k->point.n!=33 || *k->point.p!=64)) ||
                params.n!=3 || *params.p!=1 || params.p[1]<8 || params.p[1]>10 ||
                params.p[2]<7 || params.p[2]>9) pgp_fail("unsupported ECDH parameters");
            k->kdf=params.p[1]; k->wrap=params.p[2];
        }
    } else if (k->alg==17) {
        for (int j=0;j<4;j++) {
            mbedtls_mpi_init(&k->dsa[j]);
            readmpi(&k->dsa[j],mpi(&v));
        }
        k->bits=mbedtls_mpi_bitlen(&k->dsa[0]);
        if (k->bits<1024 || k->bits>3072) pgp_fail("unsupported DSA key size");
    } else if (k->alg==16) {
        k->bits=mpi(&v).n*8; mpi(&v); mpi(&v);
    } else pgp_fail("unsupported public key algorithm");
    if (priv && opt.cmd!=PGP_SHOW) pgp_fail("expected a public keyring");
    if (!priv && v.n) pgp_fail("invalid public key");
    k->pub=take(&body,body.n-v.n);
    Buf b={0};
    keyprefix(&b,k->pub); pgp_hash(2,b,(Buf){0},k->fp);
    k->fpr=hex(k->fp,20);
    return k;
}

typedef struct {
    int version,type,alg,md,flags,unknown,has_flags;
    uint32_t when,lifetime,expiry;
    Buf issuer,header,check,values,binding;
} Signature;
static void attributes(Signature *s,Buf a,int trusted)
{
    while (a.n) {
        Buf v=take(&a,newlen(&a,one(&a)));
        int code=one(&v),t=code&127;
        if (t==16 && v.n==8) {
            if (s->issuer.n && memcmp(s->issuer.p+s->issuer.n-8,v.p,8))
                pgp_fail("conflicting signature issuers");
            if (!s->issuer.n) s->issuer=v;
        } else if (t==32) {
            if (s->binding.n || !v.n) pgp_fail("invalid embedded signature");
            s->binding=v;
        } else if (!trusted) {
            if (code&128) s->unknown=1;
        } else if (t==33 && v.n==21 && one(&v)==4) {
            if (s->issuer.n && memcmp(v.p+20-s->issuer.n,s->issuer.p,s->issuer.n))
                pgp_fail("conflicting signature issuers");
            s->issuer=v;
        } else if (t==2 && v.n==4 && !s->when) s->when=getnum(&v,4);
        else if (t==3 && v.n==4 && !s->expiry) s->expiry=getnum(&v,4);
        else if (t==9 && v.n==4 && !s->lifetime) s->lifetime=getnum(&v,4);
        else if (t==27 && v.n && !s->has_flags) { s->flags=one(&v); s->has_flags=1; }
        else if (t==2 || t==3 || t==9 || t==27 || t==33 || (code&128)) s->unknown=1;
    }
}
static Signature pgp_signature(Buf body)
{
    Signature s={0};
    Buf v=body;
    s.version=one(&v);
    if (s.version==3) {
        if (one(&v)!=5) pgp_fail("invalid v3 signature header");
        s.header=take(&v,5);
        Buf fields=s.header;
        s.type=one(&fields); s.when=getnum(&fields,4);
        s.issuer=take(&v,8); s.alg=one(&v); s.md=one(&v);
        if (s.type>1 || (s.alg!=1 && s.alg!=3 && s.alg!=17))
            pgp_fail("unsupported v3 signature");
        s.check=take(&v,2); s.values=v;
        return s;
    }
    if (s.version!=4) pgp_fail("unsupported signature version");
    s.type=one(&v); s.alg=one(&v); s.md=one(&v);
    attributes(&s,take(&v,getnum(&v,2)),1);
    s.header=take(&body,body.n-v.n);
    attributes(&s,take(&v,getnum(&v,2)),0);
    s.check=take(&v,2); s.values=v;
    return s;
}
static void sighash(Signature s,Buf data,byte *out)
{
    if (s.version==3) { pgp_hash(s.md,data,s.header,out); return; }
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
/* FIPS 186-4 section 4.7, verification only. OpenPGP encodes p,q,g,y
   in the key and r,s in the signature as unsigned MPIs. */
static int dsa_check(Key *k,mbedtls_mpi *r,mbedtls_mpi *s,const byte *h,size_t n)
{
    mbedtls_mpi *p=&k->dsa[0],*q=&k->dsa[1],*g=&k->dsa[2],*y=&k->dsa[3];
    size_t qbits=mbedtls_mpi_bitlen(q);
    if ((qbits!=160 && qbits!=224 && qbits!=256) || n<qbits/8 ||
        mbedtls_mpi_cmp_int(g,1)<=0 || mbedtls_mpi_cmp_mpi(g,p)>=0 ||
        mbedtls_mpi_cmp_int(y,1)<=0 || mbedtls_mpi_cmp_mpi(y,p)>=0 ||
        mbedtls_mpi_cmp_int(r,0)<=0 || mbedtls_mpi_cmp_mpi(r,q)>=0 ||
        mbedtls_mpi_cmp_int(s,0)<=0 || mbedtls_mpi_cmp_mpi(s,q)>=0) return 0;
    mbedtls_mpi z,w,u,v;
    mbedtls_mpi_init(&z); mbedtls_mpi_init(&w);
    mbedtls_mpi_init(&u); mbedtls_mpi_init(&v);
    int bad=mbedtls_mpi_exp_mod(&u,g,q,p,NULL) || mbedtls_mpi_cmp_int(&u,1) ||
        mbedtls_mpi_exp_mod(&v,y,q,p,NULL) || mbedtls_mpi_cmp_int(&v,1) ||
        mbedtls_mpi_read_binary(&z,h,qbits/8) || mbedtls_mpi_inv_mod(&w,s,q) ||
        mbedtls_mpi_mul_mpi(&u,&z,&w) || mbedtls_mpi_mod_mpi(&u,&u,q) ||
        mbedtls_mpi_mul_mpi(&v,r,&w) || mbedtls_mpi_mod_mpi(&v,&v,q) ||
        mbedtls_mpi_exp_mod(&z,g,&u,p,NULL) || mbedtls_mpi_exp_mod(&w,y,&v,p,NULL) ||
        mbedtls_mpi_mul_mpi(&u,&z,&w) || mbedtls_mpi_mod_mpi(&u,&u,p) ||
        mbedtls_mpi_mod_mpi(&u,&u,q) || mbedtls_mpi_cmp_mpi(&u,r);
    mbedtls_mpi_free(&z); mbedtls_mpi_free(&w);
    mbedtls_mpi_free(&u); mbedtls_mpi_free(&v);
    return !bad;
}
static int authentic(Key *k,Signature s,Buf data)
{
    if ((s.alg==22 && s.md==11) || s.unknown || s.alg!=k->alg || s.md<8 || s.md>11 ||
        !s.when || s.when<k->created || s.when>(uint64_t)time(NULL) ||
        (s.issuer.n && memcmp(k->fp+20-s.issuer.n,s.issuer.p,s.issuer.n))) return 0;
    byte h[64],sig[1024];
    sighash(s,data,h);
    if (memcmp(s.check.p,h,2)) return 0;
    Buf a=mpi(&s.values);
    if (s.alg==22) {
        pad(a,sig,32); pad(mpi(&s.values),sig+32,32);
        return !s.values.n && !crypto_ed25519_check(sig,k->point.p+1,h,digest(s.md)->size);
    }
    if (s.alg==17 || s.alg==19) {
        Buf b=mpi(&s.values);
        if (s.values.n || !a.n || !b.n || a.n>66 || b.n>66) return 0;
        mbedtls_mpi r,t;
        mbedtls_mpi_init(&r); mbedtls_mpi_init(&t);
        readmpi(&r,a); readmpi(&t,b);
        size_t n=digest(s.md)->size;
        int good=s.alg==17?dsa_check(k,&r,&t,h,n):
            !mbedtls_ecdsa_verify(&k->group,h,n,&k->q,&r,&t);
        mbedtls_mpi_free(&r); mbedtls_mpi_free(&t);
        return good;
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

/* Read-only key view. Retain transferable public packets for export.
   A later binding supersedes older flags; revocations are permanent. */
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
            } else {
                if (!body.n || *body.p!=4) pgp_fail("unsupported key signature version");
                Signature s=pgp_signature(body);
                Buf signed_data={0};
                keyprefix(&signed_data,root->pub);
                if (((s.type>=16 && s.type<=19) || s.type==48) && uid.n) {
                    oct(&signed_data,180); num(&signed_data,uid.n,4); append(&signed_data,uid);
                } else if ((s.type==24 || s.type==40) && k!=root) keyprefix(&signed_data,k->pub);
                else if (s.type==32 || s.type==31) k=root;
                else continue;
                if (s.issuer.n && memcmp(root->fp+20-s.issuer.n,s.issuer.p,s.issuer.n)) {
                    if (s.type==32 || s.type==40) pgp_fail("unsupported designated revoker");
                    continue;
                }
                if (!authentic(root,s,signed_data)) pgp_fail("invalid or unsupported key signature");
                if (s.type==32 || s.type==40 || s.type==48) {
                    k->revoked=1;
                    continue;
                }
                if (s.when<k->created) pgp_fail("binding predates key");
                if (s.when<k->bound) continue;
                if (s.when==k->bound && k->flags!=s.flags) pgp_fail("ambiguous key usage");
                k->bound=s.when;
                k->valid=1;
                k->flags=s.flags;
                k->expires=s.lifetime?(uint64_t)k->created+s.lifetime:0;
                if (s.expiry && (!k->expires || (uint64_t)s.when+s.expiry<k->expires))
                    k->expires=(uint64_t)s.when+s.expiry;
                if (k==root && uid.n && s.type<=19) root->uid=userid(uid);
                if (s.type==24 && (s.flags&2)) {
                    /* RFC 4880 section 5.2.1 requires both directions. */
                    k->missing_back=!s.binding.n;
                    if (k->missing_back) { k->valid=0; continue; }
                    Signature back=pgp_signature(s.binding);
                    if (back.type!=25 || !authentic(k,back,signed_data) ||
                        (back.expiry && (uint64_t)back.when+back.expiry<=time(NULL))) k->valid=0;
                }
            }
        } else if (tag!=12) pgp_fail("unexpected keyring packet");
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
static void verification_exit(int code) __attribute__((noreturn));
static void verification_exit(int code)
{
    if (!opt.verifier) pgp_status("FAILURE gpg-exit 33554433");
    pgp_finish(code);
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
    Key *k=NULL;
    for (Key *candidate=pgp_keys;candidate;candidate=candidate->next) {
        if (memcmp(candidate->fp+20-s.issuer.n,s.issuer.p,s.issuer.n)) continue;
        if (k) pgp_fail("ambiguous signing key");
        k=candidate;
    }
    if (!k || !(k->flags&2)) {
        if (k) {
            pgp_status("KEY_CONSIDERED %s 3",k->primary->fpr);
            pgp_status("KEY_CONSIDERED %s 3",k->primary->fpr);
        }
        pgp_status("ERRSIG %s %d %d %02x %u 9 %s",id,s.alg,s.md,s.type,s.when,s.issuer.n==20?issuer:"-");
        pgp_status("NO_PUBKEY %s",id);
        pgp_msg("Can't check signature: No public key");
        verification_exit(2);
    }
    Key *root=k->primary;
    const char *uid=root->uid?root->uid:"[unknown]";
    pgp_status("KEY_CONSIDERED %s 0",root->fpr);
    int error=0;
    const char *reason=NULL;
    if (s.when<k->created) {
        pgp_msg("public key %s is %u seconds newer than the signature",id,k->created-s.when);
        error=39; reason="Time conflict";
    } else if (s.md<8 || s.md>11 || (opt.weak & (1u<<s.md))) {
        if (s.md<=11 && hashes[s.md]) pgp_msg("Note: signatures using the %s algorithm are rejected",hashes[s.md]);
        error=5; reason="Invalid digest algorithm";
    } else if (k->missing_back) {
        pgp_msg("WARNING: signing subkey %s is not cross-certified",id);
        pgp_msg("please see https://gnupg.org/faq/subkey-cross-certify.html for more information");
        error=1; reason="General error";
    } else if (!usable(root) || !usable(k) || !root->uid ||
               s.when<root->bound || s.when<k->bound) {
        error=4; reason="Unusable public key";
    }
    if (error) {
        pgp_status("ERRSIG %s %d %d %02x %u %d %s",id,s.alg,s.md,s.type,s.when,error,k->fpr);
        pgp_msg("Can't check signature: %s",reason);
        verification_exit(2);
    }
    if (!authentic(k,s,s.type?pgp_canonical(data,clear):data)) {
        if (s.unknown) pgp_msg("assuming bad signature from key %s due to an unknown critical bit",id);
        pgp_status("BADSIG %s %s",id,uid);
        pgp_msg("BAD signature from \"%s\"%s",uid,opt.verifier?"":" [unknown]");
        verification_exit(1);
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
    uint64_t until=s.expiry?(uint64_t)s.when+s.expiry:0;
    int expired=until && until<=time(NULL);
    pgp_status("%s %s %s",expired?"EXPSIG":"GOODSIG",id,uid);
    if (!opt.quiet) pgp_msg("%s signature from \"%s\"%s",expired?"Expired":"Good",uid,opt.verifier?"":" [unknown]");
    pgp_status("VALIDSIG %s %s %u %llu %d 0 %d %d %02x %s",k->fpr,datefmt(s.when,0),s.when,
               (unsigned long long)until,s.version,s.alg,s.md,s.type,root->fpr);
    if (!opt.verifier && opt.trust && !opt.quiet) pgp_msg("WARNING: Using untrusted key!");
    if (expired) {
        pgp_msg("Signature expired %s",datefmt(until,1));
        verification_exit(1);
    }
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

/* The terminal belongs to the invoking shell. Restore it on every error
   and on interruption before exiting the command child. */
static volatile sig_atomic_t ttyfd=-1;
static struct termios saved_tty;
static void restore_tty(void)
{
    if (ttyfd<0) return;
    tcsetattr(ttyfd,TCSANOW,&saved_tty);
    close(ttyfd);
    ttyfd=-1;
}
static void tty_signal(int sig)
{
    if (ttyfd>=0) tcsetattr(ttyfd,TCSANOW,&saved_tty);
    _exit(128+sig);
}
static char *read_password(int fd)
{
    Buf b={0};
    for (;;) {
        byte c;
        ssize_t r=read(fd,&c,1);
        if (r<0 && errno==EINTR) continue;
        if (r<0 || b.n>65535 || (r && !c)) pgp_fail("error reading passphrase");
        if (!r || c=='\n') break;
        oct(&b,c);
    }
    oct(&b,0);
    return (char *)b.p;
}
static char *password(void)
{
    if (opt.pass) return opt.pass;
    int fd=opt.passfile?open(opt.passfile,O_RDONLY|O_CLOEXEC):opt.passfd;
    if (fd>=0) {
        opt.pass=read_password(fd);
        if (opt.passfile) close(fd);
        return opt.pass;
    }
    if (opt.passfile) pgp_fail(strerror(errno));
    if (opt.batch) pgp_fail("no passphrase supplied in batch mode");
    fd=open("/dev/tty",O_RDWR|O_CLOEXEC);
    if (fd<0 || tcgetattr(fd,&saved_tty)) pgp_fail("no terminal for passphrase input");
    struct termios hidden=saved_tty;
    hidden.c_lflag&=~(ECHO|ECHONL);
    int signals[]={SIGINT,SIGHUP,SIGQUIT,SIGTERM,SIGTSTP};
    struct sigaction action={0},old[5];
    action.sa_handler=tty_signal;
    sigemptyset(&action.sa_mask);
    for (int i=0;i<5;i++)
        if (sigaction(signals[i],&action,&old[i])) pgp_fail(strerror(errno));
    ttyfd=fd;
    if (tcsetattr(fd,TCSANOW,&hidden)) pgp_fail(strerror(errno));
    dprintf(fd,"Passphrase: ");
    opt.pass=read_password(fd);
    if (opt.sym) {
        dprintf(fd,"\nRepeat passphrase: ");
        char *repeat=read_password(fd);
        if (strcmp(opt.pass,repeat)) pgp_fail("passphrases do not match");
        explicit_bzero(repeat,strlen(repeat));
    }
    dprintf(fd,"\n");
    restore_tty();
    for (int i=0;i<5;i++) sigaction(signals[i],&old[i],NULL);
    return opt.pass;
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
        explicit_bzero(h,sizeof h); explicit_bzero(&c,sizeof c);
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
/* RFC 9580 sections 11.4-11.5. The KDF binds the ephemeral shared
   secret to the recipient's exact curve, preferences and fingerprint. */
static void kek(Key *k,Buf *session,byte *out)
{
    byte shared[66],encoded[133];
    size_t size=(k->bits+7)/8,len;
    if (k->curve) {
        mbedtls_mpi scalar;
        mbedtls_ecp_point point,product;
        mbedtls_mpi_init(&scalar);
        mbedtls_ecp_point_init(&point);
        mbedtls_ecp_point_init(&product);
        int bad=mbedtls_ecp_gen_keypair(&k->group,&scalar,&point,rng,NULL) ||
            mbedtls_ecp_point_write_binary(&k->group,&point,MBEDTLS_ECP_PF_UNCOMPRESSED,&len,encoded,sizeof encoded) ||
            mbedtls_ecp_mul(&k->group,&product,&scalar,&k->q,rng,NULL) ||
            mbedtls_ecp_is_zero(&product) || mbedtls_mpi_write_binary(&product.X,shared,size);
        mbedtls_mpi_free(&scalar);
        mbedtls_ecp_point_free(&point);
        mbedtls_ecp_point_free(&product);
        if (bad) pgp_fail("ECDH key agreement failed");
    } else {
        byte secret[32],zero[32]={0};
        rng(NULL,secret,32);
        encoded[0]=64; len=33;
        crypto_x25519_public_key(encoded+1,secret);
        crypto_x25519(shared,secret,k->point.p+1);
        explicit_bzero(secret,sizeof secret);
        if (!crypto_verify32(shared,zero)) pgp_fail("invalid ECDH point");
    }
    putmpi(session,(Buf){encoded,len});
    Buf b={0};
    num(&b,1,4); put(&b,shared,size);
    explicit_bzero(shared,sizeof shared);
    oct(&b,k->oid.n); append(&b,k->oid);
    oct(&b,18); oct(&b,3); oct(&b,1); oct(&b,k->kdf); oct(&b,k->wrap);
    str(&b,"Anonymous Sender    "); put(&b,k->fp,20);
    pgp_hash(k->kdf,b,(Buf){0},out);
    explicit_bzero(b.p,b.n);
}

/* RFC 3394 wraps at most five 64-bit words for the AES session keys here.
   The tree supplies the AES block cipher but has no compiled NIST KW module. */
static void wrap_key(Key *k,byte *key,byte *buf,int words)
{
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    int bits=keysize(k->wrap)*8;
    if (mbedtls_aes_setkey_enc(&aes,key,bits))
        pgp_fail("invalid wrapping key");
    for (int j=0;j<6*words;j++) {
        int t=j+1;
        byte block[16],*r=buf+8*(1+(t-1)%words);
        memcpy(block,buf,8); memcpy(block+8,r,8);
        if (mbedtls_aes_crypt_ecb(&aes,MBEDTLS_AES_ENCRYPT,block,block))
            pgp_fail("key wrap failed");
        block[7]^=t;
        memcpy(buf,block,8); memcpy(r,block+8,8);
        explicit_bzero(block,sizeof block);
    }
    mbedtls_aes_free(&aes);
}
static void ecdh_encrypt(Key *k,Buf *session,Buf info)
{
    byte key[64],wrapped[48];
    kek(k,session,key);
    int padlen=8-info.n%8;
    int n=8+info.n+padlen;
    memset(wrapped,0xa6,8); memcpy(wrapped+8,info.p,info.n);
    memset(wrapped+8+info.n,padlen,padlen);
    wrap_key(k,key,wrapped,n/8-1);
    explicit_bzero(key,sizeof key);
    oct(session,n); put(session,wrapped,n);
}
static Key *pgp_selectkey(const char *name);
static Buf seal(Buf data)
{
    Buf out={0},session={0},plain={0},body={0};
    byte key[32],iv[16]={0},h[20],prefix[16];
    int cipher=opt.cipher;
    if (opt.cmd==PGP_ENCRYPT) {
        if (!opt.nrecipients) pgp_fail("no valid addressees");
        int n=keysize(cipher);
        rng(NULL,key,n);
        Buf info={0};
        oct(&info,cipher); put(&info,key,n); num(&info,checksum((Buf){key,n}),2);
        for (int i=0;i<opt.nrecipients;i++) {
            Key *recipient=pgp_selectkey(opt.recipients[i]);
            mbedtls_rsa_context *r=&recipient->rsa;
            byte enc[1024];
            session.n=0;
            oct(&session,3); put(&session,recipient->fp+12,8); oct(&session,recipient->alg);
            if (recipient->kdf) ecdh_encrypt(recipient,&session,info);
            else {
                if (mbedtls_rsa_pkcs1_encrypt(r,rng,NULL,info.n,info.p,enc)) pgp_fail("encryption failed");
                putmpi(&session,(Buf){enc,r->len});
            }
            packet(&out,1,session);
        }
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
    explicit_bzero(key,sizeof key);
    explicit_bzero(prefix,sizeof prefix);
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
        pgp_fail("public-key decryption requires GnuPG and gpg-agent");
    }
    if (one(&body)!=1 || body.n<40) pgp_fail("invalid encrypted data");
    pgp_status("BEGIN_DECRYPTION");
    Buf plain=cfb(cipher,key,iv,body,0);
    explicit_bzero(key,sizeof key);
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
        explicit_bzero(work,sizeof work);
        if (rc==Z_STREAM_END) break;
        if (rc!=Z_OK) pgp_fail("invalid compressed data");
    }
    if (z.avail_in) pgp_fail("trailing compressed data");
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

static void loadring(char *path)
{
    struct stat st;
    if (lstat(path,&st)) {
        if (errno!=ENOENT) pgp_fail(strerror(errno));
        if (opt.verifier || opt.nrings>1) {
            pgp_msg("keyblock resource '%s': No such file or directory",path);
            opt.ring_error=1;
        }
        return;
    }
    Buf in=pgp_readfile(path);
    if (!in.n) return;
    if (in.n>=12 && !memcmp(in.p+8,"KBXf",4)) {
        while (in.n) {
            Buf record=in;
            unsigned n=getnum(&record,4);
            if (n<5) pgp_fail("invalid keybox");
            record=take(&in,n);
            byte *start=record.p;
            take(&record,4);
            int type=one(&record);
            if (type==0 || type==1 || type==3) continue;
            if (type!=2 || n<36 || one(&record)!=1) pgp_fail("unsupported keybox record");
            byte sum[20];
            pgp_hash(2,(Buf){start,n-20},(Buf){0},sum);
            if (memcmp(start+n-20,sum,20)) pgp_fail("invalid keybox checksum");
            take(&record,2);
            unsigned off=getnum(&record,4),size=getnum(&record,4);
            if (off<16 || off>n-20 || size>n-20-off) pgp_fail("invalid keybox");
            parsekeys((Buf){start+off,size});
        }
    } else {
        if (!(in.p[0]&128)) pgp_fail("invalid binary keyring");
        parsekeys(in);
    }
}
static void showkey(Key *k)
{
    int sub=k!=k->primary;
    char *tag=sub?"sub":"pub";
    char *uid=k->uid;
    char caps[10]={0};
    if (k->flags&2) strcat(caps,"s");
    if (k->flags&1) strcat(caps,"c");
    if (k->flags&12) strcat(caps,"e");
    if (k->flags&32) strcat(caps,"a");
    if (opt.colon) {
        char expiry[16]="";
        if (k->expires) snprintf(expiry,sizeof expiry,"%llu",(unsigned long long)k->expires);
        printf("%s:%s:%d:%d:%s:%u:%s:::::%s",tag,k->revoked?"r":"-",k->bits,k->alg,k->fpr+24,k->created,expiry,caps);
        if (!sub) {
            int flags=0;
            for (Key *p=k;p && p->primary==k;p=p->next) flags|=p->flags;
            if (flags&2) putchar('S');
            if (flags&1) putchar('C');
            if (flags&12) putchar('E');
            if (flags&32) putchar('A');
        }
        printf(":::::%s:::0:\nfpr:::::::::%s:\n",k->curve?k->curve->name:k->alg==22?"ed25519":k->alg==18?"cv25519":"",k->fpr);
        if (uid) {
            byte h[20];
            pgp_hash(3,(Buf){(byte *)uid,strlen(uid)},(Buf){0},h);
            printf("uid:-::::%u::%s::",k->created,hex(h,20));
            for (;*uid;uid++) if (*uid==':') printf("\\x3a"); else putchar(*uid);
            puts("::::::::::0:");
        }
    } else {
        printf("%s   ",tag);
        if (k->curve) printf("%s",k->curve->name);
        else if (k->alg==22 || k->alg==18) printf("%s",k->alg==22?"ed25519":"cv25519");
        else printf("%s%d",k->alg==17?"dsa":k->alg==16?"elg":"rsa",k->bits);
        printf(" %s [",datefmt(k->created,0));
        for (char *p=caps;*p;p++) putchar(*p-'a'+'A');
        puts("]");
        if (!sub || opt.fingerprint>1) printf("      %s\n",k->fpr);
        if (uid) printf("uid           [ unknown] %s\n",uid);
    }
}
static void listkeys(Key *start,int n,char **args)
{
    int exporting=opt.cmd==PGP_EXPORT;
    Buf out={0};
    int count=0;
    for (Key *k=start;k;k=k->next) {
        if (k!=k->primary) continue;
        int match=!n;
        for (int i=0;i<n;i++) if (pgp_matches(k,args[i])) match=1;
        if (!match) continue;
        if (exporting) {
            append(&out,k->block);
            pgp_status("EXPORTED %s",k->fpr);
        } else {
            if (!count && !opt.colon && !n && opt.cmd!=PGP_SHOW) {
                puts(opt.ring);
                for (size_t j=0;j<strlen(opt.ring);j++) putchar('-');
                putchar('\n');
            }
            for (Key *p=k;p && p->primary==k;p=p->next) showkey(p);
            if (!opt.colon) putchar('\n');
        }
        count++;
    }
    if (exporting) {
        if (!count) pgp_msg("WARNING: nothing exported");
        else pgp_output(opt.armor?armor(out,"PUBLIC KEY BLOCK"):out,NULL);
        pgp_status("EXPORT_RES %d %d %d",count,0,count);
    } else if (!count && n) pgp_fail("error reading key: No public key");
}

static Key *pgp_selectkey(const char *name)
{
    Key *found=NULL;
    for (Key *k=pgp_keys;k;k=k->next) {
        if (!usable(k) || !usable(k->primary) || (!pgp_matches(k,name) && !pgp_matches(k->primary,name))) continue;
        if ((k->flags&12) && (k->alg==1 || k->alg==2 || k->kdf)) {
            if (found && strcmp(found->primary->fpr,k->primary->fpr)) pgp_fail("ambiguous recipient");
            found=k;
        }
    }
    if (!found) {
        pgp_msg("%s: skipped: No public key",name);
        pgp_fail("encryption failed: No public key");
    }
    if (!opt.trust && strcasecmp(name,found->primary->fpr))
        pgp_fail("recipient trust requires GnuPG and a trust database");
    return found;
}
static void pgp_create(Buf data)
{
    Buf out={0};
    int text=opt.text;
    Buf literal={0};
    char *name=opt.name && strcmp(opt.name,"-")?opt.name:"";
    if (strrchr(name,'/')) name=strrchr(name,'/')+1;
    size_t n=strlen(name);
    if (n>255) pgp_fail("file name too long");
    oct(&literal,text?'t':'b'); oct(&literal,n); str(&literal,name); num(&literal,time(NULL),4);
    append(&literal,text?pgp_canonical(data,0):data);
    packet(&out,11,literal);
    out=compress_data(out);
    if (opt.cmd==PGP_ENCRYPT || opt.sym) out=seal(out);
    pgp_output(opt.armor?armor(out,"MESSAGE"):out,opt.armor?".asc":".gpg");
}
static Buf detached(int n,char **args)
{
    Buf data={0};
    if (n>1) {
        for (int i=1;i<n;i++) append(&data,pgp_readfile(args[i]));
    } else {
        if (opt.verifier) { pgp_msg("no signed data"); pgp_fail("can't hash datafile: No data"); }
        pgp_fail("no signed data");
    }
    return data;
}
static void process(Buf input,int n,char **args)
{
    Buf data={0};
    int clear=first(input,"-----BEGIN PGP SIGNED MESSAGE-----"),literal=0,checked=0,external=0;
    if (clear) {
        if (n>1) pgp_fail("not a detached signature");
        if (pgp_line(&input).n!=34) pgp_fail("invalid cleartext header");
        while (input.n) {
            Buf header=pgp_line(&input);
            if (!header.n) break;
            if (!first(header,"Hash: ")) pgp_fail("invalid cleartext armor header");
        }
        while (input.n && !first(input,"-----BEGIN PGP SIGNATURE-----")) {
            Buf l=pgp_line(&input);
            if (first(l,"- ")) take(&l,2);
            else if (first(l,"-")) pgp_fail("invalid dash escaping");
            append(&data,l); oct(&data,'\n');
        }
    }
    Buf in=decode(input);
    Buf expected[32];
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
                printf("\tversion %d, created %u, md5len 0, sigclass 0x%02x\n\tdigest algo %d, begin of digest %02x %02x\n",
                       s.version,s.when,s.type,s.md,s.check.p[0],s.check.p[1]);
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
        if (tag==10 && packets==1 && b.n==3 && first(b,"PGP")) continue;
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
            if (onepass==32 || (onepass && expected[onepass-1].p[12])) pgp_fail("invalid signature sequence");
            expected[onepass++]=b;
        } else if (tag==11) {
            if (n>1 || clear || literal || checked) pgp_fail("unexpected literal data");
            if (onepass && expected[onepass-1].p[12]!=1) pgp_fail("missing one-pass signature");
            literal=1;
            int mode=one(&b);
            take(&b,one(&b)); unsigned when=getnum(&b,4);
            if (opt.cmd!=PGP_VERIFY) {
                pgp_status("PLAINTEXT %02X %u ",mode,when);
                pgp_status("PLAINTEXT_LENGTH %zu",b.n);
            }
            data=b;
        } else if (tag==2) {
            if (onepass) {
                Signature s=pgp_signature(b);
                byte *pre=expected[--onepass].p;
                if (!literal || pre[1]!=s.type || pre[2]!=s.md || pre[3]!=s.alg ||
                    !s.issuer.n || memcmp(pre+4,s.issuer.p+s.issuer.n-8,8))
                    pgp_fail("one-pass signature mismatch");
            } else if (literal) pgp_fail("unexpected signature after literal data");
            if (!literal && !clear && !external) { data=detached(n,args); external=1; }
            pgp_verify(b,data,clear); checked++;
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
    PGP_BATCH,PGP_NODEFAULT,PGP_EVEN,PGP_NOARMOR };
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
    {"pinentry-mode",0,PGP_IGNORE,1},{"batch",0,PGP_BATCH},{"yes",0,PGP_YES},{"no",0,PGP_IGNORE},
    {"no-tty",0,PGP_BATCH},{"no-options",0,PGP_IGNORE},{"no-default-keyring",0,PGP_NODEFAULT},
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
        if (!opt.verifier) printf("\nHome: %s\nSupported algorithms:\nPubkey: RSA, DSA, ECDH, ECDSA, EDDSA\nCipher: AES, AES192, AES256\nHash: SHA1, RIPEMD160, SHA256, SHA384, SHA512, SHA224\nCompression: Uncompressed, ZIP, ZLIB\n",opt.home);
        pgp_finish(0);
    case PGP_DUMP:
        for (const struct option_spec *p=options;p->name && (!opt.verifier || p->code!=PGP_VERIFY);p++) printf("--%s\n",p->name);
        pgp_finish(0);
    case PGP_HOME: opt.home=v; break;
    case PGP_RING: opt.rings[opt.nrings++]=v; break;
    case PGP_NODEFAULT: opt.no_default=1; break;
    case PGP_BATCH: opt.batch=1; break;
    case PGP_OUT: opt.output=v; break;
    case PGP_PASS: {
        Buf pass={0};
        str(&pass,v); explicit_bzero(v,strlen(v)); opt.pass=(char *)pass.p;
        break;
    }
    case PGP_PASSFILE: opt.passfile=v; break;
    case PGP_PASSFD: opt.passfd=pgp_number(v); break;
    case PGP_STATUS: {
        int fd=pgp_number(v), flags=fcntl(fd,F_GETFL);
        if (flags<0 || (flags&O_ACCMODE)==O_RDONLY)
            pgp_fail("Fatal: status-fd is invalid: Bad file descriptor");
        opt.status=fd;
        break;
    }
    case PGP_USER: opt.user=v; break;
    case PGP_RECIP: opt.recipients[opt.nrecipients++]=v; break;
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
    case PGP_EVEN: opt.weak|=1u<<hashid(v); break;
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
            if (p && !strcmp(p->name,"enable-special-filenames"))
                pgp_fail("special filenames require GnuPG");
            if (!p || ambiguous) {
                if (!strcmp(arg,"--card-status") || !strcmp(arg,"--card-edit"))
                    pgp_fail("smart card access requires GnuPG and its agent");
                if (!strcmp(arg,"--keyserver") || !strcmp(arg,"--recv-keys") || !strcmp(arg,"--send-keys"))
                    pgp_fail("keyserver access requires GnuPG and dirmngr");
                if (!strcmp(arg,"--check-trustdb") || !strcmp(arg,"--update-trustdb"))
                    pgp_fail("trust database support requires GnuPG");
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
/* A keybox is only one part of a GnuPG home. Its writer must also speak
   to the agent, honor dotlocks, and maintain the trust database. Decide
   before consuming input, opening outputs or changing the argument list.
   Keep self-contained filters here; use the installed policy engine for
   verification and operations that depend on the user's configuration. */
static int local_filter(int argc,char **argv)
{
    int filter=0;
    for (int i=1;i<argc;i++) {
        const char *a=argv[i];
        if (!strcmp(a,"--")) break;
        if (*a!='-' || !a[1]) break;
        if (!strcmp(a,"--enarmor") || !strcmp(a,"--dearmor") ||
            !strcmp(a,"--print-mds") || !strcmp(a,"--store")) filter=1;
        else if (!strcmp(a,"--print-md")) {
            if (++i==argc) return 0;
            int supported=0;
            for (int j=1;j<=11;j++)
                if (hashes[j] && !strcasecmp(argv[i],j==3?"RIPEMD160":hashes[j])) supported=1;
            if (!supported) return 0;
            filter=1;
        } else if (!strcmp(a,"-o") || !strcmp(a,"--output") || !strcmp(a,"--homedir") ||
                   !strcmp(a,"--keyring")) {
            if (++i==argc) return 0;
        } else if (strcmp(a,"--batch") && strcmp(a,"--yes") && strcmp(a,"--no-options") &&
                   strcmp(a,"--no-default-keyring") && strcmp(a,"--with-colons") &&
                   strcmp(a,"-a") && strcmp(a,"--armor")) return 0;
    }
    return filter;
}

static void secret_destination(const char *path)
{
    struct stat st;
    if (path && strcmp(path,"-")) {
        if (!lstat(path,&st)) {
            if (!S_ISREG(st.st_mode) || st.st_uid!=geteuid() ||
                st.st_nlink!=1 || (st.st_mode&077)) pgp_fail("unsafe secret key destination");
        } else if (errno!=ENOENT) pgp_fail(strerror(errno));
    } else if (fstat(1,&st) || isatty(1) || (S_ISREG(st.st_mode) &&
               (st.st_uid!=geteuid() || st.st_nlink!=1 || fchmod(1,0600))))
        pgp_fail("unsafe secret key destination");
}

static void installed(int argc,char **argv,int verifier)
{
    struct stat st,self;
    const char *path=verifier?"/usr/bin/gpgv":"/usr/bin/gpg";
    if (!verifier && local_filter(argc,argv)) return;
    if (stat(path,&st)) {
        if (errno==ENOENT || errno==ENOTDIR) return;
        pgp_fail(strerror(errno));
    }
    if (!S_ISREG(st.st_mode) || access(path,X_OK)) return;
    /* Standalone installations can link command names back to bash. */
    if (stat("/proc/self/exe",&self) || (st.st_dev==self.st_dev && st.st_ino==self.st_ino)) return;

    int exporting=0;
    char *dest=NULL;
    for (int i=1;!verifier && i<argc;i++) {
        char *a=argv[i];
        if (!strcmp(a,"--")) break;
        if (!strncmp(a,"--export-se",11)) exporting=1;
        size_t optlen=strcspn(a,"=");
        if (optlen>=4 && optlen<=8 && !strncmp(a,"--output",optlen)) {
            if (a[optlen]) dest=a+optlen+1;
            else if (i+1<argc) dest=argv[++i];
        } else if (a[0]=='-' && a[1] && a[1]!='-') {
            const char *o=a+1+strspn(a+1,"abcedqstv");
            if (*o=='o') {
                if (o[1]) dest=(char *)o+1;
                else if (i+1<argc) dest=argv[++i];
            }
        } else if (!strcmp(a,"--passphrase") || !strncmp(a,"--passphrase=",13)) {
            /* Never put a caller's literal secret in the exec argument
               vector. An anonymous pipe carries exactly one line. */
            int separate=!a[12],fds[2];
            if (separate && i+1==argc) pgp_fail("missing argument for option \"--passphrase\"");
            char *secret=separate?argv[i+1]:a+13;
            size_t len=strlen(secret);
            if (len>=PIPE_BUF || strchr(secret,'\n') || pipe(fds)) pgp_fail("use --passphrase-fd");
            int fd=fcntl(fds[0],F_DUPFD,10);
            if (fd<0) pgp_fail("cannot pass secret to GnuPG");
            close(fds[0]);
            writeall(fds[1],(Buf){(byte *)secret,len});
            writeall(fds[1],(Buf){(byte *)"\n",1});
            close(fds[1]);
            explicit_bzero(secret,len);
            if (asprintf(&argv[i],"--passphrase-fd=%d",fd)<0) pgp_fail("out of memory");
            if (separate) {
                memmove(argv+i+1,argv+i+2,(argc-i-1)*sizeof *argv);
                argc--;
            }
        }
    }
    if (exporting) secret_destination(dest);
    argv[0]=(char *)pgp_prog;
    execv(path,argv);
    pgp_fail(strerror(errno));
}

static void mainpart(int argc,char **argv,int verifier)
{
    bos_pipe_as_given();
    if (prctl(PR_SET_DUMPABLE,0)<0) _exit(2);
    umask(077);
    pgp_prog=verifier?"gpgv":"gpg";
    installed(argc,argv,verifier);
    opt.verifier=verifier;
    opt.rings=calloc(argc+1,sizeof(char *));
    opt.recipients=calloc(argc+1,sizeof(char *));
    if (!opt.rings || !opt.recipients) pgp_fail("out of memory");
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
    if (opt.cmd==PGP_GENERATE || opt.sign || opt.cmd==PGP_SECRET || opt.cmd==PGP_SECLIST)
        pgp_fail("secret key operations require GnuPG and gpg-agent");
    if (opt.cmd==PGP_IMPORT)
        pgp_fail("keyring updates require GnuPG keybox and locking support");
    if (opt.passfd>=0 || opt.passfile) password();
    if (opt.cmd!=PGP_SHOW && opt.cmd!=PGP_PACKETS && opt.cmd!=PGP_STORE && !opt.sym) {
        if (!opt.nrings && !opt.no_default) {
            char *old=join(opt.home,verifier?"/trustedkeys.gpg":"/pubring.gpg");
            char *box=join(opt.home,verifier?"/trustedkeys.kbx":"/pubring.kbx");
            opt.rings[opt.nrings++]=access(box,F_OK)?old:box;
        }
        for (int j=0;j<opt.nrings;j++) {
            char *path=opt.rings[j];
            if (!strchr(path,'/')) path=join(join(opt.home,"/"),path);
            if (!opt.ring) opt.ring=path;
            loadring(path);
        }
    }
    switch (opt.cmd) {
    case PGP_LIST: case PGP_EXPORT: listkeys(pgp_keys,n,args); break;
    case PGP_SHOW:
        for (int j=0;j<n || !j;j++) parsekeys(decode(pgp_readfile(args[j])));
        listkeys(pgp_keys,0,NULL); break;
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
