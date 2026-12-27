/* SPDX-License-Identifier: MIT */
/* pax.c — upstream bash-os bashpax.c, vendored 2026-09-05 with the injector-visible
 * symbols renamed bashpax_builtin/bashpax_doc -> pax_builtin/pax_doc so the
 * command name is the POSIX one (third_party/bashy-box/SNAPSHOT.md). */
/* bashpax.c - POSIX ustar list/create/extract subset.
 *
 * D06 archive-format expansion: typeflag-aware extraction (directories,
 * symlinks, hardlinks), parent-dir creation, mtime preservation, ustar
 * checksum validation, and truncation detection on read; directory and
 * symlink emit on write. POSIX PAX headers ('x','g') and GNU long-name /
 * long-link headers ('L','K') are consumed on read. FIFO metadata is
 * supported along with character/block device metadata.
 * Sees `D04` hardening pass for the original
 * `..` rejection (which still applies to all member names and link
 * targets).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE   /* fopencookie */
#endif
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <fcntl.h>
#include <regex.h>
#include <unistd.h>
#include <dirent.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <limits.h>
#include <pwd.h>
#include <grp.h>
#include <regex.h>
#include <wchar.h>
#include <wctype.h>
#include <langinfo.h>
#include <ctype.h>
#include <stdint.h>
#include <zlib.h>
#include <bzlib.h>
#include <lzma.h>
#include <zstd.h>
#include <sys/xattr.h>
#include <sys/wait.h>
#include <signal.h>
#include "loadables.h"
#include "gnu-mode.h"
#include "pax-stream.h"
#include "gnu-quote.h"
#include "gnu-longopt.h"
#include "child-wait.h"
extern char *this_command_name;

static unsigned long long octal(const char *s, size_t n){
    /* GNU's base-256 form for a value too big for the octal digits: the
       first byte's high bit set, then the number big-endian. Bit 0x40 of
       that byte is the sign; a negative value is two's complement in the
       bits below it (r135-a2-024). */
    if(n && ((unsigned char)s[0] & 0x80)){
        int neg = ((unsigned char)s[0] & 0x40) != 0;
        unsigned long long v = neg ? ~0ULL : 0;
        v = (v << 7) | ((unsigned char)s[0] & 0x7f);
        for(size_t i = 1; i < n; i++) v = (v << 8) | (unsigned char)s[i];
        return v;
    }
    char b[32]; size_t j=0;
    for(size_t i=0;i<n&&j<sizeof(b)-1;i++) if(s[i]>='0'&&s[i]<='7') b[j++]=s[i];
    b[j]=0; return j?strtoull(b,NULL,8):0;
}
/* Write v as n-1 octal digits. A value that does not fit is clamped to the
   field's maximum — write_member has already emitted the exact value in a PAX
   extended header for the fields that can overflow (size, uid, gid). */
static void put_octal(char *dst, size_t n, unsigned long long v){
    unsigned long long max = (1ULL << (3 * (n - 1))) - 1;
    if(v > max) v = max;
    snprintf(dst,n,"%0*llo",(int)n-1,v); dst[n-1]='\0';
}
#define PAX_EXT_SIZE 1
#define PAX_EXT_UID  2
#define PAX_EXT_GID  4
#define PAX_EXT_MTIME 8
#define PAX_EXT_UNAME 16   /* names longer than the 32-byte fields */
#define PAX_EXT_GNAME 32
/* GNU format: a number too big for the octal digits in base-256. */
static void put_base256(unsigned char *dst, size_t n, unsigned long long v){
    for(size_t i = n; i-- > 1; v >>= 8) dst[i] = (unsigned char)(v & 0xff);
    dst[0] = 0x80;
}
/* Which numeric fields of st overflow their ustar octal field. */
static int pax_numeric_ext(const struct stat *st, int regular){
    int f = 0;
    if(regular && (unsigned long long)st->st_size > 077777777777ULL) f |= PAX_EXT_SIZE;   /* 11 octal digits */
    if((unsigned long long)st->st_uid > 07777777ULL) f |= PAX_EXT_UID;                            /* 7 octal digits */
    if((unsigned long long)st->st_gid > 07777777ULL) f |= PAX_EXT_GID;
    if(st->st_mtime < 0 || (unsigned long long)st->st_mtime > 077777777777ULL) f |= PAX_EXT_MTIME;
    return f;
}
/* GNU format: V in octal when it fits N-1 digits, or else in base-256, a
   negative number in two's complement. */
static void put_gnu_number(unsigned char *dst, size_t n, long long v){
    if(v >= 0 && (unsigned long long)v < 1ULL << (3 * (n - 1))){ put_octal((char *)dst, n, (unsigned long long)v); return; }
    unsigned long long u = (unsigned long long)v;
    for(size_t i = n; i-- > 1; u >>= 8) dst[i] = i + 8 >= n ? (unsigned char)(u & 0xff) : v < 0 ? 0xff : 0;
    dst[0] = v < 0 ? 0xff : 0x80;
}
/* Skip N bytes of the archive. fseek only works on a seekable file; on a
   pipe (cat x.tar | pax -r, ssh host cat x.tar | pax) it fails and leaves
   the stream where it was, so every later header read is misaligned. */
/* tar mode (GNU tar's words): a truncated archive is "Unexpected EOF in
   archive", reported once; the reader then ends with GNU's fatal line. */
static int pax_tar_words, pax_unexpected_eof;
static int pax_aborted(void){ return bashos_pax_style && bashos_pax_style->aborted; }
static void pax_truncated(const char *pax_words){
    if(bashos_pax_style && bashos_pax_style->aborted) return;
    if(!pax_tar_words){ builtin_error("%s", pax_words); return; }
    if(!pax_unexpected_eof++) builtin_error("Unexpected EOF in archive");
}
/* tar mode, a regular file: where the archive starts and ends, in whole
   blocks; pax_tar_end is -1 for a pipe. GNU tar reads records of 20 blocks
   and seeks over the full records of a member it does not want. That goes
   wrong after a short record, and may end behind a cut archive unnoticed. */
enum { PAX_RECORD = 20 };
static off_t pax_tar_origin, pax_tar_end = -1;
static int pax_tar_uneven;      /* the last record is a short one */
static void pax_tar_bounds(FILE *f, off_t origin, int stream){
    struct stat st;
    pax_tar_origin = origin;
    pax_tar_end = pax_tar_words && !stream && origin >= 0 && fstat(bashos_pax_style && bashos_pax_style->seek_fd > 0 ? bashos_pax_style->seek_fd : fileno(f), &st) == 0 && S_ISREG(st.st_mode)
                  ? (st.st_size - origin) / 512 : -1;
    pax_tar_uneven = pax_tar_end >= 0 && (st.st_size - origin) % (512 * PAX_RECORD);
}
static void pax_misaligned(void){
    pax_unexpected_eof++;
    builtin_error("rmtlseek not stopped at a record boundary");
}
/* The data of a member, N bytes at POS, was wanted but is cut short: said
   for the member and again for the archive behind it. */
static void pax_member_cut(off_t pos, unsigned long long n){
    pax_truncated(NULL);
    off_t missing = pos - pax_tar_origin + (off_t)n - pax_tar_end * 512;
    if(pax_tar_end >= 0 && pax_tar_uneven && missing >= 2 * PAX_RECORD * 512) pax_misaligned();
    else if(!pax_aborted()) builtin_error("Unexpected EOF in archive");
}
/* Skip N bytes that go beyond the end: 0 when nobody notices, or -1. */
static off_t pax_tar_size;      /* of the member's data, without padding */
static int pax_skip_cut(FILE *f, off_t start, unsigned long long n){
    off_t rest = start % PAX_RECORD ? PAX_RECORD - start % PAX_RECORD : 0;   /* of this record */
    off_t size = (pax_tar_size + 511) / 512 * 512 == (off_t)n ? pax_tar_size : (off_t)n;
    off_t beyond = size - rest * 512, record = PAX_RECORD * 512;
    if(rest && pax_tar_end < start + rest){
        if(beyond >= record){ pax_misaligned(); return -1; }
    } else if(beyond >= record && beyond % record == 0)
        return fseeko(f, 0, SEEK_END);
    pax_truncated(NULL);
    return -1;
}
static int skip_bytes(FILE *f, unsigned long long n){
    if(n == 0) return 0;
    if(pax_tar_end >= 0){
        off_t start = (ftello(f) - pax_tar_origin) / 512, blocks = (off_t)((n + 511) / 512);
        if(start + blocks > pax_tar_end) return pax_skip_cut(f, start, n);
    }
    /* tar --totals: what nobody reads is passed over, as GNU tar does. */
    if(pax_tar_end >= 0 && bashos_pax_style && bashos_pax_style->seek_fd > 0) return fseeko(f, (off_t)n, SEEK_CUR);
    unsigned char sink[4096];
    while(n){
        size_t want = n > sizeof sink ? sizeof sink : (size_t)n;
        size_t got = fread(sink, 1, want, f);
        if(got == 0){ pax_truncated("archive truncated in member body"); return -1; }
        n -= got;
    }
    return 0;
}
static int zero_block(const unsigned char *b){ for(int i=0;i<512;i++) if(b[i]) return 0; return 1; }
static void name_from_hdr(char *out, unsigned char *h){
    char name[101], pref[156];
    memcpy(name,h,100); name[100]=0;
    memcpy(pref,h+345,155); pref[155]=0;
    /* GNU and v7 headers have no prefix field (old GNU keeps times there). */
    if(!memcmp(h+257, "ustar  ", 8) || memcmp(h+257, "ustar", 5)) pref[0] = 0;
    if(pref[0]) snprintf(out,257,"%s/%s",pref,name); else snprintf(out,257,"%s",name);
}
static int unsafe_path(const char *name){
    if(!name||!*name||name[0]=='/') return 1;
    const char *p=name;
    while(*p){
        while(*p=='/') p++;
        const char *q=p;
        while(*q&&*q!='/') q++;
        if(q-p==2&&p[0]=='.'&&p[1]=='.') return 1;
        p=q;
    }
    return 0;
}

/* ustar checksum: sum of all 512 header bytes with the 8-byte checksum
   field treated as ASCII spaces during the sum. Returns 1 if the stored
   value matches, 0 if it does not. */
static int hdr_checksum_ok(const unsigned char *h){
    unsigned long long stored = octal((const char *)h+148, 8);
    unsigned long long sum = 0;
    for(int i=0;i<512;i++) sum += (i>=148 && i<156) ? (unsigned char)' ' : h[i];
    return sum == stored;
}

/* A v7 header (no magic): what GNU tar --format=v7 and old tars write. Its
   magic field is empty and its checksum is right. */
static int hdr_v7(const unsigned char *h){
    for(int i = 257; i < 265; i++) if(h[i]) return 0;
    return (h[0] || h[156] == 'V') && hdr_checksum_ok(h);
}
static int hdr_known(const unsigned char *h){
    return (!memcmp(h+257, "ustar", 5) && hdr_checksum_ok(h)) || hdr_v7(h);
}

/* ---- tar --transform ---------------------------------------------------- */
#define XF_REG  1   /* member names */
#define XF_SYM  2   /* symlink targets */
#define XF_HARD 4   /* hardlink targets */
struct bashos_pax_xform {
    regex_t re;
    char *repl;
    int global, nth, scope;
    /* pax -s: the first rule that matches ends the list; print reports
       "OLD >> NEW" on stderr. */
    int first, print;
    struct bashos_pax_xform *next;
};

void bashos_pax_xform_free(struct bashos_pax_xform **list){
    while(*list){
        struct bashos_pax_xform *next = (*list)->next;
        regfree(&(*list)->re); free((*list)->repl); free(*list);
        *list = next;
    }
}

/* One delimited field of s/REGEX/REPL/: "\DELIM" stands for DELIM, other
   escapes are kept for regcomp and the replacement. */
static const char *xform_field(const char *p, char delim, char **out){
    size_t n = strlen(p);
    char *buf = malloc(n + 1), *w = buf;
    if(!buf) return NULL;
    while(*p && *p != delim){
        if(*p == '\\' && p[1] == delim){ *w++ = delim; p += 2; continue; }
        if(*p == '\\' && p[1]){ *w++ = *p++; }
        *w++ = *p++;
    }
    *w = 0;
    if(*p != delim){ free(buf); return NULL; }
    *out = buf;
    return p + 1;
}

int bashos_pax_xform_add(struct bashos_pax_xform **list, const char *expr){
    const char *p = expr;
    /* GNU tar: each expression starts from the default scope, which a
       leading flags=FLAGS; sets (from none); r, s and h then add to it and
       R, S and H take away (a5-064). */
    int dflt = XF_REG | XF_SYM | XF_HARD;
    if(!strncmp(p, "flags=", 6)){
        dflt = 0;
        for(p += 6; *p && *p != ';'; p++){
            switch(*p){
            case 'r': dflt |= XF_REG; break;
            case 'R': dflt &= ~XF_REG; break;
            case 's': dflt |= XF_SYM; break;
            case 'S': dflt &= ~XF_SYM; break;
            case 'h': dflt |= XF_HARD; break;
            case 'H': dflt &= ~XF_HARD; break;
            default: builtin_error("Unknown transform flag: %c", *p); return -1;
            }
        }
    }
    while(*p){
        while(*p == ';') p++;
        if(!*p) break;
        if(*p != 's' || !p[1]){ builtin_error("Invalid transform expression"); return -1; }
        char delim = p[1];
        char *regex = NULL, *repl = NULL;
        p = xform_field(p + 2, delim, &regex);
        if(p) p = xform_field(p, delim, &repl);
        if(!p){ free(regex); builtin_error("Invalid transform expression"); return -1; }
        int cflags = 0, global = 0, nth = 0, scope = dflt;
        for(; *p && *p != ';'; p++){
            switch(*p){
            case 'g': global = 1; break;
            case 'i': cflags |= REG_ICASE; break;
            case 'x': cflags |= REG_EXTENDED; break;
            case 'r': scope |= XF_REG; break;
            case 'R': scope &= ~XF_REG; break;
            case 's': scope |= XF_SYM; break;
            case 'S': scope &= ~XF_SYM; break;
            case 'h': scope |= XF_HARD; break;
            case 'H': scope &= ~XF_HARD; break;
            default:
                if(*p >= '0' && *p <= '9'){ nth = nth * 10 + (*p - '0'); break; }
                builtin_error("Unknown flag in transform expression: %c", *p);
                free(regex); free(repl); return -1;
            }
        }
        struct bashos_pax_xform *x = calloc(1, sizeof *x);
        if(!x){ free(regex); free(repl); builtin_error("out of memory"); return -1; }
        int err = regcomp(&x->re, regex, cflags);
        free(regex);
        if(err){
            char msg[128]; regerror(err, &x->re, msg, sizeof msg);
            builtin_error("Invalid transform expression: %s", msg);
            free(repl); free(x); return -1;
        }
        x->repl = repl; x->global = global; x->nth = nth;
        x->scope = scope;
        struct bashos_pax_xform **tail = list;
        while(*tail) tail = &(*tail)->next;
        *tail = x;
    }
    return 0;
}

/* pax -s /OLD/NEW/[gp]: any delimiter, a basic regular expression, and
   only the first matching -s applies to a name. */
static int pax_subst_add(struct bashos_pax_xform **list, const char *expr){
    char *regex = NULL, *repl = NULL;
    const char *p = expr;
    if(*p) p = xform_field(p + 1, *expr, &regex);
    if(p && *expr) p = xform_field(p, *expr, &repl);
    if(!p || !*expr){ free(regex); builtin_error("Invalid replacement string %s", expr); return -1; }
    int global = 0, print = 0;
    for(; *p; p++){
        if(*p == 'g') global = 1;
        else if(*p == 'p') print = 1;
        else { free(regex); free(repl); builtin_error("Invalid replacement string %s", expr); return -1; }
    }
    struct bashos_pax_xform *x = calloc(1, sizeof *x);
    if(!x){ free(regex); free(repl); builtin_error("out of memory"); return -1; }
    int err = regcomp(&x->re, regex, 0);
    free(regex);
    if(err){
        char msg[128]; regerror(err, &x->re, msg, sizeof msg);
        builtin_error("%s while compiling regular expression %s", msg, expr);
        free(repl); free(x); return -1;
    }
    x->repl = repl; x->global = global; x->first = 1; x->print = print;
    x->scope = XF_REG | XF_SYM | XF_HARD;
    struct bashos_pax_xform **tail = list;
    while(*tail) tail = &(*tail)->next;
    *tail = x;
    return 0;
}

static int xform_put(char **buf, size_t *len, size_t *cap, const char *s, size_t n){
    if(*len + n + 1 > *cap){
        size_t nc = *cap ? *cap : 64;
        while(nc < *len + n + 1) nc *= 2;
        char *q = realloc(*buf, nc);
        if(!q) return -1;
        *buf = q; *cap = nc;
    }
    memcpy(*buf + *len, s, n); *len += n; (*buf)[*len] = 0;
    return 0;
}

/* tar --transform case conversion (GNU tar's transform.c): \U and \L turn
   what follows to upper or lower case until \E (or another of them), and
   \u and \l change only the first character of the next non-empty piece
   (a literal run, & or a group), after which the earlier \U/\L state comes
   back. pax -s keeps these escapes as plain characters. */
enum { XC_STOP = 0, XC_UP, XC_LOW, XC_UP_NEXT, XC_LOW_NEXT };
struct xform_case { int ctl, saved; };

static int xform_put_case(char **buf, size_t *len, size_t *cap, struct xform_case *c,
                          const char *s, size_t n){
    if(!n) return 0;
    if(c->ctl == XC_STOP) return xform_put(buf, len, cap, s, n);
    size_t start = *len;
    if(xform_put(buf, len, cap, s, n) < 0) return -1;
    char *p = *buf + start;
    switch(c->ctl){
    case XC_UP_NEXT:  p[0] = (char)toupper((unsigned char)p[0]); break;
    case XC_LOW_NEXT: p[0] = (char)tolower((unsigned char)p[0]); break;
    case XC_UP:  for(size_t i = 0; i < n; i++) p[i] = (char)toupper((unsigned char)p[i]); break;
    case XC_LOW: for(size_t i = 0; i < n; i++) p[i] = (char)tolower((unsigned char)p[i]); break;
    }
    if(c->ctl == XC_UP_NEXT || c->ctl == XC_LOW_NEXT){ c->ctl = c->saved; c->saved = XC_STOP; }
    return 0;
}

static void xform_case_set(struct xform_case *c, int ctl){
    if((ctl == XC_UP_NEXT || ctl == XC_LOW_NEXT) && c->saved == XC_STOP &&
       c->ctl != XC_UP_NEXT && c->ctl != XC_LOW_NEXT)
        c->saved = c->ctl;
    c->ctl = ctl;
}

/* NAME rewritten by every rule whose scope includes SCOPE (malloc'd), or
   NULL when out of memory. */
static char *xform_apply(const struct bashos_pax_xform *x, const char *name, int scope){
    char *cur = strdup(name);
    for(; cur && x; x = x->next){
        if(!(x->scope & scope)) continue;
        char *out = NULL; size_t len = 0, cap = 0;
        size_t pos = 0, n = strlen(cur);
        int count = 0, failed = 0;
        regmatch_t m[10];
        if(xform_put(&out, &len, &cap, "", 0) < 0){ free(cur); return NULL; }
        while(pos <= n && regexec(&x->re, cur + pos, 10, m, pos ? REG_NOTBOL : 0) == 0){
            size_t so = pos + (size_t)m[0].rm_so, eo = pos + (size_t)m[0].rm_eo;
            count++;
            failed |= xform_put(&out, &len, &cap, cur + pos, so - pos);
            if(x->nth && count < x->nth) failed |= xform_put(&out, &len, &cap, cur + so, eo - so);
            else {
                struct xform_case c = { XC_STOP, XC_STOP };
                const char *lit = x->repl;   /* the pending literal run */
                char ch;
#define XF_FLUSH(end) (failed |= xform_put_case(&out, &len, &cap, &c, lit, (size_t)((end) - lit)))
                for(const char *r = x->repl; *r; r++){
                    if(*r == '&'){
                        XF_FLUSH(r); lit = r + 1;
                        failed |= xform_put_case(&out, &len, &cap, &c, cur + so, eo - so);
                    } else if(*r == '\\' && r[1] >= '0' && r[1] <= '9'){
                        XF_FLUSH(r);
                        int g = *++r - '0';
                        lit = r + 1;
                        if(m[g].rm_so >= 0)
                            failed |= xform_put_case(&out, &len, &cap, &c, cur + pos + m[g].rm_so,
                                                     (size_t)(m[g].rm_eo - m[g].rm_so));
                    } else if(*r == '\\' && !x->first && r[1] &&
                              strchr("ULulE", r[1])){
                        XF_FLUSH(r);
                        r++;
                        lit = r + 1;
                        xform_case_set(&c, *r == 'U' ? XC_UP : *r == 'L' ? XC_LOW :
                                           *r == 'u' ? XC_UP_NEXT : *r == 'l' ? XC_LOW_NEXT : XC_STOP);
                    } else if(*r == '\\' && r[1]){
                        /* \n is a newline; any other escaped character
                           stands for itself. */
                        XF_FLUSH(r);
                        r++;
                        ch = *r == 'n' ? '\n' : *r;
                        lit = r + 1;
                        /* GNU makes it a piece of its own, so a pending
                           \u or \l applies to it. */
                        failed |= xform_put_case(&out, &len, &cap, &c, &ch, 1);
                    }
                }
                XF_FLUSH(x->repl + strlen(x->repl));
#undef XF_FLUSH
            }
            if(eo == so){   /* an empty match: keep the next character and move on */
                if(so < n) failed |= xform_put(&out, &len, &cap, cur + so, 1);
                pos = so + 1;
            } else pos = eo;
            if(!x->global && (!x->nth || count >= x->nth)) break;
        }
        if(pos < n) failed |= xform_put(&out, &len, &cap, cur + pos, n - pos);
        if(failed){ free(cur); free(out); return NULL; }
        if(x->first && count){
            if(x->print && scope == XF_REG) fprintf(stderr, "%s >> %s\n", cur, out);
            free(cur);
            return out;
        }
        free(cur);
        cur = out;
    }
    return cur;
}

/* --exclude: a pattern excludes NAME when it matches the whole name or any
   part after a '/' (GNU's unanchored default; '*' matches '/' unless
   NO_MATCH_SLASH, tar --no-wildcards-match-slash). One marked in ANCHORED
   (tar --anchored; ANCHORED may be NULL) matches from the start only. */
static int name_excluded(const char **pats, const unsigned char *anchored, size_t npats, const char *path, int no_match_slash){
    if(!npats) return 0;
    size_t n = strlen(path);
    char *name = malloc(n + 1);
    if(!name) return 0;
    memcpy(name, path, n + 1);
    while(n > 1 && name[n-1] == '/') name[--n] = '\0';
    int hit = 0;
    for(size_t i = 0; i < npats && !hit; i++){
        for(const char *p = name; p; p = strchr(p, '/') ? strchr(p, '/') + 1 : NULL){
            if(!*p) break;
            unsigned flags = anchored ? anchored[i] : 0;
            int match;
            if(flags & BASHOS_PAX_EXCLUDE_LITERAL){
                size_t len = strlen(pats[i]);
                match = !strncmp(pats[i], p, len) && (!p[len] || p[len] == '/');
            } else match = fnmatch(pats[i], p, FNM_LEADING_DIR | (no_match_slash ? FNM_PATHNAME : 0)) == 0;
            if(match){ hit = 1; break; }
            if(flags & BASHOS_PAX_EXCLUDE_ANCHORED) break;
        }
    }
    free(name);
    return hit;
}

/* ---- POSIX ACLs (tar --acls) ---------------------------------------------
   Linux keeps an ACL in the system.posix_acl_* xattr as a 4-byte version (2)
   and 8-byte entries {u16 tag, u16 perm, u32 id}; GNU tar archives it as
   acl_to_text() output (one "tag:qualifier:rwx" per line). */
#define ACL_EA_VERSION 2
#define ACL_TAG_USER_OBJ  0x01
#define ACL_TAG_USER      0x02
#define ACL_TAG_GROUP_OBJ 0x04
#define ACL_TAG_GROUP     0x08
#define ACL_TAG_MASK      0x10
#define ACL_TAG_OTHER     0x20

/* The ACL in xattr KEY of PATH as text (malloc'd), or NULL when it has none. */
static char *acl_text(const char *path, const char *key){
    unsigned char buf[4096];
    ssize_t n = getxattr(path, key, buf, sizeof buf);
    if(n < 4 || (n - 4) % 8) return NULL;
    uint32_t version; memcpy(&version, buf, 4);
    if(version != ACL_EA_VERSION) return NULL;
    char *out = NULL; size_t len = 0, cap = 0;
    for(ssize_t i = 4; i < n; i += 8){
        uint16_t tag, perm; uint32_t id;
        memcpy(&tag, buf + i, 2); memcpy(&perm, buf + i + 2, 2); memcpy(&id, buf + i + 4, 4);
        const char *kind = tag == ACL_TAG_USER_OBJ || tag == ACL_TAG_USER ? "user" :
                           tag == ACL_TAG_GROUP_OBJ || tag == ACL_TAG_GROUP ? "group" :
                           tag == ACL_TAG_MASK ? "mask" : tag == ACL_TAG_OTHER ? "other" : NULL;
        if(!kind){ free(out); return NULL; }
        char qual[64] = "";
        if(tag == ACL_TAG_USER){
            struct passwd *pw = getpwuid((uid_t)id);
            snprintf(qual, sizeof qual, "%s", pw ? pw->pw_name : "");
            if(!pw) snprintf(qual, sizeof qual, "%llu", (unsigned long long)id);
        } else if(tag == ACL_TAG_GROUP){
            struct group *gr = getgrgid((gid_t)id);
            snprintf(qual, sizeof qual, "%s", gr ? gr->gr_name : "");
            if(!gr) snprintf(qual, sizeof qual, "%llu", (unsigned long long)id);
        }
        char line[128];
        int l = snprintf(line, sizeof line, "%s:%s:%c%c%c\n", kind, qual,
                         perm & 4 ? 'r' : '-', perm & 2 ? 'w' : '-', perm & 1 ? 'x' : '-');
        if(xform_put(&out, &len, &cap, line, (size_t)l) < 0){ free(out); return NULL; }
    }
    return out;
}

static int acl_entry_cmp(const void *a, const void *b){
    const unsigned char *x = a, *y = b;
    uint16_t tx, ty; uint32_t ix, iy;
    memcpy(&tx, x, 2); memcpy(&ty, y, 2); memcpy(&ix, x + 4, 4); memcpy(&iy, y + 4, 4);
    return tx != ty ? (tx < ty ? -1 : 1) : ix != iy ? (ix < iy ? -1 : 1) : 0;
}

/* Set xattr KEY of PATH from ACL text (lines or commas). Returns 0 or -1. */
static int acl_set_text(const char *path, const char *key, const char *text){
    unsigned char buf[4 + 8 * 256];
    size_t n = 4;
    uint32_t version = ACL_EA_VERSION; memcpy(buf, &version, 4);
    const char *p = text;
    while(*p){
        while(*p == '\n' || *p == ',' || *p == ' ' || *p == '\t') p++;
        if(!*p) break;
        if(*p == '#'){ while(*p && *p != '\n') p++; continue; }
        const char *e = p; while(*e && *e != '\n' && *e != ','){ e++; }
        char entry[256]; size_t el = (size_t)(e - p);
        if(el >= sizeof entry || n + 8 > sizeof buf){ errno = EINVAL; return -1; }
        memcpy(entry, p, el); entry[el] = 0; p = e;
        char *c1 = strchr(entry, ':'), *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        if(!c2){ errno = EINVAL; return -1; }
        *c1 = *c2 = 0;
        const char *tagname = entry, *qual = c1 + 1, *perms = c2 + 1;
        char *c3 = strchr(perms, ':'); if(c3) *c3 = 0;    /* ":effective" comments */
        uint16_t tag = 0, perm = 0; uint32_t id = 0xffffffffu;
        if(!strcmp(tagname, "user") || !strcmp(tagname, "u")) tag = *qual ? ACL_TAG_USER : ACL_TAG_USER_OBJ;
        else if(!strcmp(tagname, "group") || !strcmp(tagname, "g")) tag = *qual ? ACL_TAG_GROUP : ACL_TAG_GROUP_OBJ;
        else if(!strcmp(tagname, "mask") || !strcmp(tagname, "m")) tag = ACL_TAG_MASK;
        else if(!strcmp(tagname, "other") || !strcmp(tagname, "o")) tag = ACL_TAG_OTHER;
        else { errno = EINVAL; return -1; }
        if(tag == ACL_TAG_USER || tag == ACL_TAG_GROUP){
            char *end; unsigned long long v = strtoull(qual, &end, 10);
            if(*qual && !*end) id = (uint32_t)v;
            else if(tag == ACL_TAG_USER){ struct passwd *pw = getpwnam(qual); if(!pw){ errno = EINVAL; return -1; } id = pw->pw_uid; }
            else { struct group *gr = getgrnam(qual); if(!gr){ errno = EINVAL; return -1; } id = gr->gr_gid; }
        }
        for(const char *q = perms; *q; q++){
            if(*q == 'r') perm |= 4; else if(*q == 'w') perm |= 2; else if(*q == 'x') perm |= 1;
            else if(*q != '-'){ errno = EINVAL; return -1; }
        }
        memcpy(buf + n, &tag, 2); memcpy(buf + n + 2, &perm, 2); memcpy(buf + n + 4, &id, 4);
        n += 8;
    }
    if(n == 4) return 0;
    qsort(buf + 4, (n - 4) / 8, 8, acl_entry_cmp);
    return setxattr(path, key, buf, n, 0);
}

/* ---- sparse members (tar -S) --------------------------------------------- */
struct sparse_seg { unsigned long long off, len; };
struct sparse_map { struct sparse_seg *v; size_t n, cap; };

static int sparse_add(struct sparse_map *m, unsigned long long off, unsigned long long len){
    if(m->n == m->cap){
        size_t cap = m->cap ? m->cap * 2 : 8;
        struct sparse_seg *v = realloc(m->v, cap * sizeof *v);
        if(!v) return -1;
        m->v = v; m->cap = cap;
    }
    m->v[m->n].off = off; m->v[m->n].len = len; m->n++;
    return 0;
}

/* The data segments of FD (size SIZE) when it has holes; 0 when it is
   stored whole, 1 with MAP filled (ending, as GNU's does, with a
   zero-length segment at SIZE). */
static int sparse_scan(int fd, off_t size, struct sparse_map *m){
    off_t pos = 0;
    while(pos < size){
        off_t data = lseek(fd, pos, SEEK_DATA);
        if(data < 0){ if(errno == ENXIO) break; return 0; }
        off_t hole = lseek(fd, data, SEEK_HOLE);
        if(hole < 0) return 0;
        if(sparse_add(m, (unsigned long long)data, (unsigned long long)(hole - data)) < 0) return -1;
        pos = hole;
    }
    lseek(fd, 0, SEEK_SET);
    if(m->n == 1 && m->v[0].off == 0 && m->v[0].len == (unsigned long long)size){ m->n = 0; return 0; }
    if(sparse_add(m, (unsigned long long)size, 0) < 0) return -1;
    return 1;
}

struct pax_xattr {
    struct pax_xattr *next;
    size_t size;
    char name[256]; /* Linux extended attribute names are at most 255 bytes. */
    char value[];
};

struct pax_meta {
    struct pax_xattr *attrs, *attrs_tail;
    char *path, *linkpath, *uname, *gname;
    unsigned long long size, uid, gid;
    time_t mtime;
    long mtime_nsec;   /* the mtime record's fraction, 0..999999999 */
    int has_size, has_mtime, has_uid, has_gid;
    int typeflag;
    /* GNU.sparse.* (PAX sparse formats 0.1 and 1.0) and SCHILY.acl.* */
    char *sparse_name, *sparse_map, *acl_access, *acl_default;
    unsigned long long sparse_realsize;
    int sparse_major, sparse_minor, has_sparse_realsize, has_sparse_major;
    /* GNU.dumpdir (an incremental directory's contents, NULs included), or
       the body of a GNU 'D' member. */
    char *dumpdir;
    size_t dumpdir_len;
};

static int tar_list_xattrs, tar_list_acls, tar_list_level;
static const char **pax_xinc, **pax_xexc;
static size_t pax_nxinc, pax_nxexc;
static int xattr_kept(const char *attr, const char *const *inc, size_t ni, const char *const *exc, size_t ne);

static void tar_list_acl(FILE *out, const char *text, const char *prefix, const char **sep){
    for(const char *p = text; p && *p; ){
        size_t n = strcspn(p, "\r\n,");
        if(n){ fprintf(out, "%s%s%.*s", *sep, prefix, (int)n, p); *sep = ","; }
        p += n;
        if(*p) p++;
    }
}

static void tar_verbose_details(FILE *out, const struct pax_meta *eff){
    if(tar_list_acls && (eff->acl_access || eff->acl_default)){
        const char *sep = "  a: ";
        tar_list_acl(out, eff->acl_access, "", &sep);
        tar_list_acl(out, eff->acl_default, "default:", &sep);
        fputc('\n', out);
    }
    if(tar_list_xattrs) for(struct pax_xattr *a = eff->attrs; a; a = a->next)
        if(xattr_kept(a->name, pax_xinc, pax_nxinc, pax_xexc, pax_nxexc))
            fprintf(out, "  x: %zu %s\n", a->size, a->name);
}

static void pax_meta_free(struct pax_meta *m){
    free(m->path); free(m->linkpath); free(m->uname); free(m->gname);
    free(m->sparse_name); free(m->sparse_map); free(m->acl_access); free(m->acl_default);
    while(m->attrs){
        struct pax_xattr *next = m->attrs->next;
        free(m->attrs); m->attrs = next;
    }
    free(m->dumpdir);
    memset(m, 0, sizeof *m);
}

static int pax_dup_field(char **dst, const char *src){
    if(!src) return 0;
    free(*dst);
    return (*dst = strdup(src)) ? 0 : -1;
}

static int pax_meta_copy(struct pax_meta *dst, const struct pax_meta *src){
    pax_meta_free(dst);
    if(src->path){ dst->path = strdup(src->path); if(!dst->path) return -1; }
    if(src->linkpath){ dst->linkpath = strdup(src->linkpath); if(!dst->linkpath) return -1; }
    if(src->uname){ dst->uname = strdup(src->uname); if(!dst->uname) return -1; }
    if(src->gname){ dst->gname = strdup(src->gname); if(!dst->gname) return -1; }
    dst->size = src->size; dst->mtime = src->mtime; dst->mtime_nsec = src->mtime_nsec;
    dst->uid = src->uid; dst->gid = src->gid;
    dst->has_size = src->has_size; dst->has_mtime = src->has_mtime;
    dst->has_uid = src->has_uid; dst->has_gid = src->has_gid;
    dst->typeflag = src->typeflag;
    if(pax_dup_field(&dst->sparse_name, src->sparse_name) < 0 || pax_dup_field(&dst->sparse_map, src->sparse_map) < 0 ||
       pax_dup_field(&dst->acl_access, src->acl_access) < 0 || pax_dup_field(&dst->acl_default, src->acl_default) < 0)
        return -1;
    dst->sparse_realsize = src->sparse_realsize; dst->has_sparse_realsize = src->has_sparse_realsize;
    dst->sparse_major = src->sparse_major; dst->sparse_minor = src->sparse_minor;
    dst->has_sparse_major = src->has_sparse_major;
    if(src->dumpdir){
        if(!(dst->dumpdir = malloc(src->dumpdir_len + 1))) return -1;
        memcpy(dst->dumpdir, src->dumpdir, src->dumpdir_len + 1);
        dst->dumpdir_len = src->dumpdir_len;
    }
    return 0;
}

/* Move the fields LOCAL sets onto EFF (a copy of the global header). */
static void pax_meta_merge(struct pax_meta *eff, struct pax_meta *local){
#define MOVE(f) if(local->f){ free(eff->f); eff->f = local->f; local->f = NULL; }
    MOVE(path) MOVE(linkpath) MOVE(uname) MOVE(gname)
    MOVE(sparse_name) MOVE(sparse_map) MOVE(acl_access) MOVE(acl_default)
    if(local->dumpdir) eff->dumpdir_len = local->dumpdir_len;
    MOVE(dumpdir)
    eff->attrs = local->attrs; local->attrs = local->attrs_tail = NULL;
#undef MOVE
    if(local->has_size){ eff->size = local->size; eff->has_size = 1; }
    if(local->has_mtime){ eff->mtime = local->mtime; eff->mtime_nsec = local->mtime_nsec; eff->has_mtime = 1; }
    if(local->has_uid){ eff->uid = local->uid; eff->has_uid = 1; }
    if(local->has_gid){ eff->gid = local->gid; eff->has_gid = 1; }
    if(local->typeflag) eff->typeflag = local->typeflag;
    if(local->has_sparse_realsize){ eff->sparse_realsize = local->sparse_realsize; eff->has_sparse_realsize = 1; }
    if(local->has_sparse_major){ eff->sparse_major = local->sparse_major; eff->sparse_minor = local->sparse_minor; eff->has_sparse_major = 1; }
}

/* A pax time record, "[-]SECONDS[.FRACTION]": the time as whole seconds
   and nanoseconds (0..999999999), so -0.5 is -1 s + 500000000 ns. */
static int pax_parse_time(const char *s, time_t *out, long *nsec){
    char *e;
    errno = 0;
    long long v = strtoll(s, &e, 10);
    long ns = 0;
    if(errno || e == s || (long long)(time_t)v != v) return -1;
    if(*e == '.'){
        const char *fraction = ++e;
        long scale = 100000000L;
        for(; *e >= '0' && *e <= '9'; e++, scale /= 10) ns += (*e - '0') * scale;
        if(e == fraction) return -1;
    }
    if(*e && *e != '\n') return -1;
    if(ns && *s == '-'){
        if(v == LLONG_MIN || (long long)(time_t)(v - 1) != v - 1) return -1;
        v -= 1; ns = 1000000000L - ns;
    }
    *out = (time_t)v;
    *nsec = ns;
    return 0;
}

static int pax_set_string(char **dst, const char *val, size_t n){
    char *p = malloc(n + 1);
    if(!p) return -1;
    memcpy(p, val, n); p[n] = 0;
    free(*dst); *dst = p; return 0;
}

static int pax_read_xattr(struct pax_meta *m, const char *key, size_t len, const char *value, size_t size){
    struct pax_xattr *a = malloc(sizeof *a + size);
    if(!a) return -1;
    size_t n = 0;
    for(size_t i = 0; i < len; i++){
        char c = key[i];
        if(c == '%' && i + 2 < len){
            if(!memcmp(key+i+1, "3D", 2)){ c = '='; i += 2; }
            else if(!memcmp(key+i+1, "25", 2)){ c = '%'; i += 2; }
        }
        if(!c || n == sizeof a->name - 1){ free(a); builtin_error("invalid extended attribute name"); return -1; }
        a->name[n++] = c;
    }
    a->name[n] = 0; a->size = size; a->next = NULL;
    memcpy(a->value, value, size);
    if(m->attrs_tail) m->attrs_tail->next = a;
    else m->attrs = a;
    m->attrs_tail = a;
    return 0;
}

static int xattr_kept(const char *attr, const char *const *inc, size_t ni, const char *const *exc, size_t ne){
    for(size_t i = 0; i < ne; i++) if(fnmatch(exc[i], attr, 0) == 0) return 0;
    for(size_t i = 0; i < ni; i++) if(fnmatch(inc[i], attr, 0) == 0) return 1;
    return ni == 0;
}

static int pax_restore_xattrs(int fd, const char *name, const struct pax_meta *member){
    int bad = 0;
    for(struct pax_xattr *a = member->attrs; a; a = a->next){
        if(strncmp(a->name, "user.", 5) || !xattr_kept(a->name, pax_xinc, pax_nxinc, pax_xexc, pax_nxexc)) continue;
        if(fsetxattr(fd, a->name, a->value, a->size, 0) < 0){
            builtin_error("%s: cannot set %s: %s", name, a->name, strerror(errno)); bad = 1;
        }
    }
    return bad;
}

/* A numeric pax record (size, uid, gid) as GNU tar reads it: decimal
   digits only (a leading '-' only for zero), in 0..MAX. Anything else is
   reported, unless QUIET, and the record ignored, so the member keeps its
   header's value: 1, or 0 with *OUT set. */
static int pax_num_record(const char *key, size_t klen, const char *val, size_t vlen,
                          unsigned long long max, unsigned long long *out, int quiet){
    size_t i = vlen && val[0] == '-';
    unsigned long long v = 0;
    int over = 0, start = (int)i;
    for(; i < vlen && val[i] >= '0' && val[i] <= '9'; i++){
        unsigned d = (unsigned)(val[i] - '0');
        if(over || v > (max - d) / 10) over = 1;
        else v = v * 10 + d;
    }
    if(i == (size_t)start || i != vlen){
        if(!quiet) builtin_error("Malformed extended header: invalid %.*s=%.*s", (int)klen, key, (int)vlen, val);
        return 1;
    }
    if(over || (start && v)){
        if(!quiet) builtin_error("Extended header %.*s=%.*s is out of range 0..%llu", (int)klen, key, (int)vlen, val, max);
        return 1;
    }
    *out = (unsigned long long)v;
    return 0;
}

enum pax_keyword_kind { PAX_LOCAL, PAX_GLOBAL, PAX_DELETE };
struct pax_keyword {
    struct pax_keyword *next;
    enum pax_keyword_kind kind;
    char *value;
    char key[];
};

/* tar --pax-option while an archive is read: records that are passed over. */
static const struct pax_keyword *pax_read_rules;

static int pax_rule_hides(const struct pax_keyword *r, const char *key){
    for(; r; r = r->next)
        if((r->kind == PAX_DELETE && !fnmatch(r->value, key, 0)) || (r->kind == PAX_LOCAL && !strcmp(r->key, key)))
            return 1;
    return 0;
}

/* The records of a pax extended header into M: 0, or 1 when a record was
   invalid and ignored (reported unless QUIET), or -1 when the header
   itself is malformed. */
static int pax_parse_records(const char *body, size_t len, struct pax_meta *m, int xattrs, int quiet, int name_unknown){
    size_t pos = 0;
    int ignored = 0;
    while(pos < len && body[pos]){
        char *e; errno = 0; unsigned long long reclen = strtoull(body + pos, &e, 10);
        if(errno || e == body + pos || *e != ' ' || reclen > len - pos || reclen <= (size_t)(e + 1 - (body + pos))){
            builtin_error("malformed pax extended header record");
            return -1;
        }
        char *line = (char *)body + pos;
        char *kv = e + 1;
        char *nl = line + reclen - 1;
        if(*nl != '\n'){
            builtin_error("malformed pax extended header record: missing newline");
            return -1;
        }
        char *eq = memchr(kv, '=', (size_t)(nl - kv));
        if(eq){
            size_t klen = (size_t)(eq - kv), vlen = (size_t)(nl - eq - 1);
            const char *val = eq + 1;
            if(pax_read_rules){
                *eq = 0;
                int hidden = pax_rule_hides(pax_read_rules, kv);
                *eq = '=';
                if(hidden){ pos += reclen; continue; }
            }
            if(klen == 4 && !memcmp(kv, "path", 4)){
                if(pax_set_string(&m->path, val, vlen) < 0) return -1;
            } else if(klen == 8 && !memcmp(kv, "linkpath", 8)){
                if(pax_set_string(&m->linkpath, val, vlen) < 0) return -1;
            } else if(klen == 4 && !memcmp(kv, "size", 4)){
                if(pax_num_record(kv, klen, val, vlen, LLONG_MAX, &m->size, quiet)) ignored = 1;
                else m->has_size = 1;
            } else if(klen == 5 && !memcmp(kv, "mtime", 5)){
                char tmp[64] = "";
                if(vlen < sizeof tmp) memcpy(tmp, val, vlen);
                if(pax_parse_time(tmp, &m->mtime, &m->mtime_nsec) < 0){
                    if(!quiet) builtin_error("Malformed extended header: invalid mtime=%.*s", (int)(vlen < 256 ? vlen : 256), val);
                    ignored = 1;
                } else m->has_mtime = 1;
            } else if(klen == 3 && (!memcmp(kv, "uid", 3) || !memcmp(kv, "gid", 3))){
                unsigned long long *id = kv[0] == 'u' ? &m->uid : &m->gid;
                if(pax_num_record(kv, klen, val, vlen, UINT32_MAX, id, quiet)) ignored = 1;
                else if(kv[0] == 'u') m->has_uid = 1;
                else m->has_gid = 1;
            } else if(klen == 5 && !memcmp(kv, "uname", 5)){
                if(pax_set_string(&m->uname, val, vlen) < 0) return -1;
            } else if(klen == 5 && !memcmp(kv, "gname", 5)){
                if(pax_set_string(&m->gname, val, vlen) < 0) return -1;
            } else if(klen == 8 && !memcmp(kv, "typeflag", 8) && vlen){
                m->typeflag = (unsigned char)val[0];
            } else if(klen == 15 && !memcmp(kv, "GNU.sparse.name", 15)){
                if(pax_set_string(&m->sparse_name, val, vlen) < 0) return -1;
            } else if(klen == 14 && !memcmp(kv, "GNU.sparse.map", 14)){
                if(pax_set_string(&m->sparse_map, val, vlen) < 0) return -1;
                if(!m->has_sparse_major){ m->sparse_major = 0; m->sparse_minor = 1; m->has_sparse_major = 1; }
            } else if((klen == 17 && !memcmp(kv, "GNU.sparse.offset", 17)) ||
                      (klen == 19 && !memcmp(kv, "GNU.sparse.numbytes", 19))){
                /* format 0.0: the map as pairs of records */
                size_t old = m->sparse_map ? strlen(m->sparse_map) : 0;
                char *g = memchr(val, 0, vlen) ? NULL : realloc(m->sparse_map, old + vlen + 2);
                if(!g) return -1;
                m->sparse_map = g;
                if(old) g[old++] = ',';
                memcpy(g + old, val, vlen); g[old + vlen] = 0;
                m->has_sparse_major = 1; m->sparse_major = 0;
            } else if((klen == 19 && !memcmp(kv, "GNU.sparse.realsize", 19)) ||
                      (klen == 15 && !memcmp(kv, "GNU.sparse.size", 15))){
                char tmp[64]; if(vlen >= sizeof tmp) return -1;
                memcpy(tmp, val, vlen); tmp[vlen] = 0;
                char *e2; errno = 0; m->sparse_realsize = strtoull(tmp, &e2, 10);
                if(errno || *e2) return -1;
                m->has_sparse_realsize = 1;
            } else if((klen == 16 && !memcmp(kv, "GNU.sparse.major", 16)) ||
                      (klen == 16 && !memcmp(kv, "GNU.sparse.minor", 16))){
                int v = vlen ? atoi(val) : 0;
                if(kv[12] == 'a') m->sparse_major = v; else m->sparse_minor = v;
                m->has_sparse_major = 1;
            } else if(xattrs && klen > 13 && !memcmp(kv, "SCHILY.xattr.", 13)){
                if(vlen > 65536){ builtin_error("extended attribute value too large"); return -1; }
                if(pax_read_xattr(m, kv + 13, klen - 13, val, vlen) < 0) return -1;
            } else if(klen == 17 && !memcmp(kv, "SCHILY.acl.access", 17)){
                if(pax_set_string(&m->acl_access, val, vlen) < 0) return -1;
            } else if(klen == 18 && !memcmp(kv, "SCHILY.acl.default", 18)){
                if(pax_set_string(&m->acl_default, val, vlen) < 0) return -1;
            } else if(klen == 11 && !memcmp(kv, "GNU.dumpdir", 11)){
                if(pax_set_string(&m->dumpdir, val, vlen) < 0) return -1;
                m->dumpdir_len = vlen;
            } else if(name_unknown){
                static const char *const known[] = { "atime", "ctime", "comment", "charset", "SCHILY.xattr.*",
                    "RHT.security.selinux", "GNU.sparse.numblocks", "GNU.volume.label", "GNU.volume.filename",
                    "GNU.volume.size", "GNU.volume.offset", NULL };
                size_t i = 0;
                *eq = 0;
                while(known[i] && fnmatch(known[i], kv, 0)) i++;
                if(!known[i]) builtin_error("Ignoring unknown extended header keyword %s", bos_q(kv));
                *eq = '=';
            }
        }
        pos += reclen;
    }
    return ignored;
}

static void trim_gnu_long_body(char *body, unsigned long long sz){
    while(sz > 0 && (body[sz - 1] == '\0' || body[sz - 1] == '\n'))
        body[--sz] = '\0';
}

static int read_padded_body(FILE *f, unsigned long long sz, char **out){
    char *body = calloc(sz + 1, 1);
    if(!body) return -1;
    if(sz && fread(body, 1, sz, f) != sz){ free(body); return -1; }
    unsigned long long pad = (512 - (sz % 512)) % 512;
    if(pad && skip_bytes(f, pad) < 0){ free(body); return -1; }
    *out = body; return 0;
}

/* Create any missing parent directories of path (think mkdir -p). */
static int mkpath_parents(const char *path, mode_t dir_mode){
    size_t n = strlen(path);
    char *buf = malloc(n + 1);
    if(!buf) return -1;
    memcpy(buf, path, n + 1);
    /* A directory archive member commonly ends in '/'.  That separator
       names the member itself, not a parent to create with dir_mode. */
    while(n > 1 && buf[n-1] == '/') buf[--n] = 0;
    int rc = 0;
    for(char *p = buf + 1; *p; p++){
        if(*p == '/'){ *p = 0;
            if(mkdir(buf, dir_mode) < 0 && errno != EEXIST){ rc = -1; break; }
            *p = '/'; }
    }
    free(buf);
    return rc;
}

/* Join A and B with one slash. The caller frees the result. */
static char *pax_path_join(const char *a, const char *b){
    size_t al = strlen(a), bl = strlen(b);
    int slash = al && a[al - 1] != '/';
    char *out = malloc(al + (slash ? 1 : 0) + bl + 1);
    if(!out) return NULL;
    memcpy(out, a, al);
    size_t n = al;
    if(slash) out[n++] = '/';
    memcpy(out + n, b, bl + 1);
    return out;
}

/* The whole symlink target. readlink does not write a NUL, and a short
   buffer used to keep a prefix and report success (r135-a2-007). */
static char *pax_readlink_alloc(const char *path){
    size_t sz = 256;
    for(;;){
        char *buf = malloc(sz + 1);
        if(!buf) return NULL;
        ssize_t r = readlink(path, buf, sz);
        if(r < 0){ int e = errno; free(buf); errno = e; return NULL; }
        if((size_t)r < sz){ buf[r] = 0; return buf; }
        free(buf);
        if(sz > (size_t)-1 / 4) return NULL;
        sz *= 2;
    }
}

/* tar extract: a negative mtime is restored and reported (r135-a2-024). */
static int tar_warn_old_times;
static void warn_old_timestamp(const char *name, time_t mtime){
    struct tm tm;
    char stamp[64];
    if(!name || !*name) return;
    if(!localtime_r(&mtime, &tm) || !strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm))
        snprintf(stamp, sizeof stamp, "%lld", (long long)mtime);
    builtin_error("%s: implausibly old time stamp %s", name, stamp);
}

static int set_mtime(const char *path, time_t mtime, long nsec, int is_symlink){
    if(tar_warn_old_times && mtime < 0) warn_old_timestamp(path, mtime);
    struct timespec ts[2];
    ts[0].tv_sec = 0; ts[0].tv_nsec = UTIME_OMIT;
    ts[1].tv_sec = mtime; ts[1].tv_nsec = nsec;
    return utimensat(AT_FDCWD, path, ts, is_symlink ? AT_SYMLINK_NOFOLLOW : 0);
}

/* GNU tar 1.35, on extract only: "NAME: time stamp YYYY-MM-DD HH:MM:SS is
   N[.frac] s in the future". builtin_error supplies the "tar: " prefix
   (standalone wording: the command name, no script or line number). The
   status stays 0. The clock is the start of this read, and -m/--touch
   does not restore the archived time, so it does not warn. */
static struct timespec tar_extract_started;
static int tar_extract_started_ok;

static void tar_extract_clock(int on){
    tar_extract_started_ok = 0;
    if(on && clock_gettime(CLOCK_REALTIME, &tar_extract_started) == 0)
        tar_extract_started_ok = 1;
}

static void warn_future_timestamp(const char *name, time_t mtime){
    struct timespec now;
    struct tm tm;
    time_t sec, ds;
    long dn;
    char stamp[64], delta[80], frac[16];
    int n;
    if(!tar_extract_started_ok || !name || !*name) return;
    now = tar_extract_started;
    /* The archived mtime has no nanoseconds. It is after the start of
       this extract only when its second is strictly later. */
    if(mtime <= now.tv_sec) return;
    sec = mtime;
    if(!localtime_r(&sec, &tm) || !strftime(stamp, sizeof stamp, "%Y-%m-%d %H:%M:%S", &tm))
        snprintf(stamp, sizeof stamp, "%lld", (long long)mtime);
    ds = mtime - now.tv_sec;
    dn = -now.tv_nsec;
    if(dn < 0){ dn += 1000000000L; ds--; }
    if(ds < 0) return;
    if(dn == 0)
        snprintf(delta, sizeof delta, "%lld", (long long)ds);
    else {
        n = snprintf(frac, sizeof frac, "%09ld", dn);
        if(n < 0) return;
        while(n > 1 && frac[n - 1] == '0') frac[--n] = '\0';
        snprintf(delta, sizeof delta, "%lld.%s", (long long)ds, frac);
    }
    builtin_error("%s: time stamp %s is %s s in the future", name, stamp, delta);
}

/* Ustar device numbers are octal ASCII, optionally padded with spaces or
   NUL. Reject malformed fields before a privileged filesystem operation. */
static int pax_device_number(const unsigned char *s, size_t len, unsigned long long *out){
    unsigned long long n = 0; int digits = 0, ended = 0;
    for(size_t i = 0; i < len; i++){
        if(s[i] >= '0' && s[i] <= '7'){
            if(ended || n > (ULLONG_MAX - (unsigned long long)(s[i] - '0')) / 8){ errno = EINVAL; return -1; }
            n = n * 8 + (unsigned long long)(s[i] - '0'); digits = 1;
        } else if(s[i] == 0 || s[i] == ' '){
            if(digits || s[i] == 0) ended = 1;
        } else { errno = EINVAL; return -1; }
    }
    *out = n; return 0;
}

/* Create a device under a directory-fd walk that refuses symlink parents.
   Build a sibling first so EPERM, bad device numbers and timestamp errors
   leave any existing destination untouched. */
static int pax_device_replace(const char *path, mode_t mode, dev_t dev, time_t mtime, long mtime_nsec, int fresh_mtime){
    char *copy = strdup(path), *save = NULL;
    int dfd = -1, rc = -1, saved;
    if(!copy) return -1;
    char *base = strrchr(copy, '/');
    if(base) *base++ = 0; else base = copy;
    if(!*base || !strcmp(base, ".") || !strcmp(base, "..")){ errno = EINVAL; goto out; }
    dfd = open(".", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if(dfd < 0) goto out;
    if(base != copy){
        for(char *part = strtok_r(copy, "/", &save); part; part = strtok_r(NULL, "/", &save)){
            if(!strcmp(part, ".")) continue;
            if(!strcmp(part, "..")){ errno = EINVAL; goto out; }
            int next = openat(dfd, part, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if(next < 0 && errno == ENOENT){
                if(mkdirat(dfd, part, 0755) < 0 && errno != EEXIST) goto out;
                next = openat(dfd, part, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            }
            if(next < 0) goto out;
            close(dfd); dfd = next;
        }
    }
    static unsigned long long sequence;
    char tmp[80]; int made = 0, tfd = -1;
    for(unsigned i = 0; i < 128; i++){
        snprintf(tmp, sizeof tmp, ".pax-node-%ld-%llu", (long)getpid(), ++sequence);
        mode_t mask = umask(0);
        int r = mkdirat(dfd, tmp, 0700); saved = errno;
        umask(mask); errno = saved;
        if(r == 0){ made = 1; break; }
        if(errno != EEXIST) goto out;
    }
    if(!made){ errno = EEXIST; goto out; }
    tfd = openat(dfd, tmp, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat tempstat;
    if(tfd < 0 || fstat(tfd, &tempstat) < 0 || tempstat.st_uid != geteuid() ||
       (tempstat.st_mode & 0777) != 0700){
        saved = errno ? errno : EACCES; if(tfd >= 0) close(tfd);
        unlinkat(dfd, tmp, AT_REMOVEDIR); errno = saved; goto out;
    }
    mode_t mask = umask(0);
    int made_node = mknodat(tfd, "node", mode, dev); saved = errno;
    umask(mask); errno = saved;
    struct timespec ts[2] = {{0, UTIME_OMIT}, {mtime, mtime_nsec}};
    if(made_node < 0 || (!fresh_mtime && utimensat(tfd, "node", ts, AT_SYMLINK_NOFOLLOW) < 0) ||
       renameat(tfd, "node", dfd, base) < 0){
        saved = errno; if(made_node == 0) unlinkat(tfd, "node", 0);
        close(tfd); unlinkat(dfd, tmp, AT_REMOVEDIR); errno = saved; goto out;
    }
    close(tfd);
    if(unlinkat(dfd, tmp, AT_REMOVEDIR) < 0) goto out;
    rc = 0;
out:
    saved = errno; if(dfd >= 0) close(dfd); free(copy); errno = saved; return rc;
}

static FILE *pax_archive_out;       /* the archive being written, for tar -R */

/* Where tar's listing goes. */
static FILE *tar_lis(void){ return bashos_pax_style && bashos_pax_style->out ? bashos_pax_style->out : stdout; }

/* tar -R: the block that the line to come is about. */
static void tar_block(FILE *out, long long block){
    if(bashos_pax_style && bashos_pax_style->block_number && block >= 0)
        fprintf(out, "block %lld: ", block + bashos_pax_style->base);
}
static long long tar_block_written(void){
    if(!bashos_pax_style || !bashos_pax_style->block_number || !pax_archive_out) return -1;
    if(bashos_pax_style->written){ fflush(pax_archive_out); return (long long)(*bashos_pax_style->written / 512); }
    off_t at = ftello(pax_archive_out);
    return at < 0 ? -1 : (long long)(at / 512);
}
static int tar_quoted_too(unsigned char c){
    return bashos_pax_style && (bashos_pax_style->quote[c / 8] >> (c % 8) & 1);
}

/* NAME as tar --quoting-style STYLE writes it (malloc'd; NULL when out of
   memory). escape, GNU's default, writes C escapes (\n, \\, \ooo) for
   what the locale cannot print; c also quotes the name, c-maybe only
   when something was escaped. */
/* The shell styles: NAME as is when a shell would take it so, else in
   single quotes ('\'' for a quote; "..." when a quote is the only
   reason). The -escape styles write a run of control bytes as one
   $'...' (\n, \ooo). A run at the end of the name closes that escape
   with the final quote, so it does not gain an extra ''. */
static char *tar_quote_shell(const char *name, int style){
    int always = style == BASHOS_QUOTE_SHELL_ALWAYS || style == BASHOS_QUOTE_SHELL_ESCAPE_ALWAYS;
    int esc = style == BASHOS_QUOTE_SHELL_ESCAPE || style == BASHOS_QUOTE_SHELL_ESCAPE_ALWAYS;
    size_t n = strlen(name);
    int need = always || !n || name[0] == '#' || name[0] == '~', squote = 0, other = 0, ctl = 0;
    for(size_t i = 0; i < n; i++){
        unsigned char c = (unsigned char)name[i];
        if(tar_quoted_too(c)) other = 1;
        if(c == '\'') squote = 1;
        else if(strchr(" \t\n!\"$&()*;<=>?[\\^`|", c) || c < 0x20 || c == 0x7f){
            other = 1;
            if(c < 0x20 || c == 0x7f) ctl = 1;
        }
    }
    if(squote || other) need = 1;
    /* Worst case per input byte: 9 for a control byte under the -escape
       styles ('$'\ooo''), 4 for a quote ('\''); then the two outer quotes
       and the NUL (sprintf's own NUL lands within that room). */
    char *out = malloc(n * 9 + 3), *w = out;
    if(!out) return NULL;
    if(!need){ memcpy(out, name, n + 1); return out; }
    if(squote && !other && !strpbrk(name, "$`\\\"")){
        *w++ = '"'; memcpy(w, name, n); w += n; *w++ = '"'; *w = 0; return out;
    }
    *w++ = '\'';
    /* pending: the current output is inside $'...' . The next ordinary
       byte closes it and reopens the single quotes ('') . */
    int pending = 0;
    for(size_t i = 0; i < n; i++){
        unsigned char c = (unsigned char)name[i];
        if(c == '\''){ memcpy(w, "'\\''", 4); w += 4; pending = 0; continue; }
        if(esc && ctl && (c < 0x20 || c == 0x7f)){
            if(!pending){ memcpy(w, "'$'", 3); w += 3; pending = 1; }
            static const char letters[] = "\aa\bb\ff\nn\rr\tt\vv";
            const char *e = NULL;
            for(const char *l = letters; *l; l += 2) if((unsigned char)*l == c){ e = l + 1; break; }
            if(e) w += sprintf(w, "\\%c", *e);
            else w += sprintf(w, "\\%03o", c);
            continue;
        }
        if(pending){ memcpy(w, "''", 2); w += 2; pending = 0; }
        *w++ = (char)c;
    }
    *w++ = '\''; *w = 0;
    return out;
}

/* locale and clocale are c with the locale's quotes, as GNU's quotearg
   picks them without a message catalog: U+2018/U+2019 in UTF-8, else
   'NAME' for locale and "NAME" for clocale (r99-a6-018). The closing
   quote inside the name gets a backslash. */
static char *tar_quote(const char *name, int style){
    if(style == BASHOS_QUOTE_LITERAL) return strdup(name);
    if(style >= BASHOS_QUOTE_SHELL) return tar_quote_shell(name, style);
    const char *lq = "\"", *rq = "\"";
    if(style == BASHOS_QUOTE_LOCALE || style == BASHOS_QUOTE_CLOCALE){
        if(bos_quote_utf8()){ lq = "\xe2\x80\x98"; rq = "\xe2\x80\x99"; }
        else if(style == BASHOS_QUOTE_LOCALE) lq = rq = "'";
    }
    size_t n = strlen(name), lql = strlen(lq), rql = strlen(rq);
    char *out = malloc(n * 4 + lql + rql + 1), *w = out;
    if(!out) return NULL;
    int quoted = style != BASHOS_QUOTE_ESCAPE && style != BASHOS_QUOTE_C_MAYBE, escaped = 0;
    memcpy(w, lq, lql); w += lql;
    mbstate_t ps; memset(&ps, 0, sizeof ps);
    for(size_t i = 0; i < n; ){
        unsigned char c = (unsigned char)name[i];
        static const char letters[] = "\aa\bb\ff\nn\rr\tt\vv";
        const char *e = NULL;
        if(c == '\\'){ *w++ = '\\'; *w++ = '\\'; i++; escaped = 1; continue; }
        if(style != BASHOS_QUOTE_ESCAPE && !strncmp(name + i, rq, rql)){
            *w++ = '\\'; memcpy(w, rq, rql); w += rql; i += rql; escaped = 1; continue;
        }
        for(const char *l = letters; *l; l += 2) if((unsigned char)*l == c){ e = l + 1; break; }
        if(e){ *w++ = '\\'; *w++ = *e; i++; escaped = 1; continue; }
        if(tar_quoted_too(c)){ *w++ = '\\'; *w++ = (char)c; i++; escaped = 1; continue; }
        if(c >= 0x80){
            wchar_t wc; size_t k = mbrtowc(&wc, name + i, n - i, &ps);
            if(k != (size_t)-1 && k != (size_t)-2 && k > 0 && iswprint((wint_t)wc)){
                memcpy(w, name + i, k); w += k; i += k; continue;
            }
            memset(&ps, 0, sizeof ps);
        }
        if(c < 0x20 || c >= 0x7f){ w += sprintf(w, "\\%03o", c); i++; escaped = 1; continue; }
        *w++ = (char)c; i++;
    }
    *w = 0;
    if(style == BASHOS_QUOTE_C_MAYBE && escaped) quoted = 1;
    if(quoted){ memcpy(w, rq, rql); w[rql] = 0; return out; }
    memmove(out, out + lql, (size_t)(w - out) - lql + 1);
    return out;
}

/* NAME quoted as GNU's quotearg_colon does for "NAME: message"
   diagnostics: the escape and C styles put a backslash before ':', the
   shell styles quote a name that has one. */
static char *tar_quote_colon(const char *name, int style){
    if(strchr(name, ':')){
        if(style == BASHOS_QUOTE_SHELL) return tar_quote(name, BASHOS_QUOTE_SHELL_ALWAYS);
        if(style == BASHOS_QUOTE_SHELL_ESCAPE) return tar_quote(name, BASHOS_QUOTE_SHELL_ESCAPE_ALWAYS);
    }
    char *q = tar_quote(name, style);
    if(!q || style == BASHOS_QUOTE_LITERAL || style >= BASHOS_QUOTE_SHELL || !strchr(q, ':')) return q;
    size_t n = strlen(q), colons = 0;
    for(const char *p = q; *p; p++) colons += *p == ':';
    char *out = malloc(n + colons + 1), *w = out;
    if(!out){ free(q); return NULL; }
    for(const char *p = q; *p; p++){ if(*p == ':') *w++ = '\\'; *w++ = *p; }
    *w = 0;
    free(q);
    return out;
}

/* One member in GNU tar's verbose listing: mode string, owner/group, size
   or device numbers, modification time, name and link target. The
   owner/group/size field starts 19 columns wide and only grows. */
struct pax_meta;
static void tar_verbose_line_to(FILE *out, const unsigned char *h, const struct pax_meta *eff, int typeflag, unsigned mode,
                                unsigned long long sz, time_t mtime, const char *name, const char *raw, const char *ln,
                                int *ugswidth);
static void tar_verbose_line(const unsigned char *h, const struct pax_meta *eff, int typeflag, unsigned mode, unsigned long long sz,
                             time_t mtime, const char *name, const char *raw, const char *ln, int *ugswidth){
    tar_verbose_line_to(tar_lis(), h, eff, typeflag, mode, sz, mtime, name, raw, ln, ugswidth);
}

/* tar --numeric-owner: the listing shows ids instead of names. */
static int tar_list_numeric;

/* NAME is the quoted name, RAW the same name unquoted: a directory whose
   name does not end in '/' gets one after the quoted name, so the test is
   on RAW (a quoting style's closing quote is not the name's end). */
static void tar_verbose_line_to(FILE *out, const unsigned char *h, const struct pax_meta *eff, int typeflag, unsigned mode,
                                unsigned long long sz, time_t mtime, const char *name, const char *raw, const char *ln,
                                int *ugswidth){
    char perms[12], owner[288], group[288], size[64], when[64];
    perms[0] = typeflag == '5' ? 'd' : typeflag == '2' ? 'l' : typeflag == '3' ? 'c' :
               typeflag == '4' ? 'b' : typeflag == '6' ? 'p' : typeflag == '1' ? 'h' : typeflag == 'V' ? 'V' : typeflag == 'M' ? 'M' : '-';
    static const char rwx[] = "rwxrwxrwx";
    for(int i = 0; i < 9; i++) perms[1+i] = (mode & (0400u >> i)) ? rwx[i] : '-';
    if(mode & 04000) perms[3] = (mode & 0100) ? 's' : 'S';
    if(mode & 02000) perms[6] = (mode & 0010) ? 's' : 'S';
    if(mode & 01000) perms[9] = (mode & 0001) ? 't' : 'T';
    perms[10] = 0;
    if(tar_list_acls && eff && (eff->acl_access || eff->acl_default)) strcpy(perms + 10, "+");
    else if(tar_list_xattrs && eff) for(struct pax_xattr *a = eff->attrs; a; a = a->next){
        if(xattr_kept(a->name, pax_xinc, pax_nxinc, pax_xexc, pax_nxexc)){
            strcpy(perms + 10, "*");
            break;
        }
    }
    /* A pax member's uname=/gname=/uid=/gid= records override the header's
       fields, as GNU tar lists them (r85-a3-005). */
    if(tar_list_numeric) owner[0] = group[0] = 0;
    else {
        if(eff && eff->uname) snprintf(owner, sizeof owner, "%s", eff->uname);
        else snprintf(owner, sizeof owner, "%.32s", (const char *)h+265);
        if(eff && eff->gname) snprintf(group, sizeof group, "%s", eff->gname);
        else snprintf(group, sizeof group, "%.32s", (const char *)h+297);
    }
    if(!owner[0]) snprintf(owner, sizeof owner, "%llu", eff && eff->has_uid ? eff->uid : octal((char *)h+108, 8));
    if(!group[0]) snprintf(group, sizeof group, "%llu", eff && eff->has_gid ? eff->gid : octal((char *)h+116, 8));
    if(typeflag == '3' || typeflag == '4')
        snprintf(size, sizeof size, "%llu,%llu", octal((char *)h+329, 8), octal((char *)h+337, 8));
    else snprintf(size, sizeof size, "%llu", sz);
    struct tm tm;
    struct bashos_pax_style *look = bashos_pax_style;
    if(!(look && look->utc ? gmtime_r : localtime_r)(&mtime, &tm) ||
       !strftime(when, sizeof when, look && look->full_time ? "%Y-%m-%d %H:%M:%S" : "%Y-%m-%d %H:%M", &tm))
        snprintf(when, sizeof when, "%lld", (long long)mtime);
    else if(look && look->full_time && eff && eff->has_mtime && eff->mtime_nsec){
        size_t n = strlen(when);
        n += (size_t)snprintf(when + n, sizeof when - n, ".%09ld", eff->mtime_nsec);
        while(when[n-1] == '0') when[--n] = 0;
    }
    int pad = (int)(strlen(owner) + 1 + strlen(group) + 1 + strlen(size));
    if(pad > *ugswidth) *ugswidth = pad;
    /* The time's column too grows with the longest one so far. */
    int wide = (int)strlen(when);
    if(bashos_pax_style && wide < bashos_pax_style->date_width) wide = bashos_pax_style->date_width;
    else if(bashos_pax_style) bashos_pax_style->date_width = wide;
    fprintf(out, "%s %s/%s %*s %-*s %s%s", perms, owner, group,
           (int)(*ugswidth - pad + strlen(size)), size, wide, when, name,
           typeflag == '5' && *raw && raw[strlen(raw)-1] != '/' ? "/" : "");
    if(typeflag == '2') fprintf(out, " -> %s", ln);
    else if(typeflag == '1') fprintf(out, " link to %s", ln);
    else if(typeflag == 'V') fputs("--Volume Header--", out);
    else if(typeflag == 'M') fprintf(out, "--Continued at byte %llu--", octal((const char *)h + 369, 12));
    putc('\n', out);
    if(tar_list_level >= 2 && eff) tar_verbose_details(out, eff);
}

/* One member in pax's verbose listing, in ls -l form: mode, link count,
   owner and group (8 wide), size or device numbers, date, name, and
   " == TARGET" for a hard link or " -> TARGET" for a symbolic link. */
static void pax_ls_line(const unsigned char *h, const struct pax_meta *eff, int typeflag, unsigned mode,
                        unsigned long long sz, time_t mtime, const char *name, const char *ln){
    char perms[11], owner[80], group[80], when[32];
    perms[0] = typeflag == '5' ? 'd' : typeflag == '2' ? 'l' : typeflag == '3' ? 'c' :
               typeflag == '4' ? 'b' : typeflag == '6' ? 'p' : '-';
    static const char rwx[] = "rwxrwxrwx";
    for(int i = 0; i < 9; i++) perms[1+i] = (mode & (0400u >> i)) ? rwx[i] : '-';
    if(mode & 04000) perms[3] = (mode & 0100) ? 's' : 'S';
    if(mode & 02000) perms[6] = (mode & 0010) ? 's' : 'S';
    if(mode & 01000) perms[9] = (mode & 0001) ? 't' : 'T';
    perms[10] = 0;
    if(eff && eff->uname) snprintf(owner, sizeof owner, "%s", eff->uname);
    else snprintf(owner, sizeof owner, "%.32s", (const char *)h+265);
    if(eff && eff->gname) snprintf(group, sizeof group, "%s", eff->gname);
    else snprintf(group, sizeof group, "%.32s", (const char *)h+297);
    if(!owner[0]) snprintf(owner, sizeof owner, "%llu", eff && eff->has_uid ? (unsigned long long)eff->uid : octal((char *)h+108, 8));
    if(!group[0]) snprintf(group, sizeof group, "%llu", eff && eff->has_gid ? (unsigned long long)eff->gid : octal((char *)h+116, 8));
    /* A date within six months shows the time, an older or future one the year. */
    struct tm tm; time_t now = time(NULL);
    const char *fmt = (mtime > now - 15724800 && mtime <= now + 15724800) ? "%b %e %H:%M" : "%b %e  %Y";
    if(!localtime_r(&mtime, &tm) || !strftime(when, sizeof when, fmt, &tm))
        snprintf(when, sizeof when, "%lld", (long long)mtime);
    printf("%s %2u %-8s %-8s ", perms, typeflag == '5' || typeflag == '1' ? 2u : 1u, owner, group);
    if(typeflag == '3' || typeflag == '4')
        printf("%4llu, %4llu ", octal((char *)h+329, 8), octal((char *)h+337, 8));
    else printf("%9llu ", typeflag == '5' || typeflag == '1' || typeflag == '2' ? 0ULL : sz);
    printf("%s %s", when, name);
    if(typeflag == '1') printf(" == %s", ln);
    else if(typeflag == '2') printf(" -> %s", ln);
    putchar('\n');
}

/* The owner an extracted member gets with same_owner: the archived user
   and group names when they exist here (GNU tar), else the archived ids. */
static void pax_member_owner(const unsigned char *h, const struct pax_meta *eff, int numeric,
                             uid_t *uid, gid_t *gid){
    char name[33];
    *uid = (uid_t)(eff->has_uid ? eff->uid : octal((const char *)h+108, 8));
    *gid = (gid_t)(eff->has_gid ? eff->gid : octal((const char *)h+116, 8));
    if(numeric) return;
    const char *un = eff->uname, *gn = eff->gname;
    if(!un){ snprintf(name, sizeof name, "%.32s", (const char *)h+265); un = name; }
    struct passwd *pw = *un ? getpwnam(un) : NULL;
    if(pw) *uid = pw->pw_uid;
    if(!gn){ snprintf(name, sizeof name, "%.32s", (const char *)h+297); gn = name; }
    struct group *gr = *gn ? getgrnam(gn) : NULL;
    if(gr) *gid = gr->gr_gid;
}

/* Give NAME the archived owner. Returns 0, or -1 after reporting the
   failure (counted like GNU tar's other per-member errors). */
static int pax_chown(const char *name, uid_t uid, gid_t gid,
                     const struct bashos_pax_read_options *options, int is_symlink){
    if((is_symlink ? lchown(name, uid, gid) : chown(name, uid, gid)) == 0) return 0;
    builtin_error("%s: Cannot change ownership to uid %llu, gid %llu: %s", name,
                  (unsigned long long)uid, (unsigned long long)gid, strerror(errno));
    if(options->member_errors) ++*options->member_errors;
    return -1;
}

static int pax_restore_owner(const char *name, const unsigned char *h, const struct pax_meta *eff,
                             const struct bashos_pax_read_options *options, int is_symlink){
    uid_t uid; gid_t gid;
    pax_member_owner(h, eff, options->numeric_owner, &uid, &gid);
    return pax_chown(name, uid, gid, options, is_symlink);
}

static void pax_set_acls(const char *name, const char *access, const char *dflt);

/* The index of the -C directory in use (0 without options->dirs). */
static size_t pax_current_dir(const struct bashos_pax_read_options *options){
    return options->dirs ? options->dirs->current : 0;
}

/* Change to -C directory I, opening it (and those it is relative to) on
   first use. Returns 0, or -1 after GNU tar's fatal diagnostic. */
static int pax_use_dir(const struct bashos_pax_read_options *options, size_t i){
    struct bashos_pax_dirs *d = options->dirs;
    if(!d || d->current == i) return 0;
#ifdef O_PATH
    int flags = O_PATH|O_DIRECTORY|O_CLOEXEC;   /* search permission is enough */
#else
    int flags = O_RDONLY|O_DIRECTORY|O_CLOEXEC;
#endif
    size_t k = i;
    while(k && d->v[k].fd < 0 && d->v[k].name[0] != '/') k--;
    for(; k <= i; k++)
        if(d->v[k].fd < 0 && (d->v[k].fd = openat(d->v[k-1].fd, d->v[k].name, flags)) < 0) goto fail;
    k = i;
    if(fchdir(d->v[i].top_fd >= 0 ? d->v[i].top_fd : d->v[i].fd) < 0) goto fail;
    d->current = i;
    return 0;
fail:
    builtin_error("%s: Cannot open: %s", bashos_pax_tar_name(d->v[k].name, BASHOS_QUOTE_ESCAPE), strerror(errno));
    builtin_error("Error is not recoverable: exiting now");
    return -1;
}

/* Directory owner and times are set once the members inside it have been
   extracted (as GNU tar does), so later members do not disturb them.
   WHERE is the -C directory NAME is relative to. */
struct pax_delayed { char *name, *acl_access, *acl_default; time_t mtime; long mtime_nsec; mode_t mode, made_mode; uid_t uid; gid_t gid; int owner, perms; size_t where; };
struct pax_delayed_list { struct pax_delayed *v; size_t n, cap; };

static int pax_inside(const char *dir, const char *name){
    size_t len = strlen(dir);
    return !strncmp(name, dir, len) && name[len] == '/';
}

/* A symlink whose target is absolute or climbs with "..": GNU tar first puts
   an empty placeholder file there and makes the link once the rest of the
   archive is out, so no later member can be written through it. */
struct pax_dlink { char *name, *target; dev_t dev; ino_t ino; time_t mtime; long mtime_nsec; uid_t uid; gid_t gid; int owner; size_t where; };
struct pax_dlink_list { struct pax_dlink *v; size_t n, cap; };

static int pax_delay_link(struct pax_dlink_list *l, const char *name, const char *target, time_t mtime, long mtime_nsec){
    if(l->n == l->cap){
        size_t cap = l->cap ? l->cap * 2 : 16;
        struct pax_dlink *v = realloc(l->v, cap * sizeof *v);
        if(!v) return -1;
        l->v = v; l->cap = cap;
    }
    struct pax_dlink *d = &l->v[l->n];
    memset(d, 0, sizeof *d);
    int fd = open(name, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC, 0);
    if(fd < 0) return -1;
    struct stat st;
    if(fstat(fd, &st) < 0){ int e = errno; close(fd); unlink(name); errno = e; return -1; }
    close(fd);
    if(!(d->name = strdup(name)) || !(d->target = strdup(target))){
        free(d->name); unlink(name); errno = ENOMEM; return -1;
    }
    d->dev = st.st_dev; d->ino = st.st_ino; d->mtime = mtime; d->mtime_nsec = mtime_nsec;
    l->n++;
    return 0;
}

/* Replace each placeholder that is still ours with its symlink, keeping
   the times of the directory it sits in. */
static int pax_finish_links(struct pax_dlink_list *l, const struct bashos_pax_read_options *options){
    int rc = 0;
    for(size_t i = 0; i < l->n; i++){
        struct pax_dlink *d = &l->v[i];
        struct stat st, parent;
        char *slash = strrchr(d->name, '/'), *dir = NULL;
        if(slash) dir = strndup(d->name, slash == d->name ? 1 : (size_t)(slash - d->name));
        int entered = pax_use_dir(options, d->where) == 0;
        if(!entered) rc = -1;
        int have_parent = stat(dir ? dir : ".", &parent) == 0;
        if(entered && lstat(d->name, &st) == 0 && S_ISREG(st.st_mode) && st.st_dev == d->dev &&
           st.st_ino == d->ino && st.st_size == 0 && unlink(d->name) == 0){
            if(symlink(d->target, d->name) < 0){
                builtin_error(options->tar_mode ? "%s: Cannot create symlink to %s: %s" : "%s: %s",
                              d->name, bos_q (d->target), strerror(errno));
                if(options->member_errors) ++*options->member_errors;
                rc = -1;
            } else {
                if(d->owner) pax_chown(d->name, d->uid, d->gid, options, 1);
                if(!options->fresh_mtime){
                    if(options->tar_mode) warn_future_timestamp(d->name, d->mtime);
                    set_mtime(d->name, d->mtime, d->mtime_nsec, 1);
                }
            }
            if(have_parent){
                struct timespec ts[2] = { parent.st_atim, parent.st_mtim };
                utimensat(AT_FDCWD, dir ? dir : ".", ts, 0);
            }
        }
        free(dir); free(d->name); free(d->target);
    }
    free(l->v); l->v = NULL; l->n = l->cap = 0;
    return rc;
}

/* Finish the pending directories that do not contain NAME (all when NULL).
   One of another -C directory waits: its members may still come. */
static int pax_finish_dirs(struct pax_delayed_list *l, const char *name,
                           const struct bashos_pax_read_options *options){
    int rc = 0;
    while(l->n && !(name && (l->v[l->n-1].where != pax_current_dir(options) ||
                             pax_inside(l->v[l->n-1].name, name)))){
        struct pax_delayed *d = &l->v[--l->n];
        if(pax_use_dir(options, d->where) < 0){ rc = -1; goto next; }
        if(d->owner){
            if(pax_chown(d->name, d->uid, d->gid, options, 0) < 0) rc = -1;
            else if(d->mode & 07000) chmod(d->name, d->mode & 07777);
        }
        /* tar -p: the archived mode with no umask, sticky and setgid bits too. */
        if(d->perms) chmod(d->name, d->mode & 07777);
        /* A directory made writable for its members gets its own mode back. */
        else if(d->made_mode) chmod(d->name, d->made_mode & 07777);
        if(d->acl_access || d->acl_default) pax_set_acls(d->name, d->acl_access, d->acl_default);
        if(!options->fresh_mtime){
            if(options->tar_mode) warn_future_timestamp(d->name, d->mtime);
            set_mtime(d->name, d->mtime, d->mtime_nsec, 0);
        }
next:
        free(d->name); free(d->acl_access); free(d->acl_default);
    }
    return rc;
}

static int pax_delay_dir(struct pax_delayed_list *l, const char *name, time_t mtime, mode_t mode,
                         const unsigned char *h, const struct pax_meta *eff,
                         const struct bashos_pax_read_options *options){
    if(l->n == l->cap){
        size_t cap = l->cap ? l->cap * 2 : 16;
        struct pax_delayed *v = realloc(l->v, cap * sizeof *v);
        if(!v) return -1;
        l->v = v; l->cap = cap;
    }
    struct pax_delayed *d = &l->v[l->n];
    memset(d, 0, sizeof *d);
    if(!(d->name = strdup(name))) return -1;
    size_t len = strlen(d->name);
    while(len > 1 && d->name[len-1] == '/') d->name[--len] = 0;
    d->mtime = mtime; d->mtime_nsec = eff->has_mtime ? eff->mtime_nsec : 0;
    d->where = pax_current_dir(options);
    d->mode = mode; d->owner = options->same_owner;
    d->perms = options->tar_mode && options->preserve;
    if(options->acls && ((eff->acl_access && !(d->acl_access = strdup(eff->acl_access))) ||
                         (eff->acl_default && !(d->acl_default = strdup(eff->acl_default)))))
        return -1;
    if(d->owner) pax_member_owner(h, eff, options->numeric_owner, &d->uid, &d->gid);
    l->n++;
    return 0;
}

/* GNU.sparse.map (format 0.1): "OFFSET,SIZE,OFFSET,SIZE...". */
static int sparse_map_from_record(const char *text, struct sparse_map *m){
    const char *p = text;
    while(p && *p){
        char *e; errno = 0;
        unsigned long long off = strtoull(p, &e, 10);
        if(errno || e == p || *e != ',') return -1;
        p = e + 1;
        unsigned long long len = strtoull(p, &e, 10);
        if(errno || e == p || (*e && *e != ',')) return -1;
        if(sparse_add(m, off, len) < 0) return -1;
        p = *e ? e + 1 : e;
    }
    return 0;
}

/* Format 1.0: the map heads the member body as decimal lines (count, then
   offset/size pairs), padded to a block. *USED is the bytes it took. */
static int sparse_map_from_body(FILE *f, struct sparse_map *m, unsigned long long *used){
    char block[513]; unsigned long long nums[2]; int have = 0;
    long long count = -1;
    char digits[32]; size_t nd = 0;
    *used = 0;
    for(;;){
        if(fread(block, 1, 512, f) != 512) return -1;
        *used += 512;
        for(int i = 0; i < 512; i++){
            char c = block[i];
            if(c >= '0' && c <= '9'){ if(nd + 1 >= sizeof digits) return -1; digits[nd++] = c; continue; }
            if(c != '\n') return -1;
            if(!nd) return -1;
            digits[nd] = 0; nd = 0;
            unsigned long long v = strtoull(digits, NULL, 10);
            if(count < 0){ count = (long long)v; if(count == 0) return 0; continue; }
            nums[have++] = v;
            if(have == 2){
                if(sparse_add(m, nums[0], nums[1]) < 0) return -1;
                have = 0;
                if((long long)m->n == count) return 0;
            }
        }
    }
}

/* Old GNU format ('S'): four map entries in the header, more in extension
   blocks that precede the data; the data holds only the segments. */
static int sparse_map_from_gnu_header(FILE *f, const unsigned char *h, struct sparse_map *m,
                                      unsigned long long *realsize){
    *realsize = octal((const char *)h + 483, 12);
    const unsigned char *e = h + 386;
    int extended = h[482];
    for(int i = 0; i < 4; i++, e += 24){
        if(!e[0]) break;
        if(sparse_add(m, octal((const char *)e, 12), octal((const char *)e + 12, 12)) < 0) return -1;
    }
    while(extended){
        unsigned char x[512];
        if(fread(x, 1, 512, f) != 512) return -1;
        e = x;
        for(int i = 0; i < 21; i++, e += 24){
            if(!e[0]) break;
            if(sparse_add(m, octal((const char *)e, 12), octal((const char *)e + 12, 12)) < 0) return -1;
        }
        extended = x[504];
    }
    return 0;
}

/* Write a sparse member's segments (DATA bytes in F) to O; a seekable O
   gets holes, a pipe gets zeros. Returns 0, or -1 on a short archive. */
static int sparse_write(FILE *f, FILE *o, const struct sparse_map *m, unsigned long long data,
                        unsigned long long realsize){
    struct stat ost;
    int seekable = fstat(fileno(o), &ost) == 0 && S_ISREG(ost.st_mode);
    unsigned long long pos = 0;
    unsigned char buf[16384];
    for(size_t i = 0; i < m->n; i++){
        const struct sparse_seg *g = &m->v[i];
        if(g->off < pos || g->len > data) return -1;
        if(seekable){ if(fseeko(o, (off_t)g->off, SEEK_SET) < 0) return -1; }
        else { memset(buf, 0, sizeof buf);
               for(unsigned long long z = g->off - pos; z; ){ size_t w = z > sizeof buf ? sizeof buf : (size_t)z;
                   if(fwrite(buf, 1, w, o) != w) return -1; z -= w; } }
        for(unsigned long long left = g->len; left; ){
            size_t want = left > sizeof buf ? sizeof buf : (size_t)left;
            size_t got = fread(buf, 1, want, f);
            if(!got) return -1;
            if(fwrite(buf, 1, got, o) != got) return -1;
            left -= got;
        }
        data -= (unsigned long long)g->len;
        pos = g->off + g->len;
    }
    if(data && skip_bytes(f, data) < 0) return -1;
    if(seekable){ if(fflush(o) || ftruncate(fileno(o), (off_t)realsize) < 0) return -1; }
    else { memset(buf, 0, sizeof buf);
           for(unsigned long long z = realsize > pos ? realsize - pos : 0; z; ){ size_t w = z > sizeof buf ? sizeof buf : (size_t)z;
               if(fwrite(buf, 1, w, o) != w) return -1; z -= w; } }
    return 0;
}

/* tar --to-command: run COMMAND with the member on its stdin. Returns 0, or
   -1 after GNU's "Child returned status N" (counted as a member error). */
static int pax_read_saw_ext;   /* a pax extended header was read */
static int pax_to_command(FILE *f, const struct bashos_pax_read_options *options, const char *name,
                          const unsigned char *h, const struct pax_meta *eff, unsigned mode,
                          unsigned long long realsize, time_t mtime, const struct sparse_map *map,
                          unsigned long long data){
    int p[2];
    if(pipe(p) < 0){ builtin_error("pipe: %s", strerror(errno)); return -1; }
    bos_child_wait child_wait;
    if(bos_child_wait_begin(&child_wait) < 0){
        builtin_error("SIGCHLD setup: %s", strerror(errno)); close(p[0]); close(p[1]); return -1;
    }
    maybe_make_export_env();
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if(pid < 0){
        builtin_error("fork: %s", strerror(errno)); bos_child_wait_end(&child_wait);
        close(p[0]); close(p[1]); return -1;
    }
    if(pid == 0){
        /* The shell's exported variables plus GNU tar's TAR_* set. */
        bos_child_wait_child(&child_wait);
        dup2(p[0], 0); close(p[0]); close(p[1]);
        size_t n = 0;
        while(export_env && export_env[n]) n++;
        char **envp = calloc(n + 20, sizeof *envp);
        if(!envp) _exit(127);
        size_t k = 0;
        for(size_t i = 0; i < n; i++) if(strncmp(export_env[i], "TAR_", 4)) envp[k++] = export_env[i];
        char uname[33], gname[33];
        snprintf(uname, sizeof uname, "%.32s", (const char *)h + 265);
        snprintf(gname, sizeof gname, "%.32s", (const char *)h + 297);
#define PUT(...) do { char b[8192]; snprintf(b, sizeof b, __VA_ARGS__); envp[k++] = strdup(b); } while(0)
        PUT("TAR_FILETYPE=f");
        PUT("TAR_MODE=%04o", mode & 07777);
        PUT("TAR_FILENAME=%s", name);
        PUT("TAR_REALNAME=%s", name);
        PUT("TAR_UNAME=%s", eff->uname ? eff->uname : uname);
        PUT("TAR_GNAME=%s", eff->gname ? eff->gname : gname);
        PUT("TAR_UID=%llu", eff->has_uid ? eff->uid : octal((const char *)h + 108, 8));
        PUT("TAR_GID=%llu", eff->has_gid ? eff->gid : octal((const char *)h + 116, 8));
        PUT("TAR_SIZE=%llu", realsize);
        if(eff->has_mtime && eff->mtime_nsec){
            /* GNU appends the nanoseconds, trailing zeros dropped. */
            char frac[16]; long long sec = (long long)mtime; long ns = eff->mtime_nsec;
            if(sec < 0){ sec++; ns = 1000000000L - ns; }
            snprintf(frac, sizeof frac, ".%09ld", ns);
            for(size_t n = strlen(frac); frac[n-1] == '0'; ) frac[--n] = 0;
            PUT("TAR_MTIME=%s%lld%s", mtime < 0 && sec == 0 ? "-" : "", sec, frac);
        } else PUT("TAR_MTIME=%lld", (long long)mtime);
        PUT("TAR_ARCHIVE=%s", options->archive ? options->archive : "-");
        /* The archive's format, as GNU tar names it. (Debian's tar 1.35
           leaves TAR_SUBCOMMAND unset for --to-command.) */
        PUT("TAR_FORMAT=%s", !memcmp(h + 257, "ustar  ", 8) ? "gnu" : pax_read_saw_ext ? "posix" :
                             !memcmp(h + 257, "ustar", 6) ? "ustar" : "v7");
        PUT("TAR_VOLUME=1");
        PUT("TAR_BLOCKING_FACTOR=20");
        PUT("TAR_VERSION=1.35");
#undef PUT
        char *argv[] = { "sh", "-c", (char *)options->to_command, NULL };
        execve("/bin/sh", argv, envp);
        _exit(127);
    }
    close(p[0]);
    void (*old)(int) = signal(SIGPIPE, SIG_IGN);
    FILE *o = fdopen(p[1], "wb");
    int bad = !o;
    if(o){
        if(map){ if(sparse_write(f, o, map, data, realsize) < 0) bad = 2; }
        else {
            unsigned char buf[16384]; unsigned long long left = data;
            while(left){
                size_t want = left > sizeof buf ? sizeof buf : (size_t)left;
                size_t got = fread(buf, 1, want, f);
                if(!got){ bad = 2; break; }
                fwrite(buf, 1, got, o);   /* the command may stop reading early */
                left -= got;
            }
        }
        fclose(o);
    } else close(p[1]);
    signal(SIGPIPE, old);
    int status = 0;
    pid_t waited;
    do { waited = bos_waitpid(pid, &status, 0); } while(waited < 0 && errno == EINTR);
    bos_child_wait_end(&child_wait);
    if(bad == 2){ builtin_error("%s: archive truncated in member body", name); return -2; }
    if(waited < 0 || bad){ builtin_error("failed to deliver member to child"); return -1; }
    if(options->ignore_command_error || (WIFEXITED(status) && WEXITSTATUS(status) == 0)) return 0;
    if(WIFEXITED(status)) builtin_error("%ld: Child returned status %d", (long)pid, WEXITSTATUS(status));
    else builtin_error("%ld: Child terminated on signal %d", (long)pid, WTERMSIG(status));
    if(options->member_errors) ++*options->member_errors;
    return -1;
}

/* --acls on extract. A failure is reported as GNU tar's warning. */
static void pax_set_acls(const char *name, const char *access, const char *dflt){
    if(access && acl_set_text(name, "system.posix_acl_access", access) < 0)
        builtin_error("%s: Warning: Cannot set POSIX ACLs: %s", name, strerror(errno));
    if(dflt && acl_set_text(name, "system.posix_acl_default", dflt) < 0)
        builtin_error("%s: Warning: Cannot set default POSIX ACLs: %s", name, strerror(errno));
}

/* tar -d: whether directory DIR holds other entries than dumpdir DD lists,
   as GNU tar compares them: the same names, and the directories (D) and the
   rest (Y or N) the same. An excluded entry counts as N. Returns 1 or 0, or
   -1 (errno set) when DIR cannot be read. */
static int pax_dumpdir_differs(const char *dir, const char *dd, size_t len,
                               const struct bashos_pax_read_options *options){
    const char *end = dd + len;
    size_t listed = 0, present = 0;
    for(const char *p = dd; p < end && *p; p += strlen(p) + 1)
        if(*p == 'Y' || *p == 'N' || *p == 'D') listed++;
    DIR *d = opendir(dir);
    if(!d) return -1;
    int differs = 0;
    struct dirent *de;
    while(!differs && (de = readdir(d)) != NULL){
        if(!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        present++;
        size_t n = strlen(dir) + strlen(de->d_name) + 2;
        char *path = malloc(n);
        if(!path){ closedir(d); errno = ENOMEM; return -1; }
        snprintf(path, n, "%s/%s", dir, de->d_name);
        struct stat st;
        int isdir = !name_excluded(options->excludes, options->exclude_anchored, options->nexcludes,
                                   path, options->no_match_slash) &&
                    (options->dereference ? stat : lstat)(path, &st) == 0 && S_ISDIR(st.st_mode);
        free(path);
        differs = 1;
        for(const char *p = dd; p < end && *p && differs; p += strlen(p) + 1)
            if((isdir ? *p == 'D' : *p == 'Y' || *p == 'N') && !strcmp(p + 1, de->d_name)) differs = 0;
    }
    closedir(d);
    return differs || present != listed;
}

/* tar -d: compare one member (its header already read; F at its body) with
   the file system, in GNU tar's words: "NAME: Mode differs" and the like
   on stdout, one per difference, and "NAME: Warning: Cannot stat: ..." on
   stderr for a missing file. Each counts in *options->differences. Leaves
   F after the member. Returns 0, or -1 when the archive is truncated. */
static int pax_compare_member(FILE *f, const struct bashos_pax_read_options *options, const char *name,
                              const unsigned char *h, const struct pax_meta *eff, int typeflag,
                              unsigned mode, time_t mtime, unsigned long long sz, unsigned long long realsize,
                              const char *ln, long long body_padded, int sparse){
    char shown[4096];
    snprintf(shown, sizeof shown, "%s", name);
    size_t sl = strlen(shown);
    while(sl > 1 && shown[sl-1] == '/') shown[--sl] = 0;
    /* The name as the reports write it, in the --quoting-style. */
    char label[4 * sizeof shown];
    char *quoted = tar_quote_colon(shown, options->quoting);
    snprintf(label, sizeof label, "%s", quoted ? quoted : shown);
    free(quoted);
    const char *what = NULL;     /* the one difference that ends the checks */
    int differs = 0, body_left = 1;
#define PAX_DIFF(msg) do { fprintf(tar_lis(), "%s: %s\n", label, (msg)); differs++; } while(0)
    struct stat st;
    int got = (options->dereference ? stat : lstat)(shown, &st);
    int saved = errno;
    switch(typeflag){
    case '2': {
        char target[4096];
        ssize_t n = readlink(shown, target, sizeof target - 1);
        if(n < 0){ builtin_error("%s: Warning: Cannot readlink: %s", label, strerror(errno)); differs++; break; }
        target[n] = 0;
        if(strcmp(target, ln)) what = "Symlink differs";
        break;
    }
    case '1': {
        struct stat target;
        if(got < 0){ builtin_error("%s: Warning: Cannot stat: %s", label, strerror(saved)); differs++; break; }
        int lost = stat(ln, &target) < 0 ? errno : 0;
        char *ql = tar_quote_colon(ln, options->quoting);
        if(lost){ builtin_error("%s: Warning: Cannot stat: %s", ql ? ql : ln, strerror(lost)); differs++; }
        else if(st.st_dev != target.st_dev || st.st_ino != target.st_ino){
            fprintf(tar_lis(), "%s: Not linked to %s\n", label, ql ? ql : ln); differs++;
        }
        free(ql);
        break;
    }
    case '5': case '3': case '4': case '6': {
        if(got < 0){ builtin_error("%s: Warning: Cannot stat: %s", label, strerror(saved)); differs++; break; }
        mode_t want = typeflag == '5' ? S_IFDIR : typeflag == '3' ? S_IFCHR : typeflag == '4' ? S_IFBLK : S_IFIFO;
        if((st.st_mode & S_IFMT) != want){ what = "File type differs"; break; }
        if(typeflag == '5' && eff->dumpdir){
            /* An incremental archive's directory: its contents too. */
            int r = pax_dumpdir_differs(shown, eff->dumpdir, eff->dumpdir_len, options);
            if(r < 0){ builtin_error("%s: Warning: Cannot open: %s", label, strerror(errno)); differs++; }
            else if(r) PAX_DIFF("Contents differ");
        }
        if(typeflag == '3' || typeflag == '4'){
            unsigned long long maj = 0, mnr = 0;
            pax_device_number(h+329, 8, &maj); pax_device_number(h+337, 8, &mnr);
            if(major(st.st_rdev) != maj || minor(st.st_rdev) != mnr) PAX_DIFF("Device number differs");
        }
        if((st.st_mode & 07777) != (mode & 07777)) PAX_DIFF("Mode differs");
        break;
    }
    case '0': case '\0': case '7': {
        if(got < 0){ builtin_error("%s: Warning: Cannot stat: %s", label, strerror(saved)); differs++; break; }
        if(!S_ISREG(st.st_mode)){ what = "File type differs"; break; }
        if((st.st_mode & 07777) != (mode & 07777)) PAX_DIFF("Mode differs");
        uid_t uid; gid_t gid;
        pax_member_owner(h, eff, options->numeric_owner, &uid, &gid);
        if(st.st_uid != uid) PAX_DIFF("Uid differs");
        if(st.st_gid != gid) PAX_DIFF("Gid differs");
        /* A pax mtime record carries nanoseconds, as GNU compares them. */
        if(st.st_mtime != mtime || (eff->has_mtime && st.st_mtim.tv_nsec != eff->mtime_nsec)) PAX_DIFF("Mod time differs");
        if((unsigned long long)st.st_size != realsize){ what = "Size differs"; break; }
        if(sparse) break;        /* holes: sizes and times only */
        FILE *in = fopen(shown, "rb");
        if(!in){ builtin_error("%s: Warning: Cannot open: %s", label, strerror(errno)); differs++; break; }
        unsigned char a[16384], b[16384];
        unsigned long long left = sz;
        int same = 1;
        while(left){
            size_t want = left > sizeof a ? sizeof a : (size_t)left;
            if(fread(a, 1, want, f) != want){ fclose(in); if(!pax_aborted()) builtin_error("Unexpected EOF in archive"); return -1; }
            left -= want;
            if(same && (fread(b, 1, want, in) != want || memcmp(a, b, want))) same = 0;
        }
        if(same && fgetc(in) != EOF) same = 0;
        fclose(in);
        if(!same) PAX_DIFF("Contents differ");
        body_left = 0;
        if(skip_bytes(f, (512 - sz % 512) % 512) < 0) return -1;
        break;
    }
    default:
        break;
    }
    if(what) PAX_DIFF(what);
#undef PAX_DIFF
    if(differs && options->differences) *options->differences += differs;
    if(body_left && skip_bytes(f, body_padded) < 0) return -1;
    return 0;
}

/* ---- tar -G / -g on extract: dumpdirs ---------------------------------- */
/* Remove PATH and, for a directory, everything below it. */
static int pax_remove_at(int at, const char *name);

/* Remove what the directory open at FD holds; closes FD. */
static int pax_empty_fd(int fd){
    DIR *d = fdopendir(fd);
    if(!d){ int e = errno; close(fd); errno = e; return -1; }
    int err = 0; struct dirent *de;
    while((de = readdir(d)) != NULL){
        if(!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if(pax_remove_at(dirfd(d), de->d_name) < 0) err = errno;
    }
    closedir(d);
    errno = err;
    return err ? -1 : 0;
}

/* Remove NAME, a directory with all it holds; no symlink is followed. */
static int pax_remove_at(int at, const char *name){
    struct stat st;
    if(fstatat(at, name, &st, AT_SYMLINK_NOFOLLOW) < 0) return errno == ENOENT ? 0 : -1;
    if(!S_ISDIR(st.st_mode)) return unlinkat(at, name, 0);
    int fd = openat(at, name, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd < 0) return -1;
    if(pax_empty_fd(fd) < 0) return -1;
    return unlinkat(at, name, AT_REMOVEDIR);
}

static int pax_remove_tree(const char *path){ return pax_remove_at(AT_FDCWD, path); }

/* tar -U: take NAME (no trailing '/') away before the member is written.
   The working directory itself stays, --recursive-unlink only empties it.
   Returns 0 also when there is nothing, or -1 with errno. */
static int tar_unlink_first(const char *name, int recursive){
    const char *base = strrchr(name, '/');
    base = base ? base + 1 : name;
    if(!strcmp(base, "..")){ errno = EINVAL; return -1; }
    if(!strcmp(name, ".")){
        if(!recursive) return 0;
        int fd = open(".", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        return fd < 0 ? -1 : pax_empty_fd(fd);
    }
    struct stat st;
    if(lstat(name, &st) < 0) return errno == ENOENT || errno == ENOTDIR ? 0 : -1;
    if(!S_ISDIR(st.st_mode)) return unlink(name);
    if(rmdir(name) == 0) return 0;
    if(!recursive || (errno != ENOTEMPTY && errno != EEXIST)) return -1;
    return pax_remove_tree(name);
}

/* A rename record's archive name as extraction sees it: without leading
   '/' (unless -P) and the components --strip-components removes. NULL when
   nothing is left or the name leaves the extraction tree. */
static const char *pax_dumpdir_name(const char *name, const struct bashos_pax_read_options *options){
    if(!options->absolute_names) while(*name == '/') name++;
    for(unsigned i = 0; i < options->strip && *name; i++){
        const char *slash = strchr(name, '/');
        name = slash ? slash + 1 : "";
    }
    if(!*name || (!options->absolute_names && unsafe_path(name))) return NULL;
    return name;
}

/* Bring directory DIR (just extracted) to the state its dumpdir records:
   first the renames, R SOURCE / T TARGET pairs where an empty name is the
   temporary name made in the directory an X record names; then every entry
   of DIR the dumpdir does not list (Y, N or D) is deleted. */
static int pax_apply_dumpdir(const char *dir, const char *dd, size_t len,
                             const struct bashos_pax_read_options *options){
    int rc = 0;
    const char *end = dd + len, *source = NULL, *prefix = NULL;
    char temp[4096] = "";
    for(const char *p = dd; p < end && *p; p += strlen(p) + 1){
        if(*p == 'X') prefix = p + 1;
        else if(*p == 'R') source = p + 1;
        else if(*p == 'T' && source){
            const char *target = p + 1, *from, *to;
            char made[4096];
            if(*source) from = pax_dumpdir_name(source, options);
            else from = *temp ? temp : NULL;
            if(*target) to = pax_dumpdir_name(target, options);
            else {
                /* An empty target: a temporary directory to rename onto. */
                const char *at = prefix ? pax_dumpdir_name(prefix, options) : NULL;
                snprintf(made, sizeof made, "%s/tar.XXXXXX", at ? at : ".");
                to = mkdtemp(made) ? made : NULL;
            }
            int moved = 0;
            if(from && to){
                if(*target) mkpath_parents(to, 0755);
                if(rename(from, to) == 0) moved = 1;
                else {
                    builtin_error("Cannot rename %s to %s: %s", bos_q (from), bos_q (to), strerror(errno));
                    if(options->member_errors) ++*options->member_errors;
                    rc = -1;
                }
            }
            if(!*source) *temp = 0;
            if(!*target && to){
                if(moved) snprintf(temp, sizeof temp, "%s", to);
                else rmdir(to);
            }
            source = NULL;
        }
    }
    DIR *d = opendir(dir);
    if(!d){ builtin_error("%s: Cannot open: %s", dir, strerror(errno)); return -1; }
    struct dirent *de;
    while((de = readdir(d)) != NULL){
        if(!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        int listed = 0;
        for(const char *p = dd; p < end && *p && !listed; p += strlen(p) + 1)
            listed = (*p == 'Y' || *p == 'N' || *p == 'D') && !strcmp(p + 1, de->d_name);
        if(listed) continue;
        size_t n = strlen(dir) + strlen(de->d_name) + 2;
        char *path = malloc(n);
        if(!path){ rc = -1; break; }
        snprintf(path, n, "%s/%s", dir, de->d_name);
        /* GNU tar reports this with the verbose listing, on stdout. */
        if(options->verbose) fprintf(tar_lis(), "tar: Deleting %s\n", bos_q(path));
        if(pax_remove_tree(path) < 0){
            builtin_error("%s: Cannot remove: %s", path, strerror(errno));
            if(options->member_errors) ++*options->member_errors;
            rc = -1;
        }
        free(path);
    }
    closedir(d);
    return rc;
}

/* tar -tvv -G: a dumpdir's records, one "C NAME" line each, then a blank line. */
static void pax_list_dumpdir(const char *dd, size_t len){
    const char *end = dd + len;
    for(const char *p = dd; p < end && *p; p += strlen(p) + 1) fprintf(tar_lis(), "%c %s\n", *p, p + 1);
    putchar('\n');
}

struct pax_id_list { unsigned long long *ids; size_t count; };
struct pax_owner_filter { struct pax_id_list users, groups; };

static int pax_add_id(struct pax_owner_filter *filter, int user, const char *value){
    struct pax_id_list *list = user ? &filter->users : &filter->groups;
    unsigned long long id;
    if(value[0] == '#'){
        char *end;
        errno = 0;
        id = strtoull(value + 1, &end, 0);
        if(errno || end == value + 1 || *end || id > UINT_MAX) goto invalid;
    } else {
        if(value[0] == '\\' && value[1] == '#') value++;
        if(user){
            struct passwd *pw = getpwnam(value);
            if(!pw) goto invalid;
            id = pw->pw_uid;
        } else {
            struct group *gr = getgrnam(value);
            if(!gr) goto invalid;
            id = gr->gr_gid;
        }
    }
    unsigned long long *ids = realloc(list->ids, (list->count + 1) * sizeof *ids);
    if(!ids){ builtin_error("out of memory"); return -1; }
    list->ids = ids; ids[list->count++] = id;
    return 0;
invalid:
    builtin_error("unknown %s: %s", user ? "user" : "group", value);
    return -1;
}

static int pax_id_matches(const struct pax_id_list *list, unsigned long long id){
    for(size_t i = 0; i < list->count; i++) if(list->ids[i] == id) return 1;
    return !list->count;
}

static int pax_owner_matches(const struct pax_owner_filter *filter, unsigned long long uid, unsigned long long gid){
    return !filter || (pax_id_matches(&filter->users, uid) && pax_id_matches(&filter->groups, gid));
}

/* tar -t --show-transformed-names lists a member as -x would name it, after
   --strip-components as GNU tar does: leading and repeated slashes do not
   count as components, and a name with too few components lists as empty
   ("/" for a directory) (r89-a3-001). */
static const char *tar_list_stripped(const char *name, unsigned strip){
    const char *p = name;
    if(!strip) return name;
    while(*p == '/') p++;
    while(*p){
        int slash = *p++ == '/';
        if(slash){
            if(--strip == 0) return p;
            while(*p == '/') p++;
        }
    }
    return p;
}

/* Within --one-top-level, members already bearing the directory prefix
   keep it exactly once. Member selection uses the original archive name. */
static const char *within_top_level(const char *name, const char *dir){
    size_t n = strlen(dir);
    if(strncmp(name, dir, n)) return name;
    if(!name[n]) return ".";
    if(name[n] != '/') return name;
    while(name[n] == '/') n++;
    return name[n] ? name + n : ".";
}

/* Match WANTED against NAME anchored at the start of NAME.
   WILD is that operand's own --wildcards state (r135-a2-022). */
static int tar_member_matches_at(const struct bashos_pax_read_options *o, const char *wanted, const char *name, int wild){
    if(wild){
        int flags = (o->ignore_case ? FNM_CASEFOLD : 0) | (o->no_recurse ? 0 : FNM_LEADING_DIR);
        if(o->no_match_slash) flags |= FNM_PATHNAME;
        // GNU tar drops trailing slashes from the pattern and the member
        // name: 'dir/*' selects what dir holds but not the member 'dir/',
        // and 'dir/' selects like 'dir' (r80-a3-003).
        size_t wn = strlen(wanted), n = strlen(name);
        while(wn > 1 && wanted[wn-1] == '/') wn--;
        while(n > 1 && name[n-1] == '/') n--;
        char *pat = strndup(wanted, wn), *nm = strndup(name, n);
        int match = pat && nm && !fnmatch(pat, nm, flags);
        free(pat); free(nm);
        return match;
    }
    size_t n = strlen(wanted);
    while(n && wanted[n-1] == '/') n--;
    if(o->ignore_case ? strncasecmp(name, wanted, n) : strncmp(name, wanted, n)) return 0;
    return !name[n] || (name[n] == '/' && (!o->no_recurse || !name[n+1]));
}

/* UNANCHORED (--no-anchored): the operand also matches any suffix that
   follows a '/'. Excludes are unanchored unless given after --anchored
   (name_excluded()). */
static int tar_member_matches(const struct bashos_pax_read_options *o, const char *wanted, const char *name, int unanchored, int wild){
    if(!unanchored) return tar_member_matches_at(o, wanted, name, wild);
    for(const char *p = name; p && *p; ){
        if(tar_member_matches_at(o, wanted, p, wild)) return 1;
        const char *slash = strchr(p, '/');
        if(!slash || !slash[1]) break;
        p = slash + 1;
    }
    return 0;
}

/* --occurrence=N: count member I's matches; only the Nth one selects. What
   lies below a directory goes with the directory and is not counted. */
static int occurrence_hit(const struct bashos_pax_read_options *options, unsigned long long *seen, size_t i,
                          const char *name, int wild){
    const char *want = options->members[i];
    size_t nl = strlen(name), wl = strlen(want);
    while(nl > 1 && name[nl-1] == '/') nl--;
    while(wl > 1 && want[wl-1] == '/') wl--;
    int whole = !options->occurrence || (!wild && nl >= wl && !memcmp(name + nl - wl, want, wl));
    if(!whole && wild){
        char *bare = strndup(name, nl);
        whole = !bare || !fnmatch(want, bare, 0);
        free(bare);
    }
    if(whole) ++seen[i];
    return !options->occurrence || seen[i] == options->occurrence;
}

/* After the first zero block of an archive that began at ORIGIN: GNU tar
   warns, without failing, when a second one does not follow. The number is
   that of the block after the first. With --occurrence GNU stops reading,
   before the marker, once every operand has been found. */
static void tar_check_end_marker(FILE *f, off_t origin, const struct bashos_pax_read_options *options,
                                 const unsigned long long *seen){
    unsigned char next[512];
    int reading = !options->occurrence || !options->count;
    for(size_t i = 0; i < options->count && !reading; i++) reading = seen[i] < options->occurrence;
    off_t pos = ftello(f);
    if(!reading || origin < 0 || pos < 0) return;
    if(fread(next, 1, sizeof next, f) == sizeof next && zero_block(next)) return;
    fflush(stdout);
    builtin_error("A lone zero block at %lld", (long long)((pos - origin) / 512));
}

/* The option that reads an archive whose first GOT bytes are H, when those
   are a compressed file's and not a tar header; else NULL. */
static const char *tar_compressed_with(const unsigned char *h, size_t got){
    static const struct { const char *magic; size_t len; const char *option; } known[] = {
        { "\037\213", 2, "-z" }, { "BZh", 3, "-j" }, { "\3757zXZ", 6, "-J" }, { "(\265/\375", 4, "--zstd" },
        { "LZIP", 4, "--lzip" }, { "\211LZO", 4, "--lzop" }, { "\037\235", 2, "-Z" },
    };
    if(got == 512 && hdr_known(h)) return NULL;
    for(size_t i = 0; i < sizeof known / sizeof *known; i++)
        if(got >= known[i].len && !memcmp(h, known[i].magic, known[i].len)) return known[i].option;
    return NULL;
}

/* GNU tar's unsafe prefix of NAME: everything through its last ".."
   component, then the slashes after it. Sets *DOTDOT when there is a "..". */
static size_t unsafe_prefix_len(const char *name, int *dotdot){
    size_t cut = 0;
    *dotdot = 0;
    for(const char *p = name; *p; ){
        if(p[0] == '.' && p[1] == '.' && (p[2] == '/' || !p[2])){ cut = (size_t)(p + 2 - name); *dotdot = 1; }
        do { if(*p++ == '/') break; } while(*p);
    }
    while(name[cut] == '/') cut++;
    return cut;
}

/* GNU's "Removing leading `PREFIX' from member names" (or hard link
   targets), once per prefix and kind in an archive. */
static void warn_prefix(char **seen, size_t *len, const char *name, size_t cut, int hard){
    char kind = hard ? 'H' : 'M';
    for(size_t off = 0; off < *len; off += strlen(*seen + off) + 1)
        if((*seen)[off] == kind && strlen(*seen + off + 1) == cut &&
           !memcmp(*seen + off + 1, name, cut)) return;
    char *grown = realloc(*seen, *len + cut + 2);
    if(grown){
        *seen = grown;
        grown[*len] = kind;
        memcpy(grown + *len + 1, name, cut);
        grown[*len + 1 + cut] = 0;
        *len += cut + 2;
    }
    builtin_error("Removing leading `%.*s' from %s", (int)cut, name, hard ? "hard link targets" : "member names");
}

/* NAME as tar without -P reads it: without its unsafe prefix, which is
   reported. A name with nothing left is ".". */
static const char *tar_safe_name(char **seen, size_t *len, const char *name, int hard){
    int dotdot;
    size_t cut = unsafe_prefix_len(name, &dotdot);
    if(!cut) return name;
    warn_prefix(seen, len, name, cut, hard);
    return name[cut] ? name + cut : hard ? "" : ".";
}

int bashos_pax_confirm(const char *action, const char *name){
    int in = bashos_pax_style ? bashos_pax_style->tty : 0;
    char *q = tar_quote(name, BASHOS_QUOTE_LOCALE);
    fflush(stdout); fflush(stderr);
    fprintf(tar_lis(), "%s %s?", action, q ? q : name);
    fflush(tar_lis());
    free(q);
    /* The first character counts, the rest of the line does not. */
    char first = 0, c = 0;
    for(size_t n = 0; c != '\n'; n++){
        ssize_t got;
        while((got = read(in, &c, 1)) < 0 && errno == EINTR && !bos_program_is_dead ()) QUIT;
        if(got <= 0){ if(!n){ putc('\n', tar_lis()); fflush(tar_lis()); } break; }
        if(!n) first = c;
    }
    return first == 'y' || first == 'Y';
}

static int tar_confirm_extract(const char *name){
    char *bare = strdup(name);
    size_t n = strlen(name);
    while(bare && n > 1 && bare[n-1] == '/') bare[--n] = 0;
    int yes = bashos_pax_confirm("extract", bare ? bare : name);
    free(bare);
    return yes;
}

/* The value of the GNU.volume.label record in BODY, malloc'd, or NULL. */
static char *pax_label_record(const char *body, size_t len){
    static const char key[] = "GNU.volume.label=";
    for(size_t at = 0; at < len; ){
        char *end;
        unsigned long long n = strtoull(body + at, &end, 10);
        size_t head = (size_t)(end - (body + at)) + 1;
        if(*end != ' ' || n <= head || n > len - at) break;
        if(n - head > sizeof key - 1 && !memcmp(end + 1, key, sizeof key - 1))
            return strndup(end + sizeof key, n - head - (sizeof key - 1) - 1);
        at += n;
    }
    return NULL;
}

/* pax -i: a blank line skips the member, "." keeps the name, and any
   other line is the name to use. The prompt is on /dev/tty. */
static char pax_rename_buf[PATH_MAX];
static int pax_confirm_name(const char **namep){
    FILE *tty = fopen("/dev/tty", "r+");
    if(!tty) return 0;
    setvbuf(tty, NULL, _IONBF, 0);
    fprintf(tty, "%s: ", *namep);
    fflush(tty);
    char line[PATH_MAX];
    if(!fgets(line, sizeof line, tty)){ fclose(tty); return 0; }
    fclose(tty);
    size_t n = strlen(line);
    if(n && line[n - 1] == '\n') line[--n] = 0;
    if(!n) return 0;
    if(n == 1 && line[0] == '.') return 1;
    if(n >= sizeof pax_rename_buf) n = sizeof pax_rename_buf - 1;
    memcpy(pax_rename_buf, line, n);
    pax_rename_buf[n] = 0;
    *namep = pax_rename_buf;
    return 1;
}

/* Copy [first, end) without disturbing the archive reader's position. */
int bashos_pax_copy_span(FILE *in, FILE *out, off_t first, off_t end){
    char buf[32768];
    while(first < end){
        size_t n = end - first > (off_t)sizeof buf ? sizeof buf : (size_t)(end - first);
        ssize_t r = pread(fileno(in), buf, n, first);
        if(r < 0 && errno == EINTR) continue;
        if(r == 0) errno = EIO;
        if(r <= 0 || fwrite(buf, 1, r, out) != (size_t)r || ferror(out)) return -1;
        first += r;
    }
    return 0;
}

/* An update compares each path with all its previous versions. A name
   index keeps a recursive update from scanning the archive once per file.
   NSEC is negative for formats that only store whole seconds. */
struct bashos_pax_archived {
    struct bashos_pax_archived *next;
    int matched;
    time_t mtime;
    long nsec;
    char name[];
};

static size_t archive_bucket(const char *name, size_t n){
    size_t hash = 0;
    for(size_t i = 0; i < n; i++) hash = 31 * hash + (unsigned char)name[i];
    return hash % PAX_LINK_BUCKETS;
}

static int remember_archived(struct bashos_pax_write_context *ctx, const char *name, time_t mtime, long ns){
    size_t n = strlen(name);
    while(n > 1 && name[n-1] == '/') n--;
    if(!ctx->archived) ctx->archived = calloc(PAX_LINK_BUCKETS, sizeof *ctx->archived);
    struct bashos_pax_archived *a = ctx->archived ? malloc(sizeof *a + n + 1) : NULL;
    if(!a){ builtin_error("out of memory"); return -1; }
    size_t slot = archive_bucket(name, n);
    memcpy(a->name, name, n);
    a->name[n] = 0; a->mtime = mtime; a->nsec = ns; a->matched = 0;
    a->next = ctx->archived[slot]; ctx->archived[slot] = a;
    return 0;
}

/* The bytes since the preceding member (including any local PAX or GNU
   long-name records) travel with this member. Bound the seek by the size
   of the locked file, even for sparse and very large members. */
static int pax_scan_member(FILE *f, struct bashos_pax_scan *s, long long padded, int drop){
    off_t pos = ftello(f);
    if(pos < 0 || pos > s->size || padded > s->size - pos){
        pax_truncated(NULL);
        return -1;
    }
    if(padded && fseeko(f, padded, SEEK_CUR)){
        builtin_error("Cannot seek: %s", strerror(errno)); return -1;
    }
    if(drop){
        if(!s->dropped) s->first_drop = s->end;
        if(bashos_pax_copy_span(f, s->keep, s->copied, s->end)){
            builtin_error("Cannot copy archive: %s", strerror(errno)); return -1;
        }
        s->copied = pos + padded;
        s->dropped = 1;
    }
    s->end = pos + padded;
    return 0;
}

/* A symlink to nothing stands where NAME needs a directory: GNU tar names
   it before the member that cannot be made. */
static void tar_dangling_parent(const char *name){
    char *buf = strdup(name);
    for(char *p = buf ? strchr(buf + 1, '/') : NULL; p; p = strchr(p + 1, '/')){
        struct stat st;
        *p = 0;
        if(stat(buf, &st) < 0 && lstat(buf, &st) == 0){
            builtin_error("%s: Cannot mkdir: %s", buf, strerror(EEXIST)); break;
        }
        *p = '/';
    }
    free(buf);
}

static void tar_backup_forget(void){
    struct bashos_pax_style *look = bashos_pax_style;
    free(look->backup_from); free(look->backup_to);
    look->backup_from = look->backup_to = NULL;
}
static void tar_backup_say(const char *format, const char *from, const char *to){
    char *a = tar_quote(from, BASHOS_QUOTE_LOCALE), *b = tar_quote(to, BASHOS_QUOTE_LOCALE);
    fprintf(tar_lis(), format, a ? a : from, b ? b : to);
    free(a); free(b);
}
int bashos_pax_backup(const char *name, int show){
    struct bashos_pax_style *look = bashos_pax_style;
    struct stat st;
    tar_backup_forget();
    if(lstat(name, &st) < 0 || S_ISDIR(st.st_mode)) return 0;
    char *to = bos_backup_name(name, look->backup, look->backup_suffix);
    if(!to || rename(name, to) < 0){
        int e = errno;
        char *q = tar_quote(to ? to : name, BASHOS_QUOTE_LOCALE);
        builtin_error("%s: Cannot rename to %s: %s", name, q ? q : to ? to : name, strerror(e));
        free(q); free(to); errno = e;
        return -1;
    }
    if(show) tar_backup_say("Renaming %s to %s\n", name, to);
    look->backup_from = strdup(name); look->backup_to = to;
    return 0;
}
/* The member did not take the place of the file renamed for it. */
static void tar_backup_undo(int show){
    struct bashos_pax_style *look = bashos_pax_style;
    struct stat st;
    if(look->backup_from && look->backup_to && lstat(look->backup_from, &st) < 0 && errno == ENOENT){
        if(rename(look->backup_to, look->backup_from) < 0){
            char *q = tar_quote(look->backup_from, BASHOS_QUOTE_LOCALE);
            builtin_error("%s: Cannot rename to %s: %s", look->backup_to, q ? q : look->backup_from, strerror(errno));
            free(q);
        } else if(show) tar_backup_say("Renaming %s back to %s\n", look->backup_to, look->backup_from);
    }
    tar_backup_forget();
}

/* tar -k, --skip-old-files, --keep-newer-files and -U: what to do about
   the member NAME when something has that name already. Returns 0 to
   extract it, 1 to pass over it, or -1 to pass over it as an error
   (reported). TARGET is the target of a link. */
static int tar_old_file(const struct bashos_pax_read_options *options, const char *name, const char *target,
                        int typeflag, time_t mtime, long mtime_ns){
    int how = options->recursive_unlink ? BASHOS_TAR_OLD_UNLINK_FIRST : options->old_files;
    int is_dir = typeflag == '5', result = 0;
    size_t n = strlen(name);
    while(n > 1 && name[n-1] == '/') n--;
    char *bare = strndup(name, n);
    if(!bare){ builtin_error("out of memory"); return -1; }
    struct stat st, follow;
    if(bashos_pax_style && bashos_pax_style->backup && !options->recursive_unlink &&
       bashos_pax_backup(bare, options->verbose > 0) < 0){
        builtin_error("%s: Was unable to backup this file: %s", bare, strerror(errno));
        free(bare); return -1;
    }
    int there = lstat(bare, &st) == 0;
    if(how == BASHOS_TAR_OLD_UNLINK_FIRST){
        if(tar_unlink_first(bare, options->recursive_unlink) < 0){
            builtin_error("%s: Cannot unlink: %s", bare, strerror(errno)); result = -1;
        }
    } else if(how == BASHOS_TAR_OLD_KEEP_NEWER){
        int newer = 0;
        if(stat(bare, &follow) == 0)
            newer = !S_ISDIR(follow.st_mode) && (follow.st_mtim.tv_sec > mtime ||
                    (follow.st_mtim.tv_sec == mtime && follow.st_mtim.tv_nsec >= mtime_ns));
        else if(errno != ENOENT){
            builtin_error("%s: Warning: Cannot stat: %s", bare, strerror(errno)); newer = 1;
        }
        if(newer){
            if(!options->quiet_newer){
                char *q = tar_quote(bare, BASHOS_QUOTE_LOCALE);
                builtin_error("Current %s is newer or same age", q ? q : bare);
                free(q);
            }
            result = 1;
        } else if(is_dir && there && S_ISDIR(st.st_mode) && !options->keep_directory_symlink && strcmp(bare, ".") && rmdir(bare) < 0){
            /* An empty directory is made anew, one in use is an error. */
            builtin_error("%s: Unexpected inconsistency when making directory", bare); result = -1;
        }
    } else if((how == BASHOS_TAR_OLD_KEEP || how == BASHOS_TAR_OLD_SKIP) && there){
        struct stat other;
        if(is_dir && options->keep_directory_symlink && S_ISLNK(st.st_mode) &&
           stat(bare, &follow) == 0 && S_ISDIR(follow.st_mode)) result = 1;
        else if(typeflag == '1' && lstat(target, &other) == 0 && other.st_dev == st.st_dev && other.st_ino == st.st_ino)
            result = 1;                             /* that very link */
        else if(how == BASHOS_TAR_OLD_SKIP){
            if(options->warn_existing) builtin_error("%s: skipping existing file", bare);
            result = 1;
        } else if(is_dir) result = 1;               /* its members may still be new */
        else {
            result = -1;
            if(typeflag == '1' || (typeflag == '2' && (options->absolute_names || (target[0] != '/' && !unsafe_path(target))))){
                char *q = tar_quote(target, BASHOS_QUOTE_LOCALE);
                builtin_error(typeflag == '1' ? "%s: Cannot hard link to %s: %s" : "%s: Cannot create symlink to %s: %s",
                              bare, q ? q : target, strerror(EEXIST));
                free(q);
            } else builtin_error("%s: Cannot %s: %s", bare, typeflag == '6' ? "mkfifo" :
                                 typeflag == '3' || typeflag == '4' ? "mknod" : "open", strerror(EEXIST));
        }
    }
    free(bare);
    return result;
}

static void tar_label_missing(const char *label){
    char *q = tar_quote(label, BASHOS_QUOTE_LOCALE);
    builtin_error("Archive not labeled to match %s", q ? q : label);
    free(q);
}

/* tar: a volume label. It is shown whatever the operands are, and one that
   names it is found. Returns -1 when -V asks for another label (reported),
   1 when only the label is wanted (--test-label), 2 when an edit's operand
   names it. */
static int tar_volume_label(const struct bashos_pax_read_options *options, const char *label,
                            const unsigned char *h, time_t mtime, long long block, unsigned char *found,
                            unsigned long long *seen, int *ugswidth, int *checked){
    struct bashos_pax_style *look = bashos_pax_style;
    size_t bare = strlen(label);
    if(look->volumes){
        while(bare && label[bare-1] >= '0' && label[bare-1] <= '9') bare--;
        if(bare < 8 || !label[bare] || strncmp(label + bare - 8, " Volume ", 8)) bare = strlen(label); else bare -= 8;
    }
    char *plain = strndup(label, bare);
    int matches = *checked || !fnmatch(look->label, label, 0) || (plain && !fnmatch(look->label, plain, 0));
    free(plain);
    if(!matches){
        char *q = tar_quote(label, BASHOS_QUOTE_LOCALE), *w = tar_quote(look->label, BASHOS_QUOTE_LOCALE);
        builtin_error("Volume %s does not match %s", q ? q : label, w ? w : look->label);
        free(q); free(w);
        return -1;
    }
    *checked = 1;
    int only = look && look->label_only, named = 0;
    if(only){ free(look->found_label); look->found_label = strdup(label); }
    for(size_t i = 0; i < options->count; i++)
        if(tar_member_matches(options, options->members[i], label, 0, options->member_wildcards ?
               options->member_wildcards[i] : options->wildcards)){ found[i] = 1; seen[i]++; named = 1; break; }
    if(options->scan) return only ? 1 : named ? 2 : 0;
    if(!options->verbose && (options->extract || options->compare || only)) return only;
    FILE *out = tar_lis();
    if(options->verify) fputs("Verify ", out);
    tar_block(out, block + (options->extract || options->compare));
    char *q = tar_quote(label, options->quoting);
    if(options->verbose > (options->extract || options->compare || only)){
        struct pax_meta none = {0};
        none.uname = ""; none.gname = "";
        tar_verbose_line_to(out, h, &none, 'V', 0, 0, only ? 0 : mtime, q ? q : label, label, "", ugswidth);
    } else fprintf(out, "%s\n", q ? q : label);
    free(q);
    fflush(out);
    return only;
}

static int pax_add_overrides(const struct pax_keyword *, enum pax_keyword_kind, char **, size_t *, size_t *);

/* tar --pax-option=KEY=VALUE (KIND PAX_GLOBAL) or KEY:=VALUE (PAX_LOCAL)
   while an archive is read: the values into M. The result is that of
   pax_parse_records. */
static int pax_read_overrides(const struct bashos_pax_read_options *options, struct pax_meta *m, enum pax_keyword_kind kind){
    char *body = NULL; size_t len = 0, cap = 0;
    int bad = pax_add_overrides(options->keywords, kind, &body, &len, &cap);
    if(!bad && len){
        pax_read_rules = NULL;
        bad = pax_parse_records(body, len, m, options->xattrs, 0, 0);
        pax_read_rules = options->keywords;
        if(m->path && !*m->path){ free(m->path); m->path = NULL; }
    }
    free(body);
    if(bad > 0 && options->member_errors) ++*options->member_errors;
    return bad;
}

int bashos_pax_read(FILE *f, const struct bashos_pax_read_options *options){
    struct bashos_pax_scan *scan = options->scan;
    int ugswidth = 19;
    int extract = options->extract, verbose = options->verbose;
    mode_t mask = umask(0); umask(mask);
    unsigned char *found = calloc(options->count ? options->count : 1, 1);
    char **under = options->first_match ? calloc(options->count ? options->count : 1, sizeof *under) : NULL;
    unsigned long long *seen = calloc(options->count ? options->count : 1, sizeof *seen);
    if(!seen){ free(found); free(under); builtin_error("out of memory"); return 1; }
    if(!found || (options->first_match && !under)){ free(found); free(under); builtin_error("out of memory"); return 1; }
    unsigned long long members = 0;
    unsigned char h[512]; int rc=EXECUTION_SUCCESS; int zero_seen=0;
    struct pax_meta global = {0}, local = {0};
    struct pax_delayed_list dirs = {0};
    struct pax_dlink_list dlinks = {0};
    char *vname = NULL, *dotdot_prefix = NULL, *archived_heap = NULL;
    int headers = 0, entered_top = 0, skipping = 0, no_dir = 0;
    const struct bashos_pax_style *look = options->tar_mode ? bashos_pax_style : NULL;
    int label_checked = !look || !look->label, started = !look || !look->start;
    long long block = -1, long_block = -1;       /* tar -R: this header's, that of a long name before it */
    char *prefixes = NULL; size_t prefixes_len = 0;   /* reported by warn_prefix */
    pax_tar_words = options->tar_mode; pax_unexpected_eof = 0;
    tar_extract_clock(extract && options->tar_mode && !options->fresh_mtime);
    tar_warn_old_times = extract && options->tar_mode && !options->fresh_mtime;
    tar_list_numeric = options->tar_mode && options->numeric_owner;
    pax_xinc = options->xattr_include; pax_nxinc = options->nxattr_include;
    pax_xexc = options->xattr_exclude; pax_nxexc = options->nxattr_exclude;
    tar_list_xattrs = options->tar_mode && options->xattrs;
    tar_list_acls = options->tar_mode && options->acls;
    tar_list_level = options->verbose;
    pax_read_saw_ext = 0;
    pax_read_rules = options->keywords;
    if(options->keywords && pax_read_overrides(options, &global, PAX_GLOBAL)) rc = EXECUTION_FAILURE;
    off_t origin = ftello(f);   /* stdin may not be at its start */
    pax_tar_bounds(f, origin, options->stream || scan);
    while(1){
        free(archived_heap); archived_heap = NULL;
        if(pax_unexpected_eof) break;          /* tar: nothing after a truncation */
        size_t got = fread(h,1,512,f);
        if(look && look->backup_from) tar_backup_undo(options->verbose > 0);
        if(look && look->touch && scan && !scan->dropped && got == 512) look->touch((long long)((ftello(f) - 1) / 512));
        if(look && look->block_number && !scan){
            off_t at = ftello(f);
            block = at < 0 || origin < 0 ? -1 : (long long)((at - origin - (off_t)got) / 512);
            if(!options->verify && (got < 512 || zero_block(h))){
                FILE *lis = tar_lis();
                tar_block(lis, block); fputs(got < 512 ? "** End of File **\n" : "** Block of NULs **\n", lis); fflush(lis);
            }
        }
        const char *codec = options->tar_mode && !headers && !skipping ? tar_compressed_with(h, got) : NULL;
        if(codec){
            if(scan) builtin_error("Cannot update compressed archives");
            else builtin_error("Archive is compressed. Use %s option", codec);
            pax_unexpected_eof = no_dir = 1; rc = EXECUTION_FAILURE; break;
        }
        if(scan && (got < 512 || zero_block(h))){
            /* Never install an edit over a partial header or an orphaned
               long name. An empty file may be the first append. */
            if((got && got != 512) || ftello(f) - (off_t)got != scan->end || ferror(f)){
                pax_truncated(NULL); rc = EXECUTION_FAILURE;
            } else if(got && options->ignore_zeros){
                /* A deletion filter keeps complete records up to its first
                   match, then compacts the remaining members. */
                if(scan->dropped){
                    if(bashos_pax_copy_span(f, scan->keep, scan->copied, scan->end)){
                        builtin_error("Cannot copy archive: %s", strerror(errno));
                        rc = EXECUTION_FAILURE; break;
                    }
                    scan->copied = scan->end + 512;
                }
                scan->end += 512;
                continue;
            }
            break;
        }
        if(options->tar_mode && !headers && !skipping && got < 512){
            /* GNU tar: an empty or short input is no archive at all. */
            builtin_error("This does not look like a tar archive");
            if(options->member_errors) ++*options->member_errors;
            rc = EXECUTION_FAILURE; break;
        }
        /* GNU tar reads complete blocks. A partial next header at EOF
           after complete members behaves like a missing end marker. */
        if(got == 0 || (options->tar_mode && got < 512 && feof(f) && !ferror(f))){
            /* GNU tar accepts an archive that ends without its zero blocks. */
            if(!zero_seen && !options->tar_mode){ builtin_error("archive truncated: no end-of-archive marker"); rc = EXECUTION_FAILURE; }
            break;
        }
        if(got != 512){
            if(options->tar_mode) pax_truncated(NULL);
            else builtin_error("archive truncated: short header read (%zu of 512)", got);
            rc = EXECUTION_FAILURE; break;
        }
        if(zero_block(h)){
            zero_seen = 1;
            if(options->ignore_zeros) continue;
            if(options->tar_mode && !options->quiet_lone_zero)
                tar_check_end_marker(f, origin, options, seen);
            break;
        }
        int v7 = memcmp(h+257,"ustar",5) && hdr_v7(h);
        if(!v7 && (memcmp(h+257,"ustar",5) || !hdr_checksum_ok(h)) && options->tar_mode && !headers){
            /* GNU tar's words for input that is not an archive at all. */
            if(!skipping){
                builtin_error("This does not look like a tar archive");
                if(!scan) builtin_error("Skipping to next header");
                if(options->member_errors) ++*options->member_errors;
            }
            rc=EXECUTION_FAILURE;
            if(scan) break;
            skipping = 1; continue;
        }
        if(!v7 && (memcmp(h+257,"ustar",5) || !hdr_checksum_ok(h))){
            /* A later block that is not a header: GNU tar skips forward
               ("Skipping to next header"), keeps reading, and fails.
               One notice covers the bad blocks until the next real header.
               A zero block does not start a new notice. */
            if(scan){ builtin_error("Skipping to next header"); rc = EXECUTION_FAILURE; break; }
            if(options->tar_mode && headers){
                if(!skipping){
                    builtin_error("Skipping to next header");
                    if(options->member_errors) ++*options->member_errors;
                    rc = EXECUTION_FAILURE;
                    skipping = 1;
                }
                continue;
            }
            if(memcmp(h+257,"ustar",5)){ builtin_error("bad ustar magic"); rc=EXECUTION_FAILURE; break; }
            builtin_error("bad ustar header checksum"); rc=EXECUTION_FAILURE; break;
        }
        skipping = 0;
        headers++;

        char hdrname[257]; name_from_hdr(hdrname, h);
        unsigned long long sz = octal((char*)h+124,12);
        if(sz > (unsigned long long)LLONG_MAX - 511ULL){
            builtin_error("%s: member size out of range", hdrname);
            rc = EXECUTION_FAILURE; break;
        }
        unsigned mode = octal((char*)h+100,8);
        time_t mtime = (time_t)octal((char*)h+136, 12);
        int typeflag = h[156] ? h[156] : '0';
        /* v7 marks directories only by the trailing '/'. */
        if(v7 && typeflag == '0' && hdrname[0] && hdrname[strlen(hdrname)-1] == '/') typeflag = '5';
        char linkname[101]; memcpy(linkname, h+157, 100); linkname[100]=0;
        long long body_padded = ((long long)sz+511)/512*512;
        int has_body = (typeflag=='0' || typeflag=='\0' || typeflag=='7');

        if(scan && (typeflag == 'x' || typeflag == 'g' || typeflag == 'L' || typeflag == 'K'))
            scan->extended = 1;
        if(typeflag == 'x' || typeflag == 'g'){
            pax_read_saw_ext = 1;
            char *body = NULL;
            if(read_padded_body(f, sz, &body) < 0){
                if(!options->tar_mode) builtin_error("%s: archive truncated in pax extended header", hdrname);
                else if(!pax_unexpected_eof) pax_truncated(NULL);
                rc = EXECUTION_FAILURE; break;
            }
            struct pax_meta *target = typeflag == 'g' ? &global : &local;
            if(typeflag == 'x') pax_meta_free(&local);
            int parsed = pax_parse_records(body, (size_t)sz, target, options->xattrs, 0,
                                           options->tar_mode && typeflag != 'g' && !options->quiet_keyword);
            if(parsed) rc = EXECUTION_FAILURE;
            if(scan && typeflag == 'g') scan->end = ftello(f);
            /* An ignored record: GNU's closing line, status 2. */
            if(parsed > 0 && options->tar_mode && options->member_errors) ++*options->member_errors;
            char *label = typeflag == 'g' && options->tar_mode ? pax_label_record(body, (size_t)sz) : NULL;
            free(body);
            if(label){
                memset(h, 0, sizeof h);
                int r = tar_volume_label(options, label, h, mtime, block, found, seen, &ugswidth, &label_checked);
                free(label);
                if(r < 0){ pax_unexpected_eof = 1; rc = EXECUTION_FAILURE; }
                if(r && r != 2){ no_dir = 1; break; }
            }
            continue;
        }
        if(typeflag == 'L' || typeflag == 'K'){
            char *body = NULL;
            if(read_padded_body(f, sz, &body) < 0){
                if(!options->tar_mode) builtin_error("%s: archive truncated in GNU extended header", hdrname);
                else {
                    /* the archive is over here, but this does not end tar at once */
                    if(!pax_unexpected_eof && !pax_aborted()) builtin_error("Unexpected EOF in archive");
                    if(options->member_errors) ++*options->member_errors;
                    pax_unexpected_eof = 0;
                }
                rc = EXECUTION_FAILURE; break;
            }
            trim_gnu_long_body(body, sz);
            if(typeflag == 'L'){
                /* A long link target may have come before (GNU tar's order). */
                if(pax_set_string(&local.path, body, strlen(body)) < 0) rc = EXECUTION_FAILURE;
            } else {
                if(pax_set_string(&local.linkpath, body, strlen(body)) < 0) rc = EXECUTION_FAILURE;
            }
            free(body);
            if(long_block < 0) long_block = block;
            continue;
        }
        if(long_block >= 0){ block = long_block; long_block = -1; }
        if(options->tar_mode && typeflag == 'V'){
            pax_meta_free(&local);
            int r = tar_volume_label(options, hdrname, h, mtime, block, found, seen, &ugswidth, &label_checked);
            if(r < 0){ pax_unexpected_eof = 1; rc = EXECUTION_FAILURE; }
            if(r && r != 2){ no_dir = 1; break; }
            if(scan){
                if(scan->end == 0){ scan->format = BASHOS_PAX_FMT_GNU; scan->posix = 0; }
                if(pax_scan_member(f, scan, body_padded, r == 2)){ rc = EXECUTION_FAILURE; break; }
            } else if(skip_bytes(f, body_padded) < 0) rc = 1;
            continue;
        }
        if(look && look->label_only){ no_dir = 1; break; }
        if(!label_checked){
            tar_label_missing(look->label);
            pax_unexpected_eof = no_dir = 1; rc = EXECUTION_FAILURE; break;
        }

        struct pax_meta eff = {0};
        if(pax_meta_copy(&eff, &global) < 0){ rc = EXECUTION_FAILURE; break; }
        pax_meta_merge(&eff, &local);
        pax_meta_free(&local);
        if(options->keywords && pax_read_overrides(options, &eff, PAX_LOCAL)) rc = EXECUTION_FAILURE;

        const char *name = eff.path ? eff.path : hdrname;
        const char *ln = eff.linkpath ? eff.linkpath : linkname;
        const char *unstripped_link = ln;
        if(eff.has_size){ if(eff.size > (unsigned long long)LLONG_MAX - 1024ULL){ builtin_error("%s: member size out of range", name); rc = EXECUTION_FAILURE; pax_meta_free(&eff); break; }
            sz = eff.size; body_padded = ((long long)sz+511)/512*512; has_body = (typeflag=='0' || typeflag=='\0' || typeflag=='7'); }
        long mtime_ns = 0;
        if(eff.has_mtime){ mtime = eff.mtime; mtime_ns = eff.mtime_nsec; }
        /* -tv shows a negative time with a fraction rounded toward zero
           (mtime=-0.5 as 1970-01-01 00:00), as GNU tar's listing does. */
        time_t shown_mtime = mtime + (mtime < 0 && mtime_ns);
        if(eff.typeflag){ typeflag = eff.typeflag; has_body = (typeflag=='0' || typeflag=='\0' || typeflag=='7'); }
        /* GNU incremental archives: a 'D' member is a directory whose body is
           its dumpdir; a directory with a GNU.dumpdir record is the same. */
        unsigned long long dumpdir_size = 0;
        if(typeflag == 'D'){
            char *body = NULL;
            if(read_padded_body(f, sz, &body) < 0){
                builtin_error("%s: archive truncated in dumpdir", name);
                pax_meta_free(&eff); rc = EXECUTION_FAILURE; break;
            }
            free(eff.dumpdir); eff.dumpdir = body; eff.dumpdir_len = sz;
            dumpdir_size = sz; typeflag = '5'; sz = 0; body_padded = 0; has_body = 0;
        }
        pax_tar_size = (off_t)sz;

        /* Sparse members: 1 = map known (old GNU 'S' header or format 0.1),
           2 = map at the start of the body (format 1.0). */
        int sparse = 0;
        unsigned long long realsize = dumpdir_size ? dumpdir_size : sz;
        struct sparse_map smap = {0};
        if(typeflag == 'S'){
            if(sparse_map_from_gnu_header(f, h, &smap, &realsize) < 0){
                builtin_error("%s: archive truncated in sparse header", name); rc = EXECUTION_FAILURE;
                free(smap.v); pax_meta_free(&eff); break;
            }
            sparse = 1; typeflag = '0'; has_body = 1;
        } else if(eff.has_sparse_major && (typeflag == '0' || typeflag == '7')){
            sparse = eff.sparse_major >= 1 ? 2 : 1;
            if(eff.has_sparse_realsize) realsize = eff.sparse_realsize;
            if(sparse == 1 && sparse_map_from_record(eff.sparse_map ? eff.sparse_map : "", &smap) < 0){
                builtin_error("%s: malformed sparse map", name); rc = EXECUTION_FAILURE; sparse = 0;
            }
            if(eff.sparse_name) name = eff.sparse_name;
        }
        members++;
        /* tar -xv names each member as archived (GNU without
           --show-transformed-names), before -s/--transform and stripping. */
        if(options->tar_mode && extract && verbose){
            free(vname);
            if(!(vname = strdup(name))){
                free(smap.v); pax_meta_free(&eff); builtin_error("out of memory"); rc = EXECUTION_FAILURE; break;
            }
        }
        /* pax matches its patterns against the name as archived. */
        char *match_name = options->pax_mode ? strdup(name) : NULL;
        if(options->pax_mode && !match_name){
            free(smap.v); pax_meta_free(&eff); builtin_error("out of memory"); rc = EXECUTION_FAILURE; break;
        }
        if(options->tar_mode && options->xforms){
            /* Operands and --exclude name the member as stored. The
               transformed name is what is listed and created (r88-a3-004). */
            if(!(archived_heap = strdup(name))){
                free(smap.v); pax_meta_free(&eff); free(match_name);
                builtin_error("out of memory"); rc = EXECUTION_FAILURE; break;
            }
        }
        if(options->xforms){
            /* GNU tar transforms a directory without the trailing slash
               ustar stores, then puts that slash back, on list and extract
               as on create. An end-anchored expression then matches the
               directory, and a slash the expression itself added is kept
               (r88-a3-004). */
            const char *subject = name;
            char *bare = NULL;
            int restore_slash = 0;
            if(options->tar_mode && typeflag == '5' && *name){
                size_t n = strlen(name), full = n;
                while(n > 1 && name[n - 1] == '/') n--;
                if(n < full){
                    restore_slash = 1;
                    if(!(bare = strndup(name, n))){
                        free(smap.v); pax_meta_free(&eff); free(match_name);
                        builtin_error("out of memory"); rc = EXECUTION_FAILURE; break;
                    }
                    subject = bare;
                }
            }
            char *t = xform_apply(options->xforms, subject, XF_REG);
            char *tl = (typeflag == '1' || typeflag == '2') ?
                       xform_apply(options->xforms, ln, typeflag == '1' ? XF_HARD : XF_SYM) : NULL;
            free(bare);
            if(!t || ((typeflag == '1' || typeflag == '2') && !tl)){
                free(t); free(tl); free(smap.v); pax_meta_free(&eff); free(match_name);
                builtin_error("out of memory"); rc = EXECUTION_FAILURE; break;
            }
            if(restore_slash && *t){
                size_t len = strlen(t);
                char *with = malloc(len + 2);
                if(!with){
                    free(t); free(tl); free(smap.v); pax_meta_free(&eff); free(match_name);
                    builtin_error("out of memory"); rc = EXECUTION_FAILURE; break;
                }
                memcpy(with, t, len);
                with[len] = '/';
                with[len + 1] = 0;
                free(t);
                t = with;
            }
            free(eff.path); eff.path = t; name = t;
            if(tl){ free(eff.linkpath); eff.linkpath = tl; ln = unstripped_link = tl; }
        }

        int selected = !scan && options->count == 0;
        if(options->pax_mode && !pax_owner_matches(options->owners,
                eff.has_uid ? eff.uid : octal((char *)h + 108, 8),
                eff.has_gid ? eff.gid : octal((char *)h + 116, 8))){
            selected = 0;
        } else if(options->pax_mode){
            int matched = 0;
            if(options->no_recurse && typeflag == '5'){
                size_t len = strlen(match_name);
                while(len > 1 && match_name[len-1] == '/') match_name[--len] = 0;
            }
            for(size_t i = 0; i < options->count && !matched; i++){
                if(options->first_match && found[i]){
                    size_t ul = under[i] ? strlen(under[i]) : 0;
                    matched = ul && !strncmp(match_name, under[i], ul) && match_name[ul] == '/';
                    continue;
                }
                if(fnmatch(options->members[i], match_name, options->no_recurse ? 0 : FNM_LEADING_DIR) == 0){
                    matched = 1; found[i] = 1;
                    if(options->first_match && !options->no_recurse && typeflag == '5'){
                        under[i] = strdup(match_name);
                        size_t ul = under[i] ? strlen(under[i]) : 0;
                        while(ul > 1 && under[i][ul-1] == '/') under[i][--ul] = 0;
                    }
                }
            }
            selected = options->count == 0 || (options->complement ? !matched : matched);
            if(!*name) selected = 0;   /* -s replaced the name with nothing */
        }
        free(match_name);
        const char *as_stored = archived_heap ? archived_heap : name;
        size_t hit = options->count;   /* the first operand that selects it */
        if(look && look->start && !started) started = tar_member_matches(options, look->start, as_stored, 0, 0);
        for(size_t i = 0; i < options->count && !options->pax_mode && started; i++){
            int una = options->member_unanchored && options->member_unanchored[i];
            int wild = options->member_wildcards ? options->member_wildcards[i] : options->wildcards;
            if(!tar_member_matches(options, options->members[i], as_stored, una, wild)) continue;
            if(occurrence_hit(options, seen, i, as_stored, wild)){ selected = 1; found[i] = 1; hit = i; }
            /* A member is the first such operand's; one given twice, or below
               another, finds nothing, as in GNU tar. */
            break;
        }
        if(scan){
            scan->format = v7 ? BASHOS_PAX_FMT_V7 : !memcmp(h + 257, "ustar  ", 8) ?
                           BASHOS_PAX_FMT_GNU : BASHOS_PAX_FMT_DEFAULT;
            scan->posix = !scan->format && pax_read_saw_ext;
            int bad = pax_scan_member(f, scan, body_padded, selected);
            if(!bad && scan->update)
                bad = remember_archived(scan->update, name, mtime, scan->posix ? mtime_ns : -1);
            free(smap.v); pax_meta_free(&eff);
            if(bad){ rc = EXECUTION_FAILURE; break; }
            continue;
        }
        if(selected && name_excluded(options->excludes, options->exclude_anchored, options->nexcludes, as_stored, options->no_match_slash)) selected = 0;
        /* -N/--newer-mtime: members older than the date are passed over. */
        if(selected && options->newer_set &&
           (mtime < options->newer_sec || (mtime == options->newer_sec && options->newer_nsec > 0))) selected = 0;
        /* pax -T: outside the time range. */
        if(selected && ((options->trange_lo_set && mtime < options->trange_lo) ||
                        (options->trange_hi_set && mtime > options->trange_hi))) selected = 0;
        if(selected && options->interactive && pax_confirm_name(&name) == 0) selected = 0;
        if(!selected){
            /* tar --show-omitted-dirs: GNU reports each directory member
               the operands, excludes or -N pass over, by its stored name
               (r92-a3-006). */
            if(options->tar_mode && options->show_omitted_dirs && typeflag == '5'){
                size_t ol = strlen(as_stored);
                char *bare = strdup(as_stored), *q;
                if(bare){ while(ol > 1 && bare[ol-1] == '/') bare[--ol] = 0; }
                q = bare ? tar_quote_colon(bare, options->quoting) : NULL;
                if(q) builtin_error("%s: Omitting", q);
                free(q); free(bare);
            }
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            free(smap.v); pax_meta_free(&eff); continue;
        }
        /* The -C directory that operand stands in. */
        if(options->dirs && hit < options->count && pax_use_dir(options, options->member_dirs[hit]) < 0){
            free(smap.v); pax_meta_free(&eff); no_dir = 1; rc = EXECUTION_FAILURE; break;
        }
        if(options->compare){
            if(verbose && options->verify) fputs("Verify ", tar_lis());
            if(verbose) tar_block(tar_lis(), block + 1);
            if(verbose > 1 && options->verify) {
                char *qn = tar_quote(name, options->quoting), *ql = tar_quote(ln, options->quoting);
                if(!qn || !ql){ free(qn); free(ql); free(smap.v); pax_meta_free(&eff); builtin_error("out of memory"); rc = 1; break; }
                tar_verbose_line(h, &eff, typeflag, mode, (unsigned long long)realsize, shown_mtime, qn, name, ql, &ugswidth);
                free(qn); free(ql);
            } else if(verbose) fprintf(tar_lis(), "%s%s\n", name, typeflag == '5' && *name && name[strlen(name)-1] != '/' ? "/" : "");
            if(options->tar_mode && !options->absolute_names){
                name = tar_safe_name(&prefixes, &prefixes_len, name, 0);
                if(typeflag == '1') ln = tar_safe_name(&prefixes, &prefixes_len, ln, 1);
            }
            int r = pax_compare_member(f, options, name, h, &eff, typeflag, mode, mtime,
                                       sz, realsize, ln, body_padded, sparse);
            free(smap.v); pax_meta_free(&eff);
            if(r < 0){ rc = 1; break; }
            continue;
        }
        if(!extract){
            if(options->tar_mode){
                /* A listing shows the stored names, but says what extraction
                   would remove from them. */
                if(!options->absolute_names){
                    const char *safe = tar_safe_name(&prefixes, &prefixes_len, name, 0);
                    const char *safe_ln = typeflag == '1' ? tar_safe_name(&prefixes, &prefixes_len, ln, 1) : ln;
                    if(options->show_transformed_names){ name = safe; ln = safe_ln; }
                }
                if(!options->show_transformed_names) name = as_stored;
                if(options->show_transformed_names && options->strip){
                    name = tar_list_stripped(name, options->strip);
                    if(!*name && typeflag == '5') name = "/";
                    if(typeflag == '1') ln = tar_list_stripped(ln, options->strip);
                }
                char *qn = tar_quote(name, options->quoting), *ql = tar_quote(ln, options->quoting);
                if(!qn || !ql){ free(qn); free(ql); free(smap.v); pax_meta_free(&eff); builtin_error("out of memory"); rc = 1; break; }
                tar_block(tar_lis(), block);
                if(verbose) tar_verbose_line(h, &eff, typeflag, mode, (unsigned long long)realsize, shown_mtime, qn, name, ql, &ugswidth);
                else fprintf(tar_lis(), "%s%s\n", qn, typeflag == '5' && name[strlen(name)-1] != '/' ? "/" : "");
                free(qn); free(ql);
            }
            else if(verbose && options->pax_mode)
                pax_ls_line(h, &eff, typeflag, mode, (unsigned long long)realsize, mtime, name, ln);
            else if(verbose && (typeflag == '3' || typeflag == '4'))
                printf("%c %06o %llu,%llu %s\n", typeflag, mode,
                       octal((char *)h+329, 8), octal((char *)h+337, 8), name);
            else if(verbose) printf("%c %06o %llu %s\n", typeflag, mode, (unsigned long long)realsize, name);
            else printf("%s%s\n", name, options->tar_mode && typeflag == '5' && name[strlen(name)-1] != '/' ? "/" : "");
            if(options->incremental && verbose > 1 && typeflag == '5' && eff.dumpdir)
                pax_list_dumpdir(eff.dumpdir, eff.dumpdir_len);
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            free(smap.v); pax_meta_free(&eff); continue;
        }
        /* A transformed name loses its unsafe prefix; a stored ".." is refused
           below, whatever it is transformed to. */
        const char *rest = as_stored + strspn(as_stored, "/");
        int stored_unsafe = archived_heap && *rest && unsafe_path(rest);
        if(archived_heap && !options->absolute_names && !stored_unsafe)
            name = tar_safe_name(&prefixes, &prefixes_len, name, 0);
        if(options->tar_mode && !options->absolute_names && (name[0] == '/' || (typeflag == '1' && ln[0] == '/'))){
            if(name[0] == '/'){
                warn_prefix(&prefixes, &prefixes_len, name, strspn(name, "/"), 0);
                name += strspn(name, "/");
            }
            if(typeflag == '1' && ln[0] == '/'){
                warn_prefix(&prefixes, &prefixes_len, ln, strspn(ln, "/"), 1);
                ln += strspn(ln, "/");
            }
            unstripped_link = ln;
            if(!*name) name = ".";
        }
        for(unsigned i = 0; i < options->strip; i++){
            const char *slash = strchr(name, '/');
            name = slash ? slash + 1 : "";
        }
        if(typeflag == '1') for(unsigned i = 0; i < options->strip; i++){
            const char *slash = strchr(ln, '/');
            ln = slash ? slash + 1 : "";
        }
        if(!*name){
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            free(smap.v); pax_meta_free(&eff); continue;
        }
        if(look && look->confirm && !tar_confirm_extract(as_stored)){
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            free(smap.v); pax_meta_free(&eff); continue;
        }
        if(options->tar_mode && verbose && vname && (options->absolute_names || (!stored_unsafe && !unsafe_path(name)))){
            /* GNU tar: on stdout, unless the data goes there (-O); -vv
               gives the long listing line. The stored name keeps its
               leading '/'; the transformed one has lost it without -P. */
            const char *shown = options->show_transformed_names ? name : vname;
            char *qn = tar_quote(shown, options->quoting), *ql = tar_quote(ln, options->quoting);
            if(qn && ql){
                if(options->to_stdout) fflush(stdout);
                FILE *vout = look && look->out ? look->out : options->to_stdout ? stderr : stdout;
                tar_block(vout, block + 1);
                if(verbose > 1) tar_verbose_line_to(vout, h, &eff, typeflag, mode, (unsigned long long)realsize, shown_mtime, qn, shown, ql, &ugswidth);
                else fprintf(vout, "%s%s\n", qn, typeflag == '5' && *shown && shown[strlen(shown)-1] != '/' ? "/" : "");
                if(!options->to_stdout) fflush(vout);
            }
            free(qn); free(ql);
        }
        if(options->top_level && *options->top_level && !options->to_stdout && !options->to_command){
            struct bashos_pax_dir *wd = options->dirs ? &options->dirs->v[options->dirs->current] : NULL;
            if(wd ? wd->top_fd < 0 : !entered_top){
                const char *dir = options->top_level;
                int fd = -1;
                if(mkpath_parents(dir, 0755) == 0 && (mkdir(dir, 0777) == 0 || errno == EEXIST))
                    fd = open(dir, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
                if(fd < 0 || fchdir(fd) < 0){
                    builtin_error("%s: Cannot enter top-level directory: %s", dir, strerror(errno));
                    if(fd >= 0) close(fd);
                    free(smap.v); pax_meta_free(&eff); rc = 1; break;
                }
                if(wd) wd->top_fd = fd; else close(fd);
                entered_top = 1;
            }
            name = within_top_level(name, options->top_level);
            if(typeflag == '1') ln = within_top_level(ln, options->top_level);
        }
        if(options->tar_mode && typeflag == 'M'){
            /* -M: the end of a file that begins in another volume */
            builtin_error("%s: Cannot extract -- file is continued from another volume", name);
            rc = EXECUTION_FAILURE;
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            free(smap.v); pax_meta_free(&eff);
            continue;
        }
        if(options->tar_mode && !options->preserve && !options->to_command) mode &= ~mask;
        unsigned long long map_bytes = 0;
        if(sparse == 2 && has_body){
            if(sparse_map_from_body(f, &smap, &map_bytes) < 0 || map_bytes > sz){
                builtin_error("%s: malformed sparse map", name); rc = EXECUTION_FAILURE;
                free(smap.v); pax_meta_free(&eff); break;
            }
            sparse = 1;
            body_padded -= (long long)map_bytes;
        }
        off_t body_at = options->tar_mode ? ftello(f) : 0;
        if(options->to_stdout && sparse && has_body){
            if(sparse_write(f, stdout, &smap, sz - map_bytes, realsize) < 0 ||
               skip_bytes(f, (512 - sz % 512) % 512) < 0){
                if(options->tar_mode) pax_member_cut(body_at, sz - map_bytes);
                else builtin_error("%s: archive truncated in member body", name);
                rc = 1;
            }
            free(smap.v); pax_meta_free(&eff); if(rc) break; continue;
        }
        if(options->to_command){
            int r = 0;
            if(has_body && (typeflag == '0' || typeflag == '7')){
                r = pax_to_command(f, options, name, h, &eff, mode, realsize, mtime, sparse ? &smap : NULL,
                                   sz - map_bytes);
                if(r == -1) rc = EXECUTION_FAILURE;
                if(r != -2 && skip_bytes(f, (512 - sz % 512) % 512) < 0) r = -2;
            } else if(skip_bytes(f, body_padded) < 0) r = -2;
            free(smap.v); pax_meta_free(&eff);
            if(r == -2){ rc = 1; break; }
            continue;
        }
        if(options->to_stdout){
            unsigned char data[16384]; unsigned long long left = sz;
            /* tar -O: a write error is GNU tar's "NAME: Cannot write: REASON"
               for this member; the rest of its data is read past and the
               next member is tried. pax stops at it. */
            int werr = 0, bad = 0, padded = 0;
            if(options->tar_mode) clearerr(stdout);
            while(left){
                size_t want = left > sizeof data ? sizeof data : (size_t)left;
                /* tar: whole blocks only, with the padding of the last one */
                if(options->tar_mode) want = (want + 511) / 512 * 512;
                size_t got = fread(data, 1, want, f);
                if(got < want && options->tar_mode) got -= got % 512;
                if(!got){ bad = 1; break; }
                if(got > left) got = (size_t)left, padded = 1;
                if(has_body && !werr){
                    errno = 0;
                    if(fwrite(data, 1, got, stdout) != got || (options->tar_mode && ferror(stdout))){
                        if(!options->tar_mode){ bad = 1; break; }
                        werr = errno ? errno : EIO;
                    }
                }
                left -= got;
            }
            /* Each member's data leaves before the next: an error is its own. */
            if(options->tar_mode && has_body && !werr && !bad){
                errno = 0;
                if(fflush(stdout) || ferror(stdout)) werr = errno ? errno : EIO;
            }
            if(werr == EPIPE && options->tar_mode && !bashos_pax_pipe_ignored()){
                clearerr(stdout);
                free(smap.v); pax_meta_free(&eff);
                rc = 141;
                break;
            }
            if(werr){
                builtin_error("%s: Cannot write: %s", name, strerror(werr));
                clearerr(stdout);
                if(options->member_errors) ++*options->member_errors;
                rc = EXECUTION_FAILURE;
            }
            if(options->tar_mode && (bad || left)) pax_member_cut(body_at, sz);
            if(bad || left || (!padded && skip_bytes(f, (512 - sz % 512) % 512) < 0)) bad = 1;
            free(smap.v); pax_meta_free(&eff);
            if(bad){ rc = 1; break; }
            if(rc && !options->tar_mode) break;
            continue;
        }
        if(options->pax_mode && typeflag != '5' && (options->keep_old || options->update)){
            /* -k keeps any existing file; -u one at least as new as the member. */
            struct stat cur;
            if(lstat(name, &cur) == 0 && !S_ISDIR(cur.st_mode) &&
               (options->keep_old || cur.st_mtime >= mtime)){
                if(verbose && options->keep_old) fputs(name, stderr);
                /* pax -u: a pattern that only selected kept files counts as unmatched. */
                if(!options->keep_old) for(size_t i = 0; i < options->count; i++)
                    if(fnmatch(options->members[i], name, FNM_LEADING_DIR) == 0) found[i] = 0;
                if(skip_bytes(f, body_padded) < 0) rc = 1;
                free(smap.v); pax_meta_free(&eff); continue;
            }
        }
        if(options->pax_mode && verbose) fprintf(stderr, "%s\n", name);
        if(pax_finish_dirs(&dirs, name, options) < 0) rc = EXECUTION_FAILURE;

        if(!options->absolute_names && (stored_unsafe || unsafe_path(name))){
            if(options->tar_mode){
                if(stored_unsafe) name = as_stored;
                /* GNU tar's two lines: the prefix through the last '..'
                   (once per prefix), then the refusal. */
                size_t cut = 0;
                for(const char *p = name; *p; ){
                    while(*p == '/') p++;
                    const char *q = p;
                    while(*q && *q != '/') q++;
                    if(q - p == 2 && p[0] == '.' && p[1] == '.') cut = (size_t)(q - name) + (*q == '/');
                    p = q;
                }
                if(cut && (!dotdot_prefix || strlen(dotdot_prefix) != cut || strncmp(dotdot_prefix, name, cut))){
                    builtin_error("Removing leading `%.*s' from member names", (int)cut, name);
                    free(dotdot_prefix); dotdot_prefix = strndup(name, cut);
                }
                builtin_error("%s: Member name contains '..'", name);
            } else
            builtin_error("%s: unsafe archive path", name); rc = EXECUTION_FAILURE;
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            free(smap.v); pax_meta_free(&eff);
            continue;
        }

        if(options->old_files || options->recursive_unlink || (look && look->backup)){
            int what = tar_old_file(options, name, ln, typeflag, mtime, mtime_ns);
            if(what){
                if(what < 0) rc = EXECUTION_FAILURE;
                if(skip_bytes(f, body_padded) < 0) rc = 1;
                free(smap.v); pax_meta_free(&eff);
                continue;
            }
        }

        switch(typeflag){
        case '5': {  /* directory */
            /* An existing symlink where the archive has a directory is
               replaced by the directory (GNU tar), unless
               --keep-directory-symlink. */
            char bare[4096];
            size_t bl = strlen(name);
            while(bl > 1 && name[bl-1] == '/') bl--;
            int have_bare = bl < sizeof bare;
            if(have_bare){ memcpy(bare, name, bl); bare[bl] = 0; }
            const char *display = options->tar_mode && have_bare ? bare : name;
            if(mkpath_parents(name, 0755) < 0){
                builtin_error(options->tar_mode ? "%s: Cannot mkdir: %s" : "%s: mkdir parent: %s",
                              display, strerror(errno));
                rc = EXECUTION_FAILURE; break;
            }
            if(!options->keep_directory_symlink && have_bare){
                struct stat old;
                if(lstat(bare, &old) == 0 && S_ISLNK(old.st_mode)) unlink(bare);
            }
            /* Made with owner write and search so its members can go in;
               the archived mode is set once they are out (a5-088). */
            int made = mkdir(name, (mode & 0777) | S_IRWXU) == 0;
            int mkerr = made ? 0 : errno;
            /* A non-directory in the way of a directory member is replaced
               (GNU tar's default and --overwrite; -k keeps it) (r80-a3-001). */
            struct stat in_way;
            if(mkerr == EEXIST && options->tar_mode && !options->keep_old && have_bare &&
               stat(bare, &in_way) == 0 && !S_ISDIR(in_way.st_mode)){
                if(unlink(bare) == 0){
                    made = mkdir(name, (mode & 0777) | S_IRWXU) == 0;
                    mkerr = made ? 0 : errno;
                }
            }
            if(!made && mkerr != EEXIST){
                errno = mkerr;
                builtin_error(options->tar_mode ? "%s: Cannot mkdir: %s" : "%s: %s", display, strerror(errno));
                rc = EXECUTION_FAILURE; break;
            }
            int delayed = pax_delay_dir(&dirs, name, mtime, mode, h, &eff, options) == 0;
            /* --no-overwrite-dir: one that was there keeps its mode and
               owner; it is only opened up while its members go in. */
            struct stat kept;
            if(delayed && !made && options->old_files == BASHOS_TAR_OLD_KEEP_DIR && have_bare &&
               lstat(bare, &kept) == 0 && S_ISDIR(kept.st_mode)){
                struct pax_delayed *dd = &dirs.v[dirs.n-1];
                dd->owner = dd->perms = 0;
                if((kept.st_mode & S_IRWXU) != S_IRWXU && chmod(bare, (kept.st_mode & 07777) | S_IRWXU) == 0)
                    dd->made_mode = kept.st_mode;
            } else
            if(delayed && made && (mode & S_IRWXU) != S_IRWXU)
                dirs.v[dirs.n-1].made_mode = S_IFDIR | (mode & 0777 & ~mask);
            /* A directory that is already there takes the archived mode too,
               as GNU tar's default (--overwrite-dir) gives it; a symlink kept
               by --keep-directory-symlink is left alone (r82-a3-002). */
            struct stat old_dir;
            if(delayed && !made && options->tar_mode && !options->keep_old && have_bare &&
               options->old_files != BASHOS_TAR_OLD_KEEP_DIR &&
               lstat(bare, &old_dir) == 0 && S_ISDIR(old_dir.st_mode))
                dirs.v[dirs.n-1].made_mode = S_IFDIR | (mode & 0777 & ~mask);
            if(!delayed){
                builtin_error("out of memory"); rc = EXECUTION_FAILURE;
            } else if(eff.attrs){
                const char *dir = dirs.v[dirs.n-1].name;
                int fd = open(dir, O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
                if(fd < 0){ builtin_error("%s: %s", dir, strerror(errno)); rc = 1; }
                else { rc |= pax_restore_xattrs(fd, dir, &eff); close(fd); }
            }
            if(options->incremental && eff.dumpdir){
                char dir[4096];
                snprintf(dir, sizeof dir, "%s", name);
                size_t dl = strlen(dir);
                while(dl > 1 && dir[dl-1] == '/') dir[--dl] = 0;
                if(pax_apply_dumpdir(dir, eff.dumpdir, eff.dumpdir_len, options) < 0) rc = EXECUTION_FAILURE;
            }
            break;
        }
        case '2': {  /* symlink */
            if(ln[0]==0){
                builtin_error("%s: unsafe or empty symlink target '%s'", name, ln); rc = EXECUTION_FAILURE; break;
            }
            mkpath_parents(name, 0755);
            /* GNU tar replaces an empty directory in the way, too; one that
               is not empty stays, and making the link reports EEXIST. */
            if(unlink(name) < 0 && options->tar_mode && (errno == EISDIR || errno == EPERM)) rmdir(name);
            if(!options->absolute_names && (ln[0]=='/' || unsafe_path(ln))){
                /* Made last, after a placeholder (a5-075). */
                if(pax_delay_link(&dlinks, name, ln, mtime, mtime_ns) < 0){
                    builtin_error(options->tar_mode ? "%s: Cannot open: %s" : "%s: %s", name, strerror(errno));
                    if(options->member_errors) ++*options->member_errors;
                    rc = EXECUTION_FAILURE; break;
                }
                dlinks.v[dlinks.n-1].where = pax_current_dir(options);
                if(options->same_owner){
                    struct pax_dlink *dl = &dlinks.v[dlinks.n-1];
                    dl->owner = 1;
                    pax_member_owner(h, &eff, options->numeric_owner, &dl->uid, &dl->gid);
                }
                break;
            }
            if(symlink(ln, name) < 0){
                int err = errno;
                if(options->tar_mode){
                    char *target = tar_quote(ln, BASHOS_QUOTE_LOCALE);
                    builtin_error("%s: Cannot create symlink to %s: %s", name,
                                  target ? target : ln, strerror(err));
                    free(target);
                } else builtin_error("%s: symlink: %s", name, strerror(err));
                rc = EXECUTION_FAILURE; break;
            }
            if(options->same_owner && pax_restore_owner(name, h, &eff, options, 1) < 0) rc = EXECUTION_FAILURE;
            if(!options->fresh_mtime){
                if(options->tar_mode) warn_future_timestamp(name, mtime);
                set_mtime(name, mtime, mtime_ns, 1);
            }
            break;
        }
        case '1': {  /* hardlink */
            if(unstripped_link[0]==0 || ln[0]==0 || (!options->absolute_names &&
               (unstripped_link[0]=='/' || unsafe_path(unstripped_link) || ln[0]=='/' || unsafe_path(ln)))){
                builtin_error("%s: unsafe or empty hardlink target '%s'", name, ln); rc = EXECUTION_FAILURE; break;
            }
            struct stat existing, target;
            /* Repeated archive operands can link a name to itself, or to
               an already-linked destination. Keep that inode in place. */
            if(lstat(name, &existing) == 0 && lstat(ln, &target) == 0 &&
               S_ISREG(existing.st_mode) && S_ISREG(target.st_mode) &&
               existing.st_dev == target.st_dev && existing.st_ino == target.st_ino)
                break;
            mkpath_parents(name, 0755);
            if(options->tar_mode){
                /* Link before removing NAME. link() returns ENOENT when the
                   target is not on disk even if NAME exists, and that file
                   must stay. Replace NAME only when the name is taken
                   (EEXIST) and the target is present. A failed unlink keeps
                   EEXIST, so the message stays "File exists". --unlink-first
                   has already removed NAME. */
                if(link(ln, name) == 0) break;
                int err = errno;
                if(err == EEXIST && (unlink(name) == 0 || rmdir(name) == 0)){
                    if(link(ln, name) == 0) break;
                    err = errno;
                }
                /* GNU tar: "NAME: Cannot hard link to 'TARGET': REASON" (a5-076). */
                char *quoted = tar_quote(ln, BASHOS_QUOTE_LOCALE);
                builtin_error("%s: Cannot hard link to %s: %s", name, quoted ? quoted : ln, strerror(err));
                free(quoted);
                rc = EXECUTION_FAILURE; break;
            }
            unlink(name);
            if(link(ln, name) < 0){
                builtin_error("%s: link to %s: %s", name, ln, strerror(errno));
                rc = EXECUTION_FAILURE; break;
            }
            break;
        }
        case '3': case '4': {
            unsigned long long devmajor = 0, devminor = 0;
            int result = -1;
            if(pax_device_number(h+329, 8, &devmajor) == 0 &&
               pax_device_number(h+337, 8, &devminor) == 0){
                dev_t device = makedev(devmajor, devminor);
                if(major(device) != devmajor || minor(device) != devminor) errno = EOVERFLOW;
                else result = pax_device_replace(name,
                       (typeflag == '3' ? S_IFCHR : S_IFBLK) | (mode & 07777), device, mtime, mtime_ns, options->fresh_mtime);
            }
            if(result < 0){
                if(options->tar_mode) builtin_error("%s: Cannot mknod: %s", name, strerror(errno));
                else builtin_error("%s: %s", name, strerror(errno));
                if(options->member_errors) ++*options->member_errors;
                rc = 1;
            }
            else {
                if(options->tar_mode && !options->fresh_mtime) warn_future_timestamp(name, mtime);
                if(options->same_owner && pax_restore_owner(name, h, &eff, options, 1) < 0) rc = 1;
            }
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            break;
        }
        case '6': {  /* FIFO: retain the pre-existing extraction behavior. */
            if(mkpath_parents(name, 0755) < 0){
                builtin_error("%s: mkdir parent: %s", name, strerror(errno)); rc = 1;
                if(skip_bytes(f, body_padded) < 0) rc = 1; break;
            }
            /* tar: an empty directory in the way goes too, one in use stays. */
            if(unlink(name) < 0 && errno != ENOENT && !(options->tar_mode && rmdir(name) == 0)){
                if(options->tar_mode) builtin_error("%s: Cannot mkfifo: %s", name, strerror(EEXIST));
                else builtin_error("%s: %s", name, strerror(errno));
                rc = 1;
                if(skip_bytes(f, body_padded) < 0) rc = 1; break;
            }
            mode_t saved_mask = umask(0);
            int result = mkfifo(name, mode & 0777), saved_errno = errno;
            umask(saved_mask);
            if(result < 0){
                if(options->tar_mode) builtin_error("%s: Cannot mkfifo: %s", name, strerror(saved_errno));
                else builtin_error("%s: %s", name, strerror(saved_errno));
                if(options->member_errors) ++*options->member_errors;
                rc = 1;
            }
            else {
                if(options->same_owner && pax_restore_owner(name, h, &eff, options, 0) < 0) rc = 1;
                if(!options->fresh_mtime){
                    if(options->tar_mode) warn_future_timestamp(name, mtime);
                    if(set_mtime(name, mtime, mtime_ns, 0) < 0){ builtin_error("%s: %s", name, strerror(errno)); rc = 1; }
                }
            }
            if(skip_bytes(f, body_padded) < 0) rc = 1;
            break;
        }
        case 'x': case 'g':
            builtin_error("%s: extended header typeflag '%c' not supported", name, typeflag);
            rc = EXECUTION_FAILURE;
            skip_bytes(f, body_padded);
            break;
        case '0': case '\0': case '7':
        default: {
            mkpath_parents(name, 0755);
            if(options->old_files) tar_dangling_parent(name);
            struct stat old_file;
            int in_place = options->overwrite && lstat(name, &old_file) == 0 &&
                           (S_ISREG(old_file.st_mode) || S_ISDIR(old_file.st_mode) || S_ISFIFO(old_file.st_mode));
            int un = in_place ? 0 : unlink(name);
            /* GNU tar replaces an empty directory in the way of a file and
               refuses a non-empty one with its O_EXCL open's EEXIST. */
            if(un < 0 && options->tar_mode && (errno == EISDIR || errno == EPERM)){
                struct stat dst; int e = errno;
                if(lstat(name, &dst) == 0 && S_ISDIR(dst.st_mode)){
                    if(rmdir(name) == 0) un = 0;
                    else if(errno == ENOTEMPTY) errno = EEXIST;
                }
                else errno = e;
            } else if(un < 0 && options->tar_mode && errno == EACCES && lstat(name, &old_file) == 0) errno = EEXIST;
            if(un < 0 && errno != ENOENT && errno != EISDIR){
                builtin_error(options->tar_mode ? "%s: Cannot open: %s" : "%s: %s", name, strerror(errno));
                rc = EXECUTION_FAILURE;
                skip_bytes(f, body_padded); break;
            }
            int old_fd = in_place ? open(name, O_WRONLY|O_TRUNC|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC) : -1;
            FILE *o = in_place ? old_fd < 0 ? NULL : fdopen(old_fd, "wb") : fopen(name, "wb");
            if(!o){
                /* GNU tar: "NAME: Cannot open: REASON" (G154). */
                builtin_error(options->tar_mode ? "%s: Cannot open: %s" : "%s: %s", name, strerror(errno));
                rc = EXECUTION_FAILURE;
                skip_bytes(f, body_padded); break;
            }
            unsigned long long left = sparse ? 0 : sz; unsigned char buf[4096]; int short_body = 0;
            /* tar: one "NAME: Cannot write: REASON" (GNU tar's) for the
               member, whose remaining data is then read past. */
            int werr = 0, said = 0;
            if(sparse && sparse_write(f, o, &smap, sz - map_bytes, realsize) < 0) short_body = 1;
            while(left){
                size_t want = left > sizeof buf ? sizeof buf : (size_t)left;
                size_t n = fread(buf,1,want,f);
                if(n==0){ short_body = 1; break; }
                if(!werr){
                    errno = 0;
                    if(fwrite(buf,1,n,o) != n || (options->tar_mode && ferror(o))){
                        if(options->tar_mode) werr = errno ? errno : EIO;
                        else {
                            if(!said) builtin_error("%s: write error: %s", name, strerror(errno ? errno : EIO));
                            said = 1;
                        }
                        rc = 1;
                    }
                }
                left -= n;
            }
            if(eff.attrs && !short_body) rc |= pax_restore_xattrs(fileno(o), name, &eff);
            errno = 0;
            int ferr = options->tar_mode && !werr && (fflush(o) || ferror(o));
            if(ferr) werr = errno ? errno : EIO;
            errno = 0;
            if(fclose(o) || ferr){
                if(!options->tar_mode) builtin_error("%s: close error", name);
                else if(!werr) werr = errno ? errno : EIO;
                rc = 1;
            }
            if(werr){
                builtin_error("%s: Cannot write: %s", name, strerror(werr));
                if(options->member_errors) ++*options->member_errors;
            }
            unsigned long long pad = (512 - (sz % 512)) % 512;
            /* tar: the member's last block must be whole (GNU tar reads blocks). */
            if(options->tar_mode && !short_body && pad && skip_bytes(f, pad) < 0) short_body = 1;
            if(options->tar_mode) pad = 0;
            if(short_body){
                /* GNU tar says it twice here (for the member and the archive)
                   and keeps only the member's whole 512-byte blocks. */
                if(options->tar_mode){
                    if(!pax_unexpected_eof) pax_member_cut(body_at, sparse ? sz - map_bytes : sz);
                    else if(!pax_aborted()) builtin_error("Unexpected EOF in archive");
                    if(!sparse && truncate(name, (off_t)((sz - left) / 512 * 512)) < 0) rc = EXECUTION_FAILURE;
                }
                else builtin_error("%s: archive truncated in member body", name);
                rc = EXECUTION_FAILURE; break;
            }
            /* chown first: it clears set-id bits, which only an owner-
               preserving extraction keeps. */
            int owned = options->same_owner && pax_restore_owner(name, h, &eff, options, 0) == 0;
            if(options->same_owner && !owned) rc = EXECUTION_FAILURE;
            /* tar -p keeps set-id bits (GNU does even when the chown
               failed); pax keeps them only with the owner restored. */
            mode_t keep = (options->tar_mode && options->preserve) || owned ? 07777 : 0777;
            chmod(name, mode & keep);
            if(options->acls) pax_set_acls(name, eff.acl_access, NULL);
            if(!options->fresh_mtime){
                if(options->tar_mode) warn_future_timestamp(name, mtime);
                set_mtime(name, mtime, mtime_ns, 0);
            }
            if(pad && skip_bytes(f, pad) < 0){ builtin_error("archive truncated in padding"); rc = 1; }
            break;
        }
        }
        free(smap.v);
        pax_meta_free(&eff);
    }
    if(!label_checked && !pax_unexpected_eof){
        tar_label_missing(look->label);
        pax_unexpected_eof = 1; rc = EXECUTION_FAILURE;
    }
    free(archived_heap);
    if(pax_finish_links(&dlinks, options) < 0) rc = EXECUTION_FAILURE;
    if(pax_finish_dirs(&dirs, NULL, options) < 0) rc = EXECUTION_FAILURE;
    free(dirs.v);
    pax_meta_free(&global); pax_meta_free(&local); pax_read_rules = NULL;
    int warned_pattern = 0;
    if(under){ for(size_t i = 0; i < options->count; i++) free(under[i]); free(under); }
    if(options->pax_mode){
        int warned = 0;
        for(size_t i = 0; i < options->count && !options->complement; i++) if(!found[i]){
            if(!warned++) builtin_error("WARNING! These patterns were not matched:");
            fprintf(stderr, "%s\n", options->members[i]);
            rc = 1;
        }
        /* pax's closing line: on extract, and on a listing of everything. */
        if(verbose && (extract || !options->count)){
            off_t pos = ftello(f);
            unsigned long long nread = options->read_bytes ? options->read_bytes :
                                       pos < 0 ? 0 : ((unsigned long long)pos + 10239) / 10240 * 10240;
            if(options->archive_size && nread > options->archive_size - 1) nread = options->archive_size - 1;
            fflush(stdout);
            fprintf(stderr, "%s: %s vol 1, %llu files, %llu bytes read, 0 bytes written.\n",
                    this_command_name, options->format_name ? options->format_name : "ustar", members, nread);
        }
        if(look && look->backup_from) tar_backup_undo(options->verbose > 0);
    free(found); free(seen); free(vname); free(dotdot_prefix); free(prefixes);
        tar_warn_old_times = 0; pax_tar_end = -1;
        if(ferror(f) || ferror(stdout)) rc = 1;
        return rc;
    }
    if(pax_tar_words && pax_unexpected_eof) no_dir = 1;
    if(scan && rc) no_dir = 1;  /* A failed scan cannot say which names are missing. */
    if(!(look && look->aborted)) for(size_t i = 0; i < options->count && !no_dir && rc != 141; i++) if(!found[i]){
        /* GNU tar's hint for a pattern used as a plain member name. */
        if(options->tar_mode && !options->wildcards && !warned_pattern &&
           strpbrk(options->members[i], "*?[")){
            builtin_error("Pattern matching characters used in file names");
            builtin_error("Use --wildcards to enable pattern matching, or --no-wildcards to suppress this warning");
            warned_pattern = 1;
        }
        char *q = options->tar_mode ? tar_quote_colon(options->members[i], options->quoting) : NULL;
        builtin_error("%s: %s", q ? q : options->members[i], seen[i] ? "Required occurrence not found in archive" :
                      options->tar_mode ? "Not found in archive" : "not found in archive");
        free(q);
        if(options->tar_mode && options->member_errors) ++*options->member_errors;
        if(scan) scan->missing = 1;
        else rc = 1;
    }
    free(found); free(seen); free(vname); free(dotdot_prefix); free(prefixes);
    if(look && look->aborted) rc = EXECUTION_FAILURE;
    else if(pax_unexpected_eof){
        if(look) bashos_pax_style->fatal = 1;
        builtin_error("Error is not recoverable: exiting now"); rc = 1;
    }
    else if(rc && rc != 141 && options->tar_mode && options->extract && !no_dir && !options->quiet_end){
        /* A member tar could not extract: GNU's closing line, status 2. */
        if(look && look->closing) look->closing();
        builtin_error("Exiting with failure status due to previous errors");
    }
    if(options->fatal) *options->fatal = pax_unexpected_eof;
    pax_tar_words = pax_unexpected_eof = 0; pax_tar_end = -1;
    tar_warn_old_times = 0;
    if(ferror(f) || ferror(stdout)) rc = 1;
    return rc;
}

/* Build a ustar header for `path` and write it. Body bytes (regular
   files only) are written by the caller. */
/* Owner names for the header being written (tar --owner/--group). */
static const char *hdr_uname, *hdr_gname;
/* The format of the header being written (BASHOS_PAX_FMT_*). */
static int hdr_format;
/* tar -g/-G: GNU headers carry the atime and ctime too, as GNU tar's do. */
static int hdr_incremental;
/* tar -S in GNU's format: the map and the full size of the file whose 'S'
   header is written. */
static const struct sparse_map *hdr_sparse;
static off_t hdr_sparse_size;
/* Up to MAX map entries from the one at FROM, 24 bytes each. */
static void put_sparse_entries(unsigned char *dst, size_t max, const struct sparse_map *m, size_t from){
    for(size_t i = 0; i < max && from + i < m->n; i++, dst += 24){
        put_gnu_number(dst, 12, (long long)m->v[from + i].off);
        put_gnu_number(dst + 12, 12, (long long)m->v[from + i].len);
    }
}
/* tar --format=posix: a number the header cannot hold is 0 there (its
   extended record has it), as GNU tar writes it. */
static int hdr_posix;

/* Where a name over 100 bytes splits into ustar's prefix and name, as GNU
   tar splits it: at the last '/' that leaves at most 155 bytes before it,
   never at a directory's trailing '/'. 0: it cannot be split. */
static size_t ustar_split(const char *path){
    size_t full = strlen(path), len = full, i;
    if(!len) return 0;
    if(len > 156) len = 156;
    else if(path[len-1] == '/') len--;
    for(i = len ? len - 1 : 0; i > 0; i--) if(path[i] == '/') break;
    if(i == 0 || full - i - 1 > 100 || full - i - 1 == 0) return 0;
    return i;
}

static int write_header(FILE *out, const char *path, const struct stat *st, char typeflag, const char *linktarget){
    unsigned char h[512]; memset(h, 0, sizeof h);
    const char *base = path;
    size_t plen = strlen(path);
    if(plen > 100 && hdr_format != BASHOS_PAX_FMT_DEFAULT){
        /* GNU: the name's first 100 bytes, after a ././@LongLink record;
           v7 names were checked by the caller. */
        plen = 100;
    } else if(plen > 100){
        size_t pl = ustar_split(path);
        if(pl){
            memcpy(h+345, path, pl);
            base = path + pl + 1;
        } else {
            builtin_error("%s: name too long for ustar (no split point fitting 100/155)", path); return -1;
        }
    }
    size_t blen = strlen(base);
    memcpy(h, base, blen > 100 ? 100 : blen);
    /* oldgnu: GNU tar ends the name field with a NUL (tar_name_copy_str). */
    if(hdr_format == BASHOS_PAX_FMT_OLDGNU) h[99] = 0;
    int v7 = hdr_format == BASHOS_PAX_FMT_V7, gnu = hdr_format == BASHOS_PAX_FMT_GNU || hdr_format == BASHOS_PAX_FMT_OLDGNU;

    unsigned long long body_size = (typeflag=='0' || typeflag=='x' || typeflag=='g' || typeflag=='L' || typeflag=='K' || typeflag=='D' || typeflag=='S') ? (unsigned long long)st->st_size : 0ULL;
    put_octal((char*)h+100, 8, (unsigned long long)(st->st_mode & 07777));
    /* GNU format stores an id over 7 octal digits in base-256, as GNU tar
       does; the others clamp it after a pax uid=/gid= record. */
    int zero = hdr_posix && hdr_format == BASHOS_PAX_FMT_DEFAULT;
    if(gnu && (unsigned long long)st->st_uid > 07777777ULL) put_base256(h+108, 8, (unsigned long long)st->st_uid);
    else put_octal((char*)h+108, 8, zero && (unsigned long long)st->st_uid > 07777777ULL ? 0ULL : (unsigned long long)st->st_uid);
    if(gnu && (unsigned long long)st->st_gid > 07777777ULL) put_base256(h+116, 8, (unsigned long long)st->st_gid);
    else put_octal((char*)h+116, 8, zero && (unsigned long long)st->st_gid > 07777777ULL ? 0ULL : (unsigned long long)st->st_gid);
    if(gnu){
        put_gnu_number(h+124, 12, (long long)body_size);
        put_gnu_number(h+136, 12, (long long)st->st_mtime);
    } else {
    put_octal((char*)h+124, 12, zero && body_size > 077777777777ULL ? 0ULL : body_size);
    put_octal((char*)h+136, 12, zero && (st->st_mtime < 0 || (unsigned long long)st->st_mtime > 077777777777ULL) ? 0ULL : (unsigned long long)st->st_mtime);
    }
    memset(h+148, ' ', 8);
    h[156] = v7 && typeflag == '0' ? '\0' : typeflag;   /* v7: regular files have no type */
    if(linktarget && (typeflag=='2' || typeflag=='1')){
        size_t llen = strlen(linktarget);
        if(llen > 100 && gnu) llen = 100;     /* after a ././@LongLink 'K' record */
        if(llen > 100){ builtin_error("%s: link target too long for ustar (>100)", path); return -1; }
        memcpy(h+157, linktarget, llen);
    }
    if(typeflag == '3' || typeflag == '4'){
        unsigned long long maj = major(st->st_rdev), min = minor(st->st_rdev);
        if(maj > 07777777ULL || min > 07777777ULL){
            builtin_error("%s: device number too large for ustar", path); return -1;
        }
        put_octal((char *)h+329, 8, maj); put_octal((char *)h+337, 8, min);
    }
    if(gnu) memcpy(h+257, "ustar  ", 8);        /* GNU magic and version */
    else if(!v7){ memcpy(h+257, "ustar", 6); memcpy(h+263, "00", 2); }
    if(gnu && hdr_incremental && typeflag != 'L' && typeflag != 'K'){
        put_gnu_number(h+345, 12, (long long)st->st_atime);
        put_gnu_number(h+357, 12, (long long)st->st_ctime);
    }
    if(gnu && typeflag == 'S' && hdr_sparse){
        put_sparse_entries(h+386, 4, hdr_sparse, 0);
        h[482] = hdr_sparse->n > 4;
        put_gnu_number(h+483, 12, (long long)hdr_sparse_size);
    }
    if(typeflag != 'x' && typeflag != 'g' && !v7){
        if(hdr_uname) memcpy(h+265, hdr_uname, strnlen(hdr_uname, 31));
        if(hdr_gname) memcpy(h+297, hdr_gname, strnlen(hdr_gname, 31));
    }
    unsigned sum = 0; for(int i=0;i<512;i++) sum += h[i];
    snprintf((char*)h+148, 8, "%06o", sum); h[154]='\0'; h[155]=' ';
    return fwrite(h, 1, 512, out) == 512 ? 0 : -1;
}

static int append_bytes(char **buf, size_t *len, size_t *cap, const char *s, size_t n){
    if(*len + n + 1 > *cap){
        size_t nc = *cap ? *cap * 2 : 128;
        while(nc < *len + n + 1) nc *= 2;
        char *p = realloc(*buf, nc);
        if(!p) return -1;
        *buf = p; *cap = nc;
    }
    memcpy(*buf + *len, s, n);
    *len += n; (*buf)[*len] = 0;
    return 0;
}

static int append_pax_record_n(char **buf, size_t *len, size_t *cap, const char *key, const char *val, size_t vlen){
    size_t kvlen = strlen(key) + 1 + vlen + 1;
    char tmp[64];
    int digits = 1, reclen;
    do {
        reclen = digits + 1 + (int)kvlen;
        snprintf(tmp, sizeof tmp, "%d", reclen);
        digits = (int)strlen(tmp);
    } while(reclen != digits + 1 + (int)kvlen);
    if(append_bytes(buf, len, cap, tmp, strlen(tmp)) < 0) return -1;
    if(append_bytes(buf, len, cap, " ", 1) < 0) return -1;
    if(append_bytes(buf, len, cap, key, strlen(key)) < 0) return -1;
    if(append_bytes(buf, len, cap, "=", 1) < 0) return -1;
    if(append_bytes(buf, len, cap, val, vlen) < 0) return -1;
    return append_bytes(buf, len, cap, "\n", 1);
}

static int append_pax_record(char **buf, size_t *len, size_t *cap, const char *key, const char *val){
    return append_pax_record_n(buf, len, cap, key, val, strlen(val));
}

/* The keywords of KIND as records, the first one given at the end. */
static int pax_add_overrides(const struct pax_keyword *r, enum pax_keyword_kind kind, char **buf, size_t *len, size_t *cap){
    int bad = 0;
    for(; r && !bad; r = r->next)
        if(r->kind == kind) bad = append_pax_record(buf, len, cap, r->key, r->value) < 0;
    return bad ? -1 : 0;
}

/* GNU tar percent-escapes '%' and '=' in the key. The value is raw bytes. */
static int pax_xattr_records(const char *path, int symlink, char **extra, size_t *len, size_t *cap,
                            const struct bashos_pax_write_context *ctx){
    ssize_t n = symlink ? llistxattr(path, NULL, 0) : listxattr(path, NULL, 0);
    if(n == 0 || (n < 0 && errno == ENOTSUP)) return 0;
    char *names = NULL, *value = NULL;
    if(n < 0 || !(names = malloc(n))) goto fail;
    n = symlink ? llistxattr(path, names, n) : listxattr(path, names, n);
    if(n < 0) goto fail;
    for(char *attr = names; attr < names + n; attr += strlen(attr) + 1){
        if(ctx && !xattr_kept(attr, ctx->xattr_include, ctx->nxattr_include, ctx->xattr_exclude, ctx->nxattr_exclude))
            continue;
        char key[sizeof "SCHILY.xattr." + 3 * 255] = "SCHILY.xattr.";
        char *w = key + 13;
        for(const char *s = attr; *s; s++){
            if(*s == '%' || *s == '='){ memcpy(w, *s == '%' ? "%25" : "%3D", 3); w += 3; }
            else *w++ = *s;
        }
        *w = 0;
        ssize_t size = symlink ? lgetxattr(path, attr, NULL, 0) : getxattr(path, attr, NULL, 0);
        if(size < 0) goto fail;
        /* Use a nonzero buffer even for an empty value, so a concurrent
           increase reports ERANGE instead of an unverified new length. */
        size_t room = size ? (size_t)size : 1;
        value = malloc(room);
        if(!value) goto fail;
        size = symlink ? lgetxattr(path, attr, value, room) : getxattr(path, attr, value, room);
        if(size < 0 || append_pax_record_n(extra, len, cap, key, value, size) < 0) goto fail;
        free(value); value = NULL;
    }
    free(names);
    return 0;
fail:
    builtin_error("%s: cannot archive extended attributes: %s", path, strerror(errno));
    free(names); free(value); return -1;
}

static const char *pax_fallback_name(const char *path){
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    return *b && strlen(b) <= 100 ? b : "pax-member";
}

static int ustar_name_ok(const char *path){
    return strlen(path) <= 100 || ustar_split(path);
}

/* tar --format=posix: whether GNU tar gives NAME a path record, for being
   over 100 bytes or not plain ASCII. */
static int posix_path_record(const char *name){
    if(strlen(name) > 100) return 1;
    for(; *name; name++) if((unsigned char)*name >= 0x80) return 1;
    return 0;
}

static int pax_option_malformed(const char *word, size_t n){
    char *copy = strndup(word, n);
    builtin_error("Malformed pax option: %s", bos_q(copy ? copy : ""));
    free(copy);
    return -1;
}

int bashos_pax_keywords(struct bashos_pax_write_context *ctx, const char *spec){
    const char *p = spec;
    for(; *p; p += strcspn(p, ","), p += *p == ','){
        size_t n = strcspn(p, ",");
        if(!n) continue;
        const char *eq = memchr(p, '=', n);
        if(!eq){ builtin_error("Keyword %.*s is unknown or not yet implemented", (int)n, p); return -1; }
        size_t k = eq - p;
        enum pax_keyword_kind kind = PAX_GLOBAL;
        if(k && p[k-1] == ':'){ k--; kind = PAX_LOCAL; }
        else if(!k){ return pax_option_malformed(p, n); }
        if(k == 6 && !memcmp(p, "delete", k)) kind = PAX_DELETE;
        if(memchr(p, '\n', k)){ return pax_option_malformed(p, n); }
        struct pax_keyword *r = malloc(sizeof *r + n + 2);
        if(!r){ builtin_error("out of memory"); return -1; }
        memcpy(r->key, p, k); r->key[k] = 0;
        r->value = r->key + k + 1;
        for(eq++; eq < p + n && isspace((unsigned char)*eq); eq++) ;
        size_t v = n - (eq - p);
        memcpy(r->value, eq, v); r->value[v] = 0;
        /* These keys describe the sparse payload, dumpdirs and volumes. */
        static const char *const reserved[] = {"GNU.sparse.major", "GNU.sparse.minor", "GNU.sparse.name",
            "GNU.sparse.realsize", "GNU.sparse.size", "GNU.sparse.numblocks", "GNU.sparse.map",
            "GNU.sparse.offset", "GNU.sparse.numbytes", "GNU.dumpdir", "GNU.volume.label",
            "GNU.volume.filename", "GNU.volume.size", "GNU.volume.offset", NULL};
        for(size_t i = 0; reserved[i]; i++)
            if(kind == PAX_DELETE ? !fnmatch(r->value, reserved[i], 0) : !strcmp(r->key, reserved[i])){
                if(kind == PAX_DELETE) builtin_error("Pattern %s cannot be used", bos_q(r->value));
                else builtin_error("Keyword %s cannot be overridden", r->key);
                free(r); return -1;
            }
        /* The names and times of the header blocks are options, no records. */
        int global = !strncmp(r->key, "glob", 4);
        const char *own = r->key + (global ? 4 : 0);
        if(kind != PAX_DELETE && !strcmp(own, "exthdr.name")){
            char **slot = global ? &ctx->globexthdr_name : &ctx->exthdr_name;
            free(*slot); *slot = strdup(r->value); free(r);
            if(!*slot){ builtin_error("out of memory"); return -1; }
            continue;
        }
        if(kind != PAX_DELETE && !strcmp(own, "exthdr.mtime")){
            char *end; errno = 0;
            unsigned long long when = strtoull(r->value, &end, 10);
            if(!isdigit((unsigned char)*r->value) || *end || errno || when > LLONG_MAX){
                builtin_error("Time stamp is out of allowed range"); ctx->failed_option = 1;
            } else if(global){ ctx->globexthdr_mtime = (time_t)when; ctx->has_globexthdr_mtime = 1; }
            else { ctx->exthdr_mtime = (time_t)when; ctx->has_exthdr_mtime = 1; }
            free(r); continue;
        }
        r->kind = kind; r->next = ctx->keywords; ctx->keywords = r;
    }
    return 0;
}

/* Filter only the record key. Extended-attribute values can contain NULs
   and newlines, so walk by the generated record lengths. */
static void filter_pax_records(const struct pax_keyword *rules, char *body, size_t *len){
    size_t kept = 0;
    for(size_t pos = 0; pos < *len; ){
        char *space;
        size_t n = strtoull(body + pos, &space, 10);
        char *key = space + 1, *eq = memchr(key, '=', n - (key - (body + pos)));
        *eq = 0;
        int hidden = pax_rule_hides(rules, key);
        *eq = '=';
        if(!hidden){ memmove(body + kept, body + pos, n); kept += n; }
        pos += n;
    }
    *len = kept;
}

/* GNU tar's header name template: %d the member's directory, %f its base
   name, %p the process id, %n the global header's number, %% a '%'.
   A directory's trailing '/' is not part of either ("d/" is ./d). */
static void pax_header_name(char *out, size_t size, const char *fmt, const char *full, unsigned long long seq){
    char name[4096];
    snprintf(name, sizeof name, "%s", full);
    size_t nl = strlen(name);
    while(nl > 1 && name[nl-1] == '/') name[--nl] = '\0';
    const char *slash = strrchr(name, '/');
    size_t o = 0;
    for(const char *p = fmt; *p && o + 1 < size; p++){
        char buf[32]; const char *add = NULL; size_t alen = 0;
        if(*p == '%' && p[1]){
            switch(*++p){
            case 'd': if(slash){ add = name; alen = (size_t)(slash - name); } else { add = "."; alen = 1; } break;
            case 'f': add = slash ? slash + 1 : name; alen = strlen(add); break;
            case 'p': snprintf(buf, sizeof buf, "%ld", (long)getpid()); add = buf; alen = strlen(buf); break;
            case 'n': snprintf(buf, sizeof buf, "%llu", seq); add = buf; alen = strlen(buf); break;
            case '%': add = "%"; alen = 1; break;
            default: buf[0] = '%'; buf[1] = *p; add = buf; alen = 2; break;
            }
        } else { add = p; alen = 1; }
        if(alen > size - 1 - o) alen = size - 1 - o;
        memcpy(out + o, add, alen); o += alen;
    }
    out[o] = 0;
}

/* tar: the name the member being written was found under (its file name,
   before --transform or the removal of a leading '/'), which GNU tar's
   extended header names are built from; NULL outside tar. */
static const char *hdr_orig;
static size_t unsafe_prefix_len(const char *name, int *dotdot);

/* GNU tar's extended header name (xheader_format_name) for a member found
   as ORIG: %d is ORIG's directory (dir_name), made safe as a member name
   is unless ABSOLUTE (-P); %f is its last component, trailing slashes and
   all; %p, %n and %% as above. Trailing slashes of the result go. */
static void gnu_xhdr_name(char *out, size_t size, const char *fmt, const char *orig, int absolute, unsigned long long seq){
    /* last_component: after the last run of slashes followed by a byte. */
    const char *base = orig;
    int was_slash = 0;
    while(*base == '/') base++;
    for(const char *q = base; *q; q++){
        if(*q == '/') was_slash = 1;
        else if(was_slash){ base = q; was_slash = 0; }
    }
    /* dir_len: up to BASE, less the slashes before it, but a leading
       '/' stays. */
    size_t root = orig[0] == '/', dl = (size_t)(base - orig);
    while(dl > root && orig[dl-1] == '/') dl--;
    char dir[4096];
    if(!dl) snprintf(dir, sizeof dir, ".");
    else snprintf(dir, sizeof dir, "%.*s", dl > sizeof dir - 1 ? (int)(sizeof dir - 1) : (int)dl, orig);
    const char *d = dir;
    if(!absolute){
        int dotdot;
        d = dir + unsafe_prefix_len(dir, &dotdot);
        if(!*d) d = ".";
    }
    size_t o = 0;
    for(const char *p = fmt; *p && o + 1 < size; p++){
        char buf[32]; const char *add; size_t alen;
        if(*p == '%' && p[1]){
            switch(*++p){
            case 'd': add = d; alen = strlen(d); break;
            case 'f': add = base; alen = strlen(base); break;
            case 'p': snprintf(buf, sizeof buf, "%ld", (long)getpid()); add = buf; alen = strlen(buf); break;
            case 'n': snprintf(buf, sizeof buf, "%llu", seq); add = buf; alen = strlen(buf); break;
            case '%': add = "%"; alen = 1; break;
            default: buf[0] = '%'; buf[1] = *p; add = buf; alen = 2; break;
            }
        } else { add = p; alen = 1; }
        if(alen > size - 1 - o) alen = size - 1 - o;
        memcpy(out + o, add, alen); o += alen;
    }
    while(o > 0 && out[o-1] == '/') o--;
    out[o] = 0;
}

static int write_keyword_header(struct bashos_pax_write_context *ctx, FILE *out, const char *name,
                                const struct stat *st, char type, const char *body, size_t len){
    if(!len) return 0;
    struct stat xst = *st;
    xst.st_mode = 0644;
    xst.st_size = (off_t)len;
    xst.st_uid = 0; xst.st_gid = 0;           /* the header record itself must fit ustar */
    if(ctx && type == 'g' && ctx->tar_words) xst.st_mtime = time(NULL);
    if(ctx && type == 'g' && ctx->has_globexthdr_mtime) xst.st_mtime = ctx->globexthdr_mtime;
    if(ctx && type != 'g' && ctx->has_exthdr_mtime) xst.st_mtime = ctx->exthdr_mtime;
    char xname[256], global_name[PATH_MAX];
    const char *fmt = !ctx ? NULL : type == 'g' ? ctx->globexthdr_name : ctx->exthdr_name;
    /* tar: GNU tar's default name for a member's extended header. */
    if(!fmt && ctx && ctx->tar_words && type != 'g') fmt = "%d/PaxHeaders/%f";
    /* ... and for a global one. */
    if(!fmt && ctx && ctx->tar_words){
        const char *tmp = getenv("TMPDIR");
        snprintf(global_name, sizeof global_name, "%s/GlobalHead.%%n", tmp && *tmp ? tmp : "/tmp");
        fmt = global_name;
    }
    if(fmt && type != 'g' && ctx->tar_words && hdr_orig)
        gnu_xhdr_name(xname, sizeof xname, fmt, hdr_orig, !ctx->strip_slash, ctx->global_seq);
    else if(fmt) pax_header_name(xname, sizeof xname, fmt, name, type == 'g' ? ++ctx->global_seq : ctx->global_seq);
    else snprintf(xname, sizeof xname, type == 'g' ? "GlobalHead/%.88s" : "PaxHeaders/%.88s", pax_fallback_name(name));
    /* GNU cuts the name to the header's 100 bytes. */
    if(strlen(xname) > 100) xname[100] = 0;
    const char *saved_u = hdr_uname, *saved_g = hdr_gname;
    hdr_uname = hdr_gname = NULL;
    int bad = write_header(out, xname, &xst, type, NULL) < 0;
    hdr_uname = saved_u; hdr_gname = saved_g;
    if(bad || fwrite(body, 1, len, out) != len) return -1;
    long pad = (512 - ((long)len % 512)) % 512;
    for(long i = 0; i < pad; i++) fputc(0, out);
    return ferror(out) ? -1 : 0;
}

/* Emit a PAX extended header ('x') for the records the ustar header cannot
   hold, in GNU tar's order: the link target when given, the path when
   want_path, uid, gid, size and mtime as flagged in numext, the first
   TIMES_LEN bytes of EXTRA (time records), uname and gname as flagged,
   then the rest of EXTRA (records already formatted: sparse, ACL and
   xattr keys). name is the member's path, used to name the header. */
static int write_pax_ext_n(struct bashos_pax_write_context *ctx, FILE *out, const char *name, int want_path, const char *linktarget, const struct stat *st, int numext,
                           const char *extra, size_t extra_len, size_t times_len){
    char *body = NULL; size_t len = 0, cap = 0; char num[32];
    if(!extra || times_len > extra_len) times_len = 0;
    if(linktarget && append_pax_record(&body, &len, &cap, "linkpath", linktarget) < 0){ free(body); return -1; }
    if(want_path && append_pax_record(&body, &len, &cap, "path", name) < 0){ free(body); return -1; }
    if(numext & PAX_EXT_UID){ snprintf(num, sizeof num, "%llu", (unsigned long long)st->st_uid); if(append_pax_record(&body, &len, &cap, "uid", num) < 0){ free(body); return -1; } }
    if(numext & PAX_EXT_GID){ snprintf(num, sizeof num, "%llu", (unsigned long long)st->st_gid); if(append_pax_record(&body, &len, &cap, "gid", num) < 0){ free(body); return -1; } }
    if(numext & PAX_EXT_SIZE){ snprintf(num, sizeof num, "%llu", (unsigned long long)st->st_size); if(append_pax_record(&body, &len, &cap, "size", num) < 0){ free(body); return -1; } }
    if(numext & PAX_EXT_MTIME){ snprintf(num, sizeof num, "%lld", (long long)st->st_mtime); if(append_pax_record(&body, &len, &cap, "mtime", num) < 0){ free(body); return -1; } }
    if(times_len && append_bytes(&body, &len, &cap, extra, times_len) < 0){ free(body); return -1; }
    if((numext & PAX_EXT_UNAME) && append_pax_record(&body, &len, &cap, "uname", hdr_uname) < 0){ free(body); return -1; }
    if((numext & PAX_EXT_GNAME) && append_pax_record(&body, &len, &cap, "gname", hdr_gname) < 0){ free(body); return -1; }
    if(extra && extra_len > times_len && append_bytes(&body, &len, &cap, extra + times_len, extra_len - times_len) < 0){ free(body); return -1; }
    int bad = 0;
    if(ctx && ctx->keywords){
        filter_pax_records(ctx->keywords, body, &len);
        int own = len > 0;   /* with nothing else to say tar writes no header for KEY:=VALUE */
        char *global = NULL; size_t gl = 0, gc = 0;
        for(const struct pax_keyword *r = ctx->keywords; r && !bad; r = r->next){
            if(r->kind == PAX_LOCAL && (own || !ctx->tar_words))
                bad = append_pax_record(&body, &len, &cap, r->key, r->value) < 0;
            else if(r->kind == PAX_GLOBAL && !ctx->global_written)
                bad = append_pax_record(&global, &gl, &gc, r->key, r->value) < 0;
        }
        if(!bad && gl){
            if(ctx->tar_words) bad = pax_add_overrides(ctx->keywords, PAX_LOCAL, &global, &gl, &gc) < 0;
            if(!bad) bad = write_keyword_header(ctx, out, name, st, 'g', global, gl) < 0;
        }
        free(global);
        ctx->global_written = 1;
    }
    if(!bad) bad = write_keyword_header(ctx, out, name, st, 'x', body, len) < 0;
    free(body);
    return bad ? -1 : 0;
}

int bashos_pax_write_label(FILE *out, const char *label, struct bashos_pax_write_context *ctx){
    struct stat st = {0};
    st.st_mtime = time(NULL);
    if(ctx->format == BASHOS_PAX_FMT_DEFAULT){
        /* posix: a record in a global header, with those of --pax-option */
        char *body = NULL; size_t len = 0, cap = 0;
        int bad = append_pax_record(&body, &len, &cap, "GNU.volume.label", label) < 0;
        for(const struct pax_keyword *r = ctx->keywords; r && !bad; r = r->next)
            if(r->kind == PAX_GLOBAL) bad = append_pax_record(&body, &len, &cap, r->key, r->value) < 0;
        if(!bad) bad = write_keyword_header(ctx, out, "", &st, 'g', body, len) < 0;
        free(body);
        ctx->global_written = 1;
        return bad ? -1 : 0;
    }
    /* gnu: a header of type V that holds the name, the time and nothing else */
    unsigned char h[512] = {0};
    unsigned sum = 0;
    snprintf((char *)h, 100, "%s", label);
    snprintf((char *)h + 136, 12, "%011llo", (unsigned long long)st.st_mtime);
    h[156] = 'V';
    memset(h + 148, ' ', 8);
    for(size_t i = 0; i < sizeof h; i++) sum += h[i];
    snprintf((char *)h + 148, 8, "%06o", sum);
    return fwrite(h, 1, sizeof h, out) == sizeof h ? 0 : -1;
}

/* GNU format: a ././@LongLink record (type L for a name, K for a link
   target) holding the whole NUL-terminated value, before the header that
   holds its first 100 bytes. As GNU tar, its owner names are those of
   uid and gid 0 here ("" for none), or empty with --numeric-owner. */
static int write_gnu_long(FILE *out, char type, const char *value, int numeric){
    struct stat lst = {0};
    size_t len = strlen(value) + 1;
    lst.st_mode = 0644; lst.st_size = (off_t)len;
    char u0[33] = "", g0[33] = "";
    if(!numeric){
        struct passwd *pw = getpwuid(0);
        if(pw && pw->pw_name) snprintf(u0, sizeof u0, "%s", pw->pw_name);
        struct group *gr = getgrgid(0);
        if(gr && gr->gr_name) snprintf(g0, sizeof g0, "%s", gr->gr_name);
    }
    const char *saved_u = hdr_uname, *saved_g = hdr_gname;
    hdr_uname = u0; hdr_gname = g0;
    int bad = write_header(out, "././@LongLink", &lst, type, NULL) < 0;
    hdr_uname = saved_u; hdr_gname = saved_g;
    if(bad || fwrite(value, 1, len, out) != len) return -1;
    for(size_t i = len; i % 512; i++) fputc(0, out);
    return 0;
}

/* path_join3 is defined later; forward-declare it for the directory recursion
   in write_member below. */
static int path_join3(char *out, size_t outsz, const char *a, const char *b);

/* Parse an explicit archive timestamp without changing any input file. */
int bashos_pax_set_mtime(struct bashos_pax_write_context *ctx, const char *seconds){
    if(*seconds == '.' || *seconds == '/'){
        struct stat st;
        if(stat(seconds, &st) < 0){ builtin_error("%s: %s", seconds, strerror(errno)); return -1; }
        ctx->mtime = st.st_mtim.tv_sec;
        ctx->mtime_nsec = st.st_mtim.tv_nsec;
        ctx->override_mtime = 1;
        return 0;
    }
    const char *digits = seconds + (*seconds == '-' || *seconds == '+');
    char *end;
    if(*digits < '0' || *digits > '9') return -1;
    errno = 0;
    long long value = strtoll(seconds, &end, 10);
    if(errno) return -1;
    long nsec = 0;
    if(*end == '.'){
        if(*++end < '0' || *end > '9') return -1;
        long scale = 100000000;
        int remainder = 0;
        while(*end >= '0' && *end <= '9'){
            nsec += (*end - '0') * scale;
            if(!scale && *end != '0') remainder = 1;
            scale /= 10; end++;
        }
        if(*seconds == '-' && (nsec || remainder)){
            if(value == LLONG_MIN) return -1;
            value--;
            nsec = 1000000000L - nsec - remainder;
        }
    }
    if(*end || (long long)(time_t)value != value) return -1;
    ctx->mtime = (time_t)value;
    ctx->mtime_nsec = nsec;
    ctx->override_mtime = 1;
    return 0;
}

struct bashos_pax_hardlink {
    dev_t device;
    ino_t inode;
    char *path;
    nlink_t links, stored;                 /* tar -l: how many there are, and in the archive */
    unsigned long long order;
    struct bashos_pax_hardlink *next;
};

struct pax_exclude_rule {
    struct pax_exclude_rule *next;
    int kind;          /* BASHOS_PAX_IGNORE*, BASHOS_PAX_TAG_* */
    unsigned group;    /* patterns: the ignore file they come from */
    int include;       /* a "!" pattern: not excluded after all */
    int literal, tree; /* no special characters; also all below the name */
    regex_t *re;       /* a regular expression, or NULL for a glob */
    char text[];
};

static struct pax_exclude_rule *push_rule(struct pax_exclude_rule **list, const char *text, int kind){
    struct pax_exclude_rule *r = calloc(1, sizeof *r + strlen(text) + 1);
    if(!r){ builtin_error("out of memory"); return NULL; }
    strcpy(r->text, text); r->kind = kind; r->next = *list; *list = r;
    return r;
}

int bashos_pax_add_rule_file(struct bashos_pax_write_context *ctx, const char *file, int kind){
    return push_rule(&ctx->rule_files, file, kind) ? 0 : -1;
}

void bashos_pax_leave_dir(struct bashos_pax_write_context *ctx, struct pax_exclude_rule *previous){
    while(ctx->local_patterns != previous){
        struct pax_exclude_rule *r = ctx->local_patterns;
        ctx->local_patterns = r->next;
        if(r->re){ regfree(r->re); free(r->re); }
        free(r);
    }
}

/* One line P of an ignore file of the given KIND. REGEX is the state that
   .hgignore's "syntax:" lines change. Returns -1 when out of memory. */
static int pax_ignore_line(struct bashos_pax_write_context *ctx, char *p, int kind, int *regex){
    size_t n = strlen(p);
    int include = 0, is_regex = 0, tree = 0;
    if(kind == BASHOS_PAX_IGNORE_CVS){
        /* Words, with no quoting and no comments. */
        for(char *save = NULL, *w = strtok_r(p, " \t\r\f\v", &save); w; w = strtok_r(NULL, " \t\r\f\v", &save)){
            struct pax_exclude_rule *r = push_rule(&ctx->local_patterns, w, 0);
            if(!r) return -1;
            r->group = ctx->rule_groups;
        }
        return 0;
    }
    while(n && isspace((unsigned char)p[n-1])) p[--n] = 0;
    while(isspace((unsigned char)*p)) p++, n--;
    if(*p == '#') return 0;
    if(kind == BASHOS_PAX_IGNORE_BZR){
        if(*p == '!'){ if(p[1] == '!') p += 2; else { p++; include = 1; } }
        if(!strncmp(p, "RE:", 3)){ p += 3; is_regex = 1; }
    } else if(kind == BASHOS_PAX_IGNORE_HG){
        if(!strncmp(p, "syntax:", 7)){
            p += 7;
            while(isspace((unsigned char)*p)) p++;
            if(!strcmp(p, "regexp")) *regex = 1;
            else if(!strcmp(p, "glob")) *regex = 0;
            return 0;
        }
        is_regex = *regex;
        n = strlen(p);
        if(n && p[n-1] == '/'){ p[--n] = 0; tree = 1; }
    }
    if(!*p) return 0;
    struct pax_exclude_rule *r = push_rule(&ctx->local_patterns, p, 0);
    if(!r) return -1;
    r->group = ctx->rule_groups; r->include = include; r->tree = tree;
    /* As in GNU tar an expression counts as one only with one of these
       characters; it, and one that does not compile, is taken literally. */
    if(is_regex){
        size_t i = 0;
        while(p[i] && !strchr(".{}()?*[", p[i])) i += p[i] == '\\' && p[i+1] ? 2 : 1;
        r->literal = 1;
        if(p[i] && (r->re = malloc(sizeof *r->re))){
            if(regcomp(r->re, p, REG_EXTENDED|REG_NOSUB)){ free(r->re); r->re = NULL; }
            else r->literal = 0;
        }
    }
    return 0;
}

static int pax_rule_matches(const struct pax_exclude_rule *r, const char *name){
    if(r->re) return regexec(r->re, name, 0, NULL, 0) == 0;
    if(r->literal){
        size_t n = strlen(r->text);
        return !strncmp(r->text, name, n) && (!name[n] || (r->tree && name[n] == '/'));
    }
    return fnmatch(r->text, name, FNM_PATHNAME | (r->tree ? FNM_LEADING_DIR : 0)) == 0;
}

/* Whether an ignore file leaves NAME out. Each file decides by the last of
   its patterns that matches; when none does, one that begins with a "!"
   pattern leaves the name out, as in GNU tar. */
static int pax_ignored(const struct pax_exclude_rule *r, const char *name){
    while(r){
        unsigned group = r->group;
        int out = -1, last = 0;
        for(; r && r->group == group; r = r->next){
            last = r->include;
            if(out < 0 && pax_rule_matches(r, name)) out = !r->include;
        }
        if(out < 0 ? last : out) return 1;
    }
    return 0;
}

/* Inherit patterns down this directory's branch. Each pattern applies
   to an entry's path as given and to its last component. Other branches retain their own rules.
   Returns -1 on an error; one with ctx->fatal set ends the archive. */
int bashos_pax_enter_dir(struct bashos_pax_write_context *ctx, int dirfd){
    int rc = 0;
    for(struct pax_exclude_rule *r = ctx->rule_files; r; r = r->next){
        if(r->kind >= BASHOS_PAX_TAG_ALL || !*r->text) continue;
        int fd = openat(dirfd, r->text, O_RDONLY|O_NONBLOCK|O_CLOEXEC);
        if(fd < 0 && errno == ENOENT) continue;
        struct stat st;
        if(fd < 0){ builtin_error("%s: Cannot open: %s", r->text, strerror(errno)); rc = -1; continue; }
        if(fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)){
            builtin_error("%s: %s", r->text, S_ISDIR(st.st_mode) ? strerror(EISDIR) : "cannot read ignore file");
            close(fd); ctx->fatal = 1; return -1;
        }
        FILE *f = fdopen(fd, "r");
        if(!f){ close(fd); builtin_error("%s: %s", r->text, strerror(errno)); ctx->fatal = 1; return -1; }
        char *line = NULL; size_t cap = 0; ssize_t n; int regex = 1;
        ctx->rule_groups++;
        while(!ctx->fatal && (n = getline(&line, &cap, f)) >= 0){
            if(n && line[n-1] == '\n') line[--n] = 0;
            if(pax_ignore_line(ctx, line, r->kind, &regex) < 0) ctx->fatal = 1;
        }
        if(ferror(f)){ builtin_error("%s: read error", r->text); ctx->fatal = 1; }
        free(line); fclose(f);
        if(ctx->fatal) return -1;
    }
    return rc;
}

/* A member to remove: PATH from directory DIR of stored_dirs; what it was
   when it was stored (ST; FOLLOW: through a symlink). */
struct bashos_pax_stored { char *path; size_t dir; dev_t dev; ino_t ino; mode_t mode; off_t size; struct timespec mtime; int follow; };

struct pax_owner_map {
    uid_t from, to;
    char name[33];
    struct pax_owner_map *next;
};

void bashos_pax_write_clear(struct bashos_pax_write_context *ctx){
    bashos_pax_leave_dir(ctx, NULL);
    while(ctx->keywords){
        struct pax_keyword *r = ctx->keywords;
        ctx->keywords = r->next; free(r);
    }
    free(ctx->exthdr_name); free(ctx->globexthdr_name);
    free((void *)ctx->mode_changes); ctx->mode_changes = NULL;
    ctx->exthdr_name = ctx->globexthdr_name = NULL;
    while(ctx->owner_map){
        struct pax_owner_map *entry = ctx->owner_map;
        ctx->owner_map = entry->next; free(entry);
    }
    while(ctx->group_map){
        struct pax_owner_map *entry = ctx->group_map;
        ctx->group_map = entry->next; free(entry);
    }
    while(ctx->rule_files){
        struct pax_exclude_rule *r = ctx->rule_files;
        ctx->rule_files = r->next; free(r);
    }
    for(size_t i = 0; ctx->links && i < PAX_LINK_BUCKETS; i++)
        while(ctx->links[i]){
            struct bashos_pax_hardlink *next = ctx->links[i]->next;
            free(ctx->links[i]->path); free(ctx->links[i]); ctx->links[i] = next;
        }
    free(ctx->links); ctx->links = NULL;
    for(size_t i = 0; ctx->archived && i < PAX_LINK_BUCKETS; i++){
        while(ctx->archived[i]){
            struct bashos_pax_archived *next = ctx->archived[i]->next;
            free(ctx->archived[i]); ctx->archived[i] = next;
        }
    }
    free(ctx->archived); ctx->archived = NULL;
    for(size_t i = 0; i < ctx->nstored; i++) free(ctx->stored[i].path);
    free(ctx->stored); ctx->stored = NULL; ctx->nstored = ctx->cstored = 0;
    for(size_t i = 0; i < ctx->nstored_dirs; i++) close(ctx->stored_dirs[i]);
    free(ctx->stored_dirs); ctx->stored_dirs = NULL; ctx->nstored_dirs = 0;
    free(ctx->dotdot_seen); ctx->dotdot_seen = NULL; ctx->dotdot_len = 0;
}

static int pax_store_note(struct bashos_pax_write_context *ctx, const char *path, const struct stat *st, int follow){
    if(ctx->cwd_moved || !ctx->nstored_dirs){
        int *v = realloc(ctx->stored_dirs, (ctx->nstored_dirs + 1) * sizeof *v);
        if(!v){ builtin_error("out of memory"); return -1; }
        ctx->stored_dirs = v;
        int fd = open(".", O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if(fd < 0){ builtin_error(".: Cannot open: %s", strerror(errno)); return -1; }
        v[ctx->nstored_dirs++] = fd; ctx->cwd_moved = 0;
    }
    if(ctx->nstored == ctx->cstored){
        size_t c = ctx->cstored ? ctx->cstored * 2 : 64;
        struct bashos_pax_stored *v = realloc(ctx->stored, c * sizeof *v);
        if(!v){ builtin_error("out of memory"); return -1; }
        ctx->stored = v; ctx->cstored = c;
    }
    char *copy = strdup(path);
    if(!copy){ builtin_error("out of memory"); return -1; }
    ctx->stored[ctx->nstored++] = (struct bashos_pax_stored){ copy, ctx->nstored_dirs - 1, st->st_dev, st->st_ino,
        st->st_mode, st->st_size, st->st_mtim, follow };
    return 0;
}

/* Files first, then the directories, those below before the ones above. A
   file that was replaced or changed after it was stored stays. */
int bashos_pax_remove_stored(struct bashos_pax_write_context *ctx){
    int rc = 0;
    for(int dirs = 0; dirs < 2; dirs++) for(size_t i = 0; i < ctx->nstored; i++){
        struct bashos_pax_stored *e = &ctx->stored[i];
        struct stat st;
        if((S_ISDIR(e->mode) ? 1 : 0) != dirs) continue;
        int at = ctx->stored_dirs[e->dir];
        size_t n = strlen(e->path);
        while(dirs && n > 2 && !strcmp(e->path + n - 2, "/.")){ n -= 2; while(n > 1 && e->path[n-1] == '/') n--; e->path[n] = 0; }
        if(fstatat(at, e->path, &st, e->follow ? 0 : AT_SYMLINK_NOFOLLOW) < 0){
            if(errno == ENOENT) continue;           /* stored twice, say */
        } else if(st.st_dev != e->dev || st.st_ino != e->ino || (S_ISREG(e->mode) &&
                  (st.st_size != e->size || st.st_mtim.tv_sec != e->mtime.tv_sec || st.st_mtim.tv_nsec != e->mtime.tv_nsec))){
            builtin_error("%s: file changed after it was stored; not removed", bashos_pax_tar_name(e->path, ctx->quoting));
            rc = -1; continue;
        }
        if(unlinkat(at, e->path, dirs ? AT_REMOVEDIR : 0) < 0 && errno != ENOENT){
            builtin_error("%s: Cannot %s: %s", bashos_pax_tar_name(e->path, ctx->quoting), dirs ? "rmdir" : "unlink", strerror(errno));
            rc = -1;
        }
    }
    return rc;
}

static size_t hardlink_bucket(const struct stat *st){
    return (size_t)(((unsigned long long)st->st_ino ^ ((unsigned long long)st->st_dev << 5)) % PAX_LINK_BUCKETS);
}

/* The file ST if it is in the archive already. */
static const struct bashos_pax_hardlink *stored_hardlink(const struct bashos_pax_write_context *ctx, const struct stat *st){
    const struct bashos_pax_hardlink *entry = ctx->links ? ctx->links[hardlink_bucket(st)] : NULL;
    while(entry && (entry->device != st->st_dev || entry->inode != st->st_ino)) entry = entry->next;
    return entry;
}

/* Can the file ST be met again? tar: with several operands, or when links
   are followed, one with a single name can as well. */
static int may_meet_again(const struct bashos_pax_write_context *ctx, const struct stat *st){
    return !ctx->hard_dereference
           && (st->st_nlink > 1 || (ctx->tar_words && (ctx->many_names || ctx->dereference)));
}

static int remember_hardlink(struct bashos_pax_write_context *ctx, const struct stat *st, const char *path){
    if(!may_meet_again(ctx, st)) return 0;
    if(!ctx->links && !(ctx->links = calloc(PAX_LINK_BUCKETS, sizeof *ctx->links))){
        builtin_error("out of memory tracking hardlinks"); return 1;
    }
    struct bashos_pax_hardlink *entry = malloc(sizeof *entry);
    if(!entry){ builtin_error("out of memory tracking hardlinks"); return 1; }
    entry->path = strdup(path);
    if(!entry->path){ free(entry); builtin_error("out of memory tracking hardlinks"); return 1; }
    entry->device = st->st_dev; entry->inode = st->st_ino;
    entry->links = st->st_nlink; entry->stored = 1; entry->order = ctx->written;
    struct bashos_pax_hardlink **bucket = &ctx->links[hardlink_bucket(st)];
    entry->next = *bucket; *bucket = entry;
    return 0;
}

static int cmp_link_order(const void *a, const void *b){
    const struct bashos_pax_hardlink *x = *(const struct bashos_pax_hardlink *const *)a, *y = *(const struct bashos_pax_hardlink *const *)b;
    return x->order < y->order ? -1 : x->order > y->order;
}

void bashos_pax_missing_links(const struct bashos_pax_write_context *ctx){
    const struct bashos_pax_hardlink **v = NULL;
    size_t n = 0, cap = 0;
    for(size_t b = 0; ctx->links && b < PAX_LINK_BUCKETS; b++)
        for(const struct bashos_pax_hardlink *e = ctx->links[b]; e; e = e->next){
            if(e->stored >= e->links) continue;
            if(n == cap){
                const struct bashos_pax_hardlink **g = realloc(v, (cap = cap ? cap * 2 : 64) * sizeof *v);
                if(!g){ free(v); builtin_error("out of memory"); return; }
                v = g;
            }
            v[n++] = e;
        }
    if(n) qsort(v, n, sizeof *v, cmp_link_order);
    for(size_t i = 0; i < n; i++){
        char *q = tar_quote(v[i]->path, BASHOS_QUOTE_LOCALE);
        builtin_error("Missing links to %s.", q ? q : v[i]->path);
        free(q);
    }
    free(v);
}

/* The --exclude-tag* or --exclude-caches* rule that holds for directory
   PATH, the last one given first, or NULL. */
static const struct pax_exclude_rule *pax_dir_tag(const struct bashos_pax_write_context *ctx, const char *path){
    static const char signature[] = "Signature: 8a477f597d28d172789f06886806bc55";
    for(const struct pax_exclude_rule *r = ctx->rule_files; r; r = r->next){
        char tag[PATH_MAX], buf[sizeof signature - 1];
        if(r->kind < BASHOS_PAX_TAG_ALL || !*r->text || path_join3(tag, sizeof tag, path, r->text) < 0) continue;
        int fd = open(tag, O_RDONLY|O_NONBLOCK|O_CLOEXEC|(ctx->dereference ? 0 : O_NOFOLLOW));
        if(fd < 0) continue;
        int hit = !(r->kind & BASHOS_PAX_TAG_CACHEDIR) ||
                  (read(fd, buf, sizeof buf) == (ssize_t)sizeof buf && !memcmp(buf, signature, sizeof buf));
        close(fd);
        if(hit) return r;
    }
    return NULL;
}

/* GNU tar -v names the directory, with its '/' (not in -g and -G), and
   the tag. */
static void pax_tag_notice(const struct bashos_pax_write_context *ctx, const char *path, const char *tag, const char *what){
    if(!ctx->tar_words || !ctx->verbose_out || ctx->quiet_cachedir) return;
    size_t n = strlen(path);
    char *dir = malloc(n + 2);
    if(!dir) return;
    memcpy(dir, path, n + 1);
    if(!ctx->incremental && n && dir[n-1] != '/') strcpy(dir + n, "/");
    char *qd = tar_quote_colon(dir, ctx->quoting), *qt = tar_quote(tag, ctx->quoting);
    builtin_error("%s: contains a cache directory tag %s; %s not dumped", qd ? qd : dir, qt ? qt : tag, what);
    free(qd); free(qt); free(dir);
}

int bashos_pax_tagged(const struct bashos_pax_write_context *ctx, const char *path, const char **tag){
    const struct pax_exclude_rule *r = pax_dir_tag(ctx, path);
    int kind = r ? r->kind & ~BASHOS_PAX_TAG_CACHEDIR : 0;
    if(kind != BASHOS_PAX_TAG_CONTENTS && kind != BASHOS_PAX_TAG_UNDER) return 0;
    pax_tag_notice(ctx, path, r->text, "contents");
    *tag = r->text;
    return kind;
}

static int member_excluded(const struct bashos_pax_write_context *ctx, const char *path){
    if(ctx->local_patterns){
        const char *name = path, *base = strrchr(path, '/');
        while(name[0] == '.' && name[1] == '/') for(name += 2; *name == '/'; name++) ;
        if(pax_ignored(ctx->local_patterns, name) || (base && pax_ignored(ctx->local_patterns, base + 1))) return 1;
    }
    /* Before the tags: a directory a pattern leaves out gets no notice. */
    if(name_excluded(ctx->excludes, ctx->exclude_anchored, ctx->nexcludes, path, ctx->no_match_slash)) return 1;
    int tags = 0;
    for(struct pax_exclude_rule *r = ctx->rule_files; r && !tags; r = r->next) tags = r->kind >= BASHOS_PAX_TAG_ALL;
    struct stat st;
    if(!tags || (ctx->dereference ? stat : lstat)(path, &st) < 0 || !S_ISDIR(st.st_mode)) return 0;
    const struct pax_exclude_rule *r = pax_dir_tag(ctx, path);
    if(!r || (r->kind & ~BASHOS_PAX_TAG_CACHEDIR) != BASHOS_PAX_TAG_ALL) return 0;
    pax_tag_notice(ctx, path, r->text, "directory");
    return 1;
}

/* -u: whether the archive already has NAME at least as new as MTIME, or
   at all when ANY_TIME. GNU tar's update never appends a directory it has
   already archived, whatever its time; only the entries under it are
   weighed one by one (r99-a6-005). */
static int archived_current(const struct bashos_pax_write_context *ctx, const char *name,
                            struct timespec mtime, int any_time){
    if(!ctx->archived) return 0;
    size_t n = strlen(name);
    while(n > 1 && name[n-1] == '/') n--;
    size_t slot = archive_bucket(name, n);
    for(struct bashos_pax_archived *a = ctx->archived[slot]; a; a = a->next){
        if(a->matched || strncmp(a->name, name, n) || a->name[n]) continue;
        if(any_time) return 1;
        if(a->mtime > mtime.tv_sec ||
           (a->mtime == mtime.tv_sec && (a->nsec < 0 || a->nsec >= mtime.tv_nsec))){
            /* Each archived file satisfies one occurrence of its name
               in tar's list of operands. Plain pax compares every time. */
            if(ctx->stage) a->matched = 1;
            return 1;
        }
    }
    return 0;
}

static int cmp_names(const void *a, const void *b){
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* The name PATH is stored under: --transform rules, then (tar without -P)
   without its leading '/' or anything through a ".." component, as GNU tar
   does ("../out" is "out", "m/a/../b/y" is "b/y"). A ".." prefix is
   reported here; callers report a plain leading '/'. A name with nothing
   left ("/", "m/..") is stored as "./". */
static char *archive_name(const struct bashos_pax_write_context *cctx, const char *path, int scope){
    struct bashos_pax_write_context *ctx = (struct bashos_pax_write_context *)cctx;
    char *t = ctx->xforms ? xform_apply(ctx->xforms, path, scope) : strdup(path);
    if(!t || !ctx->strip_slash) return t;
    int dotdot;
    size_t cut = unsafe_prefix_len(t, &dotdot);
    if(!cut) return t;
    /* tar reports a hard link target's leading '/' here too (GNU's
       "from hard link targets"); a member name's, the caller. */
    if(dotdot || (scope == XF_HARD && ctx->tar_words)) warn_prefix(&ctx->dotdot_seen, &ctx->dotdot_len, t, cut, scope == XF_HARD);
    char *r = strdup(t[cut] ? t + cut : (scope == XF_REG ? "./" : ""));
    free(t);
    return r;
}

static char *owner_name(uid_t uid){
    static uid_t cached = (uid_t)-1; static char name[33];
    if(uid != cached){
        struct passwd *pw = getpwuid(uid);
        snprintf(name, sizeof name, "%s", pw && strlen(pw->pw_name) <= 31 ? pw->pw_name : "");
        cached = uid;
    }
    return name;
}

/* Read one shell-quoted field in place. Blanks and unquoted comments
   delimit fields, with no pathname or variable expansion. */
static char *map_field(char **cursor, int *bad){
    char *p = *cursor + strspn(*cursor, " \t\r\n");
    if(!*p || *p == '#'){ *cursor = p; return NULL; }
    char *field = p, *out = p, quote = 0;
    while(*p && (quote || !strchr(" \t\r\n", *p))){
        char c = *p++;
        if(c == quote) quote = 0;
        else if(!quote && (c == '\'' || c == '"')) quote = c;
        else if(c == '\\' && quote != '\''){
            if(!*p){ *bad = 1; break; }
            *out++ = *p++;
        } else *out++ = c;
    }
    if(quote) *bad = 1;
    *cursor = p + !!*p; *out = 0;
    return field;
}

static int map_uid(const char *s, int numeric, uid_t *id){
    if(*s == '+' || numeric){
        if(*s == '+') s++;
        if(!*s || s[strspn(s, "0123456789")]) return -1;
        char *end;
        errno = 0;
        unsigned long long n = strtoull(s, &end, 10);
        if(errno || *end || (uid_t)n != n) return -1;
        *id = (uid_t)n;
    } else {
        struct passwd *pw = getpwnam(s);
        if(!pw) return -1;
        *id = pw->pw_uid;
    }
    return 0;
}

static char *group_name(gid_t gid);

/* --group-map: a group name or +GID instead of a user. */
static int map_gid(const char *s, int numeric, uid_t *id){
    if(*s == '+' || numeric) return map_uid(s, 1, id);
    struct group *gr = getgrnam(s);
    if(!gr) return -1;
    *id = (uid_t)gr->gr_gid;
    return 0;
}

static int pax_id_map(struct bashos_pax_write_context *ctx, const char *path, int group);

int bashos_pax_owner_map(struct bashos_pax_write_context *ctx, const char *path){
    return pax_id_map(ctx, path, 0);
}

int bashos_pax_group_map(struct bashos_pax_write_context *ctx, const char *path){
    return pax_id_map(ctx, path, 1);
}

static int pax_id_map(struct bashos_pax_write_context *ctx, const char *path, int group){
    FILE *in = fopen(path, "r");
    if(!in){ builtin_error("%s: %s", path, strerror(errno)); return -1; }
    struct pax_owner_map **tail = group ? &ctx->group_map : &ctx->owner_map;
    while(*tail) tail = &(*tail)->next;
    char *line = NULL;
    size_t cap = 0, lineno = 0;
    int bad = 0;
    while(getline(&line, &cap, in) >= 0){
        lineno++;
        char *p = line, *from = map_field(&p, &bad);
        if(!from) continue;
        char *to = map_field(&p, &bad);
        if(!to || map_field(&p, &bad) || bad){ bad = 1; break; }
        char *colon = strchr(to, ':');
        if(colon) *colon++ = 0;
        struct pax_owner_map entry = {0};
        int (*map)(const char *, int, uid_t *) = group ? map_gid : map_uid;
        if(map(from, 0, &entry.from) || map(colon ? colon : to, colon != NULL, &entry.to)){
            bad = 1; break;
        }
        const char *name = colon || *to != '+' ? to : group ? group_name((gid_t)entry.to) : owner_name(entry.to);
        snprintf(entry.name, sizeof entry.name, "%s", name);
        if(!(*tail = malloc(sizeof entry))){ bad = 1; break; }
        **tail = entry; tail = &(*tail)->next;
    }
    if(ferror(in)) bad = 1;
    free(line); fclose(in);
    if(bad) builtin_error("%s:%zu: invalid %s map", path, lineno, group ? "group" : "owner");
    return bad ? -1 : 0;
}

static char *group_name(gid_t gid){
    static gid_t cached = (gid_t)-1; static char name[33];
    if(gid != cached){
        struct group *gr = getgrgid(gid);
        snprintf(name, sizeof name, "%s", gr && strlen(gr->gr_name) <= 31 ? gr->gr_name : "");
        cached = gid;
    }
    return name;
}

/* --acls: the SCHILY.acl.* records for PATH (malloc'd, possibly ""). */
static char *acl_records(const char *path, int is_dir){
    char *out = NULL; size_t len = 0, cap = 0;
    if(append_bytes(&out, &len, &cap, "", 0) < 0) return NULL;
    char *a = acl_text(path, "system.posix_acl_access");
    char *d = is_dir ? acl_text(path, "system.posix_acl_default") : NULL;
    int bad = (a && append_pax_record(&out, &len, &cap, "SCHILY.acl.access", a) < 0) ||
              (d && append_pax_record(&out, &len, &cap, "SCHILY.acl.default", d) < 0);
    free(a); free(d);
    if(bad){ free(out); return NULL; }
    return out;
}

/* PATH for the writer's messages: quoted as GNU tar quotes it, or as it is
   for pax. Good until the next call but three. */
static const char *pax_diag(const struct bashos_pax_write_context *ctx, const char *path){
    return ctx->tar_words ? bashos_pax_tar_name(path, ctx->quoting) : path;
}

const char *bashos_pax_tar_name(const char *path, int quoting){
    static char *shown[4];
    static unsigned at;
    char *q = tar_quote_colon(path, quoting);
    if(!q) return path;
    at = (at + 1) % 4;
    free(shown[at]);
    return shown[at] = q;
}

/* tar: PATH gave LACK bytes fewer than its header promises. The member is
   filled with zeros, so the ones after it can still be read. */
static void pax_shrank(struct bashos_pax_write_context *ctx, const char *path, unsigned long long lack){
    ctx->changed++;
    builtin_error(lack == 1 ? "%s: File shrank by %llu byte; padding with zeros" :
                              "%s: File shrank by %llu bytes; padding with zeros", pax_diag(ctx, path), lack);
}

static int put_zeros(FILE *out, unsigned long long n){
    static const unsigned char zero[4096];
    while(n){
        size_t k = n > sizeof zero ? sizeof zero : (size_t)n;
        if(fwrite(zero, 1, k, out) != k) return 1;
        n -= k;
    }
    return 0;
}

/* tar: the file open as FD has been written to since ST was taken. */
static void pax_note_changed(struct bashos_pax_write_context *ctx, const char *path, int fd, const struct stat *st){
    struct stat now;
    if(!ctx->tar_words || fstat(fd, &now) < 0 ||
       (now.st_ctim.tv_sec == st->st_ctim.tv_sec && now.st_ctim.tv_nsec == st->st_ctim.tv_nsec &&
        now.st_size <= st->st_size)) return;
    ctx->changed++;
    builtin_error("%s: file changed as we read it", pax_diag(ctx, path));
}

/* Write a regular file's bytes [OFF, OFF+LEN) from IN. */
static int copy_range(FILE *in, FILE *out, const char *path, off_t off, unsigned long long len,
                      struct bashos_pax_write_context *ctx){
    unsigned char buf[16384];
    if(fseeko(in, off, SEEK_SET) < 0){ builtin_error("%s: %s", path, strerror(errno)); return 1; }
    while(len){
        size_t want = len > sizeof buf ? sizeof buf : (size_t)len;
        size_t r = fread(buf, 1, want, in);
        if(!r && ctx->tar_words && !ferror(in)){ pax_shrank(ctx, path, len); return put_zeros(out, len); }
        if(!r){ builtin_error("%s: short read", path); return 1; }
        if(fwrite(buf, 1, r, out) != r) return 1;
        len -= r;
    }
    return 0;
}

static int write_member_named(FILE *out, const char *path, const char *arc, struct stat *st,
                              struct bashos_pax_write_context *ctx);

/* The records before a member's header for what the header cannot hold.
   Default format: one pax 'x' header. GNU: ././@LongLink records for a long
   link target (K) and name (L), or, when numbers or extra records need an
   'x' header anyway, everything in that header. v7: none (the caller has
   rejected what v7 cannot hold). */
static int emit_ext(struct bashos_pax_write_context *ctx, FILE *out, int fmt, const char *name, int long_name, const char *link, int long_link,
                    const struct stat *st, int numext, const char *extra, size_t extra_len, size_t times_len){
    int has_extra = extra_len != 0 || (ctx && ctx->keywords);
    if(fmt == BASHOS_PAX_FMT_V7) return 0;
    /* GNU: big numbers go in base-256 in the header itself. */
    if(fmt != BASHOS_PAX_FMT_DEFAULT) numext &= ~(PAX_EXT_UID | PAX_EXT_GID | PAX_EXT_SIZE | PAX_EXT_MTIME);
    /* pax (not --format=ustar, which truncates them as GNU does): an
       owner or group name longer than its 32-byte field. */
    else if(ctx && !ctx->strict_ustar){
        if(hdr_uname && strlen(hdr_uname) > 32) numext |= PAX_EXT_UNAME;
        if(hdr_gname && strlen(hdr_gname) > 32) numext |= PAX_EXT_GNAME;
    }
    if(fmt != BASHOS_PAX_FMT_DEFAULT && !numext && !has_extra){
        int numeric = ctx && ctx->numeric_owner;
        if(long_link && write_gnu_long(out, 'K', link, numeric) < 0) return -1;
        if(long_name && write_gnu_long(out, 'L', name, numeric) < 0) return -1;
        return 0;
    }
    if(!long_name && !long_link && !numext && !has_extra) return 0;
    return write_pax_ext_n(ctx, out, name, long_name, long_link ? link : NULL, st, numext, extra, extra_len, times_len);
}

/* FOLLOW: archive what a symlink points to (pax -L / -H, tar -h). */
static int write_member_any(FILE *out, const char *path, struct bashos_pax_write_context *ctx, int follow);

static int write_member_follow(FILE *out, const char *path, struct bashos_pax_write_context *ctx, int follow){
    return member_excluded(ctx, path) ? 0 : write_member_any(out, path, ctx, follow);
}

/* PATH whatever the exclusion patterns say. */
static int write_member_any(FILE *out, const char *path, struct bashos_pax_write_context *ctx, int follow){
    struct stat st;
    if((follow ? stat : lstat)(path, &st) < 0){
        /* tar --ignore-failed-read: GNU's warning (unless quieted), status 0. */
        if(ctx->tar_words && ctx->ignore_failed_read){
            if(!ctx->quiet_failed_read) builtin_error("%s: Warning: Cannot stat: %s", pax_diag(ctx, path), strerror(errno));
            return 0;
        }
        if(ctx->pax_words) builtin_error("Unable to access %s: %s", path, strerror(errno));
        else builtin_error(ctx->tar_words ? "%s: Cannot stat: %s" : "%s: %s", pax_diag(ctx, path), strerror(errno));
        return 1;
    }
    if(ctx->tar_words && bashos_pax_style && bashos_pax_style->confirm && !bashos_pax_confirm("add", path)) return 0;
    char *arc = archive_name(ctx, path, XF_REG);
    if(!arc){ builtin_error("out of memory"); return 1; }
    const char *name = arc;
    int rc = 0;
    if(!ctx->interactive || pax_confirm_name(&name)){
        char *renamed = name == arc ? NULL : strdup(name);
        if(name != arc && !renamed) rc = 1;
        else {
            size_t first = ctx->nstored;
            unsigned long long written = ctx->written;
            unsigned changed = ctx->changed;
            struct stat seen = st;
            rc = write_member_named(out, path, renamed ? renamed : arc, &st, ctx);
            if(ctx->remove_files && S_ISDIR(seen.st_mode)){
                /* The directory was noted before its entries: it goes after them. */
                if(ctx->nstored > first && ctx->stored[first].ino == seen.st_ino && S_ISDIR(ctx->stored[first].mode)){
                    struct bashos_pax_stored own = ctx->stored[first];
                    memmove(ctx->stored + first, ctx->stored + first + 1, (ctx->nstored - first - 1) * sizeof own);
                    ctx->stored[ctx->nstored-1] = own;
                }
            } else if(ctx->remove_files && !rc && ctx->written != written && ctx->changed == changed)
                rc = pax_store_note(ctx, path, &seen, follow) < 0;
        }
        free(renamed);
    }
    free(arc);
    return rc;
}

static int write_member(FILE *out, const char *path, struct bashos_pax_write_context *ctx){
    return write_member_follow(out, path, ctx, ctx->dereference);
}

static void pax_override_owner(struct stat *st, const struct bashos_pax_write_context *ctx){
    const struct pax_owner_map *mapped = ctx->owner_map;
    while(mapped && mapped->from != st->st_uid) mapped = mapped->next;
    if(mapped) st->st_uid = mapped->to;
    else if(ctx->override_uid) st->st_uid = (uid_t)ctx->uid;
    const struct pax_owner_map *gmapped = ctx->group_map;
    while(gmapped && (gid_t)gmapped->from != st->st_gid) gmapped = gmapped->next;
    if(gmapped) st->st_gid = (gid_t)gmapped->to;
    else if(ctx->override_gid) st->st_gid = (gid_t)ctx->gid;
    /* ustar's uname/gname: the owner's names, as GNU tar and pax store,
       unless -o uname:=/gname:= (tar --owner/--group/--numeric-owner) set them. */
    hdr_uname = ctx->numeric_owner ? "" : mapped ? mapped->name : ctx->set_uname ? ctx->uname : owner_name(st->st_uid);
    hdr_gname = gmapped && !ctx->numeric_owner ? gmapped->name : ctx->set_gname ? ctx->gname : group_name(st->st_gid);
}

static void pax_override_mode(struct stat *st, const struct bashos_pax_write_context *ctx){
    if(ctx->mode_changes)
        st->st_mode = (st->st_mode & S_IFMT) |
            bos_mode_adjust(st->st_mode, S_ISDIR(st->st_mode), ctx->mode_umask, ctx->mode_changes, NULL);
}

static void pax_override_time(struct stat *st, const struct bashos_pax_write_context *ctx){
    if(ctx->override_mtime && (!ctx->clamp_mtime || st->st_mtime > ctx->mtime ||
       (st->st_mtime == ctx->mtime && st->st_mtim.tv_nsec > ctx->mtime_nsec))){
        st->st_mtime = ctx->mtime;
        st->st_mtim.tv_nsec = ctx->mtime_nsec;
    }
}

/* tar -cv: SHOWN in the --quoting-style; -cvv: the long listing line,
   as tar -tv would show the member, but with the file's own time when
   --mtime stores another. */
static void tar_create_verbose(struct bashos_pax_write_context *ctx, const char *path, const char *shown,
                               const struct stat *st, const struct stat *file){
    time_t mtime = file->st_mtime;
    int dir = S_ISDIR(st->st_mode);
    size_t sl = strlen(shown);
    char *named = malloc(sl + 2);
    if(!named){ builtin_error("out of memory"); return; }
    memcpy(named, shown, sl + 1);
    if(dir && sl && shown[sl-1] != '/') strcpy(named + sl, "/");   /* quoted with the name */
    char *qn = tar_quote(named, ctx->quoting);
    if(!qn){ free(named); builtin_error("out of memory"); return; }
    if(bashos_pax_style && bashos_pax_style->block_number){
        /* GNU tar shows a long link target's record as written already. */
        char far[4096];
        ssize_t n = S_ISLNK(st->st_mode) ? readlink(path, far, sizeof far) : 0;
        int gnu = ctx->format == BASHOS_PAX_FMT_GNU || ctx->format == BASHOS_PAX_FMT_OLDGNU;
        tar_block(ctx->verbose_out, tar_block_written() + (gnu && n > 100 ? 1 + (n + 512) / 512 : 0));
    }
    if(ctx->verbose_level < 2){
        fprintf(ctx->verbose_out, "%s\n", qn);
        free(qn); free(named); return;
    }
    unsigned char fh[512] = {0};
    char target[4096] = "";
    if(S_ISLNK(st->st_mode)){
        ssize_t r = readlink(path, target, sizeof target - 1);
        if(r > 0) target[r] = 0;
    }
    /* A file already stored under another name goes in as a link to it. */
    const struct bashos_pax_hardlink *stored = S_ISREG(st->st_mode) ? stored_hardlink(ctx, st) : NULL;
    char *ql = tar_quote(stored ? stored->path : target, ctx->quoting);
    snprintf((char *)fh + 108, 8, "%07llo", (unsigned long long)st->st_uid & 07777777);
    snprintf((char *)fh + 116, 8, "%07llo", (unsigned long long)st->st_gid & 07777777);
    if(hdr_uname) snprintf((char *)fh + 265, 32, "%s", hdr_uname);
    if(hdr_gname) snprintf((char *)fh + 297, 32, "%s", hdr_gname);
    snprintf((char *)fh + 329, 8, "%07llo", (unsigned long long)major(st->st_rdev) & 07777777);
    snprintf((char *)fh + 337, 8, "%07llo", (unsigned long long)minor(st->st_rdev) & 07777777);
    int type = dir ? '5' : S_ISLNK(st->st_mode) ? '2' : S_ISCHR(st->st_mode) ? '3' :
               S_ISBLK(st->st_mode) ? '4' : S_ISFIFO(st->st_mode) ? '6' : stored ? '1' : '0';
    unsigned long long size = type == '0' ? (unsigned long long)st->st_size : 0;
    /* The ids and names in full, as the archive's records keep them. */
    struct pax_meta m = {0};
    m.has_mtime = 1; m.mtime_nsec = file->st_mtim.tv_nsec;
    m.uid = (unsigned long long)st->st_uid; m.gid = (unsigned long long)st->st_gid; m.has_uid = m.has_gid = 1;
    if(hdr_uname && *hdr_uname) m.uname = (char *)hdr_uname;
    if(hdr_gname && *hdr_gname) m.gname = (char *)hdr_gname;
    tar_verbose_line_to(ctx->verbose_out, fh, &m, type, (unsigned)st->st_mode & 07777, size, mtime,
                        qn, named, ql ? ql : "", &ctx->ugswidth);
    free(qn); free(ql); free(named);
}

/* pax -T: whether ST's times fall in the range. */
static int pax_in_trange(const struct stat *st, const struct bashos_pax_write_context *ctx){
    if(!ctx->trange_lo_set && !ctx->trange_hi_set) return 1;
    time_t t[2] = { st->st_mtime, st->st_ctime };
    int want[2] = { !ctx->trange_ctime || ctx->trange_mtime, ctx->trange_ctime };
    for(int i = 0; i < 2; i++){
        if(!want[i]) continue;
        if(ctx->trange_lo_set && t[i] < ctx->trange_lo) return 0;
        if(ctx->trange_hi_set && t[i] > ctx->trange_hi) return 0;
    }
    return 1;
}

/* tar -N: whether ST is not older than the date (mtime, or ctime too). */
static int pax_newer(const struct stat *st, const struct bashos_pax_write_context *ctx){
    if(st->st_mtim.tv_sec > ctx->newer_sec ||
       (st->st_mtim.tv_sec == ctx->newer_sec && st->st_mtim.tv_nsec >= ctx->newer_nsec)) return 1;
    return ctx->newer_ctime && (st->st_ctim.tv_sec > ctx->newer_sec ||
           (st->st_ctim.tv_sec == ctx->newer_sec && st->st_ctim.tv_nsec >= ctx->newer_nsec));
}

static int write_member_named(FILE *out, const char *path, const char *arc, struct stat *stp,
                              struct bashos_pax_write_context *ctx){
    if(ctx->newer_set && !S_ISDIR(stp->st_mode) && !pax_newer(stp, ctx)){
        if(ctx->verbose_out) builtin_error("%s: file is unchanged; not dumped", pax_diag(ctx, path));
        return 0;
    }
    if(ctx->stage && stp->st_dev == ctx->stage->st_dev && stp->st_ino == ctx->stage->st_ino)
        return 0;
    if(ctx->self_set && S_ISREG(stp->st_mode) && stp->st_dev == ctx->self_dev && stp->st_ino == ctx->self_ino){
        builtin_error("%s: archive cannot contain itself; not dumped", pax_diag(ctx, path));
        return 0;
    }
    struct stat st = *stp;
    pax_override_time(&st, ctx);
    pax_override_owner(&st, ctx);
    pax_override_mode(&st, ctx);
    hdr_orig = ctx->tar_words ? path : NULL;
    hdr_posix = ctx->posix;
    pax_archive_out = out;
    int skip_header = (ctx->omit_dirs && S_ISDIR(st.st_mode)) || !pax_in_trange(stp, ctx) ||
                      !pax_owner_matches(ctx->owners, stp->st_uid, stp->st_gid) || !*arc || (ctx->update &&
                      archived_current(ctx, ctx->stage ? path : arc, ctx->stage ? stp->st_mtim : st.st_mtim,
                                       ctx->tar_words && S_ISDIR(st.st_mode)));
    int fmt = ctx->format;
    hdr_format = fmt;
    /* GNU and v7 store a directory's name with a trailing '/', as GNU tar;
       so do tar's ustar and posix formats (plain pax leaves it off). */
    char named_buf[4096];
    const char *named = arc;
    if((fmt != BASHOS_PAX_FMT_DEFAULT || ctx->tar_words) && S_ISDIR(st.st_mode) && *arc && arc[strlen(arc)-1] != '/' &&
       strlen(arc) + 2 <= sizeof named_buf){
        snprintf(named_buf, sizeof named_buf, "%s/", arc);
        named = named_buf;
    }
    const char *stored_path = ustar_name_ok(named) ? named : pax_fallback_name(arc);
    int need_path_ext = !ustar_name_ok(named);
    if(fmt != BASHOS_PAX_FMT_DEFAULT){
        stored_path = named;
        need_path_ext = strlen(named) > (fmt == BASHOS_PAX_FMT_OLDGNU ? 99U : 100U);
    }
    /* tar --format=posix: a name over 100 bytes or not ASCII goes in a path
       record and the header holds its first 100 bytes, as GNU tar writes it
       (no prefix). */
    char posix_name[101];
    if(ctx->posix && fmt == BASHOS_PAX_FMT_DEFAULT && posix_path_record(named)){
        snprintf(posix_name, sizeof posix_name, "%.100s", named);
        stored_path = posix_name;
        need_path_ext = 1;
    }
    if(fmt == BASHOS_PAX_FMT_V7 && !skip_header && strlen(named) > 99){
        builtin_error("%s: file name is too long (max 99); not dumped", named); return 1;
    }
    if(fmt == BASHOS_PAX_FMT_V7 && !skip_header &&
       (S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode) || S_ISSOCK(st.st_mode))){
        builtin_error("%s: Unknown file type; file ignored", pax_diag(ctx, path)); return 1;
    }
    if(ctx->strict_ustar && fmt == BASHOS_PAX_FMT_DEFAULT && !skip_header && !ustar_name_ok(named)){
        if(strlen(named) > 256) builtin_error("%s: file name is too long (max 256); not dumped", named);
        else builtin_error("%s: file name is too long (cannot be split); not dumped", named);
        return 1;
    }
    /* EXTRA: records for the member's extended header, the TL bytes of
       time records first (they go before uname and gname, as GNU tar
       writes them), then ACL and xattr ones. */
    char *extra = NULL;
    size_t el = 0, ec = 0, tl = 0;
    int numext = pax_numeric_ext(&st, S_ISREG(st.st_mode));
    if(ctx->posix && fmt == BASHOS_PAX_FMT_DEFAULT && !skip_header){
        /* GNU's posix format: the three times, with their fractions. */
        const struct timespec *ts[3] = { &st.st_mtim, &st.st_atim, &st.st_ctim };
        static const char *const keys[3] = { "mtime", "atime", "ctime" };
        int bad = 0;
        for(int i = 0; i < 3 && !bad; i++){
            char num[48];
            /* A whole-second mtime is the header's own, as GNU leaves it. */
            if(i == 0 && !ts[0]->tv_nsec) continue;
            {
                if(ts[i]->tv_sec < 0 && ts[i]->tv_nsec)
                    snprintf(num, sizeof num, "-%lld.%09ld", -(long long)(ts[i]->tv_sec + 1), 1000000000L - ts[i]->tv_nsec);
                else snprintf(num, sizeof num, "%lld.%09ld", (long long)ts[i]->tv_sec, ts[i]->tv_nsec);
                size_t n = strlen(num);
                while(num[n-1] == '0') num[--n] = 0;
                if(num[n-1] == '.') num[--n] = 0;
            }
            bad = append_pax_record(&extra, &el, &ec, keys[i], num) < 0;
        }
        if(bad){ free(extra); builtin_error("out of memory"); return 1; }
        if(st.st_mtim.tv_nsec) numext &= ~PAX_EXT_MTIME;
    }
    tl = el;
    if(ctx->acls && fmt != BASHOS_PAX_FMT_V7 && !skip_header && (S_ISREG(st.st_mode) || S_ISDIR(st.st_mode))){
        char *acl = acl_records(path, S_ISDIR(st.st_mode));
        if(!acl || append_bytes(&extra, &el, &ec, acl, strlen(acl)) < 0){
            free(acl); free(extra); builtin_error("out of memory"); return 1;
        }
        free(acl);
    }
    if(ctx->xattrs && !skip_header && pax_xattr_records(path, S_ISLNK(st.st_mode), &extra, &el, &ec, ctx) < 0){
        free(extra); return 1;
    }
    int has_extra = el != 0;

    /* --format=ustar has no room for a bigger id: GNU's error, not dumped. */
    if(ctx->strict_ustar && fmt == BASHOS_PAX_FMT_DEFAULT && !skip_header && (numext & (PAX_EXT_UID | PAX_EXT_GID))){
        if(numext & PAX_EXT_UID) builtin_error("value %llu out of uid_t range 0..%llu", (unsigned long long)st.st_uid, 07777777ULL);
        else builtin_error("value %llu out of gid_t range 0..%llu", (unsigned long long)st.st_gid, 07777777ULL);
        free(extra); return 1;
    }
    if((ctx->strict_ustar || (ctx->tar_words && fmt == BASHOS_PAX_FMT_V7)) && !skip_header && (numext & PAX_EXT_MTIME)){
        builtin_error("value %lld out of time_t range 0..%llu", (long long)st.st_mtime, 077777777777ULL);
        free(extra); return 1;
    }
    if(numext && fmt == BASHOS_PAX_FMT_V7 && !skip_header){
        builtin_error("%s: value out of range for the v7 format; not dumped", pax_diag(ctx, path)); free(extra); return 1;
    }
    /* tar: GNU tar opens a directory or a regular file (not a hard link to
       one already stored) before its header or -v line, so one it cannot
       read is left out altogether (a directory even with --no-recursion). */
    DIR *pre_d = NULL;
    FILE *pre_in = NULL;
    if(ctx->tar_words && !skip_header && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode))){
        int linked = stored_hardlink(ctx, &st) != NULL;
        if(S_ISDIR(st.st_mode)) pre_d = opendir(path);
        else if(!linked) pre_in = fopen(path, "rb");
        if(S_ISDIR(st.st_mode) ? !pre_d : !linked && !pre_in){
            int err = errno;
            free(extra);
            if(ctx->ignore_failed_read){
                if(!ctx->quiet_failed_read) builtin_error("%s: Warning: Cannot open: %s", pax_diag(ctx, path), strerror(err));
                return 0;
            }
            builtin_error("%s: Cannot open: %s", pax_diag(ctx, path), strerror(err)); return 1;
        }
    }
    hdr_incremental = ctx->incremental;
    if(!skip_header) ctx->written++;
    if(ctx->verbose_out && !skip_header){
        const char *shown = ctx->tar_words && !ctx->show_transformed_names ? path : arc;
        if(ctx->tar_words && !ctx->pax_words) tar_create_verbose(ctx, path, shown, &st, stp);
        else fprintf(ctx->verbose_out, "%s%s\n", shown, !ctx->pax_words && S_ISDIR(st.st_mode) && shown[strlen(shown)-1] != '/' ? "/" : "");
    }

    if(S_ISDIR(st.st_mode)){
        DIR *d = pre_d;
        if(!skip_header){
            if(emit_ext(ctx, out, fmt, named, need_path_ext, NULL, 0, &st, numext, extra, el, tl) < 0 ||
               (hdr_format = fmt, write_header(out, stored_path, &st, '5', NULL) < 0)){
                free(extra); if(d) closedir(d); return 1;
            }
        }
        free(extra);
        if(ctx->remove_files && !skip_header && pax_store_note(ctx, path, stp, ctx->dereference) < 0){ if(d) closedir(d); return 1; }
        const char *tag = NULL;
        int tagged = ctx->rule_files ? bashos_pax_tagged(ctx, path, &tag) : 0;
        if(ctx->no_recurse){ if(d) closedir(d); return 0; }
        if(ctx->one_fs){
            if(!ctx->one_fs_have){ ctx->one_fs_dev = st.st_dev; ctx->one_fs_have = 1; }
            else if(stp->st_dev != ctx->one_fs_dev){
                if(d) closedir(d);
                if(ctx->tar_words && ctx->verbose_out && !ctx->quiet_xdev)
                    builtin_error("%s%s: file is on a different filesystem; not dumped", pax_diag(ctx, path),
                                  path[strlen(path)-1] == '/' ? "" : "/");
                return 0;
            }
        }
        if(tagged){
            if(d) closedir(d);
            char *child = tagged == BASHOS_PAX_TAG_CONTENTS ? pax_path_join(path, tag) : NULL;
            int rc = child ? write_member_any(out, child, ctx, ctx->dereference) : 0;
            free(child);
            return rc;
        }
        if(!d) d = opendir(path);
        if(!d){
            if(ctx->tar_words && ctx->ignore_failed_read){
                if(!ctx->quiet_failed_read) builtin_error("%s: Warning: Cannot open: %s", pax_diag(ctx, path), strerror(errno));
                return 0;
            }
            builtin_error(ctx->tar_words ? "%s: Cannot open: %s" : "%s: %s", pax_diag(ctx, path), strerror(errno)); return 1;
        }
        struct pax_exclude_rule *previous = ctx->local_patterns;
        int entered = bashos_pax_enter_dir(ctx, dirfd(d)) < 0, rc = ctx->fatal;
        struct dirent *de;
        char **names = NULL; size_t nn = 0, cap = 0;
        while(!rc && (de = readdir(d)) != NULL){
            if(!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            if(nn == cap){
                char **g = realloc(names, (cap = cap ? cap * 2 : 64) * sizeof *names);
                if(!g){ builtin_error("out of memory"); rc = 1; break; }
                names = g;
            }
            if(!(names[nn] = strdup(de->d_name))){ builtin_error("out of memory"); rc = 1; break; }
            nn++;
        }
        closedir(d);
        if(ctx->sort_names && nn) qsort(names, nn, sizeof *names, cmp_names);
        for(size_t i = 0; i < nn; i++){
            char *child = ctx->fatal ? NULL : pax_path_join(path, names[i]);
            if(ctx->fatal) rc = 1;
            else if(!child){ builtin_error("out of memory"); rc = 1; }
            else { rc |= write_member(out, child, ctx); free(child); }
            free(names[i]);
        }
        free(names);
        bashos_pax_leave_dir(ctx, previous);
        return rc | entered;
    }
    if(skip_header){ free(extra); return 0; }
    if(S_ISLNK(st.st_mode)){
        char *tgt = pax_readlink_alloc(path);
        if(!tgt){ builtin_error("%s: readlink: %s", path, strerror(errno)); free(extra); return 1; }
        char *t = ctx->xforms ? xform_apply(ctx->xforms, tgt, XF_SYM) : strdup(tgt);
        free(tgt);
        if(!t){ builtin_error("out of memory"); free(extra); return 1; }
        int need_link_ext = strlen(t) > (fmt == BASHOS_PAX_FMT_OLDGNU ? 99U : 100U);
        /* GNU tar 1.35 says "not dumped" but stores the target cut to 100 bytes. */
        int v7_cut = need_link_ext && fmt == BASHOS_PAX_FMT_V7;
        if(v7_cut){ builtin_error("%s: link name is too long; not dumped", t); t[100] = '\0'; need_link_ext = 0; }
        /* --format=ustar: GNU tar 1.35 says "not dumped" but stores the
           member with the target cut to 100 bytes, as for v7. */
        int ustar_cut = ctx->strict_ustar && !fmt && strlen(t) > 100;
        if(ustar_cut){ builtin_error("%s: link name is too long; not dumped", t); t[100] = '\0'; need_link_ext = 0; }
        /* posix: the header keeps the target's first 100 bytes, as GNU's. */
        char lcut[101];
        snprintf(lcut, sizeof lcut, "%.100s", ctx->posix ? t : "");
        int rc = emit_ext(ctx, out, fmt, named, need_path_ext, t, need_link_ext, &st, numext, extra, el, tl) < 0 ||
                 (hdr_format = fmt, write_header(out, stored_path, &st, '2', need_link_ext && !fmt ? lcut : t) < 0);
        rc |= v7_cut | ustar_cut;
        free(t); free(extra);
        return rc;
    }
    if(S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)){
        int bad = emit_ext(ctx, out, fmt, named, need_path_ext, NULL, 0, &st, numext, extra, el, tl) < 0;
        free(extra);
        if(bad) return 1;
        hdr_format = fmt;
        return write_header(out, stored_path, &st, S_ISFIFO(st.st_mode) ? '6' :
                            S_ISCHR(st.st_mode) ? '3' : '4', NULL) < 0 ? 1 : 0;
    }
    if(!S_ISREG(st.st_mode)){
        builtin_error("%s: unsupported file type for ustar", path); free(extra); return 1;
    }

    const struct bashos_pax_hardlink *entry = stored_hardlink(ctx, &st);
    if(entry){
        ((struct bashos_pax_hardlink *)entry)->stored++;
        int need_link_ext = strlen(entry->path) > (fmt == BASHOS_PAX_FMT_OLDGNU ? 99U : 100U);
        char cut[101];
        const char *target = entry->path;
        int v7_cut = need_link_ext && fmt == BASHOS_PAX_FMT_V7;
        if(v7_cut){
            builtin_error("%s: link name is too long; not dumped", target);
            memcpy(cut, target, 100); cut[100] = '\0'; target = cut; need_link_ext = 0;
        }
        numext = pax_numeric_ext(&st, 0) & (ctx->posix && st.st_mtim.tv_nsec ? ~PAX_EXT_MTIME : ~0); /* Hardlinks have no body/size record. */
        int ustar_cut = ctx->strict_ustar && !fmt && need_link_ext;
        if(ustar_cut){
            builtin_error("%s: link name is too long; not dumped", target);
            memcpy(cut, target, 100); cut[100] = '\0'; target = cut; need_link_ext = 0;
        }
        /* tar: as GNU tar, a hard link carries no ACL or xattr records. */
        char lcut[101];
        snprintf(lcut, sizeof lcut, "%.100s", ctx->posix ? target : "");
        int rc = emit_ext(ctx, out, fmt, named, need_path_ext, target, need_link_ext, &st, numext, extra, ctx->tar_words ? tl : el, tl) < 0 ||
                 (hdr_format = fmt, write_header(out, stored_path, &st, '1', need_link_ext && !fmt ? lcut : target) < 0);
        rc |= v7_cut | ustar_cut;
        free(extra);
        return rc;
    }

    FILE *in = pre_in ? pre_in : fopen(path, "rb");
    if(!in){
        /* GNU tar's wording; --ignore-failed-read makes it a warning (a5-087). */
        if(ctx->tar_words && ctx->ignore_failed_read){
            if(!ctx->quiet_failed_read) builtin_error("%s: Warning: Cannot open: %s", pax_diag(ctx, path), strerror(errno));
            free(extra); return 0;
        }
        builtin_error(ctx->tar_words ? "%s: Cannot open: %s" : "%s: %s", pax_diag(ctx, path), strerror(errno)); free(extra); return 1;
    }
    /* -S: a file with holes is stored in GNU's format as an 'S' member, the
       map in its header and in the blocks after it, then the data. Otherwise
       it is stored as a GNU PAX 1.0 sparse member: the
       real name and size in GNU.sparse.* records, a map, then only the data. */
    struct sparse_map map = {0};
    int sparse = 0;
    if(ctx->sparse && fmt != BASHOS_PAX_FMT_V7 && st.st_size >= 512 && (unsigned long long)st.st_blocks * 512ULL < (unsigned long long)st.st_size)
        sparse = sparse_scan(fileno(in), st.st_size, &map);
    if(sparse < 0){ builtin_error("out of memory"); fclose(in); free(extra); free(map.v); return 1; }
    int failed = 0;
    unsigned before = ctx->changed;
    if(sparse && fmt != BASHOS_PAX_FMT_DEFAULT){
        struct stat sst = st;
        unsigned long long data = 0;
        for(size_t i = 0; i < map.n; i++) data += map.v[i].len;
        sst.st_size = (off_t)data;
        hdr_sparse = &map; hdr_sparse_size = st.st_size;
        failed = emit_ext(ctx, out, fmt, named, need_path_ext, NULL, 0, &sst, numext, extra, el, tl) < 0 ||
                 (hdr_format = fmt, write_header(out, stored_path, &sst, 'S', NULL) < 0);
        hdr_sparse = NULL;
        for(size_t i = 4; i < map.n && !failed; i += 21){
            unsigned char x[512] = {0};
            put_sparse_entries(x, 21, &map, i);
            x[504] = map.n > i + 21;
            failed = fwrite(x, 1, sizeof x, out) != sizeof x;
        }
        for(size_t i = 0; i < map.n && !failed; i++)
            if(ctx->changed != before) failed = put_zeros(out, map.v[i].len);
            else if(map.v[i].len) failed = copy_range(in, out, path, (off_t)map.v[i].off, map.v[i].len, ctx);
        if(!failed) failed = put_zeros(out, (512 - data % 512) % 512);
    } else if(sparse && ctx->sparse_set && !ctx->sparse_major){
        /* GNU sparse formats 0.0 and 0.1: the map is in the records. */
        char *recs = NULL, *list = NULL; size_t rl = 0, rcap = 0, ll = 0, lc = 0;
        char num[64];
        unsigned long long data = 0;
        int named_map = ctx->sparse_minor != 0;
        snprintf(num, sizeof num, "%llu", (unsigned long long)st.st_size);
        failed |= append_pax_record(&recs, &rl, &rcap, "GNU.sparse.size", num) < 0;
        snprintf(num, sizeof num, "%zu", map.n);
        failed |= append_pax_record(&recs, &rl, &rcap, "GNU.sparse.numblocks", num) < 0;
        for(size_t i = 0; i < map.n && !failed; i++){
            data += map.v[i].len;
            if(named_map){
                snprintf(num, sizeof num, "%s%llu,%llu", i ? "," : "", map.v[i].off, map.v[i].len);
                failed |= append_bytes(&list, &ll, &lc, num, strlen(num)) < 0;
                continue;
            }
            snprintf(num, sizeof num, "%llu", map.v[i].off);
            failed |= append_pax_record(&recs, &rl, &rcap, "GNU.sparse.offset", num) < 0;
            snprintf(num, sizeof num, "%llu", map.v[i].len);
            failed |= append_pax_record(&recs, &rl, &rcap, "GNU.sparse.numbytes", num) < 0;
        }
        char sname[4096];
        const char *slash = strrchr(arc, '/');
        if(!named_map) snprintf(sname, sizeof sname, "%s", arc);
        else if(slash) snprintf(sname, sizeof sname, "%.*s/GNUSparseFile.0/%s", (int)(slash - arc), arc, slash + 1);
        else snprintf(sname, sizeof sname, "GNUSparseFile.0/%s", arc);
        if(named_map) failed |= append_bytes(&list, &ll, &lc, "", 1) < 0 ||
                                append_pax_record(&recs, &rl, &rcap, "GNU.sparse.name", arc) < 0 ||
                                append_pax_record(&recs, &rl, &rcap, "GNU.sparse.map", list) < 0;
        if(has_extra) failed |= append_bytes(&recs, &rl, &rcap, extra, el) < 0;
        struct stat sst = st;
        sst.st_size = (off_t)data;
        /* The header's name is cut; without GNU.sparse.name a record has it. */
        int sneed = !named_map && need_path_ext;
        if(strlen(sname) > 100) sname[100] = 0;
        if(failed || write_pax_ext_n(ctx, out, sneed ? named : sname, sneed, NULL, &sst, pax_numeric_ext(&sst, 1), recs, rl, 0) < 0 ||
           write_header(out, sname, &sst, '0', NULL) < 0) failed = 1;
        for(size_t i = 0; i < map.n && !failed; i++)
            if(ctx->changed != before) failed = put_zeros(out, map.v[i].len);
            else if(map.v[i].len) failed = copy_range(in, out, path, (off_t)map.v[i].off, map.v[i].len, ctx);
        if(!failed) failed = put_zeros(out, (512 - data % 512) % 512);
        free(recs); free(list);
    } else if(sparse){
        char *mapbuf = NULL, *recs = NULL; size_t ml = 0, mc = 0, rl = 0, rcap = 0;
        char num[64];
        unsigned long long data = 0;
        snprintf(num, sizeof num, "%zu\n", map.n);
        failed |= append_bytes(&mapbuf, &ml, &mc, num, strlen(num)) < 0;
        for(size_t i = 0; i < map.n; i++){
            snprintf(num, sizeof num, "%llu\n%llu\n", map.v[i].off, map.v[i].len);
            failed |= append_bytes(&mapbuf, &ml, &mc, num, strlen(num)) < 0;
            data += map.v[i].len;
        }
        size_t mapblocks = (ml + 511) / 512 * 512;
        snprintf(num, sizeof num, "%llu", (unsigned long long)st.st_size);
        char major[24] = "1", minor[24] = "0";
        if(ctx->sparse_set){
            snprintf(major, sizeof major, "%llu", ctx->sparse_major);
            snprintf(minor, sizeof minor, "%llu", ctx->sparse_minor);
        }
        failed |= append_pax_record(&recs, &rl, &rcap, "GNU.sparse.major", major) < 0 ||
                  append_pax_record(&recs, &rl, &rcap, "GNU.sparse.minor", minor) < 0 ||
                  append_pax_record(&recs, &rl, &rcap, "GNU.sparse.name", arc) < 0 ||
                  append_pax_record(&recs, &rl, &rcap, "GNU.sparse.realsize", num) < 0 ||
                  (has_extra && append_bytes(&recs, &rl, &rcap, extra, el) < 0);
        /* The ustar name: DIR/GNUSparseFile.0/BASE, as GNU tar writes it. */
        char sname[4096];
        const char *slash = strrchr(arc, '/');
        if(slash) snprintf(sname, sizeof sname, "%.*s/GNUSparseFile.0/%s", (int)(slash - arc), arc, slash + 1);
        else snprintf(sname, sizeof sname, "GNUSparseFile.0/%s", arc);
        struct stat sst = st;
        sst.st_size = (off_t)(mapblocks + data);
        int snumext = pax_numeric_ext(&sst, 1);
        int sneed = !ustar_name_ok(sname);
        /* tar: GNU.sparse.name has the real name, so the header's is cut. */
        if(ctx->posix && strlen(sname) > 100){ sname[100] = '\0'; sneed = 0; }
        if(failed || write_pax_ext_n(ctx, out, sname, sneed, NULL, &sst, snumext, recs, rl, 0) < 0 ||
           write_header(out, sneed ? pax_fallback_name(sname) : sname, &sst, '0', NULL) < 0) failed = 1;
        if(!failed){
            fwrite(mapbuf, 1, ml, out);
            for(size_t i = ml; i < mapblocks; i++) fputc(0, out);
            for(size_t i = 0; i < map.n && !failed; i++)
                if(ctx->changed != before) failed = put_zeros(out, map.v[i].len);
                else if(map.v[i].len) failed = copy_range(in, out, path, (off_t)map.v[i].off, map.v[i].len, ctx);
            long pad = (512 - (long)(data % 512)) % 512;
            for(long i = 0; i < pad; i++) fputc(0, out);
        }
        free(mapbuf); free(recs);
    } else {
        if(emit_ext(ctx, out, fmt, named, need_path_ext, NULL, 0, &st, numext, extra, el, tl) < 0 ||
           (hdr_format = fmt, write_header(out, stored_path, &st, '0', NULL) < 0)) failed = 1;
        if(!failed){
            unsigned char buf[4096]; size_t r;
            off_t remaining = st.st_size;
            while(remaining > 0){
                size_t want = remaining > (off_t)sizeof buf ? sizeof buf : (size_t)remaining;
                r = fread(buf, 1, want, in);
                if(!r && ctx->tar_words && !ferror(in)){
                    pax_shrank(ctx, path, (unsigned long long)remaining);
                    failed = put_zeros(out, (unsigned long long)remaining); break;
                }
                if(!r){ builtin_error("%s: short read", path); failed = 1; break; }
                if(fwrite(buf, 1, r, out) != r){ failed = 1; break; }
                remaining -= (off_t)r;
            }
            if(!failed){
                long pad = (512 - (long)(st.st_size % 512)) % 512;
                for(long i = 0; i < pad; i++) fputc(0, out);
            }
        }
    }
    free(map.v); free(extra);
    if(!failed && ctx->changed == before) pax_note_changed(ctx, path, fileno(in), stp);
    if(ctx->reset_atime){
        struct timespec times[2] = { stp->st_atim, { .tv_nsec = UTIME_OMIT } };
        if(futimens(fileno(in), times) < 0){ builtin_error("%s: %s", path, strerror(errno)); failed = 1; }
    }
    if(ferror(in)) failed = 1;
    if(fclose(in)) failed = 1;
    if(failed || ferror(out)) return 1;
    if(!may_meet_again(ctx, &st)) return 0;
    char *hard = archive_name(ctx, path, XF_HARD);
    if(!hard){ builtin_error("out of memory"); return 1; }
    int rc = remember_hardlink(ctx, &st, hard);
    free(hard);
    return rc;
}

int bashos_pax_write_member_context(FILE *out, const char *path, struct bashos_pax_write_context *ctx){
    /* tar: an operand's trailing slashes go, as GNU tar drops them ("z//"
       is z, "//" is /), before it is looked up or named. */
    char *trimmed = NULL;
    size_t n = strlen(path);
    if(ctx->tar_words && n > 1 && path[n-1] == '/'){
        while(n > 1 && path[n-1] == '/') n--;
        if(!(trimmed = strndup(path, n))){ builtin_error("out of memory"); return 1; }
        path = trimmed;
    }
    if(ctx->tar_words) ctx->one_fs_have = 0;      /* each operand its own */
    int rc = write_member_follow(out, path, ctx, ctx->dereference || ctx->dereference_operands) || ferror(out);
    free(trimmed);
    hdr_format = BASHOS_PAX_FMT_DEFAULT; hdr_incremental = 0; hdr_orig = NULL; hdr_posix = 0;
    return rc;
}

int bashos_pax_excluded(const struct bashos_pax_write_context *ctx, const char *path){
    return member_excluded(ctx, path);
}

char *bashos_pax_member_name(const struct bashos_pax_write_context *ctx, const char *path){
    return archive_name(ctx, path, XF_REG);
}

int bashos_pax_write_dumpdir(FILE *out, const char *path, const struct stat *stp,
                             const char *dumpdir, size_t len, struct bashos_pax_write_context *ctx){
    if(bashos_pax_style && bashos_pax_style->confirm && !bashos_pax_confirm("add", path)) return 0;
    struct stat st = *stp;
    pax_override_time(&st, ctx);
    pax_override_owner(&st, ctx);
    pax_override_mode(&st, ctx);
    char *arc = archive_name(ctx, path, XF_REG);
    if(!arc){ builtin_error("out of memory"); return 1; }
    if(!*arc){ free(arc); return 0; }
    size_t alen = strlen(arc);
    char *named = malloc(alen + 2);
    if(!named){ free(arc); builtin_error("out of memory"); return 1; }
    snprintf(named, alen + 2, "%s%s", arc, arc[alen-1] == '/' ? "" : "/");
    int fmt = ctx->format, bad = 0;
    hdr_format = fmt; hdr_incremental = 1;
    hdr_orig = ctx->tar_words ? path : NULL;
    hdr_posix = ctx->posix;
    pax_archive_out = out;
    if(ctx->verbose_out){
        tar_create_verbose(ctx, path, !ctx->show_transformed_names ? path : named, &st, stp);
    }
    int numext = pax_numeric_ext(&st, 0);
    if(fmt == BASHOS_PAX_FMT_GNU || fmt == BASHOS_PAX_FMT_OLDGNU){
        int long_name = strlen(named) > (fmt == BASHOS_PAX_FMT_OLDGNU ? 99U : 100U);
        st.st_size = (off_t)len;
        bad = emit_ext(ctx, out, fmt, named, long_name, NULL, 0, &st, numext, NULL, 0, 0) < 0 ||
              (hdr_format = fmt, write_header(out, named, &st, 'D', NULL) < 0) ||
              fwrite(dumpdir, 1, len, out) != len;
        for(size_t i = len; !bad && i % 512; i++) fputc(0, out);
    } else {
        char *recs = NULL; size_t rl = 0, rcap = 0;
        /* tar: "d/", as write_member_named names a directory; posix: a
           name over 100 bytes or not ASCII in a path record, its first
           100 bytes in the header. */
        const char *hn = ctx->tar_words ? named : arc;
        int need_path = !ustar_name_ok(hn);
        const char *stored = need_path ? pax_fallback_name(hn) : hn;
        char posix_name[101];
        if(ctx->posix && posix_path_record(hn)){
            snprintf(posix_name, sizeof posix_name, "%.100s", hn);
            stored = posix_name; need_path = 1;
        }
        bad = (ctx->xattrs && pax_xattr_records(path, 0, &recs, &rl, &rcap, ctx) < 0) ||
              append_pax_record_n(&recs, &rl, &rcap, "GNU.dumpdir", dumpdir, len) < 0 ||
              write_pax_ext_n(ctx, out, hn, need_path, NULL, &st, numext, recs, rl, 0) < 0 ||
              (hdr_format = fmt, write_header(out, stored, &st, '5', NULL) < 0);
        free(recs);
    }
    free(named); free(arc);
    hdr_format = BASHOS_PAX_FMT_DEFAULT; hdr_incremental = 0; hdr_orig = NULL; hdr_posix = 0;
    if(!bad && !ferror(out) && ctx->remove_files) bad = pax_store_note(ctx, path, stp, ctx->dereference) < 0;
    return bad || ferror(out) ? 1 : 0;
}

int bashos_pax_write_member(FILE *out, const char *path, int no_recurse){
    struct bashos_pax_write_context ctx = { .no_recurse = no_recurse };
    int rc = bashos_pax_write_member_context(out, path, &ctx);
    bashos_pax_write_clear(&ctx);
    return rc;
}

/* ---- pax -x cpio|bcpio|sv4cpio|sv4crc ------------------------------------
   cpio is the POSIX octal (odc) format, bcpio the old binary one, sv4cpio
   SVR4's hex "newc" format and sv4crc the same with a data checksum. Each
   entry is a header, the NUL-terminated name and the data (a symbolic
   link's target); the last is "TRAILER!!!". Hard links carry their data
   in every entry, as pax writes them. */
enum { PAX_CPIO_NONE = 0, PAX_CPIO_ODC, PAX_CPIO_BIN, PAX_CPIO_NEWC, PAX_CPIO_CRC, PAX_CPIO_AR };
/* pax -M: the archive normaliser (paxmirabilis flag bits). */
#define PAX_NORM_INODES 0x0001  /* serial inode numbers, no device */
#define PAX_NORM_LINKS  0x0002  /* (hard link bodies once: accepted) */
#define PAX_NORM_MTIME  0x0004  /* modification time 0 */
#define PAX_NORM_UIDGID 0x0008  /* owner 0:0 */
static unsigned pax_norm_flags;
/* -M flag[,flag...]: a number, or names (no- turns one off). */
static int pax_norm_parse(const char *v){
    char *copy = strdup(v), *save = NULL;
    if(!copy) return -1;
    int bad = 0;
    for(char *t = strtok_r(copy, ",", &save); t && !bad; t = strtok_r(NULL, ",", &save)){
        int off = !strncmp(t, "no-", 3);
        const char *n = off ? t + 3 : t;
        unsigned f = 0;
        if(!strcmp(n, "inodes")) f = PAX_NORM_INODES;
        else if(!strcmp(n, "links")) f = PAX_NORM_LINKS;
        else if(!strcmp(n, "mtime")) f = PAX_NORM_MTIME;
        else if(!strcmp(n, "uidgid")) f = PAX_NORM_UIDGID;
        else if(!strcmp(n, "norm")) f = PAX_NORM_INODES | PAX_NORM_LINKS | PAX_NORM_MTIME;
        else if(!strcmp(n, "root") || !strcmp(n, "dist")) f = PAX_NORM_INODES | PAX_NORM_LINKS | PAX_NORM_MTIME | PAX_NORM_UIDGID;
        else if(!strcmp(n, "verb") || !strcmp(n, "debug") || !strcmp(n, "lncp") || !strcmp(n, "numid") ||
                !strcmp(n, "gslash") || !strcmp(n, "set_ugid")) f = 0;
        else if(!off && isdigit((unsigned char)*n)){
            char *e; unsigned long long x = strtoull(n, &e, 0);
            if(*e) bad = 1; else f = (unsigned)x;
        } else bad = 1;
        if(off) pax_norm_flags &= ~f; else pax_norm_flags |= f;
    }
    free(copy);
    return bad ? -1 : 0;
}

static int pax_cpio_format(const char *name){
    if(!strcmp(name, "cpio")) return PAX_CPIO_ODC;
    if(!strcmp(name, "bcpio")) return PAX_CPIO_BIN;
    if(!strcmp(name, "sv4cpio")) return PAX_CPIO_NEWC;
    if(!strcmp(name, "sv4crc")) return PAX_CPIO_CRC;
    /* sv4cpio with the normaliser on: owner kept, or root's (a5-069). */
    if(!strcmp(name, "v4norm")){ pax_norm_flags |= PAX_NORM_INODES | PAX_NORM_LINKS | PAX_NORM_MTIME; return PAX_CPIO_NEWC; }
    if(!strcmp(name, "v4root")){ pax_norm_flags |= PAX_NORM_INODES | PAX_NORM_LINKS | PAX_NORM_MTIME | PAX_NORM_UIDGID; return PAX_CPIO_NEWC; }
    if(!strcmp(name, "ar")) return PAX_CPIO_AR;
    return PAX_CPIO_NONE;
}
static const char *pax_cpio_name(int fmt){
    return fmt == PAX_CPIO_ODC ? "cpio" : fmt == PAX_CPIO_BIN ? "bcpio" :
           fmt == PAX_CPIO_NEWC ? "sv4cpio" : fmt == PAX_CPIO_CRC ? "sv4crc" : fmt == PAX_CPIO_AR ? "ar" : "ustar";
}

struct pax_cpio_out { FILE *out; int fmt; unsigned long long pos; unsigned long long serial; };

static int cpio_put(struct pax_cpio_out *c, const void *b, size_t n){
    c->pos += n;
    return fwrite(b, 1, n, c->out) == n ? 0 : -1;
}
static int cpio_pad(struct pax_cpio_out *c, unsigned align){
    static const char zero[4];
    size_t n = (size_t)((align - c->pos % align) % align);
    return n ? cpio_put(c, zero, n) : 0;
}

/* A Unix ar member (BSD long names: "#1/LEN" with the name before the
   data); only regular files go in. */
static int ar_entry(struct pax_cpio_out *c, const char *name, const struct stat *st,
                    unsigned long long size, FILE *in){
    if(!S_ISREG(st->st_mode) || !in) return 0;
    const char *base = strrchr(name, '/');
    base = base && base[1] ? base + 1 : name;
    size_t bl = strlen(base);
    int lng = bl > 16 || strchr(base, ' ');
    char h[61], nm[17];
    if(lng) snprintf(nm, sizeof nm, "#1/%zu", bl); else snprintf(nm, sizeof nm, "%s", base);
    snprintf(h, sizeof h, "%-16s%-12llu%-6llu%-6llu%-8llo%-10llu`\n", nm,
             (unsigned long long)st->st_mtime % 1000000000000ULL, (unsigned long long)st->st_uid % 1000000,
             (unsigned long long)st->st_gid % 1000000, (unsigned long long)st->st_mode & 077777777,
             (size + (lng ? bl : 0)) % 10000000000ULL);
    if(cpio_put(c, h, 60) < 0 || (lng && cpio_put(c, base, bl) < 0)) return -1;
    char buf[8192]; size_t n; unsigned long long left = size;
    while(left && (n = fread(buf, 1, left < sizeof buf ? (size_t)left : sizeof buf, in)) > 0){
        if(cpio_put(c, buf, n) < 0) return -1;
        left -= n;
    }
    if(left){ errno = EIO; return -1; }
    return (c->pos & 1) ? cpio_put(c, "\n", 1) : 0;
}

static int cpio_entry(struct pax_cpio_out *c, const char *name, const struct stat *st0,
                      const char *data, unsigned long long size, FILE *in){
    char h[128]; size_t nl = strlen(name) + 1;
    struct stat nst = *st0;
    const struct stat *st = &nst;
    if(strcmp(name, "TRAILER!!!")){
        if(pax_norm_flags & PAX_NORM_INODES){ nst.st_ino = ++c->serial; nst.st_dev = 0; }
        if(pax_norm_flags & PAX_NORM_MTIME) nst.st_mtime = 0;
        if(pax_norm_flags & PAX_NORM_UIDGID){ nst.st_uid = 0; nst.st_gid = 0; }
    }
    if(c->fmt == PAX_CPIO_AR) return ar_entry(c, name, st, size, in);
    unsigned long long crc = 0;
    if(c->fmt == PAX_CPIO_CRC){
        if(data) for(unsigned long long i = 0; i < size; i++) crc += (unsigned char)data[i];
        else if(in){
            int ch; while((ch = getc(in)) != EOF) crc += (unsigned char)ch;
            rewind(in);
        }
    }
    if(c->fmt == PAX_CPIO_ODC){
        if(size > 077777777777ULL){ errno = EFBIG; return -1; }
        snprintf(h, sizeof h, "070707%06llo%06llo%06llo%06llo%06llo%06llo%06llo%011llo%06llo%011llo",
                 (unsigned long long)st->st_dev & 0777777, (unsigned long long)st->st_ino & 0777777,
                 (unsigned long long)st->st_mode & 0777777, (unsigned long long)st->st_uid & 0777777,
                 (unsigned long long)st->st_gid & 0777777, (unsigned long long)st->st_nlink & 0777777,
                 (unsigned long long)st->st_rdev & 0777777, (unsigned long long)st->st_mtime & 077777777777ULL,
                 (unsigned long long)nl, size);
        if(cpio_put(c, h, 76) < 0 || cpio_put(c, name, nl) < 0) return -1;
    } else if(c->fmt == PAX_CPIO_BIN){
        if(size > 0xffffffffULL){ errno = EFBIG; return -1; }
        unsigned short v[13];
        unsigned long long mt = (unsigned long long)st->st_mtime;
        v[0] = 070707; v[1] = (unsigned short)st->st_dev; v[2] = (unsigned short)st->st_ino;
        v[3] = (unsigned short)st->st_mode; v[4] = (unsigned short)st->st_uid; v[5] = (unsigned short)st->st_gid;
        v[6] = (unsigned short)st->st_nlink; v[7] = (unsigned short)st->st_rdev;
        v[8] = (unsigned short)(mt >> 16); v[9] = (unsigned short)mt; v[10] = (unsigned short)nl;
        v[11] = (unsigned short)(size >> 16); v[12] = (unsigned short)size;
        /* Big-endian, as Debian's pax writes it. */
        unsigned char be[26];
        for(int i = 0; i < 13; i++){ be[2*i] = (unsigned char)(v[i] >> 8); be[2*i+1] = (unsigned char)v[i]; }
        if(cpio_put(c, be, 26) < 0 || cpio_put(c, name, nl) < 0 || cpio_pad(c, 2) < 0) return -1;
    } else {
        if(size > 0xffffffffULL){ errno = EFBIG; return -1; }
        snprintf(h, sizeof h, "%s%08llx%08llx%08llx%08llx%08llx%08llx%08llx%08llx%08llx%08llx%08llx%08llx%08llx",
                 c->fmt == PAX_CPIO_CRC ? "070702" : "070701",
                 (unsigned long long)st->st_ino & 0xffffffffUL, (unsigned long long)st->st_mode & 0xffffffffUL,
                 (unsigned long long)st->st_uid & 0xffffffffUL, (unsigned long long)st->st_gid & 0xffffffffUL,
                 (unsigned long long)st->st_nlink & 0xffffffffUL, (unsigned long long)st->st_mtime & 0xffffffffUL,
                 (unsigned long long)size, (unsigned long long)major(st->st_dev), (unsigned long long)minor(st->st_dev),
                 (unsigned long long)major(st->st_rdev), (unsigned long long)minor(st->st_rdev),
                 (unsigned long long)nl, crc & 0xffffffffUL);
        if(cpio_put(c, h, 110) < 0 || cpio_put(c, name, nl) < 0 || cpio_pad(c, 4) < 0) return -1;
    }
    if(data && cpio_put(c, data, (size_t)size) < 0) return -1;
    if(in){
        char buf[8192]; size_t n; unsigned long long left = size;
        while(left && (n = fread(buf, 1, left < sizeof buf ? (size_t)left : sizeof buf, in)) > 0){
            if(cpio_put(c, buf, n) < 0) return -1;
            left -= n;
        }
        if(left){ static const char z[512]; while(left){ size_t k = left < sizeof z ? (size_t)left : sizeof z; if(cpio_put(c, z, k) < 0) return -1; left -= k; } }
    }
    if(c->fmt == PAX_CPIO_BIN) return cpio_pad(c, 2);
    if(c->fmt == PAX_CPIO_NEWC || c->fmt == PAX_CPIO_CRC) return cpio_pad(c, 4);
    return 0;
}

static int cpio_write_path(struct pax_cpio_out *c, const char *path, struct bashos_pax_write_context *ctx, int top){
    struct stat st;
    if(member_excluded(ctx, path)) return 0;
    int follow = ctx->dereference || (top && ctx->dereference_operands);
    if((follow ? stat : lstat)(path, &st) < 0){
        builtin_error("Unable to access %s: %s", path, strerror(errno)); return 1;
    }
    char *arc = archive_name(ctx, path, XF_REG);
    if(!arc){ builtin_error("out of memory"); return 1; }
    int rc = 0;
    if(*arc && pax_owner_matches(ctx->owners, st.st_uid, st.st_gid)){
        if(ctx->verbose_out) fprintf(ctx->verbose_out, "%s\n", arc);
        ctx->written++;
        if(S_ISLNK(st.st_mode)){
            char tgt[4096]; ssize_t r = readlink(path, tgt, sizeof tgt - 1);
            if(r < 0){ builtin_error("%s: %s", path, strerror(errno)); rc = 1; }
            else if(cpio_entry(c, arc, &st, tgt, (unsigned long long)r, NULL) < 0){ builtin_error("%s: %s", arc, strerror(errno)); rc = 1; }
        } else if(S_ISREG(st.st_mode)){
            FILE *in = fopen(path, "rb");
            if(!in){ builtin_error("Unable to open %s to read: %s", path, strerror(errno)); rc = 1; }
            else {
                if(cpio_entry(c, arc, &st, NULL, (unsigned long long)st.st_size, in) < 0){ builtin_error("%s: %s", arc, strerror(errno)); rc = 1; }
                fclose(in);
            }
        } else if(cpio_entry(c, arc, &st, NULL, 0, NULL) < 0){ builtin_error("%s: %s", arc, strerror(errno)); rc = 1; }
    }
    free(arc);
    if(rc || !S_ISDIR(st.st_mode) || ctx->no_recurse) return rc;
    DIR *d = opendir(path);
    if(!d){ builtin_error("%s: %s", path, strerror(errno)); return 1; }
    struct dirent *de; char **names = NULL; size_t nn = 0, cap = 0;
    while((de = readdir(d)) != NULL){
        if(!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        if(nn == cap){ char **g = realloc(names, (cap = cap ? cap * 2 : 32) * sizeof *names); if(!g) break; names = g; }
        if(!(names[nn] = strdup(de->d_name))) break;
        nn++;
    }
    closedir(d);
    if(ctx->sort_names && nn) qsort(names, nn, sizeof *names, cmp_names);
    for(size_t i = 0; i < nn; i++){
        char *child = pax_path_join(path, names[i]);
        if(!child){ builtin_error("out of memory"); rc = 1; }
        else { rc |= cpio_write_path(c, child, ctx, 0); free(child); }
        free(names[i]);
    }
    free(names);
    return rc;
}

/* A gzip stream around the archive descriptor, shared by tar and cpio
   formats. Closing it finishes the compressed member and checks write errors. */
static ssize_t pax_gzwrite(void *cookie, const char *buf, size_t len){
    /* A zero-length cookie write is success. gzwrite(0) returns 0, and
       treating that as an error made fclose fail after a valid member. */
    if(len == 0) return 0;
    int n = gzwrite(cookie, buf, len > INT_MAX ? INT_MAX : (unsigned)len);
    return n > 0 ? n : -1;
}
static ssize_t pax_gzread(void *cookie, char *buf, size_t len){
    return gzread(cookie, buf, len > INT_MAX ? INT_MAX : (unsigned)len);
}
static int pax_gzclose(void *cookie){
    if(gzclose(cookie) == Z_OK) return 0;
    builtin_error("gzip archive I/O error"); return -1;
}
/* pax -j: the archive through libbz2 instead of gzip. */
static int pax_use_bzip2;
int bashos_pax_pipe_ignored(void){
    struct sigaction now;
    return !sigaction(SIGPIPE, NULL, &now) && now.sa_handler == SIG_IGN;
}

/* A write of the (de)compressor failed. tar's is a program of its own, which
   a closed pipe ends. */
static void pax_filter_failed(void){
    if(errno != EPIPE) builtin_error("write: %s", strerror(errno));
    else {
        builtin_error("Child returned status 141");
        builtin_error("Error is not recoverable: exiting now");
    }
}

static int pax_write_all(int fd, const char *buf, size_t n){
    while(n){
        ssize_t w = write(fd, buf, n);
        if(w < 0){ if(errno == EINTR) continue; return -1; }
        buf += w; n -= (size_t)w;
    }
    return 0;
}
struct pax_bz { int fd, writing, end; bz_stream s; char buf[65536]; };
static int pax_bz_flush(struct pax_bz *b, int action){
    for(;;){
        b->s.next_out = b->buf; b->s.avail_out = sizeof b->buf;
        int r = BZ2_bzCompress(&b->s, action);
        size_t n = sizeof b->buf - b->s.avail_out;
        if(pax_write_all(b->fd, b->buf, n) < 0) return -1;
        if(action == BZ_RUN) return r == BZ_RUN_OK ? 0 : -1;
        if(r == BZ_STREAM_END) return 0;
        if(r != BZ_FINISH_OK) return -1;
    }
}
static ssize_t pax_bzwrite(void *cookie, const char *buf, size_t len){
    struct pax_bz *b = cookie;
    b->s.next_in = (char *)buf; b->s.avail_in = len > UINT_MAX ? UINT_MAX : (unsigned)len;
    while(b->s.avail_in) if(pax_bz_flush(b, BZ_RUN) < 0){ errno = EIO; return -1; }
    return (ssize_t)(len > UINT_MAX ? UINT_MAX : len);
}
static char pax_bz_in[65536];
/* After a stream's end: go on with the next one, as pbzip2 and cat make
   them. Anything else there ends the data, as bzip2 itself has it. */
static int pax_bz_next(struct pax_bz *b){
    while(b->s.avail_in < 3){
        memmove(pax_bz_in, b->s.next_in, b->s.avail_in);
        ssize_t n = read(b->fd, pax_bz_in + b->s.avail_in, sizeof pax_bz_in - b->s.avail_in);
        if(n < 0){ if(errno == EINTR) continue; return -1; }
        b->s.next_in = pax_bz_in; b->s.avail_in += (unsigned)n;
        if(n == 0) break;
    }
    char *in = b->s.next_in; unsigned left = b->s.avail_in;
    if(left < 3 || memcmp(in, "BZh", 3)){
        if(left) builtin_error("bzip2 archive: trailing garbage after EOF ignored");
        b->end = 1; return 0;
    }
    char *out = b->s.next_out; unsigned room = b->s.avail_out;
    BZ2_bzDecompressEnd(&b->s);
    memset(&b->s, 0, sizeof b->s);
    if(BZ2_bzDecompressInit(&b->s, 0, 0) != BZ_OK){ b->end = 1; errno = ENOMEM; return -1; }
    b->s.next_in = in; b->s.avail_in = left; b->s.next_out = out; b->s.avail_out = room;
    return 0;
}
static ssize_t pax_bzread(void *cookie, char *buf, size_t len){
    struct pax_bz *b = cookie;
    b->s.next_out = buf; b->s.avail_out = len > UINT_MAX ? UINT_MAX : (unsigned)len;
    while(b->s.avail_out == (len > UINT_MAX ? UINT_MAX : (unsigned)len) && !b->end){
        if(!b->s.avail_in){
            ssize_t n = read(b->fd, pax_bz_in, sizeof pax_bz_in);
            if(n < 0){ if(errno == EINTR) continue; return -1; }
            if(n == 0){ builtin_error("bzip2 archive: unexpected end of file"); errno = EIO; return -1; }
            b->s.next_in = pax_bz_in; b->s.avail_in = (unsigned)n;
        }
        int r = BZ2_bzDecompress(&b->s);
        if(r == BZ_STREAM_END){ if(pax_bz_next(b) < 0) return -1; }
        else if(r != BZ_OK){ builtin_error("bzip2 archive: data is corrupt"); errno = EIO; return -1; }
    }
    return (ssize_t)((len > UINT_MAX ? UINT_MAX : len) - b->s.avail_out);
}
static int pax_bzclose(void *cookie){
    struct pax_bz *b = cookie;
    int rc = 0;
    if(b->writing){ b->s.avail_in = 0; rc = pax_bz_flush(b, BZ_FINISH); BZ2_bzCompressEnd(&b->s); }
    else BZ2_bzDecompressEnd(&b->s);
    if(close(b->fd) < 0) rc = -1;
    free(b);
    if(rc) builtin_error("bzip2 archive I/O error");
    return rc;
}
static FILE *pax_bz_open(int fd, int writing){
    struct pax_bz *b = calloc(1, sizeof *b);
    if(!b){ close(fd); errno = ENOMEM; return NULL; }
    b->fd = fd; b->writing = writing;
    int r = writing ? BZ2_bzCompressInit(&b->s, 9, 0, 0) : BZ2_bzDecompressInit(&b->s, 0, 0);
    if(r != BZ_OK){ free(b); close(fd); errno = ENOMEM; return NULL; }
    if(!writing){
        unsigned char m[3];
        ssize_t n = pread(fd, m, 3, 0);
        if(n == 3 && memcmp(m, "BZh", 3)){ BZ2_bzDecompressEnd(&b->s); free(b); close(fd); errno = EINVAL; return NULL; }
    }
    cookie_io_functions_t io = { .read = pax_bzread, .write = pax_bzwrite, .close = pax_bzclose };
    FILE *f = fopencookie(b, writing ? "w" : "r", io);
    if(!f){ if(writing) BZ2_bzCompressEnd(&b->s); else BZ2_bzDecompressEnd(&b->s); close(fd); free(b); }
    return f;
}

/* tar --use-compress-program: copy IN to OUT through an external program.
   Writing runs `/bin/sh -c PROGRAM`. Reading splits PROGRAM on spaces and
   runs it with -d added. Returns 0, or -1 after the failure is reported. */
int bashos_pax_program(int in, int out, const char *program, int decode){
    bos_child_wait waiting;
    pid_t pid;
    int status;
    if(bos_child_wait_begin(&waiting) < 0){
        builtin_error("cannot run compressor: %s", strerror(errno));
        return -1;
    }
    fflush(stdout);
    fflush(stderr);
    pid = fork();
    if(pid < 0){
        int err = errno;
        bos_child_wait_end(&waiting);
        builtin_error("cannot run compressor: %s", strerror(err));
        return -1;
    }
    if(pid == 0){
        bos_child_wait_child(&waiting);
        if(dup2(in, STDIN_FILENO) < 0 || dup2(out, STDOUT_FILENO) < 0) _exit(2);
        if(in > STDERR_FILENO) close(in);
        if(out > STDERR_FILENO && out != in) close(out);
        if(!decode){
            execl("/bin/sh", "/bin/sh", "-c", program, (char *)NULL);
            fprintf(stderr, "tar (child): /bin/sh: Cannot exec: %s\n", strerror(errno));
            fprintf(stderr, "tar (child): Error is not recoverable: exiting now\n");
            _exit(2);
        } else {
            char *copy = strdup(program ? program : "");
            char *argv[64];
            int argc = 0;
            char *p;
            if(!copy) _exit(2);
            for(p = copy; *p && argc < 62; ){
                while(*p == ' ' || *p == '\t') p++;
                if(!*p) break;
                argv[argc++] = p;
                while(*p && *p != ' ' && *p != '\t') p++;
                if(*p) *p++ = 0;
            }
            if(!argc){
                fprintf(stderr, "tar (child): %s: Cannot exec: %s\n", program, strerror(ENOENT));
                fprintf(stderr, "tar (child): Error is not recoverable: exiting now\n");
                _exit(2);
            }
            argv[argc++] = "-d";
            argv[argc] = NULL;
            execvp(argv[0], argv);
            fprintf(stderr, "tar (child): %s: Cannot exec: %s\n", program, strerror(errno));
            fprintf(stderr, "tar (child): Error is not recoverable: exiting now\n");
            _exit(2);
        }
    }
    int waited;
    while((waited = bos_waitpid(pid, &status, 0)) < 0 && errno == EINTR) ;
    bos_child_wait_end(&waiting);
    if(waited < 0){
        builtin_error("cannot run compressor: %s", strerror(errno));
        return -1;
    }
    if(WIFSIGNALED(status)){
        builtin_error("Child died with signal %d", WTERMSIG(status));
        builtin_error("Error is not recoverable: exiting now");
        return -1;
    }
    if(WEXITSTATUS(status) != 0){
        builtin_error("Child returned status %d", WEXITSTATUS(status));
        builtin_error("Error is not recoverable: exiting now");
        return -1;
    }
    return 0;
}

/* tar --zstd: copy IN to OUT through libzstd. Returns 0, or -1 after an
   error has been reported. Level 3 and a content checksum match zstd's
   own defaults. */
int bashos_pax_zstd(int in, int out, int encode){
    unsigned char inbuf[65536], outbuf[65536];
    int rc = 0;
    if(encode){
        ZSTD_CStream *cctx = ZSTD_createCStream();
        size_t set;
        if(!cctx){ builtin_error("zstd archive: %s", strerror(ENOMEM)); return -1; }
        set = ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, ZSTD_CLEVEL_DEFAULT);
        if(!ZSTD_isError(set)) set = ZSTD_CCtx_setParameter(cctx, ZSTD_c_checksumFlag, 1);
        if(ZSTD_isError(set)){
            builtin_error("zstd archive: I/O error"); ZSTD_freeCStream(cctx); return -1;
        }
        for(;;){
            ssize_t n;
            ZSTD_inBuffer input;
            ZSTD_EndDirective how;
            size_t rem = 1;
            do n = read(in, inbuf, sizeof inbuf); while(n < 0 && errno == EINTR);
            if(n < 0){ builtin_error("zstd archive: %s", strerror(errno)); rc = -1; break; }
            input = (ZSTD_inBuffer){ inbuf, (size_t)n, 0 };
            how = n ? ZSTD_e_continue : ZSTD_e_end;
            do {
                ZSTD_outBuffer output = { outbuf, sizeof outbuf, 0 };
                rem = ZSTD_compressStream2(cctx, &output, &input, how);
                if(ZSTD_isError(rem)){ builtin_error("zstd archive: I/O error"); rc = -1; break; }
                if(output.pos && pax_write_all(out, (char *)outbuf, output.pos) < 0){
                    pax_filter_failed(); rc = -1; break;
                }
            } while(!rc && (how == ZSTD_e_end ? rem != 0 : input.pos < input.size));
            if(rc || n == 0) break;
        }
        ZSTD_freeCStream(cctx);
        return rc;
    }
    ZSTD_DStream *dctx = ZSTD_createDStream();
    size_t hint = 1;
    if(!dctx){ builtin_error("zstd archive: %s", strerror(ENOMEM)); return -1; }
    for(;;){
        ssize_t n;
        ZSTD_inBuffer input;
        do n = read(in, inbuf, sizeof inbuf); while(n < 0 && errno == EINTR);
        if(n < 0){ builtin_error("zstd archive: %s", strerror(errno)); rc = -1; break; }
        if(n == 0) break;
        input = (ZSTD_inBuffer){ inbuf, (size_t)n, 0 };
        while(input.pos < input.size){
            size_t before = input.pos;
            ZSTD_outBuffer output = { outbuf, sizeof outbuf, 0 };
            hint = ZSTD_decompressStream(dctx, &output, &input);
            if(ZSTD_isError(hint)){ builtin_error("zstd archive: data is corrupt"); rc = -1; break; }
            if(output.pos && pax_write_all(out, (char *)outbuf, output.pos) < 0){
                pax_filter_failed(); rc = -1; break;
            }
            if(input.pos == before && output.pos == 0){
                builtin_error("zstd archive: data is corrupt"); rc = -1; break;
            }
        }
        if(rc) break;
    }
    if(!rc && hint){ builtin_error("zstd archive: data is corrupt"); rc = -1; }
    ZSTD_freeDStream(dctx);
    return rc;
}

/* tar -J: copy IN to OUT through liblzma. Returns 0, or -1 after an error
   has been reported. */
int bashos_pax_xz(int in, int out, int encode){
    lzma_stream strm = LZMA_STREAM_INIT;
    lzma_ret init = encode ? lzma_easy_encoder(&strm, 6, LZMA_CHECK_CRC64)
                           : lzma_stream_decoder(&strm, UINT64_MAX, LZMA_CONCATENATED);
    if(init != LZMA_OK){
        builtin_error("xz archive: %s", init == LZMA_MEM_ERROR ? strerror(ENOMEM) : "not in xz format");
        return -1;
    }
    unsigned char inbuf[65536], outbuf[65536];
    lzma_action action = LZMA_RUN;
    int rc = 0;
    for(;;){
        if(!strm.avail_in && action != LZMA_FINISH){
            ssize_t n;
            do n = read(in, inbuf, sizeof inbuf); while(n < 0 && errno == EINTR);
            if(n < 0){ builtin_error("xz archive: %s", strerror(errno)); rc = -1; break; }
            strm.next_in = inbuf; strm.avail_in = (size_t)n;
            if(n == 0) action = LZMA_FINISH;
        }
        strm.next_out = outbuf; strm.avail_out = sizeof outbuf;
        lzma_ret ret = lzma_code(&strm, action);
        size_t produced = sizeof outbuf - strm.avail_out;
        if(produced && pax_write_all(out, (char *)outbuf, produced) < 0){
            pax_filter_failed(); rc = -1; break;
        }
        if(ret == LZMA_STREAM_END) break;
        if(ret != LZMA_OK){
            builtin_error("xz archive: %s",
                ret == LZMA_FORMAT_ERROR || ret == LZMA_DATA_ERROR || ret == LZMA_BUF_ERROR
                    ? "data is corrupt" : "I/O error");
            rc = -1; break;
        }
    }
    lzma_end(&strm);
    return rc;
}

/* tar -j: copy IN to OUT through libbz2. Returns 0, or -1 after an error
   has been reported. */
int bashos_pax_bzip2(int in, int out, int encode){
    int fd = dup(encode ? out : in);
    FILE *z = fd < 0 ? NULL : pax_bz_open(fd, encode);
    if(!z){ builtin_error("bzip2 archive: %s", errno == EINVAL ? "not in bzip2 format" : strerror(errno)); return -1; }
    char buf[65536];
    int rc = 0;
    for(;;){
        errno = 0;
        ssize_t n = encode ? read(in, buf, sizeof buf) : (ssize_t)fread(buf, 1, sizeof buf, z);
        if(n < 0 && errno == EINTR) continue;
        if(n < 0 || (!encode && ferror(z))) rc = -1;
        if(n <= 0) break;
        if(encode ? fwrite(buf, 1, (size_t)n, z) != (size_t)n : pax_write_all(out, buf, (size_t)n) < 0){
            pax_filter_failed(); rc = -1; break;
        }
        if(rc) break;
    }
    if(fclose(z)) rc = -1;
    return rc;
}

static FILE *pax_gzip_open(const char *archive, int writing){
    int fd = archive ? open(archive, writing ? O_WRONLY|O_CREAT|O_TRUNC : O_RDONLY, 0666)
                     : dup(writing ? STDOUT_FILENO : STDIN_FILENO);
    if(fd < 0) return NULL;
    if(pax_use_bzip2) return pax_bz_open(fd, writing);
    gzFile gz = gzdopen(fd, writing ? "wb" : "rb");
    if(!gz){ close(fd); errno = ENOMEM; return NULL; }
    if(!writing && gzdirect(gz)){ gzclose(gz); errno = EINVAL; return NULL; }
    cookie_io_functions_t io = { .read = pax_gzread, .write = pax_gzwrite, .close = pax_gzclose };
    FILE *f = fopencookie(gz, writing ? "w" : "r", io);
    if(!f) gzclose(gz);
    return f;
}

static int pax_cpio_write(const char *archive, char **files, size_t nfiles, struct bashos_pax_write_context *ctx,
                          int fmt, unsigned long long record, int verbose, int gzip){
    FILE *out = gzip ? pax_gzip_open(archive, 1) : archive ? fopen(archive, "wb") : stdout;
    if(!out){ builtin_error("%s: %s", archive ? archive : "stdout", strerror(errno)); return EXECUTION_FAILURE; }
    struct pax_cpio_out c = { out, fmt, 0, 0 };
    int rc = 0;
    if(fmt == PAX_CPIO_AR && cpio_put(&c, "!<arch>\n", 8) < 0) rc = 1;
    for(size_t i = 0; i < nfiles; i++) rc |= cpio_write_path(&c, files[i], ctx, 1);
    struct stat tst; memset(&tst, 0, sizeof tst); tst.st_nlink = 1;
    if(fmt != PAX_CPIO_AR && cpio_entry(&c, "TRAILER!!!", &tst, NULL, 0, NULL) < 0) rc = 1;
    static const char zero[512];
    while(fmt != PAX_CPIO_AR && c.pos % record){ size_t k = (size_t)(record - c.pos % record); if(cpio_put(&c, zero, k > sizeof zero ? sizeof zero : k) < 0){ rc = 1; break; } }
    if(verbose){
        fflush(stdout);
        fprintf(stderr, "%s: %s vol 1, %llu files, 0 bytes read, %llu bytes written.\n",
                this_command_name, pax_cpio_name(fmt), ctx->written, c.pos);
    }
    bashos_pax_write_clear(ctx);
    if(out != stdout){ if(fclose(out)) rc = 1; } else fflush(stdout);
    return rc ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* Reading: each cpio entry becomes a ustar member in a temporary file
   that the tar reader then lists or extracts. A later entry for an inode
   already seen becomes a hard link to the first name; GNU cpio's newc
   style, with the data on the last link only, is handled too. */
struct cpio_seen { unsigned long long dev, ino; char *name; int has_data; struct cpio_seen *next; };

static int cpio_tar_member(FILE *t, const char *name, struct stat *st, char type, const char *link,
                           FILE *in, unsigned long long size){
    int long_name = !ustar_name_ok(name), long_link = link && strlen(link) > 100;
    hdr_format = BASHOS_PAX_FMT_DEFAULT;
    hdr_uname = owner_name(st->st_uid); hdr_gname = group_name(st->st_gid);
    if(type != '0') st->st_size = 0; else st->st_size = (off_t)size;
    int numext = pax_numeric_ext(st, type == '0');
    if(emit_ext(NULL, t, BASHOS_PAX_FMT_DEFAULT, name, long_name, link, long_link, st, numext, NULL, 0, 0) < 0) return -1;
    if(write_header(t, long_name ? pax_fallback_name(name) : name, st, type, long_link ? "" : link) < 0) return -1;
    if(type != '0') return 0;
    char buf[8192]; unsigned long long left = size;
    while(left){
        size_t n = fread(buf, 1, left < sizeof buf ? (size_t)left : sizeof buf, in);
        if(!n) return -2;
        fwrite(buf, 1, n, t); left -= n;
    }
    static const char zero[512];
    if(size % 512) fwrite(zero, 1, 512 - size % 512, t);
    return 0;
}

static int cpio_skip(FILE *in, unsigned long long *pos, unsigned align){
    while(*pos % align){ if(getc(in) == EOF) return -1; ++*pos; }
    return 0;
}

static unsigned long long cpio_num(const char *s, size_t n, int base){
    char b[16]; memcpy(b, s, n); b[n] = 0;
    return strtoull(b, NULL, base);
}

/* Convert the cpio archive on IN (whose first 6 bytes, MAGIC, were read)
   into a ustar stream on T. Returns 0, or -1 after reporting an error. */
static int cpio_to_tar(FILE *in, const unsigned char *magic, FILE *t, int *fmt_out, unsigned long long *nread){
    unsigned long long pos = 6;
    int fmt = !memcmp(magic, "070707", 6) ? PAX_CPIO_ODC : !memcmp(magic, "070701", 6) ? PAX_CPIO_NEWC :
              !memcmp(magic, "070702", 6) ? PAX_CPIO_CRC : PAX_CPIO_BIN;
    int swap = fmt == PAX_CPIO_BIN && magic[0] == 0x71 && magic[1] == 0xc7;
    *fmt_out = fmt;
    struct cpio_seen *seen = NULL;
    struct deferred { char *name; unsigned long long dev, ino; struct deferred *next; } *defer = NULL;
    int rc = 0, first = 1;
    for(;;){
        char h[110]; unsigned long long dev, ino, mode, uid, gid, nlink, rdev = 0, rmaj = 0, rmin = 0, namesize;
        unsigned long long size, mtime;
        if(!first){
            if(fread(h, 1, 6, in) != 6){ builtin_error("archive truncated: no cpio trailer"); rc = -1; break; }
            pos += 6;
            if(fmt == PAX_CPIO_BIN ? !((unsigned char)h[0] == 0xc7 && (unsigned char)h[1] == 0x71) &&
                                      !((unsigned char)h[0] == 0x71 && (unsigned char)h[1] == 0xc7)
                                   : memcmp(h, magic, 6)){
                builtin_error("bad cpio header magic"); rc = -1; break;
            }
        } else memcpy(h, magic, 6);
        first = 0;
        if(fmt == PAX_CPIO_ODC){
            if(fread(h + 6, 1, 70, in) != 70){ builtin_error("archive truncated in cpio header"); rc = -1; break; }
            pos += 70;
            dev = cpio_num(h+6, 6, 8); ino = cpio_num(h+12, 6, 8); mode = cpio_num(h+18, 6, 8);
            uid = cpio_num(h+24, 6, 8); gid = cpio_num(h+30, 6, 8); nlink = cpio_num(h+36, 6, 8);
            rdev = cpio_num(h+42, 6, 8); mtime = cpio_num(h+48, 11, 8); namesize = cpio_num(h+59, 6, 8);
            size = cpio_num(h+65, 11, 8);
            rmaj = major(rdev); rmin = minor(rdev);
        } else if(fmt == PAX_CPIO_BIN){
            unsigned char b[26]; memcpy(b, h, 6);
            if(fread(b + 6, 1, 20, in) != 20){ builtin_error("archive truncated in cpio header"); rc = -1; break; }
            pos += 20;
            unsigned short v[13];
            for(int i = 0; i < 13; i++) v[i] = swap ? (unsigned short)(b[2*i] << 8 | b[2*i+1])
                                                    : (unsigned short)(b[2*i] | b[2*i+1] << 8);
            dev = v[1]; ino = v[2]; mode = v[3]; uid = v[4]; gid = v[5]; nlink = v[6]; rdev = v[7];
            mtime = (unsigned long long)v[8] << 16 | v[9]; namesize = v[10]; size = (unsigned long long)v[11] << 16 | v[12];
            rmaj = major(rdev); rmin = minor(rdev);
        } else {
            if(fread(h + 6, 1, 104, in) != 104){ builtin_error("archive truncated in cpio header"); rc = -1; break; }
            pos += 104;
            ino = cpio_num(h+6, 8, 16); mode = cpio_num(h+14, 8, 16); uid = cpio_num(h+22, 8, 16);
            gid = cpio_num(h+30, 8, 16); nlink = cpio_num(h+38, 8, 16); mtime = cpio_num(h+46, 8, 16);
            size = cpio_num(h+54, 8, 16);
            dev = makedev(cpio_num(h+62, 8, 16), cpio_num(h+70, 8, 16));
            rmaj = cpio_num(h+78, 8, 16); rmin = cpio_num(h+86, 8, 16);
            namesize = cpio_num(h+94, 8, 16);
        }
        if(!namesize || namesize > 65536){ builtin_error("bad cpio name size"); rc = -1; break; }
        char *name = malloc(namesize + 1);
        if(!name || fread(name, 1, namesize, in) != namesize){ free(name); builtin_error("archive truncated in cpio name"); rc = -1; break; }
        name[namesize] = 0; pos += namesize;
        if(cpio_skip(in, &pos, fmt == PAX_CPIO_BIN ? 2 : fmt == PAX_CPIO_ODC ? 1 : 4) < 0){ free(name); rc = -1; break; }
        if(!strcmp(name, "TRAILER!!!")){ free(name); break; }
        struct stat st; memset(&st, 0, sizeof st);
        st.st_mode = (mode_t)mode; st.st_uid = (uid_t)uid; st.st_gid = (gid_t)gid;
        st.st_mtime = (time_t)mtime; st.st_rdev = makedev(rmaj, rmin); st.st_nlink = (nlink_t)nlink;
        char type = S_ISDIR(mode) ? '5' : S_ISLNK(mode) ? '2' : S_ISCHR(mode) ? '3' : S_ISBLK(mode) ? '4' :
                    S_ISFIFO(mode) ? '6' : '0';
        char *link = NULL;
        int r = 0;
        if(type == '2'){
            link = malloc(size + 1);
            if(!link || fread(link, 1, size, in) != size){ free(link); free(name); builtin_error("archive truncated in cpio data"); rc = -1; break; }
            link[size] = 0; pos += size;
            r = cpio_tar_member(t, name, &st, '2', link, in, 0);
            free(link);
        } else if(type == '0' && nlink > 1){
            struct cpio_seen *sn = seen;
            while(sn && !(sn->dev == dev && sn->ino == ino)) sn = sn->next;
            if(sn && sn->has_data){
                r = cpio_tar_member(t, name, &st, '1', sn->name, in, 0);
                for(unsigned long long k = 0; k < size; k++) getc(in);
                pos += size;
            } else if(size == 0 && fmt != PAX_CPIO_ODC && fmt != PAX_CPIO_BIN){
                struct deferred *d = malloc(sizeof *d);
                if(d){ d->name = strdup(name); d->dev = dev; d->ino = ino; d->next = defer; defer = d; }
            } else {
                r = cpio_tar_member(t, name, &st, '0', NULL, in, size);
                pos += size;
                if(!sn && (sn = calloc(1, sizeof *sn))){ sn->dev = dev; sn->ino = ino; sn->name = strdup(name); sn->next = seen; seen = sn; }
                if(sn){ sn->has_data = 1; if(!sn->name) sn->name = strdup(name); }
                for(struct deferred **dp = &defer; *dp; ){
                    struct deferred *d = *dp;
                    if(d->dev == dev && d->ino == ino){
                        if(r == 0) r = cpio_tar_member(t, d->name, &st, '1', name, in, 0);
                        *dp = d->next; free(d->name); free(d);
                    } else dp = &d->next;
                }
            }
        } else {
            r = cpio_tar_member(t, name, &st, type, NULL, in, type == '0' ? size : 0);
            if(type != '0') for(unsigned long long k = 0; k < size; k++) getc(in);
            pos += size;
        }
        free(name);
        if(r == -2){ builtin_error("archive truncated in cpio data"); rc = -1; break; }
        if(r < 0){ rc = -1; break; }
        if(cpio_skip(in, &pos, fmt == PAX_CPIO_BIN ? 2 : fmt == PAX_CPIO_ODC ? 1 : 4) < 0){ builtin_error("archive truncated in cpio data"); rc = -1; break; }
    }
    /* Names whose data never came: empty files. */
    while(defer){
        struct deferred *d = defer; defer = d->next;
        struct stat st; memset(&st, 0, sizeof st); st.st_mode = S_IFREG | 0644;
        if(!rc) cpio_tar_member(t, d->name, &st, '0', NULL, in, 0);
        free(d->name); free(d);
    }
    while(seen){ struct cpio_seen *n = seen->next; free(seen->name); free(seen); seen = n; }
    static const char zero[1024];
    fwrite(zero, 1, sizeof zero, t);
    hdr_uname = hdr_gname = NULL;
    *nread = (pos + 5119) / 5120 * 5120;
    return rc;
}

/* A stream that first returns bytes already read, then the rest of F. */
/* glibc's cookie seek takes off64_t *, musl's takes off_t * (always 64-bit there). */
#ifdef __GLIBC__
typedef off64_t pax_cookie_off;
#else
typedef off_t pax_cookie_off;
#endif
struct pax_pushback { const unsigned char *b; size_t n, at; FILE *f; pax_cookie_off total; };
static ssize_t pax_pushback_read(void *c, char *buf, size_t size){
    struct pax_pushback *p = c;
    ssize_t k;
    if(p->at < p->n){
        k = (ssize_t)(p->n - p->at < size ? p->n - p->at : size);
        memcpy(buf, p->b + p->at, (size_t)k); p->at += (size_t)k;
    } else k = (ssize_t)fread(buf, 1, size, p->f);
    p->total += k;
    return k;
}
/* Only ftello: the position is what has been read. */
static int pax_pushback_seek(void *c, pax_cookie_off *off, int whence){
    struct pax_pushback *p = c;
    if(whence != SEEK_CUR || *off){ errno = ESPIPE; return -1; }
    *off = p->total;
    return 0;
}

static int pax_list_extract(const char *archive, struct bashos_pax_read_options *options, int gzip){
    if(archive && !strcmp(archive, "-")) archive = NULL;
    FILE *f;
    if(gzip) f = pax_gzip_open(archive, 0);
    else if(archive) f = fopen(archive, "rb");
    else {
        /* Keep archive read-ahead and EOF state local to this invocation. */
        int fd = dup(STDIN_FILENO);
        f = fd < 0 ? NULL : fdopen(fd, "rb");
        if(!f && fd >= 0) close(fd);
    }
    if(!f){ builtin_error("%s: %s", archive ? archive : "stdin", strerror(errno)); return 1; }
    unsigned char magic[6];
    size_t got = fread(magic, 1, sizeof magic, f);
    int rc;
    if(got == 6 && (!memcmp(magic, "070707", 6) || !memcmp(magic, "070701", 6) || !memcmp(magic, "070702", 6) ||
                    (magic[0] == 0xc7 && magic[1] == 0x71) || (magic[0] == 0x71 && magic[1] == 0xc7))){
        FILE *t = tmpfile();
        int fmt = 0; unsigned long long nread = 0;
        if(!t){ builtin_error("temporary file: %s", strerror(errno)); rc = 1; }
        else {
            rc = cpio_to_tar(f, magic, t, &fmt, &nread) < 0;
            rewind(t);
            options->format_name = pax_cpio_name(fmt);
            options->read_bytes = nread;
            /* What converted before an error is still listed or extracted. */
            rc |= bashos_pax_read(t, options);
            fclose(t);
        }
    } else {
        struct pax_pushback pb = { magic, got, 0, f, 0 };
        cookie_io_functions_t io = { .read = pax_pushback_read, .seek = pax_pushback_seek };
        FILE *c = fopencookie(&pb, "r", io);
        if(!c){ builtin_error("%s", strerror(errno)); rc = 1; }
        else {
            struct stat ast;
            if(fstat(fileno(f), &ast) == 0 && S_ISREG(ast.st_mode)) options->archive_size = (unsigned long long)ast.st_size + 1;
            rc = bashos_pax_read(c, options);
            fclose(c);
        }
    }
    if(fclose(f)) rc = 1;
    return rc;
}

/* The pathnames pax -w and pax -rw read from stdin, one per line, when no
   file operand is given. */
static char **pax_stdin_names(size_t *n, int delimiter){
    char **v = NULL, *line = NULL; size_t cap = 0, lcap = 0; ssize_t len;
    *n = 0;
    while((len = getdelim(&line, &lcap, delimiter, stdin)) >= 0){
        if(len && line[len-1] == delimiter) line[--len] = 0;
        if(!len) continue;
        if(*n == cap){
            char **g = realloc(v, (cap = cap ? cap * 2 : 16) * sizeof *v);
            if(!g) break;
            v = g;
        }
        if(!(v[*n] = strdup(line))) break;
        ++*n;
    }
    free(line);
    return v;
}

/* -a: position OUT at the archive's end-of-archive marker (the first
   all-zero header block), so new members replace it. With ctx->update,
   remember each member's name and time for -u. */
int bashos_pax_seek_end(FILE *out, const char *archive, struct bashos_pax_write_context *ctx){
    unsigned char h[512];
    off_t pos = 0;
    char *pending = NULL;          /* path from a preceding 'x' or 'L' header */
    struct stat ast;
    int regular = fstat(fileno(out), &ast) == 0 && S_ISREG(ast.st_mode);
    off_t end = regular ? ast.st_size : 0;
    for(;;){
        if(fseeko(out, pos, SEEK_SET) < 0){ builtin_error("%s: %s", archive, strerror(errno)); free(pending); return -1; }
        size_t got = fread(h, 1, sizeof h, out);
        if(got == 0) break;                 /* empty archive or no marker */
        if(got != sizeof h){ builtin_error("%s: truncated archive", archive); free(pending); return -1; }
        if(zero_block(h)) break;
        if(!hdr_checksum_ok(h)){ builtin_error("%s: not a ustar archive", archive); free(pending); return -1; }
        unsigned long long sz = octal((char *)h+124, 12);
        char t = (char)h[156];
        if(ctx && ctx->update && (t == 'x' || t == 'L') && sz < (1ULL << 20)){
            char *body = NULL;
            if(read_padded_body(out, sz, &body) == 0){
                struct pax_meta m = {0};
                if(t == 'L'){ trim_gnu_long_body(body, sz); free(pending); pending = strdup(body); }
                else if(pax_parse_records(body, sz, &m, 0, 1, 0) >= 0 && (m.path || m.sparse_name)){
                    free(pending); pending = strdup(m.sparse_name ? m.sparse_name : m.path);
                }
                pax_meta_free(&m);
                free(body);
            }
        } else if(ctx && ctx->update && t != 'g'){
            char name[257]; name_from_hdr(name, h);
            if(remember_archived(ctx, pending ? pending : name, (time_t)octal((char *)h+136, 12), -1)){
                free(pending); return -1;
            }
            free(pending); pending = NULL;
        }
        if(t == '1' || t == '2' || t == '3' || t == '4' || t == '5' || t == '6') sz = 0;
        pos += 512 + (off_t)((sz + 511) / 512) * 512;
        /* A member cut short must not be filled up and followed by new ones. */
        if(sz && regular && pos > end){
            if(ctx && ctx->tar_words){
                builtin_error("Unexpected EOF in archive"); builtin_error("Error is not recoverable: exiting now");
            } else builtin_error("%s: truncated archive", archive);
            free(pending); return -2;
        }
    }
    free(pending);
    if(fseeko(out, pos, SEEK_SET) < 0){ builtin_error("%s: %s", archive, strerror(errno)); return -1; }
    return 0;
}

/* pax -w to a stream that is not a file: count what goes through. The
   first write error is kept (ERR, its errno) and fails every later write. */
struct pax_counted { FILE *to; unsigned long long n; int err; };
static ssize_t pax_counted_write(void *c, const char *buf, size_t n){
    struct pax_counted *pc = c;
    if(pc->err){ errno = pc->err; return -1; }
    errno = 0;
    size_t w = fwrite(buf, 1, n, pc->to);
    pc->n += w;
    /* Some C libraries count bytes whose write failed: check ferror too. */
    if(w != n || ferror(pc->to)){ pc->err = errno ? errno : EIO; return -1; }
    return (ssize_t)n;
}

/* pax -w for bashy-box's tar.sh (BASHOS_PAX_AS=tar): the archive could not
   be written. GNU tar's "ARCHIVE: Cannot write: REASON" and "Error is not
   recoverable" have been printed; tar.sh adds no closing line. */
#define PAX_TAR_WRITE_FATAL 3
/* pax -w for tar.sh: all is written, but a file changed meanwhile. */
#define PAX_TAR_CHANGED 4

/* RECORD: pad the archive to a whole number of these (pax's blocking,
   10240 bytes unless -b), or 0 to end after the two zero blocks. */
static int pax_write(const char *archive, char **files, size_t nfiles, struct bashos_pax_write_context *ctx,
                     int append, unsigned long long record, int verbose, int gzip){
    if(append && !archive){ builtin_error("-a needs -f ARCHIVE"); return EX_USAGE; }
    FILE *out = gzip ? pax_gzip_open(archive, 1) : archive ? fopen(archive, append ? "r+b" : "wb") : stdout;
    if(!out && append && errno == ENOENT) out = fopen(archive, "w+b");
    if(!out){ builtin_error("%s: %s", archive ? archive : "stdout", strerror(errno)); return EXECUTION_FAILURE; }
    int at = append ? bashos_pax_seek_end(out, archive, ctx) : 0;
    if(at < 0){
        fclose(out); bashos_pax_write_clear(ctx);
        return at == -2 && ctx->tar_words ? PAX_TAR_WRITE_FATAL : EXECUTION_FAILURE;
    }
    struct stat self;
    if(ctx->tar_words && fstat(fileno(out), &self) == 0 && S_ISREG(self.st_mode)){
        ctx->self_set = 1; ctx->self_dev = self.st_dev; ctx->self_ino = self.st_ino;
    }
    struct pax_counted counted = { out, 0, 0 };
    FILE *real = out;
    /* tar.sh: every archive write goes through the counter, which keeps the
       errno of the first one that fails for GNU tar's diagnostic. */
    int tar_check = ctx->tar_words && !gzip;
    /* The archive's size comes from its file position, or (stdout, gzip)
       from the counter. */
    int use_pos = real != stdout && !gzip;
    if(tar_check && real == stdout) clearerr(stdout);
    if(((out == stdout || gzip) && record) || tar_check){
        cookie_io_functions_t io = { .write = pax_counted_write };
        FILE *c = fopencookie(&counted, "w", io);
        if(!c){ if(out != stdout) fclose(out); builtin_error("out of memory"); return EXECUTION_FAILURE; }
        out = c;
    }
    int failed = 0;             /* pax: the errno of the first failed write */
    off_t start = use_pos ? ftello(real) : 0;
    if(start < 0) start = 0;
    int rc = 0;
    for(size_t i = 0; i < nfiles; i++){
        ctx->one_fs_have = 0;
        rc |= bashos_pax_write_member_context(out, files[i], ctx);
        if(!failed && ferror(out)) failed = errno ? errno : EIO;
        /* GNU tar stops at an archive write error. */
        if(tar_check && counted.err) break;
    }
    unsigned long long written = ctx->written;
    int changed = ctx->changed;
    bashos_pax_write_clear(ctx);
    unsigned char z[1024]; memset(z, 0, sizeof z);
    if(!counted.err) fwrite(z, 1, sizeof z, out);
    unsigned long long total = 0;
    if(record && !counted.err){
        fflush(out);
        off_t pos = use_pos ? ftello(real) : 0;
        total = use_pos ? (pos < 0 ? 0 : (unsigned long long)pos) : counted.n;
        static const unsigned char zero[512];
        /* A failed write leaves TOTAL off the 512-byte grid: stop there. */
        while(total % record && total % 512 == 0 && !ferror(out) && !counted.err &&
              fwrite(zero, 1, 512, out) == 512) total += 512;
        total -= (unsigned long long)start;
    }
    errno = 0;
    if(!ctx->tar_words && !failed && (fflush(out) || ferror(out))) failed = errno ? errno : EIO;
    if(out != real){ if(fclose(out)) rc = 1; out = real; }
    /* What the archive stream still holds fails here, if anywhere. */
    if(tar_check && !counted.err){
        errno = 0;
        if(fflush(real) || ferror(real)) counted.err = errno ? errno : EIO;
    }
    if(counted.err) rc = 1;
    if(verbose){
        fflush(stdout);
        fprintf(stderr, "%s: ustar vol 1, %llu files, 0 bytes read, %llu bytes written.\n",
                this_command_name, written, total);
    }
    errno = 0;
    if(out != stdout ? fclose(out) : fflush(stdout) || (!ctx->tar_words && ferror(stdout))){
        if(!failed) failed = errno ? errno : EIO;
        if(out != stdout) rc = 1;
    }
    if(failed && !ctx->tar_words){
        builtin_error("Failed write to archive volume: 1: %s", strerror(failed));
        if(real == stdout) clearerr(stdout);
        rc = 1;
    }
    if(tar_check && counted.err){
        if(counted.err == EPIPE && !bashos_pax_pipe_ignored()){ clearerr(stdout); return 141; }
        builtin_error("%s: Cannot write: %s", archive ? archive : "-", strerror(counted.err));
        builtin_error("Error is not recoverable: exiting now");
        if(real == stdout) clearerr(stdout);
        return PAX_TAR_WRITE_FATAL;
    }
    return rc ? EXECUTION_FAILURE : changed ? PAX_TAR_CHANGED : EXECUTION_SUCCESS;
}

static int copy_file_bytes(const char *src, const char *dst, const struct stat *st, int fresh_mtime){
    FILE *in = fopen(src, "rb");
    if(!in){ builtin_error("%s: %s", src, strerror(errno)); return 1; }
    mkpath_parents(dst, 0755);
    FILE *out = fopen(dst, "wb");
    if(!out){ builtin_error("%s: %s", dst, strerror(errno)); fclose(in); return 1; }
    unsigned char buf[8192]; size_t n; int rc = 0;
    while((n = fread(buf, 1, sizeof buf, in)) > 0){
        if(fwrite(buf, 1, n, out) != n){ builtin_error("%s: write: %s", dst, strerror(errno)); rc = 1; break; }
    }
    if(ferror(in)){ builtin_error("%s: read: %s", src, strerror(errno)); rc = 1; }
    fclose(in);
    if(fclose(out) != 0){ builtin_error("%s: close: %s", dst, strerror(errno)); rc = 1; }
    if(!rc){
        chmod(dst, st->st_mode & 0777);
        if(!fresh_mtime) set_mtime(dst, st->st_mtime, 0, 0);
    }
    return rc;
}

static int path_join3(char *out, size_t outsz, const char *a, const char *b){
    size_t al = strlen(a);
    int slash = (al && a[al-1] != '/');
    return snprintf(out, outsz, "%s%s%s", a, slash ? "/" : "", b) < (int)outsz ? 0 : -1;
}

/* pax -rw: -u, -k, -l, -v, and the hard links met so far (a name whose
   inode was already copied is linked to that copy). */
struct pax_copy_opts {
    const struct pax_owner_filter *owners;
    int update, keep_old, link, verbose, fresh_mtime, no_recurse, interactive;
    struct bashos_pax_xform *xforms;
    struct bashos_pax_hardlink *seen;
};

static int copy_tree(const char *src, const char *dstroot, struct pax_copy_opts *o){
    if(unsafe_path(src)){ builtin_error("%s: unsafe copy-mode path", src); return 1; }
    char *name = xform_apply(o->xforms, src, XF_REG);
    if(!name){ builtin_error("out of memory"); return 1; }
    int omit = !*name;
    if(!omit && unsafe_path(name)){
        builtin_error("%s: unsafe copy-mode path", name); free(name); return 1;
    }
    const char *selected_name = name;
    if(o->interactive && !pax_confirm_name(&selected_name)){ free(name); return 0; }
    if(!omit && unsafe_path(selected_name)){
        builtin_error("%s: unsafe copy-mode path", selected_name); free(name); return 1;
    }
    char *dst = pax_path_join(dstroot, selected_name);
    free(name);
    if(!dst){ builtin_error("out of memory"); return 1; }

    struct stat st, cur;
    if(lstat(src, &st) < 0){ builtin_error("Unable to access %s: %s", src, strerror(errno)); free(dst); return 1; }
    int selected = !omit && pax_owner_matches(o->owners, st.st_uid, st.st_gid);
    if(!selected && !S_ISDIR(st.st_mode)){ free(dst); return 0; }
    int exists = lstat(dst, &cur) == 0;
    if(selected && exists && cur.st_dev == st.st_dev && cur.st_ino == st.st_ino){
        if(o->link && !S_ISDIR(st.st_mode)){ free(dst); return 0; }
        builtin_error("Unable to copy %s, file would overwrite itself", dst);
        free(dst); return 1;
    }
    if(!S_ISDIR(st.st_mode) && exists && !S_ISDIR(cur.st_mode) &&
       (o->keep_old || (o->update && cur.st_mtime >= st.st_mtime))){ free(dst); return 0; }
    if(selected && o->verbose) fprintf(stderr, "%s\n", dst);
    if(S_ISDIR(st.st_mode)){
        if(selected && mkpath_parents(dst, 0755) < 0){ builtin_error("%s: mkdir parent: %s", dst, strerror(errno)); free(dst); return 1; }
        if(selected && mkdir(dst, st.st_mode & 0777) < 0 && errno != EEXIST){ builtin_error("%s: %s", dst, strerror(errno)); free(dst); return 1; }
        if(o->no_recurse){
            if(selected && !o->fresh_mtime) set_mtime(dst, st.st_mtime, 0, 0);
            free(dst); return 0;
        }
        DIR *d = opendir(src);
        if(!d){ builtin_error("%s: %s", src, strerror(errno)); free(dst); return 1; }
        int rc = 0; struct dirent *de;
        while((de = readdir(d)) != NULL){
            if(!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
            char *child = pax_path_join(src, de->d_name);
            if(!child){ builtin_error("out of memory"); rc = 1; continue; }
            rc |= copy_tree(child, dstroot, o);
            free(child);
        }
        closedir(d);
        if(selected && !o->fresh_mtime) set_mtime(dst, st.st_mtime, 0, 0);
        free(dst);
        return rc;
    }
    if(mkpath_parents(dst, 0755) < 0){ builtin_error("%s: mkdir parent: %s", dst, strerror(errno)); free(dst); return 1; }
    if(!S_ISLNK(st.st_mode)){
        /* -l: link the copy to the source; otherwise a second name of an
           inode already copied becomes a link to that copy. */
        const char *from = o->link ? src : NULL;
        if(!from && st.st_nlink > 1)
            for(struct bashos_pax_hardlink *l = o->seen; l; l = l->next)
                if(l->device == st.st_dev && l->inode == st.st_ino){ from = l->path; break; }
        if(from){
            if(exists) unlink(dst);
            if(link(from, dst) == 0){ free(dst); return 0; }
        }
        if(st.st_nlink > 1 && !o->link){
            struct bashos_pax_hardlink *e = malloc(sizeof *e);
            if(e && (e->path = strdup(dst))){ e->device = st.st_dev; e->inode = st.st_ino; e->next = o->seen; o->seen = e; }
            else free(e);
        }
    }
    if(S_ISLNK(st.st_mode)){
        char *tgt = pax_readlink_alloc(src);
        if(!tgt){ builtin_error("%s: readlink: %s", src, strerror(errno)); free(dst); return 1; }
        char *target = xform_apply(o->xforms, tgt, XF_SYM);
        free(tgt);
        if(!target){ builtin_error("out of memory"); free(dst); return 1; }
        if(unsafe_path(target)){
            builtin_error("%s: unsafe symlink target '%s'", src, target); free(target); free(dst); return 1;
        }
        unlink(dst);
        if(symlink(target, dst) < 0){
            builtin_error("%s: symlink: %s", dst, strerror(errno)); free(target); free(dst); return 1;
        }
        free(target);
        if(!o->fresh_mtime) set_mtime(dst, st.st_mtime, 0, 1);
        free(dst); return 0;
    }
    if(S_ISREG(st.st_mode)){
        if(exists) unlink(dst);
        int rc = copy_file_bytes(src, dst, &st, o->fresh_mtime);
        free(dst); return rc;
    }
    if(S_ISFIFO(st.st_mode) || S_ISCHR(st.st_mode) || S_ISBLK(st.st_mode)){
        /* Special files are made, never opened (a FIFO would block). */
        if(exists) unlink(dst);
        if(mknod(dst, st.st_mode & (S_IFMT | 0777), st.st_rdev) < 0){
            builtin_error("%s: %s", dst, strerror(errno)); free(dst); return 1;
        }
        if(!o->fresh_mtime) set_mtime(dst, st.st_mtime, 0, 0);
        free(dst); return 0;
    }
    builtin_error("%s: unsupported file type for copy mode", src);
    free(dst); return 1;
}

static int pax_copy(char **files, size_t n, const char *dstroot, struct pax_copy_opts *o){
    struct stat dstst;
    if(stat(dstroot, &dstst) < 0 || !S_ISDIR(dstst.st_mode)){
        builtin_error("%s: destination is not a directory", dstroot);
        return EXECUTION_FAILURE;
    }
    int rc = 0;
    for(size_t i = 0; i < n; i++) rc |= copy_tree(files[i], dstroot, o);
    while(o->seen){ struct bashos_pax_hardlink *next = o->seen->next; free(o->seen->path); free(o->seen); o->seen = next; }
    return rc ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
}

/* A format name (tar --format, pax -x): BASHOS_PAX_FMT_*, or -1. */
int bashos_pax_format(const char *name){
    if(!strcmp(name, "ustar") || !strcmp(name, "pax") || !strcmp(name, "posix")) return BASHOS_PAX_FMT_DEFAULT;
    if(!strcmp(name, "gnu")) return BASHOS_PAX_FMT_GNU;
    if(!strcmp(name, "oldgnu")) return BASHOS_PAX_FMT_OLDGNU;
    if(!strcmp(name, "v7")) return BASHOS_PAX_FMT_V7;
    return -1;
}

static int pax_number(const char *s, unsigned long long *out){
    char *end;
    if(*s < '0' || *s > '9') return -1;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if(errno || *end || v > 07777777ULL) return -1;
    *out = v;
    return 0;
}

/* The value of an option letter: the rest of its word (-fARCHIVE), else
   the next word (-f ARCHIVE, -wf ARCHIVE). */
static const char *pax_optarg(WORD_LIST **list, const char **c){
    const char *v = c[0] + 1;
    *c += strlen(*c) - 1;
    if(*v) return v;
    if(!(*list)->next) return NULL;
    *list = (*list)->next;
    return (*list)->word->word;
}

/* A uid or gid: decimal, at most 32 bits (uid_t). */
static int pax_id_number(const char *s, unsigned long long *out){
    char *end;
    if(*s < '0' || *s > '9') return -1;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if(errno || *end || v > 0xffffffffULL) return -1;
    *out = (unsigned long long)v;
    return 0;
}

static int pax_set_option(const char *kv, struct bashos_pax_write_context *writer,
                          const char **excl, unsigned char *excl_anchored, size_t *nexcl){
    int bad = 0;
    if(!strncmp(kv, "mtime:=", 7)) bad = bashos_pax_set_mtime(writer, kv + 7) < 0;
    /* Ids and names beyond the ustar fields are written as each format
       allows (base-256, pax records); --format=ustar refuses the ids. */
    else if(!strncmp(kv, "uid:=", 5)) { bad = pax_id_number(kv + 5, &writer->uid) < 0; writer->override_uid = 1; }
    else if(!strncmp(kv, "gid:=", 5)) { bad = pax_id_number(kv + 5, &writer->gid) < 0; writer->override_gid = 1; }
    else if(!strncmp(kv, "uname:=", 7)) { bad = strlen(kv + 7) >= sizeof writer->uname; snprintf(writer->uname, sizeof writer->uname, "%s", kv + 7); writer->set_uname = 1; }
    else if(!strncmp(kv, "gname:=", 7)) { bad = strlen(kv + 7) >= sizeof writer->gname; snprintf(writer->gname, sizeof writer->gname, "%s", kv + 7); writer->set_gname = 1; }
    else if(!strncmp(kv, "pax-option:=", 12)) return bashos_pax_keywords(writer, kv + 12);
    else if(!strncmp(kv, "owner-map:=", 11)) return bashos_pax_owner_map(writer, kv + 11);
    else if(!strncmp(kv, "group-map:=", 11)) return bashos_pax_group_map(writer, kv + 11);
    else if(!strcmp(kv, "numeric-owner")) writer->numeric_owner = 1;
    else if(!strcmp(kv, "write_opt=nodir")) writer->omit_dirs = 1;
    else if(!strcmp(kv, "write_opt=dir")) writer->omit_dirs = 0;
    else if(!strcmp(kv, "xattrs")) writer->xattrs = 1;
    else if(!strncmp(kv, "xattr-exclude:=", 15)){
        bad = writer->nxattr_exclude == 32 || !kv[15];
        if(!bad) writer->xattr_exclude[writer->nxattr_exclude++] = kv + 15;
    }
    else if(!strncmp(kv, "xattr-include:=", 15)){
        bad = writer->nxattr_include == 32 || !kv[15];
        if(!bad) writer->xattr_include[writer->nxattr_include++] = kv + 15;
    }
    else if(!strcmp(kv, "clamp-mtime")) writer->clamp_mtime = 1;
    else if(!strncmp(kv, "exclude:=", 9)) { bad = *nexcl == 64 || !kv[9]; if(!bad){ excl_anchored[*nexcl] = 0; excl[(*nexcl)++] = kv + 9; } }
    else if(!strncmp(kv, "exclude-anchored:=", 18)) { bad = *nexcl == 64 || !kv[18]; if(!bad){ excl_anchored[*nexcl] = 1; excl[(*nexcl)++] = kv + 18; } }
    else if(!strncmp(kv, "exclude-ignore:=", 16)) return bashos_pax_add_rule_file(writer, kv + 16, 0);
    else if(!strncmp(kv, "exclude-tag-all:=", 17)) return bashos_pax_add_rule_file(writer, kv + 17, 1);
    else if(!strcmp(kv, "sort:=name")) writer->sort_names = 1;
    else if(!strcmp(kv, "sort:=none")) writer->sort_names = 0;
    else if(!strncmp(kv, "transform:=", 11)) return bashos_pax_xform_add(&writer->xforms, kv + 11);
    else if(!strcmp(kv, "hard-dereference")) writer->hard_dereference = 1;
    else if(!strcmp(kv, "strip-slash")) writer->strip_slash = 1;
    else if(!strcmp(kv, "sparse")) writer->sparse = 1;
    else if(!strcmp(kv, "acls")) writer->acls = 1;
    else if(!strcmp(kv, "no-wildcards-match-slash")) writer->no_match_slash = 1;
    else if(!strcmp(kv, "ignore-failed-read")) writer->ignore_failed_read = 1;
    else if(!strcmp(kv, "no-failed-read-warning")) writer->quiet_failed_read = 1;
    else bad = 1;
    /* Every keyword above, in the order of the chain. */
    if(bad) builtin_error("-o requires mtime:=EPOCH, uid:=N, gid:=N, uname:=NAME, gname:=NAME, pax-option:=SPEC, "
                          "owner-map:=FILE, group-map:=FILE, numeric-owner, write_opt=nodir|dir, xattrs, clamp-mtime, "
                          "exclude:=PATTERN, exclude-anchored:=PATTERN, exclude-ignore:=FILE, exclude-tag-all:=FILE, sort:=name|none, "
                          "xattr-exclude:=PATTERN, xattr-include:=PATTERN, "
                          "transform:=s/RE/REPL/, hard-dereference, strip-slash, sparse, acls, no-wildcards-match-slash, "
                          "ignore-failed-read or no-failed-read-warning");
    return bad ? -1 : 0;
}

/* One -T time, [[[[[cc]yy]mm]dd]HH]MM[.SS], local time; fields not given
   are today's. */
static int pax_trange_time(const char *s, size_t len, time_t *out){
    const char *dot = memchr(s, '.', len);
    size_t n = dot ? (size_t)(dot - s) : len;
    if(n < 2 || n > 12 || n % 2 || strspn(s, "0123456789") < n) return -1;
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    tm.tm_sec = 0;
    if(dot){
        if(len - n != 3 || !isdigit((unsigned char)dot[1]) || !isdigit((unsigned char)dot[2])) return -1;
        tm.tm_sec = (dot[1] - '0') * 10 + (dot[2] - '0');
    }
    int v[6], k = 0;
    for(size_t i = n; i > 0; i -= 2) v[k++] = (s[i-2] - '0') * 10 + (s[i-1] - '0');
    tm.tm_min = v[0];
    if(k > 1) tm.tm_hour = v[1];
    if(k > 2) tm.tm_mday = v[2];
    if(k > 3) tm.tm_mon = v[3] - 1;
    if(k > 4) tm.tm_year = (k > 5 ? v[5] * 100 + v[4] : v[4] < 69 ? 2000 + v[4] : 1900 + v[4]) - 1900;
    if(tm.tm_min > 59 || tm.tm_hour > 23 || tm.tm_mday < 1 || tm.tm_mday > 31 ||
       tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_sec > 60) return -1;
    tm.tm_isdst = -1;
    *out = mktime(&tm);
    return 0;
}

/* pax -T [from_date][,to_date][/[c][m]] */
static int pax_trange(const char *v, struct bashos_pax_write_context *w){
    const char *slash = strchr(v, '/'), *end = slash ? slash : v + strlen(v);
    const char *comma = memchr(v, ',', (size_t)(end - v));
    size_t lo_len = comma ? (size_t)(comma - v) : (size_t)(end - v);
    w->trange_lo_set = w->trange_hi_set = w->trange_ctime = w->trange_mtime = 0;
    if(lo_len){ if(pax_trange_time(v, lo_len, &w->trange_lo) < 0) return -1; w->trange_lo_set = 1; }
    if(comma && end > comma + 1){
        if(pax_trange_time(comma + 1, (size_t)(end - comma - 1), &w->trange_hi) < 0) return -1;
        w->trange_hi_set = 1;
    }
    if(!w->trange_lo_set && !w->trange_hi_set) return -1;
    if(slash) for(const char *q = slash + 1; *q; q++){
        if(*q == 'c') w->trange_ctime = 1;
        else if(*q == 'm') w->trange_mtime = 1;
        else return -1;
    }
    return 0;
}

static void pax_usage(void){
    fputs("usage: pax [-0cdJjnOvz] [-E limit] [-f archive] [-G group] [-s replstr]\n"
          "           [-T range] [-U user] [pattern ...]\n"
          "       pax -r [-0cDdiJjknOuvYZz] [-E limit] [-f archive] [-G group] [-M flag]\n"
          "           [-o options] [-p string] [-s replstr] [-T range] [-U user]\n"
          "           [pattern ...]\n"
          "       pax -w [-0adHiJjLOPtuvXz] [-B bytes] [-b blocksize] [-f archive]\n"
          "           [-G group] [-M flag] [-o options] [-s replstr] [-T range]\n"
          "           [-U user] [-x format] [file ...]\n"
          "       pax -rw [-0DdHikLlnOPtuvXYZ] [-G group] [-M flag] [-p string]\n"
          "           [-s replstr] [-T range] [-U user] [file ...] directory\n", stderr);
}

/* POSIX utility-syntax options: letters group (-wvf ARCHIVE, -rf ARCHIVE),
   and an option-argument is the rest of the word or the next word. */
static int pax_main(WORD_LIST *list, struct pax_owner_filter *owners){
    int read_mode=0, write_mode=0, verbose=0, append=0, same_owner=0;
    int complement=0, first_match=0, keep_old=0, link_copy=0, fresh_mtime=0;
    unsigned long long record = 10240;
    int rc = EX_USAGE;
    int cpio_fmt = 0, record_set = 0, gzip = 0, delimiter = '\n';
    struct bashos_pax_xform *subst = NULL;
    const char *archive=NULL; WORD_LIST *files=NULL;
    struct bashos_pax_write_context writer = { .owners = owners };
    const char *excl[64]; size_t nexcl = 0;
    unsigned char excl_anchored[64] = {0};
    pax_use_bzip2 = 0; pax_norm_flags = 0;
    for(; list; list = list->next){
        const char *w=list->word->word;
        if(!strcmp(w,"--")){ files=list->next; break; }
        if(w[0] != '-' || !w[1]){ files=list; break; }
        for(const char *c = w + 1; *c; c++){
            const char *v;
            switch(*c){
            case 'r': read_mode=1; break;
            case 'w': write_mode=1; break;
            case '0': delimiter=0; break;
            case 'v': verbose=1; break;
            case 't': writer.reset_atime=1; break;
            case 'd': writer.no_recurse=1; break;
            case 'a': append=1; break;
            case 'u': writer.update=1; break;
            case 'i': writer.interactive=1; break;
            case 'L': writer.dereference=1; break;
            case 'H': writer.dereference_operands=1; break;
            case 'P': writer.dereference=writer.dereference_operands=0; break;
            case 'c': complement=1; break;
            case 'n': first_match=1; break;
            case 'k': keep_old=1; break;
            case 'l': link_copy=1; break;
            case 'X': writer.one_fs=1; break;
            case 'O': break;            /* one volume always: nothing to span */
            case 'j': gzip=1; pax_use_bzip2=1; break;
            case 'z': gzip=1; pax_use_bzip2=0; break;
            /* -D, -Y and -Z refine -u's time checks (inode change time,
               after name changes); -u's modification-time test stands in. */
            case 'D': case 'Y': case 'Z': break;
            case 'B': case 'E': {
                /* Volume size and read retries: archives here are one
                   volume, read without retrying. */
                char letter = *c; unsigned long long n;
                if(!(v = pax_optarg(&list, &c))){
                    builtin_error("option requires an argument -- '%c'", letter);
                    goto cleanup_options;
                }
                if(letter == 'B' ? pax_number(v, &n) < 0 : (strspn(v, "0123456789") != strlen(v) || !*v)){
                    builtin_error("%s: invalid -%c value", v, letter); goto cleanup_options;
                }
                break;
            }
            case 'U': case 'G': case 'f': case 'o': case 'x': case 'b': case 'p': case 's': case 'T': case 'M': {
                char letter = *c;
                if(!(v = pax_optarg(&list, &c))){
                    builtin_error("option requires an argument -- '%c'", letter);
                    pax_usage(); rc = 1;
                    goto cleanup_options;
                }
                if(letter == 'M'){
                    if(pax_norm_parse(v) < 0){ builtin_error("%s: unknown -M flag", v); pax_usage(); rc = 1; goto cleanup_options; }
                    break;
                }
                if(letter == 'T'){
                    if(pax_trange(v, &writer) < 0){ builtin_error("Unable to parse time range: %s", v); pax_usage(); rc = 1; goto cleanup_options; }
                    break;
                }
                if(letter == 'U' || letter == 'G'){
                    if(pax_add_id(owners, letter == 'U', v) < 0) goto cleanup_options;
                } else if(letter == 'f') archive = v;
                else if(letter == 's'){ if(pax_subst_add(&subst, v) < 0) goto cleanup_options; }
                else if(letter == 'o'){ if(pax_set_option(v, &writer, excl, excl_anchored, &nexcl) < 0) goto cleanup_options; }
                else if(letter == 'x'){
                    /* ustar and pax: ustar, with pax extended headers only
                       for values ustar cannot hold; gnu, oldgnu and v7 as
                       GNU tar writes them. */
                    int f = !strcmp(v, "tar") ? BASHOS_PAX_FMT_V7 : bashos_pax_format(v);
                    cpio_fmt = pax_cpio_format(v);
                    if(f < 0 && !cpio_fmt){
                        builtin_error("%s: unsupported archive format (ustar, pax, gnu, oldgnu, v7, cpio, bcpio, sv4cpio, sv4crc, v4norm, v4root or ar)", v);
                        goto cleanup_options;
                    }
                    if(f >= 0) writer.format = f;
                    /* tar.sh: --format=ustar and posix as GNU tar writes them. */
                    writer.strict_ustar = !strcmp(v, "ustar");
                    writer.posix = !strcmp(v, "posix") || !strcmp(v, "pax");
                }
                else if(letter == 'b'){
                    unsigned long long blocksize;
                    if(pax_number(v, &blocksize) < 0 || !blocksize || blocksize % 512){
                        builtin_error("%s: invalid block size", v); goto cleanup_options;
                    }
                    record = blocksize; record_set = 1;
                }
                else {
                    /* -p e restores all attributes; m leaves the new mtime. */
                    for(const char *q = v; *q; q++){
                        if(*q == 'e'){ same_owner = 1; fresh_mtime = 0; }
                        else if(*q == 'm') fresh_mtime = 1;
                        else if(*q == 'o') same_owner = 1;
                        else if(*q != 'a' && *q != 'p'){
                            builtin_error("%s: invalid -p string", v); goto cleanup_options;
                        }
                    }
                }
                break;
            }
            default:
                /* As getopt words it, then the synopsis, status 1 (a5-068). */
                builtin_error("invalid option -- '%c'", *c);
                pax_usage(); rc = 1;
                goto cleanup_options;
            }
        }
    }
    int mode = read_mode && write_mode ? 3 : write_mode ? 1 : read_mode ? 2 : 0;
    if(gzip && append){ builtin_error("cannot compress while appending"); rc = EXECUTION_FAILURE; goto cleanup_options; }
    writer.excludes = excl; writer.nexcludes = nexcl; writer.exclude_anchored = excl_anchored;
    /* -s rules come after any -o transform:= ones. */
    if(subst){
        struct bashos_pax_xform **tail = &writer.xforms;
        while(*tail) tail = &(*tail)->next;
        *tail = subst; subst = NULL;
    }
    /* Operands, or (pax -w, and pax -rw with only the directory) the
       pathnames on stdin. */
    size_t nfiles = 0, nalloc = 0;
    char **names = NULL;
    int from_stdin = (mode == 1 && !files) || (mode == 3 && files && !files->next);
    if(from_stdin) names = pax_stdin_names(&nalloc, delimiter);
    else for(WORD_LIST *p = files; p; p = p->next) nalloc++;
    if(!from_stdin && nalloc && (names = malloc(nalloc * sizeof *names)))
        for(WORD_LIST *p = files; p; p = p->next) names[nfiles++] = p->word->word;
    if(from_stdin) nfiles = nalloc;
    if(writer.interactive){
        int tty = open("/dev/tty", O_RDWR | O_CLOEXEC);
        if(tty < 0){
            builtin_error("Fatal error, cannot open /dev/tty: %s", strerror(errno));
            rc = 1; goto done;
        }
        close(tty);
    }
    if(mode==1){
        /* -u without -a compares against an existing archive. A new archive
           has no members yet, so every file is included (r135-a2-035). */
        /* bashy-box's tar.sh drives pax for create; BASHOS_PAX_AS=tar makes
           the write-path diagnostics GNU tar's ("tar: F: Cannot stat: ...")
           and leaves the record padding to tar.sh. */
        const char *as = get_string_value("BASHOS_PAX_AS");
        char *saved_name = this_command_name;
        int as_tar = as && !strcmp(as, "tar");
        if(as_tar){ writer.tar_words = 1; writer.many_names = nfiles > 1; writer.quoting = BASHOS_QUOTE_ESCAPE; this_command_name = "tar"; }
        else { writer.pax_words = 1; if(verbose) writer.verbose_out = stderr; }
        if(cpio_fmt){
            if(append){ builtin_error("-a is not supported for %s archives", pax_cpio_name(cpio_fmt)); rc = EX_USAGE; }
            else rc = pax_cpio_write(archive && strcmp(archive, "-") ? archive : NULL, names, nfiles, &writer, cpio_fmt,
                                     record_set ? record : 5120, verbose, gzip);
            this_command_name = saved_name;
            goto done;
        }
        if(!as_tar) writer.strict_ustar = writer.posix = 0;
        rc = pax_write(archive && strcmp(archive, "-") ? archive : NULL, names, nfiles, &writer, append,
                       as_tar && !record_set ? 0 : record, verbose && !as_tar, gzip);
        this_command_name = saved_name;
        goto done;
    }
    if(append){ builtin_error("-a requires -w"); rc = EX_USAGE; goto done; }
    if(writer.override_mtime){ builtin_error("mtime override requires -w"); rc = EX_USAGE; goto done; }
    if(mode==3){
        if(!files){ builtin_error("-rw copy mode needs a destination DIRECTORY"); rc = EX_USAGE; goto done; }
        struct pax_copy_opts copy = { .owners = owners, .update = writer.update, .keep_old = keep_old, .link = link_copy,
                                      .verbose = verbose, .fresh_mtime = fresh_mtime, .no_recurse = writer.no_recurse,
                                      .interactive = writer.interactive, .xforms = writer.xforms };
        WORD_LIST *last = files; while(last->next) last = last->next;
        rc = pax_copy(names, from_stdin ? nfiles : nfiles - 1, last->word->word, &copy);
        goto done;
    }
    {
        struct bashos_pax_read_options options = {
            .owners = owners, .extract = mode == 2, .verbose = verbose, .same_owner = mode == 2 && same_owner,
            .pax_mode = 1, .fresh_mtime = fresh_mtime, .no_recurse = writer.no_recurse,
            .members = (const char **)names, .count = nfiles, .wildcards = 1,
            .complement = complement, .first_match = first_match, .keep_old = keep_old,
            .update = writer.update, .interactive = writer.interactive, .xforms = writer.xforms,
            .trange_lo_set = writer.trange_lo_set, .trange_hi_set = writer.trange_hi_set,
            .trange_lo = writer.trange_lo, .trange_hi = writer.trange_hi };
        rc = pax_list_extract(archive, &options, gzip);
    }
done:
    if(from_stdin) for(size_t i = 0; i < nfiles; i++) free(names[i]);
    free(names);
cleanup_options:
    bashos_pax_write_clear(&writer);
    bashos_pax_xform_free(&subst);
    bashos_pax_xform_free(&writer.xforms);
    return rc;
}

int pax_builtin(WORD_LIST *list){
    struct pax_owner_filter owners = {0};
    int rc = pax_main(list, &owners);
    free(owners.users.ids); free(owners.groups.ids);
    return rc;
}

char *pax_doc[] = {
    "POSIX pax ustar subset: list, -w create, -r extract, -rw copy.",
    "With -w, -o mtime:=EPOCH_SECONDS sets the archived modification time;",
    "-o uid:=N, gid:=N, uname:=NAME, gname:=NAME set the archived owner;",
    "-o exclude:=PATTERN skips matching members (unanchored, as tar --exclude);",
    "-o sort:=name archives directory entries in byte order; -a appends to ARCHIVE;",
    "-a -u appends only files newer than their archived copy.",
    "-o transform:=s/RE/REPL/FLAGS rewrites names as tar --transform; -o strip-slash",
    "stores absolute names without their leading '/'; -o sparse stores files with",
    "holes as GNU PAX 1.0 sparse members; -o acls stores POSIX ACLs (SCHILY.acl.*).",
    "Members are stored with their owner's user and group names.",
    "Option letters group as POSIX allows (pax -wf ARCHIVE FILE..., pax -rvf ARCHIVE).",
    "-U USER and -G GROUP select owners by name or #ID.",
    "-z reads or writes a gzip-compressed archive.",
    "-x ustar|pax names the write format (ustar, with pax headers only when needed);",
    "-x gnu|oldgnu|v7 writes GNU tar's formats (GNU magic and ././@LongLink names;",
    "v7: no magic, owner names or special files, names up to 99 bytes); v7 archives",
    "are read too. -L archives what symbolic links point to, -H only for the named",
    "operands, -P (the default) the links themselves.",
    "-b BLOCKSIZE sets the record the archive is padded to (10240 bytes; 5120 for cpio);",
    "-r -p o (or -p e) restores the archived owner and group.",
    "Operands of list and -r are patterns (a directory brings what is under it); -c takes",
    "the members they do not match and -n lets each select one. -s /OLD/NEW/[gp] renames",
    "members (the first matching -s applies; an empty name drops the member). -k keeps",
    "existing files; -u keeps those at least as new. -x cpio|bcpio|sv4cpio|sv4crc writes",
    "cpio formats, and these are read too. With no FILE, -w and -rw DIR take pathnames",
    "from stdin. -rw keeps hard links between copied names; -l links copies to sources.",
    "-v lists in ls -l form, and names members on stderr when writing or extracting.",
    "    bashpax [-v] [-f ARCHIVE] | bashpax -w [-x ustar] -f ARCHIVE FILE... | bashpax -r [-p o] -f ARCHIVE | bashpax -rw FILE... DIR",
    (char*)NULL
};
struct builtin bashpax_struct = {"bashpax",pax_builtin,BUILTIN_ENABLED,pax_doc,"bashpax [-r|-w] [-acdklnuvHLP] [-f ARCHIVE] [-s REPLSTR] [-o OPTION] [-p STRING] [-x FORMAT] [FILE...]",0};
struct builtin pax_struct    = {"pax",   pax_builtin,BUILTIN_ENABLED,pax_doc,"pax [-r|-w] [-acdklnuvHLP] [-f ARCHIVE] [-s REPLSTR] [-o OPTION] [-p STRING] [-x FORMAT] [FILE...]",0};

struct bashos_pax_style *bashos_pax_style;
