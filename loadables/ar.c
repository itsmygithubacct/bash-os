/* SPDX-License-Identifier: MIT */
/* ar.c - small ar(1) archive loadable.
 *
 * D06 archive-format expansion: deterministic writes by default (matches
 * `binutils ar -D`: zero uid/gid/mtime, mode normalized to 0644/0755),
 * with `-U` to opt back into real metadata; GNU long-name strtab (`//`
 * member with `/NN` offsets) supported on read; symbol-table `/` member
 * skipped on read; `fmag` magic at offset 58 validated on every header
 * to catch corrupt/truncated archives before they cause garbage output.
 * A `/N` long-name reference whose offset falls outside the loaded `//`
 * strtab (or whose archive contains no strtab at all) is rejected with a
 * clear diagnostic rather than silently degrading to an empty filename.
 *
 * Every operation loads the archive into memory, changes it and writes it
 * back: d, m, p, q, r, s, t, x with the a/b/i, c, D/U, N, o, O, P, S, T,
 * u and v modifiers, thin archives, @FILE arguments and MRI scripts (-M).
 * The archive is written to a temporary file in its directory and moved
 * into place (or, for a symbolic link, other hard links or an owner or
 * group a new file would not get, copied into it) only once the whole
 * write has succeeded.
 *
 * Deliberate difference from GNU ar 2.44: T (or --thin) with d, m, m with
 * c or s on a normal archive with members is refused with "Cannot convert
 * existing library ... to thin format", as GNU ar refuses r and q. GNU ar
 * instead writes a thin archive that refers to the members of the archive
 * it has just replaced, which loses them.
 * Another: in a thin archive that is given by its full path, files given
 * by relative ones are named as seen from the archive. GNU ar keeps the names
 * as they were given, and then nothing finds the files.
 */
#include <config.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>
#include <time.h>
#include <fcntl.h>
#include <strings.h>
#include <stdarg.h>
#include "loadables.h"
#include "gnu-longopt.h"

#define AR_MAGIC      "!<arch>\n"
#define AR_MAGIC_LEN  8
#define AR_FMAG       "`\n"
#define AR_LIBDEP     "__.LIBDEP"

struct ar_hdr { char name[16], mtime[12], uid[6], gid[6], mode[8], size[10], fmag[2]; };

struct ar_member {
    struct ar_hdr h;
    unsigned char *data;
    long size;
    char *name;  /* Resolved basename while merging replacement members. */
};

struct ar_symbol {
    char *name;
    size_t member_index;
};

struct ar_symvec {
    struct ar_symbol *v;
    size_t n;
    size_t cap;
};

/* Parse a right-padded decimal field into a long. */
static long decfield(const char *s, size_t n) {
    char b[32]; if (n >= sizeof b) n = sizeof b - 1;
    memcpy(b, s, n); b[n]=0;
    while(n>0 && (b[n-1]==' '||b[n-1]==0)){ b[n-1]=0; n--; }
    return strtol(b, NULL, 10);
}
/* A slash terminates a short name; spaces before it belong to the name.
   Without a slash, remove only the fixed-width field's trailing padding. */
static void clean_name(char *dst, const char *src) {
    size_t n=0;
    while(n<16 && src[n] && src[n]!='/') n++;
    if(n==16 || src[n]!='/') while(n>0 && src[n-1]==' ') n--;
    memcpy(dst, src, n);
    dst[n]=0;
}
static int check_magic(FILE *f) { char m[AR_MAGIC_LEN]; rewind(f); return fread(m,1,AR_MAGIC_LEN,f)==AR_MAGIC_LEN && !memcmp(m,AR_MAGIC,AR_MAGIC_LEN); }

static uint16_t rd16(const unsigned char *p, int le) {
    if (le) return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
    return ((uint16_t)p[0] << 8) | (uint16_t)p[1];
}
static uint32_t rd32(const unsigned char *p, int le) {
    if (le) return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static uint64_t rd64(const unsigned char *p, int le) {
    if (le) return (uint64_t)rd32(p, 1) | ((uint64_t)rd32(p + 4, 1) << 32);
    return ((uint64_t)rd32(p, 0) << 32) | (uint64_t)rd32(p + 4, 0);
}
static void wr32be(unsigned char *p, uint32_t v) {
    p[0] = (unsigned char)((v >> 24) & 0xff);
    p[1] = (unsigned char)((v >> 16) & 0xff);
    p[2] = (unsigned char)((v >> 8) & 0xff);
    p[3] = (unsigned char)(v & 0xff);
}

static int symvec_add(struct ar_symvec *sv, const char *name, size_t member_index) {
    char *copy;
    if (!name || !*name) return 0;
    if (sv->n == sv->cap) {
        size_t nc = sv->cap ? sv->cap * 2 : 16;
        struct ar_symbol *nv = realloc(sv->v, nc * sizeof(*nv));
        if (!nv) return -1;
        sv->v = nv;
        sv->cap = nc;
    }
    copy = strdup(name);
    if (!copy) return -1;
    sv->v[sv->n].name = copy;
    sv->v[sv->n].member_index = member_index;
    sv->n++;
    return 0;
}

static void symvec_free(struct ar_symvec *sv) {
    if (!sv) return;
    for (size_t i = 0; i < sv->n; i++) free(sv->v[i].name);
    free(sv->v);
    sv->v = NULL; sv->n = sv->cap = 0;
}

static int member_is_symtab(const struct ar_hdr *h) {
    return h->name[0]=='/' && (h->name[1]==' ' || h->name[1]==0);
}

static int member_is_strtab(const struct ar_hdr *h) {
    return h->name[0]=='/' && h->name[1]=='/';
}

static int elf_collect_symbols(const unsigned char *data, size_t len,
                               size_t member_index, struct ar_symvec *sv) {
    int cls, le;
    uint64_t shoff;
    uint16_t shentsize, shnum;
    if (len < 16 || data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F')
        return 0;
    cls = data[4];
    le = (data[5] == 1);
    if ((cls != 1 && cls != 2) || (data[5] != 1 && data[5] != 2)) return 0;
    if (cls == 1) {
        if (len < 52) return 0;
        shoff = rd32(data + 32, le);
        shentsize = rd16(data + 46, le);
        shnum = rd16(data + 48, le);
    } else {
        if (len < 64) return 0;
        shoff = rd64(data + 40, le);
        shentsize = rd16(data + 58, le);
        shnum = rd16(data + 60, le);
    }
    if (shentsize == 0 || shnum == 0 || shoff > len) return 0;
    if (shoff + (uint64_t)shentsize * shnum > len) return 0;

    for (uint16_t si = 0; si < shnum; si++) {
        const unsigned char *sh = data + shoff + (uint64_t)si * shentsize;
        uint32_t type, link;
        uint64_t off, size, entsize;
        if (cls == 1) {
            if (shentsize < 40) continue;
            type = rd32(sh + 4, le);
            off = rd32(sh + 16, le);
            size = rd32(sh + 20, le);
            link = rd32(sh + 24, le);
            entsize = rd32(sh + 36, le);
        } else {
            if (shentsize < 64) continue;
            type = rd32(sh + 4, le);
            link = rd32(sh + 40, le);
            off = rd64(sh + 24, le);
            size = rd64(sh + 32, le);
            entsize = rd64(sh + 56, le);
        }
        if (type != 2 || entsize == 0 || link >= shnum) continue; /* SHT_SYMTAB */
        if (off > len || size > len || off + size > len) continue;

        const unsigned char *strsh = data + shoff + (uint64_t)link * shentsize;
        uint64_t stroff, strsize;
        if (cls == 1) {
            if (shentsize < 40) continue;
            stroff = rd32(strsh + 16, le);
            strsize = rd32(strsh + 20, le);
        } else {
            if (shentsize < 64) continue;
            stroff = rd64(strsh + 24, le);
            strsize = rd64(strsh + 32, le);
        }
        if (stroff > len || strsize > len || stroff + strsize > len) continue;
        const char *strtab = (const char *)(data + stroff);
        size_t nsyms = (size_t)(size / entsize);
        for (size_t j = 0; j < nsyms; j++) {
            const unsigned char *sym = data + off + (uint64_t)j * entsize;
            uint32_t name;
            unsigned char info;
            uint16_t shndx;
            if (cls == 1) {
                if (entsize < 16) continue;
                name = rd32(sym, le);
                info = sym[12];
                shndx = rd16(sym + 14, le);
            } else {
                if (entsize < 24) continue;
                name = rd32(sym, le);
                info = sym[4];
                shndx = rd16(sym + 6, le);
            }
            unsigned bind = info >> 4;
            if ((bind == 1 || bind == 2) && shndx != 0 && name < strsize) {
                const char *sname = strtab + name;
                if (memchr(sname, '\0', (size_t)strsize - name) &&
                    symvec_add(sv, sname, member_index) < 0)
                    return -1;
            }
        }
    }
    return 0;
}

/* GNU strtab lookup: long name starts at `off` and ends at the first
   '/' or '\n'. Returns -1 for an invalid offset or a name that will not fit;
   callers must not rewrite an archive using a silently truncated name. */
static int longname_from_strtab(char *dst, size_t dstn, long off, const char *strtab, size_t tablen){
    if(!dstn || off < 0 || (size_t)off >= tablen){ if(dstn) dst[0]=0; return -1; }
    size_t i=0; size_t j=(size_t)off;
    /* An entry ends "/\n"; thin archives store paths, so a lone '/' is
       part of the name. */
    while(j<tablen && strtab[j]!='\n' && !(strtab[j]=='/' && (j+1>=tablen || strtab[j+1]=='\n'))){
        if(i+1>=dstn){ dst[0]=0; return -1; }
        dst[i++]=strtab[j++];
    }
    dst[i]=0;
    return 0;
}

static int write_symtab_member(FILE *out, const struct ar_symvec *sv,
                               const long *member_offsets, int deterministic) {
    size_t names_len = 0;
    for (size_t i = 0; i < sv->n; i++) names_len += strlen(sv->v[i].name) + 1;
    size_t body_len = 4 + sv->n * 4 + names_len;
    unsigned char *body = malloc(body_len ? body_len : 1);
    if (!body) { builtin_error("out of memory"); return -1; }

    wr32be(body, (uint32_t)sv->n);
    for (size_t i = 0; i < sv->n; i++) {
        if (member_offsets[sv->v[i].member_index] < 0 ||
            member_offsets[sv->v[i].member_index] > 0xffffffffL) {
            builtin_error("archive too large for 32-bit ar symbol table offsets");
            free(body); return -1;
        }
        wr32be(body + 4 + i * 4, (uint32_t)member_offsets[sv->v[i].member_index]);
    }
    size_t pos = 4 + sv->n * 4;
    for (size_t i = 0; i < sv->n; i++) {
        size_t l = strlen(sv->v[i].name) + 1;
        memcpy(body + pos, sv->v[i].name, l);
        pos += l;
    }

    long mtime = deterministic ? 0L : (long)time(NULL);
    /* GNU ar writes the `/` symbol-table member with mode 0 (not 0644);
       it is an index, not a file. */
    /* An odd index is padded with a NUL that its size counts, as BFD does. */
    fprintf(out, "%-16s%-12ld%-6d%-6d%-8o%-10zu`\n",
            "/", mtime, 0, 0, 0, body_len + (body_len & 1));
    fwrite(body, 1, body_len, out);
    if (body_len & 1) fputc('\0', out);
    free(body);
    return 0;
}

/* ---- In-memory archive model: load, change, save. ---- */

struct mem {
    char *name;            /* stored name: basename, or a path for thin archives */
    long mtime, uid, gid;
    unsigned mode;
    long size;
    long offset;           /* data offset in the archive file (for `O`) */
    unsigned char *data;   /* NULL for an unloaded thin member */
    long file_mtime;       /* real mtime of a just-loaded input file */
    int fresh;             /* added or replaced by this command */
    const char *given;     /* r/q input: the operand as given (not owned;
                              points into the builtin's word list) */
    char *parent;          /* thin archive member that is a member of this
                              normal archive (named relative to the thin
                              archive's directory), or NULL */
    long origin;           /* with parent: its header offset there */
    int flat;              /* r/q input taken from an archive operand */
};

struct arc {
    struct mem *v;
    size_t n, cap;
    int thin;
    char *dir;             /* archive directory prefix ("" or "dir/") */
};

static void mem_free(struct mem *m) { free(m->name); free(m->data); free(m->parent); memset(m, 0, sizeof *m); }
static void arc_free(struct arc *a) {
    for (size_t i = 0; i < a->n; i++) mem_free(&a->v[i]);
    free(a->v); free(a->dir);
    memset(a, 0, sizeof *a);
}
static int arc_insert(struct arc *a, size_t idx, struct mem *m) {
    if (a->n == a->cap) {
        size_t nc = a->cap ? a->cap * 2 : 8;
        struct mem *nv = realloc(a->v, nc * sizeof(*nv));
        if (!nv) { builtin_error("out of memory"); return -1; }
        a->v = nv; a->cap = nc;
    }
    if (idx > a->n) idx = a->n;
    memmove(a->v + idx + 1, a->v + idx, (a->n - idx) * sizeof(*a->v));
    a->v[idx] = *m;
    memset(m, 0, sizeof *m);
    a->n++;
    return 0;
}
static void arc_remove(struct arc *a, size_t idx, struct mem *out) {
    if (out) *out = a->v[idx]; else mem_free(&a->v[idx]);
    memmove(a->v + idx, a->v + idx + 1, (a->n - idx - 1) * sizeof(*a->v));
    a->n--;
}

static long octfield(const char *s, size_t n) {
    char b[32]; if (n >= sizeof b) n = sizeof b - 1;
    memcpy(b, s, n); b[n] = 0;
    return strtol(b, NULL, 8);
}

static char *dir_prefix(const char *path) {
    const char *sl = strrchr(path, '/');
    size_t n = sl ? (size_t)(sl - path) + 1 : 0;
    char *d = malloc(n + 1);
    if (d) { memcpy(d, path, n); d[n] = 0; }
    return d;
}

static int arc_load_in(const char *path, struct arc *a, int *missing, int nested_ok);

/* A thin archive member named "/K:OFF" is the member whose header is at
   OFF in the normal archive named at K in the name table: GNU ar writes
   these when it makes a thin archive from a normal one. Its bytes are
   read now, with the parent's header, as GNU ar lists them. The last
   parent archive read stays in CACHE (its size in *CACHE_SIZE). As GNU ar,
   a parent that is missing, not an archive or thin (the converted archive
   itself), or no member header at OFF, fails the whole archive; OFF with
   no room for a header before the parent's end ends the archive there
   (returns 1). */
static int load_nested(const char *arch, const struct arc *a, struct mem *m, const char *parent,
                       long origin, struct arc *cache, char **cache_path, long *cache_size) {
    char *path;
    if (asprintf(&path, "%s%s", parent[0] == '/' ? "" : a->dir, parent) < 0) {
        builtin_error("out of memory"); return -1;
    }
    if (!*cache_path || strcmp(*cache_path, path)) {
        if (*cache_path) { arc_free(cache); free(*cache_path); *cache_path = NULL; }
        FILE *f = fopen(path, "rb");
        char magic[AR_MAGIC_LEN];
        struct stat st;
        if (!f) { builtin_error("%s: %s", arch, strerror(errno)); free(path); return -1; }
        size_t got = fread(magic, 1, AR_MAGIC_LEN, f);
        *cache_size = fstat(fileno(f), &st) == 0 ? (long)st.st_size : 0;
        fclose(f);
        if (got == AR_MAGIC_LEN && !memcmp(magic, "!<thin>\n", AR_MAGIC_LEN)) {
            builtin_error("%s: malformed archive", arch); free(path); return -1;
        }
        if (got != AR_MAGIC_LEN || memcmp(magic, AR_MAGIC, AR_MAGIC_LEN)) {
            builtin_error("%s: file format not recognized", arch); free(path); return -1;
        }
        int missing;
        if (arc_load_in(path, cache, &missing, 0) < 0) { free(path); return -1; }
        if (missing) { builtin_error("%s: %s", arch, strerror(ENOENT)); arc_free(cache); free(path); return -1; }
        *cache_path = path;
    } else free(path);
    if (origin > *cache_size - (long)sizeof(struct ar_hdr)) return 1;
    for (size_t j = 0; j < cache->n; j++) {
        const struct mem *pm = &cache->v[j];
        if (pm->offset - (long)sizeof(struct ar_hdr) != origin) continue;
        m->name = strdup(pm->name);
        m->parent = strdup(parent);
        m->data = malloc(pm->size ? (size_t)pm->size : 1);
        if (!m->name || !m->parent || !m->data) { builtin_error("out of memory"); return -1; }
        if (pm->size) memcpy(m->data, pm->data, (size_t)pm->size);
        m->size = pm->size;
        m->mtime = pm->mtime; m->uid = pm->uid; m->gid = pm->gid; m->mode = pm->mode;
        m->origin = origin;
        return 0;
    }
    builtin_error("%s: malformed archive", arch);
    return -1;
}

/* "/K:OFF" in a thin archive header: K and OFF, or 0 for other names. */
static int nested_ref(const struct ar_hdr *h, long *k, long *off) {
    char b[sizeof h->name];
    char *e, *e2;
    if (h->name[0] != '/' || h->name[1] < '0' || h->name[1] > '9') return 0;
    memcpy(b, h->name + 1, sizeof b - 1);
    b[sizeof b - 1] = 0;
    *k = strtol(b, &e, 10);
    if (*e != ':' || e[1] < '0' || e[1] > '9') return 0;
    *off = strtol(e + 1, &e2, 10);
    while (*e2 == ' ') e2++;
    return !*e2 && *k >= 0 && *off >= 0;
}

/* Load an archive. Returns 0, or -1 after a diagnostic. *missing is set
   when the file does not exist (no diagnostic then). */
static int arc_load(const char *path, struct arc *a, int *missing) {
    return arc_load_in(path, a, missing, 1);
}

/* NESTED_OK: thin archives may refer to members of normal archives (a
   parent itself is read with 0, so references never recurse). */
static int arc_load_in(const char *path, struct arc *a, int *missing, int nested_ok) {
    memset(a, 0, sizeof *a);
    *missing = 0;
    a->dir = dir_prefix(path);
    if (!a->dir) { builtin_error("out of memory"); return -1; }
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT) { *missing = 1; return 0; }
        builtin_error("%s: %s", path, strerror(errno));
        arc_free(a);
        return -1;
    }
    char magic[AR_MAGIC_LEN];
    size_t got = fread(magic, 1, AR_MAGIC_LEN, f);
    if (got == AR_MAGIC_LEN && !memcmp(magic, "!<thin>\n", AR_MAGIC_LEN)) {
        if (!nested_ok) { builtin_error("%s: malformed archive", path); fclose(f); arc_free(a); return -1; }
        a->thin = 1;
    } else if (got != AR_MAGIC_LEN || memcmp(magic, AR_MAGIC, AR_MAGIC_LEN)) {
        builtin_error("%s: file format not recognized", path); fclose(f); arc_free(a); return -1;
    }
    char *strtab = NULL; size_t strtab_len = 0;
    struct arc parent = {0};
    char *parent_path = NULL;
    long parent_size = 0;
    int rc = 0;
    struct ar_hdr h;
    for (;;) {
        size_t nr = fread(&h, 1, sizeof h, f);
        if (nr == 0) { if (ferror(f)) { builtin_error("%s: read error", path); rc = -1; } break; }
        if (nr != sizeof h || memcmp(h.fmag, AR_FMAG, 2)) {
            builtin_error("%s: file format not recognized", path); rc = -1; break;
        }
        long sz = decfield(h.size, sizeof h.size);
        if (sz < 0) { builtin_error("%s: corrupt ar header (bad size)", path); rc = -1; break; }
        if (member_is_strtab(&h) || member_is_symtab(&h)) {
            char *buf = malloc((size_t)sz + 1);
            if (!buf) { builtin_error("out of memory"); rc = -1; break; }
            if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
                builtin_error("%s: file format not recognized", path); free(buf); rc = -1; break;
            }
            if (sz & 1) fseek(f, 1, SEEK_CUR);
            if (member_is_strtab(&h)) { free(strtab); strtab = buf; strtab_len = (size_t)sz; }
            else free(buf);
            continue;
        }
        char name[256];
        long k, origin;
        if (a->thin && nested_ref(&h, &k, &origin)) {
            struct mem m = {0};
            if (!strtab || longname_from_strtab(name, sizeof name, k, strtab, strtab_len) < 0) {
                builtin_error("%s: malformed archive", path); rc = -1; break;
            }
            int nr = load_nested(path, a, &m, name, origin, &parent, &parent_path, &parent_size);
            if (nr) { mem_free(&m); if (nr < 0) rc = -1; break; }
            /* OFF is now a member header's offset in the parent. */
            m.offset = origin + (long)sizeof(struct ar_hdr);
            if (arc_insert(a, a->n, &m) < 0) { mem_free(&m); rc = -1; break; }
            continue;
        }
        if (h.name[0] == '/' && h.name[1] >= '0' && h.name[1] <= '9') {
            long off = decfield(h.name + 1, sizeof h.name - 1);
            if (!strtab) {
                builtin_error("%s: long-name /N reference without `//` strtab", path); rc = -1; break;
            }
            if (longname_from_strtab(name, sizeof name, off, strtab, strtab_len) < 0) {
                builtin_error("%s: corrupt strtab reference (offset %ld, strtab size %zu)",
                              path, off, strtab_len);
                rc = -1; break;
            }
        } else clean_name(name, h.name);
        struct mem m = {0};
        m.name = strdup(name);
        m.mtime = decfield(h.mtime, sizeof h.mtime);
        m.uid = decfield(h.uid, sizeof h.uid);
        m.gid = decfield(h.gid, sizeof h.gid);
        m.mode = (unsigned)octfield(h.mode, sizeof h.mode);
        m.size = sz;
        m.offset = ftell(f);
        if (!m.name) { builtin_error("out of memory"); rc = -1; break; }
        if (!a->thin) {
            m.data = malloc(sz ? (size_t)sz : 1);
            if (!m.data) { builtin_error("out of memory"); mem_free(&m); rc = -1; break; }
            if (sz && fread(m.data, 1, (size_t)sz, f) != (size_t)sz) {
                builtin_error("%s: file format not recognized", path); mem_free(&m); rc = -1; break;
            }
            if (sz & 1) fseek(f, 1, SEEK_CUR);
        }
        if (arc_insert(a, a->n, &m) < 0) { mem_free(&m); rc = -1; break; }
    }
    free(strtab);
    if (parent_path) { arc_free(&parent); free(parent_path); }
    fclose(f);
    if (rc < 0) arc_free(a);
    return rc;
}

/* Read a whole file. Returns 0 or -1 (errno set). */
static int slurp(const char *path, unsigned char **data, long *size, struct stat *st) {
    FILE *in = fopen(path, "rb");
    if (!in) return -1;
    if (fstat(fileno(in), st) < 0) { int e = errno; fclose(in); errno = e; return -1; }
    if (S_ISDIR(st->st_mode)) { fclose(in); errno = EISDIR; return -1; }
    *size = (long)st->st_size;
    *data = malloc(*size ? (size_t)*size : 1);
    if (!*data) { fclose(in); errno = ENOMEM; return -1; }
    if (*size && fread(*data, 1, (size_t)*size, in) != (size_t)*size) {
        free(*data); *data = NULL; fclose(in); errno = EIO; return -1;
    }
    fclose(in);
    return 0;
}

/* Member bytes; thin members are read from their file on first use. */
static unsigned char *mem_data(struct arc *a, struct mem *m) {
    if (m->data || !a->thin) return m->data;
    char *p = malloc(strlen(a->dir) + strlen(m->name) + 1);
    struct stat st; long sz;
    if (!p) return NULL;
    if (m->name[0] == '/') strcpy(p, m->name); else { strcpy(p, a->dir); strcat(p, m->name); }
    if (slurp(p, &m->data, &sz, &st) < 0) { builtin_error("%s: %s", p, strerror(errno)); free(p); return NULL; }
    free(p);
    return m->data;
}

/* Name a thin archive records for PATH: relative to the archive's directory,
   from where both really are, so that it can be found from there. */
static char *thin_name(const char *dir, const char *path) {
    if (path[0] == '/') return strdup(path);
    char *file = realpath(path, NULL), *base = realpath(*dir ? dir : ".", NULL), *r = NULL;
    if (file && base) {
        size_t same = 1, ups = 0, i;
        if (base[1]) {
            for (i = 0; base[i] && base[i] == file[i]; i++) if (base[i] == '/') same = i + 1;
            if (!base[i] && file[i] == '/') same = i + 1;
            else for (ups = 1, i = same; base[i]; i++) ups += base[i] == '/';
        }
        r = malloc(ups * 3 + strlen(file + same) + 1);
        if (r) {
            for (i = 0; i < ups; i++) memcpy(r + 3 * i, "../", 3);
            strcpy(r + 3 * ups, file + same);
        }
    } else r = strdup(path);
    free(file);
    free(base);
    return r;
}

static int load_input(struct mem *m, const char *path, int deterministic, int thin, const char *dir, int full_path) {
    struct stat st;
    memset(m, 0, sizeof *m);
    if (slurp(path, &m->data, &m->size, &st) < 0) {
        builtin_error("%s: %s", path, strerror(errno));
        return -1;
    }
    if (thin) m->name = thin_name(dir, path);
    else if (full_path) m->name = strdup(path);
    else { const char *b = strrchr(path, '/'); m->name = strdup(b ? b + 1 : path); }
    if (!m->name) { builtin_error("out of memory"); mem_free(m); return -1; }
    m->file_mtime = (long)st.st_mtime;
    if (deterministic) { m->mtime = 0; m->uid = 0; m->gid = 0; m->mode = 0644; }
    else {
        m->mtime = (long)st.st_mtime; m->uid = (long)st.st_uid; m->gid = (long)st.st_gid;
        m->mode = (unsigned)st.st_mode;
    }
    return 0;
}

static int put_hdr(FILE *out, const char *name, long mtime, long uid, long gid,
                   unsigned mode, long size) {
    char hdr[sizeof(struct ar_hdr) + 1];
    int len = snprintf(hdr, sizeof hdr, "%-16s%-12ld%-6ld%-6ld%-8o%-10ld`\n",
                       name, mtime, uid, gid, mode, size);
    if (len != (int)sizeof(struct ar_hdr)) { builtin_error("%s: metadata does not fit ar header", name); return -1; }
    fwrite(hdr, 1, sizeof(struct ar_hdr), out);
    return 0;
}

/* Archives are written to a temporary file in the archive's directory
   ("stXXXXXX", as GNU ar names it) that is flushed and synced before it
   replaces the archive, so a failed write leaves the archive as it was. */
struct ar_out { FILE *f; char *tmp; const char *path; };

static int out_open(struct ar_out *w, const char *path) {
    char *dir = dir_prefix(path);
    int fd = -1;
    memset(w, 0, sizeof *w);
    w->path = path;
    /* An archive that cannot be written is refused before anything else. */
    if (access(path, W_OK) < 0 && errno != ENOENT) {
        builtin_error("%s: %s", path, strerror(errno)); free(dir); return -1;
    }
    if (!dir || asprintf(&w->tmp, "%sstXXXXXX", dir) < 0) {
        w->tmp = NULL; builtin_error("out of memory"); free(dir); return -1;
    }
    free(dir);
    if ((fd = mkstemp(w->tmp)) < 0 || !(w->f = fdopen(fd, "wb"))) {
        builtin_error("could not create temporary file whilst writing archive: %s", strerror(errno));
        if (fd >= 0) { close(fd); unlink(w->tmp); }
        free(w->tmp); w->tmp = NULL;
        return -1;
    }
    return 0;
}

/* Drop the temporary file; the archive is untouched. */
static void out_abort(struct ar_out *w) {
    if (w->f) fclose(w->f);
    if (w->tmp) { unlink(w->tmp); free(w->tmp); }
    memset(w, 0, sizeof *w);
}

/* Copy the finished temporary file into the archive in place (GNU ar's
   smart_rename copies in every case). Used where a rename would lose
   something: a symbolic link (whose target, if missing, is created through
   the link), other hard links, or an owner or group the new file lacks. */
static int copy_into(int from, const char *path) {
    char buf[65536];
    ssize_t n;
    int to = open(path, O_WRONLY | O_TRUNC | O_CREAT, 0666);
    if (to < 0 || lseek(from, 0, SEEK_SET) < 0) { if (to >= 0) close(to); return -1; }
    while ((n = read(from, buf, sizeof buf)) > 0)
        for (ssize_t done = 0; done < n; ) {
            ssize_t k = write(to, buf + done, (size_t)(n - done));
            if (k < 0) { if (errno == EINTR) continue; close(to); return -1; }
            done += k;
        }
    if (n < 0 || fsync(to) < 0) { close(to); return -1; }
    return close(to);
}

/* Finish: check every write, sync, and put the file in place with the
   archive's mode (a new archive gets 0666 less the umask). Returns 0, or
   -1 after a diagnostic with the temporary file removed. */
static int out_commit(struct ar_out *w, int bad) {
    struct stat st, lst, tst;
    int fd = fileno(w->f), have = stat(w->path, &st) == 0;
    int link = lstat(w->path, &lst) == 0 && S_ISLNK(lst.st_mode);
    if (!bad && (fflush(w->f) != 0 || ferror(w->f) || fsync(fd) < 0)) {
        builtin_error("%s: write error", w->path); bad = 1;
    }
    if (!bad) {
        mode_t mode;
        if (have) mode = st.st_mode & 07777;
        else { mode_t um = umask(0); umask(um); mode = 0666 & ~um; }
        if (fchmod(fd, mode) < 0 || fstat(fd, &tst) < 0) { builtin_error("%s: %s", w->tmp, strerror(errno)); bad = 1; }
    }
    if (bad) { out_abort(w); return -1; }
    if (link || (have && (st.st_nlink > 1 || st.st_uid != tst.st_uid || st.st_gid != tst.st_gid))) {
        int rc = copy_into(fd, w->path);
        if (rc < 0) builtin_error("%s: %s", w->path, strerror(errno));
        out_abort(w);
        return rc < 0 ? -1 : 0;
    }
    int closed = fclose(w->f);
    w->f = NULL;
    if (closed != 0) { builtin_error("%s: write error", w->path); out_abort(w); return -1; }
    if (rename(w->tmp, w->path) < 0) { builtin_error("%s: %s", w->path, strerror(errno)); out_abort(w); return -1; }
    free(w->tmp);
    w->tmp = NULL;
    return 0;
}

/* Write the archive: `/` index (when wanted and there are symbols), `//`
   long-name table, then the members. Thin archives keep every name in the
   table and store no member bytes. */
static int arc_save(const char *path, struct arc *a, int want_symtab, int deterministic) {
    struct ar_symvec sv = {0};
    long *offsets = NULL;
    char *strtab = NULL;
    char (*fields)[32] = NULL;
    int rc = -1;
    if (want_symtab)
        for (size_t i = 0; i < a->n; i++) {
            unsigned char *d = mem_data(a, &a->v[i]);
            if (d && elf_collect_symbols(d, (size_t)a->v[i].size, i, &sv) < 0) { builtin_error("out of memory"); goto out; }
        }
    /* A thin archive names every member in the table, a member of a
       normal archive by that archive; as BFD, a member named as the one
       before it shares its entry. */
    size_t tab_len = 0;
    const char *prev = NULL;
    for (size_t i = 0; i < a->n; i++) {
        const char *key = a->v[i].parent ? a->v[i].parent : a->v[i].name;
        size_t l = strlen(key);
        if (a->thin) {
            if (!prev || strcmp(prev, key)) tab_len += l + 2;
            prev = key;
        } else if (l > 15) tab_len += l + 2;
    }
    strtab = malloc(tab_len + 1);
    fields = calloc(a->n ? a->n : 1, sizeof *fields);
    offsets = calloc(a->n ? a->n : 1, sizeof *offsets);
    if (!strtab || !fields || !offsets) { builtin_error("out of memory"); goto out; }
    size_t pos = 0, at = 0;
    prev = NULL;
    for (size_t i = 0; i < a->n; i++) {
        const struct mem *m = &a->v[i];
        const char *key = m->parent ? m->parent : m->name;
        size_t l = strlen(key);
        if ((a->thin && (!prev || strcmp(prev, key))) || (!a->thin && l > 15)) {
            at = pos;
            memcpy(strtab + pos, key, l);
            strtab[pos + l] = '/'; strtab[pos + l + 1] = '\n';
            pos += l + 2;
        }
        if (a->thin) {
            prev = key;
            if (m->parent) snprintf(fields[i], sizeof fields[i], "/%zu:%ld", at, m->origin);
            else snprintf(fields[i], sizeof fields[i], "/%zu", at);
        } else if (l > 15) snprintf(fields[i], sizeof fields[i], "/%zu", at);
        else snprintf(fields[i], sizeof fields[i], "%s/", key);
    }
    size_t names_len = 0;
    for (size_t i = 0; i < sv.n; i++) names_len += strlen(sv.v[i].name) + 1;
    size_t sym_body = 4 + sv.n * 4 + names_len;
    long off = AR_MAGIC_LEN + (sv.n ? (long)(sizeof(struct ar_hdr) + sym_body + (sym_body & 1)) : 0);
    if (tab_len) off += (long)(sizeof(struct ar_hdr) + tab_len + (tab_len & 1));
    for (size_t i = 0; i < a->n; i++) {
        offsets[i] = off;
        off += (long)sizeof(struct ar_hdr);
        if (!a->thin) off += a->v[i].size + (a->v[i].size & 1);
    }
    struct ar_out w;
    if (out_open(&w, path) < 0) goto out;
    FILE *out = w.f;
    fputs(a->thin ? "!<thin>\n" : AR_MAGIC, out);
    int bad = 0;
    if (sv.n && write_symtab_member(out, &sv, offsets, deterministic) < 0) bad = 1;
    if (!bad && tab_len) {
        fprintf(out, "%-16s%-12s%-6s%-6s%-8s%-10zu`\n", "//", "", "", "", "", tab_len + (tab_len & 1));
        fwrite(strtab, 1, tab_len, out);
        if (tab_len & 1) fputc('\n', out);
    }
    for (size_t i = 0; !bad && i < a->n; i++) {
        struct mem *m = &a->v[i];
        if (put_hdr(out, fields[i], m->mtime, m->uid, m->gid, m->mode, m->size) < 0) { bad = 1; break; }
        if (a->thin) continue;
        if (m->size) fwrite(m->data, 1, (size_t)m->size, out);
        if (m->size & 1) fputc('\n', out);
    }
    rc = out_commit(&w, bad);
out:
    symvec_free(&sv);
    free(offsets); free(strtab); free(fields);
    return rc;
}

/* ---- Operations ---- */

/* GNU ar 2.44's texts for V and for a command line it cannot use. */
static const char ar_gnu_version[] =
    "GNU ar (GNU Binutils for Debian) 2.44\n"
    "Copyright (C) 2025 Free Software Foundation, Inc.\n"
    "This program is free software; you may redistribute it under the terms of\n"
    "the GNU General Public License version 3 or (at your option) any later version.\n"
    "This program has absolutely no warranty.\n";
static const char ar_gnu_usage[] =
    "Usage: ar [emulation options] [-]{dmpqrstx}[abcDfilMNoOPsSTuvV] [--plugin <name>] [member-name] [count] archive-file file...\n"
    "       ar -M [<mri-script]\n"
    " commands:\n"
    "  d            - delete file(s) from the archive\n"
    "  m[ab]        - move file(s) in the archive\n"
    "  p            - print file(s) found in the archive\n"
    "  q[f]         - quick append file(s) to the archive\n"
    "  r[ab][f][u]  - replace existing or insert new file(s) into the archive\n"
    "  s            - act as ranlib\n"
    "  t[O][v]      - display contents of the archive\n"
    "  x[o]         - extract file(s) from the archive\n"
    " command specific modifiers:\n"
    "  [a]          - put file(s) after [member-name]\n"
    "  [b]          - put file(s) before [member-name] (same as [i])\n"
    "  [D]          - use zero for timestamps and uids/gids (default)\n"
    "  [U]          - use actual timestamps and uids/gids\n"
    "  [N]          - use instance [count] of name\n"
    "  [f]          - truncate inserted file names\n"
    "  [P]          - use full path names when matching\n"
    "  [o]          - preserve original dates\n"
    "  [O]          - display offsets of files in the archive\n"
    "  [u]          - only replace files that are newer than current archive contents\n"
    " generic modifiers:\n"
    "  [c]          - do not warn if the library had to be created\n"
    "  [s]          - create an archive index (cf. ranlib)\n"
    "  [l <text> ]  - specify the dependencies of this library\n"
    "  [S]          - do not build a symbol table\n"
    "  [T]          - deprecated, use --thin instead\n"
    "  [v]          - be verbose\n"
    "  [V]          - display the version number\n"
    "  @<file>      - read options from <file>\n"
    "  --target=BFDNAME - specify the target object format as BFDNAME\n"
    "  --output=DIRNAME - specify the output directory for extraction operations\n"
    "  --record-libdeps=<text> - specify the dependencies of this library\n"
    "  --thin       - make a thin archive\n"
    " optional:\n"
    "  --plugin <p> - load the specified plugin\n"
    " emulation options: \n"
    "  No emulation specific options\n"
    "ar: supported targets: elf64-x86-64 elf32-i386 elf32-iamcu elf32-x86-64 pei-i386 pe-x86-64 pei-x86-64 elf64-little elf64-big elf32-little elf32-big pe-bigobj-x86-64 pe-i386 pdb srec symbolsrec verilog tekhex binary ihex plugin\n";

static int ar_usage_error(void) {
    fflush(stdout);
    fputs(ar_gnu_usage, stderr);
    return EXECUTION_FAILURE;
}

static int ar_fatal(const char *fmt, ...) {
    va_list ap;
    fflush(stdout);
    fputs("ar: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    return EXECUTION_FAILURE;
}


struct opts {
    int verbose, create_quiet, update, preserve_time, full_path, thin;
    int want_symtab, offsets, deterministic, truncate;
    const char *libdeps;   /* --record-libdeps: stored as __.LIBDEP */
    char relpos_mode;      /* 0, 'a' or 'b' */
    const char *relpos, *output_dir;
    long count;            /* N: which occurrence, 0 = default */
};

static const char *base_of(const char *s) { const char *b = strrchr(s, '/'); return b ? b + 1 : s; }

static int name_matches(const struct opts *o, const struct mem *m, const char *want) {
    if (o->full_path) return !strcmp(m->name, want);
    return !strcmp(base_of(m->name), base_of(want));
}

/* Index of the count-th (1-based) member named WANT, or -1. */
static long find_member(const struct opts *o, const struct arc *a, const char *want, long count) {
    long seen = 0;
    if (count < 1) count = 1;
    for (size_t i = 0; i < a->n; i++)
        if (name_matches(o, &a->v[i], want) && ++seen == count) return (long)i;
    return -1;
}

/* Thin archive listings include the archive's directory on relative names. */
static const char *member_prefix(const struct arc *a, const struct mem *m) {
    return a->thin && !m->parent && m->name[0] != '/' ? a->dir : "";
}

/* OFFSETS: show the member's data offset, which GNU ar shows for members
   of normal archives (also those a thin archive refers to), not for files
   a thin archive names. */
static void print_verbose_entry(FILE *out, const struct mem *m, const char *prefix, int offsets) {
    char perm[10];
    const char *rwx = "rwxrwxrwx";
    for (int i = 0; i < 9; i++) perm[i] = (m->mode & (0400 >> i)) ? rwx[i] : '-';
    perm[9] = 0;
    if (m->mode & 04000) perm[2] = (m->mode & 0100) ? 's' : 'S';
    if (m->mode & 02000) perm[5] = (m->mode & 0010) ? 's' : 'S';
    if (m->mode & 01000) perm[8] = (m->mode & 0001) ? 't' : 'T';
    time_t t = (time_t)m->mtime;
    char tb[64] = "";
    struct tm *tm = localtime(&t);
    if (tm) strftime(tb, sizeof tb, "%b %e %H:%M %Y", tm);
    fprintf(out, "%s %ld/%ld %6ld %s %s%s", perm, m->uid, m->gid, m->size, tb, prefix, m->name);
    if (offsets) fprintf(out, " 0x%lx", m->offset);
    fputc('\n', out);
}

static int extract_to(struct arc *a, struct mem *m, const struct opts *o, const char *name) {
    unsigned char *d = mem_data(a, m);
    if (!d && m->size) return -1;
    if (o->verbose) { printf("x - %s\n", name); fflush(stdout); }
    char *path = NULL;  /* extract_member already joined --output */
    FILE *f = fopen(name, "wb");
    if (!f) { builtin_error("%s: %s", name, strerror(errno)); free(path); return -1; }
    int fail = 0, saved = 0;
    if (m->size && (fwrite(d, 1, (size_t)m->size, f) != (size_t)m->size || ferror(f))) { fail = 1; saved = errno; }
    if (fclose(f) != 0 && !fail) { fail = 1; saved = errno; }
    if (fail) {
        builtin_error("%s: %s", name, saved ? strerror(saved) : "write error");
        unlink(name);
        free(path);
        return -1;
    }
    chmod(name, m->mode & 07777);
    if (o->preserve_time) {
        struct timespec ts[2];
        ts[0].tv_sec = ts[1].tv_sec = (time_t)m->mtime;
        ts[0].tv_nsec = ts[1].tv_nsec = 0;
        utimensat(AT_FDCWD, name, ts, 0);
    }
    free(path);
    return 0;
}

static int extract_member(struct arc *a, struct mem *m, const struct opts *o) {
    const char *name = base_of(m->name);
    if (!o->output_dir) return extract_to(a, m, o, name);
    if (!*o->output_dir) { builtin_error("empty output directory"); return -1; }
    char *path;
    if (asprintf(&path, "%s/%s", o->output_dir, name) < 0) { builtin_error("out of memory"); return -1; }
    int rc = extract_to(a, m, o, path);
    free(path);
    return rc;
}

static void print_table_entry(const struct arc *a, const struct mem *m, const struct opts *o) {
    const char *prefix = member_prefix(a, m);
    int offsets = o->offsets && (!a->thin || m->parent);
    if (o->verbose) print_verbose_entry(stdout, m, prefix, offsets);
    else if (offsets) printf("%s%s 0x%lx\n", prefix, m->name, m->offset);
    else printf("%s%s\n", prefix, m->name);
}

/* One t, p or x step on member M. Returns -1 on failure. */
static int read_one(char op, struct arc *a, struct mem *m, const struct opts *o) {
    if (op == 't') { print_table_entry(a, m, o); return 0; }
    if (op == 'x') return extract_member(a, m, o);
    unsigned char *d = mem_data(a, m);
    if (!d && m->size) return -1;
    if (o->verbose) printf("\n<%s>\n\n", m->name);
    fflush(stdout);
    if (m->size && fwrite(d, 1, (size_t)m->size, stdout) != (size_t)m->size) return -1;
    fflush(stdout);
    return 0;
}

/* t, x and p visit every member, or, as GNU ar's map_over_members, each
   named file in turn: the first member of that name not visited yet (the
   count-th with N). */
static int op_read(char op, const char *arch, const char **files, size_t nf, const struct opts *o) {
    struct arc a; int missing;
    if (arc_load(arch, &a, &missing) < 0) return EXECUTION_FAILURE;
    if (missing) {
        fprintf(stderr, "ar: %s: %s\n", arch, strerror(ENOENT));
        arc_free(&a);
        return 9;
    }
    if (op == 'x' && a.thin) {
        fprintf(stderr, "ar: `x' cannot be used on thin archives.\n");
        arc_free(&a);
        return EXECUTION_FAILURE;
    }
    int rc = EXECUTION_SUCCESS;
    if (!nf) {
        for (size_t i = 0; i < a.n; i++)
            if (read_one(op, &a, &a.v[i], o) < 0) rc = EXECUTION_FAILURE;
    } else {
        char *visited = calloc(a.n ? a.n : 1, 1);
        if (!visited) { builtin_error("out of memory"); arc_free(&a); return EXECUTION_FAILURE; }
        for (size_t k = 0; k < nf; k++) {
            long seen = 0;
            size_t i;
            for (i = 0; i < a.n; i++) {
                if (visited[i] || !name_matches(o, &a.v[i], files[k])) continue;
                if (o->count > 0 && ++seen != o->count) continue;
                if (read_one(op, &a, &a.v[i], o) < 0) rc = EXECUTION_FAILURE;
                visited[i] = 1;
                break;
            }
            if (i == a.n) { fflush(stdout); fprintf(stderr, "no entry %s in archive\n", files[k]); }
        }
        free(visited);
    }
    fflush(stdout);
    arc_free(&a);
    return rc;
}

/* Position for inserted or moved members: end, or next to the relpos member. */
static size_t insert_pos(const struct opts *o, const struct arc *a) {
    if (!o->relpos_mode || !o->relpos) return a->n;
    long i = find_member(o, a, o->relpos, 1);
    if (i < 0) return a->n;
    return o->relpos_mode == 'a' ? (size_t)i + 1 : (size_t)i;
}

/* Add one operand to INPUTS. As GNU ar, an archive added to a thin archive
   (but not one replacing a member of its name) contributes its members:
   those of a thin archive as references to their files, those of a normal
   archive as references to it ("/K:OFF"), all relative to the thin
   archive's directory and appended. The whole operand is staged before
   the target is modified. */
static int collect_input(struct arc *inputs, const char *path, const struct arc *out,
                         const struct opts *o, int replacing) {
    struct mem m;
    if (load_input(&m, path, o->deterministic, out->thin, out->dir, o->full_path) < 0)
        return -1;
    int rc = 0;
    if (out->thin && !replacing && m.size >= AR_MAGIC_LEN &&
        (!memcmp(m.data, "!<thin>\n", AR_MAGIC_LEN) || !memcmp(m.data, AR_MAGIC, AR_MAGIC_LEN))) {
        struct arc nested;
        int missing;
        if (arc_load(path, &nested, &missing) < 0 || missing) rc = -1;
        for (size_t i = 0; !rc && i < nested.n; i++) {
            const struct mem *e = &nested.v[i];
            struct mem ref = {0};
            if (nested.thin && !e->parent) {
                char *member;
                if (asprintf(&member, "%s%s", *e->name == '/' ? "" : nested.dir, e->name) < 0) {
                    builtin_error("out of memory");
                    rc = -1;
                    break;
                }
                rc = load_input(&ref, member, o->deterministic, 1, out->dir, o->full_path);
                free(member);
            } else {
                /* A member of a normal archive keeps its header. */
                char *arch = NULL;
                if (!e->parent) arch = strdup(path);
                else if (asprintf(&arch, "%s%s", *e->parent == '/' ? "" : nested.dir, e->parent) < 0) arch = NULL;
                ref.parent = arch ? thin_name(out->dir, arch) : NULL;
                free(arch);
                ref.name = strdup(e->name);
                ref.data = malloc(e->size ? (size_t)e->size : 1);
                if (!ref.parent || !ref.name || !ref.data) { builtin_error("out of memory"); rc = -1; }
                else {
                    if (e->size) memcpy(ref.data, e->data, (size_t)e->size);
                    ref.size = e->size; ref.mtime = e->mtime; ref.uid = e->uid; ref.gid = e->gid;
                    ref.mode = e->mode; ref.file_mtime = e->mtime;
                    ref.origin = e->parent ? e->origin : e->offset - (long)sizeof(struct ar_hdr);
                }
            }
            ref.flat = 1;
            if (!rc) rc = arc_insert(inputs, inputs->n, &ref);
            mem_free(&ref);
        }
        arc_free(&nested);
    } else {
        m.given = path;
        rc = arc_insert(inputs, inputs->n, &m);
    }
    mem_free(&m);
    return rc;
}

/* The l record, which takes the place of a file named __.LIBDEP. */
static int libdep_input(struct arc *inputs, const struct opts *o) {
    struct mem dep = {0};
    size_t l = strlen(o->libdeps) + 1;
    dep.name = strdup(AR_LIBDEP); dep.data = malloc(l); dep.size = (long)l; dep.mode = 0644;
    if (!dep.name || !dep.data) { builtin_error("out of memory"); mem_free(&dep); return -1; }
    memcpy(dep.data, o->libdeps, l);
    if (arc_insert(inputs, inputs->n, &dep) < 0) { mem_free(&dep); return -1; }
    return 0;
}

/* Put one operand's inputs into the archive. Sets *changed when the
   archive is to be written. */
static int replace_inputs(char op, struct arc *a, struct arc *inputs, const struct opts *o, int *changed) {
    struct mem *in = inputs->v;
    /* As GNU ar: each input replaces the first original member of that
       name still in the archive; other inputs are added. A member kept by
       u stays original, so a later input of the same name is checked
       against it again. With a/b/i each input, replaced or added, is
       spliced in next to the position member as it stands at that point. */
    for (size_t k = 0; k < inputs->n; k++) {
        long i = -1;
        const char *shown = in[k].given ? in[k].given : in[k].name;
        for (size_t j = 0; op == 'r' && !in[k].flat && j < a->n; j++)
            if (!a->v[j].fresh && name_matches(o, &a->v[j], in[k].name)) { i = (long)j; break; }
        if (i >= 0) {
            if (o->update && in[k].file_mtime <= a->v[i].mtime) continue;
            if (o->verbose) printf("r - %s\n", shown);
            *changed = 1;
            /* Without a/b/i GNU ar puts the replacement after the first
               member whose name equals the old member's, counting members
               added by this run under the name they were given; with
               unique names that is in place. */
            size_t at = (size_t)i + 1;
            if (o->relpos_mode) at = insert_pos(o, a);
            else
                for (size_t j = 0; j < (size_t)i; j++) {
                    const char *nj = a->v[j].given ? a->v[j].given : a->v[j].name;
                    if (!strcmp(nj, a->v[i].name)) { at = j + 1; break; }
                }
            /* GNU ar links the new member into the slot just before the
               old one and then unlinks that slot, so the old member stays
               where it is, unreplaced. */
            if (at == (size_t)i) continue;
            in[k].fresh = 1;
            if (arc_insert(a, at, &in[k]) < 0) return -1;
            arc_remove(a, at < (size_t)i ? (size_t)i + 1 : (size_t)i, NULL);
        } else {
            if (o->verbose) printf("a - %s\n", shown);
            *changed = 1;
            in[k].fresh = 1;
            if (arc_insert(a, insert_pos(o, a), &in[k]) < 0) return -1;
        }
    }
    return 0;
}

/* A missing file that u would compare with a member is passed over, as
   GNU ar does before it opens the file. */
static int update_skips(const struct arc *a, const char *file, const struct opts *o) {
    struct stat st;
    if (!o->update) return 0;
    for (size_t j = 0; j < a->n; j++)
        if (!a->v[j].fresh && name_matches(o, &a->v[j], file))
            return stat(file, &st) < 0 && errno == ENOENT;
    return 0;
}

/* GNU ar keeps the empty archive it created when it then has nothing to
   change. */
static int write_empty(const char *path) {
    struct ar_out w;
    if (out_open(&w, path) < 0) return -1;
    fputs(AR_MAGIC, w.f);
    return out_commit(&w, 0);
}

/* d, m, q and r, as GNU ar's open_inarch, delete_members, move_members and
   replace_members. A missing archive is created empty; the archive is
   written only when the operation changed it (m always), and a fatal error
   leaves no new archive behind. AS_MOVE is m with c, which GNU ar runs as
   r without r's checks on thin archives. */
static int op_change(char op, const char *arch, const char **files, size_t nf, struct opts *o, int as_move) {
    struct arc a;
    int missing;
    if (arc_load(arch, &a, &missing) < 0) return EXECUTION_FAILURE;
    if (missing) {
        if (!o->create_quiet) fprintf(stderr, "ar: creating %s\n", arch);
        a.thin = o->thin;
    } else if ((op == 'r' || op == 'q') && !as_move && a.n && o->thin != a.thin) {
        if (o->thin) ar_fatal("Cannot convert existing library %s to thin format", arch);
        else ar_fatal("Cannot convert existing thin library %s to normal format", arch);
        arc_free(&a);
        return EXECUTION_FAILURE;
    } else if (o->thin && !a.thin && a.n) {
        /* GNU ar would write a thin archive referring to the members of
           the archive it replaces, losing them; refuse as for r and q. */
        ar_fatal("Cannot convert existing library %s to thin format", arch);
        arc_free(&a);
        return EXECUTION_FAILURE;
    } else if (o->thin) a.thin = 1;
    int rc = EXECUTION_SUCCESS, changed = 0;
    if (op == 'r' || op == 'q') {
        for (size_t k = 0; rc == EXECUTION_SUCCESS && k < nf; k++) {
            struct arc inputs = {0};
            if (op == 'r' && update_skips(&a, files[k], o)) continue;
            if (o->libdeps && !strcmp(o->full_path ? files[k] : base_of(files[k]), AR_LIBDEP)) {
                if (libdep_input(&inputs, o) < 0) rc = EXECUTION_FAILURE;
            } else {
                int replacing = 0;
                for (size_t j = 0; op == 'r' && j < a.n && !replacing; j++)
                    replacing = !a.v[j].fresh && name_matches(o, &a.v[j], files[k]);
                if (collect_input(&inputs, files[k], &a, o, replacing) < 0) rc = EXECUTION_FAILURE;
            }
            /* f: names cut to 15 bytes, as GNU ar's truncation. */
            for (size_t j = 0; o->truncate && !a.thin && j < inputs.n; j++)
                if (strlen(inputs.v[j].name) > 15) inputs.v[j].name[15] = 0;
            if (rc == EXECUTION_SUCCESS && replace_inputs(op, &a, &inputs, o, &changed) < 0)
                rc = EXECUTION_FAILURE;
            arc_free(&inputs);
        }
    } else if (op == 'd') {
        for (size_t k = 0; k < nf; k++) {
            /* GNU ar takes this as a request to drop the index. */
            if (!strcmp(files[k], "__.SYMDEF")) { o->want_symtab = 0; continue; }
            long i = find_member(o, &a, files[k], o->count);
            if (i < 0) { if (o->verbose) printf("No member named `%s'\n", files[k]); continue; }
            if (o->verbose) printf("d - %s\n", files[k]);
            arc_remove(&a, (size_t)i, NULL);
            changed = 1;
        }
    } else if (op == 'm') {
        changed = nf > 0;
        for (size_t k = 0; k < nf; k++) {
            long i = find_member(o, &a, files[k], 1);
            if (i < 0) { rc = ar_fatal("no entry %s in archive %s!", files[k], arch); break; }
            struct mem m;
            arc_remove(&a, (size_t)i, &m);
            if (arc_insert(&a, insert_pos(o, &a), &m) < 0) { mem_free(&m); rc = EXECUTION_FAILURE; break; }
            if (o->verbose) printf("m - %s\n", files[k]);
        }
    }
    fflush(stdout);
    if (rc == EXECUTION_SUCCESS) {
        if (changed) {
            if (arc_save(arch, &a, o->want_symtab, o->deterministic) < 0) rc = EXECUTION_FAILURE;
        } else if (missing && write_empty(arch) < 0) rc = EXECUTION_FAILURE;
    }
    arc_free(&a);
    return rc;
}

/* ---- MRI scripts (ar -M) ---- */

static int mri_words(char *s, char **w, int max) {
    int n = 0;
    while (*s && n < max) {
        while (*s == ' ' || *s == '\t' || *s == ',' || *s == '(' || *s == ')') s++;
        if (!*s) break;
        w[n++] = s;
        while (*s && *s != ' ' && *s != '\t' && *s != ',' && *s != '(' && *s != ')') s++;
        if (*s) *s++ = 0;
    }
    return n;
}

/* DIRECTORY archive [(module, ...)] [output]. Keep the parentheses until
   the output operand has been separated from the member list. */
static int mri_directory(char *args, int verbose) {
    /* Each member needs at least one byte and a separator. */
    char *members[1 + (strlen(args) + 1) / 2], *operands[3], *output = NULL;
    int count = 0;
    char *left = strchr(args, '(');
    if (left) {
        *left++ = 0;
        char *right = strchr(left, ')');
        if (!right || strchr(left, '(')) return -1;
        *right++ = 0;
        if (strpbrk(right, "(),")) return -1;
        int trailing = mri_words(right, operands, 2);
        if (trailing > 1) return -1;
        if (trailing) output = operands[0];
        for (char *comma = strchr(left, ','); comma; comma = strchr(comma + 1, ',')) {
            char next = comma[1 + strspn(comma + 1, " \t")];
            if (!next || next == ',') return -1;
        }
        count = mri_words(left, members, sizeof members / sizeof members[0]);
    }
    if (strpbrk(args, "(),") != NULL) return -1;
    int n = mri_words(args, operands, 3);
    if (n < 1 || n > (left ? 1 : 2)) return -1;
    if (n == 2) output = operands[1];

    struct arc archive;
    int missing, rc = 0;
    if (arc_load(operands[0], &archive, &missing) < 0 || missing) {
        if (missing) builtin_error("%s: %s", operands[0], strerror(ENOENT));
        arc_free(&archive);
        return 9;
    }
    FILE *dest = stdout;
    if (output && !(dest = fopen(output, "w"))) {
        fprintf(stderr, "Can't open file %s\n", output);
        dest = stdout;
    }
    /* With no filter, use archive order. With filters, GNU MRI visits
       the requested names last to first and lists every matching entry. */
    for (int j = count ? count - 1 : 0; j >= 0; j--) {
        const char *name = count ? members[j] : NULL;
        int found = 0;
        for (size_t i = 0; i < archive.n; i++) {
            const struct mem *m = &archive.v[i];
            const char *prefix = member_prefix(&archive, m);
            size_t len = strlen(prefix);
            if (name && (strncmp(name, prefix, len) || strcmp(name + len, m->name))) continue;
            found = 1;
            if (verbose) print_verbose_entry(dest, m, prefix, 0);
            else fprintf(dest, "%s%s\n", prefix, m->name);
        }
        if (name && !found) fprintf(stderr, "No entry %s in archive.\n", name);
    }
    if ((dest == stdout ? fflush(dest) : fclose(dest)) != 0) {
        builtin_error("cannot write listing: %s", strerror(errno));
        rc = 9;
    }
    arc_free(&archive);
    return rc;
}

static int run_mri(int deterministic) {
    struct arc cur = {0};
    char *out = NULL;
    int open = 0, lineno = 0, rc = EXECUTION_SUCCESS;
    char line[8192];
    struct opts o = {0};
    o.deterministic = deterministic;
    while (fgets(line, sizeof line, stdin)) {
        char *w[256];
        lineno++;
        line[strcspn(line, "\r\n")] = 0;
        char *c = line + strspn(line, " \t");
        if (!*c || *c == '*' || *c == ';') continue;
        if (!strncasecmp(c, "DIRECTORY", 9) && (!c[9] || c[9] == ' ' || c[9] == '\t')) {
            int result = mri_directory(c + 9, o.verbose);
            if (result < 0) goto syntax;
            if (result) { rc = result; goto done; }
            continue;
        }
        int n = mri_words(c, w, 256);
        if (!n) continue;
        const char *cmd = w[0];
        if (!strcasecmp(cmd, "END")) break;
        if (!strcasecmp(cmd, "CREATE") || !strcasecmp(cmd, "CREATETHIN")) {
            if (n < 2) goto syntax;
            arc_free(&cur); free(out);
            out = strdup(w[1]);
            cur.dir = dir_prefix(w[1]);
            cur.thin = !strcasecmp(cmd, "CREATETHIN");
            open = 1;
        } else if (!strcasecmp(cmd, "OPEN")) {
            int missing;
            if (n < 2) goto syntax;
            arc_free(&cur); free(out); out = NULL; open = 0;
            if (arc_load(w[1], &cur, &missing) < 0) { rc = 9; goto done; }
            if (missing) { builtin_error("%s: %s", w[1], strerror(ENOENT)); rc = 9; goto done; }
            out = strdup(w[1]); open = 1;
        } else if (!strcasecmp(cmd, "CLEAR")) {
            if (!open) goto noopen;
            for (size_t i = 0; i < cur.n; i++) mem_free(&cur.v[i]);
            cur.n = 0;
        } else if (!strcasecmp(cmd, "ADDMOD")) {
            if (!open) goto noopen;
            for (int i = 1; i < n; i++) {
                struct mem m;
                struct stat st;
                if (stat(w[i], &st) < 0) { builtin_error("can't open file %s", w[i]); rc = 9; goto done; }
                if (load_input(&m, w[i], deterministic, cur.thin, cur.dir, 0) < 0) { rc = 9; goto done; }
                /* Prepend this ADDMOD group in operand order. */
                if (arc_insert(&cur, i - 1, &m) < 0) { mem_free(&m); rc = 9; goto done; }
            }
        } else if (!strcasecmp(cmd, "ADDLIB")) {
            if (!open) goto noopen;
            struct arc lib; int missing;
            if (n < 2) goto syntax;
            if (arc_load(w[1], &lib, &missing) < 0) { rc = 9; goto done; }
            if (missing) { builtin_error("can't open file %s", w[1]); arc_free(&lib); rc = 9; goto done; }
            for (size_t i = 0; i < lib.n; i++) {
                if (n > 2) {
                    int want = 0;
                    for (int j = 2; j < n; j++) if (!strcmp(lib.v[i].name, w[j])) want = 1;
                    if (!want) continue;
                }
                if (!mem_data(&lib, &lib.v[i]) && lib.v[i].size) continue;
                struct mem m = lib.v[i];
                memset(&lib.v[i], 0, sizeof lib.v[i]);
                if (lib.thin) {
                    char **ref = m.parent ? &m.parent : &m.name;
                    char *full = thin_name(cur.dir, *ref);
                    if (!full) { builtin_error("out of memory"); mem_free(&m); arc_free(&lib); rc = 9; goto done; }
                    free(*ref); *ref = full;
                }
                if (arc_insert(&cur, cur.n, &m) < 0) { mem_free(&m); arc_free(&lib); rc = 9; goto done; }
            }
            arc_free(&lib);
        } else if (!strcasecmp(cmd, "DELETE")) {
            if (!open) goto noopen;
            for (int i = 1; i < n; i++) {
                long k = find_member(&o, &cur, w[i], 1);
                if (k < 0) builtin_error("%s: no such module", w[i]);
                else arc_remove(&cur, (size_t)k, NULL);
            }
        } else if (!strcasecmp(cmd, "REPLACE")) {
            if (!open) goto noopen;
            for (int i = 1; i < n; i++) {
                struct mem m;
                if (load_input(&m, w[i], deterministic, cur.thin, cur.dir, 0) < 0) { rc = 9; goto done; }
                long k = find_member(&o, &cur, m.name, 1);
                if (k < 0) { builtin_error("%s: no such module", w[i]); mem_free(&m); continue; }
                mem_free(&cur.v[k]); cur.v[k] = m;
            }
        } else if (!strcasecmp(cmd, "EXTRACT")) {
            if (!open) goto noopen;
            for (int i = 1; i < n; i++) {
                long k = find_member(&o, &cur, w[i], 1);
                if (k < 0) builtin_error("%s: no such module", w[i]);
                else extract_member(&cur, &cur.v[k], &o);
            }
        } else if (!strcasecmp(cmd, "LIST") || !strcasecmp(cmd, "VERBOSE")) {
            if (!strcasecmp(cmd, "VERBOSE")) { o.verbose = !o.verbose; continue; }
            if (!open) goto noopen;
            for (size_t i = 0; i < cur.n; i++) print_verbose_entry(stdout, &cur.v[i], "", 0);
            fflush(stdout);
        } else if (!strcasecmp(cmd, "SAVE")) {
            if (!open) goto noopen;
            if (arc_save(out, &cur, 1, deterministic) < 0) { rc = 9; goto done; }
            arc_free(&cur); free(out); out = NULL; open = 0;
        } else goto syntax;
        continue;
syntax:
        fprintf(stderr, "Syntax error in archive script, line %d\n", lineno);
        continue;
noopen:
        builtin_error("no open output archive");
        rc = 9; goto done;
    }
done:
    arc_free(&cur);
    free(out);
    return rc;
}

/* ---- Argument handling ---- */

/* Expand @FILE arguments (whitespace-separated words, with simple quotes
   and backslashes). A file that cannot be read is left as the word. */
static WORD_LIST *expand_response(WORD_LIST *list, int depth) {
    WORD_LIST *head = NULL, **tail = &head;
    for (WORD_LIST *p = list; p; p = p->next) {
        const char *w = p->word->word;
        FILE *f = (w[0] == '@' && w[1] && depth < 8) ? fopen(w + 1, "r") : NULL;
        if (!f) { *tail = make_word_list(make_word(w), NULL); tail = &(*tail)->next; continue; }
        WORD_LIST *sub = NULL, **st = &sub;
        char buf[4096]; size_t bl = 0; int c, q = 0, inword = 0;
        while ((c = fgetc(f)) != EOF || inword) {
            if (c == EOF || (!q && (c == ' ' || c == '\t' || c == '\n' || c == '\r'))) {
                if (inword) {
                    buf[bl] = 0;
                    *st = make_word_list(make_word(buf), NULL); st = &(*st)->next;
                    bl = 0; inword = 0;
                }
                if (c == EOF) break;
                continue;
            }
            inword = 1;
            if (c == '\\') { c = fgetc(f); if (c == EOF) break; }
            else if (!q && (c == '\'' || c == '"')) { q = c; continue; }
            else if (q && c == q) { q = 0; continue; }
            if (bl + 1 < sizeof buf) buf[bl++] = (char)c;
        }
        fclose(f);
        WORD_LIST *exp = expand_response(sub, depth + 1);
        dispose_words(sub);
        *tail = exp;
        while (*tail) tail = &(*tail)->next;
    }
    return head;
}


/* Whether ARCH is a file with something in it; or say what it is. */
static int usable_archive(const char *who, const char *arch, struct stat *st) {
    if (stat(arch, st) < 0) {
        if (errno == ENOENT) fprintf(stderr, "%s: '%s': No such file\n", who, arch);
        else fprintf(stderr, "%s: Warning: could not locate '%s'.  reason: %s\n", who, arch, strerror(errno));
        return 0;
    }
    if (S_ISREG(st->st_mode)) return st->st_size > 0;
    if (S_ISDIR(st->st_mode)) fprintf(stderr, "%s: Warning: '%s' is a directory\n", who, arch);
    else fprintf(stderr, "%s: Warning: '%s' is not an ordinary file\n", who, arch);
    return 0;
}

/* s, and t with s: GNU ar's ranlib_only on the first operand alone. */
static int op_ranlib(const char *arch, const struct opts *o) {
    struct stat st;
    if (!usable_archive("ar", arch, &st)) return EXECUTION_FAILURE;
    struct arc a; int missing;
    if (arc_load(arch, &a, &missing) < 0) return EXECUTION_FAILURE;
    if (missing) { fprintf(stderr, "ar: '%s': No such file\n", arch); arc_free(&a); return EXECUTION_FAILURE; }
    if (o->thin && !a.thin && a.n) {
        ar_fatal("Cannot convert existing library %s to thin format", arch);
        arc_free(&a);
        return EXECUTION_FAILURE;
    }
    if (o->thin) a.thin = 1;
    int rc = arc_save(arch, &a, 1, o->deterministic) < 0 ? EXECUTION_FAILURE : EXECUTION_SUCCESS;
    arc_free(&a);
    return rc;
}

/* Allocations that live until the command is done. */
struct ar_pool { void **v; size_t n, cap; };
static void *pool_alloc(struct ar_pool *p, size_t size) {
    if (p->n == p->cap) {
        size_t nc = p->cap ? p->cap * 2 : 8;
        void **nv = realloc(p->v, nc * sizeof *nv);
        if (!nv) return NULL;
        p->v = nv; p->cap = nc;
    }
    void *m = malloc(size ? size : 1);
    if (m) p->v[p->n++] = m;
    return m;
}
static void pool_free(struct ar_pool *p) {
    for (size_t i = 0; i < p->n; i++) free(p->v[i]);
    free(p->v);
    memset(p, 0, sizeof *p);
}

struct ar_cmd {
    char op;              /* d m p q r t x, or 0 */
    int write_armap;      /* s 1, S -1: the last one given counts */
    int det;              /* D 1, U 0, neither -1 */
    int show_help, show_version, mri, postype, counted;
};

/* GNU ar's decode_options: a first word without '-' is split into one
   option per letter; then getopt runs, with permutation, over
   "hdmpqrtxl:coOVsSuvabiMNfPTDU". While no operation (and no s) has been
   given, the first operand is split and parsed again, with the option
   before it as the name in diagnostics. Returns -1 with the operands in
   *pos, or an exit status. */
static int ar_parse(struct ar_pool *pool, const char **cur, size_t cn, struct ar_cmd *c,
                    struct opts *o, const char ***pos, size_t *npos) {
    const char *argv0 = "ar";
    for (;;) {
        const char **el = cur;
        size_t en = cn;
        if (cn > 0 && cur[0][0] != '-') {
            size_t len = strlen(cur[0]);
            char *buf = pool_alloc(pool, 3 * len + 1);
            el = pool_alloc(pool, (len + cn) * sizeof *el);
            if (!buf || !el) { builtin_error("out of memory"); return EXECUTION_FAILURE; }
            for (size_t k = 0; k < len; k++) {
                buf[3 * k] = '-'; buf[3 * k + 1] = cur[0][k]; buf[3 * k + 2] = 0;
                el[k] = buf + 3 * k;
            }
            for (size_t k = 1; k < cn; k++) el[len + k - 1] = cur[k];
            en = len + cn - 1;
        }
        const char **non = pool_alloc(pool, (en + 1) * sizeof *non);
        if (!non) { builtin_error("out of memory"); return EXECUTION_FAILURE; }
        size_t nn = 0;
        const char *last = argv0;
        for (size_t i = 0; i < en; i++) {
            const char *e = el[i];
            if (!strcmp(e, "--")) { last = e; while (++i < en) non[nn++] = el[i]; break; }
            if (e[0] != '-' || !e[1]) { non[nn++] = e; continue; }
            last = e;
            if (e[1] == '-') {
                size_t l = strlen(e + 2);
                if (l && !strncmp(e + 2, "help", l)) c->show_help = 1;
                else if (l && !strncmp(e + 2, "version", l)) c->show_version = 1;
                else { fprintf(stderr, "%s: unrecognized option '%s'\n", argv0, e); return ar_usage_error(); }
                continue;
            }
            for (const char *p = e + 1; *p; p++) {
                if (*p == 'l') {
                    /* The rest of the word, or else the next word, even a
                       letter split from the first word ("rlc" takes "-c"). */
                    const char *arg = p + 1;
                    if (!*arg) {
                        if (i + 1 >= en) {
                            fprintf(stderr, "%s: option requires an argument -- 'l'\n", argv0);
                            return ar_usage_error();
                        }
                        arg = last = el[++i];
                    }
                    if (o->libdeps) return ar_fatal("libdeps specified more than once");
                    o->libdeps = arg;
                    break;
                }
                switch (*p) {
                case 'd': case 'm': case 'p': case 'q': case 'r': case 't': case 'x':
                    if (c->op) return ar_fatal("two different operation options specified");
                    c->op = *p; break;
                case 'h': c->show_help = 1; break;
                case 'c': o->create_quiet = 1; break;
                case 'o': o->preserve_time = 1; break;
                case 'O': o->offsets = 1; break;
                case 'V': c->show_version = 1; break;
                case 's': c->write_armap = 1; break;
                case 'S': c->write_armap = -1; break;
                case 'u': o->update = 1; break;
                case 'v': o->verbose = 1; break;
                case 'a': c->postype = 'a'; break;
                case 'b': case 'i': c->postype = 'b'; break;
                case 'M': c->mri = 1; break;
                case 'N': c->counted = 1; break;
                case 'f': o->truncate = 1; break;
                case 'P': o->full_path = 1; break;
                case 'T': o->thin = 1; break;
                case 'D': c->det = 1; break;
                case 'U': c->det = 0; break;
                default:
                    fprintf(stderr, "%s: invalid option -- '%c'\n", argv0, *p);
                    return ar_usage_error();
                }
            }
        }
        /* GNU ar would loop for ever on an operand "-" here. */
        if (!c->op && c->write_armap != 1 && !c->mri && nn && non[0][0] != '-') {
            argv0 = last; cur = non; cn = nn;
            continue;
        }
        *pos = non; *npos = nn;
        return -1;
    }
}

static int ar_run(struct ar_pool *pool, WORD_LIST *list, int thin, const char *output_dir, const char *libdeps) {
    struct opts o = {0};
    struct ar_cmd c = {0};
    const char **words, **pos;
    size_t n = 0, npos;
    c.det = -1;
    o.libdeps = libdeps; o.thin = thin; o.output_dir = output_dir;
    for (WORD_LIST *p = list; p; p = p->next) n++;
    if (!(words = pool_alloc(pool, (n + 1) * sizeof *words))) { builtin_error("out of memory"); return EXECUTION_FAILURE; }
    n = 0;
    for (WORD_LIST *p = list; p; p = p->next) words[n++] = p->word->word;
    if (!n) return ar_usage_error();
    int rc = ar_parse(pool, words, n, &c, &o, &pos, &npos);
    if (rc >= 0) return rc;
    if (c.show_help) {
        extern char *ar_doc[];
        puts("Usage: ar [-]{dmpqrstx}[abcDfilMNoOPsSTuUvV] [member-name] [count] archive-file [file...]");
        for (char **line = ar_doc; *line; line++) puts(*line);
        return EXECUTION_SUCCESS;
    }
    if (c.show_version) { fputs(ar_gnu_version, stdout); fflush(stdout); return EXECUTION_SUCCESS; }
    o.deterministic = c.det != 0;
    if (c.mri) return run_mri(o.deterministic);
    if (!npos) return ar_usage_error();
    /* GNU ar cannot write an index with q, so q with s or S runs as r. */
    if (c.op == 'q' && c.write_armap) c.op = 'r';
    if ((!c.op || c.op == 't') && c.write_armap == 1) return op_ranlib(pos[0], &o);
    if (!c.op) return ar_fatal("no operation specified");
    if (o.update && c.op != 'r') return ar_fatal("`u' is only meaningful with the `r' option.");
    /* GNU ar warns here but still compares times: members stored with
       mtime 0 are always replaced, members with real times are kept when
       the input is not newer. */
    if (o.update && c.det > 0)
        fprintf(stderr, "ar: `u' is not meaningful with the `D' option - replacement will always happen.\n");
    if (o.update && c.det < 0)
        fprintf(stderr, "ar: `u' modifier ignored since `D' is the default (see `U')\n");
    o.want_symtab = c.write_armap >= 0;
    size_t pi = 0;
    /* Every operation takes the position operand; r, q and m use it. */
    if (c.postype) {
        if (pi >= npos) return ar_fatal("missing position arg.");
        o.relpos = pos[pi++];
        if (c.op == 'r' || c.op == 'q' || c.op == 'm') o.relpos_mode = (char)c.postype;
    }
    if (c.counted) {
        if (c.op != 'x' && c.op != 'd') return ar_fatal("`N' is only meaningful with the `x' and `d' options.");
        if (pi >= npos) return ar_fatal("`N' missing value.");
        o.count = atoi(pos[pi++]);
        if (o.count <= 0) return ar_fatal("Value for `N' must be positive.");
    }
    if (pi >= npos) return ar_usage_error();
    const char *arch = pos[pi++];
    const char **files = pos + pi;
    size_t nf = npos - pi;
    if (o.libdeps) {
        /* GNU ar operates on __.LIBDEP as the second file named. */
        const char **nfiles = pool_alloc(pool, (nf + 2) * sizeof *nfiles);
        if (!nfiles) { builtin_error("out of memory"); return EXECUTION_FAILURE; }
        if (nf) { nfiles[0] = files[0]; memcpy(nfiles + 1, files, nf * sizeof *files); }
        nfiles[nf != 0] = AR_LIBDEP;
        files = nfiles;
        nf++;
    }
    switch (c.op) {
    case 't': case 'x': case 'p': return op_read(c.op, arch, files, nf, &o);
    /* m with c: GNU ar creates the archive and runs r. */
    case 'm': if (o.create_quiet) return op_change('r', arch, files, nf, &o, 1); /* fall through */
    default: return op_change(c.op, arch, files, nf, &o, 0);
    }
}

static int ar_main(WORD_LIST *list, int thin, const char *output_dir, const char *libdeps) {
    struct ar_pool pool = {0};
    int rc = ar_run(&pool, list, thin, output_dir, libdeps);
    pool_free(&pool);
    return rc;
}

int ar_builtin(WORD_LIST *list) {
    WORD_LIST *exp = expand_response(list, 0), **pp = &exp;
    int thin = 0;
    const char *output_dir = NULL, *libdeps = NULL;
    WORD_LIST *options = NULL;
    while (*pp) {
        const char *w = (*pp)->word->word;
        if (!strcmp(w, "--")) break;
        WORD_LIST *first = *pp, *last = first;
        if (!strcmp(w, "--thin")) thin = 1;
        else if (!strncmp(w, "--output=", 9)) output_dir = w + 9;
        else if (!strncmp(w, "--record-libdeps=", 17)) libdeps = w + 17;
        else if (!strncmp(w, "--plugin=", 9) || !strncmp(w, "--target=", 9)) ;  /* no plugins; one target */
        else if (!strcmp(w, "--record-libdeps") || !strcmp(w, "--plugin") || !strcmp(w, "--target")) {
            if (!first->next) {
                builtin_error("%s requires an argument", w);
                dispose_words(options); dispose_words(exp); return EXECUTION_FAILURE;
            }
            last = first->next;
            if (w[2] == 'r') libdeps = last->word->word;
        }
        else if (!strcmp(w, "--output")) {
            if (!first->next) {
                builtin_error("--output requires a directory");
                dispose_words(options); dispose_words(exp); return EXECUTION_FAILURE;
            }
            last = first->next; output_dir = last->word->word;
        } else { pp = &first->next; continue; }
        *pp = last->next; last->next = options; options = first;
    }
    int rc = ar_main(exp, thin, output_dir, libdeps);
    dispose_words(options);
    dispose_words(exp);
    return rc;
}

/* ranlib -t: the archive is as new as its index. 1 for an archive without an
   index, -1 for what is no archive. */
static int ranlib_touch(const char *arch) {
    struct ar_hdr h;
    char magic[AR_MAGIC_LEN];
    int fd = open(arch, O_RDWR | O_CLOEXEC);
    if (fd < 0) { fprintf(stderr, "ranlib: %s: %s\n", arch, strerror(errno)); return -1; }
    int rc = 1;
    if (read(fd, magic, sizeof magic) != sizeof magic
        || (memcmp(magic, AR_MAGIC, sizeof magic) && memcmp(magic, "!<thin>\n", sizeof magic))) {
        fprintf(stderr, "ranlib: %s: file format not recognized\n", arch);
        rc = -1;
    } else if (read(fd, &h, sizeof h) != (ssize_t)sizeof h || !member_is_symtab(&h))
        fprintf(stderr, "ranlib: %s: no archive map to update\n", arch);
    else if (futimens(fd, NULL) < 0) fprintf(stderr, "ranlib: %s: %s\n", arch, strerror(errno));
    else rc = 0;
    close(fd);
    return rc;
}

static void ranlib_usage(FILE *to) {
    fputs("Usage: ranlib [options] archive\n"
          " Write the index of symbols by which a linker finds the members of an archive.\n"
          "  -D             the index has the date 0 (the default)\n"
          "  -U             the index has the date of today\n"
          "  -t             only make the archive newer than its index\n"
          "  --plugin NAME  accepted; there are no plugins\n"
          "  @FILE          read more arguments from FILE\n"
          "  -h, --help     show this help\n"
          "  -v, --version  show the version\n", to);
}

int bos_ranlib_run(WORD_LIST *list) {
    static const struct bos_longopt longs[] = {
        { "help", BOS_NO_ARG, 'h' }, { "version", BOS_NO_ARG, 'v' }, { "plugin", BOS_REQ_ARG, 'P' }, { NULL, 0, 0 } };
    WORD_LIST *words = expand_response(list, 0);
    struct opts o = { .want_symtab = 1, .deterministic = 1 };
    bos_getopt g;
    int c, touch = 0, status = EXECUTION_SUCCESS;

    bos_getopt_init(&g, "ranlib", "DhHUvVt", longs, words);
    g.no_hint = 1;
    while ((c = bos_getopt_next(&g)) != -1) {
        if (c == 'D') o.deterministic = 1;
        else if (c == 'U') o.deterministic = 0;
        else if (c == 't') touch = 1;
        else if (c == 'v' || c == 'V') { printf("GNU ranlib%s", ar_gnu_version + strlen("GNU ar")); goto done; }
        else if (c == 'h' || c == 'H') { ranlib_usage(stdout); goto done; }
        else if (c != 'P') { ranlib_usage(stderr); goto done; }     /* GNU's status for this is 0 */
    }
    if (!g.noperands) { ranlib_usage(stderr); status = EXECUTION_FAILURE; }
    for (int i = 0; i < g.noperands; i++) {
        struct stat st;
        if (!usable_archive("ranlib", g.operands[i], &st)) { status = EXECUTION_FAILURE; continue; }
        int bad = touch ? ranlib_touch(g.operands[i]) : op_ranlib(g.operands[i], &o) ? -1 : 0;
        if (bad) status = EXECUTION_FAILURE;
        if (bad < 0) break;
    }
done:
    bos_getopt_free(&g);
    dispose_words(words);
    return sh_chkwrite(status);
}

char *ar_doc[] = {
    "Create, change, list or extract ar archives.",
    "",
    "Operations: d delete, m move, p print, q append, r replace or add,",
    "s rebuild the symbol index, t list, x extract. Modifiers: a/b/i place",
    "next to a named member, c stay quiet when creating, D/U zero or keep",
    "times and owners (D is the default), N pick the Nth same-named member,",
    "o keep stored times on extraction, O show offsets, P store and match full paths,",
    "S skip the index, T or --thin record paths instead of contents,",
    "u only replace older members, v report each step. -M reads an MRI",
    "script from standard input; @FILE reads more arguments from FILE.",
    "--output DIR extracts members beneath DIR. -V or --version prints the version.",
    (char *)NULL
};
struct builtin ar_struct = {"ar", ar_builtin, BUILTIN_ENABLED, ar_doc,
    "ar [-D|-U] [-]{dmpqrstx}[abcDfilMNoOPsSTuUvV] [member-name] [count] archive-file file...", 0};
