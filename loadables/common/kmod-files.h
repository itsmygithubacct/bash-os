/* SPDX-License-Identifier: MIT */
/* The files of kernel modules, for modinfo, depmod and kmod: a module (plain,
   .ko.xz or .ko.zst) with its .modinfo strings, symbols and signature, and
   the index files modules.*.bin that depmod writes. Written from elf(5),
   the public headers of the kernel, modules.dep.bin(5), RFC 5652 and observed
   files. Every offset and length in a file is checked before it is used.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */
#ifndef BASHOS_KMOD_FILES_H
#define BASHOS_KMOD_FILES_H

#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <lzma.h>
#include <zstd.h>

#define KF_UNUSED __attribute__ ((unused))

static void KF_UNUSED
kf_version (void)
{
    puts ("kmod version 34.2\n+ZSTD +XZ -ZLIB +OPENSSL");
}

static void *
kf_alloc (void *old, size_t size)
{
    void *p = realloc (old, size ? size : 1);

    if (p == NULL)
    {
        builtin_error ("FATAL: memory exhausted");
        fflush (stdout);
        _exit (1);
    }
    return p;
}

static char *
kf_copy (const char *text, size_t length)
{
    char *p = kf_alloc (NULL, length + 1);

    memcpy (p, text, length);
    p[length] = '\0';
    return p;
}

/* A, B and C in one new string. */
static char *
kf_join (const char *a, const char *b, const char *c)
{
    size_t la = strlen (a), lb = strlen (b), lc = strlen (c);
    char *p = kf_alloc (NULL, la + lb + lc + 1);

    memcpy (p, a, la);
    memcpy (p + la, b, lb);
    memcpy (p + la + lb, c, lc + 1);
    return p;
}

static char *
kf_absolute (const char *path)
{
    char here[PATH_MAX];

    if (path[0] == '/' || getcwd (here, sizeof here) == NULL)
        return kf_copy (path, strlen (path));
    return kf_join (here, "/", path);
}

/* ---- names ---- */

/* Whether PATH ends like a module; *PLAIN is its length without the ending of
   the compression. */
static int
kf_is_module_name (const char *path, size_t *plain)
{
    static const char *const ends[] = { ".ko", ".ko.xz", ".ko.zst" };
    size_t n = strlen (path);

    for (size_t i = 0; i < 3; i++)
    {
        size_t e = strlen (ends[i]);
        if (n > e && strcmp (path + n - e, ends[i]) == 0)
        {
            if (plain)
                *plain = n - e + 3;
            return 1;
        }
    }
    return 0;
}

/* The name of the module in the file PATH: up to the first dot, with `_'. */
static char *
kf_module_name (const char *path)
{
    const char *base = strrchr (path, '/');
    char *name;

    base = base ? base + 1 : path;
    name = kf_copy (base, strcspn (base, "."));
    for (char *p = name; *p; p++)
        if (*p == '-')
            *p = '_';
    return name;
}

/* An alias as the index has it: `_' for `-', but not between brackets. NULL
   when the brackets do not match. */
static char *
kf_alias_key (const char *alias)
{
    char *key = kf_copy (alias, strlen (alias)), *p;

    for (p = key; *p; p++)
        if (*p == '-')
            *p = '_';
        else if (*p == ']' || (*p == '[' && (p = strchr (p, ']')) == NULL))
        {
            free (key);
            return NULL;
        }
    return key;
}

/* ---- reading a file ---- */

struct kf_file
{
    unsigned char *data;
    size_t size;
    int wide, big;              /* 64 bits; the high byte first */
    uint64_t headers;           /* where the table of sections is */
    unsigned count, names;
};

static void
kf_close (struct kf_file *f)
{
    free (f->data);
    f->data = NULL;
}

/* All of the file PATH; 0, or the error's number. */
static int
kf_read_all (const char *path, struct kf_file *f)
{
    int fd = open (path, O_RDONLY | O_CLOEXEC), wrong = 0;
    struct stat st;
    size_t room;

    f->data = NULL;
    f->size = 0;
    if (fd < 0)
        return errno;
    if (fstat (fd, &st) < 0)
        wrong = errno;
    else if (S_ISDIR (st.st_mode))
        wrong = EISDIR;
    else
    {
        room = st.st_size > 0 ? (size_t) st.st_size + 1 : 4096;
        f->data = kf_alloc (NULL, room);
        for (;;)
        {
            ssize_t n;

            if (f->size == room)
                f->data = kf_alloc (f->data, room *= 2);
            n = read (fd, f->data + f->size, room - f->size);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0)
                wrong = errno;
            if (n <= 0)
                break;
            f->size += (size_t) n;
        }
    }
    close (fd);
    if (wrong)
        kf_close (f);
    return wrong;
}

static int
kf_unxz (struct kf_file *f)
{
    lzma_stream s = LZMA_STREAM_INIT;
    lzma_ret r = lzma_stream_decoder (&s, UINT64_MAX, LZMA_CONCATENATED);
    size_t room = f->size * 4 + 65536;
    unsigned char *out;
    const char *text;

    if (r != LZMA_OK)
        return ENOMEM;
    out = kf_alloc (NULL, room);
    s.next_in = f->data;
    s.avail_in = f->size;
    s.next_out = out;
    s.avail_out = room;
    while ((r = lzma_code (&s, LZMA_FINISH)) == LZMA_OK)
        if (s.avail_out == 0)
        {
            out = kf_alloc (out, room * 2);
            s.next_out = out + room;
            s.avail_out = room;
            room *= 2;
        }
    if (r == LZMA_STREAM_END)
    {
        free (f->data);
        f->data = out;
        f->size = room - s.avail_out;
        lzma_end (&s);
        return 0;
    }
    lzma_end (&s);
    free (out);
    text = r == LZMA_MEM_ERROR ? "Memory allocation failed"
        : r == LZMA_FORMAT_ERROR ? "File format not recognized"
        : r == LZMA_OPTIONS_ERROR ? "Unsupported compression options"
        : r == LZMA_DATA_ERROR ? "File is corrupt"
        : r == LZMA_BUF_ERROR ? "Unexpected end of input" : "Internal error (bug)";
    fflush (stdout);
    fprintf (stderr, "libkmod: ERROR: xz_uncompress_belch: xz: %s\n", text);
    return EINVAL;
}

static int
kf_unzstd (struct kf_file *f)
{
    unsigned long long size = ZSTD_getFrameContentSize (f->data, f->size);
    const char *text = NULL;
    unsigned char *out = NULL;
    size_t n = 0;

    if (size == ZSTD_CONTENTSIZE_ERROR || size == ZSTD_CONTENTSIZE_UNKNOWN || size > SIZE_MAX / 2)
        text = "Failed to determine decompression size";
    else if ((out = malloc (size ? (size_t) size : 1)) == NULL)
        return ENOMEM;
    else if (ZSTD_isError (n = ZSTD_decompress (out, (size_t) size, f->data, f->size)))
        text = ZSTD_getErrorName (n);
    if (text)
    {
        free (out);
        fflush (stdout);
        fprintf (stderr, "libkmod: ERROR: kmod_file_load_zstd: zstd: %s\n", text);
        return EINVAL;
    }
    free (f->data);
    f->data = out;
    f->size = n;
    return 0;
}

static uint64_t
kf_number (const struct kf_file *f, uint64_t at, int bytes)
{
    uint64_t v = 0;

    for (int i = 0; i < bytes; i++)
        v = v << 8 | f->data[at + (uint64_t) (f->big ? i : bytes - 1 - i)];
    return v;
}

struct kf_section { uint64_t at, size, link, entry; const char *name; };

/* Section I, checked; 0 or an error. */
static int
kf_section (const struct kf_file *f, unsigned i, struct kf_section *s)
{
    uint64_t h = f->headers + (uint64_t) i * (f->wide ? 64 : 40);

    if (f->wide)
    {
        s->at = kf_number (f, h + 24, 8);
        s->size = kf_number (f, h + 32, 8);
        s->link = kf_number (f, h + 40, 4);
        s->entry = kf_number (f, h + 56, 8);
    }
    else
    {
        s->at = kf_number (f, h + 16, 4);
        s->size = kf_number (f, h + 20, 4);
        s->link = kf_number (f, h + 24, 4);
        s->entry = kf_number (f, h + 36, 4);
    }
    return s->at > f->size || s->size > f->size - s->at ? EINVAL : 0;
}

/* The section called NAME: 0, or ENODATA when there is none in the file. */
static int
kf_find (const struct kf_file *f, const char *name, struct kf_section *s)
{
    struct kf_section names;

    if (kf_section (f, f->names, &names))
        return ENODATA;
    for (unsigned i = 1; i < f->count; i++)
    {
        uint64_t at = kf_number (f, f->headers + (uint64_t) i * (f->wide ? 64 : 40), 4);

        if (at < names.size && strcmp ((const char *) f->data + names.at + at, name) == 0
            && kf_section (f, i, s) == 0 && s->at)
            return 0;
    }
    return ENODATA;
}

/* Read the module in PATH; 0, or the error's number. */
static int
kf_open (const char *path, struct kf_file *f)
{
    static const unsigned char xz[] = { 0xfd, '7', 'z', 'X', 'Z', 0 };
    static const unsigned char zstd[] = { 0x28, 0xb5, 0x2f, 0xfd };
    struct kf_section names;
    int wrong = kf_read_all (path, f);

    if (wrong)
        return wrong;
    if (f->size < 6)
        wrong = EINVAL;
    else if (memcmp (f->data, xz, 6) == 0)
        wrong = kf_unxz (f);
    else if (memcmp (f->data, zstd, 4) == 0)
        wrong = kf_unzstd (f);
    else if (f->data[0] == 0x1f && f->data[1] == 0x8b)
        wrong = ENOSYS;
    if (wrong == 0)
    {
        if (f->size <= 16 || memcmp (f->data, "\177ELF", 4) != 0)
            wrong = ENOEXEC;
        else
        {
            f->wide = f->data[4] == 2;
            f->big = f->data[5] == 2;
            if ((f->data[4] != 1 && f->data[4] != 2) || (f->data[5] != 1 && f->data[5] != 2)
                || f->size < (f->wide ? 64u : 52u))
                wrong = EINVAL;
        }
    }
    if (wrong == 0)
    {
        unsigned each = f->wide ? 64 : 40;

        f->headers = kf_number (f, f->wide ? 40 : 32, f->wide ? 8 : 4);
        f->count = (unsigned) kf_number (f, f->wide ? 60 : 48, 2);
        f->names = (unsigned) kf_number (f, f->wide ? 62 : 50, 2);
        if (kf_number (f, f->wide ? 58 : 46, 2) != each || f->headers > f->size
            || (uint64_t) f->count * each > f->size - f->headers || f->names >= f->count
            || kf_section (f, f->names, &names) || names.size == 0
            || f->data[names.at + names.size - 1] != '\0')
            wrong = EINVAL;
        else if (kf_number (f, f->headers + (uint64_t) f->names * each, 4) >= names.size)
            wrong = EINVAL;
    }
    if (wrong)
        kf_close (f);
    return wrong;
}

/* ---- the strings of .modinfo ---- */

struct kf_strings { char **v; size_t n; };

static void
kf_strings_add (struct kf_strings *l, const char *text, size_t length)
{
    if ((l->n & (l->n - 1)) == 0)
        l->v = kf_alloc (l->v, (l->n ? l->n * 2 : 1) * sizeof *l->v);
    l->v[l->n++] = kf_copy (text, length);
}

static void KF_UNUSED
kf_strings_free (struct kf_strings *l)
{
    for (size_t i = 0; i < l->n; i++)
        free (l->v[i]);
    free (l->v);
    l->v = NULL;
    l->n = 0;
}

static int
kf_modinfo (const struct kf_file *f, struct kf_strings *l)
{
    struct kf_section s;
    int wrong = kf_find (f, ".modinfo", &s);
    const char *p, *end;

    if (wrong)
        return wrong;
    p = (const char *) f->data + s.at;
    end = p + s.size;
    while (p < end)
    {
        size_t n = strnlen (p, (size_t) (end - p));
        if (n)
            kf_strings_add (l, p, n);
        p += n + 1;
    }
    return 0;
}

/* The strings of NAME in modules.builtin.modinfo of DIR: `NAME.key=value',
   those of a module in one piece. */
static int KF_UNUSED
kf_builtin_modinfo (const char *dir, const char *name, struct kf_strings *l)
{
    char *path = kf_join (dir, "/", "modules.builtin.modinfo");
    struct kf_file f;
    int wrong = kf_read_all (path, &f), found = 0;
    size_t at = 0, length = strlen (name);

    free (path);
    if (wrong)
        return wrong;
    while (at < f.size)
    {
        const char *p = (const char *) f.data + at;
        size_t n = strnlen (p, f.size - at);
        const char *dot = memchr (p, '.', n);

        if (dot == NULL)
        {
            fflush (stdout);
            fputs ("libkmod: ERROR: get_strings: get_strings: unexpected string without modname prefix\n",
                   stderr);
            wrong = EINVAL;
            break;
        }
        if ((size_t) (dot - p) == length && memcmp (p, name, length) == 0)
        {
            found = 1;
            kf_strings_add (l, dot + 1, n - length - 1);
        }
        else if (found)
            break;
        at += n + 1;
    }
    kf_close (&f);
    return wrong;
}

/* ---- the signature at the end ---- */

struct kf_signature
{
    const char *kind, *hash;
    const unsigned char *signer, *key, *bytes;
    size_t signer_size, key_size, size;
};

/* One DER element at *P: its tag, or -1; its contents, and *P behind it. */
static int
kf_der (const unsigned char **p, const unsigned char *end, const unsigned char **body, size_t *size)
{
    const unsigned char *q = *p;
    size_t n;
    int tag;

    if (end - q < 2)
        return -1;
    tag = *q++;
    n = *q++;
    if (n & 0x80)
    {
        int bytes = (int) (n & 0x7f);
        if (bytes == 0 || bytes > 4 || end - q < bytes)
            return -1;
        for (n = 0; bytes--;)
            n = n << 8 | *q++;
    }
    if (n > (size_t) (end - q))
        return -1;
    *body = q;
    *size = n;
    *p = q + n;
    return tag;
}

/* Go into the element at *P, which has to have this TAG. */
static int
kf_der_into (const unsigned char **p, const unsigned char **end, int tag)
{
    const unsigned char *body;
    size_t size;

    if (kf_der (p, *end, &body, &size) != tag)
        return 0;
    *p = body;
    *end = body + size;
    return 1;
}

static const char *
kf_hash_name (const unsigned char *id, size_t size)
{
    static const struct { const char *id; unsigned size; const char *name; } known[] = {
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x01", 9, "sha256" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x02", 9, "sha384" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x03", 9, "sha512" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x04", 9, "sha224" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x05", 9, "sha512-224" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x06", 9, "sha512-256" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x07", 9, "sha3-224" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x08", 9, "sha3-256" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x09", 9, "sha3-384" },
        { "\x60\x86\x48\x01\x65\x03\x04\x02\x0a", 9, "sha3-512" },
        { "\x2b\x0e\x03\x02\x1a", 5, "sha1" },
        { "\x2a\x86\x48\x86\xf7\x0d\x02\x04", 8, "md4" },
        { "\x2a\x86\x48\x86\xf7\x0d\x02\x05", 8, "md5" },
        { "\x2b\x24\x03\x02\x01", 5, "ripemd160" },
        { "\x2a\x81\x1c\xcf\x55\x01\x83\x11", 8, "sm3" },
    };

    for (size_t i = 0; i < sizeof known / sizeof *known; i++)
        if (known[i].size == size && memcmp (known[i].id, id, size) == 0)
            return known[i].name;
    return "undefined";
}

/* The first signer in a PKCS#7 message of signed data. */
static int
kf_pkcs7 (const unsigned char *p, size_t size, struct kf_signature *s)
{
    static const unsigned char signed_data[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2 };
    const unsigned char *end = p + size, *body, *q, *q_end;
    size_t n;
    int tag;

    if (!kf_der_into (&p, &end, 0x30) || kf_der (&p, end, &body, &n) != 6 || n != sizeof signed_data
        || memcmp (body, signed_data, n) != 0 || !kf_der_into (&p, &end, 0xa0)
        || !kf_der_into (&p, &end, 0x30) || kf_der (&p, end, &body, &n) != 2
        || kf_der (&p, end, &body, &n) != 0x31 || kf_der (&p, end, &body, &n) != 0x30)
        return 0;
    while ((tag = kf_der (&p, end, &body, &n)) == 0xa0 || tag == 0xa1)
        ;                       /* certificates and lists of revoked ones */
    if (tag != 0x31)
        return 0;
    p = body;
    end = body + n;
    if (!kf_der_into (&p, &end, 0x30) || kf_der (&p, end, &body, &n) != 2)
        return 0;
    q = p;
    q_end = end;
    if (!kf_der_into (&q, &q_end, 0x30))
        return 0;
    kf_der (&p, end, &body, &n);        /* step over what q reads */
    if (kf_der (&q, q_end, &body, &n) != 0x30)
        return 0;
    {   /* the issuer: its common name, or else the last part there is */
        const unsigned char *r = body, *r_end = body + n;

        s->signer = body;
        s->signer_size = 0;
        while (r < r_end)
        {
            const unsigned char *a, *a_end, *id;
            size_t id_size;

            if (kf_der (&r, r_end, &body, &n) != 0x31)
                return 0;
            a = body;
            a_end = body + n;
            if (!kf_der_into (&a, &a_end, 0x30) || kf_der (&a, a_end, &id, &id_size) != 6
                || kf_der (&a, a_end, &body, &n) < 0)
                return 0;
            s->signer = body;
            s->signer_size = n;
            if (id_size == 3 && memcmp (id, "\x55\x04\x03", 3) == 0)
                break;
        }
    }
    if (kf_der (&q, q_end, &s->key, &s->key_size) != 2)
        return 0;
    while (s->key_size && s->key[0] == 0)
    {
        s->key++;
        s->key_size--;
    }
    q = p;
    q_end = end;
    if (!kf_der_into (&q, &q_end, 0x30) || kf_der (&q, q_end, &body, &n) != 6)
        return 0;
    s->hash = kf_hash_name (body, n);
    kf_der (&p, end, &body, &n);
    if ((tag = kf_der (&p, end, &body, &n)) == 0xa0)    /* signed attributes */
        tag = kf_der (&p, end, &body, &n);
    return tag == 0x30 && kf_der (&p, end, &s->bytes, &s->size) == 4;
}

static int KF_UNUSED
kf_signature (const struct kf_file *f, struct kf_signature *s)
{
    static const char magic[] = "~Module signature appended~\n";
    static const char *const kinds[] = { "PGP", "X509", "PKCS#7" };
    static const char *const hashes[] = { "md4", "md5", "sha1", "rmd160", "sha256", "sha384",
        "sha512", "sha224", "sm3" };
    size_t tail = sizeof magic - 1, left = f->size;
    const unsigned char *info;
    size_t size;

    if (left < tail + 12 || memcmp (f->data + left - tail, magic, tail) != 0)
        return 0;
    left -= tail + 12;
    info = f->data + left;
    size = (size_t) info[8] << 24 | (size_t) info[9] << 16 | (size_t) info[10] << 8 | info[11];
    if (info[0] >= 2 || info[1] >= sizeof hashes / sizeof *hashes || info[2] >= 3 || size == 0
        || size > left || (size_t) info[3] + info[4] > left - size)
        return 0;
    s->kind = kinds[info[2]];
    s->hash = hashes[info[1]];
    s->bytes = info - size;
    s->size = size;
    if (info[2] == 2)
        return kf_pkcs7 (s->bytes, size, s);
    s->key_size = info[4];
    s->key = s->bytes - s->key_size;
    s->signer_size = info[3];
    s->signer = s->key - s->signer_size;
    return 1;
}

/* ---- symbols ---- */

struct kf_symbol { char *name; uint64_t crc; int weak; };
struct kf_symbols { struct kf_symbol *v; size_t n; };

static void
kf_symbols_add (struct kf_symbols *l, const char *name, size_t length, uint64_t crc, int weak)
{
    if ((l->n & (l->n - 1)) == 0)
        l->v = kf_alloc (l->v, (l->n ? l->n * 2 : 1) * sizeof *l->v);
    l->v[l->n].name = kf_copy (name, length);
    l->v[l->n].crc = crc;
    l->v[l->n++].weak = weak;
}

static void KF_UNUSED
kf_symbols_free (struct kf_symbols *l)
{
    for (size_t i = 0; i < l->n; i++)
        free (l->v[i].name);
    free (l->v);
    l->v = NULL;
    l->n = 0;
}

/* What the module gives to others and what it needs from them, with the
   checksums of the versions. */
static void KF_UNUSED
kf_symbols (const struct kf_file *f, struct kf_symbols *gives, struct kf_symbols *needs)
{
    struct kf_section table = { 0 }, text = { 0 }, versions = { 0 }, strings;
    unsigned each = f->wide ? 24 : 16, wide = f->wide ? 8 : 4;
    uint64_t rows = 0, version_rows = 0;
    unsigned char *used;

    if (kf_find (f, ".symtab", &table) || kf_find (f, ".strtab", &text) || table.size % each
        || text.size == 0 || f->data[text.at + text.size - 1] != '\0')
        goto names;             /* then the checksums do not count either */
    rows = table.size / each;
    if (kf_find (f, "__versions", &versions) == 0 && versions.size % 64 == 0)
        version_rows = versions.size / 64;
    used = kf_alloc (NULL, version_rows);
    memset (used, 0, version_rows);
    for (uint64_t i = 1; i < rows; i++)
    {
        uint64_t at = table.at + i * each, name_at = kf_number (f, at, 4), value;
        unsigned info = f->data[at + (f->wide ? 4 : 12)];
        unsigned section = (unsigned) kf_number (f, at + (f->wide ? 6 : 14), 2);
        const char *name;
        size_t length;

        if (name_at >= text.size)
        {
            free (used);
            kf_symbols_free (gives);
            kf_symbols_free (needs);
            goto names;
        }
        name = (const char *) f->data + text.at + name_at;
        length = strlen (name);
        value = kf_number (f, at + (f->wide ? 8 : 4), (int) wide);
        if (strncmp (name, "__crc_", 6) == 0)
        {
            struct kf_section s;

            if (section != 0 && section < f->count && kf_section (f, section, &s) == 0
                && s.size >= 4 && value <= s.size - 4)
                value = kf_number (f, s.at + value, 4);
            kf_symbols_add (gives, name + 6, length - 6, value, 0);
        }
        if (section == 0 && length)
        {
            uint64_t crc = 0;

            for (uint64_t k = 0; k < version_rows; k++)
            {
                const char *v = (const char *) f->data + versions.at + k * 64;
                if (strnlen (v + wide, 64 - wide) == length && memcmp (v + wide, name, length) == 0)
                {
                    crc = kf_number (f, versions.at + k * 64, (int) wide);
                    used[k] = 1;
                    break;
                }
            }
            kf_symbols_add (needs, name, length, crc, info >> 4 == 2);
        }
    }
    for (uint64_t k = 0; k < version_rows; k++)
    {
        const char *v = (const char *) f->data + versions.at + k * 64;
        if (!used[k])
            kf_symbols_add (needs, v + wide, strnlen (v + wide, 64 - wide),
                            kf_number (f, versions.at + k * 64, (int) wide), 0);
    }
    free (used);
names:
    if (gives->n == 0 && kf_find (f, "__ksymtab_strings", &strings) == 0)
    {
        const char *p = (const char *) f->data + strings.at, *end = p + strings.size;
        while (p < end)
        {
            size_t n = strnlen (p, (size_t) (end - p));
            if (n)
                kf_symbols_add (gives, p, n, 0, 0);
            p += n + 1;
        }
    }
}

/* ---- reading an index ---- */

#define KF_INDEX_MAGIC 0xB007F457u
#define KF_INDEX_VERSION 0x00020001u
enum { KF_NODE_VALUES = 1 << 30, KF_NODE_CHILDREN = 1 << 29 };
#define KF_NODE_PREFIX 0x80000000u
#define KF_NODE_AT 0x0FFFFFFFu

struct kf_value { char *text; uint32_t priority; };
struct kf_values { struct kf_value *v; size_t n; };

struct kf_index
{
    struct kf_file file;
    long steps;                 /* a damaged file cannot keep us for ever */
};

struct kf_node { const char *prefix; unsigned first, last; uint64_t children, values; uint32_t count; };

static int KF_UNUSED
kf_index_open (const char *dir, const char *name, struct kf_index *x)
{
    char *path = kf_join (dir, "/", name);
    int wrong = kf_read_all (path, &x->file);

    free (path);
    x->file.big = 1;
    if (wrong)
        return 0;
    if (x->file.size < 12 || kf_number (&x->file, 0, 4) != KF_INDEX_MAGIC
        || kf_number (&x->file, 4, 4) >> 16 != KF_INDEX_VERSION >> 16)
    {
        kf_close (&x->file);
        return 0;
    }
    x->steps = (long) x->file.size + 1000;
    return 1;
}

static int
kf_node (struct kf_index *x, uint32_t where, struct kf_node *n)
{
    const struct kf_file *f = &x->file;
    uint64_t at = where & KF_NODE_AT;

    if (where == 0 || at < 12 || at > f->size || x->steps-- <= 0)
        return 0;
    n->prefix = "";
    n->first = 1;
    n->last = 0;
    n->count = 0;
    if (where & KF_NODE_PREFIX)
    {
        size_t length = strnlen ((const char *) f->data + at, f->size - at);
        if (at + length >= f->size)
            return 0;
        n->prefix = (const char *) f->data + at;
        at += length + 1;
    }
    if (where & KF_NODE_CHILDREN)
    {
        if (f->size - at < 2)
            return 0;
        n->first = f->data[at];
        n->last = f->data[at + 1];
        at += 2;
        n->children = at;
        if (n->first <= n->last)
            at += (uint64_t) (n->last - n->first + 1) * 4;
        if (at > f->size)
            return 0;
    }
    if (where & KF_NODE_VALUES)
    {
        if (f->size - at < 4)
            return 0;
        n->count = (uint32_t) kf_number (f, at, 4);
        n->values = at + 4;
    }
    return 1;
}

static uint32_t
kf_child (const struct kf_index *x, const struct kf_node *n, unsigned c)
{
    return c < n->first || c > n->last ? 0
        : (uint32_t) kf_number (&x->file, n->children + (uint64_t) (c - n->first) * 4, 4);
}

/* Add the values of a node: sorted by priority, a later node before an earlier
   one of the same priority, the values of a node as they stand. */
static void
kf_take (struct kf_index *x, const struct kf_node *n, struct kf_values *l)
{
    const struct kf_file *f = &x->file;
    uint64_t at = n->values;
    size_t before = l->n, added = 0, i, k;
    struct kf_value *fresh = NULL, *all;

    for (uint32_t c = 0; c < n->count; c++)
    {
        size_t length;

        if (at + 4 >= f->size || x->steps-- <= 0)
            break;
        length = strnlen ((const char *) f->data + at + 4, f->size - at - 4);
        if (at + 4 + length >= f->size)
            break;
        fresh = kf_alloc (fresh, (added + 1) * sizeof *fresh);
        fresh[added].priority = (uint32_t) kf_number (f, at, 4);
        fresh[added++].text = kf_copy ((const char *) f->data + at + 4, length);
        at += 5 + length;
    }
    all = kf_alloc (NULL, (before + added) * sizeof *all);
    for (i = k = 0; i < added || k < before;)
        if (i < added && (k == before || fresh[i].priority <= l->v[k].priority))
        {
            all[i + k] = fresh[i];
            i++;
        }
        else
        {
            all[i + k] = l->v[k];
            k++;
        }
    free (fresh);
    free (l->v);
    l->v = all;
    l->n = before + added;
}

struct kf_text { char *p; size_t n, room; };

static void
kf_text_add (struct kf_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->room)
        t->p = kf_alloc (t->p, t->room = (t->n + n + 1) * 2);
    memcpy (t->p + t->n, s, n);
    t->n += n;
    t->p[t->n] = '\0';
}

/* Everything below a node whose pattern, from its first wildcard on, fits
   KEY. The offsets have to grow, so that the depth is limited by the file. */
static void
kf_take_patterns (struct kf_index *x, uint32_t where, size_t skip, struct kf_text *t, const char *key,
                  struct kf_values *l, int depth)
{
    struct kf_node n;
    size_t length = t->n;

    if (depth > 4000 || !kf_node (x, where, &n) || strlen (n.prefix) < skip)
        return;
    kf_text_add (t, n.prefix + skip, strlen (n.prefix + skip));
    for (unsigned c = n.first; c <= n.last; c++)
    {
        uint32_t next = kf_child (x, &n, c);
        char letter = (char) c;

        if (next == 0 || (next & KF_NODE_AT) <= (where & KF_NODE_AT))
            continue;
        kf_text_add (t, &letter, 1);
        kf_take_patterns (x, next, 0, t, key, l, depth + 1);
        t->n--;
        t->p[t->n] = '\0';
    }
    if (n.count && fnmatch (t->p, key, 0) == 0)
        kf_take (x, &n, l);
    t->n = length;
    t->p[length] = '\0';
}

/* The values of KEY; with PATTERNS also those whose key is a pattern that fits. */
static void KF_UNUSED
kf_search (struct kf_index *x, const char *key, int patterns, struct kf_values *l)
{
    uint32_t where = (uint32_t) kf_number (&x->file, 8, 4);
    struct kf_node n;
    struct kf_text t = { 0 };

    kf_text_add (&t, "", 0);
    while (kf_node (x, where, &n))
    {
        for (size_t i = 0; n.prefix[i]; i++, key++)
        {
            if (patterns && strchr ("*?[", n.prefix[i]))
            {
                kf_take_patterns (x, where, i, &t, key, l, 0);
                goto done;
            }
            if (n.prefix[i] != *key)
                goto done;
        }
        if (patterns)
            for (const char *c = "*?["; *c; c++)
            {
                uint32_t next = kf_child (x, &n, (unsigned char) *c);
                if (next)
                {
                    kf_text_add (&t, c, 1);
                    kf_take_patterns (x, next, 0, &t, key, l, 0);
                    t.n = 0;
                }
            }
        if (*key == '\0')
        {
            kf_take (x, &n, l);
            break;
        }
        where = kf_child (x, &n, (unsigned char) *key++);
    }
done:
    free (t.p);
}

#endif
