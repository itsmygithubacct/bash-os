/* SPDX-License-Identifier: MIT */
/* Certificate revocation lists of the openssl builtin, RFC 5280. Read with
   the ASN.1 reader already in this program. The CRL parser of mbed TLS is
   not used. */
#ifndef OPENSSL_CRL_DATA_H
#define OPENSSL_CRL_DATA_H

enum { OL_MAX_FILE = 8 * 1024 * 1024, OL_MAX_REVOKED = 100000, OL_MAX_EXT = 64 };

struct ol_revoked {
    struct ok_der serial, all;
    struct ox_time when;
    struct ox_ext *ext;
    int n_ext;
};

struct ol_crl {
    struct ok_buf der;
    struct ok_der tbs, tbs_alg, algorithm, issuer, issuer_all, signature;
    struct ox_time last, next;
    long version;
    int has_next;
    struct ox_ext *ext;
    int n_ext;
    struct ol_revoked *revoked;
    int n_revoked;
};

static void
ol_free (struct ol_crl *c)
{
    for (int i = 0; i < c->n_revoked; i++)
        free (c->revoked[i].ext);
    free (c->revoked);
    free (c->ext);
    ok_free (&c->der);
    memset (c, 0, sizeof *c);
}

/* Extensions, at most OL_MAX_EXT of them. The caller frees C->ext on failure. */
static int
ol_take_exts (struct ok_der list, struct ox_cert *c)
{
    struct ok_der look = list;
    int n = 0;
    while (look.n) {
        struct ok_der one;
        if (ok_take (&look, OK_SEQUENCE, &one) < 0 || ++n > OL_MAX_EXT)
            return -1;
    }
    return ox_take_extensions (list, c);
}

/* Read one list from the start of N bytes. Bytes after that list may stay,
   and are not kept: a fingerprint is of the list alone. */
static int
ol_parse (struct ol_crl *c, const uint8_t *data, size_t n)
{
    memset (c, 0, sizeof *c);
    ok_put (&c->der, data, n);
    struct ok_der in = { c->der.p, c->der.n }, body, all, tbs;
    struct ox_cert signed_by = { 0 };
    if (ok_next (&in, &body, &all) != OK_SEQUENCE)
        goto bad;
    c->der.n = all.n;
    if (!body.n || body.p[0] != OK_SEQUENCE || ok_next (&body, &tbs, &c->tbs) != OK_SEQUENCE ||
        ox_take_signature (&body, &signed_by) < 0)
        goto bad;
    c->algorithm = signed_by.algorithm;
    c->signature = signed_by.signature;
    if (tbs.n && tbs.p[0] == OK_INTEGER) {
        struct ok_der ver;
        if (ok_take (&tbs, OK_INTEGER, &ver) < 0 || !ox_good_integer (ver))
            goto bad;
        if (ver.p[0] & 0x80 || ver.n > sizeof (long))
            c->version = -1;
        else
            for (size_t i = 0; i < ver.n; i++)
                c->version = c->version << 8 | ver.p[i];
    }
    if (ox_take_algorithm (&tbs, &c->tbs_alg) < 0 || ox_take_name (&tbs, &c->issuer, &c->issuer_all) < 0 ||
        ox_take_time (&tbs, &c->last) < 0)
        goto bad;
    if (tbs.n && (tbs.p[0] == OA_UTCTIME || tbs.p[0] == OA_GENTIME)) {
        if (ox_take_time (&tbs, &c->next) < 0)
            goto bad;
        c->has_next = 1;
    }
    if (tbs.n && tbs.p[0] == OK_SEQUENCE) {
        struct ok_der list;
        if (ok_take (&tbs, OK_SEQUENCE, &list) < 0)
            goto bad;
        while (list.n) {
            struct ok_der one, whole;
            struct ox_cert held = { 0 };
            if (c->n_revoked >= OL_MAX_REVOKED || ok_next (&list, &one, &whole) != OK_SEQUENCE)
                goto bad;
            c->revoked = xrealloc (c->revoked, (c->n_revoked + 1) * sizeof *c->revoked);
            struct ol_revoked *e = &c->revoked[c->n_revoked];
            memset (e, 0, sizeof *e);
            e->all = whole;
            if (ok_take (&one, OK_INTEGER, &e->serial) < 0 || !ox_good_integer (e->serial) || ox_take_time (&one, &e->when) < 0)
                goto bad;
            if (one.n) {
                struct ok_der exts;
                if (one.p[0] != OK_SEQUENCE || ok_take (&one, OK_SEQUENCE, &exts) < 0 || one.n || ol_take_exts (exts, &held) < 0) {
                    free (held.ext);
                    goto bad;
                }
                e->ext = held.ext;
                e->n_ext = held.n_ext;
            }
            c->n_revoked++;
        }
    }
    if (tbs.n && tbs.p[0] == 0xa0) {
        struct ok_der x, inner;
        struct ox_cert held = { 0 };
        if (ok_take (&tbs, 0xa0, &x) < 0 || ok_take (&x, OK_SEQUENCE, &inner) < 0 || x.n || ol_take_exts (inner, &held) < 0 ||
            tbs.n) {
            free (held.ext);
            goto bad;
        }
        c->ext = held.ext;
        c->n_ext = held.n_ext;
    } else if (tbs.n)
        goto bad;
    return 0;
bad:
    ol_free (c);
    return -1;
}

/* Read at most one byte past the limit, so a huge file stops there. */
static int
ol_read_capped (FILE *f, struct ok_buf *b)
{
    while (b->n <= OL_MAX_FILE) {
        size_t room = OL_MAX_FILE + 1 - b->n;
        if (room > 65536)
            room = 65536;
        ok_room (b, room);
        size_t got = fread (b->p + b->n, 1, room, f);
        b->n += got;
        if (got < room)
            break;
    }
    if (ferror (f))
        return -1;
    if (b->n > OL_MAX_FILE) {
        fprintf (stderr, "%s: file is too large\n", os_prog);
        return -2;
    }
    return 0;
}

struct ol_list { struct ol_crl *c; int n; };

static void
ol_list_free (struct ol_list *l)
{
    for (int i = 0; i < l->n; i++)
        ol_free (&l->c[i]);
    free (l->c);
    memset (l, 0, sizeof *l);
}

static void
ol_add (struct ol_list *l, const struct ol_crl *c)
{
    l->c = xrealloc (l->c, (l->n + 1) * sizeof *l->c);
    l->c[l->n++] = *c;
}

/* Add up to MOST lists of a file to L. Returns how many, or -1 for a file that
   cannot be read or has a list with something wrong in it. */
static int
ol_read (FILE *f, int form, int most, struct ol_list *l)
{
    struct ok_buf all = { 0 };
    struct ol_crl c;
    int n = 0, bad = ol_read_capped (f, &all) < 0;
    if (!bad && form != OF_DER) {
        const char *at = (char *) all.p, *end = at + all.n;
        struct ok_block block;
        int got;
        while (n < most && !bad && (got = ok_next_pem (&at, end, &block)) != 0) {
            if (got < 0)
                bad = 1;
            else if (!strcmp (block.label, "X509 CRL")) {
                bad = ol_parse (&c, block.der.p, block.der.n) < 0;
                if (!bad)
                    ol_add (l, &c), n++;
            }
            ok_free (&block.der);
        }
    }
    if (!n && !bad && form != OF_PEM && !ol_parse (&c, all.p, all.n))
        ol_add (l, &c), n++;
    ok_free (&all);
    return n ? n : bad ? -1 : 0;
}

/* Read lists from the file NAME, or standard input without one; "-" is the
   name of a file. WHAT is for the messages. */
static int
ol_load (const char *name, int form, int most, const char *what, struct ol_list *l)
{
    const char *shown = name ? name : "<stdin>";
    if (name && !strncmp (name, "file:", 5))
        name += 5;
    FILE *f = name ? fopen (name, "rb") : stdin;
    if (!f) {
        fprintf (stderr, "Could not open file or uri for loading %s from %s: %s\n", what, shown, strerror (errno));
        return -1;
    }
    int n = ol_read (f, form, most, l);
    if (name)
        fclose (f);
    if (n > 0)
        return 0;
    fprintf (stderr, "Could not find %s from %s\n", what, shown);
    return -1;
}

#endif
