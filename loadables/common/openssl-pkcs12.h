/* SPDX-License-Identifier: MIT */
/* PKCS #12 of the openssl builtin, RFC 7292, with the MAC of RFC 9579. The
   ciphers and the derivation of keys are in openssl-pbe.h. The older ones, on
   RC2, RC4 and DES, are only used with -legacy, for reading and for writing. */
#ifndef OPENSSL_PKCS12_H
#define OPENSSL_PKCS12_H

#define OP_OID_DATA "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"
#define OP_OID_ENCRYPTED "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x06"
#define OP_OID_BAG "\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x0a\x01"      /* one more byte says which */
#define OP_OID_X509 "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x16\x01"
#define OP_OID_FNAME "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x14"
#define OP_OID_KEYID "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x15"
#define OP_OID_CSP "\x2b\x06\x01\x04\x01\x82\x37\x11\x01"
#define OP_OID_LMK "\x2b\x06\x01\x04\x01\x82\x37\x11\x02"
#define OP_OID_USAGE "\x55\x1d\x0f"
#define OP_OID_JDK "\x60\x86\x48\x01\x86\xf9\x66\xad\xca\x7b\x01\x01"
#define OP_OID_PBMAC1 "\x2a\x86\x48\x86\xf7\x0d\x01\x05\x0e"

enum { OP_BAG_KEY = 1, OP_BAG_SHROUDED, OP_BAG_CERT, OP_BAG_CRL, OP_BAG_SECRET, OP_BAG_SAFE };

static void
op_wipe (char *s)
{
    if (!s)
        return;
    explicit_bzero (s, strlen (s));
    free (s);
}

static int
op_same (const uint8_t *a, const uint8_t *b, size_t n)
{
    unsigned diff = 0;
    for (size_t i = 0; i < n; i++)
        diff |= a[i] ^ b[i];
    return diff == 0;
}

/* ---- BER ---- */

/* Put the next element of IN, with lengths that are known and strings in one
   piece. Other programs write PKCS #12 files without either. */
static int
op_definite (struct ok_buf *out, struct ok_der *in, int depth)
{
    if (in->n < 2 || (in->p[0] & 0x1f) == 0x1f || depth > 60)
        return -1;
    int tag = in->p[0], open = in->p[1] == 0x80;
    struct ok_der body = { in->p + 2, in->n - 2 }, rest, inner;
    size_t start = out->n;
    if (!open) {
        rest = *in;
        if (ok_next (&rest, &body, NULL) < 0)
            return -1;
        *in = rest;
    }
    if (!(tag & 0x20)) {
        if (open)
            return -1;
        ok_put_tlv (out, tag, body.p, body.n);
        return 0;
    }
    while (open ? body.n >= 2 && (body.p[0] || body.p[1]) : body.n > 0) {
        size_t at = out->n;
        if (op_definite (out, &body, depth + 1) < 0)
            return -1;
        if (tag == 0x24) {              /* a string in pieces: only what is in them */
            struct ok_der piece = { out->p + at, out->n - at };
            if (ok_take (&piece, OK_OCTETS, &inner) < 0)
                return -1;
            memmove (out->p + at, inner.p, inner.n);
            out->n = at + inner.n;
        }
    }
    if (open) {
        if (body.n < 2)
            return -1;
        in->n = body.n - 2;
        in->p = body.p + 2;
    }
    ok_wrap (out, start, tag == 0x24 ? OK_OCTETS : tag);
    return 0;
}

/* The same for all of DATA, which stays as it is when that fails. */
static struct ok_der
op_tidy (struct ok_der data, struct ok_buf *held)
{
    struct ok_der in = data;
    if (op_definite (held, &in, 0) < 0)
        return data;
    return (struct ok_der) { held->p, held->n };
}

/* ---- the MAC ---- */

struct op_mac {
    int there, is_pbmac1;
    const struct od_digest *digest;     /* NULL when it is not known */
    const struct ow_prf *prf, *hash;
    char name[80];
    long rounds, length;
    struct ok_der salt, mac, inner_salt;
    long inner_rounds;
};

/* The MAC of DATA into OUT. PASS may be NULL. Returns its size. */
static int
op_make_mac (const struct op_mac *m, const char *pass, struct ok_der data, uint8_t *out)
{
    uint8_t key[64];
    struct od_hmac h;
    int size;
    if (m->is_pbmac1) {
        const char *text = pass ? pass : "";
        const struct od_digest *d = od_find (m->hash->digest);
        size = m->length;
        if (size < 20 || size > (int) sizeof key)
            return -1;
        od_pbkdf2 (od_find (m->prf->digest), text, strlen (text), m->inner_salt.p, m->inner_salt.n, m->inner_rounds, key, size);
        od_hmac_key (&h, d, key, size);
        size = d->size;
    } else {
        if (!m->digest)
            return -1;
        size = m->digest->size;
        ow_kdf12 (3, m->digest, pass, m->salt, m->rounds, key, size);
        od_hmac_key (&h, m->digest, key, size);
    }
    od_update (&h.inner, data.p, data.n);
    od_hmac_final (&h, out);
    explicit_bzero (key, sizeof key);
    explicit_bzero (&h, sizeof h);
    return size;
}

static int
op_mac_fits (const struct op_mac *m, const char *pass, struct ok_der data)
{
    uint8_t sum[64];
    int n = op_make_mac (m, pass, data, sum);
    return n > 0 && m->mac.n == (size_t) n && op_same (sum, m->mac.p, n);
}

static int
op_take_mac (struct ok_der body, struct op_mac *m)
{
    struct ok_der info, alg, oid, both;
    char number[300];
    memset (m, 0, sizeof *m);
    m->there = 1;
    m->rounds = 1;
    if (ok_take (&body, OK_SEQUENCE, &info) < 0 || ok_take (&info, OK_SEQUENCE, &alg) < 0 || ok_take (&alg, OK_OID, &oid) < 0 ||
        ok_take (&info, OK_OCTETS, &m->mac) < 0 || info.n || ok_take (&body, OK_OCTETS, &m->salt) < 0 ||
        (body.n && (ok_take_small (&body, &m->rounds) < 0 || body.n || m->rounds < 1)))
        return -1;
    const char *name = oa_object (oid, OA_FULL, number, sizeof number);
    snprintf (m->name, sizeof m->name, "%s", name ? name : "");
    if (OK_IS (oid, OP_OID_PBMAC1)) {
        m->is_pbmac1 = 1;
        return ok_take (&alg, OK_SEQUENCE, &both) < 0 ||
               ow_take_pbkdf2 (&both, &m->inner_salt, &m->inner_rounds, &m->length, &m->prf) < 0 || !both.n ||
               ow_take_prf (&both, &m->hash) < 0 ? -1 : 0;
    }
    m->digest = od_find (m->name);
    if (m->digest && !m->digest->size)
        m->digest = NULL;
    return 0;
}

/* ---- attributes ---- */

static void
op_show_hex (struct ok_der v)
{
    for (size_t i = 0; i < v.n; i++)
        fprintf (os_out, "%02X ", v.p[i]);
}

/* The value of an attribute as text; characters keep only their low byte. */
static void
op_show_value (struct ok_der *in)
{
    struct ok_der v;
    char number[300];
    int tag = ok_next (in, &v, NULL);
    switch (tag) {
    case OA_BMP:
        for (size_t i = 0; i + 1 < v.n && (v.p[i] || v.p[i + 1]); i += 2)
            if (v.p[i + 1])
                fputc (v.p[i + 1], os_out);
        break;
    case OA_UTF8: fprintf (os_out, "%.*s", (int) v.n, v.p); break;
    case OK_OCTETS: op_show_hex (v); break;
    case OK_BITS:
        if (v.n)
            v.p++, v.n--;
        op_show_hex (v);
        break;
    case OK_OID: {
        const char *name = oa_object (v, OA_FULL, number, sizeof number);
        char plain[300];
        if (!name)
            break;
        oa_oid_number (v, plain, sizeof plain);
        fprintf (os_out, "%s (%s)", strcmp (name, plain) ? name : "undefined", plain);
        break;
    }
    default: fprintf (os_out, "<Unsupported tag %d>", tag & 0x1f); break;
    }
    fputc ('\n', os_out);
}

/* The attributes in SET, which has no bytes at all when there are none. */
static void
op_show_attributes (const char *title, struct ok_der set)
{
    if (!set.p || !set.n) {
        fprintf (os_out, "%s: <%s Attributes>\n", title, set.p ? "Empty" : "No");
        return;
    }
    fprintf (os_out, "%s\n", title);
    while (set.n) {
        struct ok_der one, oid, values;
        char number[300];
        ok_take (&set, OK_SEQUENCE, &one);
        ok_take (&one, OK_OID, &oid);
        ok_take (&one, OA_SET, &values);
        const char *name = oa_object (oid, OA_FULL, number, sizeof number);
        fprintf (os_out, "    %s: ", name ? name : "");
        if (!values.n)
            fputs ("<No Values>\n", os_out);
        while (values.n)
            op_show_value (&values);
    }
}

static int
op_good_attributes (struct ok_der set)
{
    while (set.n) {
        struct ok_der one, oid, values, x;
        if (ok_take (&set, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &oid) < 0 || ok_take (&one, OA_SET, &values) < 0 || one.n)
            return 0;
        while (values.n)
            if (ok_next (&values, &x, NULL) < 0)
                return 0;
    }
    return 1;
}

static int
op_has_id (struct ok_der set)
{
    while (set.n) {
        struct ok_der one, oid;
        ok_take (&set, OK_SEQUENCE, &one);
        ok_take (&one, OK_OID, &oid);
        if (OK_IS (oid, OP_OID_KEYID))
            return 1;
    }
    return 0;
}

/* Put an attribute with one value, or without any. */
static void
op_put_attribute (struct ok_buf *b, const char *oid, size_t n_oid, const struct ok_buf *value)
{
    size_t start = b->n, inner;
    ok_put_tlv (b, OK_OID, oid, n_oid);
    inner = b->n;
    if (value)
        ok_put (b, value->p, value->n);
    ok_wrap (b, inner, OA_SET);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* ---- reading ---- */

struct op_view {
    const char *pass, *passout;
    int info, nokeys, nocerts, clcerts, cacerts;
    int bad_cipher;                     /* one that cannot encrypt a key */
    struct ok_key *to_key;              /* where op_unpack collects, in place of output */
    struct ox_list *to_certs;
    const struct oc_cipher *cipher;     /* NULL to write keys as they are */
};

struct op_bag { int kind; struct ok_der oid, value, attributes; };

static int
op_take_bag (struct ok_der *in, struct op_bag *b)
{
    struct ok_der body;
    memset (b, 0, sizeof *b);
    if (ok_take (in, OK_SEQUENCE, &body) < 0 || ok_take (&body, OK_OID, &b->oid) < 0 || ok_take (&body, 0xa0, &b->value) < 0)
        return -1;
    if (body.n && (ok_take (&body, OA_SET, &b->attributes) < 0 || !op_good_attributes (b->attributes) || body.n))
        return -1;
    if (b->oid.n == sizeof OP_OID_BAG && !memcmp (b->oid.p, OP_OID_BAG, sizeof OP_OID_BAG - 1) && b->oid.p[b->oid.n - 1] <= OP_BAG_SAFE)
        b->kind = b->oid.p[b->oid.n - 1];
    return 0;
}

/* Are all the bags in SAFE well formed, as far as they are known? */
static int
op_good_safe (struct ok_der safe, int depth)
{
    struct ok_der bags;
    struct op_bag b;
    if (depth > 20 || ok_take (&safe, OK_SEQUENCE, &bags) < 0)
        return 0;
    while (bags.n) {
        struct ok_der v, body, oid, x;
        if (op_take_bag (&bags, &b) < 0)
            return 0;
        v = b.value;
        if (b.kind == OP_BAG_SAFE && !op_good_safe (v, depth + 1))
            return 0;
        if (b.kind && b.kind != OP_BAG_SAFE && (ok_take (&v, OK_SEQUENCE, &body) < 0 || v.n))
            return 0;
        if (b.kind >= OP_BAG_CERT && b.kind <= OP_BAG_SECRET &&
            (ok_take (&body, OK_OID, &oid) < 0 || (body.n && (ok_take (&body, 0xa0, &x) < 0 || body.n))))
            return 0;
    }
    return 1;
}

/* Show the private key whose PrivateKeyInfo is in DATA. */
static int
op_show_key (struct ok_der data, const struct op_view *v)
{
    struct ok_key key;
    struct ok_der body, rest, x, attributes = { NULL, 0 };
    long version;
    int status = -1;
    ok_key_init (&key);
    if (!ok_take (&data, OK_SEQUENCE, &body) && !ok_take_private (body, &key)) {
        rest = body;
        ok_take_small (&rest, &version);
        ok_next (&rest, &x, NULL);
        ok_next (&rest, &x, NULL);
        if (rest.n && rest.p[0] == 0xa0 && (ok_take (&rest, 0xa0, &attributes) < 0 || !op_good_attributes (attributes)))
            attributes = (struct ok_der) { NULL, 0 };
        if (v->to_key) {
            if (!v->to_key->type) {
                *v->to_key = key;
                ok_key_init (&key);
            }
            return 0;
        }
        op_show_attributes ("Key Attributes", attributes);
        if (!v->bad_cipher)
            status = ok_write (&key, OW_PRIVATE, 0, v->cipher, v->passout) < 0 ? -1 : 0;
    }
    ok_key_free (&key);
    return status;
}

/* The name and the identifier of a certificate, as those in a TRUSTED
   CERTIFICATE are kept. */
static void
op_keep_attributes (struct ox_cert *c, struct ok_der set)
{
    struct ok_der name = { NULL, 0 }, id = { NULL, 0 }, one, oid, values, x;
    while (set.n) {
        ok_take (&set, OK_SEQUENCE, &one);
        ok_take (&one, OK_OID, &oid);
        if (ok_take (&one, OA_SET, &values) < 0)
            continue;
        if (OK_IS (oid, OP_OID_KEYID) && !ok_take (&values, OK_OCTETS, &x))
            id = x;
        else if (OK_IS (oid, OP_OID_FNAME) && !ok_take (&values, 30, &x))
            name = x;
    }
    if (!name.p && !id.p)
        return;
    ok_free (&c->aux);
    if (name.p) {
        struct ok_buf text = { 0 };
        for (size_t i = 0; i + 1 < name.n; i += 2)
            oa_put_utf8 (&text, name.p[i] << 8 | name.p[i + 1]);
        ok_put_tlv (&c->aux, 12, text.p, text.n);
        ok_free (&text);
    }
    if (id.p)
        ok_put_tlv (&c->aux, OK_OCTETS, id.p, id.n);
    ok_wrap (&c->aux, 0, OK_SEQUENCE);
}

static int
op_show_cert (struct ok_der value, struct ok_der attributes, const struct op_view *v)
{
    struct ok_der seq, oid, wrap, data;
    struct ox_cert cert;
    ok_take (&value, OK_SEQUENCE, &seq);
    ok_take (&seq, OK_OID, &oid);
    if (!OK_IS (oid, OP_OID_X509))
        return 0;
    if (ok_take (&seq, 0xa0, &wrap) < 0 || ok_take (&wrap, OK_OCTETS, &data) < 0 || ox_cert_parse (&cert, data.p, data.n, 0))
        return -1;
    if (v->to_certs) {
        /* The one that belongs to the key comes first. */
        struct ox_list *l = v->to_certs;
        int at = op_has_id (attributes) ? 0 : l->n;
        op_keep_attributes (&cert, attributes);
        l->c = xrealloc (l->c, (l->n + 1) * sizeof *l->c);
        memmove (l->c + at + 1, l->c + at, (l->n++ - at) * sizeof *l->c);
        l->c[at] = cert;
        return 0;
    }
    oz_show_name ("subject", cert.subject, OX_DEFAULT);
    oz_show_name ("issuer", cert.issuer, OX_DEFAULT);
    struct ok_buf der = { 0 };
    ok_put (&der, cert.der.p, cert.der.n);
    ok_write_pem ("CERTIFICATE", NULL, &der);
    ok_free (&der);
    ox_free (&cert);
    return 0;
}

static int op_show_safe (struct ok_der safe, const struct op_view *v);

static int
op_show_bag (const struct op_bag *b, const struct op_view *v)
{
    struct ok_der value = b->value, body, x;
    char number[300];
    int status = 0;
    if ((v->to_key || v->to_certs) && b->kind != OP_BAG_KEY && b->kind != OP_BAG_SHROUDED && b->kind != OP_BAG_CERT &&
        b->kind != OP_BAG_SAFE)
        return 0;
    switch (b->kind) {
    case OP_BAG_KEY:
        if (v->info)
            fputs ("Key bag\n", stderr);
        if (v->nokeys)
            return 0;
        if (!v->to_key)
            op_show_attributes ("Bag Attributes", b->attributes);
        return op_show_key (value, v);
    case OP_BAG_SHROUDED: {
        struct ow_pbe p;
        struct ok_buf plain = { 0 };
        ok_take (&value, OK_SEQUENCE, &body);
        int known = !ow_read (&body, &p);
        if (v->info)
            fprintf (stderr, "Shrouded Keybag: %s\n", known ? p.text : "");
        if (v->nokeys)
            return 0;
        if (!v->to_key)
            op_show_attributes ("Bag Attributes", b->attributes);
        if (!known || ok_take (&body, OK_OCTETS, &x) < 0 || ow_crypt (&plain, &p, v->pass, 0, x.p, x.n) < 0)
            status = -1;
        else {
            struct ok_buf held = { 0 };
            status = op_show_key (op_tidy ((struct ok_der) { plain.p, plain.n }, &held), v);
            ok_free (&held);
        }
        ok_free (&plain);
        return status;
    }
    case OP_BAG_CERT: {
        if (v->info)
            fputs ("Certificate bag\n", stderr);
        int own = op_has_id (b->attributes);
        if (v->nocerts || (own ? v->cacerts : v->clcerts))
            return 0;
        if (!v->to_certs)
            op_show_attributes ("Bag Attributes", b->attributes);
        return op_show_cert (value, b->attributes, v);
    }
    case OP_BAG_SECRET: {
        struct ok_der oid;
        ok_take (&value, OK_SEQUENCE, &body);
        ok_take (&body, OK_OID, &oid);
        const char *name = oa_object (oid, OA_FULL, number, sizeof number);
        if (v->info)
            fprintf (stderr, "Secret bag\nBag Type: %s\nBag Value: ", name ? name : "");
        op_show_attributes ("Bag Attributes", b->attributes);
        if (!ok_take (&body, 0xa0, &x))
            op_show_value (&x);
        return 0;
    }
    case OP_BAG_SAFE:
        if (v->info)
            fputs ("Safe Contents bag\n", stderr);
        if (!v->to_key && !v->to_certs)
            op_show_attributes ("Bag Attributes", b->attributes);
        return op_show_safe (value, v);
    default: {
        const char *name = oa_object (b->oid, OA_FULL, number, sizeof number);
        fprintf (stderr, "Warning unsupported bag type: %s\n", name ? name : "");
        return 0;
    }
    }
}

static int
op_show_safe (struct ok_der safe, const struct op_view *v)
{
    struct ok_der bags;
    struct op_bag b;
    ok_take (&safe, OK_SEQUENCE, &bags);
    while (bags.n)
        if (op_take_bag (&bags, &b) < 0 || op_show_bag (&b, v) < 0)
            return -1;
    return 0;
}

static int
op_show_content (struct ok_der data, const struct op_view *v)
{
    struct ok_buf held = { 0 };
    struct ok_der safe = op_tidy (data, &held);
    int status = op_good_safe (safe, 0) ? op_show_safe (safe, v) : -1;
    ok_free (&held);
    return status;
}

/* What is in the encrypted part, joined when it comes in pieces. */
static int
op_take_pieces (struct ok_der *in, struct ok_buf *out)
{
    struct ok_der body, x;
    int tag = ok_next (in, &body, NULL);
    if (tag == 0x80)
        ok_put (out, body.p, body.n);
    else if (tag == 0xa0) {
        while (body.n)
            if (ok_take (&body, OK_OCTETS, &x) < 0)
                return -1;
            else
                ok_put (out, x.p, x.n);
    } else
        return -1;
    return 0;
}

/* Go through the parts of the file. Only their outer form is looked at first. */
static int
op_show_all (struct ok_der auth, const struct op_view *v)
{
    struct ok_der parts, look, one, oid, wrap, x;
    if (ok_take (&auth, OK_SEQUENCE, &parts) < 0)
        return -1;
    for (look = parts; look.n;)
        if (ok_take (&look, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &oid) < 0 || ok_take (&one, 0xa0, &wrap) < 0 || one.n ||
            ok_take (&wrap, OK_IS (oid, OP_OID_DATA) ? OK_OCTETS : OK_SEQUENCE, &x) < 0 || wrap.n ||
            (!OK_IS (oid, OP_OID_DATA) && !OK_IS (oid, OP_OID_ENCRYPTED)))
            return -1;
    while (parts.n) {
        ok_take (&parts, OK_SEQUENCE, &one);
        ok_take (&one, OK_OID, &oid);
        ok_take (&one, 0xa0, &wrap);
        if (OK_IS (oid, OP_OID_DATA)) {
            if (v->info)
                fputs ("PKCS7 Data\n", stderr);
            ok_take (&wrap, OK_OCTETS, &x);
            if (op_show_content (x, v) < 0)
                return -1;
            continue;
        }
        struct ok_der body, content;
        struct ow_pbe p;
        struct ok_buf cipher = { 0 }, plain = { 0 };
        long version;
        ok_take (&wrap, OK_SEQUENCE, &body);
        if (ok_take_small (&body, &version) < 0 || ok_take (&body, OK_SEQUENCE, &content) < 0 || ok_take (&content, OK_OID, &oid) < 0)
            return -1;
        int known = !ow_read (&content, &p);
        if (v->info)
            fprintf (stderr, "PKCS7 Encrypted data: %s\n", known ? p.text : "");
        int status = known && !op_take_pieces (&content, &cipher) && !ow_crypt (&plain, &p, v->pass, 0, cipher.p, cipher.n)
                     ? op_show_content ((struct ok_der) { plain.p, plain.n }, v) : -1;
        ok_free (&cipher);
        ok_free (&plain);
        if (status < 0)
            return -1;
    }
    return 0;
}

static int
op_read_file (const char *name, struct ok_buf *all)
{
    if (os_open_in (name) < 0)
        return -1;
    int status = ok_read_all (os_in, all);
    if (os_in != stdin)
        fclose (os_in);
    os_in = NULL;
    return status;
}

/* The same for keys and certificates to export: "-" is a file here. */
static int
op_read_named (const char *name, const char *what, struct ok_buf *all)
{
    FILE *f = !name ? stdin : fopen (name + (strncmp (name, "file:", 5) ? 0 : 5), "rb");
    if (!f) {
        fprintf (stderr, "Could not open file or uri for loading %s from %s: %s\n", what, name, strerror (errno));
        return -1;
    }
    int status = ok_read_all (f, all);
    if (name)
        fclose (f);
    return status;
}

/* The password as UTF-8 when its bytes are taken as Latin-1: older programs
   made keys from them so. */
static char *
op_older_password (const char *pass)
{
    struct ok_buf b = { 0 };
    for (; *pass; pass++)
        oa_put_utf8 (&b, (uint8_t) *pass);
    ok_put (&b, "", 1);
    return (char *) b.p;
}

/* Take apart the outer form: AUTH is what the MAC protects. */
static int
op_outside (struct ok_der top, struct ok_der *auth, struct op_mac *mac)
{
    struct ok_der body, part, oid, wrap, x;
    long version;
    return ok_take (&top, OK_SEQUENCE, &body) < 0 || ok_take_small (&body, &version) < 0 || ok_take (&body, OK_SEQUENCE, &part) < 0 ||
           ok_take (&part, OK_OID, &oid) < 0 || !OK_IS (oid, OP_OID_DATA) || ok_take (&part, 0xa0, &wrap) < 0 ||
           ok_take (&wrap, OK_OCTETS, auth) < 0 || wrap.n || part.n ||
           (body.n && (ok_take (&body, OK_SEQUENCE, &x) < 0 || body.n || op_take_mac (x, mac) < 0)) ? -1 : 0;
}

static int
op_unpack (const struct ok_buf *all, char **password, struct ok_key *k, struct ox_list *l)
{
    struct ok_buf held = { 0 }, tidy = { 0 };
    struct ok_der top = op_tidy ((struct ok_der) { all->p, all->n }, &held), auth;
    struct op_mac mac = { 0 };
    struct op_view v = { .pass = "", .to_key = k, .to_certs = l, .nokeys = !k, .nocerts = !l };
    int status = op_outside (top, &auth, &mac);
    if (!status) {
        /* First without a password, also when there is no MAC to check. */
        if (mac.there && !op_mac_fits (&mac, "", auth)) {
            if (op_mac_fits (&mac, NULL, auth))
                v.pass = NULL;
            else if (!(v.pass = ok_need_password (password, "PKCS12 import pass phrase")) || !op_mac_fits (&mac, v.pass, auth))
                goto done;
        }
        struct ok_der inside = op_tidy (auth, &tidy);
        if (!mac.there) {
            /* Then all of it has to open, also what is not wanted. */
            struct ok_key key;
            struct ox_list certs = { 0 };
            struct op_view whole = { .pass = v.pass, .to_key = &key, .to_certs = &certs };
            ok_key_init (&key);
            int open = op_show_all (inside, &whole) >= 0;
            ok_key_free (&key);
            ox_list_free (&certs);
            if (!open)
                goto done;
        }
        status = op_show_all (inside, &v) >= 0;
        if (!status && k) {
            ok_key_free (k);
            ok_key_init (k);
        }
        if (!status && l)
            ox_list_free (l);
    }
done:
    ok_free (&held);
    ok_free (&tidy);
    return status;
}

static int
op_import (const char *in_name, const char *out_name, const char *mac_pass, int two, int check, struct op_view *v)
{
    struct ok_buf all = { 0 }, held = { 0 }, tidy = { 0 };
    char *asked = NULL, *asked_mac = NULL, *older = NULL;
    int status = 1;
    struct ok_der top, auth, inner;
    struct op_mac mac = { 0 };
    if (op_read_file (in_name, &all) < 0) {
        ok_free (&all);
        return 1;
    }
    top = op_tidy ((struct ok_der) { all.p, all.n }, &held);
    if (op_outside (top, &auth, &mac) < 0) {
        fputs ("pkcs12:error: this is no PKCS#12 file\n", stderr);
        goto done;
    }
    if (two && !(mac_pass = asked_mac = os_ask_once ("Enter MAC Password:"))) {
        fputs ("Can't read Password\n", stderr);
        goto done;
    }
    if (!v->pass && !(v->pass = asked = os_ask_once ("Enter Import Password:"))) {
        fputs ("Can't read Password\n", stderr);
        goto done;
    }
    if (!two)
        mac_pass = v->pass;
    if (v->info && mac.there && mac.is_pbmac1)
        fprintf (stderr, "MAC: PBMAC1 using PBKDF2, Iteration %ld\nKey length: %ld, Salt length: %zu\nPBKDF2 PRF: %s\n", mac.inner_rounds,
                 mac.length, mac.inner_salt.n, mac.prf->name);
    else if (v->info && mac.there)
        fprintf (stderr, "MAC: %s, Iteration %ld\nMAC length: %zu, salt length: %zu\n", mac.name, mac.rounds, mac.mac.n, mac.salt.n);
    if (check && !mac.there)
        fputs ("Warning: MAC is absent!\n", stderr);
    else if (check) {
        if (!*mac_pass && op_mac_fits (&mac, NULL, auth)) {
            if (!two)
                v->pass = NULL;
        } else if (!op_mac_fits (&mac, mac_pass, auth)) {
            older = op_older_password (mac_pass);
            if (!strcmp (older, mac_pass) || !op_mac_fits (&mac, older, auth)) {
                fputs ("Mac verify error: invalid password?\n", stderr);
                goto done;
            }
            if (!two)
                v->pass = older;
        }
    }
    if (ok_open_out (out_name, 1) < 0)
        goto done;
    inner = op_tidy (auth, &tidy);
    if (op_show_all (inner, v) < 0)
        fputs ("Error outputting keys and certificates\n", stderr);
    else
        status = 0;
done:
    ok_free (&all);
    ok_free (&held);
    ok_free (&tidy);
    op_wipe (asked);
    op_wipe (asked_mac);
    op_wipe (older);
    return status;
}

/* ---- writing ---- */

/* What encrypts a part: nothing, a scheme, or a cipher in PBES2. */
struct op_how { int none, bad; const struct ow_scheme *scheme; struct oc_cipher cipher; };

struct op_export {
    const char *in, *out, *key, *certfile, *friendly, *csp, *trust, *untrusted, *ca_file, *ca_path, *ca_store;
    const char *passin, *pass, *mac_pass;
    char **names;                       /* for the other certificates */
    int n_names, nokeys, nocerts, chain, two, usage, lmk, no_file, no_folder, is_pbmac1, salt_length;
    long rounds, mac_rounds;            /* no MAC when the latter is negative */
    struct op_how for_cert, for_key;
    const struct od_digest *mac;
    const struct od_digest *mac_kdf;
};

static int
op_load_key (struct ok_key *k, const struct ok_buf *all, char **password, const char *shown)
{
    int status = -1;
    ok_key_init (k);
    const char *at = (char *) all->p, *end = at + all->n;
    struct ok_block block;
    int found;
    while (all->n && status < 0 && (found = ok_next_pem (&at, end, &block)) != 0) {
        size_t n = strlen (block.label);
        int wanted = found > 0 && n >= 11 && !strcmp (block.label + n - 11, "PRIVATE KEY");
        if (wanted && *block.dek) {
            const char *pass = ok_need_password (password, shown);
            wanted = pass && ok_decrypt_pem (&block, pass) >= 0;
        }
        if (wanted && (status = ok_from_der (k, block.der.p, block.der.n, 0, password, shown)) < 0) {
            ok_key_free (k);
            ok_key_init (k);
        }
        ok_free (&block.der);
    }
    if (status < 0 && all->n && all->p[0] == OK_SEQUENCE)
        status = ok_from_der (k, all->p, all->n, 0, password, shown);
    if (status < 0)
        ok_key_free (k);
    return status;
}

static int
op_load_certs (const struct ok_buf *all, struct ox_list *list)
{
    FILE *f = all->n ? fmemopen (all->p, all->n, "rb") : NULL;
    int n = f ? ox_read_certs (f, OF_ANY, INT_MAX, list) : 0;
    if (f)
        fclose (f);
    return n;
}

static int
op_same_key (const struct ok_key *k, const struct ox_cert *c)
{
    if (!c->has_key || k->type != c->key.type)
        return 0;
    if (k->type == OK_RSA)
        return !mbedtls_mpi_cmp_mpi (&k->rsa[OK_N], &c->key.rsa[OK_N]) && !mbedtls_mpi_cmp_mpi (&k->rsa[OK_E], &c->key.rsa[OK_E]);
    if (k->type == OK_EC)
        return k->curve == c->key.curve && !mbedtls_ecp_point_cmp (&k->point, &c->key.point);
    return !memcmp (k->public, c->key.public, 32);
}

/* Find the chain above C. Returns 0, or the number of the error. */
static int
op_no_report (const struct ox_cert *c, int depth, int error, const void *unused)
{
    (void) c, (void) depth, (void) error, (void) unused;
    return 0;
}

static int
op_find_chain (struct ov_chain *chain, struct ox_cert *c, struct ov_store *store, const struct ox_list *between)
{
    struct ov_rules r = { .now = time (NULL), .depth = OV_MOST, .names = OX_DEFAULT, .report = op_no_report };
    memset (chain, 0, sizeof *chain);
    chain->found.c = xmalloc ((OV_MOST + 4) * sizeof *chain->found.c);
    return ov_verify (chain, c, store, between, &r);
}

static void
op_put_data (struct ok_buf *b, const struct ok_buf *data)
{
    size_t start = b->n, inner;
    ok_put_tlv (b, OK_OID, OP_OID_DATA, 9);
    inner = b->n;
    ok_put_tlv (b, OK_OCTETS, data->p, data->n);
    ok_wrap (b, inner, 0xa0);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* Put DATA encrypted as HOW says, as part of a file. */
static int
op_put_encrypted (struct ok_buf *b, const struct op_how *how, const struct op_export *e, const struct ok_buf *data)
{
    struct ow_pbe p;
    size_t start = b->n, outer, body, info, inner;
    ok_put_tlv (b, OK_OID, OP_OID_ENCRYPTED, 9);
    outer = body = b->n;
    ok_put_small (b, 0);
    info = b->n;
    ok_put_tlv (b, OK_OID, OP_OID_DATA, 9);
    if (ow_make (b, &p, &(struct ow_wish) { .scheme = how->scheme, .cipher = &how->cipher, .rounds = e->rounds }) < 0)
        return -1;
    inner = b->n;
    if (ow_crypt (b, &p, e->pass, 1, data->p, data->n) < 0)
        return -1;
    ok_wrap (b, inner, 0x80);
    ok_wrap (b, info, OK_SEQUENCE);
    ok_wrap (b, body, OK_SEQUENCE);
    ok_wrap (b, outer, 0xa0);
    ok_wrap (b, start, OK_SEQUENCE);
    return 0;
}

/* Put a bag of KIND with VALUE and the attributes, if any. */
static void
op_put_bag (struct ok_buf *b, int kind, const struct ok_buf *value, struct ok_buf *attributes)
{
    uint8_t oid[sizeof OP_OID_BAG];
    size_t start = b->n, inner;
    memcpy (oid, OP_OID_BAG, sizeof oid);
    oid[sizeof oid - 1] = kind;
    ok_put_tlv (b, OK_OID, oid, sizeof oid);
    inner = b->n;
    ok_put (b, value->p, value->n);
    ok_wrap (b, inner, 0xa0);
    if (attributes->n) {
        oa_sort_set (attributes, 0);
        ok_put_tlv (b, OA_SET, attributes->p, attributes->n);
    }
    ok_wrap (b, start, OK_SEQUENCE);
}

static int
op_put_text (struct ok_buf *attributes, const char *oid, const char *text, int utf8)
{
    struct ok_buf value = { 0 };
    if (oa_put_text (&value, OA_BMP, text, strlen (text), utf8) < 0) {
        ok_free (&value);
        return -1;
    }
    op_put_attribute (attributes, oid, 9, &value);
    ok_free (&value);
    return 0;
}

static void
op_put_id (struct ok_buf *attributes, const uint8_t *id)
{
    struct ok_buf value = { 0 };
    ok_put_tlv (&value, OK_OCTETS, id, 20);
    op_put_attribute (attributes, OP_OID_KEYID, 9, &value);
    ok_free (&value);
}

static int
op_put_cert (struct ok_buf *b, const struct ox_cert *c, const char *name, const uint8_t *id, const struct ok_buf *trust)
{
    struct ok_buf value = { 0 }, attributes = { 0 };
    int status = 0;
    ok_put_tlv (&value, OK_OID, OP_OID_X509, 10);
    size_t inner = value.n;
    ok_put_tlv (&value, OK_OCTETS, c->der.p, c->der.n);
    ok_wrap (&value, inner, 0xa0);
    ok_wrap (&value, 0, OK_SEQUENCE);
    if (name)
        status = op_put_text (&attributes, OP_OID_FNAME, name, 1);
    if (id)
        op_put_id (&attributes, id);
    if (trust->n)
        op_put_attribute (&attributes, OP_OID_JDK, sizeof OP_OID_JDK - 1, trust);
    op_put_bag (b, OP_BAG_CERT, &value, &attributes);
    ok_free (&value);
    ok_free (&attributes);
    return status;
}

static int
op_put_key (struct ok_buf *b, const struct ok_key *key, const struct op_export *e, const uint8_t *id)
{
    struct ok_buf info = { 0 }, value = { 0 }, attributes = { 0 };
    int status = 0;
    ok_put_private (&info, key);
    if (e->usage) {
        uint8_t bits[4] = { OK_BITS, 2, e->usage == 0x80 ? 7 : 4, e->usage };
        struct ok_buf usage = { 0 }, more = { 0 };
        struct ok_der in = { info.p, info.n }, body;
        ok_take (&in, OK_SEQUENCE, &body);
        ok_put (&more, body.p, body.n);
        size_t start = more.n;
        ok_put (&usage, bits, 4);
        op_put_attribute (&more, OP_OID_USAGE, 3, &usage);
        ok_wrap (&more, start, 0xa0);
        ok_wrap (&more, 0, OK_SEQUENCE);
        ok_free (&usage);
        ok_free (&info);
        info = more;
    }
    if (e->for_key.none)
        ok_put (&value, info.p, info.n);
    else
        status = ow_encrypt (&value, &(struct ow_wish) { .scheme = e->for_key.scheme, .cipher = &e->for_key.cipher, .rounds = e->rounds }, e->pass, &info);
    if (e->friendly)
        status |= op_put_text (&attributes, OP_OID_FNAME, e->friendly, 1);
    if (e->csp)
        status |= op_put_text (&attributes, OP_OID_CSP, e->csp, 0);
    if (e->lmk)
        op_put_attribute (&attributes, OP_OID_LMK, 9, NULL);
    if (id)
        op_put_id (&attributes, id);
    op_put_bag (b, e->for_key.none ? OP_BAG_KEY : OP_BAG_SHROUDED, &value, &attributes);
    ok_free (&info);
    ok_free (&value);
    ok_free (&attributes);
    return status ? -1 : 0;
}

/* Put MacData over DATA. */
static int
op_put_mac (struct ok_buf *b, const struct op_export *e, const struct ok_buf *data)
{
    struct op_mac m = { .is_pbmac1 = e->is_pbmac1, .digest = e->mac, .rounds = e->mac_rounds, .inner_rounds = e->mac_rounds };
    struct ok_buf salt = { 0 }, oid = { 0 };
    uint8_t sum[64];
    size_t start = b->n, info = b->n, both;
    int status = -1;
    os_random (NULL, ok_room (&salt, e->salt_length), e->salt_length);
    salt.n = e->salt_length;
    m.salt = m.inner_salt = (struct ok_der) { salt.p, salt.n };
    if (m.is_pbmac1) {
        m.hash = ow_find_prf (e->mac->name);
        m.prf = e->mac_kdf ? ow_find_prf (e->mac_kdf->name) : NULL;
        m.length = e->mac->size;
        if (!m.hash || !m.prf)
            goto out;
        ok_put_tlv (b, OK_OID, OP_OID_PBMAC1, 9);
        both = b->n;
        ow_put_pbkdf2 (b, m.salt, m.rounds, m.length, m.prf);
        ow_put_prf (b, m.hash);
        ok_wrap (b, both, OK_SEQUENCE);
        if (m.length < 20)              /* written all the same, and refused when it is read */
            m.length = 20;
    } else {
        const char *name = e->mac->kind == OD_RIPEMD ? "ripemd160" : e->mac->name;
        if (!e->mac->size || e->mac->kind == OD_MD5SHA1 || oa_oid_bytes (name, &oid) < 0)
            goto out;
        ok_put_tlv (b, OK_OID, oid.p, oid.n);
        ok_put_tlv (b, OK_NULL, NULL, 0);
    }
    ok_wrap (b, info, OK_SEQUENCE);
    int n = op_make_mac (&m, e->mac_pass, (struct ok_der) { data->p, data->n }, sum);
    ok_put_tlv (b, OK_OCTETS, sum, n);
    ok_wrap (b, info, OK_SEQUENCE);
    ok_put_tlv (b, OK_OCTETS, salt.p, salt.n);
    if (m.rounds > 1)
        ok_put_small (b, m.rounds);
    ok_wrap (b, start, OK_SEQUENCE);
    status = 0;
out:
    ok_free (&salt);
    ok_free (&oid);
    return status;
}

static int
op_export (struct op_export *e)
{
    struct ok_buf in_all = { 0 }, more_all = { 0 }, bags = { 0 }, safe = { 0 }, file = { 0 }, trust = { 0 };
    struct ok_key key;
    struct ox_list certs = { 0 }, extra = { 0 }, between = { 0 };
    struct ov_store store = { .no_file = e->no_file, .no_folder = e->no_folder };
    struct ov_chain *chain = NULL;
    const struct ox_cert **list = NULL;
    int have_key = 0, status = 1, own = -1, n_list = 0, at_name = 0;
    const char *shown = e->in ? e->in : "<stdin>";
    char *key_pass = e->passin ? savestring (e->passin) : NULL, *asked = NULL, *asked_mac = NULL;
    uint8_t id[20];
    if (e->nokeys && e->nocerts) {
        fputs ("Nothing to export due to -noout or -nocerts and -nokeys\n", stderr);
        goto done;
    }
    if (e->nocerts)
        fputs ("Warning: -chain option ignored with -nocerts\n", stderr);
    if (!e->nokeys) {
        const char *from = e->key ? e->key : e->in, *name = from ? from : "<stdin>";
        const char *what = e->key ? "private key from -inkey file" : "private key from -in file";
        struct ok_buf *all = e->key ? &more_all : &in_all;
        if (op_read_named (from, what, all) < 0)
            goto done;
        if (op_load_key (&key, all, &key_pass, name) < 0) {
            fprintf (stderr, "Could not find %s from %s\n", what, name);
            goto done;
        }
        have_key = 1;
        ok_free (&more_all);
    }
    if (e->untrusted && ox_load (e->untrusted, OF_ANY, INT_MAX, "untrusted certificates", &between) < 0)
        goto done;
    if (!e->nocerts) {
        if (!in_all.n && op_read_named (e->in, "certificates from -in file", &in_all) < 0)
            goto done;
        if (op_load_certs (&in_all, &certs) <= 0) {
            fprintf (stderr, "Could not find certificates from -in file from %s\n", shown);
            goto done;
        }
        for (int i = 0; have_key && own < 0 && i < certs.n; i++)
            if (op_same_key (&key, &certs.c[i]))
                own = i;
        if (have_key && own < 0) {
            fprintf (stderr, "No cert in -in file '%s' matches private key\n", shown);
            goto done;
        }
        list = xmalloc ((certs.n + OV_MOST + 4) * sizeof *list);
        if (own >= 0)
            list[n_list++] = &certs.c[own];
        for (int i = 0; i < certs.n; i++)
            if (i != own)
                list[n_list++] = &certs.c[i];
        if (e->chain) {
            chain = xmalloc (sizeof *chain);
            memset (chain, 0, sizeof *chain);
            if (ov_store_open (&store, e->ca_file, e->ca_path, e->ca_store) < 0)
                goto done;
            int error = op_find_chain (chain, (struct ox_cert *) list[0], &store, &between);
            if (error) {
                fprintf (stderr, "Error getting chain: %s\n", ov_error_text (error));
                goto done;
            }
            for (int i = 1; i < chain->n; i++) {
                int again = 0;
                for (int j = 0; j < n_list; j++)
                    again |= list[j]->der.n == chain->c[i]->der.n && !memcmp (list[j]->der.p, chain->c[i]->der.p, list[j]->der.n);
                if (!again)
                    list[n_list++] = chain->c[i];
            }
        }
        if (e->certfile) {
            if (ox_load (e->certfile, OF_ANY, INT_MAX, "extra certificates from -certfile", &extra) < 0)
                goto done;
            list = xrealloc (list, (n_list + extra.n) * sizeof *list);
            for (int i = 0; i < extra.n; i++)
                list[n_list++] = &extra.c[i];
        }
    }
    if (e->two && !(e->mac_pass = asked_mac = os_ask ("Enter MAC Password", 1))) {
        fputs ("Can't read Password\n", stderr);
        goto done;
    }
    if (!e->pass && !(e->pass = asked = os_ask ("Enter Export Password", 1))) {
        fputs ("Can't read Password\n", stderr);
        goto done;
    }
    if (!e->two)
        e->mac_pass = e->pass;
    if (own >= 0)
        ox_digest ("sha1", (struct ok_der) { certs.c[own].der.p, certs.c[own].der.n }, id);
    if (e->trust && !oa_oid_bytes (e->trust, &trust))
        ok_wrap (&trust, 0, OK_OID);
    for (int i = 0; i < n_list; i++) {
        int is_own = !i && own >= 0;
        const char *name = is_own ? e->friendly : at_name < e->n_names ? e->names[at_name++] : NULL;
        if (op_put_cert (&bags, list[i], name, is_own ? id : NULL, &trust) < 0)
            goto bad;
    }
    if (n_list) {
        ok_wrap (&bags, 0, OK_SEQUENCE);
        if (e->for_cert.none)
            op_put_data (&safe, &bags);
        else if (e->for_cert.bad || op_put_encrypted (&safe, &e->for_cert, e, &bags) < 0)
            goto bad;
        ok_free (&bags);
    }
    if (have_key) {
        if (e->for_key.bad || op_put_key (&bags, &key, e, own >= 0 ? id : NULL) < 0)
            goto bad;
        ok_wrap (&bags, 0, OK_SEQUENCE);
        op_put_data (&safe, &bags);
    }
    ok_wrap (&safe, 0, OK_SEQUENCE);
    ok_put_small (&file, 3);
    op_put_data (&file, &safe);
    if (e->mac_rounds >= 0 && op_put_mac (&file, e, &safe) < 0) {
        fputs (e->is_pbmac1 ? "Error creating PBMAC1\n" : "Error creating PKCS12 MAC; no PKCS12KDF support?\n"
               "Use -nomac or -pbmac1_pbkdf2 if PKCS12KDF support not available\n", stderr);
        goto done;
    }
    ok_wrap (&file, 0, OK_SEQUENCE);
    if (ok_open_out (e->out, 1) < 0 || fwrite (file.p, 1, file.n, os_out) != file.n)
        goto done;
    status = 0;
    goto done;
bad:
    fprintf (stderr, "Error creating PKCS12 structure for %s\n", e->out ? e->out : "<NULL>");
done:
    if (have_key)
        ok_key_free (&key);
    if (chain)
        ox_list_free (&chain->found);
    free (chain);
    free (list);
    ov_store_free (&store);
    ox_list_free (&certs);
    ox_list_free (&extra);
    ox_list_free (&between);
    ok_free (&in_all);
    ok_free (&more_all);
    ok_free (&bags);
    ok_free (&safe);
    ok_free (&file);
    ok_free (&trust);
    op_wipe (key_pass);
    op_wipe (asked);
    op_wipe (asked_mac);
    return status;
}

/* ---- options ---- */

enum {
    O12_EXPORT = 10, O12_IN, O12_OUT, O12_PASSIN, O12_PASSOUT, O12_PASSWORD, O12_TWOPASS, O12_NOKEYS, O12_NOCERTS, O12_NOOUT, O12_LEGACY,
    O12_IGNORED, O12_INFO, O12_NOMACVER, O12_CLCERTS, O12_CACERTS, O12_NODES,
    O12_ITER, O12_NOITER, O12_NOMACITER, O12_NOMAC, O12_PBMAC1, O12_PBMAC1_MD, O12_TRUST,
    /* What follows is ignored without -export; the order is that of the warnings. */
    O12_INKEY, O12_CERTFILE, O12_PASSCERTS, O12_CHAIN, O12_UNTRUSTED, O12_CAFILE, O12_CAPATH, O12_CASTORE, O12_NO_CAFILE, O12_NO_CAPATH,
    O12_NO_CASTORE, O12_NAME, O12_CANAME, O12_CSP, O12_LMK, O12_KEYEX, O12_KEYSIG, O12_KEYPBE, O12_CERTPBE, O12_DESCERT, O12_MACALG,
    O12_MACSALTLEN, O12_LAST
};

static const struct os_option op_options[] = {
    { "in", O12_IN, 's', "Input file" },
    { "out", O12_OUT, 's', "Output file" },
    { "passin", O12_PASSIN, 's', "Password of the input key, or of the file being read" },
    { "passout", O12_PASSOUT, 's', "Password of the new file, or of an output key" },
    { "password", O12_PASSWORD, 's', "Password of the PKCS#12 file" },
    { "twopass", O12_TWOPASS, 0, "Ask for one password for the MAC and another one for the rest" },
    { "nokeys", O12_NOKEYS, 0, "Do not write private keys" },
    { "nocerts", O12_NOCERTS, 0, "Do not write certificates" },
    { "noout", O12_NOOUT, 0, "Do not write keys or certificates" },
    { "legacy", O12_LEGACY, 0, "Allow the old ciphers; with -export use Triple DES and RC2 with 40 bits" },
    { "info", O12_INFO, 0, "Show how the file is arranged, on the error output" },
    { "nomacver", O12_NOMACVER, 0, "Do not check the MAC" },
    { "clcerts", O12_CLCERTS, 0, "Only certificates that have a local key id" },
    { "cacerts", O12_CACERTS, 0, "Only certificates that have no local key id" },
    { "noenc", O12_NODES, 0, "Write the private key without a password" },
    { "nodes", O12_NODES, 0, "Same as -noenc" },
    { "export", O12_EXPORT, 0, "Make a PKCS#12 file" },
    { "inkey", O12_INKEY, 's', "Private key, if not in the input" },
    { "certfile", O12_CERTFILE, 's', "Extra certificates" },
    { "passcerts", O12_PASSCERTS, 's', "Password of the file of extra certificates" },
    { "chain", O12_CHAIN, 0, "Add the certificates above the one of the key" },
    { "untrusted", O12_UNTRUSTED, 's', "Certificates that may be part of that chain" },
    { "CAfile", O12_CAFILE, 's', "The chain may end at a certificate in this file" },
    { "CApath", O12_CAPATH, 's', "The same for a folder, with files named by hash" },
    { "CAstore", O12_CASTORE, 's', "The same for a file or folder" },
    { "no-CAfile", O12_NO_CAFILE, 0, "Leave out the file of the system" },
    { "no-CApath", O12_NO_CAPATH, 0, "Leave out the folder of the system" },
    { "no-CAstore", O12_NO_CASTORE, 0, NULL },
    { "name", O12_NAME, 's', "Friendly name of the key and its certificate" },
    { "caname", O12_CANAME, 's', "Friendly name of the next other certificate" },
    { "CSP", O12_CSP, 's', "Name of the Microsoft provider for the key" },
    { "LMK", O12_LMK, 0, "Mark the key as one of the machine, for Microsoft" },
    { "keyex", O12_KEYEX, 0, "Mark the key as one for key exchange" },
    { "keysig", O12_KEYSIG, 0, "Mark the key as one for signatures" },
    { "keypbe", O12_KEYPBE, 's', "Encryption of the key: AES-256-CBC, PBE-SHA1-3DES, NONE, ..." },
    { "certpbe", O12_CERTPBE, 's', "Encryption of the certificates" },
    { "descert", O12_DESCERT, 0, "Encrypt the certificates with Triple DES" },
    { "macalg", O12_MACALG, 's', "Digest of the MAC" },
    { "pbmac1_pbkdf2", O12_PBMAC1, 0, "Make the MAC with PBMAC1" },
    { "pbmac1_pbkdf2_md", O12_PBMAC1_MD, 's', "Digest that makes the key of PBMAC1" },
    { "iter", O12_ITER, 'p', "Rounds of the key derivation, 2048 when not given" },
    { "noiter", O12_NOITER, 0, "One round for the encryption" },
    { "nomaciter", O12_NOMACITER, 0, "One round for the MAC" },
    { "maciter", O12_IGNORED, 0, NULL },
    { "macsaltlen", O12_MACSALTLEN, 'p', "Bytes of salt for the MAC" },
    { "nomac", O12_NOMAC, 0, "Do not add a MAC" },
    { "jdktrust", O12_TRUST, 's', "Mark the certificates as trusted for this use, for Java; no keys" },
    { NULL, 0, 0, NULL }
};

static int
op_has_name (const struct ok_buf *oid)
{
    struct ok_der der = { oid->p, oid->n };
    char number[300], plain[300];
    const char *name = oa_object (der, OA_FULL, number, sizeof number);
    oa_oid_number (der, plain, sizeof plain);
    return name && strcmp (name, plain);
}

/* Is NAME an object, or a cipher that OpenSSL names like one? */
static int
op_known_object (const char *name)
{
    struct ok_buf oid = { 0 };
    struct oc_cipher c;
    int known = (!oa_oid_bytes (name, &oid) && op_has_name (&oid)) || !strcmp (name, "ChaCha20") ||
                !strncmp (name, "AES-128-CBC-HMAC-SHA", 20) || !strncmp (name, "AES-256-CBC-HMAC-SHA", 20) ||
                !strncmp (name, "aes-128-cbc-hmac-sha", 20) || !strncmp (name, "aes-256-cbc-hmac-sha", 20) || !strcmp (name, "des-ede3") || !strcmp (name, "des-ede");
    ok_free (&oid);
    if (!known && oc_find (name, &c)) {
        /* the names in small or in capital letters, but no short forms */
        int small = 0, capital = 0;
        for (const char *p = name; *p; p++) {
            small |= !!islower ((unsigned char) *p);
            capital |= !!isupper ((unsigned char) *p);
        }
        known = !(small && capital) && !strcasecmp (name, c.name) && strcasecmp (name, "des-ede3-ecb") && strcasecmp (name, "des-ede-ecb");
    }
    return known;
}

/* What NAME stands for. It comes after -legacy is known. */
static struct op_how
op_choose (const char *name)
{
    struct op_how how = { 0 };
    struct ok_buf oid = { 0 };
    if (!strcmp (name, "NONE")) {
        how.none = 1;
        return how;
    }
    oa_oid_bytes (name, &oid);
    for (const struct ow_scheme *s = ow_schemes; s->oid; s++)
        if (oid.n == (size_t) s->n && !memcmp (oid.p, s->oid, oid.n))
            how.scheme = s;
    how.bad = 1;
    for (size_t i = 0; i < sizeof ok_cipher_oids / sizeof *ok_cipher_oids && how.bad; i++)
        if (oid.n ? oid.n == (size_t) ok_cipher_oids[i].n && !memcmp (oid.p, ok_cipher_oids[i].oid, oid.n)
            : !strcasecmp (name, ok_cipher_oids[i].cipher))
            how.bad = !oc_find (ok_cipher_oids[i].cipher, &how.cipher);
    if (how.scheme)
        how.bad = 0;
    ok_free (&oid);
    return how;
}

/* Is WORD a cipher that OpenSSL has and that cannot encrypt a key? */
static int
op_other_cipher (const char *word)
{
    static const char *const ends[] = { "-gcm", "-ccm", "-ocb", "-siv", "-xts", "-wrap" };
    size_t n = strlen (word);
    for (int i = 0; i < 6; i++) {
        size_t more = strlen (ends[i]);
        if (n > more && !strcasecmp (word + n - more, ends[i]) &&
            (!strncasecmp (word, "aes-", 4) || !strncasecmp (word, "aria-", 5) || !strncasecmp (word, "id-aes", 6)))
            return 1;
    }
    return !strcasecmp (word, "chacha20-poly1305");
}

static int
op_new_password (char **to, const char *from)
{
    return !from || (*to = os_password (from)) ? 0 : -1;
}

static int
os_pkcs12 (void)
{
    static const char *const ignored[] = { "inkey", "certfile", "passcerts", "chain", "untrusted", "CAfile", "CApath", "CAstore",
        "no-CAfile", "no-CApath", "no-CAstore", "name", "caname", "CSP", "LMK", "keyex", "keysig", "keypbe" };
    struct op_export e = { .rounds = 2048, .mac_rounds = 2048, .salt_length = 8 };
    struct op_view v = { 0 };
    struct oc_cipher cipher;
    const char *passin_from = NULL, *passout_from = NULL, *password_from = NULL, *certs_from = NULL, *other = NULL, *no_key_cipher = NULL;
    const char *key_name = NULL, *cert_name = NULL, *mac_name = NULL, *kdf_name = NULL;
    char *passin = NULL, *passout = NULL, *password = NULL, *passcerts = NULL;
    int option, export = 0, two = 0, check = 1, iterations = 0, status = 1, legacy = 0, given[O12_LAST] = { 0 };
    while ((option = os_next (op_options, 1)) != OS_END) {
        if (option > OS_OTHER)
            given[option] = 1;
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (op_options, "", "Read or write a PKCS#12 file. -CIPHER is for the keys that are written, as -aes128.");
        case OS_OTHER:
            if (other) {
                fprintf (stderr, "%s: Multiple cipher or unknown options: -%s and -%s\n", os_prog, other, os_opt.other);
                return os_usage ();
            }
            other = os_opt.other;
            no_key_cipher = NULL;
            break;
        case O12_EXPORT: export = 1; break;
        case O12_IN: e.in = os_opt.arg; break;
        case O12_OUT: e.out = os_opt.arg; break;
        case O12_PASSIN: passin_from = os_opt.arg; break;
        case O12_PASSOUT: passout_from = os_opt.arg; break;
        case O12_PASSWORD: password_from = os_opt.arg; break;
        case O12_TWOPASS: two = 1; break;
        case O12_NOKEYS: v.nokeys = 1; break;
        case O12_NOCERTS: v.nocerts = 1; break;
        case O12_NOOUT: v.nokeys = v.nocerts = 1; break;
        case O12_LEGACY: legacy = oc_legacy = 1; break;
        case O12_INFO: v.info = 1; break;
        case O12_NOMACVER: check = 0; break;
        case O12_CLCERTS: v.clcerts = 1; v.cacerts = 0; break;
        case O12_CACERTS: v.cacerts = 1; break;
        case O12_NODES: no_key_cipher = os_opt.argv[os_opt.at - 1]; no_key_cipher += strspn (no_key_cipher, "-"); break;
        case O12_ITER: e.rounds = e.mac_rounds = os_opt.number; iterations = 1; break;
        case O12_NOITER: e.rounds = 1; iterations = 1; break;
        case O12_NOMACITER: e.mac_rounds = 1; break;
        case O12_NOMAC: e.mac_rounds = -1; cert_name = "NONE"; break;
        case O12_PBMAC1: e.is_pbmac1 = 1; break;
        case O12_PBMAC1_MD: kdf_name = os_opt.arg; break;
        case O12_TRUST: e.trust = os_opt.arg; v.nokeys = 1; break;
        case O12_INKEY: e.key = os_opt.arg; break;
        case O12_CERTFILE: e.certfile = os_opt.arg; break;
        case O12_PASSCERTS: certs_from = os_opt.arg; break;
        case O12_CHAIN: e.chain = 1; break;
        case O12_UNTRUSTED: e.untrusted = os_opt.arg; break;
        case O12_CAFILE: e.ca_file = os_opt.arg; break;
        case O12_CAPATH: {
            struct stat st;
            if (stat (os_opt.arg, &st) || !S_ISDIR (st.st_mode)) {
                fprintf (stderr, "%s: Not a directory: %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            e.ca_path = os_opt.arg;
            break;
        }
        case O12_CASTORE: e.ca_store = os_opt.arg; break;
        case O12_NO_CAFILE: e.no_file = 1; break;
        case O12_NO_CAPATH: e.no_folder = 1; break;
        case O12_NAME: e.friendly = os_opt.arg; break;
        case O12_CANAME:
            e.names = xrealloc (e.names, (e.n_names + 1) * sizeof *e.names);
            e.names[e.n_names++] = os_opt.arg;
            break;
        case O12_CSP: e.csp = os_opt.arg; break;
        case O12_LMK: e.lmk = 1; break;
        case O12_KEYEX: e.usage = 0x10; given[O12_KEYSIG] = 0; break;
        case O12_KEYSIG: e.usage = 0x80; given[O12_KEYEX] = 0; break;
        case O12_DESCERT: cert_name = "PBE-SHA1-3DES"; break;
        case O12_KEYPBE:
        case O12_CERTPBE:
            if (strcmp (os_opt.arg, "NONE") && !op_known_object (os_opt.arg)) {
                fprintf (stderr, "Unknown PBE algorithm %s\n", os_opt.arg);
                return os_usage ();
            }
            *(option == O12_KEYPBE ? &key_name : &cert_name) = os_opt.arg;
            break;
        case O12_MACALG: mac_name = os_opt.arg; break;
        case O12_MACSALTLEN: e.salt_length = os_opt.number; break;
        default: break;
        }
    }
    if (os_no_extra ())
        return 1;
    oc_find ("aes-256-cbc", &cipher);
    if (other && !oc_find (other, &cipher)) {
        if (!op_other_cipher (other)) {
            fprintf (stderr, "%s: Unknown option or cipher: %s\n", os_prog, other);
            return os_usage ();
        }
        v.bad_cipher = 1;
    }
    v.cipher = no_key_cipher ? NULL : &cipher;
    if (export) {
        if (v.info)
            fputs ("Warning: -info option ignored with -export\n", stderr);
        if (!check)
            fputs ("Warning: -nomacver option ignored with -export\n", stderr);
        if (v.clcerts)
            fputs ("Warning: -clcerts option ignored with -export\n", stderr);
        if (v.cacerts)
            fputs ("Warning: -cacerts option ignored with -export\n", stderr);
        if (other || no_key_cipher)
            fprintf (stderr, "Warning: output encryption option -%s ignored with -export\n", no_key_cipher ? no_key_cipher : other);
    } else {
        for (int i = O12_INKEY; i <= O12_KEYPBE; i++)
            if (given[i])
                fprintf (stderr, "Warning: -%s option ignored without -export\n", ignored[i - O12_INKEY]);
        if (cert_name && strcmp (cert_name, "NONE"))
            fputs ("Warning: -certpbe and -descert option ignored without -export\n", stderr);
        if (mac_name)
            fputs ("Warning: -macalg option ignored without -export\n", stderr);
        if (iterations)
            fputs ("Warning: -iter and -noiter option ignored without -export\n", stderr);
        if (e.mac_rounds == 1 || e.mac_rounds < 0)
            fprintf (stderr, "Warning: -%s option ignored without -export\n", e.mac_rounds < 0 ? "nomac" : "nomaciter");
        if (e.salt_length != 8)
            fputs ("Warning: -macsaltlen option ignored without -export\n", stderr);
    }
    if (two && (password_from || (export ? passout_from : passin_from))) {
        fprintf (stderr, "Option -twopass cannot be used with -pass%s or -password\n", export ? "out" : "in");
        return 1;
    }
    if (op_new_password (&passin, passin_from) < 0 || op_new_password (&passout, passout_from) < 0 ||
        op_new_password (&password, password_from) < 0) {
        fputs ("Error getting passwords\n", stderr);
        goto out;
    }
    if (op_new_password (&passcerts, certs_from) < 0) {
        fputs ("Error getting certificate file password\n", stderr);
        goto out;
    }
    if (password) {
        char **which = export ? &passout : &passin;
        op_wipe (*which);
        *which = password;
        password = NULL;
    }
    if (!export) {
        v.pass = passin;
        v.passout = passout;
        status = op_import (e.in, e.out, passin, two, check, &v);
        goto out;
    }
    e.for_key = op_choose (key_name ? key_name : legacy ? "PBE-SHA1-3DES" : "AES-256-CBC");
    e.for_cert = op_choose (cert_name ? cert_name : legacy ? "PBE-SHA1-RC2-40" : "AES-256-CBC");
    e.mac = od_find (mac_name ? mac_name : legacy ? "sha1" : "sha256");
    if (!e.mac) {
        fprintf (stderr, "%s: Unknown option or message digest: %s\n", os_prog, mac_name);
        os_usage ();
        goto out;
    }
    e.mac_kdf = kdf_name ? od_find (kdf_name) : e.mac;
    e.passin = passin;
    e.pass = passout;
    e.nokeys = v.nokeys;
    e.nocerts = v.nocerts;
    e.two = two;
    if (!e.pass && !two && no_key_cipher && e.mac_rounds < 0)
        e.pass = passout = savestring ("");
    status = op_export (&e);
out:
    free (e.names);
    op_wipe (passin);
    op_wipe (passout);
    op_wipe (password);
    op_wipe (passcerts);
    return status;
}

#endif
