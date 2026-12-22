/* SPDX-License-Identifier: MIT */
/* What a certificate may be used for, and chains of certificates up to one
   that is trusted (RFC 5280, RFC 6125), with the commands x509 and verify of
   the openssl builtin. */
#ifndef OPENSSL_VERIFY_H
#define OPENSSL_VERIFY_H

/* ---- hosts, mail and IP addresses ---- */

static int
ov_same (const uint8_t *a, const uint8_t *b, size_t n)
{
    return !strncasecmp ((const char *) a, (const char *) b, n) && !memchr (a, 0, n) && !memchr (b, 0, n);
}

/* Does the name in a certificate, perhaps with a star, stand for HOST? */
static int
ov_host_matches (struct ok_der name, const char *host)
{
    size_t n = strlen (host);
    if (*host == '.' && n > 1)          /* any host below this domain */
        return name.n > n && ov_same (name.p + name.n - n, (const uint8_t *) host, n);
    if (name.n == n && ov_same (name.p, (const uint8_t *) host, n))
        return 1;
    const uint8_t *star = memchr (name.p, '*', name.n), *dot = memchr (name.p, '.', name.n);
    if (!star || !dot || star > dot || dot + 1 == name.p + name.n || !memchr (dot + 1, '.', name.p + name.n - dot - 1) ||
        memchr (star + 1, '*', name.p + name.n - star - 1))
        return 0;
    size_t before = star - name.p, after = name.p + name.n - star - 1;
    int whole = !before && star + 1 == dot;
    if (n < before + after + 1 || !ov_same (name.p, (const uint8_t *) host, before) ||
        !ov_same (star + 1, (const uint8_t *) host + n - after, after))
        return 0;
    if (!whole && (!strncasecmp (host, "xn--", 4) || (name.n >= 4 && ov_same (name.p, (const uint8_t *) "xn--", 4))))
        return 0;
    for (size_t i = before; i < n - after; i++)
        if (!isalnum ((unsigned char) host[i]) && host[i] != '-')
            return 0;
    return 1;
}

static int
ov_mail_matches (struct ok_der name, const char *mail)
{
    size_t n = strlen (mail);
    const char *at = strrchr (mail, '@');
    size_t local = at ? at - mail : 0;
    return name.n == n && !memcmp (name.p, mail, local) && ov_same (name.p + local, (const uint8_t *) mail + local, n - local);
}

/* The bytes of an address; 0 when TEXT is none. */
static int
ov_ip (const char *text, uint8_t *out)
{
    return inet_pton (AF_INET, text, out) == 1 ? 4 : inet_pton (AF_INET6, text, out) == 1 ? 16 : 0;
}

/* The list of alternative names, or nothing. */
static struct ok_der
ov_names (const struct ox_cert *c)
{
    const struct ox_ext *e = ox_find_ext (c, "2.5.29.17");
    struct ok_der in, list = { NULL, 0 };
    if (e) {
        in = e->value;
        if (ok_take (&in, OK_SEQUENCE, &list) < 0 || in.n || !ox_good_generals (list))
            list.n = 0;
    }
    return list;
}

/* Is the certificate for this host ('h'), mail address ('m') or IP ('i')? */
static int
ov_is_for (const struct ox_cert *c, int kind, const char *text)
{
    struct ok_der list = ov_names (c), body;
    int wanted = kind == 'h' ? 0x82 : kind == 'm' ? 0x81 : 0x87, seen = 0, found = 0;
    uint8_t ip[16];
    int n_ip = kind == 'i' ? ov_ip (text, ip) : 0;
    while (list.n) {
        if (ok_next (&list, &body, NULL) != wanted)
            continue;
        seen = 1;
        if (kind == 'h' ? ov_host_matches (body, text) : kind == 'm' ? ov_mail_matches (body, text)
            : n_ip && body.n == (size_t) n_ip && !memcmp (body.p, ip, n_ip))
            return 1;
    }
    if (seen || kind == 'i')
        return 0;
    struct ox_field *f;
    int n = ox_name_fields (c->subject, &f);
    for (int i = 0; i < n && !found; i++) {
        int width = ox_width (f[i].tag);
        if (width < 0 || (kind == 'h' ? !OK_IS (f[i].oid, "\x55\x04\x03") : !OK_IS (f[i].oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01")))
            continue;
        struct ok_buf b = { 0 };
        for (const uint8_t *p = f[i].body.p, *end = p + f[i].body.n; p < end;) {
            long ch = ox_char (&p, end, width);
            if (ch < 0)
                break;
            oa_put_utf8 (&b, ch);
        }
        struct ok_der name = { b.p, b.n };
        found = b.n && (kind == 'h' ? ov_host_matches (name, text) : ov_mail_matches (name, text));
        ok_free (&b);
    }
    free (f);
    return found;
}

/* ---- purposes ---- */

enum { OV_USE_SIGN = 0x80, OV_USE_REPUDIATE = 0x40, OV_USE_KEY = 0x20, OV_USE_AGREE = 0x08, OV_USE_CERT = 0x04, OV_USE_CRL = 0x02 };
enum { OV_EXT_SERVER = 1, OV_EXT_CLIENT = 2, OV_EXT_MAIL = 4, OV_EXT_CODE = 8, OV_EXT_SGC = 0x10, OV_EXT_OCSP = 0x20,
       OV_EXT_TIME = 0x40, OV_EXT_ANY = 0x100 };
enum { OV_NS_CLIENT = 0x80, OV_NS_SERVER = 0x40, OV_NS_MAIL = 0x20, OV_NS_SSL_CA = 4, OV_NS_MAIL_CA = 2, OV_NS_CODE_CA = 1 };

/* What the extensions of a certificate allow. */
struct ov_facts {
    int bad;                            /* an extension that cannot be read, or is there twice */
    int critical;                       /* a critical one that is not known */
    int has_basic, ca, has_usage, usage, has_purposes, purposes, purposes_critical, has_ns, ns, self_issued;
    long length;
    struct ok_der id;
    int has_id;
    struct ox_authority authority;
};

static void
ov_look (const struct ox_cert *c, struct ov_facts *f)
{
    static const char *const known[] = { "2.16.840.1.113730.1.1", "2.5.29.15", "2.5.29.17", "2.5.29.19", "2.5.29.32", "2.5.29.31",
        "2.5.29.37", "2.5.29.36", "2.5.29.54", "2.5.29.30", "2.5.29.33", NULL };
    memset (f, 0, sizeof *f);
    f->length = -1;
    f->self_issued = ox_same_name (c->issuer, c->subject);
    for (int i = 0; i < c->n_ext; i++) {
        const struct ox_ext *e = &c->ext[i];
        struct ok_der in = e->value, body;
        int understood = 0;
        for (int j = 0; known[j]; j++)
            understood |= !strcmp (known[j], e->number);
        if (e->critical && !understood)
            f->critical = 1;
        understood |= !strcmp (e->number, "2.5.29.14") || !strcmp (e->number, "2.5.29.35");
        for (int j = 0; j < i; j++)
            if (understood && !strcmp (c->ext[j].number, e->number))
                f->bad = 1;
        if (!strcmp (e->number, "2.5.29.19")) {
            f->has_basic = 1;
            if (ox_basic (in, &f->ca, &f->length) < 0 || (!f->ca && f->length >= 0))
                f->bad = 1;
        } else if (!strcmp (e->number, "2.5.29.15") || !strcmp (e->number, "2.16.840.1.113730.1.1")) {
            int ns = e->number[0] == '2' && e->number[2] == '1', bits = 0;
            if (ok_take (&in, OK_BITS, &body) < 0 || in.n || !ox_good_bits (body))
                f->bad = 1;
            else
                bits = (body.n > 1 ? body.p[1] : 0) | (body.n > 2 ? body.p[2] << 8 : 0);
            if (ns) {
                f->has_ns = 1;
                f->ns = bits;
            } else {
                f->has_usage = 1;
                f->usage = bits;
                if (!bits)
                    f->bad = 1;
            }
        } else if (!strcmp (e->number, "2.5.29.37")) {
            static const struct { const char *number; int bit; } purposes[] = {
                { "1.3.6.1.5.5.7.3.1", OV_EXT_SERVER }, { "1.3.6.1.5.5.7.3.2", OV_EXT_CLIENT }, { "1.3.6.1.5.5.7.3.4", OV_EXT_MAIL },
                { "1.3.6.1.5.5.7.3.3", OV_EXT_CODE }, { "1.3.6.1.4.1.311.10.3.3", OV_EXT_SGC }, { "2.16.840.1.113730.4.1", OV_EXT_SGC },
                { "1.3.6.1.5.5.7.3.9", OV_EXT_OCSP }, { "1.3.6.1.5.5.7.3.8", OV_EXT_TIME }, { "2.5.29.37.0", OV_EXT_ANY } };
            f->has_purposes = 1;
            f->purposes_critical = e->critical;
            if (ok_take (&in, OK_SEQUENCE, &body) < 0 || in.n)
                f->bad = 1;
            else
                while (body.n) {
                    struct ok_der oid;
                    char number[300];
                    if (ok_take (&body, OK_OID, &oid) < 0 || oa_oid_number (oid, number, sizeof number) < 0) {
                        f->bad = 1;
                        break;
                    }
                    for (int j = 0; j < 9; j++)
                        if (!strcmp (purposes[j].number, number))
                            f->purposes |= purposes[j].bit;
                }
        } else if (!strcmp (e->number, "2.5.29.14")) {
            f->has_id = !ok_take (&in, OK_OCTETS, &f->id) && !in.n;
            f->bad |= !f->has_id;
        } else if (!strcmp (e->number, "2.5.29.35")) {
            if (ox_authority (in, &f->authority) < 0) {
                f->bad = 1;
                memset (&f->authority, 0, sizeof f->authority);
            }
        } else if (!strcmp (e->number, "2.5.29.17") || !strcmp (e->number, "2.5.29.18"))
            f->bad |= ox_do_names (in, 0, 0) == -1;
        else if (!strcmp (e->number, "2.5.29.30"))
            f->bad |= ox_do_constraints (in, 0, 0) < 0;
        else if (!strcmp (e->number, "2.5.29.31"))
            f->bad |= ox_do_points (in, 0, 0) < 0;
    }
}

static const struct ov_algorithm { const char *number; enum ok_type type; const char *digest; } ov_algorithms[] = {
    { "1.2.840.113549.1.1.4", OK_RSA, "md5" }, { "1.2.840.113549.1.1.5", OK_RSA, "sha1" }, { "1.2.840.113549.1.1.14", OK_RSA, "sha224" },
    { "1.2.840.113549.1.1.11", OK_RSA, "sha256" }, { "1.2.840.113549.1.1.12", OK_RSA, "sha384" },
    { "1.2.840.113549.1.1.13", OK_RSA, "sha512" }, { "1.2.840.113549.1.1.15", OK_RSA, "sha512-224" },
    { "1.2.840.113549.1.1.16", OK_RSA, "sha512-256" }, { "1.3.36.3.3.1.2", OK_RSA, "ripemd160" },
    { "2.16.840.1.101.3.4.3.13", OK_RSA, "sha3-224" }, { "2.16.840.1.101.3.4.3.14", OK_RSA, "sha3-256" },
    { "2.16.840.1.101.3.4.3.15", OK_RSA, "sha3-384" }, { "2.16.840.1.101.3.4.3.16", OK_RSA, "sha3-512" },
    { "1.2.840.10045.4.1", OK_EC, "sha1" }, { "1.2.840.10045.4.3.1", OK_EC, "sha224" }, { "1.2.840.10045.4.3.2", OK_EC, "sha256" },
    { "1.2.840.10045.4.3.3", OK_EC, "sha384" }, { "1.2.840.10045.4.3.4", OK_EC, "sha512" },
    { "2.16.840.1.101.3.4.3.9", OK_EC, "sha3-224" }, { "2.16.840.1.101.3.4.3.10", OK_EC, "sha3-256" },
    { "2.16.840.1.101.3.4.3.11", OK_EC, "sha3-384" }, { "2.16.840.1.101.3.4.3.12", OK_EC, "sha3-512" },
    { "1.3.101.112", OK_ED25519, NULL }, { NULL, OK_NOTHING, NULL }
};

/* The kind of key that an algorithm for signatures needs. */
static enum ok_type
ov_key_kind (struct ok_der algorithm)
{
    char number[300];
    struct ok_der parameters;
    const struct ov_algorithm *a = ov_algorithms;
    ox_algorithm (algorithm, number, sizeof number, &parameters);
    /* MD2 and MD4 count here too, though nothing can check them. */
    if (!strcmp (number, OX_OID_PSS) || !strcmp (number, "1.2.840.113549.1.1.2") || !strcmp (number, "1.2.840.113549.1.1.3"))
        return OK_RSA;
    while (a->number && strcmp (a->number, number))
        a++;
    return a->type;
}

/* Can X, by the identifiers and the kind of its key, be the issuer of C? */
static int
ov_authority_fits (const struct ox_cert *c, const struct ov_facts *of_c, const struct ox_cert *x, const struct ov_facts *of_x)
{
    const struct ox_authority *a = &of_c->authority;
    if (a->has_id && of_x->has_id && (a->id.n != of_x->id.n || memcmp (a->id.p, of_x->id.p, a->id.n)))
        return 0;
    if (a->has_serial && (a->serial.n != x->serial.n || memcmp (a->serial.p, x->serial.p, a->serial.n)))
        return 0;
    if (a->has_issuer) {
        struct ok_der list = a->issuer, body, name;
        while (list.n)
            if (ok_next (&list, &body, NULL) == 0xa4) {
                if (ok_take (&body, OK_SEQUENCE, &name) < 0 || !ox_same_name (name, x->issuer))
                    return 0;
                break;
            }
    }
    return !x->has_key || ov_key_kind (c->inner) == x->key.type;
}

static int
ov_self_signed (const struct ox_cert *c, const struct ov_facts *f)
{
    return f->self_issued && ov_authority_fits (c, f, c, f);
}

/* 0 when it is no CA; another number says from what that is known. */
static int
ov_is_ca (const struct ox_cert *c, const struct ov_facts *f)
{
    if (f->has_usage && !(f->usage & OV_USE_CERT))
        return 0;
    if (f->has_basic)
        return f->ca;
    if (!c->version && ov_self_signed (c, f))
        return 3;
    if (f->has_usage)
        return 4;
    return f->has_ns && f->ns & (OV_NS_SSL_CA | OV_NS_MAIL_CA | OV_NS_CODE_CA) ? 5 : 0;
}

enum { OV_SSL_CLIENT = 1, OV_SSL_SERVER, OV_NS_SSL_SERVER, OV_MAIL_SIGN, OV_MAIL_ENCRYPT, OV_CRL_SIGN, OV_ANY, OV_OCSP, OV_TIME, OV_CODE };

static const struct { const char *name, *shown; } ov_purposes[] = {
    { "", "" }, { "sslclient", "SSL client" }, { "sslserver", "SSL server" }, { "nssslserver", "Netscape SSL server" },
    { "smimesign", "S/MIME signing" }, { "smimeencrypt", "S/MIME encryption" }, { "crlsign", "CRL signing" }, { "any", "Any Purpose" },
    { "ocsphelper", "OCSP helper" }, { "timestampsign", "Time Stamp signing" }, { "codesign", "Code signing" }
};

/* May the certificate serve PURPOSE, itself or as a CA above one that does? */
static int
ov_check_purpose (const struct ox_cert *c, const struct ov_facts *f, int purpose, int as_ca)
{
    static const int wanted[] = { 0, OV_EXT_CLIENT, OV_EXT_SERVER | OV_EXT_SGC, OV_EXT_SERVER | OV_EXT_SGC, OV_EXT_MAIL, OV_EXT_MAIL },
        use[] = { 0, OV_USE_SIGN | OV_USE_AGREE, OV_USE_SIGN | OV_USE_KEY | OV_USE_AGREE, OV_USE_KEY,
                  OV_USE_SIGN | OV_USE_REPUDIATE, OV_USE_KEY, OV_USE_CRL };
    int ca = ov_is_ca (c, f);
    if (f->bad)
        return -1;
    if (purpose == OV_ANY)
        return 1;
    if (purpose <= OV_MAIL_ENCRYPT && f->has_purposes && !(f->purposes & wanted[purpose]))
        return 0;
    if (as_ca) {
        if (purpose <= OV_NS_SSL_SERVER)
            return ca == 5 ? !!(f->ns & OV_NS_SSL_CA) : !!ca;
        if (ca == 5 && purpose <= OV_MAIL_ENCRYPT)
            return f->ns & OV_NS_MAIL_CA ? ca : 0;
        return ca;
    }
    if (purpose <= OV_CRL_SIGN && f->has_usage && !(f->usage & use[purpose]))
        return 0;
    switch (purpose) {
    case OV_SSL_CLIENT:
        return !f->has_ns || f->ns & OV_NS_CLIENT;
    case OV_NS_SSL_SERVER:
    case OV_SSL_SERVER:
        return !f->has_ns || f->ns & OV_NS_SERVER;
    case OV_MAIL_SIGN:
    case OV_MAIL_ENCRYPT:
        return !f->has_ns || f->ns & OV_NS_MAIL ? 1 : f->ns & OV_NS_CLIENT ? 2 : 0;
    case OV_TIME:
        if (f->has_usage && (f->usage & ~(OV_USE_SIGN | OV_USE_REPUDIATE) || !(f->usage & (OV_USE_SIGN | OV_USE_REPUDIATE))))
            return 0;
        return f->has_purposes && f->purposes == OV_EXT_TIME && f->purposes_critical;
    case OV_CODE:
        return f->has_usage && f->usage & OV_USE_SIGN && !(f->usage & (OV_USE_CERT | OV_USE_CRL)) && f->has_purposes &&
               f->purposes & OV_EXT_CODE && !(f->purposes & (OV_EXT_ANY | OV_EXT_SERVER));
    default:
        return 1;
    }
}

/* ---- signatures ---- */

static const struct od_digest *
ov_digest_by_number (const char *number)
{
    static const struct { const char *number, *name; } digests[] = {
        { "1.3.14.3.2.26", "sha1" }, { "2.16.840.1.101.3.4.2.4", "sha224" }, { "2.16.840.1.101.3.4.2.1", "sha256" },
        { "2.16.840.1.101.3.4.2.2", "sha384" }, { "2.16.840.1.101.3.4.2.3", "sha512" }, { "2.16.840.1.101.3.4.2.5", "sha512-224" },
        { "2.16.840.1.101.3.4.2.6", "sha512-256" }, { "2.16.840.1.101.3.4.2.7", "sha3-224" }, { "2.16.840.1.101.3.4.2.8", "sha3-256" },
        { "2.16.840.1.101.3.4.2.9", "sha3-384" }, { "2.16.840.1.101.3.4.2.10", "sha3-512" } };
    for (int i = 0; i < 11; i++)
        if (!strcmp (digests[i].number, number))
            return od_find (digests[i].name);
    return NULL;
}

/* Is the signature of C, over its first part, one of KEY? */
static int
ov_signed_by (const struct ox_cert *c, struct ok_key *key)
{
    char number[300];
    struct ok_der parameters;
    struct ok_use use = { .padding = OP_PKCS1, .salt = OK_SALT_AUTO };
    const struct ov_algorithm *a = ov_algorithms;
    /* A certificate names its algorithm twice, and only one of them is signed.
       A request has no inner one. */
    if (c->inner.p && (c->inner.n != c->algorithm.n || memcmp (c->inner.p, c->algorithm.p, c->inner.n)))
        return 0;
    ox_algorithm (c->algorithm, number, sizeof number, &parameters);
    if (!strcmp (number, OX_OID_PSS)) {
        struct ox_pss p;
        if (key->type != OK_RSA || ox_pss_read (parameters, &p) < 0 || p.trailer != 1 || strcmp (p.mask_oid, "1.2.840.113549.1.1.8") ||
            !(use.digest = ov_digest_by_number (p.hash_oid)) || !(use.mask = ov_digest_by_number (p.mask_hash_oid)))
            return 0;
        use.padding = OP_PSS;
        use.salt = p.salt;
    } else {
        while (a->number && strcmp (a->number, number))
            a++;
        if (!a->number || a->type != key->type)
            return 0;
        use.digest = a->digest ? od_find (a->digest) : NULL;
    }
    if (!use.digest)
        return ok_verify (key, &use, c->tbs.p, c->tbs.n, c->signature.p, c->signature.n) == 1;
    uint8_t sum[64];
    ox_digest (use.digest->name, c->tbs, sum);
    return ok_verify (key, &use, sum, use.digest->size, c->signature.p, c->signature.n) == 1;
}

/* ---- name constraints ---- */

static int
ov_ends_with (struct ok_der text, struct ok_der end)
{
    return text.n >= end.n && ov_same (text.p + text.n - end.n, end.p, end.n);
}

/* 1 when NAME is below BASE, 0 when not, -1 when the form is wrong. */
static int
ov_below (int tag, struct ok_der name, struct ok_der base)
{
    const uint8_t *at;
    if (tag == 0x82)
        return !base.n || (ov_ends_with (name, base) && (name.n == base.n || *base.p == '.' || name.p[name.n - base.n - 1] == '.'));
    if (tag == 0x81) {
        const uint8_t *in_base = memchr (base.p, '@', base.n);
        if (!(at = memrchr (name.p, '@', name.n)))
            return -1;
        struct ok_der host = { at + 1, name.p + name.n - at - 1 };
        if (!in_base && base.n && *base.p == '.')
            return host.n > base.n && ov_ends_with (host, base);
        if (in_base && in_base != base.p) {
            size_t local = in_base - base.p;
            if (local != (size_t) (at - name.p) || memcmp (base.p, name.p, local))
                return 0;
        }
        if (in_base)
            base = (struct ok_der) { in_base + 1, base.p + base.n - in_base - 1 };
        return host.n == base.n && ov_same (host.p, base.p, base.n);
    }
    if (tag == 0x86) {
        if (!(at = memchr (name.p, ':', name.n)) || name.p + name.n - at < 3 || at[1] != '/' || at[2] != '/')
            return -1;
        struct ok_der host = { at + 3, 0 };
        size_t left = name.p + name.n - host.p, whole = 0;
        while (whole < left && !strchr ("/?#", host.p[whole]))
            whole++;
        if ((at = memrchr (host.p, '@', whole))) {      /* leave out the user */
            whole -= at + 1 - host.p;
            host.p = at + 1;
        }
        while (host.n < whole && host.p[host.n] != ':')
            host.n++;
        if (base.n && *base.p == '.')
            return host.n > base.n && ov_ends_with (host, base);
        return host.n == base.n && ov_same (host.p, base.p, base.n);
    }
    if (tag == 0x87) {
        if ((name.n != 4 && name.n != 16) || (base.n != 8 && base.n != 32))
            return -1;
        if (base.n != 2 * name.n)
            return 0;
        for (size_t i = 0; i < name.n; i++)
            if ((name.p[i] ^ base.p[i]) & base.p[name.n + i])
                return 0;
        return 1;
    }
    struct ok_der a, b;
    struct ok_buf x = { 0 }, y = { 0 };
    if (ok_take (&name, OK_SEQUENCE, &a) < 0 || ok_take (&base, OK_SEQUENCE, &b) < 0)
        return -1;
    ox_canon (a, &x);
    ox_canon (b, &y);
    int below = x.n >= y.n && (!y.n || !memcmp (x.p, y.p, y.n));
    ok_free (&x);
    ok_free (&y);
    return below;
}

/* Test one name against the constraints in VALUE. Returns an error number. */
static int
ov_constrain (int tag, struct ok_der name, struct ok_der value)
{
    struct ok_der list, tree, one, base;
    ok_take (&value, OK_SEQUENCE, &list);
    for (int kind = 0; kind < 2; kind++) {
        int asked = 0, found = 0;
        if (!list.n || list.p[0] != 0xa0 + kind)
            continue;
        ok_take (&list, 0xa0 + kind, &tree);
        while (tree.n) {
            ok_take (&tree, OK_SEQUENCE, &one);
            if (ok_next (&one, &base, NULL) != tag)
                continue;
            if (one.n)
                return 49;
            if (tag != 0x81 && tag != 0x82 && tag != 0x86 && tag != 0x87 && tag != 0xa4)
                return 51;
            int below = ov_below (tag, name, base);
            if (below < 0)
                return 53;
            asked = 1;
            found |= below;
        }
        if (kind ? found : asked && !found)
            return kind ? 48 : 47;
    }
    return 0;
}

static int
ov_check_constraints (const struct ox_cert *c, struct ok_der value, int leaf)
{
    int error = 0, hosts = 0;
    struct ok_der list = ov_names (c), body, all;
    if (c->subject.n)
        error = ov_constrain (0xa4, c->subject_all, value);
    struct ox_field *f;
    int n = ox_name_fields (c->subject, &f);
    for (int i = 0; i < n && !error; i++)
        if (OK_IS (f[i].oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01"))
            error = f[i].tag == OA_IA5 ? ov_constrain (0x81, f[i].body, value) : 53;
    while (list.n && !error) {
        int tag = ok_next (&list, &body, &all);
        hosts |= tag == 0x82;
        error = ov_constrain (tag, body, value);
    }
    /* A common name that looks like a host counts when there is no other. */
    for (int i = 0; i < n && !error && leaf && !hosts; i++) {
        if (!OK_IS (f[i].oid, "\x55\x04\x03") || (f[i].tag != OA_UTF8 && f[i].tag != OA_PRINTABLE && f[i].tag != OA_IA5 && f[i].tag != OA_T61))
            continue;
        struct ok_der name = f[i].body;
        int dots = 0, good = name.n > 0;
        for (size_t j = 0; j < name.n && good; j++) {
            int ch = name.p[j], edge = !j || j + 1 == name.n || name.p[j - 1] == '.' || name.p[j + 1] == '.';
            if (ch == '.') {
                dots++;
                good = j && j + 1 < name.n && name.p[j - 1] != '.';
            } else
                good = isalnum (ch) || ch == '_' || (ch == '-' && !edge);
        }
        if (good && dots)
            error = ov_constrain (0x82, name, value);
    }
    free (f);
    return error;
}

/* ---- chains ---- */

struct ov_store {
    struct ox_list certs;
    char *folders[16];
    int n_folders, no_file, no_folder, file_read;
};

struct ov_rules {
    long now;
    int partial, no_time, ignore_critical, check_top, crl, crl_all, purpose, depth, level;
    const char *host, *mail, *ip;
    unsigned long names;
};

enum { OV_MOST = 100 };

struct ov_chain { struct ox_cert *c[OV_MOST + 4]; struct ov_facts f[OV_MOST + 4]; int n, untrusted; int failed; struct ox_list found; };

static const char *
ov_error_text (int error)
{
    static const struct { int error; const char *text; } texts[] = {
        { 2, "unable to get issuer certificate" }, { 3, "unable to get certificate CRL" },
        { 6, "unable to decode issuer public key" }, { 7, "certificate signature failure" }, { 9, "certificate is not yet valid" },
        { 10, "certificate has expired" }, { 18, "self-signed certificate" }, { 19, "self-signed certificate in certificate chain" },
        { 20, "unable to get local issuer certificate" }, { 22, "certificate chain too long" },
        { 25, "path length constraint exceeded" }, { 26, "unsuitable certificate purpose" },
        { 32, "key usage does not include certificate signing" }, { 34, "unhandled critical extension" }, { 41, "invalid or inconsistent certificate extension" },
        { 47, "permitted subtree violation" }, { 48, "excluded subtree violation" }, { 49, "name constraints minimum and maximum not supported" },
        { 51, "unsupported name constraint type" }, { 53, "unsupported or invalid name syntax" }, { 62, "hostname mismatch" },
        { 63, "email address mismatch" }, { 64, "IP address mismatch" }, { 66, "EE certificate key too weak" }, { 67, "CA certificate key too weak" },
        { 68, "CA signature digest algorithm too weak" }, { 79, "invalid CA certificate" }, { 0, "unknown certificate verification error" }
    };
    int i = 0;
    while (texts[i].error && texts[i].error != error)
        i++;
    return texts[i].text;
}

/* Tell of an error. Returns whether the checks go on, as they do after some. */
static int
ov_error (struct ov_chain *chain, const struct ov_rules *r, int depth, int error)
{
    FILE *before = os_out;
    chain->failed = error;
    os_out = stderr;
    ox_show_name (chain->c[depth]->subject, r->names, 0);
    os_out = before;
    fprintf (stderr, "\nerror %d at %d depth lookup: %s\n", error, depth, ov_error_text (error));
    switch (error) {
    case 10: case 11: case 12: case 18: case 25: case 26: case 34: case 37: case 41: case 79:
        return 1;
    default:
        return 0;
    }
}

static long
ov_seconds (const struct ox_time *t)
{
    struct tm tm;
    ox_time_parse (t, &tm, NULL);
    return timegm (&tm);
}

static int
ov_in_time (const struct ox_cert *c, const struct ov_rules *r)
{
    return r->no_time ? 0 : ov_seconds (&c->from) > r->now ? 9 : ov_seconds (&c->until) < r->now ? 10 : 0;
}

/* The issuer of the last certificate in the chain among L. */
static struct ox_cert *
ov_find_in (const struct ov_chain *chain, const struct ox_list *l, const struct ov_rules *r)
{
    const struct ox_cert *c = chain->c[chain->n - 1];
    struct ox_cert *best = NULL;
    for (int i = 0; i < l->n; i++) {
        struct ox_cert *x = &l->c[i];
        struct ov_facts f;
        int used = 0;
        if (!ox_same_name (c->issuer, x->subject))
            continue;
        ov_look (x, &f);
        if (!ov_authority_fits (chain->c[chain->n - 1], &chain->f[chain->n - 1], x, &f))
            continue;
        for (int j = 0; j < chain->n; j++)
            used |= chain->c[j]->der.n == x->der.n && !memcmp (chain->c[j]->der.p, x->der.p, x->der.n);
        if (used)
            continue;
        if (!ov_in_time (x, r))
            return x;
        if (!best || ov_seconds (&x->until) > ov_seconds (&best->until))
            best = x;
    }
    return best;
}

/* Read the files for a name from the folders, and the file of the system. */
static void
ov_fetch (struct ov_store *s, struct ok_der name)
{
    char path[4200];
    unsigned long hash = ox_name_hash (name, name, 0);
    for (int i = 0; i < s->n_folders; i++)
        for (int n = 0; n < 100; n++) {
            snprintf (path, sizeof path, "%s/%08lx.%d", s->folders[i], hash, n);
            FILE *f = fopen (path, "rb");
            if (!f)
                break;
            ox_read_certs (f, OF_PEM, 1000, &s->certs);
            fclose (f);
        }
}

static struct ox_cert *
ov_find_trusted (struct ov_store *s, const struct ov_chain *chain, const struct ov_rules *r, struct ox_list *more)
{
    struct ox_cert *x = ov_find_in (chain, &s->certs, r);
    if (x)
        return x;
    /* What is read later goes to a list of its own, as the chain points into
       the first one. */
    struct ov_store extra = *s;
    memset (&extra.certs, 0, sizeof extra.certs);
    ov_fetch (&extra, chain->c[chain->n - 1]->issuer);
    if (!s->no_file && !(x = ov_find_in (chain, &extra.certs, r))) {
        const char *name = getenv ("SSL_CERT_FILE");
        FILE *f = fopen (name ? name : "/usr/lib/ssl/cert.pem", "rb");
        if (f) {
            ox_read_certs (f, OF_PEM, 100000, &extra.certs);
            fclose (f);
        }
    }
    x = ov_find_in (chain, &extra.certs, r);
    if (x) {
        /* Keep a copy of the one that is wanted. */
        struct ox_cert copy;
        if (!ox_cert_parse (&copy, x->der.p, x->der.n, 0)) {
            more->c[more->n] = copy;
            x = &more->c[more->n++];
        }
    }
    ox_list_free (&extra.certs);
    return x;
}

static int
ov_is_trusted (struct ov_store *s, const struct ox_cert *c)
{
    for (int i = 0; i < s->certs.n; i++)
        if (s->certs.c[i].der.n == c->der.n && !memcmp (s->certs.c[i].der.p, c->der.p, c->der.n))
            return 1;
    struct ov_store extra = *s;
    int found = 0;
    memset (&extra.certs, 0, sizeof extra.certs);
    ov_fetch (&extra, c->subject);
    if (!s->no_file) {
        const char *name = getenv ("SSL_CERT_FILE");
        FILE *f = fopen (name ? name : "/usr/lib/ssl/cert.pem", "rb");
        if (f) {
            ox_read_certs (f, OF_PEM, 100000, &extra.certs);
            fclose (f);
        }
    }
    for (int i = 0; i < extra.certs.n && !found; i++)
        found = extra.certs.c[i].der.n == c->der.n && !memcmp (extra.certs.c[i].der.p, c->der.p, c->der.n);
    ox_list_free (&extra.certs);
    return found;
}

static void
ov_append (struct ov_chain *chain, struct ox_cert *c)
{
    chain->c[chain->n] = c;
    ov_look (c, &chain->f[chain->n++]);
}

/* Find the way from the first certificate to a certificate that is trusted. */
static int
ov_build (struct ov_chain *chain, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r)
{
    int trusted = 0;                    /* the last one comes from the store */
    chain->untrusted = 1;
    while (1) {
        int last = chain->n - 1;
        int top = ov_self_signed (chain->c[last], &chain->f[last]);
        if (!trusted && (top || r->partial) && ov_is_trusted (s, chain->c[last])) {
            trusted = 1;
            chain->untrusted--;
        }
        if (trusted && (top || r->partial))
            return 1;
        if (top)
            return ov_error (chain, r, last, last ? 19 : 18);
        if (chain->n > r->depth + 2)
            return ov_error (chain, r, r->depth + 1, 22);
        struct ox_cert *x = ov_find_trusted (s, chain, r, &chain->found);
        if (x) {
            trusted = 1;
            ov_append (chain, x);
            if (chain->n > r->depth + 2)
                return ov_error (chain, r, r->depth + 1, 22);
            continue;
        }
        if (!trusted && (x = ov_find_in (chain, between, r))) {
            ov_append (chain, x);
            chain->untrusted++;
            continue;
        }
        return ov_error (chain, r, last, trusted ? 2 : 20);
    }
}

/* How strong a key is, in bits. */
static int
ov_key_strength (const struct ox_cert *c)
{
    if (!c->has_key)
        return 0;
    if (c->key.type == OK_EC)
        return c->key.curve->bits >= 512 ? 256 : c->key.curve->bits / 2;
    if (c->key.type != OK_RSA)
        return 128;
    size_t bits = mbedtls_mpi_bitlen (&c->key.rsa[OK_N]);
    return bits >= 15360 ? 256 : bits >= 7680 ? 192 : bits >= 3072 ? 128 : bits >= 2048 ? 112 : bits >= 1024 ? 80 : 0;
}

static int
ov_signature_strength (const struct ox_cert *c)
{
    char number[300];
    struct ok_der parameters;
    struct ox_pss p;
    const struct od_digest *d = NULL;
    ox_algorithm (c->algorithm, number, sizeof number, &parameters);
    if (!strcmp (number, "1.3.101.112"))
        return 128;
    if (!strcmp (number, OX_OID_PSS))
        d = ox_pss_read (parameters, &p) < 0 ? NULL : ov_digest_by_number (p.hash_oid);
    for (const struct ov_algorithm *a = ov_algorithms; a->number && !d; a++)
        if (!strcmp (a->number, number))
            d = od_find (a->digest);
    return !d ? 0 : d->size == 16 ? 39 : d->size == 20 ? 63 : d->size * 4;
}

/* Verify C. Returns 0 when it is good. */
static int
ov_verify (struct ov_chain *chain, struct ox_cert *c, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r)
{
    static const int levels[] = { 0, 80, 112, 128, 192, 256 };
    int error, pathlen = 0;
    int least = r->level > 0 ? levels[r->level > 5 ? 5 : r->level] : 0;
    ov_append (chain, c);
    if (ov_key_strength (c) < least && !ov_error (chain, r, 0, 66))
        return chain->failed;
    if (!ov_build (chain, s, between, r))
        return chain->failed;
    for (int i = 0; i < chain->n; i++) {
        const struct ov_facts *f = &chain->f[i];
        if (!r->ignore_critical && f->critical && !ov_error (chain, r, i, 34))
            return chain->failed;
        if (f->bad && !ov_error (chain, r, i, 41))
            return chain->failed;
        if (i && !ov_is_ca (chain->c[i], f) && !ov_error (chain, r, i, 79))
            return chain->failed;
        if (r->purpose && ov_check_purpose (chain->c[i], f, r->purpose, i > 0) <= 0 && !ov_error (chain, r, i, 26))
            return chain->failed;
        if (i > 1 && f->length >= 0 && pathlen > f->length && !ov_error (chain, r, i, 25))
            return chain->failed;
        if (i && !f->self_issued)
            pathlen++;
        else if (!i)
            pathlen = 0;
    }
    if (least) {
        for (int i = 0; i < chain->n; i++) {
            if (i && ov_key_strength (chain->c[i]) < least && !ov_error (chain, r, i, 67))
                return chain->failed;
            if (i + 1 < chain->n && ov_signature_strength (chain->c[i]) < least && !ov_error (chain, r, i, 68))
                return chain->failed;
        }
    }
    if ((r->host && !ov_is_for (c, 'h', r->host) && !ov_error (chain, r, 0, 62)) ||
        (r->mail && !ov_is_for (c, 'm', r->mail) && !ov_error (chain, r, 0, 63)) ||
        (r->ip && !ov_is_for (c, 'i', r->ip) && !ov_error (chain, r, 0, 64)))
        return chain->failed;
    if (r->crl && !ov_error (chain, r, 0, 3))
        return chain->failed;
    for (int i = chain->n - 1; i >= 0; i--) {
        int top = i == chain->n - 1, from = top ? i : i + 1;
        if (!top || (r->check_top && ov_self_signed (chain->c[i], &chain->f[i]))) {
            const struct ov_facts *f = &chain->f[from];
            if (!top && f->has_usage && !(f->usage & OV_USE_CERT) && !ov_error (chain, r, from, 32))
                return chain->failed;
            if (!chain->c[from]->has_key) {
                if (!ov_error (chain, r, from, 6))
                    return chain->failed;
            } else if (!ov_signed_by (chain->c[i], &chain->c[from]->key) && !ov_error (chain, r, i, 7))
                return chain->failed;
        }
        if ((error = ov_in_time (chain->c[i], r)) && !ov_error (chain, r, i, error))
            return chain->failed;
    }
    for (int i = chain->n - 1; i >= 0; i--) {
        if (i && chain->f[i].self_issued)
            continue;
        for (int j = chain->n - 1; j > i; j--) {
            const struct ox_ext *e = ox_find_ext (chain->c[j], "2.5.29.30");
            if (e && !chain->f[j].bad && (error = ov_check_constraints (chain->c[i], e->value, !i)) && !ov_error (chain, r, i, error))
                return chain->failed;
        }
    }
    return chain->failed;
}

/* ---- verify ---- */

enum { OV_VERBOSE = 10, OV_NAMEOPT, OV_TRUSTED, OV_CAFILE, OV_CAPATH, OV_CASTORE, OV_NO_CAFILE, OV_NO_CAPATH, OV_NO_CASTORE, OV_UNTRUSTED,
       OV_CHAIN, OV_PURPOSE, OV_VERIFY_NAME, OV_DEPTH, OV_LEVEL, OV_ATTIME, OV_HOST, OV_MAIL, OV_IP, OV_IGNORE_CRITICAL, OV_CRL_CHECK,
       OV_CRL_ALL, OV_CHECK_TOP, OV_PARTIAL, OV_NO_TIME, OV_NOTHING, OV_NOTHING_VALUE, OV_REFUSED, OV_REFUSED_VALUE };

static const struct os_option ov_options[] = {
    { "verbose", OV_VERBOSE, 0, "Tell more" },
    { "CAfile", OV_CAFILE, 's', "Trust the certificates in this file" },
    { "CApath", OV_CAPATH, 's', "Trust the certificates in this folder, named by hash" },
    { "CAstore", OV_CASTORE, 's', "Trust the certificates in this file or folder" },
    { "no-CAfile", OV_NO_CAFILE, 0, "Leave out the file of the system" },
    { "no-CApath", OV_NO_CAPATH, 0, "Leave out the folder of the system" },
    { "no-CAstore", OV_NO_CASTORE, 0, NULL },
    { "trusted", OV_TRUSTED, 's', "Trust only the certificates in this file; may be given again" },
    { "untrusted", OV_UNTRUSTED, 's', "Certificates that may be part of a chain; may be given again" },
    { "partial_chain", OV_PARTIAL, 0, "A chain may end at any trusted certificate" },
    { "show_chain", OV_CHAIN, 0, "Show the chain" },
    { "purpose", OV_PURPOSE, 's', "Check for this use: sslserver, sslclient, codesign, ..." },
    { "verify_name", OV_VERIFY_NAME, 's', "Take the checks for ssl_server, ssl_client, smime_sign or code_sign" },
    { "verify_depth", OV_DEPTH, 'i', "At most so many certificates between" },
    { "auth_level", OV_LEVEL, 'i', "How strong keys and digests have to be, 0 to 5" },
    { "attime", OV_ATTIME, 'i', "Check for this time, in seconds since 1970" },
    { "no_check_time", OV_NO_TIME, 0, "Take certificates out of their time" },
    { "verify_hostname", OV_HOST, 's', "The certificate has to be for this host" },
    { "verify_email", OV_MAIL, 's', "The certificate has to be for this mail address" },
    { "verify_ip", OV_IP, 's', "The certificate has to be for this IP address" },
    { "ignore_critical", OV_IGNORE_CRITICAL, 0, "Take critical extensions that are not known" },
    { "check_ss_sig", OV_CHECK_TOP, 0, "Check the signature of a certificate that signed itself" },
    { "crl_check", OV_CRL_CHECK, 0, NULL }, { "crl_check_all", OV_CRL_ALL, 0, NULL },
    { "nameopt", OV_NAMEOPT, 's', "How to show names" },
    { "issuer_checks", OV_NOTHING, 0, NULL }, { "trusted_first", OV_NOTHING, 0, NULL }, { "no_alt_chains", OV_NOTHING, 0, NULL },
    { "allow_proxy_certs", OV_REFUSED, 0, NULL }, { "x509_strict", OV_REFUSED, 0, NULL }, { "policy_check", OV_REFUSED, 0, NULL },
    { "explicit_policy", OV_REFUSED, 0, NULL }, { "inhibit_any", OV_REFUSED, 0, NULL }, { "inhibit_map", OV_REFUSED, 0, NULL },
    { "policy_print", OV_NOTHING, 0, NULL }, { "policy", OV_NOTHING_VALUE, 's', NULL }, { "extended_crl", OV_REFUSED, 0, NULL },
    { "use_deltas", OV_REFUSED, 0, NULL }, { "suiteB_128_only", OV_REFUSED, 0, NULL }, { "suiteB_128", OV_REFUSED, 0, NULL },
    { "suiteB_192", OV_REFUSED, 0, NULL }, { "CRLfile", OV_REFUSED_VALUE, 's', NULL }, { "crl_download", OV_REFUSED, 0, NULL },
    { "vfyopt", OV_REFUSED_VALUE, 's', NULL }, { "engine", OV_NOTHING_VALUE, 's', NULL }, { "provider", OV_NOTHING_VALUE, 's', NULL },
    { "provider-path", OV_NOTHING_VALUE, 's', NULL }, { "propquery", OV_NOTHING_VALUE, 's', NULL }, { "provparam", OV_NOTHING_VALUE, 's', NULL },
    { NULL, 0, 0, NULL }
};

/* Add the parts of a list with colons to the folders. */
static void
ov_add_folders (struct ov_store *s, const char *list)
{
    while (*list) {
        size_t n = strcspn (list, ":");
        if (n && s->n_folders < 16)
            s->folders[s->n_folders++] = strndup (list, n);
        list += n + (list[n] == ':');
    }
}

static void
ov_store_free (struct ov_store *s)
{
    ox_list_free (&s->certs);
    for (int i = 0; i < s->n_folders; i++)
        free (s->folders[i]);
    memset (s, 0, sizeof *s);
}

/* What is trusted: a file, a folder, and the places of the system. */
static int
ov_store_open (struct ov_store *s, const char *file, const char *folder, const char *store)
{
    struct stat st;
    if (file) {
        FILE *f = fopen (file, "rb");
        int n = f ? ox_read_certs (f, OF_PEM, 100000, &s->certs) : -1;
        if (f)
            fclose (f);
        if (n <= 0) {
            fprintf (stderr, "Error loading file %s\n", file);
            return -1;
        }
        s->no_file = 1;
    }
    if (folder) {
        ov_add_folders (s, folder);
        s->no_folder = 1;
    }
    if (store) {
        FILE *f = NULL;
        if (!strncmp (store, "file:", 5))
            store += 5;
        if (!stat (store, &st) && S_ISDIR (st.st_mode))
            ov_add_folders (s, store);
        else if (!(f = fopen (store, "rb"))) {
            fprintf (stderr, "Error loading store URI %s\n", store);
            return -1;
        } else {
            ox_read_certs (f, OF_ANY, 100000, &s->certs);
            fclose (f);
        }
    }
    if (!s->no_folder) {
        const char *folders = getenv ("SSL_CERT_DIR");
        ov_add_folders (s, folders ? folders : "/usr/lib/ssl/certs");
    }
    return 0;
}

/* Check one file and tell the result. */
static int
ov_verify_file (const char *name, struct ov_store *s, const struct ox_list *between, const struct ov_rules *r, int show)
{
    struct ox_list one = { 0 };
    const char *shown = name ? name : "stdin";
    if (ox_load (name, OF_ANY, 1, "certificate file", &one) < 0)
        return -1;
    struct ov_chain *chain = xmalloc (sizeof *chain);
    memset (chain, 0, sizeof *chain);
    chain->found.c = xmalloc ((OV_MOST + 4) * sizeof *chain->found.c);
    int error = ov_verify (chain, one.c, s, between, r);
    if (error)
        fprintf (stderr, "error %s: verification failed\n", shown);
    else {
        fprintf (os_out, "%s: OK\n", shown);
        if (show)
            fputs ("Chain:\n", os_out);
        for (int i = 0; show && i < chain->n; i++) {
            fprintf (os_out, "depth=%d: ", i);
            ox_show_name (chain->c[i]->subject, r->names, 0);
            fputs (i < chain->untrusted ? " (untrusted)\n" : "\n", os_out);
        }
    }
    ox_list_free (&chain->found);
    free (chain);
    ox_list_free (&one);
    return error ? -1 : 0;
}

static int
os_verify (void)
{
    struct ov_store store = { 0 };
    struct ox_list between = { 0 };
    struct ov_rules r = { .now = time (NULL), .depth = OV_MOST, .names = OX_DEFAULT };
    const char *file = NULL, *folder = NULL, *uri = NULL;
    int option, trusted = 0, show = 0, status = 1;
    os_out = stdout;
    while ((option = os_next (ov_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: goto out;
        case OS_HELP: status = os_help (ov_options, "[cert...]", "Check certificates up to one that is trusted."); goto out;
        case OV_CAFILE: file = os_opt.arg; break;
        case OV_CAPATH: {
            struct stat st;
            if (stat (os_opt.arg, &st) || !S_ISDIR (st.st_mode)) {
                fprintf (stderr, "%s: Not a directory: %s\n", os_prog, os_opt.arg);
                os_usage ();
                goto out;
            }
            folder = os_opt.arg;
            break;
        }
        case OV_CASTORE: uri = os_opt.arg; break;
        case OV_NO_CAFILE: store.no_file = 1; break;
        case OV_NO_CAPATH: store.no_folder = 1; break;
        case OV_TRUSTED:
            trusted = store.no_file = store.no_folder = 1;
            if (ox_load (os_opt.arg, OF_ANY, 100000, "trusted certificates", &store.certs) < 0)
                goto out;
            break;
        case OV_UNTRUSTED:
            if (ox_load (os_opt.arg, OF_ANY, 100000, "untrusted certificates", &between) < 0)
                goto out;
            break;
        case OV_PARTIAL: r.partial = 1; break;
        case OV_CHAIN: show = 1; break;
        case OV_PURPOSE:
        case OV_VERIFY_NAME: {
            static const struct { const char *name; int purpose; } sets[] = {
                { "default", 0 }, { "pkcs7", OV_MAIL_SIGN }, { "smime_sign", OV_MAIL_SIGN }, { "ssl_client", OV_SSL_CLIENT },
                { "ssl_server", OV_SSL_SERVER }, { "code_sign", OV_CODE } };
            int found = -1;
            for (int i = 1; option == OV_PURPOSE && i <= OV_CODE; i++)
                if (!strcmp (ov_purposes[i].name, os_opt.arg))
                    found = i;
            for (int i = 0; option == OV_VERIFY_NAME && i < 6; i++)
                if (!strcmp (sets[i].name, os_opt.arg))
                    found = sets[i].purpose;
            if (found < 0) {
                fprintf (stderr, "%s: Invalid %s %s\n", os_prog, option == OV_PURPOSE ? "purpose" : "verify name", os_opt.arg);
                goto out;
            }
            r.purpose = found;
            break;
        }
        case OV_DEPTH: r.depth = os_opt.number > OV_MOST || os_opt.number < 0 ? OV_MOST : os_opt.number; break;
        case OV_LEVEL: r.level = os_opt.number > 5 ? 5 : os_opt.number; break;
        case OV_ATTIME: r.now = os_opt.number; break;
        case OV_NO_TIME: r.no_time = 1; break;
        case OV_HOST: r.host = os_opt.arg; break;
        case OV_MAIL: r.mail = os_opt.arg; break;
        case OV_IP: {
            uint8_t ip[16];
            if (!ov_ip (os_opt.arg, ip)) {
                fprintf (stderr, "%s:error: \"%s\" is no IP address\n", os_prog, os_opt.arg);
                goto out;
            }
            r.ip = os_opt.arg;
            break;
        }
        case OV_IGNORE_CRITICAL: r.ignore_critical = 1; break;
        case OV_CHECK_TOP: r.check_top = 1; break;
        case OV_CRL_ALL:
        case OV_CRL_CHECK: r.crl = 1; break;
        case OV_NAMEOPT:
            if (ox_name_flags (os_opt.arg, &r.names) < 0)
                goto out;
            break;
        case OV_REFUSED:
        case OV_REFUSED_VALUE:
            fprintf (stderr, "%s: %s is not supported\n", os_prog, os_opt.argv[os_opt.at - 1 - (option == OV_REFUSED_VALUE)]);
            goto out;
        default: break;
        }
    if (trusted && (file || folder || uri)) {
        fprintf (stderr, "%s: Cannot use -trusted with -CAfile, -CApath or -CAstore\n", os_prog);
        goto out;
    }
    if (!trusted && ov_store_open (&store, file, folder, uri) < 0)
        goto out;
    status = 0;
    if (os_opt.at >= os_opt.argc)
        status = ov_verify_file (NULL, &store, &between, &r, show) < 0 ? 2 : 0;
    for (; os_opt.at < os_opt.argc; os_opt.at++)
        if (ov_verify_file (os_opt.argv[os_opt.at], &store, &between, &r, show) < 0)
            status = 2;
out:
    ov_store_free (&store);
    ox_list_free (&between);
    return status;
}

/* ---- x509 ---- */

enum { OZ_IN = 10, OZ_INFORM, OZ_OUT, OZ_OUTFORM, OZ_NOOUT, OZ_NOCERT, OZ_PASSIN, OZ_NAMEOPT, OZ_CERTOPT, OZ_DATEOPT, OZ_CHECKEND, OZ_CHECKHOST,
       OZ_CHECKEMAIL, OZ_CHECKIP, OZ_NOTHING, OZ_NOTHING_VALUE, OZ_REFUSED, OZ_REFUSED_VALUE,
       /* What follows is shown in the order of the options. */
       OZ_TEXT, OZ_SUBJECT, OZ_ISSUER, OZ_SERIAL, OZ_NEXT_SERIAL, OZ_START, OZ_END, OZ_DATES, OZ_FINGERPRINT, OZ_PUBKEY, OZ_MODULUS, OZ_EMAIL,
       OZ_HASH, OZ_HASH_OLD, OZ_ISSUER_HASH, OZ_ISSUER_HASH_OLD, OZ_OCSPID, OZ_OCSP_URI, OZ_ALIAS, OZ_PURPOSE, OZ_EXT };

static const struct os_option oz_options[] = {
    { "in", OZ_IN, 's', "Read the certificate from this file" },
    { "inform", OZ_INFORM, 'f', "Form of the input, PEM or DER; both are tried" },
    { "passin", OZ_PASSIN, 's', "Where the password of a key comes from" },
    { "out", OZ_OUT, 's', "Write to this file" },
    { "outform", OZ_OUTFORM, 'f', "Form of the output, PEM or DER" },
    { "noout", OZ_NOOUT, 0, "Leave out the certificate itself" }, { "nocert", OZ_NOCERT, 0, NULL },
    { "text", OZ_TEXT, 0, "Show all as text" },
    { "certopt", OZ_CERTOPT, 's', "What to leave out of the text" },
    { "nameopt", OZ_NAMEOPT, 's', "How to show names" },
    { "dateopt", OZ_DATEOPT, 's', "How to show dates: rfc_822 or iso_8601" },
    { "subject", OZ_SUBJECT, 0, "Show whom it is for" },
    { "issuer", OZ_ISSUER, 0, "Show who signed it" },
    { "serial", OZ_SERIAL, 0, "Show the serial number" }, { "next_serial", OZ_NEXT_SERIAL, 0, "Show the number after it" },
    { "startdate", OZ_START, 0, "Show the first date" }, { "enddate", OZ_END, 0, "Show the last date" },
    { "dates", OZ_DATES, 0, "Show both dates" },
    { "fingerprint", OZ_FINGERPRINT, 0, "Show a digest of the certificate" },
    { "pubkey", OZ_PUBKEY, 0, "Show the public key as PEM" }, { "modulus", OZ_MODULUS, 0, "Show the modulus of an RSA key" },
    { "email", OZ_EMAIL, 0, "Show the mail addresses" },
    { "hash", OZ_HASH, 0, "Show the hash of the subject" }, { "subject_hash", OZ_HASH, 0, "The same" },
    { "subject_hash_old", OZ_HASH_OLD, 0, "The same as OpenSSL before 1.0 made it" },
    { "issuer_hash", OZ_ISSUER_HASH, 0, "Show the hash of the issuer" }, { "issuer_hash_old", OZ_ISSUER_HASH_OLD, 0, "The old form of that" },
    { "ext", OZ_EXT, 's', "Show these extensions, divided by commas" },
    { "ocspid", OZ_OCSPID, 0, "Show the hashes that OCSP uses" }, { "ocsp_uri", OZ_OCSP_URI, 0, "Show where to ask with OCSP" },
    { "purpose", OZ_PURPOSE, 0, "Show what it may be used for" }, { "alias", OZ_ALIAS, 0, NULL },
    { "checkend", OZ_CHECKEND, 's', "Fail when it ends within so many seconds" },
    { "checkhost", OZ_CHECKHOST, 's', "Tell whether it is for this host" },
    { "checkemail", OZ_CHECKEMAIL, 's', "Tell whether it is for this mail address" },
    { "checkip", OZ_CHECKIP, 's', "Tell whether it is for this IP address" },
    { "engine", OZ_NOTHING_VALUE, 's', NULL }, { "provider", OZ_NOTHING_VALUE, 's', NULL }, { "provider-path", OZ_NOTHING_VALUE, 's', NULL },
    { "propquery", OZ_NOTHING_VALUE, 's', NULL }, { "provparam", OZ_NOTHING_VALUE, 's', NULL },
    { "trustout", OZ_REFUSED, 0, NULL }, { "setalias", OZ_REFUSED_VALUE, 's', NULL }, { "clrtrust", OZ_REFUSED, 0, NULL },
    { "clrreject", OZ_REFUSED, 0, NULL }, { "addtrust", OZ_REFUSED_VALUE, 's', NULL }, { "addreject", OZ_REFUSED_VALUE, 's', NULL },
    { NULL, 0, 0, NULL }
};

/* The digest or cipher word that os_next did not know. */
static int
ov_digest_option (const struct od_digest **digest, const char **name)
{
    const struct od_digest *d = od_find (os_opt.other);
    if (*name)
        fprintf (stderr, "%s: Multiple digest or unknown options: -%s and -%s\n", os_prog, *name, os_opt.other);
    else if (!d || (!d->size && d->kind != OD_SHAKE) || d->kind == OD_NONE)
        fprintf (stderr, "%s: Unknown option or message digest: %s\n", os_prog, os_opt.other);
    else {
        *digest = d;
        *name = os_opt.other;
        return 0;
    }
    os_usage ();
    return -1;
}

static void
oz_show_modulus (const struct ok_key *k, const char *other)
{
    fputs ("Modulus=", os_out);
    if (k->type == OK_RSA)
        os_number_print (&k->rsa[OK_N], 16, os_out);
    else
        fputs (other, os_out);
    fputc ('\n', os_out);
}

static void
oz_show_pubkey (const struct ox_cert *c)
{
    struct ok_buf b = { 0 };
    ok_put (&b, c->spki.p, c->spki.n);
    ok_write_pem ("PUBLIC KEY", NULL, &b);
    ok_free (&b);
}

static void
oz_show_name (const char *title, struct ok_der name, unsigned long flags)
{
    fprintf (os_out, "%s=%s", title, (flags & OX_SEP) == OX_LINES ? "\n" : "");
    ox_show_name (name, flags, 4);
    fputc ('\n', os_out);
}

static void
oz_show_mails (const struct ox_cert *c)
{
    struct ox_field *f;
    struct ok_der list = ov_names (c), body, seen[64];
    int n = ox_name_fields (c->subject, &f), n_seen = 0;
    for (int i = 0; i < n && n_seen < 64; i++)
        if (OK_IS (f[i].oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01") && f[i].tag == OA_IA5)
            seen[n_seen++] = f[i].body;
    while (list.n && n_seen < 64)
        if (ok_next (&list, &body, NULL) == 0x81)
            seen[n_seen++] = body;
    for (int i = 0; i < n_seen; i++) {
        int again = !seen[i].n || memchr (seen[i].p, 0, seen[i].n);
        for (int j = 0; j < i; j++)
            again |= seen[j].n == seen[i].n && !memcmp (seen[j].p, seen[i].p, seen[i].n);
        if (!again)
            fprintf (os_out, "%.*s\n", (int) seen[i].n, seen[i].p);
    }
    free (f);
}

static void
oz_show_ocsp (const struct ox_cert *c)
{
    const struct ox_ext *e = ox_find_ext (c, "1.3.6.1.5.5.7.1.1");
    struct ok_der list, one, oid, body, in;
    if (!e || ox_do_access (e->value, 0, 0) < 0)
        return;
    in = e->value;
    ok_take (&in, OK_SEQUENCE, &list);
    while (!ok_take (&list, OK_SEQUENCE, &one)) {
        ok_take (&one, OK_OID, &oid);
        if (OK_IS (oid, "\x2b\x06\x01\x05\x05\x07\x30\x01") && ok_next (&one, &body, NULL) == 0x86)
            fprintf (os_out, "%.*s\n", (int) body.n, body.p);
    }
}

static void
oz_show_ids (const struct ox_cert *c)
{
    uint8_t sum[20];
    struct ok_der spki = c->spki, body, x, bits;
    ox_digest ("sha1", c->subject_all, sum);
    fputs ("        Subject OCSP hash: ", os_out);
    oa_show_hex (sum, 20);
    ok_next (&spki, &body, NULL);
    ok_next (&body, &x, NULL);
    ok_take (&body, OK_BITS, &bits);
    ox_digest ("sha1", (struct ok_der) { bits.p + 1, bits.n - 1 }, sum);
    fputs ("\n        Public key OCSP hash: ", os_out);
    oa_show_hex (sum, 20);
    fputc ('\n', os_out);
}

/* The extensions that LIST names. */
static void
oz_show_some (const struct ox_cert *c, const char *list, unsigned long flags)
{
    int shown = 0;
    for (int i = 0; i < c->n_ext; i++)
        for (const char *p = list; *p;) {
            size_t n = strcspn (p, ",");
            char name[200];
            snprintf (name, sizeof name, "%.*s", (int) (n < 199 ? n : 199), p);
            const struct on_name *o = oa_find_name (name);
            if (o && !strcmp (o->brief, name) && !strcmp (o->oid, c->ext[i].number)) {
                ox_show_ext (&c->ext[i], 0, (flags & OX_ODD) >> OX_ODD_SHIFT);
                shown = 1;
                break;
            }
            p += n + (p[n] == ',');
        }
    if (!shown)
        fputs ("No extensions in certificate\n", stderr);
}

static void
oz_show_purposes (const struct ox_cert *c)
{
    struct ov_facts f;
    ov_look (c, &f);
    fputs ("Certificate purposes:\n", os_out);
    for (int i = 1; i <= OV_CODE; i++)
        for (int ca = 0; ca < 2; ca++) {
            int yes = ov_check_purpose (c, &f, i, ca);
            fprintf (os_out, "%s%s : ", ov_purposes[i].shown, ca ? " CA" : "");
            if (yes == 0 || yes == 1)
                fputs (yes ? "Yes\n" : "No\n", os_out);
            else
                fprintf (os_out, "Yes (WARNING code=%d)\n", yes);
        }
}

/* The serial number, or the one after it. */
static void
oz_show_serial (struct ok_der serial, int more)
{
    mbedtls_mpi x;
    struct ok_buf b = { 0 };
    int minus = serial.p[0] >> 7;
    ok_put (&b, serial.p, serial.n);
    for (size_t i = b.n, carry = 1; minus && i-- > 0; carry >>= 8)
        b.p[i] = carry += (uint8_t) ~b.p[i];
    mbedtls_mpi_init (&x);
    if (!mbedtls_mpi_read_binary (&x, b.p, b.n) && !mbedtls_mpi_mul_int (&x, &x, 1)) {
        if (minus)
            x.s = -1;
        if (!mbedtls_mpi_add_int (&x, &x, more)) {
            size_t n = (mbedtls_mpi_bitlen (&x) + 7) / 8;
            n += !n;
            ok_free (&b);
            ok_room (&b, n);
            if (x.s < 0)
                fputc ('-', os_out);
            x.s = 1;
            if (!mbedtls_mpi_write_binary (&x, b.p, n))
                oa_show_hex (b.p, n);
        }
    }
    fputc ('\n', os_out);
    mbedtls_mpi_free (&x);
    ok_free (&b);
}

struct oz_view { unsigned long names, parts; int iso; const struct od_digest *digest; const char *digest_name; };

static void
oz_show (const struct ox_cert *c, int what, const char *argument, const struct oz_view *v)
{
    switch (what) {
    case OZ_TEXT: ox_show_cert (c, v->names, v->parts); break;
    case OZ_SUBJECT: oz_show_name ("subject", c->subject, v->names); break;
    case OZ_ISSUER: oz_show_name ("issuer", c->issuer, v->names); break;
    case OZ_SERIAL: fputs ("serial=", os_out); oz_show_serial (c->serial, 0); break;
    case OZ_NEXT_SERIAL: oz_show_serial (c->serial, 1); break;
    case OZ_START:
    case OZ_END:
    case OZ_DATES:
        if (what != OZ_END) {
            fputs ("notBefore=", os_out);
            ox_show_time (&c->from, v->iso);
            fputc ('\n', os_out);
        }
        if (what != OZ_START) {
            fputs ("notAfter=", os_out);
            ox_show_time (&c->until, v->iso);
            fputc ('\n', os_out);
        }
        break;
    case OZ_FINGERPRINT: {
        const struct od_digest *d = v->digest ? v->digest : od_find ("sha1");
        uint8_t sum[64];
        size_t n = d->size ? d->size : d->block == 168 ? 16 : 32;
        struct od_ctx ctx;
        od_init (&ctx, d);
        od_update (&ctx, c->der.p, c->der.n);
        od_final (&ctx, sum, n);
        fprintf (os_out, "%s Fingerprint=", v->digest ? v->digest_name : "SHA1");
        ox_hex_list (sum, n, "%02X");
        fputc ('\n', os_out);
        break;
    }
    case OZ_PUBKEY: oz_show_pubkey (c); break;
    case OZ_MODULUS: oz_show_modulus (&c->key, "No modulus for this public key type"); break;
    case OZ_EMAIL: oz_show_mails (c); break;
    case OZ_HASH: fprintf (os_out, "%08lx\n", ox_name_hash (c->subject, c->subject_all, 0)); break;
    case OZ_HASH_OLD: fprintf (os_out, "%08lx\n", ox_name_hash (c->subject, c->subject_all, 1)); break;
    case OZ_ISSUER_HASH: fprintf (os_out, "%08lx\n", ox_name_hash (c->issuer, c->issuer_all, 0)); break;
    case OZ_ISSUER_HASH_OLD: fprintf (os_out, "%08lx\n", ox_name_hash (c->issuer, c->issuer_all, 1)); break;
    case OZ_OCSPID: oz_show_ids (c); break;
    case OZ_OCSP_URI: oz_show_ocsp (c); break;
    case OZ_ALIAS: fputs ("<No Alias>\n", os_out); break;
    case OZ_PURPOSE: oz_show_purposes (c); break;
    case OZ_EXT: oz_show_some (c, argument, v->parts); break;
    default: break;
    }
}

static int
os_x509 (void)
{
    struct { int what; const char *argument; } shown[64];
    struct oz_view view = { .names = OX_DEFAULT };
    struct ox_list one = { 0 };
    const char *in = NULL, *out = NULL, *host = NULL, *mail = NULL, *ip = NULL;
    int option, in_form = OF_ANY, out_form = OF_PEM, noout = 0, n_shown = 0, check_end = 0, status = 1;
    long end = 0;
    while ((option = os_next (oz_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (oz_options, "", "Show or convert a certificate. -DIGEST is for the fingerprint, as -sha256.");
        case OS_OTHER:
            if (ov_digest_option (&view.digest, &view.digest_name) < 0)
                return 1;
            break;
        case OZ_IN: in = os_opt.arg; break;
        case OZ_INFORM: in_form = os_opt.number; break;
        case OZ_OUT: out = os_opt.arg; break;
        case OZ_OUTFORM: out_form = os_opt.number; break;
        case OZ_NOCERT:
        case OZ_NOOUT: noout = 1; break;
        case OZ_NAMEOPT:
            if (ox_name_flags (os_opt.arg, &view.names) < 0)
                return os_usage ();
            break;
        case OZ_CERTOPT:
            if (ox_cert_flags (os_opt.arg, &view.parts) < 0)
                return os_usage ();
            break;
        case OZ_DATEOPT:
            view.iso = !strcmp (os_opt.arg, "iso_8601");
            if (!view.iso && strcmp (os_opt.arg, "rfc_822")) {
                fprintf (stderr, "Invalid date format: %s\n", os_opt.arg);
                return 1;
            }
            break;
        case OZ_CHECKEND:
            if (os_number (os_opt.arg, &end) < 0)
                return os_usage ();
            check_end = 1;
            break;
        case OZ_CHECKHOST: host = os_opt.arg; break;
        case OZ_CHECKEMAIL: mail = os_opt.arg; break;
        case OZ_CHECKIP: ip = os_opt.arg; break;
        case OZ_REFUSED:
        case OZ_REFUSED_VALUE:
            fprintf (stderr, "%s: %s is not supported\n", os_prog, os_opt.argv[os_opt.at - 1 - (option == OZ_REFUSED_VALUE)]);
            return 1;
        default:
            if (option >= OZ_TEXT && n_shown < 64) {
                shown[n_shown].what = option;
                shown[n_shown++].argument = os_opt.arg;
            }
        }
    if (os_no_extra ())
        return 1;
    if (ox_load (in, in_form, 1, "certificate", &one) < 0)
        return 1;
    const struct ox_cert *c = one.c;
    if (os_open_out (out) < 0)
        goto out;
    for (int i = 0; i < n_shown; i++)
        if (!c->has_key && (shown[i].what == OZ_PUBKEY || shown[i].what == OZ_MODULUS)) {
            fputs ("Error getting public key\n", stderr);
            goto out;
        }
    status = 0;
    for (int i = 0; i < n_shown; i++)
        oz_show (c, shown[i].what, shown[i].argument, &view);
    if (check_end) {
        status = ov_seconds (&c->until) < time (NULL) + end;
        fprintf (os_out, "Certificate will %sexpire\n", status ? "" : "not ");
        goto out;
    }
    const struct { const char *title, *text; int kind; } checks[] = { { "Hostname", host, 'h' }, { "Email", mail, 'm' }, { "IP", ip, 'i' } };
    for (int i = 0; i < 3; i++)
        if (checks[i].text) {
            int good = ov_is_for (c, checks[i].kind, checks[i].text);
            fprintf (os_out, "%s %s does%s match certificate\n", checks[i].title, checks[i].text, good ? "" : " NOT");
            status |= !good;
        }
    if (noout)
        goto out;
    if (out_form != OF_DER && out_form != OF_PEM) {
        fputs ("Bad output format specified for outfile\n", stderr);
        status = 1;
    } else if (out_form == OF_DER)
        fwrite (c->der.p, 1, c->der.n, os_out);
    else
        ok_write_pem ("CERTIFICATE", NULL, &c->der);
out:
    ox_list_free (&one);
    return status;
}

#endif
