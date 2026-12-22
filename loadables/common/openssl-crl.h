/* SPDX-License-Identifier: MIT */
/* The command crl of the openssl builtin. openssl-crl-data.h reads the lists. */
#ifndef OPENSSL_CRL_H
#define OPENSSL_CRL_H

enum { OCL_IN = 10, OCL_INFORM, OCL_OUT, OCL_OUTFORM, OCL_NAMEOPT, OCL_DATEOPT, OCL_CAFILE, OCL_CAPATH, OCL_CASTORE, OCL_NO_CAFILE, OCL_NO_CAPATH,
       OCL_NO_CASTORE, OCL_VERIFY, OCL_KEY, OCL_KEYFORM, OCL_NEWER, OCL_BADSIG, OCL_NOOUT, OCL_TEXT,
       OCL_ISSUER, OCL_NUMBER, OCL_HASH, OCL_HASH_OLD, OCL_LAST, OCL_NEXT, OCL_FINGER };

/* Bytes of an integer as OpenSSL prints them: two hex digits each, and a
   break before every 35th byte. A negative value is a minus and its
   magnitude, without a leading zero unless that leaves nothing. */
static void
ol_hex_bytes (const uint8_t *p, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    if (!n) {
        fputs ("00", os_out);
        return;
    }
    for (size_t i = 0; i < n; i++) {
        if (i && i % 35 == 0)
            fputs ("\\\n", os_out);
        fputc (hex[p[i] >> 4], os_out);
        fputc (hex[p[i] & 0x0f], os_out);
    }
}

static void
ol_show_integer (struct ok_der x)
{
    int minus = x.n && x.p[0] & 0x80;
    struct ok_buf b = { 0 };
    if (!minus) {
        int zero = x.n > 1 && !x.p[0];      /* only there to keep the sign */
        ol_hex_bytes (x.p + zero, x.n - zero);
        return;
    }
    ok_put (&b, x.p, x.n);
    size_t carry = 1;
    for (size_t i = b.n; i-- > 0; carry >>= 8)
        b.p[i] = carry += (uint8_t) ~b.p[i];
    size_t skip = 0;
    while (skip + 1 < b.n && !b.p[skip])
        skip++;
    fputc ('-', os_out);
    ol_hex_bytes (b.p + skip, b.n - skip);
    ok_free (&b);
}

/* Was the list signed with this key? */
static int
ol_signed_by (const struct ol_crl *c, const struct ok_key *key)
{
    struct ox_cert held = { .algorithm = c->algorithm, .tbs = c->tbs, .signature = c->signature };
    return ov_signed_by (&held, (struct ok_key *) key);
}

/* Check the signature before anything is written. 1 to stop. */
static int
ol_verify (const struct ol_crl *c, struct ov_store *store)
{
    struct ox_cert signer;
    if (!ov_find_named (store, c->issuer, &signer)) {
        fputs ("Error getting CRL issuer certificate\n", stderr);
        return 1;
    }
    int good = signer.has_key && ol_signed_by (c, &signer.key);
    fputs (!signer.has_key ? "Error getting CRL issuer public key\n" : good ? "verify OK\n" : "verify failure\n", stderr);
    ox_free (&signer);
    return !good;
}

static const struct ol_revoked *
ol_find_serial (const struct ol_crl *c, struct ok_der serial)
{
    for (int i = 0; i < c->n_revoked; i++)
        if (oy_same (c->revoked[i].serial, serial))
            return &c->revoked[i];
    return NULL;
}

/* Make the list of what is in NEWER and not yet in OLD, signed with KEY. */
static int
ol_make_changes (struct ol_crl *out, const struct ol_crl *old, const struct ol_crl *newer, struct ok_key *key, const struct od_digest *digest)
{
    struct oy_facts f, g;
    struct om_signer signer = { 0 };
    struct ok_buf b = { 0 };
    struct ok_der tbs, x, all;
    int status = -1;
    oy_look (old, &f);
    oy_look (newer, &g);
    if (f.has_base || g.has_base || !f.has_number || !g.has_number || !ox_same_name (old->issuer, newer->issuer) ||
        f.has_authority != g.has_authority || !oy_same (f.authority, g.authority) || f.has_scope != g.has_scope || !oy_same (f.scope, g.scope) ||
        oy_compare (g.number, f.number) <= 0 || !ol_signed_by (old, key) || !ol_signed_by (newer, key))
        return -1;
    if (om_signer_open (&signer, key, digest, NULL, 0) < 0)
        goto out;
    ok_put_small (&b, 1);
    ok_put (&b, signer.algorithm.p, signer.algorithm.n);
    ok_put (&b, newer->issuer_all.p, newer->issuer_all.n);
    ok_put_tlv (&b, newer->last.tag, newer->last.body.p, newer->last.body.n);
    if (newer->has_next)
        ok_put_tlv (&b, newer->next.tag, newer->next.body.p, newer->next.body.n);
    size_t start = b.n;
    for (int i = 0; i < newer->n_revoked; i++)
        if (!ol_find_serial (old, newer->revoked[i].serial))
            ok_put (&b, newer->revoked[i].all.p, newer->revoked[i].all.n);
    if (b.n > start)
        ok_wrap (&b, start, OK_SEQUENCE);
    /* The number of the old list comes first, then all that the new one has. */
    start = b.n;
    size_t one = start, value;
    ok_put_tlv (&b, OK_OID, "\x55\x1d\x1b", 3);
    ok_put_tlv (&b, OA_BOOLEAN, "\xff", 1);
    value = b.n;
    ok_put_tlv (&b, OK_INTEGER, f.number.p, f.number.n);
    ok_wrap (&b, value, OK_OCTETS);
    ok_wrap (&b, one, OK_SEQUENCE);
    ok_take (&(struct ok_der) { newer->tbs.p, newer->tbs.n }, OK_SEQUENCE, &tbs);
    while (tbs.n)
        if (ok_next (&tbs, &x, &all) == 0xa0 && !ok_take (&x, OK_SEQUENCE, &all))
            ok_put (&b, all.p, all.n);
    ok_wrap (&b, start, OK_SEQUENCE);
    ok_wrap (&b, start, 0xa0);
    ok_wrap (&b, 0, OK_SEQUENCE);
    if (om_sign (&signer, &b) >= 0)
        status = ol_parse (out, b.p, b.n);
out:
    ok_free (&b);
    ok_free (&signer.algorithm);
    return status;
}

static void
ol_show_number (const struct ol_crl *c)
{
    struct ok_der value = { 0 };
    int count = 0, good = 0;
    for (int i = 0; i < c->n_ext; i++)
        if (!strcmp (c->ext[i].number, "2.5.29.20")) {
            count++;
            value = c->ext[i].value;
        }
    struct ok_der in = value, number;
    if (count == 1 && !ok_take (&in, OK_INTEGER, &number) && !in.n && ox_good_integer (number))
        good = 1;
    fputs ("crlNumber=", os_out);
    if (!good)
        fputs ("<NONE>", os_out);
    else {
        fputs ("0x", os_out);
        ol_show_integer (number);
    }
    fputc ('\n', os_out);
}

static void
ol_show_hash (const struct ol_crl *c, int old, int prefixed)
{
    unsigned long hash = ox_name_hash (c->issuer, c->issuer_all, old);
    if (prefixed)
        fprintf (os_out, "issuer name %shash=%08lx\n", old ? "old " : "", hash);
    else
        fprintf (os_out, "%08lx\n", hash);
}

static void
ol_show_fingerprint (const struct ol_crl *c, const struct od_digest *digest)
{
    const struct od_digest *d = digest ? digest : od_find ("sha1");
    uint8_t sum[64];
    size_t n = d->size ? d->size : d->block == 168 ? 16 : 32;
    struct od_ctx ctx;
    od_init (&ctx, d);
    od_update (&ctx, c->der.p, c->der.n);
    od_final (&ctx, sum, n);
    fprintf (os_out, "%s Fingerprint=", d->shown);
    ox_hex_list (sum, n, "%02X");
    fputc ('\n', os_out);
}

/* Reason codes use their long names. 7 and the other unnamed values stay
   decimal. A value that is not a small ENUMERATED is shown as raw bytes. */
static void
ol_show_reason (const struct ox_ext *e, int indent)
{
    static const char *const names[] = { "Unspecified", "Key Compromise", "CA Compromise", "Affiliation Changed", "Superseded",
                                         "Cessation Of Operation", "Certificate Hold" };
    struct ok_der in = e->value, body;
    unsigned long value = 0;
    int plain = !ok_take (&in, OA_ENUMERATED, &body) && !in.n && ox_good_integer (body) && !(body.p[0] & 0x80) && body.n <= sizeof value;
    if (plain)
        for (size_t i = 0; i < body.n; i++)
            value = value << 8 | body.p[i];
    if (!plain) {
        ox_show_ext (e, indent, 0);
        return;
    }
    char number[300];
    fprintf (os_out, "%*s%s: %s\n%*s", indent, "", oa_object (e->oid, OA_FULL, number, sizeof number), e->critical ? "critical" : "",
             indent + 4, "");
    if (value <= 6)
        fputs (names[value], os_out);
    else if (value == 8)
        fputs ("Remove From CRL", os_out);
    else if (value == 9)
        fputs ("Privilege Withdrawn", os_out);
    else if (value == 10)
        fputs ("AA Compromise", os_out);
    else
        fprintf (os_out, "%lu", value);
    fputc ('\n', os_out);
}

static void
ol_show_exts (const struct ox_ext *ext, int n, const char *title, int indent)
{
    if (!n)
        return;
    fprintf (os_out, "%*s%s:\n", indent, "", title);
    for (int i = 0; i < n; i++)
        if (!strcmp (ext[i].number, "2.5.29.21"))
            ol_show_reason (&ext[i], indent + 4);
        else
            ox_show_ext (&ext[i], indent + 4, 0);
}

/* The text form. Its dates stay in the old form; -dateopt changes only the
   one-line dates. */
static void
ol_show_text (const struct ol_crl *c, unsigned long names)
{
    char number[300];
    struct ok_der parameters;
    fputs ("Certificate Revocation List (CRL):\n", os_out);
    if (c->version >= 0 && c->version <= 1)
        fprintf (os_out, "        Version %ld (0x%lx)\n", c->version + 1, (unsigned long) c->version);
    else
        fprintf (os_out, "        Version unknown (%ld)\n", c->version);
    ox_algorithm (c->tbs_alg, number, sizeof number, &parameters);
    fprintf (os_out, "        Signature Algorithm: %s", ox_full_name (number));
    if (!strcmp (number, OX_OID_PSS))
        ox_show_pss (parameters);
    else
        fputc ('\n', os_out);
    ox_show_titled ("Issuer", c->issuer, names);
    fputs ("        Last Update: ", os_out);
    ox_show_time (&c->last, 0);
    fputs ("\n        Next Update: ", os_out);
    if (c->has_next)
        ox_show_time (&c->next, 0);
    else
        fputs ("NONE", os_out);
    fputc ('\n', os_out);
    ol_show_exts (c->ext, c->n_ext, "CRL extensions", 8);
    if (!c->n_revoked)
        fputs ("No Revoked Certificates.\n", os_out);
    else {
        fputs ("Revoked Certificates:\n", os_out);
        for (int i = 0; i < c->n_revoked; i++) {
            const struct ol_revoked *e = &c->revoked[i];
            fputs ("    Serial Number: ", os_out);
            ol_show_integer (e->serial);
            fputs ("\n        Revocation Date: ", os_out);
            ox_show_time (&e->when, 0);
            fputc ('\n', os_out);
            ol_show_exts (e->ext, e->n_ext, "CRL entry extensions", 8);
        }
    }
    struct ox_cert signed_by = { 0 };
    signed_by.algorithm = c->algorithm;
    signed_by.signature = c->signature;
    ox_show_signature (&signed_by);
}

static void
ol_show_one (const struct ol_crl *c, int what, int iso, int prefixed, unsigned long names, const struct od_digest *digest)
{
    switch (what) {
    case OCL_ISSUER: oz_show_name ("issuer", c->issuer, names); break;
    case OCL_NUMBER: ol_show_number (c); break;
    case OCL_HASH: ol_show_hash (c, 0, prefixed); break;
    case OCL_HASH_OLD: ol_show_hash (c, 1, prefixed); break;
    case OCL_LAST:
        fputs ("lastUpdate=", os_out);
        ox_show_time (&c->last, iso);
        fputc ('\n', os_out);
        break;
    case OCL_NEXT:
        fputs ("nextUpdate=", os_out);
        if (c->has_next)
            ox_show_time (&c->next, iso);
        else
            fputs ("NONE", os_out);
        fputc ('\n', os_out);
        break;
    case OCL_FINGER: ol_show_fingerprint (c, digest); break;
    default: break;
    }
}

static const struct os_option ol_options[] = {
    { "in", OCL_IN, 's', "The revocation list to read" }, { "inform", OCL_INFORM, 'F', "Input is PEM or DER" },
    { "out", OCL_OUT, 's', "Where to write the list" }, { "outform", OCL_OUTFORM, 'F', "Output is PEM or DER" },
    { "text", OCL_TEXT, 0, "Show the list as text" }, { "noout", OCL_NOOUT, 0, "Do not write the list itself" },
    { "issuer", OCL_ISSUER, 0, "Show who signed the list" }, { "lastupdate", OCL_LAST, 0, "Show the first date" },
    { "nextupdate", OCL_NEXT, 0, "Show the next date" }, { "hash", OCL_HASH, 0, "Show a hash of the issuer" },
    { "hash_old", OCL_HASH_OLD, 0, "Show the older hash of the issuer" },
    { "fingerprint", OCL_FINGER, 0, "Show a digest of the list" }, { "crlnumber", OCL_NUMBER, 0, "Show the CRL number" },
    { "nameopt", OCL_NAMEOPT, 's', "How to show names" },
    { "dateopt", OCL_DATEOPT, 's', "How to show the one-line dates: rfc_822 or iso_8601" },
    { "verify", OCL_VERIFY, 0, "Check the signature with -CAfile" },
    { "CAfile", OCL_CAFILE, 's', "Certificates that may have signed the list" },
    { "CApath", OCL_CAPATH, 's', "The same in a folder, with files named by hash" },
    { "CAstore", OCL_CASTORE, 's', "The same in a file or folder" },
    { "no-CAfile", OCL_NO_CAFILE, 0, "Leave out the file of the system" },
    { "no-CApath", OCL_NO_CAPATH, 0, "Leave out the folder of the system" }, { "no-CAstore", OCL_NO_CASTORE, 0, NULL },
    { "gendelta", OCL_NEWER, 's', "Write what is new in this list; needs -key" },
    { "key", OCL_KEY, 's', "Private key that signs the list of changes" }, { "keyform", OCL_KEYFORM, 'f', "Form of the key" },
    { "badsig", OCL_BADSIG, 0, "Damage the signature, for tests" }, { NULL, 0, 0, NULL }
};

static void
ol_damage (struct ol_crl *c)
{
    if (c->signature.n)
        ((uint8_t *) c->signature.p)[c->signature.n - 1] ^= 1;
}

static int
os_crl (void)
{
    const char *in = NULL, *out = NULL, *cafile = NULL, *capath = NULL, *castore = NULL, *key_name = NULL, *newer = NULL, *digest_name = NULL;
    const struct od_digest *digest = NULL;
    unsigned long names = OX_DEFAULT;
    int slot[OCL_FINGER + 1] = { 0 };
    int option, in_form = OF_ANY, out_form = OF_PEM, noout = 0, text = 0, verify = 0, iso = 0, num = 0, damage = 0, key_form = 0;
    struct ov_store store = { 0 };
    while ((option = os_next (ol_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP:
            return os_help (ol_options, "", "Show a certificate revocation list, or check its signature. -DIGEST is for the fingerprint, as -sha256.");
        case OS_OTHER:
            if (ov_digest_option (&digest, &digest_name) < 0)
                return 1;
            break;
        case OCL_IN: in = os_opt.arg; break;
        case OCL_INFORM: in_form = os_opt.number; break;
        case OCL_OUT: out = os_opt.arg; break;
        case OCL_OUTFORM: out_form = os_opt.number; break;
        case OCL_NOOUT: noout = 1; break;
        case OCL_TEXT: text = 1; break;
        case OCL_VERIFY: verify = 1; break;
        case OCL_CAFILE: cafile = os_opt.arg; verify = 1; break;
        case OCL_CAPATH: {
            struct stat st;
            if (stat (os_opt.arg, &st) || !S_ISDIR (st.st_mode)) {
                fprintf (stderr, "%s: Not a directory: %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            capath = os_opt.arg;
            verify = 1;
            break;
        }
        case OCL_CASTORE: castore = os_opt.arg; verify = 1; break;
        case OCL_NO_CAFILE: store.no_file = 1; break;
        case OCL_NO_CAPATH: store.no_folder = 1; break;
        case OCL_NO_CASTORE: break;
        case OCL_KEY: key_name = os_opt.arg; break;
        case OCL_KEYFORM: key_form = os_opt.number; break;
        case OCL_NEWER: newer = os_opt.arg; break;
        case OCL_BADSIG: damage = 1; break;
        case OCL_NAMEOPT:
            if (ox_name_flags (os_opt.arg, &names) < 0)
                return os_usage ();
            break;
        case OCL_DATEOPT:
            if (!strcasecmp (os_opt.arg, "iso_8601"))
                iso = 1;
            else if (!strcasecmp (os_opt.arg, "rfc_822"))
                iso = 0;
            else
                return os_usage ();
            break;
        default:
            if (option >= OCL_ISSUER && option <= OCL_FINGER)
                slot[option] = ++num;
            break;
        }
    if (os_no_extra ())
        return 1;
    struct ol_list lists = { 0 }, lists_newer = { 0 };
    if (ol_load (in, in_form, 1, "CRL", &lists) < 0)
        return 1;
    struct ol_crl crl = lists.c[0];
    free (lists.c);
    if (verify) {
        int bad = ov_store_open (&store, cafile, capath, castore) < 0 || ol_verify (&crl, &store);
        ov_store_free (&store);
        if (bad) {
            ol_free (&crl);
            return 1;
        }
    }
    if (newer) {
        struct ol_crl changes;
        struct ok_key key;
        int bad = 1;
        if (!key_name)
            fputs ("Missing CRL signing key\n", stderr);
        else if (!ol_load (newer, in_form, 1, "other CRL", &lists_newer) &&
                 !ok_load (&key, key_name, key_form, 0, NULL, "private key of CRL signing key")) {
            bad = ol_make_changes (&changes, &crl, &lists_newer.c[0], &key, digest ? digest : od_find ("sha1")) < 0;
            if (bad)
                fputs ("Error creating delta CRL\n", stderr);
            ok_key_free (&key);
        }
        ol_list_free (&lists_newer);
        ol_free (&crl);
        if (bad)
            return 1;
        crl = changes;
    }
    /* The SHA-1 of a list that was read is the one it had then. */
    int late = !newer && (!digest || !strcmp (digest->name, "sha1"));
    if (damage && !late)
        ol_damage (&crl);
    /* One line for each field, on standard output, before -out is opened.
       Giving one field twice keeps its last place, and the prefix still
       counts both. */
    os_out = stdout;
    int prefixed = num > 1;
    for (int i = 1; i <= num; i++)
        for (int what = OCL_ISSUER; what <= OCL_FINGER; what++)
            if (slot[what] == i)
                ol_show_one (&crl, what, iso, prefixed, names, digest);
    if (damage && late)
        ol_damage (&crl);
    if (os_open_out (out) < 0) {
        ol_free (&crl);
        return 1;
    }
    if (text)
        ol_show_text (&crl, names);
    if (!noout) {
        if (out_form == OF_DER) {
            if (crl.der.n && fwrite (crl.der.p, crl.der.n, 1, os_out) != 1) {
                ol_free (&crl);
                return 1;
            }
        } else {
            struct ok_buf b = { 0 };
            ok_put (&b, crl.der.p, crl.der.n);
            ok_write_pem ("X509 CRL", NULL, &b);
            ok_free (&b);
        }
    }
    ol_free (&crl);
    return 0;
}

#endif
