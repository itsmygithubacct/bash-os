/* SPDX-License-Identifier: MIT */
/* The commands pkcs7 and crl2pkcs7 of the openssl builtin: certificates and
   revocation lists in the signed data of PKCS #7, RFC 2315. */
#ifndef OPENSSL_PKCS7_H
#define OPENSSL_PKCS7_H

#define O7_DATA "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"
#define O7_SIGNED "\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"

enum { O7_IN = 10, O7_INFORM, O7_OUT, O7_OUTFORM, O7_NOOUT, O7_TEXT, O7_PRINT, O7_CERTS, O7_QUIET, O7_NOCRL, O7_CERTFILE };

static const struct os_option o7_options[] = {
    { "in", O7_IN, 's', "File to read" }, { "inform", O7_INFORM, 'F', "Input is PEM or DER" },
    { "out", O7_OUT, 's', "File to write" }, { "outform", O7_OUTFORM, 'F', "Output is PEM or DER" },
    { "print_certs", O7_CERTS, 0, "Write the certificates and revocation lists inside" },
    { "text", O7_TEXT, 0, "With -print_certs: show all of each" }, { "quiet", O7_QUIET, 0, "With -print_certs: only the PEM blocks" },
    { "noout", O7_NOOUT, 0, "Do not write the encoded data" }, { "print", O7_PRINT, 0, NULL }, { NULL, 0, 0, NULL }
};

static const struct os_option o7_make_options[] = {
    { "in", O7_IN, 's', "Revocation list to read" }, { "inform", O7_INFORM, 'F', "It is PEM or DER" },
    { "nocrl", O7_NOCRL, 0, "Only certificates, no revocation list" },
    { "certfile", O7_CERTFILE, 's', "Certificates to put in; may be given again" },
    { "out", O7_OUT, 's', "File to write" }, { "outform", O7_OUTFORM, 'F', "Output is PEM or DER" }, { NULL, 0, 0, NULL }
};

/* A structure at the start of IN, and whether it is signed data. CERTS and
   LISTS are then what is inside. -1 when it is no PKCS #7. */
static int
o7_parse (struct ok_der in, struct ok_der *all, int *is_signed, struct ox_list *certs, struct ol_list *lists)
{
    struct ok_der body, oid, inner, data, x, whole;
    long version;
    *is_signed = 0;
    if (ok_next (&in, &body, all) != OK_SEQUENCE || ok_take (&body, OK_OID, &oid) < 0)
        return -1;
    int has = body.n > 0;
    if (has && (ok_take (&body, 0xa0, &inner) < 0 || body.n))
        return -1;
    if (oid.n != 9 || memcmp (oid.p, O7_SIGNED, 8) || oid.p[8] < 1 || oid.p[8] > 6)
        return -1;
    if (!has)
        return 0;
    if (oid.p[8] == 1)
        return ok_take (&inner, OK_OCTETS, &x) < 0 || inner.n ? -1 : 0;
    if (ok_take (&inner, OK_SEQUENCE, &data) < 0 || inner.n)
        return -1;
    if (oid.p[8] != 2 && oid.p[8] != 4)
        return 0;
    /* Signed, or signed and enveloped: both begin alike, and only the first
       has its certificates shown before the encrypted part. */
    if (ok_take_small (&data, &version) < 0 || ok_take (&data, OA_SET, &x) < 0)
        return -1;
    if (oid.p[8] == 4 && (ok_take (&data, OA_SET, &x) < 0))
        return -1;
    if (ok_take (&data, OK_SEQUENCE, &x) < 0)
        return -1;
    *is_signed = 1;
    if (data.n && data.p[0] == 0xa0) {
        struct ox_cert c;
        ok_take (&data, 0xa0, &x);
        while (x.n) {
            if (ok_next (&x, &inner, &whole) != OK_SEQUENCE || ox_cert_parse (&c, whole.p, whole.n, 0))
                return -1;
            certs->c = xrealloc (certs->c, (certs->n + 1) * sizeof *certs->c);
            certs->c[certs->n++] = c;
        }
    }
    if (data.n && data.p[0] == 0xa1) {
        struct ol_crl c;
        ok_take (&data, 0xa1, &x);
        while (x.n) {
            if (ok_next (&x, &inner, &whole) != OK_SEQUENCE || ol_parse (&c, whole.p, whole.n) < 0)
                return -1;
            ol_add (lists, &c);
        }
    }
    return ok_take (&data, OA_SET, &x) < 0 || data.n ? -1 : 0;
}

static void
o7_write_block (const char *label, const struct ok_buf *der)
{
    struct ok_buf copy = { 0 };
    ok_put (&copy, der->p, der->n);
    ok_write_pem (label, NULL, &copy);
    ok_free (&copy);
}

static int
os_pkcs7 (void)
{
    const char *in = NULL, *out = NULL;
    int option, in_form = OF_PEM, out_form = OF_PEM, noout = 0, text = 0, show = 0, quiet = 0, is_signed, status = 1;
    struct ok_buf all = { 0 }, der = { 0 };
    struct ox_list certs = { 0 };
    struct ol_list lists = { 0 };
    struct ok_der whole;
    while ((option = os_next (o7_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (o7_options, "", "Show or change a PKCS #7 structure.");
        case O7_IN: in = os_opt.arg; break;
        case O7_INFORM: in_form = os_opt.number; break;
        case O7_OUT: out = os_opt.arg; break;
        case O7_OUTFORM: out_form = os_opt.number; break;
        case O7_NOOUT: noout = 1; break;
        case O7_TEXT: text = 1; break;
        case O7_CERTS: show = 1; break;
        case O7_QUIET: quiet = 1; break;
        case O7_PRINT:
            fprintf (stderr, "%s: -print is not supported; asn1parse shows the structure\n", os_prog);
            return 1;
        default: break;
        }
    if (os_no_extra () || op_read_file (in, &all) < 0)
        return 1;
    if (in_form == OF_DER) {
        /* Other programs leave the lengths open here. */
        struct ok_der from = { all.p, all.n };
        if (op_definite (&der, &from, 0) < 0)
            ok_free (&der);
    } else if (o8_take_input (&all, in_form, "PKCS7", &der) < 0)
        o8_take_input (&all, in_form, "PKCS #7 SIGNED DATA", &der);
    if (!der.n || o7_parse ((struct ok_der) { der.p, der.n }, &whole, &is_signed, &certs, &lists) < 0) {
        fputs ("unable to load PKCS7 object\n", stderr);
        goto out;
    }
    if (os_open_out (out) < 0)
        goto out;
    status = 0;
    if (show) {
        for (int i = 0; i < certs.n; i++) {
            if (text)
                ox_show_cert (&certs.c[i], 0, 0);
            else if (!quiet) {
                oz_show_name ("subject", certs.c[i].subject, OX_DEFAULT);
                oz_show_name ("issuer", certs.c[i].issuer, OX_DEFAULT);
            }
            if (!noout)
                o7_write_block ("CERTIFICATE", &certs.c[i].der);
            fputc ('\n', os_out);
        }
        for (int i = 0; i < lists.n; i++) {
            ol_show_text (&lists.c[i], OX_DEFAULT);
            if (!noout)
                o7_write_block ("X509 CRL", &lists.c[i].der);
            fputc ('\n', os_out);
        }
    } else if (!noout) {
        struct ok_buf b = { 0 };
        ok_put (&b, whole.p, whole.n);
        status = o8_write ("PKCS7", out_form, &b) < 0;
        ok_free (&b);
    }
out:
    ox_list_free (&certs);
    ol_list_free (&lists);
    ok_free (&all);
    ok_free (&der);
    return status;
}

static int
os_crl2pkcs7 (void)
{
    const char *in = NULL, *out = NULL;
    const char **files = xmalloc (os_opt.argc * sizeof *files);
    int option, in_form = OF_PEM, out_form = OF_PEM, no_list = 0, n = 0, status = 1;
    struct ok_buf all = { 0 }, b = { 0 };
    struct ol_crl list;
    struct ox_list certs = { 0 };
    int have_list = 0;
    while ((option = os_next (o7_make_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: goto out;
        case OS_HELP: status = os_help (o7_make_options, "", "Put certificates and a revocation list in a PKCS #7 structure."); goto out;
        case O7_IN: in = os_opt.arg; break;
        case O7_INFORM: in_form = os_opt.number; break;
        case O7_OUT: out = os_opt.arg; break;
        case O7_OUTFORM: out_form = os_opt.number; break;
        case O7_NOCRL: no_list = 1; break;
        case O7_CERTFILE: files[n++] = os_opt.arg; break;
        default: break;
        }
    if (os_no_extra ())
        goto out;
    if (!no_list) {
        struct ok_buf der = { 0 };
        if (op_read_file (in, &all) < 0)
            goto out;
        have_list = !o8_take_input (&all, in_form, "X509 CRL", &der) && der.n && !ol_parse (&list, der.p, der.n);
        ok_free (&der);
        if (!have_list) {
            fputs ("unable to load CRL\n", stderr);
            goto out;
        }
    }
    for (int i = 0; i < n; i++) {
        FILE *f = fopen (files[i], "rb");
        if (!f || ox_read_certs (f, OF_PEM, 100000, &certs) < 0) {
            fprintf (stderr, "error opening the file, %s\nerror loading certificates\n", files[i]);
            if (f)
                fclose (f);
            goto out;
        }
        fclose (f);
    }
    ok_put_tlv (&b, OK_OID, O7_SIGNED, 9);
    size_t outer = b.n, start;
    ok_put_small (&b, 1);
    ok_put_tlv (&b, OA_SET, NULL, 0);
    start = b.n;
    ok_put_tlv (&b, OK_OID, O7_DATA, 9);
    ok_wrap (&b, start, OK_SEQUENCE);
    if (n) {
        start = b.n;
        for (int i = 0; i < certs.n; i++)
            ok_put (&b, certs.c[i].der.p, certs.c[i].der.n);
        ok_wrap (&b, start, 0xa0);
    }
    if (have_list)
        ok_put_tlv (&b, 0xa1, list.der.p, list.der.n);
    ok_put_tlv (&b, OA_SET, NULL, 0);
    ok_wrap (&b, outer, OK_SEQUENCE);
    ok_wrap (&b, outer, 0xa0);
    ok_wrap (&b, 0, OK_SEQUENCE);
    if (os_open_out (out) >= 0)
        status = o8_write ("PKCS7", out_form, &b) < 0;
out:
    if (have_list)
        ol_free (&list);
    ox_list_free (&certs);
    ok_free (&all);
    ok_free (&b);
    free (files);
    return status;
}

#endif
