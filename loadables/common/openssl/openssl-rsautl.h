/* SPDX-License-Identifier: MIT */
/* The older command rsautl of the openssl builtin: RSA with the bytes of the
   input as they are. */
#ifndef OPENSSL_RSAUTL_H
#define OPENSSL_RSAUTL_H

enum { OS_R_PARSE = 200, OS_R_CERT, OS_R_RAW, OS_R_PKCS1, OS_R_OAEP, OS_R_X931 };

static const struct os_option or_rsautl_options[] = {
    { "sign", KO_SIGN, 0, "Encrypt with the private key" }, { "verify", KO_RECOVER, 0, "Show what a signature holds; the default" },
    { "encrypt", KO_ENCRYPT, 0, "Encrypt the input" }, { "decrypt", KO_DECRYPT, 0, "Decrypt it" },
    { "in", KO_IN, 's', "Read this file" }, { "inkey", KO_KEY, 's', "The key" },
    { "keyform", KO_INFORM, 'f', "The form of the key: PEM or DER" }, { "pubin", KO_PUBIN, 0, "It is a public key" },
    { "certin", OS_R_CERT, 0, "It is a certificate" }, { "rev", KO_REV, 0, "Turn the input around" },
    { "passin", KO_PASSIN, 's', "Where the password of the key comes from" }, { "out", KO_OUT, 's', "Write this file" },
    { "raw", OS_R_RAW, 0, "No padding" }, { "pkcs", OS_R_PKCS1, 0, "The first padding of PKCS#1; the default" },
    { "oaep", OS_R_OAEP, 0, "The padding OAEP" }, { "x931", OS_R_X931, 0, NULL },
    { "asn1parse", OS_R_PARSE, 0, "Show the output as ASN.1" }, { "hexdump", KO_HEXDUMP, 0, "Show it in hexadecimal" },
    OK_COMMON_OPTIONS
};

/* The public key of the certificate in a file. */
static int
or_cert_key (const char *name, int form, struct ok_key *k)
{
    struct ox_list l = { 0 };
    int status = -1;
    if (ox_load (name, form, 1, "certificate of Certificate", &l) < 0)
        return -1;
    if (l.n && l.c[0].has_key) {
        *k = l.c[0].key;
        l.c[0].has_key = 0;
        status = 0;
    }
    ox_list_free (&l);
    return status;
}

static int
os_rsautl (void)
{
    int option, work = KO_RECOVER, form = OF_ANY, public = 0, cert = 0, hexdump = 0, parse = 0, reverse = 0, x931 = 0, status = 1;
    const char *in = NULL, *out = NULL, *name = NULL, *passin = NULL;
    char *password;
    struct ok_use use = { .padding = OP_PKCS1, .salt = OK_SALT_AUTO };
    struct ok_key k;
    struct ok_buf data = { 0 }, made = { 0 };
    fputs ("The command rsautl was deprecated in version 3.0. Use 'pkeyutl' instead.\n", stderr);
    while ((option = os_next (or_rsautl_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (or_rsautl_options, "", "Sign, recover, encrypt or decrypt with an RSA key.");
        case KO_SIGN: case KO_RECOVER: case KO_ENCRYPT: case KO_DECRYPT: work = option; break;
        case KO_IN: in = os_opt.arg; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_KEY: name = os_opt.arg; break;
        case KO_INFORM: form = os_opt.number; break;
        case KO_PUBIN: public = 1, cert = 0; break;
        case OS_R_CERT: cert = 1, public = 0; break;
        case KO_REV: reverse = 1; break;
        case KO_PASSIN: passin = os_opt.arg; break;
        case OS_R_RAW: use.padding = OP_NONE, x931 = 0; break;
        case OS_R_PKCS1: use.padding = OP_PKCS1, x931 = 0; break;
        case OS_R_OAEP: use.padding = OP_OAEP, x931 = 0; break;
        case OS_R_X931: x931 = 1; break;
        case OS_R_PARSE: parse = 1; break;
        case KO_HEXDUMP: hexdump = 1; break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if ((public || cert) && (work == KO_SIGN || work == KO_DECRYPT)) {
        fputs ("A private key is needed for this operation\n", stderr);
        return 1;
    }
    if (ok_passwords (passin, NULL, &password, NULL, "Error getting password") < 0)
        return 1;
    if (!name && !cert) {
        fputs ("No filename or uri specified for loading\n", stderr);
        fprintf (stderr, " %s\n", public ? "private key of public key" : "private key");
        return 1;
    }
    if (cert ? or_cert_key (name, form, &k) < 0 : ok_load (&k, name, form, public, password, public ? "public key" : "") < 0)
        return 1;
    if (os_open_in (in) < 0 || os_open_out (out) < 0)
        goto out;
    if (k.type != OK_RSA) {
        fputs ("RSA operation error\n", stderr);
        goto out;
    }
    if (x931) {
        fprintf (stderr, "%s: the padding of X9.31 is not supported\n", os_prog);
        goto out;
    }
    if (ok_read_all (os_in, &data) < 0) {
        fputs ("Error reading input Data\n", stderr);
        goto out;
    }
    /* No more than twice the size of the key is read. */
    if (data.n > 2 * ok_rsa_size (&k))
        data.n = 2 * ok_rsa_size (&k);
    for (size_t i = 0; reverse && i < data.n / 2; i++) {
        uint8_t held = data.p[i];
        data.p[i] = data.p[data.n - 1 - i];
        data.p[data.n - 1 - i] = held;
    }
    status = (work == KO_SIGN ? ok_rsa_sign (&k, &use, data.p, data.n, &made)
              : work == KO_RECOVER ? ok_rsa_recover (&k, &use, data.p, data.n, &made)
              : work == KO_ENCRYPT ? ok_rsa_encrypt (&k, &use, data.p, data.n, &made)
              : ok_rsa_decrypt (&k, &use, data.p, data.n, &made)) < 0;
    if (status)
        fputs ("RSA operation error\n", stderr);
    else if (parse) {
        struct oa_view view = { made.p, 1, -1 };
        oa_parse (&view, made.p, made.p + made.n, 0, 0);
    } else if (hexdump)
        ok_dump (made.p, made.n, 0);
    else if (made.n)
        fwrite (made.p, 1, made.n, os_out);
out:
    ok_free (&data);
    ok_free (&made);
    ok_key_free (&k);
    return status;
}

#endif
