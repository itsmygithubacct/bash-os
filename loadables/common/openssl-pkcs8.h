/* SPDX-License-Identifier: MIT */
/* The command pkcs8 of the openssl builtin: private keys as PKCS #8, RFC 5958,
   with a password or without one. */
#ifndef OPENSSL_PKCS8_H
#define OPENSSL_PKCS8_H

enum { O8_IN = 10, O8_INFORM, O8_OUT, O8_OUTFORM, O8_PASSIN, O8_PASSOUT, O8_TOPK8, O8_NOCRYPT, O8_V1, O8_V2, O8_PRF, O8_TRADITIONAL, O8_ITER,
       O8_NOITER, O8_SALTLEN, O8_SCRYPT, O8_N, O8_R, O8_P };

static const struct os_option o8_options[] = {
    { "topk8", O8_TOPK8, 0, "Read a key of any form and write it as PKCS #8" },
    { "nocrypt", O8_NOCRYPT, 0, "The PKCS #8 key has no password" },
    { "in", O8_IN, 's', "The key to read" }, { "inform", O8_INFORM, 'F', "Input is PEM or DER" },
    { "out", O8_OUT, 's', "Where to write the key" }, { "outform", O8_OUTFORM, 'F', "Output is PEM or DER" },
    { "passin", O8_PASSIN, 's', "Password of the input" }, { "passout", O8_PASSOUT, 's', "Password of the output" },
    { "v2", O8_V2, 's', "Encrypt with this cipher; aes-256-cbc when not given" },
    { "v2prf", O8_PRF, 's', "Function for the key derivation, such as hmacWithSHA512" },
    { "v1", O8_V1, 's', "Encrypt with an older scheme, such as PBE-SHA1-3DES" },
    { "traditional", O8_TRADITIONAL, 0, "Without -topk8: write the older form of the key" },
    { "iter", O8_ITER, 'p', "Rounds of the key derivation, 2048 when not given" }, { "noiter", O8_NOITER, 0, "Only one round" },
    { "saltlen", O8_SALTLEN, 'p', "Bytes of salt" },
    { "scrypt", O8_SCRYPT, 0, "Derive the key with scrypt" }, { "scrypt_N", O8_N, 'l', "Its cost" },
    { "scrypt_r", O8_R, 'l', "Its block size" }, { "scrypt_p", O8_P, 'l', "How often it runs" }, { NULL, 0, 0, NULL }
};

/* The first PEM block with this label in ALL, or all of it for DER. */
static int
o8_take_input (const struct ok_buf *all, int form, const char *label, struct ok_buf *der)
{
    if (form == OF_DER) {
        ok_put (der, all->p, all->n);
        return 0;
    }
    const char *at = (const char *) all->p, *end = at + all->n;
    struct ok_block block;
    int found;
    while (all->n && (found = ok_next_pem (&at, end, &block)) != 0) {
        if (found > 0 && !strcmp (block.label, label)) {
            *der = block.der;
            return 0;
        }
        ok_free (&block.der);
    }
    return -1;
}

static int
o8_write (const char *label, int form, const struct ok_buf *b)
{
    if (form == OF_DER)
        return b->n && fwrite (b->p, b->n, 1, os_out) != 1 ? -1 : 0;
    struct ok_buf copy = { 0 };
    ok_put (&copy, b->p, b->n);
    ok_write_pem (label, NULL, &copy);
    ok_free (&copy);
    return ferror (os_out) ? -1 : 0;
}

static int
os_pkcs8 (void)
{
    const char *in = NULL, *out = NULL, *passin_from = NULL, *passout_from = NULL, *scheme = NULL, *cipher_name = "aes-256-cbc";
    char *passin = NULL, *passout = NULL;
    int option, in_form = OF_ANY, out_form = OF_PEM, to_pkcs8 = 0, plain = 0, old = 0, status = 1, have_cipher = 0, unusable = 0;
    struct oc_cipher cipher;
    struct ow_wish wish = { .cipher = &cipher, .rounds = 2048 };
    struct ok_buf all = { 0 }, der = { 0 }, info = { 0 };
    struct ok_key key;
    int have_key = 0;
    while ((option = os_next (o8_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (o8_options, "", "Change private keys to or from PKCS #8.");
        case O8_IN: in = os_opt.arg; break;
        case O8_INFORM: in_form = os_opt.number; break;
        case O8_OUT: out = os_opt.arg; break;
        case O8_OUTFORM: out_form = os_opt.number; break;
        case O8_PASSIN: passin_from = os_opt.arg; break;
        case O8_PASSOUT: passout_from = os_opt.arg; break;
        case O8_TOPK8: to_pkcs8 = 1; break;
        case O8_NOCRYPT: plain = 1; break;
        case O8_V1:
            if (!op_known_object (os_opt.arg)) {
                fprintf (stderr, "%s: Unknown PBE algorithm %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            scheme = os_opt.arg;
            break;
        case O8_V2: {
            size_t n = strlen (os_opt.arg);
            if (op_other_cipher (os_opt.arg)) {
                if (n > 4 && !strcasecmp (os_opt.arg + n - 4, "-xts"))
                    fprintf (stderr, "%s XTS ciphers not supported\n", os_prog);
                else
                    fprintf (stderr, "%s: AEAD ciphers not supported\n", os_prog);
                return os_usage ();
            }
            if (!oc_find (os_opt.arg, &cipher)) {
                fprintf (stderr, "%s: Unknown option or cipher: %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            cipher_name = os_opt.arg;
            have_cipher = 1;
            break;
        }
        case O8_PRF: {
            const struct ow_prf *p = ow_prfs;
            while (p->digest && strcmp (p->name, os_opt.arg))
                p++;
            if (!p->digest) {
                fprintf (stderr, "%s: Unknown PRF algorithm %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            wish.prf = p;
            scheme = NULL;
            have_cipher = 1;
            break;
        }
        case O8_TRADITIONAL: old = 1; break;
        case O8_ITER: wish.rounds = os_opt.number; break;
        case O8_NOITER: wish.rounds = 1; break;
        case O8_SALTLEN: wish.salt = os_opt.number; break;
        case O8_SCRYPT: wish.cost = (struct oh_cost) { 16384, 8, 1 }; have_cipher = 1; break;
        case O8_N:
        case O8_R:
        case O8_P:
            if (os_opt.number < 1)
                return os_usage ();
            *(option == O8_N ? &wish.cost.n : option == O8_R ? &wish.cost.r : &wish.cost.p) = os_opt.number;
            break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    oc_find (cipher_name, &cipher);     /* now it is known which providers there are */
    if (!wish.cost.n || !wish.cost.r || !wish.cost.p)
        wish.cost.n = 0;
    if ((passin_from && !(passin = os_password (passin_from))) || (passout_from && !(passout = os_password (passout_from)))) {
        fputs ("Error getting passwords\n", stderr);
        goto out;
    }
    if (to_pkcs8) {
        /* The input is opened twice, with a message of its own for each time. */
        if (os_open_in (in) < 0)
            goto out;
        if (os_in != stdin)
            fclose (os_in);
        if (ok_load (&key, in, in_form, 0, passin, "key") < 0)
            goto out;
        have_key = 1;
        if (ok_open_out (out, 1) < 0)
            goto out;
        ok_put_private (&info, &key);
        if (plain) {
            status = o8_write ("PRIVATE KEY", out_form, &info) < 0;
            goto out;
        }
        if (scheme && !wish.cost.n) {
            struct op_how how = op_choose (scheme);
            wish.scheme = how.scheme;
            unusable = !how.scheme || have_cipher;
        } else if (!ow_can_make (&wish)) {
            fputs ("Error setting PBE algorithm\n", stderr);
            goto out;
        }
        if (!passout && !(passout = os_ask ("Enter Encryption Password", 1)))
            goto out;
        if (unusable || ow_encrypt (&der, &wish, passout, &info) < 0)
            fputs ("Error encrypting key\n", stderr);
        else
            status = o8_write ("ENCRYPTED PRIVATE KEY", out_form, &der) < 0;
        goto out;
    }
    if (op_read_file (in, &all) < 0)
        goto out;
    const char *label = plain ? "PRIVATE KEY" : "ENCRYPTED PRIVATE KEY";
    struct ok_der in_der, body;
    int found = !o8_take_input (&all, in_form, label, &der);
    in_der = (struct ok_der) { der.p, der.n };
    found = found && !ok_take (&in_der, OK_SEQUENCE, &body);
    if (found && !plain) {
        /* An algorithm and a string: that is what an encrypted key looks like. */
        struct ok_der look = body, x;
        found = !ok_take (&look, OK_SEQUENCE, &x) && !ok_take (&look, OK_OCTETS, &x) && !look.n;
        if (!found) {
            fputs ("Error reading key\n", stderr);
            goto out;
        }
        if (!passin && !(passin = os_ask ("Enter Password", 0))) {
            fputs ("Can't read Password\n", stderr);
            goto out;
        }
        found = !ok_decrypt (&info, body, passin);
        in_der = (struct ok_der) { info.p, info.n };
        found = found && !ok_take (&in_der, OK_SEQUENCE, &body);
    } else if (!found && !plain) {
        fputs ("Error reading key\n", stderr);
        goto out;
    }
    ok_key_init (&key);
    have_key = 1;
    found = found && body.n && body.p[0] == OK_INTEGER;
    if (!found || ok_take_private (body, &key) < 0) {
        fputs (found ? "Error converting key\n" : "Error decrypting key\n", stderr);
        goto out;
    }
    if (ok_open_out (out, 1) < 0)
        goto out;
    /* DER is in the older form where the key has one, and so is PEM when that
       is asked for; a key without one then gives nothing. */
    int has_old = key.type == OK_RSA || key.type == OK_EC;
    if (out_form == OF_DER)
        old = has_old;
    status = old && !has_old ? 0 : ok_write (&key, old ? OW_OLD : OW_PRIVATE, out_form == OF_DER, NULL, NULL) < 0;
out:
    if (have_key)
        ok_key_free (&key);
    ok_free (&all);
    ok_free (&der);
    ok_free (&info);
    op_wipe (passin);
    op_wipe (passout);
    return status;
}

#endif
