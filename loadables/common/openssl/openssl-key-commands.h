/* SPDX-License-Identifier: MIT */
/* The commands of the openssl builtin that make, change, show and use keys:
   genrsa, genpkey, rsa, pkey, ec, ecparam and pkeyutl. */
#ifndef OPENSSL_KEY_COMMANDS_H
#define OPENSSL_KEY_COMMANDS_H

/* The place of TEXT among NAMES, or -1 with a message. */
static int
ok_choice (const char *text, const char *const *names)
{
    for (int i = 0; names[i]; i++)
        if (!strcmp (names[i], text))
            return i;
    fprintf (stderr, "%s: Value must be one of:\n", os_prog);
    for (int i = 0; names[i]; i++)
        fprintf (stderr, "\t%s\n", names[i]);
    os_usage ();
    return -1;
}

static const char *const ok_form_names[] = { "uncompressed", "compressed", "hybrid", NULL };
static const char *const ok_encoding_names[] = { "named_curve", "explicit", NULL };

/* The cipher that the last option names. */
static int
ok_cipher_option (struct oc_cipher *cipher)
{
    if (os_opt.first != os_opt.other) {
        fprintf (stderr, "%s: Multiple cipher or unknown options: -%s and -%s\n", os_prog, os_opt.first, os_opt.other);
        os_usage ();
        return -1;
    }
    if (oc_find (os_opt.other, cipher))
        return 0;
    /* os_no_extra tells what is wrong, after the operands. */
    size_t n = strlen (os_opt.other);
    os_opt.wrong = !strncasecmp (os_opt.other, "aes", 3) && n > 4 &&
        (!strcasecmp (os_opt.other + n - 4, "-gcm") || !strcasecmp (os_opt.other + n - 4, "-ccm")) ? "" : "cipher";
    return 0;
}

/* The passwords that SOURCES name, into PASSWORDS. */
static int
ok_passwords (const char *in, const char *out, char **password_in, char **password_out, const char *message)
{
    *password_in = in ? os_password (in) : NULL;
    if (password_out)
        *password_out = !(in && !*password_in) && out ? os_password (out) : NULL;
    if ((!in || *password_in) && (!out || !password_out || *password_out))
        return 0;
    fprintf (stderr, "%s\n", message);
    return -1;
}

/* Names of curves that OpenSSL has and bash-os has not. */
static int
ok_curve_elsewhere (const char *name)
{
    static const char *const starts[] = { "secp", "sect", "prime", "brainpool", "c2pnb", "c2tnb", "wap-", "P-", "K-", "B-",
                                          "Oakley", "SM2", NULL };
    for (int i = 0; starts[i]; i++)
        if (!strncmp (starts[i], name, strlen (starts[i])))
            return 1;
    return 0;
}

#define OK_COMMON_OPTIONS \
    { NULL, 0, 0, NULL }

enum { OK_IGNORED = 10, KO_IN, KO_OUT, KO_INFORM, KO_OUTFORM, KO_PASSIN, KO_PASSOUT, KO_PUBIN, KO_PUBOUT, KO_NOOUT, KO_TEXT,
       KO_TEXT_PUB, KO_CHECK, KO_PUBCHECK, KO_TRADITIONAL, KO_MODULUS, KO_RSA_OUT, KO_FORM, KO_ENCODING, KO_NO_PUBLIC,
       KO_PARAM_OUT, KO_THREE, KO_F4, KO_PRIMES, KO_VERBOSE, KO_QUIET, KO_ALGORITHM, KO_OPTION, KO_PARAMFILE, KO_GENPARAM,
       KO_OUTPUBKEY, KO_NAME, KO_GENKEY, KO_LIST, KO_NO_SEED, KO_SIGN, KO_VERIFY, KO_RECOVER, KO_ENCRYPT, KO_DECRYPT,
       KO_DERIVE, KO_ELSEWHERE, KO_KEY, KO_PEER, KO_PEERFORM, KO_SIGFILE, KO_HEXDUMP, KO_RAWIN, KO_DIGEST, KO_REV, KO_CERT };

/* ---- genrsa ---- */

static const struct os_option ok_genrsa_options[] = {
    { "3", KO_THREE, 0, "Use 3 as the public exponent" }, { "F4", KO_F4, 0, "Use 65537 as the public exponent; the default" },
    { "f4", KO_F4, 0, NULL }, { "out", KO_OUT, 's', "Write the key to this file" },
    { "passout", KO_PASSOUT, 's', "Where the password for the new key comes from" },
    { "primes", KO_PRIMES, 'p', "The number of primes; only 2 is supported" },
    { "verbose", KO_VERBOSE, 0, "Show the work" }, { "quiet", KO_QUIET, 0, "Do not; the default" },
    { "traditional", KO_TRADITIONAL, 0, "Write the form of PKCS #1" }, OK_COMMON_OPTIONS
};

/* Make an RSA key. A message goes before what BITS makes impossible. */
static int
ok_new_rsa (struct ok_key *k, long bits, const mbedtls_mpi *e)
{
    if (bits > MBEDTLS_MPI_MAX_BITS) {
        fprintf (stderr, "%s: RSA keys of more than %d bits are not supported\n", os_prog, MBEDTLS_MPI_MAX_BITS);
        return -1;
    }
    if (!mbedtls_mpi_get_bit (e, 0) || mbedtls_mpi_cmp_int (e, 1) <= 0 || ok_make_rsa (k, bits, e) < 0) {
        fprintf (stderr, "%s: Error generating RSA key\n", os_prog);
        return -1;
    }
    return 0;
}

static int
os_genrsa (void)
{
    int option, exponent = 65537, verbose = 0, traditional = 0, encrypted = 0;
    long bits = 2048, primes = 2;
    const char *out = NULL, *passout = NULL;
    char *unused, *password = NULL;
    struct oc_cipher cipher;
    while ((option = os_next (ok_genrsa_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_genrsa_options, "[bits]", "Make an RSA key. -CIPHER encrypts it, as -aes256.");
        case OS_OTHER:
            if (ok_cipher_option (&cipher) < 0)
                return 1;
            encrypted = 1;
            break;
        case KO_THREE: exponent = 3; break;
        case KO_F4: exponent = 65537; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_PASSOUT: passout = os_opt.arg; break;
        case KO_PRIMES: primes = os_opt.number; break;
        case KO_VERBOSE: verbose = 1; break;
        case KO_QUIET: verbose = 0; break;
        case KO_TRADITIONAL: traditional = 1; break;
        default: break;
        }
    if (os_opt.argc - os_opt.at > 1)
        return os_no_extra ();
    if (os_opt.at < os_opt.argc) {
        if (os_number (os_opt.argv[os_opt.at], &bits) < 0 || bits <= 0)
            return 1;
        if (bits > 16384)
            fprintf (stderr, "Warning: It is not recommended to use more than 16384 bit for RSA keys.\n"
                     "         Your key size is %ld! Larger key size may behave not as expected.\n", bits);
    }
    os_opt.at = os_opt.argc;
    if (os_no_extra ())
        return 1;
    if (ok_passwords (NULL, passout, &unused, &password, "Error getting password") < 0 || ok_open_out (out, 1) < 0)
        return 1;
    if (bits < 512) {
        fputs ("Error setting RSA length\n", stderr);
        return 1;
    }
    if (primes != 2) {
        if (primes > 2)
            fprintf (stderr, "%s: RSA keys with more than 2 primes are not supported\n", os_prog);
        else
            fprintf (stderr, "%s: Error generating RSA key\n", os_prog);
        return 1;
    }
    if (verbose)
        fprintf (stderr, "Generating RSA key with %ld bits\n", bits);
    ok_show_work = verbose;
    struct ok_key k;
    mbedtls_mpi e;
    ok_key_init (&k);
    mbedtls_mpi_init (&e);
    int status = mbedtls_mpi_lset (&e, exponent) || ok_new_rsa (&k, bits, &e) < 0;
    if (!status) {
        if (verbose)
            fprintf (stderr, "e is %d (0x%s)\n", exponent, exponent == 3 ? "03" : "010001");
        status = ok_write (&k, traditional ? OW_OLD : OW_PRIVATE, 0, encrypted ? &cipher : NULL, password) < 0;
    }
    ok_key_free (&k);
    mbedtls_mpi_free (&e);
    return status;
}

/* ---- rsa, pkey and ec ---- */

static const struct os_option ok_rsa_options[] = {
    { "in", KO_IN, 's', "Read the key from this file" }, { "inform", KO_INFORM, 'f', "The form of the input: PEM or DER" },
    { "pubin", KO_PUBIN, 0, "The input is a public key" }, { "RSAPublicKey_in", KO_PUBIN, 0, "The same" },
    { "passin", KO_PASSIN, 's', "Where the password of the input comes from" },
    { "out", KO_OUT, 's', "Write this file" }, { "outform", KO_OUTFORM, 'f', "The form of the output: PEM or DER" },
    { "pubout", KO_PUBOUT, 0, "Write only the public key" },
    { "RSAPublicKey_out", KO_RSA_OUT, 0, "Write only the public key, as PKCS #1 has it" },
    { "passout", KO_PASSOUT, 's', "Where the password of the output comes from" },
    { "noout", KO_NOOUT, 0, "Do not write the key" }, { "text", KO_TEXT, 0, "Show the numbers of the key" },
    { "modulus", KO_MODULUS, 0, "Show the modulus" }, { "check", KO_CHECK, 0, "Say whether the key is sound" },
    { "traditional", KO_TRADITIONAL, 0, "Write a private key as PKCS #1 has it" }, OK_COMMON_OPTIONS
};

static int
os_rsa (void)
{
    int option, in_form = OF_ANY, out_form = OF_PEM, public = 0, noout = 0, text = 0, modulus = 0, check = 0, encrypted = 0;
    enum ok_how how = OW_PRIVATE;
    const char *in = NULL, *out = NULL, *passin = NULL, *passout = NULL;
    char *password_in, *password_out;
    struct oc_cipher cipher;
    while ((option = os_next (ok_rsa_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_rsa_options, "", "Show or change an RSA key. -CIPHER encrypts it, as -aes256.");
        case OS_OTHER:
            if (ok_cipher_option (&cipher) < 0)
                return 1;
            encrypted = 1;
            break;
        case KO_IN: in = os_opt.arg; break;
        case KO_INFORM: in_form = os_opt.number; break;
        case KO_PUBIN: public = 1; break;
        case KO_PASSIN: passin = os_opt.arg; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_OUTFORM: out_form = os_opt.number; break;
        case KO_PUBOUT: how = OW_PUBLIC; break;
        case KO_RSA_OUT: how = OW_RSA_PUBLIC; break;
        case KO_PASSOUT: passout = os_opt.arg; break;
        case KO_NOOUT: noout = 1; break;
        case KO_TEXT: text = 1; break;
        case KO_MODULUS: modulus = 1; break;
        case KO_CHECK: check = 1; break;
        case KO_TRADITIONAL: how = how == OW_PRIVATE ? OW_OLD : how; break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (ok_passwords (passin, passout, &password_in, &password_out, "Error getting passwords") < 0)
        return 1;
    if (check && public) {
        fputs ("Only private keys can be checked\n", stderr);
        return 1;
    }
    struct ok_key k;
    if (ok_load (&k, in, in_form, public, password_in, public ? "public key" : "") < 0)
        return 1;
    int status = 1;
    if (public)
        k.private = 0;
    if (k.type != OK_RSA) {
        fputs ("Not an RSA key\n", stderr);
        goto out;
    }
    if (ok_open_out (out, how == OW_PRIVATE || how == OW_OLD) < 0)
        goto out;
    if (!k.private && how != OW_RSA_PUBLIC)
        how = OW_PUBLIC;
    if (text)
        ok_show (&k, 1, 0);
    if (modulus) {
        fputs ("Modulus=", os_out);
        os_number_print (&k.rsa[OK_N], 16, os_out);
        putc ('\n', os_out);
    }
    if (check) {
        if (ok_check (&k))
            fputs ("RSA key ok\n", os_out);
        else
            fputs ("RSA key not ok\n", stderr);
    }
    status = 0;
    if (!noout) {
        fputs ("writing RSA key\n", stderr);
        if (out_form == OF_ANY) {
            fprintf (stderr, "%s: only the forms PEM and DER can be written\n", os_prog);
            status = 1;
        } else
            status = ok_write (&k, how, out_form == OF_DER, encrypted ? &cipher : NULL, password_out) < 0;
    }
out:
    ok_key_free (&k);
    return status;
}

static const struct os_option ok_pkey_options[] = {
    { "in", KO_IN, 's', "Read the key from this file" }, { "inform", KO_INFORM, 'f', "The form of the input: PEM or DER" },
    { "passin", KO_PASSIN, 's', "Where the password of the input comes from" },
    { "pubin", KO_PUBIN, 0, "The input is a public key" }, { "check", KO_CHECK, 0, "Say whether the key is sound" },
    { "pubcheck", KO_PUBCHECK, 0, "Say whether the public half is" }, { "out", KO_OUT, 's', "Write this file" },
    { "outform", KO_OUTFORM, 'F', "The form of the output: PEM or DER" },
    { "passout", KO_PASSOUT, 's', "Where the password of the output comes from" },
    { "traditional", KO_TRADITIONAL, 0, "Write a private key in the older form of its kind" },
    { "pubout", KO_PUBOUT, 0, "Write only the public key" }, { "noout", KO_NOOUT, 0, "Do not write the key" },
    { "text", KO_TEXT, 0, "Show the numbers of the key" }, { "text_pub", KO_TEXT_PUB, 0, "Show those of the public half" },
    { "ec_conv_form", KO_FORM, 's', "How points are written: uncompressed, compressed or hybrid" },
    { "ec_param_enc", KO_ENCODING, 's', "How curves are: named_curve or explicit" }, OK_COMMON_OPTIONS
};

/* In DER, pkey and genpkey write RSA and EC keys in their older forms. */
static enum ok_how
ok_private_form (const struct ok_key *k, int der)
{
    return der && (k->type == OK_EC || k->type == OK_RSA) ? OW_OLD : OW_PRIVATE;
}

static int
os_pkey (void)
{
    int option, in_form = OF_ANY, out_form = OF_PEM, public = 0, noout = 0, text = 0, text_public = 0, check = 0,
        check_public = 0, encrypted = 0, form = -1, encoding = -1, traditional = 0, public_out = 0;
    const char *in = NULL, *out = NULL, *passin = NULL, *passout = NULL;
    char *password_in, *password_out;
    struct oc_cipher cipher;
    while ((option = os_next (ok_pkey_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_pkey_options, "", "Show or change a key of any kind. -CIPHER encrypts it, as -aes256.");
        case OS_OTHER:
            if (ok_cipher_option (&cipher) < 0)
                return 1;
            encrypted = 1;
            break;
        case KO_IN: in = os_opt.arg; break;
        case KO_INFORM: in_form = os_opt.number; break;
        case KO_PUBIN: public = 1; break;
        case KO_PASSIN: passin = os_opt.arg; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_OUTFORM: out_form = os_opt.number; break;
        case KO_PUBOUT: public_out = 1; break;
        case KO_PASSOUT: passout = os_opt.arg; break;
        case KO_NOOUT: noout = 1; break;
        case KO_TEXT: text = 1; break;
        case KO_TEXT_PUB: text_public = 1; break;
        case KO_CHECK: check = 1; break;
        case KO_PUBCHECK: check_public = 1; break;
        case KO_TRADITIONAL: traditional = 1; break;
        case KO_FORM:
            if ((form = ok_choice (os_opt.arg, ok_form_names)) < 0)
                return 1;
            break;
        case KO_ENCODING:
            if ((encoding = ok_choice (os_opt.arg, ok_encoding_names)) < 0)
                return 1;
            break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (text && text_public)
        fputs ("Warning: The -text option is ignored with -text_pub\n", stderr);
    if (!noout && out_form == OF_DER && (text || text_public)) {
        fputs ("Error: Text output cannot be combined with DER output\n", stderr);
        return 1;
    }
    if (traditional && out_form == OF_DER)
        fputs ("Warning: The -traditional is ignored since there is no PEM output\n", stderr);
    if (encrypted && out_form == OF_DER) {
        fputs ("Error: Cipher options are supported only for PEM output\n", stderr);
        return 1;
    }
    if (ok_passwords (passin, passout, &password_in, &password_out, "Error getting passwords") < 0)
        return 1;
    struct ok_key k;
    if (ok_load (&k, in, in_form, public, password_in, public ? "Public Key" : "key") < 0)
        return 1;
    int status = 1;
    if (public)
        k.private = 0;
    public_out |= !k.private;
    if (form >= 0)
        k.form = k.base_form = form;
    if (encoding >= 0)
        k.explicit = encoding;
    if (ok_open_out (out, noout ? !text_public && text && k.private : !public_out) < 0)
        goto out;
    if (check || check_public) {
        if (!(check ? ok_check (&k) : ok_check_public (&k))) {
            fputs ("Key is invalid\n", stderr);
            goto out;
        }
        fputs ("Key is valid\n", os_out);
    }
    int bad = noout ? 0 : ok_write (&k, public_out ? OW_PUBLIC : traditional && out_form != OF_DER ? OW_OLD
                                    : ok_private_form (&k, out_form == OF_DER), out_form == OF_DER,
                                    encrypted ? &cipher : NULL, password_out);
    if (bad) {
        if (bad == -1)
            fprintf (stderr, "%s:error: a key of this kind has no such form\n", os_prog);
        goto out;
    }
    if (text_public || text)
        ok_show (&k, !text_public && !public_out, 0);
    status = 0;
out:
    ok_key_free (&k);
    return status;
}

/* ECParameters of K. */
static void
ok_write_parameters (const struct ok_key *k, int der)
{
    struct ok_buf b = { 0 };
    ok_put_parameters (&b, k);
    if (der)
        fwrite (b.p, 1, b.n, os_out);
    else
        ok_write_pem ("EC PARAMETERS", NULL, &b);
    ok_free (&b);
}

static const struct os_option ok_ec_options[] = {
    { "in", KO_IN, 's', "Read the key from this file" }, { "inform", KO_INFORM, 'f', "The form of the input: PEM or DER" },
    { "pubin", KO_PUBIN, 0, "The input is a public key" },
    { "passin", KO_PASSIN, 's', "Where the password of the input comes from" },
    { "check", KO_CHECK, 0, "Say whether the key is sound" }, { "out", KO_OUT, 's', "Write this file" },
    { "outform", KO_OUTFORM, 'F', "The form of the output: PEM or DER" }, { "noout", KO_NOOUT, 0, "Do not write the key" },
    { "text", KO_TEXT, 0, "Show the numbers of the key" }, { "param_out", KO_PARAM_OUT, 0, "Write only the curve" },
    { "pubout", KO_PUBOUT, 0, "Write only the public key" },
    { "no_public", KO_NO_PUBLIC, 0, "Leave the public half out of a private key" },
    { "passout", KO_PASSOUT, 's', "Where the password of the output comes from" },
    { "conv_form", KO_FORM, 's', "How points are written: uncompressed, compressed or hybrid" },
    { "param_enc", KO_ENCODING, 's', "How curves are: named_curve or explicit" }, OK_COMMON_OPTIONS
};

static int
os_ec (void)
{
    int option, in_form = OF_ANY, out_form = OF_PEM, public = 0, noout = 0, text = 0, check = 0, encrypted = 0, form = -1,
        encoding = -1, public_out = 0, no_public = 0, parameters = 0;
    const char *in = NULL, *out = NULL, *passin = NULL, *passout = NULL;
    char *password_in, *password_out;
    struct oc_cipher cipher;
    while ((option = os_next (ok_ec_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_ec_options, "", "Show or change an EC key. -CIPHER encrypts it, as -aes256.");
        case OS_OTHER:
            if (ok_cipher_option (&cipher) < 0)
                return 1;
            encrypted = 1;
            break;
        case KO_IN: in = os_opt.arg; break;
        case KO_INFORM: in_form = os_opt.number; break;
        case KO_PUBIN: public = 1; break;
        case KO_PASSIN: passin = os_opt.arg; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_OUTFORM: out_form = os_opt.number; break;
        case KO_PUBOUT: public_out = 1; break;
        case KO_PASSOUT: passout = os_opt.arg; break;
        case KO_NOOUT: noout = 1; break;
        case KO_TEXT: text = 1; break;
        case KO_CHECK: check = 1; break;
        case KO_PARAM_OUT: parameters = 1; break;
        case KO_NO_PUBLIC: no_public = 1; break;
        case KO_FORM:
            if ((form = ok_choice (os_opt.arg, ok_form_names)) < 0)
                return 1;
            break;
        case KO_ENCODING:
            if ((encoding = ok_choice (os_opt.arg, ok_encoding_names)) < 0)
                return 1;
            break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (ok_passwords (passin, passout, &password_in, &password_out, "Error getting passwords") < 0)
        return 1;
    struct ok_key k;
    fputs ("read EC key\n", stderr);
    if (ok_load (&k, in, in_form, public, password_in, public ? "public key" : "") < 0) {
        fputs ("unable to load Key\n", stderr);
        return 1;
    }
    int status = 1;
    if (public)
        k.private = 0;
    public_out |= !k.private;
    if (form >= 0)
        k.form = k.base_form = form;
    if (encoding >= 0)
        k.explicit = encoding;
    k.no_public = no_public;
    if (ok_open_out (out, !parameters && !public_out) < 0)
        goto out;
    if (text)
        ok_show (&k, 1, 0);
    if (check)
        fputs (ok_check (&k) ? "EC Key valid.\n" : "EC Key Invalid!\n", stderr);
    status = 0;
    if (!noout) {
        fputs ("writing EC key\n", stderr);
        if (parameters && k.type == OK_EC)
            ok_write_parameters (&k, out_form == OF_DER);
        else if (parameters || ok_write (&k, public_out ? OW_PUBLIC : OW_OLD, out_form == OF_DER,
                                         encrypted ? &cipher : NULL, password_out) < 0) {
            fputs ("unable to write EC key\n", stderr);
            status = 1;
        }
    }
out:
    ok_key_free (&k);
    return status;
}

/* ---- ecparam ---- */

static const struct os_option ok_ecparam_options[] = {
    { "name", KO_NAME, 's', "The curve with this name" }, { "list_curves", KO_LIST, 0, "List the curves" },
    { "genkey", KO_GENKEY, 0, "Make a key as well" }, { "in", KO_IN, 's', "Read the curve from this file" },
    { "inform", KO_INFORM, 'F', "The form of the input: PEM or DER" }, { "out", KO_OUT, 's', "Write this file" },
    { "outform", KO_OUTFORM, 'F', "The form of the output: PEM or DER" }, { "text", KO_TEXT, 0, "Show the curve as text" },
    { "noout", KO_NOOUT, 0, "Do not write the curve" },
    { "param_enc", KO_ENCODING, 's', "How the curve is written: named_curve or explicit" },
    { "conv_form", KO_FORM, 's', "How points are written: uncompressed, compressed or hybrid" },
    { "no_seed", KO_NO_SEED, 0, "Leave out the seed of an explicit curve" },
    { "check", KO_CHECK, 0, "Check the curve" }, { "check_named", KO_CHECK, 0, "Check that it is one with a name" },
    OK_COMMON_OPTIONS
};

/* Read EC parameters from the file NAME. */
static int
ok_load_parameters (struct ok_key *k, const char *name, int form)
{
    int standard = !name, status = -1, found;
    FILE *f = standard ? stdin : fopen (name, "rb");
    struct ok_buf all = { 0 };
    ok_key_init (k);
    if (!f)
        return -1;
    int bad = ok_read_all (f, &all);
    if (!standard)
        fclose (f);
    const char *at = (char *) all.p, *end = at + all.n;
    struct ok_block block;
    while (!bad && status < 0 && form != OF_DER && (found = ok_next_pem (&at, end, &block)) != 0) {
        struct ok_der in = { block.der.p, block.der.n };
        if (found > 0 && !strcmp (block.label, "EC PARAMETERS"))
            status = ok_take_parameters (&in, k);
        ok_free (&block.der);
    }
    struct ok_der in = { all.p, all.n };
    if (!bad && status < 0 && form != OF_PEM)
        status = ok_take_parameters (&in, k);
    ok_free (&all);
    if (status < 0)
        ok_key_free (k);
    return status;
}

static int
os_ecparam (void)
{
    int option, in_form = OF_ANY, out_form = OF_PEM, noout = 0, text = 0, check = 0, form = -1, encoding = -1, make = 0,
        no_seed = 0;
    const char *in = NULL, *out = NULL, *name = NULL;
    while ((option = os_next (ok_ecparam_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_ecparam_options, "", "Show an elliptic curve, or make a key on it.");
        case KO_NAME: name = os_opt.arg; break;
        case KO_LIST:
            for (const struct ok_curve *c = ok_curves; c->name; c++)
                printf ("  %-10s: %s curve over a %d bit prime field\n", c->name, c->bits == 256 ? "X9.62/SECG" : "NIST/SECG",
                        c->bits);
            return 0;
        case KO_GENKEY: make = 1; break;
        case KO_IN: in = os_opt.arg; break;
        case KO_INFORM: in_form = os_opt.number; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_OUTFORM: out_form = os_opt.number; break;
        case KO_TEXT: text = 1; break;
        case KO_NOOUT: noout = 1; break;
        case KO_CHECK: check = 1; break;
        case KO_NO_SEED: no_seed = 1; break;
        case KO_FORM:
            if ((form = ok_choice (os_opt.arg, ok_form_names)) < 0)
                return 1;
            break;
        case KO_ENCODING:
            if ((encoding = ok_choice (os_opt.arg, ok_encoding_names)) < 0)
                return 1;
            break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (ok_open_out (out, make) < 0)
        return 1;
    struct ok_key k;
    if (name) {
        const struct ok_curve *curve = ok_curve_find (name);
        if (curve && curve->other && !strcmp (curve->other, name))
            fprintf (stderr, "using curve name %s instead of %s\n", curve->name, name);
        ok_key_init (&k);
        if (!curve || ok_set_curve (&k, curve) < 0) {
            if (ok_curve_elsewhere (name))
                fprintf (stderr, "%s: the curve %s is not supported\n", os_prog, name);
            else
                fputs ("unable to generate key\n", stderr);
            return 1;
        }
    } else if (ok_load_parameters (&k, in, in_form) < 0) {
        fprintf (stderr, "Unable to load parameters from %s\n", in ? in : "<NULL>");
        return 1;
    }
    if (encoding >= 0)
        k.explicit = encoding;
    if (form >= 0)
        k.base_form = form;
    k.no_seed |= no_seed;
    if (text) {
        fprintf (os_out, "EC-Parameters: (%d bit)\n", k.curve->bits);
        ok_show_curve (&k, 0);
    }
    if (check)
        fputs ("checking elliptic curve parameters: ok\n", stderr);
    if (!noout && !(make && out_form == OF_DER))
        ok_write_parameters (&k, out_form == OF_DER);
    int status = 0;
    if (make) {
        k.form = OK_UNCOMPRESSED;
        if (ok_make (&k) < 0) {
            fputs ("unable to generate key\n", stderr);
            status = 1;
        } else
            status = ok_write (&k, OW_OLD, out_form == OF_DER, NULL, NULL) < 0;
    }
    ok_key_free (&k);
    return status;
}

/* ---- genpkey ---- */

static const struct os_option ok_genpkey_options[] = {
    { "algorithm", KO_ALGORITHM, 's', "RSA, EC, ED25519 or X25519" },
    { "pkeyopt", KO_OPTION, 's', "NAME:VALUE, such as rsa_keygen_bits:3072 or ec_paramgen_curve:P-256" },
    { "paramfile", KO_PARAMFILE, 's', "Read the curve from this file" },
    { "genparam", KO_GENPARAM, 0, "Write the curve and make no key" }, { "out", KO_OUT, 's', "Write the key to this file" },
    { "outpubkey", KO_OUTPUBKEY, 's', "Write the public key to this file" },
    { "outform", KO_OUTFORM, 'F', "The form of the output: PEM or DER" },
    { "pass", KO_PASSOUT, 's', "Where the password for the new key comes from" },
    { "text", KO_TEXT, 0, "Show the numbers of the key" }, { "quiet", KO_QUIET, 0, "Do not show the work" },
    { "verbose", KO_VERBOSE, 0, "Show the work; the default" }, { "config", OK_IGNORED, 's', NULL }, OK_COMMON_OPTIONS
};

/* What the options -pkeyopt ask for. */
static int
ok_genpkey_option (struct ok_key *k, const char *text, long *bits, mbedtls_mpi *e)
{
    const char *value = strchr (text, ':');
    char *end;
    if (!value)
        return -1;
    size_t n = value++ - text;
#define IS(name) (n == sizeof name - 1 && !memcmp (text, name, n))
    if (k->type == OK_RSA && (IS ("rsa_keygen_bits") || IS ("bits"))) {
        *bits = strtol (value, &end, 10);
        return *end || end == value || *bits < 512 ? -1 : 0;
    }
    if (k->type == OK_RSA && (IS ("rsa_keygen_pubexp") || IS ("e"))) {
        int hex = value[0] == '0' && (value[1] | 32) == 'x';
        value += 2 * hex;
        return !*value || mbedtls_mpi_read_string (e, hex ? 16 : 10, value) ? -1 : 0;
    }
    if (k->type == OK_RSA && (IS ("rsa_keygen_primes") || IS ("primes"))) {
        if (!strcmp (value, "2"))
            return 0;
        fprintf (stderr, "%s: RSA keys with more than 2 primes are not supported\n", os_prog);
        return -1;
    }
    if (k->type == OK_EC && (IS ("ec_paramgen_curve") || IS ("group"))) {
        const struct ok_curve *curve = ok_curve_find (value);
        if (curve)
            return ok_set_curve (k, curve);
        if (ok_curve_elsewhere (value))
            fprintf (stderr, "%s: the curve %s is not supported\n", os_prog, value);
        k->curve = NULL;
        return 0;
    }
    if (k->type == OK_EC && (IS ("ec_param_enc") || IS ("encoding"))) {
        k->explicit = !strcmp (value, "explicit");
        return k->explicit || !strcmp (value, "named_curve") ? 0 : -1;
    }
#undef IS
    return -1;
}

static int
os_genpkey (void)
{
    static const char *const elsewhere[] = { "RSA-PSS", "DSA", "DH", "DHX", "X448", "ED448", "SM2", "HKDF", NULL };
    int option, out_form = OF_PEM, text = 0, quiet = 0, encrypted = 0, only_parameters = 0, n_options = 0;
    long bits = 2048;
    const char *out = NULL, *out_public = NULL, *pass = NULL, *file = NULL, *name = NULL;
    char **options = xmalloc (os_opt.argc * sizeof *options), *unused, *password = NULL;
    struct oc_cipher cipher;
    struct ok_key k;
    ok_key_init (&k);
    while ((option = os_next (ok_genpkey_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_genpkey_options, "", "Make a private key. -CIPHER encrypts it, as -aes256.");
        case OS_OTHER:
            if (ok_cipher_option (&cipher) < 0)
                return 1;
            encrypted = 1;
            break;
        case KO_ALGORITHM:
            if (file) {
                fputs ("Algorithm already set!\n", stderr);
                return 1;
            }
            name = os_opt.arg;
            break;
        case KO_OPTION: options[n_options++] = os_opt.arg; break;
        case KO_PARAMFILE:
            if (only_parameters)
                return os_usage ();
            file = os_opt.arg;
            break;
        case KO_GENPARAM:
            if (file)
                return os_usage ();
            only_parameters = 1;
            break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_OUTPUBKEY: out_public = os_opt.arg; break;
        case KO_OUTFORM: out_form = os_opt.number; break;
        case KO_PASSOUT: pass = os_opt.arg; break;
        case KO_TEXT: text = 1; break;
        case KO_QUIET: quiet = 1; break;
        case KO_VERBOSE: quiet = 0; break;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (file && ok_load_parameters (&k, file, OF_ANY) < 0) {
        fprintf (stderr, "Error reading parameter file %s\n", file);
        return 1;
    }
    if (name) {
        k.type = !strcasecmp (name, "RSA") ? OK_RSA : !strcasecmp (name, "EC") ? OK_EC : !strcasecmp (name, "ED25519") ? OK_ED25519
            : !strcasecmp (name, "X25519") ? OK_X25519 : OK_NOTHING;
        if (k.type == OK_NOTHING) {
            for (int i = 0; elsewhere[i]; i++)
                if (!strcasecmp (elsewhere[i], name) || !strncasecmp (name, "ML-", 3) || !strncasecmp (name, "SLH-", 4)) {
                    fprintf (stderr, "%s: keys of the kind %s are not supported\n", os_prog, name);
                    return 1;
                }
            fprintf (stderr, "Error initializing %s context\n", name);
            return 1;
        }
    }
    if (k.type == OK_NOTHING)
        return os_usage ();
    if (ok_passwords (NULL, pass, &unused, &password, "Error getting password") < 0)
        return 1;
    mbedtls_mpi e;
    mbedtls_mpi_init (&e);
    if (mbedtls_mpi_lset (&e, 65537))
        return 1;
    for (int i = 0; i < n_options; i++)
        if (ok_genpkey_option (&k, options[i], &bits, &e) < 0) {
            fprintf (stderr, "%s: Error setting %s parameter:\n", os_prog, options[i]);
            return 1;
        }
    int status = 1;
    if (k.type == OK_EC && !k.curve) {
        fprintf (stderr, "%s: Error generating EC key\n", os_prog);
        goto out;
    }
    if (only_parameters) {
        if (ok_open_out (out, 0) < 0)
            goto out;
        if (k.type != OK_EC) {
            fputs ("Error writing key(s)\n", stderr);
            goto out;
        }
        ok_write_parameters (&k, out_form == OF_DER);
        if (text) {
            fprintf (os_out, "EC-Parameters: (%d bit)\n", k.curve->bits);
            ok_show_curve (&k, 0);
        }
        status = 0;
        goto out;
    }
    if (k.type == OK_RSA) {
        ok_show_work = !quiet;
        if (ok_new_rsa (&k, bits, &e) < 0)
            goto out;
    } else if (ok_make (&k) < 0) {
        fprintf (stderr, "%s: Error generating %s key\n", os_prog, ok_type_name (&k));
        goto out;
    }
    /* A file that cannot be written is only a message, as with OpenSSL. */
    if (out_public) {
        if (ok_open_out (out_public, 1) < 0)
            fprintf (stderr, "Error writing to outpubkey: '%s'. Error: %s\n", out_public, strerror (errno));
        else {
            ok_write (&k, OW_PUBLIC, out_form == OF_DER, NULL, NULL);
            if (os_out != stdout && fclose (os_out)) {
                os_out = NULL;
                fputs ("Error writing key(s)\n", stderr);
                goto out;
            }
        }
        os_out = NULL;
    }
    if (ok_open_out (out, 1) < 0) {
        fprintf (stderr, "Error writing to outfile: '%s'. Error: %s\n", out, strerror (errno));
        os_out = NULL;
        status = 0;
        goto out;
    }
    /* DER comes without encryption, also as with OpenSSL. */
    if (ok_write (&k, ok_private_form (&k, out_form == OF_DER), out_form == OF_DER,
                  encrypted && out_form != OF_DER ? &cipher : NULL, password) < 0) {
        fputs ("Error writing key(s)\n", stderr);
        goto out;
    }
    if (text)
        ok_show (&k, 1, 0);
    status = 0;
out:
    ok_key_free (&k);
    mbedtls_mpi_free (&e);
    free (options);
    return status;
}

/* ---- how a key is used ---- */

/* An option NAME:VALUE about signatures or encryption. DIRECT is for
   pkeyutl, whose input may be a digest already. */
static int
ok_use_option (struct ok_use *use, const struct ok_key *k, const char *text, int direct, int encryption)
{
    const char *value = strchr (text, ':');
    if (!value)
        return -1;
    size_t n = value++ - text;
#define IS(name) (n == sizeof name - 1 && !memcmp (text, name, n))
    if (direct && !encryption && IS ("digest") && (k->type == OK_RSA || k->type == OK_EC)) {
        use->digest = od_find (value);
        return use->digest && use->digest->size && (k->type == OK_EC || ok_digest_oid (use->digest) != -1) ? 0 : -1;
    }
    if (k->type != OK_RSA)
        return k->type == OK_EC && !encryption && IS ("nonce-type") && !strcmp (value, "0") ? 0 : -1;
    if (IS ("rsa_padding_mode")) {
        if (!strcmp (value, "x931")) {
            fputs ("The padding of X9.31 is not supported\n", stderr);
            return -1;
        }
        if (!strcmp (value, "none") && !direct)
            return -1;
        use->padding = !strcmp (value, "pss") ? OP_PSS : !strcmp (value, "oaep") || !strcmp (value, "oeap") ? OP_OAEP
            : !strcmp (value, "none") ? OP_NONE : OP_PKCS1;
        return 0;
    }
    if (IS ("rsa_pss_saltlen") && !encryption && use->padding == OP_PSS) {
        use->salt = !strcmp (value, "digest") ? OK_SALT_DIGEST : !strcmp (value, "auto") ? OK_SALT_AUTO
            : !strcmp (value, "max") ? OK_SALT_MAX : !strcmp (value, "auto-digestmax") ? OK_SALT_AUTO_DIGEST : atol (value);
        return use->salt < OK_SALT_AUTO_DIGEST ? -1 : 0;
    }
    if (IS ("rsa_mgf1_md") && (use->padding == OP_PSS || use->padding == OP_OAEP))
        return (use->mask = od_find (value)) && use->mask->size ? 0 : -1;
    if (IS ("rsa_oaep_md") && encryption && use->padding == OP_OAEP)
        return (use->oaep = od_find (value)) && use->oaep->size ? 0 : -1;
    if (IS ("rsa_oaep_label") && encryption && use->padding == OP_OAEP)
        return (use->label = os_hex (value, &use->n_label)) ? 0 : -1;
#undef IS
    return -1;
}

/* Bytes in the way of a dump: offset, hexadecimal, characters. */
static void
ok_dump (const uint8_t *data, size_t n, int indent)
{
    int width = indent > 6 ? 16 - (indent - 3) / 4 : 16;
    for (size_t at = 0; at < n; at += width) {
        fprintf (os_out, "%*s%04zx - ", indent, "", at);
        for (int i = 0; i < width; i++)
            if (at + i < n)
                fprintf (os_out, "%02x%c", data[at + i], i == 7 ? '-' : ' ');
            else
                fputs ("   ", os_out);
        fputs ("  ", os_out);
        for (int i = 0; i < width && at + i < n; i++)
            putc (data[at + i] >= ' ' && data[at + i] <= '~' ? data[at + i] : '.', os_out);
        putc ('\n', os_out);
    }
}

/* ---- pkeyutl ---- */

static const struct os_option ok_pkeyutl_options[] = {
    { "sign", KO_SIGN, 0, "Sign the input; the default" }, { "verify", KO_VERIFY, 0, "Check a signature" },
    { "verifyrecover", KO_RECOVER, 0, "Show what a signature holds" }, { "encrypt", KO_ENCRYPT, 0, "Encrypt the input" },
    { "decrypt", KO_DECRYPT, 0, "Decrypt it" }, { "derive", KO_DERIVE, 0, "Make a shared secret" },
    { "in", KO_IN, 's', "Read this file" }, { "rawin", KO_RAWIN, 0, "The input is the data, not its digest" },
    { "digest", KO_DIGEST, 's', "The digest for -rawin" }, { "sigfile", KO_SIGFILE, 's', "The signature to check" },
    { "inkey", KO_KEY, 's', "The key" }, { "keyform", KO_INFORM, 'f', "The form of the key: PEM or DER" },
    { "pubin", KO_PUBIN, 0, "It is a public key" }, { "passin", KO_PASSIN, 's', "Where its password comes from" },
    { "peerkey", KO_PEER, 's', "The key of the other side, for -derive" },
    { "peerform", KO_PEERFORM, 'f', "The form of that key" },
    { "pkeyopt", KO_OPTION, 's', "NAME:VALUE, such as digest:sha256 or rsa_padding_mode:pss" },
    { "out", KO_OUT, 's', "Write this file" }, { "hexdump", KO_HEXDUMP, 0, "Show the output in hexadecimal" },
    { "rev", KO_REV, 0, "Turn the input around" }, { "asn1parse", KO_ELSEWHERE, 0, NULL }, { "certin", KO_CERT, 0, "The key is in this certificate" },
    { "encap", KO_ELSEWHERE, 0, NULL }, { "decap", KO_ELSEWHERE, 0, NULL }, { "kdf", KO_ELSEWHERE, 's', NULL },
    { "kdflen", KO_ELSEWHERE, 'p', NULL }, { "kemop", KO_ELSEWHERE, 's', NULL }, { "secret", KO_ELSEWHERE, 's', NULL },
    { "pkeyopt_passin", KO_ELSEWHERE, 's', NULL }, { "engine_impl", OK_IGNORED, 0, NULL }, { "config", OK_IGNORED, 's', NULL },
    OK_COMMON_OPTIONS
};

static int or_cert_key (const char *name, int form, struct ok_key *k);

static int
os_pkeyutl (void)
{
    int option, work = KO_SIGN, form = OF_ANY, peer_form = OF_ANY, public = 0, cert = 0, hexdump = 0, raw = 0, reverse = 0, n_options = 0;
    const char *in = NULL, *out = NULL, *key = NULL, *peer = NULL, *passin = NULL, *signature = NULL, *digest = NULL;
    char **options = xmalloc (os_opt.argc * sizeof *options), *password;
    while ((option = os_next (ok_pkeyutl_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ok_pkeyutl_options, "", "Sign, verify, encrypt, decrypt or share a secret with a key.");
        case KO_SIGN: case KO_VERIFY: case KO_RECOVER: case KO_ENCRYPT: case KO_DECRYPT: case KO_DERIVE: work = option; break;
        case KO_IN: in = os_opt.arg; break;
        case KO_OUT: out = os_opt.arg; break;
        case KO_KEY: key = os_opt.arg; break;
        case KO_INFORM: form = os_opt.number; break;
        case KO_PUBIN: public = 1, cert = 0; break;
        case KO_PASSIN: passin = os_opt.arg; break;
        case KO_PEER: peer = os_opt.arg; break;
        case KO_PEERFORM: peer_form = os_opt.number; break;
        case KO_SIGFILE: signature = os_opt.arg; break;
        case KO_OPTION: options[n_options++] = os_opt.arg; break;
        case KO_HEXDUMP: hexdump = 1; break;
        case KO_RAWIN: raw = 1; break;
        case KO_DIGEST: digest = os_opt.arg; break;
        case KO_REV: reverse = 1; break;
        case KO_CERT: cert = 1, public = 0; break;
        case KO_ELSEWHERE:
            fprintf (stderr, "%s: Option %s is not supported\n", os_prog, os_opt.argv[os_opt.at - 1 - (os_opt.arg != NULL)]);
            return 1;
        default: break;
        }
    if (os_no_extra ())
        return 1;
    if (!key) {
        fprintf (stderr, "%s: no private key given (-inkey parameter).\n", os_prog);
        return os_usage ();
    }
    if (work == KO_DERIVE && !peer) {
        fprintf (stderr, "%s: missing -peerkey option for -derive operation.\n", os_prog);
        return os_usage ();
    }
    if (ok_passwords (passin, NULL, &password, NULL, "Error getting password") < 0)
        return 1;
    struct ok_key k, other;
    struct ok_buf data = { 0 }, sig = { 0 }, made = { 0 };
    int status = 1, encryption = work == KO_ENCRYPT || work == KO_DECRYPT;
    ok_key_init (&other);
    if ((public || cert) && (work == KO_SIGN || work == KO_DECRYPT || work == KO_DERIVE)) {
        fprintf (stderr, "A private key is needed for this operation\n%s: Error loading key\n", os_prog);
        return 1;
    }
    if (cert ? or_cert_key (key, form, &k) < 0 : ok_load (&k, key, form, public, password, public ? "public key" : "") < 0) {
        fprintf (stderr, "%s: Error loading key\n", os_prog);
        return 1;
    }
    struct ok_use use = { .padding = OP_PKCS1, .salt = OK_SALT_AUTO_DIGEST };
    if (work == KO_VERIFY)
        use.salt = OK_SALT_AUTO;
    if (work == KO_RECOVER && k.type != OK_RSA) {
        fprintf (stderr, "%s: -verifyrecover can be used only with RSA\n", os_prog);
        goto out;
    }
    if (k.type == OK_ED25519 && digest) {
        fprintf (stderr, "%s: -digest (prehash) is not supported with ED25519\n", os_prog);
        goto out;
    }
    raw = raw || digest;
    if (raw && work != KO_SIGN && work != KO_VERIFY) {
        fprintf (stderr, "%s: -digest and -rawin can only be used with -sign or -verify\n", os_prog);
        os_usage ();
        goto out;
    }
    if (raw && k.type != OK_ED25519) {
        use.digest = od_find (digest ? digest : "sha256");
        if (!use.digest || !use.digest->size || (k.type == OK_RSA && ok_digest_oid (use.digest) == -1)) {
            fprintf (stderr, "%s: Error initializing context\n", os_prog);
            goto out;
        }
    }
    if (encryption ? k.type != OK_RSA : work == KO_DERIVE ? k.type != OK_EC && k.type != OK_X25519 : k.type == OK_X25519) {
        fprintf (stderr, "%s: Error initializing context\n", os_prog);
        goto out;
    }
    if (peer) {
        if (work != KO_DERIVE) {
            fprintf (stderr, "%s: -peerkey option not allowed without -derive.\n", os_prog);
            os_usage ();
            goto out;
        }
        if (ok_load (&other, peer, peer_form, 1, NULL, "peer key") < 0) {
            fprintf (stderr, "Error reading peer key %s\n%s: Error setting up peer key\n", peer, os_prog);
            goto out;
        }
        if (other.type != k.type)
            fprintf (stderr, "Type of peer public key: %s does not match type of private key: %s\n", ok_type_name (&other),
                     ok_type_name (&k));
        if (other.type != k.type || other.curve != k.curve) {
            fprintf (stderr, "%s: Error setting up peer key\n", os_prog);
            goto out;
        }
    }
    for (int i = 0; i < n_options; i++)
        if (ok_use_option (&use, &k, options[i], !raw, encryption) < 0) {
            fprintf (stderr, "%s: Can't set parameter \"%s\":\n", os_prog, options[i]);
            goto out;
        }
    if (signature && work != KO_VERIFY) {
        fprintf (stderr, "%s: Signature file specified for non verify\n", os_prog);
        goto out;
    }
    if (!signature && work == KO_VERIFY) {
        fprintf (stderr, "%s: No signature file specified for verify\n", os_prog);
        goto out;
    }
    if (work != KO_DERIVE && os_open_in (in) < 0)
        goto out;
    if (os_open_out (out) < 0)
        goto out;
    if (signature) {
        FILE *f = fopen (signature, "rb");
        if (!f || ok_read_all (f, &sig) < 0) {
            fprintf (stderr, f ? "Error reading signature data\n" : "Can't open signature file %s\n", signature);
            goto out;
        }
        fclose (f);
    }
    if (work != KO_DERIVE && ok_read_all (os_in, &data) < 0) {
        fputs ("Error reading input Data\n", stderr);
        goto out;
    }
    for (size_t i = 0; reverse && i < data.n / 2; i++) {
        uint8_t held = data.p[i];
        data.p[i] = data.p[data.n - 1 - i];
        data.p[data.n - 1 - i] = held;
    }
    if (raw && use.digest) {
        uint8_t sum[64];
        ok_digest (use.digest, data.p, data.n, sum);
        ok_free (&data);
        ok_put (&data, sum, use.digest->size);
    }
    if (work == KO_VERIFY) {
        status = 1 != ok_verify (&k, &use, data.p, data.n, sig.p, sig.n);
        fputs (status ? "Signature Verification Failure\n" : "Signature Verified Successfully\n", os_out);
        goto out;
    }
    int too_long = work == KO_SIGN && data.n > 64 && !raw && (k.type == OK_RSA || k.type == OK_EC);
    status = too_long || (work == KO_SIGN ? ok_sign (&k, &use, data.p, data.n, &made)
              : work == KO_RECOVER ? ok_rsa_recover (&k, &use, data.p, data.n, &made)
              : work == KO_ENCRYPT ? ok_rsa_encrypt (&k, &use, data.p, data.n, &made)
              : work == KO_DECRYPT ? ok_rsa_decrypt (&k, &use, data.p, data.n, &made) : ok_share (&k, &other, &made)) < 0;
    if (too_long)
        fprintf (stderr, "Error: The non-raw input data length %zu is too long - max supported hashed size is 64\n", data.n);
    else if (status)
        fputs ("Public Key operation error\n", stderr);
    else if (hexdump)
        ok_dump (made.p, made.n, 0);
    else
        fwrite (made.p, 1, made.n, os_out);
out:
    ok_free (&data);
    ok_free (&sig);
    ok_free (&made);
    ok_key_free (&k);
    ok_key_free (&other);
    free (options);
    return status;
}

#endif
