/* SPDX-License-Identifier: MIT */
/* The command x509 of the openssl builtin. */
#ifndef OPENSSL_X509_H
#define OPENSSL_X509_H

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
    { "req", OZ_REQ, 0, "The input is a request; make a certificate from it" },
    { "new", OZ_NEW, 0, "Make a certificate without any input" },
    { "x509toreq", OZ_TOREQ, 0, "Make a request from the certificate" },
    { "key", OZ_KEY, 's', "Sign with this private key, as its own issuer" }, { "signkey", OZ_KEY, 's', "The same" },
    { "keyform", OZ_KEYFORM, 'f', "Form of that key; PEM and DER are both tried" },
    { "force_pubkey", OZ_FORCE, 's', "Put this public key into the certificate" },
    { "CA", OZ_CA, 's', "The certificate of the issuer" }, { "CAform", OZ_NOTHING_VALUE, 's', NULL },
    { "CAkey", OZ_CAKEY, 's', "The private key of the issuer; else it is in the file of -CA" },
    { "CAkeyform", OZ_CAKEYFORM, 'f', "Form of that key" },
    { "CAserial", OZ_CASERIAL, 's', "The file with the last serial number" },
    { "CAcreateserial", OZ_CREATE, 0, "Make that file when it is not there" },
    { "set_serial", OZ_SETSERIAL, 's', "The serial number" },
    { "days", OZ_DAYS, 'i', "How many days the certificate is good; 30" },
    { "not_before", OZ_FROM, 's', "The first date, as YYYYMMDDHHMMSSZ or today" }, { "not_after", OZ_UNTIL, 's', "The last date, in the same form" },
    { "preserve_dates", OZ_PRESERVE, 0, "Keep the dates that are there" },
    { "subj", OZ_SETSUBJECT, 's', "The name, as /C=DE/O=Example/CN=example.org" }, { "set_subject", OZ_SETSUBJECT, 's', "The same" },
    { "set_issuer", OZ_SETISSUER, 's', "The name of the issuer, in that form" },
    { "extfile", OZ_EXTFILE, 's', "Add the extensions that this file describes" },
    { "extensions", OZ_EXTENSIONS, 's', "The section of that file" },
    { "copy_extensions", OZ_COPY, 's', "What to take over from the input: none, copy or copyall" },
    { "clrext", OZ_CLREXT, 0, "Drop the extensions that are there" },
    { "sigopt", OZ_SIGOPT, 's', "NAME:VALUE for the signature; may be given again" },
    { "CAkeyopt", OZ_REFUSED_VALUE, 's', NULL }, { "vfyopt", OZ_REFUSED_VALUE, 's', NULL }, { "badsig", OZ_BADSIG, 0, "Damage the signature, for tests" },
    { "trustout", OZ_TRUSTOUT, 0, "Write a trusted certificate, with its settings" },
    { "setalias", OZ_SETALIAS, 's', "Give it an alias" }, { "clrtrust", OZ_CLRTRUST, 0, "Forget the uses it is trusted for" },
    { "clrreject", OZ_CLRREJECT, 0, "Forget the uses it is rejected for" },
    { "addtrust", OZ_ADDTRUST, 's', "Trust it for this use; may be given again" },
    { "addreject", OZ_ADDREJECT, 's', "Reject it for this use; may be given again" },
    { NULL, 0, 0, NULL }
};

/* The serial number from the file NAME, which then has the next one. */
static int
oz_file_serial (struct ok_buf *serial, const char *name, int create)
{
    FILE *f = fopen (name, "r");
    char text[2100];
    serial->n = 0;
    if (!f && !create) {
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        return -1;
    }
    if (!f)
        om_random_serial (serial);
    else {
        size_t n = fgets (text, sizeof text, f) ? strspn (text, "0123456789abcdefABCDEF") : 0;
        fclose (f);
        if (!n || n % 2) {
            fprintf (stderr, "Unable to load number from %s\n", name);
            return -1;
        }
        text[n] = '\0';
        ok_put (serial, "", 1);
        for (size_t i = 0; i < n; i += 2) {
            unsigned int byte;
            sscanf (text + i, "%2x", &byte);
            uint8_t one = byte;
            ok_put (serial, &one, 1);
        }
        size_t i = serial->n;
        while (i-- > 0 && !++serial->p[i])
            ;
        size_t zeros = 0;
        while (zeros + 1 < serial->n && !serial->p[zeros] && !(serial->p[zeros + 1] & 0x80))
            zeros++;
        memmove (serial->p, serial->p + zeros, serial->n -= zeros);
    }
    if (!(f = fopen (name, "w"))) {
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        return -1;
    }
    for (size_t i = serial->n > 1 && !serial->p[0]; i < serial->n; i++)
        fprintf (f, "%02X", serial->p[i]);
    fputc ('\n', f);
    if (fclose (f)) {
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        return -1;
    }
    return 0;
}

/* Tell when a certificate that is signed anew has no trusted issuer now. */
static void
oz_warn (struct ox_cert *c)
{
    struct ov_store store = { 0 };
    struct ov_rules r = { .now = time (NULL), .names = OX_DEFAULT };
    struct ov_chain *chain = xmalloc (sizeof *chain);
    memset (chain, 0, sizeof *chain);
    chain->found.c = xmalloc ((OV_MOST + 4) * sizeof *chain->found.c);
    ov_append (chain, c);
    ov_store_open (&store, NULL, NULL, NULL);
    if (!ov_self_signed (c, &chain->f[0]) && !ov_find_trusted (&store, chain, &r, &chain->found))
        for (int error = 20; error <= 21; error++) {
            FILE *before = os_out;
            os_out = stderr;
            oz_show_name ("subject", c->subject, OX_DEFAULT);
            os_out = before;
            fprintf (stderr, "Error with certificate - error %d at depth 0\n%s\n", error,
                     error == 20 ? ov_error_text (20) : "unable to verify the first certificate");
        }
    ox_list_free (&chain->found);
    free (chain);
    ov_store_free (&store);
}

struct oz_state {
    struct ok_key key, forced, ca_key;
    struct ox_list input, ca;
    struct ox_cert request, made, output;
    struct oa_conf conf;
    struct om_new new;
    struct om_signer signer;
    struct ok_buf subject, issuer, serial, bytes, signer_spki, dates, trust, reject;
    char *password, **sign_options;
    int n_sign_options;
};

/* Change the trust settings as the options say. */
static void
oz_set_aux (struct ox_cert *c, const char *alias, int clear_trust, int clear_reject, const struct ok_buf *trust, const struct ok_buf *reject)
{
    struct ox_aux a;
    struct ok_buf t = { 0 }, r = { 0 }, b = { 0 };
    if (!c->aux.n && !alias && !trust->n && !reject->n)
        return;
    ox_aux_read ((struct ok_der) { c->aux.p, c->aux.n }, &a);
    if (alias) {
        a.alias = (struct ok_der) { (const uint8_t *) alias, strlen (alias) };
        a.has_alias = 1;
    }
    if (clear_trust)
        a.has_trust = 0;
    if (clear_reject)
        a.has_reject = 0;
    if (a.has_trust)
        ok_put (&t, a.trust.p, a.trust.n);
    if (a.has_reject)
        ok_put (&r, a.reject.p, a.reject.n);
    ok_put (&t, trust->p, trust->n);
    ok_put (&r, reject->p, reject->n);
    a.has_trust |= trust->n > 0;
    a.has_reject |= reject->n > 0;
    a.trust = (struct ok_der) { t.p, t.n };
    a.reject = (struct ok_der) { r.p, r.n };
    ox_aux_write (&b, &a);
    ok_free (&c->aux);
    ok_free (&t);
    ok_free (&r);
    c->aux = b;
}

static int
oz_run (struct oz_state *z)
{
    struct { int what; const char *argument; } shown[64];
    struct oz_view view = { .names = OX_DEFAULT };
    const char *alias = NULL;
    int trusted = 0, damage = 0, clear_trust = 0, clear_reject = 0;
    const char *in = NULL, *out = NULL, *host = NULL, *mail = NULL, *ip = NULL, *key = NULL, *forced = NULL, *ca = NULL, *ca_key = NULL,
               *ca_serial = NULL, *subject = NULL, *issuer = NULL, *extfile = NULL, *section = NULL, *pass_in = NULL;
    int option, in_form = OF_ANY, out_form = OF_PEM, noout = 0, n_shown = 0, check_end = 0, status = 1, req = 0, new = 0, to_request = 0,
        key_form = OF_ANY, ca_key_form = OF_ANY, create = 0, days_given = 0, preserve = 0, copy = -1, clear = 0;
    long end = 0;
    struct om_dates dates = { NULL, NULL, 30 };
    while ((option = os_next (oz_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (oz_options, "", "Show, convert or sign a certificate. -DIGEST is for the fingerprint or the signature, as -sha256.");
        case OS_OTHER:
            if (ov_digest_option (&view.digest, &view.digest_name) < 0)
                return 1;
            break;
        case OZ_IN: in = os_opt.arg; break;
        case OZ_INFORM: in_form = os_opt.number; break;
        case OZ_OUT: out = os_opt.arg; break;
        case OZ_OUTFORM: out_form = os_opt.number; break;
        case OZ_PASSIN: pass_in = os_opt.arg; break;
        case OZ_NOCERT:
        case OZ_NOOUT: noout = 1; break;
        case OZ_REQ: req = 1; break;
        case OZ_NEW: new = 1; break;
        case OZ_TOREQ: to_request = 1; break;
        case OZ_KEY: key = os_opt.arg; break;
        case OZ_KEYFORM: key_form = os_opt.number; break;
        case OZ_FORCE: forced = os_opt.arg; break;
        case OZ_CA: ca = os_opt.arg; break;
        case OZ_CAKEY: ca_key = os_opt.arg; break;
        case OZ_CAKEYFORM: ca_key_form = os_opt.number; break;
        case OZ_CASERIAL: ca_serial = os_opt.arg; break;
        case OZ_CREATE: create = 1; break;
        case OZ_SETSERIAL:
            if (om_option_serial (&z->serial, os_opt.arg) < 0)
                return os_usage ();
            break;
        case OZ_DAYS: dates.days = os_opt.number; days_given = 1; break;
        case OZ_FROM: dates.from = os_opt.arg; break;
        case OZ_UNTIL: dates.until = os_opt.arg; break;
        case OZ_PRESERVE: preserve = 1; break;
        case OZ_SETSUBJECT: subject = os_opt.arg; break;
        case OZ_SETISSUER: issuer = os_opt.arg; break;
        case OZ_EXTFILE: extfile = os_opt.arg; break;
        case OZ_EXTENSIONS: section = os_opt.arg; break;
        case OZ_COPY:
            if ((copy = om_copy_way (os_opt.arg, "")) < 0)
                return 1;
            break;
        case OZ_CLREXT: clear = 1; break;
        case OZ_SIGOPT: z->sign_options[z->n_sign_options++] = os_opt.arg; break;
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
        case OZ_TRUSTOUT: trusted = 1; break;
        case OZ_BADSIG: damage = 1; break;
        case OZ_SETALIAS: alias = os_opt.arg; trusted = 1; break;
        case OZ_CLRTRUST: clear_trust = 1; break;
        case OZ_CLRREJECT: clear_reject = 1; break;
        case OZ_ADDTRUST:
        case OZ_ADDREJECT: {
            struct ok_buf oid = { 0 };
            struct ok_buf *to = option == OZ_ADDTRUST ? &z->trust : &z->reject;
            if (oa_oid_bytes (os_opt.arg, &oid) < 0) {
                ok_free (&oid);
                fprintf (stderr, "%s: Invalid %s object value %s\n", os_prog, option == OZ_ADDTRUST ? "trust" : "reject", os_opt.arg);
                return os_usage ();
            }
            ok_put_tlv (to, OK_OID, oid.p, oid.n);
            ok_free (&oid);
            trusted = 1;
            break;
        }
        case OZ_REFUSED:
        case OZ_REFUSED_VALUE:
            fprintf (stderr, "%s: %s is not supported\n", os_prog, os_opt.argv[os_opt.at - 1 - (option == OZ_REFUSED_VALUE)]);
            return 1;
        default:
            for (int i = 0; option == OZ_EXT && i < n_shown; i++)
                if (shown[i].what == OZ_EXT) {  /* only the last one counts */
                    memmove (shown + i, shown + i + 1, (n_shown - i - 1) * sizeof *shown);
                    n_shown--;
                    break;
                }
            if (option >= OZ_TEXT && n_shown < 64) {
                shown[n_shown].what = option;
                shown[n_shown++].argument = os_opt.arg;
            }
        }
    if (os_no_extra ())
        return 1;
    char *none;
    const char *wrong = preserve && days_given ? "Cannot use -preserve_dates with -days option"
        : preserve && dates.from ? "Cannot use -preserve_dates with -not_before option"
        : preserve && dates.until ? "Cannot use -preserve_dates with -not_after option" : NULL;
    if (wrong) {
        fprintf (stderr, "%s\n", wrong);
        return 1;
    }
    if (ok_passwords (pass_in, NULL, &z->password, &none, "Error getting password") < 0)
        return 1;
    if (new) {
        wrong = in ? "The -in option cannot be used with -new" : req ? "The -req option cannot be used with -new"
            : !key && !forced ? "The -new option requires using the -key or -force_pubkey option"
            : !subject ? "The -new option requires a subject to be set using -subj" : NULL;
        if (wrong) {
            fprintf (stderr, "%s\n", wrong);
            return 1;
        }
    }
    if (key && ok_load (&z->key, key, key_form, 0, z->password, "") < 0)
        return 1;
    if (forced && ok_load (&z->forced, forced, key_form, 1, z->password, "explicitly set public key") < 0)
        return 1;
    if (ca && key) {
        fputs ("Cannot use both -key/-signkey and -CA option\n", stderr);
        return 1;
    }
    if (!ca) {
        if (ca_key)
            fputs ("Warning: ignoring -CAkey option since -CA option is not given\n", stderr);
        if (ca_serial)
            fputs ("Warning: ignoring -CAserial option since -CA option is not given\n", stderr);
        if (create)
            fputs ("Warning: ignoring -CAcreateserial option since -CA option is not given\n", stderr);
    } else if (!ca_key) {
        ca_key = ca;
    }
    if (subject && om_name_option (&z->subject, subject, 0) < 0)
        return 1;
    if (issuer && om_name_option (&z->issuer, issuer, 0) < 0)
        return 1;
    if (!extfile) {
        if (section)
            fputs ("Warning: ignoring -extensions option without -extfile\n", stderr);
    } else {
        if (oa_conf_load (&z->conf, extfile) < 0)
            return 1;
        if (!section)
            section = oa_conf_get (&z->conf, NULL, "extensions");
        if (!section)
            section = "default";
        struct om_context test = { &z->conf, NULL, NULL, NULL, 0 };
        if (om_section (&test, section, NULL, NULL) < 0) {
            fprintf (stderr, "Error checking extension section %s\n", section);
            return 1;
        }
    }
    if (to_request && !key) {
        fputs ("Must specify request signing key using -key\n", stderr);
        return 1;
    }
    struct ox_cert *c = NULL;
    if (req) {
        if (om_request_load (&z->request, in, in_form, "certificate request input") < 0)
            return 1;
        c = &z->request;
        int good = om_request_good (c, NULL);
        if (good < 0) {
            fputs (c->has_key ? "Error while verifying certificate request self-signature\n" : "Error unpacking public key from CSR\n", stderr);
            return 1;
        }
        if (!good) {
            fputs ("Certificate request self-signature did not match the contents\n", stderr);
            return 1;
        }
        fputs ("Certificate request self-signature ok\n", stderr);
        FILE *before = os_out;
        os_out = stderr;
        oz_show_name ("subject", c->subject, view.names);
        os_out = before;
    } else if (!new) {
        ox_password = z->password;
        if (ox_load (in, in_form, 1, "certificate", &z->input) < 0)
            return 1;
        c = z->input.c;
    }
    if (preserve && (req || new)) {
        fputs ("Warning: ignoring -preserve_dates option with -req or -new\n", stderr);
        preserve = 0;
    }
    if (copy > 0 && clear) {
        fputs ("Must not use -clrext together with -copy_extensions\n", stderr);
        return 1;
    }
    if (copy >= 0 && !req && !to_request)
        fputs ("Warning: ignoring -copy_extensions since neither -x509toreq nor -req is given\n", stderr);
    if (ca && ox_load (ca, OF_ANY, 1, "CA certificate", &z->ca) < 0)
        return 1;
    if (os_open_out (out) < 0)
        return 1;
    int making = req || new || ca || key;
    const struct ox_cert *by = ca ? z->ca.c : NULL;
    if (making || z->subject.n) {
        /* Gather the parts of the new certificate. */
        struct om_new *n = &z->new;
        if (z->subject.n || c)
            ok_put (&n->subject, z->subject.n ? z->subject.p : c->subject_all.p, z->subject.n ? z->subject.n : c->subject_all.n);
        if (forced)
            ok_put_public (&n->spki, &z->forced);
        else if (key)
            ok_put_public (&n->spki, &z->key);
        else
            ok_put (&n->spki, c->spki.p, c->spki.n);
        if (!clear && c && (req || to_request ? copy > 0 : 1))
            om_copy (n, c, to_request);
        if (making && !key && !ca) {
            fputs ("We need a private key to sign with, use -key or -CAkey or -CA with private key\n", stderr);
            return 1;
        }
    }
    struct om_context x = { &z->conf, &z->new, by, &z->signer_spki, to_request };
    int no_id = 0, no_authority = 0;
    if (to_request) {
        ok_put_public (&z->signer_spki, &z->key);
        if (extfile && om_section (&x, section, &no_id, &no_authority) < 0) {
            fprintf (stderr, "Error adding request extensions from section %s\n", section);
            return 1;
        }
        if (om_signer_open (&z->signer, &z->key, view.digest ? view.digest : od_find ("sha256"), z->sign_options, z->n_sign_options) < 0 ||
            om_request (&z->bytes, &z->signer, &z->new, NULL) < 0 || om_request_parse (&z->output, z->bytes.p, z->bytes.n) < 0)
            return 1;
    } else if (making) {
        struct ok_key *with = &z->key;
        if (ca) {
            if (ok_load (&z->ca_key, ca_key, ca_key_form, 0, z->password, "CA private key") < 0)
                return 1;
            with = &z->ca_key;
        }
        ok_put_public (&z->signer_spki, with);
        if (ca && (by->spki.n != z->signer_spki.n || memcmp (by->spki.p, z->signer_spki.p, by->spki.n))) {
            fputs ("CA certificate and CA private key do not match\n", stderr);
            return 1;
        }
        if (ca && !req && !new)
            oz_warn (c);
        if (z->issuer.n)
            ok_put (&z->new.issuer, z->issuer.p, z->issuer.n);
        else if (ca)
            ok_put (&z->new.issuer, by->subject_all.p, by->subject_all.n);
        else
            ok_put (&z->new.issuer, z->new.subject.p, z->new.subject.n);
        if (z->serial.n)
            ok_put (&z->new.serial, z->serial.p, z->serial.n);
        else if (ca && (ca_serial || create)) {
            char *name;
            const char *dot = strrchr (ca, '.');
            if (ca_serial)
                name = savestring (ca_serial);
            else if (asprintf (&name, "%.*s.srl", dot ? (int) (dot - ca) : (int) strlen (ca), ca) < 0)
                return 1;
            int bad = oz_file_serial (&z->new.serial, name, create) < 0;
            free (name);
            if (bad)
                return 1;
        } else if (!ca && !req && !new)
            ok_put (&z->new.serial, c->serial.p, c->serial.n);
        else
            om_random_serial (&z->new.serial);
        if (preserve && c && !req) {
            ok_put_tlv (&z->dates, c->from.tag, c->from.body.p, c->from.body.n);
            ok_put_tlv (&z->dates, c->until.tag, c->until.body.p, c->until.body.n);
            ok_wrap (&z->dates, 0, OK_SEQUENCE);
        } else if (om_put_dates (&z->dates, &dates) < 0)
            return 1;
        if (extfile && om_section (&x, section, &no_id, &no_authority) < 0) {
            fprintf (stderr, "Error adding extensions from section %s\n", section);
            return 1;
        }
        if (!ca && (z->new.spki.n != z->signer_spki.n || memcmp (z->new.spki.p, z->signer_spki.p, z->new.spki.n)))
            fputs ("Warning: Signature key and public key of cert do not match\n", stderr);
        if (om_default_ids (&x, no_id, no_authority) < 0 ||
            om_signer_open (&z->signer, with, view.digest ? view.digest : od_find ("sha256"), z->sign_options, z->n_sign_options) < 0 ||
            om_certificate (&z->bytes, &z->signer, &z->new, (struct ok_der) { z->dates.p, z->dates.n }) < 0 ||
            ox_cert_parse (&z->made, z->bytes.p, z->bytes.n, 0) < 0)
            return 1;
        c = &z->made;
    } else if (z->subject.n) {
        /* Without a key the name changes and the old signature stays. */
        ok_put (&z->new.issuer, z->issuer.n ? z->issuer.p : c->issuer_all.p, z->issuer.n ? z->issuer.n : c->issuer_all.n);
        ok_put (&z->new.serial, z->serial.n ? z->serial.p : c->serial.p, z->serial.n ? z->serial.n : c->serial.n);
        ok_put_tlv (&z->dates, c->from.tag, c->from.body.p, c->from.body.n);
        ok_put_tlv (&z->dates, c->until.tag, c->until.body.p, c->until.body.n);
        ok_wrap (&z->dates, 0, OK_SEQUENCE);
        ok_put (&z->signer_spki, c->spki.p, c->spki.n);
        if (extfile && om_section (&x, section, NULL, NULL) < 0) {
            fprintf (stderr, "Error adding extensions from section %s\n", section);
            return 1;
        }
        ok_put (&z->signer.algorithm, c->algorithm.p, c->algorithm.n);
        z->signer.old = c->signature;
        z->signer.inner = c->inner;
        if (om_certificate (&z->bytes, &z->signer, &z->new, (struct ok_der) { z->dates.p, z->dates.n }) < 0 ||
            ox_cert_parse (&z->made, z->bytes.p, z->bytes.n, 0) < 0)
            return 1;
        c = &z->made;
    }
    if (c == &z->made && z->input.n && z->input.c->aux.n)
        ok_put (&z->made.aux, z->input.c->aux.p, z->input.c->aux.n);
    if (alias || clear_trust || clear_reject || z->trust.n || z->reject.n)
        oz_set_aux (c, alias, clear_trust, clear_reject, &z->trust, &z->reject);
    if (to_request && !noout && (out_form == OF_DER || out_form == OF_PEM))
        om_write_request (&z->output, out_form == OF_DER, 0);
    for (int i = 0; i < n_shown; i++)
        if (!c->has_key && (shown[i].what == OZ_PUBKEY || shown[i].what == OZ_MODULUS)) {
            fputs ("Error getting public key\n", stderr);
            return 1;
        }
    if (damage && c->signature.n)
        ((uint8_t *) c->signature.p)[c->signature.n - 1] ^= 1;
    status = 0;
    /* The extensions that were asked for take the place of all in -text. */
    for (int i = 0; i < n_shown; i++)
        if (shown[i].what == OZ_EXT)
            ox_wanted = shown[i].argument;
    for (int i = 0; i < n_shown; i++)
        oz_show (c, shown[i].what, shown[i].argument, &view);
    if (check_end) {
        status = ov_seconds (&c->until) < time (NULL) + end;
        fprintf (os_out, "Certificate will %sexpire\n", status ? "" : "not ");
        return status;
    }
    const struct { const char *title, *text; int kind; } checks[] = { { "Hostname", host, 'h' }, { "Email", mail, 'm' }, { "IP", ip, 'i' } };
    for (int i = 0; i < 3; i++)
        if (checks[i].text) {
            int good = ov_is_for (c, checks[i].kind, checks[i].text);
            fprintf (os_out, "%s %s does%s match certificate\n", checks[i].title, checks[i].text, good ? "" : " NOT");
            status |= !good;
        }
    if (noout)
        return status;
    if (out_form != OF_DER && out_form != OF_PEM) {
        fputs ("Bad output format specified for outfile\n", stderr);
        status = 1;
    } else if (to_request)
        ;                               /* written before the rest */
    else if (out_form == OF_DER)
        fwrite (c->der.p, 1, c->der.n, os_out);
    else if (trusted) {
        struct ok_buf both = { 0 };
        ok_put (&both, c->der.p, c->der.n);
        if (c->aux.n)
            ok_put (&both, c->aux.p, c->aux.n);
        ok_write_pem ("TRUSTED CERTIFICATE", NULL, &both);
        ok_free (&both);
    } else
        ok_write_pem ("CERTIFICATE", NULL, &c->der);
    return status;
}

static int
os_x509 (void)
{
    struct oz_state z;
    memset (&z, 0, sizeof z);
    ok_key_init (&z.key);
    ok_key_init (&z.forced);
    ok_key_init (&z.ca_key);
    z.sign_options = xmalloc (os_opt.argc * sizeof *z.sign_options);
    int status = oz_run (&z);
    ok_key_free (&z.key);
    ok_key_free (&z.forced);
    ok_key_free (&z.ca_key);
    ox_list_free (&z.input);
    ox_list_free (&z.ca);
    ox_free (&z.request);
    ox_free (&z.made);
    ox_free (&z.output);
    oa_conf_free (&z.conf);
    om_free (&z.new);
    ok_free (&z.signer.algorithm);
    ok_free (&z.subject);
    ok_free (&z.issuer);
    ok_free (&z.serial);
    ok_free (&z.bytes);
    ok_free (&z.signer_spki);
    ok_free (&z.dates);
    ok_free (&z.trust);
    ok_free (&z.reject);
    om_forget (z.password);
    free (z.sign_options);
    return status;
}

#endif
