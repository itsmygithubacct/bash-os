/* SPDX-License-Identifier: MIT */
/* The command storeutl of the openssl builtin: list the certificates, keys
   and revocation lists of a file or folder. */
#ifndef OPENSSL_STOREUTL_H
#define OPENSSL_STOREUTL_H

#include <dirent.h>

enum { OST_OUT = 10, OST_PASSIN, OST_NOOUT, OST_TEXT, OST_CERTS, OST_KEYS, OST_CRLS, OST_R, OST_SUBJECT, OST_ISSUER, OST_SERIAL,
       OST_FINGER, OST_ALIAS };

static const struct os_option or_store_options[] = {
    { "certs", OST_CERTS, 0, "Only certificates" }, { "keys", OST_KEYS, 0, "Only private keys" },
    { "crls", OST_CRLS, 0, "Only revocation lists" }, { "text", OST_TEXT, 0, "Show all of each" },
    { "noout", OST_NOOUT, 0, "No PEM blocks, only what is there" }, { "r", OST_R, 0, "Also read the files of a folder" },
    { "out", OST_OUT, 's', "File to write" }, { "passin", OST_PASSIN, 's', "Password of keys" },
    { "subject", OST_SUBJECT, 's', "In a folder: only files with the hash of this name" },
    { "issuer", OST_ISSUER, 's', NULL }, { "serial", OST_SERIAL, 's', NULL },
    { "fingerprint", OST_FINGER, 's', NULL }, { "alias", OST_ALIAS, 's', NULL }, { NULL, 0, 0, NULL }
};

struct or_store {
    int only, text, noout, deep, bad;
    char *password;
    const char *hash;                   /* files of a folder whose names begin so */
};

static void
or_store_head (int indent, int n, const char *what, const char *name)
{
    printf ("%*s%d: %s%s%s\n", indent, "", n, what, name ? ": " : "", name ? name : "");
}

/* One object in DER; LABEL is that of its PEM block, or empty. 1 when it was
   shown, 2 for a certificate or list that is not wanted. A key that is not
   wanted counts as not known, as in OpenSSL. */
static int
or_store_one (struct or_store *s, int indent, int n, const char *label, const struct ok_buf *der, const char *name)
{
    struct ox_cert cert;
    struct ol_crl list;
    struct ok_key key;
    int only = s->only, any = !*label;
    if ((any || ox_is_cert_label (label)) && !ox_cert_parse (&cert, der->p, der->n, *label == 'T' ? 2 : 0)) {
        if (only && only != OST_CERTS) {
            ox_free (&cert);
            return 2;
        }
        or_store_head (indent, n, "Certificate", NULL);
        if (s->text)
            ox_show_cert (&cert, 0, 0);
        if (!s->noout)
            o7_write_block ("CERTIFICATE", &cert.der);
        ox_free (&cert);
        return 1;
    }
    if ((any || !strcmp (label, "X509 CRL")) && !ol_parse (&list, der->p, der->n)) {
        if (only && only != OST_CRLS) {
            ol_free (&list);
            return 2;
        }
        or_store_head (indent, n, "CRL", NULL);
        if (s->text)
            ol_show_text (&list, OX_DEFAULT);
        if (!s->noout)
            o7_write_block ("X509 CRL", &list.der);
        ol_free (&list);
        return 1;
    }
    size_t size = strlen (label);
    int private = any || (size >= 11 && !strcmp (label + size - 11, "PRIVATE KEY"));
    for (int public = 0; public < 2; public++) {
        if (public ? only || !(any || (size >= 10 && !strcmp (label + size - 10, "PUBLIC KEY"))) : !private || (only && only != OST_KEYS))
            continue;
        ok_key_init (&key);
        if (ok_from_der (&key, der->p, der->n, public, &s->password, name) >= 0) {
            or_store_head (indent, n, public ? "Public key" : "Pkey", NULL);
            if (s->text)
                ok_show (&key, !public, 0);
            if (!s->noout)
                ok_write (&key, public ? OW_PUBLIC : OW_PRIVATE, 0, NULL, NULL);
            ok_key_free (&key);
            return 1;
        }
        ok_key_free (&key);
    }
    return 0;
}

static int or_store_list (struct or_store *s, const char *name, int indent);

static int
or_store_folder (struct or_store *s, const char *name, DIR *d, int indent)
{
    int n = 0;
    struct dirent *e;
    size_t end = strlen (name);
    while ((e = readdir (d))) {
        const char *rest = e->d_name;
        if (*rest == '.')
            continue;
        if (s->hash) {
            if (strncmp (rest, s->hash, 8) || rest[8] != '.')
                continue;
            rest += 9;
            int is_list = *rest == 'r';
            if ((s->only == OST_CERTS && is_list) || (s->only == OST_CRLS && !is_list))
                continue;
            rest += is_list;
            if (!*rest || strspn (rest, "0123456789") != strlen (rest))
                continue;
        }
        char *path = xmalloc (end + strlen (e->d_name) + 2);
        sprintf (path, "%s%s%s", name, end && name[end - 1] == '/' ? "" : "/", e->d_name);
        or_store_head (indent, n++, "Name", path);
        if (s->deep) {
            if (or_store_list (s, path, indent + 2) < 0)
                s->bad = 1;
        }
        free (path);
    }
    return n;
}

/* Returns how many parts of NAME are not known or not wanted, or -1 when it
   cannot be read or searched. */
static int
or_store_list (struct or_store *s, const char *name, int indent)
{
    struct ok_buf all = { 0 };
    int n = 0, failed = 0;
    if (indent > 60)
        return -1;
    DIR *d = opendir (name);
    if (d) {
        n = or_store_folder (s, name, d, indent);
        closedir (d);
    } else if (s->hash)
        return -1;                      /* only a folder can be searched */
    else {
        FILE *f = fopen (name, "rb");
        if (!f) {
            fflush (stdout);
            fprintf (stderr, "Couldn't open file or uri %s\n", name);
            return -1;
        }
        failed = ok_read_all (f, &all) < 0;
        fclose (f);
        const char *at = (char *) all.p, *end = at + all.n;
        struct ok_block block;
        int found, blocks = 0;
        while (all.n && (found = ok_next_pem (&at, end, &block)) != 0) {
            blocks++;
            if (found > 0) {
                int good = 1;
                if (*block.dek) {
                    const char *pass = s->only && s->only != OST_KEYS ? NULL : ok_need_password (&s->password, name);
                    good = pass && !ok_decrypt_pem (&block, pass);
                }
                good = good ? or_store_one (s, indent, n, block.label, &block.der, name) : 0;
                n += good == 1;
                failed += !good;
            }
            ok_free (&block.der);
        }
        if (!blocks && all.n) {
            struct ok_key key;
            struct ox_list certs = { 0 };
            ok_key_init (&key);
            int open = op_unpack (&all, &s->password, &key, &certs);
            if (open < 0) {
                int good = or_store_one (s, indent, 0, "", &all, name);
                n = good == 1;
                failed = !good;
            }
            if (open > 0 && key.type && (!s->only || s->only == OST_KEYS)) {
                or_store_head (indent, n++, "Pkey", NULL);
                if (s->text)
                    ok_show (&key, 1, 0);
                if (!s->noout)
                    ok_write (&key, OW_PRIVATE, 0, NULL, NULL);
            }
            for (int i = 0; open > 0 && i < certs.n && (!s->only || s->only == OST_CERTS); i++) {
                or_store_head (indent, n++, "Certificate", NULL);
                if (s->text)
                    ox_show_cert (&certs.c[i], 0, 0);
                if (!s->noout)
                    o7_write_block ("CERTIFICATE", &certs.c[i].der);
            }
            failed |= !open;
            ok_key_free (&key);
            ox_list_free (&certs);
        }
        ok_free (&all);
    }
    if (n || indent) {
        fflush (stdout);
        fprintf (os_out, "%*sTotal found: %d\n", indent, "", n);
        fflush (os_out);
    }
    return failed;
}

static int
os_storeutl (void)
{
    struct or_store s = { 0 };
    const char *word = NULL, *out = NULL, *passin = NULL, *subject = NULL, *issuer = NULL, *serial = NULL;
    char hash[12];
    int option, other = 0, status = 1;
    while ((option = os_next (or_store_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (or_store_options, "file", "List what a file or folder holds.");
        case OS_OTHER:
            word = os_opt.other;
            break;
        case OST_CERTS: case OST_KEYS: case OST_CRLS:
            if (s.only) {
                fprintf (stderr, "%s: only one search type can be given.\n", os_prog);
                return 1;
            }
            s.only = option;
            break;
        case OST_TEXT: s.text = 1; break;
        case OST_NOOUT: s.noout = 1; break;
        case OST_R: s.deep = 1; break;
        case OST_OUT: out = os_opt.arg; break;
        case OST_PASSIN: passin = os_opt.arg; break;
        case OST_SUBJECT: subject = os_opt.arg; break;
        case OST_ISSUER: issuer = os_opt.arg; break;
        case OST_SERIAL: serial = os_opt.arg; break;
        case OST_FINGER: case OST_ALIAS: other = 1; break;
        default: break;
        }
    int rest = os_opt.argc - os_opt.at;
    if (rest != 1) {
        if (rest)
            fprintf (stderr, "%s: Extra argument after URI: \"%s\"\n", os_prog, os_opt.argv[os_opt.at + 1]);
        else
            fprintf (stderr, "%s: Missing argument: URI\n", os_prog);
        return os_usage ();
    }
    const char *name = os_opt.argv[os_opt.at];
    if (word && !od_find (word)) {
        fprintf (stderr, "%s: Unknown option or message digest: %s\n", os_prog, word);
        return os_usage ();
    }
    if (!issuer != !serial) {
        fprintf (stderr, "%s: both -issuer and -serial must be given.\n", os_prog);
        return 1;
    }
    if (issuer || other) {
        fprintf (stderr, "%s: the store scheme doesn't support the given search criteria.\n", os_prog);
        return 1;
    }
    if (subject) {
        struct om_name parsed = { 0 };
        struct ok_buf made = { 0 };
        struct ok_der whole, body;
        if (om_name_parse (&parsed, subject, 1) < 0) {
            om_name_free (&parsed);
            return 1;
        }
        om_name_put (&made, &parsed, 0);
        om_name_free (&parsed);
        struct ok_der from = { made.p, made.n };
        ok_next (&from, &body, &whole);
        snprintf (hash, sizeof hash, "%08lx", (unsigned long) ox_name_hash (body, whole, 0));
        ok_free (&made);
        s.hash = hash;
    }
    if (passin && !(s.password = os_password (passin))) {
        fputs ("Error getting passwords\n", stderr);
        return 1;
    }
    if (os_open_out (out) >= 0)
        status = or_store_list (&s, name, 0);
    if (status < 0 || (!status && s.bad))
        status = 1;
    op_wipe (s.password);
    return status > 255 ? 255 : status;
}

#endif
