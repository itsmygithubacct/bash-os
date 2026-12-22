/* SPDX-License-Identifier: MIT */
/* The command ca of the openssl builtin: a small authority that keeps a text
   database of the certificates it made, and lists of the revoked ones. */
#ifndef OPENSSL_CA_H
#define OPENSSL_CA_H

/* The columns of the database. */
enum { OB_KIND, OB_UNTIL, OB_REVOKED, OB_SERIAL, OB_FILE, OB_NAME, OB_COLUMNS };

struct ob_row { char *at[OB_COLUMNS]; };

struct ob_base { char *file; struct ob_row *rows; int n, unique; };

static void
ob_row_free (struct ob_row *row)
{
    for (int i = 0; i < OB_COLUMNS; i++)
        free (row->at[i]);
}

static void
ob_base_free (struct ob_base *base)
{
    for (int i = 0; i < base->n; i++)
        ob_row_free (&base->rows[i]);
    free (base->rows);
    free (base->file);
    memset (base, 0, sizeof *base);
}

static struct ob_row *
ob_base_add (struct ob_base *base, const char *kind, const char *until, const char *serial, const char *name)
{
    base->rows = xrealloc (base->rows, (base->n + 1) * sizeof *base->rows);
    struct ob_row *row = &base->rows[base->n++];
    row->at[OB_KIND] = savestring (kind);
    row->at[OB_UNTIL] = savestring (until);
    row->at[OB_REVOKED] = savestring ("");
    row->at[OB_SERIAL] = savestring (serial);
    row->at[OB_FILE] = savestring ("unknown");
    row->at[OB_NAME] = savestring (name);
    return row;
}

/* Take one line apart; a backslash keeps a tab in its column. */
static int
ob_base_line (struct ob_base *base, const char *line)
{
    struct ob_row row = { { NULL } };
    int column = 0;
    char *text = xmalloc (strlen (line) + 1), *to = text;
    for (;; line++) {
        if (*line == '\\' && line[1] == '\t')
            *to++ = *++line;
        else if (*line && *line != '\t')
            *to++ = *line;
        else {
            *to = '\0';
            if (column < OB_COLUMNS)
                row.at[column] = savestring (text);
            column++;
            to = text;
            if (!*line)
                break;
        }
    }
    free (text);
    if (column != OB_COLUMNS) {
        ob_row_free (&row);
        return -1;
    }
    base->rows = xrealloc (base->rows, (base->n + 1) * sizeof *base->rows);
    base->rows[base->n++] = row;
    return 0;
}

static const char *
ob_no_zeros (const char *serial)
{
    while (*serial == '0' && serial[1])
        serial++;
    return serial;
}

static struct ob_row *
ob_find_serial (const struct ob_base *base, const char *serial)
{
    for (int i = 0; i < base->n; i++)
        if (!strcasecmp (ob_no_zeros (base->rows[i].at[OB_SERIAL]), ob_no_zeros (serial)))
            return &base->rows[i];
    return NULL;
}

/* A time of the database, or -1. Long years only where LONG_YEAR allows. */
static long
ob_base_time (const char *text, int long_year)
{
    return !long_year && strlen (text) != 13 ? -1 : om_time (text);
}

static int
ob_base_check (const struct ob_base *base)
{
    for (int i = 0; i < base->n; i++) {
        char *const *at = base->rows[i].at;
        const char *p = at[OB_SERIAL];
        if (*at[OB_KIND] != 'R' && *at[OB_REVOKED]) {
            fprintf (stderr, "entry %d: not revoked yet, but has a revocation date\n", i + 1);
            return -1;
        }
        if (*at[OB_KIND] == 'R') {
            char *date = savestring (at[OB_REVOKED]);
            date[strcspn (date, ",")] = '\0';
            int bad = ob_base_time (date, 0) == -1;
            if (bad)
                fprintf (stderr, "invalid revocation date %s\n in entry %d\n", date, i + 1);
            free (date);
            if (bad)
                return -1;
        }
        if (om_time (at[OB_UNTIL]) == -1) {
            fprintf (stderr, "entry %d: invalid expiry date\n", i + 1);
            return -1;
        }
        p += *p == '-';
        if (strlen (p) % 2 || !*p) {
            fprintf (stderr, "entry %d: bad serial number length (%d)\n", i + 1, (int) strlen (p));
            return -1;
        }
        for (; *p; p++)
            if (!isxdigit ((unsigned char) *p)) {
                fprintf (stderr, "entry %d: bad char 0%o '%c' in serial number\n", i + 1, (unsigned char) *p, *p);
                return -1;
            }
    }
    return 0;
}

static int
ob_base_unique (const struct ob_base *base)
{
    for (int name = 0; name < 1 + base->unique; name++)
        for (int i = 1; i < base->n; i++)
            for (int j = 0; j < i; j++) {
                const struct ob_row *a = &base->rows[j], *b = &base->rows[i];
                if (name ? *a->at[OB_KIND] == 'V' && *b->at[OB_KIND] == 'V' && !strcmp (a->at[OB_NAME], b->at[OB_NAME])
                         : !strcasecmp (ob_no_zeros (a->at[OB_SERIAL]), ob_no_zeros (b->at[OB_SERIAL]))) {
                    fprintf (stderr, "Error creating %s index:(2,%d,%d)\n", name ? "name" : "serial number", j, i);
                    return -1;
                }
            }
    return 0;
}

/* Read the database FILE. UNIQUE is what the configuration says, or -1. */
static int
ob_base_load (struct ob_base *base, const char *file, int unique)
{
    struct oa_conf more;
    char *line = NULL, *name;
    size_t room = 0;
    ssize_t n;
    int bad = 0;
    FILE *f = fopen (file, "r");
    base->file = savestring (file);
    if (!f) {
        fprintf (stderr, "Problem with index file: %s (could not load/parse file)\n", file);
        return -1;
    }
    while (!bad && (n = getline (&line, &room, f)) > 0) {
        if (line[n - 1] == '\n')
            line[--n] = '\0';
        if (*line != '#')
            bad = strlen (line) != (size_t) n || ob_base_line (base, line) < 0;
    }
    bad |= ferror (f);
    fclose (f);
    free (line);
    if (bad) {
        fprintf (stderr, "Problem with index file: %s (could not load/parse file)\n", file);
        return -1;
    }
    /* What the file beside it says goes before the configuration. */
    base->unique = unique != 0;
    if (asprintf (&name, "%s.attr", file) < 0)
        return -1;
    if (!access (name, R_OK) && !oa_conf_load (&more, name)) {
        const char *text = oa_conf_get (&more, NULL, "unique_subject");
        if (text)
            base->unique = strchr ("0fFnN", *text) == NULL || !*text;
        oa_conf_free (&more);
    }
    free (name);
    return 0;
}

static void
ob_base_put (const struct ob_base *base, FILE *f)
{
    for (int i = 0; i < base->n; i++)
        for (int j = 0; j < OB_COLUMNS; j++) {
            for (const char *p = base->rows[i].at[j]; *p; p++) {
                if (*p == '\t')
                    fputc ('\\', f);
                fputc (*p, f);
            }
            fputc (j + 1 < OB_COLUMNS ? '\t' : '\n', f);
        }
}

/* The new contents of a file are first written beside it, as NAME.new; then
   the file is kept as NAME.old and the new one takes its place. */
static FILE *
ob_new_open (const char *name)
{
    char *new;
    if (asprintf (&new, "%s.new", name) < 0)
        return NULL;
    FILE *f = fopen (new, "w");
    if (!f)
        fprintf (stderr, "Can't open \"%s\" for writing, %s\n", new, strerror (errno));
    free (new);
    return f;
}

static int
ob_new_close (FILE *f, const char *name)
{
    if (!ferror (f) && !fclose (f))
        return 0;
    fprintf (stderr, "%s.new: %s\n", name, strerror (errno));
    return -1;
}

static int
ob_new_use (const char *name)
{
    char *new = NULL, *old = NULL;
    int bad = asprintf (&new, "%s.new", name) < 0 || asprintf (&old, "%s.old", name) < 0;
    if (!bad && rename (name, old) && errno != ENOENT) {
        fprintf (stderr, "Unable to rename %s to %s: %s\n", name, old, strerror (errno));
        bad = 1;
    }
    if (!bad && rename (new, name)) {
        fprintf (stderr, "Unable to rename %s to %s: %s\n", new, name, strerror (errno));
        rename (old, name);
        bad = 1;
    }
    free (new);
    free (old);
    return bad ? -1 : 0;
}

static int
ob_base_write (const struct ob_base *base)
{
    char *more;
    int bad = asprintf (&more, "%s.attr", base->file) < 0;
    FILE *f = bad ? NULL : ob_new_open (base->file);
    if (f) {
        ob_base_put (base, f);
        bad = ob_new_close (f, base->file) < 0;
    }
    if (f && !bad && (f = ob_new_open (more))) {
        fprintf (f, "unique_subject = %s\n", base->unique ? "yes" : "no");
        bad = ob_new_close (f, more) < 0;
    }
    free (more);
    return !f || bad ? -1 : 0;
}

static int
ob_base_use (const struct ob_base *base)
{
    char *more;
    if (asprintf (&more, "%s.attr", base->file) < 0)
        return -1;
    int bad = ob_new_use (base->file) < 0 || ob_new_use (more) < 0;
    free (more);
    return bad ? -1 : 0;
}

/* ---- numbers in files ---- */

static char *
ob_hex_of (struct ok_der n)
{
    while (n.n > 1 && !n.p[0])
        n.p++, n.n--;
    char *text = xmalloc (2 * n.n + 1), *to = text;
    for (size_t i = 0; i < n.n; i++)
        to += sprintf (to, "%02X", n.p[i]);
    *to = '\0';
    return text;
}

/* The body of an INTEGER from the file NAME; with CREATE a random one when
   there is no file. */
static int
ob_number_load (struct ok_buf *number, const char *name, int create)
{
    char text[2100];
    FILE *f = fopen (name, "r");
    if (!f) {
        if (create && errno == ENOENT) {
            om_random_serial (number);
            return 0;
        }
        fprintf (stderr, "%s: %s\n", name, strerror (errno));
        return -1;
    }
    size_t n = fgets (text, sizeof text, f) ? strspn (text, "0123456789abcdefABCDEF") : 0;
    fclose (f);
    if (!n || n % 2) {
        fprintf (stderr, "Unable to load number from %s\n", name);
        return -1;
    }
    number->n = 0;
    ok_put (number, "", 1);
    for (size_t i = 0; i < n; i += 2) {
        unsigned int byte;
        sscanf (text + i, "%2x", &byte);
        uint8_t one = byte;
        ok_put (number, &one, 1);
    }
    size_t zeros = 0;
    while (zeros + 1 < number->n && !number->p[zeros] && !(number->p[zeros + 1] & 0x80))
        zeros++;
    memmove (number->p, number->p + zeros, number->n -= zeros);
    return 0;
}

static void
ob_number_next (struct ok_buf *number)
{
    size_t i = number->n;
    while (i-- > 0 && !++number->p[i])
        ;
    /* A carry into the bit of the sign, or out of the top. */
    if (number->p[0] & 0x80 || i == (size_t) -1) {
        ok_put (number, "", 1);
        memmove (number->p + 1, number->p, number->n - 1);
        number->p[0] = i == (size_t) -1 ? 1 : 0;
    }
}

static int
ob_number_write (const struct ok_buf *number, const char *name)
{
    FILE *f = ob_new_open (name);
    if (!f)
        return -1;
    char *text = ob_hex_of ((struct ok_der) { number->p, number->n });
    fprintf (f, "%s\n", text);
    free (text);
    return ob_new_close (f, name);
}

/* ---- certificates ---- */

enum { OU_VERBOSE = 10, OU_QUIET, OU_OUTDIR, OU_IN, OU_INFORM, OU_INFILES, OU_OUT, OU_DATEOPT, OU_NOTEXT, OU_BATCH, OU_SS_CERT, OU_CONFIG,
       OU_NAME, OU_POLICY, OU_SUBJ, OU_UTF8, OU_CREATE, OU_RANDOM, OU_FROM, OU_UNTIL, OU_DAYS, OU_EXTENSIONS, OU_EXTFILE, OU_PRESERVE,
       OU_NO_MAIL, OU_MD, OU_KEYFILE, OU_KEYFORM, OU_PASSIN, OU_KEY, OU_CERT, OU_SELFSIGN, OU_SIGOPT, OU_GENCRL, OU_VALID, OU_STATUS,
       OU_UPDATE, OU_CRLEXTS, OU_REASON, OU_HOLD, OU_COMPROMISE, OU_CA_COMPROMISE, OU_CRL_FROM, OU_CRL_UNTIL, OU_CRLDAYS, OU_CRLHOURS,
       OU_CRLSEC, OU_REVOKE, OU_CERTFORM, OU_NOTHING, OU_NOTHING_VALUE, OU_REFUSED, OU_REFUSED_VALUE };

static const struct os_option ou_options[] = {
    { "verbose", OU_VERBOSE, 0, "Tell each step" }, { "quiet", OU_QUIET, 0, "Take back -verbose" },
    { "config", OU_CONFIG, 's', "The configuration file" }, { "name", OU_NAME, 's', "The section of it; else what default_ca says" },
    { "section", OU_NAME, 's', "The same" }, { "in", OU_IN, 's', "The request" }, { "inform", OU_INFORM, 'F', "Form of the request" },
    { "infiles", OU_INFILES, 0, "All that follows are files with requests" },
    { "ss_cert", OU_SS_CERT, 's', "Take name and key from this self-signed certificate" }, { "spkac", OU_REFUSED_VALUE, 's', NULL },
    { "out", OU_OUT, 's', "Write the certificates or the list to this file" },
    { "outdir", OU_OUTDIR, 's', "Where each certificate goes, as SERIAL.pem" }, { "notext", OU_NOTEXT, 0, "Write certificates without text" },
    { "batch", OU_BATCH, 0, "Ask nothing" }, { "dateopt", OU_DATEOPT, 's', "How to show dates: rfc_822 or iso_8601" },
    { "policy", OU_POLICY, 's', "The section with the rules for names" }, { "subj", OU_SUBJ, 's', "Use this name, as /C=DE/CN=example.org" },
    { "utf8", OU_UTF8, 0, "The name is UTF-8" }, { "create_serial", OU_CREATE, 0, "Start at a random number when there is no serial file" },
    { "rand_serial", OU_RANDOM, 0, "A random serial number each time" }, { "multivalue-rdn", OU_NOTHING, 0, NULL },
    { "startdate", OU_FROM, 's', "The first date, as YYYYMMDDHHMMSSZ or today" }, { "not_before", OU_FROM, 's', "The same" },
    { "enddate", OU_UNTIL, 's', "The last date, in the same form" }, { "not_after", OU_UNTIL, 's', "The same" },
    { "days", OU_DAYS, 'p', "How many days a certificate is good" }, { "extensions", OU_EXTENSIONS, 's', "The section with the extensions" },
    { "extfile", OU_EXTFILE, 's', "The file with them; else the configuration" },
    { "preserveDN", OU_PRESERVE, 0, "Keep the order of the name" }, { "noemailDN", OU_NO_MAIL, 0, "Leave mail addresses out of the name" },
    { "md", OU_MD, 's', "The digest to sign with" }, { "keyfile", OU_KEYFILE, 's', "The private key of the authority" },
    { "keyform", OU_KEYFORM, 'f', "Form of that key" }, { "passin", OU_PASSIN, 's', "Where its password comes from" },
    { "key", OU_KEY, 's', "Its password; others can see it, so better use -passin" },
    { "cert", OU_CERT, 's', "The certificate of the authority" }, { "certform", OU_CERTFORM, 'f', "Form of that certificate" },
    { "selfsign", OU_SELFSIGN, 0, "Sign with the key of the request itself" },
    { "sigopt", OU_SIGOPT, 's', "NAME:VALUE for the signature; may be given again" }, { "vfyopt", OU_REFUSED_VALUE, 's', NULL },
    { "gencrl", OU_GENCRL, 0, "Make a list of the revoked certificates" }, { "crlexts", OU_CRLEXTS, 's', "The section with the extensions of the list" },
    { "crldays", OU_CRLDAYS, 'p', "Days until the next list" }, { "crlhours", OU_CRLHOURS, 'p', "Hours until then" },
    { "crlsec", OU_CRLSEC, 'p', "Seconds until then" }, { "crl_lastupdate", OU_CRL_FROM, 's', "The date of the list" },
    { "crl_nextupdate", OU_CRL_UNTIL, 's', "The date of the next one" }, { "revoke", OU_REVOKE, 's', "Revoke the certificate in this file" },
    { "crl_reason", OU_REASON, 's', "Why: keyCompromise, superseded and others" }, { "crl_hold", OU_HOLD, 's', "Hold it, with this instruction" },
    { "crl_compromise", OU_COMPROMISE, 's', "The key is known to others since this date" },
    { "crl_CA_compromise", OU_CA_COMPROMISE, 's', "The same of the key of an authority" },
    { "valid", OU_VALID, 's', "Put the certificate in this file into the database" }, { "status", OU_STATUS, 's', "Tell what the database says of a serial number" },
    { "updatedb", OU_UPDATE, 0, "Mark the certificates that are over" }, { "msie_hack", OU_REFUSED, 0, NULL },
    { "engine", OU_NOTHING_VALUE, 's', NULL }, { "rand", OU_NOTHING_VALUE, 's', NULL }, { "writerand", OU_NOTHING_VALUE, 's', NULL },
    { NULL, 0, 0, NULL }
};

struct ou_state {
    struct oa_conf conf, more;
    struct ob_base base;
    struct ok_key key;
    struct ox_list ca, other;
    struct ok_buf ca_spki, serial, crl_number, subj;
    struct ok_buf *made;
    int n_made;
    char *password, **sign_options;
    int n_sign_options;
    const char *section, *policy, *from, *until, *extensions, *outdir, *subject;
    const struct od_digest *digest;
    unsigned long names, parts;
    long days;
    int batch, verbose, iso, utf8, preserve, mail, copy, selfsign, random, plain_names;
};

/* The name as the database has it, /C=DE/CN=x. */
static char *
ou_name_text (struct ok_der name)
{
    char *text = NULL;
    size_t n;
    FILE *before = os_out;
    if (!(os_out = open_memstream (&text, &n)))
        os_out = before;
    else {
        ox_show_name (name, 0, 0);
        fclose (os_out);
        os_out = before;
    }
    return text ? text : savestring ("");
}

static const char *
ou_get (struct ou_state *s, const char *name)
{
    return oa_conf_get (&s->conf, s->section, name);
}

static const char *
ou_need (struct ou_state *s, const char *name)
{
    const char *text = ou_get (s, name);
    if (!text)
        fprintf (stderr, "variable lookup failed for %s::%s\n", s->section, name);
    return text;
}

/* One line of the name, with its type. */
static void
ou_show_field (const struct ox_field *f)
{
    char number[300];
    int n = fprintf (stderr, "%s", oa_object (f->oid, OA_FULL, number, sizeof number));
    fprintf (stderr, "%*s:", n < 22 ? 22 - n : 0, "");
    if (f->tag == 0x13)
        fputs ("PRINTABLE:'", stderr);
    else if (f->tag == 0x14)
        fputs ("T61STRING:'", stderr);
    else if (f->tag == 0x16)
        fputs ("IA5STRING:'", stderr);
    else if (f->tag == 0x1c)
        fputs ("UNIVERSALSTRING:'", stderr);
    else
        fprintf (stderr, "ASN.1 %2d:'", f->tag);
    for (size_t i = 0; i < f->body.n; i++) {
        int c = (signed char) f->body.p[i];
        if (c >= ' ' && c <= '~')
            fputc (c, stderr);
        else if (c < 0)
            fprintf (stderr, "\\0x%02X", (unsigned int) c);
        else
            fprintf (stderr, "^%c", c + '@');
    }
    fputs ("'\n", stderr);
}

static int
ou_is_mail (const struct ox_field *f)
{
    static const uint8_t mail[] = { 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01 };
    return f->oid.n == sizeof mail && !memcmp (f->oid.p, mail, sizeof mail);
}

static char *
ou_text (struct ok_der x)
{
    char *text = xmalloc (x.n + 1);
    memcpy (text, x.p, x.n);
    text[x.n] = '\0';
    return text;
}

static void
ou_put_field (struct ok_buf *b, const struct ox_field *f)
{
    size_t start = b->n;
    ok_put_tlv (b, OK_OID, f->oid.p, f->oid.n);
    ok_put_tlv (b, f->tag, f->body.p, f->body.n);
    ok_wrap (b, start, OK_SEQUENCE);
    ok_wrap (b, start, OA_SET);
}

/* Make the name for the certificate from the N fields F by the policy. */
static int
ou_by_policy (struct ou_state *s, const struct ox_field *f, int n, struct ok_buf *out)
{
    struct ox_field *own = NULL;
    int n_own = 0, bad = 0;
    struct ok_der issuer = { NULL, 0 };
    if (s->ca.n)
        issuer = s->ca.c[0].subject;
    if (issuer.n && (n_own = ox_name_fields (issuer, &own)) < 0)
        return -1;
    for (int i = 0; !bad && i < s->conf.n; i++) {
        const struct oa_value *v = &s->conf.values[i];
        if (!v->name || strcmp (v->section, s->policy))
            continue;
        struct ok_buf oid = { 0 };
        int found = 0;
        if (!oa_find_name (v->name) || oa_oid_bytes (v->name, &oid) < 0) {
            fprintf (stderr, "%s:unknown object type in 'policy' configuration\n", v->name);
            ok_free (&oid);
            bad = 1;
            break;
        }
        for (int j = 0; !bad && (j < n || !found); j++) {
            int here = j < n && f[j].oid.n == oid.n && !memcmp (f[j].oid.p, oid.p, oid.n);
            if (j < n && !here)
                continue;
            found |= here;
            if (!strcmp (v->value, "optional"))
                ;
            else if (!strcmp (v->value, "supplied")) {
                if (!here) {
                    fprintf (stderr, "The %s field needed to be supplied and was missing\n", v->name);
                    bad = 1;
                }
            } else if (!strcmp (v->value, "match")) {
                if (!here) {
                    fprintf (stderr, "The mandatory %s field was missing\n", v->name);
                    bad = 1;
                } else {
                    const struct ox_field *last = NULL;
                    int same = 0;
                    for (int k = 0; k < n_own && !same; k++)
                        if (own[k].oid.n == oid.n && !memcmp (own[k].oid.p, oid.p, oid.n)) {
                            last = &own[k];
                            same = last->body.n == f[j].body.n && !memcmp (last->body.p, f[j].body.p, last->body.n);
                        }
                    if (!last) {
                        fprintf (stderr, "The %s field does not exist in the CA certificate,\nthe 'policy' is misconfigured\n", v->name);
                        bad = 1;
                    } else if (!same) {
                        char *a = ou_text (last->body), *b = ou_text (f[j].body);
                        fprintf (stderr, "The %s field is different between\nCA certificate (%s) and the request (%s)\n", v->name, a, b);
                        free (a);
                        free (b);
                        bad = 1;
                    }
                }
            } else {
                fprintf (stderr, "%s:invalid type in 'policy' configuration\n", v->value);
                bad = 1;
            }
            if (!bad && here)
                ou_put_field (out, &f[j]);
            if (j >= n)
                break;
        }
        ok_free (&oid);
    }
    free (own);
    ok_wrap (out, 0, OK_SEQUENCE);
    return bad ? -1 : 0;
}

/* Leave mail addresses out of the name B. */
static void
ou_drop_mail (struct ok_buf *b)
{
    struct ok_der in = { b->p, b->n }, name;
    struct ox_field *f;
    struct ok_buf new = { 0 };
    ok_take (&in, OK_SEQUENCE, &name);
    int n = ox_name_fields (name, &f);
    if (n < 0)
        return;
    for (int i = 0; i < n; i++)
        if (!ou_is_mail (&f[i]))
            ou_put_field (&new, &f[i]);
    free (f);
    ok_wrap (&new, 0, OK_SEQUENCE);
    ok_free (b);
    *b = new;
}

static void
ou_show_row (const struct ob_row *row)
{
    char *const *at = row->at;
    int kind = *at[OB_KIND];
    fprintf (stderr, "The matching entry has the following details\nType          :%s\n",
             kind == 'E' ? "Expired" : kind == 'R' ? "Revoked" : kind == 'V' ? "Valid" : "\ninvalid type, Database error");
    if (kind == 'R')
        fprintf (stderr, "Was revoked on:%s\n", *at[OB_REVOKED] ? at[OB_REVOKED] : "undef");
    fprintf (stderr, "Expires on    :%s\nSerial Number :%s\nFile name     :%s\nSubject Name  :%s\n", at[OB_UNTIL], at[OB_SERIAL], at[OB_FILE],
             at[OB_NAME]);
}

/* Read an answer. 1 is yes, 0 no, -1 the end of the input. */
static int
ou_answer (void)
{
    char line[25];
    fflush (stderr);
    if (!fgets (line, sizeof line, stdin))
        return -1;
    return *line == 'y' || *line == 'Y';
}

/* Certify what C asks for. Returns 1 when it is made, 0 when not, -1 when
   that ends the command. */
static int
ou_certify (struct ou_state *s, struct ox_cert *c, int from_cert)
{
    struct om_new new = { 0 };
    struct om_signer signer = { 0 };
    struct ox_cert cert = { 0 };
    struct ok_buf made = { 0 }, dates = { 0 }, own = { 0 };
    struct ox_field *f = NULL;
    char *name = NULL, *serial = NULL;
    int result = -1, n;
    if (s->verbose && !from_cert) {
        FILE *before = os_out;
        os_out = stderr;
        om_show_request (c, OX_DEFAULT, 0);
        os_out = before;
    }
    fputs ("Check that the request matches the signature\n", stderr);
    if (!c->has_key) {
        fputs ("error unpacking public key\n", stderr);
        return -1;
    }
    ok_put_public (&own, &c->key);
    if (s->selfsign && (own.n != s->ca_spki.n || memcmp (own.p, s->ca_spki.p, own.n))) {
        fputs ("Certificate request and CA private key do not match\n", stderr);
        result = 0;
        goto out;
    }
    if ((from_cert ? ov_signed_by (c, &c->key) : om_request_good (c, NULL)) <= 0) {
        fprintf (stderr, "Signature did not match the certificate%s\n", from_cert ? "" : " request");
        result = 0;
        goto out;
    }
    fputs ("Signature ok\n", stderr);

    struct ok_der asked = c->subject, whole = c->subject_all;
    if (s->subject) {
        s->subj.n = 0;
        if (om_name_option (&s->subj, s->subject, s->utf8) < 0)
            goto out;
        struct ok_der in = whole = (struct ok_der) { s->subj.p, s->subj.n };
        ok_take (&in, OK_SEQUENCE, &asked);
    }
    if ((n = ox_name_fields (asked, &f)) < 0)
        goto out;
    if (s->plain_names) {
        fputs ("The Subject's Distinguished Name is as follows\n", stderr);
        for (int i = 0; i < n; i++)
            if (s->mail || !ou_is_mail (&f[i]))
                ou_show_field (&f[i]);
    }
    if (ou_by_policy (s, f, n, &new.subject) < 0)
        goto out;
    if (s->preserve) {
        new.subject.n = 0;
        ok_put (&new.subject, whole.p, whole.n);
    }
    if (s->verbose)
        fputs ("Everything appears to be ok, creating and signing the certificate\n", stderr);

    ok_put (&new.serial, s->serial.p, s->serial.n);
    ok_put (&new.spki, c->spki.p, c->spki.n);
    if (s->selfsign)
        ok_put (&new.issuer, new.subject.p, new.subject.n);
    else
        ok_put (&new.issuer, s->ca.c[0].subject_all.p, s->ca.c[0].subject_all.n);
    long now = time (NULL), from = s->from && strcmp (s->from, "today") ? om_time (s->from) : now;
    long until = !s->until ? now + s->days * 86400 : strcmp (s->until, "today") ? om_time (s->until) : now;
    if (from == -1 || until == -1) {
        fprintf (stderr, "%s date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ\n", from == -1 ? "start" : "end");
        goto out;
    }
    if (until < from)
        fputs ("Warning: end date before start date\n", stderr);
    om_put_time (&dates, from);
    om_put_time (&dates, until);
    ok_wrap (&dates, 0, OK_SEQUENCE);

    /* The extensions of the request must not replace those of the authority. */
    struct om_context x = { s->more.n ? &s->more : &s->conf, &new, s->selfsign ? NULL : s->ca.c, &s->ca_spki, 0 };
    int no_id = 0, no_authority = 0;
    if (s->extensions) {
        if (om_section (&x, s->extensions, &no_id, &no_authority) < 0) {
            fprintf (stderr, "ERROR: adding extensions %s %s\n", s->more.n ? "from file, section" : "in section", s->extensions);
            goto out;
        }
        if (s->verbose)
            fprintf (stderr, "Successfully added extensions from %s\n", s->more.n ? "file." : "config");
    }
    for (int i = 0; s->copy && i < c->n_ext; i++) {
        const struct ox_ext *e = &c->ext[i];
        if (om_find (&new, e->number)) {
            if (s->copy == 1)
                continue;
            om_remove (&new, e->number);
        }
        om_add (&new, e->oid, e->critical, e->value.p, e->value.n);
    }
    if (!s->mail)
        ou_drop_mail (&new.subject);
    struct ok_der in = { new.subject.p, new.subject.n }, body;
    ok_take (&in, OK_SEQUENCE, &body);
    if (!body.n) {
        fputs ("the subject name is empty\n", stderr);
        goto out;
    }
    if (s->verbose)
        fputs ("The subject name appears to be ok, checking database for clashes\n", stderr);
    name = ou_name_text (body);
    serial = ob_hex_of ((struct ok_der) { s->serial.p, s->serial.n });
    const struct ob_row *clash = NULL;
    for (int i = 0; s->base.unique && !clash && i < s->base.n; i++)
        if (*s->base.rows[i].at[OB_KIND] == 'V' && !strcmp (s->base.rows[i].at[OB_NAME], name))
            clash = &s->base.rows[i];
    if (clash)
        fprintf (stderr, "ERROR:There is already a certificate for %s\n", name);
    else if ((clash = ob_find_serial (&s->base, serial)))
        fprintf (stderr, "ERROR:Serial number %s has already been issued,\n      check the database/serial_file for corruption\n", serial);
    if (clash) {
        ou_show_row (clash);
        goto out;
    }

    if (!s->digest && s->key.type != OK_ED25519)
        fprintf (stderr, "%s:error: the digest is not known\n", os_prog);
    if ((!s->digest && s->key.type != OK_ED25519) ||
        om_signer_open (&signer, &s->key, s->digest, s->sign_options, s->n_sign_options) < 0)
        goto out;
    if (!s->plain_names) {
        /* These details come before the key identifiers and the version. */
        if (om_certificate (&made, &signer, &new, (struct ok_der) { dates.p, dates.n }) < 0 || ox_cert_parse (&cert, made.p, made.n, 0) < 0)
            goto out;
        FILE *before = os_out;
        os_out = stderr;
        cert.version = 0;
        fputs ("Certificate Details:\n", stderr);
        ox_show_cert (&cert, s->names, s->parts | OX_NO_SIGDUMP | OX_NO_SIGNAME);
        os_out = before;
        ox_free (&cert);
        memset (&cert, 0, sizeof cert);
    }
    if (om_default_ids (&x, no_id, no_authority) < 0 ||
        om_certificate (&made, &signer, &new, (struct ok_der) { dates.p, dates.n }) < 0 || ox_cert_parse (&cert, made.p, made.n, 0) < 0)
        goto out;
    FILE *before = os_out;
    os_out = stderr;
    fputs ("Certificate is to be certified until ", stderr);
    ox_show_time (&cert.until, s->iso);
    os_out = before;
    fprintf (stderr, " (%ld days)\n", s->until ? (until - now) / 86400 : s->days);
    if (!s->batch) {
        fputs ("Sign the certificate? [y/n]:", stderr);
        int answer = ou_answer ();
        if (answer < 1) {
            fprintf (stderr, "CERTIFICATE WILL NOT BE CERTIFIED%s\n", answer ? ": I/O error" : "");
            result = 0;
            goto out;
        }
    }
    char *end = ou_text (cert.until.body);
    ob_base_add (&s->base, "V", end, serial, name);
    free (end);
    s->made = xrealloc (s->made, (s->n_made + 1) * sizeof *s->made);
    s->made[s->n_made++] = made;
    memset (&made, 0, sizeof made);
    result = 1;
out:
    free (f);
    free (name);
    free (serial);
    ok_free (&own);
    ok_free (&made);
    ok_free (&dates);
    ok_free (&signer.algorithm);
    ox_free (&cert);
    om_free (&new);
    return result;
}

static void
ou_write_cert (const struct ok_buf *der, int text)
{
    struct ox_cert c;
    if (text && !ox_cert_parse (&c, der->p, der->n, 0)) {
        ox_show_cert (&c, 0, 0);
        ox_free (&c);
    }
    ok_write_pem ("CERTIFICATE", NULL, der);
}

/* ---- lists of revoked certificates ---- */

static const char *const ou_reasons[] = { "unspecified", "keyCompromise", "CACompromise", "affiliationChanged", "superseded", "cessationOfOperation",
    "certificateHold", "removeFromCRL", "holdInstruction", "keyTime", "CAkeyTime", NULL };

/* Add an extension with the object NUMBER to B. */
static void
ou_put_ext (struct ok_buf *b, const char *number, const struct ok_buf *value)
{
    size_t start = b->n;
    om_put_oid (b, number);
    ok_put_tlv (b, OK_OCTETS, value->p, value->n);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* The entry for a row of the database. Returns 1 when it has extensions. */
static int
ou_put_revoked (struct ok_buf *out, const struct ob_row *row, int entry)
{
    char *text = savestring (row->at[OB_REVOKED]), *reason = strchr (text, ','), *more = NULL;
    struct ok_buf ext = { 0 }, value = { 0 };
    size_t start = out->n;
    int which = -1, status = -1;
    if (reason)
        *reason++ = '\0';
    if (reason && (more = strchr (reason, ',')))
        *more++ = '\0';
    long at = ob_base_time (text, 0);
    if (at == -1) {
        fprintf (stderr, "invalid revocation date %s\n", text);
        goto out;
    }
    if (reason) {
        for (which = 0; ou_reasons[which] && strcasecmp (ou_reasons[which], reason); which++)
            ;
        if (!ou_reasons[which]) {
            fprintf (stderr, "invalid reason code %s\n", reason);
            goto out;
        }
        if (which >= 8 && !more) {
            fprintf (stderr, "missing %s\n", which == 8 ? "hold instruction" : "compromised time");
            goto out;
        }
        uint8_t code = which == 7 ? 8 : which == 8 ? 6 : which == 9 ? 1 : which == 10 ? 2 : which;
        ok_put_tlv (&value, 0x0a, &code, 1);
        ou_put_ext (&ext, "2.5.29.21", &value);
        value.n = 0;
        if (which == 8) {
            if (om_put_oid (&value, more) < 0) {
                fprintf (stderr, "invalid object identifier %s\n", more);
                goto out;
            }
            ou_put_ext (&ext, "2.5.29.23", &value);
        } else if (which > 8) {
            if (strlen (more) != 15 || om_time (more) == -1) {
                fprintf (stderr, "invalid compromised time %s\n", more);
                goto out;
            }
            ok_put_tlv (&value, 0x18, more, 15);
            ou_put_ext (&ext, "2.5.29.24", &value);
        }
        ok_wrap (&ext, 0, OK_SEQUENCE);
    }
    struct ok_buf serial = { 0 };
    const char *p = row->at[OB_SERIAL];
    ok_put (&serial, "", 1);
    for (; *p && p[1]; p += 2) {
        unsigned int byte;
        sscanf (p, "%2x", &byte);
        uint8_t one = byte;
        ok_put (&serial, &one, 1);
    }
    size_t zeros = 0;
    while (zeros + 1 < serial.n && !serial.p[zeros] && !(serial.p[zeros + 1] & 0x80))
        zeros++;
    ok_put_tlv (out, OK_INTEGER, serial.p + zeros, serial.n - zeros);
    ok_free (&serial);
    om_put_time (out, at);
    ok_put (out, ext.p, ext.n);
    ok_wrap (out, start, OK_SEQUENCE);
    status = reason != NULL;
out:
    if (status < 0)
        fprintf (stderr, " in entry %d\n", entry);
    free (text);
    ok_free (&ext);
    ok_free (&value);
    return status;
}

static int
ou_by_serial (const void *a, const void *b)
{
    const char *p = ob_no_zeros ((*(const struct ob_row *const *) a)->at[OB_SERIAL]);
    const char *q = ob_no_zeros ((*(const struct ob_row *const *) b)->at[OB_SERIAL]);
    size_t n = strlen (p), m = strlen (q);
    return n != m ? (n > m) - (n < m) : strcasecmp (p, q);
}

static int
ou_make_list (struct ou_state *s, const char *extensions, long from, long until, const char *number_file)
{
    struct ok_buf b = { 0 }, list = { 0 }, value = { 0 };
    struct om_new new = { 0 };
    struct om_signer signer = { 0 };
    struct om_context x = { &s->conf, &new, s->ca.n ? s->ca.c : NULL, &s->ca_spki, 0 };
    int status = -1, second = 0, n = 0;
    const struct ob_row **rows = xmalloc ((s->base.n + 1) * sizeof *rows);
    if (s->verbose)
        fputs ("making CRL\n", stderr);
    if (!s->digest && s->key.type != OK_ED25519) {
        fprintf (stderr, "%s:error: the digest is not known\n", os_prog);
        goto out;
    }
    if (om_signer_open (&signer, &s->key, s->digest, s->sign_options, s->n_sign_options) < 0)
        goto out;
    for (int i = 0; i < s->base.n; i++)
        if (*s->base.rows[i].at[OB_KIND] == 'R')
            rows[n++] = &s->base.rows[i];
    qsort (rows, n, sizeof *rows, ou_by_serial);
    for (int i = 0; i < n; i++) {
        int one = ou_put_revoked (&list, rows[i], (int) (rows[i] - s->base.rows) + 1);
        if (one < 0)
            goto out;
        second |= one;
    }
    if (extensions && om_section (&x, extensions, NULL, NULL) < 0) {
        fprintf (stderr, "ERROR: adding extensions from section %s\n", extensions);
        goto out;
    }
    if (number_file) {
        struct ok_buf oid = { 0 };
        ok_put_tlv (&value, OK_INTEGER, s->crl_number.p, s->crl_number.n);
        oa_oid_bytes ("2.5.29.20", &oid);
        om_add (&new, (struct ok_der) { oid.p, oid.n }, 0, value.p, value.n);
        ok_free (&oid);
        ob_number_next (&s->crl_number);
        if (ob_number_write (&s->crl_number, number_file) < 0)
            goto out;
    }
    if (s->verbose)
        fputs ("signing CRL\n", stderr);
    if (second || new.n_ext)
        ok_put_small (&b, 1);
    ok_put (&b, signer.algorithm.p, signer.algorithm.n);
    ok_put (&b, s->ca.c[0].subject_all.p, s->ca.c[0].subject_all.n);
    om_put_time (&b, from);
    om_put_time (&b, until);
    if (n) {
        ok_wrap (&list, 0, OK_SEQUENCE);
        ok_put (&b, list.p, list.n);
    }
    if (new.n_ext) {
        size_t start = b.n;
        om_put_extensions (&b, &new);
        ok_wrap (&b, start, 0xa0);
    }
    ok_wrap (&b, 0, OK_SEQUENCE);
    if (om_sign (&signer, &b) < 0)
        goto out;
    ok_write_pem ("X509 CRL", NULL, &b);
    if (number_file && ob_new_use (number_file) < 0)
        goto out;
    status = 0;
out:
    free (rows);
    ok_free (&b);
    ok_free (&list);
    ok_free (&value);
    ok_free (&signer.algorithm);
    om_free (&new);
    return status;
}

/* ---- the state of certificates ---- */

/* What stands in the database for a revocation now, or NULL. */
static char *
ou_revoked_text (int option, const char *more)
{
    const char *reason = NULL;
    char *text, now[20];
    time_t t = time (NULL);
    struct tm tm;
    if (option == OU_REASON) {
        for (int i = 0; i < 8 && !reason; i++)
            if (!strcasecmp (ou_reasons[i], more))
                reason = ou_reasons[i];
        if (!reason) {
            fprintf (stderr, "Unknown CRL reason %s\n", more);
            return NULL;
        }
        more = NULL;
    } else if (option == OU_HOLD) {
        struct ok_buf oid = { 0 };
        int bad = oa_oid_bytes (more, &oid) < 0;
        ok_free (&oid);
        if (bad) {
            fprintf (stderr, "Invalid object identifier %s\n", more);
            return NULL;
        }
        reason = "holdInstruction";
    } else if (option) {
        if (strlen (more) != 15 || om_time (more) == -1) {
            fprintf (stderr, "Invalid time format %s. Need YYYYMMDDHHMMSSZ\n", more);
            return NULL;
        }
        reason = option == OU_COMPROMISE ? "keyTime" : "CAkeyTime";
    }
    strftime (now, sizeof now, "%y%m%d%H%M%SZ", gmtime_r (&t, &tm));
    if (asprintf (&text, "%s%s%s%s%s", now, reason ? "," : "", reason ? reason : "", more ? "," : "", more ? more : "") < 0)
        return NULL;
    return text;
}

/* Revoke the certificate C, or only enter it when VALID. */
static int
ou_revoke (struct ou_state *s, const struct ox_cert *c, int option, const char *more, int valid)
{
    char *name = ou_name_text (c->subject), *serial = ob_hex_of (c->serial);
    struct ob_row *row = ob_find_serial (&s->base, serial);
    int status = -1;
    if (!row) {
        fprintf (stderr, "Adding Entry with serial number %s to DB for %s\n", serial, name);
        char *end = ou_text (c->until.body);
        row = ob_base_add (&s->base, "V", end, serial, name);
        free (end);
        if (valid)
            status = 0;
    } else if (strcmp (row->at[OB_NAME], name)) {
        fprintf (stderr, "ERROR:name does not match %s\n", name);
        goto out;
    } else if (valid) {
        fprintf (stderr, "ERROR:Already present, serial number %s\n", serial);
        goto out;
    } else if (*row->at[OB_KIND] == 'R') {
        fprintf (stderr, "ERROR:Already revoked, serial number %s\n", serial);
        goto out;
    }
    if (!valid) {
        fprintf (stderr, "Revoking Certificate %s.\n", row->at[OB_SERIAL]);
        char *text = ou_revoked_text (option, more);
        if (!text)
            fputs ("Error in revocation arguments\n", stderr);
        else {
            free (row->at[OB_REVOKED]);
            row->at[OB_REVOKED] = text;
            *row->at[OB_KIND] = 'R';
            status = 0;
        }
    }
out:
    free (name);
    free (serial);
    return status;
}

static int
ou_status (const struct ob_base *base, const char *asked)
{
    char *serial = xmalloc (strlen (asked) + 2);
    sprintf (serial, "%s%s", strlen (asked) % 2 ? "0" : "", asked);
    for (char *p = serial; *p; p++)
        *p = toupper ((unsigned char) *p);
    const struct ob_row *row = NULL;
    for (int i = 0; i < base->n && !row; i++)
        if (!strcasecmp (base->rows[i].at[OB_SERIAL], serial))
            row = &base->rows[i];
    if (!row)
        fprintf (stderr, "Serial %s not present in db.\nError verifying serial %s!\n", serial, asked);
    else {
        int kind = *row->at[OB_KIND];
        const char *word = kind == 'V' ? "Valid" : kind == 'R' ? "Revoked" : kind == 'E' ? "Expired" : kind == 'S' ? "Suspended" : NULL;
        if (word)
            fprintf (stderr, "%s=%s (%c)\n", row->at[OB_SERIAL], word, kind);
        else
            fprintf (stderr, "%s=Unknown (%c).\n", row->at[OB_SERIAL], kind);
    }
    free (serial);
    return row ? 0 : -1;
}

/* Mark what is over. Returns how many rows that were. */
static int
ou_update (struct ob_base *base)
{
    int n = 0;
    for (int i = 0; i < base->n; i++) {
        char **at = base->rows[i].at;
        if (*at[OB_KIND] == 'V' && om_time (at[OB_UNTIL]) < time (NULL)) {
            *at[OB_KIND] = 'E';
            fprintf (stderr, "%s=Expired\n", at[OB_SERIAL]);
            n++;
        }
    }
    return n;
}

static int
ou_run (struct ou_state *s)
{
    const char *config = NULL, *name = NULL, *in = NULL, *out = NULL, *self = NULL, *extfile = NULL, *extensions = NULL, *md = NULL, *key = NULL,
               *pass_in = NULL, *ca = NULL, *valid = NULL, *status_of = NULL, *list_extensions = NULL, *more = NULL, *list_from = NULL,
               *list_until = NULL, *revoke = NULL, *text;
    int option, form = OF_ANY, key_form = OF_ANY, cert_form = OF_ANY, infiles = 0, notext = 0, create = 0, list = 0, update = 0, reason = 0, request = 0, days_given = 0;
    long days = 0, hours = 0, seconds = 0;
    struct stat st;
    while (!infiles && (option = os_next (ou_options, 0)) != OS_END)
        switch (option) {
        case OS_WRONG: return 1;
        case OS_HELP: return os_help (ou_options, "[REQUEST...]", "Sign requests as a small certificate authority, with a database of the certificates.");
        case OU_VERBOSE: s->verbose = 1; break;
        case OU_QUIET: s->verbose = 0; break;
        case OU_CONFIG: config = os_opt.arg; break;
        case OU_NAME: name = os_opt.arg; break;
        case OU_IN: in = os_opt.arg; request = 1; break;
        case OU_INFORM: form = os_opt.number; break;
        case OU_INFILES: infiles = request = 1; break;
        case OU_SS_CERT: self = os_opt.arg; request = 1; break;
        case OU_OUT: out = os_opt.arg; break;
        case OU_OUTDIR:
            if (stat (os_opt.arg, &st) || !S_ISDIR (st.st_mode)) {
                fprintf (stderr, "%s: Not a directory: %s\n", os_prog, os_opt.arg);
                return os_usage ();
            }
            s->outdir = os_opt.arg;
            break;
        case OU_NOTEXT: notext = 1; break;
        case OU_BATCH: s->batch = 1; break;
        case OU_DATEOPT:
            s->iso = !strcmp (os_opt.arg, "iso_8601");
            if (!s->iso && strcmp (os_opt.arg, "rfc_822")) {
                return os_usage ();
            }
            break;
        case OU_POLICY: s->policy = os_opt.arg; break;
        case OU_SUBJ: s->subject = os_opt.arg; break;
        case OU_UTF8: s->utf8 = 1; break;
        case OU_CREATE: create = 1; break;
        case OU_RANDOM: s->random = 1; break;
        case OU_FROM: s->from = os_opt.arg; break;
        case OU_UNTIL: s->until = os_opt.arg; break;
        case OU_DAYS: s->days = os_opt.number; days_given = 1; break;
        case OU_EXTENSIONS: extensions = os_opt.arg; break;
        case OU_EXTFILE: extfile = os_opt.arg; break;
        case OU_PRESERVE: s->preserve = 1; break;
        case OU_NO_MAIL: s->mail = 0; break;
        case OU_MD: md = os_opt.arg; break;
        case OU_KEYFILE: key = os_opt.arg; break;
        case OU_KEYFORM: key_form = os_opt.number; break;
        case OU_PASSIN: pass_in = os_opt.arg; break;
        case OU_KEY:
            om_forget (s->password);
            s->password = savestring (os_opt.arg);
            explicit_bzero ((char *) os_opt.arg, strlen (os_opt.arg));
            break;
        case OU_CERT: ca = os_opt.arg; break;
        case OU_CERTFORM: cert_form = os_opt.number; break;
        case OU_SELFSIGN: s->selfsign = 1; break;
        case OU_SIGOPT: s->sign_options[s->n_sign_options++] = os_opt.arg; break;
        case OU_GENCRL: list = 1; break;
        case OU_VALID: valid = os_opt.arg; break;
        case OU_STATUS: status_of = os_opt.arg; break;
        case OU_UPDATE: update = 1; break;
        case OU_CRLEXTS: list_extensions = os_opt.arg; break;
        case OU_REASON:
        case OU_HOLD:
        case OU_COMPROMISE:
        case OU_CA_COMPROMISE: reason = option; more = os_opt.arg; break;
        case OU_CRL_FROM: list_from = os_opt.arg; break;
        case OU_CRL_UNTIL: list_until = os_opt.arg; break;
        case OU_CRLDAYS: days = os_opt.number; break;
        case OU_CRLHOURS: hours = os_opt.number; break;
        case OU_CRLSEC: seconds = os_opt.number; break;
        case OU_REVOKE: revoke = os_opt.arg; break;
        case OU_REFUSED:
        case OU_REFUSED_VALUE:
            fprintf (stderr, "%s: %s is not supported\n", os_prog, os_opt.argv[os_opt.at - 1 - (option == OU_REFUSED_VALUE)]);
            return 1;
        }

    /* ---- the configuration ---- */
    if (om_load_config (&s->conf, config, 1) < 0)
        return 1;
    s->section = name;
    if (!name && !(s->section = oa_conf_get (&s->conf, "ca", "default_ca"))) {
        fputs ("variable lookup failed for ca::default_ca\n", stderr);
        return 1;
    }
    if ((text = oa_conf_get (&s->conf, NULL, "oid_file")) && !access (text, R_OK))
        oa_read_names (text);
    if (om_add_names (&s->conf) < 0)
        return 1;
    if ((text = ou_get (s, "string_mask")) && om_set_mask (text) < 0) {
        fprintf (stderr, "Invalid global string mask setting %s\n", text);
        return 1;
    }
    if ((text = ou_get (s, "utf8")) && !strcmp (text, "yes"))
        s->utf8 = 1;
    int unique = -1;
    if ((text = ou_get (s, "unique_subject")))
        unique = strchr ("0fFnN", *text) == NULL || !*text;
    if ((text = ou_get (s, "msie_hack")) && strchr ("1tTyY", *text) && *text) {
        fprintf (stderr, "%s: msie_hack is not supported\n", os_prog);
        return 1;
    }

    if (status_of) {
        if (!(text = ou_need (s, "database")) || ob_base_load (&s->base, text, unique) < 0 || ob_base_unique (&s->base) < 0)
            return 1;
        ou_status (&s->base, status_of);
        return 1;                       /* so does OpenSSL, whatever it found */
    }

    /* ---- the key and the certificate of the authority ---- */
    if (!key && !(key = ou_need (s, "private_key")))
        return 1;
    char *none;
    if (!s->password && ok_passwords (pass_in, NULL, &s->password, &none, "Error getting password") < 0)
        return 1;
    if (ok_load (&s->key, key, key_form, 0, s->password, "CA private key") < 0)
        return 1;
    ok_put_public (&s->ca_spki, &s->key);
    if (!s->selfsign || self || list) {
        if (!ca && !(ca = ou_need (s, "certificate")))
            return 1;
        if (ox_load (ca, cert_form, 1, "CA certificate", &s->ca) < 0)
            return 1;
        if (s->ca.c[0].spki.n != s->ca_spki.n || memcmp (s->ca.c[0].spki.p, s->ca_spki.p, s->ca_spki.n)) {
            fputs ("CA certificate and CA private key do not match\n", stderr);
            return 1;
        }
    }
    s->names = OX_DEFAULT;
    s->plain_names = 1;
    if ((text = ou_get (s, "name_opt"))) {
        if (ox_name_flags (text, &s->names) < 0) {
            fprintf (stderr, "Invalid name options: \"%s\"\n", text);
            return 1;
        }
        s->plain_names = 0;
    }
    if ((text = ou_get (s, "cert_opt"))) {
        if (ox_cert_flags (text, &s->parts) < 0) {
            fprintf (stderr, "Invalid certificate options: \"%s\"\n", text);
            return 1;
        }
        s->plain_names = 0;
    }
    if ((text = ou_get (s, "copy_extensions")) && (s->copy = om_copy_way (text, "\"")) < 0)
        return 1;
    if (request && !s->outdir) {
        if (!(s->outdir = ou_get (s, "new_certs_dir"))) {
            fputs ("there needs to be defined a directory for new certificate to be placed in\n", stderr);
            return 1;
        }
        if (access (s->outdir, R_OK | W_OK | X_OK)) {
            fprintf (stderr, "I am unable to access the %s directory\n%s: %s\n", s->outdir, s->outdir, strerror (errno));
            return 1;
        }
        if (stat (s->outdir, &st) || !S_ISDIR (st.st_mode)) {
            fprintf (stderr, "%s need to be a directory\n", s->outdir);
            return 1;
        }
    }

    /* ---- the database ---- */
    if (!(text = ou_need (s, "database")) || ob_base_load (&s->base, text, unique) < 0 || ob_base_check (&s->base) < 0)
        return 1;
    os_out = stdout;
    if (s->verbose) {
        ob_base_put (&s->base, stdout);
        fprintf (stderr, "%d entries loaded from the database\ngenerating index\n", s->base.n);
    }
    if (ob_base_unique (&s->base) < 0)
        return 1;
    if (update) {
        if (s->verbose)
            fprintf (stderr, "Updating %s ...\n", s->base.file);
        int n = ou_update (&s->base);
        if (n && (ob_base_write (&s->base) < 0 || ob_base_use (&s->base) < 0))
            return 1;
        if (s->verbose)
            fprintf (stderr, n ? "Done. %d entries marked as expired\n" : "No entries found to mark expired\n", n);
    }
    if (extfile) {
        if (oa_conf_load (&s->more, extfile) < 0)
            return 1;
        if (s->verbose)
            fprintf (stderr, "Successfully loaded extensions file %s\n", extfile);
        if (!extensions && !(extensions = oa_conf_get (&s->more, NULL, "extensions")))
            extensions = "default";
        struct om_context test = { &s->more, NULL, NULL, NULL, 0 };
        if (om_section (&test, extensions, NULL, NULL) < 0) {
            fprintf (stderr, "Error checking certificate extensions from extfile section %s\n", extensions);
            return 1;
        }
    }

    if (request || list) {
        if (!md)
            md = ou_get (s, "default_md");
        if (s->key.type != OK_ED25519) {
            if (!md) {
                fprintf (stderr, "variable lookup failed for %s::default_md\n", s->section);
                return 1;
            }
            s->digest = od_find (strcmp (md, "default") ? md : "sha256");
        }
    }

    /* ---- new certificates ---- */
    if (request) {
        if ((text = ou_get (s, "email_in_dn")) && !strcmp (text, "no"))
            s->mail = 0;
        if (s->verbose)
            fprintf (stderr, "message digest is %s\n", s->key.type == OK_ED25519 ? "<NULL>" : !strcmp (md, "default") ? "SHA256" : md);
        if (!s->policy && !(s->policy = ou_need (s, "policy")))
            return 1;
        if (s->verbose)
            fprintf (stderr, "policy is %s\n", s->policy);
        const char *serial_file = NULL;
        /* The setting, whatever it says, leaves the file alone; the option
           still puts the next number there. */
        if (ou_get (s, "rand_serial"))
            s->random = 1;
        else if (!(serial_file = ou_need (s, "serial")))
            return 1;
        if (!extfile) {
            if (!extensions)
                extensions = ou_get (s, "x509_extensions");
            struct om_context test = { &s->conf, NULL, NULL, NULL, 0 };
            if (extensions && om_section (&test, extensions, NULL, NULL) < 0) {
                fprintf (stderr, "Error checking certificate extension config section %s\n", extensions);
                return 1;
            }
        }
        s->extensions = extensions;
        if (!s->from)
            s->from = ou_get (s, "default_startdate");
        if (!s->until)
            s->until = ou_get (s, "default_enddate");
        if (!days_given && (text = ou_get (s, "default_days")))
            s->days = strtol (text, NULL, 10);
        if (!s->until && !s->days) {
            fputs ("cannot lookup how many days to certify for\n", stderr);
            return 1;
        }
        if (s->until && s->days)
            fputs ("Warning: -enddate or -not_after option overriding -days option\n", stderr);
        if (s->random)
            om_random_serial (&s->serial);
        else {
            if (ob_number_load (&s->serial, serial_file, create) < 0) {
                fputs ("error while loading serial number\n", stderr);
                return 1;
            }
            if (s->verbose) {
                char *hex = ob_hex_of ((struct ok_der) { s->serial.p, s->serial.n });
                fprintf (stderr, "next serial number is %s\n", hex);
                free (hex);
            }
        }
        if (!oa_conf_has (&s->conf, s->policy)) {
            fprintf (stderr, "unable to find 'section' for %s\n", s->policy);
            return 1;
        }

        int asked = 0, at = os_opt.at;
        for (int kind = self ? 0 : 1; kind < 3;) {
            const char *file = kind == 0 ? self : kind == 1 ? in : at < os_opt.argc ? os_opt.argv[at++] : NULL;
            if (!file) {
                kind++;
                continue;
            }
            struct ox_cert c;
            int made;
            asked++;
            if (kind == 0) {
                if (ox_load (file, OF_ANY, 1, "certificate", &s->other) < 0)
                    return 1;
                made = ou_certify (s, &s->other.c[0], 1);
            } else {
                if (om_request_load (&c, file, form, "certificate request") < 0)
                    return 1;
                made = ou_certify (s, &c, 0);
                ox_free (&c);
            }
            if (made < 0)
                return 1;
            if (made) {
                fputc ('\n', stderr);
                if (s->random)
                    om_random_serial (&s->serial);
                else
                    ob_number_next (&s->serial);
            }
            if (kind < 2)
                kind++;
        }

        if (s->n_made) {
            if (!s->batch) {
                fprintf (stderr, "\n%d out of %d certificate requests certified, commit? [y/n]", s->n_made, asked);
                int answer = ou_answer ();
                if (answer < 1) {
                    fprintf (stderr, "CERTIFICATION CANCELED%s\n", answer ? ": I/O error" : "");
                    return 0;
                }
            }
            fprintf (stderr, "Write out database with %d new entries\n", s->n_made);
            if ((serial_file && ob_number_write (&s->serial, serial_file) < 0) || ob_base_write (&s->base) < 0)
                return 1;
        }
        if (s->verbose)
            fputs ("writing new certificates\n", stderr);
        for (int i = 0; i < s->n_made; i++) {
            char *file;
            const char *serial = s->base.rows[s->base.n - s->n_made + i].at[OB_SERIAL];
            size_t n = strlen (s->outdir);
            if (asprintf (&file, "%s%s%s.pem", s->outdir, n && s->outdir[n - 1] == '/' ? "" : "/", serial) < 0)
                return 1;
            if (s->verbose)
                fprintf (stderr, "writing %s\n", file);
            int bad = os_open_out (file) < 0;
            free (file);
            if (bad)
                return 1;
            ou_write_cert (&s->made[i], !notext);
            if (fclose (os_out)) {
                os_out = stdout;
                fprintf (stderr, "%s: cannot write the certificate: %s\n", os_prog, strerror (errno));
                return 1;
            }
            os_out = stdout;
        }
        if (s->n_made) {
            if (os_open_out (out) < 0)
                return 1;
            for (int i = 0; i < s->n_made; i++)
                ou_write_cert (&s->made[i], !notext);
            if ((serial_file && ob_new_use (serial_file) < 0) || ob_base_use (&s->base) < 0)
                return 1;
            fputs ("Database updated\n", stderr);
        }
    }

    /* ---- a list of the revoked ones ---- */
    if (list) {
        if (!list_extensions)
            list_extensions = ou_get (s, "crl_extensions");
        struct om_context test = { &s->conf, NULL, NULL, NULL, 0 };
        if (list_extensions && om_section (&test, list_extensions, NULL, NULL) < 0) {
            fprintf (stderr, "Error checking CRL extension section %s\n", list_extensions);
            return 1;
        }
        const char *number_file = ou_get (s, "crlnumber");
        if (number_file && ob_number_load (&s->crl_number, number_file, 0) < 0) {
            fputs ("error while loading CRL number\n", stderr);
            return 1;
        }
        if (!days && !hours && !seconds) {
            if ((text = ou_get (s, "default_crl_days")))
                days = strtol (text, NULL, 10);
            if ((text = ou_get (s, "default_crl_hours")))
                hours = strtol (text, NULL, 10);
        }
        if (!days && !hours && !seconds && !list_until) {
            fputs ("cannot lookup how long until the next CRL is issued\n", stderr);
            return 1;
        }
        long from = time (NULL), until = from + days * 86400 + hours * 3600 + seconds;
        if (list_from && strcmp (list_from, "today") && (from = om_time (list_from)) == -1) {
            fputs ("error setting CRL lastUpdate\n", stderr);
            return 1;
        }
        if (list_until && (until = strcmp (list_until, "today") ? om_time (list_until) : time (NULL)) == -1) {
            fputs ("error setting CRL nextUpdate\n", stderr);
            return 1;
        }
        if (os_out == stdout && os_open_out (out) < 0)
            return 1;
        if (ou_make_list (s, list_extensions, from, until, number_file) < 0)
            return 1;
    }

    /* ---- one certificate of the database ---- */
    if (revoke || valid) {
        struct ox_list one = { 0 };
        if (ox_load (revoke ? revoke : valid, OF_ANY, 1, revoke ? "certificate to be revoked" : "certificate", &one) < 0)
            return 1;
        int bad = ou_revoke (s, &one.c[0], reason, more, !revoke) < 0;
        ox_list_free (&one);
        if (bad || ob_base_write (&s->base) < 0 || ob_base_use (&s->base) < 0)
            return 1;
        fputs ("Database updated\n", stderr);
    }
    return 0;
}

static int
os_ca (void)
{
    struct ou_state s;
    memset (&s, 0, sizeof s);
    s.mail = 1;
    ok_key_init (&s.key);
    s.sign_options = xmalloc ((os_opt.argc + 1) * sizeof *s.sign_options);
    int status = ou_run (&s);
    ok_key_free (&s.key);
    ox_list_free (&s.ca);
    ox_list_free (&s.other);
    oa_conf_free (&s.conf);
    oa_conf_free (&s.more);
    ob_base_free (&s.base);
    ok_free (&s.ca_spki);
    ok_free (&s.serial);
    ok_free (&s.crl_number);
    ok_free (&s.subj);
    for (int i = 0; i < s.n_made; i++)
        ok_free (&s.made[i]);
    free (s.made);
    om_forget (s.password);
    free (s.sign_options);
    return status;
}

#endif
