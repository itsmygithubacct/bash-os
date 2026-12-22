/* SPDX-License-Identifier: MIT */
/* Making certificates and certificate requests for the openssl builtin:
   names, extensions from the descriptions in a configuration file (RFC 5280),
   signatures, and the reading of requests (RFC 2986). */
#ifndef OPENSSL_MAKE_H
#define OPENSSL_MAKE_H

#define OM_OID_REQUEST "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e"
#define OM_OID_REQUEST_MS "\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x0e"

/* ---- names ---- */

/* The bits of the string types, as in the setting string_mask. */
enum { OM_NUMERIC = 1, OM_PRINTABLE = 2, OM_T61 = 4, OM_IA5 = 0x10, OM_BMP = 0x800, OM_UTF8 = 0x2000,
       OM_DIRECTORY = OM_PRINTABLE | OM_T61 | OM_BMP | OM_UTF8 };

static unsigned long om_mask = OM_UTF8;

static int
om_set_mask (const char *text)
{
    char *end;
    if (!strncmp (text, "MASK:", 5)) {
        om_mask = strtoul (text + 5, &end, 0);
        return text[5] && !*end ? 0 : -1;
    }
    if (!strcmp (text, "default"))
        om_mask = ~0ul;
    else if (!strcmp (text, "nombstr"))
        om_mask = ~(unsigned long) (OM_BMP | OM_UTF8);
    else if (!strcmp (text, "pkix"))
        om_mask = ~(unsigned long) OM_T61;
    else if (!strcmp (text, "utf8only"))
        om_mask = OM_UTF8;
    else
        return -1;
    return 0;
}

/* The types and lengths that some attributes want. */
static const struct om_kind { const char *oid; long least, most; unsigned long types; int fixed; } om_kinds[] = {
    { "2.5.4.3", 1, 64, OM_DIRECTORY, 0 }, { "2.5.4.6", 2, 2, OM_PRINTABLE, 1 }, { "2.5.4.7", 1, 128, OM_DIRECTORY, 0 },
    { "2.5.4.8", 1, 128, OM_DIRECTORY, 0 }, { "2.5.4.10", 1, 64, OM_DIRECTORY, 0 }, { "2.5.4.11", 1, 64, OM_DIRECTORY, 0 },
    { "1.2.840.113549.1.9.1", 1, 128, OM_IA5, 1 }, { "1.2.840.113549.1.9.2", 1, -1, OM_DIRECTORY | OM_IA5, 0 },
    { "1.2.840.113549.1.9.7", 1, -1, OM_DIRECTORY | OM_IA5, 0 }, { "1.2.840.113549.1.9.8", 1, -1, OM_DIRECTORY, 0 },
    { "2.5.4.42", 1, 32768, OM_DIRECTORY, 0 }, { "2.5.4.4", 1, 32768, OM_DIRECTORY, 0 }, { "2.5.4.43", 1, 32768, OM_DIRECTORY, 0 },
    { "2.5.4.41", 1, 32768, OM_DIRECTORY, 0 }, { "2.5.4.5", 1, 64, OM_PRINTABLE, 1 }, { "2.5.4.46", -1, -1, OM_PRINTABLE, 1 },
    { "1.2.840.113549.1.9.20", -1, -1, OM_BMP, 1 }, { "0.9.2342.19200300.100.1.25", 1, -1, OM_IA5, 1 },
    { "1.3.6.1.4.1.311.60.2.1.3", 2, 2, OM_PRINTABLE, 1 }, { "1.2.643.3.131.1.1", 1, 12, OM_NUMERIC, 1 },
    { "1.2.643.100.1", 1, 13, OM_NUMERIC, 1 }, { "1.2.643.100.3", 1, 11, OM_NUMERIC, 1 }, { NULL, -1, -1, OM_DIRECTORY, 0 }
};

/* Put VALUE as a string of the type that is right for the attribute. */
static int
om_put_string (struct ok_buf *b, const char *number, const char *value, int utf8)
{
    static const struct { unsigned long bit; int tag; } types[] = { { OM_NUMERIC, OA_NUMERIC }, { OM_PRINTABLE, OA_PRINTABLE },
        { OM_IA5, OA_IA5 }, { OM_T61, OA_T61 }, { OM_BMP, OA_BMP }, { OM_UTF8, OA_UTF8 } };
    const struct om_kind *k = om_kinds;
    while (k->oid && strcmp (k->oid, number))
        k++;
    size_t n = strlen (value);
    long length = 0;
    for (const uint8_t *p = (const uint8_t *) value, *end = p + n; p < end; length++)
        if (utf8 ? oa_utf8 (&p, end) < 0 : (p++, 0))
            return -1;
    if ((k->least >= 0 && length < k->least) || (k->most >= 0 && length > k->most))
        return -1;
    unsigned long wanted = k->fixed || !(k->types & om_mask) ? k->types : k->types & om_mask;
    for (int i = 0; i < 6; i++)
        if (wanted & types[i].bit && !oa_put_text (b, types[i].tag, value, n, utf8))
            return 0;
    return -1;
}

struct om_name { struct om_part { struct ok_buf der; int set; } *parts; int n; };

static void
om_name_free (struct om_name *name)
{
    for (int i = 0; i < name->n; i++)
        ok_free (&name->parts[i].der);
    free (name->parts);
    memset (name, 0, sizeof *name);
}

/* Add a field. WITH puts it into the same set as the one before. */
static int
om_name_add (struct om_name *name, const char *type, const char *value, int utf8, int with)
{
    struct ok_buf oid = { 0 }, b = { 0 };
    char number[300];
    if (oa_oid_bytes (type, &oid) < 0)
        return -1;
    oa_oid_number ((struct ok_der) { oid.p, oid.n }, number, sizeof number);
    ok_put_tlv (&b, OK_OID, oid.p, oid.n);
    ok_free (&oid);
    if (om_put_string (&b, number, value, utf8) < 0) {
        ok_free (&b);
        return -1;
    }
    ok_wrap (&b, 0, OK_SEQUENCE);
    name->parts = xrealloc (name->parts, (name->n + 1) * sizeof *name->parts);
    int set = !name->n ? 0 : name->parts[name->n - 1].set + !with;
    name->parts[name->n++] = (struct om_part) { b, set };
    return 0;
}

static void
om_name_put (struct ok_buf *b, const struct om_name *name, int only_set)
{
    size_t start = b->n;
    for (int i = 0; i < name->n;) {
        size_t set = b->n;
        int j = i;
        for (; j < name->n && name->parts[j].set == name->parts[i].set; j++)
            ok_put (b, name->parts[j].der.p, name->parts[j].der.n);
        oa_sort_set (b, set);
        if (!only_set)
            ok_wrap (b, set, OA_SET);
        i = j;
    }
    if (!only_set)
        ok_wrap (b, start, OK_SEQUENCE);
}

/* The type in a name of a configuration file, such as "1.OU" or "+O". */
static const char *
om_type_of (const char *name, int *with)
{
    size_t n = strcspn (name, ":,.");
    if (name[n] && name[n + 1])
        name += n + 1;
    *with = *name == '+';
    return name + *with;
}

/* The name that a section of a configuration file describes. */
static int
om_name_section (struct om_name *name, const struct oa_conf *c, const char *section, int utf8)
{
    for (int i = 0, with; i < c->n; i++)
        if (c->values[i].name && !strcmp (c->values[i].section, section)) {
            const char *type = om_type_of (c->values[i].name, &with);
            if (om_name_add (name, type, c->values[i].value, utf8, with) < 0)
                return -1;
        }
    return 0;
}

/* A name in the form /TYPE=VALUE/TYPE=VALUE+TYPE=VALUE. */
static int
om_name_parse (struct om_name *name, const char *text, int utf8)
{
    if (*text != '/') {
        fprintf (stderr, "%s: subject name is expected to be in the format /type0=value0/type1=value1/type2=... where characters may be "
                 "escaped by \\. This name is not in that format: '%s'\n", os_prog, text);
        return -1;
    }
    int with = 0;
    char *copy = savestring (text + 1), *p = copy;
    while (*p) {
        char *type = p, *equal = strchr (p, '=');
        if (!equal) {
            fprintf (stderr, "%s: Missing '=' after RDN type string '%s' in subject name string\n", os_prog, type);
            goto bad;
        }
        *equal = '\0';
        char *value = equal + 1, *to = value, end;
        for (p = value; *p && *p != '/' && *p != '+'; *to++ = *p++)
            if (*p == '\\' && !*++p) {
                fprintf (stderr, "%s: Escape character at end of subject name string\n", os_prog);
                goto bad;
            }
        end = *p;
        p += !!end;
        *to = '\0';
        int was_with = with;
        with = end == '+';
        if (!oa_find_name (type) && !oa_find_number (type)) {
            fprintf (stderr, "%s warning: Skipping unknown subject name attribute \"%s\"\n", os_prog, type);
            continue;
        }
        if (!*value) {
            fprintf (stderr, "%s warning: No value provided for subject name attribute \"%s\", skipped\n", os_prog, type);
            continue;
        }
        if (om_name_add (name, type, value, utf8, was_with) < 0) {
            fprintf (stderr, "%s: Error adding subject name attribute \"/%s=%s\"\n", os_prog, type, value);
            goto bad;
        }
    }
    free (copy);
    return 0;
bad:
    free (copy);
    return -1;
}

/* A name from the command line as DER. */
static int
om_name_option (struct ok_buf *b, const char *text, int utf8)
{
    struct om_name name = { 0 };
    int status = om_name_parse (&name, text, utf8);
    b->n = 0;
    if (!status)
        om_name_put (b, &name, 0);
    om_name_free (&name);
    return status;
}

/* ---- extensions ---- */

/* What is about to be signed. */
struct om_new {
    struct om_ext { char number[300]; struct ok_buf der; } *ext;
    int n_ext;
    struct ok_buf subject, issuer, spki, serial;
};

struct om_context {
    const struct oa_conf *conf;
    struct om_new *new;                 /* NULL while the descriptions are only tested */
    const struct ox_cert *issuer;       /* or NULL */
    const struct ok_buf *signer;        /* the public key that belongs to the signature */
    int request;
};

struct om_item { char *name, *value; };

static void
om_items_free (struct om_item *items, int n)
{
    for (int i = 0; i < n; i++) {
        free (items[i].name);
        free (items[i].value);
    }
    free (items);
}

static void
om_items_add (struct om_item **items, int *n, char *name, char *value)
{
    *items = xrealloc (*items, (*n + 1) * sizeof **items);
    (*items)[(*n)++] = (struct om_item) { name, value };
}

/* A copy without the space around it, or NULL when nothing is left. */
static char *
om_trim (const char *text, size_t n)
{
    while (n && isspace ((unsigned char) *text)) {
        text++;
        n--;
    }
    while (n && isspace ((unsigned char) text[n - 1]))
        n--;
    return n ? strndup (text, n) : NULL;
}

/* A list "NAME:VALUE,NAME", or "@SECTION" when SECTIONS. The number, or -1. */
static int
om_items (const struct oa_conf *c, const char *text, struct om_item **items, int sections)
{
    int n = 0;
    *items = NULL;
    if (sections && *text == '@') {
        if (!oa_conf_has (c, text + 1))
            return -1;
        for (int i = 0; i < c->n; i++)
            if (c->values[i].name && !strcmp (c->values[i].section, text + 1))
                om_items_add (items, &n, savestring (c->values[i].name), savestring (c->values[i].value));
        return n;
    }
    while (1) {
        size_t all = strcspn (text, ","), head = strcspn (text, ":,");
        char *name = om_trim (text, head), *value = NULL;
        if (!name || (text[head] == ':' && !(value = om_trim (text + head + 1, all - head - 1)))) {
            free (name);
            om_items_free (*items, n);
            return -1;
        }
        om_items_add (items, &n, name, value);
        if (!text[all])
            return n;
        text += all + 1;
    }
}

/* Is NAME this word, perhaps with ".1" or the like after it? */
static int
om_is (const char *name, const char *word)
{
    size_t n = strlen (word);
    return !strncmp (name, word, n) && (!name[n] || name[n] == '.');
}

static int
om_put_oid (struct ok_buf *b, const char *text)
{
    size_t start = b->n;
    if (oa_oid_bytes (text, b) < 0)
        return -1;
    ok_wrap (b, start, OK_OID);
    return 0;
}

/* Copy the addresses in a name, or take them out of it as well. */
static void
om_copy_mail (struct ok_buf *b, struct ok_buf *name, int move)
{
    struct ok_der in = { name->p, name->n }, body;
    struct ox_field *f;
    ok_take (&in, OK_SEQUENCE, &body);
    int n = ox_name_fields (body, &f);
    struct ok_buf left = { 0 };
    for (int i = 0; i < n;) {
        size_t set = left.n;
        int j = i;
        for (; j < n && f[j].set == f[i].set; j++)
            if (OK_IS (f[j].oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01"))
                ok_put_tlv (b, 0x81, f[j].body.p, f[j].body.n);
            else {
                size_t start = left.n;
                ok_put_tlv (&left, OK_OID, f[j].oid.p, f[j].oid.n);
                ok_put (&left, f[j].all.p, f[j].all.n);
                ok_wrap (&left, start, OK_SEQUENCE);
            }
        if (left.n > set)
            ok_wrap (&left, set, OA_SET);
        i = j;
    }
    free (f);
    if (move) {
        ok_wrap (&left, 0, OK_SEQUENCE);
        name->n = 0;
        ok_put (name, left.p, left.n);
    }
    ok_free (&left);
}

/* One GeneralName. LIMIT is for name constraints, where an address has a
   mask. */
static int
om_general (const struct om_context *x, const char *name, const char *value, struct ok_buf *b, int limit)
{
    size_t start = b->n;
    if (!value)
        return -1;
    int tag = om_is (name, "email") ? 0x81 : om_is (name, "DNS") ? 0x82 : om_is (name, "URI") ? 0x86 : 0;
    if (tag) {
        size_t n = strlen (value);
        for (size_t i = 0; i < n; i++)
            if (value[i] & 0x80)
                return -1;
        ok_put_tlv (b, tag, value, n);
        return 0;
    }
    if (om_is (name, "RID")) {
        if (oa_oid_bytes (value, b) < 0)
            return -1;
        ok_wrap (b, start, 0x88);
        return 0;
    }
    if (om_is (name, "IP")) {
        uint8_t ip[32];
        const char *slash = limit ? strchr (value, '/') : NULL;
        char first[64];
        if (limit && !slash)
            return -1;
        snprintf (first, sizeof first, "%.*s", slash ? (int) (slash - value) : 63, value);
        int n = ov_ip (first, ip);
        if (!n || (limit && ov_ip (slash + 1, ip + n) != n))
            return -1;
        ok_put_tlv (b, 0x87, ip, limit ? 2 * n : n);
        return 0;
    }
    if (om_is (name, "dirName")) {
        struct om_name made = { 0 };
        int bad = !oa_conf_has (x->conf, value) || om_name_section (&made, x->conf, value, 0) < 0;
        if (!bad)
            om_name_put (b, &made, 0);
        om_name_free (&made);
        if (!bad)
            ok_wrap (b, start, 0xa4);
        return bad ? -1 : 0;
    }
    if (om_is (name, "otherName")) {
        const char *end = strchr (value, ';');
        char *oid = end ? strndup (value, end - value) : NULL;
        int bad = !oid || om_put_oid (b, oid) < 0;
        free (oid);
        size_t inner = b->n;
        if (bad || oa_generate (x->conf, end + 1, b, 0) < 0) {
            b->n = start;
            return -1;
        }
        ok_wrap (b, inner, 0xa0);
        ok_wrap (b, start, 0xa0);
        return 0;
    }
    return -1;
}

static int
om_generals (const struct om_context *x, const char *text, struct ok_buf *b)
{
    struct om_item *items;
    int n = om_items (x->conf, text, &items, 1), bad = n < 0;
    for (int i = 0; i < n && !bad; i++)
        bad = om_general (x, items[i].name, items[i].value, b, 0) < 0;
    if (n >= 0)
        om_items_free (items, n);
    return bad ? -1 : 0;
}

static const struct om_ext *
om_find (const struct om_new *new, const char *number)
{
    for (int i = 0; new && i < new->n_ext; i++)
        if (!strcmp (new->ext[i].number, number))
            return &new->ext[i];
    return NULL;
}

/* The contents of an extension that the new certificate has already. */
static int
om_own_value (const struct om_new *new, const char *number, struct ok_der *value)
{
    const struct om_ext *e = om_find (new, number);
    struct ok_der in, body, x;
    if (!e)
        return 0;
    in = (struct ok_der) { e->der.p, e->der.n };
    if (ok_take (&in, OK_SEQUENCE, &body) < 0 || ok_take (&body, OK_OID, &x) < 0)
        return 0;
    if (body.n && body.p[0] == OA_BOOLEAN && ok_take (&body, OA_BOOLEAN, &x) < 0)
        return 0;
    return !ok_take (&body, OK_OCTETS, value);
}

static int
om_do_names (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    int subject = !strcmp (kind, "subjectAltName");
    for (int i = 0; i < n; i++) {
        const char *value = items[i].value;
        int copy = subject && value && om_is (items[i].name, "email") && !strcmp (value, "copy");
        int move = subject && value && om_is (items[i].name, "email") && !strcmp (value, "move");
        if (copy || move) {
            if (x->new)
                om_copy_mail (b, &x->new->subject, move);
        } else if (!subject && value && om_is (items[i].name, "issuer") && !strcmp (value, "copy")) {
            const struct ox_ext *e = x->issuer ? ox_find_ext (x->issuer, "2.5.29.17") : NULL;
            struct ok_der in, list;
            if (x->request && x->new)
                return -1;
            /* A certificate that signs itself is its own issuer. */
            if (e)
                in = e->value;
            if (e || (!x->issuer && om_own_value (x->new, "2.5.29.17", &in))) {
                if (ok_take (&in, OK_SEQUENCE, &list) < 0)
                    return -1;
                ok_put (b, list.p, list.n);
            }
        } else if (om_general (x, items[i].name, value, b, 0) < 0)
            return -1;
    }
    return 0;
}

static int
om_do_basic (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) x, (void) kind;
    int ca = 0;
    struct ok_buf length = { 0 };
    for (int i = 0; i < n; i++) {
        int bad = !items[i].value;
        if (!bad && !strcmp (items[i].name, "CA"))
            bad = (ca = oa_truth (items[i].value)) < 0;
        else if (!bad && !strcmp (items[i].name, "pathlen")) {
            length.n = 0;
            bad = oa_put_number (&length, OK_INTEGER, items[i].value) < 0;
        } else
            bad = 1;
        if (bad) {
            ok_free (&length);
            return -1;
        }
    }
    if (ca)
        ok_put_tlv (b, OA_BOOLEAN, "\xff", 1);
    ok_put (b, length.p, length.n);
    ok_free (&length);
    return 0;
}

/* The words for bits: the short one and the one that is shown. */
static const char *const om_usage_words[][2] = { { "digitalSignature", "Digital Signature" }, { "nonRepudiation", "Non Repudiation" },
    { "keyEncipherment", "Key Encipherment" }, { "dataEncipherment", "Data Encipherment" }, { "keyAgreement", "Key Agreement" },
    { "keyCertSign", "Certificate Sign" }, { "cRLSign", "CRL Sign" }, { "encipherOnly", "Encipher Only" }, { "decipherOnly", "Decipher Only" },
    { NULL, NULL } };
static const char *const om_ns_words[][2] = { { "client", "SSL Client" }, { "server", "SSL Server" }, { "email", "S/MIME" },
    { "objsign", "Object Signing" }, { "reserved", "Unused" }, { "sslCA", "SSL CA" }, { "emailCA", "S/MIME CA" }, { "objCA", "Object Signing CA" },
    { NULL, NULL } };
static const char *const om_reason_words[][2] = { { "unused", "Unused" }, { "keyCompromise", "Key Compromise" }, { "CACompromise", "CA Compromise" },
    { "affiliationChanged", "Affiliation Changed" }, { "superseded", "Superseded" }, { "cessationOfOperation", "Cessation Of Operation" },
    { "certificateHold", "Certificate Hold" }, { "privilegeWithdrawn", "Privilege Withdrawn" }, { "AACompromise", "AA Compromise" }, { NULL, NULL } };

static int
om_put_bits (struct ok_buf *b, int tag, const char *const (*words)[2], struct om_item *items, int n)
{
    uint8_t bits[3] = { 0 };
    int size = 1;
    for (int i = 0; i < n; i++) {
        int which = 0;
        while (words[which][0] && strcmp (words[which][0], items[i].name) && strcmp (words[which][1], items[i].name))
            which++;
        if (!words[which][0])
            return -1;
        bits[1 + which / 8] |= 0x80 >> which % 8;
    }
    for (int i = 0; i < 16; i++)
        if (bits[1 + i / 8] & 0x80 >> i % 8) {
            size = 2 + i / 8;
            bits[0] = 7 - i % 8;
        }
    ok_put_tlv (b, tag, bits, size);
    return 0;
}

static int
om_do_bits (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) x;
    return om_put_bits (b, OK_BITS, *kind == 'k' ? om_usage_words : om_ns_words, items, n);
}

static int
om_do_purposes (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) x, (void) kind;
    for (int i = 0; i < n; i++)
        if (om_put_oid (b, items[i].value ? items[i].value : items[i].name) < 0)
            return -1;
    return 0;
}

static int
om_do_access (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) kind;
    for (int i = 0; i < n; i++) {
        char *part = strchr (items[i].name, ';');
        size_t start = b->n;
        if (!part)
            return -1;
        *part++ = '\0';
        if (om_put_oid (b, items[i].name) < 0 || om_general (x, part, items[i].value, b, 0) < 0)
            return -1;
        ok_wrap (b, start, OK_SEQUENCE);
    }
    return 0;
}

static int
om_do_constraints (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) kind;
    for (int pass = 0; pass < 2; pass++) {
        size_t start = b->n;
        for (int i = 0; i < n; i++) {
            int excluded = !strncmp (items[i].name, "excluded;", 9);
            if (!excluded && strncmp (items[i].name, "permitted;", 10))
                return -1;
            if (excluded != pass)
                continue;
            size_t one = b->n;
            if (om_general (x, items[i].name + (excluded ? 9 : 10), items[i].value, b, 1) < 0)
                return -1;
            ok_wrap (b, one, OK_SEQUENCE);
        }
        if (b->n > start)
            ok_wrap (b, start, 0xa0 + pass);
    }
    return 0;
}

static int
om_do_limits (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) x, (void) kind;
    const char *values[2] = { NULL, NULL };
    for (int i = 0; i < n; i++) {
        int which = !strcmp (items[i].name, "requireExplicitPolicy") ? 0 : !strcmp (items[i].name, "inhibitPolicyMapping") ? 1 : -1;
        if (which < 0 || !items[i].value)
            return -1;
        values[which] = items[i].value;
    }
    for (int i = 0; i < 2; i++)
        if (values[i] && oa_put_number (b, 0x80 + i, values[i]) < 0)
            return -1;
    return values[0] || values[1] ? 0 : -1;
}

static int
om_do_mappings (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) x, (void) kind;
    for (int i = 0; i < n; i++) {
        size_t start = b->n;
        if (!items[i].value || om_put_oid (b, items[i].name) < 0 || om_put_oid (b, items[i].value) < 0)
            return -1;
        ok_wrap (b, start, OK_SEQUENCE);
    }
    return 0;
}

static int
om_do_features (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) x, (void) kind;
    for (int i = 0; i < n; i++) {
        const char *text = items[i].value ? items[i].value : items[i].name;
        char *end;
        long value = !strcasecmp (text, "status_request") ? 5 : !strcasecmp (text, "status_request_v2") ? 17 : strtol (text, &end, 10);
        if (!value && (end == text || *end))
            return -1;
        if (value != 5 && value != 17 && (*end || value < 0 || value > 65535))
            return -1;
        ok_put_small (b, value);
    }
    return 0;
}

/* A point where revocation lists are: general names, or a section with more. */
static int
om_do_points (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) kind;
    for (int i = 0; i < n; i++) {
        size_t start = b->n;
        if (items[i].value) {
            if (om_general (x, items[i].name, items[i].value, b, 0) < 0)
                return -1;
            ok_wrap (b, start, 0xa0);
            ok_wrap (b, start, 0xa0);
            ok_wrap (b, start, OK_SEQUENCE);
            continue;
        }
        if (!oa_conf_has (x->conf, items[i].name))
            return -1;
        struct ok_buf point = { 0 }, reasons = { 0 }, issuer = { 0 };
        int bad = 0;
        for (int j = 0; j < x->conf->n && !bad; j++) {
            const struct oa_value *v = &x->conf->values[j];
            if (!v->name || strcmp (v->section, items[i].name))
                continue;
            if (!strcmp (v->name, "fullname")) {
                bad = point.n || om_generals (x, v->value, &point) < 0;
                ok_wrap (&point, 0, 0xa0);
            } else if (!strcmp (v->name, "relativename")) {
                struct om_name made = { 0 };
                bad = point.n || !oa_conf_has (x->conf, v->value) || om_name_section (&made, x->conf, v->value, 0) < 0 || !made.n ||
                      made.parts[made.n - 1].set;
                if (!bad)
                    om_name_put (&point, &made, 1);
                ok_wrap (&point, 0, 0xa1);
                om_name_free (&made);
            } else if (!strcmp (v->name, "CRLissuer")) {
                bad = om_generals (x, v->value, &issuer) < 0;
                ok_wrap (&issuer, 0, 0xa2);
            } else if (!strcmp (v->name, "reasons")) {
                struct om_item *list;
                int m = om_items (x->conf, v->value, &list, 0);
                bad = m < 0 || reasons.n || om_put_bits (&reasons, 0x81, om_reason_words, list, m) < 0;
                if (m >= 0)
                    om_items_free (list, m);
            }
        }
        if (point.n)
            ok_wrap (&point, 0, 0xa0);
        ok_put (b, point.p, point.n);
        ok_put (b, reasons.p, reasons.n);
        ok_put (b, issuer.p, issuer.n);
        ok_wrap (b, start, OK_SEQUENCE);
        ok_free (&point);
        ok_free (&reasons);
        ok_free (&issuer);
        if (bad)
            return -1;
    }
    return 0;
}

/* The text of a notice in a policy: "UTF8:" and the like give the type. */
static int
om_put_notice_text (struct ok_buf *b, const char *text)
{
    int tag = !strncmp (text, "UTF8:", 5) ? OA_UTF8 : !strncmp (text, "UTF8String:", 11) ? OA_UTF8 : !strncmp (text, "BMP:", 4) ? OA_BMP
        : !strncmp (text, "BMPSTRING:", 10) ? OA_BMP : !strncmp (text, "VISIBLE:", 8) ? OA_VISIBLE
        : !strncmp (text, "VISIBLESTRING:", 14) ? OA_VISIBLE : 0;
    if (tag)
        text = strchr (text, ':') + 1;
    return oa_put_text (b, tag ? tag : OA_VISIBLE, text, strlen (text), tag == OA_BMP);
}

static int
om_put_notice (const struct om_context *x, const char *section, int ia5, struct ok_buf *b)
{
    const char *organization = NULL, *numbers = NULL, *text = NULL;
    if (*section != '@' || !oa_conf_has (x->conf, section + 1))
        return -1;
    for (int i = 0; i < x->conf->n; i++) {
        const struct oa_value *v = &x->conf->values[i];
        if (!v->name || strcmp (v->section, section + 1))
            continue;
        if (!strcmp (v->name, "explicitText"))
            text = v->value;
        else if (!strcmp (v->name, "organization"))
            organization = v->value;
        else if (!strcmp (v->name, "noticeNumbers"))
            numbers = v->value;
        else
            return -1;
    }
    size_t start = b->n;
    if (!organization != !numbers)
        return -1;
    if (organization) {
        struct om_item *items;
        int n = om_items (x->conf, numbers, &items, 0), bad = n < 0;
        ok_put_tlv (b, ia5 ? OA_IA5 : OA_VISIBLE, organization, strlen (organization));
        size_t list = b->n;
        for (int i = 0; i < n && !bad; i++)
            bad = oa_put_number (b, OK_INTEGER, items[i].name) < 0;
        if (n >= 0)
            om_items_free (items, n);
        if (bad)
            return -1;
        ok_wrap (b, list, OK_SEQUENCE);
        ok_wrap (b, start, OK_SEQUENCE);
    }
    if (text && om_put_notice_text (b, text) < 0)
        return -1;
    ok_wrap (b, start, OK_SEQUENCE);
    return 0;
}

static int
om_put_policy (const struct om_context *x, const char *section, int ia5, struct ok_buf *b)
{
    struct ok_buf oid = { 0 }, more = { 0 };
    int bad = !oa_conf_has (x->conf, section);
    for (int i = 0; i < x->conf->n && !bad; i++) {
        const struct oa_value *v = &x->conf->values[i];
        if (!v->name || strcmp (v->section, section))
            continue;
        size_t start = more.n;
        if (!strcmp (v->name, "policyIdentifier")) {
            oid.n = 0;
            bad = om_put_oid (&oid, v->value) < 0;
        } else if (om_is (v->name, "CPS")) {
            om_put_oid (&more, "1.3.6.1.5.5.7.2.1");
            ok_put_tlv (&more, OA_IA5, v->value, strlen (v->value));
            ok_wrap (&more, start, OK_SEQUENCE);
        } else if (om_is (v->name, "userNotice")) {
            om_put_oid (&more, "1.3.6.1.5.5.7.2.2");
            bad = om_put_notice (x, v->value, ia5, &more) < 0;
            ok_wrap (&more, start, OK_SEQUENCE);
        } else
            bad = 1;
    }
    bad |= !oid.n;
    size_t start = b->n;
    ok_put (b, oid.p, oid.n);
    if (more.n)
        ok_wrap (&more, 0, OK_SEQUENCE);
    ok_put (b, more.p, more.n);
    ok_wrap (b, start, OK_SEQUENCE);
    ok_free (&oid);
    ok_free (&more);
    return bad ? -1 : 0;
}

static int
om_do_policies (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b)
{
    (void) kind;
    int ia5 = 0;
    for (int i = 0; i < n; i++) {
        size_t start = b->n;
        if (items[i].value)
            return -1;
        if (!strcmp (items[i].name, "ia5org")) {
            ia5 = 1;
            continue;
        }
        if (*items[i].name == '@') {
            if (om_put_policy (x, items[i].name + 1, ia5, b) < 0)
                return -1;
            continue;
        }
        if (om_put_oid (b, items[i].name) < 0)
            return -1;
        ok_wrap (b, start, OK_SEQUENCE);
    }
    return 0;
}

/* SHA-1 of the bits of a public key. */
static void
om_key_id (const struct ok_buf *spki, uint8_t *out)
{
    struct ok_der in = { spki->p, spki->n }, body, x, bits;
    ok_take (&in, OK_SEQUENCE, &body);
    ok_next (&body, &x, NULL);
    ok_take (&body, OK_BITS, &bits);
    ox_digest ("sha1", (struct ok_der) { bits.p + 1, bits.n - 1 }, out);
}

/* The bytes in the subject key identifier that is there already. */
static int
om_own_id (const struct om_new *new, struct ok_der *id)
{
    struct ok_der value;
    return om_own_value (new, "2.5.29.14", &value) && !ok_take (&value, OK_OCTETS, id);
}

/* The key identifier of the issuer. Returns 1 when it is to be left out. */
static int
om_authority (const struct om_context *x, const char *text, struct ok_buf *b)
{
    struct om_item *items;
    int n, bad = 0, key = 0, name = 0;
    if (!strcmp (text, "none"))
        return 1;
    if ((n = om_items (x->conf, text, &items, 1)) < 0)
        return -1;
    for (int i = 0; i < n; i++) {
        int *to = !strcmp (items[i].name, "keyid") ? &key : !strcmp (items[i].name, "issuer") ? &name : NULL;
        if (!to || (items[i].value && strcmp (items[i].value, "always")))
            bad = 1;
        else
            *to = items[i].value ? 2 : 1;
    }
    om_items_free (items, n);
    if (bad || !x->new)
        return bad ? -1 : 0;
    if (x->request)
        return -1;
    int self = !x->issuer && x->signer->n == x->new->spki.n && !memcmp (x->signer->p, x->new->spki.p, x->signer->n);
    uint8_t sum[20];
    struct ok_der id = { sum, 20 }, in, serial = { x->new->serial.p, x->new->serial.n }, whole = { x->new->issuer.p, x->new->issuer.n };
    int has_id = 0;
    if (x->issuer) {
        const struct ox_ext *e = ox_find_ext (x->issuer, "2.5.29.14");
        if (e) {
            in = e->value;
            has_id = !ok_take (&in, OK_OCTETS, &id);
        }
        serial = x->issuer->serial;
        whole = x->issuer->issuer_all;
    } else {
        om_key_id (x->signer, sum);
        if (self && !om_own_id (x->new, &id))
            id = (struct ok_der) { sum, 20 };
        has_id = 1;
    }
    if (self && key < 2)
        key = 0;
    if (self && name < 2)
        name = 0;
    if (key == 2 && !has_id)
        return -1;
    has_id = has_id && key;
    if (name == 1 && has_id)
        name = 0;
    if (!has_id && !name)
        return 1;
    if (has_id)
        ok_put_tlv (b, 0x80, id.p, id.n);
    if (name) {
        size_t start = b->n;
        ok_put_tlv (b, 0xa4, whole.p, whole.n);
        ok_wrap (b, start, 0xa1);
        ok_put_tlv (b, 0x82, serial.p, serial.n);
    }
    ok_wrap (b, 0, OK_SEQUENCE);
    return 0;
}

static int
om_subject_id (const struct om_context *x, const char *text, struct ok_buf *b)
{
    uint8_t sum[20];
    size_t n;
    if (!strcmp (text, "none"))
        return 1;
    if (!strcmp (text, "hash")) {
        if (x->new)
            om_key_id (&x->new->spki, sum);
        ok_put_tlv (b, OK_OCTETS, sum, x->new ? 20 : 0);
        return 0;
    }
    int high = -1;
    for (n = 0; text[n]; n++) {
        const char *digits = "0123456789abcdef", *at = strchr (digits, tolower ((unsigned char) text[n]));
        if (text[n] == ':' && high < 0)
            continue;
        if (!at)
            return -1;
        if (high < 0)
            high = at - digits;
        else {
            uint8_t byte = high << 4 | (at - digits);
            ok_put (b, &byte, 1);
            high = -1;
        }
    }
    if (high >= 0)
        return -1;
    ok_wrap (b, 0, OK_OCTETS);
    return 0;
}

typedef int om_maker (const struct om_context *x, const char *kind, struct om_item *items, int n, struct ok_buf *b);

static const struct { const char *name; om_maker *run; int bare; } om_makers[] = {
    { "basicConstraints", om_do_basic, 0 }, { "keyUsage", om_do_bits, 1 }, { "nsCertType", om_do_bits, 1 },
    { "extendedKeyUsage", om_do_purposes, 0 }, { "subjectAltName", om_do_names, 0 }, { "issuerAltName", om_do_names, 0 },
    { "authorityInfoAccess", om_do_access, 0 }, { "subjectInfoAccess", om_do_access, 0 }, { "nameConstraints", om_do_constraints, 0 },
    { "policyConstraints", om_do_limits, 0 }, { "policyMappings", om_do_mappings, 0 }, { "tlsfeature", om_do_features, 0 },
    { "crlDistributionPoints", om_do_points, 0 }, { "freshestCRL", om_do_points, 0 }, { "certificatePolicies", om_do_policies, 0 },
    { NULL, NULL, 0 }
};

static void
om_remove (struct om_new *new, const char *number)
{
    for (int i = 0; i < new->n_ext; i++)
        if (!strcmp (new->ext[i].number, number)) {
            ok_free (&new->ext[i].der);
            memmove (new->ext + i, new->ext + i + 1, (--new->n_ext - i) * sizeof *new->ext);
            i--;
        }
}

/* Add an extension, in place of one of the same kind. */
static void
om_add (struct om_new *new, struct ok_der oid, int critical, const void *value, size_t n)
{
    struct ok_buf b = { 0 };
    char number[300];
    ok_put_tlv (&b, OK_OID, oid.p, oid.n);
    if (critical)
        ok_put_tlv (&b, OA_BOOLEAN, "\xff", 1);
    ok_put_tlv (&b, OK_OCTETS, value, n);
    ok_wrap (&b, 0, OK_SEQUENCE);
    oa_oid_number (oid, number, sizeof number);
    om_remove (new, number);
    new->ext = xrealloc (new->ext, (new->n_ext + 1) * sizeof *new->ext);
    strcpy (new->ext[new->n_ext].number, number);
    new->ext[new->n_ext++].der = b;
}

/* Add the extension that NAME and TEXT describe. */
static int
om_extension (const struct om_context *x, const char *name, const char *text)
{
    static const char *const strings[] = { "nsBaseUrl", "nsRevocationUrl", "nsCaRevocationUrl", "nsRenewalUrl", "nsCaPolicyUrl",
        "nsSslServerName", "nsComment", NULL };
    struct ok_buf oid = { 0 }, value = { 0 };
    int critical = 0, status = -1;
    if (!strncmp (text, "critical,", 9)) {
        critical = 1;
        text += 9;
        text += strspn (text, " \t");
    }
    if (oa_oid_bytes (name, &oid) < 0) {
        ok_free (&oid);
        return -1;
    }
    const struct on_name *known = oa_find_name (name);
    int by_name = known && !strcmp (known->brief, name);
    if (!strncmp (text, "DER:", 4)) {
        size_t n;
        text += 4;
        text += strspn (text, " \t");
        if (*text && !om_subject_id (x, text, &value) && value.n) {
            struct ok_der in = { value.p, value.n }, body;
            ok_take (&in, OK_OCTETS, &body);
            n = body.n;
            memmove (value.p, body.p, n);
            value.n = n;
            status = 0;
        }
    } else if (!strncmp (text, "ASN1:", 5)) {
        text += 5;
        text += strspn (text, " \t");
        status = oa_generate (x->conf, text, &value, 0) < 0 ? -1 : 0;
    } else if (by_name && !strcmp (name, "subjectKeyIdentifier"))
        status = om_subject_id (x, text, &value);
    else if (by_name && !strcmp (name, "authorityKeyIdentifier"))
        status = om_authority (x, text, &value);
    else if (by_name && !strcmp (name, "inhibitAnyPolicy"))
        status = oa_put_number (&value, OK_INTEGER, text);
    else if (by_name && !strcmp (name, "noCheck")) {
        ok_put_tlv (&value, OK_NULL, NULL, 0);
        status = 0;
    } else if (by_name) {
        for (int i = 0; strings[i] && status < 0; i++)
            if (!strcmp (strings[i], name))
                status = oa_put_text (&value, OA_IA5, text, strlen (text), 0);
        for (int i = 0; om_makers[i].name && status < 0; i++) {
            struct om_item *items;
            int n;
            if (strcmp (om_makers[i].name, name))
                continue;
            if ((n = om_items (x->conf, text, &items, 1)) < 0)
                break;
            if (n)
                status = om_makers[i].run (x, om_makers[i].name, items, n, &value);
            om_items_free (items, n);
            if (!om_makers[i].bare)
                ok_wrap (&value, 0, OK_SEQUENCE);
            break;
        }
    }
    if (x->new && status >= 0) {
        struct ok_der body = { oid.p, oid.n };
        char number[300];
        oa_oid_number (body, number, sizeof number);
        if (status)
            om_remove (x->new, number);
        else
            om_add (x->new, body, critical, value.p, value.n);
    }
    ok_free (&oid);
    ok_free (&value);
    return status < 0 ? -1 : 0;
}

/* Add all the extensions of a section. The two key identifiers are made even
   without a word about them, so it is noted when "none" is asked for. */
static int
om_section (const struct om_context *x, const char *section, int *no_subject_id, int *no_authority)
{
    if (strcmp (section, "default") && !oa_conf_has (x->conf, section))
        return -1;
    for (int i = 0; i < x->conf->n; i++) {
        const struct oa_value *v = &x->conf->values[i];
        if (!v->name || strcmp (v->section, section))
            continue;
        if (om_extension (x, v->name, v->value) < 0)
            return -1;
        if (no_subject_id && !strcmp (v->name, "subjectKeyIdentifier"))
            *no_subject_id = !strcmp (v->value, "none");
        if (no_authority && !strcmp (v->name, "authorityKeyIdentifier"))
            *no_authority = 1;
    }
    return 0;
}

/* Take over extensions that a certificate or a request has. */
static void
om_copy (struct om_new *new, const struct ox_cert *c, int without_ids)
{
    for (int i = 0; i < c->n_ext; i++) {
        const struct ox_ext *e = &c->ext[i];
        if (without_ids && (!strcmp (e->number, "2.5.29.14") || !strcmp (e->number, "2.5.29.35")))
            continue;
        om_add (new, e->oid, e->critical, e->value.p, e->value.n);
    }
}

static void
om_free (struct om_new *new)
{
    for (int i = 0; i < new->n_ext; i++)
        ok_free (&new->ext[i].der);
    free (new->ext);
    ok_free (&new->subject);
    ok_free (&new->issuer);
    ok_free (&new->spki);
    ok_free (&new->serial);
    memset (new, 0, sizeof *new);
}

/* ---- signing ---- */

struct om_signer { struct ok_key *key; struct ok_use use; struct ok_buf algorithm; struct ok_der old, inner; /* a signature to keep, and the algorithm in the signed part */ };

static void
om_put_hash (struct ok_buf *b, const struct od_digest *d)
{
    int which = ok_digest_oid (d);
    size_t start = b->n;
    ok_put_tlv (b, OK_OID, ok_digest_oids[which].oid, ok_digest_oids[which].n);
    ok_put_tlv (b, OK_NULL, NULL, 0);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* Prepare to sign with KEY. OPTIONS are those of -sigopt. */
static int
om_signer_open (struct om_signer *s, struct ok_key *key, const struct od_digest *digest, char *const *options, int n)
{
    const struct ov_algorithm *a = ov_algorithms;
    memset (s, 0, sizeof *s);
    s->key = key;
    s->use.padding = OP_PKCS1;
    s->use.salt = OK_SALT_AUTO_DIGEST;
    s->use.digest = key->type == OK_ED25519 ? NULL : digest;
    for (int i = 0; i < n; i++)
        if (ok_use_option (&s->use, key, options[i], 1, 0) < 0) {
            fprintf (stderr, "parameter error \"%s\"\n", options[i]);
            return -1;
        }
    struct ok_buf *b = &s->algorithm;
    if (key->type == OK_RSA && s->use.padding == OP_PSS) {
        const struct od_digest *d = s->use.digest, *mask = s->use.mask ? s->use.mask : d;
        long h = d->size, room = (long) (mbedtls_mpi_bitlen (&key->rsa[OK_N]) + 6) / 8 - h - 2;
        if (ok_digest_oid (d) < 0 || ok_digest_oid (mask) < 0 || room < 0)
            goto bad;
        if (s->use.salt < 0)
            s->use.salt = s->use.salt == OK_SALT_DIGEST || (s->use.salt == OK_SALT_AUTO_DIGEST && h < room) ? h : room;
        if (s->use.salt > room)
            goto bad;
        size_t start, inner;
        om_put_oid (b, OX_OID_PSS);
        inner = b->n;
        if (strcmp (d->name, "sha1")) {
            om_put_hash (b, d);
            ok_wrap (b, inner, 0xa0);
        }
        if (strcmp (mask->name, "sha1")) {
            start = b->n;
            om_put_oid (b, "1.2.840.113549.1.1.8");
            om_put_hash (b, mask);
            ok_wrap (b, start, OK_SEQUENCE);
            ok_wrap (b, start, 0xa1);
        }
        if (s->use.salt != 20) {
            start = b->n;
            ok_put_small (b, s->use.salt);
            ok_wrap (b, start, 0xa2);
        }
        ok_wrap (b, inner, OK_SEQUENCE);
        ok_wrap (b, 0, OK_SEQUENCE);
        return 0;
    }
    while (a->number && (a->type != key->type || (a->digest && (!s->use.digest || od_find (a->digest) != s->use.digest))))
        a++;
    if (!a->number || !key->private)
        goto bad;
    om_put_oid (b, a->number);
    if (key->type == OK_RSA)
        ok_put_tlv (b, OK_NULL, NULL, 0);
    ok_wrap (b, 0, OK_SEQUENCE);
    return 0;
bad:
    fprintf (stderr, "%s:error: this key and digest cannot sign a certificate\n", os_prog);
    return -1;
}

/* Make BODY, the first part, into the whole with the signature. */
static int
om_sign (struct om_signer *s, struct ok_buf *body)
{
    struct ok_buf bits = { 0 };
    uint8_t sum[64];
    int bad;
    ok_put (&bits, "", 1);
    if (!s->key) {
        ok_put (&bits, s->old.p, s->old.n);
        bad = 0;
    } else if (s->use.digest) {
        ox_digest (s->use.digest->name, (struct ok_der) { body->p, body->n }, sum);
        bad = ok_sign (s->key, &s->use, sum, s->use.digest->size, &bits) < 0;
    } else
        bad = ok_sign (s->key, &s->use, body->p, body->n, &bits) < 0;
    ok_put (body, s->algorithm.p, s->algorithm.n);
    ok_put_tlv (body, OK_BITS, bits.p, bits.n);
    ok_wrap (body, 0, OK_SEQUENCE);
    ok_free (&bits);
    if (bad)
        fprintf (stderr, "%s:error: cannot sign with this key\n", os_prog);
    return bad ? -1 : 0;
}

/* ---- certificates ---- */

struct om_dates { const char *from, *until; long days; };

/* A time as the option gives it, or -1. */
static long
om_time (const char *text)
{
    struct tm tm;
    size_t n = strlen (text);
    if ((n != 13 && n != 15) || oa_time_parse ((const uint8_t *) text, n, n == 15, &tm) < 0 || text[n - 1] != 'Z')
        return -1;
    long at = timegm (&tm);
    return at == -1 ? -2 : at;
}

static void
om_put_time (struct ok_buf *b, long at)
{
    char text[40];
    struct tm tm;
    time_t t = at;
    gmtime_r (&t, &tm);
    int new = tm.tm_year >= 150 || tm.tm_year < 50;
    strftime (text, sizeof text, new ? "%Y%m%d%H%M%SZ" : "%y%m%d%H%M%SZ", &tm);
    ok_put_tlv (b, new ? OA_GENTIME : OA_UTCTIME, text, strlen (text));
}

/* Put the two dates. */
static int
om_put_dates (struct ok_buf *b, const struct om_dates *d)
{
    size_t start = b->n;
    long now = time (NULL), from = now, until;
    if (d->from && strcmp (d->from, "today") && (from = om_time (d->from)) == -1) {
        fputs ("start date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ\n", stderr);
        return -1;
    }
    until = now + d->days * 86400;
    if (d->until && (until = strcmp (d->until, "today") ? om_time (d->until) : now) == -1) {
        fputs ("end date is invalid, it should be \"today\" or have format [CC]YYMMDDHHMMSSZ\n", stderr);
        return -1;
    }
    if (until < from) {
        fputs ("Error: end date before start date\n", stderr);
        return -1;
    }
    om_put_time (b, from);
    om_put_time (b, until);
    ok_wrap (b, start, OK_SEQUENCE);
    return 0;
}

static void
om_random_serial (struct ok_buf *serial)
{
    uint8_t bytes[20];
    os_random (NULL, bytes, 20);
    bytes[0] = (bytes[0] & 0x7f) | 1;
    serial->n = 0;
    ok_put (serial, bytes, 20);
}

/* The number after -set_serial. */
static int
om_option_serial (struct ok_buf *serial, const char *text)
{
    struct ok_buf b = { 0 };
    struct ok_der in, body;
    if (oa_put_number (&b, OK_INTEGER, text) < 0) {
        ok_free (&b);
        return -1;
    }
    in = (struct ok_der) { b.p, b.n };
    ok_take (&in, OK_INTEGER, &body);
    serial->n = 0;
    ok_put (serial, body.p, body.n);
    ok_free (&b);
    return 0;
}

static void
om_put_extensions (struct ok_buf *b, const struct om_new *new)
{
    size_t start = b->n;
    for (int i = 0; i < new->n_ext; i++)
        ok_put (b, new->ext[i].der.p, new->ext[i].der.n);
    ok_wrap (b, start, OK_SEQUENCE);
}

/* Sign a certificate. DATES is the DER of the two dates. */
static int
om_certificate (struct ok_buf *out, struct om_signer *s, const struct om_new *new, struct ok_der dates)
{
    out->n = 0;
    ok_put_small (out, 2);
    ok_wrap (out, 0, 0xa0);
    ok_put_tlv (out, OK_INTEGER, new->serial.p, new->serial.n);
    if (s->key)
        ok_put (out, s->algorithm.p, s->algorithm.n);
    else
        ok_put (out, s->inner.p, s->inner.n);
    ok_put (out, new->issuer.p, new->issuer.n);
    ok_put (out, dates.p, dates.n);
    ok_put (out, new->subject.p, new->subject.n);
    ok_put (out, new->spki.p, new->spki.n);
    if (new->n_ext) {
        size_t start = out->n;
        om_put_extensions (out, new);
        ok_wrap (out, start, 0xa3);
    }
    ok_wrap (out, 0, OK_SEQUENCE);
    return om_sign (s, out);
}

/* Add the two key identifiers where nothing was said about them. */
static int
om_default_ids (const struct om_context *x, int no_subject_id, int no_authority)
{
    if (!no_subject_id && !om_find (x->new, "2.5.29.14") && om_extension (x, "subjectKeyIdentifier", "hash") < 0)
        return -1;
    int own = x->signer->n == x->new->spki.n && !memcmp (x->signer->p, x->new->spki.p, x->signer->n);
    if (!no_authority && !own && !om_find (x->new, "2.5.29.35") && om_extension (x, "authorityKeyIdentifier", "keyid, issuer") < 0)
        return -1;
    return 0;
}

/* ---- requests ---- */

/* Read a request; the struct is that of a certificate without the parts that
   a request does not have. */
static int
om_request_parse (struct ox_cert *c, const uint8_t *data, size_t n)
{
    memset (c, 0, sizeof *c);
    ok_put (&c->der, data, n);
    struct ok_der in = { c->der.p, n }, all, body, tbs, one, oid, set, list, inner, x;
    if (ok_next (&in, &body, &all) != OK_SEQUENCE || !body.n || body.p[0] != OK_SEQUENCE || ok_next (&body, &tbs, &c->tbs) != OK_SEQUENCE ||
        ox_take_signature (&body, c) < 0)
        goto bad;
    c->der.n = all.n;
    if (ok_take_small (&tbs, &c->version) < 0 || ox_take_name (&tbs, &c->subject, &c->subject_all) < 0 || ox_take_spki (&tbs, c) < 0)
        goto bad;
    if (!tbs.n)
        return 0;
    if (ok_take (&tbs, 0xa0, &c->attributes) < 0 || tbs.n)
        goto bad;
    for (list = c->attributes; list.n;) {
        if (ok_take (&list, OK_SEQUENCE, &one) < 0 || ok_take (&one, OK_OID, &oid) < 0 || ok_take (&one, OA_SET, &set) < 0 || one.n)
            goto bad;
        for (x = set; x.n;)
            if (ok_next (&x, &inner, NULL) < 0)
                goto bad;
        if (!c->has_ext && (OK_IS (oid, OM_OID_REQUEST) || OK_IS (oid, OM_OID_REQUEST_MS)) && !ok_take (&set, OK_SEQUENCE, &inner) &&
            ox_take_extensions (inner, c) < 0)
            goto bad;
    }
    return 0;
bad:
    ox_free (c);
    return -1;
}

/* Is the request signed by its own key, or by KEY? */
static int
om_request_good (const struct ox_cert *c, struct ok_key *key)
{
    if (!key && !c->has_key)
        return -1;
    char number[300];
    struct ok_der parameters;
    struct ok_key *k = key ? key : (struct ok_key *) &c->key;
    ox_algorithm (c->algorithm, number, sizeof number, &parameters);
    int type = !strcmp (number, OX_OID_PSS) ? OK_RSA : OK_NOTHING;
    for (const struct ov_algorithm *a = ov_algorithms; a->number; a++)
        if (!strcmp (a->number, number))
            type = a->type;
    return type != (int) k->type ? -1 : ov_signed_by (c, k);
}

/* Read a request from a file. WHAT is for the message. */
static int
om_request_load (struct ox_cert *c, const char *name, int form, const char *what)
{
    struct ok_buf all = { 0 };
    int found = 0, opened = !os_open_in (name);
    memset (c, 0, sizeof *c);
    if (opened && !ok_read_all (os_in, &all)) {
        const char *at = (char *) all.p, *end = at + all.n;
        struct ok_block block;
        int more;
        while (form != OF_DER && !found && (more = ok_next_pem (&at, end, &block)) != 0) {
            found = more > 0 && (!strcmp (block.label, "CERTIFICATE REQUEST") || !strcmp (block.label, "NEW CERTIFICATE REQUEST")) &&
                    !om_request_parse (c, block.der.p, block.der.n);
            ok_free (&block.der);
        }
        if (!found && form != OF_PEM)
            found = !om_request_parse (c, all.p, all.n);
    }
    ok_free (&all);
    if (opened && os_in != stdin)
        fclose (os_in);
    os_in = NULL;
    if (found) {
        if (!om_request_good (c, NULL))
            fputs ("Warning: CSR self-signature does not match the contents\n", stderr);
        return 0;
    }
    if (opened && form != OF_ANY)
        fprintf (stderr, "Unable to load %s\n", what);
    else
        fprintf (stderr, "error: unable to load %s from file '%s'\n", what, name ? name : "<NULL>");
    return -1;
}

/* Sign a request. ATTRIBUTES is a list of them as DER. */
static int
om_request (struct ok_buf *out, struct om_signer *s, const struct om_new *new, const struct ok_buf *attributes)
{
    out->n = 0;
    ok_put_small (out, 0);
    ok_put (out, new->subject.p, new->subject.n);
    ok_put (out, new->spki.p, new->spki.n);
    size_t start = out->n;
    if (attributes)
        ok_put (out, attributes->p, attributes->n);
    if (new->n_ext) {
        size_t one = out->n, set;
        ok_put_tlv (out, OK_OID, OM_OID_REQUEST, sizeof OM_OID_REQUEST - 1);
        set = out->n;
        om_put_extensions (out, new);
        ok_wrap (out, set, OA_SET);
        ok_wrap (out, one, OK_SEQUENCE);
    }
    oa_sort_set (out, start);
    ok_wrap (out, start, 0xa0);
    ok_wrap (out, 0, OK_SEQUENCE);
    return om_sign (s, out);
}

/* The text of a request. */
static void
om_show_request (const struct ox_cert *c, unsigned long names, unsigned long flags)
{
    if (!(flags & OX_NO_HEADER))
        fputs ("Certificate Request:\n    Data:\n", os_out);
    if (!(flags & OX_NO_VERSION)) {
        if (!c->version)
            fputs ("        Version: 1 (0x0)\n", os_out);
        else
            fprintf (os_out, "        Version: Unknown (%ld)\n", c->version);
    }
    if (!(flags & OX_NO_SUBJECT))
        ox_show_titled ("Subject", c->subject, names);
    if (!(flags & OX_NO_PUBKEY))
        ox_show_key (c);
    if (!(flags & OX_NO_ATTRIBUTES)) {
        fputs ("        Attributes:\n", os_out);
        struct ok_der list = c->attributes, one, oid, set, value;
        if (!list.n)
            fputs ("            (none)\n", os_out);
        while (list.n) {
            char name[300];
            ok_take (&list, OK_SEQUENCE, &one);
            ok_take (&one, OK_OID, &oid);
            ok_take (&one, OA_SET, &set);
            if (OK_IS (oid, OM_OID_REQUEST) || OK_IS (oid, OM_OID_REQUEST_MS))
                continue;
            do {
                int tag = set.n ? ok_next (&set, &value, NULL) : -1;
                const char *shown = oa_object (oid, OA_FULL, name, sizeof name);
                fprintf (os_out, "            %-25s:", shown);
                if (tag == OA_PRINTABLE || tag == OA_T61 || tag == OA_NUMERIC || tag == OA_UTF8 || tag == OA_IA5)
                    fwrite (value.p, 1, value.n, os_out);
                else
                    fputs ("unable to print attribute", os_out);
                fputc ('\n', os_out);
            } while (set.n);
        }
    }
    if (!(flags & OX_NO_EXTENSIONS)) {
        fputs ("            Requested Extensions:\n", os_out);
        ox_show_extensions (c, NULL, 16, flags);
    }
    if (!(flags & OX_NO_SIGDUMP))
        ox_show_signature (c);
}

static void
om_write_request (const struct ox_cert *c, int der, int new_words)
{
    if (der)
        fwrite (c->der.p, 1, c->der.n, os_out);
    else
        ok_write_pem (new_words ? "NEW CERTIFICATE REQUEST" : "CERTIFICATE REQUEST", NULL, &c->der);
}

/* ---- req ---- */

enum { OQ_IN = 10, OQ_INFORM, OQ_OUT, OQ_OUTFORM, OQ_NEW, OQ_X509, OQ_KEY, OQ_KEYFORM, OQ_PASSIN, OQ_NEWKEY, OQ_PKEYOPT, OQ_KEYOUT, OQ_PASSOUT,
       OQ_CIPHER, OQ_NODES, OQ_CONFIG, OQ_SECTION, OQ_BATCH, OQ_SUBJ, OQ_UTF8, OQ_EXTENSIONS, OQ_ADDEXT, OQ_COPY, OQ_DAYS, OQ_FROM, OQ_UNTIL,
       OQ_SERIAL, OQ_CA, OQ_CAKEY, OQ_SIGOPT, OQ_PRECERT, OQ_VERIFY, OQ_TEXT, OQ_NOOUT, OQ_PUBKEY, OQ_SUBJECT, OQ_MODULUS, OQ_NAMEOPT, OQ_REQOPT,
       OQ_NEWHDR, OQ_VERBOSE, OQ_QUIET, OQ_NOTHING, OQ_NOTHING_VALUE, OQ_REFUSED_VALUE };

static const struct os_option oq_options[] = {
    { "new", OQ_NEW, 0, "Make a new request" },
    { "x509", OQ_X509, 0, "Make a certificate instead, signed by its own key or by -CA" },
    { "key", OQ_KEY, 's', "The private key" }, { "keyform", OQ_KEYFORM, 'f', "Form of the key; PEM and DER are both tried" },
    { "passin", OQ_PASSIN, 's', "Where the password of the key comes from" },
    { "newkey", OQ_NEWKEY, 's', "Make a key: rsa:BITS, ec, ed25519" },
    { "pkeyopt", OQ_PKEYOPT, 's', "NAME:VALUE for the new key; may be given again" },
    { "keyout", OQ_KEYOUT, 's', "Write the new key to this file" },
    { "noenc", OQ_NODES, 0, "Do not encrypt the new key" }, { "nodes", OQ_NODES, 0, "The same" },
    { "passout", OQ_PASSOUT, 's', "Where the password for the new key comes from" },
    { "cipher", OQ_CIPHER, 's', "The cipher for the new key" },
    { "subj", OQ_SUBJ, 's', "The name, as /C=DE/O=Example/CN=example.org" }, { "utf8", OQ_UTF8, 0, "The text of names is UTF-8" },
    { "multivalue-rdn", OQ_NOTHING, 0, NULL },
    { "addext", OQ_ADDEXT, 's', "Add an extension, as subjectAltName=DNS:example.org; may be given again" },
    { "extensions", OQ_EXTENSIONS, 's', "The section with the extensions" }, { "reqexts", OQ_EXTENSIONS, 's', "The same" },
    { "copy_extensions", OQ_COPY, 's', "What to take over from the request: none, copy or copyall" },
    { "config", OQ_CONFIG, 's', "The configuration file" }, { "section", OQ_SECTION, 's', "The section to use there, in place of req" },
    { "batch", OQ_BATCH, 0, "Ask nothing" },
    { "days", OQ_DAYS, 'p', "How many days the certificate is good; 30" },
    { "not_before", OQ_FROM, 's', "The first date, as YYYYMMDDHHMMSSZ or today" }, { "not_after", OQ_UNTIL, 's', "The last date, in the same form" },
    { "set_serial", OQ_SERIAL, 's', "The serial number" },
    { "CA", OQ_CA, 's', "The certificate of the issuer" }, { "CAkey", OQ_CAKEY, 's', "The private key of the issuer" },
    { "sigopt", OQ_SIGOPT, 's', "NAME:VALUE for the signature; may be given again" },
    { "precert", OQ_PRECERT, 0, "Mark the certificate as one for the transparency logs" },
    { "in", OQ_IN, 's', "Read a request from this file" }, { "inform", OQ_INFORM, 'F', "Form of the input, PEM or DER; both are tried" },
    { "out", OQ_OUT, 's', "Write to this file" }, { "outform", OQ_OUTFORM, 'F', "Form of the output, PEM or DER" },
    { "noout", OQ_NOOUT, 0, "Leave out the request itself" }, { "text", OQ_TEXT, 0, "Show all as text" },
    { "verify", OQ_VERIFY, 0, "Check the signature of the request" }, { "subject", OQ_SUBJECT, 0, "Show the name" },
    { "pubkey", OQ_PUBKEY, 0, "Show the public key as PEM" }, { "modulus", OQ_MODULUS, 0, "Show the modulus of an RSA key" },
    { "nameopt", OQ_NAMEOPT, 's', "How to show names" }, { "reqopt", OQ_REQOPT, 's', "What to leave out of the text" },
    { "newhdr", OQ_NEWHDR, 0, "Write NEW into the first and last line" }, { "verbose", OQ_VERBOSE, 0, "Tell more" },
    { "quiet", OQ_QUIET, 0, "Show no dots while a key is made" },
    { "rand", OQ_NOTHING_VALUE, 's', NULL }, { "writerand", OQ_NOTHING_VALUE, 's', NULL }, { "engine", OQ_NOTHING_VALUE, 's', NULL },
    { "keygen_engine", OQ_NOTHING_VALUE, 's', NULL }, { "provider", OQ_NOTHING_VALUE, 's', NULL }, { "provider-path", OQ_NOTHING_VALUE, 's', NULL },
    { "propquery", OQ_NOTHING_VALUE, 's', NULL }, { "provparam", OQ_NOTHING_VALUE, 's', NULL }, { "vfyopt", OQ_REFUSED_VALUE, 's', NULL },
    { NULL, 0, 0, NULL }
};

/* What is used when the system has no configuration file. */
static const char om_config[] =
    "[req]\ndefault_bits=2048\ndefault_keyfile=privkey.pem\ndistinguished_name=dn\nattributes=more\nx509_extensions=v3_ca\nstring_mask=utf8only\n"
    "[dn]\ncountryName=Country (two letters)\ncountryName_default=AU\ncountryName_min=2\ncountryName_max=2\n"
    "stateOrProvinceName=State or province\nlocalityName=Town\norganizationName=Organization\norganizationalUnitName=Department\n"
    "commonName=Common name (the host or your name)\ncommonName_max=64\nemailAddress=Mail address\nemailAddress_max=64\n"
    "[more]\nchallengePassword=Challenge password\nchallengePassword_min=4\nchallengePassword_max=20\n"
    "[v3_ca]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always,issuer\nbasicConstraints=critical,CA:true\n";

static int
om_load_config (struct oa_conf *c, const char *name, int verbose)
{
    const char *variable = getenv ("OPENSSL_CONF");
    const char *path = name ? name : variable ? variable : "/usr/lib/ssl/openssl.cnf";
    char *section = savestring ("default");
    int status = 0;
    if (verbose && *path)
        fprintf (stderr, "Using configuration from %s\n", path);
    memset (c, 0, sizeof *c);
    if (!*path)
        ;
    else if (!name && !variable && access (path, F_OK))
        status = oa_conf_file (c, path, fmemopen ((char *) om_config, sizeof om_config - 1, "r"), &section, 0);
    else
        status = oa_conf_load (c, path);
    free (section);
    return status < 0 ? -1 : 0;
}

/* Ask for one value. Returns 0 with it in *VALUE, 1 when it is left out. */
static int
om_ask (const char *text, const char *preset, const char *standard, long least, long most, int batch, char **value)
{
    char *line = NULL;
    size_t room = 0;
    *value = NULL;
    while (1) {
        if (!batch)
            fprintf (stderr, "%s [%s]:", text, standard);
        ssize_t n;
        if (preset) {
            free (line);
            line = savestring (preset);
            n = strlen (line);
            fprintf (stderr, "%s\n", preset);
        } else if (batch) {
            free (line);
            line = savestring ("");
            n = 0;
        } else {
            fflush (stderr);
            n = getline (&line, &room, stdin);
            if (n <= 0 || line[n - 1] != '\n') {
                if (n > 0)
                    fputs ("Missing newline at end of input\n", stderr);
                free (line);
                return -1;
            }
            line[--n] = '\0';
        }
        if (!strcmp (line, ".")) {
            free (line);
            return 1;
        }
        const char *use = n ? line : standard;
        if (!*use) {
            free (line);
            return 1;
        }
        long length = strlen (use);
        int bad = (least > 0 && length < least) || (most >= 0 && length > most);
        if (least > 0 && length < least)
            fprintf (stderr, "String too short, must be at least %ld bytes long\n", least);
        else if (bad)
            fprintf (stderr, "String too long, must be at most %ld bytes long\n", most);
        if (!bad)
            *value = savestring (use);
        if (!bad || batch || preset) {
            free (line);
            return bad ? -1 : 0;
        }
    }
}

/* The setting NAME_SUFFIX of a field that is asked for. */
static const char *
om_beside (const struct oa_conf *c, const char *section, const char *name, const char *suffix)
{
    char all[300];
    snprintf (all, sizeof all, "%s_%s", name, suffix);
    return oa_conf_get (c, section, all);
}

/* Put one attribute of a request. */
static int
om_put_attribute (struct ok_buf *b, const char *type, const char *value, int utf8)
{
    struct om_name one = { 0 };
    int bad = om_name_add (&one, type, value, utf8, 0) < 0;
    if (!bad) {
        struct ok_der in = { one.parts[0].der.p, one.parts[0].der.n }, body, oid;
        size_t start = b->n;
        ok_take (&in, OK_SEQUENCE, &body);
        ok_take (&body, OK_OID, &oid);
        ok_put_tlv (b, OK_OID, oid.p, oid.n);
        ok_put_tlv (b, OA_SET, body.p, body.n);
        ok_wrap (b, start, OK_SEQUENCE);
    }
    om_name_free (&one);
    return bad ? -1 : 0;
}

/* Ask for the fields of a section, for the name or for the attributes. */
static int
om_ask_section (const struct oa_conf *c, const char *section, int batch, int utf8, struct om_name *name, struct ok_buf *attributes)
{
    for (int i = 0, with; i < c->n; i++) {
        const struct oa_value *v = &c->values[i];
        static const char *const beside[] = { "_min", "_max", "_default", "_value" };
        int skip = !v->name || strcmp (v->section, section);
        size_t n = v->name ? strlen (v->name) : 0;
        for (int j = 0; j < 4; j++)
            skip |= n > strlen (beside[j]) && !strcmp (v->name + n - strlen (beside[j]), beside[j]);
        if (skip)
            continue;
        const char *type = om_type_of (v->name, &with);
        if (!oa_find_name (type) && !oa_find_number (type))
            continue;
        const char *standard = om_beside (c, section, v->name, "default"), *least = om_beside (c, section, v->name, "min"),
                   *most = om_beside (c, section, v->name, "max");
        char *value;
        int got = om_ask (v->value, om_beside (c, section, v->name, "value"), standard ? standard : "", least ? atol (least) : -1,
                          most ? atol (most) : -1, batch, &value);
        if (!got)
            got = name ? om_name_add (name, type, value, utf8, with) : om_put_attribute (attributes, type, value, utf8);
        free (value);
        if (got < 0)
            return -1;
    }
    return 0;
}

/* The section that a setting names, or -1. */
static int
om_section_of (const struct oa_conf *c, const char *section, const char *name, const char **found)
{
    *found = oa_conf_get (c, section, name);
    if (!*found || oa_conf_has (c, *found))
        return 0;
    fprintf (stderr, "Unable to get '%s' section\n", *found);
    return -1;
}

/* Get the name and the attributes from the configuration, or by asking.
   Without SUBJECT only look whether the sections are there. */
static int
om_fill (const struct oa_conf *c, const char *section, int batch, int utf8, int attributes, struct ok_buf *subject, struct ok_buf *more)
{
    const char *names, *extra = NULL, *prompt = oa_conf_get (c, section, "prompt");
    struct om_name name = { 0 };
    if (om_section_of (c, section, "distinguished_name", &names) < 0 || om_section_of (c, section, "attributes", &extra) < 0)
        return -1;
    if (!subject)                       /* the name is there already */
        return 0;
    if (!attributes)
        extra = NULL;
    int count = 0, status = 0;
    for (int i = 0; names && i < c->n; i++)
        count += c->values[i].name && !strcmp (c->values[i].section, names);
    if (prompt && !strcmp (prompt, "no")) {
        if (!count) {
            fputs ("Error: No objects specified in config file\n", stderr);
            return -1;
        }
        status = om_name_section (&name, c, names, utf8);
        for (int i = 0; !status && extra && i < c->n; i++)
            if (c->values[i].name && !strcmp (c->values[i].section, extra))
                status = om_put_attribute (more, c->values[i].name, c->values[i].value, utf8);
    } else {
        if (!batch)
            fputs ("You are about to be asked to enter information that will be incorporated\n"
                   "into your certificate request.\n"
                   "What you are about to enter is what is called a Distinguished Name or a DN.\n"
                   "There are quite a few fields but you can leave some blank\n"
                   "For some fields there will be a default value,\n"
                   "If you enter '.', the field will be left blank.\n-----\n", stderr);
        if (!count) {
            fputs ("Error: No objects specified in config file\n", stderr);
            return -1;
        }
        status = om_ask_section (c, names, batch, utf8, &name, NULL);
        if (!status && !name.n) {
            fputs ("Error: No objects specified in config file\n", stderr);
            status = -1;
        }
        if (!status && extra) {
            count = 0;
            for (int i = 0; i < c->n; i++)
                count += c->values[i].name && !strcmp (c->values[i].section, extra);
            if (count && !batch)
                fputs ("\nPlease enter the following 'extra' attributes\nto be sent with your certificate request\n", stderr);
            status = om_ask_section (c, extra, batch, utf8, NULL, more);
        }
    }
    if (!status)
        om_name_put (subject, &name, 0);
    om_name_free (&name);
    return status;
}

/* Make the key that -newkey describes. */
static int
om_new_key (struct ok_key *k, const char *text, const char *standard_bits, char *const *options, int n, int quiet, int verbose)
{
    long bits = standard_bits ? atol (standard_bits) : 2048;
    const char *colon = text ? strchr (text, ':') : NULL;
    char name[64] = "rsa";
    mbedtls_mpi e;
    if (text)
        snprintf (name, sizeof name, "%.*s", colon ? (int) (colon - text) : 63, text);
    if (text && isdigit ((unsigned char) *text)) {
        strcpy (name, "rsa");
        colon = text - 1;
    }
    k->type = !strcasecmp (name, "rsa") ? OK_RSA : !strcasecmp (name, "ec") ? OK_EC : !strcasecmp (name, "ed25519") ? OK_ED25519
        : !strcasecmp (name, "x25519") ? OK_X25519 : OK_NOTHING;
    if (k->type == OK_RSA && colon && isdigit ((unsigned char) colon[1]))
        bits = atol (colon + 1);
    else if (colon || !strcasecmp (name, "param")) {
        const char *file = colon ? colon + 1 : "";
        ok_key_free (k);
        ok_key_init (k);
        if (access (file, R_OK)) {
            fprintf (stderr, "Cannot open parameter file %s\n", file);
            return -1;
        }
        if (ok_load_parameters (k, file, OF_ANY) < 0) {
            fprintf (stderr, "Error reading parameter file %s\n", file);
            return -1;
        }
    }
    if (k->type == OK_NOTHING) {
        static const char *const elsewhere[] = { "rsa-pss", "dsa", "dh", "x448", "ed448", "sm2", NULL };
        for (int i = 0; elsewhere[i]; i++)
            if (!strcasecmp (elsewhere[i], name) || !strncasecmp (name, "ML-", 3) || !strncasecmp (name, "SLH-", 4)) {
                fprintf (stderr, "%s: keys of the kind %s are not supported\n", os_prog, name);
                return -1;
            }
        fputs ("Error allocating keygen context\n", stderr);
        return -1;
    }
    if (k->type == OK_RSA && bits < 512) {
        fputs ("Error setting keysize\n", stderr);
        return -1;
    }
    mbedtls_mpi_init (&e);
    int status = mbedtls_mpi_lset (&e, 65537) ? -1 : 0;
    for (int i = 0; i < n && !status; i++)
        if (ok_genpkey_option (k, options[i], &bits, &e) < 0) {
            fprintf (stderr, "Key parameter error \"%s\"\n", options[i]);
            status = -1;
        }
    if (!status && verbose)
        fprintf (stderr, "Generating %s key with %ld bits\n", name, bits);
    if (!status && k->type == OK_RSA) {
        ok_show_work = !quiet;
        status = ok_new_rsa (k, bits, &e);
    } else if (!status && ((k->type == OK_EC && !k->curve) || ok_make (k) < 0)) {
        fprintf (stderr, "%s: Error generating %s key\n", os_prog, name);
        status = -1;
    }
    mbedtls_mpi_free (&e);
    return status;
}

/* Put a certificate or request together again with another name. */
static void
om_rename (struct ox_cert *c, const struct ok_buf *subject)
{
    struct ok_buf b = { 0 };
    struct ox_cert changed;
    ok_put_small (&b, c->version);
    ok_put (&b, subject->p, subject->n);
    ok_put (&b, c->spki.p, c->spki.n);
    ok_put_tlv (&b, 0xa0, c->attributes.p, c->attributes.n);
    ok_wrap (&b, 0, OK_SEQUENCE);
    ok_put (&b, c->algorithm.p, c->algorithm.n);
    size_t start = b.n;
    ok_put (&b, "", 1);
    ok_put (&b, c->signature.p, c->signature.n);
    ok_wrap (&b, start, OK_BITS);
    ok_wrap (&b, 0, OK_SEQUENCE);
    if (!om_request_parse (&changed, b.p, b.n)) {
        ox_free (c);
        *c = changed;
    }
    ok_free (&b);
}

/* The way in which extensions are copied, or -1. */
static int
om_copy_way (const char *text, const char *quote)
{
    int way = !strcmp (text, "none") ? 0 : !strcmp (text, "copy") ? 1 : !strcmp (text, "copyall") ? 2 : -1;
    if (way < 0)
        fprintf (stderr, "Invalid extension copy option: %s%s%s\n", quote, text, quote);
    return way;
}

/* Take the names of objects from the section that oid_section names. */
static int
om_add_names (const struct oa_conf *c)
{
    const char *text = oa_conf_get (c, NULL, "oid_section");
    if (!text)
        return 0;
    if (!oa_conf_has (c, text)) {
        fprintf (stderr, "problem loading oid section %s\n", text);
        return -1;
    }
    for (int i = 0; i < c->n; i++) {
        const struct oa_value *v = &c->values[i];
        if (!v->name || strcmp (v->section, text))
            continue;
        struct ok_buf oid = { 0 };
        int bad = !isdigit ((unsigned char) *v->value) || oa_oid_bytes (v->value, &oid) < 0;
        ok_free (&oid);
        if (bad) {
            fprintf (stderr, "problem creating object %s=%s\n", v->name, v->value);
            return -1;
        }
        oa_add_name (v->value, v->name, v->name);
    }
    return 0;
}

struct oq_state {
    struct oa_conf conf, added;
    struct ok_key key, ca_key;
    struct ox_list ca;
    struct ox_cert request;
    struct om_new new;
    struct om_signer signer;
    struct ok_buf attributes, dates, made, signer_spki;
    char *pass_in, *pass_out, **key_options, **sign_options, **more;
    int n_key_options, n_sign_options, n_more;
};

static int
om_add_lines (struct oq_state *q)
{
    for (int i = 0; i < q->n_more; i++) {
        char *text = q->more[i], *equal = strchr (text, '=');
        const char *start = text + strspn (text, " \t");
        if (!equal) {
            fputs ("Parse error on -addext: missing '='\n", stderr);
            return -1;
        }
        char *name = om_trim (start, equal - start);
        if (!name) {
            fputs ("Parse error on -addext: missing key\n", stderr);
            return -1;
        }
        if (oa_conf_get (&q->added, "added", name)) {
            fprintf (stderr, "Duplicate extension name: %s\n", name);
            free (name);
            return -1;
        }
        char *value = oa_conf_expand (&q->added, "added", equal + 1 + strspn (equal + 1, " \t"));
        if (value)
            oa_conf_set (&q->added, "added", name, value);
        free (value);
        free (name);
        if (!value)
            return -1;
    }
    /* What such an extension refers to is in the configuration file. */
    for (int i = 0; q->n_more && i < q->conf.n; i++)
        if (q->conf.values[i].name && strcmp (q->conf.values[i].section, "added"))
            oa_conf_set (&q->added, q->conf.values[i].section, q->conf.values[i].name, q->conf.values[i].value);
    return 0;
}

static int
oq_run (struct oq_state *q)
{
    const char *in = NULL, *out = NULL, *key = NULL, *newkey = NULL, *keyout = NULL, *pass_in = NULL, *pass_out = NULL, *config = NULL,
               *section = "req", *subj = NULL, *extensions = NULL, *serial = NULL, *ca = NULL, *ca_key = NULL, *cipher_name = "aes-256-cbc",
               *digest_name = NULL, *text;
    int option, in_form = OF_ANY, out_form = OF_PEM, new = 0, x509 = 0, key_form = OF_ANY, encrypted = 1, batch = 0, utf8 = 0, copy = -1,
        precert = 0, verify = 0, shown = 0, noout = 0, pubkey = 0, subject = 0, modulus = 0, new_words = 0, verbose = 0, quiet = 0, status = 1;
    unsigned long names = OX_DEFAULT, parts = 0;
    const struct od_digest *digest = NULL;
    struct om_dates dates = { NULL, NULL, 0 };
    struct ok_buf wanted_serial = { 0 };
    while ((option = os_next (oq_options, 1)) != OS_END)
        switch (option) {
        case OS_WRONG: goto out;
        case OS_HELP: status = os_help (oq_options, "", "Make or show certificate requests. -DIGEST is for the signature, as -sha256."); goto out;
        case OS_OTHER:
            if (ov_digest_option (&digest, &digest_name) < 0)
                goto out;
            break;
        case OQ_IN: in = os_opt.arg; break;
        case OQ_INFORM: in_form = os_opt.number; break;
        case OQ_OUT: out = os_opt.arg; break;
        case OQ_OUTFORM: out_form = os_opt.number; break;
        case OQ_NEW: new = 1; break;
        case OQ_X509: x509 = 1; break;
        case OQ_KEY: key = os_opt.arg; break;
        case OQ_KEYFORM: key_form = os_opt.number; break;
        case OQ_PASSIN: pass_in = os_opt.arg; break;
        case OQ_NEWKEY: newkey = os_opt.arg; new = 1; break;
        case OQ_PKEYOPT: q->key_options[q->n_key_options++] = os_opt.arg; break;
        case OQ_KEYOUT: keyout = os_opt.arg; break;
        case OQ_PASSOUT: pass_out = os_opt.arg; break;
        case OQ_CIPHER: cipher_name = os_opt.arg; break;
        case OQ_NODES: encrypted = 0; break;
        case OQ_CONFIG: config = os_opt.arg; break;
        case OQ_SECTION: section = os_opt.arg; break;
        case OQ_BATCH: batch = 1; break;
        case OQ_SUBJ: subj = os_opt.arg; break;
        case OQ_UTF8: utf8 = 1; break;
        case OQ_EXTENSIONS: extensions = os_opt.arg; break;
        case OQ_ADDEXT: q->more[q->n_more++] = os_opt.arg; break;
        case OQ_COPY:
            if ((copy = om_copy_way (os_opt.arg, "\"")) < 0)
                goto out;
            break;
        case OQ_DAYS: dates.days = os_opt.number; break;
        case OQ_FROM: dates.from = os_opt.arg; break;
        case OQ_UNTIL: dates.until = os_opt.arg; break;
        case OQ_SERIAL:
            if (om_option_serial (&wanted_serial, os_opt.arg) < 0) {
                os_usage ();
                goto out;
            }
            serial = os_opt.arg;
            break;
        case OQ_CA: ca = os_opt.arg; x509 = 1; break;
        case OQ_CAKEY: ca_key = os_opt.arg; break;
        case OQ_SIGOPT: q->sign_options[q->n_sign_options++] = os_opt.arg; break;
        case OQ_PRECERT: precert = new = 1; break;
        case OQ_VERIFY: verify = 1; break;
        case OQ_TEXT: shown = 1; break;
        case OQ_NOOUT: noout = 1; break;
        case OQ_PUBKEY: pubkey = 1; break;
        case OQ_SUBJECT: subject = 1; break;
        case OQ_MODULUS: modulus = 1; break;
        case OQ_NAMEOPT:
            if (ox_name_flags (os_opt.arg, &names) < 0) {
                os_usage ();
                goto out;
            }
            break;
        case OQ_REQOPT:
            if (ox_cert_flags (os_opt.arg, &parts) < 0) {
                os_usage ();
                goto out;
            }
            break;
        case OQ_NEWHDR: new_words = 1; break;
        case OQ_VERBOSE: verbose = 1; quiet = 0; break;
        case OQ_QUIET: quiet = 1; verbose = 0; break;
        case OQ_REFUSED_VALUE:
            fprintf (stderr, "%s: %s is not supported\n", os_prog, os_opt.argv[os_opt.at - 2]);
            goto out;
        default: break;
        }
    if (os_no_extra ())
        goto out;
    struct oc_cipher cipher;
    if (encrypted && !oc_find (cipher_name, &cipher)) {
        fprintf (stderr, "Unknown cipher: %s\n", cipher_name);
        os_usage ();
        goto out;
    }
    if (!x509) {
        const char *ignored = dates.days ? "-days" : dates.from ? "-not_before" : dates.until ? "-not_after" : NULL;
        if (ignored)
            fprintf (stderr, "Warning: Ignoring %s without -x509; not generating a certificate\n", ignored);
    }
    if (x509 && !in)
        new = 1;
    if (ok_passwords (pass_in, pass_out, &q->pass_in, &q->pass_out, "Error getting passwords") < 0)
        goto out;
    if (om_load_config (&q->conf, config, verbose) < 0)
        goto out;
    if ((text = oa_conf_get (&q->conf, NULL, "oid_file"))) {
        if (access (text, R_OK))
            fprintf (stderr, "%s:error: oid_file: %s: %s\n", os_prog, text, strerror (errno));
        else
            oa_read_names (text);
    }
    if (om_add_names (&q->conf) < 0)
        goto out;
    if (om_add_lines (q) < 0)
        goto out;
    if (!digest) {
        text = oa_conf_get (&q->conf, section, "default_md");
        if (text && strcmp (text, "default") && !(digest = od_find (text)))
            fprintf (stderr, "%s:error: default_md: the digest %s is not known, so this is SHA-256\n", os_prog, text);
        if (!digest)
            digest = od_find ("sha256");
    }
    if (!extensions)
        extensions = oa_conf_get (&q->conf, section, x509 ? "x509_extensions" : "req_extensions");
    struct om_context test = { &q->conf, NULL, NULL, NULL, !x509 }, test_added = { &q->added, NULL, NULL, NULL, !x509 };
    if (extensions && (x509 || new) && om_section (&test, extensions, NULL, NULL) < 0) {
        fprintf (stderr, "Error checking %s extension section %s\n", x509 ? "x509" : "request", extensions);
        goto out;
    }
    if (q->n_more && om_section (&test_added, "added", NULL, NULL) < 0) {
        fputs ("Error checking extensions defined using -addext\n", stderr);
        goto out;
    }
    if (!pass_in && (text = oa_conf_get (&q->conf, section, "input_password")))
        q->pass_in = savestring (text);
    if (!pass_out && (text = oa_conf_get (&q->conf, section, "output_password")))
        q->pass_out = savestring (text);
    if ((text = oa_conf_get (&q->conf, section, "string_mask")) && om_set_mask (text) < 0) {
        fprintf (stderr, "Invalid global string mask setting %s\n", text);
        goto out;
    }
    if ((text = oa_conf_get (&q->conf, section, "utf8")) && !strcmp (text, "yes"))
        utf8 = 1;
    int private = 0;
    if (key) {
        if (newkey)
            fputs ("Warning: Not generating key via given -newkey option since -key is given\n", stderr);
        if (ok_load (&q->key, key, key_form, 0, q->pass_in, "") < 0)
            goto out;
    } else if (new) {
        if (om_new_key (&q->key, newkey, oa_conf_get (&q->conf, section, "default_bits"), q->key_options, q->n_key_options, quiet, verbose) < 0)
            goto out;
        if (!keyout)
            keyout = oa_conf_get (&q->conf, section, "default_keyfile");
        text = oa_conf_get (&q->conf, section, "encrypt_rsa_key");
        if (!text)
            text = oa_conf_get (&q->conf, section, "encrypt_key");
        if (text && !strcmp (text, "no"))
            encrypted = 0;
        if (verbose)
            fprintf (stderr, "Writing private key to %s%s%s\n", keyout ? "'" : "", keyout ? keyout : "stdout", keyout ? "'" : "");
        if (ok_open_out (keyout, 1) < 0)
            goto out;
        int bad = ok_write (&q->key, OW_PRIVATE, 0, encrypted ? &cipher : NULL, q->pass_out) < 0;
        if (os_out != stdout)
            bad |= fclose (os_out) != 0;
        os_out = NULL;
        if (bad)
            goto out;
        private = 1;
        fputs ("-----\n", stderr);
    }
    if (!new) {
        if (key)
            fputs ("Warning: Not placing -key in cert or request since request is used\n", stderr);
        if (om_request_load (&q->request, in, in_form, "X509 request") < 0)
            goto out;
    }
    if (ca) {
        if (ok_load (&q->ca_key, ca_key ? ca_key : ca, OF_ANY, 0, q->pass_in,
                     ca_key ? "issuer private key from -CAkey arg" : "issuer private key from -CA arg") < 0)
            goto out;
        if (ox_load (ca, OF_ANY, 1, "certificate of issuer cert from -CA arg", &q->ca) < 0)
            goto out;
    } else if (ca_key)
        fputs ("Warning: Ignoring -CAkey option since no -CA option is given\n", stderr);
    if (subj && om_name_option (&q->new.subject, subj, utf8) < 0)
        goto out;
    if (new && om_fill (&q->conf, section, batch, utf8, !x509, subj ? NULL : &q->new.subject, &q->attributes) < 0) {
        fputs ("Error making certificate request\n", stderr);
        goto out;
    }
    if (new)
        ok_put_public (&q->new.spki, &q->key);
    if (new || x509) {
        struct ok_key *with = ca ? &q->ca_key : &q->key;
        if (!ca && !new && !key) {
            fputs ("Must provide a signature key using -key or provide -CA / -CAkey\n", stderr);
            goto out;
        }
        ok_put_public (&q->signer_spki, with);
        const struct ox_cert *issuer = ca ? q->ca.c : NULL;
        struct om_context x = { &q->conf, &q->new, issuer, &q->signer_spki, !x509 };
        struct om_context added = { &q->added, &q->new, issuer, &q->signer_spki, !x509 };
        int no_id = 0, no_authority = 0;
        if (x509) {
            if (issuer && (issuer->spki.n != q->signer_spki.n || memcmp (issuer->spki.p, q->signer_spki.p, issuer->spki.n))) {
                fputs ("Issuer CA certificate and key do not match\n", stderr);
                goto out;
            }
            if (ca && (key || newkey))
                fputs ("Warning: Not using -key or -newkey for signing since -CA option is given\n", stderr);
            if (!new) {
                if (!q->new.subject.n)
                    ok_put (&q->new.subject, q->request.subject_all.p, q->request.subject_all.n);
                ok_put (&q->new.spki, q->request.spki.p, q->request.spki.n);
                if (copy < 0)
                    fputs ("Warning: No -copy_extensions given; ignoring any extensions in the request\n", stderr);
                else if (copy)
                    om_copy (&q->new, &q->request, 0);
            }
            if (issuer)
                ok_put (&q->new.issuer, issuer->subject_all.p, issuer->subject_all.n);
            else if (!new)
                ok_put (&q->new.issuer, q->request.subject_all.p, q->request.subject_all.n);
            else
                ok_put (&q->new.issuer, q->new.subject.p, q->new.subject.n);
            if (serial)
                ok_put (&q->new.serial, wanted_serial.p, wanted_serial.n);
            else
                om_random_serial (&q->new.serial);
            if (!dates.days)
                dates.days = 30;
            if (om_put_dates (&q->dates, &dates) < 0)
                goto out;
            if (!issuer && (q->new.spki.n != q->signer_spki.n || memcmp (q->new.spki.p, q->signer_spki.p, q->new.spki.n)))
                fputs ("Warning: Signature key and public key of cert do not match\n", stderr);
        }
        if (extensions && om_section (&x, extensions, &no_id, &no_authority) < 0) {
            fprintf (stderr, "Error adding %s extensions from section %s\n", x509 ? "x509" : "request", extensions);
            goto out;
        }
        if (q->n_more && om_section (&added, "added", &no_id, &no_authority) < 0) {
            fprintf (stderr, "Error adding %sextensions defined via -addext\n", x509 ? "" : "request ");
            goto out;
        }
        if (precert)
            om_add (&q->new, (struct ok_der) { (uint8_t *) "\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x03", 10 }, 1, "\x05\x00", 2);
        if (x509 && om_default_ids (&x, no_id, no_authority) < 0)
            goto out;
        if (om_signer_open (&q->signer, with, digest, q->sign_options, q->n_sign_options) < 0)
            goto out;
        struct ox_cert made;
        if (x509 ? om_certificate (&q->made, &q->signer, &q->new, (struct ok_der) { q->dates.p, q->dates.n }) < 0 ||
                   ox_cert_parse (&made, q->made.p, q->made.n, 0) < 0
                 : om_request (&q->made, &q->signer, &q->new, &q->attributes) < 0 || om_request_parse (&made, q->made.p, q->made.n) < 0)
            goto out;
        ox_free (&q->request);
        q->request = made;
    } else if (subj)
        om_rename (&q->request, &q->new.subject);
    const struct ox_cert *c = &q->request;
    if (verify && x509) {
        fprintf (stderr, "%s:error: -verify is for requests, not for certificates\n", os_prog);
        goto out;
    }
    if (verify) {
        int good = om_request_good (c, key ? &q->key : NULL);
        if (good < 0)
            goto out;
        fprintf (good ? stdout : stderr, "Certificate request self-signature verify %s\n", good ? "OK" : "failure");
        if (!good)
            goto out;
    }
    if (noout && !shown && !modulus && !subject && !pubkey) {
        status = 0;
        goto out;
    }
    if (private && out && keyout && !strcmp (out, keyout)) {
        if (!(os_out = fopen (out, "ab"))) {
            fprintf (stderr, "Can't open \"%s\" for writing, %s\n", out, strerror (errno));
            goto out;
        }
    } else if (os_open_out (out) < 0)
        goto out;
    if (pubkey) {
        if (!c->has_key) {
            fputs ("Error getting public key\n", stderr);
            goto out;
        }
        oz_show_pubkey (c);
    }
    if (shown) {
        if (x509)
            ox_show_cert (c, names, parts);
        else
            om_show_request (c, names, parts);
    }
    if (subject)
        oz_show_name ("subject", c->subject, names);
    if (modulus) {
        if (!c->has_key) {
            fputs ("Modulus is unavailable\n", stderr);
            goto out;
        }
        oz_show_modulus (&c->key, "Wrong Algorithm type");
    }
    status = 0;
    if (!noout && !x509)
        om_write_request (c, out_form == OF_DER, new_words);
    else if (!noout && out_form == OF_DER)
        fwrite (c->der.p, 1, c->der.n, os_out);
    else if (!noout)
        ok_write_pem ("CERTIFICATE", NULL, &c->der);
out:
    ok_free (&wanted_serial);
    return status;
}

static void
om_forget (char *password)
{
    if (password)
        explicit_bzero (password, strlen (password));
    free (password);
}

static int
os_req (void)
{
    struct oq_state q;
    memset (&q, 0, sizeof q);
    ok_key_init (&q.key);
    ok_key_init (&q.ca_key);
    q.key_options = xmalloc (os_opt.argc * sizeof *q.key_options);
    q.sign_options = xmalloc (os_opt.argc * sizeof *q.sign_options);
    q.more = xmalloc (os_opt.argc * sizeof *q.more);
    int status = oq_run (&q);
    ok_key_free (&q.key);
    ok_key_free (&q.ca_key);
    ox_list_free (&q.ca);
    ox_free (&q.request);
    om_free (&q.new);
    ok_free (&q.signer.algorithm);
    ok_free (&q.attributes);
    ok_free (&q.dates);
    ok_free (&q.made);
    ok_free (&q.signer_spki);
    oa_conf_free (&q.conf);
    oa_conf_free (&q.added);
    om_forget (q.pass_in);
    om_forget (q.pass_out);
    free (q.key_options);
    free (q.sign_options);
    free (q.more);
    return status;
}

#endif
