/* SPDX-License-Identifier: MIT */
/* ssh-certificates.h: the parts of ssh-keygen about trust: signatures of
   files (PROTOCOL.sshsig) and who may make them, certificates
   (PROTOCOL.certkeys) and lists of revoked keys (PROTOCOL.krl). It is
   included by ssh-keygen.c after the functions for keys and messages. */
#ifndef BASHOS_SSH_CERTIFICATES_H
#define BASHOS_SSH_CERTIFICATES_H

#include <sys/file.h>

/* ---- signing and checking ---- */

/* Sign N bytes with a private key; the signature with its algorithm goes
   onto OUT. An RSA key signs with SHA-512 unless WEAKER says SHA-256. */
static int
kc_sign (const struct sp_key *key, const void *data, size_t n, int weaker, struct sp_bytes *out)
{
    char *type = kg_key_type (&key->private);
    int hash = !strcmp (type, "ssh-rsa") ? (weaker ? KG_SHA256 : KG_SHA512) : strstr (type, "nistp256") ? KG_SHA256 :
               strstr (type, "nistp384") ? KG_SHA384 : strstr (type, "nistp521") ? KG_SHA512 : KG_AUTO, good = 0;
    ssh_key made = sp_for_libssh (key);
    kg_signature signature = NULL;
    ssh_string blob = NULL;
    if (made && (signature = pki_sign_data (made, hash, data, n)) && ssh_pki_export_signature_blob (signature, &blob) == SSH_OK) {
        sp_put (out, ssh_string_data (blob), ssh_string_len (blob));
        good = 1;
    }
    ssh_string_free (blob);
    ssh_signature_free (signature);
    ssh_key_free (made);
    free (type);
    return good;
}

/* ---- the agent ---- */

static int
kc_agent_open (void)
{
    const char *path = getenv ("SSH_AUTH_SOCK");
    struct sockaddr_un to = { .sun_family = AF_UNIX };
    if (!path || !*path || strlen (path) >= sizeof to.sun_path)
        return -1;
    strcpy (to.sun_path, path);
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect (fd, (struct sockaddr *) &to, sizeof to)) {
        close (fd);
        fd = -1;
    }
    return fd;
}

/* Send a request and read the reply, whose kind must be WANT. */
static int
kc_agent_ask (int fd, const struct sp_bytes *request, int want, struct sp_bytes *reply)
{
    struct sp_bytes all = { 0 };
    sp_put_string (&all, request->p, request->n);
    size_t at = 0;
    while (at < all.n) {
        ssize_t some = send (fd, all.p + at, all.n - at, MSG_NOSIGNAL);
        if (some < 0 && errno != EINTR)
            break;
        at += some > 0 ? some : 0;
    }
    int good = at == all.n;
    sp_drop (&all);
    size_t need = 4;
    for (int part = 0; good && part < 2; part++) {
        reply->n = 0;
        unsigned char *to = sp_put (reply, NULL, need);
        for (at = 0; good && at < need;) {
            ssize_t some = read (fd, to + at, need - at);
            if (some < 0 && errno == EINTR)
                continue;
            good = some > 0;
            at += good ? some : 0;
        }
        if (!part && good) {
            need = sp_number (reply->p, 4);
            good = need && need <= 1 << 20;
        }
    }
    return good && reply->p[0] == want;
}

static int
kc_agent_has (int fd, const struct sp_bytes *blob)
{
    struct sp_bytes request = { 0 }, reply = { 0 };
    int found = 0;
    sp_put_number (&request, 11, 1);
    if (fd >= 0 && kc_agent_ask (fd, &request, 12, &reply) && reply.n >= 5) {
        size_t at = 5, n;
        const unsigned char *p;
        while (!found && (p = sk_field (reply.p, reply.n, &at, &n))) {
            found = n == blob->n && !memcmp (p, blob->p, n);
            if (!sk_field (reply.p, reply.n, &at, &n))
                break;
        }
    }
    sp_drop (&request);
    sp_drop (&reply);
    return found;
}

static int
kc_agent_sign (int fd, const struct sp_bytes *blob, const void *data, size_t n, int weaker, struct sp_bytes *out)
{
    struct sp_bytes request = { 0 }, reply = { 0 };
    char *type = kg_key_type (blob);
    sp_put_number (&request, 13, 1);
    sp_put_string (&request, blob->p, blob->n);
    sp_put_string (&request, data, n);
    sp_put_number (&request, strncmp (type, "ssh-rsa", 7) ? 0 : weaker ? 2 : 4, 4);
    size_t at = 1, len = 0;
    const unsigned char *p = NULL;
    if (kc_agent_ask (fd, &request, 14, &reply))
        p = sk_field (reply.p, reply.n, &at, &len);
    if (p)
        sp_put (out, p, len);
    free (type);
    sp_drop (&request);
    sp_drop (&reply);
    return p != NULL;
}

/* ---- times ---- */

static const char *
kc_time_text (uint64_t when)
{
    static char text[4][40];
    static int turn;
    time_t t = when > INT64_MAX ? INT64_MAX : (time_t) when;
    struct tm *tm = localtime (&t);
    char *to = text[turn++ % 4];
    if (!tm || !strftime (to, sizeof text[0], "%Y-%m-%dT%H:%M:%S", tm))
        strcpy (to, "UNKNOWN-TIME");
    return to;
}

/* YYYYMMDD[HHMM[SS]], with a Z for UTC, or 0x and seconds. */
static int
kc_absolute (const char *text, uint64_t *when)
{
    size_t n = strlen (text);
    int utc = 0;
    if (!strncasecmp (text, "0x", 2)) {
        char *end;
        errno = 0;
        *when = strtoull (text + 2, &end, 16);
        return end != text + 2 && !*end && !errno;
    }
    if (n && (text[n - 1] == 'Z' || text[n - 1] == 'z'))
        utc = 1, n--;
    else if (n > 3 && !strcasecmp (text + n - 3, "UTC"))
        utc = 1, n -= 3;
    if (n != 8 && n != 12 && n != 14)
        return 0;
    int part[6] = { 0 };
    for (size_t i = 0; i < n; i++) {
        if (!isdigit ((unsigned char) text[i]))
            return 0;
        int *to = &part[i < 4 ? 0 : i / 2 - 1];
        *to = *to * 10 + text[i] - '0';
    }
    struct tm tm = { .tm_year = part[0] - 1900, .tm_mon = part[1] - 1, .tm_mday = part[2], .tm_hour = part[3],
                     .tm_min = part[4], .tm_sec = part[5], .tm_isdst = -1 };
    if (part[1] < 1 || part[1] > 12 || part[2] < 1 || part[2] > 31 || part[3] > 23 || part[4] > 59 || part[5] > 60)
        return 0;
    time_t t = utc ? timegm (&tm) : mktime (&tm);
    if (t < 0)
        return 0;
    *when = t;
    return 1;
}

/* +1w2d3h: seconds from now, before now with a minus. */
static uint64_t
kc_relative (const char *text, time_t now)
{
    const char *p = text + 1;
    uint64_t all = 0;
    int bad = !*p;
    while (*p && !bad) {
        char *end;
        errno = 0;
        uint64_t n = strtoull (p, &end, 10), unit = 1;
        bad = !isdigit ((unsigned char) *p) || errno;
        switch (*end) {
            case '\0': end--; break;
            case 's': case 'S': break;
            case 'm': case 'M': unit = 60; break;
            case 'h': case 'H': unit = 3600; break;
            case 'd': case 'D': unit = 86400; break;
            case 'w': case 'W': unit = 604800; break;
            default: bad = 1;
        }
        bad = bad || n > INT32_MAX / unit || (all += n * unit) > INT32_MAX;
        p = end + 1;
    }
    if (bad)
        kg_fatal ("Invalid relative certificate life %s", text);
    if (*text == '-')
        return (uint64_t) now < all ? 0 : now - all;
    return now + all;
}

/* The time from which and the time until which certificates hold. */
static void
kc_validity (uint64_t *from, uint64_t *to)
{
    const char *text = kg.validity, *colon;
    time_t now = time (NULL);
    *from = 0;
    *to = KG_FOREVER;
    if (!text)
        return;
    colon = strchr (text, ':');
    if (*text == '+' && !colon) {
        /* A minute earlier, for clocks that are not the same. */
        *from = (now - 59) / 60 * 60;
        *to = kc_relative (text, now);
        return;
    }
    if (!colon || colon == text || !colon[1])
        kg_fatal ("Invalid certificate life specification %s", text);
    char *first = sk_dup (text, colon - text);
    colon++;
    if (*first == '-' || *first == '+')
        *from = kc_relative (first, now);
    else if (strcmp (first, "always") && !kc_absolute (first, from))
        kg_fatal ("Invalid from time \"%s\"", first);
    if (*colon == '-' || *colon == '+')
        *to = kc_relative (colon, now);
    else if (strcmp (colon, "forever") && !kc_absolute (colon, to))
        kg_fatal ("Invalid to time \"%s\"", colon);
    if (*to <= *from)
        kg_fatal ("Empty certificate validity interval");
    free (first);
}

static char *
kc_validity_text (uint64_t from, uint64_t to)
{
    if (!from && to == KG_FOREVER)
        return sk_fmt ("forever");
    if (!from)
        return sk_fmt ("before %s", kc_time_text (to));
    if (to == KG_FOREVER)
        return sk_fmt ("after %s", kc_time_text (from));
    return sk_fmt ("from %s to %s", kc_time_text (from), kc_time_text (to));
}

/* ---- certificates ---- */

struct kc_cert {
    uint64_t serial, from, to;
    int kind;                   /* 1 for a user, 2 for a host */
    struct { const unsigned char *p; size_t n; } id, principals, critical, extensions, signature;
    struct sp_bytes ca;
};

/* Take a certificate apart. Its CA must have signed it. */
static int
kc_read_cert (const struct sp_bytes *blob, struct kc_cert *c)
{
    memset (c, 0, sizeof *c);
    if (!kg_is_cert (blob))
        return 0;
    char *type = kg_key_type (blob);
    int fields = strncmp (type, "ssh-ed25519", 11) ? 4 : 3;
    free (type);
    size_t at = 0, n;
    const unsigned char *p = blob->p;
    for (int i = 0; i < fields; i++)
        if (!sk_field (p, blob->n, &at, &n))
            return 0;
    if (blob->n - at < 12)
        return 0;
    c->serial = sp_number (p + at, 8);
    c->kind = sp_number (p + at + 8, 4);
    at += 12;
    if (!(c->id.p = sk_field (p, blob->n, &at, &c->id.n)) ||
        !(c->principals.p = sk_field (p, blob->n, &at, &c->principals.n)) || blob->n - at < 16)
        return 0;
    c->from = sp_number (p + at, 8);
    c->to = sp_number (p + at + 8, 8);
    at += 16;
    const unsigned char *ca;
    if (!(c->critical.p = sk_field (p, blob->n, &at, &c->critical.n)) ||
        !(c->extensions.p = sk_field (p, blob->n, &at, &c->extensions.n)) || !sk_field (p, blob->n, &at, &n) ||
        !(ca = sk_field (p, blob->n, &at, &n)) || (c->kind != 1 && c->kind != 2))
        return 0;
    sp_put (&c->ca, ca, n);
    size_t signed_n = at;
    if (!(c->signature.p = sk_field (p, blob->n, &at, &c->signature.n)) || at != blob->n || kg_is_cert (&c->ca) ||
        !sp_verify (&c->ca, c->signature.p, c->signature.n, p, signed_n)) {
        sp_drop (&c->ca);
        return 0;
    }
    return 1;
}

/* Critical options and extensions as -O asks for them. */
struct kc_option { char *name, *value; int critical, raw; };

static struct { struct kc_option v[64]; int n; } kc_options;

static void
kc_add_option (const char *name, const char *value, int critical, int raw)
{
    if (kc_options.n == 64)
        kg_fatal ("Too many certificate options");
    kc_options.v[kc_options.n++] = (struct kc_option) { sk_fmt ("%s", name), value ? sk_fmt ("%s", value) : NULL, critical, raw };
}

/* A list of address blocks, as source-address takes it. */
static void
kc_check_addresses (const char *text)
{
    char *copy = sk_fmt ("%s", text), *save = NULL;
    int bad = !*text;
    for (char *entry = strtok_r (copy, ",", &save); entry && !bad; entry = strtok_r (NULL, ",", &save)) {
        if (entry[strspn (entry, "0123456789abcdefABCDEF.:/")]) {
            kg_say ("addr_match_cidr_list: list entry \"%.100s\" contains invalid characters", entry);
            bad = 1;
        }
        char *address = sk_fmt ("%s", entry), *slash = strchr (address, '/'), *end = NULL;
        unsigned char some[16];
        if (slash)
            *slash++ = '\0';
        int most = inet_pton (AF_INET, address, some) == 1 ? 32 : inet_pton (AF_INET6, address, some) == 1 ? 128 : -1;
        long bits = slash ? strtol (slash, &end, 10) : 0;
        if (bad || most < 0 || (slash && (!*slash || *end || bits < 0 || bits > most))) {
            kg_say ("Invalid network entry \"%.100s\"", entry);
            bad = 1;
        }
        free (address);
    }
    free (copy);
    if (bad)
        kg_fatal ("Invalid source-address list");
}

static void
kc_settle_options (void)
{
    static const struct { const char *word, *name; } flags[] = {
        { "x11-forwarding", "permit-X11-forwarding" }, { "agent-forwarding", "permit-agent-forwarding" },
        { "port-forwarding", "permit-port-forwarding" }, { "pty", "permit-pty" }, { "user-rc", "permit-user-rc" }
    };
    int on[5] = { 1, 1, 1, 1, 1 }, verify = 0, no_touch = 0;
    const char *command = NULL, *from = NULL;
    memset (&kc_options, 0, sizeof kc_options);
    for (int i = 0; i < kg.options.n; i++) {
        const char *o = kg.options.v[i];
        int found = 0;
        for (int f = 0; f < 5; f++) {
            int no = !strncasecmp (o, "no-", 3) && !strcasecmp (o + 3, flags[f].word);
            if (no || (!strncasecmp (o, "permit-", 7) && !strcasecmp (o + 7, flags[f].word)))
                on[f] = !no, found = 1;
        }
        if (found)
            continue;
        if (!strcasecmp (o, "clear"))
            memset (on, 0, sizeof on), verify = no_touch = 0;
        else if (!strcasecmp (o, "touch-required") || !strcasecmp (o, "no-touch-required"))
            no_touch = tolower ((unsigned char) *o) == 'n';
        else if (!strcasecmp (o, "verify-required") || !strcasecmp (o, "no-verify-required"))
            verify = tolower ((unsigned char) *o) == 'v';
        else if (!strncasecmp (o, "force-command=", 14)) {
            if (!o[14])
                kg_fatal ("Empty force-command option");
            if (command)
                kg_fatal ("force-command already specified");
            command = o + 14;
        } else if (!strncasecmp (o, "source-address=", 15)) {
            if (from)
                kg_fatal ("source-address already specified");
            kc_check_addresses (o + 15);
            from = o + 15;
        } else if (!strncasecmp (o, "extension:", 10) || !strncasecmp (o, "critical:", 9)) {
            int critical = tolower ((unsigned char) *o) == 'c';
            char *name = sk_fmt ("%s", strchr (o, ':') + 1), *value = strchr (name, '=');
            if (value)
                *value++ = '\0';
            kc_add_option (name, value, critical, 0);
            free (name);
        } else
            kg_fatal ("Unsupported certificate option \"%s\"", o);
    }
    if (command)
        kc_add_option ("force-command", command, 1, 0);
    if (from)
        kc_add_option ("source-address", from, 1, 0);
    if (verify)
        kc_add_option ("verify-required", NULL, 1, 0);
    for (int f = 0; f < 5; f++)
        if (on[f])
            kc_add_option (flags[f].name, NULL, 0, 0);
    if (no_touch)
        kc_add_option ("no-touch-required", NULL, 0, 0);
    /* They stand in the certificate in the order of their names. */
    for (int i = 1; i < kc_options.n; i++)
        for (int j = i; j && strcmp (kc_options.v[j - 1].name, kc_options.v[j].name) > 0; j--) {
            struct kc_option other = kc_options.v[j];
            kc_options.v[j] = kc_options.v[j - 1];
            kc_options.v[j - 1] = other;
        }
}

static void
kc_put_options (struct sp_bytes *cert, int critical)
{
    struct sp_bytes all = { 0 };
    for (int i = 0; !kg.host_cert && i < kc_options.n; i++) {
        const struct kc_option *o = &kc_options.v[i];
        if (o->critical != critical)
            continue;
        struct sp_bytes value = { 0 };
        if (o->value)
            sp_put_text (&value, o->value);
        sp_put_text (&all, o->name);
        sp_put_string (&all, value.p, value.n);
        sp_drop (&value);
    }
    sp_put_string (cert, all.p, all.n);
    sp_drop (&all);
}

static void
kc_sign_keys (int argc, char **argv)
{
    struct sp_key ca = { 0 };
    uint64_t from, to;
    char *comment = NULL;
    int agent = -1;
    kc_validity (&from, &to);
    kc_settle_options ();
    if (kg.agent) {
        if (!kg_load_public (kg.ca, &ca.public, &comment))
            kg_fatal ("Cannot load CA public key %s: %s", kg.ca, kg_file_error ());
        if ((agent = kc_agent_open ()) < 0)
            kg_fatal ("Cannot use public key for CA signature: agent not present");
        if (!kc_agent_has (agent, &ca.public))
            kg_fatal ("CA key %s not found in agent", kg.ca);
    } else
        kg_need_private (kg.ca, &ca);
    char *ca_type = kg_key_type (&ca.public);
    int rsa = !strcmp (ca_type, "ssh-rsa"), weaker = 0;
    if (kg.type && rsa && (!strcmp (kg.type, "rsa-sha2-256") || !strcmp (kg.type, "rsa-sha2-512")))
        weaker = !strcmp (kg.type, "rsa-sha2-256");
    else if (kg.type && strcmp (kg.type, ca_type))
        kg_fatal ("CA key type %s doesn't match specified %s", ca_type, kg.type);
    struct sp_bytes names = { 0 };
    for (const char *p = kg.principals; p;) {
        size_t n = strcspn (p, ",");
        if (!n)
            kg_fatal ("Empty principal name");
        sp_put_string (&names, p, n);
        p = p[n] ? p + n + 1 : NULL;
    }
    for (int i = 0; i < argc; i++) {
        struct sp_bytes key = { 0 }, cert = { 0 }, signature = { 0 };
        unsigned char nonce[32];
        free (comment);
        comment = NULL;
        if (!kg_load_public (argv[i], &key, &comment))
            kg_fatal ("load pubkey \"%s\": %s", argv[i], kg_file_error ());
        char *type = kg_key_type (&key);
        if (sk_is_cert (type) || !strcmp (sk_name (type), "UNKNOWN"))
            kg_fatal ("%s: key \"%s\" type %s cannot be certified", "do_ca_sign", argv[i], sk_name (type));
        if (!sk_random (nonce, sizeof nonce))
            kg_fatal ("Could not upgrade key %s to certificate", argv[i]);
        char *name = sk_fmt ("%s-cert-v01@openssh.com", type);
        sp_put_text (&cert, name);
        sp_put_string (&cert, nonce, sizeof nonce);
        size_t head = 4 + strlen (type);
        sp_put (&cert, key.p + head, key.n - head);
        sp_put_number (&cert, kg.serial, 8);
        sp_put_number (&cert, kg.host_cert ? 2 : 1, 4);
        sp_put_text (&cert, kg.id);
        sp_put_string (&cert, names.p, names.n);
        sp_put_number (&cert, from, 8);
        sp_put_number (&cert, to, 8);
        kc_put_options (&cert, 1);
        kc_put_options (&cert, 0);
        sp_put_text (&cert, "");
        sp_put_string (&cert, ca.public.p, ca.public.n);
        if (agent >= 0 ? !kc_agent_sign (agent, &ca.public, cert.p, cert.n, weaker, &signature)
                       : !kc_sign (&ca, cert.p, cert.n, weaker, &signature))
            kg_fatal ("Couldn't certify key %s via %s: error in libcrypto", argv[i], agent >= 0 ? "agent" : "CA key");
        sp_put_string (&cert, signature.p, signature.n);
        size_t n = strlen (argv[i]);
        if (n > 4 && !strcmp (argv[i] + n - 4, ".pub"))
            n -= 4;
        char *path = sk_fmt ("%.*s-cert.pub", (int) n, argv[i]);
        kg_save_public (&cert, comment, path);
        if (!kg.quiet) {
            char *valid = kc_validity_text (from, to);
            kg_say ("Signed %s key %s: id \"%s\" serial %llu%s%s valid %s", kg.host_cert ? "host" : "user", path, kg.id,
                    (unsigned long long) kg.serial, kg.principals ? " for " : "", kg.principals ? kg.principals : "", valid);
            free (valid);
        }
        kg.serial += kg.serial_add;
        free (path);
        free (name);
        free (type);
        sp_drop (&key);
        sp_drop (&cert);
        sp_drop (&signature);
    }
    if (agent >= 0)
        close (agent);
    free (comment);
    free (ca_type);
    sp_drop (&names);
    sp_key_drop (&ca);
}

static void
kc_show_options (const char *title, const unsigned char *p, size_t n, int critical)
{
    static const char *const known[] = { "permit-X11-forwarding", "permit-agent-forwarding", "permit-port-forwarding",
        "permit-pty", "permit-user-rc", "no-touch-required", NULL };
    size_t at = 0, name_n, value_n;
    printf ("        %s: %s\n", title, n ? "" : "(none)");
    while (at < n) {
        const unsigned char *name = sk_field (p, n, &at, &name_n), *value = name ? sk_field (p, n, &at, &value_n) : NULL;
        if (!value)
            break;
        char *word = sk_dup ((const char *) name, name_n);
        printf ("                %s", word);
        size_t in = 0, text_n = 0;
        const unsigned char *text = value_n ? sk_field (value, value_n, &in, &text_n) : NULL;
        int flag = 0;
        for (int i = 0; !critical && known[i]; i++)
            flag |= !strcmp (known[i], word);
        if (critical && text && (!strcmp (word, "force-command") || !strcmp (word, "source-address")))
            printf (" %.*s\n", (int) text_n, (const char *) text);
        else if (flag || (critical && !strcmp (word, "verify-required")))
            putchar ('\n');
        else if (value_n) {
            printf (" UNKNOWN OPTION: ");
            for (size_t i = 0; i < value_n; i++)
                printf ("%02x", value[i]);
            printf (" (len %zu)\n", value_n);
        } else
            puts (" UNKNOWN FLAG OPTION");
        free (word);
    }
}

static void
kc_show_certs (void)
{
    const char *path = kg_file ("Enter file in which the key is"), *name = strcmp (path, "-") ? path : "(stdin)";
    struct sp_bytes text = { 0 }, blob = { 0 };
    if (sp_read_file (path, &text))
        kg_fatal ("ssh-keygen: %s: %s", path, strerror (errno));
    int number = 0, found = 0;
    for (char *line = (char *) text.p, *next; line && *line; line = next) {
        next = strchr (line, '\n');
        if (next)
            *next++ = '\0';
        number++;
        const char *rest;
        struct kc_cert c = { 0 };
        line += strspn (line, " \t");
        if (*line == '#')
            continue;
        int parsed = kg_parse_public (line, &blob, &rest);
        if (!parsed || (kg_is_cert (&blob) && !kc_read_cert (&blob, &c))) {
            kg_say ("%s:%d: invalid key: %s", name, number, sp_error_text (kg_wrong));
            continue;
        }
        if (!kg_is_cert (&blob)) {
            kg_say ("%s:%d is not a certificate", name, number);
            continue;
        }
        char *type = kg_key_type (&blob), *ca = kg_key_type (&c.ca), *print = kg_print (&blob, kg.hash);
        char *ca_print = kg_print (&c.ca, kg.hash), *method = sk_algorithm (c.signature.p, c.signature.n);
        char *valid = kc_validity_text (c.from, c.to);
        found = 1;
        if (number == 1 && *path != '-')
            printf ("%s:\n", name);
        else
            printf ("%s:%d:\n", name, number);
        printf ("        Type: %s %s certificate\n        Public key: %s %s\n        Signing CA: %s %s (using %s)\n"
                "        Key ID: \"%.*s\"\n        Serial: %llu\n        Valid: %s\n        Principals: %s\n",
                type, c.kind == 1 ? "user" : "host", sk_name (type), print, sk_name (ca), ca_print, method, (int) c.id.n,
                (const char *) c.id.p, (unsigned long long) c.serial, valid, c.principals.n ? "" : "(none)");
        size_t at = 0, n;
        const unsigned char *p;
        while ((p = sk_field (c.principals.p, c.principals.n, &at, &n)))
            printf ("                %.*s\n", (int) n, (const char *) p);
        kc_show_options ("Critical Options", c.critical.p, c.critical.n, 1);
        kc_show_options ("Extensions", c.extensions.p, c.extensions.n, 0);
        free (type);
        free (ca);
        free (print);
        free (ca_print);
        free (method);
        free (valid);
        sp_drop (&c.ca);
    }
    sp_drop (&text);
    sp_drop (&blob);
    kg_exit (!found);
}

/* ---- lists of revoked keys ---- */

struct kc_items { struct sp_bytes *v; int n; };
struct kc_range { uint64_t low, high; };
struct kc_ca { struct sp_bytes key; struct kc_range *ranges; int ranges_n; struct kc_items ids; };

struct kc_list {
    uint64_t version, date;
    char *comment;
    struct kc_items keys, sha1, sha256;
    struct kc_ca *cas;
    int cas_n;
};

static int
kc_compare (const struct sp_bytes *b, const void *p, size_t n)
{
    int c = memcmp (b->p, p, b->n < n ? b->n : n);
    return c ? c : b->n < n ? -1 : b->n > n;
}

/* Add an item in its place; one that is there stays one. */
static void
kc_add (struct kc_items *items, const void *p, size_t n)
{
    int at = 0, c = -1;
    while (at < items->n && (c = kc_compare (&items->v[at], p, n)) < 0)
        at++;
    if (at < items->n && !c)
        return;
    items->v = xrealloc (items->v, (items->n + 1) * sizeof *items->v);
    memmove (items->v + at + 1, items->v + at, (items->n - at) * sizeof *items->v);
    items->v[at] = (struct sp_bytes) { 0 };
    sp_put (&items->v[at], p, n);
    items->n++;
}

static int
kc_has (const struct kc_items *items, const void *p, size_t n)
{
    for (int i = 0; i < items->n; i++)
        if (!kc_compare (&items->v[i], p, n))
            return 1;
    return 0;
}

static struct kc_ca *
kc_find_ca (struct kc_list *list, const void *p, size_t n)
{
    for (int i = 0; i < list->cas_n; i++)
        if (!kc_compare (&list->cas[i].key, p, n))
            return &list->cas[i];
    list->cas = xrealloc (list->cas, (list->cas_n + 1) * sizeof *list->cas);
    struct kc_ca *ca = &list->cas[list->cas_n++];
    memset (ca, 0, sizeof *ca);
    sp_put (&ca->key, p, n);
    return ca;
}

/* Add serial numbers and join what touches. */
static void
kc_add_range (struct kc_ca *ca, uint64_t low, uint64_t high)
{
    struct kc_range *old = ca->ranges, *new = xmalloc ((ca->ranges_n + 1) * sizeof *new);
    int n = 0, placed = 0;
    for (int i = 0; i < ca->ranges_n; i++) {
        if (old[i].high < low && low - old[i].high > 1)
            new[n++] = old[i];
        else if (old[i].low > high && old[i].low - high > 1) {
            if (!placed)
                new[n++] = (struct kc_range) { low, high };
            placed = 1;
            new[n++] = old[i];
        } else {
            low = old[i].low < low ? old[i].low : low;
            high = old[i].high > high ? old[i].high : high;
        }
    }
    if (!placed)
        new[n++] = (struct kc_range) { low, high };
    free (old);
    ca->ranges = new;
    ca->ranges_n = n;
}

#define KC_MAGIC "SSHKRL\n"

static int
kc_read_ca (struct kc_list *list, const unsigned char *p, size_t n)
{
    size_t at = 0, len, in;
    const unsigned char *key = sk_field (p, n, &at, &len), *q;
    if (!key)
        return sp_field_error (p, n, at);
    int error = len ? sp_check_public (key, len) : SP_OK;
    if (error)
        return error;
    struct kc_ca *ca = kc_find_ca (list, key, len);
    if (!sk_field (p, n, &at, &len))
        return sp_field_error (p, n, at);
    while (at < n) {
        int kind = p[at++];
        if (!(q = sk_field (p, n, &at, &len)))
            return sp_field_error (p, n, at);
        in = 0;
        if (kind == 0x20) {
            if (len % 8)
                return SP_INCOMPLETE;
            for (; in < len; in += 8)
                kc_add_range (ca, sp_number (q + in, 8), sp_number (q + in, 8));
        } else if (kind == 0x21) {
            if (len < 16)
                return SP_INCOMPLETE;
            if (len != 16 || sp_number (q, 8) > sp_number (q + 8, 8))
                return SP_FORMAT;
            kc_add_range (ca, sp_number (q, 8), sp_number (q + 8, 8));
        } else if (kind == 0x22) {
            size_t map_n;
            const unsigned char *map;
            if (len < 8)
                return SP_INCOMPLETE;
            in = 8;
            if (!(map = sk_field (q, len, &in, &map_n)))
                return sp_field_error (q, len, in);
            if (map_n > 0x100000)
                return SP_FORMAT;
            uint64_t first = sp_number (q, 8);
            for (size_t bit = 0; bit < map_n * 8; bit++)
                if (map[map_n - 1 - bit / 8] >> bit % 8 & 1) {
                    if (first + bit < first)
                        return SP_FORMAT;
                    kc_add_range (ca, first + bit, first + bit);
                }
        } else if (kind == 0x23) {
            size_t id_n;
            const unsigned char *id;
            while (in < len) {
                if (!(id = sk_field (q, len, &in, &id_n)))
                    return sp_field_error (q, len, in);
                kc_add (&ca->ids, id, id_n);
            }
        } else if (kind == 0x39) {
            size_t name_n;
            if (!sk_field (q, len, &in, &name_n) || in >= len || q[in])
                return SP_FORMAT;
        } else
            return SP_FORMAT;
    }
    return SP_OK;
}

/* Read a list. NULL, or what is wrong. */
static const char *
kc_read_list (const struct sp_bytes *b, struct kc_list *list)
{
    const char *wrong = "invalid format";
    int error;
    memset (list, 0, sizeof *list);
    if (b->n < 8)
        return "incomplete message";
    if (memcmp (b->p, KC_MAGIC, 8))
        return "KRL file has invalid magic number";
    size_t at = 36, n, in, len;
    const unsigned char *p, *q;
    if (b->n < 36)
        return "incomplete message";
    if (sp_number (b->p + 8, 4) != 1)
        return wrong;
    list->version = sp_number (b->p + 12, 8);
    list->date = sp_number (b->p + 20, 8);
    if (!sk_field (b->p, b->n, &at, &n) || !(p = sk_field (b->p, b->n, &at, &n)))
        return sp_error_text (sp_field_error (b->p, b->n, at));
    list->comment = sk_dup ((const char *) p, n);
    while (at < b->n) {
        int kind = b->p[at++];
        if (!(p = sk_field (b->p, b->n, &at, &n)))
            return sp_error_text (sp_field_error (b->p, b->n, at));
        if (kind == 1) {
            if ((error = kc_read_ca (list, p, n)))
                return sp_error_text (error);
        } else if (kind == 2 || kind == 3 || kind == 5) {
            for (in = 0; in < n;) {
                if (!(q = sk_field (p, n, &in, &len)))
                    return sp_error_text (sp_field_error (p, n, in));
                if ((kind == 3 && len != 20) || (kind == 5 && len != 32))
                    return wrong;
                kc_add (kind == 2 ? &list->keys : kind == 3 ? &list->sha1 : &list->sha256, q, len);
            }
        } else if (kind == 255) {
            in = 0;
            if (!sk_field (p, n, &in, &len) || in >= n || p[in])
                return wrong;
        } else if (kind != 4)
            return wrong;
    }
    return NULL;
}

static void
kc_put_section (struct sp_bytes *out, int kind, struct sp_bytes *body)
{
    if (body->n) {
        sp_put_number (out, kind, 1);
        sp_put_string (out, body->p, body->n);
    }
    sp_drop (body);
}

static void
kc_write_list (const struct kc_list *list, struct sp_bytes *out)
{
    struct sp_bytes body = { 0 }, part = { 0 };
    sp_put (out, KC_MAGIC, 8);
    sp_put_number (out, 1, 4);
    sp_put_number (out, list->version, 8);
    sp_put_number (out, time (NULL), 8);
    sp_put_number (out, 0, 8);
    sp_put_text (out, "");
    sp_put_text (out, list->comment ? list->comment : "");
    for (int i = 0; i < list->cas_n; i++) {
        const struct kc_ca *ca = &list->cas[i];
        sp_put_string (&body, ca->key.p, ca->key.n);
        sp_put_text (&body, "");
        for (int r = 0; r < ca->ranges_n; r++)
            if (ca->ranges[r].low == ca->ranges[r].high)
                sp_put_number (&part, ca->ranges[r].low, 8);
        kc_put_section (&body, 0x20, &part);
        for (int r = 0; r < ca->ranges_n; r++)
            if (ca->ranges[r].low != ca->ranges[r].high) {
                sp_put_number (&part, ca->ranges[r].low, 8);
                sp_put_number (&part, ca->ranges[r].high, 8);
                kc_put_section (&body, 0x21, &part);
            }
        for (int k = 0; k < ca->ids.n; k++)
            sp_put_string (&part, ca->ids.v[k].p, ca->ids.v[k].n);
        kc_put_section (&body, 0x23, &part);
        kc_put_section (out, 1, &body);
    }
    const struct { int kind; const struct kc_items *items; } parts[] = { { 2, &list->keys }, { 3, &list->sha1 }, { 5, &list->sha256 } };
    for (int i = 0; i < 3; i++) {
        for (int k = 0; k < parts[i].items->n; k++)
            sp_put_string (&body, parts[i].items->v[k].p, parts[i].items->v[k].n);
        kc_put_section (out, parts[i].kind, &body);
    }
}

static int
kc_key_listed (const struct kc_list *list, const struct sp_bytes *plain)
{
    unsigned char sum[64];
    if (kc_has (&list->keys, plain->p, plain->n))
        return 1;
    sk_digest (plain->p, plain->n, SK_SHA1, sum);
    if (kc_has (&list->sha1, sum, 20))
        return 1;
    sk_digest (plain->p, plain->n, SK_SHA256, sum);
    return kc_has (&list->sha256, sum, 32);
}

/* Whether the list has the key: itself, its CA, or its certificate. */
static int
kc_revoked (const struct kc_list *list, const struct sp_bytes *blob)
{
    struct sp_bytes plain = { 0 };
    sp_plain (blob->p, blob->n, &plain);
    int listed = kc_key_listed (list, &plain);
    sp_drop (&plain);
    if (listed || !kg_is_cert (blob))
        return listed;
    struct kc_cert c;
    if (!kc_read_cert (blob, &c))
        return 1;
    listed = kc_key_listed (list, &c.ca);
    for (int i = 0; i < list->cas_n && !listed; i++) {
        const struct kc_ca *ca = &list->cas[i];
        if (ca->key.n && kc_compare (&ca->key, c.ca.p, c.ca.n))
            continue;
        listed = kc_has (&ca->ids, c.id.p, c.id.n);
        for (int r = 0; r < ca->ranges_n && c.serial; r++)
            listed |= c.serial >= ca->ranges[r].low && c.serial <= ca->ranges[r].high;
    }
    sp_drop (&c.ca);
    return listed;
}

/* Take what one file says into the list. */
static void
kc_revoke_file (struct kc_list *list, const char *path, const struct sp_bytes *ca)
{
    struct sp_bytes text = { 0 }, blob = { 0 }, plain = { 0 };
    const char *name = strcmp (path, "-") ? path : "(standard input)";
    if (sp_read_file (path, &text))
        kg_fatal ("fopen %s: %s", path, strerror (errno));
    int number = 0;
    for (char *line = (char *) text.p, *next; line && *line; line = next) {
        next = strchr (line, '\n');
        if (next)
            *next++ = '\0';
        number++;
        line += strspn (line, " \t");
        line[strcspn (line, "#")] = '\0';
        for (size_t n = strlen (line); n && strchr (" \t\r", line[n - 1]);)
            line[--n] = '\0';
        if (!*line)
            continue;
        const char *rest;
        unsigned char sum[64];
        int serial = !strncasecmp (line, "serial:", 7);
        if (serial || !strncasecmp (line, "id:", 3)) {
            if (!ca)
                kg_fatal ("revoking certificates by %s requires specification of a CA key", serial ? "serial number" : "key ID");
            char *value = strchr (line, ':') + 1;
            value += strspn (value, " \t");
            struct kc_ca *to = kc_find_ca (list, ca->p, ca->n);
            if (!serial) {
                kc_add (&to->ids, value, strlen (value));
                continue;
            }
            uint64_t range[2];
            for (int i = 0; i < 2; i++) {
                char *end;
                errno = 0;
                range[i] = strtoull (value, &end, 0);
                if (errno || end == value || (*end && (i || *end != '-')))
                    kg_fatal ("%s:%d: invalid serial \"%s\"", name, number, value);
                if (!i && !*end)
                    range[++i] = range[0];
                value = end + 1;
            }
            if (range[1] < range[0])
                kg_fatal ("%s:%d: invalid serial range %llu:%llu", name, number, (unsigned long long) range[0],
                          (unsigned long long) range[1]);
            if (!range[0])
                kg_fatal ("update_krl_from_file: revoke serial failed");
            kc_add_range (to, range[0], range[1]);
        } else if (!strncasecmp (line, "hash:", 5)) {
            char *value = line + 5;
            value += strspn (value, " \t");
            size_t n = 0;
            if (strncmp (value, "SHA256:", 7))
                kg_fatal ("%s:%d: unsupported hash algorithm", name, number);
            size_t length = strlen (value + 7);
            char *code = sk_fmt ("%s%.*s", value + 7, (int) (-length & 3), "===");
            unsigned char *whole = xmalloc (length + 4);
            n = sk_decode (code, strlen (code), whole, length + 4);
            free (code);
            if (n == 32)
                memcpy (sum, whole, 32);
            free (whole);
            if (!n)
                kg_fatal ("%s:%d: hash failed: invalid format", name, number);
            if (n != 32)
                kg_fatal ("update_krl_from_file: revoke key failed: invalid format");
            kc_add (&list->sha256, sum, 32);
        } else {
            int kind = !strncasecmp (line, "key:", 4) ? 4 : !strncasecmp (line, "sha1:", 5) ? 5 : !strncasecmp (line, "sha256:", 7) ? 7 : 0;
            const char *value = line + kind;
            value += strspn (value, " \t");
            if (!kg_parse_public (value, &blob, &rest))
                kg_fatal ("%s:%d: invalid key: %s", name, number, sp_error_text (kg_wrong));
            sp_plain (blob.p, blob.n, &plain);
            if (kind == 5 || kind == 7)
                kc_add (kind == 5 ? &list->sha1 : &list->sha256, sum,
                        sk_digest (plain.p, plain.n, kind == 5 ? SK_SHA1 : SK_SHA256, sum));
            else if (kind == 4 || !kg_is_cert (&blob))
                kc_add (&list->keys, plain.p, plain.n);
            else {
                struct kc_cert c;
                if (!kc_read_cert (&blob, &c))
                    kg_fatal ("%s:%d: invalid key: %s", name, number, sp_error_text (kg_wrong));
                struct kc_ca *to = kc_find_ca (list, c.ca.p, c.ca.n);
                if (c.serial)
                    kc_add_range (to, c.serial, c.serial);
                else
                    kc_add (&to->ids, c.id.p, c.id.n);
                sp_drop (&c.ca);
            }
        }
    }
    if (!kg.quiet)
        printf ("Revoking from %s\n", name);
    sp_drop (&text);
    sp_drop (&blob);
    sp_drop (&plain);
}

static void
kc_need_list (const char *path, struct kc_list *list)
{
    struct sp_bytes text = { 0 };
    if (sp_read_file (path, &text))
        kg_fatal ("Unable to load KRL %s: %s", path, strerror (errno));
    const char *wrong = kc_read_list (&text, list);
    if (wrong)
        kg_fatal ("Invalid KRL file %s: %s", path, wrong);
    sp_drop (&text);
}

/* -k: write a list, or add to one. */
static void
kc_make_list (int argc, char **argv)
{
    struct kc_list list = { 0 };
    struct sp_bytes ca = { 0 }, out = { 0 };
    char *comment = NULL;
    if (!kg.file)
        kg_fatal ("KRL generation requires an output file");
    if (access (kg.file, F_OK)) {
        if (errno != ENOENT)
            kg_fatal ("Cannot access KRL \"%s\": %s", kg.file, strerror (errno));
        if (kg.update)
            kg_fatal ("KRL \"%s\" does not exist", kg.file);
    }
    if (kg.ca && !kg_load_public (kg.ca, &ca, &comment))
        kg_fatal ("Cannot load CA public key %s: %s", kg.ca, kg_file_error ());
    if (kg.update)
        kc_need_list (kg.file, &list);
    if (kg.serial)
        list.version = kg.serial;
    if (kg.comment) {
        free (list.comment);
        list.comment = sk_fmt ("%s", kg.comment);
    }
    for (int i = 0; i < argc; i++)
        kc_revoke_file (&list, argv[i], kg.ca ? &ca : NULL);
    kc_write_list (&list, &out);
    int fd = open (kg.file, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        kg_fatal ("open %s: %s", kg.file, strerror (errno));
    for (size_t at = 0; at < out.n;) {
        ssize_t some = write (fd, out.p + at, out.n - at);
        if (some < 0 && errno != EINTR)
            kg_fatal ("write %s: %s", kg.file, strerror (errno));
        at += some > 0 ? some : 0;
    }
    close (fd);
    free (comment);
    sp_drop (&ca);
    sp_drop (&out);
}

static void
kc_show_list (const struct kc_list *list)
{
    char when[40] = "";
    time_t t = list->date;
    struct tm *tm = localtime (&t);
    if (tm)
        strftime (when, sizeof when, "%Y%m%dT%H%M%S", tm);
    printf ("# KRL version %llu\n# Generated at %s\n", (unsigned long long) list->version, when);
    if (list->comment && *list->comment)
        printf ("# Comment: %s\n", list->comment);
    putchar ('\n');
    for (int i = 0; i < list->keys.n; i++) {
        char *print = kg_print (&list->keys.v[i], SK_SHA256), *type = kg_key_type (&list->keys.v[i]);
        printf ("hash: %s # %s\n", print, type);
        free (print);
        free (type);
    }
    for (int kind = 0; kind < 2; kind++) {
        const struct kc_items *items = kind ? &list->sha1 : &list->sha256;
        for (int i = 0; i < items->n; i++) {
            fputs (kind ? "# hash SHA1:" : "hash: SHA256:", stdout);
            for (size_t k = 0; k < items->v[i].n; k++)
                printf ("%02x", items->v[i].p[k]);
            putchar ('\n');
        }
    }
    for (int i = 0; i < list->cas_n; i++) {
        const struct kc_ca *ca = &list->cas[i];
        if (ca->key.n) {
            char *print = kg_print (&ca->key, SK_SHA256), *type = kg_key_type (&ca->key);
            printf ("\n# CA key %s %s\n", type, print);
            free (print);
            free (type);
        } else
            puts ("\n# Wildcard CA");
        for (int r = 0; r < ca->ranges_n; r++) {
            printf ("serial: %llu", (unsigned long long) ca->ranges[r].low);
            if (ca->ranges[r].low != ca->ranges[r].high)
                printf ("-%llu", (unsigned long long) ca->ranges[r].high);
            putchar ('\n');
        }
        for (int k = 0; k < ca->ids.n; k++)
            printf ("id: %.*s\n", (int) ca->ids.v[k].n, (const char *) ca->ids.v[k].p);
    }
}

/* -Q: which of the keys the list has. */
static void
kc_check_list (int argc, char **argv)
{
    struct kc_list list;
    int any = 0;
    if (!kg.file)
        kg_fatal ("KRL checking requires an input file");
    kc_need_list (kg.file, &list);
    if (kg.show)
        kc_show_list (&list);
    for (int i = 0; i < argc; i++) {
        struct sp_bytes blob = { 0 };
        char *comment = NULL;
        if (!kg_load_public (argv[i], &blob, &comment))
            kg_fatal ("Cannot load public key %s: %s", argv[i], kg_file_error ());
        int listed = kc_revoked (&list, &blob);
        printf ("%s%s%s%s: %s\n", argv[i], comment && *comment ? " (" : "", comment && *comment ? comment : "",
                comment && *comment ? ")" : "", listed ? "REVOKED" : "ok");
        any |= listed;
        free (comment);
        sp_drop (&blob);
    }
    kg_exit (any);
}

/* Whether the file of -r, a list or a file of public keys, has the key. A
   file that cannot be read is taken to have it. */
static int
kc_in_revoked (const char *path, const struct sp_bytes *blob)
{
    struct sp_bytes text = { 0 }, other = { 0 };
    struct kc_list list;
    if (sp_read_file (path, &text))
        return 1;
    if (text.n >= 8 && !memcmp (text.p, KC_MAGIC, 8))
        return kc_read_list (&text, &list) || kc_revoked (&list, blob);
    memset (&list, 0, sizeof list);
    const char *rest;
    for (char *line = (char *) text.p, *next; line; line = next) {
        next = strchr (line, '\n');
        if (next)
            *next++ = '\0';
        line += strspn (line, " \t");
        if (!*line || *line == '#')
            continue;
        if (!kg_parse_public (line, &other, &rest)) {
            size_t n = strcspn (line, " \t");
            if (!line[n] || !kg_parse_public (line + n + strspn (line + n, " \t"), &other, &rest))
                continue;
        }
        kc_add (&list.keys, other.p, other.n);
    }
    sp_drop (&text);
    sp_drop (&other);
    return kc_revoked (&list, blob);
}

/* ---- signatures of files ---- */

#define KC_BEGIN "-----BEGIN SSH SIGNATURE-----"
#define KC_END "-----END SSH SIGNATURE-----"

static struct { int hash, print; uint64_t when; } kc_how;

static int
kc_take_options (void)
{
    kc_how.hash = SK_SHA512;
    kc_how.print = 0;
    kc_how.when = time (NULL);
    for (int i = 0; i < kg.options.n; i++) {
        const char *o = kg.options.v[i];
        if (!strncasecmp (o, "hashalg=", 8))
            kc_how.hash = !strcmp (o + 8, "sha512") ? SK_SHA512 : !strcmp (o + 8, "sha256") ? SK_SHA256 : -1 - i;
        else if (!strncasecmp (o, "verify-time=", 12)) {
            if (!kc_absolute (o + 12, &kc_how.when) || !kc_how.when) {
                kg_say ("Invalid \"verify-time\" option");
                return 0;
            }
        } else if (!strcasecmp (o, "print-pubkey"))
            kc_how.print = 1;
        else {
            kg_say ("Invalid option \"%s\"", o);
            return 0;
        }
    }
    return 1;
}

/* What is signed: the namespace and the hash of the message on FD. */
static int
kc_message (int fd, int hash, const char *space, struct sp_bytes *out)
{
    unsigned char sum[64], some[16384];
    mbedtls_sha256_context small;
    mbedtls_sha512_context large;
    mbedtls_sha256_init (&small);
    mbedtls_sha512_init (&large);
    int bad = hash == SK_SHA256 ? mbedtls_sha256_starts (&small, 0) : mbedtls_sha512_starts (&large, 0);
    while (!bad) {
        ssize_t got = read (fd, some, sizeof some);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0) {
            bad = got < 0;
            break;
        }
        bad = hash == SK_SHA256 ? mbedtls_sha256_update (&small, some, got) : mbedtls_sha512_update (&large, some, got);
    }
    if (!bad)
        bad = hash == SK_SHA256 ? mbedtls_sha256_finish (&small, sum) : mbedtls_sha512_finish (&large, sum);
    mbedtls_sha256_free (&small);
    mbedtls_sha512_free (&large);
    out->n = 0;
    sp_put (out, "SSHSIG", 6);
    sp_put_text (out, space);
    sp_put_text (out, "");
    sp_put_text (out, hash == SK_SHA256 ? "sha256" : "sha512");
    sp_put_string (out, sum, hash == SK_SHA256 ? 32 : 64);
    return !bad;
}

/* The private key that belongs to the public one in PATH. */
static void
kc_need_signer (const char *path, const struct sp_bytes *public, struct sp_key *key)
{
    size_t n = strlen (path);
    if (n > 4 && !strcmp (path + n - 4, ".pub")) {
        n -= 4;
        if (kg_is_cert (public) && n > 5 && !strncmp (path + n - 5, "-cert", 5))
            n -= 5;
    }
    char *private = sk_dup (path, n);
    struct sp_bytes plain = { 0 };
    if (access (private, F_OK) || (n == strlen (path) && n > 4 && !strcmp (path + n - 4, ".pub")))
        kg_fatal ("No private key found for public key \"%s\"", path);
    kg_need_private (private, key);
    sp_plain (public->p, public->n, &plain);
    if (kc_compare (&plain, key->public.p, key->public.n))
        kg_fatal ("Public key %s doesn't match private %s", path, private);
    free (private);
    sp_drop (&plain);
}

static void
kc_sign_files (int argc, char **argv)
{
    struct sp_bytes public = { 0 }, message = { 0 };
    struct sp_key key = { 0 };
    char *comment = NULL;
    if (!kc_take_options ())
        kg_exit (255);
    if (!kg_load_public (kg.file, &public, &comment))
        kg_fatal ("Couldn't load public key %s: %s", kg.file, kg_file_error ());
    int agent = kc_agent_open ();
    if (kg.agent && agent < 0)
        kg_fatal ("Couldn't get agent socket");
    if (!kc_agent_has (agent, &public)) {
        if (kg.agent)
            kg_fatal ("Couldn't find key in agent");
        if (agent >= 0)
            close (agent);
        agent = -1;
        kc_need_signer (kg.file, &public, &key);
    }
    for (int i = 0; i < (argc ? argc : 1); i++) {
        const char *path = argc ? argv[i] : NULL;
        int fd = path ? open (path, O_RDONLY | O_CLOEXEC) : 0;
        if (fd < 0)
            kg_fatal ("Cannot open %s for signing: %s", path, strerror (errno));
        if (!kg.quiet || !path) {
            fflush (stdout);
            if (path)
                fprintf (stderr, "Signing file %s\n", path);
            else if (!kg.quiet)
                fprintf (stderr, "Signing data on standard input\n");
        }
        if (kc_how.hash < 0) {
            const char *name = kg.options.v[-1 - kc_how.hash] + 8;
            kg_say ("sshsig_check_hashalg: unsupported hash algorithm \"%.100s\"", name);
            kg_say ("sshsig_sign_fd: hash_file: signature algorithm not supported");
            kg_fatal ("Signing %s failed: signature algorithm not supported", path ? path : "(stdin)");
        }
        struct sp_bytes signature = { 0 }, all = { 0 };
        errno = 0;
        if (!kc_message (fd, kc_how.hash, kg.principals, &message))
            kg_fatal ("Signing %s failed: %s", path ? path : "(stdin)", errno ? strerror (errno) : "error in libcrypto");
        if (path)
            close (fd);
        if (agent >= 0 ? !kc_agent_sign (agent, &public, message.p, message.n, 0, &signature)
                       : !kc_sign (&key, message.p, message.n, 0, &signature))
            kg_fatal ("Signing %s failed: error in libcrypto", path ? path : "(stdin)");
        sp_put (&all, "SSHSIG", 6);
        sp_put_number (&all, 1, 4);
        sp_put_string (&all, public.p, public.n);
        sp_put_text (&all, kg.principals);
        sp_put_text (&all, "");
        sp_put_text (&all, kc_how.hash == SK_SHA256 ? "sha256" : "sha512");
        sp_put_string (&all, signature.p, signature.n);
        char *code = sp_wrapped (all.p, all.n, 70), *text = sk_fmt ("%s\n%s%s\n", KC_BEGIN, code, KC_END);
        if (!path)
            fputs (text, stdout);
        else {
            char *to = sk_fmt ("%s.sig", path);
            if (!kg_may_replace (to))
                kg_exit (0);
            if (sp_write_file (to, text, 0666))
                kg_fatal ("Cannot open %s: %s", to, strerror (errno));
            if (!kg.quiet) {
                fflush (stdout);
                fprintf (stderr, "Write signature to %s\n", to);
            }
            free (to);
        }
        free (code);
        free (text);
        sp_drop (&signature);
        sp_drop (&all);
    }
    if (agent >= 0)
        close (agent);
    free (comment);
    sp_drop (&public);
    sp_drop (&message);
    sp_key_drop (&key);
}

struct kc_signature { struct sp_bytes all, key; const unsigned char *made; size_t made_n; char *space, *hash; };

/* Read the file of -s. WHO names the operation in messages. */
static int
kc_read_signature (const char *who, struct kc_signature *s, int only_key)
{
    struct sp_bytes text = { 0 };
    memset (s, 0, sizeof *s);
    if (sp_read_file (kg.ca, &text)) {
        kg_say ("Couldn't read signature file: %s", strerror (errno));
        return 0;
    }
    const char *from = (char *) text.p, *end;
    const char *wrong = NULL;
    if (strncmp (from, KC_BEGIN "\n", strlen (KC_BEGIN) + 1))
        wrong = "missing header", end = NULL;
    else if (!(end = strstr (from, "\n" KC_END)))
        wrong = "missing footer";
    if (wrong) {
        kg_say ("Couldn't parse signature: %s", wrong);
        kg_say ("%s: sshsig_armor: %s", who, text.n < strlen (KC_BEGIN) + 1 || end == NULL ? "incomplete message" : "invalid format");
        return 0;
    }
    from += strlen (KC_BEGIN) + 1;
    size_t at = 10, n[5];
    const unsigned char *f[5] = { NULL };
    int good = end >= from && sp_unwrap (from, end - from, &s->all), error = SP_OK;
    sp_drop (&text);
    if (!good) {
        kg_say ("%s: sshsig_armor: invalid format", who);
        return 0;
    }
    if (s->all.n < 10)
        error = SP_INCOMPLETE;
    else if (memcmp (s->all.p, "SSHSIG", 6) || sp_number (s->all.p + 6, 4) != 1)
        error = SP_FORMAT;
    for (int i = 0; !error && i < (only_key ? 1 : 5); i++)
        if (!(f[i] = sk_field (s->all.p, s->all.n, &at, &n[i])))
            error = sp_field_error (s->all.p, s->all.n, at);
    if (!error && !only_key && at != s->all.n)
        error = SP_FORMAT;
    if (!error)
        error = sp_check_public (f[0], n[0]);
    if (error) {
        kg_say ("sshsig_peek_hashalg: parse signature object: %s", sp_error_text (error));
        return 0;
    }
    sp_put (&s->key, f[0], n[0]);
    if (only_key)
        return 1;
    s->space = sk_dup ((const char *) f[1], n[1]);
    s->hash = sk_dup ((const char *) f[3], n[3]);
    s->made = f[4];
    s->made_n = n[4];
    return 1;
}

/* Check the signature of what is on standard input. */
static int
kc_check_signature (const struct kc_signature *s, const char *space)
{
    struct sp_bytes message = { 0 };
    struct kc_cert c = { 0 };
    int hash = !strcmp (s->hash, "sha512") ? SK_SHA512 : !strcmp (s->hash, "sha256") ? SK_SHA256 : -1;
    if (kg.verbose && hash >= 0)
        kg_say ("debug1: sshsig_verify_fd: signature made with hash \"%s\"", s->hash);
    if (hash < 0) {
        kg_say ("sshsig_check_hashalg: unsupported hash algorithm \"%.100s\"", s->hash);
        return 0;
    }
    int read = kc_message (0, hash, space, &message);
    if (kg.verbose)
        kg_say ("debug1: sshsig_wrap_verify: verify message length %d", hash == SK_SHA256 ? 32 : 64);
    if (strcmp (space, s->space)) {
        kg_say ("Couldn't verify signature: namespace does not match");
        sp_drop (&message);
        return 0;
    }
    int cert = kg_is_cert (&s->key);
    int good = read && (!cert || kc_read_cert (&s->key, &c)) && sp_verify (&s->key, s->made, s->made_n, message.p, message.n);
    sp_drop (&c.ca);
    sp_drop (&message);
    if (!good)
        kg_say ("Signature verification failed: incorrect signature");
    return good;
}

/* ---- allowed signers ---- */

struct kc_signer { char *principals, *spaces; int ca; uint64_t from, to; struct sp_bytes key; };

/* The words of the options before a key. NULL, or what is wrong. */
static const char *
kc_signer_options (const char *p, struct kc_signer *s)
{
    static const char *const names[] = { "namespaces", "valid-after", "valid-before" };
    static char wrong[60];
    while (*p) {
        size_t n = strcspn (p, "=,");
        if (n == 14 && !strncasecmp (p, "cert-authority", 14) && p[n] != '=')
            s->ca = 1, p += n;
        else {
            int i = 0;
            while (i < 3 && (strlen (names[i]) != n || strncasecmp (p, names[i], n) || p[n] != '='))
                i++;
            if (i == 3)
                return "unknown key option";
            if ((i == 0 && s->spaces) || (i == 1 && s->from) || (i == 2 && s->to)) {
                snprintf (wrong, sizeof wrong, i ? "multiple \"%s\" clauses" : "multiple \"%s\" clauses", names[i]);
                return wrong;
            }
            p += n + 1;
            if (*p != '"')
                return "missing start quote";
            char *value = sk_fmt ("%s", ++p), *to = value;
            while (*p && *p != '"') {
                if (*p == '\\' && p[1] == '"')
                    p++;
                *to++ = *p++;
            }
            *to = '\0';
            if (!*p) {
                free (value);
                return "missing end quote";
            }
            p++;
            if (!i)
                s->spaces = value;
            else {
                uint64_t *when = i == 1 ? &s->from : &s->to;
                int good = kc_absolute (value, when) && *when;
                free (value);
                if (!good) {
                    snprintf (wrong, sizeof wrong, "invalid \"%s\" time", names[i]);
                    return wrong;
                }
            }
        }
        if (!*p)
            break;
        if (*p++ != ',')
            return "unknown key option";
        if (!*p)
            return "unexpected end-of-options";
    }
    if (s->from && s->to && s->to <= s->from)
        return "\"valid-before\" time is before \"valid-after\"";
    return NULL;
}

/* Take the principals off a line. */
static char *
kc_take_principals (char **line)
{
    char *p = *line + strspn (*line, " \t");
    p[strcspn (p, "\r\n")] = '\0';
    if (!*p || *p == '#')
        return NULL;
    int quoted = *p == '"';
    p += quoted;
    size_t n = strcspn (p, quoted ? "\"" : " \t");
    char *text = sk_dup (p, n);
    p += n + (quoted && p[n] == '"');
    *line = p + strspn (p, " \t");
    return text;
}

/* Take the rest of the line apart. */
static int
kc_read_signer (const char *path, int number, char *p, struct kc_signer *s)
{
    const char *rest;
    if (kg_parse_public (p, &s->key, &rest))
        return 1;
    char *options = p;
    int quoted = 0;
    for (; *p && (quoted || (*p != ' ' && *p != '\t')); p++) {
        if (*p == '\\' && p[1] == '"')
            p++;
        else if (*p == '"')
            quoted = !quoted;
    }
    if (quoted) {
        kg_say ("%s:%d: invalid options", path, number);
        return 0;
    }
    if (*p)
        *p++ = '\0';
    p += strspn (p, " \t");
    if (!*p) {
        kg_say ("%s:%d: missing key", path, number);
        return 0;
    }
    if (!kg_parse_public (p, &s->key, &rest)) {
        kg_say ("%s:%d: invalid key", path, number);
        return 0;
    }
    const char *wrong = kc_signer_options (options, s);
    if (wrong)
        kg_say ("%s:%d: bad options: %s", path, number, wrong);
    return !wrong;
}

/* Whether the certificate holds for a user of this name. NULL when it does. */
static const char *
kc_cert_wrong (const struct kc_cert *c, const char *principal)
{
    if (c->kind != 1)
        return "Certificate invalid: not a user certificate";
    if (kc_how.when < c->from)
        return "Certificate invalid: not yet valid";
    if (kc_how.when >= c->to)
        return "Certificate invalid: expired";
    if (!c->principals.n)
        return "Certificate lacks principal list";
    size_t at = 0, n;
    const unsigned char *p;
    while ((p = sk_field (c->principals.p, c->principals.n, &at, &n)))
        if (!principal || (strlen (principal) == n && !memcmp (p, principal, n)))
            return NULL;
    return "Certificate invalid: name is not a listed principal";
}

/* Look for KEY in the file of allowed signers: for one PRINCIPAL and
   namespace, or for any, whose names then go to stdout. */
static int
kc_allowed (const char *path, const struct sp_bytes *key, const char *principal, const char *space)
{
    struct sp_bytes text = { 0 };
    struct kc_cert c = { 0 };
    int cert = kg_is_cert (key) && kc_read_cert (key, &c), found = 0, number = 0, stop = 0;
    if (sp_read_file (path, &text)) {
        int saved = errno;
        kg_say ("Unable to open allowed keys file \"%s\": %s", path, strerror (errno));
        if (!principal)
            kg_say ("sig_find_principals: sshsig_find_principal: %s", strerror (saved));
        return 0;
    }
    for (char *line = (char *) text.p, *next; line && !found && !stop; line = next) {
        next = strchr (line, '\n');
        if (next)
            *next++ = '\0';
        number++;
        struct kc_signer s = { 0 };
        if (!(s.principals = kc_take_principals (&line)))
            continue;
        if (principal && sk_match_list (principal, s.principals, strlen (s.principals)) != 1)
            goto next;
        if (!kc_read_signer (path, number, line, &s)) {
            stop = 1;
            goto next;
        }
        if (s.ca) {
            if (!cert || kc_compare (&s.key, c.ca.p, c.ca.n))
                goto next;
            const char *wrong = kc_cert_wrong (&c, principal);
            if (wrong) {
                kg_say ("%s:%d: certificate not authorized: %s", path, number, wrong);
                goto next;
            }
        } else if (kc_compare (&s.key, key->p, key->n))
            goto next;
        if (space && s.spaces && sk_match_list (space, s.spaces, strlen (s.spaces)) != 1) {
            kg_say ("%s:%d: key is not permitted for use in signature namespace \"%s\"", path, number, space);
            goto next;
        }
        if (s.from && kc_how.when < s.from) {
            kg_say ("%s:%d: key is not yet valid: verify time %s < valid-after %s", path, number, kc_time_text (kc_how.when),
                    kc_time_text (s.from));
            goto next;
        }
        if (s.to && kc_how.when > s.to) {
            kg_say ("%s:%d: key has expired: verify time %s > valid-before %s", path, number, kc_time_text (kc_how.when),
                    kc_time_text (s.to));
            goto next;
        }
        found = 1;
        if (principal)
            goto next;
        if (!s.ca) {
            for (char *p = strtok (s.principals, ","); p; p = strtok (NULL, ","))
                puts (p);
            goto next;
        }
        size_t at = 0, n;
        const unsigned char *p;
        found = 0;
        while ((p = sk_field (c.principals.p, c.principals.n, &at, &n))) {
            char *name = sk_dup ((const char *) p, n);
            if (sk_match_list (name, s.principals, strlen (s.principals)) == 1)
                puts (name), found = 1;
            free (name);
        }
    next:
        free (s.principals);
        free (s.spaces);
        sp_drop (&s.key);
    }
    sp_drop (&text);
    sp_drop (&c.ca);
    return found;
}

static void
kc_match_principals (void)
{
    struct sp_bytes text = { 0 };
    char *found = NULL;
    int number = 0;
    if (sp_read_file (kg.file, &text))
        kg_say ("Unable to open allowed keys file \"%s\": %s", kg.file, strerror (errno));
    for (char *line = (char *) text.p, *next; line; line = next) {
        number++;
        next = strchr (line, '\n');
        if (next)
            *next++ = '\0';
        char *principals = kc_take_principals (&line);
        if (principals && sk_match_list (kg.id, principals, strlen (principals)) == 1) {
            struct kc_signer s = { 0 };
            if (!kc_read_signer (kg.file, number, line, &s)) {
                fputs ("No principal matched.\n", stderr);
                kg_exit (252);
            }
            char *more = sk_fmt ("%s%s\n", found ? found : "", principals);
            free (found);
            found = more;
            free (s.spaces);
            sp_drop (&s.key);
        }
        free (principals);
    }
    if (found)
        fputs (found, stdout);
    else
        fputs ("No principal matched.\n", stderr);
    /* The number that OpenSSH has for a key that is not found. */
    kg_exit (found ? 0 : 210);
}

static void __attribute__ ((noreturn))
kc_missing (const char *what)
{
    kg_say ("Too few arguments for %s", what);
    kg_exit (1);
}

/* -Y */
static void
kc_operation (int argc, char **argv)
{
    const char *o = kg.operation;
    struct kc_signature s;
    if (!strncmp (o, "find-principals", 15)) {
        if (!kg.ca)
            kc_missing ("find-principals:missing signature file");
        if (!kg.file)
            kc_missing ("find-principals:missing allowed keys file");
        int found = kc_take_options () && kc_read_signature ("sig_find_principals", &s, 1) && kc_allowed (kg.file, &s.key, NULL, NULL);
        if (!found)
            fputs ("No principal matched.\n", stderr);
        kg_exit (found ? 0 : 255);
    }
    if (!strncmp (o, "match-principals", 16)) {
        if (!kg.file)
            kc_missing ("match-principals:missing allowed keys file");
        if (!kg.id)
            kc_missing ("match-principals: missing principal ID");
        kc_match_principals ();
    }
    int sign = !strncmp (o, "sign", 4), check = !strncmp (o, "check-novalidate", 16), verify = !strncmp (o, "verify", 6);
    if (!sign && !check && !verify) {
        kg_say ("Unsupported operation for -Y: \"%s\"", o);
        kg_usage ();
    }
    if (!kg.principals || !*kg.principals)
        kc_missing (sign ? "sign: missing namespace" : check ? "check-novalidate: missing namespace" : "verify: missing namespace");
    if (sign) {
        if (!kg.file)
            kc_missing ("sign: missing key");
        kc_sign_files (argc, argv);
        return;
    }
    if (!kg.ca)
        kc_missing (check ? "check-novalidate: missing signature file" : "verify: missing signature file");
    if (verify && !kg.file)
        kc_missing ("sign: missing allowed keys file");
    if (verify && !kg.id)
        kc_missing ("verify: missing principal identity");
    int good = kc_take_options () && kc_read_signature ("sig_verify", &s, 0) && kc_check_signature (&s, kg.principals) &&
               !(kg.resource && kc_in_revoked (kg.resource, &s.key)) &&
               (check || kc_allowed (kg.file, &s.key, kg.id, kg.principals));
    if (!good) {
        if (!kg.quiet)
            puts ("Could not verify signature.");
        kg_exit (255);
    }
    char *type = kg_key_type (&s.key), *print = kg_print (&s.key, kg.hash), *key = kg_public_text (&s.key);
    if (!kg.quiet)
        printf (check ? "Good \"%s\" signature with %s%s key %s\n" : "Good \"%s\" signature for %s with %s key %s\n", kg.principals,
                check ? "" : kg.id, sk_name (type), print);
    if (kc_how.print)
        puts (key);
    free (type);
    free (print);
    free (key);
}

#endif
