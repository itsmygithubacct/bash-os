/* SPDX-License-Identifier: MIT */
/* TLS client for the openssl builtin. */
#include <netdb.h>
#include <poll.h>
#include "_mbedtls_ssl.h"
#include "_mbedtls_crypto.h"

enum {
    OSC_CONNECT = 10,
    OSC_SERVERNAME,
    OSC_NOSERVERNAME,
    OSC_SHOWCERTS,
    OSC_CAFILE,
    OSC_CAPATH,
    OSC_VERIFY,
    OSC_VERIFY_RETURN_ERROR,
    OSC_VERIFY_HOSTNAME,
    OSC_TLS1_2,
    OSC_TLS1_3,
    OSC_NO_TLS1_3,
    OSC_ALPN,
    OSC_CIPHER,
    OSC_CIPHERSUITES,
    OSC_BRIEF,
    OSC_QUIET,
    OSC_IGN_EOF,
    OSC_NO_IGN_EOF,
    OSC_CERT,
    OSC_KEY,
    OSC_STARTTLS,
    OSC_4,
    OSC_6,
    OSC_CRLF,
    OSC_HOST,
    OSC_PORT,
    OSC_COUNT
};

static const struct os_option osc_options[] = {
    { "connect", OSC_CONNECT, 's', "Connect to host:port" },
    { "host", OSC_HOST, 's', "Connect to this host" }, { "port", OSC_PORT, 'p', "Use this port" },
    { "servername", OSC_SERVERNAME, 's', "Send this DNS name in SNI" },
    { "noservername", OSC_NOSERVERNAME, 0, "Omit SNI" },
    { "showcerts", OSC_SHOWCERTS, 0, "Print every certificate sent by the peer" },
    { "CAfile", OSC_CAFILE, 's', "Read trust anchors from a PEM file" },
    { "CApath", OSC_CAPATH, 's', "Look up trusted certificates by hash" },
    { "verify", OSC_VERIFY, 'p', "Limit intermediate CA depth" },
    { "verify_return_error", OSC_VERIFY_RETURN_ERROR, 0, "Stop on certificate errors" },
    { "verify_hostname", OSC_VERIFY_HOSTNAME, 's', "Check the server certificate for this host" },
    { "tls1_2", OSC_TLS1_2, 0, "Use only TLS 1.2" },
    { "tls1_3", OSC_TLS1_3, 0, "Use only TLS 1.3" },
    { "no_tls1_3", OSC_NO_TLS1_3, 0, "Disable TLS 1.3" },
    { "alpn", OSC_ALPN, 's', "Offer comma-separated protocols" },
    { "cipher", OSC_CIPHER, 's', "Offer named TLS 1.2 suites separated by colons" },
    { "ciphersuites", OSC_CIPHERSUITES, 's', "Offer named TLS 1.3 suites separated by colons" },
    { "brief", OSC_BRIEF, 0, "Summarize the connection on standard error" },
    { "quiet", OSC_QUIET, 0, "Only write received data to standard output" },
    { "ign_eof", OSC_IGN_EOF, 0, "Wait for peer after end of input" },
    { "no_ign_eof", OSC_NO_IGN_EOF, 0, "Close at end of input" },
    { "cert", OSC_CERT, 's', "Present a PEM certificate" },
    { "key", OSC_KEY, 's', "Read the unencrypted client key from this file" },
    { "starttls", OSC_STARTTLS, 's', "Upgrade smtp, imap, pop3 or ftp" },
    { "4", OSC_4, 0, "Use IPv4" },
    { "6", OSC_6, 0, "Use IPv6" },
    { "crlf", OSC_CRLF, 0, "Send CRLF for each newline" },
    { NULL, 0, 0, NULL }
};

struct osc_client {
    char *arg[OSC_COUNT];
    int fd, ignore, depth, error, recv_flags;
    size_t sent, received;
    struct ov_store store;
    struct ox_list peer;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_pk_context key;
    mbedtls_x509_crt cert;
};

static int
osc_send (void *ctx, const unsigned char *p, size_t n)
{
    struct osc_client *c = ctx;
    ssize_t w;
    do w = send (c->fd, p, n, MSG_NOSIGNAL); while (w < 0 && errno == EINTR);
    if (w <= 0)
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    c->sent += w;
    return w;
}

static int
osc_recv (void *ctx, unsigned char *p, size_t n)
{
    struct osc_client *c = ctx;
    ssize_t r;
    do r = recv (c->fd, p, n, c->recv_flags); while (r < 0 && errno == EINTR);
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return MBEDTLS_ERR_SSL_WANT_READ;
    if (r < 0)
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    c->received += r;
    return r;
}

static int
osc_write (struct osc_client *c, const unsigned char *p, size_t n, int tls)
{
    while (n) {
        int w = tls ? mbedtls_ssl_write (&c->ssl, p, n) : osc_send (c, p, n);
        if (w <= 0)
            return -1;
        p += w;
        n -= w;
    }
    return 0;
}

/* Read through the terminating reply line without consuming any TLS data. */
static int
osc_reply (struct osc_client *c, const char *expected, int numeric)
{
    char line[4096];
    size_t len = strlen (expected);
    for (int i = 0; i < 256; i++) {
        size_t n = 0;
        while (n < sizeof line - 1) {
            if (osc_recv (c, (unsigned char *) line + n, 1) != 1)
                return -1;
            if (line[n++] == '\n')
                break;
        }
        if (!n || line[n - 1] != '\n')
            return -1;
        line[n] = 0;
        if (numeric && i && (strncmp (line, expected, len) || line[len] == '-'))
            continue;
        if (!numeric && !strncmp (expected, "a ", 2) && line[0] == '*')
            continue;
        if (strncasecmp (line, expected, len))
            return -1;
        if (numeric && line[len] == '-')
            continue;
        return strchr (" \r\n", line[len]) ? 0 : -1;
    }
    return -1;
}

static int
osc_upgrade (struct osc_client *c, const char *proto)
{
    const char *hello = "220", *cmd = "STARTTLS\r\n", *reply = "220";
    int numeric = 1;
    if (!strcmp (proto, "imap")) {
        hello = "* OK";
        cmd = "a STARTTLS\r\n";
        reply = "a OK";
        numeric = 0;
    } else if (!strcmp (proto, "pop3")) {
        hello = reply = "+OK";
        cmd = "STLS\r\n";
        numeric = 0;
    } else if (!strcmp (proto, "ftp")) {
        cmd = "AUTH TLS\r\n";
        reply = "234";
    }
    if (osc_reply (c, hello, numeric))
        return -1;
    if (!strcmp (proto, "smtp")) {
        const unsigned char ehlo[] = "EHLO localhost\r\n";
        if (osc_write (c, ehlo, sizeof ehlo - 1, 0) || osc_reply (c, "250", 1))
            return -1;
    }
    return osc_write (c, (const unsigned char *) cmd, strlen (cmd), 0) || osc_reply (c, reply, numeric);
}

/* Names shared with OpenSSL, indexed by the TLS registry number. */
static const struct { int id; const char *name; } osc_suites[] = {
    { 0x1301, "TLS_AES_128_GCM_SHA256" }, { 0x1302, "TLS_AES_256_GCM_SHA384" },
    { 0x1303, "TLS_CHACHA20_POLY1305_SHA256" }, { 0x1304, "TLS_AES_128_CCM_SHA256" },
    { 0x1305, "TLS_AES_128_CCM_8_SHA256" },
    { 0xc02f, "ECDHE-RSA-AES128-GCM-SHA256" }, { 0xc030, "ECDHE-RSA-AES256-GCM-SHA384" },
    { 0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256" }, { 0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384" },
    { 0xcca8, "ECDHE-RSA-CHACHA20-POLY1305" }, { 0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305" },
    { 0xc0ac, "ECDHE-ECDSA-AES128-CCM" }, { 0xc0ad, "ECDHE-ECDSA-AES256-CCM" },
    { 0xc0ae, "ECDHE-ECDSA-AES128-CCM8" }, { 0xc0af, "ECDHE-ECDSA-AES256-CCM8" },
    { 0, NULL }
};

static const char *
osc_name (int id)
{
    for (int i = 0; osc_suites[i].id; i++)
        if (id == osc_suites[i].id)
            return osc_suites[i].name;
    return mbedtls_ssl_get_ciphersuite_name (id);
}

static int
osc_offer (int *out, int tls13, char *list)
{
    int n = 0;
    do {
        char *item = list ? strsep (&list, ":") : NULL;
        int before = n;
        for (const int *p = mbedtls_ssl_list_ciphersuites (); *p; p++) {
            if (((*p >> 8) == 0x13) != tls13 || (item && strcmp (item, osc_name (*p))))
                continue;
            if (n >= 63)
                return -1;
            /* Prefer AES-256 by default, preserve explicit list order. */
            if (!item && (*p == 0x1302 || *p == 0xc030 || *p == 0xc02c)) {
                memmove (out + 1, out, n * sizeof *out);
                out[0] = *p;
            } else
                out[n] = *p;
            n++;
        }
        if (item && before == n) {
            fprintf (stderr, "s_client: Unsupported cipher suite: %s\n", item);
            return -1;
        }
    } while (list);
    return n;
}

static int
osc_report (const struct ox_cert *cert, int depth, int error, const void *arg)
{
    const struct osc_client *c = arg;
    int strict = error && c->arg[OSC_VERIFY_RETURN_ERROR];
    os_out = stderr;
    fprintf (stderr, "depth=%d ", depth);
    ox_show_name (cert->subject, OX_DEFAULT, 0);
    fputc ('\n', stderr);
    os_out = stdout;
    if (error)
        fprintf (stderr, "verify error:num=%d:%s\n", error, ov_error_text (error));
    if (!strict && !c->arg[OSC_BRIEF])
        fputs ("verify return:1\n", stderr);
    return !strict;
}

static int
osc_verify (struct osc_client *c, const mbedtls_x509_crt *peer)
{
    struct ox_list *l = &c->peer;
    for (; peer; peer = peer->next) {
        if (l->n >= OV_MOST + 2)
            return -1;
        l->c = xrealloc (l->c, (l->n + 1) * sizeof *l->c);
        if (ox_cert_parse (&l->c[l->n], peer->raw.p, peer->raw.len, 0))
            return -1;
        l->n++;
    }
    struct ox_list between = { .c = l->c + 1, .n = l->n - 1 };
    struct ov_rules rules = { .now = time (NULL), .depth = c->depth, .level = 2, .purpose = OV_SSL_SERVER,
        .host = c->arg[OSC_VERIFY_HOSTNAME], .report = osc_report, .report_arg = c };
    struct ov_chain *chain = xmalloc (sizeof *chain);
    memset (chain, 0, sizeof *chain);
    chain->found.c = xmalloc ((OV_MOST + 4) * sizeof *chain->found.c);
    c->error = ov_verify (chain, l->c, &c->store, &between, &rules);
    if (!c->arg[OSC_BRIEF] && !(c->error && c->arg[OSC_VERIFY_RETURN_ERROR]))
        for (int i = chain->n - 1; i >= 0; i--)
            osc_report (chain->c[i], i, 0, c);
    ox_list_free (&chain->found);
    free (chain);
    return c->error && c->arg[OSC_VERIFY_RETURN_ERROR] ? -1 : 0;
}

static void
osc_summary (struct osc_client *c, int failed)
{
    mbedtls_ssl_context *ssl = &c->ssl;
    const char *version = mbedtls_ssl_get_version (ssl);
    int modern = mbedtls_ssl_get_version_number (ssl) == MBEDTLS_SSL_VERSION_TLS1_3;
    const mbedtls_ssl_session *session = failed ? ssl->session_negotiate : ssl->session;
    const char *cipher = osc_name (session->ciphersuite);
    const char *alpn = mbedtls_ssl_get_alpn_protocol (ssl);
    const char *result = c->error ? ov_error_text (c->error) : "ok";
    struct ox_cert *leaf = c->peer.c;
    if (c->arg[OSC_BRIEF]) {
        if (!failed) {
            os_out = stderr;
            fprintf (stderr, "CONNECTION ESTABLISHED\nProtocol version: %s\nCiphersuite: %s\nPeer certificate: ", version, cipher);
            ox_show_name (leaf->subject, OX_DEFAULT, 0);
            fprintf (stderr, "\nVerification%s: %s\n", c->error ? " error" : "", c->error ? result : "OK");
            os_out = stdout;
        }
        return;
    }
    if (c->arg[OSC_QUIET])
        return;
    puts ("---\nCertificate chain");
    const mbedtls_x509_crt *p = session->peer_cert;
    size_t bits = mbedtls_pk_get_bitlen (&p->pk);
    for (int i = 0; i < c->peer.n; i++, p = p->next) {
        struct ox_cert *x = &c->peer.c[i];
        char number[300];
        struct ok_der params;
        printf (" %d s:", i);
        ox_show_name (x->subject, OX_DEFAULT, 0);
        printf ("\n   i:");
        ox_show_name (x->issuer, OX_DEFAULT, 0);
        ox_algorithm (x->algorithm, number, sizeof number, &params);
        printf ("\n   a:PKEY: %s, ", x->has_key ? ok_type_name (&x->key) : "unknown");
        if (x->has_key && x->key.type == OK_EC)
            printf ("(%s)", x->key.curve->name);
        else
            printf ("%zu (bit)", mbedtls_pk_get_bitlen (&p->pk));
        printf ("; sigalg: %s\n   v:NotBefore: ", ox_full_name (number));
        ox_show_time (&x->from, 0);
        printf ("; NotAfter: ");
        ox_show_time (&x->until, 0);
        putchar ('\n');
        if (c->arg[OSC_SHOWCERTS])
            ok_write_pem ("CERTIFICATE", NULL, &x->der);
    }
    if (failed)
        puts ("---\nno peer certificate available");
    else {
        puts ("---\nServer certificate");
        if (!c->arg[OSC_SHOWCERTS])
            ok_write_pem ("CERTIFICATE", NULL, &leaf->der);
        printf ("subject=");
        ox_show_name (leaf->subject, OX_DEFAULT, 0);
        printf ("\nissuer=");
        ox_show_name (leaf->issuer, OX_DEFAULT, 0);
        putchar ('\n');
    }
    printf ("---\nSSL handshake has read %zu bytes and written %zu bytes\n", c->received, c->sent);
    printf ("Verification%s: %s\n", c->error ? " error" : "", c->error ? result : "OK");
    printf ("---\nNew, %s, Cipher is %s\nProtocol: %s\n", version, cipher, version);
    if (!failed)
        printf ("Server public key is %zu bit\n", bits);
    if (modern)
        puts ("This TLS version forbids renegotiation.");
    puts ("Compression: NONE\nExpansion: NONE");
    if (alpn)
        printf ("ALPN protocol: %s\n", alpn);
    else
        puts ("No ALPN negotiated");
    if (modern)
        puts ("Early data was not sent");
    else {
        printf ("SSL-Session:\n    Protocol  : %s\n    Cipher    : %s\n    Session-ID: ", version, cipher);
        for (size_t i = 0; i < session->id_len; i++)
            printf ("%02X", session->id[i]);
        printf ("\n    Session-ID-ctx: \n    ");
    }
    printf ("Verify return code: %d (%s)\n---\n", c->error, result);
    fflush (stdout);
}

static int
osc_transfer (struct osc_client *c)
{
    struct pollfd fds[] = { { 0, POLLIN, 0 }, { c->fd, POLLIN, 0 } };
    unsigned char buf[8192], out[16384];
    int start = 1, status = 1;
    /* A readable socket may contain only a TLS 1.3 ticket. Let poll
       watch stdin again when the next record is not ready. */
    c->recv_flags = MSG_DONTWAIT;
    for (;;) {
        int pending = mbedtls_ssl_get_bytes_avail (&c->ssl) != 0;
        if (!pending && poll (fds, 2, -1) < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pending || (!fds[0].revents && fds[1].revents)) {
            int n = mbedtls_ssl_read (&c->ssl, buf, sizeof buf);
            if (n == MBEDTLS_ERR_SSL_WANT_READ)
                continue;
            if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                if (!c->arg[OSC_QUIET])
                    fputs ("closed\n", stderr);
                status = 0;
                break;
            }
            if (n <= 0 || fwrite (buf, 1, n, stdout) != (size_t) n || fflush (stdout))
                break;
            continue;
        }
        if (fds[0].revents) {
            ssize_t n = read (0, buf, sizeof buf);
            if (n < 0 && errno == EINTR)
                continue;
            if (n < 0)
                break;
            if (!n && c->ignore) {
                fds[0].fd = -1;
                continue;
            }
            int used = 0, quit = !n;
            for (int i = 0; i < n; i++) {
                if (start && buf[i] == 'Q' && !c->ignore && !c->arg[OSC_QUIET]) {
                    quit = 1;
                    break;
                }
                start = buf[i] == '\n';
                if (start && c->arg[OSC_CRLF])
                    out[used++] = '\r';
                out[used++] = buf[i];
            }
            if (osc_write (c, out, used, 1))
                break;
            if (quit) {
                if (!c->arg[OSC_QUIET] || c->arg[OSC_NO_IGN_EOF])
                    fputs ("DONE\n", stderr);
                status = 0;
                break;
            }
        }
    }
    explicit_bzero (buf, sizeof buf);
    explicit_bzero (out, sizeof out);
    if (status)
        fputs ("s_client: TLS I/O failed\n", stderr);
    return status;
}

static int
osc_connect (struct osc_client *c, const char *host, const char *port)
{
    struct addrinfo hints = { .ai_socktype = SOCK_STREAM,
        .ai_family = c->arg[OSC_4] ? AF_INET : c->arg[OSC_6] ? AF_INET6 : AF_UNSPEC }, *list;
    int err = getaddrinfo (host, port, &hints, &list);
    if (err) {
        fprintf (stderr, "s_client: %s\n", gai_strerror (err));
        return -1;
    }
    for (struct addrinfo *p = list; p; p = p->ai_next) {
        c->fd = socket (p->ai_family, SOCK_STREAM, 0);
        if (c->fd < 0)
            continue;
        if (!connect (c->fd, p->ai_addr, p->ai_addrlen)) {
            char addr[128];
            if (!getnameinfo (p->ai_addr, p->ai_addrlen, addr, sizeof addr, NULL, 0, NI_NUMERICHOST))
                fprintf (stderr, "Connecting to %s\n", addr);
            if (!c->arg[OSC_QUIET] && !c->arg[OSC_BRIEF])
                printf ("CONNECTED(%08X)\n", c->fd);
            break;
        }
        err = errno;
        close (c->fd);
        c->fd = -1;
    }
    freeaddrinfo (list);
    if (c->fd < 0)
        fprintf (stderr, "connect:errno=%d\n", err ? err : errno);
    return c->fd;
}

static int
osc_run (struct osc_client *c, char *host, const char *port)
{
    char **a = c->arg;
    const char *sni = a[OSC_SERVERNAME], *alpn[256] = { NULL };
    unsigned char ip[16];
    int suites[128] = { 0 };
    /* A name without a dot inside, or of digits, is not sent, as in OpenSSL. */
    const char *dot = host ? strrchr (host, '.') : NULL;
    if (!sni && !a[OSC_NOSERVERNAME] && (!host || (dot && dot[1] && host[strspn (host, "0123456789.")] && !ov_ip (host, ip))))
        sni = host ? host : "localhost";
    if (psa_crypto_init () != PSA_SUCCESS ||
        mbedtls_ssl_config_defaults (&c->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT))
        goto setup_error;
    if (a[OSC_TLS1_2] || a[OSC_NO_TLS1_3])
        mbedtls_ssl_conf_max_tls_version (&c->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    if (a[OSC_TLS1_3])
        mbedtls_ssl_conf_min_tls_version (&c->conf, MBEDTLS_SSL_VERSION_TLS1_3);
    {
        int n = osc_offer (suites, 1, a[OSC_CIPHERSUITES]);
        if (n < 0 || osc_offer (suites + n, 0, a[OSC_CIPHER]) < 0)
            goto setup_error;
        mbedtls_ssl_conf_ciphersuites (&c->conf, suites);
    }
    if (a[OSC_ALPN]) {
        char *list = a[OSC_ALPN];
        for (int i = 0; list; i++) {
            char *item = strsep (&list, ",");
            if (i == 255 || !*item || strlen (item) > 255)
                goto setup_error;
            alpn[i] = item;
        }
        if (mbedtls_ssl_conf_alpn_protocols (&c->conf, alpn))
            goto setup_error;
    }
    if (a[OSC_CAPATH]) {
        struct stat st;
        if (stat (a[OSC_CAPATH], &st) || !S_ISDIR (st.st_mode)) {
            fprintf (stderr, "s_client: Not a directory: %s\n", a[OSC_CAPATH]);
            return os_usage ();
        }
    }
    if (ov_store_open (&c->store, a[OSC_CAFILE], a[OSC_CAPATH], NULL))
        return 1;
    if (a[OSC_CERT] || a[OSC_KEY]) {
        const char *key = a[OSC_KEY] ? a[OSC_KEY] : a[OSC_CERT];
        /* Import traditional DER so mbedTLS derives the public half for
           the pair check even for RSA keys supplied as PKCS#8. */
        struct ok_key k;
        struct ok_buf der = { 0 };
        int bad = ok_load (&k, key, OF_ANY, 0, "", "client");
        if (!bad && (k.type == OK_RSA || k.type == OK_EC))
            ok_put_old_private (&der, &k, 1);
        ok_key_free (&k);
        bad = !der.n || mbedtls_pk_parse_key (&c->key, der.p, der.n, NULL, 0);
        ok_free (&der);
        if (bad || !a[OSC_CERT] || mbedtls_x509_crt_parse_file (&c->cert, a[OSC_CERT]) ||
            mbedtls_pk_check_pair (&c->cert.pk, &c->key) ||
            mbedtls_ssl_conf_own_cert (&c->conf, &c->cert, &c->key)) {
            fputs ("s_client: Cannot load matching client certificate and key\n", stderr);
            return 1;
        }
    }
    /* Use the same trust store and checks as verify. Step through Certificate
       before allowing the handshake to send a client identity. */
    mbedtls_ssl_conf_authmode (&c->conf, MBEDTLS_SSL_VERIFY_NONE);
    if (mbedtls_ssl_setup (&c->ssl, &c->conf) || mbedtls_ssl_set_hostname (&c->ssl, sni))
        goto setup_error;
    if (osc_connect (c, host, port) < 0)
        return 1;
    if (a[OSC_STARTTLS] && osc_upgrade (c, a[OSC_STARTTLS])) {
        fputs ("s_client: STARTTLS failed\n", stderr);
        return 1;
    }
    c->sent = c->received = 0;
    mbedtls_ssl_set_bio (&c->ssl, c, osc_send, osc_recv, NULL);
    while (!mbedtls_ssl_is_handshake_over (&c->ssl)) {
        int rc = mbedtls_ssl_handshake_step (&c->ssl);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE)
            continue;
        if (rc) {
            fprintf (stderr, "s_client: TLS handshake failed (-0x%04x)\n", -rc);
            return 1;
        }
        mbedtls_ssl_session *s = c->ssl.session_negotiate;
        if (!c->peer.n && s && s->peer_cert) {
            if (!sni)
                fputs ("Can't use SSL_get_servername\n", stderr);
            if (osc_verify (c, s->peer_cert)) {
                if (c->error)
                    osc_summary (c, 1);
                fputs ("s_client: certificate verify failed\n", stderr);
                return 1;
            }
        }
    }
    if (!c->peer.n || !mbedtls_ssl_get_peer_cert (&c->ssl)) {
        fputs ("s_client: No peer certificate\n", stderr);
        return 1;
    }
    osc_summary (c, 0);
    int status = osc_transfer (c);
    mbedtls_ssl_close_notify (&c->ssl);
    return status;

setup_error:
    fputs ("s_client: Cannot configure TLS\n", stderr);
    return 1;
}

static int
os_s_client (void)
{
    struct osc_client c = { .fd = -1, .depth = OV_MOST };
    char **a = c.arg;
    int opt;
    os_out = stdout;
    while ((opt = os_next (osc_options, 0)) != OS_END) {
        if (opt == OS_HELP)
            return os_help (osc_options, "[host:port]", "Connect to a TLS server and inspect its certificates.");
        if (opt == OS_WRONG)
            return 1;
        if (os_opt.arg && !*os_opt.arg && opt != OSC_CONNECT && opt != OSC_HOST) {
            fprintf (stderr, "s_client: Empty option value\n");
            return os_usage ();
        }
        if (opt == OSC_VERIFY)
            c.depth = os_opt.number > OV_MOST ? OV_MOST : os_opt.number;
        if (opt == OSC_QUIET || opt == OSC_IGN_EOF || opt == OSC_NO_IGN_EOF)
            c.ignore = opt != OSC_NO_IGN_EOF;
        a[opt] = os_opt.arg ? os_opt.arg : "";
    }
    if (os_opt.argc - os_opt.at > 1)
        return os_no_extra ();
    const char *conflict = NULL;
    if (a[OSC_4] && a[OSC_6])
        conflict = "Can't use both -4 and -6";
    if (a[OSC_SERVERNAME] && a[OSC_NOSERVERNAME])
        conflict = "Can't use -servername and -noservername together";
    if (a[OSC_CONNECT] && os_opt.at < os_opt.argc)
        conflict = "cannot provide both -connect option and target parameter";
    if (conflict) {
        fprintf (stderr, "s_client: %s\n", conflict);
        return os_usage ();
    }
    if (a[OSC_TLS1_2] && a[OSC_TLS1_3]) {
        fputs ("Cannot supply multiple protocol flags\n", stderr);
        return 1;
    }
    if ((a[OSC_TLS1_2] || a[OSC_TLS1_3]) && a[OSC_NO_TLS1_3]) {
        fputs ("Cannot supply both a protocol flag and '-no_<prot>'\n", stderr);
        return 1;
    }
    const char *proto = a[OSC_STARTTLS];
    if (proto && strcmp (proto, "smtp") && strcmp (proto, "imap") && strcmp (proto, "pop3") && strcmp (proto, "ftp")) {
        fprintf (stderr, "s_client: Unsupported STARTTLS protocol: %s\n", proto);
        return 1;
    }
    if (a[OSC_VERIFY] && !a[OSC_BRIEF])
        fprintf (stderr, "verify depth is %s\n", a[OSC_VERIFY]);
    char *host = a[OSC_CONNECT] ? a[OSC_CONNECT] : os_opt.at < os_opt.argc ? os_opt.argv[os_opt.at] : NULL;
    char *port = a[OSC_PORT] && *a[OSC_PORT] ? a[OSC_PORT] : "4433", *end;
    if (!host)
        host = a[OSC_HOST];             /* as it is, also with colons */
    else if (*host == '[') {
        end = strchr (++host, ']');
        if (!end || (end[1] && end[1] != ':'))
            goto malformed;
        if (end[1] && end[2])
            port = end + 2;
        *end = 0;
    } else if ((end = strchr (host, ':'))) {
        *end = 0;
        if (end[1])
            port = end + 1;
    }
    if (!host || !*host)
        host = a[OSC_HOST] && *a[OSC_HOST] ? a[OSC_HOST] : NULL;    /* this computer, without asking for its address */
    if (strchr (port, ':'))
        goto malformed;
    mbedtls_ssl_init (&c.ssl);
    mbedtls_ssl_config_init (&c.conf);
    mbedtls_x509_crt_init (&c.cert);
    mbedtls_pk_init (&c.key);
    int rc = osc_run (&c, host, port);
    if (c.fd >= 0)
        close (c.fd);
    mbedtls_ssl_free (&c.ssl);
    mbedtls_ssl_config_free (&c.conf);
    mbedtls_x509_crt_free (&c.cert);
    mbedtls_pk_free (&c.key);
    ox_list_free (&c.peer);
    ov_store_free (&c.store);
    return rc;

malformed:
    fputs ("s_client: -connect argument or target parameter malformed or ambiguous\n", stderr);
    return 1;
}
