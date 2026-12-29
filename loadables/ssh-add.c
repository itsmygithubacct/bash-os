/* SPDX-License-Identifier: MIT AND SSH-OpenSSH AND BSD-2-Clause */
/* Destination parsing and key constraints adapted from OpenSSH 10.0p1
   ssh-add.c and authfd.c, changed for Bash OS. */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Adds an identity to the authentication server, or removes an identity.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 *
 * SSH2 implementation,
 * Copyright (c) 2000, 2001 Markus Friedl.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Functions for connecting the local authentication agent.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 *
 * SSH2 implementation,
 * Copyright (c) 2000 Markus Friedl.  All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* ssh-add - give private keys to an ssh-agent, list and remove them.
 *
 * Takes the options of the ssh-add of OpenSSH 10.0. Written for bash-os from
 * the manual, the published description of the protocol
 * (draft-ietf-sshm-ssh-agent) and what the command was seen to do.
 *
 * The build and config/build-packages.py write the table entry, whose name
 * in C would need a hyphen.
 */
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS 1
#endif
#ifndef MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#define MBEDTLS_DECLARE_PRIVATE_IDENTIFIERS
#endif
#include <config.h>

#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>

#include "loadables.h"
#include "run-apart.h"
#include "ssh-private.h"
#include "ssh-agent-messages.h"
#include "ssh-time.h"

static struct {
    int fd, quiet, confirm, certs, plain, hash;
    long life;
    unsigned maxsign;
    struct sp_bytes destinations;
    char *secret;                       /* the last passphrase that was right */
} ad;

static void __attribute__ ((format (printf, 1, 2)))
ad_say (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputs ("\r\n", stderr);
    fflush (stderr);
}

/* The same for lines that end as usual. */
static void __attribute__ ((format (printf, 1, 2)))
ad_tell (const char *format, ...)
{
    va_list args;
    fflush (stdout);
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fflush (stderr);
}

static void __attribute__ ((noreturn))
ad_usage (void)
{
    ad_tell ("usage: ssh-add [-CcDdKkLlqvXx] [-E fingerprint_hash] [-H hostkey_file]\n"
             "               [-h destination_constraint] [-S provider] [-t life]\n"
             "               [file ...]\n"
             "       ssh-add -s pkcs11 [-Cv] [certificate ...]\n"
             "       ssh-add -e pkcs11\n"
             "       ssh-add -T pubkey ...\n");
    _exit (1);
}

/* Whether the agent does what REQUEST asks for. */
static int
ad_ask (struct sp_bytes *request)
{
    struct sp_bytes reply = { 0 };
    int good = kc_agent_ask (ad.fd, request, SA_SUCCESS, &reply);
    sp_drop (request);
    sp_drop (&reply);
    return good;
}

static const char *
ad_key_name (const struct sp_bytes *blob)
{
    char *type = sk_algorithm (blob->p, blob->n);
    const char *name = type ? sk_name (type) : "UNKNOWN";
    free (type);
    return name;
}

/* ---- adding ---- */

/* The private fields of a certificate's key are those that the certificate
   does not hold itself. */
static int
ad_put_certified (struct sp_bytes *request, const struct sp_key *key, const struct sp_bytes *cert)
{
    char *type = sk_algorithm (cert->p, cert->n), *inner = sk_algorithm (key->private.p, key->private.n);
    static const struct { const char *type; int fields[5]; } left[] = {
        { "ssh-rsa", { 3, 4, 5, 6 } }, { "ssh-ed25519", { 1, 2 } }, { "ecdsa-sha2-nistp256", { 3 } }, { "ecdsa-sha2-nistp384", { 3 } },
        { "ecdsa-sha2-nistp521", { 3 } }
    };
    int good = 0;
    for (size_t i = 0; type && inner && i < sizeof left / sizeof *left; i++) {
        if (strcmp (left[i].type, inner))
            continue;
        sp_put_text (request, type);
        sp_put_string (request, cert->p, cert->n);
        good = 1;
        for (const int *f = left[i].fields; *f; f++) {
            size_t n = 0;
            const unsigned char *p = sp_string (key->private.p, key->private.n, *f, &n);
            good &= p != NULL;
            sp_put_string (request, p, p ? n : 0);
        }
    }
    free (type);
    free (inner);
    return good;
}

/* Resolve the destination here. An agent receives the allowed keys, not
   instructions to look them up later in a possibly different file. */
static void
ad_host_keys (struct sp_bytes *hop, const char *host, const char *file)
{
    struct sp_bytes text = { 0 };
    if (sp_read_file (strcmp (file, "-") ? file : "./-", &text)) {
        sp_drop (&text);
        return;
    }
    for (char *next = (char *) text.p, *line; (line = strsep (&next, "\n"));) {
        struct sk_line record;
        unsigned char key[SK_BLOB];
        line += strspn (line, " \t");
        if (!sk_known_line (line, &record) ||
            (record.marker && (strncmp (line, "@cert-authority", 15) || !strchr (" \t", line[15]))) ||
            sk_match_hosts (host, record.hosts, record.hosts_n) != 1)
            continue;
        size_t n = sk_parse_public (record.key, key, sizeof key, NULL);
        if (!n || sp_check_public (key, n) != SP_OK)
            continue;
        sp_put_string (hop, key, n);
        sp_put_number (hop, record.marker == 'c', 1);
        if (hop->n > 256 * 1024) {
            ad_say ("Too many host keys for destination \"%s\"", host);
            _exit (255);
        }
    }
    sp_drop (&text);
}

static void
ad_hop (struct sp_bytes *rule, const char *spec, const char **files, int count)
{
    struct sp_bytes hop = { 0 };
    const char *at = spec ? strrchr (spec, '@') : NULL;
    const char *host = at ? at + 1 : spec ? spec : "";
    if (spec && (!*spec || !strcmp (spec, "@"))) {
        ad_say ("Invalid key destination constraint \"%s\": does not specify user or host", spec);
        _exit (255);
    }
    sp_put_string (&hop, spec, at ? (size_t) (at - spec) : 0);
    sp_put_text (&hop, host);
    sp_put_text (&hop, "");
    if (*host) {
        size_t before = hop.n;
        for (int i = 0; i < count; i++) {
            const char *path = files[i];
            if (path[0] == '~' && path[1] == '/') {
                struct passwd *pw = getpwuid (getuid ());
                if (!pw)
                    continue;
                char *full = sk_fmt ("%s%s", pw->pw_dir, path + 1);
                ad_host_keys (&hop, host, full);
                free (full);
            } else
                ad_host_keys (&hop, host, path);
        }
        if (hop.n == before) {
            ad_say ("No host keys found for destination \"%s\"", host);
            _exit (255);
        }
    }
    sp_put_string (rule, hop.p, hop.n);
    sp_drop (&hop);
}

static void
ad_destination (const char *spec, const char **files, int count)
{
    struct sp_bytes rule = { 0 };
    const char *split = strchr (spec, '>');
    char *from = split ? sk_dup (spec, split - spec) : NULL;
    ad_hop (&rule, from, files, count);
    ad_hop (&rule, split ? split + 1 : spec, files, count);
    if (from && strchr (from, '@')) {
        ad_say ("Invalid key constraint %s: cannot specify user on 'from' host", from);
        _exit (255);
    }
    free (from);
    sp_put_text (&rule, "");
    sp_put_string (&ad.destinations, rule.p, rule.n);
    sp_drop (&rule);
    if (ad.destinations.n > 256 * 1024) {
        ad_say ("Too many destination constraints");
        _exit (255);
    }
}

/* Never retry without the constraints if an agent rejects the request. */
static void
ad_constraints (struct sp_bytes *request, int card)
{
    if (ad.life) {
        sp_put_number (request, SA_LIFETIME, 1);
        sp_put_number (request, ad.life, 4);
    }
    if (ad.confirm)
        sp_put_number (request, SA_CONFIRM, 1);
    if (!card && ad.maxsign) {
        sp_put_number (request, SA_MAXSIGN, 1);
        sp_put_number (request, ad.maxsign, 4);
    }
    if (ad.destinations.n) {
        sp_put_number (request, SA_EXTENSION, 1);
        sp_put_text (request, "restrict-destination-v00@openssh.com");
        sp_put_string (request, ad.destinations.p, ad.destinations.n);
    }
}

static int
ad_send_key (const struct sp_key *key, const struct sp_bytes *cert, const char *comment)
{
    struct sp_bytes request = { 0 };
    sp_put_number (&request, ad.life || ad.confirm || ad.maxsign || ad.destinations.n ? SA_ADD_LIMITED : SA_ADD, 1);
    if (!cert)
        sp_put (&request, key->private.p, key->private.n);
    else if (!ad_put_certified (&request, key, cert)) {
        sp_drop (&request);
        return 0;
    }
    sp_put_text (&request, comment);
    ad_constraints (&request, 0);
    return ad_ask (&request);
}

static void
ad_tell_limits (void)
{
    if (ad.life)
        ad_tell ("Lifetime set to %ld seconds\n", ad.life);
    if (ad.confirm)
        ad_tell ("The user must confirm each use of the key\n");
}

/* The first public key in a file. The comment, to be freed, may be empty. */
static int
ad_public_line (const char *text, struct sp_bytes *blob, char **comment)
{
    static unsigned char room[SK_BLOB];
    const char *rest = NULL;
    while (*text) {
        size_t line = strcspn (text, "\n");
        char *copy = sk_dup (text, line), *p = copy + strspn (copy, " \t");
        size_t n = *p && *p != '#' ? sk_parse_public (p, room, sizeof room, &rest) : 0;
        if (n) {
            rest = rest ? rest + strspn (rest, " \t") : "";
            size_t end = strcspn (rest, "\r");
            blob->n = 0;
            sp_put (blob, room, n);
            *comment = sk_dup (rest, end);
        }
        free (copy);
        if (n)
            return 1;
        text += line + (text[line] == '\n');
    }
    return 0;
}

static int
ad_read_public (const char *path, struct sp_bytes *blob, char **comment)
{
    struct sp_bytes text = { 0 };
    int bad = sp_read_file (path, &text), error = errno;
    int good = !bad && ad_public_line ((char *) text.p, blob, comment);
    sp_drop (&text);
    errno = bad ? error : good ? 0 : EINVAL;
    return good;
}

/* The same; a key without a comment gets the name of the file for it. */
static int
ad_read_named (const char *path, struct sp_bytes *blob, char **comment)
{
    if (!ad_read_public (path, blob, comment))
        return 0;
    if (!**comment) {
        free (*comment);
        *comment = sk_fmt ("%s", path);
    }
    return 1;
}

/* PATH may be the public key, the private key with it, or the name to which
   .pub is added. */
static int
ad_find_public (const char *path, struct sp_bytes *blob, char **comment)
{
    if (ad_read_named (path, blob, comment))
        return 1;
    char *beside = sk_fmt ("%s.pub", path);
    int error = errno, good = ad_read_named (beside, blob, comment);
    if (error != ENOENT)
        error = errno;
    free (beside);
    if (!good) {
        struct sp_bytes text = { 0 };
        struct sp_key key = { 0 };
        if (!sp_read_file (path, &text) && sp_read_container ((char *) text.p, NULL, &key, 1) == SP_OK) {
            sp_put (blob, key.public.p, key.public.n);
            *comment = sk_fmt ("%s", key.comment ? key.comment : path);
            good = 1;
        }
        sp_drop (&text);
        sp_key_drop (&key);
    }
    errno = error;
    return good;
}

/* Read a private key, asking for its passphrase when it has one. */
static int
ad_load (const char *name, const struct sp_bytes *text, struct sp_key *key)
{
    int error = sp_read_private ((char *) text->p, "", key);
    if (error == SP_PASSPHRASE && ad.secret) {
        sp_key_drop (key);
        error = sp_read_private ((char *) text->p, ad.secret, key);
    }
    for (int again = 0; error == SP_PASSPHRASE; again = 1) {
        char *question = sk_fmt ("%s%s%s: ", again ? "Bad passphrase, try again for " : "Enter passphrase for ", name,
                                 ad.confirm ? " (will confirm each use)" : "");
        char *secret = sk_ask (question, SK_STDIN);
        free (question);
        if (!secret || !*secret) {
            sk_forget (secret);
            return 0;
        }
        sp_key_drop (key);
        if ((error = sp_read_private ((char *) text->p, secret, key)) == SP_PASSPHRASE) {
            sk_forget (secret);
            continue;
        }
        sk_forget (ad.secret);
        ad.secret = secret;
    }
    if (error != SP_OK) {
        ad_say ("Error loading key \"%s\": %s", name, sp_error_text (error));
        return 0;
    }
    return 1;
}

static int
ad_add_file (const char *path)
{
    const char *name = strcmp (path, "-") ? path : "(stdin)";
    struct sp_bytes text = { 0 }, cert = { 0 };
    struct sp_key key = { 0 };
    struct stat st;
    int good = 0, error = sp_read_file (path, &text) ? errno : 0;
    if (error && error != EISDIR) {
        ad_tell ("%s: %s\n", path, strerror (error));
        sp_drop (&text);
        return 0;
    }
    /* A key that others can read is not used. */
    if (strcmp (path, "-") && !stat (path, &st) && st.st_uid == getuid () && st.st_mode & 077) {
        ad_say ("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        ad_say ("@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @");
        ad_say ("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        ad_say ("Permissions 0%3.3o for '%s' are too open.", (unsigned) st.st_mode & 0777, path);
        ad_say ("It is required that your private key files are NOT accessible by others.");
        ad_say ("This private key will be ignored.");
        sp_drop (&text);
        return 0;
    }
    if (error) {
        ad_say ("Error loading key \"%s\": %s", name, strerror (error));
        goto done;
    }
    if (!ad_load (name, &text, &key))
        goto done;
    if (!key.public.n && !sp_make_public (&key)) {
        ad_say ("Error loading key \"%s\": %s", name, sp_error_text (SP_FORMAT));
        goto done;
    }
    const char *comment = key.comment && *key.comment ? key.comment : name;
    if (ad.certs)
        /* As OpenSSH says it when plain keys are left out. */
        ad_tell ("Could not add identity \"%s\": success\n", name);
    else if (ad_send_key (&key, NULL, comment)) {
        good = 1;
        if (!ad.quiet) {
            ad_tell ("Identity added: %s (%s)\n", name, comment);
            ad_tell_limits ();
        }
    } else
        ad_tell ("Could not add identity \"%s\": agent refused operation\n", name);
    if (ad.plain || !strcmp (path, "-"))
        goto done;
    char *beside = sk_fmt ("%s-cert.pub", path), *unused = NULL;
    if (ad_read_public (beside, &cert, &unused)) {
        struct sp_bytes plain = { 0 };
        size_t id_n = 0;
        char *type = sk_algorithm (cert.p, cert.n);
        int is_cert = type && sk_is_cert (type);
        sp_plain (cert.p, cert.n, &plain);
        if (is_cert && sp_check_public (cert.p, cert.n) == SP_OK) {
            if (plain.n != key.public.n || memcmp (plain.p, key.public.p, plain.n)) {
                ad_say ("Certificate %s does not match private key %s", beside, name);
            } else if (ad_send_key (&key, &cert, comment)) {
                /* The name of the certificate is after its serial number and kind. */
                size_t at = 0;
                int before = !strncmp (type, "ssh-ed25519", 11) ? 3 : 4;
                for (int i = 0; i < before; i++)
                    if (!sk_field (cert.p, cert.n, &at, &id_n))
                        break;
                at += 12;
                const unsigned char *id = sk_field (cert.p, cert.n, &at, &id_n);
                if (!ad.quiet) {
                    ad_tell ("Certificate added: %s (%.*s)\n", beside, id ? (int) id_n : 0, id ? (const char *) id : "");
                    ad_tell_limits ();
                }
            } else {
                ad_say ("Certificate %s (%s) add failed: agent refused operation", beside, comment);
                good = 0;
            }
        }
        free (type);
        sp_drop (&plain);
    }
    free (unused);
    free (beside);
done:
    sp_drop (&text);
    sp_drop (&cert);
    sp_key_drop (&key);
    return good;
}

/* ---- removing ---- */

static int
ad_remove (const struct sp_bytes *blob, const char *name, const char *comment)
{
    struct sp_bytes request = { 0 };
    sp_put_number (&request, SA_REMOVE, 1);
    sp_put_string (&request, blob->p, blob->n);
    if (!ad_ask (&request)) {
        ad_tell ("Could not remove identity \"%s\": agent refused operation\n", name);
        return 0;
    }
    if (!ad.quiet)
        ad_tell ("Identity removed: %s %s (%s)\n", name, ad_key_name (blob), comment);
    return 1;
}

static int
ad_remove_stdin (void)
{
    struct sp_bytes text = { 0 }, blob = { 0 };
    int good = 0;
    sp_read_file ("-", &text);
    int number = 0;
    for (char *p = (char *) text.p; p && *p;) {
        size_t n = strcspn (p, "\n");
        char *line = sk_dup (p, n), *comment = NULL;
        p += n + (p[n] == '\n');
        number++;
        if (line[strspn (line, " \t\r")] && line[strspn (line, " \t")] != '#') {
            if (!ad_public_line (line, &blob, &comment))
                ad_say ("(stdin):%d: invalid key", number);
            else
                good |= ad_remove (&blob, "(stdin)", comment);
        }
        free (comment);
        free (line);
    }
    sp_drop (&text);
    sp_drop (&blob);
    return good;
}

static int
ad_remove_file (const char *path)
{
    struct sp_bytes blob = { 0 };
    char *comment = NULL;
    int good = 0;
    if (!strcmp (path, "-"))
        return ad_remove_stdin ();
    if (!ad_find_public (path, &blob, &comment)) {
        printf ("Bad key file %s: %s\n", path, errno == EINVAL ? "invalid format" : strerror (errno));
        fflush (stdout);
        return 0;
    }
    if (!ad.certs)
        good = ad_remove (&blob, path, comment);
    if (!ad.plain) {
        char *beside = sk_fmt ("%s-cert.pub", path), *unused = NULL;
        struct sp_bytes cert = { 0 };
        if (ad_read_public (beside, &cert, &unused)) {
            char *type = sk_algorithm (cert.p, cert.n);
            if (type && sk_is_cert (type))
                good |= ad_remove (&cert, beside, unused && *unused ? unused : comment);
            free (type);
        }
        sp_drop (&cert);
        free (unused);
        free (beside);
    }
    free (comment);
    sp_drop (&blob);
    return good;
}

/* ---- the other actions ---- */

static int
ad_list (int whole)
{
    struct sp_bytes request = { 0 }, reply = { 0 };
    sp_put_number (&request, SA_LIST, 1);
    int good = kc_agent_ask (ad.fd, &request, SA_KEYS, &reply) && reply.n >= 5;
    unsigned count = good ? sp_number (reply.p + 1, 4) : 0;
    size_t at = 5, n, comment_n;
    const unsigned char *p, *comment;
    sp_drop (&request);
    if (!good) {
        ad_tell ("error fetching identities: agent refused operation\n");
        sp_drop (&reply);
        return 1;
    }
    if (!count)
        printf ("The agent has no identities.\n");
    for (; count && (p = sk_field (reply.p, reply.n, &at, &n)) && (comment = sk_field (reply.p, reply.n, &at, &comment_n)); count--) {
        char *type = sk_algorithm (p, n);
        if (!type)
            continue;
        if (whole) {
            char *code = sk_encode (p, n);
            printf ("%s %s%s%.*s\n", type, code, comment_n ? " " : "", (int) comment_n, comment);
            free (code);
        } else {
            struct sp_bytes plain = { 0 };
            sp_plain (p, n, &plain);
            char *print = sk_fingerprint (plain.p, plain.n, ad.hash);
            printf ("%d %s %.*s (%s)\n", sk_bits (plain.p, plain.n), print, (int) comment_n, comment, sk_name (type));
            free (print);
            sp_drop (&plain);
        }
        free (type);
    }
    int none = reply.n >= 5 && !sp_number (reply.p + 1, 4);
    sp_drop (&reply);
    return none;
}

/* Let the agent sign something and look whether it did so. */
static int
ad_test (const char *path)
{
    struct sp_bytes blob = { 0 }, request = { 0 }, reply = { 0 };
    char *comment = NULL;
    unsigned char data[1024];
    int status = 1;
    if (!ad_find_public (path, &blob, &comment)) {
        ad_say ("Couldn't read public key %s: %s", path, errno == EINVAL ? "invalid format" : strerror (errno));
        return 1;
    }
    sk_random (data, sizeof data);
    sp_put_number (&request, SA_SIGN, 1);
    sp_put_string (&request, blob.p, blob.n);
    sp_put_string (&request, data, sizeof data);
    sp_put_number (&request, strncmp (ad_key_name (&blob), "RSA", 3) ? 0 : SA_SHA256, 4);
    size_t at = 1, n = 0;
    const unsigned char *made = kc_agent_ask (ad.fd, &request, SA_SIGNATURE, &reply) ? sk_field (reply.p, reply.n, &at, &n) : NULL;
    if (!made)
        ad_say ("Agent signature failed for %s: agent refused operation", path);
    else if (!sp_verify (&blob, made, n, data, sizeof data))
        ad_say ("Signature verification failed for %s: incorrect signature", path);
    else
        status = 0;
    free (comment);
    sp_drop (&blob);
    sp_drop (&request);
    sp_drop (&reply);
    return status;
}

static int
ad_lock (int lock)
{
    char *secret = sk_ask ("Enter lock password: ", SK_STDIN), *again = NULL;
    int good = 0, differs = 0;
    if (lock) {
        again = sk_ask ("Again: ", SK_STDIN);
        if ((differs = strcmp (secret ? secret : "", again ? again : "") != 0))
            ad_tell ("Passwords do not match.\n");
    }
    if (!differs) {
        struct sp_bytes request = { 0 };
        sp_put_number (&request, lock ? SA_LOCK : SA_UNLOCK, 1);
        sp_put_text (&request, secret ? secret : "");
        good = ad_ask (&request);
        if (good)
            ad_tell ("Agent %slocked.\n", lock ? "" : "un");
        else
            ad_tell ("Failed to %slock agent: agent refused operation\n", lock ? "" : "un");
    }
    sk_forget (secret);
    sk_forget (again);
    return !good;
}

static int
ad_card (const char *library, int add)
{
    char *pin = add ? sk_ask ("Enter passphrase for PKCS#11: ", SK_STDIN) : NULL;
    struct sp_bytes request = { 0 };
    int limited = add && (ad.life || ad.confirm || ad.destinations.n);
    sp_put_number (&request, limited ? SA_ADD_CARD_LIMITED : add ? SA_ADD_CARD : SA_REMOVE_CARD, 1);
    sp_put_text (&request, library);
    sp_put_text (&request, pin ? pin : "");
    if (limited)
        ad_constraints (&request, 1);
    sk_forget (pin);
    if (ad_ask (&request)) {
        ad_tell ("Card %s: %s\n", add ? "added" : "removed", library);
        return 0;
    }
    ad_tell ("Could not %s card \"%s\": agent refused operation\n", add ? "add" : "remove", library);
    return 1;
}

/* ---- options ---- */

static void
ad_connect (void)
{
    const char *path = getenv ("SSH_AUTH_SOCK");
    if (!path || !*path) {
        ad_tell ("Could not open a connection to your authentication agent.\n");
        _exit (2);
    }
    if ((ad.fd = kc_agent_open ()) < 0) {
        ad_tell ("Error connecting to agent: %s\n", strlen (path) >= sizeof ((struct sockaddr_un *) 0)->sun_path
                                                        ? strerror (ENOENT) : strerror (errno));
        _exit (2);
    }
}

static void
ad_main (int argc, char **argv)
{
    static const char *const usual[] = { "id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk" };
    int list = 0, lock = 0, remove = 0, all = 0, test = 0, resident = 0, at = 1, bad = 0;
    const char *card = NULL;
    int card_add = 0, nfiles = 0, nrules = 0;
    const char *defaults[] = { "~/.ssh/known_hosts", "~/.ssh/known_hosts2", "/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2" };
    const char **files = xmalloc (argc * sizeof *files), **rules = xmalloc (argc * sizeof *rules);
    memset (&ad, 0, sizeof ad);
    ad_connect ();
    ssh_init ();
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        const char *p = argv[at];
        if (!strcmp (p, "--")) {
            at++;
            break;
        }
        while (*++p) {
            const char *arg = NULL;
            if (!strchr ("vkKlLCcdDTxXqEeHhMmSst", *p)) {
                ad_say ("unknown option -- %c", *p);
                ad_usage ();
            }
            if (strchr ("EeHhMmSst", *p)) {
                arg = p[1] ? p + 1 : at + 1 < argc ? argv[++at] : NULL;
                if (!arg) {
                    ad_say ("option requires an argument -- %c", *p);
                    ad_usage ();
                }
            }
            switch (*p) {
            case 'E':
                ad.hash = -1;
                for (int i = 0; i < SK_HASHES; i++)
                    if (!strcasecmp (arg, sk_hashes[i]))
                        ad.hash = i;
                if (ad.hash < 0) {
                    ad_say ("Invalid hash algorithm \"%s\"", arg);
                    _exit (255);
                }
                break;
            case 'k': ad.plain = 1; break;
            case 'C': ad.certs = 1; break;
            case 'K': resident = 1; break;
            case 'l':
            case 'L':
                if (list) {
                    ad_say ("-%c flag already specified", list);
                    _exit (255);
                }
                list = *p;
                break;
            case 'x':
            case 'X':
                if (lock) {
                    ad_say ("-%c flag already specified", lock);
                    _exit (255);
                }
                lock = *p;
                break;
            case 'c': ad.confirm = 1; break;
            case 'd': remove = 1; break;
            case 'D': all = 1; break;
            case 'T': test = 1; break;
            case 'q': ad.quiet = 1; break;
            case 's':
            case 'e':
                card = arg;
                card_add = *p == 's';
                break;
            case 'h': rules[nrules++] = arg; break;
            case 'H': files[nfiles++] = arg; break;
            case 'm':
            case 'M': {
                char *end;
                errno = 0;
                long long n = strtoll (arg, &end, 10);
                if (errno || *end || n < 1 || n > UINT_MAX)
                    ad_usage ();
                /* Only XMSS keys carry a remaining count for -m. */
                if (*p == 'M')
                    ad.maxsign = n;
                break;
            }
            case 't':
                if ((ad.life = st_time (arg)) < 0) {
                    ad_tell ("Invalid lifetime\n");
                    _exit (1);
                }
            }
            if (arg)
                break;
        }
    }
    argc -= at;
    argv += at;
    if (!!list + !!lock + all > 1) {
        ad_say ("Invalid combination of actions");
        _exit (255);
    }
    if (lock)
        _exit (ad_lock (lock == 'x'));
    if (list) {
        int status = ad_list (list == 'L');
        fflush (stdout);
        _exit (status);
    }
    if (all) {
        struct sp_bytes request = { 0 };
        sp_put_number (&request, SA_REMOVE_ALL, 1);
        if (!ad_ask (&request)) {
            ad_tell ("Failed to remove all identities.\n");
            _exit (1);
        }
        if (!ad.quiet)
            ad_tell ("All identities removed.\n");
        _exit (0);
    }
    for (int i = 0; i < nrules; i++)
        ad_destination (rules[i], nfiles ? files : defaults, nfiles ? nfiles : 4);
    free (files);
    free (rules);
    if (test) {
        if (argc < 1) {
            ad_say ("no keys to test");
            _exit (255);
        }
        for (int i = 0; i < argc; i++)
            bad |= ad_test (argv[i]);
        _exit (bad);
    }
    if (resident) {
        ad_tell ("Unable to load resident keys: device not found\n");
        _exit (1);
    }
    if (card)
        _exit (ad_card (card, card_add));
    if (argc) {
        for (int i = 0; i < argc; i++)
            bad |= !(remove ? ad_remove_file (argv[i]) : ad_add_file (argv[i]));
    } else {
        struct passwd *who = getpwuid (getuid ());
        int count = 0;
        if (!who) {
            ad_tell ("No user found with uid %u\n", (unsigned) getuid ());
            _exit (1);
        }
        for (size_t i = 0; i < sizeof usual / sizeof *usual; i++) {
            struct stat st;
            char *path = sk_fmt ("%s/.ssh/%s", who->pw_dir, usual[i]);
            if (!stat (path, &st))
                count += remove ? ad_remove_file (path) : ad_add_file (path);
            free (path);
        }
        bad = !count;
    }
    sk_forget (ad.secret);
    fflush (stdout);
    _exit (bad);
}

int
ssh_add_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ad_main);
}

char *ssh_add_doc[] = {
    "Give private keys to the ssh-agent, list and remove them.",
    "",
    "Without FILE the usual keys in ~/.ssh are added: id_rsa, id_ecdsa and",
    "id_ed25519. A certificate beside a key, in FILE-cert.pub, goes with it.",
    "SSH_AUTH_SOCK names the socket of the agent.",
    "",
    "  -C, -k      only certificates, or only plain keys",
    "  -c          the agent asks each time before it uses the key",
    "  -D          remove all keys",
    "  -d          remove the keys of the files; - reads public keys",
    "  -E HASH     the hash of fingerprints: sha256 or md5",
    "  -h DEST     restrict use to DEST or FROM>DEST with a supporting agent",
    "  -H FILE     look up destination keys in this known_hosts file",
    "  -L, -l      list the public keys, or their fingerprints",
    "  -q          say less",
    "  -s LIBRARY, -e LIBRARY",
    "              add or remove the keys of a PKCS #11 library, if the agent",
    "              can use one",
    "  -T FILE...  test whether the agent can sign with these public keys",
    "  -t TIME     how long the agent keeps the key",
    "  -x, -X      lock or unlock the agent with a password",
    "",
    "Exit Status:",
    "0, 1 when a request failed or a list is empty, or 2 without an agent.",
    (char *) NULL
};
