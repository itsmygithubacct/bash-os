/* SPDX-License-Identifier: MIT AND SSH-OpenSSH AND BSD-2-Clause */
/* Options, RFC 4716 input and host key installation adapted from OpenSSH 10.0p1
   ssh-keygen.c, changed for Bash OS. */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1994 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Identity and host key generation and maintenance.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 */
/* Certificate randomart titles adapted from OpenSSH 10.0p1 sshkey.c. */
/*
 * Copyright (c) 2000, 2001 Markus Friedl.  All rights reserved.
 * Copyright (c) 2008 Alexander von Gernler.  All rights reserved.
 * Copyright (c) 2010,2011 Damien Miller.  All rights reserved.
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
/* ssh-keygen.c - make keys for ssh and work with them.
 *
 * Takes the options of the ssh-keygen of OpenSSH 10.0 for new keys and host
 * keys, passphrases and comments, conversions, fingerprints, known_hosts,
 * certificates, revocation lists, and signatures of files. Written for
 * bash-os from the manual, the descriptions of the formats (PROTOCOL.key,
 * PROTOCOL.certkeys, PROTOCOL.krl, PROTOCOL.sshsig) and what the command was
 * seen to do. Large numbers and ciphers come from the bundled
 * mbed TLS, Ed25519 from Monocypher, signatures from libssh.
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

#include <arpa/inet.h>
#include <pwd.h>
#include <stdio_ext.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "run-apart.h"
#include "ssh-time.h"
#include "ssh-private.h"
#include "_mbedtls_rsa.h"

/* These are in the bundled libssh, whose headers for users leave them out. */

#define KG_ROUNDS 24
#define KG_FOREVER UINT64_MAX

struct kg_words { char **v; int n; };

static struct {
    const char *file, *comment, *old, *new, *host_find, *host_remove, *resource, *operation, *principals, *id, *ca,
        *type, *cipher, *moduli, *provider;
    unsigned bits;
    int rounds, hash, quiet, verbose, show, bubble, hashes, generic, make_hosts, to, from, print, passphrase, change,
        cert, host_cert, agent, revoke, check, update, resident, format, private_form, serial_add;
    uint64_t serial, valid_from, valid_to;
    struct kg_words options;
    struct passwd *who;
    char path[4096];
} kg;

/* ---- messages ---- */

static void __attribute__ ((format (printf, 1, 2)))
kg_say (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    char *text = NULL;
    if (vasprintf (&text, format, args) < 0)
        text = NULL;
    va_end (args);
    /* On a terminal the lines stay in order; elsewhere OpenSSH leaves what is
       for stdout for later. */
    if (isatty (1))
        fflush (stdout);
    fprintf (stderr, "%s\r\n", text ? text : "");
    fflush (stderr);
    free (text);
}

static void __attribute__ ((noreturn))
kg_exit (int status)
{
    if (fflush (stdout) || ferror (stdout))
        status = status ? status : 255;
    _exit (status);
}

/* An error ends the work at once, and what was not yet written stays so. */
static void __attribute__ ((noreturn))
kg_end (void)
{
    if (!isatty (1))
        __fpurge (stdout);
    kg_exit (255);
}

#define kg_fatal(...) (kg_say (__VA_ARGS__), kg_end ())

static void __attribute__ ((noreturn))
kg_usage (void)
{
    fflush (stdout);
    fputs ("usage: ssh-keygen [-q] [-a rounds] [-b bits] [-C comment] [-f output_keyfile]\n"
           "                  [-m format] [-N new_passphrase] [-O option]\n"
           "                  [-t dsa | ecdsa | ecdsa-sk | ed25519 | ed25519-sk | rsa]\n"
           "                  [-w provider] [-Z cipher]\n"
           "       ssh-keygen -p [-a rounds] [-f keyfile] [-m format] [-N new_passphrase]\n"
           "                   [-P old_passphrase] [-Z cipher]\n"
           "       ssh-keygen -i [-f input_keyfile] [-m key_format]\n"
           "       ssh-keygen -e [-f input_keyfile] [-m key_format]\n"
           "       ssh-keygen -y [-f input_keyfile]\n"
           "       ssh-keygen -c [-a rounds] [-C comment] [-f keyfile] [-P passphrase]\n"
           "       ssh-keygen -l [-v] [-E fingerprint_hash] [-f input_keyfile]\n"
           "       ssh-keygen -B [-f input_keyfile]\n"
           "       ssh-keygen -D pkcs11\n"
           "       ssh-keygen -F hostname [-lv] [-f known_hosts_file]\n"
           "       ssh-keygen -H [-f known_hosts_file]\n"
           "       ssh-keygen -K [-a rounds] [-w provider]\n"
           "       ssh-keygen -R hostname [-f known_hosts_file]\n"
           "       ssh-keygen -r hostname [-g] [-f input_keyfile]\n"
           "       ssh-keygen -M generate [-O option] output_file\n"
           "       ssh-keygen -M screen [-f input_file] [-O option] output_file\n", stderr);
    fputs ("       ssh-keygen -I certificate_identity -s ca_key [-hU] [-D pkcs11_provider]\n"
           "                  [-n principals] [-O option] [-V validity_interval]\n"
           "                  [-z serial_number] file ...\n"
           "       ssh-keygen -L [-f input_keyfile]\n"
           "       ssh-keygen -A [-a rounds] [-f prefix_path]\n"
           "       ssh-keygen -k -f krl_file [-u] [-s ca_public] [-z version_number]\n"
           "                  file ...\n"
           "       ssh-keygen -Q [-l] -f krl_file [file ...]\n"
           "       ssh-keygen -Y find-principals -s signature_file -f allowed_signers_file\n"
           "       ssh-keygen -Y match-principals -I signer_identity -f allowed_signers_file\n"
           "       ssh-keygen -Y check-novalidate -n namespace -s signature_file\n"
           "       ssh-keygen -Y sign -f key_file -n namespace file [-O option] ...\n"
           "       ssh-keygen -Y verify -f allowed_signers_file -I signer_identity\n"
           "                  -n namespace -s signature_file [-r krl_file] [-O option]\n", stderr);
    fflush (stderr);
    kg_exit (1);
}

/* ---- questions ---- */

/* A line of standard input, NULL at its end. */
static char *
kg_line (void)
{
    static char line[1024];
    size_t n = 0;
    char c;
    fflush (stdout);
    for (;;) {
        ssize_t got = read (0, &c, 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got <= 0 && !n)
            return NULL;
        if (got <= 0 || c == '\n')
            break;
        if (n < sizeof line - 1)
            line[n++] = c;
    }
    line[n] = '\0';
    return line;
}

/* The file to work on, which is asked for when no -f named one. */
static const char *
kg_file (const char *question)
{
    if (kg.file)
        return kg.file;
    printf ("%s (%s/.ssh/id_%s): ", question, kg.who->pw_dir, kg.type ? kg.type : "ed25519");
    char *line = kg_line ();
    if (!line)
        kg_exit (1);
    if (*line)
        snprintf (kg.path, sizeof kg.path, "%s", line);
    else
        snprintf (kg.path, sizeof kg.path, "%s/.ssh/id_%s", kg.who->pw_dir, kg.type ? kg.type : "ed25519");
    return kg.file = kg.path;
}

static int
kg_may_replace (const char *path)
{
    if (access (path, F_OK))
        return 1;
    printf ("%s already exists.\nOverwrite (y/n)? ", path);
    char *line = kg_line ();
    return line && (*line == 'y' || *line == 'Y');
}

static char *
kg_secret (const char *question)
{
    char *text = sk_ask (question, SK_STDIN);
    return text ? text : sk_fmt ("%s", "");
}

/* ---- keys in files ---- */

/* Only some modes assign a special meaning to a single dash. */
static int
kg_read_path (const char *path, struct sp_bytes *text)
{
    return sp_read_file (strcmp (path, "-") ? path : "./-", text);
}

static char *
kg_key_type (const struct sp_bytes *blob)
{
    char *type = sk_algorithm (blob->p, blob->n);
    return type ? type : sk_fmt ("%s", "unknown");
}

static int
kg_is_cert (const struct sp_bytes *blob)
{
    char *type = kg_key_type (blob);
    int is = sk_is_cert (type);
    free (type);
    return is;
}

/* The fingerprint of a key; for a certificate that of the key inside. */
static char *
kg_print (const struct sp_bytes *blob, int hash)
{
    struct sp_bytes plain = { 0 };
    sp_plain (blob->p, blob->n, &plain);
    char *text = sk_fingerprint (plain.p, plain.n, hash);
    sp_drop (&plain);
    return text;
}

static char *
kg_public_text (const struct sp_bytes *blob)
{
    char *type = kg_key_type (blob), *code = sk_encode (blob->p, blob->n), *text = sk_fmt ("%s %s", type, code);
    free (type);
    free (code);
    return text;
}

/* What was wrong with the last public key. */
static int kg_wrong;

/* A key at the start of TEXT, "type base64". REST is what follows it. */
static int
kg_parse_public (const char *text, struct sp_bytes *blob, const char **rest)
{
    static unsigned char some[SK_BLOB];
    size_t n = sk_parse_public (text, some, sizeof some, rest);
    kg_wrong = SP_FORMAT;
    if (!n) {
        if ((!kg.cert && !kg.revoke) || !strncmp (text, "ssh-rsa ", 8) || strchr (text, '\r'))
            return 0;
        /* A complete algorithm field can precede a truncated key. */
        size_t name = strcspn (text, " \t");
        const char *code = text + name;
        code += strspn (code, " \t");
        size_t len = sk_decode (code, strcspn (code, " \t\r\n"), some, sizeof some);
        if (len && name && name < 64 && len >= name + 4 && sp_number (some, 4) == name &&
            !memcmp (some + 4, text, name) && sp_check_public (some, len) == SP_INCOMPLETE)
            kg_wrong = SP_INCOMPLETE;
        return 0;
    }
    kg_wrong = sp_check_public (some, n);
    if (kg_wrong != SP_OK)
        return 0;
    blob->n = 0;
    sp_put (blob, some, n);
    return 1;
}

/* The first key in the lines of a file. The comment of a key without one is
   the name of the file. */
static int
kg_public_lines (const char *path, struct sp_bytes *blob, char **comment)
{
    struct sp_bytes text = { 0 };
    int found = 0;
    if (kg_read_path (path, &text)) {
        int saved = errno;
        sp_drop (&text);
        errno = saved;
        return 0;
    }
    for (char *line = (char *) text.p, *next; line && !found; line = next) {
        next = strchr (line, '\n');
        if (next)
            *next++ = '\0';
        const char *rest;
        line += strspn (line, " \t");
        if (*line == '#' || !kg_parse_public (line, blob, &rest))
            continue;
        found = 1;
        rest += strspn (rest, " \t");
        free (*comment);
        *comment = sk_dup (rest, strcspn (rest, "\r\n"));
        if (!**comment) {
            free (*comment);
            *comment = sk_fmt ("%s", path);
        }
    }
    sp_drop (&text);
    errno = 0;
    return found;
}

/* The public key that a file stands for: one in it, the public half of an
   OpenSSH private key, or the one in the file with .pub after its name. The
   comment may stay NULL. */
static int
kg_load_public (const char *path, struct sp_bytes *blob, char **comment)
{
    if (kg_public_lines (path, blob, comment))
        return 1;
    struct sp_bytes text = { 0 };
    struct sp_key key = { 0 };
    int found = !kg_read_path (path, &text) && sp_read_container ((char *) text.p, NULL, &key, 1) == SP_OK;
    char *beside = sk_fmt ("%s.pub", path);
    if (found) {
        blob->n = 0;
        sp_put (blob, key.public.p, key.public.n);
        struct sp_bytes other = { 0 };
        char *name = NULL;
        if (kg_public_lines (beside, &other, &name)) {
            free (*comment);
            *comment = name;
        }
        sp_drop (&other);
    } else {
        errno = 0;
        found = kg_public_lines (beside, blob, comment);
        if (!found && !errno)
            errno = EINVAL;
    }
    int saved = errno;
    free (beside);
    sp_drop (&text);
    sp_key_drop (&key);
    errno = saved;
    return found;
}

static const char *
kg_file_error (void)
{
    return errno == EINVAL ? "invalid format" : strerror (errno);
}

/* Read a private key. Other people must not be able to. */
static int
kg_load_private (const char *path, const char *passphrase, struct sp_key *key)
{
    struct sp_bytes text = { 0 };
    struct stat st;
    if (kg_read_path (path, &text) && errno != EISDIR) {
        sp_drop (&text);
        return SP_ERRNO;
    }
    if (!stat (path, &st) && st.st_uid == getuid () && st.st_mode & 077) {
        kg_say ("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        kg_say ("@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @");
        kg_say ("@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        kg_say ("Permissions 0%3.3o for '%s' are too open.", (unsigned) st.st_mode & 0777, path);
        kg_say ("It is required that your private key files are NOT accessible by others.");
        kg_say ("This private key will be ignored.");
        sp_drop (&text);
        return SP_MODE;
    }
    int error = sp_read_private ((char *) text.p, passphrase, key);
    sp_drop (&text);
    return error;
}

/* Read the private key in PATH, with a passphrase if it needs one. */
static void
kg_need_private (const char *path, struct sp_key *key)
{
    int error = kg_load_private (path, "", key);
    if (error == SP_PASSPHRASE) {
        char *question = sk_fmt ("Enter passphrase for \"%s\": ", path);
        char *secret = kg.old ? sk_fmt ("%s", kg.old) : kg.new ? sk_fmt ("%s", kg.new) : kg_secret (question);
        error = kg_load_private (path, secret, key);
        sk_forget (secret);
        free (question);
    }
    if (error)
        kg_fatal ("Load key \"%s\": %s", path, sp_error_text (error));
}

static void
kg_need_file (const char *path)
{
    if (access (path, F_OK))
        kg_fatal ("%s: %s", path, strerror (errno));
}

/* Write the private key; 0 and a message when that does not work. */
static int
kg_save_private (const struct sp_key *key, const char *path, const char *passphrase, const char *after)
{
    int error;
    char *text = sp_write_private (key, kg.private_form, passphrase, sp_find_cipher (kg.cipher ? kg.cipher : "aes256-ctr"),
                                   kg.rounds, &error);
    if (kg.cipher && !strcmp (kg.cipher, "none") && text && !error) {
        sk_forget (text);
        text = sp_write_private (key, kg.private_form, "", NULL, 0, &error);
    }
    if (text && sp_write_file (path, text, 0600))
        error = SP_ERRNO;
    if (error)
        kg_say ("Saving key \"%s\" failed: %s%s", path, sp_error_text (error), after);
    sk_forget (text);
    return !error;
}

static void
kg_save_public (const struct sp_bytes *blob, const char *comment, const char *path)
{
    char *key = kg_public_text (blob), *text = sk_fmt ("%s %s\n", key, comment ? comment : "");
    if (sp_write_file (path, text, 0644))
        kg_fatal ("Unable to save public key to %s: %s", path, strerror (errno));
    free (key);
    free (text);
}

/* ---- new keys ---- */

/* A new key of the type: rsa, ecdsa or ed25519. */
static int
kg_make (const char *type, int bits, struct sp_key *key)
{
    if (!strcmp (type, "ed25519")) {
        unsigned char seed[32], secret[64], public[32];
        if (!sk_random (seed, sizeof seed))
            return 0;
        crypto_ed25519_key_pair (secret, public, seed);
        sp_put_text (&key->private, "ssh-ed25519");
        sp_put_string (&key->private, public, 32);
        sp_put_string (&key->private, secret, 64);
        explicit_bzero (secret, sizeof secret);
        return sp_make_public (key);
    }
    struct sp_bytes *out = &key->private;
    int good = 0;
    if (!strcmp (type, "rsa")) {
        mbedtls_rsa_context rsa;
        mbedtls_mpi v[6];   /* n, e, d, iqmp, p and q, the order of the file */
        mbedtls_rsa_init (&rsa);
        for (int i = 0; i < 6; i++)
            mbedtls_mpi_init (&v[i]);
        good = !mbedtls_rsa_gen_key (&rsa, sp_random_mbedtls, NULL, bits, 65537) &&
               !mbedtls_mpi_copy (&v[0], &rsa.MBEDTLS_PRIVATE (N)) && !mbedtls_mpi_copy (&v[1], &rsa.MBEDTLS_PRIVATE (E)) &&
               !mbedtls_mpi_copy (&v[2], &rsa.MBEDTLS_PRIVATE (D)) && !mbedtls_mpi_copy (&v[4], &rsa.MBEDTLS_PRIVATE (P)) &&
               !mbedtls_mpi_copy (&v[5], &rsa.MBEDTLS_PRIVATE (Q)) && !mbedtls_mpi_inv_mod (&v[3], &v[5], &v[4]);
        sp_put_text (out, "ssh-rsa");
        for (int i = 0; i < 6; i++) {
            unsigned char number[2048];
            size_t n = mbedtls_mpi_size (&v[i]);
            good = good && n <= sizeof number && !mbedtls_mpi_write_binary (&v[i], number, n);
            if (good)
                sp_put_mpint (out, number, n);
            explicit_bzero (number, sizeof number);
            mbedtls_mpi_free (&v[i]);
        }
        mbedtls_rsa_free (&rsa);
    } else {
        const struct sp_curve *curve = &sp_curves[bits == 384 ? 1 : bits == 521 ? 2 : 0];
        mbedtls_ecp_group group;
        mbedtls_mpi d;
        unsigned char number[66], point[140];
        size_t n = 0;
        mbedtls_ecp_group_init (&group);
        mbedtls_mpi_init (&d);
        good = !mbedtls_ecp_group_load (&group, curve->id) && !mbedtls_ecp_gen_privkey (&group, &d, sp_random_mbedtls, NULL) &&
               !mbedtls_mpi_write_binary (&d, number, curve->size) &&
               (n = sp_make_point (curve, (struct sp_der) { number, curve->size }, point, sizeof point));
        if (good) {
            char *name = sk_fmt ("ecdsa-sha2-%s", curve->name);
            sp_put_text (out, name);
            sp_put_text (out, curve->name);
            sp_put_string (out, point, n);
            sp_put_mpint (out, number, curve->size);
            free (name);
        }
        explicit_bzero (number, sizeof number);
        mbedtls_mpi_free (&d);
        mbedtls_ecp_group_free (&group);
    }
    return good && sp_make_public (key);
}

/* Settle type and bits: the short name of the type. */
static const char *
kg_settle_type (const char *type, unsigned *bits)
{
    static const struct { const char *name, *is; int bits; } names[] = {
        { "ed25519", "ed25519", 256 }, { "ssh-ed25519", "ed25519", 256 }, { "rsa", "rsa", 0 }, { "ssh-rsa", "rsa", 0 },
        { "ecdsa", "ecdsa", 0 }, { "ecdsa-sha2-nistp256", "ecdsa", 256 }, { "ecdsa-sha2-nistp384", "ecdsa", 384 },
        { "ecdsa-sha2-nistp521", "ecdsa", 521 }, { "ed25519-sk", "ed25519-sk", 256 }, { "ecdsa-sk", "ecdsa-sk", 256 }, { NULL }
    };
    int i = 0;
    while (names[i].name && strcasecmp (names[i].name, type))
        i++;
    if (!names[i].name)
        kg_fatal ("unknown key type %s", type);
    type = names[i].is;
    if (names[i].bits)
        *bits = names[i].bits;
    if (!strcmp (type, "rsa")) {
        *bits = *bits ? *bits : 3072;
        if (*bits < 1024)
            kg_fatal ("Invalid RSA key length: minimum is 1024 bits");
        if (*bits > 16384)
            kg_fatal ("Invalid RSA key length: maximum is 16384 bits");
    } else if (!strcmp (type, "ecdsa")) {
        *bits = *bits ? *bits : 256;
        if (*bits != 256 && *bits != 384 && *bits != 521)
            kg_fatal ("Invalid ECDSA key length: valid lengths are 256, 384 or 521 bits");
    }
    return type;
}

static char *
kg_usual_comment (void)
{
    char host[256] = "";
    if (gethostname (host, sizeof host - 1))
        kg_fatal ("gethostname: %s", strerror (errno));
    return sk_fmt ("%s@%s", kg.who->pw_name, host);
}

static void
kg_security_key (int download)
{
    for (int i = 0; i < kg.options.n; i++) {
        const char *o = kg.options.v[i];
        if (!strncasecmp (o, "device=", 7))
            continue;
        if (download)
            kg_fatal ("Option \"%s\" is unsupported for FIDO authenticator download", o);
        if (!strncasecmp (o, "application=", 12)) {
            if (strncmp (o + 12, "ssh:", 4))
                kg_fatal ("FIDO application string must begin with \"ssh:\"");
        } else if (!strncasecmp (o, "challenge=", 10)) {
            struct sp_bytes challenge = { 0 };
            if (kg_read_path (o + 10, &challenge))
                kg_fatal ("Unable to load FIDO enrollment challenge \"%s\": %s", o + 10, strerror (errno));
            sp_drop (&challenge);
        } else if (strcasecmp (o, "no-touch-required") && strcasecmp (o, "verify-required") && strcasecmp (o, "resident") &&
                   strncasecmp (o, "user=", 5) && strncasecmp (o, "write-attestation=", 18))
            kg_fatal ("Option \"%s\" is unsupported for FIDO authenticator enrollment", o);
    }
    kg_fatal ("%s: security keys are not supported", download ? "Unable to load resident keys" : "Key enrollment failed");
}

static void
kg_new_key (void)
{
    unsigned bits = kg.bits;
    kg.type = kg_settle_type (kg.type ? kg.type : "ed25519", &bits);
    size_t n = strlen (kg.type);
    int hardware = n > 3 && !strcmp (kg.type + n - 3, "-sk");
    /* A failed enrollment never flushes the banner to a pipe. Bash may
       already have made stdout line-buffered, even after redirection. */
    if (!kg.quiet && (!hardware || isatty (1)))
        printf ("Generating public/private %s key pair.\n", kg.type);
    if (hardware)
        kg_security_key (0);
    struct sp_key key = { 0 };
    if (!kg_make (kg.type, bits, &key))
        kg_fatal ("sshkey_generate failed: error in libcrypto");
    const char *path = kg_file ("Enter file in which to save the key");
    /* The usual folder is made when it is not there. */
    char *folder = sk_fmt ("%s/.ssh", kg.who->pw_dir);
    size_t len = strlen (folder);
    if (!strncmp (path, folder, len) && path[len] == '/' && access (folder, F_OK)) {
        if (errno != ENOENT)
            kg_say ("Could not stat %s: %s", folder, strerror (errno));
        else if (mkdir (folder, 0700))
            kg_say ("Could not create directory '%s': %s", folder, strerror (errno));
        else if (!kg.quiet)
            printf ("Created directory '%s'.\n", folder);
    }
    free (folder);
    if (!kg_may_replace (path))
        kg_exit (1);
    char *secret = kg.new ? sk_fmt ("%s", kg.new) : NULL;
    while (!secret) {
        char *question = sk_fmt ("Enter passphrase for \"%s\" (empty for no passphrase): ", path);
        secret = kg_secret (question);
        char *again = kg_secret ("Enter same passphrase again: ");
        if (strcmp (secret, again)) {
            puts ("Passphrases do not match.  Try again.");
            fflush (stdout);
            sk_forget (secret);
            secret = NULL;
        }
        sk_forget (again);
        free (question);
    }
    key.comment = kg.comment ? sk_fmt ("%.1023s", kg.comment) : kg_usual_comment ();
    int saved = kg_save_private (&key, path, secret, "");
    sk_forget (secret);
    if (!saved)
        kg_exit (1);
    char *public = sk_fmt ("%s.pub", path);
    if (!kg.quiet)
        fflush (stdout);
    kg_save_public (&key.public, key.comment, public);
    if (!kg.quiet) {
        char *print = kg_print (&key.public, kg.hash), *art = sk_picture (key.public.p, key.public.n, kg.hash);
        printf ("Your identification has been saved in %s\nYour public key has been saved in %s\nThe key fingerprint is:\n"
                "%s %s\nThe key's randomart image is:\n%s\n", path, public, print, key.comment, art);
        free (print);
        free (art);
    }
    free (public);
    sp_key_drop (&key);
}

/* -A reserves the private file before doing the expensive work. Keep the
   descriptors until the writes finish, and remove only files we created. */
static int
kg_host_key (const char *path, const char *type)
{
    char *private = sk_fmt ("%s.XXXXXXXXXX", path), *beside = sk_fmt ("%s.pub", path);
    char *public = sk_fmt ("%s.XXXXXXXXXX", beside), *text = NULL, *line = NULL, *all = NULL;
    struct sp_key key = { 0 };
    int fd = mkstemp (private), made = fd >= 0, made_public = 0, ok = 0, error;
    unsigned bits = 0;

    if (!made) {
        kg_say ("Could not save your private key in %s: %s", private, strerror (errno));
        goto done;
    }
    kg_settle_type (type, &bits);
    if (!kg_make (type, bits, &key)) {
        kg_say ("sshkey_generate failed: error in libcrypto");
        goto done;
    }
    key.comment = kg_usual_comment ();
    text = sp_write_private (&key, kg.private_form, "", NULL, 0, &error);
    if (!text || sp_write_at (fd, text, strlen (text), -1)) {
        kg_say ("Saving key \"%s\" failed: %s", private, text ? strerror (errno) : sp_error_text (error));
        goto done;
    }
    if (close (fd)) {
        fd = -1;
        kg_say ("Saving key \"%s\" failed: %s", private, strerror (errno));
        goto done;
    }
    if ((fd = mkstemp (public)) < 0) {
        kg_say ("Could not save your public key in %s: %s", public, strerror (errno));
        goto done;
    }
    made_public = 1;
    line = kg_public_text (&key.public);
    all = sk_fmt ("%s %s\n", line, key.comment);
    if (fchmod (fd, 0644) || sp_write_at (fd, all, strlen (all), -1)) {
        kg_say ("Unable to save public key to %s: %s", beside, strerror (errno));
        goto done;
    }
    int failed = close (fd);
    fd = -1;
    if (failed || rename (public, beside)) {
        kg_say ("Unable to move %s into position: %s", beside, strerror (errno));
        goto done;
    }
    made_public = 0;
    if (rename (private, path))
        kg_say ("Unable to move %s into position: %s", path, strerror (errno));
    else
        ok = 1;
done:
    if (fd >= 0)
        close (fd);
    if (made && !ok)
        unlink (private);
    if (made_public)
        unlink (public);
    sk_forget (text);
    free (line);
    free (all);
    free (private);
    free (public);
    free (beside);
    sp_key_drop (&key);
    return ok;
}

static void
kg_new_host_keys (void)
{
    static const char *const types[] = { "rsa", "ecdsa", "ed25519" }, *const names[] = { "RSA", "ECDSA", "ED25519" };
    const char *prefix = kg.file ? kg.file : "";
    int begun = 0;
    for (int i = 0; i < 3; i++) {
        char *path = sk_fmt ("%s/etc/ssh/ssh_host_%s_key", prefix, types[i]);
        struct stat st;
        int missing = stat (path, &st);
        if (missing && errno != ENOENT) {
            kg_say ("Could not stat %s: %s", path + strlen (prefix), strerror (errno));
            begun = 0;
        } else if (missing || !st.st_size) {
            if (!begun)
                printf ("ssh-keygen: generating new host keys: ");
            printf ("%s ", names[i]);
            fflush (stdout);
            begun = kg_host_key (path, types[i]);
        }
        free (path);
    }
    if (begun)
        putchar ('\n');
}

/* ---- passphrase and comment ---- */

static void
kg_change_passphrase (void)
{
    const char *path = kg_file ("Enter file in which the key is");
    struct sp_key key = { 0 };
    kg_need_file (path);
    int error = kg_load_private (path, "", &key);
    if (error == SP_PASSPHRASE) {
        char *old = kg.old ? sk_fmt ("%s", kg.old) : kg_secret ("Enter old passphrase: ");
        error = kg_load_private (path, old, &key);
        sk_forget (old);
    }
    if (error)
        kg_fatal ("Failed to load key %s: %s", path, sp_error_text (error));
    if (key.comment)
        printf ("Key has comment '%s'\n", key.comment);
    fflush (stdout);
    char *new = kg.new ? sk_fmt ("%s", kg.new) : NULL;
    if (!new) {
        new = kg_secret ("Enter new passphrase (empty for no passphrase): ");
        char *again = kg_secret ("Enter same passphrase again: ");
        int same = !strcmp (new, again);
        sk_forget (again);
        if (!same) {
            puts ("Pass phrases do not match.  Try again.");
            kg_exit (1);
        }
    }
    if (!kg_save_private (&key, path, new, "."))
        kg_exit (1);
    sk_forget (new);
    sp_key_drop (&key);
    puts ("Your identification has been saved with the new passphrase.");
}

static void
kg_change_comment (void)
{
    const char *path = kg_file ("Enter file in which the key is");
    struct sp_key key = { 0 };
    kg_need_file (path);
    char *secret = sk_fmt ("%s", "");
    int error = kg_load_private (path, "", &key);
    if (error == SP_PASSPHRASE) {
        sk_forget (secret);
        secret = kg.old ? sk_fmt ("%s", kg.old) : kg.new ? sk_fmt ("%s", kg.new) : kg_secret ("Enter passphrase: ");
        error = kg_load_private (path, secret, &key);
    }
    if (error)
        kg_fatal ("Cannot load private key \"%s\": %s", path, sp_error_text (error));
    if (key.comment)
        printf ("Old comment: %s\n", key.comment);
    else
        puts ("No existing comment");
    const char *new = kg.comment;
    if (!new) {
        printf ("New comment: ");
        new = kg_line ();
        if (!new)
            kg_exit (1);
    }
    if (key.comment && !strcmp (new, key.comment)) {
        puts ("No change to comment");
        kg_exit (0);
    }
    free (key.comment);
    key.comment = sk_fmt ("%s", new);
    if (!kg_save_private (&key, path, secret, ""))
        kg_exit (1);
    sk_forget (secret);
    char *public = sk_fmt ("%s.pub", path);
    kg_save_public (&key.public, key.comment, public);
    free (public);
    if (*new)
        printf ("Comment '%s' applied\n", new);
    else
        puts ("Comment removed");
    sp_key_drop (&key);
}

/* ---- fingerprints ---- */

/* The words of the BubbleBabble encoding. */
static char *
kg_bubble (const unsigned char *sum, size_t n)
{
    static const char vowels[] = "aeiouy", consonants[] = "bcdfghklmnprstvzx";
    char *text = malloc (n / 2 * 6 + 8), *p = text;
    unsigned seed = 1;
    if (!text)
        return NULL;
    *p++ = 'x';
    for (size_t i = 0; i <= n / 2; i++) {
        if (i < n / 2 || n % 2) {
            unsigned a = sum[2 * i];
            *p++ = vowels[((a >> 6 & 3) + seed) % 6];
            *p++ = consonants[a >> 2 & 15];
            *p++ = vowels[((a & 3) + seed / 6) % 6];
            if (i < n / 2) {
                unsigned b = sum[2 * i + 1];
                *p++ = consonants[b >> 4 & 15];
                *p++ = '-';
                *p++ = consonants[b & 15];
                seed = (seed * 5 + a * 7 + b) % 36;
            }
        } else {
            *p++ = vowels[seed % 6];
            *p++ = 'x';
            *p++ = vowels[seed / 6];
        }
    }
    *p++ = 'x';
    *p = '\0';
    return text;
}

static void
kg_show_print (const struct sp_bytes *blob, const char *comment)
{
    char *type = kg_key_type (blob), *print, *art = NULL;
    struct sp_bytes plain = { 0 };
    sp_plain (blob->p, blob->n, &plain);
    if (kg.bubble) {
        unsigned char sum[64];
        print = kg_bubble (sum, sk_digest (plain.p, plain.n, SK_SHA1, sum));
    } else
        print = sk_fingerprint (plain.p, plain.n, kg.hash);
    printf ("%d %s %s (%s)\n", sk_bits (blob->p, blob->n), print, comment ? comment : "no comment", sk_name (type));
    if (kg.verbose) {
        art = sk_picture (plain.p, plain.n, kg.bubble ? SK_SHA256 : kg.hash);
        /* A certificate has its own label over the underlying key's walk. */
        if (sk_is_cert (type)) {
            char label[32];
            int width = snprintf (label, sizeof label, "[%s %d]", sk_name (type), sk_bits (blob->p, blob->n));
            if (width > 17)
                width = snprintf (label, sizeof label, "[%s]", sk_name (type));
            if (width > 0 && width <= 17) {
                memset (art + 1, '-', 17);
                memcpy (art + 1 + (17 - width) / 2, label, width);
            }
        }
        puts (art);
    }
    sp_drop (&plain);
    free (type);
    free (print);
    free (art);
}

/* A private key: of an OpenSSH one the public half is there to see. */
static void
kg_print_private (const char *path, const char *text)
{
    struct sp_bytes blob = { 0 };
    struct sp_key key = { 0 };
    char *comment = NULL;
    int found = kg_load_public (path, &blob, &comment);
    if (!found || !comment) {
        if (sp_read_private (text, "", &key) == SP_OK) {
            blob.n = 0;
            sp_put (&blob, key.public.p, key.public.n);
            free (comment);
            comment = key.comment && *key.comment ? sk_fmt ("%s", key.comment) : NULL;
            found = 1;
        }
    }
    if (!found)
        kg_fatal ("%s is not a key file.", path);
    kg_show_print (&blob, comment);
    free (comment);
    sp_drop (&blob);
    sp_key_drop (&key);
}

static void
kg_fingerprints (void)
{
    const char *path = kg_file ("Enter file in which the key is");
    struct sp_bytes text = { 0 }, blob = { 0 };
    if (sp_read_file (path, &text) && errno != EISDIR)
        kg_fatal ("ssh-keygen: %s: %s", path, strerror (errno));
    const char *name = strcmp (path, "-") ? path : "(stdin)";
    int found = 0, number = 0;
    for (char *line = (char *) text.p, *next; line; line = next) {
        next = strchr (line, '\n');
        if (++number == 1 && strcmp (path, "-")) {
            char *mark = strstr (line, "PRIVATE KEY");
            if (mark && (!next || mark < next)) {
                kg_print_private (path, (char *) text.p);
                sp_drop (&text);
                return;
            }
        }
        if (next)
            *next++ = '\0';
        line[strcspn (line, "\r")] = '\0';
        char *p = line + strspn (line, " \t"), *before = NULL;
        const char *rest;
        if (!*p || *p == '#')
            continue;
        if (!kg_parse_public (p, &blob, &rest)) {
            /* One word may stand before the key: options, or host names. */
            char *q = p;
            int quoted = 0;
            for (; *q && (quoted || (*q != ' ' && *q != '\t')); q++) {
                if (*q == '\\' && q[1] == '"')
                    q++;
                else if (*q == '"')
                    quoted = !quoted;
            }
            if (!*q)
                continue;
            *q++ = '\0';
            before = p;
            if (!kg_parse_public (q + strspn (q, " \t"), &blob, &rest)) {
                if (kg.verbose)
                    kg_say ("debug1: %s:%d: not a public key", name, number);
                continue;
            }
        }
        rest += strspn (rest, " \t");
        kg_show_print (&blob, *rest && *rest != '#' ? rest : before);
        found = 1;
    }
    if (!found)
        kg_fatal ("%s is not a public key file.", name);
    sp_drop (&text);
    sp_drop (&blob);
}

/* ---- other forms of a key ---- */

static void
kg_print_public (void)
{
    const char *path = kg_file ("Enter file in which the key is");
    struct sp_key key = { 0 };
    kg_need_file (path);
    kg_need_private (path, &key);
    char *text = kg_public_text (&key.public);
    printf ("%s%s%s\n", text, key.comment && *key.comment ? " " : "", key.comment ? key.comment : "");
    free (text);
    sp_key_drop (&key);
}

enum { KG_RFC4716, KG_PKCS8, KG_PEM };

static void
kg_convert_to (void)
{
    const char *path = kg_file ("Enter file in which the key is");
    struct sp_key key = { 0 };
    char *comment = NULL;
    if (access (path, F_OK))
        kg_fatal ("ssh-keygen: %s: %s", path, strerror (errno));
    if (!kg_load_public (path, &key.public, &comment))
        kg_need_private (path, &key);
    free (comment);
    char *type = kg_key_type (&key.public);
    if (kg.format == KG_RFC4716) {
        char *who = kg_usual_comment (), *code = sp_wrapped (key.public.p, key.public.n, 70);
        char *label = sk_fmt ("%d-bit %s, converted by %s from OpenSSH", sk_bits (key.public.p, key.public.n), sk_name (type), who);
        printf ("---- BEGIN SSH2 PUBLIC KEY ----\nComment: \"%.60s\"\n%s---- END SSH2 PUBLIC KEY ----\n", label, code);
        free (label);
        free (who);
        free (code);
    } else {
        struct sp_bytes plain = { 0 };
        sp_plain (key.public.p, key.public.n, &plain);
        char *text = sp_write_public_pem (&plain, kg.format == KG_PEM ? SP_PEM : SP_PKCS8);
        sp_drop (&plain);
        if (!text)
            kg_fatal ("%s: unsupported key type %s", kg.format == KG_PEM ? "do_convert_to_pem" : "do_convert_to_pkcs8",
                      sk_name (type));
        fputs (text, stdout);
        free (text);
    }
    free (type);
    sp_key_drop (&key);
}

/* The base64 of RFC 4716: what is not a marker or a header line. */
static int
kg_read_rfc4716 (const struct sp_bytes *text, struct sp_bytes *blob)
{
    struct sp_bytes code = { 0 };
    int continued = 0;
    for (size_t at = 0; at < text->n;) {
        const unsigned char *line = text->p + at;
        size_t start = at;
        while (at < text->n && text->p[at] != '\r' && text->p[at] != '\n')
            at++;
        if (at - start > 1023 || (at - start == 1023 && at < text->n))
            kg_fatal ("input line too long.");
        if (at == text->n)
            break;
        size_t n = at - start;
        if (text->p[at++] == '\r' && at < text->n && text->p[at] == '\n')
            at++;
        if (n && line[n - 1] == '\\')
            continued++;
        /* A header needs both the colon and its following space. */
        n = strnlen ((const char *) line, n);
        if ((n >= 4 && !memcmp (line, "----", 4)) || memmem (line, n, ": ", 2)) {
            if (memmem (line, n, " END ", 5))
                break;
            continue;
        }
        if (continued) {
            continued--;
            continue;
        }
        for (size_t i = 0; i < n; i++) {
            if (isspace (line[i]))
                continue;
            if (code.n >= 4 * ((SK_BLOB + 2) / 3)) {
                sp_drop (&code);
                return 0;
            }
            sp_put (&code, line + i, 1);
        }
    }
    if (!code.n)
        kg_fatal ("do_convert_from_ssh2: parse key: invalid format");
    if (code.n % 4 == 3 && !memcmp (code.p + code.n - 3, "===", 3))
        code.n -= 3;
    int good = sp_unwrap ((char *) code.p, code.n, blob);
    if (good && code.n && code.p[code.n - 1] == '=') {
        /* Reject nonzero padding bits even when the library accepts them. */
        char *canonical = sk_encode (blob->p, blob->n);
        good = strlen (canonical) == code.n && !memcmp (canonical, code.p, code.n);
        free (canonical);
    }
    sp_drop (&code);
    return good;
}

static void
kg_convert_from (void)
{
    const char *path = kg_file ("Enter file in which the key is");
    struct sp_bytes text = { 0 }, blob = { 0 };
    if (kg_read_path (path, &text))
        kg_fatal ("ssh-keygen: %s: %s", path, strerror (errno));
    if (kg.format == KG_RFC4716) {
        if (!kg_read_rfc4716 (&text, &blob))
            kg_fatal ("do_convert_from_ssh2: base64 decode: invalid format");
        int error = sp_check_public (blob.p, blob.n);
        if (error)
            kg_fatal ("do_convert_from_ssh2: parse key: %s", sp_error_text (error == SP_INCOMPLETE || error == SP_LARGE ? SP_FORMAT : error));
    } else if (kg.format == KG_PKCS8) {
        if (!sp_read_public_pem ((char *) text.p, SP_PKCS8, &blob))
            kg_fatal ("do_convert_from_pkcs8: %s is not a recognised public key format", path);
    } else if (!sp_read_public_pem ((char *) text.p, SP_PEM, &blob))
        kg_fatal ("do_convert_from_pem: unrecognised raw private key format");
    char *key = kg_public_text (&blob);
    puts (key);
    free (key);
    sp_drop (&text);
    sp_drop (&blob);
}

/* -r: the SSHFP records of a host. */
static int
kg_record (const char *path, const char *host, int only)
{
    struct sp_bytes blob = { 0 }, plain = { 0 };
    char *comment = NULL;
    if (!kg_load_public (path, &blob, &comment)) {
        if (errno == ENOENT && access (path, F_OK))
            return 0;
        kg_fatal ("Failed to read v2 public key from \"%s\": %s", path, kg_file_error ());
    }
    if (only < 0 || kg_is_cert (&blob)) {
        kg_say ("export_dns_rr: unsupported algorithm and/or digest_type");
        free (comment);
        sp_drop (&blob);
        return 1;
    }
    sp_plain (blob.p, blob.n, &plain);
    char *type = kg_key_type (&plain);
    int number = !strcmp (type, "ssh-rsa") ? 1 : !strncmp (type, "ecdsa-", 6) ? 3 : !strcmp (type, "ssh-ed25519") ? 4 : 0;
    for (int kind = 1; number && kind <= 2; kind++) {
        unsigned char sum[64];
        size_t n = sk_digest (plain.p, plain.n, kind == 1 ? SK_SHA1 : SK_SHA256, sum);
        if (only && only != kind)
            continue;
        if (kg.generic)
            printf ("%s IN TYPE44 \\# %zu %02x %02x ", host, n + 2, number, kind);
        else
            printf ("%s IN SSHFP %d %d ", host, number, kind);
        for (size_t i = 0; i < n; i++)
            printf ("%02x", sum[i]);
        putchar ('\n');
    }
    free (type);
    free (comment);
    sp_drop (&blob);
    sp_drop (&plain);
    return 1;
}

static void
kg_records (void)
{
    int only = 0;
    for (int i = 0; i < kg.options.n; i++) {
        const char *o = kg.options.v[i];
        if (strncasecmp (o, "hashalg=", 8)) {
            kg_say ("Invalid option \"%s\"", o);
            return;
        }
        int h = 0;
        while (h < SK_HASHES && strcasecmp (o + 8, sk_hashes[h]))
            h++;
        if (h == SK_HASHES)
            kg_fatal ("Unsupported hash algorithm");
        only = h == SK_SHA1 ? 1 : h == SK_SHA256 ? 2 : -1;
    }
    if (kg.file) {
        kg_need_file (kg.file);
        kg_record (kg.file, kg.resource, only);
        return;
    }
    static const char *const usual[] = { "/etc/ssh/ssh_host_rsa_key", "/etc/ssh/ssh_host_ecdsa_key", "/etc/ssh/ssh_host_ed25519_key" };
    int found = 0;
    for (int i = 0; i < 3; i++) {
        char *path = sk_fmt ("%s.pub", usual[i]);
        found += !access (path, F_OK) && kg_record (path, kg.resource, only);
        free (path);
    }
    if (!found)
        kg_fatal ("no keys found.");
}

/* ---- known hosts ---- */

/* A record with an unknown marker must never be treated as an ordinary
   host key. An edit must also stop if a hashed name cannot be looked up. */
static int
kg_known_line (const char *line, struct sk_line *known, int lookup)
{
    if (*line == '@') {
        size_t n = strcspn (line, " \t");
        if (!((n == 8 && !memcmp (line, "@revoked", n)) ||
              (n == 15 && !memcmp (line, "@cert-authority", n))))
            return 0;
    }
    if (!sk_known_line (line, known))
        return 0;
    if (lookup && *known->hosts == '|') {
        unsigned char salt[24];
        const char *field = known->hosts;
        if (known->hosts_n < 32 || strncmp (field, "|1|", 3) || field[31] != '|' ||
            sk_decode (field + 3, 28, salt, sizeof salt) != 20)
            return 0;
    }
    return 1;
}

static void
kg_known_hosts (void)
{
    if (!kg.file) {
        snprintf (kg.path, sizeof kg.path, "%s/.ssh/known_hosts", kg.who->pw_dir);
        kg.file = kg.path;
    }
    const char *path = kg.file, *host = kg.host_remove ? kg.host_remove : kg.host_find;
    int remove = kg.host_remove != NULL, change = remove || (kg.hashes && !kg.host_find);
    struct stat st;
    struct sp_bytes text = { 0 }, out = { 0 }, blob = { 0 };
    if (stat (path, &st))
        kg_fatal ("Cannot stat %s: %s", path, strerror (errno));
    if (kg_read_path (path, &text))
        kg_fatal ("%s: %s", path, strerror (errno));
    if (change && memchr (text.p, 0, text.n))
        kg_fatal ("%s: invalid known_hosts file", path);
    int found = 0, bad = 0, open = 0, number = 0;
    for (char *line = (char *) text.p, *next; line && *line; line = next) {
        size_t n = strcspn (line, "\n");
        next = line[n] ? line + n + 1 : NULL;
        line[n] = '\0';
        number++;
        struct sk_line known;
        const char *rest = "", *p = line + strspn (line, " \t");
        if (!*p || *p == '#' || *p == '\r') {
            if (change)
                sp_put (&out, line, n), sp_put (&out, "\n", 1);
            continue;
        }
        int valid = kg_known_line (p, &known, host != NULL);
        int match = valid && host && sk_match_hosts (host, known.hosts, known.hosts_n) == 1;
        /* Lookups need only matching keys. Edits must validate the whole file. */
        if (!change && !match)
            continue;
        if (!valid || !kg_parse_public (known.key, &blob, &rest)) {
            if (change) {
                kg_say ("%s:%d: invalid line", path, number);
                sp_put (&out, line, n), sp_put (&out, "\n", 1);
                bad = 1;
            }
            continue;
        }
        int hashed = *known.hosts == '|';
        if (change && !remove) {
            int wild = memchr (known.hosts, '*', known.hosts_n) || memchr (known.hosts, '?', known.hosts_n) ||
                       memchr (known.hosts, '!', known.hosts_n);
            if (hashed || known.marker || wild) {
                if (!hashed && !known.marker && wild)
                    kg_say ("%s:%d: ignoring host name with wildcard: %.*s", path, number, (int) known.hosts_n, known.hosts);
                sp_put (&out, line, n), sp_put (&out, "\n", 1);
                continue;
            }
            /* Each name gets a line of its own, or they would show that
               they belong together. */
            size_t keylen = strlen (known.key);
            for (size_t at = 0; at < known.hosts_n;) {
                size_t len = 0;
                while (at + len < known.hosts_n && known.hosts[at + len] != ',')
                    len++;
                if (!len) {
                    kg_say ("%s:%d: invalid line", path, number);
                    bad = 1;
                    break;
                }
                char *name = sk_dup (known.hosts + at, len), *mark = sk_hash_host (name);
                if (*mark != '|')
                    kg_fatal ("Could not hash host name");
                /* A long alias list can expand far beyond the input limit. */
                if (out.n + strlen (mark) + keylen + 2 > 64 << 20)
                    kg_fatal ("%s: %s", path, strerror (EFBIG));
                sp_put (&out, mark, strlen (mark));
                sp_put (&out, " ", 1);
                sp_put (&out, known.key, keylen);
                sp_put (&out, "\n", 1);
                free (name);
                free (mark);
                at += len + 1;
            }
            open = 1;
            continue;
        }
        if (!match || (remove && known.marker)) {
            if (remove)
                sp_put (&out, line, n), sp_put (&out, "\n", 1);
            continue;
        }
        found = 1;
        if (!kg.quiet)
            printf (remove ? "# Host %s found: line %d\n" : "# Host %s found: line %d %s\n", host, number,
                    known.marker == 'c' ? "CA" : known.marker == 'r' ? "REVOKED" : "");
        if (remove)
            continue;
        rest += strspn (rest, " \t");
        if (kg.show) {
            char *type = kg_key_type (&blob), *print = kg_print (&blob, kg.hash);
            printf ("%s %s %s%s%s\n", host, sk_name (type), print, *rest ? " " : "", rest);
            if (kg.verbose) {
                char *art = sk_picture (blob.p, blob.n, kg.hash);
                puts (art);
                free (art);
            }
            free (type);
            free (print);
        } else if (kg.hashes && !hashed) {
            char *mark = sk_hash_host (host);
            if (*mark != '|')
                kg_fatal ("Could not hash host name");
            printf ("%s%s\n", mark, known.hosts + known.hosts_n);
            free (mark);
        } else
            puts (line);
    }
    if (!change)
        kg_exit (!found);
    if (bad) {
        kg_say ("%s is not a valid known_hosts file.", path);
        kg_say ("Not replacing existing known_hosts file because of errors");
        kg_exit (1);
    }
    if (remove && !found) {
        kg_say ("Host %s not found in %s", host, path);
        kg_exit (kg.host_find != NULL);
    }
    char *new = sk_fmt ("%s.XXXXXXXXXX", path), *old = sk_fmt ("%s.old", path);
    int fd = mkstemp (new);
    if (fd < 0)
        kg_fatal ("mkstemp: %s", strerror (errno));
    int saved = 0;
    if (sp_write_at (fd, (const char *) out.p, out.n, -1) || fchmod (fd, st.st_mode & 0777))
        saved = errno;
    if (close (fd) && !saved)
        saved = errno;
    if (saved) {
        unlink (new);
        kg_fatal ("%s: %s", new, strerror (saved));
    }
    if (unlink (old) && errno != ENOENT) {
        int saved = errno;
        unlink (new);
        kg_fatal ("unlink %.100s: %s", old, strerror (saved));
    }
    if (link (path, old) || rename (new, path)) {
        int saved = errno;
        unlink (new);
        kg_fatal ("rename\"%s\" to \"%s\": %s", new, path, strerror (saved));
    }
    if (open) {
        kg_say ("WARNING: %s contains unhashed entries", old);
        kg_say ("Delete this file to ensure privacy of hostnames");
    }
    printf ("%s updated.\nOriginal contents retained as %s\n", path, old);
    free (new);
    free (old);
    sp_drop (&text);
    sp_drop (&out);
    sp_drop (&blob);
    if (kg.host_find)
        kg_exit (!found);
}

#include "ssh-certificates.h"

/* ---- the command line ---- */

static unsigned
kg_integer (const char *text, long long low, long long high, const char **why)
{
    char *end;
    errno = 0;
    long long value = strtoll (text, &end, 10);
    *why = end == text || *end ? "invalid" : value < low ? "too small" : value > high || errno ? "too large" : NULL;
    return value;
}

static unsigned
kg_number (const char *text, long long low, long long high, const char *what)
{
    const char *why;
    unsigned value = kg_integer (text, low, high, &why);
    if (why)
        kg_fatal ("%s%s (%s)", what, text, why);
    return value;
}

/* Validate the two option sets separately, without creating an output
   file when the requested moduli operation is unavailable. */
static void
kg_moduli_options (void)
{
    int generate = !strcmp (kg.moduli, "generate");
    for (int i = 0; i < kg.options.n; i++) {
        const char *o = kg.options.v[i];
        if (generate && !strncmp (o, "memory=", 7)) {
            const char *why;
            kg_integer (o + 7, 1, UINT_MAX, &why);
            if (why)
                kg_fatal ("Memory limit is %s: %s", why, o + 7);
        } else if (generate && !strncmp (o, "bits=", 5))
            kg_number (o + 5, 1, INT_MAX, "Invalid number: ");
        else if (generate && !strncmp (o, "start=", 6)) {
            if (!isxdigit ((unsigned char) o[6]))
                kg_fatal ("Invalid start point.");
        } else if (!generate && !strncmp (o, "generator=", 10))
            kg_number (o + 10, 1, UINT_MAX, "Generator invalid: ");
        else if (!generate && !strncmp (o, "prime-tests=", 12))
            kg_number (o + 12, 1, INT_MAX, "Invalid number: ");
        else if (generate || (strncmp (o, "lines=", 6) && strncmp (o, "start-line=", 11) && strncmp (o, "checkpoint=", 11)))
            kg_fatal ("Option \"%s\" is unsupported for moduli %s", o, generate ? "generation" : "screening");
    }
    if (!generate && kg.file && strcmp (kg.file, "-") && access (kg.file, R_OK))
        kg_fatal ("Couldn't open modulus candidate file \"%s\": %s", kg.file, strerror (errno));
    kg_fatal ("Moduli are not supported");
}

static void
kg_run (int argc, char **argv)
{
    static const char alone[] = "ABHKLQUXceghiklopquvy", with[] = "CDEFIMNOPRVYZabfmnrstwz";
    int at = 1;
    kg.rounds = KG_ROUNDS;
    kg.valid_to = KG_FOREVER;
    kg.who = getpwuid (getuid ());
    if (!kg.who)
        kg_fatal ("No user exists for uid %lu", (unsigned long) getuid ());
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        if (!strcmp (argv[at], "--")) {
            at++;
            break;
        }
        for (const char *p = argv[at] + 1; *p; p++) {
            const char *value = NULL;
            if (strchr (with, *p)) {
                value = p[1] ? p + 1 : at + 1 < argc ? argv[++at] : NULL;
                if (!value) {
                    kg_say ("option requires an argument -- %c", *p);
                    kg_usage ();
                }
            } else if (!strchr (alone, *p)) {
                kg_say ("unknown option -- %c", *p);
                kg_usage ();
            }
            switch (*p) {
                case 'A': kg.make_hosts = 1; break;
                case 'B': kg.bubble = 1; break;
                case 'H': kg.hashes = 1; break;
                case 'K': kg.resident = 1; break;
                case 'L': kg.cert = 1; break;
                case 'Q': kg.check = 1; break;
                case 'U': kg.agent = 1; break;
                case 'c': kg.change = 1; break;
                case 'e': kg.to = 1; break;
                case 'g': kg.generic = 1; break;
                case 'h': kg.host_cert = 1; break;
                case 'X': case 'i': kg.from = 1; break;
                case 'k': kg.revoke = 1; break;
                case 'l': kg.show = 1; break;
                case 'o': break;
                case 'p': kg.passphrase = 1; break;
                case 'q': kg.quiet = 1; break;
                case 'u': kg.update = 1; break;
                case 'v': kg.verbose++; break;
                case 'y': kg.print = 1; break;
                case 'C': kg.comment = value; break;
                case 'D': kg.provider = value; break;
                case 'E':
                    kg.hash = -1;
                    for (int i = 0; i < SK_HASHES; i++)
                        if (!strcasecmp (value, sk_hashes[i]))
                            kg.hash = i;
                    if (kg.hash < 0)
                        kg_fatal ("Invalid hash algorithm \"%s\"", value);
                    break;
                case 'F': kg.host_find = value; break;
                case 'I': kg.id = value; break;
                case 'M':
                    if (strcmp (value, "generate") && strcmp (value, "screen"))
                        kg_fatal ("Unsupported moduli option %s", value);
                    if (!kg.moduli || !strcmp (value, "generate"))
                        kg.moduli = value;
                    break;
                case 'N': kg.new = value; break;
                case 'O':
                    kg.options.v = xrealloc (kg.options.v, (kg.options.n + 1) * sizeof (char *));
                    kg.options.v[kg.options.n++] = (char *) value;
                    break;
                case 'P': kg.old = value; break;
                case 'R': kg.host_remove = value; break;
                case 'V': kc_validity (value, &kg.valid_from, &kg.valid_to); break;
                case 'Y': kg.operation = value; break;
                case 'Z':
                    if (strcmp (value, "none") && !sp_find_cipher (value))
                        kg_fatal ("Invalid OpenSSH-format cipher '%s'", value);
                    kg.cipher = value;
                    break;
                case 'a': kg.rounds = kg_number (value, 1, INT_MAX, "Invalid number: "); break;
                case 'b': kg.bits = kg_number (value, 1, UINT_MAX, "Bits has bad value "); break;
                case 'f':
                    if (strlen (value) >= sizeof kg.path)
                        kg_fatal ("Identity filename too long");
                    kg.file = value;
                    break;
                case 'm':
                    if (!strcasecmp (value, "RFC4716") || !strcasecmp (value, "ssh2"))
                        kg.format = KG_RFC4716;
                    else if (!strcasecmp (value, "PKCS8"))
                        kg.format = KG_PKCS8, kg.private_form = SP_PKCS8;
                    else if (!strcasecmp (value, "PEM"))
                        kg.format = KG_PEM, kg.private_form = SP_PEM;
                    else
                        kg_fatal ("Unsupported conversion format \"%s\"", value);
                    break;
                case 'n': kg.principals = value; break;
                case 'r': kg.resource = value; break;
                case 's': kg.ca = value; break;
                case 't': kg.type = value; break;
                case 'w': break;
                case 'z': {
                    char *end;
                    errno = 0;
                    if (*value == '+') {
                        kg.serial_add = 1;
                        value++;
                    }
                    kg.serial = strtoull (value, &end, 10);
                    if (!isdigit ((unsigned char) *value) || *end || errno)
                        kg_fatal ("Invalid serial number \"%s\"", value);
                    break;
                }
            }
            if (value)
                break;
        }
    }
    argv += at;
    argc -= at;
    if (kg.operation) {
        kc_operation (argc, argv);
        return;
    }
    int files = kg.ca || kg.revoke || kg.check;
    if (kg.ca && argc < 1 && !kg.revoke) {
        kg_say ("Too few arguments.");
        kg_usage ();
    } else if (argc > 0 && !files && !kg.moduli) {
        kg_say ("Too many arguments.");
        kg_usage ();
    }
    if (kg.change && kg.passphrase) {
        kg_say ("Can only have one of -p and -c.");
        kg_usage ();
    }
    if (kg.show && (kg.hashes || kg.host_remove)) {
        kg_say ("Cannot use -l with -H or -R.");
        kg_usage ();
    }
    if (kg.revoke)
        kc_make_list (argc, argv);
    else if (kg.check)
        kc_check_list (argc, argv);
    else if (kg.ca) {
        if (!kg.id)
            kg_fatal ("Must specify key id (-I) when certifying");
        kc_sign_keys (argc, argv);
    } else if (kg.cert)
        kc_show_certs ();
    else if (kg.host_remove || kg.hashes || kg.host_find)
        kg_known_hosts ();
    else if (kg.provider)
        kg_fatal ("PKCS#11 providers are not supported");
    else if (kg.resident)
        kg_security_key (1);
    else if (kg.show || kg.bubble)
        kg_fingerprints ();
    else if (kg.passphrase)
        kg_change_passphrase ();
    else if (kg.change)
        kg_change_comment ();
    else if (kg.to)
        kg_convert_to ();
    else if (kg.from)
        kg_convert_from ();
    else if (kg.print)
        kg_print_public ();
    else if (kg.resource)
        kg_records ();
    else if (kg.moduli) {
        if (!argc)
            kg_fatal ("No output file specified");
        if (argc > 1)
            kg_fatal ("Too many output files specified");
        kg_moduli_options ();
    } else if (kg.make_hosts)
        kg_new_host_keys ();
    else
        kg_new_key ();
}

static void
kg_main (int argc, char **argv)
{
    bos_pipe_as_given ();
    if (ssh_init () != SSH_OK)
        kg_fatal ("the ciphers cannot be set up");
    kg_run (argc, argv);
    kg_exit (0);
}

int
ssh_keygen_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, kg_main);
}

char *ssh_keygen_doc[] = {
    "Make keys for ssh and work with them.",
    "",
    "Without another option a new key pair is made: the private key goes to",
    "a file that is asked for or that -f names, the public key next to it",
    "with .pub after the name.",
    "",
    "New keys:",
    "  -t TYPE        ed25519 (the default), rsa or ecdsa",
    "  -b BITS        how large an RSA or ECDSA key is",
    "  -f FILE        the file of the key; what the other forms work on",
    "  -N PASSPHRASE  the passphrase for the new key, which may be empty",
    "  -C COMMENT     the comment of the key",
    "  -m FORMAT      write the private key as RFC4716, PKCS8 or PEM",
    "  -Z CIPHER, -a ROUNDS",
    "                 how a passphrase protects the key",
    "  -A             make the host keys that are missing in /etc/ssh",
    "  -q             say less",
    "",
    "Keys that are there:",
    "  -l, -B         show the fingerprint; -v adds a picture, -E HASH",
    "                 chooses the hash",
    "  -y             show the public key of a private key",
    "  -p             change the passphrase (-P is the old one, -N the new)",
    "  -c             change the comment (-C is the new one)",
    "  -e, -i         write or read a public key in the form of -m",
    "  -r HOST        show the SSHFP records of a host (-g: as type 44)",
    "",
    "Known hosts:",
    "  -F HOST        find the lines of a host",
    "  -R HOST        remove them",
    "  -H             put hashes in the place of the names",
    "",
    "Certificates and revocation:",
    "  -s CA_KEY -I ID FILE...",
    "                 sign public keys; -h for hosts, -n NAMES, -V TIMES,",
    "                 -z SERIAL and -O OPTION say what the certificates hold",
    "  -L             show certificates",
    "  -k FILE...     write a list of revoked keys; -u adds to it",
    "  -Q FILE...     look keys up in such a list; -l shows it",
    "",
    "Signatures of files:",
    "  -Y sign, verify, check-novalidate, find-principals, match-principals",
    "                 with -n for the namespace, -s for the signature, -I for",
    "                 the signer and -f for the key or the allowed signers",
    "",
    "Exit Status:",
    "Returns 0 when all went well, 1 when something was not found or was not",
    "wanted after all, and 255 after an error.",
    (char *) NULL
};
