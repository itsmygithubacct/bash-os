/* SPDX-License-Identifier: MIT AND ISC AND SSH-OpenSSH */
/* Match criteria, argument checks and forwarding syntax adapted from OpenSSH 10.0p1
   readconf.c and changed for Bash OS. */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Functions for reading the configuration files.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 */
/* Domain, IPQoS and tunnel parsing adapted from OpenSSH 10.0p1 misc.c.
   Network validation adapted from OpenSSH 10.0p1 addr.c and addrmatch.c. */
/*
 * Copyright (c) 2000 Markus Friedl.  All rights reserved.
 * Copyright (c) 2005-2020 Damien Miller.  All rights reserved.
 * Copyright (c) 2004 Henning Brauer <henning@openbsd.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/*
 * Copyright (c) 2004-2008 Damien Miller <djm@mindrot.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */
/* ssh-config.h: the options of the OpenSSH client: their names and values,
   the files that set them and the listing of -G. Written for bash-os from
   ssh_config(5) and the observed behaviour of OpenSSH 10.0. */
#ifndef BASHOS_SSH_CONFIG_H
#define BASHOS_SSH_CONFIG_H

#define SC_VERSION "OpenSSH_10.0p2 bash-os"

#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <arpa/inet.h>
#include <glob.h>
#include <ifaddrs.h>
#include <limits.h>
#include <pwd.h>
#include <setjmp.h>

#include "ssh-keys.h"
#include "ssh-options.h"

enum { OC_QUIET, OC_FATAL, OC_ERROR, OC_INFO, OC_VERBOSE, OC_DEBUG, OC_DEBUG2, OC_DEBUG3 };

#define OC_KEYS "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com," \
    "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com," \
    "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com," \
    "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com," OC_PLAIN_KEYS
#define OC_PLAIN_KEYS "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521," \
    "sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512,rsa-sha2-256"
#define OC_CIPHERS "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com," \
    "aes128-ctr,aes192-ctr,aes256-ctr"
#define OC_MACS "umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com," \
    "hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com," \
    "hmac-sha2-256,hmac-sha2-512,hmac-sha1"
#define OC_KEX "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com," \
    "curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384," \
    "ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512," \
    "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256"

/* Every name there is, for -Q and to tell a wrong name from one that this
   client lacks. */
static const char oc_all_ciphers[] = "3des-cbc,aes128-cbc,aes192-cbc,aes256-cbc,aes128-ctr,aes192-ctr,"
    "aes256-ctr,aes128-gcm@openssh.com,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com";
static const char oc_all_macs[] = "hmac-sha1,hmac-sha1-96,hmac-sha2-256,hmac-sha2-512,hmac-md5,hmac-md5-96,"
    "umac-64@openssh.com,umac-128@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha1-96-etm@openssh.com,"
    "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-md5-etm@openssh.com,"
    "hmac-md5-96-etm@openssh.com,umac-64-etm@openssh.com,umac-128-etm@openssh.com";
static const char oc_all_kex[] = "diffie-hellman-group1-sha1,diffie-hellman-group14-sha1,"
    "diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,"
    "diffie-hellman-group-exchange-sha1,diffie-hellman-group-exchange-sha256,ecdh-sha2-nistp256,"
    "ecdh-sha2-nistp384,ecdh-sha2-nistp521,curve25519-sha256,curve25519-sha256@libssh.org,"
    "sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256";
static const char oc_all_keys[] = "ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,"
    "sk-ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,"
    "ecdsa-sha2-nistp384,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521,"
    "ecdsa-sha2-nistp521-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,"
    "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,webauthn-sk-ecdsa-sha2-nistp256@openssh.com,ssh-rsa,"
    "ssh-rsa-cert-v01@openssh.com,rsa-sha2-256,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-512,"
    "rsa-sha2-512-cert-v01@openssh.com";

/* Kinds of values. */
enum {
    OK_YES,                             /* yes or no */
    OK_ONE_OF,                          /* a word of the list `more' */
    OK_WORD, OK_PATH,                   /* one word; a path with ~ and % in it */
    OK_LINE,                            /* the rest of the line */
    OK_WORDS, OK_PATHS,                 /* words; the first setting counts */
    OK_ADD,                             /* words of every setting */
    OK_NUMBER, OK_TIME, OK_NAMES, OK_OTHER, OK_IGNORED, OK_UNSUPPORTED
};

/* The options, in the order of -G: name, kind, value when nothing sets it
   (NULL: not listed) and, for a choice, the words and what each counts as. */
#define OC_OPTIONS(X) \
    X (Port, OK_OTHER, "22", 0) \
    X (AddressFamily, OK_ONE_OF, "any", "any inet inet6") \
    X (BatchMode, OK_YES, "no", 0) \
    X (CanonicalizeFallbackLocal, OK_YES, "yes", 0) \
    X (CanonicalizeHostname, OK_ONE_OF, "false", "true false yes=true no=false always") \
    X (CheckHostIP, OK_YES, "no", 0) \
    X (Compression, OK_ONE_OF, "no", "yes no") \
    X (ControlMaster, OK_ONE_OF, "false", "true false yes=true no=false auto ask autoask") \
    X (EnableSSHKeysign, OK_YES, "no", 0) \
    X (ClearAllForwardings, OK_YES, "no", 0) \
    X (ExitOnForwardFailure, OK_YES, "no", 0) \
    X (FingerprintHash, OK_OTHER, "SHA256", 0) \
    X (ForwardX11, OK_YES, "no", 0) \
    X (ForwardX11Trusted, OK_YES, "yes", 0) \
    X (GatewayPorts, OK_YES, "no", 0) \
    X (GSSAPIAuthentication, OK_YES, "no", 0) \
    X (GSSAPIKeyExchange, OK_YES, "no", 0) \
    X (GSSAPIDelegateCredentials, OK_YES, "no", 0) \
    X (GSSAPITrustDns, OK_YES, "no", 0) \
    X (GSSAPIRenewalForcesRekey, OK_YES, "no", 0) \
    X (GSSAPIClientIdentity, OK_WORD, NULL, 0) \
    X (GSSAPIServerIdentity, OK_WORD, NULL, 0) \
    X (GSSAPIKexAlgorithms, OK_NAMES, "gss-group14-sha256-,gss-group16-sha512-,gss-nistp256-sha256-," \
       "gss-curve25519-sha256-,gss-group14-sha1-,gss-gex-sha1-", 0) \
    X (HashKnownHosts, OK_YES, "no", 0) \
    X (HostbasedAuthentication, OK_YES, "no", 0) \
    X (IdentitiesOnly, OK_YES, "no", 0) \
    X (KbdInteractiveAuthentication, OK_YES, "yes", 0) \
    X (NoHostAuthenticationForLocalhost, OK_YES, "no", 0) \
    X (PasswordAuthentication, OK_YES, "yes", 0) \
    X (PermitLocalCommand, OK_YES, "no", 0) \
    X (ProxyUseFdpass, OK_YES, "no", 0) \
    X (PubkeyAuthentication, OK_ONE_OF, "true", "true false yes=true no=false unbound host-bound") \
    X (RequestTTY, OK_ONE_OF, "auto", "true false yes=true no=false force auto") \
    X (SessionType, OK_ONE_OF, "default", "none subsystem default") \
    X (StdinNull, OK_YES, "no", 0) \
    X (ForkAfterAuthentication, OK_YES, "no", 0) \
    X (StreamLocalBindUnlink, OK_YES, "no", 0) \
    X (StrictHostKeyChecking, OK_ONE_OF, "ask", "true false yes=true no=false ask off=false accept-new") \
    X (TCPKeepAlive, OK_YES, "yes", 0) \
    X (Tunnel, OK_ONE_OF, "false", "ethernet point-to-point yes=point-to-point true=point-to-point no=false false") \
    X (VerifyHostKeyDNS, OK_ONE_OF, "false", "true false yes=true no=false ask") \
    X (VisualHostKey, OK_YES, "no", 0) \
    X (UpdateHostKeys, OK_ONE_OF, "true", "true false yes=true no=false ask") \
    X (EnableEscapeCommandline, OK_YES, "no", 0) \
    X (CanonicalizeMaxDots, OK_NUMBER, "1", 0) \
    X (ConnectionAttempts, OK_NUMBER, "1", 0) \
    X (ForwardX11Timeout, OK_TIME, "1200", 0) \
    X (NumberOfPasswordPrompts, OK_NUMBER, "3", 0) \
    X (ServerAliveCountMax, OK_NUMBER, "3", 0) \
    X (ServerAliveInterval, OK_TIME, "0", 0) \
    X (RequiredRSASize, OK_NUMBER, "1024", 0) \
    X (ObscureKeystrokeTiming, OK_OTHER, "yes", 0) \
    X (BindAddress, OK_WORD, NULL, 0) \
    X (BindInterface, OK_WORD, NULL, 0) \
    X (Ciphers, OK_NAMES, OC_CIPHERS, 0) \
    X (ControlPath, OK_PATH, NULL, 0) \
    X (HostKeyAlgorithms, OK_NAMES, OC_KEYS, 0) \
    X (HostKeyAlias, OK_WORD, NULL, 0) \
    X (HostbasedAcceptedAlgorithms, OK_NAMES, OC_KEYS, 0) \
    X (IdentityAgent, OK_PATH, NULL, 0) \
    X (IgnoreUnknown, OK_WORD, NULL, 0) \
    X (KbdInteractiveDevices, OK_WORD, NULL, 0) \
    X (KexAlgorithms, OK_NAMES, OC_KEX, 0) \
    X (CASignatureAlgorithms, OK_NAMES, OC_PLAIN_KEYS, 0) \
    X (LocalCommand, OK_LINE, NULL, 0) \
    X (RemoteCommand, OK_LINE, NULL, 0) \
    X (LogLevel, OK_OTHER, "INFO", 0) \
    X (MACs, OK_NAMES, OC_MACS, 0) \
    X (PKCS11Provider, OK_WORD, NULL, 0) \
    X (SecurityKeyProvider, OK_WORD, "internal", 0) \
    X (PreferredAuthentications, OK_WORD, NULL, 0) \
    X (PubkeyAcceptedAlgorithms, OK_NAMES, OC_KEYS, 0) \
    X (RevokedHostKeys, OK_PATH, NULL, 0) \
    X (XAuthLocation, OK_WORD, "/usr/bin/xauth", 0) \
    X (KnownHostsCommand, OK_LINE, NULL, 0) \
    X (Tag, OK_WORD, NULL, 0) \
    X (VersionAddendum, OK_LINE, NULL, 0) \
    X (DynamicForward, OK_OTHER, NULL, 0) \
    X (LocalForward, OK_OTHER, NULL, 0) \
    X (RemoteForward, OK_OTHER, NULL, 0) \
    X (IdentityFile, OK_ADD, NULL, 0) \
    X (CanonicalDomains, OK_WORDS, "none", 0) \
    X (CertificateFile, OK_ADD, NULL, 0) \
    X (GlobalKnownHostsFile, OK_WORDS, "/etc/ssh/ssh_known_hosts\n/etc/ssh/ssh_known_hosts2", 0) \
    X (UserKnownHostsFile, OK_PATHS, "~/.ssh/known_hosts\n~/.ssh/known_hosts2", 0) \
    X (SendEnv, OK_ADD, NULL, 0) \
    X (SetEnv, OK_OTHER, NULL, 0) \
    X (LogVerbose, OK_WORDS, "none", 0) \
    X (ChannelTimeout, OK_OTHER, "none", 0) \
    X (PermitRemoteOpen, OK_OTHER, "any", 0) \
    X (AddKeysToAgent, OK_OTHER, "false", 0) \
    X (ForwardAgent, OK_WORD, "no", 0) \
    X (ConnectTimeout, OK_TIME, "none", 0) \
    X (TunnelDevice, OK_OTHER, "any:any", 0) \
    X (CanonicalizePermittedCNAMEs, OK_OTHER, "none", 0) \
    X (ControlPersist, OK_OTHER, "no", 0) \
    X (EscapeChar, OK_OTHER, "~", 0) \
    X (IPQoS, OK_OTHER, "ef cs1", 0) \
    X (RekeyLimit, OK_OTHER, "0 0", 0) \
    X (StreamLocalBindMask, OK_OTHER, "0177", 0) \
    X (SyslogFacility, OK_OTHER, "USER", 0) \
    X (ProxyCommand, OK_LINE, NULL, 0) \
    X (ProxyJump, OK_OTHER, NULL, 0) \
    /* Not in the listing. */ \
    X (User, OK_WORD, NULL, 0) \
    X (Hostname, OK_WORD, NULL, 0) \
    X (Host, OK_OTHER, NULL, 0) \
    X (Match, OK_OTHER, NULL, 0) \
    X (Include, OK_OTHER, NULL, 0) \
    X (Protocol, OK_IGNORED, NULL, 0) \
    X (Cipher, OK_IGNORED, NULL, 0) \
    X (FallBackToRsh, OK_IGNORED, NULL, 0) \
    X (GlobalKnownHostsFile2, OK_IGNORED, NULL, 0) \
    X (RhostsAuthentication, OK_IGNORED, NULL, 0) \
    X (UserKnownHostsFile2, OK_IGNORED, NULL, 0) \
    X (UseRoaming, OK_IGNORED, NULL, 0) \
    X (UseRsh, OK_IGNORED, NULL, 0) \
    X (UsePrivilegedPort, OK_IGNORED, NULL, 0) \
    X (AFSTokenPassing, OK_UNSUPPORTED, NULL, 0) \
    X (KerberosAuthentication, OK_UNSUPPORTED, NULL, 0) \
    X (KerberosTgtPassing, OK_UNSUPPORTED, NULL, 0) \
    X (RSAAuthentication, OK_UNSUPPORTED, NULL, 0) \
    X (RhostsRSAAuthentication, OK_UNSUPPORTED, NULL, 0) \
    X (CompressionLevel, OK_UNSUPPORTED, NULL, 0)

#define OC_ENUM(name, kind, usual, more) O_##name,
enum oc_key { OC_OPTIONS (OC_ENUM) OC_COUNT };

#define OC_ROW(name, kind, usual, more) { #name, kind, usual, more },
static const struct oc_option { const char *name; int kind; const char *usual, *more; } oc_options[] = {
    OC_OPTIONS (OC_ROW)
};

static const struct { const char *name; enum oc_key key; } oc_aliases[] = {
    { "ChallengeResponseAuthentication", O_KbdInteractiveAuthentication },
    { "SKeyAuthentication", O_KbdInteractiveAuthentication },
    { "TISAuthentication", O_KbdInteractiveAuthentication },
    { "DSAAuthentication", O_PubkeyAuthentication },
    { "PubkeyAcceptedKeyTypes", O_PubkeyAcceptedAlgorithms },
    { "HostbasedKeyTypes", O_HostbasedAcceptedAlgorithms },
    { "SmartcardDevice", O_PKCS11Provider },
    { "IdentityFile2", O_IdentityFile },
    { "KeepAlive", O_TCPKeepAlive },
    { "ProtocolKeepAlives", O_ServerAliveInterval },
    { "SetupTimeOut", O_ConnectTimeout },
};

struct oc_values {
    char **v;
    int n;
};

struct oc_forward {
    char *listen, *to;                  /* a host or a path; NULL: none given */
    int listen_port, to_port;           /* -1: a path; -2: the port of ssh */
    int dynamic;                        /* SOCKS decides where it goes */
};

static struct {
    struct oc_values value[OC_COUNT];
    struct oc_forwards {
        struct oc_forward *v;
        int n;
    } local, remote;
    int rekey_time_set;
    char *given;                        /* the host of the command line */
    char *name;                         /* what `Host' lines are compared with */
    char *command;                      /* and the command */
    char *host, *user;                  /* what they come to in the end */
    const char *me, *home;
    int port, level, wrong, final_pass, canonical, wants_final;
    FILE *log;
    int to_syslog;                      /* -y */
    int status, in_child;
    jmp_buf out;
} oc;

static void __attribute__ ((noreturn))
oc_end (int status)
{
    oc.status = status;
    longjmp (oc.out, 1);
}

static void __attribute__ ((format (printf, 2, 3)))
oc_say (int level, const char *format, ...)
{
    if (level > oc.level)
        return;
    va_list args;
    char text[4096];
    va_start (args, format);
    vsnprintf (text, sizeof text, format, args);
    va_end (args);
    fflush (stdout);
    if (oc.to_syslog) {
        openlog ("ssh", LOG_PID, LOG_USER);
        syslog (level <= OC_FATAL ? LOG_CRIT : level == OC_ERROR ? LOG_ERR : level <= OC_VERBOSE ? LOG_INFO : LOG_DEBUG,
                "%s", text);
        closelog ();
        return;
    }
    char shown[sizeof text * 4], *to = shown;
    for (const unsigned char *p = (const unsigned char *) text; *p; p++) {
        if (*p == '\\')
            *to++ = '\\';
        /* A byte above 127 could also begin a control sequence. */
        if (*p > 127 || (iscntrl (*p) && !strchr ("\t\n\b\a\r", *p))) {
            *to++ = '\\';
            *to++ = '0' + (*p >> 6);
            *to++ = '0' + ((*p >> 3) & 7);
            *to++ = '0' + (*p & 7);
        } else
            *to++ = *p;
    }
    *to = 0;
    dprintf (oc.log ? fileno (oc.log) : 2, "%s%s\r\n", level == OC_DEBUG ? "debug1: " :
             level == OC_DEBUG2 ? "debug2: " : level == OC_DEBUG3 ? "debug3: " : "", shown);
}

#define oc_die(...) do { oc_say (OC_FATAL, __VA_ARGS__); oc_end (255); } while (0)

/* ---- values ---- */

static void
oc_add (enum oc_key key, const char *text)
{
    struct oc_values *o = &oc.value[key];
    /* Files read twice must not give the same twice. */
    if (key == O_IdentityFile || key == O_CertificateFile)
        for (int i = 0; i < o->n; i++)
            if (!strcmp (o->v[i], text))
                return;
    char **more = realloc (o->v, (o->n + 2) * sizeof *o->v);
    if (!more)
        oc_die ("Out of memory");
    o->v = more;
    o->v[o->n++] = sk_fmt ("%s", text);
    o->v[o->n] = NULL;
}

/* Set KEY unless something did already. */
static void
oc_put (enum oc_key key, const char *text)
{
    if (!oc.value[key].n)
        oc_add (key, text);
}

static void
oc_drop (enum oc_key key)
{
    oc.value[key].n = 0;
}

static const char *
oc_get (enum oc_key key)
{
    return oc.value[key].n ? oc.value[key].v[0] : oc_options[key].usual;
}

static int
oc_is (enum oc_key key, const char *text)
{
    const char *value = oc_get (key);
    return value && !strcmp (value, text);
}

/* The value of an option that may be `none'. */
static const char *
oc_text (enum oc_key key)
{
    const char *value = oc_get (key);
    return value && *value && strcasecmp (value, "none") ? value : NULL;
}

/* Tunnel numbers reserve the last two positive ints for special values. */
static char *
oc_tunnel (const char *text)
{
    char *copy = sk_fmt ("%s", text), *second = strchr (copy, ':');
    if (second)
        *second++ = 0;
    char parts[2][16];
    for (int i = 0; i < 2; i++) {
        const char *part = i ? (second ? second : "any") : copy;
        if (!strcasecmp (part, "any"))
            strcpy (parts[i], "any");
        else {
            char *end;
            errno = 0;
            long v = strtol (part, &end, 10);
            if (part == end || *end || errno || v < 0 || v > INT_MAX - 2) {
                free (copy);
                return NULL;
            }
            snprintf (parts[i], sizeof parts[i], "%d", (int) v);
        }
    }
    free (copy);
    return sk_fmt ("%s:%s", parts[0], parts[1]);
}

static int
oc_fingerprint_hash (void)
{
    for (int i = 0; i < SK_HASHES; i++)
        if (oc_is (O_FingerprintHash, sk_hashes[i]))
            return i;
    return SK_SHA256;
}

/* A span of time like 1h30m, or -1. */
static long
oc_time (const char *text)
{
    long total = 0;
    if (!*text)
        return -1;
    while (*text) {
        char *end;
        if (!isdigit ((unsigned char) *text))
            return -1;
        long n = strtol (text, &end, 10), unit = 1;
        switch (*end) {
        case '\0': end--; break;
        case 's': case 'S': break;
        case 'm': case 'M': unit = 60; break;
        case 'h': case 'H': unit = 3600; break;
        case 'd': case 'D': unit = 86400; break;
        case 'w': case 'W': unit = 604800; break;
        default: return -1;
        }
        if (n > (INT_MAX - total) / unit)
            return -1;
        total += n * unit;
        text = end + 1;
    }
    return total;
}

/* ---- lists of names ---- */

static int
oc_in_list (const char *name, size_t n, const char *list)
{
    for (; list && *list; list += strcspn (list, ","), list += *list == ',')
        if (strcspn (list, ",") == n && !strncmp (list, name, n))
            return 1;
    return 0;
}

/* The names of LIST that are in ALL, each once. With STRICT a name that is not
   there makes it NULL; with STRICT 2 a name may be a pattern,
   and with 3 one that takes no certificates. */
static char *
oc_filter (const char *list, const char *all, int strict)
{
    char *out = sk_fmt ("%s", "");
    for (const char *p = list; *p; p += strcspn (p, ","), p += *p == ',') {
        size_t n = strcspn (p, ",");
        int pattern = strict >= 2 && strcspn (p, "*?") < n, known = 0;
        for (const char *q = pattern ? all : p; *q; q += strcspn (q, ","), q += *q == ',') {
            size_t k = strcspn (q, ",");
            char *name = sk_dup (q, k);
            int fits = pattern ? sk_glob (name, p, n) && !(strict == 3 && sk_is_cert (name)) : oc_in_list (q, k, all);
            free (name);
            known |= fits;
            if (fits && !oc_in_list (q, k, out)) {
                char *more = sk_fmt ("%s%s%.*s", out, *out ? "," : "", (int) k, q);
                free (out);
                out = more;
            }
            if (!pattern)
                break;
        }
        if (strict && !known) {
            free (out);
            return NULL;
        }
    }
    return out;
}

/* LIST with its leading + - or ^ applied to the usual names. */
static char *
oc_combine (const char *list, const char *usual)
{
    if (*list == '+' || *list == '^') {
        char *both = *list == '+' ? sk_fmt ("%s,%s", usual, list + 1) : sk_fmt ("%s,%s", list + 1, usual);
        char *out = oc_filter (both, both, 0);
        free (both);
        return out;
    }
    if (*list != '-')
        return sk_fmt ("%s", list);
    char *out = sk_fmt ("%s", "");
    for (const char *p = usual; *p; p += strcspn (p, ","), p += *p == ',') {
        char *name = sk_dup (p, strcspn (p, ","));
        if (!sk_match_list (name, list + 1, strlen (list + 1))) {
            char *more = sk_fmt ("%s%s%s", out, *out ? "," : "", name);
            free (out);
            out = more;
        }
        free (name);
    }
    return out;
}

static const char *
oc_all_names (enum oc_key key)
{
    return key == O_Ciphers ? oc_all_ciphers : key == O_MACs ? oc_all_macs :
           key == O_KexAlgorithms ? oc_all_kex : key == O_GSSAPIKexAlgorithms ?
           oc_options[O_GSSAPIKexAlgorithms].usual : oc_all_keys;
}

/* ---- ~, % and ${} in values ---- */

/* The mark %C: a hash of what makes a connection. */
static char *
oc_connection_mark (const char *local, const char *host, const char *port, const char *user, const char *jump)
{
    /* HMAC-SHA1 is at hand but a plain hash is needed. */
    extern int mbedtls_sha1 (const unsigned char *, size_t, unsigned char *);
    char *all = sk_fmt ("%s%s%s%s%s", local, host, port, user, jump), text[41];
    unsigned char sum[20] = { 0 };
    mbedtls_sha1 ((const unsigned char *) all, strlen (all), sum);
    free (all);
    for (int i = 0; i < 20; i++)
        sprintf (text + i * 2, "%02x", sum[i]);
    return sk_fmt ("%s", text);
}

/* TEXT with the signs of LETTERS replaced, and variables when ENV is set. */
static char *
oc_expand (const char *text, const char *letters, int env)
{
    char *out = sk_fmt ("%s", ""), local[256] = "";
    gethostname (local, sizeof local - 1);
    for (const char *p = text; *p;) {
        char *piece = NULL, port[16];
        if (env && p[0] == '$' && p[1] == '{') {
            size_t n = strcspn (p + 2, "}");
            char *name = sk_dup (p + 2, n);
            const char *value = p[2 + n] ? getenv (name) : NULL;
            if (!value) {
                if (!p[2 + n])
                    oc_say (OC_ERROR, "vdollar_percent_expand: environment variable '%s' missing closing '}'", name);
                else
                    oc_say (OC_ERROR, "vdollar_percent_expand: env var ${%s} has no value", name);
                if (!letters) {
                    free (name);
                    free (out);
                    return NULL;
                }
                oc_die ("invalid environment variable expansion");
            }
            piece = sk_fmt ("%s", value);
            free (name);
            p += n + 3;
        } else if (letters && *p == '%') {
            char c = p[1];
            snprintf (port, sizeof port, "%s", oc_get (O_Port));
            const char *user = oc.user ? oc.user : oc_get (O_User) ? oc_get (O_User) : oc.me;
            const char *host = oc.host ? oc.host : oc.name ? oc.name : "";
            const char *jump = oc_text (O_ProxyJump), *alias = oc_get (O_HostKeyAlias);
            if (c != '%' && (!c || !strchr (letters, c))) {
                if (c)
                    oc_say (OC_ERROR, "vdollar_percent_expand: unknown key %%%c", c);
                else
                    oc_say (OC_ERROR, "vdollar_percent_expand: invalid format");
                oc_die (env ? "percent_dollar_expand: failed" : "percent_expand: failed");
            }
            switch (c) {
            case 'C': piece = oc_connection_mark (local, host, port, user, jump ? jump : ""); break;
            case 'L': piece = sk_dup (local, strcspn (local, ".")); break;
            case 'd': piece = sk_fmt ("%s", oc.home); break;
            case 'h': piece = sk_fmt ("%s", host); break;
            case 'i': piece = sk_fmt ("%lu", (unsigned long) getuid ()); break;
            case 'j': piece = sk_fmt ("%s", jump ? jump : ""); break;
            case 'k': piece = sk_fmt ("%s", alias ? alias : oc.given); break;
            case 'l': piece = sk_fmt ("%s", local); break;
            case 'n': piece = sk_fmt ("%s", oc.given); break;
            case 'p': piece = sk_fmt ("%s", port); break;
            case 'r': piece = sk_fmt ("%s", user); break;
            case 'u': piece = sk_fmt ("%s", oc.me); break;
            case 'T': piece = sk_fmt ("NONE"); break;
            default: piece = sk_fmt ("%%"); break;
            }
            p += 2;
        } else {
            size_t n = strcspn (p + 1, env ? "$%" : "%") + 1;
            piece = sk_dup (p, n);
            p += n;
        }
        char *more = sk_fmt ("%s%s", out, piece);
        free (piece);
        free (out);
        out = more;
    }
    return out;
}

#define OC_SIGNS "CLdhijklnpru"

/* TEXT with a leading ~ or ~USER replaced by the folder. */
static char *
oc_tilde (const char *text)
{
    if (*text != '~')
        return sk_fmt ("%s", text);
    size_t n = strcspn (text + 1, "/");
    const char *home = oc.home, *rest = text + 1 + n;
    if (n) {
        char *name = sk_dup (text + 1, n);
        struct passwd *pw = getpwnam (name);
        if (!pw)
            oc_die ("tilde_expand: No such user %s", name);
        free (name);
        home = pw->pw_dir;
    }
    return sk_fmt ("%s%s", home, rest);
}

static char *
oc_path (const char *text)
{
    char *a = oc_tilde (text), *b = oc_expand (a, OC_SIGNS, 1);
    free (a);
    return b;
}

/* Keep the escape in its input form until the session or -G needs it. */
static int
oc_escape (const char *word)
{
    if (!strcmp (word, "none"))
        return -1;
    if (*word && !word[1])
        return (unsigned char) *word;
    if (*word == '^' && word[1] >= 64 && (unsigned char) word[1] < 128 && !word[2])
        return word[1] & 31;
    return -2;
}

static void
oc_show_escape (void)
{
    int c = oc_escape (oc_get (O_EscapeChar));
    if (c < 0)
        puts ("escapechar none");
    else if (c == ' ')
        printf ("escapechar \\%03o\n", c);
    else if (c < 32 || c == 127)
        printf ("escapechar \\^%c\n", c ^ 64);
    else
        printf ("escapechar %s%c\n", c == '\\' ? "\\" : "", c);
}

/* ---- forwardings ---- */

/* The part of a forwarding at *TEXT up to a colon; a path takes in `/'. */
static char *
oc_forward_part (char **text, int *path)
{
    char *p = *text, *out;
    size_t n;
    *path = 0;
    if (!p)
        return NULL;
    if (*p == '[') {
        n = strcspn (p, "]");
        if (!p[n])
            return NULL;
        out = sk_dup (p + 1, n - 1);
        *path = strchr (out, '/') != NULL;
        p += n + 1;
        if (*p && *p != ':') {
            free (out);
            return NULL;
        }
    } else {
        /* Compact in one pass. A quoted colon belongs to this field. */
        char *start = p, *end = p;
        while (*p && *p != ':') {
            if (*p == '\\') {
                if (!*++p)
                    return NULL;
            } else if (*p == '/')
                *path = 1;
            *end++ = *p++;
        }
        out = sk_dup (start, end - start);
    }
    *text = *p && p[1] ? p + 1 : NULL;
    return out;
}

/* [HOST:]PORT:HOST:PORT and the forms with paths; WHERE alone when DYNAMIC. */
static int
oc_parse_forward (const char *spec, struct oc_forward *f, int dynamic, int remote)
{
    char *copy = sk_fmt ("%s", spec + strspn (spec, " \t")), *at = copy, *part[4] = { NULL };
    int path[4] = { 0 }, n = 0, good = 1;
    memset (f, 0, sizeof *f);
    for (; at && n < 4 && good; n++)
        good = (part[n] = oc_forward_part (&at, &path[n])) != NULL;
    good = good && !at && n;
    /* A pair ending in a socket is a fixed forward, even under -D. */
    if (dynamic && n == 2 && path[1])
        dynamic = 0;
    int i = 0;
    if (good && path[0]) {
        f->listen = part[0];
        f->listen_port = -1;
        i = 1;
    } else if (good) {
        /* A host comes first when the rest needs one part fewer. */
        int rest = dynamic ? 0 : n >= 2 && path[n - 1] ? 1 : 2;
        if (n - rest == 2)
            f->listen = part[i++];
        good = i < n;
        if (good) {
            int zero = remote && !strcmp (part[i], "0");
            f->listen_port = ssh_option_port (part[i++]);
            good = f->listen_port || zero;
        }
    }
    if (good && dynamic) {
        f->dynamic = 1;
        good = i == n;
    } else if (good && i + 1 == n && path[i]) {
        f->to = part[i];
        f->to_port = -1;
    } else if (good) {
        good = i + 2 == n && !path[i];
        if (good) {
            f->to = part[i];
            f->to_port = ssh_option_port (part[i + 1]);
            good = f->to_port != 0;
        }
    }
    size_t path_max = sizeof ((struct sockaddr_un *) 0)->sun_path;
    if (good && f->listen && strlen (f->listen) >= (f->listen_port == -1 ? path_max : NI_MAXHOST))
        good = 0;
    if (good && f->to && strlen (f->to) >= (f->to_port == -1 ? path_max : NI_MAXHOST))
        good = 0;
    if (!good)
        f->listen = f->to = NULL;
    for (int j = 0; j < n; j++)
        if (part[j] != f->listen && part[j] != f->to)
            free (part[j]);
    free (copy);
    return good;
}

static char *
oc_forward_side (const char *host, int port)
{
    return port == -1 ? sk_fmt ("%s", host) : host ? sk_fmt ("[%s]:%d", host, port) : sk_fmt ("%d", port);
}

/* Keep the parsed endpoints. A second pass may repeat a forwarding with
   different quoting or with a service name in place of the port. */
static void
oc_keep_forward (struct oc_forward *f, int remote)
{
    struct oc_forwards *list = remote ? &oc.remote : &oc.local;
    for (int i = 0; i < list->n; i++) {
        struct oc_forward *p = &list->v[i];
        if (p->listen_port == f->listen_port && p->to_port == f->to_port &&
            (p->listen == f->listen || (p->listen && f->listen && !strcmp (p->listen, f->listen))) &&
            (p->to == f->to || (p->to && f->to && !strcmp (p->to, f->to)))) {
            free (f->listen);
            free (f->to);
            return;
        }
    }
    struct oc_forward *more = realloc (list->v, (list->n + 1) * sizeof *more);
    if (!more)
        oc_die ("Out of memory");
    list->v = more;
    list->v[list->n++] = *f;
}

/* Expand variables before splitting fields, percent tokens only in paths
   after the final host and port are known. */
static int
oc_add_forward (const char *spec, int dynamic, int remote, int set)
{
    struct oc_forward f;
    char *expanded = oc_expand (spec, NULL, 1);
    if (!expanded)
        return 0;
    int good = oc_parse_forward (expanded, &f, dynamic > 0, remote);
    if (!good && dynamic < 0)
        good = oc_parse_forward (expanded, &f, 1, remote);
    free (expanded);
    if (good && set)
        oc_keep_forward (&f, remote);
    else if (good) {
        free (f.listen);
        free (f.to);
    }
    return good;
}

static void
oc_forward_paths (struct oc_forwards *list)
{
    for (int i = 0; i < list->n; i++) {
        struct oc_forward *f = &list->v[i];
        if (f->listen_port == -1) {
            char *path = oc_expand (f->listen, OC_SIGNS, 0);
            free (f->listen);
            f->listen = path;
        }
        if (f->to_port == -1) {
            char *path = oc_expand (f->to, OC_SIGNS, 0);
            free (f->to);
            f->to = path;
        }
    }
}

/* USER@HOST:PORT, HOST and ssh://… into parts; 0 when wrong. */
static int
oc_parse_place (const char *text, char **user, char **host, int *port)
{
    int url = !strncasecmp (text, "ssh://", 6);
    *user = *host = NULL;
    *port = -1;
    char *copy = sk_fmt ("%s", text + (url ? 6 : 0)), *at = strrchr (copy, '@'), *p = copy;
    size_t n = strlen (copy);
    if (url && n && copy[n - 1] == '/')
        copy[--n] = '\0';
    if (url && strchr (copy, '/'))
        return 0;
    if (at) {
        *at = '\0';
        if (at == copy)
            return 0;
        *user = sk_fmt ("%s", copy);
        p = at + 1;
    }
    char *colon;
    if (*p == '[' && (colon = strchr (p, ']'))) {
        *host = sk_dup (p + 1, colon - p - 1);
        colon = colon[1] == ':' ? colon + 1 : colon[1] ? p : NULL;
        if (colon == p)
            return 0;
    } else {
        colon = strchr (p, ':');
        *host = colon ? sk_dup (p, colon - p) : sk_fmt ("%s", p);
    }
    if (colon && (url || colon[1])) {
        *port = ssh_option_port (colon + 1);
        if (!*port)
            return 0;
    }
    return **host != '\0';
}

static int
oc_good_host (const char *host)
{
    if (*host == '-')
        return 0;
    for (const char *p = host; *p; p++)
        if (strchr ("'`\"$\\;&<>|(){}", *p) || isspace ((unsigned char) *p) || iscntrl ((unsigned char) *p))
            return 0;
    return 1;
}

static int
oc_good_user (const char *user)
{
    if (*user == '-')
        return 0;
    size_t n = strlen (user);
    for (const char *p = user; *p; p++)
        if (strchr ("'`\";&<>|(){}", *p) || (isspace ((unsigned char) *p) && !p[1]) ||
            iscntrl ((unsigned char) *p))
            return 0;
    return !n || user[n - 1] != '\\';
}

/* A list of jump hosts; the last one is where ssh goes first of all. */
static int
oc_good_jump (const char *text)
{
    for (const char *p = text;; p++) {
        size_t n = strcspn (p, ",");
        char *one = sk_dup (p, n), *user, *host;
        int port;
        if ((strchr (one, '/') && strncmp (one, "ssh://", 6)) || !oc_parse_place (one, &user, &host, &port))
            return 0;
        if (!oc_good_host (host)) {
            oc_say (OC_ERROR, "parse_jump: invalid hostname \"%s\"", host);
            return 0;
        }
        if (user && !oc_good_user (user)) {
            oc_say (OC_ERROR, "parse_jump: invalid username \"%s\"", user);
            return 0;
        }
        free (one);
        p += n;
        if (!*p)
            return 1;
    }
}

/* ---- lines ---- */

/* Host patterns are case sensitive and have only two metacharacters.
   Retry at the most recent star, without recursing for each possible match. */
static int
oc_pattern (const char *text, const char *pattern, size_t n)
{
    const char *end = pattern + n, *star = NULL, *retry = NULL;
    while (*text) {
        if (pattern < end && *pattern == '*') {
            star = ++pattern;
            retry = text;
        } else if (pattern < end && (*pattern == '?' || *pattern == *text)) {
            pattern++;
            text++;
        } else if (star) {
            pattern = star;
            text = ++retry;
        } else
            return 0;
    }
    while (pattern < end && *pattern == '*')
        pattern++;
    return pattern == end;
}

static int
oc_patterns (const char *text, const char *list)
{
    int match = 0;
    while (*list) {
        int negate = *list == '!';
        list += negate;
        size_t n = strcspn (list, ",");
        if (oc_pattern (text, list, n)) {
            if (negate)
                return 0;
            match = 1;
        }
        list += n;
        list += *list == ',';
    }
    return match;
}

/* Validate every entry, even after a match or when there are no interfaces. */
static int
oc_networks (const char *list)
{
    struct ifaddrs *all = NULL;
    int hit = 0;
    if (getifaddrs (&all))
        all = NULL;
    char *copy = sk_fmt ("%s", list), *rest = copy, *net;
    while ((net = strsep (&rest, ","))) {
        if (!*net) {
            oc_say (OC_ERROR, "addr_match_cidr_list: empty entry in list \"%.100s\"", copy);
            goto bad;
        }
        if (strlen (net) > INET6_ADDRSTRLEN + 3) {
            oc_say (OC_ERROR, "addr_match_cidr_list: list entry \"%.100s\" too long", net);
            goto bad;
        }
        int wrong = net[strspn (net, "0123456789abcdefABCDEF.:/")] != 0;
        if (wrong)
            oc_say (OC_ERROR, "addr_match_cidr_list: list entry \"%.100s\" contains invalid characters", net);
        char *slash = strchr (net, '/'), *end;
        if (slash)
            *slash = 0;
        int family = strchr (net, ':') ? AF_INET6 : AF_INET;
        int size = family == AF_INET ? 32 : 128;
        unsigned char want[16];
        struct in_addr v4;
        int valid = family == AF_INET ? inet_aton (net, &v4) : inet_pton (family, net, want);
        if (valid && family == AF_INET)
            memcpy (want, &v4, sizeof v4);
        long bits = size;
        if (slash) {
            *slash = '/';
            bits = strtol (slash + 1, &end, 10);
            valid &= end != slash + 1 && !*end && bits >= 0 && bits <= INT_MAX;
        }
        if (!valid || wrong) {
            oc_say (OC_ERROR, "Invalid network entry \"%.100s\"", net);
            goto bad;
        }
        int clean = bits <= size;
        for (int b = clean ? (int) bits : size; b < size; b++)
            clean &= !(want[b / 8] & (128 >> (b % 8)));
        if (!clean) {
            oc_say (OC_ERROR, "Inconsistent mask length for network \"%.100s\"", net);
            goto bad;
        }
        for (struct ifaddrs *a = all; a && !hit; a = a->ifa_next) {
            if (!a->ifa_addr || a->ifa_addr->sa_family != family || !(a->ifa_flags & IFF_UP))
                continue;
            const unsigned char *have = family == AF_INET ?
                (unsigned char *) &((struct sockaddr_in *) a->ifa_addr)->sin_addr :
                (unsigned char *) &((struct sockaddr_in6 *) a->ifa_addr)->sin6_addr;
            hit = 1;
            for (int b = 0; hit && b < bits; b++)
                hit = !((have[b / 8] ^ want[b / 8]) & (128 >> (b % 8)));
        }
    }
    goto done;
bad:
    hit = -1;
done:
    free (copy);
    if (all)
        freeifaddrs (all);
    return hit;
}

struct oc_place {
    const char *file;
    int line;                           /* 0: an option of the command line */
    int user;                           /* a file of the user */
    int depth;
    int inactive;                     /* syntax check only, even after Host */
};

static int oc_read_file (const char *path, int user, int depth, int *active, int must);

/* Say what is wrong with a line. */
#define oc_wrong(at, format, ...) \
    (oc_say (OC_ERROR, "%s line %d: " format, (at)->file, (at)->line, ##__VA_ARGS__), oc.wrong++, 0)

static char *
oc_lower (const char *text)
{
    char *low = sk_fmt ("%s", text);
    for (char *p = low; *p; p++)
        *p = tolower ((unsigned char) *p);
    return low;
}

/* What WORD counts as among CHOICES, or NULL. */
static char *
oc_choose (const char *word, const char *choices)
{
    size_t n = strlen (word);
    for (const char *p = choices; *p; p += strcspn (p, " "), p += *p == ' ') {
        size_t name = strcspn (p, "= "), all = strcspn (p, " ");
        if (name == n && !strncasecmp (p, word, n))
            return name == all ? sk_dup (p, n) : sk_dup (p + name + 1, all - name - 1);
    }
    return NULL;
}

static int
oc_shell_status (const char *command);

/* Whether the conditions of a Match line hold: 1, 0, or -1 for a wrong line. */
static int
oc_match (char **words, int n, const struct oc_place *at)
{
    int result = 1, attributes = 0;
    if (!n)
        return oc_say (OC_ERROR, "One or more attributes required for Match"), -1;
    for (int i = 0; i < n; i++) {
        char *name = words[i];
        int not = *name == '!', hit = 0;
        name += not;
        attributes++;
        if (!strcasecmp (name, "all")) {
            if (i != n - 1 || attributes > 2)
                return oc_say (OC_ERROR, "%s line %d: '%s' cannot be combined with other Match attributes",
                               at->file, at->line, words[i]), -1;
            hit = 1;
        } else if (!strcasecmp (name, "canonical") || !strcasecmp (name, "final")) {
            oc.wants_final |= !strcasecmp (name, "final");
            hit = oc.final_pass;
        } else {
            /* Only these attributes take the inline name=pattern form. */
            static const char *const inline_names[] = {
                "host", "originalhost", "user", "localuser", "localnetwork", "version", "tagged", "command", "exec"
            };
            char *eq = strchr (name, '=');
            const char *list = NULL, *subject = NULL, *host = oc_get (O_Hostname);
            if (eq)
                for (size_t j = 0; j < sizeof inline_names / sizeof *inline_names; j++) {
                    size_t len = strlen (inline_names[j]);
                    if (len == (size_t) (eq - name) && !strncasecmp (name, inline_names[j], len)) {
                        *eq = 0;
                        list = eq + 1;
                        break;
                    }
                }
            if (!list && i + 1 >= n)
                return oc_say (OC_ERROR, "%s line %d: missing argument for Match '%s'", at->file, at->line, words[i]), -1;
            if (!list)
                list = words[++i];
            int empty_ok = !strcasecmp (name, "tagged") || !strcasecmp (name, "command");
            if ((!*list && !empty_ok) || *list == '#')
                return oc_say (OC_ERROR, "Missing Match criteria for %s", name), -1;
            char *made = NULL;
            if (!strcasecmp (name, "host"))
                subject = host && !oc.final_pass ? (made = oc_expand (host, "h", 0)) : oc.name;
            else if (!strcasecmp (name, "originalhost"))
                subject = oc.given;
            else if (!strcasecmp (name, "user"))
                subject = oc_get (O_User) ? oc_get (O_User) : oc.me;
            else if (!strcasecmp (name, "localuser"))
                subject = oc.me;
            else if (!strcasecmp (name, "tagged"))
                subject = oc_get (O_Tag) ? oc_get (O_Tag) : "";
            else if (!strcasecmp (name, "command"))
                subject = oc.command ? oc.command : "";
            else if (!strcasecmp (name, "sessiontype"))
                subject = oc_is (O_SessionType, "none") ? "none" : oc_is (O_SessionType, "subsystem") ? "subsystem" :
                          oc.command && *oc.command ? "exec" : "shell";
            else if (!strcasecmp (name, "version"))
                subject = SC_VERSION;
            else if (!strcasecmp (name, "exec")) {
                if (result && !at->inactive) {
                    made = oc_expand (list, OC_SIGNS, 0);
                    hit = !oc_shell_status (made);
                }
            } else if (!strcasecmp (name, "localnetwork")) {
                hit = oc_networks (list);
                if (hit < 0)
                    return -1;
            } else
                return oc_say (OC_ERROR, "Unsupported Match attribute %s", name), -1;
            if (subject) {
                if (!strcasecmp (name, "host") || !strcasecmp (name, "originalhost")) {
                    char *low = oc_lower (subject), *patterns = oc_lower (list);
                    hit = oc_patterns (low, patterns);
                    free (low);
                    free (patterns);
                } else
                    hit = empty_ok && !*subject ? !*list : oc_patterns (subject, list);
            }
            free (made);
        }
        if (hit == not)
            result = 0;
    }
    return result;
}

/* Take in one option with its value. ACTIVE is 0 in a block for others. */
static int
oc_option_line (const char *line, const struct oc_place *at, int *active)
{
    line += strspn (line, " \t\f");
    size_t end = strlen (line);
    while (end && strchr (" \t\r\n\f", line[end - 1]))
        end--;
    if (!end || *line == '#')
        return 1;
    char *copy = sk_dup (line, end), *rest = copy + strcspn (copy, " \t="), *name = sk_dup (copy, rest - copy);
    rest += strspn (rest, " \t");
    if (*rest == '=')
        rest += 1 + strspn (rest + 1, " \t");
    int key = -1, n = 0, set = active ? *active : 1;
    for (int i = 0; i < OC_COUNT && key < 0; i++)
        if (!strcasecmp (name, oc_options[i].name))
            key = i;
    for (size_t i = 0; i < sizeof oc_aliases / sizeof *oc_aliases && key < 0; i++)
        if (!strcasecmp (name, oc_aliases[i].name))
            key = oc_aliases[i].key;
    char *low = oc_lower (name);
    if (!*rest)
        return oc_wrong (at, "no argument after keyword \"%s\"", low);
    if (key < 0) {
        const char *ignore = oc_get (O_IgnoreUnknown);
        if (ignore && sk_match_list (low, ignore, strlen (ignore)) == 1)
            return 1;
        oc_say (OC_ERROR, "%s: line %d: Bad configuration option: %s", at->file, at->line, low);
        oc.wrong++;
        char **check = ssh_option_words (rest, &n);
        if (!check)
            oc_say (OC_ERROR, "%s line %d: invalid quotes", at->file, at->line);
        free (check);
        return 0;
    }
    const struct oc_option *o = &oc_options[key];
    char **words = ssh_option_words (rest, &n);
    if (!words)
        return oc_wrong (at, "invalid quotes");
    if (o->kind == OK_IGNORED || o->kind == OK_UNSUPPORTED) {
        if (o->kind == OK_UNSUPPORTED)
            oc_say (OC_ERROR, "%s line %d: Unsupported option \"%s\"", at->file, at->line, low);
        return 1;
    }
    /* The words of the line that the option takes. */
    int used = 1;
    const char *word = n ? words[0] : "";
    char *value = NULL;
    /* A comment can consume all arguments. A quoted empty word still
       counts as one, and the diagnostic depends on the option type. */
    if (!*word) {
        if (o->kind == OK_YES || o->kind == OK_ONE_OF || key == O_AddKeysToAgent)
            oc_say (OC_ERROR, "%s line %d: missing argument.", at->file, at->line);
        if (o->kind == OK_NUMBER)
            return oc_wrong (at, "integer value missing.");
        if (o->kind == OK_TIME)
            return oc_wrong (at, "missing time value.");
        if (key == O_ForwardAgent)
            return oc_wrong (at, "missing argument.");
        if (key == O_ControlPersist || key == O_StreamLocalBindMask)
            return oc_wrong (at, "Missing %s argument.", o->name);
        if (o->kind == OK_WORD || o->kind == OK_PATH || o->kind == OK_NAMES || key == O_Port ||
            key == O_IdentityFile || key == O_CertificateFile || key == O_FingerprintHash || key == O_EscapeChar ||
            key == O_TunnelDevice || key == O_RekeyLimit || key == O_LocalForward || key == O_DynamicForward ||
            key == O_RemoteForward)
            return oc_wrong (at, "Missing argument.");
        if (!n) {
            if (key == O_SendEnv || key == O_SetEnv || key == O_CanonicalDomains || key == O_ChannelTimeout ||
                key == O_CanonicalizePermittedCNAMEs)
                oc_die ("%s line %d: no %s specified", at->file, at->line, low);
            if (key == O_PermitRemoteOpen)
                oc_die ("%s line %d: missing %s specification", at->file, at->line, low);
            if (key == O_ObscureKeystrokeTiming)
                return oc_wrong (at, "missing argument");
            if (key == O_LogLevel || key == O_SyslogFacility)
                word = "<NONE>";
            else if (o->kind == OK_YES || o->kind == OK_ONE_OF || key == O_IPQoS)
                word = "(null)";
        }
    }
    switch (o->kind) {
    case OK_YES:
    case OK_ONE_OF:
        value = oc_choose (word, o->kind == OK_YES ? "yes no true=yes false=no" : o->more);
        if (!value)
            return oc_wrong (at, "unsupported option \"%s\".", word);
        break;
    case OK_WORD:
    case OK_PATH:
        if (key == O_ForwardAgent || key == O_IdentityAgent) {
            char *check = oc_expand (word, NULL, 1);
            if (!check)
                return oc_wrong (at, "Invalid environment expansion %s.", word);
            free (check);
            if (word[0] == '$' && word[1] != '{' &&
                (!word[1] || word[1 + strspn (word + 1, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_")]))
                return oc_wrong (at, "Invalid environment name %s.", word);
        }
        if (key == O_ForwardAgent)
            value = oc_choose (word, "yes no true=yes false=no");
        if (!value)
            value = sk_fmt ("%s", word);
        break;
    case OK_LINE:
        if (key == O_VersionAddendum && strchr (rest, '\r'))
            oc_die ("%s line %d: Invalid %s argument", at->file, at->line, low);
        if (key == O_ProxyCommand && oc_text (O_ProxyJump))
            set = 0;
        value = sk_fmt ("%s", rest + strspn (rest, " \t="));
        used = n;
        break;
    case OK_WORDS:
    case OK_PATHS:
    case OK_ADD:
        if (key == O_IdentityFile || key == O_CertificateFile) {
            if (set && oc.value[key].n >= 100)
                return oc_wrong (at, "Too many %s files specified (max 100).",
                                 key == O_IdentityFile ? "identity" : "certificate");
            value = sk_fmt ("%s", word);
            break;
        }
        for (int i = 0; i < n; i++) {
            if (key == O_SendEnv && (!*words[i] || strchr (words[i], '=')))
                return oc_wrong (at, "Invalid environment name.");
            if (!*words[i] && key != O_CanonicalDomains)
                return oc_wrong (at, "keyword %s empty argument", low);
            if (set && !oc.value[key].n && i >= 32 && (key == O_GlobalKnownHostsFile || key == O_UserKnownHostsFile))
                return oc_wrong (at, "too many %s entries.", low);
            if (key != O_SendEnv && n > 1 && !strcasecmp (words[i], "none"))
                return oc_wrong (at, "keyword %s \"none\" argument must appear alone.", low);
            if (key != O_SendEnv && key != O_LogVerbose && !strcasecmp (words[i], "none"))
                strcpy (words[i], "none");
            if (key == O_CanonicalDomains && strcasecmp (words[i], "none")) {
                if (!*words[i])
                    return oc_wrong (at, "empty domain name");
                if (!isalnum ((unsigned char) words[i][0]) && words[i][0] != '_')
                    return oc_wrong (at, "domain name \"%.100s\" starts with invalid character", words[i]);
                for (char *p = words[i]; *p; p++) {
                    if (*p == '.' && p[1] == '.')
                        return oc_wrong (at, "domain name \"%.100s\" contains consecutive separators", words[i]);
                    if (!isalnum ((unsigned char) *p) && !strchr ("-._", *p))
                        return oc_wrong (at, "domain name \"%.100s\" contains invalid characters", words[i]);
                    *p = tolower ((unsigned char) *p);
                }
                size_t last = strlen (words[i]) - 1;
                if (words[i][last] == '.')
                    words[i][last] = 0;
            }
        }
        if (set && (o->kind == OK_ADD || !oc.value[key].n))
            for (int i = 0; i < n; i++) {
                if (key == O_SendEnv && words[i][0] == '-') {
                    /* Take back what an earlier setting names. */
                    struct oc_values *v = &oc.value[key];
                    int kept = 0;
                    for (int k = 0; k < v->n; k++)
                        if (!oc_pattern (v->v[k], words[i] + 1, strlen (words[i] + 1)))
                            v->v[kept++] = v->v[k];
                    v->n = kept;
                } else
                    oc_add (key, words[i]);
            }
        used = n;
        set = 0;
        break;
    case OK_NUMBER: {
        char *stop;
        errno = 0;
        long number = strtol (word, &stop, 10);
        if (stop == word || *stop || isspace ((unsigned char) *word))
            return oc_wrong (at, "integer value invalid.");
        if (number < 0 || number > INT_MAX || errno)
            return oc_wrong (at, "integer value too %s.", number < 0 ? "small" : "large");
        value = sk_fmt ("%ld", number);
        break;
    }
    case OK_TIME: {
        long seconds = strcmp (word, "none") ? oc_time (word) : -2;
        if (seconds == -1)
            return oc_wrong (at, "invalid time value.");
        if (seconds >= 0)
            value = sk_fmt ("%ld", seconds);
        break;
    }
    case OK_NAMES: {
        int less = *word == '-' && key != O_GSSAPIKexAlgorithms;
        const char *plain = word + (less || *word == '+' || *word == '^');
        char *known = less ? sk_fmt ("%s", "") : oc_filter (plain, oc_all_names (key), key == O_Ciphers || key == O_MACs ||
                                                      key == O_KexAlgorithms || key == O_GSSAPIKexAlgorithms ? 1 : key == O_CASignatureAlgorithms ? 3 : 2);
        if (!known || (!*plain && !less)) {
            if (key == O_KexAlgorithms || key == O_GSSAPIKexAlgorithms) {
                const char *p = plain;
                while (oc_in_list (p, strcspn (p, ","), oc_all_names (key)))
                    p += strcspn (p, ",") + 1;
                oc_say (OC_ERROR, "Unsupported KEX algorithm \"%.*s\"", (int) strcspn (p, ","), p);
                return key == O_KexAlgorithms ? oc_wrong (at, "Bad SSH2 KexAlgorithms '%s'.", word) :
                       oc_wrong (at, "Bad GSSAPI KexAlgorithms '%s'.", word);
            }
            return key == O_Ciphers ? oc_wrong (at, "Bad SSH2 cipher spec '%s'.", word) :
                   key == O_MACs ? oc_wrong (at, "Bad SSH2 MAC spec '%s'.", word) :
                   oc_wrong (at, "Bad key types '%s'.", word);
        }
        char *whole = less ? sk_fmt ("%s", word) : sk_fmt ("%.*s%s", (int) (plain - word), word, known);
        value = oc_combine (whole, o->usual);
        free (whole);
        free (known);
        break;
    }
    case OK_OTHER:
        switch (key) {
        case O_Port: {
            int port = ssh_option_port (word);
            if (!port)
                return oc_wrong (at, "Bad port '%s'.", word);
            value = sk_fmt ("%d", port);
            break;
        }
        case O_FingerprintHash:
            value = oc_choose (word, "MD5 SHA1 SHA256 SHA384 SHA512");
            if (!value)
                return oc_wrong (at, "Invalid hash algorithm \"%s\".", word);
            break;
        case O_LogLevel:
            value = oc_choose (word, "quiet=SILENT silent=SILENT fatal=FATAL error=ERROR info=INFO verbose=VERBOSE "
                               "debug=DEBUG debug1=DEBUG debug2=DEBUG2 debug3=DEBUG3");
            if (!value)
                return oc_wrong (at, "unsupported log level '%s'", word);
            break;
        case O_SyslogFacility:
            value = oc_choose (word, "DAEMON USER AUTH AUTHPRIV LOCAL0 LOCAL1 LOCAL2 LOCAL3 LOCAL4 LOCAL5 LOCAL6 LOCAL7");
            if (!value)
                return oc_wrong (at, "unsupported log facility '%s'", word);
            break;
        case O_ObscureKeystrokeTiming:
            if (!strncmp (word, "interval:", 9)) {
                char *stop;
                long gap = strtol (word + 9, &stop, 10);
                if (!word[9])
                    return oc_wrong (at, "integer value missing.");
                if (stop == word + 9 || *stop)
                    return oc_wrong (at, "integer value invalid.");
                if (gap < 0 || gap > INT_MAX)
                    return oc_wrong (at, "integer value too %s.", gap < 0 ? "small" : "large");
                if (gap == 0 || gap > 1000)
                    return oc_wrong (at, "value out of range.");
                value = gap == 20 ? sk_fmt ("yes") : sk_fmt ("%ld", gap);
            } else if (!strcmp (word, "yes") || !strcmp (word, "true"))
                value = sk_fmt ("yes");
            else if (!strcmp (word, "no") || !strcmp (word, "false"))
                value = sk_fmt ("no");
            else
                return oc_wrong (at, "unsupported argument \"%s\"", word);
            if (n > 1)
                return oc_wrong (at, "invalid arguments");
            break;
        case O_DynamicForward:
        case O_LocalForward:
        case O_RemoteForward: {
            char *spec;
            if (key == O_LocalForward && (n < 2 || !*words[1]))
                return oc_wrong (at, "Missing target argument.");
            int target = key != O_DynamicForward && n > 1 && *words[1];
            if (key != O_DynamicForward && n > 1)
                used = 2;
            spec = target ? sk_fmt ("%s:%s", word, words[1]) : sk_fmt ("%s", word);
            int good = oc_add_forward (spec, !target, key == O_RemoteForward, set);
            free (spec);
            if (!good)
                return oc_wrong (at, "Bad forwarding specification.");
            set = 0;
            break;
        }
        case O_SetEnv:
            for (int i = 0; i < n; i++)
                if (!strchr (words[i], '='))
                    return oc_wrong (at, "Invalid SetEnv.");
            for (int i = 0, first = !oc.value[key].n; i < n && set && first; i++) {
                size_t len = strcspn (words[i], "=") + 1;
                int duplicate = 0;
                for (int j = 0; j < i; j++)
                    if (!strncmp (words[j], words[i], len))
                        duplicate = 1;
                if (!duplicate)
                    oc_add (key, words[i]);
            }
            used = n;
            set = 0;
            break;
        case O_ChannelTimeout:
        case O_PermitRemoteOpen:
        case O_CanonicalizePermittedCNAMEs: {
            int first = !oc.value[key].n;
            for (int i = 0; i < n; i++) {
                const char *w = key == O_CanonicalizePermittedCNAMEs ? oc_lower (words[i]) : words[i];
                int one = !strcasecmp (w, "none") || (key == O_PermitRemoteOpen && !strcasecmp (w, "any"));
                if (one && n != 1)
                    return oc_wrong (at, "keyword %s \"%s\" argument must appear alone.", low,
                                     key == O_PermitRemoteOpen ? w : "none");
                if (one) {
                    if (key == O_ChannelTimeout)
                        w = "none";
                } else if (key == O_CanonicalizePermittedCNAMEs && !strcmp (w, "*"))
                    w = "*:*";
                else if (key == O_ChannelTimeout) {
                    const char *eq = strchr (w, '=');
                    if (!eq || eq == w || oc_time (eq + 1) < 0)
                        oc_die ("%s line %d: invalid channel timeout %s", at->file, at->line, w);
                } else if (key == O_CanonicalizePermittedCNAMEs) {
                    const char *colon = strchr (w, ':');
                    if (!colon || !colon[1])
                        return oc_wrong (at, "Invalid permitted CNAME \"%s\"", w);
                } else {
                    const char *colon = strrchr (w, ':');
                    const char *end = *w == '[' ? strchr (w, ']') : NULL;
                    if (strchr (w, '/') || (*w == '[' && (!end || (end[1] && end[1] != ':'))))
                        oc_die ("%s line %d: missing host in %s", at->file, at->line, low);
                    if (!colon || (end ? end + 1 != colon : strchr (w, ':') != colon) ||
                        (!ssh_option_port (colon + 1) && strcmp (colon + 1, "*")))
                        oc_die ("%s line %d: bad port number in %s", at->file, at->line, low);
                }
                if (set && first)
                    oc_add (key, w);
            }
            used = n;
            set = 0;
            break;
        }
        case O_AddKeysToAgent: {
            char *choice = oc_choose (word, "true false yes=true no=false ask confirm");
            if (choice && !strcmp (choice, "confirm") && n > 1) {
                if (oc_time (words[1]) < 0)
                    return oc_wrong (at, "invalid time value.");
                if (oc_time (words[1])) {
                    free (choice);
                    choice = sk_fmt ("confirm %ld", oc_time (words[1]));
                }
                used = 2;
            }
            if (!choice && n == 1 && oc_time (word) >= 0)
                choice = oc_time (word) ? sk_fmt ("%ld", oc_time (word)) : sk_fmt ("true");
            if (!choice || (used < n && strncmp (choice, "confirm", 7)))
                return oc_wrong (at, "unsupported option");
            value = choice;
            break;
        }
        case O_TunnelDevice:
            if (!(value = oc_tunnel (word)))
                return oc_wrong (at, "Bad tun device.");
            break;
        case O_ControlPersist: {
            value = !strcmp (word, "yes") || !strcmp (word, "true") ? sk_fmt ("yes") :
                    !strcmp (word, "no") || !strcmp (word, "false") ? sk_fmt ("no") : NULL;
            long seconds = value ? 0 : oc_time (word);
            if (!value && seconds < 0)
                return oc_wrong (at, "Bad ControlPersist argument.");
            if (!value)
                value = seconds ? sk_fmt ("%ld", seconds) : sk_fmt ("yes");
            break;
        }
        case O_EscapeChar: {
            if (oc_escape (word) == -2)
                return oc_wrong (at, "Bad escape character.");
            value = sk_fmt ("%s", word);
            break;
        }
        case O_IPQoS: {
            static const char names[] = "af11 af12 af13 af21 af22 af23 af31 af32 af33 af41 af42 af43 cs0 cs1 cs2 cs3 "
                "cs4 cs5 cs6 cs7 ef le lowdelay=none throughput=none reliability=none none";
            char *q[2];
            for (int i = 0; i < 2; i++) {
                const char *w = i && n > 1 ? words[1] : word;
                char *stop;
                q[i] = oc_choose (w, names);
                long number = q[i] ? 0 : strtol (w, &stop, 10);
                if (!q[i] && (stop == w || *stop || number < 0 || number > 255))
                    return oc_wrong (at, "Bad IPQoS value: %s", w);
                if (!q[i]) {
                    int group = number / 32, part = number % 32;
                    if (!part)
                        q[i] = sk_fmt ("cs%d", group);
                    else if (group >= 1 && group <= 4 && (part == 8 || part == 16 || part == 24))
                        q[i] = sk_fmt ("af%d%d", group, part / 8);
                    else if (number == 4 || number == 184)
                        q[i] = sk_fmt ("%s", number == 4 ? "le" : "ef");
                    else
                        q[i] = sk_fmt ("0x%02lx", (unsigned long) number);
                }
            }
            used = n > 1 ? 2 : 1;
            value = sk_fmt ("%s %s", q[0], q[1]);
            free (q[0]);
            free (q[1]);
            break;
        }
        case O_RekeyLimit: {
            long long bytes = 0;
            long seconds = 0;
            if (strcmp (word, "default")) {
                int error = ssh_scaled (word, &bytes);
                if (error)
                    return oc_wrong (at, "Bad number '%s': %s", word, strerror (error));
                if (bytes && bytes < 16)
                    return oc_wrong (at, "RekeyLimit too small");
            }
            if (n > 1) {
                seconds = strcmp (words[1], "none") ? oc_time (words[1]) : 0;
                if (seconds < 0)
                    return oc_wrong (at, "invalid time value.");
                used = 2;
            }
            /* The first byte limit and first explicit interval win independently. */
            if (set && n > 1 && strcmp (words[1], "none") && !oc.rekey_time_set) {
                oc.rekey_time_set = 1;
                if (oc.value[key].n) {
                    bytes = strtoll (oc_get (key), NULL, 10);
                    oc_drop (key);
                }
            }
            value = sk_fmt ("%lld %ld", bytes, seconds);
            break;
        }
        case O_StreamLocalBindMask: {
            char *stop;
            long mask = strtol (word, &stop, 8);
            if (stop == word || mask < 0 || mask > 0777 || *stop)
                return oc_wrong (at, "Bad mask.");
            value = sk_fmt ("0%lo", (unsigned long) mask);
            break;
        }
        case O_ProxyJump:
            used = n;
            value = sk_dup (rest, strcspn (rest, " \t#"));
            if (strcasecmp (value, "none") && !oc_good_jump (value))
                return oc_wrong (at, "Invalid ProxyJump \"%s\"", rest);
            if (oc.value[O_ProxyCommand].n)
                set = 0;
            break;
        case O_Host:
        case O_Match: {
            if (!at->line)
                oc_die ("Host directive not supported as a command-line option");
            int hit = 0;
            if (key == O_Host) {
                for (int i = 0; i < n; i++) {
                    if (!*words[i])
                        return oc_wrong (at, "keyword %s empty argument", low);
                    int not = words[i][0] == '!';
                    if (oc_pattern (oc.name, words[i] + not, strlen (words[i] + not))) {
                        if (!hit)
                            word = words[i];
                        hit = !not;
                        if (not)
                            break;
                    }
                }
            } else {
                oc_say (OC_DEBUG2, "checking match for '%s' host %s originally %s", rest, oc.name, oc.given);
                hit = oc_match (words, n, at);
                if (hit < 0)
                    return oc_wrong (at, "Bad Match condition");
                oc_say (OC_DEBUG2, "match %sfound", hit ? "" : "not ");
            }
            *active = hit && !at->inactive;
            if (*active && key == O_Host)
                oc_say (OC_DEBUG, "%s line %d: Applying options for %.100s", at->file, at->line, word);
            used = n;
            set = 0;
            break;
        }
        case O_Include:
            if (!at->line)
                oc_die ("Include directive not supported as a command-line option");
            for (int i = 0; i < n; i++) {
                char *expanded = oc_expand (words[i], OC_SIGNS, 1);
                char *pattern = expanded[0] == '/' ? sk_fmt ("%s", expanded) : expanded[0] == '~' ?
                    oc_tilde (expanded) : at->user ? sk_fmt ("%s/.ssh/%s", oc.home, expanded) :
                    sk_fmt ("/etc/ssh/%s", expanded);
                free (expanded);
                glob_t found;
                if (!glob (pattern, 0, NULL, &found))
                    for (size_t k = 0; k < found.gl_pathc; k++) {
                        if (at->depth >= 16)
                            oc_die ("Too many recursive configuration includes");
                        int inner = set;
                        oc_read_file (found.gl_pathv[k], at->user, at->depth + 1, &inner, 0);
                    }
                globfree (&found);
                free (pattern);
            }
            used = n;
            set = 0;
            break;
        }
    }
    if (used < n)
        return oc_wrong (at, "keyword %s extra arguments at end of line", low);
    if (set && value) {
        if (o->kind == OK_ADD)
            oc_add (key, value);
        else
            oc_put (key, value);
    }
    free (words);
    free (value);
    free (copy);
    free (name);
    free (low);
    return 1;
}

/* Read a file of options. Returns 0 when it cannot be opened. */
static int
oc_read_file (const char *path, int user, int depth, int *active, int must)
{
    FILE *file = fopen (path, "re");
    if (!file)
        return 0;
    struct stat st;
    if (user && !must && !fstat (fileno (file), &st) &&
        ((st.st_uid && st.st_uid != getuid ()) || st.st_mode & 022))
        oc_die ("Bad owner or permissions on %s", path);
    oc_say (OC_DEBUG, "Reading configuration data %s", path);
    struct oc_place at = { .file = path, .user = user, .depth = depth, .inactive = !*active };
    char *line = NULL;
    size_t room = 0;
    int before = oc.wrong;
    while (getline (&line, &room, file) >= 0) {
        at.line++;
        oc_option_line (line, &at, active);
    }
    free (line);
    fclose (file);
    if (oc.wrong > before)
        oc_die ("%s: terminating, %d bad configuration options", path, oc.wrong - before);
    return 1;
}

/* An option of the command line: any fault ends ssh. */
static void
oc_option (const char *text)
{
    struct oc_place at = { .file = "command-line" };
    if (!oc_option_line (text, &at, NULL))
        oc_end (255);
}

static void
oc_read_files (const char *file)
{
    int active = 1;
    if (file) {
        if (strcasecmp (file, "none") && !oc_read_file (file, 1, 0, &active, 1))
            oc_die ("Can't open user config file %s: %s", file, strerror (errno));
        return;
    }
    char *path = sk_fmt ("%s/.ssh/config", oc.home);
    oc_read_file (path, 1, 0, &active, 0);
    free (path);
    active = 1;
    oc_read_file ("/etc/ssh/ssh_config", 0, 0, &active, 0);
}

/* ---- -G ---- */

static void
oc_list (void)
{
    printf ("host %s\nuser %s\nhostname %s\n", oc.given, oc.user, oc.host);
    for (int i = 0; i <= O_ProxyJump; i++) {
        const struct oc_option *o = &oc_options[i];
        const struct oc_values *v = &oc.value[i];
        char *name = oc_lower (o->name);
        if (i == O_EscapeChar) {
            oc_show_escape ();
            free (name);
            continue;
        }
        if (i == O_CanonicalizePermittedCNAMEs) {
            free (name);
            name = sk_fmt ("canonicalizePermittedcnames");
        }
        if (i == O_LocalForward || i == O_RemoteForward || i == O_DynamicForward) {
            const struct oc_forwards *list = i == O_RemoteForward ? &oc.remote : &oc.local;
            for (int j = 0; j < list->n; j++) {
                const struct oc_forward *f = &list->v[j];
                /* A local forwarding to a path shows as a dynamic one as well. */
                if ((i == O_DynamicForward && !f->dynamic && f->to_port != -1) ||
                    (i == O_LocalForward && f->dynamic))
                    continue;
                char *from = oc_forward_side (f->listen, f->listen_port);
                printf ("%s %s", name, from);
                free (from);
                if (i != O_DynamicForward) {
                    char *to = f->dynamic ? sk_fmt ("[socks]:0") : oc_forward_side (f->to, f->to_port);
                    printf (" %s", to);
                    free (to);
                }
                putchar ('\n');
            }
        } else if (o->kind == OK_ADD || i == O_SetEnv)
            for (int j = 0; j < v->n; j++)
                printf ("%s %s\n", name, v->v[j]);
        else if (o->kind == OK_PATHS || o->kind == OK_WORDS || o->kind == OK_OTHER) {
            if (!v->n && !o->usual)
                ;
            else if (!v->n) {
                char *usual = sk_fmt ("%s", o->usual);
                printf ("%s", name);
                for (char *p = strtok (usual, "\n"); p; p = strtok (NULL, "\n")) {
                    char *shown = o->kind == OK_PATHS ? oc_path (p) : sk_fmt ("%s", p);
                    printf (" %s", shown);
                    free (shown);
                }
                putchar ('\n');
                free (usual);
            } else if (i == O_ProxyJump) {
                const char *jump = oc_text (i), *last = jump ? strrchr (jump, ',') : NULL;
                char *user, *host, number[16] = "";
                int port;
                last = last ? last + 1 : jump;
                if (jump && oc_parse_place (last, &user, &host, &port)) {
                    int numeric = strchr (host, ':') || !host[strspn (host, "0123456789.")];
                    if (port > 0)
                        snprintf (number, sizeof number, ":%d", port);
                    printf ("%s %.*s%s%s%s%s%s%s\n", name, (int) (last - jump), jump, user ? user : "", user ? "@" : "",
                            numeric ? "[" : "", host, numeric ? "]" : "", number);
                }
            }
            else {
                printf ("%s", name);
                for (int j = 0; j < v->n && (j == 0 || i != O_LogVerbose); j++)
                    printf (" %s", v->v[j]);
                putchar ('\n');
            }
        } else {
            const char *value = oc_get (i);
            int may_be_none = i == O_GSSAPIClientIdentity || i == O_GSSAPIServerIdentity || i == O_BindAddress ||
                i == O_BindInterface || i == O_HostKeyAlias || i == O_IdentityAgent || i == O_IgnoreUnknown ||
                i == O_KbdInteractiveDevices || i == O_PreferredAuthentications || i == O_XAuthLocation ||
                i == O_Tag || i == O_ConnectTimeout || i == O_SessionType || i == O_ForwardAgent;
            if (i == O_VersionAddendum && v->n)
                printf ("%s %s\n", name, strcasecmp (value, "none") ? value : "");
            else if (value && (may_be_none || strcasecmp (value, "none")))
                printf ("%s %s\n", name, value);
        }
        free (name);
    }
}

#endif
