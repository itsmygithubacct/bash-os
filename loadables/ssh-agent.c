/* SPDX-License-Identifier: MIT AND SSH-OpenSSH AND BSD-2-Clause */
/* Constraint checks and message framing adapted from OpenSSH 10.0p1 ssh-agent.c,
   changed for Bash OS. */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * The authentication agent program.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 *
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
/* ssh-agent - hold private keys for ssh and sign with them.
 *
 * Takes the options of the ssh-agent of OpenSSH 10.0. Written for bash-os
 * from the manual, the published description of the protocol
 * (draft-ietf-sshm-ssh-agent) and what the command was seen to do. The keys
 * are read by ssh-private.h and used by the bundled libssh.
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

#include <dirent.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "loadables.h"
#include "run-apart.h"
#include "shim-prog-name.h"
#include "ssh-private.h"
#include "ssh-agent-messages.h"
#include "ssh-time.h"

#define AG_MESSAGE (256 * 1024)
#define AG_CLIENTS 512

struct ag_key {
    struct ag_key *next;
    struct sp_key key;                  /* public may be a certificate */
    ssh_key made;                       /* for libssh */
    long long until;                    /* in milliseconds; 0: for ever */
    int confirm;
};

struct ag_client { int fd; struct sp_bytes in, out; };

static struct {
    struct ag_key *keys;
    struct ag_client *clients[AG_CLIENTS];
    int clients_n, listener, debug, foreground, hash;
    char *path, *folder;
    char *remove;                       /* the path from /, where the agent is */
    long life;
    pid_t parent;                       /* the command that we live for */
    int locked, wrong;
    long long blocked;                  /* no password is tried before that */
    unsigned char salt[16], lock[32];
} ag;

static volatile sig_atomic_t ag_signal, ag_forget;

static void
ag_note_signal (int number)
{
    if (number == SIGUSR1)
        ag_forget = 1;
    else
        ag_signal = number;
}

static void __attribute__ ((format (printf, 1, 2)))
ag_say (const char *format, ...)
{
    va_list args;
    va_start (args, format);
    vfprintf (stderr, format, args);
    va_end (args);
    fputs ("\r\n", stderr);
    fflush (stderr);
}

static void __attribute__ ((noreturn))
ag_usage (void)
{
    fflush (stdout);
    fputs ("usage: ssh-agent [-c | -s] [-Dd] [-a bind_address] [-E fingerprint_hash]\n"
           "                 [-O option] [-P allowed_providers] [-t life]\n"
           "       ssh-agent [-a bind_address] [-E fingerprint_hash] [-O option]\n"
           "                 [-P allowed_providers] [-t life] command [arg ...]\n"
           "       ssh-agent [-c | -s] -k\n", stderr);
    _exit (1);
}

static long long
ag_now (void)
{
    struct timespec t;
    clock_gettime (CLOCK_BOOTTIME, &t);
    return t.tv_sec * 1000LL + t.tv_nsec / 1000000;
}

/* ---- the keys ---- */

static void
ag_drop (struct ag_key **at)
{
    struct ag_key *k = *at;
    *at = k->next;
    sp_key_drop (&k->key);
    ssh_key_free (k->made);
    free (k);
}

static void
ag_drop_all (void)
{
    while (ag.keys)
        ag_drop (&ag.keys);
}

static struct ag_key **
ag_find (const unsigned char *blob, size_t n)
{
    struct ag_key **at = &ag.keys;
    while (*at && ((*at)->key.public.n != n || memcmp ((*at)->key.public.p, blob, n)))
        at = &(*at)->next;
    return *at ? at : NULL;
}

/* Forget the keys whose time is over. Returns when the next one ends, or 0. */
static long long
ag_expire (void)
{
    long long now = ag_now (), first = 0;
    for (struct ag_key **at = &ag.keys; *at;) {
        long long until = (*at)->until;
        if (until && until <= now) {
            ag_drop (at);
            continue;
        }
        if (until && (!first || until < first))
            first = until;
        at = &(*at)->next;
    }
    return first;
}

/* A key as SA_ADD has it: the type and its private fields; with a
   certificate, that and the fields that are not in it. *AT is moved behind. */
static int
ag_take_key (const unsigned char *p, size_t n, size_t *at, struct sp_key *key)
{
    size_t start = *at, len;
    const unsigned char *f = sk_field (p, n, at, &len);
    char type[80];
    if (!f || !len || len >= sizeof type || memchr (f, 0, len))
        return 0;
    memcpy (type, f, len);
    type[len] = '\0';
    if (!sk_is_cert (type)) {
        int fields = !strcmp (type, "ssh-rsa") ? 6 : !strcmp (type, "ssh-ed25519") ? 2 : !strncmp (type, "ecdsa-sha2-nistp", 16) ? 3 : 0;
        if (!fields)
            return 0;
        while (fields--)
            if (!sk_field (p, n, at, &len))
                return 0;
        sp_put (&key->private, p + start, *at - start);
        return sp_make_public (key) && sp_check_public (key->public.p, key->public.n) == SP_OK;
    }
    if (!(f = sk_field (p, n, at, &len)) || sp_check_public (f, len) != SP_OK)
        return 0;
    struct sp_bytes plain = { 0 };
    sp_plain (f, len, &plain);
    char *inner = sk_algorithm (plain.p, plain.n), *outer = sk_algorithm (f, len);
    size_t name = inner ? strlen (inner) : 0;
    const unsigned char *part[4];
    size_t part_n[4];
    int good = inner && outer && !strcmp (outer, type) && strncmp (inner, "sk-", 3), fields = 0;
    if (good) {
        fields = !strcmp (inner, "ssh-rsa") ? 4 : !strcmp (inner, "ssh-ed25519") ? 2 : 1;
        for (int i = 0; i < fields && good; i++)
            good = (part[i] = sk_field (p, n, at, &part_n[i])) != NULL;
    }
    if (good) {
        sp_put_string (&key->private, inner, name);
        if (fields == 4) {
            /* In a public key the exponent comes first. */
            size_t e_n = 0, n_n = 0;
            const unsigned char *e = sp_string (plain.p, plain.n, 1, &e_n), *modulus = sp_string (plain.p, plain.n, 2, &n_n);
            good = e && modulus;
            if (good) {
                sp_put_string (&key->private, modulus, n_n);
                sp_put_string (&key->private, e, e_n);
            }
        } else if (fields == 1)
            sp_put (&key->private, plain.p + 4 + name, plain.n - 4 - name);
        for (int i = 0; i < fields && good; i++)
            sp_put_string (&key->private, part[i], part_n[i]);
        /* The private key has to be the one of the certificate. */
        good = good && sp_make_public (key) && key->public.n == plain.n && !memcmp (key->public.p, plain.p, plain.n);
        key->public.n = 0;
        sp_put (&key->public, f, len);
    }
    free (inner);
    free (outer);
    sp_drop (&plain);
    return good;
}

static int
ag_sign_with (ssh_key made, const char *type, unsigned flags, const void *data, size_t n, struct sp_bytes *out)
{
    int hash = !strncmp (type, "ssh-rsa", 7) ? (flags & SA_SHA256 ? KG_SHA256 : flags & SA_SHA512 ? KG_SHA512 : KG_SHA1)
        : strstr (type, "nistp256") ? KG_SHA256 : strstr (type, "nistp384") ? KG_SHA384 : strstr (type, "nistp521") ? KG_SHA512 : KG_AUTO;
    kg_signature signature = pki_sign_data (made, hash, data, n);
    ssh_string blob = NULL;
    int good = signature && ssh_pki_export_signature_blob (signature, &blob) == SSH_OK;
    if (good)
        sp_put (out, ssh_string_data (blob), ssh_string_len (blob));
    ssh_string_free (blob);
    ssh_signature_free (signature);
    return good;
}

static int
ag_add (const unsigned char *p, size_t n)
{
    struct sp_key key = { 0 };
    size_t at = 1, len;
    unsigned long life = 0;
    int have_life = 0;
    int confirm = 0, good = ag_take_key (p, n, &at, &key);
    const unsigned char *comment = good ? sk_field (p, n, &at, &len) : NULL;
    good = comment && !memchr (comment, 0, len);
    if (good)
        key.comment = sk_dup ((const char *) comment, len);
    /* Check trailing constraints on either form of the add request. */
    while (good && at < n) {
        int kind = p[at++];
        if (kind == SA_LIFETIME && !have_life && n - at >= 4) {
            have_life = 1;
            life = sp_number (p + at, 4);
            at += 4;
        } else if (kind == SA_CONFIRM && !confirm)
            confirm = 1;
        else
            /* A limit that we do not know must not be ignored. */
            good = 0;
    }
    ssh_key made = good ? sp_for_libssh (&key) : NULL;
    if (made) {
        /* A private half that does not fit the public one is of no use. */
        struct sp_bytes signature = { 0 };
        char *type = sk_algorithm (key.private.p, key.private.n);
        good = type && ag_sign_with (made, type, SA_SHA256, "bash-os", 7, &signature)
            && sp_verify (&key.public, signature.p, signature.n, "bash-os", 7);
        free (type);
        sp_drop (&signature);
    } else
        good = 0;
    if (!good) {
        ssh_key_free (made);
        sp_key_drop (&key);
        return 0;
    }
    struct ag_key **at_old = ag_find (key.public.p, key.public.n), *k = at_old ? *at_old : calloc (1, sizeof *k);
    if (!k)
        _exit (255);
    if (at_old) {
        sp_key_drop (&k->key);
        ssh_key_free (k->made);
    } else {
        struct ag_key **end = &ag.keys;
        while (*end)
            end = &(*end)->next;
        *end = k;
    }
    k->key = key;
    k->made = made;
    k->confirm = confirm;
    if (!have_life)
        life = ag.life;
    k->until = have_life || life ? ag_now () + life * 1000LL : 0;
    return 1;
}

/* ---- requests ---- */

/* Ask with the program of SSH_ASKPASS; an answer of nothing or yes allows it. */
static int
ag_allowed (const struct ag_key *k)
{
    const char *program = getenv ("SSH_ASKPASS"), *require = getenv ("SSH_ASKPASS_REQUIRE");
    if (!(require && !strcasecmp (require, "force")) &&
        ((require && !strcasecmp (require, "never")) || !(getenv ("DISPLAY") || getenv ("WAYLAND_DISPLAY"))))
        return 0;
    struct sp_bytes plain = { 0 };
    sp_plain (k->key.public.p, k->key.public.n, &plain);
    char *print = sk_fingerprint (plain.p, plain.n, ag.hash);
    char *question = sk_fmt ("Allow use of key %s?\nKey fingerprint %s.", k->key.comment, print);
    char *answer = sk_ask_program (program && *program ? program : "/usr/bin/ssh-askpass", question, SK_CONFIRM);
    int good = answer && (!*answer || !strcasecmp (answer, "yes"));
    sk_forget (answer);
    free (question);
    free (print);
    sp_drop (&plain);
    return good;
}

static int
ag_sign (const unsigned char *p, size_t n, struct sp_bytes *reply)
{
    size_t at = 1, blob_n, data_n;
    const unsigned char *blob = sk_field (p, n, &at, &blob_n), *data = blob ? sk_field (p, n, &at, &data_n) : NULL;
    if (!data || n - at < 4)
        return 0;
    struct ag_key **found = ag_find (blob, blob_n);
    if (!found || ((*found)->confirm && !ag_allowed (*found)))
        return 0;
    struct sp_bytes signature = { 0 };
    char *type = sk_algorithm ((*found)->key.private.p, (*found)->key.private.n);
    int good = type && ag_sign_with ((*found)->made, type, sp_number (p + at, 4), data, data_n, &signature);
    if (good) {
        sp_put_number (reply, SA_SIGNATURE, 1);
        sp_put_string (reply, signature.p, signature.n);
    }
    free (type);
    sp_drop (&signature);
    return good;
}

static int
ag_mark (const unsigned char *secret, size_t n, unsigned char out[32])
{
    return bcrypt_pbkdf ((const char *) secret, n, ag.salt, sizeof ag.salt, out, 32, 4) == 0;
}

static int
ag_lock (const unsigned char *p, size_t n, int lock)
{
    size_t at = 1, len;
    const unsigned char *secret = sk_field (p, n, &at, &len);
    if (!secret || !len || lock == ag.locked)
        return 0;
    if (lock) {
        if (!sk_random (ag.salt, sizeof ag.salt))
            return 0;
        if (!ag_mark (secret, len, ag.lock)) {
            explicit_bzero (ag.lock, sizeof ag.lock);
            return 0;
        }
        ag.locked = 1;
        ag.wrong = 0;
        return 1;
    }
    /* Each wrong password makes the next one wait longer. */
    if (ag_now () < ag.blocked)
        return 0;
    unsigned char mark[32], other = 0;
    if (!ag_mark (secret, len, mark)) {
        explicit_bzero (mark, sizeof mark);
        return 0;
    }
    for (size_t i = 0; i < sizeof mark; i++)
        other |= mark[i] ^ ag.lock[i];
    explicit_bzero (mark, sizeof mark);
    if (other) {
        ag.wrong += ag.wrong < 100;
        ag.blocked = ag.wrong > 1 ? ag_now () + 100LL * ag.wrong : 0;
        return 0;
    }
    ag.locked = 0;
    explicit_bzero (ag.lock, sizeof ag.lock);
    return 1;
}

static void
ag_answer (const unsigned char *p, size_t n, struct sp_bytes *reply)
{
    size_t at = 1, len;
    const unsigned char *blob;
    int kind = n ? *p : 0, good = 0;
    struct ag_key **found;
    if (ag.debug)
        ag_say ("debug1: process_message: type %d", kind);
    ag_expire ();
    if (ag.locked && kind != SA_UNLOCK && kind != SA_LIST)
        kind = 0;
    switch (kind) {
    case SA_LIST: {
        int count = 0;
        for (struct ag_key *k = ag.keys; k && !ag.locked; k = k->next)
            count++;
        sp_put_number (reply, SA_KEYS, 1);
        sp_put_number (reply, count, 4);
        for (struct ag_key *k = ag.keys; k && !ag.locked; k = k->next) {
            sp_put_string (reply, k->key.public.p, k->key.public.n);
            sp_put_text (reply, k->key.comment);
        }
        return;
    }
    case SA_SIGN:
        if (ag_sign (p, n, reply))
            return;
        break;
    case SA_ADD:
    case SA_ADD_LIMITED:
        good = ag_add (p, n);
        break;
    case SA_REMOVE:
        if ((blob = sk_field (p, n, &at, &len)) && (found = ag_find (blob, len))) {
            ag_drop (found);
            good = 1;
        }
        break;
    case SA_REMOVE_ALL:
    case SA_OLD_REMOVE_ALL:
        ag_drop_all ();
        good = 1;
        break;
    case SA_LOCK:
    case SA_UNLOCK:
        good = ag_lock (p, n, kind == SA_LOCK);
        break;
    }
    reply->n = 0;
    sp_put_number (reply, good ? SA_SUCCESS : SA_FAILURE, 1);
}

/* ---- clients ---- */

static void
ag_hang_up (int i)
{
    close (ag.clients[i]->fd);
    sp_drop (&ag.clients[i]->in);
    sp_drop (&ag.clients[i]->out);
    free (ag.clients[i]);
    ag.clients[i] = ag.clients[--ag.clients_n];
}

static void
ag_accept (void)
{
    struct ucred who;
    socklen_t n = sizeof who;
    int fd = accept4 (ag.listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 0)
        return;
    /* Only the same user, or root. */
    if (getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &who, &n) || (who.uid && who.uid != getuid ())) {
        close (fd);
        return;
    }
    struct ag_client *c = calloc (1, sizeof *c);
    if (!c) {
        close (fd);
        return;
    }
    c->fd = fd;
    ag.clients[ag.clients_n++] = c;
}

/* Returns 0 when the client is gone or talks nonsense. */
static int
ag_serve (struct ag_client *c, int events)
{
    if (events & (POLLIN | POLLHUP | POLLERR)) {
        unsigned char some[4096];
        ssize_t got = read (c->fd, some, sizeof some);
        if (!got || (got < 0 && errno != EAGAIN && errno != EINTR))
            return 0;
        if (got > 0)
            sp_put (&c->in, some, got);
        explicit_bzero (some, sizeof some);
    }
    /* A client that does not read its answers gets no more of them. */
    while (c->in.n >= 4 && c->out.n < AG_MESSAGE) {
        size_t size = sp_number (c->in.p, 4);
        if (!size || size > AG_MESSAGE)
            return 0;
        if (c->in.n - 4 < size)
            break;
        struct sp_bytes reply = { 0 };
        ag_answer (c->in.p + 4, size, &reply);
        sp_put_string (&c->out, reply.p, reply.n);
        sp_drop (&reply);
        size_t rest = c->in.n - 4 - size;
        memmove (c->in.p, c->in.p + 4 + size, rest);
        explicit_bzero (c->in.p + rest, size + 4);
        c->in.n = rest;
    }
    if (c->out.n) {
        ssize_t sent = send (c->fd, c->out.p, c->out.n, MSG_NOSIGNAL);
        if (sent < 0 && errno != EAGAIN && errno != EINTR)
            return 0;
        if (sent > 0) {
            memmove (c->out.p, c->out.p + sent, c->out.n - sent);
            c->out.n -= sent;
        }
    }
    return 1;
}

static void
ag_clean (void)
{
    ag_drop_all ();
    if (ag.remove)
        unlink (ag.remove);
    if (ag.folder)
        rmdir (ag.folder);
}

static void __attribute__ ((noreturn))
ag_loop (void)
{
    static struct pollfd files[AG_CLIENTS + 1];
    struct sigaction note = { .sa_handler = ag_note_signal }, ignore = { .sa_handler = SIG_IGN };
    sigset_t caught, before;
    sigemptyset (&caught);
    static const int numbers[] = { SIGHUP, SIGTERM, SIGUSR1, SIGINT };
    for (int i = 0; i < 4; i++) {
        /* ^C ends a command, not the agent beside it. */
        sigaction (numbers[i], numbers[i] == SIGINT && !ag.foreground ? &ignore : &note, NULL);
        sigaddset (&caught, numbers[i]);
    }
    sigaction (SIGPIPE, &ignore, NULL);
    sigprocmask (SIG_BLOCK, &caught, &before);
    sigdelset (&before, SIGTERM);
    sigdelset (&before, SIGHUP);
    sigdelset (&before, SIGUSR1);
    sigdelset (&before, SIGINT);
    while (!ag_signal) {
        if (ag_forget) {
            ag_forget = 0;
            ag_drop_all ();
        }
        if (ag.parent && getppid () != ag.parent) {
            ag_clean ();
            _exit (0);
        }
        long long wait = -1, next = ag_expire (), now = ag_now ();
        if (next)
            wait = next > now ? next - now : 0;
        if (ag.parent && (wait < 0 || wait > 10000))
            wait = 10000;
        files[0] = (struct pollfd) { .fd = ag.clients_n < AG_CLIENTS ? ag.listener : -1, .events = POLLIN };
        for (int i = 0; i < ag.clients_n; i++)
            files[i + 1] = (struct pollfd) { .fd = ag.clients[i]->fd,
                                             .events = (ag.clients[i]->out.n ? POLLOUT : 0) | (ag.clients[i]->out.n < AG_MESSAGE ? POLLIN : 0) };
        struct timespec t = { wait / 1000, wait % 1000 * 1000000 };
        if (ppoll (files, ag.clients_n + 1, wait < 0 ? NULL : &t, &before) <= 0)
            continue;
        /* From the end, as the last one takes the place of one that leaves. */
        for (int i = ag.clients_n; i-- > 0;)
            if (files[i + 1].revents && !ag_serve (ag.clients[i], files[i + 1].revents))
                ag_hang_up (i);
        if (files[0].revents)
            ag_accept ();
    }
    if (ag.parent && ag_signal == SIGHUP && getppid () != ag.parent)
        ag_signal = 0;
    if (ag_signal)
        ag_say ("exiting on signal %d", (int) ag_signal);
    ag_clean ();
    _exit (2);
}

/* ---- the start ---- */

static int
ag_listen (void)
{
    struct sockaddr_un at = { .sun_family = AF_UNIX };
    if (strlen (ag.path) >= sizeof at.sun_path) {
        ag_say ("unix_listener: path \"%s\" too long for Unix domain socket", ag.path);
        return -1;
    }
    strcpy (at.sun_path, ag.path);
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    mode_t before = umask (0177);
    int bad = fd < 0 || bind (fd, (struct sockaddr *) &at, sizeof at);
    int error = errno;
    umask (before);
    if (bad || listen (fd, 128)) {
        ag_say ("unix_listener: cannot bind to path %s: %s", ag.path, strerror (bad ? error : errno));
        return -1;
    }
    return fd;
}

/* A socket that a supervisor such as systemd has opened for us. */
static int
ag_given_socket (void)
{
    const char *count = getenv ("LISTEN_FDS"), *owner = getenv ("LISTEN_PID");
    int is = 0;
    socklen_t n = sizeof is;
    if (!count || !owner || strcmp (count, "1") || (atol (owner) != getpid () && atol (owner) != getppid ()) ||
        getsockopt (3, SOL_SOCKET, SO_ACCEPTCONN, &is, &n) || !is)
        return -1;
    fcntl (3, F_SETFD, FD_CLOEXEC);
    fcntl (3, F_SETFL, fcntl (3, F_GETFL) | O_NONBLOCK);
    return 3;
}

/* Leave nothing open that the shell had, or its readers would wait for us. */
static void
ag_close_others (int keep, int standard)
{
    DIR *d = opendir ("/proc/self/fd");
    struct dirent *entry;
    int list[1024], n = 0;
    while (d && n < 1024 && (entry = readdir (d)))
        if (isdigit ((unsigned char) *entry->d_name) && atoi (entry->d_name) != dirfd (d))
            list[n++] = atoi (entry->d_name);
    if (d)
        closedir (d);
    for (int i = 0; i < n; i++)
        if (list[i] > 2 && list[i] != keep)
            close (list[i]);
    int null = standard ? open ("/dev/null", O_RDWR) : -1;
    for (int i = 0; standard && null >= 0 && i < 3; i++)
        dup2 (null, i);
    if (null > 2)
        close (null);
}

/* The process whose life the keys share must not be looked into. */
static void
ag_protect (void)
{
    struct rlimit none = { 0, 0 };
    prctl (PR_SET_DUMPABLE, 0);
    prctl (PR_SET_NAME, "ssh-agent");
    setrlimit (RLIMIT_CORE, &none);
}

static void
ag_print_place (int csh, long pid, int with_pid)
{
    if (csh) {
        printf ("setenv SSH_AUTH_SOCK %s;\n", ag.path);
        if (with_pid)
            printf ("setenv SSH_AGENT_PID %ld;\n", pid);
    } else {
        printf ("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\n", ag.path);
        if (with_pid)
            printf ("SSH_AGENT_PID=%ld; export SSH_AGENT_PID;\n", pid);
    }
    printf ("echo Agent pid %ld;\n", pid);
    fflush (stdout);
}

static void
ag_kill (int csh)
{
    const char *text = getenv ("SSH_AGENT_PID");
    if (!text) {
        fputs ("SSH_AGENT_PID not set, cannot kill agent\n", stderr);
        _exit (1);
    }
    char *end;
    errno = 0;
    long long pid = strtoll (text, &end, 10);
    const char *bad = end == text || *end ? "invalid" : pid < 2 ? "too small" : errno || pid > INT_MAX ? "too large" : NULL;
    if (bad) {
        fprintf (stderr, "SSH_AGENT_PID=\"%s\", which is not a good PID: %s\n", text, bad);
        _exit (1);
    }
    if (kill (pid, SIGTERM) < 0) {
        fprintf (stderr, "kill: %s\n", strerror (errno));
        _exit (1);
    }
    printf (csh ? "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\n" : "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\n");
    printf ("echo Agent pid %lld killed;\n", pid);
}

static void
ag_main (int argc, char **argv)
{
    int csh = -1, end = 0, given = 0, providers = 0, websafe = 0, at = 1;
    long life;
    memset (&ag, 0, sizeof ag);
    for (; at < argc && argv[at][0] == '-' && argv[at][1]; at++) {
        const char *p = argv[at];
        if (!strcmp (p, "--")) {
            at++;
            break;
        }
        while (*++p) {
            const char *arg = NULL;
            if (!strchr ("cDdksE:a:O:P:t:", *p) || *p == ':') {
                ag_say ("unknown option -- %c", *p);
                ag_usage ();
            }
            if (strchr ("EaOPt", *p)) {
                arg = p[1] ? p + 1 : at + 1 < argc ? argv[++at] : NULL;
                if (!arg) {
                    ag_say ("option requires an argument -- %c", *p);
                    ag_usage ();
                }
            }
            switch (*p) {
            case 'E':
                ag.hash = -1;
                for (int i = 0; i < SK_HASHES; i++)
                    if (!strcasecmp (arg, sk_hashes[i]))
                        ag.hash = i;
                if (ag.hash < 0) {
                    ag_say ("Invalid hash algorithm \"%s\"", arg);
                    _exit (255);
                }
                break;
            case 'c':
            case 's':
                if (csh >= 0 && csh != (*p == 'c'))
                    ag_usage ();
                csh = *p == 'c';
                given = 1;
                break;
            case 'k': end = 1; break;
            case 'O':
                if (!strncmp (arg, "websafe-allow=", 14) && websafe++) {
                    ag_say ("websafe-allow already set");
                    _exit (255);
                }
                if (strcmp (arg, "no-restrict-websafe") && strcmp (arg, "allow-remote-pkcs11") && strncmp (arg, "websafe-allow=", 14)) {
                    ag_say ("Unknown -O option");
                    _exit (255);
                }
                break;
            case 'P':
                if (providers++) {
                    ag_say ("-P option already specified");
                    _exit (255);
                }
                break;
            case 'd':
            case 'D':
                if (ag.foreground)
                    ag_usage ();
                ag.foreground = 1;
                ag.debug = *p == 'd';
                break;
            case 'a': ag.path = savestring (arg); break;
            case 't':
                if ((life = st_time (arg)) < 0) {
                    fputs ("Invalid lifetime\n", stderr);
                    ag_usage ();
                }
                ag.life = life;
            }
            if (arg)
                break;
        }
    }
    argc -= at;
    argv += at;
    if (argc && (given || end || ag.foreground))
        ag_usage ();
    if (!argc && csh < 0) {
        const char *shell = getenv ("SHELL");
        size_t n = shell ? strlen (shell) : 0;
        csh = n >= 3 && !strcmp (shell + n - 3, "csh");
    }
    if (end) {
        ag_kill (csh);
        return;
    }
    ag.listener = -1;
    int passed = 0;
    if (!ag.path && ag.foreground && (ag.listener = ag_given_socket ()) >= 0)
        passed = 1;
    if (!ag.path && !passed) {
        const char *base = getenv ("TMPDIR");
        ag.folder = sk_fmt ("%s/ssh-XXXXXXXXXXXX", base && *base ? base : "/tmp");
        if (!mkdtemp (ag.folder)) {
            fprintf (stderr, "mkdtemp: private socket dir: %s\n", strerror (errno));
            _exit (1);
        }
        ag.path = sk_fmt ("%s/agent.%ld", ag.folder, (long) getpid ());
    }
    if (!passed && (ag.listener = ag_listen ()) < 0) {
        if (ag.folder)
            rmdir (ag.folder);
        _exit (1);
    }
    if (!passed) {
        char *here = *ag.path == '/' ? NULL : getcwd (NULL, 0);
        ag.remove = here ? sk_fmt ("%s/%s", here, ag.path) : sk_fmt ("%s", ag.path);
        free (here);
    }
    ssh_init ();
    if (ag.foreground) {
        if (!passed)
            ag_print_place (csh, getpid (), 0);
        ag_close_others (ag.listener, 0);
        ag_protect ();
        ag_loop ();
    }
    fflush (stdout);
    /* A signal that comes before the agent is ready waits for ag_loop, so that
       it takes its socket away then too. */
    sigset_t early, before;
    sigemptyset (&early);
    sigaddset (&early, SIGHUP);
    sigaddset (&early, SIGTERM);
    sigprocmask (SIG_BLOCK, &early, &before);
    pid_t parent = getpid (), pid = fork ();
    if (pid)
        sigprocmask (SIG_SETMASK, &before, NULL);
    if (pid < 0) {
        fprintf (stderr, "fork: %s\n", strerror (errno));
        ag_clean ();
        _exit (1);
    }
    if (!pid) {
        ag.parent = argc ? parent : 0;
        setsid ();
        if (chdir ("/"))
            errno = 0;
        ag_close_others (ag.listener, 1);
        ag_protect ();
        ag_loop ();
    }
    if (!argc) {
        ag_print_place (csh, pid, 1);
        return;
    }
    close (ag.listener);
    setenv ("SSH_AUTH_SOCK", ag.path, 1);
    setenv ("SSH_AGENT_PID", sk_fmt ("%ld", (long) pid), 1);
    array_needs_making = 1;
    maybe_make_export_env ();
    environ = export_env;
    bos_pipe_as_given ();
    if (bos_path_builtin (argv[0]))
        bos_run_builtin (argv[0], argv, environ);
    execvp (argv[0], argv);
    int error = errno;
    fprintf (stderr, "%s: %s\n", argv[0], strerror (error));
    _exit (1);
}

int
ssh_agent_builtin (WORD_LIST *list)
{
    if (!bos_shim_standalone ())
        return bos_run_apart (list, ag_main);
    /* A program of its own: this process is the agent, or becomes the command. */
    int argc = 1;
    for (WORD_LIST *l = list; l; l = l->next)
        argc++;
    char **argv = xmalloc ((argc + 1) * sizeof *argv);
    argv[0] = "ssh-agent";
    argc = 1;
    for (WORD_LIST *l = list; l; l = l->next)
        argv[argc++] = l->word->word;
    argv[argc] = NULL;
    bos_prepare_child ();
    signal (SIGPIPE, SIG_IGN);
    signal (SIGCHLD, SIG_DFL);
    maybe_make_export_env ();
    environ = export_env;
    ag_main (argc, argv);
    fflush (stdout);
    _exit (0);
}

char *ssh_agent_doc[] = {
    "Hold private keys for ssh and sign with them.",
    "",
    "Start an agent and print the shell commands that make it known to ssh and",
    "ssh-add, as in eval \"$(ssh-agent)\". With COMMAND the agent serves that",
    "command and ends with it.",
    "",
    "  -a PATH     the path of the agent's socket",
    "  -c, -s      print commands for csh, or for sh",
    "  -D          stay in the foreground",
    "  -d          the same, and say what happens",
    "  -E HASH     the hash of fingerprints in questions: md5 or sha256",
    "  -k          end the agent that SSH_AGENT_PID names",
    "  -O OPTION   accepted for OpenSSH; about security keys and PKCS #11",
    "  -P LIST     the same",
    "  -t TIME     how long keys are kept that are added without a time",
    "",
    "The signal USR1 makes the agent forget its keys.",
    "",
    "Exit Status:",
    "0, or 1 when the agent could not be started or ended. With COMMAND, the",
    "status of the command.",
    (char *) NULL
};
