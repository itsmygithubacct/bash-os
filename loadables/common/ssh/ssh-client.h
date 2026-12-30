/* SPDX-License-Identifier: MIT AND SSH-OpenSSH AND BSD-2-Clause */
/* Option precedence, canonicalization, host key failure handling and terminal
   escapes adapted from OpenSSH 10.0p1 ssh.c, sshconnect.c and clientloop.c
   and changed for Bash OS. */
/*
 * Author: Tatu Ylonen <ylo@cs.hut.fi>
 * Copyright (c) 1995 Tatu Ylonen <ylo@cs.hut.fi>, Espoo, Finland
 *                    All rights reserved
 * Ssh client program.  This program can be used to log into a remote machine.
 * The software supports strong authentication, encryption, and forwarding
 * of X11, TCP/IP, and authentication connections.
 *
 * As far as I am concerned, the code I have written for this software
 * can be used freely for any purpose.  Any derived versions of this
 * software must be clearly marked as such, and if the derived work is
 * incompatible with the protocol description in the RFC file, it must be
 * called by a name other than "ssh" or "Secure Shell".
 *
 * Copyright (c) 1999 Niels Provos.  All rights reserved.
 * Copyright (c) 2000, 2001, 2002, 2003 Markus Friedl.  All rights reserved.
 *
 * Copyright (c) 1999 Theo de Raadt.  All rights reserved.
 * Copyright (c) 1999, 2000, 2001 Markus Friedl.  All rights reserved.
 *
 * Modified to work with SSLeay by Niels Provos <provos@citi.umich.edu>
 * in Canada (German citizen).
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
/* ssh-client.h: the command line of the OpenSSH client on top of libssh:
   connections, host keys, logins, sessions, forwardings and shared
   connections. Written for bash-os from ssh(1), RFC 4252 to 4254, the
   published description of the messages between ssh processes that share a
   connection, and the observed behaviour of OpenSSH 10.0. */
#ifndef BASHOS_SSH_CLIENT_H
#define BASHOS_SSH_CLIENT_H

#include <sys/ioctl.h>
#include "clock.h"
#include "env.h"
#include <sys/time.h>
#include <sys/un.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netdb.h>
#include <poll.h>
#include <syslog.h>
#include <time.h>

#include "ssh/ssh-config.h"
#include "child-wait.h"
#include "command-run.h"
#include "ssh-private.h"
#include "gai-text.h"

/* The headers with these need the configuration of libssh itself. */
int ssh_global_request (ssh_session session, const char *request, ssh_buffer buffer, int reply);
int ssh_send_keepalive (ssh_session session);
int ssh_send_rekex (ssh_session session);
const char *ssh_kex_get_supported_method (enum ssh_kex_types_e type);
void ssh_set_message_callback (ssh_session session, int (*call) (ssh_session session, ssh_message message, void *data),
                               void *data);

struct sc_buffer {
    char data[16384];
    size_t at, n;
};

enum { SC_SESSION, SC_STREAM, SC_SOCKS, SC_REMOTE_SOCKS };

/* A channel and the files here that it is joined to. */
/* In the bundled libssh, for a side that reads no more. */
extern int bashos_channel_is_eow (ssh_channel);
extern int bashos_channel_send_eow (ssh_channel);

struct sc_channel {
    struct sc_channel *next;
    ssh_channel ch;
    int kind, in, out, err;             /* files; out may be the same as in */
    int own;                            /* the files are closed at the end */
    int in_open, eof_sent, opening, dead, out_gone, eow_sent;
    int out_step, err_step;             /* the most to write at once */
    int id, tty, escape, line_start, escaped;
    int status;                         /* of the command; -1: none came */
    struct oc_forward to;
    struct sc_buffer up, down, down_err;
    struct sc_client *client;           /* the ssh that asked for it */
    struct ssh_channel_callbacks_struct calls;
    int main;
};

struct sc_listener {
    struct sc_listener *next;
    int fd;
    char *path;
    struct oc_forward f;
};

/* An ssh that uses our connection. */
struct sc_client {
    struct sc_client *next;
    int fd, files[8], files_n, dead, hello, session;
    unsigned char data[65536];
    size_t n;
};

static struct {
    ssh_session session;
    ssh_event event;
    int fd, out;                        /* OUT is -1 when all goes over FD */
    char *address;                      /* as messages have it */
    int port;
    pid_t helper;                       /* of ProxyCommand or a jump */
    struct sc_channel *channels;
    struct sc_listener *listeners;
    struct sc_client *clients;
    struct oc_forward remote[64];
    int remote_n, remote_paths;
    int control;                        /* the socket for other ssh */
    char *control_path;
    int input;                          /* the shell's own, put aside; -1: none, -2: not moved */
    int stopped;                        /* it takes no more of them */
    int raw, forked, left, next_id, no_passwords, usual_files, asked;
    struct termios before;
    long long last_heard, idle_since;
    struct ssh_counter_struct sent, heard;
    int alive_sent, again;              /* 1: do not wait before the next round */
    char *why;                          /* what to say at the end */
    struct ssh_callbacks_struct calls;
    const char *agent;
} sc;

static volatile sig_atomic_t sc_size_changed, sc_quit;

/* ---- the terminal ---- */

static void
sc_raw (void)
{
    if (sc.raw || tcgetattr (0, &sc.before))
        return;
    struct termios t = sc.before;
    t.c_iflag |= IGNPAR;
    t.c_iflag &= ~(ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXANY | IXOFF | IUCLC);
    t.c_lflag &= ~(ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | IEXTEN);
    t.c_oflag &= ~OPOST;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
    sc.raw = !tcsetattr (0, TCSADRAIN, &t);
}

static void
sc_cooked (void)
{
    if (sc.raw)
        tcsetattr (0, TCSADRAIN, &sc.before);
    sc.raw = 0;
}

/* ---- commands of the shell ---- */

/* Become `SHELL -c COMMAND' in a child. */
static void __attribute__ ((noreturn))
sc_become_shell (const char *command)
{
    const char *shell = bos_env ("SHELL", "/bin/sh");
    char *argv[] = { (char *) shell, "-c", (char *) command, NULL };
    bos_prepare_child ();
    signal (SIGPIPE, SIG_DFL);
    signal (SIGCHLD, SIG_DFL);
    extern char **environ;
    execve (shell, argv, environ);
    /* A system that is this shell alone has no other to call. */
    if (errno == ENOENT)
        execve ("/proc/self/exe", argv, environ);
    dprintf (2, "%s: %s\n", shell, strerror (errno));
    _exit (127);
}

static int
oc_shell_status (const char *command)
{
    fflush (stdout);
    pid_t pid = fork ();
    if (!pid) {
        int null = open ("/dev/null", O_RDWR);
        dup2 (null, 0);
        dup2 (null, 1);
        sc_become_shell (command);
    }
    int status = 1;
    while (pid > 0 && waitpid (pid, &status, 0) < 0 && errno == EINTR) {
        if (bos_stopped ()) {
            QUIT;
            oc_end (255);
        }
    }
    return status;
}

/* ---- the connection ---- */

/* Wait until FD can be read or written; 0 when TIMEOUT is over. */
static int
sc_wait (int fd, int events, long long until)
{
    for (;;) {
        struct pollfd p = { .fd = fd, .events = events };
        long long left = until < 0 ? -1 : until - bos_now_ms ();
        if (until >= 0 && left < 0)
            left = 0;
        int n = poll (&p, 1, left > INT_MAX ? INT_MAX : (int) left);
        if (n >= 0 || errno != EINTR)
            return n;
    }
}

static int
sc_family (void)
{
    return oc_is (O_AddressFamily, "inet") ? AF_INET : oc_is (O_AddressFamily, "inet6") ? AF_INET6 : AF_UNSPEC;
}

/* Bind to the address or interface of the options; 0 when that fails. */
static int
sc_bind (int fd, int family)
{
    const char *address = oc_get (O_BindAddress), *interface = oc_get (O_BindInterface);
    if (address) {
        struct addrinfo hints = { .ai_family = family, .ai_socktype = SOCK_STREAM, .ai_flags = AI_PASSIVE }, *all;
        int error = getaddrinfo (address, NULL, &hints, &all);
        if (error) {
            oc_say (OC_ERROR, "getaddrinfo: %s: %s", address, bos_gai_text (error));
            return 0;
        }
        int bad = bind (fd, all->ai_addr, all->ai_addrlen);
        if (bad)
            oc_say (OC_ERROR, "bind %s: %s", address, strerror (errno));
        freeaddrinfo (all);
        return !bad;
    }
    if (interface) {
        struct ifaddrs *all = NULL, *a;
        if (getifaddrs (&all))
            return 0;
        for (a = all; a; a = a->ifa_next)
            if (a->ifa_addr && a->ifa_addr->sa_family == family && a->ifa_flags & IFF_UP && !strcmp (a->ifa_name, interface))
                break;
        int good = 0;
        if (!a)
            oc_say (OC_ERROR, "getifaddrs: %s: no suitable addresses", interface);
        else {
            good = !bind (fd, a->ifa_addr, family == AF_INET ? sizeof (struct sockaddr_in) : sizeof (struct sockaddr_in6));
            if (!good)
                oc_say (OC_ERROR, "bind %s: %s", interface, strerror (errno));
        }
        freeifaddrs (all);
        return good;
    }
    return 1;
}

static void
sc_connect (void)
{
    struct addrinfo hints = { .ai_family = sc_family (), .ai_socktype = SOCK_STREAM }, *all = NULL;
    char port[16], name[NI_MAXHOST];
    const char *limit = oc_get (O_ConnectTimeout);
    long long until = strcmp (limit, "none") && atol (limit) > 0 ? bos_now_ms () + atol (limit) * 1000LL : -1;
    snprintf (port, sizeof port, "%d", oc.port);
    int error = getaddrinfo (oc.host, port, &hints, &all);
    if (error) {
        oc_say (OC_ERROR, "ssh: Could not resolve hostname %s: %s", oc.host, bos_gai_text (error));
        oc_end (255);
    }
    int attempts = atoi (oc_get (O_ConnectionAttempts)), fd = -1, why = 0;
    for (int i = 0; i < attempts && fd < 0; i++) {
        if (i)
            sleep (1);
        for (struct addrinfo *a = all; a && fd < 0; a = a->ai_next) {
            if (getnameinfo (a->ai_addr, a->ai_addrlen, name, sizeof name, NULL, 0, NI_NUMERICHOST))
                strcpy (name, oc.host);
            oc_say (OC_DEBUG, "Connecting to %s [%s] port %s.", oc.host, name, port);
            fd = socket (a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
            why = errno;
            if (fd < 0)
                continue;
            if (!sc_bind (fd, a->ai_family)) {
                close (fd);
                fd = -1;
                why = 0;
                continue;
            }
            int flags = fcntl (fd, F_GETFL), bad;
            if (until >= 0)
                fcntl (fd, F_SETFL, flags | O_NONBLOCK);
            while ((bad = connect (fd, a->ai_addr, a->ai_addrlen)) && errno == EINTR)
                ;
            why = bad ? errno : 0;
            if (bad && why == EINPROGRESS) {
                socklen_t size = sizeof why;
                if (sc_wait (fd, POLLOUT, until) <= 0)
                    why = ETIMEDOUT;
                else
                    getsockopt (fd, SOL_SOCKET, SO_ERROR, &why, &size);
            }
            if (why) {
                oc_say (OC_DEBUG, "connect to address %s port %s: %s", name, port, strerror (why));
                close (fd);
                fd = -1;
            } else
                fcntl (fd, F_SETFL, flags);
        }
    }
    freeaddrinfo (all);
    if (fd < 0)
        oc_die ("ssh: connect to host %s port %s: %s", oc.host, port, why ? strerror (why) : "failure");
    oc_say (OC_DEBUG, "Connection established.");
    int on = 1;
    if (oc_is (O_TCPKeepAlive, "yes"))
        setsockopt (fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof on);
    setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    sc.fd = fd;
    sc.address = sk_fmt ("%s", name);
    sc.port = oc.port;
}

static int oc_run (WORD_LIST *list, int in_child);

/* Leave the connection, or what is left of it, to somebody else. */
static void
sc_close_connection (void)
{
    if (sc.fd >= 0)
        close (sc.fd);
    if (sc.out >= 0)
        close (sc.out);
    sc.fd = sc.out = -1;
}

/* What the shell holds open for itself when ssh begins, such as the output
   that a redirection put aside. */
#define SC_SHELL_FILES 1024
static unsigned char sc_shell_files[SC_SHELL_FILES / 8];

static void
sc_note_shell_files (void)
{
    memset (sc_shell_files, 0, sizeof sc_shell_files);
    for (int fd = 3; fd < SC_SHELL_FILES; fd++) {
        int flags = fcntl (fd, F_GETFD);
        if (flags >= 0 && flags & FD_CLOEXEC)
            sc_shell_files[fd / 8] |= 1 << fd % 8;
    }
}

/* In a child that goes on without the shell: a program that was started would
   not have them, and whoever reads the other end of one waits for its end. */
static void
sc_leave_shell_files (void)
{
    for (int fd = 3; fd < SC_SHELL_FILES; fd++)
        if (sc_shell_files[fd / 8] & 1 << fd % 8)
            close (fd);
    memset (sc_shell_files, 0, sizeof sc_shell_files);
    if (sc.input >= 0)
        close (sc.input);
    sc.input = -2;
}

/* In the child: its input is TO[1], its output FROM[1]. Any of the numbers can
   be 0 or 1 already. */
static void
sc_helper_ends (const int to[2], const int from[2])
{
    int in = fcntl (to[1], F_DUPFD_CLOEXEC, 3), out = fcntl (from[1], F_DUPFD_CLOEXEC, 3);
    sc_leave_shell_files ();
    close (to[0]);
    close (to[1]);
    close (from[0]);
    close (from[1]);
    dup2 (in, 0);
    dup2 (out, 1);
    close (in);
    close (out);
}

/* Go through a command or through other hosts: a child with one socket as its
   input and one as its output, so that the end of either is noticed. */
static void
sc_connect_by_helper (void)
{
    const char *command = oc_text (O_ProxyCommand), *jump = oc_text (O_ProxyJump);
    int pair[2], to[2];
    if (socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) || socketpair (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, to))
        oc_die ("Could not create a socket pair: %s", strerror (errno));
    char *line = NULL, *through = NULL;
    if (jump) {
        /* The last host of the list is reached through those before it. */
        const char *comma = strrchr (jump, ','), *last = comma ? comma + 1 : jump;
        char *user, *host;
        int port;
        oc_parse_place (last, &user, &host, &port);
        through = comma ? sk_dup (jump, comma - jump) : NULL;
        oc_say (OC_DEBUG, "Setting implicit ProxyCommand from ProxyJump: %s", jump);
        fflush (stdout);
        sc.helper = fork ();
        if (!sc.helper) {
            WORD_LIST *list = NULL;
            const char *file = oc.value[O_Include].n ? oc.value[O_Include].v[0] : NULL;
            char *target = strchr (oc.host, ':') ? sk_fmt ("[%s]:%d", oc.host, oc.port) : sk_fmt ("%s:%d", oc.host, oc.port);
            char *words[24];
            int n = 0;
            if (file)
                words[n++] = "-F", words[n++] = (char *) file;
            if (user)
                words[n++] = "-l", words[n++] = user;
            if (port > 0)
                words[n++] = "-p", words[n++] = sk_fmt ("%d", port);
            if (through)
                words[n++] = "-J", words[n++] = through;
            for (int i = OC_DEBUG; i <= oc.level; i++)
                words[n++] = "-v";
            words[n++] = "-W";
            words[n++] = target;
            words[n++] = "--";
            words[n++] = host;
            while (n--)
                list = make_word_list (make_word (words[n]), list);
            sc_helper_ends (to, pair);
            _exit (oc_run (list, 1));
        }
    } else {
        /* With exec, so that the signal at the end reaches the command and
           not only a shell in front of it. */
        char *plain = oc_expand (command, "hnpr", 0);
        line = sk_fmt ("exec %s", plain);
        free (plain);
        oc_say (OC_DEBUG, "Executing proxy command: %s", line);
        fflush (stdout);
        sc.helper = fork ();
        if (!sc.helper) {
            sc_helper_ends (to, pair);
            sc_become_shell (line);
        }
        free (line);
    }
    if (sc.helper < 0)
        oc_die ("fork failed: %s", strerror (errno));
    close (pair[1]);
    close (to[1]);
    sc.fd = pair[0];
    sc.out = to[0];
    /* A helper that writes to us does not read from us just then, so a write
       that waits for it would wait forever. */
    fcntl (sc.out, F_SETFL, fcntl (sc.out, F_GETFL) | O_NONBLOCK);
    sc.address = sk_fmt ("UNKNOWN");
    sc.port = 65535;
}

/* Look at what the server says first, and leave it for libssh to read. */
static void
sc_check_banner (void)
{
    const char *limit = oc_get (O_ConnectTimeout);
    long long until = strcmp (limit, "none") && atol (limit) > 0 ? bos_now_ms () + atol (limit) * 1000LL : -1;
    char text[8200];
    for (ssize_t before = 0;;) {
        if (!sc_wait (sc.fd, POLLIN, until)) {
            oc_say (OC_ERROR, "Connection timed out during banner exchange");
            oc_die ("Connection to %s port %d timed out", sc.address, sc.port);
        }
        ssize_t n = recv (sc.fd, text, sizeof text - 1, MSG_PEEK);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            oc_say (OC_ERROR, "kex_exchange_identification: read: %s", strerror (errno));
            if (errno == ECONNRESET)
                oc_say (OC_INFO, "Connection reset by %s port %d", sc.address, sc.port);
            oc_end (255);
        }
        text[n > 0 ? n : 0] = '\0';
        const char *line = text;
        while (line && strncmp (line, "SSH-", 4) && (line = strchr (line, '\n')))
            line++;
        const char *stop = line ? strchr (line, '\n') : NULL;
        if (line && stop && !strncmp (line, "SSH-", 4)) {
            if (strncmp (line, "SSH-2.", 6) && strncmp (line, "SSH-1.99-", 9)) {
                oc_say (OC_ERROR, "Protocol major versions differ: 2 vs. %d", atoi (line + 4));
                oc_die ("banner exchange: Connection to %s port %d: could not read protocol version", sc.address, sc.port);
            }
            oc_say (OC_DEBUG, "Remote protocol version 2.0, remote software version %.*s",
                    (int) strcspn (line + (strncmp (line, "SSH-2.0-", 8) ? 9 : 8), "\r\n"), line + (strncmp (line, "SSH-2.0-", 8) ? 9 : 8));
            return;
        }
        if ((size_t) n >= sizeof text - 1)
            oc_die ("banner exchange: Connection to %s port %d: invalid format", sc.address, sc.port);
        /* Peeking shows the end of the file only once nothing is left. */
        if (n > 0 && n == before) {
            struct pollfd p = { .fd = sc.fd, .events = POLLIN | POLLRDHUP };
            if (poll (&p, 1, 5) > 0 && p.revents & (POLLRDHUP | POLLHUP))
                n = 0;
        }
        if (!n) {
            oc_say (OC_VERBOSE, "kex_exchange_identification: Connection closed by remote host");
            oc_say (OC_INFO, "Connection closed by %s port %d", sc.address, sc.port);
            oc_end (255);
        }
        before = n;
    }
}

/* Say why libssh gave up, as OpenSSH would. */
static void __attribute__ ((noreturn))
sc_lost (void)
{
    const char *why = ssh_get_error (sc.session), *p;
    static const struct { const char *kind, *shown; } kinds[] = {
        { "kex algos", "key exchange method" }, { "server host key algo", "host key type" },
        { "encryption ", "cipher" }, { "mac algo ", "MAC" }, { "compression algo ", "compression method" },
    };
    if ((p = strstr (why, "no match for method ")) && (p = p + 20) && strstr (p, ": server ["))
        for (size_t i = 0; i < sizeof kinds / sizeof *kinds; i++)
            if (!strncmp (p, kinds[i].kind, strlen (kinds[i].kind))) {
                const char *offer = strstr (p, ": server [") + 10;
                oc_die ("Unable to negotiate with %s port %d: no matching %s found. Their offer: %.*s", sc.address,
                        sc.port, kinds[i].shown, (int) strcspn (offer, "]"), offer);
            }
    if ((p = strstr (why, "SSH_MSG_DISCONNECT: "))) {
        oc_say (OC_INFO, "Received disconnect from %s port %d:%s", sc.address, sc.port, p + 20);
        oc_say (OC_INFO, "Disconnected from %s port %d", sc.address, sc.port);
        oc_end (255);
    }
    if (strstr (why, "reset by peer"))
        oc_say (OC_INFO, "Connection reset by %s port %d", sc.address, sc.port);
    else if (strstr (why, "isconnected") || strstr (why, "closed") || strstr (why, "error: ") || !*why)
        oc_say (OC_INFO, "Connection closed by %s port %d", sc.address, sc.port);
    else if (strstr (why, "imeout"))
        oc_say (OC_INFO, "Connection to %s port %d timed out", sc.address, sc.port);
    else
        oc_say (OC_FATAL, "ssh_dispatch_run_fatal: Connection to %s port %d: %s", sc.address, sc.port, why);
    oc_end (255);
}

/* ---- host keys ---- */

enum { SC_NEW, SC_SAME, SC_CHANGED, SC_REVOKED };

struct sc_found {
    int state, line;
    char *file, *name;
};

/* The files of known hosts, the user's first. */
static char *
sc_known_file (int i)
{
    for (int k = 0; k < 2; k++) {
        enum oc_key key = k ? O_GlobalKnownHostsFile : O_UserKnownHostsFile;
        const struct oc_values *v = &oc.value[key];
        if (i < v->n)
            return !k && strcasecmp (v->v[i], "none") ? oc_path (v->v[i]) : sk_fmt ("%s", v->v[i]);
        i -= v->n;
    }
    return NULL;
}

/* The name under which the host is known: with the port when unusual. */
static char *
sc_known_name (const char *host, int port)
{
    return port == 22 ? sk_fmt ("%s", host) : sk_fmt ("[%s]:%d", host, port);
}

/* Look for NAME with this key. A changed key is told only when no line has
   the right one. ALGORITHMS, when not NULL, gets the types of all keys of
   the host. */
static struct sc_found
sc_look_up (const char *name, const unsigned char *blob, size_t len, char **algorithms)
{
    struct sc_found found = { .state = SC_NEW };
    char *file, *type = blob ? sk_algorithm (blob, len) : NULL, *line = NULL;
    size_t room = 0;
    static unsigned char other[SK_BLOB];
    for (int i = 0; (file = sc_known_file (i)); i++) {
        FILE *f = fopen (file, "re");
        struct sk_line parts;
        for (int number = 1; f && getline (&line, &room, f) >= 0; number++) {
            if (!sk_known_line (line, &parts) || sk_match_hosts (name, parts.hosts, parts.hosts_n) != 1 ||
                parts.marker == 'c')
                continue;
            size_t n = sk_parse_public (parts.key, other, sizeof other, NULL);
            if (!n)
                continue;
            if (algorithms && !parts.marker) {
                char *add = sk_algorithm (other, n), *all = sk_fmt ("%s%s%s", *algorithms ? *algorithms : "",
                                                                    *algorithms ? "," : "", add);
                free (add);
                free (*algorithms);
                *algorithms = all;
                continue;
            }
            if (!blob)
                continue;
            int same = n == len && !memcmp (blob, other, n), state = SC_NEW;
            if (parts.marker == 'r')
                state = same ? SC_REVOKED : SC_NEW;
            else
                state = same ? SC_SAME : SC_CHANGED;
            char *kind = sk_algorithm (other, n);
            int nearer = state == SC_CHANGED && found.state == SC_CHANGED && !strcmp (kind, type) &&
                strcmp (found.name, sk_name (type));
            if (state > found.state ? !(state == SC_CHANGED && found.state == SC_SAME) :
                (state == SC_SAME && found.state == SC_CHANGED) || nearer) {
                found.state = state;
                found.line = number;
                found.file = sk_fmt ("%s", file);
                found.name = sk_fmt ("%s", sk_name (kind));
            }
            free (kind);
        }
        if (f)
            fclose (f);
        free (file);
    }
    free (line);
    free (type);
    return found;
}

/* Put the types that the host is known with first, so that it shows the key
   we can check. */
static char *
sc_order_keys (const char *list, const char *name)
{
    char *known = NULL;
    sc_look_up (name, NULL, 0, &known);
    if (!known)
        return sk_fmt ("%s", list);
    char *first = sk_fmt ("%s", ""), *last = sk_fmt ("%s", "");
    for (const char *p = list; *p; p += strcspn (p, ","), p += *p == ',') {
        int n = strcspn (p, ",");
        int rsa = !strncmp (p, "rsa-sha2-", 9);
        char **side = (rsa ? oc_in_list ("ssh-rsa", 7, known) : oc_in_list (p, n, known)) ? &first : &last;
        char *more = sk_fmt ("%s%s%.*s", *side, **side ? "," : "", n, p);
        free (*side);
        *side = more;
    }
    char *all = sk_fmt ("%s%s%s", first, *first && *last ? "," : "", last);
    free (first);
    free (last);
    free (known);
    return all;
}

static int
sc_confirm_host (const char *question, const char *print)
{
    char *answer = oc_is (O_BatchMode, "yes") ? NULL : sk_ask (question, SK_ECHO);
    while (answer) {
        char *p = answer + strspn (answer, " \t");
        p[strcspn (p, " \t\r\n")] = '\0';
        if (!*p || !strcasecmp (p, "no"))
            break;
        if (!strcasecmp (p, "yes") || !strcmp (p, print)) {
            free (answer);
            return 1;
        }
        free (answer);
        answer = sk_ask ("Please type 'yes', 'no' or the fingerprint: ", SK_ECHO);
    }
    free (answer);
    return 0;
}

static void
sc_check_host (void)
{
    ssh_key key = NULL;
    char *code = NULL;
    static unsigned char blob[SK_BLOB];
    if (ssh_get_server_publickey (sc.session, &key) != SSH_OK || ssh_pki_export_pubkey_base64 (key, &code) != SSH_OK)
        oc_die ("Host key verification failed.");
    size_t len = sk_decode (code, strlen (code), blob, sizeof blob);
    ssh_string_free_char (code);
    ssh_key_free (key);
    char *type = sk_algorithm (blob, len), *print = sk_fingerprint (blob, len, oc_fingerprint_hash ());
    const char *name = sk_name (type), *alias = oc_get (O_HostKeyAlias), *strict = oc_get (O_StrictHostKeyChecking);
    char *low = oc_lower (alias ? alias : oc.host), *known = alias ? sk_fmt ("%s", low) : sc_known_name (low, oc.port);
    oc_say (OC_DEBUG, "Server host key: %s %s", type, print);
    const char *local = sc.helper ? "" : sc.address;
    if (oc_is (O_NoHostAuthenticationForLocalhost, "yes") && (!strncmp (local, "127.", 4) || !strcmp (local, "::1"))) {
        oc_say (OC_DEBUG, "Forcing accepting of host key for loopback/localhost.");
        return;
    }
    const char *revoked = oc_text (O_RevokedHostKeys);
    struct sc_found found = sc_look_up (known, blob, len, NULL);
    if (revoked) {
        FILE *f = fopen (revoked, "re");
        char *line = NULL;
        size_t room = 0;
        static unsigned char other[SK_BLOB];
        if (!f) {
            oc_say (OC_ERROR, "Error checking host key %s %s in revoked keys file %s: %s", name, print, revoked, strerror (errno));
            oc_die ("Host key verification failed.");
        }
        while (getline (&line, &room, f) >= 0) {
            size_t n = sk_parse_public (line, other, sizeof other, NULL);
            if (n == len && !memcmp (other, blob, n)) {
                oc_say (OC_ERROR, "Host key %s %s revoked by file %s", name, print, revoked);
                oc_die ("Host key verification failed.");
            }
        }
        free (line);
        fclose (f);
    }
    if (found.state == SC_NEW && !alias && oc.port != 22) {
        struct sc_found plain = sc_look_up (low, blob, len, NULL);
        if (plain.state == SC_SAME) {
            oc_say (OC_DEBUG, "found matching key w/out port");
            found = plain;
        }
    }
    char *first = sc_known_file (0);
    switch (found.state) {
    case SC_SAME:
        oc_say (OC_DEBUG, "Host '%s' is known and matches the %s host key.", known, name);
        oc_say (OC_DEBUG, "Found key in %s:%d", found.file, found.line);
        if (oc_is (O_VisualHostKey, "yes")) {
            char *picture = sk_picture (blob, len, oc_fingerprint_hash ());
            oc_say (OC_INFO, "Host key fingerprint is %s\n%s", print, picture);
            free (picture);
        }
        break;
    case SC_NEW: {
        if (!strcmp (strict, "true")) {
            oc_say (OC_ERROR, "No %s host key is known for %s and you have requested strict checking.", name, known);
            oc_die ("Host key verification failed.");
        }
        if (!strcmp (strict, "ask")) {
            char *others = sk_fmt ("%s", ""), *file, *line = NULL;
            size_t room = 0;
            int count = 0;
            static unsigned char other[SK_BLOB];
            for (int i = 0; (file = sc_known_file (i)); i++) {
                FILE *f = fopen (file, "re");
                struct sk_line parts;
                for (int number = 1; f && getline (&line, &room, f) >= 0; number++)
                    if (sk_known_line (line, &parts) && !parts.marker &&
                        sk_parse_public (parts.key, other, sizeof other, NULL) == len && !memcmp (other, blob, len) &&
                        ++count <= 8) {
                        char *more = !strncmp (parts.hosts, "|1|", 3) ?
                            sk_fmt ("%s\n    %s:%d: [hashed name]", others, file, number) :
                            sk_fmt ("%s\n    %s:%d: %.*s", others, file, number, (int) parts.hosts_n, parts.hosts);
                        free (others);
                        others = more;
                    }
                if (f)
                    fclose (f);
                free (file);
            }
            if (count > 8) {
                char *more = sk_fmt ("%s\n    (%d additional names omitted)", others, count - 8);
                free (others);
                others = more;
            }
            char *address = sc.helper ? sk_fmt ("<no hostip for proxy command>") : sc_known_name (sc.address, oc.port);
            char *picture = oc_is (O_VisualHostKey, "yes") ? sk_picture (blob, len, oc_fingerprint_hash ()) : NULL;
            char *question = sk_fmt ("The authenticity of host '%s (%s)' can't be established.\n"
                                     "%s key fingerprint is %s.%s%s\n%s%s\n"
                                     "Are you sure you want to continue connecting (yes/no/[fingerprint])? ",
                                     known, address, name, print, picture ? "\n" : "", picture ? picture : "", count ?
                                     "This host key is known by the following other names/addresses:" :
                                     "This key is not known by any other names.", others);
            int yes = sc_confirm_host (question, print);
            free (question);
            if (!yes)
                oc_die ("Host key verification failed.");
        }
        if (!first || !strcasecmp (first, "none"))
            oc_die ("Host key verification failed.");
        char *hashed = oc_is (O_HashKnownHosts, "yes") ? sk_hash_host (known) : sk_fmt ("%s", known);
        char *encoded = sk_encode (blob, len), *slash = strrchr (first, '/');
        if (slash && slash != first) {
            *slash = '\0';
            char *own = sk_fmt ("%s/.ssh", oc.home);
            if (!strcmp (first, own) && !mkdir (first, 0700))
                oc_say (OC_DEBUG, "Created directory '%s'.", first);
            free (own);
            *slash = '/';
        }
        int fd = open (first, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        char end = '\n';
        off_t size = fd >= 0 ? lseek (fd, 0, SEEK_END) : 0;
        if (size > 0 && pread (fd, &end, 1, size - 1) != 1)
            end = '\n';
        if (fd < 0 || dprintf (fd, "%s%s %s %s\n", end == '\n' ? "" : "\n", hashed, type, encoded) < 0)
            oc_say (OC_INFO, "Failed to add the host to the list of known hosts (%s).", first);
        else
            oc_say (OC_INFO, "Warning: Permanently added '%s' (%s) to the list of known hosts.", known, name);
        if (fd >= 0)
            close (fd);
        free (hashed);
        free (encoded);
        break;
    }
    case SC_REVOKED:
        oc_say (OC_ERROR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        oc_say (OC_ERROR, "@       WARNING: REVOKED HOST KEY DETECTED!               @");
        oc_say (OC_ERROR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        oc_say (OC_ERROR, "The %s host key for %s is marked as revoked.", name, known);
        oc_say (OC_ERROR, "This could mean that a stolen key is being used to");
        oc_say (OC_ERROR, "impersonate this host.");
        if (strcmp (strict, "false")) {
            oc_say (OC_ERROR, "%s host key for %s was revoked and you have requested strict checking.", name, known);
            oc_die ("Host key verification failed.");
        }
        sc.no_passwords = 1;
        break;
    case SC_CHANGED:
        oc_say (OC_ERROR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        oc_say (OC_ERROR, "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @");
        oc_say (OC_ERROR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
        oc_say (OC_ERROR, "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!");
        oc_say (OC_ERROR, "Someone could be eavesdropping on you right now (man-in-the-middle attack)!");
        oc_say (OC_ERROR, "It is also possible that a host key has just been changed.");
        oc_say (OC_ERROR, "The fingerprint for the %s key sent by the remote host is\n%s.", name, print);
        oc_say (OC_ERROR, "Please contact your system administrator.");
        oc_say (OC_ERROR, "Add correct host key in %s to get rid of this message.", first ? first : "");
        oc_say (OC_ERROR, "Offending %s key in %s:%d", found.name, found.file, found.line);
        oc_say (OC_ERROR, "  remove with:");
        oc_say (OC_ERROR, "  ssh-keygen -f '%s' -R '%s'", found.file, known);
        if (strcmp (strict, "false")) {
            oc_say (OC_ERROR, "Host key for %s has changed and you have requested strict checking.", known);
            oc_die ("Host key verification failed.");
        }
        sc.no_passwords = 1;
        break;
    }
    if (sc.no_passwords) {
        /* A connection allowed through StrictHostKeyChecking=no must not
           expose other services to a changed or revoked host key. */
        int cancelled = 0;
        const struct { int enabled; const char *name; } unsafe[] = {
            { oc_is (O_PasswordAuthentication, "yes"), "Password authentication" },
            { oc_is (O_KbdInteractiveAuthentication, "yes"), "Keyboard-interactive authentication" },
            { !oc_is (O_ForwardAgent, "no"), "Agent forwarding" },
            { oc_is (O_ForwardX11, "yes"), "X11 forwarding" },
            { oc.local.n || oc.remote.n, "Port forwarding" },
            { !oc_is (O_Tunnel, "false"), "Tunnel forwarding" }
        };
        for (size_t i = 0; i < sizeof unsafe / sizeof *unsafe; i++)
            if (unsafe[i].enabled) {
                oc_say (OC_ERROR, "%s is disabled to avoid man-in-the-middle attacks.", unsafe[i].name);
                cancelled = 1;
            }
        sc.agent = NULL;
        oc.local.n = oc.remote.n = 0;
        if (!oc_is (O_UpdateHostKeys, "false"))
            oc_say (OC_ERROR, "UpdateHostkeys is disabled because the host key is not trusted.");
        if (cancelled && oc_is (O_ExitOnForwardFailure, "yes"))
            oc_die ("Error: forwarding disabled due to host key check failure");
    }
    free (first);
    free (type);
    free (print);
    free (low);
    free (known);
}

/* ---- logging in ---- */

/* The words for the methods, in the order in which servers tell them. */
static const char *
sc_methods (int all)
{
    static char text[128];
    static const struct { int bit; const char *name; } names[] = {
        { SSH_AUTH_METHOD_PUBLICKEY, "publickey" }, { SSH_AUTH_METHOD_GSSAPI_KEYEX, "gssapi-keyex" },
        { SSH_AUTH_METHOD_GSSAPI_MIC, "gssapi-with-mic" }, { SSH_AUTH_METHOD_PASSWORD, "password" },
        { SSH_AUTH_METHOD_INTERACTIVE, "keyboard-interactive" }, { SSH_AUTH_METHOD_HOSTBASED, "hostbased" },
    };
    *text = '\0';
    for (size_t i = 0; i < sizeof names / sizeof *names; i++)
        if (all & names[i].bit)
            sprintf (text + strlen (text), "%s%s", *text ? "," : "", names[i].name);
    return text;
}

static void
sc_show_banner (void)
{
    char *text = ssh_get_issue_banner (sc.session);
    if (text && !sc.asked && oc.level >= OC_INFO) {
        fflush (stdout);
        dprintf (2, "%s", text);
        sc.asked = 1;
    }
    ssh_string_free_char (text);
}

/* One try is over: 1 when we are in, 0 to go on. */
static int
sc_tried (int result)
{
    if (result == SSH_AUTH_SUCCESS)
        return 1;
    if (result == SSH_AUTH_ERROR && !ssh_is_connected (sc.session))
        sc_lost ();
    if (result == SSH_AUTH_PARTIAL)
        oc_say (OC_VERBOSE, "Authenticated using \"%s\" with partial success.", "publickey");
    if (result != SSH_AUTH_ERROR)
        oc_say (OC_DEBUG, "Authentications that can continue: %s", sc_methods (ssh_userauth_list (sc.session, NULL)));
    return 0;
}

/* Whether a private key may be used: its file must not be for all. */
static int
sc_private_file (const char *path)
{
    struct stat st;
    if (stat (path, &st) || st.st_uid != getuid () || !(st.st_mode & 077))
        return 1;
    oc_say (OC_ERROR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
    oc_say (OC_ERROR, "@         WARNING: UNPROTECTED PRIVATE KEY FILE!          @");
    oc_say (OC_ERROR, "@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@");
    oc_say (OC_ERROR, "Permissions 0%3.3o for '%s' are too open.", (unsigned) st.st_mode & 0777, path);
    oc_say (OC_ERROR, "It is required that your private key files are NOT accessible by others.");
    oc_say (OC_ERROR, "This private key will be ignored.");
    oc_say (OC_ERROR, "Load key \"%s\": bad permissions", path);
    return 0;
}

/* Read a private key. One that needs a passphrase, or another, is SP_PASSPHRASE. */
static int
sc_load_key (const char *path, const char *passphrase, ssh_key *private)
{
    struct sp_bytes text = { 0 };
    struct sp_key key = { 0 };
    int error = sp_read_file (path, &text) ? SP_ERRNO : sp_read_private ((char *) text.p, passphrase, &key);
    if (!error && !(*private = sp_for_libssh (&key)))
        error = SP_CRYPTO;
    int saved = errno;
    sp_drop (&text);
    sp_key_drop (&key);
    errno = saved;
    return error;
}

/* A key that may open the session: from a file, from a file named by
   CertificateFile, or from the agent. */
struct sc_identity {
    struct sc_identity *next;
    char *name;                 /* the path, or the comment in the agent */
    ssh_key key;                /* the public half or certificate, NULL when not known */
    ssh_key stored;             /* the same as the agent has it */
    struct sp_bytes blob;       /* what KEY is made from */
    int given, listed;          /* named by the user; by CertificateFile */
};

int ssh_agent_is_running (ssh_session session);
ssh_key ssh_agent_get_first_ident (ssh_session session, char **comment);
ssh_key ssh_agent_get_next_ident (ssh_session session, char **comment);
int bssh_userauth_agent_key (ssh_session session, const char *username, ssh_key pubkey, ssh_key signer);

static struct sc_identity *sc_files;

static struct sc_identity **
sc_end (struct sc_identity **at)
{
    while (*at)
        at = &(*at)->next;
    return at;
}

static char *
sc_type (const struct sc_identity *id)
{
    return sk_algorithm (id->blob.p, id->blob.n);
}

/* The number that OpenSSH gives the type of a key. */
static int
sc_type_number (const struct sc_identity *id)
{
    static const char *const names[] = { "RSA", "DSA", "ECDSA", "ED25519", "RSA-CERT", "DSA-CERT", "ECDSA-CERT", "ED25519-CERT",
        "ECDSA-SK", "ECDSA-SK-CERT", "ED25519-SK", "ED25519-SK-CERT" };
    char *type = id->blob.n ? sc_type (id) : NULL;
    int number = -1;
    for (int i = 0; type && i < 12; i++)
        if (!strcmp (sk_name (type), names[i]))
            number = i;
    free (type);
    return number;
}

static void
sc_forget_identity (struct sc_identity *id)
{
    ssh_key_free (id->key);
    ssh_key_free (id->stored);
    sp_drop (&id->blob);
    free (id->name);
    free (id);
}

/* Make the key of libssh from the blob. */
static void
sc_import (struct sc_identity *id)
{
    ssh_string text = id->blob.n ? ssh_string_from_data (id->blob.p, id->blob.n) : NULL;
    char *type = text ? sc_type (id) : NULL;
    if (type && (sk_is_cert (type) ? ssh_pki_import_cert_blob (text, &id->key) : ssh_pki_import_pubkey_blob (text, &id->key)) != SSH_OK)
        id->key = NULL;
    ssh_string_free (text);
    free (type);
}

/* Read the public half of the key PATH, from PATH.pub or PATH. */
static struct sc_identity *
sc_read_identity (const char *path)
{
    struct sc_identity *id = xmalloc (sizeof *id);
    memset (id, 0, sizeof *id);
    id->name = sk_fmt ("%s", path);
    for (int i = 0; i < 2 && !id->blob.n; i++) {
        char *name = sk_fmt ("%s%s", path, i ? "" : ".pub");
        struct sp_bytes text = { 0 };
        static unsigned char blob[SK_BLOB];
        const char *rest;
        if (!sp_read_file (name, &text))
            for (char *line = (char *) text.p; line && *line && !id->blob.n;) {
                char *end = strchr (line, '\n');
                if (end)
                    *end = '\0';
                size_t n = *line == '#' ? 0 : sk_parse_public (line, blob, sizeof blob, &rest);
                if (n && sp_check_public (blob, n) == SP_OK)
                    sp_put (&id->blob, blob, n);
                line = end ? end + 1 : NULL;
            }
        sp_drop (&text);
        free (name);
    }
    sc_import (id);
    return id;
}

/* Whether the certificate is one for users: after the name and the key come
   a serial number and the kind. */
static int
sc_for_users (const struct sc_identity *id)
{
    char *type = sc_type (id);
    size_t n = 0;
    const unsigned char *last = sp_string (id->blob.p, id->blob.n, !strncmp (type, "ssh-ed25519", 11) ? 2 : 3, &n);
    int good = last && last + n + 12 <= id->blob.p + id->blob.n && sp_number (last + n + 8, 4) == 1;
    free (type);
    return good;
}

/* Take ID into the list of files if it is a certificate. */
static void
sc_take_certificate (struct sc_identity *id, const char *path)
{
    char *type = id->blob.n ? sc_type (id) : NULL;
    if (type && sk_is_cert (type)) {
        *sc_end (&sc_files) = id;
        id = NULL;
    } else if (type)
        oc_say (OC_DEBUG, "load_public_identity_files: key %s type %s is not a certificate", path, sk_name (type));
    free (type);
    if (id)
        sc_forget_identity (id);
}

/* Read what there is of the keys that the configuration names. */
static void
sc_read_identities (void)
{
    const struct oc_values *files = &oc.value[O_IdentityFile], *certificates = &oc.value[O_CertificateFile];
    for (struct sc_identity *id = sc_files, *next; id; id = next) {
        next = id->next;
        sc_forget_identity (id);
    }
    sc_files = NULL;
    for (int i = 0; i < files->n; i++) {
        const char *text = files->v[i];
        if (!strcasecmp (text, "none"))
            continue;
        char *path = oc_path (text);
        struct sc_identity *id = sc_read_identity (path);
        id->given = !sc.usual_files;
        oc_say (OC_DEBUG, "identity file %s type %d", path, sc_type_number (id));
        *sc_end (&sc_files) = id;
        if (!certificates->n) {
            char *beside = sk_fmt ("%s-cert", path);
            id = sc_read_identity (beside);
            id->given = !sc.usual_files;
            oc_say (OC_DEBUG, "identity file %s type %d", beside, sc_type_number (id));
            free (id->name);
            id->name = sk_fmt ("%s", path);
            sc_take_certificate (id, beside);
            free (beside);
        }
        free (path);
    }
    for (int i = 0; i < certificates->n; i++) {
        if (!strcasecmp (certificates->v[i], "none"))
            continue;
        char *path = oc_path (certificates->v[i]);
        struct sc_identity *id = sc_read_identity (path);
        id->given = id->listed = 1;
        oc_say (OC_DEBUG, "certificate file %s type %d", path, sc_type_number (id));
        sc_take_certificate (id, path);
        free (path);
    }
}

/* Move ID from the list FROM to the end of TO. */
static void
sc_move_identity (struct sc_identity **from, struct sc_identity *id, struct sc_identity **to)
{
    while (*from != id)
        from = &(*from)->next;
    *from = id->next;
    id->next = NULL;
    *sc_end (to) = id;
}

static int
sc_same_blob (const struct sp_bytes *a, const struct sp_bytes *b)
{
    return a->n == b->n && !memcmp (a->p, b->p, a->n);
}

/* Ask the agent for its keys. Those that are in FILES too go to CHOSEN, the
   others to OTHERS. */
static void
sc_ask_agent (struct sc_identity **files, struct sc_identity **chosen, struct sc_identity **others)
{
    const char *agent = oc_get (O_IdentityAgent);
    if (!agent || !strcmp (agent, "SSH_AUTH_SOCK"))
        agent = getenv ("SSH_AUTH_SOCK");
    else if (!strcasecmp (agent, "none"))
        agent = NULL;
    else if (*agent == '$')
        agent = getenv (agent + 1);
    if (!agent || !*agent || access (agent, F_OK))
        return;
    ssh_options_set (sc.session, SSH_OPTIONS_IDENTITY_AGENT, agent);
    if (!ssh_agent_is_running (sc.session))
        return;
    char *comment = NULL;
    int count = 0;
    struct sc_identity *all = NULL;
    for (ssh_key key = ssh_agent_get_first_ident (sc.session, &comment); key; key = ssh_agent_get_next_ident (sc.session, &comment)) {
        struct sc_identity *id = xmalloc (sizeof *id);
        memset (id, 0, sizeof *id);
        id->name = sk_fmt ("%s", comment ? comment : "");
        ssh_string_free_char (comment);
        comment = NULL;
        id->stored = key;
        ssh_string text = NULL;
        if (ssh_pki_export_pubkey_blob (key, &text) == SSH_OK)
            sp_put (&id->blob, ssh_string_data (text), ssh_string_len (text));
        ssh_string_free (text);
        sc_import (id);
        *sc_end (&all) = id;
        count++;
    }
    if (count)
        oc_say (OC_DEBUG, "get_agent_identities: agent returned %d keys", count);
    while (all) {
        struct sc_identity *id = all, *same = *files;
        while (same && !sc_same_blob (&same->blob, &id->blob))
            same = same->next;
        if (same) {
            sc_move_identity (files, same, chosen);
            ssh_key_free (same->stored);
            same->stored = id->stored;
            id->stored = NULL;
            all = id->next;
            sc_forget_identity (id);
        } else
            sc_move_identity (&all, id, others);
    }
}

/* Whether PubkeyAcceptedAlgorithms has a signature for this key. */
static int
sc_accepted (const struct sc_identity *id)
{
    char *type = id->blob.n ? sc_type (id) : NULL, *list = oc_combine (oc_get (O_PubkeyAcceptedAlgorithms), OC_KEYS);
    int good = !type || sk_match_list (type, list, strlen (list)) == 1;
    if (type && !strncmp (type, "ssh-rsa", 7))
        for (int bits = 256; bits <= 512 && !good; bits += 256) {
            char *name = sk_fmt ("rsa-sha2-%d%s", bits, type + 7);
            good = sk_match_list (name, list, strlen (list)) == 1;
            free (name);
        }
    if (!good)
        oc_say (OC_DEBUG, "Skipping %s key %s - corresponding algorithm not in PubkeyAcceptedAlgorithms", type, id->name);
    free (type);
    free (list);
    return good;
}

/* The keys to try, in the order of OpenSSH: certificates that were named,
   files that the agent has too, the rest of the agent, the rest of the files. */
static struct sc_identity *
sc_choose_identities (void)
{
    struct sc_identity *files = sc_files, *chosen = NULL, *others = NULL;
    sc_files = NULL;
    for (struct sc_identity *id = files, *next; id; id = next) {
        next = id->next;
        char *type = id->blob.n ? sc_type (id) : NULL;
        if (type && sk_is_cert (type) && !sc_for_users (id)) {
            oc_say (OC_DEBUG, "pubkey_prepare: ignoring certificate %s: not a user certificate", id->name);
            struct sc_identity *out = NULL;
            sc_move_identity (&files, id, &out);
            sc_forget_identity (out);
        } else if (id->listed)
            sc_move_identity (&files, id, &chosen);
        free (type);
    }
    sc_ask_agent (&files, &chosen, &others);
    if (!oc_is (O_IdentitiesOnly, "yes")) {
        *sc_end (&chosen) = others;
        others = NULL;
    }
    *sc_end (&chosen) = files;
    for (struct sc_identity *id = others, *next; id; id = next) {
        next = id->next;
        sc_forget_identity (id);
    }
    for (struct sc_identity *id = chosen, *next; id; id = next) {
        next = id->next;
        if (!sc_accepted (id)) {
            struct sc_identity *out = NULL;
            sc_move_identity (&chosen, id, &out);
            sc_forget_identity (out);
        }
    }
    return chosen;
}

/* How messages name ID: file, type, fingerprint and origin. */
static char *
sc_describe (const struct sc_identity *id)
{
    if (!id->blob.n)
        return sk_fmt ("%s ", id->name);
    struct sp_bytes plain = { 0 };
    sp_plain (id->blob.p, id->blob.n, &plain);
    char *type = sc_type (id), *print = sk_fingerprint (plain.p, plain.n, 0);
    char *text = sk_fmt ("%s %s %s%s%s", id->name, sk_name (type), print, id->given ? " explicit" : "", id->stored ? " agent" : "");
    free (type);
    free (print);
    sp_drop (&plain);
    return text;
}

/* Read the private key of ID, asking for its passphrase. */
static ssh_key
sc_open_identity (const struct sc_identity *id)
{
    const char *path = id->name;
    struct stat st;
    ssh_key private = NULL;
    if (stat (path, &st)) {
        oc_say (id->given ? OC_INFO : OC_DEBUG3, "no such identity: %s: %s", path, strerror (errno));
        return NULL;
    }
    if (!sc_private_file (path))
        return NULL;
    int error = sc_load_key (path, "", &private);
    if (error && error != SP_PASSPHRASE) {
        oc_say (OC_ERROR, "Load key \"%s\": %s", path, error == SP_CRYPTO && id->key ? "invalid format" : sp_error_text (error));
        return NULL;
    }
    char *question = sk_fmt ("Enter passphrase for key '%s': ", path);
    for (int i = 0; error && i < atoi (oc_get (O_NumberOfPasswordPrompts)); i++) {
        char *secret = oc_is (O_BatchMode, "yes") ? NULL : sk_ask (question, 0);
        if (!secret || !*secret) {
            sk_forget (secret);
            break;
        }
        error = sc_load_key (path, secret, &private);
        sk_forget (secret);
    }
    free (question);
    if (error)
        return NULL;
    if (id->key && ssh_key_cmp (id->key, private, SSH_KEY_CMP_PUBLIC)) {
        oc_say (OC_ERROR, "identity_sign: private key %s contents do not match public", path);
        ssh_key_free (private);
        return NULL;
    }
    return private;
}

/* Try the key ID of the list ALL. */
static int
sc_try_identity (struct sc_identity *all, struct sc_identity *id)
{
    const struct sc_identity *with = id;
    char *mark = sc_describe (id);
    int result = SSH_AUTH_DENIED;
    if (!id->key)
        oc_say (OC_DEBUG, "Trying private key: %s", id->name);
    else {
        oc_say (OC_DEBUG, "Offering public key: %s", mark);
        result = ssh_userauth_try_publickey (sc.session, NULL, id->key);
        sc_show_banner ();
        if (result != SSH_AUTH_SUCCESS) {
            free (mark);
            return sc_tried (result);
        }
        oc_say (OC_DEBUG, "Server accepts key: %s", mark);
        char *type = sc_type (id);
        /* A certificate is signed for with the key it belongs to. */
        if (sk_is_cert (type) && !id->stored) {
            struct sp_bytes plain = { 0 };
            sp_plain (id->blob.p, id->blob.n, &plain);
            for (with = all; with && !sc_same_blob (&with->blob, &plain); with = with->next)
                ;
            sp_drop (&plain);
            if (!with) {
                oc_say (OC_DEBUG, "sign_and_send_pubkey: no separate private key for certificate \"%s\"", id->name);
                with = id;
            }
        }
        free (type);
    }
    free (mark);
    if (with->stored) {
        result = bssh_userauth_agent_key (sc.session, NULL, id->key, with->stored);
        if (result == SSH_AUTH_ERROR && ssh_is_connected (sc.session)) {
            char *type = sc_type (id);
            oc_say (OC_ERROR, "sign_and_send_pubkey: signing failed for %s \"%s\" from agent: agent refused operation", sk_name (type),
                    id->name);
            free (type);
        }
    } else {
        ssh_key private = sc_open_identity (with);
        if (!private)
            return 0;
        char *type = id->key ? sc_type (id) : NULL;
        if (!type || !sk_is_cert (type) || ssh_pki_copy_cert_to_privkey (id->key, private) == SSH_OK)
            result = ssh_userauth_publickey (sc.session, NULL, private);
        free (type);
        ssh_key_free (private);
    }
    sc_show_banner ();
    return sc_tried (result);
}

static int
sc_try_keys (void)
{
    struct sc_identity *all = sc_choose_identities ();
    int in = 0;
    for (struct sc_identity *id = all; id; id = id->next) {
        char *mark = sc_describe (id);
        oc_say (OC_DEBUG, "Will attempt key: %s", mark);
        free (mark);
    }
    for (struct sc_identity *id = all; id && !in; id = id->next)
        in = sc_try_identity (all, id);
    /* A server may ask for a second key. */
    sc_files = all;
    return in;
}

static int
sc_try_password (int *methods)
{
    char *question = sk_fmt ("%s@%s's password: ", oc.user, oc.host);
    int most = atoi (oc_get (O_NumberOfPasswordPrompts)), in = 0;
    for (int i = 0; i < most && !in && *methods & SSH_AUTH_METHOD_PASSWORD; i++) {
        if (i)
            oc_say (OC_ERROR, "Permission denied, please try again.");
        char *secret = sk_ask (question, 0);
        int result = ssh_userauth_password (sc.session, NULL, secret ? secret : "");
        sk_forget (secret);
        sc_show_banner ();
        in = sc_tried (result);
        *methods = ssh_userauth_list (sc.session, NULL);
    }
    free (question);
    return in;
}

static int
sc_try_questions (void)
{
    int most = atoi (oc_get (O_NumberOfPasswordPrompts));
    const char *devices = oc_get (O_KbdInteractiveDevices);
    for (int i = 0; i < most; i++) {
        int result = ssh_userauth_kbdint (sc.session, NULL, devices);
        int shown = 0;
        while (result == SSH_AUTH_INFO) {
            const char *name = ssh_userauth_kbdint_getname (sc.session), *text = ssh_userauth_kbdint_getinstruction (sc.session);
            int n = ssh_userauth_kbdint_getnprompts (sc.session);
            if (name && *name)
                oc_say (OC_INFO, "(%s@%s) %s", oc.user, oc.host, name);
            if (text && *text)
                oc_say (OC_INFO, "(%s@%s) %s", oc.user, oc.host, text);
            for (int k = 0; k < n; k++) {
                char echo = 0;
                const char *prompt = ssh_userauth_kbdint_getprompt (sc.session, k, &echo);
                char *question = sk_fmt ("(%s@%s) %s", oc.user, oc.host, prompt ? prompt : "");
                char *answer = sk_ask (question, echo ? SK_ECHO : 0);
                ssh_userauth_kbdint_setanswer (sc.session, k, answer ? answer : "");
                sk_forget (answer);
                free (question);
                shown = 1;
            }
            result = ssh_userauth_kbdint (sc.session, NULL, devices);
        }
        sc_show_banner ();
        if (sc_tried (result))
            return 1;
        if (!shown || !(ssh_userauth_list (sc.session, NULL) & SSH_AUTH_METHOD_INTERACTIVE))
            break;
    }
    return 0;
}

static void
sc_log_in (void)
{
    int result = ssh_userauth_none (sc.session, NULL), in = result == SSH_AUTH_SUCCESS;
    const char *order = oc_get (O_PreferredAuthentications), *with = "none";
    int batch = oc_is (O_BatchMode, "yes");
    sc_show_banner ();
    if (!in && result == SSH_AUTH_ERROR)
        sc_lost ();
    int methods = ssh_userauth_list (sc.session, NULL);
    if (!in)
        oc_say (OC_DEBUG, "Authentications that can continue: %s", sc_methods (methods));
    if (!order)
        order = "publickey,keyboard-interactive,password";
    for (const char *p = order; *p && !in; p += strcspn (p, ","), p += *p == ',') {
        size_t n = strcspn (p, ",");
#define IS(name) (n == strlen (name) && !strncmp (p, name, n))
        if (IS ("publickey") || IS ("keyboard-interactive") || IS ("password"))
            oc_say (OC_DEBUG, "Next authentication method: %.*s", (int) n, p);
        if (IS ("publickey") && methods & SSH_AUTH_METHOD_PUBLICKEY && !oc_is (O_PubkeyAuthentication, "false"))
            in = sc_try_keys (), with = "publickey";
        else if (IS ("keyboard-interactive") && methods & SSH_AUTH_METHOD_INTERACTIVE && !batch && !sc.no_passwords &&
                 oc_is (O_KbdInteractiveAuthentication, "yes"))
            in = sc_try_questions (), with = "keyboard-interactive";
        else if (IS ("password") && methods & SSH_AUTH_METHOD_PASSWORD && !batch && !sc.no_passwords &&
                 oc_is (O_PasswordAuthentication, "yes"))
            in = sc_try_password (&methods), with = "password";
#undef IS
        if (!in) {
            methods = ssh_userauth_list (sc.session, NULL);
            if (!ssh_is_connected (sc.session))
                sc_lost ();
        }
    }
    if (!in) {
        oc_say (OC_DEBUG, "No more authentication methods to try.");
        oc_die ("%s@%s: Permission denied (%s).", oc.user, oc.host, sc_methods (methods));
    }
    oc_say (OC_VERBOSE, "Authenticated to %s ([%s]:%d) using \"%s\".", oc.host, sc.address, sc.port, with);
}

/* ---- channels ---- */

static void
sc_channel_status (ssh_session session, ssh_channel channel, int status, void *data)
{
    (void) session;
    (void) channel;
    ((struct sc_channel *) data)->status = status;
}

static void
sc_channel_signal (ssh_session session, ssh_channel channel, const char *name, int core, const char *text,
                   const char *language, void *data)
{
    (void) session, (void) channel, (void) core, (void) text, (void) language;
    ((struct sc_channel *) data)->status = 255;
    oc_say (OC_DEBUG, "Exit signal %s", name);
}

static int
sc_step (int fd)
{
    struct stat st;
    return !fstat (fd, &st) && (S_ISREG (st.st_mode) || S_ISSOCK (st.st_mode)) ? 16384 : 4096;
}

static struct sc_channel *
sc_new_channel (int kind, int in, int out, int err)
{
    struct sc_channel *c = calloc (1, sizeof *c);
    if (!c)
        oc_die ("out of memory");
    c->kind = kind;
    c->in = in;
    c->out = out;
    c->err = err;
    c->in_open = in >= 0;
    c->status = -1;
    c->id = sc.next_id++;
    c->escape = -1;
    c->line_start = 1;
    c->out_step = sc_step (out);
    c->err_step = err >= 0 ? sc_step (err) : 0;
    struct sc_channel **last = &sc.channels;
    while (*last)
        last = &(*last)->next;
    *last = c;
    return c;
}

static void
sc_attach (struct sc_channel *c, ssh_channel ch)
{
    c->ch = ch;
    c->calls.userdata = c;
    c->calls.channel_exit_status_function = sc_channel_status;
    c->calls.channel_exit_signal_function = sc_channel_signal;
    ssh_callbacks_init (&c->calls);
    ssh_set_channel_callbacks (ch, &c->calls);
}

/* The terminal of FD: how large it is. */
static void
sc_terminal_size (int fd, int *columns, int *rows)
{
    struct winsize size;
    *columns = *rows = 0;
    if (!ioctl (fd, TIOCGWINSZ, &size)) {
        *columns = size.ws_col;
        *rows = size.ws_row;
    }
}

/* Start a command, a shell or a subsystem on C. TERM is NULL without a
   terminal; ENVIRONMENT ends with NULL. Returns what failed. */
static const char *
sc_start (struct sc_channel *c, const char *term, char **environment, const char *command, int subsystem, int agent)
{
    const char *bad = NULL;
    ssh_set_blocking (sc.session, 1);
    ssh_channel ch = ssh_channel_new (sc.session);
    if (!ch || ssh_channel_open_session (ch) != SSH_OK) {
        if (!ssh_is_connected (sc.session))
            sc_lost ();
        if (ch)
            ssh_channel_free (ch);
        ssh_set_blocking (sc.session, 0);
        return "open";
    }
    sc_attach (c, ch);
    if (agent && sc.agent)
        ssh_channel_request_auth_agent (ch);
    if (c->main && !oc_is (O_ForwardX11, "no") && getenv ("DISPLAY"))
        oc_say (OC_INFO, "X11 forwarding request failed on channel %d", c->id);
    if (term) {
        int columns, rows;
        sc_terminal_size (c->in, &columns, &rows);
        /* A terminal elsewhere without one here to copy is a plain pipe. */
        static const unsigned char plain[] = { 36, 0, 0, 0, 0, 50, 0, 0, 0, 0, 51, 0, 0, 0, 0, 53, 0, 0, 0, 0,
                                               70, 0, 0, 0, 0, 72, 0, 0, 0, 0, 0 };
        int refused = c->client && !isatty (c->in) ?
            ssh_channel_request_pty_size_modes (ch, term, columns, rows, plain, sizeof plain) :
            ssh_channel_request_pty_size (ch, term, columns, rows);
        if (refused != SSH_OK) {
            oc_say (OC_INFO, "PTY allocation request failed on channel %d", c->id);
            c->tty = 0;
        }
    }
    for (char **e = environment; e && *e; e++) {
        char *eq = strchr (*e, '='), *name = eq ? sk_dup (*e, eq - *e) : NULL;
        if (name) {
            oc_say (OC_DEBUG, "channel %d: setting env %s = \"%s\"", c->id, name, eq + 1);
            ssh_channel_request_env (ch, name, eq + 1);
        }
        free (name);
    }
    if (subsystem)
        bad = ssh_channel_request_subsystem (ch, command) == SSH_OK ? NULL : "subsystem";
    else if (command) {
        oc_say (OC_DEBUG, "Sending command: %s", command);
        bad = ssh_channel_request_exec (ch, command) == SSH_OK ? NULL : "exec";
    } else
        bad = ssh_channel_request_shell (ch) == SSH_OK ? NULL : "shell";
    if (bad && !ssh_is_connected (sc.session))
        sc_lost ();
    ssh_set_blocking (sc.session, 0);
    return bad;
}

/* The variables to send: those of SendEnv and SetEnv. */
static char **
sc_environment (void)
{
    extern char **environ;
    const struct oc_values *send = &oc.value[O_SendEnv], *set = &oc.value[O_SetEnv];
    int all = 0, n = 0;
    while (environ && environ[all])
        all++;
    char **out = calloc (all + set->n + 1, sizeof *out);
    for (int i = 0; out && i < all; i++) {
        char *name = sk_dup (environ[i], strcspn (environ[i], "="));
        for (int k = 0; k < send->n; k++)
            if (oc_pattern (name, send->v[k], strlen (send->v[k]))) {
                out[n++] = environ[i];
                break;
            }
        free (name);
    }
    for (int i = 0; out && i < set->n; i++)
        out[n++] = set->v[i];
    return out;
}

/* ---- forwardings ---- */

static int
sc_unix_address (const char *path, struct sockaddr_un *a)
{
    memset (a, 0, sizeof *a);
    a->sun_family = AF_UNIX;
    if (strlen (path) >= sizeof a->sun_path) {
        errno = ENAMETOOLONG;
        return 0;
    }
    strcpy (a->sun_path, path);
    return 1;
}

static int
sc_dial_unix (const char *path)
{
    struct sockaddr_un a;
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && (!sc_unix_address (path, &a) || connect (fd, (struct sockaddr *) &a, sizeof a))) {
        int why = errno;
        close (fd);
        errno = why;
        return -1;
    }
    return fd;
}

/* Connect to a place on this side, for a forwarding from the other. */
static int
sc_dial (const char *host, int port)
{
    if (port == -1) {
        int fd = sc_dial_unix (host);
        if (fd < 0)
            oc_say (OC_ERROR, "connect_to %s: %s", host, strerror (errno));
        return fd;
    }
    struct addrinfo hints = { .ai_family = sc_family (), .ai_socktype = SOCK_STREAM }, *all = NULL;
    char text[16];
    int fd = -1, error;
    snprintf (text, sizeof text, "%d", port);
    if ((error = getaddrinfo (host, text, &hints, &all))) {
        oc_say (OC_ERROR, "connect_to %s: unknown host (%s)", host, bos_gai_text (error));
        return -1;
    }
    for (struct addrinfo *a = all; a && fd < 0; a = a->ai_next) {
        fd = socket (a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd >= 0 && connect (fd, a->ai_addr, a->ai_addrlen)) {
            close (fd);
            fd = -1;
        }
    }
    freeaddrinfo (all);
    if (fd < 0)
        oc_say (OC_ERROR, "connect_to %s port %d: failed.", host, port);
    return fd;
}

static ssh_channel
sc_join (int fd)
{
    ssh_channel ch = fd >= 0 ? ssh_channel_new (sc.session) : NULL;
    if (!ch) {
        if (fd >= 0)
            close (fd);
        return NULL;
    }
    fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) | O_NONBLOCK);
    struct sc_channel *c = sc_new_channel (SC_STREAM, fd, fd, -1);
    c->own = 1;
    sc_attach (c, ch);
    return ch;
}

/* The server passes a connection on to us. */
static ssh_channel
sc_from_server (ssh_session session, const char *address, int port, const char *from, int from_port, void *data)
{
    (void) session, (void) address, (void) data;
    for (int i = 0; i < sc.remote_n; i++)
        if (sc.remote[i].listen_port == port) {
            oc_say (OC_DEBUG, "client_request_forwarded_tcpip: listen %s port %d, originator %s port %d", address, port, from, from_port);
            struct oc_forward *f = &sc.remote[i];
            if (!f->dynamic)
                return sc_join (sc_dial (f->to, f->to_port));
            ssh_channel ch = ssh_channel_new (sc.session);
            if (ch)
                sc_attach (sc_new_channel (SC_REMOTE_SOCKS, -1, -1, -1), ch);
            return ch;
        }
    return NULL;
}

static ssh_channel
sc_agent_from_server (ssh_session session, void *data)
{
    (void) session, (void) data;
    return sc.agent ? sc_join (sc_dial_unix (sc.agent)) : NULL;
}

/* libssh has no call for a connection to a socket path of the other side:
   it reaches us as a request of a kind that it does not know. */
static int
sc_message (ssh_session session, ssh_message message, void *data)
{
    (void) session, (void) data;
    if (ssh_message_type (message) != SSH_REQUEST_CHANNEL_OPEN ||
        ssh_message_subtype (message) != SSH_CHANNEL_UNKNOWN || sc.remote_paths != 1)
        return 1;
    for (int i = 0; i < sc.remote_n; i++)
        if (sc.remote[i].listen_port == -1 && !sc.remote[i].dynamic) {
            int fd = sc_dial (sc.remote[i].to, sc.remote[i].to_port);
            ssh_channel ch = fd >= 0 ? ssh_message_channel_request_open_reply_accept (message) : NULL;
            if (!ch) {
                if (fd >= 0)
                    close (fd);
                return 1;
            }
            fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) | O_NONBLOCK);
            struct sc_channel *c = sc_new_channel (SC_STREAM, fd, fd, -1);
            c->own = 1;
            sc_attach (c, ch);
            return 0;
        }
    return 1;
}

static void
sc_add_listener (int fd, const struct oc_forward *f, const char *path)
{
    struct sc_listener *l = calloc (1, sizeof *l);
    l->fd = fd;
    l->f = *f;
    l->f.listen = f->listen ? sk_fmt ("%s", f->listen) : NULL;
    l->f.to = f->to ? sk_fmt ("%s", f->to) : NULL;
    l->path = path ? sk_fmt ("%s", path) : NULL;
    l->next = sc.listeners;
    sc.listeners = l;
}

/* Listen here for F; 0 when nothing could be bound. */
static int
sc_listen (const struct oc_forward *f)
{
    if (sc.no_passwords)
        return 0;
    int bound = 0, on = 1;
    if (f->listen_port == -1) {
        struct sockaddr_un a;
        int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (oc_is (O_StreamLocalBindUnlink, "yes"))
            unlink (f->listen);
        mode_t mask = umask (strtol (oc_get (O_StreamLocalBindMask), NULL, 8));
        int good = fd >= 0 && sc_unix_address (f->listen, &a) && !bind (fd, (struct sockaddr *) &a, sizeof a) && !listen (fd, 128);
        umask (mask);
        if (!good) {
            oc_say (OC_ERROR, "unix_listener: cannot bind to path %s: %s", f->listen, strerror (errno));
            if (fd >= 0)
                close (fd);
            return 0;
        }
        sc_add_listener (fd, f, f->listen);
        return 1;
    }
    /* Without a name only this computer may connect, unless -g is given. */
    const char *host = f->listen;
    int open_to_all = host ? !*host || !strcmp (host, "*") : oc_is (O_GatewayPorts, "yes");
    struct addrinfo hints = { .ai_family = sc_family (), .ai_socktype = SOCK_STREAM, .ai_flags = open_to_all ? AI_PASSIVE : 0 },
        *all = NULL;
    char port[16], name[NI_MAXHOST];
    snprintf (port, sizeof port, "%d", f->listen_port);
    int error = getaddrinfo (open_to_all ? NULL : host ? host : "localhost", port, &hints, &all);
    if (error) {
        oc_say (OC_ERROR, "channel_setup_fwd_listener_tcpip: getaddrinfo(%s): %s", host ? host : "localhost", bos_gai_text (error));
        return 0;
    }
    for (struct addrinfo *a = all; a; a = a->ai_next) {
        if (getnameinfo (a->ai_addr, a->ai_addrlen, name, sizeof name, NULL, 0, NI_NUMERICHOST))
            continue;
        int fd = socket (a->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (fd < 0)
            continue;
        setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
        if (a->ai_family == AF_INET6)
            setsockopt (fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof on);
        oc_say (OC_DEBUG, "Local forwarding listening on %s port %s.", name, port);
        if (bind (fd, a->ai_addr, a->ai_addrlen)) {
            /* A second address that this computer lacks is not worth words. */
            oc_say (a->ai_next ? OC_VERBOSE : OC_ERROR, "bind [%s]:%s: %s", name, port, strerror (errno));
            close (fd);
            continue;
        }
        if (listen (fd, 128)) {
            oc_say (OC_ERROR, "listen [%s]:%s: %s", name, port, strerror (errno));
            close (fd);
            continue;
        }
        sc_add_listener (fd, f, NULL);
        bound = 1;
    }
    freeaddrinfo (all);
    if (!bound)
        oc_say (OC_ERROR, "channel_setup_fwd_listener_tcpip: cannot listen to port: %d", f->listen_port);
    return bound;
}

/* The address to ask the server to listen on. */
static const char *
sc_remote_address (const struct oc_forward *f)
{
    return !f->listen ? "localhost" : !strcmp (f->listen, "*") ? "" : f->listen;
}

/* Have the server listen for F. Returns the port, 0 when it refuses, or 1
   for a path. */
static int
sc_listen_remote (const struct oc_forward *asked)
{
    struct oc_forward f = *asked;
    int port = f.listen_port, good;
    /* Connections to a path do not tell which one, so there can be one. */
    if (sc.no_passwords || sc.remote_n >= 64 || (f.listen_port == -1 && sc.remote_paths))
        return 0;
    ssh_set_blocking (sc.session, 1);
    if (f.listen_port == -1) {
        ssh_buffer request = ssh_buffer_new ();
        uint32_t n = htonl (strlen (f.listen));
        ssh_buffer_add_data (request, &n, 4);
        ssh_buffer_add_data (request, f.listen, strlen (f.listen));
        good = ssh_global_request (sc.session, "streamlocal-forward@openssh.com", request, 1) == SSH_OK;
        ssh_buffer_free (request);
        port = 1;
        sc.remote_paths += good;
    } else {
        good = ssh_channel_listen_forward (sc.session, sc_remote_address (&f), f.listen_port, &port) == SSH_OK;
        if (f.listen_port)
            port = f.listen_port;
        f.listen_port = port;
    }
    ssh_set_blocking (sc.session, 0);
    if (good) {
        f.listen = f.listen ? sk_fmt ("%s", f.listen) : NULL;
        f.to = f.to ? sk_fmt ("%s", f.to) : NULL;
        sc.remote[sc.remote_n++] = f;
    }
    return good ? port : 0;
}

/* Set up what -L, -R and -D ask for. */
static void
sc_forward_all (void)
{
    int strict = oc_is (O_ExitOnForwardFailure, "yes"), bad = 0;
    for (int i = 0; i < oc.local.n; i++)
        bad |= !sc_listen (&oc.local.v[i]);
    if (bad) {
        oc_say (OC_ERROR, "Could not request local forwarding.");
        if (strict)
            oc_end (255);
    }
    for (int i = 0; i < oc.remote.n; i++) {
        struct oc_forward f = oc.remote.v[i];
        int port = sc_listen_remote (&f);
        if (!port) {
            if (f.listen_port == -1)
                oc_say (strict ? OC_FATAL : OC_INFO, "%s: remote port forwarding failed for listen path %s",
                        strict ? "Error" : "Warning", f.listen);
            else
                oc_say (strict ? OC_FATAL : OC_INFO, "%s: remote port forwarding failed for listen port %d",
                        strict ? "Error" : "Warning", f.listen_port);
            if (strict)
                oc_end (255);
        } else if (!f.listen_port) {
            if (f.dynamic)
                oc_say (OC_INFO, "Allocated port %d for dynamic remote forward", port);
            else if (f.to_port == -1)
                oc_say (OC_INFO, "Allocated port %d for remote forward to %s", port, f.to);
            else
                oc_say (OC_INFO, "Allocated port %d for remote forward to %s:%d", port, f.to, f.to_port);
        }
    }
}

/* Begin a connection from this side through the server. */
static void
sc_begin_stream (struct sc_channel *c)
{
    ssh_channel ch = ssh_channel_new (sc.session);
    if (!ch) {
        c->dead = 1;
        return;
    }
    sc_attach (c, ch);
    c->kind = SC_STREAM;
    c->opening = 1;
    sc.again = 1;
}

static void
sc_open_stream (struct sc_channel *c)
{
    int result = c->to.to_port == -1 ?
        ssh_channel_open_forward_unix (c->ch, c->to.to, "127.0.0.1", 65535) :
        ssh_channel_open_forward (c->ch, c->to.to, c->to.to_port, "127.0.0.1", 65535);
    if (result == SSH_AGAIN)
        return;
    c->opening = 0;
    if (result == SSH_OK)
        return;
    const char *why = ssh_get_error (sc.session), *text = strrchr (why, '(');
    oc_say (OC_INFO, "channel %d: open failed: connect failed: %.*s", c->id, text ? (int) strcspn (text + 1, ")") : (int) strlen (why),
            text ? text + 1 : why);
    if (c->main) {
        oc_say (OC_FATAL, "stdio forwarding failed");
        c->status = 255;
    }
    c->dead = 1;
}

/* What a SOCKS client asks for in FROM, once it is all there. Returns 1 with
   the place in C, and the answers in REPLY. */
static int
sc_socks (struct sc_channel *c, struct sc_buffer *from, struct sc_buffer *reply)
{
    unsigned char *p = (unsigned char *) from->data + from->at;
    size_t n = from->n - from->at, used = 0;
    if (!n)
        return 0;
    if (p[0] == 4) {
        if (n < 9)
            return 0;
        unsigned char *user = p + 8, *end = memchr (user, 0, n - 8);
        if (!end)
            return 0;
        if (!p[4] && !p[5] && !p[6] && p[7]) {
            unsigned char *name = end + 1, *stop = memchr (name, 0, p + n - name);
            if (!stop)
                return 0;
            c->to.to = sk_fmt ("%s", (char *) name);
            end = stop;
        } else
            c->to.to = sk_fmt ("%d.%d.%d.%d", p[4], p[5], p[6], p[7]);
        c->to.to_port = p[2] << 8 | p[3];
        used = end + 1 - p;
        if (p[1] != 1) {
            c->dead = 1;
            return 0;
        }
        memcpy (reply->data + reply->n, "\0\x5a\0\0\0\0\0\0", 8);
        reply->n += 8;
    } else if (p[0] == 5 && !c->escaped) {
        if (n < 2 || n < 2u + p[1])
            return 0;
        if (!memchr (p + 2, 0, p[1])) {
            c->dead = 1;
            return 0;
        }
        from->at += 2 + p[1];
        c->escaped = 1;
        memcpy (reply->data + reply->n, "\5\0", 2);
        reply->n += 2;
        return sc_socks (c, from, reply);
    } else if (p[0] == 5) {
        if (n < 5)
            return 0;
        size_t size = p[3] == 1 ? 4 : p[3] == 4 ? 16 : p[3] == 3 ? p[4] + 1u : 0;
        if (!size || p[1] != 1) {
            c->dead = 1;
            return 0;
        }
        if (n < 6 + size)
            return 0;
        char text[INET6_ADDRSTRLEN];
        c->to.to = p[3] == 3 ? sk_dup ((char *) p + 5, p[4]) :
            sk_fmt ("%s", inet_ntop (p[3] == 1 ? AF_INET : AF_INET6, p + 4, text, sizeof text));
        c->to.to_port = p[4 + size] << 8 | p[5 + size];
        used = 6 + size;
        memcpy (reply->data + reply->n, "\5\0\0\1\0\0\0\0\0\0", 10);
        reply->n += 10;
    } else {
        c->dead = 1;
        return 0;
    }
    from->at += used;
    if (from->at == from->n)
        from->at = from->n = 0;
    c->escaped = 0;
    oc_say (OC_DEBUG, "channel %d: dynamic request: socks target %s port %d", c->id, c->to.to, c->to.to_port);
    return 1;
}

/* Whether PermitRemoteOpen lets the other side connect to C's place. */
static int
sc_permitted (const struct sc_channel *c)
{
    const struct oc_values *v = &oc.value[O_PermitRemoteOpen];
    if (!v->n || !strcasecmp (v->v[0], "any"))
        return 1;
    for (int i = 0; i < v->n; i++) {
        const char *colon = strrchr (v->v[i], ':');
        if (!colon)
            continue;
        const char *host = v->v[i];
        size_t n = colon - host;
        if (n >= 2 && *host == '[' && colon[-1] == ']') {
            host++;
            n -= 2;
        }
        int all = n == 1 && *host == '*';
        if ((all || (n == strlen (c->to.to) && !strncasecmp (host, c->to.to, n))) &&
            (!strcmp (colon + 1, "*") || ssh_option_port (colon + 1) == c->to.to_port))
            return 1;
    }
    return 0;
}

static void
sc_accept (struct sc_listener *l)
{
    int fd = accept4 (l->fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK), on = 1;
    if (fd < 0)
        return;
    setsockopt (fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    struct sc_channel *c = sc_new_channel (l->f.dynamic ? SC_SOCKS : SC_STREAM, fd, fd, -1);
    c->own = 1;
    /* The listener may be cancelled while this channel is opening. */
    c->to.to_port = l->f.to_port;
    if (!l->f.dynamic)
        c->to.to = sk_fmt ("%s", l->f.to);
    if (!l->f.dynamic)
        sc_begin_stream (c);
}

/* ---- escapes ---- */

/* A cancel request names only the listening end, not the destination. */
static int
sc_same_listener (const struct oc_forward *a, const struct oc_forward *b)
{
    return a->listen_port == b->listen_port &&
        !strcmp (a->listen ? a->listen : "", b->listen ? b->listen : "");
}

static int
sc_cancel (const struct oc_forward *f, int remote)
{
    if (remote) {
        for (int i = 0; i < sc.remote_n; i++) {
            struct oc_forward *r = &sc.remote[i];
            if (!sc_same_listener (r, f) || f->listen_port <= 0)
                continue;
            ssh_set_blocking (sc.session, 1);
            int result = ssh_channel_cancel_forward (sc.session, sc_remote_address (r), r->listen_port);
            ssh_set_blocking (sc.session, 0);
            if (result != SSH_OK)
                return 0;
            free (r->listen);
            free (r->to);
            memmove (r, r + 1, (sc.remote_n - i - 1) * sizeof *r);
            sc.remote_n--;
            return 1;
        }
        return 0;
    }
    int found = 0;
    for (struct sc_listener **at = &sc.listeners; *at;) {
        struct sc_listener *l = *at;
        if (l->f.dynamic != f->dynamic || !sc_same_listener (&l->f, f)) {
            at = &l->next;
            continue;
        }
        found = 1;
        close (l->fd);
        if (l->path)
            unlink (l->path);
        *at = l->next;
        free (l->path);
        free (l->f.listen);
        free (l->f.to);
        free (l);
    }
    return found;
}

static void
sc_local_command (const char *line)
{
    fflush (stdout);
    pid_t pid = fork ();
    if (!pid)
        sc_become_shell (line);
    while (pid > 0 && waitpid (pid, NULL, 0) < 0 && errno == EINTR) {
        if (bos_stopped () || sc_quit) {
            QUIT;
            oc_end (255);
        }
    }
}

static void
sc_escape_command (const char *line)
{
    const char *s = line + strspn (line, " \t");
    if (*s == '-')
        s++;
    if (!*s)
        return;
    int allow = oc_is (O_PermitLocalCommand, "yes");
    if (strchr ("hH?", *s)) {
        oc_say (OC_INFO, "Commands:");
        oc_say (OC_INFO, "      -L[bind_address:]port:host:hostport    Request local forward");
        oc_say (OC_INFO, "      -R[bind_address:]port:host:hostport    Request remote forward");
        oc_say (OC_INFO, "      -D[bind_address:]port                  Request dynamic forward");
        oc_say (OC_INFO, "      -KL[bind_address:]port                 Cancel local forward");
        oc_say (OC_INFO, "      -KR[bind_address:]port                 Cancel remote forward");
        oc_say (OC_INFO, "      -KD[bind_address:]port                 Cancel dynamic forward");
        if (allow)
            oc_say (OC_INFO, "      !args                                  Execute local command");
        return;
    }
    if (*s == '!' && allow) {
        sc_local_command (s + 1);
        return;
    }
    int cancel = *s == 'K';
    s += cancel;
    if (!*s || !strchr ("LRD", *s)) {
        oc_say (OC_INFO, "Invalid command.");
        return;
    }
    int remote = *s == 'R', dynamic = *s == 'D';
    char *spec = oc_expand (s + 1, NULL, 1);
    struct oc_forward f;
    int good = spec && (oc_parse_forward (spec, &f, cancel || dynamic, remote && !cancel) ||
                        (remote && !cancel && oc_parse_forward (spec, &f, 1, 1)));
    free (spec);
    if (!good) {
        oc_say (OC_INFO, cancel ? "Bad forwarding close specification." :
                remote ? "Bad remote forwarding specification." : "Bad local forwarding specification.");
        return;
    }
    if (cancel) {
        f.dynamic = dynamic;
        oc_say (OC_INFO, sc_cancel (&f, remote) ? "Canceled forwarding." : "Unknown port forwarding.");
    } else {
        good = remote ? sc_listen_remote (&f) : sc_listen (&f);
        oc_say (OC_INFO, good ? "Forwarding port." : "Port forwarding failed.");
    }
    free (f.listen);
    free (f.to);
}

static void
sc_escape_help (struct sc_channel *c)
{
    char e = (char) c->escape;
    dprintf (c->err, "%c?\r\nSupported escape sequences:\r\n"
             " %c.   - terminate %s\r\n"
             " %cB   - send a BREAK to the remote system\r\n",
             e, e, c->client ? "session" : "connection (and any multiplexed sessions)", e);
    if (!c->client && oc_is (O_EnableEscapeCommandline, "yes"))
        dprintf (c->err, " %cC   - open a command line\r\n", e);
    dprintf (c->err, " %cR   - request rekey\r\n", e);
    if (!c->client)
        dprintf (c->err, " %cV/v - decrease/increase verbosity (LogLevel)\r\n %c^Z  - suspend ssh\r\n", e, e);
    dprintf (c->err, " %c#   - list forwarded connections\r\n", e);
    if (!c->client)
        dprintf (c->err, " %c&   - background ssh (when waiting for connections to terminate)\r\n", e);
    dprintf (c->err, " %c?   - this message\r\n"
             " %c%c   - send the escape character by typing it twice\r\n"
             "(Note that escapes are only recognized immediately after newline.)\r\n", e, e, e);
}

/* Take the escapes out of what was typed. Returns 0 to end the session. */
static int
sc_escapes (struct sc_channel *c, char *data, size_t *n)
{
    size_t kept = 0;
    char out[2 * 4096 + 2];
    for (size_t i = 0; i < *n; i++) {
        unsigned char k = data[i];
        if (c->escaped) {
            c->escaped = 0;
            if (k == '.')
                return 0;
            if (c->client && (k == 26 || k == 'V' || k == 'v' || k == '&' || k == 'C')) {
                dprintf (c->err, "%c%s escape not available to multiplexed sessions\r\n",
                         c->escape, k == 26 ? "^Z" : (char[]) { k, 0 });
                continue;
            }
            if (k == 'C') {
                if (!oc_is (O_EnableEscapeCommandline, "yes")) {
                    dprintf (c->err, "commandline disabled\r\n");
                    continue;
                }
                sc_cooked ();
                char *line = sk_ask ("\r\nssh> ", SK_ECHO);
                if (line)
                    sc_escape_command (line);
                free (line);
                sc_raw ();
                continue;
            }
            if (k == 'Z' - 64) {
                dprintf (c->err, "%c^Z [suspend ssh]\r\n", c->escape);
                sc_cooked ();
                kill (0, SIGTSTP);
                sc_raw ();
                sc_size_changed = 1;
                continue;
            }
            if (k == 'B') {
                dprintf (c->err, "%cB\r\n", c->escape);
                ssh_channel_request_send_break (c->ch, 1000);
                continue;
            }
            if (k == 'R') {
                ssh_send_rekex (sc.session);
                continue;
            }
            if (k == 'V' || k == 'v') {
                static const char *const names[] = { "QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG2", "DEBUG3" };
                if (oc.to_syslog) {
                    dprintf (c->err, "%c%c [Logging to syslog]\r\n", c->escape, k);
                    continue;
                }
                oc.level += k == 'v' ? oc.level < OC_DEBUG3 : -(oc.level > OC_QUIET);
                dprintf (c->err, "%c%c [LogLevel %s]\r\n", c->escape, k, names[oc.level]);
                continue;
            }
            if (k == '&' && c->main) {
                /* Give the terminal back; what is open goes on without it. */
                sc_cooked ();
                dprintf (c->err, "%c& [backgrounded]\n", c->escape);
                pid_t pid = fork ();
                if (pid > 0) {
                    sc.left = 1;
                    sc_close_connection ();
                    oc_end (0);
                }
                if (!pid) {
                    sc.forked = oc.in_child = 1;
                    sc_leave_shell_files ();
                }
                c->in_open = 0;
                kept = 0;
                break;
            }
            if (k == '#') {
                dprintf (c->err, "%c#\r\nThe following connections are open:\r\n", c->escape);
                for (struct sc_channel *o = sc.channels; o; o = o->next)
                    dprintf (c->err, "  #%d %s\r\n", o->id, o->kind == SC_SESSION ? "client-session" : "direct-tcpip");
                continue;
            }
            if (k == '?') {
                sc_escape_help (c);
                continue;
            }
            if (k != c->escape)
                out[kept++] = (char) c->escape;
        } else if (c->line_start && k == c->escape) {
            c->escaped = 1;
            continue;
        }
        c->line_start = k == '\r' || k == '\n';
        out[kept++] = k;
    }
    memcpy (data, out, kept);
    *n = kept;
    return 1;
}

/* ---- sharing the connection ---- */

enum {
    SM_HELLO = 1, SM_NEW_SESSION = 0x10000002, SM_ALIVE_CHECK = 0x10000004, SM_TERMINATE, SM_OPEN_FORWARD,
    SM_CLOSE_FORWARD, SM_NEW_STREAM, SM_STOP_LISTENING, SM_PROXY = 0x1000000f
};
#define SM_OK 0x80000001u
#define SM_DENIED 0x80000002u
#define SM_FAILURE 0x80000003u
#define SM_EXIT 0x80000004u
#define SM_ALIVE 0x80000005u
#define SM_OPENED 0x80000006u
#define SM_REMOTE_PORT 0x80000007u
#define SM_NO_TERMINAL 0x80000008u

struct sm_message {
    unsigned char data[60000];
    size_t n;
};

static void
sm_put_number (struct sm_message *m, unsigned value)
{
    unsigned char b[4] = { value >> 24, value >> 16, value >> 8, value };
    if (m->n + 4 <= sizeof m->data)
        memcpy (m->data + m->n, b, 4), m->n += 4;
}

static void
sm_put_text (struct sm_message *m, const char *text)
{
    size_t n = strlen (text);
    if (m->n + 4 + n > sizeof m->data)
        return;
    sm_put_number (m, n);
    memcpy (m->data + m->n, text, n);
    m->n += n;
}

static int
sm_write (int fd, const void *data, size_t n)
{
    for (const char *p = data; n;) {
        ssize_t done = send (fd, p, n, MSG_NOSIGNAL);
        if (done < 0 && errno == EINTR)
            continue;
        if (done < 0 && errno == EAGAIN) {
            sc_wait (fd, POLLOUT, -1);
            continue;
        }
        if (done <= 0)
            return 0;
        p += done;
        n -= done;
    }
    return 1;
}

static int
sm_send (int fd, const struct sm_message *m)
{
    struct sm_message size = { .n = 0 };
    sm_put_number (&size, m->n);
    return sm_write (fd, size.data, 4) && sm_write (fd, m->data, m->n);
}

/* A message of numbers, ended by a text when TEXT is not NULL. */
static int
sm_reply (int fd, unsigned type, unsigned id, int more, unsigned value, const char *text)
{
    static struct sm_message m;
    m.n = 0;
    sm_put_number (&m, type);
    sm_put_number (&m, id);
    if (more)
        sm_put_number (&m, value);
    if (text)
        sm_put_text (&m, text);
    return sm_send (fd, &m);
}

static unsigned
sm_get_number (const unsigned char *data, size_t n, size_t *at)
{
    if (*at + 4 > n)
        return 0;
    const unsigned char *p = data + *at;
    *at += 4;
    return (unsigned) p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3];
}

static char *
sm_get_text (const unsigned char *data, size_t n, size_t *at)
{
    size_t size = 0;
    const unsigned char *p = sk_field (data, n, at, &size);
    return sk_dup (p ? (const char *) p : "", size);
}

static int
sm_open_control (const char *path)
{
    struct sockaddr_un a;
    char *early = sk_fmt ("%s.%08lx", path, (unsigned long) getpid () ^ (unsigned long) bos_now_ms ());
    mode_t mask = umask (0177);
    int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int good = fd >= 0 && sc_unix_address (early, &a) && !bind (fd, (struct sockaddr *) &a, sizeof a) && !listen (fd, 64);
    int why = errno;
    umask (mask);
    if (good && link (early, path)) {
        why = errno;
        good = 0;
        if (why == EEXIST)
            oc_say (OC_ERROR, "ControlSocket %s already exists, disabling multiplexing", path);
        unlink (early);
    } else if (good)
        unlink (early);
    else
        oc_say (OC_ERROR, "unix_listener: cannot bind to path %s: %s", early, strerror (why));
    free (early);
    if (!good && fd >= 0) {
        close (fd);
        fd = -1;
    }
    return fd;
}

static void
sc_stop_listening (void)
{
    if (sc.control >= 0)
        close (sc.control);
    sc.control = -1;
    if (sc.control_path)
        unlink (sc.control_path);
    sc.control_path = NULL;
}

/* Handle one message of another ssh. Returns the bytes that it took, 0 when
   more must come first. */
static size_t
sm_take (struct sc_client *m)
{
    if (m->n < 4)
        return 0;
    size_t at = 0, size = sm_get_number (m->data, m->n, &at);
    if (size > sizeof m->data - 16) {
        m->dead = 1;
        return 0;
    }
    if (m->n < 4 + size)
        return 0;
    const unsigned char *data = m->data + 4;
    at = 0;
    unsigned type = sm_get_number (data, size, &at), id;
    if (!m->hello) {
        m->hello = 1;
        if (type != SM_HELLO || sm_get_number (data, size, &at) != 4)
            m->dead = 1;
        return 4 + size;
    }
    id = sm_get_number (data, size, &at);
    int files = type == SM_NEW_SESSION ? 3 : type == SM_NEW_STREAM ? 2 : 0;
    if (m->n < 4 + size + files || m->files_n < files)
        return 0;
    int fds[3] = { -1, -1, -1 };
    for (int i = 0; i < files; i++)
        fds[i] = m->files[i];
    m->files_n -= files;
    memmove (m->files, m->files + files, m->files_n * sizeof *m->files);
    switch (type) {
    case SM_ALIVE_CHECK:
        sm_reply (m->fd, SM_ALIVE, id, 1, getpid (), NULL);
        break;
    case SM_TERMINATE:
        sm_reply (m->fd, SM_OK, id, 0, 0, NULL);
        sc_quit = -1;
        break;
    case SM_STOP_LISTENING:
        sm_reply (m->fd, SM_OK, id, 0, 0, NULL);
        sc_stop_listening ();
        sc.stopped = 1;
        break;
    case SM_OPEN_FORWARD:
    case SM_CLOSE_FORWARD: {
        struct oc_forward f = { 0 };
        unsigned kind = sm_get_number (data, size, &at);
        f.listen = sm_get_text (data, size, &at);
        f.listen_port = (int) sm_get_number (data, size, &at);
        f.to = sm_get_text (data, size, &at);
        f.to_port = (int) sm_get_number (data, size, &at);
        if (f.listen_port == -2)
            f.listen_port = -1;
        if (f.to_port == -2)
            f.to_port = -1;
        f.dynamic = kind == 3;
        if (!*f.listen) {
            free (f.listen);
            f.listen = NULL;
        }
        int port = 0;
        if (type == SM_OPEN_FORWARD) {
            port = kind == 2 ? sc_listen_remote (&f) : sc_listen (&f);
            free (f.listen);
            free (f.to);
            if (!port)
                sm_reply (m->fd, SM_FAILURE, id, 0, 0, "Port forwarding failed");
            else if (kind == 2 && !f.listen_port)
                sm_reply (m->fd, SM_REMOTE_PORT, id, 1, port, NULL);
            else
                sm_reply (m->fd, SM_OK, id, 0, 0, NULL);
            break;
        }
        int found = sc_cancel (&f, kind == 2);
        free (f.listen);
        free (f.to);
        if (found)
            sm_reply (m->fd, SM_OK, id, 0, 0, NULL);
        else
            sm_reply (m->fd, SM_FAILURE, id, 0, 0, "port not forwarded");
        break;
    }
    case SM_NEW_SESSION: {
        free (sm_get_text (data, size, &at));
        int tty = sm_get_number (data, size, &at);
        sm_get_number (data, size, &at);
        int agent = sm_get_number (data, size, &at), subsystem = sm_get_number (data, size, &at);
        unsigned escape = sm_get_number (data, size, &at);
        char *term = sm_get_text (data, size, &at), *command = sm_get_text (data, size, &at);
        char **environment = NULL;
        int n = 0;
        while (at + 4 <= size) {
            environment = realloc (environment, (n + 2) * sizeof *environment);
            environment[n++] = sm_get_text (data, size, &at);
            environment[n] = NULL;
        }
        struct sc_channel *c = sc_new_channel (SC_SESSION, fds[0], fds[1], fds[2]);
        c->own = 1;
        c->client = m;
        c->tty = tty;
        c->escape = tty && escape < 256 ? (int) escape : -1;
        const char *bad = sc_start (c, tty ? term : NULL, environment, *command ? command : NULL, subsystem, agent);
        if (bad && !strcmp (bad, "open")) {
            c->dead = 1;
            c->client = NULL;
            sm_reply (m->fd, SM_FAILURE, id, 0, 0, "Session open refused by peer");
            break;
        }
        m->session = 1;
        sm_reply (m->fd, SM_OPENED, id, 1, c->id, NULL);
        if (bad) {
            oc_say (OC_ERROR, "%s request failed on channel %d", bad, c->id);
            c->status = 255;
            c->dead = 1;
        }
        break;
    }
    case SM_NEW_STREAM: {
        free (sm_get_text (data, size, &at));
        struct sc_channel *c = sc_new_channel (SC_STREAM, fds[0], fds[1], -1);
        c->own = 1;
        c->client = m;
        c->to.to = sm_get_text (data, size, &at);
        c->to.to_port = (int) sm_get_number (data, size, &at);
        if (c->to.to_port == -2)
            c->to.to_port = -1;
        m->session = 1;
        sc_begin_stream (c);
        sm_reply (m->fd, SM_OPENED, id, 1, c->id, NULL);
        break;
    }
    default:
        sm_reply (m->fd, SM_FAILURE, id, 0, 0, "unsupported request");
        m->dead = 1;
    }
    return 4 + size + files;
}

static void
sm_read (struct sc_client *m)
{
    char control[CMSG_SPACE (sizeof (int) * 4)];
    struct iovec io = { m->data + m->n, sizeof m->data - m->n };
    struct msghdr message = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
    ssize_t got = recvmsg (m->fd, &message, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    if (got < 0 && (errno == EINTR || errno == EAGAIN))
        return;
    if (got <= 0) {
        m->dead = 1;
        return;
    }
    m->n += got;
    for (struct cmsghdr *h = CMSG_FIRSTHDR (&message); h; h = CMSG_NXTHDR (&message, h))
        if (h->cmsg_level == SOL_SOCKET && h->cmsg_type == SCM_RIGHTS)
            for (size_t i = 0; i < (h->cmsg_len - CMSG_LEN (0)) / sizeof (int); i++) {
                int fd;
                memcpy (&fd, CMSG_DATA (h) + i * sizeof fd, sizeof fd);
                if (m->files_n < 8)
                    m->files[m->files_n++] = fd;
                else
                    close (fd);
            }
    size_t used;
    while (!m->dead && (used = sm_take (m))) {
        m->n -= used;
        memmove (m->data, m->data + used, m->n);
    }
}

static void
sm_accept (void)
{
    int fd = accept4 (sc.control, NULL, NULL, SOCK_CLOEXEC);
    struct ucred who;
    socklen_t size = sizeof who;
    if (fd < 0)
        return;
    if (getsockopt (fd, SOL_SOCKET, SO_PEERCRED, &who, &size) || (who.uid && who.uid != getuid ())) {
        oc_say (OC_ERROR, "multiplex uid mismatch: peer euid %u != uid %u", (unsigned) who.uid, (unsigned) getuid ());
        close (fd);
        return;
    }
    struct sc_client *m = calloc (1, sizeof *m);
    m->fd = fd;
    m->next = sc.clients;
    sc.clients = m;
    sm_reply (fd, SM_HELLO, 4, 0, 0, NULL);
}

/* ---- the work ---- */

static void
sc_note (int number)
{
    if (number == SIGWINCH)
        sc_size_changed = 1;
    else
        sc_quit = number;
}

/* Write what waits in B to FD, up to STEP bytes. 0 when that fails. */
static int
sc_drain (struct sc_buffer *b, int fd, int step)
{
    size_t n = b->n - b->at;
    ssize_t done = write (fd, b->data + b->at, n > (size_t) step ? (size_t) step : n);
    if (done < 0)
        return errno == EINTR || errno == EAGAIN;
    b->at += done;
    if (b->at == b->n)
        b->at = b->n = 0;
    return 1;
}

static void
sc_free_channel (struct sc_channel *c)
{
    for (struct sc_channel **p = &sc.channels; *p; p = &(*p)->next)
        if (*p == c) {
            *p = c->next;
            break;
        }
    if (c->ch) {
        ssh_remove_channel_callbacks (c->ch, &c->calls);
        ssh_channel_free (c->ch);
    }
    if (c->own) {
        close (c->in);
        if (c->out != c->in)
            close (c->out);
        if (c->err >= 0)
            close (c->err);
    }
    if (c->client && !c->client->dead) {
        if (c->kind == SC_SESSION)
            sm_reply (c->client->fd, SM_EXIT, c->id, 1, c->status < 0 ? 255 : c->status, NULL);
        c->client->dead = 1;
    }
    free (c->to.to);
    free (c);
}

/* Move what can be moved for C. Returns 0 once it is over. */
static int
sc_serve (struct sc_channel *c, int readable, int out_ready, int err_ready)
{
    if (c->kind == SC_SOCKS || !c->ch) {
        if (c->down.n && out_ready && !sc_drain (&c->down, c->out, c->out_step))
            return 0;
        if (readable && c->in_open) {
            ssize_t got = read (c->in, c->up.data + c->up.n, 4096 - c->up.n % 4096);
            if (got <= 0 || c->up.n > 2048)
                return got < 0 && errno == EAGAIN;
            c->up.n += got;
            if (sc_socks (c, &c->up, &c->down))
                sc_begin_stream (c);
        }
        if (c->dead || c->kind == SC_SOCKS)
            return !c->dead;
    }
    if (c->kind == SC_REMOTE_SOCKS) {
        /* The client is at the far end; only its place is on this side. */
        int got = c->down.n < 2048 ?
            ssh_channel_read_nonblocking (c->ch, c->down.data + c->down.n, sizeof c->down.data - c->down.n, 0) : 0;
        if (got > 0)
            c->down.n += got;
        int known = got > 0 && sc_socks (c, &c->down, &c->up), fd = -1;
        if (known && !sc_permitted (c)) {
            oc_say (OC_DEBUG, "channel %d: open to %s port %d is not permitted", c->id, c->to.to, c->to.to_port);
            return 0;
        }
        if (c->up.n) {
            ssh_channel_write (c->ch, c->up.data, c->up.n);
            c->up.n = 0;
        }
        if (known)
            fd = sc_dial (c->to.to, c->to.to_port);
        if (c->dead || (known && fd < 0) || ssh_channel_is_eof (c->ch) || ssh_channel_is_closed (c->ch))
            return 0;
        if (!known)
            return 1;
        fcntl (fd, F_SETFL, fcntl (fd, F_GETFL) | O_NONBLOCK);
        c->kind = SC_STREAM;
        c->in = c->out = fd;
        c->in_open = c->own = sc.again = 1;
        c->out_step = sc_step (fd);
        return 1;
    }
    if (c->opening) {
        sc_open_stream (c);
        if (c->opening || c->dead)
            return !c->dead;
    }
    /* From here to the server, unless the command reads no more. */
    if (!c->eof_sent && bashos_channel_is_eow (c->ch)) {
        c->in_open = 0;
        c->up.at = c->up.n = 0;
        c->eof_sent = 1;
    }
    if (readable && c->in_open && !c->up.n) {
        size_t most = c->escape >= 0 ? 4096 : sizeof c->up.data;
        ssize_t got = read (c->in, c->up.data, most);
        if (got > 0) {
            size_t n = got;
            if (c->escape >= 0 && !sc_escapes (c, c->up.data, &n)) {
                c->status = 255;
                if (c->main)
                    sc.why = sk_fmt ("Connection to %s closed.", oc.host);
                return 0;
            }
            c->up.n = n;
        } else if (!got || (errno != EINTR && errno != EAGAIN))
            c->in_open = 0;
    }
    if (c->up.n && !c->eof_sent) {
        uint32_t window = ssh_channel_window_size (c->ch);
        size_t n = c->up.n - c->up.at;
        n = n > window ? window : n;
        if (n) {
            int done = ssh_channel_write (c->ch, c->up.data + c->up.at, n);
            if (done == SSH_ERROR)
                c->in_open = 0, c->up.at = c->up.n;
            else
                c->up.at += done;
            if (c->up.at == c->up.n)
                c->up.at = c->up.n = 0;
        }
    }
    if (!c->in_open && !c->up.n && !c->eof_sent) {
        ssh_channel_send_eof (c->ch);
        c->eof_sent = 1;
    }
    /* And back. */
    if (c->down.n && out_ready && !sc_drain (&c->down, c->out, c->out_step))
        c->out_gone = 1;
    if (c->down_err.n && err_ready && !sc_drain (&c->down_err, c->err, c->err_step))
        c->down_err.n = 0;
    if (c->out_gone) {
        /* The command may stop now, and is waited for. */
        c->down.n = 0;
        if (!c->main)
            return 0;
        if (!c->eow_sent) {
            bashos_channel_send_eow (c->ch);
            c->eow_sent = 1;
        }
    }
    if (!c->down.n) {
        int got = ssh_channel_read_nonblocking (c->ch, c->down.data, sizeof c->down.data, 0);
        if (got > 0)
            c->down.n = got;
    }
    if (!c->down_err.n && c->err >= 0) {
        int got = ssh_channel_read_nonblocking (c->ch, c->down_err.data, sizeof c->down_err.data, 1);
        if (got > 0)
            c->down_err.n = got;
    }
    if (c->down.n || c->down_err.n)
        return 1;
    if (ssh_channel_is_closed (c->ch))
        return 0;
    if (c->kind == SC_STREAM && ssh_channel_is_eof (c->ch)) {
        if (c->own && !c->escaped) {
            shutdown (c->out, SHUT_WR);
            c->escaped = 1;
        }
        if (c->eof_sent || c->main)
            return 0;
    }
    return 1;
}

/* The other side has gone. This is said with every LogLevel. */
static void
sc_say_closed (void)
{
    int level = oc.level;
    oc.level = OC_INFO > level ? OC_INFO : level;
    sc_cooked ();
    oc_say (OC_INFO, "Connection to %s closed by remote host.", oc.host);
    oc.level = level;
}

/* Carry everything until the main session ends, or forever with -N. */
static int
sc_loop (struct sc_channel *main_channel)
{
    static const int numbers[] = { SIGHUP, SIGINT, SIGQUIT, SIGTERM, SIGWINCH };
    struct sigaction old, note = { .sa_handler = sc_note };
    int status = -1, session_only = main_channel != NULL;
    const char *persist = oc_get (O_ControlPersist);
    long linger = !strcmp (persist, "no") ? -1 : !strcmp (persist, "yes") ? 0 : atol (persist);
    long every = atol (oc_get (O_ServerAliveInterval)), most = atol (oc_get (O_ServerAliveCountMax));
    for (int i = 0; i < 5; i++) {
        sigaction (numbers[i], NULL, &old);
        if (old.sa_handler != SIG_IGN || numbers[i] == SIGWINCH)
            sigaction (numbers[i], &note, NULL);
    }
    ssh_set_blocking (sc.session, 0);
    sc.last_heard = sc.idle_since = bos_now_ms ();
    struct pollfd *p = NULL;
    size_t room = 0;
    while (!sc_quit) {
        size_t n = 1;
        for (struct sc_channel *c = sc.channels; c; c = c->next)
            n += 3;
        for (struct sc_listener *l = sc.listeners; l; l = l->next)
            n++;
        for (struct sc_client *m = sc.clients; m; m = m->next)
            n++;
        if (n + 2 > room) {
            room = n + 32;
            p = realloc (p, room * sizeof *p);
        }
        n = 0;
        /* The socket for writing comes before that for other ssh, the last. */
        int flags = ssh_get_poll_flags (sc.session), again = sc.again;
        sc.again = 0;
        p[n++] = (struct pollfd) { .fd = sc.fd, .events = POLLIN | (flags & SSH_WRITE_PENDING && sc.out < 0 ? POLLOUT : 0) };
        for (struct sc_channel *c = sc.channels; c; c = c->next) {
            int take = c->in_open && (c->kind == SC_SOCKS || (!c->opening && !c->up.n));
            p[n++] = (struct pollfd) { .fd = take ? c->in : -1, .events = POLLIN };
            p[n++] = (struct pollfd) { .fd = c->down.n && !c->opening ? c->out : -1, .events = POLLOUT };
            p[n++] = (struct pollfd) { .fd = c->down_err.n ? c->err : -1, .events = POLLOUT };
        }
        for (struct sc_listener *l = sc.listeners; l; l = l->next)
            p[n++] = (struct pollfd) { .fd = l->fd, .events = POLLIN };
        for (struct sc_client *m = sc.clients; m; m = m->next)
            p[n++] = (struct pollfd) { .fd = m->fd, .events = POLLIN };
        p[n++] = (struct pollfd) { .fd = flags & SSH_WRITE_PENDING ? sc.out : -1, .events = POLLOUT };
        p[n++] = (struct pollfd) { .fd = sc.control, .events = POLLIN };
        long long now = bos_now_ms (), wait = -1;
        if (every > 0)
            wait = sc.last_heard + every * 1000LL - now;
        if (sc.forked && linger > 0 && !sc.channels && !sc.clients) {
            long long end = sc.idle_since + linger * 1000LL - now;
            wait = wait < 0 || end < wait ? end : wait;
            if (end <= 0) {
                sc_quit = -1;
                break;
            }
        }
        wait = wait < 0 && every <= 0 && !(sc.forked && linger > 0) ? -1 : wait < 0 ? 0 : wait;
        int ready = poll (p, n, again ? 0 : wait > INT_MAX ? INT_MAX : (int) wait);
        if (ready < 0 && errno != EINTR)
            break;
        if (ready < 0)
            for (size_t i = 0; i < n; i++)
                p[i].revents = 0;
        if (sc_size_changed) {
            sc_size_changed = 0;
            for (struct sc_channel *c = sc.channels; c; c = c->next)
                if (c->tty && c->ch) {
                    int columns, rows;
                    sc_terminal_size (c->in, &columns, &rows);
                    ssh_channel_change_pty_size (c->ch, columns, rows);
                }
        }
        if (p[0].revents)
            sc.last_heard = bos_now_ms (), sc.alive_sent = 0;
        else if (every > 0 && bos_now_ms () - sc.last_heard >= every * 1000LL) {
            if (sc.alive_sent >= most) {
                oc_say (OC_INFO, "Timeout, server %s not responding.", oc.host);
                status = 255;
                goto over;
            }
            sc.alive_sent++;
            sc.last_heard = bos_now_ms ();
            ssh_send_keepalive (sc.session);
        }
        size_t at = 1;
        struct sc_channel *last_before = sc.channels;
        while (last_before && last_before->next)
            last_before = last_before->next;
        size_t channels = 0;
        for (struct sc_channel *c = sc.channels; c; c = c->next)
            channels += 3;
        size_t others = 1 + channels;
        if (p[0].revents || flags & SSH_WRITE_PENDING)
            ssh_event_dopoll (sc.event, 0);
        int alive = ssh_is_connected (sc.session);
        uint64_t heard = sc.heard.in_bytes;
        for (struct sc_channel *c = sc.channels, *next; c; c = next, at += 3) {
            int seen = at < others;
            next = c->next;
#define UP(k, e) (seen && p[at + (k)].revents & (e))
            int going = sc_serve (c, UP (0, POLLIN | POLLHUP | POLLERR), UP (1, POLLOUT | POLLHUP | POLLERR),
                                  UP (2, POLLOUT | POLLHUP | POLLERR));
#undef UP
            if (!alive && !c->down.n && !c->down_err.n)
                going = 0;
            if (going)
                continue;
            if (c == main_channel) {
                status = c->status;
                /* It can have ended since, while the channel was read. */
                if (status < 0 && !ssh_is_connected (sc.session))
                    sc_say_closed ();
                if (status < 0)
                    status = c->kind == SC_STREAM && !c->dead ? 0 : 255;
                main_channel = NULL;
                /* What stays for others in the background has no more to say. */
                int null = sc.forked ? open ("/dev/null", O_RDWR | O_CLOEXEC) : -1;
                if (null >= 0) {
                    dup2 (null, 1);
                    if (oc.level < OC_DEBUG)
                        dup2 (null, 2);
                    close (null);
                }
            }
            sc_free_channel (c);
            sc.idle_since = bos_now_ms ();
        }
        if (!alive) {
            if (status < 0) {
                sc_say_closed ();
                status = 255;
            }
            goto over;
        }
        /* Serving one channel can bring in data for another, which no file
           tells of any more. */
        if (sc.heard.in_bytes != heard)
            sc.again = 1;
        at = others;
        for (struct sc_listener *l = sc.listeners, *next; l; l = next, at++) {
            next = l->next;
            if (at < n && p[at].fd == l->fd && p[at].revents & POLLIN)
                sc_accept (l);
        }
        for (struct sc_client **m = &sc.clients; *m;) {
            struct sc_client *this = *m;
            for (size_t i = others; i < n; i++)
                if (p[i].fd == this->fd && p[i].revents)
                    sm_read (this);
            if (!this->dead) {
                m = &this->next;
                continue;
            }
            for (struct sc_channel *c = sc.channels; c; c = c->next)
                if (c->client == this) {
                    /* The ssh that asked is gone, and its session with it. */
                    c->client = NULL;
                    c->dead = 1;
                    ssh_channel_close (c->ch);
                }
            for (int i = 0; i < this->files_n; i++)
                close (this->files[i]);
            close (this->fd);
            *m = this->next;
            free (this);
            sc.idle_since = bos_now_ms ();
        }
        if (sc.control >= 0 && p[n - 1].revents & POLLIN)
            sm_accept ();
        if (sc_quit < 0)
            break;
        /* The main session is over: stay while forwarded connections or
           other sessions are open. */
        if (session_only && !main_channel && !sc.channels && !sc.clients)
            goto over;
        /* So is one that was there for the sake of others and takes no more. */
        if (sc.stopped && !session_only && !sc.channels && !sc.clients)
            sc_quit = -1;
    }
    if (sc_quit > 0) {
        oc_say (OC_VERBOSE, "Killed by signal %d.", (int) sc_quit);
        status = 255;
    }
    if (status < 0)
        status = sc_quit < 0 ? 0 : 255;
over:
    /* The signals stay noted until the connection is closed too. */
    free (p);
    return status;
}

/* ---- using the connection of another ssh ---- */

static int
sm_dial (const char *path, int must)
{
    int fd = sc_dial_unix (path);
    if (fd < 0) {
        if (must)
            oc_die ("Control socket connect(%.100s): %s", path, strerror (errno));
        if (errno == ECONNREFUSED && !strcmp (oc_get (O_ControlMaster), "false") == 0) {
            oc_say (OC_DEBUG, "Stale control socket %.100s, unlinking", path);
            unlink (path);
        } else
            oc_say (OC_DEBUG, "Control socket \"%.100s\" does not exist", path);
    }
    return fd;
}

/* The next message from the master; 0 at the end. */
static int
sm_receive (int fd, struct sm_message *m)
{
    unsigned char head[4];
    size_t want = 4, at = 0;
    unsigned char *to = head;
    m->n = 0;
    for (int part = 0; part < 2; part++) {
        while (at < want) {
            ssize_t got = read (fd, to + at, want - at);
            if (got < 0 && errno == EINTR) {
                if (sc_size_changed || sc_quit)
                    return -1;
                continue;
            }
            if (got <= 0)
                return 0;
            at += got;
        }
        if (part)
            break;
        size_t zero = 0;
        want = sm_get_number (head, 4, &zero);
        if (want > sizeof m->data)
            return 0;
        to = m->data;
        at = 0;
    }
    m->n = want;
    return 1;
}

static int
sm_send_file (int fd, int file)
{
    char control[CMSG_SPACE (sizeof file)] = { 0 }, c = 0;
    struct iovec io = { &c, 1 };
    struct msghdr message = { .msg_iov = &io, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof control };
    struct cmsghdr *h = CMSG_FIRSTHDR (&message);
    h->cmsg_level = SOL_SOCKET;
    h->cmsg_type = SCM_RIGHTS;
    h->cmsg_len = CMSG_LEN (sizeof file);
    memcpy (CMSG_DATA (h), &file, sizeof file);
    return sendmsg (fd, &message, MSG_NOSIGNAL) == 1;
}

/* Ask the master at FD, then expect an answer of one of two types. */
static unsigned
sm_ask (int fd, const struct sm_message *question, struct sm_message *answer, size_t *at)
{
    if (!sm_send (fd, question) || sm_receive (fd, answer) != 1)
        oc_die ("mux_client_request: read from master failed: %s", "Broken pipe");
    *at = 0;
    unsigned type = sm_get_number (answer->data, answer->n, at);
    sm_get_number (answer->data, answer->n, at);
    return type;
}

static void
sm_hello (int fd)
{
    static struct sm_message m;
    size_t at = 0;
    sm_reply (fd, SM_HELLO, 4, 0, 0, NULL);
    if (sm_receive (fd, &m) != 1 || sm_get_number (m.data, m.n, &at) != SM_HELLO || sm_get_number (m.data, m.n, &at) != 4)
        oc_die ("mux_client_hello_exchange: bad hello from master");
}

/* -O COMMAND. */
static void __attribute__ ((noreturn))
sm_control (const char *command, const char *path)
{
    static struct sm_message m, answer;
    size_t at;
    int fd = sm_dial (path, 1);
    sm_hello (fd);
    m.n = 0;
    if (!strcmp (command, "forward") || !strcmp (command, "cancel")) {
        int all = 0;
        const struct oc_forwards *lists[] = { &oc.local, &oc.remote };
        for (int k = 0; k < 2; k++)
            for (int i = 0; i < lists[k]->n; i++, all++) {
                struct oc_forward f = lists[k]->v[i];
                int kind = k ? 2 : f.dynamic ? 3 : 1;
                m.n = 0;
                sm_put_number (&m, *command == 'f' ? SM_OPEN_FORWARD : SM_CLOSE_FORWARD);
                sm_put_number (&m, i);
                sm_put_number (&m, kind);
                sm_put_text (&m, f.listen ? f.listen : "");
                sm_put_number (&m, f.listen_port == -1 ? -2 : f.listen_port);
                sm_put_text (&m, f.to ? f.to : "");
                sm_put_number (&m, f.to_port == -1 ? -2 : f.to_port);
                unsigned type = sm_ask (fd, &m, &answer, &at);
                if (type == SM_REMOTE_PORT) {
                    printf ("%u\n", sm_get_number (answer.data, answer.n, &at));
                    fflush (stdout);
                } else if (type != SM_OK) {
                    char *why = sm_get_text (answer.data, answer.n, &at);
                    oc_say (OC_ERROR, "mux_client_forward: forwarding request failed: %s", why);
                    oc_die ("muxclient: master %s request failed", *command == 'f' ? "forward" : "cancel");
                }
            }
        if (!all)
            oc_die (*command == 'f' ? "No forwardings requested" : "No forwardings to cancel");
        oc_end (0);
    }
    int check = !strcmp (command, "check"), stop = !strcmp (command, "stop");
    sm_put_number (&m, check ? SM_ALIVE_CHECK : stop ? SM_STOP_LISTENING : SM_TERMINATE);
    sm_put_number (&m, 0);
    unsigned type = SM_OK;
    if (check || stop)
        type = sm_ask (fd, &m, &answer, &at);
    else if (sm_send (fd, &m) && sm_receive (fd, &answer) == 1) {
        /* A master that is gone before it answers has done what was asked. */
        at = 0;
        type = sm_get_number (answer.data, answer.n, &at);
    }
    if (check && type == SM_ALIVE)
        dprintf (2, "Master running (pid=%u)\r\n", sm_get_number (answer.data, answer.n, &at));
    else if (!check && type == SM_OK) {
        if (oc.level > OC_QUIET)
            dprintf (2, stop ? "Stop listening request sent.\r\n" : "Exit request sent.\r\n");
    } else
        oc_die ("mux_client_request: master refused the request");
    oc_end (0);
}

/* Run the session over the connection at FD. */
static void __attribute__ ((noreturn))
sm_session (int fd, int tty, const char *command, const char *stream, int stream_port)
{
    static struct sm_message m, answer;
    size_t at;
    sm_hello (fd);
    m.n = 0;
    sm_put_number (&m, SM_ALIVE_CHECK);
    sm_put_number (&m, 0);
    pid_t master = sm_ask (fd, &m, &answer, &at) == SM_ALIVE ? (pid_t) sm_get_number (answer.data, answer.n, &at) : 0;
    int in = 0;
    if (oc_is (O_StdinNull, "yes"))
        in = open ("/dev/null", O_RDONLY | O_CLOEXEC);
    m.n = 0;
    if (stream) {
        sm_put_number (&m, SM_NEW_STREAM);
        sm_put_number (&m, 1);
        sm_put_text (&m, "");
        sm_put_text (&m, stream);
        sm_put_number (&m, stream_port == -1 ? -2 : stream_port);
    } else {
        const char *escape = oc_get (O_EscapeChar), *term = getenv ("TERM");
        sm_put_number (&m, SM_NEW_SESSION);
        sm_put_number (&m, 1);
        sm_put_text (&m, "");
        sm_put_number (&m, tty);
        sm_put_number (&m, 0);
        sm_put_number (&m, !oc_is (O_ForwardAgent, "no"));
        sm_put_number (&m, oc_is (O_SessionType, "subsystem"));
        sm_put_number (&m, (unsigned) oc_escape (escape));
        sm_put_text (&m, term ? term : "");
        sm_put_text (&m, command ? command : "");
        for (char **e = sc_environment (); e && *e; e++)
            sm_put_text (&m, *e);
    }
    if (!sm_send (fd, &m) || !sm_send_file (fd, in) || !sm_send_file (fd, 1) || (!stream && !sm_send_file (fd, 2)) ||
        sm_receive (fd, &answer) != 1)
        oc_die ("mux_client_request_session: read from master failed: Broken pipe");
    at = 0;
    if (sm_get_number (answer.data, answer.n, &at) != SM_OPENED) {
        sm_get_number (answer.data, answer.n, &at);
        oc_die ("mux_client_request_session: session request failed: %s", sm_get_text (answer.data, answer.n, &at));
    }
    static const int numbers[] = { SIGHUP, SIGINT, SIGTERM, SIGWINCH };
    struct sigaction old[4], note = { .sa_handler = sc_note };
    for (int i = 0; i < 4; i++)
        sigaction (numbers[i], &note, &old[i]);
    if (tty)
        sc_raw ();
    int status = 255, got;
    while ((got = sm_receive (fd, &answer))) {
        if (got < 0) {
            if (sc_quit)
                break;
            sc_size_changed = 0;
            if (master > 0)
                kill (master, SIGWINCH);
            continue;
        }
        at = 0;
        unsigned type = sm_get_number (answer.data, answer.n, &at);
        sm_get_number (answer.data, answer.n, &at);
        if (type == SM_EXIT) {
            status = sm_get_number (answer.data, answer.n, &at);
            break;
        }
        if (type == SM_NO_TERMINAL)
            sc_cooked ();
    }
    for (int i = 0; i < 4; i++)
        sigaction (numbers[i], &old[i], NULL);
    sc_cooked ();
    if (stream && !got)
        status = 0;
    if (tty && oc.level >= OC_INFO)
        dprintf (2, "Shared connection to %s closed.\r\n", oc.host);
    oc_end (status);
}

/* ---- the command line ---- */

static void __attribute__ ((noreturn))
sc_usage (void)
{
    fflush (stdout);
    dprintf (2, "%s",
             "usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface] [-b bind_address]\n"
             "           [-c cipher_spec] [-D [bind_address:]port] [-E log_file]\n"
             "           [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]\n"
             "           [-J destination] [-L address] [-l login_name] [-m mac_spec]\n"
             "           [-O ctl_cmd] [-o option] [-P tag] [-p port] [-R address]\n"
             "           [-S ctl_path] [-W host:port] [-w local_tun[:remote_tun]]\n"
             "           destination [command [argument ...]]\n"
             "       ssh [-Q query_option]\n");
    oc_end (255);
}

/* The names in ALL that this client has, one a line. PICK: 1 without
   certificates, 2 only them, 3 as 1 but with the names of signatures, 4 the
   ciphers that carry their own check. */
static void
sc_print_names (const char *all, enum ssh_kex_types_e type, int pick)
{
    const char *have = (int) type < 0 ? NULL : ssh_kex_get_supported_method (type);
    for (const char *p = all; *p; p += strcspn (p, ","), p += *p == ',') {
        int n = strcspn (p, ",");
        char *name = sk_dup (p, n);
        int cert = sk_is_cert (name), sign = !strncmp (name, "rsa-sha2-", 9) || !strncmp (name, "webauthn", 8);
        int shown = !have || oc_in_list (p, n, have);
        if (pick == 1 || pick == 2)
            shown &= !sign && cert == (pick == 2);
        if (pick == 3)
            shown &= !cert;
        if (pick == 4)
            shown &= strstr (name, "gcm") || strstr (name, "poly1305");
        if (pick == 5)
            shown &= !sign;
        if (shown)
            puts (name);
        free (name);
    }
}

static void __attribute__ ((noreturn))
sc_query (const char *what)
{
#define IS(name) (!strcasecmp (what, name))
    if (IS ("cipher") || IS ("Ciphers"))
        sc_print_names (oc_all_ciphers, SSH_CRYPT_C_S, 0);
    else if (IS ("cipher-auth"))
        sc_print_names (oc_all_ciphers, SSH_CRYPT_C_S, 4);
    else if (IS ("mac") || IS ("MACs"))
        sc_print_names (oc_all_macs, SSH_MAC_C_S, 0);
    else if (IS ("kex") || IS ("KexAlgorithms"))
        sc_print_names (oc_all_kex, SSH_KEX, 0);
    else if (IS ("kex-gss"))
        ;
    else if (IS ("key"))
        sc_print_names (oc_all_keys, -1, 5);
    else if (IS ("key-cert"))
        sc_print_names (oc_all_keys, -1, 2);
    else if (IS ("key-plain"))
        sc_print_names (oc_all_keys, -1, 1);
    else if (IS ("key-ca-sign") || IS ("CASignatureAlgorithms") || IS ("sig"))
        sc_print_names (oc_all_keys, -1, 3);
    else if (IS ("key-sig") || IS ("PubkeyAcceptedAlgorithms") || IS ("HostKeyAlgorithms") ||
             IS ("PubkeyAcceptedKeyTypes") || IS ("HostbasedAcceptedAlgorithms") || IS ("HostbasedKeyTypes"))
        sc_print_names (oc_all_keys, -1, 0);
    else if (IS ("protocol-version"))
        puts ("2");
    else if (IS ("compression"))
        puts ("none\nzlib@openssh.com");
    else if (IS ("help"))
        puts ("cipher\ncipher-auth\ncompression\nkex\nkex-gss\nkey\nkey-cert\nkey-plain\nkey-sig\nmac\nprotocol-version\nsig");
    else {
        oc_die ("Unsupported query \"%s\"", what);
    }
#undef IS
    fflush (stdout);
    oc_end (0);
}

/* Find NAME, and in *REAL what the name servers call it. 0 when there is none. */
static int
sc_resolve (const char *name, char **real, int must)
{
    struct addrinfo hints = { .ai_family = sc_family (), .ai_socktype = SOCK_STREAM, .ai_flags = AI_CANONNAME }, *all = NULL;
    int error = getaddrinfo (name, oc_get (O_Port), &hints, &all);
    *real = NULL;
    if (error) {
        int level = must || error != EAI_NONAME ? OC_ERROR : OC_DEBUG;
        oc_say (level, "ssh: Could not resolve hostname %.100s: %s", name, bos_gai_text (error));
        if (must)
            oc_end (255);
        return 0;
    }
    if (all->ai_canonname)
        *real = oc_lower (all->ai_canonname);
    freeaddrinfo (all);
    return 1;
}

/* REAL in place of NAME where CanonicalizePermittedCNAMEs allows it. */
static char *
sc_follow (char *name, char *real)
{
    const struct oc_values *v = &oc.value[O_CanonicalizePermittedCNAMEs];
    for (int i = 0; real && *real && strcmp (name, real) && i < v->n; i++) {
        const char *colon = strchr (v->v[i], ':');
        if (colon && sk_match_list (name, v->v[i], colon - v->v[i]) == 1 &&
            sk_match_list (real, colon + 1, strlen (colon + 1)) == 1) {
            oc_say (OC_DEBUG, "Canonicalized DNS aliased hostname \"%s\" => \"%s\"", name, real);
            return real;
        }
    }
    return name;
}

/* Complete the name of the host as the options say. Returns 1 when the files
   are to be read again for the new name. */
static int
sc_canonicalize (void)
{
    const char *how = oc_get (O_CanonicalizeHostname), *given = oc_get (O_Hostname);
    char *host = given ? oc_expand (given, "h", 0) : sk_fmt ("%s", oc.given), *name = oc_lower (host), *real, *found = NULL;
    const struct oc_values *domains = &oc.value[O_CanonicalDomains];
    int direct = !oc_text (O_ProxyCommand) && !oc_text (O_ProxyJump);
    int resolve = direct || !strcmp (how, "always");
    struct addrinfo hints = { .ai_flags = AI_NUMERICHOST, .ai_socktype = SOCK_STREAM, .ai_family = sc_family () };
    struct addrinfo *addr = NULL;
    int address = strpbrk (host, ":%") || !host[strspn (host, "0123456789.")];
    if (!getaddrinfo (host, NULL, &hints, &addr)) {
        char number[NI_MAXHOST];
        oc_say (OC_DEBUG2, "resolve_canonicalize: hostname %.100s is address", host);
        if (!getnameinfo (addr->ai_addr, addr->ai_addrlen, number, sizeof number, NULL, 0, NI_NUMERICHOST))
            found = sk_fmt ("%s", strcasecmp (host, number) ? number : host);
        freeaddrinfo (addr);
    } else if (address) {
        free (name);
        name = sk_fmt ("%s", host);
    } else if (strcmp (how, "false") && resolve) {
        int dots = 0;
        for (const char *p = name; *p; p++)
            dots += *p == '.';
        int absolute = *name && name[strlen (name) - 1] == '.';
        if (absolute || dots <= atoi (oc_get (O_CanonicalizeMaxDots))) {
            for (int i = 0; i < (absolute ? 1 : domains->n); i++) {
                if (!absolute && !strcasecmp (domains->v[i], "none"))
                    break;
                char *whole = absolute ? sk_fmt ("%s", name) : sk_fmt ("%s.%s.", name, domains->v[i]);
                if (sc_resolve (whole, &real, 0)) {
                    whole[strlen (whole) - 1] = '\0';
                    found = sc_follow (whole, real);
                    if (found == whole)
                        oc_say (OC_DEBUG, "Canonicalized hostname \"%s\" => \"%s\"", name, whole);
                    break;
                }
                free (whole);
            }
            if (!found && !oc_is (O_CanonicalizeFallbackLocal, "yes"))
                oc_die ("ssh: Could not resolve host \"%s\"", name);
        }
    }
    free (host);
    const struct oc_values *names = &oc.value[O_CanonicalizePermittedCNAMEs];
    if (!found && names->n && strcasecmp (names->v[0], "none") && resolve &&
        sc_resolve (name, &real, direct) && strcmp (how, "false"))
        found = sc_follow (name, real);
    /* The second pass matches the resolved name but cannot redirect it. */
    oc.name = found ? found : name;
    return strcmp (how, "false") != 0;
}

/* Fill in what the options and files leave open. */
static void
sc_settle (void)
{
    if (oc_is (O_ClearAllForwardings, "yes")) {
        oc.local.n = oc.remote.n = 0;
        oc_drop (O_Tunnel);
    }
    sc.usual_files = !oc.value[O_IdentityFile].n;
    if (sc.usual_files) {
        static const char *const usual[] = { "id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk", "id_xmss" };
        for (size_t i = 0; i < sizeof usual / sizeof *usual; i++) {
            char *path = sk_fmt ("~/.ssh/%s", usual[i]);
            oc_add (O_IdentityFile, path);
            free (path);
        }
    }
    if (oc.value[O_UserKnownHostsFile].n || !oc_is (O_VerifyHostKeyDNS, "false"))
        oc_put (O_UpdateHostKeys, "false");
    if (!oc.value[O_UserKnownHostsFile].n) {
        oc_add (O_UserKnownHostsFile, "~/.ssh/known_hosts");
        oc_add (O_UserKnownHostsFile, "~/.ssh/known_hosts2");
    }
    if (!oc.value[O_GlobalKnownHostsFile].n) {
        oc_add (O_GlobalKnownHostsFile, "/etc/ssh/ssh_known_hosts");
        oc_add (O_GlobalKnownHostsFile, "/etc/ssh/ssh_known_hosts2");
    }
    if (oc_is (O_BatchMode, "yes"))
        oc_put (O_ServerAliveInterval, "300");
    if (oc_is (O_UpdateHostKeys, "ask") && (oc.command || oc_is (O_RequestTTY, "false"))) {
        oc_drop (O_UpdateHostKeys);
        oc_put (O_UpdateHostKeys, "false");
    }
    if (oc.value[O_ProxyJump].n && !oc_text (O_ProxyJump))
        oc_drop (O_ProxyJump);
    /* A user name may hold signs too. */
    oc.port = atoi (oc_get (O_Port));
    oc.user = sk_fmt ("%s", oc_get (O_User) ? oc_get (O_User) : oc.me);
    oc.host = oc.name;
    if (oc.value[O_HostKeyAlias].n)
        oc.value[O_HostKeyAlias].v[0] = oc_lower (oc.value[O_HostKeyAlias].v[0]);
    if (strchr (oc.user, '%')) {
        char *user = oc_expand (oc.user, OC_SIGNS, 0);
        oc.user = user;
    }
}

static void
sc_expand_paths (void)
{
    static const enum oc_key paths[] = { O_ControlPath, O_RevokedHostKeys, O_IdentityAgent, O_UserKnownHostsFile };
    for (size_t i = 0; i < sizeof paths / sizeof *paths; i++)
        for (int k = 0; k < oc.value[paths[i]].n; k++)
            if (strcasecmp (oc.value[paths[i]].v[k], "none") &&
                !(paths[i] == O_IdentityAgent && oc.value[paths[i]].v[k][0] == '$' && oc.value[paths[i]].v[k][1] != '{'))
                oc.value[paths[i]].v[k] = oc_path (oc.value[paths[i]].v[k]);
    static const enum oc_key texts[] = { O_RemoteCommand, O_VersionAddendum };
    for (size_t i = 0; i < 2; i++)
        if (oc.value[texts[i]].n)
            oc.value[texts[i]].v[0] = oc_expand (oc.value[texts[i]].v[0], OC_SIGNS, texts[i] == O_VersionAddendum);
    struct oc_values *set = &oc.value[O_SetEnv];
    for (int i = 0; i < set->n; i++) {
        char *old = set->v[i], *value = strchr (old, '=') + 1;
        char *expanded = oc_expand (value, OC_SIGNS, 1);
        set->v[i] = sk_fmt ("%.*s%s", (int) (value - old), old, expanded);
        free (expanded);
        free (old);
    }
    oc_forward_paths (&oc.local);
    oc_forward_paths (&oc.remote);
    const char *agent = oc_get (O_ForwardAgent);
    if (strcmp (agent, "yes") && strcmp (agent, "no") && (*agent != '$' || agent[1] == '{'))
        oc.value[O_ForwardAgent].v[0] = oc_path (agent);
}

/* The level of the messages from -v, -q and LogLevel. */
static void
sc_set_level (void)
{
    static const char *const names[] = { "SILENT", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG2", "DEBUG3" };
    for (int i = 0; i < 8; i++)
        if (oc_is (O_LogLevel, names[i]))
            oc.level = i;
}

/* The options for libssh. */
static void
sc_prepare (void)
{
    static const struct { enum oc_key key; enum ssh_kex_types_e type; int one, two; } lists[] = {
        { O_Ciphers, SSH_CRYPT_C_S, SSH_OPTIONS_CIPHERS_C_S, SSH_OPTIONS_CIPHERS_S_C },
        { O_MACs, SSH_MAC_C_S, SSH_OPTIONS_HMAC_C_S, SSH_OPTIONS_HMAC_S_C },
        { O_KexAlgorithms, SSH_KEX, SSH_OPTIONS_KEY_EXCHANGE, 0 },
        { O_HostKeyAlgorithms, SSH_HOSTKEYS, SSH_OPTIONS_HOSTKEYS, 0 },
        { O_PubkeyAcceptedAlgorithms, SSH_HOSTKEYS, SSH_OPTIONS_PUBLICKEY_ACCEPTED_TYPES, 0 },
    };
    if (libssh_ensure_initialized () < 0 || !(sc.session = ssh_new ()))
        oc_die ("cannot start libssh");
    bool no = false;
    int off = 0, strict = 1, bits = atoi (oc_get (O_RequiredRSASize));
    unsigned port = oc.port;
    ssh_options_set (sc.session, SSH_OPTIONS_PROCESS_CONFIG, &no);
    ssh_options_set (sc.session, SSH_OPTIONS_HOST, sc.helper ? "localhost" : sc.address);
    ssh_options_set (sc.session, SSH_OPTIONS_PORT, &port);
    ssh_options_set (sc.session, SSH_OPTIONS_USER, oc.user);
    ssh_options_set (sc.session, SSH_OPTIONS_FD, &sc.fd);
    if (sc.out >= 0)
        ssh_set_write_fd (sc.session, sc.out);
    ssh_options_set (sc.session, SSH_OPTIONS_GSSAPI_AUTH, &off);
    ssh_options_set (sc.session, SSH_OPTIONS_STRICTHOSTKEYCHECK, &strict);
    ssh_options_set (sc.session, SSH_OPTIONS_GLOBAL_KNOWNHOSTS, "/dev/null");
    ssh_options_set (sc.session, SSH_OPTIONS_KNOWNHOSTS, "/dev/null");
    ssh_options_set (sc.session, SSH_OPTIONS_IDENTITY_AGENT, "/nonexistent/agent");
    ssh_options_set (sc.session, SSH_OPTIONS_COMPRESSION, oc_is (O_Compression, "no") ? "no" : "yes");
    if (bits >= 1024)
        ssh_options_set (sc.session, SSH_OPTIONS_RSA_MIN_SIZE, &bits);
    uint64_t bytes = strtoull (oc_get (O_RekeyLimit), NULL, 10);
    if (bytes)
        ssh_options_set (sc.session, SSH_OPTIONS_REKEY_DATA, &bytes);
    for (size_t i = 0; i < sizeof lists / sizeof *lists; i++) {
        char *list = oc_filter (oc_get (lists[i].key), ssh_kex_get_supported_method (lists[i].type), 0);
        if (lists[i].key == O_HostKeyAlgorithms) {
            /* Certificates of hosts are not checked here, so none is asked for. */
            char *plain = oc_combine ("-*-cert-v0*", list), *low = oc_lower (oc_get (O_HostKeyAlias) ? oc_get (O_HostKeyAlias) : oc.host);
            char *name = oc_get (O_HostKeyAlias) ? sk_fmt ("%s", low) : sc_known_name (low, oc.port);
            list = sc_order_keys (plain, name);
        }
        if (!*list)
            oc_die ("%s: none of these is supported: %s", oc_options[lists[i].key].name, oc_get (lists[i].key));
        if (ssh_options_set (sc.session, lists[i].one, list) != SSH_OK ||
            (lists[i].two && ssh_options_set (sc.session, lists[i].two, list) != SSH_OK))
            oc_die ("%s: %s", oc_options[lists[i].key].name, ssh_get_error (sc.session));
        free (list);
    }
}

static void __attribute__ ((noreturn))
sc_main (WORD_LIST *list)
{
    static const char takes[] = "BbcDEeFIiJLlmOoPpQRSWw", flags[] = "1246AaCfGgKkMNnqsTtVvXxYy";
    const char *file = NULL, *control = NULL, *log = NULL;
    char *stream = NULL, *place = NULL, *user = NULL, *at_user = NULL;
    int stream_port = 0, listing = 0, ended = 0, use_syslog = 0, verbose = 0;
    struct passwd *pw = getpwuid (getuid ());
    if (!pw)
        oc_die ("No user exists for uid %lu", (unsigned long) getuid ());
    oc.me = sk_fmt ("%s", pw->pw_name);
    oc.home = sk_fmt ("%s", pw->pw_dir);
again:
    for (; list && !ended; list = list->next) {
        const char *w = list->word->word;
        if (*w != '-' || !w[1])
            break;
        if (!strcmp (w, "--")) {
            list = list->next;
            ended = 1;
            break;
        }
        for (w++; *w; w++) {
            const char *value = NULL;
            char c = *w;
            if (strchr (takes, c)) {
                if (w[1])
                    value = w + 1;
                else if (list->next) {
                    list = list->next;
                    value = list->word->word;
                } else {
                    oc_say (OC_FATAL, "option requires an argument -- %c", c);
                    sc_usage ();
                }
            } else if (!strchr (flags, c)) {
                oc_say (OC_FATAL, "unknown option -- %c", c);
                sc_usage ();
            }
            switch (c) {
            case '1': oc_die ("SSH protocol v.1 is no longer supported");
            case '2': break;
            case 'k': oc_drop (O_GSSAPIDelegateCredentials); oc_put (O_GSSAPIDelegateCredentials, "no"); break;
            case 'y': use_syslog = 1; break;
            case '4': oc_drop (O_AddressFamily); oc_put (O_AddressFamily, "inet"); break;
            case '6': oc_drop (O_AddressFamily); oc_put (O_AddressFamily, "inet6"); break;
            case 'A': oc_drop (O_ForwardAgent); oc_put (O_ForwardAgent, "yes"); break;
            case 'a': oc_drop (O_ForwardAgent); oc_put (O_ForwardAgent, "no"); break;
            case 'B': oc_drop (O_BindInterface); oc_put (O_BindInterface, value); break;
            case 'b': oc_drop (O_BindAddress); oc_put (O_BindAddress, value); break;
            case 'C': oc_drop (O_Compression); oc_put (O_Compression, "UNKNOWN"); break;
            case 'c': {
                char *known = oc_filter (value + (*value == '+' || *value == '^'), oc_all_ciphers, 1);
                if (!known || !*known) {
                    fflush (stdout);
                    dprintf (2, "Unknown cipher type '%s'\n", value);
                    oc_end (255);
                }
                oc_drop (O_Ciphers);
                oc_put (O_Ciphers, oc_combine (value, OC_CIPHERS));
                break;
            }
            case 'm': {
                char *known = oc_filter (value, oc_all_macs, 1);
                if (!known || !*known) {
                    fflush (stdout);
                    dprintf (2, "Unknown mac type '%s'\n", value);
                    oc_end (255);
                }
                oc_drop (O_MACs);
                oc_put (O_MACs, oc_combine (value, OC_MACS));
                break;
            }
            case 'D': case 'L': case 'R':
                if (!oc_add_forward (value, c == 'R' ? -1 : c == 'D', c == 'R', 1)) {
                    fflush (stdout);
                    dprintf (2, "Bad %s forwarding specification '%s'\n", c == 'D' ? "dynamic" : c == 'L' ? "local" : "remote", value);
                    oc_end (255);
                }
                break;
            case 'E': log = value; break;
            case 'e': {
                if (oc_escape (value) == -2) {
                    fflush (stdout);
                    dprintf (2, "Bad escape character '%s'.\n", value);
                    oc_end (255);
                }
                oc_drop (O_EscapeChar);
                oc_put (O_EscapeChar, value);
                break;
            }
            case 'F': file = value; break;
            case 'f': oc_put (O_ForkAfterAuthentication, "yes"); oc_put (O_StdinNull, "yes"); break;
            case 'G': listing = 1; break;
            case 'g': oc_drop (O_GatewayPorts); oc_put (O_GatewayPorts, "yes"); break;
            case 'I': oc_drop (O_PKCS11Provider); oc_put (O_PKCS11Provider, value); break;
            case 'i': {
                char *path = oc_tilde (value);
                if (access (path, F_OK) && !strchr (path, '%') && !strchr (path, '$')) {
                    fflush (stdout);
                    dprintf (2, "Warning: Identity file %s not accessible: %s.\n", value, strerror (errno));
                } else
                    oc_add (O_IdentityFile, value);
                free (path);
                break;
            }
            case 'J': {
                if (oc.value[O_ProxyJump].n)
                    oc_die ("Only a single -J option is permitted (use commas to separate multiple jump hops)");
                if (oc.value[O_ProxyCommand].n)
                    oc_die ("Cannot specify -J with ProxyCommand");
                char *jump = sk_dup (value, strcspn (value, "#"));
                if (!oc_good_jump (jump))
                    oc_die ("Invalid -J argument");
                oc_put (O_ProxyJump, jump);
                free (jump);
                break;
            }
            case 'K':
                oc_drop (O_GSSAPIDelegateCredentials);
                oc_put (O_GSSAPIDelegateCredentials, "yes");
                oc_drop (O_GSSAPIAuthentication);
                oc_put (O_GSSAPIAuthentication, "yes");
                break;
            case 'l': user = user ? user : (char *) value; oc_put (O_User, value); break;
            case 'M': {
                int ask = oc_is (O_ControlMaster, "true");
                oc_drop (O_ControlMaster);
                oc_put (O_ControlMaster, ask ? "ask" : "true");
                break;
            }
            case 'N':
                if (oc.value[O_SessionType].n && !oc_is (O_SessionType, "none"))
                    oc_die ("Cannot specify -N with -s/SessionType");
                oc_put (O_SessionType, "none");
                oc_drop (O_RequestTTY);
                oc_put (O_RequestTTY, "false");
                break;
            case 'n': oc_drop (O_StdinNull); oc_put (O_StdinNull, "yes"); break;
            case 'O': {
                static const char *const commands[] = { "check", "forward", "exit", "stop", "cancel", "proxy", NULL };
                if (stream)
                    oc_die ("Cannot specify multiplexing command with -W");
                if (control)
                    oc_die ("Multiplexing command already specified");
                for (int i = 0; commands[i]; i++)
                    if (!strcmp (value, commands[i]))
                        control = commands[i];
                if (!control)
                    oc_die ("Invalid multiplex command.");
                break;
            }
            case 'o': oc_option (value); break;
            case 'P': oc_put (O_Tag, value); break;
            case 'p': {
                if (oc.value[O_Port].n)
                    break;
                int port = ssh_option_port (value);
                if (!port) {
                    fflush (stdout);
                    dprintf (2, "Bad port '%s'\n", value);
                    oc_end (255);
                }
                char number[16];
                snprintf (number, sizeof number, "%d", port);
                oc_put (O_Port, number);
                break;
            }
            case 'Q': sc_query (value);
            case 'q': oc_drop (O_LogLevel); oc_put (O_LogLevel, "SILENT"); break;
            case 'S': oc_drop (O_ControlPath); oc_put (O_ControlPath, value); break;
            case 's':
                if (oc.value[O_SessionType].n && !oc_is (O_SessionType, "subsystem"))
                    oc_die ("Cannot specify -s with -N/SessionType");
                oc_put (O_SessionType, "subsystem");
                break;
            case 'T': oc_drop (O_RequestTTY); oc_put (O_RequestTTY, "false"); break;
            case 't': {
                int forced = oc_is (O_RequestTTY, "true");
                oc_drop (O_RequestTTY);
                oc_put (O_RequestTTY, forced ? "force" : "true");
                break;
            }
            case 'V':
                fflush (stdout);
                dprintf (2, "%s, libssh %s\n", SC_VERSION, ssh_version (0));
                oc_end (0);
            case 'v': {
                static const char *const names[] = { "DEBUG", "DEBUG2", "DEBUG3" };
                if (verbose < 3)
                    verbose++;
                oc_drop (O_LogLevel);
                oc_put (O_LogLevel, names[verbose - 1]);
                break;
            }
            case 'W': {
                struct oc_forward f;
                if (stream)
                    oc_die ("stdio forward already specified");
                if (control)
                    oc_die ("Cannot specify stdio forward with -O");
                char *whole = oc_expand (value, NULL, 1);
                if (!whole || !oc_parse_forward (whole, &f, 1, 0) || !f.listen || !f.dynamic) {
                    fflush (stdout);
                    dprintf (2, "Bad stdio forwarding specification '%s'\n", value);
                    oc_end (255);
                }
                free (whole);
                stream = f.listen;
                stream_port = f.listen_port;
                oc_drop (O_RequestTTY);
                oc_drop (O_SessionType);
                oc_put (O_RequestTTY, "false");
                oc_put (O_SessionType, "none");
                break;
            }
            case 'w': {
                char *both = oc_tunnel (value);
                if (!both) {
                    fflush (stdout);
                    dprintf (2, "Bad tun device '%s'\n", value);
                    oc_end (255);
                }
                oc_put (O_Tunnel, "point-to-point");
                oc_put (O_TunnelDevice, both);
                free (both);
                break;
            }
            case 'X': case 'Y':
                oc_drop (O_ForwardX11);
                oc_put (O_ForwardX11, "yes");
                if (c == 'Y') {
                    oc_drop (O_ForwardX11Trusted);
                    oc_put (O_ForwardX11Trusted, "yes");
                }
                break;
            case 'x': oc_drop (O_ForwardX11); oc_put (O_ForwardX11, "no"); break;
            }
            if (value)
                break;
        }
    }
    if (!place && list) {
        /* The destination; more options may follow it. */
        char *url_user = NULL, *url_host = NULL;
        int url_port = -1;
        place = list->word->word;
        list = list->next;
        if (!strncasecmp (place, "ssh://", 6)) {
            if (!oc_parse_place (place, &url_user, &url_host, &url_port))
                sc_usage ();
            at_user = url_user;
            place = url_host;
            if (url_port > 0) {
                char text[16];
                snprintf (text, sizeof text, "%d", url_port);
                oc_put (O_Port, text);
            }
        } else {
            char *at = strrchr (place, '@');
            if (at) {
                if (at == place)
                    sc_usage ();
                at_user = sk_dup (place, at - place);
                place = at + 1;
            }
        }
        oc.given = sk_fmt ("%s", place);
        oc.name = oc.given;
        if (at_user)
            oc_put (O_User, at_user);
        if (list && !ended)
            goto again;
        if (list && ended && !strcmp (list->word->word, "--"))
            list = list->next;
    }
    if (!oc.given)
        sc_usage ();
    if (!oc_good_host (oc.given))
        oc_die ("hostname contains invalid characters");
    if (stream) {
        oc_put (O_ExitOnForwardFailure, "yes");
        oc_put (O_ClearAllForwardings, "yes");
    }
    /* The rest is the command. */
    for (; list; list = list->next) {
        char *more = oc.command ? sk_fmt ("%s %s", oc.command, list->word->word) : sk_fmt ("%s", list->word->word);
        free (oc.command);
        oc.command = more;
    }
    if (oc_is (O_SessionType, "subsystem") && !oc.command) {
        fflush (stdout);
        dprintf (2, "You must specify a subsystem to invoke.\n");
        sc_usage ();
    }
    if (log && use_syslog)
        oc_die ("Can't specify both -y and -E");
    oc.to_syslog = use_syslog;
    sc_set_level ();
    if (log) {
        int fd = open (log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd >= 0)
            oc.log = fdopen (fd, "a");
        if (!oc.log) {
            int error = errno;
            if (fd >= 0)
                close (fd);
            fflush (stdout);
            errno = error;
            dprintf (2, "Couldn't open logfile %s: %s\n", log, strerror (errno));
            oc_end (1);
        }
    }
    oc_say (OC_DEBUG, "%s, libssh %s", SC_VERSION, ssh_version (0));
    int level_given = oc.value[O_LogLevel].n;
    oc_read_files (file);
    oc.canonical = sc_canonicalize ();
    if (oc.wants_final || oc.canonical) {
        oc_say (OC_DEBUG, "%s", oc.wants_final ? "configuration requests final Match pass" :
                "hostname canonicalisation enabled, will re-parse configuration");
        oc_say (OC_DEBUG, "re-parsing configuration");
        oc.final_pass = 1;
        oc_read_files (file);
    }
    if (!level_given)
        sc_set_level ();
    oc_drop (O_Include);
    if (file)
        oc_add (O_Include, file);
    if (oc.command && oc_text (O_RemoteCommand))
        oc_die ("Cannot execute command-line and remote command.");
    sc_settle ();
    if (!oc_good_user (oc.user))
        oc_die ("remote username contains invalid characters");
    if (oc.value[O_User].n && !oc_good_user (oc_get (O_User)))
        oc_die ("remote username contains invalid characters");
    if (atoi (oc_get (O_ConnectionAttempts)) < 1)
        oc_die ("Invalid number of ConnectionAttempts");
    const char *command = oc.command, *configured = oc_text (O_RemoteCommand);
    if (configured && oc_is (O_SessionType, "subsystem"))
        oc_die ("Cannot fork into background without a command to execute.");
    if (!command)
        command = configured;
    int none = oc_is (O_SessionType, "none"), background = oc_is (O_ForkAfterAuthentication, "yes");
    if (!command && background && !none)
        oc_die ("Cannot fork into background without a command to execute.");
    int tty = oc_is (O_RequestTTY, "force") || oc_is (O_RequestTTY, "true") || (oc_is (O_RequestTTY, "auto") && !command);
    if (none || control || oc_is (O_RequestTTY, "false") || (oc_is (O_SessionType, "subsystem") && oc_is (O_RequestTTY, "auto")))
        tty = 0;
    const char *jump = oc_text (O_ProxyJump);
    if (jump) {
        const char *comma = strrchr (jump, ',');
        char *jump_user, *jump_host;
        int jump_port;
        if (oc_parse_place (comma ? comma + 1 : jump, &jump_user, &jump_host, &jump_port) &&
            !strcmp (jump_host, oc.host) && (jump_port < 0 ? 22 : jump_port) == oc.port &&
            (!jump_user || !strcmp (jump_user, oc.user)))
            oc_die ("jumphost loop via %s", jump_host);
        oc_drop (O_ProxyUseFdpass);
    }
    if (oc_is (O_ProxyCommand, "-") && oc_is (O_ProxyUseFdpass, "yes"))
        oc_die ("ProxyCommand=- and ProxyUseFDPass are incompatible");
    if (tty && !oc_is (O_RequestTTY, "force") && (oc_is (O_StdinNull, "yes") || !isatty (0))) {
        oc_say (OC_INFO, "Pseudo-terminal will not be allocated because stdin is not a terminal.");
        tty = 0;
    }
    sc_expand_paths ();
    if (!oc.command)
        command = oc_text (O_RemoteCommand);
    const char *agent = oc_get (O_ForwardAgent);
    if (strcmp (agent, "yes") && strcmp (agent, "no")) {
        const char *path = *agent == '$' && getenv (agent + 1) ? getenv (agent + 1) : agent;
        if (access (path, F_OK)) {
            oc_say (OC_ERROR, "Cannot forward agent socket path \"%s\": %s", path, strerror (errno));
            if (oc_is (O_ExitOnForwardFailure, "yes"))
                oc_end (255);
        } else
            sc.agent = path;
    } else if (!strcmp (agent, "yes")) {
        const char *identity = oc_get (O_IdentityAgent);
        sc.agent = identity && *identity == '/' ? identity : getenv ("SSH_AUTH_SOCK");
        if (sc.agent && access (sc.agent, F_OK))
            sc.agent = NULL;
    }
    if (listing) {
        oc_list ();
        fflush (stdout);
        oc_end (0);
    }
    /* A connection that is there already serves this session too. */
    const char *path = oc_text (O_ControlPath), *master = oc_get (O_ControlMaster);
    if (control) {
        if (!path)
            oc_die ("No ControlPath specified for \"-O\" command");
        sm_control (control, path);
    }
    if (path && strcmp (master, "true") && strcmp (master, "ask")) {
        int fd = sm_dial (path, 0);
        if (fd >= 0) {
            if (none && !stream)
                oc_die ("Multiplexed session without a session");
            sm_session (fd, tty, command, stream, stream_port);
        }
    }
    if (oc_is (O_StdinNull, "yes")) {
        sc.input = fcntl (0, F_DUPFD_CLOEXEC, 10);
        int null = open ("/dev/null", O_RDONLY);
        if (null > 0) {
            dup2 (null, 0);
            close (null);
        }
    }
    signal (SIGPIPE, SIG_IGN);
    if (oc_text (O_ProxyCommand) || oc_text (O_ProxyJump))
        sc_connect_by_helper ();
    else
        sc_connect ();
    sc_read_identities ();
    sc_check_banner ();
    sc_prepare ();
    oc_say (OC_DEBUG, "Authenticating to %s:%d as '%s'", oc.host, oc.port, oc.user);
    if (ssh_connect (sc.session) != SSH_OK)
        sc_lost ();
    const char *kex = ssh_get_kex_algo (sc.session), *in = ssh_get_cipher_in (sc.session), *out = ssh_get_cipher_out (sc.session);
    const char *in_mac = ssh_get_hmac_in (sc.session), *out_mac = ssh_get_hmac_out (sc.session);
    oc_say (OC_DEBUG, "kex: algorithm: %s", kex ? kex : "");
    oc_say (OC_DEBUG, "kex: server->client cipher: %s MAC: %s", in ? in : "", in_mac && !strstr (in_mac, "aead") ? in_mac : "<implicit>");
    oc_say (OC_DEBUG, "kex: client->server cipher: %s MAC: %s", out ? out : "", out_mac && !strstr (out_mac, "aead") ? out_mac : "<implicit>");
    sc_check_host ();
    sc_log_in ();
    sc.event = ssh_event_new ();
    ssh_event_add_session (sc.event, sc.session);
    ssh_set_counters (sc.session, &sc.sent, &sc.heard);
    sc.calls.channel_open_request_forwarded_tcpip_function = sc_from_server;
    sc.calls.channel_open_request_auth_agent_function = sc_agent_from_server;
    ssh_callbacks_init (&sc.calls);
    ssh_set_callbacks (sc.session, &sc.calls);
    ssh_set_message_callback (sc.session, sc_message, NULL);
    const char *after = oc_text (O_LocalCommand);
    if (after && oc_is (O_PermitLocalCommand, "yes")) {
        char *line = oc_expand (after, "CdhIiKklLnprTtu", 0);
        sc_local_command (line);
        free (line);
    }
    int alone = 1;
    if (path && strcmp (master, "false")) {
        sc.control = sm_open_control (path);
        if (sc.control >= 0) {
            sc.control_path = sk_fmt ("%s", path);
            alone = 0;
        }
    }
    sc_forward_all ();
    if (oc.value[O_Tunnel].n && !oc_is (O_Tunnel, "false")) {
        oc_say (OC_INFO, "Tunnel device open failed.");
        oc_say (OC_ERROR, "Could not request tunnel forwarding.");
        if (oc_is (O_ExitOnForwardFailure, "yes"))
            oc_end (255);
    }
    int persist = !alone && !oc_is (O_ControlPersist, "no");
    if (background || persist) {
        fflush (stdout);
        pid_t pid = fork ();
        if (pid < 0)
            oc_die ("fork: %s", strerror (errno));
        if (pid) {
            /* The child has the connection now. */
            sc.left = 1;
            sc_close_connection ();
            if (background)
                oc_end (0);
            close (sc.control);
            sc.control = -1;
            int fd = sm_dial (path, 1);
            sm_session (fd, tty, command, stream, stream_port);
        }
        sc.forked = 1;
        oc.in_child = 1;
        sc_leave_shell_files ();
        setsid ();
        int null = open ("/dev/null", O_RDWR);
        if (null >= 0) {
            /* With a command its output still has to come. */
            int alone_now = persist || (none && !stream);
            dup2 (null, 0);
            if (alone_now)
                dup2 (null, 1);
            if (oc.level < OC_DEBUG && (alone_now || isatty (2)))
                dup2 (null, 2);
            if (null > 2)
                close (null);
        }
        if (persist && !background)
            oc_end (sc_loop (NULL));
    }
    if (none && !stream) {
        int status = sc_loop (NULL);
        if (sc.why)
            oc_say (OC_INFO, "%s", sc.why);
        oc_end (status);
    }
    struct sc_channel *c;
    if (stream) {
        c = sc_new_channel (SC_STREAM, 0, 1, -1);
        c->main = 1;
        c->to.to = stream;
        c->to.to_port = stream_port;
        sc_begin_stream (c);
    } else {
        const char *escape = oc_get (O_EscapeChar), *term = getenv ("TERM");
        c = sc_new_channel (SC_SESSION, 0, 1, 2);
        c->main = 1;
        c->tty = tty;
        c->escape = tty ? oc_escape (escape) : -1;
        const char *bad = sc_start (c, tty ? term ? term : "" : NULL, sc_environment (), command,
                                    oc_is (O_SessionType, "subsystem"), 1);
        if (bad && !strcmp (bad, "open")) {
            oc_say (OC_INFO, "channel %d: open failed: %s", c->id, ssh_get_error (sc.session));
            oc_end (255);
        }
        if (bad)
            oc_die ("%s request failed on channel %d", bad, c->id);
    }
    int showed = tty && c->tty;
    if (showed && isatty (0))
        sc_raw ();
    oc_say (OC_DEBUG, "Entering interactive session.");
    int status = sc_loop (c);
    sc_cooked ();
    oc_say (OC_DEBUG, "Exit status %d", status == 255 ? -1 : status);
    if (sc.why)
        oc_say (OC_INFO, "%s", sc.why);
    else if (showed && oc.level >= OC_INFO)
        dprintf (2, "Connection to %s closed.\r\n", oc.host);
    oc_end (status);
}

static int
oc_run (WORD_LIST *list, int in_child)
{
    memset (&oc, 0, sizeof oc);
    memset (&sc, 0, sizeof sc);
    oc.level = OC_INFO;
    oc.in_child = in_child;
    sc.fd = sc.out = sc.control = -1;
    sc.input = -2;
    sc_note_shell_files ();
    sc_quit = sc_size_changed = 0;
    void (*pipe_before) (int) = signal (SIGPIPE, SIG_DFL);
    signal (SIGPIPE, pipe_before);
    if (!setjmp (oc.out))
        sc_main (list);
    sc_cooked ();
    /* What another process goes on with must not be closed from here. */
    while (sc.channels && !sc.left)
        sc_free_channel (sc.channels);
    if (!sc.left) {
        sc_stop_listening ();
        for (struct sc_listener *l = sc.listeners; l; l = l->next) {
            close (l->fd);
            if (l->path)
                unlink (l->path);
        }
        if (sc.event) {
            ssh_event_remove_session (sc.event, sc.session);
            ssh_event_free (sc.event);
        }
        if (sc.session) {
            ssh_set_blocking (sc.session, 1);
            /* After an error libssh has closed it, and the number may be that
               of another file by now. */
            if (ssh_get_fd (sc.session) != sc.fd)
                sc.fd = sc.out = -1;
            /* So the last words are said if there is room for them, and nobody
               who does not listen is waited for. */
            if (sc.fd >= 0)
                fcntl (sc.fd, F_SETFL, fcntl (sc.fd, F_GETFL) | O_NONBLOCK);
            ssh_disconnect (sc.session);
        }
        /* Otherwise libssh leaves a socket open that it was given. */
        sc_close_connection ();
        if (sc.session)
            ssh_free (sc.session);
        if (sc.helper > 0) {
            kill (sc.helper, SIGHUP);
            /* One that goes on all the same, as after nohup, is left alone. */
            for (int i = 0; i < 20 && !waitpid (sc.helper, NULL, WNOHANG); i++)
                poll (NULL, 0, 10);
        }
    } else
        for (struct sc_listener *l = sc.listeners; l; l = l->next)
            close (l->fd);
    if (oc.log)
        fclose (oc.log);
    signal (SIGPIPE, pipe_before);
    if (sc.input >= 0) {
        dup2 (sc.input, 0);
        close (sc.input);
    } else if (sc.input == -1)
        close (0);
    fflush (stderr);
    if (sc.forked)
        _exit (oc.status);
    return oc.status;
}

#endif
