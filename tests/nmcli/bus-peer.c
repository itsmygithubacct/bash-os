/* SPDX-License-Identifier: MIT */
/* bus-peer serve ADDRESS: org.test.Peer on a bus; Echo gives everything back.
   bus-peer listen PATH: the same without a bus, for one client.
   bus-peer load ADDRESS COUNT: sends calls to it and checks the answers, one with a descriptor. */
#define _GNU_SOURCE
#include "nm-bus.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int
serve (struct nb_conn *c)
{
    while (!c->dead) {
        struct nb_msg *m = nb_next (c), *a;
        if (!m) { struct pollfd p = { c->fd, POLLIN | (c->out.n ? POLLOUT : 0), 0 }; if (!c->dead) poll (&p, 1, -1); nb_flush (c); continue; }
        if (m->type == NB_CALL) {
            if (!strcmp (m->member, "Quit")) { a = nb_answer (m); nb_send (c, a); nb_free (a); nb_free (m); break; }
            if (!strcmp (m->member, "Echo")) {
                struct nb_in i = nb_read (m);
                a = nb_answer (m);
                nb_set (&a->sig, m->sig);
                nb_copy (&i, &a->body, m->sig ? m->sig : "");
                memcpy (a->fd, m->fd, sizeof a->fd);
                a->nfds = m->nfds;
                m->nfds = 0;
            } else a = nb_refuse (m, "org.freedesktop.DBus.Error.UnknownMethod", "no such method");
            if (!(m->flags & NB_NO_REPLY)) nb_send (c, a);
            nb_free (a);
        }
        nb_free (m);
    }
    nb_close (c);
    return 0;
}

int
main (int argc, char **argv)
{
    struct nb_conn *c;
    struct nb_msg *m;
    if (argc < 3) return 2;
    if (!strcmp (argv[1], "listen")) {
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        int s = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        snprintf (a.sun_path, sizeof a.sun_path, "%s", argv[2]);
        if (bind (s, (void *) &a, sizeof a) || listen (s, 1)) return perror ("listen"), 1;
        c = nb_accept (accept (s, NULL, NULL));
        close (s);
        return c ? serve (c) : 1;
    }
    if (!(c = nb_connect (argv[2], strcmp (argv[1], "direct")))) return perror ("connect"), 1;
    if (!strcmp (argv[1], "serve")) {
        m = nb_method ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "RequestName");
        nb_set (&m->sig, "su"); nb_text (&m->body, "org.test.Peer"); nb_u32 (&m->body, 4);
        m = nb_call (c, m, 5000);
        if (!m || m->type != NB_RETURN) return 1;
        nb_free (m);
        return serve (c);
    }
    for (int i = 0, n = argc > 3 ? atoi (argv[3]) : 100; i < n; i++) {
        size_t size = i % 50 ? (size_t) i * 7 % 900 : 3000000;
        char *text = malloc (size + 1);
        struct nb_in r;
        int same, p[2] = { -1, -1 };
        memset (text, 'a' + i % 26, size); text[size] = 0;
        m = nb_method (strcmp (argv[1], "direct") ? "org.test.Peer" : NULL, "/", "org.test.Peer", "Echo");
        nb_set (&m->sig, i % 10 ? "sx" : "sxh"); nb_text (&m->body, text); nb_u64 (&m->body, i * 1234567890123ull);
        if (i % 10 == 0) { if (pipe (p)) return 1; nb_u32 (&m->body, 0); m->fd[0] = p[1]; m->nfds = 1; }
        m = nb_call (c, m, 10000);
        if (!m || m->type != NB_RETURN) return printf ("call %d: %s\n", i, m ? m->error : strerror (errno)), 1;
        r = nb_read (m);
        same = !strcmp (nb_get_text (&r), text) && nb_get_u64 (&r) == i * 1234567890123ull && !r.bad;
        if (i % 10 == 0) { char b = 0; same &= m->nfds == 1 && write (m->fd[0], "k", 1) == 1 && read (p[0], &b, 1) == 1 && b == 'k'; close (p[0]); }
        nb_free (m); free (text);
        if (!same) return printf ("answer %d is wrong\n", i), 1;
    }
    m = nb_call (c, nb_method (strcmp (argv[1], "direct") ? "org.test.Peer" : NULL, "/", "org.test.Peer", "Nothing"), 5000);
    printf ("%s %s\n", c->name ? "bus" : "direct", m && m->type == NB_ERROR ? m->error : "?");
    nb_free (m);
    nb_close (c);
    return 0;
}
