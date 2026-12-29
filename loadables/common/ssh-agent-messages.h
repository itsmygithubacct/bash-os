/* SPDX-License-Identifier: MIT */
/* ssh-agent-messages.h: the messages between an ssh-agent and the programs
   that use it. Written for bash-os from the published description of the
   protocol (draft-ietf-sshm-ssh-agent). Needs ssh-private.h. */
#ifndef BASHOS_SSH_AGENT_MESSAGES_H
#define BASHOS_SSH_AGENT_MESSAGES_H

#include <sys/socket.h>
#include <sys/un.h>

enum { SA_FAILURE = 5, SA_SUCCESS = 6, SA_OLD_REMOVE_ALL = 9, SA_LIST = 11, SA_KEYS = 12, SA_SIGN = 13, SA_SIGNATURE = 14, SA_ADD = 17,
       SA_REMOVE = 18, SA_REMOVE_ALL = 19, SA_ADD_CARD = 20, SA_REMOVE_CARD = 21, SA_LOCK = 22, SA_UNLOCK = 23,
       SA_ADD_LIMITED = 25, SA_ADD_CARD_LIMITED = 26 };
enum { SA_LIFETIME = 1, SA_CONFIRM = 2, SA_MAXSIGN = 3, SA_EXTENSION = 255 };       /* limits for a key */
enum { SA_SHA256 = 2, SA_SHA512 = 4 };          /* how an RSA key signs */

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

#endif
