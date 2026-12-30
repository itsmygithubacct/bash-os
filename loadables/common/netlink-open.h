/* SPDX-License-Identifier: MIT */
/* netlink-open.h: a bound netlink socket. */
#ifndef BASHOS_NETLINK_OPEN_H
#define BASHOS_NETLINK_OPEN_H

#include <errno.h>
#include <linux/netlink.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* A socket for PROTOCOL with an address from the kernel, or -1 with errno, and
   with a message when TELL is set. */
static inline int
bos_netlink_open (int protocol, int tell)
{
    struct sockaddr_nl address = { .nl_family = AF_NETLINK };
    int fd = socket (AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
    if (fd >= 0 && bind (fd, (struct sockaddr *) &address, sizeof address) == 0) return fd;
    int error = errno;
    if (tell) builtin_error ("netlink %s: %s", fd < 0 ? "socket" : "bind", strerror (error));
    if (fd >= 0) close (fd);
    errno = error;
    return -1;
}
#endif
