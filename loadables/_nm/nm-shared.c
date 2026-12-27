/* SPDX-License-Identifier: MIT */
/* The method "shared": the machines behind a link get addresses from dnsmasq and reach the rest of the world through this one. */
#define _GNU_SOURCE
#include "nm-daemon.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
#define NH_MORE "/etc/NetworkManager/dnsmasq-shared.d"

const char *
nh_program (const char *name, char path[64])
{
    static const char *const dirs[] = { "/usr/sbin", "/usr/local/sbin", "/sbin", "/usr/bin" };
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) { snprintf (path, 64, "%s/%s", dirs[i], name); if (!access (path, X_OK)) return path; }
    return NULL;
}

/* Our own signals are blocked, and must not be for others. IN: what it reads, -1 nothing. */
int
nh_spawn (const char *path, char *const *arg, int in)
{
    posix_spawnattr_t a;
    posix_spawn_file_actions_t f;
    sigset_t none;
    pid_t pid;
    int e;
    sigemptyset (&none);
    posix_spawnattr_init (&a);
    posix_spawnattr_setsigmask (&a, &none);
    posix_spawnattr_setflags (&a, POSIX_SPAWN_SETSIGMASK);
    posix_spawn_file_actions_init (&f);
    if (in >= 0) posix_spawn_file_actions_adddup2 (&f, in, 0); else posix_spawn_file_actions_addopen (&f, 0, "/dev/null", O_RDONLY, 0);
    e = posix_spawn (&pid, path, &f, &a, arg, environ);
    posix_spawn_file_actions_destroy (&f);
    posix_spawnattr_destroy (&a);
    if (e) { errno = e; return -1; }
    return pid;
}

/* The rules go to nft in one piece: all of them count, or none. */
static int
nh_rules (const char *text)
{
    char path[64], *arg[] = { (char *) "nft", (char *) "-f", (char *) "-", NULL };
    size_t n = strlen (text);
    int fd, status = -1;
    pid_t pid;
    if (!nh_program ("nft", path)) { fprintf (stderr, "NetworkManager: without the program nft shared connections have no rules\n"); return -1; }
    if ((fd = memfd_create ("rules", MFD_CLOEXEC)) < 0) return -1;
    if (write (fd, text, n) == (ssize_t) n && !lseek (fd, 0, SEEK_SET) && (pid = nh_spawn (path, arg, fd)) > 0) while (waitpid (pid, &status, 0) < 0 && errno == EINTR) ;
    close (fd);
    if (status) fprintf (stderr, "NetworkManager: nft did not take the rules of a shared connection\n");
    return status ? -1 : 0;
}

static void
nh_switch (const char *path)
{
    int fd = open (path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    if (write (fd, "1", 1) != 1) fprintf (stderr, "NetworkManager: %s: %s\n", path, strerror (errno));
    close (fd);
}

/* Which addresses are given out for A/PREFIX: at most those that have the first three numbers of A, on the larger side of it, with eight kept free. */
static void
nh_range (uint32_t a, int prefix, uint32_t *first, uint32_t *last)
{
    uint32_t mask = UINT32_MAX << (32 - (prefix < 24 ? 24 : prefix)), low = (a & mask) + 1, high = (a | ~mask) - 1;
    uint32_t below = a > low ? a - low : 0, above = high > a ? high - a : 0;
    if (above >= below) { *first = above > 8 ? a + 9 : a + 1; *last = high; }
    else { *first = low; *last = below > 8 ? a - 9 : a - 1; }
}

/* 0, and in *CHILD what tells of its end. */
int
nh_start (const struct nm_conn *c, const char *link, const unsigned char own[4], int prefix, int *child, int *pid)
{
    const char *range = nm_text (c, "ipv4", "shared-dhcp-range");
    int64_t time = nm_number (c, "ipv4", "shared-dhcp-lease-time");
    char path[64], address[16], from[16], to[16], net[16], listen[64], give[96], leases[128], file[64], more[96];
    char *arg[] = { NULL, (char *) "--conf-file=/dev/null", (char *) "--no-hosts", (char *) "--keep-in-foreground", (char *) "--bind-interfaces", (char *) "--except-interface=lo", (char *) "--clear-on-reload",
        (char *) "--strict-order", listen, give, leases, file, NULL, NULL };
    struct nm_buf rules = { 0 };
    uint32_t a, first, last, x;
    struct stat s;

    *child = -1;
    memcpy (&a, own, 4);
    a = ntohl (a);
    if (prefix < 1 || prefix > 30) { fprintf (stderr, "NetworkManager: %s: there are no addresses to share\n", link); return -1; }
    nh_range (a, prefix, &first, &last);
    inet_ntop (AF_INET, own, address, sizeof address);
    x = htonl (first); inet_ntop (AF_INET, &x, from, sizeof from);
    x = htonl (last); inet_ntop (AF_INET, &x, to, sizeof to);
    x = htonl (a & UINT32_MAX << (32 - prefix)); inet_ntop (AF_INET, &x, net, sizeof net);

    nh_switch ("/proc/sys/net/ipv4/ip_forward");
    nm_buf_printf (&rules, "add table ip nm-shared-%s\nflush table ip nm-shared-%s\ntable ip nm-shared-%s {\n", link, link, link);
    nm_buf_printf (&rules, " chain nat_postrouting {\n  type nat hook postrouting priority 100; policy accept;\n  ip saddr %s/%d ip daddr != %s/%d masquerade\n }\n", net, prefix, net, prefix);
    nm_buf_printf (&rules, " chain filter_forward {\n  type filter hook forward priority 0; policy accept;\n  ip daddr %s/%d oifname \"%s\" ct state { established, related } accept\n", net, prefix, link);
    nm_buf_printf (&rules, "  ip saddr %s/%d iifname \"%s\" accept\n  iifname \"%s\" oifname \"%s\" accept\n  iifname \"%s\" reject\n  oifname \"%s\" reject\n }\n}\n", net, prefix, link, link, link, link, link);
    nh_rules (rules.s);
    free (rules.s);

    if (!(arg[0] = (char *) nh_program ("dnsmasq", path))) { fprintf (stderr, "NetworkManager: %s: sharing needs the program dnsmasq\n", link); return -1; }
    snprintf (listen, sizeof listen, "--listen-address=%s", address);
    if (range && *range) snprintf (give, sizeof give, "--dhcp-range=%s,%lld", range, time > 0 ? (long long) time : 3600); else snprintf (give, sizeof give, "--dhcp-range=%s,%s,%lld", from, to, time > 0 ? (long long) time : 3600);
    snprintf (leases, sizeof leases, "--dhcp-leasefile=/var/lib/NetworkManager/dnsmasq-%s.leases", link);
    snprintf (file, sizeof file, "--pid-file=/run/nm-dnsmasq-%s.pid", link);
    if (!stat (NH_MORE, &s)) { snprintf (more, sizeof more, "--conf-dir=%s", NH_MORE); arg[12] = more; }
    mkdir ("/var/lib/NetworkManager", 0700);
    if ((*pid = nh_spawn (path, arg, -1)) < 0) return -1;
    if ((*child = syscall (SYS_pidfd_open, *pid, 0)) < 0) { nh_stop (link, *pid); return -1; }
    fcntl (*child, F_SETFD, FD_CLOEXEC);
    return 0;
}

/* The end of all of it. */
void
nh_end (int pid)
{
    int status;
    kill (pid, SIGTERM);
    for (int i = 0; ; i++) {
        pid_t r = waitpid (pid, &status, WNOHANG);
        if (r == pid || (r < 0 && errno != EINTR)) break;
        if (i == 100) kill (pid, SIGKILL);
        usleep (10000);
    }
}

void
nh_stop (const char *link, int pid)
{
    char text[128];
    if (pid > 0) {
        nh_end (pid);
        snprintf (text, sizeof text, "/run/nm-dnsmasq-%s.pid", link);
        unlink (text);
    }
    snprintf (text, sizeof text, "add table ip nm-shared-%s\ndelete table ip nm-shared-%s\n", link, link);
    nh_rules (text);
}

void
nh_six (void)
{
    nh_switch ("/proc/sys/net/ipv6/conf/all/forwarding");
}
